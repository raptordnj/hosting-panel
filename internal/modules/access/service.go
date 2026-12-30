package access

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	minRSABits         = 2048
	maxSSHKeyComment   = 256
	maxSSHKeyLabelLen  = 128
	passwordAlphabet   = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^*_-+="
)

var (
	usernameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,31}$`)

	reservedUsernames = map[string]struct{}{
		"root":          {},
		"admin":         {},
		"www-data":      {},
		"hosting-panel": {},
		"postgres":      {},
		"sshd":          {},
		"nobody":        {},
		"daemon":        {},
		"sudo":          {},
		"wheel":         {},
	}

	allowedSSHKeyTypes = map[string]struct{}{
		"ssh-ed25519":        {},
		"ssh-rsa":            {},
		"ecdsa-sha2-nistp256": {},
		"ecdsa-sha2-nistp384": {},
		"ecdsa-sha2-nistp521": {},
	}
)

// Dependencies wires all narrow consumer ports required by Service.
type Dependencies struct {
	Store      Store
	Authorizer Authorizer
	AppLookup  AppLookup
	Dialer     AgentDialer
	Cache      AccountCache
	TxRunner   TxRunner
	Audit      AuditSink
	BcryptCost int // Optional override (defaults to bcrypt.DefaultCost).
}

// Service implements RBAC-scoped SFTP/SSH/FTPS account management, SSH key sync,
// live session control, FileZilla profile export, and web terminal preparation.
type Service struct {
	store      Store
	authz      Authorizer
	apps       AppLookup
	dialer     AgentDialer
	cache      AccountCache
	txRunner   TxRunner
	audit      AuditSink
	bcryptCost int
}

// NewService constructs an access Service.
func NewService(deps Dependencies) *Service {
	txRunner := deps.TxRunner
	if txRunner == nil {
		txRunner = directTxRunner{evictor: deps.Cache}
	}
	cost := deps.BcryptCost
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		cost = bcrypt.DefaultCost
	}
	return &Service{
		store:      deps.Store,
		authz:      deps.Authorizer,
		apps:       deps.AppLookup,
		dialer:     deps.Dialer,
		cache:      deps.Cache,
		txRunner:   txRunner,
		audit:      deps.Audit,
		bcryptCost: cost,
	}
}

type directTxRunner struct {
	evictor AccountCache
}

func (d directTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error {
	tx := &memoryTxContext{}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	if d.evictor != nil && (len(tx.keys) > 0 || len(tx.tags) > 0) {
		return d.evictor.Evict(ctx, tx.keys, tx.tags)
	}
	return nil
}

func newID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

func containsControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func validateUsername(username string) error {
	if !usernameRe.MatchString(username) {
		return fmt.Errorf("%w: username %q must match ^[a-z][a-z0-9_-]{2,31}$", ErrInvalidInput, username)
	}
	if _, reserved := reservedUsernames[username]; reserved {
		return fmt.Errorf("%w: username %q is reserved", ErrInvalidInput, username)
	}
	return nil
}

func validateHomeSubpath(sub string) (string, error) {
	if containsControlChar(sub) {
		return "", fmt.Errorf("%w: home_subpath contains forbidden control characters", ErrInvalidInput)
	}
	if strings.ContainsAny(sub, " \t\"'#:;\\") {
		return "", fmt.Errorf("%w: home_subpath %q contains forbidden characters", ErrInvalidInput, sub)
	}
	if hasDotDotSegment(sub) {
		return "", fmt.Errorf("%w: home_subpath %q contains path traversal", ErrInvalidInput, sub)
	}
	trimmed := strings.TrimSpace(sub)
	if trimmed == "" || trimmed == "/" || trimmed == "." {
		return "", nil
	}
	cleaned := strings.TrimPrefix(path.Clean("/"+trimmed), "/")
	if cleaned == "" || cleaned == "." {
		return "", nil
	}
	if hasDotDotSegment(cleaned) {
		return "", fmt.Errorf("%w: home_subpath escapes app root", ErrInvalidInput)
	}
	return cleaned, nil
}

func validateIPAllowlist(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" || containsControlChar(trimmed) {
			return nil, fmt.Errorf("%w: invalid IP CIDR %q", ErrInvalidInput, entry)
		}
		prefix, err := netip.ParsePrefix(trimmed)
		if err != nil {
			// Accept bare IP address and normalize to /32 or /128 CIDR.
			addr, addrErr := netip.ParseAddr(trimmed)
			if addrErr != nil || addr.Zone() != "" {
				return nil, fmt.Errorf("%w: invalid IP or CIDR %q", ErrInvalidInput, entry)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if !prefix.IsValid() || prefix.Addr().Zone() != "" {
			return nil, fmt.Errorf("%w: invalid IP CIDR %q", ErrInvalidInput, entry)
		}
		canon := prefix.Masked().String()
		if _, dup := seen[canon]; !dup {
			seen[canon] = struct{}{}
			out = append(out, canon)
		}
	}
	sort.Strings(out)
	return out, nil
}

func validatePassword(pw string) error {
	if len(pw) < MinPasswordLen {
		return fmt.Errorf("%w: password must be at least %d characters", ErrInvalidInput, MinPasswordLen)
	}
	if len(pw) > MaxBcryptBytes {
		return fmt.Errorf("%w: password must not exceed %d bytes", ErrInvalidInput, MaxBcryptBytes)
	}
	if strings.ContainsRune(pw, '\x00') {
		return fmt.Errorf("%w: password must not contain NUL bytes", ErrInvalidInput)
	}
	return nil
}

func generateRandomPassword(length int) (string, error) {
	if length < MinPasswordLen {
		length = GeneratedPasswordLen
	}
	maxIdx := big.NewInt(int64(len(passwordAlphabet)))
	out := make([]byte, length)
	for i := range out {
		n, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return "", fmt.Errorf("access: generate random password: %w", err)
		}
		out[i] = passwordAlphabet[n.Int64()]
	}
	return string(out), nil
}

type parsedSSHKey struct {
	KeyType           string
	PublicKey         string
	FingerprintSHA256 string
}

func parseAndValidateSSHPublicKey(raw string) (parsedSSHKey, error) {
	s := strings.TrimSuffix(raw, "\n")
	if strings.TrimSpace(s) == "" {
		return parsedSSHKey{}, fmt.Errorf("%w: public_key is required", ErrInvalidInput)
	}
	if containsControlChar(s) {
		return parsedSSHKey{}, fmt.Errorf("%w: public_key contains forbidden control or newline characters", ErrInvalidInput)
	}

	fields := strings.Fields(s)
	if len(fields) < 2 {
		return parsedSSHKey{}, fmt.Errorf("%w: expected '<type> <base64> [comment]'", ErrInvalidInput)
	}
	keyType := fields[0]
	if _, ok := allowedSSHKeyTypes[keyType]; !ok {
		return parsedSSHKey{}, fmt.Errorf("%w: unsupported SSH key type %q (allowed: ssh-ed25519, ssh-rsa >= 2048-bit, ecdsa-sha2-*)", ErrInvalidInput, keyType)
	}

	rawBlob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(rawBlob) == 0 {
		return parsedSSHKey{}, fmt.Errorf("%w: invalid SSH public key base64 payload", ErrInvalidInput)
	}

	pubKey, err := ssh.ParsePublicKey(rawBlob)
	if err != nil {
		return parsedSSHKey{}, fmt.Errorf("%w: malformed SSH public key: %v", ErrInvalidInput, err)
	}
	if pubKey.Type() != keyType {
		return parsedSSHKey{}, fmt.Errorf("%w: SSH key type %q does not match wire payload type %q", ErrInvalidInput, keyType, pubKey.Type())
	}

	if keyType == "ssh-rsa" {
		cryptoKey, ok := pubKey.(ssh.CryptoPublicKey)
		if !ok {
			return parsedSSHKey{}, fmt.Errorf("%w: unable to inspect RSA key strength", ErrInvalidInput)
		}
		rsaPub, ok := cryptoKey.CryptoPublicKey().(*rsa.PublicKey)
		if !ok || rsaPub == nil || rsaPub.N == nil || rsaPub.N.BitLen() < minRSABits {
			return parsedSSHKey{}, fmt.Errorf("%w: RSA key must be at least %d bits", ErrInvalidInput, minRSABits)
		}
	}

	comment := ""
	if len(fields) > 2 {
		comment = strings.Join(fields[2:], " ")
		if len(comment) > maxSSHKeyComment {
			return parsedSSHKey{}, fmt.Errorf("%w: SSH key comment exceeds %d characters", ErrInvalidInput, maxSSHKeyComment)
		}
		if containsControlChar(comment) {
			return parsedSSHKey{}, fmt.Errorf("%w: SSH key comment contains control characters", ErrInvalidInput)
		}
	}

	marshaled := pubKey.Marshal()
	sum := sha256.Sum256(marshaled)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	canon := keyType + " " + base64.StdEncoding.EncodeToString(marshaled)
	if comment != "" {
		canon += " " + comment
	}

	return parsedSSHKey{
		KeyType:           keyType,
		PublicKey:         canon,
		FingerprintSHA256: fp,
	}, nil
}

func (s *Service) authorizeApp(ctx context.Context, userID, appID, perm string) (AppInfo, error) {
	if strings.TrimSpace(userID) == "" {
		return AppInfo{}, ErrUnauthorized
	}
	if strings.TrimSpace(appID) == "" {
		return AppInfo{}, fmt.Errorf("%w: app_id is required", ErrInvalidInput)
	}
	if s.apps == nil {
		return AppInfo{}, ErrNotFound
	}
	if s.authz == nil {
		return AppInfo{}, ErrForbidden
	}

	app, err := s.apps.GetApp(ctx, appID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return AppInfo{}, ErrNotFound
		}
		return AppInfo{}, err
	}

	// Fail-closed 4-scope IDOR enforcement: cross-zone/cross-subzone requests return 404.
	scope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return AppInfo{}, err
	}
	if !scope.Allows(app.ZoneID, app.SubzoneID) {
		return AppInfo{}, ErrNotFound
	}

	allowed, err := s.authz.CanAccess(ctx, userID, perm, app.ZoneID, app.SubzoneID)
	if err != nil {
		return AppInfo{}, err
	}
	if !allowed {
		return AppInfo{}, ErrForbidden
	}
	return app.Clone(), nil
}

func (s *Service) dialAppNode(ctx context.Context, app AppInfo) (agentv1.NodeAgentServiceClient, func() error, error) {
	if s.dialer == nil || strings.TrimSpace(app.TargetNodeID) == "" {
		return nil, nil, fmt.Errorf("%w: target node is not configured for app %q", ErrUnavailable, app.AppID)
	}
	client, closeFn, err := s.dialer.Dial(ctx, app.TargetNodeID)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: dial node %q: %v", ErrUnavailable, app.TargetNodeID, err)
	}
	if closeFn == nil {
		closeFn = func() error { return nil }
	}
	return client, closeFn, nil
}

func (s *Service) recordAudit(ctx context.Context, userID, action, resourceType, resourceID string, meta map[string]string) {
	if s.audit == nil {
		return
	}
	email := ""
	if p, ok := httpkit.PrincipalFromContext(ctx); ok && p.UserID == userID {
		email = p.Email
	}
	_ = s.audit.RecordAudit(ctx, AuditEvent{
		ActorUserID:  userID,
		ActorEmail:   email,
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Metadata:     meta,
	})
}

func mapAgentError(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	switch st.Code() {
	case codes.InvalidArgument:
		return fmt.Errorf("%w: %s", ErrInvalidInput, st.Message())
	case codes.NotFound:
		return fmt.Errorf("%w: %s", ErrNotFound, st.Message())
	case codes.AlreadyExists, codes.FailedPrecondition:
		return fmt.Errorf("%w: %s", ErrConflict, st.Message())
	case codes.PermissionDenied:
		return fmt.Errorf("%w: %s", ErrForbidden, st.Message())
	case codes.Unavailable, codes.DeadlineExceeded, codes.Unimplemented:
		return fmt.Errorf("%w: %s", ErrUnavailable, st.Message())
	default:
		return err
	}
}

func (s *Service) syncAccountToNode(ctx context.Context, app AppInfo, rec AccessAccountRecord) error {
	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return err
	}
	defer func() { _ = closeFn() }()

	_, err = client.SyncAccessAccount(ctx, &agentv1.SyncAccessAccountRequest{
		AppId:               app.AppID,
		AccountId:           rec.Account.ID,
		Username:            rec.Account.Username,
		Protocol:            rec.Account.Protocol.ToProto(),
		HomeSubpath:         rec.Account.HomeSubpath,
		ReadOnly:            rec.Account.ReadOnly,
		PasswordHash:        rec.PasswordHash,
		IpAllowlist:         rec.Account.IPAllowlist,
		QuotaMb:             int32(rec.Account.QuotaMB),
		Enabled:             rec.Account.Status == StatusActive,
		PasswordAuthEnabled: rec.PasswordHash != "",
		ShortId:             app.ShortID,
	})
	return mapAgentError(err)
}

func (s *Service) deleteAccountOnNode(ctx context.Context, app AppInfo, acct AccessAccount) error {
	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return err
	}
	defer func() { _ = closeFn() }()

	_, err = client.DeleteAccessAccount(ctx, &agentv1.DeleteAccessAccountRequest{
		AppId:     app.AppID,
		AccountId: acct.ID,
		Username:  acct.Username,
		Protocol:  acct.Protocol.ToProto(),
	})
	return mapAgentError(err)
}

func (s *Service) syncSSHKeysToNode(ctx context.Context, app AppInfo, acct AccessAccount, keys []SSHKey) error {
	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return err
	}
	defer func() { _ = closeFn() }()

	pbKeys := make([]*agentv1.SSHAuthorizedKey, 0, len(keys))
	for _, k := range keys {
		pbKeys = append(pbKeys, &agentv1.SSHAuthorizedKey{
			Id:                k.ID,
			Label:             k.Label,
			PublicKey:         k.PublicKey,
			FingerprintSha256: k.FingerprintSHA256,
			KeyType:           k.KeyType,
		})
	}

	_, err = client.SyncSSHKeys(ctx, &agentv1.SyncSSHKeysRequest{
		AppId:     app.AppID,
		AccountId: acct.ID,
		Username:  acct.Username,
		Keys:      pbKeys,
	})
	return mapAgentError(err)
}

// ListAccounts returns immutable public account metadata for appID using two-tier
// caching (access:accounts:v1:{appId}, tag access:app:{appId}, L1 15s / L2 5m).
// Password hashes are NEVER cached or returned.
func (s *Service) ListAccounts(ctx context.Context, userID, appID string) ([]AccessAccount, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermAccessRead)
	if err != nil {
		return nil, err
	}
	if s.store == nil {
		return nil, ErrUnavailable
	}

	if s.cache != nil {
		snap, _, err := s.cache.GetOrLoadAccounts(ctx, CacheKeyAccounts(app.AppID), app.AppID, func(ctx context.Context) (AccountsSnapshot, bool, error) {
			list, loadErr := s.store.ListAccountsByApp(ctx, app.AppID)
			if loadErr != nil {
				return AccountsSnapshot{}, false, loadErr
			}
			return NewAccountsSnapshot(app.AppID, list), true, nil
		})
		if err != nil {
			return nil, err
		}
		return snap.Accounts(), nil
	}

	list, err := s.store.ListAccountsByApp(ctx, app.AppID)
	if err != nil {
		return nil, err
	}
	return NewAccountsSnapshot(app.AppID, list).Accounts(), nil
}

// CreateAccount hashes any provided password with bcrypt, persists the account inside a tx,
// syncs to node-agent via SyncAccessAccount, evicts cache strictly post-commit, and writes an audit log.
func (s *Service) CreateAccount(ctx context.Context, userID, appID string, req CreateAccountRequest) (AccessAccount, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermAccessWrite)
	if err != nil {
		return AccessAccount{}, err
	}
	if s.store == nil {
		return AccessAccount{}, ErrUnavailable
	}

	username := strings.TrimSpace(req.Username)
	if err := validateUsername(username); err != nil {
		return AccessAccount{}, err
	}
	proto := req.Protocol
	if proto == "" {
		proto = ProtocolSFTP
	}
	if !proto.Valid() {
		return AccessAccount{}, fmt.Errorf("%w: invalid protocol %q", ErrInvalidInput, req.Protocol)
	}
	homeSubpath, err := validateHomeSubpath(req.HomeSubpath)
	if err != nil {
		return AccessAccount{}, err
	}
	ipAllowlist, err := validateIPAllowlist(req.IPAllowlist)
	if err != nil {
		return AccessAccount{}, err
	}
	if req.QuotaMB < 0 {
		return AccessAccount{}, fmt.Errorf("%w: quota_mb must be non-negative", ErrInvalidInput)
	}

	passwordHash := ""
	if req.Password != "" {
		if err := validatePassword(req.Password); err != nil {
			return AccessAccount{}, err
		}
		hashed, hashErr := bcrypt.GenerateFromPassword([]byte(req.Password), s.bcryptCost)
		if hashErr != nil {
			return AccessAccount{}, fmt.Errorf("access: hash password: %w", hashErr)
		}
		passwordHash = string(hashed)
	} else if proto == ProtocolFTPS || proto == ProtocolSFTPFTPS {
		return AccessAccount{}, fmt.Errorf("%w: password is required for FTPS accounts", ErrInvalidInput)
	}

	var expiresAt *time.Time
	if req.ExpiresAt != nil {
		t := req.ExpiresAt.UTC()
		expiresAt = &t
	}

	now := time.Now().UTC()
	rec := AccessAccountRecord{
		Account: AccessAccount{
			ID:          newID("acc"),
			AppID:       app.AppID,
			Username:    username,
			Protocol:    proto,
			HomeSubpath: homeSubpath,
			ReadOnly:    req.ReadOnly,
			HasPassword: passwordHash != "",
			IPAllowlist: ipAllowlist,
			QuotaMB:     req.QuotaMB,
			Status:      StatusActive,
			ExpiresAt:   expiresAt,
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		PasswordHash: passwordHash,
	}

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.CreateAccount(ctx, rec); err != nil {
			return err
		}
		if err := s.syncAccountToNode(ctx, app, rec); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyAccounts(app.AppID)}, []string{CacheTagApp(app.AppID)})
		return nil
	})
	if err != nil {
		return AccessAccount{}, err
	}

	s.recordAudit(ctx, userID, "access.account.create", "access_account", rec.Account.ID, map[string]string{
		"app_id":   app.AppID,
		"username": rec.Account.Username,
		"protocol": string(rec.Account.Protocol),
	})
	return rec.Account.Clone(), nil
}

// UpdateAccount applies partial metadata updates transactionally, syncs to node-agent,
// evicts cache post-commit, and records an audit event.
func (s *Service) UpdateAccount(ctx context.Context, userID, appID, accountID string, req UpdateAccountRequest) (AccessAccount, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermAccessWrite)
	if err != nil {
		return AccessAccount{}, err
	}
	if s.store == nil {
		return AccessAccount{}, ErrUnavailable
	}
	if strings.TrimSpace(accountID) == "" {
		return AccessAccount{}, fmt.Errorf("%w: account_id is required", ErrInvalidInput)
	}

	existing, err := s.store.GetAccount(ctx, accountID)
	if err != nil {
		return AccessAccount{}, err
	}
	// Fail-closed cross-app check: never leak accounts belonging to a different app.
	if existing.Account.AppID != app.AppID {
		return AccessAccount{}, ErrNotFound
	}

	updated := existing.Clone()
	if req.Protocol != nil {
		if !req.Protocol.Valid() {
			return AccessAccount{}, fmt.Errorf("%w: invalid protocol %q", ErrInvalidInput, *req.Protocol)
		}
		if (*req.Protocol == ProtocolFTPS || *req.Protocol == ProtocolSFTPFTPS) && updated.PasswordHash == "" {
			return AccessAccount{}, fmt.Errorf("%w: FTPS protocol requires a password; rotate password first", ErrInvalidInput)
		}
		updated.Account.Protocol = *req.Protocol
	}
	if req.HomeSubpath != nil {
		sub, subErr := validateHomeSubpath(*req.HomeSubpath)
		if subErr != nil {
			return AccessAccount{}, subErr
		}
		updated.Account.HomeSubpath = sub
	}
	if req.ReadOnly != nil {
		updated.Account.ReadOnly = *req.ReadOnly
	}
	if req.IPAllowlist != nil {
		cidrs, cidrErr := validateIPAllowlist(*req.IPAllowlist)
		if cidrErr != nil {
			return AccessAccount{}, cidrErr
		}
		updated.Account.IPAllowlist = cidrs
	}
	if req.QuotaMB != nil {
		if *req.QuotaMB < 0 {
			return AccessAccount{}, fmt.Errorf("%w: quota_mb must be non-negative", ErrInvalidInput)
		}
		updated.Account.QuotaMB = *req.QuotaMB
	}
	if req.Status != nil {
		if !req.Status.Valid() {
			return AccessAccount{}, fmt.Errorf("%w: invalid status %q", ErrInvalidInput, *req.Status)
		}
		updated.Account.Status = *req.Status
	}
	if req.ClearExpiry {
		updated.Account.ExpiresAt = nil
	} else if req.ExpiresAt != nil {
		t := req.ExpiresAt.UTC()
		updated.Account.ExpiresAt = &t
	}
	updated.Account.UpdatedAt = time.Now().UTC()

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.UpdateAccount(ctx, updated); err != nil {
			return err
		}
		if err := s.syncAccountToNode(ctx, app, updated); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyAccounts(app.AppID)}, []string{CacheTagApp(app.AppID)})
		return nil
	})
	if err != nil {
		return AccessAccount{}, err
	}

	s.recordAudit(ctx, userID, "access.account.update", "access_account", updated.Account.ID, map[string]string{
		"app_id":   app.AppID,
		"username": updated.Account.Username,
		"status":   string(updated.Account.Status),
	})
	return updated.Account.Clone(), nil
}

// DeleteAccount removes an access account (cascading SSH keys), calls node-agent DeleteAccessAccount,
// evicts cache post-commit, and records an audit event.
func (s *Service) DeleteAccount(ctx context.Context, userID, appID, accountID string) error {
	app, err := s.authorizeApp(ctx, userID, appID, PermAccessWrite)
	if err != nil {
		return err
	}
	if s.store == nil {
		return ErrUnavailable
	}
	if strings.TrimSpace(accountID) == "" {
		return fmt.Errorf("%w: account_id is required", ErrInvalidInput)
	}

	existing, err := s.store.GetAccount(ctx, accountID)
	if err != nil {
		return err
	}
	if existing.Account.AppID != app.AppID {
		return ErrNotFound
	}

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.DeleteAccount(ctx, accountID); err != nil {
			return err
		}
		if err := s.deleteAccountOnNode(ctx, app, existing.Account); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyAccounts(app.AppID)}, []string{CacheTagApp(app.AppID)})
		return nil
	})
	if err != nil {
		return err
	}

	s.recordAudit(ctx, userID, "access.account.delete", "access_account", existing.Account.ID, map[string]string{
		"app_id":   app.AppID,
		"username": existing.Account.Username,
	})
	return nil
}

// RotatePassword generates (or validates a caller-provided) new password, bcrypt-hashes it,
// persists and syncs to node-agent inside a transaction, evicts cache post-commit, records
// an audit event, and returns the plaintext password ONCE (never stored or cached).
func (s *Service) RotatePassword(ctx context.Context, userID, appID, accountID string, req RotatePasswordRequest) (RotatePasswordResponse, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermAccessWrite)
	if err != nil {
		return RotatePasswordResponse{}, err
	}
	if s.store == nil {
		return RotatePasswordResponse{}, ErrUnavailable
	}
	if strings.TrimSpace(accountID) == "" {
		return RotatePasswordResponse{}, fmt.Errorf("%w: account_id is required", ErrInvalidInput)
	}

	existing, err := s.store.GetAccount(ctx, accountID)
	if err != nil {
		return RotatePasswordResponse{}, err
	}
	if existing.Account.AppID != app.AppID {
		return RotatePasswordResponse{}, ErrNotFound
	}

	plaintext := req.Password
	if plaintext == "" {
		plaintext, err = generateRandomPassword(GeneratedPasswordLen)
		if err != nil {
			return RotatePasswordResponse{}, err
		}
	} else if err := validatePassword(plaintext); err != nil {
		return RotatePasswordResponse{}, err
	}

	hashed, err := bcrypt.GenerateFromPassword([]byte(plaintext), s.bcryptCost)
	if err != nil {
		return RotatePasswordResponse{}, fmt.Errorf("access: hash rotated password: %w", err)
	}

	now := time.Now().UTC()
	updated := existing.Clone()
	updated.PasswordHash = string(hashed)
	updated.Account.HasPassword = true
	updated.Account.UpdatedAt = now

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.UpdateAccount(ctx, updated); err != nil {
			return err
		}
		if err := s.syncAccountToNode(ctx, app, updated); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyAccounts(app.AppID)}, []string{CacheTagApp(app.AppID)})
		return nil
	})
	if err != nil {
		return RotatePasswordResponse{}, err
	}

	s.recordAudit(ctx, userID, "access.account.rotate_password", "access_account", updated.Account.ID, map[string]string{
		"app_id":   app.AppID,
		"username": updated.Account.Username,
	})

	return RotatePasswordResponse{
		AccountID: updated.Account.ID,
		Username:  updated.Account.Username,
		Password:  plaintext,
		RotatedAt: now,
	}, nil
}

// GetFileZillaProfile generates a FileZilla Site Manager XML profile with zero password embedded.
func (s *Service) GetFileZillaProfile(ctx context.Context, userID, appID, accountID string) ([]byte, string, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermAccessRead)
	if err != nil {
		return nil, "", err
	}
	if s.store == nil {
		return nil, "", ErrUnavailable
	}
	if strings.TrimSpace(accountID) == "" {
		return nil, "", fmt.Errorf("%w: account_id is required", ErrInvalidInput)
	}

	rec, err := s.store.GetAccount(ctx, accountID)
	if err != nil {
		return nil, "", err
	}
	if rec.Account.AppID != app.AppID {
		return nil, "", ErrNotFound
	}

	host := resolveConnectHost(app)
	xmlBytes, err := RenderFileZillaXML(host, rec.Account)
	if err != nil {
		return nil, "", err
	}
	filename := fmt.Sprintf("filezilla-%s.xml", rec.Account.Username)
	return xmlBytes, filename, nil
}

func resolveConnectHost(app AppInfo) string {
	for _, candidate := range []string{app.NodeHost, app.PrimaryDomain} {
		c := strings.TrimSpace(candidate)
		if c == "" {
			continue
		}
		if h, _, err := net.SplitHostPort(c); err == nil && h != "" {
			return h
		}
		if !strings.HasPrefix(c, "unix://") {
			return c
		}
	}
	return "localhost"
}

// ListSSHKeys returns all SSH public keys for an application (optionally filtered by accountID).
func (s *Service) ListSSHKeys(ctx context.Context, userID, appID, accountID string) ([]SSHKey, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermAccessRead)
	if err != nil {
		return nil, err
	}
	if s.store == nil {
		return nil, ErrUnavailable
	}

	if acctID := strings.TrimSpace(accountID); acctID != "" {
		acct, err := s.store.GetAccount(ctx, acctID)
		if err != nil {
			return nil, err
		}
		if acct.Account.AppID != app.AppID {
			return nil, ErrNotFound
		}
		keys, err := s.store.ListSSHKeysByAccount(ctx, acctID)
		if err != nil {
			return nil, err
		}
		if keys == nil {
			keys = []SSHKey{}
		}
		return keys, nil
	}

	keys, err := s.store.ListSSHKeysByApp(ctx, app.AppID)
	if err != nil {
		return nil, err
	}
	if keys == nil {
		keys = []SSHKey{}
	}
	return keys, nil
}

// AddSSHKey validates an SSH public key, persists it, syncs authorized_keys via node-agent,
// and records an audit event.
func (s *Service) AddSSHKey(ctx context.Context, userID, appID string, req AddSSHKeyRequest) (SSHKey, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermAccessWrite)
	if err != nil {
		return SSHKey{}, err
	}
	if s.store == nil {
		return SSHKey{}, ErrUnavailable
	}

	accountID := strings.TrimSpace(req.AccountID)
	if accountID == "" {
		return SSHKey{}, fmt.Errorf("%w: account_id is required", ErrInvalidInput)
	}
	label := strings.TrimSpace(req.Label)
	if len(label) > maxSSHKeyLabelLen || containsControlChar(label) {
		return SSHKey{}, fmt.Errorf("%w: invalid ssh key label", ErrInvalidInput)
	}

	parsed, err := parseAndValidateSSHPublicKey(req.PublicKey)
	if err != nil {
		return SSHKey{}, err
	}

	acctRec, err := s.store.GetAccount(ctx, accountID)
	if err != nil {
		return SSHKey{}, err
	}
	if acctRec.Account.AppID != app.AppID {
		return SSHKey{}, ErrNotFound
	}

	key := SSHKey{
		ID:                newID("sshk"),
		AccountID:         acctRec.Account.ID,
		AppID:             app.AppID,
		Label:             label,
		PublicKey:         parsed.PublicKey,
		FingerprintSHA256: parsed.FingerprintSHA256,
		KeyType:           parsed.KeyType,
		CreatedAt:         time.Now().UTC(),
	}

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, _ TxContext) error {
		if err := s.store.CreateSSHKey(ctx, key); err != nil {
			return err
		}
		allKeys, err := s.store.ListSSHKeysByAccount(ctx, acctRec.Account.ID)
		if err != nil {
			return err
		}
		return s.syncSSHKeysToNode(ctx, app, acctRec.Account, allKeys)
	})
	if err != nil {
		return SSHKey{}, err
	}

	s.recordAudit(ctx, userID, "access.ssh_key.add", "access_ssh_key", key.ID, map[string]string{
		"app_id":      app.AppID,
		"account_id":  acctRec.Account.ID,
		"fingerprint": key.FingerprintSHA256,
		"key_type":    key.KeyType,
	})
	return key.Clone(), nil
}

// DeleteSSHKey removes an SSH public key, re-syncs authorized_keys to node-agent, and records an audit event.
func (s *Service) DeleteSSHKey(ctx context.Context, userID, appID, keyID string) error {
	app, err := s.authorizeApp(ctx, userID, appID, PermAccessWrite)
	if err != nil {
		return err
	}
	if s.store == nil {
		return ErrUnavailable
	}
	if strings.TrimSpace(keyID) == "" {
		return fmt.Errorf("%w: key_id is required", ErrInvalidInput)
	}

	existing, err := s.store.GetSSHKey(ctx, keyID)
	if err != nil {
		return err
	}
	if existing.AppID != app.AppID {
		return ErrNotFound
	}
	acctRec, err := s.store.GetAccount(ctx, existing.AccountID)
	if err != nil {
		return err
	}

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, _ TxContext) error {
		if err := s.store.DeleteSSHKey(ctx, keyID); err != nil {
			return err
		}
		remaining, err := s.store.ListSSHKeysByAccount(ctx, acctRec.Account.ID)
		if err != nil {
			return err
		}
		return s.syncSSHKeysToNode(ctx, app, acctRec.Account, remaining)
	})
	if err != nil {
		return err
	}

	s.recordAudit(ctx, userID, "access.ssh_key.delete", "access_ssh_key", existing.ID, map[string]string{
		"app_id":      app.AppID,
		"account_id":  existing.AccountID,
		"fingerprint": existing.FingerprintSHA256,
	})
	return nil
}

// ListActiveSessions fetches live uncached active sessions directly from node-agent.
func (s *Service) ListActiveSessions(ctx context.Context, userID, appID, username string) ([]ActiveSession, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermAccessRead)
	if err != nil {
		return nil, err
	}
	trimmedUser := strings.TrimSpace(username)
	if trimmedUser != "" {
		if err := validateUsername(trimmedUser); err != nil {
			return nil, err
		}
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.ListActiveAccessSessions(ctx, &agentv1.ListActiveAccessSessionsRequest{
		AppId:    app.AppID,
		Username: trimmedUser,
	})
	if err != nil {
		return nil, mapAgentError(err)
	}

	sessions := make([]ActiveSession, 0, len(resp.GetSessions()))
	for _, sItem := range resp.GetSessions() {
		var connectedSince time.Time
		if sItem.GetConnectedSinceUnixMs() > 0 {
			connectedSince = time.UnixMilli(sItem.GetConnectedSinceUnixMs()).UTC()
		}
		sessions = append(sessions, ActiveSession{
			SessionID:       sItem.GetSessionId(),
			Username:        sItem.GetUsername(),
			Protocol:        ProtocolFromProto(sItem.GetProtocol()),
			RemoteIP:        sItem.GetRemoteIp(),
			PID:             sItem.GetPid(),
			ConnectedSince:  connectedSince,
			CurrentActivity: sItem.GetCurrentActivity(),
		})
	}
	return sessions, nil
}

// KickSession terminates an active SFTP/SSH/FTPS session by PID on node-agent and writes an audit event.
func (s *Service) KickSession(ctx context.Context, userID, appID string, pid int32, req KickSessionRequest) (KickSessionResult, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermAccessWrite)
	if err != nil {
		return KickSessionResult{}, err
	}
	if pid <= 1 {
		return KickSessionResult{}, fmt.Errorf("%w: pid must be greater than 1", ErrInvalidInput)
	}
	if req.Protocol != "" && !req.Protocol.Valid() {
		return KickSessionResult{}, fmt.Errorf("%w: invalid protocol %q", ErrInvalidInput, req.Protocol)
	}
	if trimmedUser := strings.TrimSpace(req.Username); trimmedUser != "" {
		if err := validateUsername(trimmedUser); err != nil {
			return KickSessionResult{}, err
		}
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return KickSessionResult{}, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.KickAccessSession(ctx, &agentv1.KickAccessSessionRequest{
		AppId:     app.AppID,
		SessionId: strings.TrimSpace(req.SessionID),
		Username:  strings.TrimSpace(req.Username),
		Pid:       pid,
		Protocol:  req.Protocol.ToProto(),
	})
	if err != nil {
		return KickSessionResult{}, mapAgentError(err)
	}

	s.recordAudit(ctx, userID, "access.session.kick", "access_session", app.AppID, map[string]string{
		"app_id":     app.AppID,
		"pid":        strconv.FormatInt(int64(pid), 10),
		"username":   strings.TrimSpace(req.Username),
		"terminated": strconv.FormatBool(resp.GetTerminated()),
	})

	return KickSessionResult{
		PID:        pid,
		Terminated: resp.GetTerminated(),
		Message:    resp.GetMessage(),
	}, nil
}

// OpenTerminal authorizes interactive shell access (fail-closed 4-scope IDOR + PermAccessWrite),
// opens the bidirectional OpenTerminalStream RPC to node-agent, sends the initial TerminalInit frame,
// and records an audit event. Caller MUST close TerminalSession.CloseConn when finished.
func (s *Service) OpenTerminal(ctx context.Context, userID, appID string, opts TerminalInitOptions) (*TerminalSession, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermAccessWrite)
	if err != nil {
		return nil, err
	}

	cols := opts.Cols
	if cols == 0 {
		cols = DefaultTerminalCols
	}
	rows := opts.Rows
	if rows == 0 {
		rows = DefaultTerminalRows
	}
	if cols > MaxTerminalDim || rows > MaxTerminalDim {
		return nil, fmt.Errorf("%w: terminal dimensions %dx%d exceed maximum %dx%d", ErrInvalidInput, cols, rows, MaxTerminalDim, MaxTerminalDim)
	}

	defaultUser := ""
	if shortID := strings.TrimSpace(app.ShortID); shortID != "" {
		defaultUser = "app_" + shortID
	}
	username := strings.TrimSpace(opts.Username)
	if username == "" {
		username = defaultUser
	} else {
		if err := validateUsername(username); err != nil {
			return nil, err
		}
		// Confine terminal username strictly to this app's own system user or an active account owned by this app.
		if username != defaultUser {
			allowedUser := false
			if s.store != nil {
				accts, listErr := s.store.ListAccountsByApp(ctx, app.AppID)
				if listErr != nil {
					return nil, listErr
				}
				for _, a := range accts {
					if a.Username == username && a.Status == StatusActive {
						allowedUser = true
						break
					}
				}
			}
			if !allowedUser {
				return nil, fmt.Errorf("%w: username %q is not authorized for this application", ErrInvalidInput, username)
			}
		}
	}

	workingDir := strings.TrimSpace(opts.WorkingDir)
	if workingDir != "" {
		if strings.HasPrefix(workingDir, "/") {
			return nil, fmt.Errorf("%w: working_dir must be a relative path inside the application root", ErrInvalidInput)
		}
		cleanWD, wdErr := validateHomeSubpath(workingDir)
		if wdErr != nil {
			return nil, fmt.Errorf("%w: invalid working_dir: %v", ErrInvalidInput, wdErr)
		}
		workingDir = cleanWD
	}

	idleTimeout := opts.IdleTimeoutSeconds
	if idleTimeout <= 0 {
		idleTimeout = DefaultIdleTimeout
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return nil, err
	}

	stream, err := client.OpenTerminalStream(ctx)
	if err != nil {
		_ = closeFn()
		return nil, mapAgentError(err)
	}

	initReq := &agentv1.TerminalInput{
		Payload: &agentv1.TerminalInput_Init{
			Init: &agentv1.TerminalInit{
				AppId:              app.AppID,
				Username:           username,
				WorkingDir:         workingDir,
				Cols:               cols,
				Rows:               rows,
				IdleTimeoutSeconds: idleTimeout,
			},
		},
	}
	if err := stream.Send(initReq); err != nil {
		_ = stream.CloseSend()
		_ = closeFn()
		return nil, mapAgentError(err)
	}

	s.recordAudit(ctx, userID, "access.terminal.open", "app_terminal", app.AppID, map[string]string{
		"app_id":   app.AppID,
		"node_id":  app.TargetNodeID,
		"username": username,
		"cols":     strconv.FormatUint(uint64(cols), 10),
		"rows":     strconv.FormatUint(uint64(rows), 10),
	})

	return &TerminalSession{
		AppID:     app.AppID,
		NodeID:    app.TargetNodeID,
		Username:  username,
		Stream:    stream,
		CloseConn: closeFn,
	}, nil
}
