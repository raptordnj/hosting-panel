package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	platformcrypto "github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

const (
	defaultSessionTTL    = 24 * time.Hour
	defaultAuditLimit    = 50
	maxAuditLimit        = 500
	randomTokenBytes     = 32
	apiTokenPrefixString = "hp_"
)

var (
	usernamePattern   = regexp.MustCompile(`^[a-z][a-z0-9]{2,15}$`)
	reservedUsernames = map[string]struct{}{
		"root":          {},
		"admin":         {},
		"daemon":        {},
		"bin":           {},
		"sys":           {},
		"sync":          {},
		"www-data":      {},
		"nginx":         {},
		"postgres":      {},
		"mysql":         {},
		"mariadb":       {},
		"valkey":        {},
		"redis":         {},
		"docker":        {},
		"ubuntu":        {},
		"debian":        {},
		"hosting-panel": {},
		"hoist":         {},
		"nobody":        {},
		"sshd":          {},
		"mail":          {},
		"ftp":           {},
		"test":          {},
	}
)

// ValidateUsername normalizes and validates a hosting/identity username against
// POSIX-safe format and reserved OS/panel account names.
func ValidateUsername(raw string) (string, error) {
	u := strings.ToLower(strings.TrimSpace(raw))
	if !usernamePattern.MatchString(u) {
		return "", fmt.Errorf("%w: invalid username %q", ErrInvalidInput, raw)
	}
	if _, reserved := reservedUsernames[u]; reserved {
		return "", fmt.Errorf("%w: username %q is reserved", ErrInvalidInput, u)
	}
	return u, nil
}

// Service defines the public contract of the identity module.
type Service interface {
	CreateUser(ctx context.Context, input CreateUserInput) (User, error)
	UpdateUserPassword(ctx context.Context, userID, newPassword string) error
	AuthenticatePassword(ctx context.Context, email, password string) (User, error)
	AuthenticateIdentifier(ctx context.Context, identifier, password string) (User, error)

	CreateSession(ctx context.Context, input CreateSessionInput) (CreatedSession, error)
	CreateImpersonationSession(ctx context.Context, input CreateImpersonationSessionInput) (CreatedSession, error)
	ValidateSession(ctx context.Context, rawToken string) (ValidatedSession, error)
	RevokeSession(ctx context.Context, sessionID string) error
	RevokeUserSessions(ctx context.Context, userID string) error

	CreateAPIToken(ctx context.Context, input CreateAPITokenInput) (CreatedAPIToken, error)
	ValidateAPIToken(ctx context.Context, rawToken string) (ValidatedAPIToken, error)
	RevokeAPIToken(ctx context.Context, tokenID string) error
	RevokeUserAPIToken(ctx context.Context, userID, tokenID string) error
	ListAPITokens(ctx context.Context, userID string) ([]APIToken, error)

	RecordAudit(ctx context.Context, input RecordAuditInput) (AuditLog, error)
	ListAuditLogs(ctx context.Context, filter AuditLogFilter) ([]AuditLog, error)
}

// ServiceOption configures a Service instance.
type ServiceOption func(*service)

// WithClock overrides the time source used for timestamps and expiration checks.
func WithClock(fn func() time.Time) ServiceOption {
	return func(s *service) {
		if fn != nil {
			s.now = fn
		}
	}
}

// WithSessionTTL overrides the default session lifetime.
func WithSessionTTL(ttl time.Duration) ServiceOption {
	return func(s *service) {
		if ttl > 0 {
			s.sessionTTL = ttl
		}
	}
}

type service struct {
	repo       Repository
	now        func() time.Time
	sessionTTL time.Duration
}

// NewService constructs an identity Service backed by repo.
func NewService(repo Repository, opts ...ServiceOption) Service {
	if repo == nil {
		panic("identity: nil repository")
	}
	s := &service{
		repo:       repo,
		now:        func() time.Time { return time.Now().UTC() },
		sessionTTL: defaultSessionTTL,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// HashToken computes the hex-encoded SHA-256 digest of a raw session or API token.
func HashToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

func (s *service) CreateUser(ctx context.Context, input CreateUserInput) (User, error) {
	email, err := validateEmail(input.Email)
	if err != nil {
		return User{}, err
	}
	if input.Password == "" {
		return User{}, fmt.Errorf("%w: password is required", ErrInvalidInput)
	}

	persona := input.Persona
	if persona == "" {
		persona = PersonaZoneUser
	}
	if !persona.IsValid() {
		return User{}, fmt.Errorf("%w: invalid persona %q", ErrInvalidInput, persona)
	}

	var username string
	if strings.TrimSpace(input.Username) != "" {
		username, err = ValidateUsername(input.Username)
		if err != nil {
			return User{}, err
		}
	} else if persona == PersonaEndUser || persona == PersonaReseller {
		return User{}, fmt.Errorf("%w: username is required for persona %s", ErrInvalidInput, persona)
	}

	var ownerResellerID *string
	if input.OwnerResellerID != nil {
		trimmed := strings.TrimSpace(*input.OwnerResellerID)
		if trimmed != "" {
			ownerResellerID = &trimmed
		}
	}

	hash, err := platformcrypto.HashPassword(input.Password)
	if err != nil {
		return User{}, fmt.Errorf("identity: hash password: %w", err)
	}

	id, err := newUUID()
	if err != nil {
		return User{}, fmt.Errorf("identity: generate user id: %w", err)
	}

	now := s.now().UTC()
	user := User{
		ID:              id,
		Email:           email,
		Username:        username,
		Persona:         persona,
		OwnerResellerID: ownerResellerID,
		DisplayName:     strings.TrimSpace(input.DisplayName),
		PasswordHash:    hash,
		Status:          UserStatusActive,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := s.repo.CreateUser(ctx, user); err != nil {
		return User{}, err
	}
	return user.Clone(), nil
}

func (s *service) UpdateUserPassword(ctx context.Context, userID, newPassword string) error {
	uid := strings.TrimSpace(userID)
	if uid == "" || len(newPassword) < 8 || len(newPassword) > 256 {
		return fmt.Errorf("%w: user_id and password (8-256 chars) are required", ErrInvalidInput)
	}
	ext, ok := s.repo.(PasswordStoreExt)
	if !ok {
		return fmt.Errorf("%w: repository does not support password updates", ErrForbidden)
	}
	if _, err := s.repo.GetUserByID(ctx, uid); err != nil {
		return err
	}
	hash, err := platformcrypto.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("identity: hash password: %w", err)
	}
	now := s.now().UTC()
	if err := ext.UpdateUserPasswordHash(ctx, uid, hash, now); err != nil {
		return err
	}
	return s.repo.RevokeUserSessions(ctx, uid, now)
}

func (s *service) AuthenticatePassword(ctx context.Context, email, password string) (User, error) {
	normalized, err := validateEmail(email)
	if err != nil || password == "" {
		return User{}, ErrInvalidCredentials
	}
	return s.AuthenticateIdentifier(ctx, normalized, password)
}

func (s *service) AuthenticateIdentifier(ctx context.Context, identifier, password string) (User, error) {
	id := strings.ToLower(strings.TrimSpace(identifier))
	if id == "" || password == "" {
		return User{}, ErrInvalidCredentials
	}

	var (
		user User
		err  error
	)
	if strings.Contains(id, "@") {
		normalizedEmail, verr := validateEmail(id)
		if verr != nil {
			return User{}, ErrInvalidCredentials
		}
		user, err = s.repo.GetUserByEmail(ctx, normalizedEmail)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return User{}, ErrInvalidCredentials
			}
			return User{}, err
		}
		// End users MUST authenticate strictly by username (cPanel login semantics).
		if user.Persona == PersonaEndUser {
			return User{}, ErrInvalidCredentials
		}
	} else {
		user, err = s.repo.GetUserByUsername(ctx, id)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return User{}, ErrInvalidCredentials
			}
			return User{}, err
		}
	}

	if !user.IsActive() {
		return User{}, ErrInvalidCredentials
	}

	ok, err := platformcrypto.VerifyPassword(password, user.PasswordHash)
	if err != nil || !ok {
		return User{}, ErrInvalidCredentials
	}
	return user.Clone(), nil
}

func (s *service) CreateSession(ctx context.Context, input CreateSessionInput) (CreatedSession, error) {
	if strings.TrimSpace(input.UserID) == "" {
		return CreatedSession{}, fmt.Errorf("%w: user_id is required", ErrInvalidInput)
	}
	if input.TTL < 0 {
		return CreatedSession{}, fmt.Errorf("%w: ttl must not be negative", ErrInvalidInput)
	}

	user, err := s.repo.GetUserByID(ctx, input.UserID)
	if err != nil {
		return CreatedSession{}, err
	}
	if !user.IsActive() {
		return CreatedSession{}, ErrForbidden
	}

	ttl := input.TTL
	if ttl == 0 {
		ttl = s.sessionTTL
	}

	id, err := newUUID()
	if err != nil {
		return CreatedSession{}, fmt.Errorf("identity: generate session id: %w", err)
	}
	rawToken, err := generateRandomToken(randomTokenBytes)
	if err != nil {
		return CreatedSession{}, fmt.Errorf("identity: generate session token: %w", err)
	}
	csrfToken, err := generateRandomToken(randomTokenBytes)
	if err != nil {
		return CreatedSession{}, fmt.Errorf("identity: generate csrf token: %w", err)
	}

	now := s.now().UTC()
	sess := Session{
		ID:        id,
		UserID:    user.ID,
		TokenHash: HashToken(rawToken),
		CSRFToken: csrfToken,
		UserAgent: strings.TrimSpace(input.UserAgent),
		IPAddress: strings.TrimSpace(input.IPAddress),
		ExpiresAt: now.Add(ttl),
		CreatedAt: now,
	}
	if err := s.repo.CreateSession(ctx, sess); err != nil {
		return CreatedSession{}, err
	}
	return CreatedSession{
		Session:  sess.Clone(),
		RawToken: rawToken,
	}, nil
}

// CreateImpersonationSession creates a short-lived (capped at 30m), non-chainable,
// audited SSO impersonation session. Rejects nested impersonation and root_admin targets
// with ErrForbidden.
func (s *service) CreateImpersonationSession(ctx context.Context, input CreateImpersonationSessionInput) (CreatedSession, error) {
	now := s.now().UTC()
	if !input.CallerSession.IsActive(now) {
		return CreatedSession{}, ErrSessionInvalid
	}
	if input.CallerSession.ImpersonatorUserID != nil && strings.TrimSpace(*input.CallerSession.ImpersonatorUserID) != "" {
		return CreatedSession{}, fmt.Errorf("%w: nested impersonation is forbidden", ErrForbidden)
	}

	impersonatorID := strings.TrimSpace(input.ImpersonatorUserID)
	if impersonatorID == "" {
		impersonatorID = strings.TrimSpace(input.CallerSession.UserID)
	}
	if impersonatorID == "" {
		return CreatedSession{}, fmt.Errorf("%w: impersonator_user_id is required", ErrInvalidInput)
	}
	if input.CallerSession.UserID != "" && input.CallerSession.UserID != impersonatorID {
		return CreatedSession{}, fmt.Errorf("%w: caller session does not match impersonator", ErrForbidden)
	}

	targetUserID := strings.TrimSpace(input.TargetUserID)
	if targetUserID == "" {
		return CreatedSession{}, fmt.Errorf("%w: target_user_id is required", ErrInvalidInput)
	}
	if input.TTL < 0 {
		return CreatedSession{}, fmt.Errorf("%w: ttl must not be negative", ErrInvalidInput)
	}

	impersonator, err := s.repo.GetUserByID(ctx, impersonatorID)
	if err != nil {
		return CreatedSession{}, err
	}
	if !impersonator.IsActive() {
		return CreatedSession{}, ErrForbidden
	}

	target, err := s.repo.GetUserByID(ctx, targetUserID)
	if err != nil {
		return CreatedSession{}, err
	}
	if !target.IsActive() {
		return CreatedSession{}, ErrForbidden
	}
	if target.Persona == PersonaRootAdmin {
		return CreatedSession{}, fmt.Errorf("%w: root_admin accounts cannot be impersonated", ErrForbidden)
	}

	ttl := input.TTL
	if ttl == 0 || ttl > MaxImpersonationTTL {
		ttl = MaxImpersonationTTL
	}

	id, err := newUUID()
	if err != nil {
		return CreatedSession{}, fmt.Errorf("identity: generate session id: %w", err)
	}
	rawToken, err := generateRandomToken(randomTokenBytes)
	if err != nil {
		return CreatedSession{}, fmt.Errorf("identity: generate session token: %w", err)
	}
	csrfToken, err := generateRandomToken(randomTokenBytes)
	if err != nil {
		return CreatedSession{}, fmt.Errorf("identity: generate csrf token: %w", err)
	}

	var resID, acctID *string
	if input.ImpersonatedResellerID != nil {
		if v := strings.TrimSpace(*input.ImpersonatedResellerID); v != "" {
			resID = &v
		}
	}
	if input.ImpersonatedAccountID != nil {
		if v := strings.TrimSpace(*input.ImpersonatedAccountID); v != "" {
			acctID = &v
		}
	}

	now = s.now().UTC()
	impIDCopy := impersonator.ID
	sess := Session{
		ID:                     id,
		UserID:                 target.ID,
		TokenHash:              HashToken(rawToken),
		CSRFToken:              csrfToken,
		UserAgent:              strings.TrimSpace(input.UserAgent),
		IPAddress:              strings.TrimSpace(input.IPAddress),
		ImpersonatorUserID:     &impIDCopy,
		ImpersonatedResellerID: resID,
		ImpersonatedAccountID:  acctID,
		ExpiresAt:              now.Add(ttl),
		CreatedAt:              now,
	}
	if err := s.repo.CreateSession(ctx, sess); err != nil {
		return CreatedSession{}, err
	}
	return CreatedSession{
		Session:  sess.Clone(),
		RawToken: rawToken,
	}, nil
}

func (s *service) ValidateSession(ctx context.Context, rawToken string) (ValidatedSession, error) {
	if rawToken == "" {
		return ValidatedSession{}, ErrSessionInvalid
	}

	sess, err := s.repo.GetSessionByHash(ctx, HashToken(rawToken))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ValidatedSession{}, ErrSessionInvalid
		}
		return ValidatedSession{}, err
	}
	if !sess.IsActive(s.now().UTC()) {
		return ValidatedSession{}, ErrSessionInvalid
	}

	user, err := s.repo.GetUserByID(ctx, sess.UserID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ValidatedSession{}, ErrSessionInvalid
		}
		return ValidatedSession{}, err
	}
	if !user.IsActive() {
		return ValidatedSession{}, ErrSessionInvalid
	}

	if sess.ImpersonatorUserID != nil && strings.TrimSpace(*sess.ImpersonatorUserID) != "" {
		impersonator, err := s.repo.GetUserByID(ctx, *sess.ImpersonatorUserID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return ValidatedSession{}, ErrSessionInvalid
			}
			return ValidatedSession{}, err
		}
		if !impersonator.IsActive() {
			return ValidatedSession{}, ErrSessionInvalid
		}
	}

	clonedSess := sess.Clone()
	return ValidatedSession{
		Session:                clonedSess,
		User:                   user.Clone(),
		ImpersonatorUserID:     cloneStringPtr(clonedSess.ImpersonatorUserID),
		ImpersonatedResellerID: cloneStringPtr(clonedSess.ImpersonatedResellerID),
		ImpersonatedAccountID:  cloneStringPtr(clonedSess.ImpersonatedAccountID),
	}, nil
}

func (s *service) RevokeSession(ctx context.Context, sessionID string) error {
	if strings.TrimSpace(sessionID) == "" {
		return fmt.Errorf("%w: session_id is required", ErrInvalidInput)
	}
	return s.repo.RevokeSession(ctx, sessionID, s.now().UTC())
}

func (s *service) RevokeUserSessions(ctx context.Context, userID string) error {
	if strings.TrimSpace(userID) == "" {
		return fmt.Errorf("%w: user_id is required", ErrInvalidInput)
	}
	return s.repo.RevokeUserSessions(ctx, userID, s.now().UTC())
}

func (s *service) CreateAPIToken(ctx context.Context, input CreateAPITokenInput) (CreatedAPIToken, error) {
	if strings.TrimSpace(input.UserID) == "" {
		return CreatedAPIToken{}, fmt.Errorf("%w: user_id is required", ErrInvalidInput)
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		return CreatedAPIToken{}, fmt.Errorf("%w: token name is required", ErrInvalidInput)
	}
	if input.TTL < 0 {
		return CreatedAPIToken{}, fmt.Errorf("%w: ttl must not be negative", ErrInvalidInput)
	}
	scopes, err := normalizeScopes(input.Scopes)
	if err != nil {
		return CreatedAPIToken{}, err
	}

	user, err := s.repo.GetUserByID(ctx, input.UserID)
	if err != nil {
		return CreatedAPIToken{}, err
	}
	if !user.IsActive() {
		return CreatedAPIToken{}, ErrForbidden
	}

	id, err := newUUID()
	if err != nil {
		return CreatedAPIToken{}, fmt.Errorf("identity: generate api token id: %w", err)
	}
	secretPart, err := generateRandomToken(randomTokenBytes)
	if err != nil {
		return CreatedAPIToken{}, fmt.Errorf("identity: generate api token: %w", err)
	}
	rawToken := apiTokenPrefixString + secretPart

	now := s.now().UTC()
	var expiresAt *time.Time
	if input.TTL > 0 {
		exp := now.Add(input.TTL)
		expiresAt = &exp
	}

	prefixLen := len(apiTokenPrefixString) + 8
	if prefixLen > len(rawToken) {
		prefixLen = len(rawToken)
	}

	tok := APIToken{
		ID:        id,
		UserID:    user.ID,
		Name:      name,
		Prefix:    rawToken[:prefixLen],
		TokenHash: HashToken(rawToken),
		Scopes:    scopes,
		ExpiresAt: expiresAt,
		CreatedAt: now,
	}
	if err := s.repo.CreateAPIToken(ctx, tok); err != nil {
		return CreatedAPIToken{}, err
	}
	return CreatedAPIToken{
		Token:    tok.Clone(),
		RawToken: rawToken,
	}, nil
}

func (s *service) ValidateAPIToken(ctx context.Context, rawToken string) (ValidatedAPIToken, error) {
	if rawToken == "" {
		return ValidatedAPIToken{}, ErrTokenInvalid
	}

	tok, err := s.repo.GetAPITokenByHash(ctx, HashToken(rawToken))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ValidatedAPIToken{}, ErrTokenInvalid
		}
		return ValidatedAPIToken{}, err
	}
	if !tok.IsActive(s.now().UTC()) {
		return ValidatedAPIToken{}, ErrTokenInvalid
	}

	user, err := s.repo.GetUserByID(ctx, tok.UserID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ValidatedAPIToken{}, ErrTokenInvalid
		}
		return ValidatedAPIToken{}, err
	}
	if !user.IsActive() {
		return ValidatedAPIToken{}, ErrTokenInvalid
	}

	return ValidatedAPIToken{
		Token: tok.Clone(),
		User:  user.Clone(),
	}, nil
}

func (s *service) RevokeAPIToken(ctx context.Context, tokenID string) error {
	if strings.TrimSpace(tokenID) == "" {
		return fmt.Errorf("%w: token_id is required", ErrInvalidInput)
	}
	return s.repo.RevokeAPIToken(ctx, tokenID, s.now().UTC())
}

func (s *service) RevokeUserAPIToken(ctx context.Context, userID, tokenID string) error {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(tokenID) == "" {
		return fmt.Errorf("%w: user_id and token_id are required", ErrInvalidInput)
	}
	ext, ok := s.repo.(APITokenStoreExt)
	if !ok {
		return fmt.Errorf("%w: repository does not support token ownership verification", ErrForbidden)
	}
	tok, err := ext.GetAPITokenByID(ctx, tokenID)
	if err != nil {
		return err
	}
	if tok.UserID != userID {
		return ErrNotFound
	}
	return s.repo.RevokeAPIToken(ctx, tokenID, s.now().UTC())
}

func (s *service) ListAPITokens(ctx context.Context, userID string) ([]APIToken, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, fmt.Errorf("%w: user_id is required", ErrInvalidInput)
	}
	ext, ok := s.repo.(APITokenStoreExt)
	if !ok {
		return []APIToken{}, nil
	}
	tokens, err := ext.ListAPITokensByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	sort.Slice(tokens, func(i, j int) bool {
		if tokens[i].CreatedAt.Equal(tokens[j].CreatedAt) {
			return tokens[i].ID < tokens[j].ID
		}
		return tokens[i].CreatedAt.After(tokens[j].CreatedAt)
	})
	return tokens, nil
}

func (s *service) RecordAudit(ctx context.Context, input RecordAuditInput) (AuditLog, error) {
	action := strings.TrimSpace(input.Action)
	if action == "" {
		return AuditLog{}, fmt.Errorf("%w: action is required", ErrInvalidInput)
	}

	id, err := newUUID()
	if err != nil {
		return AuditLog{}, fmt.Errorf("identity: generate audit log id: %w", err)
	}

	entry := AuditLog{
		ID:                 id,
		ActorUserID:        strings.TrimSpace(input.ActorUserID),
		ActorEmail:         strings.TrimSpace(input.ActorEmail),
		ImpersonatorUserID: strings.TrimSpace(input.ImpersonatorUserID),
		ResellerID:         strings.TrimSpace(input.ResellerID),
		AccountID:          strings.TrimSpace(input.AccountID),
		Action:             action,
		ResourceType:       strings.TrimSpace(input.ResourceType),
		ResourceID:         strings.TrimSpace(input.ResourceID),
		IPAddress:          strings.TrimSpace(input.IPAddress),
		UserAgent:          strings.TrimSpace(input.UserAgent),
		Metadata:           cloneStringMap(input.Metadata),
		CreatedAt:          s.now().UTC(),
	}
	if err := s.repo.InsertAuditLog(ctx, entry); err != nil {
		return AuditLog{}, err
	}
	return entry.Clone(), nil
}

func (s *service) ListAuditLogs(ctx context.Context, filter AuditLogFilter) ([]AuditLog, error) {
	if filter.Offset < 0 {
		return nil, fmt.Errorf("%w: offset must not be negative", ErrInvalidInput)
	}
	if filter.Limit <= 0 {
		filter.Limit = defaultAuditLimit
	} else if filter.Limit > maxAuditLimit {
		filter.Limit = maxAuditLimit
	}
	return s.repo.ListAuditLogs(ctx, filter)
}

func validateEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	if email == "" || len(email) > 254 {
		return "", fmt.Errorf("%w: invalid email", ErrInvalidInput)
	}
	if strings.ContainsAny(email, " \t\r\n") {
		return "", fmt.Errorf("%w: invalid email", ErrInvalidInput)
	}
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") || !strings.Contains(domain, ".") {
		return "", fmt.Errorf("%w: invalid email", ErrInvalidInput)
	}
	return email, nil
}

func normalizeScopes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: at least one explicit scope is required", ErrInvalidInput)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n") {
			return nil, fmt.Errorf("%w: invalid scope %q", ErrInvalidInput, s)
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one explicit scope is required", ErrInvalidInput)
	}
	sort.Strings(out)
	return out, nil
}

func generateRandomToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
