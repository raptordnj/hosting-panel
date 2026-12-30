package databases

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

const (
	generatedPasswordLen = 32
	passwordAlphabet     = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
)

var (
	// Strict DB/user identifier validation matching host node-agent ops/databases.go.
	dbIdentRegexp = regexp.MustCompile(`^[a-z][a-z0-9_]{1,47}$`)
	envVarRegexp  = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,127}$`)
	sha256Regexp  = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
)

var reservedDBIdentifiers = map[string]struct{}{
	"postgres":           {},
	"template0":          {},
	"template1":          {},
	"mysql":              {},
	"mariadb":            {},
	"information_schema": {},
	"performance_schema": {},
	"sys":                {},
	"root":               {},
	"admin":              {},
	"public":             {},
}

// Dependencies wires all narrow consumer interfaces required by Service.
type Dependencies struct {
	Store      DBStore
	Authorizer Authorizer
	Apps       AppScopeLookup
	NodeAgent  NodeAgentPort
	Cache      DBCache
	TxRunner   TxRunner
	Encryptor  *crypto.Encryptor
	Now        func() time.Time
}

// Service implements real on-host PostgreSQL/MySQL/MariaDB database provisioning,
// password rotation, dump/restore delegation, encrypted DSN storage, 4-scope RBAC,
// and two-tier caching with post-commit eviction.
type Service struct {
	store     DBStore
	authz     Authorizer
	apps      AppScopeLookup
	nodeAgent NodeAgentPort
	cache     DBCache
	txRunner  TxRunner
	encryptor *crypto.Encryptor
	now       func() time.Time
}

// NewService constructs a databases Service.
func NewService(deps Dependencies) *Service {
	txRunner := deps.TxRunner
	if txRunner == nil {
		txRunner = directTxRunner{evictor: deps.Cache}
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		store:     deps.Store,
		authz:     deps.Authorizer,
		apps:      deps.Apps,
		nodeAgent: deps.NodeAgent,
		cache:     deps.Cache,
		txRunner:  txRunner,
		encryptor: deps.Encryptor,
		now:       nowFn,
	}
}

type directTxRunner struct {
	evictor DBCache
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

// ValidateIdentifier enforces `^[a-z][a-z0-9_]{1,47}$` and blocks reserved system identifiers.
func ValidateIdentifier(ident string) error {
	if !dbIdentRegexp.MatchString(ident) {
		return fmt.Errorf("%w: identifier %q must match ^[a-z][a-z0-9_]{1,47}$", ErrInvalidInput, ident)
	}
	if _, reserved := reservedDBIdentifiers[ident]; reserved {
		return fmt.Errorf("%w: identifier %q is reserved", ErrInvalidInput, ident)
	}
	return nil
}

func validateEnvVarName(name string) error {
	if !envVarRegexp.MatchString(name) {
		return fmt.Errorf("%w: invalid env_var_name %q", ErrInvalidInput, name)
	}
	return nil
}

func validateSafeAbsPath(p string) error {
	if strings.TrimSpace(p) == "" || strings.TrimSpace(p) != p {
		return fmt.Errorf("%w: path must not be empty or have surrounding whitespace", ErrInvalidInput)
	}
	if strings.ContainsAny(p, "\x00\n\r;\\") {
		return fmt.Errorf("%w: path contains forbidden characters", ErrInvalidInput)
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%w: path must be absolute", ErrInvalidInput)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: path must not contain traversal", ErrInvalidInput)
		}
	}
	if path.Clean(p) != p {
		return fmt.Errorf("%w: path must be clean", ErrInvalidInput)
	}
	return nil
}

const appDumpRootBase = "/var/lib/hosting-panel/dumps"

func validateAppDumpPath(appID, p string) error {
	if strings.TrimSpace(appID) == "" || strings.TrimSpace(appID) != appID ||
		appID == "." || appID == ".." ||
		strings.ContainsAny(appID, "/\\\x00\n\r; \t") || strings.Contains(appID, "..") {
		return fmt.Errorf("%w: unsafe app id for dump path", ErrInvalidInput)
	}
	if err := validateSafeAbsPath(p); err != nil {
		return err
	}
	prefix := appDumpRootBase + "/" + appID + "/"
	if !strings.HasPrefix(p, prefix) || len(p) <= len(prefix) {
		return fmt.Errorf("%w: path must be strictly within %s", ErrInvalidInput, prefix)
	}
	return nil
}

// GenerateStrongPassword creates a 32-character cryptographically random URL-safe password (~192 bits entropy).
func GenerateStrongPassword() (string, error) {
	maxIdx := big.NewInt(int64(len(passwordAlphabet)))
	out := make([]byte, generatedPasswordLen)
	for i := range out {
		n, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return "", fmt.Errorf("databases: generate password: %w", err)
		}
		out[i] = passwordAlphabet[n.Int64()]
	}
	return string(out), nil
}

// BuildConnectionDSN constructs a canonical connection URI for the given engine.
func BuildConnectionDSN(engine EngineType, username, password, host string, port int, dbName, tlsMode string) string {
	scheme := string(engine)
	if scheme == "" {
		scheme = "postgres"
	}
	if host == "" {
		host = "127.0.0.1"
	}
	if port <= 0 {
		port = engine.DefaultPort()
	}
	u := &url.URL{
		Scheme: scheme,
		User:   url.UserPassword(username, password),
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   "/" + dbName,
	}
	if engine == EnginePostgres {
		q := url.Values{}
		mode := strings.TrimSpace(tlsMode)
		if mode == "" {
			mode = "prefer"
		}
		q.Set("sslmode", mode)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// FormatMaskedDSN constructs a display-safe DSN with the password replaced by MaskedPasswordToken.
func FormatMaskedDSN(engine EngineType, username, host string, port int, dbName, tlsMode string) string {
	scheme := string(engine)
	if scheme == "" {
		scheme = "postgres"
	}
	if host == "" {
		host = "127.0.0.1"
	}
	if port <= 0 {
		port = engine.DefaultPort()
	}
	hostPort := net.JoinHostPort(host, strconv.Itoa(port))
	base := fmt.Sprintf("%s://%s:%s@%s/%s", scheme, username, MaskedPasswordToken, hostPort, dbName)
	if engine == EnginePostgres {
		mode := strings.TrimSpace(tlsMode)
		if mode == "" {
			mode = "prefer"
		}
		return base + "?sslmode=" + mode
	}
	return base
}

type parsedDSN struct {
	Engine   EngineType
	Username string
	Password string
	Host     string
	Port     int
	DBName   string
	TLSMode  string
}

func parseConnectionDSN(raw string, fallbackEngine EngineType, fallbackHost string, fallbackPort int) (parsedDSN, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return parsedDSN{}, fmt.Errorf("databases: parse stored dsn: %w", err)
	}
	eng, err := NormalizeEngine(u.Scheme)
	if err != nil {
		eng = fallbackEngine
	}
	host := u.Hostname()
	if host == "" {
		host = fallbackHost
	}
	if host == "" {
		host = "127.0.0.1"
	}
	port := fallbackPort
	if pStr := u.Port(); pStr != "" {
		if p, convErr := strconv.Atoi(pStr); convErr == nil && p > 0 {
			port = p
		}
	}
	if port <= 0 {
		port = eng.DefaultPort()
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	return parsedDSN{
		Engine:   eng,
		Username: user,
		Password: pass,
		Host:     host,
		Port:     port,
		DBName:   strings.TrimPrefix(u.Path, "/"),
		TLSMode:  u.Query().Get("sslmode"),
	}, nil
}

func localEngineDefaults(engine EngineType) (id, name, host string, port int, tlsMode string) {
	switch engine {
	case EnginePostgres:
		return "eng_local_postgres", "local-postgresql", "127.0.0.1", 5432, "prefer"
	case EngineMySQL:
		return "eng_local_mysql", "local-mysql", "127.0.0.1", 3306, "prefer"
	case EngineMariaDB:
		return "eng_local_mariadb", "local-mariadb", "127.0.0.1", 3306, "prefer"
	default:
		return "", "", "", 0, ""
	}
}

func (s *Service) resolveAuthorizedApp(ctx context.Context, userID, appID, perm string) (AppScope, error) {
	if s.authz == nil || strings.TrimSpace(userID) == "" {
		return AppScope{}, ErrForbidden
	}
	if strings.TrimSpace(appID) == "" {
		return AppScope{}, ErrNotFound
	}
	scope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return AppScope{}, err
	}
	if scope.IsEmpty() {
		return AppScope{}, ErrNotFound
	}
	if s.apps == nil {
		return AppScope{}, ErrUnavailable
	}
	app, err := s.apps.GetAppScope(ctx, appID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return AppScope{}, ErrNotFound
		}
		return AppScope{}, err
	}
	// Fail-closed 404 IDOR check: out-of-scope callers MUST receive ErrNotFound (404).
	if !scope.Allows(app.ZoneID, app.SubzoneID) {
		return AppScope{}, ErrNotFound
	}
	ok, err := s.authz.CanAccess(ctx, userID, perm, app.ZoneID, app.SubzoneID)
	if err != nil {
		return AppScope{}, err
	}
	if !ok {
		return AppScope{}, ErrForbidden
	}
	return app.Clone(), nil
}

func (s *Service) resolveEngine(ctx context.Context, engineID string, engine EngineType) (EngineRecord, string, error) {
	var rec EngineRecord
	var err error
	if strings.TrimSpace(engineID) != "" {
		rec, err = s.store.GetEngine(ctx, strings.TrimSpace(engineID))
		if err != nil {
			return EngineRecord{}, "", err
		}
		if rec.Status != "" && rec.Status != "active" {
			return EngineRecord{}, "", fmt.Errorf("%w: database engine %q is disabled", ErrInvalidInput, rec.ID)
		}
		if engine != "" && rec.Engine != engine {
			// Allow mariadb against a mysql engine entry when explicitly requested.
			if !(engine == EngineMariaDB && rec.Engine == EngineMySQL) {
				return EngineRecord{}, "", fmt.Errorf("%w: engine %q does not match requested engine %q", ErrInvalidInput, rec.Engine, engine)
			}
			rec.Engine = EngineMariaDB
		}
	} else {
		id, name, host, port, tlsMode := localEngineDefaults(engine)
		encEmpty, encErr := s.encryptor.Encrypt([]byte(""))
		if encErr != nil {
			return EngineRecord{}, "", fmt.Errorf("databases: encrypt default engine creds: %w", encErr)
		}
		now := s.now()
		rec, err = s.store.EnsureLocalEngine(ctx, EngineRecord{
			ID:                    id,
			Name:                  name,
			Engine:                engine,
			Host:                  host,
			Port:                  port,
			TLSMode:               tlsMode,
			Status:                "active",
			CredentialsCiphertext: encEmpty,
			CreatedAt:             now,
			UpdatedAt:             now,
		})
		if err != nil {
			return EngineRecord{}, "", err
		}
		if engine == EngineMariaDB {
			rec.Engine = EngineMariaDB
		}
	}

	var adminDSN string
	if len(rec.CredentialsCiphertext) > 0 && s.encryptor != nil {
		pt, decErr := s.encryptor.Decrypt(rec.CredentialsCiphertext)
		if decErr != nil {
			return EngineRecord{}, "", fmt.Errorf("databases: decrypt engine credentials: %w", decErr)
		}
		adminDSN = string(pt)
	}
	return rec, adminDSN, nil
}

// ListDatabases returns the masked database list for an application, served from the two-tier
// immutable cache (`dbs:app:v1:{appId}`, L1 30s / L2 5m, single-flight).
func (s *Service) ListDatabases(ctx context.Context, userID, appID string) ([]DatabaseAttachment, error) {
	if _, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsRead); err != nil {
		return nil, err
	}
	if s.store == nil {
		return nil, ErrUnavailable
	}

	if s.cache != nil {
		snap, found, err := s.cache.GetOrLoadAppDatabases(ctx, CacheKeyAppDatabases(appID), func(ctx context.Context) (DatabaseListSnapshot, bool, error) {
			items, err := s.store.ListAttachments(ctx, appID)
			if errors.Is(err, ErrNotFound) {
				return DatabaseListSnapshot{}, false, nil
			}
			if err != nil {
				return DatabaseListSnapshot{}, false, err
			}
			return DatabaseListSnapshot{Items: items}.Clone(), true, nil
		})
		if err != nil {
			return nil, err
		}
		if !found {
			return []DatabaseAttachment{}, nil
		}
		return snap.Clone().Items, nil
	}

	items, err := s.store.ListAttachments(ctx, appID)
	if err != nil {
		return nil, err
	}
	if items == nil {
		return []DatabaseAttachment{}, nil
	}
	return items, nil
}

// CreateDatabase validates identifiers, generates a strong random password, provisions the real
// database and user on the target node-agent, stores the AES-256-GCM encrypted DSN inside a
// transaction with post-commit cache eviction, and returns the raw password ONCE.
func (s *Service) CreateDatabase(ctx context.Context, userID, appID string, req CreateDatabaseRequest) (ProvisionedDatabase, error) {
	app, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return ProvisionedDatabase{}, err
	}
	if s.store == nil || s.nodeAgent == nil || s.encryptor == nil {
		return ProvisionedDatabase{}, ErrUnavailable
	}
	if strings.TrimSpace(app.NodeID) == "" {
		return ProvisionedDatabase{}, fmt.Errorf("%w: application has no assigned target node", ErrInvalidInput)
	}

	engine, err := NormalizeEngine(strings.TrimSpace(req.Engine))
	if err != nil {
		return ProvisionedDatabase{}, fmt.Errorf("%w: engine must be postgres, mysql, or mariadb", ErrInvalidInput)
	}
	dbName := strings.TrimSpace(req.DatabaseName)
	dbUser := strings.TrimSpace(req.Username)
	if err := ValidateIdentifier(dbName); err != nil {
		return ProvisionedDatabase{}, fmt.Errorf("database_name: %w", err)
	}
	if err := ValidateIdentifier(dbUser); err != nil {
		return ProvisionedDatabase{}, fmt.Errorf("username: %w", err)
	}

	envVarName := strings.TrimSpace(req.EnvVarName)
	if envVarName != "" {
		if err := validateEnvVarName(envVarName); err != nil {
			return ProvisionedDatabase{}, err
		}
	} else {
		// Derive DATABASE_URL for the first attachment or a deterministic unique name if already taken.
		existing, listErr := s.store.ListAttachments(ctx, appID)
		if listErr != nil && !errors.Is(listErr, ErrNotFound) {
			return ProvisionedDatabase{}, listErr
		}
		used := make(map[string]struct{}, len(existing))
		for _, att := range existing {
			used[att.EnvVarName] = struct{}{}
		}
		if _, taken := used[DefaultEnvVarName]; !taken {
			envVarName = DefaultEnvVarName
		} else {
			envVarName = "DATABASE_URL_" + strings.ToUpper(dbName)
			if len(envVarName) > 128 {
				envVarName = envVarName[:128]
			}
		}
	}

	engineRec, adminDSN, err := s.resolveEngine(ctx, req.EngineID, engine)
	if err != nil {
		return ProvisionedDatabase{}, err
	}

	password, err := GenerateStrongPassword()
	if err != nil {
		return ProvisionedDatabase{}, err
	}

	rpcResp, err := s.nodeAgent.ProvisionDatabase(ctx, app.NodeID, &agentv1.ProvisionDatabaseRequest{
		AppId:        appID,
		Engine:       engine.ToProtoEngine(),
		DatabaseName: dbName,
		Username:     dbUser,
		Password:     password,
		Host:         engineRec.Host,
		Port:         int32(engineRec.Port),
		AdminDsn:     adminDSN,
	})
	if err != nil {
		return ProvisionedDatabase{}, fmt.Errorf("databases: provision on node %s: %w", app.NodeID, err)
	}

	host := engineRec.Host
	port := engineRec.Port
	if rpcResp != nil {
		if strings.TrimSpace(rpcResp.GetHost()) != "" {
			host = strings.TrimSpace(rpcResp.GetHost())
		}
		if rpcResp.GetPort() > 0 {
			port = int(rpcResp.GetPort())
		}
	}
	if host == "" {
		host = "127.0.0.1"
	}
	if port <= 0 {
		port = engine.DefaultPort()
	}

	rawDSN := BuildConnectionDSN(engine, dbUser, password, host, port, dbName, engineRec.TLSMode)
	maskedDSN := FormatMaskedDSN(engine, dbUser, host, port, dbName, engineRec.TLSMode)
	ciphertext, err := s.encryptor.Encrypt([]byte(rawDSN))
	if err != nil {
		return ProvisionedDatabase{}, fmt.Errorf("databases: encrypt connection dsn: %w", err)
	}

	now := s.now()
	att := DatabaseAttachment{
		ID:           newID("db"),
		AppID:        appID,
		EngineID:     engineRec.ID,
		Engine:       engine,
		DatabaseName: dbName,
		Username:     dbUser,
		Host:         host,
		Port:         port,
		EnvVarName:   envVarName,
		MaskedDSN:    maskedDSN,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.CreateAttachment(ctx, DatabaseAttachmentRecord{
			Attachment:           att,
			ConnectionCiphertext: ciphertext,
		}); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyAppDatabases(appID)}, []string{CacheTagAppDatabases(appID)})
		return nil
	})
	if err != nil {
		// Best-effort cleanup of the newly provisioned DB on host if persistence fails.
		_, _ = s.nodeAgent.DropDatabase(ctx, app.NodeID, &agentv1.DropDatabaseRequest{
			AppId:        appID,
			Engine:       engine.ToProtoEngine(),
			DatabaseName: dbName,
			Username:     dbUser,
			DropUser:     true,
			AdminDsn:     adminDSN,
		})
		return ProvisionedDatabase{}, err
	}

	return ProvisionedDatabase{
		DatabaseAttachment: att,
		Password:           password,
		ConnectionDSN:      rawDSN,
	}, nil
}

// DeleteDatabase drops the real database and user on node-agent and removes the attachment
// inside a transaction with post-commit cache eviction.
func (s *Service) DeleteDatabase(ctx context.Context, userID, appID, dbID string) error {
	app, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return err
	}
	if s.store == nil || s.nodeAgent == nil {
		return ErrUnavailable
	}
	if strings.TrimSpace(dbID) == "" {
		return ErrNotFound
	}

	rec, err := s.store.GetAttachment(ctx, appID, dbID)
	if err != nil {
		return err
	}

	var adminDSN string
	if eng, engErr := s.store.GetEngine(ctx, rec.Attachment.EngineID); engErr == nil && len(eng.CredentialsCiphertext) > 0 && s.encryptor != nil {
		if pt, decErr := s.encryptor.Decrypt(eng.CredentialsCiphertext); decErr == nil {
			adminDSN = string(pt)
		}
	}

	if _, err := s.nodeAgent.DropDatabase(ctx, app.NodeID, &agentv1.DropDatabaseRequest{
		AppId:        appID,
		Engine:       rec.Attachment.Engine.ToProtoEngine(),
		DatabaseName: rec.Attachment.DatabaseName,
		Username:     rec.Attachment.Username,
		DropUser:     true,
		AdminDsn:     adminDSN,
	}); err != nil {
		return fmt.Errorf("databases: drop on node %s: %w", app.NodeID, err)
	}

	return s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.DeleteAttachment(ctx, appID, dbID); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyAppDatabases(appID)}, []string{CacheTagAppDatabases(appID)})
		return nil
	})
}

// RotatePassword generates a new strong password, updates the host DB user via node-agent,
// re-encrypts the connection DSN with post-commit cache eviction, and returns the new password ONCE.
func (s *Service) RotatePassword(ctx context.Context, userID, appID, dbID string) (RotatedDatabaseCredentials, error) {
	app, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return RotatedDatabaseCredentials{}, err
	}
	if s.store == nil || s.nodeAgent == nil || s.encryptor == nil {
		return RotatedDatabaseCredentials{}, ErrUnavailable
	}
	if strings.TrimSpace(dbID) == "" {
		return RotatedDatabaseCredentials{}, ErrNotFound
	}

	rec, err := s.store.GetAttachment(ctx, appID, dbID)
	if err != nil {
		return RotatedDatabaseCredentials{}, err
	}

	var adminDSN, tlsMode string
	if eng, engErr := s.store.GetEngine(ctx, rec.Attachment.EngineID); engErr == nil {
		tlsMode = eng.TLSMode
		if len(eng.CredentialsCiphertext) > 0 {
			if pt, decErr := s.encryptor.Decrypt(eng.CredentialsCiphertext); decErr == nil {
				adminDSN = string(pt)
			}
		}
	}

	newPassword, err := GenerateStrongPassword()
	if err != nil {
		return RotatedDatabaseCredentials{}, err
	}

	if _, err := s.nodeAgent.ProvisionDatabase(ctx, app.NodeID, &agentv1.ProvisionDatabaseRequest{
		AppId:        appID,
		Engine:       rec.Attachment.Engine.ToProtoEngine(),
		DatabaseName: rec.Attachment.DatabaseName,
		Username:     rec.Attachment.Username,
		Password:     newPassword,
		Host:         rec.Attachment.Host,
		Port:         int32(rec.Attachment.Port),
		AdminDsn:     adminDSN,
	}); err != nil {
		return RotatedDatabaseCredentials{}, fmt.Errorf("databases: rotate password on node %s: %w", app.NodeID, err)
	}

	rawDSN := BuildConnectionDSN(rec.Attachment.Engine, rec.Attachment.Username, newPassword, rec.Attachment.Host, rec.Attachment.Port, rec.Attachment.DatabaseName, tlsMode)
	maskedDSN := FormatMaskedDSN(rec.Attachment.Engine, rec.Attachment.Username, rec.Attachment.Host, rec.Attachment.Port, rec.Attachment.DatabaseName, tlsMode)
	ciphertext, err := s.encryptor.Encrypt([]byte(rawDSN))
	if err != nil {
		return RotatedDatabaseCredentials{}, fmt.Errorf("databases: encrypt rotated dsn: %w", err)
	}

	now := s.now()
	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.UpdateAttachmentCiphertext(ctx, appID, dbID, ciphertext, now); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyAppDatabases(appID)}, []string{CacheTagAppDatabases(appID)})
		return nil
	})
	if err != nil {
		return RotatedDatabaseCredentials{}, err
	}

	return RotatedDatabaseCredentials{
		ID:            rec.Attachment.ID,
		AppID:         appID,
		Engine:        rec.Attachment.Engine,
		DatabaseName:  rec.Attachment.DatabaseName,
		Username:      rec.Attachment.Username,
		Password:      newPassword,
		ConnectionDSN: rawDSN,
		MaskedDSN:     maskedDSN,
		UpdatedAt:     now,
	}, nil
}

// DumpDatabase triggers a gzipped (by default) logical SQL dump on the app's node-agent.
func (s *Service) DumpDatabase(ctx context.Context, userID, appID, dbID string, req DumpDatabaseRequest) (DumpDatabaseResult, error) {
	app, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return DumpDatabaseResult{}, err
	}
	if s.store == nil || s.nodeAgent == nil || s.encryptor == nil {
		return DumpDatabaseResult{}, ErrUnavailable
	}
	if strings.TrimSpace(dbID) == "" {
		return DumpDatabaseResult{}, ErrNotFound
	}

	rec, err := s.store.GetAttachment(ctx, appID, dbID)
	if err != nil {
		return DumpDatabaseResult{}, err
	}

	useGzip := true
	if req.Gzip != nil {
		useGzip = *req.Gzip
	}

	now := s.now()
	outPath := strings.TrimSpace(req.OutputPath)
	if outPath == "" {
		ext := ".sql.gz"
		if !useGzip {
			ext = ".sql"
		}
		outPath = fmt.Sprintf("%s/%s/%s-%s%s", appDumpRootBase, appID, rec.Attachment.DatabaseName, now.Format("20060102T150405Z"), ext)
	}
	if err := validateAppDumpPath(appID, outPath); err != nil {
		return DumpDatabaseResult{}, fmt.Errorf("output_path: %w", err)
	}

	pt, err := s.encryptor.Decrypt(rec.ConnectionCiphertext)
	if err != nil {
		return DumpDatabaseResult{}, fmt.Errorf("databases: decrypt connection dsn: %w", err)
	}
	parsed, err := parseConnectionDSN(string(pt), rec.Attachment.Engine, rec.Attachment.Host, rec.Attachment.Port)
	if err != nil {
		return DumpDatabaseResult{}, err
	}

	resp, err := s.nodeAgent.DumpDatabase(ctx, app.NodeID, &agentv1.DumpDatabaseRequest{
		AppId:        appID,
		Engine:       rec.Attachment.Engine.ToProtoEngine(),
		DatabaseName: rec.Attachment.DatabaseName,
		Username:     parsed.Username,
		Password:     parsed.Password,
		Host:         parsed.Host,
		Port:         int32(parsed.Port),
		OutputPath:   outPath,
		Gzip:         useGzip,
	})
	if err != nil {
		return DumpDatabaseResult{}, fmt.Errorf("databases: dump on node %s: %w", app.NodeID, err)
	}

	finalPath := outPath
	if resp != nil && strings.TrimSpace(resp.GetOutputPath()) != "" {
		finalPath = resp.GetOutputPath()
	}

	return DumpDatabaseResult{
		DatabaseID:   rec.Attachment.ID,
		AppID:        appID,
		Engine:       rec.Attachment.Engine,
		DatabaseName: rec.Attachment.DatabaseName,
		OutputPath:   finalPath,
		SizeBytes:    resp.GetSizeBytes(),
		SHA256:       resp.GetSha256(),
		DurationMS:   resp.GetDurationMs(),
		Gzip:         useGzip,
		CreatedAt:    now,
	}, nil
}

// RestoreDatabase restores a SQL/gzipped SQL dump into the target database via node-agent.
func (s *Service) RestoreDatabase(ctx context.Context, userID, appID, dbID string, req RestoreDatabaseRequest) (RestoreDatabaseResult, error) {
	app, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return RestoreDatabaseResult{}, err
	}
	if s.store == nil || s.nodeAgent == nil || s.encryptor == nil {
		return RestoreDatabaseResult{}, ErrUnavailable
	}
	if strings.TrimSpace(dbID) == "" {
		return RestoreDatabaseResult{}, ErrNotFound
	}
	if err := validateAppDumpPath(appID, req.InputPath); err != nil {
		return RestoreDatabaseResult{}, fmt.Errorf("input_path: %w", err)
	}
	if req.ExpectedSHA256 != "" && !sha256Regexp.MatchString(req.ExpectedSHA256) {
		return RestoreDatabaseResult{}, fmt.Errorf("%w: expected_sha256 must be a 64-character hex digest", ErrInvalidInput)
	}

	rec, err := s.store.GetAttachment(ctx, appID, dbID)
	if err != nil {
		return RestoreDatabaseResult{}, err
	}

	pt, err := s.encryptor.Decrypt(rec.ConnectionCiphertext)
	if err != nil {
		return RestoreDatabaseResult{}, fmt.Errorf("databases: decrypt connection dsn: %w", err)
	}
	parsed, err := parseConnectionDSN(string(pt), rec.Attachment.Engine, rec.Attachment.Host, rec.Attachment.Port)
	if err != nil {
		return RestoreDatabaseResult{}, err
	}

	resp, err := s.nodeAgent.RestoreDatabase(ctx, app.NodeID, &agentv1.RestoreDatabaseRequest{
		AppId:          appID,
		Engine:         rec.Attachment.Engine.ToProtoEngine(),
		DatabaseName:   rec.Attachment.DatabaseName,
		Username:       parsed.Username,
		Password:       parsed.Password,
		Host:           parsed.Host,
		Port:           int32(parsed.Port),
		InputPath:      req.InputPath,
		ExpectedSha256: strings.ToLower(req.ExpectedSHA256),
	})
	if err != nil {
		return RestoreDatabaseResult{}, fmt.Errorf("databases: restore on node %s: %w", app.NodeID, err)
	}

	return RestoreDatabaseResult{
		DatabaseID:   rec.Attachment.ID,
		AppID:        appID,
		Engine:       rec.Attachment.Engine,
		DatabaseName: rec.Attachment.DatabaseName,
		Restored:     resp.GetRestored(),
		DurationMS:   resp.GetDurationMs(),
		Message:      resp.GetMessage(),
		RestoredAt:   s.now(),
	}, nil
}

// ListBackupDatabaseSpecs resolves decrypted BackupDatabaseSpec entries for internal
// cross-module callers (e.g., backups module during CreateAppBackup / RestoreAppBackup).
func (s *Service) ListBackupDatabaseSpecs(ctx context.Context, appID string) ([]*agentv1.BackupDatabaseSpec, error) {
	if s.store == nil || s.encryptor == nil {
		return nil, ErrUnavailable
	}
	records, err := s.store.ListAttachmentRecords(ctx, appID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]*agentv1.BackupDatabaseSpec, 0, len(records))
	for _, rec := range records {
		pt, err := s.encryptor.Decrypt(rec.ConnectionCiphertext)
		if err != nil {
			return nil, fmt.Errorf("databases: decrypt connection dsn for %s: %w", rec.Attachment.ID, err)
		}
		parsed, err := parseConnectionDSN(string(pt), rec.Attachment.Engine, rec.Attachment.Host, rec.Attachment.Port)
		if err != nil {
			return nil, err
		}
		out = append(out, &agentv1.BackupDatabaseSpec{
			Engine:       rec.Attachment.Engine.ToProtoEngine(),
			DatabaseName: rec.Attachment.DatabaseName,
			Username:     parsed.Username,
			Password:     parsed.Password,
			Host:         parsed.Host,
			Port:         int32(parsed.Port),
		})
	}
	return out, nil
}
