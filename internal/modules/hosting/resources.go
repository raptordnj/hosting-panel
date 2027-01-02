package hosting

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	platformcrypto "github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"golang.org/x/crypto/bcrypt"
)

const (
	// AccountBackupRootDir is the root-owned directory strictly outside /home/<username>
	// storing encrypted account backup archives.
	AccountBackupRootDir = "/var/lib/hosting-panel/account-backups"

	// NoStoreCacheControl is the mandatory Cache-Control header value for sensitive
	// credentials (Valkey ACL, DB passwords) and streamed backup downloads.
	NoStoreCacheControl = "no-store, max-age=0"

	accountBackupKeyInfoPrefix = "hosting-panel:backup-archive-key:v1:account:"
	accountBackupAADPrefix     = "account:"

	defaultTenantValkeyHost = "127.0.0.1"
	defaultTenantValkeyPort = 6379
	forbiddenCPValkeyCache  = 16379
	forbiddenCPValkeyQueue  = 16380
)

var (
	// ErrBackupAuthFailed indicates HKDF-AAD backup decryption failed authentication
	// (wrong account key, wrong (accountID, username) AAD, tampered ciphertext, or truncation).
	ErrBackupAuthFailed = errors.New("hosting: backup authentication failed")

	reUserDBIdent    = regexp.MustCompile(`^[a-z][a-z0-9_]{2,47}$`)
	reFTPSubuserName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	reSafeSchedule   = regexp.MustCompile(`^[A-Za-z0-9@*,./:~ +-]{1,128}$`)

	reservedSQLIdentifiers = map[string]struct{}{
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

	allowedResourceSQLPrivileges = map[string]struct{}{
		"ALL":                     {},
		"SELECT":                  {},
		"INSERT":                  {},
		"UPDATE":                  {},
		"DELETE":                  {},
		"CREATE":                  {},
		"DROP":                    {},
		"ALTER":                   {},
		"INDEX":                   {},
		"REFERENCES":              {},
		"CREATE TEMPORARY TABLES": {},
		"LOCK TABLES":             {},
		"EXECUTE":                 {},
		"TRIGGER":                 {},
		"SHOW VIEW":               {},
		"CREATE VIEW":             {},
		"CREATE ROUTINE":          {},
		"ALTER ROUTINE":           {},
		"EVENT":                   {},
		"TRUNCATE":                {},
		"USAGE":                   {},
		"CONNECT":                 {},
		"TEMPORARY":               {},
	}

	forbiddenCronShellBinaries = map[string]struct{}{
		"sh":   {},
		"bash": {},
		"dash": {},
		"ash":  {},
		"zsh":  {},
		"ksh":  {},
		"csh":  {},
		"tcsh": {},
		"fish": {},
	}
)

// --- End-User Resource Domain Models ---

// UserDatabase represents a user-scoped database (<username>_*) in hosting_databases.
type UserDatabase struct {
	ID              string    `json:"id"`
	AccountID       string    `json:"account_id"`
	AccountUsername string    `json:"account_username"`
	Engine          string    `json:"engine"`
	DBName          string    `json:"db_name"`
	SizeBytes       int64     `json:"size_bytes"`
	CreatedAt       time.Time `json:"created_at"`
}

// UserDBUser represents a user-scoped database role (<username>_*) in hosting_db_users.
type UserDBUser struct {
	ID                 string    `json:"id"`
	AccountID          string    `json:"account_id"`
	AccountUsername    string    `json:"account_username"`
	Engine             string    `json:"engine"`
	DBUsername         string    `json:"db_username"`
	PasswordCiphertext []byte    `json:"-"`
	MaxConnections     int       `json:"max_connections"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// UserDBPrivilege represents a database-to-user grant in hosting_db_privileges.
type UserDBPrivilege struct {
	DatabaseID string    `json:"database_id"`
	DBUserID   string    `json:"db_user_id"`
	Privileges []string  `json:"privileges"`
	GrantedAt  time.Time `json:"granted_at"`
}

// FTPAccount represents a chrooted virtual FTP sub-account (<subuser>@<domain>) in hosting_ftp_accounts.
type FTPAccount struct {
	ID           string    `json:"id"`
	AccountID    string    `json:"account_id"`
	Login        string    `json:"login"`
	HomeRelpath  string    `json:"home_relpath"`
	PasswordHash string    `json:"-"`
	QuotaMB      int       `json:"quota_mb"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// UserCronJob represents a user-scoped scheduled command in hosting_cron_jobs.
type UserCronJob struct {
	ID             string     `json:"id"`
	AccountID      string     `json:"account_id"`
	Name           string     `json:"name"`
	Schedule       string     `json:"schedule"`
	CommandArgv    []string   `json:"command_argv"`
	Enabled        bool       `json:"enabled"`
	LastRunAt      *time.Time `json:"last_run_at,omitempty"`
	LastExitCode   *int       `json:"last_exit_code,omitempty"`
	LastOutputTail string     `json:"last_output_tail"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// AccountBackup represents a user-scoped encrypted backup archive in hosting_account_backups.
type AccountBackup struct {
	ID           string     `json:"id"`
	AccountID    string     `json:"account_id"`
	TargetID     *string    `json:"target_id,omitempty"`
	Kind         string     `json:"kind"`
	Status       string     `json:"status"`
	StoragePath  string     `json:"storage_path"`
	SizeBytes    int64      `json:"size_bytes"`
	SHA256       string     `json:"sha256"`
	ErrorMessage string     `json:"error_message,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
}

// ValkeyACLCredentials holds one-time rotated tenant Valkey 8 ACL credentials (strictly no-store).
type ValkeyACLCredentials struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	KeyPrefix    string `json:"key_prefix"`
	CacheControl string `json:"cache_control"`
}

// UserFileEntry describes a file or directory inside a user's jailed /home/<username> File Manager.
type UserFileEntry struct {
	Path       string    `json:"path"`
	IsDir      bool      `json:"is_dir"`
	SizeBytes  int64     `json:"size_bytes"`
	Mode       string    `json:"mode,omitempty"`
	ModifiedAt time.Time `json:"modified_at,omitempty"`
}

// --- Narrow Persistence & Node-Agent Gateways (Modular Monolith Compliant) ---

// ResourceRepository defines persistence operations for per-account databases, DB users/privileges,
// FTP sub-accounts, cron jobs, and account backups (implemented by internal/modules/hosting/repo).
type ResourceRepository interface {
	CreateDatabase(ctx context.Context, d UserDatabase) error
	GetDatabase(ctx context.Context, accountID, id string) (UserDatabase, error)
	ListDatabasesByAccount(ctx context.Context, accountID string) ([]UserDatabase, error)
	UpdateDatabaseSize(ctx context.Context, accountID, id string, sizeBytes int64) error
	DeleteDatabase(ctx context.Context, accountID, id string) error

	CreateDBUser(ctx context.Context, u UserDBUser) error
	GetDBUser(ctx context.Context, accountID, id string) (UserDBUser, error)
	ListDBUsersByAccount(ctx context.Context, accountID string) ([]UserDBUser, error)
	UpdateDBUser(ctx context.Context, u UserDBUser) error
	DeleteDBUser(ctx context.Context, accountID, id string) error

	GrantDBPrivilege(ctx context.Context, accountID string, p UserDBPrivilege) error
	ListDBPrivilegesByDatabase(ctx context.Context, accountID, databaseID string) ([]UserDBPrivilege, error)
	ListDBPrivilegesByAccount(ctx context.Context, accountID string) ([]UserDBPrivilege, error)
	RevokeDBPrivilege(ctx context.Context, accountID, databaseID, dbUserID string) error

	CreateFTPAccount(ctx context.Context, f FTPAccount) error
	GetFTPAccount(ctx context.Context, accountID, id string) (FTPAccount, error)
	ListFTPAccountsByAccount(ctx context.Context, accountID string) ([]FTPAccount, error)
	UpdateFTPAccount(ctx context.Context, f FTPAccount) error
	DeleteFTPAccount(ctx context.Context, accountID, id string) error

	CreateCronJob(ctx context.Context, c UserCronJob) error
	GetCronJob(ctx context.Context, accountID, id string) (UserCronJob, error)
	ListCronJobsByAccount(ctx context.Context, accountID string) ([]UserCronJob, error)
	UpdateCronJob(ctx context.Context, c UserCronJob) error
	RecordCronJobRun(ctx context.Context, accountID, id string, ranAt time.Time, exitCode int, outputTail string) error
	DeleteCronJob(ctx context.Context, accountID, id string) error

	CreateAccountBackup(ctx context.Context, b AccountBackup) error
	GetAccountBackup(ctx context.Context, accountID, id string) (AccountBackup, error)
	ListAccountBackupsByAccount(ctx context.Context, accountID string) ([]AccountBackup, error)
	UpdateAccountBackupStatus(ctx context.Context, accountID, id, status string, sizeBytes int64, sha256, errMsg string, completedAt *time.Time) error
	DeleteAccountBackup(ctx context.Context, accountID, id string) error
}

// AgentProvisionUserDatabaseInput describes a node-agent ProvisionUserDatabase RPC call.
type AgentProvisionUserDatabaseInput struct {
	NodeID         string
	AccountID      string
	Username       string
	Engine         string
	DatabaseName   string
	DBUsername     string
	DBPassword     string
	MaxConnections int
	Privileges     []string
	Drop           bool
	DropUser       bool
}

// AgentProvisionValkeyACLInput describes a node-agent ProvisionValkeyACL RPC call.
type AgentProvisionValkeyACLInput struct {
	NodeID    string
	AccountID string
	Username  string
	Password  string
	KeyPrefix string
	Enabled   bool
	Remove    bool
	Host      string
	Port      int
}

// AgentProvisionValkeyACLResult reports the applied tenant Valkey ACL endpoint details.
type AgentProvisionValkeyACLResult struct {
	Host      string
	Port      int
	KeyPrefix string
	ACLSaved  bool
}

// AgentSyncFTPAccountInput describes syncing a jailed `<subuser>@<domain>` FTP sub-account.
type AgentSyncFTPAccountInput struct {
	NodeID       string
	Username     string
	LinuxUID     int
	LinuxGID     int
	Login        string
	HomeRelpath  string
	PasswordHash string
	QuotaMB      int
	Suspended    bool
}

// AgentApplyUserCronJobInput describes applying a user cron timer inside hoist-user-<username>.slice + hoist-cage.
type AgentApplyUserCronJobInput struct {
	NodeID      string
	Username    string
	LinuxUID    int
	LinuxGID    int
	JobID       string
	Name        string
	Schedule    string
	CommandArgv []string
	Enabled     bool
}

// AgentRunAccountBackupInput describes an HKDF-AAD encrypted account backup execution on the node-agent.
type AgentRunAccountBackupInput struct {
	NodeID        string
	AccountID     string
	BackupID      string
	Username      string
	LinuxUID      int
	Kind          string
	Databases     []UserDatabase
	LocalDestPath string
	EncryptionKey []byte
	AAD           string
}

// AgentRunAccountBackupResult reports the completed encrypted backup metadata.
type AgentRunAccountBackupResult struct {
	StoragePath string
	SizeBytes   int64
	SHA256      string
}

// AgentRestoreAccountBackupInput describes an HKDF-AAD encrypted account restore execution on the node-agent.
type AgentRestoreAccountBackupInput struct {
	NodeID         string
	AccountID      string
	BackupID       string
	Username       string
	LinuxUID       int
	LinuxGID       int
	Kind           string
	StoragePath    string
	Databases      []UserDatabase
	EncryptionKey  []byte
	AAD            string
	ExpectedSHA256 string
}

// AgentDropUserDBUserInput describes dropping a `<username>_*` DB role/user on the host node-agent.
type AgentDropUserDBUserInput struct {
	NodeID     string
	AccountID  string
	Username   string
	Engine     string
	DBUsername string
}

// AgentRevokeUserDBPrivilegesInput describes revoking a DB user's privileges on a specific database on the node-agent.
type AgentRevokeUserDBPrivilegesInput struct {
	NodeID       string
	AccountID    string
	Username     string
	Engine       string
	DatabaseName string
	DBUsername   string
}

// ResourceAgentGateway is the narrow node-agent dispatch interface for Task 7 resources,
// wired in cmd/panel-server/wire.go without violating Modular Monolith import boundaries.
type ResourceAgentGateway interface {
	ProvisionUserDatabase(ctx context.Context, req AgentProvisionUserDatabaseInput) error
	DropUserDBUser(ctx context.Context, req AgentDropUserDBUserInput) error
	RevokeUserDBPrivileges(ctx context.Context, req AgentRevokeUserDBPrivilegesInput) error
	ProvisionValkeyACL(ctx context.Context, req AgentProvisionValkeyACLInput) (AgentProvisionValkeyACLResult, error)
	SyncUserFTPAccount(ctx context.Context, req AgentSyncFTPAccountInput) error
	RemoveUserFTPAccount(ctx context.Context, nodeID, username, login string) error
	ApplyUserCronJob(ctx context.Context, req AgentApplyUserCronJobInput) error
	RemoveUserCronJob(ctx context.Context, nodeID, username, jobID string) error
	RunAccountBackup(ctx context.Context, req AgentRunAccountBackupInput) (AgentRunAccountBackupResult, error)
	RestoreAccountBackup(ctx context.Context, req AgentRestoreAccountBackupInput) error
}

// BackupStreamGateway opens raw encrypted backup streams for on-the-fly decrypted download.
type BackupStreamGateway interface {
	OpenEncryptedBackup(ctx context.Context, nodeID, storagePath string) (io.ReadCloser, error)
}

// UserFileManagerGateway executes jailed /home/<username> filesystem operations on the account's node.
type UserFileManagerGateway interface {
	ListDir(ctx context.Context, nodeID, username string, uid int, relPath string) ([]UserFileEntry, error)
	ReadFile(ctx context.Context, nodeID, username string, uid int, relPath string) ([]byte, error)
	WriteFile(ctx context.Context, nodeID, username string, uid int, relPath string, data []byte) error
	DeleteEntry(ctx context.Context, nodeID, username string, uid int, relPath string) error
}

// --- Service Options ---

// WithResourceRepository attaches a ResourceRepository for databases, FTP, cron, and backups.
func WithResourceRepository(r ResourceRepository) ServiceOption {
	return func(s *Service) { s.resRepo = r }
}

// WithResourceAgentGateway attaches the node-agent resource gateway.
func WithResourceAgentGateway(gw ResourceAgentGateway) ServiceOption {
	return func(s *Service) { s.agentGW = gw }
}

// WithBackupStreamGateway attaches the encrypted backup stream reader for on-the-fly decrypted downloads.
func WithBackupStreamGateway(gw BackupStreamGateway) ServiceOption {
	return func(s *Service) { s.backupStreamGW = gw }
}

// WithUserFileManagerGateway attaches the jailed /home/<username> File Manager gateway.
func WithUserFileManagerGateway(gw UserFileManagerGateway) ServiceOption {
	return func(s *Service) { s.fileMgrGW = gw }
}

// WithMasterKEK configures the 32-byte master KEK used for DB password encryption at rest
// and HKDF-SHA256 per-account backup key derivation.
func WithMasterKEK(kek []byte) ServiceOption {
	return func(s *Service) {
		if len(kek) > 0 {
			cp := make([]byte, len(kek))
			copy(cp, kek)
			s.masterKEK = cp
		}
	}
}

// --- Resource Request DTOs ---

// CreateUserDatabaseRequest creates a `<username>_<name>` database.
type CreateUserDatabaseRequest struct {
	Engine string `json:"engine"`
	Name   string `json:"name"`
}

// CreateUserDBUserRequest creates a `<username>_<username>` database user with encrypted password at rest.
type CreateUserDBUserRequest struct {
	Engine         string `json:"engine"`
	Username       string `json:"username"`
	Password       string `json:"password"`
	MaxConnections int    `json:"max_connections,omitempty"`
}

// GrantUserDBPrivilegesRequest grants validated SQL privileges to a DB user on a DB within the same account.
type GrantUserDBPrivilegesRequest struct {
	DatabaseID string   `json:"database_id"`
	DBUserID   string   `json:"db_user_id"`
	Privileges []string `json:"privileges"`
}

// CreateFTPAccountRequest creates a jailed `<subuser>@<domain>` FTP sub-account.
type CreateFTPAccountRequest struct {
	Subuser     string `json:"subuser"`
	Domain      string `json:"domain,omitempty"`
	HomeRelpath string `json:"home_relpath,omitempty"`
	Password    string `json:"password"`
	QuotaMB     int    `json:"quota_mb,omitempty"`
}

// CreateUserCronJobRequest creates a user cron job running inside hoist-user-<username>.slice + hoist-cage.
type CreateUserCronJobRequest struct {
	Name        string   `json:"name"`
	Schedule    string   `json:"schedule"`
	CommandArgv []string `json:"command_argv"`
	Enabled     *bool    `json:"enabled,omitempty"`
}

// TriggerAccountBackupRequest initiates an HKDF-AAD encrypted account backup.
type TriggerAccountBackupRequest struct {
	Kind     string  `json:"kind,omitempty"`
	TargetID *string `json:"target_id,omitempty"`
}

// --- HKDF-AAD Backup Key Helpers ---

// AccountBackupAAD returns the canonical AES-256-GCM AAD string `"account:<accountID>:<username>"`.
func AccountBackupAAD(accountID, username string) string {
	return accountBackupAADPrefix + strings.TrimSpace(accountID) + ":" + strings.TrimSpace(username)
}

// DeriveAccountBackupKey derives the 32-byte per-account backup encryption key using
// HKDF-SHA256(masterKEK, info="hosting-panel:backup-archive-key:v1:account:"+accountID).
func DeriveAccountBackupKey(masterKEK []byte, accountID string) ([]byte, error) {
	id := strings.TrimSpace(accountID)
	if id == "" || strings.ContainsAny(id, ":\x00\r\n") {
		return nil, fmt.Errorf("%w: invalid account_id %q", ErrInvalidInput, accountID)
	}
	key, err := platformcrypto.DeriveHKDFSHA256Key(masterKEK, accountBackupKeyInfoPrefix+id)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return key, nil
}

// --- Database Wizard Methods ---

// CreateUserDatabase provisions a `<username>_*` database subject to account authorization,
// suspension checks, engine feature gates (`databases_pg` / `databases_mysql`), over-disk-quota checks,
// and `package.max_databases` enforcement.
func (s *Service) CreateUserDatabase(ctx context.Context, actor Actor, accountID string, req CreateUserDatabaseRequest) (UserDatabase, error) {
	if s.resRepo == nil {
		return UserDatabase{}, fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	engine, featureKey, err := normalizeDBEngineAndFeature(req.Engine)
	if err != nil {
		return UserDatabase{}, err
	}
	acct, gate, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, featureKey)
	if err != nil {
		return UserDatabase{}, err
	}

	fullDBName, err := buildPrefixedDBIdentifier(acct.Username, req.Name)
	if err != nil {
		return UserDatabase{}, fmt.Errorf("database name: %w", err)
	}

	if err := s.checkAccountNotOverDiskQuota(ctx, acct.ID); err != nil {
		return UserDatabase{}, err
	}

	now := s.now().UTC()
	var created UserDatabase
	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		existing, err := s.resRepo.ListDatabasesByAccount(txCtx, acct.ID)
		if err != nil {
			return err
		}
		if gate.Limits.MaxDatabases >= 0 && len(existing) >= gate.Limits.MaxDatabases {
			return fmt.Errorf("%w: max_databases limit (%d) reached", ErrQuotaExceeded, gate.Limits.MaxDatabases)
		}

		rec := UserDatabase{
			ID:              s.newID(),
			AccountID:       acct.ID,
			AccountUsername: acct.Username,
			Engine:          engine,
			DBName:          fullDBName,
			SizeBytes:       0,
			CreatedAt:       now,
		}
		if err := s.resRepo.CreateDatabase(txCtx, rec); err != nil {
			return err
		}
		created = rec
		return nil
	})
	if err != nil {
		return UserDatabase{}, err
	}
	return created, nil
}

// GetUserDatabase returns a single database owned by accountID (cross-account returns ErrNotFound).
func (s *Service) GetUserDatabase(ctx context.Context, actor Actor, accountID, databaseID string) (UserDatabase, error) {
	if s.resRepo == nil {
		return UserDatabase{}, fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, gate, err := s.authorizeAccountForRead(ctx, actor, accountID)
	if err != nil {
		return UserDatabase{}, err
	}
	if !gate.HasFeature(FeatureDatabasesPG) && !gate.HasFeature(FeatureDatabasesMySQL) {
		return UserDatabase{}, fmt.Errorf("%w: databases feature disabled", ErrFeatureDisabled)
	}
	return s.resRepo.GetDatabase(ctx, acct.ID, strings.TrimSpace(databaseID))
}

// ListUserDatabases lists all databases belonging to accountID.
func (s *Service) ListUserDatabases(ctx context.Context, actor Actor, accountID string) ([]UserDatabase, error) {
	if s.resRepo == nil {
		return nil, fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, gate, err := s.authorizeAccountForRead(ctx, actor, accountID)
	if err != nil {
		return nil, err
	}
	if !gate.HasFeature(FeatureDatabasesPG) && !gate.HasFeature(FeatureDatabasesMySQL) {
		return nil, fmt.Errorf("%w: databases feature disabled", ErrFeatureDisabled)
	}
	return s.resRepo.ListDatabasesByAccount(ctx, acct.ID)
}

// DeleteUserDatabase drops a database owned by accountID (cross-account returns ErrNotFound).
func (s *Service) DeleteUserDatabase(ctx context.Context, actor Actor, accountID, databaseID string) error {
	if s.resRepo == nil {
		return fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, _, err := s.authorizeAccountForMutation(ctx, actor, accountID)
	if err != nil {
		return err
	}

	dbRec, err := s.resRepo.GetDatabase(ctx, acct.ID, strings.TrimSpace(databaseID))
	if err != nil {
		return err
	}
	_, featureKey, err := normalizeDBEngineAndFeature(dbRec.Engine)
	if err != nil {
		return err
	}
	if err := s.CheckFeatureGate(ctx, acct.ID, featureKey); err != nil {
		return err
	}

	if s.agentGW != nil {
		if err := s.agentGW.ProvisionUserDatabase(ctx, AgentProvisionUserDatabaseInput{
			NodeID:       acct.NodeID,
			AccountID:    acct.ID,
			Username:     acct.Username,
			Engine:       dbRec.Engine,
			DatabaseName: dbRec.DBName,
			Drop:         true,
		}); err != nil {
			return err
		}
	}
	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		return s.resRepo.DeleteDatabase(txCtx, acct.ID, dbRec.ID)
	})
}

// CreateUserDBUser creates a `<username>_*` database user with AES-256-GCM encrypted password at rest
// and connection limit clamped to `package.max_db_connections`.
func (s *Service) CreateUserDBUser(ctx context.Context, actor Actor, accountID string, req CreateUserDBUserRequest) (UserDBUser, error) {
	if s.resRepo == nil {
		return UserDBUser{}, fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	engine, featureKey, err := normalizeDBEngineAndFeature(req.Engine)
	if err != nil {
		return UserDBUser{}, err
	}
	acct, gate, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, featureKey)
	if err != nil {
		return UserDBUser{}, err
	}

	fullDBUser, err := buildPrefixedDBIdentifier(acct.Username, req.Username)
	if err != nil {
		return UserDBUser{}, fmt.Errorf("db username: %w", err)
	}
	if len(req.Password) < 8 || len(req.Password) > 256 || strings.ContainsAny(req.Password, "\x00\n\r") {
		return UserDBUser{}, fmt.Errorf("%w: db password must be 8-256 characters without control characters", ErrInvalidInput)
	}

	maxConns := req.MaxConnections
	if maxConns <= 0 {
		maxConns = gate.Limits.MaxDBConnections
	}
	if maxConns <= 0 {
		maxConns = 25
	}
	if gate.Limits.MaxDBConnections > 0 && maxConns > gate.Limits.MaxDBConnections {
		return UserDBUser{}, fmt.Errorf("%w: max_connections %d exceeds package limit %d", ErrQuotaExceeded, maxConns, gate.Limits.MaxDBConnections)
	}

	ciphertext, err := s.encryptSecret(req.Password)
	if err != nil {
		return UserDBUser{}, err
	}

	now := s.now().UTC()
	var created UserDBUser
	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		rec := UserDBUser{
			ID:                 s.newID(),
			AccountID:          acct.ID,
			AccountUsername:    acct.Username,
			Engine:             engine,
			DBUsername:         fullDBUser,
			PasswordCiphertext: ciphertext,
			MaxConnections:     maxConns,
			CreatedAt:          now,
			UpdatedAt:          now,
		}
		if err := s.resRepo.CreateDBUser(txCtx, rec); err != nil {
			return err
		}
		created = rec
		return nil
	})
	if err != nil {
		return UserDBUser{}, err
	}
	return created, nil
}

// ListUserDBUsers lists all database users belonging to accountID.
func (s *Service) ListUserDBUsers(ctx context.Context, actor Actor, accountID string) ([]UserDBUser, error) {
	if s.resRepo == nil {
		return nil, fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, gate, err := s.authorizeAccountForRead(ctx, actor, accountID)
	if err != nil {
		return nil, err
	}
	if !gate.HasFeature(FeatureDatabasesPG) && !gate.HasFeature(FeatureDatabasesMySQL) {
		return nil, fmt.Errorf("%w: databases feature disabled", ErrFeatureDisabled)
	}
	return s.resRepo.ListDBUsersByAccount(ctx, acct.ID)
}

// DeleteUserDBUser deletes a database user belonging to accountID (cross-account returns ErrNotFound).
func (s *Service) DeleteUserDBUser(ctx context.Context, actor Actor, accountID, dbUserID string) error {
	if s.resRepo == nil {
		return fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, _, err := s.authorizeAccountForMutation(ctx, actor, accountID)
	if err != nil {
		return err
	}
	u, err := s.resRepo.GetDBUser(ctx, acct.ID, strings.TrimSpace(dbUserID))
	if err != nil {
		return err
	}
	_, featureKey, err := normalizeDBEngineAndFeature(u.Engine)
	if err != nil {
		return err
	}
	if err := s.CheckFeatureGate(ctx, acct.ID, featureKey); err != nil {
		return err
	}
	if s.agentGW != nil {
		// Revoke all existing DB grants held by this DB user on the host BEFORE dropping the role
		// so PostgreSQL never rejects DROP ROLE due to dependent database/schema/table privileges.
		privs, err := s.resRepo.ListDBPrivilegesByAccount(ctx, acct.ID)
		if err != nil {
			return err
		}
		for _, p := range privs {
			if p.DBUserID != u.ID {
				continue
			}
			dbRec, err := s.resRepo.GetDatabase(ctx, acct.ID, p.DatabaseID)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					continue
				}
				return err
			}
			if err := s.agentGW.RevokeUserDBPrivileges(ctx, AgentRevokeUserDBPrivilegesInput{
				NodeID:       acct.NodeID,
				AccountID:    acct.ID,
				Username:     acct.Username,
				Engine:       dbRec.Engine,
				DatabaseName: dbRec.DBName,
				DBUsername:   u.DBUsername,
			}); err != nil {
				return err
			}
		}

		if err := s.agentGW.DropUserDBUser(ctx, AgentDropUserDBUserInput{
			NodeID:     acct.NodeID,
			AccountID:  acct.ID,
			Username:   acct.Username,
			Engine:     u.Engine,
			DBUsername: u.DBUsername,
		}); err != nil {
			return err
		}
	}
	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		return s.resRepo.DeleteDBUser(txCtx, acct.ID, u.ID)
	})
}

// GrantUserDBPrivileges grants validated SQL privileges between a DB and DB user owned by the same account
// (returning ErrNotFound on any cross-account mismatch) and provisions the database/grant on the node-agent.
func (s *Service) GrantUserDBPrivileges(ctx context.Context, actor Actor, accountID string, req GrantUserDBPrivilegesRequest) (UserDBPrivilege, error) {
	if s.resRepo == nil {
		return UserDBPrivilege{}, fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, gate, err := s.authorizeAccountForMutation(ctx, actor, accountID)
	if err != nil {
		return UserDBPrivilege{}, err
	}

	dbRec, err := s.resRepo.GetDatabase(ctx, acct.ID, strings.TrimSpace(req.DatabaseID))
	if err != nil {
		return UserDBPrivilege{}, err
	}
	dbUser, err := s.resRepo.GetDBUser(ctx, acct.ID, strings.TrimSpace(req.DBUserID))
	if err != nil {
		return UserDBPrivilege{}, err
	}
	if dbRec.Engine != dbUser.Engine {
		return UserDBPrivilege{}, fmt.Errorf("%w: database engine %q does not match user engine %q", ErrInvalidInput, dbRec.Engine, dbUser.Engine)
	}

	_, featureKey, err := normalizeDBEngineAndFeature(dbRec.Engine)
	if err != nil {
		return UserDBPrivilege{}, err
	}
	if !gate.HasFeature(featureKey) {
		return UserDBPrivilege{}, fmt.Errorf("%w: feature %q disabled by hosting package", ErrFeatureDisabled, featureKey)
	}

	privs, err := normalizeResourceSQLPrivileges(req.Privileges)
	if err != nil {
		return UserDBPrivilege{}, err
	}

	if s.agentGW != nil {
		plainPass, err := s.decryptSecret(dbUser.PasswordCiphertext)
		if err != nil {
			return UserDBPrivilege{}, err
		}
		if err := s.agentGW.ProvisionUserDatabase(ctx, AgentProvisionUserDatabaseInput{
			NodeID:         acct.NodeID,
			AccountID:      acct.ID,
			Username:       acct.Username,
			Engine:         dbRec.Engine,
			DatabaseName:   dbRec.DBName,
			DBUsername:     dbUser.DBUsername,
			DBPassword:     plainPass,
			MaxConnections: dbUser.MaxConnections,
			Privileges:     privs,
		}); err != nil {
			return UserDBPrivilege{}, redactCredentialError(err, plainPass)
		}
	}

	now := s.now().UTC()
	grant := UserDBPrivilege{
		DatabaseID: dbRec.ID,
		DBUserID:   dbUser.ID,
		Privileges: privs,
		GrantedAt:  now,
	}
	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		return s.resRepo.GrantDBPrivilege(txCtx, acct.ID, grant)
	})
	if err != nil {
		return UserDBPrivilege{}, err
	}
	return grant, nil
}

// RevokeUserDBPrivileges revokes privileges between a DB and DB user belonging to accountID
// on both the host node-agent and control-plane database (cross-account returns ErrNotFound).
func (s *Service) RevokeUserDBPrivileges(ctx context.Context, actor Actor, accountID, databaseID, dbUserID string) error {
	if s.resRepo == nil {
		return fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, gate, err := s.authorizeAccountForMutation(ctx, actor, accountID)
	if err != nil {
		return err
	}
	dbRec, err := s.resRepo.GetDatabase(ctx, acct.ID, strings.TrimSpace(databaseID))
	if err != nil {
		return err
	}
	dbUser, err := s.resRepo.GetDBUser(ctx, acct.ID, strings.TrimSpace(dbUserID))
	if err != nil {
		return err
	}
	_, featureKey, err := normalizeDBEngineAndFeature(dbRec.Engine)
	if err != nil {
		return err
	}
	if !gate.HasFeature(featureKey) {
		return fmt.Errorf("%w: feature %q disabled by hosting package", ErrFeatureDisabled, featureKey)
	}
	if s.agentGW != nil {
		if err := s.agentGW.RevokeUserDBPrivileges(ctx, AgentRevokeUserDBPrivilegesInput{
			NodeID:       acct.NodeID,
			AccountID:    acct.ID,
			Username:     acct.Username,
			Engine:       dbRec.Engine,
			DatabaseName: dbRec.DBName,
			DBUsername:   dbUser.DBUsername,
		}); err != nil {
			return err
		}
	}
	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		return s.resRepo.RevokeDBPrivilege(txCtx, acct.ID, dbRec.ID, dbUser.ID)
	})
}

// ListUserDBPrivileges lists privileges granted on a database owned by accountID.
func (s *Service) ListUserDBPrivileges(ctx context.Context, actor Actor, accountID, databaseID string) ([]UserDBPrivilege, error) {
	if s.resRepo == nil {
		return nil, fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, gate, err := s.authorizeAccountForRead(ctx, actor, accountID)
	if err != nil {
		return nil, err
	}
	if !gate.HasFeature(FeatureDatabasesPG) && !gate.HasFeature(FeatureDatabasesMySQL) {
		return nil, fmt.Errorf("%w: databases feature disabled", ErrFeatureDisabled)
	}
	return s.resRepo.ListDBPrivilegesByDatabase(ctx, acct.ID, strings.TrimSpace(databaseID))
}

// --- Valkey 8 Per-User ACL (Strictly No-Store) ---

// RotateValkeyACL rotates a user's isolated tenant Valkey 8 ACL password and returns
// one-time credentials scoped strictly to `<username>:*` on tenant Valkey (never cached).
func (s *Service) RotateValkeyACL(ctx context.Context, actor Actor, accountID string) (ValkeyACLCredentials, error) {
	acct, _, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureValkeyCache)
	if err != nil {
		return ValkeyACLCredentials{}, err
	}

	password, err := generateStrongSecret(24)
	if err != nil {
		return ValkeyACLCredentials{}, err
	}
	keyPrefix := acct.Username + ":"
	host := defaultTenantValkeyHost
	port := defaultTenantValkeyPort

	if s.agentGW != nil {
		res, err := s.agentGW.ProvisionValkeyACL(ctx, AgentProvisionValkeyACLInput{
			NodeID:    acct.NodeID,
			AccountID: acct.ID,
			Username:  acct.Username,
			Password:  password,
			KeyPrefix: keyPrefix,
			Enabled:   true,
			Host:      host,
			Port:      port,
		})
		if err != nil {
			return ValkeyACLCredentials{}, redactCredentialError(err, password)
		}
		if res.Host != "" {
			host = res.Host
		}
		if res.Port > 0 {
			if res.Port == forbiddenCPValkeyCache || res.Port == forbiddenCPValkeyQueue {
				return ValkeyACLCredentials{}, fmt.Errorf("%w: control-plane Valkey port %d is forbidden", ErrInvalidInput, res.Port)
			}
			port = res.Port
		}
		if res.KeyPrefix != "" {
			keyPrefix = res.KeyPrefix
		}
	}

	return ValkeyACLCredentials{
		Host:         host,
		Port:         port,
		Username:     acct.Username,
		Password:     password,
		KeyPrefix:    keyPrefix,
		CacheControl: NoStoreCacheControl,
	}, nil
}

// --- Jailed FTP Sub-Accounts (<subuser>@<domain>) ---

// CreateFTPAccount creates a `<subuser>@<domain>` FTP sub-account jailed beneath `/home/<username>`,
// enforcing `ftp_accounts` feature gate, suspension, domain ownership, and `package.max_ftp_accounts`.
func (s *Service) CreateFTPAccount(ctx context.Context, actor Actor, accountID string, req CreateFTPAccountRequest) (FTPAccount, error) {
	if s.resRepo == nil {
		return FTPAccount{}, fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, gate, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureFTPAccounts)
	if err != nil {
		return FTPAccount{}, err
	}

	subuser := strings.ToLower(strings.TrimSpace(req.Subuser))
	if !reFTPSubuserName.MatchString(subuser) || strings.Contains(subuser, "..") {
		return FTPAccount{}, fmt.Errorf("%w: invalid ftp subuser %q", ErrInvalidInput, req.Subuser)
	}

	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	if domain == "" {
		domain = acct.PrimaryDomain
	} else {
		domains, err := s.repo.ListDomainsByAccount(ctx, acct.ID)
		if err != nil {
			return FTPAccount{}, err
		}
		owned := domain == acct.PrimaryDomain
		for _, d := range domains {
			if d.Domain == domain {
				owned = true
				break
			}
		}
		if !owned {
			return FTPAccount{}, ErrNotFound
		}
	}

	homeRel := strings.TrimSpace(req.HomeRelpath)
	if homeRel != "" {
		cleanRel, err := ValidateDocrootRelpath(homeRel)
		if err != nil {
			return FTPAccount{}, fmt.Errorf("home_relpath: %w", err)
		}
		homeRel = cleanRel
	}

	if req.QuotaMB < 0 {
		return FTPAccount{}, fmt.Errorf("%w: quota_mb must be >= 0", ErrInvalidInput)
	}
	if len(req.Password) < 8 || len(req.Password) > 72 || strings.ContainsAny(req.Password, "\x00\n\r") {
		return FTPAccount{}, fmt.Errorf("%w: ftp password must be 8-72 bytes without control characters", ErrInvalidInput)
	}
	hashedBytes, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		return FTPAccount{}, fmt.Errorf("hash ftp password: %w", err)
	}
	passwordHash := string(hashedBytes)
	login := subuser + "@" + domain

	now := s.now().UTC()
	var created FTPAccount
	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		existing, err := s.resRepo.ListFTPAccountsByAccount(txCtx, acct.ID)
		if err != nil {
			return err
		}
		if gate.Limits.MaxFTPAccounts >= 0 && len(existing) >= gate.Limits.MaxFTPAccounts {
			return fmt.Errorf("%w: max_ftp_accounts limit (%d) reached", ErrQuotaExceeded, gate.Limits.MaxFTPAccounts)
		}

		rec := FTPAccount{
			ID:           s.newID(),
			AccountID:    acct.ID,
			Login:        login,
			HomeRelpath:  homeRel,
			PasswordHash: passwordHash,
			QuotaMB:      req.QuotaMB,
			Status:       "active",
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := s.resRepo.CreateFTPAccount(txCtx, rec); err != nil {
			return err
		}
		created = rec
		return nil
	})
	if err != nil {
		return FTPAccount{}, err
	}

	if s.agentGW != nil {
		if err := s.agentGW.SyncUserFTPAccount(ctx, AgentSyncFTPAccountInput{
			NodeID:       acct.NodeID,
			Username:     acct.Username,
			LinuxUID:     acct.LinuxUID,
			LinuxGID:     acct.LinuxGID,
			Login:        created.Login,
			HomeRelpath:  created.HomeRelpath,
			PasswordHash: created.PasswordHash,
			QuotaMB:      created.QuotaMB,
			Suspended:    false,
		}); err != nil {
			_ = s.resRepo.DeleteFTPAccount(ctx, acct.ID, created.ID)
			return FTPAccount{}, err
		}
	}
	return created, nil
}

// ListFTPAccounts lists FTP sub-accounts owned by accountID.
func (s *Service) ListFTPAccounts(ctx context.Context, actor Actor, accountID string) ([]FTPAccount, error) {
	if s.resRepo == nil {
		return nil, fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, gate, err := s.authorizeAccountForRead(ctx, actor, accountID)
	if err != nil {
		return nil, err
	}
	if !gate.HasFeature(FeatureFTPAccounts) {
		return nil, fmt.Errorf("%w: feature %q disabled by hosting package", ErrFeatureDisabled, FeatureFTPAccounts)
	}
	return s.resRepo.ListFTPAccountsByAccount(ctx, acct.ID)
}

// DeleteFTPAccount deletes an FTP sub-account owned by accountID (cross-account returns ErrNotFound).
func (s *Service) DeleteFTPAccount(ctx context.Context, actor Actor, accountID, ftpID string) error {
	if s.resRepo == nil {
		return fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, _, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureFTPAccounts)
	if err != nil {
		return err
	}
	rec, err := s.resRepo.GetFTPAccount(ctx, acct.ID, strings.TrimSpace(ftpID))
	if err != nil {
		return err
	}
	if s.agentGW != nil {
		if err := s.agentGW.RemoveUserFTPAccount(ctx, acct.NodeID, acct.Username, rec.Login); err != nil {
			return err
		}
	}
	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		return s.resRepo.DeleteFTPAccount(txCtx, acct.ID, rec.ID)
	})
}

// --- User Cron Jobs (hoist-user-<username>.slice + hoist-cage) ---

// CreateUserCronJob creates a user-scoped cron job enforcing `cron_jobs` feature gate,
// suspension, `package.max_cron_jobs`, and strict argv-only execution (no shell wrappers).
func (s *Service) CreateUserCronJob(ctx context.Context, actor Actor, accountID string, req CreateUserCronJobRequest) (UserCronJob, error) {
	if s.resRepo == nil {
		return UserCronJob{}, fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, gate, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureCronJobs)
	if err != nil {
		return UserCronJob{}, err
	}

	name := strings.TrimSpace(req.Name)
	if name == "" || hasResourceControlChars(name) {
		return UserCronJob{}, fmt.Errorf("%w: invalid cron job name", ErrInvalidInput)
	}
	schedule := strings.TrimSpace(req.Schedule)
	if !reSafeSchedule.MatchString(schedule) || hasResourceControlChars(schedule) {
		return UserCronJob{}, fmt.Errorf("%w: invalid cron schedule %q", ErrInvalidInput, req.Schedule)
	}
	if err := validateCronCommandArgv(req.CommandArgv); err != nil {
		return UserCronJob{}, err
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	now := s.now().UTC()
	var created UserCronJob
	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		existing, err := s.resRepo.ListCronJobsByAccount(txCtx, acct.ID)
		if err != nil {
			return err
		}
		if gate.Limits.MaxCronJobs >= 0 && len(existing) >= gate.Limits.MaxCronJobs {
			return fmt.Errorf("%w: max_cron_jobs limit (%d) reached", ErrQuotaExceeded, gate.Limits.MaxCronJobs)
		}

		rec := UserCronJob{
			ID:          s.newID(),
			AccountID:   acct.ID,
			Name:        name,
			Schedule:    schedule,
			CommandArgv: cloneStrings(req.CommandArgv),
			Enabled:     enabled,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := s.resRepo.CreateCronJob(txCtx, rec); err != nil {
			return err
		}
		created = rec
		return nil
	})
	if err != nil {
		return UserCronJob{}, err
	}

	if s.agentGW != nil {
		if err := s.agentGW.ApplyUserCronJob(ctx, AgentApplyUserCronJobInput{
			NodeID:      acct.NodeID,
			Username:    acct.Username,
			LinuxUID:    acct.LinuxUID,
			LinuxGID:    acct.LinuxGID,
			JobID:       created.ID,
			Name:        created.Name,
			Schedule:    created.Schedule,
			CommandArgv: cloneStrings(created.CommandArgv),
			Enabled:     created.Enabled,
		}); err != nil {
			_ = s.resRepo.DeleteCronJob(ctx, acct.ID, created.ID)
			return UserCronJob{}, err
		}
	}
	return created, nil
}

// ListUserCronJobs lists cron jobs owned by accountID.
func (s *Service) ListUserCronJobs(ctx context.Context, actor Actor, accountID string) ([]UserCronJob, error) {
	if s.resRepo == nil {
		return nil, fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, gate, err := s.authorizeAccountForRead(ctx, actor, accountID)
	if err != nil {
		return nil, err
	}
	if !gate.HasFeature(FeatureCronJobs) {
		return nil, fmt.Errorf("%w: feature %q disabled by hosting package", ErrFeatureDisabled, FeatureCronJobs)
	}
	return s.resRepo.ListCronJobsByAccount(ctx, acct.ID)
}

// DeleteUserCronJob deletes a cron job owned by accountID (cross-account returns ErrNotFound).
func (s *Service) DeleteUserCronJob(ctx context.Context, actor Actor, accountID, jobID string) error {
	if s.resRepo == nil {
		return fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, _, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureCronJobs)
	if err != nil {
		return err
	}
	rec, err := s.resRepo.GetCronJob(ctx, acct.ID, strings.TrimSpace(jobID))
	if err != nil {
		return err
	}
	if s.agentGW != nil {
		if err := s.agentGW.RemoveUserCronJob(ctx, acct.NodeID, acct.Username, rec.ID); err != nil {
			return err
		}
	}
	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		return s.resRepo.DeleteCronJob(txCtx, acct.ID, rec.ID)
	})
}

// --- Jailed /home/<username> File Manager Helpers ---

// ListUserFiles lists entries strictly beneath `/home/<username>/<relPath>`.
func (s *Service) ListUserFiles(ctx context.Context, actor Actor, accountID, relPath string) ([]UserFileEntry, error) {
	acct, _, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureFileManager)
	if err != nil {
		return nil, err
	}
	cleanRel, err := sanitizeUserFileRelPath(relPath, true)
	if err != nil {
		return nil, err
	}
	if s.fileMgrGW == nil {
		return nil, fmt.Errorf("%w: file manager gateway unconfigured", ErrInvalidInput)
	}
	return s.fileMgrGW.ListDir(ctx, acct.NodeID, acct.Username, acct.LinuxUID, cleanRel)
}

// ReadUserFile reads a file strictly beneath `/home/<username>/<relPath>`.
func (s *Service) ReadUserFile(ctx context.Context, actor Actor, accountID, relPath string) ([]byte, error) {
	acct, _, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureFileManager)
	if err != nil {
		return nil, err
	}
	cleanRel, err := sanitizeUserFileRelPath(relPath, false)
	if err != nil {
		return nil, err
	}
	if s.fileMgrGW == nil {
		return nil, fmt.Errorf("%w: file manager gateway unconfigured", ErrInvalidInput)
	}
	return s.fileMgrGW.ReadFile(ctx, acct.NodeID, acct.Username, acct.LinuxUID, cleanRel)
}

// WriteUserFile writes a file strictly beneath `/home/<username>/<relPath>`.
func (s *Service) WriteUserFile(ctx context.Context, actor Actor, accountID, relPath string, data []byte) error {
	acct, _, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureFileManager)
	if err != nil {
		return err
	}
	cleanRel, err := sanitizeUserFileRelPath(relPath, false)
	if err != nil {
		return err
	}
	if s.fileMgrGW == nil {
		return fmt.Errorf("%w: file manager gateway unconfigured", ErrInvalidInput)
	}
	return s.fileMgrGW.WriteFile(ctx, acct.NodeID, acct.Username, acct.LinuxUID, cleanRel, data)
}

// DeleteUserFile deletes a file or directory strictly beneath `/home/<username>/<relPath>`.
func (s *Service) DeleteUserFile(ctx context.Context, actor Actor, accountID, relPath string) error {
	acct, _, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureFileManager)
	if err != nil {
		return err
	}
	cleanRel, err := sanitizeUserFileRelPath(relPath, false)
	if err != nil {
		return err
	}
	if s.fileMgrGW == nil {
		return fmt.Errorf("%w: file manager gateway unconfigured", ErrInvalidInput)
	}
	return s.fileMgrGW.DeleteEntry(ctx, acct.NodeID, acct.Username, acct.LinuxUID, cleanRel)
}

// --- HKDF-AAD Account Backups, Restore & Streaming Decrypted Download ---

// TriggerAccountBackup creates and executes an HKDF-AAD encrypted backup archive stored strictly
// outside `/home/<username>` under `/var/lib/hosting-panel/account-backups/<username>/`.
func (s *Service) TriggerAccountBackup(ctx context.Context, actor Actor, accountID string, req TriggerAccountBackupRequest) (AccountBackup, error) {
	if s.resRepo == nil {
		return AccountBackup{}, fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, _, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureBackups)
	if err != nil {
		return AccountBackup{}, err
	}
	if err := s.checkAccountNotOverDiskQuota(ctx, acct.ID); err != nil {
		return AccountBackup{}, err
	}

	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "" {
		kind = "full"
	}
	if kind != "full" && kind != "home" && kind != "databases" {
		return AccountBackup{}, fmt.Errorf("%w: invalid backup kind %q", ErrInvalidInput, req.Kind)
	}

	encKey, err := DeriveAccountBackupKey(s.masterKEK, acct.ID)
	if err != nil {
		return AccountBackup{}, err
	}

	backupID := s.newID()
	storagePath := path.Join(AccountBackupRootDir, acct.Username, backupID+".tar.gz.enc")
	now := s.now().UTC()

	rec := AccountBackup{
		ID:          backupID,
		AccountID:   acct.ID,
		TargetID:    cloneStringPtr(req.TargetID),
		Kind:        kind,
		Status:      "pending",
		StoragePath: storagePath,
		CreatedAt:   now,
	}
	if err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		return s.resRepo.CreateAccountBackup(txCtx, rec)
	}); err != nil {
		return AccountBackup{}, err
	}

	if s.agentGW != nil {
		var dbs []UserDatabase
		if kind == "full" || kind == "databases" {
			dbs, err = s.resRepo.ListDatabasesByAccount(ctx, acct.ID)
			if err != nil {
				return AccountBackup{}, err
			}
		}
		res, runErr := s.agentGW.RunAccountBackup(ctx, AgentRunAccountBackupInput{
			NodeID:        acct.NodeID,
			AccountID:     acct.ID,
			BackupID:      backupID,
			Username:      acct.Username,
			LinuxUID:      acct.LinuxUID,
			Kind:          kind,
			Databases:     dbs,
			LocalDestPath: storagePath,
			EncryptionKey: encKey,
			AAD:           AccountBackupAAD(acct.ID, acct.Username),
		})
		completedAt := s.now().UTC()
		if runErr != nil {
			_ = s.resRepo.UpdateAccountBackupStatus(ctx, acct.ID, backupID, "failed", 0, "", runErr.Error(), &completedAt)
			return AccountBackup{}, runErr
		}
		if res.StoragePath != "" {
			rec.StoragePath = res.StoragePath
		}
		rec.Status = "completed"
		rec.SizeBytes = res.SizeBytes
		rec.SHA256 = res.SHA256
		rec.CompletedAt = &completedAt
		if err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
			return s.resRepo.UpdateAccountBackupStatus(txCtx, acct.ID, backupID, "completed", res.SizeBytes, res.SHA256, "", &completedAt)
		}); err != nil {
			return AccountBackup{}, err
		}
	}

	return rec, nil
}

// ListAccountBackups lists backup records owned by accountID.
func (s *Service) ListAccountBackups(ctx context.Context, actor Actor, accountID string) ([]AccountBackup, error) {
	if s.resRepo == nil {
		return nil, fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, gate, err := s.authorizeAccountForRead(ctx, actor, accountID)
	if err != nil {
		return nil, err
	}
	if !gate.HasFeature(FeatureBackups) {
		return nil, fmt.Errorf("%w: feature %q disabled by hosting package", ErrFeatureDisabled, FeatureBackups)
	}
	return s.resRepo.ListAccountBackupsByAccount(ctx, acct.ID)
}

// RestoreAccountBackup restores a completed HKDF-AAD encrypted backup owned by accountID
// (cross-account returns ErrNotFound).
func (s *Service) RestoreAccountBackup(ctx context.Context, actor Actor, accountID, backupID string) error {
	if s.resRepo == nil {
		return fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, _, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureBackups)
	if err != nil {
		return err
	}
	bkp, err := s.resRepo.GetAccountBackup(ctx, acct.ID, strings.TrimSpace(backupID))
	if err != nil {
		return err
	}
	if bkp.Status != "completed" {
		return fmt.Errorf("%w: backup %s status is %q (must be completed)", ErrInvalidStateTransition, bkp.ID, bkp.Status)
	}
	encKey, err := DeriveAccountBackupKey(s.masterKEK, acct.ID)
	if err != nil {
		return err
	}

	if s.agentGW != nil {
		var dbs []UserDatabase
		if bkp.Kind == "full" || bkp.Kind == "databases" {
			dbs, err = s.resRepo.ListDatabasesByAccount(ctx, acct.ID)
			if err != nil {
				return err
			}
		}
		return s.agentGW.RestoreAccountBackup(ctx, AgentRestoreAccountBackupInput{
			NodeID:         acct.NodeID,
			AccountID:      acct.ID,
			BackupID:       bkp.ID,
			Username:       acct.Username,
			LinuxUID:       acct.LinuxUID,
			LinuxGID:       acct.LinuxGID,
			Kind:           bkp.Kind,
			StoragePath:    bkp.StoragePath,
			Databases:      dbs,
			EncryptionKey:  encKey,
			AAD:            AccountBackupAAD(acct.ID, acct.Username),
			ExpectedSHA256: bkp.SHA256,
		})
	}
	return nil
}

// StreamAccountBackupDownload decrypts an account's HKDF-AAD encrypted backup on the fly
// and streams the portable `.tar.gz` bytes directly to dst without writing plaintext files to disk.
func (s *Service) StreamAccountBackupDownload(ctx context.Context, actor Actor, accountID, backupID string, dst io.Writer) (AccountBackup, error) {
	if s.resRepo == nil {
		return AccountBackup{}, fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	if dst == nil {
		return AccountBackup{}, fmt.Errorf("%w: destination writer is required", ErrInvalidInput)
	}
	if s.backupStreamGW == nil {
		return AccountBackup{}, fmt.Errorf("%w: backup stream gateway unconfigured", ErrInvalidInput)
	}
	acct, _, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureBackups)
	if err != nil {
		return AccountBackup{}, err
	}
	bkp, err := s.resRepo.GetAccountBackup(ctx, acct.ID, strings.TrimSpace(backupID))
	if err != nil {
		return AccountBackup{}, err
	}
	if bkp.Status != "completed" {
		return AccountBackup{}, fmt.Errorf("%w: backup %s is not completed", ErrInvalidStateTransition, bkp.ID)
	}

	encKey, err := DeriveAccountBackupKey(s.masterKEK, acct.ID)
	if err != nil {
		return AccountBackup{}, err
	}
	rc, err := s.backupStreamGW.OpenEncryptedBackup(ctx, acct.NodeID, bkp.StoragePath)
	if err != nil {
		return AccountBackup{}, err
	}
	defer func() { _ = rc.Close() }()

	aad := []byte(AccountBackupAAD(acct.ID, acct.Username))
	if _, err := platformcrypto.DecryptStreamAEAD(encKey, aad, rc, dst); err != nil {
		if errors.Is(err, platformcrypto.ErrDecryptionFailed) {
			return AccountBackup{}, fmt.Errorf("%w: %v", ErrBackupAuthFailed, err)
		}
		return AccountBackup{}, err
	}
	return bkp, nil
}

// DeleteAccountBackup removes a backup record owned by accountID (cross-account returns ErrNotFound).
func (s *Service) DeleteAccountBackup(ctx context.Context, actor Actor, accountID, backupID string) error {
	if s.resRepo == nil {
		return fmt.Errorf("%w: resource repository unconfigured", ErrInvalidInput)
	}
	acct, _, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureBackups)
	if err != nil {
		return err
	}
	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		return s.resRepo.DeleteAccountBackup(txCtx, acct.ID, strings.TrimSpace(backupID))
	})
}

// --- Internal Resource Validation & Auth Helpers ---

func (s *Service) authorizeAccountForRead(ctx context.Context, actor Actor, accountID string) (Account, EffectiveAccountGate, error) {
	acct, err := s.repo.GetAccount(ctx, strings.TrimSpace(accountID))
	if err != nil {
		return Account{}, EffectiveAccountGate{}, err
	}
	if err := s.authorizeAccountOperation(ctx, actor, acct); err != nil {
		return Account{}, EffectiveAccountGate{}, err
	}
	gate, err := s.ResolveEffectiveAccountGate(ctx, acct.ID)
	if err != nil {
		return Account{}, EffectiveAccountGate{}, err
	}
	if gate.IsSuspended() {
		return Account{}, EffectiveAccountGate{}, ErrAccountSuspended
	}
	return acct, gate, nil
}

func (s *Service) authorizeAccountForMutation(ctx context.Context, actor Actor, accountID string) (Account, EffectiveAccountGate, error) {
	return s.authorizeAccountForRead(ctx, actor, accountID)
}

func (s *Service) authorizeAndGateAccountResource(ctx context.Context, actor Actor, accountID, featureName string) (Account, EffectiveAccountGate, error) {
	acct, gate, err := s.authorizeAccountForMutation(ctx, actor, accountID)
	if err != nil {
		return Account{}, EffectiveAccountGate{}, err
	}
	if featureName != "" && !gate.HasFeature(featureName) {
		return Account{}, EffectiveAccountGate{}, fmt.Errorf("%w: feature %q disabled by hosting package", ErrFeatureDisabled, featureName)
	}
	return acct, gate, nil
}

func (s *Service) checkAccountNotOverDiskQuota(ctx context.Context, accountID string) error {
	usage, err := s.repo.GetAccountUsage(ctx, accountID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	if usage.OverDiskQuota {
		return fmt.Errorf("%w: account is over disk quota", ErrQuotaExceeded)
	}
	return nil
}

func (s *Service) encryptSecret(plaintext string) ([]byte, error) {
	if len(s.masterKEK) != 32 {
		return nil, fmt.Errorf("%w: 32-byte master KEK is required to encrypt credentials", ErrInvalidInput)
	}
	enc, err := platformcrypto.NewEncryptor(s.masterKEK)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return enc.Encrypt([]byte(plaintext))
}

func (s *Service) decryptSecret(ciphertext []byte) (string, error) {
	if len(s.masterKEK) != 32 {
		return "", fmt.Errorf("%w: 32-byte master KEK is required to decrypt credentials", ErrInvalidInput)
	}
	enc, err := platformcrypto.NewEncryptor(s.masterKEK)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	plain, err := enc.Decrypt(ciphertext)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func normalizeDBEngineAndFeature(raw string) (engine, featureKey string, err error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "postgres", "postgresql":
		return "postgres", FeatureDatabasesPG, nil
	case "mysql":
		return "mysql", FeatureDatabasesMySQL, nil
	case "mariadb":
		return "mariadb", FeatureDatabasesMySQL, nil
	default:
		return "", "", fmt.Errorf("%w: unsupported database engine %q", ErrInvalidInput, raw)
	}
}

func buildPrefixedDBIdentifier(username, rawName string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(rawName))
	if name == "" {
		return "", fmt.Errorf("%w: identifier name is required", ErrInvalidInput)
	}
	prefix := username + "_"
	full := name
	if !strings.HasPrefix(name, prefix) {
		full = prefix + name
	}
	if !reUserDBIdent.MatchString(full) || len(full) <= len(prefix) {
		return "", fmt.Errorf("%w: invalid identifier %q (must match ^[a-z][a-z0-9_]{2,47}$)", ErrInvalidInput, full)
	}
	if _, reserved := reservedSQLIdentifiers[full]; reserved {
		return "", fmt.Errorf("%w: identifier %q is reserved", ErrInvalidInput, full)
	}
	return full, nil
}

func normalizeResourceSQLPrivileges(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{"ALL"}, nil
	}
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		norm := strings.ToUpper(strings.TrimSpace(p))
		if _, ok := allowedResourceSQLPrivileges[norm]; !ok {
			return nil, fmt.Errorf("%w: disallowed SQL privilege %q", ErrInvalidInput, p)
		}
		if !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	return out, nil
}

func validateCronCommandArgv(argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("%w: command_argv must not be empty", ErrInvalidInput)
	}
	bin := strings.TrimSpace(argv[0])
	if bin == "" || !strings.HasPrefix(bin, "/") || strings.Contains(bin, "..") || hasResourceControlChars(bin) {
		return fmt.Errorf("%w: command_argv[0] must be a safe absolute binary path", ErrInvalidInput)
	}
	base := strings.ToLower(filepath.Base(bin))
	if _, isShell := forbiddenCronShellBinaries[base]; isShell {
		return fmt.Errorf("%w: shell wrapper %q is forbidden in cron command_argv[0]", ErrInvalidInput, bin)
	}
	for i, arg := range argv {
		if hasResourceControlChars(arg) {
			return fmt.Errorf("%w: command_argv[%d] contains control characters", ErrInvalidInput, i)
		}
	}
	return nil
}

func sanitizeUserFileRelPath(raw string, allowEmpty bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if allowEmpty {
			return "", nil
		}
		return "", fmt.Errorf("%w: file path is required", ErrInvalidInput)
	}
	if strings.HasPrefix(trimmed, "/") || strings.Contains(trimmed, "\\") || hasResourceControlChars(trimmed) {
		return "", fmt.Errorf("%w: path %q escapes user home jail", ErrInvalidInput, raw)
	}
	if strings.Contains(trimmed, "/etc/platform/secrets") {
		return "", fmt.Errorf("%w: access to platform secrets is forbidden", ErrInvalidInput)
	}
	return ValidateDocrootRelpath(trimmed)
}

func hasResourceControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func generateStrongSecret(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("generate secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func redactCredentialError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		msg = strings.ReplaceAll(msg, ">"+sec, ">[REDACTED]")
		msg = strings.ReplaceAll(msg, sec, "[REDACTED]")
	}
	return fmt.Errorf("%s", msg)
}
