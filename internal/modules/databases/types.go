package databases

import (
	"context"
	"errors"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
)

// Domain sentinel errors returned by the databases module.
var (
	ErrNotFound     = errors.New("databases: not found")
	ErrForbidden    = errors.New("databases: forbidden")
	ErrInvalidInput = errors.New("databases: invalid input")
	ErrConflict     = errors.New("databases: conflict")
	ErrUnavailable  = errors.New("databases: service unavailable")
)

// Permission constants checked against the narrow Authorizer interface.
const (
	PermAppsRead  = "apps:read"
	PermAppsWrite = "apps:write"
)

// Cache TTL defaults and constants (Global High-RPS Cache Policy).
const (
	DefaultAppDBsL1TTL   = 30 * time.Second
	DefaultAppDBsL2TTL   = 5 * time.Minute
	DefaultAppDBsMissTTL = 30 * time.Second

	MaskedPasswordToken = "********"
	DefaultEnvVarName   = "DATABASE_URL"
)

// CacheKeyAppDatabases returns the deterministic versioned cache key for an app's database list.
func CacheKeyAppDatabases(appID string) string {
	return "dbs:app:v1:" + appID
}

// CacheTagAppDatabases returns the transactional cache tag for an app's database list.
func CacheTagAppDatabases(appID string) string {
	return "dbs:app:" + appID
}

// EngineType identifies a relational database engine supported for on-host provisioning.
type EngineType string

const (
	EnginePostgres EngineType = "postgres"
	EngineMySQL    EngineType = "mysql"
	EngineMariaDB  EngineType = "mariadb"
)

// NormalizeEngine canonicalizes engine names ("postgresql" -> "postgres", lowercase).
func NormalizeEngine(raw string) (EngineType, error) {
	switch EngineType(raw) {
	case EnginePostgres, "postgresql", "POSTGRES", "POSTGRESQL", "Postgres":
		return EnginePostgres, nil
	case EngineMySQL, "MYSQL", "MySQL":
		return EngineMySQL, nil
	case EngineMariaDB, "MARIADB", "MariaDB":
		return EngineMariaDB, nil
	default:
		return "", ErrInvalidInput
	}
}

// ToProtoEngine maps EngineType to agentv1.DatabaseEngine.
func (e EngineType) ToProtoEngine() agentv1.DatabaseEngine {
	switch e {
	case EnginePostgres:
		return agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL
	case EngineMySQL:
		return agentv1.DatabaseEngine_DATABASE_ENGINE_MYSQL
	case EngineMariaDB:
		return agentv1.DatabaseEngine_DATABASE_ENGINE_MARIADB
	default:
		return agentv1.DatabaseEngine_DATABASE_ENGINE_UNSPECIFIED
	}
}

// DefaultPort returns the standard TCP port for the engine.
func (e EngineType) DefaultPort() int {
	switch e {
	case EnginePostgres:
		return 5432
	case EngineMySQL, EngineMariaDB:
		return 3306
	default:
		return 0
	}
}

// --- 4-Scope Hierarchical Tenancy Types ---

// SubzoneRef uniquely identifies a Subzone within its parent Zone.
type SubzoneRef struct {
	ZoneID    string
	SubzoneID string
}

// ScopeFilter enforces fail-closed 4-scope RBAC isolation across
// global, zone_cascade, zone_only, and subzone_only bindings.
type ScopeFilter struct {
	All            bool
	ZoneCascadeIDs []string
	ZoneOnlyIDs    []string
	SubzoneOnly    []SubzoneRef
}

// Clone returns a deep defensive copy of ScopeFilter.
func (f ScopeFilter) Clone() ScopeFilter {
	out := ScopeFilter{All: f.All}
	if len(f.ZoneCascadeIDs) > 0 {
		out.ZoneCascadeIDs = make([]string, len(f.ZoneCascadeIDs))
		copy(out.ZoneCascadeIDs, f.ZoneCascadeIDs)
	}
	if len(f.ZoneOnlyIDs) > 0 {
		out.ZoneOnlyIDs = make([]string, len(f.ZoneOnlyIDs))
		copy(out.ZoneOnlyIDs, f.ZoneOnlyIDs)
	}
	if len(f.SubzoneOnly) > 0 {
		out.SubzoneOnly = make([]SubzoneRef, len(f.SubzoneOnly))
		copy(out.SubzoneOnly, f.SubzoneOnly)
	}
	return out
}

// IsEmpty reports whether the caller holds zero authorized scopes.
func (f ScopeFilter) IsEmpty() bool {
	return !f.All && len(f.ZoneCascadeIDs) == 0 && len(f.ZoneOnlyIDs) == 0 && len(f.SubzoneOnly) == 0
}

// Allows reports whether the caller's scope grants visibility to (zoneID, subzoneID).
func (f ScopeFilter) Allows(zoneID string, subzoneID *string) bool {
	if f.All {
		return true
	}
	if zoneID == "" {
		return false
	}
	for _, z := range f.ZoneCascadeIDs {
		if z == zoneID {
			return true
		}
	}
	if subzoneID == nil || *subzoneID == "" {
		// Direct Zone resource: allowed by zone_only(zoneID); NEVER allowed by subzone_only.
		for _, z := range f.ZoneOnlyIDs {
			if z == zoneID {
				return true
			}
		}
		return false
	}
	// Subzone resource: NEVER allowed by zone_only; allowed by explicit subzone_only(zoneID, *subzoneID).
	for _, ref := range f.SubzoneOnly {
		if ref.ZoneID == zoneID && ref.SubzoneID == *subzoneID {
			return true
		}
	}
	return false
}

// AppScope carries the narrow application metadata needed for RBAC scoping and node-agent RPCs.
type AppScope struct {
	AppID     string
	ZoneID    string
	SubzoneID *string
	NodeID    string
}

// Clone returns a deep defensive copy of AppScope.
func (a AppScope) Clone() AppScope {
	out := a
	if a.SubzoneID != nil {
		s := *a.SubzoneID
		out.SubzoneID = &s
	}
	return out
}

// --- Domain Models & DTOs ---

// EngineRecord represents an apps_db_engines row with encrypted admin credentials.
type EngineRecord struct {
	ID                    string
	Name                  string
	Engine                EngineType
	Host                  string
	Port                  int
	TLSMode               string
	Status                string
	CredentialsCiphertext []byte
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

// DatabaseAttachment is the immutable, masked view of a provisioned app database.
// Plaintext passwords are NEVER stored in this struct or cached.
type DatabaseAttachment struct {
	ID           string     `json:"id"`
	AppID        string     `json:"app_id"`
	EngineID     string     `json:"engine_id"`
	Engine       EngineType `json:"engine"`
	DatabaseName string     `json:"database_name"`
	Username     string     `json:"username"`
	Host         string     `json:"host"`
	Port         int        `json:"port"`
	EnvVarName   string     `json:"env_var_name"`
	MaskedDSN    string     `json:"masked_dsn"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// DatabaseAttachmentRecord is the persistence representation including encrypted DSN ciphertext.
type DatabaseAttachmentRecord struct {
	Attachment           DatabaseAttachment
	ConnectionCiphertext []byte
}

// Clone returns a deep defensive copy of DatabaseAttachmentRecord.
func (r DatabaseAttachmentRecord) Clone() DatabaseAttachmentRecord {
	out := r
	if len(r.ConnectionCiphertext) > 0 {
		out.ConnectionCiphertext = make([]byte, len(r.ConnectionCiphertext))
		copy(out.ConnectionCiphertext, r.ConnectionCiphertext)
	}
	return out
}

// DatabaseListSnapshot is an immutable cached snapshot of an app's masked databases.
type DatabaseListSnapshot struct {
	Items []DatabaseAttachment `json:"items"`
}

// Clone returns a deep defensive copy of DatabaseListSnapshot so L1 entries are never mutated.
func (s DatabaseListSnapshot) Clone() DatabaseListSnapshot {
	if len(s.Items) == 0 {
		return DatabaseListSnapshot{Items: []DatabaseAttachment{}}
	}
	items := make([]DatabaseAttachment, len(s.Items))
	copy(items, s.Items)
	return DatabaseListSnapshot{Items: items}
}

// CreateDatabaseRequest carries inputs for provisioning a real database and user on the app's node.
type CreateDatabaseRequest struct {
	EngineID     string `json:"engine_id,omitempty"`
	Engine       string `json:"engine"`
	DatabaseName string `json:"database_name"`
	Username     string `json:"username"`
	EnvVarName   string `json:"env_var_name,omitempty"`
}

// ProvisionedDatabase is returned ONCE on database creation (strict Cache-Control: no-store).
// Subsequent GET calls return only masked credentials.
type ProvisionedDatabase struct {
	DatabaseAttachment
	Password      string `json:"password"`
	ConnectionDSN string `json:"connection_dsn"`
}

// RotatedDatabaseCredentials is returned ONCE on password rotation (strict Cache-Control: no-store).
type RotatedDatabaseCredentials struct {
	ID            string     `json:"id"`
	AppID         string     `json:"app_id"`
	Engine        EngineType `json:"engine"`
	DatabaseName  string     `json:"database_name"`
	Username      string     `json:"username"`
	Password      string     `json:"password"`
	ConnectionDSN string     `json:"connection_dsn"`
	MaskedDSN     string     `json:"masked_dsn"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// DumpDatabaseRequest configures an on-demand database dump via node-agent.
type DumpDatabaseRequest struct {
	OutputPath string `json:"output_path,omitempty"`
	Gzip       *bool  `json:"gzip,omitempty"`
}

// DumpDatabaseResult reports metadata about a completed database dump.
type DumpDatabaseResult struct {
	DatabaseID   string     `json:"database_id"`
	AppID        string     `json:"app_id"`
	Engine       EngineType `json:"engine"`
	DatabaseName string     `json:"database_name"`
	OutputPath   string     `json:"output_path"`
	SizeBytes    int64      `json:"size_bytes"`
	SHA256       string     `json:"sha256"`
	DurationMS   int64      `json:"duration_ms"`
	Gzip         bool       `json:"gzip"`
	CreatedAt    time.Time  `json:"created_at"`
}

// RestoreDatabaseRequest configures an on-demand database restore via node-agent.
type RestoreDatabaseRequest struct {
	InputPath      string `json:"input_path"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
}

// RestoreDatabaseResult reports the outcome of a database restore operation.
type RestoreDatabaseResult struct {
	DatabaseID   string     `json:"database_id"`
	AppID        string     `json:"app_id"`
	Engine       EngineType `json:"engine"`
	DatabaseName string     `json:"database_name"`
	Restored     bool       `json:"restored"`
	DurationMS   int64      `json:"duration_ms"`
	Message      string     `json:"message,omitempty"`
	RestoredAt   time.Time  `json:"restored_at"`
}

// --- Narrow Consumer Interfaces ---

// Authorizer enforces hierarchical 4-scope RBAC fail-closed.
type Authorizer interface {
	CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error)
	AllowedScope(ctx context.Context, userID string) (ScopeFilter, error)
}

// AppScopeLookup resolves an application's tenancy scope and target node ID.
type AppScopeLookup interface {
	GetAppScope(ctx context.Context, appID string) (AppScope, error)
}

// NodeAgentPort delegates real host database operations to the target node-agent over gRPC.
type NodeAgentPort interface {
	ProvisionDatabase(ctx context.Context, nodeID string, req *agentv1.ProvisionDatabaseRequest) (*agentv1.ProvisionDatabaseResponse, error)
	DropDatabase(ctx context.Context, nodeID string, req *agentv1.DropDatabaseRequest) (*agentv1.DropDatabaseResponse, error)
	DumpDatabase(ctx context.Context, nodeID string, req *agentv1.DumpDatabaseRequest) (*agentv1.DumpDatabaseResponse, error)
	RestoreDatabase(ctx context.Context, nodeID string, req *agentv1.RestoreDatabaseRequest) (*agentv1.RestoreDatabaseResponse, error)
}

// DBCache provides two-tier immutable caching with single-flight protection for dbs:app:v1:{appId}.
type DBCache interface {
	GetOrLoadAppDatabases(ctx context.Context, key string, loader func(ctx context.Context) (DatabaseListSnapshot, bool, error)) (DatabaseListSnapshot, bool, error)
	Evict(ctx context.Context, keys []string, tags []string) error
}

// TxContext stages post-commit cache invalidations bound to an active DB transaction.
type TxContext interface {
	DeferEvict(keys []string, tags []string)
}

// TxRunner runs mutations inside an atomic transaction and executes deferred evictions
// strictly AFTER commit succeeds (discarding them on error or panic).
type TxRunner interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error
}

// DBStore is the persistence interface over apps_db_engines and apps_db_attachments.
type DBStore interface {
	GetEngine(ctx context.Context, engineID string) (EngineRecord, error)
	EnsureLocalEngine(ctx context.Context, rec EngineRecord) (EngineRecord, error)

	CreateAttachment(ctx context.Context, rec DatabaseAttachmentRecord) error
	GetAttachment(ctx context.Context, appID, dbID string) (DatabaseAttachmentRecord, error)
	ListAttachments(ctx context.Context, appID string) ([]DatabaseAttachment, error)
	ListAttachmentRecords(ctx context.Context, appID string) ([]DatabaseAttachmentRecord, error)
	UpdateAttachmentCiphertext(ctx context.Context, appID, dbID string, ciphertext []byte, updatedAt time.Time) error
	DeleteAttachment(ctx context.Context, appID, dbID string) error
}
