package applications

import (
	"context"
	"errors"
	"strings"
	"time"
)

// Domain errors returned by the applications module.
var (
	ErrNotFound      = errors.New("applications: not found")
	ErrForbidden     = errors.New("applications: forbidden")
	ErrInvalidInput  = errors.New("applications: invalid input")
	ErrConflict      = errors.New("applications: conflict")
	ErrQuotaExceeded = errors.New("applications: quota exceeded")
)

// Permission constants checked against the narrow Authorizer interface.
const (
	PermAppsRead         = "apps:read"
	PermAppsWrite        = "apps:write"
	PermAppsDelete       = "apps:delete"
	PermAppsSecretsRead  = "apps:secrets:read"
	PermAppsSecretsWrite = "apps:secrets:write"
	PermDBEngineManage   = "db_engines:manage"
)

// Managed localhost port bounds enforced across validation and preflight checks.
const (
	MinManagedPort = 10000
	MaxManagedPort = 60000

	MaskedSecretValue = "********"
)

// CacheKeySpec returns the deterministic versioned cache key for an AppSpec.
func CacheKeySpec(appID string) string {
	return "apps:spec:v1:" + appID
}

// CacheKeyDomain returns the deterministic versioned cache key for an FQDN routing lookup.
func CacheKeyDomain(fqdn string) string {
	return "apps:domain:v1:" + NormalizeDomain(fqdn)
}

// CacheTagApp returns the transactional cache tag for an application.
func CacheTagApp(appID string) string {
	return "apps:app:" + appID
}

// NormalizeDomain canonicalizes an FQDN for storage and cache keys.
func NormalizeDomain(fqdn string) string {
	return strings.ToLower(strings.TrimSpace(fqdn))
}

// MigrationPolicy controls whether framework DB migrations run automatically during deploy.
type MigrationPolicy string

const (
	MigrationPolicyManualOnly       MigrationPolicy = "MANUAL_ONLY"
	MigrationPolicyAutoWithSnapshot MigrationPolicy = "AUTO_WITH_SNAPSHOT"
	MigrationPolicyAuto             MigrationPolicy = "AUTO"
)

// AppStatus represents the operational lifecycle status of an application.
type AppStatus string

const (
	AppStatusActive       AppStatus = "active"
	AppStatusPaused       AppStatus = "paused"
	AppStatusStopped      AppStatus = "stopped"
	AppStatusProvisioning AppStatus = "provisioning"
	AppStatusDeleted      AppStatus = "deleted"
)

// DBEngineType represents a supported managed database or cache engine type.
type DBEngineType string

const (
	DBEnginePostgres DBEngineType = "postgres"
	DBEngineMySQL    DBEngineType = "mysql"
	DBEngineRedis    DBEngineType = "redis"
	DBEngineValkey   DBEngineType = "valkey"
)

// SubzoneRef uniquely identifies a Subzone within its parent Zone.
type SubzoneRef struct {
	ZoneID    string
	SubzoneID string
}

// ScopeFilter describes the caller's effective 4-scope RBAC visibility.
// It enforces fail-closed isolation between global, zone_cascade, zone_only, and subzone_only.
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

// IsEmpty reports whether the caller has zero authorized scopes.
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

// ResourceLimits defines per-application cgroups v2 and disk quota requests.
type ResourceLimits struct {
	CPUMillicores int `json:"cpu_millicores"`
	MemoryMB      int `json:"memory_mb"`
	DiskGB        int `json:"disk_gb"`
	TasksMax      int `json:"tasks_max"`
}

// AppSpec is an immutable snapshot of an application's desired specification.
type AppSpec struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	Slug            string          `json:"slug"`
	ZoneID          string          `json:"zone_id"`
	SubzoneID       *string         `json:"subzone_id,omitempty"`
	BuildNodeID     string          `json:"build_node_id,omitempty"`
	TargetNodeID    string          `json:"target_node_id,omitempty"`
	ProviderID      string          `json:"provider_id"`
	RuntimeVersion  string          `json:"runtime_version,omitempty"`
	MigrationPolicy MigrationPolicy `json:"migration_policy"`
	Status          AppStatus       `json:"status"`
	Port            int             `json:"port,omitempty"`
	PrimaryDomain   string          `json:"primary_domain,omitempty"`
	Domains         []string        `json:"domains,omitempty"`
	Resources       ResourceLimits  `json:"resources"`
	StagingOfAppID  *string         `json:"staging_of_app_id,omitempty"`
	ActiveReleaseID string          `json:"active_release_id,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

// Clone returns a deeply isolated copy of AppSpec so cached snapshots are never mutated.
func (a AppSpec) Clone() AppSpec {
	out := a
	if a.SubzoneID != nil {
		s := *a.SubzoneID
		out.SubzoneID = &s
	}
	if a.StagingOfAppID != nil {
		s := *a.StagingOfAppID
		out.StagingOfAppID = &s
	}
	if len(a.Domains) > 0 {
		out.Domains = make([]string, len(a.Domains))
		copy(out.Domains, a.Domains)
	}
	return out
}

// AllDomains returns the deduplicated canonical list of FQDNs bound to this app.
func (a AppSpec) AllDomains() []string {
	seen := make(map[string]struct{}, len(a.Domains)+1)
	out := make([]string, 0, len(a.Domains)+1)
	if a.PrimaryDomain != "" {
		d := NormalizeDomain(a.PrimaryDomain)
		seen[d] = struct{}{}
		out = append(out, d)
	}
	for _, raw := range a.Domains {
		d := NormalizeDomain(raw)
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}

// DomainRouting is the immutable routing lookup cached under apps:domain:v1:{fqdn}.
type DomainRouting struct {
	FQDN         string  `json:"fqdn"`
	AppID        string  `json:"app_id"`
	ZoneID       string  `json:"zone_id"`
	SubzoneID    *string `json:"subzone_id,omitempty"`
	TargetNodeID string  `json:"target_node_id,omitempty"`
	Port         int     `json:"port,omitempty"`
	ProviderID   string  `json:"provider_id"`
}

// Clone returns a deeply isolated copy of DomainRouting.
func (d DomainRouting) Clone() DomainRouting {
	out := d
	if d.SubzoneID != nil {
		s := *d.SubzoneID
		out.SubzoneID = &s
	}
	return out
}

// SecretRecord stores an AES-256-GCM encrypted secret value at rest.
type SecretRecord struct {
	AppID      string
	Key        string
	Ciphertext []byte
	UpdatedAt  time.Time
}

// SecretMetadata represents the default masked view of an application secret.
type SecretMetadata struct {
	Key         string    `json:"key"`
	MaskedValue string    `json:"masked_value"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// DBEngine represents a registered managed database or cache server (admin credentials encrypted at rest).
type DBEngine struct {
	ID             string       `json:"id"`
	Name           string       `json:"name"`
	EngineType     DBEngineType `json:"engine_type"`
	Host           string       `json:"host,omitempty"`
	MaskedAdminDSN string       `json:"masked_admin_dsn"`
	CreatedBy      string       `json:"created_by"`
	CreatedAt      time.Time    `json:"created_at"`
}

// DBEngineRecord is the persistence representation storing encrypted AdminDSN ciphertext.
type DBEngineRecord struct {
	Engine              DBEngine
	EncryptedAdminDSN   []byte
}

// DBAttachment represents a logical database/user profile attached to an app or staging app.
type DBAttachment struct {
	ID            string       `json:"id"`
	AppID         string       `json:"app_id"`
	EngineID      string       `json:"engine_id"`
	EngineType    DBEngineType `json:"engine_type"`
	LogicalDBName string       `json:"logical_db_name"`
	DBUser        string       `json:"db_user"`
	EnvPrefix     string       `json:"env_prefix"`
	MaskedDSN     string       `json:"masked_dsn"`
	CreatedAt     time.Time    `json:"created_at"`
}

// DBAttachmentRecord is the persistence representation storing encrypted ConnectionDSN ciphertext.
type DBAttachmentRecord struct {
	Attachment   DBAttachment
	EncryptedDSN []byte
}

// CreateAppRequest carries inputs for creating a scoped application.
type CreateAppRequest struct {
	Name            string          `json:"name"`
	Slug            string          `json:"slug"`
	ZoneID          string          `json:"zone_id"`
	SubzoneID       *string         `json:"subzone_id,omitempty"`
	BuildNodeID     string          `json:"build_node_id,omitempty"`
	TargetNodeID    string          `json:"target_node_id,omitempty"`
	ProviderID      string          `json:"provider_id"`
	RuntimeVersion  string          `json:"runtime_version,omitempty"`
	MigrationPolicy MigrationPolicy `json:"migration_policy,omitempty"`
	Port            int             `json:"port,omitempty"`
	PrimaryDomain   string          `json:"primary_domain,omitempty"`
	Domains         []string        `json:"domains,omitempty"`
	Resources       ResourceLimits  `json:"resources"`
	StagingOfAppID  *string         `json:"staging_of_app_id,omitempty"`
}

// UpdateAppRequest carries partial updates for an application.
type UpdateAppRequest struct {
	Name            *string          `json:"name,omitempty"`
	BuildNodeID     *string          `json:"build_node_id,omitempty"`
	TargetNodeID    *string          `json:"target_node_id,omitempty"`
	RuntimeVersion  *string          `json:"runtime_version,omitempty"`
	MigrationPolicy *MigrationPolicy `json:"migration_policy,omitempty"`
	Status          *AppStatus       `json:"status,omitempty"`
	Port            *int             `json:"port,omitempty"`
	PrimaryDomain   *string          `json:"primary_domain,omitempty"`
	Domains         []string         `json:"domains,omitempty"`
	Resources       *ResourceLimits  `json:"resources,omitempty"`
}

// CloneToStagingRequest carries inputs for cloning a production application into an
// isolated staging application within the exact same (ZoneID, SubzoneID) scope.
type CloneToStagingRequest struct {
	Name            string            `json:"name,omitempty"`
	Slug            string            `json:"slug,omitempty"`
	PrimaryDomain   string            `json:"primary_domain"`
	Domains         []string          `json:"domains,omitempty"`
	Port            int               `json:"port,omitempty"`
	TargetNodeID    string            `json:"target_node_id,omitempty"`
	BuildNodeID     string            `json:"build_node_id,omitempty"`
	Resources       *ResourceLimits   `json:"resources,omitempty"`
	MigrationPolicy MigrationPolicy   `json:"migration_policy,omitempty"`
	CloneSecrets    bool              `json:"clone_secrets,omitempty"`
	Secrets         map[string]string `json:"secrets,omitempty"`
	DBAttachment    *AttachDBRequest  `json:"db_attachment,omitempty"`
}

// RegisterDBEngineRequest registers a managed database/cache engine (global_admin only).
type RegisterDBEngineRequest struct {
	Name       string       `json:"name"`
	EngineType DBEngineType `json:"engine_type"`
	Host       string       `json:"host,omitempty"`
	AdminDSN   string       `json:"admin_dsn"`
}

// AttachDBRequest attaches a logical DB/user profile to an app or staging app.
type AttachDBRequest struct {
	EngineID      string `json:"engine_id"`
	LogicalDBName string `json:"logical_db_name"`
	DBUser        string `json:"db_user"`
	EnvPrefix     string `json:"env_prefix"`
	ConnectionDSN string `json:"connection_dsn"`
}

// QuotaRequest specifies requested capacity for quota headroom checks.
type QuotaRequest struct {
	Apps          int `json:"apps"`
	CPUMillicores int `json:"cpu_millicores"`
	MemoryMB      int `json:"memory_mb"`
	DiskGB        int `json:"disk_gb"`
}

// NodeInfo describes the narrow node attributes needed by applications and preflight checks.
type NodeInfo struct {
	ID             string
	Name           string
	Role           string // "build", "runtime", "both"
	Status         string // "online", "offline", "degraded"
	AllowedZoneIDs []string
}

// PreflightRequest carries the 10-step wizard inputs to validate prior to provisioning.
type PreflightRequest struct {
	ZoneID           string       `json:"zone_id"`
	SubzoneID        *string      `json:"subzone_id,omitempty"`
	BuildNodeID      string       `json:"build_node_id,omitempty"`
	TargetNodeID     string       `json:"target_node_id"`
	ProviderID       string       `json:"provider_id"`
	RuntimeVersion   string       `json:"runtime_version,omitempty"`
	PrimaryDomain    string       `json:"primary_domain,omitempty"`
	Domains          []string     `json:"domains,omitempty"`
	Port             int          `json:"port,omitempty"`
	WorkerOnly       bool         `json:"worker_only,omitempty"`
	SkipRuntimeCheck bool         `json:"skip_runtime_check,omitempty"`
	Quota            QuotaRequest `json:"quota"`
}

// PreflightCheck is a single named validation result within PreflightReport.
type PreflightCheck struct {
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

// PreflightReport summarizes all 10-step wizard preflight checks.
type PreflightReport struct {
	Ready  bool             `json:"ready"`
	Checks []PreflightCheck `json:"checks"`
}

// --- Narrow Consumer Interfaces ---

// Authorizer enforces hierarchical 4-scope RBAC fail-closed.
type Authorizer interface {
	CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error)
	AllowedScope(ctx context.Context, userID string) (ScopeFilter, error)
}

// QuotaChecker validates domain ownership and Zone/Subzone resource headroom.
type QuotaChecker interface {
	VerifyDomainAllowed(ctx context.Context, zoneID string, subzoneID *string, fqdn string) error
	CheckQuotaHeadroom(ctx context.Context, zoneID string, subzoneID *string, req QuotaRequest) error
}

// NodeLookup resolves host node metadata for assignment and preflight validation.
type NodeLookup interface {
	GetNode(ctx context.Context, nodeID string) (NodeInfo, error)
}

// RuntimeCatalog verifies whether a runtime provider version is installed on a node.
type RuntimeCatalog interface {
	IsVersionInstalled(ctx context.Context, nodeID, providerID, version string) (bool, error)
}

// NginxDecommissioner optionally removes an application's managed Nginx vhost config
// after the application record is deleted from PostgreSQL.
type NginxDecommissioner interface {
	RemoveAppVhost(ctx context.Context, nodeID, appID string) error
}

// AppCache provides two-tier immutable caching with negative caching and single-flight
// protection for apps:spec:v1:{appId} and apps:domain:v1:{fqdn}.
type AppCache interface {
	GetOrLoadSpec(ctx context.Context, key string, loader func(ctx context.Context) (AppSpec, bool, error)) (AppSpec, bool, error)
	GetOrLoadDomain(ctx context.Context, key string, loader func(ctx context.Context) (DomainRouting, bool, error)) (DomainRouting, bool, error)
	Evict(ctx context.Context, keys []string, tags []string) error
}

// TxContext carries deferred post-commit cache invalidations bound to an active DB transaction.
type TxContext interface {
	DeferEvict(keys []string, tags []string)
}

// TxRunner runs mutations inside an atomic DB transaction and executes deferred evictions
// strictly AFTER commit succeeds (discarding them on error or panic).
type TxRunner interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error
}

// AppStore is the persistence interface over apps_* tables.
type AppStore interface {
	CreateApp(ctx context.Context, app AppSpec) error
	GetApp(ctx context.Context, appID string) (AppSpec, error)
	UpdateApp(ctx context.Context, app AppSpec) error
	DeleteApp(ctx context.Context, appID string) error
	ListAppsByScope(ctx context.Context, scope ScopeFilter) ([]AppSpec, error)
	ResolveDomain(ctx context.Context, fqdn string) (DomainRouting, error)
	ListDependentApps(ctx context.Context, nodeID, providerID, version string) ([]string, error)

	UpsertSecrets(ctx context.Context, appID string, records []SecretRecord) error
	ListSecretRecords(ctx context.Context, appID string) ([]SecretRecord, error)

	CreateDBEngine(ctx context.Context, rec DBEngineRecord) error
	GetDBEngine(ctx context.Context, engineID string) (DBEngineRecord, error)
	ListDBEngines(ctx context.Context) ([]DBEngine, error)

	CreateDBAttachment(ctx context.Context, rec DBAttachmentRecord) error
	ListDBAttachments(ctx context.Context, appID string) ([]DBAttachment, error)
}
