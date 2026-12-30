package backups

import (
	"context"
	"errors"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
)

// Domain sentinel errors returned by the backups module.
var (
	ErrNotFound     = errors.New("backups: not found")
	ErrForbidden    = errors.New("backups: forbidden")
	ErrInvalidInput = errors.New("backups: invalid input")
	ErrConflict     = errors.New("backups: conflict")
	ErrUnavailable  = errors.New("backups: service unavailable")
)

// Permission constants checked against the narrow Authorizer interface.
const (
	PermAppsRead            = "apps:read"
	PermAppsWrite           = "apps:write"
	PermBackupTargetsManage = "backups:targets:manage"
)

// Deterministic versioned cache keys, tags, and TTL defaults (Global High-RPS Cache Policy).
const (
	CacheKeyTargets = "backups:targets:v1:all"
	CacheTagTargets = "backups:targets"

	DefaultL1TTL   = 30 * time.Second
	DefaultL2TTL   = 10 * time.Minute
	DefaultMissTTL = 30 * time.Second

	MaskedSecretValue     = "********"
	DefaultRetentionCount = 7
	MaxRetentionCount     = 365
)

// CacheKeyPolicy returns the deterministic versioned cache key for an app's backup policy.
func CacheKeyPolicy(appID string) string {
	return "backups:policy:v1:" + appID
}

// CacheTagApp returns the transactional cache tag for an app's backup policy.
func CacheTagApp(appID string) string {
	return "backups:app:" + appID
}

// TargetKind identifies a supported backup storage backend.
type TargetKind string

const (
	TargetKindLocal TargetKind = "local"
	TargetKindS3    TargetKind = "s3"
)

// SnapshotStatus identifies the lifecycle state of a backup snapshot.
type SnapshotStatus string

const (
	SnapshotStatusPending   SnapshotStatus = "pending"
	SnapshotStatusRunning   SnapshotStatus = "running"
	SnapshotStatusCompleted SnapshotStatus = "completed"
	SnapshotStatusSucceeded SnapshotStatus = "succeeded"
	SnapshotStatusFailed    SnapshotStatus = "failed"
	SnapshotStatusRestoring SnapshotStatus = "restoring"
	SnapshotStatusDeleted   SnapshotStatus = "deleted"
)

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
		for _, z := range f.ZoneOnlyIDs {
			if z == zoneID {
				return true
			}
		}
		return false
	}
	for _, ref := range f.SubzoneOnly {
		if ref.ZoneID == zoneID && ref.SubzoneID == *subzoneID {
			return true
		}
	}
	return false
}

// AppScope carries narrow application metadata needed for RBAC scoping and backup RPCs.
type AppScope struct {
	AppID     string
	ZoneID    string
	SubzoneID *string
	NodeID    string
	AppDir    string
	UID       int32
	GID       int32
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

// EffectiveAppDir returns AppDir if set, or the deterministic default host app path.
func (a AppScope) EffectiveAppDir() string {
	if a.AppDir != "" {
		return a.AppDir
	}
	return "/srv/apps/" + a.AppID
}

// --- Domain Models & DTOs ---

// TargetConfig holds plaintext target configuration encrypted at rest in backup_targets.config_ciphertext.
// Plaintext TargetConfig is NEVER returned on GET endpoints or placed in any cache.
type TargetConfig struct {
	LocalPath       string `json:"local_path,omitempty"`
	Endpoint        string `json:"endpoint,omitempty"`
	Region          string `json:"region,omitempty"`
	Bucket          string `json:"bucket,omitempty"`
	Prefix          string `json:"prefix,omitempty"`
	AccessKeyID     string `json:"access_key_id,omitempty"`
	SecretAccessKey string `json:"secret_access_key,omitempty"`
	ForcePathStyle  bool   `json:"force_path_style,omitempty"`
}

// MaskedTargetConfig is the credential-safe target configuration returned by GET and cached in L1/L2.
type MaskedTargetConfig struct {
	LocalPath       string `json:"local_path,omitempty"`
	Endpoint        string `json:"endpoint,omitempty"`
	Region          string `json:"region,omitempty"`
	Bucket          string `json:"bucket,omitempty"`
	Prefix          string `json:"prefix,omitempty"`
	AccessKeyID     string `json:"access_key_id,omitempty"`
	SecretAccessKey string `json:"secret_access_key,omitempty"`
	HasCredentials  bool   `json:"has_credentials,omitempty"`
	ForcePathStyle  bool   `json:"force_path_style,omitempty"`
}

// Mask converts a TargetConfig into a MaskedTargetConfig stripping all secret credentials.
func (c TargetConfig) Mask() MaskedTargetConfig {
	m := MaskedTargetConfig{
		LocalPath:      c.LocalPath,
		Endpoint:       c.Endpoint,
		Region:         c.Region,
		Bucket:         c.Bucket,
		Prefix:         c.Prefix,
		ForcePathStyle: c.ForcePathStyle,
	}
	if c.AccessKeyID != "" {
		m.AccessKeyID = MaskedSecretValue
		m.HasCredentials = true
	}
	if c.SecretAccessKey != "" {
		m.SecretAccessKey = MaskedSecretValue
		m.HasCredentials = true
	}
	return m
}

// BackupTarget is the immutable masked view of a configured storage target.
type BackupTarget struct {
	ID        string             `json:"id"`
	Name      string             `json:"name"`
	Kind      TargetKind         `json:"kind"`
	Config    MaskedTargetConfig `json:"config"`
	IsDefault bool               `json:"is_default"`
	CreatedAt time.Time          `json:"created_at"`
	UpdatedAt time.Time          `json:"updated_at"`
}

// BackupTargetRecord is the persistence representation storing encrypted config_ciphertext.
type BackupTargetRecord struct {
	ID               string
	Name             string
	Kind             TargetKind
	ConfigCiphertext []byte
	IsDefault        bool
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// Clone returns a deep defensive copy of BackupTargetRecord.
func (r BackupTargetRecord) Clone() BackupTargetRecord {
	out := r
	if len(r.ConfigCiphertext) > 0 {
		out.ConfigCiphertext = make([]byte, len(r.ConfigCiphertext))
		copy(out.ConfigCiphertext, r.ConfigCiphertext)
	}
	return out
}

// TargetListSnapshot is the immutable cached snapshot stored under backups:targets:v1:all.
type TargetListSnapshot struct {
	Items []BackupTarget `json:"items"`
}

// Clone returns a deep defensive copy of TargetListSnapshot.
func (s TargetListSnapshot) Clone() TargetListSnapshot {
	if len(s.Items) == 0 {
		return TargetListSnapshot{Items: []BackupTarget{}}
	}
	items := make([]BackupTarget, len(s.Items))
	copy(items, s.Items)
	return TargetListSnapshot{Items: items}
}

// BackupPolicy is the immutable per-app scheduled backup policy cached under backups:policy:v1:{appId}.
type BackupPolicy struct {
	ID               string    `json:"id"`
	AppID            string    `json:"app_id"`
	TargetID         string    `json:"target_id"`
	Schedule         string    `json:"schedule"`
	IncludeFiles     bool      `json:"include_files"`
	IncludeDatabases bool      `json:"include_databases"`
	RetentionCount   int       `json:"retention_count"`
	Enabled          bool      `json:"enabled"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// Clone returns a value copy of BackupPolicy.
func (p BackupPolicy) Clone() BackupPolicy {
	return p
}

// BackupSnapshot describes a live or historical backup snapshot (NEVER cached — strict no-store).
type BackupSnapshot struct {
	ID           string         `json:"id"`
	AppID        string         `json:"app_id"`
	PolicyID     *string        `json:"policy_id,omitempty"`
	TargetID     *string        `json:"target_id,omitempty"`
	Status       SnapshotStatus `json:"status"`
	Kind         string         `json:"kind"`
	StoragePath  string         `json:"storage_path"`
	SizeBytes    int64          `json:"size_bytes"`
	SHA256       string         `json:"sha256,omitempty"`
	Encrypted    bool           `json:"encrypted"`
	ErrorMessage string         `json:"error_message,omitempty"`
	StartedAt    *time.Time     `json:"started_at,omitempty"`
	CompletedAt  *time.Time     `json:"completed_at,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
}

// Clone returns a deep defensive copy of BackupSnapshot.
func (s BackupSnapshot) Clone() BackupSnapshot {
	out := s
	if s.PolicyID != nil {
		v := *s.PolicyID
		out.PolicyID = &v
	}
	if s.TargetID != nil {
		v := *s.TargetID
		out.TargetID = &v
	}
	if s.StartedAt != nil {
		v := *s.StartedAt
		out.StartedAt = &v
	}
	if s.CompletedAt != nil {
		v := *s.CompletedAt
		out.CompletedAt = &v
	}
	return out
}

// CreateTargetRequest registers a new local or S3/R2/MinIO/B2 backup storage target (global_admin only).
type CreateTargetRequest struct {
	Name      string       `json:"name"`
	Kind      TargetKind   `json:"kind"`
	Config    TargetConfig `json:"config"`
	IsDefault bool         `json:"is_default,omitempty"`
}

// UpsertPolicyRequest creates or updates an application's backup policy.
type UpsertPolicyRequest struct {
	TargetID         string `json:"target_id"`
	Schedule         string `json:"schedule"`
	IncludeFiles     *bool  `json:"include_files,omitempty"`
	IncludeDatabases *bool  `json:"include_databases,omitempty"`
	RetentionCount   int    `json:"retention_count,omitempty"`
	Enabled          *bool  `json:"enabled,omitempty"`
}

// TriggerBackupRequest configures an on-demand backup snapshot.
type TriggerBackupRequest struct {
	TargetID         string `json:"target_id,omitempty"`
	IncludeFiles     *bool  `json:"include_files,omitempty"`
	IncludeDatabases *bool  `json:"include_databases,omitempty"`
	Kind             string `json:"kind,omitempty"`
	Encrypt          *bool  `json:"encrypt,omitempty"`
}

// RestoreBackupRequest configures restoring a backup snapshot onto the app's node.
type RestoreBackupRequest struct {
	RestoreFiles     *bool `json:"restore_files,omitempty"`
	RestoreDatabases *bool `json:"restore_databases,omitempty"`
}

// RestoreBackupResult reports the result of a backup restore operation.
type RestoreBackupResult struct {
	SnapshotID        string    `json:"snapshot_id"`
	AppID             string    `json:"app_id"`
	Restored          bool      `json:"restored"`
	FilesRestored     int32     `json:"files_restored"`
	DatabasesRestored int32     `json:"databases_restored"`
	CompletedAt       time.Time `json:"completed_at"`
	Message           string    `json:"message,omitempty"`
}

// --- Narrow Consumer Interfaces ---

// Authorizer enforces hierarchical 4-scope RBAC fail-closed.
type Authorizer interface {
	CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error)
	AllowedScope(ctx context.Context, userID string) (ScopeFilter, error)
}

// AppScopeLookup resolves an application's tenancy scope, target node ID, and app dir.
type AppScopeLookup interface {
	GetAppScope(ctx context.Context, appID string) (AppScope, error)
}

// DatabaseSpecLookup resolves decrypted database specs attached to an app for consistent DB dumps/restores.
type DatabaseSpecLookup interface {
	ListBackupDatabaseSpecs(ctx context.Context, appID string) ([]*agentv1.BackupDatabaseSpec, error)
}

// NodeAgentPort delegates real backup creation and restore operations to the target node-agent over gRPC.
type NodeAgentPort interface {
	CreateAppBackup(ctx context.Context, nodeID string, req *agentv1.CreateAppBackupRequest) (*agentv1.CreateAppBackupResponse, error)
	RestoreAppBackup(ctx context.Context, nodeID string, req *agentv1.RestoreAppBackupRequest) (*agentv1.RestoreAppBackupResponse, error)
}

// BackupCache provides two-tier immutable caching with single-flight protection for
// backups:targets:v1:all and backups:policy:v1:{appId}. Snapshots are NEVER cached.
type BackupCache interface {
	GetOrLoadTargets(ctx context.Context, key string, loader func(ctx context.Context) (TargetListSnapshot, bool, error)) (TargetListSnapshot, bool, error)
	GetOrLoadPolicy(ctx context.Context, key string, loader func(ctx context.Context) (BackupPolicy, bool, error)) (BackupPolicy, bool, error)
	Evict(ctx context.Context, keys []string, tags []string) error
}

// TxContext stages post-commit cache invalidations bound to an active DB transaction.
type TxContext interface {
	DeferEvict(keys []string, tags []string)
}

// TxRunner runs mutations inside an atomic DB transaction and executes deferred evictions
// strictly AFTER commit succeeds (discarding them on error or panic).
type TxRunner interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error
}

// BackupStore is the persistence interface over backup_targets, backup_policies, and backup_snapshots.
type BackupStore interface {
	CreateTarget(ctx context.Context, rec BackupTargetRecord) error
	GetTarget(ctx context.Context, targetID string) (BackupTargetRecord, error)
	GetDefaultTarget(ctx context.Context) (BackupTargetRecord, error)
	ListTargetRecords(ctx context.Context) ([]BackupTargetRecord, error)
	DeleteTarget(ctx context.Context, targetID string) error

	GetPolicy(ctx context.Context, appID string) (BackupPolicy, error)
	UpsertPolicy(ctx context.Context, policy BackupPolicy) (BackupPolicy, error)

	CreateSnapshot(ctx context.Context, snap BackupSnapshot) error
	UpdateSnapshot(ctx context.Context, snap BackupSnapshot) error
	GetSnapshot(ctx context.Context, appID, snapshotID string) (BackupSnapshot, error)
	ListSnapshots(ctx context.Context, appID string) ([]BackupSnapshot, error)
	DeleteSnapshot(ctx context.Context, appID, snapshotID string) error
}
