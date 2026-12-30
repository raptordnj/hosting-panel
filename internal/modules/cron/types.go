package cron

import (
	"context"
	"errors"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
)

// Domain sentinel errors returned by the cron module.
var (
	ErrNotFound     = errors.New("cron: not found")
	ErrForbidden    = errors.New("cron: forbidden")
	ErrUnauthorized = errors.New("cron: unauthorized")
	ErrInvalidInput = errors.New("cron: invalid input")
	ErrConflict     = errors.New("cron: conflict")
	ErrUnavailable  = errors.New("cron: service unavailable")
)

// Permission constants checked against the narrow Authorizer interface.
const (
	PermAppsRead  = "apps:read"
	PermAppsWrite = "apps:write"
)

// Global High-RPS Cache Policy defaults and operational limits for cron jobs.
const (
	DefaultCacheL1TTL   = 30 * time.Second
	DefaultCacheL2TTL   = 10 * time.Minute
	DefaultCacheMissTTL = 30 * time.Second

	DefaultTimeoutSeconds = 300
	MaxTimeoutSeconds     = 86400
	DefaultMemoryMaxMB    = 256

	DefaultRunsLimit  = 50
	MaxRunsLimit      = 200
	MaxJobNameLen     = 120
	MaxScheduleLen    = 128
	MaxArgvCount      = 64
	MaxArgvTotalBytes = 8192
	MaxRunOutputBytes = 256 * 1024
	MaxOutputTailLen  = 4096
)

// CacheKeyApp returns the deterministic versioned cache key for an app's cron jobs snapshot.
func CacheKeyApp(appID string) string {
	return "cron:app:v1:" + appID
}

// CacheTagApp returns the transactional cache tag for an app's cron jobs snapshot.
func CacheTagApp(appID string) string {
	return "cron:app:" + appID
}

// --- 4-Scope Hierarchical Tenancy Types ---

// SubzoneRef uniquely identifies a Subzone within its parent Zone.
type SubzoneRef struct {
	ZoneID    string
	SubzoneID string
}

// ScopeFilter expresses fail-closed 4-scope RBAC visibility across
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

// AppScope carries the narrow application metadata required by cron RBAC and node-agent RPCs.
type AppScope struct {
	AppID           string
	ShortID         string
	ZoneID          string
	SubzoneID       *string
	NodeID          string
	WorkingDir      string
	Username        string
	GroupName       string
	EnvironmentFile string
	MemoryMaxMB     int64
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

// EffectiveShortID returns ShortID when set or derives a safe lowercase suffix from AppID.
func (a AppScope) EffectiveShortID() string {
	if s := strings.TrimSpace(a.ShortID); s != "" {
		return s
	}
	var b strings.Builder
	for _, r := range strings.ToLower(a.AppID) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_':
			b.WriteRune(r)
		case r == '-':
			b.WriteByte('_')
		}
		if b.Len() >= 20 {
			break
		}
	}
	if b.Len() == 0 {
		return "app"
	}
	return b.String()
}

// --- Cron Job & Run Domain Models ---

// CronJob represents a scheduled systemd.timer job in cron_jobs.
type CronJob struct {
	ID             string     `json:"id"`
	AppID          string     `json:"app_id"`
	Name           string     `json:"name"`
	Schedule       string     `json:"schedule"`
	CommandArgv    []string   `json:"command_argv"`
	Enabled        bool       `json:"enabled"`
	TimeoutSeconds int        `json:"timeout_seconds"`
	LastRunAt      *time.Time `json:"last_run_at,omitempty"`
	LastExitCode   *int       `json:"last_exit_code,omitempty"`
	LastOutputTail string     `json:"last_output_tail,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// Clone returns a deeply isolated copy of CronJob so cached snapshots are never mutated.
func (j CronJob) Clone() CronJob {
	out := j
	if j.CommandArgv != nil {
		out.CommandArgv = make([]string, len(j.CommandArgv))
		copy(out.CommandArgv, j.CommandArgv)
	}
	if j.LastRunAt != nil {
		t := *j.LastRunAt
		out.LastRunAt = &t
	}
	if j.LastExitCode != nil {
		code := *j.LastExitCode
		out.LastExitCode = &code
	}
	return out
}

// JobsSnapshot is the deeply immutable snapshot cached under cron:app:v1:{appId}.
type JobsSnapshot struct {
	AppID string    `json:"app_id"`
	Jobs  []CronJob `json:"jobs"`
}

// Clone returns a deeply isolated copy of JobsSnapshot.
func (s JobsSnapshot) Clone() JobsSnapshot {
	out := JobsSnapshot{
		AppID: s.AppID,
		Jobs:  make([]CronJob, len(s.Jobs)),
	}
	for i, j := range s.Jobs {
		out.Jobs[i] = j.Clone()
	}
	return out
}

// CronRun represents a single live execution record in cron_runs (STRICT no-store, never cached).
type CronRun struct {
	ID          string     `json:"id"`
	JobID       string     `json:"job_id"`
	AppID       string     `json:"app_id"`
	StartedAt   time.Time  `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	ExitCode    *int       `json:"exit_code,omitempty"`
	Output      string     `json:"output"`
	TriggeredBy string     `json:"triggered_by"`
}

// Clone returns a deeply isolated copy of CronRun.
func (r CronRun) Clone() CronRun {
	out := r
	if r.FinishedAt != nil {
		t := *r.FinishedAt
		out.FinishedAt = &t
	}
	if r.ExitCode != nil {
		code := *r.ExitCode
		out.ExitCode = &code
	}
	return out
}

// CreateJobRequest carries inputs for POST /api/v1/apps/{id}/cron.
type CreateJobRequest struct {
	Name           string   `json:"name"`
	Schedule       string   `json:"schedule"`
	CommandArgv    []string `json:"command_argv"`
	Enabled        *bool    `json:"enabled,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
}

// UpdateJobRequest carries partial updates for PATCH /api/v1/apps/{id}/cron/{jobId}.
type UpdateJobRequest struct {
	Name           *string  `json:"name,omitempty"`
	Schedule       *string  `json:"schedule,omitempty"`
	CommandArgv    []string `json:"command_argv,omitempty"`
	Enabled        *bool    `json:"enabled,omitempty"`
	TimeoutSeconds *int     `json:"timeout_seconds,omitempty"`
}

// --- Narrow Consumer Interfaces ---

// Authorizer enforces hierarchical 4-scope RBAC fail-closed.
type Authorizer interface {
	CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error)
	AllowedScope(ctx context.Context, userID string) (ScopeFilter, error)
}

// AppScopeLookup resolves an application's scope and host runtime coordinates,
// returning ErrNotFound fail-closed if unknown or inaccessible.
type AppScopeLookup interface {
	GetAppScope(ctx context.Context, appID string) (AppScope, error)
}

// NodeAgentPort is the narrow RPC port to node-agent for systemd.timer cron management.
type NodeAgentPort interface {
	ApplyCronUnit(ctx context.Context, nodeID string, req *agentv1.ApplyCronUnitRequest) (*agentv1.ApplyCronUnitResponse, error)
	RemoveCronUnit(ctx context.Context, nodeID string, req *agentv1.RemoveCronUnitRequest) (*agentv1.RemoveCronUnitResponse, error)
	RunCronNow(ctx context.Context, nodeID string, req *agentv1.RunCronNowRequest) (*agentv1.RunCronNowResponse, error)
}

// Cache provides two-tier immutable L1+L2 caching with single-flight coalescing
// and negative caching for cron:app:v1:{appId}.
// Live run executions (cron_runs) are NEVER cached.
type Cache interface {
	GetOrLoadJobs(ctx context.Context, key string, appID string, loader func(ctx context.Context) (JobsSnapshot, bool, error)) (JobsSnapshot, bool, error)
	Evict(ctx context.Context, keys []string, tags []string) error
}

// TxContext carries deferred post-commit cache invalidations bound to an active DB transaction.
type TxContext interface {
	DeferEvict(keys []string, tags []string)
}

// TxRunner executes mutations inside an atomic DB transaction and flushes deferred
// evictions strictly AFTER commit succeeds (discarding them on error or panic).
type TxRunner interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error
}

// Store is the persistence interface strictly over cron_jobs and cron_runs.
type Store interface {
	CreateJob(ctx context.Context, job CronJob) error
	GetJob(ctx context.Context, appID, jobID string) (CronJob, error)
	ListJobs(ctx context.Context, appID string) ([]CronJob, error)
	UpdateJob(ctx context.Context, job CronJob) error
	DeleteJob(ctx context.Context, appID, jobID string) error

	RecordRun(ctx context.Context, run CronRun, outputTail string) error
	ListRuns(ctx context.Context, appID, jobID string, limit int) ([]CronRun, error)
}
