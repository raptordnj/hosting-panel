package observability

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
)

// Domain sentinel errors returned by the observability module.
var (
	ErrNotFound     = errors.New("observability: not found")
	ErrForbidden    = errors.New("observability: forbidden")
	ErrUnauthorized = errors.New("observability: unauthorized")
	ErrInvalidInput = errors.New("observability: invalid input")
	ErrConflict     = errors.New("observability: conflict")
	ErrUnavailable  = errors.New("observability: service unavailable")
)

// Permission constants checked against the narrow Authorizer interface.
const (
	PermAppsRead      = "apps:read"
	PermAppsWrite     = "apps:write"
	PermAppsLifecycle = "apps:lifecycle"
	PermLogsRead      = "logs:read"
)

// Deterministic versioned cache keys, tags, and TTLs (Design Spec §6.3).
const (
	CacheKeyWizardSchemas = "observability:wizard:v1:schemas"
	CacheTagWizardSchemas = "observability:wizard:schemas"

	MetricsSummaryL1TTL   = 30 * time.Second
	MetricsSummaryL2TTL   = 5 * time.Minute
	MetricsSummaryMissTTL = 30 * time.Second

	WizardSchemaL1TTL   = 5 * time.Minute
	WizardSchemaMissTTL = 30 * time.Second

	DefaultLogTailLines       = 100
	MaxLogTailLines           = 10_000
	DefaultDeployPollInterval = 250 * time.Millisecond
)

// CacheKeyMetricsSummary returns the versioned two-tier cache key for an app's metrics rollup.
func CacheKeyMetricsSummary(appID string, window MetricsWindow) string {
	return "telemetry:summary:v1:app:" + appID + ":" + string(window)
}

// CacheTagAnalyticsApp returns the separate analytical cache tag for an application so
// routine transactional mutations (e.g. alert rules, app metadata) do not flush metrics summaries.
func CacheTagAnalyticsApp(appID string) string {
	return "telemetry:analytics:app:" + appID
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

// AppScope carries the narrow application metadata required by observability checks and agent RPCs.
type AppScope struct {
	AppID     string
	ZoneID    string
	SubzoneID *string
	NodeID    string
	UnitName  string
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

// EffectiveUnitName returns UnitName when populated or derives the deterministic fallback unit name.
func (a AppScope) EffectiveUnitName() string {
	if strings.TrimSpace(a.UnitName) != "" {
		return strings.TrimSpace(a.UnitName)
	}
	return "app-" + a.AppID + ".service"
}

// --- Process Controls & Status ---

// ProcessAction enumerates the allowlisted live process control actions.
type ProcessAction string

const (
	ActionStart   ProcessAction = "start"
	ActionStop    ProcessAction = "stop"
	ActionRestart ProcessAction = "restart"
	ActionReload  ProcessAction = "reload"
	ActionEnable  ProcessAction = "enable"
	ActionDisable ProcessAction = "disable"
	ActionDrain   ProcessAction = "drain"
)

// Valid reports whether a is one of the 7 allowlisted control actions.
func (a ProcessAction) Valid() bool {
	switch a {
	case ActionStart, ActionStop, ActionRestart, ActionReload, ActionEnable, ActionDisable, ActionDrain:
		return true
	default:
		return false
	}
}

// ToProtoAction maps a validated ProcessAction to its agentv1.ProcessAction RPC enum.
// Graceful drain delegates to systemd STOP (which sends SIGTERM + TimeoutStopSec).
func (a ProcessAction) ToProtoAction() (agentv1.ProcessAction, bool) {
	switch a {
	case ActionStart:
		return agentv1.ProcessAction_PROCESS_ACTION_START, true
	case ActionStop, ActionDrain:
		return agentv1.ProcessAction_PROCESS_ACTION_STOP, true
	case ActionRestart:
		return agentv1.ProcessAction_PROCESS_ACTION_RESTART, true
	case ActionReload:
		return agentv1.ProcessAction_PROCESS_ACTION_RELOAD, true
	case ActionEnable:
		return agentv1.ProcessAction_PROCESS_ACTION_ENABLE, true
	case ActionDisable:
		return agentv1.ProcessAction_PROCESS_ACTION_DISABLE, true
	default:
		return agentv1.ProcessAction_PROCESS_ACTION_UNSPECIFIED, false
	}
}

// ProcessStatus represents live systemd unit status returned directly by Node Agent (never cached).
type ProcessStatus struct {
	AppID         string     `json:"app_id"`
	NodeID        string     `json:"node_id"`
	UnitName      string     `json:"unit_name"`
	Action        string     `json:"action,omitempty"`
	Status        string     `json:"status"`
	ActiveState   string     `json:"active_state"`
	SubState      string     `json:"sub_state"`
	MainPID       int32      `json:"main_pid"`
	RestartCount  int32      `json:"restart_count"`
	UptimeSeconds int64      `json:"uptime_seconds"`
	LastExitCode  int32      `json:"last_exit_code"`
	LastRestartAt *time.Time `json:"last_restart_at,omitempty"`
}

// --- Live Log & Deployment SSE Streaming ---

// LogSource enumerates the allowlisted live log stream sources.
type LogSource string

const (
	LogSourceJournald    LogSource = "journald"
	LogSourceNginxAccess LogSource = "nginx_access"
	LogSourceNginxError  LogSource = "nginx_error"
	LogSourceBuild       LogSource = "build"
)

// Valid reports whether s is a supported log source.
func (s LogSource) Valid() bool {
	switch s {
	case LogSourceJournald, LogSourceNginxAccess, LogSourceNginxError, LogSourceBuild:
		return true
	default:
		return false
	}
}

// ToProtoSource converts LogSource to its protobuf enum value.
func (s LogSource) ToProtoSource() (agentv1.LogSource, bool) {
	switch s {
	case LogSourceJournald:
		return agentv1.LogSource_LOG_SOURCE_JOURNALD, true
	case LogSourceNginxAccess:
		return agentv1.LogSource_LOG_SOURCE_NGINX_ACCESS, true
	case LogSourceNginxError:
		return agentv1.LogSource_LOG_SOURCE_NGINX_ERROR, true
	case LogSourceBuild:
		return agentv1.LogSource_LOG_SOURCE_BUILD, true
	default:
		return agentv1.LogSource_LOG_SOURCE_UNSPECIFIED, false
	}
}

// LogSourceFromProto converts a protobuf LogSource back to the domain LogSource.
func LogSourceFromProto(src agentv1.LogSource) LogSource {
	switch src {
	case agentv1.LogSource_LOG_SOURCE_JOURNALD:
		return LogSourceJournald
	case agentv1.LogSource_LOG_SOURCE_NGINX_ACCESS:
		return LogSourceNginxAccess
	case agentv1.LogSource_LOG_SOURCE_NGINX_ERROR:
		return LogSourceNginxError
	case agentv1.LogSource_LOG_SOURCE_BUILD:
		return LogSourceBuild
	default:
		return ""
	}
}

// LogStreamRequest configures a unified live log stream.
type LogStreamRequest struct {
	Source      LogSource
	TailLines   int32
	Follow      bool
	SinceUnixMS int64
}

// LogEvent is a single JSON event emitted on the SSE log stream.
type LogEvent struct {
	TimestampUnixMS int64     `json:"timestamp_unix_ms"`
	Timestamp       time.Time `json:"timestamp"`
	Source          LogSource `json:"source"`
	Stream          string    `json:"stream,omitempty"`
	Line            string    `json:"line"`
	UnitName        string    `json:"unit_name,omitempty"`
}

// WorkflowStepProgress captures the state of a single deployment saga stage.
type WorkflowStepProgress struct {
	StageName    string          `json:"stage_name"`
	Status       string          `json:"status"`
	Attempt      int             `json:"attempt"`
	ErrorMessage string          `json:"error_message,omitempty"`
	Output       json.RawMessage `json:"output,omitempty"`
	StartedAt    time.Time       `json:"started_at"`
	FinishedAt   *time.Time      `json:"finished_at,omitempty"`
}

// Clone returns a deep defensive copy of WorkflowStepProgress.
func (s WorkflowStepProgress) Clone() WorkflowStepProgress {
	out := s
	if len(s.Output) > 0 {
		out.Output = make(json.RawMessage, len(s.Output))
		copy(out.Output, s.Output)
	}
	if s.FinishedAt != nil {
		t := *s.FinishedAt
		out.FinishedAt = &t
	}
	return out
}

// WorkflowProgress represents a workflow stage/step snapshot emitted over SSE.
type WorkflowProgress struct {
	WorkflowID                   string                 `json:"workflow_id"`
	WorkflowType                 string                 `json:"workflow_type"`
	AppID                        string                 `json:"app_id,omitempty"`
	ZoneID                       string                 `json:"zone_id,omitempty"`
	SubzoneID                    *string                `json:"subzone_id,omitempty"`
	NodeID                       string                 `json:"node_id,omitempty"`
	Status                       string                 `json:"status"`
	CurrentStage                 string                 `json:"current_stage,omitempty"`
	Attempt                      int                    `json:"attempt"`
	LastError                    string                 `json:"last_error,omitempty"`
	IrreversibleMigrationWarning string                 `json:"irreversible_migration_warning,omitempty"`
	Steps                        []WorkflowStepProgress `json:"steps"`
	UpdatedAt                    time.Time              `json:"updated_at"`
}

// Clone returns a deep defensive copy of WorkflowProgress.
func (p WorkflowProgress) Clone() WorkflowProgress {
	out := p
	if p.SubzoneID != nil {
		s := *p.SubzoneID
		out.SubzoneID = &s
	}
	out.Steps = make([]WorkflowStepProgress, len(p.Steps))
	for i, st := range p.Steps {
		out.Steps[i] = st.Clone()
	}
	return out
}

// IsTerminal reports whether the workflow has reached a final terminal status.
func (p WorkflowProgress) IsTerminal() bool {
	switch strings.ToUpper(strings.TrimSpace(p.Status)) {
	case "SUCCEEDED", "FAILED", "ROLLED_BACK", "DEAD_LETTERED", "CANCELLED":
		return true
	default:
		return false
	}
}

func (p WorkflowProgress) fingerprint() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s|%s|%d|%s|%s|%d|", p.Status, p.CurrentStage, p.Attempt, p.LastError, p.IrreversibleMigrationWarning, p.UpdatedAt.UnixNano())
	for _, st := range p.Steps {
		var fin int64
		if st.FinishedAt != nil {
			fin = st.FinishedAt.UnixNano()
		}
		fmt.Fprintf(&b, "%s:%s:%d:%s:%d;", st.StageName, st.Status, st.Attempt, st.ErrorMessage, fin)
	}
	return b.String()
}

// --- Metrics Summaries & Live Metrics ---

// MetricsWindow enumerates supported analytical summary rollup windows.
type MetricsWindow string

const (
	Window15m MetricsWindow = "15m"
	Window1h  MetricsWindow = "1h"
	Window24h MetricsWindow = "24h"
)

// Valid reports whether w is a supported summary window.
func (w MetricsWindow) Valid() bool {
	switch w {
	case Window15m, Window1h, Window24h:
		return true
	default:
		return false
	}
}

// Duration returns the wall-clock duration corresponding to w.
func (w MetricsWindow) Duration() time.Duration {
	switch w {
	case Window15m:
		return 15 * time.Minute
	case Window1h:
		return time.Hour
	case Window24h:
		return 24 * time.Hour
	default:
		return 0
	}
}

// MetricsSummary is a deeply immutable, value-only analytical metrics rollup cached in
// L1 (30s) + L2 Valkey (5m) under telemetry:summary:v1:app:{appId}:{window}.
// Because all fields are immutable scalar values, L1 hits are strictly zero-copy safe.
type MetricsSummary struct {
	AppID              string        `json:"app_id"`
	Window             MetricsWindow `json:"window"`
	CPUPercent         float64       `json:"cpu_percent"`
	MemoryCurrentBytes uint64        `json:"memory_current_bytes"`
	MemoryMaxBytes     uint64        `json:"memory_max_bytes"`
	MemoryPercent      float64       `json:"memory_percent"`
	OOMKillCount       uint64        `json:"oom_kill_count"`
	DiskUsageBytes     uint64        `json:"disk_usage_bytes"`
	LatencyP50MS       float64       `json:"latency_p50_ms"`
	LatencyP95MS       float64       `json:"latency_p95_ms"`
	LatencyP99MS       float64       `json:"latency_p99_ms"`
	ErrorRate4xx       float64       `json:"error_rate_4xx"`
	ErrorRate5xx       float64       `json:"error_rate_5xx"`
	TotalSamples       int64         `json:"total_samples"`
	HealthySamples     int64         `json:"healthy_samples"`
	Status4xxCount     int64         `json:"status_4xx_count"`
	Status5xxCount     int64         `json:"status_5xx_count"`
	GeneratedAt        time.Time     `json:"generated_at"`
}

// LiveMetrics represents direct uncached cgroup & unit telemetry from NodeAgentPort.GetMetrics.
type LiveMetrics struct {
	AppID              string    `json:"app_id"`
	NodeID             string    `json:"node_id"`
	UnitName           string    `json:"unit_name"`
	CPUUsageUsec       uint64    `json:"cpu_usage_usec"`
	CPUUserUsec        uint64    `json:"cpu_user_usec"`
	CPUSystemUsec      uint64    `json:"cpu_system_usec"`
	MemoryCurrentBytes uint64    `json:"memory_current_bytes"`
	MemoryMaxBytes     uint64    `json:"memory_max_bytes"`
	MemoryPercent      float64   `json:"memory_percent"`
	OOMKillCount       uint64    `json:"oom_kill_count"`
	PIDsCurrent        uint64    `json:"pids_current"`
	DiskUsageBytes     uint64    `json:"disk_usage_bytes"`
	ActiveState        string    `json:"active_state"`
	SubState           string    `json:"sub_state"`
	RestartCount       int32     `json:"restart_count"`
	CollectedAt        time.Time `json:"collected_at"`
}

// ProbeType matches telemetry_probe_results.probe_type CHECK constraint.
type ProbeType string

const (
	ProbeTypeReadiness ProbeType = "readiness"
	ProbeTypeLiveness  ProbeType = "liveness"
)

// Valid reports whether p is a valid probe type.
func (p ProbeType) Valid() bool {
	return p == ProbeTypeReadiness || p == ProbeTypeLiveness
}

// ProbeResultRecord maps directly to a row in telemetry_probe_results.
type ProbeResultRecord struct {
	ID         string    `json:"id"`
	AppID      string    `json:"app_id"`
	NodeID     string    `json:"node_id"`
	ProbeType  ProbeType `json:"probe_type"`
	Healthy    bool      `json:"healthy"`
	StatusCode *int      `json:"status_code,omitempty"`
	LatencyMS  int       `json:"latency_ms"`
	Message    string    `json:"message,omitempty"`
	CheckedAt  time.Time `json:"checked_at"`
}

// Clone returns a deep defensive copy of ProbeResultRecord.
func (r ProbeResultRecord) Clone() ProbeResultRecord {
	out := r
	if r.StatusCode != nil {
		c := *r.StatusCode
		out.StatusCode = &c
	}
	return out
}

// --- Alerts & Alert Rules ---

// AlertRuleType matches telemetry_alert_rules.rule_type CHECK constraint.
type AlertRuleType string

const (
	RuleTypeCrashLoop       AlertRuleType = "crash_loop"
	RuleTypeOOMKill         AlertRuleType = "oom_kill"
	RuleTypeLivenessFailure AlertRuleType = "liveness_failure"
	RuleTypeTLSExpiry       AlertRuleType = "tls_expiry"
	RuleTypeErrorRate5xx    AlertRuleType = "error_rate_5xx"
	RuleTypeDiskQuota       AlertRuleType = "disk_quota"
	RuleTypeDriftDetected   AlertRuleType = "drift_detected"
)

// Valid reports whether r is one of the 7 allowed rule types.
func (r AlertRuleType) Valid() bool {
	switch r {
	case RuleTypeCrashLoop, RuleTypeOOMKill, RuleTypeLivenessFailure,
		RuleTypeTLSExpiry, RuleTypeErrorRate5xx, RuleTypeDiskQuota, RuleTypeDriftDetected:
		return true
	default:
		return false
	}
}

// AlertChannelType matches telemetry_alert_rules.channel_type CHECK constraint.
type AlertChannelType string

const (
	ChannelWebhook   AlertChannelType = "webhook"
	ChannelEmail     AlertChannelType = "email"
	ChannelSlack     AlertChannelType = "slack"
	ChannelPagerDuty AlertChannelType = "pagerduty"
)

// Valid reports whether c is one of the 4 allowed channel types.
func (c AlertChannelType) Valid() bool {
	switch c {
	case ChannelWebhook, ChannelEmail, ChannelSlack, ChannelPagerDuty:
		return true
	default:
		return false
	}
}

// AlertSeverity matches telemetry_alerts.severity CHECK constraint.
type AlertSeverity string

const (
	SeverityInfo     AlertSeverity = "info"
	SeverityWarning  AlertSeverity = "warning"
	SeverityCritical AlertSeverity = "critical"
)

// Valid reports whether s is a valid alert severity.
func (s AlertSeverity) Valid() bool {
	return s == SeverityInfo || s == SeverityWarning || s == SeverityCritical
}

// AlertStatus matches telemetry_alerts.status CHECK constraint.
type AlertStatus string

const (
	AlertStatusActive       AlertStatus = "active"
	AlertStatusAcknowledged AlertStatus = "acknowledged"
	AlertStatusResolved     AlertStatus = "resolved"
)

// Valid reports whether s is a valid alert status.
func (s AlertStatus) Valid() bool {
	return s == AlertStatusActive || s == AlertStatusAcknowledged || s == AlertStatusResolved
}

// AlertRule is the public API representation of a row in telemetry_alert_rules.
// Encrypted channel config secrets are never exposed; only HasChannelConfig is returned.
type AlertRule struct {
	ID               string           `json:"id"`
	ZoneID           *string          `json:"zone_id,omitempty"`
	SubzoneID        *string          `json:"subzone_id,omitempty"`
	AppID            *string          `json:"app_id,omitempty"`
	Name             string           `json:"name"`
	RuleType         AlertRuleType    `json:"rule_type"`
	Threshold        json.RawMessage  `json:"threshold"`
	ChannelType      AlertChannelType `json:"channel_type"`
	HasChannelConfig bool             `json:"has_channel_config"`
	Enabled          bool             `json:"enabled"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

// Clone returns a deep defensive copy of AlertRule.
func (r AlertRule) Clone() AlertRule {
	out := r
	out.ZoneID = cloneStringPtr(r.ZoneID)
	out.SubzoneID = cloneStringPtr(r.SubzoneID)
	out.AppID = cloneStringPtr(r.AppID)
	if len(r.Threshold) > 0 {
		out.Threshold = make(json.RawMessage, len(r.Threshold))
		copy(out.Threshold, r.Threshold)
	}
	return out
}

// AlertRuleRecord is the persistence representation including encrypted channel configuration.
type AlertRuleRecord struct {
	Rule                    AlertRule
	ChannelConfigCiphertext []byte
}

// Clone returns a deep defensive copy of AlertRuleRecord.
func (r AlertRuleRecord) Clone() AlertRuleRecord {
	out := AlertRuleRecord{
		Rule: r.Rule.Clone(),
	}
	if len(r.ChannelConfigCiphertext) > 0 {
		out.ChannelConfigCiphertext = make([]byte, len(r.ChannelConfigCiphertext))
		copy(out.ChannelConfigCiphertext, r.ChannelConfigCiphertext)
	}
	return out
}

// CreateAlertRuleRequest carries inputs for POST /api/v1/alert-rules.
type CreateAlertRuleRequest struct {
	ZoneID        *string          `json:"zone_id,omitempty"`
	SubzoneID     *string          `json:"subzone_id,omitempty"`
	AppID         *string          `json:"app_id,omitempty"`
	Name          string           `json:"name"`
	RuleType      AlertRuleType    `json:"rule_type"`
	Threshold     json.RawMessage  `json:"threshold,omitempty"`
	ChannelType   AlertChannelType `json:"channel_type"`
	ChannelConfig json.RawMessage  `json:"channel_config,omitempty"`
	Enabled       *bool            `json:"enabled,omitempty"`
}

// Alert represents a row in telemetry_alerts.
type Alert struct {
	ID               string          `json:"id"`
	RuleID           *string         `json:"rule_id,omitempty"`
	AppID            *string         `json:"app_id,omitempty"`
	NodeID           *string         `json:"node_id,omitempty"`
	Severity         AlertSeverity   `json:"severity"`
	Status           AlertStatus     `json:"status"`
	Summary          string          `json:"summary"`
	Details          json.RawMessage `json:"details,omitempty"`
	FiredAt          time.Time       `json:"fired_at"`
	ResolvedAt       *time.Time      `json:"resolved_at,omitempty"`
	LastDispatchedAt *time.Time      `json:"last_dispatched_at,omitempty"`
}

// Clone returns a deep defensive copy of Alert.
func (a Alert) Clone() Alert {
	out := a
	out.RuleID = cloneStringPtr(a.RuleID)
	out.AppID = cloneStringPtr(a.AppID)
	out.NodeID = cloneStringPtr(a.NodeID)
	if len(a.Details) > 0 {
		out.Details = make(json.RawMessage, len(a.Details))
		copy(out.Details, a.Details)
	}
	if a.ResolvedAt != nil {
		t := *a.ResolvedAt
		out.ResolvedAt = &t
	}
	if a.LastDispatchedAt != nil {
		t := *a.LastDispatchedAt
		out.LastDispatchedAt = &t
	}
	return out
}

// ActiveAlertFilter scopes queries against telemetry_alerts (and telemetry_alert_rules).
type ActiveAlertFilter struct {
	All    bool
	AppID  string
	Scope  ScopeFilter
	AppIDs []string
}

// AlertRuleFilter scopes queries against telemetry_alert_rules.
type AlertRuleFilter struct {
	All    bool
	AppID  string
	Scope  ScopeFilter
	AppIDs []string
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	s := *p
	return &s
}

// --- Narrow Consumer Interfaces ---

// Authorizer enforces hierarchical 4-scope RBAC fail-closed.
type Authorizer interface {
	CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error)
	AllowedScope(ctx context.Context, userID string) (ScopeFilter, error)
}

// AppScopeLookup resolves an application's ZoneID, SubzoneID, NodeID, and UnitName
// (returning ErrNotFound fail-closed if unknown or inaccessible) and enumerates authorized app IDs.
type AppScopeLookup interface {
	GetAppScope(ctx context.Context, appID string) (AppScope, error)
	ListAppIDsByScope(ctx context.Context, scope ScopeFilter) ([]string, error)
}

// ActiveReleaseLookup optionally resolves the live active release ID for an application so
// process controls, metrics, and log streams target app-<appId>-<releaseId>.service.
type ActiveReleaseLookup interface {
	GetActiveReleaseID(ctx context.Context, appID string) (string, bool, error)
}

// NodeAgentPort is the narrow RPC port to the privileged Node Agent for live process controls,
// live cgroup metrics, and live log streaming.
type NodeAgentPort interface {
	ManageProcess(ctx context.Context, nodeID string, req *agentv1.ManageProcessRequest) (*agentv1.ManageProcessResponse, error)
	GetMetrics(ctx context.Context, nodeID string, req *agentv1.GetMetricsRequest) (*agentv1.GetMetricsResponse, error)
	StreamLogs(ctx context.Context, nodeID string, req *agentv1.StreamLogsRequest, onChunk func(chunk *agentv1.LogChunk) error) error
}

// WorkflowReader reads workflow stage and step progress for GET /api/v1/deployments/{id}/stream.
type WorkflowReader interface {
	GetWorkflowProgress(ctx context.Context, workflowID string) (WorkflowProgress, error)
}

// MetricsSummaryCache provides two-tier L1+L2 caching (L1=30s, L2=5m, Miss=30s)
// under key telemetry:summary:v1:app:{appId}:{window} with separate analytics tag
// telemetry:analytics:app:{appId}.
type MetricsSummaryCache interface {
	GetOrLoadSummary(ctx context.Context, key string, appID string, loader func(ctx context.Context) (MetricsSummary, bool, error)) (MetricsSummary, bool, error)
	Evict(ctx context.Context, keys []string, tags []string) error
}

// WizardSchemaCache provides strictly L1-only caching (DisableL2=true, L1=5m, Miss=30s)
// under key observability:wizard:v1:schemas.
type WizardSchemaCache interface {
	GetOrLoadWizardSchemas(ctx context.Context, key string, loader func(ctx context.Context) (*WizardSchemaCatalogSnapshot, bool, error)) (*WizardSchemaCatalogSnapshot, bool, error)
}

// TxContext carries deferred post-commit cache invalidations bound to an active DB transaction.
type TxContext interface {
	DeferEvict(keys []string, tags []string)
}

// TxRunner runs mutations inside an atomic DB transaction and executes deferred evictions
// strictly AFTER commit succeeds (discarding them on rollback or panic).
type TxRunner interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error
}

// Store is the persistence interface strictly over telemetry_probe_results,
// telemetry_alert_rules, and telemetry_alerts ONLY.
type Store interface {
	RecordProbeResult(ctx context.Context, rec ProbeResultRecord) error
	ComputeMetricsSummary(ctx context.Context, appID string, window MetricsWindow, since time.Time) (MetricsSummary, bool, error)

	CreateAlertRule(ctx context.Context, rec AlertRuleRecord) error
	GetAlertRule(ctx context.Context, ruleID string) (AlertRuleRecord, error)
	ListAlertRules(ctx context.Context, filter AlertRuleFilter) ([]AlertRule, error)
	DeleteAlertRule(ctx context.Context, ruleID string) error

	CreateAlert(ctx context.Context, alert Alert) error
	ListActiveAlerts(ctx context.Context, filter ActiveAlertFilter) ([]Alert, error)
}
