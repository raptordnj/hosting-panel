package sdk

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// AddonTier identifies the execution isolation tier of an addon.
type AddonTier string

const (
	// TierBuiltIn runs compiled-in Go addons in-process behind bulkhead & circuit breaker guards.
	TierBuiltIn AddonTier = "built_in"
	// TierOutOfProcess runs addons as isolated OS processes communicating over IPC/gRPC.
	TierOutOfProcess AddonTier = "out_of_process"
	// TierWASM runs addons inside a sandboxed WebAssembly runtime.
	TierWASM AddonTier = "wasm"
)

// IsValid reports whether t is a supported AddonTier.
func (t AddonTier) IsValid() bool {
	switch t {
	case TierBuiltIn, TierOutOfProcess, TierWASM:
		return true
	default:
		return false
	}
}

// AddonStatus represents the lifecycle state persisted in core_addons.
type AddonStatus string

const (
	StatusInstalled AddonStatus = "installed"
	StatusEnabled   AddonStatus = "enabled"
	StatusDisabled  AddonStatus = "disabled"
	StatusDegraded  AddonStatus = "degraded"
	StatusIsolated  AddonStatus = "isolated"
)

// IsValid reports whether s is a valid AddonStatus.
func (s AddonStatus) IsValid() bool {
	switch s {
	case StatusInstalled, StatusEnabled, StatusDisabled, StatusDegraded, StatusIsolated:
		return true
	default:
		return false
	}
}

// HealthState represents an addon's runtime health probe classification.
type HealthState string

const (
	HealthHealthy  HealthState = "healthy"
	HealthDegraded HealthState = "degraded"
	HealthIsolated HealthState = "isolated"
	HealthUnknown  HealthState = "unknown"
)

// IsValid reports whether h is a recognized HealthState.
func (h HealthState) IsValid() bool {
	switch h {
	case HealthHealthy, HealthDegraded, HealthIsolated, HealthUnknown:
		return true
	default:
		return false
	}
}

// HealthStatus is returned by Addon.Health probes.
type HealthStatus struct {
	State     HealthState       `json:"state"`
	Message   string            `json:"message,omitempty"`
	Details   map[string]string `json:"details,omitempty"`
	CheckedAt time.Time         `json:"checked_at,omitempty"`
}

// UISlotID identifies one of the 8 fixed micro-frontend UI extension slots.
type UISlotID string

const (
	SlotSidebarPrimary        UISlotID = "sidebar.primary"
	SlotSidebarServer         UISlotID = "sidebar.server"
	SlotDashboardHealthCards  UISlotID = "dashboard.health_cards"
	SlotDashboardWidgets      UISlotID = "dashboard.widgets"
	SlotSiteDeckTabs          UISlotID = "site_deck.tabs"
	SlotWizardAppTypes        UISlotID = "wizard.app_types"
	SlotCommandPaletteActions UISlotID = "command_palette.actions"
	SlotSettingsPanels        UISlotID = "settings.panels"
)

// ValidUISlots returns all 8 supported UI extension slot IDs in canonical order.
func ValidUISlots() []UISlotID {
	return []UISlotID{
		SlotSidebarPrimary,
		SlotSidebarServer,
		SlotDashboardHealthCards,
		SlotDashboardWidgets,
		SlotSiteDeckTabs,
		SlotWizardAppTypes,
		SlotCommandPaletteActions,
		SlotSettingsPanels,
	}
}

// IsValid reports whether s is one of the 8 supported UI extension slots.
func (s UISlotID) IsValid() bool {
	switch s {
	case SlotSidebarPrimary,
		SlotSidebarServer,
		SlotDashboardHealthCards,
		SlotDashboardWidgets,
		SlotSiteDeckTabs,
		SlotWizardAppTypes,
		SlotCommandPaletteActions,
		SlotSettingsPanels:
		return true
	default:
		return false
	}
}

// CgroupLimits specifies optional Linux cgroup v2 resource ceilings for out-of-process addons.
type CgroupLimits struct {
	CPUQuotaPercent int   `json:"cpu_quota_percent,omitempty"`
	MemoryMaxMB     int64 `json:"memory_max_mb,omitempty"`
	TasksMax        int64 `json:"tasks_max,omitempty"`
	IOReadBPS       int64 `json:"io_read_bps,omitempty"`
	IOWriteBPS      int64 `json:"io_write_bps,omitempty"`
}

// CapabilitySpec explicitly declares every platform capability an addon requires.
// Capabilities follow least-privilege: undeclared routes, hooks, slots, or schemas are rejected.
type CapabilitySpec struct {
	DBSchema     string        `json:"db_schema,omitempty"`
	Permissions  []string      `json:"permissions,omitempty"`
	Routes       []string      `json:"routes,omitempty"`
	Hooks        []string      `json:"hooks,omitempty"`
	Events       []string      `json:"events,omitempty"`
	Workflows    []string      `json:"workflows,omitempty"`
	AgentOps     []string      `json:"agent_ops,omitempty"`
	UISlots      []UISlotID    `json:"ui_slots,omitempty"`
	CgroupLimits *CgroupLimits `json:"cgroup_limits,omitempty"`
}

// SignatureMetadata carries Ed25519 + SHA-256 package/manifest integrity metadata.
type SignatureMetadata struct {
	Algorithm       string    `json:"algorithm"`
	KeyID           string    `json:"key_id"`
	ChecksumSHA256  string    `json:"checksum_sha256"`
	SignatureBase64 string    `json:"signature_base64"`
	SignedAt        time.Time `json:"signed_at,omitempty"`
}

// AddonManifest describes an addon's identity, version, isolation tier, capabilities, and signature.
type AddonManifest struct {
	ID             string             `json:"id"`
	Name           string             `json:"name"`
	Version        string             `json:"version"`
	Tier           AddonTier          `json:"tier"`
	Core           bool               `json:"core,omitempty"`
	Description    string             `json:"description,omitempty"`
	Author         string             `json:"author,omitempty"`
	MinCoreVersion string             `json:"min_core_version,omitempty"`
	Dependencies   []string           `json:"dependencies,omitempty"`
	Capabilities   CapabilitySpec     `json:"capabilities"`
	Checksum       string             `json:"checksum,omitempty"`
	Signature      *SignatureMetadata `json:"signature,omitempty"`
}

// CachePolicyMode defines the caching posture of an addon HTTP route.
type CachePolicyMode string

const (
	// CachePolicyNoStore is the fail-closed default enforcing Cache-Control: no-store, max-age=0.
	CachePolicyNoStore CachePolicyMode = "no_store"
	// CachePolicyTwoTier opts a safe GET/HEAD route into validated immutable two-tier caching.
	CachePolicyTwoTier CachePolicyMode = "two_tier"
)

// CachePolicy declares explicit caching metadata for an addon RouteSpec.
// A zero-value CachePolicy defaults fail-closed to CachePolicyNoStore.
type CachePolicy struct {
	Mode              CachePolicyMode `json:"mode,omitempty"`
	ImmutableSnapshot bool            `json:"immutable_snapshot,omitempty"`
	KeyPrefix         string          `json:"key_prefix,omitempty"`
	L1TTL             time.Duration   `json:"l1_ttl,omitempty"`
	HitTTL            time.Duration   `json:"hit_ttl,omitempty"`
	MissTTL           time.Duration   `json:"miss_ttl,omitempty"`
	InvalidationTags  []string        `json:"invalidation_tags,omitempty"`
	HTTPMaxAgeSeconds int             `json:"http_max_age_seconds,omitempty"`
}

// NoStoreCachePolicy returns an explicit fail-closed CachePolicyNoStore policy.
func NoStoreCachePolicy() CachePolicy {
	return CachePolicy{Mode: CachePolicyNoStore}
}

// EffectiveMode returns the resolved cache policy mode, defaulting empty Mode to CachePolicyNoStore.
func (p CachePolicy) EffectiveMode() CachePolicyMode {
	if p.Mode == "" {
		return CachePolicyNoStore
	}
	return p.Mode
}

// RouteSpec describes a single HTTP endpoint mounted under /api/v1/addons/{addonID}<Path>.
type RouteSpec struct {
	Method             string           `json:"method"`
	Path               string           `json:"path"`
	RequiredPermission string           `json:"required_permission,omitempty"`
	CachePolicy        CachePolicy      `json:"cache_policy,omitempty"`
	Handler            http.HandlerFunc `json:"-"`
}

// HookFailurePolicy governs whether a sync hook failure aborts or continues execution.
type HookFailurePolicy string

const (
	HookFailOpen   HookFailurePolicy = "fail_open"
	HookFailClosed HookFailurePolicy = "fail_closed"
)

// IsValid reports whether p is empty or a recognized HookFailurePolicy.
func (p HookFailurePolicy) IsValid() bool {
	return p == "" || p == HookFailOpen || p == HookFailClosed
}

// HookEvent is the input passed to a SyncHookHandler.
type HookEvent struct {
	Name      string
	AddonID   string
	Payload   map[string]any
	Timestamp time.Time
}

// HookResult is the optional output returned by a SyncHookHandler.
type HookResult struct {
	ModifiedPayload map[string]any
	Metadata        map[string]string
	Abort           bool
	AbortReason     string
}

// SyncHookHandler executes a bounded-timeout synchronous lifecycle hook.
type SyncHookHandler func(ctx context.Context, evt HookEvent) (HookResult, error)

// SyncHookSpec registers a synchronous lifecycle hook handler.
type SyncHookSpec struct {
	Name          string            `json:"name"`
	Priority      int               `json:"priority"`
	Timeout       time.Duration     `json:"timeout"`
	FailurePolicy HookFailurePolicy `json:"failure_policy,omitempty"`
	Handler       SyncHookHandler   `json:"-"`
}

// OutboxEvent represents a domain event published through the transactional outbox facade.
type OutboxEvent struct {
	EventName      string          `json:"event_name"`
	AggregateID    string          `json:"aggregate_id,omitempty"`
	PayloadJSON    json.RawMessage `json:"payload_json"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
}

// AsyncEventHandler handles an asynchronous domain event delivered to an addon.
type AsyncEventHandler func(ctx context.Context, evt OutboxEvent) error

// AsyncEventSpec registers an addon subscription to an async domain event.
type AsyncEventSpec struct {
	EventName string            `json:"event_name"`
	Group     string            `json:"group,omitempty"`
	Handler   AsyncEventHandler `json:"-"`
}

// WorkflowStepInput carries arguments for an addon-provided workflow step.
type WorkflowStepInput struct {
	WorkflowID string          `json:"workflow_id"`
	StepName   string          `json:"step_name"`
	Payload    json.RawMessage `json:"payload"`
}

// WorkflowStepOutput carries the output produced by an addon workflow step.
type WorkflowStepOutput struct {
	Payload json.RawMessage `json:"payload"`
}

// WorkflowHandlerFunc executes or compensates an addon workflow step.
type WorkflowHandlerFunc func(ctx context.Context, input WorkflowStepInput) (WorkflowStepOutput, error)

// WorkflowHandlerSpec registers an addon workflow step executor and optional compensator.
type WorkflowHandlerSpec struct {
	Name       string              `json:"name"`
	StepType   string              `json:"step_type"`
	Timeout    time.Duration       `json:"timeout,omitempty"`
	Execute    WorkflowHandlerFunc `json:"-"`
	Compensate WorkflowHandlerFunc `json:"-"`
}

// UISlotContribution registers a declarative UI widget, tab, action, or entry URL in one of the 8 slots.
type UISlotContribution struct {
	ID                 string         `json:"id"`
	Slot               UISlotID       `json:"slot"`
	Title              string         `json:"title"`
	Icon               string         `json:"icon,omitempty"`
	Order              int            `json:"order"`
	RequiredPermission string         `json:"required_permission,omitempty"`
	EntryURL           string         `json:"entry_url,omitempty"`
	Schema             map[string]any `json:"schema,omitempty"`
	AddonID            string         `json:"addon_id,omitempty"`
}

// MigrationSpec defines one ordered SQL migration executed inside an addon's isolated schema.
type MigrationSpec struct {
	Version string `json:"version"`
	SQL     string `json:"sql"`
}
