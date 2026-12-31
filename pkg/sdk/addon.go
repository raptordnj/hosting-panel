package sdk

import (
	"context"
	"maps"
	"time"
)

// Addon is the primary extension contract implemented by all hosting-panel addons.
type Addon interface {
	Manifest() AddonManifest
	Init(ctx context.Context, host HostServices) error
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
	Health(ctx context.Context) HealthStatus
	Routes() []RouteSpec
	SyncHooks() []SyncHookSpec
	AsyncEvents() []AsyncEventSpec
	WorkflowHandlers() []WorkflowHandlerSpec
	UISlots() []UISlotContribution
}

// MigrationProvider may optionally be implemented by an Addon that declares
// Capabilities.DBSchema and ships SQL migrations for its isolated addon_<slug> schema.
type MigrationProvider interface {
	Migrations() []MigrationSpec
}

// Logger is the structured logging capability exposed to addons.
// *slog.Logger satisfies this interface directly.
type Logger interface {
	Debug(msg string, args ...any)
	Info(msg string, args ...any)
	Warn(msg string, args ...any)
	Error(msg string, args ...any)
}

// DBSchemaInfo describes the isolated PostgreSQL schema allocated to an addon, if declared.
type DBSchemaInfo struct {
	SchemaName string `json:"schema_name"`
	AddonID    string `json:"addon_id"`
	ReadOnly   bool   `json:"read_only,omitempty"`
}

// CacheEntryOptions configures scoped L1/L2 TTLs and invalidation tags for ScopedCache.Set.
type CacheEntryOptions struct {
	L1TTL     time.Duration
	L2TTL     time.Duration
	MissTTL   time.Duration
	DisableL2 bool
	Tags      []string
}

// ScopedCache is a namespace-confined cache facade permitting only keys and tags
// prefixed with `addon:<id>:`.
type ScopedCache interface {
	Prefix() string
	Get(ctx context.Context, key string) ([]byte, bool, error)
	Set(ctx context.Context, key string, value []byte, opts CacheEntryOptions) error
	Evict(ctx context.Context, keys []string, tags []string) error
}

// EventPublisher publishes domain events into the host transactional outbox / event bus.
type EventPublisher interface {
	Publish(ctx context.Context, evt OutboxEvent) error
}

// Telemetry records addon-namespaced counters, gauges, and latency histograms.
type Telemetry interface {
	IncCounter(name string, labels ...string)
	SetGauge(name string, value float64, labels ...string)
	ObserveHistogram(name string, value float64, labels ...string)
}

// ConfigReader provides immutable read-only access to addon-scoped configuration values.
type ConfigReader interface {
	Get(key string) (string, bool)
	GetString(key, defaultVal string) string
	All() map[string]string
}

// HostServices is the narrow capability facade injected into Addon.Init.
type HostServices struct {
	AddonID   string
	Logger    Logger
	DBSchema  *DBSchemaInfo
	Cache     ScopedCache
	Events    EventPublisher
	Telemetry Telemetry
	Config    ConfigReader
}

// MapConfig is an immutable map-backed ConfigReader implementation.
type MapConfig struct {
	values map[string]string
}

// NewMapConfig constructs a defensive immutable copy of values as a ConfigReader.
func NewMapConfig(values map[string]string) ConfigReader {
	copied := make(map[string]string, len(values))
	maps.Copy(copied, values)
	return &MapConfig{values: copied}
}

// Get returns the value for key and whether it was present.
func (m *MapConfig) Get(key string) (string, bool) {
	if m == nil {
		return "", false
	}
	v, ok := m.values[key]
	return v, ok
}

// GetString returns the value for key or defaultVal if absent or empty.
func (m *MapConfig) GetString(key, defaultVal string) string {
	if v, ok := m.Get(key); ok && v != "" {
		return v
	}
	return defaultVal
}

// All returns a fresh defensive copy of all configuration key-value pairs.
func (m *MapConfig) All() map[string]string {
	if m == nil || len(m.values) == 0 {
		return map[string]string{}
	}
	out := make(map[string]string, len(m.values))
	maps.Copy(out, m.values)
	return out
}
