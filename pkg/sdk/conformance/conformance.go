package conformance

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

// RunAddonConformanceSuite runs the standard hosting-panel addon contract conformance suite
// against an Addon produced by factory.
func RunAddonConformanceSuite(t *testing.T, factory func() sdk.Addon) {
	t.Helper()
	if factory == nil {
		t.Fatal("conformance: addon factory must not be nil")
	}

	addon := factory()
	if addon == nil {
		t.Fatal("conformance: addon factory returned nil Addon")
	}

	manifest := addon.Manifest()

	t.Run("ManifestValid", func(t *testing.T) {
		if err := sdk.ValidateManifest(manifest); err != nil {
			t.Fatalf("manifest validation failed: %v", err)
		}
	})

	t.Run("LifecycleIdempotentStartStop", func(t *testing.T) {
		inst := factory()
		if inst == nil {
			t.Fatal("factory returned nil Addon")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		host := newStubHostServices(inst.Manifest())
		if err := inst.Init(ctx, host); err != nil {
			t.Fatalf("Init failed: %v", err)
		}
		if err := inst.Start(ctx); err != nil {
			t.Fatalf("first Start failed: %v", err)
		}
		if err := inst.Start(ctx); err != nil {
			t.Fatalf("second (idempotent) Start failed: %v", err)
		}
		if err := inst.Stop(ctx); err != nil {
			t.Fatalf("first Stop failed: %v", err)
		}
		if err := inst.Stop(ctx); err != nil {
			t.Fatalf("second (idempotent) Stop failed: %v", err)
		}
	})

	t.Run("HealthReporting", func(t *testing.T) {
		inst := factory()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if err := inst.Init(ctx, newStubHostServices(inst.Manifest())); err != nil {
			t.Fatalf("Init failed: %v", err)
		}
		if err := inst.Start(ctx); err != nil {
			t.Fatalf("Start failed: %v", err)
		}
		defer func() { _ = inst.Stop(ctx) }()

		status := inst.Health(ctx)
		if !status.State.IsValid() {
			t.Fatalf("Health() returned invalid HealthState %q", status.State)
		}
	})

	t.Run("RoutesAndNoStoreDefaults", func(t *testing.T) {
		routes := addon.Routes()
		seen := make(map[string]struct{}, len(routes))
		for i, r := range routes {
			if err := sdk.ValidateRouteSpec(manifest.ID, r); err != nil {
				t.Errorf("Routes()[%d] (%s %s) invalid: %v", i, r.Method, r.Path, err)
				continue
			}
			method := strings.ToUpper(strings.TrimSpace(r.Method))
			key := method + " " + r.Path
			if _, dup := seen[key]; dup {
				t.Errorf("duplicate route declaration %q", key)
			}
			seen[key] = struct{}{}

			// Verify non-GET/HEAD routes always resolve to fail-closed no_store.
			if method != http.MethodGet && method != http.MethodHead {
				if r.CachePolicy.EffectiveMode() != sdk.CachePolicyNoStore {
					t.Errorf("mutating route %s %s must default to CachePolicyNoStore, got %q", method, r.Path, r.CachePolicy.EffectiveMode())
				}
			}
		}
	})

	t.Run("SyncHooksValid", func(t *testing.T) {
		for i, h := range addon.SyncHooks() {
			if err := sdk.ValidateSyncHookSpec(h); err != nil {
				t.Errorf("SyncHooks()[%d] (%q) invalid: %v", i, h.Name, err)
			}
		}
	})

	t.Run("AsyncEventsValid", func(t *testing.T) {
		for i, evt := range addon.AsyncEvents() {
			if strings.TrimSpace(evt.EventName) == "" {
				t.Errorf("AsyncEvents()[%d] has empty EventName", i)
			}
			if evt.Handler == nil {
				t.Errorf("AsyncEvents()[%d] (%q) has nil Handler", i, evt.EventName)
			}
		}
	})

	t.Run("WorkflowHandlersValid", func(t *testing.T) {
		for i, wf := range addon.WorkflowHandlers() {
			if strings.TrimSpace(wf.Name) == "" {
				t.Errorf("WorkflowHandlers()[%d] has empty Name", i)
			}
			if strings.TrimSpace(wf.StepType) == "" {
				t.Errorf("WorkflowHandlers()[%d] (%q) has empty StepType", i, wf.Name)
			}
			if wf.Execute == nil {
				t.Errorf("WorkflowHandlers()[%d] (%q) has nil Execute handler", i, wf.Name)
			}
		}
	})

	t.Run("UISlotsSchemaValid", func(t *testing.T) {
		declaredSlots := make(map[sdk.UISlotID]struct{}, len(manifest.Capabilities.UISlots))
		for _, s := range manifest.Capabilities.UISlots {
			declaredSlots[s] = struct{}{}
		}
		seenIDs := make(map[string]struct{})
		for i, ui := range addon.UISlots() {
			if err := sdk.ValidateUISlotContribution(ui); err != nil {
				t.Errorf("UISlots()[%d] (%q) invalid: %v", i, ui.ID, err)
				continue
			}
			if _, ok := declaredSlots[ui.Slot]; !ok {
				t.Errorf("UISlots()[%d] (%q) targets undeclared slot %q (declare in Manifest().Capabilities.UISlots)", i, ui.ID, ui.Slot)
			}
			slotKey := string(ui.Slot) + ":" + ui.ID
			if _, dup := seenIDs[slotKey]; dup {
				t.Errorf("duplicate UISlotContribution %q in slot %q", ui.ID, ui.Slot)
			}
			seenIDs[slotKey] = struct{}{}
		}
	})
}

func newStubHostServices(m sdk.AddonManifest) sdk.HostServices {
	var dbSchema *sdk.DBSchemaInfo
	if m.Capabilities.DBSchema != "" {
		dbSchema = &sdk.DBSchemaInfo{
			SchemaName: m.Capabilities.DBSchema,
			AddonID:    m.ID,
		}
	}
	return sdk.HostServices{
		AddonID:   m.ID,
		Logger:    noopLogger{},
		DBSchema:  dbSchema,
		Cache:     newStubScopedCache("addon:" + m.ID + ":"),
		Events:    noopEventPublisher{},
		Telemetry: noopTelemetry{},
		Config:    sdk.NewMapConfig(nil),
	}
}

type noopLogger struct{}

func (noopLogger) Debug(string, ...any) {}
func (noopLogger) Info(string, ...any)  {}
func (noopLogger) Warn(string, ...any)  {}
func (noopLogger) Error(string, ...any) {}

type noopEventPublisher struct{}

func (noopEventPublisher) Publish(context.Context, sdk.OutboxEvent) error { return nil }

type noopTelemetry struct{}

func (noopTelemetry) IncCounter(string, ...string)                {}
func (noopTelemetry) SetGauge(string, float64, ...string)         {}
func (noopTelemetry) ObserveHistogram(string, float64, ...string) {}

type stubScopedCache struct {
	prefix string
	mu     sync.RWMutex
	data   map[string][]byte
}

func newStubScopedCache(prefix string) *stubScopedCache {
	return &stubScopedCache{
		prefix: prefix,
		data:   make(map[string][]byte),
	}
}

func (c *stubScopedCache) Prefix() string { return c.prefix }

func (c *stubScopedCache) Get(_ context.Context, key string) ([]byte, bool, error) {
	if !strings.HasPrefix(key, c.prefix) {
		return nil, false, fmt.Errorf("conformance: cache key %q outside prefix %q", key, c.prefix)
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	val, ok := c.data[key]
	if !ok {
		return nil, false, nil
	}
	cp := make([]byte, len(val))
	copy(cp, val)
	return cp, true, nil
}

func (c *stubScopedCache) Set(_ context.Context, key string, value []byte, _ sdk.CacheEntryOptions) error {
	if !strings.HasPrefix(key, c.prefix) {
		return fmt.Errorf("conformance: cache key %q outside prefix %q", key, c.prefix)
	}
	cp := make([]byte, len(value))
	copy(cp, value)
	c.mu.Lock()
	c.data[key] = cp
	c.mu.Unlock()
	return nil
}

func (c *stubScopedCache) Evict(_ context.Context, keys []string, _ []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range keys {
		if !strings.HasPrefix(k, c.prefix) {
			return fmt.Errorf("conformance: cache key %q outside prefix %q", k, c.prefix)
		}
		delete(c.data, k)
	}
	return nil
}
