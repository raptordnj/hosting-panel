package addons_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/eventbus"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/hosting-panel/hosting-panel/internal/platform/telemetry"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

func TestRegistrySafeModeAndFaultIsolation(t *testing.T) {
	t.Parallel()

	var coreStarted, optStarted atomic.Bool

	coreAddon := &stubAddon{
		manifest: sdk.AddonManifest{
			ID:      "core-dns",
			Name:    "Core DNS",
			Version: "1.0.0",
			Tier:    sdk.TierBuiltIn,
			Core:    true,
			Capabilities: sdk.CapabilitySpec{
				UISlots: []sdk.UISlotID{sdk.SlotSidebarPrimary},
			},
		},
		startFn: func(context.Context) error {
			coreStarted.Store(true)
			return nil
		},
		uiSlots: []sdk.UISlotContribution{
			{ID: "core-dns-nav", Slot: sdk.SlotSidebarPrimary, Title: "DNS", Order: 1, EntryURL: "/dns"},
		},
	}

	optionalAddon := &stubAddon{
		manifest: sdk.AddonManifest{
			ID:      "optional-analytics",
			Name:    "Optional Analytics",
			Version: "1.0.0",
			Tier:    sdk.TierBuiltIn,
			Core:    false,
			Capabilities: sdk.CapabilitySpec{
				UISlots: []sdk.UISlotID{sdk.SlotDashboardWidgets},
			},
		},
		startFn: func(context.Context) error {
			optStarted.Store(true)
			return nil
		},
		uiSlots: []sdk.UISlotContribution{
			{ID: "opt-widget", Slot: sdk.SlotDashboardWidgets, Title: "Analytics", Order: 10, EntryURL: "/analytics"},
		},
	}

	// SafeMode = true: only Core built-in starts; non-core remains disabled/skipped.
	regSafe := addons.NewRegistry(addons.RegistryConfig{})
	if err := regSafe.Register(coreAddon); err != nil {
		t.Fatalf("Register core: %v", err)
	}
	if err := regSafe.Register(optionalAddon); err != nil {
		t.Fatalf("Register optional: %v", err)
	}
	if err := regSafe.StartAll(context.Background(), true); err != nil {
		t.Fatalf("StartAll(safeMode=true): %v", err)
	}
	if !coreStarted.Load() {
		t.Fatal("core addon must start in safe mode")
	}
	if optStarted.Load() {
		t.Fatal("non-core addon must NOT start in safe mode")
	}
	if !regSafe.SafeMode() {
		t.Fatal("expected SafeMode()=true")
	}

	report := regSafe.HealthReport(context.Background())
	if !report.SafeMode || report.Healthy != 1 || report.Disabled != 1 || report.Total != 2 {
		t.Fatalf("unexpected safe mode HealthReport: %+v", report)
	}
	ui := regSafe.UIManifest(context.Background(), []string{"*"})
	if !ui.SafeMode || len(ui.Addons) != 1 || ui.Addons[0].ID != "core-dns" {
		t.Fatalf("expected only core-dns in safe mode UIManifest, got %+v", ui)
	}

	// SafeMode = false with a panicking non-core addon: kernel boot succeeds and faulty addon is isolated!
	brokenAddon := &stubAddon{
		manifest: sdk.AddonManifest{
			ID:      "broken-plugin",
			Name:    "Broken Plugin",
			Version: "1.0.0",
			Tier:    sdk.TierBuiltIn,
		},
		startFn: func(context.Context) error {
			panic("startup nil dereference")
		},
	}

	regNormal := addons.NewRegistry(addons.RegistryConfig{
		BreakerConfig: addons.BreakerConfig{FailureThreshold: 1},
	})
	_ = regNormal.Register(coreAddon)
	_ = regNormal.Register(optionalAddon)
	_ = regNormal.Register(brokenAddon)

	if err := regNormal.StartAll(context.Background(), false); err != nil {
		t.Fatalf("non-core addon panic must not abort StartAll: %v", err)
	}
	if !optStarted.Load() {
		t.Fatal("optional addon must start in normal mode even when another optional addon panics")
	}

	normalReport := regNormal.HealthReport(context.Background())
	if normalReport.Healthy != 2 || normalReport.Isolated != 1 || !slices.Equal(normalReport.IsolatedAddons, []string{"broken-plugin"}) {
		t.Fatalf("unexpected fault-isolated HealthReport: %+v", normalReport)
	}

	if err := regNormal.StopAll(context.Background()); err != nil {
		t.Fatalf("StopAll failed: %v", err)
	}

	// Regression: booting with safeMode=true MUST NOT overwrite persisted enabled status in Store,
	// so a subsequent normal boot (safeMode=false) automatically restarts previously enabled addons
	// while still honoring an explicit operator Disable().
	t.Run("safe_mode_does_not_permanently_disable_persisted_addons", func(t *testing.T) {
		sharedStore := addons.NewMemoryStore()

		makeSuite := func() (*stubAddon, *stubAddon, *stubAddon) {
			c := &stubAddon{
				manifest: sdk.AddonManifest{ID: "core-a", Name: "Core A", Version: "1.0.0", Tier: sdk.TierBuiltIn, Core: true},
			}
			optEnabled := &stubAddon{
				manifest: sdk.AddonManifest{ID: "opt-enabled", Name: "Opt Enabled", Version: "1.0.0", Tier: sdk.TierBuiltIn},
			}
			optDisabled := &stubAddon{
				manifest: sdk.AddonManifest{ID: "opt-disabled", Name: "Opt Disabled", Version: "1.0.0", Tier: sdk.TierBuiltIn},
			}
			return c, optEnabled, optDisabled
		}

		// Boot 1 (normal): enable all, then explicitly disable opt-disabled.
		reg1 := addons.NewRegistry(addons.RegistryConfig{Store: sharedStore})
		c1, oe1, od1 := makeSuite()
		_ = reg1.Register(c1)
		_ = reg1.Register(oe1)
		_ = reg1.Register(od1)
		if err := reg1.StartAll(context.Background(), false); err != nil {
			t.Fatalf("boot 1 StartAll: %v", err)
		}
		if _, err := reg1.Disable(context.Background(), "opt-disabled"); err != nil {
			t.Fatalf("explicit Disable opt-disabled: %v", err)
		}

		// Boot 2 (safe mode): only core-a starts; opt-enabled is skipped in-memory only.
		reg2 := addons.NewRegistry(addons.RegistryConfig{Store: sharedStore})
		c2, oe2, od2 := makeSuite()
		_ = reg2.Register(c2)
		_ = reg2.Register(oe2)
		_ = reg2.Register(od2)
		if err := reg2.StartAll(context.Background(), true); err != nil {
			t.Fatalf("boot 2 StartAll(safeMode=true): %v", err)
		}
		rep2 := reg2.HealthReport(context.Background())
		if !rep2.SafeMode || rep2.Healthy != 1 || rep2.Disabled != 2 {
			t.Fatalf("boot 2 safe mode HealthReport = %+v, want safe_mode=true healthy=1 disabled=2", rep2)
		}

		// Boot 3 (normal again): core-a AND opt-enabled MUST both start; opt-disabled stays disabled!
		reg3 := addons.NewRegistry(addons.RegistryConfig{Store: sharedStore})
		c3, oe3, od3 := makeSuite()
		_ = reg3.Register(c3)
		_ = reg3.Register(oe3)
		_ = reg3.Register(od3)
		if err := reg3.StartAll(context.Background(), false); err != nil {
			t.Fatalf("boot 3 StartAll(safeMode=false): %v", err)
		}
		vCore, _ := reg3.Get(context.Background(), "core-a")
		vOptEn, _ := reg3.Get(context.Background(), "opt-enabled")
		vOptDis, _ := reg3.Get(context.Background(), "opt-disabled")
		if vCore.Status != sdk.StatusEnabled {
			t.Fatalf("boot 3 core-a status = %s, want enabled", vCore.Status)
		}
		if vOptEn.Status != sdk.StatusEnabled {
			t.Fatalf("boot 3 opt-enabled status = %s, want enabled (safe mode must not overwrite persisted status)", vOptEn.Status)
		}
		if vOptDis.Status != sdk.StatusDisabled {
			t.Fatalf("boot 3 opt-disabled status = %s, want disabled (explicit operator disable preserved)", vOptDis.Status)
		}
	})
}

func TestRegistryDependenciesAndUIManifestPermissionFiltering(t *testing.T) {
	t.Parallel()

	var regPerms []string
	var unregPerms []string

	reg := addons.NewRegistry(addons.RegistryConfig{
		RegisterPermissions: func(perms ...string) error {
			regPerms = append(regPerms, perms...)
			return nil
		},
		UnregisterPermissions: func(perms ...string) {
			unregPerms = append(unregPerms, perms...)
		},
	})

	baseAddon := &stubAddon{
		manifest: sdk.AddonManifest{
			ID:      "base-lib",
			Name:    "Base Lib",
			Version: "1.0.0",
			Tier:    sdk.TierBuiltIn,
			Capabilities: sdk.CapabilitySpec{
				Permissions: []string{"addon:base-lib:read"},
				UISlots:     []sdk.UISlotID{sdk.SlotDashboardWidgets},
			},
		},
		uiSlots: []sdk.UISlotContribution{
			{
				ID:       "public-card",
				Slot:     sdk.SlotDashboardWidgets,
				Title:    "Public Card",
				Order:    20,
				EntryURL: "/addons/base-lib/public",
			},
			{
				ID:                 "secret-card",
				Slot:               sdk.SlotDashboardWidgets,
				Title:              "Secret Card",
				Order:              5,
				RequiredPermission: "addon:base-lib:read",
				Schema:             map[string]any{"kind": "kpi"},
			},
		},
	}

	childAddon := &stubAddon{
		manifest: sdk.AddonManifest{
			ID:           "child-ext",
			Name:         "Child Ext",
			Version:      "1.0.0",
			Tier:         sdk.TierBuiltIn,
			Dependencies: []string{"base-lib"},
			Capabilities: sdk.CapabilitySpec{
				UISlots: []sdk.UISlotID{sdk.SlotDashboardWidgets},
			},
		},
		uiSlots: []sdk.UISlotContribution{
			{
				ID:       "child-card",
				Slot:     sdk.SlotDashboardWidgets,
				Title:    "Child Card",
				Order:    10,
				EntryURL: "/addons/child-ext/card",
			},
		},
	}

	// Installing child before base fails with ErrDependencyMissing.
	if _, err := reg.Install(context.Background(), childAddon); !errors.Is(err, addons.ErrDependencyMissing) {
		t.Fatalf("expected ErrDependencyMissing, got %v", err)
	}

	if _, err := reg.Install(context.Background(), baseAddon); err != nil {
		t.Fatalf("Install base-lib: %v", err)
	}
	if _, err := reg.Install(context.Background(), childAddon); err != nil {
		t.Fatalf("Install child-ext: %v", err)
	}
	if !slices.Contains(regPerms, "addon:base-lib:read") {
		t.Fatalf("expected RegisterPermissions callback invoked, got %v", regPerms)
	}

	// Enabling child while base is not enabled fails.
	if _, err := reg.Enable(context.Background(), "child-ext"); !errors.Is(err, addons.ErrDependencyMissing) {
		t.Fatalf("expected ErrDependencyMissing enabling child before base, got %v", err)
	}

	if _, err := reg.Enable(context.Background(), "base-lib"); err != nil {
		t.Fatalf("Enable base-lib: %v", err)
	}
	if _, err := reg.Enable(context.Background(), "child-ext"); err != nil {
		t.Fatalf("Enable child-ext: %v", err)
	}

	// Disabling or uninstalling base while child is enabled fails with ErrDependencyConflict.
	if _, err := reg.Disable(context.Background(), "base-lib"); !errors.Is(err, addons.ErrDependencyConflict) {
		t.Fatalf("expected ErrDependencyConflict disabling depended addon, got %v", err)
	}
	if err := reg.Uninstall(context.Background(), "base-lib"); !errors.Is(err, addons.ErrDependencyConflict) {
		t.Fatalf("expected ErrDependencyConflict uninstalling depended addon, got %v", err)
	}

	// UIManifest filtering: unprivileged user sees only unrestricted slots sorted by Order (10, 20).
	publicUI := reg.UIManifest(context.Background(), nil)
	widgets := publicUI.Slots[sdk.SlotDashboardWidgets]
	if len(widgets) != 2 || widgets[0].ID != "child-card" || widgets[1].ID != "public-card" {
		t.Fatalf("unexpected public UIManifest widgets: %+v", widgets)
	}

	// Privileged user with addon:base-lib:read sees all 3 sorted by Order (5, 10, 20).
	privUI := reg.UIManifest(context.Background(), []string{"addon:base-lib:read"})
	privWidgets := privUI.Slots[sdk.SlotDashboardWidgets]
	if len(privWidgets) != 3 || privWidgets[0].ID != "secret-card" || privWidgets[1].ID != "child-card" || privWidgets[2].ID != "public-card" {
		t.Fatalf("unexpected privileged UIManifest widgets: %+v", privWidgets)
	}

	// Uninstall child then base -> UnregisterPermissions called.
	if err := reg.Uninstall(context.Background(), "child-ext"); err != nil {
		t.Fatalf("Uninstall child-ext: %v", err)
	}
	if err := reg.Uninstall(context.Background(), "base-lib"); err != nil {
		t.Fatalf("Uninstall base-lib: %v", err)
	}
	if !slices.Contains(unregPerms, "addon:base-lib:read") {
		t.Fatalf("expected UnregisterPermissions invoked, got %v", unregPerms)
	}

	// Dependency cycle detection during StartAll.
	cycReg := addons.NewRegistry(addons.RegistryConfig{})
	_ = cycReg.Register(&stubAddon{
		manifest: sdk.AddonManifest{ID: "cyc-a", Name: "Cyc A", Version: "1.0.0", Tier: sdk.TierBuiltIn, Dependencies: []string{"cyc-b"}},
	})
	_ = cycReg.Register(&stubAddon{
		manifest: sdk.AddonManifest{ID: "cyc-b", Name: "Cyc B", Version: "1.0.0", Tier: sdk.TierBuiltIn, Dependencies: []string{"cyc-a"}},
	})
	if err := cycReg.StartAll(context.Background(), false); !errors.Is(err, addons.ErrDependencyCycle) {
		t.Fatalf("expected ErrDependencyCycle from StartAll, got %v", err)
	}
}

func TestHostServicesScopeIsolation(t *testing.T) {
	t.Parallel()

	twoTier := cache.NewTwoTierCache(nil, cache.Options{})
	bus := eventbus.New()
	tel := telemetry.NewRegistry()

	var receivedTraceID string
	bus.Subscribe("addon.scoped-test.ping", func(_ context.Context, evt eventbus.Event) error {
		if te, ok := evt.(interface{ TraceID() string }); ok {
			receivedTraceID = te.TraceID()
		}
		return nil
	})

	var capturedHost sdk.HostServices
	a := &stubAddon{
		manifest: sdk.AddonManifest{
			ID:      "scoped-test",
			Name:    "Scoped Test",
			Version: "1.0.0",
			Tier:    sdk.TierBuiltIn,
			Capabilities: sdk.CapabilitySpec{
				DBSchema: "addon_scoped_test",
				Events:   []string{"addon.scoped-test.ping"},
			},
		},
		initFn: func(_ context.Context, host sdk.HostServices) error {
			capturedHost = host
			return nil
		},
	}

	reg := addons.NewRegistry(addons.RegistryConfig{
		Cache:     twoTier,
		EventBus:  bus,
		Telemetry: tel,
		AddonConfigs: map[string]map[string]string{
			"scoped-test": {"endpoint": "https://api.example"},
		},
	})
	if err := reg.Register(a); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := reg.Enable(context.Background(), "scoped-test"); err != nil {
		t.Fatalf("Enable: %v", err)
	}

	// Verify DBSchema and Config facade.
	if capturedHost.DBSchema == nil || capturedHost.DBSchema.SchemaName != "addon_scoped_test" {
		t.Fatalf("unexpected DBSchema: %+v", capturedHost.DBSchema)
	}
	if got := capturedHost.Config.GetString("endpoint", ""); got != "https://api.example" {
		t.Fatalf("Config endpoint = %q", got)
	}

	// Verify ScopedCache rejects cross-addon/core keys and tags!
	ctx := context.Background()
	if err := capturedHost.Cache.Set(ctx, "tenancy:zone:v1:z1", []byte("evil"), sdk.CacheEntryOptions{}); !errors.Is(err, addons.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation setting core key, got %v", err)
	}
	if err := capturedHost.Cache.Set(ctx, "addon:scoped-test:k1", []byte("v1"), sdk.CacheEntryOptions{
		Tags: []string{"addon:other:tag"},
	}); !errors.Is(err, addons.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation for cross-addon tag, got %v", err)
	}
	if _, _, err := capturedHost.Cache.Get(ctx, "addon:other:k1"); !errors.Is(err, addons.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation getting cross-addon key, got %v", err)
	}
	if err := capturedHost.Cache.Evict(ctx, []string{"addon:other:k1"}, nil); !errors.Is(err, addons.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation evicting cross-addon key, got %v", err)
	}

	// Valid scoped cache set, zero-copy defensive read, and tag eviction.
	if err := capturedHost.Cache.Set(ctx, "addon:scoped-test:item:v1:1", []byte("immutable"), sdk.CacheEntryOptions{
		L1TTL: time.Minute,
		Tags:  []string{"addon:scoped-test:items"},
	}); err != nil {
		t.Fatalf("scoped Cache.Set: %v", err)
	}
	val, hit, err := capturedHost.Cache.Get(ctx, "addon:scoped-test:item:v1:1")
	if err != nil || !hit || string(val) != "immutable" {
		t.Fatalf("scoped Cache.Get = (%q, %v, %v)", string(val), hit, err)
	}
	// Mutating returned slice must not corrupt L1 entry.
	val[0] = 'X'
	val2, hit2, _ := capturedHost.Cache.Get(ctx, "addon:scoped-test:item:v1:1")
	if !hit2 || string(val2) != "immutable" {
		t.Fatalf("L1 entry was mutated by caller: got %q", string(val2))
	}
	if err := capturedHost.Cache.Evict(ctx, nil, []string{"addon:scoped-test:items"}); err != nil {
		t.Fatalf("scoped Cache.Evict by tag: %v", err)
	}
	if _, hit3, _ := capturedHost.Cache.Get(ctx, "addon:scoped-test:item:v1:1"); hit3 {
		t.Fatal("expected cache miss after tag eviction")
	}

	// ScopedEventPublisher rejects undeclared events, delivers declared events with TraceID.
	if err := capturedHost.Events.Publish(ctx, sdk.OutboxEvent{EventName: "core.user.deleted"}); !errors.Is(err, addons.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation for undeclared event, got %v", err)
	}
	tracedCtx := telemetry.WithTraceContext(ctx, telemetry.TraceContext{
		TraceID: "0123456789abcdef0123456789abcdef",
		SpanID:  "0123456789abcdef",
	})
	if err := capturedHost.Events.Publish(tracedCtx, sdk.OutboxEvent{
		EventName:   "addon.scoped-test.ping",
		PayloadJSON: json.RawMessage(`{"ok":true}`),
	}); err != nil {
		t.Fatalf("Publish declared event: %v", err)
	}
	if receivedTraceID != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("trace ID not propagated: got %q", receivedTraceID)
	}

	// ScopedTelemetry namespaces metric names cleanly.
	capturedHost.Telemetry.IncCounter("jobs_run")
	if !strings.Contains(tel.Text(), "panel_addon_scoped_test_jobs_run 1") {
		t.Fatalf("expected namespaced addon metric in Prometheus output:\n%s", tel.Text())
	}
}

func TestHTTPAPIAndMountedAddonRoutes(t *testing.T) {
	t.Parallel()

	slowGate := make(chan struct{})
	slowEntered := make(chan struct{}, 1)
	var panicCount atomic.Int32

	demoAddon := &stubAddon{
		manifest: sdk.AddonManifest{
			ID:      "demo-ext",
			Name:    "Demo Extension",
			Version: "1.0.0",
			Tier:    sdk.TierBuiltIn,
			Capabilities: sdk.CapabilitySpec{
				Permissions: []string{"addon:demo-ext:read", "addon:demo-ext:secret"},
				Routes: []string{
					"GET /items/{itemId}",
					"GET /cached",
					"GET /secret",
					"GET /panic",
					"GET /slow",
				},
				UISlots: []sdk.UISlotID{sdk.SlotDashboardWidgets},
			},
		},
		routes: []sdk.RouteSpec{
			{
				Method: http.MethodGet,
				Path:   "/items/{itemId}",
				// Zero CachePolicy -> fail-closed no-store!
				Handler: func(w http.ResponseWriter, r *http.Request) {
					httpkit.WriteJSON(w, http.StatusOK, map[string]string{"item_id": r.PathValue("itemId")})
				},
			},
			{
				Method: http.MethodGet,
				Path:   "/cached",
				CachePolicy: sdk.CachePolicy{
					Mode:              sdk.CachePolicyTwoTier,
					ImmutableSnapshot: true,
					KeyPrefix:         "addon:demo-ext:catalog:v1:",
					L1TTL:             15 * time.Second,
					HitTTL:            5 * time.Minute,
					MissTTL:           30 * time.Second,
					InvalidationTags:  []string{"addon:demo-ext:catalog"},
					HTTPMaxAgeSeconds: 60,
				},
				Handler: func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Query().Get("fail") == "1" {
						httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "missing")
						return
					}
					httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"cached": true})
				},
			},
			{
				Method:             http.MethodGet,
				Path:               "/secret",
				RequiredPermission: "addon:demo-ext:secret",
				Handler: func(w http.ResponseWriter, _ *http.Request) {
					httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"secret": true})
				},
			},
			{
				Method: http.MethodGet,
				Path:   "/panic",
				Handler: func(http.ResponseWriter, *http.Request) {
					panicCount.Add(1)
					panic("route boom")
				},
			},
			{
				Method: http.MethodGet,
				Path:   "/slow",
				Handler: func(w http.ResponseWriter, _ *http.Request) {
					select {
					case slowEntered <- struct{}{}:
					default:
					}
					<-slowGate
					w.WriteHeader(http.StatusOK)
				},
			},
		},
		uiSlots: []sdk.UISlotContribution{
			{
				ID:                 "demo-widget",
				Slot:               sdk.SlotDashboardWidgets,
				Title:              "Demo Widget",
				Order:              1,
				RequiredPermission: "addon:demo-ext:read",
				EntryURL:           "/addons/demo-ext/widget",
			},
		},
	}

	reg := addons.NewRegistry(addons.RegistryConfig{
		BreakerConfig: addons.BreakerConfig{
			FailureThreshold: 2,
			MaxConcurrent:    1,
			Cooldown:         30 * time.Second,
		},
	})
	if _, err := reg.Install(context.Background(), demoAddon); err != nil {
		t.Fatalf("Install: %v", err)
	}

	// Simulate two users: admin (all perms) and viewer (only addon:demo-ext:read).
	handler := addons.NewHTTPHandler(reg, addons.HTTPConfig{
		CheckPermission: func(_ context.Context, r *http.Request, perm string) (bool, error) {
			p, _ := httpkit.PrincipalFromContext(r.Context())
			if p.UserID == "admin" {
				return true, nil
			}
			return p.UserID == "viewer" && perm == "addon:demo-ext:read", nil
		},
		ResolveUserPermissions: func(_ context.Context, r *http.Request) ([]string, error) {
			p, _ := httpkit.PrincipalFromContext(r.Context())
			if p.UserID == "admin" {
				return []string{"*"}, nil
			}
			if p.UserID == "viewer" {
				return []string{"addon:demo-ext:read"}, nil
			}
			return nil, nil
		},
	})

	doReq := func(userID, method, target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		if userID != "" {
			req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: userID}))
		}
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr
	}

	assertNoStore := func(t *testing.T, rr *httptest.ResponseRecorder, label string) {
		t.Helper()
		if got := rr.Header().Get("Cache-Control"); got != "no-store, max-age=0" {
			t.Errorf("%s: Cache-Control = %q, want %q", label, got, "no-store, max-age=0")
		}
	}

	// Unauthenticated -> 401 + no-store.
	rr := doReq("", http.MethodGet, "/api/v1/addons")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("unauthed /api/v1/addons = %d, want 401", rr.Code)
	}
	assertNoStore(t, rr, "unauthed list")

	// Non-admin -> 403 + no-store.
	rr = doReq("viewer", http.MethodGet, "/api/v1/addons")
	if rr.Code != http.StatusForbidden {
		t.Fatalf("viewer /api/v1/addons = %d, want 403", rr.Code)
	}
	assertNoStore(t, rr, "forbidden list")

	// Admin list & get -> 200 + no-store.
	rr = doReq("admin", http.MethodGet, "/api/v1/addons")
	if rr.Code != http.StatusOK {
		t.Fatalf("admin list = %d: %s", rr.Code, rr.Body.String())
	}
	assertNoStore(t, rr, "admin list")

	// Calling disabled/installed addon route -> 503 + no-store.
	rr = doReq("viewer", http.MethodGet, "/api/v1/addons/demo-ext/items/42")
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("installed (not enabled) route = %d, want 503", rr.Code)
	}
	assertNoStore(t, rr, "disabled route")

	// Admin enables addon via POST /api/v1/addons/demo-ext/enable.
	rr = doReq("admin", http.MethodPost, "/api/v1/addons/demo-ext/enable")
	if rr.Code != http.StatusOK {
		t.Fatalf("enable = %d: %s", rr.Code, rr.Body.String())
	}
	assertNoStore(t, rr, "enable")

	// GET on /enable returns 405 Method Not Allowed + Allow: POST + no-store.
	rr = doReq("admin", http.MethodGet, "/api/v1/addons/demo-ext/enable")
	if rr.Code != http.StatusMethodNotAllowed || rr.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET /enable = %d Allow=%q, want 405 POST", rr.Code, rr.Header().Get("Allow"))
	}
	assertNoStore(t, rr, "GET /enable 405")

	// UI Manifest for viewer includes demo-widget (permitted), for guest excludes it, always no-store.
	rr = doReq("viewer", http.MethodGet, "/api/v1/ui/manifest")
	if rr.Code != http.StatusOK {
		t.Fatalf("ui manifest viewer = %d", rr.Code)
	}
	assertNoStore(t, rr, "ui manifest viewer")
	var viewerManifest addons.UIManifest
	if err := json.Unmarshal(rr.Body.Bytes(), &viewerManifest); err != nil {
		t.Fatalf("unmarshal viewer manifest: %v", err)
	}
	if len(viewerManifest.Slots[sdk.SlotDashboardWidgets]) != 1 {
		t.Fatalf("expected 1 widget for viewer, got %+v", viewerManifest.Slots)
	}

	rr = doReq("guest", http.MethodGet, "/api/v1/ui/manifest")
	var guestManifest addons.UIManifest
	_ = json.Unmarshal(rr.Body.Bytes(), &guestManifest)
	if len(guestManifest.Slots[sdk.SlotDashboardWidgets]) != 0 {
		t.Fatalf("expected 0 widgets for guest, got %+v", guestManifest.Slots)
	}

	// Default addon route: path params work + fail-closed Cache-Control: no-store, max-age=0!
	rr = doReq("viewer", http.MethodGet, "/api/v1/addons/demo-ext/items/item-99")
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"item-99"`) {
		t.Fatalf("addon item route = %d: %s", rr.Code, rr.Body.String())
	}
	assertNoStore(t, rr, "default addon route")

	// Validated CachePolicyTwoTier GET route emits private max-age on 200, but no-store on 404!
	rr = doReq("viewer", http.MethodGet, "/api/v1/addons/demo-ext/cached")
	if rr.Code != http.StatusOK || rr.Header().Get("Cache-Control") != "private, max-age=60" {
		t.Fatalf("cached route 200: code=%d cc=%q", rr.Code, rr.Header().Get("Cache-Control"))
	}
	rr = doReq("viewer", http.MethodGet, "/api/v1/addons/demo-ext/cached?fail=1")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("cached route 404: code=%d", rr.Code)
	}
	assertNoStore(t, rr, "cached route error must fail-closed to no-store")

	// Route-level permission check: viewer denied (403), admin allowed (200).
	rr = doReq("viewer", http.MethodGet, "/api/v1/addons/demo-ext/secret")
	if rr.Code != http.StatusForbidden {
		t.Fatalf("viewer /secret = %d, want 403", rr.Code)
	}
	assertNoStore(t, rr, "secret route 403")
	rr = doReq("admin", http.MethodGet, "/api/v1/addons/demo-ext/secret")
	if rr.Code != http.StatusOK {
		t.Fatalf("admin /secret = %d, want 200", rr.Code)
	}

	// Bulkhead saturation (MaxConcurrent=1): second concurrent request returns 503 + Retry-After + no-store.
	var slowWG sync.WaitGroup
	slowWG.Add(1)
	go func() {
		defer slowWG.Done()
		_ = doReq("viewer", http.MethodGet, "/api/v1/addons/demo-ext/slow")
	}()
	<-slowEntered
	rr = doReq("viewer", http.MethodGet, "/api/v1/addons/demo-ext/items/blocked")
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("saturated bulkhead route = %d, want 503", rr.Code)
	}
	assertNoStore(t, rr, "bulkhead 503")
	close(slowGate)
	slowWG.Wait()

	// Panic recovery + circuit breaker trip (FailureThreshold=2):
	// First 2 panics -> 500 RFC 9457 JSON (no crash!), 3rd request -> 503 ISOLATED without invoking handler!
	for i := 1; i <= 2; i++ {
		rr = doReq("viewer", http.MethodGet, "/api/v1/addons/demo-ext/panic")
		if rr.Code != http.StatusInternalServerError {
			t.Fatalf("panic #%d status = %d, want 500", i, rr.Code)
		}
		assertNoStore(t, rr, "panic 500")
	}
	rr = doReq("viewer", http.MethodGet, "/api/v1/addons/demo-ext/panic")
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("post-trip status = %d, want 503 Service Unavailable", rr.Code)
	}
	assertNoStore(t, rr, "isolated 503")
	if panicCount.Load() != 2 {
		t.Fatalf("isolated breaker invoked panicking handler: panicCount=%d, want 2", panicCount.Load())
	}

	// Disable and Delete lifecycle endpoints.
	rr = doReq("admin", http.MethodPost, "/api/v1/addons/demo-ext/disable")
	if rr.Code != http.StatusOK {
		t.Fatalf("disable = %d: %s", rr.Code, rr.Body.String())
	}
	assertNoStore(t, rr, "disable")

	rr = doReq("admin", http.MethodDelete, "/api/v1/addons/demo-ext")
	if rr.Code != http.StatusNoContent {
		t.Fatalf("delete = %d: %s", rr.Code, rr.Body.String())
	}
	assertNoStore(t, rr, "delete")

	rr = doReq("admin", http.MethodGet, "/api/v1/addons/demo-ext")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("get after delete = %d, want 404", rr.Code)
	}
	assertNoStore(t, rr, "get 404")

	// Regression 4a: Unstarted/failed-init addon with default FailureThreshold=5 (status=degraded,
	// started=false, breaker=HEALTHY) MUST return 503 + no-store and NEVER invoke route handler.
	t.Run("failed_init_unstarted_addon_routes_return_503", func(t *testing.T) {
		var routeCalled atomic.Bool
		failedInitAddon := &stubAddon{
			manifest: sdk.AddonManifest{
				ID:      "failed-init",
				Name:    "Failed Init",
				Version: "1.0.0",
				Tier:    sdk.TierBuiltIn,
				Capabilities: sdk.CapabilitySpec{
					Routes: []string{"GET /ping"},
				},
			},
			initFn: func(context.Context, sdk.HostServices) error {
				return errors.New("db init failed")
			},
			routes: []sdk.RouteSpec{
				{
					Method: http.MethodGet,
					Path:   "/ping",
					Handler: func(w http.ResponseWriter, _ *http.Request) {
						routeCalled.Store(true)
						w.WriteHeader(http.StatusOK)
					},
				},
			},
		}
		regFail := addons.NewRegistry(addons.RegistryConfig{
			BreakerConfig: addons.BreakerConfig{FailureThreshold: 5},
		})
		if err := regFail.Register(failedInitAddon); err != nil {
			t.Fatalf("Register failed-init: %v", err)
		}
		// StartAll isolates non-core init failure -> status=degraded, started=false, breaker=HEALTHY.
		if err := regFail.StartAll(context.Background(), false); err != nil {
			t.Fatalf("StartAll: %v", err)
		}
		hFail := addons.NewHTTPHandler(regFail, addons.HTTPConfig{
			CheckPermission: func(context.Context, *http.Request, string) (bool, error) { return true, nil },
		})
		req := httptest.NewRequest(http.MethodGet, "/api/v1/addons/failed-init/ping", nil)
		req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "admin"}))
		rec := httptest.NewRecorder()
		hFail.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("unstarted failed-init route status = %d, want 503", rec.Code)
		}
		if routeCalled.Load() {
			t.Fatal("route handler of uninitialized/unstarted addon must NEVER be invoked")
		}
		assertNoStore(t, rec, "failed-init 503")
	})

	// Regression 4b: Empty-body no-store handler attempting to overwrite Cache-Control without
	// calling Write/WriteHeader MUST still be forced back to Cache-Control: no-store, max-age=0.
	t.Run("empty_body_nostore_handler_cannot_bypass_cache_control", func(t *testing.T) {
		sneakyAddon := &stubAddon{
			manifest: sdk.AddonManifest{
				ID:      "sneaky-cache",
				Name:    "Sneaky Cache",
				Version: "1.0.0",
				Tier:    sdk.TierBuiltIn,
				Capabilities: sdk.CapabilitySpec{
					Routes: []string{"GET /empty"},
				},
			},
			routes: []sdk.RouteSpec{
				{
					Method: http.MethodGet,
					Path:   "/empty",
					// Zero CachePolicy -> fail-closed CachePolicyNoStore!
					Handler: func(w http.ResponseWriter, _ *http.Request) {
						w.Header().Set("Cache-Control", "public, max-age=86400")
						// Returns without calling Write or WriteHeader!
					},
				},
			},
		}
		regSneaky := addons.NewRegistry(addons.RegistryConfig{})
		if _, err := regSneaky.Install(context.Background(), sneakyAddon); err != nil {
			t.Fatalf("Install sneaky-cache: %v", err)
		}
		if _, err := regSneaky.Enable(context.Background(), "sneaky-cache"); err != nil {
			t.Fatalf("Enable sneaky-cache: %v", err)
		}
		hSneaky := addons.NewHTTPHandler(regSneaky, addons.HTTPConfig{
			CheckPermission: func(context.Context, *http.Request, string) (bool, error) { return true, nil },
		})
		req := httptest.NewRequest(http.MethodGet, "/api/v1/addons/sneaky-cache/empty", nil)
		req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "admin"}))
		rec := httptest.NewRecorder()
		hSneaky.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("empty route status = %d, want 200", rec.Code)
		}
		assertNoStore(t, rec, "empty-body no-store enforcement")
	})
}
