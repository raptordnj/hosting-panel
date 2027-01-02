package kernel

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
	addonrpc "github.com/hosting-panel/hosting-panel/internal/core/addons/rpc"
	"github.com/hosting-panel/hosting-panel/internal/platform/config"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/hosting-panel/hosting-panel/internal/platform/telemetry"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

type readyzPayload struct {
	Status     string             `json:"status"`
	Service    string             `json:"service"`
	InstanceID string             `json:"instance_id"`
	SafeMode   bool               `json:"safe_mode"`
	Checks     map[string]string  `json:"checks"`
	Addons     AddonHealthSummary `json:"addons"`
}

// testAddon is a configurable sdk.Addon fixture for testing microkernel addon
// lifecycle, safe-mode skipping, /readyz health reporting, route mounting, and UI manifest.
type testAddon struct {
	manifest sdk.AddonManifest
	routes   []sdk.RouteSpec
	slots    []sdk.UISlotContribution
	healthFn func(ctx context.Context) sdk.HealthStatus
	startErr error

	started atomic.Bool
	stopped atomic.Bool
}

func (a *testAddon) Manifest() sdk.AddonManifest { return a.manifest }
func (a *testAddon) Init(_ context.Context, _ sdk.HostServices) error {
	return nil
}
func (a *testAddon) Start(_ context.Context) error {
	if a.startErr != nil {
		return a.startErr
	}
	a.started.Store(true)
	return nil
}
func (a *testAddon) Stop(_ context.Context) error {
	a.stopped.Store(true)
	return nil
}
func (a *testAddon) Health(ctx context.Context) sdk.HealthStatus {
	if a.healthFn != nil {
		return a.healthFn(ctx)
	}
	return sdk.HealthStatus{State: sdk.HealthHealthy, Message: "ok"}
}
func (a *testAddon) Routes() []sdk.RouteSpec                  { return a.routes }
func (a *testAddon) SyncHooks() []sdk.SyncHookSpec            { return nil }
func (a *testAddon) AsyncEvents() []sdk.AsyncEventSpec        { return nil }
func (a *testAddon) WorkflowHandlers() []sdk.WorkflowHandlerSpec { return nil }
func (a *testAddon) UISlots() []sdk.UISlotContribution        { return a.slots }

func assertNoStore(t *testing.T, resp *http.Response, label string) {
	t.Helper()
	cc := resp.Header.Get("Cache-Control")
	if !strings.Contains(cc, "no-store") {
		t.Fatalf("%s: Cache-Control=%q, want no-store", label, cc)
	}
	if pragma := resp.Header.Get("Pragma"); pragma != "no-cache" {
		t.Fatalf("%s: Pragma=%q, want no-cache", label, pragma)
	}
}

// testHeaderAuthMiddleware simulates session/token auth via X-Test-User header for unit tests.
func testHeaderAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid := strings.TrimSpace(r.Header.Get("X-Test-User"))
		if uid == "" {
			httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
			return
		}
		ctx := httpkit.WithPrincipal(r.Context(), httpkit.Principal{
			UserID: uid,
			Email:  uid + "@panel.test",
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func TestReadyzDegradedAddonStillReturns200AndReportsSummary(t *testing.T) {
	ctx := context.Background()
	k := New(
		config.Config{
			MetricsEnabled: true,
			ServiceName:    "hosting-panel",
		},
		"inst-degraded-test",
		WithCoreHealthCheck(func(context.Context) (map[string]string, error) {
			return map[string]string{
				"postgres":     "ok",
				"cache_valkey": "allkeys-lru",
				"queue_valkey": "noeviction",
			}, nil
		}),
	)
	defer func() { _ = k.Close(ctx) }()

	healthyAddon := &testAddon{
		manifest: sdk.AddonManifest{
			ID:      "healthy-core",
			Name:    "Healthy Core",
			Version: "1.0.0",
			Tier:    sdk.TierBuiltIn,
			Core:    true,
		},
	}
	degradedAddon := &testAddon{
		manifest: sdk.AddonManifest{
			ID:      "billing-sync",
			Name:    "Billing Sync",
			Version: "1.0.0",
			Tier:    sdk.TierBuiltIn,
		},
		healthFn: func(context.Context) sdk.HealthStatus {
			return sdk.HealthStatus{State: sdk.HealthDegraded, Message: "upstream gateway slow"}
		},
	}
	isolatedAddon := &testAddon{
		manifest: sdk.AddonManifest{
			ID:      "broken-plugin",
			Name:    "Broken Plugin",
			Version: "1.0.0",
			Tier:    sdk.TierBuiltIn,
		},
		healthFn: func(context.Context) sdk.HealthStatus {
			return sdk.HealthStatus{State: sdk.HealthIsolated, Message: "breaker tripped"}
		},
	}

	for _, a := range []sdk.Addon{healthyAddon, degradedAddon, isolatedAddon} {
		if err := k.Addons().Register(a); err != nil {
			t.Fatalf("Register(%s): %v", a.Manifest().ID, err)
		}
	}
	if err := k.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	h := k.BuildHTTPHandler(HTTPConfig{})
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	resp := rec.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /readyz with degraded addon: status=%d body=%s", resp.StatusCode, rec.Body.String())
	}
	assertNoStore(t, resp, "GET /readyz")

	var body readyzPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode /readyz JSON: %v (body=%s)", err, rec.Body.String())
	}
	if body.Status != "ready" {
		t.Fatalf("status=%q, want ready", body.Status)
	}
	if body.SafeMode {
		t.Fatalf("safe_mode=%v, want false", body.SafeMode)
	}
	if body.Checks["postgres"] != "ok" {
		t.Fatalf("unexpected checks: %+v", body.Checks)
	}
	if body.Addons.Total != 3 || body.Addons.Healthy != 1 || body.Addons.Degraded != 1 || body.Addons.Isolated != 1 {
		t.Fatalf("unexpected addon counts: %+v", body.Addons)
	}
	if !slices.Equal(body.Addons.DegradedIDs, []string{"billing-sync"}) {
		t.Fatalf("unexpected degraded_ids: %+v", body.Addons.DegradedIDs)
	}
	if !slices.Equal(body.Addons.IsolatedIDs, []string{"broken-plugin"}) {
		t.Fatalf("unexpected isolated_ids: %+v", body.Addons.IsolatedIDs)
	}
}

func TestSafeModeSkipsOptionalAddonsAndReportsInReadyzAndManifest(t *testing.T) {
	ctx := context.Background()
	k := New(
		config.Config{
			SafeMode:       true,
			MetricsEnabled: true,
			ServiceName:    "hosting-panel",
		},
		"inst-safe-mode",
		WithCoreHealthCheck(func(context.Context) (map[string]string, error) {
			return map[string]string{"postgres": "ok"}, nil
		}),
	)
	defer func() { _ = k.Close(ctx) }()

	coreAddon := &testAddon{
		manifest: sdk.AddonManifest{
			ID:      "core-dns",
			Name:    "Core DNS",
			Version: "1.0.0",
			Tier:    sdk.TierBuiltIn,
			Core:    true,
			Capabilities: sdk.CapabilitySpec{
				Routes:  []string{"GET /status"},
				UISlots: []sdk.UISlotID{sdk.SlotSidebarPrimary},
			},
		},
		routes: []sdk.RouteSpec{
			{
				Method: http.MethodGet,
				Path:   "/status",
				Handler: func(w http.ResponseWriter, _ *http.Request) {
					httpkit.WriteJSON(w, http.StatusOK, map[string]string{"addon": "core-dns"})
				},
			},
		},
		slots: []sdk.UISlotContribution{
			{
				ID:       "core-dns-nav",
				Slot:     sdk.SlotSidebarPrimary,
				Title:    "DNS",
				EntryURL: "/addons/core-dns",
			},
		},
	}

	optionalAddon := &testAddon{
		manifest: sdk.AddonManifest{
			ID:      "optional-analytics",
			Name:    "Optional Analytics",
			Version: "1.0.0",
			Tier:    sdk.TierBuiltIn,
			Core:    false,
			Capabilities: sdk.CapabilitySpec{
				Routes:  []string{"GET /report"},
				UISlots: []sdk.UISlotID{sdk.SlotDashboardWidgets},
			},
		},
		routes: []sdk.RouteSpec{
			{
				Method: http.MethodGet,
				Path:   "/report",
				Handler: func(w http.ResponseWriter, _ *http.Request) {
					httpkit.WriteJSON(w, http.StatusOK, map[string]string{"addon": "optional-analytics"})
				},
			},
		},
		slots: []sdk.UISlotContribution{
			{
				ID:       "opt-widget",
				Slot:     sdk.SlotDashboardWidgets,
				Title:    "Analytics",
				EntryURL: "/addons/optional-analytics/widget",
			},
		},
	}

	if err := k.Addons().Register(coreAddon); err != nil {
		t.Fatalf("Register coreAddon: %v", err)
	}
	if err := k.Addons().Register(optionalAddon); err != nil {
		t.Fatalf("Register optionalAddon: %v", err)
	}
	if err := k.Start(ctx); err != nil {
		t.Fatalf("Start in safe mode: %v", err)
	}

	if !coreAddon.started.Load() {
		t.Fatal("expected built-in core addon to start in safe mode")
	}
	if optionalAddon.started.Load() {
		t.Fatal("expected non-core optional addon to be skipped in safe mode")
	}

	h := k.BuildHTTPHandler(HTTPConfig{
		AuthMiddleware: testHeaderAuthMiddleware,
		AddonHTTP: addons.HTTPConfig{
			CheckPermission: func(_ context.Context, _ *http.Request, _ string) (bool, error) {
				return true, nil
			},
			ResolveUserPermissions: func(_ context.Context, _ *http.Request) ([]string, error) {
				return []string{"apps:read"}, nil
			},
		},
	})

	// 1. /readyz returns 200 OK with safe_mode: true, 1 healthy (core), 1 disabled (optional).
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Result().StatusCode != http.StatusOK {
		t.Fatalf("GET /readyz status=%d body=%s", rec.Result().StatusCode, rec.Body.String())
	}
	assertNoStore(t, rec.Result(), "GET /readyz safe_mode")
	var ready readyzPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &ready); err != nil {
		t.Fatalf("decode /readyz: %v", err)
	}
	if !ready.SafeMode {
		t.Fatalf("expected safe_mode=true in /readyz, got %+v", ready)
	}
	if ready.Addons.Healthy != 1 || ready.Addons.Disabled != 1 || ready.Addons.Total != 2 {
		t.Fatalf("unexpected safe-mode addon summary: %+v", ready.Addons)
	}

	// 2. Core addon route works; optional addon route is rejected (not enabled).
	coreReq := httptest.NewRequest(http.MethodGet, "/api/v1/addons/core-dns/status", nil)
	coreReq.Header.Set("X-Test-User", "admin")
	coreRec := httptest.NewRecorder()
	h.ServeHTTP(coreRec, coreReq)
	if coreRec.Result().StatusCode != http.StatusOK {
		t.Fatalf("core addon route status=%d body=%s", coreRec.Result().StatusCode, coreRec.Body.String())
	}
	assertNoStore(t, coreRec.Result(), "core addon route default no-store")

	optReq := httptest.NewRequest(http.MethodGet, "/api/v1/addons/optional-analytics/report", nil)
	optReq.Header.Set("X-Test-User", "admin")
	optRec := httptest.NewRecorder()
	h.ServeHTTP(optRec, optReq)
	if optRec.Result().StatusCode == http.StatusOK {
		t.Fatalf("expected disabled optional addon route to fail in safe mode, got 200: %s", optRec.Body.String())
	}

	// 3. GET /api/v1/ui/manifest reports safe_mode=true and only includes core addon slots.
	uiReq := httptest.NewRequest(http.MethodGet, "/api/v1/ui/manifest", nil)
	uiReq.Header.Set("X-Test-User", "viewer")
	uiRec := httptest.NewRecorder()
	h.ServeHTTP(uiRec, uiReq)
	if uiRec.Result().StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/ui/manifest status=%d body=%s", uiRec.Result().StatusCode, uiRec.Body.String())
	}
	assertNoStore(t, uiRec.Result(), "GET /api/v1/ui/manifest")
	var manifest addons.UIManifest
	if err := json.Unmarshal(uiRec.Body.Bytes(), &manifest); err != nil {
		t.Fatalf("decode ui manifest: %v", err)
	}
	if !manifest.SafeMode {
		t.Fatal("expected ui manifest safe_mode=true")
	}
	if len(manifest.Addons) != 1 || manifest.Addons[0].ID != "core-dns" {
		t.Fatalf("expected only core-dns in safe-mode manifest, got %+v", manifest.Addons)
	}
	if len(manifest.Slots[sdk.SlotDashboardWidgets]) != 0 {
		t.Fatalf("expected optional addon widget excluded in safe mode, got %+v", manifest.Slots)
	}
}

func TestAddonRoutesMountingAuthRBACAndUIManifestFiltering(t *testing.T) {
	ctx := context.Background()
	k := New(
		config.Config{
			MetricsEnabled: true,
			ServiceName:    "hosting-panel",
		},
		"inst-addons-mount",
		WithCoreHealthCheck(func(context.Context) (map[string]string, error) {
			return map[string]string{"postgres": "ok"}, nil
		}),
	)
	defer func() { _ = k.Close(ctx) }()

	demoAddon := &testAddon{
		manifest: sdk.AddonManifest{
			ID:      "mail-relay",
			Name:    "Mail Relay",
			Version: "1.2.0",
			Tier:    sdk.TierBuiltIn,
			Capabilities: sdk.CapabilitySpec{
				Permissions: []string{"addon:mail-relay:read", "addon:mail-relay:admin"},
				Routes:      []string{"GET /status", "POST /flush"},
				UISlots:     []sdk.UISlotID{sdk.SlotSidebarPrimary, sdk.SlotSettingsPanels},
			},
		},
		routes: []sdk.RouteSpec{
			{
				Method:             http.MethodGet,
				Path:               "/status",
				RequiredPermission: "addon:mail-relay:read",
				Handler: func(w http.ResponseWriter, _ *http.Request) {
					httpkit.WriteJSON(w, http.StatusOK, map[string]string{"relay": "healthy"})
				},
			},
			{
				Method:             http.MethodPost,
				Path:               "/flush",
				RequiredPermission: "addon:mail-relay:admin",
				Handler: func(w http.ResponseWriter, _ *http.Request) {
					httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"flushed": true})
				},
			},
		},
		slots: []sdk.UISlotContribution{
			{
				ID:                 "mail-nav",
				Slot:               sdk.SlotSidebarPrimary,
				Title:              "Mail Relay",
				EntryURL:           "/addons/mail-relay",
				RequiredPermission: "addon:mail-relay:read",
			},
			{
				ID:                 "mail-settings",
				Slot:               sdk.SlotSettingsPanels,
				Title:              "Mail Admin",
				EntryURL:           "/addons/mail-relay/settings",
				RequiredPermission: "addon:mail-relay:admin",
			},
		},
	}

	if err := k.Addons().Register(demoAddon); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := k.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	userPerms := map[string][]string{
		"admin":  {addons.DefaultAdminPermission, "addon:mail-relay:read", "addon:mail-relay:admin"},
		"viewer": {"addon:mail-relay:read"},
	}

	h := k.BuildHTTPHandler(HTTPConfig{
		AuthMiddleware: testHeaderAuthMiddleware,
		AddonHTTP: addons.HTTPConfig{
			AdminPermission: addons.DefaultAdminPermission,
			CheckPermission: func(ctx context.Context, _ *http.Request, perm string) (bool, error) {
				p, ok := httpkit.PrincipalFromContext(ctx)
				if !ok {
					return false, nil
				}
				return slices.Contains(userPerms[p.UserID], perm), nil
			},
			ResolveUserPermissions: func(ctx context.Context, _ *http.Request) ([]string, error) {
				p, ok := httpkit.PrincipalFromContext(ctx)
				if !ok {
					return nil, nil
				}
				return userPerms[p.UserID], nil
			},
		},
	})

	// 1. Unauthenticated requests to /api/v1/addons and /api/v1/ui/manifest get 401 + no-store.
	for _, p := range []string{"/api/v1/addons", "/api/v1/addons/mail-relay", "/api/v1/ui/manifest"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Result().StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth GET %s: status=%d want 401", p, rec.Result().StatusCode)
		}
		assertNoStore(t, rec.Result(), "unauth GET "+p)
	}

	// 2. Non-admin gets 403 on GET /api/v1/addons management API, but 200 on GET /api/v1/ui/manifest
	//    with slots filtered strictly to their permissions.
	reqListViewer := httptest.NewRequest(http.MethodGet, "/api/v1/addons", nil)
	reqListViewer.Header.Set("X-Test-User", "viewer")
	recListViewer := httptest.NewRecorder()
	h.ServeHTTP(recListViewer, reqListViewer)
	if recListViewer.Result().StatusCode != http.StatusForbidden {
		t.Fatalf("viewer GET /api/v1/addons: status=%d want 403", recListViewer.Result().StatusCode)
	}
	assertNoStore(t, recListViewer.Result(), "viewer GET /api/v1/addons")

	reqUIV := httptest.NewRequest(http.MethodGet, "/api/v1/ui/manifest", nil)
	reqUIV.Header.Set("X-Test-User", "viewer")
	recUIV := httptest.NewRecorder()
	h.ServeHTTP(recUIV, reqUIV)
	if recUIV.Result().StatusCode != http.StatusOK {
		t.Fatalf("viewer GET /api/v1/ui/manifest: status=%d body=%s", recUIV.Result().StatusCode, recUIV.Body.String())
	}
	assertNoStore(t, recUIV.Result(), "viewer GET /api/v1/ui/manifest")
	var viewerManifest addons.UIManifest
	if err := json.Unmarshal(recUIV.Body.Bytes(), &viewerManifest); err != nil {
		t.Fatalf("decode viewer manifest: %v", err)
	}
	if len(viewerManifest.Slots[sdk.SlotSidebarPrimary]) != 1 {
		t.Fatalf("expected 1 sidebar slot for viewer, got %+v", viewerManifest.Slots)
	}
	if len(viewerManifest.Slots[sdk.SlotSettingsPanels]) != 0 {
		t.Fatalf("expected admin-only settings slot filtered out for viewer, got %+v", viewerManifest.Slots)
	}

	// 3. Viewer can call GET /api/v1/addons/mail-relay/status (has read perm) but NOT POST /flush (403).
	reqStatus := httptest.NewRequest(http.MethodGet, "/api/v1/addons/mail-relay/status", nil)
	reqStatus.Header.Set("X-Test-User", "viewer")
	recStatus := httptest.NewRecorder()
	h.ServeHTTP(recStatus, reqStatus)
	if recStatus.Result().StatusCode != http.StatusOK {
		t.Fatalf("viewer GET addon route: status=%d body=%s", recStatus.Result().StatusCode, recStatus.Body.String())
	}
	assertNoStore(t, recStatus.Result(), "addon route fail-closed no-store")

	reqFlush := httptest.NewRequest(http.MethodPost, "/api/v1/addons/mail-relay/flush", nil)
	reqFlush.Header.Set("X-Test-User", "viewer")
	recFlush := httptest.NewRecorder()
	h.ServeHTTP(recFlush, reqFlush)
	if recFlush.Result().StatusCode != http.StatusForbidden {
		t.Fatalf("viewer POST admin addon route: status=%d want 403", recFlush.Result().StatusCode)
	}

	// 4. Admin can list, disable, and re-enable the addon via /api/v1/addons.
	reqListAdmin := httptest.NewRequest(http.MethodGet, "/api/v1/addons", nil)
	reqListAdmin.Header.Set("X-Test-User", "admin")
	recListAdmin := httptest.NewRecorder()
	h.ServeHTTP(recListAdmin, reqListAdmin)
	if recListAdmin.Result().StatusCode != http.StatusOK {
		t.Fatalf("admin GET /api/v1/addons: status=%d body=%s", recListAdmin.Result().StatusCode, recListAdmin.Body.String())
	}
	assertNoStore(t, recListAdmin.Result(), "admin GET /api/v1/addons")

	reqDisable := httptest.NewRequest(http.MethodPost, "/api/v1/addons/mail-relay/disable", nil)
	reqDisable.Header.Set("X-Test-User", "admin")
	recDisable := httptest.NewRecorder()
	h.ServeHTTP(recDisable, reqDisable)
	if recDisable.Result().StatusCode != http.StatusOK {
		t.Fatalf("admin POST disable: status=%d body=%s", recDisable.Result().StatusCode, recDisable.Body.String())
	}
	assertNoStore(t, recDisable.Result(), "admin POST disable")

	reqEnable := httptest.NewRequest(http.MethodPost, "/api/v1/addons/mail-relay/enable", nil)
	reqEnable.Header.Set("X-Test-User", "admin")
	recEnable := httptest.NewRecorder()
	h.ServeHTTP(recEnable, reqEnable)
	if recEnable.Result().StatusCode != http.StatusOK {
		t.Fatalf("admin POST enable: status=%d body=%s", recEnable.Result().StatusCode, recEnable.Body.String())
	}
	assertNoStore(t, recEnable.Result(), "admin POST enable")
}

func TestReadyzReturns503WhenCoreFailsOrShuttingDown(t *testing.T) {
	t.Run("CoreDBFailure", func(t *testing.T) {
		k := New(
			config.Config{},
			"inst-db-down",
			WithCoreHealthCheck(func(context.Context) (map[string]string, error) {
				return nil, errors.New("postgresql ping failed: connection refused")
			}),
		)
		defer func() { _ = k.Close(context.Background()) }()

		h := k.BuildHTTPHandler(HTTPConfig{})
		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		resp := rec.Result()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("GET /readyz on DB failure: status=%d want 503 body=%s", resp.StatusCode, rec.Body.String())
		}
		assertNoStore(t, resp, "GET /readyz 503")
	})

	t.Run("ShuttingDown", func(t *testing.T) {
		k := New(
			config.Config{},
			"inst-drain",
			WithCoreHealthCheck(func(context.Context) (map[string]string, error) {
				return map[string]string{"postgres": "ok"}, nil
			}),
		)
		defer func() { _ = k.Close(context.Background()) }()

		k.MarkShuttingDown()
		h := k.BuildHTTPHandler(HTTPConfig{})
		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		resp := rec.Result()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("GET /readyz during drain: status=%d want 503", resp.StatusCode)
		}
		assertNoStore(t, resp, "GET /readyz drain")
	})
}

func TestMetricsEndpointNoStoreAndToggle(t *testing.T) {
	t.Run("Enabled", func(t *testing.T) {
		k := New(
			config.Config{
				MetricsEnabled: true,
				ServiceName:    "hosting-panel",
			},
			"inst-metrics",
			WithCoreHealthCheck(func(context.Context) (map[string]string, error) {
				return map[string]string{"postgres": "ok"}, nil
			}),
		)
		defer func() { _ = k.Close(context.Background()) }()

		h := k.BuildHTTPHandler(HTTPConfig{})

		// Trigger a request so HTTP metrics series are populated.
		hReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		hRec := httptest.NewRecorder()
		h.ServeHTTP(hRec, hReq)

		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		resp := rec.Result()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /metrics: status=%d body=%s", resp.StatusCode, rec.Body.String())
		}
		assertNoStore(t, resp, "GET /metrics")
		if ct := resp.Header.Get("Content-Type"); ct != telemetry.PrometheusTextContentType {
			t.Fatalf("GET /metrics Content-Type=%q, want %q", ct, telemetry.PrometheusTextContentType)
		}
		text := rec.Body.String()
		for _, want := range []string{
			"panel_http_requests_total",
			"panel_http_request_duration_seconds",
			"panel_cache_l1_hits_total",
			"panel_outbox_pending",
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("GET /metrics missing metric %q\nbody:\n%s", want, text)
			}
		}

		// POST /metrics must fail with 405 Method Not Allowed + no-store.
		postReq := httptest.NewRequest(http.MethodPost, "/metrics", nil)
		postRec := httptest.NewRecorder()
		h.ServeHTTP(postRec, postReq)
		if postRec.Result().StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("POST /metrics status=%d, want 405", postRec.Result().StatusCode)
		}
		assertNoStore(t, postRec.Result(), "POST /metrics")
	})

	t.Run("Disabled", func(t *testing.T) {
		k := New(config.Config{MetricsEnabled: false}, "inst-metrics-off")
		defer func() { _ = k.Close(context.Background()) }()

		h := k.BuildHTTPHandler(HTTPConfig{})
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Result().StatusCode != http.StatusNotFound {
			t.Fatalf("GET /metrics when disabled: status=%d want 404", rec.Result().StatusCode)
		}
		assertNoStore(t, rec.Result(), "GET /metrics disabled")
	})
}

func TestTraceparentPropagation(t *testing.T) {
	k := New(config.Config{MetricsEnabled: true}, "inst-trace")
	defer func() { _ = k.Close(context.Background()) }()

	var seenTrace telemetry.TraceContext
	h := k.BuildHTTPHandler(HTTPConfig{
		RegisterAuthedRoutes: func(mux *http.ServeMux) {
			mux.HandleFunc("GET /api/v1/ping", func(w http.ResponseWriter, r *http.Request) {
				tc, _ := telemetry.TraceFromContext(r.Context())
				seenTrace = tc
				httpkit.WriteJSON(w, http.StatusOK, map[string]string{"trace_id": tc.TraceID})
			})
		},
	})

	const (
		inTraceID  = "4bf92f3577b34da6a3ce929d0e0e4736"
		inParentID = "00f067aa0ba902b7"
	)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ping", nil)
	req.Header.Set("Traceparent", "00-"+inTraceID+"-"+inParentID+"-01")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	resp := rec.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/ping status=%d body=%s", resp.StatusCode, rec.Body.String())
	}
	if seenTrace.TraceID != inTraceID {
		t.Fatalf("context TraceID=%q, want %q", seenTrace.TraceID, inTraceID)
	}
	if seenTrace.ParentSpanID != inParentID {
		t.Fatalf("context ParentSpanID=%q, want %q", seenTrace.ParentSpanID, inParentID)
	}
	if seenTrace.SpanID == "" || seenTrace.SpanID == inParentID {
		t.Fatalf("expected fresh child SpanID, got %q", seenTrace.SpanID)
	}
	if got := resp.Header.Get(telemetry.HeaderTraceID); got != inTraceID {
		t.Fatalf("response X-Trace-Id=%q, want %q", got, inTraceID)
	}
	outTP := resp.Header.Get(telemetry.HeaderTraceparent)
	tid, spanID, _, ok := telemetry.ParseTraceparent(outTP)
	if !ok || tid != inTraceID || spanID != seenTrace.SpanID {
		t.Fatalf("unexpected response Traceparent=%q (want trace=%s span=%s)", outTP, inTraceID, seenTrace.SpanID)
	}
}

func TestAPIRateLimitAndBulkheadProtection(t *testing.T) {
	t.Run("RateLimit429", func(t *testing.T) {
		now := time.Unix(1700000000, 0)
		k := New(
			config.Config{},
			"inst-rl",
			WithRateLimit(httpkit.RateLimitConfig{
				RequestsPerSecond: 1,
				Burst:             2,
				Now:               func() time.Time { return now },
			}),
		)
		defer func() { _ = k.Close(context.Background()) }()

		h := k.BuildHTTPHandler(HTTPConfig{
			RegisterAuthedRoutes: func(mux *http.ServeMux) {
				mux.HandleFunc("GET /api/v1/test-rl", func(w http.ResponseWriter, _ *http.Request) {
					httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
				})
			},
		})

		for i := 0; i < 2; i++ {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/test-rl", nil)
			req.RemoteAddr = "10.0.0.5:1234"
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Result().StatusCode != http.StatusOK {
				t.Fatalf("req %d: status=%d want 200", i, rec.Result().StatusCode)
			}
		}

		// 3rd request in same instant hits 429 + Retry-After + no-store.
		req3 := httptest.NewRequest(http.MethodGet, "/api/v1/test-rl", nil)
		req3.RemoteAddr = "10.0.0.5:1234"
		rec3 := httptest.NewRecorder()
		h.ServeHTTP(rec3, req3)
		if rec3.Result().StatusCode != http.StatusTooManyRequests {
			t.Fatalf("req 3: status=%d want 429 body=%s", rec3.Result().StatusCode, rec3.Body.String())
		}
		assertNoStore(t, rec3.Result(), "429 rate limit")
		if rec3.Result().Header.Get("Retry-After") == "" {
			t.Fatal("expected Retry-After header on 429")
		}

		// /healthz must remain unaffected by API rate limit exhaustion.
		hReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		hReq.RemoteAddr = "10.0.0.5:1234"
		hRec := httptest.NewRecorder()
		h.ServeHTTP(hRec, hReq)
		if hRec.Result().StatusCode != http.StatusOK {
			t.Fatalf("/healthz affected by API rate limit: status=%d", hRec.Result().StatusCode)
		}
	})

	t.Run("Bulkhead503", func(t *testing.T) {
		k := New(
			config.Config{},
			"inst-bh",
			WithBulkhead(httpkit.BulkheadConfig{
				MaxConcurrent: 1,
				WaitTimeout:   0,
			}),
		)
		defer func() { _ = k.Close(context.Background()) }()

		entered := make(chan struct{})
		release := make(chan struct{})
		h := k.BuildHTTPHandler(HTTPConfig{
			RegisterAuthedRoutes: func(mux *http.ServeMux) {
				mux.HandleFunc("GET /api/v1/slow", func(w http.ResponseWriter, _ *http.Request) {
					close(entered)
					<-release
					httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
				})
			},
		})

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/api/v1/slow", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
		}()

		<-entered
		req2 := httptest.NewRequest(http.MethodGet, "/api/v1/slow", nil)
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)

		close(release)
		wg.Wait()

		if rec2.Result().StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("saturated bulkhead status=%d want 503", rec2.Result().StatusCode)
		}
		assertNoStore(t, rec2.Result(), "503 bulkhead")
	})
}

type noopKernelAgentInvoker struct{}

func (noopKernelAgentInvoker) InvokeAddonOp(context.Context, string, string, string, []byte, map[string]string) (addonrpc.AgentOpResult, error) {
	return addonrpc.AgentOpResult{}, nil
}

func (noopKernelAgentInvoker) StreamAddonOp(context.Context, string, string, string, []byte, map[string]string, func(addonrpc.AgentOpChunk) error) error {
	return nil
}

type noopKernelNodeLister struct{}

func (noopKernelNodeLister) ListBrokerNodes(context.Context) ([]addonrpc.BrokerNode, error) {
	return nil, nil
}

func TestKernelAddonBrokerOptionsAndDefaultCipher(t *testing.T) {
	kek := make([]byte, 32)
	for i := range kek {
		kek[i] = byte(i + 1)
	}

	k := New(
		config.Config{MasterKEK: kek},
		"inst-broker",
		WithAddonAgentInvoker(noopKernelAgentInvoker{}),
		WithAddonNodeLister(noopKernelNodeLister{}),
	)
	defer func() { _ = k.Close(context.Background()) }()

	cipher := k.AddonSecretCipher()
	if cipher == nil {
		t.Fatal("expected default AddonSecretCipher derived from MasterKEK")
	}

	ctx := context.Background()
	ct, err := cipher.EncryptForAddon(ctx, "docker-apps", "registry", []byte("pat-123"))
	if err != nil {
		t.Fatalf("EncryptForAddon: %v", err)
	}
	pt, err := cipher.DecryptForAddon(ctx, "docker-apps", "registry", ct)
	if err != nil || string(pt) != "pat-123" {
		t.Fatalf("DecryptForAddon same addon/purpose = (%q, %v), want (\"pat-123\", nil)", string(pt), err)
	}
	if _, err := cipher.DecryptForAddon(ctx, "other-addon", "registry", ct); err == nil {
		t.Fatal("expected cross-addon DecryptForAddon to fail closed")
	}
	if _, err := cipher.DecryptForAddon(ctx, "docker-apps", "other-purpose", ct); err == nil {
		t.Fatal("expected cross-purpose DecryptForAddon to fail closed")
	}

	// Custom cipher override via WithAddonSecretCipher is preserved.
	k2 := New(
		config.Config{MasterKEK: kek},
		"inst-broker-custom",
		WithAddonSecretCipher(cipher),
	)
	defer func() { _ = k2.Close(context.Background()) }()
	if k2.AddonSecretCipher() != cipher {
		t.Fatal("expected WithAddonSecretCipher override to be preserved")
	}
}

func TestSSOExitSingleBulkheadAndRateLimitTraversal(t *testing.T) {
	now := time.Unix(1700000000, 0)
	k := New(
		config.Config{},
		"inst-sso-exit-single-guard",
		WithBulkhead(httpkit.BulkheadConfig{
			MaxConcurrent: 1,
			WaitTimeout:   0,
		}),
		WithRateLimit(httpkit.RateLimitConfig{
			RequestsPerSecond: 1,
			Burst:             1,
			Now:               func() time.Time { return now },
		}),
	)
	defer func() { _ = k.Close(context.Background()) }()

	var handlerCalls atomic.Int32
	h := k.BuildHTTPHandler(HTTPConfig{
		AuthMiddleware: testHeaderAuthMiddleware,
		RegisterAuthedRoutes: func(mux *http.ServeMux) {
			mux.HandleFunc("POST /api/v1/auth/sso/exit", func(w http.ResponseWriter, _ *http.Request) {
				handlerCalls.Add(1)
				httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"restored": true})
			})
		},
	})

	// With MaxConcurrent=1 and Burst=1, double-charging rootMux + authedMux would
	// reject the very first POST /api/v1/auth/sso/exit with 503 or 429.
	req1 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/exit", nil)
	req1.Header.Set("X-Test-User", "root")
	req1.RemoteAddr = "10.0.0.42:5000"
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Result().StatusCode != http.StatusOK {
		t.Fatalf("first POST /api/v1/auth/sso/exit: status=%d want 200 (body=%s)", rec1.Result().StatusCode, rec1.Body.String())
	}
	assertNoStore(t, rec1.Result(), "POST /api/v1/auth/sso/exit")
	if got := handlerCalls.Load(); got != 1 {
		t.Fatalf("handlerCalls=%d want 1", got)
	}

	// Second request in the same instant must hit 429, confirming the single authedMux rate limiter is active.
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/exit", nil)
	req2.Header.Set("X-Test-User", "root")
	req2.RemoteAddr = "10.0.0.42:5000"
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Result().StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second POST /api/v1/auth/sso/exit: status=%d want 429 (body=%s)", rec2.Result().StatusCode, rec2.Body.String())
	}
	assertNoStore(t, rec2.Result(), "POST /api/v1/auth/sso/exit 429")
}
