package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"github.com/hosting-panel/hosting-panel/internal/platform/config"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/platform/telemetry"
)

func TestParseCLIOptionsSafeMode(t *testing.T) {
	t.Run("NoArgs", func(t *testing.T) {
		opts, err := parseCLIOptions(nil)
		if err != nil {
			t.Fatalf("parseCLIOptions(nil): %v", err)
		}
		if opts.safeModeSet || opts.safeMode {
			t.Fatalf("unexpected opts: %+v", opts)
		}
	})

	t.Run("SafeModeFlagEnabled", func(t *testing.T) {
		opts, err := parseCLIOptions([]string{"--safe-mode"})
		if err != nil {
			t.Fatalf("parseCLIOptions(--safe-mode): %v", err)
		}
		if !opts.safeModeSet || !opts.safeMode {
			t.Fatalf("expected safeModeSet=true safeMode=true, got %+v", opts)
		}
	})

	t.Run("SafeModeFlagExplicitFalse", func(t *testing.T) {
		opts, err := parseCLIOptions([]string{"--safe-mode=false"})
		if err != nil {
			t.Fatalf("parseCLIOptions(--safe-mode=false): %v", err)
		}
		if !opts.safeModeSet || opts.safeMode {
			t.Fatalf("expected safeModeSet=true safeMode=false, got %+v", opts)
		}
	})

	t.Run("UnknownFlagRejected", func(t *testing.T) {
		if _, err := parseCLIOptions([]string{"--unknown-flag"}); err == nil {
			t.Fatal("expected unknown flag to fail parsing")
		}
	})
}

func TestAddonPermissionCheckerAndResolver(t *testing.T) {
	ctx := context.Background()
	repo := tenancy.NewMemoryRepository()
	authz := tenancy.NewAuthorizer(repo, nil)

	zoneID := "zone-alpha"
	otherZoneID := "zone-beta"
	if err := repo.CreateRoleBinding(ctx, tenancy.RoleBinding{
		ID:        "rb-admin",
		UserID:    "u-admin",
		ScopeType: tenancy.ScopeGlobal,
		Role:      tenancy.RoleGlobalAdmin,
	}); err != nil {
		t.Fatalf("CreateRoleBinding admin: %v", err)
	}
	if err := repo.CreateRoleBinding(ctx, tenancy.RoleBinding{
		ID:        "rb-owner",
		UserID:    "u-owner",
		ScopeType: tenancy.ScopeZoneCascade,
		ZoneID:    &zoneID,
		Role:      tenancy.RoleOwner,
	}); err != nil {
		t.Fatalf("CreateRoleBinding owner: %v", err)
	}

	const dynViewerPerm = "addon:panel-demo:read"
	if err := tenancy.RegisterPermissionWithRoles(dynViewerPerm, tenancy.RoleOwner, tenancy.RoleViewer); err != nil {
		t.Fatalf("RegisterPermissionWithRoles: %v", err)
	}
	t.Cleanup(func() {
		tenancy.UnregisterPermissions(dynViewerPerm)
	})

	checker := newAddonPermissionChecker(authz)
	resolver := newAddonUserPermissionsResolver(authz)

	adminCtx := httpkit.WithPrincipal(ctx, httpkit.Principal{UserID: "u-admin"})
	ownerCtx := httpkit.WithPrincipal(ctx, httpkit.Principal{UserID: "u-owner"})

	// addons:manage is global_admin ONLY.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/addons", nil)
	ok, err := checker(adminCtx, req, string(tenancy.PermAddonsManage))
	if err != nil || !ok {
		t.Fatalf("expected global_admin allowed for addons:manage, got (%v, %v)", ok, err)
	}
	ok, err = checker(ownerCtx, req, string(tenancy.PermAddonsManage))
	if err != nil || ok {
		t.Fatalf("expected zone owner denied for addons:manage, got (%v, %v)", ok, err)
	}

	// Dynamic scoped permission with explicit zone_id enforces zone boundaries strictly.
	reqInScope := httptest.NewRequest(http.MethodGet, "/api/v1/addons/panel-demo/items?zone_id="+zoneID, nil)
	ok, err = checker(ownerCtx, reqInScope, dynViewerPerm)
	if err != nil || !ok {
		t.Fatalf("expected zone owner allowed for in-scope zone, got (%v, %v)", ok, err)
	}
	reqOutScope := httptest.NewRequest(http.MethodGet, "/api/v1/addons/panel-demo/items?zone_id="+otherZoneID, nil)
	ok, err = checker(ownerCtx, reqOutScope, dynViewerPerm)
	if err != nil || ok {
		t.Fatalf("expected zone owner denied for out-of-scope zone, got (%v, %v)", ok, err)
	}

	// Resolver returns effective permissions for UI manifest filtering.
	ownerPerms, err := resolver(ownerCtx, req)
	if err != nil {
		t.Fatalf("resolver(owner): %v", err)
	}
	if !slices.Contains(ownerPerms, dynViewerPerm) {
		t.Fatalf("expected %s in owner effective perms, got %v", dynViewerPerm, ownerPerms)
	}
	if slices.Contains(ownerPerms, string(tenancy.PermAddonsManage)) {
		t.Fatalf("owner must not hold addons:manage: %v", ownerPerms)
	}
}

func TestBuildAppEnterpriseKernelRoutesSafeModeMetricsAndAddons(t *testing.T) {
	pgDSN, _ := startEphemeralPostgres(t)
	cacheURL, _ := startEphemeralValkey(t, queue.PolicyAllKeysLRU, false)
	queueURL, _ := startEphemeralValkey(t, queue.PolicyNoEviction, true)
	kek := testMasterKEK(t)

	const (
		adminEmail     = "kernel-admin@panel.test"
		adminPassword  = "KernelAdminPassword!2026"
		userEmail      = "kernel-viewer@panel.test"
		userPassword   = "KernelViewerPassword!2026"
		zoneViewerMail = "kernel-zone-viewer@panel.test"
		zoneViewerPass = "KernelZoneViewerPassword!2026"
	)
	t.Setenv("BOOTSTRAP_ADMIN_EMAIL", adminEmail)
	t.Setenv("BOOTSTRAP_ADMIN_PASSWORD", adminPassword)

	buildCtx, cancelBuild := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelBuild()

	app, err := BuildApp(buildCtx, config.Config{
		ListenAddr:          "127.0.0.1:0",
		DatabaseURL:         pgDSN,
		CacheRedisURL:       cacheURL,
		QueueRedisURL:       queueURL,
		MasterKEK:           kek,
		SessionCookieSecure: false,
		SafeMode:            true,
		MetricsEnabled:      true,
		ServiceName:         "hosting-panel",
	})
	if err != nil {
		t.Fatalf("BuildApp: %v", err)
	}
	t.Cleanup(func() { _ = app.Close(context.Background()) })

	if app.Kernel() == nil || app.Addons() == nil {
		t.Fatal("expected non-nil Kernel and Addons registry")
	}

	if _, err := app.Identity().CreateUser(buildCtx, identity.CreateUserInput{
		Email:       userEmail,
		DisplayName: "Regular User",
		Password:    userPassword,
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	zoneViewerUser, err := app.Identity().CreateUser(buildCtx, identity.CreateUserInput{
		Email:       zoneViewerMail,
		DisplayName: "Scoped Zone Viewer",
		Password:    zoneViewerPass,
	})
	if err != nil {
		t.Fatalf("CreateUser(zoneViewer): %v", err)
	}

	srv := httptest.NewServer(app.Handler())
	t.Cleanup(srv.Close)

	// 1. /readyz includes safe_mode: true, checks, and addons summary, plus W3C traceparent.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/readyz", nil)
	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	req.Header.Set("Traceparent", "00-"+traceID+"-00f067aa0ba902b7-01")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /readyz status=%d", resp.StatusCode)
	}
	assertNoStoreHeaders(t, resp, "GET /readyz")
	if got := resp.Header.Get(telemetry.HeaderTraceID); got != traceID {
		t.Fatalf("X-Trace-Id=%q, want %q", got, traceID)
	}
	var ready struct {
		Status   string            `json:"status"`
		SafeMode bool              `json:"safe_mode"`
		Checks   map[string]string `json:"checks"`
		Addons   struct {
			Total       int      `json:"total"`
			Healthy     int      `json:"healthy"`
			Degraded    int      `json:"degraded"`
			Isolated    int      `json:"isolated"`
			Disabled    int      `json:"disabled"`
			DegradedIDs []string `json:"degraded_ids"`
			IsolatedIDs []string `json:"isolated_ids"`
		} `json:"addons"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ready); err != nil {
		t.Fatalf("decode /readyz: %v", err)
	}
	if ready.Status != "ready" || !ready.SafeMode || ready.Checks["postgres"] != "ok" {
		t.Fatalf("unexpected /readyz payload: %+v", ready)
	}
	if ready.Addons.Total != 15 || ready.Addons.Healthy != 15 || ready.Addons.Degraded != 0 || ready.Addons.Isolated != 0 {
		t.Fatalf("expected 15 healthy built-in addons in /readyz, got %+v", ready.Addons)
	}

	// 2. /metrics exposes Prometheus text with strict no-store and DB pool / cache gauges.
	mResp, mBody := doJSONRequest(t, http.MethodGet, srv.URL+"/metrics", nil, "", nil)
	if mResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics status=%d body=%s", mResp.StatusCode, string(mBody))
	}
	assertNoStoreHeaders(t, mResp, "GET /metrics")
	mText := string(mBody)
	for _, metric := range []string{"panel_http_requests_total", "panel_db_pool_conns", "panel_cache_l1_hits_total"} {
		if !strings.Contains(mText, metric) {
			t.Fatalf("GET /metrics missing %q", metric)
		}
	}

	// 3. /api/v1/addons & /api/v1/ui/manifest enforce auth, RBAC, and strict no-store.
	unauthAddons, _ := doJSONRequest(t, http.MethodGet, srv.URL+"/api/v1/addons", nil, "", nil)
	if unauthAddons.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth GET /api/v1/addons status=%d want 401", unauthAddons.StatusCode)
	}
	assertNoStoreHeaders(t, unauthAddons, "unauth /api/v1/addons")

	unauthUI, _ := doJSONRequest(t, http.MethodGet, srv.URL+"/api/v1/ui/manifest", nil, "", nil)
	if unauthUI.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth GET /api/v1/ui/manifest status=%d want 401", unauthUI.StatusCode)
	}
	assertNoStoreHeaders(t, unauthUI, "unauth /api/v1/ui/manifest")

	adminSess := mustLogin(t, srv.URL, adminEmail, adminPassword)
	userSess := mustLogin(t, srv.URL, userEmail, userPassword)

	// Non-admin denied /api/v1/addons (403) but allowed /api/v1/ui/manifest (200, safe_mode: true).
	userAddons, _ := doJSONRequest(t, http.MethodGet, srv.URL+"/api/v1/addons", &userSess, "", nil)
	if userAddons.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin GET /api/v1/addons status=%d want 403", userAddons.StatusCode)
	}
	assertNoStoreHeaders(t, userAddons, "non-admin /api/v1/addons")

	userUI, userUIBody := doJSONRequest(t, http.MethodGet, srv.URL+"/api/v1/ui/manifest", &userSess, "", nil)
	if userUI.StatusCode != http.StatusOK {
		t.Fatalf("authenticated GET /api/v1/ui/manifest status=%d body=%s", userUI.StatusCode, string(userUIBody))
	}
	assertNoStoreHeaders(t, userUI, "authenticated /api/v1/ui/manifest")
	if !strings.Contains(string(userUIBody), `"safe_mode":true`) {
		t.Fatalf("expected safe_mode:true in UI manifest, got %s", string(userUIBody))
	}

	// Global admin allowed GET /api/v1/addons (200, no-store) and sees all 15 built-in Tier-1 addons enabled & healthy.
	adminAddons, adminAddonsBody := doJSONRequest(t, http.MethodGet, srv.URL+"/api/v1/addons", &adminSess, "", nil)
	if adminAddons.StatusCode != http.StatusOK {
		t.Fatalf("admin GET /api/v1/addons status=%d body=%s", adminAddons.StatusCode, string(adminAddonsBody))
	}
	assertNoStoreHeaders(t, adminAddons, "admin /api/v1/addons")

	var addonsPayload struct {
		SafeMode bool `json:"safe_mode"`
		Addons   []struct {
			ID     string `json:"id"`
			Tier   string `json:"tier"`
			Core   bool   `json:"core"`
			Status string `json:"status"`
			Health struct {
				State string `json:"state"`
			} `json:"health"`
		} `json:"addons"`
	}
	if err := json.Unmarshal(adminAddonsBody, &addonsPayload); err != nil {
		t.Fatalf("decode GET /api/v1/addons: %v", err)
	}
	if !addonsPayload.SafeMode {
		t.Fatal("expected safe_mode=true in GET /api/v1/addons")
	}
	expectedBuiltInIDs := []string{
		"builtin-access",
		"builtin-backups",
		"builtin-cron",
		"builtin-databases",
		"builtin-domains",
		"builtin-files",
		"builtin-observability",
		"builtin-security",
		"runtime-dotnet",
		"runtime-go",
		"runtime-nodejs",
		"runtime-php",
		"runtime-proxy",
		"runtime-python",
		"runtime-static",
	}
	gotIDs := make([]string, 0, len(addonsPayload.Addons))
	for _, a := range addonsPayload.Addons {
		gotIDs = append(gotIDs, a.ID)
		if a.Tier != "built_in" {
			t.Errorf("addon %q tier=%q want built_in", a.ID, a.Tier)
		}
		if !a.Core {
			t.Errorf("addon %q core=false want true", a.ID)
		}
		if a.Status != "enabled" {
			t.Errorf("addon %q status=%q want enabled", a.ID, a.Status)
		}
		if a.Health.State != "healthy" {
			t.Errorf("addon %q health=%q want healthy", a.ID, a.Health.State)
		}
	}
	slices.Sort(gotIDs)
	if !slices.Equal(gotIDs, expectedBuiltInIDs) {
		t.Fatalf("GET /api/v1/addons IDs = %v, want %v", gotIDs, expectedBuiltInIDs)
	}

	// 4. Built-in addon /status routes enforce tiered RBAC and strict no-store headers.
	zone, err := app.Tenancy().CreateZone(buildCtx, adminSess.userID, tenancy.CreateZoneRequest{
		Slug: "addon-rbac-zone",
		Name: "Addon RBAC Zone",
		Quota: tenancy.Quota{
			MaxApps:       5,
			CPUMillicores: 2000,
			MemoryMB:      2048,
			DiskGB:        20,
		},
	})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if _, err := app.Tenancy().CreateRoleBinding(buildCtx, adminSess.userID, tenancy.CreateRoleBindingRequest{
		UserID:    zoneViewerUser.ID,
		ScopeType: tenancy.ScopeZoneCascade,
		ZoneID:    strPtr(zone.ID),
		Role:      tenancy.RoleViewer,
	}); err != nil {
		t.Fatalf("CreateRoleBinding(zone viewer): %v", err)
	}
	zoneViewerSess := mustLogin(t, srv.URL, zoneViewerMail, zoneViewerPass)

	// Global admin is allowed on all built-in /status routes; unprivileged users are denied (403).
	for _, id := range []string{"builtin-security", "builtin-backups", "builtin-access", "builtin-files", "runtime-php", "runtime-nodejs"} {
		stResp, stBody := doJSONRequest(t, http.MethodGet, srv.URL+"/api/v1/addons/"+id+"/status", &adminSess, "", nil)
		if stResp.StatusCode != http.StatusOK {
			t.Fatalf("admin GET /api/v1/addons/%s/status status=%d body=%s", id, stResp.StatusCode, string(stBody))
		}
		assertNoStoreHeaders(t, stResp, "admin /api/v1/addons/"+id+"/status")

		deniedResp, _ := doJSONRequest(t, http.MethodGet, srv.URL+"/api/v1/addons/"+id+"/status", &userSess, "", nil)
		if deniedResp.StatusCode != http.StatusForbidden {
			t.Fatalf("unprivileged GET /api/v1/addons/%s/status status=%d want 403", id, deniedResp.StatusCode)
		}
		assertNoStoreHeaders(t, deniedResp, "unprivileged /api/v1/addons/"+id+"/status")
	}

	// Scoped zone viewer (apps:read only) is denied on sensitive/host-scoped ops routes (403)
	// and allowed on read-only status routes (200), all with strict no-store headers.
	for _, id := range []string{"builtin-security", "builtin-backups", "builtin-access"} {
		deniedViewer, _ := doJSONRequest(t, http.MethodGet, srv.URL+"/api/v1/addons/"+id+"/status", &zoneViewerSess, "", nil)
		if deniedViewer.StatusCode != http.StatusForbidden {
			t.Fatalf("zone viewer GET /api/v1/addons/%s/status status=%d want 403", id, deniedViewer.StatusCode)
		}
		assertNoStoreHeaders(t, deniedViewer, "zone viewer denied /api/v1/addons/"+id+"/status")
	}
	for _, id := range []string{"builtin-files", "runtime-php"} {
		allowedViewer, body := doJSONRequest(t, http.MethodGet, srv.URL+"/api/v1/addons/"+id+"/status", &zoneViewerSess, "", nil)
		if allowedViewer.StatusCode != http.StatusOK {
			t.Fatalf("zone viewer GET /api/v1/addons/%s/status status=%d body=%s", id, allowedViewer.StatusCode, string(body))
		}
		assertNoStoreHeaders(t, allowedViewer, "zone viewer allowed /api/v1/addons/"+id+"/status")
	}

	// 5. Admin UI manifest exposes all 15 built-in addons without duplicating native wizard.app_types cards.
	adminUI, adminUIBody := doJSONRequest(t, http.MethodGet, srv.URL+"/api/v1/ui/manifest", &adminSess, "", nil)
	if adminUI.StatusCode != http.StatusOK {
		t.Fatalf("admin GET /api/v1/ui/manifest status=%d body=%s", adminUI.StatusCode, string(adminUIBody))
	}
	assertNoStoreHeaders(t, adminUI, "admin /api/v1/ui/manifest")
	var uiPayload struct {
		Addons []struct {
			ID string `json:"id"`
		} `json:"addons"`
		Slots map[string][]struct {
			ID string `json:"id"`
		} `json:"slots"`
	}
	if err := json.Unmarshal(adminUIBody, &uiPayload); err != nil {
		t.Fatalf("decode admin /api/v1/ui/manifest: %v", err)
	}
	if len(uiPayload.Addons) != 15 {
		t.Fatalf("expected 15 built-in addons in admin UI manifest, got %d", len(uiPayload.Addons))
	}
	if len(uiPayload.Slots["wizard.app_types"]) != 0 {
		t.Fatalf("expected 0 wizard.app_types slots from built-in addons (native wizard cards must not duplicate), got %d", len(uiPayload.Slots["wizard.app_types"]))
	}
}
