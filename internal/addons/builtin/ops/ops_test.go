package ops_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/addons/builtin/ops"
	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/conformance"
)

var expectedIDs = []string{
	ops.IDFiles,
	ops.IDAccess,
	ops.IDDomains,
	ops.IDCron,
	ops.IDDatabases,
	ops.IDBackups,
	ops.IDSecurity,
	ops.IDObservability,
}

func TestAllOpsAddonsConformance(t *testing.T) {
	t.Parallel()

	factories := map[string]func() sdk.Addon{
		ops.IDFiles:         func() sdk.Addon { return ops.NewFilesAddon(struct{}{}, nil) },
		ops.IDAccess:        func() sdk.Addon { return ops.NewAccessAddon(struct{}{}, nil) },
		ops.IDDomains:       func() sdk.Addon { return ops.NewDomainsAddon(struct{}{}, nil) },
		ops.IDCron:          func() sdk.Addon { return ops.NewCronAddon(struct{}{}, nil) },
		ops.IDDatabases:     func() sdk.Addon { return ops.NewDatabasesAddon(struct{}{}, nil) },
		ops.IDBackups:       func() sdk.Addon { return ops.NewBackupsAddon(struct{}{}, nil) },
		ops.IDSecurity:      func() sdk.Addon { return ops.NewSecurityAddon(struct{}{}, nil) },
		ops.IDObservability: func() sdk.Addon { return ops.NewObservabilityAddon(struct{}{}, nil) },
	}

	for _, id := range expectedIDs {
		factory := factories[id]
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			conformance.RunAddonConformanceSuite(t, factory)
		})
	}
}

func TestOpsManifestsMetadataAndDefensiveCloning(t *testing.T) {
	t.Parallel()

	all := ops.All(ops.Deps{})
	if len(all) != 8 {
		t.Fatalf("All() returned %d addons, want 8", len(all))
	}

	gotIDs := make([]string, 0, len(all))
	for _, addon := range all {
		m := addon.Manifest()
		gotIDs = append(gotIDs, m.ID)

		if err := addons.ValidateAddon(addon); err != nil {
			t.Fatalf("ValidateAddon(%q): %v", m.ID, err)
		}
		if m.Tier != sdk.TierBuiltIn {
			t.Errorf("%s: tier=%q, want %q", m.ID, m.Tier, sdk.TierBuiltIn)
		}
		if !m.Core {
			t.Errorf("%s: expected Core=true", m.ID)
		}
		if m.Version != ops.Version {
			t.Errorf("%s: version=%q, want %q", m.ID, m.Version, ops.Version)
		}
		if m.Author != ops.Author {
			t.Errorf("%s: author=%q, want %q", m.ID, m.Author, ops.Author)
		}
		if m.MinCoreVersion != ops.MinCoreVersion {
			t.Errorf("%s: min_core_version=%q, want %q", m.ID, m.MinCoreVersion, ops.MinCoreVersion)
		}
		if strings.TrimSpace(m.Description) == "" {
			t.Errorf("%s: description must not be empty", m.ID)
		}
		if !slices.Contains(m.Capabilities.Routes, "GET /status") {
			t.Errorf("%s: capabilities.routes %v missing GET /status", m.ID, m.Capabilities.Routes)
		}
		if len(m.Capabilities.Permissions) == 0 {
			t.Errorf("%s: expected declared tenancy permissions", m.ID)
		}
		if len(m.Capabilities.AgentOps) == 0 {
			t.Errorf("%s: expected declared agent_ops", m.ID)
		}

		// Mutating returned manifest slices must not mutate addon internal state.
		origPerm0 := m.Capabilities.Permissions[0]
		m.Capabilities.Permissions[0] = "tampered:perm"
		if again := addon.Manifest().Capabilities.Permissions[0]; again != origPerm0 {
			t.Errorf("%s: Manifest() did not defensively clone Capabilities.Permissions", m.ID)
		}
	}

	if !slices.Equal(gotIDs, expectedIDs) {
		t.Fatalf("All() IDs = %v, want %v", gotIDs, expectedIDs)
	}

	expectedStatusPerms := map[string]string{
		ops.IDFiles:         "apps:read",
		ops.IDAccess:        "apps:write",
		ops.IDDomains:       "apps:read",
		ops.IDCron:          "apps:read",
		ops.IDDatabases:     "apps:read",
		ops.IDBackups:       "nodes:manage",
		ops.IDSecurity:      "nodes:manage",
		ops.IDObservability: "apps:read",
	}
	for _, addon := range all {
		id := addon.Manifest().ID
		routes := addon.Routes()
		if len(routes) != 1 || routes[0].Path != "/status" {
			t.Fatalf("%s: unexpected routes %+v", id, routes)
		}
		if want := expectedStatusPerms[id]; routes[0].RequiredPermission != want {
			t.Errorf("%s: /status RequiredPermission=%q, want %q", id, routes[0].RequiredPermission, want)
		}
	}
}

func TestRegisterAllNormalAndSafeMode(t *testing.T) {
	t.Parallel()

	if err := ops.RegisterAll(nil, ops.Deps{}); err == nil {
		t.Fatal("RegisterAll(nil, ...) expected error, got nil")
	}

	t.Run("NormalMode", func(t *testing.T) {
		t.Parallel()
		reg := addons.NewRegistry(addons.RegistryConfig{})
		if err := ops.RegisterAll(reg, wiredDeps()); err != nil {
			t.Fatalf("RegisterAll: %v", err)
		}
		// Duplicate registration must fail cleanly.
		if err := ops.RegisterAll(reg, wiredDeps()); err == nil {
			t.Fatal("duplicate RegisterAll expected error, got nil")
		}

		ctx := context.Background()
		if err := reg.StartAll(ctx, false); err != nil {
			t.Fatalf("StartAll(safeMode=false): %v", err)
		}

		report := reg.HealthReport(ctx)
		if report.SafeMode {
			t.Fatalf("expected SafeMode=false, got true")
		}
		if report.Total != 8 || report.Healthy != 8 || report.Degraded != 0 || report.Isolated != 0 || report.Disabled != 0 {
			t.Fatalf("unexpected normal HealthReport: %+v", report)
		}

		views, err := reg.List(ctx)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(views) != 8 {
			t.Fatalf("List len=%d, want 8", len(views))
		}
		for _, v := range views {
			if v.Status != sdk.StatusEnabled || v.Health.State != sdk.HealthHealthy || !v.Core || v.Tier != sdk.TierBuiltIn {
				t.Errorf("unexpected view for %s: status=%s health=%s core=%v tier=%s", v.ID, v.Status, v.Health.State, v.Core, v.Tier)
			}
		}

		if err := reg.StopAll(ctx); err != nil {
			t.Fatalf("StopAll: %v", err)
		}
		// Idempotent second StopAll.
		if err := reg.StopAll(ctx); err != nil {
			t.Fatalf("second StopAll: %v", err)
		}
	})

	t.Run("SafeMode", func(t *testing.T) {
		t.Parallel()
		reg := addons.NewRegistry(addons.RegistryConfig{})
		if err := ops.RegisterAll(reg, wiredDeps()); err != nil {
			t.Fatalf("RegisterAll: %v", err)
		}
		// Add a non-core addon to verify safe mode keeps core ops addons enabled while skipping non-core.
		if err := reg.Register(&nonCoreStubAddon{}); err != nil {
			t.Fatalf("Register non-core stub: %v", err)
		}

		ctx := context.Background()
		if err := reg.StartAll(ctx, true); err != nil {
			t.Fatalf("StartAll(safeMode=true): %v", err)
		}

		report := reg.HealthReport(ctx)
		if !report.SafeMode {
			t.Fatalf("expected SafeMode=true")
		}
		if report.Total != 9 || report.Healthy != 8 || report.Disabled != 1 || report.Degraded != 0 || report.Isolated != 0 {
			t.Fatalf("unexpected safe-mode HealthReport: %+v", report)
		}

		for _, id := range expectedIDs {
			v, err := reg.Get(ctx, id)
			if err != nil {
				t.Fatalf("Get(%s): %v", id, err)
			}
			if v.Status != sdk.StatusEnabled || v.Health.State != sdk.HealthHealthy {
				t.Errorf("safe-mode core addon %s: status=%s health=%s, want enabled/healthy", id, v.Status, v.Health.State)
			}
		}

		nonCore, err := reg.Get(ctx, "optional-sample")
		if err != nil {
			t.Fatalf("Get(optional-sample): %v", err)
		}
		if nonCore.Status != sdk.StatusDisabled {
			t.Errorf("non-core addon status=%s in safe mode, want disabled", nonCore.Status)
		}
	})
}

func TestLiveHealthProbesAndTypedNilDetection(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	probeErr := errors.New("database pool unreachable")

	var typedNilSvc *struct{}
	deps := ops.Deps{
		Files:     typedNilSvc,
		Databases: struct{}{},
		Backups:   struct{}{},
		DefaultProbe: func(context.Context) error {
			return nil
		},
		DatabasesProbe: func(context.Context) error {
			return probeErr
		},
	}

	reg := addons.NewRegistry(addons.RegistryConfig{})
	if err := ops.RegisterAll(reg, deps); err != nil {
		t.Fatalf("RegisterAll: %v", err)
	}
	if err := reg.StartAll(ctx, false); err != nil {
		t.Fatalf("StartAll: %v", err)
	}

	report := reg.HealthReport(ctx)
	if report.Total != 8 || report.Healthy != 7 || report.Degraded != 1 {
		t.Fatalf("unexpected HealthReport with degraded databases probe: %+v", report)
	}
	if !slices.Equal(report.DegradedAddons, []string{ops.IDDatabases}) {
		t.Fatalf("DegradedAddons=%v, want [%s]", report.DegradedAddons, ops.IDDatabases)
	}

	dbView, err := reg.Get(ctx, ops.IDDatabases)
	if err != nil {
		t.Fatalf("Get(builtin-databases): %v", err)
	}
	if dbView.Health.State != sdk.HealthDegraded || !strings.Contains(dbView.Health.Message, probeErr.Error()) {
		t.Fatalf("unexpected databases health: %+v", dbView.Health)
	}
	if dbView.Health.Details["probe"] != "failed" || dbView.Health.Details["service_wired"] != "true" {
		t.Fatalf("unexpected databases health details: %+v", dbView.Health.Details)
	}

	filesView, err := reg.Get(ctx, ops.IDFiles)
	if err != nil {
		t.Fatalf("Get(builtin-files): %v", err)
	}
	if filesView.Health.State != sdk.HealthHealthy {
		t.Fatalf("expected files healthy via DefaultProbe, got %+v", filesView.Health)
	}
	if filesView.Health.Details["service_wired"] != "false" || filesView.Health.Details["probe"] != "ok" {
		t.Fatalf("typed nil service must report service_wired=false and probe=ok, got %+v", filesView.Health.Details)
	}

	// Direct Health() on unstarted / stopped addon reports HealthUnknown.
	standalone := ops.NewCronAddon(struct{}{}, nil)
	if st := standalone.Health(ctx); st.State != sdk.HealthUnknown {
		t.Fatalf("unstarted addon Health()=%q, want unknown", st.State)
	}
	if err := standalone.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if st := standalone.Health(ctx); st.State != sdk.HealthHealthy {
		t.Fatalf("started addon Health()=%q, want healthy", st.State)
	}
	if err := standalone.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if st := standalone.Health(ctx); st.State != sdk.HealthUnknown {
		t.Fatalf("stopped addon Health()=%q, want unknown", st.State)
	}

	// Cancelled context is rejected cleanly on Init/Start/Stop.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := standalone.Init(canceledCtx, sdk.HostServices{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Init(canceledCtx) = %v, want context.Canceled", err)
	}
	if err := standalone.Start(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Start(canceledCtx) = %v, want context.Canceled", err)
	}
	if err := standalone.Stop(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Stop(canceledCtx) = %v, want context.Canceled", err)
	}
}

func TestStatusEndpointsNoStoreRBACAndConcurrency(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	deps := wiredDeps()
	const rawSecurityErr = "fail2ban socket degraded: /var/run/fail2ban/fail2ban.sock permission denied"
	const rawDatabasesErr = "postgres pool unreachable: dsn=postgres://internal"
	deps.SecurityProbe = func(context.Context) error {
		return errors.New(rawSecurityErr)
	}
	deps.DatabasesProbe = func(context.Context) error {
		return errors.New(rawDatabasesErr)
	}

	reg := addons.NewRegistry(addons.RegistryConfig{})
	if err := ops.RegisterAll(reg, deps); err != nil {
		t.Fatalf("RegisterAll: %v", err)
	}
	if err := reg.StartAll(ctx, false); err != nil {
		t.Fatalf("StartAll: %v", err)
	}

	// Admin-only Registry.Get preserves detailed raw probe errors for diagnostics.
	secView, err := reg.Get(ctx, ops.IDSecurity)
	if err != nil {
		t.Fatalf("Get(builtin-security): %v", err)
	}
	if secView.Health.State != sdk.HealthDegraded || secView.Health.Message != rawSecurityErr {
		t.Fatalf("Registry.Get(builtin-security) health=%+v, want raw error %q", secView.Health, rawSecurityErr)
	}
	dbView, err := reg.Get(ctx, ops.IDDatabases)
	if err != nil {
		t.Fatalf("Get(builtin-databases): %v", err)
	}
	if dbView.Health.State != sdk.HealthDegraded || dbView.Health.Message != rawDatabasesErr {
		t.Fatalf("Registry.Get(builtin-databases) health=%+v, want raw error %q", dbView.Health, rawDatabasesErr)
	}

	rolePerms := map[string][]string{
		"user-no-perms": {},
		"user-viewer":   {"apps:read"},
		"user-operator": {"apps:read", "apps:write"},
		"user-admin":    {"apps:read", "apps:write", "nodes:manage"},
	}

	handler := addons.NewHTTPHandler(reg, addons.HTTPConfig{
		CheckPermission: func(_ context.Context, r *http.Request, perm string) (bool, error) {
			p, ok := httpkit.PrincipalFromContext(r.Context())
			if !ok {
				return false, nil
			}
			return slices.Contains(rolePerms[p.UserID], perm), nil
		},
	})

	doStatus := func(userID, method, addonID string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/api/v1/addons/"+addonID+"/status", nil)
		if userID != "" {
			req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: userID}))
		}
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Unauthenticated caller receives 401 + no-store.
	unauthRec := doStatus("", http.MethodGet, ops.IDFiles)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET status=%d, want 401", unauthRec.Code)
	}
	assertNoStore(t, unauthRec)

	// 2. Authenticated caller with no permissions receives 403 + no-store on all addons.
	deniedRec := doStatus("user-no-perms", http.MethodGet, ops.IDFiles)
	if deniedRec.Code != http.StatusForbidden {
		t.Fatalf("forbidden GET status=%d, want 403", deniedRec.Code)
	}
	assertNoStore(t, deniedRec)

	// 3. Scoped viewer (apps:read only): allowed on files/domains/cron/databases/observability,
	//    denied (403 + no-store) on access (apps:write), backups (nodes:manage), and security (nodes:manage).
	for _, id := range []string{ops.IDAccess, ops.IDBackups, ops.IDSecurity} {
		rec := doStatus("user-viewer", http.MethodGet, id)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer GET /api/v1/addons/%s/status code=%d, want 403", id, rec.Code)
		}
		assertNoStore(t, rec)
	}
	for _, id := range []string{ops.IDFiles, ops.IDDomains, ops.IDCron, ops.IDDatabases, ops.IDObservability} {
		rec := doStatus("user-viewer", http.MethodGet, id)
		if rec.Code != http.StatusOK {
			t.Fatalf("viewer GET /api/v1/addons/%s/status code=%d, want 200", id, rec.Code)
		}
		assertNoStore(t, rec)
		if id == ops.IDDatabases {
			body := rec.Body.String()
			if strings.Contains(body, rawDatabasesErr) || strings.Contains(body, "dsn=") {
				t.Fatalf("viewer HTTP /status leaked raw probe error in body: %s", body)
			}
			var payload ops.StatusResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode viewer databases status: %v", err)
			}
			if payload.Health.State != sdk.HealthDegraded || payload.Health.Message != "domain readiness probe degraded" {
				t.Fatalf("viewer databases status health=%+v, want sanitized degraded message", payload.Health)
			}
		}
	}

	// 4. Operator (apps:read + apps:write): allowed on builtin-access, denied on host-scoped backups/security.
	if rec := doStatus("user-operator", http.MethodGet, ops.IDAccess); rec.Code != http.StatusOK {
		t.Fatalf("operator GET builtin-access/status code=%d, want 200", rec.Code)
	} else {
		assertNoStore(t, rec)
	}
	for _, id := range []string{ops.IDBackups, ops.IDSecurity} {
		rec := doStatus("user-operator", http.MethodGet, id)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("operator GET /api/v1/addons/%s/status code=%d, want 403", id, rec.Code)
		}
		assertNoStore(t, rec)
	}

	// 5. Method not allowed on POST /status returns 405 + no-store.
	postRec := doStatus("user-admin", http.MethodPost, ops.IDFiles)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /status code=%d, want 405", postRec.Code)
	}
	assertNoStore(t, postRec)

	// 6. Admin can inspect all 8 ops addons; HTTP /status always emits fail-closed no-store and redacts raw probe errors.
	for _, id := range expectedIDs {
		rec := doStatus("user-admin", http.MethodGet, id)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/addons/%s/status code=%d body=%s", id, rec.Code, rec.Body.String())
		}
		assertNoStore(t, rec)

		body := rec.Body.String()
		if strings.Contains(body, rawSecurityErr) || strings.Contains(body, rawDatabasesErr) ||
			strings.Contains(body, "fail2ban.sock") || strings.Contains(body, "dsn=") {
			t.Fatalf("%s: HTTP /status leaked raw probe error in body: %s", id, body)
		}

		var payload ops.StatusResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode %s status payload: %v", id, err)
		}
		if payload.AddonID != id {
			t.Errorf("%s: payload.AddonID=%q", id, payload.AddonID)
		}
		if payload.Tier != sdk.TierBuiltIn || !payload.Core || !payload.ServiceWired || !payload.Started {
			t.Errorf("%s: unexpected status metadata: %+v", id, payload)
		}
		if len(payload.DomainRoutes) == 0 {
			t.Errorf("%s: expected non-empty domain_routes", id)
		}
		if id == ops.IDSecurity || id == ops.IDDatabases {
			if payload.Health.State != sdk.HealthDegraded || payload.Health.Message != "domain readiness probe degraded" {
				t.Errorf("%s: expected sanitized degraded health in status payload, got %+v", id, payload.Health)
			}
		} else {
			if payload.Health.State != sdk.HealthHealthy {
				t.Errorf("%s: expected healthy status payload, got %+v", id, payload.Health)
			}
		}
	}

	// 7. Concurrent reads under -race across all 8 addons.
	var wg sync.WaitGroup
	for _, id := range expectedIDs {
		for range 4 {
			wg.Add(1)
			go func(addonID string) {
				defer wg.Done()
				rec := doStatus("user-admin", http.MethodGet, addonID)
				if rec.Code != http.StatusOK {
					t.Errorf("concurrent GET %s status=%d", addonID, rec.Code)
				}
			}(id)
		}
	}
	wg.Wait()
}

func assertNoStore(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	cc := rec.Header().Get("Cache-Control")
	if !strings.Contains(cc, "no-store") {
		t.Fatalf("expected Cache-Control containing no-store, got %q", cc)
	}
	if pragma := rec.Header().Get("Pragma"); pragma != "no-cache" {
		t.Fatalf("expected Pragma: no-cache, got %q", pragma)
	}
}

func wiredDeps() ops.Deps {
	return ops.Deps{
		Files:         struct{}{},
		Access:        struct{}{},
		Domains:       struct{}{},
		Cron:          struct{}{},
		Databases:     struct{}{},
		Backups:       struct{}{},
		Security:      struct{}{},
		Observability: struct{}{},
	}
}

type nonCoreStubAddon struct{}

func (*nonCoreStubAddon) Manifest() sdk.AddonManifest {
	return sdk.AddonManifest{
		ID:             "optional-sample",
		Name:           "Optional Sample",
		Version:        "1.0.0",
		Tier:           sdk.TierBuiltIn,
		Core:           false,
		Author:         "Test",
		MinCoreVersion: "1.0.0",
	}
}

func (*nonCoreStubAddon) Init(context.Context, sdk.HostServices) error { return nil }
func (*nonCoreStubAddon) Start(context.Context) error                  { return nil }
func (*nonCoreStubAddon) Stop(context.Context) error                   { return nil }
func (*nonCoreStubAddon) Health(context.Context) sdk.HealthStatus {
	return sdk.HealthStatus{State: sdk.HealthHealthy}
}
func (*nonCoreStubAddon) Routes() []sdk.RouteSpec                   { return nil }
func (*nonCoreStubAddon) SyncHooks() []sdk.SyncHookSpec             { return nil }
func (*nonCoreStubAddon) AsyncEvents() []sdk.AsyncEventSpec         { return nil }
func (*nonCoreStubAddon) WorkflowHandlers() []sdk.WorkflowHandlerSpec { return nil }
func (*nonCoreStubAddon) UISlots() []sdk.UISlotContribution         { return nil }
