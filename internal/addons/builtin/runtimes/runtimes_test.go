package runtimes_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	builtinruntimes "github.com/hosting-panel/hosting-panel/internal/addons/builtin/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	modruntimes "github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/conformance"
)

var expectedRuntimeAddonIDs = []string{
	builtinruntimes.AddonIDDotNet,
	builtinruntimes.AddonIDGo,
	builtinruntimes.AddonIDNodeJS,
	builtinruntimes.AddonIDPHP,
	builtinruntimes.AddonIDProxy,
	builtinruntimes.AddonIDPython,
	builtinruntimes.AddonIDStatic,
}

func TestAllRuntimeAddonsConformanceSuite(t *testing.T) {
	all := builtinruntimes.All(builtinruntimes.Deps{})
	if len(all) != 7 {
		t.Fatalf("expected 7 built-in runtime addons, got %d", len(all))
	}

	seenIDs := make([]string, 0, len(all))
	for i := range all {
		idx := i
		id := all[idx].Manifest().ID
		seenIDs = append(seenIDs, id)

		t.Run(id, func(t *testing.T) {
			conformance.RunAddonConformanceSuite(t, func() sdk.Addon {
				fresh := builtinruntimes.All(builtinruntimes.Deps{})
				return fresh[idx]
			})

			m := all[idx].Manifest()
			if m.Tier != sdk.TierBuiltIn {
				t.Errorf("addon %q tier = %q, want %q", id, m.Tier, sdk.TierBuiltIn)
			}
			if !m.Core {
				t.Errorf("addon %q must declare Core=true", id)
			}
			if m.Version != builtinruntimes.AddonVersion {
				t.Errorf("addon %q version = %q, want %q", id, m.Version, builtinruntimes.AddonVersion)
			}
			if m.Author != builtinruntimes.AddonAuthor {
				t.Errorf("addon %q author = %q, want %q", id, m.Author, builtinruntimes.AddonAuthor)
			}
			if m.MinCoreVersion != builtinruntimes.MinCoreVersion {
				t.Errorf("addon %q min_core_version = %q, want %q", id, m.MinCoreVersion, builtinruntimes.MinCoreVersion)
			}
			if strings.TrimSpace(m.Description) == "" {
				t.Errorf("addon %q description must not be empty", id)
			}
			if len(m.Capabilities.Permissions) == 0 {
				t.Errorf("addon %q must declare permissions", id)
			}
			if len(m.Capabilities.AgentOps) == 0 {
				t.Errorf("addon %q must declare agent_ops", id)
			}
			if !slices.Contains(m.Capabilities.Routes, "GET /status") {
				t.Errorf("addon %q must declare GET /status in capabilities.routes, got %v", id, m.Capabilities.Routes)
			}
		})
	}

	slices.Sort(seenIDs)
	if !slices.Equal(seenIDs, expectedRuntimeAddonIDs) {
		t.Fatalf("runtime addon IDs = %v, want %v", seenIDs, expectedRuntimeAddonIDs)
	}
}

func TestRegisterAllValidationError(t *testing.T) {
	if err := builtinruntimes.RegisterAll(nil, builtinruntimes.Deps{}); err == nil {
		t.Fatal("expected RegisterAll(nil, ...) to fail")
	}

	reg := addons.NewRegistry(addons.RegistryConfig{})
	if err := builtinruntimes.RegisterAll(reg, builtinruntimes.Deps{}); err != nil {
		t.Fatalf("first RegisterAll: %v", err)
	}
	if err := builtinruntimes.RegisterAll(reg, builtinruntimes.Deps{}); err == nil {
		t.Fatal("expected duplicate RegisterAll to fail")
	}
}

func TestRegisterAllStartAllAndStatusRoutes(t *testing.T) {
	ctx := context.Background()
	reg := addons.NewRegistry(addons.RegistryConfig{})

	if err := builtinruntimes.RegisterAll(reg, builtinruntimes.Deps{}); err != nil {
		t.Fatalf("RegisterAll: %v", err)
	}
	if err := reg.StartAll(ctx, false); err != nil {
		t.Fatalf("StartAll(safeMode=false): %v", err)
	}
	t.Cleanup(func() {
		_ = reg.StopAll(context.Background())
	})

	views, err := reg.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(views) != 7 {
		t.Fatalf("expected 7 registered runtime addons, got %d", len(views))
	}
	for _, v := range views {
		if v.Tier != sdk.TierBuiltIn {
			t.Errorf("addon %q tier=%q want %q", v.ID, v.Tier, sdk.TierBuiltIn)
		}
		if !v.Core {
			t.Errorf("addon %q core=false want true", v.ID)
		}
		if v.Status != sdk.StatusEnabled {
			t.Errorf("addon %q status=%q want %q", v.ID, v.Status, sdk.StatusEnabled)
		}
		if v.Health.State != sdk.HealthHealthy {
			t.Errorf("addon %q health=%q (msg=%q) want %q", v.ID, v.Health.State, v.Health.Message, sdk.HealthHealthy)
		}
	}

	// Verify GET /api/v1/addons/<id>/status on all 7 runtime addons with strict no-store headers
	// and real provider catalog metadata (available_versions + supported_distros).
	handler := addons.NewHTTPHandler(reg, addons.HTTPConfig{
		CheckPermission: func(_ context.Context, _ *http.Request, perm string) (bool, error) {
			return perm == "apps:read" || perm == addons.DefaultAdminPermission, nil
		},
		ResolveUserPermissions: func(_ context.Context, _ *http.Request) ([]string, error) {
			return []string{"apps:read"}, nil
		},
	})

	for _, id := range expectedRuntimeAddonIDs {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/addons/"+id+"/status", nil)
		req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "user-1"}))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		res := rec.Result()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/addons/%s/status status=%d body=%s", id, res.StatusCode, rec.Body.String())
		}
		cc := res.Header.Get("Cache-Control")
		if !strings.Contains(cc, "no-store") {
			t.Errorf("GET /api/v1/addons/%s/status Cache-Control=%q missing no-store", id, cc)
		}
		if pragma := res.Header.Get("Pragma"); pragma != "no-cache" {
			t.Errorf("GET /api/v1/addons/%s/status Pragma=%q want no-cache", id, pragma)
		}

		var payload builtinruntimes.StatusResponse
		if err := json.NewDecoder(rec.Body).Decode(&payload); err != nil {
			t.Fatalf("decode /status for %s: %v", id, err)
		}
		if payload.AddonID != id {
			t.Errorf("addon_id=%q want %q", payload.AddonID, id)
		}
		if !payload.RuntimeID.Valid() {
			t.Errorf("runtime_id=%q invalid", payload.RuntimeID)
		}
		if payload.Tier != sdk.TierBuiltIn || !payload.Core {
			t.Errorf("unexpected tier=%q core=%v", payload.Tier, payload.Core)
		}
		if payload.Health.State != sdk.HealthHealthy {
			t.Errorf("%s health=%q want healthy", id, payload.Health.State)
		}
		if len(payload.AvailableVersions) == 0 {
			t.Errorf("%s expected non-empty available_versions from provider catalog", id)
		}
		if len(payload.SupportedDistros) == 0 {
			t.Errorf("%s expected non-empty supported_distros from provider catalog", id)
		}
		if len(payload.Frameworks) == 0 {
			t.Errorf("%s expected non-empty frameworks", id)
		}
	}

	// Verify UI manifest lists all 7 built-in runtime addons without duplicating native wizard.app_types cards.
	uiManifest := reg.UIManifest(ctx, []string{"apps:read"})
	if len(uiManifest.Addons) != 7 {
		t.Fatalf("expected 7 runtime addons in UI manifest, got %d", len(uiManifest.Addons))
	}
	if wizardSlots := uiManifest.Slots[sdk.SlotWizardAppTypes]; len(wizardSlots) != 0 {
		t.Fatalf("built-in runtime addons must not duplicate native wizard.app_types cards, got %d slots", len(wizardSlots))
	}

	// Verify caller without apps:read receives 403 + no-store on /status.
	deniedHandler := addons.NewHTTPHandler(reg, addons.HTTPConfig{
		CheckPermission: func(_ context.Context, _ *http.Request, _ string) (bool, error) {
			return false, nil
		},
	})
	reqDenied := httptest.NewRequest(http.MethodGet, "/api/v1/addons/runtime-php/status", nil)
	reqDenied = reqDenied.WithContext(httpkit.WithPrincipal(reqDenied.Context(), httpkit.Principal{UserID: "user-no-perm"}))
	recDenied := httptest.NewRecorder()
	deniedHandler.ServeHTTP(recDenied, reqDenied)
	if recDenied.Result().StatusCode != http.StatusForbidden {
		t.Fatalf("denied /status status=%d want 403", recDenied.Result().StatusCode)
	}
	if !strings.Contains(recDenied.Result().Header.Get("Cache-Control"), "no-store") {
		t.Fatalf("denied /status missing no-store header")
	}
}

func TestSafeModeKeepsCoreRuntimeAddonsEnabledAndSkipsNonCore(t *testing.T) {
	ctx := context.Background()
	reg := addons.NewRegistry(addons.RegistryConfig{})

	if err := builtinruntimes.RegisterAll(reg, builtinruntimes.Deps{}); err != nil {
		t.Fatalf("RegisterAll: %v", err)
	}
	if err := reg.Register(&nonCoreStubAddon{}); err != nil {
		t.Fatalf("Register non-core stub: %v", err)
	}

	if err := reg.StartAll(ctx, true); err != nil {
		t.Fatalf("StartAll(safeMode=true): %v", err)
	}
	t.Cleanup(func() {
		_ = reg.StopAll(context.Background())
	})

	if !reg.SafeMode() {
		t.Fatal("expected SafeMode()=true")
	}

	for _, id := range expectedRuntimeAddonIDs {
		v, err := reg.Get(ctx, id)
		if err != nil {
			t.Fatalf("Get(%s): %v", id, err)
		}
		if v.Status != sdk.StatusEnabled || v.Health.State != sdk.HealthHealthy {
			t.Errorf("core runtime addon %s status=%q health=%q want enabled/healthy in safe mode", id, v.Status, v.Health.State)
		}
	}

	nonCore, err := reg.Get(ctx, "thirdparty-demo")
	if err != nil {
		t.Fatalf("Get(thirdparty-demo): %v", err)
	}
	if nonCore.Status != sdk.StatusDisabled {
		t.Fatalf("non-core addon status=%q want disabled in safe mode", nonCore.Status)
	}
}

func TestDegradedHealthWhenProviderMissingOrReadinessFails(t *testing.T) {
	ctx := context.Background()

	t.Run("EmptyRegistryReportsDegraded", func(t *testing.T) {
		reg := addons.NewRegistry(addons.RegistryConfig{})
		emptyRuntimeReg := modruntimes.NewRegistry()
		if err := builtinruntimes.RegisterAll(reg, builtinruntimes.Deps{
			Registry: emptyRuntimeReg,
		}); err != nil {
			t.Fatalf("RegisterAll: %v", err)
		}
		if err := reg.StartAll(ctx, false); err != nil {
			t.Fatalf("StartAll: %v", err)
		}
		t.Cleanup(func() { _ = reg.StopAll(context.Background()) })

		report := reg.HealthReport(ctx)
		if report.Degraded != 7 {
			t.Fatalf("expected 7 degraded runtime addons with empty provider registry, got %+v", report)
		}
	})

	t.Run("ReadinessProbeErrorReportsDegradedAndRedactsHTTPStatus", func(t *testing.T) {
		const rawInternalErr = "postgres dial tcp 10.0.0.5:5432: connection refused"
		reg := addons.NewRegistry(addons.RegistryConfig{})
		if err := builtinruntimes.RegisterAll(reg, builtinruntimes.Deps{
			ReadinessCheck: func(context.Context) error {
				return errors.New(rawInternalErr)
			},
		}); err != nil {
			t.Fatalf("RegisterAll: %v", err)
		}
		if err := reg.StartAll(ctx, false); err != nil {
			t.Fatalf("StartAll: %v", err)
		}
		t.Cleanup(func() { _ = reg.StopAll(context.Background()) })

		// Admin/kernel Registry.Get retains detailed diagnostic message.
		v, err := reg.Get(ctx, builtinruntimes.AddonIDGo)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if v.Health.State != sdk.HealthDegraded {
			t.Fatalf("expected degraded health state, got %+v", v.Health)
		}
		if !strings.Contains(v.Health.Message, rawInternalErr) {
			t.Fatalf("expected detailed readiness error in Registry.Get health, got %q", v.Health.Message)
		}

		// Tenant-facing HTTP /status redacts raw internal probe errors.
		handler := addons.NewHTTPHandler(reg, addons.HTTPConfig{
			CheckPermission: func(_ context.Context, _ *http.Request, perm string) (bool, error) {
				return perm == "apps:read", nil
			},
		})
		req := httptest.NewRequest(http.MethodGet, "/api/v1/addons/"+builtinruntimes.AddonIDGo+"/status", nil)
		req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "viewer-1"}))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		res := rec.Result()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET /status status=%d body=%s", res.StatusCode, rec.Body.String())
		}
		if !strings.Contains(res.Header.Get("Cache-Control"), "no-store") {
			t.Fatalf("GET /status missing no-store header")
		}
		bodyText := rec.Body.String()
		if strings.Contains(bodyText, "10.0.0.5") || strings.Contains(bodyText, "connection refused") {
			t.Fatalf("HTTP /status leaked raw internal readiness error: %s", bodyText)
		}
		var payload builtinruntimes.StatusResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode /status: %v", err)
		}
		if payload.Health.State != sdk.HealthDegraded {
			t.Fatalf("expected degraded state in /status, got %+v", payload.Health)
		}
		if payload.Health.Message != "runtime provider degraded" {
			t.Fatalf("expected redacted health message %q, got %q", "runtime provider degraded", payload.Health.Message)
		}
	})
}

type nonCoreStubAddon struct{}

func (n *nonCoreStubAddon) Manifest() sdk.AddonManifest {
	return sdk.AddonManifest{
		ID:      "thirdparty-demo",
		Name:    "Third-Party Demo",
		Version: "1.0.0",
		Tier:    sdk.TierOutOfProcess,
		Core:    false,
	}
}
func (n *nonCoreStubAddon) Init(context.Context, sdk.HostServices) error { return nil }
func (n *nonCoreStubAddon) Start(context.Context) error                  { return nil }
func (n *nonCoreStubAddon) Stop(context.Context) error                   { return nil }
func (n *nonCoreStubAddon) Health(context.Context) sdk.HealthStatus {
	return sdk.HealthStatus{State: sdk.HealthHealthy, CheckedAt: time.Now().UTC()}
}
func (n *nonCoreStubAddon) Routes() []sdk.RouteSpec                      { return nil }
func (n *nonCoreStubAddon) SyncHooks() []sdk.SyncHookSpec                { return nil }
func (n *nonCoreStubAddon) AsyncEvents() []sdk.AsyncEventSpec            { return nil }
func (n *nonCoreStubAddon) WorkflowHandlers() []sdk.WorkflowHandlerSpec  { return nil }
func (n *nonCoreStubAddon) UISlots() []sdk.UISlotContribution            { return nil }
