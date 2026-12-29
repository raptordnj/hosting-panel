package runtimeshttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	runtimeshttp "github.com/hosting-panel/hosting-panel/internal/modules/runtimes/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

type fakeService struct {
	matrix       *runtimes.CompatibilityMatrixSnapshot
	installed    *runtimes.InstalledVersionsSnapshot
	installRes   runtimes.InstallResult
	upgradeRes   runtimes.UpgradeResult
	uninstallErr error
	installErr   error
	upgradeErr   error
	lastNodeID   string
	lastProvID   runtimes.ProviderID
	lastVersion  string
	lastForce    bool
}

func (f *fakeService) GetCompatibilityMatrix(context.Context) (*runtimes.CompatibilityMatrixSnapshot, error) {
	return f.matrix, nil
}

func (f *fakeService) DiscoverAvailableVersions(context.Context, runtimes.ProviderID, runtimes.VersionChannel) ([]runtimes.AvailableVersion, error) {
	return []runtimes.AvailableVersion{}, nil
}

func (f *fakeService) ListInstalledVersions(_ context.Context, nodeID string) (*runtimes.InstalledVersionsSnapshot, error) {
	f.lastNodeID = nodeID
	return f.installed, nil
}

func (f *fakeService) InstallVersion(_ context.Context, _ httpkit.Principal, nodeID string, providerID runtimes.ProviderID, version string, _ runtimes.InstallOptions) (runtimes.InstallResult, error) {
	f.lastNodeID = nodeID
	f.lastProvID = providerID
	f.lastVersion = version
	return f.installRes, f.installErr
}

func (f *fakeService) UpgradeVersion(_ context.Context, _ httpkit.Principal, nodeID string, providerID runtimes.ProviderID, _, toVersion string, _ runtimes.UpgradeOptions) (runtimes.UpgradeResult, error) {
	f.lastNodeID = nodeID
	f.lastProvID = providerID
	f.lastVersion = toVersion
	return f.upgradeRes, f.upgradeErr
}

func (f *fakeService) UninstallVersion(_ context.Context, _ httpkit.Principal, nodeID string, providerID runtimes.ProviderID, version string, opts runtimes.UninstallOptions) error {
	f.lastNodeID = nodeID
	f.lastProvID = providerID
	f.lastVersion = version
	f.lastForce = opts.Force
	return f.uninstallErr
}

func TestHandlersRoutesAndErrorMapping(t *testing.T) {
	svc := &fakeService{
		matrix: runtimes.NewCompatibilityMatrixSnapshot([]runtimes.DistroCompatibilityMatrix{
			{ProviderID: runtimes.ProviderGo, DistroID: "ubuntu", DistroVersion: "24.04", Arch: "amd64", Support: runtimes.SupportTier1},
		}, time.Now().UTC()),
		installed: runtimes.NewInstalledVersionsSnapshot("node-1", []runtimes.InstalledVersion{
			{ProviderID: runtimes.ProviderGo, Version: "1.24.1", BinaryPath: "/opt/runtimes/go/1.24.1/bin/go"},
		}, time.Now().UTC()),
		installRes: runtimes.InstallResult{
			ProviderID: runtimes.ProviderNodeJS,
			Version:    "22.14.0",
			BinaryPath: "/opt/runtimes/node/22.14.0/bin/node",
		},
	}

	mux := http.NewServeMux()
	runtimeshttp.RegisterRoutes(mux, svc)

	// 1. GET /api/v1/runtimes/matrix
	req := httptest.NewRequest(http.MethodGet, "/api/v1/runtimes/matrix", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET matrix status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"ubuntu"`) {
		t.Fatalf("GET matrix body missing ubuntu: %s", rec.Body.String())
	}

	// 2. GET /api/v1/nodes/{nodeId}/runtimes
	req = httptest.NewRequest(http.MethodGet, "/api/v1/nodes/node-1/runtimes", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || svc.lastNodeID != "node-1" {
		t.Fatalf("GET installed status = %d nodeID=%q, want 200/node-1", rec.Code, svc.lastNodeID)
	}

	// 3. POST /api/v1/nodes/{nodeId}/runtimes without principal -> 401
	body := bytes.NewBufferString(`{"provider_id":"nodejs","version":"22.14.0"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/nodes/node-1/runtimes", body)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST without principal status = %d, want 401", rec.Code)
	}

	// 4. POST /api/v1/nodes/{nodeId}/runtimes with principal -> 201
	body = bytes.NewBufferString(`{"provider_id":"nodejs","version":"22.14.0"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/nodes/node-1/runtimes", body)
	req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "u-admin"}))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST install status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}

	// 5. DELETE /api/v1/nodes/{nodeId}/runtimes when in use -> 409 Conflict with RFC9457 problem+json
	svc.uninstallErr = &runtimes.RuntimeInUseError{
		NodeID:         "node-1",
		ProviderID:     runtimes.ProviderNodeJS,
		Version:        "22.14.0",
		BlockingAppIDs: []string{"app_1"},
	}
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/node-1/runtimes?provider_id=nodejs&version=22.14.0", nil)
	req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "u-admin"}))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("DELETE in-use status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
	var problem httpkit.ProblemDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("decode problem detail: %v", err)
	}
	if !strings.Contains(problem.Detail, "app_1") {
		t.Fatalf("expected problem detail to mention app_1, got %q", problem.Detail)
	}

	// 6. DELETE /api/v1/nodes/{nodeId}/runtimes when unused -> 204 No Content
	svc.uninstallErr = nil
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/node-1/runtimes?provider_id=nodejs&version=22.14.0&force=true", nil)
	req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "u-admin"}))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE unused status = %d, want 204; body=%s", rec.Code, rec.Body.String())
	}
	if !svc.lastForce {
		t.Fatalf("expected force=true parsed from query")
	}

	// 7. POST /api/v1/nodes/{nodeId}/runtimes with from_version -> 200 OK upgrade
	svc.upgradeRes = runtimes.UpgradeResult{
		ProviderID:  runtimes.ProviderNodeJS,
		FromVersion: "20.18.1",
		ToVersion:   "22.14.0",
		BinaryPath:  "/opt/runtimes/node/22.14.0/bin/node",
	}
	body = bytes.NewBufferString(`{"provider_id":"nodejs","from_version":"20.18.1","to_version":"22.14.0"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/nodes/node-1/runtimes", body)
	req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "u-admin"}))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || svc.lastVersion != "22.14.0" {
		t.Fatalf("POST upgrade status = %d version=%q, want 200/22.14.0; body=%s", rec.Code, svc.lastVersion, rec.Body.String())
	}

	// 8. DELETE /api/v1/nodes/{nodeId}/runtimes with JSON body -> 204 No Content
	svc.lastForce = false
	body = bytes.NewBufferString(`{"provider_id":"go","version":"1.24.1","force":false}`)
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/node-1/runtimes", body)
	req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "u-admin"}))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || svc.lastProvID != runtimes.ProviderGo || svc.lastVersion != "1.24.1" {
		t.Fatalf("DELETE json body status = %d prov=%q ver=%q, want 204/go/1.24.1", rec.Code, svc.lastProvID, svc.lastVersion)
	}
}
