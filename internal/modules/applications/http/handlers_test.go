package http_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	appshttp "github.com/hosting-panel/hosting-panel/internal/modules/applications/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

type httpAuthzStub struct {
	scopes map[string]applications.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *httpAuthzStub) AllowedScope(_ context.Context, userID string) (applications.ScopeFilter, error) {
	return a.scopes[userID].Clone(), nil
}

func (a *httpAuthzStub) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	sf := a.scopes[userID]
	if zoneID == "" {
		if !sf.All {
			return false, nil
		}
	} else if !sf.Allows(zoneID, subzoneID) {
		return false, nil
	}
	return a.perms[userID][perm], nil
}

type noopQuota struct{}

func (noopQuota) VerifyDomainAllowed(context.Context, string, *string, string) error { return nil }
func (noopQuota) CheckQuotaHeadroom(context.Context, string, *string, applications.QuotaRequest) error {
	return nil
}

type staticNodes map[string]applications.NodeInfo

func (n staticNodes) GetNode(_ context.Context, id string) (applications.NodeInfo, error) {
	info, ok := n[id]
	if !ok {
		return applications.NodeInfo{}, applications.ErrNotFound
	}
	return info, nil
}

type staticRuntimes map[string]bool

func (r staticRuntimes) IsVersionInstalled(_ context.Context, nodeID, providerID, version string) (bool, error) {
	return r[nodeID+"|"+providerID+"|"+version], nil
}

func setupHTTPTest(t *testing.T) (*http.ServeMux, *applications.Service) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}

	allPerms := map[string]bool{
		applications.PermAppsRead:         true,
		applications.PermAppsWrite:        true,
		applications.PermAppsDelete:       true,
		applications.PermAppsSecretsRead:  true,
		applications.PermAppsSecretsWrite: true,
	}
	adminPerms := map[string]bool{
		applications.PermAppsRead:         true,
		applications.PermAppsWrite:        true,
		applications.PermAppsDelete:       true,
		applications.PermAppsSecretsRead:  true,
		applications.PermAppsSecretsWrite: true,
		applications.PermDBEngineManage:   true,
	}
	authz := &httpAuthzStub{
		scopes: map[string]applications.ScopeFilter{
			"admin":          {All: true},
			"zone-only-user": {ZoneOnlyIDs: []string{"zone-1"}},
			"sub1-only-user": {SubzoneOnly: []applications.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
		},
		perms: map[string]map[string]bool{
			"admin":          adminPerms,
			"zone-only-user": allPerms,
			"sub1-only-user": allPerms,
		},
	}

	store := applications.NewMemoryStore()
	cache := applications.NewMemoryAppCache(time.Minute, 15*time.Second)
	svc := applications.NewService(applications.Dependencies{
		Store:      store,
		Authorizer: authz,
		Quota:      noopQuota{},
		Nodes:      staticNodes{"node-1": {ID: "node-1", Role: "both", Status: "online"}},
		Runtimes:   staticRuntimes{"node-1|go|1.24": true},
		Cache:      cache,
		TxRunner:   applications.NewMemoryTxRunner(store, cache),
		Encryptor:  enc,
	})

	mux := http.NewServeMux()
	appshttp.RegisterRoutes(mux, svc)
	return mux, svc
}

func doReq(mux *http.ServeMux, method, path, userID string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	if userID != "" {
		req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: userID, Email: userID + "@test.local"}))
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestHTTPGetSecretsEmitsNoStoreAndCrossScopeIDORReturns404(t *testing.T) {
	mux, svc := setupHTTPTest(t)
	ctx := context.Background()

	subID := "sub-1"
	subApp, err := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "Sub1 App", Slug: "sub1-http", ZoneID: "zone-1", SubzoneID: &subID,
		TargetNodeID: "node-1", ProviderID: "go", RuntimeVersion: "1.24", Port: 17001, PrimaryDomain: "sub1.acme.com",
	})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	if err := svc.SetSecrets(ctx, "admin", subApp.ID, map[string]string{"SECRET_TOKEN": "top-secret-42"}); err != nil {
		t.Fatalf("SetSecrets: %v", err)
	}

	// Unauthenticated -> 401
	rec := doReq(mux, http.MethodGet, "/api/v1/apps/"+subApp.ID, "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated expected 401, got %d", rec.Code)
	}

	// Authorized sub1 user reads decrypted secrets -> 200 + strict no-store headers
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/"+subApp.ID+"/secrets", "sub1-only-user", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET secrets expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("expected Cache-Control 'no-store, max-age=0', got %q", cc)
	}
	if pr := rec.Header().Get("Pragma"); pr != "no-cache" {
		t.Fatalf("expected Pragma 'no-cache', got %q", pr)
	}
	var gotSecrets map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &gotSecrets); err != nil {
		t.Fatalf("unmarshal secrets: %v", err)
	}
	if gotSecrets["SECRET_TOKEN"] != "top-secret-42" {
		t.Fatalf("unexpected decrypted secret: %+v", gotSecrets)
	}

	// Masked secrets endpoint returns ********
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/"+subApp.ID+"/secrets/masked", "sub1-only-user", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET masked secrets expected 200, got %d", rec.Code)
	}
	var masked []applications.SecretMetadata
	if err := json.Unmarshal(rec.Body.Bytes(), &masked); err != nil {
		t.Fatalf("unmarshal masked: %v", err)
	}
	if len(masked) != 1 || masked[0].MaskedValue != "********" {
		t.Fatalf("unexpected masked response: %+v", masked)
	}

	// zone_only(zone-1) user hitting child subzone app or its secrets -> 404 Not Found!
	for _, path := range []string{
		"/api/v1/apps/" + subApp.ID,
		"/api/v1/apps/" + subApp.ID + "/secrets",
		"/api/v1/apps/" + subApp.ID + "/secrets/masked",
	} {
		rec = doReq(mux, http.MethodGet, path, "zone-only-user", nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("zone_only GET %s: expected 404 Not Found, got %d (%s)", path, rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
			t.Fatalf("expected RFC 9457 application/problem+json, got %q", ct)
		}
	}

	// Preflight HTTP endpoint
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/preflight", "zone-only-user", applications.PreflightRequest{
		ZoneID: "zone-1", TargetNodeID: "node-1", ProviderID: "go", RuntimeVersion: "1.24",
		PrimaryDomain: "ok.acme.com", Port: 19000,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST preflight expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var report applications.PreflightReport
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil || !report.Ready {
		t.Fatalf("expected ready preflight report, got %+v (err=%v)", report, err)
	}

	// DB Engine registration: forbidden for scoped user, 201 for global_admin
	rec = doReq(mux, http.MethodPost, "/api/v1/db-engines", "zone-only-user", applications.RegisterDBEngineRequest{
		Name: "pg1", EngineType: applications.DBEnginePostgres, AdminDSN: "postgres://u:p@127.0.0.1/db",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("scoped POST db-engines expected 403, got %d", rec.Code)
	}
	rec = doReq(mux, http.MethodPost, "/api/v1/db-engines", "admin", applications.RegisterDBEngineRequest{
		Name: "pg1", EngineType: applications.DBEnginePostgres, AdminDSN: "postgres://u:p@127.0.0.1/db",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin POST db-engines expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var eng applications.DBEngine
	if err := json.Unmarshal(rec.Body.Bytes(), &eng); err != nil {
		t.Fatalf("unmarshal db engine: %v", err)
	}

	// PUT secrets must also emit Cache-Control: no-store
	rec = doReq(mux, http.MethodPut, "/api/v1/apps/"+subApp.ID+"/secrets", "sub1-only-user", map[string]string{"NEW_KEY": "val"})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PUT secrets expected 204, got %d", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("PUT secrets expected no-store, got %q", cc)
	}

	// Attach DB & list attachments (allowed for sub1 user, 404 for zone_only user)
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/"+subApp.ID+"/db-attachments", "sub1-only-user", applications.AttachDBRequest{
		EngineID: eng.ID, LogicalDBName: "sub1_db", DBUser: "sub1_u", EnvPrefix: "DATABASE",
		ConnectionDSN: "postgres://sub1_u:pw@127.0.0.1/sub1_db",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST db-attachments expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/"+subApp.ID+"/db-attachments", "zone-only-user", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("zone_only GET db-attachments expected 404, got %d", rec.Code)
	}
}
