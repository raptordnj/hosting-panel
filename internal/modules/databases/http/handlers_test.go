package http_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/databases"
	dbhttp "github.com/hosting-panel/hosting-panel/internal/modules/databases/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

type httpAuthzStub struct {
	scopes map[string]databases.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *httpAuthzStub) AllowedScope(_ context.Context, userID string) (databases.ScopeFilter, error) {
	return a.scopes[userID].Clone(), nil
}

func (a *httpAuthzStub) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	sf := a.scopes[userID]
	if !sf.Allows(zoneID, subzoneID) {
		return false, nil
	}
	return a.perms[userID][perm], nil
}

type httpAppsStub map[string]databases.AppScope

func (a httpAppsStub) GetAppScope(_ context.Context, appID string) (databases.AppScope, error) {
	sc, ok := a[appID]
	if !ok {
		return databases.AppScope{}, databases.ErrNotFound
	}
	return sc.Clone(), nil
}

type httpAgentStub struct{}

func (httpAgentStub) ProvisionDatabase(_ context.Context, _ string, req *agentv1.ProvisionDatabaseRequest) (*agentv1.ProvisionDatabaseResponse, error) {
	return &agentv1.ProvisionDatabaseResponse{
		DatabaseName: req.GetDatabaseName(),
		Username:     req.GetUsername(),
		Host:         req.GetHost(),
		Port:         req.GetPort(),
		Created:      true,
	}, nil
}

func (httpAgentStub) DropDatabase(_ context.Context, _ string, _ *agentv1.DropDatabaseRequest) (*agentv1.DropDatabaseResponse, error) {
	return &agentv1.DropDatabaseResponse{Dropped: true}, nil
}

func (httpAgentStub) DumpDatabase(_ context.Context, _ string, req *agentv1.DumpDatabaseRequest) (*agentv1.DumpDatabaseResponse, error) {
	outPath := req.GetOutputPath()
	if outPath == "" {
		outPath = "/var/lib/hosting-panel/dumps/" + req.GetAppId() + "/" + req.GetDatabaseName() + ".sql.gz"
	}
	return &agentv1.DumpDatabaseResponse{
		OutputPath: outPath,
		SizeBytes:  2048,
		Sha256:     strings.Repeat("b", 64),
		DurationMs: 15,
	}, nil
}

func (httpAgentStub) RestoreDatabase(_ context.Context, _ string, _ *agentv1.RestoreDatabaseRequest) (*agentv1.RestoreDatabaseResponse, error) {
	return &agentv1.RestoreDatabaseResponse{Restored: true, DurationMs: 25, Message: "ok"}, nil
}

func setupHTTPTest(t *testing.T) *http.ServeMux {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}

	sub1 := "sub-1"
	rw := map[string]bool{databases.PermAppsRead: true, databases.PermAppsWrite: true}
	ro := map[string]bool{databases.PermAppsRead: true}

	authz := &httpAuthzStub{
		scopes: map[string]databases.ScopeFilter{
			"admin":       {All: true},
			"zone-only":   {ZoneOnlyIDs: []string{"zone-1"}},
			"sub1-owner":  {SubzoneOnly: []databases.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"sub1-viewer": {SubzoneOnly: []databases.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
		},
		perms: map[string]map[string]bool{
			"admin":       rw,
			"zone-only":   rw,
			"sub1-owner":  rw,
			"sub1-viewer": ro,
		},
	}

	apps := httpAppsStub{
		"app-sub1": {AppID: "app-sub1", ZoneID: "zone-1", SubzoneID: &sub1, NodeID: "node-1"},
	}

	store := databases.NewMemoryStore()
	cache := databases.NewMemoryDBCache(30*time.Second, 30*time.Second)
	svc := databases.NewService(databases.Dependencies{
		Store:      store,
		Authorizer: authz,
		Apps:       apps,
		NodeAgent:  httpAgentStub{},
		Cache:      cache,
		TxRunner:   databases.NewMemoryTxRunner(store, cache),
		Encryptor:  enc,
	})

	mux := http.NewServeMux()
	dbhttp.RegisterRoutes(mux, svc)
	return mux
}

func doReq(mux *http.ServeMux, method, path, userID string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	if userID != "" {
		req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: userID}))
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func assertNoStore(t *testing.T, rec *httptest.ResponseRecorder, label string) {
	t.Helper()
	cc := rec.Header().Get("Cache-Control")
	if !strings.Contains(cc, "no-store") {
		t.Errorf("%s: Cache-Control = %q, want no-store", label, cc)
	}
}

func TestHTTPDatabasesRoutesNoStoreAndRBACIDOR(t *testing.T) {
	mux := setupHTTPTest(t)

	// Unauthenticated -> 401
	rec := doReq(mux, http.MethodGet, "/api/v1/apps/app-sub1/databases", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET = %d, want 401", rec.Code)
	}

	// Cross-scope IDOR (zone-only accessing sub-1 app) -> 404 Not Found
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/app-sub1/databases", "zone-only", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-scope IDOR GET = %d, want 404", rec.Code)
	}

	// Viewer attempting POST -> 403 Forbidden (and still emits no-store)
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app-sub1/databases", "sub1-viewer", databases.CreateDatabaseRequest{
		Engine: "postgres", DatabaseName: "viewer_db", Username: "viewer_user",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST = %d, want 403", rec.Code)
	}
	assertNoStore(t, rec, "POST databases (403)")

	// Create DB as sub1-owner -> 201 Created + no-store + one-time password
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app-sub1/databases", "sub1-owner", databases.CreateDatabaseRequest{
		Engine: "postgres", DatabaseName: "shop_db", Username: "shop_user",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST databases = %d: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "POST databases (201)")
	var created databases.ProvisionedDatabase
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if created.Password == "" || !strings.Contains(created.ConnectionDSN, created.Password) {
		t.Fatalf("expected one-time password and connection_dsn on create")
	}

	// GET databases -> 200 OK, masked only, raw password never in body
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/app-sub1/databases", "sub1-viewer", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET databases = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), created.Password) {
		t.Fatalf("GET databases leaked raw password!")
	}

	// Rotate password -> 200 OK + no-store + new one-time password
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app-sub1/databases/"+created.ID+"/rotate-password", "sub1-owner", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST rotate-password = %d: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "POST rotate-password")
	var rotated databases.RotatedDatabaseCredentials
	if err := json.Unmarshal(rec.Body.Bytes(), &rotated); err != nil {
		t.Fatalf("decode rotated: %v", err)
	}
	if rotated.Password == "" || rotated.Password == created.Password {
		t.Fatalf("expected fresh password on rotate")
	}

	// Dump rejects traversal output_path with 400 Bad Request + no-store
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app-sub1/databases/"+created.ID+"/dump", "sub1-owner", databases.DumpDatabaseRequest{
		OutputPath: "/var/lib/hosting-panel/dumps/app-sub1/../other-app/evil.sql.gz",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("traversal POST dump = %d, want 400", rec.Code)
	}
	assertNoStore(t, rec, "POST dump (400)")

	// Dump -> 200 OK + no-store
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app-sub1/databases/"+created.ID+"/dump", "sub1-owner", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST dump = %d: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "POST dump")
	var dumpRes databases.DumpDatabaseResult
	if err := json.Unmarshal(rec.Body.Bytes(), &dumpRes); err != nil {
		t.Fatalf("decode dump: %v", err)
	}

	// Restore rejects traversal/secrets input_path with 400 Bad Request + no-store
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app-sub1/databases/"+created.ID+"/restore", "sub1-owner", databases.RestoreDatabaseRequest{
		InputPath: "/etc/platform/secrets/app.env",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("secrets path POST restore = %d, want 400", rec.Code)
	}
	assertNoStore(t, rec, "POST restore (400)")

	// Restore -> 200 OK + no-store
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app-sub1/databases/"+created.ID+"/restore", "sub1-owner", databases.RestoreDatabaseRequest{
		InputPath:      dumpRes.OutputPath,
		ExpectedSHA256: dumpRes.SHA256,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST restore = %d: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "POST restore")

	// Delete -> 204 No Content
	rec = doReq(mux, http.MethodDelete, "/api/v1/apps/app-sub1/databases/"+created.ID, "sub1-owner", nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE database = %d: %s", rec.Code, rec.Body.String())
	}
}
