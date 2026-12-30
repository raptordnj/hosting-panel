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
	"github.com/hosting-panel/hosting-panel/internal/modules/backups"
	backupshttp "github.com/hosting-panel/hosting-panel/internal/modules/backups/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

type httpAuthzStub struct {
	scopes map[string]backups.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *httpAuthzStub) AllowedScope(_ context.Context, userID string) (backups.ScopeFilter, error) {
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

type httpAppsStub map[string]backups.AppScope

func (a httpAppsStub) GetAppScope(_ context.Context, appID string) (backups.AppScope, error) {
	sc, ok := a[appID]
	if !ok {
		return backups.AppScope{}, backups.ErrNotFound
	}
	return sc.Clone(), nil
}

type httpAgentStub struct{}

func (httpAgentStub) CreateAppBackup(_ context.Context, _ string, req *agentv1.CreateAppBackupRequest) (*agentv1.CreateAppBackupResponse, error) {
	return &agentv1.CreateAppBackupResponse{
		SnapshotId:        req.GetSnapshotId(),
		StoragePath:       "/var/lib/hosting-panel/backups/" + req.GetAppId() + "/" + req.GetSnapshotId() + ".tar.gz.enc",
		SizeBytes:         4096,
		Sha256:            strings.Repeat("c", 64),
		Encrypted:         true,
		CompletedAtUnixMs: time.Now().UTC().UnixMilli(),
	}, nil
}

func (httpAgentStub) RestoreAppBackup(_ context.Context, _ string, _ *agentv1.RestoreAppBackupRequest) (*agentv1.RestoreAppBackupResponse, error) {
	return &agentv1.RestoreAppBackupResponse{
		Restored:          true,
		FilesRestored:     12,
		DatabasesRestored: 1,
		CompletedAtUnixMs: time.Now().UTC().UnixMilli(),
		Message:           "restored",
	}, nil
}

func setupHTTPTest(t *testing.T) *http.ServeMux {
	t.Helper()
	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	enc, err := crypto.NewEncryptor(kek)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	bkey := make([]byte, 32)
	_, _ = rand.Read(bkey)

	sub1 := "sub-1"
	adminPerms := map[string]bool{
		backups.PermAppsRead:            true,
		backups.PermAppsWrite:           true,
		backups.PermBackupTargetsManage: true,
	}
	rw := map[string]bool{backups.PermAppsRead: true, backups.PermAppsWrite: true}
	ro := map[string]bool{backups.PermAppsRead: true}

	authz := &httpAuthzStub{
		scopes: map[string]backups.ScopeFilter{
			"admin":       {All: true},
			"zone-only":   {ZoneOnlyIDs: []string{"zone-1"}},
			"sub1-owner":  {SubzoneOnly: []backups.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"sub1-viewer": {SubzoneOnly: []backups.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
		},
		perms: map[string]map[string]bool{
			"admin":       adminPerms,
			"zone-only":   rw,
			"sub1-owner":  rw,
			"sub1-viewer": ro,
		},
	}

	apps := httpAppsStub{
		"app-sub1": {AppID: "app-sub1", ZoneID: "zone-1", SubzoneID: &sub1, NodeID: "node-1"},
	}

	store := backups.NewMemoryStore()
	cache := backups.NewMemoryBackupCache(30*time.Second, 30*time.Second)
	svc := backups.NewService(backups.Dependencies{
		Store:               store,
		Authorizer:          authz,
		Apps:                apps,
		NodeAgent:           httpAgentStub{},
		Cache:               cache,
		TxRunner:            backups.NewMemoryTxRunner(store, cache),
		Encryptor:           enc,
		BackupEncryptionKey: bkey,
	})

	mux := http.NewServeMux()
	backupshttp.RegisterRoutes(mux, svc)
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
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("%s: Cache-Control = %q, want no-store", label, cc)
	}
}

func TestHTTPBackupsRoutesNoStoreGlobalAdminAnd404IDOR(t *testing.T) {
	mux := setupHTTPTest(t)

	// Unauthenticated -> 401
	rec := doReq(mux, http.MethodGet, "/api/v1/backup-targets", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET targets = %d, want 401", rec.Code)
	}

	// Non-admin POST backup-targets -> 403 + no-store
	rec = doReq(mux, http.MethodPost, "/api/v1/backup-targets", "sub1-owner", backups.CreateTargetRequest{
		Name:   "local-default",
		Kind:   backups.TargetKindLocal,
		Config: backups.TargetConfig{LocalPath: "/var/lib/hosting-panel/backups"},
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin POST targets = %d, want 403", rec.Code)
	}
	assertNoStore(t, rec, "POST backup-targets (403)")

	// global_admin creates S3 target -> 201 + no-store + masked credentials
	rec = doReq(mux, http.MethodPost, "/api/v1/backup-targets", "admin", backups.CreateTargetRequest{
		Name: "s3-archive",
		Kind: backups.TargetKindS3,
		Config: backups.TargetConfig{
			Endpoint:        "https://s3.example.com",
			Region:          "us-east-1",
			Bucket:          "panel-snaps",
			AccessKeyID:     "SECRET_AK",
			SecretAccessKey: "SECRET_SK",
		},
		IsDefault: true,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin POST targets = %d: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "POST backup-targets (201)")
	if strings.Contains(rec.Body.String(), "SECRET_AK") || strings.Contains(rec.Body.String(), "SECRET_SK") {
		t.Fatalf("POST targets leaked raw S3 credentials!")
	}
	var target backups.BackupTarget
	_ = json.Unmarshal(rec.Body.Bytes(), &target)

	// Non-admin GET targets -> 403 Forbidden
	rec = doReq(mux, http.MethodGet, "/api/v1/backup-targets", "sub1-owner", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin GET targets = %d, want 403", rec.Code)
	}

	// global_admin GET targets -> 200 OK, masked only
	rec = doReq(mux, http.MethodGet, "/api/v1/backup-targets", "admin", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET targets = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "SECRET_AK") || strings.Contains(rec.Body.String(), "SECRET_SK") {
		t.Fatalf("GET targets leaked raw S3 credentials!")
	}

	// Cross-scope IDOR (zone-only accessing sub-1 app) -> 404 Not Found
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/app-sub1/backup-policy", "zone-only", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-scope IDOR GET policy = %d, want 404", rec.Code)
	}
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/app-sub1/backups", "zone-only", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-scope IDOR GET backups = %d, want 404", rec.Code)
	}
	assertNoStore(t, rec, "GET backups (404)")

	// PUT policy as sub1-owner -> 200 OK
	rec = doReq(mux, http.MethodPut, "/api/v1/apps/app-sub1/backup-policy", "sub1-owner", backups.UpsertPolicyRequest{
		TargetID:       target.ID,
		Schedule:       "@daily",
		RetentionCount: 7,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT backup-policy = %d: %s", rec.Code, rec.Body.String())
	}

	// GET policy as sub1-viewer -> 200 OK
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/app-sub1/backup-policy", "sub1-viewer", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET backup-policy = %d: %s", rec.Code, rec.Body.String())
	}

	// Trigger on-demand snapshot -> 201 Created + no-store
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app-sub1/backups", "sub1-owner", nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST backups = %d: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "POST backups")
	var snap backups.BackupSnapshot
	_ = json.Unmarshal(rec.Body.Bytes(), &snap)

	// GET snapshots -> 200 OK + no-store
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/app-sub1/backups", "sub1-viewer", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET backups = %d: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "GET backups")

	// POST restore -> 200 OK + no-store
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app-sub1/backups/"+snap.ID+"/restore", "sub1-owner", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST restore = %d: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "POST restore")

	// DELETE snapshot -> 204 No Content + no-store
	rec = doReq(mux, http.MethodDelete, "/api/v1/apps/app-sub1/backups/"+snap.ID, "sub1-owner", nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE snapshot = %d: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "DELETE snapshot")

	// DELETE target still referenced by policy -> 409 Conflict + no-store
	rec = doReq(mux, http.MethodDelete, "/api/v1/backup-targets/"+target.ID, "admin", nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("DELETE target in use = %d, want 409", rec.Code)
	}
	assertNoStore(t, rec, "DELETE backup-targets (409)")
}
