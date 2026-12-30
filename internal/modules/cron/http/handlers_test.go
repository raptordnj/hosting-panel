package http_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/cron"
	cronhttp "github.com/hosting-panel/hosting-panel/internal/modules/cron/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

func strPtr(s string) *string { return &s }

type stubAuthorizer struct {
	scopes map[string]cron.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *stubAuthorizer) AllowedScope(_ context.Context, userID string) (cron.ScopeFilter, error) {
	return a.scopes[userID].Clone(), nil
}
func (a *stubAuthorizer) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if !a.scopes[userID].Allows(zoneID, subzoneID) {
		return false, nil
	}
	return a.perms[userID][perm], nil
}

type stubAppLookup struct {
	apps map[string]cron.AppScope
}

func (l *stubAppLookup) GetAppScope(_ context.Context, appID string) (cron.AppScope, error) {
	a, ok := l.apps[appID]
	if !ok {
		return cron.AppScope{}, cron.ErrNotFound
	}
	return a.Clone(), nil
}

type stubAgent struct{}

func (stubAgent) ApplyCronUnit(_ context.Context, _ string, req *agentv1.ApplyCronUnitRequest) (*agentv1.ApplyCronUnitResponse, error) {
	return &agentv1.ApplyCronUnitResponse{
		ServiceUnitName: "app-" + req.GetAppId() + "-cron-" + req.GetJobId() + ".service",
		TimerUnitName:   "app-" + req.GetAppId() + "-cron-" + req.GetJobId() + ".timer",
		Enabled:         req.GetEnabled(),
	}, nil
}

func (stubAgent) RemoveCronUnit(_ context.Context, _ string, _ *agentv1.RemoveCronUnitRequest) (*agentv1.RemoveCronUnitResponse, error) {
	return &agentv1.RemoveCronUnitResponse{Removed: true}, nil
}

func (stubAgent) RunCronNow(_ context.Context, _ string, _ *agentv1.RunCronNowRequest) (*agentv1.RunCronNowResponse, error) {
	now := time.Now().UTC()
	return &agentv1.RunCronNowResponse{
		ExitCode:         0,
		Output:           "ok: executed cleanly\n",
		StartedAtUnixMs:  now.Add(-50 * time.Millisecond).UnixMilli(),
		FinishedAtUnixMs: now.UnixMilli(),
	}, nil
}

func newHTTPFixture() *http.ServeMux {
	store := cron.NewMemoryStore()
	cache := cron.NewMemoryCache(30*time.Second, 30*time.Second)
	tx := cron.NewMemoryTxRunner(store, cache)

	svc := cron.NewService(cron.Dependencies{
		Store: store,
		Authorizer: &stubAuthorizer{
			scopes: map[string]cron.ScopeFilter{
				"admin":  {All: true},
				"viewer": {ZoneCascadeIDs: []string{"z1"}},
				"other":  {SubzoneOnly: []cron.SubzoneRef{{ZoneID: "z1", SubzoneID: "s2"}}},
			},
			perms: map[string]map[string]bool{
				"admin":  {cron.PermAppsRead: true, cron.PermAppsWrite: true},
				"viewer": {cron.PermAppsRead: true, cron.PermAppsWrite: false},
				"other":  {cron.PermAppsRead: true, cron.PermAppsWrite: true},
			},
		},
		AppLookup: &stubAppLookup{
			apps: map[string]cron.AppScope{
				"app1": {
					AppID:     "app1",
					ShortID:   "app1",
					ZoneID:    "z1",
					SubzoneID: strPtr("s1"),
					NodeID:    "node1",
				},
			},
		},
		Agent:    stubAgent{},
		Cache:    cache,
		TxRunner: tx,
	})

	mux := http.NewServeMux()
	cronhttp.RegisterRoutes(mux, svc)
	return mux
}

func doReq(mux *http.ServeMux, method, target, userID string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		if s, ok := body.(string); ok {
			buf.WriteString(s)
		} else {
			_ = json.NewEncoder(&buf).Encode(body)
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	if userID != "" {
		req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: userID}))
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func assertNoStore(t *testing.T, rec *httptest.ResponseRecorder, label string) {
	t.Helper()
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("%s: expected Cache-Control: no-store, max-age=0, got %q", label, cc)
	}
	if pragma := rec.Header().Get("Pragma"); pragma != "no-cache" {
		t.Fatalf("%s: expected Pragma: no-cache, got %q", label, pragma)
	}
}

func TestCronHTTPFullSurfaceNoStoreAndIDOR(t *testing.T) {
	mux := newHTTPFixture()

	// 1. Unauthenticated -> 401
	if r := doReq(mux, http.MethodGet, "/api/v1/apps/app1/cron", "", nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", r.Code)
	}

	// 2. Out-of-scope tenant -> 404 IDOR across all 6 routes
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/apps/app1/cron", nil},
		{http.MethodPost, "/api/v1/apps/app1/cron", map[string]any{"name": "x", "schedule": "@daily", "command_argv": []string{"/usr/bin/true"}}},
		{http.MethodPatch, "/api/v1/apps/app1/cron/cron_1", map[string]any{"enabled": false}},
		{http.MethodDelete, "/api/v1/apps/app1/cron/cron_1", nil},
		{http.MethodPost, "/api/v1/apps/app1/cron/cron_1/run", nil},
		{http.MethodGet, "/api/v1/apps/app1/cron/cron_1/runs", nil},
	} {
		r := doReq(mux, tc.method, tc.path, "other", tc.body)
		if r.Code != http.StatusNotFound {
			t.Fatalf("%s %s out-of-scope: expected 404 IDOR, got %d (%s)", tc.method, tc.path, r.Code, r.Body.String())
		}
	}

	// 3. Reject shell binary -> 400
	if r := doReq(mux, http.MethodPost, "/api/v1/apps/app1/cron", "admin", map[string]any{
		"name":         "Evil Shell",
		"schedule":     "* * * * *",
		"command_argv": []string{"/bin/bash", "-c", "id"},
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("shell binary: expected 400, got %d (%s)", r.Code, r.Body.String())
	}

	// 4. Create cron job -> 201
	rCreate := doReq(mux, http.MethodPost, "/api/v1/apps/app1/cron", "admin", map[string]any{
		"name":            "Queue Prune",
		"schedule":        "*/15 * * * *",
		"command_argv":    []string{"/usr/bin/php", "artisan", "queue:prune-batches"},
		"timeout_seconds": 180,
	})
	if rCreate.Code != http.StatusCreated {
		t.Fatalf("POST cron: expected 201, got %d (%s)", rCreate.Code, rCreate.Body.String())
	}
	var created cron.CronJob
	if err := json.Unmarshal(rCreate.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created job: %v", err)
	}

	// 5. GET cron (cached, NOT no-store)
	rList := doReq(mux, http.MethodGet, "/api/v1/apps/app1/cron", "viewer", nil)
	if rList.Code != http.StatusOK {
		t.Fatalf("viewer GET cron: expected 200, got %d", rList.Code)
	}
	if cc := rList.Header().Get("Cache-Control"); strings.Contains(cc, "no-store") {
		t.Fatalf("cached GET cron must not emit no-store, got %q", cc)
	}

	// 6. Viewer write / manual trigger denied with 403 (and /run still emits no-store!).
	rRunViewer := doReq(mux, http.MethodPost, "/api/v1/apps/app1/cron/"+created.ID+"/run", "viewer", nil)
	if rRunViewer.Code != http.StatusForbidden {
		t.Fatalf("viewer POST run: expected 403, got %d", rRunViewer.Code)
	}
	assertNoStore(t, rRunViewer, "POST run 403")

	// 7. PATCH cron -> 200
	rPatch := doReq(mux, http.MethodPatch, "/api/v1/apps/app1/cron/"+created.ID, "admin", map[string]any{
		"schedule": "@hourly",
		"enabled":  false,
	})
	if rPatch.Code != http.StatusOK {
		t.Fatalf("PATCH cron: expected 200, got %d (%s)", rPatch.Code, rPatch.Body.String())
	}

	// 8. POST run -> 200 + STRICT no-store
	rRun := doReq(mux, http.MethodPost, "/api/v1/apps/app1/cron/"+created.ID+"/run", "admin", nil)
	if rRun.Code != http.StatusOK {
		t.Fatalf("POST run: expected 200, got %d (%s)", rRun.Code, rRun.Body.String())
	}
	assertNoStore(t, rRun, "POST run 200")
	var runRes cron.CronRun
	if err := json.Unmarshal(rRun.Body.Bytes(), &runRes); err != nil || !strings.Contains(runRes.Output, "executed cleanly") {
		t.Fatalf("unexpected run response: %+v err=%v", runRes, err)
	}

	// 9. GET runs -> 200 + STRICT no-store (and invalid limit -> 400 + no-store)
	rRuns := doReq(mux, http.MethodGet, "/api/v1/apps/app1/cron/"+created.ID+"/runs?limit=10", "viewer", nil)
	if rRuns.Code != http.StatusOK {
		t.Fatalf("GET runs: expected 200, got %d (%s)", rRuns.Code, rRuns.Body.String())
	}
	assertNoStore(t, rRuns, "GET runs 200")
	var runs []cron.CronRun
	if err := json.Unmarshal(rRuns.Body.Bytes(), &runs); err != nil || len(runs) != 1 {
		t.Fatalf("expected 1 run, got %d (err=%v)", len(runs), err)
	}

	rBadLimit := doReq(mux, http.MethodGet, "/api/v1/apps/app1/cron/"+created.ID+"/runs?limit=999", "admin", nil)
	if rBadLimit.Code != http.StatusBadRequest {
		t.Fatalf("excessive limit: expected 400, got %d", rBadLimit.Code)
	}
	assertNoStore(t, rBadLimit, "GET runs 400")

	// 10. DELETE cron -> 204
	if rDel := doReq(mux, http.MethodDelete, "/api/v1/apps/app1/cron/"+created.ID, "admin", nil); rDel.Code != http.StatusNoContent {
		t.Fatalf("DELETE cron: expected 204, got %d", rDel.Code)
	}
}
