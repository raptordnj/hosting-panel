package http_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	workflowshttp "github.com/hosting-panel/hosting-panel/internal/modules/workflows/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

type wfAuthzStub struct {
	scopes map[string]workflows.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *wfAuthzStub) AllowedScope(_ context.Context, userID string) (workflows.ScopeFilter, error) {
	return a.scopes[userID].Clone(), nil
}

func (a *wfAuthzStub) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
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

type wfAppsStub map[string]workflows.AppScope

func (a wfAppsStub) GetAppScope(_ context.Context, appID string) (workflows.AppScope, error) {
	sc, ok := a[appID]
	if !ok {
		return workflows.AppScope{}, workflows.ErrNotFound
	}
	return sc, nil
}

type wfReleaseStub map[string]workflows.ReleaseInfo

func (r wfReleaseStub) GetActiveRelease(_ context.Context, appID string) (workflows.ReleaseInfo, bool, error) {
	rel, ok := r[appID]
	return rel, ok, nil
}

type spyEnqueuer struct {
	mu       sync.Mutex
	messages [][]byte
	failNext error
}

func (e *spyEnqueuer) Enqueue(_ context.Context, _ string, payload []byte) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.failNext != nil {
		err := e.failNext
		e.failNext = nil
		return "", err
	}
	cp := append([]byte(nil), payload...)
	e.messages = append(e.messages, cp)
	return "1-0", nil
}

func (e *spyEnqueuer) Count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.messages)
}

// globalIdemStore wraps workflows.MemoryStore with a PostgreSQL-compatible globally unique
// idempotency_key index so cross-target idempotency collisions exercise workflows.ErrConflict (409).
type globalIdemStore struct {
	*workflows.MemoryStore
	mu         sync.Mutex
	globalIdem map[string]string // idempotency_key -> workflow ID
}

func newGlobalIdemStore() *globalIdemStore {
	return &globalIdemStore{
		MemoryStore: workflows.NewMemoryStore(),
		globalIdem:  make(map[string]string),
	}
}

func (s *globalIdemStore) CreateOrGetByIdempotencyKey(ctx context.Context, wf workflows.Workflow) (workflows.Workflow, bool, error) {
	s.mu.Lock()
	if existingID, ok := s.globalIdem[wf.IdempotencyKey]; ok {
		s.mu.Unlock()
		existing, err := s.MemoryStore.GetByID(ctx, existingID)
		if err != nil {
			return workflows.Workflow{}, false, err
		}
		return existing, false, nil
	}
	s.mu.Unlock()

	saved, created, err := s.MemoryStore.CreateOrGetByIdempotencyKey(ctx, wf)
	if err != nil {
		return workflows.Workflow{}, false, err
	}
	if created {
		s.mu.Lock()
		s.globalIdem[saved.IdempotencyKey] = saved.ID
		s.mu.Unlock()
	}
	return saved, created, nil
}

type failingWorkflowStore struct {
	workflows.WorkflowStore
	getErr error
}

func (f *failingWorkflowStore) GetByID(ctx context.Context, id string) (workflows.Workflow, error) {
	if f.getErr != nil {
		return workflows.Workflow{}, f.getErr
	}
	return f.WorkflowStore.GetByID(ctx, id)
}

type wfTestHarness struct {
	mux      *http.ServeMux
	svc      *workflows.Service
	store    *globalIdemStore
	enqueuer *spyEnqueuer
}

func setupWorkflowsHTTP(t *testing.T) *wfTestHarness {
	t.Helper()

	sub1 := "sub-1"
	prodAppID := "app-prod"

	rw := map[string]bool{
		workflows.PermWorkflowsRead:  true,
		workflows.PermWorkflowsWrite: true,
	}
	ro := map[string]bool{
		workflows.PermWorkflowsRead: true,
	}
	none := map[string]bool{}
	adminPerms := map[string]bool{
		workflows.PermWorkflowsRead:  true,
		workflows.PermWorkflowsWrite: true,
		workflows.PermWorkflowsAdmin: true,
	}

	authz := &wfAuthzStub{
		scopes: map[string]workflows.ScopeFilter{
			"admin":       {All: true},
			"zone-only":   {ZoneOnlyIDs: []string{"zone-1"}},
			"sub1-owner":  {SubzoneOnly: []workflows.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"sub1-viewer": {SubzoneOnly: []workflows.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"sub1-noperms": {
				SubzoneOnly: []workflows.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}},
			},
			"zone-cascade": {ZoneCascadeIDs: []string{"zone-1"}},
		},
		perms: map[string]map[string]bool{
			"admin":        adminPerms,
			"zone-only":    rw,
			"sub1-owner":   rw,
			"sub1-viewer":  ro,
			"sub1-noperms": none,
			"zone-cascade": rw,
		},
	}

	apps := wfAppsStub{
		"app-prod": {
			AppID:           "app-prod",
			ZoneID:          "zone-1",
			SubzoneID:       &sub1,
			TargetNodeID:    "node-1",
			MigrationPolicy: "MANUAL_ONLY",
		},
		"app-staging": {
			AppID:           "app-staging",
			ZoneID:          "zone-1",
			SubzoneID:       &sub1,
			TargetNodeID:    "node-1",
			StagingOfAppID:  &prodAppID,
			ActiveReleaseID: "rel-stg-7",
			MigrationPolicy: "AUTO_WITH_SNAPSHOT",
		},
		"app-zone": {
			AppID:           "app-zone",
			ZoneID:          "zone-1",
			SubzoneID:       nil,
			TargetNodeID:    "node-1",
			MigrationPolicy: "MANUAL_ONLY",
		},
	}

	releases := wfReleaseStub{
		"app-staging": {
			ReleaseID:      "rel-stg-7",
			CommitSHA:      "deadbeefcafebabe",
			ArtifactBlobID: "blobs/app-staging/rel-stg-7.tar.gz",
			ArtifactSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		},
	}

	store := newGlobalIdemStore()
	enqueuer := &spyEnqueuer{}
	svc := workflows.NewService(workflows.Dependencies{
		Store:         store,
		TxRunner:      workflows.NewMemoryTxRunner(store.MemoryStore),
		Enqueuer:      enqueuer,
		AppLookup:     apps,
		Authorizer:    authz,
		ReleaseLookup: releases,
	})

	mux := http.NewServeMux()
	workflowshttp.RegisterRoutes(mux, svc)
	return &wfTestHarness{
		mux:      mux,
		svc:      svc,
		store:    store,
		enqueuer: enqueuer,
	}
}

func doWFReq(mux *http.ServeMux, method, path, userID string, body any, headers map[string]string) *httptest.ResponseRecorder {
	var raw []byte
	if body != nil {
		switch v := body.(type) {
		case string:
			raw = []byte(v)
		case []byte:
			raw = v
		default:
			raw, _ = json.Marshal(v)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if userID != "" {
		req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{
			UserID: userID,
			Email:  userID + "@test.local",
		}))
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func assertNoStore(t *testing.T, rec *httptest.ResponseRecorder, label string) {
	t.Helper()
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Errorf("%s: Cache-Control = %q, want %q", label, cc, "no-store, max-age=0")
	}
	if pr := rec.Header().Get("Pragma"); pr != "no-cache" {
		t.Errorf("%s: Pragma = %q, want %q", label, pr, "no-cache")
	}
}

func assertProblem(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, label string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("%s: status = %d, want %d (body: %s)", label, rec.Code, wantStatus, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("%s: Content-Type = %q, want application/problem+json", label, ct)
	}
	var pd httpkit.ProblemDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &pd); err != nil {
		t.Errorf("%s: invalid RFC 9457 JSON: %v", label, err)
		return
	}
	if pd.Status != wantStatus {
		t.Errorf("%s: problem.status = %d, want %d", label, pd.Status, wantStatus)
	}
	assertNoStore(t, rec, label)
}

func TestWorkflowsHTTPUnauthenticated401AndNoStore(t *testing.T) {
	h := setupWorkflowsHTTP(t)

	routes := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/api/v1/apps/app-prod/deploy", workflows.DeployRequest{IdempotencyKey: "k1"}},
		{http.MethodPost, "/api/v1/apps/app-prod/rollback", workflows.RollbackRequest{IdempotencyKey: "k2", TargetReleaseID: "rel-1"}},
		{http.MethodPost, "/api/v1/apps/app-staging/staging/promote", workflows.StagingPromoteRequest{IdempotencyKey: "k3"}},
		{http.MethodGet, "/api/v1/workflows/wf_1", nil},
		{http.MethodGet, "/api/v1/apps/app-prod/workflows", nil},
	}

	for _, tc := range routes {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			rec := doWFReq(h.mux, tc.method, tc.path, "", tc.body, nil)
			assertProblem(t, rec, http.StatusUnauthorized, tc.method+" "+tc.path)
		})
	}
}

func TestWorkflowsHTTPDeployRollbackPromoteAndQueries(t *testing.T) {
	h := setupWorkflowsHTTP(t)

	// 1. Deploy using Idempotency-Key header fallback with empty body -> 202 Accepted + no-store
	rec := doWFReq(h.mux, http.MethodPost, "/api/v1/apps/app-prod/deploy", "sub1-owner", nil, map[string]string{
		"Idempotency-Key": "idem-deploy-header-1",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST deploy (header fallback) = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "POST deploy (header fallback)")
	var deployWF workflows.Workflow
	if err := json.Unmarshal(rec.Body.Bytes(), &deployWF); err != nil {
		t.Fatalf("unmarshal deploy workflow: %v", err)
	}
	if deployWF.ID == "" || deployWF.Kind != workflows.KindDeployApp || deployWF.IdempotencyKey != "idem-deploy-header-1" {
		t.Fatalf("unexpected deploy workflow: %+v", deployWF)
	}
	if h.enqueuer.Count() != 1 {
		t.Fatalf("enqueuer count = %d, want 1", h.enqueuer.Count())
	}

	// Idempotent replay with same header returns same workflow without re-enqueueing
	rec = doWFReq(h.mux, http.MethodPost, "/api/v1/apps/app-prod/deploy", "sub1-owner", nil, map[string]string{
		"Idempotency-Key": "idem-deploy-header-1",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST deploy replay = %d, want 202", rec.Code)
	}
	assertNoStore(t, rec, "POST deploy replay")
	var replayWF workflows.Workflow
	_ = json.Unmarshal(rec.Body.Bytes(), &replayWF)
	if replayWF.ID != deployWF.ID {
		t.Fatalf("replay ID = %q, want %q", replayWF.ID, deployWF.ID)
	}
	if h.enqueuer.Count() != 1 {
		t.Fatalf("replay must not re-enqueue; count = %d, want 1", h.enqueuer.Count())
	}

	// 2. Rollback using Idempotency-Key header fallback when omitted from JSON body -> 202 Accepted + no-store
	rec = doWFReq(h.mux, http.MethodPost, "/api/v1/apps/app-prod/rollback", "sub1-owner", map[string]any{
		"target_release_id": "rel-42",
	}, map[string]string{
		"Idempotency-Key": "idem-rollback-header-1",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST rollback (header fallback) = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "POST rollback (header fallback)")
	var rollbackWF workflows.Workflow
	if err := json.Unmarshal(rec.Body.Bytes(), &rollbackWF); err != nil {
		t.Fatalf("unmarshal rollback workflow: %v", err)
	}
	if rollbackWF.Kind != workflows.KindRollbackApp || rollbackWF.IdempotencyKey != "idem-rollback-header-1" {
		t.Fatalf("unexpected rollback workflow: %+v", rollbackWF)
	}

	// 3. Staging promote using Idempotency-Key header fallback with empty body -> 202 Accepted + no-store
	rec = doWFReq(h.mux, http.MethodPost, "/api/v1/apps/app-staging/staging/promote", "sub1-owner", nil, map[string]string{
		"Idempotency-Key": "idem-promote-header-1",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST staging/promote (header fallback) = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "POST staging/promote (header fallback)")
	var promoteWF workflows.Workflow
	if err := json.Unmarshal(rec.Body.Bytes(), &promoteWF); err != nil {
		t.Fatalf("unmarshal promote workflow: %v", err)
	}
	if promoteWF.Kind != workflows.KindDeployApp || promoteWF.AppID != "app-prod" || promoteWF.IdempotencyKey != "idem-promote-header-1" {
		t.Fatalf("unexpected promote workflow: %+v", promoteWF)
	}

	// Body idempotency_key takes precedence over Idempotency-Key header
	rec = doWFReq(h.mux, http.MethodPost, "/api/v1/apps/app-prod/deploy", "sub1-owner", workflows.DeployRequest{
		IdempotencyKey: "idem-from-body",
	}, map[string]string{
		"Idempotency-Key": "idem-from-header",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST deploy body precedence = %d, want 202", rec.Code)
	}
	var bodyPrefWF workflows.Workflow
	_ = json.Unmarshal(rec.Body.Bytes(), &bodyPrefWF)
	if bodyPrefWF.IdempotencyKey != "idem-from-body" {
		t.Fatalf("expected body idempotency_key precedence, got %q", bodyPrefWF.IdempotencyKey)
	}

	// 4. GET /api/v1/workflows/{id} as sub1-viewer -> 200 OK + no-store
	rec = doWFReq(h.mux, http.MethodGet, "/api/v1/workflows/"+deployWF.ID, "sub1-viewer", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/workflows/{id} = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "GET /api/v1/workflows/{id}")
	var fetchedWF workflows.Workflow
	if err := json.Unmarshal(rec.Body.Bytes(), &fetchedWF); err != nil {
		t.Fatalf("unmarshal fetched workflow: %v", err)
	}
	if fetchedWF.ID != deployWF.ID {
		t.Fatalf("fetched ID = %q, want %q", fetchedWF.ID, deployWF.ID)
	}

	// 5. GET /api/v1/apps/{id}/workflows as sub1-viewer -> 200 OK + no-store
	rec = doWFReq(h.mux, http.MethodGet, "/api/v1/apps/app-prod/workflows", "sub1-viewer", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/apps/{id}/workflows = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	assertNoStore(t, rec, "GET /api/v1/apps/{id}/workflows")
	var list []workflows.Workflow
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("unmarshal app workflows: %v", err)
	}
	if len(list) != 4 {
		t.Fatalf("app workflows len = %d, want 4", len(list))
	}
}

func TestWorkflowsHTTPForbidden403AndOutOfScopeIDOR404(t *testing.T) {
	h := setupWorkflowsHTTP(t)

	// Seed a workflow on sub-1 app-prod
	rec := doWFReq(h.mux, http.MethodPost, "/api/v1/apps/app-prod/deploy", "sub1-owner", workflows.DeployRequest{
		IdempotencyKey: "seed-sub1-wf",
	}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("seed deploy = %d: %s", rec.Code, rec.Body.String())
	}
	var seeded workflows.Workflow
	_ = json.Unmarshal(rec.Body.Bytes(), &seeded)

	// 403 Forbidden: in-scope viewer (read-only) attempting mutations, and in-scope no-perms user reading
	forbiddenCases := []struct {
		name   string
		method string
		path   string
		userID string
		body   any
	}{
		{"viewer POST deploy", http.MethodPost, "/api/v1/apps/app-prod/deploy", "sub1-viewer", workflows.DeployRequest{IdempotencyKey: "v1"}},
		{"viewer POST rollback", http.MethodPost, "/api/v1/apps/app-prod/rollback", "sub1-viewer", workflows.RollbackRequest{IdempotencyKey: "v2", TargetReleaseID: "rel-1"}},
		{"viewer POST promote", http.MethodPost, "/api/v1/apps/app-staging/staging/promote", "sub1-viewer", workflows.StagingPromoteRequest{IdempotencyKey: "v3"}},
		{"noperms GET workflow", http.MethodGet, "/api/v1/workflows/" + seeded.ID, "sub1-noperms", nil},
		{"noperms GET app workflows", http.MethodGet, "/api/v1/apps/app-prod/workflows", "sub1-noperms", nil},
	}
	for _, tc := range forbiddenCases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doWFReq(h.mux, tc.method, tc.path, tc.userID, tc.body, nil)
			assertProblem(t, rec, http.StatusForbidden, tc.name)
		})
	}

	// 404 Not Found: zone-only user hitting sub-1 apps/workflows (fail-closed IDOR), plus non-existent resources & non-staging promote
	idorCases := []struct {
		name   string
		method string
		path   string
		userID string
		body   any
	}{
		{"IDOR POST deploy", http.MethodPost, "/api/v1/apps/app-prod/deploy", "zone-only", workflows.DeployRequest{IdempotencyKey: "idor-1"}},
		{"IDOR POST rollback", http.MethodPost, "/api/v1/apps/app-prod/rollback", "zone-only", workflows.RollbackRequest{IdempotencyKey: "idor-2", TargetReleaseID: "rel-1"}},
		{"IDOR POST promote", http.MethodPost, "/api/v1/apps/app-staging/staging/promote", "zone-only", workflows.StagingPromoteRequest{IdempotencyKey: "idor-3"}},
		{"IDOR GET workflow", http.MethodGet, "/api/v1/workflows/" + seeded.ID, "zone-only", nil},
		{"IDOR GET app workflows", http.MethodGet, "/api/v1/apps/app-prod/workflows", "zone-only", nil},
		{"unknown workflow GET", http.MethodGet, "/api/v1/workflows/wf_does_not_exist", "admin", nil},
		{"unknown app deploy", http.MethodPost, "/api/v1/apps/app-missing/deploy", "admin", workflows.DeployRequest{IdempotencyKey: "m1"}},
		{"promote non-staging app", http.MethodPost, "/api/v1/apps/app-prod/staging/promote", "sub1-owner", workflows.StagingPromoteRequest{IdempotencyKey: "ns-1"}},
	}
	for _, tc := range idorCases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doWFReq(h.mux, tc.method, tc.path, tc.userID, tc.body, nil)
			assertProblem(t, rec, http.StatusNotFound, tc.name)
		})
	}
}

func TestWorkflowsHTTPBadRequest400Conflict409AndEnqueueFailed503(t *testing.T) {
	h := setupWorkflowsHTTP(t)

	// 400 Bad Request cases
	badCases := []struct {
		name    string
		method  string
		path    string
		body    any
		headers map[string]string
	}{
		{"malformed JSON deploy", http.MethodPost, "/api/v1/apps/app-prod/deploy", "{invalid", nil},
		{"missing idempotency deploy", http.MethodPost, "/api/v1/apps/app-prod/deploy", "{}", nil},
		{"shell binary exec_start deploy", http.MethodPost, "/api/v1/apps/app-prod/deploy", workflows.DeployRequest{
			IdempotencyKey: "bad-shell",
			ExecStart:      []string{"/bin/sh", "-c", "echo hi"},
		}, nil},
		{"malformed JSON rollback", http.MethodPost, "/api/v1/apps/app-prod/rollback", "{invalid", nil},
		{"empty body rollback", http.MethodPost, "/api/v1/apps/app-prod/rollback", "", map[string]string{"Idempotency-Key": "rb-empty"}},
		{"missing target_release_id rollback", http.MethodPost, "/api/v1/apps/app-prod/rollback", workflows.RollbackRequest{IdempotencyKey: "rb-notarget"}, nil},
		{"malformed JSON promote", http.MethodPost, "/api/v1/apps/app-staging/staging/promote", "{invalid", nil},
		{"missing idempotency promote", http.MethodPost, "/api/v1/apps/app-staging/staging/promote", "{}", nil},
		{"mismatched commit_sha promote", http.MethodPost, "/api/v1/apps/app-staging/staging/promote", workflows.StagingPromoteRequest{
			IdempotencyKey: "bad-sha",
			CommitSHA:      "0000000000000000",
		}, nil},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doWFReq(h.mux, tc.method, tc.path, "sub1-owner", tc.body, tc.headers)
			assertProblem(t, rec, http.StatusBadRequest, tc.name)
		})
	}

	// 409 Conflict: reusing the same idempotency key across a different target/kind
	rec := doWFReq(h.mux, http.MethodPost, "/api/v1/apps/app-prod/deploy", "admin", workflows.DeployRequest{
		IdempotencyKey: "shared-idem-key",
	}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("initial deploy for 409 test = %d: %s", rec.Code, rec.Body.String())
	}

	// Reusing "shared-idem-key" against app-zone (different scope/app) -> 409 Conflict + no-store
	rec = doWFReq(h.mux, http.MethodPost, "/api/v1/apps/app-zone/deploy", "admin", workflows.DeployRequest{
		IdempotencyKey: "shared-idem-key",
	}, nil)
	assertProblem(t, rec, http.StatusConflict, "cross-app idempotency key conflict")

	// Reusing "shared-idem-key" for rollback on app-prod (different workflow kind) -> 409 Conflict + no-store
	rec = doWFReq(h.mux, http.MethodPost, "/api/v1/apps/app-prod/rollback", "admin", workflows.RollbackRequest{
		IdempotencyKey:  "shared-idem-key",
		TargetReleaseID: "rel-1",
	}, nil)
	assertProblem(t, rec, http.StatusConflict, "cross-kind idempotency key conflict")

	// 503 Service Unavailable: workflow persisted in DB, but Valkey Stream enqueue fails post-commit
	h.enqueuer.failNext = errors.New("valkey stream unavailable")
	rec = doWFReq(h.mux, http.MethodPost, "/api/v1/apps/app-prod/deploy", "sub1-owner", workflows.DeployRequest{
		IdempotencyKey: "idem-enqueue-fail",
	}, nil)
	assertProblem(t, rec, http.StatusServiceUnavailable, "enqueue failed 503")
}

func TestWorkflowsHTTPInternalError500(t *testing.T) {
	baseStore := workflows.NewMemoryStore()
	svc := workflows.NewService(workflows.Dependencies{
		Store: &failingWorkflowStore{
			WorkflowStore: baseStore,
			getErr:        errors.New("pg connection reset"),
		},
		Authorizer: &wfAuthzStub{
			scopes: map[string]workflows.ScopeFilter{"admin": {All: true}},
			perms:  map[string]map[string]bool{"admin": {workflows.PermWorkflowsRead: true}},
		},
	})
	mux := http.NewServeMux()
	workflowshttp.RegisterRoutes(mux, svc)

	rec := doWFReq(mux, http.MethodGet, "/api/v1/workflows/wf_boom", "admin", nil, nil)
	assertProblem(t, rec, http.StatusInternalServerError, "GET workflow store error 500")
}
