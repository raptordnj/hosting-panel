package workflows_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	wfhttp "github.com/hosting-panel/hosting-panel/internal/modules/workflows/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

type spyEnqueuer struct {
	mu       sync.Mutex
	messages []enqueuedMsg
	err      error
	calls    atomic.Int64
}

type enqueuedMsg struct {
	stream  string
	payload []byte
}

func (e *spyEnqueuer) Enqueue(_ context.Context, stream string, payload []byte) (string, error) {
	e.calls.Add(1)
	if e.err != nil {
		return "", e.err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cp := make([]byte, len(payload))
	copy(cp, payload)
	e.messages = append(e.messages, enqueuedMsg{stream: stream, payload: cp})
	return "1700000000-0", nil
}

type stubAppLookup struct {
	apps map[string]workflows.AppScope
}

func (l *stubAppLookup) GetAppScope(_ context.Context, appID string) (workflows.AppScope, error) {
	s, ok := l.apps[appID]
	if !ok {
		return workflows.AppScope{}, workflows.ErrNotFound
	}
	return s, nil
}

type stubAuthz struct {
	scopes map[string]workflows.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *stubAuthz) AllowedScope(_ context.Context, userID string) (workflows.ScopeFilter, error) {
	return a.scopes[userID].Clone(), nil
}

func (a *stubAuthz) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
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

type hookableTxRunner struct {
	inner     workflows.TxRunner
	failAfter bool
	beforeEnd func()
}

func (r *hookableTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx workflows.TxHooks) error) error {
	return r.inner.RunInTx(ctx, func(ctx context.Context, tx workflows.TxHooks) error {
		if err := fn(ctx, tx); err != nil {
			return err
		}
		if r.beforeEnd != nil {
			r.beforeEnd()
		}
		if r.failAfter {
			return errors.New("db commit failed")
		}
		return nil
	})
}

func strPtr(s string) *string { return &s }

func setupWorkflowService() (*workflows.Service, *workflows.MemoryStore, *spyEnqueuer) {
	store := workflows.NewMemoryStore()
	enq := &spyEnqueuer{}
	txRunner := workflows.NewMemoryTxRunner(store)
	apps := &stubAppLookup{apps: map[string]workflows.AppScope{
		"app-zone": {AppID: "app-zone", ZoneID: "zone-1", TargetNodeID: "node-1"},
		"app-sub1": {AppID: "app-sub1", ZoneID: "zone-1", SubzoneID: strPtr("sub-1"), TargetNodeID: "node-1"},
		"app-sub2": {AppID: "app-sub2", ZoneID: "zone-1", SubzoneID: strPtr("sub-2"), TargetNodeID: "node-1"},
	}}
	authz := &stubAuthz{
		scopes: map[string]workflows.ScopeFilter{
			"admin":          {All: true},
			"zone-only-user": {ZoneOnlyIDs: []string{"zone-1"}},
			"sub1-only-user": {SubzoneOnly: []workflows.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
		},
		perms: map[string]map[string]bool{
			"admin": {
				workflows.PermWorkflowsRead:  true,
				workflows.PermWorkflowsWrite: true,
				workflows.PermWorkflowsAdmin: true,
			},
			"zone-only-user": {
				workflows.PermWorkflowsRead:  true,
				workflows.PermWorkflowsWrite: true,
			},
			"sub1-only-user": {
				workflows.PermWorkflowsRead:  true,
				workflows.PermWorkflowsWrite: true,
			},
		},
	}

	svc := workflows.NewService(workflows.Dependencies{
		Store:      store,
		TxRunner:   txRunner,
		Enqueuer:   enq,
		AppLookup:  apps,
		Authorizer: authz,
	})
	return svc, store, enq
}

func TestWorkflowSubmissionIdempotencyAndPostCommitEnqueue(t *testing.T) {
	ctx := context.Background()
	store := workflows.NewMemoryStore()
	enq := &spyEnqueuer{}
	baseTx := workflows.NewMemoryTxRunner(store)
	var enqCallsInsideTx int64
	tx := &hookableTxRunner{
		inner: baseTx,
		beforeEnd: func() {
			enqCallsInsideTx = enq.calls.Load()
		},
	}
	apps := &stubAppLookup{apps: map[string]workflows.AppScope{
		"app-zone": {AppID: "app-zone", ZoneID: "zone-1", TargetNodeID: "node-1"},
	}}
	authz := &stubAuthz{
		scopes: map[string]workflows.ScopeFilter{"admin": {All: true}},
		perms: map[string]map[string]bool{
			"admin": {
				workflows.PermWorkflowsRead:  true,
				workflows.PermWorkflowsWrite: true,
				workflows.PermWorkflowsAdmin: true,
			},
		},
	}
	svc := workflows.NewService(workflows.Dependencies{
		Store: store, TxRunner: tx, Enqueuer: enq, AppLookup: apps, Authorizer: authz,
	})

	// Submit deploy workflow
	wf1, err := svc.SubmitDeploy(ctx, "admin", "app-zone", workflows.DeployRequest{
		IdempotencyKey: "deploy-app-zone-001",
		GitRef:         "main",
		CommitSHA:      "abc1234",
	})
	if err != nil {
		t.Fatalf("SubmitDeploy: %v", err)
	}
	if enqCallsInsideTx != 0 {
		t.Fatalf("enqueue must NOT run before DB commit, saw %d calls inside tx", enqCallsInsideTx)
	}
	if wf1.Kind != workflows.KindDeployApp || wf1.Status != workflows.StatusPending {
		t.Fatalf("unexpected workflow: %+v", wf1)
	}
	if enq.calls.Load() != 1 {
		t.Fatalf("expected 1 post-commit enqueue, got %d", enq.calls.Load())
	}
	if enq.messages[0].stream != workflows.WorkflowStreamName {
		t.Fatalf("expected stream %q, got %q", workflows.WorkflowStreamName, enq.messages[0].stream)
	}

	// Idempotent replay with same idempotency_key returns same workflow with 0 extra enqueues
	wfReplay, err := svc.SubmitDeploy(ctx, "admin", "app-zone", workflows.DeployRequest{
		IdempotencyKey: "deploy-app-zone-001",
		GitRef:         "main",
	})
	if err != nil {
		t.Fatalf("SubmitDeploy replay: %v", err)
	}
	if wfReplay.ID != wf1.ID {
		t.Fatalf("idempotent replay returned different ID: %s vs %s", wfReplay.ID, wf1.ID)
	}
	if enq.calls.Load() != 1 {
		t.Fatalf("idempotent replay must not re-enqueue, got %d calls", enq.calls.Load())
	}

	// Submit rollback & all 4 cluster/runtime workflow kinds
	rb, err := svc.SubmitRollback(ctx, "admin", "app-zone", workflows.RollbackRequest{
		IdempotencyKey:  "rb-001",
		TargetReleaseID: "rel-4",
	})
	if err != nil || rb.Kind != workflows.KindRollbackApp {
		t.Fatalf("SubmitRollback: %+v, err=%v", rb, err)
	}

	for _, tc := range []struct {
		kind workflows.WorkflowKind
		key  string
	}{
		{workflows.KindInstallRuntime, "rt-inst-1"},
		{workflows.KindUpgradeRuntime, "rt-upg-1"},
		{workflows.KindUninstallRuntime, "rt-uninst-1"},
		{workflows.KindReconcileNodeDrift, "drift-1"},
	} {
		wf, err := svc.SubmitNodeWorkflow(ctx, "admin", workflows.NodeWorkflowRequest{
			Kind:           tc.kind,
			NodeID:         "node-1",
			IdempotencyKey: tc.key,
			Payload:        map[string]any{"provider": "go", "version": "1.24"},
		})
		if err != nil || wf.Kind != tc.kind {
			t.Fatalf("SubmitNodeWorkflow(%s): got %+v, err=%v", tc.kind, wf, err)
		}
	}
	if enq.calls.Load() != 6 {
		t.Fatalf("expected 6 total enqueues across all 6 workflow kinds, got %d", enq.calls.Load())
	}

	// Rollback tx discards post-commit enqueue
	txFail := &hookableTxRunner{inner: baseTx, failAfter: true}
	svcFail := workflows.NewService(workflows.Dependencies{
		Store: store, TxRunner: txFail, Enqueuer: enq, AppLookup: apps, Authorizer: authz,
	})
	if _, err := svcFail.SubmitDeploy(ctx, "admin", "app-zone", workflows.DeployRequest{
		IdempotencyKey: "will-rollback",
	}); err == nil {
		t.Fatalf("expected tx rollback error")
	}
	if enq.calls.Load() != 6 {
		t.Fatalf("rolled-back tx must NOT enqueue, got %d calls", enq.calls.Load())
	}
}

func TestWorkflowFailClosedIDORAndAdminGates(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := setupWorkflowService()

	sub1WF, err := svc.SubmitDeploy(ctx, "sub1-only-user", "app-sub1", workflows.DeployRequest{
		IdempotencyKey: "sub1-deploy-1",
	})
	if err != nil {
		t.Fatalf("sub1 SubmitDeploy: %v", err)
	}
	zoneWF, err := svc.SubmitDeploy(ctx, "zone-only-user", "app-zone", workflows.DeployRequest{
		IdempotencyKey: "zone-deploy-1",
	})
	if err != nil {
		t.Fatalf("zone SubmitDeploy: %v", err)
	}

	// zone_only cannot deploy, list, or read child subzone workflows -> ErrNotFound
	if _, err := svc.SubmitDeploy(ctx, "zone-only-user", "app-sub1", workflows.DeployRequest{IdempotencyKey: "idor-1"}); !errors.Is(err, workflows.ErrNotFound) {
		t.Fatalf("zone_only deploy on sub1: expected ErrNotFound, got %v", err)
	}
	if _, err := svc.GetWorkflow(ctx, "zone-only-user", sub1WF.ID); !errors.Is(err, workflows.ErrNotFound) {
		t.Fatalf("zone_only GetWorkflow(sub1): expected ErrNotFound, got %v", err)
	}
	if _, err := svc.ListAppWorkflows(ctx, "zone-only-user", "app-sub1"); !errors.Is(err, workflows.ErrNotFound) {
		t.Fatalf("zone_only ListAppWorkflows(sub1): expected ErrNotFound, got %v", err)
	}

	// sub1_only cannot read zone direct workflow -> ErrNotFound
	if _, err := svc.GetWorkflow(ctx, "sub1-only-user", zoneWF.ID); !errors.Is(err, workflows.ErrNotFound) {
		t.Fatalf("sub1_only GetWorkflow(zone): expected ErrNotFound, got %v", err)
	}

	// Scoped user cannot submit host/runtime workflows -> ErrForbidden
	if _, err := svc.SubmitNodeWorkflow(ctx, "zone-only-user", workflows.NodeWorkflowRequest{
		Kind: workflows.KindInstallRuntime, NodeID: "node-1", IdempotencyKey: "unauth-rt",
	}); !errors.Is(err, workflows.ErrForbidden) {
		t.Fatalf("scoped user InstallRuntime: expected ErrForbidden, got %v", err)
	}
}

type globalKeyCollisionStore struct {
	*workflows.MemoryStore
	byGlobalKey map[string]workflows.Workflow
}

func (g *globalKeyCollisionStore) CreateOrGetByIdempotencyKey(ctx context.Context, wf workflows.Workflow) (workflows.Workflow, bool, error) {
	if existing, ok := g.byGlobalKey[wf.IdempotencyKey]; ok {
		return existing.Clone(), false, nil
	}
	saved, created, err := g.MemoryStore.CreateOrGetByIdempotencyKey(ctx, wf)
	if err == nil && created {
		g.byGlobalKey[wf.IdempotencyKey] = saved.Clone()
	}
	return saved, created, err
}

func TestCrossTenantIdempotencyKeyNeverLeaksOtherTenantWorkflow(t *testing.T) {
	ctx := context.Background()

	// 1. MemoryStore scopes idempotency keys by (Kind, AppID, NodeID, IdempotencyKey),
	// so two tenants using the same key get independent workflows and zero leakage.
	svc, _, enq := setupWorkflowService()
	sub1WF, err := svc.SubmitDeploy(ctx, "sub1-only-user", "app-sub1", workflows.DeployRequest{
		IdempotencyKey: "shared-idem-key",
		GitRef:         "secret-branch-sub1",
	})
	if err != nil {
		t.Fatalf("sub1 SubmitDeploy: %v", err)
	}
	zoneWF, err := svc.SubmitDeploy(ctx, "zone-only-user", "app-zone", workflows.DeployRequest{
		IdempotencyKey: "shared-idem-key",
		GitRef:         "main",
	})
	if err != nil {
		t.Fatalf("zone SubmitDeploy with same key: %v", err)
	}
	if zoneWF.ID == sub1WF.ID || zoneWF.AppID != "app-zone" || zoneWF.SubzoneID != nil {
		t.Fatalf("cross-tenant workflow leakage! sub1=%+v zone=%+v", sub1WF, zoneWF)
	}
	if enq.calls.Load() != 2 {
		t.Fatalf("expected 2 independent enqueues, got %d", enq.calls.Load())
	}

	// 2. Even if an underlying Postgres store enforces a globally-unique idempotency_key index
	// and returns another tenant's workflow on !created, submitTx fails closed with ErrConflict (409)
	// and never leaks the other tenant's workflow!
	globalStore := &globalKeyCollisionStore{
		MemoryStore: workflows.NewMemoryStore(),
		byGlobalKey: make(map[string]workflows.Workflow),
	}
	enq2 := &spyEnqueuer{}
	apps := &stubAppLookup{apps: map[string]workflows.AppScope{
		"app-zone": {AppID: "app-zone", ZoneID: "zone-1", TargetNodeID: "node-1"},
		"app-sub1": {AppID: "app-sub1", ZoneID: "zone-1", SubzoneID: strPtr("sub-1"), TargetNodeID: "node-1"},
	}}
	authz := &stubAuthz{
		scopes: map[string]workflows.ScopeFilter{
			"zone-only-user": {ZoneOnlyIDs: []string{"zone-1"}},
			"sub1-only-user": {SubzoneOnly: []workflows.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
		},
		perms: map[string]map[string]bool{
			"zone-only-user": {workflows.PermWorkflowsRead: true, workflows.PermWorkflowsWrite: true},
			"sub1-only-user": {workflows.PermWorkflowsRead: true, workflows.PermWorkflowsWrite: true},
		},
	}
	svcGlobal := workflows.NewService(workflows.Dependencies{
		Store: globalStore, TxRunner: workflows.NewMemoryTxRunner(globalStore), Enqueuer: enq2, AppLookup: apps, Authorizer: authz,
	})

	if _, err := svcGlobal.SubmitDeploy(ctx, "sub1-only-user", "app-sub1", workflows.DeployRequest{
		IdempotencyKey: "global-collision-key",
	}); err != nil {
		t.Fatalf("sub1 SubmitDeploy global store: %v", err)
	}
	leaked, err := svcGlobal.SubmitDeploy(ctx, "zone-only-user", "app-zone", workflows.DeployRequest{
		IdempotencyKey: "global-collision-key",
	})
	if !errors.Is(err, workflows.ErrConflict) {
		t.Fatalf("expected ErrConflict on global idempotency collision, got wf=%+v err=%v", leaked, err)
	}
	if leaked.ID != "" || leaked.AppID != "" || leaked.SubmittedBy != "" {
		t.Fatalf("failed collision leaked workflow data: %+v", leaked)
	}

	// Verify HTTP handler maps ErrConflict -> 409 Conflict with zero workflow body leaked
	mux := http.NewServeMux()
	wfhttp.RegisterRoutes(mux, svcGlobal)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/apps/app-zone/deploy", bytes.NewBufferString(`{"idempotency_key":"global-collision-key"}`))
	req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "zone-only-user"}))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("HTTP collision expected 409 Conflict, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestWorkflowHTTPHandlers(t *testing.T) {
	svc, _, enq := setupWorkflowService()
	mux := http.NewServeMux()
	wfhttp.RegisterRoutes(mux, svc)

	send := func(method, path, userID, idemKey string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if idemKey != "" {
			req.Header.Set("Idempotency-Key", idemKey)
		}
		if userID != "" {
			req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: userID}))
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Unauthenticated -> 401
	if rec := send(http.MethodPost, "/api/v1/apps/app-sub1/deploy", "", "k1", map[string]any{}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// Authorized deploy -> 202 Accepted + enqueued
	rec := send(http.MethodPost, "/api/v1/apps/app-sub1/deploy", "sub1-only-user", "http-deploy-1", map[string]any{"git_ref": "main"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST deploy expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	var wf workflows.Workflow
	if err := json.Unmarshal(rec.Body.Bytes(), &wf); err != nil {
		t.Fatalf("unmarshal workflow: %v", err)
	}
	if wf.Kind != workflows.KindDeployApp || enq.calls.Load() != 1 {
		t.Fatalf("unexpected deploy wf=%+v enqCalls=%d", wf, enq.calls.Load())
	}

	// Rollback -> 202 Accepted
	rec = send(http.MethodPost, "/api/v1/apps/app-sub1/rollback", "sub1-only-user", "http-rb-1", map[string]any{"target_release_id": "rel-1"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST rollback expected 202, got %d: %s", rec.Code, rec.Body.String())
	}

	// GET workflow by ID -> 200 + no-store
	rec = send(http.MethodGet, "/api/v1/workflows/"+wf.ID, "sub1-only-user", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET workflow expected 200, got %d", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("GET workflow expected no-store, got %q", cc)
	}

	// GET app workflows -> 200 + 2 workflows + no-store
	rec = send(http.MethodGet, "/api/v1/apps/app-sub1/workflows", "sub1-only-user", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET app workflows expected 200, got %d", rec.Code)
	}
	var list []workflows.Workflow
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list) != 2 {
		t.Fatalf("expected 2 workflows, got %+v (err=%v)", list, err)
	}

	// Cross-scope IDOR -> 404 Not Found
	for _, path := range []string{
		"/api/v1/workflows/" + wf.ID,
		"/api/v1/apps/app-sub1/workflows",
	} {
		rec = send(http.MethodGet, path, "zone-only-user", "", nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("zone_only GET %s: expected 404, got %d", path, rec.Code)
		}
	}
	rec = send(http.MethodPost, "/api/v1/apps/app-sub1/deploy", "zone-only-user", "idor-http", map[string]any{})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("zone_only POST deploy on sub1: expected 404, got %d", rec.Code)
	}

	// Missing idempotency key -> 400 Bad Request
	rec = send(http.MethodPost, "/api/v1/apps/app-sub1/deploy", "sub1-only-user", "", map[string]any{"git_ref": "main"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST deploy without idempotency_key: expected 400, got %d", rec.Code)
	}

	// Post-commit enqueue error still persists durable workflow and returns 503
	enq.err = errors.New("valkey unavailable")
	rec = send(http.MethodPost, "/api/v1/apps/app-sub1/deploy", "sub1-only-user", "enq-fail-1", map[string]any{"git_ref": "main"})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST deploy on enqueue failure: expected 503, got %d", rec.Code)
	}
	enq.err = nil
	rec = send(http.MethodGet, "/api/v1/apps/app-sub1/workflows", "sub1-only-user", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET workflows after enqueue failure: expected 200, got %d", rec.Code)
	}
	var afterList []workflows.Workflow
	if err := json.Unmarshal(rec.Body.Bytes(), &afterList); err != nil || len(afterList) != 3 {
		t.Fatalf("expected durable workflow persisted despite enqueue error (3 total), got %d (err=%v)", len(afterList), err)
	}
}

type stubReleaseLookup struct {
	releases map[string]workflows.ReleaseInfo
}

func (r *stubReleaseLookup) GetActiveRelease(_ context.Context, appID string) (workflows.ReleaseInfo, bool, error) {
	rel, ok := r.releases[appID]
	return rel, ok, nil
}

func TestSubmitStagingPromoteEnforcesDualScopeAuthAndEnqueuesProductionDeploy(t *testing.T) {
	ctx := context.Background()
	store := workflows.NewMemoryStore()
	enq := &spyEnqueuer{}
	txRunner := workflows.NewMemoryTxRunner(store)

	apps := &stubAppLookup{apps: map[string]workflows.AppScope{
		"app-prod-sub1": {
			AppID:           "app-prod-sub1",
			ZoneID:          "zone-1",
			SubzoneID:       strPtr("sub-1"),
			TargetNodeID:    "node-prod-1",
			MigrationPolicy: "MANUAL_ONLY",
		},
		"app-stg-sub1": {
			AppID:           "app-stg-sub1",
			ZoneID:          "zone-1",
			SubzoneID:       strPtr("sub-1"),
			TargetNodeID:    "node-stg-1",
			StagingOfAppID:  strPtr("app-prod-sub1"),
			ActiveReleaseID: "rel-stg-42",
			MigrationPolicy: "MANUAL_ONLY",
		},
		// Edge case: staging app pointing at a production app in another subzone (to verify dual authz!).
		"app-prod-sub2": {
			AppID:           "app-prod-sub2",
			ZoneID:          "zone-1",
			SubzoneID:       strPtr("sub-2"),
			TargetNodeID:    "node-prod-2",
			MigrationPolicy: "MANUAL_ONLY",
		},
		"app-stg-cross": {
			AppID:          "app-stg-cross",
			ZoneID:         "zone-1",
			SubzoneID:      strPtr("sub-1"),
			TargetNodeID:   "node-stg-1",
			StagingOfAppID: strPtr("app-prod-sub2"),
		},
	}}
	releases := &stubReleaseLookup{releases: map[string]workflows.ReleaseInfo{
		"app-stg-sub1": {
			ReleaseID:      "rel-stg-42",
			CommitSHA:      "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
			ArtifactBlobID: "artifacts/app-stg-sub1/rel-stg-42/bundle.tar.gz",
			ArtifactSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		},
	}}
	authz := &stubAuthz{
		scopes: map[string]workflows.ScopeFilter{
			"sub1-operator": {SubzoneOnly: []workflows.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"sub1-viewer":   {SubzoneOnly: []workflows.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"zone1-only":    {ZoneOnlyIDs: []string{"zone-1"}},
		},
		perms: map[string]map[string]bool{
			"sub1-operator": {workflows.PermWorkflowsRead: true, workflows.PermWorkflowsWrite: true},
			"sub1-viewer":   {workflows.PermWorkflowsRead: true},
			"zone1-only":    {workflows.PermWorkflowsRead: true, workflows.PermWorkflowsWrite: true},
		},
	}

	svc := workflows.NewService(workflows.Dependencies{
		Store:         store,
		TxRunner:      txRunner,
		Enqueuer:      enq,
		AppLookup:     apps,
		Authorizer:    authz,
		ReleaseLookup: releases,
	})

	// 1. Out-of-scope caller -> fail-closed ErrNotFound (404).
	if _, err := svc.SubmitStagingPromote(ctx, "zone1-only", "app-stg-sub1", workflows.StagingPromoteRequest{
		IdempotencyKey: "promote-idor-1",
	}); !errors.Is(err, workflows.ErrNotFound) {
		t.Fatalf("out-of-scope SubmitStagingPromote expected ErrNotFound, got %v", err)
	}

	// 2. Promoting a non-staging app -> fail-closed ErrNotFound (404).
	if _, err := svc.SubmitStagingPromote(ctx, "sub1-operator", "app-prod-sub1", workflows.StagingPromoteRequest{
		IdempotencyKey: "promote-not-staging",
	}); !errors.Is(err, workflows.ErrNotFound) {
		t.Fatalf("non-staging SubmitStagingPromote expected ErrNotFound, got %v", err)
	}

	// 3. Caller has access to staging app (sub-1) but NOT its production target (sub-2) -> fail-closed ErrNotFound (404).
	if _, err := svc.SubmitStagingPromote(ctx, "sub1-operator", "app-stg-cross", workflows.StagingPromoteRequest{
		IdempotencyKey: "promote-cross-prod",
		CommitSHA:      "deadbeef",
	}); !errors.Is(err, workflows.ErrNotFound) {
		t.Fatalf("unauthorized prod target expected ErrNotFound, got %v", err)
	}

	// 4. Viewer lacking deploy perm -> ErrForbidden (403).
	if _, err := svc.SubmitStagingPromote(ctx, "sub1-viewer", "app-stg-sub1", workflows.StagingPromoteRequest{
		IdempotencyKey: "promote-viewer",
	}); !errors.Is(err, workflows.ErrForbidden) {
		t.Fatalf("viewer SubmitStagingPromote expected ErrForbidden, got %v", err)
	}

	// 5. Mismatched commit SHA vs verified staging active release rejected.
	if _, err := svc.SubmitStagingPromote(ctx, "sub1-operator", "app-stg-sub1", workflows.StagingPromoteRequest{
		IdempotencyKey: "promote-tampered",
		CommitSHA:      "tampered-unverified-sha",
	}); !errors.Is(err, workflows.ErrInvalidInput) {
		t.Fatalf("tampered commit SHA expected ErrInvalidInput, got %v", err)
	}

	// 6. Happy path via HTTP POST /api/v1/apps/{id}/staging/promote -> 202 + no-store + prod DEPLOY_APP enqueued.
	mux := http.NewServeMux()
	wfhttp.RegisterRoutes(mux, svc)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/apps/app-stg-sub1/staging/promote", bytes.NewBufferString(`{"idempotency_key":"promote-happy-1"}`))
	req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "sub1-operator"}))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST staging/promote expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("POST staging/promote expected Cache-Control no-store, got %q", cc)
	}
	if pr := rec.Header().Get("Pragma"); pr != "no-cache" {
		t.Fatalf("POST staging/promote expected Pragma no-cache, got %q", pr)
	}

	var promotedWF workflows.Workflow
	if err := json.Unmarshal(rec.Body.Bytes(), &promotedWF); err != nil {
		t.Fatalf("unmarshal promoted workflow: %v", err)
	}
	if promotedWF.Kind != workflows.KindDeployApp {
		t.Fatalf("expected DEPLOY_APP, got %s", promotedWF.Kind)
	}
	if promotedWF.AppID != "app-prod-sub1" || promotedWF.NodeID != "node-prod-1" {
		t.Fatalf("promoted workflow must target production app, got app=%q node=%q", promotedWF.AppID, promotedWF.NodeID)
	}
	var deployPayload workflows.DeployRequest
	if err := json.Unmarshal(promotedWF.Payload, &deployPayload); err != nil {
		t.Fatalf("unmarshal deploy payload: %v", err)
	}
	if deployPayload.CommitSHA != "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b" ||
		deployPayload.ArtifactBlobID != "artifacts/app-stg-sub1/rel-stg-42/bundle.tar.gz" ||
		deployPayload.ArtifactSHA256 != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ||
		deployPayload.PromotedFromAppID != "app-stg-sub1" ||
		deployPayload.PromotedFromReleaseID != "rel-stg-42" {
		t.Fatalf("promoted deploy payload missing verified staging artifact metadata: %+v", deployPayload)
	}
	if enq.calls.Load() != 1 {
		t.Fatalf("expected 1 post-commit enqueue for staging promote, got %d", enq.calls.Load())
	}

	// 7. SubmitDeploy MUST NOT weaken MANUAL_ONLY app policy via deploy request.
	wfNoWeaken, err := svc.SubmitDeploy(ctx, "sub1-operator", "app-prod-sub1", workflows.DeployRequest{
		IdempotencyKey:       "deploy-no-weaken-1",
		MigrationPolicy:      "AUTO",
		HasPendingMigrations: true,
		MigrationCommand:     []string{"/usr/bin/php", "artisan", "migrate", "--force"},
	})
	if err != nil {
		t.Fatalf("SubmitDeploy: %v", err)
	}
	var storedDeployReq workflows.DeployRequest
	if err := json.Unmarshal(wfNoWeaken.Payload, &storedDeployReq); err != nil {
		t.Fatalf("unmarshal stored deploy req: %v", err)
	}
	if storedDeployReq.MigrationPolicy != "MANUAL_ONLY" {
		t.Fatalf("expected MANUAL_ONLY preserved (never weakened to AUTO), got %q", storedDeployReq.MigrationPolicy)
	}

	// 8. Unset AppScope.MigrationPolicy MUST default to MANUAL_ONLY (never allowing AUTO through SubmitDeploy or empty in SubmitStagingPromote).
	apps.apps["app-prod-unset"] = workflows.AppScope{
		AppID:        "app-prod-unset",
		ZoneID:       "zone-1",
		SubzoneID:    strPtr("sub-1"),
		TargetNodeID: "node-prod-1",
		// MigrationPolicy intentionally empty!
	}
	apps.apps["app-stg-unset"] = workflows.AppScope{
		AppID:          "app-stg-unset",
		ZoneID:         "zone-1",
		SubzoneID:      strPtr("sub-1"),
		TargetNodeID:   "node-stg-1",
		StagingOfAppID: strPtr("app-prod-unset"),
	}
	releases.releases["app-stg-unset"] = workflows.ReleaseInfo{
		ReleaseID: "rel-stg-unset-1",
		CommitSHA: "abcdef1234567890",
	}

	wfUnsetDeploy, err := svc.SubmitDeploy(ctx, "sub1-operator", "app-prod-unset", workflows.DeployRequest{
		IdempotencyKey:  "deploy-unset-policy-1",
		MigrationPolicy: "AUTO",
	})
	if err != nil {
		t.Fatalf("SubmitDeploy unset policy: %v", err)
	}
	var unsetDeployReq workflows.DeployRequest
	if err := json.Unmarshal(wfUnsetDeploy.Payload, &unsetDeployReq); err != nil {
		t.Fatalf("unmarshal unset deploy req: %v", err)
	}
	if unsetDeployReq.MigrationPolicy != "MANUAL_ONLY" {
		t.Fatalf("unset AppScope.MigrationPolicy must clamp AUTO -> MANUAL_ONLY, got %q", unsetDeployReq.MigrationPolicy)
	}

	wfUnsetPromote, err := svc.SubmitStagingPromote(ctx, "sub1-operator", "app-stg-unset", workflows.StagingPromoteRequest{
		IdempotencyKey: "promote-unset-policy-1",
	})
	if err != nil {
		t.Fatalf("SubmitStagingPromote unset policy: %v", err)
	}
	var unsetPromoteReq workflows.DeployRequest
	if err := json.Unmarshal(wfUnsetPromote.Payload, &unsetPromoteReq); err != nil {
		t.Fatalf("unmarshal unset promote req: %v", err)
	}
	if unsetPromoteReq.MigrationPolicy != "MANUAL_ONLY" {
		t.Fatalf("SubmitStagingPromote unset prod MigrationPolicy must default to MANUAL_ONLY, got %q", unsetPromoteReq.MigrationPolicy)
	}

	// 9. Fail-closed when ReleaseLookup is wired and staging has NO active verified release!
	apps.apps["app-stg-unverified"] = workflows.AppScope{
		AppID:          "app-stg-unverified",
		ZoneID:         "zone-1",
		SubzoneID:      strPtr("sub-1"),
		TargetNodeID:   "node-stg-1",
		StagingOfAppID: strPtr("app-prod-sub1"),
	}
	if _, err := svc.SubmitStagingPromote(ctx, "sub1-operator", "app-stg-unverified", workflows.StagingPromoteRequest{
		IdempotencyKey: "promote-unverified-1",
		CommitSHA:      "attacker-unverified-sha",
		ArtifactBlobID: "artifacts/evil/unverified.tar.gz",
	}); !errors.Is(err, workflows.ErrInvalidInput) {
		t.Fatalf("promoting staging app with no active verified release expected ErrInvalidInput, got %v", err)
	}

	// 10. Anti-smuggling checks: reject mismatched ArtifactSHA256, smuggled ArtifactBlobID on commit-only release,
	// and smuggled CommitSHA on blob-only release!
	if _, err := svc.SubmitStagingPromote(ctx, "sub1-operator", "app-stg-sub1", workflows.StagingPromoteRequest{
		IdempotencyKey: "promote-bad-digest",
		ArtifactSHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	}); !errors.Is(err, workflows.ErrInvalidInput) {
		t.Fatalf("mismatched ArtifactSHA256 expected ErrInvalidInput, got %v", err)
	}

	// Commit-only staging release (ArtifactBlobID == ""): smuggling ArtifactBlobID must fail!
	if _, err := svc.SubmitStagingPromote(ctx, "sub1-operator", "app-stg-unset", workflows.StagingPromoteRequest{
		IdempotencyKey: "promote-smuggle-blob",
		ArtifactBlobID: "artifacts/smuggled/evil.tar.gz",
	}); !errors.Is(err, workflows.ErrInvalidInput) {
		t.Fatalf("smuggled ArtifactBlobID onto commit-only staging release expected ErrInvalidInput, got %v", err)
	}

	// Blob-only staging release (CommitSHA == ""): smuggling CommitSHA must fail!
	apps.apps["app-stg-blobonly"] = workflows.AppScope{
		AppID:          "app-stg-blobonly",
		ZoneID:         "zone-1",
		SubzoneID:      strPtr("sub-1"),
		TargetNodeID:   "node-stg-1",
		StagingOfAppID: strPtr("app-prod-sub1"),
	}
	releases.releases["app-stg-blobonly"] = workflows.ReleaseInfo{
		ReleaseID:      "rel-stg-blob-1",
		ArtifactBlobID: "artifacts/stg/blob.bin",
		ArtifactSHA256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
	}
	if _, err := svc.SubmitStagingPromote(ctx, "sub1-operator", "app-stg-blobonly", workflows.StagingPromoteRequest{
		IdempotencyKey: "promote-smuggle-sha",
		CommitSHA:      "smuggled-sha",
	}); !errors.Is(err, workflows.ErrInvalidInput) {
		t.Fatalf("smuggled CommitSHA onto blob-only staging release expected ErrInvalidInput, got %v", err)
	}

	// 11. Strict argv validation rejects all shell/env bypass payloads & control chars on MigrationCommand, BuildCommand, and ExecStart!
	bypassCmds := [][]string{
		{"sh", "-ceu", "id"},
		{"bash", "-xc", "id"},
		{"/bin/ksh", "-c", "id"},
		{"busybox", "sh", "-c", "id"},
		{"sh", "/tmp/x.sh"},
		{"env", "-S", "sh -c id"},
		{"env", "-u", "FOO", "sh", "-c", "id"},
		{"env", "env", "sh", "-c", "id"},
		{"/usr/bin/php", "artisan\x1b[31m"},
		{"/usr/bin/php", "artisan\x7f"},
		{" /usr/bin/php", "artisan"},
	}
	for i, badCmd := range bypassCmds {
		keySuffix := string(rune('a' + i))
		if _, err := svc.SubmitDeploy(ctx, "sub1-operator", "app-prod-sub1", workflows.DeployRequest{
			IdempotencyKey:   "bad-mig-" + keySuffix,
			MigrationCommand: badCmd,
		}); !errors.Is(err, workflows.ErrInvalidInput) {
			t.Fatalf("SubmitDeploy(MigrationCommand=%q) expected ErrInvalidInput, got %v", badCmd, err)
		}
		if _, err := svc.SubmitDeploy(ctx, "sub1-operator", "app-prod-sub1", workflows.DeployRequest{
			IdempotencyKey: "bad-build-" + keySuffix,
			BuildCommand:   badCmd,
		}); !errors.Is(err, workflows.ErrInvalidInput) {
			t.Fatalf("SubmitDeploy(BuildCommand=%q) expected ErrInvalidInput, got %v", badCmd, err)
		}
		if _, err := svc.SubmitDeploy(ctx, "sub1-operator", "app-prod-sub1", workflows.DeployRequest{
			IdempotencyKey: "bad-exec-" + keySuffix,
			ExecStart:      badCmd,
		}); !errors.Is(err, workflows.ErrInvalidInput) {
			t.Fatalf("SubmitDeploy(ExecStart=%q) expected ErrInvalidInput, got %v", badCmd, err)
		}
		if _, err := svc.SubmitStagingPromote(ctx, "sub1-operator", "app-stg-sub1", workflows.StagingPromoteRequest{
			IdempotencyKey:   "bad-promote-mig-" + keySuffix,
			MigrationCommand: badCmd,
		}); !errors.Is(err, workflows.ErrInvalidInput) {
			t.Fatalf("SubmitStagingPromote(MigrationCommand=%q) expected ErrInvalidInput, got %v", badCmd, err)
		}
		if _, err := svc.SubmitStagingPromote(ctx, "sub1-operator", "app-stg-sub1", workflows.StagingPromoteRequest{
			IdempotencyKey: "bad-promote-exec-" + keySuffix,
			ExecStart:      badCmd,
		}); !errors.Is(err, workflows.ErrInvalidInput) {
			t.Fatalf("SubmitStagingPromote(ExecStart=%q) expected ErrInvalidInput, got %v", badCmd, err)
		}
	}
}
