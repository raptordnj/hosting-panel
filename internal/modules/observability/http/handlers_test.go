package http_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/observability"
	obshttp "github.com/hosting-panel/hosting-panel/internal/modules/observability/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

func strPtr(s string) *string { return &s }
func intPtr(i int) *int       { return &i }

type httpAuthzStub struct {
	scopes map[string]observability.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *httpAuthzStub) AllowedScope(_ context.Context, userID string) (observability.ScopeFilter, error) {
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

type httpAppLookupStub map[string]observability.AppScope

func (l httpAppLookupStub) GetAppScope(_ context.Context, appID string) (observability.AppScope, error) {
	app, ok := l[appID]
	if !ok {
		return observability.AppScope{}, observability.ErrNotFound
	}
	return app.Clone(), nil
}

func (l httpAppLookupStub) ListAppIDsByScope(_ context.Context, scope observability.ScopeFilter) ([]string, error) {
	var out []string
	for _, app := range l {
		if scope.Allows(app.ZoneID, app.SubzoneID) {
			out = append(out, app.AppID)
		}
	}
	return out, nil
}

type httpAgentStub struct {
	mu               sync.Mutex
	metricsCalls     atomic.Int64
	logChunks        []*agentv1.LogChunk
	waitForCancelLog bool
}

func (a *httpAgentStub) ManageProcess(_ context.Context, _ string, req *agentv1.ManageProcessRequest) (*agentv1.ManageProcessResponse, error) {
	return &agentv1.ManageProcessResponse{
		UnitName:      req.GetUnitName(),
		Status:        agentv1.ProcessStatus_PROCESS_STATUS_ACTIVE,
		ActiveState:   "active",
		SubState:      "running",
		MainPid:       9001,
		RestartCount:  2,
		UptimeSeconds: 1200,
	}, nil
}

func (a *httpAgentStub) GetMetrics(_ context.Context, _ string, _ *agentv1.GetMetricsRequest) (*agentv1.GetMetricsResponse, error) {
	a.metricsCalls.Add(1)
	return &agentv1.GetMetricsResponse{
		CpuUsageUsec:       180_000_000,
		CpuUserUsec:        120_000_000,
		CpuSystemUsec:      60_000_000,
		MemoryCurrentBytes: 64 * 1024 * 1024,
		MemoryMaxBytes:     256 * 1024 * 1024,
		OomKillCount:       1,
		PidsCurrent:        8,
		DiskUsageBytes:     200 * 1024 * 1024,
		ActiveState:        "active",
		SubState:           "running",
		RestartCount:       2,
		CollectedAtUnixMs:  time.Now().UTC().UnixMilli(),
	}, nil
}

func (a *httpAgentStub) StreamLogs(ctx context.Context, _ string, _ *agentv1.StreamLogsRequest, onChunk func(*agentv1.LogChunk) error) error {
	a.mu.Lock()
	chunks := append([]*agentv1.LogChunk(nil), a.logChunks...)
	waitCancel := a.waitForCancelLog
	a.mu.Unlock()

	for _, c := range chunks {
		if ctx.Err() != nil {
			return nil
		}
		if err := onChunk(c); err != nil {
			return err
		}
	}
	if waitCancel {
		<-ctx.Done()
	}
	return nil
}

type httpWorkflowStub struct {
	mu       sync.Mutex
	sequence map[string][]observability.WorkflowProgress
	idx      map[string]int
}

func (w *httpWorkflowStub) GetWorkflowProgress(_ context.Context, workflowID string) (observability.WorkflowProgress, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	seq, ok := w.sequence[workflowID]
	if !ok || len(seq) == 0 {
		return observability.WorkflowProgress{}, observability.ErrNotFound
	}
	i := w.idx[workflowID]
	if i >= len(seq) {
		i = len(seq) - 1
	} else {
		w.idx[workflowID] = i + 1
	}
	return seq[i].Clone(), nil
}

type httpCountingStore struct {
	*observability.MemoryStore
	summaryCalls atomic.Int64
}

func (s *httpCountingStore) ComputeMetricsSummary(ctx context.Context, appID string, window observability.MetricsWindow, since time.Time) (observability.MetricsSummary, bool, error) {
	s.summaryCalls.Add(1)
	return s.MemoryStore.ComputeMetricsSummary(ctx, appID, window, since)
}

func setupHTTPTest(t *testing.T) (*http.ServeMux, *observability.Service, *httpCountingStore, *httpAgentStub, *httpWorkflowStub, *observability.MemoryWizardCache) {
	t.Helper()

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}

	fullPerms := map[string]bool{
		observability.PermAppsRead:      true,
		observability.PermAppsWrite:     true,
		observability.PermAppsLifecycle: true,
		observability.PermLogsRead:      true,
	}
	viewerPerms := map[string]bool{
		observability.PermAppsRead: true,
		observability.PermLogsRead: true,
	}

	authz := &httpAuthzStub{
		scopes: map[string]observability.ScopeFilter{
			"admin":            {All: true},
			"zone-cascade-ops": {ZoneCascadeIDs: []string{"zone-1"}},
			"zone-only-ops":    {ZoneOnlyIDs: []string{"zone-1"}},
			"sub1-ops":         {SubzoneOnly: []observability.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"sub1-viewer":      {SubzoneOnly: []observability.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"sub2-ops":         {SubzoneOnly: []observability.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-2"}}},
			"composed-ops": {
				ZoneOnlyIDs: []string{"zone-1"},
				SubzoneOnly: []observability.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}},
			},
		},
		perms: map[string]map[string]bool{
			"admin":            fullPerms,
			"zone-cascade-ops": fullPerms,
			"zone-only-ops":    fullPerms,
			"sub1-ops":         fullPerms,
			"sub1-viewer":      viewerPerms,
			"sub2-ops":         fullPerms,
			"composed-ops":     fullPerms,
		},
	}

	apps := httpAppLookupStub{
		"app_zone1": {AppID: "app_zone1", ZoneID: "zone-1", NodeID: "node-1", UnitName: "app-zone1.service"},
		"app_sub1":  {AppID: "app_sub1", ZoneID: "zone-1", SubzoneID: strPtr("sub-1"), NodeID: "node-1", UnitName: "app-sub1.service"},
		"app_sub2":  {AppID: "app_sub2", ZoneID: "zone-1", SubzoneID: strPtr("sub-2"), NodeID: "node-2", UnitName: "app-sub2.service"},
	}

	memStore := observability.NewMemoryStore()
	store := &httpCountingStore{MemoryStore: memStore}
	agent := &httpAgentStub{}
	wfStub := &httpWorkflowStub{
		sequence: make(map[string][]observability.WorkflowProgress),
		idx:      make(map[string]int),
	}
	metricsCache := observability.NewMemoryMetricsCache(30*time.Second, 30*time.Second)
	wizardCache := observability.NewMemoryWizardCache(5 * time.Minute)

	svc := observability.NewService(observability.Dependencies{
		Store:              store,
		Authorizer:         authz,
		AppLookup:          apps,
		Agent:              agent,
		Workflows:          wfStub,
		MetricsCache:       metricsCache,
		WizardCache:        wizardCache,
		TxRunner:           observability.NewMemoryTxRunner(memStore, metricsCache),
		Encryptor:          enc,
		DeployPollInterval: 5 * time.Millisecond,
	})

	mux := http.NewServeMux()
	obshttp.RegisterRoutes(mux, svc)
	return mux, svc, store, agent, wfStub, wizardCache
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

func assertNoStoreHeaders(t *testing.T, h http.Header, label string) {
	t.Helper()
	if cc := h.Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("%s: expected Cache-Control 'no-store, max-age=0', got %q", label, cc)
	}
	if pr := h.Get("Pragma"); pr != "no-cache" {
		t.Fatalf("%s: expected Pragma 'no-cache', got %q", label, pr)
	}
}

func TestHTTPProcessControlsNoStoreAllowlistAndIDOR(t *testing.T) {
	mux, _, _, _, _, _ := setupHTTPTest(t)

	// Unauthenticated -> 401 + no-store
	rec := doReq(mux, http.MethodGet, "/api/v1/apps/app_sub1/process/status", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth process status expected 401, got %d", rec.Code)
	}
	assertNoStoreHeaders(t, rec.Header(), "unauth GET process status")

	// Authorized viewer reads status -> 200 + no-store
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/app_sub1/process/status", "sub1-viewer", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer GET process status expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	assertNoStoreHeaders(t, rec.Header(), "GET process status")
	var st observability.ProcessStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || st.MainPID != 9001 || st.Status != "ACTIVE" {
		t.Fatalf("unexpected process status JSON: %+v err=%v", st, err)
	}

	// Cross-scope zone_only -> 404 + no-store + RFC 9457 problem+json
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/app_sub1/process/status", "zone-only-ops", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("zone_only GET process status expected 404, got %d", rec.Code)
	}
	assertNoStoreHeaders(t, rec.Header(), "404 GET process status")
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("expected application/problem+json, got %q", ct)
	}

	// Viewer POST restart -> 403 + no-store
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app_sub1/process/restart", "sub1-viewer", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST restart expected 403, got %d", rec.Code)
	}
	assertNoStoreHeaders(t, rec.Header(), "403 POST process restart")

	// Cross-scope POST restart -> 404 + no-store
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app_sub1/process/restart", "zone-only-ops", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-scope POST restart expected 404, got %d", rec.Code)
	}
	assertNoStoreHeaders(t, rec.Header(), "404 POST process restart")

	// All 7 allowlisted actions succeed with 200 + no-store; disallowed action -> 400 + no-store
	for _, act := range []string{"start", "stop", "restart", "reload", "enable", "disable", "drain"} {
		rec = doReq(mux, http.MethodPost, "/api/v1/apps/app_sub1/process/"+act, "sub1-ops", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST process/%s expected 200, got %d: %s", act, rec.Code, rec.Body.String())
		}
		assertNoStoreHeaders(t, rec.Header(), "POST process/"+act)
	}
	rec = doReq(mux, http.MethodPost, "/api/v1/apps/app_sub1/process/kill", "sub1-ops", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST process/kill expected 400, got %d", rec.Code)
	}
	assertNoStoreHeaders(t, rec.Header(), "400 POST process/kill")
}

func TestHTTPUnifiedSSELogsAndDeploymentStreams(t *testing.T) {
	mux, _, _, agent, wfStub, _ := setupHTTPTest(t)

	agent.logChunks = []*agentv1.LogChunk{
		{TimestampUnixMs: 1700000000000, Source: agentv1.LogSource_LOG_SOURCE_NGINX_ACCESS, Stream: "stdout", Line: `{"status":200}`, UnitName: "app-sub1.service"},
		{TimestampUnixMs: 1700000001000, Source: agentv1.LogSource_LOG_SOURCE_NGINX_ACCESS, Stream: "stdout", Line: `{"status":502}`, UnitName: "app-sub1.service"},
	}

	// Cross-scope logs/stream -> 404 + no-store (NOT text/event-stream)
	rec := doReq(mux, http.MethodGet, "/api/v1/apps/app_sub1/logs/stream?source=nginx_access&tail=100&follow=false", "zone-only-ops", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-scope logs/stream expected 404, got %d", rec.Code)
	}
	assertNoStoreHeaders(t, rec.Header(), "404 logs/stream")

	// Bad source / tail / follow -> 400 + no-store
	for _, q := range []string{"source=bad", "tail=-5", "follow=notbool"} {
		rec = doReq(mux, http.MethodGet, "/api/v1/apps/app_sub1/logs/stream?"+q, "sub1-viewer", nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid query %s expected 400, got %d", q, rec.Code)
		}
		assertNoStoreHeaders(t, rec.Header(), "400 logs/stream")
	}

	// All 4 log sources accepted with SSE headers + no-store
	for _, src := range []string{"journald", "nginx_access", "nginx_error", "build"} {
		rec = doReq(mux, http.MethodGet, "/api/v1/apps/app_sub1/logs/stream?source="+src+"&tail=10&follow=false", "sub1-viewer", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("logs/stream source=%s expected 200, got %d", src, rec.Code)
		}
		assertNoStoreHeaders(t, rec.Header(), "logs/stream "+src)
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
			t.Fatalf("source=%s expected text/event-stream, got %q", src, ct)
		}
		if buf := rec.Header().Get("X-Accel-Buffering"); buf != "no" {
			t.Fatalf("source=%s expected X-Accel-Buffering: no, got %q", src, buf)
		}
	}

	// Real HTTP streaming SSE test over httptest.Server for logs/stream
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid := r.Header.Get("X-Test-User")
		if uid != "" {
			r = r.WithContext(httpkit.WithPrincipal(r.Context(), httpkit.Principal{UserID: uid}))
		}
		mux.ServeHTTP(w, r)
	}))
	defer srv.Close()

	agent.waitForCancelLog = true
	logCtx, cancelLog := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelLog()
	req, err := http.NewRequestWithContext(logCtx, http.MethodGet, srv.URL+"/api/v1/apps/app_sub1/logs/stream?source=nginx_access&tail=50&follow=true", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Test-User", "sub1-viewer")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET logs/stream: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logs/stream expected 200, got %d", resp.StatusCode)
	}
	assertNoStoreHeaders(t, resp.Header, "SSE logs/stream")
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected Content-Type text/event-stream, got %q", ct)
	}
	if buf := resp.Header.Get("X-Accel-Buffering"); buf != "no" {
		t.Fatalf("expected X-Accel-Buffering: no, got %q", buf)
	}

	var logEvents []observability.LogEvent
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := scanner.Text()
		if payload, ok := strings.CutPrefix(line, "data: "); ok {
			var ev observability.LogEvent
			if err := json.Unmarshal([]byte(payload), &ev); err != nil {
				t.Fatalf("unmarshal SSE log event %q: %v", payload, err)
			}
			logEvents = append(logEvents, ev)
			if len(logEvents) == 2 {
				cancelLog()
				break
			}
		}
	}
	if len(logEvents) != 2 || logEvents[0].Line != `{"status":200}` || logEvents[1].Line != `{"status":502}` {
		t.Fatalf("unexpected SSE log events: %+v", logEvents)
	}
	agent.waitForCancelLog = false

	// Deployment SSE stream: cross-scope -> 404; authorized -> streams progress & closes at terminal state
	now := time.Now().UTC()
	wfStub.mu.Lock()
	wfStub.sequence["wf_deploy_1"] = []observability.WorkflowProgress{
		{WorkflowID: "wf_deploy_1", WorkflowType: "DEPLOY_APP", AppID: "app_sub1", Status: "RUNNING", CurrentStage: "BOOT_PROBE", Attempt: 1, UpdatedAt: now},
		{WorkflowID: "wf_deploy_1", WorkflowType: "DEPLOY_APP", AppID: "app_sub1", Status: "SUCCEEDED", CurrentStage: "POST_DEPLOY_PRUNE", Attempt: 1, UpdatedAt: now.Add(time.Second)},
	}
	wfStub.mu.Unlock()

	rec = doReq(mux, http.MethodGet, "/api/v1/deployments/wf_deploy_1/stream", "zone-only-ops", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-scope deployments/stream expected 404, got %d", rec.Code)
	}
	assertNoStoreHeaders(t, rec.Header(), "404 deployments/stream")

	wfStub.mu.Lock()
	wfStub.idx["wf_deploy_1"] = 0
	wfStub.mu.Unlock()

	depReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/api/v1/deployments/wf_deploy_1/stream", nil)
	depReq.Header.Set("X-Test-User", "sub1-viewer")
	depResp, err := http.DefaultClient.Do(depReq)
	if err != nil {
		t.Fatalf("GET deployments/stream: %v", err)
	}
	defer depResp.Body.Close()

	if depResp.StatusCode != http.StatusOK {
		t.Fatalf("deployments/stream expected 200, got %d", depResp.StatusCode)
	}
	assertNoStoreHeaders(t, depResp.Header, "SSE deployments/stream")
	if ct := depResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected Content-Type text/event-stream, got %q", ct)
	}
	if buf := depResp.Header.Get("X-Accel-Buffering"); buf != "no" {
		t.Fatalf("expected X-Accel-Buffering: no, got %q", buf)
	}

	var progEvents []observability.WorkflowProgress
	depScanner := bufio.NewScanner(depResp.Body)
	for depScanner.Scan() {
		if payload, ok := strings.CutPrefix(depScanner.Text(), "data: "); ok {
			var wp observability.WorkflowProgress
			if err := json.Unmarshal([]byte(payload), &wp); err != nil {
				t.Fatalf("unmarshal workflow progress %q: %v", payload, err)
			}
			progEvents = append(progEvents, wp)
		}
	}
	if len(progEvents) != 2 || progEvents[0].Status != "RUNNING" || progEvents[1].Status != "SUCCEEDED" {
		t.Fatalf("unexpected deployment SSE frames: %+v", progEvents)
	}
}

func TestHTTPMetricsAlertsRulesAndWizardSchemas(t *testing.T) {
	mux, svc, store, agent, _, wizardCache := setupHTTPTest(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Seed probe samples for app_sub1.
	for i, lat := range []int{25, 50, 75, 100} {
		code := 200
		if i == 3 {
			code = 500
		}
		if err := svc.RecordProbeResult(ctx, observability.ProbeResultRecord{
			ID:         "pr_h_" + string(rune('0'+i)),
			AppID:      "app_sub1",
			NodeID:     "node-1",
			ProbeType:  observability.ProbeTypeLiveness,
			Healthy:    code < 400,
			StatusCode: intPtr(code),
			LatencyMS:  lat,
			CheckedAt:  now.Add(-time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatalf("RecordProbeResult: %v", err)
		}
	}

	// Metrics summary: invalid window -> 400; cross-scope -> 404; repeat GET -> 0 DB queries!
	rec := doReq(mux, http.MethodGet, "/api/v1/apps/app_sub1/metrics/summary?window=7d", "sub1-viewer", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad window expected 400, got %d", rec.Code)
	}
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/app_sub1/metrics/summary?window=15m", "zone-only-ops", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-scope metrics summary expected 404, got %d", rec.Code)
	}

	store.summaryCalls.Store(0)
	rec1 := doReq(mux, http.MethodGet, "/api/v1/apps/app_sub1/metrics/summary?window=15m", "sub1-viewer", nil)
	rec2 := doReq(mux, http.MethodGet, "/api/v1/apps/app_sub1/metrics/summary?window=15m", "sub1-viewer", nil)
	if rec1.Code != http.StatusOK || rec2.Code != http.StatusOK {
		t.Fatalf("metrics summary expected 200/200, got %d/%d", rec1.Code, rec2.Code)
	}
	if store.summaryCalls.Load() != 1 {
		t.Fatalf("expected 0 DB queries on 2nd HTTP summary GET (total calls=%d)", store.summaryCalls.Load())
	}
	var sum observability.MetricsSummary
	if err := json.Unmarshal(rec1.Body.Bytes(), &sum); err != nil || sum.TotalSamples != 4 || sum.ErrorRate5xx != 25.0 || sum.OOMKillCount != 1 {
		t.Fatalf("unexpected metrics summary JSON: %+v err=%v", sum, err)
	}

	// Live metrics: strict no-store, bypasses cache on every request, 404 cross-scope.
	agent.metricsCalls.Store(0)
	rec = doReq(mux, http.MethodGet, "/api/v1/apps/app_sub1/metrics/live", "zone-only-ops", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-scope metrics live expected 404, got %d", rec.Code)
	}
	assertNoStoreHeaders(t, rec.Header(), "404 metrics/live")

	for range 2 {
		rec = doReq(mux, http.MethodGet, "/api/v1/apps/app_sub1/metrics/live", "sub1-viewer", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET metrics/live expected 200, got %d", rec.Code)
		}
		assertNoStoreHeaders(t, rec.Header(), "200 metrics/live")
	}
	if agent.metricsCalls.Load() != 2 {
		t.Fatalf("expected 2 live metrics calls, got %d", agent.metricsCalls.Load())
	}

	// Alert rules CRUD + 403 viewer + 404 cross-scope + active alerts no-store.
	rec = doReq(mux, http.MethodPost, "/api/v1/alert-rules", "sub1-viewer", observability.CreateAlertRuleRequest{
		AppID: strPtr("app_sub1"), Name: "No", RuleType: observability.RuleTypeOOMKill, ChannelType: observability.ChannelSlack,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST alert-rules expected 403, got %d", rec.Code)
	}

	rec = doReq(mux, http.MethodPost, "/api/v1/alert-rules", "sub1-ops", observability.CreateAlertRuleRequest{
		AppID:         strPtr("app_sub1"),
		Name:          "Sub1 OOM",
		RuleType:      observability.RuleTypeOOMKill,
		ChannelType:   observability.ChannelSlack,
		ChannelConfig: json.RawMessage(`{"webhook_url":"https://hooks.slack.com/secret"}`),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("sub1-ops POST alert-rules expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "hooks.slack.com/secret") {
		t.Fatalf("POST alert-rules response must not echo secret channel_config")
	}
	var createdRule observability.AlertRule
	if err := json.Unmarshal(rec.Body.Bytes(), &createdRule); err != nil || !createdRule.HasChannelConfig {
		t.Fatalf("unexpected created rule: %+v err=%v", createdRule, err)
	}

	// Seed active alerts for sub1 and sub2.
	_ = store.CreateAlert(ctx, observability.Alert{
		ID: "al_h_sub1", RuleID: strPtr(createdRule.ID), AppID: strPtr("app_sub1"),
		Severity: observability.SeverityCritical, Status: observability.AlertStatusActive,
		Summary: "sub1 OOM", FiredAt: now,
	})
	_ = store.CreateAlert(ctx, observability.Alert{
		ID: "al_h_sub2", AppID: strPtr("app_sub2"),
		Severity: observability.SeverityWarning, Status: observability.AlertStatusActive,
		Summary: "sub2 alert", FiredAt: now,
	})

	// GET /api/v1/alerts/active emits strict no-store and filters strictly by scope.
	rec = doReq(mux, http.MethodGet, "/api/v1/alerts/active", "sub1-viewer", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET alerts/active expected 200, got %d", rec.Code)
	}
	assertNoStoreHeaders(t, rec.Header(), "GET alerts/active")
	var sub1Alerts []observability.Alert
	if err := json.Unmarshal(rec.Body.Bytes(), &sub1Alerts); err != nil || len(sub1Alerts) != 1 || sub1Alerts[0].ID != "al_h_sub1" {
		t.Fatalf("sub1-viewer expected only [al_h_sub1], got %+v err=%v", sub1Alerts, err)
	}

	rec = doReq(mux, http.MethodGet, "/api/v1/alerts/active", "zone-only-ops", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("zone-only GET alerts/active expected 200, got %d", rec.Code)
	}
	assertNoStoreHeaders(t, rec.Header(), "zone-only GET alerts/active")
	var zoneOnlyAlerts []observability.Alert
	if err := json.Unmarshal(rec.Body.Bytes(), &zoneOnlyAlerts); err != nil || len(zoneOnlyAlerts) != 0 {
		t.Fatalf("zone-only must see 0 subzone alerts, got %+v", zoneOnlyAlerts)
	}

	// Cross-scope DELETE alert-rules/{id} -> 404; authorized -> 204.
	rec = doReq(mux, http.MethodDelete, "/api/v1/alert-rules/"+createdRule.ID, "zone-only-ops", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-scope DELETE alert-rules expected 404, got %d", rec.Code)
	}
	rec = doReq(mux, http.MethodDelete, "/api/v1/alert-rules/"+createdRule.ID, "sub1-ops", nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("sub1-ops DELETE alert-rules expected 204, got %d", rec.Code)
	}

	// GET /api/v1/wizard/schemas: L1-only cached catalog with 10 steps and all 7 runtimes.
	rec = doReq(mux, http.MethodGet, "/api/v1/wizard/schemas", "sub1-viewer", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET wizard/schemas expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	rec2 = doReq(mux, http.MethodGet, "/api/v1/wizard/schemas", "sub1-viewer", nil)
	if rec2.Code != http.StatusOK {
		t.Fatalf("2nd GET wizard/schemas expected 200, got %d", rec2.Code)
	}
	if wizardCache.LoadCount() != 1 {
		t.Fatalf("expected wizard catalog L1 cache loader called once, got %d", wizardCache.LoadCount())
	}
	var catalog struct {
		Version  string                              `json:"version"`
		Steps    []observability.WizardStepDefinition `json:"steps"`
		Runtimes []observability.RuntimeWizardSchema  `json:"runtimes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &catalog); err != nil {
		t.Fatalf("unmarshal wizard schemas: %v", err)
	}
	if len(catalog.Steps) != 10 || len(catalog.Runtimes) != 7 {
		t.Fatalf("expected 10 steps and 7 runtimes, got steps=%d runtimes=%d", len(catalog.Steps), len(catalog.Runtimes))
	}
}
