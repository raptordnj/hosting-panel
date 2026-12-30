package observability_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/observability"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

func strPtr(s string) *string { return &s }

func mustEncryptor(t *testing.T) *crypto.Encryptor {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	return enc
}

type stubAuthorizer struct {
	scopes map[string]observability.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *stubAuthorizer) AllowedScope(_ context.Context, userID string) (observability.ScopeFilter, error) {
	return a.scopes[userID].Clone(), nil
}

func (a *stubAuthorizer) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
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

type stubAppLookup struct {
	apps map[string]observability.AppScope
}

func (l *stubAppLookup) GetAppScope(_ context.Context, appID string) (observability.AppScope, error) {
	app, ok := l.apps[appID]
	if !ok {
		return observability.AppScope{}, observability.ErrNotFound
	}
	return app.Clone(), nil
}

func (l *stubAppLookup) ListAppIDsByScope(_ context.Context, scope observability.ScopeFilter) ([]string, error) {
	var ids []string
	for _, app := range l.apps {
		if scope.Allows(app.ZoneID, app.SubzoneID) {
			ids = append(ids, app.AppID)
		}
	}
	return ids, nil
}

type stubNodeAgent struct {
	mu               sync.Mutex
	processCalls     []*agentv1.ManageProcessRequest
	processResp      *agentv1.ManageProcessResponse
	processErr       error
	metricsCalls     atomic.Int64
	metricsResp      *agentv1.GetMetricsResponse
	metricsErr       error
	logStreamReqs    []*agentv1.StreamLogsRequest
	logChunks        []*agentv1.LogChunk
	waitForCancelLog bool
}

func (a *stubNodeAgent) ManageProcess(_ context.Context, _ string, req *agentv1.ManageProcessRequest) (*agentv1.ManageProcessResponse, error) {
	a.mu.Lock()
	a.processCalls = append(a.processCalls, req)
	resp := a.processResp
	err := a.processErr
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return &agentv1.ManageProcessResponse{
			UnitName:      req.GetUnitName(),
			Status:        agentv1.ProcessStatus_PROCESS_STATUS_ACTIVE,
			ActiveState:   "active",
			SubState:      "running",
			MainPid:       4242,
			RestartCount:  1,
			UptimeSeconds: 3600,
		}, nil
	}
	return resp, nil
}

func (a *stubNodeAgent) GetMetrics(_ context.Context, _ string, _ *agentv1.GetMetricsRequest) (*agentv1.GetMetricsResponse, error) {
	a.metricsCalls.Add(1)
	if a.metricsErr != nil {
		return nil, a.metricsErr
	}
	if a.metricsResp != nil {
		return a.metricsResp, nil
	}
	return &agentv1.GetMetricsResponse{
		CpuUsageUsec:       90_000_000, // 10% over 15m (900s = 900_000_000 usec)
		CpuUserUsec:        70_000_000,
		CpuSystemUsec:      20_000_000,
		MemoryCurrentBytes: 128 * 1024 * 1024,
		MemoryMaxBytes:     256 * 1024 * 1024,
		OomKillCount:       2,
		PidsCurrent:        14,
		DiskUsageBytes:     512 * 1024 * 1024,
		ActiveState:        "active",
		SubState:           "running",
		RestartCount:       1,
		CollectedAtUnixMs:  time.Now().UTC().UnixMilli(),
	}, nil
}

func (a *stubNodeAgent) StreamLogs(ctx context.Context, _ string, req *agentv1.StreamLogsRequest, onChunk func(*agentv1.LogChunk) error) error {
	a.mu.Lock()
	a.logStreamReqs = append(a.logStreamReqs, req)
	chunks := append([]*agentv1.LogChunk(nil), a.logChunks...)
	waitCancel := a.waitForCancelLog
	a.mu.Unlock()

	for _, c := range chunks {
		if err := ctx.Err(); err != nil {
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

type stubWorkflowReader struct {
	mu       sync.Mutex
	sequence map[string][]observability.WorkflowProgress
	idx      map[string]int
}

func (r *stubWorkflowReader) GetWorkflowProgress(_ context.Context, workflowID string) (observability.WorkflowProgress, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	seq, ok := r.sequence[workflowID]
	if !ok || len(seq) == 0 {
		return observability.WorkflowProgress{}, observability.ErrNotFound
	}
	i := r.idx[workflowID]
	if i >= len(seq) {
		i = len(seq) - 1
	} else {
		r.idx[workflowID] = i + 1
	}
	return seq[i].Clone(), nil
}

type countingStore struct {
	*observability.MemoryStore
	summaryCalls atomic.Int64
}

func (s *countingStore) ComputeMetricsSummary(ctx context.Context, appID string, window observability.MetricsWindow, since time.Time) (observability.MetricsSummary, bool, error) {
	s.summaryCalls.Add(1)
	return s.MemoryStore.ComputeMetricsSummary(ctx, appID, window, since)
}

func newTestFixtures(t *testing.T) (*observability.Service, *countingStore, *stubNodeAgent, *stubWorkflowReader, *observability.MemoryMetricsCache, *observability.MemoryWizardCache) {
	t.Helper()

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

	authz := &stubAuthorizer{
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
			"no-access": {},
		},
		perms: map[string]map[string]bool{
			"admin":            fullPerms,
			"zone-cascade-ops": fullPerms,
			"zone-only-ops":    fullPerms,
			"sub1-ops":         fullPerms,
			"sub1-viewer":      viewerPerms,
			"sub2-ops":         fullPerms,
			"composed-ops":     fullPerms,
			"no-access":        {},
		},
	}

	apps := &stubAppLookup{
		apps: map[string]observability.AppScope{
			"app_zone1": {AppID: "app_zone1", ZoneID: "zone-1", NodeID: "node-1", UnitName: "app-zone1.service"},
			"app_sub1":  {AppID: "app_sub1", ZoneID: "zone-1", SubzoneID: strPtr("sub-1"), NodeID: "node-1", UnitName: "app-sub1.service"},
			"app_sub2":  {AppID: "app_sub2", ZoneID: "zone-1", SubzoneID: strPtr("sub-2"), NodeID: "node-2", UnitName: "app-sub2.service"},
			"app_zone2": {AppID: "app_zone2", ZoneID: "zone-2", NodeID: "node-2", UnitName: "app-zone2.service"},
		},
	}

	memStore := observability.NewMemoryStore()
	store := &countingStore{MemoryStore: memStore}
	agent := &stubNodeAgent{}
	wfReader := &stubWorkflowReader{
		sequence: make(map[string][]observability.WorkflowProgress),
		idx:      make(map[string]int),
	}
	metricsCache := observability.NewMemoryMetricsCache(30*time.Second, 30*time.Second)
	wizardCache := observability.NewMemoryWizardCache(5 * time.Minute)
	txRunner := observability.NewMemoryTxRunner(memStore, metricsCache)

	svc := observability.NewService(observability.Dependencies{
		Store:              store,
		Authorizer:         authz,
		AppLookup:          apps,
		Agent:              agent,
		Workflows:          wfReader,
		MetricsCache:       metricsCache,
		WizardCache:        wizardCache,
		TxRunner:           txRunner,
		Encryptor:          mustEncryptor(t),
		DeployPollInterval: 5 * time.Millisecond,
	})
	return svc, store, agent, wfReader, metricsCache, wizardCache
}

func TestProcessControlsAllowlistAndFourScopeIDOR(t *testing.T) {
	svc, _, agent, _, _, _ := newTestFixtures(t)
	ctx := context.Background()

	// Viewer in sub-1 can read live process status (apps:read), but gets 403 on lifecycle mutation.
	st, err := svc.GetProcessStatus(ctx, "sub1-viewer", "app_sub1")
	if err != nil {
		t.Fatalf("viewer GetProcessStatus: %v", err)
	}
	if st.Status != "ACTIVE" || st.MainPID != 4242 || st.UnitName != "app-sub1.service" {
		t.Fatalf("unexpected process status: %+v", st)
	}

	if _, err := svc.ControlProcess(ctx, "sub1-viewer", "app_sub1", observability.ActionRestart); !errors.Is(err, observability.ErrForbidden) {
		t.Fatalf("viewer restart expected ErrForbidden (403), got %v", err)
	}

	// Cross-scope IDOR must return ErrNotFound (404) without touching NodeAgentPort:
	// zone_only cannot touch child sub-1; sub-1 cannot touch parent zone-1 or sibling sub-2.
	crossCases := []struct {
		userID string
		appID  string
	}{
		{"zone-only-ops", "app_sub1"},
		{"sub1-ops", "app_zone1"},
		{"sub1-ops", "app_sub2"},
		{"composed-ops", "app_sub2"},
		{"no-access", "app_zone1"},
	}
	callsBefore := len(agent.processCalls)
	for _, tc := range crossCases {
		if _, err := svc.GetProcessStatus(ctx, tc.userID, tc.appID); !errors.Is(err, observability.ErrNotFound) {
			t.Fatalf("%s GetProcessStatus(%s) expected ErrNotFound, got %v", tc.userID, tc.appID, err)
		}
		if _, err := svc.ControlProcess(ctx, tc.userID, tc.appID, observability.ActionRestart); !errors.Is(err, observability.ErrNotFound) {
			t.Fatalf("%s ControlProcess(%s) expected ErrNotFound, got %v", tc.userID, tc.appID, err)
		}
	}
	if len(agent.processCalls) != callsBefore {
		t.Fatalf("cross-scope calls must not invoke NodeAgentPort (before=%d after=%d)", callsBefore, len(agent.processCalls))
	}

	// All 7 allowlisted actions succeed for authorized operator; unknown actions fail closed with ErrInvalidInput.
	allowlisted := []observability.ProcessAction{
		observability.ActionStart,
		observability.ActionStop,
		observability.ActionRestart,
		observability.ActionReload,
		observability.ActionEnable,
		observability.ActionDisable,
		observability.ActionDrain,
	}
	for _, act := range allowlisted {
		res, err := svc.ControlProcess(ctx, "sub1-ops", "app_sub1", act)
		if err != nil {
			t.Fatalf("ControlProcess(%s) failed: %v", act, err)
		}
		if res.Action != string(act) {
			t.Fatalf("expected action=%q, got %q", act, res.Action)
		}
	}
	for _, bad := range []observability.ProcessAction{"", "status", "kill", "restart;rm", "../stop"} {
		if _, err := svc.ControlProcess(ctx, "sub1-ops", "app_sub1", bad); !errors.Is(err, observability.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for action %q, got %v", bad, err)
		}
	}
}

func TestLogAndDeploymentStreamingAndIDOR(t *testing.T) {
	svc, _, agent, wfReader, _, _ := newTestFixtures(t)
	ctx := context.Background()

	agent.logChunks = []*agentv1.LogChunk{
		{TimestampUnixMs: 1700000000000, Source: agentv1.LogSource_LOG_SOURCE_JOURNALD, Stream: "stdout", Line: "booted ok", UnitName: "app-sub1.service"},
		{TimestampUnixMs: 1700000001000, Source: agentv1.LogSource_LOG_SOURCE_JOURNALD, Stream: "stderr", Line: "warn slow query", UnitName: "app-sub1.service"},
	}

	// Cross-scope log stream -> 404
	if err := svc.StreamLogs(ctx, "zone-only-ops", "app_sub1", observability.LogStreamRequest{
		Source: observability.LogSourceJournald, TailLines: 50, Follow: false,
	}, func(observability.LogEvent) error { return nil }); !errors.Is(err, observability.ErrNotFound) {
		t.Fatalf("zone_only StreamLogs(sub1) expected ErrNotFound, got %v", err)
	}

	// Invalid log source -> 400
	if err := svc.StreamLogs(ctx, "sub1-viewer", "app_sub1", observability.LogStreamRequest{
		Source: "syslog_injection", TailLines: 10,
	}, func(observability.LogEvent) error { return nil }); !errors.Is(err, observability.ErrInvalidInput) {
		t.Fatalf("invalid log source expected ErrInvalidInput, got %v", err)
	}

	// Viewer has logs:read -> streams both chunks
	var received []observability.LogEvent
	err := svc.StreamLogs(ctx, "sub1-viewer", "app_sub1", observability.LogStreamRequest{
		Source: observability.LogSourceJournald, TailLines: 100, Follow: false,
	}, func(ev observability.LogEvent) error {
		received = append(received, ev)
		return nil
	})
	if err != nil {
		t.Fatalf("StreamLogs failed: %v", err)
	}
	if len(received) != 2 || received[0].Line != "booted ok" || received[1].Line != "warn slow query" {
		t.Fatalf("unexpected log events: %+v", received)
	}

	// Deployment stream: cross-scope -> 404; authorized -> streams progress until terminal state
	now := time.Now().UTC()
	wfReader.sequence["wf_sub1"] = []observability.WorkflowProgress{
		{
			WorkflowID:   "wf_sub1",
			WorkflowType: "DEPLOY_APP",
			AppID:        "app_sub1",
			Status:       "RUNNING",
			CurrentStage: "BUILD",
			Attempt:      1,
			Steps:        []observability.WorkflowStepProgress{{StageName: "BUILD", Status: "RUNNING", Attempt: 1, StartedAt: now}},
			UpdatedAt:    now,
		},
		{
			WorkflowID:   "wf_sub1",
			WorkflowType: "DEPLOY_APP",
			AppID:        "app_sub1",
			Status:       "SUCCEEDED",
			CurrentStage: "POST_DEPLOY_PRUNE",
			Attempt:      1,
			Steps:        []observability.WorkflowStepProgress{{StageName: "BUILD", Status: "SUCCEEDED", Attempt: 1, StartedAt: now}},
			UpdatedAt:    now.Add(time.Second),
		},
	}

	if err := svc.StreamDeployment(ctx, "zone-only-ops", "wf_sub1", func(observability.WorkflowProgress) error {
		return nil
	}); !errors.Is(err, observability.ErrNotFound) {
		t.Fatalf("zone_only StreamDeployment(sub1) expected ErrNotFound, got %v", err)
	}

	// Reset sequence index after cross-scope rejection consumed snapshot 0.
	wfReader.mu.Lock()
	wfReader.idx["wf_sub1"] = 0
	wfReader.mu.Unlock()

	var stages []string
	if err := svc.StreamDeployment(ctx, "sub1-viewer", "wf_sub1", func(p observability.WorkflowProgress) error {
		stages = append(stages, p.Status+":"+p.CurrentStage)
		return nil
	}); err != nil {
		t.Fatalf("StreamDeployment failed: %v", err)
	}
	if !reflect.DeepEqual(stages, []string{"RUNNING:BUILD", "SUCCEEDED:POST_DEPLOY_PRUNE"}) {
		t.Fatalf("unexpected deployment stream sequence: %v", stages)
	}

	// Context cancellation terminates follow log stream and non-terminal deployment stream cleanly.
	agent.waitForCancelLog = true
	logCtx, cancelLog := context.WithCancel(ctx)
	var logCount int
	err = svc.StreamLogs(logCtx, "sub1-viewer", "app_sub1", observability.LogStreamRequest{
		Source: observability.LogSourceBuild, TailLines: 10, Follow: true,
	}, func(observability.LogEvent) error {
		logCount++
		if logCount == 2 {
			cancelLog()
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamLogs cancel returned error: %v", err)
	}
	agent.waitForCancelLog = false

	wfReader.mu.Lock()
	wfReader.sequence["wf_ongoing"] = []observability.WorkflowProgress{
		{WorkflowID: "wf_ongoing", WorkflowType: "DEPLOY_APP", AppID: "app_sub1", Status: "RUNNING", CurrentStage: "BUILD", Attempt: 1, UpdatedAt: now},
	}
	wfReader.idx["wf_ongoing"] = 0
	wfReader.mu.Unlock()

	depCtx, cancelDep := context.WithCancel(ctx)
	if err := svc.StreamDeployment(depCtx, "sub1-viewer", "wf_ongoing", func(observability.WorkflowProgress) error {
		cancelDep()
		return nil
	}); err != nil {
		t.Fatalf("StreamDeployment cancel returned error: %v", err)
	}
}

func TestMetricsSummaryCachingTagSeparationAndLiveNoCache(t *testing.T) {
	svc, store, agent, _, _, _ := newTestFixtures(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Record 10 probe results with deterministic latencies & 4xx/5xx mix.
	latencies := []int{10, 20, 30, 40, 50, 60, 70, 80, 90, 100}
	codes := []int{200, 200, 200, 200, 200, 200, 200, 404, 500, 503}
	for i := range latencies {
		if err := svc.RecordProbeResult(ctx, observability.ProbeResultRecord{
			ID:         "pr_" + string(rune('a'+i)),
			AppID:      "app_sub1",
			NodeID:     "node-1",
			ProbeType:  observability.ProbeTypeLiveness,
			Healthy:    codes[i] < 400,
			StatusCode: &codes[i],
			LatencyMS:  latencies[i],
			CheckedAt:  now.Add(-time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatalf("RecordProbeResult %d: %v", i, err)
		}
	}

	store.summaryCalls.Store(0)
	agent.metricsCalls.Store(0)

	// 1st call populates two-tier cache under telemetry:summary:v1:app:app_sub1:15m.
	sum1, err := svc.GetMetricsSummary(ctx, "sub1-viewer", "app_sub1", observability.Window15m)
	if err != nil {
		t.Fatalf("GetMetricsSummary 1st: %v", err)
	}
	if sum1.TotalSamples != 10 || sum1.Status4xxCount != 1 || sum1.Status5xxCount != 2 {
		t.Fatalf("unexpected sample counts: %+v", sum1)
	}
	if sum1.ErrorRate4xx != 10.0 || sum1.ErrorRate5xx != 20.0 {
		t.Fatalf("unexpected error rates: 4xx=%.2f 5xx=%.2f", sum1.ErrorRate4xx, sum1.ErrorRate5xx)
	}
	if sum1.LatencyP50MS < 50 || sum1.LatencyP95MS < 90 || sum1.LatencyP99MS < 95 {
		t.Fatalf("unexpected latency percentiles: p50=%.1f p95=%.1f p99=%.1f", sum1.LatencyP50MS, sum1.LatencyP95MS, sum1.LatencyP99MS)
	}
	if sum1.MemoryCurrentBytes != 128*1024*1024 || sum1.MemoryMaxBytes != 256*1024*1024 || sum1.OOMKillCount != 2 || sum1.DiskUsageBytes != 512*1024*1024 {
		t.Fatalf("unexpected cgroup metrics in summary: %+v", sum1)
	}
	if store.summaryCalls.Load() != 1 {
		t.Fatalf("expected 1 DB summary query on miss, got %d", store.summaryCalls.Load())
	}

	// 2nd call MUST hit cache with 0 DB queries and 0 agent calls!
	sum2, err := svc.GetMetricsSummary(ctx, "sub1-viewer", "app_sub1", observability.Window15m)
	if err != nil {
		t.Fatalf("GetMetricsSummary 2nd: %v", err)
	}
	if store.summaryCalls.Load() != 1 || agent.metricsCalls.Load() != 1 {
		t.Fatalf("steady-state cache hit must execute 0 DB & 0 agent calls (db=%d agent=%d)", store.summaryCalls.Load(), agent.metricsCalls.Load())
	}
	if sum2.TotalSamples != sum1.TotalSamples || sum2.ErrorRate5xx != sum1.ErrorRate5xx {
		t.Fatalf("cached summary mismatch: %+v vs %+v", sum2, sum1)
	}

	// Tag separation: creating an alert rule MUST NOT evict telemetry:analytics:app:app_sub1!
	rule, err := svc.CreateAlertRule(ctx, "sub1-ops", observability.CreateAlertRuleRequest{
		AppID:       strPtr("app_sub1"),
		Name:        "5xx spike",
		RuleType:    observability.RuleTypeErrorRate5xx,
		Threshold:   json.RawMessage(`{"percent":5}`),
		ChannelType: observability.ChannelSlack,
	})
	if err != nil {
		t.Fatalf("CreateAlertRule: %v", err)
	}
	if _, err := svc.GetMetricsSummary(ctx, "sub1-viewer", "app_sub1", observability.Window15m); err != nil {
		t.Fatalf("GetMetricsSummary after rule create: %v", err)
	}
	if store.summaryCalls.Load() != 1 {
		t.Fatalf("alert rule mutation must NOT flush analytics cache tag (db calls=%d)", store.summaryCalls.Load())
	}
	if err := svc.DeleteAlertRule(ctx, "sub1-ops", rule.ID); err != nil {
		t.Fatalf("DeleteAlertRule: %v", err)
	}

	// Negative caching on empty app with no agent metrics: repeat miss returns 0 DB queries!
	agent.metricsErr = errors.New("agent offline")
	store.summaryCalls.Store(0)
	if _, err := svc.GetMetricsSummary(ctx, "zone-only-ops", "app_zone1", observability.Window1h); err != nil {
		t.Fatalf("GetMetricsSummary empty app 1st: %v", err)
	}
	if _, err := svc.GetMetricsSummary(ctx, "zone-only-ops", "app_zone1", observability.Window1h); err != nil {
		t.Fatalf("GetMetricsSummary empty app 2nd: %v", err)
	}
	if store.summaryCalls.Load() != 1 {
		t.Fatalf("expected negative cache hit (1 DB query total), got %d", store.summaryCalls.Load())
	}
	agent.metricsErr = nil

	// Live metrics NEVER cache: every call hits NodeAgentPort.GetMetrics!
	agent.metricsCalls.Store(0)
	if _, err := svc.GetLiveMetrics(ctx, "sub1-viewer", "app_sub1"); err != nil {
		t.Fatalf("GetLiveMetrics 1st: %v", err)
	}
	if _, err := svc.GetLiveMetrics(ctx, "sub1-viewer", "app_sub1"); err != nil {
		t.Fatalf("GetLiveMetrics 2nd: %v", err)
	}
	if agent.metricsCalls.Load() != 2 {
		t.Fatalf("live metrics must bypass cache (expected 2 calls, got %d)", agent.metricsCalls.Load())
	}

	// Cross-scope IDOR returns 404 for both summary and live metrics.
	if _, err := svc.GetMetricsSummary(ctx, "zone-only-ops", "app_sub1", observability.Window15m); !errors.Is(err, observability.ErrNotFound) {
		t.Fatalf("cross-scope GetMetricsSummary expected ErrNotFound, got %v", err)
	}
	if _, err := svc.GetLiveMetrics(ctx, "zone-only-ops", "app_sub1"); !errors.Is(err, observability.ErrNotFound) {
		t.Fatalf("cross-scope GetLiveMetrics expected ErrNotFound, got %v", err)
	}
}

func TestAlertsAndAlertRulesFourScopeIsolationAndEncryption(t *testing.T) {
	svc, store, _, _, _, _ := newTestFixtures(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Seed rules across scopes: global, zone-1 direct, sub-1 app, sub-2 app.
	rGlobal, err := svc.CreateAlertRule(ctx, "admin", observability.CreateAlertRuleRequest{
		Name:          "Global Drift",
		RuleType:      observability.RuleTypeDriftDetected,
		ChannelType:   observability.ChannelWebhook,
		ChannelConfig: json.RawMessage(`{"url":"https://hooks.internal/alert"}`),
	})
	if err != nil {
		t.Fatalf("create global rule: %v", err)
	}
	if !rGlobal.HasChannelConfig {
		t.Fatalf("expected HasChannelConfig=true")
	}

	rZone, err := svc.CreateAlertRule(ctx, "zone-only-ops", observability.CreateAlertRuleRequest{
		ZoneID:      strPtr("zone-1"),
		Name:        "Zone1 Disk",
		RuleType:    observability.RuleTypeDiskQuota,
		ChannelType: observability.ChannelEmail,
	})
	if err != nil {
		t.Fatalf("create zone-1 rule: %v", err)
	}

	rSub1, err := svc.CreateAlertRule(ctx, "sub1-ops", observability.CreateAlertRuleRequest{
		AppID:       strPtr("app_sub1"),
		Name:        "Sub1 Crash Loop",
		RuleType:    observability.RuleTypeCrashLoop,
		ChannelType: observability.ChannelPagerDuty,
	})
	if err != nil {
		t.Fatalf("create sub1 rule: %v", err)
	}

	rSub2, err := svc.CreateAlertRule(ctx, "sub2-ops", observability.CreateAlertRuleRequest{
		AppID:       strPtr("app_sub2"),
		Name:        "Sub2 OOM",
		RuleType:    observability.RuleTypeOOMKill,
		ChannelType: observability.ChannelSlack,
	})
	if err != nil {
		t.Fatalf("create sub2 rule: %v", err)
	}

	// Verify channel config stored strictly as ciphertext, never plaintext.
	rawGlobal, err := store.GetAlertRule(ctx, rGlobal.ID)
	if err != nil {
		t.Fatalf("GetAlertRule raw: %v", err)
	}
	if len(rawGlobal.ChannelConfigCiphertext) == 0 || string(rawGlobal.ChannelConfigCiphertext) == `{"url":"https://hooks.internal/alert"}` {
		t.Fatalf("channel config must be encrypted at rest")
	}

	// Viewer in sub-1 gets 403 creating/deleting rules in sub-1; cross-scope gets 404.
	if _, err := svc.CreateAlertRule(ctx, "sub1-viewer", observability.CreateAlertRuleRequest{
		AppID: strPtr("app_sub1"), Name: "No", RuleType: observability.RuleTypeCrashLoop, ChannelType: observability.ChannelSlack,
	}); !errors.Is(err, observability.ErrForbidden) {
		t.Fatalf("viewer create rule expected ErrForbidden, got %v", err)
	}
	if err := svc.DeleteAlertRule(ctx, "sub1-viewer", rSub1.ID); !errors.Is(err, observability.ErrForbidden) {
		t.Fatalf("viewer delete rule expected ErrForbidden, got %v", err)
	}
	if err := svc.DeleteAlertRule(ctx, "zone-only-ops", rSub1.ID); !errors.Is(err, observability.ErrNotFound) {
		t.Fatalf("zone_only delete sub1 rule expected ErrNotFound, got %v", err)
	}
	if err := svc.DeleteAlertRule(ctx, "sub1-ops", rZone.ID); !errors.Is(err, observability.ErrNotFound) {
		t.Fatalf("sub1 delete parent zone rule expected ErrNotFound, got %v", err)
	}
	if err := svc.DeleteAlertRule(ctx, "sub1-ops", rGlobal.ID); !errors.Is(err, observability.ErrNotFound) {
		t.Fatalf("sub1 delete global rule expected ErrNotFound, got %v", err)
	}

	// Seed active alerts across all scopes + one resolved alert.
	alerts := []observability.Alert{
		{ID: "al_global", RuleID: strPtr(rGlobal.ID), NodeID: strPtr("node-1"), Severity: observability.SeverityCritical, Status: observability.AlertStatusActive, Summary: "global drift", FiredAt: now},
		{ID: "al_zone1", RuleID: strPtr(rZone.ID), AppID: strPtr("app_zone1"), NodeID: strPtr("node-1"), Severity: observability.SeverityWarning, Status: observability.AlertStatusActive, Summary: "zone1 disk", FiredAt: now},
		{ID: "al_sub1", RuleID: strPtr(rSub1.ID), AppID: strPtr("app_sub1"), NodeID: strPtr("node-1"), Severity: observability.SeverityCritical, Status: observability.AlertStatusActive, Summary: "sub1 crash", FiredAt: now},
		{ID: "al_sub2", RuleID: strPtr(rSub2.ID), AppID: strPtr("app_sub2"), NodeID: strPtr("node-2"), Severity: observability.SeverityCritical, Status: observability.AlertStatusActive, Summary: "sub2 oom", FiredAt: now},
		{ID: "al_resolved", RuleID: strPtr(rSub1.ID), AppID: strPtr("app_sub1"), NodeID: strPtr("node-1"), Severity: observability.SeverityInfo, Status: observability.AlertStatusResolved, Summary: "old resolved", FiredAt: now},
	}
	for _, al := range alerts {
		if err := store.CreateAlert(ctx, al); err != nil {
			t.Fatalf("CreateAlert %s: %v", al.ID, err)
		}
	}

	// Verify exact 4-scope visibility on both ListActiveAlerts and ListAlertRules:
	// - admin: 4 active alerts, 4 rules
	// - zone-cascade-ops: zone1 + sub1 + sub2 (3 alerts, 3 rules; no global!)
	// - zone-only-ops: zone1 only (1 alert, 1 rule; no sub1/sub2/global!)
	// - sub1-ops: sub1 only (1 alert, 1 rule; no zone1/sub2/global!)
	// - composed-ops (zone_only(zone-1) + subzone_only(zone-1, sub-1)): zone1 + sub1 (2 alerts, 2 rules; no sub2/global!)
	// - no-access: 0 alerts, 0 rules
	wantCounts := map[string]int{
		"admin":            4,
		"zone-cascade-ops": 3,
		"zone-only-ops":    1,
		"sub1-ops":         1,
		"composed-ops":     2,
		"no-access":        0,
	}
	for userID, want := range wantCounts {
		gotAlerts, err := svc.ListActiveAlerts(ctx, userID, "")
		if err != nil {
			t.Fatalf("ListActiveAlerts(%s): %v", userID, err)
		}
		if len(gotAlerts) != want {
			t.Fatalf("ListActiveAlerts(%s) got %d (%+v), want %d", userID, len(gotAlerts), gotAlerts, want)
		}
		gotRules, err := svc.ListAlertRules(ctx, userID, "")
		if err != nil {
			t.Fatalf("ListAlertRules(%s): %v", userID, err)
		}
		if len(gotRules) != want {
			t.Fatalf("ListAlertRules(%s) got %d (%+v), want %d", userID, len(gotRules), gotRules, want)
		}
	}
}

func TestWizardSchemasAllSevenRuntimesL1CachedAndImmutable(t *testing.T) {
	svc, _, _, _, _, wizardCache := newTestFixtures(t)
	ctx := context.Background()

	snap1, err := svc.GetWizardSchemas(ctx)
	if err != nil {
		t.Fatalf("GetWizardSchemas 1st: %v", err)
	}
	if len(snap1.Steps()) != 10 {
		t.Fatalf("expected 10 wizard steps, got %d", len(snap1.Steps()))
	}

	wantRuntimes := []string{"php", "nodejs", "python", "go", "dotnet", "static", "proxy"}
	gotMap := make(map[string]observability.RuntimeWizardSchema)
	for _, rt := range snap1.Runtimes() {
		gotMap[rt.ProviderID] = rt
	}
	for _, id := range wantRuntimes {
		rt, ok := gotMap[id]
		if !ok {
			t.Fatalf("missing runtime wizard schema for %q", id)
		}
		if len(rt.Frameworks) == 0 {
			t.Fatalf("runtime %q missing framework presets", id)
		}
		if len(rt.StepVisibility) == 0 {
			t.Fatalf("runtime %q missing step_visibility metadata", id)
		}
		if rt.DefaultProbe.Type == "" {
			t.Fatalf("runtime %q missing default probe", id)
		}
	}
	// PHP and Python MUST default to MANUAL_ONLY migration safety policy.
	if gotMap["php"].DefaultMigrationPolicy != "MANUAL_ONLY" {
		t.Fatalf("php default migration policy must be MANUAL_ONLY, got %q", gotMap["php"].DefaultMigrationPolicy)
	}
	if gotMap["python"].DefaultMigrationPolicy != "MANUAL_ONLY" {
		t.Fatalf("python default migration policy must be MANUAL_ONLY, got %q", gotMap["python"].DefaultMigrationPolicy)
	}
	// Static & Proxy require zero background process unit and hide port/process step.
	if gotMap["static"].RequiresProcessUnit || gotMap["proxy"].RequiresProcessUnit {
		t.Fatalf("static and proxy must not require a background process unit")
	}

	// Mutating returned slices MUST NOT mutate cached L1 snapshot.
	mutRuntimes := snap1.Runtimes()
	mutRuntimes[0].ProviderID = "corrupted"
	snap2, err := svc.GetWizardSchemas(ctx)
	if err != nil {
		t.Fatalf("GetWizardSchemas 2nd: %v", err)
	}
	if snap2.Runtimes()[0].ProviderID == "corrupted" {
		t.Fatalf("L1 cached wizard catalog was mutated by caller")
	}
	if wizardCache.LoadCount() != 1 {
		t.Fatalf("expected wizard catalog L1 cache loader called once, got %d", wizardCache.LoadCount())
	}
}

type stubActiveReleases struct {
	releases map[string]string
	err      error
}

func (r *stubActiveReleases) GetActiveReleaseID(_ context.Context, appID string) (string, bool, error) {
	if r.err != nil {
		return "", false, r.err
	}
	rel, ok := r.releases[appID]
	return rel, ok, nil
}

func TestProcessControlsResolveActiveReleaseUnit(t *testing.T) {
	ctx := context.Background()
	fullPerms := map[string]bool{
		observability.PermAppsRead:      true,
		observability.PermAppsLifecycle: true,
		observability.PermLogsRead:      true,
	}
	authz := &stubAuthorizer{
		scopes: map[string]observability.ScopeFilter{"admin": {All: true}},
		perms:  map[string]map[string]bool{"admin": fullPerms},
	}
	apps := &stubAppLookup{
		apps: map[string]observability.AppScope{
			"app_live":  {AppID: "app_live", ZoneID: "zone-1", NodeID: "node-1"}, // UnitName intentionally empty
			"app_plain": {AppID: "app_plain", ZoneID: "zone-1", NodeID: "node-1"},
			"app_bad":   {AppID: "app_bad", ZoneID: "zone-1", NodeID: "node-1"},
		},
	}
	activeRels := &stubActiveReleases{
		releases: map[string]string{
			"app_live": "rel_42",
			"app_bad":  "../escape",
		},
	}
	agent := &stubNodeAgent{}
	svc := observability.NewService(observability.Dependencies{
		Store:          observability.NewMemoryStore(),
		Authorizer:     authz,
		AppLookup:      apps,
		ActiveReleases: activeRels,
		Agent:          agent,
	})

	// 1. Active release exists -> targets app-<appId>-<releaseId>.service.
	st, err := svc.GetProcessStatus(ctx, "admin", "app_live")
	if err != nil {
		t.Fatalf("GetProcessStatus(app_live): %v", err)
	}
	if st.UnitName != "app-app_live-rel_42.service" {
		t.Fatalf("GetProcessStatus unit = %q, want app-app_live-rel_42.service", st.UnitName)
	}
	ctrl, err := svc.ControlProcess(ctx, "admin", "app_live", observability.ActionRestart)
	if err != nil {
		t.Fatalf("ControlProcess(app_live): %v", err)
	}
	if ctrl.UnitName != "app-app_live-rel_42.service" {
		t.Fatalf("ControlProcess unit = %q, want app-app_live-rel_42.service", ctrl.UnitName)
	}

	// 2. No active release -> falls back cleanly to app-<appId>.service.
	stPlain, err := svc.GetProcessStatus(ctx, "admin", "app_plain")
	if err != nil {
		t.Fatalf("GetProcessStatus(app_plain): %v", err)
	}
	if stPlain.UnitName != "app-app_plain.service" {
		t.Fatalf("GetProcessStatus fallback unit = %q, want app-app_plain.service", stPlain.UnitName)
	}

	// 3. Unsafe active release ID -> fails closed to fallback app-<appId>.service.
	stBad, err := svc.GetProcessStatus(ctx, "admin", "app_bad")
	if err != nil {
		t.Fatalf("GetProcessStatus(app_bad): %v", err)
	}
	if stBad.UnitName != "app-app_bad.service" {
		t.Fatalf("GetProcessStatus unsafe release fallback unit = %q, want app-app_bad.service", stBad.UnitName)
	}
}
