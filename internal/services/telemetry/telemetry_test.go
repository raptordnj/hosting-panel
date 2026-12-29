package telemetry_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/services/telemetry"
	"google.golang.org/grpc"
)

// --- Fake AgentProber & gRPC client for command probe tests ---

type fakeAgentProber struct {
	fn func(ctx context.Context, spec telemetry.ProbeSpec) (telemetry.ProbeResult, error)
}

func (f *fakeAgentProber) RunCommandProbe(ctx context.Context, spec telemetry.ProbeSpec) (telemetry.ProbeResult, error) {
	return f.fn(ctx, spec)
}

type fakeGRPCNodeClient struct {
	agentv1.NodeAgentServiceClient
	probeFn func(ctx context.Context, in *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error)
}

func (f *fakeGRPCNodeClient) RunHealthProbe(ctx context.Context, in *agentv1.RunHealthProbeRequest, _ ...grpc.CallOption) (*agentv1.RunHealthProbeResponse, error) {
	return f.probeFn(ctx, in)
}

// --- 1. Immutability & ProbeSpec Tests ---

func TestProbeSpecImmutability(t *testing.T) {
	headers := map[string]string{"X-Check": "alpha"}
	httpSpec, err := telemetry.NewHTTPProbeSpec("probe-http-1", "app-1", telemetry.ProbeKindReadiness, "http://127.0.0.1:8080/health", 200, "ok", time.Second, headers)
	if err != nil {
		t.Fatalf("NewHTTPProbeSpec: %v", err)
	}

	// Mutating original input map must not affect spec.
	headers["X-Check"] = "mutated"
	gotHeaders := httpSpec.Headers()
	if gotHeaders["X-Check"] != "alpha" {
		t.Fatalf("expected header X-Check=alpha, got %q", gotHeaders["X-Check"])
	}

	// Mutating returned map must not affect spec.
	gotHeaders["X-Check"] = "tampered"
	if httpSpec.Headers()["X-Check"] != "alpha" {
		t.Fatalf("expected immutable headers, got %q", httpSpec.Headers()["X-Check"])
	}

	cmd := []string{"/usr/bin/app-check", "--strict"}
	cmdSpec, err := telemetry.NewCommandProbeSpec("probe-cmd-1", "app-1", telemetry.ProbeKindLiveness, cmd, time.Second)
	if err != nil {
		t.Fatalf("NewCommandProbeSpec: %v", err)
	}

	// Mutating original slice must not affect spec.
	cmd[0] = "/bin/evil"
	gotCmd := cmdSpec.Command()
	if len(gotCmd) != 2 || gotCmd[0] != "/usr/bin/app-check" {
		t.Fatalf("expected immutable command, got %v", gotCmd)
	}

	// Mutating returned slice must not affect spec.
	gotCmd[1] = "--tampered"
	if cmdSpec.Command()[1] != "--strict" {
		t.Fatalf("expected immutable command copy, got %v", cmdSpec.Command())
	}
}

// --- 2. HTTP, TCP, and Command Probe Runner Tests ---

func TestHTTPProberHealthyAndDegradedStates(t *testing.T) {
	var mode atomic.Int32 // 0=healthy, 1=wrong status, 2=wrong body, 3=slow timeout
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}
		if r.Header.Get("X-Probe-Token") != "secret-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch mode.Load() {
		case 0:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"healthy"}`))
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"healthy"}`))
		case 2:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"degraded"}`))
		case 3:
			time.Sleep(250 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"healthy"}`))
		}
	}))
	defer srv.Close()

	prober := telemetry.NewProber()
	spec, err := telemetry.NewHTTPProbeSpec(
		"app-web:liveness",
		"app-web",
		telemetry.ProbeKindLiveness,
		srv.URL+"/healthz",
		http.StatusOK,
		`"status":"healthy"`,
		80*time.Millisecond,
		map[string]string{"X-Probe-Token": "secret-token"},
	)
	if err != nil {
		t.Fatalf("NewHTTPProbeSpec: %v", err)
	}

	// Healthy check
	res := prober.Run(context.Background(), spec)
	if !res.Healthy || res.StatusCode != http.StatusOK || res.ConsecutiveFailures != 0 {
		t.Fatalf("expected healthy HTTP probe, got %+v", res)
	}

	// Degraded: 503 status -> consecutive failure #1
	mode.Store(1)
	res = prober.Run(context.Background(), spec)
	if res.Healthy || res.StatusCode != http.StatusServiceUnavailable || res.ConsecutiveFailures != 1 {
		t.Fatalf("expected 503 failure #1, got %+v", res)
	}

	// Degraded: body substring mismatch -> consecutive failure #2
	mode.Store(2)
	res = prober.Run(context.Background(), spec)
	if res.Healthy || res.ConsecutiveFailures != 2 {
		t.Fatalf("expected body mismatch failure #2, got %+v", res)
	}

	// Degraded: per-probe timeout -> consecutive failure #3
	mode.Store(3)
	res = prober.Run(context.Background(), spec)
	if res.Healthy || res.ConsecutiveFailures != 3 {
		t.Fatalf("expected timeout failure #3, got %+v", res)
	}
	if prober.ConsecutiveFailures("app-web:liveness") != 3 {
		t.Fatalf("expected tracked failures=3, got %d", prober.ConsecutiveFailures("app-web:liveness"))
	}

	// Recovery -> resets consecutive failures to 0
	mode.Store(0)
	res = prober.Run(context.Background(), spec)
	if !res.Healthy || res.ConsecutiveFailures != 0 {
		t.Fatalf("expected healthy recovery resetting failures to 0, got %+v", res)
	}
}

func TestTCPProberHealthyAndDegradedStates(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	addr := ln.Addr().(*net.TCPAddr)

	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	prober := telemetry.NewProber()
	spec, err := telemetry.NewTCPProbeSpec("app-tcp:readiness", "app-tcp", telemetry.ProbeKindReadiness, "127.0.0.1", addr.Port, 200*time.Millisecond)
	if err != nil {
		t.Fatalf("NewTCPProbeSpec: %v", err)
	}

	// Healthy TCP dial
	res := prober.Run(context.Background(), spec)
	if !res.Healthy || res.ConsecutiveFailures != 0 {
		t.Fatalf("expected healthy TCP probe, got %+v", res)
	}

	// Close listener -> degraded TCP dial
	_ = ln.Close()
	<-acceptDone

	res1 := prober.Run(context.Background(), spec)
	if res1.Healthy || res1.ConsecutiveFailures != 1 {
		t.Fatalf("expected failed TCP probe #1, got %+v", res1)
	}

	res2 := prober.Run(context.Background(), spec)
	if res2.Healthy || res2.ConsecutiveFailures != 2 {
		t.Fatalf("expected failed TCP probe #2, got %+v", res2)
	}
}

func TestCommandProberDelegationAndPanicSafety(t *testing.T) {
	var called atomic.Bool
	grpcClient := &fakeGRPCNodeClient{
		probeFn: func(_ context.Context, in *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error) {
			called.Store(true)
			if in.GetProbeType() != agentv1.ProbeType_PROBE_TYPE_COMMAND {
				t.Errorf("expected PROBE_TYPE_COMMAND, got %v", in.GetProbeType())
			}
			if in.GetAppId() != "app-worker" || len(in.GetCommand()) != 2 {
				t.Errorf("unexpected request: %+v", in)
			}
			return &agentv1.RunHealthProbeResponse{
				Healthy:         true,
				StatusCode:      0,
				LatencyMs:       12,
				Message:         "worker ok",
				CheckedAtUnixMs: time.Now().UnixMilli(),
			}, nil
		},
	}

	prober := telemetry.NewProber(telemetry.WithAgentProber(telemetry.NewGRPCAgentProber(grpcClient)))
	spec, err := telemetry.NewCommandProbeSpec("app-worker:liveness", "app-worker", telemetry.ProbeKindLiveness, []string{"/usr/local/bin/check", "--ready"}, time.Second)
	if err != nil {
		t.Fatalf("NewCommandProbeSpec: %v", err)
	}

	res := prober.Run(context.Background(), spec)
	if !called.Load() || !res.Healthy || res.ConsecutiveFailures != 0 {
		t.Fatalf("expected healthy delegated command probe, got %+v", res)
	}

	// Panicking AgentProber must be recovered gracefully without crashing.
	panicProber := telemetry.NewProber(telemetry.WithAgentProber(&fakeAgentProber{
		fn: func(context.Context, telemetry.ProbeSpec) (telemetry.ProbeResult, error) {
			panic("simulated agent crash")
		},
	}))
	res = panicProber.Run(context.Background(), spec)
	if res.Healthy || res.ConsecutiveFailures != 1 || res.Err == "" {
		t.Fatalf("expected panic-recovered unhealthy probe result, got %+v", res)
	}
}

// --- 3. Deterministic Alert Rule Evaluator (All 7 Conditions + Deduplication) ---

func TestEvaluatorAllSevenAlertConditionsAndDeduplication(t *testing.T) {
	now := time.Date(2026, 12, 29, 14, 0, 0, 0, time.UTC)
	eval := telemetry.NewEvaluator(telemetry.WithEvaluatorClock(func() time.Time { return now }))

	// Healthy baseline sample -> 0 alerts
	baseline := telemetry.TelemetrySample{
		AppID:                       "app-1",
		NodeID:                      "node-1",
		ProcessState:                telemetry.ProcessStateActive,
		RestartCount:                0,
		OOMKillCount:                0,
		ConsecutiveLivenessFailures: 0,
		TLSEnabled:                  true,
		TLSDaysRemaining:            60,
		HTTP5xxRate:                 0.5,
		DiskUsagePercent:            40.0,
		DriftCount:                  0,
		CollectedAt:                 now,
	}
	if evts := eval.Evaluate(baseline); len(evts) != 0 {
		t.Fatalf("expected 0 alerts on healthy baseline, got %+v", evts)
	}

	// Sample triggering ALL 7 alert conditions at once
	degraded := telemetry.TelemetrySample{
		AppID:                       "app-1",
		NodeID:                      "node-1",
		ProcessState:                telemetry.ProcessStateCrashLoopBackoff,
		RestartCount:                6,
		OOMKillCount:                2, // delta 2 > previous 0
		ConsecutiveLivenessFailures: 3, // >= 3
		TLSEnabled:                  true,
		TLSDaysRemaining:            10,   // < 14 days (warning)
		HTTP5xxRate:                 12.5, // > 5%
		DiskUsagePercent:            91.2, // > 85%
		DriftCount:                  2,    // > 0
		CollectedAt:                 now.Add(time.Minute),
	}

	evts := eval.Evaluate(degraded)
	if len(evts) != 7 {
		t.Fatalf("expected all 7 alerts to fire, got %d: %+v", len(evts), evts)
	}

	expected := map[telemetry.AlertCondition]telemetry.AlertSeverity{
		telemetry.ConditionCrashLoopBackoff: telemetry.SeverityCritical,
		telemetry.ConditionOOMKill:          telemetry.SeverityCritical,
		telemetry.ConditionLivenessFailed:   telemetry.SeverityCritical,
		telemetry.ConditionTLSExpiry:        telemetry.SeverityWarning,
		telemetry.ConditionHTTP5xxSpike:     telemetry.SeverityWarning,
		telemetry.ConditionDiskQuota:        telemetry.SeverityWarning,
		telemetry.ConditionDriftDetected:    telemetry.SeverityWarning,
	}

	seenDedupKeys := make(map[string]bool)
	for _, evt := range evts {
		wantSev, ok := expected[evt.Condition]
		if !ok {
			t.Fatalf("unexpected alert condition: %s", evt.Condition)
		}
		if evt.Severity != wantSev {
			t.Errorf("condition %s: want severity %s, got %s", evt.Condition, wantSev, evt.Severity)
		}
		if evt.DeduplicationKey == "" {
			t.Errorf("condition %s: empty deduplication key", evt.Condition)
		}
		if seenDedupKeys[evt.DeduplicationKey] {
			t.Errorf("duplicate dedup key %q across distinct conditions", evt.DeduplicationKey)
		}
		seenDedupKeys[evt.DeduplicationKey] = true
		delete(expected, evt.Condition)
	}
	if len(expected) != 0 {
		t.Fatalf("missing expected alert conditions: %+v", expected)
	}

	// Re-evaluating identical degraded sample must deduplicate all 7 alerts -> 0 alerts
	// (OOMKillCount=2 is not > previous 2; remaining 6 are active and deduplicated).
	if dupEvts := eval.Evaluate(degraded); len(dupEvts) != 0 {
		t.Fatalf("expected 0 deduplicated alerts on repeat sample, got %d: %+v", len(dupEvts), dupEvts)
	}

	// Escalation: TLS days drops to 2 days -> escalates Warning -> Critical, AND OOM kills increments 2 -> 4
	escalated := degraded
	escalated.TLSDaysRemaining = 2
	escalated.OOMKillCount = 4
	escalatedEvts := eval.Evaluate(escalated)
	if len(escalatedEvts) != 2 {
		t.Fatalf("expected 2 alerts (OOM delta + TLS critical escalation), got %d: %+v", len(escalatedEvts), escalatedEvts)
	}
	var gotOOM, gotTLSCrit bool
	for _, e := range escalatedEvts {
		if e.Condition == telemetry.ConditionOOMKill && e.Severity == telemetry.SeverityCritical && e.Value == 2 {
			gotOOM = true
		}
		if e.Condition == telemetry.ConditionTLSExpiry && e.Severity == telemetry.SeverityCritical {
			gotTLSCrit = true
		}
	}
	if !gotOOM || !gotTLSCrit {
		t.Fatalf("expected OOM delta=2 and TLS critical escalation, got %+v", escalatedEvts)
	}

	// Recovery clears active dedup state so future incidents re-fire.
	recovered := baseline
	recovered.OOMKillCount = 4
	if recEvts := eval.Evaluate(recovered); len(recEvts) != 0 {
		t.Fatalf("expected 0 alerts on recovery, got %+v", recEvts)
	}

	retriggered := recovered
	retriggered.ProcessState = telemetry.ProcessStateCrashLoopBackoff
	retriggeredEvts := eval.Evaluate(retriggered)
	if len(retriggeredEvts) != 1 || retriggeredEvts[0].Condition != telemetry.ConditionCrashLoopBackoff {
		t.Fatalf("expected CRASH_LOOP_BACKOFF to re-fire after recovery, got %+v", retriggeredEvts)
	}
}

// --- 4. Dispatcher: Signed Webhook, Transient 503 Retry #3, Permanent 500 -> DLQ, Panic-Safe Worker ---

func TestDispatcherTransient503SucceedsOnRetry3WithHMACSignature(t *testing.T) {
	const secret = "whsec_telemetry_test_key"

	var attempts atomic.Int32
	var sigVerified atomic.Bool
	var receivedEvent telemetry.AlertEvent
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		sig := r.Header.Get(telemetry.HeaderWebhookSignature)
		if !telemetry.VerifyHMACSHA256(secret, body, sig) {
			t.Errorf("invalid HMAC signature header: %q", sig)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		sigVerified.Store(true)

		n := attempts.Add(1)
		// Fail initial attempt + retries #1 and #2 with 503; succeed on retry #3 (4th call).
		if n <= 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("transient overload"))
			return
		}

		mu.Lock()
		_ = json.Unmarshal(body, &receivedEvent)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	webhook, err := telemetry.NewWebhookSink(telemetry.WebhookConfig{
		URL:     srv.URL,
		Secret:  secret,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewWebhookSink: %v", err)
	}

	dlq := telemetry.NewMemoryDLQSink()
	var backoffs []time.Duration
	var backoffMu sync.Mutex

	disp, err := telemetry.NewDispatcher(webhook, dlq, telemetry.DispatcherConfig{
		MaxAttempts:       4, // 1 initial attempt + 3 retries
		InitialBackoff:    10 * time.Millisecond,
		MaxBackoff:        100 * time.Millisecond,
		BackoffMultiplier: 2.0,
		Workers:           1,
		QueueSize:         16,
		Sleep: func(_ context.Context, d time.Duration) error {
			backoffMu.Lock()
			backoffs = append(backoffs, d)
			backoffMu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	disp.Start(ctx)

	evt := telemetry.AlertEvent{
		ID:               "evt-retry-1",
		AppID:            "app-api",
		NodeID:           "node-1",
		Condition:        telemetry.ConditionCrashLoopBackoff,
		Severity:         telemetry.SeverityCritical,
		DeduplicationKey: "app-api:CRASH_LOOP_BACKOFF",
		Summary:          "app-api entered CRASH_LOOP_BACKOFF",
		FiredAt:          time.Now().UTC(),
	}

	if err := disp.Enqueue(ctx, evt); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	disp.Close()

	if attempts.Load() != 4 {
		t.Fatalf("expected 4 total attempts (succeeding on retry #3), got %d", attempts.Load())
	}
	if !sigVerified.Load() {
		t.Fatal("expected HMAC-SHA256 webhook signature to be verified")
	}
	if dlq.Len() != 0 {
		t.Fatalf("expected 0 DLQ entries after retry recovery, got %d", dlq.Len())
	}

	mu.Lock()
	gotID := receivedEvent.ID
	mu.Unlock()
	if gotID != evt.ID {
		t.Fatalf("expected received event ID %q, got %q", evt.ID, gotID)
	}

	backoffMu.Lock()
	gotBackoffs := append([]time.Duration(nil), backoffs...)
	backoffMu.Unlock()
	if len(gotBackoffs) != 3 {
		t.Fatalf("expected 3 exponential backoff sleeps, got %v", gotBackoffs)
	}
	if !(gotBackoffs[0] == 10*time.Millisecond && gotBackoffs[1] == 20*time.Millisecond && gotBackoffs[2] == 40*time.Millisecond) {
		t.Fatalf("expected exponential backoffs [10ms 20ms 40ms], got %v", gotBackoffs)
	}

	stats := disp.Stats()
	if stats.Delivered != 1 || stats.Retries != 3 || stats.DeadLettered != 0 {
		t.Fatalf("unexpected dispatcher stats: %+v", stats)
	}
}

func TestDispatcherPermanent500RoutesToDLQAfterMaxAttempts(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("permanent server error"))
	}))
	defer srv.Close()

	webhook, err := telemetry.NewWebhookSink(telemetry.WebhookConfig{
		URL:     srv.URL,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewWebhookSink: %v", err)
	}

	dlq := telemetry.NewMemoryDLQSink()
	disp, err := telemetry.NewDispatcher(webhook, dlq, telemetry.DispatcherConfig{
		MaxAttempts:    3,
		InitialBackoff: 5 * time.Millisecond,
		MaxBackoff:     50 * time.Millisecond,
		Workers:        2,
		QueueSize:      16,
		Sleep:          func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	disp.Start(ctx)

	evt := telemetry.AlertEvent{
		ID:               "evt-dlq-1",
		AppID:            "app-billing",
		NodeID:           "node-2",
		Condition:        telemetry.ConditionOOMKill,
		Severity:         telemetry.SeverityCritical,
		DeduplicationKey: "app-billing:OOM_KILL",
		Summary:          "OOM kill detected",
		FiredAt:          time.Now().UTC(),
	}

	if err := disp.Enqueue(ctx, evt); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	disp.Close()

	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts before DLQ, got %d", attempts.Load())
	}
	if dlq.Len() != 1 {
		t.Fatalf("expected 1 DLQ entry, got %d", dlq.Len())
	}

	entry := dlq.Entries()[0]
	if entry.Event.ID != evt.ID || entry.Attempts != 3 || entry.LastError == "" {
		t.Fatalf("unexpected DLQ entry: %+v", entry)
	}

	stats := disp.Stats()
	if stats.Delivered != 0 || stats.DeadLettered != 1 {
		t.Fatalf("unexpected dispatcher stats: %+v", stats)
	}
}

type flakyPanicSink struct {
	panicOnID string
	delivered []string
	mu        sync.Mutex
}

func (s *flakyPanicSink) Name() string { return "flaky-panic-sink" }

func (s *flakyPanicSink) Send(_ context.Context, event telemetry.AlertEvent) error {
	if event.ID == s.panicOnID {
		panic("boom in sink")
	}
	if event.ID == "err-only" {
		return errors.New("network unreachable")
	}
	s.mu.Lock()
	s.delivered = append(s.delivered, event.ID)
	s.mu.Unlock()
	return nil
}

func TestDispatcherPanicSafeWorkerContinuesProcessing(t *testing.T) {
	sink := &flakyPanicSink{panicOnID: "evt-panic"}
	dlq := telemetry.NewMemoryDLQSink()

	disp, err := telemetry.NewDispatcher(sink, dlq, telemetry.DispatcherConfig{
		MaxAttempts:    2,
		InitialBackoff: time.Millisecond,
		Workers:        1,
		QueueSize:      8,
		Sleep:          func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	disp.Start(ctx)

	if err := disp.Enqueue(ctx, telemetry.AlertEvent{ID: "evt-panic", AppID: "app-1", Condition: telemetry.ConditionDriftDetected}); err != nil {
		t.Fatalf("Enqueue panic event: %v", err)
	}
	if err := disp.Enqueue(ctx, telemetry.AlertEvent{ID: "evt-after-panic", AppID: "app-1", Condition: telemetry.ConditionDiskQuota}); err != nil {
		t.Fatalf("Enqueue healthy event: %v", err)
	}
	disp.Close()

	// Panicking alert must be routed to DLQ while the worker survives and delivers the next alert.
	if dlq.Len() != 1 || dlq.Entries()[0].Event.ID != "evt-panic" {
		t.Fatalf("expected panicked event in DLQ, got %+v", dlq.Entries())
	}

	sink.mu.Lock()
	delivered := append([]string(nil), sink.delivered...)
	sink.mu.Unlock()
	if len(delivered) != 1 || delivered[0] != "evt-after-panic" {
		t.Fatalf("expected subsequent event delivered after panic, got %v", delivered)
	}

	stats := disp.Stats()
	if stats.PanicsRecovered == 0 || stats.Delivered != 1 || stats.DeadLettered != 1 {
		t.Fatalf("unexpected stats after panic recovery: %+v", stats)
	}

	if err := disp.Enqueue(ctx, telemetry.AlertEvent{ID: "after-close"}); !errors.Is(err, telemetry.ErrDispatcherClosed) {
		t.Fatalf("expected ErrDispatcherClosed after Close, got %v", err)
	}
}

func TestDispatcherNetworkErrorAndTimeoutRouteToDLQ(t *testing.T) {
	// Slow server that exceeds webhook timeout.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(300 * time.Millisecond):
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	webhook, err := telemetry.NewWebhookSink(telemetry.WebhookConfig{
		URL:     srv.URL,
		Timeout: 30 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWebhookSink: %v", err)
	}

	dlq := telemetry.NewMemoryDLQSink()
	disp, err := telemetry.NewDispatcher(webhook, dlq, telemetry.DispatcherConfig{
		MaxAttempts:    2,
		InitialBackoff: time.Millisecond,
		Sleep:          func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}

	err = disp.Dispatch(context.Background(), telemetry.AlertEvent{
		ID:               "evt-timeout",
		AppID:            "app-slow",
		Condition:        telemetry.ConditionHTTP5xxSpike,
		Severity:         telemetry.SeverityWarning,
		DeduplicationKey: "app-slow:HTTP_5XX_SPIKE",
		FiredAt:          time.Now().UTC(),
	})
	if err == nil {
		t.Fatal("expected timeout delivery error, got nil")
	}
	if dlq.Len() != 1 || dlq.Entries()[0].Attempts != 2 {
		t.Fatalf("expected 1 DLQ entry with 2 attempts, got %+v", dlq.Entries())
	}
}

func TestEvaluatorTLSDisabledZeroValueAndOOMCounterResetAndDedupWindow(t *testing.T) {
	now := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	eval := telemetry.NewEvaluator(
		telemetry.WithEvaluatorClock(func() time.Time { return now }),
		telemetry.WithDedupWindow(10*time.Minute),
	)

	// Zero-value TLS (TLSEnabled=false, TLSDaysRemaining=0) must NOT fire TLS expiry alert.
	s := telemetry.TelemetrySample{
		AppID:        "app-plain-http",
		ProcessState: telemetry.ProcessStateActive,
		CollectedAt:  now,
	}
	if evts := eval.Evaluate(s); len(evts) != 0 {
		t.Fatalf("expected 0 alerts when TLS is disabled, got %+v", evts)
	}

	// OOM kill -> counter resets to 0 on reboot -> new OOM kill fires again.
	s.OOMKillCount = 3
	if evts := eval.Evaluate(s); len(evts) != 1 || evts[0].Condition != telemetry.ConditionOOMKill {
		t.Fatalf("expected initial OOM alert, got %+v", evts)
	}
	s.OOMKillCount = 0
	if evts := eval.Evaluate(s); len(evts) != 0 {
		t.Fatalf("expected 0 alerts on counter reset, got %+v", evts)
	}
	s.OOMKillCount = 1
	if evts := eval.Evaluate(s); len(evts) != 1 || evts[0].Value != 1 {
		t.Fatalf("expected OOM alert with delta 1 after reset, got %+v", evts)
	}

	// DedupWindow allows re-emission once cooldown elapses.
	s.OOMKillCount = 1
	s.DiskUsagePercent = 90.0
	if evts := eval.Evaluate(s); len(evts) != 1 || evts[0].Condition != telemetry.ConditionDiskQuota {
		t.Fatalf("expected disk quota alert, got %+v", evts)
	}
	s.CollectedAt = now.Add(5 * time.Minute)
	if evts := eval.Evaluate(s); len(evts) != 0 {
		t.Fatalf("expected suppressed alert within dedup window, got %+v", evts)
	}
	s.CollectedAt = now.Add(11 * time.Minute)
	if evts := eval.Evaluate(s); len(evts) != 1 || evts[0].Condition != telemetry.ConditionDiskQuota {
		t.Fatalf("expected re-emitted alert after dedup window elapsed, got %+v", evts)
	}
}

func TestTelemetryConcurrentRaceSafety(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready"))
	}))
	defer srv.Close()

	prober := telemetry.NewProber()
	eval := telemetry.NewEvaluator()
	spec, err := telemetry.NewHTTPProbeSpec("concurrent-probe", "app-race", telemetry.ProbeKindLiveness, srv.URL, http.StatusOK, "ready", time.Second, nil)
	if err != nil {
		t.Fatalf("NewHTTPProbeSpec: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				res := prober.Run(context.Background(), spec)
				_ = eval.Evaluate(telemetry.TelemetrySample{
					AppID:                       "app-race",
					ProcessState:                telemetry.ProcessStateActive,
					ConsecutiveLivenessFailures: res.ConsecutiveFailures,
					DiskUsagePercent:            float64(50 + idx),
					CollectedAt:                 time.Now().UTC(),
				})
			}
		}(i)
	}
	wg.Wait()
}
