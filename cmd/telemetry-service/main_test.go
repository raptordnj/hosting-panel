package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/services/telemetry"
	"github.com/redis/go-redis/v9"
)

func startEphemeralValkey(t *testing.T, policy string, appendOnly bool) (string, *redis.Client) {
	t.Helper()

	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server is required for telemetry-service tests: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	aof := "no"
	if appendOnly {
		aof = "yes"
	}

	args := []string{
		"--bind", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"--maxmemory-policy", policy,
		"--appendonly", aof,
		"--dir", t.TempDir(),
		"--loglevel", "warning",
	}
	if !appendOnly {
		args = append(args, "--save", "")
	}

	cmd := exec.Command(bin, args...)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start valkey-server: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = client.Close() })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		pingErr := client.Ping(ctx).Err()
		cancel()
		if pingErr == nil {
			return "redis://" + addr + "/0", client
		}
		time.Sleep(25 * time.Millisecond)
	}

	t.Fatalf("valkey-server (%s) did not become ready in time", addr)
	return "", nil
}

type recordingAlertStore struct {
	mu           sync.Mutex
	delivered    []telemetry.AlertEvent
	deadLettered []recordedDLQ
}

type recordedDLQ struct {
	Entry         telemetry.DeadLetterEntry
	DLQStream     string
	OriginalMsgID string
}

func (s *recordingAlertStore) RecordDelivered(_ context.Context, event telemetry.AlertEvent, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delivered = append(s.delivered, event)
	return nil
}

func (s *recordingAlertStore) RecordDeadLetter(_ context.Context, entry telemetry.DeadLetterEntry, dlqStream, originalMsgID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deadLettered = append(s.deadLettered, recordedDLQ{
		Entry:         entry,
		DLQStream:     dlqStream,
		OriginalMsgID: originalMsgID,
	})
	return nil
}

func (s *recordingAlertStore) DeliveredCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.delivered)
}

func (s *recordingAlertStore) DeadLettered() []recordedDLQ {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]recordedDLQ, len(s.deadLettered))
	copy(out, s.deadLettered)
	return out
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}

func TestLoadConfigEnvAndFlags(t *testing.T) {
	env := map[string]string{
		"QUEUE_REDIS_URL": "redis://127.0.0.1:6380/0",
		"DATABASE_URL":    "postgres://user:pass@127.0.0.1:5432/panel",
		"WEBHOOK_URL":     "https://hooks.example.test/alerts",
		"WEBHOOK_SECRET":  "super-secret",
		"CONSUMER_ID":     "telemetry-env-1",
		"HEALTH_ADDR":     "127.0.0.1:9099",
	}
	getenv := func(k string) string { return env[k] }

	cfg, err := LoadConfig(nil, getenv)
	if err != nil {
		t.Fatalf("LoadConfig from env failed: %v", err)
	}
	if cfg.QueueRedisURL != env["QUEUE_REDIS_URL"] ||
		cfg.DatabaseURL != env["DATABASE_URL"] ||
		cfg.WebhookURL != env["WEBHOOK_URL"] ||
		cfg.WebhookSecret != env["WEBHOOK_SECRET"] ||
		cfg.ConsumerID != env["CONSUMER_ID"] ||
		cfg.HealthAddr != env["HEALTH_ADDR"] {
		t.Fatalf("unexpected env config: %+v", cfg)
	}

	// CLI flags must override environment defaults.
	cfgOverride, err := LoadConfig([]string{
		"-consumer-id", "telemetry-flag-2",
		"-health-addr", "127.0.0.1:9100",
		"-webhook-secret", "flag-secret",
	}, getenv)
	if err != nil {
		t.Fatalf("LoadConfig with flags failed: %v", err)
	}
	if cfgOverride.ConsumerID != "telemetry-flag-2" || cfgOverride.HealthAddr != "127.0.0.1:9100" || cfgOverride.WebhookSecret != "flag-secret" {
		t.Fatalf("flag overrides not applied: %+v", cfgOverride)
	}

	// Missing required QUEUE_REDIS_URL must fail.
	if _, err := LoadConfig(nil, func(k string) string {
		if k == "WEBHOOK_URL" {
			return "https://hooks.example.test/alerts"
		}
		return ""
	}); err == nil {
		t.Fatalf("expected error when QUEUE_REDIS_URL is missing")
	}

	// Missing required WEBHOOK_URL must fail.
	if _, err := LoadConfig(nil, func(k string) string {
		if k == "QUEUE_REDIS_URL" {
			return "redis://127.0.0.1:6380/0"
		}
		return ""
	}); err == nil {
		t.Fatalf("expected error when WEBHOOK_URL is missing")
	}
}

func TestServiceStartupFailsFastOnAllKeysLRUValkey(t *testing.T) {
	cacheURL, _ := startEphemeralValkey(t, "allkeys-lru", false)

	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer webhook.Close()

	cfg := DefaultServiceConfig()
	cfg.QueueRedisURL = cacheURL
	cfg.WebhookURL = webhook.URL
	cfg.HealthAddr = "127.0.0.1:0"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	svc, err := NewService(ctx, cfg, discardLogger())
	if err == nil {
		_ = svc.Close()
		t.Fatalf("expected NewService to fail fast when QUEUE_REDIS_URL points to allkeys-lru Valkey")
	}
	if !strings.Contains(err.Error(), "noeviction") || !strings.Contains(err.Error(), "allkeys-lru") {
		t.Fatalf("expected policy mismatch error mentioning noeviction and allkeys-lru, got: %v", err)
	}
}

func TestAlertConsumedAndDeliveredWithVerifiedHMACSignature(t *testing.T) {
	queueURL, client := startEphemeralValkey(t, "noeviction", true)

	const webhookSecret = "telemetry-hmac-secret-v1"

	type receivedWebhook struct {
		Body      []byte
		Signature string
		EventID   string
		DedupKey  string
	}
	receivedCh := make(chan receivedWebhook, 1)

	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		receivedCh <- receivedWebhook{
			Body:      body,
			Signature: r.Header.Get(telemetry.HeaderWebhookSignature),
			EventID:   r.Header.Get(telemetry.HeaderEventID),
			DedupKey:  r.Header.Get(telemetry.HeaderDedupKey),
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer webhook.Close()

	store := &recordingAlertStore{}
	cfg := DefaultServiceConfig()
	cfg.QueueRedisURL = queueURL
	cfg.WebhookURL = webhook.URL
	cfg.WebhookSecret = webhookSecret
	cfg.ConsumerID = "telemetry-test-consumer"
	cfg.HealthAddr = "127.0.0.1:0"
	cfg.ReadBlock = 50 * time.Millisecond
	cfg.ClaimInterval = 100 * time.Millisecond
	cfg.ClaimMinIdle = 200 * time.Millisecond
	cfg.AlertStore = store

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	svc, err := NewService(ctx, cfg, discardLogger())
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- svc.Run(ctx)
	}()

	// Verify /healthz and /readyz endpoints respond 200 with Cache-Control: no-store.
	healthClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
	}
	healthBase := "http://" + svc.HealthAddr()
	waitForCondition(t, 3*time.Second, "/readyz 200 OK", func() bool {
		resp, reqErr := healthClient.Get(healthBase + "/readyz")
		if reqErr != nil {
			return false
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK && strings.Contains(resp.Header.Get("Cache-Control"), "no-store")
	})
	healthResp, err := healthClient.Get(healthBase + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, healthResp.Body)
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %d", healthResp.StatusCode)
	}
	if !strings.Contains(healthResp.Header.Get("Cache-Control"), "no-store") {
		t.Fatalf("expected Cache-Control: no-store on /healthz, got %q", healthResp.Header.Get("Cache-Control"))
	}

	// Enqueue an alert onto panel:alerts:v1 via durable RedisStreamQueue.
	alert := telemetry.AlertEvent{
		ID:               "alert-oom-42",
		AppID:            "app-prod-1",
		NodeID:           "node-eu-1",
		Condition:        telemetry.ConditionOOMKill,
		Severity:         telemetry.SeverityCritical,
		DeduplicationKey: "app-prod-1:OOM_KILL",
		Summary:          "application app-prod-1 experienced 1 new cgroup OOM kill(s)",
		Detail:           "oom_kill_count increased from 0 to 1",
		Value:            1,
		Threshold:        1,
		FiredAt:          time.Now().UTC().Truncate(time.Millisecond),
	}
	payload, err := json.Marshal(alert)
	if err != nil {
		t.Fatalf("marshal alert: %v", err)
	}

	q := queue.NewRedisStreamQueue(client)
	if _, err := q.Enqueue(ctx, AlertsStream, payload); err != nil {
		t.Fatalf("Enqueue alert failed: %v", err)
	}

	// Verify webhook delivery and HMAC-SHA256 signature.
	select {
	case got := <-receivedCh:
		if !telemetry.VerifyHMACSHA256(webhookSecret, got.Body, got.Signature) {
			t.Fatalf("HMAC-SHA256 verification failed: sig=%q body=%s", got.Signature, string(got.Body))
		}
		if got.EventID != alert.ID {
			t.Fatalf("expected event ID header %q, got %q", alert.ID, got.EventID)
		}
		if got.DedupKey != alert.DeduplicationKey {
			t.Fatalf("expected dedup key header %q, got %q", alert.DeduplicationKey, got.DedupKey)
		}
		var decoded telemetry.AlertEvent
		if err := json.Unmarshal(got.Body, &decoded); err != nil {
			t.Fatalf("unmarshal webhook body: %v", err)
		}
		if decoded.ID != alert.ID || decoded.AppID != alert.AppID || decoded.Condition != alert.Condition {
			t.Fatalf("decoded alert mismatch: got %+v, want %+v", decoded, alert)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for webhook delivery")
	}

	// Verify message was ACKed and persisted to AlertStore.
	waitForCondition(t, 2*time.Second, "XPending count == 0 and store recorded", func() bool {
		pending, pErr := client.XPending(ctx, AlertsStream, AlertsConsumerGroup).Result()
		if pErr != nil {
			return false
		}
		return pending.Count == 0 && store.DeliveredCount() == 1
	})

	// Trigger graceful shutdown and confirm clean exit.
	cancel()
	select {
	case runErr := <-runErrCh:
		if runErr != nil {
			t.Fatalf("expected nil error on graceful shutdown, got: %v", runErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for graceful shutdown")
	}
}

func TestFailingWebhookRetriesAndRoutesExhaustedAlertToDLQ(t *testing.T) {
	queueURL, client := startEphemeralValkey(t, "noeviction", true)

	var attempts atomic.Int32
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer webhook.Close()

	store := &recordingAlertStore{}
	cfg := DefaultServiceConfig()
	cfg.QueueRedisURL = queueURL
	cfg.WebhookURL = webhook.URL
	cfg.WebhookSecret = "dlq-test-secret"
	cfg.ConsumerID = "telemetry-dlq-consumer"
	cfg.HealthAddr = "127.0.0.1:0"
	cfg.ReadBlock = 50 * time.Millisecond
	cfg.ClaimInterval = 100 * time.Millisecond
	cfg.ClaimMinIdle = 200 * time.Millisecond
	cfg.MaxAttempts = 3
	cfg.InitialBackoff = 10 * time.Millisecond
	cfg.MaxBackoff = 25 * time.Millisecond
	cfg.AlertStore = store

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	svc, err := NewService(ctx, cfg, discardLogger())
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- svc.Run(ctx)
	}()

	alert := telemetry.AlertEvent{
		ID:               "alert-crash-99",
		AppID:            "app-api-2",
		NodeID:           "node-us-1",
		Condition:        telemetry.ConditionCrashLoopBackoff,
		Severity:         telemetry.SeverityCritical,
		DeduplicationKey: "app-api-2:CRASH_LOOP_BACKOFF",
		Summary:          "application app-api-2 entered CRASH_LOOP_BACKOFF",
		FiredAt:          time.Now().UTC().Truncate(time.Millisecond),
	}
	payload, err := json.Marshal(alert)
	if err != nil {
		t.Fatalf("marshal alert: %v", err)
	}

	q := queue.NewRedisStreamQueue(client)
	origMsgID, err := q.Enqueue(ctx, AlertsStream, payload)
	if err != nil {
		t.Fatalf("Enqueue alert failed: %v", err)
	}

	// Wait until the exhausted alert appears in panel:alerts:dlq:v1 and source PEL is empty.
	waitForCondition(t, 4*time.Second, "exhausted alert routed to panel:alerts:dlq:v1", func() bool {
		entries, xErr := client.XRange(ctx, AlertsDLQStream, "-", "+").Result()
		if xErr != nil || len(entries) != 1 {
			return false
		}
		pending, pErr := client.XPending(ctx, AlertsStream, AlertsConsumerGroup).Result()
		if pErr != nil {
			return false
		}
		return pending.Count == 0
	})

	if gotAttempts := attempts.Load(); gotAttempts != 3 {
		t.Fatalf("expected 3 webhook delivery attempts before DLQ, got %d", gotAttempts)
	}

	entries, err := client.XRange(ctx, AlertsDLQStream, "-", "+").Result()
	if err != nil {
		t.Fatalf("XRange DLQ failed: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 DLQ entry, got %d", len(entries))
	}

	vals := entries[0].Values
	if vals["original_msg_id"] != origMsgID {
		t.Fatalf("expected original_msg_id=%q, got %v", origMsgID, vals["original_msg_id"])
	}
	reason, _ := vals["reason"].(string)
	if !strings.Contains(reason, "503") {
		t.Fatalf("expected DLQ reason to mention HTTP 503, got %q", reason)
	}
	rawPayload, _ := vals["payload"].(string)
	var dlqEntry telemetry.DeadLetterEntry
	if err := json.Unmarshal([]byte(rawPayload), &dlqEntry); err != nil {
		t.Fatalf("unmarshal DLQ payload as DeadLetterEntry: %v (raw=%q)", err, rawPayload)
	}
	if dlqEntry.Event.ID != alert.ID || dlqEntry.Attempts != 3 {
		t.Fatalf("unexpected DeadLetterEntry: %+v", dlqEntry)
	}

	// Verify AlertStore persistence hook also recorded the dead-lettered alert.
	dlqRecords := store.DeadLettered()
	if len(dlqRecords) != 1 || dlqRecords[0].OriginalMsgID != origMsgID || dlqRecords[0].DLQStream != AlertsDLQStream {
		t.Fatalf("unexpected AlertStore DLQ records: %+v", dlqRecords)
	}

	cancel()
	if runErr := <-runErrCh; runErr != nil {
		t.Fatalf("graceful shutdown error: %v", runErr)
	}
}

func TestOrphanedAlertRecoveredViaXAutoClaim(t *testing.T) {
	queueURL, client := startEphemeralValkey(t, "noeviction", true)
	const secret = "recovery-secret"

	q := queue.NewRedisStreamQueue(client)
	baseCtx := context.Background()
	if err := q.EnsureGroup(baseCtx, AlertsStream, AlertsConsumerGroup); err != nil {
		t.Fatalf("EnsureGroup failed: %v", err)
	}

	alert := telemetry.AlertEvent{
		ID:               "alert-orphan-7",
		AppID:            "app-worker-3",
		NodeID:           "node-ap-1",
		Condition:        telemetry.ConditionLivenessFailed,
		Severity:         telemetry.SeverityCritical,
		DeduplicationKey: "app-worker-3:LIVENESS_PROBE_FAILED",
		Summary:          "application app-worker-3 failed 3 consecutive liveness probes",
		FiredAt:          time.Now().UTC().Truncate(time.Millisecond),
	}
	payload, err := json.Marshal(alert)
	if err != nil {
		t.Fatalf("marshal alert: %v", err)
	}
	msgID, err := q.Enqueue(baseCtx, AlertsStream, payload)
	if err != nil {
		t.Fatalf("Enqueue failed: %v", err)
	}

	// Simulate crashed-worker reading the message and crashing before ACKing it.
	claimed, err := q.ReadGroup(baseCtx, AlertsStream, AlertsConsumerGroup, "crashed-worker", 10, 500*time.Millisecond)
	if err != nil || len(claimed) != 1 || claimed[0].ID != msgID {
		t.Fatalf("crashed-worker ReadGroup failed: msgs=%+v err=%v", claimed, err)
	}

	// Let the orphaned message exceed ClaimMinIdle before starting recovery-worker.
	time.Sleep(120 * time.Millisecond)

	deliveredCh := make(chan string, 1)
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !telemetry.VerifyHMACSHA256(secret, body, r.Header.Get(telemetry.HeaderWebhookSignature)) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		deliveredCh <- r.Header.Get(telemetry.HeaderEventID)
		w.WriteHeader(http.StatusOK)
	}))
	defer webhook.Close()

	cfg := DefaultServiceConfig()
	cfg.QueueRedisURL = queueURL
	cfg.WebhookURL = webhook.URL
	cfg.WebhookSecret = secret
	cfg.ConsumerID = "recovery-worker"
	cfg.HealthAddr = "127.0.0.1:0"
	cfg.ReadBlock = 50 * time.Millisecond
	cfg.ClaimInterval = 50 * time.Millisecond
	cfg.ClaimMinIdle = 50 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	svc, err := NewService(ctx, cfg, discardLogger())
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- svc.Run(ctx)
	}()

	select {
	case gotID := <-deliveredCh:
		if gotID != alert.ID {
			t.Fatalf("expected reclaimed alert ID %q, got %q", alert.ID, gotID)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for XAUTOCLAIM recovery of orphaned alert")
	}

	waitForCondition(t, 2*time.Second, "orphaned message ACKed after recovery", func() bool {
		pending, pErr := client.XPending(baseCtx, AlertsStream, AlertsConsumerGroup).Result()
		return pErr == nil && pending.Count == 0
	})

	cancel()
	if runErr := <-runErrCh; runErr != nil {
		t.Fatalf("graceful shutdown error: %v", runErr)
	}
}

func TestMalformedAlertPayloadRoutesToDLQAndAcks(t *testing.T) {
	queueURL, client := startEphemeralValkey(t, "noeviction", true)

	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer webhook.Close()

	cfg := DefaultServiceConfig()
	cfg.QueueRedisURL = queueURL
	cfg.WebhookURL = webhook.URL
	cfg.ConsumerID = "telemetry-poison-consumer"
	cfg.HealthAddr = "127.0.0.1:0"
	cfg.ReadBlock = 50 * time.Millisecond
	cfg.ClaimInterval = 100 * time.Millisecond
	cfg.ClaimMinIdle = 200 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	svc, err := NewService(ctx, cfg, discardLogger())
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- svc.Run(ctx)
	}()

	q := queue.NewRedisStreamQueue(client)
	poisonID, err := q.Enqueue(ctx, AlertsStream, []byte("{not-valid-json"))
	if err != nil {
		t.Fatalf("Enqueue poison message failed: %v", err)
	}

	waitForCondition(t, 3*time.Second, "poison message moved to DLQ and ACKed", func() bool {
		entries, xErr := client.XRange(ctx, AlertsDLQStream, "-", "+").Result()
		if xErr != nil || len(entries) != 1 {
			return false
		}
		pending, pErr := client.XPending(ctx, AlertsStream, AlertsConsumerGroup).Result()
		return pErr == nil && pending.Count == 0
	})

	entries, err := client.XRange(ctx, AlertsDLQStream, "-", "+").Result()
	if err != nil {
		t.Fatalf("XRange DLQ failed: %v", err)
	}
	if entries[0].Values["original_msg_id"] != poisonID {
		t.Fatalf("expected original_msg_id=%q, got %v", poisonID, entries[0].Values["original_msg_id"])
	}

	cancel()
	if runErr := <-runErrCh; runErr != nil && !errors.Is(runErr, context.Canceled) {
		t.Fatalf("graceful shutdown error: %v", runErr)
	}
}

func TestOpenDurableQueueClientSupportsValkeySchemeAndEnforcesPolicy(t *testing.T) {
	redisURL, _ := startEphemeralValkey(t, "noeviction", true)
	valkeyURL := strings.Replace(redisURL, "redis://", "valkey://", 1)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := OpenDurableQueueClient(ctx, valkeyURL)
	if err != nil {
		t.Fatalf("OpenDurableQueueClient(%q) failed: %v", valkeyURL, err)
	}
	_ = client.Close()
}

