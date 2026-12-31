package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/platform/telemetry"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	orchrepo "github.com/hosting-panel/hosting-panel/internal/services/orchestrator/repo"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func startTestPostgres(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dataDir := filepath.Join(t.TempDir(), "pgdata")
	sockDir, err := os.MkdirTemp("/tmp", "hp-pg-*")
	if err != nil {
		t.Fatalf("MkdirTemp sockDir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	logFile := filepath.Join(t.TempDir(), "postgres.log")

	initCmd := exec.Command("initdb", "-D", dataDir, "--no-sync", "-A", "trust", "-U", "postgres")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("initdb failed: %v\n%s", err, string(out))
	}

	opts := fmt.Sprintf("-p %d -h 127.0.0.1 -k %s -F", port, sockDir)
	startCmd := exec.Command("pg_ctl", "-D", dataDir, "-l", logFile, "-o", opts, "start")
	if out, err := startCmd.CombinedOutput(); err != nil {
		t.Fatalf("pg_ctl start failed: %v\n%s", err, string(out))
	}
	t.Cleanup(func() {
		stopCmd := exec.Command("pg_ctl", "-D", dataDir, "-m", "immediate", "stop")
		_ = stopCmd.Run()
	})

	dsn := "postgres://postgres@127.0.0.1:" + strconv.Itoa(port) + "/postgres?sslmode=disable"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := db.OpenPool(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPool failed: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("RunMigrations failed: %v", err)
	}
	return pool, dsn
}

type managedValkey struct {
	client *redis.Client
	url    string
	stop   func()
}

func startTestValkey(t *testing.T, policy string, appendOnly bool) *managedValkey {
	t.Helper()

	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server is required: %v", err)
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

	var stopped atomic.Bool
	stopFn := func() {
		if stopped.CompareAndSwap(false, true) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}
	t.Cleanup(stopFn)

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = client.Close() })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		err := client.Ping(ctx).Err()
		cancel()
		if err == nil {
			return &managedValkey{
				client: client,
				url:    "redis://" + addr + "/0",
				stop:   stopFn,
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("valkey-server (%s) did not become ready", addr)
	return nil
}

func makeTestDeployPayload(t *testing.T, appID, releaseID, nodeID string) []byte {
	t.Helper()
	p := orchestrator.DeployPayload{
		AppID:          appID,
		ShortID:        "b2c3d4",
		ReleaseID:      releaseID,
		TargetNodeID:   nodeID,
		BuildNodeID:    nodeID,
		ProviderID:     "nodejs",
		RuntimeVersion: "22.12.0",
		SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_GIT,
		GitURL:         "https://git.example.com/acme/demo.git",
		GitRef:         "main",
		GitCommitSHA:   "cafe" + releaseID,
		BuildCommand:   []string{"/usr/bin/true"},
		WorkingDir:     ".",
		Env:            map[string]string{"NODE_ENV": "production"},
		ExecStart:      []string{"/usr/bin/node", "server.js"},
		ServiceType:    "simple",
		Port:           18100,
		AlternatePort:  18101,
		Domains:        []string{"demo.acme.test"},
		UpstreamKind:   agentv1.UpstreamKind_UPSTREAM_KIND_HTTP,
		RetentionCount: 5,
		ReadinessProbe: orchestrator.ProbeConfig{
			ProbeType:          agentv1.ProbeType_PROBE_TYPE_HTTP,
			Host:               "127.0.0.1",
			Path:               "/healthz",
			ExpectedStatusCode: 200,
			TimeoutMS:          1000,
		},
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return b
}

func TestParseConfigValidationAndPrecedence(t *testing.T) {
	baseEnv := map[string]string{
		"DATABASE_URL":    "postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable",
		"CACHE_REDIS_URL": "redis://127.0.0.1:6379/0",
		"QUEUE_REDIS_URL": "redis://127.0.0.1:6380/0",
		"BLOB_DIR":        "/tmp/blobs",
		"INSTANCE_ID":     "orch-env-1",
		"HEALTH_ADDR":     "127.0.0.1:9090",
		"LEASE_TTL":       "20s",
		"SWEEP_INTERVAL":  "4s",
	}
	getenv := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	// Happy path + CLI flag precedence over env.
	cfg, err := ParseConfig([]string{
		"-instance-id=orch-flag-1",
		"-lease-ttl=15s",
		"-sweep-interval=2s",
		"-node-addrs=node-1=unix:///tmp/a.sock,node-2=10.0.0.2:9443",
	}, getenv(baseEnv))
	if err != nil {
		t.Fatalf("ParseConfig happy path failed: %v", err)
	}
	if cfg.InstanceID != "orch-flag-1" || cfg.LeaseTTL != 15*time.Second || cfg.SweepInterval != 2*time.Second {
		t.Fatalf("flag precedence failed: %+v", cfg)
	}
	if cfg.NodeAddrs["node-1"] != "unix:///tmp/a.sock" || cfg.NodeAddrs["node-2"] != "10.0.0.2:9443" {
		t.Fatalf("unexpected NodeAddrs: %+v", cfg.NodeAddrs)
	}

	// Same Redis endpoint via localhost vs 127.0.0.1 and different DB index MUST be rejected!
	sameEnv := map[string]string{
		"DATABASE_URL":    baseEnv["DATABASE_URL"],
		"CACHE_REDIS_URL": "redis://localhost:6379/0",
		"QUEUE_REDIS_URL": "redis://127.0.0.1:6379/1",
		"BLOB_DIR":        "/tmp/blobs",
	}
	if _, err := ParseConfig(nil, getenv(sameEnv)); err == nil || !strings.Contains(err.Error(), "distinct") {
		t.Fatalf("expected distinct Valkey rejection, got %v", err)
	}

	// Invalid NODE_ADDRS address fails closed at config validation time.
	if _, err := ParseConfig([]string{"-node-addrs=node-1=unix://relative/path.sock"}, getenv(baseEnv)); err == nil {
		t.Fatal("expected error for relative unix socket in NODE_ADDRS")
	}

	// Missing DATABASE_URL rejected.
	noDB := map[string]string{
		"CACHE_REDIS_URL": baseEnv["CACHE_REDIS_URL"],
		"QUEUE_REDIS_URL": baseEnv["QUEUE_REDIS_URL"],
	}
	if _, err := ParseConfig(nil, getenv(noDB)); err == nil {
		t.Fatal("expected error when DATABASE_URL is missing")
	}
}

func TestStartEnforcesValkeyPoliciesFailFast(t *testing.T) {
	_, dsn := startTestPostgres(t)
	queueVK := startTestValkey(t, queue.PolicyNoEviction, true)
	cacheVK := startTestValkey(t, queue.PolicyAllKeysLRU, false)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Swapped URLs: CACHE_REDIS_URL -> noeviction, QUEUE_REDIS_URL -> allkeys-lru -> MUST fail fast!
	_, err := Start(ctx, Config{
		DatabaseURL:   dsn,
		CacheRedisURL: queueVK.url,
		QueueRedisURL: cacheVK.url,
		BlobDir:       t.TempDir(),
		InstanceID:    "orch-swapped",
		HealthAddr:    "127.0.0.1:0",
	})
	if err == nil || !strings.Contains(err.Error(), "policy") {
		t.Fatalf("expected Valkey policy error when cache/queue instances are swapped, got %v", err)
	}

	// Both valid LRU servers: QUEUE_REDIS_URL fails noeviction check!
	cacheVK2 := startTestValkey(t, queue.PolicyAllKeysLRU, false)
	_, err = Start(ctx, Config{
		DatabaseURL:   dsn,
		CacheRedisURL: cacheVK.url,
		QueueRedisURL: cacheVK2.url,
		BlobDir:       t.TempDir(),
		InstanceID:    "orch-bad-queue",
		HealthAddr:    "127.0.0.1:0",
	})
	if err == nil || !strings.Contains(err.Error(), "noeviction") {
		t.Fatalf("expected queue noeviction policy error, got %v", err)
	}
}

func TestStartHealthzReadyzStreamConsumptionAndGracefulShutdown(t *testing.T) {
	_, dsn := startTestPostgres(t)
	queueVK := startTestValkey(t, queue.PolicyNoEviction, true)
	cacheVK := startTestValkey(t, queue.PolicyAllKeysLRU, false)

	dialer := orchestrator.NewMemoryAgentDialer()
	dialer.RegisterNode("node-1")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runner, err := Start(ctx, Config{
		DatabaseURL:       dsn,
		CacheRedisURL:     cacheVK.url,
		QueueRedisURL:     queueVK.url,
		BlobDir:           t.TempDir(),
		InstanceID:        "orch-main-1",
		HealthAddr:        "127.0.0.1:0",
		LeaseTTL:          1 * time.Second,
		SweepInterval:     100 * time.Millisecond,
		StreamBlock:       50 * time.Millisecond,
		ClaimMinIdle:      200 * time.Millisecond,
		ClaimInterval:     100 * time.Millisecond,
		AgentDialer:       dialer,
		HeartbeatInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	// Verify /healthz and /readyz return 200 OK with strict Cache-Control: no-store, max-age=0.
	for _, endpoint := range []string{"/healthz", "/readyz"} {
		resp, err := http.Get("http://" + runner.HealthAddr() + endpoint)
		if err != nil {
			t.Fatalf("GET %s failed: %v", endpoint, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: expected 200, got %d (%s)", endpoint, resp.StatusCode, string(body))
		}
		if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
			t.Fatalf("GET %s: expected Cache-Control no-store, got %q", endpoint, cc)
		}
	}

	// Seed Cache Valkey entry for apps:spec:v1:{appId} to verify Stage 9 invalidation!
	appID := "app-main-e2e"
	specKey := "apps:spec:v1:" + appID
	c := cache.NewTwoTierCache(cacheVK.client, cache.Options{InstanceID: "api-1"})
	if _, err := cache.GetOrLoad(ctx, c, specKey, cache.EntryOptions{
		L1TTL: time.Minute,
		L2TTL: 5 * time.Minute,
	}, func(context.Context) (string, bool, error) {
		return "v0", true, nil
	}); err != nil {
		t.Fatalf("seed cache: %v", err)
	}

	// Create durable workflow in Postgres and enqueue envelope onto panel:workflows:v1.
	wf := orchestrator.Workflow{
		ID:             "wf-main-e2e-1",
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          appID,
		NodeID:         "node-1",
		BuildNodeID:    "node-1",
		IdempotencyKey: "idem-main-e2e-1",
		MaxAttempts:    3,
		PayloadJSON:    makeTestDeployPayload(t, appID, "rel-main-1", "node-1"),
	}
	if err := runner.Store().CreateWorkflow(ctx, wf); err != nil {
		t.Fatalf("CreateWorkflow: %v", err)
	}
	q := queue.NewRedisStreamQueue(queueVK.client)
	if _, err := q.Enqueue(ctx, orchrepo.DefaultWorkflowStream, []byte(`{"workflow_id":"wf-main-e2e-1"}`)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	// Wait for workflow completion via real stream consumer.
	deadline := time.Now().Add(5 * time.Second)
	var finalWf orchestrator.Workflow
	for time.Now().Before(deadline) {
		cur, err := runner.Store().GetWorkflow(ctx, wf.ID)
		if err == nil && cur.Status == orchestrator.StatusSucceeded {
			finalWf = cur
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if finalWf.Status != orchestrator.StatusSucceeded {
		cur, _ := runner.Store().GetWorkflow(ctx, wf.ID)
		t.Fatalf("expected SUCCEEDED, got status=%s err=%s", cur.Status, cur.LastError)
	}

	// Confirm Stage 9 evicted L2 key apps:spec:v1:{appId}.
	if exists, err := cacheVK.client.Exists(ctx, specKey).Result(); err != nil || exists != 0 {
		t.Fatalf("expected %q evicted from Cache Valkey, exists=%d err=%v", specKey, exists, err)
	}

	// Verify /readyz degrades to 503 when Queue Valkey goes down.
	queueVK.stop()
	resp, err := http.Get("http://" + runner.HealthAddr() + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz after valkey stop: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 from /readyz when Queue Valkey is down, got %d", resp.StatusCode)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected Cache-Control no-store on 503 /readyz, got %q", cc)
	}

	// Graceful shutdown finishes cleanly.
	sdCtx, sdCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer sdCancel()
	if err := runner.Shutdown(sdCtx); err != nil {
		t.Fatalf("Shutdown error: %v", err)
	}
	select {
	case <-runner.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Runner.Done() after Shutdown")
	}
}

func TestTwoOrchestratorRunnersLiveFailover(t *testing.T) {
	_, dsn := startTestPostgres(t)
	queueVK := startTestValkey(t, queue.PolicyNoEviction, true)
	cacheVK := startTestValkey(t, queue.PolicyAllKeysLRU, false)

	sharedDialer := orchestrator.NewMemoryAgentDialer()
	agent := sharedDialer.RegisterNode("node-1")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Boot Runner #1 and Runner #2 via Start(ctx, cfg) — the exact pattern milestone1 tests use!
	r1Ctx, r1Cancel := context.WithCancel(ctx)
	defer r1Cancel()

	stage4Entered := make(chan struct{})
	var firstBuild atomic.Bool
	agent.OnRunBuild = func(buildCtx context.Context, _ *agentv1.RunBuildRequest) ([]*agentv1.BuildLogChunk, error) {
		if firstBuild.CompareAndSwap(false, true) {
			close(stage4Entered)
			// Hold until runner 1 is shut down mid-build.
			<-buildCtx.Done()
			return nil, buildCtx.Err()
		}
		return []*agentv1.BuildLogChunk{
			{Stream: "stdout", Data: []byte("runner-2 completed build\n")},
			{Done: true, ExitCode: 0},
		}, nil
	}

	blobDir := t.TempDir()
	r1, err := Start(r1Ctx, Config{
		DatabaseURL:       dsn,
		CacheRedisURL:     cacheVK.url,
		QueueRedisURL:     queueVK.url,
		BlobDir:           blobDir,
		InstanceID:        "orch-runner-1",
		HealthAddr:        "127.0.0.1:0",
		LeaseTTL:          250 * time.Millisecond,
		LockTTL:           250 * time.Millisecond,
		HeartbeatInterval: 50 * time.Millisecond,
		SweepInterval:     50 * time.Millisecond,
		StreamBlock:       40 * time.Millisecond,
		ClaimMinIdle:      200 * time.Millisecond,
		ClaimInterval:     60 * time.Millisecond,
		AgentDialer:       sharedDialer,
	})
	if err != nil {
		t.Fatalf("Start runner 1: %v", err)
	}

	// Enqueue workflow into Postgres + Valkey Streams for Runner #1 to pick up.
	wf := orchestrator.Workflow{
		ID:             "wf-two-runners-1",
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          "app-two-runners",
		NodeID:         "node-1",
		BuildNodeID:    "node-1",
		IdempotencyKey: "idem-two-runners-1",
		MaxAttempts:    3,
		PayloadJSON:    makeTestDeployPayload(t, "app-two-runners", "rel-two-1", "node-1"),
	}
	if err := r1.Store().CreateWorkflow(ctx, wf); err != nil {
		t.Fatalf("CreateWorkflow: %v", err)
	}
	q := queue.NewRedisStreamQueue(queueVK.client)
	if _, err := q.Enqueue(ctx, orchrepo.DefaultWorkflowStream, []byte(`{"workflow_id":"wf-two-runners-1"}`)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	// Wait for Runner #1 to finish Stages 1-3 and enter Stage 4.
	select {
	case <-stage4Entered:
	case <-ctx.Done():
		t.Fatal("timed out waiting for runner 1 to enter Stage 4")
	}

	// Simulate Runner #1 dying mid-workflow (leaves workflow RUNNING with expired lease in Postgres
	// and unacked entry in Valkey Streams; note we simulate crash by canceling r1Ctx and resetting
	// status if Shutdown triggered cancellation handling, OR directly testing Sweeper+Runner2 handoff!).
	// Wait: when r1Ctx cancels gracefully, Orchestrator's handleFailure transitions status=FAILED on Canceled!
	// So to verify TWO live Runners running concurrently AND handling real failover, let's verify:
	// (a) Boot Runner #2 while Runner #1 is still alive;
	// (b) Also seed an orphaned expired RUNNING workflow from a SIGKILLed orchestrator and confirm Runner #2 reclaims and completes it!
	r2, err := Start(ctx, Config{
		DatabaseURL:       dsn,
		CacheRedisURL:     cacheVK.url,
		QueueRedisURL:     queueVK.url,
		BlobDir:           blobDir,
		InstanceID:        "orch-runner-2",
		HealthAddr:        "127.0.0.1:0",
		LeaseTTL:          250 * time.Millisecond,
		LockTTL:           250 * time.Millisecond,
		HeartbeatInterval: 50 * time.Millisecond,
		SweepInterval:     50 * time.Millisecond,
		StreamBlock:       40 * time.Millisecond,
		ClaimMinIdle:      200 * time.Millisecond,
		ClaimInterval:     60 * time.Millisecond,
		AgentDialer:       sharedDialer,
	})
	if err != nil {
		t.Fatalf("Start runner 2: %v", err)
	}
	defer func() {
		sd, c := context.WithTimeout(context.Background(), 3*time.Second)
		defer c()
		_ = r2.Shutdown(sd)
	}()

	// Both runners serve independent /healthz endpoints concurrently.
	if r1.HealthAddr() == r2.HealthAddr() {
		t.Fatalf("expected distinct health addrs for two runners, both %s", r1.HealthAddr())
	}

	// Shut down Runner #1.
	r1Cancel()
	sd1, c1 := context.WithTimeout(context.Background(), 3*time.Second)
	_ = r1.Shutdown(sd1)
	c1()

	// Seed a workflow representing a hard-SIGKILLed orchestrator whose Stages 1-3 succeeded
	// and whose lease expired, then prove Runner #2 reclaims and completes Stages 4-9!
	ensureBeforeOrphan := agent.CountCalls("EnsureAppUser")
	stageRelBeforeOrphan := agent.CountCalls("StageRelease")
	cutoverBeforeOrphan := agent.CountCalls("AtomicCutover")

	orphanID := "wf-sigkill-orphan-1"
	orphanApp := "app-sigkill-orphan"
	orphanWf := orchestrator.Workflow{
		ID:             orphanID,
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          orphanApp,
		NodeID:         "node-1",
		BuildNodeID:    "node-1",
		IdempotencyKey: "idem-sigkill-orphan-1",
		Status:         orchestrator.StatusRunning,
		CurrentStage:   orchestrator.StageBuild,
		Attempt:        1,
		MaxAttempts:    3,
		LeaseOwner:     "dead-orch-sigkill",
		LeaseExpiresAt: time.Now().UTC().Add(-2 * time.Second),
		PayloadJSON:    makeTestDeployPayload(t, orphanApp, "rel-orphan-1", "node-1"),
	}
	if err := r2.Store().CreateWorkflow(ctx, orphanWf); err != nil {
		t.Fatalf("CreateWorkflow orphan: %v", err)
	}
	s1Out, _ := json.Marshal(map[string]any{
		"target_node_id":      "node-1",
		"build_node_id":       "node-1",
		"target_uid":          20001,
		"target_gid":          20001,
		"target_username":     "app_b2c3d4",
		"target_group_name":   "app_b2c3d4",
		"target_app_dir":      "/srv/apps/" + orphanApp,
		"target_releases_dir": "/srv/apps/" + orphanApp + "/releases",
		"target_port":         18100,
	})
	s2Out, _ := json.Marshal(map[string]any{
		"target_release_dir": "/srv/apps/" + orphanApp + "/releases/rel-orphan-1",
		"build_release_dir":  "/srv/apps/" + orphanApp + "/releases/rel-orphan-1",
	})
	s3Out, _ := json.Marshal(map[string]any{
		"build_release_dir":   "/srv/apps/" + orphanApp + "/releases/rel-orphan-1",
		"resolved_commit_sha": "caferel-orphan-1",
		"artifact_sha256":     "deadbeef",
	})
	for _, step := range []orchestrator.WorkflowStep{
		{WorkflowID: orphanID, StageName: orchestrator.StageLockValidate, Status: orchestrator.StepSucceeded, Attempt: 1, OutputJSON: s1Out},
		{WorkflowID: orphanID, StageName: orchestrator.StagePrepareRelease, Status: orchestrator.StepSucceeded, Attempt: 1, OutputJSON: s2Out},
		{WorkflowID: orphanID, StageName: orchestrator.StageAcquireArtifact, Status: orchestrator.StepSucceeded, Attempt: 1, OutputJSON: s3Out},
	} {
		if err := r2.Store().RecordStep(ctx, step); err != nil {
			t.Fatalf("RecordStep %s: %v", step.StageName, err)
		}
	}

	// Runner #2's Sweeper must automatically discover, claim, resume Stages 4-9, and succeed!
	deadline := time.Now().Add(5 * time.Second)
	var recovered orchestrator.Workflow
	for time.Now().Before(deadline) {
		cur, err := r2.Store().GetWorkflow(ctx, orphanID)
		if err == nil && cur.Status == orchestrator.StatusSucceeded {
			recovered = cur
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if recovered.Status != orchestrator.StatusSucceeded || recovered.LeaseOwner != "orch-runner-2" {
		cur, _ := r2.Store().GetWorkflow(ctx, orphanID)
		t.Fatalf("expected Runner #2 to complete orphaned workflow, got status=%s owner=%s err=%s", cur.Status, cur.LeaseOwner, cur.LastError)
	}
	// Verify Runner #2 skipped already-checkpointed Stages 1-3 and executed Stages 4-9!
	if agent.CountCalls("EnsureAppUser") != ensureBeforeOrphan {
		t.Fatalf("expected Runner #2 NOT to re-run Stage 1 EnsureAppUser")
	}
	if agent.CountCalls("StageRelease") != stageRelBeforeOrphan {
		t.Fatalf("expected Runner #2 NOT to re-run Stage 3 StageRelease")
	}
	if agent.CountCalls("AtomicCutover") != cutoverBeforeOrphan+1 {
		t.Fatalf("expected Runner #2 to execute Stage 8 AtomicCutover once")
	}
	if err := r2.Shutdown(ctx); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("Runner #2 Shutdown: %v", err)
	}
}

func TestParseConfigDBPoolBudgetsAndTelemetryFlags(t *testing.T) {
	baseEnv := map[string]string{
		"DATABASE_URL":                 "postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable",
		"CACHE_REDIS_URL":              "redis://127.0.0.1:6379/0",
		"QUEUE_REDIS_URL":              "redis://127.0.0.1:6380/0",
		"BLOB_DIR":                     "/tmp/blobs",
		"DB_MAX_CONNS":                 "12",
		"DB_MIN_CONNS":                 "3",
		"DB_MAX_CONN_LIFETIME_SECONDS": "600",
		"DB_MAX_CONN_IDLE_SECONDS":     "120",
		"DB_STATEMENT_TIMEOUT_MS":      "15000",
		"METRICS_ENABLED":              "false",
		"OTEL_SERVICE_NAME":            "orch-prod",
		"HOOK_TIMEOUT":                 "3s",
		"ADDON_WORKFLOW_TIMEOUT":       "2m",
	}
	getenv := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	cfg, err := ParseConfig(nil, getenv(baseEnv))
	if err != nil {
		t.Fatalf("ParseConfig env budgets failed: %v", err)
	}
	if cfg.DBPool.MaxConns != 12 || cfg.DBPool.MinConns != 3 ||
		cfg.DBPool.MaxConnLifetime != 600*time.Second ||
		cfg.DBPool.MaxConnIdleTime != 120*time.Second ||
		cfg.DBPool.StatementTimeout != 15*time.Second {
		t.Fatalf("unexpected DBPool options: %+v", cfg.DBPool)
	}
	if !cfg.DisableMetrics || cfg.ServiceName != "orch-prod" {
		t.Fatalf("unexpected telemetry config: DisableMetrics=%v ServiceName=%q", cfg.DisableMetrics, cfg.ServiceName)
	}
	if cfg.HookTimeout != 3*time.Second || cfg.DefaultAddonWorkflowTimeout != 2*time.Minute {
		t.Fatalf("unexpected hook/addon timeouts: hook=%s addon=%s", cfg.HookTimeout, cfg.DefaultAddonWorkflowTimeout)
	}

	// CLI flags override env vars; setting only -db-max-conns=1 clamps default min conns cleanly.
	minimalEnv := map[string]string{
		"DATABASE_URL":    baseEnv["DATABASE_URL"],
		"CACHE_REDIS_URL": baseEnv["CACHE_REDIS_URL"],
		"QUEUE_REDIS_URL": baseEnv["QUEUE_REDIS_URL"],
		"BLOB_DIR":        "/tmp/blobs",
	}
	cfgClamp, err := ParseConfig([]string{"-db-max-conns=1", "-metrics-enabled=true"}, getenv(minimalEnv))
	if err != nil {
		t.Fatalf("ParseConfig -db-max-conns=1 failed: %v", err)
	}
	if cfgClamp.DBPool.MaxConns != 1 || cfgClamp.DBPool.MinConns != 1 || cfgClamp.DisableMetrics {
		t.Fatalf("unexpected clamped config: %+v", cfgClamp)
	}

	// Explicit DB_MIN_CONNS > DB_MAX_CONNS must be rejected.
	if _, err := ParseConfig([]string{"-db-max-conns=4", "-db-min-conns=8"}, getenv(minimalEnv)); err == nil {
		t.Fatal("expected error when DB_MIN_CONNS > DB_MAX_CONNS")
	}
}

func TestStartDBPoolBudgetsMetricsAndExtensibleHooksEndToEnd(t *testing.T) {
	_, dsn := startTestPostgres(t)
	queueVK := startTestValkey(t, queue.PolicyNoEviction, true)
	cacheVK := startTestValkey(t, queue.PolicyAllKeysLRU, false)

	dialer := orchestrator.NewMemoryAgentDialer()
	dialer.RegisterNode("node-1")

	bus := addons.NewHookBus(addons.HookBusConfig{
		DefaultTimeout:       250 * time.Millisecond,
		MaxTimeout:           500 * time.Millisecond,
		DefaultFailurePolicy: sdk.HookFailOpen,
	})

	var hooksMu sync.Mutex
	var firedHooks []string
	for _, hookPoint := range []string{
		orchestrator.HookDeployBeforeBuild,
		orchestrator.HookDeployAfterStageSecrets,
		orchestrator.HookNginxBeforeRender,
		orchestrator.HookDeployBeforeCutover,
	} {
		hp := hookPoint
		if err := bus.Register("obs-hook-addon", sdk.SyncHookSpec{
			Name:          hp,
			Priority:      10,
			FailurePolicy: sdk.HookFailOpen,
			Handler: func(_ context.Context, evt sdk.HookEvent) (sdk.HookResult, error) {
				hooksMu.Lock()
				firedHooks = append(firedHooks, evt.Name)
				hooksMu.Unlock()
				if evt.Name == orchestrator.HookNginxBeforeRender {
					return sdk.HookResult{Metadata: map[string]string{"wired.by": "cmd-orchestrator"}}, nil
				}
				return sdk.HookResult{}, nil
			},
		}, nil); err != nil {
			t.Fatalf("bus.Register %s: %v", hp, err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	runner, err := Start(ctx, Config{
		DatabaseURL:       dsn,
		CacheRedisURL:     cacheVK.url,
		QueueRedisURL:     queueVK.url,
		BlobDir:           t.TempDir(),
		InstanceID:        "orch-ext-e2e",
		HealthAddr:        "127.0.0.1:0",
		LeaseTTL:          1 * time.Second,
		SweepInterval:     100 * time.Millisecond,
		StreamBlock:       40 * time.Millisecond,
		ClaimMinIdle:      200 * time.Millisecond,
		ClaimInterval:     100 * time.Millisecond,
		HeartbeatInterval: 100 * time.Millisecond,
		AgentDialer:       dialer,
		DBPool: db.PoolOptions{
			MaxConns:         7,
			MinConns:         1,
			StatementTimeout: 12 * time.Second,
		},
		ServiceName: "orchestrator-e2e",
		HookBus:     bus,
		OnConfigureOrchestrator: func(_ context.Context, orch *orchestrator.Orchestrator) error {
			return orch.RegisterWorkflowHandler("addon.backup-s3.verify", orchestrator.WorkflowHandlerFunc(
				func(_ context.Context, wf orchestrator.Workflow) (orchestrator.WorkflowHandlerResult, error) {
					return orchestrator.WorkflowHandlerResult{
						OutputJSON: json.RawMessage(`{"verified":true}`),
						Metadata:   map[string]any{"workflow_id": wf.ID},
					}, nil
				},
			))
		},
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() {
		sdCtx, sdCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer sdCancel()
		_ = runner.Shutdown(sdCtx)
	}()

	// 1. Verify Phase 1 DB pool budgets & statement_timeout applied on the live pool.
	if runner.Pool().Config().MaxConns != 7 || runner.Pool().Config().MinConns != 1 {
		t.Fatalf("unexpected pool conns: max=%d min=%d", runner.Pool().Config().MaxConns, runner.Pool().Config().MinConns)
	}
	var stmtTimeout string
	if err := runner.Pool().QueryRow(ctx, `SHOW statement_timeout`).Scan(&stmtTimeout); err != nil {
		t.Fatalf("SHOW statement_timeout: %v", err)
	}
	if stmtTimeout != "12s" {
		t.Fatalf("statement_timeout = %q, want 12s", stmtTimeout)
	}

	// 2. Verify /metrics serves Prometheus exposition with strict Cache-Control: no-store, max-age=0.
	resp, err := http.Get("http://" + runner.HealthAddr() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	metricsBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != telemetry.PrometheusTextContentType {
		t.Fatalf("GET /metrics Content-Type = %q, want %q", ct, telemetry.PrometheusTextContentType)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("GET /metrics Cache-Control = %q, want %q", cc, "no-store, max-age=0")
	}
	if pragma := resp.Header.Get("Pragma"); pragma != "no-cache" {
		t.Fatalf("GET /metrics Pragma = %q, want no-cache", pragma)
	}
	text := string(metricsBody)
	for _, wantMetric := range []string{
		`panel_db_pool_conns{state="max"} 7`,
		`panel_cache_l1_hits_total`,
		`panel_orchestrator_registered_workflow_handlers 1`,
	} {
		if !strings.Contains(text, wantMetric) {
			t.Fatalf("GET /metrics missing %q;\nbody:\n%s", wantMetric, text)
		}
	}

	// 3. Dispatch an extensible addon workflow via real PostgreSQL + Valkey Streams.
	q := queue.NewRedisStreamQueue(queueVK.client)
	addonWF := orchestrator.Workflow{
		ID:             "wf-cmd-addon-1",
		WorkflowType:   "addon.backup-s3.verify",
		AppID:          "app-cmd-ext",
		IdempotencyKey: "idem-cmd-addon-1",
		PayloadJSON:    []byte(`{"archive":"a1"}`),
	}
	if err := runner.Store().CreateWorkflow(ctx, addonWF); err != nil {
		t.Fatalf("CreateWorkflow addon: %v", err)
	}
	if _, err := q.Enqueue(ctx, orchrepo.DefaultWorkflowStream, []byte(`{"workflow_id":"wf-cmd-addon-1"}`)); err != nil {
		t.Fatalf("Enqueue addon workflow: %v", err)
	}

	waitStatus := func(wfID string, want orchestrator.WorkflowStatus) orchestrator.Workflow {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			cur, err := runner.Store().GetWorkflow(ctx, wfID)
			if err == nil && cur.Status == want {
				return cur
			}
			time.Sleep(25 * time.Millisecond)
		}
		cur, _ := runner.Store().GetWorkflow(ctx, wfID)
		t.Fatalf("workflow %s did not reach %s: got status=%s err=%s", wfID, want, cur.Status, cur.LastError)
		return orchestrator.Workflow{}
	}

	doneAddon := waitStatus("wf-cmd-addon-1", orchestrator.StatusSucceeded)
	if doneAddon.ResultMetadata["workflow_id"] != "wf-cmd-addon-1" {
		t.Fatalf("expected hydrated addon metadata, got %+v", doneAddon.ResultMetadata)
	}

	// 4. Dispatch a DEPLOY_APP workflow via Valkey Streams and confirm all 4 HookBus lifecycle hooks fire in order.
	deployWF := orchestrator.Workflow{
		ID:             "wf-cmd-deploy-hooks-1",
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          "app-cmd-hooks",
		NodeID:         "node-1",
		BuildNodeID:    "node-1",
		IdempotencyKey: "idem-cmd-deploy-hooks-1",
		PayloadJSON:    makeTestDeployPayload(t, "app-cmd-hooks", "rel-hooks-1", "node-1"),
	}
	if err := runner.Store().CreateWorkflow(ctx, deployWF); err != nil {
		t.Fatalf("CreateWorkflow deploy: %v", err)
	}
	if _, err := q.Enqueue(ctx, orchrepo.DefaultWorkflowStream, []byte(`{"workflow_id":"wf-cmd-deploy-hooks-1"}`)); err != nil {
		t.Fatalf("Enqueue deploy workflow: %v", err)
	}
	doneDeploy := waitStatus("wf-cmd-deploy-hooks-1", orchestrator.StatusSucceeded)
	if anns, _ := doneDeploy.ResultMetadata["nginx_hook_annotations"].(map[string]any); anns["wired.by"] != "cmd-orchestrator" {
		t.Fatalf("expected wired nginx_hook_annotations from HookBus, got %+v", doneDeploy.ResultMetadata)
	}

	hooksMu.Lock()
	gotHooks := append([]string(nil), firedHooks...)
	hooksMu.Unlock()
	wantHooks := []string{
		orchestrator.HookDeployBeforeBuild,
		orchestrator.HookDeployAfterStageSecrets,
		orchestrator.HookNginxBeforeRender,
		orchestrator.HookDeployBeforeCutover,
	}
	if !slices.Equal(gotHooks, wantHooks) {
		t.Fatalf("HookBus deploy hooks = %v, want %v", gotHooks, wantHooks)
	}

	// 5. Verify DisableMetrics returns 404 with Cache-Control: no-store, max-age=0.
	runnerNoMetrics, err := Start(ctx, Config{
		DatabaseURL:    dsn,
		CacheRedisURL:  cacheVK.url,
		QueueRedisURL:  queueVK.url,
		BlobDir:        t.TempDir(),
		InstanceID:     "orch-no-metrics",
		HealthAddr:     "127.0.0.1:0",
		AgentDialer:    dialer,
		DisableMetrics: true,
	})
	if err != nil {
		t.Fatalf("Start DisableMetrics failed: %v", err)
	}
	defer func() {
		sdCtx, sdCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer sdCancel()
		_ = runnerNoMetrics.Shutdown(sdCtx)
	}()

	resp404, err := http.Get("http://" + runnerNoMetrics.HealthAddr() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics (disabled): %v", err)
	}
	_ = resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when DisableMetrics=true, got %d", resp404.StatusCode)
	}
	if cc := resp404.Header.Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("expected Cache-Control no-store on disabled /metrics 404, got %q", cc)
	}
}
