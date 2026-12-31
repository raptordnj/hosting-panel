package repo_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/platform/storage"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator/repo"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func startEphemeralPostgres(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required for real PostgreSQL 18 tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for real PostgreSQL 18 tests: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dataDir := filepath.Join(t.TempDir(), "pgdata")
	sockDir := t.TempDir()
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

func startEphemeralValkey(t *testing.T, policy string, appendOnly bool) (*redis.Client, string) {
	t.Helper()

	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server is required for real Valkey tests: %v", err)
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
		err := client.Ping(ctx).Err()
		cancel()
		if err == nil {
			return client, "redis://" + addr + "/0"
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("valkey-server (%s) did not become ready in time", addr)
	return nil, ""
}

func makeDeployPayloadJSON(t *testing.T, appID, releaseID, nodeID string) []byte {
	t.Helper()
	p := orchestrator.DeployPayload{
		AppID:          appID,
		ShortID:        "a1b2c3",
		ReleaseID:      releaseID,
		TargetNodeID:   nodeID,
		BuildNodeID:    nodeID,
		ProviderID:     "nodejs",
		RuntimeVersion: "22.12.0",
		SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_GIT,
		GitURL:         "https://git.example.com/acme/web.git",
		GitRef:         "main",
		GitCommitSHA:   "deadbeef" + releaseID,
		BuildCommand:   []string{"/opt/runtimes/node/22.12.0/bin/npm", "run", "build"},
		WorkingDir:     ".",
		Env: map[string]string{
			"NODE_ENV":   "production",
			"API_SECRET": "super-secret-" + releaseID,
		},
		ExecStart:       []string{"/opt/runtimes/node/22.12.0/bin/node", "dist/server.js"},
		ServiceType:     "simple",
		Port:            18080,
		AlternatePort:   18081,
		Domains:         []string{"app.acme.test"},
		UpstreamKind:    agentv1.UpstreamKind_UPSTREAM_KIND_HTTP,
		DrainTimeoutSec: 5,
		RetentionCount:  5,
		CgroupLimits: orchestrator.CgroupConfig{
			CPUQuotaPercent: 100,
			MemoryHighMB:    450,
			MemoryMaxMB:     512,
			TasksMax:        128,
			OOMPolicy:       "kill",
		},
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
		t.Fatalf("marshal deploy payload: %v", err)
	}
	return b
}

func TestPostgresWorkflowStoreLifecycleAndIdempotency(t *testing.T) {
	pool, _ := startEphemeralPostgres(t)
	store, err := repo.NewPostgresWorkflowStore(pool)
	if err != nil {
		t.Fatalf("NewPostgresWorkflowStore: %v", err)
	}
	ctx := context.Background()

	baseTime := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

	wf1 := orchestrator.Workflow{
		ID:             "wf-life-1",
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          "app-life",
		NodeID:         "node-1",
		BuildNodeID:    "node-build-1",
		IdempotencyKey: "idem-life-1",
		MaxAttempts:    4,
		PayloadJSON:    []byte(`{"app_id":"app-life"}`),
		CreatedAt:      baseTime,
	}
	if err := store.CreateWorkflow(ctx, wf1); err != nil {
		t.Fatalf("CreateWorkflow wf1: %v", err)
	}

	// Duplicate idempotency key must fail with ErrDuplicateIdempotencyKey.
	wfDupIdem := wf1
	wfDupIdem.ID = "wf-life-dup-idem"
	if err := store.CreateWorkflow(ctx, wfDupIdem); !errors.Is(err, orchestrator.ErrDuplicateIdempotencyKey) {
		t.Fatalf("expected ErrDuplicateIdempotencyKey, got %v", err)
	}

	// Duplicate ID must fail with ErrValidation.
	wfDupID := wf1
	wfDupID.IdempotencyKey = "idem-other"
	if err := store.CreateWorkflow(ctx, wfDupID); !errors.Is(err, orchestrator.ErrValidation) {
		t.Fatalf("expected ErrValidation on duplicate ID, got %v", err)
	}

	// Multiple workflows with empty IdempotencyKey must NOT collide on UNIQUE constraint.
	for i := 2; i <= 3; i++ {
		wf := orchestrator.Workflow{
			ID:           fmt.Sprintf("wf-life-%d", i),
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        "app-life",
			NodeID:       "node-1",
			PayloadJSON:  []byte(`{}`),
			CreatedAt:    baseTime.Add(time.Duration(i) * time.Second),
		}
		if err := store.CreateWorkflow(ctx, wf); err != nil {
			t.Fatalf("CreateWorkflow empty idem %d: %v", i, err)
		}
	}

	got, err := store.GetWorkflow(ctx, "wf-life-1")
	if err != nil {
		t.Fatalf("GetWorkflow: %v", err)
	}
	if got.Status != orchestrator.StatusPending || got.IdempotencyKey != "idem-life-1" || got.BuildNodeID != "node-build-1" || got.MaxAttempts != 4 {
		t.Fatalf("unexpected GetWorkflow result: %+v", got)
	}

	gotEmptyIdem, err := store.GetWorkflow(ctx, "wf-life-2")
	if err != nil {
		t.Fatalf("GetWorkflow wf-life-2: %v", err)
	}
	if gotEmptyIdem.IdempotencyKey != "" {
		t.Fatalf("expected empty IdempotencyKey round-trip, got %q", gotEmptyIdem.IdempotencyKey)
	}

	if _, err := store.GetWorkflow(ctx, "non-existent"); !errors.Is(err, orchestrator.ErrWorkflowNotFound) {
		t.Fatalf("expected ErrWorkflowNotFound, got %v", err)
	}

	byApp, err := store.ListWorkflowsByApp(ctx, "app-life")
	if err != nil {
		t.Fatalf("ListWorkflowsByApp: %v", err)
	}
	if len(byApp) != 3 || byApp[0].ID != "wf-life-1" || byApp[2].ID != "wf-life-3" {
		t.Fatalf("unexpected ListWorkflowsByApp: %+v", byApp)
	}

	pending, err := store.FindPendingWorkflows(ctx, 2)
	if err != nil {
		t.Fatalf("FindPendingWorkflows: %v", err)
	}
	if len(pending) != 2 || pending[0].ID != "wf-life-1" || pending[1].ID != "wf-life-2" {
		t.Fatalf("unexpected FindPendingWorkflows(2): %+v", pending)
	}
}

func TestPostgresFencedLeasePreventsSplitBrain(t *testing.T) {
	pool, _ := startEphemeralPostgres(t)
	store, err := repo.NewPostgresWorkflowStore(pool)
	if err != nil {
		t.Fatalf("NewPostgresWorkflowStore: %v", err)
	}
	ctx := context.Background()

	t0 := time.Date(2026, 12, 29, 13, 0, 0, 0, time.UTC)
	wf := orchestrator.Workflow{
		ID:           "wf-fence-1",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        "app-fence",
		NodeID:       "node-1",
		MaxAttempts:  5,
		PayloadJSON:  []byte(`{}`),
		CreatedAt:    t0,
	}
	if err := store.CreateWorkflow(ctx, wf); err != nil {
		t.Fatalf("CreateWorkflow: %v", err)
	}

	// 1. orch-1 claims the pending workflow.
	claimed1, ok, err := store.ClaimLease(ctx, wf.ID, "orch-1", 30*time.Second, t0)
	if err != nil || !ok {
		t.Fatalf("orch-1 ClaimLease failed: ok=%v err=%v", ok, err)
	}
	if claimed1.Status != orchestrator.StatusRunning || claimed1.LeaseOwner != "orch-1" || claimed1.Attempt != 1 {
		t.Fatalf("unexpected claimed1: %+v", claimed1)
	}

	// 2. While lease is valid (t0 + 10s), orch-2 MUST be rejected from claiming, renewing, or mutating state!
	t10 := t0.Add(10 * time.Second)
	if _, ok2, err := store.ClaimLease(ctx, wf.ID, "orch-2", 30*time.Second, t10); !errors.Is(err, orchestrator.ErrLeaseConflict) || ok2 {
		t.Fatalf("expected ErrLeaseConflict on split-brain ClaimLease, got ok=%v err=%v", ok2, err)
	}
	if err := store.RenewLease(ctx, wf.ID, "orch-2", 30*time.Second, t10); !errors.Is(err, orchestrator.ErrLeaseConflict) {
		t.Fatalf("expected ErrLeaseConflict on split-brain RenewLease, got %v", err)
	}
	if err := store.UpdateWorkflowState(ctx, wf.ID, "orch-2", orchestrator.StatusRunning, orchestrator.StageBuild, 1, "", t10); !errors.Is(err, orchestrator.ErrLeaseConflict) {
		t.Fatalf("expected ErrLeaseConflict on split-brain UpdateWorkflowState, got %v", err)
	}

	// Valid owner orch-1 can renew lease and update state cleanly.
	if err := store.RenewLease(ctx, wf.ID, "orch-1", 30*time.Second, t10); err != nil {
		t.Fatalf("orch-1 RenewLease failed: %v", err)
	}
	if err := store.UpdateWorkflowState(ctx, wf.ID, "orch-1", orchestrator.StatusRunning, orchestrator.StageAcquireArtifact, 1, "", t10); err != nil {
		t.Fatalf("orch-1 UpdateWorkflowState failed: %v", err)
	}

	// Before renewed expiry (t0 + 39s), FindExpiredLeases must return 0.
	expiredBefore, err := store.FindExpiredLeases(ctx, t0.Add(39*time.Second), 10)
	if err != nil {
		t.Fatalf("FindExpiredLeases before expiry: %v", err)
	}
	if len(expiredBefore) != 0 {
		t.Fatalf("expected 0 expired leases while valid, got %d", len(expiredBefore))
	}

	// 3. After renewed expiry (t0 + 41s), FindExpiredLeases finds wf-fence-1.
	t41 := t0.Add(41 * time.Second)
	expiredAfter, err := store.FindExpiredLeases(ctx, t41, 10)
	if err != nil {
		t.Fatalf("FindExpiredLeases after expiry: %v", err)
	}
	if len(expiredAfter) != 1 || expiredAfter[0].ID != wf.ID {
		t.Fatalf("expected wf-fence-1 in FindExpiredLeases, got %+v", expiredAfter)
	}

	// 4. Concurrent takeover race: 16 orchestrators race to reclaim the expired lease.
	// PostgreSQL atomic fenced UPDATE guarantees EXACTLY ONE winner and 15 ErrLeaseConflict losers!
	const racers = 16
	var winners atomic.Int32
	var conflicts atomic.Int32
	var winnerID atomic.Value
	var wg sync.WaitGroup
	startGate := make(chan struct{})

	for i := 0; i < racers; i++ {
		owner := fmt.Sprintf("orch-racer-%02d", i)
		wg.Add(1)
		go func(owner string) {
			defer wg.Done()
			<-startGate
			cwf, claimed, cErr := store.ClaimLease(ctx, wf.ID, owner, 30*time.Second, t41)
			if cErr == nil && claimed {
				winners.Add(1)
				winnerID.Store(cwf.LeaseOwner)
			} else if errors.Is(cErr, orchestrator.ErrLeaseConflict) {
				conflicts.Add(1)
			} else {
				t.Errorf("unexpected ClaimLease result for %s: claimed=%v err=%v", owner, claimed, cErr)
			}
		}(owner)
	}
	close(startGate)
	wg.Wait()

	if winners.Load() != 1 || conflicts.Load() != racers-1 {
		t.Fatalf("expected exactly 1 winner and %d conflicts, got winners=%d conflicts=%d", racers-1, winners.Load(), conflicts.Load())
	}
	newOwner := winnerID.Load().(string)

	// Old owner orch-1 is now fenced out of both RenewLease and UpdateWorkflowState.
	if err := store.RenewLease(ctx, wf.ID, "orch-1", 30*time.Second, t41.Add(time.Second)); !errors.Is(err, orchestrator.ErrLeaseConflict) {
		t.Fatalf("expected fenced orch-1 RenewLease to fail with ErrLeaseConflict, got %v", err)
	}
	if err := store.UpdateWorkflowState(ctx, wf.ID, "orch-1", orchestrator.StatusFailed, orchestrator.StageBuild, 1, "zombie write", t41.Add(time.Second)); !errors.Is(err, orchestrator.ErrLeaseConflict) {
		t.Fatalf("expected fenced orch-1 UpdateWorkflowState to fail with ErrLeaseConflict, got %v", err)
	}

	// New owner transitions workflow to SUCCEEDED; subsequent ClaimLease returns (wf, false, nil).
	if err := store.UpdateWorkflowState(ctx, wf.ID, newOwner, orchestrator.StatusSucceeded, orchestrator.StagePostDeployPrune, 2, "", t41.Add(2*time.Second)); err != nil {
		t.Fatalf("newOwner UpdateWorkflowState SUCCEEDED: %v", err)
	}
	termWf, claimed, err := store.ClaimLease(ctx, wf.ID, "orch-late", 30*time.Second, t41.Add(time.Minute))
	if err != nil || claimed || termWf.Status != orchestrator.StatusSucceeded {
		t.Fatalf("expected terminal ClaimLease -> (SUCCEEDED, false, nil), got status=%s claimed=%v err=%v", termWf.Status, claimed, err)
	}
}

func TestPostgresReleaseCRUDPruneAndEncryptedEnvSnapshot(t *testing.T) {
	pool, _ := startEphemeralPostgres(t)

	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatalf("rand kek: %v", err)
	}
	enc, err := crypto.NewEncryptor(kek)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}

	store, err := repo.NewPostgresWorkflowStore(pool, repo.WithEncryptor(enc))
	if err != nil {
		t.Fatalf("NewPostgresWorkflowStore: %v", err)
	}
	ctx := context.Background()
	appID := "app-rel-test"

	for i := 1; i <= 7; i++ {
		relID := fmt.Sprintf("rel-enc-%d", i)
		rec := orchestrator.ReleaseRecord{
			ReleaseID:       relID,
			AppID:           appID,
			NodeID:          "node-1",
			ReleaseDir:      "/srv/apps/" + appID + "/releases/" + relID,
			UnitName:        "app-" + appID + "-" + relID + ".service",
			NginxConfigPath: "/etc/nginx/conf.d/platform-managed/" + appID + ".conf",
			Port:            18080 + int32(i%2),
			CommitSHA:       fmt.Sprintf("sha-%d", i),
			ArtifactSHA256:  fmt.Sprintf("art-%d", i),
			BlobKey:         fmt.Sprintf("artifacts/%s/%s/bundle.bin", appID, relID),
			EnvSnapshot: map[string]string{
				"SECRET_TOKEN": fmt.Sprintf("plaintext-secret-value-%d", i),
			},
			Active: true,
		}
		if err := store.SaveRelease(ctx, rec); err != nil {
			t.Fatalf("SaveRelease %s: %v", relID, err)
		}
	}

	// Verify env_snapshot_ciphertext in Postgres is actually AES-256-GCM encrypted (no plaintext leak!).
	var rawCiphertext []byte
	if err := pool.QueryRow(ctx, `SELECT env_snapshot_ciphertext FROM deployments_releases WHERE id = 'rel-enc-7'`).Scan(&rawCiphertext); err != nil {
		t.Fatalf("query raw ciphertext: %v", err)
	}
	if bytes.Contains(rawCiphertext, []byte("plaintext-secret-value-7")) {
		t.Fatalf("expected env_snapshot_ciphertext to be encrypted at rest, found plaintext secret!")
	}

	// Verify GetActiveRelease decrypts and returns exact latest active release.
	active, ok, err := store.GetActiveRelease(ctx, appID)
	if err != nil || !ok {
		t.Fatalf("GetActiveRelease: ok=%v err=%v", ok, err)
	}
	if active.ReleaseID != "rel-enc-7" || active.EnvSnapshot["SECRET_TOKEN"] != "plaintext-secret-value-7" || active.Port != 18081 {
		t.Fatalf("unexpected active release: %+v", active)
	}

	// Prune retaining exact last 5 releases: rel-enc-1 and rel-enc-2 pruned; rel-enc-3..rel-enc-7 kept.
	pruned, err := store.PruneReleases(ctx, appID, 5)
	if err != nil {
		t.Fatalf("PruneReleases: %v", err)
	}
	if len(pruned) != 2 || pruned[0].ReleaseID != "rel-enc-1" || pruned[1].ReleaseID != "rel-enc-2" {
		t.Fatalf("unexpected pruned releases: %+v", pruned)
	}
	retained, err := store.ListReleases(ctx, appID)
	if err != nil {
		t.Fatalf("ListReleases: %v", err)
	}
	if len(retained) != 5 || retained[0].ReleaseID != "rel-enc-3" || retained[4].ReleaseID != "rel-enc-7" {
		t.Fatalf("expected exact last 5 releases rel-enc-3..rel-enc-7, got %+v", retained)
	}

	// Rollback activates oldest retained release rel-enc-3; pruning to keep 3 must NEVER prune active rel-enc-3!
	rollbackRec, ok, err := store.GetRelease(ctx, appID, "rel-enc-3")
	if err != nil || !ok {
		t.Fatalf("GetRelease rel-enc-3: ok=%v err=%v", ok, err)
	}
	rollbackRec.Active = true
	if err := store.SaveRelease(ctx, rollbackRec); err != nil {
		t.Fatalf("SaveRelease rollback rel-enc-3: %v", err)
	}
	pruned2, err := store.PruneReleases(ctx, appID, 3)
	if err != nil {
		t.Fatalf("PruneReleases(3): %v", err)
	}
	if len(pruned2) != 2 {
		t.Fatalf("expected 2 pruned releases, got %d", len(pruned2))
	}
	activeAfter, ok, err := store.GetActiveRelease(ctx, appID)
	if err != nil || !ok || activeAfter.ReleaseID != "rel-enc-3" {
		t.Fatalf("active release rel-enc-3 must survive prune, got ok=%v active=%+v err=%v", ok, activeAfter, err)
	}
}

func TestPostgresDeadLettersRoundTrip(t *testing.T) {
	pool, _ := startEphemeralPostgres(t)
	store, err := repo.NewPostgresWorkflowStore(pool)
	if err != nil {
		t.Fatalf("NewPostgresWorkflowStore: %v", err)
	}
	ctx := context.Background()

	wf := orchestrator.Workflow{
		ID:           "wf-dlq-rt",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        "app-dlq-rt",
		NodeID:       "node-1",
		PayloadJSON:  []byte(`{"app_id":"app-dlq-rt"}`),
	}
	if err := store.CreateWorkflow(ctx, wf); err != nil {
		t.Fatalf("CreateWorkflow: %v", err)
	}

	rec1 := orchestrator.DeadLetterRecord{
		ID:             "dlq-wf-dlq-rt",
		WorkflowID:     wf.ID,
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          "app-dlq-rt",
		LastStage:      orchestrator.StageAcquireArtifact,
		Attempt:        3,
		Reason:         "attempts exhausted",
		PayloadJSON:    wf.PayloadJSON,
		DeadLetteredAt: time.Date(2026, 12, 29, 14, 0, 0, 0, time.UTC),
	}
	if err := store.SaveDeadLetter(ctx, rec1); err != nil {
		t.Fatalf("SaveDeadLetter valid JSON: %v", err)
	}

	// Non-JSON payload must also persist cleanly without JSONB syntax errors.
	rec2 := orchestrator.DeadLetterRecord{
		ID:             "dlq-raw-nonjson",
		WorkflowType:   orchestrator.WorkflowDeployApp,
		Reason:         "corrupt payload",
		Attempt:        1,
		PayloadJSON:    []byte("{not-valid-json"),
		DeadLetteredAt: time.Date(2026, 12, 29, 14, 1, 0, 0, time.UTC),
	}
	if err := store.SaveDeadLetter(ctx, rec2); err != nil {
		t.Fatalf("SaveDeadLetter non-JSON: %v", err)
	}

	list, err := store.ListDeadLetters(ctx)
	if err != nil {
		t.Fatalf("ListDeadLetters: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 dead letters, got %d", len(list))
	}
	if list[0].WorkflowID != wf.ID || list[0].AppID != "app-dlq-rt" || list[0].LastStage != orchestrator.StageAcquireArtifact || list[0].Attempt != 3 {
		t.Fatalf("unexpected dead letter 0: %+v", list[0])
	}
	if string(list[1].PayloadJSON) != "{not-valid-json" {
		t.Fatalf("expected raw non-JSON payload round-trip, got %q", string(list[1].PayloadJSON))
	}
}

// crashableWorkflowStore wraps the real *repo.PostgresWorkflowStore for Orchestrator #1
// so tests can simulate a hard SIGKILL crash where heartbeats halt while PostgreSQL
// retains the RUNNING lease until TTL expiry.
type crashableWorkflowStore struct {
	orchestrator.WorkflowStore
	crashed atomic.Bool
}

func (s *crashableWorkflowStore) RenewLease(ctx context.Context, workflowID, ownerID string, ttl time.Duration, now time.Time) error {
	if s.crashed.Load() {
		return errors.New("simulated hard crash: postgres heartbeat halted")
	}
	return s.WorkflowStore.RenewLease(ctx, workflowID, ownerID, ttl, now)
}

type crashableValkeyLocker struct {
	orchestrator.DistributedLocker
	crashed *atomic.Bool
}

type crashableValkeyLease struct {
	inner   orchestrator.LockLease
	crashed *atomic.Bool
}

func (l *crashableValkeyLocker) Acquire(ctx context.Context, key string, ttl time.Duration) (orchestrator.LockLease, error) {
	lease, err := l.DistributedLocker.Acquire(ctx, key, ttl)
	if err != nil {
		return nil, err
	}
	return &crashableValkeyLease{inner: lease, crashed: l.crashed}, nil
}

func (l *crashableValkeyLease) Extend(ctx context.Context, ttl time.Duration) error {
	if l.crashed.Load() {
		return errors.New("simulated hard crash: valkey lock extend halted")
	}
	return l.inner.Extend(ctx, ttl)
}

func (l *crashableValkeyLease) Release(ctx context.Context) error {
	if l.crashed.Load() {
		// SIGKILL does not release the Valkey lock; it expires via PEXPIRE TTL.
		return nil
	}
	return l.inner.Release(ctx)
}

func TestRealPostgresAndValkeyLiveCrashFailover(t *testing.T) {
	pool, _ := startEphemeralPostgres(t)
	queueValkey, _ := startEphemeralValkey(t, queue.PolicyNoEviction, true)
	cacheValkey, _ := startEphemeralValkey(t, queue.PolicyAllKeysLRU, false)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Verify real Valkey policies.
	if err := queue.VerifyValkeyPolicy(ctx, queueValkey, queue.PolicyNoEviction); err != nil {
		t.Fatalf("queue valkey policy: %v", err)
	}
	if err := queue.VerifyValkeyPolicy(ctx, cacheValkey, queue.PolicyAllKeysLRU); err != nil {
		t.Fatalf("cache valkey policy: %v", err)
	}

	pgStore, err := repo.NewPostgresWorkflowStore(pool)
	if err != nil {
		t.Fatalf("NewPostgresWorkflowStore: %v", err)
	}
	valkeyLocker, err := repo.NewRedisLockerAdapter(queue.NewRedisLocker(queueValkey))
	if err != nil {
		t.Fatalf("NewRedisLockerAdapter: %v", err)
	}
	dlqPub, err := repo.NewStreamDLQPublisher(queue.NewRedisStreamQueue(queueValkey), repo.DefaultWorkflowDLQStream)
	if err != nil {
		t.Fatalf("NewStreamDLQPublisher: %v", err)
	}

	// Wire real L1+L2 TwoTierCache on a sibling API replica to prove Stage 9 post-commit
	// Redis Pub/Sub invalidation drops apps:spec:v1:{appId} across instances!
	appID := "app-pg-failover"
	specKey := "apps:spec:v1:" + appID

	apiReplicaCache := cache.NewTwoTierCache(cacheValkey, cache.Options{InstanceID: "api-replica-1"})
	apiReplicaInv := cache.NewRedisInvalidator(apiReplicaCache, cacheValkey)
	if err := apiReplicaInv.StartSubscriber(ctx); err != nil {
		t.Fatalf("StartSubscriber: %v", err)
	}
	if _, err := cache.GetOrLoad(ctx, apiReplicaCache, specKey, cache.EntryOptions{
		L1TTL: time.Minute,
		L2TTL: 5 * time.Minute,
		Tags:  []string{"apps:app:" + appID},
	}, func(context.Context) (string, bool, error) {
		return "stale-spec-v0", true, nil
	}); err != nil {
		t.Fatalf("seed cache: %v", err)
	}

	orchCache := cache.NewTwoTierCache(cacheValkey, cache.Options{InstanceID: "orch-2"})
	invAdapter, err := repo.NewCacheInvalidatorAdapter(cache.NewRedisInvalidator(orchCache, cacheValkey))
	if err != nil {
		t.Fatalf("NewCacheInvalidatorAdapter: %v", err)
	}

	blobs, err := storage.NewLocalFSBlobStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalFSBlobStore: %v", err)
	}

	dialer := orchestrator.NewMemoryAgentDialer()
	agent := dialer.RegisterNode("node-1")

	orch1Store := &crashableWorkflowStore{WorkflowStore: pgStore}
	orch1Locker := &crashableValkeyLocker{DistributedLocker: valkeyLocker, crashed: &orch1Store.crashed}

	orch1EnteredStage4 := make(chan struct{})
	releaseZombie := make(chan struct{})
	var firstBuild atomic.Bool
	var resumedUID int32

	agent.OnRunBuild = func(buildCtx context.Context, _ *agentv1.RunBuildRequest) ([]*agentv1.BuildLogChunk, error) {
		if firstBuild.CompareAndSwap(false, true) {
			// Orchestrator #1 finished Stages 1-3 in real PostgreSQL and now crashes at Stage 4!
			orch1Store.crashed.Store(true)
			close(orch1EnteredStage4)
			select {
			case <-buildCtx.Done():
				return nil, buildCtx.Err()
			case <-releaseZombie:
				return nil, errors.New("zombie terminated")
			}
		}
		return []*agentv1.BuildLogChunk{
			{Stream: "stdout", Data: []byte("orch-2 resumed build ok\n")},
			{Done: true, ExitCode: 0},
		}, nil
	}
	agent.OnWriteSecretsFile = func(_ context.Context, req *agentv1.WriteSecretsFileRequest) (*agentv1.WriteSecretsFileResponse, error) {
		resumedUID = req.GetUid()
		return &agentv1.WriteSecretsFileResponse{
			Path:     "/etc/platform/secrets/" + req.GetAppId() + ".env",
			FileMode: 0o640,
			KeyCount: int32(len(req.GetEnv())),
		}, nil
	}

	makeCfg := func(id string) orchestrator.Config {
		return orchestrator.Config{
			InstanceID:            id,
			LeaseTTL:              250 * time.Millisecond,
			LockTTL:               250 * time.Millisecond,
			HeartbeatInterval:     50 * time.Millisecond,
			SweepInterval:         40 * time.Millisecond,
			CleanupTimeout:        2 * time.Second,
			DefaultMaxAttempts:    3,
			DefaultRetentionCount: 5,
			Backoff: orchestrator.BackoffPolicy{
				InitialDelay: 15 * time.Millisecond,
				MaxDelay:     50 * time.Millisecond,
				Multiplier:   2.0,
				JitterRatio:  0.1,
			},
		}
	}

	orch1, err := orchestrator.New(makeCfg("orch-1"), orchestrator.Dependencies{
		Store:       orch1Store,
		Locker:      orch1Locker,
		Dialer:      dialer,
		Blobs:       blobs,
		Invalidator: invAdapter,
		DLQ:         dlqPub,
	})
	if err != nil {
		t.Fatalf("new orch1: %v", err)
	}
	orch2, err := orchestrator.New(makeCfg("orch-2"), orchestrator.Dependencies{
		Store:       pgStore,
		Locker:      valkeyLocker,
		Dialer:      dialer,
		Blobs:       blobs,
		Invalidator: invAdapter,
		DLQ:         dlqPub,
	})
	if err != nil {
		t.Fatalf("new orch2: %v", err)
	}

	wf := orchestrator.Workflow{
		ID:             "wf-pg-failover-1",
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          appID,
		NodeID:         "node-1",
		BuildNodeID:    "node-1",
		IdempotencyKey: "idem-pg-failover-1",
		MaxAttempts:    3,
		PayloadJSON:    makeDeployPayloadJSON(t, appID, "rel-failover-1", "node-1"),
	}
	if err := pgStore.CreateWorkflow(ctx, wf); err != nil {
		t.Fatalf("CreateWorkflow: %v", err)
	}

	orch1Done := make(chan error, 1)
	go func() {
		_, runErr := orch1.ProcessWorkflow(ctx, wf.ID)
		orch1Done <- runErr
	}()

	select {
	case <-orch1EnteredStage4:
	case <-ctx.Done():
		t.Fatal("timed out waiting for orch-1 to complete Stages 1-3")
	}

	// Verify Stages 1-3 are durably checkpointed as SUCCEEDED in real PostgreSQL!
	midSteps, err := pgStore.ListSteps(ctx, wf.ID)
	if err != nil {
		t.Fatalf("ListSteps mid-flight: %v", err)
	}
	succeededMid := map[orchestrator.StageName]bool{}
	for _, st := range midSteps {
		if st.Status == orchestrator.StepSucceeded {
			succeededMid[st.StageName] = true
		}
	}
	for _, stage := range []orchestrator.StageName{
		orchestrator.StageLockValidate,
		orchestrator.StagePrepareRelease,
		orchestrator.StageAcquireArtifact,
	} {
		if !succeededMid[stage] {
			t.Fatalf("expected %s SUCCEEDED in Postgres before crash, steps=%+v", stage, midSteps)
		}
	}

	// Start Orchestrator #2's background Sweeper against the SAME real PostgreSQL & Queue Valkey!
	sweepCtx, sweepCancel := context.WithCancel(ctx)
	sweepDone := make(chan error, 1)
	go func() {
		sweepDone <- orch2.StartSweeper(sweepCtx)
	}()

	deadline := time.Now().Add(6 * time.Second)
	var finalWf orchestrator.Workflow
	for time.Now().Before(deadline) {
		cur, err := pgStore.GetWorkflow(ctx, wf.ID)
		if err == nil && cur.Status == orchestrator.StatusSucceeded {
			finalWf = cur
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	sweepCancel()
	<-sweepDone
	close(releaseZombie)
	<-orch1Done

	if finalWf.Status != orchestrator.StatusSucceeded {
		cur, _ := pgStore.GetWorkflow(ctx, wf.ID)
		t.Fatalf("expected orch-2 to complete failover as SUCCEEDED, got status=%s owner=%s err=%s", cur.Status, cur.LeaseOwner, cur.LastError)
	}
	if finalWf.LeaseOwner != "orch-2" {
		t.Fatalf("expected LeaseOwner=orch-2, got %s", finalWf.LeaseOwner)
	}

	// Prove idempotent checkpoint skip: Stages 1-3 ran EXACTLY ONCE!
	if got := agent.CountCalls("EnsureAppUser"); got != 1 {
		t.Fatalf("expected Stage 1 EnsureAppUser called once (not re-run), got %d", got)
	}
	if got := agent.CountCalls("StageRelease"); got != 1 {
		t.Fatalf("expected Stage 3 StageRelease called once (not re-run), got %d", got)
	}
	if got := agent.CountCalls("AtomicCutover"); got != 1 {
		t.Fatalf("expected Stage 8 AtomicCutover called once, got %d", got)
	}
	if resumedUID != 20001 {
		t.Fatalf("expected hydrated UID 20001 on resumed Stage 5, got %d", resumedUID)
	}

	// Verify all 9 stages recorded as SUCCEEDED in PostgreSQL.
	finalSteps, err := pgStore.ListSteps(ctx, wf.ID)
	if err != nil {
		t.Fatalf("ListSteps final: %v", err)
	}
	if len(finalSteps) != len(orchestrator.DeploymentStages) {
		t.Fatalf("expected 9 checkpointed stages, got %d", len(finalSteps))
	}
	for i, want := range orchestrator.DeploymentStages {
		if finalSteps[i].StageName != want || finalSteps[i].Status != orchestrator.StepSucceeded {
			t.Fatalf("step %d: expected %s/SUCCEEDED, got %s/%s", i, want, finalSteps[i].StageName, finalSteps[i].Status)
		}
	}

	// Verify active release in real PostgreSQL deployments_releases.
	active, ok, err := pgStore.GetActiveRelease(ctx, appID)
	if err != nil || !ok || active.ReleaseID != "rel-failover-1" {
		t.Fatalf("expected active release rel-failover-1 in Postgres, got ok=%v active=%+v err=%v", ok, active, err)
	}

	// Verify Valkey lock was released cleanly.
	exists, err := queueValkey.Exists(ctx, "lock:app:"+appID).Result()
	if err != nil || exists != 0 {
		t.Fatalf("expected Valkey lock key released, exists=%d err=%v", exists, err)
	}

	// Verify Stage 9 evicted apps:spec:v1:{appId} from BOTH L2 Cache Valkey AND sibling API replica L1 via Pub/Sub!
	l2Exists, err := cacheValkey.Exists(ctx, specKey).Result()
	if err != nil || l2Exists != 0 {
		t.Fatalf("expected L2 cache key %q evicted, exists=%d err=%v", specKey, l2Exists, err)
	}
	evictDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(evictDeadline) {
		if _, hit, _ := cache.ProbeOnly[string](ctx, apiReplicaCache, specKey); !hit {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, hit, _ := cache.ProbeOnly[string](ctx, apiReplicaCache, specKey); hit {
		t.Fatalf("expected sibling replica L1 cache key %q evicted via Valkey Pub/Sub", specKey)
	}
}

func TestWorkflowStreamConsumerConsumeAutoClaimAndDLQ(t *testing.T) {
	pool, _ := startEphemeralPostgres(t)
	queueValkey, _ := startEphemeralValkey(t, queue.PolicyNoEviction, true)
	cacheValkey, _ := startEphemeralValkey(t, queue.PolicyAllKeysLRU, false)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pgStore, err := repo.NewPostgresWorkflowStore(pool)
	if err != nil {
		t.Fatalf("NewPostgresWorkflowStore: %v", err)
	}
	locker, err := repo.NewRedisLockerAdapter(queue.NewRedisLocker(queueValkey))
	if err != nil {
		t.Fatalf("NewRedisLockerAdapter: %v", err)
	}
	streamQ := queue.NewRedisStreamQueue(queueValkey)
	dlqPub, err := repo.NewStreamDLQPublisher(streamQ, repo.DefaultWorkflowDLQStream)
	if err != nil {
		t.Fatalf("NewStreamDLQPublisher: %v", err)
	}
	invAdapter, err := repo.NewCacheInvalidatorAdapter(
		cache.NewRedisInvalidator(cache.NewTwoTierCache(cacheValkey, cache.Options{InstanceID: "orch-stream"}), cacheValkey),
	)
	if err != nil {
		t.Fatalf("NewCacheInvalidatorAdapter: %v", err)
	}
	blobs, err := storage.NewLocalFSBlobStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalFSBlobStore: %v", err)
	}

	dialer := orchestrator.NewMemoryAgentDialer()
	agent := dialer.RegisterNode("node-1")

	orch, err := orchestrator.New(orchestrator.Config{
		InstanceID:         "orch-stream-1",
		LeaseTTL:           2 * time.Second,
		LockTTL:            2 * time.Second,
		HeartbeatInterval:  100 * time.Millisecond,
		CleanupTimeout:     2 * time.Second,
		DefaultMaxAttempts: 2,
		Backoff: orchestrator.BackoffPolicy{
			InitialDelay: 10 * time.Millisecond,
			MaxDelay:     25 * time.Millisecond,
			Multiplier:   2.0,
			JitterRatio:  0.1,
		},
		CircuitBreaker: orchestrator.CircuitBreakerConfig{
			FailureThreshold: 10,
			Cooldown:         time.Second,
		},
	}, orchestrator.Dependencies{
		Store:       pgStore,
		Locker:      locker,
		Dialer:      dialer,
		Blobs:       blobs,
		Invalidator: invAdapter,
		DLQ:         dlqPub,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}

	consumer, err := repo.NewWorkflowStreamConsumer(streamQ, orch, pgStore, repo.WorkflowStreamConsumerConfig{
		Stream:        repo.DefaultWorkflowStream,
		DLQStream:     repo.DefaultWorkflowDLQStream,
		Group:         repo.DefaultConsumerGroup,
		Consumer:      "orch-stream-1",
		BatchSize:     10,
		Block:         50 * time.Millisecond,
		ClaimMinIdle:  60 * time.Millisecond,
		ClaimInterval: 40 * time.Millisecond,
		MaxConcurrent: 4,
	})
	if err != nil {
		t.Fatalf("NewWorkflowStreamConsumer: %v", err)
	}
	if err := consumer.EnsureGroup(ctx); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}

	// 1. Simulate a crashed consumer leaving an unacked message in PEL before our consumer starts.
	wfReclaim := orchestrator.Workflow{
		ID:             "wf-stream-reclaim",
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          "app-stream-reclaim",
		NodeID:         "node-1",
		BuildNodeID:    "node-1",
		IdempotencyKey: "idem-stream-reclaim",
		MaxAttempts:    2,
		PayloadJSON:    makeDeployPayloadJSON(t, "app-stream-reclaim", "rel-reclaim-1", "node-1"),
	}
	if err := pgStore.CreateWorkflow(ctx, wfReclaim); err != nil {
		t.Fatalf("CreateWorkflow reclaim: %v", err)
	}
	if _, err := streamQ.Enqueue(ctx, repo.DefaultWorkflowStream, []byte(`{"workflow_id":"wf-stream-reclaim"}`)); err != nil {
		t.Fatalf("Enqueue reclaim: %v", err)
	}
	// Dead consumer reads it without ACKing!
	deadMsgs, err := streamQ.ReadGroup(ctx, repo.DefaultWorkflowStream, repo.DefaultConsumerGroup, "dead-consumer", 1, 200*time.Millisecond)
	if err != nil || len(deadMsgs) != 1 {
		t.Fatalf("dead-consumer ReadGroup: len=%d err=%v", len(deadMsgs), err)
	}
	time.Sleep(80 * time.Millisecond) // exceed ClaimMinIdle (60ms)

	// Start consumer loop; startup XAUTOCLAIM should recover wf-stream-reclaim!
	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan error, 1)
	go func() {
		runDone <- consumer.Run(runCtx)
	}()

	// 2. Enqueue a fresh normal workflow to panel:workflows:v1.
	wfHappy := orchestrator.Workflow{
		ID:             "wf-stream-happy",
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          "app-stream-happy",
		NodeID:         "node-1",
		BuildNodeID:    "node-1",
		IdempotencyKey: "idem-stream-happy",
		MaxAttempts:    2,
		PayloadJSON:    makeDeployPayloadJSON(t, "app-stream-happy", "rel-happy-1", "node-1"),
	}
	if err := pgStore.CreateWorkflow(ctx, wfHappy); err != nil {
		t.Fatalf("CreateWorkflow happy: %v", err)
	}
	if _, err := streamQ.Enqueue(ctx, repo.DefaultWorkflowStream, []byte(`{"workflow_id":"wf-stream-happy"}`)); err != nil {
		t.Fatalf("Enqueue happy: %v", err)
	}

	// 3. Enqueue a malformed poison message -> must be routed to panel:workflows:dlq:v1 and XACKed.
	if _, err := streamQ.Enqueue(ctx, repo.DefaultWorkflowStream, []byte(`{malformed-json`)); err != nil {
		t.Fatalf("Enqueue poison: %v", err)
	}

	// Wait for both happy & reclaimed workflows to finish SUCCEEDED.
	waitForStatus := func(id string, want orchestrator.WorkflowStatus) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			cur, err := pgStore.GetWorkflow(ctx, id)
			if err == nil && cur.Status == want {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		cur, _ := pgStore.GetWorkflow(ctx, id)
		t.Fatalf("workflow %s did not reach %s (got %s, err=%s)", id, want, cur.Status, cur.LastError)
	}

	waitForStatus("wf-stream-reclaim", orchestrator.StatusSucceeded)
	waitForStatus("wf-stream-happy", orchestrator.StatusSucceeded)

	// 4. Enqueue an exhausted failing workflow -> must route to BOTH Postgres DLQ AND panel:workflows:dlq:v1!
	agent.OnStageRelease = func(_ context.Context, _ *agentv1.StageReleaseRequest) (*agentv1.StageReleaseResponse, error) {
		return nil, status.Error(codes.Unavailable, "node permanently unavailable")
	}
	wfFail := orchestrator.Workflow{
		ID:             "wf-stream-exhaust",
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          "app-stream-exhaust",
		NodeID:         "node-1",
		BuildNodeID:    "node-1",
		IdempotencyKey: "idem-stream-exhaust",
		MaxAttempts:    2,
		PayloadJSON:    makeDeployPayloadJSON(t, "app-stream-exhaust", "rel-exhaust-1", "node-1"),
	}
	if err := pgStore.CreateWorkflow(ctx, wfFail); err != nil {
		t.Fatalf("CreateWorkflow fail: %v", err)
	}
	if _, err := streamQ.Enqueue(ctx, repo.DefaultWorkflowStream, []byte(`{"workflow_id":"wf-stream-exhaust"}`)); err != nil {
		t.Fatalf("Enqueue fail: %v", err)
	}
	waitForStatus("wf-stream-exhaust", orchestrator.StatusDeadLettered)

	// Verify 0 pending messages remain in panel:workflows:v1 consumer group.
	pendingDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(pendingDeadline) {
		p, err := queueValkey.XPending(ctx, repo.DefaultWorkflowStream, repo.DefaultConsumerGroup).Result()
		if err == nil && p.Count == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	p, err := queueValkey.XPending(ctx, repo.DefaultWorkflowStream, repo.DefaultConsumerGroup).Result()
	if err != nil || p.Count != 0 {
		t.Fatalf("expected 0 pending messages in %s, got count=%d err=%v", repo.DefaultWorkflowStream, p.Count, err)
	}

	// Verify panel:workflows:dlq:v1 contains BOTH the malformed poison message AND wf-stream-exhaust!
	dlqEntries, err := queueValkey.XRange(ctx, repo.DefaultWorkflowDLQStream, "-", "+").Result()
	if err != nil {
		t.Fatalf("XRange DLQ: %v", err)
	}
	if len(dlqEntries) < 2 {
		t.Fatalf("expected at least 2 entries in %s (poison + exhausted workflow), got %d", repo.DefaultWorkflowDLQStream, len(dlqEntries))
	}
	var sawPoison, sawExhausted bool
	for _, entry := range dlqEntries {
		if entry.Values["payload"] == `{malformed-json` {
			sawPoison = true
		}
		if entry.Values["original_msg_id"] == "wf-stream-exhaust" {
			sawExhausted = true
		}
	}
	if !sawPoison || !sawExhausted {
		t.Fatalf("expected both poison (%v) and exhausted workflow (%v) in DLQ stream %s", sawPoison, sawExhausted, repo.DefaultWorkflowDLQStream)
	}

	// Verify orchestrator_dead_letters table in PostgreSQL recorded wf-stream-exhaust.
	pgDLs, err := pgStore.ListDeadLetters(ctx)
	if err != nil {
		t.Fatalf("ListDeadLetters: %v", err)
	}
	if len(pgDLs) != 1 || pgDLs[0].WorkflowID != "wf-stream-exhaust" {
		t.Fatalf("expected wf-stream-exhaust in Postgres orchestrator_dead_letters, got %+v", pgDLs)
	}

	runCancel()
	if err := <-runDone; err != nil {
		t.Fatalf("consumer.Run shutdown error: %v", err)
	}
}

type stubAgentServer struct {
	agentv1.UnimplementedNodeAgentServiceServer
	hostname string
}

func (s *stubAgentServer) GetHostInfo(_ context.Context, _ *agentv1.GetHostInfoRequest) (*agentv1.GetHostInfoResponse, error) {
	return &agentv1.GetHostInfoResponse{
		Hostname:      s.hostname,
		OsId:          "ubuntu",
		CgroupVersion: 2,
		CpuCores:      4,
	}, nil
}

func TestNodeAgentDialerAdapterOverUnixSocket(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "node-agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	srv := grpc.NewServer()
	agentv1.RegisterNodeAgentServiceServer(srv, &stubAgentServer{hostname: "node-unix-1"})
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = ln.Close()
	})

	grpcDialer, err := nodes.NewGRPCAgentDialer(nodes.GRPCAgentDialerConfig{})
	if err != nil {
		t.Fatalf("NewGRPCAgentDialer: %v", err)
	}
	resolver := repo.StaticNodeAddressResolver(map[string]string{
		"node-1": "unix://" + sockPath,
	}, "")
	adapter, err := repo.NewNodeAgentDialerAdapter(grpcDialer, resolver)
	if err != nil {
		t.Fatalf("NewNodeAgentDialerAdapter: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, closeFn, err := adapter.Dial(ctx, "node-1")
	if err != nil {
		t.Fatalf("Dial node-1: %v", err)
	}
	defer func() { _ = closeFn() }()

	info, err := client.GetHostInfo(ctx, &agentv1.GetHostInfoRequest{})
	if err != nil {
		t.Fatalf("GetHostInfo RPC: %v", err)
	}
	if info.GetHostname() != "node-unix-1" {
		t.Fatalf("expected hostname node-unix-1, got %q", info.GetHostname())
	}

	// Unknown node must fail closed with nodes.ErrNotFound.
	if _, _, err := adapter.Dial(ctx, "unknown-node"); !errors.Is(err, nodes.ErrNotFound) {
		t.Fatalf("expected nodes.ErrNotFound for unknown node, got %v", err)
	}
}

func TestPostgresWorkflowStoreStrictTableOwnership(t *testing.T) {
	adminPool, adminDSN := startEphemeralPostgres(t)
	ctx := context.Background()

	// Create a least-privilege PostgreSQL role that ONLY has access to the 4 owned tables:
	// orchestrator_workflows, orchestrator_workflow_steps, orchestrator_dead_letters, deployments_releases.
	// Any accidental SQL query against identity_*, tenancy_*, nodes_*, apps_*, runtimes_*, or telemetry_*
	// will immediately fail with PostgreSQL permission denied!
	setupSQL := `
		CREATE ROLE orch_strict_role LOGIN;
		REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
		REVOKE ALL ON ALL TABLES IN SCHEMA public FROM orch_strict_role;
		GRANT SELECT, INSERT, UPDATE, DELETE ON
			orchestrator_workflows,
			orchestrator_workflow_steps,
			orchestrator_dead_letters,
			deployments_releases
		TO orch_strict_role;
	`
	if _, err := adminPool.Exec(ctx, setupSQL); err != nil {
		t.Fatalf("setup restricted role: %v", err)
	}

	restrictedDSN := string(bytes.Replace([]byte(adminDSN), []byte("postgres://postgres@"), []byte("postgres://orch_strict_role@"), 1))
	restrictedPool, err := db.OpenPool(ctx, restrictedDSN)
	if err != nil {
		t.Fatalf("open restricted pool: %v", err)
	}
	t.Cleanup(restrictedPool.Close)

	// Confirm restricted role truly cannot read foreign tables.
	var dummy int
	if err := restrictedPool.QueryRow(ctx, `SELECT COUNT(*) FROM apps_applications`).Scan(&dummy); err == nil {
		t.Fatal("expected restricted role to be denied access to apps_applications")
	}

	store, err := repo.NewPostgresWorkflowStore(restrictedPool)
	if err != nil {
		t.Fatalf("NewPostgresWorkflowStore: %v", err)
	}

	t0 := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	wf := orchestrator.Workflow{
		ID:             "wf-strict-1",
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          "app-strict",
		NodeID:         "node-1",
		IdempotencyKey: "idem-strict-1",
		MaxAttempts:    3,
		PayloadJSON:    []byte(`{"app_id":"app-strict"}`),
		CreatedAt:      t0,
	}
	if err := store.CreateWorkflow(ctx, wf); err != nil {
		t.Fatalf("CreateWorkflow: %v", err)
	}
	if _, err := store.FindPendingWorkflows(ctx, 10); err != nil {
		t.Fatalf("FindPendingWorkflows: %v", err)
	}
	claimed, ok, err := store.ClaimLease(ctx, wf.ID, "orch-1", 10*time.Second, t0)
	if err != nil || !ok || claimed.Attempt != 1 {
		t.Fatalf("ClaimLease: ok=%v attempt=%d err=%v", ok, claimed.Attempt, err)
	}
	// Same owner reclaiming after lease expiry must increment attempt (prevents infinite crash loops on restart).
	reclaimedSameOwner, ok, err := store.ClaimLease(ctx, wf.ID, "orch-1", 10*time.Second, t0.Add(15*time.Second))
	if err != nil || !ok || reclaimedSameOwner.Attempt != 2 {
		t.Fatalf("same-owner expired ClaimLease: ok=%v attempt=%d err=%v", ok, reclaimedSameOwner.Attempt, err)
	}
	if err := store.RenewLease(ctx, wf.ID, "orch-1", 10*time.Second, t0.Add(16*time.Second)); err != nil {
		t.Fatalf("RenewLease: %v", err)
	}
	if _, err := store.FindExpiredLeases(ctx, t0.Add(30*time.Second), 10); err != nil {
		t.Fatalf("FindExpiredLeases: %v", err)
	}
	if err := store.RecordStep(ctx, orchestrator.WorkflowStep{
		WorkflowID: wf.ID,
		StageName:  orchestrator.StageLockValidate,
		Status:     orchestrator.StepSucceeded,
		Attempt:    2,
		OutputJSON: []byte(`{"ok":true}`),
		StartedAt:  t0,
		FinishedAt: t0.Add(time.Second),
	}); err != nil {
		t.Fatalf("RecordStep: %v", err)
	}
	if steps, err := store.ListSteps(ctx, wf.ID); err != nil || len(steps) != 1 {
		t.Fatalf("ListSteps: len=%d err=%v", len(steps), err)
	}
	if err := store.UpdateWorkflowState(ctx, wf.ID, "orch-1", orchestrator.StatusSucceeded, orchestrator.StagePostDeployPrune, 2, "", t0.Add(2*time.Second)); err != nil {
		t.Fatalf("UpdateWorkflowState: %v", err)
	}
	if _, err := store.ListWorkflowsByApp(ctx, "app-strict"); err != nil {
		t.Fatalf("ListWorkflowsByApp: %v", err)
	}
	if err := store.SaveRelease(ctx, orchestrator.ReleaseRecord{
		ReleaseID: "rel-strict-1",
		AppID:     "app-strict",
		NodeID:    "node-1",
		Active:    true,
	}); err != nil {
		t.Fatalf("SaveRelease: %v", err)
	}
	if _, ok, err := store.GetActiveRelease(ctx, "app-strict"); err != nil || !ok {
		t.Fatalf("GetActiveRelease: ok=%v err=%v", ok, err)
	}
	if _, ok, err := store.GetRelease(ctx, "app-strict", "rel-strict-1"); err != nil || !ok {
		t.Fatalf("GetRelease: ok=%v err=%v", ok, err)
	}
	if _, err := store.ListReleases(ctx, "app-strict"); err != nil {
		t.Fatalf("ListReleases: %v", err)
	}
	if _, err := store.PruneReleases(ctx, "app-strict", 5); err != nil {
		t.Fatalf("PruneReleases: %v", err)
	}
	if err := store.SaveDeadLetter(ctx, orchestrator.DeadLetterRecord{
		ID:         "dlq-strict-1",
		WorkflowID: wf.ID,
		Reason:     "test",
	}); err != nil {
		t.Fatalf("SaveDeadLetter: %v", err)
	}
	if dls, err := store.ListDeadLetters(ctx); err != nil || len(dls) != 1 {
		t.Fatalf("ListDeadLetters: len=%d err=%v", len(dls), err)
	}
}

func TestPostgresIrreversibleMigrationPersistenceAndRollbackWarning(t *testing.T) {
	pool, _ := startEphemeralPostgres(t)
	store, err := repo.NewPostgresWorkflowStore(pool)
	if err != nil {
		t.Fatalf("NewPostgresWorkflowStore: %v", err)
	}

	blobs, err := storage.NewLocalFSBlobStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalFSBlobStore: %v", err)
	}
	locker := orchestrator.NewMemoryDistributedLocker(nil)
	dialer := orchestrator.NewMemoryAgentDialer()
	dialer.RegisterNode("node-pg-mig")

	orch, err := orchestrator.New(orchestrator.Config{
		InstanceID:         "orch-pg-mig",
		LeaseTTL:           2 * time.Second,
		LockTTL:            2 * time.Second,
		HeartbeatInterval:  50 * time.Millisecond,
		DefaultMaxAttempts: 3,
	}, orchestrator.Dependencies{
		Store:  store,
		Locker: locker,
		Dialer: dialer,
		Blobs:  blobs,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}

	ctx := context.Background()
	appID := "app-pg-mig-rb"

	// 1. Deploy rel-1 (no migration).
	p1 := orchestrator.DeployPayload{
		AppID:           appID,
		ShortID:         "pgmig1",
		ReleaseID:       "rel-1",
		TargetNodeID:    "node-pg-mig",
		BuildNodeID:     "node-pg-mig",
		ProviderID:      "php",
		SourceType:      agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB,
		InlineArtifact:  []byte("v1"),
		SkipBuild:       true,
		ExecStart:       []string{"/usr/bin/env", "./app"},
		Port:            18200,
		AlternatePort:   18201,
		Domains:         []string{"mig.pg.test"},
		UpstreamKind:    agentv1.UpstreamKind_UPSTREAM_KIND_HTTP,
		MigrationPolicy: orchestrator.MigrationPolicyManualOnly,
	}
	p1Bytes, _ := json.Marshal(p1)
	res1, err := orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID: "wf-pg-mig-1", WorkflowType: orchestrator.WorkflowDeployApp, AppID: appID, NodeID: "node-pg-mig",
		IdempotencyKey: "pg-mig-1", PayloadJSON: p1Bytes,
	})
	if err != nil || res1.Status != orchestrator.StatusSucceeded {
		t.Fatalf("deploy rel-1 failed: status=%s err=%v", res1.Status, err)
	}

	// 2. Deploy rel-2 with AUTO migration -> MUST persist irreversible_migration = TRUE in deployments_releases!
	p2 := p1
	p2.ReleaseID = "rel-2"
	p2.MigrationPolicy = orchestrator.MigrationPolicyAuto
	p2.HasPendingMigrations = true
	p2.MigrationCommand = []string{"/usr/bin/php", "artisan", "migrate", "--force"}
	p2Bytes, _ := json.Marshal(p2)
	res2, err := orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID: "wf-pg-mig-2", WorkflowType: orchestrator.WorkflowDeployApp, AppID: appID, NodeID: "node-pg-mig",
		IdempotencyKey: "pg-mig-2", PayloadJSON: p2Bytes,
	})
	if err != nil || res2.Status != orchestrator.StatusSucceeded {
		t.Fatalf("deploy rel-2 failed: status=%s err=%v lastErr=%s", res2.Status, err, res2.LastError)
	}

	var pgIrreversible bool
	if err := pool.QueryRow(ctx, `SELECT irreversible_migration FROM deployments_releases WHERE app_id = $1 AND id = 'rel-2'`, appID).Scan(&pgIrreversible); err != nil {
		t.Fatalf("query irreversible_migration column: %v", err)
	}
	if !pgIrreversible {
		t.Fatal("expected deployments_releases.irreversible_migration = TRUE for rel-2")
	}

	// 3. Rollback to rel-1 -> MUST succeed AND hydrate IrreversibleMigrationWarning from PostgreSQL!
	rbPayload, _ := json.Marshal(orchestrator.RollbackPayload{
		AppID: appID, ShortID: "pgmig1", TargetNodeID: "node-pg-mig", TargetReleaseID: "rel-1",
		Domains: []string{"mig.pg.test"},
	})
	rbRes, err := orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID: "wf-pg-mig-rb", WorkflowType: orchestrator.WorkflowRollbackApp, AppID: appID, NodeID: "node-pg-mig",
		IdempotencyKey: "pg-mig-rb", PayloadJSON: rbPayload,
	})
	if err != nil || rbRes.Status != orchestrator.StatusSucceeded {
		t.Fatalf("rollback failed: status=%s err=%v lastErr=%s", rbRes.Status, err, rbRes.LastError)
	}
	if rbRes.IrreversibleMigrationWarning == "" || !bytes.Contains([]byte(rbRes.IrreversibleMigrationWarning), []byte("rel-2")) {
		t.Fatalf("expected PostgreSQL-hydrated IrreversibleMigrationWarning listing rel-2, got %q (meta=%+v)", rbRes.IrreversibleMigrationWarning, rbRes.ResultMetadata)
	}

	// Verify fresh GetWorkflow read from Postgres also returns IrreversibleMigrationWarning.
	reloaded, err := store.GetWorkflow(ctx, rbRes.ID)
	if err != nil {
		t.Fatalf("GetWorkflow: %v", err)
	}
	if reloaded.IrreversibleMigrationWarning != rbRes.IrreversibleMigrationWarning {
		t.Fatalf("reloaded warning mismatch: got %q want %q", reloaded.IrreversibleMigrationWarning, rbRes.IrreversibleMigrationWarning)
	}
}

func TestPostgresAddonWorkflowPersistenceAndMetadataHydration(t *testing.T) {
	pool, _ := startEphemeralPostgres(t)
	store, err := repo.NewPostgresWorkflowStore(pool)
	if err != nil {
		t.Fatalf("NewPostgresWorkflowStore: %v", err)
	}

	locker := orchestrator.NewMemoryDistributedLocker(nil)
	dialer := orchestrator.NewMemoryAgentDialer()

	orch, err := orchestrator.New(orchestrator.Config{
		InstanceID:         "orch-pg-addon",
		LeaseTTL:           2 * time.Second,
		LockTTL:            2 * time.Second,
		HeartbeatInterval:  50 * time.Millisecond,
		DefaultMaxAttempts: 3,
	}, orchestrator.Dependencies{
		Store:  store,
		Locker: locker,
		Dialer: dialer,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}

	if err := orch.RegisterWorkflowHandler("addon.backup-s3.snapshot", orchestrator.WorkflowHandlerFunc(
		func(_ context.Context, wf orchestrator.Workflow) (orchestrator.WorkflowHandlerResult, error) {
			return orchestrator.WorkflowHandlerResult{
				OutputJSON: json.RawMessage(`{"snapshot_id":"pg-snap-1"}`),
				Metadata: map[string]any{
					"storage_class": "glacier",
				},
			}, nil
		},
	)); err != nil {
		t.Fatalf("RegisterWorkflowHandler: %v", err)
	}

	ctx := context.Background()
	res, err := orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:             "wf-pg-addon-1",
		WorkflowType:   "addon.backup-s3.snapshot",
		AppID:          "app-pg-addon",
		IdempotencyKey: "idem-pg-addon-1",
		PayloadJSON:    []byte(`{"bucket":"b1"}`),
	})
	if err != nil || res.Status != orchestrator.StatusSucceeded {
		t.Fatalf("addon workflow failed: status=%s err=%v lastErr=%s", res.Status, err, res.LastError)
	}

	reloaded, err := store.GetWorkflow(ctx, "wf-pg-addon-1")
	if err != nil {
		t.Fatalf("GetWorkflow: %v", err)
	}
	if reloaded.Status != orchestrator.StatusSucceeded || reloaded.CurrentStage != orchestrator.StageAddonExecute {
		t.Fatalf("unexpected reloaded workflow: status=%s stage=%s", reloaded.Status, reloaded.CurrentStage)
	}
	if reloaded.ResultMetadata["storage_class"] != "glacier" {
		t.Fatalf("expected hydrated PostgreSQL ResultMetadata[storage_class]=glacier, got %+v", reloaded.ResultMetadata)
	}

	// Unregistered addon kind fails cleanly in Postgres without wedging.
	resUnreg, err := orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:             "wf-pg-addon-unreg",
		WorkflowType:   "addon.disabled-ext.noop",
		AppID:          "app-pg-addon",
		IdempotencyKey: "idem-pg-addon-unreg",
		PayloadJSON:    []byte(`{}`),
	})
	if !errors.Is(err, orchestrator.ErrWorkflowHandlerNotFound) {
		t.Fatalf("expected ErrWorkflowHandlerNotFound, got %v", err)
	}
	if resUnreg.Status != orchestrator.StatusFailed {
		t.Fatalf("expected StatusFailed for unregistered kind, got %s", resUnreg.Status)
	}
}
