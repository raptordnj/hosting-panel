package repo_test

import (
	"context"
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

	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	"github.com/hosting-panel/hosting-panel/internal/modules/workflows/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func startEphemeralPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required for workflows/repo tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for workflows/repo tests: %v", err)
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
	return pool
}

func startEphemeralDurableValkey(t *testing.T) *redis.Client {
	t.Helper()

	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server is required for workflows/repo tests: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cmd := exec.Command(
		bin,
		"--bind", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"--maxmemory-policy", "noeviction",
		"--appendonly", "yes",
		"--dir", t.TempDir(),
		"--loglevel", "warning",
	)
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
			if err := queue.VerifyValkeyPolicy(context.Background(), client, queue.PolicyNoEviction); err != nil {
				t.Fatalf("durable Valkey policy check failed: %v", err)
			}
			return client
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("valkey-server on %s did not become ready", addr)
	return nil
}

func strPtr(s string) *string { return &s }

type stubAppLookup struct {
	apps map[string]workflows.AppScope
}

func (l stubAppLookup) GetAppScope(_ context.Context, appID string) (workflows.AppScope, error) {
	s, ok := l.apps[appID]
	if !ok {
		return workflows.AppScope{}, workflows.ErrNotFound
	}
	return s, nil
}

type stubAuthz struct {
	scopes map[string]workflows.ScopeFilter
}

func (a stubAuthz) AllowedScope(_ context.Context, userID string) (workflows.ScopeFilter, error) {
	return a.scopes[userID].Clone(), nil
}

func (a stubAuthz) CanAccess(_ context.Context, userID, _, zoneID string, subzoneID *string) (bool, error) {
	sf := a.scopes[userID]
	if zoneID == "" {
		return sf.All, nil
	}
	return sf.Allows(zoneID, subzoneID), nil
}

type inspectingTxRunner struct {
	inner     workflows.TxRunner
	beforeEnd func(ctx context.Context) error
}

func (r inspectingTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx workflows.TxHooks) error) error {
	return r.inner.RunInTx(ctx, func(ctx context.Context, tx workflows.TxHooks) error {
		if err := fn(ctx, tx); err != nil {
			return err
		}
		if r.beforeEnd != nil {
			return r.beforeEnd(ctx)
		}
		return nil
	})
}

func TestPostgresStoreWorkflowCRUDAndConcurrentIdempotency(t *testing.T) {
	pool := startEphemeralPostgres(t)
	store := repo.NewPostgresStore(pool)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Microsecond)
	wf := workflows.Workflow{
		ID:             "wf_001",
		Kind:           workflows.KindDeployApp,
		Status:         workflows.StatusPending,
		IdempotencyKey: "deploy-app1-v1",
		AppID:          "app_1",
		NodeID:         "node_1",
		ZoneID:         "zone_1",
		SubzoneID:      strPtr("sub_1"),
		SubmittedBy:    "user_1",
		Payload:        json.RawMessage(`{"git_ref":"main","commit_sha":"deadbeef"}`),
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	// First insert creates the row.
	saved, created, err := store.CreateOrGetByIdempotencyKey(ctx, wf)
	if err != nil || !created {
		t.Fatalf("first CreateOrGetByIdempotencyKey: created=%v err=%v", created, err)
	}
	if saved.ID != wf.ID || saved.Status != workflows.StatusPending || saved.ZoneID != "zone_1" ||
		saved.SubzoneID == nil || *saved.SubzoneID != "sub_1" || saved.SubmittedBy != "user_1" {
		t.Fatalf("unexpected saved workflow: %+v", saved)
	}

	// Second call with same idempotency_key returns existing row without error.
	dup := wf
	dup.ID = "wf_duplicate_ignored"
	existing, created, err := store.CreateOrGetByIdempotencyKey(ctx, dup)
	if err != nil || created {
		t.Fatalf("replay CreateOrGetByIdempotencyKey: created=%v err=%v", created, err)
	}
	if existing.ID != wf.ID {
		t.Fatalf("expected existing ID %q, got %q", wf.ID, existing.ID)
	}

	// Concurrent race with 10 goroutines on same idempotency key: exactly 1 created, 9 existing.
	const workers = 10
	var createdCount atomic.Int64
	ids := make([]string, workers)
	errs := make([]error, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			<-start
			got, wasCreated, err := store.CreateOrGetByIdempotencyKey(ctx, workflows.Workflow{
				ID:             fmt.Sprintf("wf_race_%d", idx),
				Kind:           workflows.KindInstallRuntime,
				Status:         workflows.StatusPending,
				IdempotencyKey: "race-idem-key",
				NodeID:         "node_1",
				SubmittedBy:    "admin",
				CreatedAt:      now,
				UpdatedAt:      now,
			})
			errs[idx] = err
			if err == nil {
				ids[idx] = got.ID
				if wasCreated {
					createdCount.Add(1)
				}
			}
		}(i)
	}
	close(start)
	wg.Wait()

	for i, e := range errs {
		if e != nil {
			t.Fatalf("worker %d failed: %v", i, e)
		}
	}
	if createdCount.Load() != 1 {
		t.Fatalf("expected exactly 1 created=true across %d concurrent calls, got %d", workers, createdCount.Load())
	}
	for i := 1; i < workers; i++ {
		if ids[i] != ids[0] {
			t.Fatalf("concurrent workers observed divergent workflow IDs: %q vs %q", ids[0], ids[i])
		}
	}

	// GetByID & ListByAppID.
	gotByID, err := store.GetByID(ctx, wf.ID)
	if err != nil || gotByID.ID != wf.ID {
		t.Fatalf("GetByID unexpected: %+v err=%v", gotByID, err)
	}
	var gotPayload map[string]string
	if err := json.Unmarshal(gotByID.Payload, &gotPayload); err != nil || gotPayload["git_ref"] != "main" || gotPayload["commit_sha"] != "deadbeef" {
		t.Fatalf("GetByID payload mismatch: raw=%s parsed=%+v err=%v", string(gotByID.Payload), gotPayload, err)
	}
	if _, err := store.GetByID(ctx, "wf_missing"); !errors.Is(err, workflows.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing workflow, got %v", err)
	}

	// Second workflow on app_1 to verify chronological ordering in ListByAppID.
	_, _, err = store.CreateOrGetByIdempotencyKey(ctx, workflows.Workflow{
		ID:             "wf_002",
		Kind:           workflows.KindRollbackApp,
		Status:         workflows.StatusPending,
		IdempotencyKey: "rollback-app1-v1",
		AppID:          "app_1",
		NodeID:         "node_1",
		ZoneID:         "zone_1",
		SubmittedBy:    "user_1",
		CreatedAt:      now.Add(time.Second),
		UpdatedAt:      now.Add(time.Second),
	})
	if err != nil {
		t.Fatalf("insert second app workflow: %v", err)
	}
	list, err := store.ListByAppID(ctx, "app_1")
	if err != nil || len(list) != 2 || list[0].ID != "wf_001" || list[1].ID != "wf_002" {
		t.Fatalf("unexpected ListByAppID: %+v err=%v", list, err)
	}
}

func TestWorkflowDurablePersistenceAndPostCommitStreamEnqueue(t *testing.T) {
	pool := startEphemeralPostgres(t)
	valkeyClient := startEphemeralDurableValkey(t)
	ctx := context.Background()

	pgStore := repo.NewPostgresStore(pool)
	txRunner := repo.NewTxRunner(db.NewTxManager(pool, nil, nil))
	streamQueue := queue.NewRedisStreamQueue(valkeyClient)
	enqueuer := repo.NewStreamEnqueuer(streamQueue)

	apps := stubAppLookup{apps: map[string]workflows.AppScope{
		"app-zone": {AppID: "app-zone", ZoneID: "zone-1", TargetNodeID: "node-1"},
		"app-sub1": {AppID: "app-sub1", ZoneID: "zone-1", SubzoneID: strPtr("sub-1"), TargetNodeID: "node-1"},
	}}
	authz := stubAuthz{scopes: map[string]workflows.ScopeFilter{
		"admin":          {All: true},
		"zone-only-user": {ZoneOnlyIDs: []string{"zone-1"}},
		"sub1-only-user": {SubzoneOnly: []workflows.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
	}}

	// 1. Verify stream is NOT written before DB commit, and IS written after DB commit.
	var streamLenInsideTx int64 = -1
	svcInspect := workflows.NewService(workflows.Dependencies{
		Store: pgStore,
		TxRunner: inspectingTxRunner{
			inner: txRunner,
			beforeEnd: func(ctx context.Context) error {
				n, err := valkeyClient.XLen(ctx, workflows.WorkflowStreamName).Result()
				if err != nil {
					return err
				}
				streamLenInsideTx = n
				return nil
			},
		},
		Enqueuer:   enqueuer,
		AppLookup:  apps,
		Authorizer: authz,
	})

	wf, err := svcInspect.SubmitDeploy(ctx, "sub1-only-user", "app-sub1", workflows.DeployRequest{
		IdempotencyKey: "deploy-sub1-001",
		GitRef:         "main",
		CommitSHA:      "abc123",
	})
	if err != nil {
		t.Fatalf("SubmitDeploy failed: %v", err)
	}
	if streamLenInsideTx != 0 {
		t.Fatalf("expected 0 entries in %s BEFORE DB commit, saw %d", workflows.WorkflowStreamName, streamLenInsideTx)
	}

	// Verify durable PostgreSQL row exists.
	persisted, err := pgStore.GetByID(ctx, wf.ID)
	if err != nil || persisted.IdempotencyKey != "deploy-sub1-001" {
		t.Fatalf("expected durable workflow in PostgreSQL, got %+v err=%v", persisted, err)
	}

	// Verify stream entry exists in panel:workflows:v1 and decodes to valid WorkflowEnvelope.
	entries, err := valkeyClient.XRange(ctx, workflows.WorkflowStreamName, "-", "+").Result()
	if err != nil {
		t.Fatalf("XRange %s failed: %v", workflows.WorkflowStreamName, err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 stream entry after commit, got %d", len(entries))
	}
	rawPayload, ok := entries[0].Values["payload"].(string)
	if !ok {
		t.Fatalf("unexpected stream payload type: %T", entries[0].Values["payload"])
	}
	var env workflows.WorkflowEnvelope
	if err := json.Unmarshal([]byte(rawPayload), &env); err != nil {
		t.Fatalf("unmarshal WorkflowEnvelope: %v", err)
	}
	if env.WorkflowID != wf.ID || env.Kind != workflows.KindDeployApp || env.AppID != "app-sub1" || env.ZoneID != "zone-1" || env.SubzoneID == nil || *env.SubzoneID != "sub-1" {
		t.Fatalf("unexpected WorkflowEnvelope: %+v", env)
	}

	// 2. Idempotent replay inside real PG tx returns existing workflow with 0 extra stream entries.
	svc := workflows.NewService(workflows.Dependencies{
		Store:      pgStore,
		TxRunner:   txRunner,
		Enqueuer:   enqueuer,
		AppLookup:  apps,
		Authorizer: authz,
	})
	replayed, err := svc.SubmitDeploy(ctx, "sub1-only-user", "app-sub1", workflows.DeployRequest{
		IdempotencyKey: "deploy-sub1-001",
		GitRef:         "main",
	})
	if err != nil || replayed.ID != wf.ID {
		t.Fatalf("idempotent replay failed: %+v err=%v", replayed, err)
	}
	streamLen, err := valkeyClient.XLen(ctx, workflows.WorkflowStreamName).Result()
	if err != nil || streamLen != 1 {
		t.Fatalf("idempotent replay must not enqueue duplicate stream entries, len=%d err=%v", streamLen, err)
	}

	// 3. Cross-tenant idempotency key collision fails closed with ErrConflict and 0 extra stream entries.
	if _, err := svc.SubmitDeploy(ctx, "zone-only-user", "app-zone", workflows.DeployRequest{
		IdempotencyKey: "deploy-sub1-001",
	}); !errors.Is(err, workflows.ErrConflict) {
		t.Fatalf("expected ErrConflict on cross-tenant idempotency collision, got %v", err)
	}
	streamLen, err = valkeyClient.XLen(ctx, workflows.WorkflowStreamName).Result()
	if err != nil || streamLen != 1 {
		t.Fatalf("cross-tenant collision must not enqueue, len=%d err=%v", streamLen, err)
	}

	// 4. Rolled-back PG transaction rolls back orchestrator_workflows row AND discards stream enqueue.
	svcFail := workflows.NewService(workflows.Dependencies{
		Store: pgStore,
		TxRunner: inspectingTxRunner{
			inner: txRunner,
			beforeEnd: func(context.Context) error {
				return errors.New("simulated tx failure before commit")
			},
		},
		Enqueuer:   enqueuer,
		AppLookup:  apps,
		Authorizer: authz,
	})
	if _, err := svcFail.SubmitNodeWorkflow(ctx, "admin", workflows.NodeWorkflowRequest{
		Kind:           workflows.KindInstallRuntime,
		NodeID:         "node-1",
		IdempotencyKey: "will-rollback-node-wf",
		Payload:        map[string]any{"provider": "go", "version": "1.24.1"},
	}); err == nil {
		t.Fatalf("expected rollback error")
	}

	var rolledBackCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM orchestrator_workflows WHERE idempotency_key = 'will-rollback-node-wf'`).Scan(&rolledBackCount); err != nil {
		t.Fatalf("count rolled-back workflow: %v", err)
	}
	if rolledBackCount != 0 {
		t.Fatalf("expected rolled-back workflow to be absent from PG, got %d", rolledBackCount)
	}
	streamLen, err = valkeyClient.XLen(ctx, workflows.WorkflowStreamName).Result()
	if err != nil || streamLen != 1 {
		t.Fatalf("rolled-back tx must NOT enqueue onto %s, len=%d err=%v", workflows.WorkflowStreamName, streamLen, err)
	}

	// 5. Verify a node workflow succeeds end-to-end and consumer group can read & ack it.
	nodeWF, err := svc.SubmitNodeWorkflow(ctx, "admin", workflows.NodeWorkflowRequest{
		Kind:           workflows.KindReconcileNodeDrift,
		NodeID:         "node-1",
		IdempotencyKey: "drift-node1-001",
		Payload:        map[string]any{"dry_run": false},
	})
	if err != nil || nodeWF.Kind != workflows.KindReconcileNodeDrift {
		t.Fatalf("SubmitNodeWorkflow failed: %+v err=%v", nodeWF, err)
	}

	if err := streamQueue.EnsureGroup(ctx, workflows.WorkflowStreamName, "orchestrator"); err != nil {
		t.Fatalf("EnsureGroup: %v", err)
	}
	msgs, err := streamQueue.ReadGroup(ctx, workflows.WorkflowStreamName, "orchestrator", "worker-1", 10, 500*time.Millisecond)
	if err != nil || len(msgs) != 2 {
		t.Fatalf("expected 2 stream messages in consumer group, got %d err=%v", len(msgs), err)
	}
	if err := streamQueue.Ack(ctx, workflows.WorkflowStreamName, "orchestrator", msgs[0].ID, msgs[1].ID); err != nil {
		t.Fatalf("Ack failed: %v", err)
	}
}
