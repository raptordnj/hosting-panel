package repo_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/cron"
	"github.com/hosting-panel/hosting-panel/internal/modules/cron/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func startEphemeralPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required for cron/repo tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for cron/repo tests: %v", err)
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

func startEphemeralCacheValkey(t *testing.T) *redis.Client {
	t.Helper()

	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server is required for cron/repo tests: %v", err)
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
		"--maxmemory-policy", "allkeys-lru",
		"--save", "",
		"--appendonly", "no",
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
			return client
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("valkey-server on %s did not become ready", addr)
	return nil
}

type allowAllAuthz struct{}

func (allowAllAuthz) AllowedScope(context.Context, string) (cron.ScopeFilter, error) {
	return cron.ScopeFilter{All: true}, nil
}
func (allowAllAuthz) CanAccess(context.Context, string, string, string, *string) (bool, error) {
	return true, nil
}

type staticAppLookup struct{ appID string }

func (l staticAppLookup) GetAppScope(context.Context, string) (cron.AppScope, error) {
	return cron.AppScope{
		AppID:   l.appID,
		ShortID: "pg01",
		ZoneID:  "zone-1",
		NodeID:  "node-1",
	}, nil
}

type noopAgent struct{}

func (noopAgent) ApplyCronUnit(context.Context, string, *agentv1.ApplyCronUnitRequest) (*agentv1.ApplyCronUnitResponse, error) {
	return &agentv1.ApplyCronUnitResponse{Enabled: true}, nil
}
func (noopAgent) RemoveCronUnit(context.Context, string, *agentv1.RemoveCronUnitRequest) (*agentv1.RemoveCronUnitResponse, error) {
	return &agentv1.RemoveCronUnitResponse{Removed: true}, nil
}
func (noopAgent) RunCronNow(context.Context, string, *agentv1.RunCronNowRequest) (*agentv1.RunCronNowResponse, error) {
	now := time.Now().UTC()
	return &agentv1.RunCronNowResponse{
		ExitCode:         0,
		Output:           "pg cron run ok\n",
		StartedAtUnixMs:  now.Add(-100 * time.Millisecond).UnixMilli(),
		FinishedAtUnixMs: now.UnixMilli(),
	}, nil
}

type countingPGStore struct {
	cron.Store
	listJobsCalls atomic.Int64
	listRunsCalls atomic.Int64
}

func (s *countingPGStore) ListJobs(ctx context.Context, appID string) ([]cron.CronJob, error) {
	s.listJobsCalls.Add(1)
	return s.Store.ListJobs(ctx, appID)
}

func (s *countingPGStore) ListRuns(ctx context.Context, appID, jobID string, limit int) ([]cron.CronRun, error) {
	s.listRunsCalls.Add(1)
	return s.Store.ListRuns(ctx, appID, jobID, limit)
}

func TestPostgresStoreTwoTierCachePubSubEvictionAndLiveRuns(t *testing.T) {
	pool := startEphemeralPostgres(t)
	valkey := startEphemeralCacheValkey(t)
	ctx := context.Background()

	// Two stateless API replicas sharing L2 Cache Valkey + Pub/Sub L1 sync.
	cacheA := cache.NewTwoTierCache(valkey, cache.Options{InstanceID: "cron-replica-a"})
	invA := cache.NewRedisInvalidator(cacheA, valkey)
	cacheB := cache.NewTwoTierCache(valkey, cache.Options{InstanceID: "cron-replica-b"})
	invB := cache.NewRedisInvalidator(cacheB, valkey)

	subCtx, cancelSub := context.WithCancel(ctx)
	t.Cleanup(cancelSub)
	if err := invA.StartSubscriber(subCtx); err != nil {
		t.Fatalf("StartSubscriber A: %v", err)
	}
	if err := invB.StartSubscriber(subCtx); err != nil {
		t.Fatalf("StartSubscriber B: %v", err)
	}

	pgStore := repo.NewPostgresStore(pool)
	cStoreA := &countingPGStore{Store: pgStore}
	cStoreB := &countingPGStore{Store: pgStore}
	txMgr := db.NewTxManager(pool, invA, nil)
	txRunner := repo.NewTxRunner(txMgr)

	svcA := cron.NewService(cron.Dependencies{
		Store:      cStoreA,
		Authorizer: allowAllAuthz{},
		AppLookup:  staticAppLookup{appID: "app_cron_pg"},
		Agent:      noopAgent{},
		Cache:      repo.NewCacheAdapter(cacheA, invA, repo.CacheOptions{}),
		TxRunner:   txRunner,
	})
	svcB := cron.NewService(cron.Dependencies{
		Store:      cStoreB,
		Authorizer: allowAllAuthz{},
		AppLookup:  staticAppLookup{appID: "app_cron_pg"},
		Agent:      noopAgent{},
		Cache:      repo.NewCacheAdapter(cacheB, invB, repo.CacheOptions{}),
		TxRunner:   txRunner,
	})

	// 1. Create job on replica A.
	job, err := svcA.CreateJob(ctx, "admin", "app_cron_pg", cron.CreateJobRequest{
		Name:           "Nightly Vacuum",
		Schedule:       "0 3 * * *",
		CommandArgv:    []string{"/usr/bin/php", "artisan", "model:prune"},
		TimeoutSeconds: 600,
	})
	if err != nil {
		t.Fatalf("CreateJob: %v", err)
	}

	// 2. Warm L1 + L2 cache on replica A, verify 0 repeat SQL calls on A and 0 SQL calls on B (L2 hit).
	cStoreA.listJobsCalls.Store(0)
	cStoreB.listJobsCalls.Store(0)
	jobsA, err := svcA.ListJobs(ctx, "admin", "app_cron_pg")
	if err != nil || len(jobsA) != 1 || jobsA[0].ID != job.ID {
		t.Fatalf("svcA ListJobs: %+v err=%v", jobsA, err)
	}
	if _, err := svcA.ListJobs(ctx, "admin", "app_cron_pg"); err != nil {
		t.Fatalf("svcA repeat ListJobs: %v", err)
	}
	if got := cStoreA.listJobsCalls.Load(); got != 1 {
		t.Fatalf("expected 1 SQL load on replica A (0 repeat calls), got %d", got)
	}
	jobsB, err := svcB.ListJobs(ctx, "admin", "app_cron_pg")
	if err != nil || len(jobsB) != 1 {
		t.Fatalf("svcB ListJobs from L2: len=%d err=%v", len(jobsB), err)
	}
	if got := cStoreB.listJobsCalls.Load(); got != 0 {
		t.Fatalf("expected replica B to hit L2 Valkey with 0 SQL calls, got %d", got)
	}

	// 3. Rolled-back transaction must NOT evict cache!
	if rbErr := txRunner.RunInTx(ctx, func(_ context.Context, tx cron.TxContext) error {
		tx.DeferEvict([]string{cron.CacheKeyApp("app_cron_pg")}, []string{cron.CacheTagApp("app_cron_pg")})
		return errors.New("forced rollback")
	}); rbErr == nil {
		t.Fatal("expected rollback error")
	}
	if _, err := svcA.ListJobs(ctx, "admin", "app_cron_pg"); err != nil {
		t.Fatalf("svcA ListJobs after rollback: %v", err)
	}
	if got := cStoreA.listJobsCalls.Load(); got != 1 {
		t.Fatalf("rollback must NOT evict cache; expected 1 SQL call, got %d", got)
	}

	// 4. RunJobNow persists cron_runs + updates cron_jobs + evicts cron:app:v1 across replicas via Pub/Sub!
	beforeInv := invB.RemoteInvalidationsCount()
	run, err := svcA.RunJobNow(ctx, "admin", "app_cron_pg", job.ID)
	if err != nil {
		t.Fatalf("RunJobNow: %v", err)
	}
	if run.ExitCode == nil || *run.ExitCode != 0 {
		t.Fatalf("unexpected run: %+v", run)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if invB.RemoteInvalidationsCount() > beforeInv {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if invB.RemoteInvalidationsCount() <= beforeInv {
		t.Fatal("expected replica B to receive Valkey Pub/Sub L1 invalidation")
	}

	jobsBAfterRun, err := svcB.ListJobs(ctx, "admin", "app_cron_pg")
	if err != nil || len(jobsBAfterRun) != 1 || jobsBAfterRun[0].LastExitCode == nil || *jobsBAfterRun[0].LastExitCode != 0 {
		t.Fatalf("replica B expected updated last_exit_code=0 after Pub/Sub eviction, got %+v err=%v", jobsBAfterRun, err)
	}

	// 5. ListRuns bypasses cache completely (every call hits Postgres).
	cStoreB.listRunsCalls.Store(0)
	for i := 0; i < 3; i++ {
		runs, err := svcB.ListRuns(ctx, "admin", "app_cron_pg", job.ID, 10)
		if err != nil || len(runs) != 1 || runs[0].ID != run.ID {
			t.Fatalf("ListRuns #%d: %+v err=%v", i, runs, err)
		}
	}
	if got := cStoreB.listRunsCalls.Load(); got != 3 {
		t.Fatalf("ListRuns must bypass cache completely; expected 3 SQL calls, got %d", got)
	}

	// 6. DeleteJob cascades to cron_runs in PostgreSQL and evicts cache post-commit.
	if err := svcA.DeleteJob(ctx, "admin", "app_cron_pg", job.ID); err != nil {
		t.Fatalf("DeleteJob: %v", err)
	}
	var remainingRuns int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM cron_runs WHERE job_id = $1`, job.ID).Scan(&remainingRuns); err != nil {
		t.Fatalf("count remaining runs: %v", err)
	}
	if remainingRuns != 0 {
		t.Fatalf("expected ON DELETE CASCADE to delete cron_runs, got %d remaining", remainingRuns)
	}
}
