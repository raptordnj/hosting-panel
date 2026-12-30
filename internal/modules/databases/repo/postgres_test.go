package repo_test

import (
	"context"
	"crypto/rand"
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
	"github.com/hosting-panel/hosting-panel/internal/modules/databases"
	"github.com/hosting-panel/hosting-panel/internal/modules/databases/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func startEphemeralPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()
	if _, err := exec.LookPath("initdb"); err != nil {
		t.Skipf("initdb not available: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Skipf("pg_ctl not available: %v", err)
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

	if out, err := exec.Command("initdb", "-D", dataDir, "--no-sync", "-A", "trust", "-U", "postgres").CombinedOutput(); err != nil {
		t.Fatalf("initdb failed: %v\n%s", err, string(out))
	}
	opts := fmt.Sprintf("-p %d -h 127.0.0.1 -k %s -F", port, sockDir)
	if out, err := exec.Command("pg_ctl", "-D", dataDir, "-l", logFile, "-o", opts, "start").CombinedOutput(); err != nil {
		t.Fatalf("pg_ctl start failed: %v\n%s", err, string(out))
	}
	t.Cleanup(func() {
		_ = exec.Command("pg_ctl", "-D", dataDir, "-m", "immediate", "stop").Run()
	})

	dsn := "postgres://postgres@127.0.0.1:" + strconv.Itoa(port) + "/postgres?sslmode=disable"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := db.OpenPool(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPool: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	return pool
}

func startEphemeralCacheValkey(t *testing.T) *redis.Client {
	t.Helper()
	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Skipf("valkey-server not available: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cmd := exec.Command(bin,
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

	client := redis.NewClient(&redis.Options{Addr: fmt.Sprintf("127.0.0.1:%d", port)})
	t.Cleanup(func() { _ = client.Close() })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		err := client.Ping(ctx).Err()
		cancel()
		if err == nil {
			return client
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("valkey-server did not become ready in time")
	return nil
}

type noopAuthz struct{}

func (noopAuthz) AllowedScope(context.Context, string) (databases.ScopeFilter, error) {
	return databases.ScopeFilter{All: true}, nil
}
func (noopAuthz) CanAccess(context.Context, string, string, string, *string) (bool, error) {
	return true, nil
}

type staticAppLookup struct{ scope databases.AppScope }

func (s staticAppLookup) GetAppScope(_ context.Context, appID string) (databases.AppScope, error) {
	if appID != s.scope.AppID {
		return databases.AppScope{}, databases.ErrNotFound
	}
	return s.scope, nil
}

type fakeAgent struct{}

func (fakeAgent) ProvisionDatabase(_ context.Context, _ string, req *agentv1.ProvisionDatabaseRequest) (*agentv1.ProvisionDatabaseResponse, error) {
	return &agentv1.ProvisionDatabaseResponse{
		DatabaseName: req.GetDatabaseName(),
		Username:     req.GetUsername(),
		Host:         req.GetHost(),
		Port:         req.GetPort(),
		Created:      true,
	}, nil
}
func (fakeAgent) DropDatabase(_ context.Context, _ string, _ *agentv1.DropDatabaseRequest) (*agentv1.DropDatabaseResponse, error) {
	return &agentv1.DropDatabaseResponse{Dropped: true}, nil
}
func (fakeAgent) DumpDatabase(_ context.Context, _ string, req *agentv1.DumpDatabaseRequest) (*agentv1.DumpDatabaseResponse, error) {
	return &agentv1.DumpDatabaseResponse{OutputPath: req.GetOutputPath(), SizeBytes: 128}, nil
}
func (fakeAgent) RestoreDatabase(_ context.Context, _ string, _ *agentv1.RestoreDatabaseRequest) (*agentv1.RestoreDatabaseResponse, error) {
	return &agentv1.RestoreDatabaseResponse{Restored: true}, nil
}

type countingPostgresStore struct {
	*repo.PostgresStore
	listCalls atomic.Int64
}

func (c *countingPostgresStore) ListAttachments(ctx context.Context, appID string) ([]databases.DatabaseAttachment, error) {
	c.listCalls.Add(1)
	return c.PostgresStore.ListAttachments(ctx, appID)
}

func TestPostgresStoreTwoTierCacheAndPostCommitInvalidation(t *testing.T) {
	pool := startEphemeralPostgres(t)
	valkey := startEphemeralCacheValkey(t)
	ctx := context.Background()

	// Seed an application row to satisfy apps_db_attachments FK.
	_, err := pool.Exec(ctx, `
		INSERT INTO apps_applications (id, zone_id, slug, name, runtime_provider, target_node_id, build_node_id)
		VALUES ('app_pg_1', 'zone_1', 'pg-app', 'PG App', 'go', 'node_1', 'node_1')
	`)
	if err != nil {
		t.Fatalf("seed app: %v", err)
	}

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}

	// Set up two replicas sharing Valkey L2 + Pub/Sub invalidation.
	c1 := cache.NewTwoTierCache(valkey, cache.Options{InstanceID: "replica-1"})
	inv1 := cache.NewRedisInvalidator(c1, valkey)
	c2 := cache.NewTwoTierCache(valkey, cache.Options{InstanceID: "replica-2"})
	inv2 := cache.NewRedisInvalidator(c2, valkey)

	subCtx, cancelSub := context.WithCancel(ctx)
	defer cancelSub()
	if err := inv2.StartSubscriber(subCtx); err != nil {
		t.Fatalf("inv2.StartSubscriber: %v", err)
	}

	pgStore := &countingPostgresStore{PostgresStore: repo.NewPostgresStore(pool)}
	txMgr := db.NewTxManager(pool, inv1, nil)
	txRunner := repo.NewTxRunner(txMgr)

	cache1 := repo.NewDBCacheAdapter(c1, inv1, repo.CacheOptions{})
	cache2 := repo.NewDBCacheAdapter(c2, inv2, repo.CacheOptions{})

	svc1 := databases.NewService(databases.Dependencies{
		Store:      pgStore,
		Authorizer: noopAuthz{},
		Apps:       staticAppLookup{scope: databases.AppScope{AppID: "app_pg_1", ZoneID: "zone_1", NodeID: "node_1"}},
		NodeAgent:  fakeAgent{},
		Cache:      cache1,
		TxRunner:   txRunner,
		Encryptor:  enc,
	})
	svc2 := databases.NewService(databases.Dependencies{
		Store:      pgStore,
		Authorizer: noopAuthz{},
		Apps:       staticAppLookup{scope: databases.AppScope{AppID: "app_pg_1", ZoneID: "zone_1", NodeID: "node_1"}},
		NodeAgent:  fakeAgent{},
		Cache:      cache2,
		TxRunner:   txRunner,
		Encryptor:  enc,
	})

	// Warm replica 1 and replica 2 L1 caches (replica 2 should hit Valkey L2 without hitting Postgres!).
	if list, err := svc1.ListDatabases(ctx, "admin", "app_pg_1"); err != nil || len(list) != 0 {
		t.Fatalf("svc1 initial list: %+v, err=%v", list, err)
	}
	if got := pgStore.listCalls.Load(); got != 1 {
		t.Fatalf("expected 1 Postgres read, got %d", got)
	}
	if list, err := svc2.ListDatabases(ctx, "admin", "app_pg_1"); err != nil || len(list) != 0 {
		t.Fatalf("svc2 L2-warm list: %+v, err=%v", list, err)
	}
	if got := pgStore.listCalls.Load(); got != 1 {
		t.Fatalf("expected 0 extra Postgres reads when replica 2 hits L2 Valkey, got %d", got)
	}

	// Provision postgres + mariadb databases via svc1 -> commits tx and broadcasts Pub/Sub invalidation to replica 2.
	createdPG, err := svc1.CreateDatabase(ctx, "admin", "app_pg_1", databases.CreateDatabaseRequest{
		Engine:       "postgres",
		DatabaseName: "orders_pg",
		Username:     "orders_user",
		EnvVarName:   "DATABASE_URL",
	})
	if err != nil {
		t.Fatalf("CreateDatabase postgres: %v", err)
	}
	createdMaria, err := svc1.CreateDatabase(ctx, "admin", "app_pg_1", databases.CreateDatabaseRequest{
		Engine:       "mariadb",
		DatabaseName: "legacy_maria",
		Username:     "legacy_user",
		EnvVarName:   "LEGACY_DB_URL",
	})
	if err != nil {
		t.Fatalf("CreateDatabase mariadb: %v", err)
	}

	// Duplicate DB name rejected with ErrConflict.
	if _, err := svc1.CreateDatabase(ctx, "admin", "app_pg_1", databases.CreateDatabaseRequest{
		Engine:       "postgres",
		DatabaseName: "orders_pg",
		Username:     "other_user",
		EnvVarName:   "OTHER_DB_URL",
	}); !errors.Is(err, databases.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate database name, got %v", err)
	}

	// Wait briefly for Pub/Sub L1 invalidation on replica 2.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && inv2.RemoteInvalidationsCount() == 0 {
		time.Sleep(15 * time.Millisecond)
	}
	if inv2.RemoteInvalidationsCount() == 0 {
		t.Fatalf("replica 2 did not receive Pub/Sub L1 invalidation")
	}

	// Replica 2 must now see both databases (with mariadb engine preserved).
	list2, err := svc2.ListDatabases(ctx, "admin", "app_pg_1")
	if err != nil || len(list2) != 2 {
		t.Fatalf("svc2 list after invalidation = %+v, err=%v", list2, err)
	}
	if list2[0].Engine != databases.EnginePostgres || list2[1].Engine != databases.EngineMariaDB {
		t.Fatalf("unexpected engines from postgres store: %+v", list2)
	}

	// Rotate password and verify persisted ciphertext changed.
	beforeRec, err := pgStore.GetAttachment(ctx, "app_pg_1", createdPG.ID)
	if err != nil {
		t.Fatalf("GetAttachment before rotate: %v", err)
	}
	rotated, err := svc1.RotatePassword(ctx, "admin", "app_pg_1", createdPG.ID)
	if err != nil {
		t.Fatalf("RotatePassword: %v", err)
	}
	afterRec, err := pgStore.GetAttachment(ctx, "app_pg_1", createdPG.ID)
	if err != nil {
		t.Fatalf("GetAttachment after rotate: %v", err)
	}
	pt, err := enc.Decrypt(afterRec.ConnectionCiphertext)
	if err != nil || string(pt) != rotated.ConnectionDSN {
		t.Fatalf("rotated ciphertext decrypt mismatch: %q vs %q, err=%v", string(pt), rotated.ConnectionDSN, err)
	}
	if string(beforeRec.ConnectionCiphertext) == string(afterRec.ConnectionCiphertext) {
		t.Fatalf("ciphertext did not change on password rotation")
	}

	// Delete mariadb attachment and verify count drops to 1.
	if err := svc1.DeleteDatabase(ctx, "admin", "app_pg_1", createdMaria.ID); err != nil {
		t.Fatalf("DeleteDatabase: %v", err)
	}
	finalList, err := svc1.ListDatabases(ctx, "admin", "app_pg_1")
	if err != nil || len(finalList) != 1 || finalList[0].ID != createdPG.ID {
		t.Fatalf("unexpected final list: %+v, err=%v", finalList, err)
	}
}
