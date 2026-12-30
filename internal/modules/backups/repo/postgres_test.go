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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/backups"
	"github.com/hosting-panel/hosting-panel/internal/modules/backups/repo"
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

func (noopAuthz) AllowedScope(context.Context, string) (backups.ScopeFilter, error) {
	return backups.ScopeFilter{All: true}, nil
}
func (noopAuthz) CanAccess(context.Context, string, string, string, *string) (bool, error) {
	return true, nil
}

type staticAppLookup struct{ scope backups.AppScope }

func (s staticAppLookup) GetAppScope(_ context.Context, appID string) (backups.AppScope, error) {
	if appID != s.scope.AppID {
		return backups.AppScope{}, backups.ErrNotFound
	}
	return s.scope, nil
}

type fakeAgent struct{}

func (fakeAgent) CreateAppBackup(_ context.Context, _ string, req *agentv1.CreateAppBackupRequest) (*agentv1.CreateAppBackupResponse, error) {
	return &agentv1.CreateAppBackupResponse{
		SnapshotId:        req.GetSnapshotId(),
		StoragePath:       "/var/lib/hosting-panel/backups/" + req.GetSnapshotId() + ".tar.gz.enc",
		SizeBytes:         2048,
		Sha256:            strings.Repeat("e", 64),
		Encrypted:         true,
		CompletedAtUnixMs: time.Now().UTC().UnixMilli(),
	}, nil
}
func (fakeAgent) RestoreAppBackup(_ context.Context, _ string, _ *agentv1.RestoreAppBackupRequest) (*agentv1.RestoreAppBackupResponse, error) {
	return &agentv1.RestoreAppBackupResponse{Restored: true, FilesRestored: 10, DatabasesRestored: 1}, nil
}

type countingPostgresStore struct {
	*repo.PostgresStore
	listTargetCalls atomic.Int64
	getPolicyCalls  atomic.Int64
}

func (c *countingPostgresStore) ListTargetRecords(ctx context.Context) ([]backups.BackupTargetRecord, error) {
	c.listTargetCalls.Add(1)
	return c.PostgresStore.ListTargetRecords(ctx)
}

func (c *countingPostgresStore) GetPolicy(ctx context.Context, appID string) (backups.BackupPolicy, error) {
	c.getPolicyCalls.Add(1)
	return c.PostgresStore.GetPolicy(ctx, appID)
}

func TestPostgresStoreTwoTierCachePostCommitInvalidationAndPubSub(t *testing.T) {
	pool := startEphemeralPostgres(t)
	valkey := startEphemeralCacheValkey(t)
	ctx := context.Background()

	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	enc, err := crypto.NewEncryptor(kek)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	bkey := make([]byte, 32)
	_, _ = rand.Read(bkey)

	c1 := cache.NewTwoTierCache(valkey, cache.Options{InstanceID: "backups-r1"})
	inv1 := cache.NewRedisInvalidator(c1, valkey)
	c2 := cache.NewTwoTierCache(valkey, cache.Options{InstanceID: "backups-r2"})
	inv2 := cache.NewRedisInvalidator(c2, valkey)

	subCtx, cancelSub := context.WithCancel(ctx)
	defer cancelSub()
	if err := inv2.StartSubscriber(subCtx); err != nil {
		t.Fatalf("inv2.StartSubscriber: %v", err)
	}

	pgStore := &countingPostgresStore{PostgresStore: repo.NewPostgresStore(pool)}
	txRunner := repo.NewTxRunner(db.NewTxManager(pool, inv1, nil))

	appScope := backups.AppScope{AppID: "app_bk_1", ZoneID: "zone_1", NodeID: "node_1"}
	svc1 := backups.NewService(backups.Dependencies{
		Store:               pgStore,
		Authorizer:          noopAuthz{},
		Apps:                staticAppLookup{scope: appScope},
		NodeAgent:           fakeAgent{},
		Cache:               repo.NewBackupCacheAdapter(c1, inv1, repo.CacheOptions{}),
		TxRunner:            txRunner,
		Encryptor:           enc,
		BackupEncryptionKey: bkey,
	})
	svc2 := backups.NewService(backups.Dependencies{
		Store:               pgStore,
		Authorizer:          noopAuthz{},
		Apps:                staticAppLookup{scope: appScope},
		NodeAgent:           fakeAgent{},
		Cache:               repo.NewBackupCacheAdapter(c2, inv2, repo.CacheOptions{}),
		TxRunner:            txRunner,
		Encryptor:           enc,
		BackupEncryptionKey: bkey,
	})

	// Warm replica 1 & 2 targets cache (replica 2 hits Valkey L2 -> 0 extra Postgres queries).
	if list, err := svc1.ListTargets(ctx, "admin"); err != nil || len(list) != 0 {
		t.Fatalf("initial ListTargets: %+v, err=%v", list, err)
	}
	if list, err := svc2.ListTargets(ctx, "admin"); err != nil || len(list) != 0 {
		t.Fatalf("replica 2 L2 ListTargets: %+v, err=%v", list, err)
	}
	if got := pgStore.listTargetCalls.Load(); got != 1 {
		t.Fatalf("expected 1 Postgres target query across both replicas, got %d", got)
	}

	// Create local + S3 targets via svc1 -> broadcasts L1 invalidation to replica 2.
	t1, err := svc1.CreateTarget(ctx, "admin", backups.CreateTargetRequest{
		Name:      "local-store",
		Kind:      backups.TargetKindLocal,
		Config:    backups.TargetConfig{LocalPath: "/var/lib/hosting-panel/backups"},
		IsDefault: true,
	})
	if err != nil {
		t.Fatalf("CreateTarget local: %v", err)
	}
	t2, err := svc1.CreateTarget(ctx, "admin", backups.CreateTargetRequest{
		Name: "b2-offsite",
		Kind: backups.TargetKindS3,
		Config: backups.TargetConfig{
			Endpoint:        "https://s3.us-west-004.backblazeb2.com",
			Region:          "us-west-004",
			Bucket:          "offsite-b2-bucket",
			AccessKeyID:     "B2_KEY_ID",
			SecretAccessKey: "B2_APP_KEY",
		},
		IsDefault: true, // Atomically replaces t1 as default
	})
	if err != nil {
		t.Fatalf("CreateTarget s3: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && inv2.RemoteInvalidationsCount() == 0 {
		time.Sleep(15 * time.Millisecond)
	}
	if inv2.RemoteInvalidationsCount() == 0 {
		t.Fatalf("replica 2 did not receive Pub/Sub L1 invalidation")
	}

	targets2, err := svc2.ListTargets(ctx, "admin")
	if err != nil || len(targets2) != 2 {
		t.Fatalf("replica 2 targets after invalidation = %+v, err=%v", targets2, err)
	}
	if targets2[0].ID != t2.ID || !targets2[0].IsDefault || targets2[1].IsDefault {
		t.Fatalf("expected t2 to be sole default target, got %+v", targets2)
	}

	// Policy negative cache -> upsert -> post-commit invalidation -> update in place.
	if _, err := svc1.GetPolicy(ctx, "admin", "app_bk_1"); !errors.Is(err, backups.ErrNotFound) {
		t.Fatalf("initial GetPolicy = %v, want ErrNotFound", err)
	}
	if _, err := svc2.GetPolicy(ctx, "admin", "app_bk_1"); !errors.Is(err, backups.ErrNotFound) {
		t.Fatalf("replica 2 negative-cached GetPolicy = %v, want ErrNotFound", err)
	}
	if got := pgStore.getPolicyCalls.Load(); got != 1 {
		t.Fatalf("expected 1 Postgres policy query for negative cache, got %d", got)
	}

	pol1, err := svc1.UpsertPolicy(ctx, "admin", "app_bk_1", backups.UpsertPolicyRequest{
		TargetID:       t2.ID,
		Schedule:       "0 3 * * *",
		RetentionCount: 10,
	})
	if err != nil {
		t.Fatalf("UpsertPolicy 1: %v", err)
	}
	pol2, err := svc1.UpsertPolicy(ctx, "admin", "app_bk_1", backups.UpsertPolicyRequest{
		TargetID:       t2.ID,
		Schedule:       "@weekly",
		RetentionCount: 4,
	})
	if err != nil {
		t.Fatalf("UpsertPolicy 2: %v", err)
	}
	if pol2.ID != pol1.ID || pol2.Schedule != "@weekly" || pol2.RetentionCount != 4 {
		t.Fatalf("expected in-place policy upsert preserving ID, got %+v vs %+v", pol2, pol1)
	}

	// Target t2 referenced by policy -> FK RESTRICT returns ErrConflict.
	if err := svc1.DeleteTarget(ctx, "admin", t2.ID); !errors.Is(err, backups.ErrConflict) {
		t.Fatalf("DeleteTarget in use = %v, want ErrConflict", err)
	}
	// Target t1 unused -> deletes cleanly.
	if err := svc1.DeleteTarget(ctx, "admin", t1.ID); err != nil {
		t.Fatalf("DeleteTarget unused t1: %v", err)
	}

	// Snapshots CRUD + Restore against Postgres.
	snap, err := svc1.CreateSnapshot(ctx, "admin", "app_bk_1", backups.TriggerBackupRequest{})
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	snaps, err := svc1.ListSnapshots(ctx, "admin", "app_bk_1")
	if err != nil || len(snaps) != 1 || snaps[0].ID != snap.ID {
		t.Fatalf("ListSnapshots = %+v, err=%v", snaps, err)
	}
	if res, err := svc1.RestoreSnapshot(ctx, "admin", "app_bk_1", snap.ID, backups.RestoreBackupRequest{}); err != nil || !res.Restored {
		t.Fatalf("RestoreSnapshot = %+v, err=%v", res, err)
	}
	if err := svc1.DeleteSnapshot(ctx, "admin", "app_bk_1", snap.ID); err != nil {
		t.Fatalf("DeleteSnapshot: %v", err)
	}
	snapsAfter, err := svc1.ListSnapshots(ctx, "admin", "app_bk_1")
	if err != nil || len(snapsAfter) != 0 {
		t.Fatalf("expected 0 snapshots after delete, got %+v, err=%v", snapsAfter, err)
	}
}
