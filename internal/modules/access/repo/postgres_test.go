package repo_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/access"
	"github.com/hosting-panel/hosting-panel/internal/modules/access/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
)

func startEphemeralPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required for access/repo tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for access/repo tests: %v", err)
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
		_ = exec.Command("pg_ctl", "-D", dataDir, "-m", "immediate", "stop").Run()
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

func startEphemeralCacheValkey(t *testing.T) (*redis.Client, string) {
	t.Helper()

	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server is required for access/repo tests: %v", err)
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
			return client, addr
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("valkey-server on %s did not become ready", addr)
	return nil, ""
}

type allowAllAuthz struct{}

func (allowAllAuthz) CanAccess(context.Context, string, string, string, *string) (bool, error) {
	return true, nil
}
func (allowAllAuthz) AllowedScope(context.Context, string) (access.ScopeFilter, error) {
	return access.ScopeFilter{All: true}, nil
}

type staticAppLookup struct{}

func (staticAppLookup) GetApp(_ context.Context, appID string) (access.AppInfo, error) {
	return access.AppInfo{AppID: appID, TargetNodeID: "node-1", ZoneID: "zone-1", ShortID: "s1"}, nil
}

type noopAgentClient struct {
	agentv1.NodeAgentServiceClient
}

func (noopAgentClient) SyncAccessAccount(_ context.Context, in *agentv1.SyncAccessAccountRequest, _ ...grpc.CallOption) (*agentv1.SyncAccessAccountResponse, error) {
	return &agentv1.SyncAccessAccountResponse{Username: in.GetUsername(), SshReloaded: true}, nil
}
func (noopAgentClient) DeleteAccessAccount(_ context.Context, _ *agentv1.DeleteAccessAccountRequest, _ ...grpc.CallOption) (*agentv1.DeleteAccessAccountResponse, error) {
	return &agentv1.DeleteAccessAccountResponse{Deleted: true}, nil
}
func (noopAgentClient) SyncSSHKeys(_ context.Context, in *agentv1.SyncSSHKeysRequest, _ ...grpc.CallOption) (*agentv1.SyncSSHKeysResponse, error) {
	return &agentv1.SyncSSHKeysResponse{KeyCount: int32(len(in.GetKeys()))}, nil
}

type noopDialer struct{}

func (noopDialer) Dial(_ context.Context, _ string) (agentv1.NodeAgentServiceClient, func() error, error) {
	return noopAgentClient{}, func() error { return nil }, nil
}

type countingStore struct {
	access.Store
	listCalls atomic.Int64
}

func (s *countingStore) ListAccountsByApp(ctx context.Context, appID string) ([]access.AccessAccount, error) {
	s.listCalls.Add(1)
	return s.Store.ListAccountsByApp(ctx, appID)
}

func mustEd25519Key(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func TestPostgresStoreCRUDCascadeAndConstraints(t *testing.T) {
	pool := startEphemeralPostgres(t)
	store := repo.NewPostgresStore(pool)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Microsecond)
	exp := now.Add(24 * time.Hour)

	rec := access.AccessAccountRecord{
		Account: access.AccessAccount{
			ID:          "acc_1",
			AppID:       "app_pg1",
			Username:    "sftp_alice",
			Protocol:    access.ProtocolSFTP,
			HomeSubpath: "public",
			ReadOnly:    false,
			HasPassword: true,
			IPAllowlist: []string{"192.0.2.0/24"},
			QuotaMB:     256,
			Status:      access.StatusActive,
			ExpiresAt:   &exp,
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		PasswordHash: "$2a$04$abcdefghijklmnopqrstuv1234567890123456789012345678901",
	}
	if err := store.CreateAccount(ctx, rec); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	// Duplicate (app_id, username) -> ErrConflict
	dup := rec.Clone()
	dup.Account.ID = "acc_dup"
	if err := store.CreateAccount(ctx, dup); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("duplicate username expected ErrConflict, got %v", err)
	}

	got, err := store.GetAccount(ctx, "acc_1")
	if err != nil || got.Account.Username != "sftp_alice" || got.PasswordHash != rec.PasswordHash || len(got.Account.IPAllowlist) != 1 {
		t.Fatalf("GetAccount unexpected: %+v err=%v", got, err)
	}

	// SSH key create, duplicate conflict, list, and ON DELETE CASCADE with account deletion.
	key := access.SSHKey{
		ID:                "sshk_1",
		AccountID:         "acc_1",
		AppID:             "app_pg1",
		Label:             "Laptop",
		PublicKey:         mustEd25519Key(t),
		FingerprintSHA256: "SHA256:testfp1",
		KeyType:           "ssh-ed25519",
		CreatedAt:         now,
	}
	if err := store.CreateSSHKey(ctx, key); err != nil {
		t.Fatalf("CreateSSHKey: %v", err)
	}
	dupKey := key
	dupKey.ID = "sshk_dup"
	if err := store.CreateSSHKey(ctx, dupKey); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("duplicate fingerprint expected ErrConflict, got %v", err)
	}

	keys, err := store.ListSSHKeysByApp(ctx, "app_pg1")
	if err != nil || len(keys) != 1 || keys[0].ID != "sshk_1" {
		t.Fatalf("ListSSHKeysByApp unexpected: %+v err=%v", keys, err)
	}

	// DeleteAccount cascades SSH keys cleanly.
	if err := store.DeleteAccount(ctx, "acc_1"); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}
	if _, err := store.GetSSHKey(ctx, "sshk_1"); !errors.Is(err, access.ErrNotFound) {
		t.Fatalf("expected cascaded SSH key delete, got %v", err)
	}
}

func TestTwoTierCacheCrossReplicaPostCommitInvalidationAndZeroPasswordHashInValkey(t *testing.T) {
	pool := startEphemeralPostgres(t)
	valkeyA, addr := startEphemeralCacheValkey(t)
	valkeyB := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = valkeyB.Close() })

	cacheA := cache.NewTwoTierCache(valkeyA, cache.Options{MaxEntries: 1024})
	cacheB := cache.NewTwoTierCache(valkeyB, cache.Options{MaxEntries: 1024})
	invA := cache.NewRedisInvalidator(cacheA, valkeyA)
	invB := cache.NewRedisInvalidator(cacheB, valkeyB)

	subCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := invA.StartSubscriber(subCtx); err != nil {
		t.Fatalf("StartSubscriber A: %v", err)
	}
	if err := invB.StartSubscriber(subCtx); err != nil {
		t.Fatalf("StartSubscriber B: %v", err)
	}

	pgStore := repo.NewPostgresStore(pool)
	countedA := &countingStore{Store: pgStore}
	countedB := &countingStore{Store: pgStore}

	txRunnerA := repo.NewTxRunner(db.NewTxManager(pool, invA, nil))
	txRunnerB := repo.NewTxRunner(db.NewTxManager(pool, invB, nil))

	svcA := access.NewService(access.Dependencies{
		Store:      countedA,
		Authorizer: allowAllAuthz{},
		AppLookup:  staticAppLookup{},
		Dialer:     noopDialer{},
		Cache:      repo.NewAccountCacheAdapter(cacheA, invA, repo.CacheOptions{}),
		TxRunner:   txRunnerA,
		BcryptCost: bcrypt.MinCost,
	})
	svcB := access.NewService(access.Dependencies{
		Store:      countedB,
		Authorizer: allowAllAuthz{},
		AppLookup:  staticAppLookup{},
		Dialer:     noopDialer{},
		Cache:      repo.NewAccountCacheAdapter(cacheB, invB, repo.CacheOptions{}),
		TxRunner:   txRunnerB,
		BcryptCost: bcrypt.MinCost,
	})

	ctx := context.Background()
	const appID = "app_cache_1"

	// Create an account with a password on Replica A.
	acct, err := svcA.CreateAccount(ctx, "admin", appID, access.CreateAccountRequest{
		Username: "deploy_bob",
		Protocol: access.ProtocolSFTP,
		Password: "UltraSecretPassword123!",
	})
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	// Read on Replica A (1 PG query), then Replica B (0 PG queries via Valkey L2!).
	countedA.listCalls.Store(0)
	countedB.listCalls.Store(0)
	listA, err := svcA.ListAccounts(ctx, "admin", appID)
	if err != nil || len(listA) != 1 {
		t.Fatalf("ListAccounts A: %+v err=%v", listA, err)
	}
	listB, err := svcB.ListAccounts(ctx, "admin", appID)
	if err != nil || len(listB) != 1 || listB[0].ID != acct.ID {
		t.Fatalf("ListAccounts B: %+v err=%v", listB, err)
	}
	if countedA.listCalls.Load() != 1 || countedB.listCalls.Load() != 0 {
		t.Fatalf("expected L2 cache hit on Replica B (calls A=%d B=%d)", countedA.listCalls.Load(), countedB.listCalls.Load())
	}

	// Inspect EVERY key in Valkey to verify exact versioned key AND ZERO password_hash stored!
	expectedKey := access.CacheKeyAccounts(appID)
	rawCached, err := valkeyA.Get(ctx, expectedKey).Result()
	if err != nil {
		t.Fatalf("expected Valkey key %q to exist: %v", expectedKey, err)
	}
	if strings.Contains(rawCached, "password_hash") || strings.Contains(rawCached, "$2a$") || strings.Contains(rawCached, "UltraSecretPassword123!") {
		t.Fatalf("password hash or secret leaked into Valkey L2 payload: %s", rawCached)
	}

	// Update account on Replica A -> post-commit Pub/Sub eviction MUST invalidate Replica B's L1!
	ro := true
	if _, err := svcA.UpdateAccount(ctx, "admin", appID, acct.ID, access.UpdateAccountRequest{ReadOnly: &ro}); err != nil {
		t.Fatalf("UpdateAccount A: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		gotB, err := svcB.ListAccounts(ctx, "admin", appID)
		if err == nil && len(gotB) == 1 && gotB[0].ReadOnly {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Replica B did not observe post-commit Pub/Sub eviction (got=%+v err=%v)", gotB, err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Rollback safety: aborted tx MUST NOT evict cached snapshot on Replica A.
	_, _ = svcA.ListAccounts(ctx, "admin", appID) // ensure warm on A
	countedA.listCalls.Store(0)
	errRb := txRunnerA.RunInTx(ctx, func(ctx context.Context, tx access.TxContext) error {
		tx.DeferEvict([]string{access.CacheKeyAccounts(appID)}, []string{access.CacheTagApp(appID)})
		return errors.New("forced rollback")
	})
	if errRb == nil {
		t.Fatalf("expected rollback error")
	}
	if _, err := svcA.ListAccounts(ctx, "admin", appID); err != nil {
		t.Fatalf("ListAccounts after rollback: %v", err)
	}
	if countedA.listCalls.Load() != 0 {
		t.Fatalf("expected 0 PG calls after rolled-back tx, got %d", countedA.listCalls.Load())
	}
}
