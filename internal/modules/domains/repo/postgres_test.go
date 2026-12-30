package repo_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/domains"
	"github.com/hosting-panel/hosting-panel/internal/modules/domains/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func startEphemeralPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required for domains/repo tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for domains/repo tests: %v", err)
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
		t.Fatalf("valkey-server is required for domains/repo tests: %v", err)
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

func seedAppRow(t *testing.T, pool *pgxpool.Pool, appID string) {
	t.Helper()
	_, err := pool.Exec(context.Background(), `
		INSERT INTO apps_applications (
			id, zone_id, slug, name, runtime_provider, target_node_id, build_node_id, status
		) VALUES ($1, 'zone-1', $2, $3, 'nodejs', 'node-1', 'node-1', 'active')
	`, appID, appID+"-slug", "App "+appID)
	if err != nil {
		t.Fatalf("seed app %s: %v", appID, err)
	}
}

func mustEncryptor(t *testing.T) *crypto.Encryptor {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	return enc
}

func makeCertPair(t *testing.T, domain string) (string, string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		DNSNames:     []string{domain},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	kder, _ := x509.MarshalECPrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}))
}

type allowAllAuthz struct{}

func (allowAllAuthz) AllowedScope(context.Context, string) (domains.ScopeFilter, error) {
	return domains.ScopeFilter{All: true}, nil
}
func (allowAllAuthz) CanAccess(context.Context, string, string, string, *string) (bool, error) {
	return true, nil
}

type staticAppLookup struct{ appID string }

func (l staticAppLookup) GetAppScope(context.Context, string) (domains.AppScope, error) {
	return domains.AppScope{
		AppID:         l.appID,
		Slug:          l.appID,
		ZoneID:        "zone-1",
		NodeID:        "node-1",
		PrimaryDomain: "pg.acme.com",
		Domains:       []string{"pg.acme.com"},
		Port:          12000,
	}, nil
}

type countingPGStore struct {
	domains.Store
	listCertsCalls atomic.Int64
	getNginxCalls  atomic.Int64
}

func (s *countingPGStore) ListCertificates(ctx context.Context, appID string) ([]domains.CertificateRecord, error) {
	s.listCertsCalls.Add(1)
	return s.Store.ListCertificates(ctx, appID)
}

func (s *countingPGStore) GetNginxSettings(ctx context.Context, appID string) (domains.NginxSettings, error) {
	s.getNginxCalls.Add(1)
	return s.Store.GetNginxSettings(ctx, appID)
}

func TestPostgresStoreTwoTierCacheAndPostCommitPubSubEviction(t *testing.T) {
	pool := startEphemeralPostgres(t)
	valkey := startEphemeralCacheValkey(t)
	ctx := context.Background()

	seedAppRow(t, pool, "app_pg1")

	// Set up two stateless API replicas sharing L2 Valkey + Pub/Sub invalidation.
	cacheA := cache.NewTwoTierCache(valkey, cache.Options{InstanceID: "replica-a"})
	invA := cache.NewRedisInvalidator(cacheA, valkey)
	cacheB := cache.NewTwoTierCache(valkey, cache.Options{InstanceID: "replica-b"})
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
	enc := mustEncryptor(t)

	adapterA := repo.NewCacheAdapter(cacheA, invA, repo.CacheOptions{})
	adapterB := repo.NewCacheAdapter(cacheB, invB, repo.CacheOptions{})

	svcA := domains.NewService(domains.Dependencies{
		Store:      cStoreA,
		Authorizer: allowAllAuthz{},
		AppLookup:  staticAppLookup{appID: "app_pg1"},
		Cache:      adapterA,
		TxRunner:   txRunner,
		Encryptor:  enc,
	})
	svcB := domains.NewService(domains.Dependencies{
		Store:      cStoreB,
		Authorizer: allowAllAuthz{},
		AppLookup:  staticAppLookup{appID: "app_pg1"},
		Cache:      adapterB,
		TxRunner:   txRunner,
		Encryptor:  enc,
	})

	// 1. Upload custom cert -> stored encrypted in domains_certificates.key_path (NEVER plaintext!).
	certPEM, keyPEM := makeCertPair(t, "pg.acme.com")
	uploaded, err := svcA.UploadCustomCertificate(ctx, "admin", "app_pg1", domains.UploadCertificateRequest{
		Domain:         "pg.acme.com",
		CertificatePEM: certPEM,
		PrivateKeyPEM:  keyPEM,
	})
	if err != nil {
		t.Fatalf("UploadCustomCertificate: %v", err)
	}

	var rawKeyCol string
	if err := pool.QueryRow(ctx, `SELECT key_path FROM domains_certificates WHERE id = $1`, uploaded.ID).Scan(&rawKeyCol); err != nil {
		t.Fatalf("raw SQL select key_path: %v", err)
	}
	if !strings.HasPrefix(rawKeyCol, "enc:v1:") || strings.Contains(rawKeyCol, "PRIVATE KEY") {
		t.Fatalf("expected encrypted key_path with enc:v1: prefix, got %q", rawKeyCol)
	}
	recFromPG, err := pgStore.GetCertificate(ctx, "app_pg1", uploaded.ID)
	if err != nil {
		t.Fatalf("GetCertificate from Postgres: %v", err)
	}
	pt, err := enc.Decrypt(recFromPG.EncryptedPrivateKey)
	if err != nil || strings.TrimSpace(string(pt)) != strings.TrimSpace(keyPEM) {
		t.Fatalf("decrypted key mismatch: err=%v", err)
	}

	// 2. Warm L1 + L2 cache on replica A and replica B.
	cStoreA.listCertsCalls.Store(0)
	cStoreB.listCertsCalls.Store(0)
	certsA, err := svcA.ListCertificates(ctx, "admin", "app_pg1")
	if err != nil || len(certsA) != 1 {
		t.Fatalf("svcA ListCertificates: len=%d err=%v", len(certsA), err)
	}
	// Repeat on replica A -> 0 repeat SQL calls (L1 hit).
	if _, err := svcA.ListCertificates(ctx, "admin", "app_pg1"); err != nil {
		t.Fatalf("svcA ListCertificates repeat: %v", err)
	}
	if got := cStoreA.listCertsCalls.Load(); got != 1 {
		t.Fatalf("expected 1 SQL load on replica A (0 repeat calls), got %d", got)
	}
	// First read on replica B -> hits L2 Valkey with 0 SQL calls!
	certsB, err := svcB.ListCertificates(ctx, "admin", "app_pg1")
	if err != nil || len(certsB) != 1 {
		t.Fatalf("svcB ListCertificates from L2: len=%d err=%v", len(certsB), err)
	}
	if got := cStoreB.listCertsCalls.Load(); got != 0 {
		t.Fatalf("expected replica B to hit L2 Valkey with 0 SQL calls, got %d", got)
	}

	// 3. Rolled-back transaction must NOT evict cache!
	rbErr := txRunner.RunInTx(ctx, func(txCtx context.Context, tx domains.TxContext) error {
		tx.DeferEvict([]string{domains.CacheKeySite("app_pg1")}, []string{domains.CacheTagDomainsApp("app_pg1")})
		return errors.New("forced rollback")
	})
	if rbErr == nil {
		t.Fatal("expected rollback error")
	}
	if _, err := svcA.ListCertificates(ctx, "admin", "app_pg1"); err != nil {
		t.Fatalf("ListCertificates after rollback: %v", err)
	}
	if got := cStoreA.listCertsCalls.Load(); got != 1 {
		t.Fatalf("rollback must NOT evict cache, expected 1 SQL call, got %d", got)
	}

	// 4. Write redirect on replica A -> post-commit eviction broadcasts over Pub/Sub to replica B!
	beforeInv := invB.RemoteInvalidationsCount()
	red, err := svcA.CreateRedirect(ctx, "admin", "app_pg1", domains.CreateRedirectRequest{
		SourceHost: "www.acme.com",
		SourcePath: "/old",
		TargetURL:  "https://pg.acme.com/new",
		StatusCode: 301,
	})
	if err != nil {
		t.Fatalf("CreateRedirect: %v", err)
	}

	// Wait briefly for replica B's Pub/Sub L1 invalidation to arrive.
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
	redsB, err := svcB.ListRedirects(ctx, "admin", "app_pg1")
	if err != nil || len(redsB) != 1 || redsB[0].ID != red.ID {
		t.Fatalf("replica B should see newly committed redirect after L1 invalidation, got %+v err=%v", redsB, err)
	}

	// 5. Nginx settings CRUD + two-tier cache hit (0 repeat SQL calls) + post-commit eviction.
	cStoreA.getNginxCalls.Store(0)
	defCfg, err := svcA.GetNginxSettings(ctx, "admin", "app_pg1")
	if err != nil || defCfg.ClientMaxBodyMB != 64 {
		t.Fatalf("GetNginxSettings default: %+v err=%v", defCfg, err)
	}
	// Repeat hits negative-cached box (0 repeat SQL calls).
	if _, err := svcA.GetNginxSettings(ctx, "admin", "app_pg1"); err != nil {
		t.Fatalf("GetNginxSettings repeat: %v", err)
	}
	if got := cStoreA.getNginxCalls.Load(); got != 1 {
		t.Fatalf("expected 1 SQL load for negative-cached default nginx settings, got %d", got)
	}

	brotli := true
	bodyMB := 256
	if _, err := svcA.UpdateNginxSettings(ctx, "admin", "app_pg1", domains.UpdateNginxSettingsRequest{
		BrotliEnabled:   &brotli,
		ClientMaxBodyMB: &bodyMB,
	}); err != nil {
		t.Fatalf("UpdateNginxSettings: %v", err)
	}

	cStoreB.getNginxCalls.Store(0)
	updatedB, err := svcB.GetNginxSettings(ctx, "admin", "app_pg1")
	if err != nil || !updatedB.BrotliEnabled || updatedB.ClientMaxBodyMB != 256 {
		t.Fatalf("replica B expected updated nginx settings, got %+v err=%v", updatedB, err)
	}
	if _, err := svcB.GetNginxSettings(ctx, "admin", "app_pg1"); err != nil {
		t.Fatalf("replica B repeat GetNginxSettings: %v", err)
	}
	if got := cStoreB.getNginxCalls.Load(); got != 1 {
		t.Fatalf("expected 1 SQL load on replica B (0 repeat calls), got %d", got)
	}

	// Foreign key violation on non-existent app_id maps to ErrNotFound.
	if err := pgStore.UpsertNginxSettings(ctx, domains.DefaultNginxSettings("app_missing")); !errors.Is(err, domains.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing apps_applications FK, got %v", err)
	}
}
