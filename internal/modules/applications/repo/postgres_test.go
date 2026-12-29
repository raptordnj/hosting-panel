package repo_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func startEphemeralPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required for applications/repo tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for applications/repo tests: %v", err)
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

func startEphemeralCacheValkey(t *testing.T) (*redis.Client, string) {
	t.Helper()

	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server is required for applications/repo tests: %v", err)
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

func mustEncryptor(t *testing.T) *crypto.Encryptor {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	return enc
}

func strPtr(s string) *string { return &s }

type allowAdminAuthz struct{}

func (allowAdminAuthz) CanAccess(context.Context, string, string, string, *string) (bool, error) {
	return true, nil
}
func (allowAdminAuthz) AllowedScope(context.Context, string) (applications.ScopeFilter, error) {
	return applications.ScopeFilter{All: true}, nil
}

type countingAppStore struct {
	applications.AppStore
	getAppCalls        atomic.Int64
	resolveDomainCalls atomic.Int64
}

func (s *countingAppStore) GetApp(ctx context.Context, appID string) (applications.AppSpec, error) {
	s.getAppCalls.Add(1)
	return s.AppStore.GetApp(ctx, appID)
}

func (s *countingAppStore) ResolveDomain(ctx context.Context, fqdn string) (applications.DomainRouting, error) {
	s.resolveDomainCalls.Add(1)
	return s.AppStore.ResolveDomain(ctx, fqdn)
}

func TestPostgresStoreCRUDScopeFilteringDependentAppsSecretsAndDBs(t *testing.T) {
	pool := startEphemeralPostgres(t)
	store := repo.NewPostgresStore(pool)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Microsecond)

	// 1. Create apps across zones, subzones, worker (port=0), staging, and AUTO policy.
	appZone := applications.AppSpec{
		ID:              "app_zone",
		Name:            "Zone Direct App",
		Slug:            "zone-direct",
		ZoneID:          "zone-1",
		BuildNodeID:     "node-build",
		TargetNodeID:    "node-1",
		ProviderID:      "nodejs",
		RuntimeVersion:  "22.14.0",
		MigrationPolicy: applications.MigrationPolicyAuto,
		Status:          applications.AppStatusActive,
		Port:            12000,
		PrimaryDomain:   "api.acme.com",
		Domains:         []string{"www.acme.com"},
		Resources:       applications.ResourceLimits{CPUMillicores: 1000, MemoryMB: 512, DiskGB: 5, TasksMax: 256},
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := store.CreateApp(ctx, appZone); err != nil {
		t.Fatalf("CreateApp appZone: %v", err)
	}

	// Duplicate domain across apps must return ErrConflict.
	dupDomain := appZone
	dupDomain.ID = "app_dup_dom"
	dupDomain.Slug = "other-slug"
	if err := store.CreateApp(ctx, dupDomain); !errors.Is(err, applications.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate FQDN, got %v", err)
	}

	appSub1 := applications.AppSpec{
		ID:              "app_sub1",
		Name:            "Sub1 Worker App",
		Slug:            "sub1-worker",
		ZoneID:          "zone-1",
		SubzoneID:       strPtr("sub-1"),
		BuildNodeID:     "node-1",
		TargetNodeID:    "node-2",
		ProviderID:      "nodejs",
		RuntimeVersion:  "22.14.0",
		MigrationPolicy: applications.MigrationPolicyManualOnly,
		Status:          applications.AppStatusPaused,
		Port:            0, // NULL listen_port in PG
		Resources:       applications.ResourceLimits{CPUMillicores: 500, MemoryMB: 256, DiskGB: 2, TasksMax: 0},
		CreatedAt:       now.Add(time.Second),
		UpdatedAt:       now.Add(time.Second),
	}
	if err := store.CreateApp(ctx, appSub1); err != nil {
		t.Fatalf("CreateApp appSub1: %v", err)
	}

	appSub2Stopped := applications.AppSpec{
		ID:              "app_sub2_stopped",
		Name:            "Sub2 Stopped App",
		Slug:            "sub2-stopped",
		ZoneID:          "zone-1",
		SubzoneID:       strPtr("sub-2"),
		BuildNodeID:     "node-1",
		TargetNodeID:    "node-1",
		ProviderID:      "nodejs",
		RuntimeVersion:  "22.14.0",
		MigrationPolicy: applications.MigrationPolicyAutoWithSnapshot,
		Status:          applications.AppStatusStopped,
		Port:            12002,
		PrimaryDomain:   "s2.acme.com",
		Resources:       applications.ResourceLimits{CPUMillicores: 250, MemoryMB: 128, DiskGB: 1, TasksMax: 64},
		CreatedAt:       now.Add(2 * time.Second),
		UpdatedAt:       now.Add(2 * time.Second),
	}
	if err := store.CreateApp(ctx, appSub2Stopped); err != nil {
		t.Fatalf("CreateApp appSub2Stopped: %v", err)
	}

	appStaging := applications.AppSpec{
		ID:              "app_staging",
		Name:            "Zone Direct Staging",
		Slug:            "zone-direct-stg",
		ZoneID:          "zone-1",
		BuildNodeID:     "node-1",
		TargetNodeID:    "node-1",
		ProviderID:      "go",
		RuntimeVersion:  "1.24.1",
		MigrationPolicy: applications.MigrationPolicyManualOnly,
		Status:          applications.AppStatusActive,
		Port:            12003,
		PrimaryDomain:   "stg.acme.com",
		StagingOfAppID:  strPtr("app_zone"),
		CreatedAt:       now.Add(3 * time.Second),
		UpdatedAt:       now.Add(3 * time.Second),
	}
	if err := store.CreateApp(ctx, appStaging); err != nil {
		t.Fatalf("CreateApp appStaging: %v", err)
	}

	// Verify GetApp round-trip fidelity (AUTO policy, domains, port=0, tasks_max=0, staging parent).
	gotZone, err := store.GetApp(ctx, "app_zone")
	if err != nil {
		t.Fatalf("GetApp app_zone: %v", err)
	}
	if gotZone.MigrationPolicy != applications.MigrationPolicyAuto || gotZone.PrimaryDomain != "api.acme.com" || !reflect.DeepEqual(gotZone.Domains, []string{"www.acme.com"}) {
		t.Fatalf("unexpected GetApp app_zone: %+v", gotZone)
	}
	gotSub1, err := store.GetApp(ctx, "app_sub1")
	if err != nil {
		t.Fatalf("GetApp app_sub1: %v", err)
	}
	if gotSub1.Port != 0 || gotSub1.Resources.TasksMax != 0 || gotSub1.SubzoneID == nil || *gotSub1.SubzoneID != "sub-1" {
		t.Fatalf("unexpected GetApp app_sub1: %+v", gotSub1)
	}
	gotStg, err := store.GetApp(ctx, "app_staging")
	if err != nil || gotStg.StagingOfAppID == nil || *gotStg.StagingOfAppID != "app_zone" {
		t.Fatalf("unexpected GetApp app_staging: %+v err=%v", gotStg, err)
	}

	// 2. Verify 4-scope ListAppsByScope SQL isolation.
	if emptyList, err := store.ListAppsByScope(ctx, applications.ScopeFilter{}); err != nil || len(emptyList) != 0 {
		t.Fatalf("empty scope expected 0 apps, got %d err=%v", len(emptyList), err)
	}
	zoneOnlyList, err := store.ListAppsByScope(ctx, applications.ScopeFilter{ZoneOnlyIDs: []string{"zone-1"}})
	if err != nil || len(zoneOnlyList) != 2 {
		t.Fatalf("zone_only expected 2 direct apps, got %d err=%v", len(zoneOnlyList), err)
	}
	sub1List, err := store.ListAppsByScope(ctx, applications.ScopeFilter{
		SubzoneOnly: []applications.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}},
	})
	if err != nil || len(sub1List) != 1 || sub1List[0].ID != "app_sub1" {
		t.Fatalf("subzone_only expected [app_sub1], got %+v err=%v", sub1List, err)
	}
	cascadeList, err := store.ListAppsByScope(ctx, applications.ScopeFilter{ZoneCascadeIDs: []string{"zone-1"}})
	if err != nil || len(cascadeList) != 4 {
		t.Fatalf("zone_cascade expected 4 apps, got %d err=%v", len(cascadeList), err)
	}

	// 3. Verify CountDependentApps / ListDependentApps (active target_node + paused build_node; excludes stopped & other provider).
	deps, err := store.ListDependentApps(ctx, "node-1", "nodejs", "22.14.0")
	if err != nil {
		t.Fatalf("ListDependentApps failed: %v", err)
	}
	if !reflect.DeepEqual(deps, []string{"app_sub1", "app_zone"}) {
		t.Fatalf("expected dependent apps [app_sub1 app_zone], got %v", deps)
	}

	// 4. Verify UpdateApp domain replacement + ResolveDomain.
	appZone.PrimaryDomain = "v2.acme.com"
	appZone.Domains = []string{"alt.acme.com"}
	appZone.UpdatedAt = now.Add(time.Minute)
	if err := store.UpdateApp(ctx, appZone); err != nil {
		t.Fatalf("UpdateApp failed: %v", err)
	}
	if _, err := store.ResolveDomain(ctx, "api.acme.com"); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("expected old domain api.acme.com to be gone, got %v", err)
	}
	route, err := store.ResolveDomain(ctx, "V2.ACME.COM")
	if err != nil || route.AppID != "app_zone" || route.Port != 12000 {
		t.Fatalf("ResolveDomain v2.acme.com unexpected: %+v err=%v", route, err)
	}

	// 5. Verify apps_secrets upsert + read.
	if err := store.UpsertSecrets(ctx, "app_zone", []applications.SecretRecord{
		{AppID: "app_zone", Key: "DB_PASS", Ciphertext: []byte("ct-1-bytes"), UpdatedAt: now},
		{AppID: "app_zone", Key: "API_KEY", Ciphertext: []byte("ct-2-bytes"), UpdatedAt: now},
	}); err != nil {
		t.Fatalf("UpsertSecrets insert: %v", err)
	}
	if err := store.UpsertSecrets(ctx, "app_zone", []applications.SecretRecord{
		{AppID: "app_zone", Key: "DB_PASS", Ciphertext: []byte("ct-1-updated"), UpdatedAt: now.Add(time.Second)},
	}); err != nil {
		t.Fatalf("UpsertSecrets update: %v", err)
	}
	secRecs, err := store.ListSecretRecords(ctx, "app_zone")
	if err != nil || len(secRecs) != 2 || secRecs[0].Key != "API_KEY" || string(secRecs[1].Ciphertext) != "ct-1-updated" {
		t.Fatalf("unexpected ListSecretRecords: %+v err=%v", secRecs, err)
	}

	// 6. Verify apps_db_engines & apps_db_attachments (including postgres <-> postgresql mapping).
	if err := store.CreateDBEngine(ctx, applications.DBEngineRecord{
		Engine: applications.DBEngine{
			ID:         "dbe_pg1",
			Name:       "pg-primary",
			EngineType: applications.DBEnginePostgres,
			Host:       "10.0.0.10:5432",
			CreatedAt:  now,
		},
		EncryptedAdminDSN: []byte("enc-admin-dsn"),
	}); err != nil {
		t.Fatalf("CreateDBEngine pg: %v", err)
	}
	if err := store.CreateDBEngine(ctx, applications.DBEngineRecord{
		Engine: applications.DBEngine{
			ID:         "dbe_pg2",
			Name:       "pg-primary",
			EngineType: applications.DBEnginePostgres,
			Host:       "10.0.0.11",
			CreatedAt:  now,
		},
		EncryptedAdminDSN: []byte("enc-admin-dsn-2"),
	}); !errors.Is(err, applications.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate DBEngine name, got %v", err)
	}
	gotEng, err := store.GetDBEngine(ctx, "dbe_pg1")
	if err != nil || gotEng.Engine.EngineType != applications.DBEnginePostgres || string(gotEng.EncryptedAdminDSN) != "enc-admin-dsn" {
		t.Fatalf("unexpected GetDBEngine: %+v err=%v", gotEng, err)
	}
	engines, err := store.ListDBEngines(ctx)
	if err != nil || len(engines) != 1 || engines[0].MaskedAdminDSN != applications.MaskedSecretValue {
		t.Fatalf("unexpected ListDBEngines: %+v err=%v", engines, err)
	}

	if err := store.CreateDBAttachment(ctx, applications.DBAttachmentRecord{
		Attachment: applications.DBAttachment{
			ID:            "dba_1",
			AppID:         "app_zone",
			EngineID:      "dbe_pg1",
			EngineType:    applications.DBEnginePostgres,
			LogicalDBName: "acme_prod",
			DBUser:        "acme_user",
			EnvPrefix:     "DATABASE",
			CreatedAt:     now,
		},
		EncryptedDSN: []byte("enc-conn-dsn"),
	}); err != nil {
		t.Fatalf("CreateDBAttachment: %v", err)
	}
	atts, err := store.ListDBAttachments(ctx, "app_zone")
	if err != nil || len(atts) != 1 || atts[0].EngineType != applications.DBEnginePostgres || atts[0].MaskedDSN != applications.MaskedSecretValue {
		t.Fatalf("unexpected ListDBAttachments: %+v err=%v", atts, err)
	}

	// 7. DeleteApp cascades cleanly.
	if err := store.DeleteApp(ctx, "app_zone"); err != nil {
		t.Fatalf("DeleteApp failed: %v", err)
	}
	if _, err := store.GetApp(ctx, "app_zone"); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteApp, got %v", err)
	}
	if _, err := store.ResolveDomain(ctx, "v2.acme.com"); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("expected cascaded domain removal after DeleteApp, got %v", err)
	}
}

func TestAppCachePostCommitEvictionNoSecretsCachedAndRollbackSafety(t *testing.T) {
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
	countedA := &countingAppStore{AppStore: pgStore}
	countedB := &countingAppStore{AppStore: pgStore}

	txRunnerA := repo.NewTxRunner(db.NewTxManager(pool, invA, nil))
	appCacheA := repo.NewAppCacheAdapter(cacheA, invA, repo.CacheOptions{})
	appCacheB := repo.NewAppCacheAdapter(cacheB, invB, repo.CacheOptions{})

	enc := mustEncryptor(t)
	svcA := applications.NewService(applications.Dependencies{
		Store:      countedA,
		Authorizer: allowAdminAuthz{},
		Cache:      appCacheA,
		TxRunner:   txRunnerA,
		Encryptor:  enc,
	})
	svcB := applications.NewService(applications.Dependencies{
		Store:      countedB,
		Authorizer: allowAdminAuthz{},
		Cache:      appCacheB,
		TxRunner:   repo.NewTxRunner(db.NewTxManager(pool, invB, nil)),
		Encryptor:  enc,
	})

	ctx := context.Background()

	app, err := svcA.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name:           "Billing API",
		Slug:           "billing-api",
		ZoneID:         "zone-1",
		TargetNodeID:   "node-1",
		ProviderID:     "go",
		RuntimeVersion: "1.24.1",
		Port:           14000,
		PrimaryDomain:  "billing.acme.com",
	})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	// Verify CountDependentApps via Service against PostgreSQL.
	depIDs, err := svcA.CountDependentApps(ctx, "node-1", "go", "1.24.1")
	if err != nil || !reflect.DeepEqual(depIDs, []string{app.ID}) {
		t.Fatalf("CountDependentApps expected [%s], got %v err=%v", app.ID, depIDs, err)
	}

	// Prime spec + domain cache on Replica A -> verify L2 hit on Replica B with 0 PG queries.
	countedA.getAppCalls.Store(0)
	countedB.getAppCalls.Store(0)
	if _, err := svcA.GetApp(ctx, "admin", app.ID); err != nil {
		t.Fatalf("GetApp A: %v", err)
	}
	if _, err := svcB.GetApp(ctx, "admin", app.ID); err != nil {
		t.Fatalf("GetApp B: %v", err)
	}
	if countedA.getAppCalls.Load() != 1 || countedB.getAppCalls.Load() != 0 {
		t.Fatalf("expected Replica B to hit Valkey L2 for spec (calls A=%d B=%d)",
			countedA.getAppCalls.Load(), countedB.getAppCalls.Load())
	}

	countedA.resolveDomainCalls.Store(0)
	countedB.resolveDomainCalls.Store(0)
	if r, err := svcA.ResolveByDomain(ctx, "billing.acme.com"); err != nil || r.AppID != app.ID {
		t.Fatalf("ResolveByDomain A: %+v err=%v", r, err)
	}
	if r, err := svcB.ResolveByDomain(ctx, "billing.acme.com"); err != nil || r.AppID != app.ID {
		t.Fatalf("ResolveByDomain B: %+v err=%v", r, err)
	}
	if countedA.resolveDomainCalls.Load() != 1 || countedB.resolveDomainCalls.Load() != 0 {
		t.Fatalf("expected Replica B to hit Valkey L2 for domain (calls A=%d B=%d)",
			countedA.resolveDomainCalls.Load(), countedB.resolveDomainCalls.Load())
	}

	// Store & decrypt secrets: verify NO secret key or plaintext ever enters Valkey.
	const secretVal = "ultra-secret-token-999"
	if err := svcA.SetSecrets(ctx, "admin", app.ID, map[string]string{"STRIPE_KEY": secretVal}); err != nil {
		t.Fatalf("SetSecrets: %v", err)
	}
	plain, err := svcA.GetDecryptedSecrets(ctx, "admin", app.ID)
	if err != nil || plain["STRIPE_KEY"] != secretVal {
		t.Fatalf("GetDecryptedSecrets: %+v err=%v", plain, err)
	}
	keys, err := valkeyA.Keys(ctx, "*").Result()
	if err != nil {
		t.Fatalf("Valkey KEYS: %v", err)
	}
	for _, k := range keys {
		if strings.Contains(k, "secret") {
			t.Fatalf("secret key found in Valkey cache: %q", k)
		}
		if val, err := valkeyA.Get(ctx, k).Result(); err == nil && strings.Contains(val, secretVal) {
			t.Fatalf("secret plaintext found in Valkey key %q", k)
		}
	}

	// UpdateApp swaps domain and evicts old domain + spec strictly post-commit (and propagates to Replica B).
	if _, err := svcA.UpdateApp(ctx, "admin", app.ID, applications.UpdateAppRequest{
		PrimaryDomain: strPtr("billing-v2.acme.com"),
	}); err != nil {
		t.Fatalf("UpdateApp: %v", err)
	}
	if _, err := svcA.ResolveByDomain(ctx, "billing.acme.com"); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("expected old domain evicted on Replica A, got %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, err := svcB.ResolveByDomain(ctx, "billing.acme.com")
		if errors.Is(err, applications.ErrNotFound) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Replica B did not receive Pub/Sub eviction for billing.acme.com (err=%v)", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if r, err := svcB.ResolveByDomain(ctx, "billing-v2.acme.com"); err != nil || r.AppID != app.ID {
		t.Fatalf("expected billing-v2.acme.com to resolve on Replica B, got %+v err=%v", r, err)
	}

	// Verify rolled-back tx does NOT evict cached domain and rolls back PG update.
	// First warm cacheA for billing-v2.acme.com.
	if _, err := svcA.ResolveByDomain(ctx, "billing-v2.acme.com"); err != nil {
		t.Fatalf("warm billing-v2 on A: %v", err)
	}
	errRb := txRunnerA.RunInTx(ctx, func(ctx context.Context, tx applications.TxContext) error {
		cur, err := pgStore.GetApp(ctx, app.ID)
		if err != nil {
			return err
		}
		cur.PrimaryDomain = "never-committed.acme.com"
		if err := pgStore.UpdateApp(ctx, cur); err != nil {
			return err
		}
		tx.DeferEvict([]string{applications.CacheKeySpec(app.ID), applications.CacheKeyDomain("billing-v2.acme.com")}, []string{applications.CacheTagApp(app.ID)})
		return errors.New("abort tx")
	})
	if errRb == nil {
		t.Fatalf("expected rollback error")
	}

	// Cached entry on Replica A must remain warm (0 PG queries) and DB must still have billing-v2.acme.com.
	countedA.resolveDomainCalls.Store(0)
	if r, err := svcA.ResolveByDomain(ctx, "billing-v2.acme.com"); err != nil || r.AppID != app.ID {
		t.Fatalf("expected billing-v2.acme.com to stay cached after rollback, got %+v err=%v", r, err)
	}
	if countedA.resolveDomainCalls.Load() != 0 {
		t.Fatalf("expected 0 PG calls after rolled-back tx (cache must not be evicted), got %d", countedA.resolveDomainCalls.Load())
	}
	if _, err := pgStore.ResolveDomain(ctx, "never-committed.acme.com"); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("expected rolled-back domain absent in PG, got %v", err)
	}
}
