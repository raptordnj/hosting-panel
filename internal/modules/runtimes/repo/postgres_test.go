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

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func startEphemeralPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required for runtimes/repo tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for runtimes/repo tests: %v", err)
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
		t.Fatalf("valkey-server is required for runtimes/repo tests: %v", err)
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

type cmdCounterHook struct {
	commands atomic.Int64
}

func (h *cmdCounterHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *cmdCounterHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		h.commands.Add(1)
		return next(ctx, cmd)
	}
}
func (h *cmdCounterHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		h.commands.Add(int64(len(cmds)))
		return next(ctx, cmds)
	}
}

type allowAllAuthz struct{}

func (allowAllAuthz) HasPermission(context.Context, httpkit.Principal, string) (bool, error) {
	return true, nil
}

type emptyUsageCounter struct{}

func (emptyUsageCounter) CountDependentApps(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}

type stubNodeClient struct{ id string }

func (n stubNodeClient) NodeID() string { return n.id }
func (n stubNodeClient) OSInfo(context.Context) (runtimes.OSReleaseInfo, error) {
	return runtimes.OSReleaseInfo{ID: "ubuntu", VersionID: "24.04", Arch: "amd64"}, nil
}
func (n stubNodeClient) RunCommand(context.Context, runtimes.CommandRequest) (runtimes.CommandResult, error) {
	return runtimes.CommandResult{}, nil
}
func (n stubNodeClient) FileExists(context.Context, string) (bool, error) { return true, nil }

type stubNodeFactory struct{}

func (stubNodeFactory) ClientForNode(_ context.Context, nodeID string) (runtimes.NodeClient, error) {
	return stubNodeClient{id: nodeID}, nil
}

type stubProvider struct {
	id      runtimes.ProviderID
	distros []runtimes.DistroCompatibilityMatrix
}

func (p stubProvider) ID() runtimes.ProviderID { return p.id }
func (p stubProvider) SupportedDistros() []runtimes.DistroCompatibilityMatrix {
	return append([]runtimes.DistroCompatibilityMatrix(nil), p.distros...)
}
func (p stubProvider) DetectInstalledVersions(context.Context, runtimes.NodeClient) ([]runtimes.InstalledVersion, error) {
	return nil, nil
}
func (p stubProvider) DiscoverAvailableVersions(context.Context, runtimes.VersionChannel) ([]runtimes.AvailableVersion, error) {
	return nil, nil
}
func (p stubProvider) InstallVersion(_ context.Context, _ runtimes.NodeClient, version string, _ runtimes.InstallOptions) (runtimes.InstallResult, error) {
	return runtimes.InstallResult{
		ProviderID:  p.id,
		Version:     version,
		BinaryPath:  fmt.Sprintf("/opt/runtimes/%s/%s/bin/%s", p.id, version, p.id),
		InstallDir:  fmt.Sprintf("/opt/runtimes/%s/%s", p.id, version),
		InstalledAt: time.Now().UTC().Truncate(time.Microsecond),
	}, nil
}
func (p stubProvider) UninstallVersion(context.Context, runtimes.NodeClient, string, runtimes.UninstallOptions) error {
	return nil
}
func (p stubProvider) UpgradeVersion(_ context.Context, _ runtimes.NodeClient, fromVersion, toVersion string, _ runtimes.UpgradeOptions) (runtimes.UpgradeResult, error) {
	return runtimes.UpgradeResult{
		ProviderID:  p.id,
		FromVersion: fromVersion,
		ToVersion:   toVersion,
		BinaryPath:  fmt.Sprintf("/opt/runtimes/%s/%s/bin/%s", p.id, toVersion, p.id),
		UpgradedAt:  time.Now().UTC().Truncate(time.Microsecond),
	}, nil
}
func (p stubProvider) ReportCompatibility(osInfo runtimes.OSReleaseInfo) runtimes.CompatibilityReport {
	return runtimes.CompatibilityReport{ProviderID: p.id, OS: osInfo, Supported: true, Support: runtimes.SupportTier1}
}
func (p stubProvider) ValidateRequirements(context.Context, runtimes.AppSpec, runtimes.HostState) (runtimes.ValidationReport, error) {
	return runtimes.ValidationReport{Valid: true}, nil
}
func (p stubProvider) ConfigureEnvironment(context.Context, runtimes.AppContext) (runtimes.EnvConfigResult, error) {
	return runtimes.EnvConfigResult{}, nil
}
func (p stubProvider) BuildApplication(context.Context, runtimes.AppContext, string, runtimes.LogSink) (runtimes.BuildArtifact, error) {
	return runtimes.BuildArtifact{}, nil
}
func (p stubProvider) ProvisionService(context.Context, runtimes.AppContext, runtimes.ReleaseContext) (runtimes.ServiceUnitSpec, error) {
	return runtimes.ServiceUnitSpec{}, nil
}
func (p stubProvider) GenerateNginxConfig(context.Context, runtimes.AppContext, runtimes.UpstreamTarget) (runtimes.NginxSiteSpec, error) {
	return runtimes.NginxSiteSpec{}, nil
}
func (p stubProvider) GetHealthProbeDefaults(runtimes.AppContext) runtimes.HealthProbeConfig {
	return runtimes.HealthProbeConfig{Type: runtimes.ProbeHTTP, Path: "/healthz", ExpectedStatusCode: 200}
}
func (p stubProvider) ManageLifecycle(context.Context, runtimes.AppContext, runtimes.LifecycleAction) error {
	return nil
}
func (p stubProvider) GetRuntimeMetrics(context.Context, runtimes.AppContext) (runtimes.RuntimeMetrics, error) {
	return runtimes.RuntimeMetrics{ProviderID: p.id}, nil
}
func (p stubProvider) PrepareRollback(context.Context, runtimes.AppContext, runtimes.ReleaseContext) error {
	return nil
}

type countingStore struct {
	runtimes.Store
	listInstalledCalls atomic.Int64
}

func (s *countingStore) ListInstalled(ctx context.Context, nodeID string) ([]runtimes.InstalledVersion, error) {
	s.listInstalledCalls.Add(1)
	return s.Store.ListInstalled(ctx, nodeID)
}

func TestPostgresStoreRoundTripInstalledAndMatrix(t *testing.T) {
	pool := startEphemeralPostgres(t)
	store := repo.NewPostgresStore(pool)
	ctx := context.Background()

	// Installed versions: insert, update, list, delete.
	ts := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	if err := store.UpsertInstalled(ctx, "node-1", runtimes.InstalledVersion{
		ProviderID:  runtimes.ProviderNodeJS,
		Version:     "22.14.0",
		BinaryPath:  "/opt/runtimes/nodejs/22.14.0/bin/node",
		InstallDir:  "/opt/runtimes/nodejs/22.14.0",
		IsDefault:   false,
		InstalledAt: ts,
	}); err != nil {
		t.Fatalf("UpsertInstalled insert failed: %v", err)
	}
	if err := store.UpsertInstalled(ctx, "node-1", runtimes.InstalledVersion{
		ProviderID:  runtimes.ProviderGo,
		Version:     "1.24.1",
		BinaryPath:  "/opt/runtimes/go/1.24.1/bin/go",
		InstallDir:  "/opt/runtimes/go/1.24.1",
		IsDefault:   true,
		InstalledAt: ts,
	}); err != nil {
		t.Fatalf("UpsertInstalled second insert failed: %v", err)
	}

	// Upsert update on existing (node_id, provider_id, version).
	if err := store.UpsertInstalled(ctx, "node-1", runtimes.InstalledVersion{
		ProviderID:  runtimes.ProviderNodeJS,
		Version:     "22.14.0",
		BinaryPath:  "/opt/runtimes/nodejs/22.14.0/bin/node",
		InstallDir:  "/opt/runtimes/nodejs/22.14.0",
		IsDefault:   true,
		InstalledAt: ts.Add(time.Hour),
	}); err != nil {
		t.Fatalf("UpsertInstalled update failed: %v", err)
	}

	installed, err := store.ListInstalled(ctx, "node-1")
	if err != nil {
		t.Fatalf("ListInstalled failed: %v", err)
	}
	if len(installed) != 2 {
		t.Fatalf("expected 2 installed versions, got %d: %+v", len(installed), installed)
	}
	if installed[0].ProviderID != runtimes.ProviderGo || installed[0].Version != "1.24.1" || !installed[0].IsDefault {
		t.Fatalf("unexpected installed[0]: %+v", installed[0])
	}
	if installed[1].ProviderID != runtimes.ProviderNodeJS || !installed[1].IsDefault || !installed[1].InstalledAt.Equal(ts.Add(time.Hour)) {
		t.Fatalf("unexpected updated installed[1]: %+v", installed[1])
	}

	if err := store.DeleteInstalled(ctx, "node-1", runtimes.ProviderNodeJS, "22.14.0"); err != nil {
		t.Fatalf("DeleteInstalled failed: %v", err)
	}
	installed, err = store.ListInstalled(ctx, "node-1")
	if err != nil || len(installed) != 1 || installed[0].ProviderID != runtimes.ProviderGo {
		t.Fatalf("expected only go remaining after delete, got %+v err=%v", installed, err)
	}

	// Compatibility matrix overrides across all support levels.
	entries := []runtimes.DistroCompatibilityMatrix{
		{
			ProviderID:    runtimes.ProviderGo,
			DistroID:      "ubuntu",
			DistroVersion: "24.04",
			Arch:          "amd64",
			Support:       runtimes.SupportTier1,
			MinVersion:    "1.22.0",
			MaxVersion:    "1.24.x",
			Notes:         "verified CI",
		},
		{
			ProviderID:    runtimes.ProviderPHP,
			DistroID:      "debian",
			DistroVersion: "12",
			Arch:          "arm64",
			Support:       runtimes.SupportTier2,
			MinVersion:    "8.2.0",
		},
		{
			ProviderID:    runtimes.ProviderDotNet,
			DistroID:      "alpine",
			DistroVersion: "3.19",
			Arch:          "amd64",
			Support:       runtimes.SupportUnsupported,
			Notes:         "musl unsupported",
		},
	}
	for _, e := range entries {
		if err := store.UpsertMatrixOverride(ctx, e); err != nil {
			t.Fatalf("UpsertMatrixOverride(%+v) failed: %v", e, err)
		}
	}

	// Update existing matrix entry in place.
	entries[1].Support = runtimes.SupportTier1
	entries[1].Notes = "promoted to tier1"
	if err := store.UpsertMatrixOverride(ctx, entries[1]); err != nil {
		t.Fatalf("UpsertMatrixOverride update failed: %v", err)
	}

	gotMatrix, err := store.ListMatrixOverrides(ctx)
	if err != nil {
		t.Fatalf("ListMatrixOverrides failed: %v", err)
	}
	if len(gotMatrix) != 3 {
		t.Fatalf("expected 3 matrix overrides, got %d", len(gotMatrix))
	}
	var foundPHP bool
	for _, m := range gotMatrix {
		if m.ProviderID == runtimes.ProviderPHP {
			foundPHP = true
			if m.Support != runtimes.SupportTier1 || m.Notes != "promoted to tier1" || m.MinVersion != "8.2.0" {
				t.Fatalf("unexpected updated PHP matrix entry: %+v", m)
			}
		}
	}
	if !foundPHP {
		t.Fatalf("PHP matrix override missing from ListMatrixOverrides")
	}
}

func TestMatrixL1OnlyZeroL2ValkeyCommandsAndInstalledL1L2CachedBox(t *testing.T) {
	pool := startEphemeralPostgres(t)
	valkeyA, addr := startEphemeralCacheValkey(t)
	valkeyB := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = valkeyB.Close() })

	hook := &cmdCounterHook{}
	valkeyA.AddHook(hook)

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
	countedStoreA := &countingStore{Store: pgStore}
	countedStoreB := &countingStore{Store: pgStore}

	txMgrA := db.NewTxManager(pool, invA, nil)
	txRunnerA := repo.NewTxRunner(txMgrA)

	reg := runtimes.NewRegistry()
	if err := reg.Register(stubProvider{
		id: runtimes.ProviderGo,
		distros: []runtimes.DistroCompatibilityMatrix{
			{ProviderID: runtimes.ProviderGo, DistroID: "ubuntu", DistroVersion: "24.04", Arch: "amd64", Support: runtimes.SupportTier1, MinVersion: "1.22.0"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	svcA := runtimes.NewService(runtimes.ServiceConfig{
		Registry:     reg,
		Store:        countedStoreA,
		Cache:        repo.NewCatalogCacheAdapter(cacheA),
		Tx:           txRunnerA,
		Authorizer:   allowAllAuthz{},
		UsageCounter: emptyUsageCounter{},
		NodeFactory:  stubNodeFactory{},
	})
	svcB := runtimes.NewService(runtimes.ServiceConfig{
		Registry:     reg,
		Store:        countedStoreB,
		Cache:        repo.NewCatalogCacheAdapter(cacheB),
		Tx:           repo.NewTxRunner(db.NewTxManager(pool, invB, nil)),
		Authorizer:   allowAllAuthz{},
		UsageCounter: emptyUsageCounter{},
		NodeFactory:  stubNodeFactory{},
	})

	ctx := context.Background()
	admin := httpkit.Principal{UserID: "u-admin"}

	// 1. Matrix lookup MUST execute 0 Valkey L2 commands and create 0 Valkey L2 keys!
	cmdsBefore := hook.commands.Load()
	snap1, err := svcA.GetCompatibilityMatrix(ctx)
	if err != nil || snap1.Len() != 1 {
		t.Fatalf("GetCompatibilityMatrix cold call failed: snap=%v err=%v", snap1, err)
	}
	snap2, err := svcA.GetCompatibilityMatrix(ctx)
	if err != nil || snap2 != snap1 {
		t.Fatalf("GetCompatibilityMatrix warm L1 call failed or copied pointer: err=%v", err)
	}
	if delta := hook.commands.Load() - cmdsBefore; delta != 0 {
		t.Fatalf("expected strictly 0 Valkey L2 commands for %s, got %d", runtimes.MatrixCacheKey, delta)
	}

	// Verify 0 keys exist in Valkey L2 using valkeyB (so hook stays clean).
	dbSize, err := valkeyB.DBSize(ctx).Result()
	if err != nil {
		t.Fatalf("DBSize failed: %v", err)
	}
	if dbSize != 0 {
		t.Fatalf("expected 0 Valkey L2 keys after GetCompatibilityMatrix, got %d", dbSize)
	}

	// Prime Replica B's L1 matrix cache too, then update matrix override via Replica A.
	if _, err := svcB.GetCompatibilityMatrix(ctx); err != nil {
		t.Fatalf("Replica B GetCompatibilityMatrix: %v", err)
	}
	if err := svcA.UpdateMatrixOverride(ctx, admin, runtimes.DistroCompatibilityMatrix{
		ProviderID:    runtimes.ProviderGo,
		DistroID:      "rocky",
		DistroVersion: "9",
		Arch:          "amd64",
		Support:       runtimes.SupportTier1,
		MinVersion:    "1.22.0",
	}); err != nil {
		t.Fatalf("UpdateMatrixOverride failed: %v", err)
	}

	// Replica A sees updated matrix immediately; Replica B drops stale L1 via Pub/Sub.
	snapAfterA, err := svcA.GetCompatibilityMatrix(ctx)
	if err != nil || snapAfterA.Len() != 2 {
		t.Fatalf("Replica A expected 2 matrix entries after override, got %d err=%v", snapAfterA.Len(), err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		snapAfterB, err := svcB.GetCompatibilityMatrix(ctx)
		if err != nil {
			t.Fatalf("Replica B GetCompatibilityMatrix after override: %v", err)
		}
		if snapAfterB.Len() == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Replica B did not receive Pub/Sub L1 invalidation for matrix (len=%d)", snapAfterB.Len())
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 2. Installed versions: negative caching (CachedBox) in L1 + L2 across replicas.
	countedStoreA.listInstalledCalls.Store(0)
	countedStoreB.listInstalledCalls.Store(0)

	emptyA, err := svcA.ListInstalledVersions(ctx, "node-empty")
	if err != nil || emptyA.Len() != 0 {
		t.Fatalf("ListInstalledVersions(node-empty) A: len=%d err=%v", emptyA.Len(), err)
	}
	// Replica B has cold L1 -> hits Valkey L2 CachedBox{Found:false} with 0 PG queries!
	emptyB, err := svcB.ListInstalledVersions(ctx, "node-empty")
	if err != nil || emptyB.Len() != 0 {
		t.Fatalf("ListInstalledVersions(node-empty) B: len=%d err=%v", emptyB.Len(), err)
	}
	if countedStoreA.listInstalledCalls.Load() != 1 || countedStoreB.listInstalledCalls.Load() != 0 {
		t.Fatalf("expected L2 negative cache hit on Replica B (calls A=%d B=%d)",
			countedStoreA.listInstalledCalls.Load(), countedStoreB.listInstalledCalls.Load())
	}

	// 3. InstallVersion commits to PG and post-commit evicts L1+L2; Replica B loads typed snapshot from L2.
	if _, err := svcA.InstallVersion(ctx, admin, "node-empty", runtimes.ProviderGo, "1.24.1", runtimes.InstallOptions{SetDefault: true}); err != nil {
		t.Fatalf("InstallVersion failed: %v", err)
	}

	// Wait briefly for Pub/Sub invalidation on Replica B, then warm via A -> read via B from L2.
	countedStoreA.listInstalledCalls.Store(0)
	countedStoreB.listInstalledCalls.Store(0)

	gotA, err := svcA.ListInstalledVersions(ctx, "node-empty")
	if err != nil || gotA.Len() != 1 || gotA.At(0).Version != "1.24.1" {
		t.Fatalf("Replica A ListInstalledVersions after install: %+v err=%v", gotA.Versions(), err)
	}
	if countedStoreA.listInstalledCalls.Load() != 1 {
		t.Fatalf("expected 1 PG query on Replica A after eviction, got %d", countedStoreA.listInstalledCalls.Load())
	}

	// Wait until Replica B's negative L1 entry is evicted by Pub/Sub, then B hits L2 (0 PG queries!).
	deadline = time.Now().Add(2 * time.Second)
	for {
		gotB, err := svcB.ListInstalledVersions(ctx, "node-empty")
		if err != nil {
			t.Fatalf("Replica B ListInstalledVersions: %v", err)
		}
		if gotB.Len() == 1 && gotB.At(0).Version == "1.24.1" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Replica B did not observe installed runtime via L2 after Pub/Sub eviction")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if countedStoreB.listInstalledCalls.Load() != 0 {
		t.Fatalf("expected Replica B to deserialize *InstalledVersionsSnapshot from Valkey L2 with 0 PG queries, got %d",
			countedStoreB.listInstalledCalls.Load())
	}

	// 4. Verify rollback discards both PG write and deferred cache eviction.
	errRollback := txRunnerA.RunInTx(ctx, func(ctx context.Context, tx runtimes.TxContext) error {
		if err := pgStore.UpsertInstalled(ctx, "node-empty", runtimes.InstalledVersion{
			ProviderID: runtimes.ProviderNodeJS,
			Version:    "22.0.0",
			BinaryPath: "/opt/node/bin/node",
		}); err != nil {
			return err
		}
		tx.DeferEvict([]string{runtimes.InstalledCacheKey("node-empty")}, []string{runtimes.NodeInstalledTag("node-empty")})
		return errors.New("simulated failure")
	})
	if errRollback == nil {
		t.Fatalf("expected rollback error")
	}

	// PG row must be rolled back.
	pgList, err := pgStore.ListInstalled(ctx, "node-empty")
	if err != nil || len(pgList) != 1 || pgList[0].ProviderID != runtimes.ProviderGo {
		t.Fatalf("expected rolled-back insert to be absent in PG, got %+v err=%v", pgList, err)
	}
	// Cache entry must still be warm (0 PG queries).
	countedStoreA.listInstalledCalls.Store(0)
	stillCached, err := svcA.ListInstalledVersions(ctx, "node-empty")
	if err != nil || stillCached.Len() != 1 || countedStoreA.listInstalledCalls.Load() != 0 {
		t.Fatalf("expected cache intact after rollback (len=%d calls=%d err=%v)",
			stillCached.Len(), countedStoreA.listInstalledCalls.Load(), err)
	}
}
