package repo_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/observability"
	"github.com/hosting-panel/hosting-panel/internal/modules/observability/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func startEphemeralPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required for observability/repo tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for observability/repo tests: %v", err)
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
		t.Fatalf("valkey-server is required for observability/repo tests: %v", err)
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

func strPtr(s string) *string { return &s }
func intPtr(i int) *int       { return &i }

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

type allowAdminAuthz struct{}

func (allowAdminAuthz) CanAccess(context.Context, string, string, string, *string) (bool, error) {
	return true, nil
}
func (allowAdminAuthz) AllowedScope(context.Context, string) (observability.ScopeFilter, error) {
	return observability.ScopeFilter{All: true}, nil
}

type staticAppLookup map[string]observability.AppScope

func (l staticAppLookup) GetAppScope(_ context.Context, appID string) (observability.AppScope, error) {
	app, ok := l[appID]
	if !ok {
		return observability.AppScope{}, observability.ErrNotFound
	}
	return app.Clone(), nil
}

func (l staticAppLookup) ListAppIDsByScope(_ context.Context, scope observability.ScopeFilter) ([]string, error) {
	var out []string
	for _, app := range l {
		if scope.Allows(app.ZoneID, app.SubzoneID) {
			out = append(out, app.AppID)
		}
	}
	return out, nil
}

type countingStore struct {
	observability.Store
	summaryCalls atomic.Int64
	delay        time.Duration
}

func (s *countingStore) ComputeMetricsSummary(ctx context.Context, appID string, window observability.MetricsWindow, since time.Time) (observability.MetricsSummary, bool, error) {
	s.summaryCalls.Add(1)
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	return s.Store.ComputeMetricsSummary(ctx, appID, window, since)
}

func TestPostgresStoreTelemetryTablesCRUDPercentilesAndFourScopeIsolation(t *testing.T) {
	pool := startEphemeralPostgres(t)
	store := repo.NewPostgresStore(pool)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	// 1. Probe results: 10 samples within 15m + 1 stale sample 2h ago.
	latencies := []int{10, 20, 30, 40, 50, 60, 70, 80, 90, 100}
	codes := []int{200, 200, 200, 200, 200, 200, 200, 404, 500, 502}
	for i := range latencies {
		if err := store.RecordProbeResult(ctx, observability.ProbeResultRecord{
			ID:         fmt.Sprintf("pr_recent_%d", i),
			AppID:      "app_1",
			NodeID:     "node_1",
			ProbeType:  observability.ProbeTypeLiveness,
			Healthy:    codes[i] < 400,
			StatusCode: intPtr(codes[i]),
			LatencyMS:  latencies[i],
			Message:    "ok",
			CheckedAt:  now.Add(-time.Duration(i+1) * time.Second),
		}); err != nil {
			t.Fatalf("RecordProbeResult %d: %v", i, err)
		}
	}
	if err := store.RecordProbeResult(ctx, observability.ProbeResultRecord{
		ID:         "pr_old",
		AppID:      "app_1",
		NodeID:     "node_1",
		ProbeType:  observability.ProbeTypeReadiness,
		Healthy:    true,
		StatusCode: intPtr(200),
		LatencyMS:  500,
		CheckedAt:  now.Add(-2 * time.Hour),
	}); err != nil {
		t.Fatalf("RecordProbeResult old: %v", err)
	}

	// Verify 15m window excludes 2h-old row and computes exact PG percentile_cont & 4xx/5xx rates.
	sum15m, found, err := store.ComputeMetricsSummary(ctx, "app_1", observability.Window15m, now.Add(-15*time.Minute))
	if err != nil || !found {
		t.Fatalf("ComputeMetricsSummary 15m: found=%v err=%v", found, err)
	}
	if sum15m.TotalSamples != 10 || sum15m.HealthySamples != 7 || sum15m.Status4xxCount != 1 || sum15m.Status5xxCount != 2 {
		t.Fatalf("unexpected 15m counts: %+v", sum15m)
	}
	if math.Abs(sum15m.ErrorRate4xx-10.0) > 0.01 || math.Abs(sum15m.ErrorRate5xx-20.0) > 0.01 {
		t.Fatalf("unexpected error rates: 4xx=%.2f 5xx=%.2f", sum15m.ErrorRate4xx, sum15m.ErrorRate5xx)
	}
	// For 10,20,...,100: p50=55, p95=95.5, p99=99.1
	if math.Abs(sum15m.LatencyP50MS-55.0) > 0.01 || math.Abs(sum15m.LatencyP95MS-95.5) > 0.01 || math.Abs(sum15m.LatencyP99MS-99.1) > 0.01 {
		t.Fatalf("unexpected percentiles: p50=%.2f p95=%.2f p99=%.2f", sum15m.LatencyP50MS, sum15m.LatencyP95MS, sum15m.LatencyP99MS)
	}

	// Verify 24h window includes the 2h-old row (11 total samples).
	sum24h, found, err := store.ComputeMetricsSummary(ctx, "app_1", observability.Window24h, now.Add(-24*time.Hour))
	if err != nil || !found || sum24h.TotalSamples != 11 {
		t.Fatalf("ComputeMetricsSummary 24h expected 11 samples, got %+v found=%v err=%v", sum24h, found, err)
	}

	// Missing app returns found=false (for negative caching).
	if _, found, err := store.ComputeMetricsSummary(ctx, "app_missing", observability.Window15m, now.Add(-15*time.Minute)); err != nil || found {
		t.Fatalf("expected found=false for missing app, got found=%v err=%v", found, err)
	}

	// 2. Alert rules across all 4 scopes (global, zone-1 direct, sub-1, sub-2).
	rules := []observability.AlertRuleRecord{
		{
			Rule: observability.AlertRule{
				ID: "alr_global", Name: "Global Drift", RuleType: observability.RuleTypeDriftDetected,
				Threshold: json.RawMessage(`{"count":1}`), ChannelType: observability.ChannelWebhook,
				HasChannelConfig: true, Enabled: true, CreatedAt: now, UpdatedAt: now,
			},
			ChannelConfigCiphertext: []byte("encrypted-bytes"),
		},
		{
			Rule: observability.AlertRule{
				ID: "alr_zone1", ZoneID: strPtr("zone-1"), AppID: strPtr("app_zone1"),
				Name: "Zone1 Disk", RuleType: observability.RuleTypeDiskQuota,
				Threshold: json.RawMessage(`{"percent":85}`), ChannelType: observability.ChannelEmail,
				Enabled: true, CreatedAt: now.Add(time.Second), UpdatedAt: now.Add(time.Second),
			},
		},
		{
			Rule: observability.AlertRule{
				ID: "alr_sub1", ZoneID: strPtr("zone-1"), SubzoneID: strPtr("sub-1"), AppID: strPtr("app_sub1"),
				Name: "Sub1 OOM", RuleType: observability.RuleTypeOOMKill,
				Threshold: json.RawMessage(`{"count":1}`), ChannelType: observability.ChannelSlack,
				Enabled: true, CreatedAt: now.Add(2 * time.Second), UpdatedAt: now.Add(2 * time.Second),
			},
		},
		{
			Rule: observability.AlertRule{
				ID: "alr_sub2", ZoneID: strPtr("zone-1"), SubzoneID: strPtr("sub-2"), AppID: strPtr("app_sub2"),
				Name: "Sub2 Crash", RuleType: observability.RuleTypeCrashLoop,
				Threshold: json.RawMessage(`{"count":1}`), ChannelType: observability.ChannelPagerDuty,
				Enabled: true, CreatedAt: now.Add(3 * time.Second), UpdatedAt: now.Add(3 * time.Second),
			},
		},
	}
	for _, r := range rules {
		if err := store.CreateAlertRule(ctx, r); err != nil {
			t.Fatalf("CreateAlertRule %s: %v", r.Rule.ID, err)
		}
	}

	gotGlobal, err := store.GetAlertRule(ctx, "alr_global")
	if err != nil || string(gotGlobal.ChannelConfigCiphertext) != "encrypted-bytes" || !gotGlobal.Rule.HasChannelConfig {
		t.Fatalf("GetAlertRule alr_global unexpected: %+v err=%v", gotGlobal, err)
	}

	// Verify 4-scope ListAlertRules SQL filtering.
	if list, err := store.ListAlertRules(ctx, observability.AlertRuleFilter{All: true}); err != nil || len(list) != 4 {
		t.Fatalf("all rules expected 4, got %d err=%v", len(list), err)
	}
	if list, err := store.ListAlertRules(ctx, observability.AlertRuleFilter{
		Scope: observability.ScopeFilter{ZoneOnlyIDs: []string{"zone-1"}},
	}); err != nil || len(list) != 1 || list[0].ID != "alr_zone1" {
		t.Fatalf("zone_only rules expected [alr_zone1], got %+v err=%v", list, err)
	}
	if list, err := store.ListAlertRules(ctx, observability.AlertRuleFilter{
		Scope: observability.ScopeFilter{SubzoneOnly: []observability.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
	}); err != nil || len(list) != 1 || list[0].ID != "alr_sub1" {
		t.Fatalf("subzone_only rules expected [alr_sub1], got %+v err=%v", list, err)
	}
	if list, err := store.ListAlertRules(ctx, observability.AlertRuleFilter{
		Scope: observability.ScopeFilter{ZoneCascadeIDs: []string{"zone-1"}},
	}); err != nil || len(list) != 3 {
		t.Fatalf("zone_cascade rules expected 3 (excluding global), got %d err=%v", len(list), err)
	}

	// 3. Alerts across scopes (app-scoped, zone/subzone rule-only with app_id=NULL, global, and resolved).
	alerts := []observability.Alert{
		{ID: "al_global", RuleID: strPtr("alr_global"), NodeID: strPtr("node-1"), Severity: observability.SeverityCritical, Status: observability.AlertStatusActive, Summary: "global", Details: json.RawMessage(`{}`), FiredAt: now},
		{ID: "al_zone1", RuleID: strPtr("alr_zone1"), AppID: strPtr("app_zone1"), NodeID: strPtr("node-1"), Severity: observability.SeverityWarning, Status: observability.AlertStatusActive, Summary: "z1", Details: json.RawMessage(`{}`), FiredAt: now},
		{ID: "al_zone1_rule_only", RuleID: strPtr("alr_zone1"), NodeID: strPtr("node-1"), Severity: observability.SeverityWarning, Status: observability.AlertStatusActive, Summary: "z1 rule only", Details: json.RawMessage(`{}`), FiredAt: now},
		{ID: "al_sub1", RuleID: strPtr("alr_sub1"), AppID: strPtr("app_sub1"), NodeID: strPtr("node-1"), Severity: observability.SeverityCritical, Status: observability.AlertStatusActive, Summary: "s1", Details: json.RawMessage(`{"condition":"OOM_KILL"}`), FiredAt: now},
		{ID: "al_sub1_rule_only", RuleID: strPtr("alr_sub1"), NodeID: strPtr("node-1"), Severity: observability.SeverityWarning, Status: observability.AlertStatusActive, Summary: "s1 rule only", Details: json.RawMessage(`{}`), FiredAt: now},
		{ID: "al_sub2", RuleID: strPtr("alr_sub2"), AppID: strPtr("app_sub2"), NodeID: strPtr("node-2"), Severity: observability.SeverityCritical, Status: observability.AlertStatusActive, Summary: "s2", Details: json.RawMessage(`{}`), FiredAt: now},
		{ID: "al_sub1_res", RuleID: strPtr("alr_sub1"), AppID: strPtr("app_sub1"), NodeID: strPtr("node-1"), Severity: observability.SeverityInfo, Status: observability.AlertStatusResolved, Summary: "resolved", Details: json.RawMessage(`{}`), FiredAt: now},
	}
	for _, al := range alerts {
		if err := store.CreateAlert(ctx, al); err != nil {
			t.Fatalf("CreateAlert %s: %v", al.ID, err)
		}
	}

	if list, err := store.ListActiveAlerts(ctx, observability.ActiveAlertFilter{All: true}); err != nil || len(list) != 6 {
		t.Fatalf("all active alerts expected 6, got %d err=%v", len(list), err)
	}
	if list, err := store.ListActiveAlerts(ctx, observability.ActiveAlertFilter{
		Scope:  observability.ScopeFilter{ZoneOnlyIDs: []string{"zone-1"}},
		AppIDs: []string{"app_zone1"},
	}); err != nil || len(list) != 2 {
		t.Fatalf("zone_only active alerts expected 2 (al_zone1 + al_zone1_rule_only, zero subzone alerts), got %+v err=%v", list, err)
	}
	if list, err := store.ListActiveAlerts(ctx, observability.ActiveAlertFilter{
		Scope:  observability.ScopeFilter{SubzoneOnly: []observability.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
		AppIDs: []string{"app_sub1"},
	}); err != nil || len(list) != 2 {
		t.Fatalf("subzone_only active alerts expected 2 (al_sub1 + al_sub1_rule_only, zero parent/sibling alerts), got %+v err=%v", list, err)
	}

	// Verify DeleteAlertRule removes rule cleanly and returns ErrNotFound on repeat delete.
	if err := store.DeleteAlertRule(ctx, "alr_sub2"); err != nil {
		t.Fatalf("DeleteAlertRule alr_sub2: %v", err)
	}
	if err := store.DeleteAlertRule(ctx, "alr_sub2"); !errors.Is(err, observability.ErrNotFound) {
		t.Fatalf("repeat DeleteAlertRule expected ErrNotFound, got %v", err)
	}
}

func TestTwoTierMetricsCachePubSubTagSeparationRollbackAndL1OnlyWizardSchemas(t *testing.T) {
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

	metricsCacheA := repo.NewMetricsCacheAdapter(cacheA, invA, repo.MetricsCacheOptions{})
	metricsCacheB := repo.NewMetricsCacheAdapter(cacheB, invB, repo.MetricsCacheOptions{})
	wizardCacheA := repo.NewWizardCacheAdapter(cacheA, repo.WizardCacheOptions{})

	apps := staticAppLookup{
		"app_hot":   {AppID: "app_hot", ZoneID: "zone-1", NodeID: "node-1", UnitName: "app-hot.service"},
		"app_empty": {AppID: "app_empty", ZoneID: "zone-1", NodeID: "node-1", UnitName: "app-empty.service"},
	}
	enc := mustEncryptor(t)

	svcA := observability.NewService(observability.Dependencies{
		Store:        countedA,
		Authorizer:   allowAdminAuthz{},
		AppLookup:    apps,
		MetricsCache: metricsCacheA,
		WizardCache:  wizardCacheA,
		TxRunner:     txRunnerA,
		Encryptor:    enc,
	})
	svcB := observability.NewService(observability.Dependencies{
		Store:        countedB,
		Authorizer:   allowAdminAuthz{},
		AppLookup:    apps,
		MetricsCache: metricsCacheB,
		WizardCache:  repo.NewWizardCacheAdapter(cacheB, repo.WizardCacheOptions{}),
		TxRunner:     txRunnerB,
		Encryptor:    enc,
	})

	ctx := context.Background()
	now := time.Now().UTC()

	// Seed initial probe sample for app_hot.
	if err := svcA.RecordProbeResult(ctx, observability.ProbeResultRecord{
		ID:         "pr_init",
		AppID:      "app_hot",
		NodeID:     "node-1",
		ProbeType:  observability.ProbeTypeLiveness,
		Healthy:    true,
		StatusCode: intPtr(200),
		LatencyMS:  42,
		CheckedAt:  now,
	}); err != nil {
		t.Fatalf("RecordProbeResult init: %v", err)
	}

	// 1. Prime on Replica A -> L1 hit on Replica A (0 DB queries) & L2 hit on Replica B (0 DB queries).
	countedA.summaryCalls.Store(0)
	countedB.summaryCalls.Store(0)

	sA1, err := svcA.GetMetricsSummary(ctx, "admin", "app_hot", observability.Window15m)
	if err != nil || sA1.TotalSamples != 1 || sA1.LatencyP50MS != 42 {
		t.Fatalf("GetMetricsSummary A1 unexpected: %+v err=%v", sA1, err)
	}
	sA2, err := svcA.GetMetricsSummary(ctx, "admin", "app_hot", observability.Window15m)
	if err != nil || sA2.TotalSamples != 1 {
		t.Fatalf("GetMetricsSummary A2 unexpected: %+v err=%v", sA2, err)
	}
	sB1, err := svcB.GetMetricsSummary(ctx, "admin", "app_hot", observability.Window15m)
	if err != nil || sB1.TotalSamples != 1 || sB1.LatencyP50MS != 42 {
		t.Fatalf("GetMetricsSummary B1 unexpected: %+v err=%v", sB1, err)
	}
	if countedA.summaryCalls.Load() != 1 || countedB.summaryCalls.Load() != 0 {
		t.Fatalf("expected 1 PG query on A and 0 PG queries on B (L2 hit), got A=%d B=%d",
			countedA.summaryCalls.Load(), countedB.summaryCalls.Load())
	}

	// Verify exact key & separate analytics tag set exist in Cache Valkey.
	expectedKey := observability.CacheKeyMetricsSummary("app_hot", observability.Window15m)
	if expectedKey != "telemetry:summary:v1:app:app_hot:15m" {
		t.Fatalf("unexpected cache key %q", expectedKey)
	}
	if exists, err := valkeyA.Exists(ctx, expectedKey).Result(); err != nil || exists != 1 {
		t.Fatalf("expected key %q in Valkey L2, exists=%d err=%v", expectedKey, exists, err)
	}
	tagMembers, err := valkeyA.SMembers(ctx, "panel:cache:tag:v1:telemetry:analytics:app:app_hot").Result()
	if err != nil || len(tagMembers) != 1 || tagMembers[0] != expectedKey {
		t.Fatalf("expected analytics tag set to contain %q, got %v err=%v", expectedKey, tagMembers, err)
	}

	// 2. Negative caching (CachedBox{Found:false}) on app_empty: 1 PG call on A, 0 PG calls on repeat A and cold-L1 B!
	countedA.summaryCalls.Store(0)
	countedB.summaryCalls.Store(0)
	if _, err := svcA.GetMetricsSummary(ctx, "admin", "app_empty", observability.Window15m); err != nil {
		t.Fatalf("app_empty A1: %v", err)
	}
	if _, err := svcA.GetMetricsSummary(ctx, "admin", "app_empty", observability.Window15m); err != nil {
		t.Fatalf("app_empty A2: %v", err)
	}
	if _, err := svcB.GetMetricsSummary(ctx, "admin", "app_empty", observability.Window15m); err != nil {
		t.Fatalf("app_empty B1: %v", err)
	}
	if countedA.summaryCalls.Load() != 1 || countedB.summaryCalls.Load() != 0 {
		t.Fatalf("negative cache failed: expected A=1 B=0 PG queries, got A=%d B=%d",
			countedA.summaryCalls.Load(), countedB.summaryCalls.Load())
	}

	// 3. SingleFlight stampede protection: 16 concurrent callers on uncached window=1h -> 1 PG query!
	countedA.summaryCalls.Store(0)
	countedA.delay = 20 * time.Millisecond
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, gErr := svcA.GetMetricsSummary(ctx, "admin", "app_hot", observability.Window1h)
			if gErr != nil {
				errs <- gErr
			}
		}()
	}
	wg.Wait()
	close(errs)
	countedA.delay = 0
	for e := range errs {
		t.Fatalf("concurrent GetMetricsSummary error: %v", e)
	}
	if countedA.summaryCalls.Load() != 1 {
		t.Fatalf("expected SingleFlight to coalesce 16 concurrent misses into 1 PG call, got %d", countedA.summaryCalls.Load())
	}

	// 4. Tag separation: alert rule create/delete MUST NOT flush telemetry:analytics:app:app_hot!
	countedA.summaryCalls.Store(0)
	rule, err := svcA.CreateAlertRule(ctx, "admin", observability.CreateAlertRuleRequest{
		AppID:       strPtr("app_hot"),
		Name:        "5xx spike",
		RuleType:    observability.RuleTypeErrorRate5xx,
		ChannelType: observability.ChannelSlack,
	})
	if err != nil {
		t.Fatalf("CreateAlertRule: %v", err)
	}
	if _, err := svcA.GetMetricsSummary(ctx, "admin", "app_hot", observability.Window15m); err != nil {
		t.Fatalf("GetMetricsSummary after CreateAlertRule: %v", err)
	}
	if countedA.summaryCalls.Load() != 0 {
		t.Fatalf("alert rule create must not evict analytics tag (got %d PG calls)", countedA.summaryCalls.Load())
	}
	if err := svcA.DeleteAlertRule(ctx, "admin", rule.ID); err != nil {
		t.Fatalf("DeleteAlertRule: %v", err)
	}

	// 5. Post-commit transactional eviction + cross-replica Valkey Pub/Sub L1 invalidation.
	if err := svcA.RecordProbeResult(ctx, observability.ProbeResultRecord{
		ID:         "pr_second",
		AppID:      "app_hot",
		NodeID:     "node-1",
		ProbeType:  observability.ProbeTypeLiveness,
		Healthy:    false,
		StatusCode: intPtr(503),
		LatencyMS:  200,
		CheckedAt:  now.Add(time.Second),
	}); err != nil {
		t.Fatalf("RecordProbeResult second: %v", err)
	}
	// Replica B's L1 must drop via Pub/Sub and load TotalSamples == 2.
	deadline := time.Now().Add(2 * time.Second)
	for {
		gotB, err := svcB.GetMetricsSummary(ctx, "admin", "app_hot", observability.Window15m)
		if err != nil {
			t.Fatalf("GetMetricsSummary B after commit: %v", err)
		}
		if gotB.TotalSamples == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Replica B did not observe post-commit Pub/Sub eviction (samples=%d)", gotB.TotalSamples)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 6. Rollback safety: rolled-back tx calling DeferEvict MUST NOT evict cached summary or commit row!
	if _, err := svcA.GetMetricsSummary(ctx, "admin", "app_hot", observability.Window15m); err != nil {
		t.Fatalf("warm cache A before rollback test: %v", err)
	}
	countedA.summaryCalls.Store(0)
	rbErr := txRunnerA.RunInTx(ctx, func(ctx context.Context, tx observability.TxContext) error {
		if err := pgStore.RecordProbeResult(ctx, observability.ProbeResultRecord{
			ID: "pr_rolled_back", AppID: "app_hot", NodeID: "node-1",
			ProbeType: observability.ProbeTypeLiveness, Healthy: true,
			StatusCode: intPtr(200), LatencyMS: 999, CheckedAt: now.Add(2 * time.Second),
		}); err != nil {
			return err
		}
		tx.DeferEvict(nil, []string{observability.CacheTagAnalyticsApp("app_hot")})
		return errors.New("abort tx")
	})
	if rbErr == nil {
		t.Fatalf("expected rollback error")
	}
	gotAfterRB, err := svcA.GetMetricsSummary(ctx, "admin", "app_hot", observability.Window15m)
	if err != nil || gotAfterRB.TotalSamples != 2 || countedA.summaryCalls.Load() != 0 {
		t.Fatalf("rollback must preserve cache (0 PG queries) and discard row: samples=%d calls=%d err=%v",
			gotAfterRB.TotalSamples, countedA.summaryCalls.Load(), err)
	}

	// 7. L1-only Wizard Schema Catalog (DisableL2=true): 0 Valkey keys written!
	snap1, err := svcA.GetWizardSchemas(ctx)
	if err != nil || len(snap1.Runtimes()) != 7 {
		t.Fatalf("GetWizardSchemas 1st unexpected: len=%d err=%v", len(snap1.Runtimes()), err)
	}
	snap2, err := svcA.GetWizardSchemas(ctx)
	if err != nil || snap1 != snap2 {
		t.Fatalf("expected zero-copy L1 pointer hit for wizard schemas")
	}
	if exists, err := valkeyA.Exists(ctx, observability.CacheKeyWizardSchemas).Result(); err != nil || exists != 0 {
		t.Fatalf("wizard schemas MUST be L1-only (DisableL2=true), found key in Valkey! exists=%d err=%v", exists, err)
	}
}
