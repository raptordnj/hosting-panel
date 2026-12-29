package telemetry_test

import (
	"fmt"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/services/telemetry"
)

func almostEqual(a, b, tol float64) bool {
	return math.Abs(a-b) <= tol
}

func TestMetricsRollupExactPercentilesAndHTTPStatusRates(t *testing.T) {
	now := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)
	agg := telemetry.NewMetricsRollupAggregator(telemetry.WithRollupClock(func() time.Time { return now }))

	// Ingest 100 requests with latencies 1.0..100.0 ms in non-sorted order to ensure deterministic sorting.
	// Status distribution: 80x 200, 5x 302, 10x 404 (10%), 5x 503 (5%).
	for i := 100; i >= 1; i-- {
		status := 200
		switch {
		case i <= 5:
			status = 503
		case i <= 15:
			status = 404
		case i <= 20:
			status = 302
		}
		line := fmt.Sprintf(
			`{"ts":%q,"app_id":"app-web","status":%d,"request_time_ms":%.1f}`,
			now.Add(-time.Duration(i)*time.Second).Format(time.RFC3339),
			status,
			float64(i),
		)
		if err := agg.IngestAccessLogJSON([]byte(line)); err != nil {
			t.Fatalf("IngestAccessLogJSON(%d): %v", i, err)
		}
	}

	rollup, err := agg.RollupWindow("app-web", telemetry.Window15m, now)
	if err != nil {
		t.Fatalf("RollupWindow(15m): %v", err)
	}

	if rollup.TotalRequests != 100 {
		t.Fatalf("expected TotalRequests=100, got %d", rollup.TotalRequests)
	}
	if rollup.Status4xxCount != 10 {
		t.Fatalf("expected Status4xxCount=10, got %d", rollup.Status4xxCount)
	}
	if rollup.Status5xxCount != 5 {
		t.Fatalf("expected Status5xxCount=5, got %d", rollup.Status5xxCount)
	}
	if !almostEqual(rollup.Error4xxRate, 10.0, 1e-9) {
		t.Fatalf("expected Error4xxRate=10.0%%, got %.6f", rollup.Error4xxRate)
	}
	if !almostEqual(rollup.Error5xxRate, 5.0, 1e-9) {
		t.Fatalf("expected Error5xxRate=5.0%%, got %.6f", rollup.Error5xxRate)
	}
	if !almostEqual(rollup.P50LatencyMs, 50.0, 1e-9) {
		t.Fatalf("expected P50LatencyMs=50.0, got %.6f", rollup.P50LatencyMs)
	}
	if !almostEqual(rollup.P95LatencyMs, 95.0, 1e-9) {
		t.Fatalf("expected P95LatencyMs=95.0, got %.6f", rollup.P95LatencyMs)
	}
	if !almostEqual(rollup.P99LatencyMs, 99.0, 1e-9) {
		t.Fatalf("expected P99LatencyMs=99.0, got %.6f", rollup.P99LatencyMs)
	}
}

func TestMetricsRollupSupportsNginxSecondsAndMillisecondsJSON(t *testing.T) {
	now := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)
	agg := telemetry.NewMetricsRollupAggregator(telemetry.WithRollupClock(func() time.Time { return now }))

	lines := []string{
		// Native nginx/manager.go JSON shape (request_time in seconds as float)
		fmt.Sprintf(`{"ts":%q,"app_id":"app-api","method":"GET","uri":"/v1","status":200,"request_time":0.025}`, now.Add(-2*time.Minute).Format(time.RFC3339)),
		// Nginx request_time as quoted string in seconds
		fmt.Sprintf(`{"ts":%q,"app_id":"app-api","method":"POST","uri":"/v1","status":502,"request_time":"0.100"}`, now.Add(-time.Minute).Format(time.RFC3339)),
		// Direct request_time_ms
		fmt.Sprintf(`{"timestamp":%q,"app_id":"app-api","status":400,"request_time_ms":200}`, now.Add(-30*time.Second).Format(time.RFC3339)),
	}
	for _, line := range lines {
		if err := agg.IngestAccessLogJSON([]byte(line)); err != nil {
			t.Fatalf("IngestAccessLogJSON(%s): %v", line, err)
		}
	}

	rollup, err := agg.RollupWindow("app-api", telemetry.Window15m, now)
	if err != nil {
		t.Fatalf("RollupWindow: %v", err)
	}
	if rollup.TotalRequests != 3 || rollup.Status4xxCount != 1 || rollup.Status5xxCount != 1 {
		t.Fatalf("unexpected counts: %+v", rollup)
	}
	// Sorted latencies: [25, 100, 200] -> nearest-rank p50=100, p95=200, p99=200.
	if !almostEqual(rollup.P50LatencyMs, 100.0, 1e-6) || !almostEqual(rollup.P95LatencyMs, 200.0, 1e-6) || !almostEqual(rollup.P99LatencyMs, 200.0, 1e-6) {
		t.Fatalf("unexpected percentiles: p50=%.2f p95=%.2f p99=%.2f", rollup.P50LatencyMs, rollup.P95LatencyMs, rollup.P99LatencyMs)
	}
}

func TestMetricsRollupCgroupCPUAvgPeakMemoryAndOOM(t *testing.T) {
	now := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)
	agg := telemetry.NewMetricsRollupAggregator(telemetry.WithRollupClock(func() time.Time { return now }))

	const memMax = uint64(1024 * 1024 * 1024) // 1 GiB

	// Pre-window baseline snapshot (20m ago): OOMKillCount=2
	snapshots := []telemetry.CgroupSnapshot{
		{
			AppID:              "app-worker",
			NodeID:             "node-1",
			CollectedAt:        now.Add(-20 * time.Minute),
			CPUUsageUsec:       10_000_000,
			MemoryCurrentBytes: 256 * 1024 * 1024,
			MemoryMaxBytes:     memMax,
			OOMKillCount:       2,
		},
		// Window 15m snapshots (spaced 10s apart):
		// t-30s: usage=20_000_000, OOM=2
		// t-20s: usage=22_000_000 -> +2_000_000 usec / 10_000_000 usec = 20% CPU, OOM=3 (+1)
		// t-10s: usage=28_000_000 -> +6_000_000 usec / 10_000_000 usec = 60% CPU, OOM=5 (+2)
		{
			AppID:              "app-worker",
			NodeID:             "node-1",
			CollectedAt:        now.Add(-30 * time.Second),
			CPUUsageUsec:       20_000_000,
			MemoryCurrentBytes: 512 * 1024 * 1024,
			MemoryMaxBytes:     memMax,
			OOMKillCount:       2,
		},
		{
			AppID:              "app-worker",
			NodeID:             "node-1",
			CollectedAt:        now.Add(-20 * time.Second),
			CPUUsageUsec:       22_000_000,
			MemoryCurrentBytes: 768 * 1024 * 1024, // peak
			MemoryMaxBytes:     memMax,
			OOMKillCount:       3,
		},
		{
			AppID:              "app-worker",
			NodeID:             "node-1",
			CollectedAt:        now.Add(-10 * time.Second),
			CPUUsageUsec:       28_000_000,
			MemoryCurrentBytes: 512 * 1024 * 1024, // current = 50% of 1 GiB
			MemoryMaxBytes:     memMax,
			OOMKillCount:       5,
		},
	}

	for _, snap := range snapshots {
		if err := agg.IngestCgroupSnapshot(snap); err != nil {
			t.Fatalf("IngestCgroupSnapshot: %v", err)
		}
	}

	rollup, err := agg.RollupWindow("app-worker", telemetry.Window15m, now)
	if err != nil {
		t.Fatalf("RollupWindow(15m): %v", err)
	}

	// CPU intervals inside 15m window: 20% and 60% -> avg=40%, peak=60%.
	if !almostEqual(rollup.AvgCPUPercent, 40.0, 1e-6) {
		t.Fatalf("expected AvgCPUPercent=40.0, got %.6f", rollup.AvgCPUPercent)
	}
	if !almostEqual(rollup.PeakCPUPercent, 60.0, 1e-6) {
		t.Fatalf("expected PeakCPUPercent=60.0, got %.6f", rollup.PeakCPUPercent)
	}
	if rollup.MemoryCurrentBytes != 512*1024*1024 {
		t.Fatalf("expected MemoryCurrentBytes=512MiB, got %d", rollup.MemoryCurrentBytes)
	}
	if rollup.MemoryMaxBytes != memMax {
		t.Fatalf("expected MemoryMaxBytes=1GiB, got %d", rollup.MemoryMaxBytes)
	}
	if rollup.MemoryPeakBytes != 768*1024*1024 {
		t.Fatalf("expected MemoryPeakBytes=768MiB, got %d", rollup.MemoryPeakBytes)
	}
	if !almostEqual(rollup.MemoryUsagePercent, 50.0, 1e-6) {
		t.Fatalf("expected MemoryUsagePercent=50.0, got %.6f", rollup.MemoryUsagePercent)
	}
	// Pre-window baseline was 2, latest in window is 5 -> 3 OOM kills in window.
	if rollup.OOMKillCount != 3 {
		t.Fatalf("expected OOMKillCount=3 in 15m window, got %d", rollup.OOMKillCount)
	}
}

func TestMetricsRollupConfigurableWindows15m1h24h(t *testing.T) {
	now := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)
	agg := telemetry.NewMetricsRollupAggregator(telemetry.WithRollupClock(func() time.Time { return now }))

	entries := []telemetry.AccessLogEntry{
		{AppID: "app-win", Timestamp: now.Add(-5 * time.Minute), Status: 200, RequestTimeMs: 10},  // in 15m, 1h, 24h
		{AppID: "app-win", Timestamp: now.Add(-30 * time.Minute), Status: 500, RequestTimeMs: 50}, // in 1h, 24h
		{AppID: "app-win", Timestamp: now.Add(-4 * time.Hour), Status: 404, RequestTimeMs: 200},   // in 24h
		{AppID: "app-win", Timestamp: now.Add(-30 * time.Hour), Status: 500, RequestTimeMs: 999},  // outside 24h
	}
	for _, e := range entries {
		if err := agg.IngestAccessLog(e); err != nil {
			t.Fatalf("IngestAccessLog: %v", err)
		}
	}

	r15m, err := agg.RollupWindow("app-win", telemetry.Window15m, now)
	if err != nil {
		t.Fatalf("RollupWindow(15m): %v", err)
	}
	if r15m.TotalRequests != 1 || r15m.P99LatencyMs != 10 || r15m.Status5xxCount != 0 {
		t.Fatalf("15m rollup mismatch: %+v", r15m)
	}

	r1h, err := agg.RollupWindow("app-win", telemetry.Window1h, now)
	if err != nil {
		t.Fatalf("RollupWindow(1h): %v", err)
	}
	if r1h.TotalRequests != 2 || r1h.Status5xxCount != 1 || !almostEqual(r1h.Error5xxRate, 50.0, 1e-6) || r1h.P99LatencyMs != 50 {
		t.Fatalf("1h rollup mismatch: %+v", r1h)
	}

	r24h, err := agg.RollupWindow("app-win", telemetry.Window24h, now)
	if err != nil {
		t.Fatalf("RollupWindow(24h): %v", err)
	}
	if r24h.TotalRequests != 3 || r24h.Status4xxCount != 1 || r24h.Status5xxCount != 1 || r24h.P99LatencyMs != 200 {
		t.Fatalf("24h rollup mismatch: %+v", r24h)
	}

	if _, err := agg.RollupWindow("app-win", telemetry.RollupWindow("7d"), now); err == nil {
		t.Fatal("expected error for unsupported rollup window")
	}
}

func TestMetricsRollupOOMCounterResetPruneAndValidation(t *testing.T) {
	now := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)
	agg := telemetry.NewMetricsRollupAggregator(
		telemetry.WithRollupClock(func() time.Time { return now }),
		telemetry.WithMaxRetention(time.Hour),
	)

	// Empty app returns zero-value rollup without error.
	empty, err := agg.RollupWindow("app-unknown", telemetry.Window15m, now)
	if err != nil {
		t.Fatalf("RollupWindow(empty): %v", err)
	}
	if empty.TotalRequests != 0 || empty.P99LatencyMs != 0 || empty.OOMKillCount != 0 {
		t.Fatalf("expected zero-value empty rollup, got %+v", empty)
	}

	// OOM counter reset across unit restart: baseline 10 -> 12 (+2) -> 0 (+0) -> 1 (+1) => 3 OOM kills.
	for _, s := range []telemetry.CgroupSnapshot{
		{AppID: "app-reset", CollectedAt: now.Add(-2 * time.Hour), OOMKillCount: 10},
		{AppID: "app-reset", CollectedAt: now.Add(-10 * time.Minute), OOMKillCount: 12},
		{AppID: "app-reset", CollectedAt: now.Add(-5 * time.Minute), OOMKillCount: 0},
		{AppID: "app-reset", CollectedAt: now.Add(-1 * time.Minute), OOMKillCount: 1},
	} {
		if err := agg.IngestCgroupSnapshot(s); err != nil {
			t.Fatalf("IngestCgroupSnapshot: %v", err)
		}
	}

	// Prune must preserve the pre-retention baseline snapshot (OOM=10) while dropping expired access logs.
	if err := agg.IngestAccessLog(telemetry.AccessLogEntry{
		AppID:         "app-reset",
		Timestamp:     now.Add(-2 * time.Hour),
		Status:        200,
		RequestTimeMs: 5,
	}); err != nil {
		t.Fatalf("IngestAccessLog: %v", err)
	}
	agg.Prune(now)

	r, err := agg.RollupWindow("app-reset", telemetry.Window15m, now)
	if err != nil {
		t.Fatalf("RollupWindow: %v", err)
	}
	if r.OOMKillCount != 3 {
		t.Fatalf("expected OOMKillCount=3 across counter reset + prune, got %d", r.OOMKillCount)
	}
	if r.TotalRequests != 0 {
		t.Fatalf("expected pruned expired access logs to yield 0 requests, got %d", r.TotalRequests)
	}

	// Invalid inputs must fail closed.
	if err := agg.IngestAccessLogJSON([]byte(`{not-json`)); err == nil {
		t.Fatal("expected error for malformed JSON")
	}
	if err := agg.IngestAccessLog(telemetry.AccessLogEntry{AppID: "app-x", Status: 200, RequestTimeMs: -1}); err == nil {
		t.Fatal("expected error for negative request_time_ms")
	}
	if err := agg.IngestAccessLog(telemetry.AccessLogEntry{AppID: "app-x", Status: 999, RequestTimeMs: 10}); err == nil {
		t.Fatal("expected error for invalid status code")
	}
}

func TestMetricsRollupConcurrentRaceSafety(t *testing.T) {
	now := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)
	agg := telemetry.NewMetricsRollupAggregator(telemetry.WithRollupClock(func() time.Time { return now }))

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = agg.IngestAccessLog(telemetry.AccessLogEntry{
					AppID:         "app-race",
					Timestamp:     now.Add(-time.Duration(j) * time.Second),
					Status:        200 + (j%4)*100,
					RequestTimeMs: float64(worker*10 + j),
				})
				_ = agg.IngestCgroupSnapshot(telemetry.CgroupSnapshot{
					AppID:              "app-race",
					CollectedAt:        now.Add(-time.Duration(20-j) * time.Second),
					CPUUsageUsec:       uint64(j * 100_000),
					MemoryCurrentBytes: uint64(100 + j),
					MemoryMaxBytes:     1000,
					OOMKillCount:       uint64(j / 10),
				})
				_, _ = agg.RollupWindow("app-race", telemetry.Window15m, now)
			}
		}(i)
	}
	wg.Wait()
}
