package telemetry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RollupWindow identifies one of the standard configurable metrics rollup windows.
type RollupWindow string

const (
	Window15m RollupWindow = "15m"
	Window1h  RollupWindow = "1h"
	Window24h RollupWindow = "24h"

	defaultRollupRetention = 24 * time.Hour
)

var (
	// ErrInvalidRollupWindow indicates an unsupported or non-positive rollup window.
	ErrInvalidRollupWindow = errors.New("telemetry: invalid rollup window")
	// ErrInvalidMetricEntry indicates a malformed access log entry or cgroup snapshot.
	ErrInvalidMetricEntry = errors.New("telemetry: invalid metric entry")
)

// Duration converts a standard RollupWindow ("15m", "1h", "24h") into a time.Duration.
func (w RollupWindow) Duration() (time.Duration, error) {
	switch w {
	case Window15m:
		return 15 * time.Minute, nil
	case Window1h:
		return time.Hour, nil
	case Window24h:
		return 24 * time.Hour, nil
	default:
		return 0, fmt.Errorf("%w: unsupported window %q", ErrInvalidRollupWindow, w)
	}
}

// AccessLogEntry is a clean, package-local representation of a structured Nginx JSON access log entry.
type AccessLogEntry struct {
	Timestamp     time.Time `json:"timestamp"`
	AppID         string    `json:"app_id"`
	Host          string    `json:"host,omitempty"`
	Method        string    `json:"method,omitempty"`
	URI           string    `json:"uri,omitempty"`
	Status        int       `json:"status"`
	RequestTimeMs float64   `json:"request_time_ms"`
	BytesSent     int64     `json:"bytes_sent,omitempty"`
}

type rawRollupAccessLog struct {
	TS            string          `json:"ts"`
	Timestamp     string          `json:"timestamp"`
	AppID         string          `json:"app_id"`
	Host          string          `json:"host"`
	Method        string          `json:"method"`
	URI           string          `json:"uri"`
	Status        int             `json:"status"`
	RequestTimeMs json.RawMessage `json:"request_time_ms"`
	RequestTime   json.RawMessage `json:"request_time"`
	BytesSent     int64           `json:"bytes_sent"`
}

// ParseAccessLogJSON parses an Nginx JSON access log line supporting both `request_time_ms` (ms)
// and standard Nginx `request_time` (seconds, numeric or quoted string).
func ParseAccessLogJSON(line []byte) (AccessLogEntry, error) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return AccessLogEntry{}, fmt.Errorf("%w: empty access log JSON", ErrInvalidMetricEntry)
	}

	var raw rawRollupAccessLog
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return AccessLogEntry{}, fmt.Errorf("%w: decode access log JSON: %v", ErrInvalidMetricEntry, err)
	}

	var ts time.Time
	tsRaw := strings.TrimSpace(raw.TS)
	if tsRaw == "" {
		tsRaw = strings.TrimSpace(raw.Timestamp)
	}
	if tsRaw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, tsRaw)
		if err != nil {
			return AccessLogEntry{}, fmt.Errorf("%w: invalid timestamp %q: %v", ErrInvalidMetricEntry, tsRaw, err)
		}
		ts = parsed.UTC()
	}

	var latencyMs float64
	if hasJSONValue(raw.RequestTimeMs) {
		v, err := parseFlexibleRollupFloat(raw.RequestTimeMs)
		if err != nil {
			return AccessLogEntry{}, fmt.Errorf("%w: parse request_time_ms: %v", ErrInvalidMetricEntry, err)
		}
		latencyMs = v
	} else if hasJSONValue(raw.RequestTime) {
		sec, err := parseFlexibleRollupFloat(raw.RequestTime)
		if err != nil {
			return AccessLogEntry{}, fmt.Errorf("%w: parse request_time: %v", ErrInvalidMetricEntry, err)
		}
		latencyMs = sec * 1000.0
	}

	entry := AccessLogEntry{
		Timestamp:     ts,
		AppID:         strings.TrimSpace(raw.AppID),
		Host:          strings.TrimSpace(raw.Host),
		Method:        strings.TrimSpace(raw.Method),
		URI:           strings.TrimSpace(raw.URI),
		Status:        raw.Status,
		RequestTimeMs: latencyMs,
		BytesSent:     raw.BytesSent,
	}
	if err := validateAccessLogEntry(entry); err != nil {
		return AccessLogEntry{}, err
	}
	return entry, nil
}

// CgroupSnapshot is a clean, package-local point-in-time cgroup v2 resource sample for an application.
type CgroupSnapshot struct {
	AppID              string    `json:"app_id"`
	NodeID             string    `json:"node_id,omitempty"`
	CollectedAt        time.Time `json:"collected_at"`
	CPUUsageUsec       uint64    `json:"cpu_usage_usec"`
	CPUPercent         *float64  `json:"cpu_percent,omitempty"`
	MemoryCurrentBytes uint64    `json:"memory_current_bytes"`
	MemoryMaxBytes     uint64    `json:"memory_max_bytes"`
	MemoryUnlimited    bool      `json:"memory_unlimited,omitempty"`
	OOMKillCount       uint64    `json:"oom_kill_count"`
}

// MetricsRollup is an immutable aggregated operational metrics view for one application over a window.
type MetricsRollup struct {
	AppID       string        `json:"app_id"`
	Window      time.Duration `json:"window_ns"`
	WindowStart time.Time     `json:"window_start"`
	WindowEnd   time.Time     `json:"window_end"`

	TotalRequests  uint64  `json:"total_requests"`
	Status2xxCount uint64  `json:"status_2xx_count"`
	Status3xxCount uint64  `json:"status_3xx_count"`
	Status4xxCount uint64  `json:"status_4xx_count"`
	Status5xxCount uint64  `json:"status_5xx_count"`
	Error4xxRate   float64 `json:"error_4xx_rate"` // percentage in [0, 100]
	Error5xxRate   float64 `json:"error_5xx_rate"` // percentage in [0, 100]

	P50LatencyMs float64 `json:"p50_latency_ms"`
	P95LatencyMs float64 `json:"p95_latency_ms"`
	P99LatencyMs float64 `json:"p99_latency_ms"`

	AvgCPUPercent      float64 `json:"avg_cpu_percent"`
	PeakCPUPercent     float64 `json:"peak_cpu_percent"`
	MemoryCurrentBytes uint64  `json:"memory_current_bytes"`
	MemoryMaxBytes     uint64  `json:"memory_max_bytes"`
	MemoryPeakBytes    uint64  `json:"memory_peak_bytes"`
	MemoryUsagePercent float64 `json:"memory_usage_percent"` // percentage in [0, 100]
	MemoryUnlimited    bool    `json:"memory_unlimited"`
	OOMKillCount       uint64  `json:"oom_kill_count"`
}

// RollupOption configures a MetricsRollupAggregator.
type RollupOption func(*MetricsRollupAggregator)

// WithRollupClock injects a deterministic clock for default timestamps and pruning.
func WithRollupClock(now func() time.Time) RollupOption {
	return func(a *MetricsRollupAggregator) {
		if now != nil {
			a.now = now
		}
	}
}

// WithMaxRetention sets the maximum retention duration for stored samples (default 24h).
func WithMaxRetention(d time.Duration) RollupOption {
	return func(a *MetricsRollupAggregator) {
		if d > 0 {
			a.maxRetention = d
		}
	}
}

type appMetricSeries struct {
	accessLogs []AccessLogEntry
	cgroups    []CgroupSnapshot
}

// MetricsRollupAggregator ingests Nginx access logs and cgroup v2 snapshots and computes
// deterministic latency percentiles (p50/p95/p99), HTTP error rates, CPU/memory stats,
// and OOM kill counts over configurable windows (15m, 1h, 24h).
type MetricsRollupAggregator struct {
	now          func() time.Time
	maxRetention time.Duration

	mu   sync.RWMutex
	apps map[string]*appMetricSeries
}

// NewMetricsRollupAggregator constructs a thread-safe MetricsRollupAggregator.
func NewMetricsRollupAggregator(opts ...RollupOption) *MetricsRollupAggregator {
	a := &MetricsRollupAggregator{
		now:          func() time.Time { return time.Now().UTC() },
		maxRetention: defaultRollupRetention,
		apps:         make(map[string]*appMetricSeries),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// IngestAccessLogJSON parses and ingests a single Nginx JSON access log line.
func (a *MetricsRollupAggregator) IngestAccessLogJSON(line []byte) error {
	entry, err := ParseAccessLogJSON(line)
	if err != nil {
		return err
	}
	return a.IngestAccessLog(entry)
}

// IngestAccessLog validates and records a single AccessLogEntry.
func (a *MetricsRollupAggregator) IngestAccessLog(entry AccessLogEntry) error {
	if err := validateAccessLogEntry(entry); err != nil {
		return err
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = a.now().UTC()
	} else {
		entry.Timestamp = entry.Timestamp.UTC()
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	series := a.seriesForLocked(entry.AppID)
	series.accessLogs = append(series.accessLogs, entry)
	return nil
}

// IngestCgroupSnapshot validates and records a single CgroupSnapshot.
func (a *MetricsRollupAggregator) IngestCgroupSnapshot(snap CgroupSnapshot) error {
	snap.AppID = strings.TrimSpace(snap.AppID)
	if snap.AppID == "" {
		return fmt.Errorf("%w: cgroup snapshot app_id is required", ErrInvalidMetricEntry)
	}
	if snap.CPUPercent != nil {
		v := *snap.CPUPercent
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return fmt.Errorf("%w: invalid cpu_percent %v", ErrInvalidMetricEntry, v)
		}
		copied := v
		snap.CPUPercent = &copied
	}
	if snap.CollectedAt.IsZero() {
		snap.CollectedAt = a.now().UTC()
	} else {
		snap.CollectedAt = snap.CollectedAt.UTC()
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	series := a.seriesForLocked(snap.AppID)
	series.cgroups = append(series.cgroups, snap)
	return nil
}

// RollupWindow computes an aggregated MetricsRollup over one of the standard RollupWindows ("15m", "1h", "24h").
func (a *MetricsRollupAggregator) RollupWindow(appID string, window RollupWindow, now time.Time) (MetricsRollup, error) {
	dur, err := window.Duration()
	if err != nil {
		return MetricsRollup{}, err
	}
	return a.Rollup(appID, dur, now)
}

// Rollup computes a deterministic MetricsRollup for appID over the trailing window ending at now.
func (a *MetricsRollupAggregator) Rollup(appID string, window time.Duration, now time.Time) (MetricsRollup, error) {
	appID = strings.TrimSpace(appID)
	if appID == "" {
		return MetricsRollup{}, fmt.Errorf("%w: app_id is required", ErrInvalidMetricEntry)
	}
	if window <= 0 {
		return MetricsRollup{}, fmt.Errorf("%w: window duration must be positive", ErrInvalidRollupWindow)
	}
	if now.IsZero() {
		now = a.now().UTC()
	} else {
		now = now.UTC()
	}

	windowStart := now.Add(-window)
	out := MetricsRollup{
		AppID:       appID,
		Window:      window,
		WindowStart: windowStart,
		WindowEnd:   now,
	}

	a.mu.RLock()
	series, ok := a.apps[appID]
	if !ok {
		a.mu.RUnlock()
		return out, nil
	}

	var latencies []float64
	for _, entry := range series.accessLogs {
		if entry.Timestamp.Before(windowStart) || entry.Timestamp.After(now) {
			continue
		}
		out.TotalRequests++
		switch {
		case entry.Status >= 200 && entry.Status < 300:
			out.Status2xxCount++
		case entry.Status >= 300 && entry.Status < 400:
			out.Status3xxCount++
		case entry.Status >= 400 && entry.Status < 500:
			out.Status4xxCount++
		case entry.Status >= 500 && entry.Status < 600:
			out.Status5xxCount++
		}
		latencies = append(latencies, entry.RequestTimeMs)
	}

	var inWindowSnaps []CgroupSnapshot
	var preWindowSnap *CgroupSnapshot
	for i := range series.cgroups {
		s := series.cgroups[i]
		if s.CollectedAt.After(now) {
			continue
		}
		if s.CollectedAt.Before(windowStart) {
			if preWindowSnap == nil || s.CollectedAt.After(preWindowSnap.CollectedAt) {
				cp := s
				preWindowSnap = &cp
			}
			continue
		}
		inWindowSnaps = append(inWindowSnaps, s)
	}
	a.mu.RUnlock()

	if out.TotalRequests > 0 {
		total := float64(out.TotalRequests)
		out.Error4xxRate = (float64(out.Status4xxCount) / total) * 100.0
		out.Error5xxRate = (float64(out.Status5xxCount) / total) * 100.0

		slices.Sort(latencies)
		out.P50LatencyMs = nearestRankPercentile(latencies, 50)
		out.P95LatencyMs = nearestRankPercentile(latencies, 95)
		out.P99LatencyMs = nearestRankPercentile(latencies, 99)
	}

	if len(inWindowSnaps) > 0 {
		sort.SliceStable(inWindowSnaps, func(i, j int) bool {
			return inWindowSnaps[i].CollectedAt.Before(inWindowSnaps[j].CollectedAt)
		})
		aggregateCgroupWindow(&out, preWindowSnap, inWindowSnaps)
	}

	return out, nil
}

// Prune removes access log entries older than maxRetention relative to now, while preserving
// the most recent cgroup snapshot preceding the retention cutoff as an OOM baseline.
func (a *MetricsRollupAggregator) Prune(now time.Time) {
	if now.IsZero() {
		now = a.now().UTC()
	} else {
		now = now.UTC()
	}
	cutoff := now.Add(-a.maxRetention)

	a.mu.Lock()
	defer a.mu.Unlock()
	for appID, series := range a.apps {
		keptLogs := series.accessLogs[:0]
		for _, e := range series.accessLogs {
			if !e.Timestamp.Before(cutoff) {
				keptLogs = append(keptLogs, e)
			}
		}
		series.accessLogs = keptLogs

		var latestBefore *CgroupSnapshot
		keptSnaps := make([]CgroupSnapshot, 0, len(series.cgroups))
		for _, s := range series.cgroups {
			if s.CollectedAt.Before(cutoff) {
				if latestBefore == nil || s.CollectedAt.After(latestBefore.CollectedAt) {
					cp := s
					latestBefore = &cp
				}
			} else {
				keptSnaps = append(keptSnaps, s)
			}
		}
		if latestBefore != nil {
			keptSnaps = append([]CgroupSnapshot{*latestBefore}, keptSnaps...)
		}
		series.cgroups = keptSnaps

		if len(series.accessLogs) == 0 && len(series.cgroups) == 0 {
			delete(a.apps, appID)
		}
	}
}

func (a *MetricsRollupAggregator) seriesForLocked(appID string) *appMetricSeries {
	s, ok := a.apps[appID]
	if !ok {
		s = &appMetricSeries{}
		a.apps[appID] = s
	}
	return s
}

func aggregateCgroupWindow(out *MetricsRollup, preWindow *CgroupSnapshot, snaps []CgroupSnapshot) {
	// Memory metrics: peak across window, current/max from latest snapshot.
	var peakMem uint64
	for _, s := range snaps {
		if s.MemoryCurrentBytes > peakMem {
			peakMem = s.MemoryCurrentBytes
		}
	}
	latest := snaps[len(snaps)-1]
	out.MemoryCurrentBytes = latest.MemoryCurrentBytes
	out.MemoryMaxBytes = latest.MemoryMaxBytes
	out.MemoryPeakBytes = peakMem
	out.MemoryUnlimited = latest.MemoryUnlimited
	if !latest.MemoryUnlimited && latest.MemoryMaxBytes > 0 {
		out.MemoryUsagePercent = (float64(latest.MemoryCurrentBytes) / float64(latest.MemoryMaxBytes)) * 100.0
	}

	// OOM kills: sum monotonic deltas across snapshots in window, anchored on preWindow baseline if present.
	var prevOOM uint64
	if preWindow != nil {
		prevOOM = preWindow.OOMKillCount
	}
	var totalOOM uint64
	for _, s := range snaps {
		if s.OOMKillCount >= prevOOM {
			totalOOM += s.OOMKillCount - prevOOM
		} else {
			// Counter reset after unit restart.
			totalOOM += s.OOMKillCount
		}
		prevOOM = s.OOMKillCount
	}
	out.OOMKillCount = totalOOM

	// CPU % metrics: prefer explicit CPUPercent samples if supplied; otherwise compute from
	// consecutive cgroup CPUUsageUsec deltas inside the window.
	var (
		explicitSum   float64
		explicitCount int
		explicitPeak  float64
	)
	for _, s := range snaps {
		if s.CPUPercent != nil {
			v := *s.CPUPercent
			explicitSum += v
			explicitCount++
			if v > explicitPeak {
				explicitPeak = v
			}
		}
	}
	if explicitCount > 0 {
		out.AvgCPUPercent = explicitSum / float64(explicitCount)
		out.PeakCPUPercent = explicitPeak
		return
	}

	var (
		totalCPUUsec     float64
		totalElapsedUsec float64
		peakCPU          float64
	)
	for i := 1; i < len(snaps); i++ {
		prev := snaps[i-1]
		curr := snaps[i]
		dtUsec := curr.CollectedAt.Sub(prev.CollectedAt).Microseconds()
		if dtUsec <= 0 || curr.CPUUsageUsec < prev.CPUUsageUsec {
			continue
		}
		deltaUsec := float64(curr.CPUUsageUsec - prev.CPUUsageUsec)
		elapsed := float64(dtUsec)
		pct := (deltaUsec / elapsed) * 100.0
		if pct > peakCPU {
			peakCPU = pct
		}
		totalCPUUsec += deltaUsec
		totalElapsedUsec += elapsed
	}
	if totalElapsedUsec > 0 {
		out.AvgCPUPercent = (totalCPUUsec / totalElapsedUsec) * 100.0
		out.PeakCPUPercent = peakCPU
	}
}

// nearestRankPercentile computes the deterministic nearest-rank percentile p in (0, 100]
// over a non-empty sorted slice.
func nearestRankPercentile(sorted []float64, p float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n == 1 {
		return sorted[0]
	}
	rank := int(math.Ceil((p * float64(n)) / 100.0))
	idx := rank - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= n {
		idx = n - 1
	}
	return sorted[idx]
}

func validateAccessLogEntry(entry AccessLogEntry) error {
	if strings.TrimSpace(entry.AppID) == "" {
		return fmt.Errorf("%w: access log app_id is required", ErrInvalidMetricEntry)
	}
	if entry.Status < 100 || entry.Status > 599 {
		return fmt.Errorf("%w: invalid HTTP status %d", ErrInvalidMetricEntry, entry.Status)
	}
	if math.IsNaN(entry.RequestTimeMs) || math.IsInf(entry.RequestTimeMs, 0) || entry.RequestTimeMs < 0 {
		return fmt.Errorf("%w: invalid request_time_ms %v", ErrInvalidMetricEntry, entry.RequestTimeMs)
	}
	return nil
}

func hasJSONValue(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null"
}

func parseFlexibleRollupFloat(raw json.RawMessage) (float64, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" || s == `""` || s == `"-"` {
		return 0, nil
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) {
		unq, err := strconv.Unquote(s)
		if err != nil {
			return 0, err
		}
		unq = strings.TrimSpace(unq)
		if unq == "" || unq == "-" {
			return 0, nil
		}
		return strconv.ParseFloat(unq, 64)
	}
	return strconv.ParseFloat(s, 64)
}
