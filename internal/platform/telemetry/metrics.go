package telemetry

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// PrometheusTextContentType is the standard Prometheus 0.0.4 exposition content type.
const PrometheusTextContentType = "text/plain; version=0.0.4; charset=utf-8"

// DefaultLatencyBuckets defines standard HTTP / RPC latency buckets in seconds.
var DefaultLatencyBuckets = []float64{
	0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10,
}

type metricFamily interface {
	metricName() string
	writePrometheus(w *bytes.Buffer)
}

// Registry is a thread-safe, zero-dependency Prometheus text-format metrics registry.
type Registry struct {
	serviceName string

	mu         sync.RWMutex
	families   map[string]metricFamily
	collectors []func(*Registry)

	// Pre-registered standard hosting-panel metrics.
	HTTPRequestsTotal          *Counter
	HTTPRequestDurationSeconds *Histogram
	CacheL1HitsTotal           *Counter
	CacheL1MissesTotal         *Counter
	OutboxPending              *Gauge
	AddonCircuitState          *Gauge
	DBPoolConns                *Gauge
}

// NewRegistry creates a Registry pre-populated with all standard hosting-panel metrics.
func NewRegistry() *Registry {
	return NewRegistryWithService("hosting-panel")
}

// NewRegistryWithService creates a Registry tagged with a service name and pre-populated
// with all standard hosting-panel metrics.
func NewRegistryWithService(serviceName string) *Registry {
	if strings.TrimSpace(serviceName) == "" {
		serviceName = "hosting-panel"
	}
	r := &Registry{
		serviceName: strings.TrimSpace(serviceName),
		families:    make(map[string]metricFamily),
	}

	r.HTTPRequestsTotal = r.NewCounter(
		"panel_http_requests_total",
		"Total HTTP requests processed by the control plane.",
		"method", "path", "status",
	)
	r.HTTPRequestDurationSeconds = r.NewHistogram(
		"panel_http_request_duration_seconds",
		"HTTP request latency distribution in seconds.",
		DefaultLatencyBuckets,
		"method", "path",
	)
	r.CacheL1HitsTotal = r.NewCounter(
		"panel_cache_l1_hits_total",
		"Total in-process L1 cache hits.",
	)
	r.CacheL1MissesTotal = r.NewCounter(
		"panel_cache_l1_misses_total",
		"Total in-process L1 cache misses.",
	)
	r.OutboxPending = r.NewGauge(
		"panel_outbox_pending",
		"Current number of pending transactional outbox messages awaiting dispatch.",
	)
	r.AddonCircuitState = r.NewGauge(
		"panel_addon_circuit_state",
		"Current addon circuit breaker state (0=closed, 1=half_open, 2=open).",
		"addon",
	)
	r.DBPoolConns = r.NewGauge(
		"panel_db_pool_conns",
		"Current PostgreSQL connection pool counts partitioned by connection state.",
		"state",
	)

	// Ensure zero-label baseline counters/gauges are always emitted on scrape.
	r.CacheL1HitsTotal.Add(0)
	r.CacheL1MissesTotal.Add(0)
	r.OutboxPending.Set(0)

	return r
}

// ServiceName returns the configured service name for this registry.
func (r *Registry) ServiceName() string {
	return r.serviceName
}

// RegisterCollector registers a callback invoked on each metrics scrape before rendering.
// Callbacks may safely update metrics on r without deadlocking.
func (r *Registry) RegisterCollector(fn func(*Registry)) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	r.collectors = append(r.collectors, fn)
	r.mu.Unlock()
}

// NewCounter registers (or returns an existing) thread-safe monotonic Counter family.
func (r *Registry) NewCounter(name, help string, labelNames ...string) *Counter {
	r.mu.Lock()
	defer r.mu.Unlock()

	if existing, ok := r.families[name]; ok {
		if c, typeOK := existing.(*Counter); typeOK {
			return c
		}
	}
	c := &Counter{
		name:       name,
		help:       help,
		labelNames: append([]string(nil), labelNames...),
		series:     make(map[string]*counterSeries),
	}
	r.families[name] = c
	return c
}

// NewGauge registers (or returns an existing) thread-safe Gauge family.
func (r *Registry) NewGauge(name, help string, labelNames ...string) *Gauge {
	r.mu.Lock()
	defer r.mu.Unlock()

	if existing, ok := r.families[name]; ok {
		if g, typeOK := existing.(*Gauge); typeOK {
			return g
		}
	}
	g := &Gauge{
		name:       name,
		help:       help,
		labelNames: append([]string(nil), labelNames...),
		series:     make(map[string]*gaugeSeries),
	}
	r.families[name] = g
	return g
}

// NewHistogram registers (or returns an existing) thread-safe Histogram family.
func (r *Registry) NewHistogram(name, help string, buckets []float64, labelNames ...string) *Histogram {
	r.mu.Lock()
	defer r.mu.Unlock()

	if existing, ok := r.families[name]; ok {
		if h, typeOK := existing.(*Histogram); typeOK {
			return h
		}
	}
	normBuckets := normalizeBuckets(buckets)
	h := &Histogram{
		name:       name,
		help:       help,
		labelNames: append([]string(nil), labelNames...),
		buckets:    normBuckets,
		series:     make(map[string]*histogramSeries),
	}
	r.families[name] = h
	return h
}

// Render writes all registered metrics in Prometheus 0.0.4 text exposition format.
func (r *Registry) Render(w io.Writer) error {
	r.mu.RLock()
	collectors := make([]func(*Registry), len(r.collectors))
	copy(collectors, r.collectors)
	r.mu.RUnlock()

	for _, fn := range collectors {
		fn(r)
	}

	r.mu.RLock()
	names := make([]string, 0, len(r.families))
	for name := range r.families {
		names = append(names, name)
	}
	sort.Strings(names)
	ordered := make([]metricFamily, 0, len(names))
	for _, name := range names {
		ordered = append(ordered, r.families[name])
	}
	r.mu.RUnlock()

	var buf bytes.Buffer
	for _, fam := range ordered {
		fam.writePrometheus(&buf)
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// Text returns the Prometheus text exposition payload as a string.
func (r *Registry) Text() string {
	var buf bytes.Buffer
	_ = r.Render(&buf)
	return buf.String()
}

// Handler returns an http.Handler emitting Prometheus 0.0.4 text with Cache-Control: no-store.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var buf bytes.Buffer
		_ = r.Render(&buf)

		w.Header().Set("Content-Type", PrometheusTextContentType)
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		w.Header().Set("Pragma", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
	})
}

// Counter is a thread-safe monotonically increasing Prometheus counter family.
type Counter struct {
	name       string
	help       string
	labelNames []string

	mu     sync.RWMutex
	series map[string]*counterSeries
}

type counterSeries struct {
	labelValues []string
	value       float64
}

func (c *Counter) metricName() string { return c.name }

// Inc increments the counter for the given label values by 1.
func (c *Counter) Inc(labelValues ...string) {
	c.Add(1, labelValues...)
}

// Add increments the counter by delta (non-negative values only; negative deltas are ignored).
func (c *Counter) Add(delta float64, labelValues ...string) {
	if delta < 0 || math.IsNaN(delta) || math.IsInf(delta, 0) {
		return
	}
	vals := normalizeLabelValues(len(c.labelNames), labelValues)
	key := seriesKey(vals)

	c.mu.Lock()
	s, ok := c.series[key]
	if !ok {
		s = &counterSeries{labelValues: vals}
		c.series[key] = s
	}
	s.value += delta
	c.mu.Unlock()
}

// SetAtLeast advances the counter monotonically to total if total exceeds its current value.
// Useful for synchronizing external cumulative counters (such as TwoTierCache.Stats()).
func (c *Counter) SetAtLeast(total float64, labelValues ...string) {
	if total < 0 || math.IsNaN(total) || math.IsInf(total, 0) {
		return
	}
	vals := normalizeLabelValues(len(c.labelNames), labelValues)
	key := seriesKey(vals)

	c.mu.Lock()
	s, ok := c.series[key]
	if !ok {
		s = &counterSeries{labelValues: vals, value: total}
		c.series[key] = s
	} else if total > s.value {
		s.value = total
	}
	c.mu.Unlock()
}

// Value returns the current counter value for labelValues.
func (c *Counter) Value(labelValues ...string) float64 {
	vals := normalizeLabelValues(len(c.labelNames), labelValues)
	key := seriesKey(vals)

	c.mu.RLock()
	defer c.mu.RUnlock()
	if s, ok := c.series[key]; ok {
		return s.value
	}
	return 0
}

func (c *Counter) writePrometheus(buf *bytes.Buffer) {
	fmt.Fprintf(buf, "# HELP %s %s\n", c.name, escapeHelp(c.help))
	fmt.Fprintf(buf, "# TYPE %s counter\n", c.name)

	c.mu.RLock()
	type row struct {
		labels string
		val    float64
	}
	rows := make([]row, 0, len(c.series))
	for _, s := range c.series {
		rows = append(rows, row{
			labels: formatLabels(c.labelNames, s.labelValues, "", ""),
			val:    s.value,
		})
	}
	c.mu.RUnlock()

	sort.Slice(rows, func(i, j int) bool { return rows[i].labels < rows[j].labels })
	for _, r := range rows {
		fmt.Fprintf(buf, "%s%s %s\n", c.name, r.labels, formatFloat(r.val))
	}
}

// Gauge is a thread-safe Prometheus gauge family whose value may increase or decrease.
type Gauge struct {
	name       string
	help       string
	labelNames []string

	mu     sync.RWMutex
	series map[string]*gaugeSeries
}

type gaugeSeries struct {
	labelValues []string
	value       float64
}

func (g *Gauge) metricName() string { return g.name }

// Set sets the gauge value for labelValues.
func (g *Gauge) Set(val float64, labelValues ...string) {
	if math.IsNaN(val) {
		return
	}
	vals := normalizeLabelValues(len(g.labelNames), labelValues)
	key := seriesKey(vals)

	g.mu.Lock()
	s, ok := g.series[key]
	if !ok {
		s = &gaugeSeries{labelValues: vals}
		g.series[key] = s
	}
	s.value = val
	g.mu.Unlock()
}

// Inc increments the gauge by 1.
func (g *Gauge) Inc(labelValues ...string) {
	g.Add(1, labelValues...)
}

// Dec decrements the gauge by 1.
func (g *Gauge) Dec(labelValues ...string) {
	g.Add(-1, labelValues...)
}

// Add adds delta to the gauge for labelValues.
func (g *Gauge) Add(delta float64, labelValues ...string) {
	if math.IsNaN(delta) {
		return
	}
	vals := normalizeLabelValues(len(g.labelNames), labelValues)
	key := seriesKey(vals)

	g.mu.Lock()
	s, ok := g.series[key]
	if !ok {
		s = &gaugeSeries{labelValues: vals}
		g.series[key] = s
	}
	s.value += delta
	g.mu.Unlock()
}

// Value returns the current gauge value for labelValues.
func (g *Gauge) Value(labelValues ...string) float64 {
	vals := normalizeLabelValues(len(g.labelNames), labelValues)
	key := seriesKey(vals)

	g.mu.RLock()
	defer g.mu.RUnlock()
	if s, ok := g.series[key]; ok {
		return s.value
	}
	return 0
}

func (g *Gauge) writePrometheus(buf *bytes.Buffer) {
	fmt.Fprintf(buf, "# HELP %s %s\n", g.name, escapeHelp(g.help))
	fmt.Fprintf(buf, "# TYPE %s gauge\n", g.name)

	g.mu.RLock()
	type row struct {
		labels string
		val    float64
	}
	rows := make([]row, 0, len(g.series))
	for _, s := range g.series {
		rows = append(rows, row{
			labels: formatLabels(g.labelNames, s.labelValues, "", ""),
			val:    s.value,
		})
	}
	g.mu.RUnlock()

	sort.Slice(rows, func(i, j int) bool { return rows[i].labels < rows[j].labels })
	for _, r := range rows {
		fmt.Fprintf(buf, "%s%s %s\n", g.name, r.labels, formatFloat(r.val))
	}
}

// Histogram is a thread-safe Prometheus cumulative latency histogram family.
type Histogram struct {
	name       string
	help       string
	labelNames []string
	buckets    []float64

	mu     sync.RWMutex
	series map[string]*histogramSeries
}

type histogramSeries struct {
	labelValues  []string
	bucketCounts []uint64
	sum          float64
	count        uint64
}

// HistogramSnapshot captures an immutable snapshot of a single histogram label series.
type HistogramSnapshot struct {
	Buckets      []float64
	BucketCounts []uint64
	Sum          float64
	Count        uint64
}

func (h *Histogram) metricName() string { return h.name }

// Observe records a single observation v into the histogram series for labelValues.
func (h *Histogram) Observe(v float64, labelValues ...string) {
	if math.IsNaN(v) {
		return
	}
	vals := normalizeLabelValues(len(h.labelNames), labelValues)
	key := seriesKey(vals)

	h.mu.Lock()
	s, ok := h.series[key]
	if !ok {
		s = &histogramSeries{
			labelValues:  vals,
			bucketCounts: make([]uint64, len(h.buckets)),
		}
		h.series[key] = s
	}
	for i, bound := range h.buckets {
		if v <= bound {
			s.bucketCounts[i]++
		}
	}
	s.sum += v
	s.count++
	h.mu.Unlock()
}

// Snapshot returns a copy of the histogram state for labelValues.
func (h *Histogram) Snapshot(labelValues ...string) HistogramSnapshot {
	vals := normalizeLabelValues(len(h.labelNames), labelValues)
	key := seriesKey(vals)

	h.mu.RLock()
	defer h.mu.RUnlock()
	out := HistogramSnapshot{
		Buckets:      append([]float64(nil), h.buckets...),
		BucketCounts: make([]uint64, len(h.buckets)),
	}
	if s, ok := h.series[key]; ok {
		copy(out.BucketCounts, s.bucketCounts)
		out.Sum = s.sum
		out.Count = s.count
	}
	return out
}

func (h *Histogram) writePrometheus(buf *bytes.Buffer) {
	fmt.Fprintf(buf, "# HELP %s %s\n", h.name, escapeHelp(h.help))
	fmt.Fprintf(buf, "# TYPE %s histogram\n", h.name)

	h.mu.RLock()
	type row struct {
		baseLabels string
		vals       []string
		counts     []uint64
		sum        float64
		count      uint64
	}
	rows := make([]row, 0, len(h.series))
	for _, s := range h.series {
		countsCopy := make([]uint64, len(s.bucketCounts))
		copy(countsCopy, s.bucketCounts)
		rows = append(rows, row{
			baseLabels: formatLabels(h.labelNames, s.labelValues, "", ""),
			vals:       append([]string(nil), s.labelValues...),
			counts:     countsCopy,
			sum:        s.sum,
			count:      s.count,
		})
	}
	h.mu.RUnlock()

	sort.Slice(rows, func(i, j int) bool { return rows[i].baseLabels < rows[j].baseLabels })
	for _, r := range rows {
		for i, bound := range h.buckets {
			lbl := formatLabels(h.labelNames, r.vals, "le", formatFloat(bound))
			fmt.Fprintf(buf, "%s_bucket%s %d\n", h.name, lbl, r.counts[i])
		}
		infLbl := formatLabels(h.labelNames, r.vals, "le", "+Inf")
		fmt.Fprintf(buf, "%s_bucket%s %d\n", h.name, infLbl, r.count)
		fmt.Fprintf(buf, "%s_sum%s %s\n", h.name, r.baseLabels, formatFloat(r.sum))
		fmt.Fprintf(buf, "%s_count%s %d\n", h.name, r.baseLabels, r.count)
	}
}

func normalizeBuckets(buckets []float64) []float64 {
	src := buckets
	if len(src) == 0 {
		src = DefaultLatencyBuckets
	}
	out := make([]float64, 0, len(src))
	for _, b := range src {
		if math.IsNaN(b) || math.IsInf(b, 0) {
			continue
		}
		out = append(out, b)
	}
	if len(out) == 0 {
		out = append(out, DefaultLatencyBuckets...)
	}
	sort.Float64s(out)
	dedup := out[:0]
	for _, b := range out {
		if len(dedup) == 0 || dedup[len(dedup)-1] != b {
			dedup = append(dedup, b)
		}
	}
	return dedup
}

func normalizeLabelValues(expected int, vals []string) []string {
	if expected == 0 {
		return nil
	}
	out := make([]string, expected)
	for i := 0; i < expected && i < len(vals); i++ {
		out[i] = vals[i]
	}
	return out
}

func seriesKey(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	return strings.Join(vals, "\x00")
}

func formatLabels(names, vals []string, extraName, extraVal string) string {
	total := len(names)
	if extraName != "" {
		total++
	}
	if total == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	first := true
	for i, name := range names {
		if !first {
			b.WriteByte(',')
		}
		first = false
		v := ""
		if i < len(vals) {
			v = vals[i]
		}
		b.WriteString(name)
		b.WriteString(`="`)
		b.WriteString(escapeLabelValue(v))
		b.WriteByte('"')
	}
	if extraName != "" {
		if !first {
			b.WriteByte(',')
		}
		b.WriteString(extraName)
		b.WriteString(`="`)
		b.WriteString(escapeLabelValue(extraVal))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

func escapeHelp(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

func escapeLabelValue(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

func formatFloat(v float64) string {
	if math.IsInf(v, 1) {
		return "+Inf"
	}
	if math.IsInf(v, -1) {
		return "-Inf"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}
