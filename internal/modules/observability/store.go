package observability

import (
	"context"
	"encoding/json"
	"hash/fnv"
	"math"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

var (
	_ Store               = (*MemoryStore)(nil)
	_ TxRunner            = (*MemoryTxRunner)(nil)
	_ MetricsSummaryCache = (*MemoryMetricsCache)(nil)
	_ WizardSchemaCache   = (*MemoryWizardCache)(nil)
)

// MemoryStore is a thread-safe in-memory Store implementation strictly modeling
// telemetry_probe_results, telemetry_alert_rules, and telemetry_alerts with snapshot/rollback.
type MemoryStore struct {
	mu     sync.RWMutex
	probes map[string]ProbeResultRecord
	rules  map[string]AlertRuleRecord
	alerts map[string]Alert
}

// NewMemoryStore creates an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		probes: make(map[string]ProbeResultRecord),
		rules:  make(map[string]AlertRuleRecord),
		alerts: make(map[string]Alert),
	}
}

type memoryStoreSnapshot struct {
	probes map[string]ProbeResultRecord
	rules  map[string]AlertRuleRecord
	alerts map[string]Alert
}

func (s *MemoryStore) snapshot() memoryStoreSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	snap := memoryStoreSnapshot{
		probes: make(map[string]ProbeResultRecord, len(s.probes)),
		rules:  make(map[string]AlertRuleRecord, len(s.rules)),
		alerts: make(map[string]Alert, len(s.alerts)),
	}
	for k, v := range s.probes {
		snap.probes[k] = v.Clone()
	}
	for k, v := range s.rules {
		snap.rules[k] = v.Clone()
	}
	for k, v := range s.alerts {
		snap.alerts[k] = v.Clone()
	}
	return snap
}

func (s *MemoryStore) restore(snap memoryStoreSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.probes = snap.probes
	s.rules = snap.rules
	s.alerts = snap.alerts
}

func (s *MemoryStore) RecordProbeResult(_ context.Context, rec ProbeResultRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.probes[rec.ID]; exists {
		return ErrConflict
	}
	s.probes[rec.ID] = rec.Clone()
	return nil
}

func (s *MemoryStore) ComputeMetricsSummary(_ context.Context, appID string, window MetricsWindow, since time.Time) (MetricsSummary, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var (
		latencies      []float64
		totalSamples   int64
		healthySamples int64
		count4xx       int64
		count5xx       int64
	)

	for _, pr := range s.probes {
		if pr.AppID != appID || pr.CheckedAt.Before(since) {
			continue
		}
		totalSamples++
		if pr.Healthy {
			healthySamples++
		}
		if pr.StatusCode != nil {
			code := *pr.StatusCode
			if code >= 400 && code < 500 {
				count4xx++
			} else if code >= 500 && code < 600 {
				count5xx++
			}
		}
		latencies = append(latencies, float64(pr.LatencyMS))
	}

	var oomAlerts uint64
	for _, al := range s.alerts {
		if al.AppID == nil || *al.AppID != appID || al.FiredAt.Before(since) {
			continue
		}
		if isOOMAlert(al, s.rules) {
			oomAlerts++
		}
	}

	if totalSamples == 0 && oomAlerts == 0 {
		return MetricsSummary{}, false, nil
	}

	sort.Float64s(latencies)

	var err4xx, err5xx float64
	if totalSamples > 0 {
		err4xx = float64(count4xx) * 100.0 / float64(totalSamples)
		err5xx = float64(count5xx) * 100.0 / float64(totalSamples)
	}

	return MetricsSummary{
		AppID:          appID,
		Window:         window,
		OOMKillCount:   oomAlerts,
		LatencyP50MS:   percentileCont(latencies, 0.50),
		LatencyP95MS:   percentileCont(latencies, 0.95),
		LatencyP99MS:   percentileCont(latencies, 0.99),
		ErrorRate4xx:   err4xx,
		ErrorRate5xx:   err5xx,
		TotalSamples:   totalSamples,
		HealthySamples: healthySamples,
		Status4xxCount: count4xx,
		Status5xxCount: count5xx,
		GeneratedAt:    time.Now().UTC(),
	}, true, nil
}

func isOOMAlert(al Alert, rules map[string]AlertRuleRecord) bool {
	if al.RuleID != nil {
		if r, ok := rules[*al.RuleID]; ok && r.Rule.RuleType == RuleTypeOOMKill {
			return true
		}
	}
	if len(al.Details) > 0 {
		var m map[string]any
		if json.Unmarshal(al.Details, &m) == nil {
			if cond, ok := m["condition"].(string); ok && cond == "OOM_KILL" {
				return true
			}
		}
	}
	return false
}

// percentileCont computes exact continuous linear-interpolated percentiles matching
// PostgreSQL percentile_cont(p) WITHIN GROUP (ORDER BY x).
func percentileCont(sorted []float64, p float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n == 1 || p <= 0 {
		return sorted[0]
	}
	if p >= 1 {
		return sorted[n-1]
	}
	pos := p * float64(n-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo == hi {
		return sorted[lo]
	}
	frac := pos - float64(lo)
	return sorted[lo] + frac*(sorted[hi]-sorted[lo])
}

func (s *MemoryStore) CreateAlertRule(_ context.Context, rec AlertRuleRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.rules[rec.Rule.ID]; exists {
		return ErrConflict
	}
	s.rules[rec.Rule.ID] = rec.Clone()
	return nil
}

func (s *MemoryStore) GetAlertRule(_ context.Context, ruleID string) (AlertRuleRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.rules[ruleID]
	if !ok {
		return AlertRuleRecord{}, ErrNotFound
	}
	return rec.Clone(), nil
}

func (s *MemoryStore) ListAlertRules(_ context.Context, filter AlertRuleFilter) ([]AlertRule, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if !filter.All && filter.AppID == "" && filter.Scope.IsEmpty() && len(filter.AppIDs) == 0 {
		return []AlertRule{}, nil
	}

	out := make([]AlertRule, 0)
	for _, rec := range s.rules {
		r := rec.Rule
		if filter.AppID != "" {
			if r.AppID == nil || *r.AppID != filter.AppID {
				continue
			}
			out = append(out, r.Clone())
			continue
		}
		if filter.All {
			out = append(out, r.Clone())
			continue
		}
		if ruleMatchesScope(r, filter.Scope, filter.AppIDs) {
			out = append(out, r.Clone())
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func ruleMatchesScope(r AlertRule, scope ScopeFilter, appIDs []string) bool {
	if r.ZoneID != nil && *r.ZoneID != "" {
		return scope.Allows(*r.ZoneID, r.SubzoneID)
	}
	if r.AppID != nil && *r.AppID != "" {
		return slices.Contains(appIDs, *r.AppID)
	}
	// Global rule (zone_id == nil, subzone_id == nil, app_id == nil): never visible to non-global callers.
	return false
}

func (s *MemoryStore) DeleteAlertRule(_ context.Context, ruleID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.rules[ruleID]; !exists {
		return ErrNotFound
	}
	delete(s.rules, ruleID)
	for id, al := range s.alerts {
		if al.RuleID != nil && *al.RuleID == ruleID {
			al.RuleID = nil
			s.alerts[id] = al
		}
	}
	return nil
}

func (s *MemoryStore) CreateAlert(_ context.Context, alert Alert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.alerts[alert.ID]; exists {
		return ErrConflict
	}
	s.alerts[alert.ID] = alert.Clone()
	return nil
}

func (s *MemoryStore) ListActiveAlerts(_ context.Context, filter ActiveAlertFilter) ([]Alert, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if !filter.All && filter.AppID == "" && filter.Scope.IsEmpty() && len(filter.AppIDs) == 0 {
		return []Alert{}, nil
	}

	out := make([]Alert, 0)
	for _, al := range s.alerts {
		if al.Status != AlertStatusActive {
			continue
		}
		if filter.AppID != "" {
			if al.AppID == nil || *al.AppID != filter.AppID {
				continue
			}
			out = append(out, al.Clone())
			continue
		}
		if filter.All {
			out = append(out, al.Clone())
			continue
		}
		// Scoped caller:
		if al.AppID != nil && *al.AppID != "" {
			if slices.Contains(filter.AppIDs, *al.AppID) {
				out = append(out, al.Clone())
			}
			continue
		}
		// Non-app alert: only visible if tied to a rule whose (zone_id, subzone_id) matches caller's scope.
		if al.RuleID != nil {
			if rec, ok := s.rules[*al.RuleID]; ok && rec.Rule.ZoneID != nil && *rec.Rule.ZoneID != "" {
				if filter.Scope.Allows(*rec.Rule.ZoneID, rec.Rule.SubzoneID) {
					out = append(out, al.Clone())
				}
			}
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].FiredAt.Equal(out[j].FiredAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].FiredAt.After(out[j].FiredAt)
	})
	return out, nil
}

// --- In-Memory Transactional Runner with Strict Post-Commit Cache Eviction ---

type snapshotMemoryStore interface {
	snapshot() memoryStoreSnapshot
	restore(memoryStoreSnapshot)
}

type memoryTxContext struct {
	keys []string
	tags []string
}

func (t *memoryTxContext) DeferEvict(keys []string, tags []string) {
	t.keys = append(t.keys, keys...)
	t.tags = append(t.tags, tags...)
}

// MemoryTxRunner provides transactional rollback and strict post-commit cache eviction
// for MemoryStore in unit tests.
type MemoryTxRunner struct {
	mu      sync.Mutex
	store   snapshotMemoryStore
	evictor MetricsSummaryCache
}

// NewMemoryTxRunner creates a TxRunner backed by an in-memory store and optional cache evictor.
func NewMemoryTxRunner(store snapshotMemoryStore, evictor MetricsSummaryCache) *MemoryTxRunner {
	return &MemoryTxRunner{store: store, evictor: evictor}
}

func (r *MemoryTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error {
	r.mu.Lock()
	unlocked := false
	var snap memoryStoreSnapshot
	if r.store != nil {
		snap = r.store.snapshot()
	}
	tx := &memoryTxContext{}
	committed := false
	defer func() {
		if !committed && r.store != nil {
			r.store.restore(snap)
		}
		if !unlocked {
			r.mu.Unlock()
		}
	}()

	if err := fn(ctx, tx); err != nil {
		return err
	}
	committed = true
	keys := tx.keys
	tags := tx.tags
	r.mu.Unlock()
	unlocked = true

	if r.evictor != nil && (len(keys) > 0 || len(tags) > 0) {
		if err := r.evictor.Evict(ctx, keys, tags); err != nil {
			return err
		}
	}
	return nil
}

// --- In-Memory 128-Stripe Single-Flight Negative-Caching MetricsSummaryCache ---

type cachedSummaryBox struct {
	found     bool
	value     MetricsSummary
	expiresAt time.Time
}

// MemoryMetricsCache implements MetricsSummaryCache with 128-stripe SingleFlight,
// negative caching (short missTTL), and separate analytics tag eviction.
type MemoryMetricsCache struct {
	hitTTL  time.Duration
	missTTL time.Duration

	stripes [128]sync.Mutex

	mu        sync.RWMutex
	entries   map[string]cachedSummaryBox
	tagToKeys map[string]map[string]struct{}
}

// NewMemoryMetricsCache creates an in-memory MetricsSummaryCache.
func NewMemoryMetricsCache(hitTTL, missTTL time.Duration) *MemoryMetricsCache {
	if hitTTL <= 0 {
		hitTTL = MetricsSummaryL1TTL
	}
	if missTTL <= 0 {
		missTTL = MetricsSummaryMissTTL
	}
	return &MemoryMetricsCache{
		hitTTL:    hitTTL,
		missTTL:   missTTL,
		entries:   make(map[string]cachedSummaryBox),
		tagToKeys: make(map[string]map[string]struct{}),
	}
}

func (c *MemoryMetricsCache) stripeFor(key string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &c.stripes[h.Sum32()%uint32(len(c.stripes))]
}

func (c *MemoryMetricsCache) probe(key string, now time.Time) (cachedSummaryBox, bool) {
	c.mu.RLock()
	box, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || !now.Before(box.expiresAt) {
		return cachedSummaryBox{}, false
	}
	return box, true
}

func (c *MemoryMetricsCache) GetOrLoadSummary(
	ctx context.Context,
	key string,
	appID string,
	loader func(ctx context.Context) (MetricsSummary, bool, error),
) (MetricsSummary, bool, error) {
	if box, hit := c.probe(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	stripe := c.stripeFor(key)
	stripe.Lock()
	defer stripe.Unlock()

	if box, hit := c.probe(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	val, found, err := loader(ctx)
	if err != nil {
		return MetricsSummary{}, false, err
	}

	ttl := c.missTTL
	if found {
		ttl = c.hitTTL
	}
	c.mu.Lock()
	c.entries[key] = cachedSummaryBox{
		found:     found,
		value:     val,
		expiresAt: time.Now().Add(ttl),
	}
	if appID != "" {
		tag := CacheTagAnalyticsApp(appID)
		if c.tagToKeys[tag] == nil {
			c.tagToKeys[tag] = make(map[string]struct{})
		}
		c.tagToKeys[tag][key] = struct{}{}
	}
	c.mu.Unlock()

	return val, found, nil
}

func (c *MemoryMetricsCache) Evict(_ context.Context, keys []string, tags []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	for _, k := range keys {
		delete(c.entries, k)
	}
	for _, tag := range tags {
		for k := range c.tagToKeys[tag] {
			delete(c.entries, k)
		}
		delete(c.tagToKeys, tag)
	}
	return nil
}

// --- In-Memory L1-Only WizardSchemaCache ---

type cachedWizardBox struct {
	found     bool
	value     *WizardSchemaCatalogSnapshot
	expiresAt time.Time
}

// MemoryWizardCache implements WizardSchemaCache strictly in L1 memory.
type MemoryWizardCache struct {
	l1TTL   time.Duration
	missTTL time.Duration
	loads   atomic.Int64

	mu      sync.RWMutex
	sfMu    sync.Mutex
	entries map[string]cachedWizardBox
}

// NewMemoryWizardCache constructs an L1-only WizardSchemaCache.
func NewMemoryWizardCache(l1TTL time.Duration) *MemoryWizardCache {
	if l1TTL <= 0 {
		l1TTL = WizardSchemaL1TTL
	}
	return &MemoryWizardCache{
		l1TTL:   l1TTL,
		missTTL: WizardSchemaMissTTL,
		entries: make(map[string]cachedWizardBox),
	}
}

// LoadCount returns how many times the underlying catalog loader executed.
func (c *MemoryWizardCache) LoadCount() int64 {
	return c.loads.Load()
}

func (c *MemoryWizardCache) probe(key string, now time.Time) (cachedWizardBox, bool) {
	c.mu.RLock()
	box, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || !now.Before(box.expiresAt) {
		return cachedWizardBox{}, false
	}
	return box, true
}

func (c *MemoryWizardCache) GetOrLoadWizardSchemas(
	ctx context.Context,
	key string,
	loader func(ctx context.Context) (*WizardSchemaCatalogSnapshot, bool, error),
) (*WizardSchemaCatalogSnapshot, bool, error) {
	if box, hit := c.probe(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	c.sfMu.Lock()
	defer c.sfMu.Unlock()

	if box, hit := c.probe(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	c.loads.Add(1)
	val, found, err := loader(ctx)
	if err != nil {
		return nil, false, err
	}
	ttl := c.missTTL
	if found {
		ttl = c.l1TTL
	}
	c.mu.Lock()
	c.entries[key] = cachedWizardBox{
		found:     found,
		value:     val,
		expiresAt: time.Now().Add(ttl),
	}
	c.mu.Unlock()
	return val, found, nil
}
