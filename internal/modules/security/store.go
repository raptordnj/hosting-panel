package security

import (
	"context"
	"hash/fnv"
	"sort"
	"sync"
	"time"
)

var (
	_ Store    = (*MemoryStore)(nil)
	_ TxRunner = (*MemoryTxRunner)(nil)
	_ Cache    = (*MemoryCache)(nil)
)

// MemoryStore is a thread-safe in-memory implementation of Store with snapshot/rollback support.
type MemoryStore struct {
	mu            sync.RWMutex
	firewallRules map[string]map[string]FirewallRule   // nodeID -> ruleID -> rule
	siteRules     map[string]map[string]SiteRuleRecord // appID -> ruleID -> rec
	totpFactors   map[string]TOTPFactorRecord          // userID -> rec
}

// NewMemoryStore constructs an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		firewallRules: make(map[string]map[string]FirewallRule),
		siteRules:     make(map[string]map[string]SiteRuleRecord),
		totpFactors:   make(map[string]TOTPFactorRecord),
	}
}

type memoryStoreSnapshot struct {
	firewallRules map[string]map[string]FirewallRule
	siteRules     map[string]map[string]SiteRuleRecord
	totpFactors   map[string]TOTPFactorRecord
}

func (s *MemoryStore) snapshot() memoryStoreSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	snap := memoryStoreSnapshot{
		firewallRules: make(map[string]map[string]FirewallRule, len(s.firewallRules)),
		siteRules:     make(map[string]map[string]SiteRuleRecord, len(s.siteRules)),
		totpFactors:   make(map[string]TOTPFactorRecord, len(s.totpFactors)),
	}
	for nodeID, m := range s.firewallRules {
		cm := make(map[string]FirewallRule, len(m))
		for id, r := range m {
			cm[id] = r
		}
		snap.firewallRules[nodeID] = cm
	}
	for appID, m := range s.siteRules {
		cm := make(map[string]SiteRuleRecord, len(m))
		for id, r := range m {
			cm[id] = r.Clone()
		}
		snap.siteRules[appID] = cm
	}
	for userID, rec := range s.totpFactors {
		snap.totpFactors[userID] = rec.Clone()
	}
	return snap
}

func (s *MemoryStore) restore(snap memoryStoreSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.firewallRules = snap.firewallRules
	s.siteRules = snap.siteRules
	s.totpFactors = snap.totpFactors
}

func (s *MemoryStore) CreateFirewallRule(_ context.Context, rule FirewallRule) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.firewallRules[rule.NodeID] == nil {
		s.firewallRules[rule.NodeID] = make(map[string]FirewallRule)
	}
	if _, exists := s.firewallRules[rule.NodeID][rule.ID]; exists {
		return ErrConflict
	}
	s.firewallRules[rule.NodeID][rule.ID] = rule
	return nil
}

func (s *MemoryStore) GetFirewallRule(_ context.Context, nodeID, ruleID string) (FirewallRule, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	m := s.firewallRules[nodeID]
	rule, ok := m[ruleID]
	if !ok {
		return FirewallRule{}, ErrNotFound
	}
	return rule, nil
}

func (s *MemoryStore) ListFirewallRules(_ context.Context, nodeID string) ([]FirewallRule, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	m := s.firewallRules[nodeID]
	out := make([]FirewallRule, 0, len(m))
	for _, r := range m {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (s *MemoryStore) DeleteFirewallRule(_ context.Context, nodeID, ruleID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	m := s.firewallRules[nodeID]
	if _, ok := m[ruleID]; !ok {
		return ErrNotFound
	}
	delete(m, ruleID)
	return nil
}

func (s *MemoryStore) CreateSiteRule(_ context.Context, rec SiteRuleRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.siteRules[rec.AppID] == nil {
		s.siteRules[rec.AppID] = make(map[string]SiteRuleRecord)
	}
	if _, exists := s.siteRules[rec.AppID][rec.ID]; exists {
		return ErrConflict
	}
	s.siteRules[rec.AppID][rec.ID] = rec.Clone()
	return nil
}

func (s *MemoryStore) GetSiteRule(_ context.Context, appID, ruleID string) (SiteRuleRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	m := s.siteRules[appID]
	rec, ok := m[ruleID]
	if !ok {
		return SiteRuleRecord{}, ErrNotFound
	}
	return rec.Clone(), nil
}

func (s *MemoryStore) ListSiteRules(_ context.Context, appID string) ([]SiteRuleRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	m := s.siteRules[appID]
	out := make([]SiteRuleRecord, 0, len(m))
	for _, rec := range m {
		out = append(out, rec.Clone())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (s *MemoryStore) DeleteSiteRule(_ context.Context, appID, ruleID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	m := s.siteRules[appID]
	if _, ok := m[ruleID]; !ok {
		return ErrNotFound
	}
	delete(m, ruleID)
	return nil
}

func (s *MemoryStore) UpsertTOTPFactor(_ context.Context, rec TOTPFactorRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.totpFactors[rec.UserID] = rec.Clone()
	return nil
}

func (s *MemoryStore) GetTOTPFactor(_ context.Context, userID string) (TOTPFactorRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, ok := s.totpFactors[userID]
	if !ok {
		return TOTPFactorRecord{}, ErrNotFound
	}
	return rec.Clone(), nil
}

func (s *MemoryStore) UpdateTOTPFactor(_ context.Context, rec TOTPFactorRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.totpFactors[rec.UserID]; !ok {
		return ErrNotFound
	}
	s.totpFactors[rec.UserID] = rec.Clone()
	return nil
}

func (s *MemoryStore) DeleteTOTPFactor(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.totpFactors[userID]; !ok {
		return ErrNotFound
	}
	delete(s.totpFactors, userID)
	return nil
}

// --- In-Memory Transactional Runner with Strictly Post-Commit Eviction ---

type snapshotter interface {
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

// MemoryTxRunner provides rollback on error/panic and strict post-commit cache eviction.
type MemoryTxRunner struct {
	mu      sync.Mutex
	store   snapshotter
	evictor Cache
}

// NewMemoryTxRunner creates a TxRunner bound to store and optional Cache evictor.
func NewMemoryTxRunner(store snapshotter, evictor Cache) *MemoryTxRunner {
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
		return r.evictor.Evict(ctx, keys, tags)
	}
	return nil
}

// --- In-Memory 128-Stripe Single-Flight Negative-Caching Cache ---

type cachedFirewallBox struct {
	found     bool
	value     FirewallRulesSnapshot
	expiresAt time.Time
}

type cachedSiteRulesBox struct {
	found     bool
	value     SiteRulesSnapshot
	expiresAt time.Time
}

// MemoryCache implements Cache with defensive cloning, negative caching,
// 128-stripe single-flight coalescing, and tag-aware Evict.
type MemoryCache struct {
	hitTTL  time.Duration
	missTTL time.Duration

	stripes [128]sync.Mutex

	mu        sync.RWMutex
	firewalls map[string]cachedFirewallBox
	siteRules map[string]cachedSiteRulesBox
	tagToKeys map[string]map[string]struct{}
}

// NewMemoryCache creates an in-memory Cache suitable for unit tests and single-process runs.
func NewMemoryCache(hitTTL, missTTL time.Duration) *MemoryCache {
	if hitTTL <= 0 {
		hitTTL = FirewallCacheL1TTL
	}
	if missTTL <= 0 {
		missTTL = FirewallCacheMissTTL
	}
	return &MemoryCache{
		hitTTL:    hitTTL,
		missTTL:   missTTL,
		firewalls: make(map[string]cachedFirewallBox),
		siteRules: make(map[string]cachedSiteRulesBox),
		tagToKeys: make(map[string]map[string]struct{}),
	}
}

func (c *MemoryCache) stripeFor(key string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &c.stripes[h.Sum32()%uint32(len(c.stripes))]
}

func (c *MemoryCache) probeFirewall(key string, now time.Time) (cachedFirewallBox, bool) {
	c.mu.RLock()
	box, ok := c.firewalls[key]
	c.mu.RUnlock()
	if !ok || !now.Before(box.expiresAt) {
		return cachedFirewallBox{}, false
	}
	if box.found {
		box.value = box.value.Clone()
	}
	return box, true
}

func (c *MemoryCache) GetOrLoadFirewallRules(
	ctx context.Context,
	nodeID string,
	loader func(ctx context.Context) (FirewallRulesSnapshot, bool, error),
) (FirewallRulesSnapshot, bool, error) {
	key := CacheKeyFirewall(nodeID)
	if box, hit := c.probeFirewall(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	stripe := c.stripeFor(key)
	stripe.Lock()
	defer stripe.Unlock()

	if box, hit := c.probeFirewall(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	val, found, err := loader(ctx)
	if err != nil {
		return FirewallRulesSnapshot{}, false, err
	}
	ttl := c.missTTL
	var stored FirewallRulesSnapshot
	if found {
		ttl = c.hitTTL
		stored = val.Clone()
	}
	c.mu.Lock()
	c.firewalls[key] = cachedFirewallBox{found: found, value: stored, expiresAt: time.Now().Add(ttl)}
	c.linkTagLocked(CacheTagFirewall(nodeID), key)
	c.mu.Unlock()

	if !found {
		return FirewallRulesSnapshot{}, false, nil
	}
	return stored.Clone(), true, nil
}

func (c *MemoryCache) probeSiteRules(key string, now time.Time) (cachedSiteRulesBox, bool) {
	c.mu.RLock()
	box, ok := c.siteRules[key]
	c.mu.RUnlock()
	if !ok || !now.Before(box.expiresAt) {
		return cachedSiteRulesBox{}, false
	}
	if box.found {
		box.value = box.value.Clone()
	}
	return box, true
}

func (c *MemoryCache) GetOrLoadSiteRules(
	ctx context.Context,
	appID string,
	loader func(ctx context.Context) (SiteRulesSnapshot, bool, error),
) (SiteRulesSnapshot, bool, error) {
	key := CacheKeySiteRules(appID)
	if box, hit := c.probeSiteRules(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	stripe := c.stripeFor(key)
	stripe.Lock()
	defer stripe.Unlock()

	if box, hit := c.probeSiteRules(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	val, found, err := loader(ctx)
	if err != nil {
		return SiteRulesSnapshot{}, false, err
	}
	ttl := c.missTTL
	var stored SiteRulesSnapshot
	if found {
		ttl = c.hitTTL
		stored = val.Clone()
	}
	c.mu.Lock()
	c.siteRules[key] = cachedSiteRulesBox{found: found, value: stored, expiresAt: time.Now().Add(ttl)}
	c.linkTagLocked(CacheTagSiteRules(appID), key)
	c.mu.Unlock()

	if !found {
		return SiteRulesSnapshot{}, false, nil
	}
	return stored.Clone(), true, nil
}

func (c *MemoryCache) linkTagLocked(tag, key string) {
	if c.tagToKeys[tag] == nil {
		c.tagToKeys[tag] = make(map[string]struct{})
	}
	c.tagToKeys[tag][key] = struct{}{}
}

func (c *MemoryCache) Evict(_ context.Context, keys []string, tags []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	for _, k := range keys {
		delete(c.firewalls, k)
		delete(c.siteRules, k)
	}
	for _, tag := range tags {
		for k := range c.tagToKeys[tag] {
			delete(c.firewalls, k)
			delete(c.siteRules, k)
		}
		delete(c.tagToKeys, tag)
	}
	return nil
}
