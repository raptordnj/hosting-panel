package backups

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	_ BackupStore = (*MemoryStore)(nil)
	_ BackupCache = (*MemoryBackupCache)(nil)
	_ TxRunner    = (*MemoryTxRunner)(nil)
)

// MemoryStore is a thread-safe in-memory BackupStore for fast unit and HTTP tests.
type MemoryStore struct {
	mu        sync.RWMutex
	targets   map[string]BackupTargetRecord
	policies  map[string]BackupPolicy   // keyed by appID
	snapshots map[string]BackupSnapshot // keyed by snapshotID
}

// NewMemoryStore constructs an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		targets:   make(map[string]BackupTargetRecord),
		policies:  make(map[string]BackupPolicy),
		snapshots: make(map[string]BackupSnapshot),
	}
}

func (s *MemoryStore) CreateTarget(_ context.Context, rec BackupTargetRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.targets {
		if existing.Name == rec.Name {
			return ErrConflict
		}
	}
	if rec.IsDefault {
		for id, existing := range s.targets {
			if existing.IsDefault {
				existing.IsDefault = false
				s.targets[id] = existing
			}
		}
	}
	s.targets[rec.ID] = rec.Clone()
	return nil
}

func (s *MemoryStore) GetTarget(_ context.Context, targetID string) (BackupTargetRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.targets[targetID]
	if !ok {
		return BackupTargetRecord{}, ErrNotFound
	}
	return rec.Clone(), nil
}

func (s *MemoryStore) GetDefaultTarget(_ context.Context) (BackupTargetRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, rec := range s.targets {
		if rec.IsDefault {
			return rec.Clone(), nil
		}
	}
	return BackupTargetRecord{}, ErrNotFound
}

func (s *MemoryStore) ListTargetRecords(_ context.Context) ([]BackupTargetRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]BackupTargetRecord, 0, len(s.targets))
	for _, rec := range s.targets {
		out = append(out, rec.Clone())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDefault != out[j].IsDefault {
			return out[i].IsDefault
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (s *MemoryStore) DeleteTarget(_ context.Context, targetID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.targets[targetID]; !ok {
		return ErrNotFound
	}
	for _, pol := range s.policies {
		if pol.TargetID == targetID {
			return ErrConflict
		}
	}
	delete(s.targets, targetID)
	for id, snap := range s.snapshots {
		if snap.TargetID != nil && *snap.TargetID == targetID {
			snap.TargetID = nil
			s.snapshots[id] = snap
		}
	}
	return nil
}

func (s *MemoryStore) GetPolicy(_ context.Context, appID string) (BackupPolicy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pol, ok := s.policies[appID]
	if !ok {
		return BackupPolicy{}, ErrNotFound
	}
	return pol.Clone(), nil
}

func (s *MemoryStore) UpsertPolicy(_ context.Context, policy BackupPolicy) (BackupPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.targets[policy.TargetID]; !ok {
		return BackupPolicy{}, ErrNotFound
	}
	if existing, ok := s.policies[policy.AppID]; ok {
		policy.ID = existing.ID
		policy.CreatedAt = existing.CreatedAt
	}
	s.policies[policy.AppID] = policy.Clone()
	return policy.Clone(), nil
}

func (s *MemoryStore) CreateSnapshot(_ context.Context, snap BackupSnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snapshots[snap.ID] = snap.Clone()
	return nil
}

func (s *MemoryStore) UpdateSnapshot(_ context.Context, snap BackupSnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, ok := s.snapshots[snap.ID]
	if !ok || existing.AppID != snap.AppID {
		return ErrNotFound
	}
	s.snapshots[snap.ID] = snap.Clone()
	return nil
}

func (s *MemoryStore) GetSnapshot(_ context.Context, appID, snapshotID string) (BackupSnapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap, ok := s.snapshots[snapshotID]
	if !ok || snap.AppID != appID {
		return BackupSnapshot{}, ErrNotFound
	}
	return snap.Clone(), nil
}

func (s *MemoryStore) ListSnapshots(_ context.Context, appID string) ([]BackupSnapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]BackupSnapshot, 0)
	for _, snap := range s.snapshots {
		if snap.AppID == appID {
			out = append(out, snap.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out, nil
}

func (s *MemoryStore) DeleteSnapshot(_ context.Context, appID, snapshotID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap, ok := s.snapshots[snapshotID]
	if !ok || snap.AppID != appID {
		return ErrNotFound
	}
	delete(s.snapshots, snapshotID)
	return nil
}

func (s *MemoryStore) snapshotState() (map[string]BackupTargetRecord, map[string]BackupPolicy, map[string]BackupSnapshot) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t := make(map[string]BackupTargetRecord, len(s.targets))
	for k, v := range s.targets {
		t[k] = v.Clone()
	}
	p := make(map[string]BackupPolicy, len(s.policies))
	for k, v := range s.policies {
		p[k] = v.Clone()
	}
	sn := make(map[string]BackupSnapshot, len(s.snapshots))
	for k, v := range s.snapshots {
		sn[k] = v.Clone()
	}
	return t, p, sn
}

func (s *MemoryStore) restoreState(t map[string]BackupTargetRecord, p map[string]BackupPolicy, sn map[string]BackupSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.targets = t
	s.policies = p
	s.snapshots = sn
}

// --- In-memory Cache & Post-Commit TxRunner ---

type cacheEntry struct {
	found     bool
	val       any
	expiresAt time.Time
	tags      []string
}

// MemoryBackupCache implements BackupCache in memory with single-flight coalescing,
// negative caching, and defensive cloning.
type MemoryBackupCache struct {
	hitTTL  time.Duration
	missTTL time.Duration

	mu       sync.RWMutex
	entries  map[string]cacheEntry
	tagIndex map[string]map[string]struct{}

	sfMu    sync.Mutex
	stripes map[string]*sync.Mutex
}

// NewMemoryBackupCache constructs a MemoryBackupCache.
func NewMemoryBackupCache(hitTTL, missTTL time.Duration) *MemoryBackupCache {
	if hitTTL <= 0 {
		hitTTL = DefaultL1TTL
	}
	if missTTL <= 0 {
		missTTL = DefaultMissTTL
	}
	return &MemoryBackupCache{
		hitTTL:   hitTTL,
		missTTL:  missTTL,
		entries:  make(map[string]cacheEntry),
		tagIndex: make(map[string]map[string]struct{}),
		stripes:  make(map[string]*sync.Mutex),
	}
}

func (c *MemoryBackupCache) stripeFor(key string) *sync.Mutex {
	c.sfMu.Lock()
	defer c.sfMu.Unlock()
	m, ok := c.stripes[key]
	if !ok {
		m = &sync.Mutex{}
		c.stripes[key] = m
	}
	return m
}

func (c *MemoryBackupCache) probe(key string) (any, bool, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.entries[key]
	if !ok || !time.Now().Before(e.expiresAt) {
		return nil, false, false
	}
	return e.val, e.found, true
}

func (c *MemoryBackupCache) store(key string, val any, found bool, tags []string) {
	ttl := c.hitTTL
	if !found {
		ttl = c.missTTL
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = cacheEntry{
		found:     found,
		val:       val,
		expiresAt: time.Now().Add(ttl),
		tags:      tags,
	}
	for _, t := range tags {
		if t == "" {
			continue
		}
		if _, ok := c.tagIndex[t]; !ok {
			c.tagIndex[t] = make(map[string]struct{})
		}
		c.tagIndex[t][key] = struct{}{}
	}
}

func (c *MemoryBackupCache) GetOrLoadTargets(
	ctx context.Context,
	key string,
	loader func(ctx context.Context) (TargetListSnapshot, bool, error),
) (TargetListSnapshot, bool, error) {
	if raw, found, hit := c.probe(key); hit {
		if snap, ok := raw.(TargetListSnapshot); ok {
			return snap.Clone(), found, nil
		}
	}

	stripe := c.stripeFor(key)
	stripe.Lock()
	defer stripe.Unlock()

	if raw, found, hit := c.probe(key); hit {
		if snap, ok := raw.(TargetListSnapshot); ok {
			return snap.Clone(), found, nil
		}
	}

	snap, found, err := loader(ctx)
	if err != nil {
		return TargetListSnapshot{}, false, err
	}
	cloned := snap.Clone()
	c.store(key, cloned, found, []string{CacheTagTargets})
	return cloned.Clone(), found, nil
}

func (c *MemoryBackupCache) GetOrLoadPolicy(
	ctx context.Context,
	key string,
	loader func(ctx context.Context) (BackupPolicy, bool, error),
) (BackupPolicy, bool, error) {
	if raw, found, hit := c.probe(key); hit {
		if pol, ok := raw.(BackupPolicy); ok {
			return pol.Clone(), found, nil
		}
	}

	stripe := c.stripeFor(key)
	stripe.Lock()
	defer stripe.Unlock()

	if raw, found, hit := c.probe(key); hit {
		if pol, ok := raw.(BackupPolicy); ok {
			return pol.Clone(), found, nil
		}
	}

	pol, found, err := loader(ctx)
	if err != nil {
		return BackupPolicy{}, false, err
	}
	var tags []string
	if appID, ok := strings.CutPrefix(key, "backups:policy:v1:"); ok && appID != "" {
		tags = []string{CacheTagApp(appID)}
	}
	cloned := pol.Clone()
	c.store(key, cloned, found, tags)
	return cloned.Clone(), found, nil
}

func (c *MemoryBackupCache) Evict(_ context.Context, keys []string, tags []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, tag := range tags {
		if set, ok := c.tagIndex[tag]; ok {
			for k := range set {
				delete(c.entries, k)
			}
			delete(c.tagIndex, tag)
		}
	}
	for _, k := range keys {
		delete(c.entries, k)
	}
	return nil
}

type memoryTxContext struct {
	keys []string
	tags []string
}

func (t *memoryTxContext) DeferEvict(keys []string, tags []string) {
	t.keys = append(t.keys, keys...)
	t.tags = append(t.tags, tags...)
}

// MemoryTxRunner provides atomic rollback over MemoryStore and strictly post-commit eviction.
type MemoryTxRunner struct {
	store *MemoryStore
	cache BackupCache
	mu    sync.Mutex
}

// NewMemoryTxRunner constructs a MemoryTxRunner.
func NewMemoryTxRunner(store *MemoryStore, c BackupCache) *MemoryTxRunner {
	return &MemoryTxRunner{store: store, cache: c}
}

func (r *MemoryTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	var (
		tSnap  map[string]BackupTargetRecord
		pSnap  map[string]BackupPolicy
		snSnap map[string]BackupSnapshot
	)
	if r.store != nil {
		tSnap, pSnap, snSnap = r.store.snapshotState()
	}

	tx := &memoryTxContext{}
	committed := false
	defer func() {
		if !committed && r.store != nil {
			r.store.restoreState(tSnap, pSnap, snSnap)
		}
	}()

	if err := fn(ctx, tx); err != nil {
		return err
	}
	committed = true

	if r.cache != nil && (len(tx.keys) > 0 || len(tx.tags) > 0) {
		return r.cache.Evict(ctx, tx.keys, tx.tags)
	}
	return nil
}
