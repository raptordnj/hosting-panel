package databases

import (
	"context"
	"sort"
	"sync"
	"time"
)

var (
	_ DBStore  = (*MemoryStore)(nil)
	_ DBCache  = (*MemoryDBCache)(nil)
	_ TxRunner = (*MemoryTxRunner)(nil)
)

// MemoryStore is a thread-safe in-memory DBStore for fast unit and HTTP tests.
type MemoryStore struct {
	mu          sync.RWMutex
	engines     map[string]EngineRecord
	attachments map[string]DatabaseAttachmentRecord // keyed by attachment ID
}

// NewMemoryStore constructs an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		engines:     make(map[string]EngineRecord),
		attachments: make(map[string]DatabaseAttachmentRecord),
	}
}

// SeedEngine registers an EngineRecord directly in memory for tests.
func (s *MemoryStore) SeedEngine(rec EngineRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := rec
	if len(rec.CredentialsCiphertext) > 0 {
		cp.CredentialsCiphertext = make([]byte, len(rec.CredentialsCiphertext))
		copy(cp.CredentialsCiphertext, rec.CredentialsCiphertext)
	}
	s.engines[rec.ID] = cp
}

func (s *MemoryStore) GetEngine(_ context.Context, engineID string) (EngineRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.engines[engineID]
	if !ok {
		return EngineRecord{}, ErrNotFound
	}
	cp := rec
	if len(rec.CredentialsCiphertext) > 0 {
		cp.CredentialsCiphertext = make([]byte, len(rec.CredentialsCiphertext))
		copy(cp.CredentialsCiphertext, rec.CredentialsCiphertext)
	}
	return cp, nil
}

func (s *MemoryStore) EnsureLocalEngine(_ context.Context, rec EngineRecord) (EngineRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.engines[rec.ID]; ok {
		cp := existing
		if len(existing.CredentialsCiphertext) > 0 {
			cp.CredentialsCiphertext = make([]byte, len(existing.CredentialsCiphertext))
			copy(cp.CredentialsCiphertext, existing.CredentialsCiphertext)
		}
		return cp, nil
	}
	cp := rec
	if len(rec.CredentialsCiphertext) > 0 {
		cp.CredentialsCiphertext = make([]byte, len(rec.CredentialsCiphertext))
		copy(cp.CredentialsCiphertext, rec.CredentialsCiphertext)
	}
	s.engines[rec.ID] = cp
	return cp, nil
}

func (s *MemoryStore) CreateAttachment(_ context.Context, rec DatabaseAttachmentRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.engines[rec.Attachment.EngineID]; !ok {
		return ErrNotFound
	}
	for _, existing := range s.attachments {
		if existing.Attachment.AppID == rec.Attachment.AppID {
			if existing.Attachment.EnvVarName == rec.Attachment.EnvVarName {
				return ErrConflict
			}
			if existing.Attachment.EngineID == rec.Attachment.EngineID &&
				existing.Attachment.DatabaseName == rec.Attachment.DatabaseName {
				return ErrConflict
			}
		}
	}
	s.attachments[rec.Attachment.ID] = rec.Clone()
	return nil
}

func (s *MemoryStore) GetAttachment(_ context.Context, appID, dbID string) (DatabaseAttachmentRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.attachments[dbID]
	if !ok || rec.Attachment.AppID != appID {
		return DatabaseAttachmentRecord{}, ErrNotFound
	}
	return rec.Clone(), nil
}

func (s *MemoryStore) ListAttachments(_ context.Context, appID string) ([]DatabaseAttachment, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DatabaseAttachment, 0)
	for _, rec := range s.attachments {
		if rec.Attachment.AppID == appID {
			out = append(out, rec.Attachment)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *MemoryStore) ListAttachmentRecords(_ context.Context, appID string) ([]DatabaseAttachmentRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DatabaseAttachmentRecord, 0)
	for _, rec := range s.attachments {
		if rec.Attachment.AppID == appID {
			out = append(out, rec.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Attachment.CreatedAt.Equal(out[j].Attachment.CreatedAt) {
			return out[i].Attachment.CreatedAt.Before(out[j].Attachment.CreatedAt)
		}
		return out[i].Attachment.ID < out[j].Attachment.ID
	})
	return out, nil
}

func (s *MemoryStore) UpdateAttachmentCiphertext(_ context.Context, appID, dbID string, ciphertext []byte, updatedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.attachments[dbID]
	if !ok || rec.Attachment.AppID != appID {
		return ErrNotFound
	}
	ct := make([]byte, len(ciphertext))
	copy(ct, ciphertext)
	rec.ConnectionCiphertext = ct
	rec.Attachment.UpdatedAt = updatedAt.UTC()
	s.attachments[dbID] = rec
	return nil
}

func (s *MemoryStore) DeleteAttachment(_ context.Context, appID, dbID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.attachments[dbID]
	if !ok || rec.Attachment.AppID != appID {
		return ErrNotFound
	}
	delete(s.attachments, dbID)
	return nil
}

func (s *MemoryStore) snapshot() (map[string]EngineRecord, map[string]DatabaseAttachmentRecord) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	eng := make(map[string]EngineRecord, len(s.engines))
	for k, v := range s.engines {
		cp := v
		if len(v.CredentialsCiphertext) > 0 {
			cp.CredentialsCiphertext = make([]byte, len(v.CredentialsCiphertext))
			copy(cp.CredentialsCiphertext, v.CredentialsCiphertext)
		}
		eng[k] = cp
	}
	att := make(map[string]DatabaseAttachmentRecord, len(s.attachments))
	for k, v := range s.attachments {
		att[k] = v.Clone()
	}
	return eng, att
}

func (s *MemoryStore) restore(eng map[string]EngineRecord, att map[string]DatabaseAttachmentRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.engines = eng
	s.attachments = att
}

// --- In-memory Cache & Post-Commit TxRunner ---

type cacheEntry struct {
	found     bool
	val       DatabaseListSnapshot
	expiresAt time.Time
	tags      []string
}

// MemoryDBCache implements DBCache in memory with single-flight coalescing, negative caching,
// and defensive cloning for unit and HTTP tests.
type MemoryDBCache struct {
	hitTTL  time.Duration
	missTTL time.Duration

	mu       sync.RWMutex
	entries  map[string]cacheEntry
	tagIndex map[string]map[string]struct{}

	sfMu    sync.Mutex
	stripes map[string]*sync.Mutex
}

// NewMemoryDBCache constructs a MemoryDBCache with default hit/miss TTLs.
func NewMemoryDBCache(hitTTL, missTTL time.Duration) *MemoryDBCache {
	if hitTTL <= 0 {
		hitTTL = DefaultAppDBsL1TTL
	}
	if missTTL <= 0 {
		missTTL = DefaultAppDBsMissTTL
	}
	return &MemoryDBCache{
		hitTTL:   hitTTL,
		missTTL:  missTTL,
		entries:  make(map[string]cacheEntry),
		tagIndex: make(map[string]map[string]struct{}),
		stripes:  make(map[string]*sync.Mutex),
	}
}

func (c *MemoryDBCache) stripeFor(key string) *sync.Mutex {
	c.sfMu.Lock()
	defer c.sfMu.Unlock()
	m, ok := c.stripes[key]
	if !ok {
		m = &sync.Mutex{}
		c.stripes[key] = m
	}
	return m
}

func (c *MemoryDBCache) probe(key string) (DatabaseListSnapshot, bool, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.entries[key]
	if !ok || !time.Now().Before(e.expiresAt) {
		return DatabaseListSnapshot{}, false, false
	}
	return e.val.Clone(), e.found, true
}

func (c *MemoryDBCache) GetOrLoadAppDatabases(
	ctx context.Context,
	key string,
	loader func(ctx context.Context) (DatabaseListSnapshot, bool, error),
) (DatabaseListSnapshot, bool, error) {
	if snap, found, hit := c.probe(key); hit {
		return snap, found, nil
	}

	stripe := c.stripeFor(key)
	stripe.Lock()
	defer stripe.Unlock()

	if snap, found, hit := c.probe(key); hit {
		return snap, found, nil
	}

	snap, found, err := loader(ctx)
	if err != nil {
		return DatabaseListSnapshot{}, false, err
	}

	ttl := c.hitTTL
	if !found {
		ttl = c.missTTL
	}
	var tags []string
	if len(key) > len("dbs:app:v1:") && key[:len("dbs:app:v1:")] == "dbs:app:v1:" {
		tags = []string{CacheTagAppDatabases(key[len("dbs:app:v1:"):])}
	}

	c.mu.Lock()
	c.entries[key] = cacheEntry{
		found:     found,
		val:       snap.Clone(),
		expiresAt: time.Now().Add(ttl),
		tags:      tags,
	}
	for _, t := range tags {
		if _, ok := c.tagIndex[t]; !ok {
			c.tagIndex[t] = make(map[string]struct{})
		}
		c.tagIndex[t][key] = struct{}{}
	}
	c.mu.Unlock()

	return snap.Clone(), found, nil
}

func (c *MemoryDBCache) Evict(_ context.Context, keys []string, tags []string) error {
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

// MemoryTxRunner provides rollback semantics on MemoryStore and strictly post-commit eviction.
type MemoryTxRunner struct {
	store *MemoryStore
	cache DBCache
	mu    sync.Mutex
}

// NewMemoryTxRunner constructs a transactional runner over MemoryStore and DBCache.
func NewMemoryTxRunner(store *MemoryStore, c DBCache) *MemoryTxRunner {
	return &MemoryTxRunner{store: store, cache: c}
}

func (r *MemoryTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	var engSnap map[string]EngineRecord
	var attSnap map[string]DatabaseAttachmentRecord
	if r.store != nil {
		engSnap, attSnap = r.store.snapshot()
	}

	tx := &memoryTxContext{}
	committed := false
	defer func() {
		if !committed && r.store != nil {
			r.store.restore(engSnap, attSnap)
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
