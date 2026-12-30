package access

import (
	"context"
	"hash/fnv"
	"sort"
	"sync"
	"time"
)

var (
	_ Store        = (*MemoryStore)(nil)
	_ TxRunner     = (*MemoryTxRunner)(nil)
	_ AccountCache = (*MemoryAccountCache)(nil)
)

// MemoryStore is a thread-safe in-memory implementation of Store backing
// access_accounts and access_ssh_keys with transactional snapshot/rollback support.
type MemoryStore struct {
	mu       sync.RWMutex
	accounts map[string]AccessAccountRecord // accountID -> record
	keys     map[string]SSHKey              // keyID -> SSHKey
}

// NewMemoryStore initializes an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		accounts: make(map[string]AccessAccountRecord),
		keys:     make(map[string]SSHKey),
	}
}

type storeSnapshot struct {
	accounts map[string]AccessAccountRecord
	keys     map[string]SSHKey
}

func (s *MemoryStore) snapshot() storeSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	snap := storeSnapshot{
		accounts: make(map[string]AccessAccountRecord, len(s.accounts)),
		keys:     make(map[string]SSHKey, len(s.keys)),
	}
	for id, rec := range s.accounts {
		snap.accounts[id] = rec.Clone()
	}
	for id, key := range s.keys {
		snap.keys[id] = key.Clone()
	}
	return snap
}

func (s *MemoryStore) restore(snap storeSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.accounts = snap.accounts
	s.keys = snap.keys
}

func (s *MemoryStore) CreateAccount(_ context.Context, rec AccessAccountRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.accounts[rec.Account.ID]; exists {
		return ErrConflict
	}
	for _, existing := range s.accounts {
		if existing.Account.AppID == rec.Account.AppID && existing.Account.Username == rec.Account.Username {
			return ErrConflict
		}
	}
	s.accounts[rec.Account.ID] = rec.Clone()
	return nil
}

func (s *MemoryStore) GetAccount(_ context.Context, accountID string) (AccessAccountRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, ok := s.accounts[accountID]
	if !ok {
		return AccessAccountRecord{}, ErrNotFound
	}
	return rec.Clone(), nil
}

func (s *MemoryStore) ListAccountsByApp(_ context.Context, appID string) ([]AccessAccount, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]AccessAccount, 0)
	for _, rec := range s.accounts {
		if rec.Account.AppID == appID {
			out = append(out, rec.Account.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (s *MemoryStore) UpdateAccount(_ context.Context, rec AccessAccountRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.accounts[rec.Account.ID]; !exists {
		return ErrNotFound
	}
	for id, existing := range s.accounts {
		if id != rec.Account.ID && existing.Account.AppID == rec.Account.AppID && existing.Account.Username == rec.Account.Username {
			return ErrConflict
		}
	}
	s.accounts[rec.Account.ID] = rec.Clone()
	return nil
}

func (s *MemoryStore) DeleteAccount(_ context.Context, accountID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.accounts[accountID]; !exists {
		return ErrNotFound
	}
	delete(s.accounts, accountID)
	// Mirror ON DELETE CASCADE on access_ssh_keys(account_id).
	for keyID, k := range s.keys {
		if k.AccountID == accountID {
			delete(s.keys, keyID)
		}
	}
	return nil
}

func (s *MemoryStore) CreateSSHKey(_ context.Context, key SSHKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.accounts[key.AccountID]; !exists {
		return ErrNotFound
	}
	if _, exists := s.keys[key.ID]; exists {
		return ErrConflict
	}
	for _, existing := range s.keys {
		if existing.AccountID == key.AccountID && existing.FingerprintSHA256 == key.FingerprintSHA256 {
			return ErrConflict
		}
	}
	s.keys[key.ID] = key.Clone()
	return nil
}

func (s *MemoryStore) GetSSHKey(_ context.Context, keyID string) (SSHKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	k, ok := s.keys[keyID]
	if !ok {
		return SSHKey{}, ErrNotFound
	}
	return k.Clone(), nil
}

func (s *MemoryStore) ListSSHKeysByApp(_ context.Context, appID string) ([]SSHKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]SSHKey, 0)
	for _, k := range s.keys {
		if k.AppID == appID {
			out = append(out, k.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (s *MemoryStore) ListSSHKeysByAccount(_ context.Context, accountID string) ([]SSHKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]SSHKey, 0)
	for _, k := range s.keys {
		if k.AccountID == accountID {
			out = append(out, k.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (s *MemoryStore) DeleteSSHKey(_ context.Context, keyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.keys[keyID]; !exists {
		return ErrNotFound
	}
	delete(s.keys, keyID)
	return nil
}

// --- In-Memory Transactional Runner with Strict Post-Commit Eviction ---

type snapshotStore interface {
	snapshot() storeSnapshot
	restore(storeSnapshot)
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
// for MemoryStore.
type MemoryTxRunner struct {
	mu      sync.Mutex
	store   snapshotStore
	evictor AccountCache
}

// NewMemoryTxRunner creates a TxRunner bound to store and optional AccountCache evictor.
func NewMemoryTxRunner(store snapshotStore, evictor AccountCache) *MemoryTxRunner {
	return &MemoryTxRunner{store: store, evictor: evictor}
}

func (r *MemoryTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error {
	r.mu.Lock()
	unlocked := false
	var snap storeSnapshot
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

// --- In-Memory 128-Stripe Single-Flight Negative-Caching AccountCache ---

type cachedAccountsBox struct {
	found     bool
	value     AccountsSnapshot
	expiresAt time.Time
}

// MemoryAccountCache implements AccountCache with zero-copy immutable AccountsSnapshot,
// 128-stripe single-flight coalescing, negative caching, and tag-based eviction.
type MemoryAccountCache struct {
	hitTTL  time.Duration
	missTTL time.Duration

	stripes [128]sync.Mutex

	mu        sync.RWMutex
	entries   map[string]cachedAccountsBox
	tagToKeys map[string]map[string]struct{}
}

// NewMemoryAccountCache constructs a striped single-flight in-memory AccountCache.
func NewMemoryAccountCache(hitTTL, missTTL time.Duration) *MemoryAccountCache {
	if hitTTL <= 0 {
		hitTTL = AccountsCacheL1TTL
	}
	if missTTL <= 0 {
		missTTL = AccountsCacheMissTTL
	}
	return &MemoryAccountCache{
		hitTTL:    hitTTL,
		missTTL:   missTTL,
		entries:   make(map[string]cachedAccountsBox),
		tagToKeys: make(map[string]map[string]struct{}),
	}
}

func (c *MemoryAccountCache) stripeFor(key string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &c.stripes[h.Sum32()%uint32(len(c.stripes))]
}

func (c *MemoryAccountCache) probe(key string, now time.Time) (cachedAccountsBox, bool) {
	c.mu.RLock()
	box, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || !now.Before(box.expiresAt) {
		return cachedAccountsBox{}, false
	}
	return box, true
}

func (c *MemoryAccountCache) GetOrLoadAccounts(
	ctx context.Context,
	key string,
	appID string,
	loader func(ctx context.Context) (AccountsSnapshot, bool, error),
) (AccountsSnapshot, bool, error) {
	if box, hit := c.probe(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	stripe := c.stripeFor(key)
	stripe.Lock()
	defer stripe.Unlock()

	if box, hit := c.probe(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	snap, found, err := loader(ctx)
	if err != nil {
		return AccountsSnapshot{}, false, err
	}
	ttl := c.missTTL
	if found {
		ttl = c.hitTTL
	}

	c.mu.Lock()
	c.entries[key] = cachedAccountsBox{
		found:     found,
		value:     snap,
		expiresAt: time.Now().Add(ttl),
	}
	if appID != "" {
		tag := CacheTagApp(appID)
		if c.tagToKeys[tag] == nil {
			c.tagToKeys[tag] = make(map[string]struct{})
		}
		c.tagToKeys[tag][key] = struct{}{}
	}
	c.mu.Unlock()

	return snap, found, nil
}

func (c *MemoryAccountCache) Evict(_ context.Context, keys []string, tags []string) error {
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
