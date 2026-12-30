package domains

import (
	"context"
	"hash/fnv"
	"sort"
	"sync"
	"time"
)

// MemoryStore is a thread-safe in-memory implementation of Store with snapshot/rollback support.
type MemoryStore struct {
	mu        sync.RWMutex
	certs     map[string]map[string]CertificateRecord // appID -> certID -> record
	redirects map[string]map[string]Redirect          // appID -> redirectID -> redirect
	nginx     map[string]NginxSettings                // appID -> settings
}

// NewMemoryStore initializes an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		certs:     make(map[string]map[string]CertificateRecord),
		redirects: make(map[string]map[string]Redirect),
		nginx:     make(map[string]NginxSettings),
	}
}

type storeSnapshot struct {
	certs     map[string]map[string]CertificateRecord
	redirects map[string]map[string]Redirect
	nginx     map[string]NginxSettings
}

func (s *MemoryStore) snapshot() storeSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	snap := storeSnapshot{
		certs:     make(map[string]map[string]CertificateRecord, len(s.certs)),
		redirects: make(map[string]map[string]Redirect, len(s.redirects)),
		nginx:     make(map[string]NginxSettings, len(s.nginx)),
	}
	for appID, m := range s.certs {
		cm := make(map[string]CertificateRecord, len(m))
		for id, rec := range m {
			cm[id] = rec.Clone()
		}
		snap.certs[appID] = cm
	}
	for appID, m := range s.redirects {
		rm := make(map[string]Redirect, len(m))
		for id, red := range m {
			rm[id] = red.Clone()
		}
		snap.redirects[appID] = rm
	}
	for appID, cfg := range s.nginx {
		snap.nginx[appID] = cfg.Clone()
	}
	return snap
}

func (s *MemoryStore) restore(snap storeSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.certs = snap.certs
	s.redirects = snap.redirects
	s.nginx = snap.nginx
}

func (s *MemoryStore) UpsertCertificate(_ context.Context, rec CertificateRecord) (CertificateRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.certs[rec.Cert.AppID] == nil {
		s.certs[rec.Cert.AppID] = make(map[string]CertificateRecord)
	}
	domain := NormalizeDomain(rec.Cert.Domain)
	rec.Cert.Domain = domain

	// Enforce UNIQUE (app_id, domain) by updating existing record while preserving ID and CreatedAt.
	for existingID, existing := range s.certs[rec.Cert.AppID] {
		if NormalizeDomain(existing.Cert.Domain) == domain {
			rec.Cert.ID = existingID
			rec.Cert.CreatedAt = existing.Cert.CreatedAt
			s.certs[rec.Cert.AppID][existingID] = rec.Clone()
			return rec.Clone(), nil
		}
	}

	s.certs[rec.Cert.AppID][rec.Cert.ID] = rec.Clone()
	return rec.Clone(), nil
}

func (s *MemoryStore) GetCertificate(_ context.Context, appID, certID string) (CertificateRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, ok := s.certs[appID][certID]
	if !ok {
		return CertificateRecord{}, ErrNotFound
	}
	return rec.Clone(), nil
}

func (s *MemoryStore) ListCertificates(_ context.Context, appID string) ([]CertificateRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	m := s.certs[appID]
	out := make([]CertificateRecord, 0, len(m))
	for _, rec := range m {
		out = append(out, rec.Clone())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Cert.Domain != out[j].Cert.Domain {
			return out[i].Cert.Domain < out[j].Cert.Domain
		}
		return out[i].Cert.ID < out[j].Cert.ID
	})
	return out, nil
}

func (s *MemoryStore) DeleteCertificate(_ context.Context, appID, certID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	m := s.certs[appID]
	if _, ok := m[certID]; !ok {
		return ErrNotFound
	}
	delete(m, certID)
	return nil
}

func (s *MemoryStore) CreateRedirect(_ context.Context, red Redirect) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.redirects[red.AppID] == nil {
		s.redirects[red.AppID] = make(map[string]Redirect)
	}
	for _, existing := range s.redirects[red.AppID] {
		if existing.ID == red.ID || (existing.SourceHost == red.SourceHost && existing.SourcePath == red.SourcePath) {
			return ErrConflict
		}
	}
	s.redirects[red.AppID][red.ID] = red.Clone()
	return nil
}

func (s *MemoryStore) GetRedirect(_ context.Context, appID, redirectID string) (Redirect, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	red, ok := s.redirects[appID][redirectID]
	if !ok {
		return Redirect{}, ErrNotFound
	}
	return red.Clone(), nil
}

func (s *MemoryStore) ListRedirects(_ context.Context, appID string) ([]Redirect, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	m := s.redirects[appID]
	out := make([]Redirect, 0, len(m))
	for _, red := range m {
		out = append(out, red.Clone())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SourceHost != out[j].SourceHost {
			return out[i].SourceHost < out[j].SourceHost
		}
		if out[i].SourcePath != out[j].SourcePath {
			return out[i].SourcePath < out[j].SourcePath
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *MemoryStore) DeleteRedirect(_ context.Context, appID, redirectID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	m := s.redirects[appID]
	if _, ok := m[redirectID]; !ok {
		return ErrNotFound
	}
	delete(m, redirectID)
	return nil
}

func (s *MemoryStore) GetNginxSettings(_ context.Context, appID string) (NginxSettings, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cfg, ok := s.nginx[appID]
	if !ok {
		return NginxSettings{}, ErrNotFound
	}
	return cfg.Clone(), nil
}

func (s *MemoryStore) UpsertNginxSettings(_ context.Context, settings NginxSettings) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.nginx[settings.AppID] = settings.Clone()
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

// MemoryTxRunner provides transactional rollback and strict post-commit cache eviction.
type MemoryTxRunner struct {
	mu      sync.Mutex
	store   snapshotStore
	evictor Cache
}

// NewMemoryTxRunner creates a TxRunner bound to store and optional Cache evictor.
func NewMemoryTxRunner(store snapshotStore, evictor Cache) *MemoryTxRunner {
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

// --- In-Memory 128-Stripe Single-Flight Negative-Caching Cache ---

type cachedSiteBox struct {
	found     bool
	value     SiteSnapshot
	expiresAt time.Time
}

type cachedNginxBox struct {
	found     bool
	value     NginxSettings
	expiresAt time.Time
}

// MemoryCache implements Cache with zero-copy defensive cloning, negative caching,
// 128-stripe single-flight coalescing, and tag-aware Evict.
type MemoryCache struct {
	hitTTL  time.Duration
	missTTL time.Duration

	stripes [128]sync.Mutex

	mu        sync.RWMutex
	sites     map[string]cachedSiteBox
	nginx     map[string]cachedNginxBox
	tagToKeys map[string]map[string]struct{}
}

// NewMemoryCache constructs an immutable, striped single-flight in-memory Cache.
func NewMemoryCache(hitTTL, missTTL time.Duration) *MemoryCache {
	if hitTTL <= 0 {
		hitTTL = DefaultCacheL1TTL
	}
	if missTTL <= 0 {
		missTTL = DefaultCacheMissTTL
	}
	return &MemoryCache{
		hitTTL:    hitTTL,
		missTTL:   missTTL,
		sites:     make(map[string]cachedSiteBox),
		nginx:     make(map[string]cachedNginxBox),
		tagToKeys: make(map[string]map[string]struct{}),
	}
}

func (c *MemoryCache) stripeFor(key string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &c.stripes[h.Sum32()%uint32(len(c.stripes))]
}

func (c *MemoryCache) probeSite(key string, now time.Time) (cachedSiteBox, bool) {
	c.mu.RLock()
	box, ok := c.sites[key]
	c.mu.RUnlock()
	if !ok || !now.Before(box.expiresAt) {
		return cachedSiteBox{}, false
	}
	if box.found {
		box.value = box.value.Clone()
	}
	return box, true
}

func (c *MemoryCache) GetOrLoadSite(ctx context.Context, key string, appID string, loader func(ctx context.Context) (SiteSnapshot, bool, error)) (SiteSnapshot, bool, error) {
	if box, hit := c.probeSite(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	stripe := c.stripeFor(key)
	stripe.Lock()
	defer stripe.Unlock()

	if box, hit := c.probeSite(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	val, found, err := loader(ctx)
	if err != nil {
		return SiteSnapshot{}, false, err
	}
	ttl := c.missTTL
	var stored SiteSnapshot
	if found {
		ttl = c.hitTTL
		stored = val.Clone()
	}

	c.mu.Lock()
	c.sites[key] = cachedSiteBox{found: found, value: stored, expiresAt: time.Now().Add(ttl)}
	if appID != "" {
		c.linkTagLocked(CacheTagDomainsApp(appID), key)
	}
	c.mu.Unlock()

	if !found {
		return SiteSnapshot{}, false, nil
	}
	return stored.Clone(), true, nil
}

func (c *MemoryCache) probeNginx(key string, now time.Time) (cachedNginxBox, bool) {
	c.mu.RLock()
	box, ok := c.nginx[key]
	c.mu.RUnlock()
	if !ok || !now.Before(box.expiresAt) {
		return cachedNginxBox{}, false
	}
	if box.found {
		box.value = box.value.Clone()
	}
	return box, true
}

func (c *MemoryCache) GetOrLoadNginx(ctx context.Context, key string, appID string, loader func(ctx context.Context) (NginxSettings, bool, error)) (NginxSettings, bool, error) {
	if box, hit := c.probeNginx(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	stripe := c.stripeFor(key)
	stripe.Lock()
	defer stripe.Unlock()

	if box, hit := c.probeNginx(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	val, found, err := loader(ctx)
	if err != nil {
		return NginxSettings{}, false, err
	}
	ttl := c.missTTL
	var stored NginxSettings
	if found {
		ttl = c.hitTTL
		stored = val.Clone()
	}

	c.mu.Lock()
	c.nginx[key] = cachedNginxBox{found: found, value: stored, expiresAt: time.Now().Add(ttl)}
	if appID != "" {
		c.linkTagLocked(CacheTagAppsApp(appID), key)
	}
	c.mu.Unlock()

	if !found {
		return NginxSettings{}, false, nil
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
		delete(c.sites, k)
		delete(c.nginx, k)
	}
	for _, tag := range tags {
		for k := range c.tagToKeys[tag] {
			delete(c.sites, k)
			delete(c.nginx, k)
		}
		delete(c.tagToKeys, tag)
	}
	return nil
}
