package applications

import (
	"context"
	"hash/fnv"
	"sort"
	"sync"
	"time"
)

// MemoryStore is a thread-safe in-memory implementation of AppStore with snapshot/rollback support.
type MemoryStore struct {
	mu          sync.RWMutex
	apps        map[string]AppSpec
	domains     map[string]string // normalized fqdn -> appID
	secrets     map[string]map[string]SecretRecord
	dbEngines   map[string]DBEngineRecord
	attachments map[string][]DBAttachmentRecord
}

// NewMemoryStore initializes an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		apps:        make(map[string]AppSpec),
		domains:     make(map[string]string),
		secrets:     make(map[string]map[string]SecretRecord),
		dbEngines:   make(map[string]DBEngineRecord),
		attachments: make(map[string][]DBAttachmentRecord),
	}
}

type storeSnapshot struct {
	apps        map[string]AppSpec
	domains     map[string]string
	secrets     map[string]map[string]SecretRecord
	dbEngines   map[string]DBEngineRecord
	attachments map[string][]DBAttachmentRecord
}

func (s *MemoryStore) snapshot() storeSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	snap := storeSnapshot{
		apps:        make(map[string]AppSpec, len(s.apps)),
		domains:     make(map[string]string, len(s.domains)),
		secrets:     make(map[string]map[string]SecretRecord, len(s.secrets)),
		dbEngines:   make(map[string]DBEngineRecord, len(s.dbEngines)),
		attachments: make(map[string][]DBAttachmentRecord, len(s.attachments)),
	}
	for k, v := range s.apps {
		snap.apps[k] = v.Clone()
	}
	for k, v := range s.domains {
		snap.domains[k] = v
	}
	for appID, m := range s.secrets {
		cm := make(map[string]SecretRecord, len(m))
		for sk, rec := range m {
			ct := make([]byte, len(rec.Ciphertext))
			copy(ct, rec.Ciphertext)
			rec.Ciphertext = ct
			cm[sk] = rec
		}
		snap.secrets[appID] = cm
	}
	for k, rec := range s.dbEngines {
		ct := make([]byte, len(rec.EncryptedAdminDSN))
		copy(ct, rec.EncryptedAdminDSN)
		rec.EncryptedAdminDSN = ct
		snap.dbEngines[k] = rec
	}
	for appID, list := range s.attachments {
		cl := make([]DBAttachmentRecord, len(list))
		for i, rec := range list {
			ct := make([]byte, len(rec.EncryptedDSN))
			copy(ct, rec.EncryptedDSN)
			rec.EncryptedDSN = ct
			cl[i] = rec
		}
		snap.attachments[appID] = cl
	}
	return snap
}

func (s *MemoryStore) restore(snap storeSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apps = snap.apps
	s.domains = snap.domains
	s.secrets = snap.secrets
	s.dbEngines = snap.dbEngines
	s.attachments = snap.attachments
}

func (s *MemoryStore) CreateApp(_ context.Context, app AppSpec) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.apps[app.ID]; exists {
		return ErrConflict
	}
	allDomains := app.AllDomains()
	for _, d := range allDomains {
		if existingAppID, taken := s.domains[d]; taken && existingAppID != app.ID {
			return ErrConflict
		}
	}
	s.apps[app.ID] = app.Clone()
	for _, d := range allDomains {
		s.domains[d] = app.ID
	}
	return nil
}

func (s *MemoryStore) GetApp(_ context.Context, appID string) (AppSpec, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	app, ok := s.apps[appID]
	if !ok || app.Status == AppStatusDeleted {
		return AppSpec{}, ErrNotFound
	}
	return app.Clone(), nil
}

func (s *MemoryStore) UpdateApp(_ context.Context, app AppSpec) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	old, exists := s.apps[app.ID]
	if !exists || old.Status == AppStatusDeleted {
		return ErrNotFound
	}
	newDomains := app.AllDomains()
	for _, d := range newDomains {
		if existingAppID, taken := s.domains[d]; taken && existingAppID != app.ID {
			return ErrConflict
		}
	}
	for _, d := range old.AllDomains() {
		if s.domains[d] == app.ID {
			delete(s.domains, d)
		}
	}
	s.apps[app.ID] = app.Clone()
	for _, d := range newDomains {
		s.domains[d] = app.ID
	}
	return nil
}

func (s *MemoryStore) DeleteApp(_ context.Context, appID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	old, exists := s.apps[appID]
	if !exists || old.Status == AppStatusDeleted {
		return ErrNotFound
	}
	for _, d := range old.AllDomains() {
		if s.domains[d] == appID {
			delete(s.domains, d)
		}
	}
	delete(s.apps, appID)
	delete(s.secrets, appID)
	delete(s.attachments, appID)
	return nil
}

func (s *MemoryStore) ListAppsByScope(_ context.Context, scope ScopeFilter) ([]AppSpec, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]AppSpec, 0)
	for _, app := range s.apps {
		if app.Status == AppStatusDeleted {
			continue
		}
		if scope.Allows(app.ZoneID, app.SubzoneID) {
			out = append(out, app.Clone())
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

func (s *MemoryStore) ResolveDomain(_ context.Context, fqdn string) (DomainRouting, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	norm := NormalizeDomain(fqdn)
	appID, ok := s.domains[norm]
	if !ok {
		return DomainRouting{}, ErrNotFound
	}
	app, ok := s.apps[appID]
	if !ok || app.Status == AppStatusDeleted {
		return DomainRouting{}, ErrNotFound
	}
	route := DomainRouting{
		FQDN:         norm,
		AppID:        app.ID,
		ZoneID:       app.ZoneID,
		SubzoneID:    app.SubzoneID,
		TargetNodeID: app.TargetNodeID,
		Port:         app.Port,
		ProviderID:   app.ProviderID,
	}
	return route.Clone(), nil
}

func (s *MemoryStore) ListDependentApps(_ context.Context, nodeID, providerID, version string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var ids []string
	for _, app := range s.apps {
		if app.Status != AppStatusActive && app.Status != AppStatusPaused {
			continue
		}
		if app.ProviderID != providerID || app.RuntimeVersion != version {
			continue
		}
		if app.TargetNodeID == nodeID || app.BuildNodeID == nodeID {
			ids = append(ids, app.ID)
		}
	}
	sort.Strings(ids)
	return ids, nil
}

func (s *MemoryStore) UpsertSecrets(_ context.Context, appID string, records []SecretRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.apps[appID]; !ok {
		return ErrNotFound
	}
	if s.secrets[appID] == nil {
		s.secrets[appID] = make(map[string]SecretRecord)
	}
	for _, rec := range records {
		ct := make([]byte, len(rec.Ciphertext))
		copy(ct, rec.Ciphertext)
		s.secrets[appID][rec.Key] = SecretRecord{
			AppID:      appID,
			Key:        rec.Key,
			Ciphertext: ct,
			UpdatedAt:  rec.UpdatedAt,
		}
	}
	return nil
}

func (s *MemoryStore) ListSecretRecords(_ context.Context, appID string) ([]SecretRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if _, ok := s.apps[appID]; !ok {
		return nil, ErrNotFound
	}
	m := s.secrets[appID]
	out := make([]SecretRecord, 0, len(m))
	for _, rec := range m {
		ct := make([]byte, len(rec.Ciphertext))
		copy(ct, rec.Ciphertext)
		out = append(out, SecretRecord{
			AppID:      rec.AppID,
			Key:        rec.Key,
			Ciphertext: ct,
			UpdatedAt:  rec.UpdatedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (s *MemoryStore) CreateDBEngine(_ context.Context, rec DBEngineRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.dbEngines[rec.Engine.ID]; exists {
		return ErrConflict
	}
	for _, existing := range s.dbEngines {
		if existing.Engine.Name == rec.Engine.Name {
			return ErrConflict
		}
	}
	ct := make([]byte, len(rec.EncryptedAdminDSN))
	copy(ct, rec.EncryptedAdminDSN)
	rec.EncryptedAdminDSN = ct
	s.dbEngines[rec.Engine.ID] = rec
	return nil
}

func (s *MemoryStore) GetDBEngine(_ context.Context, engineID string) (DBEngineRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, ok := s.dbEngines[engineID]
	if !ok {
		return DBEngineRecord{}, ErrNotFound
	}
	ct := make([]byte, len(rec.EncryptedAdminDSN))
	copy(ct, rec.EncryptedAdminDSN)
	rec.EncryptedAdminDSN = ct
	return rec, nil
}

// GetDBEngineCiphertext exposes stored ciphertext bytes for verification in tests.
func (s *MemoryStore) GetDBEngineCiphertext(ctx context.Context, engineID string) ([]byte, error) {
	rec, err := s.GetDBEngine(ctx, engineID)
	if err != nil {
		return nil, err
	}
	return rec.EncryptedAdminDSN, nil
}

func (s *MemoryStore) ListDBEngines(_ context.Context) ([]DBEngine, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]DBEngine, 0, len(s.dbEngines))
	for _, rec := range s.dbEngines {
		out = append(out, rec.Engine)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *MemoryStore) CreateDBAttachment(_ context.Context, rec DBAttachmentRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.apps[rec.Attachment.AppID]; !ok {
		return ErrNotFound
	}
	ct := make([]byte, len(rec.EncryptedDSN))
	copy(ct, rec.EncryptedDSN)
	rec.EncryptedDSN = ct
	s.attachments[rec.Attachment.AppID] = append(s.attachments[rec.Attachment.AppID], rec)
	return nil
}

func (s *MemoryStore) ListDBAttachments(_ context.Context, appID string) ([]DBAttachment, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if _, ok := s.apps[appID]; !ok {
		return nil, ErrNotFound
	}
	list := s.attachments[appID]
	out := make([]DBAttachment, 0, len(list))
	for _, rec := range list {
		out = append(out, rec.Attachment)
	}
	return out, nil
}

// --- In-Memory Transactional Runner with Post-Commit Eviction ---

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
// for MemoryStore (including embedded MemoryStore wrappers).
type MemoryTxRunner struct {
	mu      sync.Mutex
	store   snapshotStore
	evictor AppCache
}

// NewMemoryTxRunner creates a TxRunner bound to store and optional AppCache evictor.
func NewMemoryTxRunner(store snapshotStore, evictor AppCache) *MemoryTxRunner {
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

// --- In-Memory 128-Stripe Single-Flight Negative-Caching AppCache ---

type cachedSpecBox struct {
	found     bool
	value     AppSpec
	expiresAt time.Time
}

type cachedDomainBox struct {
	found     bool
	value     DomainRouting
	expiresAt time.Time
}

// MemoryAppCache implements AppCache with zero-copy defensive cloning, negative caching
// (short missTTL vs hitTTL), 128-stripe single-flight coalescing, and tag-aware Evict.
type MemoryAppCache struct {
	hitTTL  time.Duration
	missTTL time.Duration

	stripes [128]sync.Mutex

	mu        sync.RWMutex
	specs     map[string]cachedSpecBox
	domains   map[string]cachedDomainBox
	tagToKeys map[string]map[string]struct{}
}

// NewMemoryAppCache constructs an immutable, striped single-flight in-memory AppCache.
func NewMemoryAppCache(hitTTL, missTTL time.Duration) *MemoryAppCache {
	if hitTTL <= 0 {
		hitTTL = 30 * time.Second
	}
	if missTTL <= 0 {
		missTTL = 15 * time.Second
	}
	return &MemoryAppCache{
		hitTTL:    hitTTL,
		missTTL:   missTTL,
		specs:     make(map[string]cachedSpecBox),
		domains:   make(map[string]cachedDomainBox),
		tagToKeys: make(map[string]map[string]struct{}),
	}
}

func (c *MemoryAppCache) stripeFor(key string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &c.stripes[h.Sum32()%uint32(len(c.stripes))]
}

func (c *MemoryAppCache) probeSpec(key string, now time.Time) (cachedSpecBox, bool) {
	c.mu.RLock()
	box, ok := c.specs[key]
	c.mu.RUnlock()
	if !ok || !now.Before(box.expiresAt) {
		return cachedSpecBox{}, false
	}
	if box.found {
		box.value = box.value.Clone()
	}
	return box, true
}

func (c *MemoryAppCache) GetOrLoadSpec(ctx context.Context, key string, loader func(ctx context.Context) (AppSpec, bool, error)) (AppSpec, bool, error) {
	now := time.Now()
	if box, hit := c.probeSpec(key, now); hit {
		return box.value, box.found, nil
	}

	stripe := c.stripeFor(key)
	stripe.Lock()
	defer stripe.Unlock()

	if box, hit := c.probeSpec(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	val, found, err := loader(ctx)
	if err != nil {
		return AppSpec{}, false, err
	}
	ttl := c.missTTL
	var stored AppSpec
	if found {
		ttl = c.hitTTL
		stored = val.Clone()
	}
	c.mu.Lock()
	c.specs[key] = cachedSpecBox{found: found, value: stored, expiresAt: time.Now().Add(ttl)}
	if found && stored.ID != "" {
		c.linkTagLocked(CacheTagApp(stored.ID), key)
	}
	c.mu.Unlock()

	if !found {
		return AppSpec{}, false, nil
	}
	return stored.Clone(), true, nil
}

func (c *MemoryAppCache) probeDomain(key string, now time.Time) (cachedDomainBox, bool) {
	c.mu.RLock()
	box, ok := c.domains[key]
	c.mu.RUnlock()
	if !ok || !now.Before(box.expiresAt) {
		return cachedDomainBox{}, false
	}
	if box.found {
		box.value = box.value.Clone()
	}
	return box, true
}

func (c *MemoryAppCache) GetOrLoadDomain(ctx context.Context, key string, loader func(ctx context.Context) (DomainRouting, bool, error)) (DomainRouting, bool, error) {
	now := time.Now()
	if box, hit := c.probeDomain(key, now); hit {
		return box.value, box.found, nil
	}

	stripe := c.stripeFor(key)
	stripe.Lock()
	defer stripe.Unlock()

	if box, hit := c.probeDomain(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	val, found, err := loader(ctx)
	if err != nil {
		return DomainRouting{}, false, err
	}
	ttl := c.missTTL
	var stored DomainRouting
	if found {
		ttl = c.hitTTL
		stored = val.Clone()
	}
	c.mu.Lock()
	c.domains[key] = cachedDomainBox{found: found, value: stored, expiresAt: time.Now().Add(ttl)}
	if found && stored.AppID != "" {
		c.linkTagLocked(CacheTagApp(stored.AppID), key)
	}
	c.mu.Unlock()

	if !found {
		return DomainRouting{}, false, nil
	}
	return stored.Clone(), true, nil
}

func (c *MemoryAppCache) linkTagLocked(tag, key string) {
	if c.tagToKeys[tag] == nil {
		c.tagToKeys[tag] = make(map[string]struct{})
	}
	c.tagToKeys[tag][key] = struct{}{}
}

func (c *MemoryAppCache) Evict(_ context.Context, keys []string, tags []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	for _, k := range keys {
		delete(c.specs, k)
		delete(c.domains, k)
	}
	for _, tag := range tags {
		for k := range c.tagToKeys[tag] {
			delete(c.specs, k)
			delete(c.domains, k)
		}
		delete(c.tagToKeys, tag)
	}
	return nil
}
