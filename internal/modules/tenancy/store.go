package tenancy

import (
	"context"
	"fmt"
	"hash/fnv"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Tx represents an active unit-of-work transaction capable of registering post-commit cache evictions.
type Tx interface {
	DeferEvict(keys, tags []string)
}

// TxRunner executes fn atomically inside a transaction.
// Evictions registered via tx.DeferEvict MUST be flushed strictly AFTER the transaction commits
// and discarded on error, commit failure, or panic.
type TxRunner interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context, tx Tx) error) error
}

// GrantCache caches immutable AuthzSnapshot lookups under deterministic keys with single-flight
// coalescing and negative caching (found == false).
type GrantCache interface {
	GetOrLoadGrants(ctx context.Context, key string, loader func(context.Context) (AuthzSnapshot, bool, error)) (AuthzSnapshot, bool, error)
}

// ZoneCache optionally caches Zone lookups under tenancy:zone:v1:{zoneId}.
type ZoneCache interface {
	GetOrLoadZone(ctx context.Context, key string, loader func(context.Context) (Zone, bool, error)) (Zone, bool, error)
}

// SubzoneCache optionally caches Subzone lookups under tenancy:subzone:v1:{subzoneId}.
type SubzoneCache interface {
	GetOrLoadSubzone(ctx context.Context, key string, loader func(context.Context) (Subzone, bool, error)) (Subzone, bool, error)
}

// CacheInvalidator evicts cached entries by explicit keys and/or tags after DB commit.
type CacheInvalidator interface {
	Evict(ctx context.Context, keys, tags []string) error
}

// RoleBindingReader is the narrow read-only persistence interface needed by Authorizer.
type RoleBindingReader interface {
	ListRoleBindingsByUser(ctx context.Context, userID string) ([]RoleBinding, error)
}

// Repository defines the narrow persistence contract owned by the tenancy module.
type Repository interface {
	RoleBindingReader

	CreateZone(ctx context.Context, z Zone) error
	GetZone(ctx context.Context, id string) (Zone, error)
	GetZoneForUpdate(ctx context.Context, id string) (Zone, error)
	ListZones(ctx context.Context, filter ScopeFilter) ([]Zone, error)
	UpdateZone(ctx context.Context, z Zone) error
	DeleteZone(ctx context.Context, id string) error

	CreateSubzone(ctx context.Context, s Subzone) error
	GetSubzone(ctx context.Context, id string) (Subzone, error)
	ListSubzonesByZone(ctx context.Context, zoneID string, filter ScopeFilter) ([]Subzone, error)
	ListAllSubzonesInZone(ctx context.Context, zoneID string) ([]Subzone, error)
	UpdateSubzone(ctx context.Context, s Subzone) error
	DeleteSubzone(ctx context.Context, id string) error

	GetDirectZoneQuotaUsage(ctx context.Context, zoneID string) (Quota, error)
	SetDirectZoneQuotaUsage(ctx context.Context, zoneID string, used Quota) error

	CreateRoleBinding(ctx context.Context, b RoleBinding) error
	GetRoleBinding(ctx context.Context, id string) (RoleBinding, error)
	ListRoleBindings(ctx context.Context, filter RoleBindingFilter) ([]RoleBinding, error)
	DeleteRoleBinding(ctx context.Context, id string) error
	ListUserIDsByZone(ctx context.Context, zoneID string) ([]string, error)
	ListUserIDsBySubzone(ctx context.Context, subzoneID string) ([]string, error)
}

// --- In-memory thread-safe Repository & transactional Runner (Read-Committed isolation) ---

type memTxContextKey struct{}

type memState struct {
	zones       map[string]Zone
	subzones    map[string]Subzone
	bindings    map[string]RoleBinding
	directUsage map[string]Quota
}

func newMemState() *memState {
	return &memState{
		zones:       make(map[string]Zone),
		subzones:    make(map[string]Subzone),
		bindings:    make(map[string]RoleBinding),
		directUsage: make(map[string]Quota),
	}
}

func (s *memState) clone() *memState {
	out := newMemState()
	for k, v := range s.zones {
		out.zones[k] = v.Clone()
	}
	for k, v := range s.subzones {
		out.subzones[k] = v.Clone()
	}
	for k, v := range s.bindings {
		out.bindings[k] = v.Clone()
	}
	for k, v := range s.directUsage {
		out.directUsage[k] = v
	}
	return out
}

type memTxSession struct {
	repo   *MemoryRepository
	mu     sync.Mutex
	staged *memState
	keys   []string
	tags   []string
}

func (t *memTxSession) DeferEvict(keys, tags []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.keys = append(t.keys, keys...)
	t.tags = append(t.tags, tags...)
}

// MemoryRepository is a thread-safe in-memory Repository implementation supporting full
// transactional isolation and rollback via MemoryTxRunner.
type MemoryRepository struct {
	txMu  sync.Mutex // serializes active transactions (analogous to SELECT ... FOR UPDATE)
	mu    sync.RWMutex
	state *memState
}

// NewMemoryRepository creates an empty thread-safe MemoryRepository.
func NewMemoryRepository() *MemoryRepository {
	return &MemoryRepository{state: newMemState()}
}

func (r *MemoryRepository) sessionFromCtx(ctx context.Context) *memTxSession {
	if ctx == nil {
		return nil
	}
	s, _ := ctx.Value(memTxContextKey{}).(*memTxSession)
	if s != nil && s.repo == r {
		return s
	}
	return nil
}

func (r *MemoryRepository) readState(ctx context.Context, fn func(s *memState) error) error {
	if sess := r.sessionFromCtx(ctx); sess != nil {
		sess.mu.Lock()
		defer sess.mu.Unlock()
		return fn(sess.staged)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return fn(r.state)
}

func (r *MemoryRepository) writeState(ctx context.Context, fn func(s *memState) error) error {
	if sess := r.sessionFromCtx(ctx); sess != nil {
		sess.mu.Lock()
		defer sess.mu.Unlock()
		return fn(sess.staged)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return fn(r.state)
}

func (r *MemoryRepository) CreateZone(ctx context.Context, z Zone) error {
	return r.writeState(ctx, func(s *memState) error {
		if _, exists := s.zones[z.ID]; exists {
			return fmt.Errorf("%w: zone id %q already exists", ErrConflict, z.ID)
		}
		for _, existing := range s.zones {
			if existing.Slug == z.Slug {
				return fmt.Errorf("%w: zone slug %q already exists", ErrConflict, z.Slug)
			}
		}
		s.zones[z.ID] = z.Clone()
		return nil
	})
}

func (r *MemoryRepository) GetZone(ctx context.Context, id string) (Zone, error) {
	var out Zone
	err := r.readState(ctx, func(s *memState) error {
		z, ok := s.zones[id]
		if !ok {
			return ErrNotFound
		}
		out = z.Clone()
		return nil
	})
	return out, err
}

func (r *MemoryRepository) GetZoneForUpdate(ctx context.Context, id string) (Zone, error) {
	return r.GetZone(ctx, id)
}

func (r *MemoryRepository) ListZones(ctx context.Context, filter ScopeFilter) ([]Zone, error) {
	var out []Zone
	err := r.readState(ctx, func(s *memState) error {
		if filter.IsEmpty() {
			out = []Zone{}
			return nil
		}
		out = make([]Zone, 0)
		for _, z := range s.zones {
			if filter.MatchesZone(z.ID) {
				out = append(out, z.Clone())
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Slug != out[j].Slug {
				return out[i].Slug < out[j].Slug
			}
			return out[i].ID < out[j].ID
		})
		return nil
	})
	return out, err
}

func (r *MemoryRepository) UpdateZone(ctx context.Context, z Zone) error {
	return r.writeState(ctx, func(s *memState) error {
		if _, ok := s.zones[z.ID]; !ok {
			return ErrNotFound
		}
		for id, existing := range s.zones {
			if id != z.ID && existing.Slug == z.Slug {
				return fmt.Errorf("%w: zone slug %q already exists", ErrConflict, z.Slug)
			}
		}
		s.zones[z.ID] = z.Clone()
		return nil
	})
}

func (r *MemoryRepository) DeleteZone(ctx context.Context, id string) error {
	return r.writeState(ctx, func(s *memState) error {
		if _, ok := s.zones[id]; !ok {
			return ErrNotFound
		}
		delete(s.zones, id)
		delete(s.directUsage, id)
		for sid, sz := range s.subzones {
			if sz.ZoneID == id {
				delete(s.subzones, sid)
			}
		}
		for bid, b := range s.bindings {
			if b.ZoneID != nil && *b.ZoneID == id {
				delete(s.bindings, bid)
			}
		}
		return nil
	})
}

func (r *MemoryRepository) CreateSubzone(ctx context.Context, sz Subzone) error {
	return r.writeState(ctx, func(s *memState) error {
		if _, ok := s.zones[sz.ZoneID]; !ok {
			return ErrNotFound
		}
		if _, exists := s.subzones[sz.ID]; exists {
			return fmt.Errorf("%w: subzone id %q already exists", ErrConflict, sz.ID)
		}
		for _, existing := range s.subzones {
			if existing.ZoneID == sz.ZoneID && existing.Slug == sz.Slug {
				return fmt.Errorf("%w: subzone slug %q already exists in zone %q", ErrConflict, sz.Slug, sz.ZoneID)
			}
		}
		s.subzones[sz.ID] = sz.Clone()
		return nil
	})
}

func (r *MemoryRepository) GetSubzone(ctx context.Context, id string) (Subzone, error) {
	var out Subzone
	err := r.readState(ctx, func(s *memState) error {
		sz, ok := s.subzones[id]
		if !ok {
			return ErrNotFound
		}
		out = sz.Clone()
		return nil
	})
	return out, err
}

func (r *MemoryRepository) ListSubzonesByZone(ctx context.Context, zoneID string, filter ScopeFilter) ([]Subzone, error) {
	var out []Subzone
	err := r.readState(ctx, func(s *memState) error {
		if _, ok := s.zones[zoneID]; !ok {
			return ErrNotFound
		}
		out = make([]Subzone, 0)
		for _, sz := range s.subzones {
			if sz.ZoneID != zoneID {
				continue
			}
			if filter.MatchesSubzone(zoneID, sz.ID) {
				out = append(out, sz.Clone())
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Slug != out[j].Slug {
				return out[i].Slug < out[j].Slug
			}
			return out[i].ID < out[j].ID
		})
		return nil
	})
	return out, err
}

func (r *MemoryRepository) ListAllSubzonesInZone(ctx context.Context, zoneID string) ([]Subzone, error) {
	var out []Subzone
	err := r.readState(ctx, func(s *memState) error {
		out = make([]Subzone, 0)
		for _, sz := range s.subzones {
			if sz.ZoneID == zoneID {
				out = append(out, sz.Clone())
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Slug != out[j].Slug {
				return out[i].Slug < out[j].Slug
			}
			return out[i].ID < out[j].ID
		})
		return nil
	})
	return out, err
}

func (r *MemoryRepository) UpdateSubzone(ctx context.Context, sz Subzone) error {
	return r.writeState(ctx, func(s *memState) error {
		existing, ok := s.subzones[sz.ID]
		if !ok || existing.ZoneID != sz.ZoneID {
			return ErrNotFound
		}
		for id, other := range s.subzones {
			if id != sz.ID && other.ZoneID == sz.ZoneID && other.Slug == sz.Slug {
				return fmt.Errorf("%w: subzone slug %q already exists in zone %q", ErrConflict, sz.Slug, sz.ZoneID)
			}
		}
		s.subzones[sz.ID] = sz.Clone()
		return nil
	})
}

func (r *MemoryRepository) DeleteSubzone(ctx context.Context, id string) error {
	return r.writeState(ctx, func(s *memState) error {
		if _, ok := s.subzones[id]; !ok {
			return ErrNotFound
		}
		delete(s.subzones, id)
		for bid, b := range s.bindings {
			if b.SubzoneID != nil && *b.SubzoneID == id {
				delete(s.bindings, bid)
			}
		}
		return nil
	})
}

func (r *MemoryRepository) GetDirectZoneQuotaUsage(ctx context.Context, zoneID string) (Quota, error) {
	var out Quota
	err := r.readState(ctx, func(s *memState) error {
		out = s.directUsage[zoneID]
		return nil
	})
	return out, err
}

func (r *MemoryRepository) SetDirectZoneQuotaUsage(ctx context.Context, zoneID string, used Quota) error {
	return r.writeState(ctx, func(s *memState) error {
		if _, ok := s.zones[zoneID]; !ok {
			return ErrNotFound
		}
		s.directUsage[zoneID] = used
		return nil
	})
}

func equalOptionalString(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func (r *MemoryRepository) CreateRoleBinding(ctx context.Context, b RoleBinding) error {
	return r.writeState(ctx, func(s *memState) error {
		if _, exists := s.bindings[b.ID]; exists {
			return fmt.Errorf("%w: role binding id %q already exists", ErrConflict, b.ID)
		}
		for _, existing := range s.bindings {
			if existing.UserID == b.UserID &&
				existing.ScopeType == b.ScopeType &&
				equalOptionalString(existing.ZoneID, b.ZoneID) &&
				equalOptionalString(existing.SubzoneID, b.SubzoneID) &&
				existing.Role == b.Role {
				return fmt.Errorf("%w: identical role binding already exists", ErrConflict)
			}
		}
		s.bindings[b.ID] = b.Clone()
		return nil
	})
}

func (r *MemoryRepository) GetRoleBinding(ctx context.Context, id string) (RoleBinding, error) {
	var out RoleBinding
	err := r.readState(ctx, func(s *memState) error {
		b, ok := s.bindings[id]
		if !ok {
			return ErrNotFound
		}
		out = b.Clone()
		return nil
	})
	return out, err
}

func (r *MemoryRepository) ListRoleBindingsByUser(ctx context.Context, userID string) ([]RoleBinding, error) {
	var out []RoleBinding
	err := r.readState(ctx, func(s *memState) error {
		out = make([]RoleBinding, 0)
		for _, b := range s.bindings {
			if b.UserID == userID {
				out = append(out, b.Clone())
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		return nil
	})
	return out, err
}

func (r *MemoryRepository) ListRoleBindings(ctx context.Context, filter RoleBindingFilter) ([]RoleBinding, error) {
	var out []RoleBinding
	err := r.readState(ctx, func(s *memState) error {
		out = make([]RoleBinding, 0)
		for _, b := range s.bindings {
			if filter.UserID != "" && b.UserID != filter.UserID {
				continue
			}
			if filter.ZoneID != "" && (b.ZoneID == nil || *b.ZoneID != filter.ZoneID) {
				continue
			}
			if filter.SubzoneID != "" && (b.SubzoneID == nil || *b.SubzoneID != filter.SubzoneID) {
				continue
			}
			out = append(out, b.Clone())
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		return nil
	})
	return out, err
}

func (r *MemoryRepository) DeleteRoleBinding(ctx context.Context, id string) error {
	return r.writeState(ctx, func(s *memState) error {
		if _, ok := s.bindings[id]; !ok {
			return ErrNotFound
		}
		delete(s.bindings, id)
		return nil
	})
}

func (r *MemoryRepository) ListUserIDsByZone(ctx context.Context, zoneID string) ([]string, error) {
	var out []string
	err := r.readState(ctx, func(s *memState) error {
		seen := make(map[string]struct{})
		for _, b := range s.bindings {
			if b.ZoneID != nil && *b.ZoneID == zoneID {
				seen[b.UserID] = struct{}{}
			}
		}
		out = sortedKeys(seen)
		return nil
	})
	return out, err
}

func (r *MemoryRepository) ListUserIDsBySubzone(ctx context.Context, subzoneID string) ([]string, error) {
	var out []string
	err := r.readState(ctx, func(s *memState) error {
		seen := make(map[string]struct{})
		for _, b := range s.bindings {
			if b.SubzoneID != nil && *b.SubzoneID == subzoneID {
				seen[b.UserID] = struct{}{}
			}
		}
		out = sortedKeys(seen)
		return nil
	})
	return out, err
}

// MemoryTxRunner implements TxRunner over MemoryRepository with strict Read-Committed isolation
// and post-commit cache invalidation.
type MemoryTxRunner struct {
	repo        *MemoryRepository
	invalidator CacheInvalidator

	errMu         sync.Mutex
	nextCommitErr error
}

// NewMemoryTxRunner creates a transactional runner backed by repo that flushes DeferEvict strictly after commit.
func NewMemoryTxRunner(repo *MemoryRepository, invalidator CacheInvalidator) *MemoryTxRunner {
	return &MemoryTxRunner{
		repo:        repo,
		invalidator: invalidator,
	}
}

// SetNextCommitErr injects a one-shot simulated commit failure for testing rollback non-eviction.
func (r *MemoryTxRunner) SetNextCommitErr(err error) {
	r.errMu.Lock()
	defer r.errMu.Unlock()
	r.nextCommitErr = err
}

func (r *MemoryTxRunner) consumeCommitErr() error {
	r.errMu.Lock()
	defer r.errMu.Unlock()
	err := r.nextCommitErr
	r.nextCommitErr = nil
	return err
}

// RunInTx executes fn against a private staged snapshot of MemoryRepository.
// Concurrent readers outside the transaction continue reading committed state (zero dirty reads).
// On commit success, staged state is atomically promoted and deferred evictions execute strictly afterwards.
// On error, commit failure, or panic, staged state and deferred evictions are discarded untouched.
func (r *MemoryTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx Tx) error) error {
	r.repo.txMu.Lock()

	r.repo.mu.RLock()
	staged := r.repo.state.clone()
	r.repo.mu.RUnlock()

	sess := &memTxSession{
		repo:   r.repo,
		staged: staged,
	}
	txCtx := context.WithValue(ctx, memTxContextKey{}, sess)

	committed := false
	defer func() {
		if !committed {
			r.repo.txMu.Unlock()
		}
	}()

	if err := fn(txCtx, sess); err != nil {
		return err
	}
	if err := r.consumeCommitErr(); err != nil {
		return err
	}

	// Atomically promote staged state to committed state.
	r.repo.mu.Lock()
	r.repo.state = sess.staged
	r.repo.mu.Unlock()

	committed = true
	r.repo.txMu.Unlock()

	// Post-commit eviction executes strictly AFTER commit and lock release.
	if r.invalidator != nil {
		keys := dedupStrings(sess.keys)
		tags := dedupStrings(sess.tags)
		if len(keys) > 0 || len(tags) > 0 {
			evictCtx := context.Background()
			if ctx != nil {
				evictCtx = context.WithoutCancel(ctx)
			}
			_ = r.invalidator.Evict(evictCtx, keys, tags)
		}
	}
	return nil
}

// --- In-memory 128-stripe Single-Flight Cache with Negative Caching & Tag Eviction ---

type cachedEntry[T any] struct {
	found     bool
	value     T
	expiresAt time.Time
	tags      []string
}

// MemoryCache implements GrantCache, ZoneCache, SubzoneCache, and CacheInvalidator using
// lock-free probe + 128-stripe FNV-1a single-flight coalescing + negative caching with distinct
// HitTTL and MissTTL.
type MemoryCache struct {
	hitTTL  time.Duration
	missTTL time.Duration
	now     func() time.Time

	stripes [128]sync.Mutex

	mu       sync.RWMutex
	grants   map[string]cachedEntry[AuthzSnapshot]
	zones    map[string]cachedEntry[Zone]
	subzones map[string]cachedEntry[Subzone]
	tagIndex map[string]map[string]struct{}
}

// NewMemoryCache creates a thread-safe in-memory cache enforcing hit/miss TTLs and single-flight coalescing.
func NewMemoryCache(hitTTL, missTTL time.Duration) *MemoryCache {
	if hitTTL <= 0 {
		hitTTL = 30 * time.Second
	}
	if missTTL <= 0 {
		missTTL = 30 * time.Second
	}
	return &MemoryCache{
		hitTTL:   hitTTL,
		missTTL:  missTTL,
		now:      time.Now,
		grants:   make(map[string]cachedEntry[AuthzSnapshot]),
		zones:    make(map[string]cachedEntry[Zone]),
		subzones: make(map[string]cachedEntry[Subzone]),
		tagIndex: make(map[string]map[string]struct{}),
	}
}

func (c *MemoryCache) stripeFor(key string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &c.stripes[h.Sum32()%uint32(len(c.stripes))]
}

func deriveDefaultTags(key string) []string {
	switch {
	case strings.HasPrefix(key, "tenancy:grants:v1:user:"):
		uid := strings.TrimPrefix(key, "tenancy:grants:v1:user:")
		return []string{GrantsTagUser(uid)}
	case strings.HasPrefix(key, "tenancy:zone:v1:"):
		zid := strings.TrimPrefix(key, "tenancy:zone:v1:")
		return []string{ZoneTag(zid)}
	case strings.HasPrefix(key, "tenancy:subzone:v1:"):
		sid := strings.TrimPrefix(key, "tenancy:subzone:v1:")
		return []string{SubzoneTag(sid)}
	default:
		return nil
	}
}

func (c *MemoryCache) indexKeyLocked(key string, tags []string) {
	for _, tag := range tags {
		m, ok := c.tagIndex[tag]
		if !ok {
			m = make(map[string]struct{})
			c.tagIndex[tag] = m
		}
		m[key] = struct{}{}
	}
}

func (c *MemoryCache) GetOrLoadGrants(ctx context.Context, key string, loader func(context.Context) (AuthzSnapshot, bool, error)) (AuthzSnapshot, bool, error) {
	now := c.now()
	c.mu.RLock()
	if e, ok := c.grants[key]; ok && now.Before(e.expiresAt) {
		c.mu.RUnlock()
		return e.value, e.found, nil // zero-copy immutable AuthzSnapshot!
	}
	c.mu.RUnlock()

	stripe := c.stripeFor(key)
	stripe.Lock()
	defer stripe.Unlock()

	now = c.now()
	c.mu.RLock()
	if e, ok := c.grants[key]; ok && now.Before(e.expiresAt) {
		c.mu.RUnlock()
		return e.value, e.found, nil
	}
	c.mu.RUnlock()

	val, found, err := loader(ctx)
	if err != nil {
		return AuthzSnapshot{}, false, err
	}
	ttl := c.missTTL
	if found {
		ttl = c.hitTTL
	}
	tags := deriveDefaultTags(key)
	c.mu.Lock()
	c.grants[key] = cachedEntry[AuthzSnapshot]{
		found:     found,
		value:     val,
		expiresAt: c.now().Add(ttl),
		tags:      tags,
	}
	c.indexKeyLocked(key, tags)
	c.mu.Unlock()
	return val, found, nil
}

func (c *MemoryCache) GetOrLoadZone(ctx context.Context, key string, loader func(context.Context) (Zone, bool, error)) (Zone, bool, error) {
	now := c.now()
	c.mu.RLock()
	if e, ok := c.zones[key]; ok && now.Before(e.expiresAt) {
		c.mu.RUnlock()
		return e.value.Clone(), e.found, nil
	}
	c.mu.RUnlock()

	stripe := c.stripeFor(key)
	stripe.Lock()
	defer stripe.Unlock()

	now = c.now()
	c.mu.RLock()
	if e, ok := c.zones[key]; ok && now.Before(e.expiresAt) {
		c.mu.RUnlock()
		return e.value.Clone(), e.found, nil
	}
	c.mu.RUnlock()

	val, found, err := loader(ctx)
	if err != nil {
		return Zone{}, false, err
	}
	ttl := c.missTTL
	if found {
		ttl = c.hitTTL
	}
	stored := val.Clone()
	tags := deriveDefaultTags(key)
	c.mu.Lock()
	c.zones[key] = cachedEntry[Zone]{
		found:     found,
		value:     stored,
		expiresAt: c.now().Add(ttl),
		tags:      tags,
	}
	c.indexKeyLocked(key, tags)
	c.mu.Unlock()
	return stored.Clone(), found, nil
}

func (c *MemoryCache) GetOrLoadSubzone(ctx context.Context, key string, loader func(context.Context) (Subzone, bool, error)) (Subzone, bool, error) {
	now := c.now()
	c.mu.RLock()
	if e, ok := c.subzones[key]; ok && now.Before(e.expiresAt) {
		c.mu.RUnlock()
		return e.value.Clone(), e.found, nil
	}
	c.mu.RUnlock()

	stripe := c.stripeFor(key)
	stripe.Lock()
	defer stripe.Unlock()

	now = c.now()
	c.mu.RLock()
	if e, ok := c.subzones[key]; ok && now.Before(e.expiresAt) {
		c.mu.RUnlock()
		return e.value.Clone(), e.found, nil
	}
	c.mu.RUnlock()

	val, found, err := loader(ctx)
	if err != nil {
		return Subzone{}, false, err
	}
	ttl := c.missTTL
	if found {
		ttl = c.hitTTL
	}
	stored := val.Clone()
	tags := deriveDefaultTags(key)
	c.mu.Lock()
	c.subzones[key] = cachedEntry[Subzone]{
		found:     found,
		value:     stored,
		expiresAt: c.now().Add(ttl),
		tags:      tags,
	}
	c.indexKeyLocked(key, tags)
	c.mu.Unlock()
	return stored.Clone(), found, nil
}

// Evict removes all matching explicit keys and all keys associated with matching tags.
func (c *MemoryCache) Evict(_ context.Context, keys, tags []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	toDelete := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		if k != "" {
			toDelete[k] = struct{}{}
		}
	}
	for _, tag := range tags {
		if taggedKeys, ok := c.tagIndex[tag]; ok {
			for k := range taggedKeys {
				toDelete[k] = struct{}{}
			}
			delete(c.tagIndex, tag)
		}
	}
	for k := range toDelete {
		delete(c.grants, k)
		delete(c.zones, k)
		delete(c.subzones, k)
	}
	return nil
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
