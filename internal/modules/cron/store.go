package cron

import (
	"context"
	"hash/fnv"
	"sort"
	"sync"
	"time"
)

// MemoryStore is a thread-safe in-memory implementation of Store with snapshot/rollback support.
type MemoryStore struct {
	mu   sync.RWMutex
	jobs map[string]map[string]CronJob   // appID -> jobID -> CronJob
	runs map[string]map[string][]CronRun // appID -> jobID -> runs
}

// NewMemoryStore initializes an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		jobs: make(map[string]map[string]CronJob),
		runs: make(map[string]map[string][]CronRun),
	}
}

type storeSnapshot struct {
	jobs map[string]map[string]CronJob
	runs map[string]map[string][]CronRun
}

func (s *MemoryStore) snapshot() storeSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	snap := storeSnapshot{
		jobs: make(map[string]map[string]CronJob, len(s.jobs)),
		runs: make(map[string]map[string][]CronRun, len(s.runs)),
	}
	for appID, m := range s.jobs {
		jm := make(map[string]CronJob, len(m))
		for id, job := range m {
			jm[id] = job.Clone()
		}
		snap.jobs[appID] = jm
	}
	for appID, m := range s.runs {
		rm := make(map[string][]CronRun, len(m))
		for jobID, list := range m {
			cl := make([]CronRun, len(list))
			for i, r := range list {
				cl[i] = r.Clone()
			}
			rm[jobID] = cl
		}
		snap.runs[appID] = rm
	}
	return snap
}

func (s *MemoryStore) restore(snap storeSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jobs = snap.jobs
	s.runs = snap.runs
}

func (s *MemoryStore) CreateJob(_ context.Context, job CronJob) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.jobs[job.AppID] == nil {
		s.jobs[job.AppID] = make(map[string]CronJob)
	}
	if _, exists := s.jobs[job.AppID][job.ID]; exists {
		return ErrConflict
	}
	s.jobs[job.AppID][job.ID] = job.Clone()
	return nil
}

func (s *MemoryStore) GetJob(_ context.Context, appID, jobID string) (CronJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	job, ok := s.jobs[appID][jobID]
	if !ok {
		return CronJob{}, ErrNotFound
	}
	return job.Clone(), nil
}

func (s *MemoryStore) ListJobs(_ context.Context, appID string) ([]CronJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	m := s.jobs[appID]
	out := make([]CronJob, 0, len(m))
	for _, job := range m {
		out = append(out, job.Clone())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (s *MemoryStore) UpdateJob(_ context.Context, job CronJob) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	m := s.jobs[job.AppID]
	if _, ok := m[job.ID]; !ok {
		return ErrNotFound
	}
	m[job.ID] = job.Clone()
	return nil
}

func (s *MemoryStore) DeleteJob(_ context.Context, appID, jobID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	m := s.jobs[appID]
	if _, ok := m[jobID]; !ok {
		return ErrNotFound
	}
	delete(m, jobID)
	if rm := s.runs[appID]; rm != nil {
		delete(rm, jobID)
	}
	return nil
}

func (s *MemoryStore) RecordRun(_ context.Context, run CronRun, outputTail string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	m := s.jobs[run.AppID]
	job, ok := m[run.JobID]
	if !ok {
		return ErrNotFound
	}

	if s.runs[run.AppID] == nil {
		s.runs[run.AppID] = make(map[string][]CronRun)
	}
	s.runs[run.AppID][run.JobID] = append(s.runs[run.AppID][run.JobID], run.Clone())

	lastRunAt := run.StartedAt.UTC()
	if run.FinishedAt != nil {
		lastRunAt = run.FinishedAt.UTC()
	}
	job.LastRunAt = &lastRunAt
	if run.ExitCode != nil {
		code := *run.ExitCode
		job.LastExitCode = &code
	}
	job.LastOutputTail = outputTail
	job.UpdatedAt = lastRunAt
	m[run.JobID] = job.Clone()
	return nil
}

func (s *MemoryStore) ListRuns(_ context.Context, appID, jobID string, limit int) ([]CronRun, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if _, ok := s.jobs[appID][jobID]; !ok {
		return nil, ErrNotFound
	}

	list := s.runs[appID][jobID]
	out := make([]CronRun, len(list))
	for i, r := range list {
		out[i] = r.Clone()
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].ID > out[j].ID
		}
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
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

type cachedJobsBox struct {
	found     bool
	value     JobsSnapshot
	expiresAt time.Time
}

// MemoryCache implements Cache with zero-copy defensive cloning, negative caching,
// 128-stripe single-flight coalescing, and tag-aware Evict.
type MemoryCache struct {
	hitTTL  time.Duration
	missTTL time.Duration

	stripes [128]sync.Mutex

	mu        sync.RWMutex
	jobs      map[string]cachedJobsBox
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
		jobs:      make(map[string]cachedJobsBox),
		tagToKeys: make(map[string]map[string]struct{}),
	}
}

func (c *MemoryCache) stripeFor(key string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &c.stripes[h.Sum32()%uint32(len(c.stripes))]
}

func (c *MemoryCache) probeJobs(key string, now time.Time) (cachedJobsBox, bool) {
	c.mu.RLock()
	box, ok := c.jobs[key]
	c.mu.RUnlock()
	if !ok || !now.Before(box.expiresAt) {
		return cachedJobsBox{}, false
	}
	if box.found {
		box.value = box.value.Clone()
	}
	return box, true
}

func (c *MemoryCache) GetOrLoadJobs(ctx context.Context, key string, appID string, loader func(ctx context.Context) (JobsSnapshot, bool, error)) (JobsSnapshot, bool, error) {
	if box, hit := c.probeJobs(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	stripe := c.stripeFor(key)
	stripe.Lock()
	defer stripe.Unlock()

	if box, hit := c.probeJobs(key, time.Now()); hit {
		return box.value, box.found, nil
	}

	val, found, err := loader(ctx)
	if err != nil {
		return JobsSnapshot{}, false, err
	}
	ttl := c.missTTL
	var stored JobsSnapshot
	if found {
		ttl = c.hitTTL
		stored = val.Clone()
	}

	c.mu.Lock()
	c.jobs[key] = cachedJobsBox{found: found, value: stored, expiresAt: time.Now().Add(ttl)}
	if appID != "" {
		if c.tagToKeys[CacheTagApp(appID)] == nil {
			c.tagToKeys[CacheTagApp(appID)] = make(map[string]struct{})
		}
		c.tagToKeys[CacheTagApp(appID)][key] = struct{}{}
	}
	c.mu.Unlock()

	if !found {
		return JobsSnapshot{}, false, nil
	}
	return stored.Clone(), true, nil
}

func (c *MemoryCache) Evict(_ context.Context, keys []string, tags []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	for _, k := range keys {
		delete(c.jobs, k)
	}
	for _, tag := range tags {
		for k := range c.tagToKeys[tag] {
			delete(c.jobs, k)
		}
		delete(c.tagToKeys, tag)
	}
	return nil
}
