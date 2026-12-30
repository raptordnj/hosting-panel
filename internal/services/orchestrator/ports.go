package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/platform/storage"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Clock abstracts wall-clock time for deterministic lease, backoff, and circuit-breaker testing.
type Clock interface {
	Now() time.Time
}

// RealClock returns the current UTC system time.
type RealClock struct{}

// Now returns time.Now().UTC().
func (RealClock) Now() time.Time { return time.Now().UTC() }

// FakeClock is a thread-safe controllable Clock for deterministic unit tests.
type FakeClock struct {
	mu  sync.RWMutex
	now time.Time
}

// NewFakeClock initializes a FakeClock starting at t.
func NewFakeClock(t time.Time) *FakeClock {
	return &FakeClock{now: t.UTC()}
}

// Now returns the fake clock's current timestamp.
func (c *FakeClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

// Advance moves the fake clock forward by d.
func (c *FakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// Set moves the fake clock to t.
func (c *FakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t.UTC()
}

// WorkflowStore persists durable workflows, lease claims/renewals, per-stage
// checkpoints, release history, and dead-letter records.
type WorkflowStore interface {
	CreateWorkflow(ctx context.Context, wf Workflow) error
	GetWorkflow(ctx context.Context, id string) (Workflow, error)
	ListWorkflowsByApp(ctx context.Context, appID string) ([]Workflow, error)

	ClaimLease(ctx context.Context, workflowID, ownerID string, ttl time.Duration, now time.Time) (Workflow, bool, error)
	RenewLease(ctx context.Context, workflowID, ownerID string, ttl time.Duration, now time.Time) error
	FindExpiredLeases(ctx context.Context, now time.Time, limit int) ([]Workflow, error)
	FindPendingWorkflows(ctx context.Context, limit int) ([]Workflow, error)

	UpdateWorkflowState(ctx context.Context, workflowID, ownerID string, status WorkflowStatus, currentStage StageName, attempt int, lastErr string, now time.Time) error
	RecordStep(ctx context.Context, step WorkflowStep) error
	ListSteps(ctx context.Context, workflowID string) ([]WorkflowStep, error)

	SaveRelease(ctx context.Context, rec ReleaseRecord) error
	GetActiveRelease(ctx context.Context, appID string) (ReleaseRecord, bool, error)
	GetRelease(ctx context.Context, appID, releaseID string) (ReleaseRecord, bool, error)
	ListReleases(ctx context.Context, appID string) ([]ReleaseRecord, error)
	PruneReleases(ctx context.Context, appID string, keep int) ([]ReleaseRecord, error)

	SaveDeadLetter(ctx context.Context, rec DeadLetterRecord) error
	ListDeadLetters(ctx context.Context) ([]DeadLetterRecord, error)
}

// LockLease represents an acquired distributed mutual-exclusion lock lease.
type LockLease interface {
	Release(ctx context.Context) error
	Extend(ctx context.Context, ttl time.Duration) error
}

// DistributedLocker acquires per-app/per-node distributed locks in durable Valkey.
type DistributedLocker interface {
	Acquire(ctx context.Context, key string, ttl time.Duration) (LockLease, error)
}

// AgentDialer opens a schema-validated gRPC connection to a target or build node agent.
type AgentDialer interface {
	Dial(ctx context.Context, nodeID string) (agentv1.NodeAgentServiceClient, func() error, error)
}

// BlobStore persists cross-node build artifacts and archives (implemented by storage.LocalFSBlobStore / S3).
type BlobStore interface {
	Put(ctx context.Context, key string, r io.Reader) (storage.BlobMeta, error)
	Open(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
}

// CacheInvalidator triggers post-commit cache eviction across L1/L2 replicas.
type CacheInvalidator interface {
	Evict(ctx context.Context, keys []string, tags []string) error
}

// DLQPublisher publishes exhausted or unrecoverable workflows to the dead-letter stream/queue.
type DLQPublisher interface {
	PublishDeadLetter(ctx context.Context, rec DeadLetterRecord) error
}

// AppHydrator optionally enriches a DeployPayload with application metadata,
// bound domains, resource limits, and on-demand decrypted secrets before Stage 1.
type AppHydrator interface {
	HydrateDeployPayload(ctx context.Context, wf Workflow, payload DeployPayload) (DeployPayload, error)
}

// RollbackHydrator is an optional extension of AppHydrator that enriches a
// RollbackPayload with application metadata (short_id, domains, resource limits).
type RollbackHydrator interface {
	HydrateRollbackPayload(ctx context.Context, wf Workflow, payload RollbackPayload) (RollbackPayload, error)
}

// LogSink receives streamed build log chunks during Stage 4.
type LogSink func(chunk *agentv1.BuildLogChunk)

// AuditEvent captures a durable operational/security policy audit event emitted
// by the orchestrator (e.g., deployment.migration_skipped under MANUAL_ONLY).
type AuditEvent struct {
	ActorUserID  string            `json:"actor_user_id,omitempty"`
	Action       string            `json:"action"`
	ResourceType string            `json:"resource_type,omitempty"`
	ResourceID   string            `json:"resource_id,omitempty"`
	WorkflowID   string            `json:"workflow_id,omitempty"`
	AppID        string            `json:"app_id,omitempty"`
	ReleaseID    string            `json:"release_id,omitempty"`
	Detail       string            `json:"detail"`
	Metadata     map[string]string `json:"metadata,omitempty"`
	OccurredAt   time.Time         `json:"occurred_at"`
}

// Clone returns a deep defensive copy of AuditEvent.
func (e AuditEvent) Clone() AuditEvent {
	e.Metadata = cloneStringMap(e.Metadata)
	return e
}

// AuditSink persists orchestrator audit events cleanly outside orchestrator_*/deployments_*.
type AuditSink interface {
	RecordAudit(ctx context.Context, event AuditEvent) error
}

// MemoryAuditSink is a thread-safe in-memory AuditSink for testing.
type MemoryAuditSink struct {
	mu     sync.Mutex
	events []AuditEvent
	OnEmit func(ctx context.Context, event AuditEvent) error
}

// NewMemoryAuditSink creates an empty MemoryAuditSink.
func NewMemoryAuditSink() *MemoryAuditSink {
	return &MemoryAuditSink{}
}

// RecordAudit appends event to the in-memory sink.
func (m *MemoryAuditSink) RecordAudit(ctx context.Context, event AuditEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	hook := m.OnEmit
	m.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, event); err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.events = append(m.events, event.Clone())
	m.mu.Unlock()
	return nil
}

// Events returns a defensive copy of all recorded AuditEvent values.
func (m *MemoryAuditSink) Events() []AuditEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]AuditEvent, len(m.events))
	for i, ev := range m.events {
		out[i] = ev.Clone()
	}
	return out
}

// ============================================================================
// Thread-Safe In-Memory Fakes for Exhaustive Testing
// ============================================================================

// MemoryWorkflowStore is a concurrency-safe in-memory WorkflowStore with atomic
// lease fencing, step checkpointing, release retention, and dead-letter storage.
type MemoryWorkflowStore struct {
	mu           sync.Mutex
	workflows    map[string]Workflow
	idempotency  map[string]string
	steps        map[string]map[StageName]WorkflowStep
	stepOrder    map[string][]StageName
	releases     map[string][]ReleaseRecord
	deadLetters  []DeadLetterRecord
	releaseSeqNo uint64
}

// NewMemoryWorkflowStore creates a new empty MemoryWorkflowStore.
func NewMemoryWorkflowStore() *MemoryWorkflowStore {
	return &MemoryWorkflowStore{
		workflows:   make(map[string]Workflow),
		idempotency: make(map[string]string),
		steps:       make(map[string]map[StageName]WorkflowStep),
		stepOrder:   make(map[string][]StageName),
		releases:    make(map[string][]ReleaseRecord),
	}
}

func (s *MemoryWorkflowStore) CreateWorkflow(ctx context.Context, wf Workflow) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if wf.ID == "" {
		return fmt.Errorf("%w: workflow id is required", ErrValidation)
	}
	if _, exists := s.workflows[wf.ID]; exists {
		return fmt.Errorf("%w: workflow %s already exists", ErrValidation, wf.ID)
	}
	if wf.IdempotencyKey != "" {
		if _, dup := s.idempotency[wf.IdempotencyKey]; dup {
			return fmt.Errorf("%w: %s", ErrDuplicateIdempotencyKey, wf.IdempotencyKey)
		}
		s.idempotency[wf.IdempotencyKey] = wf.ID
	}
	if wf.Status == "" {
		wf.Status = StatusPending
	}
	if wf.MaxAttempts <= 0 {
		wf.MaxAttempts = 3
	}
	now := time.Now().UTC()
	if wf.CreatedAt.IsZero() {
		wf.CreatedAt = now
	}
	if wf.UpdatedAt.IsZero() {
		wf.UpdatedAt = wf.CreatedAt
	}
	s.workflows[wf.ID] = wf.Clone()
	return nil
}

func (s *MemoryWorkflowStore) GetWorkflow(ctx context.Context, id string) (Workflow, error) {
	if err := ctx.Err(); err != nil {
		return Workflow{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	wf, ok := s.workflows[id]
	if !ok {
		return Workflow{}, ErrWorkflowNotFound
	}
	out := wf.Clone()
	s.hydrateWorkflowLocked(&out)
	return out, nil
}

func (s *MemoryWorkflowStore) hydrateWorkflowLocked(wf *Workflow) {
	stepMap := s.steps[wf.ID]
	order := s.stepOrder[wf.ID]
	if len(order) == 0 {
		return
	}
	steps := make([]WorkflowStep, 0, len(order))
	for _, stage := range order {
		if st, ok := stepMap[stage]; ok {
			steps = append(steps, st)
		}
	}
	HydrateWorkflowResultMetadata(wf, steps)
}

func (s *MemoryWorkflowStore) ListWorkflowsByApp(ctx context.Context, appID string) ([]Workflow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var out []Workflow
	for _, wf := range s.workflows {
		if wf.AppID == appID {
			cp := wf.Clone()
			s.hydrateWorkflowLocked(&cp)
			out = append(out, cp)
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

func (s *MemoryWorkflowStore) ClaimLease(ctx context.Context, workflowID, ownerID string, ttl time.Duration, now time.Time) (Workflow, bool, error) {
	if err := ctx.Err(); err != nil {
		return Workflow{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	wf, ok := s.workflows[workflowID]
	if !ok {
		return Workflow{}, false, ErrWorkflowNotFound
	}
	if wf.Status.IsTerminal() {
		return wf.Clone(), false, nil
	}
	if wf.Status == StatusRunning && wf.LeaseOwner != ownerID && wf.LeaseExpiresAt.After(now) {
		return wf.Clone(), false, ErrLeaseConflict
	}

	prevStatus := wf.Status
	prevOwner := wf.LeaseOwner

	wf.Status = StatusRunning
	wf.LeaseOwner = ownerID
	wf.LeaseExpiresAt = now.Add(ttl)
	wf.UpdatedAt = now
	if prevStatus == StatusPending || prevOwner != ownerID {
		wf.Attempt++
	}
	s.workflows[workflowID] = wf
	return wf.Clone(), true, nil
}

func (s *MemoryWorkflowStore) RenewLease(ctx context.Context, workflowID, ownerID string, ttl time.Duration, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	wf, ok := s.workflows[workflowID]
	if !ok {
		return ErrWorkflowNotFound
	}
	if wf.Status != StatusRunning || wf.LeaseOwner != ownerID {
		return ErrLeaseConflict
	}
	wf.LeaseExpiresAt = now.Add(ttl)
	wf.UpdatedAt = now
	s.workflows[workflowID] = wf
	return nil
}

func (s *MemoryWorkflowStore) FindExpiredLeases(ctx context.Context, now time.Time, limit int) ([]Workflow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var expired []Workflow
	for _, wf := range s.workflows {
		if wf.Status == StatusRunning && !wf.LeaseExpiresAt.After(now) {
			expired = append(expired, wf.Clone())
		}
	}
	sort.Slice(expired, func(i, j int) bool {
		if expired[i].UpdatedAt.Equal(expired[j].UpdatedAt) {
			return expired[i].ID < expired[j].ID
		}
		return expired[i].UpdatedAt.Before(expired[j].UpdatedAt)
	})
	if limit > 0 && len(expired) > limit {
		expired = expired[:limit]
	}
	return expired, nil
}

func (s *MemoryWorkflowStore) FindPendingWorkflows(ctx context.Context, limit int) ([]Workflow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var pending []Workflow
	for _, wf := range s.workflows {
		if wf.Status == StatusPending {
			pending = append(pending, wf.Clone())
		}
	}
	sort.Slice(pending, func(i, j int) bool {
		if pending[i].CreatedAt.Equal(pending[j].CreatedAt) {
			return pending[i].ID < pending[j].ID
		}
		return pending[i].CreatedAt.Before(pending[j].CreatedAt)
	})
	if limit > 0 && len(pending) > limit {
		pending = pending[:limit]
	}
	return pending, nil
}

func (s *MemoryWorkflowStore) UpdateWorkflowState(ctx context.Context, workflowID, ownerID string, st WorkflowStatus, currentStage StageName, attempt int, lastErr string, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	wf, ok := s.workflows[workflowID]
	if !ok {
		return ErrWorkflowNotFound
	}
	if wf.LeaseOwner != ownerID {
		return ErrLeaseConflict
	}
	wf.Status = st
	if currentStage != "" {
		wf.CurrentStage = currentStage
	}
	if attempt > 0 {
		wf.Attempt = attempt
	}
	wf.LastError = lastErr
	wf.UpdatedAt = now
	if st.IsTerminal() {
		wf.LeaseExpiresAt = time.Time{}
	}
	s.workflows[workflowID] = wf
	return nil
}

func (s *MemoryWorkflowStore) RecordStep(ctx context.Context, step WorkflowStep) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.steps[step.WorkflowID]; !ok {
		s.steps[step.WorkflowID] = make(map[StageName]WorkflowStep)
	}
	if _, existed := s.steps[step.WorkflowID][step.StageName]; !existed {
		s.stepOrder[step.WorkflowID] = append(s.stepOrder[step.WorkflowID], step.StageName)
	}
	s.steps[step.WorkflowID][step.StageName] = step.Clone()
	return nil
}

func (s *MemoryWorkflowStore) ListSteps(ctx context.Context, workflowID string) ([]WorkflowStep, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	stepMap := s.steps[workflowID]
	order := s.stepOrder[workflowID]
	out := make([]WorkflowStep, 0, len(order))
	for _, stage := range order {
		if st, ok := stepMap[stage]; ok {
			out = append(out, st.Clone())
		}
	}
	return out, nil
}

func (s *MemoryWorkflowStore) SaveRelease(ctx context.Context, rec ReleaseRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.releaseSeqNo++
	list := s.releases[rec.AppID]
	if rec.Active {
		for i := range list {
			list[i].Active = false
		}
	}
	updated := false
	for i := range list {
		if list[i].ReleaseID == rec.ReleaseID {
			if rec.CreatedAt.IsZero() {
				rec.CreatedAt = list[i].CreatedAt
			}
			list[i] = rec.Clone()
			updated = true
			break
		}
	}
	if !updated {
		if rec.CreatedAt.IsZero() {
			rec.CreatedAt = time.Now().UTC().Add(time.Duration(s.releaseSeqNo) * time.Nanosecond)
		}
		list = append(list, rec.Clone())
	}
	s.releases[rec.AppID] = list
	return nil
}

func (s *MemoryWorkflowStore) GetActiveRelease(ctx context.Context, appID string) (ReleaseRecord, bool, error) {
	if err := ctx.Err(); err != nil {
		return ReleaseRecord{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, rec := range s.releases[appID] {
		if rec.Active {
			return rec.Clone(), true, nil
		}
	}
	return ReleaseRecord{}, false, nil
}

func (s *MemoryWorkflowStore) GetRelease(ctx context.Context, appID, releaseID string) (ReleaseRecord, bool, error) {
	if err := ctx.Err(); err != nil {
		return ReleaseRecord{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, rec := range s.releases[appID] {
		if rec.ReleaseID == releaseID {
			return rec.Clone(), true, nil
		}
	}
	return ReleaseRecord{}, false, nil
}

func (s *MemoryWorkflowStore) ListReleases(ctx context.Context, appID string) ([]ReleaseRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	list := s.releases[appID]
	out := make([]ReleaseRecord, len(list))
	for i, rec := range list {
		out[i] = rec.Clone()
	}
	return out, nil
}

func (s *MemoryWorkflowStore) PruneReleases(ctx context.Context, appID string, keep int) ([]ReleaseRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if keep <= 0 {
		keep = 5
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	list := s.releases[appID]
	if len(list) <= keep {
		return nil, nil
	}
	cut := len(list) - keep
	pruned := make([]ReleaseRecord, 0, cut)
	kept := make([]ReleaseRecord, 0, keep)

	// Retain newest `keep` releases while ensuring an active release is never pruned.
	for i, rec := range list {
		if i < cut && !rec.Active {
			pruned = append(pruned, rec.Clone())
		} else {
			kept = append(kept, rec.Clone())
		}
	}
	// If an older active release pushed len(kept) > keep, trim oldest non-active from kept.
	for len(kept) > keep {
		removed := false
		for i, rec := range kept {
			if !rec.Active {
				pruned = append(pruned, rec.Clone())
				kept = append(kept[:i], kept[i+1:]...)
				removed = true
				break
			}
		}
		if !removed {
			break
		}
	}
	s.releases[appID] = kept
	return pruned, nil
}

func (s *MemoryWorkflowStore) SaveDeadLetter(ctx context.Context, rec DeadLetterRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.deadLetters = append(s.deadLetters, rec.Clone())
	return nil
}

func (s *MemoryWorkflowStore) ListDeadLetters(ctx context.Context) ([]DeadLetterRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]DeadLetterRecord, len(s.deadLetters))
	for i, rec := range s.deadLetters {
		out[i] = rec.Clone()
	}
	return out, nil
}

// MemoryDistributedLocker implements DistributedLocker with token-checked release and TTL expiration.
type MemoryDistributedLocker struct {
	mu      sync.Mutex
	clock   Clock
	locks   map[string]memoryLockEntry
	nextSeq uint64
}

type memoryLockEntry struct {
	token     uint64
	expiresAt time.Time
}

type memoryLockLease struct {
	locker *MemoryDistributedLocker
	key    string
	token  uint64
}

// NewMemoryDistributedLocker creates an in-memory DistributedLocker (uses RealClock if clock is nil).
func NewMemoryDistributedLocker(clock Clock) *MemoryDistributedLocker {
	if clock == nil {
		clock = RealClock{}
	}
	return &MemoryDistributedLocker{
		clock: clock,
		locks: make(map[string]memoryLockEntry),
	}
}

func (l *MemoryDistributedLocker) Acquire(ctx context.Context, key string, ttl time.Duration) (LockLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.clock.Now()
	if existing, ok := l.locks[key]; ok && existing.expiresAt.After(now) {
		return nil, ErrLockHeld
	}
	l.nextSeq++
	token := l.nextSeq
	l.locks[key] = memoryLockEntry{
		token:     token,
		expiresAt: now.Add(ttl),
	}
	return &memoryLockLease{locker: l, key: key, token: token}, nil
}

// IsHeld reports whether an unexpired lock currently exists for key.
func (l *MemoryDistributedLocker) IsHeld(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	entry, ok := l.locks[key]
	return ok && entry.expiresAt.After(l.clock.Now())
}

func (lease *memoryLockLease) Release(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	lease.locker.mu.Lock()
	defer lease.locker.mu.Unlock()

	if existing, ok := lease.locker.locks[lease.key]; ok && existing.token == lease.token {
		delete(lease.locker.locks, lease.key)
	}
	return nil
}

func (lease *memoryLockLease) Extend(ctx context.Context, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	lease.locker.mu.Lock()
	defer lease.locker.mu.Unlock()

	now := lease.locker.clock.Now()
	existing, ok := lease.locker.locks[lease.key]
	if !ok || existing.token != lease.token || !existing.expiresAt.After(now) {
		return ErrLeaseConflict
	}
	lease.locker.locks[lease.key] = memoryLockEntry{
		token:     lease.token,
		expiresAt: now.Add(ttl),
	}
	return nil
}

// EvictionRecord captures a CacheInvalidator.Evict invocation.
type EvictionRecord struct {
	Keys      []string
	Tags      []string
	EvictedAt time.Time
}

// MemoryCacheInvalidator records post-commit cache invalidations in memory.
type MemoryCacheInvalidator struct {
	mu      sync.Mutex
	records []EvictionRecord
	OnEvict func(ctx context.Context, keys, tags []string) error
}

// NewMemoryCacheInvalidator creates a thread-safe in-memory CacheInvalidator.
func NewMemoryCacheInvalidator() *MemoryCacheInvalidator {
	return &MemoryCacheInvalidator{}
}

func (m *MemoryCacheInvalidator) Evict(ctx context.Context, keys []string, tags []string) error {
	m.mu.Lock()
	hook := m.OnEvict
	m.mu.Unlock()

	if hook != nil {
		if err := hook(ctx, keys, tags); err != nil {
			return err
		}
	}
	keysCopy := append([]string(nil), keys...)
	tagsCopy := append([]string(nil), tags...)

	m.mu.Lock()
	m.records = append(m.records, EvictionRecord{
		Keys:      keysCopy,
		Tags:      tagsCopy,
		EvictedAt: time.Now().UTC(),
	})
	m.mu.Unlock()
	return nil
}

// Records returns a copy of all recorded cache evictions.
func (m *MemoryCacheInvalidator) Records() []EvictionRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]EvictionRecord, len(m.records))
	for i, r := range m.records {
		out[i] = EvictionRecord{
			Keys:      append([]string(nil), r.Keys...),
			Tags:      append([]string(nil), r.Tags...),
			EvictedAt: r.EvictedAt,
		}
	}
	return out
}

// MemoryDLQPublisher records published dead-letter events in memory.
type MemoryDLQPublisher struct {
	mu      sync.Mutex
	records []DeadLetterRecord
}

// NewMemoryDLQPublisher creates a thread-safe in-memory DLQPublisher.
func NewMemoryDLQPublisher() *MemoryDLQPublisher {
	return &MemoryDLQPublisher{}
}

func (p *MemoryDLQPublisher) PublishDeadLetter(ctx context.Context, rec DeadLetterRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.records = append(p.records, rec.Clone())
	return nil
}

// Records returns a defensive copy of all published dead-letter records.
func (p *MemoryDLQPublisher) Records() []DeadLetterRecord {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]DeadLetterRecord, len(p.records))
	for i, r := range p.records {
		out[i] = r.Clone()
	}
	return out
}

// MemoryAgentDialer routes node IDs to registered FakeNodeAgentClient instances.
type MemoryAgentDialer struct {
	mu     sync.RWMutex
	nodes  map[string]*FakeNodeAgentClient
	OnDial func(ctx context.Context, nodeID string) error
}

// NewMemoryAgentDialer creates a new MemoryAgentDialer.
func NewMemoryAgentDialer() *MemoryAgentDialer {
	return &MemoryAgentDialer{
		nodes: make(map[string]*FakeNodeAgentClient),
	}
}

// RegisterNode registers (or returns existing) FakeNodeAgentClient for nodeID.
func (d *MemoryAgentDialer) RegisterNode(nodeID string) *FakeNodeAgentClient {
	d.mu.Lock()
	defer d.mu.Unlock()
	if existing, ok := d.nodes[nodeID]; ok {
		return existing
	}
	client := NewFakeNodeAgentClient(nodeID)
	d.nodes[nodeID] = client
	return client
}

func (d *MemoryAgentDialer) Dial(ctx context.Context, nodeID string) (agentv1.NodeAgentServiceClient, func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	d.mu.RLock()
	hook := d.OnDial
	client, ok := d.nodes[nodeID]
	d.mu.RUnlock()

	if hook != nil {
		if err := hook(ctx, nodeID); err != nil {
			return nil, nil, err
		}
	}
	if !ok {
		return nil, nil, status.Errorf(codes.Unavailable, "node %q not connected", nodeID)
	}
	return client, func() error { return nil }, nil
}

// FakeNodeAgentClient is a thread-safe in-memory implementation of agentv1.NodeAgentServiceClient
// with per-RPC hooks and call counters for exhaustive fault-injection tests.
type FakeNodeAgentClient struct {
	agentv1.NodeAgentServiceClient
	NodeID string

	mu             sync.Mutex
	calls          map[string]int
	processActions map[agentv1.ProcessAction]int

	OnGetHostInfo           func(ctx context.Context, req *agentv1.GetHostInfoRequest) (*agentv1.GetHostInfoResponse, error)
	OnEnsureAppUser         func(ctx context.Context, req *agentv1.EnsureAppUserRequest) (*agentv1.EnsureAppUserResponse, error)
	OnStageRelease          func(ctx context.Context, req *agentv1.StageReleaseRequest) (*agentv1.StageReleaseResponse, error)
	OnRunBuild              func(ctx context.Context, req *agentv1.RunBuildRequest) ([]*agentv1.BuildLogChunk, error)
	OnWriteSecretsFile      func(ctx context.Context, req *agentv1.WriteSecretsFileRequest) (*agentv1.WriteSecretsFileResponse, error)
	OnApplyServiceUnit      func(ctx context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error)
	OnStageAndValidateNginx func(ctx context.Context, req *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error)
	OnAtomicCutover         func(ctx context.Context, req *agentv1.AtomicCutoverRequest) (*agentv1.AtomicCutoverResponse, error)
	OnManageProcess         func(ctx context.Context, req *agentv1.ManageProcessRequest) (*agentv1.ManageProcessResponse, error)
	OnRunHealthProbe        func(ctx context.Context, req *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error)
	OnGetMetrics            func(ctx context.Context, req *agentv1.GetMetricsRequest) (*agentv1.GetMetricsResponse, error)
	OnCheckDrift            func(ctx context.Context, req *agentv1.CheckDriftRequest) (*agentv1.CheckDriftResponse, error)
	OnRunHostRuntimeCommand func(ctx context.Context, req *agentv1.RunHostRuntimeCommandRequest) (*agentv1.RunHostRuntimeCommandResponse, error)
}

// NewFakeNodeAgentClient constructs a FakeNodeAgentClient with happy-path defaults.
func NewFakeNodeAgentClient(nodeID string) *FakeNodeAgentClient {
	return &FakeNodeAgentClient{
		NodeID:         nodeID,
		calls:          make(map[string]int),
		processActions: make(map[agentv1.ProcessAction]int),
	}
}

func (f *FakeNodeAgentClient) recordCall(method string) {
	f.mu.Lock()
	f.calls[method]++
	f.mu.Unlock()
}

// CountCalls returns the number of invocations recorded for method.
func (f *FakeNodeAgentClient) CountCalls(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[method]
}

// CountProcessActions returns the number of ManageProcess calls with the given action.
func (f *FakeNodeAgentClient) CountProcessActions(action agentv1.ProcessAction) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.processActions[action]
}

func (f *FakeNodeAgentClient) GetHostInfo(ctx context.Context, in *agentv1.GetHostInfoRequest, _ ...grpc.CallOption) (*agentv1.GetHostInfoResponse, error) {
	f.recordCall("GetHostInfo")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	hook := f.OnGetHostInfo
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, in)
	}
	return &agentv1.GetHostInfoResponse{
		Hostname:       f.NodeID,
		OsId:           "ubuntu",
		OsVersionId:    "24.04",
		CgroupVersion:  2,
		CpuCores:       4,
		DiskTotalBytes: 100 << 30,
		DiskFreeBytes:  50 << 30,
	}, nil
}

func (f *FakeNodeAgentClient) EnsureAppUser(ctx context.Context, in *agentv1.EnsureAppUserRequest, _ ...grpc.CallOption) (*agentv1.EnsureAppUserResponse, error) {
	f.recordCall("EnsureAppUser")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	hook := f.OnEnsureAppUser
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, in)
	}
	user := "app_" + in.GetShortId()
	appDir := "/srv/apps/" + in.GetAppId()
	return &agentv1.EnsureAppUserResponse{
		Username:    user,
		GroupName:   user,
		Uid:         20001,
		Gid:         20001,
		AppDir:      appDir,
		ReleasesDir: appDir + "/releases",
		SharedDir:   appDir + "/shared",
		LogsDir:     appDir + "/logs",
	}, nil
}

func (f *FakeNodeAgentClient) StageRelease(ctx context.Context, in *agentv1.StageReleaseRequest, _ ...grpc.CallOption) (*agentv1.StageReleaseResponse, error) {
	f.recordCall("StageRelease")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	hook := f.OnStageRelease
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, in)
	}
	digest := sha256.Sum256(append([]byte(in.GetReleaseId()), in.GetInlineArtifact()...))
	shaHex := in.GetExpectedSha256()
	if shaHex == "" {
		shaHex = hex.EncodeToString(digest[:])
	}
	return &agentv1.StageReleaseResponse{
		ReleaseDir:        "/srv/apps/" + in.GetAppId() + "/releases/" + in.GetReleaseId(),
		ResolvedCommitSha: in.GetGitCommitSha(),
		ArtifactSha256:    shaHex,
		SizeBytes:         int64(len(in.GetInlineArtifact())),
	}, nil
}

func (f *FakeNodeAgentClient) RunBuild(ctx context.Context, in *agentv1.RunBuildRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.BuildLogChunk], error) {
	f.recordCall("RunBuild")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	hook := f.OnRunBuild
	f.mu.Unlock()

	var chunks []*agentv1.BuildLogChunk
	if hook != nil {
		var err error
		chunks, err = hook(ctx, in)
		if err != nil {
			return nil, err
		}
	} else {
		chunks = []*agentv1.BuildLogChunk{
			{Stream: "stdout", Data: []byte("build ok\n"), TimestampUnixMs: time.Now().UnixMilli()},
			{Done: true, ExitCode: 0, TimestampUnixMs: time.Now().UnixMilli()},
		}
	}
	return &fakeServerStream[agentv1.BuildLogChunk]{ctx: ctx, items: chunks}, nil
}

func (f *FakeNodeAgentClient) WriteSecretsFile(ctx context.Context, in *agentv1.WriteSecretsFileRequest, _ ...grpc.CallOption) (*agentv1.WriteSecretsFileResponse, error) {
	f.recordCall("WriteSecretsFile")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	hook := f.OnWriteSecretsFile
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, in)
	}
	return &agentv1.WriteSecretsFileResponse{
		Path:     "/etc/platform/secrets/" + in.GetAppId() + ".env",
		FileMode: 0o640,
		KeyCount: int32(len(in.GetEnv())),
	}, nil
}

func (f *FakeNodeAgentClient) ApplyServiceUnit(ctx context.Context, in *agentv1.ApplyServiceUnitRequest, _ ...grpc.CallOption) (*agentv1.ApplyServiceUnitResponse, error) {
	f.recordCall("ApplyServiceUnit")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	hook := f.OnApplyServiceUnit
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, in)
	}
	return &agentv1.ApplyServiceUnitResponse{
		UnitName:    in.GetUnitName(),
		UnitPath:    "/etc/systemd/system/" + in.GetUnitName(),
		ActiveState: "inactive",
		SubState:    "dead",
	}, nil
}

func (f *FakeNodeAgentClient) StageAndValidateNginx(ctx context.Context, in *agentv1.StageAndValidateNginxRequest, _ ...grpc.CallOption) (*agentv1.StageAndValidateNginxResponse, error) {
	f.recordCall("StageAndValidateNginx")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	hook := f.OnStageAndValidateNginx
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, in)
	}
	return &agentv1.StageAndValidateNginxResponse{
		StagedPath:       "/etc/nginx/conf.d/platform-managed/.staged-" + in.GetAppId() + "-" + in.GetReleaseId() + ".conf",
		ConfigSha256:     "staged-sha256",
		Valid:            true,
		ValidationOutput: "nginx: syntax is ok",
	}, nil
}

func (f *FakeNodeAgentClient) AtomicCutover(ctx context.Context, in *agentv1.AtomicCutoverRequest, _ ...grpc.CallOption) (*agentv1.AtomicCutoverResponse, error) {
	f.recordCall("AtomicCutover")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	hook := f.OnAtomicCutover
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, in)
	}
	return &agentv1.AtomicCutoverResponse{
		ActiveReleaseDir:       in.GetTargetReleaseDir(),
		NginxConfigPath:        "/etc/nginx/conf.d/platform-managed/" + in.GetAppId() + ".conf",
		NginxSha256:            "live-sha256",
		CutoverCompletedUnixMs: time.Now().UnixMilli(),
	}, nil
}

func (f *FakeNodeAgentClient) ManageProcess(ctx context.Context, in *agentv1.ManageProcessRequest, _ ...grpc.CallOption) (*agentv1.ManageProcessResponse, error) {
	f.mu.Lock()
	f.calls["ManageProcess"]++
	f.processActions[in.GetAction()]++
	hook := f.OnManageProcess
	f.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hook != nil {
		return hook(ctx, in)
	}
	st := agentv1.ProcessStatus_PROCESS_STATUS_ACTIVE
	activeState := "active"
	if in.GetAction() == agentv1.ProcessAction_PROCESS_ACTION_STOP {
		st = agentv1.ProcessStatus_PROCESS_STATUS_INACTIVE
		activeState = "inactive"
	}
	return &agentv1.ManageProcessResponse{
		UnitName:    in.GetUnitName(),
		Status:      st,
		ActiveState: activeState,
		SubState:    "running",
	}, nil
}

func (f *FakeNodeAgentClient) RunHealthProbe(ctx context.Context, in *agentv1.RunHealthProbeRequest, _ ...grpc.CallOption) (*agentv1.RunHealthProbeResponse, error) {
	f.recordCall("RunHealthProbe")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	hook := f.OnRunHealthProbe
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, in)
	}
	return &agentv1.RunHealthProbeResponse{
		Healthy:         true,
		StatusCode:      200,
		LatencyMs:       3,
		Message:         "ok",
		CheckedAtUnixMs: time.Now().UnixMilli(),
	}, nil
}

func (f *FakeNodeAgentClient) GetMetrics(ctx context.Context, in *agentv1.GetMetricsRequest, _ ...grpc.CallOption) (*agentv1.GetMetricsResponse, error) {
	f.recordCall("GetMetrics")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	hook := f.OnGetMetrics
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, in)
	}
	return &agentv1.GetMetricsResponse{ActiveState: "active", CollectedAtUnixMs: time.Now().UnixMilli()}, nil
}

func (f *FakeNodeAgentClient) StreamLogs(ctx context.Context, _ *agentv1.StreamLogsRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.LogChunk], error) {
	f.recordCall("StreamLogs")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &fakeServerStream[agentv1.LogChunk]{ctx: ctx}, nil
}

func (f *FakeNodeAgentClient) CheckDrift(ctx context.Context, in *agentv1.CheckDriftRequest, _ ...grpc.CallOption) (*agentv1.CheckDriftResponse, error) {
	f.recordCall("CheckDrift")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	hook := f.OnCheckDrift
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, in)
	}
	return &agentv1.CheckDriftResponse{Drifted: false, CheckedAtUnixMs: time.Now().UnixMilli()}, nil
}

func (f *FakeNodeAgentClient) RunHostRuntimeCommand(ctx context.Context, in *agentv1.RunHostRuntimeCommandRequest, _ ...grpc.CallOption) (*agentv1.RunHostRuntimeCommandResponse, error) {
	f.recordCall("RunHostRuntimeCommand")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	hook := f.OnRunHostRuntimeCommand
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, in)
	}
	return &agentv1.RunHostRuntimeCommandResponse{ExitCode: 0}, nil
}

type fakeServerStream[T any] struct {
	ctx   context.Context
	items []*T
	idx   atomic.Int64
}

func (s *fakeServerStream[T]) Recv() (*T, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	pos := int(s.idx.Add(1) - 1)
	if pos >= len(s.items) {
		return nil, io.EOF
	}
	return s.items[pos], nil
}

func (s *fakeServerStream[T]) Header() (metadata.MD, error) { return nil, nil }
func (s *fakeServerStream[T]) Trailer() metadata.MD         { return nil }
func (s *fakeServerStream[T]) CloseSend() error             { return nil }
func (s *fakeServerStream[T]) Context() context.Context     { return s.ctx }
func (s *fakeServerStream[T]) SendMsg(any) error            { return nil }
func (s *fakeServerStream[T]) RecvMsg(any) error            { return nil }
