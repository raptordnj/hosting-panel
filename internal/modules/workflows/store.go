package workflows

import (
	"context"
	"sort"
	"sync"
)

// MemoryStore is a thread-safe in-memory WorkflowStore with snapshot/rollback support.
type MemoryStore struct {
	mu          sync.RWMutex
	byID        map[string]Workflow
	byIdemKey   map[string]string // idempotency_key -> workflow ID
	byAppID     map[string][]string
}

// NewMemoryStore initializes an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		byID:      make(map[string]Workflow),
		byIdemKey: make(map[string]string),
		byAppID:   make(map[string][]string),
	}
}

type wfSnapshot struct {
	byID      map[string]Workflow
	byIdemKey map[string]string
	byAppID   map[string][]string
}

func (s *MemoryStore) snapshot() wfSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	snap := wfSnapshot{
		byID:      make(map[string]Workflow, len(s.byID)),
		byIdemKey: make(map[string]string, len(s.byIdemKey)),
		byAppID:   make(map[string][]string, len(s.byAppID)),
	}
	for k, v := range s.byID {
		snap.byID[k] = v.Clone()
	}
	for k, v := range s.byIdemKey {
		snap.byIdemKey[k] = v
	}
	for appID, ids := range s.byAppID {
		cp := make([]string, len(ids))
		copy(cp, ids)
		snap.byAppID[appID] = cp
	}
	return snap
}

func (s *MemoryStore) restore(snap wfSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID = snap.byID
	s.byIdemKey = snap.byIdemKey
	s.byAppID = snap.byAppID
}

func idemCompositeKey(kind WorkflowKind, appID, nodeID, idemKey string) string {
	return string(kind) + "\x00" + appID + "\x00" + nodeID + "\x00" + idemKey
}

func (s *MemoryStore) CreateOrGetByIdempotencyKey(_ context.Context, wf Workflow) (Workflow, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ck := idemCompositeKey(wf.Kind, wf.AppID, wf.NodeID, wf.IdempotencyKey)
	if existingID, ok := s.byIdemKey[ck]; ok {
		return s.byID[existingID].Clone(), false, nil
	}
	cp := wf.Clone()
	s.byID[cp.ID] = cp
	s.byIdemKey[ck] = cp.ID
	if cp.AppID != "" {
		s.byAppID[cp.AppID] = append(s.byAppID[cp.AppID], cp.ID)
	}
	return cp.Clone(), true, nil
}

func (s *MemoryStore) GetByID(_ context.Context, id string) (Workflow, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	wf, ok := s.byID[id]
	if !ok {
		return Workflow{}, ErrNotFound
	}
	return wf.Clone(), nil
}

func (s *MemoryStore) ListByAppID(_ context.Context, appID string) ([]Workflow, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.byAppID[appID]
	out := make([]Workflow, 0, len(ids))
	for _, id := range ids {
		if wf, ok := s.byID[id]; ok {
			out = append(out, wf.Clone())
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

type memoryTxHooks struct {
	hooks []func(ctx context.Context) error
}

func (h *memoryTxHooks) AfterCommit(fn func(ctx context.Context) error) {
	if fn != nil {
		h.hooks = append(h.hooks, fn)
	}
}

type snapshotWFStore interface {
	snapshot() wfSnapshot
	restore(wfSnapshot)
}

// MemoryTxRunner executes transactional blocks with rollback on error/panic and runs
// registered AfterCommit hooks strictly after commit succeeds.
type MemoryTxRunner struct {
	mu    sync.Mutex
	store snapshotWFStore
}

// NewMemoryTxRunner creates a TxRunner bound to store.
func NewMemoryTxRunner(store snapshotWFStore) *MemoryTxRunner {
	return &MemoryTxRunner{store: store}
}

func (r *MemoryTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxHooks) error) error {
	r.mu.Lock()
	unlocked := false
	var snap wfSnapshot
	if r.store != nil {
		snap = r.store.snapshot()
	}
	hooks := &memoryTxHooks{}
	committed := false
	defer func() {
		if !committed && r.store != nil {
			r.store.restore(snap)
		}
		if !unlocked {
			r.mu.Unlock()
		}
	}()

	if err := fn(ctx, hooks); err != nil {
		return err
	}
	committed = true
	pending := hooks.hooks
	r.mu.Unlock()
	unlocked = true

	for _, h := range pending {
		if err := h(ctx); err != nil {
			return err
		}
	}
	return nil
}
