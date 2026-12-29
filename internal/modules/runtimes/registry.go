package runtimes

import (
	"fmt"
	"sort"
	"sync"
)

// Registry is a thread-safe catalog of registered RuntimeProvider implementations.
type Registry struct {
	mu        sync.RWMutex
	providers map[ProviderID]RuntimeProvider
}

// NewRegistry returns an initialized, empty Registry.
func NewRegistry() *Registry {
	return &Registry{
		providers: make(map[ProviderID]RuntimeProvider),
	}
}

// Register adds p to the registry. It rejects nil providers, empty or unknown
// ProviderIDs, and duplicate registrations.
func (r *Registry) Register(p RuntimeProvider) error {
	if p == nil {
		return fmt.Errorf("%w: provider must not be nil", ErrInvalidInput)
	}
	id := p.ID()
	if id == "" || !id.Valid() {
		return fmt.Errorf("%w: %q", ErrInvalidProviderID, id)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.providers[id]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateProvider, id)
	}
	r.providers[id] = p
	return nil
}

// Get retrieves the registered RuntimeProvider for id.
func (r *Registry) Get(id ProviderID) (RuntimeProvider, error) {
	if id == "" || !id.Valid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidProviderID, id)
	}

	r.mu.RLock()
	p, ok := r.providers[id]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrProviderNotFound, id)
	}
	return p, nil
}

// All returns all registered providers sorted deterministically by ProviderID.
func (r *Registry) All() []RuntimeProvider {
	r.mu.RLock()
	out := make([]RuntimeProvider, 0, len(r.providers))
	for _, p := range r.providers {
		out = append(out, p)
	}
	r.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].ID() < out[j].ID()
	})
	return out
}
