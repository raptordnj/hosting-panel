package nodes

import (
	"context"
	"sort"
	"sync"
)

// Repository defines the narrow persistence contract for node inventory and drift reports.
type Repository interface {
	CreateNode(ctx context.Context, node NodeInfo) error
	GetNode(ctx context.Context, nodeID string) (NodeInfo, error)
	GetNodeByName(ctx context.Context, name string) (NodeInfo, error)
	ListNodes(ctx context.Context) ([]NodeInfo, error)
	UpdateNode(ctx context.Context, node NodeInfo) error
	DeleteNode(ctx context.Context, nodeID string) error
	SaveDriftReport(ctx context.Context, report DriftReport) error
	ListDriftReports(ctx context.Context, nodeID string) ([]DriftReport, error)
}

// MemoryRepository is a thread-safe in-memory Repository implementation for unit testing.
type MemoryRepository struct {
	mu      sync.RWMutex
	nodes   map[string]NodeInfo
	byName  map[string]string
	reports map[string][]DriftReport
}

// NewMemoryRepository returns an initialized empty MemoryRepository.
func NewMemoryRepository() *MemoryRepository {
	return &MemoryRepository{
		nodes:   make(map[string]NodeInfo),
		byName:  make(map[string]string),
		reports: make(map[string][]DriftReport),
	}
}

func (m *MemoryRepository) CreateNode(ctx context.Context, node NodeInfo) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.nodes[node.ID]; exists {
		return ErrAlreadyExists
	}
	if _, exists := m.byName[node.Name]; exists {
		return ErrAlreadyExists
	}
	m.nodes[node.ID] = node
	m.byName[node.Name] = node.ID
	return nil
}

func (m *MemoryRepository) GetNode(ctx context.Context, nodeID string) (NodeInfo, error) {
	if err := ctx.Err(); err != nil {
		return NodeInfo{}, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	node, ok := m.nodes[nodeID]
	if !ok {
		return NodeInfo{}, ErrNotFound
	}
	return node, nil
}

func (m *MemoryRepository) GetNodeByName(ctx context.Context, name string) (NodeInfo, error) {
	if err := ctx.Err(); err != nil {
		return NodeInfo{}, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	id, ok := m.byName[name]
	if !ok {
		return NodeInfo{}, ErrNotFound
	}
	return m.nodes[id], nil
}

func (m *MemoryRepository) ListNodes(ctx context.Context) ([]NodeInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]NodeInfo, 0, len(m.nodes))
	for _, n := range m.nodes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *MemoryRepository) UpdateNode(ctx context.Context, node NodeInfo) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, ok := m.nodes[node.ID]
	if !ok {
		return ErrNotFound
	}
	if existing.Name != node.Name {
		if otherID, exists := m.byName[node.Name]; exists && otherID != node.ID {
			return ErrAlreadyExists
		}
		delete(m.byName, existing.Name)
		m.byName[node.Name] = node.ID
	}
	m.nodes[node.ID] = node
	return nil
}

func (m *MemoryRepository) DeleteNode(ctx context.Context, nodeID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, ok := m.nodes[nodeID]
	if !ok {
		return ErrNotFound
	}
	delete(m.byName, existing.Name)
	delete(m.nodes, nodeID)
	delete(m.reports, nodeID)
	return nil
}

func (m *MemoryRepository) SaveDriftReport(ctx context.Context, report DriftReport) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.nodes[report.NodeID]; !ok {
		return ErrNotFound
	}
	m.reports[report.NodeID] = append(m.reports[report.NodeID], report.Clone())
	return nil
}

func (m *MemoryRepository) ListDriftReports(ctx context.Context, nodeID string) ([]DriftReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	if _, ok := m.nodes[nodeID]; !ok {
		return nil, ErrNotFound
	}
	src := m.reports[nodeID]
	out := make([]DriftReport, len(src))
	for i := range src {
		out[i] = src[i].Clone()
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CheckedAt.Equal(out[j].CheckedAt) {
			return out[i].CheckedAt.After(out[j].CheckedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out, nil
}
