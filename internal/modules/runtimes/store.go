package runtimes

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

// Cache keys, tags, TTLs, and permission constants (Design Doc §6.3 & §7.2).
const (
	MatrixCacheKey = "runtimes:catalog:v1:matrix"

	TagCatalog   = "runtimes:catalog"
	TagInstalled = "runtimes:installed"

	MatrixL1TTL      = 5 * time.Minute
	MatrixMissTTL    = 30 * time.Second
	InstalledL1TTL   = 30 * time.Second
	InstalledL2TTL   = 10 * time.Minute
	InstalledMissTTL = 30 * time.Second

	PermissionRuntimesManage = "runtimes:manage"
)

// InstalledCacheKey returns the versioned cache key for a node's installed runtimes.
func InstalledCacheKey(nodeID string) string {
	return fmt.Sprintf("runtimes:installed:v1:node:%s", nodeID)
}

// NodeInstalledTag returns the granular invalidation tag for a single node's runtimes.
func NodeInstalledTag(nodeID string) string {
	return fmt.Sprintf("runtimes:node:%s", nodeID)
}

// --- Narrow Consumer-Defined Interfaces ---

// RuntimeUsageCounter queries dependent active or paused applications bound to a runtime.
// Wired to the applications module in cmd/panel-server/wire.go.
type RuntimeUsageCounter interface {
	CountDependentApps(ctx context.Context, nodeID, providerID, version string) ([]string, error)
}

// Authorizer checks whether an authenticated principal holds a required permission
// (e.g. "runtimes:manage" for install, upgrade, and uninstall operations).
type Authorizer interface {
	HasPermission(ctx context.Context, principal httpkit.Principal, permission string) (bool, error)
}

// CacheEntryOptions mirrors the two-tier cache configuration required by Design Doc §6.2.
type CacheEntryOptions struct {
	L1TTL     time.Duration
	L2TTL     time.Duration
	MissTTL   time.Duration
	DisableL2 bool
	Tags      []string
}

// CatalogCache is the narrow two-tier cache interface consumed by runtimes.Service.
// Implementations MUST honor DisableL2 (L1-only + Pub/Sub) and MissTTL negative caching.
type CatalogCache interface {
	GetOrLoad(ctx context.Context, key string, opts CacheEntryOptions, loader func(ctx context.Context) (any, bool, error)) (any, bool, error)
}

// TxContext allows transactional mutations to schedule post-commit cache evictions.
type TxContext interface {
	DeferEvict(keys []string, tags []string)
}

// TxRunner executes mutations inside a database transaction whose deferred evictions
// fire strictly after commit succeeds and are discarded on rollback.
type TxRunner interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error
}

// NodeClientFactory constructs a NodeClient for communicating with a target node.
type NodeClientFactory interface {
	ClientForNode(ctx context.Context, nodeID string) (NodeClient, error)
}

// Store persists installed runtime versions and compatibility matrix overrides.
type Store interface {
	ListInstalled(ctx context.Context, nodeID string) ([]InstalledVersion, error)
	UpsertInstalled(ctx context.Context, nodeID string, ver InstalledVersion) error
	DeleteInstalled(ctx context.Context, nodeID string, providerID ProviderID, version string) error
	ListMatrixOverrides(ctx context.Context) ([]DistroCompatibilityMatrix, error)
	UpsertMatrixOverride(ctx context.Context, entry DistroCompatibilityMatrix) error
}

// --- Deeply Immutable Zero-Copy L1 Cache Snapshots ---

// CompatibilityMatrixSnapshot is a deeply immutable, zero-copy L1 snapshot of the
// platform-wide runtime compatibility matrix.
type CompatibilityMatrixSnapshot struct {
	entries     []DistroCompatibilityMatrix
	generatedAt time.Time
}

// NewCompatibilityMatrixSnapshot constructs an immutable, deterministically sorted snapshot.
func NewCompatibilityMatrixSnapshot(entries []DistroCompatibilityMatrix, generatedAt time.Time) *CompatibilityMatrixSnapshot {
	cloned := make([]DistroCompatibilityMatrix, len(entries))
	copy(cloned, entries)
	sort.Slice(cloned, func(i, j int) bool {
		if cloned[i].ProviderID != cloned[j].ProviderID {
			return cloned[i].ProviderID < cloned[j].ProviderID
		}
		if cloned[i].DistroID != cloned[j].DistroID {
			return cloned[i].DistroID < cloned[j].DistroID
		}
		if cloned[i].DistroVersion != cloned[j].DistroVersion {
			return cloned[i].DistroVersion < cloned[j].DistroVersion
		}
		return cloned[i].Arch < cloned[j].Arch
	})
	return &CompatibilityMatrixSnapshot{
		entries:     cloned,
		generatedAt: generatedAt.UTC(),
	}
}

func (s *CompatibilityMatrixSnapshot) GeneratedAt() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.generatedAt
}

func (s *CompatibilityMatrixSnapshot) Len() int {
	if s == nil {
		return 0
	}
	return len(s.entries)
}

func (s *CompatibilityMatrixSnapshot) At(i int) DistroCompatibilityMatrix {
	return s.entries[i]
}

// Entries returns a defensive copy so callers can never mutate cached L1 state.
func (s *CompatibilityMatrixSnapshot) Entries() []DistroCompatibilityMatrix {
	if s == nil || len(s.entries) == 0 {
		return []DistroCompatibilityMatrix{}
	}
	out := make([]DistroCompatibilityMatrix, len(s.entries))
	copy(out, s.entries)
	return out
}

type matrixSnapshotWire struct {
	Entries     []DistroCompatibilityMatrix `json:"entries"`
	GeneratedAt time.Time                   `json:"generated_at"`
}

func (s *CompatibilityMatrixSnapshot) MarshalJSON() ([]byte, error) {
	return json.Marshal(matrixSnapshotWire{
		Entries:     s.Entries(),
		GeneratedAt: s.GeneratedAt(),
	})
}

func (s *CompatibilityMatrixSnapshot) UnmarshalJSON(data []byte) error {
	var wire matrixSnapshotWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	built := NewCompatibilityMatrixSnapshot(wire.Entries, wire.GeneratedAt)
	*s = *built
	return nil
}

// InstalledVersionsSnapshot is a deeply immutable, zero-copy L1/L2 snapshot of all
// runtime versions installed on a single node.
type InstalledVersionsSnapshot struct {
	nodeID    string
	versions  []InstalledVersion
	fetchedAt time.Time
}

// NewInstalledVersionsSnapshot constructs an immutable, deterministically sorted snapshot.
func NewInstalledVersionsSnapshot(nodeID string, versions []InstalledVersion, fetchedAt time.Time) *InstalledVersionsSnapshot {
	cloned := make([]InstalledVersion, len(versions))
	copy(cloned, versions)
	sort.Slice(cloned, func(i, j int) bool {
		if cloned[i].ProviderID != cloned[j].ProviderID {
			return cloned[i].ProviderID < cloned[j].ProviderID
		}
		return cloned[i].Version < cloned[j].Version
	})
	return &InstalledVersionsSnapshot{
		nodeID:    nodeID,
		versions:  cloned,
		fetchedAt: fetchedAt.UTC(),
	}
}

func (s *InstalledVersionsSnapshot) NodeID() string {
	if s == nil {
		return ""
	}
	return s.nodeID
}

func (s *InstalledVersionsSnapshot) FetchedAt() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.fetchedAt
}

func (s *InstalledVersionsSnapshot) Len() int {
	if s == nil {
		return 0
	}
	return len(s.versions)
}

func (s *InstalledVersionsSnapshot) At(i int) InstalledVersion {
	return s.versions[i]
}

// Versions returns a defensive copy so callers can never mutate cached L1 state.
func (s *InstalledVersionsSnapshot) Versions() []InstalledVersion {
	if s == nil || len(s.versions) == 0 {
		return []InstalledVersion{}
	}
	out := make([]InstalledVersion, len(s.versions))
	copy(out, s.versions)
	return out
}

type installedSnapshotWire struct {
	NodeID    string             `json:"node_id"`
	Versions  []InstalledVersion `json:"versions"`
	FetchedAt time.Time          `json:"fetched_at"`
}

func (s *InstalledVersionsSnapshot) MarshalJSON() ([]byte, error) {
	return json.Marshal(installedSnapshotWire{
		NodeID:    s.NodeID(),
		Versions:  s.Versions(),
		FetchedAt: s.FetchedAt(),
	})
}

func (s *InstalledVersionsSnapshot) UnmarshalJSON(data []byte) error {
	var wire installedSnapshotWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	built := NewInstalledVersionsSnapshot(wire.NodeID, wire.Versions, wire.FetchedAt)
	*s = *built
	return nil
}

// --- In-Memory Reference Store ---

type installedKey struct {
	providerID ProviderID
	version    string
}

type matrixKey struct {
	providerID    ProviderID
	distroID      string
	distroVersion string
	arch          string
}

// MemoryStore is a thread-safe in-memory Store implementation suitable for tests and local wiring.
type MemoryStore struct {
	mu        sync.RWMutex
	installed map[string]map[installedKey]InstalledVersion
	overrides map[matrixKey]DistroCompatibilityMatrix
}

// NewMemoryStore creates an initialized MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		installed: make(map[string]map[installedKey]InstalledVersion),
		overrides: make(map[matrixKey]DistroCompatibilityMatrix),
	}
}

func (m *MemoryStore) ListInstalled(_ context.Context, nodeID string) ([]InstalledVersion, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	byNode := m.installed[nodeID]
	if len(byNode) == 0 {
		return nil, nil
	}
	out := make([]InstalledVersion, 0, len(byNode))
	for _, v := range byNode {
		out = append(out, v)
	}
	return out, nil
}

func (m *MemoryStore) UpsertInstalled(_ context.Context, nodeID string, ver InstalledVersion) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	byNode := m.installed[nodeID]
	if byNode == nil {
		byNode = make(map[installedKey]InstalledVersion)
		m.installed[nodeID] = byNode
	}
	byNode[installedKey{providerID: ver.ProviderID, version: ver.Version}] = ver
	return nil
}

func (m *MemoryStore) DeleteInstalled(_ context.Context, nodeID string, providerID ProviderID, version string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if byNode := m.installed[nodeID]; byNode != nil {
		delete(byNode, installedKey{providerID: providerID, version: version})
	}
	return nil
}

func (m *MemoryStore) ListMatrixOverrides(_ context.Context) ([]DistroCompatibilityMatrix, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.overrides) == 0 {
		return nil, nil
	}
	out := make([]DistroCompatibilityMatrix, 0, len(m.overrides))
	for _, entry := range m.overrides {
		out = append(out, entry)
	}
	return out, nil
}

func (m *MemoryStore) UpsertMatrixOverride(_ context.Context, entry DistroCompatibilityMatrix) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := matrixKey{
		providerID:    entry.ProviderID,
		distroID:      entry.DistroID,
		distroVersion: entry.DistroVersion,
		arch:          entry.Arch,
	}
	m.overrides[k] = entry
	return nil
}
