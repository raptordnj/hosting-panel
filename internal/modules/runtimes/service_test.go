package runtimes_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

// --- Test Doubles ---

type stubNodeClient struct {
	id     string
	osInfo runtimes.OSReleaseInfo
}

func (n *stubNodeClient) NodeID() string { return n.id }
func (n *stubNodeClient) OSInfo(context.Context) (runtimes.OSReleaseInfo, error) {
	return n.osInfo, nil
}
func (n *stubNodeClient) RunCommand(context.Context, runtimes.CommandRequest) (runtimes.CommandResult, error) {
	return runtimes.CommandResult{}, nil
}
func (n *stubNodeClient) FileExists(context.Context, string) (bool, error) {
	return true, nil
}

type stubNodeFactory struct {
	clients map[string]runtimes.NodeClient
}

func (f *stubNodeFactory) ClientForNode(_ context.Context, nodeID string) (runtimes.NodeClient, error) {
	if c, ok := f.clients[nodeID]; ok {
		return c, nil
	}
	return &stubNodeClient{id: nodeID}, nil
}

type stubAuthorizer struct {
	allow bool
	err   error
	calls int
	perms []string
}

func (a *stubAuthorizer) HasPermission(_ context.Context, _ httpkit.Principal, permission string) (bool, error) {
	a.calls++
	a.perms = append(a.perms, permission)
	if a.err != nil {
		return false, a.err
	}
	return a.allow, nil
}

type stubUsageCounter struct {
	mu           sync.Mutex
	dependentIDs []string
	err          error
	calls        int
}

func (u *stubUsageCounter) CountDependentApps(_ context.Context, _, _, _ string) ([]string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls++
	if u.err != nil {
		return nil, u.err
	}
	out := make([]string, len(u.dependentIDs))
	copy(out, u.dependentIDs)
	return out, nil
}

type stubProvider struct {
	id      runtimes.ProviderID
	distros []runtimes.DistroCompatibilityMatrix

	mu             sync.Mutex
	installCalls   int
	uninstallCalls int
	upgradeCalls   int
	installErr     error
	uninstallErr   error
	upgradeErr     error
}

func (p *stubProvider) ID() runtimes.ProviderID { return p.id }
func (p *stubProvider) SupportedDistros() []runtimes.DistroCompatibilityMatrix {
	out := make([]runtimes.DistroCompatibilityMatrix, len(p.distros))
	copy(out, p.distros)
	return out
}
func (p *stubProvider) DetectInstalledVersions(context.Context, runtimes.NodeClient) ([]runtimes.InstalledVersion, error) {
	return nil, nil
}
func (p *stubProvider) DiscoverAvailableVersions(context.Context, runtimes.VersionChannel) ([]runtimes.AvailableVersion, error) {
	return []runtimes.AvailableVersion{
		{ProviderID: p.id, Version: "22.14.0", Channel: runtimes.ChannelLTS, LTS: true},
		{ProviderID: p.id, Version: "20.18.0", Channel: runtimes.ChannelLTS, LTS: true},
	}, nil
}
func (p *stubProvider) InstallVersion(_ context.Context, _ runtimes.NodeClient, version string, _ runtimes.InstallOptions) (runtimes.InstallResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.installCalls++
	if p.installErr != nil {
		return runtimes.InstallResult{}, p.installErr
	}
	return runtimes.InstallResult{
		ProviderID:  p.id,
		Version:     version,
		BinaryPath:  fmt.Sprintf("/opt/runtimes/%s/%s/bin/%s", p.id, version, p.id),
		InstallDir:  fmt.Sprintf("/opt/runtimes/%s/%s", p.id, version),
		InstalledAt: time.Now().UTC(),
	}, nil
}
func (p *stubProvider) UninstallVersion(_ context.Context, _ runtimes.NodeClient, _ string, _ runtimes.UninstallOptions) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.uninstallCalls++
	return p.uninstallErr
}
func (p *stubProvider) UpgradeVersion(_ context.Context, _ runtimes.NodeClient, fromVersion, toVersion string, _ runtimes.UpgradeOptions) (runtimes.UpgradeResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.upgradeCalls++
	if p.upgradeErr != nil {
		return runtimes.UpgradeResult{}, p.upgradeErr
	}
	return runtimes.UpgradeResult{
		ProviderID:  p.id,
		FromVersion: fromVersion,
		ToVersion:   toVersion,
		BinaryPath:  fmt.Sprintf("/opt/runtimes/%s/%s/bin/%s", p.id, toVersion, p.id),
		UpgradedAt:  time.Now().UTC(),
	}, nil
}
func (p *stubProvider) ReportCompatibility(osInfo runtimes.OSReleaseInfo) runtimes.CompatibilityReport {
	return runtimes.CompatibilityReport{
		ProviderID: p.id,
		OS:         osInfo,
		Supported:  true,
		Support:    runtimes.SupportTier1,
	}
}
func (p *stubProvider) ValidateRequirements(context.Context, runtimes.AppSpec, runtimes.HostState) (runtimes.ValidationReport, error) {
	return runtimes.ValidationReport{Valid: true}, nil
}
func (p *stubProvider) ConfigureEnvironment(context.Context, runtimes.AppContext) (runtimes.EnvConfigResult, error) {
	return runtimes.EnvConfigResult{}, nil
}
func (p *stubProvider) BuildApplication(context.Context, runtimes.AppContext, string, runtimes.LogSink) (runtimes.BuildArtifact, error) {
	return runtimes.BuildArtifact{}, nil
}
func (p *stubProvider) ProvisionService(context.Context, runtimes.AppContext, runtimes.ReleaseContext) (runtimes.ServiceUnitSpec, error) {
	return runtimes.ServiceUnitSpec{}, nil
}
func (p *stubProvider) GenerateNginxConfig(context.Context, runtimes.AppContext, runtimes.UpstreamTarget) (runtimes.NginxSiteSpec, error) {
	return runtimes.NginxSiteSpec{}, nil
}
func (p *stubProvider) GetHealthProbeDefaults(runtimes.AppContext) runtimes.HealthProbeConfig {
	return runtimes.HealthProbeConfig{
		Type:               runtimes.ProbeHTTP,
		Path:               "/healthz",
		ExpectedStatusCode: 200,
		Interval:           10 * time.Second,
		Timeout:            3 * time.Second,
		FailureThreshold:   3,
	}
}
func (p *stubProvider) ManageLifecycle(context.Context, runtimes.AppContext, runtimes.LifecycleAction) error {
	return nil
}
func (p *stubProvider) GetRuntimeMetrics(context.Context, runtimes.AppContext) (runtimes.RuntimeMetrics, error) {
	return runtimes.RuntimeMetrics{ProviderID: p.id}, nil
}
func (p *stubProvider) PrepareRollback(context.Context, runtimes.AppContext, runtimes.ReleaseContext) error {
	return nil
}

// spyTwoTierCache simulates L1 + L2 tiers with strict hop tracking and negative caching.
type cachedEntry struct {
	val       any
	found     bool
	expiresAt time.Time
	tags      []string
}

type spyTwoTierCache struct {
	mu       sync.Mutex
	l1       map[string]cachedEntry
	l2       map[string]cachedEntry
	l1Hits   atomic.Int64
	l2Reads  atomic.Int64
	l2Writes atomic.Int64
	lastOpts map[string]runtimes.CacheEntryOptions
	evicted  []string
}

func newSpyTwoTierCache() *spyTwoTierCache {
	return &spyTwoTierCache{
		l1:       make(map[string]cachedEntry),
		l2:       make(map[string]cachedEntry),
		lastOpts: make(map[string]runtimes.CacheEntryOptions),
	}
}

func (c *spyTwoTierCache) GetOrLoad(ctx context.Context, key string, opts runtimes.CacheEntryOptions, loader func(ctx context.Context) (any, bool, error)) (any, bool, error) {
	c.mu.Lock()
	c.lastOpts[key] = opts
	now := time.Now()
	if ent, ok := c.l1[key]; ok && now.Before(ent.expiresAt) {
		c.l1Hits.Add(1)
		c.mu.Unlock()
		return ent.val, ent.found, nil
	}
	if !opts.DisableL2 {
		c.l2Reads.Add(1)
		if ent, ok := c.l2[key]; ok && now.Before(ent.expiresAt) {
			ttl := opts.L1TTL
			if !ent.found && opts.MissTTL > 0 {
				ttl = opts.MissTTL
			}
			c.l1[key] = cachedEntry{val: ent.val, found: ent.found, expiresAt: now.Add(ttl), tags: opts.Tags}
			c.mu.Unlock()
			return ent.val, ent.found, nil
		}
	}
	c.mu.Unlock()

	val, found, err := loader(ctx)
	if err != nil {
		return nil, false, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	l1TTL := opts.L1TTL
	l2TTL := opts.L2TTL
	if !found && opts.MissTTL > 0 {
		l1TTL = opts.MissTTL
		l2TTL = opts.MissTTL
	}
	c.l1[key] = cachedEntry{val: val, found: found, expiresAt: time.Now().Add(l1TTL), tags: opts.Tags}
	if !opts.DisableL2 {
		c.l2Writes.Add(1)
		c.l2[key] = cachedEntry{val: val, found: found, expiresAt: time.Now().Add(l2TTL), tags: opts.Tags}
	}
	return val, found, nil
}

func (c *spyTwoTierCache) Evict(keys []string, tags []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range keys {
		delete(c.l1, k)
		delete(c.l2, k)
		c.evicted = append(c.evicted, k)
	}
	if len(tags) > 0 {
		tagSet := make(map[string]struct{}, len(tags))
		for _, t := range tags {
			tagSet[t] = struct{}{}
		}
		for k, ent := range c.l1 {
			for _, et := range ent.tags {
				if _, ok := tagSet[et]; ok {
					delete(c.l1, k)
					break
				}
			}
		}
		for k, ent := range c.l2 {
			for _, et := range ent.tags {
				if _, ok := tagSet[et]; ok {
					delete(c.l2, k)
					break
				}
			}
		}
	}
}

type spyTxContext struct {
	keys []string
	tags []string
}

func (t *spyTxContext) DeferEvict(keys []string, tags []string) {
	t.keys = append(t.keys, keys...)
	t.tags = append(t.tags, tags...)
}

type spyTxRunner struct {
	cache            *spyTwoTierCache
	failCommit       bool
	evictedOnCommit  bool
	committedKeys    []string
	committedTags    []string
	evictedMidTx     bool
}

func (r *spyTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx runtimes.TxContext) error) error {
	tx := &spyTxContext{}
	beforeEvictions := len(r.cache.evicted)
	if err := fn(ctx, tx); err != nil {
		return err
	}
	if len(r.cache.evicted) != beforeEvictions {
		r.evictedMidTx = true
	}
	if r.failCommit {
		return errors.New("simulated commit failure")
	}
	r.evictedOnCommit = true
	r.committedKeys = append(r.committedKeys, tx.keys...)
	r.committedTags = append(r.committedTags, tx.tags...)
	r.cache.Evict(tx.keys, tx.tags)
	return nil
}

// --- Tests ---

func TestRegistryRejectsDuplicatesEmptyAndIsThreadSafe(t *testing.T) {
	reg := runtimes.NewRegistry()

	if err := reg.Register(nil); !errors.Is(err, runtimes.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for nil provider, got %v", err)
	}

	emptyID := &stubProvider{id: ""}
	if err := reg.Register(emptyID); !errors.Is(err, runtimes.ErrInvalidProviderID) {
		t.Fatalf("expected ErrInvalidProviderID for empty ID, got %v", err)
	}

	unknownID := &stubProvider{id: "ruby"}
	if err := reg.Register(unknownID); !errors.Is(err, runtimes.ErrInvalidProviderID) {
		t.Fatalf("expected ErrInvalidProviderID for unknown ID, got %v", err)
	}

	nodeProv := &stubProvider{id: runtimes.ProviderNodeJS}
	if err := reg.Register(nodeProv); err != nil {
		t.Fatalf("Register nodejs failed: %v", err)
	}
	if err := reg.Register(&stubProvider{id: runtimes.ProviderNodeJS}); !errors.Is(err, runtimes.ErrDuplicateProvider) {
		t.Fatalf("expected ErrDuplicateProvider on duplicate register, got %v", err)
	}

	got, err := reg.Get(runtimes.ProviderNodeJS)
	if err != nil || got.ID() != runtimes.ProviderNodeJS {
		t.Fatalf("Get(nodejs) = (%v, %v), want nodejs", got, err)
	}

	if _, err := reg.Get(runtimes.ProviderPHP); !errors.Is(err, runtimes.ErrProviderNotFound) {
		t.Fatalf("expected ErrProviderNotFound for unregistered php, got %v", err)
	}

	// Concurrent Register / Get / All under -race.
	ids := []runtimes.ProviderID{
		runtimes.ProviderPHP,
		runtimes.ProviderPython,
		runtimes.ProviderGo,
		runtimes.ProviderDotNet,
		runtimes.ProviderStatic,
		runtimes.ProviderProxy,
	}
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(2)
		go func(pid runtimes.ProviderID) {
			defer wg.Done()
			_ = reg.Register(&stubProvider{id: pid})
		}(id)
		go func(pid runtimes.ProviderID) {
			defer wg.Done()
			_, _ = reg.Get(pid)
			_ = reg.All()
		}(id)
	}
	wg.Wait()

	all := reg.All()
	if len(all) != 7 {
		t.Fatalf("expected 7 registered providers, got %d", len(all))
	}
	for i := 1; i < len(all); i++ {
		if all[i-1].ID() >= all[i].ID() {
			t.Fatalf("expected All() to be strictly sorted by ProviderID, got %v before %v", all[i-1].ID(), all[i].ID())
		}
	}
}

func TestCompatibilityMatrixUsesL1OnlyZeroL2Hops(t *testing.T) {
	reg := runtimes.NewRegistry()
	if err := reg.Register(&stubProvider{
		id: runtimes.ProviderGo,
		distros: []runtimes.DistroCompatibilityMatrix{
			{ProviderID: runtimes.ProviderGo, DistroID: "ubuntu", DistroVersion: "24.04", Arch: "amd64", Support: runtimes.SupportTier1, MinVersion: "1.22.0"},
			{ProviderID: runtimes.ProviderGo, DistroID: "debian", DistroVersion: "12", Arch: "amd64", Support: runtimes.SupportTier1, MinVersion: "1.22.0"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	cache := newSpyTwoTierCache()
	store := runtimes.NewMemoryStore()
	tx := &spyTxRunner{cache: cache}
	svc := runtimes.NewService(runtimes.ServiceConfig{
		Registry:     reg,
		Store:        store,
		Cache:        cache,
		Tx:           tx,
		Authorizer:   &stubAuthorizer{allow: true},
		UsageCounter: &stubUsageCounter{},
		NodeFactory:  &stubNodeFactory{},
	})

	ctx := context.Background()
	snap1, err := svc.GetCompatibilityMatrix(ctx)
	if err != nil {
		t.Fatalf("GetCompatibilityMatrix first call: %v", err)
	}
	if snap1.Len() != 2 {
		t.Fatalf("expected 2 matrix entries, got %d", snap1.Len())
	}

	// Second call must hit L1 and return the exact same immutable pointer (zero-copy).
	snap2, err := svc.GetCompatibilityMatrix(ctx)
	if err != nil {
		t.Fatalf("GetCompatibilityMatrix second call: %v", err)
	}
	if snap1 != snap2 {
		t.Fatalf("expected zero-copy identical L1 pointer on steady-state hit")
	}

	// Verify L1-only options and strictly 0 L2 reads/writes.
	if got := cache.l2Reads.Load(); got != 0 {
		t.Fatalf("expected 0 L2 reads for matrix, got %d", got)
	}
	if got := cache.l2Writes.Load(); got != 0 {
		t.Fatalf("expected 0 L2 writes for matrix, got %d", got)
	}
	if got := cache.l1Hits.Load(); got != 1 {
		t.Fatalf("expected 1 L1 hit on second matrix call, got %d", got)
	}

	opts := cache.lastOpts[runtimes.MatrixCacheKey]
	if !opts.DisableL2 {
		t.Fatalf("expected DisableL2=true for %s", runtimes.MatrixCacheKey)
	}
	if opts.L1TTL != 5*time.Minute {
		t.Fatalf("expected L1TTL=5m, got %v", opts.L1TTL)
	}
	if opts.MissTTL != 30*time.Second {
		t.Fatalf("expected MissTTL=30s, got %v", opts.MissTTL)
	}

	// Verify caller mutating Entries() slice does not mutate cached snapshot.
	entries := snap1.Entries()
	entries[0].DistroID = "corrupted"
	if snap2.At(0).DistroID == "corrupted" {
		t.Fatalf("cached matrix snapshot was mutated through Entries() slice")
	}
}

func TestListInstalledVersionsCachesL1AndL2WithCorrectTTLs(t *testing.T) {
	reg := runtimes.NewRegistry()
	store := runtimes.NewMemoryStore()
	if err := store.UpsertInstalled(context.Background(), "node-1", runtimes.InstalledVersion{
		ProviderID: runtimes.ProviderNodeJS,
		Version:    "22.14.0",
		BinaryPath: "/opt/runtimes/node/22.14.0/bin/node",
	}); err != nil {
		t.Fatal(err)
	}

	cache := newSpyTwoTierCache()
	svc := runtimes.NewService(runtimes.ServiceConfig{
		Registry:     reg,
		Store:        store,
		Cache:        cache,
		Tx:           &spyTxRunner{cache: cache},
		Authorizer:   &stubAuthorizer{allow: true},
		UsageCounter: &stubUsageCounter{},
		NodeFactory:  &stubNodeFactory{},
	})

	ctx := context.Background()
	snap1, err := svc.ListInstalledVersions(ctx, "node-1")
	if err != nil {
		t.Fatalf("ListInstalledVersions first call: %v", err)
	}
	if snap1.Len() != 1 || snap1.At(0).Version != "22.14.0" {
		t.Fatalf("unexpected installed snapshot: %+v", snap1.Versions())
	}

	snap2, err := svc.ListInstalledVersions(ctx, "node-1")
	if err != nil {
		t.Fatalf("ListInstalledVersions second call: %v", err)
	}
	if snap1 != snap2 {
		t.Fatalf("expected zero-copy identical pointer on L1 hit")
	}

	key := runtimes.InstalledCacheKey("node-1")
	if key != "runtimes:installed:v1:node:node-1" {
		t.Fatalf("unexpected cache key: %s", key)
	}
	opts := cache.lastOpts[key]
	if opts.DisableL2 {
		t.Fatalf("expected DisableL2=false for installed versions")
	}
	if opts.L1TTL != 30*time.Second || opts.L2TTL != 10*time.Minute || opts.MissTTL != 30*time.Second {
		t.Fatalf("unexpected TTLs: L1=%v L2=%v Miss=%v", opts.L1TTL, opts.L2TTL, opts.MissTTL)
	}
	if cache.l2Writes.Load() != 1 {
		t.Fatalf("expected 1 L2 write on initial load, got %d", cache.l2Writes.Load())
	}
}

func TestUninstallVersionBlocksWhenActiveOrPausedAppDependsOnIt(t *testing.T) {
	reg := runtimes.NewRegistry()
	prov := &stubProvider{id: runtimes.ProviderNodeJS}
	if err := reg.Register(prov); err != nil {
		t.Fatal(err)
	}

	store := runtimes.NewMemoryStore()
	_ = store.UpsertInstalled(context.Background(), "node-1", runtimes.InstalledVersion{
		ProviderID: runtimes.ProviderNodeJS,
		Version:    "22.14.0",
		BinaryPath: "/opt/runtimes/node/22.14.0/bin/node",
	})

	cache := newSpyTwoTierCache()
	tx := &spyTxRunner{cache: cache}
	counter := &stubUsageCounter{dependentIDs: []string{"app_beta", "app_alpha"}}
	authz := &stubAuthorizer{allow: true}

	svc := runtimes.NewService(runtimes.ServiceConfig{
		Registry:     reg,
		Store:        store,
		Cache:        cache,
		Tx:           tx,
		Authorizer:   authz,
		UsageCounter: counter,
		NodeFactory:  &stubNodeFactory{},
	})

	principal := httpkit.Principal{UserID: "u-admin", Email: "admin@example.com"}

	// Prime cache first.
	if _, err := svc.ListInstalledVersions(context.Background(), "node-1"); err != nil {
		t.Fatal(err)
	}

	// Attempt uninstall with Force: false -> must fail with ErrRuntimeInUse naming blocking apps.
	err := svc.UninstallVersion(context.Background(), principal, "node-1", runtimes.ProviderNodeJS, "22.14.0", runtimes.UninstallOptions{Force: false})
	if !errors.Is(err, runtimes.ErrRuntimeInUse) {
		t.Fatalf("expected ErrRuntimeInUse, got %v", err)
	}
	if !strings.Contains(err.Error(), "app_alpha") || !strings.Contains(err.Error(), "app_beta") {
		t.Fatalf("expected error message to name blocking apps, got: %v", err)
	}
	var inUseErr *runtimes.RuntimeInUseError
	if !errors.As(err, &inUseErr) || len(inUseErr.BlockingAppIDs) != 2 {
		t.Fatalf("expected structured RuntimeInUseError with 2 app IDs, got %#v", err)
	}
	if prov.uninstallCalls != 0 {
		t.Fatalf("provider.UninstallVersion must NOT be invoked when runtime is in use, called %d times", prov.uninstallCalls)
	}
	if len(cache.evicted) != 0 {
		t.Fatalf("cache must NOT be evicted when uninstall is blocked, evicted=%v", cache.evicted)
	}

	// Clear dependent apps -> uninstall succeeds and schedules post-commit eviction.
	counter.dependentIDs = nil
	if err := svc.UninstallVersion(context.Background(), principal, "node-1", runtimes.ProviderNodeJS, "22.14.0", runtimes.UninstallOptions{Force: false}); err != nil {
		t.Fatalf("UninstallVersion when unused failed: %v", err)
	}
	if prov.uninstallCalls != 1 {
		t.Fatalf("expected provider.UninstallVersion called once, got %d", prov.uninstallCalls)
	}
	if tx.evictedMidTx {
		t.Fatalf("cache was evicted before transaction commit")
	}
	expectedKey := runtimes.InstalledCacheKey("node-1")
	if len(tx.committedKeys) != 1 || tx.committedKeys[0] != expectedKey {
		t.Fatalf("expected post-commit eviction of %s, got %v", expectedKey, tx.committedKeys)
	}

	// Subsequent ListInstalledVersions reloads from store and reflects removal.
	snap, err := svc.ListInstalledVersions(context.Background(), "node-1")
	if err != nil {
		t.Fatalf("ListInstalledVersions after uninstall: %v", err)
	}
	if snap.Len() != 0 {
		t.Fatalf("expected 0 installed versions after uninstall, got %d", snap.Len())
	}
}

func TestUninstallVersionForceBypassesUsageCounter(t *testing.T) {
	reg := runtimes.NewRegistry()
	prov := &stubProvider{id: runtimes.ProviderPython}
	_ = reg.Register(prov)

	store := runtimes.NewMemoryStore()
	_ = store.UpsertInstalled(context.Background(), "node-1", runtimes.InstalledVersion{
		ProviderID: runtimes.ProviderPython,
		Version:    "3.12.7",
	})
	cache := newSpyTwoTierCache()
	tx := &spyTxRunner{cache: cache}
	counter := &stubUsageCounter{dependentIDs: []string{"app_1"}}

	svc := runtimes.NewService(runtimes.ServiceConfig{
		Registry:     reg,
		Store:        store,
		Cache:        cache,
		Tx:           tx,
		Authorizer:   &stubAuthorizer{allow: true},
		UsageCounter: counter,
		NodeFactory:  &stubNodeFactory{},
	})

	err := svc.UninstallVersion(context.Background(), httpkit.Principal{UserID: "u-admin"}, "node-1", runtimes.ProviderPython, "3.12.7", runtimes.UninstallOptions{Force: true})
	if err != nil {
		t.Fatalf("Force uninstall failed: %v", err)
	}
	if counter.calls != 0 {
		t.Fatalf("expected Force=true to bypass usage counter, got %d calls", counter.calls)
	}
	if prov.uninstallCalls != 1 {
		t.Fatalf("expected provider.UninstallVersion called once, got %d", prov.uninstallCalls)
	}
}

func TestMutationsEnforceRuntimesManagePermissionAndRollbackDoesNotEvict(t *testing.T) {
	reg := runtimes.NewRegistry()
	prov := &stubProvider{id: runtimes.ProviderGo}
	_ = reg.Register(prov)

	cache := newSpyTwoTierCache()
	tx := &spyTxRunner{cache: cache}
	authz := &stubAuthorizer{allow: false}

	svc := runtimes.NewService(runtimes.ServiceConfig{
		Registry:     reg,
		Store:        runtimes.NewMemoryStore(),
		Cache:        cache,
		Tx:           tx,
		Authorizer:   authz,
		UsageCounter: &stubUsageCounter{},
		NodeFactory:  &stubNodeFactory{},
	})

	principal := httpkit.Principal{UserID: "u-viewer"}

	if _, err := svc.InstallVersion(context.Background(), principal, "node-1", runtimes.ProviderGo, "1.24.1", runtimes.InstallOptions{}); !errors.Is(err, runtimes.ErrForbidden) {
		t.Fatalf("InstallVersion without runtimes:manage expected ErrForbidden, got %v", err)
	}
	if _, err := svc.UpgradeVersion(context.Background(), principal, "node-1", runtimes.ProviderGo, "1.23.5", "1.24.1", runtimes.UpgradeOptions{}); !errors.Is(err, runtimes.ErrForbidden) {
		t.Fatalf("UpgradeVersion without runtimes:manage expected ErrForbidden, got %v", err)
	}
	if err := svc.UninstallVersion(context.Background(), principal, "node-1", runtimes.ProviderGo, "1.24.1", runtimes.UninstallOptions{}); !errors.Is(err, runtimes.ErrForbidden) {
		t.Fatalf("UninstallVersion without runtimes:manage expected ErrForbidden, got %v", err)
	}
	for _, perm := range authz.perms {
		if perm != runtimes.PermissionRuntimesManage {
			t.Fatalf("expected permission check %q, got %q", runtimes.PermissionRuntimesManage, perm)
		}
	}

	// Simulate commit failure -> deferred eviction must NOT happen.
	authz.allow = true
	tx.failCommit = true
	_, err := svc.InstallVersion(context.Background(), principal, "node-1", runtimes.ProviderGo, "1.24.1", runtimes.InstallOptions{})
	if err == nil {
		t.Fatalf("expected commit failure error")
	}
	if len(cache.evicted) != 0 {
		t.Fatalf("expected 0 cache evictions on rolled-back tx, got %v", cache.evicted)
	}
}

type countingStore struct {
	*runtimes.MemoryStore
	listInstalledCalls atomic.Int64
}

func (s *countingStore) ListInstalled(ctx context.Context, nodeID string) ([]runtimes.InstalledVersion, error) {
	s.listInstalledCalls.Add(1)
	return s.MemoryStore.ListInstalled(ctx, nodeID)
}

func TestNegativeCachingInstallUpgradeAndMatrixOverrideEviction(t *testing.T) {
	reg := runtimes.NewRegistry()
	prov := &stubProvider{
		id: runtimes.ProviderPHP,
		distros: []runtimes.DistroCompatibilityMatrix{
			{ProviderID: runtimes.ProviderPHP, DistroID: "ubuntu", DistroVersion: "24.04", Arch: "amd64", Support: runtimes.SupportTier1, MinVersion: "8.2.0"},
		},
	}
	if err := reg.Register(prov); err != nil {
		t.Fatal(err)
	}

	store := &countingStore{MemoryStore: runtimes.NewMemoryStore()}
	cache := newSpyTwoTierCache()
	tx := &spyTxRunner{cache: cache}
	svc := runtimes.NewService(runtimes.ServiceConfig{
		Registry:     reg,
		Store:        store,
		Cache:        cache,
		Tx:           tx,
		Authorizer:   &stubAuthorizer{allow: true},
		UsageCounter: &stubUsageCounter{},
		NodeFactory:  &stubNodeFactory{},
	})

	ctx := context.Background()
	admin := httpkit.Principal{UserID: "u-admin"}

	// Empty node triggers negative caching (MissTTL = 30s) -> 0 store queries on second read.
	empty1, err := svc.ListInstalledVersions(ctx, "node-empty")
	if err != nil || empty1.Len() != 0 {
		t.Fatalf("ListInstalledVersions(node-empty) = (%v, %v), want empty", empty1, err)
	}
	empty2, err := svc.ListInstalledVersions(ctx, "node-empty")
	if err != nil || empty2.Len() != 0 {
		t.Fatalf("ListInstalledVersions(node-empty) second call = (%v, %v), want empty", empty2, err)
	}
	if got := store.listInstalledCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 store read on negative-cached miss, got %d", got)
	}

	// Install persists and evicts node-empty cache post-commit.
	if _, err := svc.InstallVersion(ctx, admin, "node-empty", runtimes.ProviderPHP, "8.3.12", runtimes.InstallOptions{SetDefault: true}); err != nil {
		t.Fatalf("InstallVersion failed: %v", err)
	}
	afterInstall, err := svc.ListInstalledVersions(ctx, "node-empty")
	if err != nil || afterInstall.Len() != 1 || afterInstall.At(0).Version != "8.3.12" {
		t.Fatalf("unexpected versions after install: %+v, err=%v", afterInstall.Versions(), err)
	}

	// Upgrade with KeepPrevious=false replaces 8.3.12 with 8.4.2 and evicts cache post-commit.
	if _, err := svc.UpgradeVersion(ctx, admin, "node-empty", runtimes.ProviderPHP, "8.3.12", "8.4.2", runtimes.UpgradeOptions{KeepPrevious: false}); err != nil {
		t.Fatalf("UpgradeVersion failed: %v", err)
	}
	afterUpgrade, err := svc.ListInstalledVersions(ctx, "node-empty")
	if err != nil || afterUpgrade.Len() != 1 || afterUpgrade.At(0).Version != "8.4.2" {
		t.Fatalf("unexpected versions after upgrade: %+v, err=%v", afterUpgrade.Versions(), err)
	}

	// Matrix override evicts L1-only runtimes:catalog:v1:matrix post-commit.
	if _, err := svc.GetCompatibilityMatrix(ctx); err != nil {
		t.Fatal(err)
	}
	if err := svc.UpdateMatrixOverride(ctx, admin, runtimes.DistroCompatibilityMatrix{
		ProviderID:    runtimes.ProviderPHP,
		DistroID:      "rocky",
		DistroVersion: "9",
		Arch:          "amd64",
		Support:       runtimes.SupportTier1,
		MinVersion:    "8.2.0",
	}); err != nil {
		t.Fatalf("UpdateMatrixOverride failed: %v", err)
	}
	matrixAfter, err := svc.GetCompatibilityMatrix(ctx)
	if err != nil || matrixAfter.Len() != 2 {
		t.Fatalf("expected 2 matrix entries after override, got %d (err=%v)", matrixAfter.Len(), err)
	}

	// Reject path traversal & injection in nodeID and version.
	for _, badNode := range []string{"", "../etc", "node;id", "node\nid"} {
		if _, err := svc.ListInstalledVersions(ctx, badNode); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for nodeID %q, got %v", badNode, err)
		}
	}
	for _, badVer := range []string{"", "../1.0", "1.0;rm", "1.0\n2.0"} {
		if _, err := svc.InstallVersion(ctx, admin, "node-1", runtimes.ProviderPHP, badVer, runtimes.InstallOptions{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for version %q, got %v", badVer, err)
		}
	}
}
