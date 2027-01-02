package hosting

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/redis/go-redis/v9"
)

func startEphemeralCacheValkey(t *testing.T) *redis.Client {
	t.Helper()

	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server is required for hosting cache tests: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dir := t.TempDir()
	cmd := exec.Command(
		bin,
		"--bind", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"--maxmemory-policy", "allkeys-lru",
		"--save", "",
		"--appendonly", "no",
		"--dir", dir,
		"--loglevel", "warning",
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start valkey-server: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = client.Close() })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		err := client.Ping(ctx).Err()
		cancel()
		if err == nil {
			return client
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("valkey-server on %s did not become ready in time", addr)
	return nil
}

func TestCacheKeysFollowVersionedCPanelSchema(t *testing.T) {
	if got := AccountGateCacheKey("acct_1"); got != "cpanel:acct:v1:acct_1" {
		t.Fatalf("AccountGateCacheKey = %q", got)
	}
	if got := ResellerCacheKey("res_1"); got != "cpanel:reseller:v1:res_1" {
		t.Fatalf("ResellerCacheKey = %q", got)
	}
	if got := DomainOwnerCacheKey("Shop.Co.UK"); got != "cpanel:domain-owner:v1:shop.co.uk" {
		t.Fatalf("DomainOwnerCacheKey = %q", got)
	}
	resID := "res_1"
	if got := PackagesByOwnerCacheKey(&resID); got != "cpanel:pkgs:v1:owner:res_1" {
		t.Fatalf("PackagesByOwnerCacheKey(res) = %q", got)
	}
	if got := PackagesByOwnerCacheKey(nil); got != "cpanel:pkgs:v1:owner:__root__" {
		t.Fatalf("PackagesByOwnerCacheKey(nil) = %q", got)
	}
	if got := FeatureListsByOwnerCacheKey(&resID); got != "cpanel:features:v1:owner:res_1" {
		t.Fatalf("FeatureListsByOwnerCacheKey(res) = %q", got)
	}
}

func TestAccountGateTwoTierCacheZeroRepoCallsOnHitAndL1ColdL2WarmTagEviction(t *testing.T) {
	valkey := startEphemeralCacheValkey(t)
	ctx := context.Background()

	l1a := cache.NewTwoTierCache(valkey, cache.Options{MaxEntries: 1024, InstanceID: "replica-a"})
	l1b := cache.NewTwoTierCache(valkey, cache.Options{MaxEntries: 1024, InstanceID: "replica-b"})
	invA := cache.NewRedisInvalidator(l1a, valkey)

	cacheA := NewTwoTierHostingCache(l1a)
	cacheB := NewTwoTierHostingCache(l1b)

	resID := "res_acme"
	var loaderCalls atomic.Int32
	currentVersion := atomic.Int32{}
	currentVersion.Store(1)

	loader := func(context.Context) (EffectiveAccountGate, bool, error) {
		loaderCalls.Add(1)
		v := currentVersion.Load()
		return EffectiveAccountGate{
			AccountID:       "acct_alice",
			Username:        "alice",
			LinuxUID:        2001,
			NodeID:          "node_1",
			OwnerResellerID: &resID,
			PackageID:       "pkg_starter",
			Status:          AccountStatusActive,
			Limits: PackageLimits{
				DiskQuotaMB:      1024 * int64(v),
				BandwidthQuotaMB: 10_000,
				AllowedRuntimes:  []string{RuntimeStatic, RuntimePHP},
			},
			Features: FeatureMap{
				FeatureDomains:     true,
				FeatureSSHTerminal: v == 1,
			},
		}, true, nil
	}

	// 1. Cold load populates L1 + L2.
	gate1, found, err := cacheA.GetOrLoadAccountGate(ctx, "acct_alice", loader)
	if err != nil || !found {
		t.Fatalf("cold load failed: found=%v err=%v", found, err)
	}
	if gate1.Limits.DiskQuotaMB != 1024 || !gate1.Features[FeatureSSHTerminal] {
		t.Fatalf("unexpected gate1: %+v", gate1)
	}
	if got := loaderCalls.Load(); got != 1 {
		t.Fatalf("expected 1 loader call, got %d", got)
	}

	// 2. Repeat read on Replica A hits L1 (0 loader calls).
	gate2, found, err := cacheA.GetOrLoadAccountGate(ctx, "acct_alice", loader)
	if err != nil || !found || gate2.Limits.DiskQuotaMB != 1024 {
		t.Fatalf("L1 hit failed: found=%v err=%v gate=%+v", found, err, gate2)
	}
	if got := loaderCalls.Load(); got != 1 {
		t.Fatalf("expected 0 extra loader calls on L1 hit, got total %d", got)
	}

	// 3. Mutating returned gate map/slice MUST NOT corrupt cached L1 snapshot (zero-copy immutability).
	gate2.Features[FeatureSSHTerminal] = false
	gate2.Limits.AllowedRuntimes[0] = "tampered"
	gate2Again, _, err := cacheA.GetOrLoadAccountGate(ctx, "acct_alice", loader)
	if err != nil {
		t.Fatalf("re-read after caller mutation failed: %v", err)
	}
	if !gate2Again.Features[FeatureSSHTerminal] || gate2Again.Limits.AllowedRuntimes[0] != RuntimeStatic {
		t.Fatalf("caller mutation leaked into L1 cache: %+v", gate2Again)
	}

	// 4. Cold L1 on Replica B hits warm L2 (0 loader calls).
	gateB, found, err := cacheB.GetOrLoadAccountGate(ctx, "acct_alice", loader)
	if err != nil || !found || gateB.Limits.DiskQuotaMB != 1024 {
		t.Fatalf("L2 hit on replica B failed: found=%v err=%v gate=%+v", found, err, gateB)
	}
	if got := loaderCalls.Load(); got != 1 {
		t.Fatalf("expected 0 loader calls on L1-cold/L2-warm hit, got total %d", got)
	}

	// 5. Evict by package tag cpanel:pkg:pkg_starter while Replica B has cold L1 and warm L2.
	l1b.FlushLocal()
	currentVersion.Store(2)
	if err := invA.Evict(ctx, nil, []string{PackageTag("pkg_starter")}); err != nil {
		t.Fatalf("Evict(pkg tag) failed: %v", err)
	}
	gateAfterPkgEvict, found, err := cacheB.GetOrLoadAccountGate(ctx, "acct_alice", loader)
	if err != nil || !found {
		t.Fatalf("reload after pkg tag eviction failed: found=%v err=%v", found, err)
	}
	if gateAfterPkgEvict.Limits.DiskQuotaMB != 2048 || gateAfterPkgEvict.Features[FeatureSSHTerminal] {
		t.Fatalf("expected refreshed v2 gate after pkg tag eviction, got %+v", gateAfterPkgEvict)
	}
	if got := loaderCalls.Load(); got != 2 {
		t.Fatalf("expected loaderCalls=2 after pkg tag eviction, got %d", got)
	}

	// 6. Evict by master disabled feature tag cpanel:features:disabled on L1-cold/L2-warm replica.
	l1b.FlushLocal()
	currentVersion.Store(3)
	if err := invA.Evict(ctx, nil, []string{RootDisabledFeaturesTag}); err != nil {
		t.Fatalf("Evict(disabled features tag) failed: %v", err)
	}
	gateAfterFeatureEvict, found, err := cacheB.GetOrLoadAccountGate(ctx, "acct_alice", loader)
	if err != nil || !found {
		t.Fatalf("reload after disabled features tag eviction failed: found=%v err=%v", found, err)
	}
	if gateAfterFeatureEvict.Limits.DiskQuotaMB != 3072 {
		t.Fatalf("expected refreshed v3 gate after cpanel:features:disabled eviction, got %+v", gateAfterFeatureEvict)
	}
	if got := loaderCalls.Load(); got != 3 {
		t.Fatalf("expected loaderCalls=3 after cpanel:features:disabled eviction, got %d", got)
	}

	// 7. Verify L1-cold/L2-warm promotion preserves dynamic tags on Replica B's L1 for DeleteLocal.
	l1b.FlushLocal()
	_, found, err = cacheB.GetOrLoadAccountGate(ctx, "acct_alice", loader) // promotes from L2 -> L1
	if err != nil || !found {
		t.Fatalf("L2->L1 promotion failed: found=%v err=%v", found, err)
	}
	if got := loaderCalls.Load(); got != 3 {
		t.Fatalf("expected 0 loader calls on L2->L1 promotion, got %d", got)
	}
	l1b.DeleteLocal(nil, []string{PackageTag("pkg_starter")})
	// Evict L2 too via valkey Del to confirm L1 entry was genuinely dropped by PackageTag.
	if err := valkey.Del(ctx, AccountGateCacheKey("acct_alice")).Err(); err != nil {
		t.Fatalf("del L2: %v", err)
	}
	currentVersion.Store(4)
	gateAfterLocalTagEvict, found, err := cacheB.GetOrLoadAccountGate(ctx, "acct_alice", loader)
	if err != nil || !found || gateAfterLocalTagEvict.Limits.DiskQuotaMB != 4096 {
		t.Fatalf("expected L1 tag eviction to drop promoted entry, got found=%v err=%v gate=%+v", found, err, gateAfterLocalTagEvict)
	}
}

func TestAccountGateNegativeCachingAndSingleFlight(t *testing.T) {
	valkey := startEphemeralCacheValkey(t)
	ctx := context.Background()

	l1 := cache.NewTwoTierCache(valkey, cache.Options{MaxEntries: 1024})
	hc := NewTwoTierHostingCache(l1)

	var missLoads atomic.Int32
	missLoader := func(context.Context) (EffectiveAccountGate, bool, error) {
		missLoads.Add(1)
		return EffectiveAccountGate{}, false, nil
	}

	for i := 0; i < 5; i++ {
		_, found, err := hc.GetOrLoadAccountGate(ctx, "acct_missing", missLoader)
		if err != nil {
			t.Fatalf("negative lookup %d failed: %v", i, err)
		}
		if found {
			t.Fatalf("negative lookup %d unexpectedly found account", i)
		}
	}
	if got := missLoads.Load(); got != 1 {
		t.Fatalf("expected CachedBox negative caching to execute loader once, got %d", got)
	}

	// Verify SingleFlight coalesces 16 concurrent misses on the same missing/present account.
	var sfLoads atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	slowLoader := func(context.Context) (EffectiveAccountGate, bool, error) {
		sfLoads.Add(1)
		once.Do(func() { close(started) })
		<-release
		return EffectiveAccountGate{
			AccountID: "acct_sf",
			Username:  "sfuser",
			PackageID: "pkg_1",
			Status:    AccountStatusActive,
		}, true, nil
	}

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g, ok, err := hc.GetOrLoadAccountGate(ctx, "acct_sf", slowLoader)
			if err != nil {
				errs <- err
				return
			}
			if !ok || g.Username != "sfuser" {
				errs <- fmt.Errorf("unexpected gate: ok=%v gate=%+v", ok, g)
			}
		}()
	}

	<-started
	time.Sleep(25 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent worker error: %v", err)
	}
	if got := sfLoads.Load(); got != 1 {
		t.Fatalf("expected SingleFlight to coalesce %d concurrent misses into 1 load, got %d", workers, got)
	}
}

func TestResellerDomainOwnerAndCatalogTwoTierCaching(t *testing.T) {
	valkey := startEphemeralCacheValkey(t)
	ctx := context.Background()

	l1 := cache.NewTwoTierCache(valkey, cache.Options{MaxEntries: 1024})
	inv := cache.NewRedisInvalidator(l1, valkey)
	hc := NewTwoTierHostingCache(l1)

	// 1. Reseller cache + immutability + tag eviction.
	var resLoads atomic.Int32
	r, ok, err := hc.GetOrLoadReseller(ctx, "res_1", func(context.Context) (Reseller, bool, error) {
		resLoads.Add(1)
		return Reseller{
			ID:              "res_1",
			Username:        "acme",
			ACL:             DefaultResellerACL(),
			AllowedRuntimes: []string{RuntimeStatic, RuntimePHP},
		}, true, nil
	})
	if err != nil || !ok {
		t.Fatalf("GetOrLoadReseller failed: ok=%v err=%v", ok, err)
	}
	r.ACL[ACLAddPkgShell] = true
	r.AllowedRuntimes[0] = "tampered"

	r2, ok, err := hc.GetOrLoadReseller(ctx, "res_1", func(context.Context) (Reseller, bool, error) {
		resLoads.Add(1)
		return Reseller{}, false, nil
	})
	if err != nil || !ok || r2.ACL[ACLAddPkgShell] || r2.AllowedRuntimes[0] != RuntimeStatic {
		t.Fatalf("reseller cache hit or immutability broken: %+v", r2)
	}
	if resLoads.Load() != 1 {
		t.Fatalf("expected 1 reseller load, got %d", resLoads.Load())
	}
	if err := inv.Evict(ctx, nil, []string{ResellerTag("res_1")}); err != nil {
		t.Fatalf("evict reseller tag: %v", err)
	}
	_, _, _ = hc.GetOrLoadReseller(ctx, "res_1", func(context.Context) (Reseller, bool, error) {
		resLoads.Add(1)
		return Reseller{ID: "res_1", Username: "acme"}, true, nil
	})
	if resLoads.Load() != 2 {
		t.Fatalf("expected reload after reseller tag eviction, got %d", resLoads.Load())
	}

	// 2. Domain owner cache + negative caching + eviction.
	var domLoads atomic.Int32
	for i := 0; i < 3; i++ {
		_, found, err := hc.GetOrLoadDomainOwner(ctx, "unclaimed.com", func(context.Context) (ClaimedRootDomain, bool, error) {
			domLoads.Add(1)
			return ClaimedRootDomain{}, false, nil
		})
		if err != nil || found {
			t.Fatalf("expected cached miss for unclaimed.com, got found=%v err=%v", found, err)
		}
	}
	if domLoads.Load() != 1 {
		t.Fatalf("expected 1 load for negative-cached domain owner, got %d", domLoads.Load())
	}
	if err := inv.Evict(ctx, []string{DomainOwnerCacheKey("unclaimed.com")}, []string{DomainOwnerTag("unclaimed.com")}); err != nil {
		t.Fatalf("evict domain owner: %v", err)
	}
	claim, found, err := hc.GetOrLoadDomainOwner(ctx, "unclaimed.com", func(context.Context) (ClaimedRootDomain, bool, error) {
		domLoads.Add(1)
		return ClaimedRootDomain{ETLDPlusOne: "unclaimed.com", AccountID: "acct_1"}, true, nil
	})
	if err != nil || !found || claim.AccountID != "acct_1" {
		t.Fatalf("expected reloaded claim after eviction, got %+v found=%v err=%v", claim, found, err)
	}
}

func TestAccountGateWarmL1HitDoesNotTouchL2OrReindexUnderConcurrentL2Traffic(t *testing.T) {
	valkey := startEphemeralCacheValkey(t)
	ctx := context.Background()

	l1a := cache.NewTwoTierCache(valkey, cache.Options{MaxEntries: 1024, InstanceID: "rep-a"})
	l1b := cache.NewTwoTierCache(valkey, cache.Options{MaxEntries: 1024, InstanceID: "rep-b"})
	hcA := NewTwoTierHostingCache(l1a)
	hcB := NewTwoTierHostingCache(l1b)

	// Populate hot key on l1a + L2, and populate another key in L2 only (via l1b).
	_, ok, err := hcA.GetOrLoadAccountGate(ctx, "acct_hot", func(context.Context) (EffectiveAccountGate, bool, error) {
		return EffectiveAccountGate{AccountID: "acct_hot", Username: "hotu", PackageID: "pkg_1", Status: AccountStatusActive}, true, nil
	})
	if err != nil || !ok {
		t.Fatalf("seed acct_hot failed: ok=%v err=%v", ok, err)
	}
	_, ok, err = hcB.GetOrLoadAccountGate(ctx, "acct_other", func(context.Context) (EffectiveAccountGate, bool, error) {
		return EffectiveAccountGate{AccountID: "acct_other", Username: "otheru", PackageID: "pkg_2", Status: AccountStatusActive}, true, nil
	})
	if err != nil || !ok {
		t.Fatalf("seed acct_other failed: ok=%v err=%v", ok, err)
	}

	// Delete acct_hot from L2 so if hcA ever probed L2 on a warm L1 hit, it would miss L2.
	if err := valkey.Del(ctx, AccountGateCacheKey("acct_hot")).Err(); err != nil {
		t.Fatalf("del acct_hot from L2: %v", err)
	}

	beforeL1Hits := l1a.Stats().L1Hits
	beforeL2Hits := l1a.Stats().L2Hits

	// Concurrently read acct_hot (warm L1) while other goroutines cause L2 hits on acct_other.
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 16; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			g, found, gerr := hcA.GetOrLoadAccountGate(ctx, "acct_hot", func(context.Context) (EffectiveAccountGate, bool, error) {
				return EffectiveAccountGate{}, false, fmt.Errorf("loader must not run on warm L1 hit")
			})
			if gerr != nil || !found || g.Username != "hotu" {
				errs <- fmt.Errorf("warm L1 hit failed: found=%v err=%v gate=%+v", found, gerr, g)
			}
		}()
		go func() {
			defer wg.Done()
			l1a.DeleteLocal([]string{AccountGateCacheKey("acct_other")}, nil)
			_, _, gerr := hcA.GetOrLoadAccountGate(ctx, "acct_other", func(context.Context) (EffectiveAccountGate, bool, error) {
				return EffectiveAccountGate{}, false, fmt.Errorf("loader must not run on L2 hit")
			})
			if gerr != nil {
				errs <- gerr
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent read error: %v", err)
	}

	// Warm L1 hits on acct_hot must never have triggered reindexAccountGateLocal (which calls DeleteLocal + GetOrLoad L1).
	// Verify acct_hot is still present in L1 and was served via L1 hits.
	if l1a.Stats().L1Hits <= beforeL1Hits {
		t.Fatalf("expected L1Hits to advance above %d, got %d", beforeL1Hits, l1a.Stats().L1Hits)
	}
	if l1a.Stats().L2Hits <= beforeL2Hits {
		t.Fatalf("expected unrelated acct_other L2Hits to advance above %d, got %d", beforeL2Hits, l1a.Stats().L2Hits)
	}
	// If acct_hot had been dropped or corrupted, reading it now (with L2 deleted) would invoke loader and fail.
	if _, found, err := hcA.GetOrLoadAccountGate(ctx, "acct_hot", func(context.Context) (EffectiveAccountGate, bool, error) {
		return EffectiveAccountGate{}, false, fmt.Errorf("unexpected reload of acct_hot")
	}); err != nil || !found {
		t.Fatalf("acct_hot L1 entry unexpectedly missing after concurrent L2 traffic: found=%v err=%v", found, err)
	}
}

func TestResellerPackageCatalogInvalidatedBySharedPackagesTag(t *testing.T) {
	valkey := startEphemeralCacheValkey(t)
	ctx := context.Background()

	l1 := cache.NewTwoTierCache(valkey, cache.Options{MaxEntries: 1024})
	inv := cache.NewRedisInvalidator(l1, valkey)
	hc := NewTwoTierHostingCache(l1)

	resID := "res_cat"
	var loads atomic.Int32
	loader := func(context.Context) ([]Package, bool, error) {
		n := loads.Add(1)
		return []Package{{ID: fmt.Sprintf("pkg_v%d", n), Name: "Shared"}}, true, nil
	}

	pkgs1, ok, err := hc.GetOrLoadPackagesByOwner(ctx, &resID, loader)
	if err != nil || !ok || len(pkgs1) != 1 || pkgs1[0].ID != "pkg_v1" {
		t.Fatalf("initial catalog load failed: ok=%v err=%v pkgs=%+v", ok, err, pkgs1)
	}

	// Evict SharedPackagesTag (emitted when Root creates/updates a Root package).
	if err := inv.Evict(ctx, nil, []string{SharedPackagesTag}); err != nil {
		t.Fatalf("evict SharedPackagesTag: %v", err)
	}

	pkgs2, ok, err := hc.GetOrLoadPackagesByOwner(ctx, &resID, loader)
	if err != nil || !ok || len(pkgs2) != 1 || pkgs2[0].ID != "pkg_v2" {
		t.Fatalf("expected reseller package catalog reload after SharedPackagesTag eviction, got ok=%v err=%v pkgs=%+v", ok, err, pkgs2)
	}
	if loads.Load() != 2 {
		t.Fatalf("expected 2 catalog loads, got %d", loads.Load())
	}
}

func TestIdentityUserIDMappingsNegativeCacheAndTagEviction(t *testing.T) {
	ctx := context.Background()
	l1 := cache.NewTwoTierCache(nil, cache.Options{MaxEntries: 1024})
	hc := NewTwoTierHostingCache(l1)

	// 1. Negative miss caching for missing identity user -> 0 loader calls on 2nd lookup.
	var missLoads atomic.Int32
	for i := 0; i < 2; i++ {
		id, found, err := hc.GetOrLoadAccountIDByIdentityUser(ctx, "usr_missing", func(context.Context) (string, bool, error) {
			missLoads.Add(1)
			return "", false, nil
		})
		if err != nil || found || id != "" {
			t.Fatalf("miss lookup %d: id=%q found=%v err=%v", i, id, found, err)
		}
	}
	if missLoads.Load() != 1 {
		t.Fatalf("expected 1 loader call with negative caching, got %d", missLoads.Load())
	}

	// 2. Positive hit cached + evicted dynamically by AccountTag(accountID).
	var acctLoads atomic.Int32
	acctLoader := func(context.Context) (string, bool, error) {
		n := acctLoads.Add(1)
		return fmt.Sprintf("acct_%d", n), true, nil
	}
	id1, found, err := hc.GetOrLoadAccountIDByIdentityUser(ctx, "usr_alice", acctLoader)
	if err != nil || !found || id1 != "acct_1" {
		t.Fatalf("1st account ID load: id=%q found=%v err=%v", id1, found, err)
	}
	id2, found, err := hc.GetOrLoadAccountIDByIdentityUser(ctx, "usr_alice", acctLoader)
	if err != nil || !found || id2 != "acct_1" || acctLoads.Load() != 1 {
		t.Fatalf("2nd account ID load should hit L1: id=%q found=%v err=%v loads=%d", id2, found, err, acctLoads.Load())
	}
	l1.DeleteLocal(nil, []string{AccountTag("acct_1")})
	id3, found, err := hc.GetOrLoadAccountIDByIdentityUser(ctx, "usr_alice", acctLoader)
	if err != nil || !found || id3 != "acct_2" || acctLoads.Load() != 2 {
		t.Fatalf("after AccountTag eviction expected reload: id=%q found=%v err=%v loads=%d", id3, found, err, acctLoads.Load())
	}

	// 3. Reseller ID mapping cached + evicted dynamically by ResellerTag(resellerID).
	var resLoads atomic.Int32
	resLoader := func(context.Context) (string, bool, error) {
		n := resLoads.Add(1)
		return fmt.Sprintf("res_%d", n), true, nil
	}
	rid1, found, err := hc.GetOrLoadResellerIDByIdentityUser(ctx, "usr_res", resLoader)
	if err != nil || !found || rid1 != "res_1" {
		t.Fatalf("1st reseller ID load: id=%q found=%v err=%v", rid1, found, err)
	}
	rid2, found, err := hc.GetOrLoadResellerIDByIdentityUser(ctx, "usr_res", resLoader)
	if err != nil || !found || rid2 != "res_1" || resLoads.Load() != 1 {
		t.Fatalf("2nd reseller ID load should hit L1: id=%q found=%v err=%v loads=%d", rid2, found, err, resLoads.Load())
	}
	l1.DeleteLocal(nil, []string{ResellerTag("res_1")})
	rid3, found, err := hc.GetOrLoadResellerIDByIdentityUser(ctx, "usr_res", resLoader)
	if err != nil || !found || rid3 != "res_2" || resLoads.Load() != 2 {
		t.Fatalf("after ResellerTag eviction expected reload: id=%q found=%v err=%v loads=%d", rid3, found, err, resLoads.Load())
	}
}

func TestL1ColdL2WarmPromotionAvoidsExtraL1MissesAndPreservesTagsForRemoveByTag(t *testing.T) {
	valkey := startEphemeralCacheValkey(t)
	ctx := context.Background()

	l1a := cache.NewTwoTierCache(valkey, cache.Options{MaxEntries: 1024, InstanceID: "rep-a"})
	l1b := cache.NewTwoTierCache(valkey, cache.Options{MaxEntries: 1024, InstanceID: "rep-b"})
	hcA := NewTwoTierHostingCache(l1a)
	hcB := NewTwoTierHostingCache(l1b)
	invB := cache.NewRedisInvalidator(l1b, valkey)

	resID := "res_promo"
	// 1. Seed AccountGate and identity-user mappings in L2 via Replica A.
	_, found, err := hcA.GetOrLoadAccountGate(ctx, "acct_promo", func(context.Context) (EffectiveAccountGate, bool, error) {
		return EffectiveAccountGate{
			AccountID:       "acct_promo",
			Username:        "promo",
			OwnerResellerID: &resID,
			PackageID:       "pkg_promo",
			Status:          AccountStatusActive,
		}, true, nil
	})
	if err != nil || !found {
		t.Fatalf("seed gate: found=%v err=%v", found, err)
	}
	_, found, err = hcA.GetOrLoadAccountIDByIdentityUser(ctx, "usr_promo", func(context.Context) (string, bool, error) {
		return "acct_promo", true, nil
	})
	if err != nil || !found {
		t.Fatalf("seed id2acct: found=%v err=%v", found, err)
	}
	_, found, err = hcA.GetOrLoadResellerIDByIdentityUser(ctx, "usr_res_promo", func(context.Context) (string, bool, error) {
		return resID, true, nil
	})
	if err != nil || !found {
		t.Fatalf("seed id2res: found=%v err=%v", found, err)
	}

	// 2. Cold L1 on Replica B probes L2 with DisableLocalCacheWrite and writes directly with full tags.
	// Verify L1Misses increments ONLY ONCE per cold key (not 3x!).
	before := l1b.Stats()
	gate, found, err := hcB.GetOrLoadAccountGate(ctx, "acct_promo", func(context.Context) (EffectiveAccountGate, bool, error) {
		return EffectiveAccountGate{}, false, fmt.Errorf("loader must not run on L2 hit")
	})
	if err != nil || !found || gate.Username != "promo" {
		t.Fatalf("L2 hit on gate failed: found=%v err=%v gate=%+v", found, err, gate)
	}
	afterGate := l1b.Stats()
	if delta := afterGate.L1Misses - before.L1Misses; delta != 1 {
		t.Fatalf("expected exactly 1 L1Miss on cold AccountGate probe, got %d (before=%+v after=%+v)", delta, before, afterGate)
	}
	if afterGate.L2Hits-before.L2Hits != 1 {
		t.Fatalf("expected 1 L2Hit on cold AccountGate probe, got %d", afterGate.L2Hits-before.L2Hits)
	}

	aid, found, err := hcB.GetOrLoadAccountIDByIdentityUser(ctx, "usr_promo", func(context.Context) (string, bool, error) {
		return "", false, fmt.Errorf("loader must not run on L2 hit")
	})
	if err != nil || !found || aid != "acct_promo" {
		t.Fatalf("L2 hit on id2acct failed: id=%q found=%v err=%v", aid, found, err)
	}
	rid, found, err := hcB.GetOrLoadResellerIDByIdentityUser(ctx, "usr_res_promo", func(context.Context) (string, bool, error) {
		return "", false, fmt.Errorf("loader must not run on L2 hit")
	})
	if err != nil || !found || rid != resID {
		t.Fatalf("L2 hit on id2res failed: id=%q found=%v err=%v", rid, found, err)
	}
	afterIDs := l1b.Stats()
	if delta := afterIDs.L1Misses - afterGate.L1Misses; delta != 2 {
		t.Fatalf("expected exactly 2 L1Misses for 2 cold ID mapping probes, got %d", delta)
	}

	// 3. Evict by tags (PackageTag, AccountTag, ResellerTag) -> MUST drop all promoted L1+L2 entries cleanly.
	if err := invB.Evict(ctx, nil, []string{PackageTag("pkg_promo"), AccountTag("acct_promo"), ResellerTag(resID)}); err != nil {
		t.Fatalf("invB.Evict: %v", err)
	}
	if _, hit := cache.TryGetLocal[EffectiveAccountGate](l1b, AccountGateCacheKey("acct_promo")); hit {
		t.Fatal("promoted AccountGate L1 entry survived tag eviction")
	}
	if _, hit := cache.TryGetLocal[string](l1b, AccountIDByIdentityUserCacheKey("usr_promo")); hit {
		t.Fatal("promoted AccountIDByIdentityUser L1 entry survived AccountTag eviction")
	}
	if _, hit := cache.TryGetLocal[string](l1b, ResellerIDByIdentityUserCacheKey("usr_res_promo")); hit {
		t.Fatal("promoted ResellerIDByIdentityUser L1 entry survived ResellerTag eviction")
	}
}
