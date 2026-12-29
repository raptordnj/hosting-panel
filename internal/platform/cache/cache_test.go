package cache_test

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

type sampleSnapshot struct {
	ID   string `json:"id"`
	Role string `json:"role"`
}

func startEphemeralCacheValkey(t *testing.T) (*redis.Client, string) {
	t.Helper()

	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server is required for cache tests: %v", err)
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
			return client, addr
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("valkey-server on %s did not become ready in time", addr)
	return nil, ""
}

func TestTwoTierCacheZeroLoaderCallsOnSteadyStateHit(t *testing.T) {
	client, _ := startEphemeralCacheValkey(t)
	c := cache.NewTwoTierCache(client, cache.Options{MaxEntries: 1024})

	ctx := context.Background()
	opts := cache.EntryOptions{
		L1TTL:   30 * time.Second,
		L2TTL:   5 * time.Minute,
		MissTTL: 15 * time.Second,
		Tags:    []string{"tenancy:zone:z1"},
	}

	var loaderCalls atomic.Int32
	loader := func(context.Context) (sampleSnapshot, bool, error) {
		loaderCalls.Add(1)
		return sampleSnapshot{ID: "u1", Role: "owner"}, true, nil
	}

	box1, err := cache.GetOrLoad(ctx, c, "tenancy:grants:v1:user:u1", opts, loader)
	if err != nil {
		t.Fatalf("first GetOrLoad failed: %v", err)
	}
	if !box1.Found || box1.Value.Role != "owner" {
		t.Fatalf("unexpected box1: %+v", box1)
	}

	box2, err := cache.GetOrLoad(ctx, c, "tenancy:grants:v1:user:u1", opts, loader)
	if err != nil {
		t.Fatalf("second GetOrLoad failed: %v", err)
	}
	if !box2.Found || box2.Value != box1.Value {
		t.Fatalf("unexpected box2: %+v", box2)
	}
	if got := loaderCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 loader call (0 on steady-state hit), got %d", got)
	}

	// Simulate cold L1 on another replica sharing L2: still 0 loader calls.
	c2 := cache.NewTwoTierCache(client, cache.Options{MaxEntries: 1024})
	box3, err := cache.GetOrLoad(ctx, c2, "tenancy:grants:v1:user:u1", opts, loader)
	if err != nil {
		t.Fatalf("replica L2 hit failed: %v", err)
	}
	if !box3.Found || box3.Value != box1.Value {
		t.Fatalf("unexpected box3: %+v", box3)
	}
	if got := loaderCalls.Load(); got != 1 {
		t.Fatalf("expected 0 loader calls on L2 hit, got %d total", got)
	}
}

func TestCachedBoxNegativeCachingShortMissTTL(t *testing.T) {
	client, _ := startEphemeralCacheValkey(t)
	c := cache.NewTwoTierCache(client, cache.Options{MaxEntries: 1024})

	ctx := context.Background()
	opts := cache.EntryOptions{
		L1TTL:   30 * time.Second,
		L2TTL:   10 * time.Minute,
		MissTTL: 150 * time.Millisecond,
	}

	var loaderCalls atomic.Int32
	loader := func(context.Context) (sampleSnapshot, bool, error) {
		loaderCalls.Add(1)
		return sampleSnapshot{}, false, nil
	}

	key := "apps:domain:v1:missing.example.com"
	box1, err := cache.GetOrLoad(ctx, c, key, opts, loader)
	if err != nil {
		t.Fatalf("first GetOrLoad failed: %v", err)
	}
	if box1.Found {
		t.Fatalf("expected Found=false for missing record")
	}

	// Immediate second lookup must hit negative cache (0 extra loader calls).
	box2, err := cache.GetOrLoad(ctx, c, key, opts, loader)
	if err != nil {
		t.Fatalf("second GetOrLoad failed: %v", err)
	}
	if box2.Found {
		t.Fatalf("expected Found=false from negative cache")
	}
	if got := loaderCalls.Load(); got != 1 {
		t.Fatalf("expected 1 loader call while MissTTL active, got %d", got)
	}

	// Verify L2 TTL is bounded by MissTTL, not L2TTL.
	pttl, err := client.PTTL(ctx, key).Result()
	if err != nil {
		t.Fatalf("PTTL failed: %v", err)
	}
	if pttl <= 0 || pttl > 500*time.Millisecond {
		t.Fatalf("expected L2 miss TTL near MissTTL (150ms), got %v", pttl)
	}

	// After MissTTL expires, loader must run again.
	time.Sleep(220 * time.Millisecond)
	_, err = cache.GetOrLoad(ctx, c, key, opts, loader)
	if err != nil {
		t.Fatalf("post-expiry GetOrLoad failed: %v", err)
	}
	if got := loaderCalls.Load(); got != 2 {
		t.Fatalf("expected loader to run again after MissTTL expiry (2 total), got %d", got)
	}
}

func TestSingleFlight128StripeCoalescesConcurrentMisses(t *testing.T) {
	client, _ := startEphemeralCacheValkey(t)
	c := cache.NewTwoTierCache(client, cache.Options{MaxEntries: 1024})

	ctx := context.Background()
	opts := cache.EntryOptions{
		L1TTL:   30 * time.Second,
		L2TTL:   5 * time.Minute,
		MissTTL: 15 * time.Second,
	}

	const goroutines = 50
	var loaderCalls atomic.Int32
	start := make(chan struct{})
	results := make([]cache.CachedBox[sampleSnapshot], goroutines)
	errs := make([]error, goroutines)

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := range goroutines {
		go func(idx int) {
			defer wg.Done()
			<-start
			box, err := cache.GetOrLoad(ctx, c, "apps:spec:v1:app-hot", opts, func(context.Context) (sampleSnapshot, bool, error) {
				loaderCalls.Add(1)
				time.Sleep(40 * time.Millisecond)
				return sampleSnapshot{ID: "app-hot", Role: "active"}, true, nil
			})
			results[idx] = box
			errs[idx] = err
		}(i)
	}
	close(start)
	wg.Wait()

	if got := loaderCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 loader call across %d concurrent goroutines, got %d", goroutines, got)
	}
	for i := range goroutines {
		if errs[i] != nil {
			t.Fatalf("goroutine %d failed: %v", i, errs[i])
		}
		if !results[i].Found || results[i].Value.ID != "app-hot" {
			t.Fatalf("goroutine %d got unexpected result: %+v", i, results[i])
		}
	}
}

func TestL1OnlyCatalogSkipsL2Completely(t *testing.T) {
	client, _ := startEphemeralCacheValkey(t)
	c := cache.NewTwoTierCache(client, cache.Options{MaxEntries: 1024})

	ctx := context.Background()
	key := "runtimes:catalog:v1:matrix"
	opts := cache.EntryOptions{
		L1TTL:     5 * time.Minute,
		L2TTL:     1 * time.Hour,
		MissTTL:   30 * time.Second,
		DisableL2: true,
		Tags:      []string{"runtimes:catalog"},
	}

	var loaderCalls atomic.Int32
	loader := func(context.Context) (sampleSnapshot, bool, error) {
		loaderCalls.Add(1)
		return sampleSnapshot{ID: "matrix", Role: "verified"}, true, nil
	}

	box1, err := cache.GetOrLoad(ctx, c, key, opts, loader)
	if err != nil || !box1.Found {
		t.Fatalf("first L1-only GetOrLoad failed: box=%+v err=%v", box1, err)
	}
	box2, err := cache.GetOrLoad(ctx, c, key, opts, loader)
	if err != nil || !box2.Found {
		t.Fatalf("second L1-only GetOrLoad failed: box=%+v err=%v", box2, err)
	}
	if got := loaderCalls.Load(); got != 1 {
		t.Fatalf("expected 1 loader call for L1-only catalog, got %d", got)
	}

	// Assert 0 keys written to Valkey L2.
	dbSize, err := client.DBSize(ctx).Result()
	if err != nil {
		t.Fatalf("DBSize failed: %v", err)
	}
	if dbSize != 0 {
		t.Fatalf("expected 0 L2 keys in DisableL2 mode, got %d", dbSize)
	}

	// Evicting via Pub/Sub invalidator still clears local L1.
	inv := cache.NewRedisInvalidator(c, client)
	if err := inv.Evict(ctx, nil, []string{"runtimes:catalog"}); err != nil {
		t.Fatalf("Evict failed: %v", err)
	}
	if _, hit, err := cache.ProbeOnly[sampleSnapshot](ctx, c, key, opts); err != nil || hit {
		t.Fatalf("expected L1 miss after tag eviction, hit=%v err=%v", hit, err)
	}
}

func TestPubSubL1SyncDropsSiblingReplicaAndIgnoresSelfEcho(t *testing.T) {
	clientA, addr := startEphemeralCacheValkey(t)
	clientB := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = clientB.Close() })

	cacheA := cache.NewTwoTierCache(clientA, cache.Options{MaxEntries: 1024})
	cacheB := cache.NewTwoTierCache(clientB, cache.Options{MaxEntries: 1024})
	if cacheA.InstanceID() == "" || cacheB.InstanceID() == "" || cacheA.InstanceID() == cacheB.InstanceID() {
		t.Fatalf("expected distinct non-empty instance IDs, got A=%q B=%q", cacheA.InstanceID(), cacheB.InstanceID())
	}

	invA := cache.NewRedisInvalidator(cacheA, clientA)
	invB := cache.NewRedisInvalidator(cacheB, clientB)

	subCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	if err := invA.StartSubscriber(subCtx); err != nil {
		t.Fatalf("StartSubscriber A failed: %v", err)
	}
	if err := invB.StartSubscriber(subCtx); err != nil {
		t.Fatalf("StartSubscriber B failed: %v", err)
	}

	ctx := context.Background()
	key := "tenancy:grants:v1:user:u42"
	tag := "tenancy:zone:z42"
	opts := cache.EntryOptions{
		L1TTL:   30 * time.Second,
		L2TTL:   10 * time.Minute,
		MissTTL: 30 * time.Second,
		Tags:    []string{tag},
	}

	// Populate both replicas' L1 caches.
	_, err := cache.GetOrLoad(ctx, cacheA, key, opts, func(context.Context) (sampleSnapshot, bool, error) {
		return sampleSnapshot{ID: "u42", Role: "viewer"}, true, nil
	})
	if err != nil {
		t.Fatalf("populate A failed: %v", err)
	}
	_, err = cache.GetOrLoad(ctx, cacheB, key, opts, func(context.Context) (sampleSnapshot, bool, error) {
		return sampleSnapshot{ID: "u42", Role: "viewer"}, true, nil
	})
	if err != nil {
		t.Fatalf("populate B failed: %v", err)
	}

	// Replica A evicts by tag; Replica B must drop its L1 entry via Pub/Sub,
	// and Replica A must ignore its own Pub/Sub echo.
	if err := invA.Evict(ctx, nil, []string{tag}); err != nil {
		t.Fatalf("invA.Evict failed: %v", err)
	}

	// Immediately repopulate Replica A's L1 with updated L1-only value to prove
	// Replica A's own Pub/Sub echo does NOT wipe it.
	_, err = cache.GetOrLoad(ctx, cacheA, key, cache.EntryOptions{
		L1TTL:     30 * time.Second,
		DisableL2: true,
		Tags:      []string{tag},
	}, func(context.Context) (sampleSnapshot, bool, error) {
		return sampleSnapshot{ID: "u42", Role: "owner"}, true, nil
	})
	if err != nil {
		t.Fatalf("repopulate A failed: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	bDropped := false
	for time.Now().Before(deadline) {
		_, hitB, err := cache.ProbeOnly[sampleSnapshot](ctx, cacheB, key, cache.EntryOptions{DisableL2: true})
		if err != nil {
			t.Fatalf("ProbeOnly B failed: %v", err)
		}
		if !hitB && invA.SelfEchoIgnoredCount() >= 1 {
			bDropped = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !bDropped {
		t.Fatalf("expected Replica B L1 entry dropped and Replica A self-echo ignored (selfIgnored=%d remoteB=%d)",
			invA.SelfEchoIgnoredCount(), invB.RemoteInvalidationsCount())
	}

	// Confirm L2 key was also deleted.
	exists, err := clientA.Exists(ctx, key).Result()
	if err != nil {
		t.Fatalf("Exists failed: %v", err)
	}
	if exists != 0 {
		t.Fatalf("expected L2 key %q to be deleted after tag eviction", key)
	}

	// Confirm Replica A's newly cached L1 entry survived its own Pub/Sub echo.
	boxA, hitA, err := cache.ProbeOnly[sampleSnapshot](ctx, cacheA, key, cache.EntryOptions{DisableL2: true})
	if err != nil || !hitA || boxA.Value.Role != "owner" {
		t.Fatalf("expected Replica A L1 entry to remain intact (self-echo ignored), hit=%v box=%+v err=%v", hitA, boxA, err)
	}
}

func TestBoundedL1EvictsOldestEntries(t *testing.T) {
	c := cache.NewTwoTierCache(nil, cache.Options{MaxEntries: 2})
	ctx := context.Background()
	opts := cache.EntryOptions{L1TTL: time.Minute, DisableL2: true}

	for _, k := range []string{"k1", "k2", "k3"} {
		_, err := cache.GetOrLoad(ctx, c, k, opts, func(context.Context) (sampleSnapshot, bool, error) {
			return sampleSnapshot{ID: k}, true, nil
		})
		if err != nil {
			t.Fatalf("GetOrLoad(%s) failed: %v", k, err)
		}
	}

	if _, hit, _ := cache.ProbeOnly[sampleSnapshot](ctx, c, "k1", opts); hit {
		t.Fatalf("expected oldest key k1 to be evicted when MaxEntries=2")
	}
	if _, hit, _ := cache.ProbeOnly[sampleSnapshot](ctx, c, "k2", opts); !hit {
		t.Fatalf("expected k2 to remain in bounded L1")
	}
	if _, hit, _ := cache.ProbeOnly[sampleSnapshot](ctx, c, "k3", opts); !hit {
		t.Fatalf("expected k3 to remain in bounded L1")
	}
}
