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
	if st := c.Stats(); st.Evictions != 1 || st.Entries != 2 {
		t.Fatalf("expected Evictions=1 Entries=2, got %+v", st)
	}
}

func TestTwoTierCache64ShardContentionAndStats(t *testing.T) {
	c := cache.NewTwoTierCache(nil, cache.Options{
		MaxEntries:     2048,
		MaxMemoryBytes: 8 << 20,
	})
	ctx := context.Background()
	opts := cache.EntryOptions{
		L1TTL:     time.Minute,
		DisableL2: true,
		Tags:      []string{"shard:stress"},
	}

	const workers = 32
	const keysPerWorker = 64
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := range workers {
		go func(workerID int) {
			defer wg.Done()
			for i := range keysPerWorker {
				key := fmt.Sprintf("stress:v1:w%d:k%d", workerID, i)
				box, err := cache.GetOrLoad(ctx, c, key, opts, func(context.Context) (sampleSnapshot, bool, error) {
					return sampleSnapshot{ID: key, Role: "member"}, true, nil
				})
				if err != nil || !box.Found || box.Value.ID != key {
					t.Errorf("GetOrLoad(%s) unexpected: box=%+v err=%v", key, box, err)
					return
				}
				// Repeat read must hit L1.
				hitBox, hit, err := cache.ProbeOnly[sampleSnapshot](ctx, c, key, opts)
				if err != nil || !hit || hitBox.Value.ID != key {
					t.Errorf("ProbeOnly(%s) unexpected: hit=%v box=%+v err=%v", key, hit, hitBox, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()

	st := c.Stats()
	wantTotal := int64(workers * keysPerWorker)
	if st.Entries != wantTotal {
		t.Fatalf("expected Entries=%d, got %d (stats=%+v)", wantTotal, st.Entries, st)
	}
	if st.L1Hits != wantTotal {
		t.Fatalf("expected L1Hits=%d, got %d", wantTotal, st.L1Hits)
	}
	if st.L1Misses != wantTotal {
		t.Fatalf("expected L1Misses=%d, got %d", wantTotal, st.L1Misses)
	}
	if st.ApproxBytes <= 0 {
		t.Fatalf("expected positive ApproxBytes, got %d", st.ApproxBytes)
	}
}

func TestTwoTierCacheByteBudgetEviction(t *testing.T) {
	// Budget allows roughly two ~1 KiB entries (plus overhead), forcing eviction on the 3rd.
	const budget int64 = 2600
	c := cache.NewTwoTierCache(nil, cache.Options{
		MaxEntries:     1000,
		MaxMemoryBytes: budget,
	})
	ctx := context.Background()
	opts := cache.EntryOptions{L1TTL: time.Minute, DisableL2: true}

	payload := make([]byte, 1024)
	for i := range payload {
		payload[i] = byte(i)
	}

	for _, k := range []string{"blob:v1:1", "blob:v1:2", "blob:v1:3"} {
		_, err := cache.GetOrLoad(ctx, c, k, opts, func(context.Context) ([]byte, bool, error) {
			cp := append([]byte(nil), payload...)
			return cp, true, nil
		})
		if err != nil {
			t.Fatalf("GetOrLoad(%s) failed: %v", k, err)
		}
	}

	st := c.Stats()
	if st.ApproxBytes > budget {
		t.Fatalf("expected ApproxBytes <= %d, got %d", budget, st.ApproxBytes)
	}
	if st.Evictions < 1 {
		t.Fatalf("expected at least 1 byte-budget eviction, got %+v", st)
	}
	if _, hit, _ := cache.ProbeOnly[[]byte](ctx, c, "blob:v1:1", opts); hit {
		t.Fatalf("expected oldest entry blob:v1:1 to be evicted under byte budget")
	}
	if _, hit, _ := cache.ProbeOnly[[]byte](ctx, c, "blob:v1:3", opts); !hit {
		t.Fatalf("expected newest entry blob:v1:3 to remain in L1")
	}

	// Single oversized item (> MaxMemoryBytes) must not exceed budget or wipe existing entries.
	_, err := cache.GetOrLoad(ctx, c, "blob:v1:huge", opts, func(context.Context) ([]byte, bool, error) {
		return make([]byte, 4096), true, nil
	})
	if err != nil {
		t.Fatalf("oversized GetOrLoad failed: %v", err)
	}
	if _, hit, _ := cache.ProbeOnly[[]byte](ctx, c, "blob:v1:huge", opts); hit {
		t.Fatalf("expected oversized item not to be retained in L1")
	}
	if st2 := c.Stats(); st2.ApproxBytes > budget {
		t.Fatalf("expected ApproxBytes <= %d after oversized write, got %d", budget, st2.ApproxBytes)
	}
}

type customSizedSnapshot struct {
	ID    string `json:"id"`
	Size  int64  `json:"size"`
	calls *atomic.Int32
}

func (s customSizedSnapshot) EstimatedBytes() int64 {
	if s.calls != nil {
		s.calls.Add(1)
	}
	return s.Size
}

func TestTwoTierCacheByteSizerViaGetOrLoad(t *testing.T) {
	// Each customSizedSnapshot reports 1000 bytes (plus small entry/box overhead ~150B),
	// so a 2500-byte budget holds at most 2 entries and must evict the oldest on the 3rd.
	const budget int64 = 2500
	c := cache.NewTwoTierCache(nil, cache.Options{
		MaxEntries:     1000,
		MaxMemoryBytes: budget,
	})
	ctx := context.Background()
	opts := cache.EntryOptions{L1TTL: time.Minute, MissTTL: time.Minute, DisableL2: true}

	var sizerCalls atomic.Int32
	for _, k := range []string{"sized:v1:1", "sized:v1:2", "sized:v1:3"} {
		_, err := cache.GetOrLoad(ctx, c, k, opts, func(context.Context) (customSizedSnapshot, bool, error) {
			return customSizedSnapshot{ID: k, Size: 1000, calls: &sizerCalls}, true, nil
		})
		if err != nil {
			t.Fatalf("GetOrLoad(%s) failed: %v", k, err)
		}
	}

	if got := sizerCalls.Load(); got != 3 {
		t.Fatalf("expected ByteSizer.EstimatedBytes() to be invoked 3 times via GetOrLoad, got %d", got)
	}

	st := c.Stats()
	if st.ApproxBytes > budget {
		t.Fatalf("expected ApproxBytes <= %d, got %d", budget, st.ApproxBytes)
	}
	if st.ApproxBytes < 2000 {
		t.Fatalf("expected ApproxBytes to account for custom ByteSizer (>=2000), got %d", st.ApproxBytes)
	}
	if st.Evictions < 1 {
		t.Fatalf("expected at least 1 byte-budget eviction via ByteSizer, got %+v", st)
	}
	if _, hit, _ := cache.ProbeOnly[customSizedSnapshot](ctx, c, "sized:v1:1", opts); hit {
		t.Fatalf("expected oldest entry sized:v1:1 to be evicted under ByteSizer budget")
	}
	if _, hit, _ := cache.ProbeOnly[customSizedSnapshot](ctx, c, "sized:v1:3", opts); !hit {
		t.Fatalf("expected newest entry sized:v1:3 to remain in L1")
	}

	// Negative cache miss (!Found) fast-paths without invoking ByteSizer on zero value.
	before := sizerCalls.Load()
	box, err := cache.GetOrLoad(ctx, c, "sized:v1:missing", opts, func(context.Context) (customSizedSnapshot, bool, error) {
		return customSizedSnapshot{ID: "missing", Size: 5000, calls: &sizerCalls}, false, nil
	})
	if err != nil || box.Found {
		t.Fatalf("expected negative cache hit Found=false, got box=%+v err=%v", box, err)
	}
	if got := sizerCalls.Load(); got != before {
		t.Fatalf("expected negative cache miss not to invoke ByteSizer, calls went %d -> %d", before, got)
	}
}

func TestTwoTierCacheFlushLocalAtomic(t *testing.T) {
	c := cache.NewTwoTierCache(nil, cache.Options{MaxEntries: 1024})
	ctx := context.Background()
	opts := cache.EntryOptions{
		L1TTL:     time.Minute,
		DisableL2: true,
		Tags:      []string{"flush:test"},
	}

	const totalKeys = 256
	for i := range totalKeys {
		k := fmt.Sprintf("flush:v1:k%d", i)
		_, err := cache.GetOrLoad(ctx, c, k, opts, func(context.Context) (sampleSnapshot, bool, error) {
			return sampleSnapshot{ID: k, Role: "ok"}, true, nil
		})
		if err != nil {
			t.Fatalf("GetOrLoad(%s) failed: %v", k, err)
		}
	}

	if st := c.Stats(); st.Entries != totalKeys || st.ApproxBytes <= 0 {
		t.Fatalf("expected %d entries and positive bytes before flush, got %+v", totalKeys, st)
	}

	// Exercise FlushLocal concurrently with readers to verify race-freedom.
	var wg sync.WaitGroup
	wg.Add(8)
	for g := range 8 {
		go func(id int) {
			defer wg.Done()
			for i := range 32 {
				_, _, _ = cache.ProbeOnly[sampleSnapshot](ctx, c, fmt.Sprintf("flush:v1:k%d", (id*32+i)%totalKeys), opts)
			}
		}(g)
	}
	c.FlushLocal()
	wg.Wait()

	st := c.Stats()
	if st.Entries != 0 || st.ApproxBytes != 0 {
		t.Fatalf("expected 0 entries and 0 approx bytes after FlushLocal, got %+v", st)
	}
	for i := range totalKeys {
		k := fmt.Sprintf("flush:v1:k%d", i)
		if _, hit, _ := cache.ProbeOnly[sampleSnapshot](ctx, c, k, opts); hit {
			t.Fatalf("expected key %s to be cleared after FlushLocal", k)
		}
	}
}

func TestPubSubReconnectTriggersFlushLocal(t *testing.T) {
	client, addr := startEphemeralCacheValkey(t)
	adminClient := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = adminClient.Close() })

	c := cache.NewTwoTierCache(client, cache.Options{MaxEntries: 1024})
	inv := cache.NewRedisInvalidator(c, client)

	subCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	if err := inv.StartSubscriber(subCtx); err != nil {
		t.Fatalf("StartSubscriber failed: %v", err)
	}

	ctx := context.Background()
	opts := cache.EntryOptions{
		L1TTL:     time.Minute,
		DisableL2: true,
		Tags:      []string{"reconnect:tag"},
	}

	// Populate multiple keys across shards in L1.
	for i := range 32 {
		k := fmt.Sprintf("reconnect:v1:k%d", i)
		_, err := cache.GetOrLoad(ctx, c, k, opts, func(context.Context) (sampleSnapshot, bool, error) {
			return sampleSnapshot{ID: k, Role: "cached"}, true, nil
		})
		if err != nil {
			t.Fatalf("GetOrLoad(%s) failed: %v", k, err)
		}
	}
	if st := c.Stats(); st.Entries != 32 {
		t.Fatalf("expected 32 L1 entries before disconnect, got %d", st.Entries)
	}
	if got := inv.ReconnectFlushesCount(); got != 0 {
		t.Fatalf("expected 0 reconnect flushes before disconnect, got %d", got)
	}

	// Force-disconnect all Pub/Sub clients on Valkey to simulate a transient network partition.
	killed, err := adminClient.Do(ctx, "CLIENT", "KILL", "TYPE", "pubsub").Int64()
	if err != nil {
		t.Fatalf("CLIENT KILL TYPE pubsub failed: %v", err)
	}
	if killed < 1 {
		t.Fatalf("expected at least 1 pubsub connection killed, got %d", killed)
	}

	// Subscriber must reconnect, invoke FlushLocal(), and increment ReconnectFlushesCount().
	deadline := time.Now().Add(5 * time.Second)
	flushed := false
	for time.Now().Before(deadline) {
		if inv.ReconnectFlushesCount() >= 1 && c.Stats().Entries == 0 {
			flushed = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !flushed {
		t.Fatalf("expected automatic L1 flush on Pub/Sub reconnect (reconnectFlushes=%d, entries=%d)",
			inv.ReconnectFlushesCount(), c.Stats().Entries)
	}

	// Verify Pub/Sub invalidation continues working cleanly after reconnect.
	peerCache := cache.NewTwoTierCache(adminClient, cache.Options{MaxEntries: 128})
	peerInv := cache.NewRedisInvalidator(peerCache, adminClient)

	_, err = cache.GetOrLoad(ctx, c, "reconnect:v1:post", opts, func(context.Context) (sampleSnapshot, bool, error) {
		return sampleSnapshot{ID: "post", Role: "v2"}, true, nil
	})
	if err != nil {
		t.Fatalf("post-reconnect GetOrLoad failed: %v", err)
	}
	if err := peerInv.Evict(ctx, []string{"reconnect:v1:post"}, nil); err != nil {
		t.Fatalf("peerInv.Evict failed: %v", err)
	}

	deadline = time.Now().Add(2 * time.Second)
	evicted := false
	for time.Now().Before(deadline) {
		if _, hit, _ := cache.ProbeOnly[sampleSnapshot](ctx, c, "reconnect:v1:post", opts); !hit {
			evicted = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !evicted {
		t.Fatalf("expected remote invalidation to work after Pub/Sub reconnect")
	}
}

func TestProbeOnlyDisableLocalCacheWritePreventsUntaggedL1Population(t *testing.T) {
	client, _ := startEphemeralCacheValkey(t)
	ctx := context.Background()

	l1a := cache.NewTwoTierCache(client, cache.Options{MaxEntries: 128, InstanceID: "node-a"})
	l1b := cache.NewTwoTierCache(client, cache.Options{MaxEntries: 128, InstanceID: "node-b"})

	key := "probe:nolocal:v1:item1"
	_, err := cache.GetOrLoad(ctx, l1a, key, cache.EntryOptions{
		L1TTL: time.Minute,
		L2TTL: 5 * time.Minute,
		Tags:  []string{"dyn:tag:1"},
	}, func(context.Context) (sampleSnapshot, bool, error) {
		return sampleSnapshot{ID: "item1", Role: "admin"}, true, nil
	})
	if err != nil {
		t.Fatalf("seed via l1a failed: %v", err)
	}

	// On cold L1 replica l1b, ProbeOnly with DisableLocalCacheWrite MUST hit L2 without populating L1.
	box, hit, err := cache.ProbeOnly[sampleSnapshot](ctx, l1b, key, cache.EntryOptions{
		DisableLocalCacheWrite: true,
	})
	if err != nil || !hit || !box.Found || box.Value.ID != "item1" {
		t.Fatalf("expected L2 hit on l1b, got box=%+v hit=%v err=%v", box, hit, err)
	}
	if st := l1b.Stats(); st.Entries != 0 {
		t.Fatalf("expected 0 L1 entries on l1b after DisableLocalCacheWrite probe, got %+v", st)
	}
	if _, localHit := cache.TryGetLocal[sampleSnapshot](l1b, key); localHit {
		t.Fatal("expected TryGetLocal to miss when DisableLocalCacheWrite suppressed L1 write")
	}

	// Caller writes directly into L1 with full tags via SetLocal; DeleteLocal by tag MUST evict cleanly.
	cache.SetLocal(l1b, key, box, cache.EntryOptions{
		L1TTL: time.Minute,
		Tags:  []string{"dyn:tag:1"},
	})
	if _, localHit := cache.TryGetLocal[sampleSnapshot](l1b, key); !localHit {
		t.Fatal("expected TryGetLocal hit after SetLocal")
	}
	l1b.DeleteLocal(nil, []string{"dyn:tag:1"})
	if _, localHit := cache.TryGetLocal[sampleSnapshot](l1b, key); localHit {
		t.Fatal("expected DeleteLocal by tag to evict SetLocal entry cleanly")
	}
}

func BenchmarkTwoTierCacheL1Parallel(b *testing.B) {
	const keyCount = 1024
	c := cache.NewTwoTierCache(nil, cache.Options{
		MaxEntries:     keyCount * 2,
		MaxMemoryBytes: 64 << 20,
	})
	ctx := context.Background()
	opts := cache.EntryOptions{
		L1TTL:     10 * time.Minute,
		DisableL2: true,
	}

	keys := make([]string, keyCount)
	for i := range keyCount {
		k := fmt.Sprintf("bench:entity:v1:%04d", i)
		keys[i] = k
		_, err := cache.GetOrLoad(ctx, c, k, opts, func(context.Context) (sampleSnapshot, bool, error) {
			return sampleSnapshot{ID: k, Role: "owner"}, true, nil
		})
		if err != nil {
			b.Fatalf("seed key %s: %v", k, err)
		}
	}

	var counter atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		localIdx := counter.Add(1)
		for pb.Next() {
			k := keys[localIdx&(keyCount-1)]
			localIdx++
			box, hit, err := cache.ProbeOnly[sampleSnapshot](ctx, c, k, opts)
			if err != nil || !hit || !box.Found {
				b.Fatalf("unexpected miss on %s: hit=%v err=%v", k, hit, err)
			}
		}
	})
}
