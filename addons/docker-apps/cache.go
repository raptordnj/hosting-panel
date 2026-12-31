package main

import (
	"context"
	"encoding/json"
	"hash/fnv"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

const (
	cachePrefix       = "addon:docker-apps:"
	cacheKeyTemplates = "addon:docker-apps:templates:v1:catalog"
	cacheKeyAppsList  = "addon:docker-apps:apps:v1:list"
	cacheKeyAppPrefix = "addon:docker-apps:app:v1:"

	cacheTagTemplates = "addon:docker-apps:templates"
	cacheTagApps      = "addon:docker-apps:apps"
	cacheTagAppPrefix = "addon:docker-apps:app:"

	cacheTemplatesL1TTL   = 60 * time.Second
	cacheTemplatesL2TTL   = 10 * time.Minute
	cacheTemplatesMissTTL = 30 * time.Second

	cacheAppsL1TTL   = 15 * time.Second
	cacheAppsL2TTL   = 5 * time.Minute
	cacheAppsMissTTL = 15 * time.Second

	cacheSingleFlightStripes = 128
)

func cacheKeyApp(appID string) string {
	return cacheKeyAppPrefix + appID
}

func cacheTagApp(appID string) string {
	return cacheTagAppPrefix + appID
}

// cachedBox wraps both positive hits and negative misses in an immutable versioned envelope
// with explicit wall-clock expiry so TTL semantics hold identically on Redis L2 and local L1.
type cachedBox[T any] struct {
	Found     bool      `json:"found"`
	Value     T         `json:"value,omitempty"`
	CachedAt  time.Time `json:"cached_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// addonCache coordinates two-tier read caching, negative caching, 128-stripe single-flight
// stampede protection, and post-commit key+tag invalidation on top of sdk.ScopedCache.
type addonCache struct {
	scoped  sdk.ScopedCache
	stripes [cacheSingleFlightStripes]sync.Mutex
	nowFn   func() time.Time
}

func newAddonCache(scoped sdk.ScopedCache) *addonCache {
	return &addonCache{
		scoped: scoped,
		nowFn:  func() time.Time { return time.Now().UTC() },
	}
}

func (c *addonCache) stripeFor(key string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &c.stripes[h.Sum32()%cacheSingleFlightStripes]
}

func (c *addonCache) now() time.Time {
	if c != nil && c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now().UTC()
}

func probeCachedBox[T any](ctx context.Context, c *addonCache, key string) (cachedBox[T], bool) {
	if c == nil || c.scoped == nil {
		return cachedBox[T]{}, false
	}
	raw, ok, err := c.scoped.Get(ctx, key)
	if err != nil || !ok || len(raw) == 0 {
		return cachedBox[T]{}, false
	}
	var box cachedBox[T]
	if err := json.Unmarshal(raw, &box); err != nil {
		return cachedBox[T]{}, false
	}
	if !box.ExpiresAt.IsZero() && c.now().After(box.ExpiresAt) {
		return cachedBox[T]{}, false
	}
	return box, true
}

// getOrLoadCached performs lock-free L1/L2 probing followed by striped single-flight loading
// and explicit positive/negative box caching.
func getOrLoadCached[T any](
	ctx context.Context,
	c *addonCache,
	key string,
	opts sdk.CacheEntryOptions,
	loader func(context.Context) (T, bool, error),
) (T, bool, error) {
	var zero T
	if c == nil || c.scoped == nil {
		return loader(ctx)
	}

	if box, hit := probeCachedBox[T](ctx, c, key); hit {
		return box.Value, box.Found, nil
	}

	mu := c.stripeFor(key)
	mu.Lock()
	defer mu.Unlock()

	if box, hit := probeCachedBox[T](ctx, c, key); hit {
		return box.Value, box.Found, nil
	}

	val, found, err := loader(ctx)
	if err != nil {
		return zero, false, err
	}

	now := c.now()
	ttl := opts.L2TTL
	if ttl <= 0 {
		ttl = opts.L1TTL
	}
	if !found {
		if opts.MissTTL > 0 {
			ttl = opts.MissTTL
		} else {
			ttl = 15 * time.Second
		}
	}
	if ttl <= 0 {
		ttl = 15 * time.Second
	}

	box := cachedBox[T]{
		Found:     found,
		Value:     val,
		CachedAt:  now,
		ExpiresAt: now.Add(ttl),
	}
	if encoded, encErr := json.Marshal(box); encErr == nil {
		writeOpts := opts
		if !found {
			writeOpts.L1TTL = ttl
			writeOpts.L2TTL = ttl
		}
		_ = c.scoped.Set(ctx, key, encoded, writeOpts)
	}
	return val, found, nil
}

// invalidateAppsList evicts the cached app list post-commit across both L1 keys and L2 tags.
func (c *addonCache) invalidateAppsList(ctx context.Context) {
	if c == nil || c.scoped == nil {
		return
	}
	_ = c.scoped.Evict(ctx, []string{cacheKeyAppsList}, []string{cacheTagApps})
}

// invalidateApp evicts both the single-app entry and the app list post-commit.
func (c *addonCache) invalidateApp(ctx context.Context, appID string) {
	if c == nil || c.scoped == nil {
		return
	}
	keys := []string{cacheKeyAppsList}
	tags := []string{cacheTagApps}
	if appID != "" {
		keys = append(keys, cacheKeyApp(appID))
		tags = append(tags, cacheTagApp(appID))
	}
	_ = c.scoped.Evict(ctx, keys, tags)
}
