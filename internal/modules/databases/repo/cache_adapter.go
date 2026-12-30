package repo

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/databases"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
)

const appDBKeyPrefix = "dbs:app:v1:"

var _ databases.DBCache = (*DBCacheAdapter)(nil)

// CacheOptions configures per-lookup TTLs for DBCacheAdapter.
type CacheOptions struct {
	L1TTL   time.Duration
	L2TTL   time.Duration
	MissTTL time.Duration
}

// DBCacheAdapter adapts platform/cache.TwoTierCache + cache.Invalidator to databases.DBCache
// for immutable masked database snapshots (`dbs:app:v1:{appId}`, tag `dbs:app:{appId}`).
// Raw passwords and unmasked DSNs are NEVER cached through this adapter.
type DBCacheAdapter struct {
	cache       *cache.TwoTierCache
	invalidator cache.Invalidator
	opts        CacheOptions
}

// NewDBCacheAdapter constructs a DBCacheAdapter with Global High-RPS Cache Policy defaults (L1 30s / L2 5m).
func NewDBCacheAdapter(c *cache.TwoTierCache, inv cache.Invalidator, opts CacheOptions) *DBCacheAdapter {
	if opts.L1TTL <= 0 {
		opts.L1TTL = databases.DefaultAppDBsL1TTL
	}
	if opts.L2TTL <= 0 {
		opts.L2TTL = databases.DefaultAppDBsL2TTL
	}
	if opts.MissTTL <= 0 {
		opts.MissTTL = databases.DefaultAppDBsMissTTL
	}
	return &DBCacheAdapter{
		cache:       c,
		invalidator: inv,
		opts:        opts,
	}
}

// GetOrLoadAppDatabases resolves dbs:app:v1:{appId} via two-tier L1+L2 CachedBox with
// 128-stripe single-flight coalescing, negative caching, and defensive cloning.
func (a *DBCacheAdapter) GetOrLoadAppDatabases(
	ctx context.Context,
	key string,
	loader func(ctx context.Context) (databases.DatabaseListSnapshot, bool, error),
) (databases.DatabaseListSnapshot, bool, error) {
	if a == nil || a.cache == nil {
		return databases.DatabaseListSnapshot{}, false, errors.New("databases/repo: two-tier cache is nil")
	}
	if loader == nil {
		return databases.DatabaseListSnapshot{}, false, errors.New("databases/repo: loader is nil")
	}

	var tags []string
	if appID, ok := strings.CutPrefix(key, appDBKeyPrefix); ok && appID != "" {
		tags = []string{databases.CacheTagAppDatabases(appID)}
	}

	box, err := cache.GetOrLoad[databases.DatabaseListSnapshot](
		ctx,
		a.cache,
		key,
		cache.EntryOptions{
			L1TTL:   a.opts.L1TTL,
			L2TTL:   a.opts.L2TTL,
			MissTTL: a.opts.MissTTL,
			Tags:    tags,
		},
		func(ctx context.Context) (databases.DatabaseListSnapshot, bool, error) {
			snap, found, err := loader(ctx)
			if err != nil || !found {
				return databases.DatabaseListSnapshot{}, false, err
			}
			return snap.Clone(), true, nil
		},
	)
	if err != nil {
		return databases.DatabaseListSnapshot{}, false, err
	}
	if !box.Found {
		return databases.DatabaseListSnapshot{}, false, nil
	}
	return box.Value.Clone(), true, nil
}

// Evict removes keys and tag-indexed entries from L1, L2, and broadcasts L1 invalidation over Valkey Pub/Sub.
func (a *DBCacheAdapter) Evict(ctx context.Context, keys []string, tags []string) error {
	if a == nil {
		return nil
	}
	if a.invalidator != nil {
		return a.invalidator.Evict(ctx, keys, tags)
	}
	if a.cache != nil {
		a.cache.DeleteLocal(keys, tags)
	}
	return nil
}
