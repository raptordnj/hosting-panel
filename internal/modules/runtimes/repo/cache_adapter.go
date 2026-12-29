package repo

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
)

const installedKeyPrefix = "runtimes:installed:v1:node:"

var _ runtimes.CatalogCache = (*CatalogCacheAdapter)(nil)

// CatalogCacheAdapter adapts platform/cache.TwoTierCache to runtimes.CatalogCache.
// It enforces DisableL2=true (strictly L1-only + Pub/Sub, 0 L2 Valkey commands) for
// runtimes:catalog:v1:matrix, and typed L1+L2 CachedBox serialization with negative
// caching for runtimes:installed:v1:node:{nodeId}.
type CatalogCacheAdapter struct {
	cache *cache.TwoTierCache
}

// NewCatalogCacheAdapter constructs a CatalogCacheAdapter backed by TwoTierCache.
func NewCatalogCacheAdapter(c *cache.TwoTierCache) *CatalogCacheAdapter {
	return &CatalogCacheAdapter{cache: c}
}

// GetOrLoad resolves key via TwoTierCache honoring DisableL2 and CachedBox negative caching.
func (a *CatalogCacheAdapter) GetOrLoad(
	ctx context.Context,
	key string,
	opts runtimes.CacheEntryOptions,
	loader func(ctx context.Context) (any, bool, error),
) (any, bool, error) {
	if a == nil || a.cache == nil {
		return nil, false, errors.New("runtimes/repo: two-tier cache is nil")
	}
	if loader == nil {
		return nil, false, errors.New("runtimes/repo: cache loader is nil")
	}

	cOpts := cache.EntryOptions{
		L1TTL:     opts.L1TTL,
		L2TTL:     opts.L2TTL,
		MissTTL:   opts.MissTTL,
		DisableL2: opts.DisableL2,
		Tags:      opts.Tags,
	}

	// Enforce L1-only (0 L2 hops) unconditionally for the global compatibility matrix catalog.
	if key == runtimes.MatrixCacheKey {
		cOpts.DisableL2 = true
		box, err := cache.GetOrLoad[*runtimes.CompatibilityMatrixSnapshot](
			ctx,
			a.cache,
			key,
			cOpts,
			func(ctx context.Context) (*runtimes.CompatibilityMatrixSnapshot, bool, error) {
				val, found, err := loader(ctx)
				if err != nil || !found || val == nil {
					return nil, false, err
				}
				snap, ok := val.(*runtimes.CompatibilityMatrixSnapshot)
				if !ok {
					return nil, false, fmt.Errorf("runtimes/repo: expected *CompatibilityMatrixSnapshot for %s, got %T", key, val)
				}
				return snap, true, nil
			},
		)
		if err != nil {
			return nil, false, err
		}
		if !box.Found {
			return nil, false, nil
		}
		return box.Value, true, nil
	}

	// Typed L1+L2 CachedBox handling for per-node installed runtime snapshots so cold-L1
	// replicas unmarshal JSON directly back into *runtimes.InstalledVersionsSnapshot.
	if strings.HasPrefix(key, installedKeyPrefix) {
		box, err := cache.GetOrLoad[*runtimes.InstalledVersionsSnapshot](
			ctx,
			a.cache,
			key,
			cOpts,
			func(ctx context.Context) (*runtimes.InstalledVersionsSnapshot, bool, error) {
				val, found, err := loader(ctx)
				if err != nil || !found || val == nil {
					return nil, false, err
				}
				snap, ok := val.(*runtimes.InstalledVersionsSnapshot)
				if !ok {
					return nil, false, fmt.Errorf("runtimes/repo: expected *InstalledVersionsSnapshot for %s, got %T", key, val)
				}
				return snap, true, nil
			},
		)
		if err != nil {
			return nil, false, err
		}
		if !box.Found {
			return nil, false, nil
		}
		return box.Value, true, nil
	}

	// Generic fallback for any additional L1-only or custom keys.
	box, err := cache.GetOrLoad[any](ctx, a.cache, key, cOpts, loader)
	if err != nil {
		return nil, false, err
	}
	if !box.Found {
		return nil, false, nil
	}
	return box.Value, true, nil
}
