package repo

import (
	"context"
	"errors"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/domains"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
)

const (
	DefaultSiteL1TTL   = 30 * time.Second
	DefaultSiteL2TTL   = 10 * time.Minute
	DefaultSiteMissTTL = 30 * time.Second

	DefaultNginxL1TTL   = 30 * time.Second
	DefaultNginxL2TTL   = 10 * time.Minute
	DefaultNginxMissTTL = 30 * time.Second
)

var _ domains.Cache = (*CacheAdapter)(nil)

// CacheOptions configures per-lookup L1/L2/miss TTLs for CacheAdapter.
type CacheOptions struct {
	SiteL1TTL    time.Duration
	SiteL2TTL    time.Duration
	SiteMissTTL  time.Duration
	NginxL1TTL   time.Duration
	NginxL2TTL   time.Duration
	NginxMissTTL time.Duration
}

// CacheAdapter adapts platform/cache.TwoTierCache + cache.Invalidator to domains.Cache
// for immutable snapshots domains:site:v1:{appId} and apps:nginx:v1:{appId}.
// Private keys are NEVER cached through this adapter.
type CacheAdapter struct {
	cache       *cache.TwoTierCache
	invalidator cache.Invalidator
	opts        CacheOptions
}

// NewCacheAdapter constructs a domains.Cache backed by TwoTierCache and optional Invalidator.
func NewCacheAdapter(c *cache.TwoTierCache, inv cache.Invalidator, opts CacheOptions) *CacheAdapter {
	if opts.SiteL1TTL <= 0 {
		opts.SiteL1TTL = DefaultSiteL1TTL
	}
	if opts.SiteL2TTL <= 0 {
		opts.SiteL2TTL = DefaultSiteL2TTL
	}
	if opts.SiteMissTTL <= 0 {
		opts.SiteMissTTL = DefaultSiteMissTTL
	}
	if opts.NginxL1TTL <= 0 {
		opts.NginxL1TTL = DefaultNginxL1TTL
	}
	if opts.NginxL2TTL <= 0 {
		opts.NginxL2TTL = DefaultNginxL2TTL
	}
	if opts.NginxMissTTL <= 0 {
		opts.NginxMissTTL = DefaultNginxMissTTL
	}
	return &CacheAdapter{
		cache:       c,
		invalidator: inv,
		opts:        opts,
	}
}

// GetOrLoadSite resolves domains:site:v1:{appId} via two-tier L1+L2 CachedBox with
// single-flight coalescing, negative caching, tag domains:app:{appId}, and defensive cloning.
func (a *CacheAdapter) GetOrLoadSite(
	ctx context.Context,
	key string,
	appID string,
	loader func(ctx context.Context) (domains.SiteSnapshot, bool, error),
) (domains.SiteSnapshot, bool, error) {
	if a == nil || a.cache == nil {
		return domains.SiteSnapshot{}, false, errors.New("domains/repo: two-tier cache is nil")
	}
	if loader == nil {
		return domains.SiteSnapshot{}, false, errors.New("domains/repo: site loader is nil")
	}

	var tags []string
	if appID != "" {
		tags = []string{domains.CacheTagDomainsApp(appID)}
	}

	box, err := cache.GetOrLoad[domains.SiteSnapshot](
		ctx,
		a.cache,
		key,
		cache.EntryOptions{
			L1TTL:   a.opts.SiteL1TTL,
			L2TTL:   a.opts.SiteL2TTL,
			MissTTL: a.opts.SiteMissTTL,
			Tags:    tags,
		},
		func(ctx context.Context) (domains.SiteSnapshot, bool, error) {
			snap, found, err := loader(ctx)
			if err != nil || !found {
				return domains.SiteSnapshot{}, false, err
			}
			return snap.Clone(), true, nil
		},
	)
	if err != nil {
		return domains.SiteSnapshot{}, false, err
	}
	if !box.Found {
		return domains.SiteSnapshot{}, false, nil
	}
	return box.Value.Clone(), true, nil
}

// GetOrLoadNginx resolves apps:nginx:v1:{appId} via two-tier L1+L2 CachedBox with
// single-flight coalescing, negative caching, tag apps:app:{appId}, and defensive cloning.
func (a *CacheAdapter) GetOrLoadNginx(
	ctx context.Context,
	key string,
	appID string,
	loader func(ctx context.Context) (domains.NginxSettings, bool, error),
) (domains.NginxSettings, bool, error) {
	if a == nil || a.cache == nil {
		return domains.NginxSettings{}, false, errors.New("domains/repo: two-tier cache is nil")
	}
	if loader == nil {
		return domains.NginxSettings{}, false, errors.New("domains/repo: nginx loader is nil")
	}

	var tags []string
	if appID != "" {
		tags = []string{domains.CacheTagAppsApp(appID)}
	}

	box, err := cache.GetOrLoad[domains.NginxSettings](
		ctx,
		a.cache,
		key,
		cache.EntryOptions{
			L1TTL:   a.opts.NginxL1TTL,
			L2TTL:   a.opts.NginxL2TTL,
			MissTTL: a.opts.NginxMissTTL,
			Tags:    tags,
		},
		func(ctx context.Context) (domains.NginxSettings, bool, error) {
			cfg, found, err := loader(ctx)
			if err != nil || !found {
				return domains.NginxSettings{}, false, err
			}
			return cfg.Clone(), true, nil
		},
	)
	if err != nil {
		return domains.NginxSettings{}, false, err
	}
	if !box.Found {
		return domains.NginxSettings{}, false, nil
	}
	return box.Value.Clone(), true, nil
}

// Evict drops keys and tag-indexed entries from L1, L2, and broadcasts L1 invalidation
// over Valkey Pub/Sub when an Invalidator is wired.
func (a *CacheAdapter) Evict(ctx context.Context, keys []string, tags []string) error {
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
