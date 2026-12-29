package repo

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
)

const (
	specKeyPrefix = "apps:spec:v1:"

	DefaultSpecL1TTL   = 30 * time.Second
	DefaultSpecL2TTL   = 15 * time.Minute
	DefaultSpecMissTTL = 30 * time.Second

	DefaultDomainL1TTL   = 30 * time.Second
	DefaultDomainL2TTL   = 15 * time.Minute
	DefaultDomainMissTTL = 30 * time.Second
)

var _ applications.AppCache = (*AppCacheAdapter)(nil)

// CacheOptions configures per-lookup TTLs for AppCacheAdapter.
type CacheOptions struct {
	SpecL1TTL     time.Duration
	SpecL2TTL     time.Duration
	SpecMissTTL   time.Duration
	DomainL1TTL   time.Duration
	DomainL2TTL   time.Duration
	DomainMissTTL time.Duration
}

// AppCacheAdapter adapts platform/cache.TwoTierCache + cache.Invalidator to
// applications.AppCache for apps:spec:v1:{id} and apps:domain:v1:{fqdn}.
// Application secrets are NEVER cached through this adapter.
type AppCacheAdapter struct {
	cache       *cache.TwoTierCache
	invalidator cache.Invalidator
	opts        CacheOptions
}

// NewAppCacheAdapter constructs an AppCacheAdapter over TwoTierCache and optional Invalidator.
func NewAppCacheAdapter(c *cache.TwoTierCache, inv cache.Invalidator, opts CacheOptions) *AppCacheAdapter {
	if opts.SpecL1TTL <= 0 {
		opts.SpecL1TTL = DefaultSpecL1TTL
	}
	if opts.SpecL2TTL <= 0 {
		opts.SpecL2TTL = DefaultSpecL2TTL
	}
	if opts.SpecMissTTL <= 0 {
		opts.SpecMissTTL = DefaultSpecMissTTL
	}
	if opts.DomainL1TTL <= 0 {
		opts.DomainL1TTL = DefaultDomainL1TTL
	}
	if opts.DomainL2TTL <= 0 {
		opts.DomainL2TTL = DefaultDomainL2TTL
	}
	if opts.DomainMissTTL <= 0 {
		opts.DomainMissTTL = DefaultDomainMissTTL
	}
	return &AppCacheAdapter{
		cache:       c,
		invalidator: inv,
		opts:        opts,
	}
}

// GetOrLoadSpec resolves apps:spec:v1:{id} via two-tier L1+L2 CachedBox with
// single-flight coalescing, negative caching, and defensive cloning.
func (a *AppCacheAdapter) GetOrLoadSpec(
	ctx context.Context,
	key string,
	loader func(ctx context.Context) (applications.AppSpec, bool, error),
) (applications.AppSpec, bool, error) {
	if a == nil || a.cache == nil {
		return applications.AppSpec{}, false, errors.New("applications/repo: two-tier cache is nil")
	}
	if loader == nil {
		return applications.AppSpec{}, false, errors.New("applications/repo: spec loader is nil")
	}

	var tags []string
	if appID, ok := strings.CutPrefix(key, specKeyPrefix); ok && appID != "" {
		tags = []string{applications.CacheTagApp(appID)}
	}

	box, err := cache.GetOrLoad[applications.AppSpec](
		ctx,
		a.cache,
		key,
		cache.EntryOptions{
			L1TTL:   a.opts.SpecL1TTL,
			L2TTL:   a.opts.SpecL2TTL,
			MissTTL: a.opts.SpecMissTTL,
			Tags:    tags,
		},
		func(ctx context.Context) (applications.AppSpec, bool, error) {
			spec, found, err := loader(ctx)
			if err != nil || !found {
				return applications.AppSpec{}, false, err
			}
			return spec.Clone(), true, nil
		},
	)
	if err != nil {
		return applications.AppSpec{}, false, err
	}
	if !box.Found {
		return applications.AppSpec{}, false, nil
	}
	return box.Value.Clone(), true, nil
}

// GetOrLoadDomain resolves apps:domain:v1:{fqdn} via two-tier L1+L2 CachedBox with
// single-flight coalescing, negative caching, and defensive cloning.
func (a *AppCacheAdapter) GetOrLoadDomain(
	ctx context.Context,
	key string,
	loader func(ctx context.Context) (applications.DomainRouting, bool, error),
) (applications.DomainRouting, bool, error) {
	if a == nil || a.cache == nil {
		return applications.DomainRouting{}, false, errors.New("applications/repo: two-tier cache is nil")
	}
	if loader == nil {
		return applications.DomainRouting{}, false, errors.New("applications/repo: domain loader is nil")
	}

	box, err := cache.GetOrLoad[applications.DomainRouting](
		ctx,
		a.cache,
		key,
		cache.EntryOptions{
			L1TTL:   a.opts.DomainL1TTL,
			L2TTL:   a.opts.DomainL2TTL,
			MissTTL: a.opts.DomainMissTTL,
		},
		func(ctx context.Context) (applications.DomainRouting, bool, error) {
			route, found, err := loader(ctx)
			if err != nil || !found {
				return applications.DomainRouting{}, false, err
			}
			return route.Clone(), true, nil
		},
	)
	if err != nil {
		return applications.DomainRouting{}, false, err
	}
	if !box.Found {
		return applications.DomainRouting{}, false, nil
	}
	return box.Value.Clone(), true, nil
}

// Evict removes keys and tag-indexed entries from L1, L2, and broadcasts L1 invalidation
// over Valkey Pub/Sub when an Invalidator is wired.
func (a *AppCacheAdapter) Evict(ctx context.Context, keys []string, tags []string) error {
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
