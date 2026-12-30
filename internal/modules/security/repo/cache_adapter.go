package repo

import (
	"context"
	"errors"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/security"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
)

var _ security.Cache = (*CacheAdapter)(nil)

// CacheOptions overrides default TTLs for security snapshots.
type CacheOptions struct {
	FirewallL1TTL    time.Duration
	FirewallL2TTL    time.Duration
	FirewallMissTTL  time.Duration
	SiteRulesL1TTL   time.Duration
	SiteRulesL2TTL   time.Duration
	SiteRulesMissTTL time.Duration
}

// CacheAdapter adapts platform/cache.TwoTierCache + cache.Invalidator to security.Cache
// strictly for sec:fw:v1:{nodeId} and masked sec:site:v1:{appId}.
// Fail2Ban, Host Services, 2FA secrets/recovery codes, and raw Basic Auth credentials are NEVER cached.
type CacheAdapter struct {
	cache       *cache.TwoTierCache
	invalidator cache.Invalidator
	opts        CacheOptions
}

// NewCacheAdapter constructs a CacheAdapter wired to TwoTierCache and optional Invalidator.
func NewCacheAdapter(c *cache.TwoTierCache, inv cache.Invalidator, opts CacheOptions) *CacheAdapter {
	if opts.FirewallL1TTL <= 0 {
		opts.FirewallL1TTL = security.FirewallCacheL1TTL
	}
	if opts.FirewallL2TTL <= 0 {
		opts.FirewallL2TTL = security.FirewallCacheL2TTL
	}
	if opts.FirewallMissTTL <= 0 {
		opts.FirewallMissTTL = security.FirewallCacheMissTTL
	}
	if opts.SiteRulesL1TTL <= 0 {
		opts.SiteRulesL1TTL = security.SiteRulesCacheL1TTL
	}
	if opts.SiteRulesL2TTL <= 0 {
		opts.SiteRulesL2TTL = security.SiteRulesCacheL2TTL
	}
	if opts.SiteRulesMissTTL <= 0 {
		opts.SiteRulesMissTTL = security.SiteRulesCacheMissTTL
	}
	return &CacheAdapter{
		cache:       c,
		invalidator: inv,
		opts:        opts,
	}
}

// GetOrLoadFirewallRules resolves sec:fw:v1:{nodeId} via two-tier L1+L2 CachedBox with
// 128-stripe single-flight coalescing, tag sec:fw:{nodeId}, and defensive cloning.
func (a *CacheAdapter) GetOrLoadFirewallRules(
	ctx context.Context,
	nodeID string,
	loader func(ctx context.Context) (security.FirewallRulesSnapshot, bool, error),
) (security.FirewallRulesSnapshot, bool, error) {
	if a == nil || a.cache == nil {
		return security.FirewallRulesSnapshot{}, false, errors.New("security/repo: two-tier cache is nil")
	}
	if loader == nil {
		return security.FirewallRulesSnapshot{}, false, errors.New("security/repo: firewall loader is nil")
	}

	key := security.CacheKeyFirewall(nodeID)
	box, err := cache.GetOrLoad[security.FirewallRulesSnapshot](
		ctx,
		a.cache,
		key,
		cache.EntryOptions{
			L1TTL:   a.opts.FirewallL1TTL,
			L2TTL:   a.opts.FirewallL2TTL,
			MissTTL: a.opts.FirewallMissTTL,
			Tags:    []string{security.CacheTagFirewall(nodeID)},
		},
		func(ctx context.Context) (security.FirewallRulesSnapshot, bool, error) {
			snap, found, err := loader(ctx)
			if err != nil || !found {
				return security.FirewallRulesSnapshot{}, false, err
			}
			return snap.Clone(), true, nil
		},
	)
	if err != nil {
		return security.FirewallRulesSnapshot{}, false, err
	}
	if !box.Found {
		return security.FirewallRulesSnapshot{}, false, nil
	}
	return box.Value.Clone(), true, nil
}

// GetOrLoadSiteRules resolves sec:site:v1:{appId} (masked metadata ONLY) via two-tier L1+L2
// CachedBox with 128-stripe single-flight coalescing, tag sec:site:{appId}, and defensive cloning.
func (a *CacheAdapter) GetOrLoadSiteRules(
	ctx context.Context,
	appID string,
	loader func(ctx context.Context) (security.SiteRulesSnapshot, bool, error),
) (security.SiteRulesSnapshot, bool, error) {
	if a == nil || a.cache == nil {
		return security.SiteRulesSnapshot{}, false, errors.New("security/repo: two-tier cache is nil")
	}
	if loader == nil {
		return security.SiteRulesSnapshot{}, false, errors.New("security/repo: site rules loader is nil")
	}

	key := security.CacheKeySiteRules(appID)
	box, err := cache.GetOrLoad[security.SiteRulesSnapshot](
		ctx,
		a.cache,
		key,
		cache.EntryOptions{
			L1TTL:   a.opts.SiteRulesL1TTL,
			L2TTL:   a.opts.SiteRulesL2TTL,
			MissTTL: a.opts.SiteRulesMissTTL,
			Tags:    []string{security.CacheTagSiteRules(appID)},
		},
		func(ctx context.Context) (security.SiteRulesSnapshot, bool, error) {
			snap, found, err := loader(ctx)
			if err != nil || !found {
				return security.SiteRulesSnapshot{}, false, err
			}
			return snap.Clone(), true, nil
		},
	)
	if err != nil {
		return security.SiteRulesSnapshot{}, false, err
	}
	if !box.Found {
		return security.SiteRulesSnapshot{}, false, nil
	}
	return box.Value.Clone(), true, nil
}

// Evict removes direct keys and tag-indexed entries from L1, L2, and publishes Pub/Sub
// invalidations across sibling replicas when an Invalidator is wired.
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
