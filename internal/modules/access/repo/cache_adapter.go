package repo

import (
	"context"
	"errors"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/access"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
)

const (
	DefaultAccountsL1TTL   = access.AccountsCacheL1TTL   // 15s
	DefaultAccountsL2TTL   = access.AccountsCacheL2TTL   // 5m
	DefaultAccountsMissTTL = access.AccountsCacheMissTTL // 15s
)

var _ access.AccountCache = (*AccountCacheAdapter)(nil)

// CacheOptions configures TTL overrides for AccountCacheAdapter.
type CacheOptions struct {
	L1TTL   time.Duration
	L2TTL   time.Duration
	MissTTL time.Duration
}

// AccountCacheAdapter adapts platform/cache.TwoTierCache + cache.Invalidator to
// access.AccountCache for access:accounts:v1:{appId} with tag access:app:{appId}.
// Password hashes are structurally absent from AccountsSnapshot and NEVER enter L1/L2.
type AccountCacheAdapter struct {
	cache       *cache.TwoTierCache
	invalidator cache.Invalidator
	opts        CacheOptions
}

// NewAccountCacheAdapter constructs an AccountCacheAdapter over TwoTierCache and optional Invalidator.
func NewAccountCacheAdapter(c *cache.TwoTierCache, inv cache.Invalidator, opts CacheOptions) *AccountCacheAdapter {
	if opts.L1TTL <= 0 {
		opts.L1TTL = DefaultAccountsL1TTL
	}
	if opts.L2TTL <= 0 {
		opts.L2TTL = DefaultAccountsL2TTL
	}
	if opts.MissTTL <= 0 {
		opts.MissTTL = DefaultAccountsMissTTL
	}
	return &AccountCacheAdapter{
		cache:       c,
		invalidator: inv,
		opts:        opts,
	}
}

// GetOrLoadAccounts resolves access:accounts:v1:{appId} via two-tier L1+L2 CachedBox
// with 128-stripe single-flight coalescing and tag-indexed eviction.
func (a *AccountCacheAdapter) GetOrLoadAccounts(
	ctx context.Context,
	key string,
	appID string,
	loader func(ctx context.Context) (access.AccountsSnapshot, bool, error),
) (access.AccountsSnapshot, bool, error) {
	if a == nil || a.cache == nil {
		return access.AccountsSnapshot{}, false, errors.New("access/repo: two-tier cache is nil")
	}
	if loader == nil {
		return access.AccountsSnapshot{}, false, errors.New("access/repo: accounts loader is nil")
	}

	var tags []string
	if appID != "" {
		tags = []string{access.CacheTagApp(appID)}
	}

	box, err := cache.GetOrLoad[access.AccountsSnapshot](
		ctx,
		a.cache,
		key,
		cache.EntryOptions{
			L1TTL:   a.opts.L1TTL,
			L2TTL:   a.opts.L2TTL,
			MissTTL: a.opts.MissTTL,
			Tags:    tags,
		},
		loader,
	)
	if err != nil {
		return access.AccountsSnapshot{}, false, err
	}
	return box.Value, box.Found, nil
}

// Evict removes keys and tag-indexed entries from L1, L2, and broadcasts L1 invalidation
// over Valkey Pub/Sub when an Invalidator is wired.
func (a *AccountCacheAdapter) Evict(ctx context.Context, keys []string, tags []string) error {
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
