package repo

import (
	"context"
	"errors"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/cron"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
)

const (
	DefaultJobsL1TTL   = 30 * time.Second
	DefaultJobsL2TTL   = 10 * time.Minute
	DefaultJobsMissTTL = 30 * time.Second
)

var _ cron.Cache = (*CacheAdapter)(nil)

// CacheOptions configures L1/L2/miss TTLs for CacheAdapter.
type CacheOptions struct {
	JobsL1TTL   time.Duration
	JobsL2TTL   time.Duration
	JobsMissTTL time.Duration
}

// CacheAdapter adapts platform/cache.TwoTierCache + cache.Invalidator to cron.Cache
// for immutable snapshots cron:app:v1:{appId}. Live cron runs are NEVER cached.
type CacheAdapter struct {
	cache       *cache.TwoTierCache
	invalidator cache.Invalidator
	opts        CacheOptions
}

// NewCacheAdapter constructs a cron.Cache backed by TwoTierCache and optional Invalidator.
func NewCacheAdapter(c *cache.TwoTierCache, inv cache.Invalidator, opts CacheOptions) *CacheAdapter {
	if opts.JobsL1TTL <= 0 {
		opts.JobsL1TTL = DefaultJobsL1TTL
	}
	if opts.JobsL2TTL <= 0 {
		opts.JobsL2TTL = DefaultJobsL2TTL
	}
	if opts.JobsMissTTL <= 0 {
		opts.JobsMissTTL = DefaultJobsMissTTL
	}
	return &CacheAdapter{
		cache:       c,
		invalidator: inv,
		opts:        opts,
	}
}

// GetOrLoadJobs resolves cron:app:v1:{appId} via two-tier L1+L2 CachedBox with
// single-flight coalescing, negative caching, tag cron:app:{appId}, and defensive cloning.
func (a *CacheAdapter) GetOrLoadJobs(
	ctx context.Context,
	key string,
	appID string,
	loader func(ctx context.Context) (cron.JobsSnapshot, bool, error),
) (cron.JobsSnapshot, bool, error) {
	if a == nil || a.cache == nil {
		return cron.JobsSnapshot{}, false, errors.New("cron/repo: two-tier cache is nil")
	}
	if loader == nil {
		return cron.JobsSnapshot{}, false, errors.New("cron/repo: jobs loader is nil")
	}

	var tags []string
	if appID != "" {
		tags = []string{cron.CacheTagApp(appID)}
	}

	box, err := cache.GetOrLoad[cron.JobsSnapshot](
		ctx,
		a.cache,
		key,
		cache.EntryOptions{
			L1TTL:   a.opts.JobsL1TTL,
			L2TTL:   a.opts.JobsL2TTL,
			MissTTL: a.opts.JobsMissTTL,
			Tags:    tags,
		},
		func(ctx context.Context) (cron.JobsSnapshot, bool, error) {
			snap, found, err := loader(ctx)
			if err != nil || !found {
				return cron.JobsSnapshot{}, false, err
			}
			return snap.Clone(), true, nil
		},
	)
	if err != nil {
		return cron.JobsSnapshot{}, false, err
	}
	if !box.Found {
		return cron.JobsSnapshot{}, false, nil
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
