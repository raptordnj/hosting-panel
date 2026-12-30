package repo

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/backups"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
)

const policyKeyPrefix = "backups:policy:v1:"

var _ backups.BackupCache = (*BackupCacheAdapter)(nil)

// CacheOptions configures per-lookup TTLs for BackupCacheAdapter.
type CacheOptions struct {
	TargetsL1TTL   time.Duration
	TargetsL2TTL   time.Duration
	TargetsMissTTL time.Duration
	PolicyL1TTL    time.Duration
	PolicyL2TTL    time.Duration
	PolicyMissTTL  time.Duration
}

// BackupCacheAdapter adapts platform/cache.TwoTierCache + cache.Invalidator to backups.BackupCache
// for immutable masked target snapshots (`backups:targets:v1:all`, tag `backups:targets`) and
// per-app backup policies (`backups:policy:v1:{appId}`, tag `backups:app:{appId}`).
// Backup snapshots and plaintext target credentials are NEVER cached through this adapter.
type BackupCacheAdapter struct {
	cache       *cache.TwoTierCache
	invalidator cache.Invalidator
	opts        CacheOptions
}

// NewBackupCacheAdapter constructs a BackupCacheAdapter with Global High-RPS Cache Policy defaults (L1 30s / L2 10m).
func NewBackupCacheAdapter(c *cache.TwoTierCache, inv cache.Invalidator, opts CacheOptions) *BackupCacheAdapter {
	if opts.TargetsL1TTL <= 0 {
		opts.TargetsL1TTL = backups.DefaultL1TTL
	}
	if opts.TargetsL2TTL <= 0 {
		opts.TargetsL2TTL = backups.DefaultL2TTL
	}
	if opts.TargetsMissTTL <= 0 {
		opts.TargetsMissTTL = backups.DefaultMissTTL
	}
	if opts.PolicyL1TTL <= 0 {
		opts.PolicyL1TTL = backups.DefaultL1TTL
	}
	if opts.PolicyL2TTL <= 0 {
		opts.PolicyL2TTL = backups.DefaultL2TTL
	}
	if opts.PolicyMissTTL <= 0 {
		opts.PolicyMissTTL = backups.DefaultMissTTL
	}
	return &BackupCacheAdapter{
		cache:       c,
		invalidator: inv,
		opts:        opts,
	}
}

// GetOrLoadTargets resolves backups:targets:v1:all via two-tier L1+L2 CachedBox with
// single-flight coalescing and defensive cloning.
func (a *BackupCacheAdapter) GetOrLoadTargets(
	ctx context.Context,
	key string,
	loader func(ctx context.Context) (backups.TargetListSnapshot, bool, error),
) (backups.TargetListSnapshot, bool, error) {
	if a == nil || a.cache == nil {
		return backups.TargetListSnapshot{}, false, errors.New("backups/repo: two-tier cache is nil")
	}
	if loader == nil {
		return backups.TargetListSnapshot{}, false, errors.New("backups/repo: targets loader is nil")
	}

	box, err := cache.GetOrLoad[backups.TargetListSnapshot](
		ctx,
		a.cache,
		key,
		cache.EntryOptions{
			L1TTL:   a.opts.TargetsL1TTL,
			L2TTL:   a.opts.TargetsL2TTL,
			MissTTL: a.opts.TargetsMissTTL,
			Tags:    []string{backups.CacheTagTargets},
		},
		func(ctx context.Context) (backups.TargetListSnapshot, bool, error) {
			snap, found, err := loader(ctx)
			if err != nil || !found {
				return backups.TargetListSnapshot{}, false, err
			}
			return snap.Clone(), true, nil
		},
	)
	if err != nil {
		return backups.TargetListSnapshot{}, false, err
	}
	if !box.Found {
		return backups.TargetListSnapshot{}, false, nil
	}
	return box.Value.Clone(), true, nil
}

// GetOrLoadPolicy resolves backups:policy:v1:{appId} via two-tier L1+L2 CachedBox with
// single-flight coalescing, negative caching, and defensive cloning.
func (a *BackupCacheAdapter) GetOrLoadPolicy(
	ctx context.Context,
	key string,
	loader func(ctx context.Context) (backups.BackupPolicy, bool, error),
) (backups.BackupPolicy, bool, error) {
	if a == nil || a.cache == nil {
		return backups.BackupPolicy{}, false, errors.New("backups/repo: two-tier cache is nil")
	}
	if loader == nil {
		return backups.BackupPolicy{}, false, errors.New("backups/repo: policy loader is nil")
	}

	var tags []string
	if appID, ok := strings.CutPrefix(key, policyKeyPrefix); ok && appID != "" {
		tags = []string{backups.CacheTagApp(appID)}
	}

	box, err := cache.GetOrLoad[backups.BackupPolicy](
		ctx,
		a.cache,
		key,
		cache.EntryOptions{
			L1TTL:   a.opts.PolicyL1TTL,
			L2TTL:   a.opts.PolicyL2TTL,
			MissTTL: a.opts.PolicyMissTTL,
			Tags:    tags,
		},
		func(ctx context.Context) (backups.BackupPolicy, bool, error) {
			pol, found, err := loader(ctx)
			if err != nil || !found {
				return backups.BackupPolicy{}, false, err
			}
			return pol.Clone(), true, nil
		},
	)
	if err != nil {
		return backups.BackupPolicy{}, false, err
	}
	if !box.Found {
		return backups.BackupPolicy{}, false, nil
	}
	return box.Value.Clone(), true, nil
}

// Evict removes keys and tag-indexed entries from L1, L2, and broadcasts L1 invalidation over Valkey Pub/Sub.
func (a *BackupCacheAdapter) Evict(ctx context.Context, keys []string, tags []string) error {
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
