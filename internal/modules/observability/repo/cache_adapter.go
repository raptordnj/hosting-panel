package repo

import (
	"context"
	"errors"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/observability"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
)

var (
	_ observability.MetricsSummaryCache = (*MetricsCacheAdapter)(nil)
	_ observability.WizardSchemaCache   = (*WizardCacheAdapter)(nil)
)

// MetricsCacheOptions configures TTLs for MetricsCacheAdapter.
type MetricsCacheOptions struct {
	L1TTL   time.Duration
	L2TTL   time.Duration
	MissTTL time.Duration
}

// MetricsCacheAdapter adapts platform/cache.TwoTierCache + cache.Invalidator to
// observability.MetricsSummaryCache for telemetry:summary:v1:app:{appId}:{window}
// tagged separately under telemetry:analytics:app:{appId}.
type MetricsCacheAdapter struct {
	cache       *cache.TwoTierCache
	invalidator cache.Invalidator
	opts        MetricsCacheOptions
}

// NewMetricsCacheAdapter constructs a MetricsCacheAdapter enforcing Design Spec §6.3 defaults
// (L1=30s, L2=5m, Miss=30s).
func NewMetricsCacheAdapter(c *cache.TwoTierCache, inv cache.Invalidator, opts MetricsCacheOptions) *MetricsCacheAdapter {
	if opts.L1TTL <= 0 {
		opts.L1TTL = observability.MetricsSummaryL1TTL
	}
	if opts.L2TTL <= 0 {
		opts.L2TTL = observability.MetricsSummaryL2TTL
	}
	if opts.MissTTL <= 0 {
		opts.MissTTL = observability.MetricsSummaryMissTTL
	}
	return &MetricsCacheAdapter{
		cache:       c,
		invalidator: inv,
		opts:        opts,
	}
}

// GetOrLoadSummary resolves telemetry:summary:v1:app:{appId}:{window} via TwoTierCache
// (zero-copy immutable L1 + Valkey L2 + CachedBox negative caching + 128-stripe SingleFlight)
// tagged separately with telemetry:analytics:app:{appId}.
func (a *MetricsCacheAdapter) GetOrLoadSummary(
	ctx context.Context,
	key string,
	appID string,
	loader func(ctx context.Context) (observability.MetricsSummary, bool, error),
) (observability.MetricsSummary, bool, error) {
	if a == nil || a.cache == nil {
		return observability.MetricsSummary{}, false, errors.New("observability/repo: two-tier cache is nil")
	}
	if loader == nil {
		return observability.MetricsSummary{}, false, errors.New("observability/repo: summary loader is nil")
	}

	var tags []string
	if appID != "" {
		tags = []string{observability.CacheTagAnalyticsApp(appID)}
	}

	box, err := cache.GetOrLoad[observability.MetricsSummary](
		ctx,
		a.cache,
		key,
		cache.EntryOptions{
			L1TTL:     a.opts.L1TTL,
			L2TTL:     a.opts.L2TTL,
			MissTTL:   a.opts.MissTTL,
			DisableL2: false,
			Tags:      tags,
		},
		loader,
	)
	if err != nil {
		return observability.MetricsSummary{}, false, err
	}
	if !box.Found {
		return observability.MetricsSummary{}, false, nil
	}
	return box.Value, true, nil
}

// Evict removes keys and tag-indexed entries from L1, L2, and broadcasts L1 eviction over Valkey Pub/Sub.
func (a *MetricsCacheAdapter) Evict(ctx context.Context, keys []string, tags []string) error {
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

// WizardCacheOptions configures L1-only TTLs for WizardCacheAdapter.
type WizardCacheOptions struct {
	L1TTL   time.Duration
	MissTTL time.Duration
}

// WizardCacheAdapter adapts platform/cache.TwoTierCache to observability.WizardSchemaCache
// strictly in L1-only mode (DisableL2=true, L1=5m, Miss=30s, 0 L2 Valkey network hops).
type WizardCacheAdapter struct {
	cache *cache.TwoTierCache
	opts  WizardCacheOptions
}

// NewWizardCacheAdapter constructs an L1-only WizardCacheAdapter.
func NewWizardCacheAdapter(c *cache.TwoTierCache, opts WizardCacheOptions) *WizardCacheAdapter {
	if opts.L1TTL <= 0 {
		opts.L1TTL = observability.WizardSchemaL1TTL
	}
	if opts.MissTTL <= 0 {
		opts.MissTTL = observability.WizardSchemaMissTTL
	}
	return &WizardCacheAdapter{
		cache: c,
		opts:  opts,
	}
}

// GetOrLoadWizardSchemas resolves observability:wizard:v1:schemas strictly in L1 memory
// with DisableL2=true so zero Redis network hops occur.
func (a *WizardCacheAdapter) GetOrLoadWizardSchemas(
	ctx context.Context,
	key string,
	loader func(ctx context.Context) (*observability.WizardSchemaCatalogSnapshot, bool, error),
) (*observability.WizardSchemaCatalogSnapshot, bool, error) {
	if a == nil || a.cache == nil {
		return nil, false, errors.New("observability/repo: two-tier cache is nil")
	}
	if loader == nil {
		return nil, false, errors.New("observability/repo: wizard schema loader is nil")
	}

	box, err := cache.GetOrLoad[*observability.WizardSchemaCatalogSnapshot](
		ctx,
		a.cache,
		key,
		cache.EntryOptions{
			L1TTL:     a.opts.L1TTL,
			MissTTL:   a.opts.MissTTL,
			DisableL2: true,
			Tags:      []string{observability.CacheTagWizardSchemas},
		},
		loader,
	)
	if err != nil {
		return nil, false, err
	}
	if !box.Found {
		return nil, false, nil
	}
	return box.Value, true, nil
}
