package repo

import (
	"context"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
)

const (
	// GrantsL1TTL, GrantsL2TTL, GrantsMissTTL enforce exact Design Spec §6.3 TTLs for RBAC snapshots.
	GrantsL1TTL   = 30 * time.Second
	GrantsL2TTL   = 15 * time.Minute
	GrantsMissTTL = 30 * time.Second

	// ZoneL1TTL, ZoneL2TTL, ZoneMissTTL enforce exact Design Spec §6.3 TTLs for Zone metadata.
	ZoneL1TTL   = 30 * time.Second
	ZoneL2TTL   = 30 * time.Minute
	ZoneMissTTL = 30 * time.Second

	// SubzoneL1TTL, SubzoneL2TTL, SubzoneMissTTL enforce exact Design Spec §6.3 TTLs for Subzone metadata.
	SubzoneL1TTL   = 30 * time.Second
	SubzoneL2TTL   = 30 * time.Minute
	SubzoneMissTTL = 30 * time.Second

	grantsKeyPrefix  = "tenancy:grants:v1:user:"
	zoneKeyPrefix    = "tenancy:zone:v1:"
	subzoneKeyPrefix = "tenancy:subzone:v1:"
)

// Compile-time checks ensuring CacheAdapter satisfies all tenancy cache ports.
var (
	_ tenancy.GrantCache   = (*CacheAdapter)(nil)
	_ tenancy.ZoneCache    = (*CacheAdapter)(nil)
	_ tenancy.SubzoneCache = (*CacheAdapter)(nil)
)

// CacheAdapter bridges tenancy's GrantCache, ZoneCache, and SubzoneCache ports
// onto platform/cache.TwoTierCache (CachedBox[T] + 128-stripe SingleFlightCache + Valkey L2).
type CacheAdapter struct {
	cache *cache.TwoTierCache
}

// NewCacheAdapter constructs a CacheAdapter backed by TwoTierCache.
func NewCacheAdapter(c *cache.TwoTierCache) *CacheAdapter {
	return &CacheAdapter{cache: c}
}

// GetOrLoadGrants resolves an immutable AuthzSnapshot via TwoTierCache (zero-copy L1, 15m L2, 30s miss).
func (a *CacheAdapter) GetOrLoadGrants(
	ctx context.Context,
	key string,
	loader func(context.Context) (tenancy.AuthzSnapshot, bool, error),
) (tenancy.AuthzSnapshot, bool, error) {
	if a == nil || a.cache == nil {
		return loader(ctx)
	}

	var tags []string
	if uid, ok := strings.CutPrefix(key, grantsKeyPrefix); ok && uid != "" {
		tags = []string{tenancy.GrantsTagUser(uid)}
	}

	opts := cache.EntryOptions{
		L1TTL:   GrantsL1TTL,
		L2TTL:   GrantsL2TTL,
		MissTTL: GrantsMissTTL,
		Tags:    tags,
	}
	box, err := cache.GetOrLoad(ctx, a.cache, key, opts, loader)
	if err != nil {
		return tenancy.AuthzSnapshot{}, false, err
	}
	return box.Value, box.Found, nil
}

// GetOrLoadZone resolves a Zone via TwoTierCache (30s L1, 30m L2, 30s miss) with defensive cloning
// so caller slice mutations can never corrupt L1 entries.
func (a *CacheAdapter) GetOrLoadZone(
	ctx context.Context,
	key string,
	loader func(context.Context) (tenancy.Zone, bool, error),
) (tenancy.Zone, bool, error) {
	if a == nil || a.cache == nil {
		return loader(ctx)
	}

	var tags []string
	if zid, ok := strings.CutPrefix(key, zoneKeyPrefix); ok && zid != "" {
		tags = []string{tenancy.ZoneTag(zid)}
	}

	opts := cache.EntryOptions{
		L1TTL:   ZoneL1TTL,
		L2TTL:   ZoneL2TTL,
		MissTTL: ZoneMissTTL,
		Tags:    tags,
	}
	box, err := cache.GetOrLoad(ctx, a.cache, key, opts, func(ctx context.Context) (tenancy.Zone, bool, error) {
		z, found, err := loader(ctx)
		if err != nil || !found {
			return tenancy.Zone{}, found, err
		}
		return z.Clone(), true, nil
	})
	if err != nil {
		return tenancy.Zone{}, false, err
	}
	if !box.Found {
		return tenancy.Zone{}, false, nil
	}
	return box.Value.Clone(), true, nil
}

// GetOrLoadSubzone resolves a Subzone via TwoTierCache (30s L1, 30m L2, 30s miss) with defensive cloning
// so caller slice mutations can never corrupt L1 entries.
func (a *CacheAdapter) GetOrLoadSubzone(
	ctx context.Context,
	key string,
	loader func(context.Context) (tenancy.Subzone, bool, error),
) (tenancy.Subzone, bool, error) {
	if a == nil || a.cache == nil {
		return loader(ctx)
	}

	var tags []string
	if sid, ok := strings.CutPrefix(key, subzoneKeyPrefix); ok && sid != "" {
		tags = []string{tenancy.SubzoneTag(sid)}
	}

	opts := cache.EntryOptions{
		L1TTL:   SubzoneL1TTL,
		L2TTL:   SubzoneL2TTL,
		MissTTL: SubzoneMissTTL,
		Tags:    tags,
	}
	box, err := cache.GetOrLoad(ctx, a.cache, key, opts, func(ctx context.Context) (tenancy.Subzone, bool, error) {
		sz, found, err := loader(ctx)
		if err != nil || !found {
			return tenancy.Subzone{}, found, err
		}
		return sz.Clone(), true, nil
	})
	if err != nil {
		return tenancy.Subzone{}, false, err
	}
	if !box.Found {
		return tenancy.Subzone{}, false, nil
	}
	return box.Value.Clone(), true, nil
}
