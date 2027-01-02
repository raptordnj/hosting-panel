package hosting

import (
	"context"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
)

// Two-Tier Cache TTLs and tags strictly following Spec §6.
const (
	AccountGateL1TTL = 30 * time.Second
	AccountGateL2TTL = 15 * time.Minute

	ResellerL1TTL = 60 * time.Second
	ResellerL2TTL = 30 * time.Minute

	CatalogL1TTL = 30 * time.Second
	CatalogL2TTL = 15 * time.Minute

	DomainOwnerL1TTL = 30 * time.Second
	DomainOwnerL2TTL = 15 * time.Minute

	NegativeMissTTL = 30 * time.Second

	// RootDisabledFeaturesTag invalidates every cached EffectiveAccountGate whenever Root's
	// master 'disabled' feature list changes.
	RootDisabledFeaturesTag = "cpanel:features:disabled"

	// SharedPackagesTag invalidates reseller package catalogs whenever Root creates or
	// modifies a Root-owned package (including toggling SharedWithResellers).
	SharedPackagesTag = "cpanel:pkgs:shared"

	rootOwnerCacheSegment = "__root__"
)

// AccountGateCacheKey returns the versioned Two-Tier cache key for an account's effective gate.
func AccountGateCacheKey(accountID string) string {
	return "cpanel:acct:v1:" + strings.TrimSpace(accountID)
}

// ResellerCacheKey returns the versioned Two-Tier cache key for a reseller profile/ACL/branding.
func ResellerCacheKey(resellerID string) string {
	return "cpanel:reseller:v1:" + strings.TrimSpace(resellerID)
}

// AccountIDByIdentityUserCacheKey returns the versioned Two-Tier cache key mapping identity_user_id -> account_id.
func AccountIDByIdentityUserCacheKey(identityUserID string) string {
	return "cpanel:id2acct:v1:" + strings.TrimSpace(identityUserID)
}

// ResellerIDByIdentityUserCacheKey returns the versioned Two-Tier cache key mapping identity_user_id -> reseller_id.
func ResellerIDByIdentityUserCacheKey(identityUserID string) string {
	return "cpanel:id2res:v1:" + strings.TrimSpace(identityUserID)
}

// DomainOwnerCacheKey returns the versioned Two-Tier cache key for a claimed eTLD+1 root domain.
func DomainOwnerCacheKey(etld string) string {
	return "cpanel:domain-owner:v1:" + strings.ToLower(strings.TrimSpace(etld))
}

// PackagesByOwnerCacheKey returns the versioned Two-Tier cache key for packages owned by ownerResellerID.
func PackagesByOwnerCacheKey(ownerResellerID *string) string {
	return "cpanel:pkgs:v1:owner:" + OwnerCacheSegment(ownerResellerID)
}

// FeatureListsByOwnerCacheKey returns the versioned Two-Tier cache key for feature lists owned by ownerResellerID.
func FeatureListsByOwnerCacheKey(ownerResellerID *string) string {
	return "cpanel:features:v1:owner:" + OwnerCacheSegment(ownerResellerID)
}

// OwnerCacheSegment converts a nullable owner_reseller_id into a deterministic cache key segment.
func OwnerCacheSegment(ownerResellerID *string) string {
	if ownerResellerID == nil || strings.TrimSpace(*ownerResellerID) == "" {
		return rootOwnerCacheSegment
	}
	return strings.TrimSpace(*ownerResellerID)
}

// AccountTag returns the invalidation tag for a single hosting account.
func AccountTag(accountID string) string {
	return "cpanel:acct:" + strings.TrimSpace(accountID)
}

// ResellerTag returns the invalidation tag for a reseller and all its child account gates.
func ResellerTag(resellerID string) string {
	id := strings.TrimSpace(resellerID)
	if id == "" {
		id = rootOwnerCacheSegment
	}
	return "cpanel:reseller:" + id
}

// PackageTag returns the invalidation tag for a hosting package and all accounts using it.
func PackageTag(packageID string) string {
	return "cpanel:pkg:" + strings.TrimSpace(packageID)
}

// DomainOwnerTag returns the invalidation tag for a claimed eTLD+1 root domain.
func DomainOwnerTag(etld string) string {
	return "cpanel:domain-owner:" + strings.ToLower(strings.TrimSpace(etld))
}

// OwnerPackagesTag returns the invalidation tag for an owner's package catalog.
func OwnerPackagesTag(ownerResellerID *string) string {
	return "cpanel:pkgs:owner:" + OwnerCacheSegment(ownerResellerID)
}

// OwnerFeatureListsTag returns the invalidation tag for an owner's feature list catalog.
func OwnerFeatureListsTag(ownerResellerID *string) string {
	return "cpanel:features:owner:" + OwnerCacheSegment(ownerResellerID)
}

// AccountGateTags computes the complete invalidation tag set for an EffectiveAccountGate.
func AccountGateTags(gate EffectiveAccountGate) []string {
	resTag := ResellerTag(rootOwnerCacheSegment)
	if gate.OwnerResellerID != nil && strings.TrimSpace(*gate.OwnerResellerID) != "" {
		resTag = ResellerTag(*gate.OwnerResellerID)
	}
	tags := []string{
		AccountTag(gate.AccountID),
		resTag,
		RootDisabledFeaturesTag,
	}
	if strings.TrimSpace(gate.PackageID) != "" {
		tags = append(tags, PackageTag(gate.PackageID))
	}
	return tags
}

// HostingCache defines the Two-Tier caching interface consumed by hosting.Service.
type HostingCache interface {
	GetOrLoadAccountGate(ctx context.Context, accountID string, loader func(context.Context) (EffectiveAccountGate, bool, error)) (EffectiveAccountGate, bool, error)
	GetOrLoadReseller(ctx context.Context, resellerID string, loader func(context.Context) (Reseller, bool, error)) (Reseller, bool, error)
	GetOrLoadAccountIDByIdentityUser(ctx context.Context, identityUserID string, loader func(context.Context) (string, bool, error)) (string, bool, error)
	GetOrLoadResellerIDByIdentityUser(ctx context.Context, identityUserID string, loader func(context.Context) (string, bool, error)) (string, bool, error)
	GetOrLoadDomainOwner(ctx context.Context, etld string, loader func(context.Context) (ClaimedRootDomain, bool, error)) (ClaimedRootDomain, bool, error)
	GetOrLoadPackagesByOwner(ctx context.Context, ownerResellerID *string, loader func(context.Context) ([]Package, bool, error)) ([]Package, bool, error)
	GetOrLoadFeatureListsByOwner(ctx context.Context, ownerResellerID *string, loader func(context.Context) ([]FeatureList, bool, error)) ([]FeatureList, bool, error)
}

// TwoTierHostingCache implements HostingCache over platform/cache.TwoTierCache with
// per-instance 128-stripe SingleFlight, CachedBox negative caching, dynamic tag preservation
// across L1-cold/L2-warm promotions, and deep Clone() immutability on read and write.
type TwoTierHostingCache struct {
	tc *cache.TwoTierCache
	sf cache.SingleFlightCache // instance-scoped (never process-global static)
}

// Compile-time check that *TwoTierHostingCache satisfies HostingCache.
var _ HostingCache = (*TwoTierHostingCache)(nil)

// NewTwoTierHostingCache wraps tc with cPanel/WHM versioned key/tag helpers and deep cloning.
func NewTwoTierHostingCache(tc *cache.TwoTierCache) *TwoTierHostingCache {
	if tc == nil {
		return nil
	}
	return &TwoTierHostingCache{tc: tc}
}

// GetOrLoadAccountGate resolves EffectiveAccountGate from L1/L2 under cpanel:acct:v1:{accountId}.
// Dynamic tags (cpanel:acct:{id}, cpanel:reseller:{rid}, cpanel:pkg:{pid}, cpanel:features:disabled)
// are attached atomically on L1+L2 population AND re-indexed into L1 upon L1-cold/L2-warm promotion.
func (h *TwoTierHostingCache) GetOrLoadAccountGate(
	ctx context.Context,
	accountID string,
	loader func(context.Context) (EffectiveAccountGate, bool, error),
) (EffectiveAccountGate, bool, error) {
	key := AccountGateCacheKey(accountID)
	l1OnlyOpts := cache.EntryOptions{DisableL2: true}
	baseOpts := cache.EntryOptions{
		L1TTL:   AccountGateL1TTL,
		L2TTL:   AccountGateL2TTL,
		MissTTL: NegativeMissTTL,
		Tags:    []string{AccountTag(accountID), RootDisabledFeaturesTag},
	}

	// 1. Lock-free L1-only fast path: warm L1 hits return immediately with zero
	// L2 access, zero global stats inspection, and zero re-indexing.
	if box, hit, err := cache.ProbeOnly[EffectiveAccountGate](ctx, h.tc, key, l1OnlyOpts); err != nil {
		return EffectiveAccountGate{}, false, err
	} else if hit {
		if !box.Found {
			return EffectiveAccountGate{}, false, nil
		}
		return box.Value.Clone(), true, nil
	}

	// 2. On L1 miss, acquire the instance-scoped 128-stripe SingleFlight lock for key.
	unlock := h.sf.Lock(key)
	defer unlock()

	// Double-check L1 under lock so coalesced waiters avoid redundant L2/DB work.
	if box, hit, err := cache.ProbeOnly[EffectiveAccountGate](ctx, h.tc, key, l1OnlyOpts); err != nil {
		return EffectiveAccountGate{}, false, err
	} else if hit {
		if !box.Found {
			return EffectiveAccountGate{}, false, nil
		}
		return box.Value.Clone(), true, nil
	}

	// 3. L1 confirmed cold for key under stripe lock: probe L2 and promote into L1
	// with complete dynamic tags (AccountTag, ResellerTag, PackageTag, RootDisabledFeaturesTag).
	if box, hit, err := cache.ProbeOnly[EffectiveAccountGate](ctx, h.tc, key, baseOpts); err != nil {
		return EffectiveAccountGate{}, false, err
	} else if hit {
		if !box.Found {
			return EffectiveAccountGate{}, false, nil
		}
		h.reindexAccountGateLocal(ctx, key, box.Value)
		return box.Value.Clone(), true, nil
	}

	val, found, err := loader(ctx)
	if err != nil {
		return EffectiveAccountGate{}, false, err
	}

	var stored EffectiveAccountGate
	tags := baseOpts.Tags
	if found {
		stored = val.Clone()
		tags = AccountGateTags(stored)
	}

	fullOpts := cache.EntryOptions{
		L1TTL:   AccountGateL1TTL,
		L2TTL:   AccountGateL2TTL,
		MissTTL: NegativeMissTTL,
		Tags:    tags,
	}

	written, err := cache.GetOrLoad(ctx, h.tc, key, fullOpts, func(context.Context) (EffectiveAccountGate, bool, error) {
		return stored, found, nil
	})
	if err != nil {
		return EffectiveAccountGate{}, false, err
	}
	if !written.Found {
		return EffectiveAccountGate{}, false, nil
	}
	return written.Value.Clone(), true, nil
}

func (h *TwoTierHostingCache) reindexAccountGateLocal(ctx context.Context, key string, gate EffectiveAccountGate) {
	snapshot := gate.Clone()
	h.tc.DeleteLocal([]string{key}, nil)
	_, _ = cache.GetOrLoad(ctx, h.tc, key, cache.EntryOptions{
		L1TTL:     AccountGateL1TTL,
		MissTTL:   NegativeMissTTL,
		DisableL2: true,
		Tags:      AccountGateTags(snapshot),
	}, func(context.Context) (EffectiveAccountGate, bool, error) {
		return snapshot, true, nil
	})
}

// GetOrLoadReseller caches Reseller snapshots under cpanel:reseller:v1:{resellerId}.
func (h *TwoTierHostingCache) GetOrLoadReseller(
	ctx context.Context,
	resellerID string,
	loader func(context.Context) (Reseller, bool, error),
) (Reseller, bool, error) {
	key := ResellerCacheKey(resellerID)
	opts := cache.EntryOptions{
		L1TTL:   ResellerL1TTL,
		L2TTL:   ResellerL2TTL,
		MissTTL: NegativeMissTTL,
		Tags:    []string{ResellerTag(resellerID)},
	}
	box, err := cache.GetOrLoad(ctx, h.tc, key, opts, func(loadCtx context.Context) (Reseller, bool, error) {
		v, ok, err := loader(loadCtx)
		if err != nil || !ok {
			return Reseller{}, ok, err
		}
		return v.Clone(), true, nil
	})
	if err != nil || !box.Found {
		return Reseller{}, false, err
	}
	return box.Value.Clone(), true, nil
}

// GetOrLoadAccountIDByIdentityUser caches identity_user_id -> account_id under
// cpanel:id2acct:v1:{userID} with CachedBox negative caching (30s miss TTL),
// instance-scoped SingleFlight, and dynamic AccountTag(accountID) tagging so
// account mutations and terminations evict it post-commit.
func (h *TwoTierHostingCache) GetOrLoadAccountIDByIdentityUser(
	ctx context.Context,
	identityUserID string,
	loader func(context.Context) (string, bool, error),
) (string, bool, error) {
	return h.getOrLoadTaggedID(
		ctx,
		AccountIDByIdentityUserCacheKey(identityUserID),
		AccountGateL1TTL,
		AccountGateL2TTL,
		AccountTag,
		loader,
	)
}

// GetOrLoadResellerIDByIdentityUser caches identity_user_id -> reseller_id under
// cpanel:id2res:v1:{userID} with CachedBox negative caching (30s miss TTL),
// instance-scoped SingleFlight, and dynamic ResellerTag(resellerID) tagging so
// reseller mutations and deletions evict it post-commit.
func (h *TwoTierHostingCache) GetOrLoadResellerIDByIdentityUser(
	ctx context.Context,
	identityUserID string,
	loader func(context.Context) (string, bool, error),
) (string, bool, error) {
	return h.getOrLoadTaggedID(
		ctx,
		ResellerIDByIdentityUserCacheKey(identityUserID),
		ResellerL1TTL,
		ResellerL2TTL,
		ResellerTag,
		loader,
	)
}

func (h *TwoTierHostingCache) getOrLoadTaggedID(
	ctx context.Context,
	key string,
	l1TTL, l2TTL time.Duration,
	tagFn func(string) string,
	loader func(context.Context) (string, bool, error),
) (string, bool, error) {
	l1OnlyOpts := cache.EntryOptions{DisableL2: true}
	baseOpts := cache.EntryOptions{
		L1TTL:   l1TTL,
		L2TTL:   l2TTL,
		MissTTL: NegativeMissTTL,
	}

	// 1. Lock-free L1 fast path.
	if box, hit, err := cache.ProbeOnly[string](ctx, h.tc, key, l1OnlyOpts); err != nil {
		return "", false, err
	} else if hit {
		if !box.Found {
			return "", false, nil
		}
		return box.Value, true, nil
	}

	// 2. Per-instance striped SingleFlight coalescing on L1 miss.
	unlock := h.sf.Lock(key)
	defer unlock()

	if box, hit, err := cache.ProbeOnly[string](ctx, h.tc, key, l1OnlyOpts); err != nil {
		return "", false, err
	} else if hit {
		if !box.Found {
			return "", false, nil
		}
		return box.Value, true, nil
	}

	// 3. L1-cold / L2-warm probe with local tag re-indexing so RemoveByTag evicts L1 too.
	if box, hit, err := cache.ProbeOnly[string](ctx, h.tc, key, baseOpts); err != nil {
		return "", false, err
	} else if hit {
		if !box.Found {
			return "", false, nil
		}
		h.reindexTaggedIDLocal(ctx, key, box.Value, l1TTL, tagFn(box.Value))
		return box.Value, true, nil
	}

	val, found, err := loader(ctx)
	if err != nil {
		return "", false, err
	}

	var tags []string
	if found && strings.TrimSpace(val) != "" {
		tags = []string{tagFn(val)}
	}
	fullOpts := cache.EntryOptions{
		L1TTL:   l1TTL,
		L2TTL:   l2TTL,
		MissTTL: NegativeMissTTL,
		Tags:    tags,
	}
	written, err := cache.GetOrLoad(ctx, h.tc, key, fullOpts, func(context.Context) (string, bool, error) {
		return val, found, nil
	})
	if err != nil || !written.Found {
		return "", false, err
	}
	return written.Value, true, nil
}

func (h *TwoTierHostingCache) reindexTaggedIDLocal(ctx context.Context, key, id string, l1TTL time.Duration, tag string) {
	h.tc.DeleteLocal([]string{key}, nil)
	_, _ = cache.GetOrLoad(ctx, h.tc, key, cache.EntryOptions{
		L1TTL:     l1TTL,
		MissTTL:   NegativeMissTTL,
		DisableL2: true,
		Tags:      []string{tag},
	}, func(context.Context) (string, bool, error) {
		return id, true, nil
	})
}

// GetOrLoadDomainOwner caches ClaimedRootDomain lookups under cpanel:domain-owner:v1:{etld}.
func (h *TwoTierHostingCache) GetOrLoadDomainOwner(
	ctx context.Context,
	etld string,
	loader func(context.Context) (ClaimedRootDomain, bool, error),
) (ClaimedRootDomain, bool, error) {
	key := DomainOwnerCacheKey(etld)
	opts := cache.EntryOptions{
		L1TTL:   DomainOwnerL1TTL,
		L2TTL:   DomainOwnerL2TTL,
		MissTTL: NegativeMissTTL,
		Tags:    []string{DomainOwnerTag(etld)},
	}
	box, err := cache.GetOrLoad(ctx, h.tc, key, opts, loader)
	if err != nil || !box.Found {
		return ClaimedRootDomain{}, false, err
	}
	return box.Value, true, nil
}

// GetOrLoadPackagesByOwner caches an owner's package list under cpanel:pkgs:v1:owner:{ownerKey}.
func (h *TwoTierHostingCache) GetOrLoadPackagesByOwner(
	ctx context.Context,
	ownerResellerID *string,
	loader func(context.Context) ([]Package, bool, error),
) ([]Package, bool, error) {
	key := PackagesByOwnerCacheKey(ownerResellerID)
	tags := []string{OwnerPackagesTag(ownerResellerID)}
	if ownerResellerID != nil && strings.TrimSpace(*ownerResellerID) != "" {
		tags = append(tags, ResellerTag(*ownerResellerID), SharedPackagesTag)
	}
	opts := cache.EntryOptions{
		L1TTL:   CatalogL1TTL,
		L2TTL:   CatalogL2TTL,
		MissTTL: NegativeMissTTL,
		Tags:    tags,
	}
	box, err := cache.GetOrLoad(ctx, h.tc, key, opts, func(loadCtx context.Context) ([]Package, bool, error) {
		items, ok, err := loader(loadCtx)
		if err != nil || !ok {
			return nil, ok, err
		}
		return clonePackages(items), true, nil
	})
	if err != nil || !box.Found {
		return nil, false, err
	}
	return clonePackages(box.Value), true, nil
}

// GetOrLoadFeatureListsByOwner caches an owner's feature lists under cpanel:features:v1:owner:{ownerKey}.
func (h *TwoTierHostingCache) GetOrLoadFeatureListsByOwner(
	ctx context.Context,
	ownerResellerID *string,
	loader func(context.Context) ([]FeatureList, bool, error),
) ([]FeatureList, bool, error) {
	key := FeatureListsByOwnerCacheKey(ownerResellerID)
	tags := []string{OwnerFeatureListsTag(ownerResellerID)}
	if ownerResellerID == nil || strings.TrimSpace(*ownerResellerID) == "" {
		tags = append(tags, RootDisabledFeaturesTag)
	} else {
		tags = append(tags, ResellerTag(*ownerResellerID))
	}
	opts := cache.EntryOptions{
		L1TTL:   CatalogL1TTL,
		L2TTL:   CatalogL2TTL,
		MissTTL: NegativeMissTTL,
		Tags:    tags,
	}
	box, err := cache.GetOrLoad(ctx, h.tc, key, opts, func(loadCtx context.Context) ([]FeatureList, bool, error) {
		items, ok, err := loader(loadCtx)
		if err != nil || !ok {
			return nil, ok, err
		}
		return cloneFeatureLists(items), true, nil
	})
	if err != nil || !box.Found {
		return nil, false, err
	}
	return cloneFeatureLists(box.Value), true, nil
}

func clonePackages(in []Package) []Package {
	if in == nil {
		return nil
	}
	out := make([]Package, len(in))
	for i := range in {
		out[i] = in[i].Clone()
	}
	return out
}

func cloneFeatureLists(in []FeatureList) []FeatureList {
	if in == nil {
		return nil
	}
	out := make([]FeatureList, len(in))
	for i := range in {
		out[i] = in[i].Clone()
	}
	return out
}
