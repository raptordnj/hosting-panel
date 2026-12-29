package runtimes

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

var (
	nodeIDPattern  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	versionPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$`)
)

// ServiceConfig bundles the dependencies for runtimes.Service.
type ServiceConfig struct {
	Registry     *Registry
	Store        Store
	Cache        CatalogCache
	Tx           TxRunner
	Authorizer   Authorizer
	UsageCounter RuntimeUsageCounter
	NodeFactory  NodeClientFactory
	Now          func() time.Time
}

// Service orchestrates runtime discovery, compatibility matrix caching, and
// RBAC-gated, reference-counted runtime lifecycle mutations.
type Service struct {
	registry     *Registry
	store        Store
	cache        CatalogCache
	tx           TxRunner
	authorizer   Authorizer
	usageCounter RuntimeUsageCounter
	nodeFactory  NodeClientFactory
	now          func() time.Time
}

// NewService constructs a Service with safe defaults for optional clock/registry/store.
func NewService(cfg ServiceConfig) *Service {
	reg := cfg.Registry
	if reg == nil {
		reg = NewRegistry()
	}
	st := cfg.Store
	if st == nil {
		st = NewMemoryStore()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		registry:     reg,
		store:        st,
		cache:        cfg.Cache,
		tx:           cfg.Tx,
		authorizer:   cfg.Authorizer,
		usageCounter: cfg.UsageCounter,
		nodeFactory:  cfg.NodeFactory,
		now:          nowFn,
	}
}

// GetProvider returns a registered RuntimeProvider by ID.
func (s *Service) GetProvider(id ProviderID) (RuntimeProvider, error) {
	return s.registry.Get(id)
}

// DiscoverAvailableVersions lists cataloged available versions for providerID (or all providers when empty).
func (s *Service) DiscoverAvailableVersions(ctx context.Context, providerID ProviderID, channel VersionChannel) ([]AvailableVersion, error) {
	if channel == "" {
		channel = ChannelAll
	}
	if providerID != "" {
		prov, err := s.registry.Get(providerID)
		if err != nil {
			return nil, err
		}
		return prov.DiscoverAvailableVersions(ctx, channel)
	}
	var out []AvailableVersion
	for _, prov := range s.registry.All() {
		vers, err := prov.DiscoverAvailableVersions(ctx, channel)
		if err != nil {
			return nil, err
		}
		out = append(out, vers...)
	}
	return out, nil
}

// GetCompatibilityMatrix returns the platform runtime compatibility matrix.
// Cached strictly L1-only + Pub/Sub under runtimes:catalog:v1:matrix (0 L2 hops).
func (s *Service) GetCompatibilityMatrix(ctx context.Context) (*CompatibilityMatrixSnapshot, error) {
	loader := func(ctx context.Context) (any, bool, error) {
		merged := make(map[matrixKey]DistroCompatibilityMatrix)
		for _, p := range s.registry.All() {
			for _, entry := range p.SupportedDistros() {
				k := matrixKey{
					providerID:    entry.ProviderID,
					distroID:      entry.DistroID,
					distroVersion: entry.DistroVersion,
					arch:          entry.Arch,
				}
				merged[k] = entry
			}
		}

		overrides, err := s.store.ListMatrixOverrides(ctx)
		if err != nil {
			return nil, false, err
		}
		for _, entry := range overrides {
			k := matrixKey{
				providerID:    entry.ProviderID,
				distroID:      entry.DistroID,
				distroVersion: entry.DistroVersion,
				arch:          entry.Arch,
			}
			merged[k] = entry
		}

		if len(merged) == 0 {
			return nil, false, nil
		}

		entries := make([]DistroCompatibilityMatrix, 0, len(merged))
		for _, entry := range merged {
			entries = append(entries, entry)
		}
		return NewCompatibilityMatrixSnapshot(entries, s.now()), true, nil
	}

	if s.cache == nil {
		val, found, err := loader(ctx)
		if err != nil {
			return nil, err
		}
		if !found || val == nil {
			return NewCompatibilityMatrixSnapshot(nil, s.now()), nil
		}
		return val.(*CompatibilityMatrixSnapshot), nil
	}

	opts := CacheEntryOptions{
		L1TTL:     MatrixL1TTL,
		MissTTL:   MatrixMissTTL,
		DisableL2: true,
		Tags:      []string{TagCatalog},
	}
	val, found, err := s.cache.GetOrLoad(ctx, MatrixCacheKey, opts, loader)
	if err != nil {
		return nil, err
	}
	if !found || val == nil {
		return NewCompatibilityMatrixSnapshot(nil, s.now()), nil
	}
	snap, ok := val.(*CompatibilityMatrixSnapshot)
	if !ok {
		return nil, fmt.Errorf("runtimes: unexpected cached matrix type %T", val)
	}
	return snap, nil
}

// ListInstalledVersions returns an immutable snapshot of installed runtimes on nodeID.
// Cached in L1 (30s) + L2 (10m) with negative caching (30s) under runtimes:installed:v1:node:{nodeId}.
func (s *Service) ListInstalledVersions(ctx context.Context, nodeID string) (*InstalledVersionsSnapshot, error) {
	if err := validateNodeID(nodeID); err != nil {
		return nil, err
	}

	loader := func(ctx context.Context) (any, bool, error) {
		versions, err := s.store.ListInstalled(ctx, nodeID)
		if err != nil {
			return nil, false, err
		}
		if len(versions) == 0 {
			return nil, false, nil
		}
		return NewInstalledVersionsSnapshot(nodeID, versions, s.now()), true, nil
	}

	if s.cache == nil {
		val, found, err := loader(ctx)
		if err != nil {
			return nil, err
		}
		if !found || val == nil {
			return NewInstalledVersionsSnapshot(nodeID, nil, s.now()), nil
		}
		return val.(*InstalledVersionsSnapshot), nil
	}

	key := InstalledCacheKey(nodeID)
	opts := CacheEntryOptions{
		L1TTL:     InstalledL1TTL,
		L2TTL:     InstalledL2TTL,
		MissTTL:   InstalledMissTTL,
		DisableL2: false,
		Tags:      []string{TagInstalled, NodeInstalledTag(nodeID)},
	}
	val, found, err := s.cache.GetOrLoad(ctx, key, opts, loader)
	if err != nil {
		return nil, err
	}
	if !found || val == nil {
		return NewInstalledVersionsSnapshot(nodeID, nil, s.now()), nil
	}
	snap, ok := val.(*InstalledVersionsSnapshot)
	if !ok {
		return nil, fmt.Errorf("runtimes: unexpected cached installed versions type %T", val)
	}
	return snap, nil
}

// InstallVersion installs a runtime version on nodeID after verifying runtimes:manage,
// persists the installed record, and schedules post-commit cache eviction.
func (s *Service) InstallVersion(
	ctx context.Context,
	principal httpkit.Principal,
	nodeID string,
	providerID ProviderID,
	version string,
	opts InstallOptions,
) (InstallResult, error) {
	if err := s.requireManagePermission(ctx, principal); err != nil {
		return InstallResult{}, err
	}
	if err := validateNodeID(nodeID); err != nil {
		return InstallResult{}, err
	}
	if err := validateVersion(version); err != nil {
		return InstallResult{}, err
	}
	prov, err := s.registry.Get(providerID)
	if err != nil {
		return InstallResult{}, err
	}
	nodeClient, err := s.getNodeClient(ctx, nodeID)
	if err != nil {
		return InstallResult{}, err
	}

	res, err := prov.InstallVersion(ctx, nodeClient, version, opts)
	if err != nil {
		return InstallResult{}, err
	}

	installedAt := res.InstalledAt
	if installedAt.IsZero() {
		installedAt = s.now()
	}
	record := InstalledVersion{
		ProviderID:  providerID,
		Version:     version,
		BinaryPath:  res.BinaryPath,
		InstallDir:  res.InstallDir,
		IsDefault:   opts.SetDefault,
		InstalledAt: installedAt,
	}

	if err := s.runInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.UpsertInstalled(ctx, nodeID, record); err != nil {
			return err
		}
		if tx != nil {
			tx.DeferEvict([]string{InstalledCacheKey(nodeID)}, []string{NodeInstalledTag(nodeID)})
		}
		return nil
	}); err != nil {
		return InstallResult{}, err
	}

	return res, nil
}

// UpgradeVersion upgrades an installed runtime version on nodeID after verifying runtimes:manage,
// updates persisted state, and schedules post-commit cache eviction.
func (s *Service) UpgradeVersion(
	ctx context.Context,
	principal httpkit.Principal,
	nodeID string,
	providerID ProviderID,
	fromVersion, toVersion string,
	opts UpgradeOptions,
) (UpgradeResult, error) {
	if err := s.requireManagePermission(ctx, principal); err != nil {
		return UpgradeResult{}, err
	}
	if err := validateNodeID(nodeID); err != nil {
		return UpgradeResult{}, err
	}
	if err := validateVersion(fromVersion); err != nil {
		return UpgradeResult{}, err
	}
	if err := validateVersion(toVersion); err != nil {
		return UpgradeResult{}, err
	}
	prov, err := s.registry.Get(providerID)
	if err != nil {
		return UpgradeResult{}, err
	}
	nodeClient, err := s.getNodeClient(ctx, nodeID)
	if err != nil {
		return UpgradeResult{}, err
	}

	res, err := prov.UpgradeVersion(ctx, nodeClient, fromVersion, toVersion, opts)
	if err != nil {
		return UpgradeResult{}, err
	}

	upgradedAt := res.UpgradedAt
	if upgradedAt.IsZero() {
		upgradedAt = s.now()
	}
	record := InstalledVersion{
		ProviderID:  providerID,
		Version:     toVersion,
		BinaryPath:  res.BinaryPath,
		IsDefault:   opts.SetDefault,
		InstalledAt: upgradedAt,
	}

	if err := s.runInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.UpsertInstalled(ctx, nodeID, record); err != nil {
			return err
		}
		if !opts.KeepPrevious {
			if err := s.store.DeleteInstalled(ctx, nodeID, providerID, fromVersion); err != nil {
				return err
			}
		}
		if tx != nil {
			tx.DeferEvict([]string{InstalledCacheKey(nodeID)}, []string{NodeInstalledTag(nodeID)})
		}
		return nil
	}); err != nil {
		return UpgradeResult{}, err
	}

	return res, nil
}

// UninstallVersion removes a runtime version from nodeID.
// When opts.Force == false (default), it queries RuntimeUsageCounter and fails closed with
// ErrRuntimeInUse listing blocking app IDs without invoking provider uninstall.
// When unused (or forced), it uninstalls and schedules post-commit eviction of
// runtimes:installed:v1:node:{nodeId}.
func (s *Service) UninstallVersion(
	ctx context.Context,
	principal httpkit.Principal,
	nodeID string,
	providerID ProviderID,
	version string,
	opts UninstallOptions,
) error {
	if err := s.requireManagePermission(ctx, principal); err != nil {
		return err
	}
	if err := validateNodeID(nodeID); err != nil {
		return err
	}
	if err := validateVersion(version); err != nil {
		return err
	}
	prov, err := s.registry.Get(providerID)
	if err != nil {
		return err
	}

	if !opts.Force {
		if s.usageCounter == nil {
			return fmt.Errorf("%w: runtime usage counter is not configured", ErrRuntimeInUse)
		}
		blocking, err := s.usageCounter.CountDependentApps(ctx, nodeID, string(providerID), version)
		if err != nil {
			return fmt.Errorf("runtimes: check dependent applications: %w", err)
		}
		if len(blocking) > 0 {
			sorted := make([]string, len(blocking))
			copy(sorted, blocking)
			sort.Strings(sorted)
			return &RuntimeInUseError{
				NodeID:         nodeID,
				ProviderID:     providerID,
				Version:        version,
				BlockingAppIDs: sorted,
			}
		}
	}

	nodeClient, err := s.getNodeClient(ctx, nodeID)
	if err != nil {
		return err
	}

	if err := prov.UninstallVersion(ctx, nodeClient, version, opts); err != nil {
		return err
	}

	return s.runInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.DeleteInstalled(ctx, nodeID, providerID, version); err != nil {
			return err
		}
		if tx != nil {
			tx.DeferEvict([]string{InstalledCacheKey(nodeID)}, []string{NodeInstalledTag(nodeID)})
		}
		return nil
	})
}

// UpdateMatrixOverride persists a compatibility matrix override and schedules post-commit
// eviction of runtimes:catalog:v1:matrix (propagated to sibling replicas via Pub/Sub).
func (s *Service) UpdateMatrixOverride(ctx context.Context, principal httpkit.Principal, entry DistroCompatibilityMatrix) error {
	if err := s.requireManagePermission(ctx, principal); err != nil {
		return err
	}
	if !entry.ProviderID.Valid() {
		return fmt.Errorf("%w: %q", ErrInvalidProviderID, entry.ProviderID)
	}
	if strings.TrimSpace(entry.DistroID) == "" || strings.TrimSpace(entry.DistroVersion) == "" || strings.TrimSpace(entry.Arch) == "" || !entry.Support.Valid() {
		return fmt.Errorf("%w: distro_id, distro_version, arch, and valid support level are required", ErrInvalidInput)
	}

	return s.runInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.UpsertMatrixOverride(ctx, entry); err != nil {
			return err
		}
		if tx != nil {
			tx.DeferEvict([]string{MatrixCacheKey}, []string{TagCatalog})
		}
		return nil
	})
}

func (s *Service) requireManagePermission(ctx context.Context, principal httpkit.Principal) error {
	if principal.UserID == "" {
		return ErrUnauthorized
	}
	if s.authorizer == nil {
		return fmt.Errorf("%w: authorizer not configured", ErrForbidden)
	}
	allowed, err := s.authorizer.HasPermission(ctx, principal, PermissionRuntimesManage)
	if err != nil {
		return err
	}
	if !allowed {
		return fmt.Errorf("%w: missing permission %s", ErrForbidden, PermissionRuntimesManage)
	}
	return nil
}

func (s *Service) getNodeClient(ctx context.Context, nodeID string) (NodeClient, error) {
	if s.nodeFactory == nil {
		return nil, fmt.Errorf("%w: node client factory not configured", ErrInvalidInput)
	}
	return s.nodeFactory.ClientForNode(ctx, nodeID)
}

func (s *Service) runInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error {
	if s.tx == nil {
		return fn(ctx, nil)
	}
	return s.tx.RunInTx(ctx, fn)
}

func validateNodeID(nodeID string) error {
	if nodeID == "" || strings.Contains(nodeID, "..") || !nodeIDPattern.MatchString(nodeID) {
		return fmt.Errorf("%w: invalid node_id %q", ErrInvalidInput, nodeID)
	}
	return nil
}

func validateVersion(version string) error {
	if version == "" || strings.Contains(version, "..") || !versionPattern.MatchString(version) {
		return fmt.Errorf("%w: invalid runtime version %q", ErrInvalidInput, version)
	}
	return nil
}
