package addons

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/coordination"
	"github.com/hosting-panel/hosting-panel/internal/platform/eventbus"
	"github.com/hosting-panel/hosting-panel/internal/platform/telemetry"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

const defaultHealthProbeTimeout = 2 * time.Second

// RegistryConfig configures the microkernel Addon Lifecycle Manager.
type RegistryConfig struct {
	Store                       Store
	Migrator                    *SchemaMigrator
	Verifier                    *SignatureVerifier
	RequireSignatureForExternal bool
	BreakerConfig               BreakerConfig
	HookBus                     *HookBus
	Cache                       *cache.TwoTierCache
	CacheInvalidator            cache.Invalidator
	EventBus                    *eventbus.Bus
	OutboxPublisher             func(ctx context.Context, evt sdk.OutboxEvent) error
	Telemetry                   *telemetry.Registry
	Logger                      *slog.Logger
	Clock                       coordination.Clock
	// RegisterPermissions wires addon-declared permissions into tenancy (e.g. tenancy.RegisterPermissions).
	RegisterPermissions func(perms ...string) error
	// UnregisterPermissions removes addon-declared permissions on Uninstall (e.g. tenancy.UnregisterPermissions).
	UnregisterPermissions func(perms ...string)
	// AddonConfigs supplies optional immutable per-addon key/value config maps.
	AddonConfigs map[string]map[string]string
}

// AddonView is the API-safe snapshot returned by List, Get, Install, Enable, and Disable.
type AddonView struct {
	ID           string             `json:"id"`
	Name         string             `json:"name"`
	Version      string             `json:"version"`
	Tier         sdk.AddonTier      `json:"tier"`
	Core         bool               `json:"core"`
	Description  string             `json:"description,omitempty"`
	Author       string             `json:"author,omitempty"`
	Status       sdk.AddonStatus    `json:"status"`
	Health       sdk.HealthStatus   `json:"health"`
	Breaker      BreakerSnapshot    `json:"breaker"`
	Capabilities sdk.CapabilitySpec `json:"capabilities"`
	Dependencies []string           `json:"dependencies,omitempty"`
	LastError    string             `json:"last_error,omitempty"`
	InstalledAt  time.Time          `json:"installed_at"`
	UpdatedAt    time.Time          `json:"updated_at"`
}

// AddonHealthSummary is a compact per-addon status record included in HealthReport.
type AddonHealthSummary struct {
	ID           string          `json:"id"`
	Tier         sdk.AddonTier   `json:"tier"`
	Status       sdk.AddonStatus `json:"status"`
	Health       sdk.HealthState `json:"health"`
	BreakerState BreakerState    `json:"breaker_state"`
	Message      string          `json:"message,omitempty"`
}

// HealthReport aggregates addon runtime health for /readyz and observability dashboards.
type HealthReport struct {
	Healthy        int                  `json:"healthy"`
	Degraded       int                  `json:"degraded"`
	Isolated       int                  `json:"isolated"`
	Disabled       int                  `json:"disabled"`
	Total          int                  `json:"total"`
	SafeMode       bool                 `json:"safe_mode"`
	DegradedAddons []string             `json:"degraded_addons,omitempty"`
	IsolatedAddons []string             `json:"isolated_addons,omitempty"`
	Addons         []AddonHealthSummary `json:"addons,omitempty"`
}

// UIAddonMetadata exposes enabled addon identity and capabilities in GET /api/v1/ui/manifest.
type UIAddonMetadata struct {
	ID           string             `json:"id"`
	Name         string             `json:"name"`
	Version      string             `json:"version"`
	Tier         sdk.AddonTier      `json:"tier"`
	Status       sdk.AddonStatus    `json:"status"`
	Capabilities sdk.CapabilitySpec `json:"capabilities"`
}

// UIManifest is returned by Registry.UIManifest and GET /api/v1/ui/manifest.
type UIManifest struct {
	SafeMode    bool                                      `json:"safe_mode"`
	GeneratedAt time.Time                                 `json:"generated_at"`
	Addons      []UIAddonMetadata                         `json:"addons"`
	Slots       map[sdk.UISlotID][]sdk.UISlotContribution `json:"slots"`
}

type addonEntry struct {
	addon       sdk.Addon
	manifest    sdk.AddonManifest
	breaker     *AddonBreaker
	routeMux    *http.ServeMux
	routesByKey map[string]sdk.RouteSpec
	status      sdk.AddonStatus
	health      sdk.HealthStatus
	lastError   string
	initialized bool
	started     bool
	installedAt time.Time
	updatedAt   time.Time
}

// Registry manages addon registration, persistence, isolated migrations, lifecycle transitions,
// fault isolation, sync hooks, health aggregation, and permission-filtered UI manifests.
type Registry struct {
	cfg      RegistryConfig
	store    Store
	hookBus  *HookBus
	logger   *slog.Logger
	clock    coordination.Clock

	mu       sync.RWMutex
	entries  map[string]*addonEntry
	safeMode bool
}

// NewRegistry constructs a microkernel addon Registry.
func NewRegistry(cfg RegistryConfig) *Registry {
	store := cfg.Store
	if store == nil {
		store = NewMemoryStore()
	}
	hookBus := cfg.HookBus
	if hookBus == nil {
		hookBus = NewHookBus(HookBusConfig{Clock: cfg.Clock})
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	clk := cfg.Clock
	if clk == nil {
		clk = coordination.SystemClock{}
	}
	if cfg.BreakerConfig.Clock == nil {
		cfg.BreakerConfig.Clock = clk
	}
	if cfg.BreakerConfig.Telemetry == nil && cfg.Telemetry != nil {
		cfg.BreakerConfig.Telemetry = cfg.Telemetry
	}
	return &Registry{
		cfg:     cfg,
		store:   store,
		hookBus: hookBus,
		logger:  logger,
		clock:   clk,
		entries: make(map[string]*addonEntry),
	}
}

// HookBus returns the Registry's bounded-timeout sync lifecycle hook bus.
func (r *Registry) HookBus() *HookBus {
	return r.hookBus
}

// SafeMode reports whether the Registry is currently operating in safe mode.
func (r *Registry) SafeMode() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.safeMode
}

// Register validates and registers addon in-memory without starting it.
// Use Install, Enable, or StartAll to transition lifecycle state.
func (r *Registry) Register(addon sdk.Addon) error {
	if err := ValidateAddon(addon); err != nil {
		return err
	}
	m := addon.Manifest()
	if err := r.verifyManifestSignature(m); err != nil {
		return err
	}

	routeMux, routesByKey, err := buildAddonRouteMux(addon.Routes())
	if err != nil {
		return err
	}

	now := r.clock.Now().UTC()
	entry := &addonEntry{
		addon:       addon,
		manifest:    m,
		breaker:     NewAddonBreaker(m.ID, r.cfg.BreakerConfig),
		routeMux:    routeMux,
		routesByKey: routesByKey,
		status:      sdk.StatusInstalled,
		health:      sdk.HealthStatus{State: sdk.HealthUnknown, CheckedAt: now},
		installedAt: now,
		updatedAt:   now,
	}

	r.mu.Lock()
	if _, exists := r.entries[m.ID]; exists {
		r.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrAddonAlreadyRegistered, m.ID)
	}
	r.entries[m.ID] = entry
	r.mu.Unlock()

	if r.cfg.RegisterPermissions != nil && len(m.Capabilities.Permissions) > 0 {
		if err := r.cfg.RegisterPermissions(m.Capabilities.Permissions...); err != nil {
			r.mu.Lock()
			delete(r.entries, m.ID)
			r.mu.Unlock()
			return fmt.Errorf("addons: register permissions for %q: %w", m.ID, err)
		}
	}

	return nil
}

// Install validates, verifies signature, checks installed dependencies, runs isolated schema
// migrations (if applicable), registers dynamic permissions, and persists the addon record.
func (r *Registry) Install(ctx context.Context, addon sdk.Addon) (AddonView, error) {
	if err := ValidateAddon(addon); err != nil {
		return AddonView{}, err
	}
	m := addon.Manifest()
	if err := r.verifyManifestSignature(m); err != nil {
		return AddonView{}, err
	}

	// Verify declared dependencies are already registered.
	r.mu.RLock()
	if _, exists := r.entries[m.ID]; exists {
		r.mu.RUnlock()
		return AddonView{}, fmt.Errorf("%w: %s", ErrAddonAlreadyRegistered, m.ID)
	}
	for _, dep := range m.Dependencies {
		if _, ok := r.entries[dep]; !ok {
			r.mu.RUnlock()
			return AddonView{}, fmt.Errorf("%w: addon %q requires %q", ErrDependencyMissing, m.ID, dep)
		}
	}
	r.mu.RUnlock()

	// Run isolated per-addon schema migrations before committing registration.
	if err := r.runMigrationsIfNeeded(ctx, addon, m); err != nil {
		return AddonView{}, err
	}

	if err := r.Register(addon); err != nil {
		return AddonView{}, err
	}

	rec, err := r.persistEntryRecord(ctx, m, sdk.StatusInstalled, sdk.HealthUnknown, "")
	if err != nil {
		r.mu.Lock()
		delete(r.entries, m.ID)
		r.mu.Unlock()
		if r.cfg.UnregisterPermissions != nil && len(m.Capabilities.Permissions) > 0 {
			r.cfg.UnregisterPermissions(m.Capabilities.Permissions...)
		}
		return AddonView{}, err
	}

	r.mu.Lock()
	entry := r.entries[m.ID]
	entry.installedAt = rec.InstalledAt
	entry.updatedAt = rec.UpdatedAt
	view := r.buildViewLocked(entry)
	r.mu.Unlock()
	return view, nil
}

// Enable initializes (if needed), runs isolated migrations, starts the addon inside its
// panic-safe breaker, registers sync hooks, and marks it enabled in the Store.
func (r *Registry) Enable(ctx context.Context, id string) (AddonView, error) {
	r.mu.RLock()
	entry, ok := r.entries[id]
	if !ok {
		r.mu.RUnlock()
		return AddonView{}, fmt.Errorf("%w: %s", ErrAddonNotFound, id)
	}
	// Ensure dependencies are currently enabled.
	for _, dep := range entry.manifest.Dependencies {
		depEntry, depOK := r.entries[dep]
		if !depOK || depEntry.status != sdk.StatusEnabled {
			r.mu.RUnlock()
			return AddonView{}, fmt.Errorf("%w: addon %q requires enabled dependency %q", ErrDependencyMissing, id, dep)
		}
	}
	addon := entry.addon
	manifest := entry.manifest
	breaker := entry.breaker
	alreadyInit := entry.initialized
	r.mu.RUnlock()

	if err := r.runMigrationsIfNeeded(ctx, addon, manifest); err != nil {
		return AddonView{}, err
	}

	if r.cfg.RegisterPermissions != nil && len(manifest.Capabilities.Permissions) > 0 {
		if err := r.cfg.RegisterPermissions(manifest.Capabilities.Permissions...); err != nil {
			return AddonView{}, fmt.Errorf("addons: register permissions for %q: %w", id, err)
		}
	}

	// Operator explicitly enabling resets a previously isolated breaker so startup can proceed.
	breaker.Reset()

	if !alreadyInit {
		host := buildHostServices(id, manifest, r.cfg)
		if err := breaker.Execute(ctx, func(runCtx context.Context) error {
			return addon.Init(runCtx, host)
		}); err != nil {
			r.markFailure(ctx, entry, err)
			return AddonView{}, fmt.Errorf("addons: init %q: %w", id, err)
		}
	}

	if err := breaker.Execute(ctx, func(runCtx context.Context) error {
		return addon.Start(runCtx)
	}); err != nil {
		r.markFailure(ctx, entry, err)
		return AddonView{}, fmt.Errorf("addons: start %q: %w", id, err)
	}

	// Register sync hooks cleanly (replace any stale registrations for this addon).
	r.hookBus.UnregisterAddon(id)
	for _, h := range addon.SyncHooks() {
		if err := r.hookBus.Register(id, h, breaker); err != nil {
			r.hookBus.UnregisterAddon(id)
			_ = r.stopAddonSafe(ctx, entry)
			r.markFailure(ctx, entry, err)
			return AddonView{}, err
		}
	}

	health := r.probeHealthSafe(ctx, entry)
	if !health.State.IsValid() || health.State == sdk.HealthUnknown {
		health.State = sdk.HealthHealthy
	}

	rec, err := r.persistEntryRecord(ctx, manifest, sdk.StatusEnabled, health.State, "")
	if err != nil {
		r.hookBus.UnregisterAddon(id)
		_ = r.stopAddonSafe(ctx, entry)
		return AddonView{}, err
	}

	r.mu.Lock()
	entry.initialized = true
	entry.started = true
	entry.status = sdk.StatusEnabled
	entry.health = health
	entry.lastError = ""
	entry.installedAt = rec.InstalledAt
	entry.updatedAt = rec.UpdatedAt
	view := r.buildViewLocked(entry)
	r.mu.Unlock()

	return view, nil
}

// Disable unregisters the addon's sync hooks, calls Stop inside a panic-safe boundary,
// and persists status = disabled.
func (r *Registry) Disable(ctx context.Context, id string) (AddonView, error) {
	r.mu.Lock()
	entry, ok := r.entries[id]
	if !ok {
		r.mu.Unlock()
		return AddonView{}, fmt.Errorf("%w: %s", ErrAddonNotFound, id)
	}
	// Reject disabling an addon while an enabled dependent relies on it.
	for otherID, other := range r.entries {
		if otherID == id || other.status != sdk.StatusEnabled {
			continue
		}
		for _, dep := range other.manifest.Dependencies {
			if dep == id {
				r.mu.Unlock()
				return AddonView{}, fmt.Errorf("%w: enabled addon %q depends on %q", ErrDependencyConflict, otherID, id)
			}
		}
	}
	wasStarted := entry.started
	manifest := entry.manifest
	r.mu.Unlock()

	r.hookBus.UnregisterAddon(id)

	var stopErr error
	if wasStarted {
		stopErr = r.stopAddonSafe(ctx, entry)
	}

	lastErr := ""
	if stopErr != nil {
		lastErr = stopErr.Error()
	}

	rec, persistErr := r.persistEntryRecord(ctx, manifest, sdk.StatusDisabled, sdk.HealthUnknown, lastErr)
	if persistErr != nil {
		return AddonView{}, persistErr
	}

	r.mu.Lock()
	entry.started = false
	entry.status = sdk.StatusDisabled
	entry.health = sdk.HealthStatus{State: sdk.HealthUnknown, Message: "disabled", CheckedAt: r.clock.Now().UTC()}
	entry.lastError = lastErr
	entry.updatedAt = rec.UpdatedAt
	view := r.buildViewLocked(entry)
	r.mu.Unlock()

	if stopErr != nil {
		return view, stopErr
	}
	return view, nil
}

// Uninstall disables (if running), verifies no dependents exist, unregisters dynamic
// permissions, deletes the record from Store, and removes the addon from Registry.
func (r *Registry) Uninstall(ctx context.Context, id string) error {
	r.mu.RLock()
	entry, ok := r.entries[id]
	if !ok {
		r.mu.RUnlock()
		return fmt.Errorf("%w: %s", ErrAddonNotFound, id)
	}
	for otherID, other := range r.entries {
		if otherID == id {
			continue
		}
		for _, dep := range other.manifest.Dependencies {
			if dep == id {
				r.mu.RUnlock()
				return fmt.Errorf("%w: addon %q depends on %q", ErrDependencyConflict, otherID, id)
			}
		}
	}
	wasStarted := entry.started
	perms := append([]string(nil), entry.manifest.Capabilities.Permissions...)
	r.mu.RUnlock()

	r.hookBus.UnregisterAddon(id)
	if wasStarted {
		_ = r.stopAddonSafe(ctx, entry)
	}

	if err := r.store.Delete(ctx, id); err != nil && !errors.Is(err, ErrAddonNotFound) {
		return err
	}

	r.mu.Lock()
	delete(r.entries, id)
	r.mu.Unlock()

	if r.cfg.UnregisterPermissions != nil && len(perms) > 0 {
		r.cfg.UnregisterPermissions(perms...)
	}
	return nil
}

// List returns all registered addons ordered deterministically by ID.
func (r *Registry) List(ctx context.Context) ([]AddonView, error) {
	r.mu.RLock()
	entries := make([]*addonEntry, 0, len(r.entries))
	for _, e := range r.entries {
		entries = append(entries, e)
	}
	r.mu.RUnlock()

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].manifest.ID < entries[j].manifest.ID
	})

	views := make([]AddonView, 0, len(entries))
	for _, e := range entries {
		views = append(views, r.buildLiveView(ctx, e))
	}
	return views, nil
}

// Get returns the AddonView for a single registered addon.
func (r *Registry) Get(ctx context.Context, id string) (AddonView, error) {
	r.mu.RLock()
	entry, ok := r.entries[id]
	r.mu.RUnlock()
	if !ok {
		return AddonView{}, fmt.Errorf("%w: %s", ErrAddonNotFound, id)
	}
	return r.buildLiveView(ctx, entry), nil
}

// HealthReport probes all registered addons with panic containment and bounded timeouts,
// returning counts and degraded/isolated addon lists suitable for /readyz.
func (r *Registry) HealthReport(ctx context.Context) HealthReport {
	r.mu.RLock()
	safeMode := r.safeMode
	entries := make([]*addonEntry, 0, len(r.entries))
	for _, e := range r.entries {
		entries = append(entries, e)
	}
	r.mu.RUnlock()

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].manifest.ID < entries[j].manifest.ID
	})

	report := HealthReport{
		Total:    len(entries),
		SafeMode: safeMode,
		Addons:   make([]AddonHealthSummary, 0, len(entries)),
	}

	for _, e := range entries {
		view := r.buildLiveView(ctx, e)
		summary := AddonHealthSummary{
			ID:           view.ID,
			Tier:         view.Tier,
			Status:       view.Status,
			Health:       view.Health.State,
			BreakerState: view.Breaker.State,
			Message:      view.Health.Message,
		}
		if summary.Message == "" && view.LastError != "" {
			summary.Message = view.LastError
		}
		report.Addons = append(report.Addons, summary)

		switch {
		case view.Status == sdk.StatusDisabled || view.Status == sdk.StatusInstalled:
			report.Disabled++
		case view.Breaker.State == BreakerIsolated || view.Status == sdk.StatusIsolated || view.Health.State == sdk.HealthIsolated:
			report.Isolated++
			report.IsolatedAddons = append(report.IsolatedAddons, view.ID)
		case view.Breaker.State == BreakerDegraded || view.Status == sdk.StatusDegraded || view.Health.State == sdk.HealthDegraded:
			report.Degraded++
			report.DegradedAddons = append(report.DegradedAddons, view.ID)
		default:
			report.Healthy++
		}
	}

	return report
}

// StartAll starts registered addons in topological dependency order.
// When safeMode is true, non-core addons remain disabled/skipped while core built-in addons start.
// Failures in non-core addons are fault-isolated (marked degraded/isolated) without aborting kernel boot.
func (r *Registry) StartAll(ctx context.Context, safeMode bool) error {
	r.mu.Lock()
	r.safeMode = safeMode
	order, err := r.topoSortLocked()
	r.mu.Unlock()
	if err != nil {
		return err
	}

	// Consult persisted statuses so operator-disabled addons stay disabled across restarts.
	persisted := make(map[string]AddonRecord)
	if records, listErr := r.store.List(ctx); listErr == nil {
		for _, rec := range records {
			persisted[rec.ID] = rec
		}
	}

	var coreErrs []error
	for _, id := range order {
		if err := ctx.Err(); err != nil {
			return err
		}

		r.mu.RLock()
		entry, ok := r.entries[id]
		r.mu.RUnlock()
		if !ok {
			continue
		}

		isCore := entry.manifest.Core && entry.manifest.Tier == sdk.TierBuiltIn

		// In safe mode, keep non-core addons disabled/skipped in-memory ONLY without
		// overwriting persisted status in core_addons, so a subsequent normal boot
		// automatically restores previously enabled non-core addons.
		if safeMode && !isCore {
			r.mu.Lock()
			entry.status = sdk.StatusDisabled
			entry.started = false
			entry.health = sdk.HealthStatus{
				State:     sdk.HealthUnknown,
				Message:   "skipped in safe mode",
				CheckedAt: r.clock.Now().UTC(),
			}
			if rec, exists := persisted[id]; exists {
				entry.installedAt = rec.InstalledAt
				entry.updatedAt = rec.UpdatedAt
			}
			r.mu.Unlock()
			continue
		}

		// Respect explicit operator disable persisted in core_addons (for non-core addons).
		if rec, exists := persisted[id]; exists && rec.Status == sdk.StatusDisabled && !isCore {
			r.mu.Lock()
			entry.status = sdk.StatusDisabled
			entry.installedAt = rec.InstalledAt
			entry.updatedAt = rec.UpdatedAt
			r.mu.Unlock()
			continue
		}

		if _, enableErr := r.Enable(ctx, id); enableErr != nil {
			r.logger.Error("addon failed to start", "addon_id", id, "core", isCore, "error", enableErr)
			if isCore {
				coreErrs = append(coreErrs, fmt.Errorf("core addon %q: %w", id, enableErr))
			}
		}
	}

	return errors.Join(coreErrs...)
}

// StopAll gracefully stops all running addons in reverse topological dependency order.
func (r *Registry) StopAll(ctx context.Context) error {
	r.mu.RLock()
	order, err := r.topoSortLocked()
	if err != nil {
		// Fall back to alphabetical order if graph has an issue during shutdown.
		order = make([]string, 0, len(r.entries))
		for id := range r.entries {
			order = append(order, id)
		}
		sort.Strings(order)
	}
	r.mu.RUnlock()

	var errs []error
	for i := len(order) - 1; i >= 0; i-- {
		id := order[i]
		r.mu.RLock()
		entry, ok := r.entries[id]
		if !ok || !entry.started {
			r.mu.RUnlock()
			continue
		}
		r.mu.RUnlock()

		r.hookBus.UnregisterAddon(id)
		if stopErr := r.stopAddonSafe(ctx, entry); stopErr != nil {
			errs = append(errs, fmt.Errorf("stop addon %q: %w", id, stopErr))
		}
		r.mu.Lock()
		entry.started = false
		r.mu.Unlock()
	}
	return errors.Join(errs...)
}

// UIManifest builds the active, permission-filtered micro-frontend slot manifest
// from all currently enabled (non-isolated) addons.
func (r *Registry) UIManifest(_ context.Context, userPerms []string) UIManifest {
	permSet := make(map[string]struct{}, len(userPerms))
	hasWildcard := false
	for _, p := range userPerms {
		trimmed := strings.TrimSpace(p)
		if trimmed == "*" {
			hasWildcard = true
		}
		if trimmed != "" {
			permSet[trimmed] = struct{}{}
		}
	}

	r.mu.RLock()
	safeMode := r.safeMode
	entries := make([]*addonEntry, 0, len(r.entries))
	for _, e := range r.entries {
		entries = append(entries, e)
	}
	r.mu.RUnlock()

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].manifest.ID < entries[j].manifest.ID
	})

	manifest := UIManifest{
		SafeMode:    safeMode,
		GeneratedAt: r.clock.Now().UTC(),
		Addons:      make([]UIAddonMetadata, 0, len(entries)),
		Slots:       make(map[sdk.UISlotID][]sdk.UISlotContribution),
	}

	for _, e := range entries {
		r.mu.RLock()
		status := e.status
		m := e.manifest
		addon := e.addon
		breakerState := e.breaker.State()
		r.mu.RUnlock()

		if status != sdk.StatusEnabled || breakerState == BreakerIsolated {
			continue
		}

		manifest.Addons = append(manifest.Addons, UIAddonMetadata{
			ID:           m.ID,
			Name:         m.Name,
			Version:      m.Version,
			Tier:         m.Tier,
			Status:       status,
			Capabilities: m.Capabilities,
		})

		for _, ui := range addon.UISlots() {
			if ui.RequiredPermission != "" && !hasWildcard {
				if _, ok := permSet[ui.RequiredPermission]; !ok {
					continue
				}
			}
			contrib := ui
			contrib.AddonID = m.ID
			if ui.Schema != nil {
				copied := make(map[string]any, len(ui.Schema))
				maps.Copy(copied, ui.Schema)
				contrib.Schema = copied
			}
			manifest.Slots[contrib.Slot] = append(manifest.Slots[contrib.Slot], contrib)
		}
	}

	for slotID := range manifest.Slots {
		list := manifest.Slots[slotID]
		sort.Slice(list, func(i, j int) bool {
			if list[i].Order != list[j].Order {
				return list[i].Order < list[j].Order
			}
			if list[i].AddonID != list[j].AddonID {
				return list[i].AddonID < list[j].AddonID
			}
			return list[i].ID < list[j].ID
		})
		manifest.Slots[slotID] = list
	}

	return manifest
}

func (r *Registry) lookupEntry(id string) (*addonEntry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[id]
	return e, ok
}

func (r *Registry) verifyManifestSignature(m sdk.AddonManifest) error {
	if m.Signature != nil {
		if r.cfg.Verifier == nil {
			return fmt.Errorf("%w: manifest %q carries a signature but no SignatureVerifier is configured", ErrInvalidSignature, m.ID)
		}
		return r.cfg.Verifier.VerifyManifest(m)
	}
	if r.cfg.RequireSignatureForExternal && m.Tier != sdk.TierBuiltIn {
		return fmt.Errorf("%w: external addon %q (tier=%s) requires a valid Ed25519 signature", ErrInvalidSignature, m.ID, m.Tier)
	}
	return nil
}

func (r *Registry) runMigrationsIfNeeded(ctx context.Context, addon sdk.Addon, m sdk.AddonManifest) error {
	mp, ok := addon.(sdk.MigrationProvider)
	if !ok {
		return nil
	}
	specs := mp.Migrations()
	if len(specs) == 0 {
		return nil
	}
	if m.Capabilities.DBSchema == "" {
		return fmt.Errorf("%w: addon %q supplies migrations without declaring capabilities.db_schema", ErrInvalidManifest, m.ID)
	}
	if r.cfg.Migrator == nil {
		// Still statically validate schema name & migration SQL fail-closed even without a live DB.
		if err := ValidateSchemaName(m.ID, m.Capabilities.DBSchema); err != nil {
			return err
		}
		for _, spec := range specs {
			if err := ValidateMigrationSQL(m.Capabilities.DBSchema, spec.SQL); err != nil {
				return err
			}
		}
		return nil
	}
	_, err := r.cfg.Migrator.Migrate(ctx, m.ID, m.Capabilities.DBSchema, specs)
	return err
}

func (r *Registry) persistEntryRecord(
	ctx context.Context,
	m sdk.AddonManifest,
	status sdk.AddonStatus,
	health sdk.HealthState,
	lastErr string,
) (AddonRecord, error) {
	manifestJSON, err := json.Marshal(m)
	if err != nil {
		return AddonRecord{}, fmt.Errorf("addons: marshal manifest %q: %w", m.ID, err)
	}
	capsJSON, err := json.Marshal(m.Capabilities)
	if err != nil {
		return AddonRecord{}, fmt.Errorf("addons: marshal capabilities %q: %w", m.ID, err)
	}
	now := r.clock.Now().UTC()
	return r.store.Upsert(ctx, AddonRecord{
		ID:               m.ID,
		Name:             m.Name,
		Version:          m.Version,
		Tier:             m.Tier,
		Status:           status,
		ManifestJSON:     manifestJSON,
		CapabilitiesJSON: capsJSON,
		HealthStatus:     health,
		LastError:        lastErr,
		UpdatedAt:        now,
	})
}

func (r *Registry) markFailure(ctx context.Context, entry *addonEntry, err error) {
	breakerState := entry.breaker.State()
	nextStatus := sdk.StatusDegraded
	nextHealth := sdk.HealthDegraded
	if breakerState == BreakerIsolated {
		nextStatus = sdk.StatusIsolated
		nextHealth = sdk.HealthIsolated
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}

	r.mu.Lock()
	entry.status = nextStatus
	entry.health = sdk.HealthStatus{
		State:     nextHealth,
		Message:   msg,
		CheckedAt: r.clock.Now().UTC(),
	}
	entry.lastError = msg
	entry.updatedAt = r.clock.Now().UTC()
	manifest := entry.manifest
	r.mu.Unlock()

	_, _ = r.persistEntryRecord(ctx, manifest, nextStatus, nextHealth, msg)
}

func (r *Registry) stopAddonSafe(ctx context.Context, entry *addonEntry) (retErr error) {
	defer func() {
		if rec := recover(); rec != nil {
			retErr = &PanicError{
				AddonID: entry.manifest.ID,
				Value:   rec,
			}
		}
	}()
	return entry.addon.Stop(ctx)
}

func (r *Registry) probeHealthSafe(ctx context.Context, entry *addonEntry) sdk.HealthStatus {
	probeCtx, cancel := context.WithTimeout(ctx, defaultHealthProbeTimeout)
	defer cancel()

	var status sdk.HealthStatus
	var panicked bool
	var panicVal any

	done := make(chan struct{})
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				panicked = true
				panicVal = rec
			}
			close(done)
		}()
		status = entry.addon.Health(probeCtx)
	}()

	select {
	case <-done:
		if panicked {
			entry.breaker.RecordExternalFailure(&PanicError{AddonID: entry.manifest.ID, Value: panicVal}, true)
			return sdk.HealthStatus{
				State:     sdk.HealthDegraded,
				Message:   fmt.Sprintf("health probe panicked: %v", panicVal),
				CheckedAt: r.clock.Now().UTC(),
			}
		}
		if !status.State.IsValid() {
			status.State = sdk.HealthUnknown
		}
		if status.CheckedAt.IsZero() {
			status.CheckedAt = r.clock.Now().UTC()
		}
		return status
	case <-probeCtx.Done():
		return sdk.HealthStatus{
			State:     sdk.HealthDegraded,
			Message:   "health probe timed out",
			CheckedAt: r.clock.Now().UTC(),
		}
	}
}

func (r *Registry) buildLiveView(ctx context.Context, entry *addonEntry) AddonView {
	r.mu.RLock()
	started := entry.started
	status := entry.status
	r.mu.RUnlock()

	var liveHealth sdk.HealthStatus
	if started && status == sdk.StatusEnabled {
		liveHealth = r.probeHealthSafe(ctx, entry)
	}

	r.mu.Lock()
	if started && status == sdk.StatusEnabled {
		entry.health = liveHealth
	}
	view := r.buildViewLocked(entry)
	r.mu.Unlock()
	return view
}

func (r *Registry) buildViewLocked(entry *addonEntry) AddonView {
	breakerSnap := entry.breaker.Snapshot()
	effectiveStatus := entry.status
	effectiveHealth := entry.health

	if effectiveStatus == sdk.StatusEnabled {
		switch breakerSnap.State {
		case BreakerIsolated:
			effectiveStatus = sdk.StatusIsolated
			effectiveHealth.State = sdk.HealthIsolated
			if effectiveHealth.Message == "" {
				effectiveHealth.Message = breakerSnap.LastError
			}
		case BreakerDegraded:
			effectiveStatus = sdk.StatusDegraded
			if effectiveHealth.State == sdk.HealthHealthy || effectiveHealth.State == sdk.HealthUnknown {
				effectiveHealth.State = sdk.HealthDegraded
			}
		}
	}

	lastErr := entry.lastError
	if lastErr == "" && breakerSnap.State != BreakerHealthy {
		lastErr = breakerSnap.LastError
	}

	return AddonView{
		ID:           entry.manifest.ID,
		Name:         entry.manifest.Name,
		Version:      entry.manifest.Version,
		Tier:         entry.manifest.Tier,
		Core:         entry.manifest.Core,
		Description:  entry.manifest.Description,
		Author:       entry.manifest.Author,
		Status:       effectiveStatus,
		Health:       effectiveHealth,
		Breaker:      breakerSnap,
		Capabilities: entry.manifest.Capabilities,
		Dependencies: append([]string(nil), entry.manifest.Dependencies...),
		LastError:    lastErr,
		InstalledAt:  entry.installedAt,
		UpdatedAt:    entry.updatedAt,
	}
}

func (r *Registry) topoSortLocked() ([]string, error) {
	ids := make([]string, 0, len(r.entries))
	for id := range r.entries {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	color := make(map[string]int, len(ids))
	order := make([]string, 0, len(ids))

	var dfs func(id string) error
	dfs = func(id string) error {
		color[id] = visiting
		entry := r.entries[id]
		deps := append([]string(nil), entry.manifest.Dependencies...)
		sort.Strings(deps)
		for _, dep := range deps {
			if _, ok := r.entries[dep]; !ok {
				return fmt.Errorf("%w: addon %q depends on unregistered addon %q", ErrDependencyMissing, id, dep)
			}
			switch color[dep] {
			case visiting:
				return fmt.Errorf("%w: %q <-> %q", ErrDependencyCycle, id, dep)
			case unvisited:
				if err := dfs(dep); err != nil {
					return err
				}
			}
		}
		color[id] = visited
		order = append(order, id)
		return nil
	}

	for _, id := range ids {
		if color[id] == unvisited {
			if err := dfs(id); err != nil {
				return nil, err
			}
		}
	}
	return order, nil
}
