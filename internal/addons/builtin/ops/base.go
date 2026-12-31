package ops

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

const (
	// Version is the semantic version shared by all built-in Tier-1 operational domain addons.
	Version = "1.0.0"
	// MinCoreVersion is the minimum control-plane kernel version required by built-in ops addons.
	MinCoreVersion = "1.0.0"
	// Author identifies first-party built-in addons maintained by Hosting Panel Core.
	Author = "Hosting Panel Core"
)

// Canonical addon IDs for all 8 built-in Tier-1 operational domains.
const (
	IDFiles         = "builtin-files"
	IDAccess        = "builtin-access"
	IDDomains       = "builtin-domains"
	IDCron          = "builtin-cron"
	IDDatabases     = "builtin-databases"
	IDBackups       = "builtin-backups"
	IDSecurity      = "builtin-security"
	IDObservability = "builtin-observability"
)

// HealthProbe checks live readiness for a built-in operational domain service.
// Returning nil reports sdk.HealthHealthy; returning a non-nil error reports sdk.HealthDegraded.
type HealthProbe func(ctx context.Context) error

// StatusResponse is the JSON payload returned by GET /api/v1/addons/<id>/status.
// It is always served fail-closed with Cache-Control: no-store, max-age=0.
type StatusResponse struct {
	AddonID      string             `json:"addon_id"`
	Domain       string             `json:"domain"`
	Name         string             `json:"name"`
	Version      string             `json:"version"`
	Tier         sdk.AddonTier      `json:"tier"`
	Core         bool               `json:"core"`
	ServiceWired bool               `json:"service_wired"`
	Started      bool               `json:"started"`
	Health       sdk.HealthStatus   `json:"health"`
	Capabilities sdk.CapabilitySpec `json:"capabilities"`
	DomainRoutes []string           `json:"domain_routes,omitempty"`
}

type opsAddonConfig struct {
	Domain       string
	Manifest     sdk.AddonManifest
	StatusPerm   string
	DomainRoutes []string
	Service      any
	Probe        HealthProbe
}

type opsAddon struct {
	domain       string
	manifest     sdk.AddonManifest
	statusPerm   string
	domainRoutes []string
	serviceWired bool
	probe        HealthProbe

	mu          sync.RWMutex
	host        sdk.HostServices
	initialized bool
	started     bool
}

func newOpsAddon(cfg opsAddonConfig) sdk.Addon {
	statusPerm := cfg.StatusPerm
	if statusPerm == "" {
		statusPerm = "apps:read"
	}
	return &opsAddon{
		domain:       cfg.Domain,
		manifest:     cloneManifest(cfg.Manifest),
		statusPerm:   statusPerm,
		domainRoutes: slices.Clone(cfg.DomainRoutes),
		serviceWired: isNonNilService(cfg.Service),
		probe:        cfg.Probe,
	}
}

func (a *opsAddon) Manifest() sdk.AddonManifest {
	return cloneManifest(a.manifest)
}

func (a *opsAddon) Init(ctx context.Context, host sdk.HostServices) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	a.host = host
	a.initialized = true
	logger := host.Logger
	a.mu.Unlock()

	if logger != nil {
		logger.Debug("initialized built-in ops addon", "domain", a.domain, "service_wired", a.serviceWired)
	}
	return nil
}

func (a *opsAddon) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	alreadyStarted := a.started
	a.started = true
	logger := a.host.Logger
	telemetry := a.host.Telemetry
	a.mu.Unlock()

	if !alreadyStarted {
		if telemetry != nil {
			telemetry.SetGauge("started", 1)
		}
		if logger != nil {
			logger.Info("started built-in ops addon", "domain", a.domain, "service_wired", a.serviceWired)
		}
	}
	return nil
}

func (a *opsAddon) Stop(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	wasStarted := a.started
	a.started = false
	logger := a.host.Logger
	telemetry := a.host.Telemetry
	a.mu.Unlock()

	if wasStarted {
		if telemetry != nil {
			telemetry.SetGauge("started", 0)
		}
		if logger != nil {
			logger.Info("stopped built-in ops addon", "domain", a.domain)
		}
	}
	return nil
}

func (a *opsAddon) Health(ctx context.Context) sdk.HealthStatus {
	a.mu.RLock()
	started := a.started
	probe := a.probe
	a.mu.RUnlock()

	now := time.Now().UTC()
	details := map[string]string{
		"domain":        a.domain,
		"service_wired": strconv.FormatBool(a.serviceWired),
	}

	if !started {
		return sdk.HealthStatus{
			State:     sdk.HealthUnknown,
			Message:   "addon is not started",
			Details:   details,
			CheckedAt: now,
		}
	}

	if probe != nil {
		if err := probe(ctx); err != nil {
			details["probe"] = "failed"
			return sdk.HealthStatus{
				State:     sdk.HealthDegraded,
				Message:   err.Error(),
				Details:   details,
				CheckedAt: now,
			}
		}
		details["probe"] = "ok"
	}

	return sdk.HealthStatus{
		State:     sdk.HealthHealthy,
		Message:   "operational",
		Details:   details,
		CheckedAt: now,
	}
}

func (a *opsAddon) Routes() []sdk.RouteSpec {
	return []sdk.RouteSpec{
		{
			Method:             http.MethodGet,
			Path:               "/status",
			RequiredPermission: a.statusPerm,
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleStatus,
		},
	}
}

func (a *opsAddon) SyncHooks() []sdk.SyncHookSpec             { return nil }
func (a *opsAddon) AsyncEvents() []sdk.AsyncEventSpec         { return nil }
func (a *opsAddon) WorkflowHandlers() []sdk.WorkflowHandlerSpec { return nil }
func (a *opsAddon) UISlots() []sdk.UISlotContribution         { return nil }

func (a *opsAddon) handleStatus(w http.ResponseWriter, r *http.Request) {
	health := a.Health(r.Context())
	if health.State == sdk.HealthDegraded {
		// Redact raw backend/probe error strings from HTTP /status responses;
		// detailed error diagnostics remain available to kernel/admin Registry.Get.
		health.Message = "domain readiness probe degraded"
	}

	a.mu.RLock()
	started := a.started
	telemetry := a.host.Telemetry
	a.mu.RUnlock()

	if telemetry != nil {
		telemetry.IncCounter("status_requests_total", string(health.State))
	}

	manifest := a.Manifest()
	resp := StatusResponse{
		AddonID:      manifest.ID,
		Domain:       a.domain,
		Name:         manifest.Name,
		Version:      manifest.Version,
		Tier:         manifest.Tier,
		Core:         manifest.Core,
		ServiceWired: a.serviceWired,
		Started:      started,
		Health:       health,
		Capabilities: manifest.Capabilities,
		DomainRoutes: slices.Clone(a.domainRoutes),
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func cloneManifest(m sdk.AddonManifest) sdk.AddonManifest {
	out := m
	out.Dependencies = slices.Clone(m.Dependencies)
	out.Capabilities = sdk.CapabilitySpec{
		DBSchema:    m.Capabilities.DBSchema,
		Permissions: slices.Clone(m.Capabilities.Permissions),
		Routes:      slices.Clone(m.Capabilities.Routes),
		Hooks:       slices.Clone(m.Capabilities.Hooks),
		Events:      slices.Clone(m.Capabilities.Events),
		Workflows:   slices.Clone(m.Capabilities.Workflows),
		AgentOps:    slices.Clone(m.Capabilities.AgentOps),
		UISlots:     slices.Clone(m.Capabilities.UISlots),
	}
	if m.Capabilities.CgroupLimits != nil {
		cl := *m.Capabilities.CgroupLimits
		out.Capabilities.CgroupLimits = &cl
	}
	if m.Signature != nil {
		sig := *m.Signature
		out.Signature = &sig
	}
	return out
}

func isNonNilService(v any) bool {
	if v == nil {
		return false
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return !rv.IsNil()
	default:
		return true
	}
}
