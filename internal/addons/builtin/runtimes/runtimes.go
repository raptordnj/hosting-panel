package runtimes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	modruntimes "github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	runtimeproviders "github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

const (
	// AddonVersion is the canonical semver for built-in Tier-1 runtime provider addons.
	AddonVersion = "1.0.0"
	// MinCoreVersion is the minimum microkernel version required by built-in runtime addons.
	MinCoreVersion = "1.0.0"
	// AddonAuthor identifies first-party built-in addons maintained by the Hosting Panel Core team.
	AddonAuthor = "Hosting Panel Core"
)

// Canonical Tier-1 addon IDs for all 7 built-in runtime providers.
const (
	AddonIDDotNet = "runtime-dotnet"
	AddonIDGo     = "runtime-go"
	AddonIDNodeJS = "runtime-nodejs"
	AddonIDPHP    = "runtime-php"
	AddonIDProxy  = "runtime-proxy"
	AddonIDPython = "runtime-python"
	AddonIDStatic = "runtime-static"
)

// ReadinessCheck is an optional live probe invoked during Addon.Health and /status.
type ReadinessCheck func(ctx context.Context) error

// Deps supplies dependencies for constructing the 7 built-in Tier-1 runtime provider addons.
type Deps struct {
	// Registry is the platform runtimes.Registry containing the 7 RuntimeProvider implementations.
	// When nil, All and RegisterAll construct a default registry populated with all 7 built-in providers.
	Registry *modruntimes.Registry
	// ReadinessCheck optionally adds a live readiness check to Health(ctx) and /status.
	ReadinessCheck ReadinessCheck
}

// StatusResponse is the JSON payload returned by GET /api/v1/addons/<id>/status.
type StatusResponse struct {
	AddonID           string                                  `json:"addon_id"`
	RuntimeID         modruntimes.ProviderID                  `json:"runtime_id"`
	Name              string                                  `json:"name"`
	Version           string                                  `json:"version"`
	Tier              sdk.AddonTier                           `json:"tier"`
	Core              bool                                    `json:"core"`
	UpstreamKind      modruntimes.UpstreamKind                `json:"upstream_kind"`
	ProcessManaged    bool                                    `json:"process_managed"`
	Frameworks        []string                                `json:"frameworks"`
	Capabilities      sdk.CapabilitySpec                      `json:"capabilities"`
	Health            sdk.HealthStatus                        `json:"health"`
	AvailableVersions []modruntimes.AvailableVersion          `json:"available_versions"`
	SupportedDistros  []modruntimes.DistroCompatibilityMatrix `json:"supported_distros"`
}

type runtimeSpec struct {
	addonID        string
	providerID     modruntimes.ProviderID
	name           string
	description    string
	upstreamKind   modruntimes.UpstreamKind
	processManaged bool
	frameworks     []string
	permissions    []string
	agentOps       []string
}

var builtinRuntimeSpecs = []runtimeSpec{
	{
		addonID:        AddonIDPHP,
		providerID:     modruntimes.ProviderPHP,
		name:           "PHP-FPM & Laravel/WordPress",
		description:    "Built-in PHP runtime provider supporting coexisting PHP-FPM 8.2–8.4 pools, Composer v2, Laravel, Symfony, WordPress, and CodeIgniter.",
		upstreamKind:   modruntimes.UpstreamFastCGI,
		processManaged: true,
		frameworks:     []string{"laravel", "symfony", "wordpress", "codeigniter", "php"},
		permissions:    []string{"runtimes:manage", "apps:read", "apps:deploy", "apps:lifecycle"},
		agentOps:       []string{"runtime.php.detect", "runtime.php.install", "runtime.php.uninstall", "runtime.php.upgrade", "runtime.php.fpm_pool", "nginx.configure", "systemd.provision"},
	},
	{
		addonID:        AddonIDNodeJS,
		providerID:     modruntimes.ProviderNodeJS,
		name:           "Node.js / Bun / Next.js",
		description:    "Built-in Node.js and Bun runtime provider supporting Next.js, NestJS, Express, Fastify, Nuxt, Remix, SvelteKit, Astro, and BullMQ workers.",
		upstreamKind:   modruntimes.UpstreamHTTP,
		processManaged: true,
		frameworks:     []string{"nextjs", "nestjs", "express", "fastify", "nuxt", "remix", "sveltekit", "astro", "bun", "bullmq"},
		permissions:    []string{"runtimes:manage", "apps:read", "apps:deploy", "apps:lifecycle"},
		agentOps:       []string{"runtime.nodejs.detect", "runtime.nodejs.install", "runtime.nodejs.uninstall", "runtime.nodejs.upgrade", "nginx.configure", "systemd.provision"},
	},
	{
		addonID:        AddonIDPython,
		providerID:     modruntimes.ProviderPython,
		name:           "Python WSGI/ASGI / Django / FastAPI",
		description:    "Built-in Python WSGI/ASGI runtime provider supporting Django, FastAPI, Flask, Starlette, Gunicorn, Uvicorn, uv/Poetry/venv, and Celery/Dramatiq/RQ workers.",
		upstreamKind:   modruntimes.UpstreamHTTP,
		processManaged: true,
		frameworks:     []string{"django", "fastapi", "flask", "starlette", "sanic", "wsgi", "asgi", "celery"},
		permissions:    []string{"runtimes:manage", "apps:read", "apps:deploy", "apps:lifecycle"},
		agentOps:       []string{"runtime.python.detect", "runtime.python.install", "runtime.python.uninstall", "runtime.python.upgrade", "nginx.configure", "systemd.provision"},
	},
	{
		addonID:        AddonIDGo,
		providerID:     modruntimes.ProviderGo,
		name:           "Go Source & Precompiled Binaries",
		description:    "Built-in Go runtime provider supporting source builds and precompiled ELF binaries for net/http, Gin, Fiber, Echo, Chi, and background daemons.",
		upstreamKind:   modruntimes.UpstreamHTTP,
		processManaged: true,
		frameworks:     []string{"net/http", "gin", "fiber", "echo", "chi", "worker"},
		permissions:    []string{"runtimes:manage", "apps:read", "apps:deploy", "apps:lifecycle"},
		agentOps:       []string{"runtime.go.detect", "runtime.go.install", "runtime.go.uninstall", "runtime.go.upgrade", "nginx.configure", "systemd.provision"},
	},
	{
		addonID:        AddonIDDotNet,
		providerID:     modruntimes.ProviderDotNet,
		name:           "ASP.NET Core / Kestrel",
		description:    "Built-in ASP.NET Core and .NET Worker Service runtime provider supporting .NET 8/9/10 Kestrel workloads with strict Runtime/SDK separation.",
		upstreamKind:   modruntimes.UpstreamHTTP,
		processManaged: true,
		frameworks:     []string{"aspnet-core", "kestrel", "minimal-api", "blazor", "worker-service"},
		permissions:    []string{"runtimes:manage", "apps:read", "apps:deploy", "apps:lifecycle"},
		agentOps:       []string{"runtime.dotnet.detect", "runtime.dotnet.install", "runtime.dotnet.uninstall", "runtime.dotnet.upgrade", "nginx.configure", "systemd.provision"},
	},
	{
		addonID:        AddonIDStatic,
		providerID:     modruntimes.ProviderStatic,
		name:           "Static Sites & SPAs",
		description:    "Built-in zero-process Nginx static site and SPA runtime provider supporting HTML, Vite, React, Vue, Hugo, Eleventy, Next.js static export, and Astro.",
		upstreamKind:   modruntimes.UpstreamStatic,
		processManaged: false,
		frameworks:     []string{"html", "vite", "react", "vue", "hugo", "eleventy", "nextjs", "astro"},
		permissions:    []string{"runtimes:manage", "apps:read", "apps:deploy"},
		agentOps:       []string{"runtime.static.detect", "nginx.configure", "nginx.reload"},
	},
	{
		addonID:        AddonIDProxy,
		providerID:     modruntimes.ProviderProxy,
		name:           "Nginx Reverse Proxy",
		description:    "Built-in Nginx reverse proxy runtime provider supporting upstream load-balancing pools, WebSocket/gRPC forwarding, custom headers, rate limiting, and TLS termination.",
		upstreamKind:   modruntimes.UpstreamProxyPool,
		processManaged: false,
		frameworks:     []string{"reverse-proxy", "websocket", "grpc", "load-balancer"},
		permissions:    []string{"runtimes:manage", "apps:read", "apps:deploy"},
		agentOps:       []string{"runtime.proxy.detect", "nginx.configure", "nginx.reload"},
	},
}

// RuntimeAddon wraps a single built-in RuntimeProvider on the Tier-1 Addon SDK contract.
type RuntimeAddon struct {
	spec           runtimeSpec
	registry       *modruntimes.Registry
	readinessCheck ReadinessCheck

	mu          sync.RWMutex
	host        sdk.HostServices
	initialized bool
	started     bool
}

var _ sdk.Addon = (*RuntimeAddon)(nil)

func newRuntimeAddon(spec runtimeSpec, reg *modruntimes.Registry, check ReadinessCheck) *RuntimeAddon {
	return &RuntimeAddon{
		spec:           spec,
		registry:       reg,
		readinessCheck: check,
	}
}

// ProviderID returns the underlying runtimes.ProviderID wrapped by this addon.
func (a *RuntimeAddon) ProviderID() modruntimes.ProviderID {
	return a.spec.providerID
}

// Manifest returns a defensive copy of this runtime provider addon's SDK manifest.
func (a *RuntimeAddon) Manifest() sdk.AddonManifest {
	return sdk.AddonManifest{
		ID:             a.spec.addonID,
		Name:           a.spec.name,
		Version:        AddonVersion,
		Tier:           sdk.TierBuiltIn,
		Core:           true,
		Description:    a.spec.description,
		Author:         AddonAuthor,
		MinCoreVersion: MinCoreVersion,
		Capabilities: sdk.CapabilitySpec{
			Permissions: append([]string(nil), a.spec.permissions...),
			Routes:      []string{"GET /status"},
			AgentOps:    append([]string(nil), a.spec.agentOps...),
		},
	}
}

// Init captures host services idempotently.
func (a *RuntimeAddon) Init(ctx context.Context, host sdk.HostServices) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	a.host = host
	a.initialized = true
	a.mu.Unlock()
	return nil
}

// Start marks the runtime addon active idempotently.
func (a *RuntimeAddon) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	a.started = true
	a.mu.Unlock()
	return nil
}

// Stop marks the runtime addon inactive idempotently.
func (a *RuntimeAddon) Stop(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	a.started = false
	a.mu.Unlock()
	return nil
}

// Health verifies the wrapped RuntimeProvider is present in the runtime catalog
// and any optional ReadinessCheck succeeds.
func (a *RuntimeAddon) Health(ctx context.Context) sdk.HealthStatus {
	now := time.Now().UTC()

	a.mu.RLock()
	started := a.started
	a.mu.RUnlock()

	if !started {
		return sdk.HealthStatus{
			State:   sdk.HealthUnknown,
			Message: "runtime addon is not started",
			Details: map[string]string{
				"runtime_id": string(a.spec.providerID),
			},
			CheckedAt: now,
		}
	}

	if a.registry == nil {
		return sdk.HealthStatus{
			State:   sdk.HealthDegraded,
			Message: "runtime provider registry is not configured",
			Details: map[string]string{
				"runtime_id": string(a.spec.providerID),
			},
			CheckedAt: now,
		}
	}

	prov, err := a.registry.Get(a.spec.providerID)
	if err != nil {
		return sdk.HealthStatus{
			State:   sdk.HealthDegraded,
			Message: fmt.Sprintf("runtime provider %q unavailable: %v", a.spec.providerID, err),
			Details: map[string]string{
				"runtime_id": string(a.spec.providerID),
			},
			CheckedAt: now,
		}
	}

	if a.readinessCheck != nil {
		if err := a.readinessCheck(ctx); err != nil {
			return sdk.HealthStatus{
				State:   sdk.HealthDegraded,
				Message: fmt.Sprintf("readiness probe failed: %v", err),
				Details: map[string]string{
					"runtime_id": string(a.spec.providerID),
				},
				CheckedAt: now,
			}
		}
	}

	versions, err := prov.DiscoverAvailableVersions(ctx, modruntimes.ChannelAll)
	if err != nil {
		return sdk.HealthStatus{
			State:   sdk.HealthDegraded,
			Message: fmt.Sprintf("runtime catalog probe failed: %v", err),
			Details: map[string]string{
				"runtime_id": string(a.spec.providerID),
			},
			CheckedAt: now,
		}
	}
	distros := prov.SupportedDistros()

	return sdk.HealthStatus{
		State:   sdk.HealthHealthy,
		Message: "runtime provider ready",
		Details: map[string]string{
			"runtime_id":         string(a.spec.providerID),
			"upstream_kind":      string(a.spec.upstreamKind),
			"process_managed":    strconv.FormatBool(a.spec.processManaged),
			"available_versions": strconv.Itoa(len(versions)),
			"supported_distros":  strconv.Itoa(len(distros)),
		},
		CheckedAt: now,
	}
}

// Routes exposes a single fail-closed no-store GET /status route mounted at
// /api/v1/addons/<id>/status.
func (a *RuntimeAddon) Routes() []sdk.RouteSpec {
	return []sdk.RouteSpec{
		{
			Method:             http.MethodGet,
			Path:               "/status",
			RequiredPermission: "apps:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleStatus,
		},
	}
}

// SyncHooks returns nil; built-in runtime addons do not register synchronous hooks.
func (a *RuntimeAddon) SyncHooks() []sdk.SyncHookSpec { return nil }

// AsyncEvents returns nil; built-in runtime addons do not subscribe to async events directly.
func (a *RuntimeAddon) AsyncEvents() []sdk.AsyncEventSpec { return nil }

// WorkflowHandlers returns nil; runtime deployment steps are orchestrated by the core workflow engine.
func (a *RuntimeAddon) WorkflowHandlers() []sdk.WorkflowHandlerSpec { return nil }

// UISlots returns nil; the 7 built-in runtime types are already rendered natively by the
// frontend deployment wizard, keeping wizard.app_types strictly for external app-type addons.
func (a *RuntimeAddon) UISlots() []sdk.UISlotContribution { return nil }

func (a *RuntimeAddon) handleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	ctx := r.Context()
	health := sanitizeHTTPHealth(a.Health(ctx))

	versions := []modruntimes.AvailableVersion{}
	distros := []modruntimes.DistroCompatibilityMatrix{}
	if a.registry != nil {
		if prov, err := a.registry.Get(a.spec.providerID); err == nil {
			if avail, err := prov.DiscoverAvailableVersions(ctx, modruntimes.ChannelAll); err == nil && avail != nil {
				versions = avail
			}
			if supported := prov.SupportedDistros(); supported != nil {
				distros = supported
			}
		}
	}

	manifest := a.Manifest()
	resp := StatusResponse{
		AddonID:           manifest.ID,
		RuntimeID:         a.spec.providerID,
		Name:              manifest.Name,
		Version:           manifest.Version,
		Tier:              manifest.Tier,
		Core:              manifest.Core,
		UpstreamKind:      a.spec.upstreamKind,
		ProcessManaged:    a.spec.processManaged,
		Frameworks:        append([]string(nil), a.spec.frameworks...),
		Capabilities:      manifest.Capabilities,
		Health:            health,
		AvailableVersions: versions,
		SupportedDistros:  distros,
	}

	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func sanitizeHTTPHealth(h sdk.HealthStatus) sdk.HealthStatus {
	switch h.State {
	case sdk.HealthDegraded:
		h.Message = "runtime provider degraded"
	case sdk.HealthIsolated:
		h.Message = "runtime provider isolated"
	}
	return h
}

func resolveRegistry(deps Deps) *modruntimes.Registry {
	if deps.Registry != nil {
		return deps.Registry
	}
	reg := modruntimes.NewRegistry()
	_ = runtimeproviders.RegisterAll(reg)
	return reg
}

// All constructs all 7 built-in Tier-1 runtime provider addons.
func All(deps Deps) []sdk.Addon {
	reg := resolveRegistry(deps)
	out := make([]sdk.Addon, 0, len(builtinRuntimeSpecs))
	for _, spec := range builtinRuntimeSpecs {
		out = append(out, newRuntimeAddon(spec, reg, deps.ReadinessCheck))
	}
	return out
}

// RegisterAll registers all 7 built-in Tier-1 runtime provider addons into reg.
func RegisterAll(reg *addons.Registry, deps Deps) error {
	if reg == nil {
		return errors.New("builtin/runtimes: addon registry must not be nil")
	}
	for _, addon := range All(deps) {
		if err := reg.Register(addon); err != nil {
			return fmt.Errorf("builtin/runtimes: register %q: %w", addon.Manifest().ID, err)
		}
	}
	return nil
}
