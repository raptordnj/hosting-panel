package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

const (
	AddonID      = "app-toolkit"
	AddonName    = "App Toolkit"
	AddonVersion = "1.0.0"
	AddonAuthor  = "Hosting Panel"
)

// AppToolkitAddon implements the flagship Tier-2 external WordPress/Laravel/FleetCart toolkit addon.
type AppToolkitAddon struct {
	mu        sync.RWMutex
	host      sdk.HostServices
	started   bool
	startedAt time.Time
	store     *ToolkitStore
}

// NewAppToolkitAddon constructs a fresh AppToolkitAddon instance.
func NewAppToolkitAddon() *AppToolkitAddon {
	return &AppToolkitAddon{
		store: NewToolkitStore(""),
	}
}

// Manifest returns the least-privilege manifest for the App Toolkit Tier-2 addon.
func (a *AppToolkitAddon) Manifest() sdk.AddonManifest {
	return sdk.AddonManifest{
		ID:             AddonID,
		Name:           AddonName,
		Version:        AddonVersion,
		Tier:           sdk.TierOutOfProcess,
		Core:           false,
		Description:    "WordPress, Laravel, and FleetCart diagnostics, one-click cache flushing, and maintenance mode operations.",
		Author:         AddonAuthor,
		MinCoreVersion: "1.0.0",
		Capabilities: sdk.CapabilitySpec{
			Permissions: []string{"apps:read", "apps:write"},
			Routes: []string{
				"GET /status",
				"GET /diagnostics",
				"POST /cache/clear",
				"POST /maintenance/toggle",
			},
			UISlots: []sdk.UISlotID{
				sdk.SlotSiteDeckTabs,
				sdk.SlotCommandPaletteActions,
			},
			CgroupLimits: &sdk.CgroupLimits{
				CPUQuotaPercent: 40,
				MemoryMaxMB:     192,
				TasksMax:        48,
			},
		},
	}
}

// Init injects scoped host services and configures optional local state persistence.
func (a *AppToolkitAddon) Init(_ context.Context, host sdk.HostServices) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.host = host
	stateDir := ""
	if host.Config != nil {
		stateDir = host.Config.GetString("state_dir", "")
	}
	a.store = NewToolkitStore(stateDir)
	return nil
}

// Start idempotently starts the App Toolkit addon.
func (a *AppToolkitAddon) Start(_ context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.started {
		return nil
	}
	a.started = true
	a.startedAt = time.Now().UTC()
	if a.host.Logger != nil {
		a.host.Logger.Info("app-toolkit addon started", "frameworks", strings.Join(SupportedFrameworks(), ","))
	}
	return nil
}

// Stop idempotently stops the App Toolkit addon and flushes state.
func (a *AppToolkitAddon) Stop(_ context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.started {
		return nil
	}
	if a.store != nil {
		a.store.Persist()
	}
	a.started = false
	return nil
}

// Health returns the current runtime health probe status of the addon.
func (a *AppToolkitAddon) Health(_ context.Context) sdk.HealthStatus {
	a.mu.RLock()
	started := a.started
	store := a.store
	a.mu.RUnlock()

	if !started {
		return sdk.HealthStatus{
			State:     sdk.HealthUnknown,
			Message:   "app-toolkit addon is not started",
			CheckedAt: time.Now().UTC(),
		}
	}
	tracked, clears, maint, _ := store.SnapshotSummary()
	return sdk.HealthStatus{
		State:   sdk.HealthHealthy,
		Message: "ready",
		Details: map[string]string{
			"frameworks":         strings.Join(SupportedFrameworks(), ","),
			"tracked_apps":       fmt.Sprintf("%d", tracked),
			"total_cache_clears": fmt.Sprintf("%d", clears),
			"maintenance_active": fmt.Sprintf("%d", maint),
		},
		CheckedAt: time.Now().UTC(),
	}
}

// Routes returns all HTTP endpoints mounted under /api/v1/addons/app-toolkit/...
// Every route enforces fail-closed CachePolicyNoStore per Global High-RPS Cache Policy.
func (a *AppToolkitAddon) Routes() []sdk.RouteSpec {
	return []sdk.RouteSpec{
		{
			Method:             http.MethodGet,
			Path:               "/status",
			RequiredPermission: "apps:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleStatus,
		},
		{
			Method:             http.MethodGet,
			Path:               "/diagnostics",
			RequiredPermission: "apps:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleDiagnostics,
		},
		{
			Method:             http.MethodPost,
			Path:               "/cache/clear",
			RequiredPermission: "apps:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleClearCache,
		},
		{
			Method:             http.MethodPost,
			Path:               "/maintenance/toggle",
			RequiredPermission: "apps:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleToggleMaintenance,
		},
	}
}

// SyncHooks returns nil.
func (a *AppToolkitAddon) SyncHooks() []sdk.SyncHookSpec { return nil }

// AsyncEvents returns nil.
func (a *AppToolkitAddon) AsyncEvents() []sdk.AsyncEventSpec { return nil }

// WorkflowHandlers returns nil.
func (a *AppToolkitAddon) WorkflowHandlers() []sdk.WorkflowHandlerSpec { return nil }

// UISlots contributes declarative SchemaAddonView definitions matching Phase 4 SchemaAddonView.tsx verbatim.
func (a *AppToolkitAddon) UISlots() []sdk.UISlotContribution {
	a.mu.RLock()
	store := a.store
	a.mu.RUnlock()

	tracked, clears, maint, _ := store.SnapshotSummary()
	badgeLabel := "Maintenance Off"
	badgeTone := "success"
	if maint > 0 {
		badgeLabel = fmt.Sprintf("Maintenance Active (%d)", maint)
		badgeTone = "warning"
	}

	return []sdk.UISlotContribution{
		{
			ID:                 "app-toolkit-panel",
			Slot:               sdk.SlotSiteDeckTabs,
			Title:              "App Toolkit",
			Icon:               "wrench",
			Order:              30,
			RequiredPermission: "apps:read",
			AddonID:            AddonID,
			Schema: map[string]any{
				"kind":        "panel",
				"title":       "WordPress, Laravel & FleetCart Toolkit",
				"subtitle":    "One-click framework diagnostics, cache invalidation, and maintenance controls",
				"description": "Inspect application health checks, flush framework caches, and toggle maintenance mode safely without SSH access.",
				"badge": map[string]any{
					"label": badgeLabel,
					"tone":  badgeTone,
				},
				"badges": []string{
					"WordPress",
					"Laravel",
					"FleetCart",
				},
				"stats": []map[string]any{
					{
						"label":  "Toolkit Health",
						"value":  "Ready",
						"hint":   "Isolated Tier-2 gRPC addon",
						"status": "healthy",
						"badge":  "Online",
					},
					{
						"label": "Cache Flushes",
						"value": clears,
						"hint":  "Completed this session",
					},
					{
						"label": "Tracked Apps",
						"value": tracked,
						"hint":  fmt.Sprintf("%d in maintenance mode", maint),
					},
				},
				"fields": []map[string]any{
					{"label": "Supported Frameworks", "value": "WordPress · Laravel · FleetCart"},
					{"label": "Cache Scopes", "value": "all, opcache, views, routes, config, object-cache", "mono": true},
					{"label": "Execution Mode", "value": "Out-of-process gRPC sandbox"},
				},
				"actions": []map[string]any{
					{
						"id":       "clear-cache",
						"label":    "Clear Cache",
						"method":   "POST",
						"endpoint": "/api/v1/addons/app-toolkit/cache/clear",
						"variant":  "primary",
						"body": map[string]any{
							"scope": "all",
						},
					},
					{
						"id":       "toggle-maintenance",
						"label":    "Toggle Maintenance",
						"method":   "POST",
						"endpoint": "/api/v1/addons/app-toolkit/maintenance/toggle",
						"variant":  "secondary",
					},
					{
						"id":       "run-diagnostics",
						"label":    "Run Diagnostics",
						"method":   "GET",
						"endpoint": "/api/v1/addons/app-toolkit/diagnostics",
						"variant":  "outline",
					},
				},
			},
		},
		{
			ID:                 "app-toolkit-diagnostics",
			Slot:               sdk.SlotCommandPaletteActions,
			Title:              "Run App Toolkit Diagnostics",
			Icon:               "sparkles",
			Order:              20,
			RequiredPermission: "apps:read",
			AddonID:            AddonID,
			Schema: map[string]any{
				"kind":        "action",
				"title":       "Run App Toolkit Diagnostics",
				"description": "Open extension controls for WordPress, Laravel & FleetCart diagnostics",
				"keywords":    "wordpress laravel fleetcart diagnostics cache maintenance toolkit",
				"path":        "/addons",
			},
		},
	}
}

func (a *AppToolkitAddon) handleStatus(w http.ResponseWriter, _ *http.Request) {
	a.mu.RLock()
	store := a.store
	uptime := 0.0
	if a.started && !a.startedAt.IsZero() {
		uptime = time.Since(a.startedAt).Seconds()
	}
	a.mu.RUnlock()

	tracked, clears, maint, _ := store.SnapshotSummary()
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"addon_id":           AddonID,
		"version":            AddonVersion,
		"tier":               sdk.TierOutOfProcess,
		"status":             "healthy",
		"frameworks":         SupportedFrameworks(),
		"tracked_apps":       tracked,
		"total_cache_clears": clears,
		"maintenance_active": maint,
		"uptime_seconds":     int64(uptime),
		"message":            fmt.Sprintf("App Toolkit healthy (%d tracked app(s), %d cache flush(es)).", tracked, clears),
	})
}

func (a *AppToolkitAddon) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	appID := strings.TrimSpace(r.URL.Query().Get("app_id"))
	framework, err := NormalizeFramework(r.URL.Query().Get("framework"))
	if err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}

	a.mu.RLock()
	store := a.store
	a.mu.RUnlock()

	report := store.RunDiagnostics(appID, framework)
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"diagnostics": report,
		"message":     fmt.Sprintf("Diagnostics passed for %s (%s): score %d/100 (%d checks).", report.AppID, report.Framework, report.HealthScore, len(report.Checks)),
	})
}

type clearCacheRequest struct {
	AppID     string `json:"app_id"`
	Framework string `json:"framework"`
	Scope     string `json:"scope"`
}

func (a *AppToolkitAddon) handleClearCache(w http.ResponseWriter, r *http.Request) {
	var req clearCacheRequest
	if err := decodeJSONBody(w, r, &req, 16*1024); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}

	framework, err := NormalizeFramework(req.Framework)
	if err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}
	scope, err := NormalizeCacheScope(req.Scope)
	if err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}

	a.mu.RLock()
	store := a.store
	a.mu.RUnlock()

	st := store.ClearCache(req.AppID, framework, scope)
	if a.host.Telemetry != nil {
		a.host.Telemetry.IncCounter("addon_app_toolkit_cache_clears_total", "scope", scope)
	}

	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"app_id":       st.AppID,
		"framework":    st.Framework,
		"scope":        scope,
		"cache_clears": st.CacheClears,
		"cleared_at":   st.LastCacheClearAt,
		"message":      fmt.Sprintf("Cleared %s cache for %s (total flushes: %d).", scope, st.AppID, st.CacheClears),
	})
}

type toggleMaintenanceRequest struct {
	AppID     string `json:"app_id"`
	Framework string `json:"framework"`
	Enabled   *bool  `json:"enabled"`
}

func (a *AppToolkitAddon) handleToggleMaintenance(w http.ResponseWriter, r *http.Request) {
	var req toggleMaintenanceRequest
	if err := decodeJSONBody(w, r, &req, 16*1024); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}

	framework, err := NormalizeFramework(req.Framework)
	if err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}

	a.mu.RLock()
	store := a.store
	a.mu.RUnlock()

	st := store.ToggleMaintenance(req.AppID, framework, req.Enabled)
	stateWord := "disabled"
	if st.MaintenanceMode {
		stateWord = "enabled"
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"app_id":           st.AppID,
		"framework":        st.Framework,
		"maintenance_mode": st.MaintenanceMode,
		"updated_at":       st.MaintenanceUpdatedAt,
		"message":          fmt.Sprintf("Maintenance mode %s for %s.", stateWord, st.AppID),
	})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if r.Body == nil {
		return nil
	}
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("read request body: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return errors.New("request body must be valid JSON")
	}
	return nil
}

func writeNoStoreJSON(w http.ResponseWriter, statusCode int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(payload)
}
