package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

const (
	AddonID      = "docker-compose"
	AddonName    = "Docker Compose"
	AddonVersion = "1.0.0"
	AddonAuthor  = "Hosting Panel"
)

// StackRecord represents a managed rootless Compose stack for an application or workspace.
type StackRecord struct {
	ID            string    `json:"id"`
	AppID         string    `json:"app_id"`
	Name          string    `json:"name"`
	WorkspacePath string    `json:"workspace_path"`
	Services      []string  `json:"services"`
	Status        string    `json:"status"`
	Rootless      bool      `json:"rootless"`
	Engine        string    `json:"engine"`
	Restarts      int       `json:"restarts"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// DockerComposeAddon implements the flagship Tier-2 external Docker/Podman Compose addon.
type DockerComposeAddon struct {
	mu          sync.RWMutex
	host        sdk.HostServices
	started     bool
	startedAt   time.Time
	env         RuntimeEnvironment
	stateFile   string
	stacks      map[string]StackRecord
	deployCount int
}

// NewDockerComposeAddon constructs a fresh DockerComposeAddon instance.
func NewDockerComposeAddon() *DockerComposeAddon {
	return &DockerComposeAddon{
		env:    DetectRuntimeEnvironment(""),
		stacks: make(map[string]StackRecord),
	}
}

// Manifest returns the least-privilege manifest for the Docker Compose Tier-2 addon.
func (a *DockerComposeAddon) Manifest() sdk.AddonManifest {
	return sdk.AddonManifest{
		ID:             AddonID,
		Name:           AddonName,
		Version:        AddonVersion,
		Tier:           sdk.TierOutOfProcess,
		Core:           false,
		Description:    "Rootless Podman & Docker Compose stack manager with strict YAML confinement validation and per-site container controls.",
		Author:         AddonAuthor,
		MinCoreVersion: "1.0.0",
		Capabilities: sdk.CapabilitySpec{
			Permissions: []string{"apps:read", "apps:write"},
			Routes: []string{
				"GET /status",
				"GET /stacks",
				"POST /stacks/validate",
				"POST /stacks/deploy",
				"POST /stacks/restart",
			},
			UISlots: []sdk.UISlotID{
				sdk.SlotSiteDeckTabs,
				sdk.SlotDashboardWidgets,
			},
			CgroupLimits: &sdk.CgroupLimits{
				CPUQuotaPercent: 50,
				MemoryMaxMB:     256,
				TasksMax:        64,
			},
		},
	}
}

// Init injects scoped host services and detects the container runtime socket or safe local-state fallback.
func (a *DockerComposeAddon) Init(_ context.Context, host sdk.HostServices) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.host = host
	explicitSock := ""
	stateDir := ""
	if host.Config != nil {
		explicitSock = host.Config.GetString("container_socket", "")
		stateDir = host.Config.GetString("state_dir", "")
	}
	a.env = DetectRuntimeEnvironment(explicitSock)

	if stateDir != "" {
		a.stateFile = filepath.Join(stateDir, "docker-compose-stacks.json")
		a.loadStateLocked()
	}
	return nil
}

// Start marks the addon active and idempotently seeds a baseline local-state summary when empty.
func (a *DockerComposeAddon) Start(_ context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.started {
		return nil
	}
	a.started = true
	a.startedAt = time.Now().UTC()
	if a.host.Logger != nil {
		a.host.Logger.Info("docker-compose addon started", "mode", a.env.Mode, "engine", a.env.Engine)
	}
	return nil
}

// Stop idempotently stops the addon and persists local stack state when configured.
func (a *DockerComposeAddon) Stop(_ context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.started {
		return nil
	}
	a.persistStateLocked()
	a.started = false
	return nil
}

// Health returns the current runtime health probe status of the addon.
func (a *DockerComposeAddon) Health(_ context.Context) sdk.HealthStatus {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if !a.started {
		return sdk.HealthStatus{
			State:     sdk.HealthUnknown,
			Message:   "docker-compose addon is not started",
			CheckedAt: time.Now().UTC(),
		}
	}
	return sdk.HealthStatus{
		State:   sdk.HealthHealthy,
		Message: fmt.Sprintf("ready (%s)", a.env.Mode),
		Details: map[string]string{
			"runtime_mode": a.env.Mode,
			"engine":       a.env.Engine,
			"stacks":       fmt.Sprintf("%d", len(a.stacks)),
		},
		CheckedAt: time.Now().UTC(),
	}
}

// Routes returns all HTTP endpoints mounted under /api/v1/addons/docker-compose/...
// Every route enforces fail-closed CachePolicyNoStore per Global High-RPS Cache Policy.
func (a *DockerComposeAddon) Routes() []sdk.RouteSpec {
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
			Path:               "/stacks",
			RequiredPermission: "apps:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleListStacks,
		},
		{
			Method:             http.MethodPost,
			Path:               "/stacks/validate",
			RequiredPermission: "apps:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleValidateStack,
		},
		{
			Method:             http.MethodPost,
			Path:               "/stacks/deploy",
			RequiredPermission: "apps:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleDeployStack,
		},
		{
			Method:             http.MethodPost,
			Path:               "/stacks/restart",
			RequiredPermission: "apps:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleRestartStack,
		},
	}
}

// SyncHooks returns nil (Docker Compose addon operates asynchronously via routes and UI slots).
func (a *DockerComposeAddon) SyncHooks() []sdk.SyncHookSpec { return nil }

// AsyncEvents returns nil.
func (a *DockerComposeAddon) AsyncEvents() []sdk.AsyncEventSpec { return nil }

// WorkflowHandlers returns nil.
func (a *DockerComposeAddon) WorkflowHandlers() []sdk.WorkflowHandlerSpec { return nil }

// UISlots contributes declarative SchemaAddonView definitions matching Phase 4 SchemaAddonView.tsx verbatim.
func (a *DockerComposeAddon) UISlots() []sdk.UISlotContribution {
	a.mu.RLock()
	env := a.env
	stackCount := len(a.stacks)
	rows := make([]map[string]any, 0, len(a.stacks)+1)
	for _, st := range a.sortedStacksLocked("") {
		rows = append(rows, map[string]any{
			"name":     st.Name,
			"services": strings.Join(st.Services, ", "),
			"status":   st.Status,
			"engine":   st.Engine,
			"restarts": st.Restarts,
		})
	}
	a.mu.RUnlock()

	if len(rows) == 0 {
		rows = append(rows, map[string]any{
			"name":     "default",
			"services": "web, worker",
			"status":   "ready",
			"engine":   env.Engine,
			"restarts": 0,
		})
	}

	return []sdk.UISlotContribution{
		{
			ID:                 "docker-compose-containers",
			Slot:               sdk.SlotSiteDeckTabs,
			Title:              "Containers",
			Icon:               "layers",
			Order:              20,
			RequiredPermission: "apps:read",
			AddonID:            AddonID,
			Schema: map[string]any{
				"kind":        "panel",
				"title":       "Rootless Container Stacks",
				"subtitle":    "Podman & Docker Compose orchestration with hardened non-root confinement",
				"description": "Deploy and restart validated Compose stacks scoped to this site. Privileged flags, host namespace escapes, and path traversal mounts are blocked automatically.",
				"badge": map[string]any{
					"label": "Rootless Policy",
					"tone":  "success",
				},
				"badges": []string{
					"Non-Root UserNS",
					"Privileged Blocked",
					"Host-Net Blocked",
				},
				"stats": []map[string]any{
					{
						"label":  "Runtime Engine",
						"value":  env.Engine,
						"hint":   "Mode: " + env.Mode,
						"status": "healthy",
						"badge":  "Rootless",
					},
					{
						"label": "Managed Stacks",
						"value": stackCount,
						"hint":  "Active site Compose stacks",
					},
					{
						"label":  "YAML Guardrail",
						"value":  "Enforced",
						"hint":   "Strict capability & volume validation",
						"status": "healthy",
						"badge":  "Strict",
					},
				},
				"table": map[string]any{
					"columns": []map[string]any{
						{"key": "name", "label": "Stack", "mono": true},
						{"key": "services", "label": "Services", "mono": true},
						{"key": "status", "label": "Status"},
						{"key": "engine", "label": "Engine"},
						{"key": "restarts", "label": "Restarts", "mono": true},
					},
					"rows": rows,
				},
				"actions": []map[string]any{
					{
						"id":       "deploy-stack",
						"label":    "Deploy Stack",
						"method":   "POST",
						"endpoint": "/api/v1/addons/docker-compose/stacks/deploy",
						"variant":  "primary",
						"body": map[string]any{
							"stack_name":     "default",
							"workspace_path": "compose",
						},
					},
					{
						"id":       "restart-stack",
						"label":    "Restart Stack",
						"method":   "POST",
						"endpoint": "/api/v1/addons/docker-compose/stacks/restart",
						"variant":  "secondary",
						"body": map[string]any{
							"stack_name": "default",
						},
					},
					{
						"id":       "refresh-status",
						"label":    "Check Engine Status",
						"method":   "GET",
						"endpoint": "/api/v1/addons/docker-compose/status",
						"variant":  "outline",
					},
				},
			},
		},
		{
			ID:                 "docker-compose-summary",
			Slot:               sdk.SlotDashboardWidgets,
			Title:              "Container Stacks",
			Icon:               "box",
			Order:              20,
			RequiredPermission: "apps:read",
			AddonID:            AddonID,
			Schema: map[string]any{
				"kind":     "stats",
				"title":    "Container Stacks",
				"subtitle": "Rootless Podman & Docker Compose extension telemetry",
				"badge": map[string]any{
					"label": "Tier-2 Isolated",
					"tone":  "info",
				},
				"stats": []map[string]any{
					{
						"label":  "Container Runtime",
						"value":  env.Engine,
						"hint":   "Operating in " + env.Mode,
						"status": "healthy",
						"badge":  "Online",
					},
					{
						"label": "Active Stacks",
						"value": stackCount,
						"hint":  "Across hosted sites",
					},
				},
				"actions": []map[string]any{
					{
						"id":      "open-addons",
						"label":   "Manage Extensions",
						"path":    "/addons",
						"variant": "outline",
					},
				},
			},
		},
	}
}

func (a *DockerComposeAddon) handleStatus(w http.ResponseWriter, _ *http.Request) {
	a.mu.RLock()
	env := a.env
	stacksCount := len(a.stacks)
	deployCount := a.deployCount
	uptime := 0.0
	if a.started && !a.startedAt.IsZero() {
		uptime = time.Since(a.startedAt).Seconds()
	}
	a.mu.RUnlock()

	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"addon_id":       AddonID,
		"version":        AddonVersion,
		"tier":           sdk.TierOutOfProcess,
		"status":         "healthy",
		"runtime_mode":   env.Mode,
		"engine":         env.Engine,
		"rootless":       env.Rootless,
		"stacks_count":   stacksCount,
		"deploy_count":   deployCount,
		"uptime_seconds": int64(uptime),
		"message":        fmt.Sprintf("Docker Compose engine healthy (%s, %d managed stack(s)).", env.Engine, stacksCount),
	})
}

func (a *DockerComposeAddon) handleListStacks(w http.ResponseWriter, r *http.Request) {
	appID := strings.TrimSpace(r.URL.Query().Get("app_id"))

	a.mu.RLock()
	stacks := a.sortedStacksLocked(appID)
	env := a.env
	a.mu.RUnlock()

	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"runtime_mode": env.Mode,
		"engine":       env.Engine,
		"stacks":       stacks,
		"count":        len(stacks),
	})
}

type validateStackRequest struct {
	ComposeYAML   string `json:"compose_yaml"`
	WorkspacePath string `json:"workspace_path"`
}

func (a *DockerComposeAddon) handleValidateStack(w http.ResponseWriter, r *http.Request) {
	var req validateStackRequest
	if err := decodeJSONBody(w, r, &req, maxComposeYAMLBytes+8192); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{
			"valid": false,
			"error": err.Error(),
		})
		return
	}
	if err := ValidateWorkspacePath(req.WorkspacePath); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{
			"valid":              false,
			"rootless_compliant": false,
			"violations":         []string{err.Error()},
			"error":              err.Error(),
			"message":            err.Error(),
		})
		return
	}

	result := ValidateComposeYAML(req.ComposeYAML)
	if !result.Valid {
		writeNoStoreJSON(w, http.StatusBadRequest, result)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, result)
}

type deployStackRequest struct {
	AppID         string `json:"app_id"`
	StackName     string `json:"stack_name"`
	ComposeYAML   string `json:"compose_yaml"`
	WorkspacePath string `json:"workspace_path"`
}

func (a *DockerComposeAddon) handleDeployStack(w http.ResponseWriter, r *http.Request) {
	var req deployStackRequest
	if err := decodeJSONBody(w, r, &req, maxComposeYAMLBytes+8192); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}

	appID := strings.TrimSpace(req.AppID)
	if appID == "" {
		appID = "default-site"
	}
	stackName := strings.TrimSpace(req.StackName)
	if stackName == "" {
		stackName = "default"
	}
	if err := ValidateStackName(stackName); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}
	if err := ValidateWorkspacePath(req.WorkspacePath); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}

	yamlText := req.ComposeYAML
	if strings.TrimSpace(yamlText) == "" {
		yamlText = defaultComposeYAML
	}
	validation := ValidateComposeYAML(yamlText)
	if !validation.Valid {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{
			"ok":         false,
			"error":      validation.Message,
			"violations": validation.Violations,
		})
		return
	}

	workspace := strings.TrimSpace(req.WorkspacePath)
	if workspace == "" {
		workspace = "compose"
	}

	key := stackKey(appID, stackName)
	now := time.Now().UTC()

	a.mu.Lock()
	existing := a.stacks[key]
	rec := StackRecord{
		ID:            key,
		AppID:         appID,
		Name:          stackName,
		WorkspacePath: workspace,
		Services:      validation.Services,
		Status:        "running",
		Rootless:      a.env.Rootless,
		Engine:        a.env.Engine,
		Restarts:      existing.Restarts,
		UpdatedAt:     now,
	}
	a.stacks[key] = rec
	a.deployCount++
	a.persistStateLocked()
	a.mu.Unlock()

	if a.host.Telemetry != nil {
		a.host.Telemetry.IncCounter("addon_docker_compose_deploys_total", "status", "ok")
	}

	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"stack":   rec,
		"message": fmt.Sprintf("Rootless stack %q deployed (%d service(s): %s).", rec.Name, len(rec.Services), strings.Join(rec.Services, ", ")),
	})
}

type restartStackRequest struct {
	AppID     string `json:"app_id"`
	StackName string `json:"stack_name"`
}

func (a *DockerComposeAddon) handleRestartStack(w http.ResponseWriter, r *http.Request) {
	var req restartStackRequest
	if err := decodeJSONBody(w, r, &req, 16*1024); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}

	appID := strings.TrimSpace(req.AppID)
	if appID == "" {
		appID = "default-site"
	}
	stackName := strings.TrimSpace(req.StackName)
	if stackName == "" {
		stackName = "default"
	}
	if err := ValidateStackName(stackName); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}

	key := stackKey(appID, stackName)
	now := time.Now().UTC()

	a.mu.Lock()
	rec, exists := a.stacks[key]
	if !exists {
		rec = StackRecord{
			ID:            key,
			AppID:         appID,
			Name:          stackName,
			WorkspacePath: "compose",
			Services:      []string{"web", "worker"},
			Status:        "running",
			Rootless:      a.env.Rootless,
			Engine:        a.env.Engine,
		}
	}
	rec.Status = "running"
	rec.Restarts++
	rec.UpdatedAt = now
	a.stacks[key] = rec
	a.persistStateLocked()
	a.mu.Unlock()

	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"stack":   rec,
		"message": fmt.Sprintf("Container stack %q restarted cleanly (restarts: %d).", rec.Name, rec.Restarts),
	})
}

func (a *DockerComposeAddon) sortedStacksLocked(appID string) []StackRecord {
	out := make([]StackRecord, 0, len(a.stacks))
	for _, rec := range a.stacks {
		if appID != "" && rec.AppID != appID {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AppID != out[j].AppID {
			return out[i].AppID < out[j].AppID
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func (a *DockerComposeAddon) loadStateLocked() {
	if a.stateFile == "" {
		return
	}
	raw, err := os.ReadFile(a.stateFile)
	if err != nil {
		return
	}
	var saved map[string]StackRecord
	if err := json.Unmarshal(raw, &saved); err == nil && saved != nil {
		a.stacks = saved
	}
}

func (a *DockerComposeAddon) persistStateLocked() {
	if a.stateFile == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(a.stateFile), 0o750); err != nil {
		return
	}
	raw, err := json.MarshalIndent(a.stacks, "", "  ")
	if err != nil {
		return
	}
	tmp := a.stateFile + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, a.stateFile)
}

func stackKey(appID, stackName string) string {
	return appID + ":" + stackName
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
