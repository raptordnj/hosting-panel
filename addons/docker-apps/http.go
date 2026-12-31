package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	maxJSONBodyBytes    = 512 * 1024 // 512 KiB (plenty for 256 KiB compose YAML + metadata)
	maxSmallBodyBytes   = 64 * 1024
	defaultDeployLimit  = 50
)

// Routes registers all 28 HTTP endpoints mounted under /api/v1/addons/docker-apps/...
// Two-tier caching is opted in ONLY for GET /templates, GET /apps, and GET /apps/{id};
// every mutation, secret, diagnostic, and live endpoint enforces fail-closed no-store.
func (a *DockerAppsAddon) Routes() []sdk.RouteSpec {
	templatesCachePolicy := sdk.CachePolicy{
		Mode:              sdk.CachePolicyTwoTier,
		ImmutableSnapshot: true,
		KeyPrefix:         "addon:docker-apps:templates:v1:",
		L1TTL:             cacheTemplatesL1TTL,
		HitTTL:            cacheTemplatesL2TTL,
		MissTTL:           cacheTemplatesMissTTL,
		InvalidationTags:  []string{cacheTagTemplates},
		HTTPMaxAgeSeconds: 60,
	}
	appsListCachePolicy := sdk.CachePolicy{
		Mode:              sdk.CachePolicyTwoTier,
		ImmutableSnapshot: true,
		KeyPrefix:         "addon:docker-apps:apps:v1:",
		L1TTL:             cacheAppsL1TTL,
		HitTTL:            cacheAppsL2TTL,
		MissTTL:           cacheAppsMissTTL,
		InvalidationTags:  []string{cacheTagApps},
		HTTPMaxAgeSeconds: 0,
	}
	appDetailCachePolicy := sdk.CachePolicy{
		Mode:              sdk.CachePolicyTwoTier,
		ImmutableSnapshot: true,
		KeyPrefix:         "addon:docker-apps:app:v1:",
		L1TTL:             cacheAppsL1TTL,
		HitTTL:            cacheAppsL2TTL,
		MissTTL:           cacheAppsMissTTL,
		InvalidationTags:  []string{cacheTagApps},
		HTTPMaxAgeSeconds: 0,
	}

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
			Path:               "/engine/status",
			RequiredPermission: "apps:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleEngineStatus,
		},
		{
			Method:             http.MethodPost,
			Path:               "/engine/install",
			RequiredPermission: "apps:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleEngineInstall,
		},
		{
			Method:             http.MethodGet,
			Path:               "/nodes",
			RequiredPermission: "apps:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleListNodes,
		},
		{
			Method:             http.MethodGet,
			Path:               "/templates",
			RequiredPermission: "apps:read",
			CachePolicy:        templatesCachePolicy,
			Handler:            a.handleListTemplates,
		},
		{
			Method:             http.MethodGet,
			Path:               "/apps",
			RequiredPermission: "apps:read",
			CachePolicy:        appsListCachePolicy,
			Handler:            a.handleListApps,
		},
		{
			Method:             http.MethodPost,
			Path:               "/apps",
			RequiredPermission: "apps:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleCreateApp,
		},
		{
			Method:             http.MethodGet,
			Path:               "/apps/{id}",
			RequiredPermission: "apps:read",
			CachePolicy:        appDetailCachePolicy,
			Handler:            a.handleGetApp,
		},
		{
			Method:             http.MethodPut,
			Path:               "/apps/{id}",
			RequiredPermission: "apps:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleUpdateApp,
		},
		{
			Method:             http.MethodDelete,
			Path:               "/apps/{id}",
			RequiredPermission: "apps:delete",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleDeleteApp,
		},
		{
			Method:             http.MethodPost,
			Path:               "/apps/{id}/deploy",
			RequiredPermission: "apps:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleDeployApp,
		},
		{
			Method:             http.MethodPost,
			Path:               "/apps/{id}/start",
			RequiredPermission: "apps:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.makeLifecycleHandler("start"),
		},
		{
			Method:             http.MethodPost,
			Path:               "/apps/{id}/stop",
			RequiredPermission: "apps:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.makeLifecycleHandler("stop"),
		},
		{
			Method:             http.MethodPost,
			Path:               "/apps/{id}/restart",
			RequiredPermission: "apps:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.makeLifecycleHandler("restart"),
		},
		{
			Method:             http.MethodPost,
			Path:               "/apps/{id}/rollback",
			RequiredPermission: "apps:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleRollbackApp,
		},
		{
			Method:             http.MethodGet,
			Path:               "/apps/{id}/deployments",
			RequiredPermission: "apps:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleListDeployments,
		},
		{
			Method:             http.MethodGet,
			Path:               "/apps/{id}/status",
			RequiredPermission: "apps:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleAppLiveStatus,
		},
		{
			Method:             http.MethodGet,
			Path:               "/apps/{id}/stats",
			RequiredPermission: "apps:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleAppLiveStats,
		},
		{
			Method:             http.MethodGet,
			Path:               "/apps/{id}/logs",
			RequiredPermission: "apps:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleAppLogs,
		},
		{
			Method:             http.MethodPost,
			Path:               "/apps/{id}/exec",
			RequiredPermission: "apps:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleAppExec,
		},
		{
			Method:             http.MethodGet,
			Path:               "/apps/{id}/env",
			RequiredPermission: "apps:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleGetEnv,
		},
		{
			Method:             http.MethodPut,
			Path:               "/apps/{id}/env",
			RequiredPermission: "apps:secrets:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handlePutEnv,
		},
		{
			Method:             http.MethodGet,
			Path:               "/apps/{id}/volumes",
			RequiredPermission: "apps:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleGetVolumes,
		},
		{
			Method:             http.MethodGet,
			Path:               "/registries",
			RequiredPermission: "apps:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleListRegistries,
		},
		{
			Method:             http.MethodPost,
			Path:               "/registries",
			RequiredPermission: "apps:secrets:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleCreateRegistry,
		},
		{
			Method:             http.MethodDelete,
			Path:               "/registries/{id}",
			RequiredPermission: "apps:secrets:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleDeleteRegistry,
		},
		{
			Method:             http.MethodPost,
			Path:               "/validate/compose",
			RequiredPermission: "apps:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleValidateCompose,
		},
		{
			Method:             http.MethodGet,
			Path:               "/ui/entry.js",
			RequiredPermission: "apps:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler:            a.handleUIEntryJS,
		},
	}
}

func (a *DockerAppsAddon) handleStatus(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	started := a.started
	startedAt := a.startedAt
	store := a.store
	brokerConnected := a.broker != nil
	a.mu.RUnlock()

	uptime := int64(0)
	if started && !startedAt.IsZero() {
		uptime = int64(time.Since(startedAt).Seconds())
	}
	appsCount := 0
	storageMode := "memory"
	if store != nil {
		storageMode = store.StorageMode()
		if apps, err := store.ListApps(r.Context()); err == nil {
			appsCount = len(apps)
		}
	}

	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"addon_id":         AddonID,
		"name":             AddonName,
		"version":          AddonVersion,
		"tier":             sdk.TierOutOfProcess,
		"db_schema":        AddonDBSchema,
		"storage_mode":     storageMode,
		"broker_connected": brokerConnected,
		"status":           "healthy",
		"apps_count":       appsCount,
		"uptime_seconds":   uptime,
	})
}

func (a *DockerAppsAddon) handleEngineStatus(w http.ResponseWriter, r *http.Request) {
	nodeID := r.URL.Query().Get("node_id")
	preferred := r.URL.Query().Get("preferred_engine")
	resp, brokerConnected, err := a.EngineStatus(r.Context(), nodeID, preferred)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"node_id":          defaultString(strings.TrimSpace(nodeID), "local"),
		"broker_connected": brokerConnected,
		"engine":           resp,
	})
}

type engineInstallHTTPRequest struct {
	NodeID          string `json:"node_id,omitempty"`
	PreferredEngine string `json:"preferred_engine,omitempty"`
	ForceReinstall  bool   `json:"force_reinstall,omitempty"`
	EnableService   *bool  `json:"enable_service,omitempty"`
}

func (a *DockerAppsAddon) handleEngineInstall(w http.ResponseWriter, r *http.Request) {
	var req engineInstallHTTPRequest
	if err := decodeJSONBody(w, r, &req, maxSmallBodyBytes, true); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		nodeID = strings.TrimSpace(r.URL.Query().Get("node_id"))
	}
	resp, err := a.InstallEngine(r.Context(), nodeID, InstallEngineRequest{
		PreferredEngine: req.PreferredEngine,
		ForceReinstall:  req.ForceReinstall,
		EnableService:   req.EnableService,
	})
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, resp)
}

func (a *DockerAppsAddon) handleListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, brokerConnected, err := a.ListNodes(r.Context())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"broker_connected": brokerConnected,
		"nodes":            nodes,
		"count":            len(nodes),
	})
}

func (a *DockerAppsAddon) handleListTemplates(w http.ResponseWriter, r *http.Request) {
	templates, err := a.ListTemplates(r.Context())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeCachedJSON(w, http.StatusOK, "private, max-age=60", map[string]any{
		"templates": templates,
		"count":     len(templates),
	})
}

func (a *DockerAppsAddon) handleListApps(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	apps, err := a.ListApps(r.Context(), AppListFilter{
		NodeID:     q.Get("node_id"),
		Status:     q.Get("status"),
		DeployMode: q.Get("deploy_mode"),
		Query:      q.Get("q"),
	})
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeCachedJSON(w, http.StatusOK, "private, no-cache", map[string]any{
		"apps":  apps,
		"count": len(apps),
	})
}

func (a *DockerAppsAddon) handleCreateApp(w http.ResponseWriter, r *http.Request) {
	var req CreateAppRequest
	if err := decodeJSONBody(w, r, &req, maxJSONBodyBytes, false); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	created, err := a.CreateApp(r.Context(), req, actorFromRequest(r))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, map[string]any{
		"app": created,
	})
}

func (a *DockerAppsAddon) handleGetApp(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	app, err := a.GetApp(r.Context(), id)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeCachedJSON(w, http.StatusOK, "private, no-cache", map[string]any{
		"app": app,
	})
}

func (a *DockerAppsAddon) handleUpdateApp(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req UpdateAppRequest
	if err := decodeJSONBody(w, r, &req, maxJSONBodyBytes, false); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	updated, err := a.UpdateApp(r.Context(), id, req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"app": updated,
	})
}

func (a *DockerAppsAddon) handleDeleteApp(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	removeVols := strings.EqualFold(r.URL.Query().Get("remove_volumes"), "true")
	lc, err := a.DeleteApp(r.Context(), id, removeVols)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"deleted":   true,
		"app_id":    id,
		"lifecycle": lc,
	})
}

func (a *DockerAppsAddon) handleDeployApp(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req DeployAppRequest
	if err := decodeJSONBody(w, r, &req, maxJSONBodyBytes, true); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	res, err := a.DeployApp(r.Context(), id, req, actorFromRequest(r))
	if err != nil {
		if res.Deployment.ID != "" {
			statusCode := mapErrorStatus(err)
			writeNoStoreJSON(w, statusCode, map[string]any{
				"ok":         false,
				"error":      err.Error(),
				"app":        res.App,
				"deployment": res.Deployment,
			})
			return
		}
		writeServiceError(w, err)
		return
	}
	if !res.OK {
		writeNoStoreJSON(w, http.StatusUnprocessableEntity, res)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, res)
}

func (a *DockerAppsAddon) makeLifecycleHandler(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		lc, app, err := a.LifecycleApp(r.Context(), id, action)
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeNoStoreJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"lifecycle": lc,
			"app":       app,
		})
	}
}

func (a *DockerAppsAddon) handleRollbackApp(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req RollbackAppRequest
	if err := decodeJSONBody(w, r, &req, maxSmallBodyBytes, true); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	res, err := a.RollbackApp(r.Context(), id, req, actorFromRequest(r))
	if err != nil {
		if res.Deployment.ID != "" {
			statusCode := mapErrorStatus(err)
			writeNoStoreJSON(w, statusCode, map[string]any{
				"ok":         false,
				"error":      err.Error(),
				"app":        res.App,
				"deployment": res.Deployment,
			})
			return
		}
		writeServiceError(w, err)
		return
	}
	if !res.OK {
		writeNoStoreJSON(w, http.StatusUnprocessableEntity, res)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, res)
}

func (a *DockerAppsAddon) handleListDeployments(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	limit := defaultDeployLimit
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 1 || parsed > 200 {
			writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{"error": "limit must be an integer between 1 and 200"})
			return
		}
		limit = parsed
	}
	deps, err := a.ListDeployments(r.Context(), id, limit)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"app_id":      id,
		"deployments": deps,
		"count":       len(deps),
	})
}

func (a *DockerAppsAddon) handleAppLiveStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	resp, err := a.LiveStatus(r.Context(), id)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, resp)
}

func (a *DockerAppsAddon) handleAppLiveStats(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	resp, err := a.LiveStats(r.Context(), id)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, resp)
}

func (a *DockerAppsAddon) handleAppLogs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	q := r.URL.Query()
	tail := defaultLogTailLines
	if rawTail := strings.TrimSpace(q.Get("tail")); rawTail != "" {
		parsed, err := strconv.Atoi(rawTail)
		if err != nil {
			writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{"error": "tail must be a valid integer"})
			return
		}
		tail = parsed
	}
	timestamps := strings.EqualFold(q.Get("timestamps"), "true") || q.Get("timestamps") == "1"
	resp, err := a.LiveLogs(
		r.Context(),
		id,
		tail,
		strings.TrimSpace(q.Get("since")),
		strings.TrimSpace(q.Get("service")),
		strings.TrimSpace(q.Get("container_name")),
		timestamps,
	)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, resp)
}

func (a *DockerAppsAddon) handleAppExec(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req ExecAppRequest
	if err := decodeJSONBody(w, r, &req, maxSmallBodyBytes, false); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	resp, err := a.ExecOnce(r.Context(), id, req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, resp)
}

func (a *DockerAppsAddon) handleGetEnv(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	vars, err := a.GetEnvVars(r.Context(), id)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"app_id": id,
		"env":    vars,
		"count":  len(vars),
	})
}

type putEnvHTTPRequest struct {
	Env []EnvVarInput `json:"env"`
}

func (a *DockerAppsAddon) handlePutEnv(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req putEnvHTTPRequest
	if err := decodeJSONBody(w, r, &req, maxJSONBodyBytes, false); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	vars, err := a.PutEnvVars(r.Context(), id, req.Env)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"app_id": id,
		"env":    vars,
		"count":  len(vars),
	})
}

func (a *DockerAppsAddon) handleGetVolumes(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	resp, err := a.GetVolumes(r.Context(), id)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, resp)
}

func (a *DockerAppsAddon) handleListRegistries(w http.ResponseWriter, r *http.Request) {
	regs, err := a.ListRegistries(r.Context())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"registries": regs,
		"count":      len(regs),
	})
}

func (a *DockerAppsAddon) handleCreateRegistry(w http.ResponseWriter, r *http.Request) {
	var req CreateRegistryRequest
	if err := decodeJSONBody(w, r, &req, maxSmallBodyBytes, false); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	created, err := a.CreateRegistry(r.Context(), req, actorFromRequest(r))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, map[string]any{
		"registry": created,
	})
}

func (a *DockerAppsAddon) handleDeleteRegistry(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.DeleteRegistry(r.Context(), id); err != nil {
		writeServiceError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"deleted":     true,
		"registry_id": id,
	})
}

type validateComposeHTTPRequest struct {
	ComposeYAML string `json:"compose_yaml"`
}

func (a *DockerAppsAddon) handleValidateCompose(w http.ResponseWriter, r *http.Request) {
	var req validateComposeHTTPRequest
	if err := decodeJSONBody(w, r, &req, maxJSONBodyBytes, false); err != nil {
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]any{
			"valid": false,
			"error": err.Error(),
		})
		return
	}
	res := ValidateComposeYAML(req.ComposeYAML)
	if !res.Valid {
		writeNoStoreJSON(w, http.StatusBadRequest, res)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, res)
}

func (a *DockerAppsAddon) handleUIEntryJS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(embeddedUIEntryJS)
}

// --- HTTP Response & Decoding Helpers ---

func actorFromRequest(r *http.Request) string {
	if email := strings.TrimSpace(r.Header.Get(addonrpc.HeaderPrincipalEmail)); email != "" {
		return email
	}
	return strings.TrimSpace(r.Header.Get(addonrpc.HeaderPrincipalUserID))
}

func defaultString(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64, allowEmpty bool) error {
	if r.Body == nil {
		if allowEmpty {
			return nil
		}
		return errors.New("request body is required")
	}
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("read request body: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		if allowEmpty {
			return nil
		}
		return errors.New("request body must not be empty")
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return errors.New("request body must be valid JSON")
	}
	return nil
}

func mapErrorStatus(err error) int {
	switch {
	case isError(err, ErrValidation):
		return http.StatusBadRequest
	case isError(err, ErrNotFound):
		return http.StatusNotFound
	case isError(err, ErrAlreadyExists), isError(err, ErrInvalidState):
		return http.StatusConflict
	case isError(err, ErrBrokerUnavailable):
		return http.StatusServiceUnavailable
	}

	if st, ok := grpcStatusFromError(err); ok {
		switch st.Code() {
		case codes.InvalidArgument:
			return http.StatusBadRequest
		case codes.Unauthenticated:
			return http.StatusUnauthorized
		case codes.PermissionDenied:
			return http.StatusForbidden
		case codes.NotFound:
			return http.StatusNotFound
		case codes.AlreadyExists, codes.FailedPrecondition:
			return http.StatusConflict
		case codes.ResourceExhausted:
			return http.StatusTooManyRequests
		case codes.Unavailable:
			return http.StatusServiceUnavailable
		case codes.DeadlineExceeded:
			return http.StatusGatewayTimeout
		case codes.Canceled:
			return http.StatusRequestTimeout
		default:
			return http.StatusBadGateway
		}
	}
	return http.StatusBadGateway
}

func grpcStatusFromError(err error) (*status.Status, bool) {
	if err == nil {
		return nil, false
	}
	if st, ok := status.FromError(err); ok {
		return st, true
	}
	var grpcErr interface{ GRPCStatus() *status.Status }
	if errors.As(err, &grpcErr) {
		if st := grpcErr.GRPCStatus(); st != nil {
			return st, true
		}
	}
	return nil, false
}

func writeServiceError(w http.ResponseWriter, err error) {
	writeNoStoreJSON(w, mapErrorStatus(err), map[string]any{
		"error": err.Error(),
	})
}

func writeNoStoreJSON(w http.ResponseWriter, statusCode int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeCachedJSON(w http.ResponseWriter, statusCode int, cacheControl string, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if statusCode >= http.StatusBadRequest {
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		w.Header().Set("Pragma", "no-cache")
	} else {
		w.Header().Set("Cache-Control", cacheControl)
	}
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(payload)
}
