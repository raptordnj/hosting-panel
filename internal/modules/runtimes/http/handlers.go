package runtimeshttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

const maxRequestBodyBytes = 1 << 20 // 1 MiB

// ServiceAPI defines the narrow runtime service operations consumed by HTTP handlers.
type ServiceAPI interface {
	GetCompatibilityMatrix(ctx context.Context) (*runtimes.CompatibilityMatrixSnapshot, error)
	DiscoverAvailableVersions(ctx context.Context, providerID runtimes.ProviderID, channel runtimes.VersionChannel) ([]runtimes.AvailableVersion, error)
	ListInstalledVersions(ctx context.Context, nodeID string) (*runtimes.InstalledVersionsSnapshot, error)
	InstallVersion(ctx context.Context, principal httpkit.Principal, nodeID string, providerID runtimes.ProviderID, version string, opts runtimes.InstallOptions) (runtimes.InstallResult, error)
	UpgradeVersion(ctx context.Context, principal httpkit.Principal, nodeID string, providerID runtimes.ProviderID, fromVersion, toVersion string, opts runtimes.UpgradeOptions) (runtimes.UpgradeResult, error)
	UninstallVersion(ctx context.Context, principal httpkit.Principal, nodeID string, providerID runtimes.ProviderID, version string, opts runtimes.UninstallOptions) error
}

// Handlers exposes HTTP endpoints for the runtimes module.
type Handlers struct {
	svc ServiceAPI
}

// NewHandlers constructs a Handlers instance backed by svc.
func NewHandlers(svc ServiceAPI) *Handlers {
	return &Handlers{svc: svc}
}

// RegisterRoutes registers all runtimes module endpoints on mux.
func RegisterRoutes(mux *http.ServeMux, svc ServiceAPI) {
	h := NewHandlers(svc)
	mux.HandleFunc("GET /api/v1/runtimes/matrix", h.handleGetMatrix)
	mux.HandleFunc("GET /api/v1/runtimes/available", h.handleListAvailable)
	mux.HandleFunc("GET /api/v1/nodes/{nodeId}/runtimes", h.handleListInstalled)
	mux.HandleFunc("POST /api/v1/nodes/{nodeId}/runtimes", h.handleInstallOrUpgrade)
	mux.HandleFunc("DELETE /api/v1/nodes/{nodeId}/runtimes", h.handleUninstall)
}

func (h *Handlers) handleListAvailable(w http.ResponseWriter, r *http.Request) {
	providerID := runtimes.ProviderID(strings.TrimSpace(r.URL.Query().Get("provider_id")))
	channel := runtimes.VersionChannel(strings.TrimSpace(r.URL.Query().Get("channel")))
	versions, err := h.svc.DiscoverAvailableVersions(r.Context(), providerID, channel)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	if versions == nil {
		versions = []runtimes.AvailableVersion{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"versions": versions,
	})
}

func (h *Handlers) handleGetMatrix(w http.ResponseWriter, r *http.Request) {
	snap, err := h.svc.GetCompatibilityMatrix(r.Context())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, snap)
}

func (h *Handlers) handleListInstalled(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("nodeId"))
	snap, err := h.svc.ListInstalledVersions(r.Context(), nodeID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, snap)
}

type installOrUpgradeRequest struct {
	ProviderID     runtimes.ProviderID     `json:"provider_id"`
	Version        string                  `json:"version"`
	FromVersion    string                  `json:"from_version,omitempty"`
	ToVersion      string                  `json:"to_version,omitempty"`
	Action         string                  `json:"action,omitempty"`
	Options        runtimes.InstallOptions `json:"options,omitempty"`
	UpgradeOptions runtimes.UpgradeOptions `json:"upgrade_options,omitempty"`
}

func (h *Handlers) handleInstallOrUpgrade(w http.ResponseWriter, r *http.Request) {
	principal, ok := httpkit.PrincipalFromContext(r.Context())
	if !ok || principal.UserID == "" {
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return
	}

	nodeID := strings.TrimSpace(r.PathValue("nodeId"))
	var req installOrUpgradeRequest
	if err := decodeJSONBody(r, &req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if req.FromVersion != "" || strings.EqualFold(req.Action, "upgrade") {
		toVer := req.ToVersion
		if toVer == "" {
			toVer = req.Version
		}
		res, err := h.svc.UpgradeVersion(r.Context(), principal, nodeID, req.ProviderID, req.FromVersion, toVer, req.UpgradeOptions)
		if err != nil {
			writeServiceError(w, err)
			return
		}
		httpkit.WriteJSON(w, http.StatusOK, res)
		return
	}

	res, err := h.svc.InstallVersion(r.Context(), principal, nodeID, req.ProviderID, req.Version, req.Options)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, res)
}

type uninstallRequest struct {
	ProviderID runtimes.ProviderID `json:"provider_id"`
	Version    string              `json:"version"`
	Force      bool                `json:"force,omitempty"`
	PurgeCache bool                `json:"purge_cache,omitempty"`
}

func (h *Handlers) handleUninstall(w http.ResponseWriter, r *http.Request) {
	principal, ok := httpkit.PrincipalFromContext(r.Context())
	if !ok || principal.UserID == "" {
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return
	}

	nodeID := strings.TrimSpace(r.PathValue("nodeId"))
	q := r.URL.Query()
	req := uninstallRequest{
		ProviderID: runtimes.ProviderID(strings.TrimSpace(q.Get("provider_id"))),
		Version:    strings.TrimSpace(q.Get("version")),
	}
	if forceStr := strings.TrimSpace(q.Get("force")); forceStr != "" {
		parsed, err := strconv.ParseBool(forceStr)
		if err != nil {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid force query parameter")
			return
		}
		req.Force = parsed
	}
	if purgeStr := strings.TrimSpace(q.Get("purge_cache")); purgeStr != "" {
		parsed, err := strconv.ParseBool(purgeStr)
		if err != nil {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid purge_cache query parameter")
			return
		}
		req.PurgeCache = parsed
	}

	// Allow optional JSON body when query parameters are omitted.
	if r.Body != nil && (req.ProviderID == "" || req.Version == "") {
		var bodyReq uninstallRequest
		err := decodeJSONBody(r, &bodyReq)
		if err != nil && !errors.Is(err, io.EOF) {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
			return
		}
		if err == nil {
			if req.ProviderID == "" {
				req.ProviderID = bodyReq.ProviderID
			}
			if req.Version == "" {
				req.Version = bodyReq.Version
			}
			if bodyReq.Force {
				req.Force = true
			}
			if bodyReq.PurgeCache {
				req.PurgeCache = true
			}
		}
	}

	err := h.svc.UninstallVersion(r.Context(), principal, nodeID, req.ProviderID, req.Version, runtimes.UninstallOptions{
		Force:      req.Force,
		PurgeCache: req.PurgeCache,
	})
	if err != nil {
		writeServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func decodeJSONBody(r *http.Request, dst any) error {
	if r.Body == nil {
		return io.EOF
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxRequestBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, runtimes.ErrUnauthorized):
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", err.Error())
	case errors.Is(err, runtimes.ErrForbidden):
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", err.Error())
	case errors.Is(err, runtimes.ErrProviderNotFound), errors.Is(err, runtimes.ErrVersionNotInstalled), errors.Is(err, runtimes.ErrNotFound):
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", err.Error())
	case errors.Is(err, runtimes.ErrRuntimeInUse), errors.Is(err, runtimes.ErrVersionAlreadyInstalled):
		httpkit.WriteProblem(w, http.StatusConflict, "Conflict", err.Error())
	case errors.Is(err, runtimes.ErrInvalidInput), errors.Is(err, runtimes.ErrInvalidProviderID), errors.Is(err, runtimes.ErrUnsupportedVersion), errors.Is(err, runtimes.ErrUnsupportedDistro):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal runtime service error")
	}
}
