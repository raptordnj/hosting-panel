package http

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/hosting-panel/hosting-panel/internal/modules/backups"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

// Handler serves HTTP endpoints for the backups module.
type Handler struct {
	svc *backups.Service
}

// RegisterRoutes wires all backups HTTP routes onto mux.
// Target mutations (credentials) and all snapshot endpoints are unconditionally wrapped with httpkit.NoStoreMiddleware.
func RegisterRoutes(mux *http.ServeMux, svc *backups.Service) {
	h := &Handler{svc: svc}

	mux.HandleFunc("GET /api/v1/backup-targets", h.listTargets)
	mux.Handle("POST /api/v1/backup-targets", httpkit.NoStoreMiddleware(http.HandlerFunc(h.createTarget)))
	mux.Handle("DELETE /api/v1/backup-targets/{targetId}", httpkit.NoStoreMiddleware(http.HandlerFunc(h.deleteTarget)))

	mux.HandleFunc("GET /api/v1/apps/{id}/backup-policy", h.getPolicy)
	mux.HandleFunc("PUT /api/v1/apps/{id}/backup-policy", h.upsertPolicy)

	mux.Handle("GET /api/v1/apps/{id}/backups", httpkit.NoStoreMiddleware(http.HandlerFunc(h.listSnapshots)))
	mux.Handle("POST /api/v1/apps/{id}/backups", httpkit.NoStoreMiddleware(http.HandlerFunc(h.createSnapshot)))
	mux.Handle("POST /api/v1/apps/{id}/backups/{snapshotId}/restore", httpkit.NoStoreMiddleware(http.HandlerFunc(h.restoreSnapshot)))
	mux.Handle("DELETE /api/v1/apps/{id}/backups/{snapshotId}", httpkit.NoStoreMiddleware(http.HandlerFunc(h.deleteSnapshot)))
}

func requirePrincipal(w http.ResponseWriter, r *http.Request) (httpkit.Principal, bool) {
	p, ok := httpkit.PrincipalFromContext(r.Context())
	if !ok || p.UserID == "" {
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return httpkit.Principal{}, false
	}
	return p, true
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, backups.ErrNotFound):
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "resource not found")
	case errors.Is(err, backups.ErrForbidden):
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "access denied")
	case errors.Is(err, backups.ErrInvalidInput):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	case errors.Is(err, backups.ErrConflict):
		httpkit.WriteProblem(w, http.StatusConflict, "Conflict", err.Error())
	case errors.Is(err, backups.ErrUnavailable):
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", err.Error())
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal error")
	}
}

func (h *Handler) listTargets(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	items, err := h.svc.ListTargets(r.Context(), p.UserID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, items)
}

func (h *Handler) createTarget(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req backups.CreateTargetRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	created, err := h.svc.CreateTarget(r.Context(), p.UserID, req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *Handler) deleteTarget(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteTarget(r.Context(), p.UserID, r.PathValue("targetId")); err != nil {
		writeServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) getPolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	pol, err := h.svc.GetPolicy(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, pol)
}

func (h *Handler) upsertPolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req backups.UpsertPolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	pol, err := h.svc.UpsertPolicy(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, pol)
}

func (h *Handler) listSnapshots(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	snaps, err := h.svc.ListSnapshots(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, snaps)
}

func (h *Handler) createSnapshot(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req backups.TriggerBackupRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
			return
		}
	}
	snap, err := h.svc.CreateSnapshot(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, snap)
}

func (h *Handler) restoreSnapshot(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req backups.RestoreBackupRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
			return
		}
	}
	res, err := h.svc.RestoreSnapshot(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("snapshotId"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) deleteSnapshot(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteSnapshot(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("snapshotId")); err != nil {
		writeServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
