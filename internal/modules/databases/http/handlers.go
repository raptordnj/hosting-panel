package http

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/hosting-panel/hosting-panel/internal/modules/databases"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

// Handler serves HTTP endpoints for the databases module.
type Handler struct {
	svc *databases.Service
}

// RegisterRoutes wires all databases HTTP routes onto mux.
// Credential-bearing and live dump/restore endpoints are unconditionally wrapped in httpkit.NoStoreMiddleware.
func RegisterRoutes(mux *http.ServeMux, svc *databases.Service) {
	h := &Handler{svc: svc}

	mux.HandleFunc("GET /api/v1/apps/{id}/databases", h.listDatabases)
	mux.Handle("POST /api/v1/apps/{id}/databases", httpkit.NoStoreMiddleware(http.HandlerFunc(h.createDatabase)))
	mux.HandleFunc("DELETE /api/v1/apps/{id}/databases/{dbId}", h.deleteDatabase)
	mux.Handle("POST /api/v1/apps/{id}/databases/{dbId}/rotate-password", httpkit.NoStoreMiddleware(http.HandlerFunc(h.rotatePassword)))
	mux.Handle("POST /api/v1/apps/{id}/databases/{dbId}/dump", httpkit.NoStoreMiddleware(http.HandlerFunc(h.dumpDatabase)))
	mux.Handle("POST /api/v1/apps/{id}/databases/{dbId}/restore", httpkit.NoStoreMiddleware(http.HandlerFunc(h.restoreDatabase)))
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
	case errors.Is(err, databases.ErrNotFound):
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "resource not found")
	case errors.Is(err, databases.ErrForbidden):
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "access denied")
	case errors.Is(err, databases.ErrInvalidInput):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	case errors.Is(err, databases.ErrConflict):
		httpkit.WriteProblem(w, http.StatusConflict, "Conflict", err.Error())
	case errors.Is(err, databases.ErrUnavailable):
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", err.Error())
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal error")
	}
}

func (h *Handler) listDatabases(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	items, err := h.svc.ListDatabases(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, items)
}

func (h *Handler) createDatabase(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req databases.CreateDatabaseRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	created, err := h.svc.CreateDatabase(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, created)
}

func (h *Handler) deleteDatabase(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteDatabase(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("dbId")); err != nil {
		writeServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) rotatePassword(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	rotated, err := h.svc.RotatePassword(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("dbId"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, rotated)
}

func (h *Handler) dumpDatabase(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req databases.DumpDatabaseRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
			return
		}
	}
	res, err := h.svc.DumpDatabase(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("dbId"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) restoreDatabase(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req databases.RestoreDatabaseRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	res, err := h.svc.RestoreDatabase(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("dbId"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}
