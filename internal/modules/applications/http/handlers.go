package http

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

// Handler serves HTTP endpoints for the applications module.
type Handler struct {
	svc *applications.Service
}

// RegisterRoutes wires all applications HTTP routes onto mux.
// Sensitive secrets endpoints are unconditionally wrapped with httpkit.NoStoreMiddleware.
func RegisterRoutes(mux *http.ServeMux, svc *applications.Service) {
	h := &Handler{svc: svc}

	mux.HandleFunc("POST /api/v1/apps", h.createApp)
	mux.HandleFunc("GET /api/v1/apps", h.listApps)
	mux.HandleFunc("POST /api/v1/apps/preflight", h.runPreflight)
	mux.HandleFunc("GET /api/v1/apps/{id}", h.getApp)
	mux.HandleFunc("PATCH /api/v1/apps/{id}", h.updateApp)
	mux.HandleFunc("DELETE /api/v1/apps/{id}", h.deleteApp)
	mux.Handle("POST /api/v1/apps/{id}/staging/clone", httpkit.NoStoreMiddleware(http.HandlerFunc(h.cloneToStaging)))

	mux.Handle("GET /api/v1/apps/{id}/secrets", httpkit.NoStoreMiddleware(http.HandlerFunc(h.getDecryptedSecrets)))
	mux.Handle("PUT /api/v1/apps/{id}/secrets", httpkit.NoStoreMiddleware(http.HandlerFunc(h.setSecrets)))
	mux.HandleFunc("GET /api/v1/apps/{id}/secrets/masked", h.listSecretsMasked)

	mux.HandleFunc("POST /api/v1/db-engines", h.registerDBEngine)
	mux.HandleFunc("GET /api/v1/db-engines", h.listDBEngines)
	mux.HandleFunc("POST /api/v1/apps/{id}/db-attachments", h.attachDB)
	mux.HandleFunc("GET /api/v1/apps/{id}/db-attachments", h.listDBAttachments)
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
	case errors.Is(err, applications.ErrNotFound):
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "resource not found")
	case errors.Is(err, applications.ErrForbidden):
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "access denied")
	case errors.Is(err, applications.ErrInvalidInput):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	case errors.Is(err, applications.ErrConflict):
		httpkit.WriteProblem(w, http.StatusConflict, "Conflict", err.Error())
	case errors.Is(err, applications.ErrQuotaExceeded):
		httpkit.WriteProblem(w, http.StatusUnprocessableEntity, "Quota Exceeded", err.Error())
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal error")
	}
}

func (h *Handler) createApp(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req applications.CreateAppRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	app, err := h.svc.CreateApp(r.Context(), p.UserID, req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, app)
}

func (h *Handler) listApps(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	apps, err := h.svc.ListApps(r.Context(), p.UserID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, apps)
}

func (h *Handler) getApp(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	app, err := h.svc.GetApp(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, app)
}

func (h *Handler) updateApp(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req applications.UpdateAppRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	app, err := h.svc.UpdateApp(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, app)
}

func (h *Handler) deleteApp(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteApp(r.Context(), p.UserID, r.PathValue("id")); err != nil {
		writeServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) cloneToStaging(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req applications.CloneToStagingRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	app, err := h.svc.CloneToStaging(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, app)
}

func (h *Handler) runPreflight(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req applications.PreflightRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	report, err := h.svc.RunPreflight(r.Context(), p.UserID, req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, report)
}

func (h *Handler) setSecrets(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var kv map[string]string
	if err := json.NewDecoder(r.Body).Decode(&kv); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	if err := h.svc.SetSecrets(r.Context(), p.UserID, r.PathValue("id"), kv); err != nil {
		writeServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listSecretsMasked(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	masked, err := h.svc.ListSecretsMasked(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, masked)
}

func (h *Handler) getDecryptedSecrets(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	secrets, err := h.svc.GetDecryptedSecrets(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, secrets)
}

func (h *Handler) registerDBEngine(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req applications.RegisterDBEngineRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	engine, err := h.svc.RegisterDBEngine(r.Context(), p.UserID, req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, engine)
}

func (h *Handler) listDBEngines(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	engines, err := h.svc.ListDBEngines(r.Context(), p.UserID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, engines)
}

func (h *Handler) attachDB(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req applications.AttachDBRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	att, err := h.svc.AttachDB(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, att)
}

func (h *Handler) listDBAttachments(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	atts, err := h.svc.ListDBAttachments(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, atts)
}
