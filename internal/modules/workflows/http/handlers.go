package http

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

// Handler serves HTTP routes for durable workflow submission and status queries.
type Handler struct {
	svc *workflows.Service
}

// RegisterRoutes registers all workflows HTTP endpoints on mux.
// Live workflow status queries emit strict Cache-Control: no-store headers.
func RegisterRoutes(mux *http.ServeMux, svc *workflows.Service) {
	h := &Handler{svc: svc}

	mux.Handle("POST /api/v1/apps/{id}/deploy", httpkit.NoStoreMiddleware(http.HandlerFunc(h.submitDeploy)))
	mux.Handle("POST /api/v1/apps/{id}/rollback", httpkit.NoStoreMiddleware(http.HandlerFunc(h.submitRollback)))
	mux.Handle("POST /api/v1/apps/{id}/staging/promote", httpkit.NoStoreMiddleware(http.HandlerFunc(h.submitStagingPromote)))
	mux.Handle("GET /api/v1/workflows/{id}", httpkit.NoStoreMiddleware(http.HandlerFunc(h.getWorkflow)))
	mux.Handle("GET /api/v1/apps/{id}/workflows", httpkit.NoStoreMiddleware(http.HandlerFunc(h.listAppWorkflows)))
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
	case errors.Is(err, workflows.ErrNotFound):
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "resource not found")
	case errors.Is(err, workflows.ErrForbidden):
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "access denied")
	case errors.Is(err, workflows.ErrInvalidInput):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	case errors.Is(err, workflows.ErrConflict):
		httpkit.WriteProblem(w, http.StatusConflict, "Conflict", "idempotency key conflict")
	case errors.Is(err, workflows.ErrEnqueueFailed):
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "workflow persisted but queue dispatch failed")
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal error")
	}
}

func (h *Handler) submitDeploy(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req workflows.DeployRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	if strings.TrimSpace(req.IdempotencyKey) == "" {
		req.IdempotencyKey = strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	}
	wf, err := h.svc.SubmitDeploy(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusAccepted, wf)
}

func (h *Handler) submitRollback(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req workflows.RollbackRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	if strings.TrimSpace(req.IdempotencyKey) == "" {
		req.IdempotencyKey = strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	}
	wf, err := h.svc.SubmitRollback(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusAccepted, wf)
}

func (h *Handler) submitStagingPromote(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req workflows.StagingPromoteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	if strings.TrimSpace(req.IdempotencyKey) == "" {
		req.IdempotencyKey = strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	}
	wf, err := h.svc.SubmitStagingPromote(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusAccepted, wf)
}

func (h *Handler) getWorkflow(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	wf, err := h.svc.GetWorkflow(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, wf)
}

func (h *Handler) listAppWorkflows(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	list, err := h.svc.ListAppWorkflows(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, list)
}
