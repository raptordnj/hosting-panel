package http

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/modules/cron"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

const maxJSONBodyBytes = 1 << 20 // 1 MiB

// Handler serves HTTP endpoints for the cron module.
type Handler struct {
	svc *cron.Service
}

// RegisterRoutes wires all per-app cron job and live execution routes onto mux.
// Manual trigger (POST .../run) and live execution history (GET .../runs) are
// unconditionally wrapped with httpkit.NoStoreMiddleware.
func RegisterRoutes(mux *http.ServeMux, svc *cron.Service) {
	h := &Handler{svc: svc}

	mux.HandleFunc("GET /api/v1/apps/{id}/cron", h.listJobs)
	mux.HandleFunc("POST /api/v1/apps/{id}/cron", h.createJob)
	mux.HandleFunc("PATCH /api/v1/apps/{id}/cron/{jobId}", h.updateJob)
	mux.HandleFunc("DELETE /api/v1/apps/{id}/cron/{jobId}", h.deleteJob)

	// Strict no-store live execution & history routes
	mux.Handle("POST /api/v1/apps/{id}/cron/{jobId}/run", httpkit.NoStoreMiddleware(http.HandlerFunc(h.runJobNow)))
	mux.Handle("GET /api/v1/apps/{id}/cron/{jobId}/runs", httpkit.NoStoreMiddleware(http.HandlerFunc(h.listRuns)))
}

func requirePrincipal(w http.ResponseWriter, r *http.Request) (httpkit.Principal, bool) {
	p, ok := httpkit.PrincipalFromContext(r.Context())
	if !ok || strings.TrimSpace(p.UserID) == "" {
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return httpkit.Principal{}, false
	}
	return p, true
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, cron.ErrUnauthorized):
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
	case errors.Is(err, cron.ErrNotFound):
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "resource not found")
	case errors.Is(err, cron.ErrForbidden):
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "access denied")
	case errors.Is(err, cron.ErrInvalidInput):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	case errors.Is(err, cron.ErrConflict):
		httpkit.WriteProblem(w, http.StatusConflict, "Conflict", err.Error())
	case errors.Is(err, cron.ErrUnavailable):
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", err.Error())
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal error")
	}
}

func (h *Handler) listJobs(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	jobs, err := h.svc.ListJobs(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, jobs)
}

func (h *Handler) createJob(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	var req cron.CreateJobRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	job, err := h.svc.CreateJob(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, job)
}

func (h *Handler) updateJob(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	var req cron.UpdateJobRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	job, err := h.svc.UpdateJob(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("jobId"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, job)
}

func (h *Handler) deleteJob(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteJob(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("jobId")); err != nil {
		writeServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) runJobNow(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	run, err := h.svc.RunJobNow(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("jobId"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, run)
}

func (h *Handler) listRuns(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}

	limit := cron.DefaultRunsLimit
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 1 || n > cron.MaxRunsLimit {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "limit must be an integer between 1 and 200")
			return
		}
		limit = n
	}

	runs, err := h.svc.ListRuns(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("jobId"), limit)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, runs)
}
