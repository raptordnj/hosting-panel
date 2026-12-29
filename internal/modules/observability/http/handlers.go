package http

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/modules/observability"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

const maxJSONBodyBytes = 1 << 20 // 1 MiB

// Handler serves HTTP and SSE endpoints for the observability module.
type Handler struct {
	svc *observability.Service
}

// RegisterRoutes wires all observability HTTP & SSE routes onto mux.
// Strict httpkit.NoStoreMiddleware (Cache-Control: no-store, max-age=0 + Pragma: no-cache)
// is unconditionally enforced on live process controls/status, SSE streams, live metrics,
// active alerts, and alert rules. Cached endpoints (/metrics/summary and /wizard/schemas)
// remain cacheable per Global High-RPS Cache Policy §6.3.
func RegisterRoutes(mux *http.ServeMux, svc *observability.Service) {
	h := &Handler{svc: svc}

	// Live process controls & status (STRICT no-store)
	mux.Handle("GET /api/v1/apps/{id}/process/status", httpkit.NoStoreMiddleware(http.HandlerFunc(h.getProcessStatus)))
	mux.Handle("POST /api/v1/apps/{id}/process/{action}", httpkit.NoStoreMiddleware(http.HandlerFunc(h.controlProcess)))

	// Unified live log & deployment SSE streaming (STRICT no-store + text/event-stream + X-Accel-Buffering: no)
	mux.Handle("GET /api/v1/apps/{id}/logs/stream", httpkit.NoStoreMiddleware(http.HandlerFunc(h.streamAppLogs)))
	mux.Handle("GET /api/v1/deployments/{id}/stream", httpkit.NoStoreMiddleware(http.HandlerFunc(h.streamDeployment)))

	// Analytical metrics summary (two-tier cached) vs live cgroup metrics (STRICT no-store)
	mux.HandleFunc("GET /api/v1/apps/{id}/metrics/summary", h.getMetricsSummary)
	mux.Handle("GET /api/v1/apps/{id}/metrics/live", httpkit.NoStoreMiddleware(http.HandlerFunc(h.getLiveMetrics)))

	// Active alerts & alert rules (STRICT no-store)
	mux.Handle("GET /api/v1/alerts/active", httpkit.NoStoreMiddleware(http.HandlerFunc(h.listActiveAlerts)))
	mux.Handle("GET /api/v1/alert-rules", httpkit.NoStoreMiddleware(http.HandlerFunc(h.listAlertRules)))
	mux.Handle("POST /api/v1/alert-rules", httpkit.NoStoreMiddleware(http.HandlerFunc(h.createAlertRule)))
	mux.Handle("DELETE /api/v1/alert-rules/{id}", httpkit.NoStoreMiddleware(http.HandlerFunc(h.deleteAlertRule)))

	// 10-step wizard schema catalog (L1-only cached)
	mux.HandleFunc("GET /api/v1/wizard/schemas", h.getWizardSchemas)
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
	case errors.Is(err, observability.ErrUnauthorized):
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
	case errors.Is(err, observability.ErrNotFound):
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "resource not found")
	case errors.Is(err, observability.ErrForbidden):
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "access denied")
	case errors.Is(err, observability.ErrInvalidInput):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	case errors.Is(err, observability.ErrConflict):
		httpkit.WriteProblem(w, http.StatusConflict, "Conflict", err.Error())
	case errors.Is(err, observability.ErrUnavailable):
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "observability backend unavailable")
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal error")
	}
}

func startSSE(w http.ResponseWriter) *http.ResponseController {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	return rc
}

func writeSSEEvent(w http.ResponseWriter, rc *http.ResponseController, eventName string, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventName, b); err != nil {
		return err
	}
	_ = rc.Flush()
	return nil
}

func (h *Handler) getProcessStatus(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	status, err := h.svc.GetProcessStatus(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, status)
}

func (h *Handler) controlProcess(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	action := observability.ProcessAction(strings.TrimSpace(r.PathValue("action")))
	status, err := h.svc.ControlProcess(r.Context(), p.UserID, r.PathValue("id"), action)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, status)
}

func (h *Handler) streamAppLogs(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}

	q := r.URL.Query()
	source := observability.LogSource(strings.TrimSpace(q.Get("source")))
	if source == "" {
		source = observability.LogSourceJournald
	}

	tailLines := int32(observability.DefaultLogTailLines)
	if rawTail := strings.TrimSpace(q.Get("tail")); rawTail != "" {
		n, err := strconv.ParseInt(rawTail, 10, 32)
		if err != nil || n < 0 || n > observability.MaxLogTailLines {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "tail must be an integer between 0 and 10000")
			return
		}
		tailLines = int32(n)
	}

	follow := true
	if rawFollow := strings.TrimSpace(q.Get("follow")); rawFollow != "" {
		b, err := strconv.ParseBool(rawFollow)
		if err != nil {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "follow must be a boolean")
			return
		}
		follow = b
	}

	var sinceUnixMS int64
	if rawSince := strings.TrimSpace(q.Get("since_unix_ms")); rawSince != "" {
		ms, err := strconv.ParseInt(rawSince, 10, 64)
		if err != nil || ms < 0 {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "since_unix_ms must be a non-negative integer")
			return
		}
		sinceUnixMS = ms
	}

	prepared, err := h.svc.OpenLogStream(r.Context(), p.UserID, r.PathValue("id"), observability.LogStreamRequest{
		Source:      source,
		TailLines:   tailLines,
		Follow:      follow,
		SinceUnixMS: sinceUnixMS,
	})
	if err != nil {
		writeServiceError(w, err)
		return
	}

	rc := startSSE(w)
	if err := prepared.Stream(r.Context(), func(ev observability.LogEvent) error {
		return writeSSEEvent(w, rc, "log", ev)
	}); err != nil && r.Context().Err() == nil {
		_ = writeSSEEvent(w, rc, "error", map[string]string{"error": "log stream interrupted"})
	}
}

func (h *Handler) streamDeployment(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}

	prepared, err := h.svc.OpenDeploymentStream(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}

	rc := startSSE(w)
	if err := prepared.Stream(r.Context(), func(prog observability.WorkflowProgress) error {
		return writeSSEEvent(w, rc, "progress", prog)
	}); err != nil && r.Context().Err() == nil {
		_ = writeSSEEvent(w, rc, "error", map[string]string{"error": "deployment stream interrupted"})
	}
}

func (h *Handler) getMetricsSummary(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	window := observability.MetricsWindow(strings.TrimSpace(r.URL.Query().Get("window")))
	if window == "" {
		window = observability.Window15m
	}
	summary, err := h.svc.GetMetricsSummary(r.Context(), p.UserID, r.PathValue("id"), window)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, summary)
}

func (h *Handler) getLiveMetrics(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	metrics, err := h.svc.GetLiveMetrics(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, metrics)
}

func (h *Handler) listActiveAlerts(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	appIDFilter := strings.TrimSpace(r.URL.Query().Get("app_id"))
	alerts, err := h.svc.ListActiveAlerts(r.Context(), p.UserID, appIDFilter)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, alerts)
}

func (h *Handler) listAlertRules(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	appIDFilter := strings.TrimSpace(r.URL.Query().Get("app_id"))
	rules, err := h.svc.ListAlertRules(r.Context(), p.UserID, appIDFilter)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, rules)
}

func (h *Handler) createAlertRule(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	var req observability.CreateAlertRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return
	}
	rule, err := h.svc.CreateAlertRule(r.Context(), p.UserID, req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, rule)
}

func (h *Handler) deleteAlertRule(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteAlertRule(r.Context(), p.UserID, r.PathValue("id")); err != nil {
		writeServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) getWizardSchemas(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePrincipal(w, r); !ok {
		return
	}
	catalog, err := h.svc.GetWizardSchemas(r.Context())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, catalog)
}
