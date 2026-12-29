package nodeshttp

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

const maxRequestBodyBytes = 1 << 20 // 1 MiB

// Handler exposes HTTP endpoints for the nodes module.
type Handler struct {
	svc *nodes.Service
}

// NewHandler creates a new HTTP handler backed by nodes.Service.
func NewHandler(svc *nodes.Service) *Handler {
	return &Handler{svc: svc}
}

// RegisterRoutes attaches all nodes API routes to mux.
func RegisterRoutes(mux *http.ServeMux, svc *nodes.Service) {
	h := NewHandler(svc)
	mux.Handle("GET /api/v1/nodes", http.HandlerFunc(h.handleListNodes))
	mux.Handle("POST /api/v1/nodes", httpkit.NoStoreMiddleware(http.HandlerFunc(h.handleEnrollNode)))
	mux.Handle("GET /api/v1/nodes/{id}", http.HandlerFunc(h.handleGetNode))
	mux.Handle("DELETE /api/v1/nodes/{id}", http.HandlerFunc(h.handleDeleteNode))
	mux.Handle("POST /api/v1/nodes/{id}/heartbeat", httpkit.NoStoreMiddleware(http.HandlerFunc(h.handleHeartbeat)))
	mux.Handle("POST /api/v1/nodes/{id}/drift", httpkit.NoStoreMiddleware(http.HandlerFunc(h.handleRecordDrift)))
	mux.Handle("GET /api/v1/nodes/{id}/drift", httpkit.NoStoreMiddleware(http.HandlerFunc(h.handleListDrift)))
}

func (h *Handler) handleListNodes(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePrincipal(w, r); !ok {
		return
	}
	list, err := h.svc.ListNodes(r.Context())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"nodes": list})
}

func (h *Handler) handleEnrollNode(w http.ResponseWriter, r *http.Request) {
	principal, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req nodes.EnrollNodeRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	bundle, err := h.svc.EnrollNode(r.Context(), principal.UserID, req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, bundle)
}

func (h *Handler) handleGetNode(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePrincipal(w, r); !ok {
		return
	}
	nodeID := r.PathValue("id")
	node, err := h.svc.GetNode(r.Context(), nodeID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, node)
}

func (h *Handler) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	principal, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	nodeID := r.PathValue("id")
	if err := h.svc.DeleteNode(r.Context(), principal.UserID, nodeID); err != nil {
		writeServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	if !h.authorizeNodeCallbackOrAdmin(w, r, nodeID) {
		return
	}
	var req nodes.HeartbeatRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	updated, err := h.svc.RecordHeartbeat(r.Context(), nodeID, req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, updated)
}

func (h *Handler) handleRecordDrift(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	if !h.authorizeNodeCallbackOrAdmin(w, r, nodeID) {
		return
	}
	var req nodes.RecordDriftRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	report, err := h.svc.RecordDrift(r.Context(), nodeID, req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, report)
}

func (h *Handler) handleListDrift(w http.ResponseWriter, r *http.Request) {
	principal, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	nodeID := r.PathValue("id")
	reports, err := h.svc.ListDriftReports(r.Context(), principal.UserID, nodeID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

// authorizeNodeCallbackOrAdmin allows either a verified mTLS peer certificate whose CommonName
// matches nodeID, or an authenticated principal with nodes:manage permission.
func (h *Handler) authorizeNodeCallbackOrAdmin(w http.ResponseWriter, r *http.Request, nodeID string) bool {
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 {
		if r.TLS.PeerCertificates[0].Subject.CommonName == nodeID {
			return true
		}
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "mTLS client certificate does not match node ID")
		return false
	}
	principal, ok := requirePrincipal(w, r)
	if !ok {
		return false
	}
	if err := h.svc.AuthorizeManage(r.Context(), principal.UserID); err != nil {
		writeServiceError(w, err)
		return false
	}
	return true
}

func requirePrincipal(w http.ResponseWriter, r *http.Request) (httpkit.Principal, bool) {
	p, ok := httpkit.PrincipalFromContext(r.Context())
	if !ok || p.UserID == "" {
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return httpkit.Principal{}, false
	}
	return p, true
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	defer func() { _ = r.Body.Close() }()
	limited := http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(limited)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON request body")
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "unexpected trailing JSON data")
		return false
	}
	return true
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, nodes.ErrForbidden):
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "insufficient permissions")
	case errors.Is(err, nodes.ErrNotFound):
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "node not found")
	case errors.Is(err, nodes.ErrAlreadyExists):
		httpkit.WriteProblem(w, http.StatusConflict, "Conflict", "node already exists")
	case errors.Is(err, nodes.ErrInvalidRole), errors.Is(err, nodes.ErrInvalidInput), errors.Is(err, nodes.ErrInvalidAddress):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal server error")
	}
}
