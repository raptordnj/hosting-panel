package tenancyhttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

// Service is the narrow tenancy service contract required by HTTP handlers.
type Service interface {
	CreateZone(ctx context.Context, actorUserID string, req tenancy.CreateZoneRequest) (tenancy.Zone, error)
	GetZone(ctx context.Context, actorUserID, zoneID string) (tenancy.Zone, error)
	ListZones(ctx context.Context, actorUserID string) ([]tenancy.Zone, error)
	UpdateZone(ctx context.Context, actorUserID, zoneID string, req tenancy.UpdateZoneRequest) (tenancy.Zone, error)
	DeleteZone(ctx context.Context, actorUserID, zoneID string) error

	CreateSubzone(ctx context.Context, actorUserID, zoneID string, req tenancy.CreateSubzoneRequest) (tenancy.Subzone, error)
	GetSubzone(ctx context.Context, actorUserID, zoneID, subzoneID string) (tenancy.Subzone, error)
	ListSubzones(ctx context.Context, actorUserID, zoneID string) ([]tenancy.Subzone, error)
	UpdateSubzone(ctx context.Context, actorUserID, zoneID, subzoneID string, req tenancy.UpdateSubzoneRequest) (tenancy.Subzone, error)
	DeleteSubzone(ctx context.Context, actorUserID, zoneID, subzoneID string) error

	CreateRoleBinding(ctx context.Context, actorUserID string, req tenancy.CreateRoleBindingRequest) (tenancy.RoleBinding, error)
	ListRoleBindings(ctx context.Context, actorUserID string, filter tenancy.RoleBindingFilter) ([]tenancy.RoleBinding, error)
	DeleteRoleBinding(ctx context.Context, actorUserID, bindingID string) error
}

const maxRequestBodyBytes = 1 << 20 // 1 MiB

type handler struct {
	svc Service
}

// RegisterRoutes mounts the tenancy API endpoints onto mux with fail-closed authz and RFC 9457 errors.
func RegisterRoutes(mux *http.ServeMux, svc Service) {
	h := &handler{svc: svc}

	mux.HandleFunc("POST /api/v1/zones", h.createZone)
	mux.HandleFunc("GET /api/v1/zones", h.listZones)
	mux.HandleFunc("GET /api/v1/zones/{id}", h.getZone)
	mux.HandleFunc("PUT /api/v1/zones/{id}", h.updateZone)
	mux.HandleFunc("DELETE /api/v1/zones/{id}", h.deleteZone)

	mux.HandleFunc("POST /api/v1/zones/{id}/subzones", h.createSubzone)
	mux.HandleFunc("GET /api/v1/zones/{id}/subzones", h.listSubzones)
	mux.HandleFunc("GET /api/v1/zones/{id}/subzones/{subzoneId}", h.getSubzone)
	mux.HandleFunc("PUT /api/v1/zones/{id}/subzones/{subzoneId}", h.updateSubzone)
	mux.HandleFunc("DELETE /api/v1/zones/{id}/subzones/{subzoneId}", h.deleteSubzone)

	mux.HandleFunc("POST /api/v1/role-bindings", h.createRoleBinding)
	mux.HandleFunc("GET /api/v1/role-bindings", h.listRoleBindings)
	mux.HandleFunc("DELETE /api/v1/role-bindings/{id}", h.deleteRoleBinding)
}

func requirePrincipal(w http.ResponseWriter, r *http.Request) (httpkit.Principal, bool) {
	p, ok := httpkit.PrincipalFromContext(r.Context())
	if !ok || p.UserID == "" {
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return httpkit.Principal{}, false
	}
	return p, true
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON request body")
		return false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "unexpected trailing data in JSON request body")
		return false
	}
	return true
}

func writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, tenancy.ErrUnauthorized):
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
	case errors.Is(err, tenancy.ErrForbidden):
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "insufficient permissions for requested operation")
	case errors.Is(err, tenancy.ErrNotFound):
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "requested resource was not found")
	case errors.Is(err, tenancy.ErrConflict):
		httpkit.WriteProblem(w, http.StatusConflict, "Conflict", err.Error())
	case errors.Is(err, tenancy.ErrInvalidInput):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	case errors.Is(err, tenancy.ErrQuotaExceeded):
		httpkit.WriteProblem(w, http.StatusUnprocessableEntity, "Quota Exceeded", err.Error())
	case errors.Is(err, tenancy.ErrDomainOutOfScope):
		httpkit.WriteProblem(w, http.StatusUnprocessableEntity, "Domain Out of Scope", err.Error())
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal error")
	}
}

func (h *handler) createZone(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req tenancy.CreateZoneRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	z, err := h.svc.CreateZone(r.Context(), p.UserID, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, z)
}

func (h *handler) listZones(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	items, err := h.svc.ListZones(r.Context(), p.UserID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []tenancy.Zone{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) getZone(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	z, err := h.svc.GetZone(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, z)
}

func (h *handler) updateZone(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req tenancy.UpdateZoneRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	z, err := h.svc.UpdateZone(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, z)
}

func (h *handler) deleteZone(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteZone(r.Context(), p.UserID, r.PathValue("id")); err != nil {
		writeDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) createSubzone(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req tenancy.CreateSubzoneRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	sz, err := h.svc.CreateSubzone(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, sz)
}

func (h *handler) listSubzones(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	items, err := h.svc.ListSubzones(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []tenancy.Subzone{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) getSubzone(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	sz, err := h.svc.GetSubzone(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("subzoneId"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, sz)
}

func (h *handler) updateSubzone(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req tenancy.UpdateSubzoneRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	sz, err := h.svc.UpdateSubzone(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("subzoneId"), req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, sz)
}

func (h *handler) deleteSubzone(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteSubzone(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("subzoneId")); err != nil {
		writeDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) createRoleBinding(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req tenancy.CreateRoleBindingRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	b, err := h.svc.CreateRoleBinding(r.Context(), p.UserID, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, b)
}

func (h *handler) listRoleBindings(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	filter := tenancy.RoleBindingFilter{
		UserID:    q.Get("user_id"),
		ZoneID:    q.Get("zone_id"),
		SubzoneID: q.Get("subzone_id"),
	}
	items, err := h.svc.ListRoleBindings(r.Context(), p.UserID, filter)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []tenancy.RoleBinding{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *handler) deleteRoleBinding(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteRoleBinding(r.Context(), p.UserID, r.PathValue("id")); err != nil {
		writeDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
