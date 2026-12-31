package securityhttp

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/security"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

const maxRequestBodyBytes = 64 << 10 // 64 KiB

// Handler exposes HTTP endpoints for the security module.
type Handler struct {
	svc *security.Service
}

// NewHandler creates a security HTTP Handler backed by svc.
func NewHandler(svc *security.Service) *Handler {
	return &Handler{svc: svc}
}

// RegisterRoutes mounts ALL security module routes onto mux (node firewall, Fail2Ban,
// host services, per-site security rules, and panel 2FA/TOTP).
func RegisterRoutes(mux *http.ServeMux, svc *security.Service) {
	RegisterNodeAndAppRoutes(mux, svc)
	RegisterAuth2FARoutes(mux, svc)
}

// RegisterNodeAndAppRoutes mounts per-node (Firewall, Fail2Ban, Host Services) and
// per-app (Site Security Rules) endpoints on mux.
func RegisterNodeAndAppRoutes(mux *http.ServeMux, svc *security.Service) {
	h := NewHandler(svc)
	noStore := httpkit.NoStoreMiddleware

	// 1. Firewall Manager (Global Admin, per-node; GET backed by sec:fw:v1:{nodeId})
	mux.HandleFunc("GET /api/v1/nodes/{nodeId}/firewall", h.listFirewallRules)
	mux.Handle("POST /api/v1/nodes/{nodeId}/firewall", noStore(http.HandlerFunc(h.createFirewallRule)))
	mux.Handle("DELETE /api/v1/nodes/{nodeId}/firewall/{ruleId}", noStore(http.HandlerFunc(h.deleteFirewallRule)))

	// 2. Fail2Ban & Host Services Manager (Global Admin, per-node — STRICT no-store + route bulkheads)
	servicesReadBulkhead := httpkit.BulkheadMiddlewareWithConfig(httpkit.BulkheadConfig{
		MaxConcurrent: 32,
		WaitTimeout:   2 * time.Second,
	})
	servicesWriteBulkhead := httpkit.BulkheadMiddlewareWithConfig(httpkit.BulkheadConfig{
		MaxConcurrent: 8,
		WaitTimeout:   5 * time.Second,
	})
	mux.Handle("GET /api/v1/nodes/{nodeId}/fail2ban", noStore(http.HandlerFunc(h.listFail2BanJails)))
	mux.Handle("POST /api/v1/nodes/{nodeId}/fail2ban/unban", noStore(http.HandlerFunc(h.unbanIP)))
	mux.Handle("GET /api/v1/nodes/{nodeId}/services", noStore(servicesReadBulkhead(http.HandlerFunc(h.listHostServices))))
	mux.Handle("POST /api/v1/nodes/{nodeId}/services/{service}/{action}", noStore(servicesWriteBulkhead(http.HandlerFunc(h.manageHostService))))

	// 3. Per-Site Security Rules (4-scope RBAC 404 IDOR; GET backed by masked sec:site:v1:{appId})
	mux.HandleFunc("GET /api/v1/apps/{id}/security/rules", h.listSiteRules)
	mux.Handle("POST /api/v1/apps/{id}/security/rules", noStore(http.HandlerFunc(h.createSiteRule)))
	mux.Handle("DELETE /api/v1/apps/{id}/security/rules/{ruleId}", noStore(http.HandlerFunc(h.deleteSiteRule)))
}

// RegisterAuth2FARoutes mounts Panel 2FA / TOTP endpoints on mux, ALL unconditionally wrapped
// in httpkit.NoStoreMiddleware.
func RegisterAuth2FARoutes(mux *http.ServeMux, svc *security.Service) {
	h := NewHandler(svc)
	noStore := httpkit.NoStoreMiddleware

	// 4. Panel 2FA / TOTP (RFC 6238 — STRICT no-store)
	mux.Handle("GET /api/v1/auth/2fa/status", noStore(http.HandlerFunc(h.get2FAStatus)))
	mux.Handle("POST /api/v1/auth/2fa/setup", noStore(http.HandlerFunc(h.setup2FA)))
	mux.Handle("POST /api/v1/auth/2fa/verify", noStore(http.HandlerFunc(h.verify2FA)))
	mux.Handle("POST /api/v1/auth/2fa/disable", noStore(http.HandlerFunc(h.disable2FA)))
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
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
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
	case errors.Is(err, security.ErrUnauthorized):
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
	case errors.Is(err, security.ErrNotFound):
		detail := "resource not found"
		if msg := err.Error(); strings.Contains(msg, "not installed") || strings.Contains(msg, "node ") {
			detail = msg
		}
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", detail)
	case errors.Is(err, security.ErrForbidden):
		detail := "access denied"
		if msg := err.Error(); strings.Contains(msg, "anti-lockout") {
			detail = msg
		}
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", detail)
	case errors.Is(err, security.ErrInvalidCode):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Invalid Verification Code", err.Error())
	case errors.Is(err, security.ErrInvalidInput):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	case errors.Is(err, security.ErrConflict):
		httpkit.WriteProblem(w, http.StatusConflict, "Conflict", err.Error())
	case errors.Is(err, security.ErrUnavailable):
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", err.Error())
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal error")
	}
}

// --- 1. Firewall Handlers ---

func (h *Handler) listFirewallRules(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	snap, err := h.svc.ListFirewallRules(r.Context(), p, r.PathValue("nodeId"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, snap)
}

func (h *Handler) createFirewallRule(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req security.CreateFirewallRuleRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	rule, err := h.svc.CreateFirewallRule(r.Context(), p, r.PathValue("nodeId"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, rule)
}

func (h *Handler) deleteFirewallRule(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteFirewallRule(r.Context(), p, r.PathValue("nodeId"), r.PathValue("ruleId")); err != nil {
		writeServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- 2. Fail2Ban & Host Services Handlers ---

func (h *Handler) listFail2BanJails(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	st, err := h.svc.ListFail2BanJails(r.Context(), p, r.PathValue("nodeId"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, st)
}

func (h *Handler) unbanIP(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req security.UnbanIPRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	res, err := h.svc.UnbanIP(r.Context(), p, r.PathValue("nodeId"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) listHostServices(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	st, err := h.svc.ListHostServices(r.Context(), p, r.PathValue("nodeId"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, st)
}

func (h *Handler) manageHostService(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	res, err := h.svc.ManageHostService(
		r.Context(),
		p,
		r.PathValue("nodeId"),
		r.PathValue("service"),
		r.PathValue("action"),
	)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

// --- 3. Per-Site Security Rules Handlers ---

func (h *Handler) listSiteRules(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	snap, err := h.svc.ListSiteRules(r.Context(), p, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, snap)
}

func (h *Handler) createSiteRule(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req security.CreateSiteRuleRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	rule, err := h.svc.CreateSiteRule(r.Context(), p, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, rule)
}

func (h *Handler) deleteSiteRule(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteSiteRule(r.Context(), p, r.PathValue("id"), r.PathValue("ruleId")); err != nil {
		writeServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- 4. Panel 2FA / TOTP Handlers ---

func (h *Handler) get2FAStatus(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	st, err := h.svc.Get2FAStatus(r.Context(), p)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, st)
}

func (h *Handler) setup2FA(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	resp, err := h.svc.Setup2FA(r.Context(), p)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handler) verify2FA(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req security.TOTPVerifyRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	st, err := h.svc.Verify2FA(r.Context(), p, req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, st)
}

func (h *Handler) disable2FA(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req security.TOTPDisableRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	st, err := h.svc.Disable2FA(r.Context(), p, req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, st)
}
