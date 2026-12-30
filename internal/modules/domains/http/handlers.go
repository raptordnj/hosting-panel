package http

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/modules/domains"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

const maxJSONBodyBytes = 1 << 20 // 1 MiB

// Handler serves HTTP endpoints for the domains module.
type Handler struct {
	svc *domains.Service
}

// RegisterRoutes wires all domains, TLS certificate, redirect, and per-app Nginx routes onto mux.
// Sensitive endpoints (custom cert/key upload, ACME issuance trigger, live nginx -t validation)
// are unconditionally wrapped with httpkit.NoStoreMiddleware.
func RegisterRoutes(mux *http.ServeMux, svc *domains.Service) {
	h := &Handler{svc: svc}

	// TLS Certificates
	mux.HandleFunc("GET /api/v1/apps/{id}/certificates", h.listCertificates)
	mux.Handle("POST /api/v1/apps/{id}/certificates", httpkit.NoStoreMiddleware(http.HandlerFunc(h.uploadCustomCertificate)))
	mux.Handle("POST /api/v1/apps/{id}/certificates/issue-acme", httpkit.NoStoreMiddleware(http.HandlerFunc(h.issueACMECertificate)))
	mux.HandleFunc("DELETE /api/v1/apps/{id}/certificates/{certId}", h.deleteCertificate)

	// HTTP Redirects
	mux.HandleFunc("GET /api/v1/apps/{id}/redirects", h.listRedirects)
	mux.HandleFunc("POST /api/v1/apps/{id}/redirects", h.createRedirect)
	mux.HandleFunc("DELETE /api/v1/apps/{id}/redirects/{redirectId}", h.deleteRedirect)

	// Per-App Nginx Tuning & Live Validation
	mux.HandleFunc("GET /api/v1/apps/{id}/nginx", h.getNginxSettings)
	mux.HandleFunc("PUT /api/v1/apps/{id}/nginx", h.updateNginxSettings)
	mux.Handle("POST /api/v1/apps/{id}/nginx/validate", httpkit.NoStoreMiddleware(http.HandlerFunc(h.validateNginxSettings)))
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
	case errors.Is(err, domains.ErrUnauthorized):
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
	case errors.Is(err, domains.ErrNotFound):
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "resource not found")
	case errors.Is(err, domains.ErrForbidden):
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "access denied")
	case errors.Is(err, domains.ErrInvalidInput):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	case errors.Is(err, domains.ErrConflict):
		httpkit.WriteProblem(w, http.StatusConflict, "Conflict", err.Error())
	case errors.Is(err, domains.ErrUnavailable):
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", err.Error())
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal error")
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any, allowEmpty bool) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if allowEmpty && errors.Is(err, io.EOF) {
			return true
		}
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return false
	}
	return true
}

func (h *Handler) listCertificates(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	certs, err := h.svc.ListCertificates(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, certs)
}

func (h *Handler) uploadCustomCertificate(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req domains.UploadCertificateRequest
	if !decodeJSON(w, r, &req, false) {
		return
	}
	cert, err := h.svc.UploadCustomCertificate(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, cert)
}

func (h *Handler) issueACMECertificate(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req domains.IssueACMERequest
	if !decodeJSON(w, r, &req, true) {
		return
	}
	cert, err := h.svc.IssueACMECertificate(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	statusCode := http.StatusCreated
	if cert.Status == domains.CertStatusPending || cert.Status == domains.CertStatusIssuing {
		statusCode = http.StatusAccepted
	}
	httpkit.WriteJSON(w, statusCode, cert)
}

func (h *Handler) deleteCertificate(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteCertificate(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("certId")); err != nil {
		writeServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listRedirects(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	redirects, err := h.svc.ListRedirects(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, redirects)
}

func (h *Handler) createRedirect(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req domains.CreateRedirectRequest
	if !decodeJSON(w, r, &req, false) {
		return
	}
	red, err := h.svc.CreateRedirect(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, red)
}

func (h *Handler) deleteRedirect(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteRedirect(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("redirectId")); err != nil {
		writeServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) getNginxSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	settings, err := h.svc.GetNginxSettings(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, settings)
}

func (h *Handler) updateNginxSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req domains.UpdateNginxSettingsRequest
	if !decodeJSON(w, r, &req, false) {
		return
	}
	settings, err := h.svc.UpdateNginxSettings(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, settings)
}

func (h *Handler) validateNginxSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req domains.UpdateNginxSettingsRequest
	if !decodeJSON(w, r, &req, true) {
		return
	}
	res, err := h.svc.ValidateNginxSettings(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}
