package http

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/access"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

const maxJSONBodyBytes int64 = 1 << 20 // 1 MiB

// HandlerOption customizes optional HTTP/WebSocket handler settings.
type HandlerOption func(*Handler)

// WithAllowedOrigins configures an explicit trusted Origin allowlist for WebSocket upgrades.
// When omitted, strict Same-Origin matching against the request Host header is enforced.
func WithAllowedOrigins(origins []string) HandlerOption {
	return func(h *Handler) {
		if len(origins) > 0 {
			h.allowedOrigins = append([]string(nil), origins...)
		}
	}
}

// WithWSPingInterval overrides the WebSocket keepalive ping interval (defaults to 30s).
func WithWSPingInterval(d time.Duration) HandlerOption {
	return func(h *Handler) {
		if d > 0 {
			h.wsPingInterval = d
		}
	}
}

// Handler serves HTTP and RFC 6455 WebSocket endpoints for the access module.
type Handler struct {
	svc            *access.Service
	allowedOrigins []string
	wsPingInterval time.Duration
}

// RegisterRoutes wires all access & web terminal HTTP/WebSocket routes onto mux.
// GET /access/accounts serves two-tier cached immutable metadata (zero password hashes);
// ALL mutations, password rotations, FileZilla XML exports, SSH key endpoints, active sessions,
// session kick, and WebSocket terminal routes are unconditionally wrapped with httpkit.NoStoreMiddleware.
func RegisterRoutes(mux *http.ServeMux, svc *access.Service, opts ...HandlerOption) {
	h := &Handler{
		svc:            svc,
		wsPingInterval: defaultWSPingInterval,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}

	noStore := func(fn http.HandlerFunc) http.Handler {
		return httpkit.NoStoreMiddleware(fn)
	}

	// Account metadata listing (two-tier cached: access:accounts:v1:{appId}, L1 15s / L2 5m)
	mux.HandleFunc("GET /api/v1/apps/{id}/access/accounts", h.listAccounts)

	// Account mutations, password rotation & FileZilla XML profile (STRICT no-store)
	mux.Handle("POST /api/v1/apps/{id}/access/accounts", noStore(h.createAccount))
	mux.Handle("PATCH /api/v1/apps/{id}/access/accounts/{accountId}", noStore(h.updateAccount))
	mux.Handle("DELETE /api/v1/apps/{id}/access/accounts/{accountId}", noStore(h.deleteAccount))
	mux.Handle("POST /api/v1/apps/{id}/access/accounts/{accountId}/rotate-password", noStore(h.rotatePassword))
	mux.Handle("GET /api/v1/apps/{id}/access/accounts/{accountId}/filezilla", noStore(h.downloadFileZilla))

	// SSH public key management (STRICT no-store)
	mux.Handle("GET /api/v1/apps/{id}/access/ssh-keys", noStore(h.listSSHKeys))
	mux.Handle("POST /api/v1/apps/{id}/access/ssh-keys", noStore(h.addSSHKey))
	mux.Handle("DELETE /api/v1/apps/{id}/access/ssh-keys/{keyId}", noStore(h.deleteSSHKey))

	// Live active sessions & termination (STRICT no-store)
	mux.Handle("GET /api/v1/apps/{id}/access/sessions", noStore(h.listActiveSessions))
	mux.Handle("POST /api/v1/apps/{id}/access/sessions/{pid}/kick", noStore(h.kickSession))

	// Interactive Web Terminal RFC 6455 WebSocket PTY bridge (STRICT no-store)
	mux.Handle("GET /api/v1/apps/{id}/terminal/ws", noStore(h.handleTerminalWS))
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
	case errors.Is(err, access.ErrUnauthorized):
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
	case errors.Is(err, access.ErrNotFound):
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "resource not found")
	case errors.Is(err, access.ErrForbidden):
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "access denied")
	case errors.Is(err, access.ErrInvalidInput):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	case errors.Is(err, access.ErrConflict):
		httpkit.WriteProblem(w, http.StatusConflict, "Conflict", err.Error())
	case errors.Is(err, access.ErrUnavailable):
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "node agent unavailable")
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal error")
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any, allowEmpty bool) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	err := json.NewDecoder(r.Body).Decode(dst)
	if err != nil {
		if allowEmpty && errors.Is(err, io.EOF) {
			return true
		}
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return false
	}
	return true
}

func (h *Handler) listAccounts(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	accounts, err := h.svc.ListAccounts(r.Context(), p.UserID, r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, accounts)
}

func (h *Handler) createAccount(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req access.CreateAccountRequest
	if !decodeJSON(w, r, &req, false) {
		return
	}
	account, err := h.svc.CreateAccount(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, account)
}

func (h *Handler) updateAccount(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req access.UpdateAccountRequest
	if !decodeJSON(w, r, &req, false) {
		return
	}
	account, err := h.svc.UpdateAccount(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("accountId"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, account)
}

func (h *Handler) deleteAccount(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteAccount(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("accountId")); err != nil {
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
	var req access.RotatePasswordRequest
	if !decodeJSON(w, r, &req, true) {
		return
	}
	resp, err := h.svc.RotatePassword(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("accountId"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handler) downloadFileZilla(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	xmlBytes, filename, err := h.svc.GetFileZillaProfile(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("accountId"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": filename})
	if disposition == "" {
		disposition = `attachment; filename="filezilla.xml"`
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(xmlBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(xmlBytes)
}

func (h *Handler) listSSHKeys(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	keys, err := h.svc.ListSSHKeys(r.Context(), p.UserID, r.PathValue("id"), r.URL.Query().Get("account_id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, keys)
}

func (h *Handler) addSSHKey(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req access.AddSSHKeyRequest
	if !decodeJSON(w, r, &req, false) {
		return
	}
	key, err := h.svc.AddSSHKey(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, key)
}

func (h *Handler) deleteSSHKey(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteSSHKey(r.Context(), p.UserID, r.PathValue("id"), r.PathValue("keyId")); err != nil {
		writeServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listActiveSessions(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	sessions, err := h.svc.ListActiveSessions(r.Context(), p.UserID, r.PathValue("id"), r.URL.Query().Get("username"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, sessions)
}

func (h *Handler) kickSession(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	pidVal, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("pid")), 10, 32)
	if err != nil || pidVal <= 1 {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "pid must be an integer greater than 1")
		return
	}
	var req access.KickSessionRequest
	if !decodeJSON(w, r, &req, true) {
		return
	}
	res, err := h.svc.KickSession(r.Context(), p.UserID, r.PathValue("id"), int32(pidVal), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}
