package identityhttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

const maxRequestBodyBytes = 64 << 10 // 64 KiB

// AuditAuthorizer reports whether principal is permitted to read platform-wide
// audit logs across all users (e.g. global_admin or global_auditor).
type AuditAuthorizer func(ctx context.Context, principal httpkit.Principal) (bool, error)

// TwoFactorVerifier verifies an optional RFC 6238 TOTP / recovery-code challenge
// during password login without introducing a cross-module dependency on security.
type TwoFactorVerifier interface {
	VerifyLoginChallenge(ctx context.Context, userID, code string) (required bool, valid bool, err error)
}

// Option customizes HTTP route behavior for the identity module.
type Option func(*routeConfig)

type routeConfig struct {
	secureCookie bool
	auditAuthz   AuditAuthorizer
	twoFactor    TwoFactorVerifier
}

// WithSecureCookie toggles the Secure flag on the session cookie (defaults to true).
func WithSecureCookie(secure bool) Option {
	return func(c *routeConfig) {
		c.secureCookie = secure
	}
}

// WithAuditAuthorizer configures a global audit read check for GET /api/v1/audit.
// When unset, callers may only read their own audit logs (fail closed).
func WithAuditAuthorizer(fn AuditAuthorizer) Option {
	return func(c *routeConfig) {
		c.auditAuthz = fn
	}
}

// WithTwoFactorVerifier wires optional 2FA/TOTP challenge verification into POST /api/v1/auth/login.
func WithTwoFactorVerifier(v TwoFactorVerifier) Option {
	return func(c *routeConfig) {
		c.twoFactor = v
	}
}

// RegisterRoutes mounts all identity, session, CSRF, API token, and audit endpoints
// on mux. Every route is wrapped in httpkit.NoStoreMiddleware to guarantee
// Cache-Control: no-store, max-age=0 and Pragma: no-cache headers.
func RegisterRoutes(mux *http.ServeMux, svc identity.Service, opts ...Option) {
	cfg := routeConfig{
		secureCookie: true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	h := &handlers{
		svc: svc,
		cfg: cfg,
	}
	auth := AuthMiddleware(svc)
	noStore := httpkit.NoStoreMiddleware

	mux.Handle("/api/v1/auth/login", noStore(http.HandlerFunc(h.handleLogin)))
	mux.Handle("/api/v1/auth/logout", noStore(auth(http.HandlerFunc(h.handleLogout))))
	mux.Handle("/api/v1/auth/session", noStore(auth(http.HandlerFunc(h.handleSession))))
	mux.Handle("/api/v1/auth/csrf", noStore(auth(http.HandlerFunc(h.handleCSRF))))
	mux.Handle("/api/v1/auth/tokens", noStore(auth(http.HandlerFunc(h.handleTokens))))
	mux.Handle("/api/v1/auth/tokens/{id}", noStore(auth(http.HandlerFunc(h.handleTokenByID))))
	mux.Handle("/api/v1/audit", noStore(auth(http.HandlerFunc(h.handleAudit))))
}

type handlers struct {
	svc identity.Service
	cfg routeConfig
}

type loginRequest struct {
	Identifier string `json:"identifier"`
	Email      string `json:"email"`
	Password   string `json:"password"`
	TOTPCode   string `json:"totp_code,omitempty"`
}

type createTokenRequest struct {
	Name       string   `json:"name"`
	Scopes     []string `json:"scopes"`
	TTLSeconds int64    `json:"ttl_seconds,omitempty"`
}

func (h *handlers) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "only POST is allowed")
		return
	}

	var req loginRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON request body")
		return
	}

	identifier := strings.TrimSpace(req.Identifier)
	if identifier == "" {
		identifier = strings.TrimSpace(req.Email)
	}

	user, err := h.svc.AuthenticateIdentifier(r.Context(), identifier, req.Password)
	if err != nil {
		if errors.Is(err, identity.ErrInvalidCredentials) {
			_, _ = h.svc.RecordAudit(r.Context(), identity.RecordAuditInput{
				ActorEmail:   strings.ToLower(identifier),
				Action:       "auth.login_failed",
				ResourceType: "session",
				IPAddress:    clientIP(r),
				UserAgent:    r.UserAgent(),
			})
			httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "invalid credentials")
			return
		}
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "authentication failed")
		return
	}

	if h.cfg.twoFactor != nil {
		required, valid, tfErr := h.cfg.twoFactor.VerifyLoginChallenge(r.Context(), user.ID, req.TOTPCode)
		if tfErr != nil {
			httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "two-factor verification failed")
			return
		}
		if required && !valid {
			_, _ = h.svc.RecordAudit(r.Context(), identity.RecordAuditInput{
				ActorUserID:  user.ID,
				ActorEmail:   user.Email,
				Action:       "auth.login_2fa_failed",
				ResourceType: "session",
				IPAddress:    clientIP(r),
				UserAgent:    r.UserAgent(),
			})
			httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "two-factor authentication code required or invalid")
			return
		}
	}

	created, err := h.svc.CreateSession(r.Context(), identity.CreateSessionInput{
		UserID:    user.ID,
		UserAgent: r.UserAgent(),
		IPAddress: clientIP(r),
	})
	if err != nil {
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to create session")
		return
	}

	_, _ = h.svc.RecordAudit(r.Context(), identity.RecordAuditInput{
		ActorUserID:  user.ID,
		ActorEmail:   user.Email,
		Action:       "auth.login",
		ResourceType: "session",
		ResourceID:   created.Session.ID,
		IPAddress:    clientIP(r),
		UserAgent:    r.UserAgent(),
	})

	maxAge := int(created.Session.ExpiresAt.Sub(created.Session.CreatedAt).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    created.RawToken,
		Path:     "/",
		Expires:  created.Session.ExpiresAt,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.cfg.secureCookie,
		SameSite: http.SameSiteLaxMode,
	})

	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"user":       user,
		"username":   user.Username,
		"persona":    user.Persona,
		"session_id": created.Session.ID,
		"csrf_token": created.Session.CSRFToken,
		"expires_at": created.Session.ExpiresAt,
	})
}

func auditImpersonationFields(ctx context.Context) (impersonatorID, resellerID, accountID string) {
	sess, ok := SessionFromContext(ctx)
	if !ok {
		return "", "", ""
	}
	if sess.ImpersonatorUserID != nil {
		impersonatorID = *sess.ImpersonatorUserID
	}
	if sess.ImpersonatedResellerID != nil {
		resellerID = *sess.ImpersonatedResellerID
	}
	if sess.ImpersonatedAccountID != nil {
		accountID = *sess.ImpersonatedAccountID
	}
	return impersonatorID, resellerID, accountID
}

func (h *handlers) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "only POST is allowed")
		return
	}

	principal, _ := httpkit.PrincipalFromContext(r.Context())
	if sess, ok := SessionFromContext(r.Context()); ok {
		if err := h.svc.RevokeSession(r.Context(), sess.ID); err != nil && !errors.Is(err, identity.ErrNotFound) {
			httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to revoke session")
			return
		}
		impID, resID, acctID := auditImpersonationFields(r.Context())
		_, _ = h.svc.RecordAudit(r.Context(), identity.RecordAuditInput{
			ActorUserID:        principal.UserID,
			ActorEmail:         principal.Email,
			ImpersonatorUserID: impID,
			ResellerID:         resID,
			AccountID:          acctID,
			Action:             "auth.logout",
			ResourceType:       "session",
			ResourceID:         sess.ID,
			IPAddress:          clientIP(r),
			UserAgent:          r.UserAgent(),
		})
	}

	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   h.cfg.secureCookie,
		SameSite: http.SameSiteLaxMode,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (h *handlers) handleSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "only GET is allowed")
		return
	}

	principal, ok := httpkit.PrincipalFromContext(r.Context())
	if !ok {
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return
	}
	method, _ := AuthMethodFromContext(r.Context())

	resp := map[string]any{
		"user_id":     principal.UserID,
		"email":       principal.Email,
		"auth_method": string(method),
	}
	if user, hasUser := UserFromContext(r.Context()); hasUser {
		if user.Username != "" {
			resp["username"] = user.Username
		}
		if user.Persona != "" {
			resp["persona"] = user.Persona
		}
		if user.OwnerResellerID != nil && *user.OwnerResellerID != "" {
			resp["owner_reseller_id"] = *user.OwnerResellerID
		}
	}
	if len(principal.TokenScopes) > 0 {
		resp["token_scopes"] = principal.TokenScopes
	}
	if sess, hasSess := SessionFromContext(r.Context()); hasSess {
		resp["session_id"] = sess.ID
		resp["csrf_token"] = sess.CSRFToken
		resp["expires_at"] = sess.ExpiresAt
		if sess.ImpersonatorUserID != nil && *sess.ImpersonatorUserID != "" {
			resp["impersonator_user_id"] = *sess.ImpersonatorUserID
		}
		if sess.ImpersonatedResellerID != nil && *sess.ImpersonatedResellerID != "" {
			resp["impersonated_reseller_id"] = *sess.ImpersonatedResellerID
		}
		if sess.ImpersonatedAccountID != nil && *sess.ImpersonatedAccountID != "" {
			resp["impersonated_account_id"] = *sess.ImpersonatedAccountID
		}
	}

	httpkit.WriteJSON(w, http.StatusOK, resp)
}

func (h *handlers) handleCSRF(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "only GET is allowed")
		return
	}

	csrfToken := ""
	if sess, ok := SessionFromContext(r.Context()); ok {
		csrfToken = sess.CSRFToken
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]string{
		"csrf_token": csrfToken,
	})
}

func (h *handlers) handleTokens(w http.ResponseWriter, r *http.Request) {
	principal, ok := httpkit.PrincipalFromContext(r.Context())
	if !ok {
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return
	}

	switch r.Method {
	case http.MethodGet:
		tokens, err := h.svc.ListAPITokens(r.Context(), principal.UserID)
		if err != nil {
			httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to list api tokens")
			return
		}
		if tokens == nil {
			tokens = []identity.APIToken{}
		}
		httpkit.WriteJSON(w, http.StatusOK, map[string]any{
			"items": tokens,
		})

	case http.MethodPost:
		if method, _ := AuthMethodFromContext(r.Context()); method != AuthMethodSession {
			httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "api token creation requires an interactive session")
			return
		}
		if sess, hasSess := SessionFromContext(r.Context()); hasSess && sess.ImpersonatorUserID != nil && strings.TrimSpace(*sess.ImpersonatorUserID) != "" {
			httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "impersonated sessions cannot create api tokens")
			return
		}
		var req createTokenRequest
		if err := decodeJSONBody(w, r, &req); err != nil {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON request body")
			return
		}
		if req.TTLSeconds < 0 {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "ttl_seconds must not be negative")
			return
		}

		created, err := h.svc.CreateAPIToken(r.Context(), identity.CreateAPITokenInput{
			UserID: principal.UserID,
			Name:   req.Name,
			Scopes: req.Scopes,
			TTL:    time.Duration(req.TTLSeconds) * time.Second,
		})
		if err != nil {
			if errors.Is(err, identity.ErrInvalidInput) {
				httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
				return
			}
			httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to create api token")
			return
		}

		impID, resID, acctID := auditImpersonationFields(r.Context())
		_, _ = h.svc.RecordAudit(r.Context(), identity.RecordAuditInput{
			ActorUserID:        principal.UserID,
			ActorEmail:         principal.Email,
			ImpersonatorUserID: impID,
			ResellerID:         resID,
			AccountID:          acctID,
			Action:             "auth.api_token.created",
			ResourceType:       "api_token",
			ResourceID:         created.Token.ID,
			IPAddress:          clientIP(r),
			UserAgent:          r.UserAgent(),
			Metadata: map[string]string{
				"token_name": created.Token.Name,
			},
		})

		httpkit.WriteJSON(w, http.StatusCreated, map[string]any{
			"token":     created.Token,
			"raw_token": created.RawToken,
		})

	default:
		httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "only GET and POST are allowed")
	}
}

func (h *handlers) handleTokenByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "only DELETE is allowed")
		return
	}

	principal, ok := httpkit.PrincipalFromContext(r.Context())
	if !ok {
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return
	}
	if method, _ := AuthMethodFromContext(r.Context()); method != AuthMethodSession {
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "api token revocation requires an interactive session")
		return
	}
	if sess, hasSess := SessionFromContext(r.Context()); hasSess && sess.ImpersonatorUserID != nil && strings.TrimSpace(*sess.ImpersonatorUserID) != "" {
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "impersonated sessions cannot revoke api tokens")
		return
	}

	tokenID := strings.TrimSpace(r.PathValue("id"))
	if tokenID == "" {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "token id is required")
		return
	}

	if err := h.svc.RevokeUserAPIToken(r.Context(), principal.UserID, tokenID); err != nil {
		if errors.Is(err, identity.ErrNotFound) {
			httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "api token not found")
			return
		}
		if errors.Is(err, identity.ErrForbidden) {
			httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "token ownership verification unavailable")
			return
		}
		if errors.Is(err, identity.ErrInvalidInput) {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
			return
		}
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to revoke api token")
		return
	}

	impID, resID, acctID := auditImpersonationFields(r.Context())
	_, _ = h.svc.RecordAudit(r.Context(), identity.RecordAuditInput{
		ActorUserID:        principal.UserID,
		ActorEmail:         principal.Email,
		ImpersonatorUserID: impID,
		ResellerID:         resID,
		AccountID:          acctID,
		Action:             "auth.api_token.revoked",
		ResourceType:       "api_token",
		ResourceID:         tokenID,
		IPAddress:          clientIP(r),
		UserAgent:          r.UserAgent(),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (h *handlers) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "only GET is allowed")
		return
	}

	principal, ok := httpkit.PrincipalFromContext(r.Context())
	if !ok {
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return
	}

	allowGlobal := false
	if h.cfg.auditAuthz != nil {
		allowed, err := h.cfg.auditAuthz(r.Context(), principal)
		if err != nil {
			httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "audit authorization check failed")
			return
		}
		allowGlobal = allowed
	}

	q := r.URL.Query()
	filter := identity.AuditLogFilter{
		ActorUserID:  strings.TrimSpace(q.Get("actor_user_id")),
		Action:       strings.TrimSpace(q.Get("action")),
		ResourceType: strings.TrimSpace(q.Get("resource_type")),
	}
	if !allowGlobal {
		if filter.ActorUserID != "" && filter.ActorUserID != principal.UserID {
			httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "cannot access audit logs for another user")
			return
		}
		filter.ActorUserID = principal.UserID
	}
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 0 {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid limit parameter")
			return
		}
		filter.Limit = n
	}
	if rawOffset := strings.TrimSpace(q.Get("offset")); rawOffset != "" {
		n, err := strconv.Atoi(rawOffset)
		if err != nil || n < 0 {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid offset parameter")
			return
		}
		filter.Offset = n
	}

	logs, err := h.svc.ListAuditLogs(r.Context(), filter)
	if err != nil {
		if errors.Is(err, identity.ErrInvalidInput) {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
			return
		}
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to list audit logs")
		return
	}

	if logs == nil {
		logs = []identity.AuditLog{}
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"items": logs,
	})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing data after JSON body")
	}
	return nil
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}
