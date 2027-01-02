package identityhttp

import (
	"context"
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

const (
	SessionCookieName = "session"
	CSRFHeaderName    = "X-CSRF-Token"
)

// AuthMethod identifies how the current HTTP request was authenticated.
type AuthMethod string

const (
	AuthMethodSession AuthMethod = "session"
	AuthMethodBearer  AuthMethod = "bearer"
)

type ctxKey int

const (
	sessionCtxKey ctxKey = iota
	authMethodCtxKey
	userCtxKey
)

func withUser(ctx context.Context, user identity.User) context.Context {
	return context.WithValue(ctx, userCtxKey, user.Clone())
}

// UserFromContext returns a defensive copy of the authenticated User attached by AuthMiddleware.
func UserFromContext(ctx context.Context) (identity.User, bool) {
	if ctx == nil {
		return identity.User{}, false
	}
	user, ok := ctx.Value(userCtxKey).(identity.User)
	if !ok {
		return identity.User{}, false
	}
	return user.Clone(), true
}

func withSession(ctx context.Context, sess identity.Session) context.Context {
	return context.WithValue(ctx, sessionCtxKey, sess.Clone())
}

// SessionFromContext returns a defensive copy of the authenticated Session if the
// request was authenticated via a session cookie.
func SessionFromContext(ctx context.Context) (identity.Session, bool) {
	if ctx == nil {
		return identity.Session{}, false
	}
	sess, ok := ctx.Value(sessionCtxKey).(identity.Session)
	if !ok {
		return identity.Session{}, false
	}
	return sess.Clone(), true
}

func withAuthMethod(ctx context.Context, method AuthMethod) context.Context {
	return context.WithValue(ctx, authMethodCtxKey, method)
}

// AuthMethodFromContext returns the authentication mechanism used for the request.
func AuthMethodFromContext(ctx context.Context) (AuthMethod, bool) {
	if ctx == nil {
		return "", false
	}
	m, ok := ctx.Value(authMethodCtxKey).(AuthMethod)
	return m, ok
}

func writeAuthProblem(w http.ResponseWriter, status int, title, detail string) {
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	httpkit.WriteProblem(w, status, title, detail)
}

// AuthMiddleware authenticates requests via either `Authorization: Bearer <token>`
// or the HttpOnly/SameSite=Lax `session` cookie, attaching httpkit.Principal to the
// request context. Cookie-authenticated mutating requests (POST/PUT/PATCH/DELETE)
// must include a matching X-CSRF-Token header; Bearer API tokens bypass CSRF.
func AuthMiddleware(svc identity.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if authHeader := strings.TrimSpace(r.Header.Get("Authorization")); authHeader != "" {
				rawToken, ok := parseBearerToken(authHeader)
				if !ok {
					writeAuthProblem(w, http.StatusUnauthorized, "Unauthorized", "invalid authorization header")
					return
				}

				validated, err := svc.ValidateAPIToken(r.Context(), rawToken)
				if err != nil {
					writeAuthProblem(w, http.StatusUnauthorized, "Unauthorized", "invalid or expired api token")
					return
				}

				ctx := httpkit.WithPrincipal(r.Context(), httpkit.Principal{
					UserID:      validated.User.ID,
					Email:       validated.User.Email,
					TokenScopes: validated.Token.Scopes,
				})
				ctx = withUser(ctx, validated.User)
				ctx = withAuthMethod(ctx, AuthMethodBearer)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}

			cookie, err := r.Cookie(SessionCookieName)
			if err != nil || cookie.Value == "" {
				writeAuthProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
				return
			}

			validated, err := svc.ValidateSession(r.Context(), cookie.Value)
			if err != nil {
				writeAuthProblem(w, http.StatusUnauthorized, "Unauthorized", "invalid or expired session")
				return
			}

			if isMutatingMethod(r.Method) {
				providedCSRF := r.Header.Get(CSRFHeaderName)
				if providedCSRF == "" || subtle.ConstantTimeCompare([]byte(providedCSRF), []byte(validated.Session.CSRFToken)) != 1 {
					writeAuthProblem(w, http.StatusForbidden, "Forbidden", "invalid or missing CSRF token")
					return
				}
			}

			ctx := httpkit.WithPrincipal(r.Context(), httpkit.Principal{
				UserID: validated.User.ID,
				Email:  validated.User.Email,
			})
			ctx = withUser(ctx, validated.User)
			ctx = withSession(ctx, validated.Session)
			ctx = withAuthMethod(ctx, AuthMethodSession)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func parseBearerToken(header string) (string, bool) {
	if len(header) < len("Bearer ") {
		return "", false
	}
	if !strings.EqualFold(header[:7], "Bearer ") {
		return "", false
	}
	token := strings.TrimSpace(header[7:])
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}
