package hostinghttp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

const (
	sessionCookieName   = "session"
	ssoReturnCookieName = "sso_return_session"
)

// CallerContext carries the authenticated user and optional interactive browser session
// extracted from the request context without importing internal/modules/identity/http.
type CallerContext struct {
	User    identity.User
	Session *identity.Session
}

// CallerContextExtractor resolves CallerContext from a request's context.
type CallerContextExtractor func(ctx context.Context) (CallerContext, bool)

// GlobalAdminChecker reports whether userID holds the global_admin role binding.
type GlobalAdminChecker func(ctx context.Context, userID string) (bool, error)

type ctxKey int

const (
	callerCtxKey ctxKey = iota
	actorCtxKey
	gateCtxKey
)

// WithCallerContext attaches a defensive copy of CallerContext to ctx (used by tests and composition root).
func WithCallerContext(ctx context.Context, cc CallerContext) context.Context {
	cp := CallerContext{User: cc.User.Clone()}
	if cc.Session != nil {
		s := cc.Session.Clone()
		cp.Session = &s
	}
	return context.WithValue(ctx, callerCtxKey, cp)
}

func callerFromContext(ctx context.Context, ext CallerContextExtractor) (CallerContext, bool) {
	if ext != nil {
		if cc, ok := ext(ctx); ok {
			return cc, true
		}
	}
	if ctx == nil {
		return CallerContext{}, false
	}
	cc, ok := ctx.Value(callerCtxKey).(CallerContext)
	if !ok {
		return CallerContext{}, false
	}
	return cc, true
}

func withActor(ctx context.Context, actor hosting.Actor) context.Context {
	return context.WithValue(ctx, actorCtxKey, actor)
}

func actorFromContext(ctx context.Context) (hosting.Actor, bool) {
	if ctx == nil {
		return hosting.Actor{}, false
	}
	a, ok := ctx.Value(actorCtxKey).(hosting.Actor)
	return a, ok
}

func withGate(ctx context.Context, gate hosting.EffectiveAccountGate) context.Context {
	return context.WithValue(ctx, gateCtxKey, gate.Clone())
}

func gateFromContext(ctx context.Context) (hosting.EffectiveAccountGate, bool) {
	if ctx == nil {
		return hosting.EffectiveAccountGate{}, false
	}
	g, ok := ctx.Value(gateCtxKey).(hosting.EffectiveAccountGate)
	if !ok {
		return hosting.EffectiveAccountGate{}, false
	}
	return g.Clone(), true
}

func sessionImpersonatorID(cc CallerContext) string {
	if cc.Session == nil || cc.Session.ImpersonatorUserID == nil {
		return ""
	}
	return strings.TrimSpace(*cc.Session.ImpersonatorUserID)
}

func (h *handler) requireWHMRoot(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cc, ok := callerFromContext(r.Context(), h.deps.CallerExtractor)
		if !ok || strings.TrimSpace(cc.User.ID) == "" {
			httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
			return
		}
		// Never permit an impersonated SSO session to hit WHM Root endpoints.
		if sessionImpersonatorID(cc) != "" {
			httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "impersonated sessions cannot access WHM root endpoints")
			return
		}
		if cc.User.Persona != identity.PersonaRootAdmin {
			httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "WHM root administrator access required")
			return
		}
		if h.deps.IsGlobalAdmin == nil {
			httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "global administrator authorization unavailable")
			return
		}
		isAdmin, err := h.deps.IsGlobalAdmin(r.Context(), cc.User.ID)
		if err != nil || !isAdmin {
			httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "global administrator role required")
			return
		}

		actor := hosting.Actor{
			UserID:        cc.User.ID,
			Persona:       identity.PersonaRootAdmin,
			IsGlobalAdmin: true,
		}
		ctx := WithCallerContext(r.Context(), cc)
		ctx = withActor(ctx, actor)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (h *handler) requireReseller(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cc, ok := callerFromContext(r.Context(), h.deps.CallerExtractor)
		if !ok || strings.TrimSpace(cc.User.ID) == "" {
			httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
			return
		}
		if cc.User.Persona != identity.PersonaReseller {
			httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "WHM reseller access required")
			return
		}

		res, err := h.deps.Hosting.ResolveResellerByIdentityUser(r.Context(), cc.User.ID)
		if err != nil {
			if errors.Is(err, hosting.ErrNotFound) {
				httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "reseller profile not found for user")
				return
			}
			httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to resolve reseller profile")
			return
		}
		if cc.Session != nil && cc.Session.ImpersonatedResellerID != nil {
			if impRes := strings.TrimSpace(*cc.Session.ImpersonatedResellerID); impRes != "" && impRes != res.ID {
				httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "impersonation session reseller mismatch")
				return
			}
		}
		// Reject suspended reseller callers fail-closed (direct reseller sessions/tokens).
		if sessionImpersonatorID(cc) == "" && res.Status != hosting.ResellerStatusActive {
			httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "reseller account is suspended")
			return
		}

		actor := hosting.Actor{
			UserID:             cc.User.ID,
			Persona:            identity.PersonaReseller,
			ResellerID:         res.ID,
			ImpersonatorUserID: sessionImpersonatorID(cc),
		}
		ctx := WithCallerContext(r.Context(), cc)
		ctx = withActor(ctx, actor)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// requireCPanel enforces active end-user or reseller self-account scoping plus the hot-path
// cached ResolveEffectiveAccountGate check (0 DB queries on steady-state L1/L2 cache hits).
// When allowSuspended is true (GET /cpanel/account, GET /cpanel/usage), suspended accounts
// may still inspect their status and usage banners; all other endpoints fail closed with 403.
func (h *handler) requireCPanel(allowSuspended bool, requiredFeature string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cc, ok := callerFromContext(r.Context(), h.deps.CallerExtractor)
		if !ok || strings.TrimSpace(cc.User.ID) == "" {
			httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
			return
		}

		var (
			accountID  string
			resellerID string
			actor      hosting.Actor
		)

		switch {
		case cc.Session != nil && cc.Session.ImpersonatedAccountID != nil && strings.TrimSpace(*cc.Session.ImpersonatedAccountID) != "":
			accountID = strings.TrimSpace(*cc.Session.ImpersonatedAccountID)
			actor = hosting.Actor{
				UserID:             cc.User.ID,
				Persona:            identity.PersonaEndUser,
				AccountID:          accountID,
				ImpersonatorUserID: sessionImpersonatorID(cc),
			}
		case cc.User.Persona == identity.PersonaEndUser:
			resolvedAccountID, err := h.deps.Hosting.ResolveAccountIDByIdentityUser(r.Context(), cc.User.ID)
			if err != nil {
				if errors.Is(err, hosting.ErrNotFound) {
					httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "hosting account not found for user")
					return
				}
				httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to resolve hosting account")
				return
			}
			accountID = resolvedAccountID
			actor = hosting.Actor{
				UserID:             cc.User.ID,
				Persona:            identity.PersonaEndUser,
				AccountID:          accountID,
				ImpersonatorUserID: sessionImpersonatorID(cc),
			}
		case cc.User.Persona == identity.PersonaReseller:
			res, err := h.deps.Hosting.ResolveResellerByIdentityUser(r.Context(), cc.User.ID)
			if err != nil || !res.OwnsSelfAccount || res.SelfAccountID == nil || strings.TrimSpace(*res.SelfAccountID) == "" {
				httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "reseller does not own a personal cPanel account")
				return
			}
			resellerID = res.ID
			accountID = strings.TrimSpace(*res.SelfAccountID)
			actor = hosting.Actor{
				UserID:             cc.User.ID,
				Persona:            identity.PersonaReseller,
				ResellerID:         resellerID,
				AccountID:          accountID,
				ImpersonatorUserID: sessionImpersonatorID(cc),
			}
		default:
			httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "cPanel hosting account access required")
			return
		}

		gate, err := h.deps.Hosting.ResolveEffectiveAccountGate(r.Context(), accountID)
		if err != nil {
			if errors.Is(err, hosting.ErrNotFound) {
				httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "hosting account not found")
				return
			}
			httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to evaluate account gate")
			return
		}

		if !allowSuspended && gate.IsSuspended() {
			detail := "hosting account is suspended"
			if gate.SuspendReason != "" {
				detail = fmt.Sprintf("hosting account is suspended: %s", gate.SuspendReason)
			}
			httpkit.WriteProblem(w, http.StatusForbidden, "Account Suspended", detail)
			return
		}
		if requiredFeature != "" && !gate.HasFeature(requiredFeature) {
			httpkit.WriteProblem(w, http.StatusForbidden, "Feature Disabled", fmt.Sprintf("feature %q is disabled by hosting package", requiredFeature))
			return
		}

		ctx := WithCallerContext(r.Context(), cc)
		ctx = withActor(ctx, actor)
		ctx = withGate(ctx, gate)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
