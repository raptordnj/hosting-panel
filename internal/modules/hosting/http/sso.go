package hostinghttp

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

func (h *handler) handleWHMResellerSSO(w http.ResponseWriter, r *http.Request) {
	actor, ok := actorFromContext(r.Context())
	if !ok {
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return
	}
	cc, ok := callerFromContext(r.Context(), h.deps.CallerExtractor)
	if !ok || cc.Session == nil {
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "SSO requires an interactive browser session")
		return
	}
	if sessionImpersonatorID(cc) != "" {
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "nested impersonation is forbidden")
		return
	}
	if h.deps.Identity == nil {
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "identity service unavailable")
		return
	}

	resellerID := strings.TrimSpace(r.PathValue("id"))
	res, err := h.deps.Hosting.GetReseller(r.Context(), actor, resellerID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	resIDCopy := res.ID
	created, err := h.deps.Identity.CreateImpersonationSession(r.Context(), identity.CreateImpersonationSessionInput{
		CallerSession:          *cc.Session,
		ImpersonatorUserID:     cc.User.ID,
		TargetUserID:           res.IdentityUserID,
		ImpersonatedResellerID: &resIDCopy,
		UserAgent:              r.UserAgent(),
		IPAddress:              clientIP(r),
		TTL:                    identity.MaxImpersonationTTL,
	})
	if err != nil {
		writeIdentityError(w, err)
		return
	}

	_, _ = h.deps.Identity.RecordAudit(r.Context(), identity.RecordAuditInput{
		ActorUserID:        res.IdentityUserID,
		ActorEmail:         cc.User.Email,
		ImpersonatorUserID: cc.User.ID,
		ResellerID:         res.ID,
		Action:             "hosting.sso.enter_reseller",
		ResourceType:       "reseller",
		ResourceID:         res.ID,
		IPAddress:          clientIP(r),
		UserAgent:          r.UserAgent(),
		Metadata: map[string]string{
			"target_username": res.Username,
			"sso_session_id":  created.Session.ID,
		},
	})

	h.setSSOCookies(w, r, created)
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"session_id":               created.Session.ID,
		"csrf_token":               created.Session.CSRFToken,
		"expires_at":               created.Session.ExpiresAt,
		"impersonator_user_id":     cc.User.ID,
		"impersonated_reseller_id": res.ID,
		"target_user_id":           res.IdentityUserID,
		"target_username":          res.Username,
		"persona":                  identity.PersonaReseller,
		"redirect_url":             "/reseller",
	})
}

func (h *handler) handleWHMAccountSSO(w http.ResponseWriter, r *http.Request) {
	h.mintAccountSSO(w, r)
}

func (h *handler) handleResellerAccountSSO(w http.ResponseWriter, r *http.Request) {
	h.mintAccountSSO(w, r)
}

func (h *handler) mintAccountSSO(w http.ResponseWriter, r *http.Request) {
	actor, ok := actorFromContext(r.Context())
	if !ok {
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return
	}
	cc, ok := callerFromContext(r.Context(), h.deps.CallerExtractor)
	if !ok || cc.Session == nil {
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "SSO requires an interactive browser session")
		return
	}
	// Non-chainable invariant: reject ANY attempt to enter SSO while already impersonating.
	if sessionImpersonatorID(cc) != "" {
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "nested impersonation is forbidden")
		return
	}
	if h.deps.Identity == nil {
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "identity service unavailable")
		return
	}

	accountID := strings.TrimSpace(r.PathValue("id"))
	acct, err := h.deps.Hosting.GetAccount(r.Context(), actor, accountID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	// Resellers must be active and may only impersonate their own child accounts
	// (never self-account via customer SSO).
	if actor.IsReseller() {
		res, rerr := h.deps.Hosting.GetReseller(r.Context(), actor, actor.ResellerID)
		if rerr != nil {
			writeDomainError(w, rerr)
			return
		}
		if res.Status != hosting.ResellerStatusActive {
			httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "reseller account is suspended")
			return
		}
		if acct.IsResellerSelf || acct.OwnerResellerID == nil || *acct.OwnerResellerID != actor.ResellerID {
			httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "hosting account not found")
			return
		}
	}

	acctIDCopy := acct.ID
	var resIDPtr *string
	resIDStr := ""
	if acct.OwnerResellerID != nil && strings.TrimSpace(*acct.OwnerResellerID) != "" {
		v := strings.TrimSpace(*acct.OwnerResellerID)
		resIDPtr = &v
		resIDStr = v
	} else if actor.ResellerID != "" {
		v := actor.ResellerID
		resIDPtr = &v
		resIDStr = v
	}

	created, err := h.deps.Identity.CreateImpersonationSession(r.Context(), identity.CreateImpersonationSessionInput{
		CallerSession:          *cc.Session,
		ImpersonatorUserID:     cc.User.ID,
		TargetUserID:           acct.IdentityUserID,
		ImpersonatedResellerID: resIDPtr,
		ImpersonatedAccountID:  &acctIDCopy,
		UserAgent:              r.UserAgent(),
		IPAddress:              clientIP(r),
		TTL:                    identity.MaxImpersonationTTL,
	})
	if err != nil {
		writeIdentityError(w, err)
		return
	}

	_, _ = h.deps.Identity.RecordAudit(r.Context(), identity.RecordAuditInput{
		ActorUserID:        acct.IdentityUserID,
		ActorEmail:         cc.User.Email,
		ImpersonatorUserID: cc.User.ID,
		ResellerID:         resIDStr,
		AccountID:          acct.ID,
		Action:             "hosting.sso.enter_account",
		ResourceType:       "account",
		ResourceID:         acct.ID,
		IPAddress:          clientIP(r),
		UserAgent:          r.UserAgent(),
		Metadata: map[string]string{
			"target_username": acct.Username,
			"sso_session_id":  created.Session.ID,
		},
	})

	h.setSSOCookies(w, r, created)
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"session_id":               created.Session.ID,
		"csrf_token":               created.Session.CSRFToken,
		"expires_at":               created.Session.ExpiresAt,
		"impersonator_user_id":     cc.User.ID,
		"impersonated_reseller_id": resIDStr,
		"impersonated_account_id":  acct.ID,
		"target_user_id":           acct.IdentityUserID,
		"target_username":          acct.Username,
		"persona":                  identity.PersonaEndUser,
		"redirect_url":             "/cpanel",
	})
}

func (h *handler) handleSSOExit(w http.ResponseWriter, r *http.Request) {
	cc, ok := callerFromContext(r.Context(), h.deps.CallerExtractor)
	if !ok || cc.Session == nil {
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return
	}
	impID := sessionImpersonatorID(cc)
	if impID == "" {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "current session is not an impersonation session")
		return
	}
	if h.deps.Identity == nil {
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "identity service unavailable")
		return
	}

	if err := h.deps.Identity.RevokeSession(r.Context(), cc.Session.ID); err != nil && !errors.Is(err, identity.ErrNotFound) {
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to revoke impersonation session")
		return
	}

	resID, acctID := "", ""
	if cc.Session.ImpersonatedResellerID != nil {
		resID = *cc.Session.ImpersonatedResellerID
	}
	if cc.Session.ImpersonatedAccountID != nil {
		acctID = *cc.Session.ImpersonatedAccountID
	}
	_, _ = h.deps.Identity.RecordAudit(r.Context(), identity.RecordAuditInput{
		ActorUserID:        cc.User.ID,
		ActorEmail:         cc.User.Email,
		ImpersonatorUserID: impID,
		ResellerID:         resID,
		AccountID:          acctID,
		Action:             "hosting.sso.exit",
		ResourceType:       "session",
		ResourceID:         cc.Session.ID,
		IPAddress:          clientIP(r),
		UserAgent:          r.UserAgent(),
	})

	// Clear the return cookie unconditionally.
	h.expireCookie(w, ssoReturnCookieName)

	// Attempt to restore the original caller session ONLY if the return cookie validates
	// as an active non-impersonated session owned by the exact impersonator_user_id.
	if retCookie, err := r.Cookie(ssoReturnCookieName); err == nil && strings.TrimSpace(retCookie.Value) != "" {
		if orig, verr := h.deps.Identity.ValidateSession(r.Context(), retCookie.Value); verr == nil &&
			orig.User.ID == impID &&
			(orig.Session.ImpersonatorUserID == nil || strings.TrimSpace(*orig.Session.ImpersonatorUserID) == "") {
			maxAge := int(time.Until(orig.Session.ExpiresAt).Seconds())
			if maxAge < 0 {
				maxAge = 0
			}
			http.SetCookie(w, &http.Cookie{
				Name:     sessionCookieName,
				Value:    retCookie.Value,
				Path:     "/",
				Expires:  orig.Session.ExpiresAt,
				MaxAge:   maxAge,
				HttpOnly: true,
				Secure:   h.deps.SecureCookie,
				SameSite: http.SameSiteLaxMode,
			})
			redirectURL := "/whm"
			if orig.User.Persona == identity.PersonaReseller {
				redirectURL = "/reseller"
			}
			httpkit.WriteJSON(w, http.StatusOK, map[string]any{
				"restored":     true,
				"session_id":   orig.Session.ID,
				"csrf_token":   orig.Session.CSRFToken,
				"user":         orig.User,
				"persona":      orig.User.Persona,
				"redirect_url": redirectURL,
			})
			return
		}
	}

	h.expireCookie(w, sessionCookieName)
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"restored":     false,
		"redirect_url": "/login",
	})
}

func (h *handler) setSSOCookies(w http.ResponseWriter, r *http.Request, created identity.CreatedSession) {
	maxAge := int(created.Session.ExpiresAt.Sub(created.Session.CreatedAt).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	if origCookie, err := r.Cookie(sessionCookieName); err == nil && strings.TrimSpace(origCookie.Value) != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     ssoReturnCookieName,
			Value:    origCookie.Value,
			Path:     "/",
			Expires:  created.Session.ExpiresAt,
			MaxAge:   maxAge,
			HttpOnly: true,
			Secure:   h.deps.SecureCookie,
			SameSite: http.SameSiteLaxMode,
		})
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    created.RawToken,
		Path:     "/",
		Expires:  created.Session.ExpiresAt,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.deps.SecureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *handler) expireCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   h.deps.SecureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

func writeIdentityError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, identity.ErrForbidden):
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", err.Error())
	case errors.Is(err, identity.ErrNotFound):
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", err.Error())
	case errors.Is(err, identity.ErrInvalidInput):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "impersonation failed")
	}
}

func (h *handler) recordHostingAudit(r *http.Request, action, resourceType, resourceID, resellerID, accountID string, meta map[string]string) {
	if h.deps.Identity == nil {
		return
	}
	cc, ok := callerFromContext(r.Context(), h.deps.CallerExtractor)
	if !ok {
		return
	}
	impID := sessionImpersonatorID(cc)
	if resellerID == "" && cc.Session != nil && cc.Session.ImpersonatedResellerID != nil {
		resellerID = strings.TrimSpace(*cc.Session.ImpersonatedResellerID)
	}
	if accountID == "" && cc.Session != nil && cc.Session.ImpersonatedAccountID != nil {
		accountID = strings.TrimSpace(*cc.Session.ImpersonatedAccountID)
	}
	if actor, hasActor := actorFromContext(r.Context()); hasActor {
		if resellerID == "" {
			resellerID = actor.ResellerID
		}
		if accountID == "" {
			accountID = actor.AccountID
		}
	}
	_, _ = h.deps.Identity.RecordAudit(r.Context(), identity.RecordAuditInput{
		ActorUserID:        cc.User.ID,
		ActorEmail:         cc.User.Email,
		ImpersonatorUserID: impID,
		ResellerID:         resellerID,
		AccountID:          accountID,
		Action:             action,
		ResourceType:       resourceType,
		ResourceID:         resourceID,
		IPAddress:          clientIP(r),
		UserAgent:          r.UserAgent(),
		Metadata:           meta,
	})
}

var _ = hosting.ErrNotFound
