package identityhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	identityhttp "github.com/hosting-panel/hosting-panel/internal/modules/identity/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

func setupTestMux(t *testing.T) (*http.ServeMux, identity.Service, identity.User) {
	t.Helper()
	repo := identity.NewMemoryRepository()
	svc := identity.NewService(repo)
	user, err := svc.CreateUser(context.Background(), identity.CreateUserInput{
		Email:       "operator@example.com",
		DisplayName: "Operator",
		Password:    "super-secret-password",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	mux := http.NewServeMux()
	identityhttp.RegisterRoutes(mux, svc)
	return mux, svc, user
}

func assertNoStoreHeaders(t *testing.T, path string, resp *http.Response) {
	t.Helper()
	if got := resp.Header.Get("Cache-Control"); got != "no-store, max-age=0" {
		t.Fatalf("%s: expected Cache-Control %q, got %q", path, "no-store, max-age=0", got)
	}
	if got := resp.Header.Get("Pragma"); got != "no-cache" {
		t.Fatalf("%s: expected Pragma %q, got %q", path, "no-cache", got)
	}
}

func loginViaHTTP(t *testing.T, mux *http.ServeMux, email, password string) (*http.Cookie, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"email":    email,
		"password": password,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	resp := rec.Result()
	assertNoStoreHeaders(t, "POST /api/v1/auth/login", resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login expected 200, got %d: %s", resp.StatusCode, rec.Body.String())
	}

	var sessionCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == identityhttp.SessionCookieName {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatal("expected session cookie on login response")
	}
	if !sessionCookie.HttpOnly {
		t.Fatal("session cookie must be HttpOnly")
	}
	if sessionCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("session cookie must be SameSite=Lax, got %v", sessionCookie.SameSite)
	}
	if !sessionCookie.Secure {
		t.Fatal("session cookie must default to Secure=true")
	}

	var payload struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if payload.CSRFToken == "" {
		t.Fatal("expected non-empty csrf_token in login response")
	}
	return sessionCookie, payload.CSRFToken
}

func TestAllAuthEndpointsEmitNoStoreHeaders(t *testing.T) {
	mux, svc, user := setupTestMux(t)

	// Unauthenticated probes across every auth route must still emit no-store.
	unauthCases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/auth/login", `{"email":"operator@example.com","password":"bad"}`},
		{http.MethodPost, "/api/v1/auth/logout", ``},
		{http.MethodGet, "/api/v1/auth/session", ``},
		{http.MethodGet, "/api/v1/auth/csrf", ``},
		{http.MethodGet, "/api/v1/auth/tokens", ``},
		{http.MethodPost, "/api/v1/auth/tokens", `{"name":"t","scopes":["apps:read"]}`},
		{http.MethodDelete, "/api/v1/auth/tokens/nonexistent", ``},
		{http.MethodGet, "/api/v1/audit", ``},
	}
	for _, tc := range unauthCases {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		assertNoStoreHeaders(t, "unauth "+tc.method+" "+tc.path, rec.Result())
	}

	// Authenticated requests across every auth route must emit no-store.
	cookie, csrf := loginViaHTTP(t, mux, "operator@example.com", "super-secret-password")

	// GET /api/v1/auth/session
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assertNoStoreHeaders(t, "GET /api/v1/auth/session", rec.Result())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/session expected 200, got %d", rec.Code)
	}

	// GET /api/v1/auth/csrf
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/csrf", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assertNoStoreHeaders(t, "GET /api/v1/auth/csrf", rec.Result())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/csrf expected 200, got %d", rec.Code)
	}

	// POST /api/v1/auth/tokens
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/tokens", strings.NewReader(`{"name":"deploy-ci","scopes":["apps:read","deployments:write"]}`))
	req.AddCookie(cookie)
	req.Header.Set(identityhttp.CSRFHeaderName, csrf)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assertNoStoreHeaders(t, "POST /api/v1/auth/tokens", rec.Result())
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/auth/tokens expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var createdTok struct {
		Token struct {
			ID string `json:"id"`
		} `json:"token"`
		RawToken string `json:"raw_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &createdTok); err != nil {
		t.Fatalf("decode token response: %v", err)
	}

	// GET /api/v1/auth/tokens
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/tokens", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assertNoStoreHeaders(t, "GET /api/v1/auth/tokens", rec.Result())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/tokens expected 200, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), createdTok.RawToken) {
		t.Fatal("GET /api/v1/auth/tokens must never expose raw token")
	}

	// GET /api/v1/audit
	req = httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assertNoStoreHeaders(t, "GET /api/v1/audit", rec.Result())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/audit expected 200, got %d", rec.Code)
	}

	// DELETE /api/v1/auth/tokens/{id}
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/auth/tokens/"+createdTok.Token.ID, nil)
	req.AddCookie(cookie)
	req.Header.Set(identityhttp.CSRFHeaderName, csrf)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assertNoStoreHeaders(t, "DELETE /api/v1/auth/tokens/{id}", rec.Result())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /api/v1/auth/tokens/{id} expected 204, got %d: %s", rec.Code, rec.Body.String())
	}

	// POST /api/v1/auth/logout
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.AddCookie(cookie)
	req.Header.Set(identityhttp.CSRFHeaderName, csrf)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assertNoStoreHeaders(t, "POST /api/v1/auth/logout", rec.Result())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST /api/v1/auth/logout expected 204, got %d", rec.Code)
	}

	// Session must be invalidated after logout.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assertNoStoreHeaders(t, "GET /api/v1/auth/session (post-logout)", rec.Result())
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", rec.Code)
	}

	// Verify audit logs recorded login, token creation, token revocation, and logout.
	logs, err := svc.ListAuditLogs(context.Background(), identity.AuditLogFilter{ActorUserID: user.ID})
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	actions := make(map[string]bool)
	for _, l := range logs {
		actions[l.Action] = true
	}
	for _, expected := range []string{"auth.login", "auth.api_token.created", "auth.api_token.revoked", "auth.logout"} {
		if !actions[expected] {
			t.Fatalf("expected audit action %q to be recorded, got actions %v", expected, actions)
		}
	}
}

func TestCSRFRequiredForCookieMutationsBypassedForBearerToken(t *testing.T) {
	mux, svc, user := setupTestMux(t)

	// Register a protected mutating endpoint using AuthMiddleware to test all HTTP verbs & principal propagation.
	var capturedPrincipal httpkit.Principal
	protected := identityhttp.AuthMiddleware(svc)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := httpkit.PrincipalFromContext(r.Context())
		if !ok {
			httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "missing principal")
			return
		}
		capturedPrincipal = p
		httpkit.WriteJSON(w, http.StatusOK, map[string]any{
			"user_id":      p.UserID,
			"email":        p.Email,
			"token_scopes": p.TokenScopes,
		})
	}))
	mux.Handle("/api/v1/protected", protected)

	cookie, csrf := loginViaHTTP(t, mux, "operator@example.com", "super-secret-password")

	// Cookie GET does NOT require CSRF header.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/protected", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cookie GET expected 200, got %d", rec.Code)
	}
	if capturedPrincipal.UserID != user.ID || capturedPrincipal.Email != user.Email {
		t.Fatalf("unexpected principal on cookie GET: %+v", capturedPrincipal)
	}

	// Cookie POST/PUT/PATCH/DELETE without CSRF token MUST fail with 403.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		req := httptest.NewRequest(method, "/api/v1/protected", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("cookie %s without CSRF expected 403, got %d", method, rec.Code)
		}

		// Wrong CSRF token MUST also fail with 403.
		reqWrong := httptest.NewRequest(method, "/api/v1/protected", nil)
		reqWrong.AddCookie(cookie)
		reqWrong.Header.Set(identityhttp.CSRFHeaderName, "wrong-csrf-token")
		recWrong := httptest.NewRecorder()
		mux.ServeHTTP(recWrong, reqWrong)
		if recWrong.Code != http.StatusForbidden {
			t.Fatalf("cookie %s with wrong CSRF expected 403, got %d", method, recWrong.Code)
		}

		// Matching CSRF token MUST succeed.
		reqOK := httptest.NewRequest(method, "/api/v1/protected", nil)
		reqOK.AddCookie(cookie)
		reqOK.Header.Set(identityhttp.CSRFHeaderName, csrf)
		recOK := httptest.NewRecorder()
		mux.ServeHTTP(recOK, reqOK)
		if recOK.Code != http.StatusOK {
			t.Fatalf("cookie %s with valid CSRF expected 200, got %d: %s", method, recOK.Code, recOK.Body.String())
		}
	}

	// Create Bearer API token and verify CSRF is bypassed for mutations AND TokenScopes populate Principal.
	created, err := svc.CreateAPIToken(context.Background(), identity.CreateAPITokenInput{
		UserID: user.ID,
		Name:   "automation",
		Scopes: []string{"apps:deploy", "apps:read"},
	})
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		req := httptest.NewRequest(method, "/api/v1/protected", nil)
		req.Header.Set("Authorization", "Bearer "+created.RawToken)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("Bearer %s without CSRF expected 200, got %d: %s", method, rec.Code, rec.Body.String())
		}
		if capturedPrincipal.UserID != user.ID {
			t.Fatalf("unexpected principal user ID: %s", capturedPrincipal.UserID)
		}
		if len(capturedPrincipal.TokenScopes) != 2 || capturedPrincipal.TokenScopes[0] != "apps:deploy" || capturedPrincipal.TokenScopes[1] != "apps:read" {
			t.Fatalf("unexpected principal scopes: %v", capturedPrincipal.TokenScopes)
		}
	}

	// Invalid Authorization header must fail closed with 401 even if a valid session cookie is present.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/protected", nil)
	req.AddCookie(cookie)
	req.Header.Set("Authorization", "Bearer invalid-token")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assertNoStoreHeaders(t, "GET /api/v1/protected (invalid bearer)", rec.Result())
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid Bearer with valid cookie expected 401, got %d", rec.Code)
	}

	// Revoked Bearer token MUST return 401.
	if err := svc.RevokeAPIToken(context.Background(), created.Token.ID); err != nil {
		t.Fatalf("RevokeAPIToken: %v", err)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/protected", nil)
	req.Header.Set("Authorization", "Bearer "+created.RawToken)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked Bearer token expected 401, got %d", rec.Code)
	}
}

func TestTokenRevocationPreventsCrossUserIDOR(t *testing.T) {
	mux, svc, userA := setupTestMux(t)
	_, err := svc.CreateUser(context.Background(), identity.CreateUserInput{
		Email:    "other@example.com",
		Password: "other-password-123",
	})
	if err != nil {
		t.Fatalf("CreateUser (other): %v", err)
	}

	tokA, err := svc.CreateAPIToken(context.Background(), identity.CreateAPITokenInput{
		UserID: userA.ID,
		Name:   "user-a-token",
		Scopes: []string{"apps:read"},
	})
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	// User B attempts to revoke User A's token -> 404 Not Found.
	cookieB, csrfB := loginViaHTTP(t, mux, "other@example.com", "other-password-123")
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/tokens/"+tokA.Token.ID, nil)
	req.AddCookie(cookieB)
	req.Header.Set(identityhttp.CSRFHeaderName, csrfB)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assertNoStoreHeaders(t, "DELETE /api/v1/auth/tokens/{id} (IDOR)", rec.Result())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when revoking another user's token, got %d", rec.Code)
	}

	// User A's token must still be valid.
	if _, err := svc.ValidateAPIToken(context.Background(), tokA.RawToken); err != nil {
		t.Fatalf("expected user A's token to remain valid, got %v", err)
	}
}

func TestAuditEndpointPreventsCrossUserLeakage(t *testing.T) {
	mux, svc, userA := setupTestMux(t)
	userB, err := svc.CreateUser(context.Background(), identity.CreateUserInput{
		Email:    "viewer@example.com",
		Password: "viewer-password-123",
	})
	if err != nil {
		t.Fatalf("CreateUser B: %v", err)
	}

	// User A logs in and generates audit events.
	_, _ = loginViaHTTP(t, mux, "operator@example.com", "super-secret-password")

	// User B logs in.
	cookieB, _ := loginViaHTTP(t, mux, "viewer@example.com", "viewer-password-123")

	// User B calls GET /api/v1/audit with no filter -> must ONLY receive User B's logs.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil)
	req.AddCookie(cookieB)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assertNoStoreHeaders(t, "GET /api/v1/audit (user B)", rec.Result())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/audit expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Items []identity.AuditLog `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode audit response: %v", err)
	}
	if len(resp.Items) == 0 {
		t.Fatal("expected at least User B's own login audit log")
	}
	for _, entry := range resp.Items {
		if entry.ActorUserID != userB.ID {
			t.Fatalf("cross-tenant audit leak: user B saw entry for actor %q (%s)", entry.ActorUserID, entry.ActorEmail)
		}
	}

	// User B explicitly requesting User A's audit logs -> 403 Forbidden.
	reqOther := httptest.NewRequest(http.MethodGet, "/api/v1/audit?actor_user_id="+userA.ID, nil)
	reqOther.AddCookie(cookieB)
	recOther := httptest.NewRecorder()
	mux.ServeHTTP(recOther, reqOther)
	assertNoStoreHeaders(t, "GET /api/v1/audit?actor_user_id=userA", recOther.Result())
	if recOther.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when user B queries user A audit logs, got %d", recOther.Code)
	}

	// WithAuditAuthorizer granting global read to userA allows cross-user audit reads.
	globalMux := http.NewServeMux()
	identityhttp.RegisterRoutes(globalMux, svc, identityhttp.WithAuditAuthorizer(func(_ context.Context, p httpkit.Principal) (bool, error) {
		return p.UserID == userA.ID, nil
	}))
	cookieA, _ := loginViaHTTP(t, globalMux, "operator@example.com", "super-secret-password")

	reqGlobal := httptest.NewRequest(http.MethodGet, "/api/v1/audit?actor_user_id="+userB.ID, nil)
	reqGlobal.AddCookie(cookieA)
	recGlobal := httptest.NewRecorder()
	globalMux.ServeHTTP(recGlobal, reqGlobal)
	assertNoStoreHeaders(t, "GET /api/v1/audit (global auditor)", recGlobal.Result())
	if recGlobal.Code != http.StatusOK {
		t.Fatalf("global auditor GET /api/v1/audit expected 200, got %d: %s", recGlobal.Code, recGlobal.Body.String())
	}
	var globalResp struct {
		Items []identity.AuditLog `json:"items"`
	}
	if err := json.Unmarshal(recGlobal.Body.Bytes(), &globalResp); err != nil {
		t.Fatalf("decode global audit response: %v", err)
	}
	if len(globalResp.Items) == 0 || globalResp.Items[0].ActorUserID != userB.ID {
		t.Fatalf("expected global auditor to see user B logs, got %+v", globalResp.Items)
	}
}

func TestBearerTokenCannotMintOrRevokeAPITokens(t *testing.T) {
	mux, svc, user := setupTestMux(t)

	readOnlyTok, err := svc.CreateAPIToken(context.Background(), identity.CreateAPITokenInput{
		UserID: user.ID,
		Name:   "readonly-ci",
		Scopes: []string{"apps:read"},
	})
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	// Read-only Bearer token MUST NOT be able to mint a new elevated API token.
	reqMint := httptest.NewRequest(http.MethodPost, "/api/v1/auth/tokens", strings.NewReader(`{"name":"escalated","scopes":["global:admin"]}`))
	reqMint.Header.Set("Authorization", "Bearer "+readOnlyTok.RawToken)
	recMint := httptest.NewRecorder()
	mux.ServeHTTP(recMint, reqMint)
	assertNoStoreHeaders(t, "POST /api/v1/auth/tokens (bearer)", recMint.Result())
	if recMint.Code != http.StatusForbidden {
		t.Fatalf("Bearer POST /api/v1/auth/tokens expected 403, got %d: %s", recMint.Code, recMint.Body.String())
	}

	// Bearer token MUST NOT be able to revoke API tokens.
	reqRevoke := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/tokens/"+readOnlyTok.Token.ID, nil)
	reqRevoke.Header.Set("Authorization", "Bearer "+readOnlyTok.RawToken)
	recRevoke := httptest.NewRecorder()
	mux.ServeHTTP(recRevoke, reqRevoke)
	assertNoStoreHeaders(t, "DELETE /api/v1/auth/tokens/{id} (bearer)", recRevoke.Result())
	if recRevoke.Code != http.StatusForbidden {
		t.Fatalf("Bearer DELETE /api/v1/auth/tokens/{id} expected 403, got %d: %s", recRevoke.Code, recRevoke.Body.String())
	}

	// Original token must remain valid.
	if _, err := svc.ValidateAPIToken(context.Background(), readOnlyTok.RawToken); err != nil {
		t.Fatalf("expected original token to remain valid, got %v", err)
	}
}

type stubTwoFactorVerifier struct {
	enabled map[string]string // userID -> expected code
}

func (s *stubTwoFactorVerifier) VerifyLoginChallenge(_ context.Context, userID, code string) (bool, bool, error) {
	want, ok := s.enabled[userID]
	if !ok {
		return false, false, nil
	}
	return true, code != "" && code == want, nil
}

func TestLoginEnforcesTwoFactorChallenge(t *testing.T) {
	repo := identity.NewMemoryRepository()
	svc := identity.NewService(repo)
	userNo2FA, err := svc.CreateUser(context.Background(), identity.CreateUserInput{
		Email:       "plain@example.com",
		DisplayName: "Plain",
		Password:    "super-secret-password",
	})
	if err != nil {
		t.Fatalf("CreateUser plain: %v", err)
	}
	user2FA, err := svc.CreateUser(context.Background(), identity.CreateUserInput{
		Email:       "totp@example.com",
		DisplayName: "TOTP",
		Password:    "super-secret-password",
	})
	if err != nil {
		t.Fatalf("CreateUser totp: %v", err)
	}
	_ = userNo2FA

	verifier := &stubTwoFactorVerifier{
		enabled: map[string]string{user2FA.ID: "654321"},
	}
	mux := http.NewServeMux()
	identityhttp.RegisterRoutes(mux, svc, identityhttp.WithTwoFactorVerifier(verifier))

	// User without 2FA still logs in with password only.
	loginViaHTTP(t, mux, "plain@example.com", "super-secret-password")

	// Missing TOTP code -> 401 no-store + auth.login_2fa_failed audit.
	for _, tc := range []struct {
		name string
		body map[string]string
	}{
		{"missing totp_code", map[string]string{"email": "totp@example.com", "password": "super-secret-password"}},
		{"wrong totp_code", map[string]string{"email": "totp@example.com", "password": "super-secret-password", "totp_code": "000000"}},
	} {
		b, _ := json.Marshal(tc.body)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		assertNoStoreHeaders(t, tc.name, rec.Result())
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected 401, got %d body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}

	logs, err := svc.ListAuditLogs(context.Background(), identity.AuditLogFilter{ActorUserID: user2FA.ID})
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	saw2FAFail := false
	for _, l := range logs {
		if l.Action == "auth.login_2fa_failed" {
			saw2FAFail = true
			break
		}
	}
	if !saw2FAFail {
		t.Fatalf("expected auth.login_2fa_failed audit event, got %+v", logs)
	}

	// Valid TOTP code -> 200 OK with session cookie and no-store.
	b, _ := json.Marshal(map[string]string{
		"email":     "totp@example.com",
		"password":  "super-secret-password",
		"totp_code": "654321",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assertNoStoreHeaders(t, "POST /api/v1/auth/login valid 2FA", rec.Result())
	if rec.Code != http.StatusOK {
		t.Fatalf("valid 2FA login expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestLoginIdentifierAndSessionExposesPersonaAndImpersonation(t *testing.T) {
	repo := identity.NewMemoryRepository()
	svc := identity.NewService(repo)
	ctx := context.Background()

	rootUser, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:       "root@example.com",
		Username:    "rootadm",
		Persona:     identity.PersonaRootAdmin,
		DisplayName: "Root",
		Password:    "root-password-123",
	})
	if err != nil {
		t.Fatalf("CreateUser(root): %v", err)
	}
	resID := "res_http_1"
	acctID := "acct_http_1"
	endUser, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:           "alice@alice.test",
		Username:        "alice",
		Persona:         identity.PersonaEndUser,
		OwnerResellerID: &resID,
		DisplayName:     "Alice",
		Password:        "alice-password-123",
	})
	if err != nil {
		t.Fatalf("CreateUser(alice): %v", err)
	}

	mux := http.NewServeMux()
	identityhttp.RegisterRoutes(mux, svc)

	// End user cannot log in via email.
	emailBody, _ := json.Marshal(map[string]string{
		"email":    "alice@alice.test",
		"password": "alice-password-123",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(emailBody))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assertNoStoreHeaders(t, "POST /api/v1/auth/login end_user email rejected", rec.Result())
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for end_user email login, got %d", rec.Code)
	}

	// End user logs in via identifier (username).
	idBody, _ := json.Marshal(map[string]string{
		"identifier": "alice",
		"password":   "alice-password-123",
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(idBody))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assertNoStoreHeaders(t, "POST /api/v1/auth/login end_user identifier", rec.Result())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for end_user identifier login, got %d body=%s", rec.Code, rec.Body.String())
	}
	var loginResp struct {
		User struct {
			ID       string `json:"id"`
			Username string `json:"username"`
			Persona  string `json:"persona"`
		} `json:"user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if loginResp.User.ID != endUser.ID || loginResp.User.Username != "alice" || loginResp.User.Persona != "end_user" {
		t.Fatalf("unexpected login user payload: %+v", loginResp.User)
	}

	// Impersonated session exposes username, persona, impersonator_user_id, impersonated_reseller_id, impersonated_account_id.
	rootSess, err := svc.CreateSession(ctx, identity.CreateSessionInput{UserID: rootUser.ID})
	if err != nil {
		t.Fatalf("CreateSession(root): %v", err)
	}
	impSess, err := svc.CreateImpersonationSession(ctx, identity.CreateImpersonationSessionInput{
		CallerSession:          rootSess.Session,
		ImpersonatorUserID:     rootUser.ID,
		TargetUserID:           endUser.ID,
		ImpersonatedResellerID: &resID,
		ImpersonatedAccountID:  &acctID,
	})
	if err != nil {
		t.Fatalf("CreateImpersonationSession: %v", err)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	req.AddCookie(&http.Cookie{Name: identityhttp.SessionCookieName, Value: impSess.RawToken})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assertNoStoreHeaders(t, "GET /api/v1/auth/session impersonated", rec.Result())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on impersonated session, got %d body=%s", rec.Code, rec.Body.String())
	}
	var sessResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &sessResp); err != nil {
		t.Fatalf("decode session response: %v", err)
	}
	for k, want := range map[string]string{
		"username":                 "alice",
		"persona":                  "end_user",
		"impersonator_user_id":     rootUser.ID,
		"impersonated_reseller_id": resID,
		"impersonated_account_id":  acctID,
	} {
		if got, _ := sessResp[k].(string); got != want {
			t.Fatalf("session response[%q] = %q, want %q (full=%v)", k, got, want, sessResp)
		}
	}
}

func TestImpersonatedSessionCannotMintOrDeleteAPITokens(t *testing.T) {
	repo := identity.NewMemoryRepository()
	svc := identity.NewService(repo)
	ctx := context.Background()

	rootUser, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:       "root-imp-tok@example.com",
		Username:    "rootimptok",
		Persona:     identity.PersonaRootAdmin,
		DisplayName: "Root",
		Password:    "root-password-123",
	})
	if err != nil {
		t.Fatalf("CreateUser(root): %v", err)
	}
	aliceUser, err := svc.CreateUser(ctx, identity.CreateUserInput{
		Email:       "alice-imp-tok@alice.test",
		Username:    "aliceimptok",
		Persona:     identity.PersonaEndUser,
		DisplayName: "Alice",
		Password:    "alice-password-123",
	})
	if err != nil {
		t.Fatalf("CreateUser(alice): %v", err)
	}

	mux := http.NewServeMux()
	identityhttp.RegisterRoutes(mux, svc)

	// 1. Direct interactive session for alice CAN mint and delete API tokens.
	aliceDirect, err := svc.CreateSession(ctx, identity.CreateSessionInput{UserID: aliceUser.ID})
	if err != nil {
		t.Fatalf("CreateSession(alice): %v", err)
	}
	directCookie := &http.Cookie{Name: identityhttp.SessionCookieName, Value: aliceDirect.RawToken}

	reqMintDirect := httptest.NewRequest(http.MethodPost, "/api/v1/auth/tokens", strings.NewReader(`{"name":"direct-ci","scopes":["apps:read"]}`))
	reqMintDirect.AddCookie(directCookie)
	reqMintDirect.Header.Set(identityhttp.CSRFHeaderName, aliceDirect.Session.CSRFToken)
	recMintDirect := httptest.NewRecorder()
	mux.ServeHTTP(recMintDirect, reqMintDirect)
	assertNoStoreHeaders(t, "POST /api/v1/auth/tokens (direct)", recMintDirect.Result())
	if recMintDirect.Code != http.StatusCreated {
		t.Fatalf("direct session POST /api/v1/auth/tokens expected 201, got %d: %s", recMintDirect.Code, recMintDirect.Body.String())
	}
	var createdTok struct {
		Token struct {
			ID string `json:"id"`
		} `json:"token"`
		RawToken string `json:"raw_token"`
	}
	if err := json.Unmarshal(recMintDirect.Body.Bytes(), &createdTok); err != nil {
		t.Fatalf("decode created token: %v", err)
	}

	// 2. SSO impersonation session targeting alice MUST receive 403 on POST and DELETE /api/v1/auth/tokens.
	rootSess, err := svc.CreateSession(ctx, identity.CreateSessionInput{UserID: rootUser.ID})
	if err != nil {
		t.Fatalf("CreateSession(root): %v", err)
	}
	impSess, err := svc.CreateImpersonationSession(ctx, identity.CreateImpersonationSessionInput{
		CallerSession:      rootSess.Session,
		ImpersonatorUserID: rootUser.ID,
		TargetUserID:       aliceUser.ID,
	})
	if err != nil {
		t.Fatalf("CreateImpersonationSession: %v", err)
	}
	impCookie := &http.Cookie{Name: identityhttp.SessionCookieName, Value: impSess.RawToken}

	reqMintImp := httptest.NewRequest(http.MethodPost, "/api/v1/auth/tokens", strings.NewReader(`{"name":"sso-backdoor","scopes":["apps:read"]}`))
	reqMintImp.AddCookie(impCookie)
	reqMintImp.Header.Set(identityhttp.CSRFHeaderName, impSess.Session.CSRFToken)
	recMintImp := httptest.NewRecorder()
	mux.ServeHTTP(recMintImp, reqMintImp)
	assertNoStoreHeaders(t, "POST /api/v1/auth/tokens (impersonated)", recMintImp.Result())
	if recMintImp.Code != http.StatusForbidden {
		t.Fatalf("impersonated session POST /api/v1/auth/tokens expected 403, got %d: %s", recMintImp.Code, recMintImp.Body.String())
	}

	reqDelImp := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/tokens/"+createdTok.Token.ID, nil)
	reqDelImp.AddCookie(impCookie)
	reqDelImp.Header.Set(identityhttp.CSRFHeaderName, impSess.Session.CSRFToken)
	recDelImp := httptest.NewRecorder()
	mux.ServeHTTP(recDelImp, reqDelImp)
	assertNoStoreHeaders(t, "DELETE /api/v1/auth/tokens/{id} (impersonated)", recDelImp.Result())
	if recDelImp.Code != http.StatusForbidden {
		t.Fatalf("impersonated session DELETE /api/v1/auth/tokens/{id} expected 403, got %d: %s", recDelImp.Code, recDelImp.Body.String())
	}

	// Token minted by alice's direct session must still be valid.
	if _, err := svc.ValidateAPIToken(ctx, createdTok.RawToken); err != nil {
		t.Fatalf("expected direct-session token to remain valid after blocked impersonated delete, got %v", err)
	}

	// 3. Direct session CAN still delete its own token.
	reqDelDirect := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/tokens/"+createdTok.Token.ID, nil)
	reqDelDirect.AddCookie(directCookie)
	reqDelDirect.Header.Set(identityhttp.CSRFHeaderName, aliceDirect.Session.CSRFToken)
	recDelDirect := httptest.NewRecorder()
	mux.ServeHTTP(recDelDirect, reqDelDirect)
	assertNoStoreHeaders(t, "DELETE /api/v1/auth/tokens/{id} (direct)", recDelDirect.Result())
	if recDelDirect.Code != http.StatusNoContent {
		t.Fatalf("direct session DELETE /api/v1/auth/tokens/{id} expected 204, got %d: %s", recDelDirect.Code, recDelDirect.Body.String())
	}
}
