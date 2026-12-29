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
