package httpkit_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

func TestNoStoreMiddlewareSetsStrictHeaders(t *testing.T) {
	handler := httpkit.NoStoreMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpkit.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	handler.ServeHTTP(rec, req)

	if got := rec.Header().Get("Cache-Control"); got != "no-store, max-age=0" {
		t.Fatalf("expected Cache-Control 'no-store, max-age=0', got %q", got)
	}
	if got := rec.Header().Get("Pragma"); got != "no-cache" {
		t.Fatalf("expected Pragma 'no-cache', got %q", got)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
}

func TestWriteProblemRFC9457(t *testing.T) {
	rec := httptest.NewRecorder()
	httpkit.WriteProblem(rec, http.StatusForbidden, "Forbidden", "insufficient zone privileges")

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected status 403, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("expected Content-Type application/problem+json, got %q", ct)
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to decode problem JSON: %v", err)
	}
	if body["type"] != "about:blank" {
		t.Fatalf("expected type 'about:blank', got %v", body["type"])
	}
	if body["title"] != "Forbidden" {
		t.Fatalf("expected title 'Forbidden', got %v", body["title"])
	}
	if int(body["status"].(float64)) != http.StatusForbidden {
		t.Fatalf("expected status 403, got %v", body["status"])
	}
	if body["detail"] != "insufficient zone privileges" {
		t.Fatalf("expected detail, got %v", body["detail"])
	}
}

func TestPrincipalContextRoundTripAndDefensiveCopy(t *testing.T) {
	if _, ok := httpkit.PrincipalFromContext(context.Background()); ok {
		t.Fatal("expected missing principal on empty context")
	}

	origScopes := []string{"apps:read", "apps:deploy"}
	ctx := httpkit.WithPrincipal(context.Background(), httpkit.Principal{
		UserID:      "usr_1",
		Email:       "admin@example.com",
		TokenScopes: origScopes,
	})
	origScopes[0] = "mutated"

	got, ok := httpkit.PrincipalFromContext(ctx)
	if !ok {
		t.Fatal("expected principal in context")
	}
	if got.UserID != "usr_1" || got.Email != "admin@example.com" {
		t.Fatalf("unexpected principal: %+v", got)
	}
	if len(got.TokenScopes) != 2 || got.TokenScopes[0] != "apps:read" {
		t.Fatalf("expected defensive copy of TokenScopes, got %v", got.TokenScopes)
	}

	got.TokenScopes[1] = "mutated-again"
	got2, _ := httpkit.PrincipalFromContext(ctx)
	if got2.TokenScopes[1] != "apps:deploy" {
		t.Fatalf("context principal was mutated by caller: %v", got2.TokenScopes)
	}
}
