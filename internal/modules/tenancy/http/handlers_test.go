package tenancyhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	tenancyhttp "github.com/hosting-panel/hosting-panel/internal/modules/tenancy/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

type httpTestHarness struct {
	mux  *http.ServeMux
	repo *tenancy.MemoryRepository
	svc  *tenancy.Service
}

func newHTTPHarness(t *testing.T) *httpTestHarness {
	t.Helper()
	repo := tenancy.NewMemoryRepository()
	cache := tenancy.NewMemoryCache(5*time.Minute, 30*time.Second)
	txRunner := tenancy.NewMemoryTxRunner(repo, cache)
	authz := tenancy.NewAuthorizer(repo, cache)
	svc := tenancy.NewService(repo, txRunner, authz, tenancy.WithZoneCache(cache), tenancy.WithSubzoneCache(cache))

	if err := repo.CreateRoleBinding(context.Background(), tenancy.RoleBinding{
		ID: "rb-admin", UserID: "admin-1", ScopeType: tenancy.ScopeGlobal, Role: tenancy.RoleGlobalAdmin,
	}); err != nil {
		t.Fatalf("seed admin: %v", err)
	}

	mux := http.NewServeMux()
	tenancyhttp.RegisterRoutes(mux, svc)
	return &httpTestHarness{mux: mux, repo: repo, svc: svc}
}

func (h *httpTestHarness) do(t *testing.T, method, path, userID string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rbody bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&rbody).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &rbody)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if userID != "" {
		req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{
			UserID: userID,
			Email:  userID + "@example.com",
		}))
	}
	rec := httptest.NewRecorder()
	h.mux.ServeHTTP(rec, req)
	return rec
}

func assertProblemStatus(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, wantStatus, rec.Body.String())
	}
	ct := rec.Header().Get("Content-Type")
	if !strings.HasPrefix(ct, "application/problem+json") {
		t.Fatalf("Content-Type = %q, want application/problem+json", ct)
	}
	var prob httpkit.ProblemDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &prob); err != nil {
		t.Fatalf("decode ProblemDetail: %v (body=%s)", err, rec.Body.String())
	}
	if prob.Status != wantStatus || prob.Title == "" {
		t.Fatalf("ProblemDetail = %+v, want status=%d and non-empty title", prob, wantStatus)
	}
}

func TestHTTPFailClosedUnauthenticatedAndCrossScopeIDOR(t *testing.T) {
	t.Parallel()
	h := newHTTPHarness(t)

	// 1. Unauthenticated caller gets 401 RFC 9457.
	assertProblemStatus(t, h.do(t, http.MethodGet, "/api/v1/zones", "", nil), http.StatusUnauthorized)
	assertProblemStatus(t, h.do(t, http.MethodPost, "/api/v1/zones", "", map[string]any{"slug": "x", "name": "X"}), http.StatusUnauthorized)

	// 2. Global admin creates Zone Z + Subzones S1 and S2.
	rec := h.do(t, http.MethodPost, "/api/v1/zones", "admin-1", map[string]any{
		"slug":            "zone-z",
		"name":            "Zone Z",
		"allowed_domains": []string{"acme.com"},
		"quota":           map[string]any{"max_apps": 10, "cpu_millicores": 4000, "memory_mb": 1024, "disk_gb": 100},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create zone status=%d body=%s", rec.Code, rec.Body.String())
	}
	var zone tenancy.Zone
	if err := json.Unmarshal(rec.Body.Bytes(), &zone); err != nil {
		t.Fatalf("decode zone: %v", err)
	}

	rec = h.do(t, http.MethodPost, "/api/v1/zones/"+zone.ID+"/subzones", "admin-1", map[string]any{
		"slug":            "s1",
		"name":            "Subzone 1",
		"allowed_domains": []string{"s1.acme.com"},
		"quota":           map[string]any{"memory_mb": 600},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create s1 status=%d body=%s", rec.Code, rec.Body.String())
	}
	var s1 tenancy.Subzone
	if err := json.Unmarshal(rec.Body.Bytes(), &s1); err != nil {
		t.Fatalf("decode s1: %v", err)
	}

	rec = h.do(t, http.MethodPost, "/api/v1/zones/"+zone.ID+"/subzones", "admin-1", map[string]any{
		"slug":  "s2",
		"name":  "Subzone 2",
		"quota": map[string]any{"memory_mb": 300},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create s2 status=%d body=%s", rec.Code, rec.Body.String())
	}
	var s2 tenancy.Subzone
	if err := json.Unmarshal(rec.Body.Bytes(), &s2); err != nil {
		t.Fatalf("decode s2: %v", err)
	}

	// Quota breach returns 422 RFC 9457.
	assertProblemStatus(t, h.do(t, http.MethodPost, "/api/v1/zones/"+zone.ID+"/subzones", "admin-1", map[string]any{
		"slug":  "s3-over",
		"name":  "Over Quota",
		"quota": map[string]any{"memory_mb": 200},
	}), http.StatusUnprocessableEntity)

	// Domain out of scope returns 422 RFC 9457.
	assertProblemStatus(t, h.do(t, http.MethodPost, "/api/v1/zones/"+zone.ID+"/subzones", "admin-1", map[string]any{
		"slug":            "s3-domain",
		"name":            "Bad Domain",
		"allowed_domains": []string{"evil.org"},
		"quota":           map[string]any{"memory_mb": 100},
	}), http.StatusUnprocessableEntity)

	// 3. Grant bindings via HTTP POST /api/v1/role-bindings.
	// user-zone-only: zone_only(Z, owner)
	rec = h.do(t, http.MethodPost, "/api/v1/role-bindings", "admin-1", map[string]any{
		"user_id":    "user-zone-only",
		"scope_type": "zone_only",
		"zone_id":    zone.ID,
		"role":       "owner",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("grant user-zone-only status=%d body=%s", rec.Code, rec.Body.String())
	}
	// user-s1-only: subzone_only(Z, S1, owner)
	rec = h.do(t, http.MethodPost, "/api/v1/role-bindings", "admin-1", map[string]any{
		"user_id":    "user-s1-only",
		"scope_type": "subzone_only",
		"zone_id":    zone.ID,
		"subzone_id": s1.ID,
		"role":       "owner",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("grant user-s1-only status=%d body=%s", rec.Code, rec.Body.String())
	}
	// user-composed: zone_only(Z, viewer) + subzone_only(Z, S1, operator)
	for _, payload := range []map[string]any{
		{"user_id": "user-composed", "scope_type": "zone_only", "zone_id": zone.ID, "role": "viewer"},
		{"user_id": "user-composed", "scope_type": "subzone_only", "zone_id": zone.ID, "subzone_id": s1.ID, "role": "operator"},
	} {
		rec = h.do(t, http.MethodPost, "/api/v1/role-bindings", "admin-1", payload)
		if rec.Code != http.StatusCreated {
			t.Fatalf("grant user-composed status=%d body=%s", rec.Code, rec.Body.String())
		}
	}

	// 4. Review Focus #1: zone_only(Z) requesting child Subzone S1 MUST receive 404 RFC 9457!
	assertProblemStatus(t, h.do(t, http.MethodGet, "/api/v1/zones/"+zone.ID+"/subzones/"+s1.ID, "user-zone-only", nil), http.StatusNotFound)
	// zone_only(Z) CAN read Zone Z.
	if rec := h.do(t, http.MethodGet, "/api/v1/zones/"+zone.ID, "user-zone-only", nil); rec.Code != http.StatusOK {
		t.Fatalf("zone_only GET zone status=%d, want 200", rec.Code)
	}
	// zone_only(Z) CANNOT create Zones (403) or Subzones (403).
	assertProblemStatus(t, h.do(t, http.MethodPost, "/api/v1/zones", "user-zone-only", map[string]any{"slug": "new-z", "name": "New"}), http.StatusForbidden)
	assertProblemStatus(t, h.do(t, http.MethodPost, "/api/v1/zones/"+zone.ID+"/subzones", "user-zone-only", map[string]any{"slug": "new-s", "name": "New S"}), http.StatusForbidden)

	// 5. Review Focus #1: subzone_only(Z, S1) requesting parent Zone Z OR sibling S2 MUST receive 404 RFC 9457!
	assertProblemStatus(t, h.do(t, http.MethodGet, "/api/v1/zones/"+zone.ID, "user-s1-only", nil), http.StatusNotFound)
	assertProblemStatus(t, h.do(t, http.MethodGet, "/api/v1/zones/"+zone.ID+"/subzones/"+s2.ID, "user-s1-only", nil), http.StatusNotFound)
	// subzone_only(Z, S1) CAN read S1.
	if rec := h.do(t, http.MethodGet, "/api/v1/zones/"+zone.ID+"/subzones/"+s1.ID, "user-s1-only", nil); rec.Code != http.StatusOK {
		t.Fatalf("subzone_only GET s1 status=%d, want 200", rec.Code)
	}
	// subzone_only(Z, S1) listing /zones returns empty list (hides Z).
	rec = h.do(t, http.MethodGet, "/api/v1/zones", "user-s1-only", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("subzone_only GET /zones status=%d", rec.Code)
	}
	var zoneList struct {
		Items []tenancy.Zone `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &zoneList); err != nil {
		t.Fatalf("decode zoneList: %v", err)
	}
	if len(zoneList.Items) != 0 {
		t.Fatalf("subzone_only GET /zones returned %d zones, want 0", len(zoneList.Items))
	}

	// 6. Composed user: zone_only(Z) + subzone_only(Z, S1) sees ONLY [S1] in subzones list, gets 404 on S2!
	rec = h.do(t, http.MethodGet, "/api/v1/zones/"+zone.ID+"/subzones", "user-composed", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("composed GET subzones status=%d body=%s", rec.Code, rec.Body.String())
	}
	var szList struct {
		Items []tenancy.Subzone `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &szList); err != nil {
		t.Fatalf("decode szList: %v", err)
	}
	if len(szList.Items) != 1 || szList.Items[0].ID != s1.ID {
		t.Fatalf("composed subzones = %+v, want only [%s]", szList.Items, s1.ID)
	}
	assertProblemStatus(t, h.do(t, http.MethodGet, "/api/v1/zones/"+zone.ID+"/subzones/"+s2.ID, "user-composed", nil), http.StatusNotFound)

	// 7. Invalid RoleBinding scope returns 400 RFC 9457.
	assertProblemStatus(t, h.do(t, http.MethodPost, "/api/v1/role-bindings", "admin-1", map[string]any{
		"user_id":    "bad",
		"scope_type": "subzone_only",
		"zone_id":    zone.ID,
		"role":       "owner",
	}), http.StatusBadRequest)

	// 8. Delete RoleBinding via HTTP immediately revokes access on next HTTP call (post-commit eviction).
	rec = h.do(t, http.MethodPost, "/api/v1/role-bindings", "admin-1", map[string]any{
		"user_id":    "temp-user",
		"scope_type": "zone_only",
		"zone_id":    zone.ID,
		"role":       "viewer",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create temp binding: %d %s", rec.Code, rec.Body.String())
	}
	var rb tenancy.RoleBinding
	if err := json.Unmarshal(rec.Body.Bytes(), &rb); err != nil {
		t.Fatalf("decode rb: %v", err)
	}
	if rec := h.do(t, http.MethodGet, "/api/v1/zones/"+zone.ID, "temp-user", nil); rec.Code != http.StatusOK {
		t.Fatalf("temp-user before revoke status=%d, want 200", rec.Code)
	}
	if rec := h.do(t, http.MethodDelete, "/api/v1/role-bindings/"+rb.ID, "admin-1", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete binding status=%d body=%s", rec.Code, rec.Body.String())
	}
	assertProblemStatus(t, h.do(t, http.MethodGet, "/api/v1/zones/"+zone.ID, "temp-user", nil), http.StatusNotFound)
}

func TestHTTPFullCRUDRoleBindingScopingAndValidationErrors(t *testing.T) {
	t.Parallel()
	h := newHTTPHarness(t)

	// Create Zone Z.
	rec := h.do(t, http.MethodPost, "/api/v1/zones", "admin-1", map[string]any{
		"slug":  "corp",
		"name":  "Corp",
		"quota": map[string]any{"max_apps": 10, "cpu_millicores": 4000, "memory_mb": 2048, "disk_gb": 100},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create zone: %d %s", rec.Code, rec.Body.String())
	}
	var zone tenancy.Zone
	if err := json.Unmarshal(rec.Body.Bytes(), &zone); err != nil {
		t.Fatalf("decode zone: %v", err)
	}

	// Duplicate slug -> 409 Conflict RFC 9457.
	assertProblemStatus(t, h.do(t, http.MethodPost, "/api/v1/zones", "admin-1", map[string]any{
		"slug": "corp", "name": "Dup",
	}), http.StatusConflict)

	// Unknown JSON field -> 400 Bad Request RFC 9457.
	assertProblemStatus(t, h.do(t, http.MethodPost, "/api/v1/zones", "admin-1", map[string]any{
		"slug": "bad-field", "name": "Bad", "unexpected": true,
	}), http.StatusBadRequest)

	// Grant zone_cascade owner, zone_only owner, and viewer.
	rec = h.do(t, http.MethodPost, "/api/v1/role-bindings", "admin-1", map[string]any{
		"user_id": "cascade-owner", "scope_type": "zone_cascade", "zone_id": zone.ID, "role": "owner",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("grant cascade-owner: %d %s", rec.Code, rec.Body.String())
	}
	rec = h.do(t, http.MethodPost, "/api/v1/role-bindings", "admin-1", map[string]any{
		"user_id": "zone-only-owner", "scope_type": "zone_only", "zone_id": zone.ID, "role": "owner",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("grant zone-only-owner: %d %s", rec.Code, rec.Body.String())
	}
	rec = h.do(t, http.MethodPost, "/api/v1/role-bindings", "admin-1", map[string]any{
		"user_id": "zone-viewer", "scope_type": "zone_cascade", "zone_id": zone.ID, "role": "viewer",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("grant zone-viewer: %d %s", rec.Code, rec.Body.String())
	}

	// zone_cascade owner creates, updates, and deletes a Subzone via HTTP.
	rec = h.do(t, http.MethodPost, "/api/v1/zones/"+zone.ID+"/subzones", "cascade-owner", map[string]any{
		"slug": "team-a", "name": "Team A", "quota": map[string]any{"memory_mb": 512},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("cascade-owner create subzone: %d %s", rec.Code, rec.Body.String())
	}
	var sz tenancy.Subzone
	if err := json.Unmarshal(rec.Body.Bytes(), &sz); err != nil {
		t.Fatalf("decode sz: %v", err)
	}

	// Grant subzone_only owner on team-a.
	rec = h.do(t, http.MethodPost, "/api/v1/role-bindings", "cascade-owner", map[string]any{
		"user_id": "team-a-owner", "scope_type": "subzone_only", "zone_id": zone.ID, "subzone_id": sz.ID, "role": "owner",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("grant team-a-owner: %d %s", rec.Code, rec.Body.String())
	}
	var subBinding tenancy.RoleBinding
	if err := json.Unmarshal(rec.Body.Bytes(), &subBinding); err != nil {
		t.Fatalf("decode subBinding: %v", err)
	}

	// zone_only owner listing role-bindings sees ONLY zone_only bindings, NEVER subzone bindings!
	rec = h.do(t, http.MethodGet, "/api/v1/role-bindings?zone_id="+zone.ID, "zone-only-owner", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("zone-only-owner list bindings: %d %s", rec.Code, rec.Body.String())
	}
	var rbList struct {
		Items []tenancy.RoleBinding `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rbList); err != nil {
		t.Fatalf("decode rbList: %v", err)
	}
	for _, b := range rbList.Items {
		if b.ScopeType != tenancy.ScopeZoneOnly {
			t.Fatalf("zone-only-owner saw out-of-scope binding: %+v", b)
		}
	}

	// zone_only owner trying to delete subzone_only binding -> 404 Not Found (no binding ID leak!).
	assertProblemStatus(t, h.do(t, http.MethodDelete, "/api/v1/role-bindings/"+subBinding.ID, "zone-only-owner", nil), http.StatusNotFound)
	// viewer trying to list role-bindings -> 403 Forbidden.
	assertProblemStatus(t, h.do(t, http.MethodGet, "/api/v1/role-bindings", "zone-viewer", nil), http.StatusForbidden)

	// Subzone PUT/DELETE authz: zone_only gets 404, subzone_only owner gets 403, zone_cascade owner gets 200/204!
	assertProblemStatus(t, h.do(t, http.MethodPut, "/api/v1/zones/"+zone.ID+"/subzones/"+sz.ID, "zone-only-owner", map[string]any{
		"slug": "team-a", "name": "Hacked", "quota": map[string]any{"memory_mb": 512},
	}), http.StatusNotFound)
	assertProblemStatus(t, h.do(t, http.MethodPut, "/api/v1/zones/"+zone.ID+"/subzones/"+sz.ID, "team-a-owner", map[string]any{
		"slug": "team-a", "name": "Self Upgrade", "quota": map[string]any{"memory_mb": 1024},
	}), http.StatusForbidden)
	rec = h.do(t, http.MethodPut, "/api/v1/zones/"+zone.ID+"/subzones/"+sz.ID, "cascade-owner", map[string]any{
		"slug": "team-a", "name": "Team A Updated", "quota": map[string]any{"memory_mb": 768},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("cascade-owner PUT subzone: %d %s", rec.Code, rec.Body.String())
	}
	if rec := h.do(t, http.MethodDelete, "/api/v1/zones/"+zone.ID+"/subzones/"+sz.ID, "cascade-owner", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("cascade-owner DELETE subzone: %d %s", rec.Code, rec.Body.String())
	}

	// Zone PUT/DELETE: cascade-owner gets 403, admin gets 200/204.
	assertProblemStatus(t, h.do(t, http.MethodPut, "/api/v1/zones/"+zone.ID, "cascade-owner", map[string]any{
		"slug": "corp", "name": "Nope", "quota": map[string]any{"memory_mb": 2048},
	}), http.StatusForbidden)
	assertProblemStatus(t, h.do(t, http.MethodDelete, "/api/v1/zones/"+zone.ID, "cascade-owner", nil), http.StatusForbidden)

	rec = h.do(t, http.MethodPut, "/api/v1/zones/"+zone.ID, "admin-1", map[string]any{
		"slug": "corp", "name": "Corp Updated", "status": "suspended", "quota": map[string]any{"memory_mb": 4096},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin PUT zone: %d %s", rec.Code, rec.Body.String())
	}
	if rec := h.do(t, http.MethodDelete, "/api/v1/zones/"+zone.ID, "admin-1", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("admin DELETE zone: %d %s", rec.Code, rec.Body.String())
	}
	assertProblemStatus(t, h.do(t, http.MethodGet, "/api/v1/zones/"+zone.ID, "admin-1", nil), http.StatusNotFound)
}
