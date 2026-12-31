package securityhttp_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/security"
	securityhttp "github.com/hosting-panel/hosting-panel/internal/modules/security/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"golang.org/x/crypto/bcrypt"
)

type stubAuthz struct {
	admins map[string]bool
	scopes map[string]security.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *stubAuthz) IsGlobalAdmin(_ context.Context, userID string) (bool, error) {
	return a.admins[userID], nil
}

func (a *stubAuthz) AllowedScope(_ context.Context, userID string) (security.ScopeFilter, error) {
	if a.admins[userID] {
		return security.ScopeFilter{All: true}, nil
	}
	return a.scopes[userID].Clone(), nil
}

func (a *stubAuthz) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if a.admins[userID] {
		return true, nil
	}
	if !a.scopes[userID].Allows(zoneID, subzoneID) {
		return false, nil
	}
	return a.perms[userID][perm], nil
}

type stubAppLookup struct {
	apps map[string]security.AppScope
}

func (l *stubAppLookup) GetAppScope(_ context.Context, appID string) (security.AppScope, error) {
	sc, ok := l.apps[appID]
	if !ok {
		return security.AppScope{}, security.ErrNotFound
	}
	return sc.Clone(), nil
}

type stubAgent struct{}

func (stubAgent) ApplyFirewallRule(_ context.Context, _ string, _ *agentv1.ApplyFirewallRuleRequest) (*agentv1.ApplyFirewallRuleResponse, error) {
	return &agentv1.ApplyFirewallRuleResponse{Applied: true, Output: "ok"}, nil
}
func (stubAgent) DeleteFirewallRule(_ context.Context, _ string, _ *agentv1.DeleteFirewallRuleRequest) (*agentv1.DeleteFirewallRuleResponse, error) {
	return &agentv1.DeleteFirewallRuleResponse{Deleted: true, Output: "ok"}, nil
}
func (stubAgent) ListFail2BanJails(_ context.Context, _ string, _ *agentv1.ListFail2BanJailsRequest) (*agentv1.ListFail2BanJailsResponse, error) {
	return &agentv1.ListFail2BanJailsResponse{
		Available: true,
		Jails: []*agentv1.Fail2BanJailInfo{
			{Name: "sshd", CurrentlyBanned: 1, BannedIps: []string{"198.51.100.5"}},
		},
	}, nil
}
func (stubAgent) UnbanIP(_ context.Context, _ string, _ *agentv1.UnbanIPRequest) (*agentv1.UnbanIPResponse, error) {
	return &agentv1.UnbanIPResponse{Unbanned: true, Message: "unbanned"}, nil
}
func (stubAgent) ListHostServices(_ context.Context, _ string, _ *agentv1.ListHostServicesRequest) (*agentv1.ListHostServicesResponse, error) {
	return &agentv1.ListHostServicesResponse{
		Services: []*agentv1.HostServiceInfo{
			{Name: "nginx", UnitName: "nginx.service", ActiveState: "active", SubState: "running"},
		},
	}, nil
}
func (stubAgent) ManageHostService(_ context.Context, _ string, req *agentv1.ManageHostServiceRequest) (*agentv1.ManageHostServiceResponse, error) {
	return &agentv1.ManageHostServiceResponse{
		Service: &agentv1.HostServiceInfo{Name: req.GetName(), ActiveState: "active"},
		Message: "ok",
	}, nil
}

type stubAudit struct {
	events []security.AuditEvent
}

func (a *stubAudit) RecordAudit(_ context.Context, evt security.AuditEvent) error {
	a.events = append(a.events, evt)
	return nil
}

func strPtr(s string) *string { return &s }

func newHTTPTestMux(t *testing.T) (*http.ServeMux, *stubAudit, time.Time) {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	mem := security.NewMemoryStore()
	memCache := security.NewMemoryCache(30*time.Second, 30*time.Second)
	txRunner := security.NewMemoryTxRunner(mem, memCache)
	audit := &stubAudit{}
	fixedNow := time.Date(2026, 12, 30, 16, 0, 10, 0, time.UTC)

	svc := security.NewService(security.Dependencies{
		Store: mem,
		Authorizer: &stubAuthz{
			admins: map[string]bool{"admin": true},
			scopes: map[string]security.ScopeFilter{
				"z1_owner":  {ZoneCascadeIDs: []string{"z1"}},
				"s1_viewer": {SubzoneOnly: []security.SubzoneRef{{ZoneID: "z1", SubzoneID: "s1"}}},
				"z2_owner":  {ZoneCascadeIDs: []string{"z2"}},
			},
			perms: map[string]map[string]bool{
				"z1_owner":  {security.PermAppsRead: true, security.PermAppsWrite: true},
				"s1_viewer": {security.PermAppsRead: true},
				"z2_owner":  {security.PermAppsRead: true, security.PermAppsWrite: true},
			},
		},
		AppLookup: &stubAppLookup{
			apps: map[string]security.AppScope{
				"app-s1": {AppID: "app-s1", ZoneID: "z1", SubzoneID: strPtr("s1")},
			},
		},
		Agent:      stubAgent{},
		Audit:      audit,
		Cache:      memCache,
		TxRunner:   txRunner,
		Encryptor:  enc,
		BcryptCost: bcrypt.MinCost,
		Clock:      func() time.Time { return fixedNow },
	})

	mux := http.NewServeMux()
	securityhttp.RegisterRoutes(mux, svc)
	return mux, audit, fixedNow
}

func doReq(mux *http.ServeMux, method, path string, body string, principal *httpkit.Principal) *httptest.ResponseRecorder {
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, path, bytes.NewBufferString(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	if principal != nil {
		r = r.WithContext(httpkit.WithPrincipal(r.Context(), *principal))
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, r)
	return rr
}

func assertNoStore(t *testing.T, rr *httptest.ResponseRecorder, label string) {
	t.Helper()
	cc := rr.Header().Get("Cache-Control")
	if !strings.Contains(cc, "no-store") {
		t.Fatalf("%s: expected Cache-Control to contain no-store, got %q", label, cc)
	}
	if pragma := rr.Header().Get("Pragma"); pragma != "no-cache" {
		t.Fatalf("%s: expected Pragma=no-cache, got %q", label, pragma)
	}
}

func TestHTTPAllEndpointsAuthRBACNoStoreAndFlows(t *testing.T) {
	mux, audit, fixedNow := newHTTPTestMux(t)
	admin := &httpkit.Principal{UserID: "admin", Email: "admin@example.com"}
	z1Owner := &httpkit.Principal{UserID: "z1_owner", Email: "z1@example.com"}
	s1Viewer := &httpkit.Principal{UserID: "s1_viewer", Email: "viewer@example.com"}
	z2Owner := &httpkit.Principal{UserID: "z2_owner", Email: "z2@example.com"}

	// 1. Unauthenticated -> 401 on every endpoint; strict no-store routes emit no-store even on 401!
	noStoreRoutes := []struct {
		method string
		path   string
		body   string
	}{
		{"POST", "/api/v1/nodes/node-1/firewall", `{}`},
		{"DELETE", "/api/v1/nodes/node-1/firewall/fw_1", ``},
		{"GET", "/api/v1/nodes/node-1/fail2ban", ``},
		{"POST", "/api/v1/nodes/node-1/fail2ban/unban", `{}`},
		{"GET", "/api/v1/nodes/node-1/services", ``},
		{"POST", "/api/v1/nodes/node-1/services/nginx/reload", ``},
		{"POST", "/api/v1/apps/app-s1/security/rules", `{}`},
		{"DELETE", "/api/v1/apps/app-s1/security/rules/srule_1", ``},
		{"GET", "/api/v1/auth/2fa/status", ``},
		{"POST", "/api/v1/auth/2fa/setup", ``},
		{"POST", "/api/v1/auth/2fa/verify", `{}`},
		{"POST", "/api/v1/auth/2fa/disable", `{}`},
	}
	for _, rt := range noStoreRoutes {
		rr := doReq(mux, rt.method, rt.path, rt.body, nil)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s unauth: expected 401, got %d", rt.method, rt.path, rr.Code)
		}
		assertNoStore(t, rr, rt.method+" "+rt.path+" (401)")
	}
	for _, rt := range []string{"/api/v1/nodes/node-1/firewall", "/api/v1/apps/app-s1/security/rules"} {
		rr := doReq(mux, "GET", rt, "", nil)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s unauth: expected 401, got %d", rt, rr.Code)
		}
	}

	// 2. Firewall Manager HTTP flow + RBAC 403 for non-admin.
	if rr := doReq(mux, "GET", "/api/v1/nodes/node-1/firewall", "", z1Owner); rr.Code != http.StatusForbidden {
		t.Fatalf("non-admin GET firewall: expected 403, got %d", rr.Code)
	}
	rrCreateFW := doReq(mux, "POST", "/api/v1/nodes/node-1/firewall",
		`{"direction":"in","action":"allow","protocol":"tcp","port_range":"443","source_cidr":"Anywhere","comment":"HTTPS"}`, admin)
	if rrCreateFW.Code != http.StatusCreated {
		t.Fatalf("POST firewall: expected 201, got %d body=%s", rrCreateFW.Code, rrCreateFW.Body.String())
	}
	assertNoStore(t, rrCreateFW, "POST firewall")
	var createdFW security.FirewallRule
	if err := json.Unmarshal(rrCreateFW.Body.Bytes(), &createdFW); err != nil {
		t.Fatalf("decode created firewall rule: %v", err)
	}

	rrListFW := doReq(mux, "GET", "/api/v1/nodes/node-1/firewall", "", admin)
	if rrListFW.Code != http.StatusOK {
		t.Fatalf("GET firewall: expected 200, got %d", rrListFW.Code)
	}
	var fwSnap security.FirewallRulesSnapshot
	if err := json.Unmarshal(rrListFW.Body.Bytes(), &fwSnap); err != nil || len(fwSnap.Rules) != 1 || fwSnap.Rules[0].ID != createdFW.ID {
		t.Fatalf("unexpected firewall list: %+v err=%v", fwSnap, err)
	}

	rrDelFW := doReq(mux, "DELETE", "/api/v1/nodes/node-1/firewall/"+createdFW.ID, "", admin)
	if rrDelFW.Code != http.StatusNoContent {
		t.Fatalf("DELETE firewall: expected 204, got %d", rrDelFW.Code)
	}
	assertNoStore(t, rrDelFW, "DELETE firewall")

	// 3. Fail2Ban & Host Services HTTP flow (all strict no-store + admin-only 403).
	if rr := doReq(mux, "GET", "/api/v1/nodes/node-1/fail2ban", "", z1Owner); rr.Code != http.StatusForbidden {
		t.Fatalf("non-admin GET fail2ban: expected 403, got %d", rr.Code)
	} else {
		assertNoStore(t, rr, "403 GET fail2ban")
	}
	if rr := doReq(mux, "GET", "/api/v1/nodes/node-1/services", "", z1Owner); rr.Code != http.StatusForbidden {
		t.Fatalf("non-admin GET services: expected 403, got %d", rr.Code)
	} else {
		assertNoStore(t, rr, "403 GET services")
	}

	rrF2B := doReq(mux, "GET", "/api/v1/nodes/node-1/fail2ban", "", admin)
	if rrF2B.Code != http.StatusOK {
		t.Fatalf("GET fail2ban: expected 200, got %d", rrF2B.Code)
	}
	assertNoStore(t, rrF2B, "GET fail2ban")

	rrUnban := doReq(mux, "POST", "/api/v1/nodes/node-1/fail2ban/unban", `{"jail":"sshd","ip":"198.51.100.5"}`, admin)
	if rrUnban.Code != http.StatusOK {
		t.Fatalf("POST unban: expected 200, got %d body=%s", rrUnban.Code, rrUnban.Body.String())
	}
	assertNoStore(t, rrUnban, "POST unban")

	rrSvcs := doReq(mux, "GET", "/api/v1/nodes/node-1/services", "", admin)
	if rrSvcs.Code != http.StatusOK {
		t.Fatalf("GET services: expected 200, got %d", rrSvcs.Code)
	}
	assertNoStore(t, rrSvcs, "GET services")

	rrManage := doReq(mux, "POST", "/api/v1/nodes/node-1/services/nginx/reload", "", admin)
	if rrManage.Code != http.StatusOK {
		t.Fatalf("POST manage service: expected 200, got %d body=%s", rrManage.Code, rrManage.Body.String())
	}
	assertNoStore(t, rrManage, "POST manage service")

	// Protected stop must return 403 Forbidden with anti-lockout detail + Cache-Control: no-store.
	rrStopProtected := doReq(mux, "POST", "/api/v1/nodes/node-1/services/nginx/stop", "", admin)
	if rrStopProtected.Code != http.StatusForbidden || !strings.Contains(rrStopProtected.Body.String(), "anti-lockout") {
		t.Fatalf("POST stop protected service: expected 403 anti-lockout, got %d body=%s", rrStopProtected.Code, rrStopProtected.Body.String())
	}
	assertNoStore(t, rrStopProtected, "POST stop protected service")

	// Reject unknown JSON field fail-closed (400 RFC 9457).
	rrBadJSON := doReq(mux, "POST", "/api/v1/nodes/node-1/fail2ban/unban", `{"jail":"sshd","ip":"1.2.3.4","extra":1}`, admin)
	if rrBadJSON.Code != http.StatusBadRequest || !strings.Contains(rrBadJSON.Header().Get("Content-Type"), "application/problem+json") {
		t.Fatalf("expected 400 problem+json on unknown field, got %d ct=%s", rrBadJSON.Code, rrBadJSON.Header().Get("Content-Type"))
	}

	// 4. Per-Site Security Rules HTTP flow + 404 IDOR + zero secret leakage.
	const rawPW = "NeverLeakThisPass!99"
	rrCreateSite := doReq(mux, "POST", "/api/v1/apps/app-s1/security/rules",
		`{"kind":"basic_auth","path_prefix":"/secret","username":"bob","password":"`+rawPW+`","label":"Protected"}`, z1Owner)
	if rrCreateSite.Code != http.StatusCreated {
		t.Fatalf("POST site rule: expected 201, got %d body=%s", rrCreateSite.Code, rrCreateSite.Body.String())
	}
	assertNoStore(t, rrCreateSite, "POST site rule")
	if strings.Contains(rrCreateSite.Body.String(), rawPW) || strings.Contains(rrCreateSite.Body.String(), "$2y$") {
		t.Fatalf("POST site rule response leaked password or hash: %s", rrCreateSite.Body.String())
	}
	var createdSiteRule security.SiteRule
	if err := json.Unmarshal(rrCreateSite.Body.Bytes(), &createdSiteRule); err != nil {
		t.Fatalf("decode site rule: %v", err)
	}

	// Cross-zone tenant MUST receive 404 Not Found (IDOR protection).
	if rr := doReq(mux, "GET", "/api/v1/apps/app-s1/security/rules", "", z2Owner); rr.Code != http.StatusNotFound {
		t.Fatalf("cross-zone GET site rules: expected 404 IDOR, got %d", rr.Code)
	}
	// Viewer CAN GET (masked only, zero password/hash) and gets 403 on POST/DELETE.
	rrGetSite := doReq(mux, "GET", "/api/v1/apps/app-s1/security/rules", "", s1Viewer)
	if rrGetSite.Code != http.StatusOK {
		t.Fatalf("viewer GET site rules: expected 200, got %d", rrGetSite.Code)
	}
	if strings.Contains(rrGetSite.Body.String(), rawPW) || strings.Contains(rrGetSite.Body.String(), "$2y$") {
		t.Fatalf("GET site rules leaked password or hash: %s", rrGetSite.Body.String())
	}
	if rr := doReq(mux, "DELETE", "/api/v1/apps/app-s1/security/rules/"+createdSiteRule.ID, "", s1Viewer); rr.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE site rule: expected 403, got %d", rr.Code)
	} else {
		assertNoStore(t, rr, "403 DELETE site rule")
	}

	rrDelSite := doReq(mux, "DELETE", "/api/v1/apps/app-s1/security/rules/"+createdSiteRule.ID, "", z1Owner)
	if rrDelSite.Code != http.StatusNoContent {
		t.Fatalf("owner DELETE site rule: expected 204, got %d", rrDelSite.Code)
	}
	assertNoStore(t, rrDelSite, "DELETE site rule")

	// 5. Panel 2FA / TOTP HTTP flow (all strict no-store).
	rrStatus0 := doReq(mux, "GET", "/api/v1/auth/2fa/status", "", z1Owner)
	if rrStatus0.Code != http.StatusOK {
		t.Fatalf("GET 2fa/status: expected 200, got %d", rrStatus0.Code)
	}
	assertNoStore(t, rrStatus0, "GET 2fa/status")
	if !strings.Contains(rrStatus0.Body.String(), `"verified_at":null`) {
		t.Fatalf("expected verified_at:null in disabled status, got %s", rrStatus0.Body.String())
	}

	rrSetup := doReq(mux, "POST", "/api/v1/auth/2fa/setup", "", z1Owner)
	if rrSetup.Code != http.StatusOK {
		t.Fatalf("POST 2fa/setup: expected 200, got %d body=%s", rrSetup.Code, rrSetup.Body.String())
	}
	assertNoStore(t, rrSetup, "POST 2fa/setup")
	var setup security.TOTPSetupResponse
	if err := json.Unmarshal(rrSetup.Body.Bytes(), &setup); err != nil {
		t.Fatalf("decode setup: %v", err)
	}
	if len(setup.RecoveryCodes) != 8 || !strings.Contains(setup.OTPAuthURI, "otpauth://totp/HoistPanel:z1@example.com?") {
		t.Fatalf("unexpected setup payload: %+v", setup)
	}

	// Wrong code (guaranteed outside [-1, 0, +1]) -> 400 with no-store.
	validWindow := map[string]struct{}{}
	for _, off := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		c, _ := security.GenerateTOTP(setup.Secret, fixedNow.Add(off))
		validWindow[c] = struct{}{}
	}
	wrongTOTP := "999999"
	for _, cand := range []string{"999999", "888888", "777777", "666666"} {
		if _, hit := validWindow[cand]; !hit {
			wrongTOTP = cand
			break
		}
	}
	rrBadVerify := doReq(mux, "POST", "/api/v1/auth/2fa/verify", `{"code":"`+wrongTOTP+`"}`, z1Owner)
	if rrBadVerify.Code != http.StatusBadRequest {
		t.Fatalf("bad 2fa/verify: expected 400, got %d", rrBadVerify.Code)
	}
	assertNoStore(t, rrBadVerify, "400 POST 2fa/verify")

	// Valid TOTP code -> 200 enabled.
	totpCode, err := security.GenerateTOTP(setup.Secret, fixedNow)
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	rrVerify := doReq(mux, "POST", "/api/v1/auth/2fa/verify", `{"code":"`+totpCode+`"}`, z1Owner)
	if rrVerify.Code != http.StatusOK {
		t.Fatalf("POST 2fa/verify: expected 200, got %d body=%s", rrVerify.Code, rrVerify.Body.String())
	}
	assertNoStore(t, rrVerify, "POST 2fa/verify")

	// Status must NOT leak secret or recovery codes!
	rrStatus1 := doReq(mux, "GET", "/api/v1/auth/2fa/status", "", z1Owner)
	if rrStatus1.Code != http.StatusOK {
		t.Fatalf("GET 2fa/status enabled: expected 200, got %d", rrStatus1.Code)
	}
	assertNoStore(t, rrStatus1, "GET 2fa/status enabled")
	if strings.Contains(rrStatus1.Body.String(), setup.Secret) || strings.Contains(rrStatus1.Body.String(), setup.RecoveryCodes[0]) {
		t.Fatalf("2fa/status leaked secret or recovery code: %s", rrStatus1.Body.String())
	}
	var st1 security.TOTPStatus
	if err := json.Unmarshal(rrStatus1.Body.Bytes(), &st1); err != nil || !st1.Enabled || st1.VerifiedAt == nil || st1.RecoveryCodesRemaining != 8 {
		t.Fatalf("unexpected enabled 2fa status: %+v err=%v", st1, err)
	}

	// Disable with recovery code -> 200 + audit event.
	rrDisable := doReq(mux, "POST", "/api/v1/auth/2fa/disable", `{"code":"`+setup.RecoveryCodes[2]+`"}`, z1Owner)
	if rrDisable.Code != http.StatusOK {
		t.Fatalf("POST 2fa/disable: expected 200, got %d body=%s", rrDisable.Code, rrDisable.Body.String())
	}
	assertNoStore(t, rrDisable, "POST 2fa/disable")

	foundDisableAudit := false
	for _, evt := range audit.events {
		if evt.Action == "auth.2fa.disabled" && evt.ActorUserID == "z1_owner" {
			foundDisableAudit = true
			break
		}
	}
	if !foundDisableAudit {
		t.Fatalf("expected auth.2fa.disabled audit event, got %+v", audit.events)
	}
}
