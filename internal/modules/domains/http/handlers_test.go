package http_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/domains"
	domainshttp "github.com/hosting-panel/hosting-panel/internal/modules/domains/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

func strPtr(s string) *string { return &s }

type stubAuthorizer struct {
	scopes map[string]domains.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *stubAuthorizer) AllowedScope(_ context.Context, userID string) (domains.ScopeFilter, error) {
	return a.scopes[userID].Clone(), nil
}

func (a *stubAuthorizer) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if !a.scopes[userID].Allows(zoneID, subzoneID) {
		return false, nil
	}
	return a.perms[userID][perm], nil
}

type stubAppLookup struct {
	apps map[string]domains.AppScope
}

func (l *stubAppLookup) GetAppScope(_ context.Context, appID string) (domains.AppScope, error) {
	app, ok := l.apps[appID]
	if !ok {
		return domains.AppScope{}, domains.ErrNotFound
	}
	return app.Clone(), nil
}

type stubAgent struct{}

func (stubAgent) StageAndValidateNginx(_ context.Context, _ string, req *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error) {
	return &agentv1.StageAndValidateNginxResponse{
		StagedPath:       "/staging/" + req.GetAppId() + ".conf",
		ConfigSha256:     "deadbeef",
		Valid:            true,
		ValidationOutput: "nginx: the configuration file test is successful",
	}, nil
}

type stubACME struct{}

func (stubACME) IssueCertificate(_ context.Context, req domains.ACMEIssueRequest) (domains.ACMEIssueResult, error) {
	exp := time.Now().UTC().Add(90 * 24 * time.Hour)
	return domains.ACMEIssueResult{
		Issuer:    "Let's Encrypt",
		Status:    domains.CertStatusActive,
		CertPath:  "/etc/certs/" + req.Domain + "/fullchain.pem",
		KeyPath:   "/etc/certs/" + req.Domain + "/privkey.pem",
		ExpiresAt: &exp,
	}, nil
}

func makeSelfSignedPEM(t *testing.T, domain string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		DNSNames:     []string{domain},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func newHTTPFixture(t *testing.T) *http.ServeMux {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	store := domains.NewMemoryStore()
	cache := domains.NewMemoryCache(30*time.Second, 30*time.Second)
	tx := domains.NewMemoryTxRunner(store, cache)

	svc := domains.NewService(domains.Dependencies{
		Store: store,
		Authorizer: &stubAuthorizer{
			scopes: map[string]domains.ScopeFilter{
				"admin":  {All: true},
				"viewer": {ZoneCascadeIDs: []string{"z1"}},
				"other":  {SubzoneOnly: []domains.SubzoneRef{{ZoneID: "z1", SubzoneID: "s2"}}},
			},
			perms: map[string]map[string]bool{
				"admin":  {domains.PermAppsRead: true, domains.PermAppsWrite: true},
				"viewer": {domains.PermAppsRead: true, domains.PermAppsWrite: false},
				"other":  {domains.PermAppsRead: true, domains.PermAppsWrite: true},
			},
		},
		AppLookup: &stubAppLookup{
			apps: map[string]domains.AppScope{
				"app1": {
					AppID:         "app1",
					Slug:          "app1",
					ZoneID:        "z1",
					SubzoneID:     strPtr("s1"),
					NodeID:        "node1",
					PrimaryDomain: "app1.example.com",
					Domains:       []string{"app1.example.com", "custom.example.com"},
					Port:          12000,
				},
			},
		},
		Agent:     stubAgent{},
		ACME:      stubACME{},
		Cache:     cache,
		TxRunner:  tx,
		Encryptor: enc,
	})

	mux := http.NewServeMux()
	domainshttp.RegisterRoutes(mux, svc)
	return mux
}

func doReq(mux *http.ServeMux, method, target, userID string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		if s, ok := body.(string); ok {
			buf.WriteString(s)
		} else {
			_ = json.NewEncoder(&buf).Encode(body)
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	if userID != "" {
		req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: userID}))
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func assertNoStore(t *testing.T, rec *httptest.ResponseRecorder, label string) {
	t.Helper()
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("%s: expected Cache-Control: no-store, max-age=0, got %q", label, cc)
	}
	if pragma := rec.Header().Get("Pragma"); pragma != "no-cache" {
		t.Fatalf("%s: expected Pragma: no-cache, got %q", label, pragma)
	}
}

func TestDomainsHTTPFullSurfaceNoStoreAndIDOR(t *testing.T) {
	mux := newHTTPFixture(t)

	// 1. Unauthenticated -> 401
	rec := doReq(mux, http.MethodGet, "/api/v1/apps/app1/certificates", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// 2. Out-of-scope tenant -> 404 IDOR across all routes (never 403!)
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/apps/app1/certificates", nil},
		{http.MethodPost, "/api/v1/apps/app1/certificates", map[string]any{"certificate_pem": "x", "private_key_pem": "y"}},
		{http.MethodPost, "/api/v1/apps/app1/certificates/issue-acme", map[string]any{}},
		{http.MethodDelete, "/api/v1/apps/app1/certificates/cert_1", nil},
		{http.MethodGet, "/api/v1/apps/app1/redirects", nil},
		{http.MethodPost, "/api/v1/apps/app1/redirects", map[string]any{"target_url": "https://example.com"}},
		{http.MethodDelete, "/api/v1/apps/app1/redirects/redir_1", nil},
		{http.MethodGet, "/api/v1/apps/app1/nginx", nil},
		{http.MethodPut, "/api/v1/apps/app1/nginx", map[string]any{"brotli_enabled": true}},
		{http.MethodPost, "/api/v1/apps/app1/nginx/validate", map[string]any{"brotli_enabled": true}},
	} {
		r := doReq(mux, tc.method, tc.path, "other", tc.body)
		if r.Code != http.StatusNotFound {
			t.Fatalf("%s %s out-of-scope: expected 404 IDOR, got %d (%s)", tc.method, tc.path, r.Code, r.Body.String())
		}
	}

	// 3. In-scope viewer -> 200 on GET, 403 on write
	if r := doReq(mux, http.MethodGet, "/api/v1/apps/app1/nginx", "viewer", nil); r.Code != http.StatusOK {
		t.Fatalf("viewer GET nginx: expected 200, got %d", r.Code)
	}
	if r := doReq(mux, http.MethodPut, "/api/v1/apps/app1/nginx", "viewer", map[string]any{"brotli_enabled": true}); r.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT nginx: expected 403, got %d", r.Code)
	}
	rValViewer := doReq(mux, http.MethodPost, "/api/v1/apps/app1/nginx/validate", "viewer", map[string]any{})
	if rValViewer.Code != http.StatusForbidden {
		t.Fatalf("viewer POST nginx/validate: expected 403, got %d", rValViewer.Code)
	}
	assertNoStore(t, rValViewer, "POST nginx/validate error")

	// 4. Custom certificate upload (STRICT no-store + zero private key in response)
	certPEM, keyPEM := makeSelfSignedPEM(t, "custom.example.com")
	rUpload := doReq(mux, http.MethodPost, "/api/v1/apps/app1/certificates", "admin", domains.UploadCertificateRequest{
		Domain:         "custom.example.com",
		CertificatePEM: certPEM,
		PrivateKeyPEM:  keyPEM,
	})
	if rUpload.Code != http.StatusCreated {
		t.Fatalf("POST certificates: expected 201, got %d (%s)", rUpload.Code, rUpload.Body.String())
	}
	assertNoStore(t, rUpload, "POST certificates")
	if strings.Contains(rUpload.Body.String(), "PRIVATE KEY") {
		t.Fatalf("POST certificates leaked private key in body: %s", rUpload.Body.String())
	}
	var uploaded domains.Certificate
	if err := json.Unmarshal(rUpload.Body.Bytes(), &uploaded); err != nil {
		t.Fatalf("decode uploaded cert: %v", err)
	}

	// 5. ACME issuance trigger (STRICT no-store)
	rACME := doReq(mux, http.MethodPost, "/api/v1/apps/app1/certificates/issue-acme", "admin", nil)
	if rACME.Code != http.StatusCreated {
		t.Fatalf("POST issue-acme: expected 201, got %d (%s)", rACME.Code, rACME.Body.String())
	}
	assertNoStore(t, rACME, "POST issue-acme")

	// 6. GET certificates (cached, NOT no-store, never leaks private key)
	rListCerts := doReq(mux, http.MethodGet, "/api/v1/apps/app1/certificates", "admin", nil)
	if rListCerts.Code != http.StatusOK {
		t.Fatalf("GET certificates: expected 200, got %d", rListCerts.Code)
	}
	if cc := rListCerts.Header().Get("Cache-Control"); strings.Contains(cc, "no-store") {
		t.Fatalf("cached GET certificates must not emit no-store, got %q", cc)
	}
	if strings.Contains(rListCerts.Body.String(), "PRIVATE KEY") {
		t.Fatalf("GET certificates leaked private key")
	}
	var listedCerts []domains.Certificate
	if err := json.Unmarshal(rListCerts.Body.Bytes(), &listedCerts); err != nil || len(listedCerts) != 2 {
		t.Fatalf("expected 2 certs, got %d (err=%v)", len(listedCerts), err)
	}

	// 7. DELETE certificate -> 204
	if r := doReq(mux, http.MethodDelete, "/api/v1/apps/app1/certificates/"+uploaded.ID, "admin", nil); r.Code != http.StatusNoContent {
		t.Fatalf("DELETE certificate: expected 204, got %d", r.Code)
	}

	// 8. Redirects CRUD + 409 conflict
	rCreateRed := doReq(mux, http.MethodPost, "/api/v1/apps/app1/redirects", "admin", map[string]any{
		"source_host":    "www.example.com",
		"source_path":    "/blog",
		"target_url":     "https://app1.example.com/articles",
		"status_code":    308,
		"preserve_query": true,
	})
	if rCreateRed.Code != http.StatusCreated {
		t.Fatalf("POST redirects: expected 201, got %d (%s)", rCreateRed.Code, rCreateRed.Body.String())
	}
	var createdRed domains.Redirect
	_ = json.Unmarshal(rCreateRed.Body.Bytes(), &createdRed)

	if rDup := doReq(mux, http.MethodPost, "/api/v1/apps/app1/redirects", "admin", map[string]any{
		"source_host": "www.example.com",
		"source_path": "/blog",
		"target_url":  "https://app1.example.com/articles",
		"status_code": 301,
	}); rDup.Code != http.StatusConflict {
		t.Fatalf("duplicate redirect: expected 409, got %d", rDup.Code)
	}

	if rListRed := doReq(mux, http.MethodGet, "/api/v1/apps/app1/redirects", "admin", nil); rListRed.Code != http.StatusOK {
		t.Fatalf("GET redirects: expected 200, got %d", rListRed.Code)
	}
	if rDelRed := doReq(mux, http.MethodDelete, "/api/v1/apps/app1/redirects/"+createdRed.ID, "admin", nil); rDelRed.Code != http.StatusNoContent {
		t.Fatalf("DELETE redirect: expected 204, got %d", rDelRed.Code)
	}

	// 9. Live Nginx validate (STRICT no-store) + PUT nginx + GET nginx
	rVal := doReq(mux, http.MethodPost, "/api/v1/apps/app1/nginx/validate", "admin", map[string]any{
		"brotli_enabled":     true,
		"client_max_body_mb": 128,
	})
	if rVal.Code != http.StatusOK {
		t.Fatalf("POST nginx/validate: expected 200, got %d (%s)", rVal.Code, rVal.Body.String())
	}
	assertNoStore(t, rVal, "POST nginx/validate")
	var valRes domains.NginxValidationResult
	if err := json.Unmarshal(rVal.Body.Bytes(), &valRes); err != nil {
		t.Fatalf("decode validation result: %v", err)
	}
	if !valRes.Valid || !strings.Contains(valRes.DiffPreview, "+    brotli on;") {
		t.Fatalf("unexpected validation result: %+v", valRes)
	}

	rPut := doReq(mux, http.MethodPut, "/api/v1/apps/app1/nginx", "admin", map[string]any{
		"brotli_enabled":     true,
		"client_max_body_mb": 128,
	})
	if rPut.Code != http.StatusOK {
		t.Fatalf("PUT nginx: expected 200, got %d (%s)", rPut.Code, rPut.Body.String())
	}
	rGet := doReq(mux, http.MethodGet, "/api/v1/apps/app1/nginx", "admin", nil)
	if rGet.Code != http.StatusOK {
		t.Fatalf("GET nginx: expected 200, got %d", rGet.Code)
	}
	var gotNginx domains.NginxSettings
	_ = json.Unmarshal(rGet.Body.Bytes(), &gotNginx)
	if !gotNginx.BrotliEnabled || gotNginx.ClientMaxBodyMB != 128 {
		t.Fatalf("unexpected nginx settings after PUT: %+v", gotNginx)
	}

	// 10. Malformed JSON -> 400
	if rBad := doReq(mux, http.MethodPut, "/api/v1/apps/app1/nginx", "admin", "{bad json"); rBad.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON: expected 400, got %d", rBad.Code)
	}
}
