package domains_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/domains"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }
func intPtr(i int) *int       { return &i }

func mustEncryptor(t *testing.T) *crypto.Encryptor {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	return enc
}

func generateTestCertPEM(t *testing.T, dnsNames []string, notBefore, notAfter time.Time, useRSA bool) (certPEM, keyPEM string) {
	t.Helper()

	var (
		priv any
		pub  any
		err  error
	)
	if useRSA {
		k, kerr := rsa.GenerateKey(rand.Reader, 2048)
		if kerr != nil {
			t.Fatalf("rsa.GenerateKey: %v", kerr)
		}
		priv, pub = k, &k.PublicKey
	} else {
		k, kerr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if kerr != nil {
			t.Fatalf("ecdsa.GenerateKey: %v", kerr)
		}
		priv, pub = k, &k.PublicKey
	}

	cn := ""
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Test Corp"},
		},
		Issuer: pkix.Name{
			CommonName: "Test Custom CA",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	var keyBlock []byte
	if useRSA {
		keyDER := x509.MarshalPKCS1PrivateKey(priv.(*rsa.PrivateKey))
		keyBlock = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER})
	} else {
		keyDER, merr := x509.MarshalECPrivateKey(priv.(*ecdsa.PrivateKey))
		if merr != nil {
			t.Fatalf("MarshalECPrivateKey: %v", merr)
		}
		keyBlock = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	}
	return string(certBlock), string(keyBlock)
}

type fakeAuthorizer struct {
	scopes map[string]domains.ScopeFilter
	perms  map[string]map[string]bool // userID -> perm -> allowed
}

func (f *fakeAuthorizer) AllowedScope(_ context.Context, userID string) (domains.ScopeFilter, error) {
	if s, ok := f.scopes[userID]; ok {
		return s.Clone(), nil
	}
	return domains.ScopeFilter{}, nil
}

func (f *fakeAuthorizer) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	scope, ok := f.scopes[userID]
	if !ok || !scope.Allows(zoneID, subzoneID) {
		return false, nil
	}
	if p, ok := f.perms[userID]; ok {
		return p[perm], nil
	}
	return false, nil
}

type fakeAppLookup struct {
	apps map[string]domains.AppScope
}

func (f *fakeAppLookup) GetAppScope(_ context.Context, appID string) (domains.AppScope, error) {
	a, ok := f.apps[appID]
	if !ok {
		return domains.AppScope{}, domains.ErrNotFound
	}
	return a.Clone(), nil
}

type fakeAgent struct {
	mu       sync.Mutex
	lastNode string
	lastReq  *agentv1.StageAndValidateNginxRequest
	resp     *agentv1.StageAndValidateNginxResponse
	err      error
}

func (f *fakeAgent) StageAndValidateNginx(_ context.Context, nodeID string, req *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastNode = nodeID
	f.lastReq = req
	if f.err != nil {
		return nil, f.err
	}
	if f.resp != nil {
		return f.resp, nil
	}
	return &agentv1.StageAndValidateNginxResponse{
		StagedPath:       "/var/lib/hosting-panel/nginx-staging/" + req.GetAppId() + ".conf",
		ConfigSha256:     "abc123",
		Valid:            true,
		ValidationOutput: "nginx: configuration file test is successful",
	}, nil
}

type fakeACME struct {
	mu      sync.Mutex
	lastReq domains.ACMEIssueRequest
	res     domains.ACMEIssueResult
	err     error
}

func (f *fakeACME) IssueCertificate(_ context.Context, req domains.ACMEIssueRequest) (domains.ACMEIssueResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastReq = req
	if f.err != nil {
		return domains.ACMEIssueResult{}, f.err
	}
	return f.res, nil
}

type countingStore struct {
	*domains.MemoryStore
	listCertsCalls     atomic.Int64
	listRedirectsCalls atomic.Int64
	getNginxCalls      atomic.Int64
	loadDelay          time.Duration
}

func (s *countingStore) ListCertificates(ctx context.Context, appID string) ([]domains.CertificateRecord, error) {
	s.listCertsCalls.Add(1)
	if s.loadDelay > 0 {
		time.Sleep(s.loadDelay)
	}
	return s.MemoryStore.ListCertificates(ctx, appID)
}

func (s *countingStore) ListRedirects(ctx context.Context, appID string) ([]domains.Redirect, error) {
	s.listRedirectsCalls.Add(1)
	return s.MemoryStore.ListRedirects(ctx, appID)
}

func (s *countingStore) GetNginxSettings(ctx context.Context, appID string) (domains.NginxSettings, error) {
	s.getNginxCalls.Add(1)
	if s.loadDelay > 0 {
		time.Sleep(s.loadDelay)
	}
	return s.MemoryStore.GetNginxSettings(ctx, appID)
}

func newTestFixture(t *testing.T) (*domains.Service, *countingStore, *domains.MemoryCache, *fakeAgent, *fakeACME, *crypto.Encryptor) {
	t.Helper()

	memStore := domains.NewMemoryStore()
	cStore := &countingStore{MemoryStore: memStore}
	memCache := domains.NewMemoryCache(30*time.Second, 30*time.Second)
	txRunner := domains.NewMemoryTxRunner(memStore, memCache)
	enc := mustEncryptor(t)
	agent := &fakeAgent{}
	acme := &fakeACME{}

	authz := &fakeAuthorizer{
		scopes: map[string]domains.ScopeFilter{
			"admin":        {All: true},
			"zone_cascade": {ZoneCascadeIDs: []string{"zone-1"}},
			"zone_only":    {ZoneOnlyIDs: []string{"zone-1"}},
			"subzone_a":    {SubzoneOnly: []domains.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-a"}}},
			"subzone_b":    {SubzoneOnly: []domains.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-b"}}},
			"viewer":       {ZoneCascadeIDs: []string{"zone-1"}},
		},
		perms: map[string]map[string]bool{
			"admin":        {domains.PermAppsRead: true, domains.PermAppsWrite: true},
			"zone_cascade": {domains.PermAppsRead: true, domains.PermAppsWrite: true},
			"zone_only":    {domains.PermAppsRead: true, domains.PermAppsWrite: true},
			"subzone_a":    {domains.PermAppsRead: true, domains.PermAppsWrite: true},
			"subzone_b":    {domains.PermAppsRead: true, domains.PermAppsWrite: true},
			"viewer":       {domains.PermAppsRead: true, domains.PermAppsWrite: false},
		},
	}

	appLookup := &fakeAppLookup{
		apps: map[string]domains.AppScope{
			"app_zone": {
				AppID:         "app_zone",
				Slug:          "zone-app",
				ZoneID:        "zone-1",
				NodeID:        "node-1",
				PrimaryDomain: "app.acme.com",
				Domains:       []string{"app.acme.com", "www.acme.com", "*.acme.com"},
				Port:          12000,
			},
			"app_sub_a": {
				AppID:         "app_sub_a",
				Slug:          "sub-a-app",
				ZoneID:        "zone-1",
				SubzoneID:     strPtr("sub-a"),
				NodeID:        "node-1",
				PrimaryDomain: "a.acme.com",
				Domains:       []string{"a.acme.com"},
				Port:          12001,
			},
			"app_sub_b": {
				AppID:         "app_sub_b",
				Slug:          "sub-b-app",
				ZoneID:        "zone-1",
				SubzoneID:     strPtr("sub-b"),
				NodeID:        "node-2",
				PrimaryDomain: "b.acme.com",
				Domains:       []string{"b.acme.com"},
				Port:          12002,
			},
		},
	}

	svc := domains.NewService(domains.Dependencies{
		Store:      cStore,
		Authorizer: authz,
		AppLookup:  appLookup,
		Agent:      agent,
		ACME:       acme,
		Cache:      memCache,
		TxRunner:   txRunner,
		Encryptor:  enc,
	})
	return svc, cStore, memCache, agent, acme, enc
}

func TestCustomCertificateValidationEncryptionAndZeroKeyLeak(t *testing.T) {
	svc, store, _, _, _, enc := newTestFixture(t)
	ctx := context.Background()

	now := time.Now().UTC()
	certPEM, keyPEM := generateTestCertPEM(t, []string{"app.acme.com", "www.acme.com"}, now.Add(-time.Hour), now.Add(90*24*time.Hour), false)

	// 1. Valid ECDSA upload succeeds and encrypts private key at rest.
	cert, err := svc.UploadCustomCertificate(ctx, "admin", "app_zone", domains.UploadCertificateRequest{
		Domain:         "app.acme.com",
		CertificatePEM: certPEM,
		PrivateKeyPEM:  keyPEM,
		HSTSEnabled:    boolPtr(true),
	})
	if err != nil {
		t.Fatalf("UploadCustomCertificate: %v", err)
	}
	if !cert.IsCustom || cert.AutoRenew || !cert.HasPrivateKey || cert.Status != domains.CertStatusActive || !cert.HSTSEnabled {
		t.Fatalf("unexpected uploaded certificate metadata: %+v", cert)
	}

	// Verify serialized JSON NEVER leaks private key or encrypted key material.
	rawJSON, err := json.Marshal(cert)
	if err != nil {
		t.Fatalf("marshal cert: %v", err)
	}
	if strings.Contains(string(rawJSON), "PRIVATE KEY") || strings.Contains(string(rawJSON), "private_key_pem") {
		t.Fatalf("certificate JSON leaked private key material: %s", string(rawJSON))
	}

	// Verify stored record holds AES-256-GCM ciphertext decrypting back to keyPEM.
	storedRec, err := store.GetCertificate(ctx, "app_zone", cert.ID)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if len(storedRec.EncryptedPrivateKey) == 0 {
		t.Fatal("expected non-empty EncryptedPrivateKey")
	}
	if strings.Contains(string(storedRec.EncryptedPrivateKey), "PRIVATE KEY") {
		t.Fatal("stored private key appears to be plaintext instead of AES-256-GCM ciphertext")
	}
	decrypted, err := enc.Decrypt(storedRec.EncryptedPrivateKey)
	if err != nil {
		t.Fatalf("decrypt stored private key: %v", err)
	}
	if strings.TrimSpace(string(decrypted)) != strings.TrimSpace(keyPEM) {
		t.Fatal("decrypted private key did not match uploaded keyPEM")
	}

	// 2. Wildcard + RSA keypair upload with derived domain.
	wcCertPEM, wcKeyPEM := generateTestCertPEM(t, []string{"*.acme.com"}, now.Add(-time.Hour), now.Add(60*24*time.Hour), true)
	wcCert, err := svc.UploadCustomCertificate(ctx, "admin", "app_zone", domains.UploadCertificateRequest{
		Domain:         "*.acme.com",
		CertificatePEM: wcCertPEM,
		PrivateKeyPEM:  wcKeyPEM,
	})
	if err != nil {
		t.Fatalf("UploadCustomCertificate wildcard RSA: %v", err)
	}
	if wcCert.Domain != "*.acme.com" {
		t.Fatalf("expected domain *.acme.com, got %q", wcCert.Domain)
	}

	// 3. Reject mismatched private key.
	_, otherKeyPEM := generateTestCertPEM(t, []string{"app.acme.com"}, now.Add(-time.Hour), now.Add(90*24*time.Hour), false)
	if _, err := svc.UploadCustomCertificate(ctx, "admin", "app_zone", domains.UploadCertificateRequest{
		Domain:         "app.acme.com",
		CertificatePEM: certPEM,
		PrivateKeyPEM:  otherKeyPEM,
	}); !errors.Is(err, domains.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for mismatched keypair, got %v", err)
	}

	// 4. Reject expired certificate.
	expCertPEM, expKeyPEM := generateTestCertPEM(t, []string{"app.acme.com"}, now.Add(-48*time.Hour), now.Add(-time.Hour), false)
	if _, err := svc.UploadCustomCertificate(ctx, "admin", "app_zone", domains.UploadCertificateRequest{
		Domain:         "app.acme.com",
		CertificatePEM: expCertPEM,
		PrivateKeyPEM:  expKeyPEM,
	}); !errors.Is(err, domains.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for expired cert, got %v", err)
	}

	// 5. Reject domain mismatch.
	if _, err := svc.UploadCustomCertificate(ctx, "admin", "app_zone", domains.UploadCertificateRequest{
		Domain:         "other.acme.com",
		CertificatePEM: certPEM,
		PrivateKeyPEM:  keyPEM,
	}); !errors.Is(err, domains.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for domain mismatch, got %v", err)
	}

	// 6. Reject malformed PEM.
	if _, err := svc.UploadCustomCertificate(ctx, "admin", "app_zone", domains.UploadCertificateRequest{
		Domain:         "app.acme.com",
		CertificatePEM: "not a pem",
		PrivateKeyPEM:  keyPEM,
	}); !errors.Is(err, domains.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for malformed PEM, got %v", err)
	}
}

func TestACMEIssuanceLifecycle(t *testing.T) {
	svc, _, _, _, acme, _ := newTestFixture(t)
	ctx := context.Background()

	exp := time.Now().UTC().Add(90 * 24 * time.Hour).Truncate(time.Second)
	acme.res = domains.ACMEIssueResult{
		Issuer:    "Let's Encrypt",
		Status:    domains.CertStatusActive,
		CertPath:  "/etc/hosting-panel/certs/app_zone/app.acme.com/fullchain.pem",
		KeyPath:   "/etc/hosting-panel/certs/app_zone/app.acme.com/privkey.pem",
		ExpiresAt: &exp,
	}

	// Default domain resolves to app's PrimaryDomain and defaults to http-01.
	cert, err := svc.IssueACMECertificate(ctx, "admin", "app_zone", domains.IssueACMERequest{})
	if err != nil {
		t.Fatalf("IssueACMECertificate: %v", err)
	}
	if cert.Domain != "app.acme.com" || cert.Status != domains.CertStatusActive || !cert.AutoRenew || cert.IsCustom {
		t.Fatalf("unexpected ACME cert: %+v", cert)
	}
	if acme.lastReq.ChallengeType != "http-01" || acme.lastReq.NodeID != "node-1" {
		t.Fatalf("unexpected ACME request: %+v", acme.lastReq)
	}

	// Wildcard domain requires dns-01; rejects explicit http-01.
	if _, err := svc.IssueACMECertificate(ctx, "admin", "app_zone", domains.IssueACMERequest{
		Domain:        "*.acme.com",
		ChallengeType: "http-01",
	}); !errors.Is(err, domains.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for wildcard with http-01, got %v", err)
	}
	wcCert, err := svc.IssueACMECertificate(ctx, "admin", "app_zone", domains.IssueACMERequest{
		Domain: "*.acme.com",
	})
	if err != nil {
		t.Fatalf("IssueACMECertificate wildcard default dns-01: %v", err)
	}
	if wcCert.Domain != "*.acme.com" || acme.lastReq.ChallengeType != "dns-01" {
		t.Fatalf("expected wildcard dns-01, got cert=%+v req=%+v", wcCert, acme.lastReq)
	}

	// Unbound domain rejected.
	if _, err := svc.IssueACMECertificate(ctx, "admin", "app_zone", domains.IssueACMERequest{
		Domain: "not-owned.evil.com",
	}); !errors.Is(err, domains.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unbound domain, got %v", err)
	}

	// ACME failure records failed status and returns ErrUnavailable.
	acme.err = errors.New("dns-01 TXT verification timeout")
	failedCert, err := svc.IssueACMECertificate(ctx, "admin", "app_zone", domains.IssueACMERequest{
		Domain: "www.acme.com",
	})
	if !errors.Is(err, domains.ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable on ACME error, got %v", err)
	}
	if failedCert.Status != domains.CertStatusFailed || !strings.Contains(failedCert.LastError, "TXT verification timeout") {
		t.Fatalf("expected failed cert with last_error, got %+v", failedCert)
	}
}

func TestRedirectsValidationConflictAndDeletion(t *testing.T) {
	svc, _, _, _, _, _ := newTestFixture(t)
	ctx := context.Background()

	for _, code := range []int{301, 302, 307, 308} {
		red, err := svc.CreateRedirect(ctx, "admin", "app_zone", domains.CreateRedirectRequest{
			SourceHost:    "www.acme.com",
			SourcePath:    "/old-" + string(rune('a'+code%10)),
			TargetURL:     "https://app.acme.com/new",
			StatusCode:    code,
			PreserveQuery: boolPtr(code%2 == 0),
		})
		if err != nil {
			t.Fatalf("CreateRedirect %d: %v", code, err)
		}
		if red.StatusCode != code || red.PreserveQuery != (code%2 == 0) {
			t.Fatalf("unexpected redirect: %+v", red)
		}
	}

	// Duplicate (app_id, source_host, source_path) returns ErrConflict.
	if _, err := svc.CreateRedirect(ctx, "admin", "app_zone", domains.CreateRedirectRequest{
		SourceHost: "www.acme.com",
		SourcePath: "/old-b",
		TargetURL:  "https://app.acme.com/dup",
		StatusCode: 301,
	}); !errors.Is(err, domains.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate redirect, got %v", err)
	}

	// Invalid status codes & unsafe target URLs rejected fail-closed.
	badCases := []domains.CreateRedirectRequest{
		{SourcePath: "/a", TargetURL: "https://app.acme.com", StatusCode: 200},
		{SourcePath: "/a", TargetURL: "https://app.acme.com", StatusCode: 303},
		{SourcePath: "/a", TargetURL: "javascript:alert(1)", StatusCode: 301},
		{SourcePath: "/a; inject", TargetURL: "https://app.acme.com", StatusCode: 301},
		{SourcePath: "/../etc", TargetURL: "https://app.acme.com", StatusCode: 301},
		{SourcePath: "/a", TargetURL: "https://app.acme.com/x\r\nSet-Cookie: a=b", StatusCode: 301},
	}
	for i, tc := range badCases {
		if _, err := svc.CreateRedirect(ctx, "admin", "app_zone", tc); !errors.Is(err, domains.ErrInvalidInput) {
			t.Fatalf("case %d: expected ErrInvalidInput, got %v", i, err)
		}
	}
}

func TestNginxSettingsValidationAndLiveStageValidateDiff(t *testing.T) {
	svc, _, _, agent, _, _ := newTestFixture(t)
	ctx := context.Background()

	// Default settings when uncustomized.
	def, err := svc.GetNginxSettings(ctx, "admin", "app_zone")
	if err != nil {
		t.Fatalf("GetNginxSettings default: %v", err)
	}
	if !def.HTTP2Enabled || def.HTTP3Enabled || !def.GzipEnabled || def.ClientMaxBodyMB != 64 || def.CacheTTLSeconds != 60 {
		t.Fatalf("unexpected default nginx settings: %+v", def)
	}

	// Live validation delegates to node-agent StageAndValidateNginx and produces diff preview without saving!
	valRes, err := svc.ValidateNginxSettings(ctx, "admin", "app_zone", domains.UpdateNginxSettingsRequest{
		BrotliEnabled:       boolPtr(true),
		FastCGICacheEnabled: boolPtr(true),
		CacheTTLSeconds:     intPtr(180),
		RateLimitRPS:        intPtr(50),
		ClientMaxBodyMB:     intPtr(128),
		CustomDirectives:    strPtr(`add_header X-Frame-Options "SAMEORIGIN" always;`),
	})
	if err != nil {
		t.Fatalf("ValidateNginxSettings: %v", err)
	}
	if !valRes.Valid || !strings.Contains(valRes.ValidationOutput, "successful") {
		t.Fatalf("expected valid nginx -t output, got %+v", valRes)
	}
	if !strings.Contains(valRes.DiffPreview, "+    brotli on;") || !strings.Contains(valRes.DiffPreview, "+    client_max_body_size 128m;") {
		t.Fatalf("expected unified diff preview to show changes, got:\n%s", valRes.DiffPreview)
	}
	if agent.lastNode != "node-1" || agent.lastReq.GetClientMaxBodySizeMb() != 128 || agent.lastReq.GetRateLimitRps() != 50 {
		t.Fatalf("unexpected StageAndValidateNginx RPC args: node=%q req=%+v", agent.lastNode, agent.lastReq)
	}

	// Verify ValidateNginxSettings did NOT mutate persisted settings.
	afterValidate, err := svc.GetNginxSettings(ctx, "admin", "app_zone")
	if err != nil {
		t.Fatalf("GetNginxSettings after validate: %v", err)
	}
	if afterValidate.ClientMaxBodyMB != 64 || afterValidate.BrotliEnabled {
		t.Fatalf("validate must not persist changes, got %+v", afterValidate)
	}

	// Simulate nginx -t syntax error returned by node-agent.
	agent.resp = &agentv1.StageAndValidateNginxResponse{
		Valid:            false,
		ValidationOutput: "nginx: [emerg] unknown directive \"bogus_directive\" in /staging/app_zone.conf:12",
	}
	badRes, err := svc.ValidateNginxSettings(ctx, "admin", "app_zone", domains.UpdateNginxSettingsRequest{
		CustomDirectives: strPtr("bogus_directive on;"),
	})
	if err != nil {
		t.Fatalf("ValidateNginxSettings syntax error should return structured result, got err: %v", err)
	}
	if badRes.Valid || !strings.Contains(badRes.ValidationOutput, "unknown directive") {
		t.Fatalf("expected exact nginx -t failure output, got %+v", badRes)
	}

	// Dangerous custom_directives rejected BEFORE reaching node-agent.
	dangerous := []string{
		"include /etc/shadow;",
		"} server { listen 80;",
		"lua_code_cache off;",
		"ssl_certificate_key /etc/ssl/private/key.pem;",
		"proxy_pass http://169.254.169.254;",
		"add_header X-Bad \"a\x00b\";",
		`add_header X-Color "#fff"; include /etc/passwd;`,
		`location /x { include /etc/passwd; }`,
		"# {\n}\n",
		`add_header X-Test "{"; } map $uri $x { default 1; }`,
		`add_header X-Test "{"; }`,
		`add_header X-Test "unclosed quote;`,
		`add_header X-Test 'unclosed single\'`,
	}
	for _, d := range dangerous {
		if _, err := svc.UpdateNginxSettings(ctx, "admin", "app_zone", domains.UpdateNginxSettingsRequest{
			CustomDirectives: strPtr(d),
		}); !errors.Is(err, domains.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for dangerous directive %q, got %v", d, err)
		}
	}

	// Safe comment containing '{' and quoted value containing '{' / '#' remain allowed.
	if _, err := svc.UpdateNginxSettings(ctx, "admin", "app_zone", domains.UpdateNginxSettingsRequest{
		CustomDirectives: strPtr("# note with { brace in comment\nadd_header X-Safe \"{ok}#1\" always;\n"),
	}); err != nil {
		t.Fatalf("expected safe quoted/commented directive to pass validation, got %v", err)
	}

	// Invalid numeric bounds rejected.
	if _, err := svc.UpdateNginxSettings(ctx, "admin", "app_zone", domains.UpdateNginxSettingsRequest{
		ClientMaxBodyMB: intPtr(0),
	}); !errors.Is(err, domains.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for client_max_body_mb=0, got %v", err)
	}
	if _, err := svc.UpdateNginxSettings(ctx, "admin", "app_zone", domains.UpdateNginxSettingsRequest{
		RateLimitRPS: intPtr(-5),
	}); !errors.Is(err, domains.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for rate_limit_rps=-5, got %v", err)
	}
}

func TestRBACFourScopeFailClosedIDOR(t *testing.T) {
	svc, _, _, _, _, _ := newTestFixture(t)
	ctx := context.Background()

	// zone_only can read app_zone (direct zone) but gets 404 ErrNotFound on app_sub_a (child subzone).
	if _, err := svc.ListCertificates(ctx, "zone_only", "app_zone"); err != nil {
		t.Fatalf("zone_only should read direct zone app: %v", err)
	}
	if _, err := svc.ListCertificates(ctx, "zone_only", "app_sub_a"); !errors.Is(err, domains.ErrNotFound) {
		t.Fatalf("zone_only must get ErrNotFound (404 IDOR) on child subzone app, got %v", err)
	}
	if _, err := svc.GetNginxSettings(ctx, "zone_only", "app_sub_a"); !errors.Is(err, domains.ErrNotFound) {
		t.Fatalf("zone_only must get ErrNotFound on child subzone nginx settings, got %v", err)
	}

	// subzone_a can access app_sub_a, gets 404 ErrNotFound on app_sub_b (sibling) and app_zone (parent).
	if _, err := svc.ListRedirects(ctx, "subzone_a", "app_sub_a"); err != nil {
		t.Fatalf("subzone_a should read own subzone app: %v", err)
	}
	if _, err := svc.ListRedirects(ctx, "subzone_a", "app_sub_b"); !errors.Is(err, domains.ErrNotFound) {
		t.Fatalf("subzone_a must get ErrNotFound on sibling subzone, got %v", err)
	}
	if _, err := svc.ListRedirects(ctx, "subzone_a", "app_zone"); !errors.Is(err, domains.ErrNotFound) {
		t.Fatalf("subzone_a must get ErrNotFound on direct parent zone app, got %v", err)
	}

	// zone_cascade can access both app_zone and child subzone apps.
	if _, err := svc.ListCertificates(ctx, "zone_cascade", "app_zone"); err != nil {
		t.Fatalf("zone_cascade should read app_zone: %v", err)
	}
	if _, err := svc.ListCertificates(ctx, "zone_cascade", "app_sub_a"); err != nil {
		t.Fatalf("zone_cascade should read app_sub_a: %v", err)
	}

	// viewer can read in-scope, gets ErrForbidden (403) on ALL mutating/validation endpoints.
	if _, err := svc.GetNginxSettings(ctx, "viewer", "app_zone"); err != nil {
		t.Fatalf("viewer should read nginx settings: %v", err)
	}
	if _, err := svc.CreateRedirect(ctx, "viewer", "app_zone", domains.CreateRedirectRequest{
		SourcePath: "/v", TargetURL: "https://app.acme.com/v", StatusCode: 301,
	}); !errors.Is(err, domains.ErrForbidden) {
		t.Fatalf("viewer must get ErrForbidden on CreateRedirect, got %v", err)
	}
	if _, err := svc.UpdateNginxSettings(ctx, "viewer", "app_zone", domains.UpdateNginxSettingsRequest{
		BrotliEnabled: boolPtr(true),
	}); !errors.Is(err, domains.ErrForbidden) {
		t.Fatalf("viewer must get ErrForbidden on UpdateNginxSettings, got %v", err)
	}
	if _, err := svc.ValidateNginxSettings(ctx, "viewer", "app_zone", domains.UpdateNginxSettingsRequest{}); !errors.Is(err, domains.ErrForbidden) {
		t.Fatalf("viewer must get ErrForbidden on ValidateNginxSettings, got %v", err)
	}
	if _, err := svc.IssueACMECertificate(ctx, "viewer", "app_zone", domains.IssueACMERequest{}); !errors.Is(err, domains.ErrForbidden) {
		t.Fatalf("viewer must get ErrForbidden on IssueACMECertificate, got %v", err)
	}
}

func TestCacheHitZeroRepeatCallsImmutabilitySingleFlightAndPostCommitEviction(t *testing.T) {
	svc, store, _, _, _, _ := newTestFixture(t)
	ctx := context.Background()

	// Seed one redirect so SiteSnapshot has data.
	red, err := svc.CreateRedirect(ctx, "admin", "app_zone", domains.CreateRedirectRequest{
		SourcePath: "/legacy",
		TargetURL:  "https://app.acme.com/v2",
		StatusCode: 301,
	})
	if err != nil {
		t.Fatalf("CreateRedirect: %v", err)
	}

	// Reset counters and test single-flight coalescing across 12 concurrent readers.
	store.listCertsCalls.Store(0)
	store.listRedirectsCalls.Store(0)
	store.loadDelay = 15 * time.Millisecond

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reds, rerr := svc.ListRedirects(ctx, "admin", "app_zone")
			if rerr != nil || len(reds) != 1 {
				t.Errorf("concurrent ListRedirects failed: len=%d err=%v", len(reds), rerr)
			}
		}()
	}
	wg.Wait()
	store.loadDelay = 0

	if got := store.listCertsCalls.Load(); got != 1 {
		t.Fatalf("expected single-flight to coalesce 12 concurrent reads into 1 store load, got %d", got)
	}

	// Repeat reads of BOTH certificates and redirects must incur 0 additional store calls.
	for i := 0; i < 5; i++ {
		certs, err := svc.ListCertificates(ctx, "admin", "app_zone")
		if err != nil {
			t.Fatalf("ListCertificates cached: %v", err)
		}
		reds, err := svc.ListRedirects(ctx, "admin", "app_zone")
		if err != nil {
			t.Fatalf("ListRedirects cached: %v", err)
		}
		// Mutate returned slice to confirm zero-copy immutability isolation!
		if len(reds) > 0 {
			reds[0].TargetURL = "https://mutated.invalid"
		}
		_ = certs
	}
	if got := store.listCertsCalls.Load(); got != 1 {
		t.Fatalf("expected 0 repeat store calls on domains:site:v1 cache hit, got total=%d", got)
	}
	// Verify cached redirect was not mutated.
	redsCheck, err := svc.ListRedirects(ctx, "admin", "app_zone")
	if err != nil || len(redsCheck) != 1 || redsCheck[0].TargetURL != "https://app.acme.com/v2" {
		t.Fatalf("cached snapshot was mutated or corrupted: %+v err=%v", redsCheck, err)
	}

	// Post-commit eviction on DeleteRedirect forces fresh load.
	if err := svc.DeleteRedirect(ctx, "admin", "app_zone", red.ID); err != nil {
		t.Fatalf("DeleteRedirect: %v", err)
	}
	redsAfterDelete, err := svc.ListRedirects(ctx, "admin", "app_zone")
	if err != nil || len(redsAfterDelete) != 0 {
		t.Fatalf("expected 0 redirects after post-commit eviction, got %+v err=%v", redsAfterDelete, err)
	}
	if got := store.listCertsCalls.Load(); got != 2 {
		t.Fatalf("expected 2nd store load after post-commit eviction, got %d", got)
	}

	// Nginx settings cache: negative-cached default (0 repeat DB calls) + post-commit eviction on PUT.
	store.getNginxCalls.Store(0)
	for i := 0; i < 4; i++ {
		cfg, err := svc.GetNginxSettings(ctx, "admin", "app_zone")
		if err != nil || cfg.ClientMaxBodyMB != 64 {
			t.Fatalf("GetNginxSettings cached default failed: %+v err=%v", cfg, err)
		}
	}
	if got := store.getNginxCalls.Load(); got != 1 {
		t.Fatalf("expected 1 store call for negative-cached default nginx settings, got %d", got)
	}

	if _, err := svc.UpdateNginxSettings(ctx, "admin", "app_zone", domains.UpdateNginxSettingsRequest{
		ClientMaxBodyMB: intPtr(256),
		HTTP3Enabled:    boolPtr(true),
	}); err != nil {
		t.Fatalf("UpdateNginxSettings: %v", err)
	}
	// UpdateNginxSettings called store.GetNginxSettings once before upsert (total=2).
	// Next cached read must load updated value (total=3), then stay at 3 on repeat reads!
	beforeReads := store.getNginxCalls.Load()
	for i := 0; i < 4; i++ {
		cfg, err := svc.GetNginxSettings(ctx, "admin", "app_zone")
		if err != nil || cfg.ClientMaxBodyMB != 256 || !cfg.HTTP3Enabled {
			t.Fatalf("GetNginxSettings updated failed: %+v err=%v", cfg, err)
		}
	}
	if got := store.getNginxCalls.Load(); got != beforeReads+1 {
		t.Fatalf("expected exactly 1 reload after UpdateNginxSettings eviction, got delta=%d", got-beforeReads)
	}
}
