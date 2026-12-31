package fullstack_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/backups"
	"github.com/hosting-panel/hosting-panel/internal/modules/cron"
	"github.com/hosting-panel/hosting-panel/internal/modules/databases"
	"github.com/hosting-panel/hosting-panel/internal/modules/domains"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/security"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	panelcrypto "github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

func boolPtr(b bool) *bool { return &b }

func intPtr(i int) *int { return &i }

func generateSelfSignedECDSAPEM(t *testing.T, domain string) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(%s): %v", domain, err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("serial rand: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		DNSNames:     []string{domain},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate(%s): %v", domain, err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey(%s): %v", domain, err)
	}
	certBuf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBuf := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certBuf), string(keyBuf)
}

// computeTOTPCode implements RFC 6238 (HMAC-SHA1, 30s period, 6 digits) using pure Go stdlib.
func computeTOTPCode(t *testing.T, secretBase32 string, at time.Time) string {
	t.Helper()
	cleaned := strings.ToUpper(strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(secretBase32), " ", ""), "="))
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	if err != nil {
		t.Fatalf("decode base32 TOTP secret: %v", err)
	}
	counter := uint64(at.Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1_000_000)
}

func waitCacheKeyExists(t *testing.T, h *fullStackHarness, key string, timeout time.Duration) {
	t.Helper()
	waitUntil(t, timeout, "valkey cache key "+key+" exists", func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		n, err := h.cacheClient.Exists(ctx, key).Result()
		return err == nil && n > 0
	})
}

func assertCacheKeyAbsent(t *testing.T, h *fullStackHarness, key string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	n, err := h.cacheClient.Exists(ctx, key).Result()
	if err != nil {
		t.Fatalf("EXISTS %s: %v", key, err)
	}
	if n != 0 {
		t.Fatalf("expected cache key %q to be evicted from Valkey, but it still exists", key)
	}
}

func proveZeroScanAndCrossReplicaEviction(
	t *testing.T,
	h *fullStackHarness,
	table string,
	cacheKey string,
	readPath string,
	readCheck func(body []byte) bool,
	mutateFn func(),
	mutatedCheck func(body []byte) bool,
) {
	t.Helper()

	// 1. Perform cold reads on Replica A and Replica B to populate L1/L2 caches.
	for _, r := range []struct {
		name string
		url  string
	}{
		{"replicaA", h.replicaAURL},
		{"replicaB", h.replicaBURL},
	} {
		st, _, body := doJSON(t, r.url, h.adminSess, http.MethodGet, readPath, nil)
		if st != http.StatusOK {
			t.Fatalf("cold read %s %s failed: status=%d body=%s", r.name, readPath, st, string(body))
		}
		if !readCheck(body) {
			t.Fatalf("cold read %s %s failed predicate: body=%s", r.name, readPath, string(body))
		}
	}

	// 2. Verify cache key exists in Valkey. Because PG 18.7 buffers per-backend table scan
	//    stats until the backend runs a query >= 1s after its prior report (idle connections
	//    do not flush immediately), sleep 1.2s and issue one auth-backed warm read on each
	//    replica so both persistent PG pools flush all prior cold-phase scans before baseline.
	waitCacheKeyExists(t, h, cacheKey, 3*time.Second)
	time.Sleep(1200 * time.Millisecond)
	for _, r := range []struct{ name, url string }{{"replicaA", h.replicaAURL}, {"replicaB", h.replicaBURL}} {
		st, _, body := doJSON(t, r.url, h.adminSess, http.MethodGet, readPath, nil)
		if st != http.StatusOK || !readCheck(body) {
			t.Fatalf("flush read %s %s failed: status=%d body=%s", r.name, readPath, st, string(body))
		}
	}

	before := h.queryCountForTable(t, table)

	// 3. Issue 5x warm repeat reads on Replica A and 5x on Replica B.
	for i := 0; i < 5; i++ {
		for _, r := range []struct {
			name string
			url  string
		}{
			{"replicaA", h.replicaAURL},
			{"replicaB", h.replicaBURL},
		} {
			st, _, body := doJSON(t, r.url, h.adminSess, http.MethodGet, readPath, nil)
			if st != http.StatusOK {
				t.Fatalf("warm read[%d] %s %s failed: status=%d body=%s", i, r.name, readPath, st, string(body))
			}
			if !readCheck(body) {
				t.Fatalf("warm read[%d] %s %s failed predicate: body=%s", i, r.name, readPath, string(body))
			}
		}
	}

	// 4. Force both replicas' persistent PG connections to flush any stats accumulated in step 3
	//    by waiting >= 1.2s and issuing one trailing warm read on each replica, then assert 0 scans.
	time.Sleep(1200 * time.Millisecond)
	for _, r := range []struct{ name, url string }{{"replicaA", h.replicaAURL}, {"replicaB", h.replicaBURL}} {
		st, _, body := doJSON(t, r.url, h.adminSess, http.MethodGet, readPath, nil)
		if st != http.StatusOK || !readCheck(body) {
			t.Fatalf("trailing flush read %s %s failed: status=%d body=%s", r.name, readPath, st, string(body))
		}
	}
	after := h.queryCountForTable(t, table)
	if after != before {
		t.Fatalf("expected 0 SQL table scans on %q for warm cached reads of %s (%s), got before=%d after=%d (delta=%d)",
			table, readPath, cacheKey, before, after, after-before)
	}

	// 5. Mutate via Replica A and assert Replica B serves updated value immediately after
	//    post-commit Valkey Pub/Sub L1 eviction.
	mutateFn()
	waitUntil(t, 5*time.Second, "replicaB serves updated "+readPath+" after post-commit Pub/Sub eviction", func() bool {
		st, _, body := doJSON(t, h.replicaBURL, h.adminSess, http.MethodGet, readPath, nil)
		return st == http.StatusOK && mutatedCheck(body)
	})
}

func TestIntegration_Domains_TLS_Redirects_And_NginxStudio(t *testing.T) {
	h := startFullStackHarness(t)

	zone := mustCreateZone(t, h, "zone-dom", "Zone Domains", []string{"*.zone-dom.test"})
	sub1 := mustCreateSubzone(t, h, zone.ID, "sub-dom1", "Subzone Domains 1", []string{"*.d1.zone-dom.test"})
	sub2 := mustCreateSubzone(t, h, zone.ID, "sub-dom2", "Subzone Domains 2", []string{"*.d2.zone-dom.test"})
	app := mustCreateApp(t, h, zone.ID, sub1.ID, "app-dom", "Domains App", "site.d1.zone-dom.test")

	otherSess := h.createScopedUser(t, "other-dom@zone-dom.test", "OtherDomPass!2026", tenancy.CreateRoleBindingRequest{
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(zone.ID),
		SubzoneID: strPtr(sub2.ID),
		Role:      tenancy.RoleOwner,
	})

	base := "/api/v1/apps/" + app.ID

	// 1. Upload valid self-signed ECDSA PEM cert + key (201, no-store, private key omitted).
	certPEM, keyPEM := generateSelfSignedECDSAPEM(t, app.PrimaryDomain)
	st, hdr, body := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, base+"/certificates", domains.UploadCertificateRequest{
		Domain:         app.PrimaryDomain,
		CertificatePEM: certPEM,
		PrivateKeyPEM:  keyPEM,
		ForceHTTPS:     boolPtr(true),
		HSTSEnabled:    boolPtr(true),
	})
	if st != http.StatusCreated {
		t.Fatalf("POST certificates status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST certificates")
	if strings.Contains(string(body), "PRIVATE KEY") || strings.Contains(string(body), "private_key_pem") {
		t.Fatalf("POST certificates leaked private key material: %s", string(body))
	}
	var uploadedCert domains.Certificate
	if err := json.Unmarshal(body, &uploadedCert); err != nil {
		t.Fatalf("decode uploaded cert: %v body=%s", err, string(body))
	}
	if uploadedCert.ID == "" || !uploadedCert.IsCustom || !uploadedCert.HasPrivateKey || uploadedCert.Domain != app.PrimaryDomain {
		t.Fatalf("unexpected uploaded cert metadata: %+v", uploadedCert)
	}

	// GET .../certificates on Replica A & Replica B omits private key material.
	for _, r := range []struct{ name, url string }{{"replicaA", h.replicaAURL}, {"replicaB", h.replicaBURL}} {
		st, _, b := doJSON(t, r.url, h.adminSess, http.MethodGet, base+"/certificates", nil)
		if st != http.StatusOK {
			t.Fatalf("%s GET certificates status=%d body=%s", r.name, st, string(b))
		}
		if strings.Contains(string(b), "PRIVATE KEY") || strings.Contains(string(b), "private_key_pem") {
			t.Fatalf("%s GET certificates leaked private key material: %s", r.name, string(b))
		}
		var certs []domains.Certificate
		if err := json.Unmarshal(b, &certs); err != nil {
			t.Fatalf("%s decode certs: %v body=%s", r.name, err, string(b))
		}
		if len(certs) != 1 || certs[0].ID != uploadedCert.ID || !certs[0].HasPrivateKey {
			t.Fatalf("%s unexpected certs list: %+v", r.name, certs)
		}
	}

	// Upload mismatched cert/key pair -> 400 + no-store.
	_, otherKeyPEM := generateSelfSignedECDSAPEM(t, app.PrimaryDomain)
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, base+"/certificates", domains.UploadCertificateRequest{
		Domain:         app.PrimaryDomain,
		CertificatePEM: certPEM,
		PrivateKeyPEM:  otherKeyPEM,
	})
	if st != http.StatusBadRequest {
		t.Fatalf("mismatched cert/key expected 400, got %d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST mismatched certificates")

	// 2. Redirects CRUD (POST/GET/DELETE) with cross-replica cache eviction of domains:site:v1:{appId}.
	st, _, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, base+"/redirects", domains.CreateRedirectRequest{
		SourceHost:    app.PrimaryDomain,
		SourcePath:    "/legacy",
		TargetURL:     "https://" + app.PrimaryDomain + "/v2",
		StatusCode:    301,
		PreserveQuery: boolPtr(true),
	})
	if st != http.StatusCreated {
		t.Fatalf("POST redirects status=%d body=%s", st, string(body))
	}
	var createdRedir domains.Redirect
	if err := json.Unmarshal(body, &createdRedir); err != nil {
		t.Fatalf("decode redirect: %v body=%s", err, string(body))
	}

	waitUntil(t, 5*time.Second, "replicaB sees created redirect after domains:site:v1 eviction", func() bool {
		s, _, b := doJSON(t, h.replicaBURL, h.adminSess, http.MethodGet, base+"/redirects", nil)
		if s != http.StatusOK {
			return false
		}
		var list []domains.Redirect
		return json.Unmarshal(b, &list) == nil && len(list) == 1 && list[0].ID == createdRedir.ID
	})

	st, _, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodDelete, base+"/redirects/"+createdRedir.ID, nil)
	if st != http.StatusNoContent {
		t.Fatalf("DELETE redirect status=%d body=%s", st, string(body))
	}
	waitUntil(t, 5*time.Second, "replicaB sees redirect removed", func() bool {
		s, _, b := doJSON(t, h.replicaBURL, h.adminSess, http.MethodGet, base+"/redirects", nil)
		var list []domains.Redirect
		return s == http.StatusOK && json.Unmarshal(b, &list) == nil && len(list) == 0
	})

	// Delete custom cert too.
	st, _, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodDelete, base+"/certificates/"+uploadedCert.ID, nil)
	if st != http.StatusNoContent {
		t.Fatalf("DELETE certificate status=%d body=%s", st, string(body))
	}
	waitUntil(t, 5*time.Second, "replicaB sees cert removed", func() bool {
		s, _, b := doJSON(t, h.replicaBURL, h.adminSess, http.MethodGet, base+"/certificates", nil)
		var list []domains.Certificate
		return s == http.StatusOK && json.Unmarshal(b, &list) == nil && len(list) == 0
	})

	// 3. Nginx Studio: GET, validate valid directive (valid: true, diff preview, no-store),
	//    reject brace/include breakout (400), PUT persists and evicts apps:nginx:v1:{appId}.
	for _, r := range []struct{ name, url string }{{"replicaA", h.replicaAURL}, {"replicaB", h.replicaBURL}} {
		st, _, b := doJSON(t, r.url, h.adminSess, http.MethodGet, base+"/nginx", nil)
		if st != http.StatusOK {
			t.Fatalf("%s GET nginx status=%d body=%s", r.name, st, string(b))
		}
		var cfg domains.NginxSettings
		if err := json.Unmarshal(b, &cfg); err != nil {
			t.Fatalf("%s decode nginx settings: %v", r.name, err)
		}
		if cfg.ClientMaxBodyMB != domains.DefaultNginxClientMaxBodyMB {
			t.Fatalf("%s default client_max_body_mb=%d, want %d", r.name, cfg.ClientMaxBodyMB, domains.DefaultNginxClientMaxBodyMB)
		}
	}

	validDirective := `add_header X-Test "ok";`
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, base+"/nginx/validate", domains.UpdateNginxSettingsRequest{
		ClientMaxBodyMB:  intPtr(128),
		CustomDirectives: strPtr(validDirective),
	})
	if st != http.StatusOK {
		t.Fatalf("POST nginx/validate valid status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST nginx/validate valid")
	var valRes domains.NginxValidationResult
	if err := json.Unmarshal(body, &valRes); err != nil {
		t.Fatalf("decode nginx/validate: %v body=%s", err, string(body))
	}
	if !valRes.Valid {
		t.Fatalf("expected valid=true from nginx/validate, got %+v", valRes)
	}
	if valRes.DiffPreview == "" || !strings.Contains(valRes.DiffPreview, "128m") {
		t.Fatalf("expected non-empty diff_preview containing 128m, got %q", valRes.DiffPreview)
	}

	// Brace/include breakout MUST be rejected 400 on both validate and PUT.
	breakout := "} include /etc/shadow; server {"
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, base+"/nginx/validate", domains.UpdateNginxSettingsRequest{
		CustomDirectives: strPtr(breakout),
	})
	if st != http.StatusBadRequest {
		t.Fatalf("nginx/validate breakout expected 400, got %d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST nginx/validate breakout")

	st, _, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPut, base+"/nginx", domains.UpdateNginxSettingsRequest{
		CustomDirectives: strPtr(breakout),
	})
	if st != http.StatusBadRequest {
		t.Fatalf("PUT nginx breakout expected 400, got %d body=%s", st, string(body))
	}

	// PUT .../nginx persists and evicts apps:nginx:v1:{appId} (note: domains:site:v1:{appId}
	// caches certs/redirects, while apps:nginx:v1:{appId} caches Nginx settings).
	st, _, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPut, base+"/nginx", domains.UpdateNginxSettingsRequest{
		ClientMaxBodyMB:  intPtr(128),
		CustomDirectives: strPtr(validDirective),
	})
	if st != http.StatusOK {
		t.Fatalf("PUT nginx status=%d body=%s", st, string(body))
	}
	assertCacheKeyAbsent(t, h, domains.CacheKeyNginx(app.ID))

	waitUntil(t, 5*time.Second, "replicaB sees updated nginx settings after post-commit eviction", func() bool {
		s, _, b := doJSON(t, h.replicaBURL, h.adminSess, http.MethodGet, base+"/nginx", nil)
		if s != http.StatusOK {
			return false
		}
		var cfg domains.NginxSettings
		return json.Unmarshal(b, &cfg) == nil && cfg.ClientMaxBodyMB == 128 && cfg.CustomDirectives == validDirective
	})

	// 4. Cross-scope 404 IDOR (reads & writes) and unauth 401.
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"GET certs", http.MethodGet, base + "/certificates", nil},
		{"POST cert", http.MethodPost, base + "/certificates", domains.UploadCertificateRequest{Domain: app.PrimaryDomain, CertificatePEM: certPEM, PrivateKeyPEM: keyPEM}},
		{"DELETE cert", http.MethodDelete, base + "/certificates/cert_nonexistent", nil},
		{"GET redirects", http.MethodGet, base + "/redirects", nil},
		{"POST redirect", http.MethodPost, base + "/redirects", domains.CreateRedirectRequest{SourcePath: "/x", TargetURL: "/y", StatusCode: 302}},
		{"DELETE redirect", http.MethodDelete, base + "/redirects/redir_nonexistent", nil},
		{"GET nginx", http.MethodGet, base + "/nginx", nil},
		{"PUT nginx", http.MethodPut, base + "/nginx", domains.UpdateNginxSettingsRequest{ClientMaxBodyMB: intPtr(32)}},
		{"POST nginx/validate", http.MethodPost, base + "/nginx/validate", domains.UpdateNginxSettingsRequest{ClientMaxBodyMB: intPtr(32)}},
	} {
		stOther, _, bOther := doJSON(t, h.replicaAURL, otherSess, tc.method, tc.path, tc.body)
		if stOther != http.StatusNotFound {
			t.Fatalf("other-user %s %s expected 404, got %d body=%s", tc.method, tc.name, stOther, string(bOther))
		}
		stUnauth, _, bUnauth := doJSON(t, h.replicaAURL, nil, tc.method, tc.path, tc.body)
		if stUnauth != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s expected 401, got %d body=%s", tc.method, tc.name, stUnauth, string(bUnauth))
		}
	}
}

func TestIntegration_Cron_ArgvEnforcement_And_RunNow(t *testing.T) {
	h := startFullStackHarness(t)

	zone := mustCreateZone(t, h, "zone-cron", "Zone Cron", []string{"*.zone-cron.test"})
	sub1 := mustCreateSubzone(t, h, zone.ID, "sub-cron1", "Subzone Cron 1", []string{"*.c1.zone-cron.test"})
	sub2 := mustCreateSubzone(t, h, zone.ID, "sub-cron2", "Subzone Cron 2", []string{"*.c2.zone-cron.test"})
	app := mustCreateApp(t, h, zone.ID, sub1.ID, "app-cron", "Cron App", "cron.c1.zone-cron.test")

	otherSess := h.createScopedUser(t, "other-cron@zone-cron.test", "OtherCronPass!2026", tenancy.CreateRoleBindingRequest{
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(zone.ID),
		SubzoneID: strPtr(sub2.ID),
		Role:      tenancy.RoleOwner,
	})

	if err := os.MkdirAll(filepath.Join(h.appsRoot, app.ID, "current"), 0o750); err != nil {
		t.Fatalf("mkdir app current dir: %v", err)
	}

	cronBase := "/api/v1/apps/" + app.ID + "/cron"

	// 1. Reject shell interpreters, env-wrapped shells, metacharacters, and relative binaries with 400.
	for _, bad := range [][]string{
		{"/bin/sh", "-c", "id"},
		{"/usr/bin/bash", "-c", "id"},
		{"/usr/bin/env", "bash", "-c", "id"},
		{"/bin/echo;id", "oops"},
		{"echo", "relative-forbidden"},
	} {
		st, _, b := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, cronBase, cron.CreateJobRequest{
			Name:        "bad-job",
			Schedule:    "*/5 * * * *",
			CommandArgv: bad,
		})
		if st != http.StatusBadRequest {
			t.Fatalf("POST cron with forbidden argv %v expected 400, got %d body=%s", bad, st, string(b))
		}
	}

	// 2. Create valid argv job.
	st, _, body := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, cronBase, cron.CreateJobRequest{
		Name:        "echo-check",
		Schedule:    "*/5 * * * *",
		CommandArgv: []string{"/bin/echo", "INTEG_CRON_OK"},
	})
	if st != http.StatusCreated {
		t.Fatalf("POST valid cron status=%d body=%s", st, string(body))
	}
	var job cron.CronJob
	if err := json.Unmarshal(body, &job); err != nil {
		t.Fatalf("decode cron job: %v body=%s", err, string(body))
	}
	if job.ID == "" || len(job.CommandArgv) != 2 || job.CommandArgv[1] != "INTEG_CRON_OK" {
		t.Fatalf("unexpected cron job: %+v", job)
	}

	// Verify node-agent wrote a hardened systemd .service unit containing the exact argv.
	matches, err := filepath.Glob(filepath.Join(h.systemdDir, "*"+job.ID+"*.service"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 rendered systemd .service unit for job %s in %s, got %v err=%v", job.ID, h.systemdDir, matches, err)
	}
	unitBytes, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatalf("read rendered systemd unit %s: %v", matches[0], err)
	}
	unitStr := string(unitBytes)
	if !strings.Contains(unitStr, "ExecStart=/bin/echo") || !strings.Contains(unitStr, "INTEG_CRON_OK") {
		t.Fatalf("rendered systemd unit missing expected ExecStart argv: %s", unitStr)
	}

	// Verify both replicas observe the job.
	waitUntil(t, 5*time.Second, "replicaB lists created cron job", func() bool {
		s, _, b := doJSON(t, h.replicaBURL, h.adminSess, http.MethodGet, cronBase, nil)
		var list []cron.CronJob
		return s == http.StatusOK && json.Unmarshal(b, &list) == nil && len(list) == 1 && list[0].ID == job.ID
	})

	// 3. Trigger POST .../run (200, no-store, exit_code: 0).
	// Note: under node-agent --dry-run-os=true, dryRunOpsRunner stubs systemctl/journalctl
	// rather than spawning a systemd unit, so output is "dry-run ok\n".
	st, hdr, body := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, cronBase+"/"+job.ID+"/run", nil)
	if st != http.StatusOK {
		t.Fatalf("POST cron/run status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST cron/run")
	var run cron.CronRun
	if err := json.Unmarshal(body, &run); err != nil {
		t.Fatalf("decode cron run: %v body=%s", err, string(body))
	}
	if run.ExitCode == nil || *run.ExitCode != 0 {
		t.Fatalf("expected cron run exit_code=0, got %+v", run)
	}
	if !strings.Contains(run.Output, "dry-run ok") {
		t.Fatalf("expected dry-run cron output containing 'dry-run ok', got %q", run.Output)
	}

	// 4. Verify GET .../runs (200, no-store) records the manual execution.
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, cronBase+"/"+job.ID+"/runs", nil)
	if st != http.StatusOK {
		t.Fatalf("GET cron/runs status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "GET cron/runs")
	var runs []cron.CronRun
	if err := json.Unmarshal(body, &runs); err != nil {
		t.Fatalf("decode cron runs: %v body=%s", err, string(body))
	}
	if len(runs) != 1 || runs[0].ID != run.ID || runs[0].TriggeredBy != "manual" || runs[0].ExitCode == nil || *runs[0].ExitCode != 0 {
		t.Fatalf("unexpected cron runs list: %+v", runs)
	}

	// 5. Cross-scope 404 IDOR (reads & writes) and unauth 401.
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"GET cron", http.MethodGet, cronBase, nil},
		{"POST cron", http.MethodPost, cronBase, cron.CreateJobRequest{Name: "x", Schedule: "@hourly", CommandArgv: []string{"/bin/true"}}},
		{"PATCH cron", http.MethodPatch, cronBase + "/" + job.ID, cron.UpdateJobRequest{Enabled: boolPtr(false)}},
		{"POST cron/run", http.MethodPost, cronBase + "/" + job.ID + "/run", nil},
		{"GET cron/runs", http.MethodGet, cronBase + "/" + job.ID + "/runs", nil},
		{"DELETE cron", http.MethodDelete, cronBase + "/" + job.ID, nil},
	} {
		stOther, _, bOther := doJSON(t, h.replicaAURL, otherSess, tc.method, tc.path, tc.body)
		if stOther != http.StatusNotFound {
			t.Fatalf("other-user %s expected 404, got %d body=%s", tc.name, stOther, string(bOther))
		}
		stUnauth, _, bUnauth := doJSON(t, h.replicaAURL, nil, tc.method, tc.path, tc.body)
		if stUnauth != http.StatusUnauthorized {
			t.Fatalf("unauth %s expected 401, got %d body=%s", tc.name, stUnauth, string(bUnauth))
		}
	}

	// 6. Delete job (204) and confirm removal across replicas & unit directory.
	st, _, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodDelete, cronBase+"/"+job.ID, nil)
	if st != http.StatusNoContent {
		t.Fatalf("DELETE cron status=%d body=%s", st, string(body))
	}
	waitUntil(t, 5*time.Second, "replicaB sees cron job deleted", func() bool {
		s, _, b := doJSON(t, h.replicaBURL, h.adminSess, http.MethodGet, cronBase, nil)
		var list []cron.CronJob
		return s == http.StatusOK && json.Unmarshal(b, &list) == nil && len(list) == 0
	})
}

func TestIntegration_Databases_And_EncryptedBackups(t *testing.T) {
	h := startFullStackHarness(t)

	zone := mustCreateZone(t, h, "zone-db", "Zone DB", []string{"*.zone-db.test"})
	sub1 := mustCreateSubzone(t, h, zone.ID, "sub-db1", "Subzone DB 1", []string{"*.db1.zone-db.test"})
	sub2 := mustCreateSubzone(t, h, zone.ID, "sub-db2", "Subzone DB 2", []string{"*.db2.zone-db.test"})
	app := mustCreateApp(t, h, zone.ID, sub1.ID, "app-db", "DB & Backups App", "db.db1.zone-db.test")

	otherSess := h.createScopedUser(t, "other-db@zone-db.test", "OtherDBPass!2026", tenancy.CreateRoleBindingRequest{
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(zone.ID),
		SubzoneID: strPtr(sub2.ID),
		Role:      tenancy.RoleOwner,
	})

	// Materialize real app files so AES-256-GCM backup snapshot archives real bytes.
	sharedDir := filepath.Join(h.appsRoot, app.ID, "shared")
	if err := os.MkdirAll(sharedDir, 0o750); err != nil {
		t.Fatalf("mkdir shared dir: %v", err)
	}
	const canaryContent = "BACKUP_RESTORE_CANARY_2026\n"
	canaryFile := filepath.Join(sharedDir, "restore-me.txt")
	if err := os.WriteFile(canaryFile, []byte(canaryContent), 0o640); err != nil {
		t.Fatalf("write canary file: %v", err)
	}

	// --- Managed Databases ---
	dbBase := "/api/v1/apps/" + app.ID + "/databases"

	st, hdr, body := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, dbBase, databases.CreateDatabaseRequest{
		Engine:       "postgres",
		DatabaseName: "integ_app_db",
		Username:     "integ_app_user",
	})
	if st != http.StatusCreated {
		t.Fatalf("POST databases status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST databases")
	var createdDB databases.ProvisionedDatabase
	if err := json.Unmarshal(body, &createdDB); err != nil {
		t.Fatalf("decode provisioned db: %v body=%s", err, string(body))
	}
	if createdDB.ID == "" || createdDB.Password == "" || !strings.Contains(createdDB.MaskedDSN, databases.MaskedPasswordToken) {
		t.Fatalf("unexpected provisioned db: %+v", createdDB)
	}

	// GET .../databases masks password on both replicas.
	for _, r := range []struct{ name, url string }{{"replicaA", h.replicaAURL}, {"replicaB", h.replicaBURL}} {
		st, _, b := doJSON(t, r.url, h.adminSess, http.MethodGet, dbBase, nil)
		if st != http.StatusOK {
			t.Fatalf("%s GET databases status=%d body=%s", r.name, st, string(b))
		}
		if strings.Contains(string(b), createdDB.Password) {
			t.Fatalf("%s GET databases leaked plaintext password!", r.name)
		}
		var list []databases.DatabaseAttachment
		if err := json.Unmarshal(b, &list); err != nil {
			t.Fatalf("%s decode databases list: %v", r.name, err)
		}
		if len(list) != 1 || list[0].ID != createdDB.ID {
			t.Fatalf("%s unexpected databases list: %+v", r.name, list)
		}
	}

	// Rotate password (200, no-store, new password != old).
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, dbBase+"/"+createdDB.ID+"/rotate-password", nil)
	if st != http.StatusOK {
		t.Fatalf("POST rotate-password status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST databases/rotate-password")
	var rot databases.RotatedDatabaseCredentials
	if err := json.Unmarshal(body, &rot); err != nil {
		t.Fatalf("decode rotated db creds: %v", err)
	}
	if rot.Password == "" || rot.Password == createdDB.Password {
		t.Fatalf("expected rotated password to be non-empty and different from initial password")
	}

	// Dump database: default delegated path resolves inside h.dumpsDir/<appId> (200, no-store);
	// explicit traversal or out-of-root path is rejected (400 / 403).
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, dbBase+"/"+createdDB.ID+"/dump", databases.DumpDatabaseRequest{})
	if st != http.StatusOK {
		t.Fatalf("POST databases/dump default path status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST databases/dump default path")
	var dumpRes databases.DumpDatabaseResult
	if err := json.Unmarshal(body, &dumpRes); err != nil {
		t.Fatalf("decode dump result: %v body=%s", err, string(body))
	}
	if dumpRes.SizeBytes <= 0 || dumpRes.SHA256 == "" || !strings.HasPrefix(dumpRes.OutputPath, filepath.Join(h.dumpsDir, app.ID)+string(filepath.Separator)) {
		t.Fatalf("unexpected dump result: %+v (want under %s)", dumpRes, filepath.Join(h.dumpsDir, app.ID))
	}
	if _, err := os.Stat(dumpRes.OutputPath); err != nil {
		t.Fatalf("expected dump file on disk at %s: %v", dumpRes.OutputPath, err)
	}

	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, dbBase+"/"+createdDB.ID+"/dump", databases.DumpDatabaseRequest{
		OutputPath: h.dumpsDir + "/" + app.ID + "/../other/escape.sql.gz",
	})
	if st != http.StatusBadRequest {
		t.Fatalf("POST databases/dump traversal path expected 400, got %d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST databases/dump traversal path")

	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, dbBase+"/"+createdDB.ID+"/dump", databases.DumpDatabaseRequest{
		OutputPath: filepath.Join(h.dumpsDir, "other-app", "cross-tenant.sql.gz"),
	})
	if st != http.StatusForbidden {
		t.Fatalf("POST databases/dump cross-tenant path expected 403 from node-agent, got %d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST databases/dump cross-tenant path")

	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, dbBase+"/"+createdDB.ID+"/dump", databases.DumpDatabaseRequest{
		OutputPath: "/tmp/outside-dumps/evil.sql.gz",
	})
	if st != http.StatusForbidden {
		t.Fatalf("POST databases/dump out-of-root path expected 403 from node-agent, got %d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST databases/dump out-of-root path")

	// Cross-scope 404 IDOR (reads & writes) and unauth 401 on databases.
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"GET databases", http.MethodGet, dbBase, nil},
		{"POST database", http.MethodPost, dbBase, databases.CreateDatabaseRequest{Engine: "postgres", DatabaseName: "idor_db", Username: "idor_user"}},
		{"POST rotate-password", http.MethodPost, dbBase + "/" + createdDB.ID + "/rotate-password", nil},
		{"POST dump", http.MethodPost, dbBase + "/" + createdDB.ID + "/dump", databases.DumpDatabaseRequest{}},
		{"DELETE database", http.MethodDelete, dbBase + "/" + createdDB.ID, nil},
	} {
		stOther, _, bOther := doJSON(t, h.replicaAURL, otherSess, tc.method, tc.path, tc.body)
		if stOther != http.StatusNotFound {
			t.Fatalf("other-user %s expected 404, got %d body=%s", tc.name, stOther, string(bOther))
		}
		stUnauth, _, bUnauth := doJSON(t, h.replicaAURL, nil, tc.method, tc.path, tc.body)
		if stUnauth != http.StatusUnauthorized {
			t.Fatalf("unauth %s expected 401, got %d body=%s", tc.name, stUnauth, string(bUnauth))
		}
	}

	st, _, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodDelete, dbBase+"/"+createdDB.ID, nil)
	if st != http.StatusNoContent {
		t.Fatalf("DELETE database status=%d body=%s", st, string(body))
	}
	waitUntil(t, 5*time.Second, "replicaB sees database removed", func() bool {
		s, _, b := doJSON(t, h.replicaBURL, h.adminSess, http.MethodGet, dbBase, nil)
		var list []databases.DatabaseAttachment
		return s == http.StatusOK && json.Unmarshal(b, &list) == nil && len(list) == 0
	})

	// --- Backups (Local + S3 secret masking + policy + encrypted snapshot + restore) ---
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, "/api/v1/backup-targets", backups.CreateTargetRequest{
		Name:      "local-primary",
		Kind:      backups.TargetKindLocal,
		Config:    backups.TargetConfig{LocalPath: h.backupsDir},
		IsDefault: true,
	})
	if st != http.StatusCreated {
		t.Fatalf("POST local backup-target status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST local backup-target")
	var localTarget backups.BackupTarget
	if err := json.Unmarshal(body, &localTarget); err != nil {
		t.Fatalf("decode local target: %v", err)
	}

	const rawS3Secret = "super-secret-s3-key-2026-never-leak"
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, "/api/v1/backup-targets", backups.CreateTargetRequest{
		Name: "s3-archive",
		Kind: backups.TargetKindS3,
		Config: backups.TargetConfig{
			Endpoint:        "https://s3.example.test",
			Region:          "us-east-1",
			Bucket:          "hp-integ-backups",
			AccessKeyID:     "AKIAINTEGEXAMPLE",
			SecretAccessKey: rawS3Secret,
			ForcePathStyle:  true,
		},
	})
	if st != http.StatusCreated {
		t.Fatalf("POST s3 backup-target status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST s3 backup-target")
	if strings.Contains(string(body), rawS3Secret) {
		t.Fatalf("POST s3 backup-target leaked secret_access_key!")
	}
	var s3Target backups.BackupTarget
	if err := json.Unmarshal(body, &s3Target); err != nil {
		t.Fatalf("decode s3 target: %v", err)
	}

	// Verify GET /api/v1/backup-targets masks S3 secret_access_key on both replicas.
	waitUntil(t, 5*time.Second, "replicaB lists masked S3 backup target", func() bool {
		s, _, b := doJSON(t, h.replicaBURL, h.adminSess, http.MethodGet, "/api/v1/backup-targets", nil)
		if s != http.StatusOK || strings.Contains(string(b), rawS3Secret) || strings.Contains(string(b), "AKIAINTEGEXAMPLE") {
			return false
		}
		var list []backups.BackupTarget
		if json.Unmarshal(b, &list) != nil {
			return false
		}
		for _, tgt := range list {
			if tgt.ID == s3Target.ID {
				return tgt.Config.SecretAccessKey == backups.MaskedSecretValue && tgt.Config.AccessKeyID == backups.MaskedSecretValue
			}
		}
		return false
	})

	// Non-admin receives 403 on backup-targets endpoints.
	st, _, _ = doJSON(t, h.replicaAURL, otherSess, http.MethodGet, "/api/v1/backup-targets", nil)
	if st != http.StatusForbidden {
		t.Fatalf("non-admin GET backup-targets expected 403, got %d", st)
	}

	// Out-of-root local paths: traversal rejected 400 at API; clean absolute out-of-root rejected 403 by node-agent.
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, "/api/v1/backup-targets", backups.CreateTargetRequest{
		Name:   "bad-traversal",
		Kind:   backups.TargetKindLocal,
		Config: backups.TargetConfig{LocalPath: "../escape"},
	})
	if st != http.StatusBadRequest {
		t.Fatalf("traversal local target expected 400, got %d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST traversal backup-target")

	outsideDir := filepath.Join(t.TempDir(), "outside-backups")
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, "/api/v1/backup-targets", backups.CreateTargetRequest{
		Name:   "outside-root",
		Kind:   backups.TargetKindLocal,
		Config: backups.TargetConfig{LocalPath: outsideDir},
	})
	if st != http.StatusCreated {
		t.Fatalf("POST outside-root backup-target status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST outside-root backup-target")
	var outsideTarget backups.BackupTarget
	if err := json.Unmarshal(body, &outsideTarget); err != nil {
		t.Fatalf("decode outside target: %v", err)
	}

	backupBase := "/api/v1/apps/" + app.ID
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, backupBase+"/backups", backups.TriggerBackupRequest{
		TargetID:         outsideTarget.ID,
		IncludeFiles:     boolPtr(true),
		IncludeDatabases: boolPtr(false),
		Encrypt:          boolPtr(true),
	})
	if st != http.StatusForbidden {
		t.Fatalf("backup to out-of-root local path expected 403 from node-agent, got %d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST backups out-of-root")
	st, hdr, _ = doJSON(t, h.replicaAURL, h.adminSess, http.MethodDelete, "/api/v1/backup-targets/"+outsideTarget.ID, nil)
	if st != http.StatusNoContent {
		t.Fatalf("DELETE outside backup-target status=%d", st)
	}
	assertNoStore(t, hdr, "DELETE outside backup-target")

	// Upsert backup policy and verify on Replica B.
	st, _, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPut, backupBase+"/backup-policy", backups.UpsertPolicyRequest{
		TargetID:         localTarget.ID,
		Schedule:         "@daily",
		IncludeFiles:     boolPtr(true),
		IncludeDatabases: boolPtr(false),
		RetentionCount:   5,
		Enabled:          boolPtr(true),
	})
	if st != http.StatusOK {
		t.Fatalf("PUT backup-policy status=%d body=%s", st, string(body))
	}
	waitUntil(t, 5*time.Second, "replicaB sees backup-policy", func() bool {
		s, _, b := doJSON(t, h.replicaBURL, h.adminSess, http.MethodGet, backupBase+"/backup-policy", nil)
		var pol backups.BackupPolicy
		return s == http.StatusOK && json.Unmarshal(b, &pol) == nil && pol.TargetID == localTarget.ID && pol.RetentionCount == 5
	})

	// Trigger encrypted backup snapshot (201, no-store, size_bytes > 0, encrypted: true).
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, backupBase+"/backups", backups.TriggerBackupRequest{
		TargetID:         localTarget.ID,
		IncludeFiles:     boolPtr(true),
		IncludeDatabases: boolPtr(false),
		Encrypt:          boolPtr(true),
	})
	if st != http.StatusCreated {
		t.Fatalf("POST backups status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST backups")
	var snap backups.BackupSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		t.Fatalf("decode backup snapshot: %v body=%s", err, string(body))
	}
	if snap.ID == "" || snap.Status != backups.SnapshotStatusCompleted || !snap.Encrypted || snap.SizeBytes <= 0 {
		t.Fatalf("unexpected backup snapshot: %+v", snap)
	}
	if !strings.HasSuffix(snap.StoragePath, ".tar.gz.enc") {
		t.Fatalf("expected .tar.gz.enc storage_path, got %q", snap.StoragePath)
	}
	encBytes, err := os.ReadFile(snap.StoragePath)
	if err != nil {
		t.Fatalf("read encrypted backup snapshot %s: %v", snap.StoragePath, err)
	}
	if bytes.Contains(encBytes, []byte(canaryContent)) {
		t.Fatalf("encrypted snapshot contains plaintext canary content on disk!")
	}

	// GET .../backups lists the snapshot with strict no-store.
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, backupBase+"/backups", nil)
	if st != http.StatusOK {
		t.Fatalf("GET backups status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "GET backups")

	// Corrupt canary file, restore encrypted snapshot, and verify original bytes return!
	if err := os.WriteFile(canaryFile, []byte("CORRUPTED_BY_TEST\n"), 0o640); err != nil {
		t.Fatalf("corrupt canary file: %v", err)
	}
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, backupBase+"/backups/"+snap.ID+"/restore", backups.RestoreBackupRequest{
		RestoreFiles:     boolPtr(true),
		RestoreDatabases: boolPtr(false),
	})
	if st != http.StatusOK {
		t.Fatalf("POST backup restore status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST backup restore")
	var restoreRes backups.RestoreBackupResult
	if err := json.Unmarshal(body, &restoreRes); err != nil {
		t.Fatalf("decode restore result: %v", err)
	}
	if !restoreRes.Restored || restoreRes.FilesRestored < 1 {
		t.Fatalf("unexpected restore result: %+v", restoreRes)
	}
	restoredBytes, err := os.ReadFile(canaryFile)
	if err != nil {
		t.Fatalf("read restored canary file: %v", err)
	}
	if string(restoredBytes) != canaryContent {
		t.Fatalf("restored file = %q, want %q", string(restoredBytes), canaryContent)
	}

	// Cross-scope 404 IDOR (reads & writes) and unauth 401 on backups.
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"GET backup-policy", http.MethodGet, backupBase + "/backup-policy", nil},
		{"PUT backup-policy", http.MethodPut, backupBase + "/backup-policy", backups.UpsertPolicyRequest{TargetID: localTarget.ID, Schedule: "@daily"}},
		{"GET backups", http.MethodGet, backupBase + "/backups", nil},
		{"POST backups", http.MethodPost, backupBase + "/backups", backups.TriggerBackupRequest{TargetID: localTarget.ID, IncludeFiles: boolPtr(true), IncludeDatabases: boolPtr(false)}},
		{"POST restore", http.MethodPost, backupBase + "/backups/" + snap.ID + "/restore", backups.RestoreBackupRequest{RestoreFiles: boolPtr(true), RestoreDatabases: boolPtr(false)}},
		{"DELETE snapshot", http.MethodDelete, backupBase + "/backups/" + snap.ID, nil},
	} {
		stOther, _, bOther := doJSON(t, h.replicaAURL, otherSess, tc.method, tc.path, tc.body)
		if stOther != http.StatusNotFound {
			t.Fatalf("other-user %s expected 404, got %d body=%s", tc.name, stOther, string(bOther))
		}
		stUnauth, _, bUnauth := doJSON(t, h.replicaAURL, nil, tc.method, tc.path, tc.body)
		if stUnauth != http.StatusUnauthorized {
			t.Fatalf("unauth %s expected 401, got %d body=%s", tc.name, stUnauth, string(bUnauth))
		}
	}

	// Delete snapshot and unreferenced S3 target; verify referenced local target returns 409.
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodDelete, backupBase+"/backups/"+snap.ID, nil)
	if st != http.StatusNoContent {
		t.Fatalf("DELETE snapshot status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "DELETE snapshot")

	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodDelete, "/api/v1/backup-targets/"+s3Target.ID, nil)
	if st != http.StatusNoContent {
		t.Fatalf("DELETE s3 backup-target status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "DELETE s3 backup-target")

	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodDelete, "/api/v1/backup-targets/"+localTarget.ID, nil)
	if st != http.StatusConflict {
		t.Fatalf("DELETE referenced local backup-target expected 409, got %d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "DELETE referenced backup-target")
}

func TestIntegration_Security_Firewall_Fail2Ban_SiteRules_HostServices_2FA_Tokens_Audit(t *testing.T) {
	h := startFullStackHarness(t)

	zone := mustCreateZone(t, h, "zone-sec", "Zone Sec", []string{"*.zone-sec.test"})
	sub1 := mustCreateSubzone(t, h, zone.ID, "sub-sec1", "Subzone Sec 1", []string{"*.s1.zone-sec.test"})
	sub2 := mustCreateSubzone(t, h, zone.ID, "sub-sec2", "Subzone Sec 2", []string{"*.s2.zone-sec.test"})
	app := mustCreateApp(t, h, zone.ID, sub1.ID, "app-sec", "Security App", "sec.s1.zone-sec.test")

	otherSess := h.createScopedUser(t, "other-sec@zone-sec.test", "OtherSecPass!2026", tenancy.CreateRoleBindingRequest{
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(zone.ID),
		SubzoneID: strPtr(sub2.ID),
		Role:      tenancy.RoleOwner,
	})
	totpEmail := "totp-user@zone-sec.test"
	totpPassword := "TotpUserPass!2026"
	totpSess := h.createScopedUser(t, totpEmail, totpPassword, tenancy.CreateRoleBindingRequest{
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(zone.ID),
		SubzoneID: strPtr(sub1.ID),
		Role:      tenancy.RoleOwner,
	})

	nodeBase := "/api/v1/nodes/" + h.nodeID

	// 1. Firewall CRUD + non-admin 403 + anti-lockout gap documentation.
	st, hdr, body := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, nodeBase+"/firewall", security.CreateFirewallRuleRequest{
		Direction:  "in",
		Action:     "allow",
		Protocol:   "tcp",
		PortRange:  "443",
		SourceCIDR: "Anywhere",
		Comment:    "allow https",
	})
	if st != http.StatusCreated {
		t.Fatalf("POST firewall status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST firewall")
	var fwRule security.FirewallRule
	if err := json.Unmarshal(body, &fwRule); err != nil {
		t.Fatalf("decode fwRule: %v", err)
	}

	waitUntil(t, 5*time.Second, "replicaB lists created firewall rule", func() bool {
		s, _, b := doJSON(t, h.replicaBURL, h.adminSess, http.MethodGet, nodeBase+"/firewall", nil)
		var snap security.FirewallRulesSnapshot
		return s == http.StatusOK && json.Unmarshal(b, &snap) == nil && len(snap.Rules) == 1 && snap.Rules[0].ID == fwRule.ID
	})

	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodDelete, nodeBase+"/firewall/"+fwRule.ID, nil)
	if st != http.StatusNoContent {
		t.Fatalf("DELETE firewall status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "DELETE firewall")

	// Anti-lockout: inbound deny covering TCP ports 22 or 8443 MUST be rejected 400 (no-store).
	for _, port := range []string{"22", "8443", "1:100", "8000:9000"} {
		sDeny, hDeny, bDeny := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, nodeBase+"/firewall", security.CreateFirewallRuleRequest{
			Direction:  "in",
			Action:     "deny",
			Protocol:   "tcp",
			PortRange:  port,
			SourceCIDR: "Anywhere",
			Comment:    "anti-lockout probe",
		})
		assertNoStore(t, hDeny, "POST firewall deny "+port)
		if sDeny != http.StatusBadRequest {
			t.Fatalf("firewall anti-lockout deny tcp/%s expected 400, got %d body=%s", port, sDeny, string(bDeny))
		}
	}

	st, _, _ = doJSON(t, h.replicaAURL, otherSess, http.MethodGet, nodeBase+"/firewall", nil)
	if st != http.StatusForbidden {
		t.Fatalf("non-admin GET firewall expected 403, got %d", st)
	}

	// 2. Fail2Ban (strict no-store).
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, nodeBase+"/fail2ban", nil)
	if st != http.StatusOK {
		t.Fatalf("GET fail2ban status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "GET fail2ban")
	var f2b security.Fail2BanStatus
	if err := json.Unmarshal(body, &f2b); err != nil {
		t.Fatalf("decode fail2ban: %v", err)
	}
	if !f2b.Available || len(f2b.Jails) == 0 || f2b.Jails[0].Name != "sshd" {
		t.Fatalf("unexpected fail2ban status: %+v", f2b)
	}

	// 3. Site Security Rules (ip_allow, ip_deny, basic_auth with $2y$ encrypted hash and masked value).
	siteBase := "/api/v1/apps/" + app.ID + "/security/rules"
	const basicPass = "BasicAuthSecret!2026"
	var createdRuleIDs []string
	var basicRuleID string

	for _, req := range []security.CreateSiteRuleRequest{
		{Kind: security.SiteRuleIPAllow, PathPrefix: "/admin", CIDR: "203.0.113.10/32", Label: "office"},
		{Kind: security.SiteRuleIPDeny, PathPrefix: "/", CIDR: "198.51.100.0/24", Label: "blocked"},
		{Kind: security.SiteRuleBasicAuth, PathPrefix: "/private", Username: "opsuser", Password: basicPass, Label: "ops"},
	} {
		st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, siteBase, req)
		if st != http.StatusCreated {
			t.Fatalf("POST site rule (%s) status=%d body=%s", req.Kind, st, string(body))
		}
		assertNoStore(t, hdr, "POST site rule "+string(req.Kind))
		if strings.Contains(string(body), basicPass) {
			t.Fatalf("POST site rule leaked plaintext basic_auth password!")
		}
		var rule security.SiteRule
		if err := json.Unmarshal(body, &rule); err != nil {
			t.Fatalf("decode site rule: %v", err)
		}
		if req.Kind == security.SiteRuleBasicAuth {
			basicRuleID = rule.ID
			if rule.MaskedValue != security.MaskedCredentialValue {
				t.Fatalf("basic_auth masked_value=%q, want %q", rule.MaskedValue, security.MaskedCredentialValue)
			}
		}
		createdRuleIDs = append(createdRuleIDs, rule.ID)
	}

	// Verify decrypted stored ciphertext uses $2y$ bcrypt hash.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	var ct []byte
	if err := h.pgPool.QueryRow(ctx, `SELECT value_ciphertext FROM security_site_rules WHERE id = $1`, basicRuleID).Scan(&ct); err != nil {
		cancel()
		t.Fatalf("query basic_auth ciphertext: %v", err)
	}
	cancel()
	enc, err := panelcrypto.NewEncryptor(h.masterKEK)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	pt, err := enc.Decrypt(ct)
	if err != nil {
		t.Fatalf("decrypt basic_auth value_ciphertext: %v", err)
	}
	if !strings.HasPrefix(string(pt), "opsuser:$2y$") {
		t.Fatalf("expected decrypted basic_auth htpasswd entry to start with 'opsuser:$2y$', got %q", string(pt))
	}

	// Cross-replica GET masks basic_auth password.
	waitUntil(t, 5*time.Second, "replicaB sees 3 site security rules masked", func() bool {
		s, _, b := doJSON(t, h.replicaBURL, h.adminSess, http.MethodGet, siteBase, nil)
		if s != http.StatusOK || strings.Contains(string(b), basicPass) || strings.Contains(string(b), "$2y$") {
			return false
		}
		var snap security.SiteRulesSnapshot
		return json.Unmarshal(b, &snap) == nil && len(snap.Rules) == 3
	})

	// Cross-scope 404 IDOR (reads & writes) and unauth 401 on site security rules.
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"GET site rules", http.MethodGet, siteBase, nil},
		{"POST site rule", http.MethodPost, siteBase, security.CreateSiteRuleRequest{Kind: security.SiteRuleIPDeny, PathPrefix: "/", CIDR: "192.0.2.1/32"}},
		{"DELETE site rule", http.MethodDelete, siteBase + "/" + basicRuleID, nil},
	} {
		stOther, _, bOther := doJSON(t, h.replicaAURL, otherSess, tc.method, tc.path, tc.body)
		if stOther != http.StatusNotFound {
			t.Fatalf("other-user %s expected 404, got %d body=%s", tc.name, stOther, string(bOther))
		}
		stUnauth, _, bUnauth := doJSON(t, h.replicaAURL, nil, tc.method, tc.path, tc.body)
		if stUnauth != http.StatusUnauthorized {
			t.Fatalf("unauth %s expected 401, got %d body=%s", tc.name, stUnauth, string(bUnauth))
		}
	}

	for _, id := range createdRuleIDs {
		st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodDelete, siteBase+"/"+id, nil)
		if st != http.StatusNoContent {
			t.Fatalf("DELETE site rule %s status=%d body=%s", id, st, string(body))
		}
		assertNoStore(t, hdr, "DELETE site rule")
	}

	// 4. Host Services (18 allowlisted services, non-allowlisted action rejected 400, no-store).
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, nodeBase+"/services", nil)
	if st != http.StatusOK {
		t.Fatalf("GET services status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "GET services")
	var svcStatus security.HostServicesStatus
	if err := json.Unmarshal(body, &svcStatus); err != nil {
		t.Fatalf("decode host services: %v", err)
	}
	if len(svcStatus.Services) != 18 {
		t.Fatalf("expected 18 allowlisted host services, got %d", len(svcStatus.Services))
	}

	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, nodeBase+"/services/evil-unlisted-svc/restart", nil)
	if st != http.StatusBadRequest {
		t.Fatalf("non-allowlisted host service restart expected 400, got %d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST non-allowlisted service")

	// 5. Panel 2FA / TOTP (real RFC 6238 code).
	st, hdr, body = doJSON(t, h.replicaAURL, totpSess, http.MethodGet, "/api/v1/auth/2fa/status", nil)
	if st != http.StatusOK {
		t.Fatalf("GET 2fa/status status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "GET 2fa/status")
	var totpStatus security.TOTPStatus
	if err := json.Unmarshal(body, &totpStatus); err != nil {
		t.Fatalf("decode 2fa status: %v", err)
	}
	if totpStatus.Enabled {
		t.Fatalf("expected initial 2FA enabled=false, got %+v", totpStatus)
	}

	st, hdr, body = doJSON(t, h.replicaAURL, totpSess, http.MethodPost, "/api/v1/auth/2fa/setup", nil)
	if st != http.StatusOK {
		t.Fatalf("POST 2fa/setup status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST 2fa/setup")
	var setup security.TOTPSetupResponse
	if err := json.Unmarshal(body, &setup); err != nil {
		t.Fatalf("decode 2fa setup: %v", err)
	}
	if setup.Secret == "" || !strings.HasPrefix(setup.OTPAuthURI, "otpauth://totp/") || len(setup.RecoveryCodes) != 8 {
		t.Fatalf("unexpected 2FA setup response: secret_len=%d uri=%q codes=%d", len(setup.Secret), setup.OTPAuthURI, len(setup.RecoveryCodes))
	}

	realCode := computeTOTPCode(t, setup.Secret, time.Now())
	badCode := "000000"
	if badCode == realCode {
		badCode = "111111"
	}
	st, hdr, body = doJSON(t, h.replicaAURL, totpSess, http.MethodPost, "/api/v1/auth/2fa/verify", security.TOTPVerifyRequest{Code: badCode})
	if st != http.StatusBadRequest {
		t.Fatalf("POST 2fa/verify bad code expected 400, got %d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST 2fa/verify bad code")

	st, hdr, body = doJSON(t, h.replicaAURL, totpSess, http.MethodPost, "/api/v1/auth/2fa/verify", security.TOTPVerifyRequest{Code: realCode})
	if st != http.StatusOK {
		t.Fatalf("POST 2fa/verify valid code status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST 2fa/verify valid code")
	if err := json.Unmarshal(body, &totpStatus); err != nil {
		t.Fatalf("decode 2fa verify status: %v", err)
	}
	if !totpStatus.Enabled || totpStatus.RecoveryCodesRemaining != 8 {
		t.Fatalf("expected 2FA enabled=true and 8 recovery codes, got %+v", totpStatus)
	}

	// Enforce TOTP on POST /api/v1/auth/login: missing or invalid totp_code -> 401 no-store;
	// valid RFC 6238 totp_code -> 200 no-store with session cookie.
	for _, tc := range []struct {
		name    string
		payload map[string]string
	}{
		{"missing totp_code", map[string]string{"email": totpEmail, "password": totpPassword}},
		{"bad totp_code", map[string]string{"email": totpEmail, "password": totpPassword, "totp_code": badCode}},
	} {
		stLogin, hdrLogin, bLogin := doJSON(t, h.replicaAURL, nil, http.MethodPost, "/api/v1/auth/login", tc.payload)
		if stLogin != http.StatusUnauthorized {
			t.Fatalf("login with 2FA enabled (%s) expected 401, got %d body=%s", tc.name, stLogin, string(bLogin))
		}
		assertNoStore(t, hdrLogin, "POST auth/login 2FA "+tc.name)
	}
	loginCode := computeTOTPCode(t, setup.Secret, time.Now())
	stLoginOK, hdrLoginOK, bLoginOK := doJSON(t, h.replicaAURL, nil, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"email":     totpEmail,
		"password":  totpPassword,
		"totp_code": loginCode,
	})
	if stLoginOK != http.StatusOK {
		t.Fatalf("login with valid 2FA TOTP expected 200, got %d body=%s", stLoginOK, string(bLoginOK))
	}
	assertNoStore(t, hdrLoginOK, "POST auth/login 2FA valid")

	disableCode := computeTOTPCode(t, setup.Secret, time.Now())
	st, hdr, body = doJSON(t, h.replicaAURL, totpSess, http.MethodPost, "/api/v1/auth/2fa/disable", security.TOTPDisableRequest{Code: disableCode})
	if st != http.StatusOK {
		t.Fatalf("POST 2fa/disable status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST 2fa/disable")
	if err := json.Unmarshal(body, &totpStatus); err != nil {
		t.Fatalf("decode 2fa disable status: %v", err)
	}
	if totpStatus.Enabled {
		t.Fatalf("expected 2FA enabled=false after disable, got %+v", totpStatus)
	}

	// 6. API Tokens CRUD + bearer authentication + revocation -> 401 (all no-store).
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name":        "integ-ci-token",
		"scopes":      []string{"apps:read"},
		"ttl_seconds": 3600,
	})
	if st != http.StatusCreated {
		t.Fatalf("POST auth/tokens status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST auth/tokens")
	var minted struct {
		Token    identity.APIToken `json:"token"`
		RawToken string            `json:"raw_token"`
	}
	if err := json.Unmarshal(body, &minted); err != nil {
		t.Fatalf("decode minted api token: %v", err)
	}
	if minted.Token.ID == "" || minted.RawToken == "" {
		t.Fatalf("expected minted token id and raw_token, got %+v", minted)
	}

	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, "/api/v1/auth/tokens", nil)
	if st != http.StatusOK {
		t.Fatalf("GET auth/tokens status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "GET auth/tokens")
	if strings.Contains(string(body), minted.RawToken) {
		t.Fatalf("GET auth/tokens leaked raw_token!")
	}

	bearerSess := &httpSession{bearer: minted.RawToken}
	st, hdr, body = doJSON(t, h.replicaBURL, bearerSess, http.MethodGet, "/api/v1/auth/session", nil)
	if st != http.StatusOK {
		t.Fatalf("bearer GET auth/session status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "bearer GET auth/session")
	if !strings.Contains(string(body), `"bearer"`) {
		t.Fatalf("expected auth_method bearer, got %s", string(body))
	}

	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodDelete, "/api/v1/auth/tokens/"+minted.Token.ID, nil)
	if st != http.StatusNoContent {
		t.Fatalf("DELETE auth/tokens status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "DELETE auth/tokens")

	st, hdr, body = doJSON(t, h.replicaBURL, bearerSess, http.MethodGet, "/api/v1/auth/session", nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("revoked bearer GET auth/session expected 401, got %d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "revoked bearer GET auth/session")

	// 7. Audit Log confirms recorded security & auth mutations (no-store).
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, "/api/v1/audit?limit=100", nil)
	if st != http.StatusOK {
		t.Fatalf("GET audit status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "GET audit")
	var auditResp struct {
		Items []identity.AuditLog `json:"items"`
	}
	if err := json.Unmarshal(body, &auditResp); err != nil {
		t.Fatalf("decode audit logs: %v", err)
	}
	actions := make(map[string]bool, len(auditResp.Items))
	for _, entry := range auditResp.Items {
		actions[entry.Action] = true
	}
	for _, want := range []string{
		"security.firewall.created",
		"security.site_rule.created",
		"auth.2fa.setup",
		"auth.2fa.enabled",
		"auth.2fa.disabled",
		"auth.api_token.created",
		"auth.api_token.revoked",
	} {
		if !actions[want] {
			t.Fatalf("GET /api/v1/audit missing expected action %q (seen=%v)", want, actions)
		}
	}
}

func TestIntegration_StagingClonePromote_RuntimesRefCount_And_CrossReplicaCachePolicy(t *testing.T) {
	h := startFullStackHarness(t)

	zone := mustCreateZone(t, h, "zone-stage", "Zone Stage", []string{"*.zone-stage.test"})
	sub1 := mustCreateSubzone(t, h, zone.ID, "sub-st1", "Subzone Stage 1", []string{"*.st1.zone-stage.test"})

	prodPort := int(allocateManagedPort(t))
	st, _, body := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, "/api/v1/apps", applications.CreateAppRequest{
		Name:           "Prod Stage App",
		Slug:           "app-prod-stage",
		ZoneID:         zone.ID,
		SubzoneID:      strPtr(sub1.ID),
		BuildNodeID:    h.nodeID,
		TargetNodeID:   h.nodeID,
		ProviderID:     "static",
		RuntimeVersion: "1.26.3",
		Port:           prodPort,
		PrimaryDomain:  "prod.st1.zone-stage.test",
		Resources: applications.ResourceLimits{
			CPUMillicores: 500,
			MemoryMB:      512,
			DiskGB:        5,
			TasksMax:      128,
		},
	})
	if st != http.StatusCreated {
		t.Fatalf("POST prod app status=%d body=%s", st, string(body))
	}
	var prodApp applications.AppSpec
	if err := json.Unmarshal(body, &prodApp); err != nil {
		t.Fatalf("decode prod app: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(h.appsRoot, prodApp.ID, "current"), 0o750); err != nil {
		t.Fatalf("mkdir prod app current dir: %v", err)
	}

	// 1. Staging clone (201, no-store).
	stagingPort := int(allocateManagedPort(t))
	st, hdr, body := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, "/api/v1/apps/"+prodApp.ID+"/staging/clone", applications.CloneToStagingRequest{
		Name:          "Staging Stage App",
		Slug:          "app-stage-clone",
		PrimaryDomain: "staging.st1.zone-stage.test",
		Port:          stagingPort,
	})
	if st != http.StatusCreated {
		t.Fatalf("POST staging/clone status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST staging/clone")
	var stagingApp applications.AppSpec
	if err := json.Unmarshal(body, &stagingApp); err != nil {
		t.Fatalf("decode staging app: %v", err)
	}
	if stagingApp.StagingOfAppID == nil || *stagingApp.StagingOfAppID != prodApp.ID {
		t.Fatalf("expected staging_of_app_id=%q, got %+v", prodApp.ID, stagingApp.StagingOfAppID)
	}

	// 2. Staging promote fails closed (400) without an active verified release, then returns 202 (no-store)
	//    once a verified active staging release exists.
	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, "/api/v1/apps/"+stagingApp.ID+"/staging/promote", workflows.StagingPromoteRequest{
		IdempotencyKey: "promote-no-release-1",
	})
	if st != http.StatusBadRequest {
		t.Fatalf("staging/promote without active release expected 400, got %d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST staging/promote without active release")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_, err := h.pgPool.Exec(ctx, `
		INSERT INTO deployments_releases (
			id, app_id, version_seq, source_type, source_ref, artifact_key, artifact_sha256,
			status, is_active, created_by
		) VALUES ($1, $2, 1, 'archive', 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef', $3, $4, 'active', TRUE, $5)
	`, "rel_stage_v1", stagingApp.ID, "blobs/nonexistent-promote-test", strings.Repeat("a", 64), h.adminSess.userID)
	cancel()
	if err != nil {
		t.Fatalf("seed active staging release: %v", err)
	}

	st, hdr, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, "/api/v1/apps/"+stagingApp.ID+"/staging/promote", workflows.StagingPromoteRequest{
		IdempotencyKey: "promote-verified-1",
	})
	if st != http.StatusAccepted {
		t.Fatalf("POST staging/promote status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "POST staging/promote")
	var promoteWF workflows.Workflow
	if err := json.Unmarshal(body, &promoteWF); err != nil {
		t.Fatalf("decode promote workflow: %v body=%s", err, string(body))
	}
	if promoteWF.ID == "" || promoteWF.Kind != workflows.KindDeployApp || promoteWF.AppID != prodApp.ID {
		t.Fatalf("unexpected promote workflow: %+v", promoteWF)
	}

	// 3. Runtimes discovery, compatibility matrix, and reference-counted DELETE refusal (409).
	st, _, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, "/api/v1/runtimes/available", nil)
	if st != http.StatusOK {
		t.Fatalf("GET runtimes/available status=%d body=%s", st, string(body))
	}
	var availResp struct {
		Versions []runtimes.AvailableVersion `json:"versions"`
	}
	if err := json.Unmarshal(body, &availResp); err != nil || len(availResp.Versions) == 0 {
		t.Fatalf("expected non-empty runtimes/available versions: err=%v body=%s", err, string(body))
	}

	st, _, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, "/api/v1/runtimes/matrix", nil)
	if st != http.StatusOK {
		t.Fatalf("GET runtimes/matrix status=%d body=%s", st, string(body))
	}
	var matrixResp struct {
		Entries []runtimes.DistroCompatibilityMatrix `json:"entries"`
	}
	if err := json.Unmarshal(body, &matrixResp); err != nil || len(matrixResp.Entries) == 0 {
		t.Fatalf("expected non-empty runtimes/matrix entries: err=%v body=%s", err, string(body))
	}

	st, _, body = doJSON(t, h.replicaAURL, h.adminSess, http.MethodDelete, "/api/v1/nodes/"+h.nodeID+"/runtimes?provider_id=static&version=1.26.3", nil)
	if st != http.StatusConflict {
		t.Fatalf("DELETE in-use runtime static@1.26.3 expected 409 Conflict, got %d body=%s", st, string(body))
	}
	if !strings.Contains(string(body), prodApp.ID) {
		t.Fatalf("DELETE in-use runtime 409 body should reference blocking app %s: %s", prodApp.ID, string(body))
	}

	// 4. Cross-Replica Cache Policy Proof (0 SQL scans on warm L1/L2 hits + immediate Pub/Sub eviction).
	// 4a. GET /api/v1/apps/{id} (table: apps_applications, key: apps:spec:v1:{id})
	proveZeroScanAndCrossReplicaEviction(
		t,
		h,
		"apps_applications",
		applications.CacheKeySpec(prodApp.ID),
		"/api/v1/apps/"+prodApp.ID,
		func(b []byte) bool { return strings.Contains(string(b), `"Prod Stage App"`) },
		func() {
			s, _, b := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPatch, "/api/v1/apps/"+prodApp.ID, applications.UpdateAppRequest{
				Name: strPtr("Prod Stage Renamed"),
			})
			if s != http.StatusOK {
				t.Fatalf("PATCH app for cache eviction failed: status=%d body=%s", s, string(b))
			}
		},
		func(b []byte) bool { return strings.Contains(string(b), `"Prod Stage Renamed"`) },
	)

	// 4b. GET /api/v1/apps/{id}/redirects (table: domains_redirects, key: domains:site:v1:{id})
	proveZeroScanAndCrossReplicaEviction(
		t,
		h,
		"domains_redirects",
		domains.CacheKeySite(prodApp.ID),
		"/api/v1/apps/"+prodApp.ID+"/redirects",
		func(b []byte) bool { return strings.TrimSpace(string(b)) == "[]" },
		func() {
			s, _, b := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, "/api/v1/apps/"+prodApp.ID+"/redirects", domains.CreateRedirectRequest{
				SourceHost: prodApp.PrimaryDomain,
				SourcePath: "/old-cache",
				TargetURL:  "https://" + prodApp.PrimaryDomain + "/new-cache",
				StatusCode: 302,
			})
			if s != http.StatusCreated {
				t.Fatalf("POST redirect for cache eviction failed: status=%d body=%s", s, string(b))
			}
		},
		func(b []byte) bool { return strings.Contains(string(b), `"/old-cache"`) },
	)

	// 4c. GET /api/v1/apps/{id}/cron (table: cron_jobs, key: cron:app:v1:{id})
	proveZeroScanAndCrossReplicaEviction(
		t,
		h,
		"cron_jobs",
		cron.CacheKeyApp(prodApp.ID),
		"/api/v1/apps/"+prodApp.ID+"/cron",
		func(b []byte) bool { return strings.TrimSpace(string(b)) == "[]" },
		func() {
			s, _, b := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, "/api/v1/apps/"+prodApp.ID+"/cron", cron.CreateJobRequest{
				Name:        "cache-evict-job",
				Schedule:    "@hourly",
				CommandArgv: []string{"/bin/echo", "CACHE_EVICT_OK"},
			})
			if s != http.StatusCreated {
				t.Fatalf("POST cron for cache eviction failed: status=%d body=%s", s, string(b))
			}
		},
		func(b []byte) bool { return strings.Contains(string(b), `"cache-evict-job"`) },
	)
}
