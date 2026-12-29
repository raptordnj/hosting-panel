package golden_test

import (
	"os"
	"strings"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/agent/nginx"
	"github.com/hosting-panel/hosting-panel/internal/agent/systemd"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/php"
)

func TestSystemdUnitMatchesGolden(t *testing.T) {
	backend := systemd.NewNativeBackend(t.TempDir(), nil)
	got, err := backend.RenderUnit(systemd.UnitSpec{
		UnitName:              "hosting-app_a1b2c3.service",
		Description:           "Hosting Panel App app_a1b2c3",
		User:                  "app_a1b2c3",
		Group:                 "app_a1b2c3",
		WorkingDirectory:      "/srv/apps/app_a1b2c3/current",
		EnvironmentFile:       "/etc/platform/secrets/app_a1b2c3.env",
		ServiceType:           "simple",
		ExecStart:             []string{"/srv/apps/app_a1b2c3/current/server", "--port", "10001"},
		CPUQuota:              "100%",
		MemoryHigh:            "450M",
		MemoryMax:             "512M",
		TasksMax:              128,
		OOMPolicy:             "kill",
		ReadWritePaths:        []string{"/srv/apps/app_a1b2c3/shared", "/srv/apps/app_a1b2c3/logs"},
		Restart:               "on-failure",
		RestartSec:            "3s",
		StartLimitIntervalSec: 60,
		StartLimitBurst:       5,
		TimeoutStopSec:        30,
	})
	if err != nil {
		t.Fatalf("RenderUnit failed: %v", err)
	}

	wantBytes, err := os.ReadFile("systemd_unit.golden")
	if err != nil {
		t.Fatalf("read golden file: %v", err)
	}
	want := string(wantBytes)
	if got != want {
		t.Fatalf("systemd unit does not match golden:\n--- GOT ---\n%s\n--- WANT ---\n%s", got, want)
	}
}

func TestNginxSiteMatchesGoldenAndRejectsInjection(t *testing.T) {
	mgr := nginx.NewManager(t.TempDir(), t.TempDir(), nil)
	spec := nginx.SiteSpec{
		AppID:             "app_a1b2c3",
		ServerNames:       []string{"app.example.com", "www.app.example.com"},
		UpstreamKind:      nginx.UpstreamHTTP,
		UpstreamHost:      "127.0.0.1",
		UpstreamPort:      10001,
		TLSEnabled:        true,
		TLSCertPath:       "/etc/platform/certs/app_a1b2c3/fullchain.pem",
		TLSKeyPath:        "/etc/platform/certs/app_a1b2c3/privkey.pem",
		ForceHTTPS:        true,
		HSTSEnabled:       true,
		ACMEChallengeRoot: "/var/www/acme-challenge",
		WebSocketEnabled:  true,
		ProxyReadTimeout:  60,
		ClientMaxBodyMB:   20,
		ExtraHeaders: map[string]string{
			"X-Frame-Options":        "SAMEORIGIN",
			"X-Content-Type-Options": "nosniff",
		},
		StaticLocations: map[string]string{
			"/static/": "/srv/apps/app_a1b2c3/current/static/",
		},
	}

	got, err := mgr.RenderSite(spec)
	if err != nil {
		t.Fatalf("RenderSite failed: %v", err)
	}

	wantBytes, err := os.ReadFile("nginx_site.golden")
	if err != nil {
		t.Fatalf("read nginx golden: %v", err)
	}
	want := string(wantBytes)
	if got != want {
		t.Fatalf("nginx site does not match golden:\n--- GOT ---\n%s\n--- WANT ---\n%s", got, want)
	}

	maliciousPayloads := []string{
		"evil.com;\nreturn 200;",
		"evil.com; include /etc/passwd;",
		"../etc/shadow",
		"app.example.com\x00evil",
		"app.example.com\" {",
		"app.example.com' ;",
		"$(whoami).example.com",
		"a.com\r\nlisten 8080;",
	}

	for _, payload := range maliciousPayloads {
		// Domain injection
		badDomain := spec
		badDomain.ServerNames = []string{payload}
		if _, err := mgr.RenderSite(badDomain); err == nil {
			t.Errorf("expected RenderSite to reject malicious domain %q", payload)
		}

		// Header value injection
		badHeader := spec
		badHeader.ExtraHeaders = map[string]string{"X-Custom": payload}
		if _, err := mgr.RenderSite(badHeader); err == nil {
			t.Errorf("expected RenderSite to reject malicious header value %q", payload)
		}

		// Static path injection
		badPath := spec
		badPath.StaticLocations = map[string]string{"/static/": "/srv/apps/" + payload}
		if _, err := mgr.RenderSite(badPath); err == nil {
			t.Errorf("expected RenderSite to reject malicious static path %q", payload)
		}
	}
}

func FuzzNginxSiteRejectsInjection(f *testing.F) {
	seeds := []string{
		"evil.com;\nreturn 200;",
		"../etc/shadow",
		"foo\x00bar",
		"\"quoted\"",
		"a;b",
		"a\nb",
		"a\rb",
		"a{b}",
		"$(id)",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	mgr := nginx.NewManager(f.TempDir(), f.TempDir(), nil)
	f.Fuzz(func(t *testing.T, input string) {
		hasBad := strings.ContainsAny(input, ";\n\r\x00\"'{}$`\\") || strings.Contains(input, "..")
		if !hasBad {
			return
		}
		spec := nginx.SiteSpec{
			AppID:        "app_a1b2c3",
			ServerNames:  []string{input},
			UpstreamKind: nginx.UpstreamHTTP,
			UpstreamHost: "127.0.0.1",
			UpstreamPort: 10001,
		}
		if _, err := mgr.RenderSite(spec); err == nil {
			t.Fatalf("RenderSite accepted injection domain %q", input)
		}
	})
}

func TestNginxStaticMatchesGolden(t *testing.T) {
	mgr := nginx.NewManager(t.TempDir(), t.TempDir(), nil)
	spec := nginx.SiteSpec{
		AppID:             "app_static1",
		ServerNames:       []string{"docs.example.com", "www.docs.example.com"},
		UpstreamKind:      nginx.UpstreamStatic,
		StaticRoot:        "/srv/apps/app_static1/current/dist",
		SPAFallback:       true,
		EnableCompression: true,
		TLSEnabled:        true,
		TLSCertPath:       "/etc/platform/certs/app_static1/fullchain.pem",
		TLSKeyPath:        "/etc/platform/certs/app_static1/privkey.pem",
		ForceHTTPS:        true,
		HSTSEnabled:       true,
		ACMEChallengeRoot: "/var/www/acme-challenge",
		ClientMaxBodyMB:   10,
		ExtraHeaders: map[string]string{
			"X-Content-Type-Options": "nosniff",
			"X-Frame-Options":        "SAMEORIGIN",
		},
	}

	got, err := mgr.RenderSite(spec)
	if err != nil {
		t.Fatalf("RenderSite(static) failed: %v", err)
	}

	wantBytes, err := os.ReadFile("nginx_static.golden")
	if err != nil {
		t.Fatalf("read nginx_static.golden: %v", err)
	}
	want := string(wantBytes)
	if got != want {
		t.Fatalf("nginx static site does not match golden:\n--- GOT ---\n%s\n--- WANT ---\n%s", got, want)
	}
}

func TestNginxProxyMatchesGolden(t *testing.T) {
	mgr := nginx.NewManager(t.TempDir(), t.TempDir(), nil)
	spec := nginx.SiteSpec{
		AppID:             "app_proxy1",
		ServerNames:       []string{"api.example.com"},
		UpstreamKind:      nginx.UpstreamProxyPool,
		PoolAddresses:     []string{"10.0.1.10:8080", "10.0.1.11:8080"},
		GRPCEnabled:       true,
		RateLimitRPS:      50,
		TLSEnabled:        true,
		TLSCertPath:       "/etc/platform/certs/app_proxy1/fullchain.pem",
		TLSKeyPath:        "/etc/platform/certs/app_proxy1/privkey.pem",
		ForceHTTPS:        true,
		HSTSEnabled:       true,
		ACMEChallengeRoot: "/var/www/acme-challenge",
		ProxyReadTimeout:  90,
		ClientMaxBodyMB:   50,
		ExtraHeaders: map[string]string{
			"X-Content-Type-Options": "nosniff",
			"X-Proxy-Tier":           "edge",
		},
	}

	got, err := mgr.RenderSite(spec)
	if err != nil {
		t.Fatalf("RenderSite(proxy) failed: %v", err)
	}

	wantBytes, err := os.ReadFile("nginx_proxy.golden")
	if err != nil {
		t.Fatalf("read nginx_proxy.golden: %v", err)
	}
	want := string(wantBytes)
	if got != want {
		t.Fatalf("nginx proxy site does not match golden:\n--- GOT ---\n%s\n--- WANT ---\n%s", got, want)
	}

	// Verify HTTP+WebSocket proxy pool also renders cleanly without gRPC.
	wsSpec := spec
	wsSpec.GRPCEnabled = false
	wsSpec.WebSocketEnabled = true
	wsGot, err := mgr.RenderSite(wsSpec)
	if err != nil {
		t.Fatalf("RenderSite(proxy ws) failed: %v", err)
	}
	if !strings.Contains(wsGot, "proxy_pass http://pool_app_proxy1;") {
		t.Errorf("expected proxy_pass http://pool_app_proxy1; in ws proxy output:\n%s", wsGot)
	}
	if !strings.Contains(wsGot, "proxy_set_header Upgrade $http_upgrade;") {
		t.Errorf("expected WebSocket Upgrade header in ws proxy output:\n%s", wsGot)
	}

	// Verify plaintext gRPC (GRPCEnabled && !TLSEnabled) enables http2 on port 80 listeners.
	plainGRPC := nginx.SiteSpec{
		AppID:         "app_grpc_plain",
		ServerNames:   []string{"grpc-plain.example.com"},
		UpstreamKind:  nginx.UpstreamProxyPool,
		PoolAddresses: []string{"10.0.1.10:50051"},
		GRPCEnabled:   true,
		TLSEnabled:    false,
	}
	plainGot, err := mgr.RenderSite(plainGRPC)
	if err != nil {
		t.Fatalf("RenderSite(plaintext grpc) failed: %v", err)
	}
	if !strings.Contains(plainGot, "    listen 80 http2;\n") || !strings.Contains(plainGot, "    listen [::]:80 http2;\n") {
		t.Errorf("expected plaintext gRPC server to emit http2 listeners on port 80:\n%s", plainGot)
	}
	if !strings.Contains(plainGot, "grpc_pass grpc://pool_app_grpc_plain;") {
		t.Errorf("expected grpc_pass in plaintext gRPC output:\n%s", plainGot)
	}

	// Verify plaintext non-gRPC keeps plain port 80 listeners without http2.
	plainHTTP := plainGRPC
	plainHTTP.GRPCEnabled = false
	plainHTTPGot, err := mgr.RenderSite(plainHTTP)
	if err != nil {
		t.Fatalf("RenderSite(plaintext http) failed: %v", err)
	}
	if strings.Contains(plainHTTPGot, "listen 80 http2;") {
		t.Errorf("did not expect http2 on plaintext non-gRPC port 80 listener:\n%s", plainHTTPGot)
	}
}

func TestNginxExtendedFieldsRejectInjection(t *testing.T) {
	mgr := nginx.NewManager(t.TempDir(), t.TempDir(), nil)

	maliciousPayloads := []string{
		"10.0.0.1:8080;\nreturn 200;",
		"10.0.0.1:8080; include /etc/passwd;",
		"10.0.0.1:8080} server {",
		"../etc/shadow",
		"$(whoami):8080",
		"10.0.0.1:8080\x00evil",
	}

	for _, payload := range maliciousPayloads {
		// PoolAddresses injection
		badPool := nginx.SiteSpec{
			AppID:         "app_proxy1",
			ServerNames:   []string{"api.example.com"},
			UpstreamKind:  nginx.UpstreamProxyPool,
			PoolAddresses: []string{"10.0.1.10:8080", payload},
		}
		if _, err := mgr.RenderSite(badPool); err == nil {
			t.Errorf("expected RenderSite to reject malicious PoolAddresses entry %q", payload)
		}

		// StaticLocations key and value injection
		badLocKey := nginx.SiteSpec{
			AppID:           "app_static1",
			ServerNames:     []string{"docs.example.com"},
			UpstreamKind:    nginx.UpstreamStatic,
			StaticRoot:      "/srv/apps/app_static1/current/dist",
			StaticLocations: map[string]string{"/" + payload: "/srv/apps/app_static1/assets/"},
		}
		if _, err := mgr.RenderSite(badLocKey); err == nil {
			t.Errorf("expected RenderSite to reject malicious StaticLocations key %q", payload)
		}

		badLocVal := nginx.SiteSpec{
			AppID:           "app_static1",
			ServerNames:     []string{"docs.example.com"},
			UpstreamKind:    nginx.UpstreamStatic,
			StaticRoot:      "/srv/apps/app_static1/current/dist",
			StaticLocations: map[string]string{"/assets/": "/srv/apps/" + payload},
		}
		if _, err := mgr.RenderSite(badLocVal); err == nil {
			t.Errorf("expected RenderSite to reject malicious StaticLocations value %q", payload)
		}

		// ExtraHeaders key and value injection
		badHdrVal := nginx.SiteSpec{
			AppID:        "app_proxy1",
			ServerNames:  []string{"api.example.com"},
			UpstreamKind: nginx.UpstreamProxyPool,
			PoolAddresses: []string{"10.0.1.10:8080"},
			ExtraHeaders: map[string]string{"X-Custom": payload},
		}
		if _, err := mgr.RenderSite(badHdrVal); err == nil {
			t.Errorf("expected RenderSite to reject malicious ExtraHeaders value %q", payload)
		}

		badHdrKey := nginx.SiteSpec{
			AppID:        "app_proxy1",
			ServerNames:  []string{"api.example.com"},
			UpstreamKind: nginx.UpstreamProxyPool,
			PoolAddresses: []string{"10.0.1.10:8080"},
			ExtraHeaders: map[string]string{payload: "ok"},
		}
		if _, err := mgr.RenderSite(badHdrKey); err == nil {
			t.Errorf("expected RenderSite to reject malicious ExtraHeaders key %q", payload)
		}

		// StaticRoot injection
		badRoot := nginx.SiteSpec{
			AppID:        "app_static1",
			ServerNames:  []string{"docs.example.com"},
			UpstreamKind: nginx.UpstreamStatic,
			StaticRoot:   "/srv/apps/" + payload,
		}
		if _, err := mgr.RenderSite(badRoot); err == nil {
			t.Errorf("expected RenderSite to reject malicious StaticRoot %q", payload)
		}
	}

	// Negative rate limit rejected
	badRate := nginx.SiteSpec{
		AppID:         "app_proxy1",
		ServerNames:   []string{"api.example.com"},
		UpstreamKind:  nginx.UpstreamProxyPool,
		PoolAddresses: []string{"10.0.1.10:8080"},
		RateLimitRPS:  -1,
	}
	if _, err := mgr.RenderSite(badRate); err == nil {
		t.Error("expected RenderSite to reject negative RateLimitRPS")
	}
}

func TestPHPFPMMatchesGolden(t *testing.T) {
	spec := php.FPMPoolSpec{
		ShortID:         "a1b2c3",
		PHPVersion:      "8.3",
		User:            "app_a1b2c3",
		Group:           "app_a1b2c3",
		ListenSocket:    "/run/php-fpm/php8.3-app_a1b2c3.sock",
		ListenOwner:     "app_a1b2c3",
		ListenGroup:     "www-data",
		ListenMode:      "0660",
		MemoryMaxMB:     512,
		PerWorkerMB:     48,
		MaxRequests:     500,
		OpenBasedir:     []string{"/srv/apps/app_a1b2c3/current", "/srv/apps/app_a1b2c3/shared", "/srv/apps/app_a1b2c3/shared/tmp/uploads", "/srv/apps/app_a1b2c3/shared/tmp/sessions"},
		UploadTmpDir:    "/srv/apps/app_a1b2c3/shared/tmp/uploads",
		SessionSavePath: "/srv/apps/app_a1b2c3/shared/tmp/sessions",
		ErrorLogPath:    "/srv/apps/app_a1b2c3/logs/php-fpm.log",
		Extensions:      []string{"redis", "pdo_pgsql", "mbstring", "opcache", "bcmath"},
	}

	got, err := php.RenderFPMPool(spec)
	if err != nil {
		t.Fatalf("RenderFPMPool failed: %v", err)
	}

	wantBytes, err := os.ReadFile("php_fpm_pool.golden")
	if err != nil {
		t.Fatalf("read php_fpm_pool.golden: %v", err)
	}
	want := string(wantBytes)
	if got != want {
		t.Fatalf("php-fpm pool does not match golden:\n--- GOT ---\n%s\n--- WANT ---\n%s", got, want)
	}

	// Verify Rocky 9 socket group variant renders cleanly with listen.group = nginx.
	rockySpec := spec
	rockySpec.ListenGroup = "nginx"
	rockyGot, err := php.RenderFPMPool(rockySpec)
	if err != nil {
		t.Fatalf("RenderFPMPool(rocky) failed: %v", err)
	}
	if !strings.Contains(rockyGot, "listen.group = nginx\n") {
		t.Errorf("expected listen.group = nginx in Rocky 9 FPM pool:\n%s", rockyGot)
	}
}

func TestPHPFPMRejectsInjection(t *testing.T) {
	baseSpec := php.FPMPoolSpec{
		ShortID:         "a1b2c3",
		PHPVersion:      "8.3",
		User:            "app_a1b2c3",
		Group:           "app_a1b2c3",
		ListenSocket:    "/run/php-fpm/php8.3-app_a1b2c3.sock",
		ListenOwner:     "app_a1b2c3",
		ListenGroup:     "www-data",
		ListenMode:      "0660",
		MemoryMaxMB:     512,
		PerWorkerMB:     48,
		OpenBasedir:     []string{"/srv/apps/app_a1b2c3/current", "/srv/apps/app_a1b2c3/shared"},
		UploadTmpDir:    "/srv/apps/app_a1b2c3/shared/tmp/uploads",
		SessionSavePath: "/srv/apps/app_a1b2c3/shared/tmp/sessions",
		ErrorLogPath:    "/srv/apps/app_a1b2c3/logs/php-fpm.log",
		Extensions:      []string{"mbstring", "pdo_pgsql"},
	}

	maliciousPayloads := []string{
		"evil\nuser = root",
		"evil\r\nlisten.mode = 0777",
		"evil;user=root",
		"evil} [root]",
		"../etc/shadow",
		"$(whoami)",
		"evil\x00null",
		"evil[injected]",
	}

	for _, payload := range maliciousPayloads {
		badOpenBasedir := baseSpec
		badOpenBasedir.OpenBasedir = []string{"/srv/apps/" + payload}
		if _, err := php.RenderFPMPool(badOpenBasedir); err == nil {
			t.Errorf("expected RenderFPMPool to reject malicious open_basedir %q", payload)
		}

		badExt := baseSpec
		badExt.Extensions = []string{"mbstring", payload}
		if _, err := php.RenderFPMPool(badExt); err == nil {
			t.Errorf("expected RenderFPMPool to reject malicious extension %q", payload)
		}

		badUpload := baseSpec
		badUpload.UploadTmpDir = "/srv/apps/" + payload
		if _, err := php.RenderFPMPool(badUpload); err == nil {
			t.Errorf("expected RenderFPMPool to reject malicious upload_tmp_dir %q", payload)
		}

		badSession := baseSpec
		badSession.SessionSavePath = "/srv/apps/" + payload
		if _, err := php.RenderFPMPool(badSession); err == nil {
			t.Errorf("expected RenderFPMPool to reject malicious session.save_path %q", payload)
		}

		badSocket := baseSpec
		badSocket.ListenSocket = "/run/php-fpm/" + payload
		if _, err := php.RenderFPMPool(badSocket); err == nil {
			t.Errorf("expected RenderFPMPool to reject malicious listen socket %q", payload)
		}

		badShortID := baseSpec
		badShortID.ShortID = payload
		if _, err := php.RenderFPMPool(badShortID); err == nil {
			t.Errorf("expected RenderFPMPool to reject malicious short_id %q", payload)
		}
	}
}

func FuzzPHPFPMRejectsInjection(f *testing.F) {
	seeds := []string{
		"evil\nuser = root",
		"evil\r\nlisten = 0.0.0.0:9000",
		"evil;comment",
		"evil} [pwn]",
		"../etc/passwd",
		"$(id)",
		"foo\x00bar",
		"/srv/apps/ok:/etc",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, input string) {
		hasBad := strings.ContainsAny(input, ";\n\r\x00\"'{}$`\\[]()=:") || strings.Contains(input, "..")
		if !hasBad {
			return
		}
		spec := php.FPMPoolSpec{
			ShortID:         "a1b2c3",
			PHPVersion:      "8.3",
			ListenGroup:     "www-data",
			MemoryMaxMB:     512,
			OpenBasedir:     []string{"/srv/apps/" + input},
			UploadTmpDir:    "/srv/apps/app_a1b2c3/shared/tmp/uploads",
			SessionSavePath: "/srv/apps/app_a1b2c3/shared/tmp/sessions",
			Extensions:      []string{"mbstring"},
		}
		if _, err := php.RenderFPMPool(spec); err == nil {
			t.Fatalf("RenderFPMPool accepted injection open_basedir %q", input)
		}

		extSpec := spec
		extSpec.OpenBasedir = []string{"/srv/apps/app_a1b2c3/current"}
		extSpec.Extensions = []string{input}
		if _, err := php.RenderFPMPool(extSpec); err == nil {
			t.Fatalf("RenderFPMPool accepted injection extension %q", input)
		}
	})
}
