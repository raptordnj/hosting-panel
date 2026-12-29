package golden_test

import (
	"os"
	"strings"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/agent/nginx"
	"github.com/hosting-panel/hosting-panel/internal/agent/systemd"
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
