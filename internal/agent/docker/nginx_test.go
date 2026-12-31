package docker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderDockerNginxVhostGoldenHTTP(t *testing.T) {
	got, err := RenderDockerNginxVhost(NginxVhostSpec{
		AppID:    "shop-api",
		Domain:   "api.shop.example.com",
		HostPort: 18080,
	})
	if err != nil {
		t.Fatalf("RenderDockerNginxVhost: %v", err)
	}

	want := `# Managed by hosting-panel docker-apps (app_id: shop-api) - DO NOT EDIT MANUALLY
server {
    listen 80;
    listen [::]:80;
    server_name api.shop.example.com;

    client_max_body_size 128m;

    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;

    location / {
        proxy_pass http://127.0.0.1:18080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 60s;
    }
}
`
	if got != want {
		t.Fatalf("rendered HTTP vhost mismatch:\n--- GOT ---\n%s\n--- WANT ---\n%s", got, want)
	}
}

func TestRenderDockerNginxVhostGoldenTLS(t *testing.T) {
	got, err := RenderDockerNginxVhost(NginxVhostSpec{
		AppID:           "shop-api",
		Domain:          "api.shop.example.com",
		HostPort:        18443,
		ClientMaxBodyMB: 256,
		TLS: &TLSConfig{
			Enabled:    true,
			CertPath:   "/etc/letsencrypt/live/api.shop.example.com/fullchain.pem",
			KeyPath:    "/etc/letsencrypt/live/api.shop.example.com/privkey.pem",
			ForceHTTPS: true,
		},
	})
	if err != nil {
		t.Fatalf("RenderDockerNginxVhost TLS: %v", err)
	}

	for _, mustContain := range []string{
		"return 301 https://$host$request_uri;",
		"listen 443 ssl http2;",
		"ssl_certificate /etc/letsencrypt/live/api.shop.example.com/fullchain.pem;",
		"ssl_certificate_key /etc/letsencrypt/live/api.shop.example.com/privkey.pem;",
		"ssl_protocols TLSv1.2 TLSv1.3;",
		"Strict-Transport-Security",
		"client_max_body_size 256m;",
		"proxy_pass http://127.0.0.1:18443;",
	} {
		if !strings.Contains(got, mustContain) {
			t.Errorf("expected TLS vhost to contain %q:\n%s", mustContain, got)
		}
	}

	// Reject /etc/platform/secrets or symlink into /etc/platform/secrets in TLS paths.
	if _, err := RenderDockerNginxVhost(NginxVhostSpec{
		AppID:    "shop-api",
		Domain:   "api.shop.example.com",
		HostPort: 18443,
		TLS: &TLSConfig{
			Enabled:  true,
			CertPath: "/etc/platform/secrets/cert.pem",
			KeyPath:  "/etc/ssl/private/key.pem",
		},
	}); err == nil {
		t.Fatal("expected TLS cert under /etc/platform/secrets to be rejected")
	}

	tlsTmp := t.TempDir()
	secLink := filepath.Join(tlsTmp, "cert.pem")
	if err := os.Symlink("/etc/platform/secrets", secLink); err != nil {
		t.Fatal(err)
	}
	danglingCert := filepath.Join(tlsTmp, "dangling.pem")
	if err := os.Symlink("/nonexistent/tls/cert.pem", danglingCert); err != nil {
		t.Fatal(err)
	}
	validKey := filepath.Join(tlsTmp, "key.pem")
	if err := os.WriteFile(validKey, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RenderDockerNginxVhost(NginxVhostSpec{
		AppID:    "shop-api",
		Domain:   "api.shop.example.com",
		HostPort: 18443,
		TLS: &TLSConfig{
			Enabled:  true,
			CertPath: filepath.Join(secLink, "app.env"),
			KeyPath:  validKey,
		},
	}); err == nil {
		t.Fatal("expected symlink TLS cert pointing into /etc/platform/secrets to be rejected")
	}
	if _, err := RenderDockerNginxVhost(NginxVhostSpec{
		AppID:    "shop-api",
		Domain:   "api.shop.example.com",
		HostPort: 18443,
		TLS: &TLSConfig{
			Enabled:  true,
			CertPath: danglingCert,
			KeyPath:  validKey,
		},
	}); err == nil {
		t.Fatal("expected dangling symlink TLS cert to fail closed")
	}
}

func TestStageAndReloadNginxSuccessAndBadConfigRejection(t *testing.T) {
	root := t.TempDir()
	managedDir := filepath.Join(root, "managed")
	stagingDir := filepath.Join(root, "staging")
	if err := os.MkdirAll(managedDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Successful staging, `nginx -t`, atomic promotion, and `nginx -s reload`.
	var calls []CommandSpec
	okRunner := &mockCommandRunner{
		runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
			calls = append(calls, spec)
			return CommandResult{ExitCode: 0}, nil
		},
	}
	cfg := Config{
		NginxManagedDir: managedDir,
		NginxStagingDir: stagingDir,
		NginxBinary:     "nginx",
		Runner:          okRunner,
	}

	vhostV1, err := RenderDockerNginxVhost(NginxVhostSpec{
		AppID:    "web-app",
		Domain:   "v1.example.com",
		HostPort: 18081,
	})
	if err != nil {
		t.Fatal(err)
	}

	livePath, err := StageAndReloadNginx(context.Background(), cfg, "web-app", vhostV1)
	if err != nil {
		t.Fatalf("StageAndReloadNginx v1: %v", err)
	}
	wantLive := filepath.Join(managedDir, "docker-web-app.conf")
	if livePath != wantLive {
		t.Fatalf("livePath = %q, want %q", livePath, wantLive)
	}
	gotLive, err := os.ReadFile(livePath)
	if err != nil || string(gotLive) != vhostV1 {
		t.Fatalf("live vhost mismatch: err=%v content=%q", err, string(gotLive))
	}
	if len(calls) != 2 || calls[0].Args[0] != "-t" || calls[1].Args[0] != "-s" || calls[1].Args[1] != "reload" {
		t.Fatalf("unexpected nginx invocations: %+v", calls)
	}

	// 2. Bad config rejected by `nginx -t`: removes bad staged file, preserves live v1 vhost, skips reload!
	var failCalls []CommandSpec
	failRunner := &mockCommandRunner{
		runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
			failCalls = append(failCalls, spec)
			if len(spec.Args) > 0 && spec.Args[0] == "-t" {
				return CommandResult{ExitCode: 1, Stderr: "nginx: [emerg] unexpected end of file"}, errors.New("exit status 1")
			}
			return CommandResult{ExitCode: 0}, nil
		},
	}
	cfgFail := cfg
	cfgFail.Runner = failRunner

	_, err = StageAndReloadNginx(context.Background(), cfgFail, "web-app", "server { broken syntax")
	if err == nil {
		t.Fatal("expected StageAndReloadNginx to fail when nginx -t fails")
	}

	// Staged file MUST be removed.
	stagedTmp := filepath.Join(stagingDir, "docker-web-app.conf.tmp")
	if _, statErr := os.Stat(stagedTmp); !os.IsNotExist(statErr) {
		t.Fatalf("expected bad staged file %s to be deleted, stat err=%v", stagedTmp, statErr)
	}
	// Existing live vhost MUST remain 100% intact.
	stillLive, err := os.ReadFile(livePath)
	if err != nil || string(stillLive) != vhostV1 {
		t.Fatalf("existing live vhost was corrupted! err=%v got=%q", err, string(stillLive))
	}
	// Reload MUST NOT have been invoked.
	if len(failCalls) != 1 || failCalls[0].Args[0] != "-t" {
		t.Fatalf("expected only nginx -t call on failure, got %+v", failCalls)
	}

	// 3. RemoveDockerNginxVhost removes live vhost and reloads; second remove is idempotent.
	var rmCalls []CommandSpec
	cfg.Runner = &mockCommandRunner{
		runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
			rmCalls = append(rmCalls, spec)
			return CommandResult{ExitCode: 0}, nil
		},
	}
	_, removed, err := RemoveDockerNginxVhost(context.Background(), cfg, "web-app")
	if err != nil || !removed {
		t.Fatalf("RemoveDockerNginxVhost = (removed=%v, err=%v)", removed, err)
	}
	if _, statErr := os.Stat(livePath); !os.IsNotExist(statErr) {
		t.Fatalf("expected live vhost removed, stat err=%v", statErr)
	}
	if len(rmCalls) != 2 || rmCalls[0].Args[0] != "-t" || rmCalls[1].Args[0] != "-s" {
		t.Fatalf("unexpected nginx calls after remove: %+v", rmCalls)
	}

	_, removedAgain, err := RemoveDockerNginxVhost(context.Background(), cfg, "web-app")
	if err != nil || removedAgain {
		t.Fatalf("expected idempotent second remove (false, nil), got (%v, %v)", removedAgain, err)
	}
}
