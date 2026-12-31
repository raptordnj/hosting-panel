package docker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	defaultDockerClientMaxBodyMB = 128
	maxDockerClientMaxBodyMB     = 2048
	defaultDockerProxyTimeoutSec = 60
)

// NginxVhostSpec specifies a hardened Nginx reverse proxy drop-in for a Docker app.
type NginxVhostSpec struct {
	AppID               string
	Domain              string
	HostPort            int
	ClientMaxBodyMB     int
	ProxyReadTimeoutSec int
	TLS                 *TLSConfig
}

// RenderDockerNginxVhost validates spec fail-closed and renders a hardened Nginx drop-in
// proxying server_name <domain> to http://127.0.0.1:<host_port>.
func RenderDockerNginxVhost(spec NginxVhostSpec) (string, error) {
	if err := ValidateAppID(spec.AppID); err != nil {
		return "", err
	}
	if err := ValidateDomain(spec.Domain); err != nil {
		return "", err
	}
	if err := ValidatePort(spec.HostPort, true); err != nil {
		return "", err
	}

	maxBodyMB := spec.ClientMaxBodyMB
	if maxBodyMB == 0 {
		maxBodyMB = defaultDockerClientMaxBodyMB
	}
	if maxBodyMB < 1 || maxBodyMB > maxDockerClientMaxBodyMB {
		return "", validationErr("invalid client_max_body_mb %d: must be within 1..%d", maxBodyMB, maxDockerClientMaxBodyMB)
	}

	readTimeout := spec.ProxyReadTimeoutSec
	if readTimeout == 0 {
		readTimeout = defaultDockerProxyTimeoutSec
	}
	if readTimeout < 1 || readTimeout > 3600 {
		return "", validationErr("invalid proxy_read_timeout_sec %d: must be within 1..3600", readTimeout)
	}

	tlsEnabled := spec.TLS != nil && spec.TLS.Enabled
	if tlsEnabled {
		if err := validateNginxTLSPath(spec.TLS.CertPath, "tls.cert_path"); err != nil {
			return "", err
		}
		if err := validateNginxTLSPath(spec.TLS.KeyPath, "tls.key_path"); err != nil {
			return "", err
		}
	}

	var b strings.Builder
	b.WriteString("# Managed by hosting-panel docker-apps (app_id: " + spec.AppID + ") - DO NOT EDIT MANUALLY\n")

	if tlsEnabled && spec.TLS.ForceHTTPS {
		b.WriteString("server {\n")
		b.WriteString("    listen 80;\n")
		b.WriteString("    listen [::]:80;\n")
		b.WriteString("    server_name " + spec.Domain + ";\n")
		b.WriteString("\n    location / {\n")
		b.WriteString("        return 301 https://$host$request_uri;\n")
		b.WriteString("    }\n")
		b.WriteString("}\n\n")
	}

	b.WriteString("server {\n")
	if tlsEnabled {
		b.WriteString("    listen 443 ssl http2;\n")
		b.WriteString("    listen [::]:443 ssl http2;\n")
	} else {
		b.WriteString("    listen 80;\n")
		b.WriteString("    listen [::]:80;\n")
	}
	b.WriteString("    server_name " + spec.Domain + ";\n")

	if tlsEnabled {
		b.WriteString("\n    ssl_certificate " + spec.TLS.CertPath + ";\n")
		b.WriteString("    ssl_certificate_key " + spec.TLS.KeyPath + ";\n")
		b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
		b.WriteString("    add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n")
	}

	b.WriteString("\n    client_max_body_size " + strconv.Itoa(maxBodyMB) + "m;\n")
	b.WriteString("\n    add_header X-Frame-Options \"SAMEORIGIN\" always;\n")
	b.WriteString("    add_header X-Content-Type-Options \"nosniff\" always;\n")

	b.WriteString("\n    location / {\n")
	b.WriteString("        proxy_pass http://127.0.0.1:" + strconv.Itoa(spec.HostPort) + ";\n")
	b.WriteString("        proxy_http_version 1.1;\n")
	b.WriteString("        proxy_set_header Host $host;\n")
	b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
	b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
	b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
	b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
	b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
	b.WriteString("        proxy_read_timeout " + strconv.Itoa(readTimeout) + "s;\n")
	b.WriteString("    }\n")
	b.WriteString("}\n")

	return b.String(), nil
}

func validateNginxTLSPath(p, field string) error {
	if p == "" || !filepath.IsAbs(p) {
		return validationErr("%s must be an absolute path", field)
	}
	if hasControlChars(p) || hasShellMeta(p) || strings.ContainsAny(p, " \t\n\r") || hasPathTraversal(p) {
		return validationErr("%s %q contains forbidden characters or traversal", field, p)
	}
	cleaned := filepath.Clean(p)
	if cleaned == "/etc/platform/secrets" || strings.HasPrefix(cleaned, "/etc/platform/secrets/") {
		return validationErr("%s %q must not reference /etc/platform/secrets", field, p)
	}
	resolved, err := resolvePathFailClosed(cleaned)
	if err != nil {
		return validationErr("%s %q cannot be safely resolved: %v", field, p, err)
	}
	if resolved == "/etc/platform/secrets" || strings.HasPrefix(resolved, "/etc/platform/secrets/") {
		return validationErr("%s %q resolves to forbidden path /etc/platform/secrets", field, p)
	}
	return nil
}

// StageAndReloadNginx stages content to <NginxStagingDir>/docker-<app_id>.conf.tmp,
// runs `nginx -t` against an isolated wrapper (skipped in DryRunOS), atomically promotes
// to <NginxManagedDir>/docker-<app_id>.conf, and executes `nginx -s reload` (skipped in DryRunOS).
// On `nginx -t` failure, the bad staged file is removed and any existing live vhost is untouched.
func StageAndReloadNginx(ctx context.Context, cfg Config, appID, content string) (string, error) {
	c := cfg.withDefaults()
	if err := ValidateAppID(appID); err != nil {
		return "", err
	}
	if strings.ContainsRune(content, '\x00') {
		return "", validationErr("nginx config contains NUL byte")
	}
	if err := os.MkdirAll(c.NginxStagingDir, 0o750); err != nil {
		return "", fmt.Errorf("create nginx staging dir: %w", err)
	}
	if err := os.MkdirAll(c.NginxManagedDir, 0o755); err != nil {
		return "", fmt.Errorf("create nginx managed dir: %w", err)
	}

	stagedPath := filepath.Join(c.NginxStagingDir, "docker-"+appID+".conf.tmp")
	if err := writeFileAtomic(stagedPath, []byte(content), 0o644); err != nil {
		return "", fmt.Errorf("write staged nginx vhost: %w", err)
	}

	if !c.DryRunOS {
		wrapperPath := filepath.Join(c.NginxStagingDir, "docker-"+appID+".test.conf")
		pidPath := filepath.Join(c.NginxStagingDir, "docker-"+appID+".test.pid")
		errLogPath := filepath.Join(c.NginxStagingDir, "docker-"+appID+".test.err.log")
		wrapperContent := fmt.Sprintf(
			"pid %s;\nerror_log %s;\nevents {}\nhttp {\n    include %s;\n}\n",
			pidPath, errLogPath, stagedPath,
		)
		if err := writeFileAtomic(wrapperPath, []byte(wrapperContent), 0o644); err != nil {
			_ = os.Remove(stagedPath)
			return "", fmt.Errorf("write nginx test wrapper: %w", err)
		}
		defer func() {
			_ = os.Remove(wrapperPath)
			_ = os.Remove(pidPath)
			_ = os.Remove(errLogPath)
		}()

		res, err := c.Runner.Run(ctx, CommandSpec{
			Binary: c.NginxBinary,
			Args:   []string{"-t", "-c", wrapperPath},
		})
		if err != nil {
			_ = os.Remove(stagedPath)
			detail := strings.TrimSpace(res.Stderr)
			if detail == "" {
				detail = strings.TrimSpace(res.Stdout)
			}
			if detail != "" {
				return "", fmt.Errorf("nginx -t rejected staged config (%s): %w", detail, err)
			}
			return "", fmt.Errorf("nginx -t rejected staged config: %w", err)
		}
	}

	livePath := filepath.Join(c.NginxManagedDir, "docker-"+appID+".conf")
	if err := os.Rename(stagedPath, livePath); err != nil {
		if errors.Is(err, syscall.EXDEV) {
			data, rerr := os.ReadFile(stagedPath)
			if rerr != nil {
				_ = os.Remove(stagedPath)
				return "", fmt.Errorf("read staged nginx vhost: %w", rerr)
			}
			if werr := writeFileAtomic(livePath, data, 0o644); werr != nil {
				_ = os.Remove(stagedPath)
				return "", fmt.Errorf("atomic promote nginx vhost: %w", werr)
			}
			_ = os.Remove(stagedPath)
		} else {
			_ = os.Remove(stagedPath)
			return "", fmt.Errorf("promote staged nginx vhost: %w", err)
		}
	}

	if !c.DryRunOS {
		res, err := c.Runner.Run(ctx, CommandSpec{
			Binary: c.NginxBinary,
			Args:   []string{"-s", "reload"},
		})
		if err != nil {
			detail := strings.TrimSpace(res.Stderr)
			if detail != "" {
				return livePath, fmt.Errorf("nginx -s reload failed (%s): %w", detail, err)
			}
			return livePath, fmt.Errorf("nginx -s reload failed: %w", err)
		}
	}

	return livePath, nil
}

// RemoveDockerNginxVhost removes <NginxManagedDir>/docker-<app_id>.conf if present,
// then validates (`nginx -t`) and reloads Nginx (skipped in DryRunOS).
func RemoveDockerNginxVhost(ctx context.Context, cfg Config, appID string) (string, bool, error) {
	c := cfg.withDefaults()
	if err := ValidateAppID(appID); err != nil {
		return "", false, err
	}
	livePath := filepath.Join(c.NginxManagedDir, "docker-"+appID+".conf")
	if err := os.Remove(livePath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return livePath, false, nil
		}
		return "", false, fmt.Errorf("remove docker nginx vhost: %w", err)
	}
	if !c.DryRunOS {
		if res, err := c.Runner.Run(ctx, CommandSpec{
			Binary: c.NginxBinary,
			Args:   []string{"-t"},
		}); err != nil {
			detail := strings.TrimSpace(res.Stderr)
			if detail != "" {
				return livePath, true, fmt.Errorf("nginx -t after remove failed (%s): %w", detail, err)
			}
			return livePath, true, fmt.Errorf("nginx -t after remove failed: %w", err)
		}
		if res, err := c.Runner.Run(ctx, CommandSpec{
			Binary: c.NginxBinary,
			Args:   []string{"-s", "reload"},
		}); err != nil {
			detail := strings.TrimSpace(res.Stderr)
			if detail != "" {
				return livePath, true, fmt.Errorf("nginx -s reload after remove failed (%s): %w", detail, err)
			}
			return livePath, true, fmt.Errorf("nginx -s reload after remove failed: %w", err)
		}
	}
	return livePath, true, nil
}

func writeFileAtomic(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".docker-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}
