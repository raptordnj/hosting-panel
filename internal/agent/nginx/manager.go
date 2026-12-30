package nginx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
)

// Manager renders, stages, validates, atomically promotes, and reloads platform-managed Nginx sites.
type Manager struct {
	StagingDir  string
	LiveDir     string
	NginxBinary string
	Runner      agentexec.Runner
}

// NewManager creates an Nginx Manager operating on isolated staging and managed live drop-in directories.
func NewManager(stagingDir, liveDir string, runner agentexec.Runner) *Manager {
	if stagingDir == "" {
		stagingDir = "/var/lib/hosting-panel/nginx-staging"
	}
	if liveDir == "" {
		liveDir = "/etc/nginx/conf.d/platform-managed"
	}
	return &Manager{
		StagingDir:  stagingDir,
		LiveDir:     liveDir,
		NginxBinary: "nginx",
		Runner:      runner,
	}
}

// RenderSite sanitizes spec and renders a deterministic Nginx drop-in server block.
func (m *Manager) RenderSite(spec SiteSpec) (string, error) {
	return renderSite(spec)
}

// StageAndValidate writes content into StagingDir and validates it with `nginx -t`
// against an isolated wrapper config, never touching LiveDir if validation fails.
func (m *Manager) StageAndValidate(ctx context.Context, appID, content string) (string, error) {
	if !appIDRe.MatchString(appID) {
		return "", fmt.Errorf("%w: invalid app_id %q", ErrInvalidSiteSpec, appID)
	}
	if strings.ContainsRune(content, '\x00') {
		return "", fmt.Errorf("%w: config content contains NUL byte", ErrInvalidSiteSpec)
	}
	if err := os.MkdirAll(m.StagingDir, 0o750); err != nil {
		return "", fmt.Errorf("create staging dir: %w", err)
	}

	stagedPath := filepath.Join(m.StagingDir, appID+".conf")
	if err := writeFileAtomic(stagedPath, []byte(content), 0o644); err != nil {
		return "", fmt.Errorf("write staged nginx site: %w", err)
	}

	wrapperPath := filepath.Join(m.StagingDir, appID+".test.conf")
	pidPath := filepath.Join(m.StagingDir, appID+".test.pid")
	errLogPath := filepath.Join(m.StagingDir, appID+".test.err.log")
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

	if m.Runner == nil {
		return stagedPath, nil
	}

	bin := m.NginxBinary
	if bin == "" {
		bin = "nginx"
	}

	var mu sync.Mutex
	var outBuf bytes.Buffer
	sink := agentexec.LogSinkFunc(func(_ string, data []byte) {
		mu.Lock()
		outBuf.Write(data)
		mu.Unlock()
	})

	err := m.Runner.Run(ctx, agentexec.CmdSpec{
		Binary: bin,
		Args:   []string{"-t", "-c", wrapperPath},
	}, sink)
	if err != nil {
		_ = os.Remove(stagedPath)
		detail := strings.TrimSpace(outBuf.String())
		if detail != "" {
			return "", fmt.Errorf("nginx -t failed (%s): %w", detail, err)
		}
		return "", fmt.Errorf("nginx -t failed: %w", err)
	}

	return stagedPath, nil
}

// PromoteAndReload atomically promotes a validated staged config into LiveDir via rename(2)
// and triggers `nginx -s reload` via argv-only exec.
func (m *Manager) PromoteAndReload(ctx context.Context, appID, stagedPath string) error {
	if !appIDRe.MatchString(appID) {
		return fmt.Errorf("%w: invalid app_id %q", ErrInvalidSiteSpec, appID)
	}

	cleanStaging, err := filepath.Abs(m.StagingDir)
	if err != nil {
		return fmt.Errorf("resolve staging dir: %w", err)
	}
	cleanStaged, err := filepath.Abs(stagedPath)
	if err != nil {
		return fmt.Errorf("resolve staged path: %w", err)
	}
	rel, err := filepath.Rel(cleanStaging, cleanStaged)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return fmt.Errorf("%w: staged path %q is outside staging directory", ErrInvalidSiteSpec, stagedPath)
	}

	if err := os.MkdirAll(m.LiveDir, 0o755); err != nil {
		return fmt.Errorf("create live nginx dir: %w", err)
	}
	livePath := filepath.Join(m.LiveDir, appID+".conf")

	if err := os.Rename(cleanStaged, livePath); err != nil {
		// Fall back cleanly on cross-device link (EXDEV) while preserving atomic rename into LiveDir.
		if errors.Is(err, syscall.EXDEV) {
			data, rerr := os.ReadFile(cleanStaged)
			if rerr != nil {
				return fmt.Errorf("read staged config: %w", rerr)
			}
			if werr := writeFileAtomic(livePath, data, 0o644); werr != nil {
				return fmt.Errorf("atomic promote across devices: %w", werr)
			}
			_ = os.Remove(cleanStaged)
		} else {
			return fmt.Errorf("atomic promote nginx config: %w", err)
		}
	}

	if m.Runner == nil {
		return nil
	}
	bin := m.NginxBinary
	if bin == "" {
		bin = "nginx"
	}
	if err := m.Runner.Run(ctx, agentexec.CmdSpec{
		Binary: bin,
		Args:   []string{"-s", "reload"},
	}, nil); err != nil {
		return fmt.Errorf("nginx -s reload: %w", err)
	}
	return nil
}

// RemoveAndReload deletes a managed site config from LiveDir (idempotently returning removed=false
// if already absent) and, when a file was removed and Runner is configured, validates with `nginx -t`
// and reloads Nginx via argv-only exec.
func (m *Manager) RemoveAndReload(ctx context.Context, appID string) (string, bool, error) {
	if !appIDRe.MatchString(appID) {
		return "", false, fmt.Errorf("%w: invalid app_id %q", ErrInvalidSiteSpec, appID)
	}
	livePath := filepath.Join(m.LiveDir, appID+".conf")
	err := os.Remove(livePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return livePath, false, nil
		}
		return "", false, fmt.Errorf("remove nginx config: %w", err)
	}
	if m.Runner == nil {
		return livePath, true, nil
	}
	bin := m.NginxBinary
	if bin == "" {
		bin = "nginx"
	}
	if err := m.Runner.Run(ctx, agentexec.CmdSpec{
		Binary: bin,
		Args:   []string{"-t"},
	}, nil); err != nil {
		return "", true, fmt.Errorf("nginx -t after remove: %w", err)
	}
	if err := m.Runner.Run(ctx, agentexec.CmdSpec{
		Binary: bin,
		Args:   []string{"-s", "reload"},
	}, nil); err != nil {
		return "", true, fmt.Errorf("nginx -s reload after remove: %w", err)
	}
	return livePath, true, nil
}

// AccessLogEntry represents a structured Nginx JSON access log record.
type AccessLogEntry struct {
	Timestamp           string
	AppID               string
	Host                string
	Method              string
	URI                 string
	Status              int
	BytesSent           int64
	RequestTimeSec      float64
	UpstreamResponseSec float64
	RemoteAddr          string
	UserAgent           string
}

type rawAccessLogEntry struct {
	Timestamp           string          `json:"ts"`
	AppID               string          `json:"app_id"`
	Host                string          `json:"host"`
	Method              string          `json:"method"`
	URI                 string          `json:"uri"`
	Status              int             `json:"status"`
	BytesSent           int64           `json:"bytes_sent"`
	RequestTimeSec      json.RawMessage `json:"request_time"`
	UpstreamResponseSec json.RawMessage `json:"upstream_response_time"`
	RemoteAddr          string          `json:"remote_addr"`
	UserAgent           string          `json:"user_agent"`
}

// ParseAccessLogLine parses a single Nginx JSON access log line.
func ParseAccessLogLine(line []byte) (AccessLogEntry, error) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return AccessLogEntry{}, errors.New("empty access log line")
	}

	var raw rawAccessLogEntry
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return AccessLogEntry{}, fmt.Errorf("decode nginx access log JSON: %w", err)
	}
	if raw.Method == "" || raw.Status <= 0 {
		return AccessLogEntry{}, errors.New("access log line missing required method or status")
	}

	reqTime, err := parseFlexibleFloat(raw.RequestTimeSec)
	if err != nil {
		return AccessLogEntry{}, fmt.Errorf("parse request_time: %w", err)
	}
	upstreamTime, err := parseFlexibleFloat(raw.UpstreamResponseSec)
	if err != nil {
		return AccessLogEntry{}, fmt.Errorf("parse upstream_response_time: %w", err)
	}

	return AccessLogEntry{
		Timestamp:           raw.Timestamp,
		AppID:               raw.AppID,
		Host:                raw.Host,
		Method:              raw.Method,
		URI:                 raw.URI,
		Status:              raw.Status,
		BytesSent:           raw.BytesSent,
		RequestTimeSec:      reqTime,
		UpstreamResponseSec: upstreamTime,
		RemoteAddr:          raw.RemoteAddr,
		UserAgent:           raw.UserAgent,
	}, nil
}

func parseFlexibleFloat(raw json.RawMessage) (float64, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" || s == `""` || s == `"-"` {
		return 0, nil
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) {
		unq, err := strconv.Unquote(s)
		if err != nil {
			return 0, err
		}
		unq = strings.TrimSpace(unq)
		if unq == "" || unq == "-" {
			return 0, nil
		}
		// Nginx can emit comma-separated upstream timings on retries; sum them.
		var total float64
		for _, part := range strings.Split(unq, ",") {
			part = strings.TrimSpace(part)
			if part == "" || part == "-" {
				continue
			}
			v, err := strconv.ParseFloat(part, 64)
			if err != nil {
				return 0, err
			}
			total += v
		}
		return total, nil
	}
	return strconv.ParseFloat(s, 64)
}

func writeFileAtomic(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".nginx-*.tmp")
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
