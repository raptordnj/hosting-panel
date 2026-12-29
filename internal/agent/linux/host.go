package linux

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	// ErrInvalidEnvKey indicates an environment variable key failed strict validation.
	ErrInvalidEnvKey = errors.New("invalid environment variable key")
	// ErrInvalidEnvValue indicates an environment variable value contains forbidden control characters.
	ErrInvalidEnvValue = errors.New("invalid environment variable value")
	// ErrInvalidPath indicates an invalid or unsafe filesystem path.
	ErrInvalidPath = errors.New("invalid filesystem path")
	// ErrInvalidAppID indicates an application identifier failed strict allowlist validation.
	ErrInvalidAppID = errors.New("invalid app id")
	// ErrHardQuotaUnsupported indicates kernel project quotas are not configured on this node.
	ErrHardQuotaUnsupported = errors.New("kernel project quota hook is not configured")

	envKeyRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	appIDRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{2,31}$`)
)

// HostManager manages atomic Linux filesystem operations for tenant applications.
type HostManager struct{}

// NewHostManager constructs a HostManager.
func NewHostManager() *HostManager {
	return &HostManager{}
}

// WriteSecretsAtomic validates environment keys/values and writes a sorted 0640
// KEY=VALUE secrets file atomically via temp file + fsync + rename(2).
func (h *HostManager) WriteSecretsAtomic(path string, uid, gid int, env map[string]string) error {
	if err := validateSafePath(path); err != nil {
		return err
	}

	keys := make([]string, 0, len(env))
	for k, v := range env {
		if !envKeyRe.MatchString(k) {
			return fmt.Errorf("%w: %q", ErrInvalidEnvKey, k)
		}
		if strings.ContainsAny(v, "\n\r\x00") {
			return fmt.Errorf("%w: value for %q contains forbidden control character", ErrInvalidEnvValue, k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(env[k])
		b.WriteByte('\n')
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create secrets parent dir: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".secrets-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp secrets file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	// Enforce 0640 BEFORE writing any secret material to disk.
	if err := tmp.Chmod(0o640); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp secrets file: %w", err)
	}
	if _, err := tmp.WriteString(b.String()); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp secrets file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp secrets file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp secrets file: %w", err)
	}

	// Re-assert mode and optionally apply ownership when running as root.
	if err := os.Chmod(tmpPath, 0o640); err != nil {
		return fmt.Errorf("re-chmod temp secrets file: %w", err)
	}
	if os.Geteuid() == 0 && (uid >= 0 || gid >= 0) {
		if err := os.Chown(tmpPath, uid, gid); err != nil {
			return fmt.Errorf("chown temp secrets file: %w", err)
		}
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("atomic rename secrets file: %w", err)
	}
	cleanup = false

	// Best-effort parent directory sync for durability.
	if dirFile, err := os.Open(dir); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}
	return nil
}

// FlipSymlinkAtomic creates a temporary symlink in linkPath's parent directory
// and atomically swaps it over linkPath using rename(2).
func (h *HostManager) FlipSymlinkAtomic(linkPath, target string) error {
	if err := validateSafePath(linkPath); err != nil {
		return fmt.Errorf("linkPath: %w", err)
	}
	if err := validateSafePath(target); err != nil {
		return fmt.Errorf("target: %w", err)
	}

	dir := filepath.Dir(linkPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create symlink parent dir: %w", err)
	}

	suffix, err := randomHex(8)
	if err != nil {
		return fmt.Errorf("generate temp symlink suffix: %w", err)
	}
	tmpLink := filepath.Join(dir, ".symlink-"+suffix+".tmp")

	if err := os.Symlink(target, tmpLink); err != nil {
		return fmt.Errorf("create temp symlink: %w", err)
	}
	if err := os.Rename(tmpLink, linkPath); err != nil {
		_ = os.Remove(tmpLink)
		return fmt.Errorf("atomic symlink rename: %w", err)
	}
	return nil
}

// EnsureAppDirs creates the 0750 application root and its releases, shared, and logs subdirectories.
func (h *HostManager) EnsureAppDirs(root, appID string, uid, gid int) error {
	if err := validateSafePath(root); err != nil {
		return fmt.Errorf("root: %w", err)
	}
	if !appIDRe.MatchString(appID) {
		return fmt.Errorf("%w: %q", ErrInvalidAppID, appID)
	}

	base := filepath.Join(root, appID)
	dirs := []string{
		base,
		filepath.Join(base, "releases"),
		filepath.Join(base, "shared"),
		filepath.Join(base, "logs"),
	}

	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return fmt.Errorf("mkdir %s: %w", d, err)
		}
		if err := os.Chmod(d, 0o750); err != nil {
			return fmt.Errorf("chmod 0750 %s: %w", d, err)
		}
		if os.Geteuid() == 0 && (uid >= 0 || gid >= 0) {
			if err := os.Chown(d, uid, gid); err != nil {
				return fmt.Errorf("chown %s: %w", d, err)
			}
		}
	}
	return nil
}

// QuotaUsage summarizes measured disk usage against a configured limit.
type QuotaUsage struct {
	BytesUsed   int64
	LimitBytes  int64
	PercentUsed float64
	Warning85   bool
	Exceeded    bool
}

// QuotaEnforcer measures per-application disk usage and optionally configures hard kernel quotas.
type QuotaEnforcer interface {
	MeasureUsage(ctx context.Context, dir string) (int64, error)
	CheckQuota(ctx context.Context, dir string, limitBytes int64) (QuotaUsage, error)
	SetHardLimit(ctx context.Context, dir string, limitBytes int64) error
}

// PrjQuotaHook is an optional kernel project-quota callback (XFS/ext4 prjquota).
type PrjQuotaHook func(ctx context.Context, dir string, limitBytes int64) error

// SoftQuotaEnforcer implements directory-walking disk accounting with an optional prjquota hook.
type SoftQuotaEnforcer struct {
	prjQuotaHook PrjQuotaHook
}

// NewSoftQuotaEnforcer creates a SoftQuotaEnforcer with an optional kernel prjquota hook.
func NewSoftQuotaEnforcer(hook PrjQuotaHook) *SoftQuotaEnforcer {
	return &SoftQuotaEnforcer{prjQuotaHook: hook}
}

// MeasureUsage sums regular file sizes under dir without following symlinks.
func (q *SoftQuotaEnforcer) MeasureUsage(ctx context.Context, dir string) (int64, error) {
	if err := validateSafePath(dir); err != nil {
		return 0, err
	}
	var total int64
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 || d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("measure disk usage %s: %w", dir, err)
	}
	return total, nil
}

// CheckQuota measures directory usage and evaluates 85% warning and hard limit thresholds.
func (q *SoftQuotaEnforcer) CheckQuota(ctx context.Context, dir string, limitBytes int64) (QuotaUsage, error) {
	if limitBytes <= 0 {
		return QuotaUsage{}, fmt.Errorf("%w: limitBytes must be positive", ErrInvalidPath)
	}
	used, err := q.MeasureUsage(ctx, dir)
	if err != nil {
		return QuotaUsage{}, err
	}
	pct := (float64(used) / float64(limitBytes)) * 100.0
	return QuotaUsage{
		BytesUsed:   used,
		LimitBytes:  limitBytes,
		PercentUsed: pct,
		Warning85:   pct >= 85.0,
		Exceeded:    used > limitBytes,
	}, nil
}

// SetHardLimit delegates to the optional kernel prjquota hook if present.
func (q *SoftQuotaEnforcer) SetHardLimit(ctx context.Context, dir string, limitBytes int64) error {
	if err := validateSafePath(dir); err != nil {
		return err
	}
	if q.prjQuotaHook == nil {
		return ErrHardQuotaUnsupported
	}
	return q.prjQuotaHook(ctx, dir, limitBytes)
}

func validateSafePath(p string) error {
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidPath)
	}
	if strings.ContainsAny(p, "\x00\n\r") {
		return fmt.Errorf("%w: contains forbidden control character", ErrInvalidPath)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: path traversal not allowed", ErrInvalidPath)
		}
	}
	return nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
