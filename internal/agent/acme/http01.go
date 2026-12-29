package acme

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var http01TokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// HTTP01ChallengeSolver presents and cleans up RFC 8555 HTTP-01 challenge tokens.
type HTTP01ChallengeSolver interface {
	Present(ctx context.Context, domain, token, keyAuth string) error
	CleanUp(ctx context.Context, domain, token string) error
}

// ValidateToken strictly validates an ACME challenge token against ^[A-Za-z0-9_-]{16,128}$,
// rejecting path separators, traversal sequences, NUL bytes, whitespace, and empty values.
func ValidateToken(token string) error {
	if !http01TokenRe.MatchString(token) || strings.Contains(token, "..") {
		return fmt.Errorf("%w: token must match ^[A-Za-z0-9_-]{16,128}$", ErrInvalidToken)
	}
	return nil
}

// HTTP01Solver atomically writes and removes HTTP-01 challenge responses under
// <webroot>/.well-known/acme-challenge/<token>.
type HTTP01Solver struct {
	webroot string
}

// NewHTTP01Solver creates a traversal-safe HTTP-01 filesystem solver rooted at webroot.
func NewHTTP01Solver(webroot string) (*HTTP01Solver, error) {
	if err := validateSafeDirPath(webroot); err != nil {
		return nil, fmt.Errorf("webroot: %w", err)
	}
	absRoot, err := filepath.Abs(webroot)
	if err != nil {
		return nil, fmt.Errorf("resolve webroot: %w", err)
	}
	return &HTTP01Solver{webroot: absRoot}, nil
}

// ChallengeDir returns <webroot>/.well-known/acme-challenge.
func (s *HTTP01Solver) ChallengeDir() string {
	return filepath.Join(s.webroot, ".well-known", "acme-challenge")
}

// ChallengePath validates token and returns the confined challenge file path.
func (s *HTTP01Solver) ChallengePath(token string) (string, error) {
	if err := ValidateToken(token); err != nil {
		return "", err
	}
	chalDir := s.ChallengeDir()
	target := filepath.Join(chalDir, token)

	rel, err := filepath.Rel(chalDir, target)
	if err != nil || rel != token || strings.ContainsAny(rel, `/\`) || strings.Contains(rel, "..") {
		return "", fmt.Errorf("%w: challenge target escapes challenge directory", ErrInvalidToken)
	}
	return target, nil
}

// Present atomically writes keyAuth to <webroot>/.well-known/acme-challenge/<token>
// with 0644 permissions using a temp file + Chmod(0644) + Sync + os.Rename.
func (s *HTTP01Solver) Present(ctx context.Context, _ string, token, keyAuth string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	target, err := s.ChallengePath(token)
	if err != nil {
		return err
	}
	if keyAuth == "" || hasControlBytes(keyAuth) {
		return fmt.Errorf("%w: invalid key authorization content", ErrInvalidToken)
	}

	chalDir := s.ChallengeDir()
	if info, statErr := os.Lstat(chalDir); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: challenge directory must not be a symlink", ErrInvalidPath)
	}
	if err := os.MkdirAll(chalDir, 0o755); err != nil {
		return fmt.Errorf("create acme challenge dir: %w", err)
	}

	if err := writeFileAtomic(target, []byte(keyAuth), 0o644, false); err != nil {
		return fmt.Errorf("write http-01 challenge file: %w", err)
	}
	return nil
}

// CleanUp removes <webroot>/.well-known/acme-challenge/<token> cleanly,
// ignoring missing files while rejecting unsafe tokens.
func (s *HTTP01Solver) CleanUp(ctx context.Context, _ string, token string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	target, err := s.ChallengePath(token)
	if err != nil {
		return err
	}
	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove http-01 challenge file: %w", err)
	}
	return nil
}

func validateSafeDirPath(p string) error {
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("%w: empty directory path", ErrInvalidPath)
	}
	if hasControlBytes(p) {
		return fmt.Errorf("%w: directory path contains control bytes", ErrInvalidPath)
	}
	for _, seg := range strings.Split(filepath.ToSlash(p), "/") {
		if seg == ".." {
			return fmt.Errorf("%w: path traversal not allowed", ErrInvalidPath)
		}
	}
	return nil
}

func writeFileAtomic(dst string, data []byte, mode os.FileMode, chmodBeforeWrite bool) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".acme-*.tmp")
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

	if chmodBeforeWrite {
		if err := tmp.Chmod(mode); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if !chmodBeforeWrite {
		if err := tmp.Chmod(mode); err != nil {
			_ = tmp.Close()
			return err
		}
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

	// Best-effort parent directory sync for durability.
	if dirFile, err := os.Open(dir); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}
	return nil
}
