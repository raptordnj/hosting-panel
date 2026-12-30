package files

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	forbiddenPlatformSecretsPrefix = "/etc/platform/secrets"
	maxPathBytes                   = 4096
	maxSegmentBytes                = 255
)

var (
	// appIDRe permits lowercase alphanumeric identifiers with underscores or hyphens (no dots, slashes, or spaces).
	appIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)
)

// Manager implements kernel-hardened, per-app jailed filesystem operations for node-agent.
type Manager struct {
	baseDir            string
	maxInlineBytes     int64
	maxStreamBytes     int64
	maxHashBytes       int64
	maxArchiveBytes    int64
	maxArchiveFiles    int
	maxSearchDepth     int
	maxSearchFileBytes int64
	chownFn            ChownFunc
	nowFn              func() time.Time
	disableOpenat2     bool
}

// NewManager constructs a File Manager with secure defaults for any unset Config fields.
func NewManager(cfg Config) *Manager {
	baseDir := strings.TrimSpace(cfg.BaseDir)
	if baseDir == "" {
		baseDir = DefaultBaseDir
	}
	maxInline := cfg.MaxInlineBytes
	if maxInline <= 0 {
		maxInline = DefaultMaxInlineBytes
	}
	maxStream := cfg.MaxStreamBytes
	if maxStream <= 0 {
		maxStream = DefaultMaxStreamBytes
	}
	maxHash := cfg.MaxHashBytes
	if maxHash <= 0 {
		maxHash = DefaultMaxHashBytes
	}
	maxArchiveBytes := cfg.MaxArchiveBytes
	if maxArchiveBytes <= 0 {
		maxArchiveBytes = DefaultMaxArchiveBytes
	}
	maxArchiveFiles := cfg.MaxArchiveFiles
	if maxArchiveFiles <= 0 {
		maxArchiveFiles = DefaultMaxArchiveFiles
	}
	maxSearchDepth := cfg.MaxSearchDepth
	if maxSearchDepth <= 0 {
		maxSearchDepth = DefaultMaxSearchDepth
	}
	maxSearchFileBytes := cfg.MaxSearchFileBytes
	if maxSearchFileBytes <= 0 {
		maxSearchFileBytes = DefaultMaxSearchFileBytes
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Manager{
		baseDir:            baseDir,
		maxInlineBytes:     maxInline,
		maxStreamBytes:     maxStream,
		maxHashBytes:       maxHash,
		maxArchiveBytes:    maxArchiveBytes,
		maxArchiveFiles:    maxArchiveFiles,
		maxSearchDepth:     maxSearchDepth,
		maxSearchFileBytes: maxSearchFileBytes,
		chownFn:            cfg.Chown,
		nowFn:              nowFn,
		disableOpenat2:     cfg.DisableOpenat2,
	}
}

// jailHandle holds an open O_DIRECTORY file descriptor pinned to the verified app jail root.
type jailHandle struct {
	fd       int
	rootReal string
	appID    string
	uid      int
	gid      int
}

func (j *jailHandle) Close() error {
	if j == nil || j.fd < 0 {
		return nil
	}
	fd := j.fd
	j.fd = -1
	return unix.Close(fd)
}

func validateAppID(appID string) error {
	if !appIDRe.MatchString(appID) {
		return fmt.Errorf("%w: %q", ErrInvalidAppID, appID)
	}
	return nil
}

func hasControlOrNul(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == 0 || b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

// isForbiddenPlatformPath returns true if p references /etc/platform/secrets in any form.
func isForbiddenPlatformPath(p string) bool {
	if p == "" {
		return false
	}
	cleaned := path.Clean("/" + strings.ReplaceAll(p, "\\", "/"))
	if cleaned == forbiddenPlatformSecretsPrefix || strings.HasPrefix(cleaned, forbiddenPlatformSecretsPrefix+"/") {
		return true
	}
	// Also reject embedded references in raw paths (e.g. "foo/etc/platform/secrets/bar" or exact match).
	if strings.Contains(strings.ReplaceAll(p, "\\", "/"), forbiddenPlatformSecretsPrefix) {
		return true
	}
	return false
}

// validateBaseDir ensures the configured base directory is an absolute, safe, non-secrets directory.
func validateBaseDir(baseDir string) error {
	if strings.TrimSpace(baseDir) == "" {
		return fmt.Errorf("%w: empty base dir", ErrInvalidPath)
	}
	if len(baseDir) > maxPathBytes {
		return fmt.Errorf("%w: base dir exceeds max length", ErrInvalidPath)
	}
	if hasControlOrNul(baseDir) || strings.Contains(baseDir, "\\") {
		return fmt.Errorf("%w: base dir contains forbidden character", ErrInvalidPath)
	}
	if !filepath.IsAbs(baseDir) {
		return fmt.Errorf("%w: base dir must be absolute", ErrInvalidPath)
	}
	for _, seg := range strings.Split(baseDir, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: base dir contains traversal segment", ErrPathEscape)
		}
	}
	if isForbiddenPlatformPath(baseDir) {
		return fmt.Errorf("%w: forbidden platform secrets path", ErrPathEscape)
	}
	return nil
}

// validateRelPath strictly validates a jail-relative path BEFORE normalization.
// It rejects NUL bytes, control characters, backslashes, any ".." segment, and any path
// matching /etc/platform/secrets. Returns the canonical relative path ("" for jail root) and segments.
func validateRelPath(raw string) (string, []string, error) {
	if len(raw) > maxPathBytes {
		return "", nil, fmt.Errorf("%w: path exceeds maximum length", ErrInvalidPath)
	}
	if hasControlOrNul(raw) {
		return "", nil, fmt.Errorf("%w: path contains NUL or control character", ErrInvalidPath)
	}
	if strings.Contains(raw, "\\") {
		if strings.Contains(raw, "..") {
			return "", nil, fmt.Errorf("%w: path traversal with backslash forbidden", ErrPathEscape)
		}
		return "", nil, fmt.Errorf("%w: backslash forbidden in path", ErrInvalidPath)
	}
	if isForbiddenPlatformPath(raw) {
		return "", nil, fmt.Errorf("%w: access to %s is forbidden", ErrPathEscape, forbiddenPlatformSecretsPrefix)
	}

	rawSegments := strings.Split(raw, "/")
	parts := make([]string, 0, len(rawSegments))
	for _, seg := range rawSegments {
		if seg == ".." {
			return "", nil, fmt.Errorf("%w: parent traversal \"..\" is forbidden", ErrPathEscape)
		}
		if seg == "" || seg == "." {
			continue
		}
		if len(seg) > maxSegmentBytes {
			return "", nil, fmt.Errorf("%w: path segment exceeds %d bytes", ErrInvalidPath, maxSegmentBytes)
		}
		parts = append(parts, seg)
	}

	cleanRel := strings.Join(parts, "/")
	if cleanRel != "" && isForbiddenPlatformPath("/"+cleanRel) {
		return "", nil, fmt.Errorf("%w: access to %s is forbidden", ErrPathEscape, forbiddenPlatformSecretsPrefix)
	}
	return cleanRel, parts, nil
}

// validateSingleName validates a single filename segment (e.g. a trash ID).
func validateSingleName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("%w: invalid entry name %q", ErrInvalidPath, name)
	}
	if len(name) > maxSegmentBytes || hasControlOrNul(name) || strings.ContainsAny(name, "/\\") {
		return fmt.Errorf("%w: invalid entry name %q", ErrInvalidPath, name)
	}
	return nil
}

// validateFileMode rejects setuid/setgid/sticky bits (07000 and Go fs.ModeSetuid/Setgid/Sticky)
// as well as any non-permission bits fail-closed.
func validateFileMode(mode fs.FileMode) error {
	if mode&ForbiddenModeMask != 0 || mode&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
		return fmt.Errorf("%w: special mode bits (setuid/setgid/sticky) are forbidden (got %#o)", ErrForbiddenMode, uint32(mode))
	}
	if mode&^fs.ModePerm != 0 {
		return fmt.Errorf("%w: non-permission mode bits are forbidden (got %#o)", ErrForbiddenMode, uint32(mode))
	}
	return nil
}

// isContained verifies candidate is identical to root or strictly beneath root/.
// Root must be a non-root canonical absolute path.
func isContained(root, candidate string) bool {
	rootClean := filepath.Clean(root)
	candClean := filepath.Clean(candidate)
	if rootClean == "" || rootClean == "/" || !filepath.IsAbs(rootClean) || !filepath.IsAbs(candClean) {
		return false
	}
	if candClean == rootClean {
		return true
	}
	return strings.HasPrefix(candClean, rootClean+string(filepath.Separator))
}

// openJailRoot resolves and opens the per-app jail root directory as a pinned O_DIRECTORY FD,
// verifying via both openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS) and EvalSymlinks containment
// that the app directory itself is not an escaping symlink.
func (m *Manager) openJailRoot(jail Jail) (*jailHandle, error) {
	if err := validateAppID(jail.AppID); err != nil {
		return nil, err
	}
	baseDir := strings.TrimSpace(jail.BaseDir)
	if baseDir == "" {
		baseDir = m.baseDir
	}
	if err := validateBaseDir(baseDir); err != nil {
		return nil, err
	}

	baseReal, err := filepath.EvalSymlinks(baseDir)
	if err != nil {
		return nil, mapOSError(err)
	}
	baseReal = filepath.Clean(baseReal)
	if isForbiddenPlatformPath(baseReal) {
		return nil, fmt.Errorf("%w: forbidden platform secrets base dir", ErrPathEscape)
	}

	baseFD, err := unix.Open(baseReal, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, mapOSError(err)
	}
	defer func() { _ = unix.Close(baseFD) }()

	jailFD, jailReal, err := m.openBeneath(baseFD, baseReal, jail.AppID, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}

	// Double-check jail root real path via EvalSymlinks containment.
	evalJail, err := filepath.EvalSymlinks(jailReal)
	if err != nil {
		_ = unix.Close(jailFD)
		return nil, mapOSError(err)
	}
	evalJail = filepath.Clean(evalJail)
	if !isContained(baseReal, evalJail) || evalJail == baseReal || isForbiddenPlatformPath(evalJail) {
		_ = unix.Close(jailFD)
		return nil, fmt.Errorf("%w: jail root %q escapes base %q", ErrPathEscape, evalJail, baseReal)
	}

	return &jailHandle{
		fd:       jailFD,
		rootReal: evalJail,
		appID:    jail.AppID,
		uid:      jail.UID,
		gid:      jail.GID,
	}, nil
}

// openBeneath opens rel strictly beneath dirFD (whose canonical path is dirReal) using
// Linux openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) with O_NOFOLLOW, falling back to
// component-by-component openat(O_NOFOLLOW) if openat2 is unavailable or disabled, AND
// enforcing EvalSymlinks containment on the resulting path.
func (m *Manager) openBeneath(dirFD int, dirReal, rel string, flags int, mode uint32) (int, string, error) {
	cleanRel, parts, err := validateRelPath(rel)
	if err != nil {
		return -1, "", err
	}

	openFlags := flags | unix.O_NOFOLLOW | unix.O_CLOEXEC
	var howMode uint64
	if openFlags&(unix.O_CREAT|unix.O_TMPFILE) != 0 {
		howMode = uint64(mode & 0o777)
	}

	target := cleanRel
	if target == "" {
		target = "."
	}

	var fd int
	useFallback := m.disableOpenat2

	if !useFallback {
		how := &unix.OpenHow{
			Flags:   uint64(openFlags),
			Mode:    howMode,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		}
		fd, err = unix.Openat2(dirFD, target, how)
		if err != nil {
			if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
				useFallback = true
			} else {
				return -1, "", m.classifyOpenError(dirFD, parts, err)
			}
		}
	}

	if useFallback {
		fd, err = m.openBeneathFallback(dirFD, parts, openFlags, uint32(howMode))
		if err != nil {
			return -1, "", err
		}
	}

	fullPath := dirReal
	if cleanRel != "" {
		fullPath = filepath.Join(dirReal, filepath.FromSlash(cleanRel))
	}

	// Defense-in-depth: verify EvalSymlinks containment on the resolved path as well.
	if err := verifyPathContained(dirReal, fullPath); err != nil {
		_ = unix.Close(fd)
		return -1, "", err
	}

	return fd, fullPath, nil
}

// openBeneathFallback walks every path component via openat(O_NOFOLLOW|O_DIRECTORY) so no
// symlink can ever be traversed even when Linux openat2 is unavailable.
func (m *Manager) openBeneathFallback(dirFD int, parts []string, openFlags int, mode uint32) (int, error) {
	if len(parts) == 0 {
		fd, err := unix.Openat(dirFD, ".", openFlags, mode)
		if err != nil {
			return -1, mapOSError(err)
		}
		return fd, nil
	}

	curFD := dirFD
	closeCur := false
	defer func() {
		if closeCur && curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()

	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		nextFD, err := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return -1, classifySegmentOpenError(curFD, seg, err)
		}
		if closeCur {
			_ = unix.Close(curFD)
		}
		curFD = nextFD
		closeCur = true
	}

	last := parts[len(parts)-1]
	fd, err := unix.Openat(curFD, last, openFlags, mode)
	if err != nil {
		return -1, classifySegmentOpenError(curFD, last, err)
	}
	return fd, nil
}

// classifyOpenError turns openat2 errors into domain errors, ensuring any symlink encounter
// (including ENOTDIR on a symlink when O_DIRECTORY is set) fails closed with ErrPathEscape.
func (m *Manager) classifyOpenError(dirFD int, parts []string, openErr error) error {
	if errors.Is(openErr, unix.EXDEV) || errors.Is(openErr, unix.ELOOP) {
		return fmt.Errorf("%w: kernel openat2 rejected path (%v)", ErrPathEscape, openErr)
	}
	if errors.Is(openErr, unix.ENOTDIR) && len(parts) > 0 {
		if m.pathHasSymlinkComponent(dirFD, parts) {
			return fmt.Errorf("%w: symlink traversal forbidden", ErrPathEscape)
		}
	}
	return mapOSError(openErr)
}

func classifySegmentOpenError(parentFD int, seg string, openErr error) error {
	if errors.Is(openErr, unix.EXDEV) || errors.Is(openErr, unix.ELOOP) {
		return fmt.Errorf("%w: symlink traversal forbidden at %q", ErrPathEscape, seg)
	}
	if errors.Is(openErr, unix.ENOTDIR) {
		var st unix.Stat_t
		if err := unix.Fstatat(parentFD, seg, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			if (st.Mode & unix.S_IFMT) == unix.S_IFLNK {
				return fmt.Errorf("%w: symlink traversal forbidden at %q", ErrPathEscape, seg)
			}
		}
	}
	return mapOSError(openErr)
}

func (m *Manager) pathHasSymlinkComponent(dirFD int, parts []string) bool {
	curFD := dirFD
	closeCur := false
	defer func() {
		if closeCur && curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()

	for i, seg := range parts {
		var st unix.Stat_t
		if err := unix.Fstatat(curFD, seg, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return false
		}
		if (st.Mode & unix.S_IFMT) == unix.S_IFLNK {
			return true
		}
		if i == len(parts)-1 {
			return false
		}
		if (st.Mode & unix.S_IFMT) != unix.S_IFDIR {
			return false
		}
		nextFD, err := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return false
		}
		if closeCur {
			_ = unix.Close(curFD)
		}
		curFD = nextFD
		closeCur = true
	}
	return false
}

// verifyPathContained runs EvalSymlinks containment verification as a second independent barrier.
func verifyPathContained(jailRootReal, fullPath string) error {
	if isForbiddenPlatformPath(fullPath) {
		return fmt.Errorf("%w: forbidden platform secrets path", ErrPathEscape)
	}
	resolved, err := filepath.EvalSymlinks(fullPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %v", ErrNotFound, err)
		}
		return fmt.Errorf("%w: symlink verification failed: %v", ErrPathEscape, err)
	}
	resolved = filepath.Clean(resolved)
	if !isContained(jailRootReal, resolved) || isForbiddenPlatformPath(resolved) {
		return fmt.Errorf("%w: resolved path %q escapes jail root %q", ErrPathEscape, resolved, jailRootReal)
	}
	return nil
}

// verifySymlinkContained verifies that a symlink entry inside parentFD (at parentReal/name)
// — including multi-hop chains, intermediate directory symlinks, and dangling targets —
// stays strictly within jailRootReal and never targets /etc/platform/secrets or loops.
// Returns the raw immediate symlink target if contained, or ErrPathEscape otherwise.
func verifySymlinkContained(jailRootReal string, parentFD int, parentReal, name string) (string, error) {
	rawTarget, err := readlinkAt(parentFD, name)
	if err != nil {
		return "", mapOSError(err)
	}
	if hasControlOrNul(rawTarget) || isForbiddenPlatformPath(rawTarget) {
		return "", fmt.Errorf("%w: symlink %q targets forbidden path", ErrPathEscape, name)
	}

	const maxSymlinkHops = 40
	curPath := filepath.Join(parentReal, name)
	if err := resolveChainWithinJail(jailRootReal, curPath, maxSymlinkHops); err != nil {
		return "", err
	}
	return rawTarget, nil
}

// verifyRelocatedSymlinkTarget verifies that placing a symlink with raw target inside dstParentReal
// keeps its resolved destination (including full symlink chain resolution) strictly inside jailRootReal
// and away from /etc/platform/secrets. Prevents relative symlink relocation jail escapes.
func verifyRelocatedSymlinkTarget(jailRootReal, dstParentReal, target string) error {
	if hasControlOrNul(target) || isForbiddenPlatformPath(target) {
		return fmt.Errorf("%w: relocated symlink targets forbidden path", ErrPathEscape)
	}
	var relocatedTarget string
	if filepath.IsAbs(target) {
		relocatedTarget = filepath.Clean(target)
	} else {
		relocatedTarget = filepath.Clean(filepath.Join(dstParentReal, target))
	}
	if !isContained(jailRootReal, relocatedTarget) || isForbiddenPlatformPath(relocatedTarget) {
		return fmt.Errorf("%w: relocated symlink target %q escapes jail root", ErrPathEscape, target)
	}
	const maxSymlinkHops = 40
	return resolveChainWithinJail(jailRootReal, relocatedTarget, maxSymlinkHops)
}

// resolveChainWithinJail resolves every component and symlink hop starting at startPath,
// failing closed with ErrPathEscape if any hop escapes jailRootReal, touches /etc/platform/secrets,
// or exceeds maxHops (symlink loop). Dangling targets are verified to remain strictly inside jailRootReal.
func resolveChainWithinJail(jailRootReal, startPath string, maxHops int) error {
	cur := filepath.Clean(startPath)
	if !isContained(jailRootReal, cur) || isForbiddenPlatformPath(cur) {
		return fmt.Errorf("%w: symlink target %q escapes jail", ErrPathEscape, cur)
	}

	hops := 0
	for {
		rel, err := filepath.Rel(jailRootReal, cur)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%w: symlink target escapes jail", ErrPathEscape)
		}
		if rel == "." {
			return nil
		}

		segments := strings.Split(filepath.ToSlash(rel), "/")
		prefix := jailRootReal
		restarted := false

		for i, seg := range segments {
			if seg == "" || seg == "." {
				continue
			}
			if seg == ".." {
				return fmt.Errorf("%w: symlink traversal escapes jail", ErrPathEscape)
			}
			next := filepath.Join(prefix, seg)
			fi, lstatErr := os.Lstat(next)
			if lstatErr != nil {
				if errors.Is(lstatErr, os.ErrNotExist) {
					// Remaining lexical components do not exist; verify full remaining path stays inside jail.
					rest := filepath.Clean(filepath.Join(append([]string{prefix}, segments[i:]...)...))
					if !isContained(jailRootReal, rest) || isForbiddenPlatformPath(rest) {
						return fmt.Errorf("%w: dangling symlink escapes jail", ErrPathEscape)
					}
					return nil
				}
				return fmt.Errorf("%w: symlink verification failed: %v", ErrPathEscape, lstatErr)
			}

			if fi.Mode()&os.ModeSymlink != 0 {
				hops++
				if hops > maxHops {
					return fmt.Errorf("%w: symlink loop exceeded %d hops", ErrPathEscape, maxHops)
				}
				target, rlErr := os.Readlink(next)
				if rlErr != nil {
					return fmt.Errorf("%w: readlink failed: %v", ErrPathEscape, rlErr)
				}
				if hasControlOrNul(target) || isForbiddenPlatformPath(target) {
					return fmt.Errorf("%w: symlink targets forbidden path", ErrPathEscape)
				}

				var resolvedBase string
				if filepath.IsAbs(target) {
					resolvedBase = filepath.Clean(target)
				} else {
					resolvedBase = filepath.Clean(filepath.Join(prefix, target))
				}
				if !isContained(jailRootReal, resolvedBase) || isForbiddenPlatformPath(resolvedBase) {
					return fmt.Errorf("%w: symlink hop escapes jail root", ErrPathEscape)
				}

				if i+1 < len(segments) {
					cur = filepath.Clean(filepath.Join(append([]string{resolvedBase}, segments[i+1:]...)...))
				} else {
					cur = resolvedBase
				}
				if !isContained(jailRootReal, cur) || isForbiddenPlatformPath(cur) {
					return fmt.Errorf("%w: resolved symlink escapes jail root", ErrPathEscape)
				}
				restarted = true
				break
			}

			prefix = next
		}

		if !restarted {
			return nil
		}
	}
}

func readlinkAt(dirFD int, name string) (string, error) {
	buf := make([]byte, 256)
	for {
		n, err := unix.Readlinkat(dirFD, name, buf)
		if err != nil {
			return "", err
		}
		if n < len(buf) {
			return string(buf[:n]), nil
		}
		if len(buf) >= maxPathBytes*2 {
			return "", fmt.Errorf("%w: symlink target too long", ErrPathEscape)
		}
		buf = make([]byte, len(buf)*2)
	}
}

// openParentDir splits a non-empty canonical relPath into (parentRel, baseName), opens
// parentRel strictly beneath jh.fd, and returns (parentFD, parentReal, baseName).
func (m *Manager) openParentDir(jh *jailHandle, relPath string) (int, string, string, error) {
	cleanRel, parts, err := validateRelPath(relPath)
	if err != nil {
		return -1, "", "", err
	}
	if len(parts) == 0 {
		return -1, "", "", fmt.Errorf("%w: path cannot be jail root", ErrInvalidPath)
	}
	baseName := parts[len(parts)-1]
	parentRel := strings.Join(parts[:len(parts)-1], "/")
	_ = cleanRel
	parentFD, parentReal, err := m.openBeneath(jh.fd, jh.rootReal, parentRel, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return -1, "", "", err
	}
	return parentFD, parentReal, baseName, nil
}

// mkdirAllBeneath ensures relDir exists beneath jh.fd, creating any missing directory
// components with safe permissions and ownership while rejecting any symlink component.
// Returns an open O_DIRECTORY FD to relDir and its canonical absolute path.
func (m *Manager) mkdirAllBeneath(jh *jailHandle, relDir string, dirMode fs.FileMode) (int, string, error) {
	if err := validateFileMode(dirMode); err != nil {
		return -1, "", err
	}
	if dirMode == 0 {
		dirMode = DefaultDirMode
	}
	cleanRel, parts, err := validateRelPath(relDir)
	if err != nil {
		return -1, "", err
	}
	if len(parts) == 0 {
		return m.openBeneath(jh.fd, jh.rootReal, "", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	}

	curFD, curReal, err := m.openBeneath(jh.fd, jh.rootReal, "", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return -1, "", err
	}
	for _, seg := range parts {
		nextFD, nextReal, openErr := m.openBeneath(curFD, curReal, seg, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if openErr == nil {
			_ = unix.Close(curFD)
			curFD = nextFD
			curReal = nextReal
			continue
		}
		if !errors.Is(openErr, ErrNotFound) {
			_ = unix.Close(curFD)
			return -1, "", openErr
		}
		// Create missing segment safely inside curFD.
		if mkErr := unix.Mkdirat(curFD, seg, uint32(dirMode)); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
			_ = unix.Close(curFD)
			return -1, "", mapOSError(mkErr)
		}
		nextFD, nextReal, openErr = m.openBeneath(curFD, curReal, seg, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if openErr != nil {
			_ = unix.Close(curFD)
			return -1, "", openErr
		}
		if err := unix.Fchmod(nextFD, uint32(dirMode)); err != nil {
			_ = unix.Close(nextFD)
			_ = unix.Close(curFD)
			return -1, "", mapOSError(err)
		}
		if err := m.applyOwnershipFD(nextFD, nextReal, jh.uid, jh.gid); err != nil {
			_ = unix.Close(nextFD)
			_ = unix.Close(curFD)
			return -1, "", err
		}
		_ = unix.Fsync(curFD)
		_ = unix.Close(curFD)
		curFD = nextFD
		curReal = nextReal
	}
	_ = cleanRel
	return curFD, curReal, nil
}

// applyOwnershipFD enforces UID/GID ownership via the injected ChownFunc (when set) or
// via kernel Fchown when running as root (gracefully skipped when unprivileged).
func (m *Manager) applyOwnershipFD(fd int, fullPath string, uid, gid int) error {
	if uid <= 0 && gid <= 0 {
		return nil
	}
	effUID := uid
	if effUID <= 0 {
		effUID = -1
	}
	effGID := gid
	if effGID <= 0 {
		effGID = -1
	}
	if m.chownFn != nil {
		return m.chownFn(fullPath, effUID, effGID)
	}
	if os.Geteuid() != 0 {
		return nil
	}
	if err := unix.Fchown(fd, effUID, effGID); err != nil {
		return fmt.Errorf("fchown %s: %w", fullPath, err)
	}
	return nil
}

// applyOwnershipLchown applies ownership without following symlinks (used for recreated internal symlinks).
func (m *Manager) applyOwnershipLchown(fullPath string, uid, gid int) error {
	if uid <= 0 && gid <= 0 {
		return nil
	}
	effUID := uid
	if effUID <= 0 {
		effUID = -1
	}
	effGID := gid
	if effGID <= 0 {
		effGID = -1
	}
	if m.chownFn != nil {
		return m.chownFn(fullPath, effUID, effGID)
	}
	if os.Geteuid() != 0 {
		return nil
	}
	if err := os.Lchown(fullPath, effUID, effGID); err != nil {
		return fmt.Errorf("lchown %s: %w", fullPath, err)
	}
	return nil
}

// createTempFileBeneath creates an exclusive temporary file inside parentFD using openat2/O_NOFOLLOW.
func (m *Manager) createTempFileBeneath(parentFD int, parentReal, prefix string, mode fs.FileMode) (int, string, string, error) {
	for attempt := 0; attempt < 16; attempt++ {
		suffix, err := randomHex(8)
		if err != nil {
			return -1, "", "", fmt.Errorf("generate temp suffix: %w", err)
		}
		tmpName := prefix + suffix + ".tmp"
		fd, fullPath, err := m.openBeneath(
			parentFD,
			parentReal,
			tmpName,
			unix.O_CREAT|unix.O_EXCL|unix.O_RDWR,
			uint32(mode&fs.ModePerm),
		)
		if err == nil {
			return fd, tmpName, fullPath, nil
		}
		if errors.Is(err, ErrAlreadyExists) {
			continue
		}
		return -1, "", "", err
	}
	return -1, "", "", fmt.Errorf("%w: failed to allocate unique temp file", ErrAlreadyExists)
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func mapOSError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrPathEscape) ||
		errors.Is(err, ErrInvalidPath) ||
		errors.Is(err, ErrInvalidAppID) ||
		errors.Is(err, ErrForbiddenMode) ||
		errors.Is(err, ErrFileTooLarge) ||
		errors.Is(err, ErrArchiveTooLarge) ||
		errors.Is(err, ErrArchiveSlip) ||
		errors.Is(err, ErrUnsupportedFormat) ||
		errors.Is(err, ErrNotFound) ||
		errors.Is(err, ErrAlreadyExists) ||
		errors.Is(err, ErrIsDirectory) ||
		errors.Is(err, ErrNotDirectory) ||
		errors.Is(err, ErrTrashNotFound) {
		return err
	}
	switch {
	case errors.Is(err, unix.ENOENT), errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	case errors.Is(err, unix.EEXIST), errors.Is(err, os.ErrExist):
		return fmt.Errorf("%w: %v", ErrAlreadyExists, err)
	case errors.Is(err, unix.EISDIR):
		return fmt.Errorf("%w: %v", ErrIsDirectory, err)
	case errors.Is(err, unix.ENOTDIR):
		return fmt.Errorf("%w: %v", ErrNotDirectory, err)
	case errors.Is(err, unix.EXDEV), errors.Is(err, unix.ELOOP), errors.Is(err, syscall.ELOOP):
		return fmt.Errorf("%w: %v", ErrPathEscape, err)
	default:
		return err
	}
}
