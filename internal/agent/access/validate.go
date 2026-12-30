package access

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	osexec "os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"

	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
	"golang.org/x/crypto/ssh"
)

var (
	// ErrInvalidUsername indicates a username failed strict format or reserved-name checks.
	ErrInvalidUsername = errors.New("access: invalid username")
	// ErrInvalidPath indicates an unsafe or non-absolute filesystem path.
	ErrInvalidPath = errors.New("access: invalid filesystem path")
	// ErrInvalidSubpath indicates an unsafe relative subpath (traversal, NUL, or control chars).
	ErrInvalidSubpath = errors.New("access: invalid subpath")
	// ErrInvalidCIDR indicates a malformed IP CIDR prefix.
	ErrInvalidCIDR = errors.New("access: invalid IP CIDR")
	// ErrInvalidSSHKey indicates a malformed, unsupported, or unsafe SSH public key.
	ErrInvalidSSHKey = errors.New("access: invalid SSH public key")
	// ErrInvalidConfig indicates an invalid configuration specification.
	ErrInvalidConfig = errors.New("access: invalid configuration")
	// ErrValidationFailed indicates external daemon config validation (sshd -t / proftpd -t) failed.
	ErrValidationFailed = errors.New("access: configuration validation failed")
	// ErrInvalidPassword indicates a missing, plaintext, or unsupported password hash.
	ErrInvalidPassword = errors.New("access: invalid password hash")
	// ErrInvalidCommand indicates an unsafe command or shell binary invocation was attempted.
	ErrInvalidCommand = errors.New("access: invalid command")
	// ErrSessionClosed indicates an operation was attempted on a closed PTY session.
	ErrSessionClosed = errors.New("access: session closed")
	// ErrIdleTimeout indicates a PTY session was terminated due to inactivity.
	ErrIdleTimeout = errors.New("access: session idle timeout")
	// ErrSessionNotFound indicates the requested PTY session ID does not exist.
	ErrSessionNotFound = errors.New("access: session not found")
)

const (
	// MinRSABits is the minimum accepted RSA public key modulus size in bits.
	MinRSABits = 2048
	// MaxSSHKeyCommentLen caps optional SSH public key comments.
	MaxSSHKeyCommentLen = 256
)

var (
	usernameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,31}$`)
	gecosRe    = regexp.MustCompile(`^[a-zA-Z0-9._@ -]{0,64}$`)
	envKeyRe   = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	termNameRe = regexp.MustCompile(`^[a-zA-Z0-9._+-]{1,64}$`)

	reservedUsernames = map[string]struct{}{
		"root":          {},
		"admin":         {},
		"www-data":      {},
		"hosting-panel": {},
		"postgres":      {},
		"sshd":          {},
		"nobody":        {},
		"daemon":        {},
		"sudo":          {},
		"wheel":         {},
	}

	forbiddenShellBinaries = map[string]struct{}{
		"sh":   {},
		"bash": {},
		"dash": {},
		"ash":  {},
		"zsh":  {},
		"ksh":  {},
		"csh":  {},
		"tcsh": {},
		"fish": {},
	}

	allowedSSHKeyTypes = map[string]struct{}{
		"ssh-ed25519":        {},
		"ssh-rsa":            {},
		"ecdsa-sha2-nistp256": {},
		"ecdsa-sha2-nistp384": {},
		"ecdsa-sha2-nistp521": {},
	}
)

// CommandRunner executes host administrative commands strictly using argv slices
// with zero shell concatenation.
type CommandRunner interface {
	Run(ctx context.Context, binary string, args ...string) ([]byte, error)
}

// CommandRunnerFunc adapts a plain function to CommandRunner.
type CommandRunnerFunc func(ctx context.Context, binary string, args ...string) ([]byte, error)

// Run invokes the wrapped function.
func (f CommandRunnerFunc) Run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	return f(ctx, binary, args...)
}

// ExecCommandRunner is the default production CommandRunner backed by os/exec
// with fail-closed binary/argv validation and zero shell invocation.
type ExecCommandRunner struct{}

// NewExecCommandRunner returns a production argv-only CommandRunner.
func NewExecCommandRunner() *ExecCommandRunner {
	return &ExecCommandRunner{}
}

// Run validates binary and args and executes the command directly via os/exec.
func (r *ExecCommandRunner) Run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateCommandArgv(binary, args); err != nil {
		return nil, err
	}
	cmd := osexec.CommandContext(ctx, binary, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("exec %s: %w", binary, err)
	}
	return out, nil
}

// AgentExecAdapter adapts internal/agent/exec.Runner to CommandRunner.
type AgentExecAdapter struct {
	Runner agentexec.Runner
}

// Run executes binary with args through the wrapped agentexec.Runner and captures combined output.
func (a *AgentExecAdapter) Run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	if a == nil || a.Runner == nil {
		return nil, fmt.Errorf("%w: nil underlying runner", ErrInvalidCommand)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateCommandArgv(binary, args); err != nil {
		return nil, err
	}
	var mu sync.Mutex
	var buf bytes.Buffer
	sink := agentexec.LogSinkFunc(func(_ string, data []byte) {
		mu.Lock()
		buf.Write(data)
		mu.Unlock()
	})
	err := a.Runner.Run(ctx, agentexec.CmdSpec{
		Binary: binary,
		Args:   append([]string(nil), args...),
	}, sink)
	return buf.Bytes(), err
}

func validateCommandArgv(binary string, args []string) error {
	if strings.TrimSpace(binary) == "" || binary != strings.TrimSpace(binary) {
		return fmt.Errorf("%w: empty or padded binary name", ErrInvalidCommand)
	}
	for _, r := range binary {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return fmt.Errorf("%w: unsafe character in binary %q", ErrInvalidCommand, binary)
		}
	}
	if hasDotDotSegment(binary) {
		return fmt.Errorf("%w: path traversal in binary %q", ErrInvalidCommand, binary)
	}
	if strings.Contains(binary, "/") && !filepath.IsAbs(binary) {
		return fmt.Errorf("%w: relative binary path %q is forbidden", ErrInvalidCommand, binary)
	}
	base := strings.ToLower(filepath.Base(binary))
	if _, forbidden := forbiddenShellBinaries[base]; forbidden {
		return fmt.Errorf("%w: shell binary %q is forbidden", ErrInvalidCommand, binary)
	}
	for i, arg := range args {
		if strings.ContainsRune(arg, '\x00') {
			return fmt.Errorf("%w: arg[%d] contains NUL byte", ErrInvalidCommand, i)
		}
	}
	return nil
}

// ChownFunc applies UID/GID ownership to a filesystem path.
type ChownFunc func(path string, uid, gid int) error

func defaultChown(p string, uid, gid int) error {
	if os.Geteuid() == 0 && (uid >= 0 || gid >= 0) {
		return os.Chown(p, uid, gid)
	}
	return nil
}

// ValidateUsername enforces strict Linux access username syntax and forbids reserved accounts.
func ValidateUsername(username string) error {
	if !usernameRe.MatchString(username) {
		return fmt.Errorf("%w: %q must match ^[a-z][a-z0-9_-]{2,31}$", ErrInvalidUsername, username)
	}
	if _, reserved := reservedUsernames[username]; reserved {
		return fmt.Errorf("%w: %q is a reserved system username", ErrInvalidUsername, username)
	}
	return nil
}

// ValidateAbsPath validates an absolute filesystem path, forbidding NUL, control characters, and traversal.
func ValidateAbsPath(p string) error {
	if p == "" || p != strings.TrimSpace(p) {
		return fmt.Errorf("%w: path must be non-empty without surrounding whitespace", ErrInvalidPath)
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%w: %q must be absolute", ErrInvalidPath, p)
	}
	if containsControlChar(p) {
		return fmt.Errorf("%w: %q contains forbidden control characters", ErrInvalidPath, p)
	}
	if hasDotDotSegment(p) {
		return fmt.Errorf("%w: %q contains path traversal", ErrInvalidPath, p)
	}
	return nil
}

// ValidateDirectivePath validates an absolute path safe for embedding in sshd_config and ProFTPD files.
func ValidateDirectivePath(p string) error {
	if err := ValidateAbsPath(p); err != nil {
		return err
	}
	if strings.ContainsAny(p, " \t\"'#:;\\") {
		return fmt.Errorf("%w: %q contains characters unsafe for daemon configuration", ErrInvalidPath, p)
	}
	return nil
}

// ValidateSubpath validates and normalizes a relative subpath inside an application root.
// It rejects "..", NUL bytes, ASCII control characters, backslashes, and config-unsafe delimiters.
// Returns "" for root ("", "/", ".") or a clean relative path without leading/trailing slashes.
func ValidateSubpath(sub string) (string, error) {
	if containsControlChar(sub) {
		return "", fmt.Errorf("%w: contains NUL or control character", ErrInvalidSubpath)
	}
	if strings.ContainsAny(sub, " \t\"'#:;\\") {
		return "", fmt.Errorf("%w: %q contains forbidden character", ErrInvalidSubpath, sub)
	}
	if hasDotDotSegment(sub) {
		return "", fmt.Errorf("%w: %q contains path traversal", ErrInvalidSubpath, sub)
	}
	if sub == "" || sub == "/" || sub == "." {
		return "", nil
	}
	cleaned := path.Clean("/" + sub)
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "." || cleaned == "" {
		return "", nil
	}
	if hasDotDotSegment(cleaned) {
		return "", fmt.Errorf("%w: %q escapes root", ErrInvalidSubpath, sub)
	}
	return cleaned, nil
}

// ResolveWithinRoot joins an absolute root and validated subpath, verifying strict lexical containment.
func ResolveWithinRoot(root, subpath string) (string, error) {
	if err := ValidateDirectivePath(root); err != nil {
		return "", err
	}
	normSub, err := ValidateSubpath(subpath)
	if err != nil {
		return "", err
	}
	cleanRoot := filepath.Clean(root)
	if normSub == "" {
		return cleanRoot, nil
	}
	target := filepath.Join(cleanRoot, filepath.FromSlash(normSub))
	rel, err := filepath.Rel(cleanRoot, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("%w: %q escapes root %q", ErrInvalidSubpath, subpath, root)
	}
	return target, nil
}

// ValidateCIDR validates a strict IPv4 or IPv6 CIDR prefix and returns its canonical masked prefix.
func ValidateCIDR(cidr string) (netip.Prefix, error) {
	if cidr == "" || cidr != strings.TrimSpace(cidr) || containsControlChar(cidr) {
		return netip.Prefix{}, fmt.Errorf("%w: %q", ErrInvalidCIDR, cidr)
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%w: %q: %v", ErrInvalidCIDR, cidr, err)
	}
	if !prefix.IsValid() || prefix.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%w: %q", ErrInvalidCIDR, cidr)
	}
	return prefix.Masked(), nil
}

// ValidateCIDRs validates, canonicalizes, deduplicates, and deterministically sorts IP CIDRs.
func ValidateCIDRs(cidrs []string) ([]string, error) {
	if len(cidrs) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(cidrs))
	out := make([]string, 0, len(cidrs))
	for _, raw := range cidrs {
		prefix, err := ValidateCIDR(raw)
		if err != nil {
			return nil, err
		}
		canon := prefix.String()
		if _, dup := seen[canon]; !dup {
			seen[canon] = struct{}{}
			out = append(out, canon)
		}
	}
	sort.Strings(out)
	return out, nil
}

// SSHPublicKey represents a validated, normalized OpenSSH public key with its SHA-256 fingerprint.
type SSHPublicKey struct {
	Type        string
	KeyBase64   string
	Comment     string
	Fingerprint string
	Authorized  string
}

// ParseAndValidateSSHPublicKey strictly validates an OpenSSH public key string,
// enforces the allowed key-type set (ssh-ed25519, ssh-rsa >= 2048-bit, ecdsa-sha2-*),
// forbids authorized_keys options and multi-line injection, and computes the real
// OpenSSH SHA-256 fingerprint (SHA256:<raw-std-base64>).
func ParseAndValidateSSHPublicKey(raw string) (SSHPublicKey, error) {
	// Allow at most one trailing LF (common from .pub files), then forbid all control chars.
	s := strings.TrimSuffix(raw, "\n")
	if strings.TrimSpace(s) == "" {
		return SSHPublicKey{}, fmt.Errorf("%w: empty public key", ErrInvalidSSHKey)
	}
	if containsControlChar(s) {
		return SSHPublicKey{}, fmt.Errorf("%w: key contains forbidden control or newline characters", ErrInvalidSSHKey)
	}

	fields := strings.Fields(s)
	if len(fields) < 2 {
		return SSHPublicKey{}, fmt.Errorf("%w: expected '<type> <base64> [comment]'", ErrInvalidSSHKey)
	}

	keyType := fields[0]
	if _, ok := allowedSSHKeyTypes[keyType]; !ok {
		return SSHPublicKey{}, fmt.Errorf("%w: unsupported key type %q (allowed: ssh-ed25519, ssh-rsa, ecdsa-sha2-*)", ErrInvalidSSHKey, keyType)
	}

	rawBlob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return SSHPublicKey{}, fmt.Errorf("%w: invalid base64 payload: %v", ErrInvalidSSHKey, err)
	}
	if len(rawBlob) == 0 {
		return SSHPublicKey{}, fmt.Errorf("%w: empty base64 payload", ErrInvalidSSHKey)
	}

	pubKey, err := ssh.ParsePublicKey(rawBlob)
	if err != nil {
		return SSHPublicKey{}, fmt.Errorf("%w: malformed SSH public key wire payload: %v", ErrInvalidSSHKey, err)
	}
	if pubKey.Type() != keyType {
		return SSHPublicKey{}, fmt.Errorf("%w: key type header %q does not match wire payload type %q", ErrInvalidSSHKey, keyType, pubKey.Type())
	}

	if keyType == "ssh-rsa" {
		cryptoKey, ok := pubKey.(ssh.CryptoPublicKey)
		if !ok {
			return SSHPublicKey{}, fmt.Errorf("%w: unable to inspect RSA key strength", ErrInvalidSSHKey)
		}
		rsaPub, ok := cryptoKey.CryptoPublicKey().(*rsa.PublicKey)
		if !ok || rsaPub.N.BitLen() < MinRSABits {
			bits := 0
			if ok && rsaPub != nil && rsaPub.N != nil {
				bits = rsaPub.N.BitLen()
			}
			return SSHPublicKey{}, fmt.Errorf("%w: RSA key size %d bits is below minimum %d bits", ErrInvalidSSHKey, bits, MinRSABits)
		}
	}

	comment := ""
	if len(fields) > 2 {
		comment = strings.Join(fields[2:], " ")
		if len(comment) > MaxSSHKeyCommentLen {
			return SSHPublicKey{}, fmt.Errorf("%w: comment exceeds %d characters", ErrInvalidSSHKey, MaxSSHKeyCommentLen)
		}
		if containsControlChar(comment) {
			return SSHPublicKey{}, fmt.Errorf("%w: comment contains control characters", ErrInvalidSSHKey)
		}
	}

	marshaled := pubKey.Marshal()
	sum := sha256.Sum256(marshaled)
	fingerprint := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	canonB64 := base64.StdEncoding.EncodeToString(marshaled)
	authorized := keyType + " " + canonB64
	if comment != "" {
		authorized += " " + comment
	}

	return SSHPublicKey{
		Type:        keyType,
		KeyBase64:   canonB64,
		Comment:     comment,
		Fingerprint: fingerprint,
		Authorized:  authorized,
	}, nil
}

func containsControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// writeStagedFile creates a temp file in dir with mode set BEFORE writing data, fsyncs, and closes it.
func writeStagedFile(dir, pattern string, data []byte, mode os.FileMode, chown ChownFunc, uid, gid int) (string, error) {
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return "", err
	}
	if chown != nil {
		if err := chown(tmpPath, uid, gid); err != nil {
			return "", err
		}
	}
	cleanup = false
	return tmpPath, nil
}

// promoteFileAtomic renames stagedPath to dstPath, falling back to an atomic
// temp-file write in dstPath's directory if they reside on different filesystems (EXDEV).
func promoteFileAtomic(stagedPath, dstPath string, mode os.FileMode) error {
	if err := os.Rename(stagedPath, dstPath); err != nil {
		if !errors.Is(err, syscall.EXDEV) {
			return err
		}
		data, rerr := os.ReadFile(stagedPath)
		if rerr != nil {
			return rerr
		}
		tmpInDst, werr := writeStagedFile(filepath.Dir(dstPath), ".promote-*.tmp", data, mode, nil, -1, -1)
		if werr != nil {
			return werr
		}
		if rerr := os.Rename(tmpInDst, dstPath); rerr != nil {
			_ = os.Remove(tmpInDst)
			return rerr
		}
		_ = os.Remove(stagedPath)
	}
	if dirFile, err := os.Open(filepath.Dir(dstPath)); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}
	return nil
}
