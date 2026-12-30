package access

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	// DefaultSSHConfigPath is the managed OpenSSH drop-in configuration path.
	DefaultSSHConfigPath = "/etc/ssh/sshd_config.d/50-hosting-panel-access.conf"
	// DefaultSFTPStartDir is the default chrooted SFTP initial working directory.
	DefaultSFTPStartDir = "/site"
	// DefaultSSHService is the default systemd service name on Debian/Ubuntu.
	DefaultSSHService = "ssh"
	// DefaultSSHFallbackService is the fallback systemd service name on RHEL/Rocky/AlmaLinux.
	DefaultSSHFallbackService = "sshd"
)

// AccessMode selects whether a managed OpenSSH account gets chrooted SFTP or scoped SSH.
type AccessMode string

const (
	// AccessModeSFTP restricts the account to chrooted internal-sftp with all forwarding disabled.
	AccessModeSFTP AccessMode = "sftp"
	// AccessModeSSH grants a scoped SSH shell account with safe forwarding defaults.
	AccessModeSSH AccessMode = "ssh"
)

var allowedLoginShells = map[string]struct{}{
	"/usr/sbin/nologin": {},
	"/sbin/nologin":     {},
	"/bin/false":        {},
	"/bin/bash":         {},
	"/bin/sh":           {},
}

// SSHUserConfig describes a single OpenSSH Match User access policy.
type SSHUserConfig struct {
	Username           string
	Mode               AccessMode
	ChrootDir          string   // Required when Mode == AccessModeSFTP.
	StartSubdir        string   // Optional initial directory inside ChrootDir; defaults to "/site".
	KeyOnly            bool     // Enforces PasswordAuthentication no + KbdInteractiveAuthentication no.
	AllowPasswordAuth  bool     // Explicitly emits PasswordAuthentication yes when true (mutually exclusive with KeyOnly).
	AllowTCPForwarding bool     // False by default (emits AllowTcpForwarding no).
	AllowedCIDRs       []string // Optional IP CIDR allowlist enforced via negated Match Address DenyUsers.
	MaxSessions        int      // Optional MaxSessions cap (> 0).
}

// SystemUserSpec describes a host Linux user account managed via useradd/usermod.
type SystemUserSpec struct {
	Username string
	UID      int    // Optional (>0) explicit UID.
	GID      int    // Optional (>0) explicit primary GID.
	HomeDir  string // Required safe absolute home directory.
	Shell    string // Allowlisted login shell (defaults to /usr/sbin/nologin).
	Comment  string // Optional GECOS comment.
	Create   bool   // Pass -m (create home) when true, -M (no create home) when false on useradd.
	Locked   bool   // Lock account password (-L) on usermod.
}

// SSHManager manages OpenSSH drop-in configuration, atomic validation/reload,
// authorized_keys synchronization, and Linux user provisioning via strict argv slices.
type SSHManager struct {
	ConfigPath      string
	StagingDir      string
	SSHDBinary      string
	SystemctlBinary string
	UseraddBinary   string
	UsermodBinary   string
	ServiceName     string
	FallbackService string
	Runner          CommandRunner
	Chown           ChownFunc
}

// NewSSHManager constructs an SSHManager with hardened defaults.
func NewSSHManager(runner CommandRunner) *SSHManager {
	return &SSHManager{
		ConfigPath:      DefaultSSHConfigPath,
		SSHDBinary:      "sshd",
		SystemctlBinary: "systemctl",
		UseraddBinary:   "useradd",
		UsermodBinary:   "usermod",
		ServiceName:     DefaultSSHService,
		FallbackService: DefaultSSHFallbackService,
		Runner:          runner,
		Chown:           defaultChown,
	}
}

// RenderConfig validates all user policies and renders a deterministic OpenSSH drop-in config.
func (m *SSHManager) RenderConfig(users []SSHUserConfig) (string, error) {
	type normalizedUser struct {
		cfg          SSHUserConfig
		chrootDir    string
		startDir     string
		allowedCIDRs []string
	}

	seen := make(map[string]struct{}, len(users))
	normalized := make([]normalizedUser, 0, len(users))

	for _, u := range users {
		if err := ValidateUsername(u.Username); err != nil {
			return "", err
		}
		if _, dup := seen[u.Username]; dup {
			return "", fmt.Errorf("%w: duplicate SSH user %q", ErrInvalidConfig, u.Username)
		}
		seen[u.Username] = struct{}{}

		if u.KeyOnly && u.AllowPasswordAuth {
			return "", fmt.Errorf("%w: user %q cannot set both KeyOnly and AllowPasswordAuth", ErrInvalidConfig, u.Username)
		}
		if u.MaxSessions < 0 {
			return "", fmt.Errorf("%w: user %q MaxSessions must be >= 0", ErrInvalidConfig, u.Username)
		}

		cidrs, err := ValidateCIDRs(u.AllowedCIDRs)
		if err != nil {
			return "", fmt.Errorf("user %q: %w", u.Username, err)
		}

		nu := normalizedUser{
			cfg:          u,
			allowedCIDRs: cidrs,
		}

		switch u.Mode {
		case AccessModeSFTP:
			if err := ValidateDirectivePath(u.ChrootDir); err != nil {
				return "", fmt.Errorf("user %q ChrootDir: %w", u.Username, err)
			}
			nu.chrootDir = filepath.Clean(u.ChrootDir)
			if u.StartSubdir == "" {
				nu.startDir = DefaultSFTPStartDir
			} else {
				sub, err := ValidateSubpath(u.StartSubdir)
				if err != nil {
					return "", fmt.Errorf("user %q StartSubdir: %w", u.Username, err)
				}
				if sub == "" {
					nu.startDir = "/"
				} else {
					nu.startDir = "/" + sub
				}
			}
		case AccessModeSSH:
			if u.ChrootDir != "" {
				if err := ValidateDirectivePath(u.ChrootDir); err != nil {
					return "", fmt.Errorf("user %q ChrootDir: %w", u.Username, err)
				}
				nu.chrootDir = filepath.Clean(u.ChrootDir)
			}
		default:
			return "", fmt.Errorf("%w: user %q has unsupported mode %q (want %q or %q)", ErrInvalidConfig, u.Username, u.Mode, AccessModeSFTP, AccessModeSSH)
		}

		normalized = append(normalized, nu)
	}

	sort.Slice(normalized, func(i, j int) bool {
		return normalized[i].cfg.Username < normalized[j].cfg.Username
	})

	var b strings.Builder
	b.WriteString("# Managed by hosting-panel node-agent. Do not edit manually.\n")
	if len(normalized) == 0 {
		b.WriteString("# No managed SSH/SFTP users configured.\n")
		return b.String(), nil
	}

	for _, nu := range normalized {
		u := nu.cfg
		b.WriteByte('\n')
		b.WriteString("Match User ")
		b.WriteString(u.Username)
		b.WriteByte('\n')

		if u.Mode == AccessModeSFTP {
			b.WriteString("    ChrootDirectory ")
			b.WriteString(nu.chrootDir)
			b.WriteByte('\n')
			b.WriteString("    ForceCommand internal-sftp -d ")
			b.WriteString(nu.startDir)
			b.WriteByte('\n')
			b.WriteString("    AllowTcpForwarding no\n")
			b.WriteString("    X11Forwarding no\n")
			b.WriteString("    PermitTunnel no\n")
			b.WriteString("    AllowAgentForwarding no\n")
		} else {
			if nu.chrootDir != "" {
				b.WriteString("    ChrootDirectory ")
				b.WriteString(nu.chrootDir)
				b.WriteByte('\n')
			}
			if u.AllowTCPForwarding {
				b.WriteString("    AllowTcpForwarding yes\n")
			} else {
				b.WriteString("    AllowTcpForwarding no\n")
			}
			b.WriteString("    X11Forwarding no\n")
			b.WriteString("    PermitTunnel no\n")
			b.WriteString("    AllowAgentForwarding no\n")
		}

		b.WriteString("    PubkeyAuthentication yes\n")
		if u.KeyOnly {
			b.WriteString("    PasswordAuthentication no\n")
			b.WriteString("    KbdInteractiveAuthentication no\n")
		} else if u.AllowPasswordAuth {
			b.WriteString("    PasswordAuthentication yes\n")
		}

		if u.MaxSessions > 0 {
			b.WriteString("    MaxSessions ")
			b.WriteString(strconv.Itoa(u.MaxSessions))
			b.WriteByte('\n')
		}

		if len(nu.allowedCIDRs) > 0 {
			// Enforce IP allowlist fail-closed without bypassing the primary Match User block above.
			b.WriteString("Match User ")
			b.WriteString(u.Username)
			b.WriteString(" Address *")
			for _, cidr := range nu.allowedCIDRs {
				b.WriteString(",!")
				b.WriteString(cidr)
			}
			b.WriteByte('\n')
			b.WriteString("    DenyUsers ")
			b.WriteString(u.Username)
			b.WriteByte('\n')
		}
	}

	return b.String(), nil
}

// Apply renders the OpenSSH drop-in config, writes it atomically to a staged file,
// validates it with `sshd -t -f <staged>`, promotes it via atomic rename, and reloads
// ssh/sshd via systemctl. If `sshd -t` fails, the staged file is discarded and the
// existing live config file is left untouched.
func (m *SSHManager) Apply(ctx context.Context, users []SSHUserConfig) error {
	if ctx == nil {
		ctx = context.Background()
	}
	configPath := m.ConfigPath
	if configPath == "" {
		configPath = DefaultSSHConfigPath
	}
	if err := ValidateAbsPath(configPath); err != nil {
		return fmt.Errorf("ConfigPath: %w", err)
	}

	content, err := m.RenderConfig(users)
	if err != nil {
		return err
	}

	destDir := filepath.Dir(configPath)
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return fmt.Errorf("create sshd_config.d dir: %w", err)
	}

	stagingDir := m.StagingDir
	if stagingDir == "" {
		stagingDir = destDir
	} else {
		if err := ValidateAbsPath(stagingDir); err != nil {
			return fmt.Errorf("StagingDir: %w", err)
		}
		if err := os.MkdirAll(stagingDir, 0o750); err != nil {
			return fmt.Errorf("create ssh staging dir: %w", err)
		}
	}

	stagedPath, err := writeStagedFile(stagingDir, ".sshd-access-*.conf.tmp", []byte(content), 0o600, nil, -1, -1)
	if err != nil {
		return fmt.Errorf("write staged ssh config: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(stagedPath)
		}
	}()

	if m.Runner != nil {
		sshdBin := m.SSHDBinary
		if sshdBin == "" {
			sshdBin = "sshd"
		}
		out, verr := m.Runner.Run(ctx, sshdBin, "-t", "-f", stagedPath)
		if verr != nil {
			detail := strings.TrimSpace(string(out))
			if detail != "" {
				return fmt.Errorf("%w: sshd -t failed (%s): %v", ErrValidationFailed, detail, verr)
			}
			return fmt.Errorf("%w: sshd -t failed: %v", ErrValidationFailed, verr)
		}
	}

	if err := promoteFileAtomic(stagedPath, configPath, 0o600); err != nil {
		return fmt.Errorf("atomic promote ssh config: %w", err)
	}
	cleanup = false

	if m.Runner != nil {
		if err := m.reloadService(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (m *SSHManager) reloadService(ctx context.Context) error {
	systemctlBin := m.SystemctlBinary
	if systemctlBin == "" {
		systemctlBin = "systemctl"
	}
	svc := m.ServiceName
	if svc == "" {
		svc = DefaultSSHService
	}

	out, err := m.Runner.Run(ctx, systemctlBin, "reload", svc)
	if err == nil {
		return nil
	}

	fallback := m.FallbackService
	if fallback != "" && fallback != svc {
		out2, err2 := m.Runner.Run(ctx, systemctlBin, "reload", fallback)
		if err2 == nil {
			return nil
		}
		return fmt.Errorf("reload %s (%s: %v) and fallback %s (%s: %v)",
			svc, strings.TrimSpace(string(out)), err,
			fallback, strings.TrimSpace(string(out2)), err2,
		)
	}

	detail := strings.TrimSpace(string(out))
	if detail != "" {
		return fmt.Errorf("systemctl reload %s (%s): %w", svc, detail, err)
	}
	return fmt.Errorf("systemctl reload %s: %w", svc, err)
}

// SyncAuthorizedKeys validates all SSH public keys, creates <homeDir>/.ssh (0700),
// and atomically writes <homeDir>/.ssh/authorized_keys (0600) while applying UID/GID
// ownership via the injectable Chown hook. If any key is invalid, disk state is untouched.
func (m *SSHManager) SyncAuthorizedKeys(homeDir string, uid, gid int, keys []string) ([]SSHPublicKey, error) {
	if err := ValidateAbsPath(homeDir); err != nil {
		return nil, fmt.Errorf("homeDir: %w", err)
	}
	if uid < 0 || gid < 0 {
		return nil, fmt.Errorf("%w: uid (%d) and gid (%d) must be non-negative", ErrInvalidConfig, uid, gid)
	}

	parsed := make([]SSHPublicKey, 0, len(keys))
	seenFP := make(map[string]struct{}, len(keys))
	for _, raw := range keys {
		k, err := ParseAndValidateSSHPublicKey(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := seenFP[k.Fingerprint]; !dup {
			seenFP[k.Fingerprint] = struct{}{}
			parsed = append(parsed, k)
		}
	}

	sort.Slice(parsed, func(i, j int) bool {
		if parsed[i].Fingerprint != parsed[j].Fingerprint {
			return parsed[i].Fingerprint < parsed[j].Fingerprint
		}
		return parsed[i].Authorized < parsed[j].Authorized
	})

	chownFn := m.Chown
	if chownFn == nil {
		chownFn = defaultChown
	}

	sshDir := filepath.Join(filepath.Clean(homeDir), ".ssh")
	if info, err := os.Lstat(sshDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %s must not be a symlink", ErrInvalidPath, sshDir)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("%w: %s exists and is not a directory", ErrInvalidPath, sshDir)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("lstat %s: %w", sshDir, err)
	}

	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return nil, fmt.Errorf("create .ssh dir: %w", err)
	}
	if err := os.Chmod(sshDir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod 0700 .ssh dir: %w", err)
	}
	if err := chownFn(sshDir, uid, gid); err != nil {
		return nil, fmt.Errorf("chown .ssh dir: %w", err)
	}

	authKeysPath := filepath.Join(sshDir, "authorized_keys")
	if info, err := os.Lstat(authKeysPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %s must not be a symlink", ErrInvalidPath, authKeysPath)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("lstat %s: %w", authKeysPath, err)
	}

	var b strings.Builder
	for _, k := range parsed {
		b.WriteString(k.Authorized)
		b.WriteByte('\n')
	}

	stagedPath, err := writeStagedFile(sshDir, ".authorized_keys-*.tmp", []byte(b.String()), 0o600, chownFn, uid, gid)
	if err != nil {
		return nil, fmt.Errorf("write staged authorized_keys: %w", err)
	}

	if err := os.Rename(stagedPath, authKeysPath); err != nil {
		_ = os.Remove(stagedPath)
		return nil, fmt.Errorf("atomic rename authorized_keys: %w", err)
	}
	if dirFile, err := os.Open(sshDir); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}

	return parsed, nil
}

// EnsureSystemUser provisions a Linux user account via `useradd` using strict argv slices.
func (m *SSHManager) EnsureSystemUser(ctx context.Context, spec SystemUserSpec) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return fmt.Errorf("%w: CommandRunner is required for useradd", ErrInvalidConfig)
	}
	args, err := buildUseraddArgs(spec)
	if err != nil {
		return err
	}
	bin := m.UseraddBinary
	if bin == "" {
		bin = "useradd"
	}
	out, err := m.Runner.Run(ctx, bin, args...)
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("useradd %s (%s): %w", spec.Username, detail, err)
		}
		return fmt.Errorf("useradd %s: %w", spec.Username, err)
	}
	return nil
}

// UpdateSystemUser modifies an existing Linux user account via `usermod` using strict argv slices.
func (m *SSHManager) UpdateSystemUser(ctx context.Context, spec SystemUserSpec) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return fmt.Errorf("%w: CommandRunner is required for usermod", ErrInvalidConfig)
	}
	args, err := buildUsermodArgs(spec)
	if err != nil {
		return err
	}
	bin := m.UsermodBinary
	if bin == "" {
		bin = "usermod"
	}
	out, err := m.Runner.Run(ctx, bin, args...)
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("usermod %s (%s): %w", spec.Username, detail, err)
		}
		return fmt.Errorf("usermod %s: %w", spec.Username, err)
	}
	return nil
}

func validateSystemUserSpec(spec SystemUserSpec) (string, error) {
	if err := ValidateUsername(spec.Username); err != nil {
		return "", err
	}
	if err := ValidateDirectivePath(spec.HomeDir); err != nil {
		return "", fmt.Errorf("HomeDir: %w", err)
	}
	if spec.UID < 0 || spec.GID < 0 {
		return "", fmt.Errorf("%w: UID and GID must be >= 0", ErrInvalidConfig)
	}
	shell := spec.Shell
	if shell == "" {
		shell = "/usr/sbin/nologin"
	}
	if _, ok := allowedLoginShells[shell]; !ok {
		return "", fmt.Errorf("%w: unsupported login shell %q", ErrInvalidConfig, shell)
	}
	if !gecosRe.MatchString(spec.Comment) {
		return "", fmt.Errorf("%w: invalid GECOS comment %q", ErrInvalidConfig, spec.Comment)
	}
	return shell, nil
}

func buildUseraddArgs(spec SystemUserSpec) ([]string, error) {
	shell, err := validateSystemUserSpec(spec)
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, 12)
	if spec.Create {
		args = append(args, "-m")
	} else {
		args = append(args, "-M")
	}
	args = append(args, "-d", filepath.Clean(spec.HomeDir), "-s", shell)
	if spec.UID > 0 {
		args = append(args, "-u", strconv.Itoa(spec.UID))
	}
	if spec.GID > 0 {
		args = append(args, "-g", strconv.Itoa(spec.GID))
	}
	if spec.Comment != "" {
		args = append(args, "-c", spec.Comment)
	}
	args = append(args, "--", spec.Username)
	return args, nil
}

func buildUsermodArgs(spec SystemUserSpec) ([]string, error) {
	shell, err := validateSystemUserSpec(spec)
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, 12)
	args = append(args, "-d", filepath.Clean(spec.HomeDir), "-s", shell)
	if spec.UID > 0 {
		args = append(args, "-u", strconv.Itoa(spec.UID))
	}
	if spec.GID > 0 {
		args = append(args, "-g", strconv.Itoa(spec.GID))
	}
	if spec.Comment != "" {
		args = append(args, "-c", spec.Comment)
	}
	if spec.Locked {
		args = append(args, "-L")
	}
	args = append(args, "--", spec.Username)
	return args, nil
}
