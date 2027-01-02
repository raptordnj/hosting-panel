package hosting

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
)

const (
	defaultPHPFPMPerWorkerMB   int64 = 48
	defaultPHPFPMMaxChildren   int   = 4
	minPHPFPMMaxChildren       int   = 2
	maxPHPFPMMaxChildren       int   = 4096
	defaultPHPFPMIdleSec       int   = 30
	defaultPHPFPMMaxRequests   int   = 500
	defaultPHPFPMDisabledFuncs       = "exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,dl"
)

var (
	rePHPVersion = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,2}(\.[0-9]{1,3})?$`)
	reDomainID   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	reEnvKey     = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,127}$`)
	rePOSIXGroup = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

	forbiddenShellBinaries = map[string]struct{}{
		"sh":   {},
		"bash": {},
		"dash": {},
		"ash":  {},
		"zsh":  {},
		"ksh":  {},
		"csh":  {},
		"tcsh": {},
	}
)

// PHPFPMUserPoolSpec configures a hardened, per-(username, php_version) on-demand PHP-FPM pool.
type PHPFPMUserPoolSpec struct {
	Username         string
	UID              int32
	GID              int32
	PHPVersion       string
	MemoryMB         int64
	MaxChildren      int
	ProcessIdleSec   int
	MaxRequests      int
	ShellAccess      agentv1.HostingShellAccess
	HomeDir          string
	SocketDir        string
	SocketPath       string
	ListenGroup      string
	ExtraOpenBasedir []string
}

// UserAppUnitSpec configures a hardened systemd unit for a non-PHP user application
// running strictly inside hoist-user-<username>.slice.
type UserAppUnitSpec struct {
	Username        string
	UID             int32
	GID             int32
	DomainID        string
	RuntimeType     agentv1.HostingRuntimeType
	HomeDir         string
	WorkingDir      string
	EntryArgv       []string
	SocketPath      string
	ListenPort      int32
	EnvironmentFile string
	Env             map[string]string
}

// NormalizePHPVersion validates and normalizes a PHP version (e.g. "8.3.14" -> "8.3").
func NormalizePHPVersion(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if !rePHPVersion.MatchString(v) {
		return "", fmt.Errorf("%w: invalid php_version %q (expected MAJOR.MINOR[.PATCH])", ErrInvalidInput, raw)
	}
	parts := strings.Split(v, ".")
	return parts[0] + "." + parts[1], nil
}

// PHPFPMUserUnitName returns the canonical per-user PHP-FPM systemd service name.
func PHPFPMUserUnitName(username, phpMinor string) string {
	return "hoist-php-" + phpMinor + "-" + username + ".service"
}

// UserAppUnitName returns the canonical per-domain non-PHP systemd service name.
func UserAppUnitName(username, domainID string) string {
	return "hoist-uapp-" + username + "-" + domainID + ".service"
}

// CalculatePHPFPMMaxChildren derives pm.max_children from account MemoryMB / 48,
// clamping to [2, 4096] (or defaulting to 4 when memoryMB <= 0).
func CalculatePHPFPMMaxChildren(memoryMB int64) int {
	if memoryMB <= 0 {
		return defaultPHPFPMMaxChildren
	}
	n := int(memoryMB / defaultPHPFPMPerWorkerMB)
	if n < minPHPFPMMaxChildren {
		return minPHPFPMMaxChildren
	}
	if n > maxPHPFPMMaxChildren {
		return maxPHPFPMMaxChildren
	}
	return n
}

// PHPFPMUserPoolConfigPath returns the per-(username, php_version) PHP-FPM configuration file path.
func (m *Manager) PHPFPMUserPoolConfigPath(username, phpMinor string) string {
	return filepath.Join(m.phpFPMRoot(), phpMinor, "fpm", "hoist-users", username+".conf")
}

// PHPFPMUserSocketPath returns the per-(username, php_version) Unix socket path.
func (m *Manager) PHPFPMUserSocketPath(username, phpMinor string) string {
	return filepath.Join(m.UserSocketDir(username), "php-"+phpMinor+".sock")
}

// UserAppSecretsPath returns the per-(username, domain_id) environment secrets file path.
func (m *Manager) UserAppSecretsPath(username, domainID string) string {
	return filepath.Join(m.secretsRoot(), username, domainID+".env")
}

// RenderPHPFPMUserPool validates spec fail-closed and renders a hardened on-demand
// PHP-FPM configuration file dedicated to one hosting user and PHP minor version.
func RenderPHPFPMUserPool(spec PHPFPMUserPoolSpec) (string, error) {
	if err := ValidateUsername(spec.Username); err != nil {
		return "", err
	}
	phpMinor, err := NormalizePHPVersion(spec.PHPVersion)
	if err != nil {
		return "", err
	}
	if spec.UID != 0 {
		if err := ValidateUID(spec.UID); err != nil {
			return "", err
		}
		if spec.GID != 0 && spec.GID != spec.UID {
			return "", fmt.Errorf("%w: gid %d must equal uid %d", ErrInvalidInput, spec.GID, spec.UID)
		}
	}
	switch spec.ShellAccess {
	case agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_UNSPECIFIED,
		agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED,
		agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_JAILED_SHELL:
	default:
		return "", fmt.Errorf("%w: unsupported shell_access %v", ErrInvalidInput, spec.ShellAccess)
	}

	homeDir := strings.TrimSpace(spec.HomeDir)
	if homeDir == "" {
		homeDir = filepath.Join(DefaultHomeRoot, spec.Username)
	}
	if err := validateSafeINIPath("home_dir", homeDir); err != nil {
		return "", err
	}
	homeDir = filepath.Clean(homeDir)

	socketDir := strings.TrimSpace(spec.SocketDir)
	if socketDir == "" {
		socketDir = filepath.Join(DefaultSocketRoot, spec.Username)
	}
	if err := validateSafeINIPath("socket_dir", socketDir); err != nil {
		return "", err
	}
	socketDir = filepath.Clean(socketDir)

	socketPath := strings.TrimSpace(spec.SocketPath)
	if socketPath == "" {
		socketPath = filepath.Join(socketDir, "php-"+phpMinor+".sock")
	}
	if err := validateSafeINIPath("listen", socketPath); err != nil {
		return "", err
	}
	socketPath = filepath.Clean(socketPath)
	if !isStrictSubpath(socketDir, socketPath) {
		return "", fmt.Errorf("%w: socket_path %q must reside strictly beneath %q", ErrInvalidInput, socketPath, socketDir)
	}

	listenGroup := strings.TrimSpace(spec.ListenGroup)
	if listenGroup == "" {
		listenGroup = DefaultWebGroupName
	}
	if !rePOSIXGroup.MatchString(listenGroup) {
		return "", fmt.Errorf("%w: invalid listen.group %q", ErrInvalidInput, listenGroup)
	}

	maxChildren := spec.MaxChildren
	if maxChildren < 0 || maxChildren > maxPHPFPMMaxChildren {
		return "", fmt.Errorf("%w: invalid pm.max_children %d", ErrInvalidInput, maxChildren)
	}
	if maxChildren == 0 {
		maxChildren = CalculatePHPFPMMaxChildren(spec.MemoryMB)
	}
	if maxChildren < minPHPFPMMaxChildren {
		return "", fmt.Errorf("%w: pm.max_children %d must be >= %d", ErrInvalidInput, maxChildren, minPHPFPMMaxChildren)
	}

	idleSec := spec.ProcessIdleSec
	if idleSec < 0 {
		return "", fmt.Errorf("%w: invalid pm.process_idle_timeout %d", ErrInvalidInput, idleSec)
	}
	if idleSec == 0 {
		idleSec = defaultPHPFPMIdleSec
	}

	maxReqs := spec.MaxRequests
	if maxReqs < 0 {
		return "", fmt.Errorf("%w: invalid pm.max_requests %d", ErrInvalidInput, maxReqs)
	}
	if maxReqs == 0 {
		maxReqs = defaultPHPFPMMaxRequests
	}

	openBasedir := []string{homeDir, "/tmp"}
	for _, extra := range spec.ExtraOpenBasedir {
		if err := validateSafeINIPath("open_basedir", extra); err != nil {
			return "", err
		}
		openBasedir = append(openBasedir, filepath.Clean(extra))
	}

	tmpDir := filepath.Join(homeDir, "tmp")
	logsDir := filepath.Join(homeDir, "logs")
	pidPath := filepath.Join(socketDir, "php-"+phpMinor+".pid")
	masterErrLog := filepath.Join(logsDir, "php-"+phpMinor+"-fpm-master.log")
	workerErrLog := filepath.Join(logsDir, "php-"+phpMinor+"-fpm.log")

	var b strings.Builder
	b.WriteString(fmt.Sprintf("; Managed by Hoist Panel node-agent (user: %s, php: %s) - DO NOT EDIT MANUALLY\n", spec.Username, phpMinor))
	b.WriteString("[global]\n")
	b.WriteString("pid = " + pidPath + "\n")
	b.WriteString("error_log = " + masterErrLog + "\n")
	b.WriteString("daemonize = no\n\n")

	b.WriteString("[" + spec.Username + "]\n")
	b.WriteString("user = " + spec.Username + "\n")
	b.WriteString("group = " + spec.Username + "\n")
	b.WriteString("listen = " + socketPath + "\n")
	b.WriteString("listen.owner = " + spec.Username + "\n")
	b.WriteString("listen.group = " + listenGroup + "\n")
	b.WriteString("listen.mode = 0660\n\n")

	b.WriteString("pm = ondemand\n")
	b.WriteString("pm.max_children = " + strconv.Itoa(maxChildren) + "\n")
	b.WriteString("pm.process_idle_timeout = " + strconv.Itoa(idleSec) + "s\n")
	b.WriteString("pm.max_requests = " + strconv.Itoa(maxReqs) + "\n\n")

	b.WriteString("clear_env = yes\n")
	b.WriteString("catch_workers_output = yes\n")
	b.WriteString("decorate_workers_output = no\n\n")

	b.WriteString("php_admin_flag[expose_php] = off\n")
	b.WriteString("php_admin_flag[log_errors] = on\n")
	if spec.ShellAccess != agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_JAILED_SHELL {
		b.WriteString("php_admin_value[disable_functions] = " + defaultPHPFPMDisabledFuncs + "\n")
	}
	b.WriteString("php_admin_value[error_log] = " + workerErrLog + "\n")
	b.WriteString("php_admin_value[open_basedir] = " + strings.Join(openBasedir, ":") + "\n")
	b.WriteString("php_admin_value[session.save_path] = " + tmpDir + "\n")
	b.WriteString("php_admin_value[sys_temp_dir] = " + tmpDir + "\n")
	b.WriteString("php_admin_value[upload_tmp_dir] = " + tmpDir + "\n")

	return b.String(), nil
}

// RenderPHPFPMUserUnit renders the systemd service unit running a per-user PHP-FPM
// pool inside hoist-user-<username>.slice.
func RenderPHPFPMUserUnit(spec PHPFPMUserPoolSpec, confPath, phpFPMBinary string) (string, error) {
	if err := ValidateUsername(spec.Username); err != nil {
		return "", err
	}
	phpMinor, err := NormalizePHPVersion(spec.PHPVersion)
	if err != nil {
		return "", err
	}
	if err := validateSafeUnitPath("fpm_config", confPath); err != nil {
		return "", err
	}
	if err := validateSafeUnitPath("php_fpm_binary", phpFPMBinary); err != nil {
		return "", err
	}

	homeDir := strings.TrimSpace(spec.HomeDir)
	if homeDir == "" {
		homeDir = filepath.Join(DefaultHomeRoot, spec.Username)
	}
	if err := validateSafeUnitPath("home_dir", homeDir); err != nil {
		return "", err
	}
	socketDir := strings.TrimSpace(spec.SocketDir)
	if socketDir == "" {
		socketDir = filepath.Join(DefaultSocketRoot, spec.Username)
	}
	if err := validateSafeUnitPath("socket_dir", socketDir); err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString(fmt.Sprintf("Description=Hoist Panel PHP %s FPM Pool (%s)\n", phpMinor, spec.Username))
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n")
	b.WriteString("StartLimitIntervalSec=60\n")
	b.WriteString("StartLimitBurst=5\n\n")

	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	b.WriteString("Slice=" + UserSliceUnitName(spec.Username) + "\n")
	b.WriteString("ExecStart=" + formatSystemdArgv([]string{phpFPMBinary, "--nodaemonize", "--fpm-config", filepath.Clean(confPath)}) + "\n")
	b.WriteString("ExecReload=/bin/kill -USR2 $MAINPID\n")
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=3s\n")
	b.WriteString("TimeoutStopSec=30\n")
	b.WriteString("PrivateTmp=true\n")
	b.WriteString("ProtectSystem=strict\n")
	b.WriteString("ProtectKernelTunables=true\n")
	b.WriteString("ProtectControlGroups=true\n")
	b.WriteString("ReadWritePaths=" + filepath.Clean(homeDir) + " " + filepath.Clean(socketDir) + "\n\n")

	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")

	return b.String(), nil
}

// EnsurePHPFPMUserPool atomically writes the per-(username, php_version) PHP-FPM pool
// config and systemd service unit inside hoist-user-<username>.slice, then reloads systemd.
func (m *Manager) EnsurePHPFPMUserPool(ctx context.Context, spec PHPFPMUserPoolSpec) error {
	if err := ValidateUsername(spec.Username); err != nil {
		return err
	}
	phpMinor, err := NormalizePHPVersion(spec.PHPVersion)
	if err != nil {
		return err
	}

	resolved := spec
	resolved.PHPVersion = phpMinor
	if strings.TrimSpace(resolved.HomeDir) == "" {
		resolved.HomeDir = m.UserHomeDir(spec.Username)
	}
	if strings.TrimSpace(resolved.SocketDir) == "" {
		resolved.SocketDir = m.UserSocketDir(spec.Username)
	}
	if strings.TrimSpace(resolved.SocketPath) == "" {
		resolved.SocketPath = m.PHPFPMUserSocketPath(spec.Username, phpMinor)
	}
	if strings.TrimSpace(resolved.ListenGroup) == "" {
		if strings.TrimSpace(m.WebGroupName) != "" {
			resolved.ListenGroup = m.WebGroupName
		} else {
			resolved.ListenGroup = DefaultWebGroupName
		}
	}

	poolContent, err := RenderPHPFPMUserPool(resolved)
	if err != nil {
		return err
	}

	confPath := m.PHPFPMUserPoolConfigPath(spec.Username, phpMinor)
	phpBinary := filepath.Join(m.phpFPMBinaryDir(), "php-fpm"+phpMinor)
	unitContent, err := RenderPHPFPMUserUnit(resolved, confPath, phpBinary)
	if err != nil {
		return err
	}

	// Ensure per-user socket, tmp, and logs directories exist with strict modes.
	uid := int(resolved.UID)
	gid := int(resolved.GID)
	if gid == 0 {
		gid = uid
	}
	if resolved.UID > 0 {
		if err := ensureDirWithMode(resolved.SocketDir, 0o710, m.chown, uid, m.resolveWebGID()); err != nil {
			return fmt.Errorf("ensure php socket dir: %w", err)
		}
		if err := ensureDirWithMode(filepath.Join(resolved.HomeDir, "tmp"), 0o700, m.chown, uid, gid); err != nil {
			return fmt.Errorf("ensure php tmp dir: %w", err)
		}
		if err := ensureDirWithMode(filepath.Join(resolved.HomeDir, "logs"), 0o700, m.chown, uid, gid); err != nil {
			return fmt.Errorf("ensure php logs dir: %w", err)
		}
	}

	if err := writeFileAtomic(confPath, []byte(poolContent), 0o644, m.chown, 0, 0); err != nil {
		return fmt.Errorf("write php-fpm pool config %s: %w", confPath, err)
	}

	unitName := PHPFPMUserUnitName(spec.Username, phpMinor)
	unitPath := filepath.Join(m.systemdDir(), unitName)
	if err := writeFileAtomic(unitPath, []byte(unitContent), 0o644, m.chown, 0, 0); err != nil {
		return fmt.Errorf("write php-fpm systemd unit %s: %w", unitPath, err)
	}

	systemctl := m.binaryOrDefault(m.SystemctlBinary, "systemctl")
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: systemctl,
		Args:   []string{"daemon-reload"},
	}); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w", err)
	}
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: systemctl,
		Args:   []string{"enable", unitName},
	}); err != nil {
		return fmt.Errorf("systemctl enable %s: %w", unitName, err)
	}
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: systemctl,
		Args:   []string{"reload-or-restart", unitName},
	}); err != nil {
		return fmt.Errorf("systemctl reload-or-restart %s: %w", unitName, err)
	}

	return nil
}

// RenderUserAppUnit validates spec fail-closed and renders a hardened systemd unit
// for a non-PHP runtime executing inside hoist-user-<username>.slice.
func RenderUserAppUnit(spec UserAppUnitSpec) (string, error) {
	if err := ValidateUsername(spec.Username); err != nil {
		return "", err
	}
	if err := validateDomainID(spec.DomainID); err != nil {
		return "", err
	}
	if spec.UID != 0 {
		if err := ValidateUID(spec.UID); err != nil {
			return "", err
		}
		if spec.GID != 0 && spec.GID != spec.UID {
			return "", fmt.Errorf("%w: gid %d must equal uid %d", ErrInvalidInput, spec.GID, spec.UID)
		}
	}
	switch spec.RuntimeType {
	case agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
		agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PYTHON,
		agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_GO,
		agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_DOTNET:
	default:
		return "", fmt.Errorf("%w: unsupported non-PHP runtime_type %v", ErrInvalidInput, spec.RuntimeType)
	}

	homeDir := strings.TrimSpace(spec.HomeDir)
	if homeDir == "" {
		homeDir = filepath.Join(DefaultHomeRoot, spec.Username)
	}
	if err := validateSafeUnitPath("home_dir", homeDir); err != nil {
		return "", err
	}
	homeDir = filepath.Clean(homeDir)

	if err := validateSafeUnitPath("working_dir", spec.WorkingDir); err != nil {
		return "", err
	}
	workDir := filepath.Clean(spec.WorkingDir)
	if workDir != homeDir && !isStrictSubpath(homeDir, workDir) {
		return "", fmt.Errorf("%w: working_dir %q escapes home directory %q", ErrInvalidInput, workDir, homeDir)
	}

	if err := validateUserAppArgv(spec.EntryArgv); err != nil {
		return "", err
	}

	if spec.SocketPath == "" && spec.ListenPort == 0 {
		return "", fmt.Errorf("%w: at least one of socket_path or listen_port is required", ErrInvalidInput)
	}

	var socketPath string
	var socketDir string
	if strings.TrimSpace(spec.SocketPath) != "" {
		if err := validateSafeUnitPath("socket_path", spec.SocketPath); err != nil {
			return "", err
		}
		socketPath = filepath.Clean(spec.SocketPath)
		socketDir = filepath.Dir(socketPath)
	}

	if spec.ListenPort != 0 {
		if err := validateHostingListenPort(spec.ListenPort); err != nil {
			return "", err
		}
	}

	envFile := strings.TrimSpace(spec.EnvironmentFile)
	if envFile == "" {
		envFile = filepath.Join(DefaultSecretsRoot, spec.Username, spec.DomainID+".env")
	}
	if err := validateSafeUnitPath("environment_file", envFile); err != nil {
		return "", err
	}
	envFile = filepath.Clean(envFile)

	rwPaths := []string{homeDir}
	if socketDir != "" && socketDir != homeDir && !isStrictSubpath(homeDir, socketDir) {
		rwPaths = append(rwPaths, socketDir)
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString(fmt.Sprintf("Description=Hoist Panel Hosting App (%s/%s)\n", spec.Username, spec.DomainID))
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n")
	b.WriteString("StartLimitIntervalSec=60\n")
	b.WriteString("StartLimitBurst=5\n\n")

	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	b.WriteString("Slice=" + UserSliceUnitName(spec.Username) + "\n")
	b.WriteString("User=" + spec.Username + "\n")
	b.WriteString("Group=" + spec.Username + "\n")
	b.WriteString("WorkingDirectory=" + workDir + "\n")
	if socketPath != "" {
		b.WriteString("Environment=HOIST_SOCKET=" + socketPath + "\n")
	}
	if spec.ListenPort > 0 {
		b.WriteString("Environment=HOST=127.0.0.1\n")
		b.WriteString("Environment=PORT=" + strconv.Itoa(int(spec.ListenPort)) + "\n")
	}
	b.WriteString("EnvironmentFile=" + envFile + "\n")
	b.WriteString("ExecStart=" + formatSystemdArgv(spec.EntryArgv) + "\n")
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=3s\n")
	b.WriteString("TimeoutStopSec=30\n")
	b.WriteString("NoNewPrivileges=true\n")
	b.WriteString("PrivateTmp=true\n")
	b.WriteString("ProtectSystem=strict\n")
	b.WriteString("ProtectKernelTunables=true\n")
	b.WriteString("ProtectControlGroups=true\n")
	b.WriteString("RestrictSUIDSGID=true\n")
	b.WriteString("CapabilityBoundingSet=\n")
	b.WriteString("ReadWritePaths=" + strings.Join(rwPaths, " ") + "\n\n")

	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")

	return b.String(), nil
}

// ApplyUserAppUnit writes the 0640 root:<username> secrets .env file, writes the
// hardened systemd service unit inside hoist-user-<username>.slice, and restarts it.
func (m *Manager) ApplyUserAppUnit(ctx context.Context, spec UserAppUnitSpec) error {
	if err := ValidateUsername(spec.Username); err != nil {
		return err
	}
	if err := ValidateUID(spec.UID); err != nil {
		return err
	}
	gid := spec.GID
	if gid == 0 {
		gid = spec.UID
	}
	if gid != spec.UID {
		return fmt.Errorf("%w: gid %d must equal uid %d", ErrInvalidInput, gid, spec.UID)
	}
	if err := validateDomainID(spec.DomainID); err != nil {
		return err
	}

	resolved := spec
	resolved.GID = gid
	if strings.TrimSpace(resolved.HomeDir) == "" {
		resolved.HomeDir = m.UserHomeDir(spec.Username)
	}
	if strings.TrimSpace(resolved.EnvironmentFile) == "" {
		resolved.EnvironmentFile = m.UserAppSecretsPath(spec.Username, spec.DomainID)
	}

	// Enforce strict EnvironmentFile confinement beneath <SecretsRoot>/<username>/ and reject symlinks.
	if err := validateSafeUnitPath("environment_file", resolved.EnvironmentFile); err != nil {
		return err
	}
	resolved.EnvironmentFile = filepath.Clean(resolved.EnvironmentFile)
	secretsRoot := filepath.Clean(m.secretsRoot())
	if info, err := os.Lstat(secretsRoot); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: secrets root %q must not be a symlink", ErrInvalidInput, secretsRoot)
	}
	userSecretsDir := filepath.Join(secretsRoot, spec.Username)
	if !isStrictSubpath(userSecretsDir, resolved.EnvironmentFile) {
		return fmt.Errorf("%w: environment_file %q must reside strictly beneath %q", ErrInvalidInput, resolved.EnvironmentFile, userSecretsDir)
	}
	if err := verifyPathWithinHomeNoSymlinkEscape(userSecretsDir, resolved.EnvironmentFile); err != nil {
		return err
	}

	// Enforce strict socket containment beneath UserSocketDir(username).
	if strings.TrimSpace(resolved.SocketPath) != "" {
		userSocketDir := filepath.Clean(m.UserSocketDir(spec.Username))
		if !isStrictSubpath(userSocketDir, filepath.Clean(resolved.SocketPath)) {
			return fmt.Errorf("%w: socket_path %q must reside strictly beneath %q", ErrInvalidInput, resolved.SocketPath, userSocketDir)
		}
	}

	// Check symlink containment for WorkingDir if it already exists on disk.
	if err := verifyPathWithinHomeNoSymlinkEscape(resolved.HomeDir, resolved.WorkingDir); err != nil {
		return err
	}

	envBytes, err := renderUserEnvFile(resolved.Env, resolved.SocketPath != "", resolved.ListenPort > 0)
	if err != nil {
		return err
	}

	unitContent, err := RenderUserAppUnit(resolved)
	if err != nil {
		return err
	}

	// Ensure per-user secrets directory (0750 root:<username>) and write .env (0640 root:<username>).
	secretsDir := filepath.Dir(resolved.EnvironmentFile)
	if err := os.MkdirAll(filepath.Dir(secretsDir), 0o755); err != nil {
		return fmt.Errorf("create secrets root dir: %w", err)
	}
	if err := ensureDirWithMode(secretsDir, 0o750, m.chown, 0, int(gid)); err != nil {
		return fmt.Errorf("ensure secrets dir %s: %w", secretsDir, err)
	}
	if err := writeFileAtomic(resolved.EnvironmentFile, envBytes, 0o640, m.chown, 0, int(gid)); err != nil {
		return fmt.Errorf("write secrets env file %s: %w", resolved.EnvironmentFile, err)
	}

	if resolved.SocketPath != "" {
		if err := ensureDirWithMode(m.UserSocketDir(spec.Username), 0o710, m.chown, int(resolved.UID), m.resolveWebGID()); err != nil {
			return fmt.Errorf("ensure app socket dir: %w", err)
		}
	}

	unitName := UserAppUnitName(spec.Username, spec.DomainID)
	unitPath := filepath.Join(m.systemdDir(), unitName)
	if err := writeFileAtomic(unitPath, []byte(unitContent), 0o644, m.chown, 0, 0); err != nil {
		return fmt.Errorf("write app systemd unit %s: %w", unitPath, err)
	}

	systemctl := m.binaryOrDefault(m.SystemctlBinary, "systemctl")
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: systemctl,
		Args:   []string{"daemon-reload"},
	}); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w", err)
	}
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: systemctl,
		Args:   []string{"enable", unitName},
	}); err != nil {
		return fmt.Errorf("systemctl enable %s: %w", unitName, err)
	}
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: systemctl,
		Args:   []string{"restart", unitName},
	}); err != nil {
		return fmt.Errorf("systemctl restart %s: %w", unitName, err)
	}

	return nil
}

// RemoveUserAppUnit stops, disables, and deletes a non-PHP domain unit and its secrets file.
func (m *Manager) RemoveUserAppUnit(ctx context.Context, username, domainID string) (bool, error) {
	if err := ValidateUsername(username); err != nil {
		return false, err
	}
	if err := validateDomainID(domainID); err != nil {
		return false, err
	}

	unitName := UserAppUnitName(username, domainID)
	unitPath := filepath.Join(m.systemdDir(), unitName)
	envPath := m.UserAppSecretsPath(username, domainID)

	removed := false
	if _, err := os.Stat(unitPath); err == nil {
		systemctl := m.binaryOrDefault(m.SystemctlBinary, "systemctl")
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: systemctl,
			Args:   []string{"disable", "--now", unitName},
		}); err != nil && !isExitCode(err, 5) {
			return false, fmt.Errorf("systemctl disable --now %s: %w", unitName, err)
		}
		if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
			return false, fmt.Errorf("remove unit %s: %w", unitPath, err)
		}
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: systemctl,
			Args:   []string{"daemon-reload"},
		}); err != nil {
			return false, fmt.Errorf("systemctl daemon-reload: %w", err)
		}
		removed = true
	} else if !os.IsNotExist(err) {
		return false, fmt.Errorf("stat unit %s: %w", unitPath, err)
	}

	if err := os.Remove(envPath); err != nil && !os.IsNotExist(err) {
		return removed, fmt.Errorf("remove secrets env %s: %w", envPath, err)
	}

	return removed, nil
}

func (m *Manager) readExistingPHPMaxChildren(username, phpMinor string) int {
	raw, err := os.ReadFile(m.PHPFPMUserPoolConfigPath(username, phpMinor))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "pm.max_children") {
			continue
		}
		_, val, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		n, convErr := strconv.Atoi(strings.TrimSpace(val))
		if convErr == nil && n >= minPHPFPMMaxChildren && n <= maxPHPFPMMaxChildren {
			return n
		}
	}
	return 0
}

func (m *Manager) readExistingUserSliceMemoryMB(username string) int64 {
	raw, err := os.ReadFile(filepath.Join(m.systemdDir(), UserSliceUnitName(username)))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "MemoryMax=") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(trimmed, "MemoryMax="))
		if strings.HasSuffix(val, "M") {
			if mb, convErr := strconv.ParseInt(strings.TrimSuffix(val, "M"), 10, 64); convErr == nil && mb > 0 {
				return mb
			}
		} else if strings.HasSuffix(val, "G") {
			if gb, convErr := strconv.ParseInt(strings.TrimSuffix(val, "G"), 10, 64); convErr == nil && gb > 0 {
				return gb * 1024
			}
		}
	}
	return 0
}

func (m *Manager) updateUserPHPPoolsDefault(ctx context.Context, req *agentv1.UpdateHostingUserLimitsRequest) ([]string, error) {
	var memMB int64
	if req.GetSliceLimits() != nil && req.GetSliceLimits().GetMemoryMb() > 0 {
		memMB = req.GetSliceLimits().GetMemoryMb()
	} else {
		memMB = m.readExistingUserSliceMemoryMB(req.GetUsername())
	}
	updated := make([]string, 0, len(req.GetPhpVersions()))
	for _, rawVer := range req.GetPhpVersions() {
		minor, err := NormalizePHPVersion(rawVer)
		if err != nil {
			return nil, err
		}
		var maxChildren int
		if req.GetSliceLimits() == nil || req.GetSliceLimits().GetMemoryMb() <= 0 {
			maxChildren = m.readExistingPHPMaxChildren(req.GetUsername(), minor)
		}
		if err := m.EnsurePHPFPMUserPool(ctx, PHPFPMUserPoolSpec{
			Username:    req.GetUsername(),
			UID:         req.GetUid(),
			GID:         req.GetUid(),
			PHPVersion:  minor,
			MemoryMB:    memMB,
			MaxChildren: maxChildren,
			ShellAccess: req.GetShellAccess(),
		}); err != nil {
			return nil, err
		}
		updated = append(updated, PHPFPMUserUnitName(req.GetUsername(), minor))
	}
	return updated, nil
}

func (m *Manager) removeUserRuntimeUnits(ctx context.Context, username string) (int32, error) {
	var removedUnits int32
	systemctl := m.binaryOrDefault(m.SystemctlBinary, "systemctl")

	entries, err := os.ReadDir(m.systemdDir())
	if err != nil && !os.IsNotExist(err) {
		return 0, fmt.Errorf("read systemd dir %s: %w", m.systemdDir(), err)
	}

	appPrefix := "hoist-uapp-" + username + "-"
	cronPrefix := "hoist-ucron-" + username + "-"
	phpSuffix := "-" + username + ".service"
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		isUserApp := strings.HasPrefix(name, appPrefix) && strings.HasSuffix(name, ".service")
		isUserCron := strings.HasPrefix(name, cronPrefix) && (strings.HasSuffix(name, ".service") || strings.HasSuffix(name, ".timer"))
		isUserPHP := strings.HasPrefix(name, "hoist-php-") && strings.HasSuffix(name, phpSuffix)
		if !isUserApp && !isUserCron && !isUserPHP {
			continue
		}
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: systemctl,
			Args:   []string{"disable", "--now", name},
		}); err != nil && !isExitCode(err, 5) {
			return removedUnits, fmt.Errorf("systemctl disable --now %s: %w", name, err)
		}
		if err := os.Remove(filepath.Join(m.systemdDir(), name)); err != nil && !os.IsNotExist(err) {
			return removedUnits, fmt.Errorf("remove unit %s: %w", name, err)
		}
		removedUnits++
	}

	// Clean up per-user PHP-FPM pool configs across installed versions.
	if phpDirs, err := os.ReadDir(m.phpFPMRoot()); err == nil {
		for _, d := range phpDirs {
			if !d.IsDir() {
				continue
			}
			poolPath := filepath.Join(m.phpFPMRoot(), d.Name(), "fpm", "hoist-users", username+".conf")
			if err := os.Remove(poolPath); err != nil && !os.IsNotExist(err) {
				return removedUnits, fmt.Errorf("remove php pool %s: %w", poolPath, err)
			}
		}
	}

	// Clean up suspended cron timers marker file if present.
	_ = os.Remove(m.suspendedCronTimersMarkerPath(username))

	// Clean up per-user secrets directory.
	if err := os.RemoveAll(filepath.Join(m.secretsRoot(), username)); err != nil {
		return removedUnits, fmt.Errorf("remove secrets dir: %w", err)
	}

	return removedUnits, nil
}

// --- Validation & Formatting Helpers ---

func validateDomainID(id string) error {
	if !reDomainID.MatchString(id) || strings.Contains(id, "..") {
		return fmt.Errorf("%w: invalid domain_id %q", ErrInvalidInput, id)
	}
	return nil
}

func validateHostingListenPort(port int32) error {
	if port < loopbackAppPortMin || port > loopbackAppPortMax {
		return fmt.Errorf("%w: listen_port %d must be within [%d, %d]", ErrInvalidInput, port, loopbackAppPortMin, loopbackAppPortMax)
	}
	if port == controlPlaneValkeyCachePort || port == controlPlaneValkeyQueuePort {
		return fmt.Errorf("%w: listen_port %d is reserved for control-plane Valkey", ErrInvalidInput, port)
	}
	return nil
}

func validateSafeINIPath(field, p string) error {
	if err := validateSafeAbsolutePath(p); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	if hasControlChars(p) || strings.ContainsAny(p, " \t[]()=:#;\"'{}$`\\") {
		return fmt.Errorf("%w: %s %q contains forbidden characters", ErrInvalidInput, field, p)
	}
	return nil
}

func validateSafeUnitPath(field, p string) error {
	if err := validateSafeAbsolutePath(p); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	if hasControlChars(p) || strings.ContainsAny(p, " \t\"'\\") {
		return fmt.Errorf("%w: %s %q contains forbidden characters", ErrInvalidInput, field, p)
	}
	return nil
}

func validateUserAppArgv(argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("%w: entry_argv must not be empty", ErrInvalidInput)
	}
	if err := validateSafeUnitPath("entry_argv[0]", argv[0]); err != nil {
		return err
	}
	base := strings.ToLower(filepath.Base(argv[0]))
	if _, isShell := forbiddenShellBinaries[base]; isShell {
		return fmt.Errorf("%w: shell wrapper %q is forbidden in entry_argv[0]; invoke runtime binary directly", ErrInvalidInput, argv[0])
	}
	for i, arg := range argv {
		if hasControlChars(arg) {
			return fmt.Errorf("%w: entry_argv[%d] contains forbidden control characters", ErrInvalidInput, i)
		}
	}
	return nil
}

func renderUserEnvFile(env map[string]string, hasSocket, hasPort bool) ([]byte, error) {
	keys := make([]string, 0, len(env))
	for k := range env {
		if !reEnvKey.MatchString(k) {
			return nil, fmt.Errorf("%w: invalid env key %q", ErrInvalidInput, k)
		}
		if hasSocket && k == "HOIST_SOCKET" {
			continue
		}
		if hasPort && (k == "PORT" || k == "HOST") {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	b.WriteString("# Managed by Hoist Panel node-agent - DO NOT EDIT MANUALLY\n")
	for _, k := range keys {
		v := env[k]
		if strings.ContainsAny(v, "\x00\n\r") {
			return nil, fmt.Errorf("%w: env value for %q contains forbidden control characters", ErrInvalidInput, k)
		}
		if strings.ContainsAny(v, " \t\"'\\#$") || v == "" {
			b.WriteString(k + "=" + strconv.Quote(v) + "\n")
		} else {
			b.WriteString(k + "=" + v + "\n")
		}
	}
	return []byte(b.String()), nil
}

func formatSystemdArgv(argv []string) string {
	parts := make([]string, len(argv))
	for i, arg := range argv {
		if strings.ContainsAny(arg, " \t\"\\") {
			parts[i] = strconv.Quote(arg)
		} else {
			parts[i] = arg
		}
	}
	return strings.Join(parts, " ")
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isStrictSubpath(parent, target string) bool {
	cleanParent := filepath.Clean(parent)
	cleanTarget := filepath.Clean(target)
	rel, err := filepath.Rel(cleanParent, cleanTarget)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel)
}

// verifyPathWithinHomeNoSymlinkEscape validates that target lies inside homeDir
// both lexically and after symlink resolution, rejecting any symlink on homeDir,
// intermediate directories, or target itself.
func verifyPathWithinHomeNoSymlinkEscape(homeDir, target string) error {
	cleanHome := filepath.Clean(homeDir)
	cleanTarget := filepath.Clean(target)
	if cleanTarget != cleanHome && !isStrictSubpath(cleanHome, cleanTarget) {
		return fmt.Errorf("%w: path %q escapes user home %q", ErrInvalidInput, target, homeDir)
	}

	// Reject cleanHome itself if it is a symlink (e.g. user replaced /home/<user>/ssl with a symlink).
	if info, err := os.Lstat(cleanHome); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: base directory %q must not be a symlink", ErrInvalidInput, cleanHome)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("lstat %s: %w", cleanHome, err)
	}

	resolvedHome := cleanHome
	if evalHome, err := filepath.EvalSymlinks(cleanHome); err == nil {
		resolvedHome = filepath.Clean(evalHome)
	}

	// Walk every path component from cleanTarget up to cleanHome so neither target nor any
	// intermediate directory can be a symlink or resolve outside resolvedHome.
	cur := cleanTarget
	for {
		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: path component %q must not be a symlink", ErrInvalidInput, cur)
			}
			evalCur, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				return fmt.Errorf("%w: resolve path %q: %v", ErrInvalidInput, cur, evalErr)
			}
			evalCur = filepath.Clean(evalCur)
			if evalCur != resolvedHome && !isStrictSubpath(resolvedHome, evalCur) {
				return fmt.Errorf("%w: path %q resolves outside user home %q", ErrInvalidInput, target, homeDir)
			}
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("lstat %s: %w", cur, err)
		}
		if cur == cleanHome {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}
