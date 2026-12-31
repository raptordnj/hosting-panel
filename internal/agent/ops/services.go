package ops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	// ErrInvalidCommand indicates a command specification failed fail-closed validation.
	ErrInvalidCommand = errors.New("ops: invalid command specification")
	// ErrShellForbidden indicates an attempt to execute a shell interpreter binary.
	ErrShellForbidden = errors.New("ops: shell binary execution is forbidden")
	// ErrMissingRunner indicates an operation requires a non-nil CommandRunner.
	ErrMissingRunner = errors.New("ops: command runner is required")
	// ErrInvalidPath indicates a filesystem path failed safety validation.
	ErrInvalidPath = errors.New("ops: invalid filesystem path")
	// ErrServiceNotAllowed indicates a systemd service name is not in the strict host allowlist.
	ErrServiceNotAllowed = errors.New("ops: service is not in the allowed host service list")
	// ErrInvalidServiceAction indicates a systemd lifecycle action is not allowed.
	ErrInvalidServiceAction = errors.New("ops: unsupported service action")
	// ErrServiceProtected indicates an anti-lockout guardrail blocked stopping a critical service.
	ErrServiceProtected = errors.New("ops: anti-lockout forbids stopping critical host service")
	// ErrServiceNotInstalled indicates the target allowlisted systemd unit is not installed on the host.
	ErrServiceNotInstalled = errors.New("ops: host service unit is not installed")
	// ErrServiceActionUnsupported indicates the unit does not support the requested action (e.g. reload on Type=simple).
	ErrServiceActionUnsupported = errors.New("ops: lifecycle action is not supported by service unit")
	// ErrServiceCommandFailed indicates a systemd or preflight command failed with a non-zero exit code.
	ErrServiceCommandFailed = errors.New("ops: service command failed")
)

var forbiddenShellBinaries = map[string]struct{}{
	"sh":         {},
	"bash":       {},
	"dash":       {},
	"ash":        {},
	"zsh":        {},
	"ksh":        {},
	"csh":        {},
	"tcsh":       {},
	"fish":       {},
	"cmd":        {},
	"cmd.exe":    {},
	"powershell": {},
	"pwsh":       {},
}

// CommandSpec describes a strictly argv-only host command execution.
type CommandSpec struct {
	Binary  string
	Args    []string
	Env     []string
	Dir     string
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	Timeout time.Duration
}

// CommandResult captures stdout, stderr, and exit code from a command invocation.
type CommandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// CommandError wraps a failed command execution with exit code and captured stderr.
type CommandError struct {
	Binary   string
	ExitCode int
	Stderr   string
	Err      error
}

func (e *CommandError) Error() string {
	if e.Stderr != "" {
		return fmt.Sprintf("command %q exited with status %d: %s", e.Binary, e.ExitCode, strings.TrimSpace(e.Stderr))
	}
	return fmt.Sprintf("command %q exited with status %d: %v", e.Binary, e.ExitCode, e.Err)
}

func (e *CommandError) Unwrap() error {
	return e.Err
}

// CommandRunner executes validated argv-only host commands without shell concatenation.
type CommandRunner interface {
	Run(ctx context.Context, spec CommandSpec) (CommandResult, error)
}

// OSCommandRunner implements CommandRunner using os/exec strictly with argv slices.
type OSCommandRunner struct{}

// NewOSCommandRunner returns a new OSCommandRunner.
func NewOSCommandRunner() *OSCommandRunner {
	return &OSCommandRunner{}
}

// ValidateCommandSpec enforces fail-closed argv-only security invariants.
func ValidateCommandSpec(spec CommandSpec) error {
	bin := spec.Binary
	if strings.TrimSpace(bin) == "" || bin != strings.TrimSpace(bin) {
		return fmt.Errorf("%w: binary must be non-empty without surrounding whitespace", ErrInvalidCommand)
	}
	if hasUnsafeBinaryChars(bin) {
		return fmt.Errorf("%w: binary contains unsafe characters", ErrInvalidCommand)
	}
	if hasPathTraversal(bin) {
		return fmt.Errorf("%w: binary must not contain path traversal", ErrInvalidCommand)
	}
	if strings.Contains(bin, "/") && !filepath.IsAbs(bin) {
		return fmt.Errorf("%w: relative binary paths are forbidden", ErrInvalidCommand)
	}
	if isForbiddenShell(bin) {
		return fmt.Errorf("%w: %q", ErrShellForbidden, bin)
	}

	for i, arg := range spec.Args {
		if strings.ContainsRune(arg, '\x00') {
			return fmt.Errorf("%w: arg[%d] contains NUL byte", ErrInvalidCommand, i)
		}
	}

	if spec.Dir != "" {
		if err := validateSafePath(spec.Dir); err != nil {
			return fmt.Errorf("%w: dir: %v", ErrInvalidCommand, err)
		}
	}

	for i, kv := range spec.Env {
		if strings.ContainsAny(kv, "\x00\n\r") {
			return fmt.Errorf("%w: env[%d] contains forbidden control character", ErrInvalidCommand, i)
		}
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			return fmt.Errorf("%w: env[%d] must be KEY=VALUE", ErrInvalidCommand, i)
		}
	}
	return nil
}

// Run executes the validated command directly via os/exec without any shell.
func (r *OSCommandRunner) Run(ctx context.Context, spec CommandSpec) (CommandResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ValidateCommandSpec(spec); err != nil {
		return CommandResult{}, err
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if spec.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}

	cmd := osexec.CommandContext(runCtx, spec.Binary, spec.Args...)
	if spec.Dir != "" {
		cmd.Dir = spec.Dir
	}
	if len(spec.Env) > 0 {
		cmd.Env = append(os.Environ(), spec.Env...)
	}
	if spec.Stdin != nil {
		cmd.Stdin = spec.Stdin
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	if spec.Stdout != nil {
		cmd.Stdout = spec.Stdout
	} else {
		cmd.Stdout = &stdoutBuf
	}
	if spec.Stderr != nil {
		cmd.Stderr = spec.Stderr
	} else {
		cmd.Stderr = &stderrBuf
	}

	err := cmd.Run()
	res := CommandResult{
		Stdout: stdoutBuf.String(),
		Stderr: stderrBuf.String(),
	}
	if err != nil {
		var exitErr *osexec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			return res, &CommandError{
				Binary:   spec.Binary,
				ExitCode: exitErr.ExitCode(),
				Stderr:   res.Stderr,
				Err:      err,
			}
		}
		if runCtx.Err() != nil {
			return res, fmt.Errorf("command %q aborted: %w", spec.Binary, runCtx.Err())
		}
		return res, fmt.Errorf("execute %q: %w", spec.Binary, err)
	}
	return res, nil
}

func isForbiddenShell(bin string) bool {
	base := strings.ToLower(filepath.Base(bin))
	_, forbidden := forbiddenShellBinaries[base]
	return forbidden
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func hasUnsafeBinaryChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' || r == ';' || r == '|' || r == '&' || r == '$' || r == '`' {
			return true
		}
	}
	return false
}

func hasPathTraversal(p string) bool {
	if strings.ContainsRune(p, '\\') {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func validateSafePath(p string) error {
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidPath)
	}
	if hasControlChars(p) {
		return fmt.Errorf("%w: path contains forbidden control character", ErrInvalidPath)
	}
	if hasPathTraversal(p) {
		return fmt.Errorf("%w: path traversal is forbidden", ErrInvalidPath)
	}
	return nil
}

func validateAbsolutePath(p string) error {
	if err := validateSafePath(p); err != nil {
		return err
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%w: path must be absolute: %q", ErrInvalidPath, p)
	}
	return nil
}

func writeFileAtomic(dstPath string, data []byte, perm os.FileMode) error {
	if err := validateSafePath(dstPath); err != nil {
		return err
	}
	dir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create parent dir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".ops-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return fmt.Errorf("re-chmod temp file: %w", err)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpPath, dstPath, err)
	}
	cleanup = false
	return nil
}

// AllowedHostServices defines the strict allowlist of manageable host systemd services.
var AllowedHostServices = []string{
	"nginx",
	"postgresql",
	"hosting-panel-cache",
	"hosting-panel-queue",
	"hosting-panel-server",
	"hosting-panel-orchestrator",
	"hosting-panel-agent",
	"hosting-panel-telemetry",
	"docker",
	"ssh",
	"sshd",
	"valkey-server",
	"redis-server",
	"proftpd",
	"fail2ban",
	"php8.2-fpm",
	"php8.3-fpm",
	"php8.4-fpm",
}

const (
	// ServiceTierCore covers critical infrastructure and remote access units protected against in-band stop.
	ServiceTierCore = "core"
	// ServiceTierControlPlane covers self-managed Hoist Panel control-plane & ingress units protected against in-band stop.
	ServiceTierControlPlane = "control_plane"
	// ServiceTierWorkload covers auxiliary and workload daemons with full lifecycle controls.
	ServiceTierWorkload = "workload"

	defaultListServicesTimeout   = 5 * time.Second
	defaultManageServiceTimeout  = 25 * time.Second
	defaultPreflightTimeout      = 5 * time.Second
	defaultUmbrellaLookupTimeout = 3 * time.Second
)

var allowedServiceSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(AllowedHostServices))
	for _, svc := range AllowedHostServices {
		m[svc] = struct{}{}
	}
	return m
}()

var allowedServiceActions = map[string]struct{}{
	"start":   {},
	"stop":    {},
	"restart": {},
	"reload":  {},
}

// ServiceProtectionTier classifies a host service into core, control_plane, or workload.
func ServiceProtectionTier(name string) string {
	switch name {
	case "ssh", "sshd", "postgresql", "hosting-panel-cache", "hosting-panel-queue":
		return ServiceTierCore
	case "hosting-panel-agent", "hosting-panel-server", "nginx":
		return ServiceTierControlPlane
	default:
		return ServiceTierWorkload
	}
}

// IsProtectedFromStop reports whether anti-lockout policy forbids stopping name in-band.
func IsProtectedFromStop(name string) bool {
	tier := ServiceProtectionTier(name)
	return tier == ServiceTierCore || tier == ServiceTierControlPlane
}

func isSelfManagedService(name string) bool {
	return name == "hosting-panel-agent" || name == "hosting-panel-server"
}

// ServiceStatus describes the live systemd state of an allowlisted host service.
type ServiceStatus struct {
	Name           string
	Installed      bool
	LoadState      string
	UnitFileState  string
	ActiveState    string
	SubState       string
	Enabled        bool
	CanReload      bool
	CanStop        bool
	ProtectionTier string
	MemoryBytes    uint64
	Uptime         time.Duration
	MainPID        int
	NRestarts      uint32
	Result         string
	Description    string
}

// ManageServiceOutcome describes the execution result of a ManageServiceWithOutcome call.
type ManageServiceOutcome struct {
	Deferred bool
}

type listServicesCall struct {
	done chan struct{}
	res  []ServiceStatus
	err  error
}

// ServiceManager inspects and controls strictly allowlisted host systemd services.
type ServiceManager struct {
	Runner                  CommandRunner
	SystemctlBinary         string
	SystemdRunBinary        string
	NginxBinary             string
	Clock                   func() time.Time
	DeferSelfRestart        bool
	PreValidateNginx        bool
	ResolveUmbrellaChildren bool
	RejectUnitAliases       bool

	listMu   sync.Mutex
	inflight *listServicesCall
}

// NewServiceManager creates a ServiceManager with safe defaults.
func NewServiceManager(runner CommandRunner) *ServiceManager {
	if runner == nil {
		runner = NewOSCommandRunner()
	}
	return &ServiceManager{
		Runner:           runner,
		SystemctlBinary:  "systemctl",
		SystemdRunBinary: "systemd-run",
		NginxBinary:      "nginx",
		Clock:            time.Now,
	}
}

// ValidateServiceName enforces the strict host service allowlist.
func ValidateServiceName(name string) error {
	if _, ok := allowedServiceSet[name]; !ok {
		return fmt.Errorf("%w: %q", ErrServiceNotAllowed, name)
	}
	return nil
}

// ValidateServiceAction enforces the strict lifecycle action allowlist.
func ValidateServiceAction(action string) error {
	if _, ok := allowedServiceActions[action]; !ok {
		return fmt.Errorf("%w: %q", ErrInvalidServiceAction, action)
	}
	return nil
}

func cloneServiceStatuses(in []ServiceStatus) []ServiceStatus {
	if len(in) == 0 {
		return nil
	}
	out := make([]ServiceStatus, len(in))
	copy(out, in)
	return out
}

// ListServices queries systemd for all allowlisted host services via `systemctl show`.
// Concurrent overlapping calls coalesce in-flight with 0ms cache TTL so burst traffic
// spawns only one bounded subprocess while sequential reads always query live state.
func (m *ServiceManager) ListServices(ctx context.Context) ([]ServiceStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return nil, ErrMissingRunner
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	m.listMu.Lock()
	if call := m.inflight; call != nil {
		m.listMu.Unlock()
		select {
		case <-call.done:
			if call.err != nil {
				return nil, call.err
			}
			return cloneServiceStatuses(call.res), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	call := &listServicesCall{done: make(chan struct{})}
	m.inflight = call
	m.listMu.Unlock()

	go func() {
		execCtx, cancel := context.WithTimeout(context.Background(), defaultListServicesTimeout)
		defer cancel()
		svcs, err := m.fetchServices(execCtx)

		m.listMu.Lock()
		call.res = svcs
		call.err = err
		if m.inflight == call {
			m.inflight = nil
		}
		close(call.done)
		m.listMu.Unlock()
	}()

	select {
	case <-call.done:
		if call.err != nil {
			return nil, call.err
		}
		return cloneServiceStatuses(call.res), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (m *ServiceManager) fetchServices(ctx context.Context) ([]ServiceStatus, error) {
	bin := m.SystemctlBinary
	if bin == "" {
		bin = "systemctl"
	}

	args := make([]string, 0, len(AllowedHostServices)+4)
	args = append(args,
		"show",
		"--no-pager",
		"--property=Id,LoadState,UnitFileState,ActiveState,SubState,CanReload,MemoryCurrent,ActiveEnterTimestamp,MainPID,NRestarts,Result,Description",
		"--",
	)
	args = append(args, AllowedHostServices...)

	res, err := m.Runner.Run(ctx, CommandSpec{
		Binary:  bin,
		Args:    args,
		Timeout: defaultListServicesTimeout,
	})
	if err != nil {
		return nil, fmt.Errorf("systemctl show host services: %w", err)
	}

	now := time.Now()
	if m.Clock != nil {
		now = m.Clock()
	}

	services := parseSystemctlShowServices(res.Stdout, now)
	if m.ResolveUmbrellaChildren {
		m.enrichPostgreSQLUmbrella(ctx, bin, services)
	}
	return services, nil
}

func (m *ServiceManager) enrichPostgreSQLUmbrella(ctx context.Context, bin string, services []ServiceStatus) {
	pgIdx := -1
	for i := range services {
		if services[i].Name == "postgresql" {
			pgIdx = i
			break
		}
	}
	if pgIdx < 0 {
		return
	}
	pg := &services[pgIdx]
	if pg.ActiveState != "active" || pg.SubState != "exited" || pg.MainPID > 0 {
		return
	}

	res, err := m.Runner.Run(ctx, CommandSpec{
		Binary:  bin,
		Args:    []string{"show", "--no-pager", "--property=ActiveState,MainPID,MemoryCurrent", "--", "postgresql@*.service"},
		Timeout: defaultUmbrellaLookupTimeout,
	})
	if err != nil || strings.TrimSpace(res.Stdout) == "" {
		return
	}

	var totalMem uint64
	var primaryPID int
	for _, block := range splitParagraphBlocks(res.Stdout) {
		props := parseKeyValueBlock(block)
		if strings.TrimSpace(props["ActiveState"]) != "active" {
			continue
		}
		if rawPID := strings.TrimSpace(props["MainPID"]); rawPID != "" && primaryPID == 0 {
			if parsed, perr := strconv.Atoi(rawPID); perr == nil && parsed > 0 {
				primaryPID = parsed
			}
		}
		if rawMem := strings.TrimSpace(props["MemoryCurrent"]); rawMem != "" && rawMem != "[not set]" {
			if parsed, perr := strconv.ParseUint(rawMem, 10, 64); perr == nil && parsed != ^uint64(0) {
				totalMem += parsed
			}
		}
	}
	if primaryPID > 0 {
		pg.MainPID = primaryPID
	}
	if totalMem > 0 {
		pg.MemoryBytes = totalMem
	}
}

// ManageService executes an allowlisted lifecycle action on an allowlisted host service.
func (m *ServiceManager) ManageService(ctx context.Context, name, action string) error {
	_, err := m.ManageServiceWithOutcome(ctx, name, action)
	return err
}

// ManageServiceWithOutcome executes an allowlisted lifecycle action with anti-lockout guards,
// optional nginx -t preflight, optional detached self-restart scheduling, and typed error mapping.
func (m *ServiceManager) ManageServiceWithOutcome(ctx context.Context, name, action string) (ManageServiceOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return ManageServiceOutcome{}, ErrMissingRunner
	}
	if err := ValidateServiceName(name); err != nil {
		return ManageServiceOutcome{}, err
	}
	if err := ValidateServiceAction(action); err != nil {
		return ManageServiceOutcome{}, err
	}
	if action == "stop" && IsProtectedFromStop(name) {
		return ManageServiceOutcome{}, fmt.Errorf("%w: %q cannot be stopped in-band; use restart or out-of-band console", ErrServiceProtected, name)
	}

	bin := m.SystemctlBinary
	if bin == "" {
		bin = "systemctl"
	}

	if m.RejectUnitAliases {
		if err := m.ensureManageableUnit(ctx, bin, name); err != nil {
			return ManageServiceOutcome{}, err
		}
	}

	if m.PreValidateNginx && name == "nginx" && (action == "reload" || action == "restart") {
		nginxBin := m.NginxBinary
		if nginxBin == "" {
			nginxBin = "nginx"
		}
		if _, err := m.Runner.Run(ctx, CommandSpec{
			Binary:  nginxBin,
			Args:    []string{"-t"},
			Timeout: defaultPreflightTimeout,
		}); err != nil {
			return ManageServiceOutcome{}, classifyServiceCommandError("nginx", "config-test", err)
		}
	}

	if m.DeferSelfRestart && action == "restart" && isSelfManagedService(name) {
		if err := m.scheduleDeferredRestart(ctx, bin, name); err != nil {
			return ManageServiceOutcome{}, err
		}
		return ManageServiceOutcome{Deferred: true}, nil
	}

	_, err := m.Runner.Run(ctx, CommandSpec{
		Binary:  bin,
		Args:    []string{action, "--", name},
		Timeout: defaultManageServiceTimeout,
	})
	if err != nil {
		return ManageServiceOutcome{}, classifyServiceCommandError(name, action, err)
	}
	return ManageServiceOutcome{}, nil
}

func (m *ServiceManager) ensureManageableUnit(ctx context.Context, systemctlBin, name string) error {
	res, err := m.Runner.Run(ctx, CommandSpec{
		Binary:  systemctlBin,
		Args:    []string{"show", "--no-pager", "--property=Id,LoadState,UnitFileState", "--", name + ".service"},
		Timeout: defaultPreflightTimeout,
	})
	if err != nil {
		return classifyServiceCommandError(name, "show", err)
	}
	props := parseKeyValueBlock(res.Stdout)
	if len(props) == 0 {
		return nil
	}
	idName := strings.TrimSuffix(strings.TrimSpace(props["Id"]), ".service")
	loadState := strings.TrimSpace(props["LoadState"])
	unitFileState := strings.TrimSpace(props["UnitFileState"])
	if loadState == "not-found" || loadState == "masked" || unitFileState == "alias" || unitFileState == "masked" {
		return fmt.Errorf("%w: host service %q is not installed on this node (state=%s/%s)", ErrServiceNotInstalled, name, loadState, unitFileState)
	}
	if idName != "" && idName != name {
		return fmt.Errorf("%w: host service %q is an alias for %q; manage %q directly", ErrServiceNotInstalled, name, idName, idName)
	}
	return nil
}

func (m *ServiceManager) scheduleDeferredRestart(ctx context.Context, systemctlBin, name string) error {
	systemdRun := m.SystemdRunBinary
	if systemdRun == "" {
		systemdRun = "systemd-run"
	}
	systemctlPath := systemctlBin
	if !filepath.IsAbs(systemctlPath) {
		if resolved, err := osexec.LookPath(systemctlPath); err == nil && resolved != "" {
			systemctlPath = resolved
		} else {
			systemctlPath = "/usr/bin/systemctl"
		}
	}

	now := time.Now()
	if m.Clock != nil {
		now = m.Clock()
	}
	unitName := fmt.Sprintf("hoist-deferred-restart-%s-%d", name, now.UnixMilli())

	_, err := m.Runner.Run(ctx, CommandSpec{
		Binary: systemdRun,
		Args: []string{
			"--quiet",
			"--on-active=350ms",
			"--collect",
			"--unit=" + unitName,
			systemctlPath,
			"restart",
			"--",
			name,
		},
		Timeout: defaultPreflightTimeout,
	})
	if err != nil {
		// Fallback to non-blocking systemctl if systemd-run is unavailable.
		if errors.Is(err, osexec.ErrNotFound) {
			if _, fbErr := m.Runner.Run(ctx, CommandSpec{
				Binary:  systemctlBin,
				Args:    []string{"restart", "--no-block", "--", name},
				Timeout: defaultPreflightTimeout,
			}); fbErr != nil {
				return classifyServiceCommandError(name, "restart", fbErr)
			}
			return nil
		}
		return classifyServiceCommandError(name, "restart", err)
	}
	return nil
}

func classifyServiceCommandError(name, action string, err error) error {
	if err == nil {
		return nil
	}
	var cmdErr *CommandError
	if !errors.As(err, &cmdErr) {
		return fmt.Errorf("systemctl %s %s: %w", action, name, err)
	}
	stderr := strings.TrimSpace(cmdErr.Stderr)
	lower := strings.ToLower(stderr)

	switch {
	case strings.Contains(lower, "not found") ||
		strings.Contains(lower, "could not be found") ||
		strings.Contains(lower, "no such file") ||
		(cmdErr.ExitCode == 5 && action != "reload"):
		return fmt.Errorf("%w: host service %q is not installed on this node", ErrServiceNotInstalled, name)

	case strings.Contains(lower, "not applicable") ||
		strings.Contains(lower, "cannot be reloaded") ||
		(action == "reload" && cmdErr.ExitCode == 3):
		return fmt.Errorf("%w: service %q does not support live reload; use restart", ErrServiceActionUnsupported, name)

	default:
		if stderr != "" {
			return fmt.Errorf("%w: %s %s failed: %s", ErrServiceCommandFailed, action, name, stderr)
		}
		return fmt.Errorf("%w: %s %s exited with status %d", ErrServiceCommandFailed, action, name, cmdErr.ExitCode)
	}
}

func parseSystemctlShowServices(output string, now time.Time) []ServiceStatus {
	rawBlocks := splitParagraphBlocks(output)
	byName := make(map[string]ServiceStatus, len(rawBlocks))
	positional := len(rawBlocks) == len(AllowedHostServices)

	for i, block := range rawBlocks {
		props := parseKeyValueBlock(block)
		if len(props) == 0 {
			continue
		}
		idName := strings.TrimSuffix(strings.TrimSpace(props["Id"]), ".service")
		unitFileState := strings.TrimSpace(props["UnitFileState"])

		name := idName
		if positional {
			queried := AllowedHostServices[i]
			// Detect systemd unit aliases (e.g. Debian sshd.service -> Id=ssh.service) so
			// the alias does not clobber the primary unit entry or show as duplicate active.
			if idName != "" && idName != queried {
				if _, knownTarget := allowedServiceSet[idName]; knownTarget {
					byName[queried] = ServiceStatus{
						Name:           queried,
						Installed:      false,
						LoadState:      "not-found",
						UnitFileState:  "alias",
						ActiveState:    "inactive",
						SubState:       "dead",
						Enabled:        false,
						CanReload:      false,
						CanStop:        false,
						ProtectionTier: ServiceProtectionTier(queried),
						Description:    fmt.Sprintf("Alias for %s.service", idName),
					}
					continue
				}
			}
			name = queried
		} else if name == "" && i < len(AllowedHostServices) {
			name = AllowedHostServices[i]
		}
		if _, ok := allowedServiceSet[name]; !ok {
			continue
		}

		loadState := strings.TrimSpace(props["LoadState"])
		activeState := strings.TrimSpace(props["ActiveState"])
		subState := strings.TrimSpace(props["SubState"])
		installed := loadState != "" &&
			loadState != "not-found" &&
			loadState != "masked" &&
			unitFileState != "alias" &&
			unitFileState != "masked"

		var enabled bool
		if unitFileState != "" {
			switch unitFileState {
			case "enabled", "enabled-runtime", "static", "indirect":
				enabled = installed
			default:
				enabled = false
			}
		} else {
			enabled = installed && loadState == "loaded"
		}

		rawCanReload := strings.TrimSpace(props["CanReload"])
		var canReload bool
		if rawCanReload != "" {
			canReload = installed && strings.EqualFold(rawCanReload, "yes")
		} else {
			canReload = installed
		}

		var memBytes uint64
		if rawMem := strings.TrimSpace(props["MemoryCurrent"]); rawMem != "" && rawMem != "[not set]" {
			if parsed, err := strconv.ParseUint(rawMem, 10, 64); err == nil && parsed != ^uint64(0) {
				memBytes = parsed
			}
		}

		var pid int
		if rawPID := strings.TrimSpace(props["MainPID"]); rawPID != "" {
			if parsed, err := strconv.Atoi(rawPID); err == nil && parsed > 0 {
				pid = parsed
			}
		}

		var nRestarts uint32
		if rawRestarts := strings.TrimSpace(props["NRestarts"]); rawRestarts != "" {
			if parsed, err := strconv.ParseUint(rawRestarts, 10, 32); err == nil {
				nRestarts = uint32(parsed)
			}
		}

		var uptime time.Duration
		if activeState == "active" {
			if ts, ok := parseSystemdTimestamp(props["ActiveEnterTimestamp"]); ok {
				if d := now.Sub(ts); d > 0 {
					uptime = d.Truncate(time.Second)
				}
			}
		}

		byName[name] = ServiceStatus{
			Name:           name,
			Installed:      installed,
			LoadState:      loadState,
			UnitFileState:  unitFileState,
			ActiveState:    activeState,
			SubState:       subState,
			Enabled:        enabled,
			CanReload:      canReload,
			CanStop:        installed && !IsProtectedFromStop(name),
			ProtectionTier: ServiceProtectionTier(name),
			MemoryBytes:    memBytes,
			Uptime:         uptime,
			MainPID:        pid,
			NRestarts:      nRestarts,
			Result:         strings.TrimSpace(props["Result"]),
			Description:    strings.TrimSpace(props["Description"]),
		}
	}

	// Return services in deterministic allowlist order.
	services := make([]ServiceStatus, 0, len(AllowedHostServices))
	for _, svc := range AllowedHostServices {
		if st, ok := byName[svc]; ok {
			services = append(services, st)
		} else {
			services = append(services, ServiceStatus{
				Name:           svc,
				Installed:      false,
				LoadState:      "not-found",
				ActiveState:    "inactive",
				SubState:       "dead",
				Enabled:        false,
				CanReload:      false,
				CanStop:        false,
				ProtectionTier: ServiceProtectionTier(svc),
			})
		}
	}
	return services
}

func splitParagraphBlocks(s string) []string {
	normalized := strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	var blocks []string
	var cur []string
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			if len(cur) > 0 {
				blocks = append(blocks, strings.Join(cur, "\n"))
				cur = nil
			}
			continue
		}
		cur = append(cur, line)
	}
	if len(cur) > 0 {
		blocks = append(blocks, strings.Join(cur, "\n"))
	}
	return blocks
}

func parseKeyValueBlock(block string) map[string]string {
	props := make(map[string]string)
	for _, line := range strings.Split(block, "\n") {
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		props[strings.TrimSpace(line[:idx])] = strings.TrimSpace(line[idx+1:])
	}
	return props
}

func parseSystemdTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "n/a" {
		return time.Time{}, false
	}
	if strings.HasPrefix(s, "@") {
		secStr := strings.TrimPrefix(s, "@")
		if dot := strings.IndexByte(secStr, '.'); dot >= 0 {
			secStr = secStr[:dot]
		}
		if sec, err := strconv.ParseInt(secStr, 10, 64); err == nil && sec > 0 {
			return time.Unix(sec, 0).UTC(), true
		}
	}
	layouts := []string{
		"Mon 2006-01-02 15:04:05 MST",
		"Mon 2006-01-02 15:04:05 -0700",
		"2006-01-02 15:04:05 MST",
		time.RFC3339,
		time.RFC3339Nano,
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// AllowedServiceList returns a sorted copy of the allowlisted service names.
func AllowedServiceList() []string {
	out := make([]string, len(AllowedHostServices))
	copy(out, AllowedHostServices)
	sort.Strings(out)
	return out
}
