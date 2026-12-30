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
	"valkey-server",
	"redis-server",
	"ssh",
	"sshd",
	"proftpd",
	"fail2ban",
	"php8.2-fpm",
	"php8.3-fpm",
	"php8.4-fpm",
	"hosting-panel-server",
	"hosting-panel-orchestrator",
	"hosting-panel-agent",
	"hosting-panel-telemetry",
}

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

// ServiceStatus describes the live systemd state of an allowlisted host service.
type ServiceStatus struct {
	Name        string
	Installed   bool
	LoadState   string
	ActiveState string
	SubState    string
	MemoryBytes uint64
	Uptime      time.Duration
	MainPID     int
	Description string
}

// ServiceManager inspects and controls strictly allowlisted host systemd services.
type ServiceManager struct {
	Runner          CommandRunner
	SystemctlBinary string
	Clock           func() time.Time
}

// NewServiceManager creates a ServiceManager with safe defaults.
func NewServiceManager(runner CommandRunner) *ServiceManager {
	if runner == nil {
		runner = NewOSCommandRunner()
	}
	return &ServiceManager{
		Runner:          runner,
		SystemctlBinary: "systemctl",
		Clock:           time.Now,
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

// ListServices queries systemd for all allowlisted host services via `systemctl show`.
func (m *ServiceManager) ListServices(ctx context.Context) ([]ServiceStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return nil, ErrMissingRunner
	}

	bin := m.SystemctlBinary
	if bin == "" {
		bin = "systemctl"
	}

	args := make([]string, 0, len(AllowedHostServices)+4)
	args = append(args,
		"show",
		"--no-pager",
		"--property=Id,LoadState,ActiveState,SubState,MemoryCurrent,ActiveEnterTimestamp,MainPID,Description",
		"--",
	)
	args = append(args, AllowedHostServices...)

	res, err := m.Runner.Run(ctx, CommandSpec{
		Binary: bin,
		Args:   args,
	})
	if err != nil {
		return nil, fmt.Errorf("systemctl show host services: %w", err)
	}

	now := time.Now()
	if m.Clock != nil {
		now = m.Clock()
	}

	return parseSystemctlShowServices(res.Stdout, now), nil
}

// ManageService executes an allowlisted lifecycle action on an allowlisted host service.
func (m *ServiceManager) ManageService(ctx context.Context, name, action string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.Runner == nil {
		return ErrMissingRunner
	}
	if err := ValidateServiceName(name); err != nil {
		return err
	}
	if err := ValidateServiceAction(action); err != nil {
		return err
	}

	bin := m.SystemctlBinary
	if bin == "" {
		bin = "systemctl"
	}

	_, err := m.Runner.Run(ctx, CommandSpec{
		Binary: bin,
		Args:   []string{action, "--", name},
	})
	if err != nil {
		return fmt.Errorf("systemctl %s %s: %w", action, name, err)
	}
	return nil
}

func parseSystemctlShowServices(output string, now time.Time) []ServiceStatus {
	rawBlocks := splitParagraphBlocks(output)
	byName := make(map[string]ServiceStatus, len(rawBlocks))

	for i, block := range rawBlocks {
		props := parseKeyValueBlock(block)
		if len(props) == 0 {
			continue
		}
		name := strings.TrimSuffix(strings.TrimSpace(props["Id"]), ".service")
		if name == "" && i < len(AllowedHostServices) {
			name = AllowedHostServices[i]
		}
		if _, ok := allowedServiceSet[name]; !ok {
			continue
		}

		loadState := strings.TrimSpace(props["LoadState"])
		activeState := strings.TrimSpace(props["ActiveState"])
		subState := strings.TrimSpace(props["SubState"])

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

		var uptime time.Duration
		if activeState == "active" {
			if ts, ok := parseSystemdTimestamp(props["ActiveEnterTimestamp"]); ok {
				if d := now.Sub(ts); d > 0 {
					uptime = d.Truncate(time.Second)
				}
			}
		}

		byName[name] = ServiceStatus{
			Name:        name,
			Installed:   loadState != "" && loadState != "not-found",
			LoadState:   loadState,
			ActiveState: activeState,
			SubState:    subState,
			MemoryBytes: memBytes,
			Uptime:      uptime,
			MainPID:     pid,
			Description: strings.TrimSpace(props["Description"]),
		}
	}

	// Return services in deterministic allowlist order.
	services := make([]ServiceStatus, 0, len(AllowedHostServices))
	for _, svc := range AllowedHostServices {
		if st, ok := byName[svc]; ok {
			services = append(services, st)
		} else {
			services = append(services, ServiceStatus{
				Name:        svc,
				Installed:   false,
				LoadState:   "not-found",
				ActiveState: "inactive",
				SubState:    "dead",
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
