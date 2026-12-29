package exec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	// ErrInvalidSpec indicates a command specification failed fail-closed validation.
	ErrInvalidSpec = errors.New("invalid command specification")
	// ErrShellBinaryForbidden indicates a shell interpreter binary was requested.
	ErrShellBinaryForbidden = errors.New("shell binary execution is forbidden")
)

var (
	forbiddenShells = map[string]struct{}{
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
	cgroupMemRe  = regexp.MustCompile(`^[0-9]+[KMGT]?$`)
	cgroupCPURe  = regexp.MustCompile(`^[0-9]+%$`)
	cgroupUnitRe = regexp.MustCompile(`^[a-zA-Z0-9._@-]+$`)
)

// LogSink receives streamed stdout and stderr chunks from executed commands.
type LogSink interface {
	WriteLog(stream string, data []byte)
}

// LogSinkFunc adapts a function to the LogSink interface.
type LogSinkFunc func(stream string, data []byte)

// WriteLog invokes the underlying function.
func (f LogSinkFunc) WriteLog(stream string, data []byte) {
	if f != nil {
		f(stream, data)
	}
}

// BuildCgroupSpec defines transient systemd-run cgroup resource constraints for builds.
type BuildCgroupSpec struct {
	UnitName   string
	MemoryMax  string
	MemoryHigh string
	CPUQuota   string
	TasksMax   int
}

// CmdSpec specifies a strictly argv-only command execution.
type CmdSpec struct {
	Binary      string
	Args        []string
	Dir         string
	Env         []string
	ClearEnv    bool
	Timeout     time.Duration
	BuildCgroup *BuildCgroupSpec
}

// ExitError wraps a non-zero exit code from a subprocess.
type ExitError struct {
	ExitCode int
	Err      error
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("command exited with status %d: %v", e.ExitCode, e.Err)
}

func (e *ExitError) Unwrap() error {
	return e.Err
}

// Runner executes argv-only host commands with streaming log output.
type Runner interface {
	Run(ctx context.Context, spec CmdSpec, sink LogSink) error
}

// OSRunner executes commands via os/exec strictly using argv slices.
type OSRunner struct {
	// SystemdRunBinary overrides the systemd-run executable path (defaults to "systemd-run").
	SystemdRunBinary string
}

// NewOSRunner returns an OSRunner configured with safe defaults.
func NewOSRunner() *OSRunner {
	return &OSRunner{
		SystemdRunBinary: "systemd-run",
	}
}

// ValidateCmdSpec enforces fail-closed argv-only security constraints.
func ValidateCmdSpec(spec CmdSpec) error {
	bin := spec.Binary
	if strings.TrimSpace(bin) == "" || bin != strings.TrimSpace(bin) {
		return fmt.Errorf("%w: binary must be non-empty without surrounding whitespace", ErrInvalidSpec)
	}
	if containsUnsafeBinaryChars(bin) {
		return fmt.Errorf("%w: binary contains unsafe control or whitespace characters", ErrInvalidSpec)
	}
	if hasPathTraversal(bin) {
		return fmt.Errorf("%w: binary must not contain path traversal", ErrInvalidSpec)
	}
	// Allow either a bare command name (looked up in PATH) or an absolute path.
	if strings.Contains(bin, "/") && !filepath.IsAbs(bin) {
		return fmt.Errorf("%w: relative binary paths are forbidden", ErrInvalidSpec)
	}
	base := strings.ToLower(filepath.Base(bin))
	if _, forbidden := forbiddenShells[base]; forbidden {
		return fmt.Errorf("%w: %q", ErrShellBinaryForbidden, bin)
	}

	for i, arg := range spec.Args {
		if strings.ContainsRune(arg, '\x00') {
			return fmt.Errorf("%w: arg[%d] contains NUL byte", ErrInvalidSpec, i)
		}
	}

	if spec.Dir != "" {
		if strings.ContainsAny(spec.Dir, "\x00\n\r") || hasPathTraversal(spec.Dir) {
			return fmt.Errorf("%w: invalid working directory", ErrInvalidSpec)
		}
	}

	for i, kv := range spec.Env {
		if strings.ContainsAny(kv, "\x00\n\r") {
			return fmt.Errorf("%w: env[%d] contains forbidden control character", ErrInvalidSpec, i)
		}
		if !strings.Contains(kv, "=") {
			return fmt.Errorf("%w: env[%d] must be KEY=VALUE", ErrInvalidSpec, i)
		}
	}

	if spec.BuildCgroup != nil {
		if err := validateBuildCgroup(spec.BuildCgroup); err != nil {
			return err
		}
	}

	return nil
}

func validateBuildCgroup(cg *BuildCgroupSpec) error {
	if cg.UnitName != "" && !cgroupUnitRe.MatchString(cg.UnitName) {
		return fmt.Errorf("%w: invalid build cgroup unit name %q", ErrInvalidSpec, cg.UnitName)
	}
	if cg.MemoryMax != "" && !cgroupMemRe.MatchString(cg.MemoryMax) {
		return fmt.Errorf("%w: invalid build cgroup MemoryMax %q", ErrInvalidSpec, cg.MemoryMax)
	}
	if cg.MemoryHigh != "" && !cgroupMemRe.MatchString(cg.MemoryHigh) {
		return fmt.Errorf("%w: invalid build cgroup MemoryHigh %q", ErrInvalidSpec, cg.MemoryHigh)
	}
	if cg.CPUQuota != "" && !cgroupCPURe.MatchString(cg.CPUQuota) {
		return fmt.Errorf("%w: invalid build cgroup CPUQuota %q", ErrInvalidSpec, cg.CPUQuota)
	}
	if cg.TasksMax < 0 {
		return fmt.Errorf("%w: build cgroup TasksMax cannot be negative", ErrInvalidSpec)
	}
	return nil
}

func containsUnsafeBinaryChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return true
		}
	}
	return false
}

func hasPathTraversal(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// BuildArgv constructs the final binary and argv slice, applying the optional
// systemd-run cgroup wrapper without ever concatenating shell strings.
func (r *OSRunner) BuildArgv(spec CmdSpec) (string, []string, error) {
	if err := ValidateCmdSpec(spec); err != nil {
		return "", nil, err
	}
	if spec.BuildCgroup == nil {
		argsCopy := make([]string, len(spec.Args))
		copy(argsCopy, spec.Args)
		return spec.Binary, argsCopy, nil
	}

	sdBin := r.SystemdRunBinary
	if sdBin == "" {
		sdBin = "systemd-run"
	}

	args := []string{"--scope"}
	if spec.BuildCgroup.UnitName != "" {
		args = append(args, "-u", spec.BuildCgroup.UnitName)
	}
	if spec.BuildCgroup.MemoryMax != "" {
		args = append(args, "-p", "MemoryMax="+spec.BuildCgroup.MemoryMax)
	}
	if spec.BuildCgroup.MemoryHigh != "" {
		args = append(args, "-p", "MemoryHigh="+spec.BuildCgroup.MemoryHigh)
	}
	if spec.BuildCgroup.CPUQuota != "" {
		args = append(args, "-p", "CPUQuota="+spec.BuildCgroup.CPUQuota)
	}
	if spec.BuildCgroup.TasksMax > 0 {
		args = append(args, "-p", "TasksMax="+strconv.Itoa(spec.BuildCgroup.TasksMax))
	}
	args = append(args, "--", spec.Binary)
	args = append(args, spec.Args...)
	return sdBin, args, nil
}

// Run executes the validated command with optional timeout and live stdout/stderr streaming.
func (r *OSRunner) Run(ctx context.Context, spec CmdSpec, sink LogSink) error {
	bin, args, err := r.BuildArgv(spec)
	if err != nil {
		return err
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if spec.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}

	cmd := osexec.CommandContext(runCtx, bin, args...)
	if spec.Dir != "" {
		cmd.Dir = spec.Dir
	}
	if spec.ClearEnv {
		cmd.Env = append([]string{}, spec.Env...)
	} else if len(spec.Env) > 0 {
		cmd.Env = append(os.Environ(), spec.Env...)
	}

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdout pipe: %w", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %q: %w", bin, err)
	}

	var sinkMu sync.Mutex
	var wg sync.WaitGroup
	streamPipe := func(streamName string, rc io.ReadCloser) {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, rerr := rc.Read(buf)
			if n > 0 && sink != nil {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				sinkMu.Lock()
				sink.WriteLog(streamName, chunk)
				sinkMu.Unlock()
			}
			if rerr != nil {
				return
			}
		}
	}

	wg.Add(2)
	go streamPipe("stdout", stdoutPipe)
	go streamPipe("stderr", stderrPipe)

	wg.Wait()
	waitErr := cmd.Wait()
	if waitErr != nil {
		if runCtx.Err() != nil {
			return fmt.Errorf("command %q aborted: %w", bin, runCtx.Err())
		}
		var exitErr *osexec.ExitError
		if errors.As(waitErr, &exitErr) {
			return &ExitError{ExitCode: exitErr.ExitCode(), Err: exitErr}
		}
		return waitErr
	}
	return nil
}
