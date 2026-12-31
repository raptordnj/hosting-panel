package docker

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// AddonID is the registered capability-gate addon identifier for Docker Apps.
	AddonID      = "docker-apps"
	AddonVersion = "1.0.0"

	OpDetect           = "docker.detect"
	OpInstallEngine    = "docker.install_engine"
	OpDeployImage      = "docker.deploy_image"
	OpDeployDockerfile = "docker.deploy_dockerfile"
	OpDeployCompose    = "docker.deploy_compose"
	OpLifecycle        = "docker.lifecycle"
	OpInspect          = "docker.inspect"
	OpStats            = "docker.stats"
	OpLogs             = "docker.logs"
	OpExecOnce         = "docker.exec_once"
	OpVolumes          = "docker.volumes"

	ContainerPortMin = 1
	ContainerPortMax = 65535
	HostPortMin      = 10000
	HostPortMax      = 60000

	MinCPUs      = 0.1
	MaxCPUs      = 64.0
	MinMemoryMB  = 32
	MaxMemoryMB  = 65536
	MinPIDsLimit = 16
	MaxPIDsLimit = 4096

	DefaultCPUs      = 1.0
	DefaultMemoryMB  = 512
	DefaultPIDsLimit = 256

	DefaultLogTailLines = 200
	MaxLogTailLines     = 2000
	MaxExecOutputBytes  = 64 * 1024 // 64 KiB
	DefaultRunMaxBytes  = 1 << 20   // 1 MiB
	MaxExecTimeoutSec   = 120
	DefaultExecTimeout  = 30

	DefaultAppsRoot        = "/srv/apps"
	DefaultNginxManagedDir = "/etc/nginx/conf.d/platform-managed"
	DefaultNginxStagingDir = "/var/lib/hosting-panel/nginx-staging"
	DefaultLockDir         = "/run/hosting-panel/locks"
	DefaultNginxBinary     = "nginx"
	DefaultOSReleasePath   = "/etc/os-release"
	DefaultAptKeyringsDir  = "/etc/apt/keyrings"
	DefaultAptSourcesDir   = "/etc/apt/sources.list.d"
)

var (
	// ErrValidation indicates a fail-closed input validation failure.
	ErrValidation = errors.New("docker validation error")
	// ErrShellForbidden indicates a shell interpreter binary was requested.
	ErrShellForbidden = errors.New("shell binary execution is forbidden")
	// ErrOwnershipDenied indicates a target container or volume is not owned by the requested app_id.
	ErrOwnershipDenied = errors.New("docker resource ownership denied")
	// ErrEngineUnavailable indicates neither Docker nor Podman is installed/reachable.
	ErrEngineUnavailable = errors.New("container engine unavailable")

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
)

// Config configures host directories, external binary names, dry-run behavior,
// and injectable executors for the hardened Docker Engine provider.
type Config struct {
	AppsRoot        string
	NginxManagedDir string
	NginxStagingDir string
	LockDir         string
	NginxBinary     string
	OSReleasePath   string
	AptKeyringsDir  string
	AptSourcesDir   string
	DryRunOS        bool
	Runner          CommandRunner
	HTTPClient      *http.Client
}

func (c Config) withDefaults() Config {
	out := c
	if strings.TrimSpace(out.AppsRoot) == "" {
		out.AppsRoot = DefaultAppsRoot
	}
	out.AppsRoot = filepath.Clean(out.AppsRoot)

	if strings.TrimSpace(out.NginxManagedDir) == "" {
		out.NginxManagedDir = DefaultNginxManagedDir
	}
	out.NginxManagedDir = filepath.Clean(out.NginxManagedDir)

	if strings.TrimSpace(out.NginxStagingDir) == "" {
		out.NginxStagingDir = DefaultNginxStagingDir
	}
	out.NginxStagingDir = filepath.Clean(out.NginxStagingDir)

	if strings.TrimSpace(out.LockDir) == "" {
		out.LockDir = DefaultLockDir
	}
	out.LockDir = filepath.Clean(out.LockDir)

	if strings.TrimSpace(out.NginxBinary) == "" {
		out.NginxBinary = DefaultNginxBinary
	}
	if strings.TrimSpace(out.OSReleasePath) == "" {
		out.OSReleasePath = DefaultOSReleasePath
	}
	if strings.TrimSpace(out.AptKeyringsDir) == "" {
		out.AptKeyringsDir = DefaultAptKeyringsDir
	}
	if strings.TrimSpace(out.AptSourcesDir) == "" {
		out.AptSourcesDir = DefaultAptSourcesDir
	}
	if out.Runner == nil {
		out.Runner = NewOSCommandRunner()
	}
	if out.HTTPClient == nil {
		out.HTTPClient = &http.Client{Timeout: 3 * time.Second}
	}
	return out
}

// CommandSpec defines a strictly argv-only subprocess invocation.
type CommandSpec struct {
	Binary   string
	Args     []string
	Dir      string
	Env      []string
	ClearEnv bool
	Stdin    []byte
	MaxBytes int
}

// CommandResult captures bounded stdout/stderr output and process exit status.
type CommandResult struct {
	Stdout    string
	Stderr    string
	ExitCode  int
	Truncated bool
}

// StreamCallback receives live chunks from stdout/stderr during Stream execution.
type StreamCallback func(stream string, data []byte) error

// CommandRunner abstracts host subprocess execution (strictly argv-only) for testability.
type CommandRunner interface {
	LookPath(file string) (string, error)
	Run(ctx context.Context, spec CommandSpec) (CommandResult, error)
	Stream(ctx context.Context, spec CommandSpec, cb StreamCallback) (int, error)
}

// OSCommandRunner implements CommandRunner via os/exec using argv arrays only.
type OSCommandRunner struct{}

// NewOSCommandRunner returns the default fail-closed OS command runner.
func NewOSCommandRunner() *OSCommandRunner {
	return &OSCommandRunner{}
}

// LookPath resolves a binary on PATH after checking it is not a forbidden shell.
func (r *OSCommandRunner) LookPath(file string) (string, error) {
	if err := validateRunnerBinary(file); err != nil {
		return "", err
	}
	return osexec.LookPath(file)
}

// Run executes spec strictly as an argv slice without invoking any shell.
func (r *OSCommandRunner) Run(ctx context.Context, spec CommandSpec) (CommandResult, error) {
	if err := validateCommandSpec(spec); err != nil {
		return CommandResult{}, err
	}

	cmd := osexec.CommandContext(ctx, spec.Binary, spec.Args...)
	if spec.Dir != "" {
		cmd.Dir = spec.Dir
	}
	if spec.ClearEnv {
		cmd.Env = append([]string(nil), spec.Env...)
	} else if len(spec.Env) > 0 {
		cmd.Env = append(os.Environ(), spec.Env...)
	}
	if len(spec.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(spec.Stdin)
	}

	maxBytes := spec.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultRunMaxBytes
	}
	shared := &sharedCap{limit: maxBytes}
	stdoutBuf := &cappedBuffer{cap: shared}
	stderrBuf := &cappedBuffer{cap: shared}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	err := cmd.Run()
	res := CommandResult{
		Stdout:    stdoutBuf.String(),
		Stderr:    stderrBuf.String(),
		Truncated: shared.isTruncated(),
	}
	if err == nil {
		res.ExitCode = 0
		return res, nil
	}
	var exitErr *osexec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
		return res, err
	}
	res.ExitCode = -1
	return res, err
}

// Stream executes spec strictly as an argv slice and emits live stdout/stderr lines to cb.
func (r *OSCommandRunner) Stream(ctx context.Context, spec CommandSpec, cb StreamCallback) (int, error) {
	if err := validateCommandSpec(spec); err != nil {
		return -1, err
	}
	if cb == nil {
		return -1, fmt.Errorf("%w: stream callback must not be nil", ErrValidation)
	}

	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := osexec.CommandContext(streamCtx, spec.Binary, spec.Args...)
	if spec.Dir != "" {
		cmd.Dir = spec.Dir
	}
	if spec.ClearEnv {
		cmd.Env = append([]string(nil), spec.Env...)
	} else if len(spec.Env) > 0 {
		cmd.Env = append(os.Environ(), spec.Env...)
	}

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return -1, fmt.Errorf("stdout pipe: %w", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return -1, fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return -1, fmt.Errorf("start %q: %w", spec.Binary, err)
	}

	var (
		cbMu  sync.Mutex
		cbErr error
		wg    sync.WaitGroup
	)
	recordErr := func(e error) {
		if e == nil {
			return
		}
		cbMu.Lock()
		if cbErr == nil {
			cbErr = e
			cancel()
		}
		cbMu.Unlock()
	}

	readPipe := func(streamName string, rc io.ReadCloser) {
		defer wg.Done()
		reader := bufio.NewReaderSize(rc, 16*1024)
		for {
			line, rerr := reader.ReadBytes('\n')
			if len(line) > 0 {
				cbMu.Lock()
				var emitErr error
				if cbErr == nil {
					emitErr = cb(streamName, line)
					if emitErr != nil {
						cbErr = emitErr
						cancel()
					}
				}
				cbMu.Unlock()
				if emitErr != nil {
					return
				}
			}
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) && streamCtx.Err() == nil {
					recordErr(rerr)
				}
				return
			}
		}
	}

	wg.Add(2)
	go readPipe("stdout", stdoutPipe)
	go readPipe("stderr", stderrPipe)

	wg.Wait()
	waitErr := cmd.Wait()

	cbMu.Lock()
	callbackErr := cbErr
	cbMu.Unlock()

	if callbackErr != nil {
		return -1, callbackErr
	}
	if ctx.Err() != nil {
		return -1, ctx.Err()
	}
	if waitErr != nil {
		var exitErr *osexec.ExitError
		if errors.As(waitErr, &exitErr) {
			return exitErr.ExitCode(), waitErr
		}
		return -1, waitErr
	}
	return 0, nil
}

func validateRunnerBinary(bin string) error {
	if bin == "" || strings.TrimSpace(bin) != bin {
		return fmt.Errorf("%w: binary must be non-empty without surrounding whitespace", ErrValidation)
	}
	for i := 0; i < len(bin); i++ {
		ch := bin[i]
		if ch < 0x20 || ch == 0x7f || ch == ' ' || ch == '\t' {
			return fmt.Errorf("%w: binary %q contains forbidden control or whitespace character", ErrValidation, bin)
		}
	}
	for _, seg := range strings.Split(bin, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: binary %q must not contain path traversal", ErrValidation, bin)
		}
	}
	if strings.Contains(bin, "/") && !filepath.IsAbs(bin) {
		return fmt.Errorf("%w: relative binary path %q is forbidden", ErrValidation, bin)
	}
	base := strings.ToLower(filepath.Base(bin))
	if _, forbidden := forbiddenShellBinaries[base]; forbidden {
		return fmt.Errorf("%w: %q", ErrShellForbidden, bin)
	}
	return nil
}

func validateCommandSpec(spec CommandSpec) error {
	if err := validateRunnerBinary(spec.Binary); err != nil {
		return err
	}
	for i, arg := range spec.Args {
		if strings.ContainsRune(arg, '\x00') {
			return fmt.Errorf("%w: arg[%d] contains NUL byte", ErrValidation, i)
		}
	}
	if spec.Dir != "" {
		if strings.ContainsAny(spec.Dir, "\x00\n\r") {
			return fmt.Errorf("%w: working directory contains control character", ErrValidation)
		}
		for _, seg := range strings.Split(spec.Dir, "/") {
			if seg == ".." {
				return fmt.Errorf("%w: working directory must not contain traversal", ErrValidation)
			}
		}
	}
	for i, kv := range spec.Env {
		if strings.ContainsAny(kv, "\x00\n\r") || !strings.Contains(kv, "=") {
			return fmt.Errorf("%w: env[%d] invalid", ErrValidation, i)
		}
	}
	return nil
}

type sharedCap struct {
	mu        sync.Mutex
	used      int
	limit     int
	truncated bool
}

func (s *sharedCap) reserve(n int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	rem := s.limit - s.used
	if rem <= 0 {
		if n > 0 {
			s.truncated = true
		}
		return 0
	}
	if n > rem {
		s.used = s.limit
		s.truncated = true
		return rem
	}
	s.used += n
	return n
}

func (s *sharedCap) isTruncated() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.truncated
}

type cappedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	cap *sharedCap
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	allowed := b.cap.reserve(len(p))
	if allowed > 0 {
		b.mu.Lock()
		_, _ = b.buf.Write(p[:allowed])
		b.mu.Unlock()
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// --- Request & Response Contracts for All 11 Operations ---

// DetectRequest is the JSON input for docker.detect.
type DetectRequest struct {
	PreferredEngine string `json:"preferred_engine,omitempty"`
}

// DetectResponse is the JSON output for docker.detect.
type DetectResponse struct {
	Installed         bool   `json:"installed"`
	DaemonRunning     bool   `json:"daemon_running"`
	Engine            string `json:"engine"`
	BinaryPath        string `json:"binary_path,omitempty"`
	ServerVersion     string `json:"server_version,omitempty"`
	ComposeAvailable  bool   `json:"compose_available"`
	ComposeVersion    string `json:"compose_version,omitempty"`
	Rootless          bool   `json:"rootless"`
	CgroupVersion     string `json:"cgroup_version,omitempty"`
	ContainersRunning int    `json:"containers_running"`
	ContainersTotal   int    `json:"containers_total"`
	DryRun            bool   `json:"dry_run,omitempty"`
	Message           string `json:"message,omitempty"`
}

// InstallEngineRequest is the JSON input for docker.install_engine.
type InstallEngineRequest struct {
	PreferredEngine string `json:"preferred_engine,omitempty"`
	ForceReinstall  bool   `json:"force_reinstall,omitempty"`
	EnableService   *bool  `json:"enable_service,omitempty"`
}

// InstallEngineResponse is the JSON output for docker.install_engine.
type InstallEngineResponse struct {
	Installed        bool     `json:"installed"`
	AlreadyInstalled bool     `json:"already_installed"`
	Engine           string   `json:"engine"`
	DistroID         string   `json:"distro_id,omitempty"`
	DistroVersionID  string   `json:"distro_version_id,omitempty"`
	DistroCodename   string   `json:"distro_codename,omitempty"`
	PackageSource    string   `json:"package_source,omitempty"`
	ServerVersion    string   `json:"server_version,omitempty"`
	ComposeVersion   string   `json:"compose_version,omitempty"`
	DaemonRunning    bool     `json:"daemon_running"`
	Steps            []string `json:"steps,omitempty"`
	DryRun           bool     `json:"dry_run,omitempty"`
	Message          string   `json:"message,omitempty"`
}

// ResourceLimits defines hard container cgroup limits.
type ResourceLimits struct {
	CPUs      float64 `json:"cpus"`
	MemoryMB  int     `json:"memory_mb"`
	PIDsLimit int     `json:"pids_limit"`
}

// VolumeMount defines a container volume or scoped bind mount.
type VolumeMount struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// RegistryAuth carries ephemeral private OCI registry credentials.
type RegistryAuth struct {
	Server   string `json:"server"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// TLSConfig configures optional HTTPS termination on the managed Nginx vhost.
type TLSConfig struct {
	Enabled    bool   `json:"enabled"`
	CertPath   string `json:"cert_path,omitempty"`
	KeyPath    string `json:"key_path,omitempty"`
	ForceHTTPS bool   `json:"force_https,omitempty"`
}

// ReadinessProbe configures post-start candidate health verification.
type ReadinessProbe struct {
	Path           string `json:"path,omitempty"`
	Scheme         string `json:"scheme,omitempty"` // "http" or "tcp"
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
	IntervalMs     int    `json:"interval_ms,omitempty"`
	ExpectedStatus int    `json:"expected_status,omitempty"`
	ProbeURL       string `json:"probe_url,omitempty"` // optional loopback-only override for tests
}

// DeployImageRequest is the JSON input for docker.deploy_image.
type DeployImageRequest struct {
	AppID                 string            `json:"app_id"`
	ReleaseID             string            `json:"release_id"`
	Image                 string            `json:"image"`
	ContainerPort         int               `json:"container_port"`
	HostPort              int               `json:"host_port,omitempty"`
	Domain                string            `json:"domain,omitempty"`
	TLS                   *TLSConfig        `json:"tls,omitempty"`
	Env                   map[string]string `json:"env,omitempty"`
	Volumes               []VolumeMount     `json:"volumes,omitempty"`
	Limits                ResourceLimits    `json:"limits,omitempty"`
	RegistryAuth          *RegistryAuth     `json:"registry_auth,omitempty"`
	Command               []string          `json:"command,omitempty"`
	HealthPath            string            `json:"health_path,omitempty"`
	Probe                 *ReadinessProbe   `json:"probe,omitempty"`
	PreviousContainerName string            `json:"previous_container_name,omitempty"`
	ClientMaxBodyMB       int               `json:"client_max_body_mb,omitempty"`
}

// DeployDockerfileRequest is the JSON input for docker.deploy_dockerfile.
type DeployDockerfileRequest struct {
	AppID                 string            `json:"app_id"`
	ReleaseID             string            `json:"release_id"`
	GitURL                string            `json:"git_url"`
	GitRef                string            `json:"git_ref,omitempty"`
	DockerfilePath        string            `json:"dockerfile_path,omitempty"`
	ContextDir            string            `json:"context_dir,omitempty"`
	BuildArgs             map[string]string `json:"build_args,omitempty"`
	ContainerPort         int               `json:"container_port"`
	HostPort              int               `json:"host_port,omitempty"`
	Domain                string            `json:"domain,omitempty"`
	TLS                   *TLSConfig        `json:"tls,omitempty"`
	Env                   map[string]string `json:"env,omitempty"`
	Volumes               []VolumeMount     `json:"volumes,omitempty"`
	Limits                ResourceLimits    `json:"limits,omitempty"`
	RegistryAuth          *RegistryAuth     `json:"registry_auth,omitempty"`
	Command               []string          `json:"command,omitempty"`
	HealthPath            string            `json:"health_path,omitempty"`
	Probe                 *ReadinessProbe   `json:"probe,omitempty"`
	PreviousContainerName string            `json:"previous_container_name,omitempty"`
	ClientMaxBodyMB       int               `json:"client_max_body_mb,omitempty"`
}

// DeployComposeRequest is the JSON input for docker.deploy_compose.
type DeployComposeRequest struct {
	AppID           string            `json:"app_id"`
	ReleaseID       string            `json:"release_id"`
	ComposeYAML     string            `json:"compose_yaml"`
	Env             map[string]string `json:"env,omitempty"`
	PrimaryHostPort int               `json:"primary_host_port,omitempty"`
	Domain          string            `json:"domain,omitempty"`
	TLS             *TLSConfig        `json:"tls,omitempty"`
	HealthPath      string            `json:"health_path,omitempty"`
	Probe           *ReadinessProbe   `json:"probe,omitempty"`
	ClientMaxBodyMB int               `json:"client_max_body_mb,omitempty"`
	RegistryAuth    *RegistryAuth     `json:"registry_auth,omitempty"`
}

// DeployResponse is the JSON output for deploy_image, deploy_dockerfile, and deploy_compose.
type DeployResponse struct {
	Success                  bool     `json:"success"`
	RolledBack               bool     `json:"rolled_back,omitempty"`
	RollbackReason           string   `json:"rollback_reason,omitempty"`
	AppID                    string   `json:"app_id"`
	ReleaseID                string   `json:"release_id"`
	Engine                   string   `json:"engine"`
	Image                    string   `json:"image,omitempty"`
	ContainerName            string   `json:"container_name,omitempty"`
	ContainerID              string   `json:"container_id,omitempty"`
	NetworkName              string   `json:"network_name,omitempty"`
	HostPort                 int      `json:"host_port,omitempty"`
	ContainerPort            int      `json:"container_port,omitempty"`
	Domain                   string   `json:"domain,omitempty"`
	NginxConfigPath          string   `json:"nginx_config_path,omitempty"`
	PreviousContainerRemoved bool     `json:"previous_container_removed,omitempty"`
	ComposeProject           string   `json:"compose_project,omitempty"`
	Services                 []string `json:"services,omitempty"`
	BuildDir                 string   `json:"build_dir,omitempty"`
	DryRun                   bool     `json:"dry_run,omitempty"`
	Message                  string   `json:"message,omitempty"`
}

// LifecycleRequest is the JSON input for docker.lifecycle.
type LifecycleRequest struct {
	AppID          string `json:"app_id"`
	Action         string `json:"action"` // start, stop, restart, remove
	ContainerName  string `json:"container_name,omitempty"`
	ComposeProject string `json:"compose_project,omitempty"`
	IsCompose      bool   `json:"is_compose,omitempty"`
	RemoveVolumes  bool   `json:"remove_volumes,omitempty"`
}

// LifecycleResponse is the JSON output for docker.lifecycle.
type LifecycleResponse struct {
	AppID          string `json:"app_id"`
	Action         string `json:"action"`
	Target         string `json:"target"`
	Engine         string `json:"engine"`
	State          string `json:"state"`
	NetworkRemoved bool   `json:"network_removed,omitempty"`
	NginxRemoved   bool   `json:"nginx_removed,omitempty"`
	DryRun         bool   `json:"dry_run,omitempty"`
	Message        string `json:"message,omitempty"`
}

// InspectRequest is the JSON input for docker.inspect.
type InspectRequest struct {
	AppID          string `json:"app_id"`
	ContainerName  string `json:"container_name,omitempty"`
	ComposeProject string `json:"compose_project,omitempty"`
}

// ContainerInfo describes an inspected container's runtime state.
type ContainerInfo struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Image        string            `json:"image"`
	ImageDigest  string            `json:"image_digest,omitempty"`
	State        string            `json:"state"`
	Status       string            `json:"status,omitempty"`
	Health       string            `json:"health,omitempty"`
	Running      bool              `json:"running"`
	RestartCount int               `json:"restart_count"`
	StartedAt    string            `json:"started_at,omitempty"`
	Ports        []string          `json:"ports,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
}

// InspectResponse is the JSON output for docker.inspect.
type InspectResponse struct {
	AppID      string          `json:"app_id"`
	Engine     string          `json:"engine"`
	Containers []ContainerInfo `json:"containers"`
	DryRun     bool            `json:"dry_run,omitempty"`
}

// StatsRequest is the JSON input for docker.stats.
type StatsRequest struct {
	AppID          string `json:"app_id"`
	ContainerName  string `json:"container_name,omitempty"`
	ComposeProject string `json:"compose_project,omitempty"`
}

// ContainerStats captures live resource usage metrics for a container.
type ContainerStats struct {
	ContainerID      string  `json:"container_id"`
	Name             string  `json:"name"`
	CPUPercent       float64 `json:"cpu_percent"`
	MemoryUsageBytes uint64  `json:"memory_usage_bytes"`
	MemoryLimitBytes uint64  `json:"memory_limit_bytes"`
	MemoryPercent    float64 `json:"memory_percent"`
	NetRxBytes       uint64  `json:"net_rx_bytes"`
	NetTxBytes       uint64  `json:"net_tx_bytes"`
	BlockReadBytes   uint64  `json:"block_read_bytes"`
	BlockWriteBytes  uint64  `json:"block_write_bytes"`
	PIDs             int     `json:"pids"`
}

// StatsResponse is the JSON output for docker.stats.
type StatsResponse struct {
	AppID  string           `json:"app_id"`
	Engine string           `json:"engine"`
	Stats  []ContainerStats `json:"stats"`
	DryRun bool             `json:"dry_run,omitempty"`
}

// LogsRequest is the JSON input for docker.logs (both unary and streaming).
type LogsRequest struct {
	AppID          string `json:"app_id"`
	ContainerName  string `json:"container_name,omitempty"`
	ComposeProject string `json:"compose_project,omitempty"`
	Service        string `json:"service,omitempty"`
	Tail           int    `json:"tail,omitempty"`
	Since          string `json:"since,omitempty"`
	Timestamps     bool   `json:"timestamps,omitempty"`
	Follow         bool   `json:"follow,omitempty"`
}

// LogsResponse is the JSON output for unary docker.logs.
type LogsResponse struct {
	AppID     string   `json:"app_id"`
	Target    string   `json:"target"`
	Engine    string   `json:"engine"`
	Lines     []string `json:"lines"`
	Truncated bool     `json:"truncated,omitempty"`
	DryRun    bool     `json:"dry_run,omitempty"`
}

// ExecOnceRequest is the JSON input for docker.exec_once.
type ExecOnceRequest struct {
	AppID          string            `json:"app_id"`
	ContainerName  string            `json:"container_name"`
	Command        []string          `json:"command"`
	WorkDir        string            `json:"work_dir,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	User           string            `json:"user,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
}

// ExecOnceResponse is the JSON output for docker.exec_once.
type ExecOnceResponse struct {
	AppID         string `json:"app_id"`
	ContainerName string `json:"container_name"`
	Engine        string `json:"engine"`
	ExitCode      int    `json:"exit_code"`
	Stdout        string `json:"stdout"`
	Stderr        string `json:"stderr"`
	Truncated     bool   `json:"truncated,omitempty"`
	DurationMs    int64  `json:"duration_ms"`
	DryRun        bool   `json:"dry_run,omitempty"`
}

// VolumesRequest is the JSON input for docker.volumes.
type VolumesRequest struct {
	AppID      string `json:"app_id"`
	Action     string `json:"action,omitempty"` // list, prune, remove
	VolumeName string `json:"volume_name,omitempty"`
}

// VolumeInfo describes a Docker volume scoped to an app.
type VolumeInfo struct {
	Name       string            `json:"name"`
	Driver     string            `json:"driver,omitempty"`
	Mountpoint string            `json:"mountpoint,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// VolumesResponse is the JSON output for docker.volumes.
type VolumesResponse struct {
	AppID          string       `json:"app_id"`
	Action         string       `json:"action"`
	Engine         string       `json:"engine"`
	Volumes        []VolumeInfo `json:"volumes,omitempty"`
	Removed        []string     `json:"removed,omitempty"`
	ReclaimedBytes uint64       `json:"reclaimed_bytes,omitempty"`
	DryRun         bool         `json:"dry_run,omitempty"`
}

// ComposeValidationResult reports the outcome of fail-closed Compose YAML linting.
type ComposeValidationResult struct {
	Valid      bool     `json:"valid"`
	Services   []string `json:"services,omitempty"`
	Violations []string `json:"violations,omitempty"`
	Message    string   `json:"message"`
}
