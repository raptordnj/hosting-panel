package rpc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	addonv1 "github.com/hosting-panel/hosting-panel/gen/addon/v1"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	defaultReadinessTimeout    = 10 * time.Second
	defaultGracefulStopTimeout = 3 * time.Second
	defaultRestartBackoff      = 1500 * time.Millisecond
	defaultMaxRestartBackoff   = 30 * time.Second
	defaultLogBufferLimit      = 64 << 10 // 64 KiB ring-capped log tail
)

var forbiddenEnvKeys = map[string]struct{}{
	"LD_PRELOAD":      {},
	"LD_LIBRARY_PATH": {},
	"LD_AUDIT":        {},
	"GODEBUG":         {},
	"GOTRACEBACK":     {},
}

// SupervisorConfig configures the out-of-process Tier-2 addon daemon supervisor.
type SupervisorConfig struct {
	AddonID             string
	BinaryPath          string
	Args                []string
	Env                 map[string]string
	WorkDir             string
	SocketPath          string
	HostBrokerSocket    string
	DBSchema            string
	DBDSN               string
	ReadinessTimeout    time.Duration
	GracefulStopTimeout time.Duration
	AutoRestart         bool
	RestartBackoff      time.Duration
	MaxRestartBackoff   time.Duration
	Logger              *slog.Logger
	OnCrash             func(err error)
	OnRestart           func(ctx context.Context) error
}

// Supervisor manages an out-of-process Tier-2 addon OS daemon: spawning with process-group
// isolation, waiting on its 0600 Unix domain socket + gRPC readiness handshake, detecting
// unexpected crashes (e.g. SIGKILL), auto-restarting with backoff, and performing clean
// SIGTERM -> SIGKILL shutdown with zero zombie or orphan processes.
type Supervisor struct {
	cfg    SupervisorConfig
	logger *slog.Logger
	logs   *boundedLogBuffer

	mu           sync.Mutex
	cmd          *exec.Cmd
	pid          int
	running      bool
	stopping     bool
	restarts     int
	lastExitErr  error
	procDone     chan struct{}
	stopCh       chan struct{}
	onCrash      func(error)
	onRestart    func(context.Context) error
	monitorGroup sync.WaitGroup
}

// NewSupervisor creates a Supervisor for an out-of-process Tier-2 addon binary.
func NewSupervisor(cfg SupervisorConfig) *Supervisor {
	if cfg.ReadinessTimeout <= 0 {
		cfg.ReadinessTimeout = defaultReadinessTimeout
	}
	if cfg.GracefulStopTimeout <= 0 {
		cfg.GracefulStopTimeout = defaultGracefulStopTimeout
	}
	if cfg.RestartBackoff <= 0 {
		cfg.RestartBackoff = defaultRestartBackoff
	}
	if cfg.MaxRestartBackoff <= 0 {
		cfg.MaxRestartBackoff = defaultMaxRestartBackoff
	}
	if cfg.MaxRestartBackoff < cfg.RestartBackoff {
		cfg.MaxRestartBackoff = cfg.RestartBackoff
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Supervisor{
		cfg:       cfg,
		logger:    logger,
		logs:      newBoundedLogBuffer(defaultLogBufferLimit),
		onCrash:   cfg.OnCrash,
		onRestart: cfg.OnRestart,
	}
}

// SetCallbacks installs optional crash and restart hooks (used by ProxyAddon to reconnect gRPC).
func (s *Supervisor) SetCallbacks(onCrash func(error), onRestart func(context.Context) error) {
	s.mu.Lock()
	s.onCrash = onCrash
	s.onRestart = onRestart
	s.mu.Unlock()
}

// SocketPath returns the configured 0600 Unix domain socket path for this daemon.
func (s *Supervisor) SocketPath() string {
	return s.cfg.SocketPath
}

// PID returns the live OS PID of the supervised addon daemon, or 0 if not running.
func (s *Supervisor) PID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return 0
	}
	return s.pid
}

// Running reports whether the supervised addon daemon is currently alive and ready.
func (s *Supervisor) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// RestartCount returns the number of automatic or manual restarts performed since first Start.
func (s *Supervisor) RestartCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restarts
}

// LastExitError returns the most recent unexpected process exit error, if any.
func (s *Supervisor) LastExitError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastExitErr
}

// Logs returns the bounded stdout/stderr tail captured from the supervised addon process.
func (s *Supervisor) Logs() string {
	return s.logs.String()
}

// Start spawns the external addon daemon, completes the 0600 Unix socket + gRPC readiness
// handshake, and launches the background reaper/restart monitor goroutine.
// Safe to call idempotently when already running.
func (s *Supervisor) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil
	}
	if s.stopCh != nil {
		// Ensure any prior monitor exited before starting fresh.
		s.mu.Unlock()
		s.monitorGroup.Wait()
		s.mu.Lock()
		if s.running {
			s.mu.Unlock()
			return nil
		}
	}
	s.stopping = false
	stopCh := make(chan struct{})
	s.stopCh = stopCh
	s.mu.Unlock()

	cmd, procDone, waitResultCh, err := s.spawnAndWaitReady(ctx, stopCh)
	if err != nil {
		s.mu.Lock()
		s.stopping = true
		if s.stopCh == stopCh {
			close(stopCh)
			s.stopCh = nil
		}
		s.mu.Unlock()
		return err
	}

	s.mu.Lock()
	if s.stopping || s.stopCh != stopCh {
		s.mu.Unlock()
		terminateProcessGroup(context.Background(), cmd.Process.Pid, procDone, s.cfg.GracefulStopTimeout)
		removeSocketSafe(s.cfg.SocketPath)
		return errors.New("addonrpc: supervisor stopped during start")
	}
	s.cmd = cmd
	s.pid = cmd.Process.Pid
	s.running = true
	s.lastExitErr = nil
	s.procDone = procDone
	s.monitorGroup.Add(1)
	s.mu.Unlock()

	go s.monitorLoop(stopCh, cmd, procDone, waitResultCh)
	return nil
}

// Restart stops any running daemon process and launches a fresh instance.
func (s *Supervisor) Restart(ctx context.Context) error {
	if err := s.Stop(ctx); err != nil {
		return err
	}
	if err := s.Start(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	s.restarts++
	cb := s.onRestart
	s.mu.Unlock()
	if cb != nil {
		return cb(ctx)
	}
	return nil
}

// Stop gracefully shuts down the supervised daemon via SIGTERM -> SIGKILL sent to its
// dedicated process group, waits for full reaping (zero zombies/orphans), stops auto-restart,
// and cleans up its Unix domain socket.
func (s *Supervisor) Stop(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	s.stopping = true
	stopCh := s.stopCh
	if stopCh != nil {
		s.stopCh = nil
		close(stopCh)
	}
	pid := s.pid
	procDone := s.procDone
	s.mu.Unlock()

	if pid > 0 && procDone != nil {
		terminateProcessGroup(ctx, pid, procDone, s.cfg.GracefulStopTimeout)
	}

	s.monitorGroup.Wait()

	s.mu.Lock()
	s.cmd = nil
	s.pid = 0
	s.running = false
	s.procDone = nil
	s.mu.Unlock()

	removeSocketSafe(s.cfg.SocketPath)
	return nil
}

func (s *Supervisor) monitorLoop(
	stopCh <-chan struct{},
	curCmd *exec.Cmd,
	curDone chan struct{},
	curWaitCh <-chan error,
) {
	defer s.monitorGroup.Done()

	backoff := s.cfg.RestartBackoff

	for {
		exitErr := <-curWaitCh

		s.mu.Lock()
		if s.cmd == curCmd {
			s.running = false
			s.pid = 0
			s.cmd = nil
			s.procDone = nil
		}
		stopping := s.stopping
		if !stopping {
			if exitErr != nil {
				s.lastExitErr = exitErr
			} else {
				s.lastExitErr = errors.New("addon process exited unexpectedly")
			}
		}
		onCrash := s.onCrash
		onRestart := s.onRestart
		s.mu.Unlock()

		if stopping {
			return
		}

		s.logger.Warn("tier-2 addon daemon exited unexpectedly",
			"addon_id", s.cfg.AddonID,
			"error", exitErr,
		)
		if onCrash != nil {
			onCrash(exitErr)
		}

		if !s.cfg.AutoRestart {
			return
		}

		// Exponential backoff restart loop cancellable immediately by Stop().
		for {
			timer := time.NewTimer(backoff)
			select {
			case <-stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}

			restartCtx, cancel := context.WithTimeout(context.Background(), s.cfg.ReadinessTimeout)
			doneWatch := make(chan struct{})
			go func() {
				select {
				case <-stopCh:
					cancel()
				case <-doneWatch:
				}
			}()
			nextCmd, nextDone, nextWaitCh, spawnErr := s.spawnAndWaitReady(restartCtx, stopCh)
			close(doneWatch)
			cancel()

			if spawnErr != nil {
				s.mu.Lock()
				stillStopping := s.stopping
				s.lastExitErr = spawnErr
				s.mu.Unlock()
				if stillStopping {
					return
				}
				s.logger.Warn("tier-2 addon auto-restart attempt failed",
					"addon_id", s.cfg.AddonID,
					"backoff", backoff,
					"error", spawnErr,
				)
				backoff *= 2
				if backoff > s.cfg.MaxRestartBackoff {
					backoff = s.cfg.MaxRestartBackoff
				}
				continue
			}

			s.mu.Lock()
			if s.stopping {
				s.mu.Unlock()
				terminateProcessGroup(context.Background(), nextCmd.Process.Pid, nextDone, s.cfg.GracefulStopTimeout)
				return
			}
			s.cmd = nextCmd
			s.pid = nextCmd.Process.Pid
			s.running = true
			s.restarts++
			s.lastExitErr = nil
			s.procDone = nextDone
			s.mu.Unlock()

			if onRestart != nil {
				cbCtx, cbCancel := context.WithTimeout(context.Background(), s.cfg.ReadinessTimeout)
				if cbErr := onRestart(cbCtx); cbErr != nil {
					s.logger.Warn("tier-2 addon post-restart handshake failed",
						"addon_id", s.cfg.AddonID,
						"error", cbErr,
					)
				}
				cbCancel()
			}

			s.logger.Info("tier-2 addon daemon restarted",
				"addon_id", s.cfg.AddonID,
				"pid", nextCmd.Process.Pid,
			)

			curCmd = nextCmd
			curDone = nextDone
			curWaitCh = nextWaitCh
			backoff = s.cfg.RestartBackoff
			break
		}
	}
}

func (s *Supervisor) spawnAndWaitReady(ctx context.Context, stopCh <-chan struct{}) (*exec.Cmd, chan struct{}, <-chan error, error) {
	if strings.TrimSpace(s.cfg.BinaryPath) == "" {
		return nil, nil, nil, errors.New("addonrpc: binary path must not be empty")
	}
	if strings.TrimSpace(s.cfg.SocketPath) == "" {
		return nil, nil, nil, errors.New("addonrpc: socket path must not be empty")
	}
	if len(s.cfg.SocketPath) >= 104 {
		return nil, nil, nil, fmt.Errorf("addonrpc: unix socket path %q exceeds safe sun_path limit (%d >= 104)", s.cfg.SocketPath, len(s.cfg.SocketPath))
	}

	parentDir := filepath.Dir(s.cfg.SocketPath)
	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return nil, nil, nil, fmt.Errorf("addonrpc: create runtime socket dir %q: %w", parentDir, err)
	}
	removeSocketSafe(s.cfg.SocketPath)

	cmd := exec.Command(s.cfg.BinaryPath, s.cfg.Args...)
	if s.cfg.WorkDir != "" {
		cmd.Dir = s.cfg.WorkDir
	}
	cmd.Env = s.buildSanitizedEnv()
	cmd.Stdout = s.logs
	cmd.Stderr = s.logs
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		return nil, nil, nil, fmt.Errorf("addonrpc: start addon %q (%s): %w", s.cfg.AddonID, s.cfg.BinaryPath, err)
	}

	procDone := make(chan struct{})
	waitCh := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		waitCh <- err
		close(procDone)
	}()

	readyCtx, cancel := context.WithTimeout(ctx, s.cfg.ReadinessTimeout)
	defer cancel()

	if err := waitForUnixGRPCReady(readyCtx, stopCh, s.cfg.SocketPath, procDone); err != nil {
		terminateProcessGroup(context.Background(), cmd.Process.Pid, procDone, s.cfg.GracefulStopTimeout)
		removeSocketSafe(s.cfg.SocketPath)
		return nil, nil, nil, fmt.Errorf("addonrpc: addon %q failed readiness handshake: %w (logs: %s)", s.cfg.AddonID, err, strings.TrimSpace(s.logs.String()))
	}

	return cmd, procDone, waitCh, nil
}

func (s *Supervisor) buildSanitizedEnv() []string {
	envMap := map[string]string{
		"PATH":                   os.Getenv("PATH"),
		"HOME":                   os.TempDir(),
		"TMPDIR":                 os.TempDir(),
		addonrpc.EnvAddonID:      s.cfg.AddonID,
		addonrpc.EnvSocketPath:   s.cfg.SocketPath,
	}
	if s.cfg.HostBrokerSocket != "" {
		envMap[addonrpc.EnvHostBrokerSocket] = s.cfg.HostBrokerSocket
	}
	if s.cfg.DBSchema != "" {
		envMap[addonrpc.EnvDBSchema] = s.cfg.DBSchema
	}
	if s.cfg.DBDSN != "" {
		envMap[addonrpc.EnvDBDSN] = s.cfg.DBDSN
	}
	for k, v := range s.cfg.Env {
		upper := strings.ToUpper(strings.TrimSpace(k))
		if upper == "" {
			continue
		}
		if _, blocked := forbiddenEnvKeys[upper]; blocked {
			continue
		}
		// Never allow bundle env to override supervisor-controlled socket/ID/DB/broker bindings.
		if upper == addonrpc.EnvSocketPath || upper == addonrpc.EnvAddonID ||
			upper == addonrpc.EnvDBSchema || upper == addonrpc.EnvDBDSN ||
			upper == addonrpc.EnvHostBrokerSocket {
			continue
		}
		envMap[k] = v
	}

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+envMap[k])
	}
	return out
}

func waitForUnixGRPCReady(ctx context.Context, stopCh <-chan struct{}, sockPath string, procDone <-chan struct{}) error {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()

	var lastInsecureErr error

	for {
		select {
		case <-procDone:
			return errors.New("process exited before becoming ready")
		case <-stopCh:
			return errors.New("supervisor stopped during readiness handshake")
		case <-ctx.Done():
			if lastInsecureErr != nil {
				return lastInsecureErr
			}
			return ctx.Err()
		default:
		}

		if info, err := os.Lstat(sockPath); err == nil && info.Mode()&os.ModeSocket != 0 {
			if info.Mode().Perm()&0o077 != 0 {
				// Never dial an insecure socket, but continue polling until ctx.Done()
				// so a daemon still tightening permissions cannot trigger a transient abort.
				lastInsecureErr = fmt.Errorf("addon socket %q has insecure mode %o (expected 0600)", sockPath, info.Mode().Perm())
			} else {
				lastInsecureErr = nil
				conn, dialErr := dialUnixSocket(sockPath)
				if dialErr == nil {
					probeCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
					_, rpcErr := addonv1.NewAddonServiceClient(conn).Health(probeCtx, &addonv1.HealthRequest{})
					cancel()
					_ = conn.Close()
					if rpcErr == nil {
						return nil
					}
				}
			}
		}

		select {
		case <-procDone:
			return errors.New("process exited before becoming ready")
		case <-stopCh:
			return errors.New("supervisor stopped during readiness handshake")
		case <-ctx.Done():
			if lastInsecureErr != nil {
				return lastInsecureErr
			}
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func dialUnixSocket(sockPath string) (*grpc.ClientConn, error) {
	return grpc.NewClient(
		"passthrough:///unix",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(addonrpc.DefaultMaxMessageBytes),
			grpc.MaxCallSendMsgSize(addonrpc.DefaultMaxMessageBytes),
		),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		}),
	)
}

func terminateProcessGroup(ctx context.Context, pid int, procDone <-chan struct{}, grace time.Duration) {
	if pid <= 0 {
		return
	}
	select {
	case <-procDone:
		return
	default:
	}

	_ = syscall.Kill(-pid, syscall.SIGTERM)
	timer := time.NewTimer(grace)
	defer timer.Stop()

	select {
	case <-procDone:
		return
	case <-ctx.Done():
	case <-timer.C:
	}

	_ = syscall.Kill(-pid, syscall.SIGKILL)
	killTimer := time.NewTimer(2 * time.Second)
	defer killTimer.Stop()
	select {
	case <-procDone:
	case <-killTimer.C:
	}
}

func removeSocketSafe(path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	info, err := os.Lstat(path)
	if err == nil && info.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(path)
	}
}

// SystemdUnitConfig configures rendering a cgroups v2 hardened systemd unit for a Tier-2 addon.
type SystemdUnitConfig struct {
	AddonID      string
	Description  string
	ExecStart    string
	WorkDir      string
	SocketPath   string
	User         string
	Group        string
	CgroupLimits *sdk.CgroupLimits
	Environment  map[string]string
}

// RenderSystemdUnit renders a hardened Linux systemd `.service` unit enforcing cgroups v2
// CPU/Memory/Tasks/IO ceilings and strict process sandboxing for an out-of-process addon.
func RenderSystemdUnit(cfg SystemdUnitConfig) (string, error) {
	if !sdk.IsValidAddonID(cfg.AddonID) {
		return "", fmt.Errorf("addonrpc: invalid addon id %q for systemd unit", cfg.AddonID)
	}
	for label, val := range map[string]string{
		"description": cfg.Description,
		"exec_start":  cfg.ExecStart,
		"work_dir":    cfg.WorkDir,
		"socket_path": cfg.SocketPath,
		"user":        cfg.User,
		"group":       cfg.Group,
	} {
		if strings.ContainsAny(val, "\r\n\x00") {
			return "", fmt.Errorf("addonrpc: systemd unit field %s contains forbidden control characters", label)
		}
	}
	if strings.TrimSpace(cfg.ExecStart) == "" {
		return "", errors.New("addonrpc: systemd unit ExecStart is required")
	}
	desc := strings.TrimSpace(cfg.Description)
	if desc == "" {
		desc = "Hosting Panel Tier-2 Addon: " + cfg.AddonID
	}
	user := strings.TrimSpace(cfg.User)
	if user == "" {
		user = "panel-addon-" + cfg.AddonID
	}
	group := strings.TrimSpace(cfg.Group)
	if group == "" {
		group = user
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=%s\n", desc)
	b.WriteString("After=network.target\n\n")

	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	fmt.Fprintf(&b, "User=%s\n", user)
	fmt.Fprintf(&b, "Group=%s\n", group)
	if strings.TrimSpace(cfg.WorkDir) != "" {
		fmt.Fprintf(&b, "WorkingDirectory=%s\n", strings.TrimSpace(cfg.WorkDir))
	}
	fmt.Fprintf(&b, "ExecStart=%s\n", strings.TrimSpace(cfg.ExecStart))
	fmt.Fprintf(&b, "RuntimeDirectory=hosting-panel/addons/%s\n", cfg.AddonID)
	b.WriteString("RuntimeDirectoryMode=0700\n")
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=2s\n")
	fmt.Fprintf(&b, "Environment=%s=%s\n", addonrpc.EnvAddonID, cfg.AddonID)
	if strings.TrimSpace(cfg.SocketPath) != "" {
		fmt.Fprintf(&b, "Environment=%s=%s\n", addonrpc.EnvSocketPath, strings.TrimSpace(cfg.SocketPath))
	}
	if len(cfg.Environment) > 0 {
		keys := make([]string, 0, len(cfg.Environment))
		for k := range cfg.Environment {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := cfg.Environment[k]
			if strings.ContainsAny(k+v, "\r\n\x00") {
				return "", fmt.Errorf("addonrpc: systemd env %q contains forbidden control characters", k)
			}
			fmt.Fprintf(&b, "Environment=%s=%s\n", k, v)
		}
	}

	// Linux cgroups v2 accounting & resource ceilings.
	b.WriteString("CPUAccounting=true\n")
	b.WriteString("MemoryAccounting=true\n")
	b.WriteString("TasksAccounting=true\n")
	b.WriteString("IOAccounting=true\n")
	if cl := cfg.CgroupLimits; cl != nil {
		if cl.CPUQuotaPercent > 0 {
			fmt.Fprintf(&b, "CPUQuota=%d%%\n", cl.CPUQuotaPercent)
		}
		if cl.MemoryMaxMB > 0 {
			fmt.Fprintf(&b, "MemoryMax=%dM\n", cl.MemoryMaxMB)
		}
		if cl.TasksMax > 0 {
			fmt.Fprintf(&b, "TasksMax=%d\n", cl.TasksMax)
		}
		if cl.IOReadBPS > 0 {
			fmt.Fprintf(&b, "IOReadBandwidthMax=/ %d\n", cl.IOReadBPS)
		}
		if cl.IOWriteBPS > 0 {
			fmt.Fprintf(&b, "IOWriteBandwidthMax=/ %d\n", cl.IOWriteBPS)
		}
	}

	// Hardening sandbox directives.
	b.WriteString("NoNewPrivileges=true\n")
	b.WriteString("PrivateTmp=true\n")
	b.WriteString("ProtectSystem=strict\n")
	b.WriteString("ProtectHome=true\n")
	b.WriteString("ProtectKernelTunables=true\n")
	b.WriteString("ProtectControlGroups=true\n")
	b.WriteString("RestrictSUIDSGID=true\n")
	b.WriteString("CapabilityBoundingSet=\n")
	b.WriteString("UMask=0077\n\n")

	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")
	return b.String(), nil
}

type boundedLogBuffer struct {
	mu    sync.Mutex
	limit int
	buf   bytes.Buffer
}

func newBoundedLogBuffer(limit int) *boundedLogBuffer {
	return &boundedLogBuffer{limit: limit}
}

func (b *boundedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit <= 0 {
		return len(p), nil
	}
	if len(p) >= b.limit {
		b.buf.Reset()
		_, _ = b.buf.Write(p[len(p)-b.limit:])
		return len(p), nil
	}
	if b.buf.Len()+len(p) > b.limit {
		drop := b.buf.Len() + len(p) - b.limit
		b.buf.Next(drop)
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *boundedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
