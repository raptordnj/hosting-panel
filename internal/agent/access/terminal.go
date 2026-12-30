//go:build linux

package access

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	// DefaultPTYCols is the default initial PTY width in columns.
	DefaultPTYCols uint16 = 80
	// DefaultPTYRows is the default initial PTY height in rows.
	DefaultPTYRows uint16 = 24
	// MaxPTYDimension bounds columns/rows to prevent absurd terminal sizes.
	MaxPTYDimension uint16 = 1000
	// DefaultPTYIdleTimeout is the default inactivity timeout for interactive web terminals.
	DefaultPTYIdleTimeout = 15 * time.Minute
	// DefaultPTYMaxSessions caps concurrent PTY sessions on a node.
	DefaultPTYMaxSessions = 64
	// DefaultPTYTerm is the default TERM value injected into restricted PTY environments.
	DefaultPTYTerm = "xterm-256color"
)

var (
	forbiddenPTYEnvKeys = map[string]struct{}{
		"LD_PRELOAD":      {},
		"LD_LIBRARY_PATH": {},
		"LD_AUDIT":        {},
		"BASH_ENV":        {},
		"ENV":             {},
		"PROMPT_COMMAND":  {},
		"IFS":             {},
		"PATH":            {},
		"SHELL":           {},
		"HOME":            {},
		"USER":            {},
		"LOGNAME":         {},
		"TERM":            {},
	}
)

type linuxWinsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

// PTYSpawnRequest configures an isolated Linux PTY interactive shell session.
type PTYSpawnRequest struct {
	SessionID   string            // Optional unique session ID (generated if empty).
	Shell       string            // Optional: "" (auto /bin/bash or /bin/sh), "/bin/bash", or "/bin/sh".
	WorkDir     string            // Required absolute working directory (must exist).
	HomeDir     string            // Optional absolute HOME directory (defaults to WorkDir).
	Username    string            // Optional validated username for USER/LOGNAME env vars.
	UID         uint32            // Target UID (applied via Credential when UID > 0 and running as root).
	GID         uint32            // Target GID (applied alongside UID when running as root).
	Term        string            // Optional TERM env value (defaults to xterm-256color).
	Cols        uint16            // Initial terminal columns (defaults to 80).
	Rows        uint16            // Initial terminal rows (defaults to 24).
	IdleTimeout time.Duration     // Inactivity timeout; <= 0 uses manager default.
	ExtraEnv    map[string]string // Optional strictly validated non-privileged extra env vars.
}

// PTYSessionInfo summarizes an active PTY session managed by PTYManager.
type PTYSessionInfo struct {
	ID           string
	Username     string
	WorkDir      string
	PID          int
	StartedAt    time.Time
	LastActivity time.Time
}

// PTYManager spawns, tracks, resizes, and cleanly terminates Linux PTY sessions.
type PTYManager struct {
	DefaultIdleTimeout time.Duration
	MaxSessions        int

	mu       sync.Mutex
	sessions map[string]*PTYSession
}

// NewPTYManager creates a PTYManager with safe session and idle-timeout defaults.
func NewPTYManager() *PTYManager {
	return &PTYManager{
		DefaultIdleTimeout: DefaultPTYIdleTimeout,
		MaxSessions:        DefaultPTYMaxSessions,
		sessions:           make(map[string]*PTYSession),
	}
}

// PTYSession represents a live interactive Linux PTY session backed by /dev/ptmx.
type PTYSession struct {
	id          string
	username    string
	workDir     string
	ptmx        *os.File
	cmd         *osexec.Cmd
	pid         int
	startedAt   time.Time
	idleTimeout time.Duration

	lastActivityUnixNano atomic.Int64
	activityCh           chan struct{}

	reaped       chan struct{}
	stopWatchdog chan struct{}
	watchdogDone chan struct{}

	closeOnce sync.Once
	mu        sync.Mutex
	closed    bool
	closeErr  error
	waitErr   error

	onDone func(id string)
}

// buildPTYCredential computes the child process Credential for a PTY shell.
// When node-agent runs as root (euid == 0), it fails closed on uid == 0 or gid == 0
// so tenant terminals can never spawn as root, and explicitly drops supplementary
// groups (including root / hosting-panel) via NoSetGroups: false.
func buildPTYCredential(euid int, uid, gid uint32) (*syscall.Credential, error) {
	if euid != 0 {
		return nil, nil
	}
	if uid == 0 || gid == 0 {
		return nil, fmt.Errorf("%w: refusing to spawn PTY as root (non-zero UID and GID required)", ErrInvalidConfig)
	}
	return &syscall.Credential{
		Uid:         uid,
		Gid:         gid,
		Groups:      []uint32{gid},
		NoSetGroups: false,
	}, nil
}

// Spawn allocates a real Linux PTY pair via /dev/ptmx + TIOCSPTLCK + TIOCGPTN + TIOCSWINSZ
// and directly launches `/bin/bash --noprofile --norc` or `/bin/sh` with zero shell concatenation,
// a clean restricted environment, optional UID/GID credentials, and idle-timeout enforcement.
func (m *PTYManager) Spawn(ctx context.Context, req PTYSpawnRequest) (*PTYSession, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	shellBin, shellArgs, err := resolveAllowedPTYShell(req.Shell)
	if err != nil {
		return nil, err
	}

	if err := ValidateAbsPath(req.WorkDir); err != nil {
		return nil, fmt.Errorf("WorkDir: %w", err)
	}
	workDir := filepath.Clean(req.WorkDir)
	wdInfo, err := os.Stat(workDir)
	if err != nil {
		return nil, fmt.Errorf("stat WorkDir %q: %w", workDir, err)
	}
	if !wdInfo.IsDir() {
		return nil, fmt.Errorf("%w: WorkDir %q is not a directory", ErrInvalidPath, workDir)
	}

	homeDir := workDir
	if req.HomeDir != "" {
		if err := ValidateAbsPath(req.HomeDir); err != nil {
			return nil, fmt.Errorf("HomeDir: %w", err)
		}
		homeDir = filepath.Clean(req.HomeDir)
	}

	if req.Username != "" {
		if err := ValidateUsername(req.Username); err != nil {
			return nil, err
		}
	}

	term := req.Term
	if term == "" {
		term = DefaultPTYTerm
	}
	if !termNameRe.MatchString(term) {
		return nil, fmt.Errorf("%w: invalid TERM %q", ErrInvalidConfig, term)
	}

	cols := req.Cols
	if cols == 0 {
		cols = DefaultPTYCols
	}
	rows := req.Rows
	if rows == 0 {
		rows = DefaultPTYRows
	}
	if cols > MaxPTYDimension || rows > MaxPTYDimension {
		return nil, fmt.Errorf("%w: dimensions %dx%d exceed maximum %dx%d", ErrInvalidConfig, cols, rows, MaxPTYDimension, MaxPTYDimension)
	}

	env, err := buildRestrictedPTYEnv(term, homeDir, req.Username, shellBin, req.ExtraEnv)
	if err != nil {
		return nil, err
	}

	sessionID := req.SessionID
	if sessionID == "" {
		sessionID, err = generateSessionID()
		if err != nil {
			return nil, fmt.Errorf("generate session id: %w", err)
		}
	} else if containsControlChar(sessionID) || strings.TrimSpace(sessionID) != sessionID || len(sessionID) > 128 {
		return nil, fmt.Errorf("%w: invalid SessionID", ErrInvalidConfig)
	}

	idleTimeout := req.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = m.DefaultIdleTimeout
		if idleTimeout <= 0 {
			idleTimeout = DefaultPTYIdleTimeout
		}
	}

	maxSessions := m.MaxSessions
	if maxSessions <= 0 {
		maxSessions = DefaultPTYMaxSessions
	}

	m.mu.Lock()
	if m.sessions == nil {
		m.sessions = make(map[string]*PTYSession)
	}
	if _, exists := m.sessions[sessionID]; exists {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: duplicate session id %q", ErrInvalidConfig, sessionID)
	}
	if len(m.sessions) >= maxSessions {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: maximum concurrent PTY sessions (%d) reached", ErrInvalidConfig, maxSessions)
	}
	// Reserve slot until spawn succeeds or fails.
	m.sessions[sessionID] = nil
	m.mu.Unlock()

	reserved := true
	defer func() {
		if reserved {
			m.mu.Lock()
			delete(m.sessions, sessionID)
			m.mu.Unlock()
		}
	}()

	ptmxFile, slaveFile, slavePath, err := openLinuxPTY(cols, rows)
	if err != nil {
		return nil, err
	}

	// Ensure slave PTY is owned by the target non-root user when running as root.
	euid := os.Geteuid()
	cred, err := buildPTYCredential(euid, req.UID, req.GID)
	if err != nil {
		_ = slaveFile.Close()
		_ = ptmxFile.Close()
		return nil, err
	}
	if cred != nil {
		if err := os.Chown(slavePath, int(cred.Uid), int(cred.Gid)); err != nil {
			_ = slaveFile.Close()
			_ = ptmxFile.Close()
			return nil, fmt.Errorf("chown slave PTY %s: %w", slavePath, err)
		}
		if err := os.Chmod(slavePath, 0o600); err != nil {
			_ = slaveFile.Close()
			_ = ptmxFile.Close()
			return nil, fmt.Errorf("chmod slave PTY %s: %w", slavePath, err)
		}
	}

	// Execute shell binary directly via argv slice — never via `sh -c`.
	cmd := osexec.Command(shellBin, shellArgs...)
	cmd.Dir = workDir
	cmd.Env = env
	cmd.Stdin = slaveFile
	cmd.Stdout = slaveFile
	cmd.Stderr = slaveFile

	sysAttr := &syscall.SysProcAttr{
		Setsid:     true,
		Setctty:    true,
		Ctty:       0, // Child fd 0 (Stdin) is the duplicated slave PTY.
		Credential: cred,
	}
	cmd.SysProcAttr = sysAttr

	if err := cmd.Start(); err != nil {
		_ = slaveFile.Close()
		_ = ptmxFile.Close()
		return nil, fmt.Errorf("start PTY shell %s: %w", shellBin, err)
	}
	// Close parent's handle to the slave side immediately so EOF/EIO propagates when child exits.
	_ = slaveFile.Close()

	now := time.Now()
	sess := &PTYSession{
		id:           sessionID,
		username:     req.Username,
		workDir:      workDir,
		ptmx:         ptmxFile,
		cmd:          cmd,
		pid:          cmd.Process.Pid,
		startedAt:    now,
		idleTimeout:  idleTimeout,
		activityCh:   make(chan struct{}, 1),
		reaped:       make(chan struct{}),
		stopWatchdog: make(chan struct{}),
		watchdogDone: make(chan struct{}),
		onDone:       m.removeSession,
	}
	sess.lastActivityUnixNano.Store(now.UnixNano())

	m.mu.Lock()
	m.sessions[sessionID] = sess
	m.mu.Unlock()
	reserved = false

	go sess.reapLoop()
	go sess.idleWatchdog(ctx)

	return sess, nil
}

func (m *PTYManager) removeSession(id string) {
	m.mu.Lock()
	delete(m.sessions, id)
	m.mu.Unlock()
}

// Get retrieves an active PTYSession by ID.
func (m *PTYManager) Get(sessionID string) (*PTYSession, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sessionID]
	if !ok || s == nil {
		return nil, false
	}
	return s, true
}

// List returns metadata snapshots for all currently active PTY sessions sorted by ID.
func (m *PTYManager) List() []PTYSessionInfo {
	m.mu.Lock()
	out := make([]PTYSessionInfo, 0, len(m.sessions))
	for _, s := range m.sessions {
		if s == nil {
			continue
		}
		out = append(out, PTYSessionInfo{
			ID:           s.id,
			Username:     s.username,
			WorkDir:      s.workDir,
			PID:          s.pid,
			StartedAt:    s.startedAt,
			LastActivity: time.Unix(0, s.lastActivityUnixNano.Load()),
		})
	}
	m.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// Resize resizes the specified session's PTY window dimensions.
func (m *PTYManager) Resize(sessionID string, cols, rows uint16) error {
	sess, ok := m.Get(sessionID)
	if !ok {
		return fmt.Errorf("%w: %q", ErrSessionNotFound, sessionID)
	}
	return sess.Resize(cols, rows)
}

// CloseSession closes and reaps the specified PTY session.
func (m *PTYManager) CloseSession(sessionID string) error {
	sess, ok := m.Get(sessionID)
	if !ok {
		return fmt.Errorf("%w: %q", ErrSessionNotFound, sessionID)
	}
	return sess.Close()
}

// CloseAll terminates and reaps every active PTY session managed by this PTYManager.
func (m *PTYManager) CloseAll() error {
	m.mu.Lock()
	active := make([]*PTYSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		if s != nil {
			active = append(active, s)
		}
	}
	m.mu.Unlock()

	var firstErr error
	for _, s := range active {
		if err := s.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// ID returns the session's unique identifier.
func (s *PTYSession) ID() string {
	return s.id
}

// PID returns the process ID (and process group ID) of the spawned shell leader.
func (s *PTYSession) PID() int {
	return s.pid
}

// Read reads output bytes from the PTY master fd.
// On Linux, slave close surfaces as EIO; Read normalizes that cleanly to io.EOF
// (or ErrIdleTimeout if terminated by idle expiration).
func (s *PTYSession) Read(p []byte) (int, error) {
	n, err := s.ptmx.Read(p)
	if n > 0 {
		s.touchActivity()
	}
	if err != nil {
		if errors.Is(err, syscall.EIO) {
			if reason := s.terminationReason(); reason != nil && errors.Is(reason, ErrIdleTimeout) {
				if n > 0 {
					return n, nil
				}
				return 0, ErrIdleTimeout
			}
			if n > 0 {
				return n, nil
			}
			return 0, io.EOF
		}
		if errors.Is(err, os.ErrClosed) {
			if reason := s.terminationReason(); reason != nil && errors.Is(reason, ErrIdleTimeout) {
				return n, ErrIdleTimeout
			}
			return n, io.EOF
		}
	}
	return n, err
}

// Write writes input bytes to the PTY master fd and resets the idle timer.
func (s *PTYSession) Write(p []byte) (int, error) {
	s.mu.Lock()
	if s.closed {
		reason := s.closeErr
		s.mu.Unlock()
		if reason != nil {
			return 0, reason
		}
		return 0, ErrSessionClosed
	}
	s.mu.Unlock()

	s.touchActivity()
	return s.ptmx.Write(p)
}

// Resize updates the PTY window dimensions via TIOCSWINSZ without altering non-blocking mode.
func (s *PTYSession) Resize(cols, rows uint16) error {
	if cols == 0 || rows == 0 || cols > MaxPTYDimension || rows > MaxPTYDimension {
		return fmt.Errorf("%w: invalid PTY size %dx%d (allowed 1..%d)", ErrInvalidConfig, cols, rows, MaxPTYDimension)
	}
	s.mu.Lock()
	if s.closed {
		reason := s.closeErr
		s.mu.Unlock()
		if reason != nil {
			return reason
		}
		return ErrSessionClosed
	}
	s.mu.Unlock()

	rawConn, err := s.ptmx.SyscallConn()
	if err != nil {
		return fmt.Errorf("pty syscall conn: %w", err)
	}
	ws := linuxWinsize{Row: rows, Col: cols}
	var ioctlErr error
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			fd,
			uintptr(syscall.TIOCSWINSZ),
			uintptr(unsafe.Pointer(&ws)),
		)
		if errno != 0 {
			ioctlErr = errno
		}
	}); ctrlErr != nil {
		return fmt.Errorf("pty resize control: %w", ctrlErr)
	}
	if ioctlErr != nil {
		return fmt.Errorf("TIOCSWINSZ: %w", ioctlErr)
	}
	s.touchActivity()
	return nil
}

// WindowSize queries the current PTY window dimensions via TIOCGWINSZ.
func (s *PTYSession) WindowSize() (cols, rows uint16, err error) {
	rawConn, err := s.ptmx.SyscallConn()
	if err != nil {
		return 0, 0, fmt.Errorf("pty syscall conn: %w", err)
	}
	var ws linuxWinsize
	var ioctlErr error
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			fd,
			uintptr(syscall.TIOCGWINSZ),
			uintptr(unsafe.Pointer(&ws)),
		)
		if errno != 0 {
			ioctlErr = errno
		}
	}); ctrlErr != nil {
		return 0, 0, fmt.Errorf("pty winsize control: %w", ctrlErr)
	}
	if ioctlErr != nil {
		return 0, 0, fmt.Errorf("TIOCGWINSZ: %w", ioctlErr)
	}
	return ws.Col, ws.Row, nil
}

// Done returns a channel that is closed once the child shell process has exited and been reaped.
func (s *PTYSession) Done() <-chan struct{} {
	return s.reaped
}

// Wait blocks until the child shell process exits and returns its exit error, if any.
func (s *PTYSession) Wait() error {
	<-s.reaped
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.waitErr
}

// TerminationReason returns ErrIdleTimeout if the session expired from inactivity,
// ErrSessionClosed if closed explicitly, or nil if still active or exited cleanly.
func (s *PTYSession) TerminationReason() error {
	return s.terminationReason()
}

func (s *PTYSession) terminationReason() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeErr
}

// Close kills the entire session process group, waits for the child process to be
// reaped and all internal goroutines to exit, and closes the PTY master file descriptor.
func (s *PTYSession) Close() error {
	return s.terminate(ErrSessionClosed, true)
}

func (s *PTYSession) terminate(reason error, waitForWatchdog bool) error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		if s.closeErr == nil {
			s.closeErr = reason
		}
		s.mu.Unlock()

		close(s.stopWatchdog)

		// Close PTY master fd first to immediately unblock any pending Read/Write calls
		// and trigger kernel PTY hangup on the slave side.
		_ = s.ptmx.Close()

		// Terminate the entire process group (-pid), escalating to SIGKILL if needed.
		s.killProcessGroup()
	})

	// Wait until cmd.Wait() has reaped the child so zero zombies remain.
	<-s.reaped
	if waitForWatchdog {
		<-s.watchdogDone
	}
	return nil
}

func (s *PTYSession) killProcessGroup() {
	if s.pid <= 1 {
		return
	}
	select {
	case <-s.reaped:
		return
	default:
	}

	// Send SIGHUP + SIGTERM to the entire session process group.
	_ = syscall.Kill(-s.pid, syscall.SIGHUP)
	_ = syscall.Kill(-s.pid, syscall.SIGTERM)

	deadline := time.Now().Add(200 * time.Millisecond)
	reapedDone := false
	for time.Now().Before(deadline) {
		if !reapedDone {
			select {
			case <-s.reaped:
				reapedDone = true
			case <-time.After(10 * time.Millisecond):
			}
		} else {
			if errors.Is(syscall.Kill(-s.pid, 0), syscall.ESRCH) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		if reapedDone && errors.Is(syscall.Kill(-s.pid, 0), syscall.ESRCH) {
			return
		}
	}

	// Escalate to SIGKILL on the process group so no stubborn grandchildren survive.
	_ = syscall.Kill(-s.pid, syscall.SIGKILL)
	killDeadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(killDeadline) {
		if errors.Is(syscall.Kill(-s.pid, 0), syscall.ESRCH) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (s *PTYSession) reapLoop() {
	err := s.cmd.Wait()
	s.mu.Lock()
	s.waitErr = err
	s.mu.Unlock()

	if s.onDone != nil {
		s.onDone(s.id)
	}
	close(s.reaped)
}

func (s *PTYSession) idleWatchdog(ctx context.Context) {
	defer close(s.watchdogDone)

	timer := time.NewTimer(s.idleTimeout)
	defer timer.Stop()

	for {
		select {
		case <-s.reaped:
			return
		case <-s.stopWatchdog:
			return
		case <-ctx.Done():
			_ = s.terminate(ctx.Err(), false)
			return
		case <-s.activityCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(s.idleTimeout)
		case <-timer.C:
			last := time.Unix(0, s.lastActivityUnixNano.Load())
			remaining := s.idleTimeout - time.Since(last)
			if remaining > 0 {
				timer.Reset(remaining)
				continue
			}
			_ = s.terminate(ErrIdleTimeout, false)
			return
		}
	}
}

func (s *PTYSession) touchActivity() {
	s.lastActivityUnixNano.Store(time.Now().UnixNano())
	select {
	case s.activityCh <- struct{}{}:
	default:
	}
}

func openLinuxPTY(cols, rows uint16) (*os.File, *os.File, string, error) {
	// Open /dev/ptmx non-blocking so os.NewFile registers it with Go's epoll poller,
	// ensuring Close() promptly unblocks concurrent Read() calls.
	ptmxFd, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, "", fmt.Errorf("open /dev/ptmx: %w", err)
	}

	var unlock int32
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(ptmxFd),
		uintptr(syscall.TIOCSPTLCK),
		uintptr(unsafe.Pointer(&unlock)),
	); errno != 0 {
		_ = syscall.Close(ptmxFd)
		return nil, nil, "", fmt.Errorf("TIOCSPTLCK: %w", errno)
	}

	var ptn uint32
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(ptmxFd),
		uintptr(syscall.TIOCGPTN),
		uintptr(unsafe.Pointer(&ptn)),
	); errno != 0 {
		_ = syscall.Close(ptmxFd)
		return nil, nil, "", fmt.Errorf("TIOCGPTN: %w", errno)
	}

	ws := linuxWinsize{Row: rows, Col: cols}
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(ptmxFd),
		uintptr(syscall.TIOCSWINSZ),
		uintptr(unsafe.Pointer(&ws)),
	); errno != 0 {
		_ = syscall.Close(ptmxFd)
		return nil, nil, "", fmt.Errorf("initial TIOCSWINSZ: %w", errno)
	}

	slavePath := fmt.Sprintf("/dev/pts/%d", ptn)
	slaveFd, err := syscall.Open(slavePath, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		_ = syscall.Close(ptmxFd)
		return nil, nil, "", fmt.Errorf("open slave PTY %s: %w", slavePath, err)
	}

	ptmxFile := os.NewFile(uintptr(ptmxFd), "/dev/ptmx")
	slaveFile := os.NewFile(uintptr(slaveFd), slavePath)
	return ptmxFile, slaveFile, slavePath, nil
}

func resolveAllowedPTYShell(requested string) (string, []string, error) {
	switch requested {
	case "":
		if info, err := os.Stat("/bin/bash"); err == nil && !info.IsDir() {
			return "/bin/bash", []string{"--noprofile", "--norc"}, nil
		}
		return "/bin/sh", nil, nil
	case "/bin/bash":
		return "/bin/bash", []string{"--noprofile", "--norc"}, nil
	case "/bin/sh":
		return "/bin/sh", nil, nil
	default:
		return "", nil, fmt.Errorf("%w: shell %q is forbidden (only /bin/bash or /bin/sh permitted)", ErrInvalidConfig, requested)
	}
}

func buildRestrictedPTYEnv(term, homeDir, username, shellBin string, extra map[string]string) ([]string, error) {
	env := []string{
		"TERM=" + term,
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=" + homeDir,
		"SHELL=" + shellBin,
		"LANG=C.UTF-8",
	}
	if username != "" {
		env = append(env, "USER="+username, "LOGNAME="+username)
	}

	if len(extra) > 0 {
		keys := make([]string, 0, len(extra))
		for k := range extra {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !envKeyRe.MatchString(k) {
				return nil, fmt.Errorf("%w: invalid PTY env key %q", ErrInvalidConfig, k)
			}
			if _, forbidden := forbiddenPTYEnvKeys[k]; forbidden {
				return nil, fmt.Errorf("%w: PTY env key %q cannot be overridden", ErrInvalidConfig, k)
			}
			v := extra[k]
			if containsControlChar(v) {
				return nil, fmt.Errorf("%w: PTY env value for %q contains control characters", ErrInvalidConfig, k)
			}
			env = append(env, k+"="+v)
		}
	}
	return env, nil
}

func generateSessionID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "pty_" + hex.EncodeToString(b), nil
}
