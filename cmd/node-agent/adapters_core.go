package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	osexec "os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/access"
	"github.com/hosting-panel/hosting-panel/internal/agent/cgroups"
	agentdocker "github.com/hosting-panel/hosting-panel/internal/agent/docker"
	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
	"github.com/hosting-panel/hosting-panel/internal/agent/files"
	agenthosting "github.com/hosting-panel/hosting-panel/internal/agent/hosting"
	"github.com/hosting-panel/hosting-panel/internal/agent/linux"
	"github.com/hosting-panel/hosting-panel/internal/agent/nginx"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
	"github.com/hosting-panel/hosting-panel/internal/agent/reconcile"
	"github.com/hosting-panel/hosting-panel/internal/agent/server"
	"github.com/hosting-panel/hosting-panel/internal/agent/systemd"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	defaultUnixSocket          = "/run/hosting-panel/agent.sock"
	defaultUnixSocketMode      = fs.FileMode(0o660)
	defaultAppsRoot            = "/srv/apps"
	defaultSecretsDir          = "/etc/platform/secrets"
	defaultNginxManagedDir     = "/etc/nginx/conf.d/platform-managed"
	defaultNginxStagingDir     = "/var/lib/hosting-panel/nginx-staging"
	defaultSystemdUnitsDir     = "/etc/systemd/system"
	defaultLockDir             = "/run/hosting-panel/locks"
	defaultCgroupRoot          = "/sys/fs/cgroup"
	defaultOSReleasePath       = "/etc/os-release"
	defaultSELinuxEnforce      = "/sys/fs/selinux/enforce"
	defaultNginxBinary         = "nginx"
	defaultAgentVersion        = "0.1.0"
	defaultSSHConfigPath       = access.DefaultSSHConfigPath
	defaultProFTPDConfigPath   = access.DefaultProFTPDConfigPath
	defaultProFTPDAuthUserFile = access.DefaultProFTPDAuthUserFile
	defaultAccessStateDir      = "/var/lib/hosting-panel/access"
	defaultBackupsDir          = "/var/lib/hosting-panel/backups"
	defaultDumpsDir            = "/var/lib/hosting-panel/dumps"

	maxArchiveExtractBytes = 512 << 20 // 512 MiB extraction safety cap
	maxProbeBodyBytes      = 1 << 20   // 1 MiB HTTP probe body cap
)

// AgentRuntimeConfig configures listener endpoints, base host rootfs directories,
// and OS integration behavior for the node-agent daemon.
type AgentRuntimeConfig struct {
	UnixSocket     string
	SocketMode     fs.FileMode
	MTLSAddr       string
	CACertFile     string
	ServerCertFile string
	ServerKeyFile  string

	AppsRoot            string
	SecretsDir          string
	NginxManagedDir     string
	NginxStagingDir     string
	SystemdUnitsDir     string
	LockDir             string
	CgroupRoot          string
	OSReleasePath       string
	SELinuxEnforce      string
	NginxBinary         string
	AgentVersion        string
	SSHConfigPath       string
	ProFTPDConfigPath   string
	ProFTPDAuthUserFile string
	AccessStateDir      string
	BackupsDir          string
	DumpsDir            string

	// Optional cPanel/WHM per-user hosting isolation rootfs directories (default to production paths).
	HostingHomeRoot          string
	HostingSocketRoot        string
	HostingCageRoot          string
	HostingBackupRoot        string
	HostingSuspendedPageDir  string
	HostingSecretsRoot       string
	HostingFirewallRulesPath string

	// Optional injectable runners for testing without mutating host daemons.
	OpsRunner     ops.CommandRunner
	AccessRunner  access.CommandRunner
	HostingRunner ops.CommandRunner

	// Optional AgentAddonService capability policy gate (nil defaults to empty fail-closed gate).
	AddonGate *server.CapabilityPolicyGate

	// Optional outbound reverse-tunnel client configuration (disabled when TunnelAddr is empty).
	TunnelAddr           string
	TunnelNodeID         string
	TunnelCACertFile     string
	TunnelClientCertFile string
	TunnelClientKeyFile  string
	TunnelServerName     string
	TunnelInsecure       bool

	// DryRunOS skips privileged/external OS daemon invocations (systemctl, nginx -t/-s,
	// useradd/groupadd, setsebool, sshd -t, proftpd -t, ufw, fail2ban, db CLIs) while still
	// performing all real atomic filesystem operations, validation, builds, probes, metrics,
	// backups, and drift checks.
	DryRunOS bool
}

func (c AgentRuntimeConfig) withDefaults() AgentRuntimeConfig {
	out := c
	if out.SocketMode == 0 {
		out.SocketMode = defaultUnixSocketMode
	}
	if strings.TrimSpace(out.AppsRoot) == "" {
		out.AppsRoot = defaultAppsRoot
	}
	if strings.TrimSpace(out.SecretsDir) == "" {
		out.SecretsDir = defaultSecretsDir
	}
	if strings.TrimSpace(out.NginxManagedDir) == "" {
		out.NginxManagedDir = defaultNginxManagedDir
	}
	if strings.TrimSpace(out.NginxStagingDir) == "" {
		out.NginxStagingDir = defaultNginxStagingDir
	}
	if strings.TrimSpace(out.SystemdUnitsDir) == "" {
		out.SystemdUnitsDir = defaultSystemdUnitsDir
	}
	if strings.TrimSpace(out.LockDir) == "" {
		out.LockDir = defaultLockDir
	}
	if strings.TrimSpace(out.CgroupRoot) == "" {
		out.CgroupRoot = defaultCgroupRoot
	}
	if strings.TrimSpace(out.OSReleasePath) == "" {
		out.OSReleasePath = defaultOSReleasePath
	}
	if strings.TrimSpace(out.SELinuxEnforce) == "" {
		out.SELinuxEnforce = defaultSELinuxEnforce
	}
	if strings.TrimSpace(out.NginxBinary) == "" {
		out.NginxBinary = defaultNginxBinary
	}
	if strings.TrimSpace(out.AgentVersion) == "" {
		out.AgentVersion = defaultAgentVersion
	}
	if strings.TrimSpace(out.SSHConfigPath) == "" {
		out.SSHConfigPath = defaultSSHConfigPath
	}
	if strings.TrimSpace(out.ProFTPDConfigPath) == "" {
		out.ProFTPDConfigPath = defaultProFTPDConfigPath
	}
	if strings.TrimSpace(out.ProFTPDAuthUserFile) == "" {
		out.ProFTPDAuthUserFile = defaultProFTPDAuthUserFile
	}
	if strings.TrimSpace(out.AccessStateDir) == "" {
		out.AccessStateDir = defaultAccessStateDir
	}
	if strings.TrimSpace(out.BackupsDir) == "" {
		out.BackupsDir = defaultBackupsDir
	}
	if strings.TrimSpace(out.DumpsDir) == "" {
		out.DumpsDir = defaultDumpsDir
	}
	if strings.TrimSpace(out.HostingHomeRoot) == "" {
		out.HostingHomeRoot = agenthosting.DefaultHomeRoot
	}
	if strings.TrimSpace(out.HostingSocketRoot) == "" {
		out.HostingSocketRoot = agenthosting.DefaultSocketRoot
	}
	if strings.TrimSpace(out.HostingCageRoot) == "" {
		out.HostingCageRoot = agenthosting.DefaultCageRoot
	}
	if strings.TrimSpace(out.HostingBackupRoot) == "" {
		out.HostingBackupRoot = agenthosting.DefaultBackupRoot
	}
	if strings.TrimSpace(out.HostingSuspendedPageDir) == "" {
		out.HostingSuspendedPageDir = agenthosting.DefaultSuspendedPageDir
	}
	if strings.TrimSpace(out.HostingSecretsRoot) == "" {
		out.HostingSecretsRoot = agenthosting.DefaultSecretsRoot
	}
	if strings.TrimSpace(out.HostingFirewallRulesPath) == "" {
		out.HostingFirewallRulesPath = agenthosting.DefaultFirewallRulesPath
	}
	if strings.TrimSpace(out.UnixSocket) == "" && strings.TrimSpace(out.MTLSAddr) == "" {
		out.UnixSocket = defaultUnixSocket
	}
	return out
}

// BuildAddonServer constructs the capability-gated AgentAddonService server.
// If cfg.AddonGate is nil, a fresh fail-closed CapabilityPolicyGate is created
// with the hardened built-in docker-apps provider automatically registered.
func BuildAddonServer(cfg AgentRuntimeConfig) *server.AgentAddonServer {
	if cfg.AddonGate != nil {
		return server.NewAgentAddonServer(cfg.AddonGate)
	}
	c := cfg.withDefaults()
	gate := server.NewCapabilityPolicyGate()
	if err := agentdocker.RegisterDockerApps(gate, agentdocker.Config{
		AppsRoot:        c.AppsRoot,
		NginxManagedDir: c.NginxManagedDir,
		NginxStagingDir: c.NginxStagingDir,
		LockDir:         c.LockDir,
		NginxBinary:     c.NginxBinary,
		OSReleasePath:   c.OSReleasePath,
		DryRunOS:        c.DryRunOS,
	}); err != nil {
		slog.Error("failed to register built-in docker-apps provider", "error", err)
	}
	return server.NewAgentAddonServer(gate)
}

// BuildServerConfig converts AgentRuntimeConfig into the gRPC transport ServerConfig,
// always registering AgentAddonService behind the fail-closed CapabilityPolicyGate.
func BuildServerConfig(cfg AgentRuntimeConfig) server.ServerConfig {
	c := cfg.withDefaults()
	return server.ServerConfig{
		UnixSocketPath:  c.UnixSocket,
		SocketMode:      c.SocketMode,
		TCPListenAddr:   c.MTLSAddr,
		TLSCertFile:     c.ServerCertFile,
		TLSKeyFile:      c.ServerKeyFile,
		TLSClientCAFile: c.CACertFile,
		AddonServer:     BuildAddonServer(c),
	}
}

// BuildTunnelClient constructs an outbound reverse-tunnel client when cfg.TunnelAddr
// is configured. When cfg.TunnelAddr is empty (default), it returns (nil, nil).
func BuildTunnelClient(
	cfg AgentRuntimeConfig,
	nodeSrv *server.AgentServer,
	addonSrv *server.AgentAddonServer,
	logger *slog.Logger,
) (*server.TunnelClient, error) {
	c := cfg.withDefaults()
	target := strings.TrimSpace(c.TunnelAddr)
	if target == "" {
		return nil, nil
	}

	caFile := strings.TrimSpace(c.TunnelCACertFile)
	if caFile == "" {
		caFile = strings.TrimSpace(c.CACertFile)
	}
	certFile := strings.TrimSpace(c.TunnelClientCertFile)
	if certFile == "" {
		certFile = strings.TrimSpace(c.ServerCertFile)
	}
	keyFile := strings.TrimSpace(c.TunnelClientKeyFile)
	if keyFile == "" {
		keyFile = strings.TrimSpace(c.ServerKeyFile)
	}

	return server.NewTunnelClient(server.TunnelClientConfig{
		TargetAddr:    target,
		NodeID:        strings.TrimSpace(c.TunnelNodeID),
		AgentVersion:  c.AgentVersion,
		TLSCAFile:     caFile,
		TLSCertFile:   certFile,
		TLSKeyFile:    keyFile,
		TLSServerName: strings.TrimSpace(c.TunnelServerName),
		AllowInsecure: c.TunnelInsecure,
		Logger:        logger,
	}, nodeSrv, addonSrv)
}

// BuildServer wires all real internal/agent primitives into a server.AgentServer
// parameterized by cfg's rootfs directories.
func BuildServer(cfg AgentRuntimeConfig) (*server.AgentServer, error) {
	c := cfg.withDefaults()

	for name, dir := range map[string]string{
		"apps_root":              c.AppsRoot,
		"secrets_dir":            c.SecretsDir,
		"nginx_managed_dir":      c.NginxManagedDir,
		"nginx_staging_dir":      c.NginxStagingDir,
		"systemd_units_dir":      c.SystemdUnitsDir,
		"lock_dir":               c.LockDir,
		"cgroup_root":            c.CgroupRoot,
		"ssh_config_path":        c.SSHConfigPath,
		"proftpd_config_path":    c.ProFTPDConfigPath,
		"proftpd_auth_user_file": c.ProFTPDAuthUserFile,
		"access_state_dir":       c.AccessStateDir,
		"backups_dir":            c.BackupsDir,
		"dumps_dir":              c.DumpsDir,
	} {
		if err := server.ValidatePath(dir, true); err != nil {
			return nil, fmt.Errorf("invalid %s: %w", name, err)
		}
	}

	osRunner := agentexec.NewOSRunner()
	var daemonRunner agentexec.Runner
	if !c.DryRunOS {
		daemonRunner = osRunner
	}

	hostMgr := linux.NewHostManager()
	flockMgr := linux.NewFlockManager()
	quotaEnforcer := linux.NewSoftQuotaEnforcer(nil)
	selinuxAdapter := &linux.SELinuxAdapter{
		Runner:          daemonRunner,
		EnforceFilePath: c.SELinuxEnforce,
		OSReleasePath:   c.OSReleasePath,
	}

	systemdBackend := systemd.NewNativeBackend(c.SystemdUnitsDir, daemonRunner)

	nginxMgr := nginx.NewManager(c.NginxStagingDir, c.NginxManagedDir, daemonRunner)
	nginxMgr.NginxBinary = c.NginxBinary

	cgroupReader := cgroups.NewReader()

	var unitQuerier reconcile.UnitStateQuerier
	if !c.DryRunOS {
		unitQuerier = &reconcile.SystemctlUnitQuerier{Runner: osRunner}
	} else {
		unitQuerier = dryRunUnitQuerier{unitsDir: c.SystemdUnitsDir}
	}
	driftDetector := reconcile.NewDriftDetector(unitQuerier)

	// Wave 2 engines: files, access (SSH + ProFTPD + PTY), and ops (Cron, DB, Backup, Security, Services).
	fileMgr := files.NewManager(files.Config{
		BaseDir: c.AppsRoot,
	})

	var accessCmdRunner access.CommandRunner
	switch {
	case c.AccessRunner != nil:
		accessCmdRunner = c.AccessRunner
	case !c.DryRunOS:
		accessCmdRunner = &access.AgentExecAdapter{Runner: osRunner}
	}

	sshMgr := access.NewSSHManager(accessCmdRunner)
	sshMgr.ConfigPath = c.SSHConfigPath

	ftpMgr := access.NewProFTPDManager(accessCmdRunner)
	ftpMgr.ConfigPath = c.ProFTPDConfigPath
	ftpMgr.AuthUserFilePath = c.ProFTPDAuthUserFile

	ptyMgr := access.NewPTYManager()

	var opsCmdRunner ops.CommandRunner
	switch {
	case c.OpsRunner != nil:
		opsCmdRunner = c.OpsRunner
	case c.DryRunOS:
		opsCmdRunner = dryRunOpsRunner{}
	default:
		opsCmdRunner = ops.NewOSCommandRunner()
	}

	cronMgr := ops.NewCronManager(c.SystemdUnitsDir, opsCmdRunner)
	dbMgr := ops.NewDatabaseManager(opsCmdRunner, ops.DatabaseConfig{})
	backupMgr := ops.NewBackupManager()
	secMgr := ops.NewSecurityManager(opsCmdRunner)
	svcMgr := ops.NewServiceManager(opsCmdRunner)
	if !c.DryRunOS && c.OpsRunner == nil {
		svcMgr.DeferSelfRestart = true
		svcMgr.PreValidateNginx = true
		svcMgr.ResolveUmbrellaChildren = true
		svcMgr.RejectUnitAliases = true
	}

	accAdapter := newAccessAdapter(c, sshMgr, ftpMgr, ptyMgr, flockMgr)
	hostingAdapter := newHostingOpsAdapter(c, opsCmdRunner, quotaEnforcer)

	deps := server.Dependencies{
		Exec: &execAdapter{
			cfg:    c,
			runner: osRunner,
		},
		Host: &hostAdapter{
			cfg:       c,
			host:      hostMgr,
			flock:     flockMgr,
			quota:     quotaEnforcer,
			selinux:   selinuxAdapter,
			nginx:     nginxMgr,
			systemd:   systemdBackend,
			osRunner:  osRunner,
			osDaemons: daemonRunner,
		},
		Systemd: &systemdAdapter{
			cfg:     c,
			backend: systemdBackend,
			runner:  daemonRunner,
		},
		Cgroup: &cgroupAdapter{
			cfg:    c,
			reader: cgroupReader,
			quota:  quotaEnforcer,
			runner: daemonRunner,
		},
		Nginx: &nginxAdapter{
			cfg:   c,
			mgr:   nginxMgr,
			flock: flockMgr,
		},
		Drift: &driftAdapter{
			detector: driftDetector,
		},
		Probe: &healthProber{
			runner: osRunner,
			client: &http.Client{},
		},
		Logs: &logStreamer{
			cfg:    c,
			runner: daemonRunner,
		},
		RuntimeHost: &runtimeHostAdapter{
			cfg: c,
		},
		Files: &fileAdapter{
			cfg:   c,
			mgr:   fileMgr,
			flock: flockMgr,
		},
		Access: accAdapter,
		Terminal: &terminalAdapter{
			cfg:    c,
			ptyMgr: ptyMgr,
		},
		Cron: &cronAdapter{
			cfg:     c,
			cronMgr: cronMgr,
			flock:   flockMgr,
		},
		Database: &databaseAdapter{
			cfg:   c,
			dbMgr: dbMgr,
		},
		Backup: &backupAdapter{
			cfg:       c,
			backupMgr: backupMgr,
			dbMgr:     dbMgr,
		},
		Security: &securityAdapter{
			cfg:    c,
			secMgr: secMgr,
		},
		Services: &hostServiceAdapter{
			cfg:    c,
			svcMgr: svcMgr,
			flock:  flockMgr,
		},
		Hosting: hostingAdapter,
	}

	return server.New(deps), nil
}

// --- Error mapping helper ---

func mapPrimitiveErr(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	switch {
	case errors.Is(err, agentexec.ErrInvalidSpec),
		errors.Is(err, agentexec.ErrShellBinaryForbidden),
		errors.Is(err, linux.ErrInvalidEnvKey),
		errors.Is(err, linux.ErrInvalidEnvValue),
		errors.Is(err, linux.ErrInvalidPath),
		errors.Is(err, linux.ErrInvalidAppID),
		errors.Is(err, linux.ErrInvalidLockName),
		errors.Is(err, systemd.ErrInvalidUnitSpec),
		errors.Is(err, nginx.ErrInvalidSiteSpec),
		errors.Is(err, cgroups.ErrInvalidCgroupDir):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, os.ErrNotExist):
		return status.Error(codes.NotFound, err.Error())
	default:
		return err
	}
}

// --- 1. HostManager Adapter ---

type hostAdapter struct {
	cfg       AgentRuntimeConfig
	host      *linux.HostManager
	flock     *linux.FlockManager
	quota     *linux.SoftQuotaEnforcer
	selinux   *linux.SELinuxAdapter
	nginx     *nginx.Manager
	systemd   *systemd.SystemdNativeBackend
	osRunner  *agentexec.OSRunner
	osDaemons agentexec.Runner
}

func (a *hostAdapter) GetHostInfo(_ context.Context, _ *agentv1.GetHostInfoRequest) (*agentv1.GetHostInfoResponse, error) {
	hostname, _ := os.Hostname()
	osID, osVersionID, osPretty := readOSRelease(a.cfg.OSReleasePath)
	kernelVer := readKernelVersion()

	selinuxMode, err := a.selinux.DetectMode()
	if err != nil {
		selinuxMode = linux.SELinuxUnknown
	}

	cgroupVersion := int32(1)
	if _, err := os.Stat(filepath.Join(a.cfg.CgroupRoot, "cgroup.controllers")); err == nil {
		cgroupVersion = 2
	}

	memTotal := readMemTotalBytes("/proc/meminfo")

	statTarget := a.cfg.AppsRoot
	if _, err := os.Stat(statTarget); err != nil {
		statTarget = "/"
	}
	diskTotal, diskFree := readDiskStats(statTarget)

	return &agentv1.GetHostInfoResponse{
		Hostname:          hostname,
		OsId:              osID,
		OsVersionId:       osVersionID,
		OsPrettyName:      osPretty,
		Arch:              runtime.GOARCH,
		KernelVersion:     kernelVer,
		SelinuxMode:       string(selinuxMode),
		CgroupVersion:     cgroupVersion,
		CpuCores:          int32(runtime.NumCPU()),
		MemoryTotalBytes:  memTotal,
		DiskTotalBytes:    diskTotal,
		DiskFreeBytes:     diskFree,
		AgentVersion:      a.cfg.AgentVersion,
		InstalledRuntimes: detectInstalledRuntimes(),
	}, nil
}

func (a *hostAdapter) EnsureAppUser(ctx context.Context, req *agentv1.EnsureAppUserRequest) (*agentv1.EnsureAppUserResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "app-"+req.GetAppId())
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	username := "app_" + req.GetShortId()
	groupName := username
	appDir := filepath.Join(a.cfg.AppsRoot, req.GetAppId())

	uid, gid, err := a.ensureLinuxAccount(ctx, username, groupName, appDir)
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}

	if err := a.host.EnsureAppDirs(a.cfg.AppsRoot, req.GetAppId(), uid, gid); err != nil {
		return nil, mapPrimitiveErr(err)
	}

	if os.Geteuid() == 0 && !a.cfg.DryRunOS {
		_ = a.selinux.ApplyAppLabels(ctx, appDir, "", a.cfg.NginxManagedDir)
	}

	return &agentv1.EnsureAppUserResponse{
		Username:    username,
		GroupName:   groupName,
		Uid:         int32(uid),
		Gid:         int32(gid),
		AppDir:      appDir,
		ReleasesDir: filepath.Join(appDir, "releases"),
		SharedDir:   filepath.Join(appDir, "shared"),
		LogsDir:     filepath.Join(appDir, "logs"),
	}, nil
}

func (a *hostAdapter) ensureLinuxAccount(ctx context.Context, username, groupName, homeDir string) (int, int, error) {
	if u, err := user.Lookup(username); err == nil {
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		return uid, gid, nil
	}

	if os.Geteuid() != 0 || a.cfg.DryRunOS {
		return os.Getuid(), os.Getgid(), nil
	}

	if _, err := user.LookupGroup(groupName); err != nil {
		if runErr := a.osDaemons.Run(ctx, agentexec.CmdSpec{
			Binary: "groupadd",
			Args:   []string{"--system", groupName},
		}, nil); runErr != nil {
			// Re-check in case of race.
			if _, lookupErr := user.LookupGroup(groupName); lookupErr != nil {
				return 0, 0, fmt.Errorf("groupadd %s: %w", groupName, runErr)
			}
		}
	}

	if runErr := a.osDaemons.Run(ctx, agentexec.CmdSpec{
		Binary: "useradd",
		Args: []string{
			"--system",
			"--no-create-home",
			"--home-dir", homeDir,
			"--shell", "/usr/sbin/nologin",
			"--gid", groupName,
			username,
		},
	}, nil); runErr != nil {
		if _, lookupErr := user.Lookup(username); lookupErr != nil {
			return 0, 0, fmt.Errorf("useradd %s: %w", username, runErr)
		}
	}

	u, err := user.Lookup(username)
	if err != nil {
		return 0, 0, fmt.Errorf("lookup created user %s: %w", username, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse gid %q: %w", u.Gid, err)
	}
	return uid, gid, nil
}

func (a *hostAdapter) StageRelease(ctx context.Context, req *agentv1.StageReleaseRequest) (*agentv1.StageReleaseResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "app-"+req.GetAppId())
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	if err := a.host.EnsureAppDirs(a.cfg.AppsRoot, req.GetAppId(), int(req.GetUid()), int(req.GetGid())); err != nil {
		return nil, mapPrimitiveErr(err)
	}

	releasesDir := filepath.Join(a.cfg.AppsRoot, req.GetAppId(), "releases")
	releaseDir := filepath.Join(releasesDir, req.GetReleaseId())
	if err := ensureContained(releasesDir, releaseDir); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "release_dir escape: %v", err)
	}

	stageTmpDir, err := os.MkdirTemp(releasesDir, ".stage-"+req.GetReleaseId()+"-*")
	if err != nil {
		return nil, fmt.Errorf("create staging release dir: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(stageTmpDir)
		}
	}()

	var resolvedCommit string
	var artifactSHA string

	switch req.GetSourceType() {
	case agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_GIT:
		commit, err := a.stageGitRelease(ctx, req, stageTmpDir)
		if err != nil {
			return nil, mapPrimitiveErr(err)
		}
		resolvedCommit = commit

	case agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_ARCHIVE:
		raw, sum, err := readAndVerifyArtifact(req)
		if err != nil {
			return nil, err
		}
		artifactSHA = sum
		if err := extractArchiveSafe(raw, stageTmpDir); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "extract archive: %v", err)
		}

	case agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BINARY:
		raw, sum, err := readAndVerifyArtifact(req)
		if err != nil {
			return nil, err
		}
		artifactSHA = sum
		name := "app"
		if req.GetArtifactPath() != "" {
			name = filepath.Base(req.GetArtifactPath())
		}
		dst := filepath.Join(stageTmpDir, name)
		if err := ensureContained(stageTmpDir, dst); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "binary filename: %v", err)
		}
		if err := os.WriteFile(dst, raw, 0o750); err != nil {
			return nil, fmt.Errorf("write binary artifact: %w", err)
		}

	case agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB:
		raw, sum, err := readAndVerifyArtifact(req)
		if err != nil {
			return nil, err
		}
		artifactSHA = sum
		name := "artifact"
		if req.GetArtifactPath() != "" {
			name = filepath.Base(req.GetArtifactPath())
		}
		dst := filepath.Join(stageTmpDir, name)
		if err := ensureContained(stageTmpDir, dst); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "blob filename: %v", err)
		}
		if err := os.WriteFile(dst, raw, 0o640); err != nil {
			return nil, fmt.Errorf("write blob artifact: %w", err)
		}

	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported source_type %v", req.GetSourceType())
	}

	if err := os.Chmod(stageTmpDir, 0o750); err != nil {
		return nil, fmt.Errorf("chmod release dir: %w", err)
	}
	if os.Geteuid() == 0 && (req.GetUid() > 0 || req.GetGid() > 0) {
		_ = chownRecursive(stageTmpDir, int(req.GetUid()), int(req.GetGid()))
	}

	if _, err := os.Lstat(releaseDir); err == nil {
		if rmErr := os.RemoveAll(releaseDir); rmErr != nil {
			return nil, fmt.Errorf("replace existing release dir %s: %w", releaseDir, rmErr)
		}
	}
	if err := os.Rename(stageTmpDir, releaseDir); err != nil {
		return nil, fmt.Errorf("move staged release into place: %w", err)
	}
	cleanup = false

	sizeBytes, err := a.quota.MeasureUsage(ctx, releaseDir)
	if err != nil {
		return nil, fmt.Errorf("measure release size: %w", err)
	}

	return &agentv1.StageReleaseResponse{
		ReleaseDir:        releaseDir,
		ResolvedCommitSha: resolvedCommit,
		ArtifactSha256:    artifactSHA,
		SizeBytes:         sizeBytes,
	}, nil
}

func (a *hostAdapter) stageGitRelease(ctx context.Context, req *agentv1.StageReleaseRequest, dstDir string) (string, error) {
	cloneArgs := []string{"clone", "--no-checkout"}
	if req.GetGitRef() != "" && req.GetGitCommitSha() == "" {
		cloneArgs = append(cloneArgs, "--depth", "1", "--branch", req.GetGitRef())
	}
	cloneArgs = append(cloneArgs, "--", req.GetGitUrl(), dstDir)

	if err := a.osRunner.Run(ctx, agentexec.CmdSpec{
		Binary: "git",
		Args:   cloneArgs,
	}, nil); err != nil {
		return "", fmt.Errorf("git clone: %w", err)
	}

	targetRef := req.GetGitCommitSha()
	if targetRef == "" {
		targetRef = req.GetGitRef()
	}
	if targetRef == "" {
		targetRef = "HEAD"
	}
	if err := a.osRunner.Run(ctx, agentexec.CmdSpec{
		Binary: "git",
		Args:   []string{"-C", dstDir, "checkout", "--detach", targetRef},
	}, nil); err != nil {
		return "", fmt.Errorf("git checkout %s: %w", targetRef, err)
	}

	var out bytes.Buffer
	if err := a.osRunner.Run(ctx, agentexec.CmdSpec{
		Binary: "git",
		Args:   []string{"-C", dstDir, "rev-parse", "HEAD"},
	}, agentexec.LogSinkFunc(func(stream string, data []byte) {
		if stream == "stdout" {
			out.Write(data)
		}
	})); err != nil {
		return "", fmt.Errorf("git rev-parse HEAD: %w", err)
	}
	resolved := strings.TrimSpace(out.String())
	if req.GetGitCommitSha() != "" && !strings.HasPrefix(strings.ToLower(resolved), strings.ToLower(req.GetGitCommitSha())) {
		return "", status.Errorf(codes.FailedPrecondition, "resolved commit %q does not match requested %q", resolved, req.GetGitCommitSha())
	}
	return resolved, nil
}

func (a *hostAdapter) WriteSecretsFile(ctx context.Context, req *agentv1.WriteSecretsFileRequest) (*agentv1.WriteSecretsFileResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "app-"+req.GetAppId())
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	secretsPath := filepath.Join(a.cfg.SecretsDir, req.GetAppId()+".env")
	if err := ensureContained(a.cfg.SecretsDir, secretsPath); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "secrets path escape: %v", err)
	}

	if err := a.host.WriteSecretsAtomic(secretsPath, int(req.GetUid()), int(req.GetGid()), req.GetEnv()); err != nil {
		return nil, mapPrimitiveErr(err)
	}

	sum, err := fileSHA256(secretsPath)
	if err != nil {
		return nil, fmt.Errorf("hash secrets file: %w", err)
	}
	fi, err := os.Stat(secretsPath)
	if err != nil {
		return nil, fmt.Errorf("stat secrets file: %w", err)
	}

	return &agentv1.WriteSecretsFileResponse{
		Path:     secretsPath,
		Sha256:   sum,
		FileMode: uint32(fi.Mode().Perm()),
		KeyCount: int32(len(req.GetEnv())),
	}, nil
}

func (a *hostAdapter) AtomicCutover(ctx context.Context, req *agentv1.AtomicCutoverRequest) (*agentv1.AtomicCutoverResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "app-"+req.GetAppId())
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	appDir := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	targetDir := req.GetTargetReleaseDir()
	if err := ensureContained(appDir, targetDir); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "target_release_dir must reside under %s: %v", appDir, err)
	}
	fi, err := os.Stat(targetDir)
	if err != nil {
		return nil, mapPrimitiveErr(fmt.Errorf("stat target_release_dir %s: %w", targetDir, err))
	}
	if !fi.IsDir() {
		return nil, status.Errorf(codes.FailedPrecondition, "target_release_dir %s is not a directory", targetDir)
	}

	currentLink := filepath.Join(appDir, "current")
	prevTarget, prevErr := os.Readlink(currentLink)
	hasPrev := prevErr == nil && prevTarget != ""

	restoreCurrent := func() {
		if hasPrev {
			_ = a.host.FlipSymlinkAtomic(currentLink, prevTarget)
		} else {
			_ = os.Remove(currentLink)
		}
	}

	if err := a.host.FlipSymlinkAtomic(currentLink, targetDir); err != nil {
		return nil, mapPrimitiveErr(err)
	}

	var nginxConfigPath string
	var nginxSHA string
	var prevNginxBytes []byte
	var hadPrevNginx bool
	if req.GetStagedNginxPath() != "" {
		liveNginxPath := filepath.Join(a.cfg.NginxManagedDir, req.GetAppId()+".conf")
		if b, rerr := os.ReadFile(liveNginxPath); rerr == nil {
			prevNginxBytes = b
			hadPrevNginx = true
		}
		promoteMgr := a.nginx
		if !req.GetReloadNginx() || a.cfg.DryRunOS {
			promoteMgr = nginx.NewManager(a.cfg.NginxStagingDir, a.cfg.NginxManagedDir, nil)
		}
		if err := promoteMgr.PromoteAndReload(ctx, req.GetAppId(), req.GetStagedNginxPath()); err != nil {
			restoreCurrent()
			return nil, mapPrimitiveErr(err)
		}
		nginxConfigPath = liveNginxPath
		if sum, herr := fileSHA256(nginxConfigPath); herr == nil {
			nginxSHA = sum
		}
	}

	reloadNginxOnRestore := nginxConfigPath != "" && req.GetReloadNginx() && !a.cfg.DryRunOS
	restoreNginx := func() {
		if nginxConfigPath == "" {
			return
		}
		if hadPrevNginx {
			restored := false
			if tmp, err := os.CreateTemp(a.cfg.NginxManagedDir, ".nginx-restore-*.tmp"); err == nil {
				tmpPath := tmp.Name()
				_, werr := tmp.Write(prevNginxBytes)
				cerr := tmp.Close()
				if werr == nil && cerr == nil && os.Chmod(tmpPath, 0o644) == nil {
					if os.Rename(tmpPath, nginxConfigPath) == nil {
						restored = true
					}
				}
				if !restored {
					_ = os.Remove(tmpPath)
				}
			}
			if !restored {
				_ = os.WriteFile(nginxConfigPath, prevNginxBytes, 0o644)
			}
		} else {
			_ = os.Remove(nginxConfigPath)
		}
		if reloadNginxOnRestore && a.nginx != nil && a.nginx.Runner != nil {
			bin := a.nginx.NginxBinary
			if bin == "" {
				bin = "nginx"
			}
			_ = a.nginx.Runner.Run(ctx, agentexec.CmdSpec{
				Binary: bin,
				Args:   []string{"-s", "reload"},
			}, nil)
		}
	}

	if !a.cfg.DryRunOS {
		isBlueGreen := req.GetPreviousUnitName() != "" && req.GetPreviousUnitName() != req.GetNewUnitName()
		if req.GetNewUnitName() != "" {
			action := "restart"
			if isBlueGreen {
				action = "start"
			}
			if err := a.systemd.Manage(ctx, req.GetNewUnitName(), action); err != nil {
				restoreCurrent()
				restoreNginx()
				return nil, mapPrimitiveErr(err)
			}
			if err := a.systemd.Manage(ctx, req.GetNewUnitName(), "enable"); err != nil {
				if isBlueGreen {
					_ = a.systemd.Manage(ctx, req.GetNewUnitName(), "stop")
				}
				restoreCurrent()
				restoreNginx()
				return nil, mapPrimitiveErr(err)
			}
		}
		if isBlueGreen {
			if err := a.systemd.Manage(ctx, req.GetPreviousUnitName(), "stop"); err != nil {
				if req.GetNewUnitName() != "" {
					_ = a.systemd.Manage(ctx, req.GetNewUnitName(), "stop")
					_ = a.systemd.Manage(ctx, req.GetNewUnitName(), "disable")
				}
				restoreCurrent()
				restoreNginx()
				return nil, mapPrimitiveErr(err)
			}
			// Best-effort: previous release unit may already be disabled or pruned.
			_ = a.systemd.Manage(ctx, req.GetPreviousUnitName(), "disable")
		}
	}

	return &agentv1.AtomicCutoverResponse{
		ActiveReleaseDir:       targetDir,
		PreviousReleaseDir:     prevTarget,
		NginxConfigPath:        nginxConfigPath,
		NginxSha256:            nginxSHA,
		CutoverCompletedUnixMs: time.Now().UnixMilli(),
	}, nil
}

// --- Filesystem, archive, and OS inspection helpers ---

func ensureContained(root, target string) error {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("path %q escapes root %q", target, root)
	}
	return nil
}

func sameCleanPath(a, b string) bool {
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA != nil || errB != nil {
		return false
	}
	return absA == absB
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readAndVerifyArtifact(req *agentv1.StageReleaseRequest) ([]byte, string, error) {
	var raw []byte
	var err error
	if len(req.GetInlineArtifact()) > 0 {
		raw = req.GetInlineArtifact()
	} else {
		raw, err = os.ReadFile(req.GetArtifactPath())
		if err != nil {
			return nil, "", mapPrimitiveErr(fmt.Errorf("read artifact %s: %w", req.GetArtifactPath(), err))
		}
	}

	sumArr := sha256.Sum256(raw)
	sumHex := hex.EncodeToString(sumArr[:])
	if expected := strings.ToLower(strings.TrimSpace(req.GetExpectedSha256())); expected != "" {
		if sumHex != expected {
			return nil, "", status.Errorf(codes.FailedPrecondition, "artifact sha256 mismatch: got %s, want %s", sumHex, expected)
		}
	}
	return raw, sumHex, nil
}

func extractArchiveSafe(raw []byte, dstDir string) error {
	// Detect zip magic ("PK\x03\x04").
	if len(raw) >= 4 && raw[0] == 'P' && raw[1] == 'K' && raw[2] == 0x03 && raw[3] == 0x04 {
		return extractZipSafe(raw, dstDir)
	}
	// Detect gzip magic (0x1f 0x8b) for .tar.gz.
	var r io.Reader = bytes.NewReader(raw)
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gzr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return fmt.Errorf("open gzip stream: %w", err)
		}
		defer gzr.Close()
		r = gzr
	}
	return extractTarSafe(r, dstDir)
}

func extractTarSafe(r io.Reader, dstDir string) error {
	tr := tar.NewReader(r)
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read tar header: %w", err)
		}
		cleanRel, err := sanitizeArchiveEntryName(hdr.Name)
		if err != nil {
			return err
		}
		if cleanRel == "." {
			continue
		}
		target := filepath.Join(dstDir, cleanRel)
		if err := ensureContained(dstDir, target); err != nil {
			return err
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return err
			}
			mode := fs.FileMode(hdr.Mode).Perm()
			if mode == 0 {
				mode = 0o640
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			n, copyErr := io.Copy(f, io.LimitReader(tr, maxArchiveExtractBytes-totalBytes+1))
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			totalBytes += n
			if totalBytes > maxArchiveExtractBytes {
				return errors.New("archive exceeds maximum allowed extracted size")
			}
		case tar.TypeXHeader, tar.TypeXGlobalHeader:
			continue
		default:
			return fmt.Errorf("unsupported tar entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
	}
}

func extractZipSafe(raw []byte, dstDir string) error {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	var totalBytes int64
	for _, zf := range zr.File {
		if zf.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlinks forbidden in archive: %q", zf.Name)
		}
		cleanRel, err := sanitizeArchiveEntryName(zf.Name)
		if err != nil {
			return err
		}
		if cleanRel == "." {
			continue
		}
		target := filepath.Join(dstDir, cleanRel)
		if err := ensureContained(dstDir, target); err != nil {
			return err
		}
		if zf.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		mode := zf.Mode().Perm()
		if mode == 0 {
			mode = 0o640
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			_ = rc.Close()
			return err
		}
		n, copyErr := io.Copy(f, io.LimitReader(rc, maxArchiveExtractBytes-totalBytes+1))
		closeErr := errors.Join(rc.Close(), f.Close())
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		totalBytes += n
		if totalBytes > maxArchiveExtractBytes {
			return errors.New("archive exceeds maximum allowed extracted size")
		}
	}
	return nil
}

func sanitizeArchiveEntryName(name string) (string, error) {
	if strings.ContainsRune(name, '\x00') {
		return "", fmt.Errorf("archive entry %q contains NUL byte", name)
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") {
		return "", fmt.Errorf("archive entry %q must not be absolute", name)
	}
	clean := filepath.Clean(name)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("archive entry %q contains path traversal", name)
	}
	return clean, nil
}

func chownRecursive(root string, uid, gid int) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return os.Lchown(p, uid, gid)
		}
		return os.Chown(p, uid, gid)
	})
}

func parseEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	res := make(map[string]string)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		res[strings.TrimSpace(k)] = v
	}
	return res, scanner.Err()
}

func readOSRelease(path string) (id, versionID, prettyName string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "linux", "", "Linux"
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		k, v, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch strings.TrimSpace(k) {
		case "ID":
			id = v
		case "VERSION_ID":
			versionID = v
		case "PRETTY_NAME":
			prettyName = v
		}
	}
	return id, versionID, prettyName
}

func readKernelVersion() string {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err == nil {
		buf := make([]byte, 0, len(uts.Release))
		for _, c := range uts.Release {
			if c == 0 {
				break
			}
			buf = append(buf, byte(c))
		}
		if len(buf) > 0 {
			return string(buf)
		}
	}
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		return strings.TrimSpace(string(raw))
	}
	return "unknown"
}

func readMemTotalBytes(path string) int64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
					return kb * 1024
				}
			}
		}
	}
	return 0
}

func readDiskStats(path string) (total, free int64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0
	}
	blockSize := int64(st.Bsize)
	return int64(st.Blocks) * blockSize, int64(st.Bavail) * blockSize
}

func readMonotonicUsec() (int64, error) {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, errors.New("empty /proc/uptime")
	}
	sec, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, err
	}
	return int64(sec * 1_000_000), nil
}

func detectInstalledRuntimes() []*agentv1.InstalledRuntimeInfo {
	candidates := []struct {
		providerID string
		binary     string
	}{
		{"nodejs", "node"},
		{"python", "python3"},
		{"php", "php"},
		{"go", "go"},
		{"ruby", "ruby"},
		{"java", "java"},
		{"dotnet", "dotnet"},
	}
	var out []*agentv1.InstalledRuntimeInfo
	for _, c := range candidates {
		if binPath, err := osexec.LookPath(c.binary); err == nil {
			out = append(out, &agentv1.InstalledRuntimeInfo{
				ProviderId: c.providerID,
				BinaryPath: binPath,
			})
		}
	}
	return out
}
