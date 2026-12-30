package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	osexec "os/exec"
	"os/user"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/access"
	"github.com/hosting-panel/hosting-panel/internal/agent/cgroups"
	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
	"github.com/hosting-panel/hosting-panel/internal/agent/files"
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

	// Optional injectable runners for testing without mutating host daemons.
	OpsRunner    ops.CommandRunner
	AccessRunner access.CommandRunner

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
	if strings.TrimSpace(out.UnixSocket) == "" && strings.TrimSpace(out.MTLSAddr) == "" {
		out.UnixSocket = defaultUnixSocket
	}
	return out
}

// BuildServerConfig converts AgentRuntimeConfig into the gRPC transport ServerConfig.
func BuildServerConfig(cfg AgentRuntimeConfig) server.ServerConfig {
	c := cfg.withDefaults()
	return server.ServerConfig{
		UnixSocketPath:  c.UnixSocket,
		SocketMode:      c.SocketMode,
		TCPListenAddr:   c.MTLSAddr,
		TLSCertFile:     c.ServerCertFile,
		TLSKeyFile:      c.ServerKeyFile,
		TLSClientCAFile: c.CACertFile,
	}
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

	accAdapter := newAccessAdapter(c, sshMgr, ftpMgr, ptyMgr, flockMgr)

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
		},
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

// --- 2. ExecRunner Adapter ---

type execAdapter struct {
	cfg    AgentRuntimeConfig
	runner *agentexec.OSRunner
}

func (a *execAdapter) RunBuild(ctx context.Context, req *agentv1.RunBuildRequest, emit func(*agentv1.BuildLogChunk) error) error {
	appRoot := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	if err := ensureContained(appRoot, req.GetReleaseDir()); err != nil {
		return status.Errorf(codes.InvalidArgument, "release_dir escapes app root: %v", err)
	}

	workDir := req.GetReleaseDir()
	if req.GetWorkingDir() != "" {
		workDir = filepath.Join(req.GetReleaseDir(), req.GetWorkingDir())
		if err := ensureContained(req.GetReleaseDir(), workDir); err != nil {
			return status.Errorf(codes.InvalidArgument, "working_dir escapes release_dir: %v", err)
		}
	}

	envMap := make(map[string]string, len(req.GetEnv()))
	if req.GetEnvFilePath() != "" {
		expectedEnvFile := filepath.Join(a.cfg.SecretsDir, req.GetAppId()+".env")
		if !sameCleanPath(req.GetEnvFilePath(), expectedEnvFile) {
			return status.Errorf(codes.InvalidArgument, "env_file_path %q does not match app secrets file", req.GetEnvFilePath())
		}
		loaded, err := parseEnvFile(expectedEnvFile)
		if err != nil {
			return mapPrimitiveErr(err)
		}
		for k, v := range loaded {
			envMap[k] = v
		}
	}
	for k, v := range req.GetEnv() {
		envMap[k] = v
	}

	envKeys := make([]string, 0, len(envMap))
	for k := range envMap {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	envSlice := make([]string, 0, len(envKeys))
	for _, k := range envKeys {
		envSlice = append(envSlice, k+"="+envMap[k])
	}

	var buildCgroup *agentexec.BuildCgroupSpec
	if limits := req.GetLimits(); limits != nil && os.Geteuid() == 0 && !a.cfg.DryRunOS {
		if _, err := osexec.LookPath("systemd-run"); err == nil {
			memHigh := ""
			if limits.GetMemoryHighMb() > 0 {
				memHigh = fmt.Sprintf("%dM", limits.GetMemoryHighMb())
			}
			buildCgroup = &agentexec.BuildCgroupSpec{
				UnitName:   fmt.Sprintf("hp-build-%s-%s.scope", req.GetAppId(), req.GetReleaseId()),
				MemoryMax:  fmt.Sprintf("%dM", limits.GetMemoryMaxMb()),
				MemoryHigh: memHigh,
				CPUQuota:   fmt.Sprintf("%d%%", limits.GetCpuQuotaPercent()),
				TasksMax:   int(limits.GetTasksMax()),
			}
		}
	}

	argv := req.GetCommand()
	spec := agentexec.CmdSpec{
		Binary:      argv[0],
		Args:        argv[1:],
		Dir:         workDir,
		Env:         envSlice,
		Timeout:     time.Duration(req.GetTimeoutSeconds()) * time.Second,
		BuildCgroup: buildCgroup,
	}

	if err := agentexec.ValidateCmdSpec(spec); err != nil {
		return mapPrimitiveErr(err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu      sync.Mutex
		emitErr error
	)
	sink := agentexec.LogSinkFunc(func(stream string, data []byte) {
		mu.Lock()
		defer mu.Unlock()
		if emitErr != nil {
			return
		}
		if err := emit(&agentv1.BuildLogChunk{
			Stream:          stream,
			Data:            data,
			TimestampUnixMs: time.Now().UnixMilli(),
		}); err != nil {
			emitErr = err
			cancel()
		}
	})

	runErr := a.runner.Run(runCtx, spec, sink)
	mu.Lock()
	streamErr := emitErr
	mu.Unlock()
	if streamErr != nil {
		return streamErr
	}

	if runErr == nil {
		return emit(&agentv1.BuildLogChunk{
			Done:            true,
			ExitCode:        0,
			TimestampUnixMs: time.Now().UnixMilli(),
		})
	}

	var exitErr *agentexec.ExitError
	if errors.As(runErr, &exitErr) {
		return emit(&agentv1.BuildLogChunk{
			Done:            true,
			ExitCode:        int32(exitErr.ExitCode),
			ErrorMessage:    exitErr.Error(),
			TimestampUnixMs: time.Now().UnixMilli(),
		})
	}

	return mapPrimitiveErr(runErr)
}

// --- 3. SystemdBackend Adapter ---

type systemdAdapter struct {
	cfg     AgentRuntimeConfig
	backend *systemd.SystemdNativeBackend
	runner  agentexec.Runner
}

func (a *systemdAdapter) ApplyServiceUnit(ctx context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error) {
	appRoot := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	if err := ensureContained(appRoot, req.GetWorkingDir()); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "working_dir escapes app root: %v", err)
	}

	expectedEnvFile := filepath.Join(a.cfg.SecretsDir, req.GetAppId()+".env")
	envFile := req.GetEnvironmentFile()
	if envFile == "" {
		envFile = expectedEnvFile
	} else if !sameCleanPath(envFile, expectedEnvFile) {
		return nil, status.Errorf(codes.InvalidArgument, "environment_file %q does not match app secrets file", envFile)
	}

	limits := req.GetLimits()
	memHighMB := limits.GetMemoryHighMb()
	if memHighMB <= 0 {
		memHighMB = limits.GetMemoryMaxMb()
	}

	var rwPaths []string
	if h := req.GetHardening(); h != nil {
		for _, p := range h.GetReadWritePaths() {
			if err := ensureContained(appRoot, p); err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "read_write_path %q escapes app root: %v", p, err)
			}
		}
		rwPaths = h.GetReadWritePaths()
	}

	restartSec := ""
	if req.GetRestartSec() > 0 {
		restartSec = fmt.Sprintf("%ds", req.GetRestartSec())
	}

	spec := systemd.UnitSpec{
		UnitName:              req.GetUnitName(),
		Description:           req.GetDescription(),
		User:                  req.GetUsername(),
		Group:                 req.GetGroupName(),
		WorkingDirectory:      req.GetWorkingDir(),
		EnvironmentFile:       envFile,
		Port:                  int(req.GetPort()),
		ServiceType:           req.GetServiceType(),
		ExecStart:             req.GetExecStart(),
		ExecReload:            req.GetExecReload(),
		CPUQuota:              fmt.Sprintf("%d%%", limits.GetCpuQuotaPercent()),
		MemoryHigh:            fmt.Sprintf("%dM", memHighMB),
		MemoryMax:             fmt.Sprintf("%dM", limits.GetMemoryMaxMb()),
		TasksMax:              int(limits.GetTasksMax()),
		OOMPolicy:             limits.GetOomPolicy(),
		ReadWritePaths:        rwPaths,
		Restart:               req.GetRestartPolicy(),
		RestartSec:            restartSec,
		StartLimitIntervalSec: int(req.GetStartLimitIntervalSec()),
		StartLimitBurst:       int(req.GetStartLimitBurst()),
		TimeoutStopSec:        int(req.GetTimeoutStopSec()),
	}

	if err := a.backend.ApplyUnit(ctx, spec); err != nil {
		return nil, mapPrimitiveErr(err)
	}

	unitFile := req.GetUnitName()
	if !strings.HasSuffix(unitFile, ".service") {
		unitFile += ".service"
	}
	unitPath := filepath.Join(a.cfg.SystemdUnitsDir, unitFile)
	unitSHA, err := fileSHA256(unitPath)
	if err != nil {
		return nil, fmt.Errorf("hash systemd unit: %w", err)
	}

	activeState := "inactive"
	subState := "dead"
	if !a.cfg.DryRunOS {
		if req.GetEnableOnBoot() {
			if err := a.backend.Manage(ctx, unitFile, "enable"); err != nil {
				return nil, mapPrimitiveErr(err)
			}
		}
		if req.GetStartNow() {
			if err := a.backend.Manage(ctx, unitFile, "restart"); err != nil {
				return nil, mapPrimitiveErr(err)
			}
		}
		if props, err := querySystemdUnitProps(ctx, a.runner, unitFile); err == nil {
			if v := props["ActiveState"]; v != "" {
				activeState = v
			}
			if v := props["SubState"]; v != "" {
				subState = v
			}
		}
	}

	return &agentv1.ApplyServiceUnitResponse{
		UnitName:    unitFile,
		UnitPath:    unitPath,
		UnitSha256:  unitSHA,
		ActiveState: activeState,
		SubState:    subState,
	}, nil
}

func (a *systemdAdapter) ManageProcess(ctx context.Context, req *agentv1.ManageProcessRequest) (*agentv1.ManageProcessResponse, error) {
	unitName := req.GetUnitName()

	var verb string
	switch req.GetAction() {
	case agentv1.ProcessAction_PROCESS_ACTION_START:
		verb = "start"
	case agentv1.ProcessAction_PROCESS_ACTION_STOP:
		verb = "stop"
	case agentv1.ProcessAction_PROCESS_ACTION_RESTART:
		verb = "restart"
	case agentv1.ProcessAction_PROCESS_ACTION_RELOAD:
		verb = "reload"
	case agentv1.ProcessAction_PROCESS_ACTION_ENABLE:
		verb = "enable"
	case agentv1.ProcessAction_PROCESS_ACTION_DISABLE:
		verb = "disable"
	case agentv1.ProcessAction_PROCESS_ACTION_STATUS:
		verb = ""
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported process action %v", req.GetAction())
	}

	if a.cfg.DryRunOS {
		unitFile := unitName
		if !strings.HasSuffix(unitFile, ".service") {
			unitFile += ".service"
		}
		if _, err := os.Stat(filepath.Join(a.cfg.SystemdUnitsDir, unitFile)); err != nil {
			return nil, mapPrimitiveErr(err)
		}
		st := agentv1.ProcessStatus_PROCESS_STATUS_INACTIVE
		activeState := "inactive"
		subState := "dead"
		if verb == "start" || verb == "restart" || verb == "reload" {
			st = agentv1.ProcessStatus_PROCESS_STATUS_ACTIVE
			activeState = "active"
			subState = "running"
		}
		return &agentv1.ManageProcessResponse{
			UnitName:    unitName,
			Status:      st,
			ActiveState: activeState,
			SubState:    subState,
		}, nil
	}

	if verb != "" {
		if err := a.backend.Manage(ctx, unitName, verb); err != nil {
			return nil, mapPrimitiveErr(err)
		}
	}

	props, err := querySystemdUnitProps(ctx, a.runner, unitName)
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}

	activeState := props["ActiveState"]
	subState := props["SubState"]
	mainPID, _ := strconv.Atoi(props["MainPID"])
	restarts, _ := strconv.Atoi(props["NRestarts"])
	startBurst, _ := strconv.Atoi(props["StartLimitBurst"])
	lastExit, _ := strconv.Atoi(props["ExecMainStatus"])

	var uptimeSec int64
	if tsUSec, perr := strconv.ParseInt(props["ActiveEnterTimestampMonotonic"], 10, 64); perr == nil && tsUSec > 0 && activeState == "active" {
		if monoNow, err := readMonotonicUsec(); err == nil && monoNow >= tsUSec {
			uptimeSec = (monoNow - tsUSec) / 1_000_000
		}
	}

	classified := a.backend.ClassifyState(activeState, subState, int32(restarts), int32(startBurst))
	return &agentv1.ManageProcessResponse{
		UnitName:      unitName,
		Status:        mapProcessStatus(classified),
		ActiveState:   activeState,
		SubState:      subState,
		MainPid:       int32(mainPID),
		RestartCount:  int32(restarts),
		UptimeSeconds: uptimeSec,
		LastExitCode:  int32(lastExit),
	}, nil
}

func mapProcessStatus(s systemd.ProcessStatus) agentv1.ProcessStatus {
	switch s {
	case systemd.StatusActive:
		return agentv1.ProcessStatus_PROCESS_STATUS_ACTIVE
	case systemd.StatusInactive:
		return agentv1.ProcessStatus_PROCESS_STATUS_INACTIVE
	case systemd.StatusActivating:
		return agentv1.ProcessStatus_PROCESS_STATUS_ACTIVATING
	case systemd.StatusDeactivating:
		return agentv1.ProcessStatus_PROCESS_STATUS_DEACTIVATING
	case systemd.StatusFailed:
		return agentv1.ProcessStatus_PROCESS_STATUS_FAILED
	case systemd.StatusCrashLoopBackoff:
		return agentv1.ProcessStatus_PROCESS_STATUS_CRASH_LOOP_BACKOFF
	default:
		return agentv1.ProcessStatus_PROCESS_STATUS_UNSPECIFIED
	}
}

func querySystemdUnitProps(ctx context.Context, runner agentexec.Runner, unitName string) (map[string]string, error) {
	if runner == nil {
		return nil, errors.New("systemd runner not configured")
	}
	var out bytes.Buffer
	err := runner.Run(ctx, agentexec.CmdSpec{
		Binary: "systemctl",
		Args: []string{
			"show",
			"--no-pager",
			"--property=ActiveState,SubState,MainPID,NRestarts,StartLimitBurst,ExecMainStatus,ActiveEnterTimestampMonotonic",
			unitName,
		},
	}, agentexec.LogSinkFunc(func(stream string, data []byte) {
		if stream == "stdout" {
			out.Write(data)
		}
	}))
	if err != nil {
		return nil, err
	}
	props := make(map[string]string)
	scanner := bufio.NewScanner(&out)
	for scanner.Scan() {
		k, v, ok := strings.Cut(scanner.Text(), "=")
		if ok {
			props[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return props, nil
}

// --- 4. NginxManager Adapter ---

type nginxAdapter struct {
	cfg   AgentRuntimeConfig
	mgr   *nginx.Manager
	flock *linux.FlockManager
}

func (a *nginxAdapter) StageAndValidateNginx(ctx context.Context, req *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "nginx")
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	spec := nginx.SiteSpec{
		AppID:            req.GetAppId(),
		ServerNames:      req.GetServerNames(),
		StaticRoot:       req.GetStaticRoot(),
		SPAFallback:      req.GetSpaFallback(),
		TLSEnabled:       req.GetTlsEnabled(),
		TLSCertPath:      req.GetTlsCertPath(),
		TLSKeyPath:       req.GetTlsKeyPath(),
		ForceHTTPS:       req.GetForceHttps(),
		HSTSEnabled:      req.GetHstsEnabled(),
		WebSocketEnabled: req.GetWebsocketEnabled(),
		ProxyReadTimeout: int(req.GetProxyReadTimeoutSec()),
		ClientMaxBodyMB:  int(req.GetClientMaxBodySizeMb()),
		ExtraHeaders:     req.GetExtraHeaders(),
		StaticLocations:  req.GetStaticLocations(),
	}

	up := req.GetUpstream()
	switch up.GetKind() {
	case agentv1.UpstreamKind_UPSTREAM_KIND_HTTP:
		spec.UpstreamKind = nginx.UpstreamHTTP
		host := up.GetHost()
		if host == "" {
			host = "127.0.0.1"
		}
		spec.UpstreamHost = host
		spec.UpstreamPort = int(up.GetPort())
	case agentv1.UpstreamKind_UPSTREAM_KIND_FASTCGI:
		spec.UpstreamKind = nginx.UpstreamFastCGI
		spec.UpstreamSocketPath = up.GetUnixSocketPath()
	case agentv1.UpstreamKind_UPSTREAM_KIND_STATIC:
		spec.UpstreamKind = nginx.UpstreamStatic
	case agentv1.UpstreamKind_UPSTREAM_KIND_UNIX_SOCKET:
		spec.UpstreamKind = nginx.UpstreamUnixSocket
		spec.UpstreamSocketPath = up.GetUnixSocketPath()
	case agentv1.UpstreamKind_UPSTREAM_KIND_PROXY_POOL:
		addrs := up.GetPoolAddresses()
		if len(addrs) != 1 {
			return nil, status.Errorf(codes.Unimplemented, "multi-target PROXY_POOL upstreams are not supported yet")
		}
		h, pStr, err := net.SplitHostPort(addrs[0])
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid pool address %q: %v", addrs[0], err)
		}
		portNum, err := strconv.Atoi(pStr)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid pool port %q", pStr)
		}
		spec.UpstreamKind = nginx.UpstreamHTTP
		spec.UpstreamHost = h
		spec.UpstreamPort = portNum
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported upstream kind %v", up.GetKind())
	}

	logsDir := filepath.Join(a.cfg.AppsRoot, req.GetAppId(), "logs")
	if fi, statErr := os.Stat(logsDir); statErr == nil && fi.IsDir() {
		spec.AccessLogPath = filepath.Join(logsDir, "nginx-access.log")
		spec.ErrorLogPath = filepath.Join(logsDir, "nginx-error.log")
	}

	rendered, err := a.mgr.RenderSite(spec)
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}

	stagedPath, err := a.mgr.StageAndValidate(ctx, req.GetAppId(), rendered)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "nginx staging/validation failed: %v", err)
	}

	sum, err := fileSHA256(stagedPath)
	if err != nil {
		return nil, fmt.Errorf("hash staged nginx config: %w", err)
	}

	validationOut := "syntax is ok"
	if a.cfg.DryRunOS {
		validationOut = "dry-run: nginx -t skipped"
	}

	return &agentv1.StageAndValidateNginxResponse{
		StagedPath:       stagedPath,
		ConfigSha256:     sum,
		Valid:            true,
		ValidationOutput: validationOut,
	}, nil
}

func (a *nginxAdapter) RemoveNginxSite(ctx context.Context, req *agentv1.RemoveNginxSiteRequest) (*agentv1.RemoveNginxSiteResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "nginx")
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	configPath, removed, err := a.mgr.RemoveAndReload(ctx, req.GetAppId())
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "nginx site removal failed: %v", err)
	}
	return &agentv1.RemoveNginxSiteResponse{
		Removed:    removed,
		ConfigPath: configPath,
	}, nil
}

// --- 5. CgroupReader Adapter ---

type cgroupAdapter struct {
	cfg    AgentRuntimeConfig
	reader *cgroups.Reader
	quota  *linux.SoftQuotaEnforcer
	runner agentexec.Runner
}

func (a *cgroupAdapter) GetMetrics(ctx context.Context, req *agentv1.GetMetricsRequest) (*agentv1.GetMetricsResponse, error) {
	cgPath := req.GetCgroupPath()
	if cgPath != "" {
		if err := ensureContained(a.cfg.CgroupRoot, cgPath); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "cgroup_path escapes cgroup root: %v", err)
		}
	} else {
		unit := req.GetUnitName()
		if !strings.HasSuffix(unit, ".service") {
			unit += ".service"
		}
		cgPath = filepath.Join(a.cfg.CgroupRoot, "system.slice", unit)
	}

	stats, err := a.reader.ReadStats(cgPath)
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}

	var diskBytes uint64
	appDir := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	if fi, statErr := os.Stat(appDir); statErr == nil && fi.IsDir() {
		if used, merr := a.quota.MeasureUsage(ctx, appDir); merr == nil && used > 0 {
			diskBytes = uint64(used)
		}
	}

	var activeState, subState string
	var restartCount int32
	if req.GetUnitName() != "" && !a.cfg.DryRunOS && a.runner != nil {
		if props, perr := querySystemdUnitProps(ctx, a.runner, req.GetUnitName()); perr == nil {
			activeState = props["ActiveState"]
			subState = props["SubState"]
			if n, nerr := strconv.Atoi(props["NRestarts"]); nerr == nil {
				restartCount = int32(n)
			}
		}
	}

	return &agentv1.GetMetricsResponse{
		CpuUsageUsec:       stats.CPUUsageUsec,
		CpuUserUsec:        stats.CPUUserUsec,
		CpuSystemUsec:      stats.CPUSystemUsec,
		MemoryCurrentBytes: stats.MemoryCurrentBytes,
		MemoryMaxBytes:     stats.MemoryMaxBytes,
		OomKillCount:       stats.OOMKillCount,
		PidsCurrent:        stats.PidsCurrent,
		DiskUsageBytes:     diskBytes,
		ActiveState:        activeState,
		SubState:           subState,
		RestartCount:       restartCount,
		CollectedAtUnixMs:  time.Now().UnixMilli(),
	}, nil
}

// --- 6. DriftDetector Adapter ---

type driftAdapter struct {
	detector *reconcile.DriftDetector
}

func (a *driftAdapter) CheckDrift(ctx context.Context, req *agentv1.CheckDriftRequest) (*agentv1.CheckDriftResponse, error) {
	desired := make([]reconcile.ManagedAsset, 0, len(req.GetAssets()))
	for _, asset := range req.GetAssets() {
		desired = append(desired, reconcile.ManagedAsset{
			AssetType:           asset.GetAssetType(),
			Path:                asset.GetPath(),
			ExpectedSHA256:      asset.GetExpectedSha256(),
			ExpectedMode:        os.FileMode(asset.GetExpectedMode()),
			ExpectedUnitName:    asset.GetExpectedUnitName(),
			ExpectedActiveState: asset.GetExpectedActiveState(),
		})
	}

	findings, err := a.detector.Check(ctx, desired)
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}

	items := make([]*agentv1.DriftItem, 0, len(findings))
	for _, f := range findings {
		items = append(items, &agentv1.DriftItem{
			AssetType:     f.AssetType,
			Path:          f.Path,
			DriftKind:     mapDriftKind(f.Kind),
			ExpectedValue: f.ExpectedValue,
			ActualValue:   f.ActualValue,
			Detail:        f.Detail,
		})
	}

	return &agentv1.CheckDriftResponse{
		Drifted:         len(items) > 0,
		Items:           items,
		CheckedAtUnixMs: time.Now().UnixMilli(),
	}, nil
}

func mapDriftKind(k reconcile.DriftKind) agentv1.DriftKind {
	switch k {
	case reconcile.DriftChecksumMismatch:
		return agentv1.DriftKind_DRIFT_KIND_CHECKSUM_MISMATCH
	case reconcile.DriftPermissionDrift:
		return agentv1.DriftKind_DRIFT_KIND_PERMISSION_DRIFT
	case reconcile.DriftMissing:
		return agentv1.DriftKind_DRIFT_KIND_MISSING_FILE
	case reconcile.DriftUnitStateDrift:
		return agentv1.DriftKind_DRIFT_KIND_UNIT_STATE_DRIFT
	default:
		return agentv1.DriftKind_DRIFT_KIND_UNSPECIFIED
	}
}

type dryRunUnitQuerier struct {
	unitsDir string
}

func (q dryRunUnitQuerier) GetActiveState(_ context.Context, unitName string) (string, error) {
	unitFile := unitName
	if !strings.HasSuffix(unitFile, ".service") {
		unitFile += ".service"
	}
	if _, err := os.Stat(filepath.Join(q.unitsDir, unitFile)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "not-found", nil
		}
		return "unknown", err
	}
	return "inactive", nil
}

// --- 7. HealthProber ---

type healthProber struct {
	runner *agentexec.OSRunner
	client *http.Client
}

func (p *healthProber) RunHealthProbe(ctx context.Context, req *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error) {
	timeout := 5 * time.Second
	if req.GetTimeoutMs() > 0 {
		timeout = time.Duration(req.GetTimeoutMs()) * time.Millisecond
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	switch req.GetProbeType() {
	case agentv1.ProbeType_PROBE_TYPE_HTTP:
		return p.runHTTPProbe(probeCtx, req, start)
	case agentv1.ProbeType_PROBE_TYPE_TCP:
		return p.runTCPProbe(probeCtx, req, start)
	case agentv1.ProbeType_PROBE_TYPE_COMMAND:
		return p.runCommandProbe(probeCtx, req, timeout, start)
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported probe_type %v", req.GetProbeType())
	}
}

func (p *healthProber) runHTTPProbe(ctx context.Context, req *agentv1.RunHealthProbeRequest, start time.Time) (*agentv1.RunHealthProbeResponse, error) {
	targetURL := req.GetUrl()
	if targetURL == "" {
		host := req.GetHost()
		if host == "" {
			host = "127.0.0.1"
		}
		path := req.GetPath()
		if path == "" {
			path = "/"
		}
		targetURL = fmt.Sprintf("http://%s:%d%s", host, req.GetPort(), path)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "build probe request: %v", err)
	}
	for k, v := range req.GetHeaders() {
		httpReq.Header.Set(k, v)
	}

	resp, err := p.client.Do(httpReq)
	latencyMs := time.Since(start).Milliseconds()
	nowMs := time.Now().UnixMilli()
	if err != nil {
		return &agentv1.RunHealthProbeResponse{
			Healthy:         false,
			LatencyMs:       latencyMs,
			Message:         err.Error(),
			CheckedAtUnixMs: nowMs,
		}, nil
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxProbeBodyBytes))
	expectedCode := int(req.GetExpectedStatusCode())
	statusOK := resp.StatusCode >= 200 && resp.StatusCode < 400
	if expectedCode > 0 {
		statusOK = resp.StatusCode == expectedCode
	}
	bodyOK := true
	if sub := req.GetExpectedBodySubstring(); sub != "" {
		bodyOK = strings.Contains(string(body), sub)
	}

	healthy := statusOK && bodyOK
	msg := "ok"
	if !statusOK {
		msg = fmt.Sprintf("unexpected status code %d", resp.StatusCode)
	} else if !bodyOK {
		msg = "response body did not contain expected substring"
	}

	return &agentv1.RunHealthProbeResponse{
		Healthy:         healthy,
		StatusCode:      int32(resp.StatusCode),
		LatencyMs:       latencyMs,
		Message:         msg,
		CheckedAtUnixMs: nowMs,
	}, nil
}

func (p *healthProber) runTCPProbe(ctx context.Context, req *agentv1.RunHealthProbeRequest, start time.Time) (*agentv1.RunHealthProbeResponse, error) {
	host := req.GetHost()
	if host == "" {
		host = "127.0.0.1"
	}
	addr := net.JoinHostPort(host, strconv.Itoa(int(req.GetPort())))
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	latencyMs := time.Since(start).Milliseconds()
	nowMs := time.Now().UnixMilli()
	if err != nil {
		return &agentv1.RunHealthProbeResponse{
			Healthy:         false,
			LatencyMs:       latencyMs,
			Message:         err.Error(),
			CheckedAtUnixMs: nowMs,
		}, nil
	}
	_ = conn.Close()
	return &agentv1.RunHealthProbeResponse{
		Healthy:         true,
		LatencyMs:       latencyMs,
		Message:         "tcp connection succeeded",
		CheckedAtUnixMs: nowMs,
	}, nil
}

func (p *healthProber) runCommandProbe(ctx context.Context, req *agentv1.RunHealthProbeRequest, timeout time.Duration, start time.Time) (*agentv1.RunHealthProbeResponse, error) {
	argv := req.GetCommand()
	spec := agentexec.CmdSpec{
		Binary:  argv[0],
		Args:    argv[1:],
		Timeout: timeout,
	}
	if err := agentexec.ValidateCmdSpec(spec); err != nil {
		return nil, mapPrimitiveErr(err)
	}

	var out bytes.Buffer
	err := p.runner.Run(ctx, spec, agentexec.LogSinkFunc(func(_ string, data []byte) {
		if out.Len() < 4096 {
			out.Write(data)
		}
	}))
	latencyMs := time.Since(start).Milliseconds()
	nowMs := time.Now().UnixMilli()

	if err == nil {
		msg := strings.TrimSpace(out.String())
		if msg == "" {
			msg = "command succeeded"
		}
		return &agentv1.RunHealthProbeResponse{
			Healthy:         true,
			StatusCode:      0,
			LatencyMs:       latencyMs,
			Message:         msg,
			CheckedAtUnixMs: nowMs,
		}, nil
	}

	exitCode := int32(1)
	var exitErr *agentexec.ExitError
	if errors.As(err, &exitErr) {
		exitCode = int32(exitErr.ExitCode)
	}
	msg := strings.TrimSpace(out.String())
	if msg == "" {
		msg = err.Error()
	}
	return &agentv1.RunHealthProbeResponse{
		Healthy:         false,
		StatusCode:      exitCode,
		LatencyMs:       latencyMs,
		Message:         msg,
		CheckedAtUnixMs: nowMs,
	}, nil
}

// --- 8. LogStreamer ---

type logStreamer struct {
	cfg    AgentRuntimeConfig
	runner agentexec.Runner
}

func (s *logStreamer) StreamLogs(ctx context.Context, req *agentv1.StreamLogsRequest, emit func(*agentv1.LogChunk) error) error {
	tailLines := int(req.GetTailLines())
	if tailLines <= 0 {
		tailLines = 100
	}

	switch req.GetSource() {
	case agentv1.LogSource_LOG_SOURCE_JOURNALD:
		if !s.cfg.DryRunOS && s.runner != nil {
			return s.streamJournald(ctx, req, tailLines, emit)
		}
		logPath := filepath.Join(s.cfg.AppsRoot, req.GetAppId(), "logs", req.GetUnitName()+".log")
		return s.streamLogFile(ctx, req, logPath, tailLines, emit)

	case agentv1.LogSource_LOG_SOURCE_NGINX_ACCESS:
		logPath := filepath.Join(s.cfg.AppsRoot, req.GetAppId(), "logs", "nginx-access.log")
		return s.streamLogFile(ctx, req, logPath, tailLines, emit)

	case agentv1.LogSource_LOG_SOURCE_NGINX_ERROR:
		logPath := filepath.Join(s.cfg.AppsRoot, req.GetAppId(), "logs", "nginx-error.log")
		return s.streamLogFile(ctx, req, logPath, tailLines, emit)

	case agentv1.LogSource_LOG_SOURCE_BUILD:
		logPath := filepath.Join(s.cfg.AppsRoot, req.GetAppId(), "logs", "build.log")
		return s.streamLogFile(ctx, req, logPath, tailLines, emit)

	default:
		return status.Errorf(codes.InvalidArgument, "unsupported log source %v", req.GetSource())
	}
}

func (s *logStreamer) streamJournald(ctx context.Context, req *agentv1.StreamLogsRequest, tailLines int, emit func(*agentv1.LogChunk) error) error {
	args := []string{
		"--no-pager",
		"-u", req.GetUnitName(),
		"-n", strconv.Itoa(tailLines),
		"-o", "cat",
	}
	if req.GetSinceUnixMs() > 0 {
		args = append(args, "--since", fmt.Sprintf("@%d", req.GetSinceUnixMs()/1000))
	}
	if req.GetFollow() {
		args = append(args, "-f")
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu      sync.Mutex
		partial string
		emitErr error
	)
	sink := agentexec.LogSinkFunc(func(stream string, data []byte) {
		mu.Lock()
		defer mu.Unlock()
		if emitErr != nil {
			return
		}
		combined := partial + string(data)
		lines := strings.Split(combined, "\n")
		partial = lines[len(lines)-1]
		for _, line := range lines[:len(lines)-1] {
			if err := emit(&agentv1.LogChunk{
				TimestampUnixMs: time.Now().UnixMilli(),
				Source:          req.GetSource(),
				Stream:          stream,
				Line:            strings.TrimRight(line, "\r"),
				UnitName:        req.GetUnitName(),
			}); err != nil {
				emitErr = err
				cancel()
				return
			}
		}
	})

	err := s.runner.Run(runCtx, agentexec.CmdSpec{
		Binary: "journalctl",
		Args:   args,
	}, sink)

	mu.Lock()
	if emitErr == nil && partial != "" {
		emitErr = emit(&agentv1.LogChunk{
			TimestampUnixMs: time.Now().UnixMilli(),
			Source:          req.GetSource(),
			Stream:          "stdout",
			Line:            strings.TrimRight(partial, "\r"),
			UnitName:        req.GetUnitName(),
		})
	}
	streamErr := emitErr
	mu.Unlock()

	if streamErr != nil {
		return streamErr
	}
	if err != nil && errors.Is(ctx.Err(), context.Canceled) {
		return nil
	}
	return mapPrimitiveErr(err)
}

func (s *logStreamer) streamLogFile(ctx context.Context, req *agentv1.StreamLogsRequest, path string, tailLines int, emit func(*agentv1.LogChunk) error) error {
	logsRoot := filepath.Join(s.cfg.AppsRoot, req.GetAppId(), "logs")
	if err := ensureContained(logsRoot, path); err != nil {
		return status.Errorf(codes.InvalidArgument, "log path escape: %v", err)
	}

	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !req.GetFollow() {
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("open log file %s: %w", path, err)
		}
		// Wait for file to appear when follow=true.
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				f, err = os.Open(path)
				if err == nil {
					goto opened
				}
			}
		}
	}

opened:
	defer f.Close()

	// Collect last tailLines lines via ring buffer.
	ring := make([]string, 0, tailLines)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		if len(ring) < tailLines {
			ring = append(ring, scanner.Text())
		} else {
			copy(ring, ring[1:])
			ring[tailLines-1] = scanner.Text()
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan log file %s: %w", path, err)
	}

	for _, line := range ring {
		if err := emit(&agentv1.LogChunk{
			TimestampUnixMs: time.Now().UnixMilli(),
			Source:          req.GetSource(),
			Stream:          "stdout",
			Line:            line,
			UnitName:        req.GetUnitName(),
		}); err != nil {
			return err
		}
	}

	if !req.GetFollow() {
		return nil
	}

	reader := bufio.NewReader(f)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var pending string
	for {
		chunk, rerr := reader.ReadString('\n')
		if len(chunk) > 0 {
			pending += chunk
		}
		if rerr == nil {
			line := strings.TrimRight(pending, "\r\n")
			pending = ""
			if err := emit(&agentv1.LogChunk{
				TimestampUnixMs: time.Now().UnixMilli(),
				Source:          req.GetSource(),
				Stream:          "stdout",
				Line:            line,
				UnitName:        req.GetUnitName(),
			}); err != nil {
				return err
			}
			continue
		}
		if !errors.Is(rerr, io.EOF) {
			return rerr
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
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

type runtimeHostAdapter struct {
	cfg AgentRuntimeConfig
}

func (a *runtimeHostAdapter) RunHostRuntimeCommand(ctx context.Context, req *agentv1.RunHostRuntimeCommandRequest) (*agentv1.RunHostRuntimeCommandResponse, error) {
	argv := req.GetCommand()
	if len(argv) == 0 {
		return nil, status.Error(codes.InvalidArgument, "command is required")
	}

	if a.cfg.DryRunOS {
		return &agentv1.RunHostRuntimeCommandResponse{
			ExitCode: 0,
			Stdout:   "dry-run ok\n",
		}, nil
	}

	timeout := time.Duration(req.GetTimeoutSeconds()) * time.Second
	if timeout <= 0 {
		timeout = 300 * time.Second
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := osexec.CommandContext(execCtx, argv[0], argv[1:]...)
	if wd := strings.TrimSpace(req.GetWorkingDir()); wd != "" {
		cmd.Dir = wd
	}
	if len(req.GetEnv()) > 0 {
		env := append([]string{}, os.Environ()...)
		keys := make([]string, 0, len(req.GetEnv()))
		for k := range req.GetEnv() {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			env = append(env, k+"="+req.GetEnv()[k])
		}
		cmd.Env = env
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	exitCode := int32(0)
	if err != nil {
		var exitErr *osexec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = int32(exitErr.ExitCode())
		} else {
			return &agentv1.RunHostRuntimeCommandResponse{
				ExitCode: 127,
				Stdout:   stdout.String(),
				Stderr:   strings.TrimSpace(stderr.String() + "\n" + err.Error()),
			}, nil
		}
	}

	return &agentv1.RunHostRuntimeCommandResponse{
		ExitCode: exitCode,
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
	}, nil
}

// =============================================================================
// WAVE 2 ADAPTERS: FILE MANAGER, ACCESS & TERMINAL, OPS
// =============================================================================

// --- 9. FileManager Adapter ---

type fileAdapter struct {
	cfg   AgentRuntimeConfig
	mgr   *files.Manager
	flock *linux.FlockManager
}

func (a *fileAdapter) jail(appID string, uid, gid int32) files.Jail {
	resolvedUID := int(uid)
	resolvedGID := int(gid)
	if resolvedUID == 0 || resolvedGID == 0 {
		if fi, err := os.Stat(filepath.Join(a.cfg.AppsRoot, appID)); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid > 0 && st.Gid > 0 {
				resolvedUID = int(st.Uid)
				resolvedGID = int(st.Gid)
			}
		}
	}
	return files.Jail{
		AppID:   appID,
		BaseDir: a.cfg.AppsRoot,
		UID:     resolvedUID,
		GID:     resolvedGID,
	}
}

func cleanProtoRelPath(rel string) string {
	trimmed := strings.Trim(strings.ReplaceAll(rel, "\\", "/"), "/")
	if trimmed == "" || trimmed == "." {
		return ""
	}
	cleaned := path.Clean("/" + trimmed)
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "." {
		return ""
	}
	return cleaned
}

func fileEntryToProto(e files.FileEntry) *agentv1.FileEntry {
	return &agentv1.FileEntry{
		Name:          e.Name,
		RelPath:       e.RelPath,
		IsDir:         e.IsDir,
		IsSymlink:     e.IsSymlink,
		SizeBytes:     e.Size,
		ModeOctal:     e.ModeOctal,
		Mode:          uint32(e.Mode),
		Uid:           int32(e.UID),
		Gid:           int32(e.GID),
		ModTimeUnixMs: e.ModTime.UnixMilli(),
		MimeType:      e.MimeType,
		Writable:      e.Writable,
	}
}

func fileStatToProto(st *files.FileStat) *agentv1.FileEntry {
	if st == nil {
		return nil
	}
	out := fileEntryToProto(st.FileEntry)
	out.Sha256 = st.SHA256
	out.SymlinkTarget = st.LinkTarget
	return out
}

func (a *fileAdapter) ListDirectory(ctx context.Context, req *agentv1.ListDirectoryRequest) (*agentv1.ListDirectoryResponse, error) {
	entries, err := a.mgr.ListDirectory(ctx, a.jail(req.GetAppId(), 0, 0), req.GetRelPath(), req.GetShowHidden())
	if err != nil {
		return nil, err
	}
	pbEntries := make([]*agentv1.FileEntry, 0, len(entries))
	for _, e := range entries {
		pbEntries = append(pbEntries, fileEntryToProto(e))
	}
	return &agentv1.ListDirectoryResponse{
		RelPath: cleanProtoRelPath(req.GetRelPath()),
		Entries: pbEntries,
	}, nil
}

func (a *fileAdapter) StatEntry(ctx context.Context, req *agentv1.StatEntryRequest) (*agentv1.StatEntryResponse, error) {
	st, err := a.mgr.StatEntry(ctx, a.jail(req.GetAppId(), 0, 0), req.GetRelPath())
	if err != nil {
		return nil, err
	}
	return &agentv1.StatEntryResponse{
		Entry: fileStatToProto(st),
	}, nil
}

func (a *fileAdapter) ReadFile(ctx context.Context, req *agentv1.ReadFileRequest) (*agentv1.ReadFileResponse, error) {
	jail := a.jail(req.GetAppId(), 0, 0)
	offset := req.GetOffset()
	maxBytes := req.GetMaxBytes()

	if offset == 0 {
		res, err := a.mgr.ReadFile(ctx, jail, req.GetRelPath(), maxBytes)
		if err == nil {
			return &agentv1.ReadFileResponse{
				Content:        res.Content,
				TotalSizeBytes: res.Size,
				Truncated:      false,
				IsBinary:       res.IsBinary,
				MimeType:       res.MimeType,
				Sha256:         res.SHA256,
				ModTimeUnixMs:  res.ModTime.UnixMilli(),
			}, nil
		}
		if !errors.Is(err, files.ErrFileTooLarge) || maxBytes <= 0 {
			return nil, err
		}
	}

	// Ranged or bounded preview read via jail-hardened OpenReadStream.
	rc, st, err := a.mgr.OpenReadStream(ctx, jail, req.GetRelPath(), 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()

	totalSize := st.Size
	if offset >= totalSize {
		return &agentv1.ReadFileResponse{
			Content:        nil,
			TotalSizeBytes: totalSize,
			Truncated:      false,
			IsBinary:       false,
			MimeType:       st.MimeType,
			ModTimeUnixMs:  st.ModTime.UnixMilli(),
		}, nil
	}

	if offset > 0 {
		if _, err := io.CopyN(io.Discard, rc, offset); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
	}

	readLimit := files.DefaultMaxInlineBytes
	if maxBytes > 0 && maxBytes < readLimit {
		readLimit = maxBytes
	}
	content, err := io.ReadAll(io.LimitReader(rc, readLimit))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(content)
	isBin := files.IsBinaryContent(content)
	mimeType := st.MimeType
	if (mimeType == "" || mimeType == "application/octet-stream") && len(content) > 0 {
		sniff := content
		if len(sniff) > 512 {
			sniff = sniff[:512]
		}
		mimeType = http.DetectContentType(sniff)
	}
	return &agentv1.ReadFileResponse{
		Content:        content,
		TotalSizeBytes: totalSize,
		Truncated:      offset+int64(len(content)) < totalSize,
		IsBinary:       isBin,
		MimeType:       mimeType,
		Sha256:         hex.EncodeToString(sum[:]),
		ModTimeUnixMs:  st.ModTime.UnixMilli(),
	}, nil
}

func (a *fileAdapter) WriteFileAtomic(ctx context.Context, req *agentv1.WriteFileAtomicRequest) (*agentv1.WriteFileAtomicResponse, error) {
	jail := a.jail(req.GetAppId(), req.GetUid(), req.GetGid())

	if expected := strings.ToLower(strings.TrimSpace(req.GetExpectedSha256())); expected != "" {
		unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "app-"+req.GetAppId())
		if err != nil {
			return nil, mapPrimitiveErr(err)
		}
		defer func() { _ = unlock() }()

		st, err := a.mgr.StatEntry(ctx, jail, req.GetRelPath())
		if err != nil {
			if errors.Is(err, files.ErrNotFound) {
				return nil, status.Errorf(codes.FailedPrecondition, "file %q does not exist for expected_sha256 check", req.GetRelPath())
			}
			return nil, err
		}
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(st.SHA256)), []byte(expected)) != 1 {
			return nil, status.Errorf(codes.FailedPrecondition, "file %q modified concurrently: expected sha256 %s, got %s", req.GetRelPath(), expected, st.SHA256)
		}
	}

	res, err := a.mgr.WriteFileAtomic(ctx, jail, req.GetRelPath(), req.GetContent(), req.GetCreateBackup(), fs.FileMode(req.GetMode()))
	if err != nil {
		return nil, err
	}
	return &agentv1.WriteFileAtomicResponse{
		RelPath:       res.RelPath,
		SizeBytes:     res.Size,
		Sha256:        res.SHA256,
		BackupRelPath: res.BackupRelPath,
		ModTimeUnixMs: res.ModTime.UnixMilli(),
	}, nil
}

func (a *fileAdapter) CreateEntry(ctx context.Context, req *agentv1.CreateEntryRequest) (*agentv1.CreateEntryResponse, error) {
	st, err := a.mgr.CreateEntry(ctx, a.jail(req.GetAppId(), req.GetUid(), req.GetGid()), req.GetRelPath(), req.GetIsDir(), fs.FileMode(req.GetMode()))
	if err != nil {
		return nil, err
	}
	return &agentv1.CreateEntryResponse{
		Entry: fileStatToProto(st),
	}, nil
}

func (a *fileAdapter) MoveEntry(ctx context.Context, req *agentv1.MoveEntryRequest) (*agentv1.MoveEntryResponse, error) {
	jail := a.jail(req.GetAppId(), 0, 0)
	err := a.mgr.MoveEntry(ctx, jail, req.GetSrcRelPath(), req.GetDstRelPath())
	if err != nil && errors.Is(err, files.ErrAlreadyExists) && req.GetOverwrite() {
		unlock, lerr := a.flock.Lock(ctx, a.cfg.LockDir, "app-"+req.GetAppId())
		if lerr != nil {
			return nil, mapPrimitiveErr(lerr)
		}
		defer func() { _ = unlock() }()

		if _, derr := a.mgr.DeleteEntries(ctx, jail, []string{req.GetDstRelPath()}, true); derr != nil {
			return nil, derr
		}
		err = a.mgr.MoveEntry(ctx, jail, req.GetSrcRelPath(), req.GetDstRelPath())
	}
	if err != nil {
		return nil, err
	}
	st, err := a.mgr.StatEntry(ctx, jail, req.GetDstRelPath())
	if err != nil {
		return nil, err
	}
	return &agentv1.MoveEntryResponse{
		Entry: fileStatToProto(st),
	}, nil
}

func (a *fileAdapter) CopyEntry(ctx context.Context, req *agentv1.CopyEntryRequest) (*agentv1.CopyEntryResponse, error) {
	jail := a.jail(req.GetAppId(), req.GetUid(), req.GetGid())
	if err := a.mgr.CopyEntry(ctx, jail, req.GetSrcRelPath(), req.GetDstRelPath()); err != nil {
		return nil, err
	}
	st, err := a.mgr.StatEntry(ctx, jail, req.GetDstRelPath())
	if err != nil {
		return nil, err
	}

	var bytesCopied int64
	var filesCopied int32
	if !st.IsDir {
		bytesCopied = st.Size
		filesCopied = 1
	} else {
		bytesCopied, filesCopied = a.measureCopiedTree(ctx, jail, st.RelPath, 0)
	}

	return &agentv1.CopyEntryResponse{
		Entry:       fileStatToProto(st),
		BytesCopied: bytesCopied,
		FilesCopied: filesCopied,
	}, nil
}

func (a *fileAdapter) measureCopiedTree(ctx context.Context, jail files.Jail, relPath string, depth int) (int64, int32) {
	if depth > 64 {
		return 0, 0
	}
	entries, err := a.mgr.ListDirectory(ctx, jail, relPath, true)
	if err != nil {
		return 0, 0
	}
	var totalBytes int64
	var totalFiles int32
	for _, e := range entries {
		if e.IsSymlink {
			totalFiles++
			continue
		}
		if e.IsDir {
			b, c := a.measureCopiedTree(ctx, jail, e.RelPath, depth+1)
			totalBytes += b
			totalFiles += c
			continue
		}
		totalBytes += e.Size
		totalFiles++
	}
	return totalBytes, totalFiles
}

func (a *fileAdapter) DeleteEntries(ctx context.Context, req *agentv1.DeleteEntriesRequest) (*agentv1.DeleteEntriesResponse, error) {
	res, err := a.mgr.DeleteEntries(ctx, a.jail(req.GetAppId(), 0, 0), req.GetRelPaths(), req.GetPermanent())
	if err != nil {
		return nil, err
	}
	if req.GetPermanent() {
		return &agentv1.DeleteEntriesResponse{
			DeletedCount: int32(len(res.Deleted)),
		}, nil
	}
	ids := make([]string, 0, len(res.Trashed))
	for _, t := range res.Trashed {
		ids = append(ids, t.ID)
	}
	return &agentv1.DeleteEntriesResponse{
		DeletedCount: int32(len(res.Trashed)),
		TrashedIds:   ids,
	}, nil
}

func (a *fileAdapter) ChmodEntries(ctx context.Context, req *agentv1.ChmodEntriesRequest) (*agentv1.ChmodEntriesResponse, error) {
	res, err := a.mgr.ChmodEntries(ctx, a.jail(req.GetAppId(), 0, 0), req.GetRelPaths(), fs.FileMode(req.GetMode()), req.GetRecursive())
	if err != nil {
		return nil, err
	}
	return &agentv1.ChmodEntriesResponse{
		UpdatedCount: int32(res.UpdatedCount),
	}, nil
}

func (a *fileAdapter) CompressEntries(ctx context.Context, req *agentv1.CompressEntriesRequest) (*agentv1.CompressEntriesResponse, error) {
	var format files.ArchiveFormat
	switch req.GetFormat() {
	case agentv1.ArchiveFormat_ARCHIVE_FORMAT_ZIP:
		format = files.ArchiveFormatZip
	case agentv1.ArchiveFormat_ARCHIVE_FORMAT_TAR_GZ:
		format = files.ArchiveFormatTarGz
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported archive format %v", req.GetFormat())
	}

	res, err := a.mgr.CompressEntries(ctx, a.jail(req.GetAppId(), req.GetUid(), req.GetGid()), req.GetRelPaths(), req.GetDstArchiveRelPath(), format)
	if err != nil {
		return nil, err
	}
	return &agentv1.CompressEntriesResponse{
		ArchiveRelPath: res.RelPath,
		SizeBytes:      res.SizeBytes,
		Sha256:         res.SHA256,
		EntryCount:     int32(res.EntryCount),
	}, nil
}

func (a *fileAdapter) ExtractArchiveFile(ctx context.Context, req *agentv1.ExtractArchiveFileRequest) (*agentv1.ExtractArchiveFileResponse, error) {
	mgr := a.mgr
	if maxBytes := req.GetMaxTotalBytes(); maxBytes > 0 && maxBytes < files.DefaultMaxArchiveBytes {
		mgr = files.NewManager(files.Config{
			BaseDir:         a.cfg.AppsRoot,
			MaxArchiveBytes: maxBytes,
		})
	}
	res, err := mgr.ExtractArchive(ctx, a.jail(req.GetAppId(), req.GetUid(), req.GetGid()), req.GetArchiveRelPath(), req.GetDstDirRelPath())
	if err != nil {
		return nil, err
	}
	return &agentv1.ExtractArchiveFileResponse{
		DstDirRelPath:  res.DstDirRel,
		ExtractedCount: int32(res.ExtractedFiles + res.ExtractedDirs),
		TotalBytes:     res.TotalBytes,
	}, nil
}

func (a *fileAdapter) SearchFiles(ctx context.Context, req *agentv1.SearchFilesRequest) (*agentv1.SearchFilesResponse, error) {
	jail := a.jail(req.GetAppId(), 0, 0)
	maxResults := int(req.GetMaxResults())
	fetchLimit := maxResults
	if req.GetCaseSensitive() {
		fetchLimit = files.MaxSearchResultsCap
	}

	res, err := a.mgr.SearchFiles(ctx, jail, req.GetRelPath(), req.GetQuery(), req.GetSearchContent(), fetchLimit)
	if err != nil {
		return nil, err
	}

	query := req.GetQuery()
	effectiveMax := maxResults
	if effectiveMax <= 0 {
		effectiveMax = files.DefaultMaxSearchResults
	}

	statCache := make(map[string]*agentv1.FileEntry)
	matches := make([]*agentv1.FileSearchMatch, 0, len(res.Matches))
	truncated := res.Truncated

	for _, m := range res.Matches {
		if req.GetCaseSensitive() {
			if m.MatchType == "name" && !strings.Contains(m.Name, query) {
				continue
			}
			if m.MatchType == "content" && !strings.Contains(m.LineText, query) {
				continue
			}
		}
		if len(matches) >= effectiveMax {
			truncated = true
			break
		}

		pbEntry, ok := statCache[m.RelPath]
		if !ok {
			if st, serr := a.mgr.StatEntry(ctx, jail, m.RelPath); serr == nil {
				pbEntry = fileStatToProto(st)
			} else {
				pbEntry = &agentv1.FileEntry{
					Name:    m.Name,
					RelPath: m.RelPath,
					IsDir:   m.IsDir,
				}
			}
			statCache[m.RelPath] = pbEntry
		}

		matches = append(matches, &agentv1.FileSearchMatch{
			Entry:       pbEntry,
			LineNumber:  int32(m.LineNumber),
			LineSnippet: m.LineText,
		})
	}

	return &agentv1.SearchFilesResponse{
		Matches:   matches,
		Truncated: truncated,
	}, nil
}

// --- 10. AccessManager & TerminalManager Adapters ---

type persistedSSHAccount struct {
	AppID  string               `json:"app_id"`
	Config access.SSHUserConfig `json:"config"`
}

type persistedFTPAccount struct {
	AppID  string               `json:"app_id"`
	Config access.FTPUserConfig `json:"config"`
}

type accessRegistryState struct {
	SSH map[string]persistedSSHAccount `json:"ssh"`
	FTP map[string]persistedFTPAccount `json:"ftp"`
}

type accessAdapter struct {
	cfg    AgentRuntimeConfig
	sshMgr *access.SSHManager
	ftpMgr *access.ProFTPDManager
	ptyMgr *access.PTYManager
	flock  *linux.FlockManager

	mu     sync.Mutex
	loaded bool
	state  accessRegistryState
}

func newAccessAdapter(cfg AgentRuntimeConfig, sshMgr *access.SSHManager, ftpMgr *access.ProFTPDManager, ptyMgr *access.PTYManager, flock *linux.FlockManager) *accessAdapter {
	return &accessAdapter{
		cfg:    cfg,
		sshMgr: sshMgr,
		ftpMgr: ftpMgr,
		ptyMgr: ptyMgr,
		flock:  flock,
		state: accessRegistryState{
			SSH: make(map[string]persistedSSHAccount),
			FTP: make(map[string]persistedFTPAccount),
		},
	}
}

func (a *accessAdapter) stateFilePath() string {
	return filepath.Join(a.cfg.AccessStateDir, "accounts.json")
}

func (a *accessAdapter) loadStateLocked() {
	if a.loaded {
		return
	}
	a.loaded = true
	raw, err := os.ReadFile(a.stateFilePath())
	if err != nil {
		return
	}
	var st accessRegistryState
	if err := json.Unmarshal(raw, &st); err != nil {
		return
	}
	if st.SSH == nil {
		st.SSH = make(map[string]persistedSSHAccount)
	}
	if st.FTP == nil {
		st.FTP = make(map[string]persistedFTPAccount)
	}
	a.state = st
}

func (a *accessAdapter) saveStateLocked() error {
	if err := os.MkdirAll(a.cfg.AccessStateDir, 0o750); err != nil {
		return fmt.Errorf("create access state dir: %w", err)
	}
	data, err := json.MarshalIndent(a.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal access state: %w", err)
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(a.cfg.AccessStateDir, ".accounts-*.json.tmp")
	if err != nil {
		return fmt.Errorf("create temp access state: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, a.stateFilePath()); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (a *accessAdapter) sshUsersSliceLocked() []access.SSHUserConfig {
	out := make([]access.SSHUserConfig, 0, len(a.state.SSH))
	for _, rec := range a.state.SSH {
		out = append(out, rec.Config)
	}
	return out
}

func (a *accessAdapter) ftpUsersSliceLocked() []access.FTPUserConfig {
	out := make([]access.FTPUserConfig, 0, len(a.state.FTP))
	for _, rec := range a.state.FTP {
		out = append(out, rec.Config)
	}
	return out
}

func resolveFTPOwnership(req *agentv1.SyncAccessAccountRequest, appRoot string) (int, int) {
	uid := int(req.GetUid())
	gid := int(req.GetGid())
	if uid > 0 && gid > 0 {
		return uid, gid
	}
	if shortID := req.GetShortId(); shortID != "" {
		if u, err := user.Lookup("app_" + shortID); err == nil {
			if parsedUID, err1 := strconv.Atoi(u.Uid); err1 == nil && uid <= 0 {
				uid = parsedUID
			}
			if parsedGID, err2 := strconv.Atoi(u.Gid); err2 == nil && gid <= 0 {
				gid = parsedGID
			}
		}
	}
	if uid <= 0 || gid <= 0 {
		if fi, err := os.Stat(appRoot); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				if uid <= 0 && st.Uid > 0 {
					uid = int(st.Uid)
				}
				if gid <= 0 && st.Gid > 0 {
					gid = int(st.Gid)
				}
			}
		}
	}
	if uid <= 0 && os.Getuid() > 0 {
		uid = os.Getuid()
	}
	if gid <= 0 && os.Getgid() > 0 {
		gid = os.Getgid()
	}
	return uid, gid
}

func (a *accessAdapter) SyncAccessAccount(ctx context.Context, req *agentv1.SyncAccessAccountRequest) (*agentv1.SyncAccessAccountResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "access")
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	a.mu.Lock()
	defer a.mu.Unlock()
	a.loadStateLocked()

	appRoot := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	resolvedHome, err := access.ResolveWithinRoot(appRoot, req.GetHomeSubpath())
	if err != nil {
		return nil, err
	}

	username := req.GetUsername()
	proto := req.GetProtocol()
	wantsSSH := req.GetEnabled() && (proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS)
	wantsFTP := req.GetEnabled() && (proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS)

	_, prevHadSSH := a.state.SSH[username]
	_, prevHadFTP := a.state.FTP[username]
	prevSSHRec := a.state.SSH[username]
	prevFTPRec := a.state.FTP[username]

	// Fail closed if username is already owned by a different application.
	if prevHadSSH && prevSSHRec.AppID != "" && prevSSHRec.AppID != req.GetAppId() {
		return nil, status.Errorf(codes.AlreadyExists, "access username %q is already owned by another application", username)
	}
	if prevHadFTP && prevFTPRec.AppID != "" && prevFTPRec.AppID != req.GetAppId() {
		return nil, status.Errorf(codes.AlreadyExists, "access username %q is already owned by another application", username)
	}

	if wantsSSH {
		mode := access.AccessModeSFTP
		chrootDir := appRoot
		startSubdir := req.GetHomeSubpath()
		if startSubdir == "" {
			startSubdir = "/"
		}
		if proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH {
			mode = access.AccessModeSSH
			chrootDir = ""
			startSubdir = ""
		}
		a.state.SSH[username] = persistedSSHAccount{
			AppID: req.GetAppId(),
			Config: access.SSHUserConfig{
				Username:          username,
				Mode:              mode,
				ChrootDir:         chrootDir,
				StartSubdir:       startSubdir,
				KeyOnly:           !req.GetPasswordAuthEnabled(),
				AllowPasswordAuth: req.GetPasswordAuthEnabled(),
				AllowedCIDRs:      append([]string(nil), req.GetIpAllowlist()...),
			},
		}
	} else {
		delete(a.state.SSH, username)
	}

	if wantsFTP {
		uid, gid := resolveFTPOwnership(req, appRoot)
		appUser := ""
		if req.GetShortId() != "" {
			appUser = "app_" + req.GetShortId()
		}
		a.state.FTP[username] = persistedFTPAccount{
			AppID: req.GetAppId(),
			Config: access.FTPUserConfig{
				Username:     username,
				PasswordHash: req.GetPasswordHash(),
				AppUser:      appUser,
				UID:          uid,
				GID:          gid,
				AppRoot:      appRoot,
				Subdir:       req.GetHomeSubpath(),
				ReadOnly:     req.GetReadOnly(),
				AllowedCIDRs: append([]string(nil), req.GetIpAllowlist()...),
			},
		}
	} else {
		delete(a.state.FTP, username)
	}

	restoreState := func() {
		if prevHadSSH {
			a.state.SSH[username] = prevSSHRec
		} else {
			delete(a.state.SSH, username)
		}
		if prevHadFTP {
			a.state.FTP[username] = prevFTPRec
		} else {
			delete(a.state.FTP, username)
		}
	}

	sshChanged := wantsSSH || prevHadSSH
	ftpChanged := wantsFTP || prevHadFTP

	var sshReloaded, ftpReloaded bool
	if sshChanged {
		if wantsSSH && !a.cfg.DryRunOS && os.Geteuid() == 0 && a.sshMgr.Runner != nil {
			shell := "/usr/sbin/nologin"
			if proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH {
				shell = "/bin/bash"
			}
			sysSpec := access.SystemUserSpec{
				Username: username,
				UID:      int(req.GetUid()),
				GID:      int(req.GetGid()),
				HomeDir:  resolvedHome,
				Shell:    shell,
			}
			if _, lookupErr := user.Lookup(username); lookupErr != nil {
				if err := a.sshMgr.EnsureSystemUser(ctx, sysSpec); err != nil {
					restoreState()
					return nil, err
				}
			} else {
				if err := a.sshMgr.UpdateSystemUser(ctx, sysSpec); err != nil {
					restoreState()
					return nil, err
				}
			}
		}
		if err := a.sshMgr.Apply(ctx, a.sshUsersSliceLocked()); err != nil {
			restoreState()
			return nil, err
		}
		sshReloaded = a.sshMgr.Runner != nil
	}

	if ftpChanged {
		if err := a.ftpMgr.Apply(ctx, a.ftpUsersSliceLocked()); err != nil {
			restoreState()
			return nil, err
		}
		ftpReloaded = a.ftpMgr.Runner != nil
	}

	if err := a.saveStateLocked(); err != nil {
		return nil, err
	}

	h := sha256.New()
	if sshChanged {
		if b, rerr := os.ReadFile(a.sshMgr.ConfigPath); rerr == nil {
			h.Write(b)
		}
	}
	if ftpChanged {
		if b, rerr := os.ReadFile(a.ftpMgr.ConfigPath); rerr == nil {
			h.Write(b)
		}
		if b, rerr := os.ReadFile(a.ftpMgr.AuthUserFilePath); rerr == nil {
			h.Write(b)
		}
	}

	return &agentv1.SyncAccessAccountResponse{
		Username:        username,
		ResolvedHomeDir: resolvedHome,
		SshReloaded:     sshReloaded,
		FtpReloaded:     ftpReloaded,
		ConfigSha256:    hex.EncodeToString(h.Sum(nil)),
	}, nil
}

func (a *accessAdapter) DeleteAccessAccount(ctx context.Context, req *agentv1.DeleteAccessAccountRequest) (*agentv1.DeleteAccessAccountResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "access")
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	a.mu.Lock()
	defer a.mu.Unlock()
	a.loadStateLocked()

	username := req.GetUsername()
	proto := req.GetProtocol()
	delSSH := proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_UNSPECIFIED ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS
	delFTP := proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_UNSPECIFIED ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS ||
		proto == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS

	// Verify ownership fail-closed before deleting either SSH or FTP entries.
	if delSSH {
		if rec, ok := a.state.SSH[username]; ok && rec.AppID != "" && rec.AppID != req.GetAppId() {
			return nil, status.Errorf(codes.PermissionDenied, "access account %q belongs to another application", username)
		}
	}
	if delFTP {
		if rec, ok := a.state.FTP[username]; ok && rec.AppID != "" && rec.AppID != req.GetAppId() {
			return nil, status.Errorf(codes.PermissionDenied, "access account %q belongs to another application", username)
		}
	}

	var removedSSH, removedFTP bool
	if delSSH {
		if _, ok := a.state.SSH[username]; ok {
			delete(a.state.SSH, username)
			removedSSH = true
		}
	}
	if delFTP {
		if _, ok := a.state.FTP[username]; ok {
			delete(a.state.FTP, username)
			removedFTP = true
		}
	}

	var sshReloaded, ftpReloaded bool
	if removedSSH {
		if err := a.sshMgr.Apply(ctx, a.sshUsersSliceLocked()); err != nil {
			return nil, err
		}
		sshReloaded = a.sshMgr.Runner != nil
	}
	if removedFTP {
		if err := a.ftpMgr.Apply(ctx, a.ftpUsersSliceLocked()); err != nil {
			return nil, err
		}
		ftpReloaded = a.ftpMgr.Runner != nil
	}
	if removedSSH || removedFTP {
		if err := a.saveStateLocked(); err != nil {
			return nil, err
		}
	}

	return &agentv1.DeleteAccessAccountResponse{
		Deleted:     removedSSH || removedFTP,
		SshReloaded: sshReloaded,
		FtpReloaded: ftpReloaded,
	}, nil
}

func (a *accessAdapter) SyncSSHKeys(ctx context.Context, req *agentv1.SyncSSHKeysRequest) (*agentv1.SyncSSHKeysResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "app-"+req.GetAppId())
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	appRoot := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	homeDir := req.GetHomeDir()
	if homeDir == "" {
		homeDir = appRoot
	}
	if err := ensureContained(appRoot, homeDir); err != nil {
		return nil, status.Errorf(codes.PermissionDenied, "home_dir escapes app root: %v", err)
	}

	rawKeys := make([]string, 0, len(req.GetKeys()))
	for _, k := range req.GetKeys() {
		rawKeys = append(rawKeys, k.GetPublicKey())
	}

	parsed, err := a.sshMgr.SyncAuthorizedKeys(homeDir, int(req.GetUid()), int(req.GetGid()), rawKeys)
	if err != nil {
		return nil, err
	}

	authKeysPath := filepath.Join(filepath.Clean(homeDir), ".ssh", "authorized_keys")
	sum, err := fileSHA256(authKeysPath)
	if err != nil {
		return nil, fmt.Errorf("hash authorized_keys: %w", err)
	}

	return &agentv1.SyncSSHKeysResponse{
		AuthorizedKeysPath: authKeysPath,
		KeyCount:           int32(len(parsed)),
		Sha256:             sum,
	}, nil
}

func (a *accessAdapter) ListActiveAccessSessions(ctx context.Context, req *agentv1.ListActiveAccessSessionsRequest) (*agentv1.ListActiveAccessSessionsResponse, error) {
	filterAppID := req.GetAppId()
	filterUser := req.GetUsername()

	a.mu.Lock()
	a.loadStateLocked()
	appUsers := make(map[string]struct{})
	if filterAppID != "" {
		for u, rec := range a.state.SSH {
			if rec.AppID == filterAppID {
				appUsers[u] = struct{}{}
			}
		}
		for u, rec := range a.state.FTP {
			if rec.AppID == filterAppID {
				appUsers[u] = struct{}{}
			}
		}
	}
	a.mu.Unlock()

	appRoot := ""
	if filterAppID != "" {
		appRoot = filepath.Join(a.cfg.AppsRoot, filterAppID)
	}

	sessions := make([]*agentv1.ActiveAccessSession, 0)

	// 1. Live interactive PTY web terminal sessions.
	for _, p := range a.ptyMgr.List() {
		if filterUser != "" && p.Username != filterUser {
			continue
		}
		if filterAppID != "" && ensureContained(appRoot, p.WorkDir) != nil {
			continue
		}
		sessions = append(sessions, &agentv1.ActiveAccessSession{
			SessionId:            p.ID,
			Username:             p.Username,
			Protocol:             agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH,
			RemoteIp:             "127.0.0.1",
			Pid:                  int32(p.PID),
			ConnectedSinceUnixMs: p.StartedAt.UnixMilli(),
			CurrentActivity:      p.WorkDir,
		})
	}

	// 2. Host FTP/FTPS and SSH/SFTP sessions when runner is configured.
	if a.ftpMgr.Runner != nil {
		appendHostSessions := func(list []access.ActiveSession, defaultProto agentv1.AccessProtocol) {
			for _, s := range list {
				if filterUser != "" && s.Username != filterUser {
					continue
				}
				if filterAppID != "" {
					if _, ok := appUsers[s.Username]; !ok {
						continue
					}
				}
				proto := defaultProto
				switch strings.ToLower(s.Protocol) {
				case "ftps", "ftp":
					proto = agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS
				case "sftp":
					proto = agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP
				case "ssh":
					proto = agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH
				}
				sessions = append(sessions, &agentv1.ActiveAccessSession{
					SessionId:       fmt.Sprintf("%s-%d", strings.ToLower(s.Protocol), s.PID),
					Username:        s.Username,
					Protocol:        proto,
					RemoteIp:        s.RemoteIP,
					Pid:             int32(s.PID),
					CurrentActivity: s.State,
				})
			}
		}

		if ftpList, err := a.ftpMgr.ListActiveSessions(ctx); err == nil {
			appendHostSessions(ftpList, agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS)
		}
		if sshList, err := a.ftpMgr.ListActiveSSHSessions(ctx); err == nil {
			appendHostSessions(sshList, agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH)
		}
	}

	return &agentv1.ListActiveAccessSessionsResponse{
		Sessions: sessions,
	}, nil
}

func (a *accessAdapter) ptySessionMatchesScope(info access.PTYSessionInfo, appID, username string) bool {
	if appID != "" {
		appRoot := filepath.Join(a.cfg.AppsRoot, appID)
		if ensureContained(appRoot, info.WorkDir) != nil {
			return false
		}
	}
	if username != "" && info.Username != username {
		return false
	}
	return true
}

func sessionProtocolMatches(requested, actual agentv1.AccessProtocol) bool {
	if requested == agentv1.AccessProtocol_ACCESS_PROTOCOL_UNSPECIFIED {
		return true
	}
	if requested == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS {
		return actual == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP ||
			actual == agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS ||
			actual == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS
	}
	return requested == actual
}

func (a *accessAdapter) KickAccessSession(ctx context.Context, req *agentv1.KickAccessSessionRequest) (*agentv1.KickAccessSessionResponse, error) {
	reqAppID := req.GetAppId()
	reqUser := req.GetUsername()
	reqSID := req.GetSessionId()
	reqPID := int(req.GetPid())

	// 1. Check live PTY sessions with strict per-app / username ownership enforcement.
	for _, info := range a.ptyMgr.List() {
		sidMatch := reqSID != "" && info.ID == reqSID
		pidMatch := reqPID > 1 && info.PID == reqPID
		if !sidMatch && !pidMatch {
			continue
		}
		if !a.ptySessionMatchesScope(info, reqAppID, reqUser) {
			return nil, status.Errorf(codes.PermissionDenied, "terminal session %q does not belong to requested scope", info.ID)
		}
		if reqSID != "" && reqPID > 1 && (info.ID != reqSID || info.PID != reqPID) {
			continue
		}
		if err := a.ptyMgr.CloseSession(info.ID); err != nil {
			return nil, err
		}
		return &agentv1.KickAccessSessionResponse{
			Terminated: true,
			Message:    fmt.Sprintf("terminal session %s (pid %d) closed", info.ID, info.PID),
		}, nil
	}

	// 2. Host SSH/FTPS sessions: ONLY terminate a PID verified to be an active SSH/FTPS
	// session belonging to reqAppID (and optional reqUser / reqProtocol). Never kill arbitrary PIDs.
	if a.ftpMgr.Runner != nil && (reqPID > 1 || reqSID != "") {
		activeResp, err := a.ListActiveAccessSessions(ctx, &agentv1.ListActiveAccessSessionsRequest{
			AppId:    reqAppID,
			Username: reqUser,
		})
		if err != nil {
			return nil, err
		}
		for _, s := range activeResp.GetSessions() {
			if reqSID != "" && s.GetSessionId() != reqSID {
				continue
			}
			if reqPID > 1 && int(s.GetPid()) != reqPID {
				continue
			}
			if !sessionProtocolMatches(req.GetProtocol(), s.GetProtocol()) {
				continue
			}
			targetPID := int(s.GetPid())
			if targetPID <= 1 {
				continue
			}
			if err := a.ftpMgr.KickSession(ctx, targetPID); err != nil {
				return nil, err
			}
			return &agentv1.KickAccessSessionResponse{
				Terminated: true,
				Message:    fmt.Sprintf("terminated session %s (pid %d)", s.GetSessionId(), targetPID),
			}, nil
		}
	}

	return nil, fmt.Errorf("%w: no active session matching request", access.ErrSessionNotFound)
}

type terminalAdapter struct {
	cfg    AgentRuntimeConfig
	ptyMgr *access.PTYManager
}

func (a *terminalAdapter) CloseAll() error {
	return a.ptyMgr.CloseAll()
}

func resolveAppOwnerUIDGID(appRoot, username string, euid int) (uint32, uint32, error) {
	var uid, gid uint32
	if u := strings.TrimSpace(username); u != "" {
		if acct, err := user.Lookup(u); err == nil {
			if parsedUID, err1 := strconv.ParseUint(acct.Uid, 10, 32); err1 == nil {
				if parsedGID, err2 := strconv.ParseUint(acct.Gid, 10, 32); err2 == nil {
					if parsedUID > 0 && parsedGID > 0 {
						uid = uint32(parsedUID)
						gid = uint32(parsedGID)
					}
				}
			}
		}
	}
	if uid == 0 || gid == 0 {
		if fi, err := os.Stat(appRoot); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				uid = st.Uid
				gid = st.Gid
			}
		}
	}
	if euid == 0 && (uid == 0 || gid == 0) {
		return 0, 0, status.Errorf(codes.PermissionDenied, "refusing to resolve root ownership (uid=%d gid=%d) for %s", uid, gid, appRoot)
	}
	return uid, gid, nil
}

func (a *terminalAdapter) OpenTerminal(ctx context.Context, init *agentv1.TerminalInit) (server.TerminalSession, error) {
	appRoot := filepath.Join(a.cfg.AppsRoot, init.GetAppId())
	realAppRoot, err := filepath.EvalSymlinks(appRoot)
	if err != nil {
		return nil, err
	}

	workDir := appRoot
	if wd := init.GetWorkingDir(); wd != "" {
		if filepath.IsAbs(wd) {
			if err := ensureContained(appRoot, wd); err != nil {
				return nil, fmt.Errorf("%w: working_dir escapes app root", files.ErrPathEscape)
			}
			workDir = filepath.Clean(wd)
		} else {
			resolved, rerr := access.ResolveWithinRoot(appRoot, wd)
			if rerr != nil {
				return nil, rerr
			}
			workDir = resolved
		}
	}

	realWorkDir, err := filepath.EvalSymlinks(workDir)
	if err != nil {
		return nil, err
	}
	if err := ensureContained(realAppRoot, realWorkDir); err != nil {
		return nil, fmt.Errorf("%w: resolved working_dir escapes app root", files.ErrPathEscape)
	}

	uid := uint32(init.GetUid())
	gid := uint32(init.GetGid())
	euid := os.Geteuid()
	if uid == 0 || gid == 0 {
		resolvedUID, resolvedGID, rerr := resolveAppOwnerUIDGID(realAppRoot, init.GetUsername(), euid)
		if rerr != nil {
			return nil, rerr
		}
		uid = resolvedUID
		gid = resolvedGID
	}
	if euid == 0 && (uid == 0 || gid == 0) {
		return nil, status.Error(codes.PermissionDenied, "refusing to open root terminal for application")
	}

	return a.ptyMgr.Spawn(ctx, access.PTYSpawnRequest{
		WorkDir:     realWorkDir,
		HomeDir:     realAppRoot,
		Username:    init.GetUsername(),
		UID:         uid,
		GID:         gid,
		Cols:        uint16(init.GetCols()),
		Rows:        uint16(init.GetRows()),
		IdleTimeout: time.Duration(init.GetIdleTimeoutSeconds()) * time.Second,
		ExtraEnv:    init.GetEnv(),
	})
}

// --- 11. Ops Adapters (Cron, Database, Backup, Security, Host Services) ---

type dryRunOpsRunner struct{}

func (dryRunOpsRunner) Run(ctx context.Context, spec ops.CommandSpec) (ops.CommandResult, error) {
	if err := ops.ValidateCommandSpec(spec); err != nil {
		return ops.CommandResult{}, err
	}
	if spec.Stdin != nil {
		_, _ = io.Copy(io.Discard, spec.Stdin)
	}
	base := filepath.Base(spec.Binary)
	switch base {
	case "pg_dump", "mysqldump":
		if spec.Stdout != nil {
			_, _ = io.WriteString(spec.Stdout, "-- dry-run logical dump\n")
		}
		return ops.CommandResult{ExitCode: 0}, nil
	case "systemctl":
		if len(spec.Args) > 0 && spec.Args[0] == "show" {
			var b strings.Builder
			for i, svc := range ops.AllowedHostServices {
				if i > 0 {
					b.WriteByte('\n')
				}
				fmt.Fprintf(&b, "Id=%s.service\nLoadState=loaded\nActiveState=inactive\nSubState=dead\nMemoryCurrent=0\nMainPID=0\nDescription=%s service\n", svc, svc)
			}
			return ops.CommandResult{Stdout: b.String(), ExitCode: 0}, nil
		}
		return ops.CommandResult{Stdout: "dry-run ok\n", ExitCode: 0}, nil
	case "fail2ban-client":
		if len(spec.Args) == 1 && spec.Args[0] == "status" {
			return ops.CommandResult{Stdout: "Status\n|- Number of jail:\t1\n`- Jail list:\tsshd\n", ExitCode: 0}, nil
		}
		if len(spec.Args) >= 2 && spec.Args[0] == "status" {
			return ops.CommandResult{Stdout: "Status for the jail: " + spec.Args[1] + "\n|- Filter\n|  |- Currently failed:\t0\n|  |- Total failed:\t0\n`- Actions\n   |- Currently banned:\t0\n   |- Total banned:\t0\n   `- Banned IP list:\t\n", ExitCode: 0}, nil
		}
		return ops.CommandResult{Stdout: "dry-run ok\n", ExitCode: 0}, nil
	default:
		return ops.CommandResult{Stdout: "dry-run ok\n", ExitCode: 0}, nil
	}
}

type cronAdapter struct {
	cfg     AgentRuntimeConfig
	cronMgr *ops.CronManager
	flock   *linux.FlockManager
}

func (a *cronAdapter) ApplyCronUnit(ctx context.Context, req *agentv1.ApplyCronUnitRequest) (*agentv1.ApplyCronUnitResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "app-"+req.GetAppId())
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	appRoot := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	workingDir := strings.TrimSpace(req.GetWorkingDir())
	if workingDir == "" {
		workingDir = filepath.Join(appRoot, "current")
	}
	if err := ensureContained(appRoot, workingDir); err != nil {
		return nil, status.Errorf(codes.PermissionDenied, "working_dir escapes app root: %v", err)
	}
	if envFile := req.GetEnvironmentFile(); envFile != "" {
		expectedSecrets := filepath.Join(a.cfg.SecretsDir, req.GetAppId()+".env")
		if !sameCleanPath(envFile, expectedSecrets) && ensureContained(appRoot, envFile) != nil {
			return nil, status.Errorf(codes.PermissionDenied, "environment_file %q outside app scope", envFile)
		}
	}

	shortID := req.GetShortId()
	if shortID == "" && strings.HasPrefix(req.GetUsername(), "app_") {
		shortID = strings.TrimPrefix(req.GetUsername(), "app_")
	}
	memMax := ""
	if req.GetMemoryMaxMb() > 0 {
		memMax = fmt.Sprintf("%dM", req.GetMemoryMaxMb())
	}

	spec := ops.CronJobSpec{
		AppID:            req.GetAppId(),
		ShortID:          shortID,
		JobID:            req.GetJobId(),
		Description:      req.GetName(),
		Schedule:         req.GetSchedule(),
		WorkingDirectory: workingDir,
		EnvironmentFile:  req.GetEnvironmentFile(),
		ExecStart:        req.GetCommandArgv(),
		MemoryMax:        memMax,
		TimeoutStartSec:  int(req.GetTimeoutSeconds()),
	}

	baseName, err := ops.CronUnitBaseName(spec.AppID, spec.JobID)
	if err != nil {
		return nil, err
	}
	onCalendar, err := ops.CronToOnCalendar(spec.Schedule)
	if err != nil {
		return nil, err
	}

	if req.GetEnabled() {
		if err := a.cronMgr.ApplyCronUnit(ctx, spec); err != nil {
			return nil, err
		}
	} else {
		svcContent, tmrContent, err := a.cronMgr.RenderCronUnits(spec)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(a.cronMgr.UnitDir, 0o755); err != nil {
			return nil, fmt.Errorf("create cron unit dir: %w", err)
		}
		svcPath := filepath.Join(a.cronMgr.UnitDir, baseName+".service")
		tmrPath := filepath.Join(a.cronMgr.UnitDir, baseName+".timer")
		if err := writeAtomically(svcPath, []byte(svcContent), 0o644); err != nil {
			return nil, fmt.Errorf("write cron service unit: %w", err)
		}
		if err := writeAtomically(tmrPath, []byte(tmrContent), 0o644); err != nil {
			return nil, fmt.Errorf("write cron timer unit: %w", err)
		}
		bin := a.cronMgr.SystemctlBinary
		if bin == "" {
			bin = "systemctl"
		}
		if _, err := a.cronMgr.Runner.Run(ctx, ops.CommandSpec{
			Binary: bin,
			Args:   []string{"daemon-reload"},
		}); err != nil {
			return nil, fmt.Errorf("systemctl daemon-reload: %w", err)
		}
		_, _ = a.cronMgr.Runner.Run(ctx, ops.CommandSpec{
			Binary: bin,
			Args:   []string{"disable", "--now", "--", baseName + ".timer"},
		})
	}

	svcBytes, err := os.ReadFile(filepath.Join(a.cronMgr.UnitDir, baseName+".service"))
	if err != nil {
		return nil, fmt.Errorf("read cron service unit: %w", err)
	}
	tmrBytes, err := os.ReadFile(filepath.Join(a.cronMgr.UnitDir, baseName+".timer"))
	if err != nil {
		return nil, fmt.Errorf("read cron timer unit: %w", err)
	}
	h := sha256.New()
	h.Write(svcBytes)
	h.Write([]byte("\n"))
	h.Write(tmrBytes)

	return &agentv1.ApplyCronUnitResponse{
		ServiceUnitName: baseName + ".service",
		TimerUnitName:   baseName + ".timer",
		OnCalendar:      onCalendar,
		UnitSha256:      hex.EncodeToString(h.Sum(nil)),
		Enabled:         req.GetEnabled(),
	}, nil
}

func (a *cronAdapter) RemoveCronUnit(ctx context.Context, req *agentv1.RemoveCronUnitRequest) (*agentv1.RemoveCronUnitResponse, error) {
	unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "app-"+req.GetAppId())
	if err != nil {
		return nil, mapPrimitiveErr(err)
	}
	defer func() { _ = unlock() }()

	if err := a.cronMgr.RemoveCronUnit(ctx, req.GetAppId(), req.GetJobId()); err != nil {
		return nil, err
	}
	return &agentv1.RemoveCronUnitResponse{Removed: true}, nil
}

func (a *cronAdapter) RunCronNow(ctx context.Context, req *agentv1.RunCronNowRequest) (*agentv1.RunCronNowResponse, error) {
	runCtx := ctx
	var cancel context.CancelFunc
	if req.GetTimeoutSeconds() > 0 {
		runCtx, cancel = context.WithTimeout(ctx, time.Duration(req.GetTimeoutSeconds())*time.Second)
		defer cancel()
	}

	startedMs := time.Now().UnixMilli()
	res, err := a.cronMgr.RunCronNow(runCtx, req.GetAppId(), req.GetJobId())
	finishedMs := time.Now().UnixMilli()
	if err != nil {
		var cmdErr *ops.CommandError
		if errors.As(err, &cmdErr) {
			out := res.Output
			if out == "" {
				out = cmdErr.Stderr
			}
			return &agentv1.RunCronNowResponse{
				ExitCode:        int32(cmdErr.ExitCode),
				Output:          out,
				StartedAtUnixMs: startedMs,
				FinishedAtUnixMs: finishedMs,
			}, nil
		}
		return nil, err
	}
	return &agentv1.RunCronNowResponse{
		ExitCode:         0,
		Output:           res.Output,
		StartedAtUnixMs:  startedMs,
		FinishedAtUnixMs: finishedMs,
	}, nil
}

func writeAtomically(dstPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dstPath)
	tmp, err := os.CreateTemp(dir, ".agent-atomic-*.tmp")
	if err != nil {
		return err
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
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// --- Database Adapter ---

type databaseAdapter struct {
	cfg   AgentRuntimeConfig
	dbMgr *ops.DatabaseManager
}

func protoToOpsDBEngine(e agentv1.DatabaseEngine) (ops.DBEngine, error) {
	switch e {
	case agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL:
		return ops.DBEnginePostgres, nil
	case agentv1.DatabaseEngine_DATABASE_ENGINE_MYSQL:
		return ops.DBEngineMySQL, nil
	case agentv1.DatabaseEngine_DATABASE_ENGINE_MARIADB:
		return ops.DBEngineMariaDB, nil
	default:
		return "", fmt.Errorf("%w: %v", ops.ErrInvalidDBEngine, e)
	}
}

func dbManagerWithConn(base *ops.DatabaseManager, engine ops.DBEngine, host string, port int32, connUser, connPass, adminDSN string) *ops.DatabaseManager {
	cfg := base.Config
	if adminDSN != "" {
		if u, err := url.Parse(adminDSN); err == nil {
			dsnHost := u.Hostname()
			dsnPort, _ := strconv.Atoi(u.Port())
			var dsnUser, dsnPass string
			if u.User != nil {
				dsnUser = u.User.Username()
				dsnPass, _ = u.User.Password()
			}
			switch engine {
			case ops.DBEnginePostgres:
				if dsnHost != "" {
					cfg.PostgresHost = dsnHost
				}
				if dsnPort > 0 {
					cfg.PostgresPort = dsnPort
				}
				if dsnUser != "" {
					cfg.PostgresAdmin = dsnUser
				}
				if dsnPass != "" {
					cfg.PostgresPassword = dsnPass
				}
			case ops.DBEngineMySQL, ops.DBEngineMariaDB:
				if dsnHost != "" {
					cfg.MySQLHost = dsnHost
				}
				if dsnPort > 0 {
					cfg.MySQLPort = dsnPort
				}
				if dsnUser != "" {
					cfg.MySQLAdmin = dsnUser
				}
				if dsnPass != "" {
					cfg.MySQLPassword = dsnPass
				}
			}
		}
	}

	switch engine {
	case ops.DBEnginePostgres:
		if host != "" {
			cfg.PostgresHost = host
		}
		if port > 0 {
			cfg.PostgresPort = int(port)
		}
		if connUser != "" {
			cfg.PostgresAdmin = connUser
		}
		if connPass != "" {
			cfg.PostgresPassword = connPass
		}
	case ops.DBEngineMySQL, ops.DBEngineMariaDB:
		if host != "" {
			cfg.MySQLHost = host
		}
		if port > 0 {
			cfg.MySQLPort = int(port)
		}
		if connUser != "" {
			cfg.MySQLAdmin = connUser
		}
		if connPass != "" {
			cfg.MySQLPassword = connPass
		}
	}
	return ops.NewDatabaseManager(base.Runner, cfg)
}

func (a *databaseAdapter) ProvisionDatabase(ctx context.Context, req *agentv1.ProvisionDatabaseRequest) (*agentv1.ProvisionDatabaseResponse, error) {
	engine, err := protoToOpsDBEngine(req.GetEngine())
	if err != nil {
		return nil, err
	}
	mgr := dbManagerWithConn(a.dbMgr, engine, req.GetHost(), req.GetPort(), "", "", req.GetAdminDsn())
	created := true
	if err := mgr.ProvisionDatabase(ctx, engine, req.GetDatabaseName(), req.GetUsername(), req.GetPassword()); err != nil {
		if engine == ops.DBEnginePostgres && strings.Contains(strings.ToLower(err.Error()), "already exists") {
			if rerr := mgr.RotatePassword(ctx, engine, req.GetUsername(), req.GetPassword()); rerr != nil {
				return nil, rerr
			}
			created = false
		} else {
			return nil, err
		}
	}

	host := req.GetHost()
	if host == "" {
		host = "127.0.0.1"
	}
	port := req.GetPort()
	if port == 0 {
		if engine == ops.DBEnginePostgres {
			port = 5432
		} else {
			port = 3306
		}
	}
	return &agentv1.ProvisionDatabaseResponse{
		DatabaseName: req.GetDatabaseName(),
		Username:     req.GetUsername(),
		Host:         host,
		Port:         port,
		Created:      created,
	}, nil
}

func (a *databaseAdapter) DropDatabase(ctx context.Context, req *agentv1.DropDatabaseRequest) (*agentv1.DropDatabaseResponse, error) {
	engine, err := protoToOpsDBEngine(req.GetEngine())
	if err != nil {
		return nil, err
	}
	mgr := dbManagerWithConn(a.dbMgr, engine, "", 0, "", "", req.GetAdminDsn())
	dbUser := ""
	if req.GetDropUser() {
		dbUser = req.GetUsername()
	}
	if err := mgr.DropDatabase(ctx, engine, req.GetDatabaseName(), dbUser); err != nil {
		return nil, err
	}
	return &agentv1.DropDatabaseResponse{Dropped: true}, nil
}

func (a *databaseAdapter) ensureAllowedAppDumpPath(appID, candidate string) error {
	allowedRoots := []string{
		filepath.Join(a.cfg.DumpsDir, appID),
		filepath.Join(a.cfg.BackupsDir, appID),
		filepath.Join(a.cfg.AppsRoot, appID),
	}
	for _, root := range allowedRoots {
		if ensureContainedStrict(root, candidate) == nil {
			if err := verifyNoSymlinkEscapeExisting(root, candidate); err != nil {
				return status.Errorf(codes.PermissionDenied, "path %q escapes allowed app root: %v", candidate, err)
			}
			return nil
		}
	}
	return status.Errorf(codes.PermissionDenied, "path %q is outside app %q allowed dump directories", candidate, appID)
}

func (a *databaseAdapter) DumpDatabase(ctx context.Context, req *agentv1.DumpDatabaseRequest) (*agentv1.DumpDatabaseResponse, error) {
	outPath := strings.TrimSpace(req.GetOutputPath())
	if outPath == "" {
		ext := ".sql.gz"
		if !req.GetGzip() {
			ext = ".sql"
		}
		outPath = filepath.Join(a.cfg.DumpsDir, req.GetAppId(), fmt.Sprintf("%s-%s%s", req.GetDatabaseName(), time.Now().UTC().Format("20060102T150405Z"), ext))
	}
	if err := a.ensureAllowedAppDumpPath(req.GetAppId(), outPath); err != nil {
		return nil, err
	}
	engine, err := protoToOpsDBEngine(req.GetEngine())
	if err != nil {
		return nil, err
	}
	mgr := dbManagerWithConn(a.dbMgr, engine, req.GetHost(), req.GetPort(), req.GetUsername(), req.GetPassword(), "")

	outDir := filepath.Dir(outPath)
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return nil, fmt.Errorf("create dump output dir: %w", err)
	}
	tmp, err := os.CreateTemp(outDir, ".db-dump-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp dump file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, err
	}

	start := time.Now()
	hasher := sha256.New()
	var written int64

	if req.GetGzip() {
		cw := &byteCountWriter{w: io.MultiWriter(tmp, hasher)}
		if err := mgr.DumpDatabase(ctx, engine, req.GetDatabaseName(), cw); err != nil {
			_ = tmp.Close()
			return nil, err
		}
		written = cw.n
	} else {
		// DumpDatabase emits gzip; stream-decompress into plain SQL file when gzip=false.
		pr, pw := io.Pipe()
		dumpErrCh := make(chan error, 1)
		go func() {
			err := mgr.DumpDatabase(ctx, engine, req.GetDatabaseName(), pw)
			_ = pw.CloseWithError(err)
			dumpErrCh <- err
		}()
		gzr, gerr := gzip.NewReader(pr)
		if gerr != nil {
			_ = pr.Close()
			<-dumpErrCh
			_ = tmp.Close()
			return nil, fmt.Errorf("decompress dump stream: %w", gerr)
		}
		n, copyErr := io.Copy(io.MultiWriter(tmp, hasher), gzr)
		closeGzrErr := gzr.Close()
		_ = pr.Close()
		dumpErr := <-dumpErrCh
		if dumpErr != nil {
			_ = tmp.Close()
			return nil, dumpErr
		}
		if copyErr != nil {
			_ = tmp.Close()
			return nil, copyErr
		}
		if closeGzrErr != nil {
			_ = tmp.Close()
			return nil, closeGzrErr
		}
		written = n
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return nil, err
	}
	cleanup = false

	return &agentv1.DumpDatabaseResponse{
		OutputPath: outPath,
		SizeBytes:  written,
		Sha256:     hex.EncodeToString(hasher.Sum(nil)),
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

type byteCountWriter struct {
	w io.Writer
	n int64
}

func (c *byteCountWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func (a *databaseAdapter) RestoreDatabase(ctx context.Context, req *agentv1.RestoreDatabaseRequest) (*agentv1.RestoreDatabaseResponse, error) {
	if err := a.ensureAllowedAppDumpPath(req.GetAppId(), req.GetInputPath()); err != nil {
		return nil, err
	}
	engine, err := protoToOpsDBEngine(req.GetEngine())
	if err != nil {
		return nil, err
	}
	mgr := dbManagerWithConn(a.dbMgr, engine, req.GetHost(), req.GetPort(), req.GetUsername(), req.GetPassword(), "")

	f, err := os.Open(req.GetInputPath())
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	if expected := strings.ToLower(strings.TrimSpace(req.GetExpectedSha256())); expected != "" {
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return nil, fmt.Errorf("hash dump file: %w", err)
		}
		actual := hex.EncodeToString(h.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
			return nil, fmt.Errorf("%w: expected %s, got %s", ops.ErrChecksumMismatch, expected, actual)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, fmt.Errorf("rewind dump file: %w", err)
		}
	}

	start := time.Now()
	if err := mgr.RestoreDatabase(ctx, engine, req.GetDatabaseName(), f); err != nil {
		return nil, err
	}
	return &agentv1.RestoreDatabaseResponse{
		Restored:   true,
		DurationMs: time.Since(start).Milliseconds(),
		Message:    "database restored",
	}, nil
}

// --- Backup Adapter ---

type backupAdapter struct {
	cfg       AgentRuntimeConfig
	backupMgr *ops.BackupManager
	dbMgr     *ops.DatabaseManager
}

func newS3ClientFromProto(t *agentv1.BackupS3Target) (*ops.S3Client, error) {
	return ops.NewS3Client(ops.S3Config{
		Endpoint:        t.GetEndpoint(),
		Region:          t.GetRegion(),
		Bucket:          t.GetBucket(),
		AccessKeyID:     t.GetAccessKeyId(),
		SecretAccessKey: t.GetSecretAccessKey(),
		UsePathStyle:    t.GetForcePathStyle(),
	})
}

func (a *backupAdapter) ensureAllowedAppBackupPath(appID, candidate string) error {
	allowedRoot := filepath.Join(a.cfg.BackupsDir, appID)
	if err := ensureContainedStrict(allowedRoot, candidate); err != nil {
		return status.Errorf(codes.PermissionDenied, "backup path %q must reside inside %s", candidate, allowedRoot)
	}
	if err := verifyNoSymlinkEscapeExisting(allowedRoot, candidate); err != nil {
		return status.Errorf(codes.PermissionDenied, "backup path %q escapes %s: %v", candidate, allowedRoot, err)
	}
	return nil
}

func (a *backupAdapter) CreateAppBackup(ctx context.Context, req *agentv1.CreateAppBackupRequest) (*agentv1.CreateAppBackupResponse, error) {
	appRoot := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	srcAppDir := appRoot
	if req.GetAppDir() != "" {
		if err := ensureContained(appRoot, req.GetAppDir()); err != nil {
			return nil, status.Errorf(codes.PermissionDenied, "app_dir escapes app root: %v", err)
		}
		srcAppDir = req.GetAppDir()
	}
	if req.GetLocalDestPath() != "" {
		if err := a.ensureAllowedAppBackupPath(req.GetAppId(), req.GetLocalDestPath()); err != nil {
			return nil, err
		}
	}

	tmpDir, err := os.MkdirTemp("", "hp-backup-*")
	if err != nil {
		return nil, fmt.Errorf("create temp backup dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	if !req.GetIncludeFiles() {
		emptyDir := filepath.Join(tmpDir, "empty-app")
		if err := os.MkdirAll(emptyDir, 0o700); err != nil {
			return nil, err
		}
		srcAppDir = emptyDir
	}

	var dumpPaths []string
	if req.GetIncludeDatabases() && len(req.GetDatabases()) > 0 {
		dumpsDir := filepath.Join(tmpDir, "dumps")
		if err := os.MkdirAll(dumpsDir, 0o700); err != nil {
			return nil, err
		}
		for _, db := range req.GetDatabases() {
			engine, err := protoToOpsDBEngine(db.GetEngine())
			if err != nil {
				return nil, err
			}
			mgr := dbManagerWithConn(a.dbMgr, engine, db.GetHost(), db.GetPort(), db.GetUsername(), db.GetPassword(), "")
			dumpPath := filepath.Join(dumpsDir, fmt.Sprintf("%s_%s.sql.gz", engine, db.GetDatabaseName()))
			df, err := os.OpenFile(dumpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return nil, err
			}
			derr := mgr.DumpDatabase(ctx, engine, db.GetDatabaseName(), df)
			cerr := df.Close()
			if derr != nil {
				return nil, derr
			}
			if cerr != nil {
				return nil, cerr
			}
			dumpPaths = append(dumpPaths, dumpPath)
		}
	}

	ext := ".tar.gz"
	if len(req.GetEncryptionKey()) == 32 {
		ext = ".tar.gz.enc"
	}

	localDest := req.GetLocalDestPath()
	if localDest == "" {
		localDest = filepath.Join(tmpDir, req.GetSnapshotId()+ext)
	}

	snapRes, err := a.backupMgr.CreateSnapshot(ctx, srcAppDir, dumpPaths, localDest, req.GetEncryptionKey())
	if err != nil {
		return nil, err
	}

	storagePath := snapRes.Path
	if s3Target := req.GetS3Target(); s3Target != nil {
		s3Client, err := newS3ClientFromProto(s3Target)
		if err != nil {
			return nil, err
		}
		prefix := strings.Trim(s3Target.GetPrefix(), "/")
		var key string
		if prefix == req.GetAppId() || strings.HasSuffix(prefix, "/"+req.GetAppId()) {
			key = path.Join(prefix, req.GetSnapshotId()+ext)
		} else {
			key = path.Join(prefix, req.GetAppId(), req.GetSnapshotId()+ext)
		}
		f, err := os.Open(snapRes.Path)
		if err != nil {
			return nil, err
		}
		_, putErr := s3Client.PutObject(ctx, key, f, snapRes.SizeBytes, "application/octet-stream")
		_ = f.Close()
		if putErr != nil {
			return nil, putErr
		}
		storagePath = fmt.Sprintf("s3://%s/%s", s3Target.GetBucket(), key)
	}

	return &agentv1.CreateAppBackupResponse{
		SnapshotId:        req.GetSnapshotId(),
		StoragePath:       storagePath,
		SizeBytes:         snapRes.SizeBytes,
		Sha256:            snapRes.SHA256,
		Encrypted:         snapRes.Encrypted,
		CompletedAtUnixMs: time.Now().UnixMilli(),
	}, nil
}

func (a *backupAdapter) RestoreAppBackup(ctx context.Context, req *agentv1.RestoreAppBackupRequest) (*agentv1.RestoreAppBackupResponse, error) {
	appRoot := filepath.Join(a.cfg.AppsRoot, req.GetAppId())
	targetAppDir := appRoot
	if req.GetTargetAppDir() != "" {
		if err := ensureContained(appRoot, req.GetTargetAppDir()); err != nil {
			return nil, status.Errorf(codes.PermissionDenied, "target_app_dir escapes app root: %v", err)
		}
		targetAppDir = req.GetTargetAppDir()
	}

	if req.GetS3Target() == nil {
		if err := a.ensureAllowedAppBackupPath(req.GetAppId(), req.GetStoragePath()); err != nil {
			return nil, err
		}
	}

	workTmp, err := os.MkdirTemp("", "hp-restore-*")
	if err != nil {
		return nil, fmt.Errorf("create restore work dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(workTmp) }()

	snapshotPath := req.GetStoragePath()
	if s3Target := req.GetS3Target(); s3Target != nil {
		s3Client, err := newS3ClientFromProto(s3Target)
		if err != nil {
			return nil, err
		}
		key := strings.TrimSpace(req.GetStoragePath())
		s3Prefix := fmt.Sprintf("s3://%s/", s3Target.GetBucket())
		key = strings.TrimPrefix(key, s3Prefix)
		key = strings.TrimPrefix(key, "/")
		rc, _, err := s3Client.GetObject(ctx, key)
		if err != nil {
			return nil, err
		}
		dlPath := filepath.Join(workTmp, "downloaded.snapshot")
		df, err := os.OpenFile(dlPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			_ = rc.Close()
			return nil, err
		}
		_, copyErr := io.Copy(df, rc)
		closeErr := errors.Join(rc.Close(), df.Close())
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		snapshotPath = dlPath
	}

	extractStageDir := filepath.Join(workTmp, "extracted")
	restoreRes, err := a.backupMgr.RestoreSnapshot(ctx, snapshotPath, extractStageDir, req.GetEncryptionKey(), req.GetExpectedSha256())
	if err != nil {
		return nil, err
	}

	var filesRestored int32
	if req.GetRestoreFiles() {
		if fi, statErr := os.Stat(restoreRes.AppDir); statErr == nil && fi.IsDir() {
			if err := os.MkdirAll(filepath.Dir(targetAppDir), 0o750); err != nil {
				return nil, err
			}
			// Copy extracted app dir into a sibling stage dir under target's parent for atomic replace.
			siblingStage, err := os.MkdirTemp(filepath.Dir(targetAppDir), ".restore-app-*")
			if err != nil {
				return nil, err
			}
			cleanupSibling := true
			defer func() {
				if cleanupSibling {
					_ = os.RemoveAll(siblingStage)
				}
			}()
			if err := copyDirPreserve(restoreRes.AppDir, siblingStage); err != nil {
				return nil, err
			}
			if err := os.Chmod(siblingStage, 0o750); err != nil {
				return nil, err
			}
			if os.Geteuid() == 0 && (req.GetUid() > 0 || req.GetGid() > 0) {
				_ = chownRecursive(siblingStage, int(req.GetUid()), int(req.GetGid()))
			}
			if err := replaceDirAtomic(siblingStage, targetAppDir); err != nil {
				return nil, err
			}
			cleanupSibling = false
			filesRestored = int32(restoreRes.ExtractedFiles)
		}
	}

	var dbsRestored int32
	if req.GetRestoreDatabases() && len(req.GetDatabases()) > 0 {
		for _, db := range req.GetDatabases() {
			engine, err := protoToOpsDBEngine(db.GetEngine())
			if err != nil {
				return nil, err
			}
			candidates := []string{
				filepath.Join(restoreRes.DBDumpsDir, fmt.Sprintf("%s_%s.sql.gz", engine, db.GetDatabaseName())),
				filepath.Join(restoreRes.DBDumpsDir, db.GetDatabaseName()+".sql.gz"),
				filepath.Join(restoreRes.DBDumpsDir, db.GetDatabaseName()+".sql"),
			}
			var dumpFile string
			for _, c := range candidates {
				if fi, serr := os.Stat(c); serr == nil && fi.Mode().IsRegular() {
					dumpFile = c
					break
				}
			}
			if dumpFile == "" {
				return nil, status.Errorf(codes.NotFound, "database dump for %s (%s) not found in snapshot", db.GetDatabaseName(), engine)
			}
			f, err := os.Open(dumpFile)
			if err != nil {
				return nil, err
			}
			mgr := dbManagerWithConn(a.dbMgr, engine, db.GetHost(), db.GetPort(), db.GetUsername(), db.GetPassword(), "")
			rerr := mgr.RestoreDatabase(ctx, engine, db.GetDatabaseName(), f)
			_ = f.Close()
			if rerr != nil {
				return nil, rerr
			}
			dbsRestored++
		}
	}

	return &agentv1.RestoreAppBackupResponse{
		Restored:          true,
		FilesRestored:     filesRestored,
		DatabasesRestored: dbsRestored,
		CompletedAtUnixMs: time.Now().UnixMilli(),
		Message:           "backup restored",
	}, nil
}

func ensureContainedStrict(root, target string) error {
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
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("path %q must be strictly beneath %q", target, root)
	}
	return nil
}

// verifyNoSymlinkEscapeExisting walks existing path components of target starting from root
// and fails closed if any existing ancestor or target resolves via symlink outside root.
func verifyNoSymlinkEscapeExisting(root, target string) error {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	// Resolve root if it exists.
	evalRoot := absRoot
	if r, err := filepath.EvalSymlinks(absRoot); err == nil {
		evalRoot = filepath.Clean(r)
	}

	// Walk up from target until an existing path is found, then verify its EvalSymlinks containment.
	cur := absTarget
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, rerr := filepath.EvalSymlinks(cur)
			if rerr != nil {
				return fmt.Errorf("resolve symlink %q: %w", cur, rerr)
			}
			if ensureContained(evalRoot, resolved) != nil {
				return fmt.Errorf("resolved %q escapes root %q", resolved, evalRoot)
			}
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if cur == absRoot {
			return nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil
		}
		cur = parent
	}
}

func copyDirPreserve(srcRoot, dstRoot string) error {
	return filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcRoot, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		dst := filepath.Join(dstRoot, rel)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		switch {
		case info.IsDir():
			return os.MkdirAll(dst, info.Mode().Perm()|0o700)
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(target, dst)
		case info.Mode().IsRegular():
			if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
				return err
			}
			in, err := os.Open(p)
			if err != nil {
				return err
			}
			out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
			if err != nil {
				_ = in.Close()
				return err
			}
			_, copyErr := io.Copy(out, in)
			closeErr := errors.Join(in.Close(), out.Close())
			if copyErr != nil {
				return copyErr
			}
			return closeErr
		default:
			return nil
		}
	})
}

func replaceDirAtomic(stageDir, dstDir string) error {
	if _, err := os.Lstat(dstDir); errors.Is(err, os.ErrNotExist) {
		return os.Rename(stageDir, dstDir)
	} else if err != nil {
		return err
	}
	oldBackup, err := os.MkdirTemp(filepath.Dir(dstDir), ".restore-prev-*")
	if err != nil {
		return err
	}
	if err := os.Remove(oldBackup); err != nil {
		return err
	}
	if err := os.Rename(dstDir, oldBackup); err != nil {
		return err
	}
	if err := os.Rename(stageDir, dstDir); err != nil {
		_ = os.Rename(oldBackup, dstDir)
		return err
	}
	_ = os.RemoveAll(oldBackup)
	return nil
}

// --- Security Adapter ---

type securityAdapter struct {
	cfg    AgentRuntimeConfig
	secMgr *ops.SecurityManager
}

func (a *securityAdapter) ApplyFirewallRule(ctx context.Context, req *agentv1.ApplyFirewallRuleRequest) (*agentv1.ApplyFirewallRuleResponse, error) {
	rule := ops.FirewallRule{
		Action:    req.GetAction(),
		Direction: req.GetDirection(),
		Protocol:  req.GetProtocol(),
		Port:      req.GetPortRange(),
		Source:    req.GetSourceCidr(),
		Comment:   req.GetComment(),
	}
	if err := a.secMgr.Firewall.ApplyRule(ctx, rule); err != nil {
		return nil, err
	}
	return &agentv1.ApplyFirewallRuleResponse{
		Applied: true,
		Output:  "firewall rule applied",
	}, nil
}

func (a *securityAdapter) DeleteFirewallRule(ctx context.Context, req *agentv1.DeleteFirewallRuleRequest) (*agentv1.DeleteFirewallRuleResponse, error) {
	rule := ops.FirewallRule{
		Action:    req.GetAction(),
		Direction: req.GetDirection(),
		Protocol:  req.GetProtocol(),
		Port:      req.GetPortRange(),
		Source:    req.GetSourceCidr(),
	}
	if err := a.secMgr.Firewall.DeleteRule(ctx, rule); err != nil {
		return nil, err
	}
	return &agentv1.DeleteFirewallRuleResponse{
		Deleted: true,
		Output:  "firewall rule deleted",
	}, nil
}

func (a *securityAdapter) ListFail2BanJails(ctx context.Context, _ *agentv1.ListFail2BanJailsRequest) (*agentv1.ListFail2BanJailsResponse, error) {
	names, err := a.secMgr.Fail2Ban.ListJails(ctx)
	if err != nil {
		if errors.Is(err, osexec.ErrNotFound) {
			return &agentv1.ListFail2BanJailsResponse{Available: false}, nil
		}
		return nil, err
	}
	jails := make([]*agentv1.Fail2BanJailInfo, 0, len(names))
	for _, name := range names {
		st, err := a.secMgr.Fail2Ban.JailStatus(ctx, name)
		if err != nil {
			return nil, err
		}
		jails = append(jails, &agentv1.Fail2BanJailInfo{
			Name:            st.Jail,
			CurrentlyFailed: int32(st.CurrentlyFailed),
			TotalFailed:     int32(st.TotalFailed),
			CurrentlyBanned: int32(st.CurrentlyBanned),
			TotalBanned:     int32(st.TotalBanned),
			BannedIps:       st.BannedIPs,
		})
	}
	return &agentv1.ListFail2BanJailsResponse{
		Available: true,
		Jails:     jails,
	}, nil
}

func (a *securityAdapter) UnbanIP(ctx context.Context, req *agentv1.UnbanIPRequest) (*agentv1.UnbanIPResponse, error) {
	if err := a.secMgr.Fail2Ban.UnbanIP(ctx, req.GetJail(), req.GetIpAddress()); err != nil {
		return nil, err
	}
	return &agentv1.UnbanIPResponse{
		Unbanned: true,
		Message:  fmt.Sprintf("unbanned %s from %s", req.GetIpAddress(), req.GetJail()),
	}, nil
}

// --- Host Services Adapter ---

type hostServiceAdapter struct {
	cfg    AgentRuntimeConfig
	svcMgr *ops.ServiceManager
}

func serviceStatusToProto(s ops.ServiceStatus) *agentv1.HostServiceInfo {
	return &agentv1.HostServiceInfo{
		Name:               s.Name,
		UnitName:           s.Name + ".service",
		LoadState:          s.LoadState,
		ActiveState:        s.ActiveState,
		SubState:           s.SubState,
		MainPid:            int32(s.MainPID),
		MemoryCurrentBytes: s.MemoryBytes,
		UptimeSeconds:      int64(s.Uptime.Seconds()),
		Enabled:            s.Installed && s.LoadState == "loaded",
		Description:        s.Description,
	}
}

func (a *hostServiceAdapter) ListHostServices(ctx context.Context, _ *agentv1.ListHostServicesRequest) (*agentv1.ListHostServicesResponse, error) {
	list, err := a.svcMgr.ListServices(ctx)
	if err != nil {
		return nil, err
	}
	services := make([]*agentv1.HostServiceInfo, 0, len(list))
	for _, s := range list {
		services = append(services, serviceStatusToProto(s))
	}
	return &agentv1.ListHostServicesResponse{
		Services: services,
	}, nil
}

func (a *hostServiceAdapter) ManageHostService(ctx context.Context, req *agentv1.ManageHostServiceRequest) (*agentv1.ManageHostServiceResponse, error) {
	var verb string
	switch req.GetAction() {
	case agentv1.ProcessAction_PROCESS_ACTION_START:
		verb = "start"
	case agentv1.ProcessAction_PROCESS_ACTION_STOP:
		verb = "stop"
	case agentv1.ProcessAction_PROCESS_ACTION_RESTART:
		verb = "restart"
	case agentv1.ProcessAction_PROCESS_ACTION_RELOAD:
		verb = "reload"
	case agentv1.ProcessAction_PROCESS_ACTION_STATUS:
		verb = ""
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported host service action %v", req.GetAction())
	}

	if verb != "" {
		if err := a.svcMgr.ManageService(ctx, req.GetName(), verb); err != nil {
			return nil, err
		}
	}

	var svcInfo *agentv1.HostServiceInfo
	if list, err := a.svcMgr.ListServices(ctx); err == nil {
		for _, s := range list {
			if s.Name == req.GetName() {
				svcInfo = serviceStatusToProto(s)
				break
			}
		}
	}
	if svcInfo == nil {
		svcInfo = &agentv1.HostServiceInfo{
			Name:     req.GetName(),
			UnitName: req.GetName() + ".service",
		}
	}

	msg := "status queried"
	if verb != "" {
		msg = fmt.Sprintf("service %s %s completed", req.GetName(), verb)
	}
	return &agentv1.ManageHostServiceResponse{
		Service: svcInfo,
		Message: msg,
	}, nil
}
