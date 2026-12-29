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
	"net"
	"net/http"
	"os"
	osexec "os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/cgroups"
	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
	"github.com/hosting-panel/hosting-panel/internal/agent/linux"
	"github.com/hosting-panel/hosting-panel/internal/agent/nginx"
	"github.com/hosting-panel/hosting-panel/internal/agent/reconcile"
	"github.com/hosting-panel/hosting-panel/internal/agent/server"
	"github.com/hosting-panel/hosting-panel/internal/agent/systemd"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	defaultUnixSocket      = "/run/hosting-panel/agent.sock"
	defaultUnixSocketMode  = fs.FileMode(0o660)
	defaultAppsRoot        = "/srv/apps"
	defaultSecretsDir      = "/etc/platform/secrets"
	defaultNginxManagedDir = "/etc/nginx/conf.d/platform-managed"
	defaultNginxStagingDir = "/var/lib/hosting-panel/nginx-staging"
	defaultSystemdUnitsDir = "/etc/systemd/system"
	defaultLockDir         = "/run/hosting-panel/locks"
	defaultCgroupRoot      = "/sys/fs/cgroup"
	defaultOSReleasePath   = "/etc/os-release"
	defaultSELinuxEnforce  = "/sys/fs/selinux/enforce"
	defaultNginxBinary     = "nginx"
	defaultAgentVersion    = "0.1.0"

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

	AppsRoot        string
	SecretsDir      string
	NginxManagedDir string
	NginxStagingDir string
	SystemdUnitsDir string
	LockDir         string
	CgroupRoot      string
	OSReleasePath   string
	SELinuxEnforce  string
	NginxBinary     string
	AgentVersion    string

	// DryRunOS skips privileged/external OS daemon invocations (systemctl, nginx -t/-s,
	// useradd/groupadd, setsebool) while still performing all real atomic filesystem
	// operations, validation, builds, probes, metrics, and drift checks.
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
		"apps_root":         c.AppsRoot,
		"secrets_dir":       c.SecretsDir,
		"nginx_managed_dir": c.NginxManagedDir,
		"nginx_staging_dir": c.NginxStagingDir,
		"systemd_units_dir": c.SystemdUnitsDir,
		"lock_dir":          c.LockDir,
		"cgroup_root":       c.CgroupRoot,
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

	restoreNginx := func() {
		if nginxConfigPath == "" {
			return
		}
		if hadPrevNginx {
			if tmp, err := os.CreateTemp(a.cfg.NginxManagedDir, ".nginx-restore-*.tmp"); err == nil {
				tmpPath := tmp.Name()
				_, werr := tmp.Write(prevNginxBytes)
				cerr := tmp.Close()
				if werr == nil && cerr == nil && os.Chmod(tmpPath, 0o644) == nil {
					if os.Rename(tmpPath, nginxConfigPath) == nil {
						return
					}
				}
				_ = os.Remove(tmpPath)
			}
			_ = os.WriteFile(nginxConfigPath, prevNginxBytes, 0o644)
		} else {
			_ = os.Remove(nginxConfigPath)
		}
	}

	if !a.cfg.DryRunOS {
		if req.GetNewUnitName() != "" {
			action := "restart"
			if req.GetPreviousUnitName() != "" && req.GetPreviousUnitName() != req.GetNewUnitName() {
				action = "start"
			}
			if err := a.systemd.Manage(ctx, req.GetNewUnitName(), action); err != nil {
				restoreCurrent()
				restoreNginx()
				return nil, mapPrimitiveErr(err)
			}
		}
		if req.GetPreviousUnitName() != "" && req.GetPreviousUnitName() != req.GetNewUnitName() {
			if err := a.systemd.Manage(ctx, req.GetPreviousUnitName(), "stop"); err != nil {
				restoreCurrent()
				restoreNginx()
				return nil, mapPrimitiveErr(err)
			}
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
