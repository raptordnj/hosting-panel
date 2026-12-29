package runtimeops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
	"github.com/hosting-panel/hosting-panel/internal/agent/linux"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

const (
	// DefaultRuntimesRoot is the standard host root for multi-version runtime installs.
	DefaultRuntimesRoot = "/opt/runtimes"
	// DefaultLockDir is the standard host directory for kernel flock(2) lock files.
	DefaultLockDir = "/run/hosting-panel/locks"
)

var (
	// ErrInvalidRuntimeName indicates an invalid runtime identifier.
	ErrInvalidRuntimeName = errors.New("runtimeops: invalid runtime name")
	// ErrInvalidVersion indicates an invalid runtime version string.
	ErrInvalidVersion = errors.New("runtimeops: invalid runtime version")
	// ErrMissingRunner indicates InstallPackages was invoked without an exec.Runner.
	ErrMissingRunner = errors.New("runtimeops: package installation requires an exec.Runner")

	runtimeNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	versionRe     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}$`)
)

// InstallerConfig configures a host runtime Installer.
type InstallerConfig struct {
	RuntimesRoot string
	LockDir      string
	Runner       agentexec.Runner
	Flock        *linux.FlockManager
	GPGVerifier  crypto.GPGVerifier
	LogSink      agentexec.LogSink
}

// Installer manages distro package installation and multi-version runtime tarball
// installs serialized via host Linux kernel flock(2) locks.
type Installer struct {
	runtimesRoot string
	lockDir      string
	runner       agentexec.Runner
	flock        *linux.FlockManager
	gpg          crypto.GPGVerifier
	logSink      agentexec.LogSink
}

// NewInstaller creates an Installer with safe defaults for RuntimesRoot, LockDir, and Flock.
func NewInstaller(cfg InstallerConfig) *Installer {
	root := strings.TrimSpace(cfg.RuntimesRoot)
	if root == "" {
		root = DefaultRuntimesRoot
	}
	lockDir := strings.TrimSpace(cfg.LockDir)
	if lockDir == "" {
		lockDir = DefaultLockDir
	}
	flock := cfg.Flock
	if flock == nil {
		flock = linux.NewFlockManager()
	}
	return &Installer{
		runtimesRoot: root,
		lockDir:      lockDir,
		runner:       cfg.Runner,
		flock:        flock,
		gpg:          cfg.GPGVerifier,
		logSink:      cfg.LogSink,
	}
}

// TarballInstallRequest describes a verified multi-version runtime tarball installation.
type TarballInstallRequest struct {
	RuntimeName     string
	Version         string
	ArchivePath     string
	ExpectedSHA256  string
	VerifyGPG       bool
	SigPath         string
	GPGVerifier     crypto.GPGVerifier
	GPGKeyring      []byte
	StripComponents int
	Force           bool
}

// InstallOutcome summarizes a completed runtime tarball installation.
type InstallOutcome struct {
	RuntimeName string
	Version     string
	InstallDir  string
	AlreadyHad  bool
}

// DetectedVersion describes a coexisting runtime version discovered on disk.
type DetectedVersion struct {
	RuntimeName string
	Version     string
	InstallDir  string
	BinaryPath  string
}

// InstallTarball acquires the per-runtime kernel flock (`runtime-<name>.lock`),
// verifies the archive's SHA-256 and optional GPG signature, and extracts it
// atomically into `<RuntimesRoot>/<RuntimeName>/<Version>`.
func (i *Installer) InstallTarball(ctx context.Context, req TarballInstallRequest) (InstallOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return InstallOutcome{}, err
	}
	if err := validateRuntimeName(req.RuntimeName); err != nil {
		return InstallOutcome{}, err
	}
	if err := validateVersion(req.Version); err != nil {
		return InstallOutcome{}, err
	}
	if err := validateSafeHostPath(i.runtimesRoot); err != nil {
		return InstallOutcome{}, fmt.Errorf("runtimesRoot: %w", err)
	}

	lockName := "runtime-" + req.RuntimeName + ".lock"
	unlock, err := i.flock.Lock(ctx, i.lockDir, lockName)
	if err != nil {
		return InstallOutcome{}, fmt.Errorf("acquire %s: %w", lockName, err)
	}
	defer func() { _ = unlock() }()

	destDir := filepath.Join(i.runtimesRoot, req.RuntimeName, req.Version)
	if !req.Force {
		if info, statErr := os.Stat(destDir); statErr == nil && info.IsDir() {
			return InstallOutcome{
				RuntimeName: req.RuntimeName,
				Version:     req.Version,
				InstallDir:  destDir,
				AlreadyHad:  true,
			}, nil
		}
	}

	verifier := req.GPGVerifier
	if verifier == nil {
		verifier = i.gpg
	}

	if err := verifyAndExtractTarGz(
		ctx,
		req.ArchivePath,
		destDir,
		req.ExpectedSHA256,
		req.VerifyGPG,
		req.SigPath,
		verifier,
		req.GPGKeyring,
		req.StripComponents,
	); err != nil {
		return InstallOutcome{}, err
	}

	return InstallOutcome{
		RuntimeName: req.RuntimeName,
		Version:     req.Version,
		InstallDir:  destDir,
		AlreadyHad:  false,
	}, nil
}

// InstallPackages detects the distro's native package manager, validates every
// package name against the strict allowlist, acquires `pkg.lock` via kernel flock(2),
// and executes a strictly argv-only install command through exec.Runner.
func (i *Installer) InstallPackages(ctx context.Context, osInfo OSRelease, pkgs []string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if i.runner == nil {
		return ErrMissingRunner
	}

	pm, err := DetectPackageManager(osInfo)
	if err != nil {
		return err
	}
	args, err := PackageInstallArgs(pm, pkgs)
	if err != nil {
		return err
	}

	unlock, err := i.flock.Lock(ctx, i.lockDir, "pkg.lock")
	if err != nil {
		return fmt.Errorf("acquire pkg.lock: %w", err)
	}
	defer func() { _ = unlock() }()

	spec := agentexec.CmdSpec{
		Binary: string(pm),
		Args:   args,
	}
	if pm == PkgApt {
		spec.Env = []string{"DEBIAN_FRONTEND=noninteractive"}
	}

	if err := i.runner.Run(ctx, spec, i.logSink); err != nil {
		return fmt.Errorf("install packages via %s: %w", pm, err)
	}
	return nil
}

// DetectVersions scans `<RuntimesRoot>/<runtimeName>` for installed version directories
// containing `binaryRelPath` and returns all coexisting versions sorted ascending.
func (i *Installer) DetectVersions(runtimeName, binaryRelPath string) ([]DetectedVersion, error) {
	if err := validateRuntimeName(runtimeName); err != nil {
		return nil, err
	}
	if err := validateRelativeBinaryPath(binaryRelPath); err != nil {
		return nil, err
	}
	if err := validateSafeHostPath(i.runtimesRoot); err != nil {
		return nil, fmt.Errorf("runtimesRoot: %w", err)
	}

	runtimeDir := filepath.Join(i.runtimesRoot, runtimeName)
	entries, err := os.ReadDir(runtimeDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read runtime dir %s: %w", runtimeDir, err)
	}

	cleanRelBin := filepath.Clean(binaryRelPath)
	var detected []DetectedVersion

	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		if err := validateVersion(name); err != nil {
			continue
		}

		installDir := filepath.Join(runtimeDir, name)
		binPath := filepath.Join(installDir, cleanRelBin)
		if !isWithinDir(installDir, binPath) {
			continue
		}

		info, err := os.Stat(binPath)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}

		// Ensure symlinked binaries still resolve strictly within installDir.
		realInstallDir, err := filepath.EvalSymlinks(installDir)
		if err != nil {
			continue
		}
		realBinPath, err := filepath.EvalSymlinks(binPath)
		if err != nil || !isWithinDir(realInstallDir, realBinPath) {
			continue
		}

		detected = append(detected, DetectedVersion{
			RuntimeName: runtimeName,
			Version:     name,
			InstallDir:  installDir,
			BinaryPath:  binPath,
		})
	}

	sort.Slice(detected, func(a, b int) bool {
		return compareVersions(detected[a].Version, detected[b].Version) < 0
	})
	return detected, nil
}

func validateRuntimeName(name string) error {
	if !runtimeNameRe.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrInvalidRuntimeName, name)
	}
	return nil
}

func validateVersion(ver string) error {
	if !versionRe.MatchString(ver) || strings.Contains(ver, "..") {
		return fmt.Errorf("%w: %q", ErrInvalidVersion, ver)
	}
	return nil
}

func validateRelativeBinaryPath(rel string) error {
	if strings.TrimSpace(rel) == "" || strings.ContainsAny(rel, "\x00\n\r\\") {
		return fmt.Errorf("%w: invalid binary relative path %q", ErrInvalidPath, rel)
	}
	if strings.HasPrefix(rel, "/") || filepath.IsAbs(rel) {
		return fmt.Errorf("%w: binary path must be relative: %q", ErrInvalidPath, rel)
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: path traversal in binary path %q", ErrInvalidPath, rel)
		}
	}
	cleaned := filepath.Clean(rel)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("%w: invalid normalized binary path %q", ErrInvalidPath, rel)
	}
	return nil
}

// compareVersions performs natural dot-delimited numeric comparison with lexical fallback.
func compareVersions(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for idx := 0; idx < n; idx++ {
		if pa[idx] == pb[idx] {
			continue
		}
		na, erra := strconv.Atoi(pa[idx])
		nb, errb := strconv.Atoi(pb[idx])
		if erra == nil && errb == nil {
			if na < nb {
				return -1
			}
			if na > nb {
				return 1
			}
			continue
		}
		if pa[idx] < pb[idx] {
			return -1
		}
		return 1
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}
