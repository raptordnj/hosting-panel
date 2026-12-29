package golang

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/common"
)

const (
	recommendedVersion = "1.24.2"
	runtimesGoRoot     = "/opt/runtimes/go"
)

var (
	goVersionOutputRe = regexp.MustCompile(`go version go([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	safeIdentRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	sha256HexRe       = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

	validGOOS = map[string]struct{}{
		"linux":   {},
		"darwin":  {},
		"windows": {},
		"freebsd": {},
		"openbsd": {},
		"netbsd":  {},
		"js":      {},
		"wasip1":  {},
	}

	validGOARCH = map[string]struct{}{
		"amd64":   {},
		"arm64":   {},
		"386":     {},
		"arm":     {},
		"riscv64": {},
		"ppc64le": {},
		"s390x":   {},
		"wasm":    {},
	}

	knownFrameworks = map[string]struct{}{
		"":         {},
		"net/http": {},
		"gin":      {},
		"fiber":    {},
		"echo":     {},
		"chi":      {},
		"beego":    {},
		"worker":   {},
		"daemon":   {},
	}
)

var catalog = []runtimes.AvailableVersion{
	{
		ProviderID:  runtimes.ProviderGo,
		Version:     "1.24.2",
		Channel:     runtimes.ChannelCurrent,
		LTS:         false,
		EOL:         "2026-02-28",
		DownloadURL: "https://go.dev/dl/go1.24.2.linux-amd64.tar.gz",
	},
	{
		ProviderID:  runtimes.ProviderGo,
		Version:     "1.24.1",
		Channel:     runtimes.ChannelStable,
		LTS:         false,
		EOL:         "2026-02-28",
		DownloadURL: "https://go.dev/dl/go1.24.1.linux-amd64.tar.gz",
	},
	{
		ProviderID:  runtimes.ProviderGo,
		Version:     "1.23.8",
		Channel:     runtimes.ChannelLTS,
		LTS:         true,
		EOL:         "2025-08-31",
		DownloadURL: "https://go.dev/dl/go1.23.8.linux-amd64.tar.gz",
	},
	{
		ProviderID:  runtimes.ProviderGo,
		Version:     "1.22.12",
		Channel:     runtimes.ChannelStable,
		LTS:         false,
		EOL:         "2025-02-28",
		DownloadURL: "https://go.dev/dl/go1.22.12.linux-amd64.tar.gz",
	},
}

// TimerUnitSpec holds validated systemd.timer metadata for scheduled Go binaries.
type TimerUnitSpec struct {
	UnitName           string `json:"unit_name"`
	ServiceUnit        string `json:"service_unit"`
	Description        string `json:"description"`
	OnCalendar         string `json:"on_calendar"`
	Persistent         bool   `json:"persistent"`
	RandomizedDelaySec int    `json:"randomized_delay_sec,omitempty"`
}

// Provider implements runtimes.RuntimeProvider for Go applications supporting
// both coexisting source-build toolchains under /opt/runtimes/go/<ver> and
// zero-toolchain precompiled native ELF binary deployments.
type Provider struct{}

var _ runtimes.RuntimeProvider = (*Provider)(nil)

// NewProvider returns a new Go RuntimeProvider.
func NewProvider() *Provider {
	return &Provider{}
}

func (p *Provider) ID() runtimes.ProviderID {
	return runtimes.ProviderGo
}

func (p *Provider) SupportedDistros() []runtimes.DistroCompatibilityMatrix {
	return common.Tier1Distros(runtimes.ProviderGo, "1.22.0", "")
}

func (p *Provider) DetectInstalledVersions(ctx context.Context, node runtimes.NodeClient) ([]runtimes.InstalledVersion, error) {
	if node == nil {
		return nil, fmt.Errorf("%w: node client is required", runtimes.ErrInvalidInput)
	}

	seen := make(map[string]runtimes.InstalledVersion)

	// Scan coexisting /opt/runtimes/go/<ver> installations using argv-only ls.
	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"ls", "-1", runtimesGoRoot},
		TimeoutSeconds: 10,
	})
	if err != nil {
		return nil, err
	}
	if res.ExitCode == 0 {
		for _, line := range strings.Split(res.Stdout, "\n") {
			ver := strings.TrimSpace(line)
			if ver == "" {
				continue
			}
			if common.ValidateSafeVersion(ver) != nil {
				continue
			}
			installDir := filepath.Join(runtimesGoRoot, ver)
			binPath := filepath.Join(installDir, "bin", "go")
			exists, existErr := node.FileExists(ctx, binPath)
			if existErr != nil {
				return nil, existErr
			}
			if !exists {
				continue
			}
			seen[ver] = runtimes.InstalledVersion{
				ProviderID: runtimes.ProviderGo,
				Version:    ver,
				BinaryPath: binPath,
				InstallDir: installDir,
			}
		}
	}

	// Fallback / supplementary detection via `go version` on PATH.
	verRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"go", "version"},
		TimeoutSeconds: 10,
	})
	if err != nil {
		return nil, err
	}
	if verRes.ExitCode == 0 {
		if m := goVersionOutputRe.FindStringSubmatch(verRes.Stdout + "\n" + verRes.Stderr); len(m) == 2 {
			ver := m[1]
			if _, ok := seen[ver]; !ok {
				seen[ver] = runtimes.InstalledVersion{
					ProviderID: runtimes.ProviderGo,
					Version:    ver,
					BinaryPath: filepath.Join(runtimesGoRoot, ver, "bin", "go"),
					InstallDir: filepath.Join(runtimesGoRoot, ver),
				}
			}
		}
	}

	out := make([]runtimes.InstalledVersion, 0, len(seen))
	for _, v := range seen {
		out = append(out, v)
	}
	sortInstalledDesc(out)
	if len(out) > 0 {
		out[0].IsDefault = true
	}
	return out, nil
}

func (p *Provider) DiscoverAvailableVersions(_ context.Context, channel runtimes.VersionChannel) ([]runtimes.AvailableVersion, error) {
	return common.FilterAvailableByChannel(catalog, channel), nil
}

func (p *Provider) isAvailable(version string) bool {
	for _, v := range catalog {
		if v.Version == version {
			return true
		}
	}
	return false
}

func (p *Provider) InstallVersion(ctx context.Context, node runtimes.NodeClient, version string, _ runtimes.InstallOptions) (runtimes.InstallResult, error) {
	if node == nil {
		return runtimes.InstallResult{}, fmt.Errorf("%w: node client is required", runtimes.ErrInvalidInput)
	}
	if err := common.ValidateSafeVersion(version); err != nil {
		return runtimes.InstallResult{}, err
	}
	if !p.isAvailable(version) {
		return runtimes.InstallResult{}, fmt.Errorf("%w: %s", runtimes.ErrUnsupportedVersion, version)
	}

	osInfo, err := node.OSInfo(ctx)
	if err != nil {
		return runtimes.InstallResult{}, err
	}
	if !p.ReportCompatibility(osInfo).Supported {
		return runtimes.InstallResult{}, fmt.Errorf("%w: %s %s", runtimes.ErrUnsupportedDistro, osInfo.ID, osInfo.VersionID)
	}

	installDir := filepath.Join(runtimesGoRoot, version)
	binPath := filepath.Join(installDir, "bin", "go")
	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"mkdir", "-p", installDir},
		TimeoutSeconds: 30,
	})
	if err != nil {
		return runtimes.InstallResult{}, err
	}
	if res.ExitCode != 0 {
		return runtimes.InstallResult{}, fmt.Errorf("prepare Go runtime directory %s failed (exit %d): %s", installDir, res.ExitCode, strings.TrimSpace(res.Stderr))
	}

	goArch := "amd64"
	if strings.EqualFold(osInfo.Arch, "arm64") || strings.EqualFold(osInfo.Arch, "aarch64") {
		goArch = "arm64"
	}
	downloadURL := fmt.Sprintf("https://go.dev/dl/go%s.linux-%s.tar.gz", version, goArch)
	tmpArchive := fmt.Sprintf("/tmp/hosting-panel-rt-go-%s.tar.gz", version)

	dlRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"curl", "-fsSL", downloadURL, "-o", tmpArchive},
		TimeoutSeconds: 600,
	})
	if err != nil {
		return runtimes.InstallResult{}, err
	}
	if dlRes.ExitCode != 0 {
		return runtimes.InstallResult{}, fmt.Errorf("download Go %s failed (exit %d): %s", version, dlRes.ExitCode, strings.TrimSpace(dlRes.Stderr))
	}
	defer func() {
		_, _ = node.RunCommand(context.Background(), runtimes.CommandRequest{
			Command:        []string{"rm", "-f", tmpArchive},
			TimeoutSeconds: 15,
		})
	}()

	tarRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"tar", "-xzf", tmpArchive, "--strip-components=1", "-C", installDir},
		TimeoutSeconds: 300,
	})
	if err != nil {
		return runtimes.InstallResult{}, err
	}
	if tarRes.ExitCode != 0 {
		return runtimes.InstallResult{}, fmt.Errorf("extract Go %s into %s failed (exit %d): %s", version, installDir, tarRes.ExitCode, strings.TrimSpace(tarRes.Stderr))
	}

	verifyRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{binPath, "version"},
		TimeoutSeconds: 30,
	})
	if err != nil {
		return runtimes.InstallResult{}, err
	}
	if verifyRes.ExitCode != 0 {
		return runtimes.InstallResult{}, fmt.Errorf("verify Go binary %s failed (exit %d): %s", binPath, verifyRes.ExitCode, strings.TrimSpace(verifyRes.Stderr))
	}

	return runtimes.InstallResult{
		ProviderID:  runtimes.ProviderGo,
		Version:     version,
		BinaryPath:  binPath,
		InstallDir:  installDir,
		InstalledAt: time.Now().UTC(),
	}, nil
}

func (p *Provider) UninstallVersion(ctx context.Context, node runtimes.NodeClient, version string, _ runtimes.UninstallOptions) error {
	if node == nil {
		return fmt.Errorf("%w: node client is required", runtimes.ErrInvalidInput)
	}
	if err := common.ValidateSafeVersion(version); err != nil {
		return err
	}
	installed, err := p.DetectInstalledVersions(ctx, node)
	if err != nil {
		return err
	}
	found := false
	for _, v := range installed {
		if v.Version == version {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("%w: %s", runtimes.ErrVersionNotInstalled, version)
	}

	installDir := filepath.Join(runtimesGoRoot, version)
	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"rm", "-rf", installDir},
		TimeoutSeconds: 30,
	})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("remove Go runtime directory %s failed (exit %d): %s", installDir, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

func (p *Provider) UpgradeVersion(ctx context.Context, node runtimes.NodeClient, fromVersion, toVersion string, opts runtimes.UpgradeOptions) (runtimes.UpgradeResult, error) {
	if node == nil {
		return runtimes.UpgradeResult{}, fmt.Errorf("%w: node client is required", runtimes.ErrInvalidInput)
	}
	if err := common.ValidateSafeVersion(fromVersion); err != nil {
		return runtimes.UpgradeResult{}, err
	}
	if err := common.ValidateSafeVersion(toVersion); err != nil {
		return runtimes.UpgradeResult{}, err
	}
	if !p.isAvailable(toVersion) {
		return runtimes.UpgradeResult{}, fmt.Errorf("%w: %s", runtimes.ErrUnsupportedVersion, toVersion)
	}
	installed, err := p.DetectInstalledVersions(ctx, node)
	if err != nil {
		return runtimes.UpgradeResult{}, err
	}
	found := false
	for _, v := range installed {
		if v.Version == fromVersion {
			found = true
			break
		}
	}
	if !found {
		return runtimes.UpgradeResult{}, fmt.Errorf("%w: %s", runtimes.ErrVersionNotInstalled, fromVersion)
	}

	instRes, err := p.InstallVersion(ctx, node, toVersion, runtimes.InstallOptions{
		Channel:         opts.Channel,
		SetDefault:      opts.SetDefault,
		VerifySignature: opts.VerifySignature,
	})
	if err != nil {
		return runtimes.UpgradeResult{}, err
	}
	if !opts.KeepPrevious && fromVersion != toVersion {
		if err := p.UninstallVersion(ctx, node, fromVersion, runtimes.UninstallOptions{}); err != nil {
			return runtimes.UpgradeResult{}, err
		}
	}

	return runtimes.UpgradeResult{
		ProviderID:  runtimes.ProviderGo,
		FromVersion: fromVersion,
		ToVersion:   toVersion,
		BinaryPath:  instRes.BinaryPath,
		UpgradedAt:  time.Now().UTC(),
	}, nil
}

func (p *Provider) ReportCompatibility(osInfo runtimes.OSReleaseInfo) runtimes.CompatibilityReport {
	return common.ReportTier1Compatibility(runtimes.ProviderGo, osInfo, recommendedVersion)
}

func (p *Provider) ValidateRequirements(_ context.Context, spec runtimes.AppSpec, hostState runtimes.HostState) (runtimes.ValidationReport, error) {
	var issues []runtimes.ValidationIssue
	var warnings []string

	if spec.ProviderID != runtimes.ProviderGo {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "PROVIDER_MISMATCH",
			Field:    "provider_id",
			Message:  fmt.Sprintf("expected provider %q, got %q", runtimes.ProviderGo, spec.ProviderID),
			Severity: "error",
		})
	}

	compat := p.ReportCompatibility(hostState.OS)
	if !compat.Supported {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "UNSUPPORTED_OS",
			Field:    "host_state.os",
			Message:  strings.Join(compat.Blockers, "; "),
			Severity: "error",
		})
	}

	if spec.AppID != "" {
		if err := common.ValidateNoInjection("app_id", spec.AppID); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_APP_ID",
				Field:    "app_id",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}

	if err := common.ValidateServerNames(spec.Domains); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_DOMAIN",
			Field:    "domains",
			Message:  err.Error(),
			Severity: "error",
		})
	}

	if spec.Framework != "" {
		if err := common.ValidateNoInjection("framework", spec.Framework); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_FRAMEWORK",
				Field:    "framework",
				Message:  err.Error(),
				Severity: "error",
			})
		} else if _, ok := knownFrameworks[strings.ToLower(strings.TrimSpace(spec.Framework))]; !ok {
			warnings = append(warnings, fmt.Sprintf("unrecognized Go framework %q; treating as generic Go service", spec.Framework))
		}
	}

	if len(spec.InstallCommand) > 0 {
		if err := common.ValidateArgv("install_command", spec.InstallCommand); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_INSTALL_COMMAND",
				Field:    "install_command",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if len(spec.BuildCommand) > 0 {
		if err := common.ValidateArgv("build_command", spec.BuildCommand); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_BUILD_COMMAND",
				Field:    "build_command",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if len(spec.StartCommand) > 0 {
		if err := common.ValidateArgv("start_command", spec.StartCommand); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_START_COMMAND",
				Field:    "start_command",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}

	if spec.WorkingDir != "" {
		if err := common.ValidateRelativeSubdir("working_dir", spec.WorkingDir); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_WORKING_DIR",
				Field:    "working_dir",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}

	mode, err := resolveArtifactMode(spec)
	if err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_ARTIFACT_MODE",
			Field:    "options.artifact_mode",
			Message:  err.Error(),
			Severity: "error",
		})
	} else if mode == "source" {
		// Source builds strictly require a Go toolchain installed on the host.
		var goInstalls []runtimes.InstalledVersion
		for _, rt := range hostState.InstalledRuntimes {
			if rt.ProviderID == runtimes.ProviderGo {
				goInstalls = append(goInstalls, rt)
			}
		}
		if len(goInstalls) == 0 {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "MISSING_GO_TOOLCHAIN",
				Field:    "host_state.installed_runtimes",
				Message:  "Go source build requires a Go toolchain installed on the host; use options.artifact_mode=prebuilt_binary for zero-toolchain deployments",
				Severity: "error",
			})
		} else if spec.RuntimeVersion != "" && !hasMatchingGoVersion(goInstalls, spec.RuntimeVersion) {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "GO_VERSION_NOT_INSTALLED",
				Field:    "runtime_version",
				Message:  fmt.Sprintf("requested Go version %q is not installed on host", spec.RuntimeVersion),
				Severity: "error",
			})
		}
	}
	// Note: mode == "prebuilt_binary" intentionally succeeds with zero Go toolchain installed.

	if goos := strings.TrimSpace(spec.Options["goos"]); goos != "" {
		if _, ok := validGOOS[goos]; !ok {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_GOOS",
				Field:    "options.goos",
				Message:  fmt.Sprintf("unsupported GOOS %q", goos),
				Severity: "error",
			})
		}
	}
	if goarch := strings.TrimSpace(spec.Options["goarch"]); goarch != "" {
		if _, ok := validGOARCH[goarch]; !ok {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_GOARCH",
				Field:    "options.goarch",
				Message:  fmt.Sprintf("unsupported GOARCH %q", goarch),
				Severity: "error",
			})
		}
	}
	if cgo := strings.TrimSpace(spec.Options["cgo_enabled"]); cgo != "" && cgo != "0" && cgo != "1" {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_CGO_ENABLED",
			Field:    "options.cgo_enabled",
			Message:  fmt.Sprintf("options.cgo_enabled must be \"0\" or \"1\", got %q", cgo),
			Severity: "error",
		})
	}
	if mainPkg := strings.TrimSpace(spec.Options["main_package"]); mainPkg != "" {
		if err := validateBuildTarget("main_package", mainPkg); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_MAIN_PACKAGE",
				Field:    "options.main_package",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if binName := strings.TrimSpace(spec.Options["binary_name"]); binName != "" {
		if err := validateBinaryName(binName); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_BINARY_NAME",
				Field:    "options.binary_name",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if binPath := strings.TrimSpace(spec.Options["binary_path"]); binPath != "" {
		if err := validateOptionBinaryPath(binPath); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_BINARY_PATH",
				Field:    "options.binary_path",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if sched := spec.Options["timer_schedule"]; sched != "" {
		if err := common.ValidateNoInjection("timer_schedule", sched); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_TIMER_SCHEDULE",
				Field:    "options.timer_schedule",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if _, err := common.ParseExtraHeaders(spec.Options); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_EXTRA_HEADERS",
			Field:    "options.extra_headers",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if _, err := common.ParseStaticLocations(spec.Options); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_STATIC_LOCATIONS",
			Field:    "options.static_locations",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if _, err := common.ParseOptionalBool(spec.Options, "tls_enabled", false); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_TLS_ENABLED",
			Field:    "options.tls_enabled",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if _, err := common.ParseOptionalBool(spec.Options, "force_https", false); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_FORCE_HTTPS",
			Field:    "options.force_https",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if _, err := common.ParseOptionalBool(spec.Options, "websocket_enabled", false); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_WEBSOCKET_ENABLED",
			Field:    "options.websocket_enabled",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if _, err := common.ParseOptionalBool(spec.Options, "grpc_enabled", false); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_GRPC_ENABLED",
			Field:    "options.grpc_enabled",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if _, err := common.ParseOptionalInt(spec.Options, "rate_limit_rps", 0, 0, 100000); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_RATE_LIMIT",
			Field:    "options.rate_limit_rps",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if _, err := common.ParseOptionalInt(spec.Options, "proxy_read_timeout_sec", 60, 1, 3600); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_PROXY_TIMEOUT",
			Field:    "options.proxy_read_timeout_sec",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if _, err := common.ParseOptionalInt(spec.Options, "client_max_body_size_mb", 20, 1, 10240); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_CLIENT_MAX_BODY",
			Field:    "options.client_max_body_size_mb",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if _, err := common.ParseOptionalInt(spec.Options, "timeout_stop_sec", 30, 5, 300); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_TIMEOUT_STOP_SEC",
			Field:    "options.timeout_stop_sec",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if hp := strings.TrimSpace(spec.Options["health_path"]); hp != "" {
		if !strings.HasPrefix(hp, "/") || strings.ContainsAny(hp, " \t") || common.ValidateNoInjection("health_path", hp) != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_HEALTH_PATH",
				Field:    "options.health_path",
				Message:  fmt.Sprintf("invalid health_path %q", hp),
				Severity: "error",
			})
		}
	}

	return runtimes.ValidationReport{
		Valid:    len(issues) == 0,
		Issues:   issues,
		Warnings: warnings,
	}, nil
}

func (p *Provider) ConfigureEnvironment(_ context.Context, app runtimes.AppContext) (runtimes.EnvConfigResult, error) {
	mode, err := resolveArtifactMode(app.Spec)
	if err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	if _, err := common.ParseExtraHeaders(app.Spec.Options); err != nil {
		return runtimes.EnvConfigResult{}, err
	}

	env := map[string]string{
		"APP_ENV": "production",
	}
	if !app.Spec.IsWorker && app.Spec.Port > 0 {
		env["PORT"] = strconv.Itoa(app.Spec.Port)
	}

	switch strings.ToLower(strings.TrimSpace(app.Spec.Framework)) {
	case "gin":
		env["GIN_MODE"] = "release"
	case "fiber":
		env["FIBER_PREFORK"] = "false"
	case "beego":
		env["BEEGO_RUNMODE"] = "prod"
	}

	var runtimeBinDir string
	if mode == "source" {
		sharedDir := resolveSharedDir(app)
		env["GOMODCACHE"] = filepath.Join(sharedDir, "gomodcache")
		env["GOCACHE"] = filepath.Join(sharedDir, "gocache")
		env["GOPATH"] = filepath.Join(sharedDir, "gopath")

		cgo := strings.TrimSpace(app.Spec.Options["cgo_enabled"])
		if cgo == "" {
			cgo = "0"
		}
		if cgo != "0" && cgo != "1" {
			return runtimes.EnvConfigResult{}, fmt.Errorf("%w: invalid cgo_enabled %q", runtimes.ErrInvalidInput, cgo)
		}
		env["CGO_ENABLED"] = cgo

		if goos := strings.TrimSpace(app.Spec.Options["goos"]); goos != "" {
			if _, ok := validGOOS[goos]; !ok {
				return runtimes.EnvConfigResult{}, fmt.Errorf("%w: unsupported GOOS %q", runtimes.ErrInvalidInput, goos)
			}
			env["GOOS"] = goos
		}
		if goarch := strings.TrimSpace(app.Spec.Options["goarch"]); goarch != "" {
			if _, ok := validGOARCH[goarch]; !ok {
				return runtimes.EnvConfigResult{}, fmt.Errorf("%w: unsupported GOARCH %q", runtimes.ErrInvalidInput, goarch)
			}
			env["GOARCH"] = goarch
		}

		ver := strings.TrimSpace(app.Spec.RuntimeVersion)
		if ver == "" {
			ver = recommendedVersion
		}
		if err := common.ValidateSafeVersion(ver); err != nil {
			return runtimes.EnvConfigResult{}, err
		}
		runtimeBinDir = filepath.Join(runtimesGoRoot, ver, "bin")
	}

	return runtimes.EnvConfigResult{
		Environment:   env,
		RuntimeBinDir: runtimeBinDir,
	}, nil
}

func (p *Provider) BuildApplication(ctx context.Context, app runtimes.AppContext, releaseDir string, logs runtimes.LogSink) (runtimes.BuildArtifact, error) {
	if err := common.ValidateAbsolutePath("release_dir", releaseDir); err != nil {
		return runtimes.BuildArtifact{}, err
	}
	if app.Spec.WorkingDir != "" {
		if err := common.ValidateRelativeSubdir("working_dir", app.Spec.WorkingDir); err != nil {
			return runtimes.BuildArtifact{}, err
		}
	}
	mode, err := resolveArtifactMode(app.Spec)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}

	binPath, err := resolveBinaryPath(app.Spec, releaseDir)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}

	metadata := map[string]string{
		"artifact_mode": mode,
		"framework":     strings.ToLower(strings.TrimSpace(app.Spec.Framework)),
	}
	if sched := strings.TrimSpace(app.Spec.Options["timer_schedule"]); sched != "" {
		if err := common.ValidateNoInjection("timer_schedule", sched); err != nil {
			return runtimes.BuildArtifact{}, err
		}
		shortID := sanitizeUnitToken(app.Spec.ShortID, app.Spec.AppID)
		metadata["systemd_timer"] = "true"
		metadata["timer_schedule"] = sched
		metadata["timer_unit"] = "app-" + shortID + ".timer"
	}

	targetGOOS := strings.TrimSpace(app.Spec.Options["goos"])
	if mode == "source" {
		if app.Node == nil {
			return runtimes.BuildArtifact{}, fmt.Errorf("%w: node client is required for Go source build", runtimes.ErrInvalidInput)
		}

		ver := strings.TrimSpace(app.Spec.RuntimeVersion)
		if ver == "" {
			if detected, detErr := p.DetectInstalledVersions(ctx, app.Node); detErr == nil && len(detected) > 0 {
				ver = detected[0].Version
			} else {
				ver = recommendedVersion
			}
		}
		if err := common.ValidateSafeVersion(ver); err != nil {
			return runtimes.BuildArtifact{}, err
		}

		goBin := filepath.Join(runtimesGoRoot, ver, "bin", "go")
		exists, err := app.Node.FileExists(ctx, goBin)
		if err != nil {
			return runtimes.BuildArtifact{}, err
		}
		if !exists {
			return runtimes.BuildArtifact{}, fmt.Errorf("%w: Go toolchain %s not found at %s", runtimes.ErrVersionNotInstalled, ver, goBin)
		}

		workDir := releaseDir
		if app.Spec.WorkingDir != "" && app.Spec.WorkingDir != "." {
			workDir = filepath.Join(releaseDir, app.Spec.WorkingDir)
		}

		hasGoMod, err := app.Node.FileExists(ctx, filepath.Join(workDir, "go.mod"))
		if err != nil {
			return runtimes.BuildArtifact{}, err
		}
		if hasGoMod {
			metadata["go_mod_detected"] = "true"
			if logs != nil {
				_ = logs.WriteLog("stdout", []byte("detected go.mod in "+workDir+"\n"))
			}
		} else if len(app.Spec.BuildCommand) == 0 {
			return runtimes.BuildArtifact{}, fmt.Errorf("%w: go.mod not found in %s", runtimes.ErrInvalidInput, workDir)
		}

		sharedDir := resolveSharedDir(app)
		goModCache := filepath.Join(sharedDir, "gomodcache")
		goCache := filepath.Join(sharedDir, "gocache")
		goPath := filepath.Join(sharedDir, "gopath")
		cgo := strings.TrimSpace(app.Spec.Options["cgo_enabled"])
		if cgo == "" {
			cgo = "0"
		}
		if cgo != "0" && cgo != "1" {
			return runtimes.BuildArtifact{}, fmt.Errorf("%w: invalid cgo_enabled %q", runtimes.ErrInvalidInput, cgo)
		}

		buildEnv := map[string]string{
			"GOMODCACHE":  goModCache,
			"GOCACHE":     goCache,
			"GOPATH":      goPath,
			"CGO_ENABLED": cgo,
		}
		if targetGOOS != "" {
			if _, ok := validGOOS[targetGOOS]; !ok {
				return runtimes.BuildArtifact{}, fmt.Errorf("%w: unsupported GOOS %q", runtimes.ErrInvalidInput, targetGOOS)
			}
			buildEnv["GOOS"] = targetGOOS
			metadata["goos"] = targetGOOS
		}
		if targetGOARCH := strings.TrimSpace(app.Spec.Options["goarch"]); targetGOARCH != "" {
			if _, ok := validGOARCH[targetGOARCH]; !ok {
				return runtimes.BuildArtifact{}, fmt.Errorf("%w: unsupported GOARCH %q", runtimes.ErrInvalidInput, targetGOARCH)
			}
			buildEnv["GOARCH"] = targetGOARCH
			metadata["goarch"] = targetGOARCH
		}
		metadata["gomodcache"] = goModCache

		if len(app.Spec.InstallCommand) > 0 {
			if err := common.ValidateArgv("install_command", app.Spec.InstallCommand); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			if err := runCommandWithEnv(ctx, app.Node, workDir, app.Spec.InstallCommand, buildEnv, logs); err != nil {
				return runtimes.BuildArtifact{}, err
			}
		}

		var buildCmd []string
		if len(app.Spec.BuildCommand) > 0 {
			if err := common.ValidateArgv("build_command", app.Spec.BuildCommand); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			buildCmd = append([]string(nil), app.Spec.BuildCommand...)
		} else {
			mainPkg := strings.TrimSpace(app.Spec.Options["main_package"])
			if mainPkg == "" {
				mainPkg = "."
			}
			if err := validateBuildTarget("main_package", mainPkg); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			buildCmd = []string{goBin, "build", "-ldflags=-s -w", "-o", binPath, mainPkg}
		}

		if err := runCommandWithEnv(ctx, app.Node, workDir, buildCmd, buildEnv, logs); err != nil {
			return runtimes.BuildArtifact{}, err
		}
	} else if logs != nil {
		_ = logs.WriteLog("stdout", []byte("prebuilt Go binary mode: skipping Go toolchain build\n"))
	}

	requireELF := targetGOOS == "" || targetGOOS == "linux"
	digest, sizeBytes, elfVerified, err := verifyBinaryArtifact(ctx, app.Node, binPath, requireELF)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}
	if elfVerified {
		metadata["elf_verified"] = "true"
	}

	return runtimes.BuildArtifact{
		ReleaseDir:   releaseDir,
		ArtifactPath: binPath,
		SHA256:       digest,
		SizeBytes:    sizeBytes,
		EntryPoint:   []string{binPath},
		Metadata:     metadata,
	}, nil
}

func (p *Provider) ProvisionService(_ context.Context, app runtimes.AppContext, release runtimes.ReleaseContext) (runtimes.ServiceUnitSpec, error) {
	if err := common.ValidateNoInjection("app_id", app.Spec.AppID); err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	if release.ReleaseDir != "" {
		if err := common.ValidateAbsolutePath("release.release_dir", release.ReleaseDir); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
	}

	var execStart []string
	switch {
	case len(app.Spec.StartCommand) > 0:
		if err := common.ValidateArgv("start_command", app.Spec.StartCommand); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
		execStart = append([]string(nil), app.Spec.StartCommand...)
	case len(release.Artifact.EntryPoint) > 0:
		if err := common.ValidateArgv("entry_point", release.Artifact.EntryPoint); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
		execStart = append([]string(nil), release.Artifact.EntryPoint...)
	case release.Artifact.ArtifactPath != "":
		if err := common.ValidateAbsolutePath("artifact_path", release.Artifact.ArtifactPath); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
		execStart = []string{release.Artifact.ArtifactPath}
	default:
		baseDir := release.ReleaseDir
		if baseDir == "" {
			baseDir = filepath.Join(app.AppDir, "current")
		}
		binPath, err := resolveBinaryPath(app.Spec, baseDir)
		if err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
		execStart = []string{binPath}
	}

	unitName := serviceUnitName(app.Spec)
	serviceType := "simple"
	restartPolicy := "on-failure"
	if sched := strings.TrimSpace(app.Spec.Options["timer_schedule"]); sched != "" {
		if err := common.ValidateNoInjection("timer_schedule", sched); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
		serviceType = "oneshot"
		restartPolicy = "no"
	}

	memMax := app.Spec.MemoryMaxMB
	if memMax <= 0 {
		memMax = 256
	}
	memHigh := (memMax * 85) / 100
	if memHigh <= 0 {
		memHigh = memMax
	}
	cpuQuota := app.Spec.CPUQuotaPct
	if cpuQuota <= 0 {
		cpuQuota = 100
	}
	timeoutStop, err := common.ParseOptionalInt(app.Spec.Options, "timeout_stop_sec", 30, 5, 300)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	port := app.Spec.Port
	if app.Spec.IsWorker {
		port = 0
	}

	workDir := filepath.Join(app.AppDir, "current")
	if app.AppDir == "" {
		workDir = release.ReleaseDir
	}

	return runtimes.ServiceUnitSpec{
		UnitName:              unitName,
		Description:           fmt.Sprintf("Hosting Panel Go App %s", app.Spec.AppID),
		ServiceType:           serviceType,
		WorkingDir:            workDir,
		ExecStart:             execStart,
		EnvironmentFile:       app.SecretsPath,
		Username:              app.Username,
		GroupName:             app.GroupName,
		Port:                  port,
		CPUQuotaPercent:       cpuQuota,
		MemoryHighMB:          memHigh,
		MemoryMaxMB:           memMax,
		TasksMax:              256,
		RestartPolicy:         restartPolicy,
		RestartSec:            2,
		StartLimitIntervalSec: 60,
		StartLimitBurst:       5,
		TimeoutStopSec:        timeoutStop,
	}, nil
}

// BuildTimerSpec constructs a validated systemd.timer specification for
// scheduled Go executables configured with options["timer_schedule"].
func (p *Provider) BuildTimerSpec(app runtimes.AppContext) (TimerUnitSpec, error) {
	if strings.TrimSpace(app.Spec.AppID) == "" {
		return TimerUnitSpec{}, fmt.Errorf("%w: app_id is required", runtimes.ErrInvalidInput)
	}
	if err := common.ValidateNoInjection("app_id", app.Spec.AppID); err != nil {
		return TimerUnitSpec{}, err
	}
	sched := strings.TrimSpace(app.Spec.Options["timer_schedule"])
	if sched == "" {
		return TimerUnitSpec{}, fmt.Errorf("%w: options.timer_schedule is required", runtimes.ErrInvalidInput)
	}
	if err := common.ValidateNoInjection("timer_schedule", sched); err != nil {
		return TimerUnitSpec{}, err
	}
	persistent, err := common.ParseOptionalBool(app.Spec.Options, "timer_persistent", true)
	if err != nil {
		return TimerUnitSpec{}, err
	}
	randDelay, err := common.ParseOptionalInt(app.Spec.Options, "timer_randomized_delay_sec", 0, 0, 3600)
	if err != nil {
		return TimerUnitSpec{}, err
	}
	shortID := sanitizeUnitToken(app.Spec.ShortID, app.Spec.AppID)
	return TimerUnitSpec{
		UnitName:           "app-" + shortID + ".timer",
		ServiceUnit:        serviceUnitName(app.Spec),
		Description:        fmt.Sprintf("Scheduled timer for Go app %s", app.Spec.AppID),
		OnCalendar:         sched,
		Persistent:         persistent,
		RandomizedDelaySec: randDelay,
	}, nil
}

func (p *Provider) GenerateNginxConfig(_ context.Context, app runtimes.AppContext, upstream runtimes.UpstreamTarget) (runtimes.NginxSiteSpec, error) {
	// Generic Go workers/daemons do not expose an HTTP vhost.
	if app.Spec.IsWorker {
		return runtimes.NginxSiteSpec{}, nil
	}

	if err := common.ValidateNoInjection("app_id", app.Spec.AppID); err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	if err := common.ValidateServerNames(app.Spec.Domains); err != nil {
		return runtimes.NginxSiteSpec{}, err
	}

	resolvedUpstream, err := resolveHTTPUpstream(app, upstream)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}

	tlsEnabled, err := common.ParseOptionalBool(app.Spec.Options, "tls_enabled", false)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	forceHTTPS, err := common.ParseOptionalBool(app.Spec.Options, "force_https", tlsEnabled)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	wsEnabled, err := common.ParseOptionalBool(app.Spec.Options, "websocket_enabled", false)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	grpcEnabled, err := common.ParseOptionalBool(app.Spec.Options, "grpc_enabled", false)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	readTimeoutSec, err := common.ParseOptionalInt(app.Spec.Options, "proxy_read_timeout_sec", 60, 1, 3600)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	clientMaxBodyMB, err := common.ParseOptionalInt(app.Spec.Options, "client_max_body_size_mb", 20, 1, 10240)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	rateLimitRPS, err := common.ParseOptionalInt(app.Spec.Options, "rate_limit_rps", 0, 0, 100000)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}

	extraHeaders, err := common.ParseExtraHeaders(app.Spec.Options)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	staticLocations, err := common.ParseStaticLocations(app.Spec.Options)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}

	return runtimes.NginxSiteSpec{
		AppID:               app.Spec.AppID,
		ServerNames:         append([]string(nil), app.Spec.Domains...),
		Upstream:            resolvedUpstream,
		TLSEnabled:          tlsEnabled,
		ForceHTTPS:          forceHTTPS,
		WebSocketEnabled:    wsEnabled,
		GRPCEnabled:         grpcEnabled,
		StaticLocations:     staticLocations,
		ExtraHeaders:        extraHeaders,
		ProxyReadTimeoutSec: readTimeoutSec,
		ClientMaxBodySizeMB: clientMaxBodyMB,
		RateLimitRPS:        rateLimitRPS,
	}, nil
}

func (p *Provider) GetHealthProbeDefaults(app runtimes.AppContext) runtimes.HealthProbeConfig {
	if app.Spec.IsWorker {
		return runtimes.HealthProbeConfig{
			Type:             runtimes.ProbeCommand,
			Command:          []string{"systemctl", "is-active", "--quiet", serviceUnitName(app.Spec)},
			Interval:         30 * time.Second,
			Timeout:          5 * time.Second,
			StartupGrace:     5 * time.Second,
			FailureThreshold: 3,
		}
	}
	port := app.Spec.Port
	if port <= 0 {
		port = 8080
	}
	grpcEnabled, _ := common.ParseOptionalBool(app.Spec.Options, "grpc_enabled", false)
	if grpcEnabled {
		return runtimes.HealthProbeConfig{
			Type:             runtimes.ProbeTCP,
			Port:             port,
			Interval:         15 * time.Second,
			Timeout:          3 * time.Second,
			StartupGrace:     5 * time.Second,
			FailureThreshold: 3,
		}
	}
	healthPath := strings.TrimSpace(app.Spec.Options["health_path"])
	if healthPath == "" || !strings.HasPrefix(healthPath, "/") || strings.ContainsAny(healthPath, " \t") || common.ValidateNoInjection("health_path", healthPath) != nil {
		healthPath = "/health"
	}
	return runtimes.HealthProbeConfig{
		Type:               runtimes.ProbeHTTP,
		Path:               healthPath,
		Port:               port,
		ExpectedStatusCode: 200,
		Interval:           15 * time.Second,
		Timeout:            3 * time.Second,
		StartupGrace:       5 * time.Second,
		FailureThreshold:   3,
	}
}

func (p *Provider) ManageLifecycle(ctx context.Context, app runtimes.AppContext, action runtimes.LifecycleAction) error {
	if err := common.ValidateLifecycleAction(action); err != nil {
		return err
	}
	if app.Node == nil {
		return nil
	}
	res, err := app.Node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"systemctl", string(action), serviceUnitName(app.Spec)},
		TimeoutSeconds: 30,
	})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("systemctl %s %s failed (exit %d): %s", action, serviceUnitName(app.Spec), res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

func (p *Provider) GetRuntimeMetrics(_ context.Context, _ runtimes.AppContext) (runtimes.RuntimeMetrics, error) {
	return runtimes.RuntimeMetrics{
		ProviderID:  runtimes.ProviderGo,
		CollectedAt: time.Now().UTC(),
	}, nil
}

func (p *Provider) PrepareRollback(ctx context.Context, app runtimes.AppContext, target runtimes.ReleaseContext) error {
	if strings.TrimSpace(target.ReleaseID) == "" {
		return fmt.Errorf("%w: target release_id is required", runtimes.ErrInvalidInput)
	}
	if target.ReleaseDir != "" {
		if err := common.ValidateAbsolutePath("target.release_dir", target.ReleaseDir); err != nil {
			return err
		}
		if app.Node != nil {
			exists, err := app.Node.FileExists(ctx, target.ReleaseDir)
			if err != nil {
				return err
			}
			if !exists {
				return fmt.Errorf("%w: rollback target release dir %s missing", runtimes.ErrNotFound, target.ReleaseDir)
			}
		}
	}
	return nil
}

// --- Helpers ---

func resolveArtifactMode(spec runtimes.AppSpec) (string, error) {
	raw := strings.ToLower(strings.TrimSpace(spec.Options["artifact_mode"]))
	switch raw {
	case "prebuilt_binary", "source":
		return raw, nil
	case "":
		if len(spec.BuildCommand) > 0 ||
			strings.TrimSpace(spec.Options["goos"]) != "" ||
			strings.TrimSpace(spec.Options["goarch"]) != "" ||
			strings.TrimSpace(spec.Options["main_package"]) != "" ||
			strings.TrimSpace(spec.Options["cgo_enabled"]) != "" {
			return "source", nil
		}
		return "prebuilt_binary", nil
	default:
		return "", fmt.Errorf("%w: unsupported artifact_mode %q (expected prebuilt_binary or source)", runtimes.ErrInvalidInput, raw)
	}
}

func hasMatchingGoVersion(installed []runtimes.InstalledVersion, requested string) bool {
	req := strings.TrimPrefix(strings.TrimSpace(requested), "v")
	if req == "" {
		return len(installed) > 0
	}
	for _, inst := range installed {
		v := strings.TrimPrefix(strings.TrimSpace(inst.Version), "v")
		if v == req || strings.HasPrefix(v, req+".") {
			return true
		}
	}
	return false
}

func resolveSharedDir(app runtimes.AppContext) string {
	if strings.TrimSpace(app.SharedDir) != "" {
		return app.SharedDir
	}
	if strings.TrimSpace(app.AppDir) != "" {
		return filepath.Join(app.AppDir, "shared")
	}
	return filepath.Join("/srv/apps", sanitizeUnitToken(app.Spec.ShortID, app.Spec.AppID), "shared")
}

func defaultBinaryName(spec runtimes.AppSpec) string {
	if bn := strings.TrimSpace(spec.Options["binary_name"]); bn != "" {
		return bn
	}
	if name := strings.TrimSpace(spec.Name); name != "" && safeIdentRe.MatchString(name) {
		return name
	}
	return "app"
}

func validateBinaryName(name string) error {
	if err := common.ValidateNoInjection("binary_name", name); err != nil {
		return err
	}
	if strings.ContainsAny(name, "/\\ \t") || !safeIdentRe.MatchString(name) {
		return fmt.Errorf("%w: invalid binary_name %q", runtimes.ErrInvalidInput, name)
	}
	return nil
}

func validateOptionBinaryPath(p string) error {
	if filepath.IsAbs(p) {
		return common.ValidateAbsolutePath("binary_path", p)
	}
	return common.ValidateRelativeSubdir("binary_path", p)
}

func validateBuildTarget(field, target string) error {
	if strings.HasPrefix(target, "-") {
		return fmt.Errorf("%w: %s must not start with '-'", runtimes.ErrInvalidInput, field)
	}
	return common.ValidateRelativeSubdir(field, target)
}

func resolveBinaryPath(spec runtimes.AppSpec, releaseDir string) (string, error) {
	cleanRel := filepath.Clean(releaseDir)
	if rawPath := strings.TrimSpace(spec.Options["binary_path"]); rawPath != "" {
		if err := validateOptionBinaryPath(rawPath); err != nil {
			return "", err
		}
		var joined string
		if filepath.IsAbs(rawPath) {
			joined = filepath.Clean(rawPath)
		} else {
			joined = filepath.Clean(filepath.Join(cleanRel, rawPath))
		}
		rel, err := filepath.Rel(cleanRel, joined)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("%w: binary_path %q escapes release directory", runtimes.ErrInvalidInput, rawPath)
		}
		return joined, nil
	}
	binName := defaultBinaryName(spec)
	if err := validateBinaryName(binName); err != nil {
		return "", err
	}
	return filepath.Join(cleanRel, binName), nil
}

func verifyBinaryArtifact(ctx context.Context, node runtimes.NodeClient, binaryPath string, requireELF bool) (string, int64, bool, error) {
	// When a NodeClient is supplied, ALWAYS inspect the binary on the target node
	// and never read from the control-plane local filesystem.
	if node != nil {
		exists, err := node.FileExists(ctx, binaryPath)
		if err != nil {
			return "", 0, false, err
		}
		if !exists {
			return "", 0, false, fmt.Errorf("%w: Go binary not found at %s", runtimes.ErrNotFound, binaryPath)
		}

		if requireELF {
			odRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
				Command:        []string{"od", "-An", "-tx1", "-N", "20", binaryPath},
				TimeoutSeconds: 15,
			})
			if err != nil {
				return "", 0, false, err
			}
			if odRes.ExitCode != 0 {
				return "", 0, false, fmt.Errorf("%w: ELF header inspection failed for %s (exit %d)", runtimes.ErrInvalidInput, binaryPath, odRes.ExitCode)
			}
			hdr, err := parseOdHexBytes(odRes.Stdout)
			if err != nil {
				return "", 0, false, fmt.Errorf("%w: %s invalid ELF header output: %v", runtimes.ErrInvalidInput, binaryPath, err)
			}
			if err := verifyELFBinaryBytes(hdr); err != nil {
				return "", 0, false, fmt.Errorf("%w: %s: %v", runtimes.ErrInvalidInput, binaryPath, err)
			}
		}

		shaRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
			Command:        []string{"sha256sum", binaryPath},
			TimeoutSeconds: 30,
		})
		if err != nil {
			return "", 0, false, err
		}
		if shaRes.ExitCode != 0 {
			return "", 0, false, fmt.Errorf("sha256sum %s failed (exit %d): %s", binaryPath, shaRes.ExitCode, strings.TrimSpace(shaRes.Stderr))
		}
		shaFields := strings.Fields(shaRes.Stdout)
		if len(shaFields) == 0 || !sha256HexRe.MatchString(shaFields[0]) {
			return "", 0, false, fmt.Errorf("%w: invalid sha256sum output %q", runtimes.ErrInvalidInput, strings.TrimSpace(shaRes.Stdout))
		}
		return strings.ToLower(shaFields[0]), 0, requireELF, nil
	}

	// Local fallback when node == nil: stream SHA-256 and read only the first 20 bytes for ELF verification.
	f, err := os.Open(binaryPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", 0, false, fmt.Errorf("%w: Go binary not found at %s", runtimes.ErrNotFound, binaryPath)
		}
		return "", 0, false, fmt.Errorf("open binary %s: %w", binaryPath, err)
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	var totalBytes int64
	if requireELF {
		var hdr [20]byte
		n, readErr := io.ReadFull(f, hdr[:])
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return "", 0, false, fmt.Errorf("read binary header %s: %w", binaryPath, readErr)
		}
		if err := verifyELFBinaryBytes(hdr[:n]); err != nil {
			return "", 0, false, err
		}
		_, _ = h.Write(hdr[:n])
		totalBytes += int64(n)
	}

	copied, err := io.Copy(h, f)
	if err != nil {
		return "", 0, false, fmt.Errorf("hash binary %s: %w", binaryPath, err)
	}
	totalBytes += copied
	return hex.EncodeToString(h.Sum(nil)), totalBytes, requireELF, nil
}

func parseOdHexBytes(out string) ([]byte, error) {
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) == 0 {
		return nil, fmt.Errorf("empty hex output")
	}
	buf := make([]byte, 0, len(fields))
	for _, f := range fields {
		if len(f) != 2 {
			return nil, fmt.Errorf("unexpected hex token %q", f)
		}
		b, err := hex.DecodeString(f)
		if err != nil || len(b) != 1 {
			return nil, fmt.Errorf("invalid hex byte %q", f)
		}
		buf = append(buf, b[0])
	}
	return buf, nil
}

func verifyELFBinaryBytes(data []byte) error {
	if len(data) < 20 {
		return fmt.Errorf("%w: binary too small (%d bytes) to be a valid ELF executable", runtimes.ErrInvalidInput, len(data))
	}
	if data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' {
		return fmt.Errorf("%w: binary does not have ELF magic header", runtimes.ErrInvalidInput)
	}
	if data[4] != 1 && data[4] != 2 {
		return fmt.Errorf("%w: unsupported ELF class %d", runtimes.ErrInvalidInput, data[4])
	}
	var eType uint16
	switch data[5] {
	case 1: // little-endian
		eType = binary.LittleEndian.Uint16(data[16:18])
	case 2: // big-endian
		eType = binary.BigEndian.Uint16(data[16:18])
	default:
		return fmt.Errorf("%w: unsupported ELF endianness %d", runtimes.ErrInvalidInput, data[5])
	}
	// Accept ET_EXEC (2) and ET_DYN (3, PIE executable).
	if eType != 2 && eType != 3 {
		return fmt.Errorf("%w: ELF file is not an executable (e_type=%d)", runtimes.ErrInvalidInput, eType)
	}
	return nil
}

func runCommandWithEnv(ctx context.Context, node runtimes.NodeClient, workDir string, argv []string, env map[string]string, logs runtimes.LogSink) error {
	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        append([]string(nil), argv...),
		WorkingDir:     workDir,
		Env:            env,
		TimeoutSeconds: 600,
	})
	if logs != nil {
		if res.Stdout != "" {
			_ = logs.WriteLog("stdout", []byte(res.Stdout))
		}
		if res.Stderr != "" {
			_ = logs.WriteLog("stderr", []byte(res.Stderr))
		}
	}
	if err != nil {
		return fmt.Errorf("go build command %q failed: %w", argv[0], err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("go build command %q exited with status %d", argv[0], res.ExitCode)
	}
	return nil
}

func resolveHTTPUpstream(app runtimes.AppContext, upstream runtimes.UpstreamTarget) (runtimes.UpstreamTarget, error) {
	if upstream.Kind == runtimes.UpstreamUnixSocket && upstream.UnixSocketPath != "" {
		if err := common.ValidateAbsolutePath("upstream_socket_path", upstream.UnixSocketPath); err != nil {
			return runtimes.UpstreamTarget{}, err
		}
		return upstream, nil
	}
	host := upstream.Host
	if host == "" {
		host = "127.0.0.1"
	}
	if err := common.ValidateHost(host); err != nil {
		return runtimes.UpstreamTarget{}, err
	}
	port := upstream.Port
	if port <= 0 {
		port = app.Spec.Port
	}
	if port < 1 || port > 65535 {
		return runtimes.UpstreamTarget{}, fmt.Errorf("%w: invalid upstream port %d", runtimes.ErrInvalidInput, port)
	}
	return runtimes.UpstreamTarget{
		Kind: runtimes.UpstreamHTTP,
		Host: host,
		Port: port,
	}, nil
}

func serviceUnitName(spec runtimes.AppSpec) string {
	token := sanitizeUnitToken(spec.ShortID, spec.AppID)
	if spec.IsWorker {
		return "app-" + token + "-worker.service"
	}
	return "app-" + token + ".service"
}

func sanitizeUnitToken(shortID, appID string) string {
	candidate := strings.TrimSpace(shortID)
	if candidate == "" {
		candidate = strings.TrimSpace(appID)
	}
	var b strings.Builder
	for _, r := range candidate {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "app"
	}
	return b.String()
}

func sortInstalledDesc(versions []runtimes.InstalledVersion) {
	sort.SliceStable(versions, func(i, j int) bool {
		return compareVersionStrings(versions[i].Version, versions[j].Version) > 0
	})
}

func compareVersionStrings(a, b string) int {
	pa := strings.Split(strings.TrimPrefix(a, "v"), ".")
	pb := strings.Split(strings.TrimPrefix(b, "v"), ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var na, nb int
		if i < len(pa) {
			na, _ = strconv.Atoi(strings.SplitN(pa[i], "-", 2)[0])
		}
		if i < len(pb) {
			nb, _ = strconv.Atoi(strings.SplitN(pb[i], "-", 2)[0])
		}
		if na != nb {
			if na < nb {
				return -1
			}
			return 1
		}
	}
	return strings.Compare(a, b)
}
