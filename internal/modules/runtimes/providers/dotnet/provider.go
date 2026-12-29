package dotnet

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	recommendedVersion = "10.0.16"
	runtimesDotNetRoot = "/opt/runtimes/dotnet"
)

var (
	aspNetRuntimeLineRe = regexp.MustCompile(`^Microsoft\.AspNetCore\.App\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[0-9A-Za-z.-]+)?)\s+\[`)
	dotnetSDKLineRe     = regexp.MustCompile(`^([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[0-9A-Za-z.-]+)?)\s+\[`)
	supportedDotNetRe   = regexp.MustCompile(`^(8|9|10)\.[0-9]+\.[0-9]+$`)
	safeIdentRe         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	safeEnvNameRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	safeRIDRe           = regexp.MustCompile(`^[a-z0-9]+-[a-z0-9]+$`)
	sha256HexRe         = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	sha512HexRe         = regexp.MustCompile(`^[0-9a-fA-F]{128}$`)
)

var catalog = []runtimes.AvailableVersion{
	{
		ProviderID:  runtimes.ProviderDotNet,
		Version:     "10.0.405",
		Channel:     runtimes.ChannelLTS,
		LTS:         true,
		EOL:         "2028-11-14",
		DownloadURL: "https://builds.dotnet.microsoft.com/dotnet/Sdk/10.0.405/dotnet-sdk-10.0.405-linux-x64.tar.gz",
	},
	{
		ProviderID:  runtimes.ProviderDotNet,
		Version:     "10.0.16",
		Channel:     runtimes.ChannelLTS,
		LTS:         true,
		EOL:         "2028-11-14",
		DownloadURL: "https://builds.dotnet.microsoft.com/dotnet/aspnetcore/Runtime/10.0.16/aspnetcore-runtime-10.0.16-linux-x64.tar.gz",
	},
	{
		ProviderID:  runtimes.ProviderDotNet,
		Version:     "9.0.4",
		Channel:     runtimes.ChannelCurrent,
		LTS:         false,
		EOL:         "2026-11-10",
		DownloadURL: "https://builds.dotnet.microsoft.com/dotnet/aspnetcore/Runtime/9.0.4/aspnetcore-runtime-9.0.4-linux-x64.tar.gz",
	},
	{
		ProviderID:  runtimes.ProviderDotNet,
		Version:     "8.0.14",
		Channel:     runtimes.ChannelLTS,
		LTS:         true,
		EOL:         "2026-11-10",
		DownloadURL: "https://builds.dotnet.microsoft.com/dotnet/aspnetcore/Runtime/8.0.14/aspnetcore-runtime-8.0.14-linux-x64.tar.gz",
	},
	{
		ProviderID:  runtimes.ProviderDotNet,
		Version:     "8.0.13",
		Channel:     runtimes.ChannelStable,
		LTS:         true,
		EOL:         "2026-11-10",
		DownloadURL: "https://builds.dotnet.microsoft.com/dotnet/aspnetcore/Runtime/8.0.13/aspnetcore-runtime-8.0.13-linux-x64.tar.gz",
	},
}

// Provider implements runtimes.RuntimeProvider for ASP.NET Core and .NET
// Worker Service workloads with strict Runtime vs SDK separation under
// /opt/runtimes/dotnet/<ver> and support for FDD, SCD, and source builds.
type Provider struct{}

var _ runtimes.RuntimeProvider = (*Provider)(nil)

// NewProvider returns a new ASP.NET Core RuntimeProvider.
func NewProvider() *Provider {
	return &Provider{}
}

func (p *Provider) ID() runtimes.ProviderID {
	return runtimes.ProviderDotNet
}

func (p *Provider) SupportedDistros() []runtimes.DistroCompatibilityMatrix {
	return common.Tier1Distros(runtimes.ProviderDotNet, "8.0.0", "")
}

func (p *Provider) DetectInstalledVersions(ctx context.Context, node runtimes.NodeClient) ([]runtimes.InstalledVersion, error) {
	if node == nil {
		return nil, fmt.Errorf("%w: node client is required", runtimes.ErrInvalidInput)
	}

	type installKey struct {
		version string
		tier    string // "sdk" or "runtime"
	}
	seen := make(map[installKey]runtimes.InstalledVersion)

	// Scan coexisting /opt/runtimes/dotnet/<ver>/{sdk,runtime}/dotnet.
	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"ls", "-1", runtimesDotNetRoot},
		TimeoutSeconds: 10,
	})
	if err != nil {
		return nil, err
	}
	if res.ExitCode == 0 {
		for _, line := range strings.Split(res.Stdout, "\n") {
			ver := strings.TrimSpace(line)
			if ver == "" || common.ValidateSafeVersion(ver) != nil {
				continue
			}
			for _, tier := range []string{"sdk", "runtime"} {
				installDir := filepath.Join(runtimesDotNetRoot, ver, tier)
				binPath := filepath.Join(installDir, "dotnet")
				exists, existErr := node.FileExists(ctx, binPath)
				if existErr != nil {
					return nil, existErr
				}
				if !exists {
					continue
				}
				seen[installKey{version: ver, tier: tier}] = runtimes.InstalledVersion{
					ProviderID: runtimes.ProviderDotNet,
					Version:    ver,
					BinaryPath: binPath,
					InstallDir: installDir,
				}
			}
		}
	}

	// Supplementary detection via `dotnet --list-sdks`.
	sdkRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"dotnet", "--list-sdks"},
		TimeoutSeconds: 10,
	})
	if err != nil {
		return nil, err
	}
	if sdkRes.ExitCode == 0 {
		for _, line := range strings.Split(sdkRes.Stdout, "\n") {
			m := dotnetSDKLineRe.FindStringSubmatch(strings.TrimSpace(line))
			if len(m) == 2 {
				ver := m[1]
				k := installKey{version: ver, tier: "sdk"}
				if _, ok := seen[k]; !ok {
					installDir := filepath.Join(runtimesDotNetRoot, ver, "sdk")
					seen[k] = runtimes.InstalledVersion{
						ProviderID: runtimes.ProviderDotNet,
						Version:    ver,
						BinaryPath: filepath.Join(installDir, "dotnet"),
						InstallDir: installDir,
					}
				}
			}
		}
	}

	// Supplementary detection via `dotnet --list-runtimes` (ASP.NET Core Runtime).
	rtRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"dotnet", "--list-runtimes"},
		TimeoutSeconds: 10,
	})
	if err != nil {
		return nil, err
	}
	if rtRes.ExitCode == 0 {
		for _, line := range strings.Split(rtRes.Stdout, "\n") {
			m := aspNetRuntimeLineRe.FindStringSubmatch(strings.TrimSpace(line))
			if len(m) == 2 {
				ver := m[1]
				k := installKey{version: ver, tier: "runtime"}
				if _, ok := seen[k]; !ok {
					installDir := filepath.Join(runtimesDotNetRoot, ver, "runtime")
					seen[k] = runtimes.InstalledVersion{
						ProviderID: runtimes.ProviderDotNet,
						Version:    ver,
						BinaryPath: filepath.Join(installDir, "dotnet"),
						InstallDir: installDir,
					}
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
	return supportedDotNetRe.MatchString(version)
}

func isSDKVersionNumber(version string) bool {
	parts := strings.Split(version, ".")
	if len(parts) < 3 {
		return false
	}
	patch, err := strconv.Atoi(parts[2])
	return err == nil && patch >= 100
}

func dotNetRIDFromArch(arch string) string {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "arm64", "aarch64":
		return "linux-arm64"
	default:
		return "linux-x64"
	}
}

func dotNetChannel(version string) string {
	parts := strings.Split(version, ".")
	if len(parts) >= 2 {
		return parts[0] + "." + parts[1]
	}
	return "10.0"
}

func fallbackSDKForChannel(channel string) string {
	switch channel {
	case "10.0":
		return "10.0.405"
	case "9.0":
		return "9.0.203"
	default:
		return "8.0.408"
	}
}

type dotnetReleaseFile struct {
	Name string `json:"name"`
	RID  string `json:"rid"`
	URL  string `json:"url"`
	Hash string `json:"hash"`
}

type dotnetReleaseComponent struct {
	Version string              `json:"version"`
	Files   []dotnetReleaseFile `json:"files"`
}

type dotnetReleaseEntry struct {
	ReleaseVersion    string                 `json:"release-version"`
	ASPNetCoreRuntime dotnetReleaseComponent `json:"aspnetcore-runtime"`
	SDK               dotnetReleaseComponent `json:"sdk"`
}

type dotnetChannelReleases struct {
	LatestSDK string               `json:"latest-sdk"`
	Releases  []dotnetReleaseEntry `json:"releases"`
}

// resolveDotNetDownload resolves the official Microsoft CDN tarball URL and optional
// SHA-512 digest for version/tier/rid. Falls back deterministically when offline.
func resolveDotNetDownload(ctx context.Context, version, tier, rid string, fetchMetadata bool) (downloadURL, expectedSHA512 string) {
	channel := dotNetChannel(version)
	if tier == "sdk" {
		sdkVer := version
		if !isSDKVersionNumber(sdkVer) {
			sdkVer = fallbackSDKForChannel(channel)
		}
		downloadURL = fmt.Sprintf("https://builds.dotnet.microsoft.com/dotnet/Sdk/%s/dotnet-sdk-%s-%s.tar.gz", sdkVer, sdkVer, rid)
	} else {
		downloadURL = fmt.Sprintf("https://builds.dotnet.microsoft.com/dotnet/aspnetcore/Runtime/%s/aspnetcore-runtime-%s-%s.tar.gz", version, version, rid)
	}

	if !fetchMetadata {
		return downloadURL, ""
	}

	metaCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	metaURL := fmt.Sprintf("https://builds.dotnet.microsoft.com/dotnet/release-metadata/%s/releases.json", channel)
	req, err := http.NewRequestWithContext(metaCtx, http.MethodGet, metaURL, nil)
	if err != nil {
		return downloadURL, ""
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return downloadURL, ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return downloadURL, ""
	}

	var doc dotnetChannelReleases
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&doc); err != nil {
		return downloadURL, ""
	}

	for _, rel := range doc.Releases {
		if tier == "sdk" {
			if rel.SDK.Version == version || rel.ReleaseVersion == version || rel.ASPNetCoreRuntime.Version == version {
				for _, f := range rel.SDK.Files {
					if f.RID == rid && strings.HasSuffix(f.URL, ".tar.gz") && !strings.Contains(f.Name, "composite") {
						return f.URL, strings.ToLower(strings.TrimSpace(f.Hash))
					}
				}
			}
		} else {
			if rel.ASPNetCoreRuntime.Version == version || rel.ReleaseVersion == version {
				for _, f := range rel.ASPNetCoreRuntime.Files {
					if f.RID == rid && strings.HasSuffix(f.URL, ".tar.gz") && !strings.Contains(f.Name, "composite") && !strings.Contains(f.Name, "targeting-pack") {
						return f.URL, strings.ToLower(strings.TrimSpace(f.Hash))
					}
				}
			}
		}
	}
	return downloadURL, ""
}

func (p *Provider) InstallVersion(ctx context.Context, node runtimes.NodeClient, version string, opts runtimes.InstallOptions) (runtimes.InstallResult, error) {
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

	tier := "runtime"
	if opts.IncludeSDK || isSDKVersionNumber(version) {
		tier = "sdk"
	}
	installDir := filepath.Join(runtimesDotNetRoot, version, tier)
	binPath := filepath.Join(installDir, "dotnet")
	rid := dotNetRIDFromArch(osInfo.Arch)

	downloadURL, expectedSHA512 := resolveDotNetDownload(ctx, version, tier, rid, opts.VerifySignature || (opts.IncludeSDK && !isSDKVersionNumber(version)))
	tmpArchive := fmt.Sprintf("/tmp/hosting-panel-rt-dotnet-%s-%s.tar.gz", version, tier)

	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"mkdir", "-p", installDir},
		TimeoutSeconds: 30,
	})
	if err != nil {
		return runtimes.InstallResult{}, err
	}
	if res.ExitCode != 0 {
		return runtimes.InstallResult{}, fmt.Errorf("prepare .NET %s directory %s failed (exit %d): %s", tier, installDir, res.ExitCode, strings.TrimSpace(res.Stderr))
	}

	dlRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"curl", "-fsSL", downloadURL, "-o", tmpArchive},
		TimeoutSeconds: 600,
	})
	if err != nil {
		return runtimes.InstallResult{}, err
	}
	if dlRes.ExitCode != 0 {
		return runtimes.InstallResult{}, fmt.Errorf("download .NET %s %s (%s) failed (exit %d): %s", tier, version, downloadURL, dlRes.ExitCode, strings.TrimSpace(dlRes.Stderr))
	}
	defer func() {
		_, _ = node.RunCommand(context.Background(), runtimes.CommandRequest{
			Command:        []string{"rm", "-f", tmpArchive},
			TimeoutSeconds: 15,
		})
	}()

	if opts.VerifySignature && sha512HexRe.MatchString(expectedSHA512) {
		sumRes, sumErr := node.RunCommand(ctx, runtimes.CommandRequest{
			Command:        []string{"sha512sum", tmpArchive},
			TimeoutSeconds: 60,
		})
		if sumErr != nil {
			return runtimes.InstallResult{}, sumErr
		}
		if sumRes.ExitCode != 0 {
			return runtimes.InstallResult{}, fmt.Errorf("verify .NET %s SHA-512 checksum failed (exit %d): %s", version, sumRes.ExitCode, strings.TrimSpace(sumRes.Stderr))
		}
		fields := strings.Fields(sumRes.Stdout)
		if len(fields) == 0 || !strings.EqualFold(fields[0], expectedSHA512) {
			return runtimes.InstallResult{}, fmt.Errorf("SHA-512 checksum mismatch for .NET %s (%s)", version, downloadURL)
		}
	}

	tarRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"tar", "-xzf", tmpArchive, "-C", installDir},
		TimeoutSeconds: 300,
	})
	if err != nil {
		return runtimes.InstallResult{}, err
	}
	if tarRes.ExitCode != 0 {
		return runtimes.InstallResult{}, fmt.Errorf("extract .NET %s %s into %s failed (exit %d): %s", tier, version, installDir, tarRes.ExitCode, strings.TrimSpace(tarRes.Stderr))
	}

	verifyRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command: []string{binPath, "--info"},
		Env: map[string]string{
			"DOTNET_CLI_TELEMETRY_OPTOUT":       "1",
			"DOTNET_NOLOGO":                     "1",
			"DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
			"DOTNET_CLI_HOME":                   "/tmp",
		},
		TimeoutSeconds: 30,
	})
	if err != nil {
		return runtimes.InstallResult{}, err
	}
	if verifyRes.ExitCode != 0 {
		return runtimes.InstallResult{}, fmt.Errorf("verify installed .NET binary %s failed (exit %d): %s", binPath, verifyRes.ExitCode, strings.TrimSpace(verifyRes.Stderr))
	}

	return runtimes.InstallResult{
		ProviderID:  runtimes.ProviderDotNet,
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
	var dirsToRemove []string
	for _, v := range installed {
		if v.Version == version {
			if v.InstallDir != "" {
				dirsToRemove = append(dirsToRemove, v.InstallDir)
			}
		}
	}
	if len(dirsToRemove) == 0 {
		return fmt.Errorf("%w: %s", runtimes.ErrVersionNotInstalled, version)
	}
	for _, dir := range dirsToRemove {
		res, err := node.RunCommand(ctx, runtimes.CommandRequest{
			Command:        []string{"rm", "-rf", dir},
			TimeoutSeconds: 30,
		})
		if err != nil {
			return err
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("remove .NET directory %s failed (exit %d): %s", dir, res.ExitCode, strings.TrimSpace(res.Stderr))
		}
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
	includeSDK := false
	for _, v := range installed {
		if v.Version == fromVersion {
			found = true
			if isSDKInstall(v) {
				includeSDK = true
			}
		}
	}
	if !found {
		return runtimes.UpgradeResult{}, fmt.Errorf("%w: %s", runtimes.ErrVersionNotInstalled, fromVersion)
	}

	instRes, err := p.InstallVersion(ctx, node, toVersion, runtimes.InstallOptions{
		Channel:         opts.Channel,
		SetDefault:      opts.SetDefault,
		VerifySignature: opts.VerifySignature,
		IncludeSDK:      includeSDK,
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
		ProviderID:  runtimes.ProviderDotNet,
		FromVersion: fromVersion,
		ToVersion:   toVersion,
		BinaryPath:  instRes.BinaryPath,
		UpgradedAt:  time.Now().UTC(),
	}, nil
}

func (p *Provider) ReportCompatibility(osInfo runtimes.OSReleaseInfo) runtimes.CompatibilityReport {
	return common.ReportTier1Compatibility(runtimes.ProviderDotNet, osInfo, recommendedVersion)
}

func (p *Provider) ValidateRequirements(_ context.Context, spec runtimes.AppSpec, hostState runtimes.HostState) (runtimes.ValidationReport, error) {
	var issues []runtimes.ValidationIssue
	var warnings []string

	if spec.ProviderID != runtimes.ProviderDotNet {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "PROVIDER_MISMATCH",
			Field:    "provider_id",
			Message:  fmt.Sprintf("expected provider %q, got %q", runtimes.ProviderDotNet, spec.ProviderID),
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

	mode, err := resolveDeploymentMode(spec)
	if err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_DEPLOYMENT_MODE",
			Field:    "options.deployment_mode",
			Message:  err.Error(),
			Severity: "error",
		})
	} else {
		var runtimeInstalls []runtimes.InstalledVersion
		var sdkInstalls []runtimes.InstalledVersion
		for _, rt := range hostState.InstalledRuntimes {
			if rt.ProviderID != runtimes.ProviderDotNet {
				continue
			}
			// SDK includes the ASP.NET Core Runtime, whereas runtime-only never counts as SDK.
			runtimeInstalls = append(runtimeInstalls, rt)
			if isSDKInstall(rt) {
				sdkInstalls = append(sdkInstalls, rt)
			}
		}

		switch mode {
		case "scd":
			// Self-Contained Deployment requires zero .NET Runtime and zero .NET SDK on the host.
		case "fdd":
			// Framework-Dependent Deployment requires ASP.NET Core Runtime only (zero SDK needed).
			if len(runtimeInstalls) == 0 {
				issues = append(issues, runtimes.ValidationIssue{
					Code:     "MISSING_DOTNET_RUNTIME",
					Field:    "host_state.installed_runtimes",
					Message:  "FDD deployment requires ASP.NET Core Runtime installed on the host (no SDK required)",
					Severity: "error",
				})
			} else if spec.RuntimeVersion != "" && !hasMatchingDotNetVersion(runtimeInstalls, spec.RuntimeVersion) {
				issues = append(issues, runtimes.ValidationIssue{
					Code:     "DOTNET_RUNTIME_VERSION_NOT_INSTALLED",
					Field:    "runtime_version",
					Message:  fmt.Sprintf("requested ASP.NET Core Runtime version %q is not installed on host", spec.RuntimeVersion),
					Severity: "error",
				})
			}
		case "source":
			// Source builds strictly require .NET SDK (runtime-only nodes fail closed).
			if len(sdkInstalls) == 0 {
				issues = append(issues, runtimes.ValidationIssue{
					Code:     "MISSING_DOTNET_SDK",
					Field:    "host_state.installed_runtimes",
					Message:  "source build requires .NET SDK installed on the build host (ASP.NET Core Runtime alone is insufficient)",
					Severity: "error",
				})
			} else if spec.RuntimeVersion != "" && !hasMatchingDotNetVersion(sdkInstalls, spec.RuntimeVersion) {
				issues = append(issues, runtimes.ValidationIssue{
					Code:     "DOTNET_SDK_VERSION_NOT_INSTALLED",
					Field:    "runtime_version",
					Message:  fmt.Sprintf("requested .NET SDK version %q is not installed on host", spec.RuntimeVersion),
					Severity: "error",
				})
			}
		}
	}

	if transport := strings.ToLower(strings.TrimSpace(spec.Options["kestrel_transport"])); transport != "" && transport != "tcp" && transport != "localhost" && transport != "unix_socket" {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_KESTREL_TRANSPORT",
			Field:    "options.kestrel_transport",
			Message:  fmt.Sprintf("unsupported kestrel_transport %q (expected localhost, tcp, or unix_socket)", transport),
			Severity: "error",
		})
	}
	if sock := strings.TrimSpace(spec.Options["unix_socket"]); sock != "" {
		if err := common.ValidateAbsolutePath("unix_socket", sock); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_UNIX_SOCKET",
				Field:    "options.unix_socket",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if envName := strings.TrimSpace(spec.Options["aspnetcore_environment"]); envName != "" {
		if err := validateEnvProfileName(envName); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_ASPNETCORE_ENVIRONMENT",
				Field:    "options.aspnetcore_environment",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if dll := strings.TrimSpace(spec.Options["entry_dll"]); dll != "" {
		if err := validateSafeFileName("entry_dll", dll); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_ENTRY_DLL",
				Field:    "options.entry_dll",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if binName := strings.TrimSpace(spec.Options["binary_name"]); binName != "" {
		if err := validateSafeFileName("binary_name", binName); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_BINARY_NAME",
				Field:    "options.binary_name",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if proj := strings.TrimSpace(spec.Options["project_path"]); proj != "" {
		if strings.HasPrefix(proj, "-") {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_PROJECT_PATH",
				Field:    "options.project_path",
				Message:  "project_path must not start with '-'",
				Severity: "error",
			})
		} else if err := common.ValidateRelativeSubdir("project_path", proj); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_PROJECT_PATH",
				Field:    "options.project_path",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if rid := strings.TrimSpace(spec.Options["runtime_identifier"]); rid != "" {
		if !safeRIDRe.MatchString(rid) {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_RUNTIME_IDENTIFIER",
				Field:    "options.runtime_identifier",
				Message:  fmt.Sprintf("invalid runtime_identifier %q", rid),
				Severity: "error",
			})
		}
	}
	if _, err := common.ParseOptionalBool(spec.Options, "systemd_notify", false); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_SYSTEMD_NOTIFY",
			Field:    "options.systemd_notify",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if _, err := common.ParseOptionalBool(spec.Options, "self_contained", false); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_SELF_CONTAINED",
			Field:    "options.self_contained",
			Message:  err.Error(),
			Severity: "error",
		})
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
	if _, err := common.ParseOptionalBool(spec.Options, "websocket_enabled", true); err != nil {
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
	if _, err := common.ParseOptionalInt(spec.Options, "client_max_body_size_mb", 30, 1, 10240); err != nil {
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
	mode, err := resolveDeploymentMode(app.Spec)
	if err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	if _, err := common.ParseExtraHeaders(app.Spec.Options); err != nil {
		return runtimes.EnvConfigResult{}, err
	}

	envProfile := strings.TrimSpace(app.Spec.Options["aspnetcore_environment"])
	if envProfile == "" {
		envProfile = "Production"
	}
	if err := validateEnvProfileName(envProfile); err != nil {
		return runtimes.EnvConfigResult{}, err
	}

	env := map[string]string{
		"ASPNETCORE_ENVIRONMENT":   envProfile,
		"DOTNET_ENVIRONMENT":       envProfile,
		"DOTNET_EnableDiagnostics": "0",
	}

	if !app.Spec.IsWorker {
		env["ASPNETCORE_FORWARDEDHEADERS_ENABLED"] = "true"
		if useUnixSocket(app.Spec) {
			sockPath, err := resolveUnixSocketPath(app)
			if err != nil {
				return runtimes.EnvConfigResult{}, err
			}
			env["ASPNETCORE_URLS"] = "http://unix:" + sockPath
		} else {
			port := app.Spec.Port
			if port <= 0 {
				port = 5000
			}
			env["ASPNETCORE_URLS"] = fmt.Sprintf("http://127.0.0.1:%d", port)
		}
	}

	var runtimeBinDir string
	ver := strings.TrimSpace(app.Spec.RuntimeVersion)
	if ver == "" {
		ver = recommendedVersion
	}
	switch mode {
	case "fdd":
		if err := common.ValidateSafeVersion(ver); err != nil {
			return runtimes.EnvConfigResult{}, err
		}
		runtimeBinDir = filepath.Join(runtimesDotNetRoot, ver, "runtime")
		env["DOTNET_ROOT"] = runtimeBinDir
	case "source":
		if err := common.ValidateSafeVersion(ver); err != nil {
			return runtimes.EnvConfigResult{}, err
		}
		sharedDir := resolveSharedDir(app)
		runtimeBinDir = filepath.Join(runtimesDotNetRoot, ver, "sdk")
		env["DOTNET_ROOT"] = runtimeBinDir
		env["DOTNET_CLI_HOME"] = filepath.Join(sharedDir, "dotnet-home")
		env["NUGET_PACKAGES"] = filepath.Join(sharedDir, "nuget")
		env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
		env["DOTNET_NOLOGO"] = "1"
	case "scd":
		// Zero .NET Runtime or SDK required on host.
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
	mode, err := resolveDeploymentMode(app.Spec)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}

	metadata := map[string]string{
		"deployment_mode": mode,
	}

	switch mode {
	case "scd":
		binName := resolveSCDBinaryName(app.Spec)
		if err := validateSafeFileName("binary_name", binName); err != nil {
			return runtimes.BuildArtifact{}, err
		}
		binPath := filepath.Join(releaseDir, binName)
		if logs != nil {
			_ = logs.WriteLog("stdout", []byte("self-contained .NET deployment: skipping dotnet publish\n"))
		}
		digest, sizeBytes, err := verifyArtifactFile(ctx, app.Node, binPath, true)
		if err != nil {
			return runtimes.BuildArtifact{}, err
		}
		metadata["elf_verified"] = "true"
		return runtimes.BuildArtifact{
			ReleaseDir:   releaseDir,
			ArtifactPath: binPath,
			SHA256:       digest,
			SizeBytes:    sizeBytes,
			EntryPoint:   []string{binPath},
			Metadata:     metadata,
		}, nil

	case "fdd":
		dllName := resolveEntryDLLName(app.Spec)
		if err := validateSafeFileName("entry_dll", dllName); err != nil {
			return runtimes.BuildArtifact{}, err
		}
		dllPath := filepath.Join(releaseDir, dllName)
		if logs != nil {
			_ = logs.WriteLog("stdout", []byte("framework-dependent .NET deployment: verifying published assembly\n"))
		}
		digest, sizeBytes, err := verifyArtifactFile(ctx, app.Node, dllPath, false)
		if err != nil {
			return runtimes.BuildArtifact{}, err
		}
		ver := strings.TrimSpace(app.Spec.RuntimeVersion)
		if ver == "" && app.Node != nil {
			if detected, detErr := p.DetectInstalledVersions(ctx, app.Node); detErr == nil && len(detected) > 0 {
				ver = detected[0].Version
			}
		}
		if ver == "" {
			ver = recommendedVersion
		}
		if err := common.ValidateSafeVersion(ver); err != nil {
			return runtimes.BuildArtifact{}, err
		}
		runtimeBin, err := resolveInstalledDotNetRuntimeBin(ctx, app.Node, ver)
		if err != nil {
			return runtimes.BuildArtifact{}, err
		}
		return runtimes.BuildArtifact{
			ReleaseDir:   releaseDir,
			ArtifactPath: dllPath,
			SHA256:       digest,
			SizeBytes:    sizeBytes,
			EntryPoint:   []string{runtimeBin, dllPath},
			Metadata:     metadata,
		}, nil

	case "source":
		if app.Node == nil {
			return runtimes.BuildArtifact{}, fmt.Errorf("%w: node client is required for .NET source build", runtimes.ErrInvalidInput)
		}
		ver := strings.TrimSpace(app.Spec.RuntimeVersion)
		if ver == "" {
			if detected, detErr := p.DetectInstalledVersions(ctx, app.Node); detErr == nil {
				for _, inst := range detected {
					if isSDKInstall(inst) {
						ver = inst.Version
						break
					}
				}
			}
		}
		if ver == "" {
			ver = recommendedVersion
		}
		if err := common.ValidateSafeVersion(ver); err != nil {
			return runtimes.BuildArtifact{}, err
		}

		sdkBin := filepath.Join(runtimesDotNetRoot, ver, "sdk", "dotnet")
		exists, err := app.Node.FileExists(ctx, sdkBin)
		if err != nil {
			return runtimes.BuildArtifact{}, err
		}
		if !exists {
			return runtimes.BuildArtifact{}, fmt.Errorf("%w: .NET SDK %s not found at %s", runtimes.ErrVersionNotInstalled, ver, sdkBin)
		}

		workDir := releaseDir
		if app.Spec.WorkingDir != "" && app.Spec.WorkingDir != "." {
			workDir = filepath.Join(releaseDir, app.Spec.WorkingDir)
		}

		sharedDir := resolveSharedDir(app)
		cliHome := filepath.Join(sharedDir, "dotnet-home")
		nugetDir := filepath.Join(sharedDir, "nuget")
		buildEnv := map[string]string{
			"DOTNET_ROOT":                 filepath.Join(runtimesDotNetRoot, ver, "sdk"),
			"DOTNET_CLI_HOME":             cliHome,
			"NUGET_PACKAGES":              nugetDir,
			"DOTNET_CLI_TELEMETRY_OPTOUT": "1",
			"DOTNET_NOLOGO":               "1",
		}

		if len(app.Spec.InstallCommand) > 0 {
			if err := common.ValidateArgv("install_command", app.Spec.InstallCommand); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			if err := runCommandWithEnv(ctx, app.Node, workDir, app.Spec.InstallCommand, buildEnv, logs); err != nil {
				return runtimes.BuildArtifact{}, err
			}
		}

		publishDir := filepath.Join(releaseDir, "publish")
		selfContained, err := common.ParseOptionalBool(app.Spec.Options, "self_contained", false)
		if err != nil {
			return runtimes.BuildArtifact{}, err
		}

		var buildCmd []string
		if len(app.Spec.BuildCommand) > 0 {
			if err := common.ValidateArgv("build_command", app.Spec.BuildCommand); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			buildCmd = append([]string(nil), app.Spec.BuildCommand...)
		} else {
			projectPath := strings.TrimSpace(app.Spec.Options["project_path"])
			if projectPath == "" {
				projectPath = "."
			}
			if strings.HasPrefix(projectPath, "-") {
				return runtimes.BuildArtifact{}, fmt.Errorf("%w: project_path must not start with '-'", runtimes.ErrInvalidInput)
			}
			if err := common.ValidateRelativeSubdir("project_path", projectPath); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			buildCmd = []string{sdkBin, "publish", projectPath, "-c", "Release", "-o", publishDir}
			if selfContained {
				rid := strings.TrimSpace(app.Spec.Options["runtime_identifier"])
				if rid == "" {
					rid = "linux-x64"
				}
				if !safeRIDRe.MatchString(rid) {
					return runtimes.BuildArtifact{}, fmt.Errorf("%w: invalid runtime_identifier %q", runtimes.ErrInvalidInput, rid)
				}
				buildCmd = append(buildCmd, "--self-contained", "true", "-r", rid)
				metadata["runtime_identifier"] = rid
			}
		}

		if err := runCommandWithEnv(ctx, app.Node, workDir, buildCmd, buildEnv, logs); err != nil {
			return runtimes.BuildArtifact{}, err
		}

		metadata["publish_dir"] = publishDir
		metadata["nuget_packages"] = nugetDir

		if selfContained {
			binName := resolveSCDBinaryName(app.Spec)
			if err := validateSafeFileName("binary_name", binName); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			outBin := filepath.Join(publishDir, binName)
			digest, sizeBytes, err := verifyArtifactFile(ctx, app.Node, outBin, true)
			if err != nil {
				return runtimes.BuildArtifact{}, err
			}
			metadata["elf_verified"] = "true"
			return runtimes.BuildArtifact{
				ReleaseDir:   releaseDir,
				ArtifactPath: outBin,
				SHA256:       digest,
				SizeBytes:    sizeBytes,
				EntryPoint:   []string{outBin},
				Metadata:     metadata,
			}, nil
		}

		dllName := resolveEntryDLLName(app.Spec)
		if err := validateSafeFileName("entry_dll", dllName); err != nil {
			return runtimes.BuildArtifact{}, err
		}
		outDLL := filepath.Join(publishDir, dllName)
		digest, sizeBytes, err := verifyArtifactFile(ctx, app.Node, outDLL, false)
		if err != nil {
			return runtimes.BuildArtifact{}, err
		}
		runtimeBin := filepath.Join(runtimesDotNetRoot, ver, "runtime", "dotnet")
		return runtimes.BuildArtifact{
			ReleaseDir:   releaseDir,
			ArtifactPath: outDLL,
			SHA256:       digest,
			SizeBytes:    sizeBytes,
			EntryPoint:   []string{runtimeBin, outDLL},
			Metadata:     metadata,
		}, nil

	default:
		return runtimes.BuildArtifact{}, fmt.Errorf("%w: unsupported deployment_mode %q", runtimes.ErrInvalidInput, mode)
	}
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

	mode, err := resolveDeploymentMode(app.Spec)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	systemdNotify, err := common.ParseOptionalBool(app.Spec.Options, "systemd_notify", false)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	serviceType := "simple"
	if systemdNotify {
		serviceType = "notify"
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
	default:
		baseDir := release.ReleaseDir
		if baseDir == "" {
			baseDir = filepath.Join(app.AppDir, "current")
		}
		selfContained, scErr := common.ParseOptionalBool(app.Spec.Options, "self_contained", false)
		if scErr != nil {
			return runtimes.ServiceUnitSpec{}, scErr
		}
		if mode == "fdd" || (mode == "source" && !selfContained) {
			ver := strings.TrimSpace(app.Spec.RuntimeVersion)
			if ver == "" {
				ver = recommendedVersion
			}
			if err := common.ValidateSafeVersion(ver); err != nil {
				return runtimes.ServiceUnitSpec{}, err
			}
			dllName := resolveEntryDLLName(app.Spec)
			if err := validateSafeFileName("entry_dll", dllName); err != nil {
				return runtimes.ServiceUnitSpec{}, err
			}
			dllPath := filepath.Join(baseDir, dllName)
			if mode == "source" {
				dllPath = filepath.Join(baseDir, "publish", dllName)
			}
			execStart = []string{filepath.Join(runtimesDotNetRoot, ver, "runtime", "dotnet"), dllPath}
		} else {
			binName := resolveSCDBinaryName(app.Spec)
			if err := validateSafeFileName("binary_name", binName); err != nil {
				return runtimes.ServiceUnitSpec{}, err
			}
			binPath := filepath.Join(baseDir, binName)
			if mode == "source" {
				binPath = filepath.Join(baseDir, "publish", binName)
			}
			execStart = []string{binPath}
		}
	}

	memMax := app.Spec.MemoryMaxMB
	if memMax <= 0 {
		memMax = 512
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
	if app.Spec.IsWorker || useUnixSocket(app.Spec) {
		port = 0
	}

	workDir := filepath.Join(app.AppDir, "current")
	if app.AppDir == "" {
		workDir = release.ReleaseDir
	}

	return runtimes.ServiceUnitSpec{
		UnitName:              serviceUnitName(app.Spec),
		Description:           fmt.Sprintf("Hosting Panel ASP.NET Core App %s", app.Spec.AppID),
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
		TasksMax:              512,
		RestartPolicy:         "on-failure",
		RestartSec:            3,
		StartLimitIntervalSec: 60,
		StartLimitBurst:       5,
		TimeoutStopSec:        timeoutStop,
	}, nil
}

func (p *Provider) GenerateNginxConfig(_ context.Context, app runtimes.AppContext, upstream runtimes.UpstreamTarget) (runtimes.NginxSiteSpec, error) {
	// Background IHostedService workers do not expose an HTTP vhost.
	if app.Spec.IsWorker {
		return runtimes.NginxSiteSpec{}, nil
	}

	if err := common.ValidateNoInjection("app_id", app.Spec.AppID); err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	if err := common.ValidateServerNames(app.Spec.Domains); err != nil {
		return runtimes.NginxSiteSpec{}, err
	}

	resolvedUpstream, err := resolveKestrelUpstream(app, upstream)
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
	wsEnabled, err := common.ParseOptionalBool(app.Spec.Options, "websocket_enabled", true)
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
	clientMaxBodyMB, err := common.ParseOptionalInt(app.Spec.Options, "client_max_body_size_mb", 30, 1, 10240)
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

	// UpstreamHTTP and UpstreamUnixSocket emit proxy_set_header X-Forwarded-For
	// and proxy_set_header X-Forwarded-Proto in the Nginx site template.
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
			StartupGrace:     10 * time.Second,
			FailureThreshold: 3,
		}
	}

	healthPath := strings.TrimSpace(app.Spec.Options["health_path"])
	if healthPath == "" || !strings.HasPrefix(healthPath, "/") || strings.ContainsAny(healthPath, " \t") || common.ValidateNoInjection("health_path", healthPath) != nil {
		healthPath = "/health"
	}

	if useUnixSocket(app.Spec) {
		sockPath, err := resolveUnixSocketPath(app)
		if err != nil {
			sockPath = filepath.Join(resolveSharedDir(app), "kestrel.sock")
		}
		return runtimes.HealthProbeConfig{
			Type:             runtimes.ProbeCommand,
			Command:          []string{"curl", "--unix-socket", sockPath, "-fsS", "http://localhost" + healthPath},
			Interval:         15 * time.Second,
			Timeout:          3 * time.Second,
			StartupGrace:     10 * time.Second,
			FailureThreshold: 3,
		}
	}

	port := app.Spec.Port
	if port <= 0 {
		port = 5000
	}
	return runtimes.HealthProbeConfig{
		Type:               runtimes.ProbeHTTP,
		Path:               healthPath,
		Port:               port,
		ExpectedStatusCode: 200,
		Interval:           15 * time.Second,
		Timeout:            3 * time.Second,
		StartupGrace:       10 * time.Second,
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
		ProviderID:  runtimes.ProviderDotNet,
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

func resolveDeploymentMode(spec runtimes.AppSpec) (string, error) {
	raw := strings.ToLower(strings.TrimSpace(spec.Options["deployment_mode"]))
	switch raw {
	case "fdd", "scd", "source":
		return raw, nil
	case "":
		if len(spec.BuildCommand) > 0 || strings.TrimSpace(spec.Options["project_path"]) != "" {
			return "source", nil
		}
		return "scd", nil
	default:
		return "", fmt.Errorf("%w: unsupported deployment_mode %q (expected fdd, scd, or source)", runtimes.ErrInvalidInput, raw)
	}
}

func isSDKInstall(v runtimes.InstalledVersion) bool {
	verLower := strings.ToLower(strings.TrimSpace(v.Version))
	if strings.HasSuffix(verLower, "-sdk") || strings.Contains(verLower, "+sdk") {
		return true
	}
	for _, p := range []string{v.InstallDir, v.BinaryPath} {
		clean := filepath.ToSlash(filepath.Clean(strings.ToLower(strings.TrimSpace(p))))
		base := filepath.Base(clean)
		if strings.HasSuffix(clean, "/sdk") || strings.Contains(clean, "/sdk/") || strings.HasSuffix(base, "-sdk") {
			return true
		}
	}
	return false
}

func stripTierSuffix(v string) string {
	s := strings.TrimPrefix(strings.TrimSpace(v), "v")
	s = strings.TrimSuffix(s, "-sdk")
	s = strings.TrimSuffix(s, "-runtime")
	return s
}

func hasMatchingDotNetVersion(installed []runtimes.InstalledVersion, requested string) bool {
	req := stripTierSuffix(requested)
	if req == "" {
		return len(installed) > 0
	}
	for _, inst := range installed {
		v := stripTierSuffix(inst.Version)
		if v == req || strings.HasPrefix(v, req+".") {
			return true
		}
	}
	return false
}

func useUnixSocket(spec runtimes.AppSpec) bool {
	if strings.EqualFold(strings.TrimSpace(spec.Options["kestrel_transport"]), "unix_socket") {
		return true
	}
	return strings.TrimSpace(spec.Options["unix_socket"]) != ""
}

func resolveUnixSocketPath(app runtimes.AppContext) (string, error) {
	if sock := strings.TrimSpace(app.Spec.Options["unix_socket"]); sock != "" {
		if err := common.ValidateAbsolutePath("unix_socket", sock); err != nil {
			return "", err
		}
		return sock, nil
	}
	return filepath.Join(resolveSharedDir(app), "kestrel.sock"), nil
}

func resolveKestrelUpstream(app runtimes.AppContext, upstream runtimes.UpstreamTarget) (runtimes.UpstreamTarget, error) {
	if useUnixSocket(app.Spec) {
		sockPath, err := resolveUnixSocketPath(app)
		if err != nil {
			return runtimes.UpstreamTarget{}, err
		}
		return runtimes.UpstreamTarget{
			Kind:           runtimes.UpstreamUnixSocket,
			UnixSocketPath: sockPath,
		}, nil
	}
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
	if port <= 0 {
		port = 5000
	}
	if port > 65535 {
		return runtimes.UpstreamTarget{}, fmt.Errorf("%w: invalid upstream port %d", runtimes.ErrInvalidInput, port)
	}
	return runtimes.UpstreamTarget{
		Kind: runtimes.UpstreamHTTP,
		Host: host,
		Port: port,
	}, nil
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

func resolveSCDBinaryName(spec runtimes.AppSpec) string {
	if bn := strings.TrimSpace(spec.Options["binary_name"]); bn != "" {
		return bn
	}
	if name := strings.TrimSpace(spec.Name); name != "" && safeIdentRe.MatchString(name) {
		return name
	}
	return "app"
}

func resolveEntryDLLName(spec runtimes.AppSpec) string {
	if dll := strings.TrimSpace(spec.Options["entry_dll"]); dll != "" {
		return dll
	}
	base := resolveSCDBinaryName(spec)
	if strings.HasSuffix(strings.ToLower(base), ".dll") {
		return base
	}
	return base + ".dll"
}

func validateSafeFileName(field, name string) error {
	if err := common.ValidateNoInjection(field, name); err != nil {
		return err
	}
	if strings.ContainsAny(name, "/\\ \t") || !safeIdentRe.MatchString(name) {
		return fmt.Errorf("%w: invalid %s %q", runtimes.ErrInvalidInput, field, name)
	}
	return nil
}

func validateEnvProfileName(val string) error {
	if err := common.ValidateNoInjection("aspnetcore_environment", val); err != nil {
		return err
	}
	if !safeEnvNameRe.MatchString(val) {
		return fmt.Errorf("%w: invalid aspnetcore_environment %q", runtimes.ErrInvalidInput, val)
	}
	return nil
}

func resolveInstalledDotNetRuntimeBin(ctx context.Context, node runtimes.NodeClient, version string) (string, error) {
	runtimeBin := filepath.Join(runtimesDotNetRoot, version, "runtime", "dotnet")
	if node == nil {
		return runtimeBin, nil
	}
	exists, err := node.FileExists(ctx, runtimeBin)
	if err != nil {
		return "", err
	}
	if exists {
		return runtimeBin, nil
	}
	sdkBin := filepath.Join(runtimesDotNetRoot, version, "sdk", "dotnet")
	sdkExists, err := node.FileExists(ctx, sdkBin)
	if err != nil {
		return "", err
	}
	if sdkExists {
		return sdkBin, nil
	}
	return "", fmt.Errorf("%w: .NET runtime %s not found at %s or %s", runtimes.ErrVersionNotInstalled, version, runtimeBin, sdkBin)
}

func verifyArtifactFile(ctx context.Context, node runtimes.NodeClient, filePath string, requireELF bool) (string, int64, error) {
	// When a NodeClient is supplied, ALWAYS inspect the artifact on the target node
	// and never read from the control-plane local filesystem.
	if node != nil {
		exists, err := node.FileExists(ctx, filePath)
		if err != nil {
			return "", 0, err
		}
		if !exists {
			return "", 0, fmt.Errorf("%w: .NET artifact not found at %s", runtimes.ErrNotFound, filePath)
		}

		if requireELF {
			odRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
				Command:        []string{"od", "-An", "-tx1", "-N", "20", filePath},
				TimeoutSeconds: 15,
			})
			if err != nil {
				return "", 0, err
			}
			if odRes.ExitCode != 0 {
				return "", 0, fmt.Errorf("%w: ELF header inspection failed for %s (exit %d)", runtimes.ErrInvalidInput, filePath, odRes.ExitCode)
			}
			hdr, err := parseOdHexBytes(odRes.Stdout)
			if err != nil {
				return "", 0, fmt.Errorf("%w: %s invalid ELF header output: %v", runtimes.ErrInvalidInput, filePath, err)
			}
			if err := verifyELFBinaryBytes(hdr); err != nil {
				return "", 0, fmt.Errorf("%w: %s: %v", runtimes.ErrInvalidInput, filePath, err)
			}
		}

		shaRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
			Command:        []string{"sha256sum", filePath},
			TimeoutSeconds: 30,
		})
		if err != nil {
			return "", 0, err
		}
		if shaRes.ExitCode != 0 {
			return "", 0, fmt.Errorf("sha256sum %s failed (exit %d): %s", filePath, shaRes.ExitCode, strings.TrimSpace(shaRes.Stderr))
		}
		shaFields := strings.Fields(shaRes.Stdout)
		if len(shaFields) == 0 || !sha256HexRe.MatchString(shaFields[0]) {
			return "", 0, fmt.Errorf("%w: invalid sha256sum output %q", runtimes.ErrInvalidInput, strings.TrimSpace(shaRes.Stdout))
		}
		return strings.ToLower(shaFields[0]), 0, nil
	}

	// Local fallback when node == nil: stream SHA-256 and read only the first 20 bytes for ELF verification.
	f, err := os.Open(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", 0, fmt.Errorf("%w: .NET artifact not found at %s", runtimes.ErrNotFound, filePath)
		}
		return "", 0, fmt.Errorf("open artifact %s: %w", filePath, err)
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	var totalBytes int64
	if requireELF {
		var hdr [20]byte
		n, readErr := io.ReadFull(f, hdr[:])
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return "", 0, fmt.Errorf("read artifact header %s: %w", filePath, readErr)
		}
		if err := verifyELFBinaryBytes(hdr[:n]); err != nil {
			return "", 0, err
		}
		_, _ = h.Write(hdr[:n])
		totalBytes += int64(n)
	}

	copied, err := io.Copy(h, f)
	if err != nil {
		return "", 0, fmt.Errorf("hash artifact %s: %w", filePath, err)
	}
	totalBytes += copied
	return hex.EncodeToString(h.Sum(nil)), totalBytes, nil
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
	case 1:
		eType = binary.LittleEndian.Uint16(data[16:18])
	case 2:
		eType = binary.BigEndian.Uint16(data[16:18])
	default:
		return fmt.Errorf("%w: unsupported ELF endianness %d", runtimes.ErrInvalidInput, data[5])
	}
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
		return fmt.Errorf("dotnet build command %q failed: %w", argv[0], err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("dotnet build command %q exited with status %d", argv[0], res.ExitCode)
	}
	return nil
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
		cmp := compareVersionStrings(versions[i].Version, versions[j].Version)
		if cmp != 0 {
			return cmp > 0
		}
		// Deterministic tie-breaker: SDK before runtime for the same version.
		return isSDKInstall(versions[i]) && !isSDKInstall(versions[j])
	})
}

func compareVersionStrings(a, b string) int {
	pa := strings.Split(stripTierSuffix(a), ".")
	pb := strings.Split(stripTierSuffix(b), ".")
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
