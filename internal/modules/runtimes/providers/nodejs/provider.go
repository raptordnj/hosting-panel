package nodejs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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
	recommendedVersion    = "22.14.0"
	recommendedBunVersion = "1.2.4"
	runtimesNodeRoot      = "/opt/runtimes/node"
	runtimesBunRoot       = "/opt/runtimes/bun"
)

var (
	nodeVersionOutputRe = regexp.MustCompile(`v?([0-9]+\.[0-9]+\.[0-9]+)`)
	bunVersionOutputRe  = regexp.MustCompile(`([0-9]+\.[0-9]+\.[0-9]+)`)
	sha256HexRe         = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	safeFilterRe        = regexp.MustCompile(`^[A-Za-z0-9@._/:*-]{1,128}$`)
)

// catalog lists supported Node.js (LTS/Current/Stable) and optional Bun
// versions in strictly descending semver order.
var catalog = []runtimes.AvailableVersion{
	{
		ProviderID:  runtimes.ProviderNodeJS,
		Version:     "23.9.0",
		Channel:     runtimes.ChannelCurrent,
		LTS:         false,
		EOL:         "2025-06-01",
		DownloadURL: "https://nodejs.org/dist/v23.9.0/node-v23.9.0-linux-x64.tar.xz",
	},
	{
		ProviderID:  runtimes.ProviderNodeJS,
		Version:     "22.14.0",
		Channel:     runtimes.ChannelLTS,
		LTS:         true,
		EOL:         "2027-04-30",
		DownloadURL: "https://nodejs.org/dist/v22.14.0/node-v22.14.0-linux-x64.tar.xz",
	},
	{
		ProviderID:  runtimes.ProviderNodeJS,
		Version:     "20.19.0",
		Channel:     runtimes.ChannelLTS,
		LTS:         true,
		EOL:         "2026-04-30",
		DownloadURL: "https://nodejs.org/dist/v20.19.0/node-v20.19.0-linux-x64.tar.xz",
	},
	{
		ProviderID:  runtimes.ProviderNodeJS,
		Version:     "18.20.7",
		Channel:     runtimes.ChannelStable,
		LTS:         true,
		EOL:         "2025-04-30",
		DownloadURL: "https://nodejs.org/dist/v18.20.7/node-v18.20.7-linux-x64.tar.xz",
	},
	{
		ProviderID:  runtimes.ProviderNodeJS,
		Version:     "1.2.4",
		Channel:     runtimes.ChannelStable,
		LTS:         false,
		DownloadURL: "https://github.com/oven-sh/bun/releases/download/bun-v1.2.4/bun-linux-x64.zip",
	},
}

var knownFrameworks = map[string]struct{}{
	"":                  {},
	"generic":           {},
	"http":              {},
	"node":              {},
	"nodejs":            {},
	"bun":               {},
	"nextjs":            {},
	"next":              {},
	"nextjs-ssr":        {},
	"nextjs-standalone": {},
	"nextjs-static":     {},
	"nestjs":            {},
	"nest":              {},
	"express":           {},
	"fastify":           {},
	"nuxt":              {},
	"nuxtjs":            {},
	"remix":             {},
	"sveltekit":         {},
	"svelte":            {},
	"astro":             {},
	"worker":            {},
	"bullmq":            {},
	"agenda":            {},
}

// Provider implements runtimes.RuntimeProvider for Node.js (and optional Bun)
// applications supporting coexisting versions under /opt/runtimes/node/<ver>
// and /opt/runtimes/bun/<ver>, npm/pnpm/yarn/corepack/bun, framework presets,
// monorepo working directories, native systemd or isolated single-unit PM2
// (pm2-runtime + PM2_HOME), WebSocket proxying, and non-HTTP background workers.
type Provider struct{}

var _ runtimes.RuntimeProvider = (*Provider)(nil)

// NewProvider returns a new Node.js RuntimeProvider.
func NewProvider() *Provider {
	return &Provider{}
}

func (p *Provider) ID() runtimes.ProviderID {
	return runtimes.ProviderNodeJS
}

func (p *Provider) SupportedDistros() []runtimes.DistroCompatibilityMatrix {
	return common.Tier1Distros(runtimes.ProviderNodeJS, "18.0.0", "")
}

func (p *Provider) DetectInstalledVersions(ctx context.Context, node runtimes.NodeClient) ([]runtimes.InstalledVersion, error) {
	if node == nil {
		return nil, fmt.Errorf("%w: node client is required", runtimes.ErrInvalidInput)
	}

	type installKey struct {
		engine  string
		version string
	}
	seen := make(map[installKey]runtimes.InstalledVersion)

	// Scan coexisting /opt/runtimes/node/<ver> installations via argv-only ls.
	if err := scanRuntimeDir(ctx, node, runtimesNodeRoot, "node", func(ver, installDir, binPath string) {
		seen[installKey{engine: "node", version: ver}] = runtimes.InstalledVersion{
			ProviderID: runtimes.ProviderNodeJS,
			Version:    ver,
			BinaryPath: binPath,
			InstallDir: installDir,
		}
	}); err != nil {
		return nil, err
	}

	// Scan coexisting optional /opt/runtimes/bun/<ver> installations via argv-only ls.
	if err := scanRuntimeDir(ctx, node, runtimesBunRoot, "bun", func(ver, installDir, binPath string) {
		seen[installKey{engine: "bun", version: ver}] = runtimes.InstalledVersion{
			ProviderID: runtimes.ProviderNodeJS,
			Version:    ver,
			BinaryPath: binPath,
			InstallDir: installDir,
		}
	}); err != nil {
		return nil, err
	}

	// Supplementary detection via `node --version` on PATH.
	nodeRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"node", "--version"},
		TimeoutSeconds: 10,
	})
	if err != nil {
		return nil, err
	}
	if nodeRes.ExitCode == 0 {
		if m := nodeVersionOutputRe.FindStringSubmatch(nodeRes.Stdout + "\n" + nodeRes.Stderr); len(m) == 2 {
			ver := m[1]
			k := installKey{engine: "node", version: ver}
			if _, ok := seen[k]; !ok {
				installDir := filepath.Join(runtimesNodeRoot, ver)
				seen[k] = runtimes.InstalledVersion{
					ProviderID: runtimes.ProviderNodeJS,
					Version:    ver,
					BinaryPath: filepath.Join(installDir, "bin", "node"),
					InstallDir: installDir,
				}
			}
		}
	}

	// Supplementary detection via `bun --version` on PATH.
	bunRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"bun", "--version"},
		TimeoutSeconds: 10,
	})
	if err != nil {
		return nil, err
	}
	if bunRes.ExitCode == 0 {
		if m := bunVersionOutputRe.FindStringSubmatch(bunRes.Stdout + "\n" + bunRes.Stderr); len(m) == 2 {
			ver := m[1]
			k := installKey{engine: "bun", version: ver}
			if _, ok := seen[k]; !ok {
				installDir := filepath.Join(runtimesBunRoot, ver)
				seen[k] = runtimes.InstalledVersion{
					ProviderID: runtimes.ProviderNodeJS,
					Version:    ver,
					BinaryPath: filepath.Join(installDir, "bin", "bun"),
					InstallDir: installDir,
				}
			}
		}
	}

	out := make([]runtimes.InstalledVersion, 0, len(seen))
	for _, v := range seen {
		out = append(out, v)
	}
	sortInstalledDesc(out)
	// Prefer highest Node.js version as default; fall back to highest Bun if only Bun is installed.
	defaultSet := false
	for i := range out {
		if !isBunInstall(out[i]) {
			out[i].IsDefault = true
			defaultSet = true
			break
		}
	}
	if !defaultSet && len(out) > 0 {
		out[0].IsDefault = true
	}
	return out, nil
}

func scanRuntimeDir(ctx context.Context, node runtimes.NodeClient, rootDir, binName string, record func(ver, installDir, binPath string)) error {
	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"ls", "-1", rootDir},
		TimeoutSeconds: 10,
	})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return nil
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		ver := strings.TrimSpace(line)
		if ver == "" || common.ValidateSafeVersion(ver) != nil {
			continue
		}
		installDir := filepath.Join(rootDir, ver)
		binPath := filepath.Join(installDir, "bin", binName)
		exists, existErr := node.FileExists(ctx, binPath)
		if existErr != nil {
			return existErr
		}
		if !exists {
			continue
		}
		record(ver, installDir, binPath)
	}
	return nil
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

func isBunVersion(version string) bool {
	for _, v := range catalog {
		if v.Version == version && strings.Contains(v.DownloadURL, "bun") {
			return true
		}
	}
	return false
}

func isBunInstall(inst runtimes.InstalledVersion) bool {
	return strings.HasPrefix(inst.InstallDir, runtimesBunRoot+"/") ||
		strings.HasSuffix(inst.BinaryPath, "/bin/bun") ||
		filepath.Base(inst.BinaryPath) == "bun"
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
	for _, ext := range opts.Extensions {
		if err := common.ValidateNoInjection("extension", ext); err != nil {
			return runtimes.InstallResult{}, err
		}
	}

	osInfo, err := node.OSInfo(ctx)
	if err != nil {
		return runtimes.InstallResult{}, err
	}
	if !p.ReportCompatibility(osInfo).Supported {
		return runtimes.InstallResult{}, fmt.Errorf("%w: %s %s", runtimes.ErrUnsupportedDistro, osInfo.ID, osInfo.VersionID)
	}

	rootDir := runtimesNodeRoot
	binName := "node"
	if isBunVersion(version) {
		rootDir = runtimesBunRoot
		binName = "bun"
	}
	installDir := filepath.Join(rootDir, version)
	binPath := filepath.Join(installDir, "bin", binName)

	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"mkdir", "-p", installDir},
		TimeoutSeconds: 30,
	})
	if err != nil {
		return runtimes.InstallResult{}, err
	}
	if res.ExitCode != 0 {
		return runtimes.InstallResult{}, fmt.Errorf("prepare %s runtime directory %s failed (exit %d): %s", binName, installDir, res.ExitCode, strings.TrimSpace(res.Stderr))
	}

	if !isBunVersion(version) {
		nodeArch := "x64"
		if strings.EqualFold(osInfo.Arch, "arm64") || strings.EqualFold(osInfo.Arch, "aarch64") {
			nodeArch = "arm64"
		}
		downloadURL := fmt.Sprintf("https://nodejs.org/dist/v%s/node-v%s-linux-%s.tar.xz", version, version, nodeArch)
		tmpArchive := fmt.Sprintf("/tmp/hosting-panel-rt-node-%s.tar.xz", version)

		dlRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
			Command:        []string{"curl", "-fsSL", downloadURL, "-o", tmpArchive},
			TimeoutSeconds: 600,
		})
		if err != nil {
			return runtimes.InstallResult{}, err
		}
		if dlRes.ExitCode != 0 {
			return runtimes.InstallResult{}, fmt.Errorf("download Node.js %s failed (exit %d): %s", version, dlRes.ExitCode, strings.TrimSpace(dlRes.Stderr))
		}
		defer func() {
			_, _ = node.RunCommand(context.Background(), runtimes.CommandRequest{
				Command:        []string{"rm", "-f", tmpArchive},
				TimeoutSeconds: 15,
			})
		}()

		tarRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
			Command:        []string{"tar", "-xJf", tmpArchive, "--strip-components=1", "-C", installDir},
			TimeoutSeconds: 300,
		})
		if err != nil {
			return runtimes.InstallResult{}, err
		}
		if tarRes.ExitCode != 0 {
			return runtimes.InstallResult{}, fmt.Errorf("extract Node.js %s into %s failed (exit %d): %s", version, installDir, tarRes.ExitCode, strings.TrimSpace(tarRes.Stderr))
		}

		verifyRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
			Command:        []string{binPath, "--version"},
			TimeoutSeconds: 30,
		})
		if err != nil {
			return runtimes.InstallResult{}, err
		}
		if verifyRes.ExitCode != 0 {
			return runtimes.InstallResult{}, fmt.Errorf("verify Node.js binary %s failed (exit %d): %s", binPath, verifyRes.ExitCode, strings.TrimSpace(verifyRes.Stderr))
		}
	}

	return runtimes.InstallResult{
		ProviderID:  runtimes.ProviderNodeJS,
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
		if v.Version == version && v.InstallDir != "" {
			dirsToRemove = append(dirsToRemove, v.InstallDir)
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
			return fmt.Errorf("remove runtime directory %s failed (exit %d): %s", dir, res.ExitCode, strings.TrimSpace(res.Stderr))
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
	var fromInst *runtimes.InstalledVersion
	for i := range installed {
		if installed[i].Version == fromVersion {
			fromInst = &installed[i]
			break
		}
	}
	if fromInst == nil {
		return runtimes.UpgradeResult{}, fmt.Errorf("%w: %s", runtimes.ErrVersionNotInstalled, fromVersion)
	}
	if isBunInstall(*fromInst) != isBunVersion(toVersion) {
		return runtimes.UpgradeResult{}, fmt.Errorf("%w: cannot upgrade across Node.js and Bun engines (%s -> %s)", runtimes.ErrInvalidInput, fromVersion, toVersion)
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
		ProviderID:  runtimes.ProviderNodeJS,
		FromVersion: fromVersion,
		ToVersion:   toVersion,
		BinaryPath:  instRes.BinaryPath,
		UpgradedAt:  time.Now().UTC(),
	}, nil
}

func (p *Provider) ReportCompatibility(osInfo runtimes.OSReleaseInfo) runtimes.CompatibilityReport {
	return common.ReportTier1Compatibility(runtimes.ProviderNodeJS, osInfo, recommendedVersion)
}

func (p *Provider) ValidateRequirements(_ context.Context, spec runtimes.AppSpec, hostState runtimes.HostState) (runtimes.ValidationReport, error) {
	var issues []runtimes.ValidationIssue
	var warnings []string

	if spec.ProviderID != runtimes.ProviderNodeJS {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "PROVIDER_MISMATCH",
			Field:    "provider_id",
			Message:  fmt.Sprintf("expected provider %q, got %q", runtimes.ProviderNodeJS, spec.ProviderID),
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

	if spec.RuntimeVersion != "" {
		if err := common.ValidateSafeVersion(spec.RuntimeVersion); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_RUNTIME_VERSION",
				Field:    "runtime_version",
				Message:  err.Error(),
				Severity: "error",
			})
		}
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
			warnings = append(warnings, fmt.Sprintf("unrecognized Node.js framework %q; treating as generic Node.js service", spec.Framework))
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

	engine, err := resolveRuntimeEngine(spec)
	if err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_RUNTIME_ENGINE",
			Field:    "options.runtime_engine",
			Message:  err.Error(),
			Severity: "error",
		})
	}

	if _, err := resolvePackageManagerOption(spec); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_PACKAGE_MANAGER",
			Field:    "options.package_manager",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if _, err := resolveCorepackManager(spec); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_COREPACK_MANAGER",
			Field:    "options.corepack_manager",
			Message:  err.Error(),
			Severity: "error",
		})
	}

	procMgr, err := resolveProcessManager(spec)
	if err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_PROCESS_MANAGER",
			Field:    "options.process_manager",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if procMgr == "pm2" {
		if _, err := resolvePM2Instances(spec); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_PM2_INSTANCES",
				Field:    "options.pm2_instances",
				Message:  err.Error(),
				Severity: "error",
			})
		}
		if eco := strings.TrimSpace(spec.Options["pm2_ecosystem"]); eco != "" {
			if err := validateSafeRelFile("pm2_ecosystem", eco); err != nil {
				issues = append(issues, runtimes.ValidationIssue{
					Code:     "INVALID_PM2_ECOSYSTEM",
					Field:    "options.pm2_ecosystem",
					Message:  err.Error(),
					Severity: "error",
				})
			}
		}
		if pm2Bin := strings.TrimSpace(spec.Options["pm2_runtime_bin"]); pm2Bin != "" {
			if err := common.ValidateAbsolutePath("pm2_runtime_bin", pm2Bin); err != nil {
				issues = append(issues, runtimes.ValidationIssue{
					Code:     "INVALID_PM2_RUNTIME_BIN",
					Field:    "options.pm2_runtime_bin",
					Message:  err.Error(),
					Severity: "error",
				})
			}
		}
	}

	if _, err := resolveOutputMode(spec); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_OUTPUT_MODE",
			Field:    "options.nextjs_mode",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if outDir := strings.TrimSpace(spec.Options["output_dir"]); outDir != "" {
		if err := validateSafeRelFile("output_dir", outDir); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_OUTPUT_DIR",
				Field:    "options.output_dir",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if entry := strings.TrimSpace(spec.Options["entry_file"]); entry != "" {
		if err := validateSafeRelFile("entry_file", entry); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_ENTRY_FILE",
				Field:    "options.entry_file",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}

	if _, err := resolveMonorepoTool(spec); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_MONOREPO_TOOL",
			Field:    "options.monorepo_tool",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if filter := strings.TrimSpace(spec.Options["monorepo_filter"]); filter != "" {
		if err := validateMonorepoFilter(filter); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_MONOREPO_FILTER",
				Field:    "options.monorepo_filter",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}

	for _, boolOpt := range []struct {
		key  string
		code string
		def  bool
	}{
		{"install_at_root", "INVALID_INSTALL_AT_ROOT", false},
		{"skip_install", "INVALID_SKIP_INSTALL", false},
		{"skip_build", "INVALID_SKIP_BUILD", false},
		{"run_build", "INVALID_RUN_BUILD", false},
		{"tls_enabled", "INVALID_TLS_ENABLED", false},
		{"force_https", "INVALID_FORCE_HTTPS", false},
		{"websocket_enabled", "INVALID_WEBSOCKET_ENABLED", true},
		{"grpc_enabled", "INVALID_GRPC_ENABLED", false},
		{"spa_fallback", "INVALID_SPA_FALLBACK", false},
	} {
		if _, err := common.ParseOptionalBool(spec.Options, boolOpt.key, boolOpt.def); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     boolOpt.code,
				Field:    "options." + boolOpt.key,
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}

	if _, err := common.ParseOptionalInt(spec.Options, "timeout_stop_sec", 30, 5, 300); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_TIMEOUT_STOP_SEC",
			Field:    "options.timeout_stop_sec",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if _, err := common.ParseOptionalInt(spec.Options, "proxy_read_timeout_sec", 60, 1, 86400); err != nil {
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
	if _, err := common.ParseOptionalInt(spec.Options, "rate_limit_rps", 0, 0, 100000); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_RATE_LIMIT",
			Field:    "options.rate_limit_rps",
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

	// Verify requested engine & version against hostState.InstalledRuntimes when populated.
	if engine != "" {
		if len(hostState.InstalledRuntimes) == 0 {
			warnings = append(warnings, "host installed runtimes not provided; runtime availability will be verified on node during build")
		} else {
			var engineInstalls []runtimes.InstalledVersion
			for _, rt := range hostState.InstalledRuntimes {
				if rt.ProviderID != runtimes.ProviderNodeJS {
					continue
				}
				if engine == "bun" && isBunInstall(rt) {
					engineInstalls = append(engineInstalls, rt)
				} else if engine == "node" && !isBunInstall(rt) {
					engineInstalls = append(engineInstalls, rt)
				}
			}
			if len(engineInstalls) == 0 {
				code := "MISSING_NODE_RUNTIME"
				if engine == "bun" {
					code = "MISSING_BUN_RUNTIME"
				}
				issues = append(issues, runtimes.ValidationIssue{
					Code:     code,
					Field:    "host_state.installed_runtimes",
					Message:  fmt.Sprintf("required %s runtime is not installed on host", engine),
					Severity: "error",
				})
			} else if spec.RuntimeVersion != "" && !hasMatchingVersion(engineInstalls, spec.RuntimeVersion) {
				code := "NODE_VERSION_NOT_INSTALLED"
				if engine == "bun" {
					code = "BUN_VERSION_NOT_INSTALLED"
				}
				issues = append(issues, runtimes.ValidationIssue{
					Code:     code,
					Field:    "runtime_version",
					Message:  fmt.Sprintf("requested %s version %q is not installed on host", engine, spec.RuntimeVersion),
					Severity: "error",
				})
			}
		}
	}

	return runtimes.ValidationReport{
		Valid:    len(issues) == 0,
		Issues:   issues,
		Warnings: warnings,
	}, nil
}

func (p *Provider) ConfigureEnvironment(_ context.Context, app runtimes.AppContext) (runtimes.EnvConfigResult, error) {
	if strings.TrimSpace(app.AppDir) != "" {
		if err := common.ValidateAbsolutePath("app_dir", app.AppDir); err != nil {
			return runtimes.EnvConfigResult{}, err
		}
	}
	engine, err := resolveRuntimeEngine(app.Spec)
	if err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	procMgr, err := resolveProcessManager(app.Spec)
	if err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	if _, err := resolveOutputMode(app.Spec); err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	if _, err := common.ParseExtraHeaders(app.Spec.Options); err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	if _, err := common.ParseStaticLocations(app.Spec.Options); err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	timeoutStop, err := common.ParseOptionalInt(app.Spec.Options, "timeout_stop_sec", 30, 5, 300)
	if err != nil {
		return runtimes.EnvConfigResult{}, err
	}

	ver := resolveRuntimeVersion(app.Spec, engine)
	if err := common.ValidateSafeVersion(ver); err != nil {
		return runtimes.EnvConfigResult{}, err
	}

	runtimeBinDir := runtimeBinDirFor(engine, ver)
	sharedDir := resolveSharedDir(app)

	env := map[string]string{
		"NODE_ENV":              "production",
		"npm_config_cache":      filepath.Join(sharedDir, "npm-cache"),
		"COREPACK_HOME":         filepath.Join(sharedDir, "corepack"),
		"YARN_CACHE_FOLDER":     filepath.Join(sharedDir, "yarn-cache"),
		"PNPM_HOME":             filepath.Join(sharedDir, "pnpm"),
		"BUN_INSTALL_CACHE_DIR": filepath.Join(sharedDir, "bun-cache"),
	}

	staticExport, _ := isStaticExport(app.Spec)
	if !isWorkerApp(app.Spec) && !staticExport {
		port := app.Spec.Port
		if port <= 0 {
			port = 3000
		}
		portStr := strconv.Itoa(port)
		env["PORT"] = portStr
		env["HOST"] = "127.0.0.1"

		switch normalizeFramework(app.Spec.Framework) {
		case "nextjs":
			env["HOSTNAME"] = "127.0.0.1"
			env["NEXT_TELEMETRY_DISABLED"] = "1"
		case "nuxt":
			env["NITRO_HOST"] = "127.0.0.1"
			env["NITRO_PORT"] = portStr
		}
	}

	if procMgr == "pm2" && !staticExport {
		pm2Home, err := resolvePM2Home(app)
		if err != nil {
			return runtimes.EnvConfigResult{}, err
		}
		env["PM2_HOME"] = pm2Home
		env["PM2_KILL_TIMEOUT"] = strconv.Itoa(timeoutStop * 1000)
	}

	return runtimes.EnvConfigResult{
		Environment:   env,
		RuntimeBinDir: runtimeBinDir,
	}, nil
}

func (p *Provider) BuildApplication(ctx context.Context, app runtimes.AppContext, releaseDir string, logs runtimes.LogSink) (runtimes.BuildArtifact, error) {
	if app.Node == nil {
		return runtimes.BuildArtifact{}, fmt.Errorf("%w: node client is required for Node.js build", runtimes.ErrInvalidInput)
	}
	if err := common.ValidateAbsolutePath("release_dir", releaseDir); err != nil {
		return runtimes.BuildArtifact{}, err
	}
	if app.Spec.WorkingDir != "" {
		if err := common.ValidateRelativeSubdir("working_dir", app.Spec.WorkingDir); err != nil {
			return runtimes.BuildArtifact{}, err
		}
	}

	engine, err := resolveRuntimeEngine(app.Spec)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}
	procMgr, err := resolveProcessManager(app.Spec)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}
	outMode, err := resolveOutputMode(app.Spec)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}
	monorepoTool, err := resolveMonorepoTool(app.Spec)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}
	if filter := strings.TrimSpace(app.Spec.Options["monorepo_filter"]); filter != "" {
		if err := validateMonorepoFilter(filter); err != nil {
			return runtimes.BuildArtifact{}, err
		}
	}
	if entry := strings.TrimSpace(app.Spec.Options["entry_file"]); entry != "" {
		if err := validateSafeRelFile("entry_file", entry); err != nil {
			return runtimes.BuildArtifact{}, err
		}
	}
	if outDir := strings.TrimSpace(app.Spec.Options["output_dir"]); outDir != "" {
		if err := validateSafeRelFile("output_dir", outDir); err != nil {
			return runtimes.BuildArtifact{}, err
		}
	}
	skipInstall, err := common.ParseOptionalBool(app.Spec.Options, "skip_install", false)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}
	skipBuild, err := common.ParseOptionalBool(app.Spec.Options, "skip_build", false)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}
	runBuildOpt, err := common.ParseOptionalBool(app.Spec.Options, "run_build", false)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}
	installAtRoot, err := common.ParseOptionalBool(app.Spec.Options, "install_at_root", false)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}

	ver := strings.TrimSpace(app.Spec.RuntimeVersion)
	if ver == "" {
		if detected, detErr := p.DetectInstalledVersions(ctx, app.Node); detErr == nil {
			for _, inst := range detected {
				if (engine == "bun" && isBunInstall(inst)) || (engine == "node" && !isBunInstall(inst)) {
					ver = inst.Version
					break
				}
			}
		}
		if ver == "" {
			ver = resolveRuntimeVersion(app.Spec, engine)
		}
	}
	if err := common.ValidateSafeVersion(ver); err != nil {
		return runtimes.BuildArtifact{}, err
	}

	runtimeBinDir := runtimeBinDirFor(engine, ver)
	runtimeBin := runtimeBinaryFor(engine, ver)

	// Strictly query app.Node (never control-plane local disk).
	exists, err := app.Node.FileExists(ctx, runtimeBin)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}
	if !exists {
		return runtimes.BuildArtifact{}, fmt.Errorf("%w: %s runtime %s not found at %s", runtimes.ErrVersionNotInstalled, engine, ver, runtimeBin)
	}

	appWorkDir := releaseDir
	if app.Spec.WorkingDir != "" && app.Spec.WorkingDir != "." {
		appWorkDir = filepath.Join(releaseDir, app.Spec.WorkingDir)
	}
	installWorkDir := appWorkDir
	if installAtRoot || monorepoTool != "" {
		installWorkDir = releaseDir
	}

	pm, corepackMgr, hasPackageLock, err := detectPackageManager(ctx, app.Node, app.Spec, engine, installWorkDir)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}

	sharedDir := resolveSharedDir(app)
	buildEnv := map[string]string{
		"CI":                    "true",
		"NODE_ENV":              "development", // ensure devDependencies are installed for builds
		"npm_config_cache":      filepath.Join(sharedDir, "npm-cache"),
		"COREPACK_HOME":         filepath.Join(sharedDir, "corepack"),
		"YARN_CACHE_FOLDER":     filepath.Join(sharedDir, "yarn-cache"),
		"PNPM_HOME":             filepath.Join(sharedDir, "pnpm"),
		"BUN_INSTALL_CACHE_DIR": filepath.Join(sharedDir, "bun-cache"),
		"PATH":                  runtimeBinDir + ":/usr/local/bin:/usr/bin:/bin",
	}
	if normalizeFramework(app.Spec.Framework) == "nextjs" {
		buildEnv["NEXT_TELEMETRY_DISABLED"] = "1"
	}

	// Stage 1: Install dependencies.
	if !skipInstall {
		var installCmd []string
		if len(app.Spec.InstallCommand) > 0 {
			if err := common.ValidateArgv("install_command", app.Spec.InstallCommand); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			installCmd = append([]string(nil), app.Spec.InstallCommand...)
		} else {
			installCmd = defaultInstallCommand(engine, pm, corepackMgr, runtimeBinDir, hasPackageLock)
		}
		if logs != nil {
			_ = logs.WriteLog("stdout", []byte(fmt.Sprintf("installing dependencies via %s in %s\n", pm, installWorkDir)))
		}
		if err := runCommandWithEnv(ctx, app.Node, installWorkDir, installCmd, buildEnv, logs); err != nil {
			return runtimes.BuildArtifact{}, err
		}
	}

	// Stage 2: Build application (custom BuildCommand, monorepo build, or framework preset).
	fw := normalizeFramework(app.Spec.Framework)
	needsBuild := len(app.Spec.BuildCommand) > 0 || runBuildOpt || monorepoTool != "" || frameworkNeedsBuild(fw)
	if !skipBuild && needsBuild {
		buildWorkDir := appWorkDir
		var buildCmd []string
		switch {
		case len(app.Spec.BuildCommand) > 0:
			if err := common.ValidateArgv("build_command", app.Spec.BuildCommand); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			buildCmd = append([]string(nil), app.Spec.BuildCommand...)
		case monorepoTool != "":
			buildWorkDir = releaseDir
			buildCmd = monorepoBuildCommand(engine, monorepoTool, pm, corepackMgr, runtimeBinDir, app.Spec)
		default:
			buildCmd = pkgRunCommand(engine, pm, corepackMgr, runtimeBinDir, "build")
		}
		if logs != nil {
			_ = logs.WriteLog("stdout", []byte(fmt.Sprintf("building %s application in %s\n", fwDisplay(fw), buildWorkDir)))
		}
		if err := runCommandWithEnv(ctx, app.Node, buildWorkDir, buildCmd, buildEnv, logs); err != nil {
			return runtimes.BuildArtifact{}, err
		}
	}

	staticExport, _ := isStaticExport(app.Spec)
	var entryPoint []string
	var artifactPath string
	if staticExport {
		outDir := resolveStaticOutputDir(app.Spec)
		artifactPath = filepath.Join(appWorkDir, outDir)
	} else {
		entryPoint, err = resolveStartCommand(app.Spec, runtimeBin)
		if err != nil {
			return runtimes.BuildArtifact{}, err
		}
		artifactPath = appWorkDir
	}

	digest, err := computeRemoteArtifactDigest(ctx, app.Node, appWorkDir, releaseDir, app.Spec.AppID, ver, pm)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}

	metadata := map[string]string{
		"runtime_engine":  engine,
		"runtime_version": ver,
		"package_manager": pm,
		"framework":       fw,
		"process_manager": procMgr,
		"working_dir":     appWorkDir,
	}
	if app.Spec.WorkingDir != "" && app.Spec.WorkingDir != "." {
		metadata["monorepo_working_dir"] = app.Spec.WorkingDir
	}
	if monorepoTool != "" {
		metadata["monorepo_tool"] = monorepoTool
	}
	if fw == "nextjs" {
		mode := outMode
		if mode == "" {
			mode = "ssr"
		}
		metadata["nextjs_mode"] = mode
		if mode == "standalone" {
			metadata["static_assets"] = ".next/static"
		}
	}
	if staticExport {
		metadata["static_export"] = "true"
		metadata["output_dir"] = resolveStaticOutputDir(app.Spec)
	}
	if procMgr == "pm2" && !staticExport {
		if pm2Home, pm2Err := resolvePM2Home(app); pm2Err == nil {
			metadata["pm2_home"] = pm2Home
		}
	}

	return runtimes.BuildArtifact{
		ReleaseDir:   releaseDir,
		ArtifactPath: artifactPath,
		SHA256:       digest,
		EntryPoint:   entryPoint,
		Metadata:     metadata,
	}, nil
}

func (p *Provider) ProvisionService(_ context.Context, app runtimes.AppContext, release runtimes.ReleaseContext) (runtimes.ServiceUnitSpec, error) {
	if err := common.ValidateNoInjection("app_id", app.Spec.AppID); err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	if strings.TrimSpace(app.AppDir) != "" {
		if err := common.ValidateAbsolutePath("app_dir", app.AppDir); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
	}
	if release.ReleaseDir != "" {
		if err := common.ValidateAbsolutePath("release.release_dir", release.ReleaseDir); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
	}
	if app.Spec.WorkingDir != "" {
		if err := common.ValidateRelativeSubdir("working_dir", app.Spec.WorkingDir); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
	}

	staticExport, err := isStaticExport(app.Spec)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	// Static exports (e.g. Next.js `output: 'export'`, Astro static) are served
	// directly by Nginx with zero background Node.js process footprint.
	if staticExport {
		return runtimes.ServiceUnitSpec{}, nil
	}

	engine, err := resolveRuntimeEngine(app.Spec)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	procMgr, err := resolveProcessManager(app.Spec)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	timeoutStop, err := common.ParseOptionalInt(app.Spec.Options, "timeout_stop_sec", 30, 5, 300)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	ver := resolveRuntimeVersion(app.Spec, engine)
	if strings.TrimSpace(app.Spec.RuntimeVersion) == "" {
		if metaVer := strings.TrimSpace(release.Artifact.Metadata["runtime_version"]); metaVer != "" {
			ver = metaVer
		}
	}
	if err := common.ValidateSafeVersion(ver); err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	runtimeBinDir := runtimeBinDirFor(engine, ver)
	runtimeBin := runtimeBinaryFor(engine, ver)

	nextJSSSR := isNextJSSSR(app.Spec)
	var baseCmd []string
	switch {
	case len(app.Spec.StartCommand) > 0:
		if err := common.ValidateArgv("start_command", app.Spec.StartCommand); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
		baseCmd = append([]string(nil), app.Spec.StartCommand...)
	case nextJSSSR:
		// Always derive Next.js SSR start command from active app.Spec.Port so
		// Blue/Green alternate-port cutovers bind the active port rather than a
		// stale build-time `-p` port baked into BuildArtifact.EntryPoint.
		baseCmd, err = resolveStartCommand(app.Spec, runtimeBin)
		if err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
	case len(release.Artifact.EntryPoint) > 0:
		if err := common.ValidateArgv("entry_point", release.Artifact.EntryPoint); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
		baseCmd = append([]string(nil), release.Artifact.EntryPoint...)
	default:
		baseCmd, err = resolveStartCommand(app.Spec, runtimeBin)
		if err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
	}

	var execStart []string
	var execReload []string
	if procMgr == "pm2" {
		pm2Home, err := resolvePM2Home(app)
		if err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
		instances, err := resolvePM2Instances(app.Spec)
		if err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
		pm2RuntimeBin := strings.TrimSpace(app.Spec.Options["pm2_runtime_bin"])
		if pm2RuntimeBin == "" {
			pm2RuntimeBin = filepath.Join(runtimeBinDir, "pm2-runtime")
		} else if err := common.ValidateAbsolutePath("pm2_runtime_bin", pm2RuntimeBin); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
		pm2Bin := filepath.Join(filepath.Dir(pm2RuntimeBin), "pm2")
		appToken := sanitizeUnitToken(app.Spec.Name, app.Spec.ShortID)
		if appToken == "app" {
			appToken = sanitizeUnitToken(app.Spec.ShortID, app.Spec.AppID)
		}

		if eco := strings.TrimSpace(app.Spec.Options["pm2_ecosystem"]); eco != "" {
			if err := validateSafeRelFile("pm2_ecosystem", eco); err != nil {
				return runtimes.ServiceUnitSpec{}, err
			}
			execStart = []string{
				"/usr/bin/env",
				"PM2_HOME=" + pm2Home,
				pm2RuntimeBin,
				"start",
				eco,
			}
		} else {
			killTimeoutMS := strconv.Itoa(timeoutStop * 1000)
			execStart = []string{
				"/usr/bin/env",
				"PM2_HOME=" + pm2Home,
				pm2RuntimeBin,
				"start",
				"--name", appToken,
				"--instances", instances,
				"--kill-timeout", killTimeoutMS,
			}
			if len(baseCmd) >= 2 && isRuntimeInterpreter(baseCmd[0]) {
				execStart = append(execStart, "--interpreter", baseCmd[0], baseCmd[1])
				if len(baseCmd) > 2 {
					execStart = append(execStart, "--")
					execStart = append(execStart, baseCmd[2:]...)
				}
			} else {
				execStart = append(execStart, baseCmd[0])
				if len(baseCmd) > 1 {
					execStart = append(execStart, "--")
					execStart = append(execStart, baseCmd[1:]...)
				}
			}
		}
		if err := common.ValidateArgv("exec_start", execStart); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}

		execReload = []string{
			"/usr/bin/env",
			"PM2_HOME=" + pm2Home,
			pm2Bin,
			"reload",
			appToken,
		}
		if err := common.ValidateArgv("exec_reload", execReload); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
	} else {
		execStart = baseCmd
	}

	workDir := filepath.Join(app.AppDir, "current")
	if strings.TrimSpace(app.AppDir) == "" {
		workDir = release.ReleaseDir
	}
	if app.Spec.WorkingDir != "" && app.Spec.WorkingDir != "." && workDir != "" {
		workDir = filepath.Join(workDir, app.Spec.WorkingDir)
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

	port := app.Spec.Port
	if isWorkerApp(app.Spec) {
		port = 0
	}

	return runtimes.ServiceUnitSpec{
		UnitName:              serviceUnitName(app.Spec),
		Description:           fmt.Sprintf("Hosting Panel Node.js App %s", app.Spec.AppID),
		ServiceType:           "simple",
		WorkingDir:            workDir,
		ExecStart:             execStart,
		ExecReload:            execReload,
		EnvironmentFile:       app.SecretsPath,
		Username:              app.Username,
		GroupName:             app.GroupName,
		Port:                  port,
		CPUQuotaPercent:       cpuQuota,
		MemoryHighMB:          memHigh,
		MemoryMaxMB:           memMax,
		TasksMax:              256,
		RestartPolicy:         "on-failure",
		RestartSec:            2,
		StartLimitIntervalSec: 60,
		StartLimitBurst:       5,
		TimeoutStopSec:        timeoutStop,
	}, nil
}

func (p *Provider) GenerateNginxConfig(_ context.Context, app runtimes.AppContext, upstream runtimes.UpstreamTarget) (runtimes.NginxSiteSpec, error) {
	// Non-HTTP background workers (BullMQ, Agenda, custom consumers) skip Nginx
	// vhost generation and expose no listening port.
	if isWorkerApp(app.Spec) {
		return runtimes.NginxSiteSpec{}, nil
	}

	if err := common.ValidateNoInjection("app_id", app.Spec.AppID); err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	if strings.TrimSpace(app.AppDir) != "" {
		if err := common.ValidateAbsolutePath("app_dir", app.AppDir); err != nil {
			return runtimes.NginxSiteSpec{}, err
		}
	}
	if err := common.ValidateServerNames(app.Spec.Domains); err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	if app.Spec.WorkingDir != "" {
		if err := common.ValidateRelativeSubdir("working_dir", app.Spec.WorkingDir); err != nil {
			return runtimes.NginxSiteSpec{}, err
		}
	}

	tlsEnabled, err := common.ParseOptionalBool(app.Spec.Options, "tls_enabled", false)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	forceHTTPS, err := common.ParseOptionalBool(app.Spec.Options, "force_https", tlsEnabled)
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

	staticExport, err := isStaticExport(app.Spec)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	if staticExport {
		spaFallback, err := common.ParseOptionalBool(app.Spec.Options, "spa_fallback", false)
		if err != nil {
			return runtimes.NginxSiteSpec{}, err
		}
		outDir := resolveStaticOutputDir(app.Spec)
		if err := common.ValidateRelativeSubdir("output_dir", outDir); err != nil {
			return runtimes.NginxSiteSpec{}, err
		}
		baseDir := filepath.Join(app.AppDir, "current")
		if strings.TrimSpace(app.AppDir) == "" {
			baseDir = filepath.Join("/srv/apps", sanitizeUnitToken(app.Spec.ShortID, app.Spec.AppID), "current")
		}
		if app.Spec.WorkingDir != "" && app.Spec.WorkingDir != "." {
			baseDir = filepath.Join(baseDir, app.Spec.WorkingDir)
		}
		staticRoot := filepath.Join(baseDir, outDir)
		if err := common.ValidateAbsolutePath("static_root", staticRoot); err != nil {
			return runtimes.NginxSiteSpec{}, err
		}
		return runtimes.NginxSiteSpec{
			AppID:           app.Spec.AppID,
			ServerNames:     append([]string(nil), app.Spec.Domains...),
			Upstream:        runtimes.UpstreamTarget{Kind: runtimes.UpstreamStatic},
			TLSEnabled:      tlsEnabled,
			ForceHTTPS:      forceHTTPS,
			StaticRoot:      staticRoot,
			SPAFallback:     spaFallback,
			StaticLocations: staticLocations,
			ExtraHeaders:    extraHeaders,
			RateLimitRPS:    rateLimitRPS,
		}, nil
	}

	resolvedUpstream, err := resolveHTTPUpstream(app, upstream)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	// Node.js HTTP apps default to WebSocket support enabled for Upgrade/Connection headers.
	wsEnabled, err := common.ParseOptionalBool(app.Spec.Options, "websocket_enabled", true)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	grpcEnabled, err := common.ParseOptionalBool(app.Spec.Options, "grpc_enabled", false)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	readTimeoutSec, err := common.ParseOptionalInt(app.Spec.Options, "proxy_read_timeout_sec", 60, 1, 86400)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	clientMaxBodyMB, err := common.ParseOptionalInt(app.Spec.Options, "client_max_body_size_mb", 20, 1, 10240)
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
	if isWorkerApp(app.Spec) {
		return runtimes.HealthProbeConfig{
			Type:             runtimes.ProbeCommand,
			Command:          []string{"systemctl", "is-active", "--quiet", serviceUnitName(app.Spec)},
			Interval:         30 * time.Second,
			Timeout:          5 * time.Second,
			StartupGrace:     10 * time.Second,
			FailureThreshold: 3,
		}
	}
	if staticExport, _ := isStaticExport(app.Spec); staticExport {
		port := app.Spec.Port
		if port <= 0 {
			port = 80
		}
		return runtimes.HealthProbeConfig{
			Type:               runtimes.ProbeHTTP,
			Path:               "/",
			Port:               port,
			ExpectedStatusCode: 200,
			Interval:           30 * time.Second,
			Timeout:            3 * time.Second,
			StartupGrace:       2 * time.Second,
			FailureThreshold:   3,
		}
	}
	port := app.Spec.Port
	if port <= 0 {
		port = 3000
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
		StartupGrace:       10 * time.Second,
		FailureThreshold:   3,
	}
}

func (p *Provider) ManageLifecycle(ctx context.Context, app runtimes.AppContext, action runtimes.LifecycleAction) error {
	if err := common.ValidateLifecycleAction(action); err != nil {
		return err
	}
	if staticExport, _ := isStaticExport(app.Spec); staticExport {
		return nil
	}
	if app.Node == nil {
		return nil
	}
	unit := serviceUnitName(app.Spec)
	res, err := app.Node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"systemctl", string(action), unit},
		TimeoutSeconds: 30,
	})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("systemctl %s %s failed (exit %d): %s", action, unit, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

func (p *Provider) GetRuntimeMetrics(_ context.Context, _ runtimes.AppContext) (runtimes.RuntimeMetrics, error) {
	return runtimes.RuntimeMetrics{
		ProviderID:  runtimes.ProviderNodeJS,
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

func normalizeFramework(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "generic", "http", "node", "nodejs", "bun":
		return "generic"
	case "next", "nextjs", "nextjs-ssr", "nextjs-standalone", "nextjs-static":
		return "nextjs"
	case "nest", "nestjs":
		return "nestjs"
	case "express":
		return "express"
	case "fastify":
		return "fastify"
	case "nuxt", "nuxtjs":
		return "nuxt"
	case "remix":
		return "remix"
	case "svelte", "sveltekit":
		return "sveltekit"
	case "astro":
		return "astro"
	case "worker", "bullmq", "agenda":
		return "worker"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func fwDisplay(fw string) string {
	if fw == "" {
		return "generic"
	}
	return fw
}

func isWorkerApp(spec runtimes.AppSpec) bool {
	if spec.IsWorker {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(spec.Framework)) {
	case "worker", "bullmq", "agenda":
		return true
	default:
		return false
	}
}

func resolveOutputMode(spec runtimes.AppSpec) (string, error) {
	fwRaw := strings.ToLower(strings.TrimSpace(spec.Framework))
	raw := strings.ToLower(strings.TrimSpace(spec.Options["nextjs_mode"]))
	if raw == "" {
		raw = strings.ToLower(strings.TrimSpace(spec.Options["output_mode"]))
	}
	if raw == "" {
		switch fwRaw {
		case "nextjs-standalone":
			return "standalone", nil
		case "nextjs-static":
			return "static", nil
		case "nextjs-ssr":
			return "ssr", nil
		}
		return "", nil
	}
	switch raw {
	case "ssr", "standalone", "static":
		return raw, nil
	default:
		return "", fmt.Errorf("%w: unsupported output/nextjs mode %q (expected ssr, standalone, or static)", runtimes.ErrInvalidInput, raw)
	}
}

func isStaticExport(spec runtimes.AppSpec) (bool, error) {
	mode, err := resolveOutputMode(spec)
	if err != nil {
		return false, err
	}
	if mode != "static" {
		return false, nil
	}
	fw := normalizeFramework(spec.Framework)
	return fw == "nextjs" || fw == "astro", nil
}

func resolveStaticOutputDir(spec runtimes.AppSpec) string {
	if d := strings.TrimSpace(spec.Options["output_dir"]); d != "" {
		return d
	}
	if normalizeFramework(spec.Framework) == "astro" {
		return "dist"
	}
	return "out"
}

func resolveRuntimeEngine(spec runtimes.AppSpec) (string, error) {
	raw := strings.ToLower(strings.TrimSpace(spec.Options["runtime_engine"]))
	if raw == "" {
		raw = strings.ToLower(strings.TrimSpace(spec.Options["runtime"]))
	}
	switch raw {
	case "", "node", "nodejs":
		if raw == "" {
			if strings.EqualFold(strings.TrimSpace(spec.Options["package_manager"]), "bun") ||
				strings.EqualFold(strings.TrimSpace(spec.Framework), "bun") ||
				isBunVersion(strings.TrimSpace(spec.RuntimeVersion)) {
				return "bun", nil
			}
		}
		return "node", nil
	case "bun":
		return "bun", nil
	default:
		return "", fmt.Errorf("%w: unsupported runtime_engine %q (expected node or bun)", runtimes.ErrInvalidInput, raw)
	}
}

func resolveRuntimeVersion(spec runtimes.AppSpec, engine string) string {
	if v := strings.TrimSpace(spec.RuntimeVersion); v != "" {
		return v
	}
	if engine == "bun" {
		return recommendedBunVersion
	}
	return recommendedVersion
}

func runtimeBinDirFor(engine, ver string) string {
	if engine == "bun" {
		return filepath.Join(runtimesBunRoot, ver, "bin")
	}
	return filepath.Join(runtimesNodeRoot, ver, "bin")
}

func runtimeBinaryFor(engine, ver string) string {
	if engine == "bun" {
		return filepath.Join(runtimesBunRoot, ver, "bin", "bun")
	}
	return filepath.Join(runtimesNodeRoot, ver, "bin", "node")
}

func isRuntimeInterpreter(bin string) bool {
	base := strings.ToLower(filepath.Base(bin))
	return base == "node" || base == "bun"
}

func resolvePackageManagerOption(spec runtimes.AppSpec) (string, error) {
	raw := strings.ToLower(strings.TrimSpace(spec.Options["package_manager"]))
	switch raw {
	case "", "npm", "pnpm", "yarn", "corepack", "bun":
		return raw, nil
	default:
		return "", fmt.Errorf("%w: unsupported package_manager %q (expected npm, pnpm, yarn, corepack, or bun)", runtimes.ErrInvalidInput, raw)
	}
}

func resolveCorepackManager(spec runtimes.AppSpec) (string, error) {
	raw := strings.ToLower(strings.TrimSpace(spec.Options["corepack_manager"]))
	switch raw {
	case "", "pnpm", "yarn":
		return raw, nil
	default:
		return "", fmt.Errorf("%w: unsupported corepack_manager %q (expected pnpm or yarn)", runtimes.ErrInvalidInput, raw)
	}
}

func detectPackageManager(ctx context.Context, node runtimes.NodeClient, spec runtimes.AppSpec, engine, dir string) (pm string, corepackMgr string, hasPackageLock bool, err error) {
	pm, err = resolvePackageManagerOption(spec)
	if err != nil {
		return "", "", false, err
	}
	corepackMgr, err = resolveCorepackManager(spec)
	if err != nil {
		return "", "", false, err
	}

	if pm == "" {
		if engine == "bun" {
			pm = "bun"
		} else {
			// Check package-lock.json first so mock nodes with defaultExists=true default to npm.
			if ok, existErr := node.FileExists(ctx, filepath.Join(dir, "package-lock.json")); existErr != nil {
				return "", "", false, existErr
			} else if ok {
				return "npm", "", true, nil
			}
			if ok, existErr := node.FileExists(ctx, filepath.Join(dir, "pnpm-lock.yaml")); existErr != nil {
				return "", "", false, existErr
			} else if ok {
				return "pnpm", "", false, nil
			}
			if ok, existErr := node.FileExists(ctx, filepath.Join(dir, "yarn.lock")); existErr != nil {
				return "", "", false, existErr
			} else if ok {
				return "yarn", "", false, nil
			}
			return "npm", "", false, nil
		}
	}

	switch pm {
	case "npm":
		ok, existErr := node.FileExists(ctx, filepath.Join(dir, "package-lock.json"))
		if existErr != nil {
			return "", "", false, existErr
		}
		hasPackageLock = ok
	case "corepack":
		if corepackMgr == "" {
			if ok, existErr := node.FileExists(ctx, filepath.Join(dir, "pnpm-lock.yaml")); existErr != nil {
				return "", "", false, existErr
			} else if ok {
				corepackMgr = "pnpm"
			} else if ok, existErr := node.FileExists(ctx, filepath.Join(dir, "yarn.lock")); existErr != nil {
				return "", "", false, existErr
			} else if ok {
				corepackMgr = "yarn"
			} else {
				corepackMgr = "pnpm"
			}
		}
	}
	return pm, corepackMgr, hasPackageLock, nil
}

func resolvePMBinary(engine, runtimeBinDir, binName string) string {
	switch binName {
	case "bun":
		if engine == "bun" {
			return filepath.Join(runtimeBinDir, "bun")
		}
		return "bun"
	case "npm", "npx", "corepack":
		if engine == "node" {
			return filepath.Join(runtimeBinDir, binName)
		}
		return binName
	default:
		return binName
	}
}

func defaultInstallCommand(engine, pm, corepackMgr, runtimeBinDir string, hasPackageLock bool) []string {
	switch pm {
	case "pnpm":
		return []string{"pnpm", "install", "--frozen-lockfile"}
	case "yarn":
		return []string{"yarn", "install", "--immutable"}
	case "corepack":
		cpBin := resolvePMBinary(engine, runtimeBinDir, "corepack")
		if corepackMgr == "yarn" {
			return []string{cpBin, "yarn", "install", "--immutable"}
		}
		return []string{cpBin, "pnpm", "install", "--frozen-lockfile"}
	case "bun":
		return []string{resolvePMBinary(engine, runtimeBinDir, "bun"), "install", "--frozen-lockfile"}
	default:
		npmBin := resolvePMBinary(engine, runtimeBinDir, "npm")
		if hasPackageLock {
			return []string{npmBin, "ci", "--no-audit", "--no-fund"}
		}
		return []string{npmBin, "install", "--no-audit", "--no-fund"}
	}
}

func pkgRunCommand(engine, pm, corepackMgr, runtimeBinDir, script string) []string {
	switch pm {
	case "pnpm":
		return []string{"pnpm", "run", script}
	case "yarn":
		return []string{"yarn", "run", script}
	case "corepack":
		mgr := corepackMgr
		if mgr == "" {
			mgr = "pnpm"
		}
		return []string{resolvePMBinary(engine, runtimeBinDir, "corepack"), mgr, "run", script}
	case "bun":
		return []string{resolvePMBinary(engine, runtimeBinDir, "bun"), "run", script}
	default:
		return []string{resolvePMBinary(engine, runtimeBinDir, "npm"), "run", script}
	}
}

func pkgExecPrefix(engine, pm, corepackMgr, runtimeBinDir string) []string {
	switch pm {
	case "pnpm":
		return []string{"pnpm", "exec"}
	case "yarn":
		return []string{"yarn", "exec"}
	case "corepack":
		mgr := corepackMgr
		if mgr == "" {
			mgr = "pnpm"
		}
		return []string{resolvePMBinary(engine, runtimeBinDir, "corepack"), mgr, "exec"}
	case "bun":
		return []string{resolvePMBinary(engine, runtimeBinDir, "bun"), "x"}
	default:
		return []string{resolvePMBinary(engine, runtimeBinDir, "npx"), "--no-install"}
	}
}

func resolveMonorepoTool(spec runtimes.AppSpec) (string, error) {
	raw := strings.ToLower(strings.TrimSpace(spec.Options["monorepo_tool"]))
	switch raw {
	case "":
		return "", nil
	case "turbo", "turborepo":
		return "turborepo", nil
	case "nx":
		return "nx", nil
	default:
		return "", fmt.Errorf("%w: unsupported monorepo_tool %q (expected turborepo or nx)", runtimes.ErrInvalidInput, raw)
	}
}

func validateMonorepoFilter(filter string) error {
	if err := common.ValidateNoInjection("monorepo_filter", filter); err != nil {
		return err
	}
	if strings.HasPrefix(filter, "-") || strings.ContainsAny(filter, " \t") || !safeFilterRe.MatchString(filter) {
		return fmt.Errorf("%w: invalid monorepo_filter %q", runtimes.ErrInvalidInput, filter)
	}
	return nil
}

func monorepoBuildCommand(engine, tool, pm, corepackMgr, runtimeBinDir string, spec runtimes.AppSpec) []string {
	prefix := pkgExecPrefix(engine, pm, corepackMgr, runtimeBinDir)
	filter := strings.TrimSpace(spec.Options["monorepo_filter"])
	if tool == "nx" {
		if filter != "" {
			return append(prefix, "nx", "build", filter)
		}
		if spec.WorkingDir != "" && spec.WorkingDir != "." {
			return append(prefix, "nx", "build", filepath.Base(spec.WorkingDir))
		}
		return append(prefix, "nx", "run-many", "--target=build")
	}
	// Turborepo
	cmd := append(prefix, "turbo", "run", "build")
	if filter != "" {
		cmd = append(cmd, "--filter="+filter)
	}
	return cmd
}

func isNextJSSSR(spec runtimes.AppSpec) bool {
	if isWorkerApp(spec) || strings.TrimSpace(spec.Options["entry_file"]) != "" {
		return false
	}
	if normalizeFramework(spec.Framework) != "nextjs" {
		return false
	}
	mode, err := resolveOutputMode(spec)
	if err != nil {
		return false
	}
	return mode == "" || mode == "ssr"
}

func frameworkNeedsBuild(fw string) bool {
	switch fw {
	case "nextjs", "nestjs", "nuxt", "remix", "sveltekit", "astro":
		return true
	default:
		return false
	}
}

func resolveStartCommand(spec runtimes.AppSpec, runtimeBin string) ([]string, error) {
	if len(spec.StartCommand) > 0 {
		if err := common.ValidateArgv("start_command", spec.StartCommand); err != nil {
			return nil, err
		}
		return append([]string(nil), spec.StartCommand...), nil
	}

	if entry := strings.TrimSpace(spec.Options["entry_file"]); entry != "" {
		if err := validateSafeRelFile("entry_file", entry); err != nil {
			return nil, err
		}
		return []string{runtimeBin, entry}, nil
	}

	if isWorkerApp(spec) {
		return []string{runtimeBin, "worker.js"}, nil
	}

	port := spec.Port
	if port <= 0 {
		port = 3000
	}
	portStr := strconv.Itoa(port)

	fw := normalizeFramework(spec.Framework)
	switch fw {
	case "nextjs":
		mode, err := resolveOutputMode(spec)
		if err != nil {
			return nil, err
		}
		if mode == "standalone" {
			return []string{runtimeBin, ".next/standalone/server.js"}, nil
		}
		return []string{runtimeBin, "node_modules/.bin/next", "start", "-H", "127.0.0.1", "-p", portStr}, nil
	case "nestjs":
		return []string{runtimeBin, "dist/main.js"}, nil
	case "express", "fastify":
		return []string{runtimeBin, "server.js"}, nil
	case "nuxt":
		return []string{runtimeBin, ".output/server/index.mjs"}, nil
	case "remix":
		return []string{runtimeBin, "node_modules/.bin/remix-serve", "./build/server/index.js"}, nil
	case "sveltekit":
		return []string{runtimeBin, "build/index.js"}, nil
	case "astro":
		return []string{runtimeBin, "dist/server/entry.mjs"}, nil
	default:
		return []string{runtimeBin, "index.js"}, nil
	}
}

func resolveProcessManager(spec runtimes.AppSpec) (string, error) {
	raw := strings.ToLower(strings.TrimSpace(spec.Options["process_manager"]))
	switch raw {
	case "", "systemd":
		return "systemd", nil
	case "pm2":
		return "pm2", nil
	default:
		return "", fmt.Errorf("%w: unsupported process_manager %q (expected systemd or pm2)", runtimes.ErrInvalidInput, raw)
	}
}

func resolvePM2Instances(spec runtimes.AppSpec) (string, error) {
	raw := strings.TrimSpace(spec.Options["pm2_instances"])
	if raw == "" {
		return "1", nil
	}
	if strings.EqualFold(raw, "max") {
		return "max", nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 64 {
		return "", fmt.Errorf("%w: invalid pm2_instances %q (expected 1..64 or max)", runtimes.ErrInvalidInput, raw)
	}
	return strconv.Itoa(n), nil
}

func validateSafeRelFile(field, p string) error {
	if strings.HasPrefix(p, "-") {
		return fmt.Errorf("%w: %s must not start with '-'", runtimes.ErrInvalidInput, field)
	}
	return common.ValidateRelativeSubdir(field, p)
}

func resolvePM2Home(app runtimes.AppContext) (string, error) {
	var base string
	if strings.TrimSpace(app.AppDir) != "" {
		if err := common.ValidateAbsolutePath("app_dir", app.AppDir); err != nil {
			return "", err
		}
		base = filepath.Clean(app.AppDir)
	} else {
		token := strings.TrimSpace(app.Spec.AppID)
		if token == "" {
			token = sanitizeUnitToken(app.Spec.ShortID, app.Spec.AppID)
		} else if err := common.ValidateNoInjection("app_id", token); err != nil {
			return "", err
		} else if strings.ContainsAny(token, "/\\ \t") {
			return "", fmt.Errorf("%w: app_id %q must not contain path separators or whitespace", runtimes.ErrInvalidInput, token)
		}
		base = filepath.Join("/srv/apps", token)
	}
	pm2Home := filepath.Join(base, ".pm2")
	if err := common.ValidateAbsolutePath("pm2_home", pm2Home); err != nil {
		return "", err
	}
	return pm2Home, nil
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

func computeRemoteArtifactDigest(ctx context.Context, node runtimes.NodeClient, appWorkDir, releaseDir, appID, ver, pm string) (string, error) {
	pkgJSON := filepath.Join(appWorkDir, "package.json")
	exists, err := node.FileExists(ctx, pkgJSON)
	if err != nil {
		return "", err
	}
	if exists {
		shaRes, err := node.RunCommand(ctx, runtimes.CommandRequest{
			Command:        []string{"sha256sum", pkgJSON},
			TimeoutSeconds: 30,
		})
		if err != nil {
			return "", err
		}
		if shaRes.ExitCode == 0 {
			fields := strings.Fields(shaRes.Stdout)
			if len(fields) > 0 && sha256HexRe.MatchString(fields[0]) {
				return strings.ToLower(fields[0]), nil
			}
		}
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s", appID, releaseDir, ver, pm)))
	return hex.EncodeToString(sum[:]), nil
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
		return fmt.Errorf("nodejs build command %q failed: %w", argv[0], err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("nodejs build command %q exited with status %d", argv[0], res.ExitCode)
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
	if isWorkerApp(spec) {
		return "app-" + token + "-worker.service"
	}
	return "app-" + token + ".service"
}

func sanitizeUnitToken(primary, fallback string) string {
	for _, candidate := range []string{primary, fallback} {
		var b strings.Builder
		for _, r := range strings.TrimSpace(candidate) {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				b.WriteRune(r)
			}
		}
		token := strings.TrimLeft(b.String(), "-")
		if token != "" {
			return token
		}
	}
	return "app"
}

func hasMatchingVersion(installed []runtimes.InstalledVersion, requested string) bool {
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

func sortInstalledDesc(versions []runtimes.InstalledVersion) {
	sort.SliceStable(versions, func(i, j int) bool {
		// Sort Node installs before Bun installs, then descending by version.
		bi := isBunInstall(versions[i])
		bj := isBunInstall(versions[j])
		if bi != bj {
			return !bi
		}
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
