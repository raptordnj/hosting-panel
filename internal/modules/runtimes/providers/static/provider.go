package static

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/common"
)

const recommendedVersion = "1.26.3"

var catalog = []runtimes.AvailableVersion{
	{
		ProviderID: runtimes.ProviderStatic,
		Version:    "1.28.0",
		Channel:    runtimes.ChannelCurrent,
		LTS:        false,
	},
	{
		ProviderID: runtimes.ProviderStatic,
		Version:    "1.26.3",
		Channel:    runtimes.ChannelLTS,
		LTS:        true,
	},
	{
		ProviderID: runtimes.ProviderStatic,
		Version:    "1.24.0",
		Channel:    runtimes.ChannelStable,
		LTS:        false,
	},
}

type frameworkProfile struct {
	outputDir       string
	spaFallback     bool
	defaultBuildCmd []string
}

var frameworkProfiles = map[string]frameworkProfile{
	"":         {outputDir: ".", spaFallback: false},
	"html":     {outputDir: ".", spaFallback: false},
	"static":   {outputDir: ".", spaFallback: false},
	"vite":     {outputDir: "dist", spaFallback: true, defaultBuildCmd: []string{"npm", "run", "build"}},
	"react":    {outputDir: "build", spaFallback: true, defaultBuildCmd: []string{"npm", "run", "build"}},
	"vue":      {outputDir: "dist", spaFallback: true, defaultBuildCmd: []string{"npm", "run", "build"}},
	"hugo":     {outputDir: "public", spaFallback: false, defaultBuildCmd: []string{"hugo", "--minify"}},
	"eleventy": {outputDir: "_site", spaFallback: false, defaultBuildCmd: []string{"npx", "@11ty/eleventy"}},
	"11ty":     {outputDir: "_site", spaFallback: false, defaultBuildCmd: []string{"npx", "@11ty/eleventy"}},
	"nextjs":   {outputDir: "out", spaFallback: false, defaultBuildCmd: []string{"npm", "run", "build"}},
	"next":     {outputDir: "out", spaFallback: false, defaultBuildCmd: []string{"npm", "run", "build"}},
	"astro":    {outputDir: "dist", spaFallback: false, defaultBuildCmd: []string{"npm", "run", "build"}},
}

// Provider implements runtimes.RuntimeProvider for static websites and SPAs
// served directly by Nginx with zero background process footprint.
type Provider struct{}

var _ runtimes.RuntimeProvider = (*Provider)(nil)

// NewProvider returns a new static website RuntimeProvider.
func NewProvider() *Provider {
	return &Provider{}
}

func (p *Provider) ID() runtimes.ProviderID {
	return runtimes.ProviderStatic
}

func (p *Provider) SupportedDistros() []runtimes.DistroCompatibilityMatrix {
	return common.Tier1Distros(runtimes.ProviderStatic, "1.24.0", "")
}

func (p *Provider) DetectInstalledVersions(ctx context.Context, node runtimes.NodeClient) ([]runtimes.InstalledVersion, error) {
	if node == nil {
		return nil, fmt.Errorf("%w: node client is required", runtimes.ErrInvalidInput)
	}
	ver, err := common.DetectNginxVersion(ctx, node)
	if err != nil {
		return nil, err
	}
	if ver == "" {
		return []runtimes.InstalledVersion{}, nil
	}
	return []runtimes.InstalledVersion{
		{
			ProviderID: runtimes.ProviderStatic,
			Version:    ver,
			BinaryPath: "/usr/sbin/nginx",
			InstallDir: "/etc/nginx",
			IsDefault:  true,
		},
	}, nil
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
	if _, err := common.DetectNginxVersion(ctx, node); err != nil {
		return runtimes.InstallResult{}, err
	}
	return runtimes.InstallResult{
		ProviderID:  runtimes.ProviderStatic,
		Version:     version,
		BinaryPath:  "/usr/sbin/nginx",
		InstallDir:  "/etc/nginx",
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
	for _, v := range installed {
		if v.Version == version {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", runtimes.ErrVersionNotInstalled, version)
}

func (p *Provider) UpgradeVersion(ctx context.Context, node runtimes.NodeClient, fromVersion, toVersion string, _ runtimes.UpgradeOptions) (runtimes.UpgradeResult, error) {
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
	return runtimes.UpgradeResult{
		ProviderID:  runtimes.ProviderStatic,
		FromVersion: fromVersion,
		ToVersion:   toVersion,
		BinaryPath:  "/usr/sbin/nginx",
		UpgradedAt:  time.Now().UTC(),
	}, nil
}

func (p *Provider) ReportCompatibility(osInfo runtimes.OSReleaseInfo) runtimes.CompatibilityReport {
	return common.ReportTier1Compatibility(runtimes.ProviderStatic, osInfo, recommendedVersion)
}

func (p *Provider) ValidateRequirements(_ context.Context, spec runtimes.AppSpec, hostState runtimes.HostState) (runtimes.ValidationReport, error) {
	var issues []runtimes.ValidationIssue
	var warnings []string

	if spec.ProviderID != runtimes.ProviderStatic {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "PROVIDER_MISMATCH",
			Field:    "provider_id",
			Message:  fmt.Sprintf("expected provider %q, got %q", runtimes.ProviderStatic, spec.ProviderID),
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
		} else if _, ok := frameworkProfiles[strings.ToLower(spec.Framework)]; !ok {
			warnings = append(warnings, fmt.Sprintf("unrecognized static framework %q; defaulting to release root", spec.Framework))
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

	if root := spec.Options["static_root"]; root != "" {
		if err := common.ValidateAbsolutePath("static_root", root); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_STATIC_ROOT",
				Field:    "options.static_root",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if outDir := spec.Options["output_dir"]; outDir != "" {
		if err := common.ValidateRelativeSubdir("output_dir", outDir); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_OUTPUT_DIR",
				Field:    "options.output_dir",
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
	if _, err := common.ParseOptionalBool(spec.Options, "spa_fallback", false); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_SPA_FALLBACK",
			Field:    "options.spa_fallback",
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

	return runtimes.ValidationReport{
		Valid:    len(issues) == 0,
		Issues:   issues,
		Warnings: warnings,
	}, nil
}

func (p *Provider) ConfigureEnvironment(_ context.Context, app runtimes.AppContext) (runtimes.EnvConfigResult, error) {
	if root := app.Spec.Options["static_root"]; root != "" {
		if err := common.ValidateAbsolutePath("static_root", root); err != nil {
			return runtimes.EnvConfigResult{}, err
		}
	}
	if _, err := common.ParseExtraHeaders(app.Spec.Options); err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	if _, err := common.ParseStaticLocations(app.Spec.Options); err != nil {
		return runtimes.EnvConfigResult{}, err
	}

	fw := strings.ToLower(strings.TrimSpace(app.Spec.Framework))
	if fw == "" {
		fw = "html"
	}
	env := map[string]string{
		"NODE_ENV":         "production",
		"STATIC_FRAMEWORK": fw,
	}
	if fw == "hugo" {
		env["HUGO_ENV"] = "production"
	}
	return runtimes.EnvConfigResult{
		Environment: env,
	}, nil
}

func (p *Provider) BuildApplication(ctx context.Context, app runtimes.AppContext, releaseDir string, logs runtimes.LogSink) (runtimes.BuildArtifact, error) {
	if err := common.ValidateAbsolutePath("release_dir", releaseDir); err != nil {
		return runtimes.BuildArtifact{}, err
	}
	if outDir := app.Spec.Options["output_dir"]; outDir != "" {
		if err := common.ValidateRelativeSubdir("output_dir", outDir); err != nil {
			return runtimes.BuildArtifact{}, err
		}
	}

	fw := strings.ToLower(strings.TrimSpace(app.Spec.Framework))
	profile, ok := frameworkProfiles[fw]
	if !ok {
		profile = frameworkProfile{outputDir: ".", spaFallback: false}
	}

	outputDir := profile.outputDir
	if customOut := strings.TrimSpace(app.Spec.Options["output_dir"]); customOut != "" {
		outputDir = customOut
	}

	skipBuild, err := common.ParseOptionalBool(app.Spec.Options, "skip_build", false)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}

	if !skipBuild {
		// Optional install step (strict argv-only).
		if len(app.Spec.InstallCommand) > 0 {
			if err := common.ValidateArgv("install_command", app.Spec.InstallCommand); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			if err := runBuildStep(ctx, app.Node, releaseDir, app.Spec.InstallCommand, logs); err != nil {
				return runtimes.BuildArtifact{}, err
			}
		}

		// Optional build step: explicit BuildCommand takes precedence; otherwise use framework default if defined.
		buildCmd := app.Spec.BuildCommand
		if len(buildCmd) == 0 {
			buildCmd = profile.defaultBuildCmd
		}
		if len(buildCmd) > 0 {
			if err := common.ValidateArgv("build_command", buildCmd); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			if err := runBuildStep(ctx, app.Node, releaseDir, buildCmd, logs); err != nil {
				return runtimes.BuildArtifact{}, err
			}
		} else if logs != nil {
			_ = logs.WriteLog("stdout", []byte("static site requires no build step\n"))
		}
	} else if logs != nil {
		_ = logs.WriteLog("stdout", []byte("static site build skipped\n"))
	}

	publishDir := releaseDir
	if outputDir != "" && outputDir != "." {
		publishDir = filepath.Join(releaseDir, outputDir)
	}

	sum := sha256.Sum256([]byte(releaseDir + "|" + publishDir + "|" + fw))
	return runtimes.BuildArtifact{
		ReleaseDir:   releaseDir,
		ArtifactPath: publishDir,
		SHA256:       hex.EncodeToString(sum[:]),
		SizeBytes:    0,
		Metadata: map[string]string{
			"framework":   fw,
			"publish_dir": publishDir,
			"compression": "gzip,brotli",
		},
	}, nil
}

func runBuildStep(ctx context.Context, node runtimes.NodeClient, workDir string, argv []string, logs runtimes.LogSink) error {
	if node == nil {
		return fmt.Errorf("%w: node client is required for build step", runtimes.ErrInvalidInput)
	}
	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        append([]string(nil), argv...),
		WorkingDir:     workDir,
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
		return fmt.Errorf("static build command %q failed: %w", argv[0], err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("static build command %q exited with status %d", argv[0], res.ExitCode)
	}
	return nil
}

// ProvisionService returns an empty ServiceUnitSpec because static sites run
// directly via Nginx with zero background process footprint.
func (p *Provider) ProvisionService(_ context.Context, _ runtimes.AppContext, _ runtimes.ReleaseContext) (runtimes.ServiceUnitSpec, error) {
	return runtimes.ServiceUnitSpec{}, nil
}

func (p *Provider) GenerateNginxConfig(_ context.Context, app runtimes.AppContext, _ runtimes.UpstreamTarget) (runtimes.NginxSiteSpec, error) {
	if err := common.ValidateNoInjection("app_id", app.Spec.AppID); err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	if err := common.ValidateServerNames(app.Spec.Domains); err != nil {
		return runtimes.NginxSiteSpec{}, err
	}

	fw := strings.ToLower(strings.TrimSpace(app.Spec.Framework))
	profile, ok := frameworkProfiles[fw]
	if !ok {
		profile = frameworkProfile{outputDir: ".", spaFallback: false}
	}

	var staticRoot string
	if rawRoot := app.Spec.Options["static_root"]; rawRoot != "" {
		if err := common.ValidateAbsolutePath("static_root", rawRoot); err != nil {
			return runtimes.NginxSiteSpec{}, err
		}
		staticRoot = rawRoot
	} else {
		base := app.AppDir
		if base == "" {
			base = filepath.Join("/srv/apps", app.Spec.AppID)
		}
		if err := common.ValidateAbsolutePath("app_dir", base); err != nil {
			return runtimes.NginxSiteSpec{}, err
		}
		outDir := profile.outputDir
		if customOut := app.Spec.Options["output_dir"]; customOut != "" {
			if err := common.ValidateRelativeSubdir("output_dir", customOut); err != nil {
				return runtimes.NginxSiteSpec{}, err
			}
			outDir = customOut
		}
		staticRoot = filepath.Join(base, "current")
		if outDir != "" && outDir != "." {
			staticRoot = filepath.Join(staticRoot, outDir)
		}
	}

	spaFallback, err := common.ParseOptionalBool(app.Spec.Options, "spa_fallback", profile.spaFallback)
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
	rateLimitRPS, err := common.ParseOptionalInt(app.Spec.Options, "rate_limit_rps", 0, 0, 100000)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	clientMaxBodyMB, err := common.ParseOptionalInt(app.Spec.Options, "client_max_body_size_mb", 10, 1, 10240)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}

	userHeaders, err := common.ParseExtraHeaders(app.Spec.Options)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	extraHeaders := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "SAMEORIGIN",
	}
	for k, v := range userHeaders {
		extraHeaders[k] = v
	}

	staticLocations, err := common.ParseStaticLocations(app.Spec.Options)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}

	return runtimes.NginxSiteSpec{
		AppID:               app.Spec.AppID,
		ServerNames:         append([]string(nil), app.Spec.Domains...),
		Upstream:            runtimes.UpstreamTarget{Kind: runtimes.UpstreamStatic},
		TLSEnabled:          tlsEnabled,
		ForceHTTPS:          forceHTTPS,
		StaticRoot:          staticRoot,
		SPAFallback:         spaFallback,
		StaticLocations:     staticLocations,
		ExtraHeaders:        extraHeaders,
		ClientMaxBodySizeMB: clientMaxBodyMB,
		RateLimitRPS:        rateLimitRPS,
	}, nil
}

func (p *Provider) GetHealthProbeDefaults(app runtimes.AppContext) runtimes.HealthProbeConfig {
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
		StartupGrace:       5 * time.Second,
		FailureThreshold:   3,
	}
}

func (p *Provider) ManageLifecycle(_ context.Context, _ runtimes.AppContext, action runtimes.LifecycleAction) error {
	return common.ValidateLifecycleAction(action)
}

func (p *Provider) GetRuntimeMetrics(_ context.Context, _ runtimes.AppContext) (runtimes.RuntimeMetrics, error) {
	return runtimes.RuntimeMetrics{
		ProviderID:    runtimes.ProviderStatic,
		PIDsCurrent:   0,
		ActiveWorkers: 0,
		CollectedAt:   time.Now().UTC(),
	}, nil
}

func (p *Provider) PrepareRollback(_ context.Context, _ runtimes.AppContext, target runtimes.ReleaseContext) error {
	if strings.TrimSpace(target.ReleaseID) == "" {
		return fmt.Errorf("%w: target release_id is required", runtimes.ErrInvalidInput)
	}
	if target.ReleaseDir != "" {
		if err := common.ValidateAbsolutePath("target.release_dir", target.ReleaseDir); err != nil {
			return err
		}
	}
	return nil
}
