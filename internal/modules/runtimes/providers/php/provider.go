package php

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
	recommendedVersion = "8.3.20"
	runtimesPHPRoot    = "/opt/runtimes/php"
)

var (
	phpVersionOutputRe = regexp.MustCompile(`PHP\s+([0-9]+\.[0-9]+\.[0-9]+)`)

	supportedMinors = []string{"8.4", "8.3", "8.2"}

	knownFrameworks = map[string]struct{}{
		"":            {},
		"php":         {},
		"generic":     {},
		"laravel":     {},
		"symfony":     {},
		"wordpress":   {},
		"codeigniter": {},
	}
)

var catalog = []runtimes.AvailableVersion{
	{
		ProviderID: runtimes.ProviderPHP,
		Version:    "8.4.6",
		Channel:    runtimes.ChannelCurrent,
		LTS:        false,
		EOL:        "2028-12-31",
	},
	{
		ProviderID: runtimes.ProviderPHP,
		Version:    "8.3.20",
		Channel:    runtimes.ChannelLTS,
		LTS:        true,
		EOL:        "2027-12-31",
	},
	{
		ProviderID: runtimes.ProviderPHP,
		Version:    "8.2.28",
		Channel:    runtimes.ChannelStable,
		LTS:        false,
		EOL:        "2026-12-31",
	},
}

// Provider implements runtimes.RuntimeProvider for coexisting PHP versions
// (8.2, 8.3, 8.4) with dedicated per-application PHP-FPM pools, Composer v2,
// and Laravel/Symfony/WordPress/CodeIgniter support.
type Provider struct{}

var _ runtimes.RuntimeProvider = (*Provider)(nil)

// NewProvider returns a new PHP RuntimeProvider.
func NewProvider() *Provider {
	return &Provider{}
}

func (p *Provider) ID() runtimes.ProviderID {
	return runtimes.ProviderPHP
}

func (p *Provider) SupportedDistros() []runtimes.DistroCompatibilityMatrix {
	return common.Tier1Distros(runtimes.ProviderPHP, "8.2.0", "")
}

func (p *Provider) DetectInstalledVersions(ctx context.Context, node runtimes.NodeClient) ([]runtimes.InstalledVersion, error) {
	if node == nil {
		return nil, fmt.Errorf("%w: node client is required", runtimes.ErrInvalidInput)
	}

	seen := make(map[string]runtimes.InstalledVersion)

	// 1. Scan coexisting /opt/runtimes/php/<ver>/bin/php installations via argv-only ls.
	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"ls", "-1", runtimesPHPRoot},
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
			installDir := filepath.Join(runtimesPHPRoot, ver)
			binPath := filepath.Join(installDir, "bin", "php")
			exists, existErr := node.FileExists(ctx, binPath)
			if existErr != nil {
				return nil, existErr
			}
			if !exists {
				continue
			}
			seen[ver] = runtimes.InstalledVersion{
				ProviderID: runtimes.ProviderPHP,
				Version:    ver,
				BinaryPath: binPath,
				InstallDir: installDir,
			}
		}
	}

	// 2. Scan coexisting distro-packaged PHP binaries (Debian/Ubuntu /usr/bin/php8.X
	// and Rocky 9 Remi SCL /usr/bin/php8X).
	type candidateBin struct {
		binPath    string
		installDir string
	}
	candidates := make([]candidateBin, 0, len(supportedMinors)*2+1)
	for _, minor := range supportedMinors {
		nodot := strings.ReplaceAll(minor, ".", "")
		candidates = append(candidates,
			candidateBin{binPath: "/usr/bin/php" + minor, installDir: "/etc/php/" + minor},
			candidateBin{binPath: "/usr/bin/php" + nodot, installDir: "/etc/opt/remi/php" + nodot},
		)
	}
	candidates = append(candidates, candidateBin{binPath: "/usr/bin/php", installDir: "/etc/php"})

	for _, c := range candidates {
		exists, existErr := node.FileExists(ctx, c.binPath)
		if existErr != nil {
			return nil, existErr
		}
		if !exists {
			continue
		}
		vRes, vErr := node.RunCommand(ctx, runtimes.CommandRequest{
			Command:        []string{c.binPath, "-v"},
			TimeoutSeconds: 10,
		})
		if vErr != nil {
			return nil, vErr
		}
		if vRes.ExitCode != 0 {
			continue
		}
		m := phpVersionOutputRe.FindStringSubmatch(vRes.Stdout + "\n" + vRes.Stderr)
		if len(m) != 2 {
			continue
		}
		ver := m[1]
		if _, ok := seen[ver]; !ok {
			seen[ver] = runtimes.InstalledVersion{
				ProviderID: runtimes.ProviderPHP,
				Version:    ver,
				BinaryPath: c.binPath,
				InstallDir: c.installDir,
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

func (p *Provider) resolveCatalogVersion(requested string) (runtimes.AvailableVersion, bool) {
	req := strings.TrimSpace(requested)
	for _, v := range catalog {
		if v.Version == req || NormalizePHPMinor(v.Version) == req {
			return v, true
		}
	}
	return runtimes.AvailableVersion{}, false
}

func (p *Provider) InstallVersion(ctx context.Context, node runtimes.NodeClient, version string, opts runtimes.InstallOptions) (runtimes.InstallResult, error) {
	if node == nil {
		return runtimes.InstallResult{}, fmt.Errorf("%w: node client is required", runtimes.ErrInvalidInput)
	}
	if err := common.ValidateSafeVersion(version); err != nil {
		return runtimes.InstallResult{}, err
	}
	avail, ok := p.resolveCatalogVersion(version)
	if !ok {
		return runtimes.InstallResult{}, fmt.Errorf("%w: %s", runtimes.ErrUnsupportedVersion, version)
	}

	osInfo, err := node.OSInfo(ctx)
	if err != nil {
		return runtimes.InstallResult{}, err
	}
	if !p.ReportCompatibility(osInfo).Supported {
		return runtimes.InstallResult{}, fmt.Errorf("%w: %s %s", runtimes.ErrUnsupportedDistro, osInfo.ID, osInfo.VersionID)
	}

	exts, err := normalizeExtensions(opts.Extensions)
	if err != nil {
		return runtimes.InstallResult{}, err
	}

	minor := NormalizePHPMinor(avail.Version)
	cmd, binPath, installDir, err := buildDistroInstallCommand(osInfo, minor, exts)
	if err != nil {
		return runtimes.InstallResult{}, err
	}

	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        cmd,
		TimeoutSeconds: 300,
	})
	if err != nil {
		return runtimes.InstallResult{}, err
	}
	if res.ExitCode != 0 {
		return runtimes.InstallResult{}, fmt.Errorf("install PHP %s failed (exit %d): %s", avail.Version, res.ExitCode, strings.TrimSpace(res.Stderr))
	}

	return runtimes.InstallResult{
		ProviderID:  runtimes.ProviderPHP,
		Version:     avail.Version,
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
	var target *runtimes.InstalledVersion
	for i := range installed {
		if installed[i].Version == version {
			target = &installed[i]
			break
		}
	}
	if target == nil {
		for i := range installed {
			if NormalizePHPMinor(installed[i].Version) == version {
				target = &installed[i]
				break
			}
		}
	}
	if target == nil {
		return fmt.Errorf("%w: %s", runtimes.ErrVersionNotInstalled, version)
	}

	var cmd []string
	if strings.HasPrefix(target.InstallDir, runtimesPHPRoot+"/") {
		cmd = []string{"rm", "-rf", target.InstallDir}
	} else {
		osInfo, err := node.OSInfo(ctx)
		if err != nil {
			return err
		}
		minor := NormalizePHPMinor(target.Version)
		if isRockyFamily(osInfo) {
			nodot := strings.ReplaceAll(minor, ".", "")
			cmd = []string{"dnf", "-y", "remove", "--", "php" + nodot + "-php-fpm", "php" + nodot + "-php-cli", "php" + nodot + "-php-common"}
		} else {
			cmd = []string{"apt-get", "-y", "remove", "--", "php" + minor + "-fpm", "php" + minor + "-cli", "php" + minor + "-common"}
		}
	}
	if err := common.ValidateArgv("uninstall_php", cmd); err != nil {
		return err
	}

	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        cmd,
		TimeoutSeconds: 180,
	})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("uninstall PHP %s failed (exit %d): %s", version, res.ExitCode, strings.TrimSpace(res.Stderr))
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
	if _, ok := p.resolveCatalogVersion(toVersion); !ok {
		return runtimes.UpgradeResult{}, fmt.Errorf("%w: %s", runtimes.ErrUnsupportedVersion, toVersion)
	}

	installed, err := p.DetectInstalledVersions(ctx, node)
	if err != nil {
		return runtimes.UpgradeResult{}, err
	}
	var fromTarget *runtimes.InstalledVersion
	for i := range installed {
		if installed[i].Version == fromVersion {
			fromTarget = &installed[i]
			break
		}
	}
	if fromTarget == nil {
		for i := range installed {
			if NormalizePHPMinor(installed[i].Version) == fromVersion {
				fromTarget = &installed[i]
				break
			}
		}
	}
	if fromTarget == nil {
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
	sameSlot := fromTarget.Version == instRes.Version ||
		fromTarget.InstallDir == instRes.InstallDir ||
		(!strings.HasPrefix(fromTarget.InstallDir, runtimesPHPRoot+"/") &&
			NormalizePHPMinor(fromTarget.Version) == NormalizePHPMinor(instRes.Version))
	if !opts.KeepPrevious && !sameSlot {
		if err := p.UninstallVersion(ctx, node, fromTarget.Version, runtimes.UninstallOptions{}); err != nil {
			return runtimes.UpgradeResult{}, err
		}
	}

	return runtimes.UpgradeResult{
		ProviderID:  runtimes.ProviderPHP,
		FromVersion: fromVersion,
		ToVersion:   instRes.Version,
		BinaryPath:  instRes.BinaryPath,
		UpgradedAt:  time.Now().UTC(),
	}, nil
}

func (p *Provider) ReportCompatibility(osInfo runtimes.OSReleaseInfo) runtimes.CompatibilityReport {
	return common.ReportTier1Compatibility(runtimes.ProviderPHP, osInfo, recommendedVersion)
}

func (p *Provider) ValidateRequirements(_ context.Context, spec runtimes.AppSpec, hostState runtimes.HostState) (runtimes.ValidationReport, error) {
	var issues []runtimes.ValidationIssue
	var warnings []string

	if spec.ProviderID != runtimes.ProviderPHP {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "PROVIDER_MISMATCH",
			Field:    "provider_id",
			Message:  fmt.Sprintf("expected provider %q, got %q", runtimes.ProviderPHP, spec.ProviderID),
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
	if spec.ShortID != "" {
		if err := validateShortID(spec.ShortID); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_SHORT_ID",
				Field:    "short_id",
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

	// Enforce installed PHP version checks whenever hostState supplies installed runtimes.
	if len(hostState.InstalledRuntimes) > 0 {
		var phpInstalls []runtimes.InstalledVersion
		for _, rt := range hostState.InstalledRuntimes {
			if rt.ProviderID == runtimes.ProviderPHP {
				phpInstalls = append(phpInstalls, rt)
			}
		}
		if len(phpInstalls) == 0 {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "MISSING_PHP_RUNTIME",
				Field:    "host_state.installed_runtimes",
				Message:  "PHP runtime is not installed on target host",
				Severity: "error",
			})
		} else if spec.RuntimeVersion != "" && !hasMatchingPHPVersion(phpInstalls, spec.RuntimeVersion) {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "PHP_VERSION_NOT_INSTALLED",
				Field:    "runtime_version",
				Message:  fmt.Sprintf("requested PHP version %q is not installed on host", spec.RuntimeVersion),
				Severity: "error",
			})
		}
	}

	fw := strings.ToLower(strings.TrimSpace(spec.Framework))
	if spec.Framework != "" {
		if err := common.ValidateNoInjection("framework", spec.Framework); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_FRAMEWORK",
				Field:    "framework",
				Message:  err.Error(),
				Severity: "error",
			})
		} else if _, ok := knownFrameworks[fw]; !ok {
			warnings = append(warnings, fmt.Sprintf("unrecognized PHP framework %q; treating as generic PHP", spec.Framework))
		}
	}

	policy, policyErr := ParseMigrationPolicy(spec.Options["migration_policy"])
	if policyErr != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_MIGRATION_POLICY",
			Field:    "options.migration_policy",
			Message:  policyErr.Error(),
			Severity: "error",
		})
	}

	if len(spec.InstallCommand) > 0 {
		if err := ValidateComposerArgv("install_command", spec.InstallCommand); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_INSTALL_COMMAND",
				Field:    "install_command",
				Message:  err.Error(),
				Severity: "error",
			})
		} else if policyErr == nil {
			if err := ValidateNoMigrationBypass("install_command", spec.InstallCommand, policy); err != nil {
				issues = append(issues, runtimes.ValidationIssue{
					Code:     "MIGRATION_POLICY_VIOLATION",
					Field:    "install_command",
					Message:  err.Error(),
					Severity: "error",
				})
			}
		}
	}
	if len(spec.BuildCommand) > 0 {
		if err := ValidateComposerArgv("build_command", spec.BuildCommand); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_BUILD_COMMAND",
				Field:    "build_command",
				Message:  err.Error(),
				Severity: "error",
			})
		} else if policyErr == nil {
			if err := ValidateNoMigrationBypass("build_command", spec.BuildCommand, policy); err != nil {
				issues = append(issues, runtimes.ValidationIssue{
					Code:     "MIGRATION_POLICY_VIOLATION",
					Field:    "build_command",
					Message:  err.Error(),
					Severity: "error",
				})
			}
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

	// Validate FPM & isolation options fail-closed (Review Focus #2).
	if rawExts := spec.Options["extensions"]; rawExts != "" {
		if _, err := ParseExtensionsOption(rawExts); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_EXTENSIONS",
				Field:    "options.extensions",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if rawOBD := spec.Options["open_basedir"]; rawOBD != "" {
		if _, err := ParseOpenBasedirOption(rawOBD); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_OPEN_BASEDIR",
				Field:    "options.open_basedir",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if uploadDir := spec.Options["upload_tmp_dir"]; uploadDir != "" {
		if err := validateFPMPath("upload_tmp_dir", uploadDir); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_UPLOAD_TMP_DIR",
				Field:    "options.upload_tmp_dir",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if sessDir := spec.Options["session_save_path"]; sessDir != "" {
		if err := validateFPMPath("session_save_path", sessDir); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_SESSION_SAVE_PATH",
				Field:    "options.session_save_path",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if docRoot := spec.Options["document_root"]; docRoot != "" {
		if err := common.ValidateRelativeSubdir("document_root", docRoot); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_DOCUMENT_ROOT",
				Field:    "options.document_root",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}

	// Validate Composer auth options fail-closed.
	if _, _, err := ComposerAuthEnv(spec.Options, "/srv/apps/validate/shared"); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_COMPOSER_AUTH",
			Field:    "options.composer_auth",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if _, err := resolveComposerBinary(spec.Options); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_COMPOSER_BIN",
			Field:    "options.composer_bin",
			Message:  err.Error(),
			Severity: "error",
		})
	}

	// Validate Octane, Reverb, Queue, Scheduler options.
	if octaneOn, err := isOctaneEnabled(spec.Options); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_OCTANE_ENABLED",
			Field:    "options.octane_enabled",
			Message:  err.Error(),
			Severity: "error",
		})
	} else if octaneOn {
		if _, err := parseOctaneServer(spec.Options["octane_server"]); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_OCTANE_SERVER",
				Field:    "options.octane_server",
				Message:  err.Error(),
				Severity: "error",
			})
		}
		if _, err := common.ParseOptionalInt(spec.Options, "octane_port", 8000, 1, 65535); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_OCTANE_PORT",
				Field:    "options.octane_port",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if reverbDomain := spec.Options["reverb_domain"]; reverbDomain != "" {
		if err := common.ValidateServerName(reverbDomain); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_REVERB_DOMAIN",
				Field:    "options.reverb_domain",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if _, err := common.ParseOptionalInt(spec.Options, "reverb_port", 8080, 1, 65535); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_REVERB_PORT",
			Field:    "options.reverb_port",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if queues := spec.Options["laravel_queue_names"]; queues != "" {
		if err := common.ValidateNoInjection("laravel_queue_names", queues); err != nil || !queueNamesRe.MatchString(queues) {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_QUEUE_NAMES",
				Field:    "options.laravel_queue_names",
				Message:  fmt.Sprintf("invalid laravel_queue_names %q", queues),
				Severity: "error",
			})
		}
	}
	if cal := spec.Options["scheduler_calendar"]; cal != "" {
		if err := validateTimerField("scheduler_calendar", cal); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_SCHEDULER_CALENDAR",
				Field:    "options.scheduler_calendar",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}

	// Validate FPM sizing and Nginx options.
	if _, err := common.ParseOptionalInt(spec.Options, "fpm_per_worker_mb", int(defaultPerWorkerMB), 16, 2048); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_FPM_PER_WORKER_MB",
			Field:    "options.fpm_per_worker_mb",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if explicitMax, err := common.ParseOptionalInt(spec.Options, "fpm_max_children", 0, 0, maxMaxChildren); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_FPM_MAX_CHILDREN",
			Field:    "options.fpm_max_children",
			Message:  err.Error(),
			Severity: "error",
		})
	} else if explicitMax == 1 {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_FPM_MAX_CHILDREN",
			Field:    "options.fpm_max_children",
			Message:  fmt.Sprintf("options.fpm_max_children must be 0 (auto) or >= %d, got 1", minMaxChildren),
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
	if _, err := common.ParseOptionalInt(spec.Options, "client_max_body_size_mb", 64, 1, 10240); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_CLIENT_MAX_BODY",
			Field:    "options.client_max_body_size_mb",
			Message:  err.Error(),
			Severity: "error",
		})
	}
	if hp := spec.Options["health_path"]; hp != "" {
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

func (p *Provider) ConfigureEnvironment(ctx context.Context, app runtimes.AppContext) (runtimes.EnvConfigResult, error) {
	if app.Spec.WorkingDir != "" {
		if err := common.ValidateRelativeSubdir("working_dir", app.Spec.WorkingDir); err != nil {
			return runtimes.EnvConfigResult{}, err
		}
	}
	if _, err := ParseMigrationPolicy(app.Spec.Options["migration_policy"]); err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	if _, err := ParseExtensionsOption(app.Spec.Options["extensions"]); err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	if _, err := ParseOpenBasedirOption(app.Spec.Options["open_basedir"]); err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	if _, err := common.ParseExtraHeaders(app.Spec.Options); err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	if _, err := common.ParseStaticLocations(app.Spec.Options); err != nil {
		return runtimes.EnvConfigResult{}, err
	}

	var osInfo runtimes.OSReleaseInfo
	if app.Node != nil {
		var err error
		osInfo, err = app.Node.OSInfo(ctx)
		if err != nil {
			return runtimes.EnvConfigResult{}, err
		}
	}

	ver := strings.TrimSpace(app.Spec.RuntimeVersion)
	if ver == "" {
		ver = recommendedVersion
	}
	if err := common.ValidateSafeVersion(ver); err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	minor := NormalizePHPMinor(ver)
	sharedDir := resolveSharedDir(app)

	// Validate Composer auth without leaking raw COMPOSER_AUTH secret into general env.
	composerEnv, _, err := ComposerAuthEnv(app.Spec.Options, sharedDir)
	if err != nil {
		return runtimes.EnvConfigResult{}, err
	}

	env := map[string]string{
		"APP_ENV":                  "production",
		"PHP_VERSION":              minor,
		"COMPOSER_CACHE_DIR":       composerEnv["COMPOSER_CACHE_DIR"],
		"COMPOSER_NO_INTERACTION":  "1",
		"COMPOSER_ALLOW_SUPERUSER": "0",
	}
	if home, ok := composerEnv["COMPOSER_HOME"]; ok {
		env["COMPOSER_HOME"] = home
	}

	switch strings.ToLower(strings.TrimSpace(app.Spec.Framework)) {
	case "laravel":
		env["APP_DEBUG"] = "false"
	case "symfony":
		env["APP_ENV"] = "prod"
		env["APP_DEBUG"] = "0"
	case "codeigniter":
		env["CI_ENVIRONMENT"] = "production"
	}

	var configFiles []string
	octaneOn, err := isOctaneEnabled(app.Spec.Options)
	if err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	if !app.Spec.IsWorker && !octaneOn {
		poolSpec, err := BuildFPMPoolSpec(app, osInfo)
		if err != nil {
			return runtimes.EnvConfigResult{}, err
		}
		if _, err := RenderFPMPool(poolSpec); err != nil {
			return runtimes.EnvConfigResult{}, err
		}
		maxChildren := poolSpec.MaxChildren
		if maxChildren == 0 {
			maxChildren = CalculateMaxChildren(poolSpec.MemoryMaxMB, poolSpec.PerWorkerMB)
		}
		env["PHP_FPM_SOCKET"] = poolSpec.ListenSocket
		env["PHP_FPM_MAX_CHILDREN"] = strconv.Itoa(maxChildren)

		cfgPath, err := PoolConfigPath(osInfo, minor, poolSpec.ShortID)
		if err != nil {
			return runtimes.EnvConfigResult{}, err
		}
		configFiles = append(configFiles, cfgPath)
	}

	return runtimes.EnvConfigResult{
		Environment:   env,
		RuntimeBinDir: "/usr/bin",
		ConfigFiles:   configFiles,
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
	if app.Node == nil {
		return runtimes.BuildArtifact{}, fmt.Errorf("%w: node client is required for PHP build", runtimes.ErrInvalidInput)
	}

	osInfo, err := app.Node.OSInfo(ctx)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}

	ver := strings.TrimSpace(app.Spec.RuntimeVersion)
	if ver == "" {
		ver = recommendedVersion
	}
	if err := common.ValidateSafeVersion(ver); err != nil {
		return runtimes.BuildArtifact{}, err
	}
	minor := NormalizePHPMinor(ver)

	fw := strings.ToLower(strings.TrimSpace(app.Spec.Framework))
	if fw == "" {
		fw = "generic"
	}

	workDir := releaseDir
	if app.Spec.WorkingDir != "" && app.Spec.WorkingDir != "." {
		workDir = filepath.Join(releaseDir, app.Spec.WorkingDir)
	}
	sharedDir := resolveSharedDir(app)

	phpBin, err := resolvePHPBinaryOnNode(ctx, app.Node, osInfo, ver)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}

	metadata := map[string]string{
		"framework":   fw,
		"php_version": minor,
	}

	// Always validate extensions & open_basedir options fail-closed (Review Focus #2).
	if _, err := ParseExtensionsOption(app.Spec.Options["extensions"]); err != nil {
		return runtimes.BuildArtifact{}, err
	}
	if _, err := ParseOpenBasedirOption(app.Spec.Options["open_basedir"]); err != nil {
		return runtimes.BuildArtifact{}, err
	}

	// Validate and render FPM pool config (ensures fail-closed rejection on injection during build).
	octaneOn, err := isOctaneEnabled(app.Spec.Options)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}
	if !app.Spec.IsWorker && !octaneOn {
		poolSpec, err := BuildFPMPoolSpec(app, osInfo)
		if err != nil {
			return runtimes.BuildArtifact{}, err
		}
		if _, err := RenderFPMPool(poolSpec); err != nil {
			return runtimes.BuildArtifact{}, err
		}
		maxChildren := poolSpec.MaxChildren
		if maxChildren == 0 {
			maxChildren = CalculateMaxChildren(poolSpec.MemoryMaxMB, poolSpec.PerWorkerMB)
		}
		metadata["fpm_socket"] = poolSpec.ListenSocket
		metadata["fpm_listen_group"] = poolSpec.ListenGroup
		metadata["fpm_max_children"] = strconv.Itoa(maxChildren)
	}

	switch fw {
	case "laravel":
		if err := runLaravelBuild(ctx, app, workDir, phpBin, sharedDir, metadata, logs); err != nil {
			return runtimes.BuildArtifact{}, err
		}
	default:
		policy, err := ParseMigrationPolicy(app.Spec.Options["migration_policy"])
		if err != nil {
			return runtimes.BuildArtifact{}, err
		}
		if len(app.Spec.InstallCommand) > 0 {
			if err := ValidateComposerArgv("install_command", app.Spec.InstallCommand); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			if err := ValidateNoMigrationBypass("install_command", app.Spec.InstallCommand, policy); err != nil {
				return runtimes.BuildArtifact{}, err
			}
		}
		if len(app.Spec.BuildCommand) > 0 {
			if err := ValidateComposerArgv("build_command", app.Spec.BuildCommand); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			if err := ValidateNoMigrationBypass("build_command", app.Spec.BuildCommand, policy); err != nil {
				return runtimes.BuildArtifact{}, err
			}
		}

		skipComposer, err := common.ParseOptionalBool(app.Spec.Options, "skip_composer", false)
		if err != nil {
			return runtimes.BuildArtifact{}, err
		}
		if !skipComposer {
			hasComposer, err := app.Node.FileExists(ctx, filepath.Join(workDir, "composer.json"))
			if err != nil {
				return runtimes.BuildArtifact{}, err
			}
			if hasComposer {
				authMode, err := runComposerInstall(ctx, app.Node, workDir, phpBin, sharedDir, app.Spec.Options, logs)
				if err != nil {
					return runtimes.BuildArtifact{}, err
				}
				metadata["composer_auth_mode"] = authMode
			}
		}

		if len(app.Spec.InstallCommand) > 0 {
			if err := runPHPCommand(ctx, app.Node, workDir, app.Spec.InstallCommand, map[string]string{"APP_ENV": "production"}, logs); err != nil {
				return runtimes.BuildArtifact{}, err
			}
		}
		if len(app.Spec.BuildCommand) > 0 {
			if err := runPHPCommand(ctx, app.Node, workDir, app.Spec.BuildCommand, map[string]string{"APP_ENV": "production"}, logs); err != nil {
				return runtimes.BuildArtifact{}, err
			}
		}

		if fw == "symfony" {
			hasConsole, err := app.Node.FileExists(ctx, filepath.Join(workDir, "bin", "console"))
			if err != nil {
				return runtimes.BuildArtifact{}, err
			}
			if hasConsole {
				symEnv := map[string]string{"APP_ENV": "prod", "APP_DEBUG": "0"}
				if err := runPHPCommand(ctx, app.Node, workDir, []string{phpBin, "bin/console", "cache:clear", "--env=prod", "--no-warmup"}, symEnv, logs); err != nil {
					return runtimes.BuildArtifact{}, err
				}
				if err := runPHPCommand(ctx, app.Node, workDir, []string{phpBin, "bin/console", "cache:warmup", "--env=prod"}, symEnv, logs); err != nil {
					return runtimes.BuildArtifact{}, err
				}
			}
		}
	}

	docRel, err := resolveDocumentRootRel(fw, app.Spec.Options)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}
	docPath := workDir
	if docRel != "" && docRel != "." {
		docPath = filepath.Join(workDir, docRel)
	}
	metadata["document_root"] = docPath

	sum := sha256.Sum256([]byte(releaseDir + "|" + docPath + "|" + fw + "|" + minor))
	return runtimes.BuildArtifact{
		ReleaseDir:   releaseDir,
		ArtifactPath: docPath,
		SHA256:       hex.EncodeToString(sum[:]),
		SizeBytes:    0,
		EntryPoint:   []string{phpBin},
		Metadata:     metadata,
	}, nil
}

func (p *Provider) ProvisionService(ctx context.Context, app runtimes.AppContext, release runtimes.ReleaseContext) (runtimes.ServiceUnitSpec, error) {
	if err := common.ValidateNoInjection("app_id", app.Spec.AppID); err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	if release.ReleaseDir != "" {
		if err := common.ValidateAbsolutePath("release.release_dir", release.ReleaseDir); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
	}

	// Worker-only PHP app (Laravel queue worker / Horizon / custom CLI daemon).
	if app.Spec.IsWorker {
		if len(app.Spec.StartCommand) > 0 {
			if err := common.ValidateArgv("start_command", app.Spec.StartCommand); err != nil {
				return runtimes.ServiceUnitSpec{}, err
			}
			shortID, poolName, workDir, phpBin, err := resolveCompanionContext(app, release)
			if err != nil {
				return runtimes.ServiceUnitSpec{}, err
			}
			execStart := append([]string(nil), app.Spec.StartCommand...)
			if execStart[0] == "php" {
				execStart[0] = phpBin
			}
			if !filepath.IsAbs(execStart[0]) {
				return runtimes.ServiceUnitSpec{}, fmt.Errorf("%w: worker start_command executable %q must be an absolute path (or \"php\")", runtimes.ErrInvalidInput, execStart[0])
			}
			memHigh, memMax, cpuQuota := resolveResourceLimits(app.Spec)
			user, group := resolveUnitIdentity(app, poolName)
			return runtimes.ServiceUnitSpec{
				UnitName:              "app-" + shortID + "-worker.service",
				Description:           fmt.Sprintf("Hosting Panel PHP Worker %s", app.Spec.AppID),
				ServiceType:           "simple",
				WorkingDir:            workDir,
				ExecStart:             execStart,
				EnvironmentFile:       app.SecretsPath,
				Username:              user,
				GroupName:             group,
				Port:                  0,
				CPUQuotaPercent:       cpuQuota,
				MemoryHighMB:          memHigh,
				MemoryMaxMB:           memMax,
				TasksMax:              128,
				RestartPolicy:         "on-failure",
				RestartSec:            3,
				StartLimitIntervalSec: 60,
				StartLimitBurst:       5,
				TimeoutStopSec:        30,
			}, nil
		}
		return BuildQueueWorkerUnit(app, release)
	}

	// Optional Laravel Octane primary HTTP server (Swoole / FrankenPHP / RoadRunner).
	octaneOn, err := isOctaneEnabled(app.Spec.Options)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	if octaneOn {
		return BuildOctaneUnit(app, release)
	}

	// Standard per-app PHP-FPM pool supervised by systemd.
	var osInfo runtimes.OSReleaseInfo
	if app.Node != nil {
		osInfo, err = app.Node.OSInfo(ctx)
		if err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
	}

	poolSpec, err := BuildFPMPoolSpec(app, osInfo)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	if _, err := RenderFPMPool(poolSpec); err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	poolConfigPath, err := PoolConfigPath(osInfo, poolSpec.PHPVersion, poolSpec.ShortID)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	fpmBin := resolveFPMBinary(osInfo, poolSpec.PHPVersion)
	execStart := []string{fpmBin, "--nodaemonize", "--fpm-config", poolConfigPath}
	if err := common.ValidateArgv("fpm_exec_start", execStart); err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	poolName, err := PoolName(poolSpec.ShortID)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	workDir, err := resolveAppWorkDir(app, release.ReleaseDir, poolName)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	memHigh, memMax, cpuQuota := resolveResourceLimits(app.Spec)
	timeoutStop, err := common.ParseOptionalInt(app.Spec.Options, "timeout_stop_sec", 30, 5, 300)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}
	unitName, err := primaryUnitNameValidated(app.Spec)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	return runtimes.ServiceUnitSpec{
		UnitName:              unitName,
		Description:           fmt.Sprintf("Hosting Panel PHP-FPM %s (%s)", poolSpec.PHPVersion, app.Spec.AppID),
		ServiceType:           "simple",
		WorkingDir:            workDir,
		ExecStart:             execStart,
		ExecReload:            []string{"/bin/kill", "-USR2", "$MAINPID"},
		EnvironmentFile:       app.SecretsPath,
		Username:              poolSpec.User,
		GroupName:             poolSpec.Group,
		Port:                  0,
		CPUQuotaPercent:       cpuQuota,
		MemoryHighMB:          memHigh,
		MemoryMaxMB:           memMax,
		TasksMax:              256,
		RestartPolicy:         "on-failure",
		RestartSec:            3,
		StartLimitIntervalSec: 60,
		StartLimitBurst:       5,
		TimeoutStopSec:        timeoutStop,
	}, nil
}

func (p *Provider) GenerateNginxConfig(_ context.Context, app runtimes.AppContext, upstream runtimes.UpstreamTarget) (runtimes.NginxSiteSpec, error) {
	if app.Spec.IsWorker {
		return runtimes.NginxSiteSpec{}, nil
	}
	if err := common.ValidateNoInjection("app_id", app.Spec.AppID); err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	if err := common.ValidateServerNames(app.Spec.Domains); err != nil {
		return runtimes.NginxSiteSpec{}, err
	}

	if app.Spec.WorkingDir != "" {
		if err := common.ValidateRelativeSubdir("working_dir", app.Spec.WorkingDir); err != nil {
			return runtimes.NginxSiteSpec{}, err
		}
	}

	fw := strings.ToLower(strings.TrimSpace(app.Spec.Framework))
	docRel, err := resolveDocumentRootRel(fw, app.Spec.Options)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}

	unitToken, err := resolveShortToken(app.Spec)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	poolName := "app_" + unitToken

	baseDir := app.AppDir
	if baseDir == "" {
		baseDir = filepath.Join("/srv/apps", poolName)
	}
	if err := common.ValidateAbsolutePath("app_dir", baseDir); err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	staticRoot := filepath.Join(baseDir, "current")
	if app.Spec.WorkingDir != "" && app.Spec.WorkingDir != "." {
		staticRoot = filepath.Join(staticRoot, app.Spec.WorkingDir)
	}
	if docRel != "" && docRel != "." {
		staticRoot = filepath.Join(staticRoot, docRel)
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
	readTimeoutSec, err := common.ParseOptionalInt(app.Spec.Options, "proxy_read_timeout_sec", 60, 1, 3600)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	clientMaxBodyMB, err := common.ParseOptionalInt(app.Spec.Options, "client_max_body_size_mb", 64, 1, 10240)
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

	octaneOn, err := isOctaneEnabled(app.Spec.Options)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}

	var resolvedUpstream runtimes.UpstreamTarget
	if octaneOn {
		host := "127.0.0.1"
		port := 0
		if upstream.Kind == runtimes.UpstreamHTTP && upstream.Port > 0 {
			if upstream.Host != "" {
				if err := common.ValidateHost(upstream.Host); err != nil {
					return runtimes.NginxSiteSpec{}, err
				}
				host = upstream.Host
			}
			port = upstream.Port
		} else if app.Spec.Port > 0 {
			port = app.Spec.Port
		} else {
			port, err = common.ParseOptionalInt(app.Spec.Options, "octane_port", 8000, 1, 65535)
			if err != nil {
				return runtimes.NginxSiteSpec{}, err
			}
		}
		if port < 1 || port > 65535 {
			return runtimes.NginxSiteSpec{}, fmt.Errorf("%w: invalid octane upstream port %d", runtimes.ErrInvalidInput, port)
		}
		resolvedUpstream = runtimes.UpstreamTarget{
			Kind: runtimes.UpstreamHTTP,
			Host: host,
			Port: port,
		}
	} else {
		var sockPath string
		if upstream.Kind == runtimes.UpstreamFastCGI && upstream.UnixSocketPath != "" {
			if err := validateFPMPath("upstream_socket_path", upstream.UnixSocketPath); err != nil {
				return runtimes.NginxSiteSpec{}, err
			}
			sockPath = upstream.UnixSocketPath
		} else {
			ver := strings.TrimSpace(app.Spec.RuntimeVersion)
			if ver == "" {
				ver = recommendedVersion
			}
			shortID := strings.TrimSpace(app.Spec.ShortID)
			if shortID == "" {
				shortID = deriveShortID(app.Spec.AppID)
			}
			sockPath, err = DefaultFPMSocketPath(ver, shortID)
			if err != nil {
				return runtimes.NginxSiteSpec{}, err
			}
		}
		resolvedUpstream = runtimes.UpstreamTarget{
			Kind:           runtimes.UpstreamFastCGI,
			UnixSocketPath: sockPath,
		}
	}

	return runtimes.NginxSiteSpec{
		AppID:               app.Spec.AppID,
		ServerNames:         append([]string(nil), app.Spec.Domains...),
		Upstream:            resolvedUpstream,
		TLSEnabled:          tlsEnabled,
		ForceHTTPS:          forceHTTPS,
		WebSocketEnabled:    wsEnabled,
		StaticRoot:          staticRoot,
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
			Command:          []string{"systemctl", "is-active", "--quiet", primaryUnitName(app.Spec)},
			Interval:         30 * time.Second,
			Timeout:          5 * time.Second,
			StartupGrace:     10 * time.Second,
			FailureThreshold: 3,
		}
	}

	healthPath := strings.TrimSpace(app.Spec.Options["health_path"])
	if healthPath == "" || !strings.HasPrefix(healthPath, "/") || strings.ContainsAny(healthPath, " \t") || common.ValidateNoInjection("health_path", healthPath) != nil {
		if strings.EqualFold(strings.TrimSpace(app.Spec.Framework), "laravel") {
			healthPath = "/up"
		} else {
			healthPath = "/"
		}
	}

	port := app.Spec.Port
	if port <= 0 {
		if octaneOn, err := isOctaneEnabled(app.Spec.Options); err == nil && octaneOn {
			if octPort, pErr := common.ParseOptionalInt(app.Spec.Options, "octane_port", 8000, 1, 65535); pErr == nil {
				port = octPort
			} else {
				port = 8000
			}
		} else {
			port = 80
		}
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
	unit, err := primaryUnitNameValidated(app.Spec)
	if err != nil {
		return err
	}
	cmd := []string{"systemctl", string(action), unit}
	if err := common.ValidateArgv("lifecycle", cmd); err != nil {
		return err
	}
	if app.Node == nil {
		return nil
	}
	res, err := app.Node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        cmd,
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

func (p *Provider) GetRuntimeMetrics(_ context.Context, app runtimes.AppContext) (runtimes.RuntimeMetrics, error) {
	activeWorkers := 1
	if !app.Spec.IsWorker {
		explicitMax, err := common.ParseOptionalInt(app.Spec.Options, "fpm_max_children", 0, 0, maxMaxChildren)
		if err == nil && explicitMax > 0 {
			activeWorkers = explicitMax
		} else {
			perWorkerMB, err := common.ParseOptionalInt(app.Spec.Options, "fpm_per_worker_mb", int(defaultPerWorkerMB), 16, 2048)
			if err != nil {
				perWorkerMB = int(defaultPerWorkerMB)
			}
			activeWorkers = CalculateMaxChildren(app.Spec.MemoryMaxMB, int64(perWorkerMB))
		}
	}
	return runtimes.RuntimeMetrics{
		ProviderID:    runtimes.ProviderPHP,
		ActiveWorkers: activeWorkers,
		Custom: map[string]float64{
			"fpm_max_children": float64(activeWorkers),
		},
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

// --- Internal helpers ---

func buildDistroInstallCommand(osInfo runtimes.OSReleaseInfo, minor string, exts []string) (cmd []string, binPath, installDir string, err error) {
	var pkgs []string
	if isRockyFamily(osInfo) {
		nodot := strings.ReplaceAll(minor, ".", "")
		pkgs = []string{
			"php" + nodot + "-php-fpm",
			"php" + nodot + "-php-cli",
			"php" + nodot + "-php-common",
		}
		for _, ext := range exts {
			pkgs = append(pkgs, "php"+nodot+"-php-"+ext)
		}
		for _, pkg := range pkgs {
			if !pkgNameRe.MatchString(pkg) {
				return nil, "", "", fmt.Errorf("%w: invalid package name %q", runtimes.ErrInvalidInput, pkg)
			}
		}
		cmd = append([]string{"dnf", "-y", "install", "--"}, pkgs...)
		binPath = "/usr/bin/php" + nodot
		installDir = "/etc/opt/remi/php" + nodot
	} else {
		pkgs = []string{
			"php" + minor + "-fpm",
			"php" + minor + "-cli",
			"php" + minor + "-common",
		}
		for _, ext := range exts {
			pkgs = append(pkgs, "php"+minor+"-"+ext)
		}
		for _, pkg := range pkgs {
			if !pkgNameRe.MatchString(pkg) {
				return nil, "", "", fmt.Errorf("%w: invalid package name %q", runtimes.ErrInvalidInput, pkg)
			}
		}
		cmd = append([]string{"apt-get", "-y", "-o", "Dpkg::Options::=--force-confdef", "install", "--"}, pkgs...)
		binPath = "/usr/bin/php" + minor
		installDir = "/etc/php/" + minor
	}
	if err := common.ValidateArgv("install_php", cmd); err != nil {
		return nil, "", "", err
	}
	return cmd, binPath, installDir, nil
}

func resolvePHPBinaryOnNode(ctx context.Context, node runtimes.NodeClient, osInfo runtimes.OSReleaseInfo, version string) (string, error) {
	minor := NormalizePHPMinor(version)
	nodot := strings.ReplaceAll(minor, ".", "")

	candidates := []string{
		filepath.Join(runtimesPHPRoot, version, "bin", "php"),
	}
	if isRockyFamily(osInfo) {
		candidates = append(candidates, "/usr/bin/php"+nodot, "/usr/bin/php"+minor)
	} else {
		candidates = append(candidates, "/usr/bin/php"+minor, "/usr/bin/php"+nodot)
	}
	candidates = append(candidates, "/usr/bin/php")

	for _, c := range candidates {
		exists, err := node.FileExists(ctx, c)
		if err != nil {
			return "", err
		}
		if exists {
			return c, nil
		}
	}
	if isRockyFamily(osInfo) {
		return "/usr/bin/php" + nodot, nil
	}
	return "/usr/bin/php" + minor, nil
}

func resolveFPMBinary(osInfo runtimes.OSReleaseInfo, minor string) string {
	if isRockyFamily(osInfo) {
		nodot := strings.ReplaceAll(minor, ".", "")
		return "/opt/remi/php" + nodot + "/root/usr/sbin/php-fpm"
	}
	return "/usr/sbin/php-fpm" + minor
}

func resolveDocumentRootRel(framework string, opts map[string]string) (string, error) {
	if custom := opts["document_root"]; custom != "" {
		if err := common.ValidateRelativeSubdir("document_root", custom); err != nil {
			return "", err
		}
		return custom, nil
	}
	switch strings.ToLower(strings.TrimSpace(framework)) {
	case "laravel", "symfony", "codeigniter":
		return "public", nil
	default:
		return ".", nil
	}
}

func resolveSharedDir(app runtimes.AppContext) string {
	if strings.TrimSpace(app.SharedDir) != "" {
		return app.SharedDir
	}
	if strings.TrimSpace(app.AppDir) != "" {
		return filepath.Join(app.AppDir, "shared")
	}
	shortID := strings.TrimSpace(app.Spec.ShortID)
	if shortID == "" {
		shortID = deriveShortID(app.Spec.AppID)
	}
	return filepath.Join("/srv/apps", "app_"+shortID, "shared")
}

func resolveResourceLimits(spec runtimes.AppSpec) (memHigh, memMax int64, cpuQuota int32) {
	memMax = spec.MemoryMaxMB
	if memMax <= 0 {
		memMax = 512
	}
	memHigh = (memMax * 85) / 100
	if memHigh <= 0 {
		memHigh = memMax
	}
	cpuQuota = spec.CPUQuotaPct
	if cpuQuota <= 0 {
		cpuQuota = 100
	}
	return memHigh, memMax, cpuQuota
}

func resolveUnitIdentity(app runtimes.AppContext, poolName string) (user, group string) {
	user = strings.TrimSpace(app.Username)
	if user == "" {
		user = poolName
	}
	group = strings.TrimSpace(app.GroupName)
	if group == "" {
		group = poolName
	}
	return user, group
}

func resolveAppWorkDir(app runtimes.AppContext, releaseDir, poolName string) (string, error) {
	if app.Spec.WorkingDir != "" {
		if err := common.ValidateRelativeSubdir("working_dir", app.Spec.WorkingDir); err != nil {
			return "", err
		}
	}
	var baseDir string
	switch {
	case app.AppDir != "":
		if err := common.ValidateAbsolutePath("app_dir", app.AppDir); err != nil {
			return "", err
		}
		baseDir = filepath.Join(app.AppDir, "current")
	case releaseDir != "":
		if err := common.ValidateAbsolutePath("release_dir", releaseDir); err != nil {
			return "", err
		}
		baseDir = releaseDir
	default:
		baseDir = filepath.Join("/srv/apps", poolName, "current")
	}
	workDir := baseDir
	if app.Spec.WorkingDir != "" && app.Spec.WorkingDir != "." {
		workDir = filepath.Join(baseDir, app.Spec.WorkingDir)
	}
	if err := common.ValidateAbsolutePath("working_dir", workDir); err != nil {
		return "", err
	}
	return workDir, nil
}

func primaryUnitNameValidated(spec runtimes.AppSpec) (string, error) {
	token, err := resolveShortToken(spec)
	if err != nil {
		return "", err
	}
	return formatPrimaryUnitName(spec, token), nil
}

func primaryUnitName(spec runtimes.AppSpec) string {
	token, err := resolveShortToken(spec)
	if err != nil {
		token = deriveShortID(spec.AppID)
	}
	return formatPrimaryUnitName(spec, token)
}

func formatPrimaryUnitName(spec runtimes.AppSpec, token string) string {
	if spec.IsWorker {
		if len(spec.StartCommand) > 0 {
			return "app-" + token + "-worker.service"
		}
		if strings.EqualFold(strings.TrimSpace(spec.Options["laravel_queue_mode"]), "horizon") {
			return "app-" + token + "-horizon.service"
		}
		return "app-" + token + "-queue.service"
	}
	if octaneOn, err := isOctaneEnabled(spec.Options); err == nil && octaneOn {
		return "app-" + token + "-octane.service"
	}
	return "app-" + token + "-fpm.service"
}

func hasMatchingPHPVersion(installed []runtimes.InstalledVersion, requested string) bool {
	req := strings.TrimPrefix(strings.TrimSpace(requested), "v")
	if req == "" {
		return len(installed) > 0
	}
	reqMinor := NormalizePHPMinor(req)
	for _, inst := range installed {
		v := strings.TrimPrefix(strings.TrimSpace(inst.Version), "v")
		if v == req || strings.HasPrefix(v, req+".") || (strings.Count(req, ".") == 1 && NormalizePHPMinor(v) == reqMinor) {
			return true
		}
	}
	return false
}

func runPHPCommand(ctx context.Context, node runtimes.NodeClient, workDir string, argv []string, env map[string]string, logs runtimes.LogSink) error {
	if err := common.ValidateArgv("php_command", argv); err != nil {
		return err
	}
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
		return fmt.Errorf("php build command %q failed: %w", argv[0], err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("php build command %q exited with status %d: %s", argv[0], res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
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
