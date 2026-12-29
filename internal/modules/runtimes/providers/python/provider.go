package python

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
	recommendedVersion = "3.12.9"
	runtimesPythonRoot = "/opt/runtimes/python"

	MigrationPolicyManualOnly       = "MANUAL_ONLY"
	MigrationPolicyAuto             = "AUTO"
	MigrationPolicyAutoWithSnapshot = "AUTO_WITH_SNAPSHOT"
	MigrationAuditSkipped           = "migrations skipped by policy"
)

var (
	pyModuleRe      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$`)
	pyAppCallableRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*(:[A-Za-z_][A-Za-z0-9_]*(\(\))?)?$`)
	queueNameRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	sysPythonNameRe = regexp.MustCompile(`^(python|python3|pip|pip3)([0-9]+(\.[0-9]+)*)?$`)

	knownFrameworks = map[string]struct{}{
		"":          {},
		"django":    {},
		"flask":     {},
		"fastapi":   {},
		"starlette": {},
		"sanic":     {},
		"pyramid":   {},
		"wsgi":      {},
		"asgi":      {},
		"generic":   {},
		"worker":    {},
		"celery":    {},
		"dramatiq":  {},
		"rq":        {},
	}

	knownServers = map[string]struct{}{
		"gunicorn":  {},
		"uvicorn":   {},
		"hypercorn": {},
		"waitress":  {},
	}

	knownPackageManagers = map[string]struct{}{
		"venv":      {},
		"pip":       {},
		"uv":        {},
		"poetry":    {},
		"pdm":       {},
		"pip-tools": {},
	}

	knownWorkerTypes = map[string]struct{}{
		"celery":   {},
		"dramatiq": {},
		"rq":       {},
	}

	knownLogLevels = map[string]struct{}{
		"debug":    {},
		"info":     {},
		"warning":  {},
		"error":    {},
		"critical": {},
	}
)

var catalog = []runtimes.AvailableVersion{
	{
		ProviderID:  runtimes.ProviderPython,
		Version:     "3.13.2",
		Channel:     runtimes.ChannelCurrent,
		LTS:         false,
		EOL:         "2029-10-31",
		DownloadURL: "https://www.python.org/ftp/python/3.13.2/Python-3.13.2.tgz",
	},
	{
		ProviderID:  runtimes.ProviderPython,
		Version:     "3.12.9",
		Channel:     runtimes.ChannelLTS,
		LTS:         true,
		EOL:         "2028-10-31",
		DownloadURL: "https://www.python.org/ftp/python/3.12.9/Python-3.12.9.tgz",
	},
	{
		ProviderID:  runtimes.ProviderPython,
		Version:     "3.11.11",
		Channel:     runtimes.ChannelStable,
		LTS:         true,
		EOL:         "2027-10-31",
		DownloadURL: "https://www.python.org/ftp/python/3.11.11/Python-3.11.11.tgz",
	},
	{
		ProviderID:  runtimes.ProviderPython,
		Version:     "3.10.16",
		Channel:     runtimes.ChannelStable,
		LTS:         false,
		EOL:         "2026-10-31",
		DownloadURL: "https://www.python.org/ftp/python/3.10.16/Python-3.10.16.tgz",
	},
}

// TimerUnitSpec holds validated systemd.timer or Celery Beat metadata for
// scheduled Python application jobs.
type TimerUnitSpec struct {
	UnitName           string   `json:"unit_name"`
	ServiceUnit        string   `json:"service_unit"`
	Description        string   `json:"description"`
	Mode               string   `json:"mode"` // "systemd_timer" or "celery_beat"
	OnCalendar         string   `json:"on_calendar,omitempty"`
	Persistent         bool     `json:"persistent,omitempty"`
	RandomizedDelaySec int      `json:"randomized_delay_sec,omitempty"`
	ExecStart          []string `json:"exec_start,omitempty"`
}

// Provider implements runtimes.RuntimeProvider for Python applications with
// coexisting isolated interpreters under /opt/runtimes/python/<ver>, strict
// per-app virtual environments (<releaseDir>/.venv), WSGI/ASGI supervision,
// Django workflows with MANUAL_ONLY migration safety policy, and companion
// Celery/Dramatiq/RQ workers & timers.
type Provider struct{}

var _ runtimes.RuntimeProvider = (*Provider)(nil)

// NewProvider returns a new Python RuntimeProvider.
func NewProvider() *Provider {
	return &Provider{}
}

func (p *Provider) ID() runtimes.ProviderID {
	return runtimes.ProviderPython
}

func (p *Provider) SupportedDistros() []runtimes.DistroCompatibilityMatrix {
	return common.Tier1Distros(runtimes.ProviderPython, "3.10.0", "")
}

func (p *Provider) DetectInstalledVersions(ctx context.Context, node runtimes.NodeClient) ([]runtimes.InstalledVersion, error) {
	if node == nil {
		return nil, fmt.Errorf("%w: node client is required", runtimes.ErrInvalidInput)
	}

	seen := make(map[string]runtimes.InstalledVersion)

	// Scan coexisting isolated interpreters under /opt/runtimes/python/<ver>.
	// System Python (/usr/bin/python3) is intentionally never reported or used.
	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"ls", "-1", runtimesPythonRoot},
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
			installDir := filepath.Join(runtimesPythonRoot, ver)
			binPath := filepath.Join(installDir, "bin", "python3")
			exists, existErr := node.FileExists(ctx, binPath)
			if existErr != nil {
				return nil, existErr
			}
			if !exists {
				continue
			}
			seen[ver] = runtimes.InstalledVersion{
				ProviderID: runtimes.ProviderPython,
				Version:    ver,
				BinaryPath: binPath,
				InstallDir: installDir,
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

	installDir := filepath.Join(runtimesPythonRoot, version)
	binPath := filepath.Join(installDir, "bin", "python3")
	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"mkdir", "-p", installDir},
		TimeoutSeconds: 30,
	})
	if err != nil {
		return runtimes.InstallResult{}, err
	}
	if res.ExitCode != 0 {
		return runtimes.InstallResult{}, fmt.Errorf("prepare Python runtime directory %s failed (exit %d): %s", installDir, res.ExitCode, strings.TrimSpace(res.Stderr))
	}

	return runtimes.InstallResult{
		ProviderID:  runtimes.ProviderPython,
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

	installDir := filepath.Join(runtimesPythonRoot, version)
	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"rm", "-rf", installDir},
		TimeoutSeconds: 30,
	})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("remove Python runtime directory %s failed (exit %d): %s", installDir, res.ExitCode, strings.TrimSpace(res.Stderr))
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
		ProviderID:  runtimes.ProviderPython,
		FromVersion: fromVersion,
		ToVersion:   toVersion,
		BinaryPath:  instRes.BinaryPath,
		UpgradedAt:  time.Now().UTC(),
	}, nil
}

func (p *Provider) ReportCompatibility(osInfo runtimes.OSReleaseInfo) runtimes.CompatibilityReport {
	return common.ReportTier1Compatibility(runtimes.ProviderPython, osInfo, recommendedVersion)
}

func (p *Provider) ValidateRequirements(_ context.Context, spec runtimes.AppSpec, hostState runtimes.HostState) (runtimes.ValidationReport, error) {
	var issues []runtimes.ValidationIssue
	var warnings []string

	if spec.ProviderID != runtimes.ProviderPython {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "PROVIDER_MISMATCH",
			Field:    "provider_id",
			Message:  fmt.Sprintf("expected provider %q, got %q", runtimes.ProviderPython, spec.ProviderID),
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

	// Verify requested Python interpreter when hostState reports installed runtimes.
	if len(hostState.InstalledRuntimes) > 0 {
		var pyInstalls []runtimes.InstalledVersion
		for _, rt := range hostState.InstalledRuntimes {
			if rt.ProviderID == runtimes.ProviderPython {
				pyInstalls = append(pyInstalls, rt)
			}
		}
		if len(pyInstalls) == 0 {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "MISSING_PYTHON_RUNTIME",
				Field:    "host_state.installed_runtimes",
				Message:  "no isolated Python interpreter installed under /opt/runtimes/python",
				Severity: "error",
			})
		} else if spec.RuntimeVersion != "" && !hasMatchingVersion(pyInstalls, spec.RuntimeVersion) {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "PYTHON_VERSION_NOT_INSTALLED",
				Field:    "runtime_version",
				Message:  fmt.Sprintf("requested Python version %q is not installed on host", spec.RuntimeVersion),
				Severity: "error",
			})
		}
	} else {
		warnings = append(warnings, "host installed runtimes not reported; isolated Python interpreter availability will be verified on node during build")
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
			warnings = append(warnings, fmt.Sprintf("unrecognized Python framework %q; treating as generic WSGI/ASGI application", spec.Framework))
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
		} else if err := validateNoSystemPythonCommand("install_command", spec.InstallCommand); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "SYSTEM_PYTHON_FORBIDDEN",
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
		} else if err := validateNoSystemPythonCommand("build_command", spec.BuildCommand); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "SYSTEM_PYTHON_FORBIDDEN",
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
		} else if err := validateNoSystemPythonCommand("start_command", spec.StartCommand); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "SYSTEM_PYTHON_FORBIDDEN",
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

	if pm := strings.ToLower(strings.TrimSpace(spec.Options["package_manager"])); pm != "" {
		if _, ok := knownPackageManagers[pm]; !ok {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_PACKAGE_MANAGER",
				Field:    "options.package_manager",
				Message:  fmt.Sprintf("unsupported package_manager %q", pm),
				Severity: "error",
			})
		}
	}

	if srv := strings.ToLower(strings.TrimSpace(spec.Options["server"])); srv != "" {
		if _, ok := knownServers[srv]; !ok {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_SERVER",
				Field:    "options.server",
				Message:  fmt.Sprintf("unsupported WSGI/ASGI server %q", srv),
				Severity: "error",
			})
		}
	}

	if _, err := resolveMigrationPolicy(spec.Options); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_MIGRATION_POLICY",
			Field:    "options.migration_policy",
			Message:  err.Error(),
			Severity: "error",
		})
	}

	for _, key := range []string{"app_module", "wsgi_app", "asgi_app"} {
		if v := strings.TrimSpace(spec.Options[key]); v != "" {
			if err := validateAppCallable(key, v); err != nil {
				issues = append(issues, runtimes.ValidationIssue{
					Code:     "INVALID_APP_MODULE",
					Field:    "options." + key,
					Message:  err.Error(),
					Severity: "error",
				})
			}
		}
	}

	for _, key := range []string{"django_settings_module", "celery_app", "worker_module"} {
		if v := strings.TrimSpace(spec.Options[key]); v != "" {
			if err := validatePythonModule(key, v); err != nil {
				issues = append(issues, runtimes.ValidationIssue{
					Code:     "INVALID_PYTHON_MODULE",
					Field:    "options." + key,
					Message:  err.Error(),
					Severity: "error",
				})
			}
		}
	}

	if wt := strings.ToLower(strings.TrimSpace(spec.Options["worker_type"])); wt != "" {
		if _, ok := knownWorkerTypes[wt]; !ok {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_WORKER_TYPE",
				Field:    "options.worker_type",
				Message:  fmt.Sprintf("unsupported worker_type %q", wt),
				Severity: "error",
			})
		}
	}
	if q := strings.TrimSpace(spec.Options["worker_queues"]); q != "" {
		if _, err := parseWorkerQueues(q); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_WORKER_QUEUES",
				Field:    "options.worker_queues",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if ll := strings.ToLower(strings.TrimSpace(spec.Options["worker_loglevel"])); ll != "" {
		if _, ok := knownLogLevels[ll]; !ok {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_WORKER_LOGLEVEL",
				Field:    "options.worker_loglevel",
				Message:  fmt.Sprintf("unsupported worker_loglevel %q", ll),
				Severity: "error",
			})
		}
	}
	if sm := strings.ToLower(strings.TrimSpace(spec.Options["scheduler_mode"])); sm != "" && sm != "systemd_timer" && sm != "celery_beat" {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_SCHEDULER_MODE",
			Field:    "options.scheduler_mode",
			Message:  fmt.Sprintf("unsupported scheduler_mode %q", sm),
			Severity: "error",
		})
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

	for _, pathOpt := range []string{"unix_socket", "static_dir", "media_dir"} {
		if v := strings.TrimSpace(spec.Options[pathOpt]); v != "" {
			if err := common.ValidateAbsolutePath(pathOpt, v); err != nil {
				issues = append(issues, runtimes.ValidationIssue{
					Code:     "INVALID_" + strings.ToUpper(pathOpt),
					Field:    "options." + pathOpt,
					Message:  err.Error(),
					Severity: "error",
				})
			}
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

	boolChecks := []struct {
		key  string
		code string
	}{
		{"asgi", "INVALID_ASGI"},
		{"skip_collectstatic", "INVALID_SKIP_COLLECTSTATIC"},
		{"tls_enabled", "INVALID_TLS_ENABLED"},
		{"force_https", "INVALID_FORCE_HTTPS"},
		{"websocket_enabled", "INVALID_WEBSOCKET_ENABLED"},
		{"timer_persistent", "INVALID_TIMER_PERSISTENT"},
	}
	for _, bc := range boolChecks {
		if _, err := common.ParseOptionalBool(spec.Options, bc.key, false); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     bc.code,
				Field:    "options." + bc.key,
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}

	intChecks := []struct {
		key         string
		code        string
		def, mn, mx int
	}{
		{"workers", "INVALID_WORKERS", 2, 1, 64},
		{"worker_concurrency", "INVALID_WORKER_CONCURRENCY", 2, 1, 64},
		{"worker_timeout_sec", "INVALID_WORKER_TIMEOUT", 30, 5, 600},
		{"max_requests", "INVALID_MAX_REQUESTS", 1000, 0, 1000000},
		{"max_requests_jitter", "INVALID_MAX_REQUESTS_JITTER", 100, 0, 100000},
		{"rate_limit_rps", "INVALID_RATE_LIMIT", 0, 0, 100000},
		{"proxy_read_timeout_sec", "INVALID_PROXY_TIMEOUT", 60, 1, 3600},
		{"client_max_body_size_mb", "INVALID_CLIENT_MAX_BODY", 25, 1, 10240},
		{"timeout_stop_sec", "INVALID_TIMEOUT_STOP_SEC", 30, 5, 300},
		{"timer_randomized_delay_sec", "INVALID_TIMER_DELAY", 0, 0, 3600},
	}
	for _, ic := range intChecks {
		if _, err := common.ParseOptionalInt(spec.Options, ic.key, ic.def, ic.mn, ic.mx); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     ic.code,
				Field:    "options." + ic.key,
				Message:  err.Error(),
				Severity: "error",
			})
		}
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
	if _, err := common.ParseExtraHeaders(app.Spec.Options); err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	if _, err := common.ParseStaticLocations(app.Spec.Options); err != nil {
		return runtimes.EnvConfigResult{}, err
	}

	ver := strings.TrimSpace(app.Spec.RuntimeVersion)
	if ver == "" {
		ver = recommendedVersion
	}
	if err := common.ValidateSafeVersion(ver); err != nil {
		return runtimes.EnvConfigResult{}, err
	}

	appBase := resolveAppDir(app)
	sharedDir := resolveSharedDir(app)
	venvDir := filepath.Join(appBase, "current", ".venv")

	env := map[string]string{
		"VIRTUAL_ENV":                   venvDir,
		"PIP_REQUIRE_VIRTUALENV":        "1",
		"PIP_DISABLE_PIP_VERSION_CHECK": "1",
		"PIP_CACHE_DIR":                 filepath.Join(sharedDir, "pip-cache"),
		"UV_CACHE_DIR":                  filepath.Join(sharedDir, "uv-cache"),
		"UV_PROJECT_ENVIRONMENT":        venvDir,
		"POETRY_VIRTUALENVS_CREATE":     "true",
		"POETRY_VIRTUALENVS_IN_PROJECT": "true",
		"PDM_VENV_IN_PROJECT":           "true",
		"PYTHONDONTWRITEBYTECODE":       "1",
		"PYTHONUNBUFFERED":              "1",
	}

	if !app.Spec.IsWorker && app.Spec.Port > 0 {
		env["PORT"] = strconv.Itoa(app.Spec.Port)
	}

	fw := strings.ToLower(strings.TrimSpace(app.Spec.Framework))
	switch fw {
	case "django":
		if dsm := strings.TrimSpace(app.Spec.Options["django_settings_module"]); dsm != "" {
			if err := validatePythonModule("django_settings_module", dsm); err != nil {
				return runtimes.EnvConfigResult{}, err
			}
			env["DJANGO_SETTINGS_MODULE"] = dsm
		}
	case "flask":
		env["FLASK_ENV"] = "production"
		if mod := strings.TrimSpace(app.Spec.Options["app_module"]); mod != "" {
			if err := validateAppCallable("app_module", mod); err != nil {
				return runtimes.EnvConfigResult{}, err
			}
			env["FLASK_APP"] = mod
		}
	}

	return runtimes.EnvConfigResult{
		Environment:   env,
		RuntimeBinDir: filepath.Join(venvDir, "bin"),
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
		return runtimes.BuildArtifact{}, fmt.Errorf("%w: node client is required for Python build", runtimes.ErrInvalidInput)
	}

	migrationPolicy, err := resolveMigrationPolicy(app.Spec.Options)
	if err != nil {
		return runtimes.BuildArtifact{}, err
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

	// Strictly use isolated interpreter under /opt/runtimes/python/<ver>/bin/python3.
	pythonBin := filepath.Join(runtimesPythonRoot, ver, "bin", "python3")
	exists, err := app.Node.FileExists(ctx, pythonBin)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}
	if !exists {
		return runtimes.BuildArtifact{}, fmt.Errorf("%w: isolated Python interpreter %s not found at %s", runtimes.ErrVersionNotInstalled, ver, pythonBin)
	}

	workDir := releaseDir
	if app.Spec.WorkingDir != "" && app.Spec.WorkingDir != "." {
		workDir = filepath.Join(releaseDir, app.Spec.WorkingDir)
	}

	venvDir := filepath.Join(releaseDir, ".venv")
	venvBinDir := filepath.Join(venvDir, "bin")
	venvPython := filepath.Join(venvBinDir, "python")
	venvPip := filepath.Join(venvBinDir, "pip")
	sharedDir := resolveSharedDir(app)

	buildEnv := map[string]string{
		"VIRTUAL_ENV":                   venvDir,
		"PIP_REQUIRE_VIRTUALENV":        "1",
		"PIP_DISABLE_PIP_VERSION_CHECK": "1",
		"PIP_CACHE_DIR":                 filepath.Join(sharedDir, "pip-cache"),
		"UV_CACHE_DIR":                  filepath.Join(sharedDir, "uv-cache"),
		"UV_PROJECT_ENVIRONMENT":        venvDir,
		"POETRY_VIRTUALENVS_CREATE":     "true",
		"POETRY_VIRTUALENVS_IN_PROJECT": "true",
		"POETRY_CACHE_DIR":              filepath.Join(sharedDir, "poetry-cache"),
		"PDM_VENV_IN_PROJECT":           "true",
		"PDM_CACHE_DIR":                 filepath.Join(sharedDir, "pdm-cache"),
		"PYTHONDONTWRITEBYTECODE":       "1",
		"PYTHONUNBUFFERED":              "1",
	}

	fw := strings.ToLower(strings.TrimSpace(app.Spec.Framework))
	if dsm := strings.TrimSpace(app.Spec.Options["django_settings_module"]); dsm != "" {
		if err := validatePythonModule("django_settings_module", dsm); err != nil {
			return runtimes.BuildArtifact{}, err
		}
		buildEnv["DJANGO_SETTINGS_MODULE"] = dsm
	}

	// Validate any custom commands fail-closed before running anything.
	if len(app.Spec.InstallCommand) > 0 {
		if err := common.ValidateArgv("install_command", app.Spec.InstallCommand); err != nil {
			return runtimes.BuildArtifact{}, err
		}
		if err := validateNoSystemPythonCommand("install_command", app.Spec.InstallCommand); err != nil {
			return runtimes.BuildArtifact{}, err
		}
	}
	if len(app.Spec.BuildCommand) > 0 {
		if err := common.ValidateArgv("build_command", app.Spec.BuildCommand); err != nil {
			return runtimes.BuildArtifact{}, err
		}
		if err := validateNoSystemPythonCommand("build_command", app.Spec.BuildCommand); err != nil {
			return runtimes.BuildArtifact{}, err
		}
	}

	pkgMgr, err := resolvePackageManager(ctx, app.Node, workDir, app.Spec.Options)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}

	metadata := map[string]string{
		"python_version":  ver,
		"python_bin":      pythonBin,
		"venv_dir":        venvDir,
		"package_manager": pkgMgr,
		"framework":       fw,
	}

	// Step 1: Create isolated per-app venv and install dependencies strictly into <releaseDir>/.venv.
	if len(app.Spec.InstallCommand) > 0 {
		if err := runCommandWithEnv(ctx, app.Node, workDir, []string{pythonBin, "-m", "venv", venvDir}, buildEnv, logs); err != nil {
			return runtimes.BuildArtifact{}, err
		}
		if err := runCommandWithEnv(ctx, app.Node, workDir, app.Spec.InstallCommand, buildEnv, logs); err != nil {
			return runtimes.BuildArtifact{}, err
		}
	} else {
		if err := installDependenciesIntoVenv(ctx, app.Node, pythonBin, venvDir, venvPython, venvPip, workDir, pkgMgr, buildEnv, logs); err != nil {
			return runtimes.BuildArtifact{}, err
		}
	}

	// Step 2: Optional custom build command.
	if len(app.Spec.BuildCommand) > 0 {
		if err := runCommandWithEnv(ctx, app.Node, workDir, app.Spec.BuildCommand, buildEnv, logs); err != nil {
			return runtimes.BuildArtifact{}, err
		}
	}

	// Step 3: Django workflows (collectstatic + strictly policy-gated migrate --noinput).
	if fw == "django" {
		managePy := filepath.Join(workDir, "manage.py")
		hasManage, existErr := app.Node.FileExists(ctx, managePy)
		if existErr != nil {
			return runtimes.BuildArtifact{}, existErr
		}
		if !hasManage {
			return runtimes.BuildArtifact{}, fmt.Errorf("%w: Django manage.py not found at %s", runtimes.ErrNotFound, managePy)
		}

		skipCollect, err := common.ParseOptionalBool(app.Spec.Options, "skip_collectstatic", false)
		if err != nil {
			return runtimes.BuildArtifact{}, err
		}
		if !skipCollect {
			if err := runCommandWithEnv(ctx, app.Node, workDir, []string{venvPython, managePy, "collectstatic", "--noinput"}, buildEnv, logs); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			metadata["collectstatic_executed"] = "true"
		} else {
			metadata["collectstatic_executed"] = "skipped"
		}

		metadata["migration_policy"] = migrationPolicy
		switch migrationPolicy {
		case MigrationPolicyManualOnly:
			// Review Focus #3: NEVER execute manage.py migrate under MANUAL_ONLY.
			metadata["migration_audit"] = MigrationAuditSkipped
			metadata["migrations_executed"] = "false"
			if logs != nil {
				_ = logs.WriteLog("stdout", []byte(MigrationAuditSkipped+"\n"))
			}
		case MigrationPolicyAuto:
			if err := runCommandWithEnv(ctx, app.Node, workDir, []string{venvPython, managePy, "migrate", "--noinput"}, buildEnv, logs); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			metadata["migration_audit"] = "migrations executed under policy AUTO"
			metadata["migrations_executed"] = "true"
		case MigrationPolicyAutoWithSnapshot:
			metadata["pre_migration_snapshot"] = "required"
			if err := runCommandWithEnv(ctx, app.Node, workDir, []string{venvPython, managePy, "migrate", "--noinput"}, buildEnv, logs); err != nil {
				return runtimes.BuildArtifact{}, err
			}
			metadata["migration_audit"] = "migrations executed under policy AUTO_WITH_SNAPSHOT"
			metadata["migrations_executed"] = "true"
		}
	}

	// Companion worker / timer metadata if configured.
	shortID := sanitizeUnitToken(app.Spec.ShortID, app.Spec.AppID)
	if wt := strings.ToLower(strings.TrimSpace(app.Spec.Options["worker_type"])); wt != "" {
		metadata["worker_type"] = wt
		metadata["worker_unit"] = "app-" + shortID + "-" + wt + ".service"
	}
	if sched := strings.TrimSpace(app.Spec.Options["timer_schedule"]); sched != "" {
		if err := common.ValidateNoInjection("timer_schedule", sched); err != nil {
			return runtimes.BuildArtifact{}, err
		}
		metadata["systemd_timer"] = "true"
		metadata["timer_schedule"] = sched
		metadata["timer_unit"] = "app-" + shortID + ".timer"
	}
	if strings.EqualFold(strings.TrimSpace(app.Spec.Options["scheduler_mode"]), "celery_beat") {
		metadata["scheduler_mode"] = "celery_beat"
		metadata["beat_unit"] = "app-" + shortID + "-celery-beat.service"
	}

	server, err := resolveServer(app.Spec)
	if err != nil {
		return runtimes.BuildArtifact{}, err
	}
	metadata["server"] = server

	var entryPoint []string
	if len(app.Spec.StartCommand) > 0 {
		if err := common.ValidateArgv("start_command", app.Spec.StartCommand); err != nil {
			return runtimes.BuildArtifact{}, err
		}
		if err := validateNoSystemPythonCommand("start_command", app.Spec.StartCommand); err != nil {
			return runtimes.BuildArtifact{}, err
		}
		entryPoint = append([]string(nil), app.Spec.StartCommand...)
	} else if app.Spec.IsWorker {
		wt := resolveWorkerType(app.Spec)
		if wt != "" {
			wCmd, err := buildWorkerExecStart(app.Spec, venvDir, wt)
			if err != nil {
				return runtimes.BuildArtifact{}, err
			}
			entryPoint = wCmd
		} else {
			entryPoint = []string{venvPython, "-m", "worker"}
		}
	} else {
		srvCmd, _, err := buildServerExec(app.Spec, venvDir, server)
		if err != nil {
			return runtimes.BuildArtifact{}, err
		}
		entryPoint = srvCmd
	}

	sum := sha256.Sum256([]byte(strings.Join([]string{releaseDir, venvDir, ver, pkgMgr, fw, server}, "|")))
	return runtimes.BuildArtifact{
		ReleaseDir:   releaseDir,
		ArtifactPath: venvDir,
		SHA256:       hex.EncodeToString(sum[:]),
		SizeBytes:    0,
		EntryPoint:   entryPoint,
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
	if app.Spec.WorkingDir != "" {
		if err := common.ValidateRelativeSubdir("working_dir", app.Spec.WorkingDir); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
	}

	// Dedicated worker apps with explicit worker_type or celery/dramatiq/rq framework.
	if app.Spec.IsWorker {
		if wt := resolveWorkerType(app.Spec); wt != "" && len(app.Spec.StartCommand) == 0 {
			return p.BuildWorkerUnitSpec(app, release)
		}
	}

	baseDir := release.ReleaseDir
	if baseDir == "" {
		baseDir = filepath.Join(resolveAppDir(app), "current")
	}
	venvDir := filepath.Join(baseDir, ".venv")

	server, err := resolveServer(app.Spec)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	var execStart []string
	var execReload []string

	switch {
	case len(app.Spec.StartCommand) > 0:
		if err := common.ValidateArgv("start_command", app.Spec.StartCommand); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
		if err := validateNoSystemPythonCommand("start_command", app.Spec.StartCommand); err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
		execStart = append([]string(nil), app.Spec.StartCommand...)
		if !app.Spec.IsWorker && isGunicornExec(execStart) {
			execReload = []string{"/bin/kill", "-HUP", "$MAINPID"}
		}
	case app.Spec.IsWorker:
		if len(release.Artifact.EntryPoint) > 0 {
			if err := common.ValidateArgv("entry_point", release.Artifact.EntryPoint); err != nil {
				return runtimes.ServiceUnitSpec{}, err
			}
			if err := validateNoSystemPythonCommand("entry_point", release.Artifact.EntryPoint); err != nil {
				return runtimes.ServiceUnitSpec{}, err
			}
			execStart = append([]string(nil), release.Artifact.EntryPoint...)
		} else {
			execStart = []string{filepath.Join(venvDir, "bin", "python"), "-m", "worker"}
		}
	default:
		// Always compute the HTTP server ExecStart/ExecReload from the active
		// app.Spec (including Blue/Green alternate Port or unix_socket) rather
		// than stale build-time EntryPoint bindings.
		execStart, execReload, err = buildServerExec(app.Spec, venvDir, server)
		if err != nil {
			return runtimes.ServiceUnitSpec{}, err
		}
	}

	serviceType := "simple"
	restartPolicy := "on-failure"
	if app.Spec.IsWorker {
		if sched := strings.TrimSpace(app.Spec.Options["timer_schedule"]); sched != "" {
			if err := common.ValidateNoInjection("timer_schedule", sched); err != nil {
				return runtimes.ServiceUnitSpec{}, err
			}
			serviceType = "oneshot"
			restartPolicy = "no"
		}
	}

	workDir := resolveServiceWorkDir(app, release)
	memMax, memHigh, cpuQuota, timeoutStop, err := resolveUnitLimits(app.Spec)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	port := app.Spec.Port
	if app.Spec.IsWorker || strings.TrimSpace(app.Spec.Options["unix_socket"]) != "" {
		port = 0
	} else if port <= 0 {
		port = 8000
	}

	return runtimes.ServiceUnitSpec{
		UnitName:              serviceUnitName(app.Spec),
		Description:           fmt.Sprintf("Hosting Panel Python App %s", app.Spec.AppID),
		ServiceType:           serviceType,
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
		RestartPolicy:         restartPolicy,
		RestartSec:            3,
		StartLimitIntervalSec: 60,
		StartLimitBurst:       5,
		TimeoutStopSec:        timeoutStop,
	}, nil
}

// BuildWorkerUnitSpec constructs a hardened systemd ServiceUnitSpec for a
// companion Celery, Dramatiq, or RQ background worker running inside the
// application's isolated virtual environment.
func (p *Provider) BuildWorkerUnitSpec(app runtimes.AppContext, release runtimes.ReleaseContext) (runtimes.ServiceUnitSpec, error) {
	if strings.TrimSpace(app.Spec.AppID) == "" {
		return runtimes.ServiceUnitSpec{}, fmt.Errorf("%w: app_id is required", runtimes.ErrInvalidInput)
	}
	if err := common.ValidateNoInjection("app_id", app.Spec.AppID); err != nil {
		return runtimes.ServiceUnitSpec{}, err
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

	wt := resolveWorkerType(app.Spec)
	if wt == "" {
		return runtimes.ServiceUnitSpec{}, fmt.Errorf("%w: options.worker_type (celery, dramatiq, or rq) is required", runtimes.ErrInvalidInput)
	}
	if _, ok := knownWorkerTypes[wt]; !ok {
		return runtimes.ServiceUnitSpec{}, fmt.Errorf("%w: unsupported worker_type %q", runtimes.ErrInvalidInput, wt)
	}

	baseDir := release.ReleaseDir
	if baseDir == "" {
		baseDir = filepath.Join(resolveAppDir(app), "current")
	}
	venvDir := filepath.Join(baseDir, ".venv")

	execStart, err := buildWorkerExecStart(app.Spec, venvDir, wt)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	workDir := resolveServiceWorkDir(app, release)
	memMax, memHigh, cpuQuota, timeoutStop, err := resolveUnitLimits(app.Spec)
	if err != nil {
		return runtimes.ServiceUnitSpec{}, err
	}

	shortID := sanitizeUnitToken(app.Spec.ShortID, app.Spec.AppID)
	unitName := "app-" + shortID + "-" + wt + ".service"

	return runtimes.ServiceUnitSpec{
		UnitName:              unitName,
		Description:           fmt.Sprintf("Hosting Panel Python %s Worker %s", strings.ToUpper(wt), app.Spec.AppID),
		ServiceType:           "simple",
		WorkingDir:            workDir,
		ExecStart:             execStart,
		EnvironmentFile:       app.SecretsPath,
		Username:              app.Username,
		GroupName:             app.GroupName,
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

// BuildTimerSpec constructs validated systemd.timer or Celery Beat scheduler
// metadata for scheduled Python jobs.
func (p *Provider) BuildTimerSpec(app runtimes.AppContext, release runtimes.ReleaseContext) (TimerUnitSpec, error) {
	if strings.TrimSpace(app.Spec.AppID) == "" {
		return TimerUnitSpec{}, fmt.Errorf("%w: app_id is required", runtimes.ErrInvalidInput)
	}
	if err := common.ValidateNoInjection("app_id", app.Spec.AppID); err != nil {
		return TimerUnitSpec{}, err
	}
	if release.ReleaseDir != "" {
		if err := common.ValidateAbsolutePath("release.release_dir", release.ReleaseDir); err != nil {
			return TimerUnitSpec{}, err
		}
	}

	shortID := sanitizeUnitToken(app.Spec.ShortID, app.Spec.AppID)
	schedulerMode := strings.ToLower(strings.TrimSpace(app.Spec.Options["scheduler_mode"]))
	if schedulerMode == "" {
		schedulerMode = "systemd_timer"
	}

	switch schedulerMode {
	case "celery_beat":
		celeryApp := strings.TrimSpace(app.Spec.Options["celery_app"])
		if celeryApp == "" {
			if strings.EqualFold(strings.TrimSpace(app.Spec.Framework), "django") {
				celeryApp = "config"
			} else {
				celeryApp = "tasks"
			}
		}
		if err := validatePythonModule("celery_app", celeryApp); err != nil {
			return TimerUnitSpec{}, err
		}
		logLevel := strings.ToLower(strings.TrimSpace(app.Spec.Options["worker_loglevel"]))
		if logLevel == "" {
			logLevel = "info"
		}
		if _, ok := knownLogLevels[logLevel]; !ok {
			return TimerUnitSpec{}, fmt.Errorf("%w: unsupported worker_loglevel %q", runtimes.ErrInvalidInput, logLevel)
		}

		baseDir := release.ReleaseDir
		if baseDir == "" {
			baseDir = filepath.Join(resolveAppDir(app), "current")
		}
		venvDir := filepath.Join(baseDir, ".venv")
		sharedDir := resolveSharedDir(app)
		unitName := "app-" + shortID + "-celery-beat.service"

		execStart := []string{
			filepath.Join(venvDir, "bin", "celery"),
			"-A", celeryApp,
			"beat",
			"--loglevel=" + logLevel,
			"--pidfile=",
			"--schedule=" + filepath.Join(sharedDir, "celerybeat-schedule"),
		}
		return TimerUnitSpec{
			UnitName:    unitName,
			ServiceUnit: unitName,
			Description: fmt.Sprintf("Celery Beat scheduler for Python app %s", app.Spec.AppID),
			Mode:        "celery_beat",
			ExecStart:   execStart,
		}, nil

	case "systemd_timer":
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
		return TimerUnitSpec{
			UnitName:           "app-" + shortID + ".timer",
			ServiceUnit:        serviceUnitName(app.Spec),
			Description:        fmt.Sprintf("Scheduled timer for Python app %s", app.Spec.AppID),
			Mode:               "systemd_timer",
			OnCalendar:         sched,
			Persistent:         persistent,
			RandomizedDelaySec: randDelay,
		}, nil

	default:
		return TimerUnitSpec{}, fmt.Errorf("%w: unsupported scheduler_mode %q", runtimes.ErrInvalidInput, schedulerMode)
	}
}

func (p *Provider) GenerateNginxConfig(_ context.Context, app runtimes.AppContext, upstream runtimes.UpstreamTarget) (runtimes.NginxSiteSpec, error) {
	// Background workers do not expose an HTTP virtual host.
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

	server, err := resolveServer(app.Spec)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	defaultWS := isASGIApp(app.Spec, server)
	wsEnabled, err := common.ParseOptionalBool(app.Spec.Options, "websocket_enabled", defaultWS)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	readTimeoutSec, err := common.ParseOptionalInt(app.Spec.Options, "proxy_read_timeout_sec", 60, 1, 3600)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	clientMaxBodyMB, err := common.ParseOptionalInt(app.Spec.Options, "client_max_body_size_mb", 25, 1, 10240)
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

	userStaticLocs, err := common.ParseStaticLocations(app.Spec.Options)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}

	var staticLocations map[string]string
	if strings.EqualFold(strings.TrimSpace(app.Spec.Framework), "django") {
		staticDir := strings.TrimSpace(app.Spec.Options["static_dir"])
		if staticDir == "" {
			staticDir = filepath.Join(resolveAppDir(app), "current", "staticfiles")
		}
		if err := common.ValidateAbsolutePath("static_dir", staticDir); err != nil {
			return runtimes.NginxSiteSpec{}, err
		}

		mediaDir := strings.TrimSpace(app.Spec.Options["media_dir"])
		if mediaDir == "" {
			mediaDir = filepath.Join(resolveSharedDir(app), "media")
		}
		if err := common.ValidateAbsolutePath("media_dir", mediaDir); err != nil {
			return runtimes.NginxSiteSpec{}, err
		}

		staticLocations = map[string]string{
			"/static/": staticDir,
			"/media/":  mediaDir,
		}
	}
	if len(userStaticLocs) > 0 {
		if staticLocations == nil {
			staticLocations = make(map[string]string, len(userStaticLocs))
		}
		for k, v := range userStaticLocs {
			staticLocations[k] = v
		}
	}

	return runtimes.NginxSiteSpec{
		AppID:               app.Spec.AppID,
		ServerNames:         append([]string(nil), app.Spec.Domains...),
		Upstream:            resolvedUpstream,
		TLSEnabled:          tlsEnabled,
		ForceHTTPS:          forceHTTPS,
		WebSocketEnabled:    wsEnabled,
		StaticLocations:     staticLocations,
		ExtraHeaders:        extraHeaders,
		ProxyReadTimeoutSec: readTimeoutSec,
		ClientMaxBodySizeMB: clientMaxBodyMB,
		RateLimitRPS:        rateLimitRPS,
	}, nil
}

func (p *Provider) GetHealthProbeDefaults(app runtimes.AppContext) runtimes.HealthProbeConfig {
	if app.Spec.IsWorker || strings.TrimSpace(app.Spec.Options["unix_socket"]) != "" {
		return runtimes.HealthProbeConfig{
			Type:             runtimes.ProbeCommand,
			Command:          []string{"systemctl", "is-active", "--quiet", serviceUnitName(app.Spec)},
			Interval:         30 * time.Second,
			Timeout:          5 * time.Second,
			StartupGrace:     10 * time.Second,
			FailureThreshold: 3,
		}
	}
	port := app.Spec.Port
	if port <= 0 {
		port = 8000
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
		ProviderID:  runtimes.ProviderPython,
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

func resolvePackageManager(ctx context.Context, node runtimes.NodeClient, workDir string, opts map[string]string) (string, error) {
	explicit := strings.ToLower(strings.TrimSpace(opts["package_manager"]))
	if explicit != "" {
		if _, ok := knownPackageManagers[explicit]; !ok {
			return "", fmt.Errorf("%w: unsupported package_manager %q", runtimes.ErrInvalidInput, explicit)
		}
		return explicit, nil
	}

	// Auto-detect based on lockfiles / dependency manifests on target node.
	checks := []struct {
		file string
		pm   string
	}{
		{"uv.lock", "uv"},
		{"poetry.lock", "poetry"},
		{"pdm.lock", "pdm"},
		{"requirements.in", "pip-tools"},
		{"requirements.txt", "pip"},
		{"pyproject.toml", "pip"},
	}
	for _, c := range checks {
		ok, err := node.FileExists(ctx, filepath.Join(workDir, c.file))
		if err != nil {
			return "", err
		}
		if ok {
			return c.pm, nil
		}
	}
	return "venv", nil
}

func installDependenciesIntoVenv(
	ctx context.Context,
	node runtimes.NodeClient,
	pythonBin, venvDir, venvPython, venvPip, workDir, pkgMgr string,
	env map[string]string,
	logs runtimes.LogSink,
) error {
	reqTxt := filepath.Join(workDir, "requirements.txt")
	reqIn := filepath.Join(workDir, "requirements.in")
	pyproject := filepath.Join(workDir, "pyproject.toml")
	uvLock := filepath.Join(workDir, "uv.lock")

	switch pkgMgr {
	case "venv", "pip":
		if err := runCommandWithEnv(ctx, node, workDir, []string{pythonBin, "-m", "venv", venvDir}, env, logs); err != nil {
			return err
		}
		hasReq, err := node.FileExists(ctx, reqTxt)
		if err != nil {
			return err
		}
		if hasReq {
			return runCommandWithEnv(ctx, node, workDir, []string{venvPip, "install", "--no-cache-dir", "-r", reqTxt}, env, logs)
		}
		hasPyproj, err := node.FileExists(ctx, pyproject)
		if err != nil {
			return err
		}
		if hasPyproj {
			return runCommandWithEnv(ctx, node, workDir, []string{venvPip, "install", "--no-cache-dir", workDir}, env, logs)
		}
		return nil

	case "uv":
		if err := runCommandWithEnv(ctx, node, workDir, []string{"uv", "venv", "--python", pythonBin, venvDir}, env, logs); err != nil {
			return err
		}
		hasUVLock, err := node.FileExists(ctx, uvLock)
		if err != nil {
			return err
		}
		if hasUVLock {
			return runCommandWithEnv(ctx, node, workDir, []string{"uv", "sync", "--frozen", "--no-dev", "--python", pythonBin}, env, logs)
		}
		hasReq, err := node.FileExists(ctx, reqTxt)
		if err != nil {
			return err
		}
		if hasReq {
			return runCommandWithEnv(ctx, node, workDir, []string{"uv", "pip", "install", "--python", venvPython, "-r", reqTxt}, env, logs)
		}
		hasPyproj, err := node.FileExists(ctx, pyproject)
		if err != nil {
			return err
		}
		if hasPyproj {
			return runCommandWithEnv(ctx, node, workDir, []string{"uv", "pip", "install", "--python", venvPython, workDir}, env, logs)
		}
		return nil

	case "poetry":
		if err := runCommandWithEnv(ctx, node, workDir, []string{pythonBin, "-m", "venv", venvDir}, env, logs); err != nil {
			return err
		}
		if err := runCommandWithEnv(ctx, node, workDir, []string{"poetry", "env", "use", venvPython}, env, logs); err != nil {
			return err
		}
		return runCommandWithEnv(ctx, node, workDir, []string{"poetry", "install", "--only", "main", "--no-interaction", "--no-ansi"}, env, logs)

	case "pdm":
		if err := runCommandWithEnv(ctx, node, workDir, []string{pythonBin, "-m", "venv", venvDir}, env, logs); err != nil {
			return err
		}
		if err := runCommandWithEnv(ctx, node, workDir, []string{"pdm", "use", "-f", venvPython}, env, logs); err != nil {
			return err
		}
		return runCommandWithEnv(ctx, node, workDir, []string{"pdm", "install", "--prod", "--no-editable"}, env, logs)

	case "pip-tools":
		if err := runCommandWithEnv(ctx, node, workDir, []string{pythonBin, "-m", "venv", venvDir}, env, logs); err != nil {
			return err
		}
		if err := runCommandWithEnv(ctx, node, workDir, []string{venvPip, "install", "--no-cache-dir", "pip-tools"}, env, logs); err != nil {
			return err
		}
		hasReq, err := node.FileExists(ctx, reqTxt)
		if err != nil {
			return err
		}
		if !hasReq {
			hasIn, err := node.FileExists(ctx, reqIn)
			if err != nil {
				return err
			}
			if hasIn {
				compileBin := filepath.Join(venvDir, "bin", "pip-compile")
				if err := runCommandWithEnv(ctx, node, workDir, []string{compileBin, "--output-file", reqTxt, reqIn}, env, logs); err != nil {
					return err
				}
				hasReq = true
			}
		}
		if hasReq {
			syncBin := filepath.Join(venvDir, "bin", "pip-sync")
			return runCommandWithEnv(ctx, node, workDir, []string{syncBin, reqTxt}, env, logs)
		}
		return nil

	default:
		return fmt.Errorf("%w: unsupported package_manager %q", runtimes.ErrInvalidInput, pkgMgr)
	}
}

func resolveMigrationPolicy(opts map[string]string) (string, error) {
	raw := strings.ToUpper(strings.TrimSpace(opts["migration_policy"]))
	switch raw {
	case "", MigrationPolicyManualOnly:
		return MigrationPolicyManualOnly, nil
	case MigrationPolicyAuto:
		return MigrationPolicyAuto, nil
	case MigrationPolicyAutoWithSnapshot:
		return MigrationPolicyAutoWithSnapshot, nil
	default:
		return "", fmt.Errorf("%w: unsupported migration_policy %q (expected MANUAL_ONLY, AUTO, or AUTO_WITH_SNAPSHOT)", runtimes.ErrInvalidInput, raw)
	}
}

func resolveServer(spec runtimes.AppSpec) (string, error) {
	explicit := strings.ToLower(strings.TrimSpace(spec.Options["server"]))
	if explicit != "" {
		if _, ok := knownServers[explicit]; !ok {
			return "", fmt.Errorf("%w: unsupported server %q", runtimes.ErrInvalidInput, explicit)
		}
		return explicit, nil
	}
	if strings.TrimSpace(spec.Options["asgi_app"]) != "" {
		return "uvicorn", nil
	}
	switch strings.ToLower(strings.TrimSpace(spec.Framework)) {
	case "fastapi", "starlette", "sanic", "asgi":
		return "uvicorn", nil
	default:
		return "gunicorn", nil
	}
}

func isASGIApp(spec runtimes.AppSpec, server string) bool {
	if asgi, err := common.ParseOptionalBool(spec.Options, "asgi", false); err == nil && asgi {
		return true
	}
	if strings.TrimSpace(spec.Options["asgi_app"]) != "" {
		return true
	}
	if server == "uvicorn" || server == "hypercorn" {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(spec.Framework)) {
	case "fastapi", "starlette", "sanic", "asgi":
		return true
	default:
		return false
	}
}

func resolveAppModule(spec runtimes.AppSpec, server string) (string, error) {
	for _, key := range []string{"asgi_app", "wsgi_app", "app_module"} {
		if v := strings.TrimSpace(spec.Options[key]); v != "" {
			if err := validateAppCallable(key, v); err != nil {
				return "", err
			}
			return v, nil
		}
	}
	switch strings.ToLower(strings.TrimSpace(spec.Framework)) {
	case "django":
		if isASGIApp(spec, server) {
			return "config.asgi:application", nil
		}
		return "config.wsgi:application", nil
	case "flask":
		return "app:app", nil
	case "fastapi", "starlette", "asgi":
		return "main:app", nil
	case "sanic":
		return "server:app", nil
	case "pyramid":
		return "app:application", nil
	default:
		return "wsgi:application", nil
	}
}

func buildServerExec(spec runtimes.AppSpec, venvDir, server string) ([]string, []string, error) {
	appModule, err := resolveAppModule(spec, server)
	if err != nil {
		return nil, nil, err
	}
	workers, err := common.ParseOptionalInt(spec.Options, "workers", 2, 1, 64)
	if err != nil {
		return nil, nil, err
	}
	workerTimeout, err := common.ParseOptionalInt(spec.Options, "worker_timeout_sec", 30, 5, 600)
	if err != nil {
		return nil, nil, err
	}
	maxRequests, err := common.ParseOptionalInt(spec.Options, "max_requests", 1000, 0, 1000000)
	if err != nil {
		return nil, nil, err
	}
	maxRequestsJitter, err := common.ParseOptionalInt(spec.Options, "max_requests_jitter", 100, 0, 100000)
	if err != nil {
		return nil, nil, err
	}

	sockPath := strings.TrimSpace(spec.Options["unix_socket"])
	if sockPath != "" {
		if err := common.ValidateAbsolutePath("unix_socket", sockPath); err != nil {
			return nil, nil, err
		}
	}

	port := spec.Port
	if port <= 0 {
		port = 8000
	}
	bindAddr := fmt.Sprintf("127.0.0.1:%d", port)
	if sockPath != "" {
		bindAddr = "unix:" + sockPath
	}

	venvBin := filepath.Join(venvDir, "bin")

	switch server {
	case "gunicorn":
		cmd := []string{
			filepath.Join(venvBin, "gunicorn"),
			"--bind", bindAddr,
			"--workers", strconv.Itoa(workers),
			"--timeout", strconv.Itoa(workerTimeout),
		}
		if maxRequests > 0 {
			cmd = append(cmd, "--max-requests", strconv.Itoa(maxRequests))
		}
		if maxRequestsJitter > 0 {
			cmd = append(cmd, "--max-requests-jitter", strconv.Itoa(maxRequestsJitter))
		}
		if isASGIApp(spec, server) {
			cmd = append(cmd, "-k", "uvicorn.workers.UvicornWorker")
		}
		cmd = append(cmd, appModule)
		return cmd, []string{"/bin/kill", "-HUP", "$MAINPID"}, nil

	case "uvicorn":
		cmd := []string{
			filepath.Join(venvBin, "uvicorn"),
			appModule,
		}
		if sockPath != "" {
			cmd = append(cmd, "--uds", sockPath)
		} else {
			cmd = append(cmd, "--host", "127.0.0.1", "--port", strconv.Itoa(port))
		}
		cmd = append(cmd,
			"--workers", strconv.Itoa(workers),
			"--proxy-headers",
			"--forwarded-allow-ips", "127.0.0.1",
		)
		return cmd, nil, nil

	case "hypercorn":
		cmd := []string{
			filepath.Join(venvBin, "hypercorn"),
			"--bind", bindAddr,
			"--workers", strconv.Itoa(workers),
			appModule,
		}
		return cmd, nil, nil

	case "waitress":
		cmd := []string{filepath.Join(venvBin, "waitress-serve")}
		if sockPath != "" {
			cmd = append(cmd, "--unix-socket="+sockPath)
		} else {
			cmd = append(cmd, "--listen="+bindAddr)
		}
		cmd = append(cmd, "--threads="+strconv.Itoa(workers*2), appModule)
		return cmd, nil, nil

	default:
		return nil, nil, fmt.Errorf("%w: unsupported server %q", runtimes.ErrInvalidInput, server)
	}
}

func resolveWorkerType(spec runtimes.AppSpec) string {
	if wt := strings.ToLower(strings.TrimSpace(spec.Options["worker_type"])); wt != "" {
		return wt
	}
	fw := strings.ToLower(strings.TrimSpace(spec.Framework))
	if _, ok := knownWorkerTypes[fw]; ok {
		return fw
	}
	return ""
}

func buildWorkerExecStart(spec runtimes.AppSpec, venvDir, workerType string) ([]string, error) {
	concurrency, err := common.ParseOptionalInt(spec.Options, "worker_concurrency", 2, 1, 64)
	if err != nil {
		return nil, err
	}
	logLevel := strings.ToLower(strings.TrimSpace(spec.Options["worker_loglevel"]))
	if logLevel == "" {
		logLevel = "info"
	}
	if _, ok := knownLogLevels[logLevel]; !ok {
		return nil, fmt.Errorf("%w: unsupported worker_loglevel %q", runtimes.ErrInvalidInput, logLevel)
	}

	var queues []string
	if rawQ := strings.TrimSpace(spec.Options["worker_queues"]); rawQ != "" {
		queues, err = parseWorkerQueues(rawQ)
		if err != nil {
			return nil, err
		}
	}

	venvBin := filepath.Join(venvDir, "bin")

	switch workerType {
	case "celery":
		celeryApp := strings.TrimSpace(spec.Options["celery_app"])
		if celeryApp == "" {
			if strings.EqualFold(strings.TrimSpace(spec.Framework), "django") {
				celeryApp = "config"
			} else {
				celeryApp = "tasks"
			}
		}
		if err := validatePythonModule("celery_app", celeryApp); err != nil {
			return nil, err
		}
		cmd := []string{
			filepath.Join(venvBin, "celery"),
			"-A", celeryApp,
			"worker",
			"--loglevel=" + logLevel,
			"--concurrency=" + strconv.Itoa(concurrency),
		}
		if len(queues) > 0 {
			cmd = append(cmd, "-Q", strings.Join(queues, ","))
		}
		return cmd, nil

	case "dramatiq":
		mod := strings.TrimSpace(spec.Options["worker_module"])
		if mod == "" {
			mod = "tasks"
		}
		if err := validatePythonModule("worker_module", mod); err != nil {
			return nil, err
		}
		cmd := []string{
			filepath.Join(venvBin, "dramatiq"),
			mod,
			"--processes", strconv.Itoa(concurrency),
		}
		if len(queues) > 0 {
			cmd = append(cmd, "--queues")
			cmd = append(cmd, queues...)
		}
		return cmd, nil

	case "rq":
		cmd := []string{filepath.Join(venvBin, "rq"), "worker"}
		if len(queues) == 0 {
			queues = []string{"default"}
		}
		cmd = append(cmd, queues...)
		return cmd, nil

	default:
		return nil, fmt.Errorf("%w: unsupported worker_type %q", runtimes.ErrInvalidInput, workerType)
	}
}

func validateNoSystemPythonCommand(field string, argv []string) error {
	if len(argv) == 0 {
		return nil
	}
	target, targetArgs := extractExecutableAndArgs(argv)
	if isSystemPythonOrPip(target) {
		return fmt.Errorf("%w: %s must never invoke system Python/pip (%q); use the app virtualenv under <releaseDir>/.venv", runtimes.ErrInvalidInput, field, target)
	}

	cleaned := filepath.Clean(target)
	base := strings.ToLower(filepath.Base(cleaned))

	// Any pip binary must reside inside an isolated app virtualenv (/.venv/bin/).
	if isPipBinaryName(base) && !isVenvBinPath(cleaned) {
		return fmt.Errorf("%w: %s must not invoke pip outside app virtualenv (%q); use <releaseDir>/.venv/bin/pip", runtimes.ErrInvalidInput, field, target)
	}

	// Any Python interpreter outside an app virtualenv (e.g. /opt/runtimes/python/<ver>/bin/python3)
	// must never run pip, pip.*, ensurepip, ensurepip.*, or easy_install modules.
	if isPythonBinaryName(base) && !isVenvBinPath(cleaned) {
		if !strings.HasPrefix(cleaned, runtimesPythonRoot+"/") {
			return fmt.Errorf("%w: %s must use app virtualenv or isolated /opt/runtimes/python interpreter, got %q", runtimes.ErrInvalidInput, field, target)
		}
		if mod, ok := extractPythonModuleFlag(targetArgs); ok && isForbiddenPipModule(mod) {
			return fmt.Errorf("%w: %s must not run '-m %s' on shared runtime %q; use <releaseDir>/.venv/bin/python", runtimes.ErrInvalidInput, field, mod, target)
		}
	}

	isPkgMgr := isPythonPkgManagerBinary(base)
	for i := 0; i < len(targetArgs); i++ {
		arg := targetArgs[i]
		if arg == "--break-system-packages" || strings.HasPrefix(arg, "--break-system-packages=") ||
			arg == "--system" || strings.HasPrefix(arg, "--system=") ||
			arg == "--user" || strings.HasPrefix(arg, "--user=") {
			return fmt.Errorf("%w: %s must not use system/user site-packages flag %q", runtimes.ErrInvalidInput, field, arg)
		}

		// Reject --python=<val> / --python <val> (and -p=<val> / -p <val> on package managers)
		// targeting system Python, shared /opt/runtimes/python, or relative/traversal paths.
		if val, ok := extractFlagValue(targetArgs, &i, "--python"); ok {
			if err := validateVenvPythonTarget(field, "--python", val); err != nil {
				return err
			}
			continue
		}
		if isPkgMgr {
			if val, ok := extractFlagValue(targetArgs, &i, "-p"); ok {
				if err := validateVenvPythonTarget(field, "-p", val); err != nil {
					return err
				}
				continue
			}
			if val, ok := extractFlagValue(targetArgs, &i, "--target"); ok {
				if !isVenvPath(val) {
					return fmt.Errorf("%w: %s --target %q must stay within app virtualenv", runtimes.ErrInvalidInput, field, val)
				}
				continue
			}
			if val, ok := extractFlagValue(targetArgs, &i, "--prefix"); ok {
				if !isVenvPath(val) {
					return fmt.Errorf("%w: %s --prefix %q must stay within app virtualenv", runtimes.ErrInvalidInput, field, val)
				}
				continue
			}
		}
	}

	// Reject `poetry env use <non-venv>` and `pdm use [-f] <non-venv>` targeting system/shared Python.
	if base == "poetry" && len(targetArgs) >= 3 && targetArgs[0] == "env" && targetArgs[1] == "use" {
		if err := validateVenvPythonTarget(field, "poetry env use", targetArgs[2]); err != nil {
			return err
		}
	}
	if base == "pdm" && len(targetArgs) >= 2 && targetArgs[0] == "use" {
		for _, arg := range targetArgs[1:] {
			if strings.HasPrefix(arg, "-") {
				continue
			}
			if err := validateVenvPythonTarget(field, "pdm use", arg); err != nil {
				return err
			}
			break
		}
	}

	return nil
}

func extractFlagValue(args []string, idx *int, flag string) (string, bool) {
	arg := args[*idx]
	if arg == flag {
		if *idx+1 < len(args) {
			*idx++
			return args[*idx], true
		}
		return "", true
	}
	if strings.HasPrefix(arg, flag+"=") {
		return strings.TrimPrefix(arg, flag+"="), true
	}
	return "", false
}

func validateVenvPythonTarget(field, flagName, val string) error {
	if strings.TrimSpace(val) == "" {
		return fmt.Errorf("%w: %s %s target must not be empty", runtimes.ErrInvalidInput, field, flagName)
	}
	if strings.Contains(val, "..") || !filepath.IsAbs(val) || !isVenvPath(val) {
		return fmt.Errorf("%w: %s %s target %q must point inside app virtualenv (<releaseDir>/.venv)", runtimes.ErrInvalidInput, field, flagName, val)
	}
	return nil
}

func isVenvPath(p string) bool {
	if !filepath.IsAbs(p) || strings.Contains(p, "..") {
		return false
	}
	cleaned := filepath.Clean(p)
	return strings.HasSuffix(cleaned, "/.venv") || strings.Contains(cleaned, "/.venv/")
}

func isVenvBinPath(cleaned string) bool {
	return filepath.IsAbs(cleaned) && strings.Contains(cleaned, "/.venv/bin/")
}

func isPipBinaryName(base string) bool {
	return strings.HasPrefix(base, "pip") && sysPythonNameRe.MatchString(base)
}

func isPythonBinaryName(base string) bool {
	return strings.HasPrefix(base, "python") && sysPythonNameRe.MatchString(base)
}

func isPythonPkgManagerBinary(base string) bool {
	switch base {
	case "uv", "poetry", "pdm", "pipenv", "pipx", "virtualenv":
		return true
	default:
		return isPipBinaryName(base)
	}
}

func extractPythonModuleFlag(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return "", false
		}
		if arg == "-m" {
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", false
		}
		if strings.HasPrefix(arg, "-m") && len(arg) > 2 {
			return arg[2:], true
		}
		// Combined short flags like `-Im` + `pip` or `-Imp` (`-Impip`).
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) > 2 {
			if idx := strings.IndexByte(arg[1:], 'm'); idx >= 0 {
				rest := arg[1+idx+1:]
				if rest != "" {
					return rest, true
				}
				if i+1 < len(args) {
					return args[i+1], true
				}
				return "", false
			}
		}
		// First non-flag argument is the script path; stop scanning Python interpreter flags.
		if !strings.HasPrefix(arg, "-") {
			return "", false
		}
	}
	return "", false
}

func isForbiddenPipModule(mod string) bool {
	m := strings.ToLower(strings.TrimSpace(mod))
	return m == "pip" || strings.HasPrefix(m, "pip.") ||
		m == "ensurepip" || strings.HasPrefix(m, "ensurepip.") ||
		m == "easy_install" || strings.HasPrefix(m, "easy_install.")
}

func isGunicornExec(execStart []string) bool {
	if len(execStart) == 0 {
		return false
	}
	target, targetArgs := extractExecutableAndArgs(execStart)
	base := strings.ToLower(filepath.Base(target))
	if base == "gunicorn" {
		return true
	}
	if isPythonBinaryName(base) {
		if mod, ok := extractPythonModuleFlag(targetArgs); ok {
			m := strings.ToLower(strings.TrimSpace(mod))
			return m == "gunicorn" || strings.HasPrefix(m, "gunicorn.")
		}
	}
	return false
}

func extractExecutableAndArgs(argv []string) (string, []string) {
	bin := argv[0]
	if !strings.EqualFold(filepath.Base(bin), "env") {
		return bin, argv[1:]
	}
	skipNext := false
	seenDoubleDash := false
	for i, arg := range argv[1:] {
		if skipNext {
			skipNext = false
			continue
		}
		if !seenDoubleDash {
			if arg == "--" {
				seenDoubleDash = true
				continue
			}
			switch {
			case arg == "-", arg == "-i", arg == "--ignore-environment":
				continue
			case arg == "-u", arg == "--unset", arg == "-C", arg == "--chdir":
				skipNext = true
				continue
			case strings.HasPrefix(arg, "--unset="), strings.HasPrefix(arg, "--chdir="):
				continue
			}
		}
		if strings.Contains(arg, "=") {
			continue
		}
		if strings.EqualFold(filepath.Base(arg), "env") {
			return extractExecutableAndArgs(argv[i+1:])
		}
		return arg, argv[i+2:]
	}
	return bin, argv[1:]
}

func isSystemPythonOrPip(bin string) bool {
	if bin == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(bin))
	if !sysPythonNameRe.MatchString(base) {
		return false
	}
	// Reject bare binaries, relative paths, and any path traversal (e.g. "../../usr/bin/pip").
	if !filepath.IsAbs(bin) || strings.Contains(bin, "..") {
		return true
	}
	cleaned := filepath.Clean(bin)
	// Explicit system bin directories are forbidden.
	if strings.HasPrefix(cleaned, "/usr/bin/") ||
		strings.HasPrefix(cleaned, "/usr/local/bin/") ||
		strings.HasPrefix(cleaned, "/bin/") ||
		strings.HasPrefix(cleaned, "/sbin/") ||
		strings.HasPrefix(cleaned, "/usr/sbin/") {
		return true
	}
	return false
}

func validatePythonModule(field, mod string) error {
	if err := common.ValidateNoInjection(field, mod); err != nil {
		return err
	}
	if !pyModuleRe.MatchString(mod) {
		return fmt.Errorf("%w: invalid Python module %s=%q", runtimes.ErrInvalidInput, field, mod)
	}
	return nil
}

func validateAppCallable(field, callable string) error {
	if err := common.ValidateNoInjection(field, callable); err != nil {
		return err
	}
	if !pyAppCallableRe.MatchString(callable) {
		return fmt.Errorf("%w: invalid WSGI/ASGI callable %s=%q", runtimes.ErrInvalidInput, field, callable)
	}
	return nil
}

func parseWorkerQueues(raw string) ([]string, error) {
	if err := common.ValidateNoInjection("worker_queues", raw); err != nil {
		return nil, err
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		q := strings.TrimSpace(p)
		if q == "" || !queueNameRe.MatchString(q) {
			return nil, fmt.Errorf("%w: invalid worker queue name %q", runtimes.ErrInvalidInput, q)
		}
		out = append(out, q)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: worker_queues must not be empty", runtimes.ErrInvalidInput)
	}
	return out, nil
}

func runCommandWithEnv(ctx context.Context, node runtimes.NodeClient, workDir string, argv []string, env map[string]string, logs runtimes.LogSink) error {
	if err := common.ValidateArgv("python_command", argv); err != nil {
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
		return fmt.Errorf("python build command %q failed: %w", argv[0], err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("python build command %q exited with status %d", argv[0], res.ExitCode)
	}
	return nil
}

func resolveHTTPUpstream(app runtimes.AppContext, upstream runtimes.UpstreamTarget) (runtimes.UpstreamTarget, error) {
	if sock := strings.TrimSpace(app.Spec.Options["unix_socket"]); sock != "" {
		if err := common.ValidateAbsolutePath("unix_socket", sock); err != nil {
			return runtimes.UpstreamTarget{}, err
		}
		return runtimes.UpstreamTarget{
			Kind:           runtimes.UpstreamUnixSocket,
			UnixSocketPath: sock,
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
		port = 8000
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

func resolveUnitLimits(spec runtimes.AppSpec) (memMax, memHigh int64, cpuQuota int32, timeoutStop int, err error) {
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
	timeoutStop, err = common.ParseOptionalInt(spec.Options, "timeout_stop_sec", 30, 5, 300)
	return memMax, memHigh, cpuQuota, timeoutStop, err
}

func resolveAppDir(app runtimes.AppContext) string {
	if strings.TrimSpace(app.AppDir) != "" {
		return app.AppDir
	}
	return filepath.Join("/srv/apps", sanitizeUnitToken(app.Spec.ShortID, app.Spec.AppID))
}

func resolveSharedDir(app runtimes.AppContext) string {
	if strings.TrimSpace(app.SharedDir) != "" {
		return app.SharedDir
	}
	return filepath.Join(resolveAppDir(app), "shared")
}

func resolveServiceWorkDir(app runtimes.AppContext, release runtimes.ReleaseContext) string {
	workDir := filepath.Join(app.AppDir, "current")
	if strings.TrimSpace(app.AppDir) == "" {
		workDir = release.ReleaseDir
	}
	if app.Spec.WorkingDir != "" && app.Spec.WorkingDir != "." {
		workDir = filepath.Join(workDir, app.Spec.WorkingDir)
	}
	return workDir
}

func serviceUnitName(spec runtimes.AppSpec) string {
	token := sanitizeUnitToken(spec.ShortID, spec.AppID)
	if spec.IsWorker {
		if wt := resolveWorkerType(spec); wt != "" {
			return "app-" + token + "-" + wt + ".service"
		}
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
	cleaned := strings.TrimLeft(b.String(), "-")
	if cleaned == "" {
		return "app"
	}
	return cleaned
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
