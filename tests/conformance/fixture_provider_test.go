package conformance_test

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/tests/conformance"
)

type memoryNodeClient struct {
	id     string
	osInfo runtimes.OSReleaseInfo
}

func (n *memoryNodeClient) NodeID() string { return n.id }
func (n *memoryNodeClient) OSInfo(context.Context) (runtimes.OSReleaseInfo, error) {
	return n.osInfo, nil
}
func (n *memoryNodeClient) RunCommand(context.Context, runtimes.CommandRequest) (runtimes.CommandResult, error) {
	return runtimes.CommandResult{ExitCode: 0, Stdout: "ok"}, nil
}
func (n *memoryNodeClient) FileExists(context.Context, string) (bool, error) {
	return true, nil
}

// fixtureProvider is a minimal in-memory RuntimeProvider used to validate the
// reusable RunProviderContractSuite harness itself.
type fixtureProvider struct {
	mu        sync.Mutex
	installed map[string]runtimes.InstalledVersion
	available []runtimes.AvailableVersion
}

func newFixtureProvider() *fixtureProvider {
	return &fixtureProvider{
		installed: map[string]runtimes.InstalledVersion{
			"20.18.1": {
				ProviderID:  runtimes.ProviderNodeJS,
				Version:     "20.18.1",
				BinaryPath:  "/opt/runtimes/node/20.18.1/bin/node",
				InstallDir:  "/opt/runtimes/node/20.18.1",
				IsDefault:   true,
				InstalledAt: time.Now().UTC(),
			},
		},
		available: []runtimes.AvailableVersion{
			{ProviderID: runtimes.ProviderNodeJS, Version: "22.14.0", Channel: runtimes.ChannelLTS, LTS: true},
			{ProviderID: runtimes.ProviderNodeJS, Version: "22.12.0", Channel: runtimes.ChannelLTS, LTS: true},
			{ProviderID: runtimes.ProviderNodeJS, Version: "20.18.1", Channel: runtimes.ChannelLTS, LTS: true},
			{ProviderID: runtimes.ProviderNodeJS, Version: "18.20.5", Channel: runtimes.ChannelStable, LTS: false},
		},
	}
}

func (p *fixtureProvider) ID() runtimes.ProviderID { return runtimes.ProviderNodeJS }

func (p *fixtureProvider) SupportedDistros() []runtimes.DistroCompatibilityMatrix {
	return []runtimes.DistroCompatibilityMatrix{
		{ProviderID: runtimes.ProviderNodeJS, DistroID: "ubuntu", DistroVersion: "22.04", Arch: "amd64", Support: runtimes.SupportTier1, MinVersion: "18.20.5"},
		{ProviderID: runtimes.ProviderNodeJS, DistroID: "ubuntu", DistroVersion: "24.04", Arch: "amd64", Support: runtimes.SupportTier1, MinVersion: "18.20.5"},
		{ProviderID: runtimes.ProviderNodeJS, DistroID: "debian", DistroVersion: "12", Arch: "amd64", Support: runtimes.SupportTier1, MinVersion: "18.20.5"},
		{ProviderID: runtimes.ProviderNodeJS, DistroID: "rocky", DistroVersion: "9", Arch: "amd64", Support: runtimes.SupportTier1, MinVersion: "18.20.5"},
	}
}

func (p *fixtureProvider) DetectInstalledVersions(_ context.Context, node runtimes.NodeClient) ([]runtimes.InstalledVersion, error) {
	if node == nil {
		return nil, fmt.Errorf("%w: node client is required", runtimes.ErrInvalidInput)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]runtimes.InstalledVersion, 0, len(p.installed))
	for _, v := range p.installed {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version > out[j].Version })
	return out, nil
}

func (p *fixtureProvider) DiscoverAvailableVersions(_ context.Context, channel runtimes.VersionChannel) ([]runtimes.AvailableVersion, error) {
	var out []runtimes.AvailableVersion
	for _, v := range p.available {
		if channel == "" || channel == runtimes.ChannelAll || v.Channel == channel {
			out = append(out, v)
		}
	}
	return out, nil
}

func (p *fixtureProvider) isAvailable(version string) bool {
	for _, v := range p.available {
		if v.Version == version {
			return true
		}
	}
	return false
}

func (p *fixtureProvider) InstallVersion(_ context.Context, node runtimes.NodeClient, version string, opts runtimes.InstallOptions) (runtimes.InstallResult, error) {
	if node == nil || strings.TrimSpace(version) == "" {
		return runtimes.InstallResult{}, fmt.Errorf("%w: node and version are required", runtimes.ErrInvalidInput)
	}
	if !p.isAvailable(version) {
		return runtimes.InstallResult{}, fmt.Errorf("%w: %s", runtimes.ErrUnsupportedVersion, version)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, exists := p.installed[version]; exists {
		return runtimes.InstallResult{}, fmt.Errorf("%w: %s", runtimes.ErrVersionAlreadyInstalled, version)
	}
	now := time.Now().UTC()
	ver := runtimes.InstalledVersion{
		ProviderID:  runtimes.ProviderNodeJS,
		Version:     version,
		BinaryPath:  fmt.Sprintf("/opt/runtimes/node/%s/bin/node", version),
		InstallDir:  fmt.Sprintf("/opt/runtimes/node/%s", version),
		IsDefault:   opts.SetDefault,
		InstalledAt: now,
	}
	p.installed[version] = ver
	return runtimes.InstallResult{
		ProviderID:  ver.ProviderID,
		Version:     ver.Version,
		BinaryPath:  ver.BinaryPath,
		InstallDir:  ver.InstallDir,
		InstalledAt: now,
	}, nil
}

func (p *fixtureProvider) UninstallVersion(_ context.Context, node runtimes.NodeClient, version string, _ runtimes.UninstallOptions) error {
	if node == nil || strings.TrimSpace(version) == "" {
		return fmt.Errorf("%w: node and version are required", runtimes.ErrInvalidInput)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, exists := p.installed[version]; !exists {
		return fmt.Errorf("%w: %s", runtimes.ErrVersionNotInstalled, version)
	}
	delete(p.installed, version)
	return nil
}

func (p *fixtureProvider) UpgradeVersion(_ context.Context, node runtimes.NodeClient, fromVersion, toVersion string, opts runtimes.UpgradeOptions) (runtimes.UpgradeResult, error) {
	if node == nil || strings.TrimSpace(fromVersion) == "" || strings.TrimSpace(toVersion) == "" {
		return runtimes.UpgradeResult{}, fmt.Errorf("%w: node, fromVersion, and toVersion are required", runtimes.ErrInvalidInput)
	}
	if !p.isAvailable(toVersion) {
		return runtimes.UpgradeResult{}, fmt.Errorf("%w: %s", runtimes.ErrUnsupportedVersion, toVersion)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, exists := p.installed[fromVersion]; !exists {
		return runtimes.UpgradeResult{}, fmt.Errorf("%w: %s", runtimes.ErrVersionNotInstalled, fromVersion)
	}
	now := time.Now().UTC()
	p.installed[toVersion] = runtimes.InstalledVersion{
		ProviderID:  runtimes.ProviderNodeJS,
		Version:     toVersion,
		BinaryPath:  fmt.Sprintf("/opt/runtimes/node/%s/bin/node", toVersion),
		InstallDir:  fmt.Sprintf("/opt/runtimes/node/%s", toVersion),
		IsDefault:   opts.SetDefault,
		InstalledAt: now,
	}
	if !opts.KeepPrevious {
		delete(p.installed, fromVersion)
	}
	return runtimes.UpgradeResult{
		ProviderID:  runtimes.ProviderNodeJS,
		FromVersion: fromVersion,
		ToVersion:   toVersion,
		BinaryPath:  fmt.Sprintf("/opt/runtimes/node/%s/bin/node", toVersion),
		UpgradedAt:  now,
	}, nil
}

func (p *fixtureProvider) ReportCompatibility(osInfo runtimes.OSReleaseInfo) runtimes.CompatibilityReport {
	id := strings.ToLower(strings.TrimSpace(osInfo.ID))
	ver := strings.TrimSpace(osInfo.VersionID)
	for _, m := range p.SupportedDistros() {
		if m.DistroID == id && m.DistroVersion == ver {
			return runtimes.CompatibilityReport{
				ProviderID:  runtimes.ProviderNodeJS,
				OS:          osInfo,
				Supported:   true,
				Support:     m.Support,
				Recommended: "22.14.0",
			}
		}
	}
	return runtimes.CompatibilityReport{
		ProviderID: runtimes.ProviderNodeJS,
		OS:         osInfo,
		Supported:  false,
		Support:    runtimes.SupportUnsupported,
		Blockers:   []string{fmt.Sprintf("unsupported distribution %s %s", osInfo.ID, osInfo.VersionID)},
	}
}

func (p *fixtureProvider) ValidateRequirements(_ context.Context, spec runtimes.AppSpec, hostState runtimes.HostState) (runtimes.ValidationReport, error) {
	if spec.ProviderID != p.ID() {
		return runtimes.ValidationReport{
			Valid: false,
			Issues: []runtimes.ValidationIssue{
				{Code: "PROVIDER_MISMATCH", Field: "provider_id", Message: "provider mismatch", Severity: "error"},
			},
		}, nil
	}
	compat := p.ReportCompatibility(hostState.OS)
	if !compat.Supported {
		return runtimes.ValidationReport{
			Valid: false,
			Issues: []runtimes.ValidationIssue{
				{Code: "UNSUPPORTED_OS", Field: "host_state.os", Message: "unsupported OS", Severity: "error"},
			},
		}, nil
	}
	return runtimes.ValidationReport{Valid: true}, nil
}

func (p *fixtureProvider) ConfigureEnvironment(_ context.Context, app runtimes.AppContext) (runtimes.EnvConfigResult, error) {
	return runtimes.EnvConfigResult{
		Environment:   map[string]string{"NODE_ENV": "production"},
		RuntimeBinDir: fmt.Sprintf("/opt/runtimes/node/%s/bin", app.Spec.RuntimeVersion),
	}, nil
}

func (p *fixtureProvider) BuildApplication(_ context.Context, _ runtimes.AppContext, releaseDir string, logs runtimes.LogSink) (runtimes.BuildArtifact, error) {
	if logs != nil {
		_ = logs.WriteLog("stdout", []byte("fixture build complete\n"))
	}
	return runtimes.BuildArtifact{
		ReleaseDir: releaseDir,
		SHA256:     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		SizeBytes:  1024,
		EntryPoint: []string{"node", "server.js"},
	}, nil
}

func (p *fixtureProvider) ProvisionService(_ context.Context, app runtimes.AppContext, release runtimes.ReleaseContext) (runtimes.ServiceUnitSpec, error) {
	return runtimes.ServiceUnitSpec{
		UnitName:              fmt.Sprintf("panel-app-%s.service", app.Spec.ShortID),
		Description:           fmt.Sprintf("Fixture Node.js app %s", app.Spec.AppID),
		ServiceType:           "simple",
		WorkingDir:            release.ReleaseDir,
		ExecStart:             []string{"/opt/runtimes/node/22.14.0/bin/node", "server.js"},
		EnvironmentFile:       app.SecretsPath,
		Username:              app.Username,
		GroupName:             app.GroupName,
		Port:                  app.Spec.Port,
		RestartPolicy:         "on-failure",
		RestartSec:            3,
		StartLimitIntervalSec: 60,
		StartLimitBurst:       5,
	}, nil
}

func (p *fixtureProvider) GenerateNginxConfig(_ context.Context, app runtimes.AppContext, upstream runtimes.UpstreamTarget) (runtimes.NginxSiteSpec, error) {
	return runtimes.NginxSiteSpec{
		AppID:            app.Spec.AppID,
		ServerNames:      append([]string(nil), app.Spec.Domains...),
		Upstream:         upstream,
		WebSocketEnabled: true,
	}, nil
}

func (p *fixtureProvider) GetHealthProbeDefaults(app runtimes.AppContext) runtimes.HealthProbeConfig {
	port := app.Spec.Port
	if port == 0 {
		port = 3000
	}
	return runtimes.HealthProbeConfig{
		Type:               runtimes.ProbeHTTP,
		Path:               "/healthz",
		Port:               port,
		ExpectedStatusCode: 200,
		Interval:           10 * time.Second,
		Timeout:            3 * time.Second,
		StartupGrace:       15 * time.Second,
		FailureThreshold:   3,
	}
}

func (p *fixtureProvider) ManageLifecycle(_ context.Context, _ runtimes.AppContext, action runtimes.LifecycleAction) error {
	switch action {
	case runtimes.LifecycleStart, runtimes.LifecycleStop, runtimes.LifecycleRestart, runtimes.LifecycleReload, runtimes.LifecycleStatus:
		return nil
	default:
		return fmt.Errorf("%w: %q", runtimes.ErrInvalidLifecycleAction, action)
	}
}

func (p *fixtureProvider) GetRuntimeMetrics(_ context.Context, _ runtimes.AppContext) (runtimes.RuntimeMetrics, error) {
	return runtimes.RuntimeMetrics{
		ProviderID:  runtimes.ProviderNodeJS,
		CollectedAt: time.Now().UTC(),
	}, nil
}

func (p *fixtureProvider) PrepareRollback(_ context.Context, _ runtimes.AppContext, target runtimes.ReleaseContext) error {
	if target.ReleaseID == "" {
		return fmt.Errorf("%w: target release_id required", runtimes.ErrInvalidInput)
	}
	return nil
}

func TestFixtureProviderPassesContractConformanceSuite(t *testing.T) {
	p := newFixtureProvider()
	node := &memoryNodeClient{
		id: "node-conformance-1",
		osInfo: runtimes.OSReleaseInfo{
			ID:         "ubuntu",
			VersionID:  "24.04",
			PrettyName: "Ubuntu 24.04 LTS",
			Arch:       "amd64",
			CgroupVer:  2,
		},
	}

	conformance.RunProviderContractSuite(t, p, node)
}
