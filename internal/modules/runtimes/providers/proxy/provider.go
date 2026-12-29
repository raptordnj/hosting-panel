package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/common"
)

const recommendedVersion = "1.26.3"

var catalog = []runtimes.AvailableVersion{
	{
		ProviderID: runtimes.ProviderProxy,
		Version:    "1.28.0",
		Channel:    runtimes.ChannelCurrent,
		LTS:        false,
	},
	{
		ProviderID: runtimes.ProviderProxy,
		Version:    "1.26.3",
		Channel:    runtimes.ChannelLTS,
		LTS:        true,
	},
	{
		ProviderID: runtimes.ProviderProxy,
		Version:    "1.24.0",
		Channel:    runtimes.ChannelStable,
		LTS:        false,
	},
}

// Provider implements runtimes.RuntimeProvider for managed Nginx reverse proxy
// virtual hosts with upstream load-balancing pools, WebSocket/gRPC forwarding,
// custom headers, rate limiting, TLS termination, and zero background process footprint.
type Provider struct{}

var _ runtimes.RuntimeProvider = (*Provider)(nil)

// NewProvider returns a new reverse proxy RuntimeProvider.
func NewProvider() *Provider {
	return &Provider{}
}

func (p *Provider) ID() runtimes.ProviderID {
	return runtimes.ProviderProxy
}

func (p *Provider) SupportedDistros() []runtimes.DistroCompatibilityMatrix {
	return common.Tier1Distros(runtimes.ProviderProxy, "1.24.0", "")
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
			ProviderID: runtimes.ProviderProxy,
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
		ProviderID:  runtimes.ProviderProxy,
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
		ProviderID:  runtimes.ProviderProxy,
		FromVersion: fromVersion,
		ToVersion:   toVersion,
		BinaryPath:  "/usr/sbin/nginx",
		UpgradedAt:  time.Now().UTC(),
	}, nil
}

func (p *Provider) ReportCompatibility(osInfo runtimes.OSReleaseInfo) runtimes.CompatibilityReport {
	return common.ReportTier1Compatibility(runtimes.ProviderProxy, osInfo, recommendedVersion)
}

func (p *Provider) ValidateRequirements(_ context.Context, spec runtimes.AppSpec, hostState runtimes.HostState) (runtimes.ValidationReport, error) {
	var issues []runtimes.ValidationIssue

	if spec.ProviderID != runtimes.ProviderProxy {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "PROVIDER_MISMATCH",
			Field:    "provider_id",
			Message:  fmt.Sprintf("expected provider %q, got %q", runtimes.ProviderProxy, spec.ProviderID),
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

	hasPool := false
	if rawPool, ok := spec.Options["pool_addresses"]; ok && rawPool != "" {
		hasPool = true
		if _, err := common.ParsePoolAddresses(rawPool); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_POOL_ADDRESSES",
				Field:    "options.pool_addresses",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if upstreamHost := spec.Options["upstream_host"]; upstreamHost != "" {
		if err := common.ValidateHost(upstreamHost); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_UPSTREAM_HOST",
				Field:    "options.upstream_host",
				Message:  err.Error(),
				Severity: "error",
			})
		}
	}
	if !hasPool && spec.Port <= 0 && spec.Options["upstream_socket"] == "" {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "MISSING_UPSTREAM",
			Field:    "options.pool_addresses",
			Message:  "reverse proxy requires options.pool_addresses, options.upstream_socket, or spec.port",
			Severity: "error",
		})
	}
	if sock := spec.Options["upstream_socket"]; sock != "" {
		if err := common.ValidateAbsolutePath("upstream_socket", sock); err != nil {
			issues = append(issues, runtimes.ValidationIssue{
				Code:     "INVALID_UPSTREAM_SOCKET",
				Field:    "options.upstream_socket",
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
	if _, err := common.ParseOptionalInt(spec.Options, "client_max_body_size_mb", 20, 1, 10240); err != nil {
		issues = append(issues, runtimes.ValidationIssue{
			Code:     "INVALID_CLIENT_MAX_BODY",
			Field:    "options.client_max_body_size_mb",
			Message:  err.Error(),
			Severity: "error",
		})
	}

	return runtimes.ValidationReport{
		Valid:  len(issues) == 0,
		Issues: issues,
	}, nil
}

func (p *Provider) ConfigureEnvironment(_ context.Context, app runtimes.AppContext) (runtimes.EnvConfigResult, error) {
	if rawPool, ok := app.Spec.Options["pool_addresses"]; ok && rawPool != "" {
		if _, err := common.ParsePoolAddresses(rawPool); err != nil {
			return runtimes.EnvConfigResult{}, err
		}
	}
	if _, err := common.ParseExtraHeaders(app.Spec.Options); err != nil {
		return runtimes.EnvConfigResult{}, err
	}
	return runtimes.EnvConfigResult{
		Environment: map[string]string{
			"PROXY_MODE": "nginx",
		},
	}, nil
}

func (p *Provider) BuildApplication(_ context.Context, _ runtimes.AppContext, releaseDir string, logs runtimes.LogSink) (runtimes.BuildArtifact, error) {
	if err := common.ValidateAbsolutePath("release_dir", releaseDir); err != nil {
		return runtimes.BuildArtifact{}, err
	}
	if logs != nil {
		_ = logs.WriteLog("stdout", []byte("reverse proxy requires no application build step\n"))
	}
	sum := sha256.Sum256([]byte("proxy|" + releaseDir))
	return runtimes.BuildArtifact{
		ReleaseDir:   releaseDir,
		ArtifactPath: releaseDir,
		SHA256:       hex.EncodeToString(sum[:]),
		SizeBytes:    0,
		Metadata: map[string]string{
			"mode": "reverse_proxy",
		},
	}, nil
}

// ProvisionService returns an empty ServiceUnitSpec because managed reverse
// proxy sites run directly via Nginx with zero background process footprint.
func (p *Provider) ProvisionService(_ context.Context, _ runtimes.AppContext, _ runtimes.ReleaseContext) (runtimes.ServiceUnitSpec, error) {
	return runtimes.ServiceUnitSpec{}, nil
}

func (p *Provider) GenerateNginxConfig(_ context.Context, app runtimes.AppContext, upstream runtimes.UpstreamTarget) (runtimes.NginxSiteSpec, error) {
	if err := common.ValidateNoInjection("app_id", app.Spec.AppID); err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	if err := common.ValidateServerNames(app.Spec.Domains); err != nil {
		return runtimes.NginxSiteSpec{}, err
	}

	resolvedUpstream, err := resolveUpstream(app, upstream)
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
	readTimeoutSec, err := common.ParseOptionalInt(app.Spec.Options, "proxy_read_timeout_sec", 60, 1, 3600)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}
	clientMaxBodyMB, err := common.ParseOptionalInt(app.Spec.Options, "client_max_body_size_mb", 20, 1, 10240)
	if err != nil {
		return runtimes.NginxSiteSpec{}, err
	}

	extraHeaders, err := common.ParseExtraHeaders(app.Spec.Options)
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
		ExtraHeaders:        extraHeaders,
		ProxyReadTimeoutSec: readTimeoutSec,
		ClientMaxBodySizeMB: clientMaxBodyMB,
		RateLimitRPS:        rateLimitRPS,
	}, nil
}

func resolveUpstream(app runtimes.AppContext, upstream runtimes.UpstreamTarget) (runtimes.UpstreamTarget, error) {
	if rawPool, ok := app.Spec.Options["pool_addresses"]; ok && rawPool != "" {
		addrs, err := common.ParsePoolAddresses(rawPool)
		if err != nil {
			return runtimes.UpstreamTarget{}, err
		}
		return runtimes.UpstreamTarget{
			Kind:          runtimes.UpstreamProxyPool,
			PoolAddresses: addrs,
		}, nil
	}

	if upstream.Kind == runtimes.UpstreamProxyPool || len(upstream.PoolAddresses) > 0 {
		if len(upstream.PoolAddresses) == 0 {
			return runtimes.UpstreamTarget{}, fmt.Errorf("%w: pool_addresses must not be empty", runtimes.ErrInvalidInput)
		}
		validated := make([]string, 0, len(upstream.PoolAddresses))
		for _, addr := range upstream.PoolAddresses {
			if err := common.ValidatePoolAddress(addr); err != nil {
				return runtimes.UpstreamTarget{}, err
			}
			validated = append(validated, addr)
		}
		return runtimes.UpstreamTarget{
			Kind:          runtimes.UpstreamProxyPool,
			PoolAddresses: validated,
		}, nil
	}

	if sock := app.Spec.Options["upstream_socket"]; sock != "" {
		if err := common.ValidateAbsolutePath("upstream_socket", sock); err != nil {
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
		host = app.Spec.Options["upstream_host"]
	}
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

func (p *Provider) GetHealthProbeDefaults(app runtimes.AppContext) runtimes.HealthProbeConfig {
	port := app.Spec.Port
	if port <= 0 {
		port = 80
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
	return runtimes.HealthProbeConfig{
		Type:               runtimes.ProbeHTTP,
		Path:               "/",
		Port:               port,
		ExpectedStatusCode: 200,
		Interval:           15 * time.Second,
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
		ProviderID:    runtimes.ProviderProxy,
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
