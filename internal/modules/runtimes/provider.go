package runtimes

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ProviderID uniquely identifies a supported hosting runtime provider.
type ProviderID string

const (
	ProviderPHP    ProviderID = "php"
	ProviderNodeJS ProviderID = "nodejs"
	ProviderPython ProviderID = "python"
	ProviderGo     ProviderID = "go"
	ProviderDotNet ProviderID = "dotnet"
	ProviderStatic ProviderID = "static"
	ProviderProxy  ProviderID = "proxy"
)

// Valid reports whether id is one of the 7 platform-defined runtime providers.
func (id ProviderID) Valid() bool {
	switch id {
	case ProviderPHP, ProviderNodeJS, ProviderPython, ProviderGo, ProviderDotNet, ProviderStatic, ProviderProxy:
		return true
	default:
		return false
	}
}

// AllProviderIDs returns a fresh slice containing all 7 canonical provider IDs.
func AllProviderIDs() []ProviderID {
	return []ProviderID{
		ProviderDotNet,
		ProviderGo,
		ProviderNodeJS,
		ProviderPHP,
		ProviderProxy,
		ProviderPython,
		ProviderStatic,
	}
}

// Typed sentinel errors returned by RuntimeProvider and Service implementations.
var (
	ErrProviderNotFound        = errors.New("runtimes: provider not found")
	ErrDuplicateProvider       = errors.New("runtimes: duplicate provider id")
	ErrInvalidProviderID       = errors.New("runtimes: invalid provider id")
	ErrInvalidInput            = errors.New("runtimes: invalid input")
	ErrUnsupportedDistro       = errors.New("runtimes: unsupported Linux distribution")
	ErrUnsupportedVersion      = errors.New("runtimes: unsupported runtime version")
	ErrVersionNotInstalled     = errors.New("runtimes: runtime version not installed")
	ErrVersionAlreadyInstalled = errors.New("runtimes: runtime version already installed")
	ErrRuntimeInUse            = errors.New("runtimes: runtime version is in use by dependent applications")
	ErrForbidden               = errors.New("runtimes: forbidden")
	ErrUnauthorized            = errors.New("runtimes: unauthorized")
	ErrNotFound                = errors.New("runtimes: not found")
	ErrInvalidLifecycleAction  = errors.New("runtimes: invalid lifecycle action")
)

// RuntimeInUseError is a structured error wrapping ErrRuntimeInUse and listing
// every active or paused application ID blocking an uninstall operation.
type RuntimeInUseError struct {
	NodeID         string
	ProviderID     ProviderID
	Version        string
	BlockingAppIDs []string
}

func (e *RuntimeInUseError) Error() string {
	ids := append([]string(nil), e.BlockingAppIDs...)
	sort.Strings(ids)
	return fmt.Sprintf(
		"%s: node=%s provider=%s version=%s blocked by apps=[%s]",
		ErrRuntimeInUse.Error(),
		e.NodeID,
		e.ProviderID,
		e.Version,
		strings.Join(ids, ", "),
	)
}

func (e *RuntimeInUseError) Unwrap() error {
	return ErrRuntimeInUse
}

// SupportLevel classifies a provider's support tier on a Linux distribution.
type SupportLevel string

const (
	SupportTier1       SupportLevel = "tier1"
	SupportTier2       SupportLevel = "tier2"
	SupportUnsupported SupportLevel = "unsupported"
)

// Valid reports whether s is a known support level.
func (s SupportLevel) Valid() bool {
	switch s {
	case SupportTier1, SupportTier2, SupportUnsupported:
		return true
	default:
		return false
	}
}

// DistroCompatibilityMatrix is a value-immutable entry describing provider
// compatibility on a specific Linux distribution and CPU architecture.
type DistroCompatibilityMatrix struct {
	ProviderID    ProviderID   `json:"provider_id"`
	DistroID      string       `json:"distro_id"`
	DistroVersion string       `json:"distro_version"`
	Arch          string       `json:"arch"`
	Support       SupportLevel `json:"support"`
	MinVersion    string       `json:"min_version,omitempty"`
	MaxVersion    string       `json:"max_version,omitempty"`
	Notes         string       `json:"notes,omitempty"`
}

// VersionChannel categorizes discoverable runtime release channels.
type VersionChannel string

const (
	ChannelLTS     VersionChannel = "lts"
	ChannelStable  VersionChannel = "stable"
	ChannelCurrent VersionChannel = "current"
	ChannelAll     VersionChannel = "all"
)

// InstalledVersion is a value-immutable record of a runtime version installed on a node.
type InstalledVersion struct {
	ProviderID  ProviderID `json:"provider_id"`
	Version     string     `json:"version"`
	BinaryPath  string     `json:"binary_path"`
	InstallDir  string     `json:"install_dir,omitempty"`
	IsDefault   bool       `json:"is_default,omitempty"`
	InstalledAt time.Time  `json:"installed_at,omitempty"`
}

// AvailableVersion describes an installable upstream runtime release.
type AvailableVersion struct {
	ProviderID  ProviderID     `json:"provider_id"`
	Version     string         `json:"version"`
	Channel     VersionChannel `json:"channel"`
	LTS         bool           `json:"lts,omitempty"`
	EOL         string         `json:"eol,omitempty"`
	DownloadURL string         `json:"download_url,omitempty"`
	SHA256      string         `json:"sha256,omitempty"`
	GPGKeyID    string         `json:"gpg_key_id,omitempty"`
}

// InstallOptions controls how a runtime version is installed on a node.
type InstallOptions struct {
	Channel         VersionChannel `json:"channel,omitempty"`
	SetDefault      bool           `json:"set_default,omitempty"`
	VerifySignature bool           `json:"verify_signature,omitempty"`
	Extensions      []string       `json:"extensions,omitempty"`
	IncludeSDK      bool           `json:"include_sdk,omitempty"`
}

// InstallResult describes the outcome of installing a runtime version.
type InstallResult struct {
	ProviderID  ProviderID `json:"provider_id"`
	Version     string     `json:"version"`
	BinaryPath  string     `json:"binary_path"`
	InstallDir  string     `json:"install_dir,omitempty"`
	Checksum    string     `json:"checksum,omitempty"`
	InstalledAt time.Time  `json:"installed_at"`
}

// UninstallOptions controls runtime uninstallation behavior.
// Force defaults to false; only explicit Force=true bypasses dependent-app reference counting.
type UninstallOptions struct {
	Force      bool `json:"force,omitempty"`
	PurgeCache bool `json:"purge_cache,omitempty"`
}

// UpgradeOptions controls runtime version upgrades on a node.
type UpgradeOptions struct {
	KeepPrevious    bool           `json:"keep_previous,omitempty"`
	SetDefault      bool           `json:"set_default,omitempty"`
	VerifySignature bool           `json:"verify_signature,omitempty"`
	Channel         VersionChannel `json:"channel,omitempty"`
}

// UpgradeResult describes the outcome of upgrading a runtime version.
type UpgradeResult struct {
	ProviderID  ProviderID `json:"provider_id"`
	FromVersion string     `json:"from_version"`
	ToVersion   string     `json:"to_version"`
	BinaryPath  string     `json:"binary_path"`
	UpgradedAt  time.Time  `json:"upgraded_at"`
}

// OSReleaseInfo identifies the target host's Linux distribution and security posture.
type OSReleaseInfo struct {
	ID         string `json:"id"`
	VersionID  string `json:"version_id"`
	PrettyName string `json:"pretty_name"`
	Arch       string `json:"arch"`
	SELinux    string `json:"selinux,omitempty"`
	CgroupVer  int    `json:"cgroup_version,omitempty"`
}

// CompatibilityReport summarizes whether a provider supports a given OS.
type CompatibilityReport struct {
	ProviderID  ProviderID    `json:"provider_id"`
	OS          OSReleaseInfo `json:"os"`
	Supported   bool          `json:"supported"`
	Support     SupportLevel  `json:"support"`
	Warnings    []string      `json:"warnings,omitempty"`
	Blockers    []string      `json:"blockers,omitempty"`
	Recommended string        `json:"recommended_version,omitempty"`
}

// CommandRequest specifies an argv-only command executed via NodeClient.
type CommandRequest struct {
	Command        []string
	WorkingDir     string
	Env            map[string]string
	TimeoutSeconds int
}

// CommandResult captures the output of a NodeClient command invocation.
type CommandResult struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

// NodeClient is the narrow host-execution interface passed to RuntimeProvider methods.
type NodeClient interface {
	NodeID() string
	OSInfo(ctx context.Context) (OSReleaseInfo, error)
	RunCommand(ctx context.Context, req CommandRequest) (CommandResult, error)
	FileExists(ctx context.Context, path string) (bool, error)
}

// LogSink receives streamed build output chunks from BuildApplication.
type LogSink interface {
	WriteLog(stream string, data []byte) error
}

// AppSpec holds the immutable desired application runtime configuration.
type AppSpec struct {
	AppID          string            `json:"app_id"`
	ShortID        string            `json:"short_id"`
	Name           string            `json:"name"`
	ProviderID     ProviderID        `json:"provider_id"`
	RuntimeVersion string            `json:"runtime_version"`
	Framework      string            `json:"framework,omitempty"`
	Domains        []string          `json:"domains,omitempty"`
	Port           int               `json:"port,omitempty"`
	WorkingDir     string            `json:"working_dir,omitempty"`
	InstallCommand []string          `json:"install_command,omitempty"`
	BuildCommand   []string          `json:"build_command,omitempty"`
	StartCommand   []string          `json:"start_command,omitempty"`
	MemoryMaxMB    int64             `json:"memory_max_mb,omitempty"`
	CPUQuotaPct    int32             `json:"cpu_quota_percent,omitempty"`
	IsWorker       bool              `json:"is_worker,omitempty"`
	Options        map[string]string `json:"options,omitempty"`
}

// HostState captures the current state of a target node for preflight validation.
type HostState struct {
	NodeID            string             `json:"node_id"`
	OS                OSReleaseInfo      `json:"os"`
	InstalledRuntimes []InstalledVersion `json:"installed_runtimes,omitempty"`
	FreeMemoryMB      int64              `json:"free_memory_mb,omitempty"`
	FreeDiskMB        int64              `json:"free_disk_mb,omitempty"`
	CPUCores          int                `json:"cpu_cores,omitempty"`
}

// ValidationIssue describes a single validation finding.
type ValidationIssue struct {
	Code     string `json:"code"`
	Field    string `json:"field,omitempty"`
	Message  string `json:"message"`
	Severity string `json:"severity"`
}

// ValidationReport summarizes preflight requirement checks for an application.
type ValidationReport struct {
	Valid    bool              `json:"valid"`
	Issues   []ValidationIssue `json:"issues,omitempty"`
	Warnings []string          `json:"warnings,omitempty"`
}

// AppContext supplies isolated host paths, identity, and spec for provisioning hooks.
type AppContext struct {
	Spec        AppSpec           `json:"spec"`
	Node        NodeClient        `json:"-"`
	AppDir      string            `json:"app_dir"`
	SharedDir   string            `json:"shared_dir"`
	LogsDir     string            `json:"logs_dir"`
	SecretsPath string            `json:"secrets_path"`
	Username    string            `json:"username"`
	GroupName   string            `json:"group_name"`
	UID         int               `json:"uid"`
	GID         int               `json:"gid"`
	EnvKeys     []string          `json:"env_keys,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// EnvConfigResult describes runtime environment variables and generated config paths.
type EnvConfigResult struct {
	Environment   map[string]string `json:"environment,omitempty"`
	RuntimeBinDir string            `json:"runtime_bin_dir,omitempty"`
	ConfigFiles   []string          `json:"config_files,omitempty"`
}

// BuildArtifact describes the immutable output of BuildApplication.
type BuildArtifact struct {
	ReleaseDir   string            `json:"release_dir"`
	ArtifactPath string            `json:"artifact_path,omitempty"`
	SHA256       string            `json:"sha256"`
	SizeBytes    int64             `json:"size_bytes"`
	EntryPoint   []string          `json:"entry_point,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
}

// ReleaseContext identifies a staged or historical release for provisioning or rollback.
type ReleaseContext struct {
	ReleaseID  string        `json:"release_id"`
	ReleaseDir string        `json:"release_dir"`
	Artifact   BuildArtifact `json:"artifact"`
	CommitSHA  string        `json:"commit_sha,omitempty"`
	CreatedAt  time.Time     `json:"created_at,omitempty"`
}

// ServiceUnitSpec specifies the hardened systemd unit rendered by the Node Agent.
type ServiceUnitSpec struct {
	UnitName              string   `json:"unit_name"`
	Description           string   `json:"description"`
	ServiceType           string   `json:"service_type"`
	WorkingDir            string   `json:"working_dir"`
	ExecStart             []string `json:"exec_start"`
	ExecReload            []string `json:"exec_reload,omitempty"`
	EnvironmentFile       string   `json:"environment_file,omitempty"`
	Username              string   `json:"username"`
	GroupName             string   `json:"group_name"`
	Port                  int      `json:"port,omitempty"`
	CPUQuotaPercent       int32    `json:"cpu_quota_percent,omitempty"`
	MemoryHighMB          int64    `json:"memory_high_mb,omitempty"`
	MemoryMaxMB           int64    `json:"memory_max_mb,omitempty"`
	TasksMax              int32    `json:"tasks_max,omitempty"`
	RestartPolicy         string   `json:"restart_policy,omitempty"`
	RestartSec            int      `json:"restart_sec,omitempty"`
	StartLimitIntervalSec int      `json:"start_limit_interval_sec,omitempty"`
	StartLimitBurst       int      `json:"start_limit_burst,omitempty"`
	TimeoutStopSec        int      `json:"timeout_stop_sec,omitempty"`
}

// UpstreamKind classifies the Nginx upstream routing mechanism.
type UpstreamKind string

const (
	UpstreamHTTP       UpstreamKind = "http"
	UpstreamFastCGI    UpstreamKind = "fastcgi"
	UpstreamStatic     UpstreamKind = "static"
	UpstreamUnixSocket UpstreamKind = "unix_socket"
	UpstreamProxyPool  UpstreamKind = "proxy_pool"
)

// UpstreamTarget defines where Nginx forwards traffic for an application.
type UpstreamTarget struct {
	Kind           UpstreamKind `json:"kind"`
	Host           string       `json:"host,omitempty"`
	Port           int          `json:"port,omitempty"`
	UnixSocketPath string       `json:"unix_socket_path,omitempty"`
	PoolAddresses  []string     `json:"pool_addresses,omitempty"`
}

// NginxSiteSpec describes the validated Nginx virtual host configuration for an app.
type NginxSiteSpec struct {
	AppID               string            `json:"app_id"`
	ServerNames         []string          `json:"server_names"`
	Upstream            UpstreamTarget    `json:"upstream"`
	TLSEnabled          bool              `json:"tls_enabled,omitempty"`
	ForceHTTPS          bool              `json:"force_https,omitempty"`
	WebSocketEnabled    bool              `json:"websocket_enabled,omitempty"`
	GRPCEnabled         bool              `json:"grpc_enabled,omitempty"`
	StaticRoot          string            `json:"static_root,omitempty"`
	SPAFallback         bool              `json:"spa_fallback,omitempty"`
	StaticLocations     map[string]string `json:"static_locations,omitempty"`
	ExtraHeaders        map[string]string `json:"extra_headers,omitempty"`
	ProxyReadTimeoutSec int               `json:"proxy_read_timeout_sec,omitempty"`
	ClientMaxBodySizeMB int               `json:"client_max_body_size_mb,omitempty"`
	RateLimitRPS        int               `json:"rate_limit_rps,omitempty"`
}

// ProbeType defines the health-check transport mechanism.
type ProbeType string

const (
	ProbeHTTP    ProbeType = "http"
	ProbeTCP     ProbeType = "tcp"
	ProbeCommand ProbeType = "command"
)

// HealthProbeConfig defines default liveness/readiness probe settings for a runtime.
type HealthProbeConfig struct {
	Type               ProbeType         `json:"type"`
	Path               string            `json:"path,omitempty"`
	Port               int               `json:"port,omitempty"`
	ExpectedStatusCode int               `json:"expected_status_code,omitempty"`
	Command            []string          `json:"command,omitempty"`
	Interval           time.Duration     `json:"interval"`
	Timeout            time.Duration     `json:"timeout"`
	StartupGrace       time.Duration     `json:"startup_grace,omitempty"`
	FailureThreshold   int               `json:"failure_threshold"`
	Headers            map[string]string `json:"headers,omitempty"`
}

// LifecycleAction enumerates managed application process actions.
type LifecycleAction string

const (
	LifecycleStart   LifecycleAction = "start"
	LifecycleStop    LifecycleAction = "stop"
	LifecycleRestart LifecycleAction = "restart"
	LifecycleReload  LifecycleAction = "reload"
	LifecycleStatus  LifecycleAction = "status"
)

// RuntimeMetrics holds point-in-time resource and runtime metrics for an app.
type RuntimeMetrics struct {
	ProviderID         ProviderID         `json:"provider_id"`
	CPUUsageMicros     uint64             `json:"cpu_usage_micros"`
	MemoryCurrentBytes uint64             `json:"memory_current_bytes"`
	MemoryMaxBytes     uint64             `json:"memory_max_bytes"`
	OOMKillCount       uint64             `json:"oom_kill_count"`
	PIDsCurrent        uint64             `json:"pids_current"`
	ActiveWorkers      int                `json:"active_workers,omitempty"`
	RestartCount       int32              `json:"restart_count"`
	Custom             map[string]float64 `json:"custom,omitempty"`
	CollectedAt        time.Time          `json:"collected_at"`
}

// RuntimeProvider is the core contract implemented by every hosting runtime plugin
// (Design Doc §7.1 verbatim).
type RuntimeProvider interface {
	ID() ProviderID
	SupportedDistros() []DistroCompatibilityMatrix

	// Lifecycle & Version Management
	DetectInstalledVersions(ctx context.Context, node NodeClient) ([]InstalledVersion, error)
	DiscoverAvailableVersions(ctx context.Context, channel VersionChannel) ([]AvailableVersion, error)
	InstallVersion(ctx context.Context, node NodeClient, version string, opts InstallOptions) (InstallResult, error)
	UninstallVersion(ctx context.Context, node NodeClient, version string, opts UninstallOptions) error
	UpgradeVersion(ctx context.Context, node NodeClient, fromVersion, toVersion string, opts UpgradeOptions) (UpgradeResult, error)
	ReportCompatibility(osInfo OSReleaseInfo) CompatibilityReport

	// Application Provisioning & Validation
	ValidateRequirements(ctx context.Context, spec AppSpec, hostState HostState) (ValidationReport, error)
	ConfigureEnvironment(ctx context.Context, app AppContext) (EnvConfigResult, error)
	BuildApplication(ctx context.Context, app AppContext, releaseDir string, logs LogSink) (BuildArtifact, error)
	ProvisionService(ctx context.Context, app AppContext, release ReleaseContext) (ServiceUnitSpec, error)
	GenerateNginxConfig(ctx context.Context, app AppContext, upstream UpstreamTarget) (NginxSiteSpec, error)

	// Operations & Observability
	GetHealthProbeDefaults(app AppContext) HealthProbeConfig
	ManageLifecycle(ctx context.Context, app AppContext, action LifecycleAction) error
	GetRuntimeMetrics(ctx context.Context, app AppContext) (RuntimeMetrics, error)
	PrepareRollback(ctx context.Context, app AppContext, targetRelease ReleaseContext) error
}
