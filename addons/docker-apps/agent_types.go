package main

// Wire-format request/response contracts matching internal/agent/docker/types.go verbatim.
// Tier-2 addons MUST NOT import internal/...; payloads travel over HostBrokerService gRPC as JSON.

const (
	opDockerDetect           = "docker.detect"
	opDockerInstallEngine    = "docker.install_engine"
	opDockerDeployImage      = "docker.deploy_image"
	opDockerDeployDockerfile = "docker.deploy_dockerfile"
	opDockerDeployCompose    = "docker.deploy_compose"
	opDockerLifecycle        = "docker.lifecycle"
	opDockerInspect          = "docker.inspect"
	opDockerStats            = "docker.stats"
	opDockerLogs             = "docker.logs"
	opDockerExecOnce         = "docker.exec_once"
	opDockerVolumes          = "docker.volumes"

	containerPortMin = 1
	containerPortMax = 65535
	hostPortMin      = 10000
	hostPortMax      = 60000

	minCPUs      = 0.1
	maxCPUs      = 64.0
	minMemoryMB  = 32
	maxMemoryMB  = 65536
	minPIDsLimit = 16
	maxPIDsLimit = 4096

	defaultCPUs      = 1.0
	defaultMemoryMB  = 512
	defaultPIDsLimit = 256

	defaultLogTailLines = 200
	maxLogTailLines     = 2000
	defaultExecTimeout  = 30
	maxExecTimeoutSec   = 120
	defaultAppsRoot     = "/srv/apps"
)

// DetectRequest is the JSON input for docker.detect.
type DetectRequest struct {
	PreferredEngine string `json:"preferred_engine,omitempty"`
}

// DetectResponse is the JSON output for docker.detect.
type DetectResponse struct {
	Installed         bool   `json:"installed"`
	DaemonRunning     bool   `json:"daemon_running"`
	Engine            string `json:"engine"`
	BinaryPath        string `json:"binary_path,omitempty"`
	ServerVersion     string `json:"server_version,omitempty"`
	ComposeAvailable  bool   `json:"compose_available"`
	ComposeVersion    string `json:"compose_version,omitempty"`
	Rootless          bool   `json:"rootless"`
	CgroupVersion     string `json:"cgroup_version,omitempty"`
	ContainersRunning int    `json:"containers_running"`
	ContainersTotal   int    `json:"containers_total"`
	DryRun            bool   `json:"dry_run,omitempty"`
	Message           string `json:"message,omitempty"`
}

// InstallEngineRequest is the JSON input for docker.install_engine.
type InstallEngineRequest struct {
	PreferredEngine string `json:"preferred_engine,omitempty"`
	ForceReinstall  bool   `json:"force_reinstall,omitempty"`
	EnableService   *bool  `json:"enable_service,omitempty"`
}

// InstallEngineResponse is the JSON output for docker.install_engine.
type InstallEngineResponse struct {
	Installed        bool     `json:"installed"`
	AlreadyInstalled bool     `json:"already_installed"`
	Engine           string   `json:"engine"`
	DistroID         string   `json:"distro_id,omitempty"`
	DistroVersionID  string   `json:"distro_version_id,omitempty"`
	DistroCodename   string   `json:"distro_codename,omitempty"`
	PackageSource    string   `json:"package_source,omitempty"`
	ServerVersion    string   `json:"server_version,omitempty"`
	ComposeVersion   string   `json:"compose_version,omitempty"`
	DaemonRunning    bool     `json:"daemon_running"`
	Steps            []string `json:"steps,omitempty"`
	DryRun           bool     `json:"dry_run,omitempty"`
	Message          string   `json:"message,omitempty"`
}

// ResourceLimits defines hard container cgroup limits.
type ResourceLimits struct {
	CPUs      float64 `json:"cpus"`
	MemoryMB  int     `json:"memory_mb"`
	PIDsLimit int     `json:"pids_limit"`
}

// VolumeMount defines a container volume or scoped bind mount.
type VolumeMount struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// RegistryAuth carries ephemeral private OCI registry credentials.
type RegistryAuth struct {
	Server   string `json:"server"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// TLSConfig configures optional HTTPS termination on the managed Nginx vhost.
type TLSConfig struct {
	Enabled    bool   `json:"enabled"`
	CertPath   string `json:"cert_path,omitempty"`
	KeyPath    string `json:"key_path,omitempty"`
	ForceHTTPS bool   `json:"force_https,omitempty"`
}

// ReadinessProbe configures post-start candidate health verification.
type ReadinessProbe struct {
	Path           string `json:"path,omitempty"`
	Scheme         string `json:"scheme,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
	IntervalMs     int    `json:"interval_ms,omitempty"`
	ExpectedStatus int    `json:"expected_status,omitempty"`
	ProbeURL       string `json:"probe_url,omitempty"`
}

// DeployImageRequest is the JSON input for docker.deploy_image.
type DeployImageRequest struct {
	AppID                 string            `json:"app_id"`
	ReleaseID             string            `json:"release_id"`
	Image                 string            `json:"image"`
	ContainerPort         int               `json:"container_port"`
	HostPort              int               `json:"host_port,omitempty"`
	Domain                string            `json:"domain,omitempty"`
	TLS                   *TLSConfig        `json:"tls,omitempty"`
	Env                   map[string]string `json:"env,omitempty"`
	Volumes               []VolumeMount     `json:"volumes,omitempty"`
	Limits                ResourceLimits    `json:"limits,omitempty"`
	RegistryAuth          *RegistryAuth     `json:"registry_auth,omitempty"`
	Command               []string          `json:"command,omitempty"`
	HealthPath            string            `json:"health_path,omitempty"`
	Probe                 *ReadinessProbe   `json:"probe,omitempty"`
	PreviousContainerName string            `json:"previous_container_name,omitempty"`
	ClientMaxBodyMB       int               `json:"client_max_body_mb,omitempty"`
}

// DeployDockerfileRequest is the JSON input for docker.deploy_dockerfile.
type DeployDockerfileRequest struct {
	AppID                 string            `json:"app_id"`
	ReleaseID             string            `json:"release_id"`
	GitURL                string            `json:"git_url"`
	GitRef                string            `json:"git_ref,omitempty"`
	DockerfilePath        string            `json:"dockerfile_path,omitempty"`
	ContextDir            string            `json:"context_dir,omitempty"`
	BuildArgs             map[string]string `json:"build_args,omitempty"`
	ContainerPort         int               `json:"container_port"`
	HostPort              int               `json:"host_port,omitempty"`
	Domain                string            `json:"domain,omitempty"`
	TLS                   *TLSConfig        `json:"tls,omitempty"`
	Env                   map[string]string `json:"env,omitempty"`
	Volumes               []VolumeMount     `json:"volumes,omitempty"`
	Limits                ResourceLimits    `json:"limits,omitempty"`
	RegistryAuth          *RegistryAuth     `json:"registry_auth,omitempty"`
	Command               []string          `json:"command,omitempty"`
	HealthPath            string            `json:"health_path,omitempty"`
	Probe                 *ReadinessProbe   `json:"probe,omitempty"`
	PreviousContainerName string            `json:"previous_container_name,omitempty"`
	ClientMaxBodyMB       int               `json:"client_max_body_mb,omitempty"`
}

// DeployComposeRequest is the JSON input for docker.deploy_compose.
type DeployComposeRequest struct {
	AppID           string            `json:"app_id"`
	ReleaseID       string            `json:"release_id"`
	ComposeYAML     string            `json:"compose_yaml"`
	Env             map[string]string `json:"env,omitempty"`
	PrimaryHostPort int               `json:"primary_host_port,omitempty"`
	Domain          string            `json:"domain,omitempty"`
	TLS             *TLSConfig        `json:"tls,omitempty"`
	HealthPath      string            `json:"health_path,omitempty"`
	Probe           *ReadinessProbe   `json:"probe,omitempty"`
	ClientMaxBodyMB int               `json:"client_max_body_mb,omitempty"`
	RegistryAuth    *RegistryAuth     `json:"registry_auth,omitempty"`
}

// DeployResponse is the JSON output for deploy_image, deploy_dockerfile, and deploy_compose.
type DeployResponse struct {
	Success                  bool     `json:"success"`
	RolledBack               bool     `json:"rolled_back,omitempty"`
	RollbackReason           string   `json:"rollback_reason,omitempty"`
	AppID                    string   `json:"app_id"`
	ReleaseID                string   `json:"release_id"`
	Engine                   string   `json:"engine"`
	Image                    string   `json:"image,omitempty"`
	ContainerName            string   `json:"container_name,omitempty"`
	ContainerID              string   `json:"container_id,omitempty"`
	NetworkName              string   `json:"network_name,omitempty"`
	HostPort                 int      `json:"host_port,omitempty"`
	ContainerPort            int      `json:"container_port,omitempty"`
	Domain                   string   `json:"domain,omitempty"`
	NginxConfigPath          string   `json:"nginx_config_path,omitempty"`
	PreviousContainerRemoved bool     `json:"previous_container_removed,omitempty"`
	ComposeProject           string   `json:"compose_project,omitempty"`
	Services                 []string `json:"services,omitempty"`
	BuildDir                 string   `json:"build_dir,omitempty"`
	DryRun                   bool     `json:"dry_run,omitempty"`
	Message                  string   `json:"message,omitempty"`
}

// LifecycleRequest is the JSON input for docker.lifecycle.
type LifecycleRequest struct {
	AppID          string `json:"app_id"`
	Action         string `json:"action"` // start, stop, restart, remove
	ContainerName  string `json:"container_name,omitempty"`
	ComposeProject string `json:"compose_project,omitempty"`
	IsCompose      bool   `json:"is_compose,omitempty"`
	RemoveVolumes  bool   `json:"remove_volumes,omitempty"`
}

// LifecycleResponse is the JSON output for docker.lifecycle.
type LifecycleResponse struct {
	AppID          string `json:"app_id"`
	Action         string `json:"action"`
	Target         string `json:"target"`
	Engine         string `json:"engine"`
	State          string `json:"state"`
	NetworkRemoved bool   `json:"network_removed,omitempty"`
	NginxRemoved   bool   `json:"nginx_removed,omitempty"`
	DryRun         bool   `json:"dry_run,omitempty"`
	Message        string `json:"message,omitempty"`
}

// InspectRequest is the JSON input for docker.inspect.
type InspectRequest struct {
	AppID          string `json:"app_id"`
	ContainerName  string `json:"container_name,omitempty"`
	ComposeProject string `json:"compose_project,omitempty"`
}

// ContainerInfo describes an inspected container's runtime state.
type ContainerInfo struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Image        string            `json:"image"`
	ImageDigest  string            `json:"image_digest,omitempty"`
	State        string            `json:"state"`
	Status       string            `json:"status,omitempty"`
	Health       string            `json:"health,omitempty"`
	Running      bool              `json:"running"`
	RestartCount int               `json:"restart_count"`
	StartedAt    string            `json:"started_at,omitempty"`
	Ports        []string          `json:"ports,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
}

// InspectResponse is the JSON output for docker.inspect.
type InspectResponse struct {
	AppID      string          `json:"app_id"`
	Engine     string          `json:"engine"`
	Containers []ContainerInfo `json:"containers"`
	DryRun     bool            `json:"dry_run,omitempty"`
}

// StatsRequest is the JSON input for docker.stats.
type StatsRequest struct {
	AppID          string `json:"app_id"`
	ContainerName  string `json:"container_name,omitempty"`
	ComposeProject string `json:"compose_project,omitempty"`
}

// ContainerStats captures live resource usage metrics for a container.
type ContainerStats struct {
	ContainerID      string  `json:"container_id"`
	Name             string  `json:"name"`
	CPUPercent       float64 `json:"cpu_percent"`
	MemoryUsageBytes uint64  `json:"memory_usage_bytes"`
	MemoryLimitBytes uint64  `json:"memory_limit_bytes"`
	MemoryPercent    float64 `json:"memory_percent"`
	NetRxBytes       uint64  `json:"net_rx_bytes"`
	NetTxBytes       uint64  `json:"net_tx_bytes"`
	BlockReadBytes   uint64  `json:"block_read_bytes"`
	BlockWriteBytes  uint64  `json:"block_write_bytes"`
	PIDs             int     `json:"pids"`
}

// StatsResponse is the JSON output for docker.stats.
type StatsResponse struct {
	AppID  string           `json:"app_id"`
	Engine string           `json:"engine"`
	Stats  []ContainerStats `json:"stats"`
	DryRun bool             `json:"dry_run,omitempty"`
}

// LogsRequest is the JSON input for docker.logs.
type LogsRequest struct {
	AppID          string `json:"app_id"`
	ContainerName  string `json:"container_name,omitempty"`
	ComposeProject string `json:"compose_project,omitempty"`
	Service        string `json:"service,omitempty"`
	Tail           int    `json:"tail,omitempty"`
	Since          string `json:"since,omitempty"`
	Timestamps     bool   `json:"timestamps,omitempty"`
	Follow         bool   `json:"follow,omitempty"`
}

// LogsResponse is the JSON output for unary docker.logs.
type LogsResponse struct {
	AppID     string   `json:"app_id"`
	Target    string   `json:"target"`
	Engine    string   `json:"engine"`
	Lines     []string `json:"lines"`
	Truncated bool     `json:"truncated,omitempty"`
	DryRun    bool     `json:"dry_run,omitempty"`
}

// ExecOnceRequest is the JSON input for docker.exec_once.
type ExecOnceRequest struct {
	AppID          string            `json:"app_id"`
	ContainerName  string            `json:"container_name"`
	Command        []string          `json:"command"`
	WorkDir        string            `json:"work_dir,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	User           string            `json:"user,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
}

// ExecOnceResponse is the JSON output for docker.exec_once.
type ExecOnceResponse struct {
	AppID         string `json:"app_id"`
	ContainerName string `json:"container_name"`
	Engine        string `json:"engine"`
	ExitCode      int    `json:"exit_code"`
	Stdout        string `json:"stdout"`
	Stderr        string `json:"stderr"`
	Truncated     bool   `json:"truncated,omitempty"`
	DurationMs    int64  `json:"duration_ms"`
	DryRun        bool   `json:"dry_run,omitempty"`
}

// VolumesRequest is the JSON input for docker.volumes.
type VolumesRequest struct {
	AppID      string `json:"app_id"`
	Action     string `json:"action,omitempty"`
	VolumeName string `json:"volume_name,omitempty"`
}

// VolumeInfo describes a Docker volume scoped to an app.
type VolumeInfo struct {
	Name       string            `json:"name"`
	Driver     string            `json:"driver,omitempty"`
	Mountpoint string            `json:"mountpoint,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// VolumesResponse is the JSON output for docker.volumes.
type VolumesResponse struct {
	AppID          string       `json:"app_id"`
	Action         string       `json:"action"`
	Engine         string       `json:"engine"`
	Volumes        []VolumeInfo `json:"volumes,omitempty"`
	Removed        []string     `json:"removed,omitempty"`
	ReclaimedBytes uint64       `json:"reclaimed_bytes,omitempty"`
	DryRun         bool         `json:"dry_run,omitempty"`
}

// ComposeValidationResult reports the outcome of fail-closed Compose YAML linting.
type ComposeValidationResult struct {
	Valid      bool     `json:"valid"`
	Services   []string `json:"services,omitempty"`
	Violations []string `json:"violations,omitempty"`
	Message    string   `json:"message"`
}
