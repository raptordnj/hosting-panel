package server

import (
	"context"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
)

// ExecRunner executes build commands strictly via argv slices (no shell concatenation)
// and streams stdout/stderr chunks to emit in order.
type ExecRunner interface {
	RunBuild(ctx context.Context, req *agentv1.RunBuildRequest, emit func(*agentv1.BuildLogChunk) error) error
}

// HostManager handles host inspection, Linux user/directory isolation, release staging,
// atomic secrets writes, and atomic symlink/cutover operations.
type HostManager interface {
	GetHostInfo(ctx context.Context, req *agentv1.GetHostInfoRequest) (*agentv1.GetHostInfoResponse, error)
	EnsureAppUser(ctx context.Context, req *agentv1.EnsureAppUserRequest) (*agentv1.EnsureAppUserResponse, error)
	StageRelease(ctx context.Context, req *agentv1.StageReleaseRequest) (*agentv1.StageReleaseResponse, error)
	WriteSecretsFile(ctx context.Context, req *agentv1.WriteSecretsFileRequest) (*agentv1.WriteSecretsFileResponse, error)
	AtomicCutover(ctx context.Context, req *agentv1.AtomicCutoverRequest) (*agentv1.AtomicCutoverResponse, error)
}

// SystemdBackend renders, applies, and manages hardened service units and process lifecycles.
type SystemdBackend interface {
	ApplyServiceUnit(ctx context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error)
	ManageProcess(ctx context.Context, req *agentv1.ManageProcessRequest) (*agentv1.ManageProcessResponse, error)
}

// CgroupReader reads cgroups v2 CPU, memory, OOM, PID, and disk usage metrics.
type CgroupReader interface {
	GetMetrics(ctx context.Context, req *agentv1.GetMetricsRequest) (*agentv1.GetMetricsResponse, error)
}

// NginxManager stages and validates per-app Nginx site configurations before promotion.
type NginxManager interface {
	StageAndValidateNginx(ctx context.Context, req *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error)
}

// DriftDetector verifies managed host files and systemd unit states against expected checksums and modes.
type DriftDetector interface {
	CheckDrift(ctx context.Context, req *agentv1.CheckDriftRequest) (*agentv1.CheckDriftResponse, error)
}

// HealthProber executes HTTP, TCP, or argv command readiness/liveness probes locally on the node.
type HealthProber interface {
	RunHealthProbe(ctx context.Context, req *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error)
}

// LogStreamer streams journald, Nginx, or build log lines to emit in order.
type LogStreamer interface {
	StreamLogs(ctx context.Context, req *agentv1.StreamLogsRequest, emit func(*agentv1.LogChunk) error) error
}

// RuntimeHostRunner executes schema-validated, allowlisted host runtime commands
// (strictly via argv slices without shell concatenation).
type RuntimeHostRunner interface {
	RunHostRuntimeCommand(ctx context.Context, req *agentv1.RunHostRuntimeCommandRequest) (*agentv1.RunHostRuntimeCommandResponse, error)
}

// Dependencies bundles the narrow host primitive interfaces consumed by AgentServer.
type Dependencies struct {
	Exec        ExecRunner
	Host        HostManager
	Systemd     SystemdBackend
	Cgroup      CgroupReader
	Nginx       NginxManager
	Drift       DriftDetector
	Probe       HealthProber
	Logs        LogStreamer
	RuntimeHost RuntimeHostRunner
}
