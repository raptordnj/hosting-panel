package server

import (
	"context"
	"errors"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Compile-time assertion that AgentServer implements all 13 NodeAgentService RPCs.
var _ agentv1.NodeAgentServiceServer = (*AgentServer)(nil)

// AgentServer implements agentv1.NodeAgentServiceServer with fail-closed schema
// validation ahead of every host primitive delegation.
type AgentServer struct {
	agentv1.UnimplementedNodeAgentServiceServer
	deps Dependencies
}

// New constructs an AgentServer backed by the supplied narrow host primitive interfaces.
func New(deps Dependencies) *AgentServer {
	return &AgentServer{deps: deps}
}

func mapError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	if errors.Is(err, context.Canceled) {
		return status.Error(codes.Canceled, err.Error())
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return status.Error(codes.DeadlineExceeded, err.Error())
	}
	return status.Error(codes.Internal, err.Error())
}

func (s *AgentServer) GetHostInfo(ctx context.Context, req *agentv1.GetHostInfoRequest) (*agentv1.GetHostInfoResponse, error) {
	if err := ValidateGetHostInfoRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Host == nil {
		return nil, status.Error(codes.Unimplemented, "host manager backend not configured")
	}
	resp, err := s.deps.Host.GetHostInfo(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) EnsureAppUser(ctx context.Context, req *agentv1.EnsureAppUserRequest) (*agentv1.EnsureAppUserResponse, error) {
	if err := ValidateEnsureAppUserRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Host == nil {
		return nil, status.Error(codes.Unimplemented, "host manager backend not configured")
	}
	resp, err := s.deps.Host.EnsureAppUser(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) StageRelease(ctx context.Context, req *agentv1.StageReleaseRequest) (*agentv1.StageReleaseResponse, error) {
	if err := ValidateStageReleaseRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Host == nil {
		return nil, status.Error(codes.Unimplemented, "host manager backend not configured")
	}
	resp, err := s.deps.Host.StageRelease(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) RunBuild(req *agentv1.RunBuildRequest, stream grpc.ServerStreamingServer[agentv1.BuildLogChunk]) error {
	if err := ValidateRunBuildRequest(req); err != nil {
		return err
	}
	if s.deps.Exec == nil {
		return status.Error(codes.Unimplemented, "exec runner backend not configured")
	}
	err := s.deps.Exec.RunBuild(stream.Context(), req, func(chunk *agentv1.BuildLogChunk) error {
		if chunk == nil {
			return nil
		}
		return stream.Send(chunk)
	})
	return mapError(err)
}

func (s *AgentServer) WriteSecretsFile(ctx context.Context, req *agentv1.WriteSecretsFileRequest) (*agentv1.WriteSecretsFileResponse, error) {
	if err := ValidateWriteSecretsFileRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Host == nil {
		return nil, status.Error(codes.Unimplemented, "host manager backend not configured")
	}
	resp, err := s.deps.Host.WriteSecretsFile(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ApplyServiceUnit(ctx context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error) {
	if err := ValidateApplyServiceUnitRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Systemd == nil {
		return nil, status.Error(codes.Unimplemented, "systemd backend not configured")
	}
	resp, err := s.deps.Systemd.ApplyServiceUnit(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) StageAndValidateNginx(ctx context.Context, req *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error) {
	if err := ValidateStageAndValidateNginxRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Nginx == nil {
		return nil, status.Error(codes.Unimplemented, "nginx manager backend not configured")
	}
	resp, err := s.deps.Nginx.StageAndValidateNginx(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) AtomicCutover(ctx context.Context, req *agentv1.AtomicCutoverRequest) (*agentv1.AtomicCutoverResponse, error) {
	if err := ValidateAtomicCutoverRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Host == nil {
		return nil, status.Error(codes.Unimplemented, "host manager backend not configured")
	}
	resp, err := s.deps.Host.AtomicCutover(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) ManageProcess(ctx context.Context, req *agentv1.ManageProcessRequest) (*agentv1.ManageProcessResponse, error) {
	if err := ValidateManageProcessRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Systemd == nil {
		return nil, status.Error(codes.Unimplemented, "systemd backend not configured")
	}
	resp, err := s.deps.Systemd.ManageProcess(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) RunHealthProbe(ctx context.Context, req *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error) {
	if err := ValidateRunHealthProbeRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Probe == nil {
		return nil, status.Error(codes.Unimplemented, "health prober backend not configured")
	}
	resp, err := s.deps.Probe.RunHealthProbe(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) GetMetrics(ctx context.Context, req *agentv1.GetMetricsRequest) (*agentv1.GetMetricsResponse, error) {
	if err := ValidateGetMetricsRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Cgroup == nil {
		return nil, status.Error(codes.Unimplemented, "cgroup reader backend not configured")
	}
	resp, err := s.deps.Cgroup.GetMetrics(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) StreamLogs(req *agentv1.StreamLogsRequest, stream grpc.ServerStreamingServer[agentv1.LogChunk]) error {
	if err := ValidateStreamLogsRequest(req); err != nil {
		return err
	}
	if s.deps.Logs == nil {
		return status.Error(codes.Unimplemented, "log streamer backend not configured")
	}
	err := s.deps.Logs.StreamLogs(stream.Context(), req, func(chunk *agentv1.LogChunk) error {
		if chunk == nil {
			return nil
		}
		return stream.Send(chunk)
	})
	return mapError(err)
}

func (s *AgentServer) CheckDrift(ctx context.Context, req *agentv1.CheckDriftRequest) (*agentv1.CheckDriftResponse, error) {
	if err := ValidateCheckDriftRequest(req); err != nil {
		return nil, err
	}
	if s.deps.Drift == nil {
		return nil, status.Error(codes.Unimplemented, "drift detector backend not configured")
	}
	resp, err := s.deps.Drift.CheckDrift(ctx, req)
	return resp, mapError(err)
}

func (s *AgentServer) RunHostRuntimeCommand(ctx context.Context, req *agentv1.RunHostRuntimeCommandRequest) (*agentv1.RunHostRuntimeCommandResponse, error) {
	if err := ValidateRunHostRuntimeCommandRequest(req); err != nil {
		return nil, err
	}
	if s.deps.RuntimeHost == nil {
		return nil, status.Error(codes.Unimplemented, "runtime host runner backend not configured")
	}
	resp, err := s.deps.RuntimeHost.RunHostRuntimeCommand(ctx, req)
	return resp, mapError(err)
}
