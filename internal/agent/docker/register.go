package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/linux"
	"github.com/hosting-panel/hosting-panel/internal/agent/server"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Provider implements the hardened Docker Engine + Compose v2 (with rootless Podman fallback)
// operations executed on node-agent behind CapabilityPolicyGate.
type Provider struct {
	cfg   Config
	flock *linux.FlockManager
}

// NewProvider constructs a hardened Docker Engine Provider with safe defaults.
func NewProvider(cfg Config) *Provider {
	return &Provider{
		cfg:   cfg.withDefaults(),
		flock: linux.NewFlockManager(),
	}
}

// RegisterDockerApps registers all 11 hardened Docker operations under addon_id "docker-apps"
// into node-agent's fail-closed CapabilityPolicyGate with least-privilege capabilities.
func RegisterDockerApps(gate *server.CapabilityPolicyGate, cfg Config) error {
	if gate == nil {
		return status.Error(codes.FailedPrecondition, "capability policy gate is nil")
	}

	p := NewProvider(cfg)
	c := p.cfg

	deployRoots := []string{c.AppsRoot, c.NginxManagedDir, c.NginxStagingDir, c.LockDir}

	reg := server.AgentAddonRegistration{
		AddonID:     AddonID,
		Version:     AddonVersion,
		Description: "Hardened Docker Engine + Compose v2 (with rootless Podman fallback) provider",
		Enabled:     true,
		Operations: []server.AddonOpRegistration{
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          OpDetect,
					AllowExec:       true,
					AllowNetwork:    false,
					MaxTimeout:      30 * time.Second,
					MaxPayloadBytes: 64 << 10,
				},
				UnaryHandler: p.handleDetect,
			},
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:                   OpInstallEngine,
					AllowedFSRoots:           []string{c.LockDir},
					AllowedSystemdUnitPrefix: "docker",
					AllowExec:                true,
					AllowNetwork:             true,
					MaxTimeout:               10 * time.Minute,
					MaxPayloadBytes:          64 << 10,
				},
				UnaryHandler: p.handleInstallEngine,
			},
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          OpDeployImage,
					AllowedFSRoots:  deployRoots,
					AllowExec:       true,
					AllowNetwork:    true,
					MaxTimeout:      5 * time.Minute,
					MaxPayloadBytes: 1 << 20,
				},
				UnaryHandler: p.handleDeployImage,
			},
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          OpDeployDockerfile,
					AllowedFSRoots:  deployRoots,
					AllowExec:       true,
					AllowNetwork:    true,
					MaxTimeout:      10 * time.Minute,
					MaxPayloadBytes: 1 << 20,
				},
				UnaryHandler: p.handleDeployDockerfile,
			},
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          OpDeployCompose,
					AllowedFSRoots:  deployRoots,
					AllowExec:       true,
					AllowNetwork:    true,
					MaxTimeout:      5 * time.Minute,
					MaxPayloadBytes: 1 << 20,
				},
				UnaryHandler: p.handleDeployCompose,
			},
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          OpLifecycle,
					AllowedFSRoots:  deployRoots,
					AllowExec:       true,
					AllowNetwork:    false,
					MaxTimeout:      2 * time.Minute,
					MaxPayloadBytes: 64 << 10,
				},
				UnaryHandler: p.handleLifecycle,
			},
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          OpInspect,
					AllowExec:       true,
					AllowNetwork:    false,
					MaxTimeout:      30 * time.Second,
					MaxPayloadBytes: 64 << 10,
				},
				UnaryHandler: p.handleInspect,
			},
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          OpStats,
					AllowExec:       true,
					AllowNetwork:    false,
					MaxTimeout:      30 * time.Second,
					MaxPayloadBytes: 64 << 10,
				},
				UnaryHandler: p.handleStats,
			},
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          OpLogs,
					Streaming:       true,
					AllowedFSRoots:  []string{c.AppsRoot},
					AllowExec:       true,
					AllowNetwork:    false,
					MaxTimeout:      5 * time.Minute,
					MaxPayloadBytes: 64 << 10,
				},
				UnaryHandler:  p.handleLogsUnary,
				StreamHandler: p.handleLogsStream,
			},
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          OpExecOnce,
					AllowExec:       true,
					AllowNetwork:    false,
					MaxTimeout:      2 * time.Minute,
					MaxPayloadBytes: 256 << 10,
				},
				UnaryHandler: p.handleExecOnce,
			},
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          OpVolumes,
					AllowExec:       true,
					AllowNetwork:    false,
					MaxTimeout:      1 * time.Minute,
					MaxPayloadBytes: 64 << 10,
				},
				UnaryHandler: p.handleVolumes,
			},
		},
	}

	return gate.RegisterAddon(reg)
}

func (p *Provider) handleDetect(ctx context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
	var in DetectRequest
	if err := decodeJSONPayload(req.GetPayload(), &in, true); err != nil {
		return nil, err
	}
	out, err := p.Detect(ctx, in)
	if err != nil {
		return nil, mapDockerError(err)
	}
	return encodeJSONResponse(OpDetect, out)
}

func (p *Provider) handleInstallEngine(ctx context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
	var in InstallEngineRequest
	if err := decodeJSONPayload(req.GetPayload(), &in, true); err != nil {
		return nil, err
	}
	out, err := p.InstallEngine(ctx, in)
	if err != nil {
		return nil, mapDockerError(err)
	}
	return encodeJSONResponse(OpInstallEngine, out)
}

func (p *Provider) handleDeployImage(ctx context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
	var in DeployImageRequest
	if err := decodeJSONPayload(req.GetPayload(), &in, false); err != nil {
		return nil, err
	}
	out, err := p.DeployImage(ctx, in)
	if err != nil {
		return nil, mapDockerError(err)
	}
	return encodeJSONResponse(OpDeployImage, out)
}

func (p *Provider) handleDeployDockerfile(ctx context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
	var in DeployDockerfileRequest
	if err := decodeJSONPayload(req.GetPayload(), &in, false); err != nil {
		return nil, err
	}
	out, err := p.DeployDockerfile(ctx, in)
	if err != nil {
		return nil, mapDockerError(err)
	}
	return encodeJSONResponse(OpDeployDockerfile, out)
}

func (p *Provider) handleDeployCompose(ctx context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
	var in DeployComposeRequest
	if err := decodeJSONPayload(req.GetPayload(), &in, false); err != nil {
		return nil, err
	}
	out, err := p.DeployCompose(ctx, in)
	if err != nil {
		return nil, mapDockerError(err)
	}
	return encodeJSONResponse(OpDeployCompose, out)
}

func (p *Provider) handleLifecycle(ctx context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
	var in LifecycleRequest
	if err := decodeJSONPayload(req.GetPayload(), &in, false); err != nil {
		return nil, err
	}
	out, err := p.Lifecycle(ctx, in)
	if err != nil {
		return nil, mapDockerError(err)
	}
	return encodeJSONResponse(OpLifecycle, out)
}

func (p *Provider) handleInspect(ctx context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
	var in InspectRequest
	if err := decodeJSONPayload(req.GetPayload(), &in, false); err != nil {
		return nil, err
	}
	out, err := p.Inspect(ctx, in)
	if err != nil {
		return nil, mapDockerError(err)
	}
	return encodeJSONResponse(OpInspect, out)
}

func (p *Provider) handleStats(ctx context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
	var in StatsRequest
	if err := decodeJSONPayload(req.GetPayload(), &in, false); err != nil {
		return nil, err
	}
	out, err := p.Stats(ctx, in)
	if err != nil {
		return nil, mapDockerError(err)
	}
	return encodeJSONResponse(OpStats, out)
}

func (p *Provider) handleLogsUnary(ctx context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
	var in LogsRequest
	if err := decodeJSONPayload(req.GetPayload(), &in, false); err != nil {
		return nil, err
	}
	out, err := p.LogsUnary(ctx, in)
	if err != nil {
		return nil, mapDockerError(err)
	}
	return encodeJSONResponse(OpLogs, out)
}

func (p *Provider) handleLogsStream(ctx context.Context, req *agentv1.InvokeAddonOpRequest, emit func(*agentv1.StreamAddonOpChunk) error) error {
	var in LogsRequest
	if err := decodeJSONPayload(req.GetPayload(), &in, false); err != nil {
		return err
	}
	if err := p.LogsStream(ctx, in, emit); err != nil {
		return mapDockerError(err)
	}
	return nil
}

func (p *Provider) handleExecOnce(ctx context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
	var in ExecOnceRequest
	if err := decodeJSONPayload(req.GetPayload(), &in, false); err != nil {
		return nil, err
	}
	out, err := p.ExecOnce(ctx, in)
	if err != nil {
		return nil, mapDockerError(err)
	}
	return encodeJSONResponse(OpExecOnce, out)
}

func (p *Provider) handleVolumes(ctx context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
	var in VolumesRequest
	if err := decodeJSONPayload(req.GetPayload(), &in, false); err != nil {
		return nil, err
	}
	out, err := p.Volumes(ctx, in)
	if err != nil {
		return nil, mapDockerError(err)
	}
	return encodeJSONResponse(OpVolumes, out)
}

func decodeJSONPayload(payload []byte, dst any, allowEmpty bool) error {
	trimmed := strings.TrimSpace(string(payload))
	if trimmed == "" {
		if allowEmpty {
			return nil
		}
		return status.Error(codes.InvalidArgument, "JSON request payload is required")
	}
	if err := json.Unmarshal([]byte(trimmed), dst); err != nil {
		return status.Errorf(codes.InvalidArgument, "invalid JSON payload: %v", err)
	}
	return nil
}

func encodeJSONResponse(opName string, body any) (*agentv1.InvokeAddonOpResponse, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal %s response: %v", opName, err)
	}
	return &agentv1.InvokeAddonOpResponse{
		AddonId:     AddonID,
		OpName:      opName,
		Payload:     raw,
		ContentType: "application/json",
	}, nil
}

func mapDockerError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	switch {
	case errors.Is(err, ErrValidation):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, ErrShellForbidden), errors.Is(err, ErrOwnershipDenied):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, ErrEngineUnavailable):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, err.Error())
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, err.Error())
	default:
		return status.Error(codes.Internal, fmt.Sprintf("docker provider error: %v", err))
	}
}
