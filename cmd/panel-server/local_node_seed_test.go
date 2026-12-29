package main

import (
	"context"
	"net"
	"path/filepath"
	"testing"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/platform/config"
	"google.golang.org/grpc"
)

type localProbeAgentServer struct {
	agentv1.UnimplementedNodeAgentServiceServer
	hostname string
}

func (s *localProbeAgentServer) GetHostInfo(context.Context, *agentv1.GetHostInfoRequest) (*agentv1.GetHostInfoResponse, error) {
	return &agentv1.GetHostInfoResponse{
		Hostname:     s.hostname,
		OsId:         "ubuntu",
		OsVersionId:  "24.04",
		OsPrettyName: "Ubuntu 24.04 LTS",
		Arch:         "amd64",
		CgroupVersion: 2,
		CpuCores:     4,
		AgentVersion: "0.2.0",
	}, nil
}

func TestSeedLocalNodeIfAvailable(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	grpcSrv := grpc.NewServer()
	agentv1.RegisterNodeAgentServiceServer(grpcSrv, &localProbeAgentServer{hostname: "waleed-linux"})
	go func() { _ = grpcSrv.Serve(ln) }()
	defer grpcSrv.Stop()

	ca, err := nodes.GenerateCA(nodes.CAConfig{CommonName: "Test CA"})
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	dialer, err := nodes.NewGRPCAgentDialer(nodes.GRPCAgentDialerConfig{
		CACertPEM: []byte(ca.CertPEM()),
	})
	if err != nil {
		t.Fatalf("new dialer: %v", err)
	}

	repo := nodes.NewMemoryRepository()
	cfg := config.Config{AgentSocketPath: sockPath}
	ctx := context.Background()

	// Respect BOOTSTRAP_LOCAL_NODE=false.
	t.Setenv("BOOTSTRAP_LOCAL_NODE", "false")
	seedLocalNodeIfAvailable(ctx, cfg, repo, ca, dialer)
	listed, err := repo.ListNodes(ctx)
	if err != nil {
		t.Fatalf("list nodes: %v", err)
	}
	if len(listed) != 0 {
		t.Fatalf("expected 0 nodes when BOOTSTRAP_LOCAL_NODE=false, got %d", len(listed))
	}

	// Auto-enroll on first boot.
	t.Setenv("BOOTSTRAP_LOCAL_NODE", "")
	seedLocalNodeIfAvailable(ctx, cfg, repo, ca, dialer)
	listed, err = repo.ListNodes(ctx)
	if err != nil {
		t.Fatalf("list nodes: %v", err)
	}
	if len(listed) != 1 {
		t.Fatalf("expected 1 auto-enrolled local node, got %d", len(listed))
	}
	if listed[0].Name != "waleed-linux" || listed[0].Status != nodes.StatusOnline || listed[0].Role != nodes.RoleBoth {
		t.Errorf("unexpected local node record: %+v", listed[0])
	}
	if listed[0].Address != "unix://"+sockPath {
		t.Errorf("address = %q, want %q", listed[0].Address, "unix://"+sockPath)
	}
	if listed[0].OSInfo.OSID != "ubuntu" || listed[0].OSInfo.OSVersionID != "24.04" {
		t.Errorf("unexpected OSInfo: %+v", listed[0].OSInfo)
	}

	// Re-running is idempotent (no duplicate node).
	seedLocalNodeIfAvailable(ctx, cfg, repo, ca, dialer)
	listed, err = repo.ListNodes(ctx)
	if err != nil {
		t.Fatalf("list nodes second time: %v", err)
	}
	if len(listed) != 1 {
		t.Fatalf("expected idempotent 1 node after second call, got %d", len(listed))
	}
}
