package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/server"
	"github.com/hosting-panel/hosting-panel/internal/core/fleet"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func TestNodeAgentRegistersAgentAddonServiceFailClosed(t *testing.T) {
	cfg := testRuntimeConfig(t, true)
	allowedRoot := filepath.Join(cfg.AppsRoot, "addon-work")
	if err := os.MkdirAll(allowedRoot, 0o750); err != nil {
		t.Fatal(err)
	}

	gate := server.NewCapabilityPolicyGate()
	if err := gate.RegisterAddon(server.AgentAddonRegistration{
		AddonID:     "dns-sync",
		Version:     "1.0.0",
		Description: "DNS helper addon",
		Enabled:     true,
		Operations: []server.AddonOpRegistration{{
			Capabilities: server.AddonOpCapabilities{
				OpName:          "zone.check",
				AllowedFSRoots:  []string{allowedRoot},
				MaxTimeout:      2 * time.Second,
				MaxPayloadBytes: 256,
			},
			UnaryHandler: func(_ context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
				return &agentv1.InvokeAddonOpResponse{
					Payload: append([]byte("checked:"), req.GetPayload()...),
				}, nil
			},
		}},
	}); err != nil {
		t.Fatalf("RegisterAddon: %v", err)
	}
	cfg.AddonGate = gate

	srv, err := BuildServer(cfg)
	if err != nil {
		t.Fatalf("BuildServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	readyCh := make(chan server.BoundAddresses, 1)
	srvCfg := BuildServerConfig(cfg)
	srvCfg.OnReady = func(addrs server.BoundAddresses) { readyCh <- addrs }

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- server.ListenAndServe(ctx, srvCfg, srv) }()
	defer func() {
		cancel()
		if err := <-errCh; err != nil {
			t.Errorf("ListenAndServe shutdown error: %v", err)
		}
	}()

	bound := <-readyCh
	conn, err := grpc.NewClient("unix://"+bound.UnixSocketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer func() { _ = conn.Close() }()

	addonClient := agentv1.NewAgentAddonServiceClient(conn)

	// List registered addon.
	listResp, err := addonClient.ListAgentAddons(context.Background(), &agentv1.ListAgentAddonsRequest{})
	if err != nil || len(listResp.GetAddons()) != 1 || listResp.GetAddons()[0].GetAddonId() != "dns-sync" {
		t.Fatalf("ListAgentAddons = (%+v, %v)", listResp, err)
	}

	// Authorized op succeeds.
	resp, err := addonClient.InvokeAddonOp(context.Background(), &agentv1.InvokeAddonOpRequest{
		AddonId:     "dns-sync",
		OpName:      "zone.check",
		Payload:     []byte("example.com"),
		TargetPaths: []string{filepath.Join(allowedRoot, "example.com.zone")},
	})
	if err != nil || string(resp.GetPayload()) != "checked:example.com" {
		t.Fatalf("InvokeAddonOp = (%+v, %v)", resp, err)
	}

	// Unregistered addon fails closed with PermissionDenied.
	_, err = addonClient.InvokeAddonOp(context.Background(), &agentv1.InvokeAddonOpRequest{
		AddonId: "unregistered-addon",
		OpName:  "zone.check",
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for unregistered addon, got %v", err)
	}
}

func TestParseConfigTunnelEnvDefaultOffAndOverride(t *testing.T) {
	// Default: TunnelAddr empty (reverse tunnel disabled).
	t.Setenv("AGENT_TUNNEL_ADDR", "")
	t.Setenv("NODE_AGENT_TUNNEL_ADDR", "")
	cfg, err := parseConfig(nil)
	if err != nil {
		t.Fatalf("parseConfig default: %v", err)
	}
	if cfg.TunnelAddr != "" {
		t.Fatalf("expected default TunnelAddr empty, got %q", cfg.TunnelAddr)
	}

	// Env override via AGENT_TUNNEL_ADDR.
	t.Setenv("AGENT_TUNNEL_ADDR", "127.0.0.1:9444")
	t.Setenv("AGENT_TUNNEL_NODE_ID", "node-env-01")
	cfg, err = parseConfig(nil)
	if err != nil {
		t.Fatalf("parseConfig env: %v", err)
	}
	if cfg.TunnelAddr != "127.0.0.1:9444" || cfg.TunnelNodeID != "node-env-01" {
		t.Fatalf("unexpected tunnel config from env: addr=%q node=%q", cfg.TunnelAddr, cfg.TunnelNodeID)
	}
}

func TestRunWithOptionalOutboundReverseTunnel(t *testing.T) {
	// Start a real loopback control-plane TunnelGateway.
	gw := fleet.NewTunnelGateway(fleet.GatewayConfig{
		HeartbeatInterval: 100 * time.Millisecond,
		HeartbeatTimeout:  600 * time.Millisecond,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback gateway: %v", err)
	}
	cpSrv := grpc.NewServer()
	agentv1.RegisterAgentTunnelServiceServer(cpSrv, gw)
	go func() { _ = cpSrv.Serve(ln) }()
	defer func() {
		gw.Close()
		cpSrv.Stop()
		_ = ln.Close()
	}()

	root := t.TempDir()
	sockPath := filepath.Join(root, "run", "agent.sock")
	t.Setenv("AGENT_TUNNEL_ADDR", ln.Addr().String())
	t.Setenv("AGENT_TUNNEL_NODE_ID", "node-cmd-tunnel-1")
	t.Setenv("AGENT_TUNNEL_INSECURE", "true")

	args := []string{
		"--unix-socket=" + sockPath,
		"--apps-root=" + filepath.Join(root, "apps"),
		"--secrets-dir=" + filepath.Join(root, "secrets"),
		"--nginx-managed-dir=" + filepath.Join(root, "nginx-live"),
		"--nginx-staging-dir=" + filepath.Join(root, "nginx-stage"),
		"--systemd-dir=" + filepath.Join(root, "systemd"),
		"--lock-dir=" + filepath.Join(root, "locks"),
		"--access-state-dir=" + filepath.Join(root, "access"),
		"--backups-dir=" + filepath.Join(root, "backups"),
		"--dumps-dir=" + filepath.Join(root, "dumps"),
		"--dry-run-os=true",
	}

	ctx, cancel := context.WithCancel(context.Background())
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, args, logger)
	}()

	// Wait until reverse tunnel connects on control plane.
	deadline := time.Now().Add(5 * time.Second)
	for !gw.IsConnected("node-cmd-tunnel-1") {
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("timed out waiting for node-agent outbound reverse tunnel to register")
		}
		time.Sleep(20 * time.Millisecond)
	}

	transport := fleet.NewFleetDialer(fleet.FleetDialerConfig{Gateway: gw})
	ep := fleet.NodeEndpoint{NodeID: "node-cmd-tunnel-1"}

	// Core RPC over reverse tunnel into full node-agent binary wiring.
	nodeClient, closeNode, err := transport.Dial(context.Background(), ep)
	if err != nil {
		cancel()
		t.Fatalf("FleetDialer.Dial: %v", err)
	}
	hi, err := nodeClient.GetHostInfo(context.Background(), &agentv1.GetHostInfoRequest{})
	_ = closeNode()
	if err != nil || hi.GetAgentVersion() == "" {
		cancel()
		t.Fatalf("tunneled GetHostInfo = (%+v, %v)", hi, err)
	}

	// AgentAddonService over reverse tunnel: built-in docker-apps is registered and unregistered addons fail closed.
	addonClient, closeAddon, err := transport.DialAddon(context.Background(), ep)
	if err != nil {
		cancel()
		t.Fatalf("FleetDialer.DialAddon: %v", err)
	}
	listResp, err := addonClient.ListAgentAddons(context.Background(), &agentv1.ListAgentAddonsRequest{})
	if err != nil || len(listResp.GetAddons()) != 1 || listResp.GetAddons()[0].GetAddonId() != "docker-apps" {
		_ = closeAddon()
		cancel()
		t.Fatalf("tunneled ListAgentAddons = (%+v, %v)", listResp, err)
	}
	_, err = addonClient.InvokeAddonOp(context.Background(), &agentv1.InvokeAddonOpRequest{
		AddonId: "missing-addon",
		OpName:  "some.op",
	})
	_ = closeAddon()
	if status.Code(err) != codes.PermissionDenied {
		cancel()
		t.Fatalf("expected PermissionDenied for unregistered addon over tunnel, got %v", err)
	}

	// Cancel context: clean shutdown of both gRPC listener and reverse tunnel.
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("run() returned error on cancel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for run() graceful shutdown")
	}

	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected unix socket %s removed on shutdown, stat err=%v", sockPath, err)
	}
}
