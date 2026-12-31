package server_test

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/server"
	"github.com/hosting-panel/hosting-panel/internal/core/fleet"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type tunnelTestHostMgr struct {
	server.HostManager
	hostname string
}

func (m *tunnelTestHostMgr) GetHostInfo(_ context.Context, _ *agentv1.GetHostInfoRequest) (*agentv1.GetHostInfoResponse, error) {
	return &agentv1.GetHostInfoResponse{
		Hostname:     m.hostname,
		OsId:         "ubuntu",
		AgentVersion: "3.0.0-tunnel",
		CpuCores:     8,
	}, nil
}

type tunnelTestExecRunner struct{}

func (tunnelTestExecRunner) RunBuild(ctx context.Context, req *agentv1.RunBuildRequest, emit func(*agentv1.BuildLogChunk) error) error {
	for i, line := range []string{"step 1: deps", "step 2: compile", "step 3: package"} {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := emit(&agentv1.BuildLogChunk{
			Stream:          "stdout",
			Data:            []byte(line + " (" + req.GetReleaseId() + ")"),
			TimestampUnixMs: time.Now().UnixMilli(),
			Done:            i == 2,
		}); err != nil {
			return err
		}
	}
	return nil
}

func TestTunnelClientLoopbackEndToEndCoreAddonAndReconnect(t *testing.T) {
	// 1. Start real control-plane TunnelGateway over loopback TCP gRPC.
	gw := fleet.NewTunnelGateway(fleet.GatewayConfig{
		HeartbeatInterval: 100 * time.Millisecond,
		HeartbeatTimeout:  600 * time.Millisecond,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	cpSrv := grpc.NewServer()
	agentv1.RegisterAgentTunnelServiceServer(cpSrv, gw)
	go func() { _ = cpSrv.Serve(ln) }()
	defer func() {
		gw.Close()
		cpSrv.Stop()
		_ = ln.Close()
	}()

	// 2. Build local AgentServer + capability-gated AgentAddonServer.
	agentSrv := server.New(server.Dependencies{
		Host: &tunnelTestHostMgr{hostname: "edge-nat-01"},
		Exec: tunnelTestExecRunner{},
	})
	defer func() { _ = agentSrv.Close() }()

	allowedRoot := filepath.Join(t.TempDir(), "edge-data")
	var addonHits atomic.Int32
	gate := server.NewCapabilityPolicyGate()
	if err := gate.RegisterAddon(server.AgentAddonRegistration{
		AddonID:     "edge-metrics",
		Version:     "2.1.0",
		Description: "Edge diagnostic addon",
		Enabled:     true,
		Operations: []server.AddonOpRegistration{
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          "probe.summary",
					AllowedFSRoots:  []string{allowedRoot},
					MaxTimeout:      2 * time.Second,
					MaxPayloadBytes: 512,
				},
				UnaryHandler: func(_ context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
					addonHits.Add(1)
					return &agentv1.InvokeAddonOpResponse{
						Payload: []byte("ok:" + string(req.GetPayload())),
					}, nil
				},
			},
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          "probe.tail",
					Streaming:       true,
					MaxTimeout:      2 * time.Second,
					MaxPayloadBytes: 256,
				},
				StreamHandler: func(_ context.Context, req *agentv1.InvokeAddonOpRequest, emit func(*agentv1.StreamAddonOpChunk) error) error {
					for i := 1; i <= 3; i++ {
						if err := emit(&agentv1.StreamAddonOpChunk{
							Data: []byte("tail:" + string(req.GetPayload())),
							Done: i == 3,
						}); err != nil {
							return err
						}
					}
					return nil
				},
			},
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          "probe.panic",
					MaxTimeout:      time.Second,
					MaxPayloadBytes: 64,
				},
				UnaryHandler: func(_ context.Context, _ *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
					panic("tunneled-addon-panic")
				},
			},
		},
	}); err != nil {
		t.Fatalf("RegisterAddon: %v", err)
	}
	addonSrv := server.NewAgentAddonServer(gate)

	// 3. Launch outbound TunnelClient dialing the control-plane gateway.
	var connectCount atomic.Int32
	client, err := server.NewTunnelClient(server.TunnelClientConfig{
		TargetAddr:        ln.Addr().String(),
		NodeID:            "node-edge-01",
		AgentVersion:      "3.0.0-tunnel",
		Hostname:          "edge-nat-01",
		AllowInsecure:     true,
		InitialBackoff:    30 * time.Millisecond,
		MaxBackoff:        150 * time.Millisecond,
		HeartbeatInterval: 100 * time.Millisecond,
		OnStateChange: func(connected bool, _ error) {
			if connected {
				connectCount.Add(1)
			}
		},
	}, agentSrv, addonSrv)
	if err != nil {
		t.Fatalf("NewTunnelClient: %v", err)
	}

	tcCtx, tcCancel := context.WithCancel(context.Background())
	tcDone := make(chan error, 1)
	go func() {
		tcDone <- client.Run(tcCtx)
	}()
	defer func() {
		tcCancel()
		select {
		case err := <-tcDone:
			if err != nil {
				t.Errorf("TunnelClient.Run returned error on shutdown: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("TunnelClient.Run did not shut down cleanly")
		}
	}()

	waitConnected := func(wantConnects int32) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if gw.IsConnected("node-edge-01") && connectCount.Load() >= wantConnects {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for node-edge-01 tunnel connection #%d", wantConnects)
	}
	waitConnected(1)

	transport := fleet.NewFleetDialer(fleet.FleetDialerConfig{Gateway: gw})
	ep := fleet.NodeEndpoint{NodeID: "node-edge-01"}

	// 4. Core unary RPC over reverse tunnel -> AgentServer.GetHostInfo.
	nodeClient, closeNode, err := transport.Dial(context.Background(), ep)
	if err != nil {
		t.Fatalf("FleetDialer.Dial: %v", err)
	}
	defer func() { _ = closeNode() }()

	hi, err := nodeClient.GetHostInfo(context.Background(), &agentv1.GetHostInfoRequest{})
	if err != nil {
		t.Fatalf("tunneled GetHostInfo: %v", err)
	}
	if hi.GetHostname() != "edge-nat-01" || hi.GetCpuCores() != 8 {
		t.Fatalf("unexpected GetHostInfo: %+v", hi)
	}

	// 5. Core server-streaming RPC over reverse tunnel -> AgentServer.RunBuild.
	buildStream, err := nodeClient.RunBuild(context.Background(), &agentv1.RunBuildRequest{
		AppId:      "app_shop",
		ReleaseId:  "rel-99",
		ReleaseDir: "/srv/apps/app_shop/releases/rel-99",
		Command:    []string{"/usr/bin/make", "build"},
	})
	if err != nil {
		t.Fatalf("tunneled RunBuild: %v", err)
	}
	var buildLines []string
	for {
		ch, rerr := buildStream.Recv()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			t.Fatalf("tunneled RunBuild recv: %v", rerr)
		}
		buildLines = append(buildLines, string(ch.GetData()))
	}
	if len(buildLines) != 3 || buildLines[2] != "step 3: package (rel-99)" {
		t.Fatalf("unexpected build chunks: %v", buildLines)
	}

	// 6. AgentAddonService RPCs over reverse tunnel -> CapabilityPolicyGate + AgentAddonServer.
	addonClient, closeAddon, err := transport.DialAddon(context.Background(), ep)
	if err != nil {
		t.Fatalf("FleetDialer.DialAddon: %v", err)
	}
	defer func() { _ = closeAddon() }()

	listResp, err := addonClient.ListAgentAddons(context.Background(), &agentv1.ListAgentAddonsRequest{})
	if err != nil || len(listResp.GetAddons()) != 1 || listResp.GetAddons()[0].GetAddonId() != "edge-metrics" {
		t.Fatalf("tunneled ListAgentAddons = (%+v, %v)", listResp, err)
	}

	opResp, err := addonClient.InvokeAddonOp(context.Background(), &agentv1.InvokeAddonOpRequest{
		AddonId:     "edge-metrics",
		OpName:      "probe.summary",
		Payload:     []byte("cpu"),
		TargetPaths: []string{filepath.Join(allowedRoot, "report.json")},
	})
	if err != nil || string(opResp.GetPayload()) != "ok:cpu" {
		t.Fatalf("tunneled InvokeAddonOp = (%+v, %v)", opResp, err)
	}

	// Fail-closed traversal denial propagated accurately across reverse tunnel.
	hitsBefore := addonHits.Load()
	_, err = addonClient.InvokeAddonOp(context.Background(), &agentv1.InvokeAddonOpRequest{
		AddonId:     "edge-metrics",
		OpName:      "probe.summary",
		TargetPaths: []string{allowedRoot + "/../../etc/shadow"},
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied across tunnel, got %v", err)
	}
	if addonHits.Load() != hitsBefore {
		t.Fatal("addon handler executed despite path traversal denial")
	}

	// Streaming addon op over reverse tunnel.
	addonStream, err := addonClient.StreamAddonOp(context.Background(), &agentv1.InvokeAddonOpRequest{
		AddonId: "edge-metrics",
		OpName:  "probe.tail",
		Payload: []byte("live"),
	})
	if err != nil {
		t.Fatalf("tunneled StreamAddonOp: %v", err)
	}
	var tailCount int
	for {
		ch, rerr := addonStream.Recv()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			t.Fatalf("tunneled StreamAddonOp recv: %v", rerr)
		}
		if string(ch.GetData()) != "tail:live" {
			t.Fatalf("unexpected addon stream chunk: %+v", ch)
		}
		tailCount++
	}
	if tailCount != 3 {
		t.Fatalf("tailCount = %d, want 3", tailCount)
	}

	// Panic recovery across tunnel must not crash agent or drop tunnel.
	_, err = addonClient.InvokeAddonOp(context.Background(), &agentv1.InvokeAddonOpRequest{
		AddonId: "edge-metrics",
		OpName:  "probe.panic",
	})
	if status.Code(err) != codes.Internal {
		t.Fatalf("expected codes.Internal on tunneled panic, got %v", err)
	}

	// Mismatched CallKind (e.g., unary dispatch against bidi OpenTerminalStream)
	// must fail closed with InvalidArgument promptly without blocking on a nil channel.
	mismatchCtx, mismatchCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer mismatchCancel()
	_, _, err = gw.DispatchUnary(
		mismatchCtx,
		"node-edge-01",
		agentv1.NodeAgentService_OpenTerminalStream_FullMethodName,
		nil,
		nil,
	)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected codes.InvalidArgument for mismatched bidi CallKind, got %v", err)
	}

	// 7. Exponential backoff reconnect after gateway forcibly disconnects the node.
	if !gw.DisconnectNode("node-edge-01") {
		t.Fatal("expected DisconnectNode to return true")
	}
	waitConnected(2)

	// RPC succeeds seamlessly after reconnect.
	hiAfter, err := nodeClient.GetHostInfo(context.Background(), &agentv1.GetHostInfoRequest{})
	if err != nil || hiAfter.GetHostname() != "edge-nat-01" {
		t.Fatalf("GetHostInfo after reconnect = (%+v, %v)", hiAfter, err)
	}
}
