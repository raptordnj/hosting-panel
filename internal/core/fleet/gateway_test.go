package fleet_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/core/fleet"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// startLoopbackGateway boots a real gRPC loopback server registering TunnelGateway.
func startLoopbackGateway(t *testing.T, cfg fleet.GatewayConfig, srvOpts ...grpc.ServerOption) (*fleet.TunnelGateway, string, func()) {
	t.Helper()

	gw := fleet.NewTunnelGateway(cfg)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	grpcSrv := grpc.NewServer(srvOpts...)
	agentv1.RegisterAgentTunnelServiceServer(grpcSrv, gw)

	errCh := make(chan error, 1)
	go func() {
		errCh <- grpcSrv.Serve(ln)
	}()

	cleanup := func() {
		gw.Close()
		grpcSrv.Stop()
		_ = ln.Close()
		<-errCh
	}
	return gw, ln.Addr().String(), cleanup
}

type fakeTunnelAgent struct {
	nodeID      string
	agentVer    string
	hostname    string
	stream      grpc.BidiStreamingClient[agentv1.TunnelMessage, agentv1.TunnelMessage]
	conn        *grpc.ClientConn
	cancel      context.CancelFunc
	sendMu      sync.Mutex
	onDispatch  func(ctx context.Context, req *agentv1.TunnelDispatchRequest, send func(*agentv1.TunnelMessage) error)
	canceledIDs sync.Map // correlationID -> chan string
	doneCh      chan struct{}
	sendHeart   atomic.Bool
}

func connectFakeAgent(
	t *testing.T,
	addr string,
	nodeID string,
	agentVer string,
	dialOpts []grpc.DialOption,
	onDispatch func(ctx context.Context, req *agentv1.TunnelDispatchRequest, send func(*agentv1.TunnelMessage) error),
) *fakeTunnelAgent {
	t.Helper()

	if len(dialOpts) == 0 {
		dialOpts = []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())}
	}
	conn, err := grpc.NewClient(addr, dialOpts...)
	if err != nil {
		t.Fatalf("dial gateway %s: %v", addr, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	stream, err := agentv1.NewAgentTunnelServiceClient(conn).AgentConnect(ctx)
	if err != nil {
		cancel()
		_ = conn.Close()
		t.Fatalf("AgentConnect: %v", err)
	}

	if err := stream.Send(&agentv1.TunnelMessage{
		Frame: &agentv1.TunnelMessage_Register{
			Register: &agentv1.TunnelRegister{
				NodeId:            nodeID,
				AgentVersion:      agentVer,
				Hostname:          nodeID + ".local",
				SupportedServices: []string{"agent.v1.NodeAgentService", "agent.v1.AgentAddonService"},
				Metadata:          map[string]string{"env": "test"},
				ProtocolVersion:   1,
				SentAtUnixMs:      time.Now().UnixMilli(),
			},
		},
	}); err != nil {
		cancel()
		_ = conn.Close()
		t.Fatalf("send register: %v", err)
	}

	ackMsg, err := stream.Recv()
	if err != nil {
		cancel()
		_ = conn.Close()
		t.Fatalf("recv register ack: %v", err)
	}
	ack := ackMsg.GetRegisterAck()
	if ack == nil || !ack.GetAccepted() {
		cancel()
		_ = conn.Close()
		t.Fatalf("register rejected: %+v", ack)
	}

	a := &fakeTunnelAgent{
		nodeID:     nodeID,
		agentVer:   agentVer,
		hostname:   nodeID + ".local",
		stream:     stream,
		conn:       conn,
		cancel:     cancel,
		onDispatch: onDispatch,
		doneCh:     make(chan struct{}),
	}
	a.sendHeart.Store(true)

	go a.loop(ctx)
	return a
}

func (a *fakeTunnelAgent) send(msg *agentv1.TunnelMessage) error {
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	return a.stream.Send(msg)
}

func (a *fakeTunnelAgent) loop(ctx context.Context) {
	defer close(a.doneCh)
	var (
		mu      sync.Mutex
		cancels = make(map[string]context.CancelFunc)
		wg      sync.WaitGroup
	)
	defer func() {
		mu.Lock()
		for _, c := range cancels {
			c()
		}
		mu.Unlock()
		wg.Wait()
	}()

	for {
		msg, err := a.stream.Recv()
		if err != nil {
			return
		}
		switch f := msg.GetFrame().(type) {
		case *agentv1.TunnelMessage_Heartbeat:
			if a.sendHeart.Load() && f.Heartbeat != nil && !f.Heartbeat.GetIsAck() {
				_ = a.send(&agentv1.TunnelMessage{
					Frame: &agentv1.TunnelMessage_Heartbeat{
						Heartbeat: &agentv1.TunnelHeartbeat{
							Sequence:        f.Heartbeat.GetSequence(),
							TimestampUnixMs: time.Now().UnixMilli(),
							IsAck:           true,
						},
					},
				})
			}

		case *agentv1.TunnelMessage_Cancel:
			if f.Cancel != nil {
				cid := f.Cancel.GetCorrelationId()
				mu.Lock()
				if c, ok := cancels[cid]; ok {
					c()
				}
				mu.Unlock()
				if chAny, ok := a.canceledIDs.Load(cid); ok {
					select {
					case chAny.(chan string) <- f.Cancel.GetReason():
					default:
					}
				}
			}

		case *agentv1.TunnelMessage_DispatchRequest:
			req := f.DispatchRequest
			if req == nil || a.onDispatch == nil {
				continue
			}
			callCtx, callCancel := context.WithCancel(ctx)
			mu.Lock()
			cancels[req.GetCorrelationId()] = callCancel
			mu.Unlock()

			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() {
					callCancel()
					mu.Lock()
					delete(cancels, req.GetCorrelationId())
					mu.Unlock()
				}()
				a.onDispatch(callCtx, req, a.send)
			}()
		}
	}
}

func (a *fakeTunnelAgent) close() {
	a.cancel()
	_ = a.conn.Close()
	<-a.doneCh
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestTunnelGatewayConcurrentMultiplexedUnaryAndStreaming(t *testing.T) {
	gw, addr, cleanup := startLoopbackGateway(t, fleet.GatewayConfig{})
	defer cleanup()

	agent := connectFakeAgent(t, addr, "node-mux-1", "1.2.3", nil, func(
		ctx context.Context,
		req *agentv1.TunnelDispatchRequest,
		send func(*agentv1.TunnelMessage) error,
	) {
		switch req.GetFullMethod() {
		case agentv1.NodeAgentService_GetHostInfo_FullMethodName:
			respBytes, _ := proto.Marshal(&agentv1.GetHostInfoResponse{
				Hostname:     "node-mux-1.internal",
				AgentVersion: "1.2.3",
			})
			_ = send(&agentv1.TunnelMessage{
				Frame: &agentv1.TunnelMessage_DispatchResponse{
					DispatchResponse: &agentv1.TunnelDispatchResponse{
						CorrelationId: req.GetCorrelationId(),
						Payload:       respBytes,
						StatusCode:    int32(codes.OK),
						EndOfStream:   true,
					},
				},
			})

		case agentv1.AgentAddonService_InvokeAddonOp_FullMethodName:
			var in agentv1.InvokeAddonOpRequest
			_ = proto.Unmarshal(req.GetPayload(), &in)
			// Staggered delay to ensure out-of-order completion over the same stream.
			time.Sleep(time.Duration(len(in.GetPayload())%7) * 5 * time.Millisecond)
			respBytes, _ := proto.Marshal(&agentv1.InvokeAddonOpResponse{
				AddonId: in.GetAddonId(),
				OpName:  in.GetOpName(),
				Payload: append([]byte("echo:"), in.GetPayload()...),
			})
			_ = send(&agentv1.TunnelMessage{
				Frame: &agentv1.TunnelMessage_DispatchResponse{
					DispatchResponse: &agentv1.TunnelDispatchResponse{
						CorrelationId: req.GetCorrelationId(),
						Payload:       respBytes,
						StatusCode:    int32(codes.OK),
						EndOfStream:   true,
					},
				},
			})

		case agentv1.AgentAddonService_StreamAddonOp_FullMethodName:
			var in agentv1.InvokeAddonOpRequest
			_ = proto.Unmarshal(req.GetPayload(), &in)
			for i := int64(1); i <= 4; i++ {
				chunkBytes, _ := proto.Marshal(&agentv1.StreamAddonOpChunk{
					AddonId:  in.GetAddonId(),
					OpName:   in.GetOpName(),
					Sequence: i,
					Data:     []byte(fmt.Sprintf("chunk-%d-%s", i, string(in.GetPayload()))),
					Done:     i == 4,
				})
				_ = send(&agentv1.TunnelMessage{
					Frame: &agentv1.TunnelMessage_DispatchResponse{
						DispatchResponse: &agentv1.TunnelDispatchResponse{
							CorrelationId: req.GetCorrelationId(),
							Payload:       chunkBytes,
							IsStreamChunk: true,
							EndOfStream:   false,
							Sequence:      i,
						},
					},
				})
			}
			_ = send(&agentv1.TunnelMessage{
				Frame: &agentv1.TunnelMessage_DispatchResponse{
					DispatchResponse: &agentv1.TunnelDispatchResponse{
						CorrelationId: req.GetCorrelationId(),
						StatusCode:    int32(codes.OK),
						EndOfStream:   true,
					},
				},
			})
		}
	})
	defer agent.close()

	waitUntil(t, 2*time.Second, func() bool { return gw.IsConnected("node-mux-1") }, "node-mux-1 connected")

	info, ok := gw.GetConnectedNode("node-mux-1")
	if !ok {
		t.Fatal("GetConnectedNode returned false")
	}
	if info.AgentVersion != "1.2.3" || info.Hostname != "node-mux-1.local" {
		t.Fatalf("unexpected ConnectedNodeInfo: %+v", info)
	}
	nodes := gw.ListConnectedNodes()
	if len(nodes) != 1 || nodes[0].NodeID != "node-mux-1" {
		t.Fatalf("unexpected ListConnectedNodes: %+v", nodes)
	}

	cc := gw.ClientConn("node-mux-1")
	nodeClient := agentv1.NewNodeAgentServiceClient(cc)
	addonClient := agentv1.NewAgentAddonServiceClient(cc)

	const workers = 32
	var wg sync.WaitGroup
	errCh := make(chan error, workers*2)

	for i := 0; i < workers; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			payload := fmt.Sprintf("req-payload-%03d", idx)
			resp, err := addonClient.InvokeAddonOp(ctx, &agentv1.InvokeAddonOpRequest{
				AddonId: "demo-addon",
				OpName:  "echo",
				Payload: []byte(payload),
			})
			if err != nil {
				errCh <- fmt.Errorf("unary %d: %w", idx, err)
				return
			}
			want := "echo:" + payload
			if string(resp.GetPayload()) != want {
				errCh <- fmt.Errorf("unary %d payload = %q, want %q", idx, string(resp.GetPayload()), want)
			}
		}(i)

		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if idx%2 == 0 {
				hi, err := nodeClient.GetHostInfo(ctx, &agentv1.GetHostInfoRequest{})
				if err != nil {
					errCh <- fmt.Errorf("GetHostInfo %d: %w", idx, err)
					return
				}
				if hi.GetHostname() != "node-mux-1.internal" {
					errCh <- fmt.Errorf("GetHostInfo hostname = %q", hi.GetHostname())
				}
				return
			}

			tag := fmt.Sprintf("s%d", idx)
			st, err := addonClient.StreamAddonOp(ctx, &agentv1.InvokeAddonOpRequest{
				AddonId: "demo-addon",
				OpName:  "stream",
				Payload: []byte(tag),
			})
			if err != nil {
				errCh <- fmt.Errorf("StreamAddonOp %d: %w", idx, err)
				return
			}
			var got []string
			for {
				ch, rerr := st.Recv()
				if errors.Is(rerr, io.EOF) {
					break
				}
				if rerr != nil {
					errCh <- fmt.Errorf("StreamAddonOp recv %d: %w", idx, rerr)
					return
				}
				got = append(got, string(ch.GetData()))
			}
			if len(got) != 4 || got[0] != "chunk-1-"+tag || got[3] != "chunk-4-"+tag {
				errCh <- fmt.Errorf("StreamAddonOp %d chunks = %v", idx, got)
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestTunnelGatewayCallerTimeoutAndCancellationPropagation(t *testing.T) {
	gw, addr, cleanup := startLoopbackGateway(t, fleet.GatewayConfig{})
	defer cleanup()

	agentCanceled := make(chan struct{}, 2)
	agent := connectFakeAgent(t, addr, "node-cancel", "1.0.0", nil, func(
		ctx context.Context,
		req *agentv1.TunnelDispatchRequest,
		send func(*agentv1.TunnelMessage) error,
	) {
		<-ctx.Done()
		agentCanceled <- struct{}{}
	})
	defer agent.close()

	waitUntil(t, 2*time.Second, func() bool { return gw.IsConnected("node-cancel") }, "node-cancel connected")

	client := agentv1.NewNodeAgentServiceClient(gw.ClientConn("node-cancel"))

	// 1. DeadlineExceeded timeout propagation.
	timeoutCtx, timeoutCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer timeoutCancel()
	_, err := client.GetHostInfo(timeoutCtx, &agentv1.GetHostInfoRequest{})
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	select {
	case <-agentCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected TunnelCancel to cancel agent handler on caller deadline")
	}

	// 2. Explicit context cancellation propagation.
	cancelCtx, cancelFn := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancelFn()
	}()
	_, err = client.GetHostInfo(cancelCtx, &agentv1.GetHostInfoRequest{})
	if status.Code(err) != codes.Canceled {
		t.Fatalf("expected Canceled, got %v", err)
	}
	select {
	case <-agentCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected TunnelCancel to cancel agent handler on explicit cancel")
	}

	// In-flight counter returns cleanly to zero.
	waitUntil(t, time.Second, func() bool {
		info, ok := gw.GetConnectedNode("node-cancel")
		return ok && info.InFlightCalls == 0
	}, "in-flight calls drained to zero")
}

func TestTunnelGatewayAbruptDisconnectFailsInFlightCalls(t *testing.T) {
	gw, addr, cleanup := startLoopbackGateway(t, fleet.GatewayConfig{})
	defer cleanup()

	inFlightStarted := make(chan struct{}, 2)
	agent := connectFakeAgent(t, addr, "node-drop", "1.0.0", nil, func(
		ctx context.Context,
		req *agentv1.TunnelDispatchRequest,
		send func(*agentv1.TunnelMessage) error,
	) {
		inFlightStarted <- struct{}{}
		<-ctx.Done()
	})

	waitUntil(t, 2*time.Second, func() bool { return gw.IsConnected("node-drop") }, "node-drop connected")

	cc := gw.ClientConn("node-drop")
	nodeClient := agentv1.NewNodeAgentServiceClient(cc)
	addonClient := agentv1.NewAgentAddonServiceClient(cc)

	unaryErrCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := nodeClient.GetHostInfo(ctx, &agentv1.GetHostInfoRequest{})
		unaryErrCh <- err
	}()

	streamErrCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		st, err := addonClient.StreamAddonOp(ctx, &agentv1.InvokeAddonOpRequest{
			AddonId: "demo",
			OpName:  "hang",
		})
		if err != nil {
			streamErrCh <- err
			return
		}
		_, err = st.Recv()
		streamErrCh <- err
	}()

	// Wait until both requests have arrived at the agent.
	for i := 0; i < 2; i++ {
		select {
		case <-inFlightStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for in-flight calls to reach agent")
		}
	}

	// Abruptly sever the agent connection mid-flight.
	agent.close()

	for name, ch := range map[string]chan error{"unary": unaryErrCh, "stream": streamErrCh} {
		select {
		case err := <-ch:
			if status.Code(err) != codes.Unavailable {
				t.Fatalf("%s expected codes.Unavailable on abrupt disconnect, got %v", name, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s hung after abrupt agent disconnect", name)
		}
	}

	waitUntil(t, 2*time.Second, func() bool { return !gw.IsConnected("node-drop") }, "node-drop removed from connected map")
}

func TestTunnelGatewayAtomicReconnectReplacement(t *testing.T) {
	gw, addr, cleanup := startLoopbackGateway(t, fleet.GatewayConfig{})
	defer cleanup()

	agent1 := connectFakeAgent(t, addr, "node-reconn", "1.0.0-old", nil, func(
		ctx context.Context,
		req *agentv1.TunnelDispatchRequest,
		send func(*agentv1.TunnelMessage) error,
	) {
		respBytes, _ := proto.Marshal(&agentv1.GetHostInfoResponse{AgentVersion: "1.0.0-old"})
		_ = send(&agentv1.TunnelMessage{
			Frame: &agentv1.TunnelMessage_DispatchResponse{
				DispatchResponse: &agentv1.TunnelDispatchResponse{
					CorrelationId: req.GetCorrelationId(),
					Payload:       respBytes,
					EndOfStream:   true,
				},
			},
		})
	})
	defer agent1.close()

	waitUntil(t, 2*time.Second, func() bool {
		info, ok := gw.GetConnectedNode("node-reconn")
		return ok && info.AgentVersion == "1.0.0-old"
	}, "agent1 connected")

	// Connect replacement agent with same node_id.
	agent2 := connectFakeAgent(t, addr, "node-reconn", "2.0.0-new", nil, func(
		ctx context.Context,
		req *agentv1.TunnelDispatchRequest,
		send func(*agentv1.TunnelMessage) error,
	) {
		respBytes, _ := proto.Marshal(&agentv1.GetHostInfoResponse{AgentVersion: "2.0.0-new"})
		_ = send(&agentv1.TunnelMessage{
			Frame: &agentv1.TunnelMessage_DispatchResponse{
				DispatchResponse: &agentv1.TunnelDispatchResponse{
					CorrelationId: req.GetCorrelationId(),
					Payload:       respBytes,
					EndOfStream:   true,
				},
			},
		})
	})
	defer agent2.close()

	// Stale agent1 stream must terminate cleanly without hanging.
	select {
	case <-agent1.doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("stale replaced agent1 stream did not close cleanly")
	}

	// Gateway must still show node-reconn connected with the new session.
	info, ok := gw.GetConnectedNode("node-reconn")
	if !ok || info.AgentVersion != "2.0.0-new" {
		t.Fatalf("expected replaced session 2.0.0-new, got ok=%v info=%+v", ok, info)
	}

	// Calls must route to agent2.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := agentv1.NewNodeAgentServiceClient(gw.ClientConn("node-reconn")).GetHostInfo(ctx, &agentv1.GetHostInfoRequest{})
	if err != nil {
		t.Fatalf("GetHostInfo after reconnect: %v", err)
	}
	if resp.GetAgentVersion() != "2.0.0-new" {
		t.Fatalf("got version %q, want 2.0.0-new", resp.GetAgentVersion())
	}
}

func TestTunnelGatewayBackpressureAndHeartbeatTimeout(t *testing.T) {
	// 1. MaxPendingCallsPerNode backpressure.
	gw, addr, cleanup := startLoopbackGateway(t, fleet.GatewayConfig{
		MaxPendingCallsPerNode: 2,
		HeartbeatInterval:      40 * time.Millisecond,
		HeartbeatTimeout:       160 * time.Millisecond,
	})
	defer cleanup()

	release := make(chan struct{})
	started := make(chan struct{}, 2)
	agent := connectFakeAgent(t, addr, "node-bp", "1.0.0", nil, func(
		ctx context.Context,
		req *agentv1.TunnelDispatchRequest,
		send func(*agentv1.TunnelMessage) error,
	) {
		started <- struct{}{}
		select {
		case <-release:
			respBytes, _ := proto.Marshal(&agentv1.GetHostInfoResponse{Hostname: "ok"})
			_ = send(&agentv1.TunnelMessage{
				Frame: &agentv1.TunnelMessage_DispatchResponse{
					DispatchResponse: &agentv1.TunnelDispatchResponse{
						CorrelationId: req.GetCorrelationId(),
						Payload:       respBytes,
						EndOfStream:   true,
					},
				},
			})
		case <-ctx.Done():
		}
	})
	defer agent.close()

	waitUntil(t, 2*time.Second, func() bool { return gw.IsConnected("node-bp") }, "node-bp connected")

	client := agentv1.NewNodeAgentServiceClient(gw.ClientConn("node-bp"))
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_, _ = client.GetHostInfo(ctx, &agentv1.GetHostInfoRequest{})
		}()
	}
	for i := 0; i < 2; i++ {
		<-started
	}

	// Third concurrent call must fail closed with ResourceExhausted.
	ctx3, cancel3 := context.WithTimeout(context.Background(), time.Second)
	defer cancel3()
	_, err := client.GetHostInfo(ctx3, &agentv1.GetHostInfoRequest{})
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted under backpressure, got %v", err)
	}
	close(release)
	wg.Wait()

	// 2. Heartbeat timeout disconnects silent unresponsive agent.
	agent.sendHeart.Store(false)
	waitUntil(t, 2*time.Second, func() bool { return !gw.IsConnected("node-bp") }, "node-bp evicted on heartbeat timeout")
}

func TestTunnelGatewayAuthHookAndMTLSIdentity(t *testing.T) {
	// Custom pluggable authenticator rejection.
	_, addrHook, cleanupHook := startLoopbackGateway(t, fleet.GatewayConfig{
		Authenticator: func(_ context.Context, reg *agentv1.TunnelRegister) (string, error) {
			if reg.GetMetadata()["token"] != "secret-ok" {
				return "", status.Error(codes.Unauthenticated, "invalid token")
			}
			return reg.GetNodeId(), nil
		},
	})
	defer cleanupHook()

	conn, err := grpc.NewClient(addrHook, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	stream, err := agentv1.NewAgentTunnelServiceClient(conn).AgentConnect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.Send(&agentv1.TunnelMessage{
		Frame: &agentv1.TunnelMessage_Register{
			Register: &agentv1.TunnelRegister{
				NodeId:   "node-unauth",
				Metadata: map[string]string{"token": "wrong"},
			},
		},
	})
	msg, err := stream.Recv()
	if err == nil && msg.GetRegisterAck() != nil && msg.GetRegisterAck().GetAccepted() {
		t.Fatal("expected unauthenticated register to be rejected")
	}
	if err == nil {
		_, err = stream.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected codes.Unauthenticated, got %v", err)
	}

	// Real mTLS identity verification.
	caPool, srvCert, goodClientCert, badClientCert := generateTestMTLSBundle(t, "node-mtls-1", "node-other")
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	gwMTLS, addrMTLS, cleanupMTLS := startLoopbackGateway(
		t,
		fleet.GatewayConfig{RequireMTLS: true},
		grpc.Creds(credentials.NewTLS(srvTLS)),
	)
	defer cleanupMTLS()

	// Wrong CN client cert claiming node-mtls-1 must be denied.
	badTLS := &tls.Config{
		Certificates: []tls.Certificate{badClientCert},
		RootCAs:      caPool,
		ServerName:   "localhost",
		MinVersion:   tls.VersionTLS13,
	}
	badConn, err := grpc.NewClient(addrMTLS, grpc.WithTransportCredentials(credentials.NewTLS(badTLS)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = badConn.Close() }()
	badStream, err := agentv1.NewAgentTunnelServiceClient(badConn).AgentConnect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = badStream.Send(&agentv1.TunnelMessage{
		Frame: &agentv1.TunnelMessage_Register{
			Register: &agentv1.TunnelRegister{NodeId: "node-mtls-1"},
		},
	})
	_, _ = badStream.Recv()
	_, err = badStream.Recv()
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for mismatched mTLS cert CN, got %v", err)
	}

	// Matching CN client cert succeeds.
	goodTLS := &tls.Config{
		Certificates: []tls.Certificate{goodClientCert},
		RootCAs:      caPool,
		ServerName:   "localhost",
		MinVersion:   tls.VersionTLS13,
	}
	goodAgent := connectFakeAgent(
		t,
		addrMTLS,
		"node-mtls-1",
		"1.0.0",
		[]grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(goodTLS))},
		nil,
	)
	defer goodAgent.close()

	waitUntil(t, 2*time.Second, func() bool { return gwMTLS.IsConnected("node-mtls-1") }, "mTLS node connected")

	// SPIFFE URI SAN trust-domain spoofing must be rejected: a cert with URI SAN
	// spiffe://hosting-panel.internal/node/node-spiffe-a must NOT authenticate as
	// node_id = "hosting-panel.internal".
	spiffeCert := signTestCertWithURI(t, caPool, "node-spiffe-a", "spiffe://hosting-panel.internal/node/node-spiffe-a")
	gwSPIFFE, addrSPIFFE, cleanupSPIFFE := startLoopbackGateway(
		t,
		fleet.GatewayConfig{RequireMTLS: true},
		grpc.Creds(credentials.NewTLS(&tls.Config{
			Certificates: []tls.Certificate{spiffeCert.srvCert},
			ClientCAs:    spiffeCert.caPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
			MinVersion:   tls.VersionTLS13,
		})),
	)
	defer cleanupSPIFFE()

	spiffeClientTLS := &tls.Config{
		Certificates: []tls.Certificate{spiffeCert.clientCert},
		RootCAs:      spiffeCert.caPool,
		ServerName:   "localhost",
		MinVersion:   tls.VersionTLS13,
	}
	spoofConn, err := grpc.NewClient(addrSPIFFE, grpc.WithTransportCredentials(credentials.NewTLS(spiffeClientTLS)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = spoofConn.Close() }()
	spoofStream, err := agentv1.NewAgentTunnelServiceClient(spoofConn).AgentConnect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = spoofStream.Send(&agentv1.TunnelMessage{
		Frame: &agentv1.TunnelMessage_Register{
			Register: &agentv1.TunnelRegister{NodeId: "hosting-panel.internal"},
		},
	})
	_, _ = spoofStream.Recv()
	_, err = spoofStream.Recv()
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for SPIFFE URI SAN trust-domain spoofing, got %v", err)
	}

	// Same cert authenticating with its actual CN ("node-spiffe-a") succeeds.
	spiffeAgent := connectFakeAgent(
		t,
		addrSPIFFE,
		"node-spiffe-a",
		"1.0.0",
		[]grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(spiffeClientTLS))},
		nil,
	)
	defer spiffeAgent.close()
	waitUntil(t, 2*time.Second, func() bool { return gwSPIFFE.IsConnected("node-spiffe-a") }, "SPIFFE node connected with own CN")
}

func TestTunnelGatewayAbandonedStreamNoGoroutineLeakOnDisconnect(t *testing.T) {
	gw, addr, cleanup := startLoopbackGateway(t, fleet.GatewayConfig{})
	defer cleanup()

	agent := connectFakeAgent(t, addr, "node-abandon", "1.0.0", nil, func(
		_ context.Context,
		req *agentv1.TunnelDispatchRequest,
		send func(*agentv1.TunnelMessage) error,
	) {
		// Immediately send a chunk + EndOfStream without waiting for caller Recv.
		chunkBytes, _ := proto.Marshal(&agentv1.StreamAddonOpChunk{Data: []byte("done"), Done: true})
		_ = send(&agentv1.TunnelMessage{
			Frame: &agentv1.TunnelMessage_DispatchResponse{
				DispatchResponse: &agentv1.TunnelDispatchResponse{
					CorrelationId: req.GetCorrelationId(),
					Payload:       chunkBytes,
					IsStreamChunk: true,
					EndOfStream:   false,
				},
			},
		})
		_ = send(&agentv1.TunnelMessage{
			Frame: &agentv1.TunnelMessage_DispatchResponse{
				DispatchResponse: &agentv1.TunnelDispatchResponse{
					CorrelationId: req.GetCorrelationId(),
					StatusCode:    int32(codes.OK),
					EndOfStream:   true,
				},
			},
		})
	})

	waitUntil(t, 2*time.Second, func() bool { return gw.IsConnected("node-abandon") }, "node-abandon connected")

	// Measure baseline goroutines, then open 25 streams with context.Background()
	// and abandon them before draining their buffered EndOfStream frames.
	runtime.GC()
	baseline := runtime.NumGoroutine()

	addonClient := agentv1.NewAgentAddonServiceClient(gw.ClientConn("node-abandon"))
	for i := 0; i < 25; i++ {
		if _, err := addonClient.StreamAddonOp(context.Background(), &agentv1.InvokeAddonOpRequest{
			AddonId: "demo",
			OpName:  "quick.stream",
		}); err != nil {
			t.Fatalf("StreamAddonOp %d: %v", i, err)
		}
	}

	// Allow EndOfStream frames to be processed & deleted from sess.pending while callers never drain.
	waitUntil(t, 2*time.Second, func() bool {
		info, ok := gw.GetConnectedNode("node-abandon")
		return ok && info.InFlightCalls == 0
	}, "all abandoned streams completed server-side")

	// Disconnect agent: all 25 cancel-watcher goroutines must exit cleanly via <-sess.closedCh.
	agent.close()
	waitUntil(t, 2*time.Second, func() bool { return !gw.IsConnected("node-abandon") }, "node-abandon disconnected")

	waitUntil(t, 2*time.Second, func() bool {
		runtime.GC()
		return runtime.NumGoroutine() <= baseline+5
	}, "abandoned stream watcher goroutines reclaimed after session close")
}

type spiffeCertBundle struct {
	caPool     *x509.CertPool
	srvCert    tls.Certificate
	clientCert tls.Certificate
}

func signTestCertWithURI(t *testing.T, _ *x509.CertPool, cn, rawURI string) spiffeCertBundle {
	t.Helper()
	parsedURI, err := url.Parse(rawURI)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "test-spiffe-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))

	sign := func(serial int64, subjectCN string, dns []string, ips []net.IP, uris []*url.URL, eku x509.ExtKeyUsage) tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: subjectCN},
			DNSNames:     dns,
			IPAddresses:  ips,
			URIs:         uris,
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		kDER, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER}),
		)
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}

	return spiffeCertBundle{
		caPool:     pool,
		srvCert:    sign(11, "localhost", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, nil, x509.ExtKeyUsageServerAuth),
		clientCert: sign(12, cn, nil, nil, []*url.URL{parsedURI}, x509.ExtKeyUsageClientAuth),
	}
}

type directTestNodeServer struct {
	agentv1.UnimplementedNodeAgentServiceServer
	agentv1.UnimplementedAgentAddonServiceServer
	calls atomic.Int32
}

func (s *directTestNodeServer) GetHostInfo(_ context.Context, _ *agentv1.GetHostInfoRequest) (*agentv1.GetHostInfoResponse, error) {
	s.calls.Add(1)
	return &agentv1.GetHostInfoResponse{Hostname: "direct-host", AgentVersion: "direct-1.0"}, nil
}

func (s *directTestNodeServer) ListAgentAddons(_ context.Context, _ *agentv1.ListAgentAddonsRequest) (*agentv1.ListAgentAddonsResponse, error) {
	s.calls.Add(1)
	return &agentv1.ListAgentAddonsResponse{
		Addons: []*agentv1.AgentAddonInfo{{AddonId: "direct-addon", Enabled: true}},
	}, nil
}

func TestFleetDialerTunnelPriorityAndDirectFallback(t *testing.T) {
	gw, gwAddr, cleanupGW := startLoopbackGateway(t, fleet.GatewayConfig{})
	defer cleanupGW()

	// Start a real loopback direct gRPC node-agent server.
	directLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	directSrv := grpc.NewServer()
	directImpl := &directTestNodeServer{}
	agentv1.RegisterNodeAgentServiceServer(directSrv, directImpl)
	agentv1.RegisterAgentAddonServiceServer(directSrv, directImpl)
	go func() { _ = directSrv.Serve(directLn) }()
	defer func() {
		directSrv.Stop()
		_ = directLn.Close()
	}()

	directDialer, err := fleet.NewGRPCDirectDialer(fleet.GRPCDirectDialerConfig{AllowInsecureTCP: true})
	if err != nil {
		t.Fatal(err)
	}
	transport := fleet.NewFleetDialer(fleet.FleetDialerConfig{
		Gateway: gw,
		Direct:  directDialer,
	})

	ep := fleet.NodeEndpoint{
		NodeID:  "node-hybrid",
		Address: directLn.Addr().String(),
	}

	// 1. Before tunnel connects, FleetDialer falls back seamlessly to direct gRPC.
	_, mode, closeFn, err := transport.DialConn(context.Background(), ep)
	if err != nil {
		t.Fatalf("DialConn direct fallback: %v", err)
	}
	_ = closeFn()
	if mode != fleet.TransportModeDirect {
		t.Fatalf("mode = %s, want %s", mode, fleet.TransportModeDirect)
	}

	client, closeClient, err := transport.Dial(context.Background(), ep)
	if err != nil {
		t.Fatalf("Dial direct: %v", err)
	}
	hi, err := client.GetHostInfo(context.Background(), &agentv1.GetHostInfoRequest{})
	_ = closeClient()
	if err != nil || hi.GetHostname() != "direct-host" {
		t.Fatalf("direct GetHostInfo = (%+v, %v), want direct-host", hi, err)
	}

	addonClient, closeAddon, err := transport.DialAddon(context.Background(), ep)
	if err != nil {
		t.Fatalf("DialAddon direct: %v", err)
	}
	addonsResp, err := addonClient.ListAgentAddons(context.Background(), &agentv1.ListAgentAddonsRequest{})
	_ = closeAddon()
	if err != nil || len(addonsResp.GetAddons()) != 1 || addonsResp.GetAddons()[0].GetAddonId() != "direct-addon" {
		t.Fatalf("direct ListAgentAddons = (%+v, %v)", addonsResp, err)
	}

	// 2. Once reverse tunnel connects, FleetDialer routes automatically over the tunnel.
	agent := connectFakeAgent(t, gwAddr, "node-hybrid", "tunnel-2.0", nil, func(
		ctx context.Context,
		req *agentv1.TunnelDispatchRequest,
		send func(*agentv1.TunnelMessage) error,
	) {
		respBytes, _ := proto.Marshal(&agentv1.GetHostInfoResponse{
			Hostname:     "tunneled-host",
			AgentVersion: "tunnel-2.0",
		})
		_ = send(&agentv1.TunnelMessage{
			Frame: &agentv1.TunnelMessage_DispatchResponse{
				DispatchResponse: &agentv1.TunnelDispatchResponse{
					CorrelationId: req.GetCorrelationId(),
					Payload:       respBytes,
					EndOfStream:   true,
				},
			},
		})
	})

	waitUntil(t, 2*time.Second, func() bool { return transport.IsTunnelConnected("node-hybrid") }, "node-hybrid tunnel connected")

	_, mode, closeFn, err = transport.DialConn(context.Background(), ep)
	if err != nil {
		t.Fatalf("DialConn tunnel: %v", err)
	}
	_ = closeFn()
	if mode != fleet.TransportModeTunnel {
		t.Fatalf("mode = %s, want %s", mode, fleet.TransportModeTunnel)
	}

	tClient, tClose, err := transport.Dial(context.Background(), ep)
	if err != nil {
		t.Fatalf("Dial tunnel: %v", err)
	}
	hi, err = tClient.GetHostInfo(context.Background(), &agentv1.GetHostInfoRequest{})
	_ = tClose()
	if err != nil || hi.GetHostname() != "tunneled-host" {
		t.Fatalf("tunneled GetHostInfo = (%+v, %v), want tunneled-host", hi, err)
	}

	// 3. After tunnel disconnects, FleetDialer cleanly falls back to direct gRPC again.
	agent.close()
	waitUntil(t, 2*time.Second, func() bool { return !transport.IsTunnelConnected("node-hybrid") }, "node-hybrid disconnected")

	fbClient, fbClose, err := transport.Dial(context.Background(), ep)
	if err != nil {
		t.Fatalf("Dial fallback after disconnect: %v", err)
	}
	hi, err = fbClient.GetHostInfo(context.Background(), &agentv1.GetHostInfoRequest{})
	_ = fbClose()
	if err != nil || hi.GetHostname() != "direct-host" {
		t.Fatalf("fallback GetHostInfo = (%+v, %v), want direct-host", hi, err)
	}

	// 4. Node with neither tunnel nor direct address fails closed with Unavailable.
	_, _, err = transport.Dial(context.Background(), fleet.NodeEndpoint{NodeID: "node-offline"})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("expected Unavailable for offline node without direct addr, got %v", err)
	}
}

func generateTestMTLSBundle(t *testing.T, cnGood, cnBad string) (*x509.CertPool, tls.Certificate, tls.Certificate, tls.Certificate) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-fleet-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	signCert := func(serial int64, cn string, dns []string, ips []net.IP, eku x509.ExtKeyUsage) tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     dns,
			IPAddresses:  ips,
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		kDER, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER})
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}

	srv := signCert(2, "localhost", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, x509.ExtKeyUsageServerAuth)
	good := signCert(3, cnGood, []string{cnGood}, nil, x509.ExtKeyUsageClientAuth)
	bad := signCert(4, cnBad, []string{cnBad}, nil, x509.ExtKeyUsageClientAuth)
	return pool, srv, good, bad
}
