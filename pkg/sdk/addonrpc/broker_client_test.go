package addonrpc_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	addonv1 "github.com/hosting-panel/hosting-panel/gen/addon/v1"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type stubHostBrokerServer struct {
	addonv1.UnimplementedHostBrokerServiceServer

	mu         sync.Mutex
	lastReq    *addonv1.BrokerAgentOpRequest
	allowedOps map[string]bool
	nodes      []*addonv1.BrokerNodeInfo
	chunks     []*addonv1.BrokerAgentOpChunk
	streamErr  error
}

func (s *stubHostBrokerServer) InvokeAgentOp(_ context.Context, req *addonv1.BrokerAgentOpRequest) (*addonv1.BrokerAgentOpResponse, error) {
	s.mu.Lock()
	s.lastReq = req
	allowed := s.allowedOps[req.GetOpName()]
	s.mu.Unlock()

	if !allowed {
		return nil, status.Errorf(codes.PermissionDenied, "op %q denied", req.GetOpName())
	}
	return &addonv1.BrokerAgentOpResponse{
		Payload:  append([]byte(`{"echo":`), append(req.GetPayload(), '}')...),
		Metadata: map[string]string{"node": req.GetNodeId(), "op": req.GetOpName()},
	}, nil
}

func (s *stubHostBrokerServer) StreamAgentOp(req *addonv1.BrokerAgentOpRequest, stream grpc.ServerStreamingServer[addonv1.BrokerAgentOpChunk]) error {
	s.mu.Lock()
	s.lastReq = req
	allowed := s.allowedOps[req.GetOpName()]
	chunks := append([]*addonv1.BrokerAgentOpChunk(nil), s.chunks...)
	streamErr := s.streamErr
	s.mu.Unlock()

	if !allowed {
		return status.Errorf(codes.PermissionDenied, "stream op %q denied", req.GetOpName())
	}
	for _, ch := range chunks {
		if err := stream.Send(ch); err != nil {
			return err
		}
	}
	return streamErr
}

func (s *stubHostBrokerServer) ListNodes(_ context.Context, _ *addonv1.BrokerListNodesRequest) (*addonv1.BrokerListNodesResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &addonv1.BrokerListNodesResponse{Nodes: s.nodes}, nil
}

func (s *stubHostBrokerServer) EncryptSecret(_ context.Context, req *addonv1.BrokerEncryptRequest) (*addonv1.BrokerEncryptResponse, error) {
	if req.GetPurpose() == "" {
		return nil, status.Error(codes.InvalidArgument, "purpose required")
	}
	ct := append([]byte(req.GetPurpose()+":"), req.GetPlaintext()...)
	return &addonv1.BrokerEncryptResponse{Ciphertext: ct}, nil
}

func (s *stubHostBrokerServer) DecryptSecret(_ context.Context, req *addonv1.BrokerDecryptRequest) (*addonv1.BrokerDecryptResponse, error) {
	prefix := []byte(req.GetPurpose() + ":")
	if !bytes.HasPrefix(req.GetCiphertext(), prefix) {
		return nil, status.Error(codes.PermissionDenied, "purpose mismatch")
	}
	return &addonv1.BrokerDecryptResponse{
		Plaintext: bytes.TrimPrefix(req.GetCiphertext(), prefix),
	}, nil
}

func startStubBrokerUnix(t *testing.T, srv addonv1.HostBrokerServiceServer) string {
	t.Helper()
	sockPath := filepath.Join(shortTempDir(t), "broker.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	grpcSrv := grpc.NewServer()
	addonv1.RegisterHostBrokerServiceServer(grpcSrv, srv)
	go func() { _ = grpcSrv.Serve(ln) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = ln.Close()
	})
	return sockPath
}

func TestInitPassesHostBrokerSocketToHostConfig(t *testing.T) {
	addon := &testTier2Addon{}
	srv := addonrpc.NewGRPCServer(addon)

	// 1. Explicit HostBrokerSocket in InitRequest populates HostServices.Config.
	_, err := srv.Init(context.Background(), &addonv1.InitRequest{
		AddonId:          "demo-ext",
		HostBrokerSocket: "/run/hp/b-123456.sock",
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	addon.mu.Lock()
	got := addon.host.Config.GetString(addonrpc.ConfigKeyHostBrokerSocket, "")
	gotHelper := addonrpc.HostBrokerSocketFromHost(addon.host)
	addon.mu.Unlock()
	if got != "/run/hp/b-123456.sock" || gotHelper != "/run/hp/b-123456.sock" {
		t.Fatalf("expected host_broker_socket=/run/hp/b-123456.sock, got config=%q helper=%q", got, gotHelper)
	}

	// 2. Empty HostBrokerSocket with unset env leaves config key empty.
	t.Setenv(addonrpc.EnvHostBrokerSocket, "")
	_, err = srv.Init(context.Background(), &addonv1.InitRequest{
		AddonId: "demo-ext",
	})
	if err != nil {
		t.Fatalf("Init empty: %v", err)
	}
	addon.mu.Lock()
	gotEmpty := addon.host.Config.GetString(addonrpc.ConfigKeyHostBrokerSocket, "")
	addon.mu.Unlock()
	if gotEmpty != "" {
		t.Fatalf("expected empty host_broker_socket, got %q", gotEmpty)
	}
}

func TestHostBrokerClientAllRPCsAndErrorPropagation(t *testing.T) {
	stub := &stubHostBrokerServer{
		allowedOps: map[string]bool{
			"docker.detect": true,
			"docker.logs":   true,
		},
		nodes: []*addonv1.BrokerNodeInfo{
			{
				Id:       "local",
				Hostname: "panel-host",
				Address:  "unix:///run/hosting-panel/agent.sock",
				Status:   "online",
				OsInfo:   "Ubuntu 24.04 LTS (amd64)",
				IsLocal:  true,
			},
			{
				Id:       "node_remote_1",
				Hostname: "worker-1",
				Address:  "10.0.0.5:9443",
				Status:   "online",
				OsInfo:   "Debian 13 (amd64)",
				IsLocal:  false,
			},
		},
		chunks: []*addonv1.BrokerAgentOpChunk{
			{Data: []byte("line-1\n"), Stream: "stdout"},
			{Data: []byte("warn-2\n"), Stream: "stderr"},
			{Stream: "status", Eof: true},
		},
	}

	sockPath := startStubBrokerUnix(t, stub)

	// Invalid socket paths fail cleanly.
	if _, err := addonrpc.DialHostBroker(context.Background(), ""); err == nil {
		t.Fatal("expected error for empty socket path")
	}
	if _, err := addonrpc.DialHostBroker(context.Background(), "/tmp/bad\npath.sock"); err == nil {
		t.Fatal("expected error for control char in socket path")
	}

	// DialHostBroker accepts both bare paths and unix:// URIs.
	client, err := addonrpc.DialHostBroker(context.Background(), "unix://"+sockPath)
	if err != nil {
		t.Fatalf("DialHostBroker: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	ctx := context.Background()

	// 1. InvokeAgentOp allowed + metadata + JSON helper.
	resp, err := client.InvokeAgentOp(ctx, addonrpc.BrokerAgentOpRequest{
		NodeID:   "local",
		OpName:   "docker.detect",
		Payload:  []byte(`{"probe":true}`),
		Timeout:  5 * time.Second,
		Metadata: map[string]string{"trace": "t-1"},
	})
	if err != nil {
		t.Fatalf("InvokeAgentOp: %v", err)
	}
	if string(resp.Payload) != `{"echo":{"probe":true}}` || resp.Metadata["op"] != "docker.detect" {
		t.Fatalf("unexpected InvokeAgentOp response: payload=%s meta=%v", string(resp.Payload), resp.Metadata)
	}
	stub.mu.Lock()
	if stub.lastReq.GetTimeoutMs() != 5000 {
		t.Fatalf("expected timeout_ms=5000, got %d", stub.lastReq.GetTimeoutMs())
	}
	stub.mu.Unlock()

	var decoded map[string]any
	if err := client.InvokeAgentOpJSON(ctx, "local", "docker.detect", map[string]any{"x": 1}, &decoded, 3*time.Second); err != nil {
		t.Fatalf("InvokeAgentOpJSON: %v", err)
	}
	if _, ok := decoded["echo"]; !ok {
		t.Fatalf("expected echo key in InvokeAgentOpJSON result, got %+v", decoded)
	}

	// 2. PermissionDenied propagates cleanly.
	_, err = client.InvokeAgentOp(ctx, addonrpc.BrokerAgentOpRequest{
		NodeID: "local",
		OpName: "docker.forbidden",
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected codes.PermissionDenied, got %v", err)
	}

	// 3. Oversized payload rejected client-side before sending.
	_, err = client.InvokeAgentOp(ctx, addonrpc.BrokerAgentOpRequest{
		NodeID:  "local",
		OpName:  "docker.detect",
		Payload: bytes.Repeat([]byte("A"), addonrpc.DefaultMaxMessageBytes+1),
	})
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected codes.ResourceExhausted for oversized payload, got %v", err)
	}

	// 4. StreamAgentOp receives all chunks in order.
	var received []addonrpc.BrokerAgentOpChunk
	err = client.StreamAgentOp(ctx, addonrpc.BrokerAgentOpRequest{
		NodeID:  "local",
		OpName:  "docker.logs",
		Payload: []byte(`{"tail":2}`),
		Timeout: 5 * time.Second,
	}, func(ch addonrpc.BrokerAgentOpChunk) error {
		received = append(received, ch)
		return nil
	})
	if err != nil {
		t.Fatalf("StreamAgentOp: %v", err)
	}
	if len(received) != 3 || string(received[0].Data) != "line-1\n" || received[1].Stream != "stderr" || !received[2].EOF {
		t.Fatalf("unexpected streamed chunks: %+v", received)
	}

	// 5. StreamAgentOp early consumer abort returns consumer's error cleanly.
	stopErr := errors.New("stop early")
	err = client.StreamAgentOp(ctx, addonrpc.BrokerAgentOpRequest{
		NodeID: "local",
		OpName: "docker.logs",
	}, func(_ addonrpc.BrokerAgentOpChunk) error {
		return stopErr
	})
	if !errors.Is(err, stopErr) {
		t.Fatalf("expected stopErr, got %v", err)
	}

	// 6. ListNodes round-trip.
	nodes, err := client.ListNodes(ctx)
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	if len(nodes) != 2 || !nodes[0].IsLocal || nodes[1].ID != "node_remote_1" {
		t.Fatalf("unexpected nodes: %+v", nodes)
	}

	// 7. EncryptSecret + DecryptSecret round-trip + cross-purpose rejection.
	ct, err := client.EncryptSecret(ctx, "registry_auth", []byte("s3cr3t-token"))
	if err != nil {
		t.Fatalf("EncryptSecret: %v", err)
	}
	pt, err := client.DecryptSecret(ctx, "registry_auth", ct)
	if err != nil {
		t.Fatalf("DecryptSecret: %v", err)
	}
	if string(pt) != "s3cr3t-token" {
		t.Fatalf("DecryptSecret=%q want s3cr3t-token", string(pt))
	}
	if _, err := client.DecryptSecret(ctx, "wrong_purpose", ct); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for wrong purpose, got %v", err)
	}

	// 8. Concurrent calls under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, callErr := client.ListNodes(ctx); callErr != nil {
				t.Errorf("concurrent ListNodes: %v", callErr)
			}
			if _, callErr := client.InvokeAgentOp(ctx, addonrpc.BrokerAgentOpRequest{
				NodeID:  "local",
				OpName:  "docker.detect",
				Payload: []byte(`{}`),
			}); callErr != nil {
				t.Errorf("concurrent InvokeAgentOp: %v", callErr)
			}
		}()
	}
	wg.Wait()

	// 9. Timeout exceeding MaxBrokerCallTimeout is clamped cleanly (not rejected).
	_, err = client.InvokeAgentOp(ctx, addonrpc.BrokerAgentOpRequest{
		NodeID:  "local",
		OpName:  "docker.detect",
		Payload: []byte(`{}`),
		Timeout: 2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("InvokeAgentOp with large timeout: %v", err)
	}
	stub.mu.Lock()
	gotMS := stub.lastReq.GetTimeoutMs()
	stub.mu.Unlock()
	if gotMS != addonrpc.MaxBrokerCallTimeout.Milliseconds() {
		t.Fatalf("expected clamped timeout_ms=%d, got %d", addonrpc.MaxBrokerCallTimeout.Milliseconds(), gotMS)
	}

	// 10. Nil HostServices helper safely falls back to env.
	t.Setenv(addonrpc.EnvHostBrokerSocket, "/tmp/env-fallback.sock")
	if got := addonrpc.HostBrokerSocketFromHost(sdk.HostServices{}); !strings.HasSuffix(got, "env-fallback.sock") {
		t.Fatalf("expected env fallback, got %q", got)
	}
}
