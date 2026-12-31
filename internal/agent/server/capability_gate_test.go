package server_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func startAddonGRPCServer(t *testing.T, addonSrv *server.AgentAddonServer) (agentv1.AgentAddonServiceClient, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	grpcSrv := grpc.NewServer()
	agentv1.RegisterAgentAddonServiceServer(grpcSrv, addonSrv)
	errCh := make(chan error, 1)
	go func() { errCh <- grpcSrv.Serve(ln) }()

	conn, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		grpcSrv.Stop()
		_ = ln.Close()
		<-errCh
		t.Fatalf("dial: %v", err)
	}
	cleanup := func() {
		_ = conn.Close()
		grpcSrv.Stop()
		_ = ln.Close()
		<-errCh
	}
	return agentv1.NewAgentAddonServiceClient(conn), cleanup
}

func TestCapabilityPolicyGateRegistrationValidation(t *testing.T) {
	gate := server.NewCapabilityPolicyGate()
	noopUnary := func(_ context.Context, _ *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
		return &agentv1.InvokeAddonOpResponse{}, nil
	}

	cases := []struct {
		name string
		reg  server.AgentAddonRegistration
	}{
		{
			name: "invalid addon id uppercase",
			reg:  server.AgentAddonRegistration{AddonID: "BadAddon", Enabled: true},
		},
		{
			name: "invalid op name regex single char",
			reg: server.AgentAddonRegistration{
				AddonID: "valid-addon",
				Enabled: true,
				Operations: []server.AddonOpRegistration{{
					Capabilities: server.AddonOpCapabilities{OpName: "x"},
					UnaryHandler: noopUnary,
				}},
			},
		},
		{
			name: "invalid op name uppercase",
			reg: server.AgentAddonRegistration{
				AddonID: "valid-addon",
				Enabled: true,
				Operations: []server.AddonOpRegistration{{
					Capabilities: server.AddonOpCapabilities{OpName: "Bad.Op"},
					UnaryHandler: noopUnary,
				}},
			},
		},
		{
			name: "root wildcard fs root forbidden",
			reg: server.AgentAddonRegistration{
				AddonID: "valid-addon",
				Enabled: true,
				Operations: []server.AddonOpRegistration{{
					Capabilities: server.AddonOpCapabilities{
						OpName:         "fs.read",
						AllowedFSRoots: []string{"/"},
					},
					UnaryHandler: noopUnary,
				}},
			},
		},
		{
			name: "secrets fs root forbidden",
			reg: server.AgentAddonRegistration{
				AddonID: "valid-addon",
				Enabled: true,
				Operations: []server.AddonOpRegistration{{
					Capabilities: server.AddonOpCapabilities{
						OpName:         "fs.read",
						AllowedFSRoots: []string{"/etc/platform/secrets"},
					},
					UnaryHandler: noopUnary,
				}},
			},
		},
		{
			name: "secrets ancestor fs root /etc/platform forbidden",
			reg: server.AgentAddonRegistration{
				AddonID: "valid-addon",
				Enabled: true,
				Operations: []server.AddonOpRegistration{{
					Capabilities: server.AddonOpCapabilities{
						OpName:         "fs.read",
						AllowedFSRoots: []string{"/etc/platform"},
					},
					UnaryHandler: noopUnary,
				}},
			},
		},
		{
			name: "secrets ancestor fs root /etc forbidden",
			reg: server.AgentAddonRegistration{
				AddonID: "valid-addon",
				Enabled: true,
				Operations: []server.AddonOpRegistration{{
					Capabilities: server.AddonOpCapabilities{
						OpName:         "fs.read",
						AllowedFSRoots: []string{"/etc"},
					},
					UnaryHandler: noopUnary,
				}},
			},
		},
		{
			name: "dangling symlink fs root forbidden",
			reg: func() server.AgentAddonRegistration {
				danglingRoot := filepath.Join(t.TempDir(), "dangling-root")
				if err := os.Symlink("/nonexistent/host/dir", danglingRoot); err != nil {
					t.Fatal(err)
				}
				return server.AgentAddonRegistration{
					AddonID: "valid-addon",
					Enabled: true,
					Operations: []server.AddonOpRegistration{{
						Capabilities: server.AddonOpCapabilities{
							OpName:         "fs.read",
							AllowedFSRoots: []string{danglingRoot},
						},
						UnaryHandler: noopUnary,
					}},
				}
			}(),
		},
		{
			name: "excessive payload limit rejected",
			reg: server.AgentAddonRegistration{
				AddonID: "valid-addon",
				Enabled: true,
				Operations: []server.AddonOpRegistration{{
					Capabilities: server.AddonOpCapabilities{
						OpName:          "huge.op",
						MaxPayloadBytes: server.HardMaxAddonPayloadBytes + 1,
					},
					UnaryHandler: noopUnary,
				}},
			},
		},
		{
			name: "excessive timeout rejected",
			reg: server.AgentAddonRegistration{
				AddonID: "valid-addon",
				Enabled: true,
				Operations: []server.AddonOpRegistration{{
					Capabilities: server.AddonOpCapabilities{
						OpName:     "slow.op",
						MaxTimeout: server.HardMaxAddonTimeout + time.Second,
					},
					UnaryHandler: noopUnary,
				}},
			},
		},
		{
			name: "missing unary handler rejected",
			reg: server.AgentAddonRegistration{
				AddonID: "valid-addon",
				Enabled: true,
				Operations: []server.AddonOpRegistration{{
					Capabilities: server.AddonOpCapabilities{OpName: "no.handler"},
				}},
			},
		},
		{
			name: "missing stream handler rejected",
			reg: server.AgentAddonRegistration{
				AddonID: "valid-addon",
				Enabled: true,
				Operations: []server.AddonOpRegistration{{
					Capabilities: server.AddonOpCapabilities{OpName: "stream.op", Streaming: true},
				}},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := gate.RegisterAddon(tc.reg); err == nil {
				t.Fatalf("expected registration error for %s, got nil", tc.name)
			}
		})
	}
}

func TestCapabilityPolicyGateFailClosedEnforcement(t *testing.T) {
	tmpRoot := t.TempDir()
	allowedRoot := filepath.Join(tmpRoot, "addon-data")
	outsideDir := filepath.Join(tmpRoot, "outside")
	if err := os.MkdirAll(allowedRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o750); err != nil {
		t.Fatal(err)
	}
	// Create symlinks inside allowedRoot covering live escape, dangling file escape,
	// dangling directory escape, symlink loop, secrets target, and ENOTDIR file ancestor.
	escapeLink := filepath.Join(allowedRoot, "escape-link")
	if err := os.Symlink(outsideDir, escapeLink); err != nil {
		t.Fatal(err)
	}
	danglingFileLink := filepath.Join(allowedRoot, "dangling-file")
	if err := os.Symlink("/etc/cron.d/nonexistent-pwn", danglingFileLink); err != nil {
		t.Fatal(err)
	}
	danglingDirLink := filepath.Join(allowedRoot, "dangling-dir")
	if err := os.Symlink(filepath.Join(tmpRoot, "nonexistent-outside-dir"), danglingDirLink); err != nil {
		t.Fatal(err)
	}
	secretsLink := filepath.Join(allowedRoot, "secrets-link")
	if err := os.Symlink("/etc/platform/secrets", secretsLink); err != nil {
		t.Fatal(err)
	}
	loopA := filepath.Join(allowedRoot, "loop-a")
	loopB := filepath.Join(allowedRoot, "loop-b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}
	regularFile := filepath.Join(allowedRoot, "regular.txt")
	if err := os.WriteFile(regularFile, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	var handlerCalls atomic.Int32
	gate := server.NewCapabilityPolicyGate()
	if err := gate.RegisterAddon(server.AgentAddonRegistration{
		AddonID:     "backup-pro",
		Version:     "1.4.0",
		Description: "Managed snapshot addon",
		Enabled:     true,
		Operations: []server.AddonOpRegistration{
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:                   "snapshot.verify",
					AllowedFSRoots:           []string{allowedRoot},
					AllowedSystemdUnitPrefix: "hosting-addon-backup-",
					AllowNetwork:             false,
					AllowExec:                false,
					MaxTimeout:               2 * time.Second,
					MaxPayloadBytes:          128,
				},
				UnaryHandler: func(ctx context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
					handlerCalls.Add(1)
					auth, ok := server.AuthorizedAddonOpFromContext(ctx)
					if !ok || auth.AddonID != "backup-pro" {
						return nil, status.Error(codes.Internal, "missing authorized op in context")
					}
					return &agentv1.InvokeAddonOpResponse{
						Payload:     []byte("verified:" + string(req.GetPayload())),
						ContentType: "text/plain",
					}, nil
				},
			},
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          "snapshot.stream",
					Streaming:       true,
					AllowedFSRoots:  []string{allowedRoot},
					MaxTimeout:      2 * time.Second,
					MaxPayloadBytes: 128,
				},
				StreamHandler: func(ctx context.Context, req *agentv1.InvokeAddonOpRequest, emit func(*agentv1.StreamAddonOpChunk) error) error {
					handlerCalls.Add(1)
					for i := 1; i <= 3; i++ {
						if err := emit(&agentv1.StreamAddonOpChunk{
							Data: []byte(string(req.GetPayload())),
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
					OpName:          "panic.unary",
					MaxTimeout:      time.Second,
					MaxPayloadBytes: 64,
				},
				UnaryHandler: func(_ context.Context, _ *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
					panic("boom-unary")
				},
			},
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          "panic.stream",
					Streaming:       true,
					MaxTimeout:      time.Second,
					MaxPayloadBytes: 64,
				},
				StreamHandler: func(_ context.Context, _ *agentv1.InvokeAddonOpRequest, _ func(*agentv1.StreamAddonOpChunk) error) error {
					panic("boom-stream")
				},
			},
			{
				Capabilities: server.AddonOpCapabilities{
					OpName:          "slow.op",
					MaxTimeout:      80 * time.Millisecond,
					MaxPayloadBytes: 64,
				},
				UnaryHandler: func(ctx context.Context, _ *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				},
			},
		},
	}); err != nil {
		t.Fatalf("RegisterAddon: %v", err)
	}

	addonSrv := server.NewAgentAddonServer(gate)
	client, cleanup := startAddonGRPCServer(t, addonSrv)
	defer cleanup()

	ctx := context.Background()

	// All fail-closed denials MUST reject BEFORE reaching any addon handler.
	deniedCases := []struct {
		name     string
		req      *agentv1.InvokeAddonOpRequest
		wantCode codes.Code
	}{
		{
			name:     "unregistered addon",
			req:      &agentv1.InvokeAddonOpRequest{AddonId: "unknown-addon", OpName: "snapshot.verify"},
			wantCode: codes.PermissionDenied,
		},
		{
			name:     "undeclared operation",
			req:      &agentv1.InvokeAddonOpRequest{AddonId: "backup-pro", OpName: "undeclared.op"},
			wantCode: codes.PermissionDenied,
		},
		{
			name:     "invalid op name format",
			req:      &agentv1.InvokeAddonOpRequest{AddonId: "backup-pro", OpName: "../bad"},
			wantCode: codes.InvalidArgument,
		},
		{
			name: "streaming op invoked via unary RPC",
			req: &agentv1.InvokeAddonOpRequest{
				AddonId: "backup-pro",
				OpName:  "snapshot.stream",
			},
			wantCode: codes.PermissionDenied,
		},
		{
			name: "oversized payload",
			req: &agentv1.InvokeAddonOpRequest{
				AddonId: "backup-pro",
				OpName:  "snapshot.verify",
				Payload: make([]byte, 129),
			},
			wantCode: codes.InvalidArgument,
		},
		{
			name: "dot-dot path traversal",
			req: &agentv1.InvokeAddonOpRequest{
				AddonId:     "backup-pro",
				OpName:      "snapshot.verify",
				TargetPaths: []string{allowedRoot + "/../outside/secret"},
			},
			wantCode: codes.PermissionDenied,
		},
		{
			name: "root escape outside allowed root",
			req: &agentv1.InvokeAddonOpRequest{
				AddonId:     "backup-pro",
				OpName:      "snapshot.verify",
				TargetPaths: []string{"/etc/passwd"},
			},
			wantCode: codes.PermissionDenied,
		},
		{
			name: "symlink escape outside allowed root",
			req: &agentv1.InvokeAddonOpRequest{
				AddonId:     "backup-pro",
				OpName:      "snapshot.verify",
				TargetPaths: []string{filepath.Join(escapeLink, "stolen.txt")},
			},
			wantCode: codes.PermissionDenied,
		},
		{
			name: "dangling file symlink escape fails closed",
			req: &agentv1.InvokeAddonOpRequest{
				AddonId:     "backup-pro",
				OpName:      "snapshot.verify",
				TargetPaths: []string{danglingFileLink},
			},
			wantCode: codes.PermissionDenied,
		},
		{
			name: "dangling directory symlink escape fails closed",
			req: &agentv1.InvokeAddonOpRequest{
				AddonId:     "backup-pro",
				OpName:      "snapshot.verify",
				TargetPaths: []string{filepath.Join(danglingDirLink, "sub", "newfile.txt")},
			},
			wantCode: codes.PermissionDenied,
		},
		{
			name: "symlink into /etc/platform/secrets fails closed",
			req: &agentv1.InvokeAddonOpRequest{
				AddonId:     "backup-pro",
				OpName:      "snapshot.verify",
				TargetPaths: []string{filepath.Join(secretsLink, "app.env")},
			},
			wantCode: codes.PermissionDenied,
		},
		{
			name: "symlink loop ELOOP fails closed",
			req: &agentv1.InvokeAddonOpRequest{
				AddonId:     "backup-pro",
				OpName:      "snapshot.verify",
				TargetPaths: []string{loopA},
			},
			wantCode: codes.PermissionDenied,
		},
		{
			name: "non-directory ancestor ENOTDIR fails closed",
			req: &agentv1.InvokeAddonOpRequest{
				AddonId:     "backup-pro",
				OpName:      "snapshot.verify",
				TargetPaths: []string{filepath.Join(regularFile, "child.txt")},
			},
			wantCode: codes.PermissionDenied,
		},
		{
			name: "forbidden platform secrets path",
			req: &agentv1.InvokeAddonOpRequest{
				AddonId:     "backup-pro",
				OpName:      "snapshot.verify",
				TargetPaths: []string{"/etc/platform/secrets/app.env"},
			},
			wantCode: codes.PermissionDenied,
		},
		{
			name: "disallowed systemd unit prefix",
			req: &agentv1.InvokeAddonOpRequest{
				AddonId:     "backup-pro",
				OpName:      "snapshot.verify",
				TargetUnits: []string{"sshd.service"},
			},
			wantCode: codes.PermissionDenied,
		},
		{
			name: "undeclared network capability",
			req: &agentv1.InvokeAddonOpRequest{
				AddonId:        "backup-pro",
				OpName:         "snapshot.verify",
				RequireNetwork: true,
			},
			wantCode: codes.PermissionDenied,
		},
		{
			name: "undeclared exec capability",
			req: &agentv1.InvokeAddonOpRequest{
				AddonId:     "backup-pro",
				OpName:      "snapshot.verify",
				RequireExec: true,
			},
			wantCode: codes.PermissionDenied,
		},
		{
			name: "requested timeout exceeds max_timeout",
			req: &agentv1.InvokeAddonOpRequest{
				AddonId:   "backup-pro",
				OpName:    "snapshot.verify",
				TimeoutMs: 5000,
			},
			wantCode: codes.PermissionDenied,
		},
	}

	for _, tc := range deniedCases {
		t.Run(tc.name, func(t *testing.T) {
			before := handlerCalls.Load()
			_, err := client.InvokeAddonOp(ctx, tc.req)
			if status.Code(err) != tc.wantCode {
				t.Fatalf("code = %v (%v), want %v", status.Code(err), err, tc.wantCode)
			}
			if after := handlerCalls.Load(); after != before {
				t.Fatalf("addon handler was invoked despite gate denial!")
			}
		})
	}

	// Authorized unary call succeeds.
	resp, err := client.InvokeAddonOp(ctx, &agentv1.InvokeAddonOpRequest{
		AddonId:     "backup-pro",
		OpName:      "snapshot.verify",
		Payload:     []byte("snap-42"),
		TargetPaths: []string{filepath.Join(allowedRoot, "snap-42.tar.gz")},
		TargetUnits: []string{"hosting-addon-backup-worker.service"},
		TimeoutMs:   1500,
	})
	if err != nil {
		t.Fatalf("authorized InvokeAddonOp failed: %v", err)
	}
	if string(resp.GetPayload()) != "verified:snap-42" || resp.GetAddonId() != "backup-pro" || resp.GetOpName() != "snapshot.verify" {
		t.Fatalf("unexpected unary response: %+v", resp)
	}

	// Authorized streaming call succeeds.
	st, err := client.StreamAddonOp(ctx, &agentv1.InvokeAddonOpRequest{
		AddonId:     "backup-pro",
		OpName:      "snapshot.stream",
		Payload:     []byte("chunk-body"),
		TargetPaths: []string{filepath.Join(allowedRoot, "snap-42.tar.gz")},
	})
	if err != nil {
		t.Fatalf("StreamAddonOp start: %v", err)
	}
	var chunks int
	for {
		ch, rerr := st.Recv()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			t.Fatalf("StreamAddonOp recv: %v", rerr)
		}
		chunks++
		if ch.GetSequence() != int64(chunks) || string(ch.GetData()) != "chunk-body" {
			t.Fatalf("unexpected chunk %d: %+v", chunks, ch)
		}
	}
	if chunks != 3 {
		t.Fatalf("got %d chunks, want 3", chunks)
	}

	// Panic recovery in both unary and streaming handlers must convert to codes.Internal.
	_, err = client.InvokeAddonOp(ctx, &agentv1.InvokeAddonOpRequest{
		AddonId: "backup-pro",
		OpName:  "panic.unary",
	})
	if status.Code(err) != codes.Internal {
		t.Fatalf("expected codes.Internal on unary panic, got %v", err)
	}
	panicStream, err := client.StreamAddonOp(ctx, &agentv1.InvokeAddonOpRequest{
		AddonId: "backup-pro",
		OpName:  "panic.stream",
	})
	if err != nil {
		t.Fatalf("StreamAddonOp panic start: %v", err)
	}
	_, err = panicStream.Recv()
	if status.Code(err) != codes.Internal {
		t.Fatalf("expected codes.Internal on stream panic, got %v", err)
	}

	// Bounded capability timeout cancels slow handler with DeadlineExceeded.
	_, err = client.InvokeAddonOp(ctx, &agentv1.InvokeAddonOpRequest{
		AddonId: "backup-pro",
		OpName:  "slow.op",
	})
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("expected DeadlineExceeded on slow.op, got %v", err)
	}

	// Disabling addon fails closed immediately.
	if err := gate.SetAddonEnabled("backup-pro", false); err != nil {
		t.Fatalf("SetAddonEnabled(false): %v", err)
	}
	beforeDisabled := handlerCalls.Load()
	_, err = client.InvokeAddonOp(ctx, &agentv1.InvokeAddonOpRequest{
		AddonId: "backup-pro",
		OpName:  "snapshot.verify",
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for disabled addon, got %v", err)
	}
	if handlerCalls.Load() != beforeDisabled {
		t.Fatal("disabled addon handler was invoked")
	}

	// ListAgentAddons reports capabilities deterministically and concurrently under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			listResp, lerr := client.ListAgentAddons(ctx, &agentv1.ListAgentAddonsRequest{AddonId: "backup-pro"})
			if lerr != nil {
				t.Errorf("ListAgentAddons: %v", lerr)
				return
			}
			if len(listResp.GetAddons()) != 1 || len(listResp.GetAddons()[0].GetOperations()) != 5 {
				t.Errorf("unexpected ListAgentAddons response: %+v", listResp)
			}
		}()
	}
	wg.Wait()
}
