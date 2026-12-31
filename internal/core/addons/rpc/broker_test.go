package rpc_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	addonv1 "github.com/hosting-panel/hosting-panel/gen/addon/v1"
	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/internal/core/addons/rpc"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type recordingAgentOpInvoker struct {
	mu           sync.Mutex
	unaryCalls   []recordedAgentCall
	streamCalls  []recordedAgentCall
	unaryResp    rpc.AgentOpResult
	unaryErr     error
	streamChunks []rpc.AgentOpChunk
	streamErr    error
	lastDeadline time.Time
	hasDeadline  bool
}

type recordedAgentCall struct {
	NodeID   string
	AddonID  string
	OpName   string
	Payload  []byte
	Metadata map[string]string
}

func (r *recordingAgentOpInvoker) InvokeAddonOp(
	ctx context.Context,
	nodeID, addonID, opName string,
	payload []byte,
	metadata map[string]string,
) (rpc.AgentOpResult, error) {
	r.mu.Lock()
	r.unaryCalls = append(r.unaryCalls, recordedAgentCall{
		NodeID:   nodeID,
		AddonID:  addonID,
		OpName:   opName,
		Payload:  append([]byte(nil), payload...),
		Metadata: metadata,
	})
	if dl, ok := ctx.Deadline(); ok {
		r.lastDeadline = dl
		r.hasDeadline = true
	}
	resp := r.unaryResp
	err := r.unaryErr
	r.mu.Unlock()
	if err != nil {
		return rpc.AgentOpResult{}, err
	}
	if len(resp.Payload) == 0 {
		resp.Payload = []byte(`{"ok":true}`)
	}
	return resp, nil
}

func (r *recordingAgentOpInvoker) StreamAddonOp(
	ctx context.Context,
	nodeID, addonID, opName string,
	payload []byte,
	metadata map[string]string,
	emit func(rpc.AgentOpChunk) error,
) error {
	r.mu.Lock()
	r.streamCalls = append(r.streamCalls, recordedAgentCall{
		NodeID:   nodeID,
		AddonID:  addonID,
		OpName:   opName,
		Payload:  append([]byte(nil), payload...),
		Metadata: metadata,
	})
	if dl, ok := ctx.Deadline(); ok {
		r.lastDeadline = dl
		r.hasDeadline = true
	}
	chunks := append([]rpc.AgentOpChunk(nil), r.streamChunks...)
	err := r.streamErr
	r.mu.Unlock()

	for _, ch := range chunks {
		if sendErr := emit(ch); sendErr != nil {
			return sendErr
		}
	}
	return err
}

type staticNodeLister struct {
	nodes []rpc.BrokerNode
	err   error
}

func (s staticNodeLister) ListBrokerNodes(_ context.Context) ([]rpc.BrokerNode, error) {
	if s.err != nil {
		return nil, s.err
	}
	return append([]rpc.BrokerNode(nil), s.nodes...), nil
}

func newTestSecretCipher(t *testing.T) rpc.SecretCipher {
	t.Helper()
	kek := bytes.Repeat([]byte{0x42}, 32)
	enc, err := crypto.NewEncryptor(kek)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	return rpc.NewEncryptorSecretCipher(enc)
}

func TestHostBrokerCapabilityEnforcementUnaryStreamingAndSecurity(t *testing.T) {
	sockDir := shortTempDir(t)
	sockPath := rpc.BrokerSocketPath(sockDir, "docker-apps")

	invoker := &recordingAgentOpInvoker{
		unaryResp: rpc.AgentOpResult{
			Payload:  []byte(`{"engine":"docker","version":"27.3.1"}`),
			Metadata: map[string]string{"agent": "local"},
		},
		streamChunks: []rpc.AgentOpChunk{
			{Data: []byte("container started\n"), Stream: "stdout"},
			{Data: []byte("minor warning\n"), Stream: "stderr"},
			{Stream: "status", EOF: true},
		},
	}
	nodesLister := staticNodeLister{
		nodes: []rpc.BrokerNode{
			{
				ID:       "local",
				Hostname: "panel-host",
				Address:  "unix:///run/hosting-panel/agent.sock",
				Status:   "online",
				OSInfo:   "Ubuntu 24.04 LTS (amd64)",
				IsLocal:  true,
			},
		},
	}
	cipher := newTestSecretCipher(t)

	broker, err := rpc.NewHostBrokerServer(rpc.HostBrokerConfig{
		AddonID:         "docker-apps",
		AllowedAgentOps: []string{"docker.detect", "docker.logs"},
		SocketPath:      sockPath,
		AgentInvoker:    invoker,
		NodeLister:      nodesLister,
		SecretCipher:    cipher,
	})
	if err != nil {
		t.Fatalf("NewHostBrokerServer: %v", err)
	}

	// Continuously verify the socket is NEVER observed with non-0600 permissions during Start().
	stopObserve := make(chan struct{})
	badPermCh := make(chan os.FileMode, 1)
	go func() {
		for {
			select {
			case <-stopObserve:
				return
			default:
				if info, statErr := os.Lstat(sockPath); statErr == nil {
					if perm := info.Mode().Perm(); perm != 0o600 {
						select {
						case badPermCh <- perm:
						default:
						}
						return
					}
				}
				time.Sleep(time.Millisecond)
			}
		}
	}()

	if err := broker.Start(); err != nil {
		close(stopObserve)
		t.Fatalf("broker.Start: %v", err)
	}
	close(stopObserve)
	t.Cleanup(func() { _ = broker.Close() })

	select {
	case perm := <-badPermCh:
		t.Fatalf("broker socket observed with insecure mode %04o", perm)
	default:
	}

	info, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("Lstat broker socket: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("broker socket mode = %v (%04o), want 0600 Unix socket", info.Mode(), info.Mode().Perm())
	}
	if len(sockPath) >= 104 {
		t.Fatalf("broker socket path too long (%d chars): %q", len(sockPath), sockPath)
	}

	client, err := addonrpc.DialHostBroker(context.Background(), sockPath)
	if err != nil {
		t.Fatalf("DialHostBroker: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	ctx := context.Background()

	// 1. Fail-closed PermissionDenied on undeclared op (unary & streaming) AND empty op.
	for _, op := range []string{"docker.exec_once", "docker.deploy_image", "host.shell"} {
		if _, err := client.InvokeAgentOp(ctx, addonrpc.BrokerAgentOpRequest{
			NodeID:  "local",
			OpName:  op,
			Payload: []byte(`{}`),
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("InvokeAgentOp(%q) err=%v, want codes.PermissionDenied", op, err)
		}
		if err := client.StreamAgentOp(ctx, addonrpc.BrokerAgentOpRequest{
			NodeID:  "local",
			OpName:  op,
			Payload: []byte(`{}`),
		}, nil); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("StreamAgentOp(%q) err=%v, want codes.PermissionDenied", op, err)
		}
	}
	// Verify empty op_name directly on server returns codes.PermissionDenied.
	if _, err := broker.InvokeAgentOp(ctx, &addonv1.BrokerAgentOpRequest{NodeId: "local", OpName: ""}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("InvokeAgentOp empty op err=%v, want codes.PermissionDenied", err)
	}
	invoker.mu.Lock()
	if len(invoker.unaryCalls) != 0 || len(invoker.streamCalls) != 0 {
		t.Fatalf("invoker must never be called for unauthorized ops: unary=%d stream=%d", len(invoker.unaryCalls), len(invoker.streamCalls))
	}
	invoker.mu.Unlock()

	// 2. Allowed unary AgentOp forwarding.
	res, err := client.InvokeAgentOp(ctx, addonrpc.BrokerAgentOpRequest{
		NodeID:   "local",
		OpName:   "docker.detect",
		Payload:  []byte(`{"check":true}`),
		Timeout:  5 * time.Second,
		Metadata: map[string]string{"req_id": "r-1"},
	})
	if err != nil {
		t.Fatalf("InvokeAgentOp allowed: %v", err)
	}
	if string(res.Payload) != `{"engine":"docker","version":"27.3.1"}` || res.Metadata["agent"] != "local" {
		t.Fatalf("unexpected unary response: payload=%s meta=%v", string(res.Payload), res.Metadata)
	}
	invoker.mu.Lock()
	if len(invoker.unaryCalls) != 1 {
		t.Fatalf("expected 1 unary call, got %d", len(invoker.unaryCalls))
	}
	call := invoker.unaryCalls[0]
	if call.AddonID != "docker-apps" || call.NodeID != "local" || call.OpName != "docker.detect" || !invoker.hasDeadline {
		t.Fatalf("unexpected forwarded unary call: %+v hasDeadline=%v", call, invoker.hasDeadline)
	}
	invoker.mu.Unlock()

	// 3. Allowed streaming AgentOp forwarding.
	var gotChunks []addonrpc.BrokerAgentOpChunk
	err = client.StreamAgentOp(ctx, addonrpc.BrokerAgentOpRequest{
		NodeID:  "local",
		OpName:  "docker.logs",
		Payload: []byte(`{"app_id":"app-1","tail":50}`),
		Timeout: 10 * time.Second,
	}, func(ch addonrpc.BrokerAgentOpChunk) error {
		gotChunks = append(gotChunks, ch)
		return nil
	})
	if err != nil {
		t.Fatalf("StreamAgentOp allowed: %v", err)
	}
	if len(gotChunks) != 3 || string(gotChunks[0].Data) != "container started\n" || gotChunks[1].Stream != "stderr" || !gotChunks[2].EOF {
		t.Fatalf("unexpected stream chunks: %+v", gotChunks)
	}

	// 4. Server-side oversized payload rejected with ResourceExhausted.
	if _, err := broker.InvokeAgentOp(ctx, &addonv1.BrokerAgentOpRequest{
		NodeId:  "local",
		OpName:  "docker.detect",
		Payload: bytes.Repeat([]byte("X"), rpc.MaxBrokerPayloadBytes+1),
	}); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected codes.ResourceExhausted on >4MiB payload, got %v", err)
	}

	// 4b. Huge timeout_ms (math.MaxInt64) must clamp to maxTimeout without int64 wraparound.
	before := time.Now()
	if _, err := broker.InvokeAgentOp(ctx, &addonv1.BrokerAgentOpRequest{
		NodeId:    "local",
		OpName:    "docker.detect",
		Payload:   []byte(`{}`),
		TimeoutMs: math.MaxInt64,
	}); err != nil {
		t.Fatalf("InvokeAgentOp(MaxInt64 timeout_ms): %v", err)
	}
	invoker.mu.Lock()
	dl := invoker.lastDeadline
	invoker.mu.Unlock()
	if remaining := dl.Sub(before); remaining <= 0 || remaining > rpc.MaxBrokerOpTimeout+2*time.Second {
		t.Fatalf("expected deadline clamped to (0, %s], got %s", rpc.MaxBrokerOpTimeout, remaining)
	}

	// 5. ListNodes forwarding.
	nodes, err := client.ListNodes(ctx)
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	if len(nodes) != 1 || nodes[0].ID != "local" || !nodes[0].IsLocal {
		t.Fatalf("unexpected ListNodes result: %+v", nodes)
	}

	// 6. Clean socket removal on Close().
	if err := broker.Close(); err != nil {
		t.Fatalf("broker.Close: %v", err)
	}
	if broker.Running() {
		t.Fatal("expected broker.Running() == false after Close")
	}
	if _, statErr := os.Lstat(sockPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected broker socket to be unlinked on Close, statErr=%v", statErr)
	}
}

func TestHostBrokerCrossAddonAndCrossPurposeAADRejection(t *testing.T) {
	cipher := newTestSecretCipher(t)
	sockDir := shortTempDir(t)

	brokerA, err := rpc.NewHostBrokerServer(rpc.HostBrokerConfig{
		AddonID:      "addon-alpha",
		SocketPath:   rpc.BrokerSocketPath(sockDir, "addon-alpha"),
		SecretCipher: cipher,
	})
	if err != nil {
		t.Fatalf("NewHostBrokerServer A: %v", err)
	}
	brokerB, err := rpc.NewHostBrokerServer(rpc.HostBrokerConfig{
		AddonID:      "addon-beta",
		SocketPath:   rpc.BrokerSocketPath(sockDir, "addon-beta"),
		SecretCipher: cipher,
	})
	if err != nil {
		t.Fatalf("NewHostBrokerServer B: %v", err)
	}
	if err := brokerA.Start(); err != nil {
		t.Fatalf("brokerA.Start: %v", err)
	}
	defer func() { _ = brokerA.Close() }()
	if err := brokerB.Start(); err != nil {
		t.Fatalf("brokerB.Start: %v", err)
	}
	defer func() { _ = brokerB.Close() }()

	clientA, err := addonrpc.DialHostBroker(context.Background(), brokerA.SocketPath())
	if err != nil {
		t.Fatalf("DialHostBroker A: %v", err)
	}
	defer func() { _ = clientA.Close() }()

	clientB, err := addonrpc.DialHostBroker(context.Background(), brokerB.SocketPath())
	if err != nil {
		t.Fatalf("DialHostBroker B: %v", err)
	}
	defer func() { _ = clientB.Close() }()

	ctx := context.Background()
	secret := []byte("ghcr_pat_super_secret_token")

	// Encrypt via Addon A for purpose "registry_auth".
	ct, err := clientA.EncryptSecret(ctx, "registry_auth", secret)
	if err != nil {
		t.Fatalf("EncryptSecret A: %v", err)
	}
	if bytes.Contains(ct, secret) {
		t.Fatal("ciphertext must not contain plaintext")
	}

	// Same addon + same purpose succeeds.
	pt, err := clientA.DecryptSecret(ctx, "registry_auth", ct)
	if err != nil {
		t.Fatalf("DecryptSecret A same purpose: %v", err)
	}
	if !bytes.Equal(pt, secret) {
		t.Fatalf("decrypted plaintext mismatch: got %q", string(pt))
	}

	// Cross-addon decryption MUST fail closed (Addon B cannot decrypt Addon A's ciphertext).
	if _, err := clientB.DecryptSecret(ctx, "registry_auth", ct); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-addon decrypt err=%v, want codes.PermissionDenied", err)
	}

	// Cross-purpose decryption by the SAME addon MUST fail closed.
	if _, err := clientA.DecryptSecret(ctx, "env_vars", ct); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-purpose decrypt err=%v, want codes.PermissionDenied", err)
	}

	// Tampered ciphertext MUST fail closed.
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := clientA.DecryptSecret(ctx, "registry_auth", tampered); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("tampered ciphertext decrypt err=%v, want codes.PermissionDenied", err)
	}
}

func TestHostBrokerRefusesOverwriteRegularFile(t *testing.T) {
	dir := shortTempDir(t)
	regularFile := filepath.Join(dir, "not-a-sock")
	if err := os.WriteFile(regularFile, []byte("keep-me"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	broker, err := rpc.NewHostBrokerServer(rpc.HostBrokerConfig{
		AddonID:    "docker-apps",
		SocketPath: regularFile,
	})
	if err != nil {
		t.Fatalf("NewHostBrokerServer: %v", err)
	}
	if err := broker.Start(); err == nil || !strings.Contains(err.Error(), "non-socket") {
		_ = broker.Close()
		t.Fatalf("expected non-socket refusal, got %v", err)
	}
	got, _ := os.ReadFile(regularFile)
	if string(got) != "keep-me" {
		t.Fatalf("regular file was altered: %q", string(got))
	}
}

func TestProxyAddonUIAssetHeadersAndSSEPreservation(t *testing.T) {
	manifest := sdk.AddonManifest{
		ID:      "ui-ext",
		Name:    "UI External",
		Version: "1.0.0",
		Tier:    sdk.TierOutOfProcess,
		Capabilities: sdk.CapabilitySpec{
			Routes: []string{"GET /ui/*", "GET /logs/stream", "GET /api-data"},
		},
	}
	manBytes, _ := json.Marshal(manifest)
	noStoreBytes, _ := json.Marshal(sdk.NoStoreCachePolicy())
	twoTierBytes, _ := json.Marshal(sdk.CachePolicy{
		Mode:              sdk.CachePolicyTwoTier,
		ImmutableSnapshot: true,
		KeyPrefix:         "addon:ui-ext:assets:v1:",
		HitTTL:            10 * time.Minute,
		MissTTL:           30 * time.Second,
		InvalidationTags:  []string{"addon:ui-ext:assets"},
		HTTPMaxAgeSeconds: 300,
	})

	mockClient := &mockAddonRPCClient{
		manifestResp: &addonv1.GetManifestResponse{
			ManifestJson: manBytes,
			Routes: []*addonv1.RouteDescriptor{
				{Method: http.MethodGet, Path: "/ui/entry.js", CachePolicyJson: noStoreBytes},
				{Method: http.MethodGet, Path: "/ui/cached.mjs", CachePolicyJson: twoTierBytes},
				{Method: http.MethodGet, Path: "/ui/spoofed.js", CachePolicyJson: noStoreBytes},
				{Method: http.MethodGet, Path: "/ui/index.html", CachePolicyJson: noStoreBytes},
				{Method: http.MethodGet, Path: "/ui/icon.svg", CachePolicyJson: noStoreBytes},
				{Method: http.MethodGet, Path: "/logs/stream", CachePolicyJson: noStoreBytes},
				{Method: http.MethodGet, Path: "/api-data", CachePolicyJson: noStoreBytes},
			},
		},
		httpHandler: func(req *addonv1.HTTPRequest) (*addonv1.HTTPResponse, error) {
			switch req.GetPath() {
			case "/ui/entry.js":
				return &addonv1.HTTPResponse{
					StatusCode: http.StatusOK,
					Headers: []*addonv1.HeaderValues{
						{Key: "Content-Type", Values: []string{"application/javascript; charset=utf-8"}},
						{Key: "Cache-Control", Values: []string{"public, max-age=9999"}},
						{Key: "Content-Security-Policy", Values: []string{"default-src * 'unsafe-inline'"}},
						{Key: "Strict-Transport-Security", Values: []string{"max-age=0"}},
						{Key: "Access-Control-Allow-Origin", Values: []string{"https://evil.example"}},
						{Key: "Access-Control-Allow-Credentials", Values: []string{"true"}},
						{Key: "X-Content-Type-Options", Values: []string{"allow-sniff"}},
					},
					Body: []byte("export function mount() {}\n"),
				}, nil
			case "/ui/cached.mjs":
				return &addonv1.HTTPResponse{
					StatusCode: http.StatusOK,
					Headers: []*addonv1.HeaderValues{
						{Key: "Content-Type", Values: []string{"application/javascript; charset=utf-8"}},
						{Key: "Cache-Control", Values: []string{"private, max-age=300"}},
					},
					Body: []byte("export const v = 1;\n"),
				}, nil
			case "/ui/spoofed.js":
				return &addonv1.HTTPResponse{
					StatusCode: http.StatusOK,
					Headers: []*addonv1.HeaderValues{
						{Key: "Content-Type", Values: []string{"text/html; charset=utf-8"}},
					},
					Body: []byte("<script>alert(1)</script>\n"),
				}, nil
			case "/ui/index.html":
				return &addonv1.HTTPResponse{
					StatusCode: http.StatusOK,
					Headers: []*addonv1.HeaderValues{
						{Key: "Content-Type", Values: []string{"text/html; charset=utf-8"}},
					},
					Body: []byte("<html><body><script>alert(1)</script></body></html>"),
				}, nil
			case "/ui/icon.svg":
				return &addonv1.HTTPResponse{
					StatusCode: http.StatusOK,
					Headers: []*addonv1.HeaderValues{
						{Key: "Content-Type", Values: []string{"image/svg+xml"}},
						{Key: "Content-Security-Policy", Values: []string{"script-src 'unsafe-inline'"}},
					},
					Body: []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
				}, nil
			case "/logs/stream":
				return &addonv1.HTTPResponse{
					StatusCode: http.StatusOK,
					Headers: []*addonv1.HeaderValues{
						{Key: "Content-Type", Values: []string{"text/event-stream"}},
					},
					Body: []byte("data: hello\n\n"),
				}, nil
			case "/api-data":
				return &addonv1.HTTPResponse{
					StatusCode: http.StatusOK,
					Headers: []*addonv1.HeaderValues{
						{Key: "Content-Type", Values: []string{"application/json"}},
						{Key: "Cache-Control", Values: []string{"public, max-age=3600"}},
						{Key: "Access-Control-Allow-Origin", Values: []string{"*"}},
						{Key: "Content-Security-Policy", Values: []string{"default-src *"}},
						{Key: "Strict-Transport-Security", Values: []string{"max-age=0"}},
						{Key: "X-Content-Type-Options", Values: []string{"bogus"}},
					},
					Body: []byte(`{"ok":true}`),
				}, nil
			default:
				return &addonv1.HTTPResponse{StatusCode: http.StatusNotFound}, nil
			}
		},
	}

	proxy, err := rpc.NewProxyAddon(context.Background(), rpc.ProxyConfig{
		Client: mockClient,
	})
	if err != nil {
		t.Fatalf("NewProxyAddon: %v", err)
	}
	handlers := make(map[string]http.HandlerFunc)
	for _, rt := range proxy.Routes() {
		handlers[rt.Path] = rt.Handler
	}

	// 1. Default /ui/entry.js preserves JS Content-Type, enforces nosniff + no-store,
	//    and strips addon-spoofed CSP/HSTS/CORS headers.
	rec := httptest.NewRecorder()
	handlers["/ui/entry.js"](rec, httptest.NewRequest(http.MethodGet, "/ui/entry.js", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /ui/entry.js code=%d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/javascript; charset=utf-8" {
		t.Fatalf("Content-Type=%q, want application/javascript; charset=utf-8", ct)
	}
	if nosniff := rec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q, want nosniff", nosniff)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("Cache-Control=%q, want no-store, max-age=0", cc)
	}
	for _, stripped := range []string{
		"Content-Security-Policy",
		"Strict-Transport-Security",
		"Access-Control-Allow-Origin",
		"Access-Control-Allow-Credentials",
	} {
		if got := rec.Header().Get(stripped); got != "" {
			t.Fatalf("forbidden addon header %q was not stripped: %q", stripped, got)
		}
	}

	// 2. TwoTier cached /ui/cached.mjs preserves Cache-Control, Content-Type, and nosniff.
	rec2 := httptest.NewRecorder()
	handlers["/ui/cached.mjs"](rec2, httptest.NewRequest(http.MethodGet, "/ui/cached.mjs", nil))
	if rec2.Header().Get("Content-Type") != "application/javascript; charset=utf-8" ||
		rec2.Header().Get("X-Content-Type-Options") != "nosniff" ||
		rec2.Header().Get("Cache-Control") != "private, max-age=300" {
		t.Fatalf("unexpected headers for /ui/cached.mjs: %v", rec2.Header())
	}

	// 3. Spoofed text/html on /ui/spoofed.js is unconditionally forced to application/javascript; charset=utf-8.
	rec3 := httptest.NewRecorder()
	handlers["/ui/spoofed.js"](rec3, httptest.NewRequest(http.MethodGet, "/ui/spoofed.js", nil))
	if ct := rec3.Header().Get("Content-Type"); ct != "application/javascript; charset=utf-8" {
		t.Fatalf("spoofed JS Content-Type=%q, want application/javascript; charset=utf-8", ct)
	}
	if nosniff := rec3.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q, want nosniff", nosniff)
	}

	// 4. Direct /ui/index.html text/html is downgraded to text/plain; charset=utf-8 to block same-origin XSS.
	recHTML := httptest.NewRecorder()
	handlers["/ui/index.html"](recHTML, httptest.NewRequest(http.MethodGet, "/ui/index.html", nil))
	if ct := recHTML.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("HTML /ui/index.html Content-Type=%q, want text/plain; charset=utf-8", ct)
	}
	if nosniff := recHTML.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q, want nosniff", nosniff)
	}

	// 5. /ui/icon.svg enforces sandbox CSP overriding addon CSP.
	recSVG := httptest.NewRecorder()
	handlers["/ui/icon.svg"](recSVG, httptest.NewRequest(http.MethodGet, "/ui/icon.svg", nil))
	if ct := recSVG.Header().Get("Content-Type"); ct != "image/svg+xml" {
		t.Fatalf("SVG Content-Type=%q, want image/svg+xml", ct)
	}
	if csp := recSVG.Header().Get("Content-Security-Policy"); csp != "default-src 'none'; sandbox" {
		t.Fatalf("SVG Content-Security-Policy=%q, want default-src 'none'; sandbox", csp)
	}
	if nosniff := recSVG.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q, want nosniff", nosniff)
	}

	// 6. SSE text/event-stream preserves Content-Type, enforces nosniff & no-store.
	rec4 := httptest.NewRecorder()
	handlers["/logs/stream"](rec4, httptest.NewRequest(http.MethodGet, "/logs/stream", nil))
	if ct := rec4.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("SSE Content-Type=%q, want text/event-stream", ct)
	}
	if cc := rec4.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("SSE Cache-Control=%q, want no-store, max-age=0", cc)
	}

	// 7. Standard API routes enforce no-store, nosniff, and strip spoofed security/CORS headers.
	recAPI := httptest.NewRecorder()
	handlers["/api-data"](recAPI, httptest.NewRequest(http.MethodGet, "/api-data", nil))
	if cc := recAPI.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("API Cache-Control=%q, want no-store, max-age=0", cc)
	}
	if nosniff := recAPI.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("API X-Content-Type-Options=%q, want nosniff", nosniff)
	}
	for _, stripped := range []string{"Access-Control-Allow-Origin", "Content-Security-Policy", "Strict-Transport-Security"} {
		if got := recAPI.Header().Get(stripped); got != "" {
			t.Fatalf("API route leaked forbidden header %q=%q", stripped, got)
		}
	}
}

const brokerClientTier2AddonMain = `package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
	"google.golang.org/grpc/status"
)

type brokerProbeAddon struct {
	mu           sync.Mutex
	host         sdk.HostServices
	broker       *addonrpc.HostBrokerClient
	envSock      string
	initSock     string
}

func (a *brokerProbeAddon) Manifest() sdk.AddonManifest {
	return sdk.AddonManifest{
		ID:             "broker-probe",
		Name:           "Broker Probe Addon",
		Version:        "1.0.0",
		Tier:           sdk.TierOutOfProcess,
		Description:    "Verifies HostBrokerService end-to-end",
		Author:         "Test",
		MinCoreVersion: "1.0.0",
		Capabilities: sdk.CapabilitySpec{
			Routes:   []string{"GET /probe"},
			AgentOps: []string{"docker.detect"},
		},
	}
}

func (a *brokerProbeAddon) Init(ctx context.Context, host sdk.HostServices) error {
	a.mu.Lock()
	a.host = host
	a.envSock = os.Getenv(addonrpc.EnvHostBrokerSocket)
	a.initSock = host.Config.GetString(addonrpc.ConfigKeyHostBrokerSocket, "")
	sock := addonrpc.HostBrokerSocketFromHost(host)
	a.mu.Unlock()

	if sock != "" {
		c, err := addonrpc.DialHostBroker(ctx, sock)
		if err != nil {
			return err
		}
		a.mu.Lock()
		a.broker = c
		a.mu.Unlock()
	}
	return nil
}

func (a *brokerProbeAddon) Start(context.Context) error { return nil }
func (a *brokerProbeAddon) Stop(context.Context) error {
	a.mu.Lock()
	b := a.broker
	a.broker = nil
	a.mu.Unlock()
	if b != nil {
		return b.Close()
	}
	return nil
}
func (a *brokerProbeAddon) Health(context.Context) sdk.HealthStatus {
	return sdk.HealthStatus{State: sdk.HealthHealthy, CheckedAt: time.Now().UTC()}
}

func (a *brokerProbeAddon) Routes() []sdk.RouteSpec {
	return []sdk.RouteSpec{
		{
			Method:      http.MethodGet,
			Path:        "/probe",
			CachePolicy: sdk.NoStoreCachePolicy(),
			Handler: func(w http.ResponseWriter, r *http.Request) {
				a.mu.Lock()
				b := a.broker
				envSock := a.envSock
				initSock := a.initSock
				a.mu.Unlock()

				nodes, err := b.ListNodes(r.Context())
				if err != nil {
					http.Error(w, "list nodes: "+err.Error(), http.StatusInternalServerError)
					return
				}
				allowedResp, err := b.InvokeAgentOp(r.Context(), addonrpc.BrokerAgentOpRequest{
					NodeID:  "local",
					OpName:  "docker.detect",
					Payload: []byte("{}"),
				})
				if err != nil {
					http.Error(w, "allowed op: "+err.Error(), http.StatusInternalServerError)
					return
				}
				_, deniedErr := b.InvokeAgentOp(r.Context(), addonrpc.BrokerAgentOpRequest{
					NodeID:  "local",
					OpName:  "docker.forbidden",
					Payload: []byte("{}"),
				})
				ct, err := b.EncryptSecret(r.Context(), "test-purpose", []byte("top-secret"))
				if err != nil {
					http.Error(w, "encrypt: "+err.Error(), http.StatusInternalServerError)
					return
				}
				pt, err := b.DecryptSecret(r.Context(), "test-purpose", ct)
				if err != nil {
					http.Error(w, "decrypt: "+err.Error(), http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"env_sock":     envSock,
					"init_sock":    initSock,
					"node_count":   len(nodes),
					"allowed_body": string(allowedResp.Payload),
					"denied_code":  status.Code(deniedErr).String(),
					"roundtrip":    string(pt),
				})
			},
		},
	}
}

func (a *brokerProbeAddon) SyncHooks() []sdk.SyncHookSpec               { return nil }
func (a *brokerProbeAddon) AsyncEvents() []sdk.AsyncEventSpec           { return nil }
func (a *brokerProbeAddon) WorkflowHandlers() []sdk.WorkflowHandlerSpec { return nil }
func (a *brokerProbeAddon) UISlots() []sdk.UISlotContribution           { return nil }

func main() {
	if err := addonrpc.RunMain(&brokerProbeAddon{}); err != nil {
		fmt.Fprintf(os.Stderr, "broker-probe error: %v\n", err)
		os.Exit(1)
	}
}
`

func TestLoadExternalAddonsAutoStartsAndCleansUpHostBroker(t *testing.T) {
	pub, priv, err := addons.GenerateTestKeyPair()
	if err != nil {
		t.Fatalf("GenerateTestKeyPair: %v", err)
	}
	verifier, err := addons.NewSignatureVerifier(map[string]ed25519.PublicKey{"k1": pub})
	if err != nil {
		t.Fatalf("NewSignatureVerifier: %v", err)
	}

	addonsDir := t.TempDir()
	runtimeDir := shortTempDir(t)
	bundleDir := filepath.Join(addonsDir, "broker-probe")
	if err := os.MkdirAll(bundleDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	srcDir := filepath.Join(t.TempDir(), "cmd")
	_ = os.MkdirAll(srcDir, 0o755)
	mainFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(mainFile, []byte(brokerClientTier2AddonMain), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	binPath := filepath.Join(bundleDir, "addon-broker-probe")
	buildCmd := exec.Command("go", "build", "-o", binPath, mainFile)
	buildCmd.Dir = findRepoRoot(t)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build broker-probe addon: %v\n%s", err, string(out))
	}

	manifest := rpc.BundleManifest{
		ID:             "broker-probe",
		Name:           "Broker Probe Addon",
		Version:        "1.0.0",
		Tier:           sdk.TierOutOfProcess,
		Description:    "Verifies HostBrokerService end-to-end",
		Author:         "Test",
		MinCoreVersion: "1.0.0",
		Binary:         "addon-broker-probe",
		// Attempt to spoof PANEL_HOST_BROKER_SOCKET via bundle env; supervisor MUST block override.
		Env: map[string]string{
			addonrpc.EnvHostBrokerSocket: "/tmp/spoofed.sock",
		},
		Capabilities: sdk.CapabilitySpec{
			Routes:   []string{"GET /probe"},
			AgentOps: []string{"docker.detect"},
		},
	}
	raw, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(filepath.Join(bundleDir, rpc.BundleManifestFile), raw, 0o644); err != nil {
		t.Fatalf("WriteFile addon.json: %v", err)
	}
	if _, err := rpc.SignBundle(bundleDir, priv, "k1"); err != nil {
		t.Fatalf("SignBundle: %v", err)
	}

	invoker := &recordingAgentOpInvoker{
		unaryResp: rpc.AgentOpResult{Payload: []byte(`{"detected":true}`)},
	}
	lister := staticNodeLister{
		nodes: []rpc.BrokerNode{{ID: "local", Hostname: "panel", IsLocal: true}},
	}
	cipher := newTestSecretCipher(t)

	ctx := context.Background()
	loadRes, err := rpc.LoadExternalAddons(ctx, addonsDir, rpc.LoadOptions{
		Verifier:     verifier,
		RuntimeDir:   runtimeDir,
		AgentInvoker: invoker,
		NodeLister:   lister,
		SecretCipher: cipher,
	})
	if err != nil {
		t.Fatalf("LoadExternalAddons: %v", err)
	}
	if len(loadRes.Addons) != 1 || len(loadRes.Rejected) != 0 {
		t.Fatalf("unexpected load result: addons=%d rejected=%+v", len(loadRes.Addons), loadRes.Rejected)
	}
	proxy := loadRes.Addons[0]
	t.Cleanup(func() { _ = proxy.ShutdownProcess(context.Background()) })

	brokerSock := proxy.HostBrokerSocketPath()
	if brokerSock == "" || !strings.HasPrefix(filepath.Base(brokerSock), "b-") || !strings.HasSuffix(brokerSock, ".sock") {
		t.Fatalf("unexpected broker socket path: %q", brokerSock)
	}
	info, err := os.Lstat(brokerSock)
	if err != nil {
		t.Fatalf("Lstat broker socket: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("broker socket mode = %04o, want 0600", info.Mode().Perm())
	}

	// Init & Start proxy so the external daemon receives both PANEL_HOST_BROKER_SOCKET and InitRequest.host_broker_socket.
	if err := proxy.Init(ctx, sdk.HostServices{AddonID: "broker-probe", Config: sdk.NewMapConfig(nil)}); err != nil {
		t.Fatalf("proxy.Init: %v", err)
	}
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}

	var probeHandler http.HandlerFunc
	for _, rt := range proxy.Routes() {
		if rt.Path == "/probe" {
			probeHandler = rt.Handler
		}
	}
	if probeHandler == nil {
		t.Fatal("missing /probe route")
	}

	rec := httptest.NewRecorder()
	probeHandler(rec, httptest.NewRequest(http.MethodGet, "/probe", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /probe code=%d body=%s", rec.Code, rec.Body.String())
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal /probe: %v", err)
	}
	if body["env_sock"] != brokerSock {
		t.Fatalf("env_sock=%q want %q (spoofed bundle env must not override)", body["env_sock"], brokerSock)
	}
	if body["init_sock"] != brokerSock {
		t.Fatalf("init_sock=%q want %q", body["init_sock"], brokerSock)
	}
	if body["node_count"] != float64(1) {
		t.Fatalf("node_count=%v want 1", body["node_count"])
	}
	if body["allowed_body"] != `{"detected":true}` {
		t.Fatalf("allowed_body=%v want {\"detected\":true}", body["allowed_body"])
	}
	if body["denied_code"] != codes.PermissionDenied.String() {
		t.Fatalf("denied_code=%v want PermissionDenied", body["denied_code"])
	}
	if body["roundtrip"] != "top-secret" {
		t.Fatalf("roundtrip=%v want top-secret", body["roundtrip"])
	}

	// Stop (simulating Registry.Disable / Registry.Uninstall) MUST close & unlink broker socket.
	if err := proxy.Stop(ctx); err != nil {
		t.Fatalf("proxy.Stop: %v", err)
	}
	if _, statErr := os.Lstat(brokerSock); !os.IsNotExist(statErr) {
		t.Fatalf("expected broker socket to be removed after Stop, statErr=%v", statErr)
	}

	// Re-enabling via Start MUST restart the 0600 broker socket and restore full broker access.
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start after Stop: %v", err)
	}
	infoAfter, err := os.Lstat(brokerSock)
	if err != nil {
		t.Fatalf("Lstat broker socket after restart: %v", err)
	}
	if infoAfter.Mode().Perm() != 0o600 {
		t.Fatalf("restarted broker socket mode = %04o, want 0600", infoAfter.Mode().Perm())
	}
	recAfter := httptest.NewRecorder()
	probeHandler(recAfter, httptest.NewRequest(http.MethodGet, "/probe", nil))
	if recAfter.Code != http.StatusOK {
		t.Fatalf("GET /probe after Stop->Start code=%d body=%s", recAfter.Code, recAfter.Body.String())
	}

	// ShutdownProcess MUST stop daemon AND close + unlink the broker socket.
	if err := proxy.ShutdownProcess(ctx); err != nil {
		t.Fatalf("ShutdownProcess: %v", err)
	}
	if _, statErr := os.Lstat(brokerSock); !os.IsNotExist(statErr) {
		t.Fatalf("expected broker socket to be removed after ShutdownProcess, statErr=%v", statErr)
	}
}

type slowHTTPAgentClient struct {
	addonv1.AddonServiceClient
	manifestJSON []byte
	httpDelay    time.Duration
	healthDelay  time.Duration
}

func (c *slowHTTPAgentClient) GetManifest(_ context.Context, _ *addonv1.GetManifestRequest, _ ...grpc.CallOption) (*addonv1.GetManifestResponse, error) {
	return &addonv1.GetManifestResponse{
		ManifestJson: c.manifestJSON,
		Routes: []*addonv1.RouteDescriptor{
			{Method: http.MethodPost, Path: "/slow-op", RequiredPermission: "apps:write"},
		},
	}, nil
}

func (c *slowHTTPAgentClient) GetUISlots(_ context.Context, _ *addonv1.GetUISlotsRequest, _ ...grpc.CallOption) (*addonv1.GetUISlotsResponse, error) {
	return &addonv1.GetUISlotsResponse{}, nil
}

func (c *slowHTTPAgentClient) Health(ctx context.Context, _ *addonv1.HealthRequest, _ ...grpc.CallOption) (*addonv1.HealthResponse, error) {
	select {
	case <-time.After(c.healthDelay):
		return &addonv1.HealthResponse{State: string(sdk.HealthHealthy), Message: "ok"}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *slowHTTPAgentClient) HandleHTTP(ctx context.Context, _ *addonv1.HTTPRequest, _ ...grpc.CallOption) (*addonv1.HTTPResponse, error) {
	select {
	case <-time.After(c.httpDelay):
		return &addonv1.HTTPResponse{
			StatusCode: http.StatusOK,
			Body:       []byte(`{"ok":true}`),
		}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestProxyAddonHTTPRPCTimeoutIndependentFromControlRPCTimeout(t *testing.T) {
	manifest := sdk.AddonManifest{
		ID:             "slow-http-addon",
		Name:           "Slow HTTP Addon",
		Version:        "1.0.0",
		Tier:           sdk.TierOutOfProcess,
		MinCoreVersion: "1.0.0",
		Capabilities: sdk.CapabilitySpec{
			Permissions: []string{"apps:write"},
			Routes:      []string{"POST /slow-op"},
		},
	}
	rawManifest, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}

	client := &slowHTTPAgentClient{
		manifestJSON: rawManifest,
		httpDelay:    120 * time.Millisecond,
		healthDelay:  120 * time.Millisecond,
	}

	proxy, err := rpc.NewProxyAddon(context.Background(), rpc.ProxyConfig{
		Client:         client,
		RPCTimeout:     50 * time.Millisecond,
		HTTPRPCTimeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewProxyAddon: %v", err)
	}

	// Control RPC (Health) must still respect the fast RPCTimeout (50ms < 120ms delay).
	h := proxy.Health(context.Background())
	if h.State != sdk.HealthDegraded {
		t.Fatalf("Health state = %q, want degraded after fast RPCTimeout", h.State)
	}

	// Proxied HandleHTTP must respect the longer HTTPRPCTimeout (500ms > 120ms delay).
	routes := proxy.Routes()
	if len(routes) != 1 {
		t.Fatalf("len(routes) = %d, want 1", len(routes))
	}
	rec := httptest.NewRecorder()
	routes[0].Handler(rec, httptest.NewRequest(http.MethodPost, "/slow-op", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /slow-op code = %d body = %s, want 200", rec.Code, rec.Body.String())
	}

	// Default config (both unset) must allow HTTP calls well beyond short test delays.
	defaultProxy, err := rpc.NewProxyAddon(context.Background(), rpc.ProxyConfig{Client: client})
	if err != nil {
		t.Fatalf("NewProxyAddon defaults: %v", err)
	}
	defRec := httptest.NewRecorder()
	defaultProxy.Routes()[0].Handler(defRec, httptest.NewRequest(http.MethodPost, "/slow-op", nil))
	if defRec.Code != http.StatusOK {
		t.Fatalf("default POST /slow-op code = %d body = %s, want 200", defRec.Code, defRec.Body.String())
	}
}
