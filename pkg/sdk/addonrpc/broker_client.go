package addonrpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	addonv1 "github.com/hosting-panel/hosting-panel/gen/addon/v1"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

const (
	// DefaultBrokerCallTimeout bounds HostBrokerService RPCs when the caller supplies
	// neither an explicit Request.Timeout nor a context deadline.
	DefaultBrokerCallTimeout = 30 * time.Second
	// MaxBrokerCallTimeout is the hard upper bound enforced on HostBrokerService RPC timeouts.
	MaxBrokerCallTimeout = 10 * time.Minute

	brokerGRPCFrameHeadroom = 64 << 10 // 64 KiB envelope headroom so exact 4 MiB payloads fit cleanly.
)

// BrokerNodeInfo describes a managed Linux node returned by HostBrokerService.ListNodes.
type BrokerNodeInfo struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	Address  string `json:"address"`
	Status   string `json:"status"`
	OSInfo   string `json:"os_info"`
	IsLocal  bool   `json:"is_local"`
}

// BrokerAgentOpRequest configures an InvokeAgentOp or StreamAgentOp call over HostBrokerService.
type BrokerAgentOpRequest struct {
	NodeID   string
	OpName   string
	Payload  []byte
	Timeout  time.Duration
	Metadata map[string]string
}

// BrokerAgentOpResponse carries the unary response returned by HostBrokerService.InvokeAgentOp.
type BrokerAgentOpResponse struct {
	Payload  []byte
	Metadata map[string]string
}

// BrokerAgentOpChunk represents one streamed chunk emitted by HostBrokerService.StreamAgentOp.
type BrokerAgentOpChunk struct {
	Data   []byte
	Stream string // "stdout", "stderr", or "status"
	EOF    bool
	Error  string
}

// HostBrokerClient is a reusable, concurrency-safe gRPC client for calling the
// panel host's per-addon capability-enforced HostBrokerService over a 0600 Unix socket.
type HostBrokerClient struct {
	conn           *grpc.ClientConn
	client         addonv1.HostBrokerServiceClient
	defaultTimeout time.Duration
}

// HostBrokerSocketFromHost resolves the HostBrokerService Unix socket path from
// HostServices.Config (falling back to PANEL_HOST_BROKER_SOCKET).
func HostBrokerSocketFromHost(host sdk.HostServices) string {
	if host.Config != nil {
		if v := strings.TrimSpace(host.Config.GetString(ConfigKeyHostBrokerSocket, "")); v != "" {
			return v
		}
	}
	return strings.TrimSpace(os.Getenv(EnvHostBrokerSocket))
}

// DialHostBroker opens a HostBrokerClient connected to the per-addon 0600 Unix domain socket.
func DialHostBroker(ctx context.Context, socketPath string) (*HostBrokerClient, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	cleanSock, err := normalizeBrokerSocketPath(socketPath)
	if err != nil {
		return nil, err
	}

	maxFrame := DefaultMaxMessageBytes + brokerGRPCFrameHeadroom
	conn, err := grpc.NewClient(
		"passthrough:///unix",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(maxFrame),
			grpc.MaxCallSendMsgSize(maxFrame),
		),
		grpc.WithContextDialer(func(dialCtx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dialCtx, "unix", cleanSock)
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("addonrpc: dial host broker %q: %w", cleanSock, err)
	}

	return &HostBrokerClient{
		conn:           conn,
		client:         addonv1.NewHostBrokerServiceClient(conn),
		defaultTimeout: DefaultBrokerCallTimeout,
	}, nil
}

// NewHostBrokerClient wraps an existing addonv1.HostBrokerServiceClient (useful for tests).
func NewHostBrokerClient(client addonv1.HostBrokerServiceClient) *HostBrokerClient {
	return &HostBrokerClient{
		client:         client,
		defaultTimeout: DefaultBrokerCallTimeout,
	}
}

// Close closes the underlying gRPC client connection. Safe to call multiple times or on nil.
func (c *HostBrokerClient) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// InvokeAgentOp invokes a capability-authorized unary node-agent operation via the host broker.
func (c *HostBrokerClient) InvokeAgentOp(ctx context.Context, req BrokerAgentOpRequest) (BrokerAgentOpResponse, error) {
	if c == nil || c.client == nil {
		return BrokerAgentOpResponse{}, status.Error(codes.FailedPrecondition, "addonrpc: host broker client is not initialized")
	}
	opName := strings.TrimSpace(req.OpName)
	if opName == "" {
		return BrokerAgentOpResponse{}, status.Error(codes.InvalidArgument, "addonrpc: agent op_name is required")
	}
	if len(req.Payload) > DefaultMaxMessageBytes {
		return BrokerAgentOpResponse{}, status.Errorf(codes.ResourceExhausted, "addonrpc: payload exceeds %d bytes", DefaultMaxMessageBytes)
	}
	if req.Timeout < 0 {
		return BrokerAgentOpResponse{}, status.Error(codes.InvalidArgument, "addonrpc: timeout must be non-negative")
	}

	callCtx, cancel, reqTimeoutMS := c.boundContext(ctx, req.Timeout)
	defer cancel()

	protoReq := &addonv1.BrokerAgentOpRequest{
		NodeId:    strings.TrimSpace(req.NodeID),
		OpName:    opName,
		Payload:   append([]byte(nil), req.Payload...),
		TimeoutMs: reqTimeoutMS,
		Metadata:  cloneStringMap(req.Metadata),
	}

	resp, err := c.client.InvokeAgentOp(callCtx, protoReq)
	if err != nil {
		return BrokerAgentOpResponse{}, err
	}
	return BrokerAgentOpResponse{
		Payload:  append([]byte(nil), resp.GetPayload()...),
		Metadata: cloneStringMap(resp.GetMetadata()),
	}, nil
}

// InvokeAgentOpJSON marshals reqBody as JSON (or `{}` if nil), invokes InvokeAgentOp,
// and unmarshals the JSON response into respOut when respOut is non-nil.
func (c *HostBrokerClient) InvokeAgentOpJSON(
	ctx context.Context,
	nodeID string,
	opName string,
	reqBody any,
	respOut any,
	timeout time.Duration,
) error {
	payload := []byte("{}")
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("addonrpc: marshal request for %q: %w", opName, err)
		}
		payload = encoded
	}
	res, err := c.InvokeAgentOp(ctx, BrokerAgentOpRequest{
		NodeID:  nodeID,
		OpName:  opName,
		Payload: payload,
		Timeout: timeout,
		Metadata: map[string]string{
			"content_type": "application/json",
		},
	})
	if err != nil {
		return err
	}
	if respOut != nil && len(res.Payload) > 0 {
		if err := json.Unmarshal(res.Payload, respOut); err != nil {
			return fmt.Errorf("addonrpc: unmarshal response for %q: %w", opName, err)
		}
	}
	return nil
}

// StreamAgentOp invokes a capability-authorized streaming node-agent operation via the host broker
// and delivers each chunk sequentially to onChunk until EOF, cancellation, or error.
func (c *HostBrokerClient) StreamAgentOp(
	ctx context.Context,
	req BrokerAgentOpRequest,
	onChunk func(BrokerAgentOpChunk) error,
) error {
	if c == nil || c.client == nil {
		return status.Error(codes.FailedPrecondition, "addonrpc: host broker client is not initialized")
	}
	opName := strings.TrimSpace(req.OpName)
	if opName == "" {
		return status.Error(codes.InvalidArgument, "addonrpc: agent op_name is required")
	}
	if len(req.Payload) > DefaultMaxMessageBytes {
		return status.Errorf(codes.ResourceExhausted, "addonrpc: payload exceeds %d bytes", DefaultMaxMessageBytes)
	}
	if req.Timeout < 0 {
		return status.Error(codes.InvalidArgument, "addonrpc: timeout must be non-negative")
	}

	callCtx, cancel, reqTimeoutMS := c.boundContext(ctx, req.Timeout)
	defer cancel()

	protoReq := &addonv1.BrokerAgentOpRequest{
		NodeId:    strings.TrimSpace(req.NodeID),
		OpName:    opName,
		Payload:   append([]byte(nil), req.Payload...),
		TimeoutMs: reqTimeoutMS,
		Metadata:  cloneStringMap(req.Metadata),
	}

	stream, err := c.client.StreamAgentOp(callCtx, protoReq)
	if err != nil {
		return err
	}

	for {
		chunk, recvErr := stream.Recv()
		if errors.Is(recvErr, io.EOF) {
			return nil
		}
		if recvErr != nil {
			return recvErr
		}
		if onChunk != nil {
			out := BrokerAgentOpChunk{
				Data:   append([]byte(nil), chunk.GetData()...),
				Stream: chunk.GetStream(),
				EOF:    chunk.GetEof(),
				Error:  chunk.GetError(),
			}
			if cbErr := onChunk(out); cbErr != nil {
				return cbErr
			}
		}
	}
}

// ListNodes returns the managed nodes visible through the host broker.
func (c *HostBrokerClient) ListNodes(ctx context.Context) ([]BrokerNodeInfo, error) {
	if c == nil || c.client == nil {
		return nil, status.Error(codes.FailedPrecondition, "addonrpc: host broker client is not initialized")
	}
	callCtx, cancel, _ := c.boundContext(ctx, 0)
	defer cancel()

	resp, err := c.client.ListNodes(callCtx, &addonv1.BrokerListNodesRequest{})
	if err != nil {
		return nil, err
	}

	in := resp.GetNodes()
	out := make([]BrokerNodeInfo, 0, len(in))
	for _, n := range in {
		if n == nil {
			continue
		}
		out = append(out, BrokerNodeInfo{
			ID:       n.GetId(),
			Hostname: n.GetHostname(),
			Address:  n.GetAddress(),
			Status:   n.GetStatus(),
			OSInfo:   n.GetOsInfo(),
			IsLocal:  n.GetIsLocal(),
		})
	}
	return out, nil
}

// EncryptSecret encrypts plaintext under the panel's KEK bound to this addon and purpose.
func (c *HostBrokerClient) EncryptSecret(ctx context.Context, purpose string, plaintext []byte) ([]byte, error) {
	if c == nil || c.client == nil {
		return nil, status.Error(codes.FailedPrecondition, "addonrpc: host broker client is not initialized")
	}
	purpose = strings.TrimSpace(purpose)
	if purpose == "" {
		return nil, status.Error(codes.InvalidArgument, "addonrpc: secret purpose is required")
	}
	if len(plaintext) > DefaultMaxMessageBytes {
		return nil, status.Errorf(codes.ResourceExhausted, "addonrpc: plaintext exceeds %d bytes", DefaultMaxMessageBytes)
	}

	callCtx, cancel, _ := c.boundContext(ctx, 0)
	defer cancel()

	resp, err := c.client.EncryptSecret(callCtx, &addonv1.BrokerEncryptRequest{
		Purpose:   purpose,
		Plaintext: append([]byte(nil), plaintext...),
	})
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), resp.GetCiphertext()...), nil
}

// DecryptSecret authenticates and decrypts ciphertext previously sealed for this addon and purpose.
func (c *HostBrokerClient) DecryptSecret(ctx context.Context, purpose string, ciphertext []byte) ([]byte, error) {
	if c == nil || c.client == nil {
		return nil, status.Error(codes.FailedPrecondition, "addonrpc: host broker client is not initialized")
	}
	purpose = strings.TrimSpace(purpose)
	if purpose == "" {
		return nil, status.Error(codes.InvalidArgument, "addonrpc: secret purpose is required")
	}
	if len(ciphertext) == 0 {
		return nil, status.Error(codes.InvalidArgument, "addonrpc: ciphertext is required")
	}
	if len(ciphertext) > DefaultMaxMessageBytes+brokerGRPCFrameHeadroom {
		return nil, status.Errorf(codes.ResourceExhausted, "addonrpc: ciphertext exceeds maximum size")
	}

	callCtx, cancel, _ := c.boundContext(ctx, 0)
	defer cancel()

	resp, err := c.client.DecryptSecret(callCtx, &addonv1.BrokerDecryptRequest{
		Purpose:    purpose,
		Ciphertext: append([]byte(nil), ciphertext...),
	})
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), resp.GetPlaintext()...), nil
}

func (c *HostBrokerClient) boundContext(ctx context.Context, explicitTimeout time.Duration) (context.Context, context.CancelFunc, int64) {
	if ctx == nil {
		ctx = context.Background()
	}
	eff := explicitTimeout
	var reqTimeoutMS int64
	if eff > 0 {
		if eff > MaxBrokerCallTimeout {
			eff = MaxBrokerCallTimeout
		}
		reqTimeoutMS = eff.Milliseconds()
		if reqTimeoutMS <= 0 {
			reqTimeoutMS = 1
		}
		callCtx, cancel := context.WithTimeout(ctx, eff)
		return callCtx, cancel, reqTimeoutMS
	}

	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining > MaxBrokerCallTimeout {
			callCtx, cancel := context.WithTimeout(ctx, MaxBrokerCallTimeout)
			return callCtx, cancel, 0
		}
		return ctx, func() {}, 0
	}

	fallback := c.defaultTimeout
	if fallback <= 0 {
		fallback = DefaultBrokerCallTimeout
	}
	if fallback > MaxBrokerCallTimeout {
		fallback = MaxBrokerCallTimeout
	}
	callCtx, cancel := context.WithTimeout(ctx, fallback)
	return callCtx, cancel, 0
}

func normalizeBrokerSocketPath(socketPath string) (string, error) {
	trimmed := strings.TrimSpace(socketPath)
	if trimmed == "" {
		return "", errors.New("addonrpc: host broker socket path must not be empty")
	}
	trimmed = strings.TrimPrefix(trimmed, "unix://")
	if trimmed == "" {
		return "", errors.New("addonrpc: host broker socket path must not be empty")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return "", errors.New("addonrpc: host broker socket path contains forbidden control characters")
		}
	}
	return filepath.Clean(trimmed), nil
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	maps.Copy(out, in)
	return out
}
