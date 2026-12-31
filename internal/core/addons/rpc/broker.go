package rpc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	addonv1 "github.com/hosting-panel/hosting-panel/gen/addon/v1"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// DefaultBrokerOpTimeout bounds HostBrokerService agent calls when neither request
	// timeout_ms nor caller deadline is provided.
	DefaultBrokerOpTimeout = 2 * time.Minute
	// MaxBrokerOpTimeout is the hard upper bound enforced by HostBrokerServer on agent calls.
	MaxBrokerOpTimeout = 10 * time.Minute
	// MaxBrokerPayloadBytes caps request, response, and streamed chunk payloads at 4 MiB.
	MaxBrokerPayloadBytes = addonrpc.DefaultMaxMessageBytes

	brokerGRPCFrameHeadroom = 64 << 10 // 64 KiB envelope headroom so exact 4 MiB payloads fit cleanly.
	brokerStopGraceTimeout  = 2 * time.Second
	brokerSecretEnvelopeTag = "HPB1"
	maxSecretPurposeLen     = 128
	maxSunPathSafeLen       = 104
)

// AgentOpResult carries the unary response payload and optional metadata returned by
// a target node-agent's AgentAddonService.InvokeAddonOp RPC.
type AgentOpResult struct {
	Payload  []byte
	Metadata map[string]string
}

// AgentOpChunk represents one streamed chunk returned by a target node-agent's
// AgentAddonService.StreamAddonOp RPC.
type AgentOpChunk struct {
	Data   []byte
	Stream string // "stdout", "stderr", or "status"
	EOF    bool
	Error  string
}

// AgentOpInvoker dispatches capability-authorized addon operations from the per-addon
// HostBrokerServer to the target node-agent's AgentAddonService.
type AgentOpInvoker interface {
	InvokeAddonOp(
		ctx context.Context,
		nodeID string,
		addonID string,
		opName string,
		payload []byte,
		metadata map[string]string,
	) (AgentOpResult, error)

	StreamAddonOp(
		ctx context.Context,
		nodeID string,
		addonID string,
		opName string,
		payload []byte,
		metadata map[string]string,
		emit func(AgentOpChunk) error,
	) error
}

// BrokerNode describes a managed host node visible to an addon via HostBrokerService.ListNodes.
type BrokerNode struct {
	ID       string
	Hostname string
	Address  string
	Status   string
	OSInfo   string
	IsLocal  bool
}

// NodeLister returns the managed nodes visible through HostBrokerService.ListNodes.
type NodeLister interface {
	ListBrokerNodes(ctx context.Context) ([]BrokerNode, error)
}

// SecretCipher provides per-addon, per-purpose authenticated encryption and decryption
// with strict AAD binding ("addon:" + addonID + ":" + purpose).
type SecretCipher interface {
	EncryptForAddon(ctx context.Context, addonID, purpose string, plaintext []byte) ([]byte, error)
	DecryptForAddon(ctx context.Context, addonID, purpose string, ciphertext []byte) ([]byte, error)
}

// encryptorSecretCipher wraps the platform AES-256-GCM *crypto.Encryptor and binds an
// authenticated AAD header ("addon:" + addonID + ":" + purpose) inside the sealed envelope
// so addon A can never decrypt addon B's ciphertext or cross-purpose ciphertext.
type encryptorSecretCipher struct {
	enc *crypto.Encryptor
}

// NewEncryptorSecretCipher wraps enc into a SecretCipher enforcing strict per-addon and
// per-purpose AAD binding ("addon:" + addonID + ":" + purpose).
func NewEncryptorSecretCipher(enc *crypto.Encryptor) SecretCipher {
	if enc == nil {
		return nil
	}
	return &encryptorSecretCipher{enc: enc}
}

func (c *encryptorSecretCipher) EncryptForAddon(_ context.Context, addonID, purpose string, plaintext []byte) ([]byte, error) {
	if c == nil || c.enc == nil {
		return nil, errors.New("addonrpc: secret encryptor is not initialized")
	}
	aad, err := buildSecretAAD(addonID, purpose)
	if err != nil {
		return nil, err
	}

	aadBytes := []byte(aad)
	envelope := make([]byte, 4+4+len(aadBytes)+len(plaintext))
	copy(envelope[0:4], brokerSecretEnvelopeTag)
	binary.BigEndian.PutUint32(envelope[4:8], uint32(len(aadBytes)))
	copy(envelope[8:8+len(aadBytes)], aadBytes)
	copy(envelope[8+len(aadBytes):], plaintext)

	return c.enc.Encrypt(envelope)
}

func (c *encryptorSecretCipher) DecryptForAddon(_ context.Context, addonID, purpose string, ciphertext []byte) ([]byte, error) {
	if c == nil || c.enc == nil {
		return nil, errors.New("addonrpc: secret encryptor is not initialized")
	}
	expectedAAD, err := buildSecretAAD(addonID, purpose)
	if err != nil {
		return nil, err
	}

	envelope, err := c.enc.Decrypt(ciphertext)
	if err != nil {
		return nil, crypto.ErrDecryptionFailed
	}
	if len(envelope) < 8 || string(envelope[0:4]) != brokerSecretEnvelopeTag {
		return nil, crypto.ErrDecryptionFailed
	}
	aadLen := binary.BigEndian.Uint32(envelope[4:8])
	if uint64(aadLen) > uint64(len(envelope)-8) {
		return nil, crypto.ErrDecryptionFailed
	}
	aadEnd := 8 + int(aadLen)
	embeddedAAD := envelope[8:aadEnd]
	if subtle.ConstantTimeCompare(embeddedAAD, []byte(expectedAAD)) != 1 {
		return nil, crypto.ErrDecryptionFailed
	}
	pt := make([]byte, len(envelope)-aadEnd)
	copy(pt, envelope[aadEnd:])
	return pt, nil
}

func buildSecretAAD(addonID, purpose string) (string, error) {
	addonID = strings.TrimSpace(addonID)
	if !sdk.IsValidAddonID(addonID) {
		return "", fmt.Errorf("addonrpc: invalid addon id %q for secret AAD", addonID)
	}
	purpose, err := validateSecretPurpose(purpose)
	if err != nil {
		return "", err
	}
	return "addon:" + addonID + ":" + purpose, nil
}

func validateSecretPurpose(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", errors.New("secret purpose must not be empty")
	}
	if len(p) > maxSecretPurposeLen {
		return "", fmt.Errorf("secret purpose exceeds %d characters", maxSecretPurposeLen)
	}
	if hasBrokerControlChars(p) {
		return "", errors.New("secret purpose contains forbidden control characters")
	}
	return p, nil
}

// BrokerSocketPath returns a deterministic short Unix socket path (<RuntimeDir>/b-<shortHash>.sock)
// that stays comfortably below Linux's 108-byte sockaddr_un sun_path limit.
func BrokerSocketPath(runtimeDir, addonID string) string {
	sum := sha256.Sum256([]byte(addonID))
	return filepath.Join(runtimeDir, "b-"+hex.EncodeToString(sum[:6])+".sock")
}

// HostBrokerConfig configures a per-addon capability-enforced HostBrokerServer.
type HostBrokerConfig struct {
	AddonID         string
	AllowedAgentOps []string
	SocketPath      string
	AgentInvoker    AgentOpInvoker
	NodeLister      NodeLister
	SecretCipher    SecretCipher
	MaxPayloadBytes int
	DefaultTimeout  time.Duration
	MaxTimeout      time.Duration
	Logger          *slog.Logger
}

// HostBrokerServer hosts addonv1.HostBrokerService over a dedicated per-addon 0600 Unix
// domain socket, enforcing signed manifest.Capabilities.AgentOps fail-closed and binding
// addon identity strictly to the per-addon listener.
type HostBrokerServer struct {
	addonv1.UnimplementedHostBrokerServiceServer

	addonID         string
	socketPath      string
	allowedOps      map[string]struct{}
	invoker         AgentOpInvoker
	nodeLister      NodeLister
	cipher          SecretCipher
	maxPayloadBytes int
	defaultTimeout  time.Duration
	maxTimeout      time.Duration
	logger          *slog.Logger

	mu         sync.Mutex
	running    bool
	ln         net.Listener
	grpcServer *grpc.Server
	serveDone  chan struct{}
}

// NewHostBrokerServer validates cfg and returns a HostBrokerServer ready for Start().
func NewHostBrokerServer(cfg HostBrokerConfig) (*HostBrokerServer, error) {
	addonID := strings.TrimSpace(cfg.AddonID)
	if !sdk.IsValidAddonID(addonID) {
		return nil, fmt.Errorf("addonrpc: host broker requires valid addon id, got %q", cfg.AddonID)
	}
	sockPath := strings.TrimSpace(cfg.SocketPath)
	if sockPath == "" {
		return nil, errors.New("addonrpc: host broker socket path must not be empty")
	}
	cleanSock := filepath.Clean(sockPath)
	if len(cleanSock) >= maxSunPathSafeLen {
		return nil, fmt.Errorf("addonrpc: host broker socket path %q exceeds safe sun_path limit (%d >= %d)", cleanSock, len(cleanSock), maxSunPathSafeLen)
	}

	maxPayload := cfg.MaxPayloadBytes
	if maxPayload <= 0 {
		maxPayload = MaxBrokerPayloadBytes
	}
	if maxPayload > MaxBrokerPayloadBytes {
		maxPayload = MaxBrokerPayloadBytes
	}

	maxTimeout := cfg.MaxTimeout
	if maxTimeout <= 0 || maxTimeout > MaxBrokerOpTimeout {
		maxTimeout = MaxBrokerOpTimeout
	}
	defaultTimeout := cfg.DefaultTimeout
	if defaultTimeout <= 0 {
		defaultTimeout = DefaultBrokerOpTimeout
	}
	if defaultTimeout > maxTimeout {
		defaultTimeout = maxTimeout
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	allowed := make(map[string]struct{}, len(cfg.AllowedAgentOps))
	for _, op := range cfg.AllowedAgentOps {
		trimmed := strings.TrimSpace(op)
		if trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}

	return &HostBrokerServer{
		addonID:         addonID,
		socketPath:      cleanSock,
		allowedOps:      allowed,
		invoker:         cfg.AgentInvoker,
		nodeLister:      cfg.NodeLister,
		cipher:          cfg.SecretCipher,
		maxPayloadBytes: maxPayload,
		defaultTimeout:  defaultTimeout,
		maxTimeout:      maxTimeout,
		logger:          logger,
	}, nil
}

// AddonID returns the verified addon ID bound to this broker instance.
func (s *HostBrokerServer) AddonID() string { return s.addonID }

// SocketPath returns the 0600 Unix domain socket path where this broker listens.
func (s *HostBrokerServer) SocketPath() string { return s.socketPath }

// Running reports whether the broker's Unix socket listener and gRPC server are active.
func (s *HostBrokerServer) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// Start atomically publishes a 0600 Unix domain socket (temp-bind + chmod 0600 + os.Rename,
// identical to ServeUnix) and begins serving HostBrokerService in the background.
// Safe to call idempotently when already running.
func (s *HostBrokerServer) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return nil
	}

	parentDir := filepath.Dir(s.socketPath)
	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return fmt.Errorf("addonrpc: create broker socket dir %q: %w", parentDir, err)
	}

	// Refuse to remove or replace anything that is not a Unix domain socket.
	if info, err := os.Lstat(s.socketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("addonrpc: refusing to overwrite non-socket file %q", s.socketPath)
		}
		if rmErr := os.Remove(s.socketPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("addonrpc: remove stale broker socket %q: %w", s.socketPath, rmErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("addonrpc: stat broker socket %q: %w", s.socketPath, err)
	}

	var randBuf [4]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return fmt.Errorf("addonrpc: generate temp broker socket suffix: %w", err)
	}
	tmpPath := filepath.Join(parentDir, ".b-"+hex.EncodeToString(randBuf[:]))
	if len(tmpPath) >= maxSunPathSafeLen {
		return fmt.Errorf("addonrpc: temp broker socket path %q exceeds safe sun_path limit", tmpPath)
	}

	ln, err := net.Listen("unix", tmpPath)
	if err != nil {
		return fmt.Errorf("addonrpc: listen broker unix %q: %w", tmpPath, err)
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("addonrpc: chmod 0600 broker socket %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, s.socketPath); err != nil {
		_ = ln.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("addonrpc: publish broker socket %q: %w", s.socketPath, err)
	}

	maxFrame := s.maxPayloadBytes + brokerGRPCFrameHeadroom
	grpcSrv := grpc.NewServer(
		grpc.MaxRecvMsgSize(maxFrame),
		grpc.MaxSendMsgSize(maxFrame),
	)
	addonv1.RegisterHostBrokerServiceServer(grpcSrv, s)

	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		if serveErr := grpcSrv.Serve(ln); serveErr != nil && !errors.Is(serveErr, grpc.ErrServerStopped) && !errors.Is(serveErr, net.ErrClosed) {
			s.logger.Warn("host broker gRPC server exited with error",
				"addon_id", s.addonID,
				"error", serveErr,
			)
		}
	}()

	s.ln = ln
	s.grpcServer = grpcSrv
	s.serveDone = serveDone
	s.running = true
	return nil
}

// Close gracefully stops the broker gRPC server, waits for the serve goroutine to exit,
// and cleanly unlinks the per-addon Unix domain socket. Safe to call multiple times.
func (s *HostBrokerServer) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		removeSocketSafe(s.socketPath)
		return nil
	}
	grpcSrv := s.grpcServer
	ln := s.ln
	serveDone := s.serveDone
	s.running = false
	s.grpcServer = nil
	s.ln = nil
	s.serveDone = nil
	s.mu.Unlock()

	if grpcSrv != nil {
		stopped := make(chan struct{})
		go func() {
			grpcSrv.GracefulStop()
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(brokerStopGraceTimeout):
			grpcSrv.Stop()
		}
	}
	if ln != nil {
		_ = ln.Close()
	}
	if serveDone != nil {
		<-serveDone
	}
	removeSocketSafe(s.socketPath)
	return nil
}

// InvokeAgentOp verifies the requested op_name fail-closed against manifest.Capabilities.AgentOps,
// bounds payload size and timeout, and delegates to the injected AgentOpInvoker.
func (s *HostBrokerServer) InvokeAgentOp(ctx context.Context, req *addonv1.BrokerAgentOpRequest) (*addonv1.BrokerAgentOpResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}
	opName, nodeID, meta, err := s.authorizeAndValidateAgentOp(req)
	if err != nil {
		return nil, err
	}
	if s.invoker == nil {
		return nil, status.Error(codes.FailedPrecondition, "agent op invoker is not configured")
	}

	callCtx, cancel := s.boundOpContext(ctx, req.GetTimeoutMs())
	defer cancel()

	res, err := s.invoker.InvokeAddonOp(callCtx, nodeID, s.addonID, opName, append([]byte(nil), req.GetPayload()...), meta)
	if err != nil {
		return nil, mapBrokerError(err)
	}
	if len(res.Payload) > s.maxPayloadBytes {
		return nil, status.Errorf(codes.ResourceExhausted, "agent op response payload exceeds %d bytes", s.maxPayloadBytes)
	}
	return &addonv1.BrokerAgentOpResponse{
		Payload:  append([]byte(nil), res.Payload...),
		Metadata: cloneBrokerMap(res.Metadata),
	}, nil
}

// StreamAgentOp verifies the requested op_name fail-closed against manifest.Capabilities.AgentOps,
// bounds payload size and timeout, and streams chunks from the injected AgentOpInvoker.
func (s *HostBrokerServer) StreamAgentOp(req *addonv1.BrokerAgentOpRequest, stream grpc.ServerStreamingServer[addonv1.BrokerAgentOpChunk]) error {
	if req == nil {
		return status.Error(codes.InvalidArgument, "request must not be nil")
	}
	opName, nodeID, meta, err := s.authorizeAndValidateAgentOp(req)
	if err != nil {
		return err
	}
	if s.invoker == nil {
		return status.Error(codes.FailedPrecondition, "agent op invoker is not configured")
	}

	callCtx, cancel := s.boundOpContext(stream.Context(), req.GetTimeoutMs())
	defer cancel()

	emit := func(ch AgentOpChunk) error {
		if err := callCtx.Err(); err != nil {
			return status.FromContextError(err).Err()
		}
		if len(ch.Data) > s.maxPayloadBytes {
			return status.Errorf(codes.ResourceExhausted, "stream chunk exceeds %d bytes", s.maxPayloadBytes)
		}
		streamName := normalizeBrokerChunkStream(ch.Stream, ch.EOF, ch.Error)
		return stream.Send(&addonv1.BrokerAgentOpChunk{
			Data:   append([]byte(nil), ch.Data...),
			Stream: streamName,
			Eof:    ch.EOF,
			Error:  ch.Error,
		})
	}

	if err := s.invoker.StreamAddonOp(callCtx, nodeID, s.addonID, opName, append([]byte(nil), req.GetPayload()...), meta, emit); err != nil {
		return mapBrokerError(err)
	}
	return nil
}

// ListNodes returns the managed nodes visible to this addon via the injected NodeLister.
func (s *HostBrokerServer) ListNodes(ctx context.Context, _ *addonv1.BrokerListNodesRequest) (*addonv1.BrokerListNodesResponse, error) {
	if s.nodeLister == nil {
		return nil, status.Error(codes.FailedPrecondition, "node lister is not configured")
	}
	callCtx, cancel := s.boundOpContext(ctx, 0)
	defer cancel()

	nodes, err := s.nodeLister.ListBrokerNodes(callCtx)
	if err != nil {
		return nil, mapBrokerError(err)
	}

	out := make([]*addonv1.BrokerNodeInfo, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, &addonv1.BrokerNodeInfo{
			Id:       n.ID,
			Hostname: n.Hostname,
			Address:  n.Address,
			Status:   n.Status,
			OsInfo:   n.OSInfo,
			IsLocal:  n.IsLocal,
		})
	}
	return &addonv1.BrokerListNodesResponse{Nodes: out}, nil
}

// EncryptSecret seals plaintext using the injected SecretCipher with AAD strictly bound
// to this broker's verified addonID and the caller-supplied purpose.
func (s *HostBrokerServer) EncryptSecret(ctx context.Context, req *addonv1.BrokerEncryptRequest) (*addonv1.BrokerEncryptResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}
	purpose, err := validateSecretPurpose(req.GetPurpose())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	if len(req.GetPlaintext()) > s.maxPayloadBytes {
		return nil, status.Errorf(codes.ResourceExhausted, "plaintext exceeds %d bytes", s.maxPayloadBytes)
	}
	if s.cipher == nil {
		return nil, status.Error(codes.FailedPrecondition, "secret cipher is not configured")
	}

	callCtx, cancel := s.boundOpContext(ctx, 0)
	defer cancel()

	ct, err := s.cipher.EncryptForAddon(callCtx, s.addonID, purpose, req.GetPlaintext())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "encrypt secret failed: %v", err)
	}
	return &addonv1.BrokerEncryptResponse{Ciphertext: ct}, nil
}

// DecryptSecret verifies and decrypts ciphertext under this broker's verified addonID
// and purpose, rejecting cross-addon or cross-purpose ciphertext fail-closed.
func (s *HostBrokerServer) DecryptSecret(ctx context.Context, req *addonv1.BrokerDecryptRequest) (*addonv1.BrokerDecryptResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}
	purpose, err := validateSecretPurpose(req.GetPurpose())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	if len(req.GetCiphertext()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "ciphertext must not be empty")
	}
	if len(req.GetCiphertext()) > s.maxPayloadBytes+brokerGRPCFrameHeadroom {
		return nil, status.Error(codes.ResourceExhausted, "ciphertext exceeds maximum allowed size")
	}
	if s.cipher == nil {
		return nil, status.Error(codes.FailedPrecondition, "secret cipher is not configured")
	}

	callCtx, cancel := s.boundOpContext(ctx, 0)
	defer cancel()

	pt, err := s.cipher.DecryptForAddon(callCtx, s.addonID, purpose, req.GetCiphertext())
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, "secret decryption failed")
	}
	return &addonv1.BrokerDecryptResponse{Plaintext: pt}, nil
}

func (s *HostBrokerServer) authorizeAndValidateAgentOp(req *addonv1.BrokerAgentOpRequest) (opName, nodeID string, meta map[string]string, err error) {
	opName = strings.TrimSpace(req.GetOpName())
	if opName == "" {
		return "", "", nil, status.Error(codes.PermissionDenied, "agent op_name is required")
	}
	if _, allowed := s.allowedOps[opName]; !allowed {
		return "", "", nil, status.Errorf(codes.PermissionDenied, "addon %q is not authorized for agent op %q", s.addonID, opName)
	}
	if len(req.GetPayload()) > s.maxPayloadBytes {
		return "", "", nil, status.Errorf(codes.ResourceExhausted, "payload size %d exceeds maximum %d bytes", len(req.GetPayload()), s.maxPayloadBytes)
	}
	if req.GetTimeoutMs() < 0 {
		return "", "", nil, status.Error(codes.InvalidArgument, "timeout_ms must be non-negative")
	}

	nodeID = strings.TrimSpace(req.GetNodeId())
	if hasBrokerControlChars(nodeID) {
		return "", "", nil, status.Error(codes.InvalidArgument, "node_id contains forbidden control characters")
	}

	if rawMeta := req.GetMetadata(); len(rawMeta) > 0 {
		meta = make(map[string]string, len(rawMeta))
		for k, v := range rawMeta {
			if k == "" || hasBrokerControlChars(k) || hasBrokerControlChars(v) {
				return "", "", nil, status.Errorf(codes.InvalidArgument, "invalid metadata entry for key %q", k)
			}
			meta[k] = v
		}
	}
	return opName, nodeID, meta, nil
}

func (s *HostBrokerServer) boundOpContext(ctx context.Context, requestedTimeoutMS int64) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	eff := s.defaultTimeout
	if requestedTimeoutMS > 0 {
		maxMS := s.maxTimeout.Milliseconds()
		if requestedTimeoutMS >= maxMS {
			eff = s.maxTimeout
		} else {
			eff = time.Duration(requestedTimeoutMS) * time.Millisecond
		}
	}
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= eff && remaining <= s.maxTimeout {
			return ctx, func() {}
		}
	}
	return context.WithTimeout(ctx, eff)
}

func normalizeBrokerChunkStream(raw string, eof bool, errMsg string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "stdout", "stderr", "status":
		return strings.ToLower(strings.TrimSpace(raw))
	}
	if errMsg != "" {
		return "stderr"
	}
	if eof {
		return "status"
	}
	return "stdout"
}

func mapBrokerError(err error) error {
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
	return status.Errorf(codes.Internal, "%v", err)
}

func hasBrokerControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func cloneBrokerMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	maps.Copy(out, in)
	return out
}
