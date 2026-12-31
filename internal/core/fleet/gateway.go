package fleet

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// Compile-time assertion that TunnelGateway implements AgentTunnelServiceServer.
var _ agentv1.AgentTunnelServiceServer = (*TunnelGateway)(nil)

const (
	defaultHeartbeatInterval       = 15 * time.Second
	defaultHeartbeatTimeout        = 45 * time.Second
	defaultMaxPendingCallsPerNode  = 256
	defaultSendQueueSize           = 256
	defaultStreamBufferSize        = 64
	defaultMaxPayloadBytes         = 64 << 20 // 64 MiB
	defaultStreamBackpressureWait  = 5 * time.Second
	tunnelMetadataNodeIDHeader     = "x-node-id"
	tunnelProtocolVersionSupported = 1
)

var reValidNodeID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

// TunnelAuthenticator authenticates an inbound node-agent AgentConnect stream
// and returns the canonical authenticated node_id.
type TunnelAuthenticator func(ctx context.Context, reg *agentv1.TunnelRegister) (string, error)

// GatewayConfig configures TunnelGateway authentication, liveness, and backpressure bounds.
type GatewayConfig struct {
	// Authenticator overrides default peer/mTLS + metadata authentication.
	Authenticator TunnelAuthenticator

	// RequireMTLS enforces that the default authenticator rejects non-TLS peers
	// or peers without a verified client certificate chain.
	RequireMTLS bool

	// HeartbeatInterval controls how often the gateway sends keepalive pings.
	// Defaults to 15s.
	HeartbeatInterval time.Duration

	// HeartbeatTimeout disconnects a tunnel session if no frames are observed
	// within this duration. Defaults to 45s. Must be >= HeartbeatInterval.
	HeartbeatTimeout time.Duration

	// MaxPendingCallsPerNode caps concurrent multiplexed in-flight RPCs per node.
	// Defaults to 256.
	MaxPendingCallsPerNode int

	// SendQueueSize bounds the outbound frame queue per connected node session.
	// Defaults to 256.
	SendQueueSize int

	// StreamBufferSize bounds the buffered inbound chunk queue per streaming RPC.
	// Defaults to 64.
	StreamBufferSize int

	// StreamBackpressureTimeout bounds how long the session reader waits when a
	// slow consumer fills a stream's buffer before terminating that stream cleanly.
	// Defaults to 5s.
	StreamBackpressureTimeout time.Duration

	// MaxPayloadBytes bounds individual tunneled request/response payload size.
	// Defaults to 64 MiB.
	MaxPayloadBytes int

	// Logger receives structured tunnel lifecycle events (defaults to discard).
	Logger *slog.Logger

	// Now overrides wall clock time for deterministic testing.
	Now func() time.Time
}

func (c GatewayConfig) withDefaults() GatewayConfig {
	out := c
	if out.HeartbeatInterval <= 0 {
		out.HeartbeatInterval = defaultHeartbeatInterval
	}
	if out.HeartbeatTimeout <= 0 {
		out.HeartbeatTimeout = defaultHeartbeatTimeout
	}
	if out.HeartbeatTimeout < out.HeartbeatInterval {
		out.HeartbeatTimeout = out.HeartbeatInterval * 3
	}
	if out.MaxPendingCallsPerNode <= 0 {
		out.MaxPendingCallsPerNode = defaultMaxPendingCallsPerNode
	}
	if out.SendQueueSize <= 0 {
		out.SendQueueSize = defaultSendQueueSize
	}
	if out.StreamBufferSize <= 0 {
		out.StreamBufferSize = defaultStreamBufferSize
	}
	if out.StreamBackpressureTimeout <= 0 {
		out.StreamBackpressureTimeout = defaultStreamBackpressureWait
	}
	if out.MaxPayloadBytes <= 0 {
		out.MaxPayloadBytes = defaultMaxPayloadBytes
	}
	if out.Logger == nil {
		out.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if out.Now == nil {
		out.Now = time.Now
	}
	return out
}

// ConnectedNodeInfo is an immutable liveness snapshot of an actively tunneled node-agent.
type ConnectedNodeInfo struct {
	NodeID            string
	SessionID         string
	AgentVersion      string
	Hostname          string
	RemoteAddr        string
	SupportedServices []string
	Metadata          map[string]string
	ConnectedAt       time.Time
	LastSeenAt        time.Time
	InFlightCalls     int
}

// TunnelGateway implements agentv1.AgentTunnelServiceServer and multiplexes
// control-plane RPCs over outbound reverse-tunnel gRPC streams from node-agents.
type TunnelGateway struct {
	agentv1.UnimplementedAgentTunnelServiceServer

	cfg       GatewayConfig
	mu        sync.RWMutex
	sessions  map[string]*tunnelSession
	closed    bool
	idCounter atomic.Uint64
}

// NewTunnelGateway creates a production-grade reverse-tunnel fleet gateway.
func NewTunnelGateway(cfg GatewayConfig) *TunnelGateway {
	return &TunnelGateway{
		cfg:      cfg.withDefaults(),
		sessions: make(map[string]*tunnelSession),
	}
}

// DefaultAuthenticator authenticates a TunnelRegister frame using mTLS client
// certificate identity when TLS is present, optional x-node-id metadata, and
// strict node_id syntax validation.
func DefaultAuthenticator(requireMTLS bool) TunnelAuthenticator {
	return func(ctx context.Context, reg *agentv1.TunnelRegister) (string, error) {
		if reg == nil {
			return "", status.Error(codes.InvalidArgument, "missing tunnel register frame")
		}

		reqNodeID := strings.TrimSpace(reg.GetNodeId())
		var certIdentities []string
		hasTLS := false

		if p, ok := peer.FromContext(ctx); ok && p.AuthInfo != nil {
			if tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo); ok {
				hasTLS = true
				if len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
					return "", status.Error(codes.Unauthenticated, "mTLS client certificate required")
				}
				leaf := tlsInfo.State.VerifiedChains[0][0]
				if cn := strings.TrimSpace(leaf.Subject.CommonName); cn != "" {
					certIdentities = append(certIdentities, cn)
				}
				for _, dns := range leaf.DNSNames {
					if trimmed := strings.TrimSpace(dns); trimmed != "" {
						certIdentities = append(certIdentities, trimmed)
					}
				}
				for _, uri := range leaf.URIs {
					if uri != nil && uri.String() != "" {
						certIdentities = append(certIdentities, uri.String())
						if host := strings.TrimSpace(uri.Host); host != "" && (uri.Path == "" || uri.Path == "/") {
							certIdentities = append(certIdentities, host)
						}
					}
				}
			}
		}

		if requireMTLS && !hasTLS {
			return "", status.Error(codes.Unauthenticated, "mTLS transport is required for agent tunnel")
		}

		// Inspect optional incoming gRPC metadata header x-node-id.
		metaNodeID := ""
		if md, ok := metadata.FromIncomingContext(ctx); ok {
			if vals := md.Get(tunnelMetadataNodeIDHeader); len(vals) > 0 {
				metaNodeID = strings.TrimSpace(vals[0])
			}
		}

		nodeID := reqNodeID
		if nodeID == "" && metaNodeID != "" {
			nodeID = metaNodeID
		}
		if nodeID == "" && len(certIdentities) > 0 {
			nodeID = certIdentities[0]
		}
		if nodeID == "" {
			return "", status.Error(codes.Unauthenticated, "node_id is required for tunnel registration")
		}
		if !reValidNodeID.MatchString(nodeID) {
			return "", status.Errorf(codes.InvalidArgument, "invalid node_id %q", nodeID)
		}
		if metaNodeID != "" && metaNodeID != nodeID {
			return "", status.Errorf(codes.PermissionDenied, "metadata %s %q does not match register node_id %q", tunnelMetadataNodeIDHeader, metaNodeID, nodeID)
		}
		if hasTLS {
			if !slices.Contains(certIdentities, nodeID) {
				return "", status.Errorf(codes.PermissionDenied, "mTLS peer certificate does not authorize node_id %q", nodeID)
			}
		}

		return nodeID, nil
	}
}

func (g *TunnelGateway) authenticate(ctx context.Context, reg *agentv1.TunnelRegister) (string, error) {
	auth := g.cfg.Authenticator
	if auth == nil {
		auth = DefaultAuthenticator(g.cfg.RequireMTLS)
	}
	nodeID, err := auth(ctx, reg)
	if err != nil {
		if _, ok := status.FromError(err); ok {
			return "", err
		}
		return "", status.Errorf(codes.Unauthenticated, "tunnel authentication failed: %v", err)
	}
	nodeID = strings.TrimSpace(nodeID)
	if !reValidNodeID.MatchString(nodeID) {
		return "", status.Errorf(codes.InvalidArgument, "authenticated node_id %q is invalid", nodeID)
	}
	return nodeID, nil
}

func (g *TunnelGateway) nextID(prefix string) string {
	n := g.idCounter.Add(1)
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("%s-%d-%s", prefix, n, hex.EncodeToString(rnd[:]))
}

// AgentConnect accepts a bidirectional reverse-tunnel stream from a node-agent.
func (g *TunnelGateway) AgentConnect(stream grpc.BidiStreamingServer[agentv1.TunnelMessage, agentv1.TunnelMessage]) error {
	ctx := stream.Context()

	first, err := stream.Recv()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return status.Error(codes.InvalidArgument, "tunnel closed before register frame")
		}
		return err
	}
	reg := first.GetRegister()
	if reg == nil {
		_ = stream.Send(&agentv1.TunnelMessage{
			Frame: &agentv1.TunnelMessage_RegisterAck{
				RegisterAck: &agentv1.TunnelRegisterAck{
					Accepted:         false,
					ErrorMessage:     "first tunnel frame must be register",
					ServerTimeUnixMs: g.cfg.Now().UnixMilli(),
				},
			},
		})
		return status.Error(codes.InvalidArgument, "first tunnel frame must be register")
	}

	nodeID, err := g.authenticate(ctx, reg)
	if err != nil {
		_ = stream.Send(&agentv1.TunnelMessage{
			Frame: &agentv1.TunnelMessage_RegisterAck{
				RegisterAck: &agentv1.TunnelRegisterAck{
					Accepted:         false,
					NodeId:           reg.GetNodeId(),
					ErrorMessage:     err.Error(),
					ServerTimeUnixMs: g.cfg.Now().UnixMilli(),
				},
			},
		})
		return err
	}

	now := g.cfg.Now()
	remoteAddr := ""
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		remoteAddr = p.Addr.String()
	}

	sess := newTunnelSession(g, nodeID, g.nextID("sess"), reg, remoteAddr, now, stream)

	// Acknowledge registration before spawning concurrent writer so stream.Send
	// remains strictly single-threaded.
	if err := stream.Send(&agentv1.TunnelMessage{
		Frame: &agentv1.TunnelMessage_RegisterAck{
			RegisterAck: &agentv1.TunnelRegisterAck{
				Accepted:            true,
				NodeId:              nodeID,
				SessionId:           sess.sessionID,
				HeartbeatIntervalMs: g.cfg.HeartbeatInterval.Milliseconds(),
				ServerTimeUnixMs:    now.UnixMilli(),
			},
		},
	}); err != nil {
		return err
	}

	// Atomically install new session and displace any stale connection for nodeID.
	var replaced *tunnelSession
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return status.Error(codes.Unavailable, "tunnel gateway is shutting down")
	}
	replaced = g.sessions[nodeID]
	g.sessions[nodeID] = sess
	g.mu.Unlock()

	if replaced != nil {
		replaced.close(status.Error(codes.Aborted, "replaced by newer agent tunnel connection"))
		g.cfg.Logger.Info("replaced stale node tunnel session",
			"node_id", nodeID,
			"old_session_id", replaced.sessionID,
			"new_session_id", sess.sessionID,
		)
	} else {
		g.cfg.Logger.Info("node tunnel session connected",
			"node_id", nodeID,
			"session_id", sess.sessionID,
			"remote_addr", remoteAddr,
		)
	}

	defer func() {
		g.mu.Lock()
		if g.sessions[nodeID] == sess {
			delete(g.sessions, nodeID)
		}
		g.mu.Unlock()
		sess.close(status.Error(codes.Unavailable, "agent tunnel disconnected"))
		g.cfg.Logger.Info("node tunnel session closed",
			"node_id", nodeID,
			"session_id", sess.sessionID,
		)
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		sess.writeLoop()
	}()
	go func() {
		defer wg.Done()
		sess.heartbeatLoop()
	}()

	// Reader runs in its own goroutine so handler exit on replacement/Close
	// returns promptly, causing gRPC to cancel the server stream and unblock Recv.
	go sess.readLoop()

	select {
	case <-sess.closedCh:
	case <-ctx.Done():
		sess.close(status.Errorf(codes.Unavailable, "agent tunnel stream closed: %v", ctx.Err()))
	}

	// Wait for writer and heartbeat goroutines before returning from AgentConnect
	// so stream.Send is never invoked after the handler exits.
	wg.Wait()

	reason := sess.closeReason()
	if reason == nil || errors.Is(reason, io.EOF) || errors.Is(reason, context.Canceled) {
		return nil
	}
	return reason
}

// IsConnected reports whether nodeID currently has an active reverse-tunnel session.
func (g *TunnelGateway) IsConnected(nodeID string) bool {
	if g == nil || nodeID == "" {
		return false
	}
	g.mu.RLock()
	sess, ok := g.sessions[nodeID]
	g.mu.RUnlock()
	return ok && sess != nil && !sess.isClosed()
}

// GetConnectedNode returns an immutable liveness snapshot for nodeID if connected.
func (g *TunnelGateway) GetConnectedNode(nodeID string) (ConnectedNodeInfo, bool) {
	if g == nil || nodeID == "" {
		return ConnectedNodeInfo{}, false
	}
	g.mu.RLock()
	sess, ok := g.sessions[nodeID]
	g.mu.RUnlock()
	if !ok || sess == nil || sess.isClosed() {
		return ConnectedNodeInfo{}, false
	}
	return sess.info(), true
}

// ListConnectedNodes returns a deterministically sorted slice of immutable
// liveness snapshots for all currently connected nodes.
func (g *TunnelGateway) ListConnectedNodes() []ConnectedNodeInfo {
	if g == nil {
		return nil
	}
	g.mu.RLock()
	sessions := make([]*tunnelSession, 0, len(g.sessions))
	for _, s := range g.sessions {
		if s != nil && !s.isClosed() {
			sessions = append(sessions, s)
		}
	}
	g.mu.RUnlock()

	out := make([]ConnectedNodeInfo, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, s.info())
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].NodeID < out[j].NodeID
	})
	return out
}

// DisconnectNode forcibly closes the active reverse-tunnel session for nodeID, if any.
func (g *TunnelGateway) DisconnectNode(nodeID string) bool {
	if g == nil || nodeID == "" {
		return false
	}
	g.mu.Lock()
	sess, ok := g.sessions[nodeID]
	if ok {
		delete(g.sessions, nodeID)
	}
	g.mu.Unlock()
	if !ok || sess == nil {
		return false
	}
	sess.close(status.Error(codes.Unavailable, "tunnel disconnected by gateway"))
	return true
}

// Close shuts down the gateway and closes all active reverse-tunnel sessions,
// failing any in-flight calls cleanly.
func (g *TunnelGateway) Close() {
	if g == nil {
		return
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.closed = true
	sessions := make([]*tunnelSession, 0, len(g.sessions))
	for id, s := range g.sessions {
		sessions = append(sessions, s)
		delete(g.sessions, id)
	}
	g.mu.Unlock()

	for _, s := range sessions {
		if s != nil {
			s.close(status.Error(codes.Unavailable, "tunnel gateway closed"))
		}
	}
}

func (g *TunnelGateway) getSession(nodeID string) (*tunnelSession, error) {
	if g == nil {
		return nil, status.Error(codes.Unavailable, "tunnel gateway is nil")
	}
	g.mu.RLock()
	sess := g.sessions[nodeID]
	g.mu.RUnlock()
	if sess == nil || sess.isClosed() {
		return nil, status.Errorf(codes.Unavailable, "node %q is not connected over reverse tunnel", nodeID)
	}
	return sess, nil
}

// DispatchUnary sends a correlated raw protobuf request envelope to nodeID over
// its active reverse tunnel and returns the raw response payload and metadata.
func (g *TunnelGateway) DispatchUnary(
	ctx context.Context,
	nodeID string,
	fullMethod string,
	reqPayload []byte,
	md map[string]string,
) ([]byte, map[string]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, status.FromContextError(err).Err()
	}
	if len(reqPayload) > g.cfg.MaxPayloadBytes {
		return nil, nil, status.Errorf(codes.InvalidArgument, "request payload %d bytes exceeds limit %d", len(reqPayload), g.cfg.MaxPayloadBytes)
	}
	sess, err := g.getSession(nodeID)
	if err != nil {
		return nil, nil, err
	}
	return sess.dispatchUnary(ctx, fullMethod, reqPayload, md)
}

// ClientConn returns a grpc.ClientConnInterface that routes all unary and
// streaming RPCs (both NodeAgentService and AgentAddonService) to nodeID over
// its active reverse tunnel.
func (g *TunnelGateway) ClientConn(nodeID string) grpc.ClientConnInterface {
	return &tunnelClientConn{
		gateway: g,
		nodeID:  nodeID,
	}
}

// --- Per-Node Tunnel Session ---

type pendingCall struct {
	id         string
	isStream   bool
	respCh     chan *agentv1.TunnelDispatchResponse
	doneCh     chan struct{}
	closeOnce  sync.Once
	mu         sync.Mutex
	failErr    error
	streamDone bool
}

func (p *pendingCall) finish(err error) {
	p.mu.Lock()
	if p.failErr == nil && err != nil {
		p.failErr = err
	}
	p.mu.Unlock()
	p.closeOnce.Do(func() {
		close(p.doneCh)
	})
}

func (p *pendingCall) terminalErr() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.failErr
}

type tunnelSession struct {
	gateway           *TunnelGateway
	nodeID            string
	sessionID         string
	agentVersion      string
	hostname          string
	remoteAddr        string
	supportedServices []string
	metadata          map[string]string
	connectedAt       time.Time
	lastSeenUnixNano  atomic.Int64

	stream grpc.BidiStreamingServer[agentv1.TunnelMessage, agentv1.TunnelMessage]
	sendCh chan *agentv1.TunnelMessage

	mu        sync.Mutex
	closed    bool
	closeErr  error
	closedCh  chan struct{}
	closeOnce sync.Once
	pending   map[string]*pendingCall
	hbSeq     atomic.Int64
}

func newTunnelSession(
	gw *TunnelGateway,
	nodeID, sessionID string,
	reg *agentv1.TunnelRegister,
	remoteAddr string,
	now time.Time,
	stream grpc.BidiStreamingServer[agentv1.TunnelMessage, agentv1.TunnelMessage],
) *tunnelSession {
	mdCopy := make(map[string]string, len(reg.GetMetadata()))
	maps.Copy(mdCopy, reg.GetMetadata())
	svcsCopy := append([]string(nil), reg.GetSupportedServices()...)

	s := &tunnelSession{
		gateway:           gw,
		nodeID:            nodeID,
		sessionID:         sessionID,
		agentVersion:      reg.GetAgentVersion(),
		hostname:          reg.GetHostname(),
		remoteAddr:        remoteAddr,
		supportedServices: svcsCopy,
		metadata:          mdCopy,
		connectedAt:       now,
		stream:            stream,
		sendCh:            make(chan *agentv1.TunnelMessage, gw.cfg.SendQueueSize),
		closedCh:          make(chan struct{}),
		pending:           make(map[string]*pendingCall),
	}
	s.lastSeenUnixNano.Store(now.UnixNano())
	return s
}

func (s *tunnelSession) touch() {
	s.lastSeenUnixNano.Store(s.gateway.cfg.Now().UnixNano())
}

func (s *tunnelSession) isClosed() bool {
	select {
	case <-s.closedCh:
		return true
	default:
		return false
	}
}

func (s *tunnelSession) close(reason error) {
	if reason == nil {
		reason = status.Error(codes.Unavailable, "agent tunnel closed")
	}
	var toFail []*pendingCall
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.closeErr = reason
		toFail = make([]*pendingCall, 0, len(s.pending))
		for k, p := range s.pending {
			toFail = append(toFail, p)
			delete(s.pending, k)
		}
		s.closeOnce.Do(func() {
			close(s.closedCh)
		})
	}
	s.mu.Unlock()

	disconnectErr := reason
	if st, ok := status.FromError(reason); !ok || st.Code() == codes.OK {
		disconnectErr = status.Errorf(codes.Unavailable, "agent tunnel disconnected: %v", reason)
	} else if st.Code() == codes.Aborted || st.Code() == codes.Canceled || st.Code() == codes.DeadlineExceeded {
		disconnectErr = status.Errorf(codes.Unavailable, "agent tunnel disconnected: %s", st.Message())
	}
	for _, p := range toFail {
		p.finish(disconnectErr)
	}
}

func (s *tunnelSession) closeReason() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeErr
}

func (s *tunnelSession) info() ConnectedNodeInfo {
	s.mu.Lock()
	inFlight := len(s.pending)
	s.mu.Unlock()

	mdCopy := make(map[string]string, len(s.metadata))
	maps.Copy(mdCopy, s.metadata)

	return ConnectedNodeInfo{
		NodeID:            s.nodeID,
		SessionID:         s.sessionID,
		AgentVersion:      s.agentVersion,
		Hostname:          s.hostname,
		RemoteAddr:        s.remoteAddr,
		SupportedServices: append([]string(nil), s.supportedServices...),
		Metadata:          mdCopy,
		ConnectedAt:       s.connectedAt,
		LastSeenAt:        time.Unix(0, s.lastSeenUnixNano.Load()),
		InFlightCalls:     inFlight,
	}
}

func (s *tunnelSession) trySend(msg *agentv1.TunnelMessage) bool {
	if s.isClosed() {
		return false
	}
	select {
	case <-s.closedCh:
		return false
	case s.sendCh <- msg:
		return true
	default:
		return false
	}
}

func (s *tunnelSession) enqueueSend(ctx context.Context, msg *agentv1.TunnelMessage) error {
	if s.isClosed() {
		return status.Errorf(codes.Unavailable, "node %q tunnel closed", s.nodeID)
	}
	select {
	case <-s.closedCh:
		return status.Errorf(codes.Unavailable, "node %q tunnel closed", s.nodeID)
	case <-ctx.Done():
		return status.FromContextError(ctx.Err()).Err()
	case s.sendCh <- msg:
		return nil
	}
}

func (s *tunnelSession) writeLoop() {
	for {
		select {
		case <-s.closedCh:
			return
		case msg := <-s.sendCh:
			if msg == nil {
				continue
			}
			if err := s.stream.Send(msg); err != nil {
				s.close(status.Errorf(codes.Unavailable, "tunnel send error: %v", err))
				return
			}
		}
	}
}

func (s *tunnelSession) heartbeatLoop() {
	ticker := time.NewTicker(s.gateway.cfg.HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.closedCh:
			return
		case <-ticker.C:
			lastSeen := time.Unix(0, s.lastSeenUnixNano.Load())
			if s.gateway.cfg.Now().Sub(lastSeen) > s.gateway.cfg.HeartbeatTimeout {
				s.close(status.Errorf(codes.DeadlineExceeded, "node %q tunnel heartbeat timeout", s.nodeID))
				return
			}
			seq := s.hbSeq.Add(1)
			s.trySend(&agentv1.TunnelMessage{
				Frame: &agentv1.TunnelMessage_Heartbeat{
					Heartbeat: &agentv1.TunnelHeartbeat{
						Sequence:        seq,
						TimestampUnixMs: s.gateway.cfg.Now().UnixMilli(),
						IsAck:           false,
					},
				},
			})
		}
	}
}

func (s *tunnelSession) readLoop() {
	for {
		if s.isClosed() {
			return
		}
		msg, err := s.stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				s.close(status.Error(codes.Unavailable, "agent closed tunnel stream"))
			} else {
				s.close(status.Errorf(codes.Unavailable, "tunnel recv error: %v", err))
			}
			return
		}
		if s.isClosed() {
			return
		}
		s.touch()
		s.handleIncoming(msg)
	}
}

func (s *tunnelSession) handleIncoming(msg *agentv1.TunnelMessage) {
	if msg == nil {
		return
	}
	switch f := msg.GetFrame().(type) {
	case *agentv1.TunnelMessage_Heartbeat:
		if f.Heartbeat != nil && !f.Heartbeat.GetIsAck() {
			s.trySend(&agentv1.TunnelMessage{
				Frame: &agentv1.TunnelMessage_Heartbeat{
					Heartbeat: &agentv1.TunnelHeartbeat{
						Sequence:        f.Heartbeat.GetSequence(),
						TimestampUnixMs: s.gateway.cfg.Now().UnixMilli(),
						IsAck:           true,
					},
				},
			})
		}

	case *agentv1.TunnelMessage_DispatchResponse:
		if f.DispatchResponse == nil {
			return
		}
		s.handleDispatchResponse(f.DispatchResponse)
	}
}

func (s *tunnelSession) handleDispatchResponse(resp *agentv1.TunnelDispatchResponse) {
	corrID := resp.GetCorrelationId()
	if corrID == "" {
		return
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	call, ok := s.pending[corrID]
	if !ok {
		s.mu.Unlock()
		return
	}
	if !call.isStream || resp.GetEndOfStream() {
		delete(s.pending, corrID)
	}
	s.mu.Unlock()

	if !call.isStream {
		select {
		case call.respCh <- resp:
		default:
		}
		return
	}

	// Streaming call: bounded backpressure so a single stalled caller cannot
	// deadlock the shared multiplexed tunnel reader.
	select {
	case call.respCh <- resp:
		return
	case <-call.doneCh:
		return
	case <-s.closedCh:
		return
	default:
	}

	timer := time.NewTimer(s.gateway.cfg.StreamBackpressureTimeout)
	defer timer.Stop()
	select {
	case call.respCh <- resp:
	case <-call.doneCh:
	case <-s.closedCh:
	case <-timer.C:
		s.removePending(corrID)
		call.finish(status.Error(codes.ResourceExhausted, "tunnel stream consumer backpressure timeout"))
		s.sendCancel(corrID, "consumer backpressure timeout")
	}
}

func (s *tunnelSession) registerPending(corrID string, isStream bool) (*pendingCall, error) {
	bufSize := 1
	if isStream {
		bufSize = s.gateway.cfg.StreamBufferSize
	}
	call := &pendingCall{
		id:       corrID,
		isStream: isStream,
		respCh:   make(chan *agentv1.TunnelDispatchResponse, bufSize),
		doneCh:   make(chan struct{}),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, status.Errorf(codes.Unavailable, "node %q tunnel closed", s.nodeID)
	}
	if len(s.pending) >= s.gateway.cfg.MaxPendingCallsPerNode {
		return nil, status.Errorf(codes.ResourceExhausted, "node %q max pending tunnel calls (%d) exceeded", s.nodeID, s.gateway.cfg.MaxPendingCallsPerNode)
	}
	s.pending[corrID] = call
	return call, nil
}

func (s *tunnelSession) removePending(corrID string) {
	s.mu.Lock()
	delete(s.pending, corrID)
	s.mu.Unlock()
}

func (s *tunnelSession) sendCancel(corrID, reason string) {
	s.trySend(&agentv1.TunnelMessage{
		Frame: &agentv1.TunnelMessage_Cancel{
			Cancel: &agentv1.TunnelCancel{
				CorrelationId: corrID,
				Reason:        reason,
			},
		},
	})
}

func extractOutgoingMetadata(ctx context.Context, extra map[string]string) map[string]string {
	var out map[string]string
	if md, ok := metadata.FromOutgoingContext(ctx); ok && len(md) > 0 {
		out = make(map[string]string, len(md)+len(extra))
		for k, vals := range md {
			if len(vals) > 0 {
				out[k] = vals[0]
			}
		}
	}
	if len(extra) > 0 {
		if out == nil {
			out = make(map[string]string, len(extra))
		}
		maps.Copy(out, extra)
	}
	return out
}

func remainingTimeoutMs(ctx context.Context) int64 {
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0
	}
	rem := time.Until(deadline).Milliseconds()
	if rem < 1 {
		return 1
	}
	return rem
}

func (s *tunnelSession) dispatchUnary(
	ctx context.Context,
	fullMethod string,
	reqPayload []byte,
	extraMD map[string]string,
) ([]byte, map[string]string, error) {
	corrID := s.gateway.nextID("call")
	call, err := s.registerPending(corrID, false)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		s.removePending(corrID)
		call.finish(nil)
	}()

	reqFrame := &agentv1.TunnelMessage{
		Frame: &agentv1.TunnelMessage_DispatchRequest{
			DispatchRequest: &agentv1.TunnelDispatchRequest{
				CorrelationId: corrID,
				FullMethod:    fullMethod,
				CallKind:      agentv1.TunnelCallKind_TUNNEL_CALL_KIND_UNARY,
				Payload:       reqPayload,
				Metadata:      extractOutgoingMetadata(ctx, extraMD),
				TimeoutMs:     remainingTimeoutMs(ctx),
			},
		},
	}

	if err := s.enqueueSend(ctx, reqFrame); err != nil {
		return nil, nil, err
	}

	select {
	case resp := <-call.respCh:
		if code := codes.Code(resp.GetStatusCode()); code != codes.OK {
			return nil, resp.GetMetadata(), status.Error(code, resp.GetStatusMessage())
		}
		return resp.GetPayload(), resp.GetMetadata(), nil

	case <-call.doneCh:
		if err := call.terminalErr(); err != nil {
			return nil, nil, err
		}
		return nil, nil, status.Errorf(codes.Unavailable, "node %q tunnel disconnected mid-call", s.nodeID)

	case <-s.closedCh:
		if err := call.terminalErr(); err != nil {
			return nil, nil, err
		}
		return nil, nil, status.Errorf(codes.Unavailable, "node %q tunnel disconnected mid-call", s.nodeID)

	case <-ctx.Done():
		s.sendCancel(corrID, ctx.Err().Error())
		return nil, nil, status.FromContextError(ctx.Err()).Err()
	}
}

// --- grpc.ClientConnInterface over Reverse Tunnel ---

type tunnelClientConn struct {
	gateway *TunnelGateway
	nodeID  string
}

func (c *tunnelClientConn) Invoke(ctx context.Context, method string, args any, reply any, _ ...grpc.CallOption) error {
	reqMsg, ok := args.(proto.Message)
	if !ok {
		return status.Errorf(codes.Internal, "tunnel invoke: unsupported request type %T", args)
	}
	rawReq, err := proto.Marshal(reqMsg)
	if err != nil {
		return status.Errorf(codes.Internal, "tunnel invoke: marshal request: %v", err)
	}

	rawResp, _, err := c.gateway.DispatchUnary(ctx, c.nodeID, method, rawReq, nil)
	if err != nil {
		return err
	}
	if reply == nil {
		return nil
	}
	respMsg, ok := reply.(proto.Message)
	if !ok {
		return status.Errorf(codes.Internal, "tunnel invoke: unsupported reply type %T", reply)
	}
	if err := proto.Unmarshal(rawResp, respMsg); err != nil {
		return status.Errorf(codes.Internal, "tunnel invoke: unmarshal response: %v", err)
	}
	return nil
}

func (c *tunnelClientConn) NewStream(ctx context.Context, desc *grpc.StreamDesc, method string, _ ...grpc.CallOption) (grpc.ClientStream, error) {
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	sess, err := c.gateway.getSession(c.nodeID)
	if err != nil {
		return nil, err
	}

	corrID := c.gateway.nextID("strm")
	call, err := sess.registerPending(corrID, true)
	if err != nil {
		return nil, err
	}

	isBidi := desc != nil && desc.ClientStreams
	st := &tunnelClientStream{
		ctx:        ctx,
		sess:       sess,
		call:       call,
		fullMethod: method,
		isBidi:     isBidi,
	}

	// For bidi streams, emit the opening DispatchRequest immediately so subsequent
	// SendMsg calls transmit TunnelStreamData frames in strict order.
	if isBidi {
		openFrame := &agentv1.TunnelMessage{
			Frame: &agentv1.TunnelMessage_DispatchRequest{
				DispatchRequest: &agentv1.TunnelDispatchRequest{
					CorrelationId: corrID,
					FullMethod:    method,
					CallKind:      agentv1.TunnelCallKind_TUNNEL_CALL_KIND_BIDI_STREAM,
					Metadata:      extractOutgoingMetadata(ctx, nil),
					TimeoutMs:     remainingTimeoutMs(ctx),
				},
			},
		}
		if err := sess.enqueueSend(ctx, openFrame); err != nil {
			st.cleanup(err)
			return nil, err
		}
		st.reqSent = true
	}

	// Watch caller context cancellation and session close to promptly propagate
	// TunnelCancel and ensure no goroutine leaks if a caller abandons a stream
	// before draining a buffered EndOfStream frame.
	go func() {
		select {
		case <-ctx.Done():
			sess.sendCancel(corrID, ctx.Err().Error())
			sess.removePending(corrID)
			call.finish(status.FromContextError(ctx.Err()).Err())
		case <-call.doneCh:
		case <-sess.closedCh:
		}
	}()

	return st, nil
}

type tunnelClientStream struct {
	ctx        context.Context
	sess       *tunnelSession
	call       *pendingCall
	fullMethod string
	isBidi     bool

	sendMu  sync.Mutex
	reqSent bool
	sendSeq int64
}

func (s *tunnelClientStream) cleanup(err error) {
	s.sess.removePending(s.call.id)
	s.call.finish(err)
}

func (s *tunnelClientStream) Header() (metadata.MD, error) { return metadata.MD{}, nil }
func (s *tunnelClientStream) Trailer() metadata.MD         { return metadata.MD{} }
func (s *tunnelClientStream) Context() context.Context     { return s.ctx }

func (s *tunnelClientStream) SendMsg(m any) error {
	msg, ok := m.(proto.Message)
	if !ok {
		return status.Errorf(codes.Internal, "tunnel stream send: unsupported message type %T", m)
	}
	raw, err := proto.Marshal(msg)
	if err != nil {
		return status.Errorf(codes.Internal, "tunnel stream send: marshal: %v", err)
	}
	if len(raw) > s.sess.gateway.cfg.MaxPayloadBytes {
		return status.Errorf(codes.InvalidArgument, "stream payload %d bytes exceeds limit %d", len(raw), s.sess.gateway.cfg.MaxPayloadBytes)
	}

	s.sendMu.Lock()
	defer s.sendMu.Unlock()

	if !s.isBidi {
		if s.reqSent {
			return status.Error(codes.FailedPrecondition, "server-streaming request already sent")
		}
		frame := &agentv1.TunnelMessage{
			Frame: &agentv1.TunnelMessage_DispatchRequest{
				DispatchRequest: &agentv1.TunnelDispatchRequest{
					CorrelationId: s.call.id,
					FullMethod:    s.fullMethod,
					CallKind:      agentv1.TunnelCallKind_TUNNEL_CALL_KIND_SERVER_STREAM,
					Payload:       raw,
					Metadata:      extractOutgoingMetadata(s.ctx, nil),
					TimeoutMs:     remainingTimeoutMs(s.ctx),
				},
			},
		}
		if err := s.sess.enqueueSend(s.ctx, frame); err != nil {
			s.cleanup(err)
			return err
		}
		s.reqSent = true
		return nil
	}

	s.sendSeq++
	frame := &agentv1.TunnelMessage{
		Frame: &agentv1.TunnelMessage_StreamData{
			StreamData: &agentv1.TunnelStreamData{
				CorrelationId: s.call.id,
				Payload:       raw,
				Sequence:      s.sendSeq,
			},
		},
	}
	if err := s.sess.enqueueSend(s.ctx, frame); err != nil {
		s.cleanup(err)
		return err
	}
	return nil
}

func (s *tunnelClientStream) CloseSend() error {
	if !s.isBidi {
		return nil
	}
	s.sendMu.Lock()
	s.sendSeq++
	seq := s.sendSeq
	s.sendMu.Unlock()

	return s.sess.enqueueSend(s.ctx, &agentv1.TunnelMessage{
		Frame: &agentv1.TunnelMessage_StreamData{
			StreamData: &agentv1.TunnelStreamData{
				CorrelationId: s.call.id,
				EndOfStream:   true,
				Sequence:      seq,
			},
		},
	})
}

func (s *tunnelClientStream) RecvMsg(m any) error {
	respMsg, ok := m.(proto.Message)
	if !ok {
		s.cleanup(status.Errorf(codes.Internal, "tunnel stream recv: unsupported type %T", m))
		return status.Errorf(codes.Internal, "tunnel stream recv: unsupported type %T", m)
	}

	for {
		// Prioritize buffered chunks already delivered before checking closed channels.
		select {
		case resp := <-s.call.respCh:
			return s.handleResp(resp, respMsg)
		default:
		}

		select {
		case resp := <-s.call.respCh:
			return s.handleResp(resp, respMsg)
		case <-s.call.doneCh:
			// Drain any final response queued right before finish.
			select {
			case resp := <-s.call.respCh:
				return s.handleResp(resp, respMsg)
			default:
			}
			if err := s.call.terminalErr(); err != nil {
				return err
			}
			return io.EOF
		case <-s.sess.closedCh:
			if err := s.call.terminalErr(); err != nil {
				return err
			}
			return status.Errorf(codes.Unavailable, "node %q tunnel disconnected mid-stream", s.sess.nodeID)
		case <-s.ctx.Done():
			err := status.FromContextError(s.ctx.Err()).Err()
			s.cleanup(err)
			return err
		}
	}
}

func (s *tunnelClientStream) handleResp(resp *agentv1.TunnelDispatchResponse, dst proto.Message) error {
	if resp == nil {
		s.cleanup(io.EOF)
		return io.EOF
	}
	if resp.GetEndOfStream() {
		code := codes.Code(resp.GetStatusCode())
		if code != codes.OK {
			err := status.Error(code, resp.GetStatusMessage())
			s.cleanup(err)
			return err
		}
		if resp.GetIsStreamChunk() && len(resp.GetPayload()) > 0 {
			if err := proto.Unmarshal(resp.GetPayload(), dst); err != nil {
				uerr := status.Errorf(codes.Internal, "tunnel stream unmarshal: %v", err)
				s.cleanup(uerr)
				return uerr
			}
			s.cleanup(io.EOF)
			return nil
		}
		s.cleanup(io.EOF)
		return io.EOF
	}

	if err := proto.Unmarshal(resp.GetPayload(), dst); err != nil {
		uerr := status.Errorf(codes.Internal, "tunnel stream unmarshal chunk: %v", err)
		s.sess.sendCancel(s.call.id, uerr.Error())
		s.cleanup(uerr)
		return uerr
	}
	return nil
}
