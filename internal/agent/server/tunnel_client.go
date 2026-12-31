package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	defaultTunnelInitialBackoff    = 500 * time.Millisecond
	defaultTunnelMaxBackoff        = 30 * time.Second
	defaultTunnelHeartbeatInterval = 15 * time.Second
	defaultTunnelSendQueueSize     = 256
	defaultTunnelMaxConcurrent     = 128
	defaultTunnelBidiRecvBuffer    = 64
	tunnelClientProtocolVersion    = 1
)

// TunnelClientConfig configures the outbound reverse-tunnel client that connects
// a NAT/firewalled node-agent to the control plane's AgentTunnelService.
type TunnelClientConfig struct {
	// TargetAddr is the control plane gRPC endpoint (e.g. "control.example.com:9444").
	TargetAddr string

	// NodeID uniquely identifies this node-agent on the control plane.
	// Defaults to os.Hostname() when empty.
	NodeID string

	// AgentVersion is reported in TunnelRegister.
	AgentVersion string

	// Hostname overrides os.Hostname() in TunnelRegister.
	Hostname string

	// Metadata carries optional static key-value attributes in TunnelRegister.
	Metadata map[string]string

	// TLS configuration for outbound mTLS connection to control plane.
	TLSConfig     *tls.Config
	TLSCertFile   string
	TLSKeyFile    string
	TLSCAFile     string
	TLSServerName string
	// AllowInsecure permits plaintext TCP dialing (for local tests / dev only).
	AllowInsecure bool

	// DialOptions appends custom grpc.DialOption entries.
	DialOptions []grpc.DialOption

	// Exponential backoff bounds for automatic reconnection.
	InitialBackoff time.Duration
	MaxBackoff     time.Duration

	// HeartbeatInterval controls client-originated keepalive pings (may be
	// tuned by the server's TunnelRegisterAck.heartbeat_interval_ms).
	HeartbeatInterval time.Duration

	// SendQueueSize bounds outbound frames queued for transmission.
	SendQueueSize int

	// MaxConcurrentDispatches bounds concurrent local RPC handlers dispatched
	// simultaneously over the reverse tunnel.
	MaxConcurrentDispatches int

	// Logger receives structured lifecycle and reconnect logs.
	Logger *slog.Logger

	// OnStateChange is optionally invoked whenever the tunnel connects or disconnects.
	OnStateChange func(connected bool, err error)
}

func (c TunnelClientConfig) withDefaults() TunnelClientConfig {
	out := c
	if strings.TrimSpace(out.Hostname) == "" {
		if h, err := os.Hostname(); err == nil {
			out.Hostname = h
		}
	}
	if strings.TrimSpace(out.NodeID) == "" {
		out.NodeID = out.Hostname
	}
	if out.InitialBackoff <= 0 {
		out.InitialBackoff = defaultTunnelInitialBackoff
	}
	if out.MaxBackoff <= 0 {
		out.MaxBackoff = defaultTunnelMaxBackoff
	}
	if out.MaxBackoff < out.InitialBackoff {
		out.MaxBackoff = out.InitialBackoff
	}
	if out.HeartbeatInterval <= 0 {
		out.HeartbeatInterval = defaultTunnelHeartbeatInterval
	}
	if out.SendQueueSize <= 0 {
		out.SendQueueSize = defaultTunnelSendQueueSize
	}
	if out.MaxConcurrentDispatches <= 0 {
		out.MaxConcurrentDispatches = defaultTunnelMaxConcurrent
	}
	if out.Logger == nil {
		out.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return out
}

type localUnaryDispatch struct {
	srv  any
	desc grpc.MethodDesc
}

type localStreamDispatch struct {
	srv  any
	desc grpc.StreamDesc
}

// TunnelClient dials the control plane's AgentTunnelService.AgentConnect RPC
// with exponential backoff reconnection and dispatches incoming tunneled calls
// through the node-agent's local NodeAgentService and AgentAddonService handlers.
type TunnelClient struct {
	cfg               TunnelClientConfig
	unaryHandlers     map[string]localUnaryDispatch
	streamHandlers    map[string]localStreamDispatch
	supportedServices []string
}

// NewTunnelClient constructs a TunnelClient dispatching into nodeSrv and addonSrv.
func NewTunnelClient(
	cfg TunnelClientConfig,
	nodeSrv agentv1.NodeAgentServiceServer,
	addonSrv agentv1.AgentAddonServiceServer,
) (*TunnelClient, error) {
	c := cfg.withDefaults()
	if strings.TrimSpace(c.TargetAddr) == "" {
		return nil, errors.New("tunnel client TargetAddr must not be empty")
	}
	if strings.TrimSpace(c.NodeID) == "" {
		return nil, errors.New("tunnel client NodeID must not be empty")
	}
	if nodeSrv == nil && addonSrv == nil {
		return nil, errors.New("tunnel client requires at least one local service handler")
	}

	c.Metadata = maps.Clone(c.Metadata)
	tc := &TunnelClient{
		cfg:            c,
		unaryHandlers:  make(map[string]localUnaryDispatch),
		streamHandlers: make(map[string]localStreamDispatch),
	}

	if nodeSrv != nil {
		tc.registerServiceDesc(&agentv1.NodeAgentService_ServiceDesc, nodeSrv)
	}
	if addonSrv != nil {
		tc.registerServiceDesc(&agentv1.AgentAddonService_ServiceDesc, addonSrv)
	}

	return tc, nil
}

func (tc *TunnelClient) registerServiceDesc(sd *grpc.ServiceDesc, srv any) {
	tc.supportedServices = append(tc.supportedServices, sd.ServiceName)
	for _, m := range sd.Methods {
		full := "/" + sd.ServiceName + "/" + m.MethodName
		tc.unaryHandlers[full] = localUnaryDispatch{srv: srv, desc: m}
	}
	for _, s := range sd.Streams {
		full := "/" + sd.ServiceName + "/" + s.StreamName
		tc.streamHandlers[full] = localStreamDispatch{srv: srv, desc: s}
	}
}

func (tc *TunnelClient) buildDialOptions() ([]grpc.DialOption, error) {
	opts := make([]grpc.DialOption, 0, len(tc.cfg.DialOptions)+2)
	opts = append(opts, grpc.WithDefaultCallOptions(
		grpc.MaxCallRecvMsgSize(defaultMaxGRPCMsgSize),
		grpc.MaxCallSendMsgSize(defaultMaxGRPCMsgSize),
	))

	hasCustomCreds := false
	if tc.cfg.TLSConfig != nil {
		cloned := tc.cfg.TLSConfig.Clone()
		if cloned.MinVersion < tls.VersionTLS12 {
			cloned.MinVersion = tls.VersionTLS12
		}
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(cloned)))
		hasCustomCreds = true
	} else if tc.cfg.TLSCertFile != "" || tc.cfg.TLSKeyFile != "" || tc.cfg.TLSCAFile != "" {
		if tc.cfg.TLSCertFile == "" || tc.cfg.TLSKeyFile == "" || tc.cfg.TLSCAFile == "" {
			return nil, errors.New("tunnel client mTLS requires TLSCertFile, TLSKeyFile, and TLSCAFile")
		}
		cert, err := tls.LoadX509KeyPair(tc.cfg.TLSCertFile, tc.cfg.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load tunnel client TLS keypair: %w", err)
		}
		caPEM, err := os.ReadFile(tc.cfg.TLSCAFile)
		if err != nil {
			return nil, fmt.Errorf("read tunnel CA file %s: %w", tc.cfg.TLSCAFile, err)
		}
		caPool := x509.NewCertPool()
		if !caPool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("parse tunnel CA certificates from %s", tc.cfg.TLSCAFile)
		}
		serverName := tc.cfg.TLSServerName
		if serverName == "" {
			if h, _, err := net.SplitHostPort(tc.cfg.TargetAddr); err == nil {
				serverName = h
			}
		}
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			Certificates: []tls.Certificate{cert},
			RootCAs:      caPool,
			ServerName:   serverName,
			MinVersion:   tls.VersionTLS12,
		})))
		hasCustomCreds = true
	} else if tc.cfg.AllowInsecure {
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
		hasCustomCreds = true
	}

	opts = append(opts, tc.cfg.DialOptions...)
	if !hasCustomCreds && len(tc.cfg.DialOptions) == 0 {
		return nil, errors.New("tunnel client requires TLS credentials (TLSConfig or TLSCertFile+TLSKeyFile+TLSCAFile) or AllowInsecure=true")
	}
	return opts, nil
}

// Run maintains a persistent outbound reverse-tunnel connection until ctx is
// canceled, reconnecting automatically with exponential backoff on drops.
func (tc *TunnelClient) Run(ctx context.Context) error {
	dialOpts, err := tc.buildDialOptions()
	if err != nil {
		return err
	}

	backoff := tc.cfg.InitialBackoff
	for {
		if ctx.Err() != nil {
			return nil
		}

		connectedOnce, runErr := tc.runSession(ctx, dialOpts)
		if ctx.Err() != nil {
			return nil
		}
		if connectedOnce {
			backoff = tc.cfg.InitialBackoff
		}

		tc.cfg.Logger.Warn("agent reverse-tunnel disconnected; scheduling reconnect",
			"node_id", tc.cfg.NodeID,
			"target", tc.cfg.TargetAddr,
			"backoff", backoff.String(),
			"error", runErr,
		)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}

		backoff *= 2
		if backoff > tc.cfg.MaxBackoff {
			backoff = tc.cfg.MaxBackoff
		}
	}
}

func (tc *TunnelClient) runSession(ctx context.Context, dialOpts []grpc.DialOption) (bool, error) {
	target := tc.cfg.TargetAddr
	if !strings.Contains(target, "://") {
		target = "passthrough:///" + target
	}

	conn, err := grpc.NewClient(target, dialOpts...)
	if err != nil {
		return false, fmt.Errorf("dial tunnel %s: %w", tc.cfg.TargetAddr, err)
	}
	defer func() { _ = conn.Close() }()

	sessCtx, cancelSess := context.WithCancel(ctx)
	defer cancelSess()

	stream, err := agentv1.NewAgentTunnelServiceClient(conn).AgentConnect(sessCtx)
	if err != nil {
		return false, fmt.Errorf("open AgentConnect stream: %w", err)
	}

	// Register this node-agent as the very first frame.
	if err := stream.Send(&agentv1.TunnelMessage{
		Frame: &agentv1.TunnelMessage_Register{
			Register: &agentv1.TunnelRegister{
				NodeId:            tc.cfg.NodeID,
				AgentVersion:      tc.cfg.AgentVersion,
				Hostname:          tc.cfg.Hostname,
				SupportedServices: append([]string(nil), tc.supportedServices...),
				Metadata:          maps.Clone(tc.cfg.Metadata),
				ProtocolVersion:   tunnelClientProtocolVersion,
				SentAtUnixMs:      time.Now().UnixMilli(),
			},
		},
	}); err != nil {
		return false, fmt.Errorf("send tunnel register: %w", err)
	}

	ackMsg, err := stream.Recv()
	if err != nil {
		return false, fmt.Errorf("recv tunnel register_ack: %w", err)
	}
	ack := ackMsg.GetRegisterAck()
	if ack == nil || !ack.GetAccepted() {
		reason := "missing register_ack"
		if ack != nil && ack.GetErrorMessage() != "" {
			reason = ack.GetErrorMessage()
		}
		return false, fmt.Errorf("tunnel registration rejected: %s", reason)
	}

	hbInterval := tc.cfg.HeartbeatInterval
	if ack.GetHeartbeatIntervalMs() > 0 {
		hbInterval = time.Duration(ack.GetHeartbeatIntervalMs()) * time.Millisecond
	}

	tc.cfg.Logger.Info("agent reverse-tunnel established",
		"node_id", tc.cfg.NodeID,
		"session_id", ack.GetSessionId(),
		"target", tc.cfg.TargetAddr,
	)
	if tc.cfg.OnStateChange != nil {
		tc.cfg.OnStateChange(true, nil)
	}

	sess := &agentTunnelSession{
		client:      tc,
		ctx:         sessCtx,
		cancel:      cancelSess,
		stream:      stream,
		sendCh:      make(chan *agentv1.TunnelMessage, tc.cfg.SendQueueSize),
		closedCh:    make(chan struct{}),
		sem:         make(chan struct{}, tc.cfg.MaxConcurrentDispatches),
		activeCalls: make(map[string]*activeLocalCall),
	}

	var bgWG sync.WaitGroup
	bgWG.Add(2)
	go func() {
		defer bgWG.Done()
		sess.writeLoop()
	}()
	go func() {
		defer bgWG.Done()
		sess.heartbeatLoop(hbInterval)
	}()

	// Receive loop runs until peer closes, transport fails, or ctx cancels.
	recvErr := sess.readLoop()
	sess.close()
	bgWG.Wait()
	sess.dispatchWG.Wait()

	if tc.cfg.OnStateChange != nil {
		tc.cfg.OnStateChange(false, recvErr)
	}
	return true, recvErr
}

type activeLocalCall struct {
	cancel   context.CancelFunc
	recvCh   chan *agentv1.TunnelStreamData
	closeMu  sync.Mutex
	recvDone bool
}

func (c *activeLocalCall) deliverStreamData(d *agentv1.TunnelStreamData) {
	if c.recvCh == nil {
		return
	}
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	if c.recvDone {
		return
	}
	if d.GetEndOfStream() {
		c.recvDone = true
		close(c.recvCh)
		return
	}
	select {
	case c.recvCh <- d:
	default:
	}
}

func (c *activeLocalCall) closeRecv() {
	if c.recvCh == nil {
		return
	}
	c.closeMu.Lock()
	if !c.recvDone {
		c.recvDone = true
		close(c.recvCh)
	}
	c.closeMu.Unlock()
}

type agentTunnelSession struct {
	client *TunnelClient
	ctx    context.Context
	cancel context.CancelFunc
	stream grpc.BidiStreamingClient[agentv1.TunnelMessage, agentv1.TunnelMessage]
	sendCh chan *agentv1.TunnelMessage

	closedCh  chan struct{}
	closeOnce sync.Once
	hbSeq     atomic.Int64

	sem        chan struct{}
	dispatchWG sync.WaitGroup

	mu          sync.Mutex
	activeCalls map[string]*activeLocalCall
}

func (s *agentTunnelSession) close() {
	s.closeOnce.Do(func() {
		close(s.closedCh)
		s.cancel()
		s.mu.Lock()
		for k, c := range s.activeCalls {
			c.cancel()
			c.closeRecv()
			delete(s.activeCalls, k)
		}
		s.mu.Unlock()
	})
}

func (s *agentTunnelSession) trySend(msg *agentv1.TunnelMessage) bool {
	select {
	case <-s.closedCh:
		return false
	case s.sendCh <- msg:
		return true
	default:
		return false
	}
}

func (s *agentTunnelSession) enqueueSend(ctx context.Context, msg *agentv1.TunnelMessage) error {
	select {
	case <-s.closedCh:
		return status.Error(codes.Unavailable, "tunnel session closed")
	case <-ctx.Done():
		return status.FromContextError(ctx.Err()).Err()
	case s.sendCh <- msg:
		return nil
	}
}

func (s *agentTunnelSession) writeLoop() {
	for {
		select {
		case <-s.closedCh:
			return
		case msg := <-s.sendCh:
			if msg == nil {
				continue
			}
			if err := s.stream.Send(msg); err != nil {
				s.close()
				return
			}
		}
	}
}

func (s *agentTunnelSession) heartbeatLoop(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-s.closedCh:
			return
		case <-ticker.C:
			seq := s.hbSeq.Add(1)
			s.trySend(&agentv1.TunnelMessage{
				Frame: &agentv1.TunnelMessage_Heartbeat{
					Heartbeat: &agentv1.TunnelHeartbeat{
						Sequence:        seq,
						TimestampUnixMs: time.Now().UnixMilli(),
						IsAck:           false,
					},
				},
			})
		}
	}
}

func (s *agentTunnelSession) readLoop() error {
	for {
		msg, err := s.stream.Recv()
		if err != nil {
			return err
		}
		switch f := msg.GetFrame().(type) {
		case *agentv1.TunnelMessage_Heartbeat:
			if f.Heartbeat != nil && !f.Heartbeat.GetIsAck() {
				s.trySend(&agentv1.TunnelMessage{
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
				s.cancelActiveCall(f.Cancel.GetCorrelationId())
			}

		case *agentv1.TunnelMessage_StreamData:
			if f.StreamData != nil {
				s.mu.Lock()
				call := s.activeCalls[f.StreamData.GetCorrelationId()]
				s.mu.Unlock()
				if call != nil {
					call.deliverStreamData(f.StreamData)
				}
			}

		case *agentv1.TunnelMessage_DispatchRequest:
			if f.DispatchRequest != nil {
				s.startDispatch(f.DispatchRequest)
			}
		}
	}
}

func (s *agentTunnelSession) cancelActiveCall(corrID string) {
	s.mu.Lock()
	call := s.activeCalls[corrID]
	s.mu.Unlock()
	if call != nil {
		call.cancel()
		call.closeRecv()
	}
}

func (s *agentTunnelSession) startDispatch(req *agentv1.TunnelDispatchRequest) {
	corrID := req.GetCorrelationId()
	if corrID == "" {
		return
	}

	method := req.GetFullMethod()
	callKind := req.GetCallKind()
	var recvCh chan *agentv1.TunnelStreamData
	if strm, ok := s.client.streamHandlers[method]; ok {
		if strm.desc.ClientStreams {
			if callKind != agentv1.TunnelCallKind_TUNNEL_CALL_KIND_UNSPECIFIED &&
				callKind != agentv1.TunnelCallKind_TUNNEL_CALL_KIND_BIDI_STREAM {
				s.trySend(errorDispatchResponse(
					corrID,
					status.Errorf(codes.InvalidArgument, "method %q requires bidi stream call_kind, got %v", method, callKind),
				))
				return
			}
			recvCh = make(chan *agentv1.TunnelStreamData, defaultTunnelBidiRecvBuffer)
		} else if callKind == agentv1.TunnelCallKind_TUNNEL_CALL_KIND_UNARY ||
			callKind == agentv1.TunnelCallKind_TUNNEL_CALL_KIND_BIDI_STREAM {
			s.trySend(errorDispatchResponse(
				corrID,
				status.Errorf(codes.InvalidArgument, "method %q requires server stream call_kind, got %v", method, callKind),
			))
			return
		}
	} else if _, ok := s.client.unaryHandlers[method]; ok {
		if callKind == agentv1.TunnelCallKind_TUNNEL_CALL_KIND_SERVER_STREAM ||
			callKind == agentv1.TunnelCallKind_TUNNEL_CALL_KIND_BIDI_STREAM {
			s.trySend(errorDispatchResponse(
				corrID,
				status.Errorf(codes.InvalidArgument, "method %q requires unary call_kind, got %v", method, callKind),
			))
			return
		}
	}

	select {
	case s.sem <- struct{}{}:
	default:
		s.trySend(errorDispatchResponse(corrID, status.Error(codes.ResourceExhausted, "agent tunnel dispatch concurrency limit exceeded")))
		return
	}

	callCtx := s.ctx
	if len(req.GetMetadata()) > 0 {
		md := metadata.New(req.GetMetadata())
		callCtx = metadata.NewIncomingContext(callCtx, md)
	}
	var cancel context.CancelFunc
	if req.GetTimeoutMs() > 0 {
		callCtx, cancel = context.WithTimeout(callCtx, time.Duration(req.GetTimeoutMs())*time.Millisecond)
	} else {
		callCtx, cancel = context.WithCancel(callCtx)
	}

	active := &activeLocalCall{
		cancel: cancel,
		recvCh: recvCh,
	}

	s.mu.Lock()
	s.activeCalls[corrID] = active
	s.mu.Unlock()

	s.dispatchWG.Add(1)
	go func() {
		defer s.dispatchWG.Done()
		defer func() {
			<-s.sem
			cancel()
			active.closeRecv()
			s.mu.Lock()
			delete(s.activeCalls, corrID)
			s.mu.Unlock()
		}()
		s.executeDispatch(callCtx, req, active)
	}()
}

func (s *agentTunnelSession) executeDispatch(ctx context.Context, req *agentv1.TunnelDispatchRequest, active *activeLocalCall) {
	corrID := req.GetCorrelationId()
	method := req.GetFullMethod()

	defer func() {
		if r := recover(); r != nil {
			_ = s.enqueueSend(s.ctx, errorDispatchResponse(
				corrID,
				status.Errorf(codes.Internal, "agent tunnel dispatch %s panicked: %v", method, r),
			))
		}
	}()

	if unary, ok := s.client.unaryHandlers[method]; ok {
		dec := func(in any) error {
			msg, ok := in.(proto.Message)
			if !ok {
				return status.Errorf(codes.Internal, "unsupported request message type %T", in)
			}
			if len(req.GetPayload()) == 0 {
				return nil
			}
			return proto.Unmarshal(req.GetPayload(), msg)
		}

		out, err := unary.desc.Handler(unary.srv, ctx, dec, nil)
		if err != nil {
			_ = s.enqueueSend(s.ctx, errorDispatchResponse(corrID, err))
			return
		}
		var rawResp []byte
		if out != nil {
			msg, ok := out.(proto.Message)
			if !ok {
				_ = s.enqueueSend(s.ctx, errorDispatchResponse(corrID, status.Errorf(codes.Internal, "unsupported response message type %T", out)))
				return
			}
			var merr error
			rawResp, merr = proto.Marshal(msg)
			if merr != nil {
				_ = s.enqueueSend(s.ctx, errorDispatchResponse(corrID, status.Errorf(codes.Internal, "marshal response: %v", merr)))
				return
			}
		}

		_ = s.enqueueSend(s.ctx, &agentv1.TunnelMessage{
			Frame: &agentv1.TunnelMessage_DispatchResponse{
				DispatchResponse: &agentv1.TunnelDispatchResponse{
					CorrelationId: corrID,
					Payload:       rawResp,
					StatusCode:    int32(codes.OK),
					EndOfStream:   true,
				},
			},
		})
		return
	}

	if strm, ok := s.client.streamHandlers[method]; ok {
		srvStream := &tunnelServerStream{
			ctx:            ctx,
			sess:           s,
			corrID:         corrID,
			initialPayload: req.GetPayload(),
			isBidi:         strm.desc.ClientStreams,
			recvCh:         active.recvCh,
		}
		err := strm.desc.Handler(strm.srv, srvStream)
		if err != nil {
			_ = s.enqueueSend(s.ctx, errorDispatchResponse(corrID, err))
			return
		}
		_ = s.enqueueSend(s.ctx, &agentv1.TunnelMessage{
			Frame: &agentv1.TunnelMessage_DispatchResponse{
				DispatchResponse: &agentv1.TunnelDispatchResponse{
					CorrelationId: corrID,
					StatusCode:    int32(codes.OK),
					EndOfStream:   true,
				},
			},
		})
		return
	}

	_ = s.enqueueSend(s.ctx, errorDispatchResponse(
		corrID,
		status.Errorf(codes.Unimplemented, "method %q is not implemented on this node-agent", method),
	))
}

func errorDispatchResponse(corrID string, err error) *agentv1.TunnelMessage {
	st, ok := status.FromError(err)
	if !ok {
		st = status.New(codes.Internal, err.Error())
	}
	return &agentv1.TunnelMessage{
		Frame: &agentv1.TunnelMessage_DispatchResponse{
			DispatchResponse: &agentv1.TunnelDispatchResponse{
				CorrelationId: corrID,
				StatusCode:    int32(st.Code()),
				StatusMessage: st.Message(),
				EndOfStream:   true,
			},
		},
	}
}

// tunnelServerStream adapts a multiplexed TunnelDispatchRequest/Response exchange
// into grpc.ServerStream so standard generated gRPC stream handlers run unmodified.
type tunnelServerStream struct {
	ctx            context.Context
	sess           *agentTunnelSession
	corrID         string
	initialPayload []byte
	isBidi         bool
	recvCh         chan *agentv1.TunnelStreamData

	recvMu      sync.Mutex
	initialRead bool
	sendSeq     atomic.Int64
}

func (s *tunnelServerStream) SetHeader(metadata.MD) error  { return nil }
func (s *tunnelServerStream) SendHeader(metadata.MD) error { return nil }
func (s *tunnelServerStream) SetTrailer(metadata.MD)       {}
func (s *tunnelServerStream) Context() context.Context     { return s.ctx }

func (s *tunnelServerStream) SendMsg(m any) error {
	msg, ok := m.(proto.Message)
	if !ok {
		return status.Errorf(codes.Internal, "tunnel server stream send: unsupported type %T", m)
	}
	raw, err := proto.Marshal(msg)
	if err != nil {
		return status.Errorf(codes.Internal, "tunnel server stream marshal: %v", err)
	}
	seq := s.sendSeq.Add(1)
	return s.sess.enqueueSend(s.ctx, &agentv1.TunnelMessage{
		Frame: &agentv1.TunnelMessage_DispatchResponse{
			DispatchResponse: &agentv1.TunnelDispatchResponse{
				CorrelationId: s.corrID,
				Payload:       raw,
				IsStreamChunk: true,
				EndOfStream:   false,
				Sequence:      seq,
			},
		},
	})
}

func (s *tunnelServerStream) RecvMsg(m any) error {
	msg, ok := m.(proto.Message)
	if !ok {
		return status.Errorf(codes.Internal, "tunnel server stream recv: unsupported type %T", m)
	}

	if !s.isBidi {
		s.recvMu.Lock()
		already := s.initialRead
		s.initialRead = true
		s.recvMu.Unlock()
		if already {
			return io.EOF
		}
		if len(s.initialPayload) == 0 {
			return nil
		}
		return proto.Unmarshal(s.initialPayload, msg)
	}

	if s.recvCh == nil {
		return status.Error(codes.Internal, "tunnel bidi stream receive channel not initialized")
	}

	select {
	case <-s.ctx.Done():
		return status.FromContextError(s.ctx.Err()).Err()
	case data, ok := <-s.recvCh:
		if !ok || data == nil || data.GetEndOfStream() {
			return io.EOF
		}
		return proto.Unmarshal(data.GetPayload(), msg)
	}
}
