package fleet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

const defaultDirectMaxGRPCMsgSize = 512 << 20 // 512 MiB for real application release archives

// TransportMode reports how a connection to a node-agent was established.
type TransportMode string

const (
	TransportModeTunnel TransportMode = "reverse_tunnel"
	TransportModeDirect TransportMode = "direct_grpc"
)

// NodeEndpoint identifies a target managed node for unified fleet dialing.
type NodeEndpoint struct {
	NodeID  string
	Address string // Optional direct "unix:///..." or "host:port" mTLS endpoint.
}

// DirectDialer opens a direct gRPC ClientConnInterface to a node-agent when no
// reverse tunnel is active (or direct mode is preferred).
type DirectDialer interface {
	DialDirect(ctx context.Context, endpoint NodeEndpoint) (grpc.ClientConnInterface, func() error, error)
}

// DirectDialerFunc adapts a function to DirectDialer.
type DirectDialerFunc func(ctx context.Context, endpoint NodeEndpoint) (grpc.ClientConnInterface, func() error, error)

// DialDirect invokes f.
func (f DirectDialerFunc) DialDirect(ctx context.Context, endpoint NodeEndpoint) (grpc.ClientConnInterface, func() error, error) {
	return f(ctx, endpoint)
}

// NodeTransport is the unified fleet transport facade used by control-plane services
// to reach both NAT/firewalled reverse-tunneled nodes and direct Unix/mTLS nodes.
type NodeTransport interface {
	Dial(ctx context.Context, endpoint NodeEndpoint) (agentv1.NodeAgentServiceClient, func() error, error)
	DialAddon(ctx context.Context, endpoint NodeEndpoint) (agentv1.AgentAddonServiceClient, func() error, error)
	DialConn(ctx context.Context, endpoint NodeEndpoint) (grpc.ClientConnInterface, TransportMode, func() error, error)
	IsTunnelConnected(nodeID string) bool
}

// Compile-time assertion that FleetDialer implements NodeTransport.
var _ NodeTransport = (*FleetDialer)(nil)

// FleetDialerConfig configures a unified FleetDialer combining reverse-tunnel
// routing with direct Unix/mTLS gRPC fallback.
type FleetDialerConfig struct {
	Gateway      *TunnelGateway
	Direct       DirectDialer
	PreferDirect bool
}

// FleetDialer transparently routes RPCs over an active outbound reverse tunnel
// when available, falling back to direct Unix/mTLS gRPC dialing otherwise.
type FleetDialer struct {
	gateway      *TunnelGateway
	direct       DirectDialer
	preferDirect bool
}

// NewFleetDialer constructs a unified FleetDialer facade.
func NewFleetDialer(cfg FleetDialerConfig) *FleetDialer {
	return &FleetDialer{
		gateway:      cfg.Gateway,
		direct:       cfg.Direct,
		preferDirect: cfg.PreferDirect,
	}
}

// Gateway returns the underlying TunnelGateway (may be nil in direct-only setups).
func (d *FleetDialer) Gateway() *TunnelGateway {
	if d == nil {
		return nil
	}
	return d.gateway
}

// IsTunnelConnected reports whether nodeID currently has an active outbound reverse tunnel.
func (d *FleetDialer) IsTunnelConnected(nodeID string) bool {
	if d == nil || d.gateway == nil {
		return false
	}
	return d.gateway.IsConnected(nodeID)
}

// DialConn resolves the best transport for endpoint and returns the underlying
// grpc.ClientConnInterface, selected TransportMode, and cleanup close function.
func (d *FleetDialer) DialConn(ctx context.Context, endpoint NodeEndpoint) (grpc.ClientConnInterface, TransportMode, func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", nil, status.FromContextError(err).Err()
	}
	if d == nil {
		return nil, "", nil, status.Error(codes.FailedPrecondition, "fleet dialer is nil")
	}

	nodeID := strings.TrimSpace(endpoint.NodeID)
	addr := strings.TrimSpace(endpoint.Address)

	dialTunnel := func() (grpc.ClientConnInterface, TransportMode, func() error, bool) {
		if d.gateway != nil && nodeID != "" && d.gateway.IsConnected(nodeID) {
			return d.gateway.ClientConn(nodeID), TransportModeTunnel, func() error { return nil }, true
		}
		return nil, "", nil, false
	}

	if d.preferDirect && d.direct != nil && addr != "" {
		conn, closeFn, err := d.direct.DialDirect(ctx, endpoint)
		if err == nil {
			if closeFn == nil {
				closeFn = func() error { return nil }
			}
			return conn, TransportModeDirect, closeFn, nil
		}
		// Direct dial failed; fall back to reverse tunnel if connected.
		if tConn, mode, tClose, ok := dialTunnel(); ok {
			return tConn, mode, tClose, nil
		}
		return nil, "", nil, err
	}

	// Default mode: route over active reverse tunnel first, otherwise fall back to direct gRPC.
	if tConn, mode, tClose, ok := dialTunnel(); ok {
		return tConn, mode, tClose, nil
	}

	if d.direct != nil && addr != "" {
		conn, closeFn, err := d.direct.DialDirect(ctx, endpoint)
		if err != nil {
			return nil, "", nil, err
		}
		if closeFn == nil {
			closeFn = func() error { return nil }
		}
		return conn, TransportModeDirect, closeFn, nil
	}

	return nil, "", nil, status.Errorf(codes.Unavailable, "node %q has no active reverse tunnel and no direct address configured", nodeID)
}

// Dial opens a NodeAgentServiceClient over reverse tunnel or direct Unix/mTLS gRPC.
func (d *FleetDialer) Dial(ctx context.Context, endpoint NodeEndpoint) (agentv1.NodeAgentServiceClient, func() error, error) {
	conn, _, closeFn, err := d.DialConn(ctx, endpoint)
	if err != nil {
		return nil, nil, err
	}
	return agentv1.NewNodeAgentServiceClient(conn), closeFn, nil
}

// DialAddon opens an AgentAddonServiceClient over reverse tunnel or direct Unix/mTLS gRPC.
func (d *FleetDialer) DialAddon(ctx context.Context, endpoint NodeEndpoint) (agentv1.AgentAddonServiceClient, func() error, error) {
	conn, _, closeFn, err := d.DialConn(ctx, endpoint)
	if err != nil {
		return nil, nil, err
	}
	return agentv1.NewAgentAddonServiceClient(conn), closeFn, nil
}

// GRPCDirectDialerConfig configures mTLS/Unix credentials for direct node-agent dialing.
type GRPCDirectDialerConfig struct {
	CACertPEM        []byte
	ClientCertPEM    []byte
	ClientKeyPEM     []byte
	AllowInsecureTCP bool
	ExtraDialOptions []grpc.DialOption
}

// GRPCDirectDialer implements DirectDialer for direct unix:///... sockets and
// remote mTLS TCP host:port endpoints.
type GRPCDirectDialer struct {
	caPool           *x509.CertPool
	clientCert       *tls.Certificate
	allowInsecureTCP bool
	extraOptions     []grpc.DialOption
}

// NewGRPCDirectDialer validates any provided mTLS material and builds a DirectDialer.
func NewGRPCDirectDialer(cfg GRPCDirectDialerConfig) (*GRPCDirectDialer, error) {
	d := &GRPCDirectDialer{
		allowInsecureTCP: cfg.AllowInsecureTCP,
	}
	if len(cfg.ExtraDialOptions) > 0 {
		d.extraOptions = append([]grpc.DialOption(nil), cfg.ExtraDialOptions...)
	}

	if len(cfg.CACertPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.CACertPEM) {
			return nil, status.Error(codes.InvalidArgument, "fleet: failed to parse CA certificate PEM")
		}
		d.caPool = pool
	}

	if len(cfg.ClientCertPEM) > 0 || len(cfg.ClientKeyPEM) > 0 {
		if len(cfg.ClientCertPEM) == 0 || len(cfg.ClientKeyPEM) == 0 {
			return nil, status.Error(codes.InvalidArgument, "fleet: both client cert and key PEM must be provided")
		}
		cert, err := tls.X509KeyPair(cfg.ClientCertPEM, cfg.ClientKeyPEM)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "fleet: invalid client keypair: %v", err)
		}
		d.clientCert = &cert
	}

	return d, nil
}

// ValidateDirectAddress verifies that addr is either a clean absolute unix:///path
// or a valid host:port TCP endpoint without traversal or control bytes.
func ValidateDirectAddress(addr string) error {
	if addr == "" || strings.TrimSpace(addr) != addr {
		return status.Error(codes.InvalidArgument, "fleet: empty or malformed node address")
	}
	for i := 0; i < len(addr); i++ {
		if addr[i] < 0x20 || addr[i] == 0x7f {
			return status.Error(codes.InvalidArgument, "fleet: node address contains control characters")
		}
	}
	if strings.ContainsAny(addr, " \t;") {
		return status.Error(codes.InvalidArgument, "fleet: node address contains forbidden characters")
	}

	if strings.HasPrefix(addr, "unix://") {
		sockPath := strings.TrimPrefix(addr, "unix://")
		if sockPath == "" || !strings.HasPrefix(sockPath, "/") {
			return status.Error(codes.InvalidArgument, "fleet: unix socket path must be absolute")
		}
		for _, seg := range strings.Split(sockPath, "/") {
			if seg == ".." {
				return status.Error(codes.InvalidArgument, "fleet: unix socket path must not contain traversal")
			}
		}
		if path.Clean(sockPath) != sockPath {
			return status.Error(codes.InvalidArgument, "fleet: unix socket path must be clean")
		}
		return nil
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return status.Error(codes.InvalidArgument, "fleet: address must be unix:///path or host:port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return status.Errorf(codes.InvalidArgument, "fleet: invalid TCP port %q", portStr)
	}
	return nil
}

// DialDirect opens a direct gRPC ClientConn to endpoint.Address.
func (d *GRPCDirectDialer) DialDirect(ctx context.Context, endpoint NodeEndpoint) (grpc.ClientConnInterface, func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, status.FromContextError(err).Err()
	}
	if err := ValidateDirectAddress(endpoint.Address); err != nil {
		return nil, nil, err
	}

	opts := make([]grpc.DialOption, 0, len(d.extraOptions)+2)
	opts = append(opts, grpc.WithDefaultCallOptions(
		grpc.MaxCallRecvMsgSize(defaultDirectMaxGRPCMsgSize),
		grpc.MaxCallSendMsgSize(defaultDirectMaxGRPCMsgSize),
	))
	opts = append(opts, d.extraOptions...)

	var target string
	if strings.HasPrefix(endpoint.Address, "unix://") {
		target = endpoint.Address
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	} else if d.caPool != nil && d.clientCert != nil {
		host, _, err := net.SplitHostPort(endpoint.Address)
		if err != nil {
			return nil, nil, status.Errorf(codes.InvalidArgument, "fleet: invalid TCP address %q: %v", endpoint.Address, err)
		}
		tlsCfg := &tls.Config{
			MinVersion:   tls.VersionTLS12,
			RootCAs:      d.caPool.Clone(),
			Certificates: []tls.Certificate{*d.clientCert},
			ServerName:   host,
		}
		target = "passthrough:///" + endpoint.Address
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	} else if d.allowInsecureTCP {
		target = "passthrough:///" + endpoint.Address
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	} else {
		return nil, nil, status.Errorf(codes.FailedPrecondition, "fleet: mTLS credentials required for direct TCP node %q", endpoint.Address)
	}

	conn, err := grpc.NewClient(target, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("fleet: dial direct %q: %w", endpoint.Address, err)
	}
	return conn, conn.Close, nil
}
