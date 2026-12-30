package nodes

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
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

const defaultMaxGRPCMsgSize = 512 << 20 // 512 MiB for real application release archives

// AgentDialer opens a gRPC client connection to a managed node-agent daemon.
type AgentDialer interface {
	Dial(ctx context.Context, node NodeInfo) (agentv1.NodeAgentServiceClient, func() error, error)
}

// GRPCAgentDialerConfig configures transport credentials for dialing remote mTLS nodes.
// For single-host Unix-socket-only deployments, TLS fields may be left empty.
type GRPCAgentDialerConfig struct {
	CACertPEM        []byte
	ClientCertPEM    []byte
	ClientKeyPEM     []byte
	ExtraDialOptions []grpc.DialOption
}

// GRPCAgentDialer implements AgentDialer for both local Unix domain sockets (unix:///...)
// and remote mutually authenticated TLS TCP endpoints (host:port).
type GRPCAgentDialer struct {
	caPool       *x509.CertPool
	clientCert   *tls.Certificate
	extraOptions []grpc.DialOption
}

// NewGRPCAgentDialer validates any provided mTLS material and builds a reusable GRPCAgentDialer.
func NewGRPCAgentDialer(cfg GRPCAgentDialerConfig) (*GRPCAgentDialer, error) {
	d := &GRPCAgentDialer{}
	if len(cfg.ExtraDialOptions) > 0 {
		d.extraOptions = make([]grpc.DialOption, len(cfg.ExtraDialOptions))
		copy(d.extraOptions, cfg.ExtraDialOptions)
	}

	if len(cfg.CACertPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.CACertPEM) {
			return nil, fmt.Errorf("%w: failed to parse CA certificate PEM", ErrInvalidCA)
		}
		d.caPool = pool
	}

	if len(cfg.ClientCertPEM) > 0 || len(cfg.ClientKeyPEM) > 0 {
		if len(cfg.ClientCertPEM) == 0 || len(cfg.ClientKeyPEM) == 0 {
			return nil, fmt.Errorf("%w: both client cert and key PEM must be provided", ErrInvalidInput)
		}
		cert, err := tls.X509KeyPair(cfg.ClientCertPEM, cfg.ClientKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid client keypair: %v", ErrInvalidInput, err)
		}
		d.clientCert = &cert
	}

	return d, nil
}

// ValidateNodeAddress verifies that addr is either a safe absolute unix:///... socket URI
// or a valid host:port TCP endpoint with no traversal or control characters.
func ValidateNodeAddress(addr string) error {
	if addr == "" || strings.TrimSpace(addr) != addr || containsUnsafeControl(addr) {
		return fmt.Errorf("%w: empty or malformed address", ErrInvalidAddress)
	}
	if strings.ContainsAny(addr, " \t;") {
		return fmt.Errorf("%w: disallowed character in address", ErrInvalidAddress)
	}

	if strings.HasPrefix(addr, "unix://") {
		sockPath := strings.TrimPrefix(addr, "unix://")
		if sockPath == "" || !strings.HasPrefix(sockPath, "/") {
			return fmt.Errorf("%w: unix socket path must be absolute", ErrInvalidAddress)
		}
		for _, seg := range strings.Split(sockPath, "/") {
			if seg == ".." {
				return fmt.Errorf("%w: unix socket path must not contain traversal", ErrInvalidAddress)
			}
		}
		if path.Clean(sockPath) != sockPath {
			return fmt.Errorf("%w: unix socket path must be clean", ErrInvalidAddress)
		}
		return nil
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return fmt.Errorf("%w: expected unix:///path or host:port", ErrInvalidAddress)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%w: invalid TCP port %q", ErrInvalidAddress, portStr)
	}
	return nil
}

// Dial connects to the target node-agent using either Unix domain socket (insecure local
// permissions-guarded socket) or mTLS TCP (verifying server certificate against platform CA
// and presenting the platform client certificate).
func (d *GRPCAgentDialer) Dial(ctx context.Context, node NodeInfo) (agentv1.NodeAgentServiceClient, func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := ValidateNodeAddress(node.Address); err != nil {
		return nil, nil, err
	}

	opts := make([]grpc.DialOption, 0, len(d.extraOptions)+2)
	opts = append(opts, grpc.WithDefaultCallOptions(
		grpc.MaxCallRecvMsgSize(defaultMaxGRPCMsgSize),
		grpc.MaxCallSendMsgSize(defaultMaxGRPCMsgSize),
	))
	opts = append(opts, d.extraOptions...)

	var target string
	if strings.HasPrefix(node.Address, "unix://") {
		target = node.Address
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	} else {
		if d.caPool == nil || d.clientCert == nil {
			return nil, nil, fmt.Errorf("%w: mTLS CA and client credentials are required for TCP node %q", ErrInvalidCA, node.Address)
		}
		host, _, err := net.SplitHostPort(node.Address)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrInvalidAddress, err)
		}
		tlsCfg := &tls.Config{
			MinVersion:   tls.VersionTLS12,
			RootCAs:      d.caPool.Clone(),
			Certificates: []tls.Certificate{*d.clientCert},
			ServerName:   host,
		}
		target = "passthrough:///" + node.Address
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	}

	conn, err := grpc.NewClient(target, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("nodes: dial agent %q: %w", node.Address, err)
	}

	return agentv1.NewNodeAgentServiceClient(conn), conn.Close, nil
}
