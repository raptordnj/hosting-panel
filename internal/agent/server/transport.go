package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const (
	defaultUnixSocketMode      fs.FileMode = 0o660
	defaultGracefulStopTimeout             = 5 * time.Second
	defaultMaxGRPCMsgSize                  = 512 << 20 // 512 MiB for real application release archives
)

// ServerConfig configures Unix domain socket and/or mTLS TCP listeners for AgentServer.
type ServerConfig struct {
	// UnixSocketPath enables the local Unix domain socket listener (e.g. "/run/hosting-panel/agent.sock"
	// or "unix:///run/hosting-panel/agent.sock"). Defaults to mode 0660.
	UnixSocketPath string
	// SocketMode overrides the Unix domain socket mode (defaults to 0660 when zero).
	SocketMode fs.FileMode

	// TCPListenAddr enables the remote mTLS TCP listener (e.g. ":9443" or "127.0.0.1:0").
	// Plaintext TCP is forbidden; mTLS with tls.RequireAndVerifyClientCert is enforced.
	TCPListenAddr string

	// TLSConfig optionally supplies a pre-configured TLS config for mTLS TCP.
	// If nil, TLSCertFile, TLSKeyFile, and TLSClientCAFile must be set.
	TLSConfig       *tls.Config
	TLSCertFile     string
	TLSKeyFile      string
	TLSClientCAFile string

	// GracefulStopTimeout bounds graceful shutdown before falling back to Stop(). Defaults to 5s.
	GracefulStopTimeout time.Duration

	// ServerOptions appends optional grpc.ServerOption entries to each gRPC server instance.
	ServerOptions []grpc.ServerOption

	// AddonServer optionally registers a custom capability-gated AgentAddonServiceServer.
	// When nil, a default empty fail-closed AgentAddonServer is registered automatically.
	AddonServer agentv1.AgentAddonServiceServer

	// OnReady is invoked once all configured listeners are bound and ready to accept connections.
	OnReady func(BoundAddresses)
}

// BoundAddresses reports the actual bound listener addresses once ListenAndServe is ready.
type BoundAddresses struct {
	UnixSocketPath string
	TCPAddr        string
}

type activeListener struct {
	ln      net.Listener
	grpcSrv *grpc.Server
	cleanup func()
}

// ListenAndServe binds the configured Unix domain socket (0660) and/or mTLS TCP listener,
// serves NodeAgentService until ctx is canceled or a fatal serve error occurs, and shuts down cleanly.
func ListenAndServe(ctx context.Context, cfg ServerConfig, srv *AgentServer) error {
	if srv == nil {
		return errors.New("agent server must not be nil")
	}

	sockPath := strings.TrimPrefix(strings.TrimSpace(cfg.UnixSocketPath), "unix://")
	tcpAddr := strings.TrimSpace(cfg.TCPListenAddr)
	if sockPath == "" && tcpAddr == "" {
		return errors.New("at least one of UnixSocketPath or TCPListenAddr must be configured")
	}

	var (
		listeners []activeListener
		addrs     BoundAddresses
	)
	closeAllListeners := func() {
		for _, item := range listeners {
			_ = item.ln.Close()
			if item.cleanup != nil {
				item.cleanup()
			}
		}
	}

	addonSrv := cfg.AddonServer
	if addonSrv == nil {
		addonSrv = NewAgentAddonServer(nil)
	}

	if sockPath != "" {
		mode := cfg.SocketMode
		if mode == 0 {
			mode = defaultUnixSocketMode
		}
		unixLn, err := listenUnixSafe(sockPath, mode)
		if err != nil {
			closeAllListeners()
			return err
		}
		opts := make([]grpc.ServerOption, 0, len(cfg.ServerOptions)+2)
		opts = append(opts, grpc.MaxRecvMsgSize(defaultMaxGRPCMsgSize), grpc.MaxSendMsgSize(defaultMaxGRPCMsgSize))
		opts = append(opts, cfg.ServerOptions...)
		grpcSrv := grpc.NewServer(opts...)
		agentv1.RegisterNodeAgentServiceServer(grpcSrv, srv)
		agentv1.RegisterAgentAddonServiceServer(grpcSrv, addonSrv)

		addrs.UnixSocketPath = sockPath
		listeners = append(listeners, activeListener{
			ln:      unixLn,
			grpcSrv: grpcSrv,
			cleanup: func() {
				_ = os.Remove(sockPath)
			},
		})
	}

	if tcpAddr != "" {
		tlsCfg, err := buildMTLSConfig(cfg)
		if err != nil {
			closeAllListeners()
			return err
		}
		tcpLn, err := net.Listen("tcp", tcpAddr)
		if err != nil {
			closeAllListeners()
			return fmt.Errorf("listen tcp %s: %w", tcpAddr, err)
		}
		opts := make([]grpc.ServerOption, 0, len(cfg.ServerOptions)+3)
		opts = append(opts, grpc.MaxRecvMsgSize(defaultMaxGRPCMsgSize), grpc.MaxSendMsgSize(defaultMaxGRPCMsgSize))
		opts = append(opts, cfg.ServerOptions...)
		opts = append(opts, grpc.Creds(credentials.NewTLS(tlsCfg)))
		grpcSrv := grpc.NewServer(opts...)
		agentv1.RegisterNodeAgentServiceServer(grpcSrv, srv)
		agentv1.RegisterAgentAddonServiceServer(grpcSrv, addonSrv)

		addrs.TCPAddr = tcpLn.Addr().String()
		listeners = append(listeners, activeListener{
			ln:      tcpLn,
			grpcSrv: grpcSrv,
		})
	}

	if cfg.OnReady != nil {
		cfg.OnReady(addrs)
	}

	serveErrCh := make(chan error, len(listeners))
	var wg sync.WaitGroup
	for _, item := range listeners {
		wg.Add(1)
		go func(al activeListener) {
			defer wg.Done()
			if err := al.grpcSrv.Serve(al.ln); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
				serveErrCh <- err
			}
		}(item)
	}

	var firstErr error
	select {
	case <-ctx.Done():
	case err := <-serveErrCh:
		firstErr = err
	}

	timeout := cfg.GracefulStopTimeout
	if timeout <= 0 {
		timeout = defaultGracefulStopTimeout
	}
	stopAll(listeners, timeout)
	wg.Wait()

	for _, item := range listeners {
		if item.cleanup != nil {
			item.cleanup()
		}
	}

	return firstErr
}

func stopAll(listeners []activeListener, timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		for _, item := range listeners {
			wg.Add(1)
			go func(s *grpc.Server) {
				defer wg.Done()
				s.GracefulStop()
			}(item.grpcSrv)
		}
		wg.Wait()
		close(done)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		for _, item := range listeners {
			item.grpcSrv.Stop()
		}
		<-done
	}
}

func listenUnixSafe(sockPath string, mode fs.FileMode) (net.Listener, error) {
	if sockPath == "" || hasControlChars(sockPath) || strings.Contains(sockPath, "..") {
		return nil, fmt.Errorf("invalid unix socket path %q", sockPath)
	}
	dir := filepath.Dir(sockPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create unix socket parent dir %s: %w", dir, err)
	}

	// Safely inspect and remove any stale socket file without touching regular files or active sockets.
	fi, err := os.Lstat(sockPath)
	if err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to remove non-socket path %s (mode %s)", sockPath, fi.Mode())
		}
		conn, dialErr := net.DialTimeout("unix", sockPath, 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("unix socket %s is already active", sockPath)
		}
		if rmErr := os.Remove(sockPath); rmErr != nil {
			return nil, fmt.Errorf("remove stale unix socket %s: %w", sockPath, rmErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("lstat unix socket %s: %w", sockPath, err)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, mode); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod unix socket %s to %04o: %w", sockPath, mode, err)
	}
	return ln, nil
}

func buildMTLSConfig(cfg ServerConfig) (*tls.Config, error) {
	if cfg.TLSConfig != nil {
		cloned := cfg.TLSConfig.Clone()
		if len(cloned.Certificates) == 0 && cloned.GetCertificate == nil {
			return nil, errors.New("mTLS TLSConfig must configure a server certificate")
		}
		if cloned.ClientCAs == nil {
			return nil, errors.New("mTLS TLSConfig must configure ClientCAs")
		}
		cloned.ClientAuth = tls.RequireAndVerifyClientCert
		if cloned.MinVersion < tls.VersionTLS12 {
			cloned.MinVersion = tls.VersionTLS13
		}
		return cloned, nil
	}

	if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" || cfg.TLSClientCAFile == "" {
		return nil, errors.New("TCPListenAddr requires mTLS credentials (TLSConfig or TLSCertFile + TLSKeyFile + TLSClientCAFile)")
	}

	serverCert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load server TLS keypair: %w", err)
	}
	caPEM, err := os.ReadFile(cfg.TLSClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("read client CA file %s: %w", cfg.TLSClientCAFile, err)
	}
	clientPool := x509.NewCertPool()
	if !clientPool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("parse client CA certificates from %s", cfg.TLSClientCAFile)
	}

	return &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    clientPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}, nil
}
