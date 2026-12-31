package main

import (
	"context"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/hosting-panel/hosting-panel/internal/agent/server"
)

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func firstEnvOrDefault(fallback string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return fallback
}

func envBoolOrDefault(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func parseConfig(args []string) (AgentRuntimeConfig, error) {
	fsFlags := flag.NewFlagSet("node-agent", flag.ContinueOnError)

	var (
		unixSocket       = fsFlags.String("unix-socket", envOrDefault("NODE_AGENT_UNIX_SOCKET", ""), "Unix domain socket path (defaults to /run/hosting-panel/agent.sock when --mtls-addr is unset)")
		socketModeStr    = fsFlags.String("socket-mode", envOrDefault("NODE_AGENT_SOCKET_MODE", "0660"), "Unix domain socket octal file mode")
		mtlsAddr         = fsFlags.String("mtls-addr", envOrDefault("NODE_AGENT_MTLS_ADDR", ""), "mTLS TCP listen address (e.g. :9443)")
		caCert           = fsFlags.String("ca-cert", envOrDefault("NODE_AGENT_CA_CERT", ""), "Client CA certificate PEM path for mTLS")
		serverCert       = fsFlags.String("server-cert", envOrDefault("NODE_AGENT_SERVER_CERT", ""), "Server certificate PEM path for mTLS")
		serverKey        = fsFlags.String("server-key", envOrDefault("NODE_AGENT_SERVER_KEY", ""), "Server private key PEM path for mTLS")
		appsRoot         = fsFlags.String("apps-root", envOrDefault("NODE_AGENT_APPS_ROOT", defaultAppsRoot), "Base directory for tenant application roots")
		secretsDir       = fsFlags.String("secrets-dir", envOrDefault("NODE_AGENT_SECRETS_DIR", defaultSecretsDir), "Base directory for 0640 application secrets files")
		nginxManagedDir  = fsFlags.String("nginx-managed-dir", envOrDefault("NODE_AGENT_NGINX_MANAGED_DIR", defaultNginxManagedDir), "Directory for live platform-managed Nginx site configs")
		nginxStagingDir  = fsFlags.String("nginx-staging-dir", envOrDefault("NODE_AGENT_NGINX_STAGING_DIR", defaultNginxStagingDir), "Directory for staging and validating Nginx site configs")
		systemdDir       = fsFlags.String("systemd-dir", envOrDefault("NODE_AGENT_SYSTEMD_DIR", defaultSystemdUnitsDir), "Directory for managed systemd service unit files")
		lockDir          = fsFlags.String("lock-dir", envOrDefault("NODE_AGENT_LOCK_DIR", defaultLockDir), "Directory for host-level kernel flock(2) files")
		cgroupRoot       = fsFlags.String("cgroup-root", envOrDefault("NODE_AGENT_CGROUP_ROOT", defaultCgroupRoot), "Root directory of cgroups v2 filesystem")
		sshConfigPath    = fsFlags.String("ssh-config-path", envOrDefault("NODE_AGENT_SSH_CONFIG_PATH", defaultSSHConfigPath), "Managed OpenSSH drop-in configuration path")
		proftpdConf      = fsFlags.String("proftpd-config-path", envOrDefault("NODE_AGENT_PROFTPD_CONFIG_PATH", defaultProFTPDConfigPath), "Managed ProFTPD drop-in configuration path")
		proftpdAuthFile  = fsFlags.String("proftpd-auth-user-file", envOrDefault("NODE_AGENT_PROFTPD_AUTH_USER_FILE", defaultProFTPDAuthUserFile), "Managed ProFTPD virtual AuthUserFile path")
		accessStateDir   = fsFlags.String("access-state-dir", envOrDefault("NODE_AGENT_ACCESS_STATE_DIR", defaultAccessStateDir), "Directory for persisted access account registry state")
		backupsDir       = fsFlags.String("backups-dir", envOrDefault("NODE_AGENT_BACKUPS_DIR", defaultBackupsDir), "Default directory for local application backups")
		dumpsDir         = fsFlags.String("dumps-dir", envOrDefault("NODE_AGENT_DUMPS_DIR", defaultDumpsDir), "Default directory for per-app database dumps")
		dryRunOS         = fsFlags.Bool("dry-run-os", envBoolOrDefault("NODE_AGENT_DRY_RUN_OS", false), "Skip external OS daemon commands (systemctl, nginx -t/-s, useradd) while performing real filesystem operations")
		agentVersion     = fsFlags.String("version", envOrDefault("NODE_AGENT_VERSION", defaultAgentVersion), "Reported node-agent version string")
		tunnelAddr       = fsFlags.String("tunnel-addr", firstEnvOrDefault("", "AGENT_TUNNEL_ADDR", "NODE_AGENT_TUNNEL_ADDR"), "Optional control-plane AgentTunnelService address for outbound reverse tunnel (default off)")
		tunnelNodeID     = fsFlags.String("tunnel-node-id", firstEnvOrDefault("", "AGENT_TUNNEL_NODE_ID", "NODE_AGENT_TUNNEL_NODE_ID"), "Node ID advertised when registering on the outbound reverse tunnel (defaults to hostname)")
		tunnelCACert     = fsFlags.String("tunnel-ca-cert", firstEnvOrDefault("", "AGENT_TUNNEL_CA_CERT", "NODE_AGENT_TUNNEL_CA_CERT"), "CA certificate PEM path for outbound reverse-tunnel mTLS (falls back to --ca-cert)")
		tunnelClientCert = fsFlags.String("tunnel-client-cert", firstEnvOrDefault("", "AGENT_TUNNEL_CLIENT_CERT", "NODE_AGENT_TUNNEL_CLIENT_CERT"), "Client certificate PEM path for outbound reverse-tunnel mTLS (falls back to --server-cert)")
		tunnelClientKey  = fsFlags.String("tunnel-client-key", firstEnvOrDefault("", "AGENT_TUNNEL_CLIENT_KEY", "NODE_AGENT_TUNNEL_CLIENT_KEY"), "Client private key PEM path for outbound reverse-tunnel mTLS (falls back to --server-key)")
		tunnelServerName = fsFlags.String("tunnel-server-name", firstEnvOrDefault("", "AGENT_TUNNEL_SERVER_NAME", "NODE_AGENT_TUNNEL_SERVER_NAME"), "Optional TLS SNI server name for outbound reverse-tunnel mTLS")
		tunnelInsecure   = fsFlags.Bool("tunnel-insecure", envBoolOrDefault("AGENT_TUNNEL_INSECURE", false), "Permit plaintext outbound reverse-tunnel TCP connection (dev/test only)")
	)

	if err := fsFlags.Parse(args); err != nil {
		return AgentRuntimeConfig{}, err
	}

	parsedMode, err := strconv.ParseUint(*socketModeStr, 8, 32)
	if err != nil {
		return AgentRuntimeConfig{}, fmt.Errorf("invalid --socket-mode %q: %w", *socketModeStr, err)
	}

	cfg := AgentRuntimeConfig{
		UnixSocket:           *unixSocket,
		SocketMode:           fs.FileMode(parsedMode),
		MTLSAddr:             *mtlsAddr,
		CACertFile:           *caCert,
		ServerCertFile:       *serverCert,
		ServerKeyFile:        *serverKey,
		AppsRoot:             *appsRoot,
		SecretsDir:           *secretsDir,
		NginxManagedDir:      *nginxManagedDir,
		NginxStagingDir:      *nginxStagingDir,
		SystemdUnitsDir:      *systemdDir,
		LockDir:              *lockDir,
		CgroupRoot:           *cgroupRoot,
		SSHConfigPath:        *sshConfigPath,
		ProFTPDConfigPath:    *proftpdConf,
		ProFTPDAuthUserFile:  *proftpdAuthFile,
		AccessStateDir:       *accessStateDir,
		BackupsDir:           *backupsDir,
		DumpsDir:             *dumpsDir,
		DryRunOS:             *dryRunOS,
		AgentVersion:         *agentVersion,
		TunnelAddr:           *tunnelAddr,
		TunnelNodeID:         *tunnelNodeID,
		TunnelCACertFile:     *tunnelCACert,
		TunnelClientCertFile: *tunnelClientCert,
		TunnelClientKeyFile:  *tunnelClientKey,
		TunnelServerName:     *tunnelServerName,
		TunnelInsecure:       *tunnelInsecure,
	}
	return cfg.withDefaults(), nil
}

func run(ctx context.Context, args []string, logger *slog.Logger) error {
	cfg, err := parseConfig(args)
	if err != nil {
		return err
	}

	agentSrv, err := BuildServer(cfg)
	if err != nil {
		return fmt.Errorf("build node-agent server: %w", err)
	}
	defer func() { _ = agentSrv.Close() }()

	addonSrv := BuildAddonServer(cfg)
	srvCfg := BuildServerConfig(cfg)
	srvCfg.AddonServer = addonSrv
	srvCfg.OnReady = func(addrs server.BoundAddresses) {
		logger.Info("node-agent listening",
			"unix_socket", addrs.UnixSocketPath,
			"mtls_addr", addrs.TCPAddr,
			"tunnel_addr", cfg.TunnelAddr,
			"apps_root", cfg.AppsRoot,
			"dry_run_os", cfg.DryRunOS,
		)
	}

	tunnelClient, err := BuildTunnelClient(cfg, agentSrv, addonSrv, logger)
	if err != nil {
		return fmt.Errorf("build node-agent tunnel client: %w", err)
	}

	if tunnelClient == nil {
		if err := server.ListenAndServe(ctx, srvCfg, agentSrv); err != nil {
			return fmt.Errorf("serve node-agent: %w", err)
		}
		logger.Info("node-agent shut down cleanly")
		return nil
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	tunnelErrCh := make(chan error, 1)
	go func() {
		err := tunnelClient.Run(runCtx)
		if err != nil {
			cancelRun()
		}
		tunnelErrCh <- err
	}()

	serveErr := server.ListenAndServe(runCtx, srvCfg, agentSrv)
	cancelRun()
	tunnelErr := <-tunnelErrCh

	if serveErr != nil {
		return fmt.Errorf("serve node-agent: %w", serveErr)
	}
	if tunnelErr != nil {
		return fmt.Errorf("run node-agent tunnel client: %w", tunnelErr)
	}
	logger.Info("node-agent shut down cleanly")
	return nil
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], logger); err != nil {
		logger.Error("node-agent exited with error", "error", err)
		os.Exit(1)
	}
}
