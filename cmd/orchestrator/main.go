package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	appsrepo "github.com/hosting-panel/hosting-panel/internal/modules/applications/repo"
	hostingrepo "github.com/hosting-panel/hosting-panel/internal/modules/hosting/repo"
	identityrepo "github.com/hosting-panel/hosting-panel/internal/modules/identity/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	nodesrepo "github.com/hosting-panel/hosting-panel/internal/modules/nodes/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/coordination"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	orchrepo "github.com/hosting-panel/hosting-panel/internal/services/orchestrator/repo"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

// Config configures the cmd/orchestrator service entrypoint.
type Config = orchrepo.RunnerConfig

// Runner represents a live running orchestrator replica exposing /healthz, /readyz,
// background Sweeper, and Valkey Streams workflow consumer.
type Runner = orchrepo.Runner

// Start validates cfg, connects to PostgreSQL + Cache Valkey (allkeys-lru) +
// Queue Valkey (noeviction), wires composition-root PostgreSQL AppHydrator &
// dynamic node address discovery, starts the Orchestrator consumer, Sweeper,
// and health HTTP endpoints, and returns the running Runner.
func Start(ctx context.Context, cfg Config) (*Runner, error) {
	if cfg.AppHydrator == nil && cfg.AppHydratorFactory == nil {
		cfg.AppHydratorFactory = func(pool *pgxpool.Pool, enc *crypto.Encryptor) orchestrator.AppHydrator {
			return newPostgresAppHydrator(appsrepo.NewPostgresStore(pool), enc)
		}
	}
	if cfg.NodeAddressResolver == nil && cfg.NodeAddressResolverFactory == nil {
		cfg.NodeAddressResolverFactory = func(pool *pgxpool.Pool, staticAddrs map[string]string, defaultAddr string) orchrepo.NodeAddressResolver {
			return newDynamicNodeAddressResolver(nodesrepo.NewPostgresRepository(pool), staticAddrs, defaultAddr)
		}
	}
	if cfg.AuditSink == nil && cfg.AuditSinkFactory == nil {
		cfg.AuditSinkFactory = func(pool *pgxpool.Pool) orchestrator.AuditSink {
			return newIdentityAuditSinkAdapter(identityrepo.NewPostgresRepository(pool))
		}
	}
	cfg.BackgroundWorkerFactories = append(cfg.BackgroundWorkerFactories, func(
		pool *pgxpool.Pool,
		queueClient *redis.Client,
		dialer orchestrator.AgentDialer,
		invalidator orchestrator.CacheInvalidator,
		instanceID string,
		logger *slog.Logger,
	) (func(ctx context.Context) error, error) {
		hRepo := hostingrepo.NewPostgresRepository(pool)
		idRepo := identityrepo.NewPostgresRepository(pool)
		elector, err := coordination.NewElector(pool, coordination.Config{
			LeaseName: orchestrator.DefaultHostingLeaderLeaseName,
			HolderID:  instanceID,
		})
		if err != nil {
			return nil, err
		}
		reconciler, err := orchestrator.NewHostingReconciler(orchestrator.HostingReconcilerConfig{
			Store:       hRepo,
			Dialer:      dialer,
			Invalidator: invalidator,
			Queue:       queue.NewRedisStreamQueue(queueClient),
			Elector:     elector,
			ConsumerName: instanceID,
			Logger:      logger,
			RevokeSessions: func(ctx context.Context, userID string) error {
				return idRepo.RevokeUserSessions(ctx, userID, time.Now().UTC())
			},
		})
		if err != nil {
			return nil, err
		}
		return reconciler.Run, nil
	})
	return orchrepo.StartRunner(ctx, cfg)
}

// ParseConfig loads orchestrator configuration from environment variables and CLI flags
// (CLI flags take precedence over environment variables).
func ParseConfig(args []string, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}

	defaultBlobDir := firstNonEmpty(getenv("BLOB_DIR"), getenv("BLOB_STORE_DIR"), "/var/lib/hosting-panel/blobs")
	defaultHealthAddr := firstNonEmpty(getenv("HEALTH_ADDR"), ":8081")
	defaultAgentSocket := firstNonEmpty(getenv("AGENT_SOCKET_PATH"), "/run/hosting-panel/agent.sock")
	defaultStream := firstNonEmpty(getenv("WORKFLOW_STREAM"), orchrepo.DefaultWorkflowStream)
	defaultDLQStream := firstNonEmpty(getenv("WORKFLOW_DLQ_STREAM"), orchrepo.DefaultWorkflowDLQStream)
	defaultGroup := firstNonEmpty(getenv("CONSUMER_GROUP"), orchrepo.DefaultConsumerGroup)
	defaultKEK := firstNonEmpty(getenv("MASTER_KEK"), getenv("MASTER_KEK_B64"))

	defaultLeaseTTL, err := parseEnvDuration(getenv("LEASE_TTL"), 30*time.Second, "LEASE_TTL")
	if err != nil {
		return Config{}, err
	}
	defaultSweepInterval, err := parseEnvDuration(getenv("SWEEP_INTERVAL"), 5*time.Second, "SWEEP_INTERVAL")
	if err != nil {
		return Config{}, err
	}
	defaultLockTTL, err := parseEnvDuration(getenv("LOCK_TTL"), 0, "LOCK_TTL")
	if err != nil {
		return Config{}, err
	}
	defaultHBInterval, err := parseEnvDuration(getenv("HEARTBEAT_INTERVAL"), 0, "HEARTBEAT_INTERVAL")
	if err != nil {
		return Config{}, err
	}
	defaultClaimMinIdle, err := parseEnvDuration(getenv("CLAIM_MIN_IDLE"), 0, "CLAIM_MIN_IDLE")
	if err != nil {
		return Config{}, err
	}
	defaultMaxConcurrent, err := parseEnvInt(
		firstNonEmpty(getenv("MAX_CONCURRENT"), getenv("ORCHESTRATOR_CONCURRENCY")),
		8,
		"MAX_CONCURRENT",
	)
	if err != nil {
		return Config{}, err
	}
	defaultRunMigrations, err := parseEnvBool(getenv("RUN_MIGRATIONS"), false, "RUN_MIGRATIONS")
	if err != nil {
		return Config{}, err
	}
	defaultDBMaxConns, err := parseEnvInt(getenv("DB_MAX_CONNS"), int(db.DefaultMaxConns), "DB_MAX_CONNS")
	if err != nil {
		return Config{}, err
	}
	defaultDBMinConns, err := parseEnvInt(getenv("DB_MIN_CONNS"), int(db.DefaultMinConns), "DB_MIN_CONNS")
	if err != nil {
		return Config{}, err
	}
	if strings.TrimSpace(getenv("DB_MIN_CONNS")) == "" && defaultDBMinConns > defaultDBMaxConns && defaultDBMaxConns > 0 {
		defaultDBMinConns = defaultDBMaxConns
	}
	defaultDBMaxConnLifetimeSec, err := parseEnvInt(getenv("DB_MAX_CONN_LIFETIME_SECONDS"), int(db.DefaultMaxConnLifetime/time.Second), "DB_MAX_CONN_LIFETIME_SECONDS")
	if err != nil {
		return Config{}, err
	}
	defaultDBMaxConnIdleSec, err := parseEnvInt(getenv("DB_MAX_CONN_IDLE_SECONDS"), int(db.DefaultMaxConnIdleTime/time.Second), "DB_MAX_CONN_IDLE_SECONDS")
	if err != nil {
		return Config{}, err
	}
	defaultDBStatementTimeoutMS, err := parseEnvInt(getenv("DB_STATEMENT_TIMEOUT_MS"), int(db.DefaultStatementTimeout/time.Millisecond), "DB_STATEMENT_TIMEOUT_MS")
	if err != nil {
		return Config{}, err
	}
	defaultMetricsEnabled, err := parseEnvBool(getenv("METRICS_ENABLED"), true, "METRICS_ENABLED")
	if err != nil {
		return Config{}, err
	}
	defaultServiceName := firstNonEmpty(getenv("OTEL_SERVICE_NAME"), "orchestrator")
	defaultHookTimeout, err := parseEnvDuration(getenv("HOOK_TIMEOUT"), 0, "HOOK_TIMEOUT")
	if err != nil {
		return Config{}, err
	}
	defaultAddonWorkflowTimeout, err := parseEnvDuration(getenv("ADDON_WORKFLOW_TIMEOUT"), 0, "ADDON_WORKFLOW_TIMEOUT")
	if err != nil {
		return Config{}, err
	}

	fs := flag.NewFlagSet("orchestrator", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		dbURL                = fs.String("database-url", strings.TrimSpace(getenv("DATABASE_URL")), "PostgreSQL connection URL")
		cacheRedisURL        = fs.String("cache-redis-url", strings.TrimSpace(getenv("CACHE_REDIS_URL")), "Cache Valkey URL (allkeys-lru)")
		queueRedisURL        = fs.String("queue-redis-url", strings.TrimSpace(getenv("QUEUE_REDIS_URL")), "Queue Valkey URL (noeviction)")
		blobDir              = fs.String("blob-dir", defaultBlobDir, "Local blob store directory for build artifacts")
		instanceID           = fs.String("instance-id", strings.TrimSpace(getenv("INSTANCE_ID")), "Unique orchestrator instance ID")
		healthAddr           = fs.String("health-addr", defaultHealthAddr, "HTTP listen address for /healthz, /readyz, and /metrics")
		leaseTTL             = fs.Duration("lease-ttl", defaultLeaseTTL, "Workflow lease TTL duration")
		lockTTL              = fs.Duration("lock-ttl", defaultLockTTL, "Distributed per-app lock TTL duration")
		hbInterval           = fs.Duration("heartbeat-interval", defaultHBInterval, "Lease/lock heartbeat renewal interval")
		sweepInterval        = fs.Duration("sweep-interval", defaultSweepInterval, "Crash-recovery sweeper poll interval")
		claimMinIdle         = fs.Duration("claim-min-idle", defaultClaimMinIdle, "Minimum pending idle time before XAUTOCLAIM recovery")
		workflowStream       = fs.String("workflow-stream", defaultStream, "Valkey stream for incoming workflow commands")
		dlqStream            = fs.String("workflow-dlq-stream", defaultDLQStream, "Valkey stream for dead-lettered workflows")
		consumerGroup        = fs.String("consumer-group", defaultGroup, "Valkey Streams consumer group name")
		maxConcurrent        = fs.Int("max-concurrent", defaultMaxConcurrent, "Maximum concurrent workflows executed per replica")
		agentSocket          = fs.String("agent-socket-path", defaultAgentSocket, "Default local node-agent Unix socket path")
		nodeAddrsRaw         = fs.String("node-addrs", strings.TrimSpace(getenv("NODE_ADDRS")), "Comma-separated nodeID=address overrides")
		caCertFile           = fs.String("mtls-ca-cert", strings.TrimSpace(getenv("MTLS_CA_CERT_FILE")), "Path to platform CA cert PEM for remote mTLS nodes")
		clientCertFile       = fs.String("mtls-client-cert", strings.TrimSpace(getenv("MTLS_CLIENT_CERT_FILE")), "Path to client cert PEM for remote mTLS nodes")
		clientKeyFile        = fs.String("mtls-client-key", strings.TrimSpace(getenv("MTLS_CLIENT_KEY_FILE")), "Path to client key PEM for remote mTLS nodes")
		masterKEK            = fs.String("master-kek", defaultKEK, "Base64-encoded 32-byte AES-256-GCM master KEK")
		runMigrations        = fs.Bool("run-migrations", defaultRunMigrations, "Apply embedded PostgreSQL migrations at startup")
		dbMaxConns           = fs.Int("db-max-conns", defaultDBMaxConns, "Maximum PostgreSQL pool connections")
		dbMinConns           = fs.Int("db-min-conns", defaultDBMinConns, "Minimum warm idle PostgreSQL pool connections")
		dbMaxConnLifetimeSec = fs.Int("db-max-conn-lifetime-seconds", defaultDBMaxConnLifetimeSec, "Maximum lifetime of a PostgreSQL connection in seconds")
		dbMaxConnIdleSec     = fs.Int("db-max-conn-idle-seconds", defaultDBMaxConnIdleSec, "Maximum idle time of a PostgreSQL connection in seconds")
		dbStatementTimeoutMS = fs.Int("db-statement-timeout-ms", defaultDBStatementTimeoutMS, "PostgreSQL statement_timeout in milliseconds")
		metricsEnabled       = fs.Bool("metrics-enabled", defaultMetricsEnabled, "Expose Prometheus /metrics endpoint on health HTTP server")
		serviceName          = fs.String("service-name", defaultServiceName, "Telemetry service name label")
		hookTimeout          = fs.Duration("hook-timeout", defaultHookTimeout, "Per-invocation timeout for bounded deployment lifecycle hooks")
		addonWorkflowTimeout = fs.Duration("addon-workflow-timeout", defaultAddonWorkflowTimeout, "Default per-workflow timeout for extensible addon workflows")
	)

	if err := fs.Parse(args); err != nil {
		return Config{}, fmt.Errorf("parse flags: %w", err)
	}

	explicitDBMinConns := strings.TrimSpace(getenv("DB_MIN_CONNS")) != ""
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "db-min-conns" {
			explicitDBMinConns = true
		}
	})
	if !explicitDBMinConns && *dbMaxConns > 0 && *dbMinConns > *dbMaxConns {
		*dbMinConns = *dbMaxConns
	}

	if *leaseTTL <= 0 {
		return Config{}, errors.New("LEASE_TTL must be positive")
	}
	if *sweepInterval <= 0 {
		return Config{}, errors.New("SWEEP_INTERVAL must be positive")
	}
	if *maxConcurrent <= 0 {
		return Config{}, errors.New("MAX_CONCURRENT must be a positive integer")
	}
	if *dbMaxConns <= 0 {
		return Config{}, errors.New("DB_MAX_CONNS must be a positive integer")
	}
	if *dbMinConns < 0 {
		return Config{}, errors.New("DB_MIN_CONNS must be a non-negative integer")
	}
	if *dbMinConns > *dbMaxConns {
		return Config{}, errors.New("DB_MIN_CONNS must not exceed DB_MAX_CONNS")
	}
	if *dbMaxConnLifetimeSec <= 0 {
		return Config{}, errors.New("DB_MAX_CONN_LIFETIME_SECONDS must be a positive integer")
	}
	if *dbMaxConnIdleSec <= 0 {
		return Config{}, errors.New("DB_MAX_CONN_IDLE_SECONDS must be a positive integer")
	}
	if *dbStatementTimeoutMS <= 0 {
		return Config{}, errors.New("DB_STATEMENT_TIMEOUT_MS must be a positive integer")
	}

	nodeAddrs, err := parseNodeAddrs(*nodeAddrsRaw)
	if err != nil {
		return Config{}, err
	}

	mtlsCfg, err := loadMTLSConfig(*caCertFile, *clientCertFile, *clientKeyFile)
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		DatabaseURL:                 strings.TrimSpace(*dbURL),
		CacheRedisURL:               strings.TrimSpace(*cacheRedisURL),
		QueueRedisURL:               strings.TrimSpace(*queueRedisURL),
		BlobDir:                     strings.TrimSpace(*blobDir),
		InstanceID:                  strings.TrimSpace(*instanceID),
		HealthAddr:                  strings.TrimSpace(*healthAddr),
		LeaseTTL:                    *leaseTTL,
		LockTTL:                     *lockTTL,
		HeartbeatInterval:           *hbInterval,
		SweepInterval:               *sweepInterval,
		ClaimMinIdle:                *claimMinIdle,
		WorkflowStream:              strings.TrimSpace(*workflowStream),
		WorkflowDLQStream:           strings.TrimSpace(*dlqStream),
		ConsumerGroup:               strings.TrimSpace(*consumerGroup),
		MaxConcurrent:               *maxConcurrent,
		RunMigrations:               *runMigrations,
		DBPool: db.PoolOptions{
			MaxConns:         int32(*dbMaxConns),
			MinConns:         int32(*dbMinConns),
			MaxConnLifetime:  time.Duration(*dbMaxConnLifetimeSec) * time.Second,
			MaxConnIdleTime:  time.Duration(*dbMaxConnIdleSec) * time.Second,
			StatementTimeout: time.Duration(*dbStatementTimeoutMS) * time.Millisecond,
		},
		DisableMetrics:              !*metricsEnabled,
		ServiceName:                 strings.TrimSpace(*serviceName),
		HookTimeout:                 *hookTimeout,
		DefaultAddonWorkflowTimeout: *addonWorkflowTimeout,
		MasterKEKB64:                strings.TrimSpace(*masterKEK),
		AgentSocketPath:             strings.TrimSpace(*agentSocket),
		NodeAddrs:                   nodeAddrs,
		MTLSConfig:                  mtlsCfg,
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := ParseConfig(os.Args[1:], os.Getenv)
	if err != nil {
		logger.Error("invalid orchestrator configuration", "error", err)
		os.Exit(1)
	}
	cfg.Logger = logger

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	runner, err := Start(sigCtx, cfg)
	if err != nil {
		logger.Error("failed to start orchestrator", "error", err)
		os.Exit(1)
	}

	logger.Info("orchestrator started",
		"instance_id", runner.InstanceID(),
		"health_addr", runner.HealthAddr(),
		"stream", cfg.WorkflowStream,
		"dlq_stream", cfg.WorkflowDLQStream,
		"lease_ttl", cfg.LeaseTTL.String(),
		"sweep_interval", cfg.SweepInterval.String(),
	)

	<-sigCtx.Done()
	logger.Info("shutdown signal received; draining orchestrator", "instance_id", runner.InstanceID())

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := runner.Shutdown(shutdownCtx); err != nil {
		logger.Error("orchestrator shutdown error", "error", err)
		os.Exit(1)
	}
	logger.Info("orchestrator stopped cleanly", "instance_id", runner.InstanceID())
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func parseEnvDuration(raw string, def time.Duration, name string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("invalid %s duration %q: %w", name, trimmed, err)
	}
	return d, nil
}

func parseEnvInt(raw string, def int, name string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil {
		return 0, fmt.Errorf("invalid %s integer %q: %w", name, trimmed, err)
	}
	return n, nil
}

func parseEnvBool(raw string, def bool, name string) (bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(trimmed)
	if err != nil {
		return false, fmt.Errorf("invalid %s bool %q: %w", name, trimmed, err)
	}
	return b, nil
}

func parseNodeAddrs(raw string) (map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	out := make(map[string]string)
	for _, entry := range strings.Split(trimmed, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		id, addr, ok := strings.Cut(entry, "=")
		id = strings.TrimSpace(id)
		addr = strings.TrimSpace(addr)
		if !ok || id == "" || addr == "" {
			return nil, fmt.Errorf("invalid NODE_ADDRS entry %q (expected nodeID=address)", entry)
		}
		out[id] = addr
	}
	return out, nil
}

func loadMTLSConfig(caFile, certFile, keyFile string) (nodes.GRPCAgentDialerConfig, error) {
	var cfg nodes.GRPCAgentDialerConfig
	if caFile != "" {
		b, err := os.ReadFile(caFile)
		if err != nil {
			return cfg, fmt.Errorf("read MTLS_CA_CERT_FILE: %w", err)
		}
		cfg.CACertPEM = b
	}
	if certFile != "" {
		b, err := os.ReadFile(certFile)
		if err != nil {
			return cfg, fmt.Errorf("read MTLS_CLIENT_CERT_FILE: %w", err)
		}
		cfg.ClientCertPEM = b
	}
	if keyFile != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return cfg, fmt.Errorf("read MTLS_CLIENT_KEY_FILE: %w", err)
		}
		cfg.ClientKeyPEM = b
	}
	return cfg, nil
}
