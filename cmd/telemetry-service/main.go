package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/services/telemetry"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

const (
	defaultHealthAddr      = ":8082"
	defaultStartupTimeout  = 15 * time.Second
	defaultShutdownTimeout = 10 * time.Second
	defaultWebhookTimeout  = 5 * time.Second
	defaultMaxAttempts     = 3
	defaultInitialBackoff  = 100 * time.Millisecond
	defaultMaxBackoff      = 5 * time.Second
)

// ServiceConfig holds runtime configuration for the telemetry-service daemon.
type ServiceConfig struct {
	QueueRedisURL string
	DatabaseURL   string
	WebhookURL    string
	WebhookSecret string
	ConsumerID    string
	HealthAddr    string

	Stream          string
	DLQStream       string
	ConsumerGroup   string
	BatchSize       int64
	ReadBlock       time.Duration
	ClaimInterval   time.Duration
	ClaimMinIdle    time.Duration
	MaxAttempts     int
	InitialBackoff  time.Duration
	MaxBackoff      time.Duration
	WebhookTimeout  time.Duration
	ShutdownTimeout time.Duration

	// AlertStore optionally overrides PostgreSQL persistence (primarily for tests).
	AlertStore AlertStore
}

// DefaultServiceConfig returns a ServiceConfig populated with safe production defaults.
func DefaultServiceConfig() ServiceConfig {
	return ServiceConfig{
		ConsumerID:      defaultConsumerID(),
		HealthAddr:      defaultHealthAddr,
		Stream:          AlertsStream,
		DLQStream:       AlertsDLQStream,
		ConsumerGroup:   AlertsConsumerGroup,
		BatchSize:       defaultBatchSize,
		ReadBlock:       defaultReadBlock,
		ClaimInterval:   defaultClaimInterval,
		ClaimMinIdle:    defaultClaimMinIdle,
		MaxAttempts:     defaultMaxAttempts,
		InitialBackoff:  defaultInitialBackoff,
		MaxBackoff:      defaultMaxBackoff,
		WebhookTimeout:  defaultWebhookTimeout,
		ShutdownTimeout: defaultShutdownTimeout,
	}
}

func defaultConsumerID() string {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "node"
	}
	return fmt.Sprintf("telemetry-%s-%d", host, os.Getpid())
}

// LoadConfig reads ServiceConfig from environment variables with CLI flag overrides.
func LoadConfig(args []string, getenv func(string) string) (ServiceConfig, error) {
	if getenv == nil {
		getenv = os.Getenv
	}

	cfg := DefaultServiceConfig()
	if v := strings.TrimSpace(getenv("QUEUE_REDIS_URL")); v != "" {
		cfg.QueueRedisURL = v
	}
	if v := strings.TrimSpace(getenv("DATABASE_URL")); v != "" {
		cfg.DatabaseURL = v
	}
	if v := strings.TrimSpace(getenv("WEBHOOK_URL")); v != "" {
		cfg.WebhookURL = v
	}
	if v := strings.TrimSpace(getenv("WEBHOOK_SECRET")); v != "" {
		cfg.WebhookSecret = v
	}
	if v := strings.TrimSpace(getenv("CONSUMER_ID")); v != "" {
		cfg.ConsumerID = v
	}
	if v := strings.TrimSpace(getenv("HEALTH_ADDR")); v != "" {
		cfg.HealthAddr = v
	}

	fs := flag.NewFlagSet("telemetry-service", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&cfg.QueueRedisURL, "queue-redis-url", cfg.QueueRedisURL, "Durable Valkey URL for alert queues (requires noeviction policy)")
	fs.StringVar(&cfg.DatabaseURL, "database-url", cfg.DatabaseURL, "Optional PostgreSQL DSN for telemetry_alerts persistence")
	fs.StringVar(&cfg.WebhookURL, "webhook-url", cfg.WebhookURL, "HTTP(S) webhook URL for alert delivery")
	fs.StringVar(&cfg.WebhookSecret, "webhook-secret", cfg.WebhookSecret, "HMAC-SHA256 signing secret for webhook delivery")
	fs.StringVar(&cfg.ConsumerID, "consumer-id", cfg.ConsumerID, "Unique Valkey stream consumer identifier")
	fs.StringVar(&cfg.HealthAddr, "health-addr", cfg.HealthAddr, "HTTP listen address for /healthz and /readyz")

	if err := fs.Parse(args); err != nil {
		return ServiceConfig{}, fmt.Errorf("telemetry-service: parse flags: %w", err)
	}

	cfg.QueueRedisURL = strings.TrimSpace(cfg.QueueRedisURL)
	cfg.DatabaseURL = strings.TrimSpace(cfg.DatabaseURL)
	cfg.WebhookURL = strings.TrimSpace(cfg.WebhookURL)
	cfg.ConsumerID = strings.TrimSpace(cfg.ConsumerID)
	cfg.HealthAddr = strings.TrimSpace(cfg.HealthAddr)

	if cfg.ConsumerID == "" {
		cfg.ConsumerID = defaultConsumerID()
	}
	if err := cfg.Validate(); err != nil {
		return ServiceConfig{}, err
	}
	return cfg, nil
}

// Validate checks required fields and normalizes zero-value defaults.
func (c *ServiceConfig) Validate() error {
	if strings.TrimSpace(c.QueueRedisURL) == "" {
		return errors.New("telemetry-service: QUEUE_REDIS_URL is required")
	}
	if strings.TrimSpace(c.WebhookURL) == "" {
		return errors.New("telemetry-service: WEBHOOK_URL is required")
	}
	if strings.TrimSpace(c.ConsumerID) == "" {
		c.ConsumerID = defaultConsumerID()
	}
	if strings.TrimSpace(c.Stream) == "" {
		c.Stream = AlertsStream
	}
	if strings.TrimSpace(c.DLQStream) == "" {
		c.DLQStream = AlertsDLQStream
	}
	if strings.TrimSpace(c.ConsumerGroup) == "" {
		c.ConsumerGroup = AlertsConsumerGroup
	}
	if c.BatchSize <= 0 {
		c.BatchSize = defaultBatchSize
	}
	if c.ReadBlock <= 0 {
		c.ReadBlock = defaultReadBlock
	}
	if c.ClaimInterval <= 0 {
		c.ClaimInterval = defaultClaimInterval
	}
	if c.ClaimMinIdle <= 0 {
		c.ClaimMinIdle = defaultClaimMinIdle
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = defaultMaxAttempts
	}
	if c.InitialBackoff <= 0 {
		c.InitialBackoff = defaultInitialBackoff
	}
	if c.MaxBackoff <= 0 {
		c.MaxBackoff = defaultMaxBackoff
	}
	if c.WebhookTimeout <= 0 {
		c.WebhookTimeout = defaultWebhookTimeout
	}
	if c.ShutdownTimeout <= 0 {
		c.ShutdownTimeout = defaultShutdownTimeout
	}
	return nil
}

// Service coordinates the durable Valkey alert stream consumer, HMAC webhook dispatcher,
// DLQ + PostgreSQL persistence, and HTTP /healthz & /readyz server.
type Service struct {
	cfg         ServiceConfig
	logger      *slog.Logger
	redisClient *redis.Client
	dbPool      *pgxpool.Pool
	dispatcher  *telemetry.Dispatcher
	consumer    *AlertQueueConsumer
	healthSrv   *http.Server
	healthLn    net.Listener

	ready     atomic.Bool
	closeOnce sync.Once
}

// NewService validates cfg, enforces the Valkey "noeviction" policy check, wires all
// components, and prepares the health HTTP listener.
func NewService(ctx context.Context, cfg ServiceConfig, logger *slog.Logger) (*Service, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}

	webhookSink, err := telemetry.NewWebhookSink(telemetry.WebhookConfig{
		Name:    "webhook",
		URL:     cfg.WebhookURL,
		Secret:  cfg.WebhookSecret,
		Timeout: cfg.WebhookTimeout,
	})
	if err != nil {
		return nil, fmt.Errorf("telemetry-service: configure webhook sink: %w", err)
	}

	redisClient, err := OpenDurableQueueClient(ctx, cfg.QueueRedisURL)
	if err != nil {
		return nil, err
	}

	cleanup := func(pool *pgxpool.Pool, ln net.Listener) {
		if ln != nil {
			_ = ln.Close()
		}
		if pool != nil {
			pool.Close()
		}
		_ = redisClient.Close()
	}

	var dbPool *pgxpool.Pool
	alertStore := cfg.AlertStore
	if alertStore == nil && cfg.DatabaseURL != "" {
		pool, dbErr := db.OpenPool(ctx, cfg.DatabaseURL)
		if dbErr != nil {
			cleanup(nil, nil)
			return nil, fmt.Errorf("telemetry-service: connect postgresql: %w", dbErr)
		}
		dbPool = pool
		alertStore = NewPostgresAlertStore(pool)
	}

	streamQueue := queue.NewRedisStreamQueue(redisClient)
	if err := streamQueue.EnsureGroup(ctx, cfg.Stream, cfg.ConsumerGroup); err != nil {
		cleanup(dbPool, nil)
		return nil, fmt.Errorf("telemetry-service: initialize consumer group: %w", err)
	}

	dlqSink, err := NewStreamDLQSink(streamQueue, cfg.DLQStream, alertStore, logger)
	if err != nil {
		cleanup(dbPool, nil)
		return nil, err
	}

	dispatcher, err := telemetry.NewDispatcher(webhookSink, dlqSink, telemetry.DispatcherConfig{
		MaxAttempts:    cfg.MaxAttempts,
		InitialBackoff: cfg.InitialBackoff,
		MaxBackoff:     cfg.MaxBackoff,
	})
	if err != nil {
		cleanup(dbPool, nil)
		return nil, fmt.Errorf("telemetry-service: initialize dispatcher: %w", err)
	}

	consumer, err := NewAlertQueueConsumer(streamQueue, dispatcher, alertStore, AlertConsumerConfig{
		Stream:        cfg.Stream,
		DLQStream:     cfg.DLQStream,
		Group:         cfg.ConsumerGroup,
		Consumer:      cfg.ConsumerID,
		BatchSize:     cfg.BatchSize,
		ReadBlock:     cfg.ReadBlock,
		ClaimInterval: cfg.ClaimInterval,
		ClaimMinIdle:  cfg.ClaimMinIdle,
	}, logger)
	if err != nil {
		cleanup(dbPool, nil)
		return nil, err
	}

	svc := &Service{
		cfg:         cfg,
		logger:      logger,
		redisClient: redisClient,
		dbPool:      dbPool,
		dispatcher:  dispatcher,
		consumer:    consumer,
	}

	if cfg.HealthAddr != "" {
		ln, listenErr := net.Listen("tcp", cfg.HealthAddr)
		if listenErr != nil {
			cleanup(dbPool, nil)
			return nil, fmt.Errorf("telemetry-service: listen health addr %q: %w", cfg.HealthAddr, listenErr)
		}
		svc.healthLn = ln
		svc.healthSrv = &http.Server{
			Handler:           svc.healthHandler(),
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
	}

	return svc, nil
}

// HealthAddr returns the bound address of the health HTTP server, or empty string if disabled.
func (s *Service) HealthAddr() string {
	if s.healthLn == nil {
		return ""
	}
	return s.healthLn.Addr().String()
}

func (s *Service) healthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/readyz", s.handleReadyz)
	return httpkit.NoStoreMiddleware(mux)
}

func (s *Service) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "only GET and HEAD are supported")
		return
	}
	stats := s.dispatcher.Stats()
	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"service":     "telemetry-service",
		"consumer_id": s.cfg.ConsumerID,
		"delivered":   stats.Delivered,
		"retries":     stats.Retries,
		"dead_letter": stats.DeadLettered,
	})
}

func (s *Service) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "only GET and HEAD are supported")
		return
	}
	if !s.ready.Load() {
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "telemetry-service is not ready")
		return
	}

	checkCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	if err := s.redisClient.Ping(checkCtx).Err(); err != nil {
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", fmt.Sprintf("queue valkey ping failed: %v", err))
		return
	}
	if err := queue.VerifyValkeyPolicy(checkCtx, s.redisClient, queue.PolicyNoEviction); err != nil {
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", err.Error())
		return
	}
	if s.dbPool != nil {
		if err := s.dbPool.Ping(checkCtx); err != nil {
			httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", fmt.Sprintf("postgresql ping failed: %v", err))
			return
		}
	}

	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"status":      "ready",
		"service":     "telemetry-service",
		"consumer_id": s.cfg.ConsumerID,
		"stream":      s.cfg.Stream,
		"dlq_stream":  s.cfg.DLQStream,
	})
}

// Run starts the health HTTP server and alert stream consumer loop, blocking until ctx
// is cancelled or a fatal error occurs, then performs graceful shutdown.
func (s *Service) Run(ctx context.Context) error {
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	var httpErrCh chan error
	if s.healthSrv != nil && s.healthLn != nil {
		httpErrCh = make(chan error, 1)
		go func() {
			s.logger.Info("telemetry-service health server listening", "addr", s.HealthAddr())
			err := s.healthSrv.Serve(s.healthLn)
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				httpErrCh <- err
				cancelRun()
				return
			}
			httpErrCh <- nil
		}()
	}

	s.ready.Store(true)
	s.logger.Info("telemetry-service started",
		"stream", s.cfg.Stream,
		"dlq_stream", s.cfg.DLQStream,
		"group", s.cfg.ConsumerGroup,
		"consumer_id", s.cfg.ConsumerID,
		"db_enabled", s.dbPool != nil,
	)

	consumerErr := s.consumer.Run(runCtx)
	s.ready.Store(false)

	var srvErr error
	if s.healthSrv != nil {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), s.cfg.ShutdownTimeout)
		if err := s.healthSrv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Warn("health server graceful shutdown error, forcing close", "error", err)
			_ = s.healthSrv.Close()
		}
		shutdownCancel()
		if httpErrCh != nil {
			srvErr = <-httpErrCh
		}
	}

	_ = s.Close()

	if srvErr != nil {
		return fmt.Errorf("telemetry-service: health server failed: %w", srvErr)
	}
	if consumerErr != nil && !errors.Is(consumerErr, context.Canceled) && !errors.Is(consumerErr, context.DeadlineExceeded) {
		return consumerErr
	}
	s.logger.Info("telemetry-service stopped cleanly")
	return nil
}

// Close releases underlying resources idempotently.
func (s *Service) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.ready.Store(false)
		if s.dispatcher != nil {
			s.dispatcher.Close()
		}
		if s.healthLn != nil {
			_ = s.healthLn.Close()
		}
		if s.dbPool != nil {
			s.dbPool.Close()
		}
		if s.redisClient != nil {
			if err := s.redisClient.Close(); err != nil {
				closeErr = err
			}
		}
	})
	return closeErr
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	cfg, err := LoadConfig(os.Args[1:], os.Getenv)
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	startupCtx, cancelStartup := context.WithTimeout(ctx, defaultStartupTimeout)
	svc, err := NewService(startupCtx, cfg, logger)
	cancelStartup()
	if err != nil {
		logger.Error("failed to start telemetry-service", "error", err)
		os.Exit(1)
	}

	if err := svc.Run(ctx); err != nil {
		logger.Error("telemetry-service exited with error", "error", err)
		os.Exit(1)
	}
}
