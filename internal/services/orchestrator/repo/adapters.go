package repo

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/platform/storage"
	"github.com/hosting-panel/hosting-panel/internal/platform/telemetry"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

// Compile-time port adapter checks.
var (
	_ orchestrator.DistributedLocker = (*RedisLockerAdapter)(nil)
	_ orchestrator.DLQPublisher      = (*StreamDLQPublisher)(nil)
	_ orchestrator.CacheInvalidator  = (*CacheInvalidatorAdapter)(nil)
	_ orchestrator.AgentDialer       = (*NodeAgentDialerAdapter)(nil)
)

// ============================================================================
// 1. DistributedLocker Adapter (platform/queue.RedisLocker -> orchestrator.DistributedLocker)
// ============================================================================

// RedisLockerAdapter adapts platform/queue.DistributedLocker (such as *queue.RedisLocker)
// to orchestrator.DistributedLocker, translating lock errors into orchestrator sentinels.
type RedisLockerAdapter struct {
	inner queue.DistributedLocker
}

// NewRedisLockerAdapter wraps inner as an orchestrator.DistributedLocker.
func NewRedisLockerAdapter(inner queue.DistributedLocker) (*RedisLockerAdapter, error) {
	if inner == nil {
		return nil, fmt.Errorf("%w: queue.DistributedLocker is required", orchestrator.ErrValidation)
	}
	return &RedisLockerAdapter{inner: inner}, nil
}

// Acquire acquires a distributed mutual-exclusion lease for key in durable Valkey.
func (a *RedisLockerAdapter) Acquire(ctx context.Context, key string, ttl time.Duration) (orchestrator.LockLease, error) {
	lease, err := a.inner.Acquire(ctx, key, ttl)
	if err != nil {
		if errors.Is(err, queue.ErrLockHeld) {
			return nil, errors.Join(orchestrator.ErrLockHeld, err)
		}
		return nil, err
	}
	return &redisLockLeaseAdapter{inner: lease}, nil
}

type redisLockLeaseAdapter struct {
	inner queue.LockLease
}

func (l *redisLockLeaseAdapter) Release(ctx context.Context) error {
	if err := l.inner.Release(ctx); err != nil {
		if errors.Is(err, queue.ErrLockNotOwned) {
			return errors.Join(orchestrator.ErrLeaseConflict, err)
		}
		return err
	}
	return nil
}

func (l *redisLockLeaseAdapter) Extend(ctx context.Context, ttl time.Duration) error {
	if err := l.inner.Extend(ctx, ttl); err != nil {
		if errors.Is(err, queue.ErrLockNotOwned) {
			return errors.Join(orchestrator.ErrLeaseConflict, err)
		}
		return err
	}
	return nil
}

// ============================================================================
// 2. DLQPublisher & Valkey Streams Consumer (platform/queue.RedisStreamQueue)
// ============================================================================

// StreamDLQPublisher implements orchestrator.DLQPublisher over durable Valkey Streams.
type StreamDLQPublisher struct {
	queue     queue.DurableQueue
	dlqStream string
}

// NewStreamDLQPublisher constructs a DLQPublisher writing to dlqStream
// (defaults to panel:workflows:dlq:v1 when empty).
func NewStreamDLQPublisher(q queue.DurableQueue, dlqStream string) (*StreamDLQPublisher, error) {
	if q == nil {
		return nil, fmt.Errorf("%w: queue.DurableQueue is required", orchestrator.ErrValidation)
	}
	if strings.TrimSpace(dlqStream) == "" {
		dlqStream = DefaultWorkflowDLQStream
	}
	return &StreamDLQPublisher{
		queue:     q,
		dlqStream: dlqStream,
	}, nil
}

// PublishDeadLetter appends rec to the durable workflow DLQ stream.
func (p *StreamDLQPublisher) PublishDeadLetter(ctx context.Context, rec orchestrator.DeadLetterRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	encoded, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("orchestrator/repo: marshal DLQ record: %w", err)
	}
	msgID := rec.WorkflowID
	if msgID == "" {
		msgID = rec.ID
	}
	if _, err := p.queue.MoveToDLQ(ctx, p.dlqStream, msgID, encoded, rec.Reason); err != nil {
		return fmt.Errorf("orchestrator/repo: publish dead letter to %q: %w", p.dlqStream, err)
	}
	return nil
}

// WorkflowProcessor is the narrow execution port invoked by WorkflowStreamConsumer
// (satisfied by *orchestrator.Orchestrator).
type WorkflowProcessor interface {
	ProcessWorkflow(ctx context.Context, workflowID string) (orchestrator.Workflow, error)
}

// WorkflowStreamConsumerConfig configures durable Valkey Streams consumption and XAUTOCLAIM recovery.
type WorkflowStreamConsumerConfig struct {
	Stream        string
	DLQStream     string
	Group         string
	Consumer      string
	BatchSize     int64
	Block         time.Duration
	ClaimMinIdle  time.Duration
	ClaimInterval time.Duration
	MaxConcurrent int
	Clock         orchestrator.Clock
	Logger        *slog.Logger
}

func (c WorkflowStreamConsumerConfig) withDefaults() WorkflowStreamConsumerConfig {
	if strings.TrimSpace(c.Stream) == "" {
		c.Stream = DefaultWorkflowStream
	}
	if strings.TrimSpace(c.DLQStream) == "" {
		c.DLQStream = DefaultWorkflowDLQStream
	}
	if strings.TrimSpace(c.Group) == "" {
		c.Group = DefaultConsumerGroup
	}
	if strings.TrimSpace(c.Consumer) == "" {
		c.Consumer = "orchestrator-" + randomHex(6)
	}
	if c.BatchSize <= 0 {
		c.BatchSize = 10
	}
	if c.Block <= 0 {
		c.Block = 250 * time.Millisecond
	}
	if c.ClaimMinIdle <= 0 {
		c.ClaimMinIdle = 30 * time.Second
	}
	if c.ClaimInterval <= 0 {
		c.ClaimInterval = c.ClaimMinIdle / 2
		if c.ClaimInterval < 50*time.Millisecond {
			c.ClaimInterval = 50 * time.Millisecond
		}
	}
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = 8
	}
	if c.Clock == nil {
		c.Clock = orchestrator.RealClock{}
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return c
}

type streamWorkflowEnvelope struct {
	WorkflowID string `json:"workflow_id"`
}

// WorkflowStreamConsumer consumes durable workflow messages from panel:workflows:v1
// using Valkey Streams consumer groups, XAUTOCLAIM orphan recovery, bounded concurrency,
// and poison-message routing to panel:workflows:dlq:v1.
type WorkflowStreamConsumer struct {
	queue     queue.DurableQueue
	processor WorkflowProcessor
	store     orchestrator.WorkflowStore // optional: prevents duplicate reclaim while lease is live
	cfg       WorkflowStreamConsumerConfig

	sem        chan struct{}
	wg         sync.WaitGroup
	inFlightMu sync.Mutex
	inFlight   map[string]struct{}
}

// NewWorkflowStreamConsumer builds a consumer wired to q, processor, and an optional store.
func NewWorkflowStreamConsumer(
	q queue.DurableQueue,
	processor WorkflowProcessor,
	store orchestrator.WorkflowStore,
	cfg WorkflowStreamConsumerConfig,
) (*WorkflowStreamConsumer, error) {
	if q == nil {
		return nil, fmt.Errorf("%w: queue.DurableQueue is required", orchestrator.ErrValidation)
	}
	if processor == nil {
		return nil, fmt.Errorf("%w: WorkflowProcessor is required", orchestrator.ErrValidation)
	}
	cfg = cfg.withDefaults()
	return &WorkflowStreamConsumer{
		queue:     q,
		processor: processor,
		store:     store,
		cfg:       cfg,
		sem:       make(chan struct{}, cfg.MaxConcurrent),
		inFlight:  make(map[string]struct{}),
	}, nil
}

// EnsureGroup idempotently creates the Valkey Streams consumer group.
func (c *WorkflowStreamConsumer) EnsureGroup(ctx context.Context) error {
	return c.queue.EnsureGroup(ctx, c.cfg.Stream, c.cfg.Group)
}

// ReclaimOnce runs a single XAUTOCLAIM pass to recover orphaned pending messages
// idle longer than ClaimMinIdle and dispatches them cleanly.
func (c *WorkflowStreamConsumer) ReclaimOnce(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	msgs, err := c.queue.AutoClaim(
		ctx,
		c.cfg.Stream,
		c.cfg.Group,
		c.cfg.Consumer,
		c.cfg.ClaimMinIdle,
		c.cfg.BatchSize,
	)
	if err != nil {
		return 0, err
	}
	for _, msg := range msgs {
		if ctx.Err() != nil {
			break
		}
		if err := c.dispatch(ctx, msg); err != nil {
			return len(msgs), err
		}
	}
	return len(msgs), nil
}

// Run ensures the consumer group exists, runs startup + periodic XAUTOCLAIM recovery
// alongside continuous XREADGROUP consumption until ctx is canceled, and waits for
// all in-flight messages to settle before returning.
func (c *WorkflowStreamConsumer) Run(ctx context.Context) error {
	if err := c.EnsureGroup(ctx); err != nil {
		return err
	}

	// Startup crash-recovery pass for any messages orphaned by dead replicas.
	if _, err := c.ReclaimOnce(ctx); err != nil && ctx.Err() == nil {
		c.cfg.Logger.Warn("orchestrator stream initial XAUTOCLAIM failed", "error", err)
	}

	claimTicker := time.NewTicker(c.cfg.ClaimInterval)
	defer claimTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			c.wg.Wait()
			return nil
		case <-claimTicker.C:
			if _, err := c.ReclaimOnce(ctx); err != nil && ctx.Err() == nil {
				c.cfg.Logger.Warn("orchestrator stream periodic XAUTOCLAIM failed", "error", err)
			}
		default:
		}

		msgs, err := c.queue.ReadGroup(
			ctx,
			c.cfg.Stream,
			c.cfg.Group,
			c.cfg.Consumer,
			c.cfg.BatchSize,
			c.cfg.Block,
		)
		if err != nil {
			if ctx.Err() != nil {
				c.wg.Wait()
				return nil
			}
			c.cfg.Logger.Warn("orchestrator stream XREADGROUP failed", "error", err)
			if sleepErr := orchestrator.Sleep(ctx, 100*time.Millisecond); sleepErr != nil {
				c.wg.Wait()
				return nil
			}
			continue
		}

		for _, msg := range msgs {
			if ctx.Err() != nil {
				break
			}
			if err := c.dispatch(ctx, msg); err != nil {
				c.wg.Wait()
				return nil
			}
		}
	}
}

// Wait blocks until all dispatched message handlers complete.
func (c *WorkflowStreamConsumer) Wait() {
	c.wg.Wait()
}

func (c *WorkflowStreamConsumer) dispatch(ctx context.Context, msg queue.Message) error {
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}

	c.wg.Add(1)
	go func() {
		defer func() {
			<-c.sem
			c.wg.Done()
		}()
		c.handleMessage(ctx, msg)
	}()
	return nil
}

func (c *WorkflowStreamConsumer) acquireInFlight(workflowID string) bool {
	c.inFlightMu.Lock()
	defer c.inFlightMu.Unlock()
	if _, exists := c.inFlight[workflowID]; exists {
		return false
	}
	c.inFlight[workflowID] = struct{}{}
	return true
}

func (c *WorkflowStreamConsumer) releaseInFlight(workflowID string) {
	c.inFlightMu.Lock()
	delete(c.inFlight, workflowID)
	c.inFlightMu.Unlock()
}

func (c *WorkflowStreamConsumer) ackMessage(ctx context.Context, msgID string) {
	ackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := c.queue.Ack(ackCtx, c.cfg.Stream, c.cfg.Group, msgID); err != nil {
		c.cfg.Logger.Warn("orchestrator stream XACK failed", "msg_id", msgID, "error", err)
	}
}

func (c *WorkflowStreamConsumer) dlqAndAck(ctx context.Context, msg queue.Message, reason string) {
	// Never dead-letter a message solely because the process is gracefully shutting down.
	if ctx.Err() != nil {
		return
	}
	opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	if _, err := c.queue.MoveToDLQ(opCtx, c.cfg.DLQStream, msg.ID, msg.Payload, reason); err != nil {
		c.cfg.Logger.Error("orchestrator stream MoveToDLQ failed", "msg_id", msg.ID, "error", err)
		return
	}
	c.ackMessage(opCtx, msg.ID)
}

func parseWorkflowID(msg queue.Message) (string, error) {
	if len(msg.Payload) == 0 {
		if id := strings.TrimSpace(msg.Fields["workflow_id"]); id != "" {
			return id, nil
		}
		return "", errors.New("empty workflow message payload")
	}
	var env streamWorkflowEnvelope
	if err := json.Unmarshal(msg.Payload, &env); err != nil {
		return "", fmt.Errorf("invalid workflow envelope JSON: %w", err)
	}
	wfID := strings.TrimSpace(env.WorkflowID)
	if wfID == "" {
		return "", errors.New("workflow envelope missing workflow_id")
	}
	return wfID, nil
}

func (c *WorkflowStreamConsumer) handleMessage(ctx context.Context, msg queue.Message) {
	if ctx.Err() != nil {
		return
	}

	wfID, parseErr := parseWorkflowID(msg)
	if parseErr != nil {
		c.dlqAndAck(ctx, msg, parseErr.Error())
		return
	}

	if !c.acquireInFlight(wfID) {
		// Another worker in this process is already handling wfID; leave unacked so
		// it can be re-checked or acked once the active worker finishes.
		return
	}
	defer c.releaseInFlight(wfID)

	// Guard against duplicating execution when a workflow already reached terminal state
	// or is currently held by a live lease (e.g., Sweeper on this replica or another replica).
	if c.store != nil {
		existing, err := c.store.GetWorkflow(ctx, wfID)
		if err == nil {
			if existing.Status.IsTerminal() {
				c.ackMessage(ctx, msg.ID)
				return
			}
			if existing.Status == orchestrator.StatusRunning &&
				existing.LeaseOwner != "" &&
				existing.LeaseExpiresAt.After(c.cfg.Clock.Now()) {
				return
			}
		}
	}

	wf, err := c.processor.ProcessWorkflow(ctx, wfID)
	if err == nil {
		c.ackMessage(ctx, msg.ID)
		return
	}

	if errors.Is(err, orchestrator.ErrWorkflowNotFound) {
		c.dlqAndAck(ctx, msg, fmt.Sprintf("workflow %q not found: %v", wfID, err))
		return
	}

	// If ProcessWorkflow transitioned the workflow to a durable terminal state
	// (SUCCEEDED, FAILED, ROLLED_BACK, DEAD_LETTERED), Orchestrator has already
	// executed compensating rollback and DLQ persistence/publication.
	if wf.Status.IsTerminal() {
		c.ackMessage(ctx, msg.ID)
		return
	}

	// Lease conflict, shutdown cancellation, or transient store error: leave pending in PEL
	// for XAUTOCLAIM / Sweeper recovery without premature DLQ.
	if errors.Is(err, orchestrator.ErrLeaseConflict) || ctx.Err() != nil {
		return
	}
	c.cfg.Logger.Warn("orchestrator workflow processing left pending for retry",
		"workflow_id", wfID, "msg_id", msg.ID, "error", err)
}

// ============================================================================
// 3. CacheInvalidator Adapter (platform/cache.RedisInvalidator -> orchestrator.CacheInvalidator)
// ============================================================================

// CacheInvalidatorAdapter adapts platform/cache.Invalidator (e.g. *cache.RedisInvalidator)
// to orchestrator.CacheInvalidator for post-commit Stage 9 eviction of apps:spec:v1:{appId}.
type CacheInvalidatorAdapter struct {
	inner cache.Invalidator
}

// NewCacheInvalidatorAdapter wraps inner as an orchestrator.CacheInvalidator.
func NewCacheInvalidatorAdapter(inner cache.Invalidator) (*CacheInvalidatorAdapter, error) {
	if inner == nil {
		return nil, fmt.Errorf("%w: cache.Invalidator is required", orchestrator.ErrValidation)
	}
	return &CacheInvalidatorAdapter{inner: inner}, nil
}

// Evict drops local L1 entries, unlinks L2 Cache Valkey keys/tags, and broadcasts
// Pub/Sub L1 invalidation to all sibling control-plane replicas.
func (a *CacheInvalidatorAdapter) Evict(ctx context.Context, keys []string, tags []string) error {
	if a == nil || a.inner == nil {
		return nil
	}
	return a.inner.Evict(ctx, keys, tags)
}

// ============================================================================
// 4. AgentDialer Adapter (nodes.GRPCAgentDialer + NodeAddressResolver -> orchestrator.AgentDialer)
// ============================================================================

// NodeAddressResolver resolves a managed node ID to its dialable node-agent endpoint
// ("unix:///path/to/agent.sock" or "host:port").
type NodeAddressResolver func(ctx context.Context, nodeID string) (string, error)

// StaticNodeAddressResolver returns a NodeAddressResolver backed by an immutable map
// with an optional default fallback address (e.g. local single-node Unix socket).
func StaticNodeAddressResolver(addrs map[string]string, defaultAddr string) NodeAddressResolver {
	cp := make(map[string]string, len(addrs))
	for k, v := range addrs {
		kTrim := strings.TrimSpace(k)
		vTrim := strings.TrimSpace(v)
		if kTrim != "" && vTrim != "" {
			cp[kTrim] = vTrim
		}
	}
	def := strings.TrimSpace(defaultAddr)

	return func(ctx context.Context, nodeID string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if addr, ok := cp[nodeID]; ok {
			return addr, nil
		}
		if def != "" {
			return def, nil
		}
		return "", fmt.Errorf("%w: node %q", nodes.ErrNotFound, nodeID)
	}
}

// NodeAgentDialerAdapter bridges nodes.AgentDialer (*nodes.GRPCAgentDialer) and
// a NodeAddressResolver to orchestrator.AgentDialer.
type NodeAgentDialerAdapter struct {
	dialer   nodes.AgentDialer
	resolver NodeAddressResolver
}

// NewNodeAgentDialerAdapter constructs an orchestrator.AgentDialer from dialer and resolver.
func NewNodeAgentDialerAdapter(dialer nodes.AgentDialer, resolver NodeAddressResolver) (*NodeAgentDialerAdapter, error) {
	if dialer == nil {
		return nil, fmt.Errorf("%w: nodes.AgentDialer is required", orchestrator.ErrValidation)
	}
	if resolver == nil {
		return nil, fmt.Errorf("%w: NodeAddressResolver is required", orchestrator.ErrValidation)
	}
	return &NodeAgentDialerAdapter{
		dialer:   dialer,
		resolver: resolver,
	}, nil
}

// Dial resolves nodeID to its address and opens a validated gRPC client connection.
func (a *NodeAgentDialerAdapter) Dial(ctx context.Context, nodeID string) (agentv1.NodeAgentServiceClient, func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	id := strings.TrimSpace(nodeID)
	if id == "" {
		return nil, nil, fmt.Errorf("%w: node_id is required", orchestrator.ErrValidation)
	}
	addr, err := a.resolver(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, nil, fmt.Errorf("%w: empty address for node %q", nodes.ErrInvalidAddress, id)
	}
	return a.dialer.Dial(ctx, nodes.NodeInfo{
		ID:      id,
		Address: addr,
	})
}

// ============================================================================
// 5. Production Orchestrator Runner (reusable by cmd/orchestrator & integration tests)
// ============================================================================

// RunnerConfig configures a standalone cmd/orchestrator service replica.
type RunnerConfig struct {
	DatabaseURL       string
	CacheRedisURL     string
	QueueRedisURL     string
	BlobDir           string
	InstanceID        string
	HealthAddr        string
	LeaseTTL          time.Duration
	LockTTL           time.Duration
	HeartbeatInterval time.Duration
	SweepInterval     time.Duration
	SweepBatchSize    int
	ClaimMinIdle      time.Duration
	ClaimInterval     time.Duration
	StreamBlock       time.Duration
	WorkflowStream    string
	WorkflowDLQStream string
	ConsumerGroup     string
	MaxConcurrent     int
	CleanupTimeout    time.Duration
	RunMigrations     bool

	// Explicit Phase 1 PostgreSQL pool budgets & statement timeout (zero values use db.DefaultPoolOptions).
	DBPool db.PoolOptions

	// Phase 1 telemetry & /metrics settings (enabled by default; DisableMetrics returns 404 no-store).
	Telemetry      *telemetry.Registry
	DisableMetrics bool
	ServiceName    string

	// Phase 2/3 extensible addon workflow handlers and bounded deployment lifecycle hooks.
	HookBus                     *addons.HookBus
	Hooks                       orchestrator.HookDispatcher
	HookTimeout                 time.Duration
	HookPolicies                map[string]orchestrator.HookFailurePolicy
	DefaultHookPolicy           orchestrator.HookFailurePolicy
	DefaultAddonWorkflowTimeout time.Duration
	MaxAddonWorkflowTimeout     time.Duration
	WorkflowHandlers            map[string]orchestrator.WorkflowHandler
	OnConfigureOrchestrator     func(ctx context.Context, orch *orchestrator.Orchestrator) error

	// Optional AES-256-GCM master KEK (base64 32 bytes) for encrypting release env snapshots.
	MasterKEKB64 string

	// Node agent connectivity options.
	AgentSocketPath            string
	NodeAddrs                  map[string]string
	MTLSConfig                 nodes.GRPCAgentDialerConfig
	NodeAddressResolver        NodeAddressResolver
	NodeAddressResolverFactory func(pool *pgxpool.Pool, staticAddrs map[string]string, defaultAddr string) NodeAddressResolver

	// Optional deploy/rollback payload hydration (wired by cmd/orchestrator composition root).
	AppHydrator        orchestrator.AppHydrator
	AppHydratorFactory func(pool *pgxpool.Pool, encryptor *crypto.Encryptor) orchestrator.AppHydrator

	// Optional audit sink (wired by cmd/orchestrator composition root via identity/repo).
	AuditSink        orchestrator.AuditSink
	AuditSinkFactory func(pool *pgxpool.Pool) orchestrator.AuditSink

	// Optional background worker factories (e.g. HostingReconciler wired by cmd/orchestrator)
	// started alongside Sweeper and WorkflowStreamConsumer and drained cleanly on Shutdown.
	BackgroundWorkerFactories []func(
		pool *pgxpool.Pool,
		queueClient *redis.Client,
		dialer orchestrator.AgentDialer,
		invalidator orchestrator.CacheInvalidator,
		instanceID string,
		logger *slog.Logger,
	) (func(ctx context.Context) error, error)

	// Optional dependency overrides (primarily for integration / failover harnesses).
	AgentDialer    orchestrator.AgentDialer
	Blobs          orchestrator.BlobStore
	Backoff        orchestrator.BackoffPolicy
	CircuitBreaker orchestrator.CircuitBreakerConfig
	Clock          orchestrator.Clock
	LogSink        orchestrator.LogSink
	Logger         *slog.Logger
}

// Validate checks required endpoints and enforces strict Cache vs Queue Valkey separation.
func (c RunnerConfig) Validate() error {
	if strings.TrimSpace(c.DatabaseURL) == "" {
		return errors.New("DATABASE_URL is required")
	}
	if strings.TrimSpace(c.CacheRedisURL) == "" {
		return errors.New("CACHE_REDIS_URL is required")
	}
	if strings.TrimSpace(c.QueueRedisURL) == "" {
		return errors.New("QUEUE_REDIS_URL is required")
	}

	cacheEP, err := NormalizeRedisEndpoint(c.CacheRedisURL)
	if err != nil {
		return fmt.Errorf("invalid CACHE_REDIS_URL: %w", err)
	}
	queueEP, err := NormalizeRedisEndpoint(c.QueueRedisURL)
	if err != nil {
		return fmt.Errorf("invalid QUEUE_REDIS_URL: %w", err)
	}
	if cacheEP == queueEP {
		return errors.New("CACHE_REDIS_URL and QUEUE_REDIS_URL must be distinct Valkey instances")
	}

	if c.Blobs == nil && strings.TrimSpace(c.BlobDir) == "" {
		return errors.New("BLOB_DIR is required")
	}
	if c.LeaseTTL < 0 {
		return errors.New("LEASE_TTL must be positive")
	}
	if c.SweepInterval < 0 {
		return errors.New("SWEEP_INTERVAL must be positive")
	}
	if c.DBPool.MaxConns < 0 {
		return errors.New("DB_MAX_CONNS must not be negative")
	}
	if c.DBPool.MinConns < 0 {
		return errors.New("DB_MIN_CONNS must not be negative")
	}
	if c.DBPool.MaxConns > 0 && c.DBPool.MinConns > c.DBPool.MaxConns {
		return errors.New("DB_MIN_CONNS must not exceed DB_MAX_CONNS")
	}
	if c.DBPool.MaxConnLifetime < 0 {
		return errors.New("DB_MAX_CONN_LIFETIME must not be negative")
	}
	if c.DBPool.MaxConnIdleTime < 0 {
		return errors.New("DB_MAX_CONN_IDLE must not be negative")
	}
	if c.DBPool.StatementTimeout < 0 {
		return errors.New("DB_STATEMENT_TIMEOUT must not be negative")
	}
	if c.HookTimeout < 0 {
		return errors.New("HOOK_TIMEOUT must not be negative")
	}
	if c.DefaultAddonWorkflowTimeout < 0 {
		return errors.New("ADDON_WORKFLOW_TIMEOUT must not be negative")
	}
	if c.MaxAddonWorkflowTimeout < 0 {
		return errors.New("MAX_ADDON_WORKFLOW_TIMEOUT must not be negative")
	}
	for kind, h := range c.WorkflowHandlers {
		if err := orchestrator.ValidateAddonWorkflowKind(kind); err != nil {
			return fmt.Errorf("invalid workflow handler kind %q: %w", kind, err)
		}
		if h == nil {
			return fmt.Errorf("workflow handler for %q must not be nil", kind)
		}
	}
	for nodeID, addr := range c.NodeAddrs {
		if strings.TrimSpace(nodeID) == "" {
			return errors.New("NODE_ADDRS contains empty node ID")
		}
		if err := nodes.ValidateNodeAddress(addr); err != nil {
			return fmt.Errorf("invalid NODE_ADDRS entry for %q: %w", nodeID, err)
		}
	}
	return nil
}

func (c RunnerConfig) withDefaults() RunnerConfig {
	if strings.TrimSpace(c.InstanceID) == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "orchestrator"
		}
		c.InstanceID = fmt.Sprintf("%s-%s", host, randomHex(4))
	}
	if strings.TrimSpace(c.HealthAddr) == "" {
		c.HealthAddr = ":8081"
	}
	if c.LeaseTTL <= 0 {
		c.LeaseTTL = 30 * time.Second
	}
	if c.LockTTL <= 0 {
		c.LockTTL = c.LeaseTTL
	}
	if c.HeartbeatInterval <= 0 {
		c.HeartbeatInterval = c.LeaseTTL / 3
		if c.HeartbeatInterval < 10*time.Millisecond {
			c.HeartbeatInterval = 10 * time.Millisecond
		}
	}
	if c.SweepInterval <= 0 {
		c.SweepInterval = 5 * time.Second
	}
	if c.SweepBatchSize <= 0 {
		c.SweepBatchSize = 50
	}
	if c.ClaimMinIdle <= 0 {
		c.ClaimMinIdle = c.LeaseTTL
	}
	if c.ClaimInterval <= 0 {
		c.ClaimInterval = c.SweepInterval
	}
	if c.StreamBlock <= 0 {
		c.StreamBlock = 250 * time.Millisecond
	}
	if strings.TrimSpace(c.WorkflowStream) == "" {
		c.WorkflowStream = DefaultWorkflowStream
	}
	if strings.TrimSpace(c.WorkflowDLQStream) == "" {
		c.WorkflowDLQStream = DefaultWorkflowDLQStream
	}
	if strings.TrimSpace(c.ConsumerGroup) == "" {
		c.ConsumerGroup = DefaultConsumerGroup
	}
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = 8
	}
	if c.CleanupTimeout <= 0 {
		c.CleanupTimeout = 10 * time.Second
	}
	if strings.TrimSpace(c.AgentSocketPath) == "" {
		c.AgentSocketPath = "/run/hosting-panel/agent.sock"
	}
	if c.Clock == nil {
		c.Clock = orchestrator.RealClock{}
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if strings.TrimSpace(c.ServiceName) == "" {
		c.ServiceName = "orchestrator"
	}
	return c
}

// Runner manages the full lifecycle of a live cmd/orchestrator replica:
// PostgreSQL pool, Cache Valkey (allkeys-lru), Queue Valkey (noeviction),
// Sweeper, Valkey Streams consumer, telemetry metrics, and /healthz + /readyz + /metrics HTTP server.
type Runner struct {
	cfg         RunnerConfig
	pool        *pgxpool.Pool
	cacheClient *redis.Client
	queueClient *redis.Client
	store       *PostgresWorkflowStore
	orch        *orchestrator.Orchestrator
	consumer    *WorkflowStreamConsumer
	telemetry   *telemetry.Registry
	hookBus     *addons.HookBus
	httpServer  *http.Server
	healthAddr  string

	runCancel    context.CancelFunc
	shuttingDown atomic.Bool
	bgWG         sync.WaitGroup
	doneCh       chan struct{}
	closeOnce    sync.Once
	shutdownErr  error
}

// StartRunner validates configuration, connects to PostgreSQL (with explicit pool budgets)
// and both Valkey instances, enforces Valkey maxmemory-policy invariants, wires telemetry,
// optional addon HookBus/workflow handlers, starts the Sweeper, Valkey Streams consumer,
// and /healthz + /readyz + /metrics HTTP server, and returns a running Runner.
//
// ctx governs the lifetime of the Runner: canceling ctx triggers graceful shutdown, or
// callers may invoke Runner.Shutdown explicitly.
func StartRunner(ctx context.Context, cfg RunnerConfig) (*Runner, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg = cfg.withDefaults()

	var encryptor *crypto.Encryptor
	if strings.TrimSpace(cfg.MasterKEKB64) != "" {
		kek, err := decodeBase64KEK(cfg.MasterKEKB64)
		if err != nil {
			return nil, err
		}
		encryptor, err = crypto.NewEncryptor(kek)
		if err != nil {
			return nil, fmt.Errorf("init master KEK encryptor: %w", err)
		}
	}

	pool, err := db.OpenPoolWithOptions(ctx, cfg.DatabaseURL, cfg.DBPool)
	if err != nil {
		return nil, fmt.Errorf("open postgres pool: %w", err)
	}
	cleanupPool := true
	defer func() {
		if cleanupPool {
			pool.Close()
		}
	}()

	if cfg.RunMigrations {
		if err := db.RunMigrations(ctx, pool); err != nil {
			return nil, fmt.Errorf("run postgres migrations: %w", err)
		}
	}

	cacheClient, err := openRedisClient(ctx, cfg.CacheRedisURL)
	if err != nil {
		return nil, fmt.Errorf("connect cache valkey: %w", err)
	}
	cleanupCache := true
	defer func() {
		if cleanupCache {
			_ = cacheClient.Close()
		}
	}()
	if err := queue.VerifyValkeyPolicy(ctx, cacheClient, queue.PolicyAllKeysLRU); err != nil {
		return nil, fmt.Errorf("cache valkey policy check failed: %w", err)
	}

	queueClient, err := openRedisClient(ctx, cfg.QueueRedisURL)
	if err != nil {
		return nil, fmt.Errorf("connect queue valkey: %w", err)
	}
	cleanupQueue := true
	defer func() {
		if cleanupQueue {
			_ = queueClient.Close()
		}
	}()
	if err := queue.VerifyValkeyPolicy(ctx, queueClient, queue.PolicyNoEviction); err != nil {
		return nil, fmt.Errorf("queue valkey policy check failed: %w", err)
	}

	blobs := cfg.Blobs
	if blobs == nil {
		localBlobs, err := storage.NewLocalFSBlobStore(cfg.BlobDir)
		if err != nil {
			return nil, fmt.Errorf("init blob store: %w", err)
		}
		blobs = localBlobs
	}

	var storeOpts []PostgresStoreOption
	if encryptor != nil {
		storeOpts = append(storeOpts, WithEncryptor(encryptor))
	}
	store, err := NewPostgresWorkflowStore(pool, storeOpts...)
	if err != nil {
		return nil, err
	}

	lockerAdapter, err := NewRedisLockerAdapter(queue.NewRedisLocker(queueClient))
	if err != nil {
		return nil, err
	}

	streamQueue := queue.NewRedisStreamQueue(queueClient)
	dlqAdapter, err := NewStreamDLQPublisher(streamQueue, cfg.WorkflowDLQStream)
	if err != nil {
		return nil, err
	}

	twoTier := cache.NewTwoTierCache(cacheClient, cache.Options{InstanceID: cfg.InstanceID})
	redisInv := cache.NewRedisInvalidator(twoTier, cacheClient)
	invAdapter, err := NewCacheInvalidatorAdapter(redisInv)
	if err != nil {
		return nil, err
	}

	dialer := cfg.AgentDialer
	if dialer == nil {
		grpcDialer, err := nodes.NewGRPCAgentDialer(cfg.MTLSConfig)
		if err != nil {
			return nil, fmt.Errorf("init gRPC agent dialer: %w", err)
		}
		resolver := cfg.NodeAddressResolver
		if resolver == nil {
			defaultAddr := cfg.AgentSocketPath
			if defaultAddr != "" && !strings.HasPrefix(defaultAddr, "unix://") && strings.HasPrefix(defaultAddr, "/") {
				defaultAddr = "unix://" + defaultAddr
			}
			if cfg.NodeAddressResolverFactory != nil {
				resolver = cfg.NodeAddressResolverFactory(pool, cfg.NodeAddrs, defaultAddr)
			} else {
				resolver = StaticNodeAddressResolver(cfg.NodeAddrs, defaultAddr)
			}
		}
		dialer, err = NewNodeAgentDialerAdapter(grpcDialer, resolver)
		if err != nil {
			return nil, err
		}
	}

	appHydrator := cfg.AppHydrator
	if appHydrator == nil && cfg.AppHydratorFactory != nil {
		appHydrator = cfg.AppHydratorFactory(pool, encryptor)
	}

	auditSink := cfg.AuditSink
	if auditSink == nil && cfg.AuditSinkFactory != nil {
		auditSink = cfg.AuditSinkFactory(pool)
	}

	hooks := cfg.Hooks
	if hooks == nil && cfg.HookBus != nil {
		hooks = orchestrator.NewAddonsHookBusAdapter(cfg.HookBus)
	}

	orch, err := orchestrator.New(orchestrator.Config{
		InstanceID:                  cfg.InstanceID,
		LeaseTTL:                    cfg.LeaseTTL,
		LockTTL:                     cfg.LockTTL,
		HeartbeatInterval:           cfg.HeartbeatInterval,
		SweepInterval:               cfg.SweepInterval,
		SweepBatchSize:              cfg.SweepBatchSize,
		MaxConcurrent:               cfg.MaxConcurrent,
		CleanupTimeout:              cfg.CleanupTimeout,
		DefaultAddonWorkflowTimeout: cfg.DefaultAddonWorkflowTimeout,
		MaxAddonWorkflowTimeout:     cfg.MaxAddonWorkflowTimeout,
		HookTimeout:                 cfg.HookTimeout,
		HookPolicies:                cfg.HookPolicies,
		DefaultHookPolicy:           cfg.DefaultHookPolicy,
		Backoff:                     cfg.Backoff,
		CircuitBreaker:              cfg.CircuitBreaker,
		Clock:                       cfg.Clock,
		LogSink:                     cfg.LogSink,
		Logger:                      cfg.Logger,
	}, orchestrator.Dependencies{
		Store:       store,
		Locker:      lockerAdapter,
		Dialer:      dialer,
		Blobs:       blobs,
		Invalidator: invAdapter,
		DLQ:         dlqAdapter,
		AppHydrator: appHydrator,
		AuditSink:   auditSink,
		Hooks:       hooks,
	})
	if err != nil {
		return nil, fmt.Errorf("init orchestrator: %w", err)
	}

	if len(cfg.WorkflowHandlers) > 0 {
		kinds := make([]string, 0, len(cfg.WorkflowHandlers))
		for kind := range cfg.WorkflowHandlers {
			kinds = append(kinds, kind)
		}
		sort.Strings(kinds)
		for _, kind := range kinds {
			if err := orch.RegisterWorkflowHandler(kind, cfg.WorkflowHandlers[kind]); err != nil {
				return nil, fmt.Errorf("register workflow handler %q: %w", kind, err)
			}
		}
	}
	if cfg.OnConfigureOrchestrator != nil {
		if err := cfg.OnConfigureOrchestrator(ctx, orch); err != nil {
			return nil, fmt.Errorf("configure orchestrator: %w", err)
		}
	}

	telemetryReg := cfg.Telemetry
	if telemetryReg == nil {
		telemetryReg = telemetry.NewRegistryWithService(cfg.ServiceName)
	}
	registeredHandlersGauge := telemetryReg.NewGauge(
		"panel_orchestrator_registered_workflow_handlers",
		"Current number of registered extensible addon workflow handlers.",
	)
	telemetryReg.RegisterCollector(func(reg *telemetry.Registry) {
		stats := twoTier.Stats()
		reg.CacheL1HitsTotal.SetAtLeast(float64(stats.L1Hits))
		reg.CacheL1MissesTotal.SetAtLeast(float64(stats.L1Misses))

		pstat := pool.Stat()
		reg.DBPoolConns.Set(float64(pstat.AcquiredConns()), "acquired")
		reg.DBPoolConns.Set(float64(pstat.IdleConns()), "idle")
		reg.DBPoolConns.Set(float64(pstat.TotalConns()), "total")
		reg.DBPoolConns.Set(float64(pstat.MaxConns()), "max")

		registeredHandlersGauge.Set(float64(len(orch.RegisteredWorkflowKinds())))
	})

	consumer, err := NewWorkflowStreamConsumer(streamQueue, orch, store, WorkflowStreamConsumerConfig{
		Stream:        cfg.WorkflowStream,
		DLQStream:     cfg.WorkflowDLQStream,
		Group:         cfg.ConsumerGroup,
		Consumer:      cfg.InstanceID,
		BatchSize:     int64(cfg.MaxConcurrent),
		Block:         cfg.StreamBlock,
		ClaimMinIdle:  cfg.ClaimMinIdle,
		ClaimInterval: cfg.ClaimInterval,
		MaxConcurrent: cfg.MaxConcurrent,
		Clock:         cfg.Clock,
		Logger:        cfg.Logger,
	})
	if err != nil {
		return nil, err
	}
	if err := consumer.EnsureGroup(ctx); err != nil {
		return nil, fmt.Errorf("ensure workflow consumer group: %w", err)
	}

	ln, err := net.Listen("tcp", cfg.HealthAddr)
	if err != nil {
		return nil, fmt.Errorf("listen health addr %q: %w", cfg.HealthAddr, err)
	}

	runCtx, runCancel := context.WithCancel(context.Background())

	r := &Runner{
		cfg:         cfg,
		pool:        pool,
		cacheClient: cacheClient,
		queueClient: queueClient,
		store:       store,
		orch:        orch,
		consumer:    consumer,
		telemetry:   telemetryReg,
		hookBus:     cfg.HookBus,
		healthAddr:  ln.Addr().String(),
		runCancel:   runCancel,
		doneCh:      make(chan struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", r.handleHealthz)
	mux.HandleFunc("GET /readyz", r.handleReadyz)
	if !cfg.DisableMetrics {
		mux.Handle("GET /metrics", r.telemetry.Handler())
	} else {
		mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
			httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "metrics endpoint is disabled")
		})
	}

	r.httpServer = &http.Server{
		Handler:           httpkit.NoStoreMiddleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}

	// Transfer ownership of opened resources to Runner.
	cleanupPool = false
	cleanupCache = false
	cleanupQueue = false

	extraWorkers := make([]func(ctx context.Context) error, 0, len(cfg.BackgroundWorkerFactories))
	for _, factory := range cfg.BackgroundWorkerFactories {
		if factory == nil {
			continue
		}
		fn, werr := factory(pool, queueClient, dialer, invAdapter, cfg.InstanceID, cfg.Logger)
		if werr != nil {
			runCancel()
			_ = ln.Close()
			_ = queueClient.Close()
			_ = cacheClient.Close()
			pool.Close()
			return nil, fmt.Errorf("init orchestrator background worker: %w", werr)
		}
		if fn != nil {
			extraWorkers = append(extraWorkers, fn)
		}
	}

	r.bgWG.Add(3 + len(extraWorkers))
	go func() {
		defer r.bgWG.Done()
		if err := r.orch.StartSweeper(runCtx); err != nil && runCtx.Err() == nil {
			cfg.Logger.Error("orchestrator sweeper exited with error", "error", err)
		}
	}()
	go func() {
		defer r.bgWG.Done()
		if err := r.consumer.Run(runCtx); err != nil && runCtx.Err() == nil {
			cfg.Logger.Error("orchestrator stream consumer exited with error", "error", err)
		}
	}()
	go func() {
		defer r.bgWG.Done()
		if err := r.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			cfg.Logger.Error("orchestrator health server error", "error", err)
		}
	}()
	for _, workerFn := range extraWorkers {
		fn := workerFn
		go func() {
			defer r.bgWG.Done()
			if err := fn(runCtx); err != nil && runCtx.Err() == nil {
				cfg.Logger.Error("orchestrator background worker exited with error", "error", err)
			}
		}()
	}

	go func() {
		r.bgWG.Wait()
		close(r.doneCh)
	}()

	// If caller cancels ctx, initiate graceful shutdown automatically.
	go func() {
		select {
		case <-ctx.Done():
			sdCtx, cancel := context.WithTimeout(context.Background(), cfg.CleanupTimeout)
			defer cancel()
			_ = r.Shutdown(sdCtx)
		case <-r.doneCh:
		}
	}()

	return r, nil
}

// InstanceID returns the replica's unique lease/consumer owner ID.
func (r *Runner) InstanceID() string { return r.cfg.InstanceID }

// HealthAddr returns the actual bound host:port of the /healthz & /readyz HTTP server.
func (r *Runner) HealthAddr() string { return r.healthAddr }

// Orchestrator returns the underlying orchestrator.Orchestrator service.
func (r *Runner) Orchestrator() *orchestrator.Orchestrator { return r.orch }

// Store returns the PostgreSQL WorkflowStore owned by this runner.
func (r *Runner) Store() *PostgresWorkflowStore { return r.store }

// Consumer returns the Valkey Streams workflow consumer owned by this runner.
func (r *Runner) Consumer() *WorkflowStreamConsumer { return r.consumer }

// Telemetry returns the Prometheus-compatible telemetry registry owned by this runner.
func (r *Runner) Telemetry() *telemetry.Registry { return r.telemetry }

// HookBus returns the optional addons.HookBus configured on this runner (nil if unset).
func (r *Runner) HookBus() *addons.HookBus { return r.hookBus }

// Pool returns the PostgreSQL connection pool opened with DB pool budgets.
func (r *Runner) Pool() *pgxpool.Pool { return r.pool }

// RegisterWorkflowHandler registers an extensible addon workflow handler on the runner's orchestrator.
func (r *Runner) RegisterWorkflowHandler(kind string, handler orchestrator.WorkflowHandler) error {
	return r.orch.RegisterWorkflowHandler(kind, handler)
}

// UnregisterWorkflowHandler removes an addon workflow handler from the runner's orchestrator.
func (r *Runner) UnregisterWorkflowHandler(kind string) {
	r.orch.UnregisterWorkflowHandler(kind)
}

// RegisteredWorkflowKinds returns a sorted snapshot of registered addon workflow kinds.
func (r *Runner) RegisteredWorkflowKinds() []string {
	return r.orch.RegisteredWorkflowKinds()
}

// Done returns a channel closed once all background loops have stopped.
func (r *Runner) Done() <-chan struct{} { return r.doneCh }

// Shutdown gracefully drains the HTTP server, Sweeper, and Valkey Streams consumer,
// then closes the Valkey clients and PostgreSQL pool. It is safe to call multiple times.
func (r *Runner) Shutdown(ctx context.Context) error {
	r.closeOnce.Do(func() {
		r.shuttingDown.Store(true)
		r.runCancel()

		var errs []error
		if r.httpServer != nil {
			if err := r.httpServer.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs = append(errs, fmt.Errorf("shutdown health server: %w", err))
			}
		}

		select {
		case <-r.doneCh:
		case <-ctx.Done():
			errs = append(errs, fmt.Errorf("wait for background workers: %w", ctx.Err()))
		}

		if r.queueClient != nil {
			if err := r.queueClient.Close(); err != nil {
				errs = append(errs, fmt.Errorf("close queue valkey: %w", err))
			}
		}
		if r.cacheClient != nil {
			if err := r.cacheClient.Close(); err != nil {
				errs = append(errs, fmt.Errorf("close cache valkey: %w", err))
			}
		}
		if r.pool != nil {
			r.pool.Close()
		}
		r.shutdownErr = errors.Join(errs...)
	})
	return r.shutdownErr
}

func (r *Runner) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	if r.shuttingDown.Load() {
		httpkit.WriteJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status":      "shutting_down",
			"instance_id": r.cfg.InstanceID,
		})
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]string{
		"status":      "ok",
		"instance_id": r.cfg.InstanceID,
	})
}

func (r *Runner) handleReadyz(w http.ResponseWriter, req *http.Request) {
	if r.shuttingDown.Load() {
		httpkit.WriteJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status":      "shutting_down",
			"instance_id": r.cfg.InstanceID,
		})
		return
	}

	checkCtx, cancel := context.WithTimeout(req.Context(), 2*time.Second)
	defer cancel()

	checks := map[string]string{
		"postgres":    "ok",
		"cache_redis": "ok",
		"queue_redis": "ok",
	}
	ready := true

	if err := r.pool.Ping(checkCtx); err != nil {
		checks["postgres"] = err.Error()
		ready = false
	}
	if err := queue.VerifyValkeyPolicy(checkCtx, r.cacheClient, queue.PolicyAllKeysLRU); err != nil {
		checks["cache_redis"] = err.Error()
		ready = false
	}
	if err := queue.VerifyValkeyPolicy(checkCtx, r.queueClient, queue.PolicyNoEviction); err != nil {
		checks["queue_redis"] = err.Error()
		ready = false
	}

	if !ready {
		httpkit.WriteJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":      "not_ready",
			"instance_id": r.cfg.InstanceID,
			"checks":      checks,
		})
		return
	}

	httpkit.WriteJSON(w, http.StatusOK, map[string]any{
		"status":      "ready",
		"instance_id": r.cfg.InstanceID,
		"checks":      checks,
	})
}

// NormalizeRedisEndpoint canonicalizes a Redis/Valkey URL to its underlying server
// endpoint (host:port or unix socket path), normalizing loopback aliases and ignoring
// logical DB numbers so two URLs pointing at the same server are rejected.
func NormalizeRedisEndpoint(rawURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", err
	}

	switch strings.ToLower(u.Scheme) {
	case "unix":
		sockPath := u.Path
		if sockPath == "" {
			sockPath = u.Opaque
		}
		if sockPath == "" {
			return "", errors.New("unix redis URL missing socket path")
		}
		return "unix:" + filepath.Clean(sockPath), nil

	case "redis", "rediss", "valkey", "valkeys":
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if host == "" {
			return "", errors.New("redis URL missing host")
		}
		switch host {
		case "localhost", "localhost.", "127.0.0.1", "::1", "0:0:0:0:0:0:0:1":
			host = "127.0.0.1"
		}
		port := u.Port()
		if port == "" {
			port = "6379"
		}
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid port %q", port)
		}
		return fmt.Sprintf("%s:%d", host, p), nil

	default:
		return "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
}

func openRedisClient(ctx context.Context, rawURL string) (*redis.Client, error) {
	parseTarget := strings.TrimSpace(rawURL)
	lower := strings.ToLower(parseTarget)
	switch {
	case strings.HasPrefix(lower, "valkey://"):
		parseTarget = "redis://" + parseTarget[len("valkey://"):]
	case strings.HasPrefix(lower, "valkeys://"):
		parseTarget = "rediss://" + parseTarget[len("valkeys://"):]
	}

	opts, err := redis.ParseURL(parseTarget)
	if err != nil {
		return nil, fmt.Errorf("parse redis URL: %w", err)
	}
	client := redis.NewClient(opts)
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("ping redis: %w", err)
	}
	return client, nil
}

func decodeBase64KEK(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil && !strings.Contains(trimmed, "=") {
		decoded, err = base64.RawStdEncoding.DecodeString(trimmed)
	}
	if err != nil {
		return nil, fmt.Errorf("MASTER_KEK must be valid base64: %w", err)
	}
	if len(decoded) != 32 {
		return nil, fmt.Errorf("MASTER_KEK must decode to 32 bytes, got %d", len(decoded))
	}
	return decoded, nil
}
