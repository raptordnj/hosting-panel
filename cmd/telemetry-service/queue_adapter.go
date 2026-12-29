package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/services/telemetry"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

const (
	// AlertsStream is the durable Valkey stream carrying fired alert events.
	AlertsStream = "panel:alerts:v1"
	// AlertsDLQStream is the durable Valkey stream receiving exhausted/poison alerts.
	AlertsDLQStream = "panel:alerts:dlq:v1"
	// AlertsConsumerGroup is the durable consumer group for telemetry alert dispatchers.
	AlertsConsumerGroup = "telemetry"

	defaultBatchSize      = 10
	defaultReadBlock      = 500 * time.Millisecond
	defaultClaimInterval  = 5 * time.Second
	defaultClaimMinIdle   = 30 * time.Second
	defaultErrorBackoff   = 250 * time.Millisecond
	maxReclaimPassesPerOp = 32
)

// OpenDurableQueueClient parses rawURL, opens a Valkey/Redis client, verifies connectivity,
// and strictly enforces the "noeviction" maxmemory-policy required for durable queues.
func OpenDurableQueueClient(ctx context.Context, rawURL string) (*redis.Client, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("telemetry-service: QUEUE_REDIS_URL must not be empty")
	}

	normalized := normalizeQueueRedisURL(trimmed)
	opts, err := redis.ParseURL(normalized)
	if err != nil {
		return nil, fmt.Errorf("telemetry-service: parse QUEUE_REDIS_URL: %w", err)
	}

	client := redis.NewClient(opts)
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("telemetry-service: ping durable queue valkey: %w", err)
	}

	if err := queue.VerifyValkeyPolicy(ctx, client, queue.PolicyNoEviction); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("telemetry-service: durable queue valkey policy check failed: %w", err)
	}

	return client, nil
}

func normalizeQueueRedisURL(rawURL string) string {
	lower := strings.ToLower(rawURL)
	switch {
	case strings.HasPrefix(lower, "valkey://"):
		return "redis://" + rawURL[len("valkey://"):]
	case strings.HasPrefix(lower, "valkeys://"):
		return "rediss://" + rawURL[len("valkeys://"):]
	default:
		return rawURL
	}
}

// AlertStore persists delivered and dead-lettered alert records to PostgreSQL (telemetry_alerts).
type AlertStore interface {
	RecordDelivered(ctx context.Context, event telemetry.AlertEvent, dispatchedAt time.Time) error
	RecordDeadLetter(ctx context.Context, entry telemetry.DeadLetterEntry, dlqStream, originalMsgID string) error
}

// PostgresAlertStore persists alert delivery outcomes into the telemetry_alerts table.
type PostgresAlertStore struct {
	pool *pgxpool.Pool
}

// NewPostgresAlertStore constructs a PostgresAlertStore backed by pool.
func NewPostgresAlertStore(pool *pgxpool.Pool) *PostgresAlertStore {
	if pool == nil {
		return nil
	}
	return &PostgresAlertStore{pool: pool}
}

// RecordDelivered idempotently upserts a successfully dispatched alert in telemetry_alerts.
func (s *PostgresAlertStore) RecordDelivered(ctx context.Context, event telemetry.AlertEvent, dispatchedAt time.Time) error {
	if s == nil || s.pool == nil {
		return nil
	}

	if dispatchedAt.IsZero() {
		dispatchedAt = time.Now().UTC()
	}
	firedAt := event.FiredAt
	if firedAt.IsZero() {
		firedAt = dispatchedAt
	}

	alertID := strings.TrimSpace(event.ID)
	if alertID == "" {
		alertID = fmt.Sprintf("alert-%d", dispatchedAt.UnixNano())
	}

	detailsJSON, err := json.Marshal(map[string]any{
		"condition":         event.Condition,
		"deduplication_key": event.DeduplicationKey,
		"detail":            event.Detail,
		"value":             event.Value,
		"threshold":         event.Threshold,
		"delivery_status":   "delivered",
	})
	if err != nil {
		return fmt.Errorf("telemetry-service: marshal delivered alert details: %w", err)
	}

	const query = `
		INSERT INTO telemetry_alerts (
			id, app_id, node_id, severity, status, summary, details_json, fired_at, last_dispatched_at
		) VALUES (
			$1, $2, $3, $4, 'active', $5, $6::jsonb, $7, $8
		)
		ON CONFLICT (id) DO UPDATE SET
			severity = EXCLUDED.severity,
			summary = EXCLUDED.summary,
			details_json = EXCLUDED.details_json,
			last_dispatched_at = EXCLUDED.last_dispatched_at
	`

	_, err = s.pool.Exec(
		ctx,
		query,
		alertID,
		nullableString(event.AppID),
		nullableString(event.NodeID),
		normalizeSeverity(event.Severity),
		normalizeSummary(event),
		string(detailsJSON),
		firedAt.UTC(),
		dispatchedAt.UTC(),
	)
	if err != nil {
		return fmt.Errorf("telemetry-service: persist delivered alert %q: %w", alertID, err)
	}
	return nil
}

// RecordDeadLetter idempotently upserts an exhausted alert and its DLQ metadata in telemetry_alerts.
func (s *PostgresAlertStore) RecordDeadLetter(
	ctx context.Context,
	entry telemetry.DeadLetterEntry,
	dlqStream, originalMsgID string,
) error {
	if s == nil || s.pool == nil {
		return nil
	}

	now := entry.DeadLettered
	if now.IsZero() {
		now = time.Now().UTC()
	}
	firedAt := entry.Event.FiredAt
	if firedAt.IsZero() {
		firedAt = now
	}

	alertID := strings.TrimSpace(entry.Event.ID)
	if alertID == "" {
		alertID = strings.TrimSpace(originalMsgID)
	}
	if alertID == "" {
		alertID = fmt.Sprintf("dlq-%d", now.UnixNano())
	}

	detailsJSON, err := json.Marshal(map[string]any{
		"condition":         entry.Event.Condition,
		"deduplication_key": entry.Event.DeduplicationKey,
		"detail":            entry.Event.Detail,
		"value":             entry.Event.Value,
		"threshold":         entry.Event.Threshold,
		"delivery_status":   "dead_lettered",
		"sink_name":         entry.SinkName,
		"attempts":          entry.Attempts,
		"last_error":        entry.LastError,
		"dead_lettered_at":  now.UTC().Format(time.RFC3339Nano),
		"dlq_stream":        dlqStream,
		"original_msg_id":   originalMsgID,
	})
	if err != nil {
		return fmt.Errorf("telemetry-service: marshal dead-letter alert details: %w", err)
	}

	const query = `
		INSERT INTO telemetry_alerts (
			id, app_id, node_id, severity, status, summary, details_json, fired_at
		) VALUES (
			$1, $2, $3, $4, 'active', $5, $6::jsonb, $7
		)
		ON CONFLICT (id) DO UPDATE SET
			severity = EXCLUDED.severity,
			summary = EXCLUDED.summary,
			details_json = EXCLUDED.details_json
	`

	_, err = s.pool.Exec(
		ctx,
		query,
		alertID,
		nullableString(entry.Event.AppID),
		nullableString(entry.Event.NodeID),
		normalizeSeverity(entry.Event.Severity),
		normalizeSummary(entry.Event),
		string(detailsJSON),
		firedAt.UTC(),
	)
	if err != nil {
		return fmt.Errorf("telemetry-service: persist dead-lettered alert %q: %w", alertID, err)
	}
	return nil
}

func nullableString(v string) any {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return nil
	}
	return trimmed
}

func normalizeSeverity(sev telemetry.AlertSeverity) string {
	switch sev {
	case telemetry.SeverityInfo:
		return string(telemetry.SeverityInfo)
	case telemetry.SeverityWarning:
		return string(telemetry.SeverityWarning)
	case telemetry.SeverityCritical:
		return string(telemetry.SeverityCritical)
	default:
		return string(telemetry.SeverityCritical)
	}
}

func normalizeSummary(event telemetry.AlertEvent) string {
	if s := strings.TrimSpace(event.Summary); s != "" {
		return s
	}
	if c := strings.TrimSpace(string(event.Condition)); c != "" {
		return fmt.Sprintf("telemetry alert: %s", c)
	}
	return "telemetry alert"
}

type dispatchContextKey struct{}

type dispatchContext struct {
	msgID      string
	dlqWritten bool
	dlqErr     error
}

func withDispatchContext(ctx context.Context, dc *dispatchContext) context.Context {
	return context.WithValue(ctx, dispatchContextKey{}, dc)
}

func dispatchContextFrom(ctx context.Context) *dispatchContext {
	dc, _ := ctx.Value(dispatchContextKey{}).(*dispatchContext)
	return dc
}

// StreamDLQSink implements telemetry.DLQSink by routing exhausted alerts to the durable
// Valkey DLQ stream (panel:alerts:dlq:v1) and optionally persisting them in PostgreSQL.
type StreamDLQSink struct {
	queue     queue.DurableQueue
	dlqStream string
	store     AlertStore
	logger    *slog.Logger
}

// NewStreamDLQSink creates a durable Valkey stream DLQSink with optional PostgreSQL persistence.
func NewStreamDLQSink(q queue.DurableQueue, dlqStream string, store AlertStore, logger *slog.Logger) (*StreamDLQSink, error) {
	if q == nil {
		return nil, errors.New("telemetry-service: durable queue must not be nil")
	}
	if strings.TrimSpace(dlqStream) == "" {
		dlqStream = AlertsDLQStream
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &StreamDLQSink{
		queue:     q,
		dlqStream: dlqStream,
		store:     store,
		logger:    logger,
	}, nil
}

// Write durably records an exhausted alert in panel:alerts:dlq:v1 and persists it to PostgreSQL when configured.
func (s *StreamDLQSink) Write(ctx context.Context, entry telemetry.DeadLetterEntry) error {
	dc := dispatchContextFrom(ctx)

	// Never prematurely dead-letter an alert when delivery was interrupted by graceful shutdown.
	if err := ctx.Err(); err != nil {
		if dc != nil {
			dc.dlqErr = err
		}
		return err
	}

	msgID := entry.Event.ID
	if dc != nil && dc.msgID != "" {
		msgID = dc.msgID
	}

	encoded, err := json.Marshal(entry)
	if err != nil {
		if dc != nil {
			dc.dlqErr = err
		}
		return fmt.Errorf("telemetry-service: marshal dead-letter entry: %w", err)
	}

	reason := strings.TrimSpace(entry.LastError)
	if reason == "" {
		reason = "alert delivery retries exhausted"
	}

	dlqID, err := s.queue.MoveToDLQ(ctx, s.dlqStream, msgID, encoded, reason)
	if err != nil {
		if dc != nil {
			dc.dlqErr = err
		}
		s.logger.Error("failed to write exhausted alert to DLQ stream",
			"dlq_stream", s.dlqStream,
			"original_msg_id", msgID,
			"alert_id", entry.Event.ID,
			"error", err,
		)
		return err
	}

	if dc != nil {
		dc.dlqWritten = true
	}

	s.logger.Warn("routed exhausted alert to DLQ stream",
		"dlq_stream", s.dlqStream,
		"dlq_msg_id", dlqID,
		"original_msg_id", msgID,
		"alert_id", entry.Event.ID,
		"attempts", entry.Attempts,
		"reason", reason,
	)

	if s.store != nil {
		if dbErr := s.store.RecordDeadLetter(ctx, entry, s.dlqStream, msgID); dbErr != nil {
			s.logger.Error("failed to persist dead-lettered alert to telemetry_alerts",
				"alert_id", entry.Event.ID,
				"original_msg_id", msgID,
				"error", dbErr,
			)
		}
	}

	return nil
}

// AlertConsumerConfig configures the Valkey stream alert consumer and XAUTOCLAIM recovery loop.
type AlertConsumerConfig struct {
	Stream        string
	DLQStream     string
	Group         string
	Consumer      string
	BatchSize     int64
	ReadBlock     time.Duration
	ClaimInterval time.Duration
	ClaimMinIdle  time.Duration
}

// AlertQueueConsumer consumes alert events from panel:alerts:v1, dispatches them through
// telemetry.Dispatcher, persists outcomes to PostgreSQL when configured, and recovers
// orphaned pending messages via XAUTOCLAIM.
type AlertQueueConsumer struct {
	queue      queue.DurableQueue
	dispatcher *telemetry.Dispatcher
	store      AlertStore
	cfg        AlertConsumerConfig
	logger     *slog.Logger
}

// NewAlertQueueConsumer constructs an AlertQueueConsumer wired to q and dispatcher.
func NewAlertQueueConsumer(
	q queue.DurableQueue,
	dispatcher *telemetry.Dispatcher,
	store AlertStore,
	cfg AlertConsumerConfig,
	logger *slog.Logger,
) (*AlertQueueConsumer, error) {
	if q == nil {
		return nil, errors.New("telemetry-service: durable queue must not be nil")
	}
	if dispatcher == nil {
		return nil, errors.New("telemetry-service: dispatcher must not be nil")
	}
	if strings.TrimSpace(cfg.Stream) == "" {
		cfg.Stream = AlertsStream
	}
	if strings.TrimSpace(cfg.DLQStream) == "" {
		cfg.DLQStream = AlertsDLQStream
	}
	if strings.TrimSpace(cfg.Group) == "" {
		cfg.Group = AlertsConsumerGroup
	}
	if strings.TrimSpace(cfg.Consumer) == "" {
		return nil, errors.New("telemetry-service: consumer ID must not be empty")
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = defaultBatchSize
	}
	if cfg.ReadBlock <= 0 {
		cfg.ReadBlock = defaultReadBlock
	}
	if cfg.ClaimInterval <= 0 {
		cfg.ClaimInterval = defaultClaimInterval
	}
	if cfg.ClaimMinIdle <= 0 {
		cfg.ClaimMinIdle = defaultClaimMinIdle
	}
	if logger == nil {
		logger = slog.Default()
	}

	return &AlertQueueConsumer{
		queue:      q,
		dispatcher: dispatcher,
		store:      store,
		cfg:        cfg,
		logger:     logger,
	}, nil
}

// Run ensures the consumer group exists, runs initial and periodic XAUTOCLAIM crash recovery,
// and consumes alert messages from panel:alerts:v1 until ctx is cancelled.
func (c *AlertQueueConsumer) Run(ctx context.Context) error {
	if err := c.queue.EnsureGroup(ctx, c.cfg.Stream, c.cfg.Group); err != nil {
		return fmt.Errorf("telemetry-service: ensure consumer group %q/%q: %w", c.cfg.Stream, c.cfg.Group, err)
	}

	// Immediately attempt crash recovery for orphaned pending messages on startup.
	if err := c.reclaimOrphaned(ctx); err != nil && ctx.Err() == nil {
		c.logger.Warn("initial XAUTOCLAIM recovery failed", "stream", c.cfg.Stream, "error", err)
	}
	lastClaim := time.Now()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		if time.Since(lastClaim) >= c.cfg.ClaimInterval {
			if err := c.reclaimOrphaned(ctx); err != nil && ctx.Err() == nil {
				c.logger.Warn("periodic XAUTOCLAIM recovery failed", "stream", c.cfg.Stream, "error", err)
			}
			lastClaim = time.Now()
		}

		msgs, err := c.queue.ReadGroup(ctx, c.cfg.Stream, c.cfg.Group, c.cfg.Consumer, c.cfg.BatchSize, c.cfg.ReadBlock)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			c.logger.Warn("ReadGroup error, retrying after backoff",
				"stream", c.cfg.Stream,
				"group", c.cfg.Group,
				"error", err,
			)
			if !sleepContext(ctx, defaultErrorBackoff) {
				return ctx.Err()
			}
			continue
		}

		for _, msg := range msgs {
			c.processMessage(ctx, msg)
		}
	}
}

func (c *AlertQueueConsumer) reclaimOrphaned(ctx context.Context) error {
	seen := make(map[string]struct{})

	for pass := 0; pass < maxReclaimPassesPerOp; pass++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		reclaimed, err := c.queue.AutoClaim(
			ctx,
			c.cfg.Stream,
			c.cfg.Group,
			c.cfg.Consumer,
			c.cfg.ClaimMinIdle,
			c.cfg.BatchSize,
		)
		if err != nil {
			return err
		}
		if len(reclaimed) == 0 {
			return nil
		}

		progressed := false
		for _, msg := range reclaimed {
			if _, already := seen[msg.ID]; already {
				continue
			}
			seen[msg.ID] = struct{}{}
			progressed = true
			c.logger.Info("reclaimed orphaned alert message via XAUTOCLAIM",
				"stream", c.cfg.Stream,
				"msg_id", msg.ID,
				"consumer", c.cfg.Consumer,
			)
			c.processMessage(ctx, msg)
		}

		if !progressed || int64(len(reclaimed)) < c.cfg.BatchSize {
			return nil
		}
	}

	return nil
}

func (c *AlertQueueConsumer) processMessage(ctx context.Context, msg queue.Message) {
	if err := c.handleMessage(ctx, msg); err != nil {
		if ctx.Err() == nil {
			c.logger.Warn("leaving alert message pending for retry/XAUTOCLAIM",
				"stream", c.cfg.Stream,
				"msg_id", msg.ID,
				"error", err,
			)
		}
		return
	}

	if err := c.queue.Ack(ctx, c.cfg.Stream, c.cfg.Group, msg.ID); err != nil && ctx.Err() == nil {
		c.logger.Error("failed to XACK processed alert message",
			"stream", c.cfg.Stream,
			"group", c.cfg.Group,
			"msg_id", msg.ID,
			"error", err,
		)
	}
}

func (c *AlertQueueConsumer) handleMessage(ctx context.Context, msg queue.Message) error {
	var event telemetry.AlertEvent
	if err := json.Unmarshal(msg.Payload, &event); err != nil {
		reason := fmt.Sprintf("invalid alert event JSON: %v", err)
		if _, dlqErr := c.queue.MoveToDLQ(ctx, c.cfg.DLQStream, msg.ID, msg.Payload, reason); dlqErr != nil {
			return fmt.Errorf("move poison alert %q to DLQ: %w", msg.ID, dlqErr)
		}
		c.logger.Warn("moved malformed alert payload to DLQ stream",
			"dlq_stream", c.cfg.DLQStream,
			"msg_id", msg.ID,
			"error", err,
		)
		return nil
	}

	dc := &dispatchContext{msgID: msg.ID}
	msgCtx := withDispatchContext(ctx, dc)

	dispatchErr := c.dispatcher.Dispatch(msgCtx, event)
	if dispatchErr == nil {
		if c.store != nil {
			if dbErr := c.store.RecordDelivered(ctx, event, time.Now().UTC()); dbErr != nil {
				c.logger.Error("failed to persist delivered alert to telemetry_alerts",
					"alert_id", event.ID,
					"msg_id", msg.ID,
					"error", dbErr,
				)
			}
		}
		return nil
	}

	// If Dispatcher exhausted retries and StreamDLQSink durably recorded the entry in
	// panel:alerts:dlq:v1, return nil so the original stream entry is XACKed.
	if dc.dlqWritten && dc.dlqErr == nil {
		return nil
	}

	if dc.dlqErr != nil {
		return dc.dlqErr
	}
	return dispatchErr
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
