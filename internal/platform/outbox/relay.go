package outbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/coordination"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
)

const (
	defaultPollInterval = 250 * time.Millisecond
	defaultMaxAttempts  = 5
	defaultBaseBackoff  = 1 * time.Second
	defaultMaxBackoff   = 60 * time.Second
)

// OutboxStore abstracts Store persistence operations required by Relay.
// Satisfied by *Store.
type OutboxStore interface {
	ClaimBatch(ctx context.Context, limit int, claimTTL time.Duration) ([]Event, error)
	MarkPublished(ctx context.Context, id string) error
	MarkRetry(ctx context.Context, id string, nextAvailableAt time.Time, lastErr string) error
	MarkDeadLetter(ctx context.Context, id string, lastErr string) error
	PendingLag(ctx context.Context) (LagStats, error)
}

// LeaderRunner executes work exclusively while holding a durable leader lease.
// Satisfied by *coordination.Elector.
type LeaderRunner interface {
	RunAsLeader(ctx context.Context, onElected func(ctx context.Context, lease coordination.Lease) error) error
}

// RelayConfig configures a leader-gated transactional outbox Relay.
type RelayConfig struct {
	Store        OutboxStore
	Queue        queue.DurableQueue
	Elector      LeaderRunner
	Stream       string
	DLQStream    string
	BatchSize    int
	PollInterval time.Duration
	ClaimTTL     time.Duration
	MaxAttempts  int
	BaseBackoff  time.Duration
	MaxBackoff   time.Duration
	Clock        coordination.Clock
	OnLag        func(LagStats)
	OnError      func(error)
}

// RelayStats captures atomic counters for observability and testing.
type RelayStats struct {
	Published    int64
	Retried      int64
	DeadLettered int64
	Errors       int64
}

// Relay polls core_outbox_events strictly while elected leader and publishes
// events to the durable Valkey Stream (default panel:events:v1) with exponential
// backoff and DLQ routing (default panel:events:dlq:v1).
type Relay struct {
	store        OutboxStore
	queue        queue.DurableQueue
	elector      LeaderRunner
	stream       string
	dlqStream    string
	batchSize    int
	pollInterval time.Duration
	claimTTL     time.Duration
	maxAttempts  int
	baseBackoff  time.Duration
	maxBackoff   time.Duration
	clock        coordination.Clock
	onLag        func(LagStats)
	onError      func(error)

	published    atomic.Int64
	retried      atomic.Int64
	deadLettered atomic.Int64
	errCount     atomic.Int64
}

// NewRelay constructs a validated outbox Relay.
func NewRelay(cfg RelayConfig) (*Relay, error) {
	if cfg.Store == nil {
		return nil, errors.New("outbox: relay store must not be nil")
	}
	if cfg.Queue == nil {
		return nil, errors.New("outbox: relay queue must not be nil")
	}
	if cfg.Elector == nil {
		return nil, errors.New("outbox: relay elector must not be nil")
	}

	stream := strings.TrimSpace(cfg.Stream)
	if stream == "" {
		stream = DefaultStream
	}
	dlqStream := strings.TrimSpace(cfg.DLQStream)
	if dlqStream == "" {
		dlqStream = DefaultDLQStream
	}
	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = defaultBatchSize
	}
	pollInterval := cfg.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	claimTTL := cfg.ClaimTTL
	if claimTTL <= 0 {
		claimTTL = defaultClaimTTL
	}
	maxAttempts := cfg.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxAttempts
	}
	baseBackoff := cfg.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = defaultBaseBackoff
	}
	maxBackoff := cfg.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultMaxBackoff
	}
	if maxBackoff < baseBackoff {
		maxBackoff = baseBackoff
	}
	clk := cfg.Clock
	if clk == nil {
		clk = coordination.SystemClock{}
	}

	return &Relay{
		store:        cfg.Store,
		queue:        cfg.Queue,
		elector:      cfg.Elector,
		stream:       stream,
		dlqStream:    dlqStream,
		batchSize:    batchSize,
		pollInterval: pollInterval,
		claimTTL:     claimTTL,
		maxAttempts:  maxAttempts,
		baseBackoff:  baseBackoff,
		maxBackoff:   maxBackoff,
		clock:        clk,
		onLag:        cfg.OnLag,
		onError:      cfg.OnError,
	}, nil
}

// Stats returns a point-in-time snapshot of relay counters.
func (r *Relay) Stats() RelayStats {
	return RelayStats{
		Published:    r.published.Load(),
		Retried:      r.retried.Load(),
		DeadLettered: r.deadLettered.Load(),
		Errors:       r.errCount.Load(),
	}
}

// Run starts the leader-gated polling loop and blocks until ctx is cancelled.
func (r *Relay) Run(ctx context.Context) error {
	return r.elector.RunAsLeader(ctx, func(leaderCtx context.Context, _ coordination.Lease) error {
		return r.pollLoop(leaderCtx)
	})
}

func (r *Relay) pollLoop(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		processed, err := r.ProcessOnce(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			r.reportError(err)
		}

		if r.onLag != nil && ctx.Err() == nil {
			if lag, lagErr := r.store.PendingLag(ctx); lagErr == nil {
				r.onLag(lag)
			}
		}

		if processed >= r.batchSize {
			continue
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-r.clock.After(r.pollInterval):
		}
	}
}

// ProcessOnce claims and dispatches a single batch of pending outbox events.
// Returns the number of claimed events processed in this pass.
func (r *Relay) ProcessOnce(ctx context.Context) (int, error) {
	events, err := r.store.ClaimBatch(ctx, r.batchSize, r.claimTTL)
	if err != nil {
		r.errCount.Add(1)
		return 0, fmt.Errorf("outbox: claim batch: %w", err)
	}
	if len(events) == 0 {
		return 0, nil
	}

	var errs []error
	for _, evt := range events {
		if err := ctx.Err(); err != nil {
			return len(events), err
		}
		if err := r.dispatchEvent(ctx, evt); err != nil {
			errs = append(errs, err)
		}
	}
	return len(events), errors.Join(errs...)
}

func (r *Relay) dispatchEvent(ctx context.Context, evt Event) error {
	env := Envelope{
		ID:             evt.ID,
		EventName:      evt.EventName,
		AggregateID:    evt.AggregateID,
		Payload:        evt.PayloadJSON,
		TraceID:        evt.TraceID,
		IdempotencyKey: evt.IdempotencyKey,
		OccurredAt:     evt.CreatedAt.UTC(),
	}

	payloadBytes, marshalErr := json.Marshal(env)
	if marshalErr != nil {
		r.errCount.Add(1)
		finCtx, cancel := finalizeContext(ctx)
		defer cancel()
		_ = r.store.MarkDeadLetter(finCtx, evt.ID, "marshal envelope: "+marshalErr.Error())
		r.deadLettered.Add(1)
		return fmt.Errorf("outbox: marshal envelope %q: %w", evt.ID, marshalErr)
	}

	_, pubErr := r.queue.Enqueue(ctx, r.stream, payloadBytes)
	if pubErr == nil {
		finCtx, cancel := finalizeContext(ctx)
		defer cancel()
		if err := r.store.MarkPublished(finCtx, evt.ID); err != nil {
			r.errCount.Add(1)
			return fmt.Errorf("outbox: mark published %q: %w", evt.ID, err)
		}
		r.published.Add(1)
		return nil
	}

	// If publishing failed because ctx was cancelled (shutdown or leader lease loss),
	// leave the row pending for the next leader after visibility lease expiry instead
	// of mutating PG or dead-lettering a healthy event.
	if ctx.Err() != nil {
		return ctx.Err()
	}

	r.errCount.Add(1)
	finCtx, cancel := finalizeContext(ctx)
	defer cancel()

	// Exhausted max attempts: route to DLQ stream and mark row dead_letter.
	if evt.Attempts >= r.maxAttempts {
		reason := pubErr.Error()
		var dlqErr error
		if _, err := r.queue.MoveToDLQ(finCtx, r.dlqStream, evt.ID, payloadBytes, reason); err != nil {
			dlqErr = fmt.Errorf("outbox: move %q to dlq %q: %w", evt.ID, r.dlqStream, err)
			reason = reason + "; dlq error: " + err.Error()
		}
		markErr := r.store.MarkDeadLetter(finCtx, evt.ID, reason)
		if markErr == nil {
			r.deadLettered.Add(1)
		}
		return errors.Join(pubErr, dlqErr, markErr)
	}

	// Schedule retry with exponential backoff.
	delay := ComputeBackoff(evt.Attempts, r.baseBackoff, r.maxBackoff)
	nextAt := r.clock.Now().UTC().Add(delay)
	if markErr := r.store.MarkRetry(finCtx, evt.ID, nextAt, pubErr.Error()); markErr != nil {
		return errors.Join(pubErr, markErr)
	}
	r.retried.Add(1)
	return pubErr
}

// ComputeBackoff calculates exponential backoff: base * 2^(attempt-1), capped at max.
func ComputeBackoff(attempt int, base, max time.Duration) time.Duration {
	if base <= 0 {
		base = defaultBaseBackoff
	}
	if max < base {
		max = base
	}
	if attempt <= 1 {
		return base
	}
	delay := base
	for i := 1; i < attempt; i++ {
		if delay >= max/2 {
			return max
		}
		delay *= 2
	}
	if delay > max {
		return max
	}
	return delay
}

func finalizeContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), 3*time.Second)
}

func (r *Relay) reportError(err error) {
	if r.onError != nil && err != nil {
		r.onError(err)
	}
}
