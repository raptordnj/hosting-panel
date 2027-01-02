package db

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/eventbus"
	"github.com/jackc/pgx/v5"
)

// TxBeginner abstracts pgxpool.Pool.Begin so PgTxManager can work with real
// PostgreSQL pools and lightweight fakes in unit tests.
type TxBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

type txCtxKey struct{}

// ContextWithTx attaches an active PostgreSQL transaction to ctx so cross-module
// repositories invoked inside RunInTx participate in the same atomic transaction.
func ContextWithTx(ctx context.Context, tx pgx.Tx) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if tx == nil {
		return ctx
	}
	return context.WithValue(ctx, txCtxKey{}, tx)
}

// TxFromContext returns the ambient PostgreSQL transaction attached to ctx, if any.
func TxFromContext(ctx context.Context) (pgx.Tx, bool) {
	if ctx == nil {
		return nil, false
	}
	tx, ok := ctx.Value(txCtxKey{}).(pgx.Tx)
	return tx, ok && tx != nil
}

// EventPublisher publishes post-commit domain events (satisfied by *eventbus.Bus).
type EventPublisher interface {
	Publish(ctx context.Context, evt eventbus.Event) error
}

// OutboxWriter persists staged domain events inside the active PostgreSQL
// transaction prior to Commit so events are durable across crashes.
// Satisfied by *outbox.Store.
type OutboxWriter interface {
	WriteEventTx(ctx context.Context, tx pgx.Tx, evt eventbus.Event) error
}

// TxManagerOption configures optional PgTxManager behavior.
type TxManagerOption func(*PgTxManager)

// WithOutboxWriter configures PgTxManager to persist every uow.DeferEvent(evt)
// into the transactional outbox inside the same PostgreSQL transaction before Commit.
func WithOutboxWriter(w OutboxWriter) TxManagerOption {
	return func(m *PgTxManager) {
		m.outbox = w
	}
}

// TxManager executes transactional workloads with post-commit cache eviction
// and domain event dispatch.
type TxManager interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context, uow *UnitOfWork) error) error
}

// UnitOfWork wraps an active pgx.Tx and stages cache invalidations and domain
// events that execute strictly after the transaction commits.
type UnitOfWork struct {
	tx pgx.Tx

	mu     sync.Mutex
	keys   []string
	tags   []string
	events []eventbus.Event
}

// Tx returns the active PostgreSQL transaction.
func (u *UnitOfWork) Tx() pgx.Tx {
	return u.tx
}

// DeferEvict queues cache keys and tags to be evicted strictly after Commit succeeds.
func (u *UnitOfWork) DeferEvict(keys []string, tags []string) {
	u.mu.Lock()
	defer u.mu.Unlock()

	for _, k := range keys {
		if k != "" {
			u.keys = append(u.keys, k)
		}
	}
	for _, t := range tags {
		if t != "" {
			u.tags = append(u.tags, t)
		}
	}
}

// DeferEvent queues a domain event to be published strictly after Commit succeeds.
func (u *UnitOfWork) DeferEvent(evt eventbus.Event) {
	if evt == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.events = append(u.events, evt)
}

func (u *UnitOfWork) peekEvents() []eventbus.Event {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.events) == 0 {
		return nil
	}
	events := make([]eventbus.Event, len(u.events))
	copy(events, u.events)
	return events
}

func (u *UnitOfWork) drain() (keys []string, tags []string, events []eventbus.Event) {
	u.mu.Lock()
	defer u.mu.Unlock()

	keys = dedupeStrings(u.keys)
	tags = dedupeStrings(u.tags)
	if len(u.events) > 0 {
		events = make([]eventbus.Event, len(u.events))
		copy(events, u.events)
	}
	u.keys = nil
	u.tags = nil
	u.events = nil
	return keys, tags, events
}

func (u *UnitOfWork) discard() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.keys = nil
	u.tags = nil
	u.events = nil
}

// PgTxManager implements TxManager using PostgreSQL transactions.
type PgTxManager struct {
	beginner    TxBeginner
	invalidator cache.Invalidator
	bus         EventPublisher

	mu     sync.RWMutex
	outbox OutboxWriter
}

// NewTxManager constructs a PostgreSQL-backed TxManager.
// Optional TxManagerOption values (such as WithOutboxWriter) preserve full
// backward compatibility with existing three-argument callers.
func NewTxManager(beginner TxBeginner, invalidator cache.Invalidator, bus EventPublisher, opts ...TxManagerOption) *PgTxManager {
	m := &PgTxManager{
		beginner:    beginner,
		invalidator: invalidator,
		bus:         bus,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m
}

// SetOutboxWriter sets or replaces the transactional OutboxWriter used by RunInTx.
func (m *PgTxManager) SetOutboxWriter(w OutboxWriter) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.outbox = w
}

func (m *PgTxManager) getOutboxWriter() OutboxWriter {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.outbox
}

// RunInTx opens a PostgreSQL transaction, executes fn, commits on success,
// and only after tx.Commit returns nil flushes deferred cache evictions and
// domain events. On any error, commit failure, or panic, the transaction is
// rolled back and all staged evictions and events are discarded.
func (m *PgTxManager) RunInTx(ctx context.Context, fn func(ctx context.Context, uow *UnitOfWork) error) error {
	if m.beginner == nil {
		return errors.New("db: tx beginner is nil")
	}
	if fn == nil {
		return errors.New("db: transaction callback is nil")
	}

	tx, err := m.beginner.Begin(ctx)
	if err != nil {
		return fmt.Errorf("db: begin tx: %w", err)
	}

	uow := &UnitOfWork{tx: tx}
	committed := false
	defer func() {
		if !committed {
			uow.discard()
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = tx.Rollback(rbCtx)
		}
	}()

	txCtx := ContextWithTx(ctx, tx)
	if err := fn(txCtx, uow); err != nil {
		return err
	}

	// Persist staged domain events into the transactional outbox inside the SAME
	// PostgreSQL transaction BEFORE Commit so no event is ever lost on crash.
	if outboxWriter := m.getOutboxWriter(); outboxWriter != nil {
		for _, evt := range uow.peekEvents() {
			if err := outboxWriter.WriteEventTx(ctx, tx, evt); err != nil {
				return fmt.Errorf("db: write outbox event %q: %w", evt.EventName(), err)
			}
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("db: commit tx: %w", err)
	}
	committed = true

	// Strictly post-commit side effects.
	keys, tags, events := uow.drain()
	var postCommitErrs []error

	if m.invalidator != nil && (len(keys) > 0 || len(tags) > 0) {
		if err := m.invalidator.Evict(ctx, keys, tags); err != nil {
			postCommitErrs = append(postCommitErrs, fmt.Errorf("db: post-commit cache evict: %w", err))
		}
	}

	if m.bus != nil {
		for _, evt := range events {
			if err := m.bus.Publish(ctx, evt); err != nil {
				postCommitErrs = append(postCommitErrs, fmt.Errorf("db: post-commit publish %q: %w", evt.EventName(), err))
			}
		}
	}

	return errors.Join(postCommitErrs...)
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
