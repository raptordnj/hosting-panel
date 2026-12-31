package outbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/coordination"
	"github.com/hosting-panel/hosting-panel/internal/platform/eventbus"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	// DefaultStream is the durable Valkey Stream receiving relayed domain events.
	DefaultStream = "panel:events:v1"
	// DefaultDLQStream is the durable Valkey Stream receiving dead-lettered domain events.
	DefaultDLQStream = "panel:events:dlq:v1"

	// StatusPending marks an outbox event awaiting relay delivery.
	StatusPending = "pending"
	// StatusPublished marks an outbox event successfully published to the durable stream.
	StatusPublished = "published"
	// StatusDeadLetter marks an outbox event that exhausted retry attempts.
	StatusDeadLetter = "dead_letter"

	defaultClaimTTL  = 30 * time.Second
	defaultBatchSize = 50
)

var (
	// ErrNilDB is returned when NewStore receives a nil database executor.
	ErrNilDB = errors.New("outbox: database executor must not be nil")
	// ErrNilTx is returned when InsertTx or WriteEventTx receives a nil transaction.
	ErrNilTx = errors.New("outbox: transaction must not be nil")
	// ErrEmptyEventName is returned when inserting an event with an empty EventName.
	ErrEmptyEventName = errors.New("outbox: event name must not be empty")
	// ErrInvalidPayload is returned when PayloadJSON is not valid JSON.
	ErrInvalidPayload = errors.New("outbox: payload_json must be valid JSON")
	// ErrDuplicateIdempotencyKey is returned when a non-empty idempotency_key already exists.
	ErrDuplicateIdempotencyKey = errors.New("outbox: duplicate idempotency key")
	// ErrEventNotFound is returned when transitioning an outbox row that does not exist or is no longer pending.
	ErrEventNotFound = errors.New("outbox: pending event not found")
)

// DBExecutor is the minimal PostgreSQL interface needed by Store
// (satisfied by *pgxpool.Pool and *pgx.Conn).
type DBExecutor interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// AggregateEvent may be implemented by domain events to attach an aggregate_id.
type AggregateEvent interface {
	AggregateID() string
}

// IdempotentEvent may be implemented by domain events to enforce transactional deduplication.
type IdempotentEvent interface {
	IdempotencyKey() string
}

// TracedEvent may be implemented by domain events to propagate a distributed trace ID.
type TracedEvent interface {
	TraceID() string
}

// PayloadEvent may be implemented by domain events to provide custom JSON payload bytes.
type PayloadEvent interface {
	PayloadJSON() ([]byte, error)
}

// Event represents a persisted row in core_outbox_events.
type Event struct {
	ID             string          `json:"id"`
	EventName      string          `json:"event_name"`
	AggregateID    string          `json:"aggregate_id,omitempty"`
	PayloadJSON    json.RawMessage `json:"payload_json"`
	TraceID        string          `json:"trace_id,omitempty"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
	Status         string          `json:"status"`
	Attempts       int             `json:"attempts"`
	LastError      string          `json:"last_error,omitempty"`
	AvailableAt    time.Time       `json:"available_at"`
	PublishedAt    *time.Time      `json:"published_at,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}

// Envelope is the JSON message written to the durable Valkey Stream (panel:events:v1).
type Envelope struct {
	ID             string          `json:"id"`
	EventName      string          `json:"event_name"`
	AggregateID    string          `json:"aggregate_id,omitempty"`
	Payload        json.RawMessage `json:"payload"`
	TraceID        string          `json:"trace_id,omitempty"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
	OccurredAt     time.Time       `json:"occurred_at"`
}

// InsertInput describes a new outbox event to insert inside an active transaction.
type InsertInput struct {
	ID             string
	EventName      string
	AggregateID    string
	PayloadJSON    []byte
	TraceID        string
	IdempotencyKey string
	AvailableAt    time.Time
}

// LagStats reports pending outbox backlog depth and oldest pending event age.
type LagStats struct {
	PendingCount int64
	DeadLetters  int64
	OldestAge    time.Duration
}

// StoreOption configures optional Store behavior.
type StoreOption func(*Store)

// WithClock overrides the clock used by Store for timestamps and claim deadlines.
func WithClock(clk coordination.Clock) StoreOption {
	return func(s *Store) {
		if clk != nil {
			s.clock = clk
		}
	}
}

// WithTraceIDExtractor registers a context trace-ID extractor used by WriteEventTx
// when the event itself does not implement TracedEvent.
func WithTraceIDExtractor(fn func(context.Context) string) StoreOption {
	return func(s *Store) {
		s.traceExtractor = fn
	}
}

// Store persists, claims, and transitions transactional outbox events in PostgreSQL.
// Store also implements db.OutboxWriter via WriteEventTx.
type Store struct {
	db             DBExecutor
	clock          coordination.Clock
	traceExtractor func(context.Context) string
}

// NewStore constructs a PostgreSQL-backed transactional outbox Store.
func NewStore(db DBExecutor, opts ...StoreOption) (*Store, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	s := &Store{
		db:    db,
		clock: coordination.SystemClock{},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

// InsertTx inserts a new pending event into core_outbox_events inside tx.
func (s *Store) InsertTx(ctx context.Context, tx pgx.Tx, in InsertInput) (Event, error) {
	if tx == nil {
		return Event{}, ErrNilTx
	}
	eventName := strings.TrimSpace(in.EventName)
	if eventName == "" {
		return Event{}, ErrEmptyEventName
	}

	id := strings.TrimSpace(in.ID)
	if id == "" {
		genID, err := generateEventID()
		if err != nil {
			return Event{}, fmt.Errorf("outbox: generate event id: %w", err)
		}
		id = genID
	}

	payload := in.PayloadJSON
	if len(payload) == 0 {
		payload = []byte(`{}`)
	}
	if !json.Valid(payload) {
		return Event{}, ErrInvalidPayload
	}

	now := s.clock.Now().UTC()
	availableAt := in.AvailableAt.UTC()
	if in.AvailableAt.IsZero() {
		availableAt = now
	}

	var idempKey any
	trimmedIdemp := strings.TrimSpace(in.IdempotencyKey)
	if trimmedIdemp != "" {
		idempKey = trimmedIdemp
	}

	const q = `
		INSERT INTO core_outbox_events (
			id, event_name, aggregate_id, payload_json, trace_id, idempotency_key,
			status, attempts, last_error, available_at, created_at
		)
		VALUES ($1, $2, $3, $4::jsonb, $5, $6, 'pending', 0, '', $7, $8)
		RETURNING
			id, event_name, aggregate_id, payload_json, trace_id,
			COALESCE(idempotency_key, ''), status, attempts, last_error,
			available_at, published_at, created_at
	`

	var evt Event
	err := tx.QueryRow(
		ctx,
		q,
		id,
		eventName,
		strings.TrimSpace(in.AggregateID),
		string(payload),
		strings.TrimSpace(in.TraceID),
		idempKey,
		availableAt,
		now,
	).Scan(
		&evt.ID,
		&evt.EventName,
		&evt.AggregateID,
		&evt.PayloadJSON,
		&evt.TraceID,
		&evt.IdempotencyKey,
		&evt.Status,
		&evt.Attempts,
		&evt.LastError,
		&evt.AvailableAt,
		&evt.PublishedAt,
		&evt.CreatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "idx_core_outbox_events_idempotency_key" {
			return Event{}, fmt.Errorf("%w (%q): %w", ErrDuplicateIdempotencyKey, trimmedIdemp, err)
		}
		return Event{}, fmt.Errorf("outbox: insert event %q: %w", eventName, err)
	}
	return evt, nil
}

// WriteEventTx adapts an eventbus.Event into core_outbox_events inside tx.
// Satisfies db.OutboxWriter so PgTxManager persists uow.DeferEvent atomically before Commit.
func (s *Store) WriteEventTx(ctx context.Context, tx pgx.Tx, evt eventbus.Event) error {
	if evt == nil {
		return eventbus.ErrNilEvent
	}
	name := strings.TrimSpace(evt.EventName())
	if name == "" {
		return ErrEmptyEventName
	}

	var aggregateID string
	if ae, ok := evt.(AggregateEvent); ok {
		aggregateID = ae.AggregateID()
	}

	var idempKey string
	if ie, ok := evt.(IdempotentEvent); ok {
		idempKey = ie.IdempotencyKey()
	}

	var traceID string
	if te, ok := evt.(TracedEvent); ok {
		traceID = te.TraceID()
	}
	if traceID == "" && s.traceExtractor != nil {
		traceID = s.traceExtractor(ctx)
	}

	var payload []byte
	var err error
	if pe, ok := evt.(PayloadEvent); ok {
		payload, err = pe.PayloadJSON()
		if err != nil {
			return fmt.Errorf("outbox: marshal payload for %q: %w", name, err)
		}
	} else {
		payload, err = json.Marshal(evt)
		if err != nil {
			return fmt.Errorf("outbox: json marshal %q: %w", name, err)
		}
	}

	_, err = s.InsertTx(ctx, tx, InsertInput{
		EventName:      name,
		AggregateID:    aggregateID,
		PayloadJSON:    payload,
		TraceID:        traceID,
		IdempotencyKey: idempKey,
	})
	return err
}

// ClaimBatch atomically claims up to limit due pending events using FOR UPDATE SKIP LOCKED,
// increments their attempts counter, and advances available_at by claimTTL as a visibility lease
// so crashed relays automatically release events for redelivery.
func (s *Store) ClaimBatch(ctx context.Context, limit int, claimTTL time.Duration) ([]Event, error) {
	if limit <= 0 {
		limit = defaultBatchSize
	}
	if claimTTL <= 0 {
		claimTTL = defaultClaimTTL
	}

	now := s.clock.Now().UTC()
	claimUntil := now.Add(claimTTL)

	const q = `
		WITH candidates AS (
			SELECT id
			FROM core_outbox_events
			WHERE status = 'pending'
			  AND available_at <= $1
			ORDER BY available_at ASC, created_at ASC, id ASC
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		)
		UPDATE core_outbox_events AS e
		SET available_at = $3,
		    attempts     = e.attempts + 1
		FROM candidates
		WHERE e.id = candidates.id
		RETURNING
			e.id, e.event_name, e.aggregate_id, e.payload_json, e.trace_id,
			COALESCE(e.idempotency_key, ''), e.status, e.attempts, e.last_error,
			e.available_at, e.published_at, e.created_at
	`

	rows, err := s.db.Query(ctx, q, now, limit, claimUntil)
	if err != nil {
		return nil, fmt.Errorf("outbox: claim batch: %w", err)
	}
	defer rows.Close()

	var events []Event
	for rows.Next() {
		var evt Event
		if err := rows.Scan(
			&evt.ID,
			&evt.EventName,
			&evt.AggregateID,
			&evt.PayloadJSON,
			&evt.TraceID,
			&evt.IdempotencyKey,
			&evt.Status,
			&evt.Attempts,
			&evt.LastError,
			&evt.AvailableAt,
			&evt.PublishedAt,
			&evt.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("outbox: scan claimed event: %w", err)
		}
		events = append(events, evt)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("outbox: iterate claimed events: %w", err)
	}

	// UPDATE ... FROM RETURNING does not guarantee CTE order; restore deterministic FIFO order.
	sort.Slice(events, func(i, j int) bool {
		if !events[i].CreatedAt.Equal(events[j].CreatedAt) {
			return events[i].CreatedAt.Before(events[j].CreatedAt)
		}
		return events[i].ID < events[j].ID
	})
	return events, nil
}

// MarkPublished transitions a pending event to published with published_at = now.
func (s *Store) MarkPublished(ctx context.Context, id string) error {
	now := s.clock.Now().UTC()
	const q = `
		UPDATE core_outbox_events
		SET status       = 'published',
		    published_at = $2,
		    last_error   = ''
		WHERE id = $1
		  AND status = 'pending'
	`
	tag, err := s.db.Exec(ctx, q, id, now)
	if err != nil {
		return fmt.Errorf("outbox: mark published %q: %w", id, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s", ErrEventNotFound, id)
	}
	return nil
}

// MarkRetry schedules a pending event for retry at nextAvailableAt and records lastErr.
func (s *Store) MarkRetry(ctx context.Context, id string, nextAvailableAt time.Time, lastErr string) error {
	if nextAvailableAt.IsZero() {
		nextAvailableAt = s.clock.Now().UTC()
	}
	const q = `
		UPDATE core_outbox_events
		SET available_at = $2,
		    last_error   = $3
		WHERE id = $1
		  AND status = 'pending'
	`
	tag, err := s.db.Exec(ctx, q, id, nextAvailableAt.UTC(), lastErr)
	if err != nil {
		return fmt.Errorf("outbox: mark retry %q: %w", id, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s", ErrEventNotFound, id)
	}
	return nil
}

// MarkDeadLetter transitions a pending event to dead_letter and records lastErr.
func (s *Store) MarkDeadLetter(ctx context.Context, id string, lastErr string) error {
	const q = `
		UPDATE core_outbox_events
		SET status     = 'dead_letter',
		    last_error = $2
		WHERE id = $1
		  AND status = 'pending'
	`
	tag, err := s.db.Exec(ctx, q, id, lastErr)
	if err != nil {
		return fmt.Errorf("outbox: mark dead_letter %q: %w", id, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s", ErrEventNotFound, id)
	}
	return nil
}

// Get fetches a single outbox event by ID.
func (s *Store) Get(ctx context.Context, id string) (Event, error) {
	const q = `
		SELECT
			id, event_name, aggregate_id, payload_json, trace_id,
			COALESCE(idempotency_key, ''), status, attempts, last_error,
			available_at, published_at, created_at
		FROM core_outbox_events
		WHERE id = $1
	`
	var evt Event
	err := s.db.QueryRow(ctx, q, id).Scan(
		&evt.ID,
		&evt.EventName,
		&evt.AggregateID,
		&evt.PayloadJSON,
		&evt.TraceID,
		&evt.IdempotencyKey,
		&evt.Status,
		&evt.Attempts,
		&evt.LastError,
		&evt.AvailableAt,
		&evt.PublishedAt,
		&evt.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Event{}, fmt.Errorf("%w: %s", ErrEventNotFound, id)
		}
		return Event{}, fmt.Errorf("outbox: get %q: %w", id, err)
	}
	return evt, nil
}

// PendingLag returns the number of pending/dead-lettered events and age of the oldest pending event.
func (s *Store) PendingLag(ctx context.Context) (LagStats, error) {
	const q = `
		SELECT
			COUNT(*) FILTER (WHERE status = 'pending')     AS pending_count,
			COUNT(*) FILTER (WHERE status = 'dead_letter') AS dead_letter_count,
			MIN(created_at) FILTER (WHERE status = 'pending') AS oldest_created_at
		FROM core_outbox_events
		WHERE status IN ('pending', 'dead_letter')
	`
	var (
		stats  LagStats
		oldest *time.Time
	)
	if err := s.db.QueryRow(ctx, q).Scan(&stats.PendingCount, &stats.DeadLetters, &oldest); err != nil {
		return LagStats{}, fmt.Errorf("outbox: pending lag: %w", err)
	}
	if oldest != nil {
		age := s.clock.Now().UTC().Sub(oldest.UTC())
		if age < 0 {
			age = 0
		}
		stats.OldestAge = age
	}
	return stats, nil
}

func generateEventID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "outbox_" + hex.EncodeToString(buf[:]), nil
}
