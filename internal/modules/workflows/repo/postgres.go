package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	_ workflows.WorkflowStore = (*PostgresStore)(nil)
	_ workflows.TxRunner      = (*TxRunner)(nil)
)

const pgCodeUniqueViolation = "23505"

type txCtxKey struct{}

func withTx(ctx context.Context, tx pgx.Tx) context.Context {
	return context.WithValue(ctx, txCtxKey{}, tx)
}

func txFromContext(ctx context.Context) pgx.Tx {
	if ctx == nil {
		return nil
	}
	tx, _ := ctx.Value(txCtxKey{}).(pgx.Tx)
	return tx
}

type querier interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type txHooks struct {
	mu    sync.Mutex
	hooks []func(ctx context.Context) error
}

func (h *txHooks) AfterCommit(fn func(ctx context.Context) error) {
	if fn == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hooks = append(h.hooks, fn)
}

func (h *txHooks) drain() []func(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]func(ctx context.Context) error, len(h.hooks))
	copy(out, h.hooks)
	h.hooks = nil
	return out
}

// TxRunner adapts platform db.TxManager to workflows.TxRunner, propagating the active
// pgx.Tx through ctx and invoking registered AfterCommit hooks strictly after DB commit.
type TxRunner struct {
	txManager db.TxManager
}

// NewTxRunner creates a workflows.TxRunner backed by a PostgreSQL db.TxManager.
func NewTxRunner(txManager db.TxManager) *TxRunner {
	return &TxRunner{txManager: txManager}
}

// RunInTx executes fn inside a PostgreSQL transaction and runs registered AfterCommit
// hooks strictly after Commit succeeds. On error, commit failure, or panic, hooks are discarded.
func (r *TxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx workflows.TxHooks) error) error {
	if r == nil || r.txManager == nil {
		return errors.New("workflows/repo: tx manager is nil")
	}
	if fn == nil {
		return errors.New("workflows/repo: transaction callback is nil")
	}

	hooks := &txHooks{}
	if err := r.txManager.RunInTx(ctx, func(ctx context.Context, uow *db.UnitOfWork) error {
		return fn(withTx(ctx, uow.Tx()), hooks)
	}); err != nil {
		return err
	}

	for _, hook := range hooks.drain() {
		if err := hook(ctx); err != nil {
			return err
		}
	}
	return nil
}

// PostgresStore implements workflows.WorkflowStore strictly over orchestrator_workflows.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore constructs a PostgreSQL-backed workflows.WorkflowStore.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) querier(ctx context.Context) (querier, error) {
	if tx := txFromContext(ctx); tx != nil {
		return tx, nil
	}
	if s == nil || s.pool == nil {
		return nil, errors.New("workflows/repo: pool is nil")
	}
	return s.pool, nil
}

type storedPayloadEnvelope struct {
	Version     int             `json:"_v,omitempty"`
	ZoneID      string          `json:"zone_id,omitempty"`
	SubzoneID   *string         `json:"subzone_id,omitempty"`
	SubmittedBy string          `json:"submitted_by,omitempty"`
	Payload     json.RawMessage `json:"payload,omitempty"`
}

func encodeWorkflowPayload(wf workflows.Workflow) ([]byte, error) {
	env := storedPayloadEnvelope{
		Version:     1,
		ZoneID:      wf.ZoneID,
		SubzoneID:   wf.SubzoneID,
		SubmittedBy: wf.SubmittedBy,
	}
	if len(wf.Payload) > 0 {
		env.Payload = wf.Payload
	}
	return json.Marshal(env)
}

func decodeWorkflowPayload(raw []byte, wf *workflows.Workflow) error {
	if len(raw) == 0 {
		return nil
	}
	var env storedPayloadEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("workflows/repo: unmarshal payload_json: %w", err)
	}
	if env.Version == 1 {
		wf.ZoneID = env.ZoneID
		if env.SubzoneID != nil && *env.SubzoneID != "" {
			s := *env.SubzoneID
			wf.SubzoneID = &s
		}
		wf.SubmittedBy = env.SubmittedBy
		if len(env.Payload) > 0 && string(env.Payload) != "null" {
			cp := make(json.RawMessage, len(env.Payload))
			copy(cp, env.Payload)
			wf.Payload = cp
		}
		return nil
	}
	cp := make(json.RawMessage, len(raw))
	copy(cp, raw)
	wf.Payload = cp
	return nil
}

func workflowStatusToDB(st workflows.WorkflowStatus) string {
	s := strings.ToLower(strings.TrimSpace(string(st)))
	if s == "" {
		return "pending"
	}
	return s
}

func workflowStatusFromDB(s string) workflows.WorkflowStatus {
	return workflows.WorkflowStatus(strings.ToUpper(strings.TrimSpace(s)))
}

func nullableText(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return strings.TrimSpace(s)
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == pgCodeUniqueViolation
}

// CreateOrGetByIdempotencyKey inserts wf into orchestrator_workflows using
// ON CONFLICT (idempotency_key) DO NOTHING so active transactions never abort on replay;
// if the key already exists, it reads and returns the existing durable workflow with created=false.
func (s *PostgresStore) CreateOrGetByIdempotencyKey(ctx context.Context, wf workflows.Workflow) (workflows.Workflow, bool, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return workflows.Workflow{}, false, err
	}

	now := time.Now().UTC()
	createdAt := wf.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = now
	}
	updatedAt := wf.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}

	payloadJSON, err := encodeWorkflowPayload(wf)
	if err != nil {
		return workflows.Workflow{}, false, fmt.Errorf("workflows/repo: marshal payload_json: %w", err)
	}

	inserted, err := scanWorkflowRow(q.QueryRow(ctx, `
		INSERT INTO orchestrator_workflows (
			id, workflow_type, app_id, node_id, idempotency_key, status, payload_json, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (idempotency_key) DO NOTHING
		RETURNING id, workflow_type, app_id, node_id, idempotency_key, status, payload_json, created_at, updated_at
	`,
		wf.ID,
		string(wf.Kind),
		nullableText(wf.AppID),
		nullableText(wf.NodeID),
		wf.IdempotencyKey,
		workflowStatusToDB(wf.Status),
		payloadJSON,
		createdAt,
		updatedAt,
	))
	if err == nil {
		return inserted, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		if isUniqueViolation(err) {
			return workflows.Workflow{}, false, workflows.ErrConflict
		}
		return workflows.Workflow{}, false, fmt.Errorf("workflows/repo: insert workflow: %w", err)
	}

	// Existing row matched unique idempotency_key; fetch it cleanly inside the same tx/conn.
	existing, err := scanWorkflowRow(q.QueryRow(ctx, `
		SELECT id, workflow_type, app_id, node_id, idempotency_key, status, payload_json, created_at, updated_at
		FROM orchestrator_workflows
		WHERE idempotency_key = $1
	`, wf.IdempotencyKey))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return workflows.Workflow{}, false, workflows.ErrConflict
		}
		return workflows.Workflow{}, false, fmt.Errorf("workflows/repo: fetch existing workflow by idempotency key: %w", err)
	}
	return existing, false, nil
}

// GetByID retrieves a workflow record by ID from orchestrator_workflows.
func (s *PostgresStore) GetByID(ctx context.Context, id string) (workflows.Workflow, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return workflows.Workflow{}, err
	}
	wf, err := scanWorkflowRow(q.QueryRow(ctx, `
		SELECT id, workflow_type, app_id, node_id, idempotency_key, status, payload_json, created_at, updated_at
		FROM orchestrator_workflows
		WHERE id = $1
	`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return workflows.Workflow{}, workflows.ErrNotFound
		}
		return workflows.Workflow{}, fmt.Errorf("workflows/repo: get workflow by id: %w", err)
	}
	return wf, nil
}

// ListByAppID lists durable workflow records for appID ordered chronologically.
func (s *PostgresStore) ListByAppID(ctx context.Context, appID string) ([]workflows.Workflow, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `
		SELECT id, workflow_type, app_id, node_id, idempotency_key, status, payload_json, created_at, updated_at
		FROM orchestrator_workflows
		WHERE app_id = $1
		ORDER BY created_at ASC, id ASC
	`, appID)
	if err != nil {
		return nil, fmt.Errorf("workflows/repo: list workflows by app_id: %w", err)
	}
	defer rows.Close()

	out := make([]workflows.Workflow, 0)
	for rows.Next() {
		wf, err := scanWorkflowRow(rows)
		if err != nil {
			return nil, fmt.Errorf("workflows/repo: scan workflow: %w", err)
		}
		out = append(out, wf)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("workflows/repo: iterate workflows: %w", err)
	}
	return out, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanWorkflowRow(row rowScanner) (workflows.Workflow, error) {
	var (
		wf          workflows.Workflow
		kind        string
		appID       *string
		nodeID      *string
		status      string
		payloadJSON []byte
		createdAt   time.Time
		updatedAt   time.Time
	)
	if err := row.Scan(
		&wf.ID,
		&kind,
		&appID,
		&nodeID,
		&wf.IdempotencyKey,
		&status,
		&payloadJSON,
		&createdAt,
		&updatedAt,
	); err != nil {
		return workflows.Workflow{}, err
	}
	wf.Kind = workflows.WorkflowKind(kind)
	if appID != nil {
		wf.AppID = *appID
	}
	if nodeID != nil {
		wf.NodeID = *nodeID
	}
	wf.Status = workflowStatusFromDB(status)
	wf.CreatedAt = createdAt.UTC()
	wf.UpdatedAt = updatedAt.UTC()
	if err := decodeWorkflowPayload(payloadJSON, &wf); err != nil {
		return workflows.Workflow{}, err
	}
	return wf, nil
}
