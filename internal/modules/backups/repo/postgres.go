package repo

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/backups"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	_ backups.BackupStore = (*PostgresStore)(nil)
	_ backups.TxRunner    = (*TxRunner)(nil)
)

const (
	pgCodeRestrictViolation   = "23001"
	pgCodeUniqueViolation     = "23505"
	pgCodeForeignKeyViolation = "23503"
)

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

type txContextAdapter struct {
	uow *db.UnitOfWork
}

func (a txContextAdapter) DeferEvict(keys []string, tags []string) {
	if a.uow != nil {
		a.uow.DeferEvict(keys, tags)
	}
}

// TxRunner adapts platform db.TxManager to backups.TxRunner, propagating the active
// pgx.Tx through ctx and flushing deferred evictions strictly post-commit.
type TxRunner struct {
	txManager db.TxManager
}

// NewTxRunner creates a backups.TxRunner backed by db.TxManager.
func NewTxRunner(txManager db.TxManager) *TxRunner {
	return &TxRunner{txManager: txManager}
}

// RunInTx executes fn inside a PostgreSQL transaction and executes deferred cache
// evictions strictly after Commit succeeds (discarding them on error or panic).
func (r *TxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx backups.TxContext) error) error {
	if r == nil || r.txManager == nil {
		return errors.New("backups/repo: tx manager is nil")
	}
	if fn == nil {
		return errors.New("backups/repo: transaction callback is nil")
	}
	return r.txManager.RunInTx(ctx, func(ctx context.Context, uow *db.UnitOfWork) error {
		return fn(withTx(ctx, uow.Tx()), txContextAdapter{uow: uow})
	})
}

// PostgresStore implements backups.BackupStore over backup_targets, backup_policies, and backup_snapshots.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore constructs a PostgreSQL-backed backups.BackupStore.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) querier(ctx context.Context) (querier, error) {
	if tx := txFromContext(ctx); tx != nil {
		return tx, nil
	}
	if s == nil || s.pool == nil {
		return nil, errors.New("backups/repo: pool is nil")
	}
	return s.pool, nil
}

func (s *PostgresStore) runAtomic(ctx context.Context, fn func(q querier) error) error {
	if tx := txFromContext(ctx); tx != nil {
		return fn(tx)
	}
	if s == nil || s.pool == nil {
		return errors.New("backups/repo: pool is nil")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("backups/repo: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("backups/repo: commit tx: %w", err)
	}
	return nil
}

func isPGCode(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}

// --- Targets ---

// CreateTarget persists a backup target row, clearing prior defaults when rec.IsDefault is true.
func (s *PostgresStore) CreateTarget(ctx context.Context, rec backups.BackupTargetRecord) error {
	createdAt := rec.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	updatedAt := rec.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}
	ct := make([]byte, len(rec.ConfigCiphertext))
	copy(ct, rec.ConfigCiphertext)

	return s.runAtomic(ctx, func(q querier) error {
		if rec.IsDefault {
			if _, err := q.Exec(ctx, `UPDATE backup_targets SET is_default = FALSE, updated_at = $1 WHERE is_default = TRUE`, updatedAt); err != nil {
				return fmt.Errorf("backups/repo: clear default target: %w", err)
			}
		}
		_, err := q.Exec(ctx, `
			INSERT INTO backup_targets (id, name, kind, config_ciphertext, is_default, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
		`, rec.ID, rec.Name, string(rec.Kind), ct, rec.IsDefault, createdAt, updatedAt)
		if err != nil {
			if isPGCode(err, pgCodeUniqueViolation) {
				return backups.ErrConflict
			}
			return fmt.Errorf("backups/repo: insert target: %w", err)
		}
		return nil
	})
}

// GetTarget retrieves a backup target record by ID.
func (s *PostgresStore) GetTarget(ctx context.Context, targetID string) (backups.BackupTargetRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return backups.BackupTargetRecord{}, err
	}
	return scanTarget(q.QueryRow(ctx, `
		SELECT id, name, kind, config_ciphertext, is_default, created_at, updated_at
		FROM backup_targets
		WHERE id = $1
	`, targetID))
}

// GetDefaultTarget retrieves the currently marked default backup target.
func (s *PostgresStore) GetDefaultTarget(ctx context.Context) (backups.BackupTargetRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return backups.BackupTargetRecord{}, err
	}
	return scanTarget(q.QueryRow(ctx, `
		SELECT id, name, kind, config_ciphertext, is_default, created_at, updated_at
		FROM backup_targets
		WHERE is_default = TRUE
		ORDER BY updated_at DESC
		LIMIT 1
	`))
}

// ListTargetRecords returns all backup target records ordered by default-first then name.
func (s *PostgresStore) ListTargetRecords(ctx context.Context) ([]backups.BackupTargetRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `
		SELECT id, name, kind, config_ciphertext, is_default, created_at, updated_at
		FROM backup_targets
		ORDER BY is_default DESC, name ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("backups/repo: list targets: %w", err)
	}
	defer rows.Close()

	out := make([]backups.BackupTargetRecord, 0)
	for rows.Next() {
		rec, err := scanTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("backups/repo: iterate targets: %w", err)
	}
	return out, nil
}

// DeleteTarget removes a backup target row, returning ErrConflict if policies reference it.
func (s *PostgresStore) DeleteTarget(ctx context.Context, targetID string) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `DELETE FROM backup_targets WHERE id = $1`, targetID)
	if err != nil {
		if isPGCode(err, pgCodeRestrictViolation) || isPGCode(err, pgCodeForeignKeyViolation) {
			return backups.ErrConflict
		}
		return fmt.Errorf("backups/repo: delete target: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return backups.ErrNotFound
	}
	return nil
}

// --- Policies ---

// GetPolicy loads the active backup policy for an application.
func (s *PostgresStore) GetPolicy(ctx context.Context, appID string) (backups.BackupPolicy, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return backups.BackupPolicy{}, err
	}
	var (
		pol       backups.BackupPolicy
		createdAt time.Time
		updatedAt time.Time
	)
	err = q.QueryRow(ctx, `
		SELECT id, app_id, target_id, schedule, include_files, include_databases, retention_count, enabled, created_at, updated_at
		FROM backup_policies
		WHERE app_id = $1
		ORDER BY updated_at DESC, id ASC
		LIMIT 1
	`, appID).Scan(
		&pol.ID,
		&pol.AppID,
		&pol.TargetID,
		&pol.Schedule,
		&pol.IncludeFiles,
		&pol.IncludeDatabases,
		&pol.RetentionCount,
		&pol.Enabled,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return backups.BackupPolicy{}, backups.ErrNotFound
		}
		return backups.BackupPolicy{}, fmt.Errorf("backups/repo: get policy: %w", err)
	}
	pol.CreatedAt = createdAt.UTC()
	pol.UpdatedAt = updatedAt.UTC()
	return pol, nil
}

// UpsertPolicy atomically inserts or updates an application's single backup policy.
func (s *PostgresStore) UpsertPolicy(ctx context.Context, policy backups.BackupPolicy) (backups.BackupPolicy, error) {
	now := policy.UpdatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	createdAt := policy.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = now
	}

	var saved backups.BackupPolicy
	err := s.runAtomic(ctx, func(q querier) error {
		var existingID string
		var existingCreated time.Time
		err := q.QueryRow(ctx, `
			SELECT id, created_at
			FROM backup_policies
			WHERE app_id = $1
			ORDER BY updated_at DESC, id ASC
			LIMIT 1
			FOR UPDATE
		`, policy.AppID).Scan(&existingID, &existingCreated)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("backups/repo: lookup policy: %w", err)
		}

		if existingID != "" {
			_, err = q.Exec(ctx, `
				UPDATE backup_policies
				SET target_id = $1, schedule = $2, include_files = $3, include_databases = $4,
				    retention_count = $5, enabled = $6, updated_at = $7
				WHERE id = $8
			`,
				policy.TargetID,
				policy.Schedule,
				policy.IncludeFiles,
				policy.IncludeDatabases,
				policy.RetentionCount,
				policy.Enabled,
				now,
				existingID,
			)
			if err != nil {
				if isPGCode(err, pgCodeForeignKeyViolation) {
					return backups.ErrNotFound
				}
				return fmt.Errorf("backups/repo: update policy: %w", err)
			}
			saved = policy
			saved.ID = existingID
			saved.CreatedAt = existingCreated.UTC()
			saved.UpdatedAt = now
			return nil
		}

		_, err = q.Exec(ctx, `
			INSERT INTO backup_policies (
				id, app_id, target_id, schedule, include_files, include_databases, retention_count, enabled, created_at, updated_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		`,
			policy.ID,
			policy.AppID,
			policy.TargetID,
			policy.Schedule,
			policy.IncludeFiles,
			policy.IncludeDatabases,
			policy.RetentionCount,
			policy.Enabled,
			createdAt,
			now,
		)
		if err != nil {
			if isPGCode(err, pgCodeForeignKeyViolation) {
				return backups.ErrNotFound
			}
			if isPGCode(err, pgCodeUniqueViolation) {
				return backups.ErrConflict
			}
			return fmt.Errorf("backups/repo: insert policy: %w", err)
		}
		saved = policy
		saved.CreatedAt = createdAt
		saved.UpdatedAt = now
		return nil
	})
	if err != nil {
		return backups.BackupPolicy{}, err
	}
	return saved, nil
}

// --- Snapshots ---

// CreateSnapshot inserts a new backup_snapshots row.
func (s *PostgresStore) CreateSnapshot(ctx context.Context, snap backups.BackupSnapshot) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	createdAt := snap.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	_, err = q.Exec(ctx, `
		INSERT INTO backup_snapshots (
			id, app_id, policy_id, target_id, status, kind, storage_path, size_bytes,
			sha256, encrypted, error_message, started_at, completed_at, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
	`,
		snap.ID,
		snap.AppID,
		snap.PolicyID,
		snap.TargetID,
		string(snap.Status),
		snap.Kind,
		snap.StoragePath,
		snap.SizeBytes,
		snap.SHA256,
		snap.Encrypted,
		snap.ErrorMessage,
		snap.StartedAt,
		snap.CompletedAt,
		createdAt,
	)
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return backups.ErrConflict
		}
		if isPGCode(err, pgCodeForeignKeyViolation) {
			return backups.ErrNotFound
		}
		return fmt.Errorf("backups/repo: create snapshot: %w", err)
	}
	return nil
}

// UpdateSnapshot updates a snapshot's status, path, size, checksum, error, and completion time.
func (s *PostgresStore) UpdateSnapshot(ctx context.Context, snap backups.BackupSnapshot) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `
		UPDATE backup_snapshots
		SET status = $1, storage_path = $2, size_bytes = $3, sha256 = $4,
		    encrypted = $5, error_message = $6, started_at = $7, completed_at = $8
		WHERE id = $9 AND app_id = $10
	`,
		string(snap.Status),
		snap.StoragePath,
		snap.SizeBytes,
		snap.SHA256,
		snap.Encrypted,
		snap.ErrorMessage,
		snap.StartedAt,
		snap.CompletedAt,
		snap.ID,
		snap.AppID,
	)
	if err != nil {
		return fmt.Errorf("backups/repo: update snapshot: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return backups.ErrNotFound
	}
	return nil
}

// GetSnapshot loads a snapshot scoped strictly to appID.
func (s *PostgresStore) GetSnapshot(ctx context.Context, appID, snapshotID string) (backups.BackupSnapshot, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return backups.BackupSnapshot{}, err
	}
	return scanSnapshot(q.QueryRow(ctx, `
		SELECT id, app_id, policy_id, target_id, status, kind, storage_path, size_bytes,
		       sha256, encrypted, error_message, started_at, completed_at, created_at
		FROM backup_snapshots
		WHERE id = $1 AND app_id = $2
	`, snapshotID, appID))
}

// ListSnapshots returns all snapshots for an application newest first.
func (s *PostgresStore) ListSnapshots(ctx context.Context, appID string) ([]backups.BackupSnapshot, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `
		SELECT id, app_id, policy_id, target_id, status, kind, storage_path, size_bytes,
		       sha256, encrypted, error_message, started_at, completed_at, created_at
		FROM backup_snapshots
		WHERE app_id = $1
		ORDER BY created_at DESC, id DESC
	`, appID)
	if err != nil {
		return nil, fmt.Errorf("backups/repo: list snapshots: %w", err)
	}
	defer rows.Close()

	out := make([]backups.BackupSnapshot, 0)
	for rows.Next() {
		snap, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, snap)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("backups/repo: iterate snapshots: %w", err)
	}
	return out, nil
}

// DeleteSnapshot deletes a snapshot scoped strictly to appID.
func (s *PostgresStore) DeleteSnapshot(ctx context.Context, appID, snapshotID string) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `
		DELETE FROM backup_snapshots
		WHERE id = $1 AND app_id = $2
	`, snapshotID, appID)
	if err != nil {
		return fmt.Errorf("backups/repo: delete snapshot: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return backups.ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanTarget(row rowScanner) (backups.BackupTargetRecord, error) {
	var (
		rec       backups.BackupTargetRecord
		kind      string
		ct        []byte
		createdAt time.Time
		updatedAt time.Time
	)
	if err := row.Scan(
		&rec.ID,
		&rec.Name,
		&kind,
		&ct,
		&rec.IsDefault,
		&createdAt,
		&updatedAt,
	); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return backups.BackupTargetRecord{}, backups.ErrNotFound
		}
		return backups.BackupTargetRecord{}, fmt.Errorf("backups/repo: scan target: %w", err)
	}
	rec.Kind = backups.TargetKind(kind)
	rec.ConfigCiphertext = ct
	rec.CreatedAt = createdAt.UTC()
	rec.UpdatedAt = updatedAt.UTC()
	return rec, nil
}

func scanSnapshot(row rowScanner) (backups.BackupSnapshot, error) {
	var (
		snap        backups.BackupSnapshot
		status      string
		startedAt   *time.Time
		completedAt *time.Time
		createdAt   time.Time
	)
	if err := row.Scan(
		&snap.ID,
		&snap.AppID,
		&snap.PolicyID,
		&snap.TargetID,
		&status,
		&snap.Kind,
		&snap.StoragePath,
		&snap.SizeBytes,
		&snap.SHA256,
		&snap.Encrypted,
		&snap.ErrorMessage,
		&startedAt,
		&completedAt,
		&createdAt,
	); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return backups.BackupSnapshot{}, backups.ErrNotFound
		}
		return backups.BackupSnapshot{}, fmt.Errorf("backups/repo: scan snapshot: %w", err)
	}
	snap.Status = backups.SnapshotStatus(status)
	if startedAt != nil {
		ts := startedAt.UTC()
		snap.StartedAt = &ts
	}
	if completedAt != nil {
		ts := completedAt.UTC()
		snap.CompletedAt = &ts
	}
	snap.CreatedAt = createdAt.UTC()
	return snap, nil
}
