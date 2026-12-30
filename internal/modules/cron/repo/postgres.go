package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/cron"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	_ cron.Store    = (*PostgresStore)(nil)
	_ cron.TxRunner = (*TxRunner)(nil)
)

const (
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

// TxRunner adapts platform db.TxManager to cron.TxRunner, propagating the active
// pgx.Tx through ctx and flushing DeferEvict strictly after Commit succeeds.
type TxRunner struct {
	txManager db.TxManager
}

// NewTxRunner creates a cron.TxRunner backed by a PostgreSQL db.TxManager.
func NewTxRunner(txManager db.TxManager) *TxRunner {
	return &TxRunner{txManager: txManager}
}

// RunInTx executes fn inside a PostgreSQL transaction and flushes deferred cache
// evictions strictly post-commit (discarding them on error, commit failure, or panic).
func (r *TxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx cron.TxContext) error) error {
	if r == nil || r.txManager == nil {
		return errors.New("cron/repo: tx manager is nil")
	}
	if fn == nil {
		return errors.New("cron/repo: transaction callback is nil")
	}
	return r.txManager.RunInTx(ctx, func(ctx context.Context, uow *db.UnitOfWork) error {
		return fn(withTx(ctx, uow.Tx()), txContextAdapter{uow: uow})
	})
}

// PostgresStore implements cron.Store strictly over cron_jobs and cron_runs.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore constructs a PostgreSQL-backed cron.Store.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) querier(ctx context.Context) (querier, error) {
	if tx := txFromContext(ctx); tx != nil {
		return tx, nil
	}
	if s == nil || s.pool == nil {
		return nil, errors.New("cron/repo: pool is nil")
	}
	return s.pool, nil
}

func (s *PostgresStore) runAtomic(ctx context.Context, fn func(q querier) error) error {
	if tx := txFromContext(ctx); tx != nil {
		return fn(tx)
	}
	if s == nil || s.pool == nil {
		return errors.New("cron/repo: pool is nil")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("cron/repo: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("cron/repo: commit tx: %w", err)
	}
	return nil
}

func isPGCode(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}

func optionalTimeArg(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return t.UTC()
}

func optionalIntArg(v *int) any {
	if v == nil {
		return nil
	}
	return *v
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanCronJob(row rowScanner) (cron.CronJob, error) {
	var (
		job       cron.CronJob
		argvJSON  []byte
		lastRunAt *time.Time
		lastExit  *int
		createdAt time.Time
		updatedAt time.Time
	)
	err := row.Scan(
		&job.ID,
		&job.AppID,
		&job.Name,
		&job.Schedule,
		&argvJSON,
		&job.Enabled,
		&job.TimeoutSeconds,
		&lastRunAt,
		&lastExit,
		&job.LastOutputTail,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		return cron.CronJob{}, err
	}
	if len(argvJSON) > 0 {
		if uerr := json.Unmarshal(argvJSON, &job.CommandArgv); uerr != nil {
			return cron.CronJob{}, fmt.Errorf("cron/repo: unmarshal command_argv: %w", uerr)
		}
	}
	if job.CommandArgv == nil {
		job.CommandArgv = []string{}
	}
	if lastRunAt != nil {
		t := lastRunAt.UTC()
		job.LastRunAt = &t
	}
	if lastExit != nil {
		code := *lastExit
		job.LastExitCode = &code
	}
	job.CreatedAt = createdAt.UTC()
	job.UpdatedAt = updatedAt.UTC()
	return job, nil
}

// CreateJob inserts a new scheduled cron job into cron_jobs.
func (s *PostgresStore) CreateJob(ctx context.Context, job cron.CronJob) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	argv := job.CommandArgv
	if argv == nil {
		argv = []string{}
	}
	argvJSON, err := json.Marshal(argv)
	if err != nil {
		return fmt.Errorf("cron/repo: marshal command_argv: %w", err)
	}

	now := time.Now().UTC()
	createdAt := job.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = now
	}
	updatedAt := job.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}

	_, err = q.Exec(ctx, `
		INSERT INTO cron_jobs (
			id, app_id, name, schedule, command_argv, enabled, timeout_seconds,
			last_run_at, last_exit_code, last_output_tail, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`,
		job.ID,
		job.AppID,
		job.Name,
		job.Schedule,
		argvJSON,
		job.Enabled,
		job.TimeoutSeconds,
		optionalTimeArg(job.LastRunAt),
		optionalIntArg(job.LastExitCode),
		job.LastOutputTail,
		createdAt,
		updatedAt,
	)
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return cron.ErrConflict
		}
		return fmt.Errorf("cron/repo: create job: %w", err)
	}
	return nil
}

// GetJob fetches a single cron job scoped strictly to (app_id, id).
func (s *PostgresStore) GetJob(ctx context.Context, appID, jobID string) (cron.CronJob, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return cron.CronJob{}, err
	}

	job, err := scanCronJob(q.QueryRow(ctx, `
		SELECT
			id, app_id, name, schedule, command_argv, enabled, timeout_seconds,
			last_run_at, last_exit_code, last_output_tail, created_at, updated_at
		FROM cron_jobs
		WHERE app_id = $1 AND id = $2
	`, appID, jobID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return cron.CronJob{}, cron.ErrNotFound
		}
		return cron.CronJob{}, fmt.Errorf("cron/repo: get job: %w", err)
	}
	return job, nil
}

// ListJobs lists all cron jobs for appID ordered deterministically.
func (s *PostgresStore) ListJobs(ctx context.Context, appID string) ([]cron.CronJob, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := q.Query(ctx, `
		SELECT
			id, app_id, name, schedule, command_argv, enabled, timeout_seconds,
			last_run_at, last_exit_code, last_output_tail, created_at, updated_at
		FROM cron_jobs
		WHERE app_id = $1
		ORDER BY created_at ASC, id ASC
	`, appID)
	if err != nil {
		return nil, fmt.Errorf("cron/repo: list jobs: %w", err)
	}
	defer rows.Close()

	out := make([]cron.CronJob, 0)
	for rows.Next() {
		job, err := scanCronJob(rows)
		if err != nil {
			return nil, fmt.Errorf("cron/repo: scan job: %w", err)
		}
		out = append(out, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("cron/repo: iterate jobs: %w", err)
	}
	return out, nil
}

// UpdateJob updates a cron job owned by appID.
func (s *PostgresStore) UpdateJob(ctx context.Context, job cron.CronJob) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	argv := job.CommandArgv
	if argv == nil {
		argv = []string{}
	}
	argvJSON, err := json.Marshal(argv)
	if err != nil {
		return fmt.Errorf("cron/repo: marshal command_argv: %w", err)
	}
	updatedAt := job.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}

	tag, err := q.Exec(ctx, `
		UPDATE cron_jobs SET
			name            = $3,
			schedule        = $4,
			command_argv    = $5,
			enabled         = $6,
			timeout_seconds = $7,
			updated_at      = $8
		WHERE app_id = $1 AND id = $2
	`,
		job.AppID,
		job.ID,
		job.Name,
		job.Schedule,
		argvJSON,
		job.Enabled,
		job.TimeoutSeconds,
		updatedAt,
	)
	if err != nil {
		return fmt.Errorf("cron/repo: update job: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return cron.ErrNotFound
	}
	return nil
}

// DeleteJob removes a cron job (cascading to cron_runs) owned by appID.
func (s *PostgresStore) DeleteJob(ctx context.Context, appID, jobID string) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `DELETE FROM cron_jobs WHERE app_id = $1 AND id = $2`, appID, jobID)
	if err != nil {
		return fmt.Errorf("cron/repo: delete job: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return cron.ErrNotFound
	}
	return nil
}

// RecordRun atomically inserts a cron_runs record and updates the parent cron_jobs
// summary columns (last_run_at, last_exit_code, last_output_tail).
func (s *PostgresStore) RecordRun(ctx context.Context, run cron.CronRun, outputTail string) error {
	startedAt := run.StartedAt.UTC()
	if startedAt.IsZero() {
		startedAt = time.Now().UTC()
	}
	lastRunAt := startedAt
	if run.FinishedAt != nil && !run.FinishedAt.IsZero() {
		lastRunAt = run.FinishedAt.UTC()
	}
	triggeredBy := run.TriggeredBy
	if triggeredBy == "" {
		triggeredBy = "schedule"
	}

	return s.runAtomic(ctx, func(q querier) error {
		tag, err := q.Exec(ctx, `
			UPDATE cron_jobs SET
				last_run_at      = $3,
				last_exit_code   = $4,
				last_output_tail = $5,
				updated_at       = $3
			WHERE app_id = $1 AND id = $2
		`, run.AppID, run.JobID, lastRunAt, optionalIntArg(run.ExitCode), outputTail)
		if err != nil {
			return fmt.Errorf("cron/repo: update job last run: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return cron.ErrNotFound
		}

		_, err = q.Exec(ctx, `
			INSERT INTO cron_runs (
				id, job_id, app_id, started_at, finished_at, exit_code, output, triggered_by
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		`,
			run.ID,
			run.JobID,
			run.AppID,
			startedAt,
			optionalTimeArg(run.FinishedAt),
			optionalIntArg(run.ExitCode),
			run.Output,
			triggeredBy,
		)
		if err != nil {
			if isPGCode(err, pgCodeForeignKeyViolation) {
				return cron.ErrNotFound
			}
			if isPGCode(err, pgCodeUniqueViolation) {
				return cron.ErrConflict
			}
			return fmt.Errorf("cron/repo: insert cron run: %w", err)
		}
		return nil
	})
}

// ListRuns reads live execution history for (app_id, job_id) ordered newest first.
func (s *PostgresStore) ListRuns(ctx context.Context, appID, jobID string, limit int) ([]cron.CronRun, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = cron.DefaultRunsLimit
	}
	if limit > cron.MaxRunsLimit {
		limit = cron.MaxRunsLimit
	}

	rows, err := q.Query(ctx, `
		SELECT
			id, job_id, app_id, started_at, finished_at, exit_code, output, triggered_by
		FROM cron_runs
		WHERE app_id = $1 AND job_id = $2
		ORDER BY started_at DESC, id DESC
		LIMIT $3
	`, appID, jobID, limit)
	if err != nil {
		return nil, fmt.Errorf("cron/repo: list runs: %w", err)
	}
	defer rows.Close()

	out := make([]cron.CronRun, 0)
	for rows.Next() {
		var (
			r          cron.CronRun
			startedAt  time.Time
			finishedAt *time.Time
			exitCode   *int
		)
		if err := rows.Scan(
			&r.ID,
			&r.JobID,
			&r.AppID,
			&startedAt,
			&finishedAt,
			&exitCode,
			&r.Output,
			&r.TriggeredBy,
		); err != nil {
			return nil, fmt.Errorf("cron/repo: scan cron run: %w", err)
		}
		r.StartedAt = startedAt.UTC()
		if finishedAt != nil {
			t := finishedAt.UTC()
			r.FinishedAt = &t
		}
		if exitCode != nil {
			code := *exitCode
			r.ExitCode = &code
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("cron/repo: iterate cron runs: %w", err)
	}
	return out, nil
}
