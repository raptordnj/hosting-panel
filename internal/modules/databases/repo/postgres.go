package repo

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/databases"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	_ databases.DBStore  = (*PostgresStore)(nil)
	_ databases.TxRunner = (*TxRunner)(nil)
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

// TxRunner adapts platform db.TxManager to databases.TxRunner, propagating the active
// pgx.Tx through ctx and flushing deferred evictions strictly post-commit.
type TxRunner struct {
	txManager db.TxManager
}

// NewTxRunner creates a databases.TxRunner backed by db.TxManager.
func NewTxRunner(txManager db.TxManager) *TxRunner {
	return &TxRunner{txManager: txManager}
}

// RunInTx executes fn inside a PostgreSQL transaction and executes deferred cache
// evictions strictly after Commit succeeds (discarding them on rollback or panic).
func (r *TxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx databases.TxContext) error) error {
	if r == nil || r.txManager == nil {
		return errors.New("databases/repo: tx manager is nil")
	}
	if fn == nil {
		return errors.New("databases/repo: transaction callback is nil")
	}
	return r.txManager.RunInTx(ctx, func(ctx context.Context, uow *db.UnitOfWork) error {
		return fn(withTx(ctx, uow.Tx()), txContextAdapter{uow: uow})
	})
}

// PostgresStore implements databases.DBStore over apps_db_engines and apps_db_attachments.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore constructs a PostgreSQL-backed databases.DBStore.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) querier(ctx context.Context) (querier, error) {
	if tx := txFromContext(ctx); tx != nil {
		return tx, nil
	}
	if s == nil || s.pool == nil {
		return nil, errors.New("databases/repo: pool is nil")
	}
	return s.pool, nil
}

func isPGCode(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}

func engineTypeToDB(e databases.EngineType) string {
	switch e {
	case databases.EnginePostgres:
		return "postgresql"
	case databases.EngineMySQL, databases.EngineMariaDB:
		return "mysql"
	default:
		return string(e)
	}
}

func engineTypeFromDB(dbType, engineID, engineName string) databases.EngineType {
	switch dbType {
	case "postgresql":
		return databases.EnginePostgres
	case "mysql":
		if engineID == "eng_local_mariadb" || strings.Contains(strings.ToLower(engineName), "mariadb") {
			return databases.EngineMariaDB
		}
		return databases.EngineMySQL
	default:
		return databases.EngineType(dbType)
	}
}

// GetEngine loads a registered database engine row from apps_db_engines.
func (s *PostgresStore) GetEngine(ctx context.Context, engineID string) (databases.EngineRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return databases.EngineRecord{}, err
	}
	var (
		rec        databases.EngineRecord
		engineType string
		creds      []byte
		createdAt  time.Time
		updatedAt  time.Time
	)
	err = q.QueryRow(ctx, `
		SELECT id, name, engine_type, host, port, credentials_ciphertext, tls_mode, status, created_at, updated_at
		FROM apps_db_engines
		WHERE id = $1
	`, engineID).Scan(
		&rec.ID,
		&rec.Name,
		&engineType,
		&rec.Host,
		&rec.Port,
		&creds,
		&rec.TLSMode,
		&rec.Status,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return databases.EngineRecord{}, databases.ErrNotFound
		}
		return databases.EngineRecord{}, fmt.Errorf("databases/repo: get engine: %w", err)
	}
	rec.Engine = engineTypeFromDB(engineType, rec.ID, rec.Name)
	rec.CredentialsCiphertext = creds
	rec.CreatedAt = createdAt.UTC()
	rec.UpdatedAt = updatedAt.UTC()
	return rec, nil
}

// EnsureLocalEngine atomically ensures a default on-host engine entry exists in apps_db_engines.
func (s *PostgresStore) EnsureLocalEngine(ctx context.Context, rec databases.EngineRecord) (databases.EngineRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return databases.EngineRecord{}, err
	}
	now := rec.CreatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tlsMode := strings.TrimSpace(rec.TLSMode)
	if tlsMode == "" {
		tlsMode = "prefer"
	}
	status := strings.TrimSpace(rec.Status)
	if status == "" {
		status = "active"
	}
	ct := make([]byte, len(rec.CredentialsCiphertext))
	copy(ct, rec.CredentialsCiphertext)

	_, err = q.Exec(ctx, `
		INSERT INTO apps_db_engines (
			id, name, engine_type, host, port, credentials_ciphertext, tls_mode, status, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
		ON CONFLICT (id) DO NOTHING
	`,
		rec.ID,
		rec.Name,
		engineTypeToDB(rec.Engine),
		rec.Host,
		rec.Port,
		ct,
		tlsMode,
		status,
		now,
	)
	if err != nil {
		return databases.EngineRecord{}, fmt.Errorf("databases/repo: ensure local engine: %w", err)
	}
	return s.GetEngine(ctx, rec.ID)
}

// CreateAttachment persists a provisioned database attachment into apps_db_attachments.
func (s *PostgresStore) CreateAttachment(ctx context.Context, rec databases.DatabaseAttachmentRecord) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	var duplicate bool
	if err := q.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM apps_db_attachments
			WHERE app_id = $1 AND engine_id = $2 AND database_name = $3
		)
	`, rec.Attachment.AppID, rec.Attachment.EngineID, rec.Attachment.DatabaseName).Scan(&duplicate); err != nil {
		return fmt.Errorf("databases/repo: check duplicate db name: %w", err)
	}
	if duplicate {
		return databases.ErrConflict
	}

	createdAt := rec.Attachment.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	updatedAt := rec.Attachment.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}
	ct := make([]byte, len(rec.ConnectionCiphertext))
	copy(ct, rec.ConnectionCiphertext)

	_, err = q.Exec(ctx, `
		INSERT INTO apps_db_attachments (
			id, app_id, engine_id, database_name, username, env_var_name, connection_ciphertext, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`,
		rec.Attachment.ID,
		rec.Attachment.AppID,
		rec.Attachment.EngineID,
		rec.Attachment.DatabaseName,
		rec.Attachment.Username,
		rec.Attachment.EnvVarName,
		ct,
		createdAt,
		updatedAt,
	)
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return databases.ErrConflict
		}
		if isPGCode(err, pgCodeForeignKeyViolation) {
			return databases.ErrNotFound
		}
		return fmt.Errorf("databases/repo: create attachment: %w", err)
	}
	return nil
}

// GetAttachment loads a single database attachment (including encrypted connection_ciphertext) scoped strictly to appID.
func (s *PostgresStore) GetAttachment(ctx context.Context, appID, dbID string) (databases.DatabaseAttachmentRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return databases.DatabaseAttachmentRecord{}, err
	}
	var (
		att        databases.DatabaseAttachment
		engineType string
		engineName string
		tlsMode    string
		ct         []byte
		createdAt  time.Time
		updatedAt  time.Time
	)
	err = q.QueryRow(ctx, `
		SELECT
			a.id, a.app_id, a.engine_id, e.engine_type, e.name, e.host, e.port, e.tls_mode,
			a.database_name, a.username, a.env_var_name, a.connection_ciphertext,
			a.created_at, a.updated_at
		FROM apps_db_attachments a
		JOIN apps_db_engines e ON e.id = a.engine_id
		WHERE a.id = $1 AND a.app_id = $2
	`, dbID, appID).Scan(
		&att.ID,
		&att.AppID,
		&att.EngineID,
		&engineType,
		&engineName,
		&att.Host,
		&att.Port,
		&tlsMode,
		&att.DatabaseName,
		&att.Username,
		&att.EnvVarName,
		&ct,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return databases.DatabaseAttachmentRecord{}, databases.ErrNotFound
		}
		return databases.DatabaseAttachmentRecord{}, fmt.Errorf("databases/repo: get attachment: %w", err)
	}
	att.Engine = engineTypeFromDB(engineType, att.EngineID, engineName)
	att.MaskedDSN = databases.FormatMaskedDSN(att.Engine, att.Username, att.Host, att.Port, att.DatabaseName, tlsMode)
	att.CreatedAt = createdAt.UTC()
	att.UpdatedAt = updatedAt.UTC()

	return databases.DatabaseAttachmentRecord{
		Attachment:           att,
		ConnectionCiphertext: ct,
	}, nil
}

// ListAttachments lists all masked database attachments for an application (never reading ciphertext).
func (s *PostgresStore) ListAttachments(ctx context.Context, appID string) ([]databases.DatabaseAttachment, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `
		SELECT
			a.id, a.app_id, a.engine_id, e.engine_type, e.name, e.host, e.port, e.tls_mode,
			a.database_name, a.username, a.env_var_name, a.created_at, a.updated_at
		FROM apps_db_attachments a
		JOIN apps_db_engines e ON e.id = a.engine_id
		WHERE a.app_id = $1
		ORDER BY a.created_at ASC, a.id ASC
	`, appID)
	if err != nil {
		return nil, fmt.Errorf("databases/repo: list attachments: %w", err)
	}
	defer rows.Close()

	out := make([]databases.DatabaseAttachment, 0)
	for rows.Next() {
		var (
			att        databases.DatabaseAttachment
			engineType string
			engineName string
			tlsMode    string
			createdAt  time.Time
			updatedAt  time.Time
		)
		if err := rows.Scan(
			&att.ID,
			&att.AppID,
			&att.EngineID,
			&engineType,
			&engineName,
			&att.Host,
			&att.Port,
			&tlsMode,
			&att.DatabaseName,
			&att.Username,
			&att.EnvVarName,
			&createdAt,
			&updatedAt,
		); err != nil {
			return nil, fmt.Errorf("databases/repo: scan attachment: %w", err)
		}
		att.Engine = engineTypeFromDB(engineType, att.EngineID, engineName)
		att.MaskedDSN = databases.FormatMaskedDSN(att.Engine, att.Username, att.Host, att.Port, att.DatabaseName, tlsMode)
		att.CreatedAt = createdAt.UTC()
		att.UpdatedAt = updatedAt.UTC()
		out = append(out, att)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("databases/repo: iterate attachments: %w", err)
	}
	return out, nil
}

// ListAttachmentRecords loads all database attachment records including encrypted DSNs for internal ops (e.g. backups).
func (s *PostgresStore) ListAttachmentRecords(ctx context.Context, appID string) ([]databases.DatabaseAttachmentRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `
		SELECT
			a.id, a.app_id, a.engine_id, e.engine_type, e.name, e.host, e.port, e.tls_mode,
			a.database_name, a.username, a.env_var_name, a.connection_ciphertext,
			a.created_at, a.updated_at
		FROM apps_db_attachments a
		JOIN apps_db_engines e ON e.id = a.engine_id
		WHERE a.app_id = $1
		ORDER BY a.created_at ASC, a.id ASC
	`, appID)
	if err != nil {
		return nil, fmt.Errorf("databases/repo: list attachment records: %w", err)
	}
	defer rows.Close()

	out := make([]databases.DatabaseAttachmentRecord, 0)
	for rows.Next() {
		var (
			att        databases.DatabaseAttachment
			engineType string
			engineName string
			tlsMode    string
			ct         []byte
			createdAt  time.Time
			updatedAt  time.Time
		)
		if err := rows.Scan(
			&att.ID,
			&att.AppID,
			&att.EngineID,
			&engineType,
			&engineName,
			&att.Host,
			&att.Port,
			&tlsMode,
			&att.DatabaseName,
			&att.Username,
			&att.EnvVarName,
			&ct,
			&createdAt,
			&updatedAt,
		); err != nil {
			return nil, fmt.Errorf("databases/repo: scan attachment record: %w", err)
		}
		att.Engine = engineTypeFromDB(engineType, att.EngineID, engineName)
		att.MaskedDSN = databases.FormatMaskedDSN(att.Engine, att.Username, att.Host, att.Port, att.DatabaseName, tlsMode)
		att.CreatedAt = createdAt.UTC()
		att.UpdatedAt = updatedAt.UTC()
		out = append(out, databases.DatabaseAttachmentRecord{
			Attachment:           att,
			ConnectionCiphertext: ct,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("databases/repo: iterate attachment records: %w", err)
	}
	return out, nil
}

// UpdateAttachmentCiphertext replaces the encrypted connection DSN ciphertext after password rotation.
func (s *PostgresStore) UpdateAttachmentCiphertext(ctx context.Context, appID, dbID string, ciphertext []byte, updatedAt time.Time) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	ct := make([]byte, len(ciphertext))
	copy(ct, ciphertext)
	tag, err := q.Exec(ctx, `
		UPDATE apps_db_attachments
		SET connection_ciphertext = $1, updated_at = $2
		WHERE id = $3 AND app_id = $4
	`, ct, updatedAt.UTC(), dbID, appID)
	if err != nil {
		return fmt.Errorf("databases/repo: update attachment ciphertext: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return databases.ErrNotFound
	}
	return nil
}

// DeleteAttachment removes a database attachment row scoped strictly to appID.
func (s *PostgresStore) DeleteAttachment(ctx context.Context, appID, dbID string) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `
		DELETE FROM apps_db_attachments
		WHERE id = $1 AND app_id = $2
	`, dbID, appID)
	if err != nil {
		return fmt.Errorf("databases/repo: delete attachment: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return databases.ErrNotFound
	}
	return nil
}
