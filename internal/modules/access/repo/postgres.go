package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/access"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	_ access.Store    = (*PostgresStore)(nil)
	_ access.TxRunner = (*TxRunner)(nil)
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

// TxRunner adapts platform db.TxManager to access.TxRunner, propagating the active
// pgx.Tx via ctx and flushing deferred cache invalidations strictly post-commit.
type TxRunner struct {
	txManager db.TxManager
}

// NewTxRunner creates an access.TxRunner backed by a PostgreSQL db.TxManager.
func NewTxRunner(txManager db.TxManager) *TxRunner {
	return &TxRunner{txManager: txManager}
}

// RunInTx executes fn inside a PostgreSQL transaction and executes deferred cache
// evictions strictly after Commit succeeds (discarding them on rollback or panic).
func (r *TxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx access.TxContext) error) error {
	if r == nil || r.txManager == nil {
		return errors.New("access/repo: tx manager is nil")
	}
	if fn == nil {
		return errors.New("access/repo: transaction callback is nil")
	}
	return r.txManager.RunInTx(ctx, func(ctx context.Context, uow *db.UnitOfWork) error {
		return fn(withTx(ctx, uow.Tx()), txContextAdapter{uow: uow})
	})
}

// PostgresStore implements access.Store strictly over access_accounts and access_ssh_keys.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore constructs a PostgreSQL-backed access.Store.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) querier(ctx context.Context) (querier, error) {
	if tx := txFromContext(ctx); tx != nil {
		return tx, nil
	}
	if s == nil || s.pool == nil {
		return nil, errors.New("access/repo: pool is nil")
	}
	return s.pool, nil
}

func isPGCode(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}

func marshalAllowlistJSON(cidrs []string) ([]byte, error) {
	if cidrs == nil {
		cidrs = []string{}
	}
	return json.Marshal(cidrs)
}

func unmarshalAllowlistJSON(raw []byte) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

func scanAccountRecord(row pgx.Row) (access.AccessAccountRecord, error) {
	var (
		rec          access.AccessAccountRecord
		proto        string
		status       string
		allowlistRaw []byte
		expiresAt    *time.Time
		createdAt    time.Time
		updatedAt    time.Time
	)
	err := row.Scan(
		&rec.Account.ID,
		&rec.Account.AppID,
		&rec.Account.Username,
		&proto,
		&rec.Account.HomeSubpath,
		&rec.Account.ReadOnly,
		&rec.PasswordHash,
		&allowlistRaw,
		&rec.Account.QuotaMB,
		&status,
		&expiresAt,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		return access.AccessAccountRecord{}, err
	}
	allowlist, err := unmarshalAllowlistJSON(allowlistRaw)
	if err != nil {
		return access.AccessAccountRecord{}, fmt.Errorf("access/repo: decode ip_allowlist: %w", err)
	}
	rec.Account.Protocol = access.Protocol(proto)
	rec.Account.Status = access.AccountStatus(status)
	rec.Account.HasPassword = rec.PasswordHash != ""
	rec.Account.IPAllowlist = allowlist
	if expiresAt != nil {
		t := expiresAt.UTC()
		rec.Account.ExpiresAt = &t
	}
	rec.Account.CreatedAt = createdAt.UTC()
	rec.Account.UpdatedAt = updatedAt.UTC()
	return rec, nil
}

// CreateAccount inserts a new row into access_accounts.
func (s *PostgresStore) CreateAccount(ctx context.Context, rec access.AccessAccountRecord) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	allowJSON, err := marshalAllowlistJSON(rec.Account.IPAllowlist)
	if err != nil {
		return fmt.Errorf("access/repo: marshal ip_allowlist: %w", err)
	}
	now := time.Now().UTC()
	createdAt := rec.Account.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = now
	}
	updatedAt := rec.Account.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}

	_, err = q.Exec(ctx, `
		INSERT INTO access_accounts (
			id, app_id, username, protocol, home_subpath, read_only,
			password_hash, ip_allowlist, quota_mb, status, expires_at,
			created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8::jsonb, $9, $10, $11,
			$12, $13
		)
	`,
		rec.Account.ID,
		rec.Account.AppID,
		rec.Account.Username,
		string(rec.Account.Protocol),
		rec.Account.HomeSubpath,
		rec.Account.ReadOnly,
		rec.PasswordHash,
		allowJSON,
		rec.Account.QuotaMB,
		string(rec.Account.Status),
		rec.Account.ExpiresAt,
		createdAt,
		updatedAt,
	)
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return access.ErrConflict
		}
		return fmt.Errorf("access/repo: create account: %w", err)
	}
	return nil
}

// GetAccount loads a single account record including its bcrypt password_hash (for internal sync/mutation only).
func (s *PostgresStore) GetAccount(ctx context.Context, accountID string) (access.AccessAccountRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return access.AccessAccountRecord{}, err
	}

	rec, err := scanAccountRecord(q.QueryRow(ctx, `
		SELECT
			id, app_id, username, protocol, home_subpath, read_only,
			password_hash, ip_allowlist, quota_mb, status, expires_at,
			created_at, updated_at
		FROM access_accounts
		WHERE id = $1
	`, accountID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return access.AccessAccountRecord{}, access.ErrNotFound
		}
		return access.AccessAccountRecord{}, fmt.Errorf("access/repo: get account: %w", err)
	}
	return rec, nil
}

// ListAccountsByApp returns public metadata rows for appID without selecting password_hash text.
func (s *PostgresStore) ListAccountsByApp(ctx context.Context, appID string) ([]access.AccessAccount, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := q.Query(ctx, `
		SELECT
			id, app_id, username, protocol, home_subpath, read_only,
			(password_hash <> '') AS has_password,
			ip_allowlist, quota_mb, status, expires_at,
			created_at, updated_at
		FROM access_accounts
		WHERE app_id = $1
		ORDER BY created_at ASC, id ASC
	`, appID)
	if err != nil {
		return nil, fmt.Errorf("access/repo: list accounts: %w", err)
	}
	defer rows.Close()

	out := make([]access.AccessAccount, 0)
	for rows.Next() {
		var (
			acct         access.AccessAccount
			proto        string
			status       string
			allowlistRaw []byte
			expiresAt    *time.Time
			createdAt    time.Time
			updatedAt    time.Time
		)
		if err := rows.Scan(
			&acct.ID,
			&acct.AppID,
			&acct.Username,
			&proto,
			&acct.HomeSubpath,
			&acct.ReadOnly,
			&acct.HasPassword,
			&allowlistRaw,
			&acct.QuotaMB,
			&status,
			&expiresAt,
			&createdAt,
			&updatedAt,
		); err != nil {
			return nil, fmt.Errorf("access/repo: scan account: %w", err)
		}
		allowlist, err := unmarshalAllowlistJSON(allowlistRaw)
		if err != nil {
			return nil, fmt.Errorf("access/repo: decode ip_allowlist: %w", err)
		}
		acct.Protocol = access.Protocol(proto)
		acct.Status = access.AccountStatus(status)
		acct.IPAllowlist = allowlist
		if expiresAt != nil {
			t := expiresAt.UTC()
			acct.ExpiresAt = &t
		}
		acct.CreatedAt = createdAt.UTC()
		acct.UpdatedAt = updatedAt.UTC()
		out = append(out, acct)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("access/repo: iterate accounts: %w", err)
	}
	return out, nil
}

// UpdateAccount updates an existing access_accounts row.
func (s *PostgresStore) UpdateAccount(ctx context.Context, rec access.AccessAccountRecord) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	allowJSON, err := marshalAllowlistJSON(rec.Account.IPAllowlist)
	if err != nil {
		return fmt.Errorf("access/repo: marshal ip_allowlist: %w", err)
	}
	updatedAt := rec.Account.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}

	tag, err := q.Exec(ctx, `
		UPDATE access_accounts SET
			protocol      = $2,
			home_subpath  = $3,
			read_only     = $4,
			password_hash = $5,
			ip_allowlist  = $6::jsonb,
			quota_mb      = $7,
			status        = $8,
			expires_at    = $9,
			updated_at    = $10
		WHERE id = $1
	`,
		rec.Account.ID,
		string(rec.Account.Protocol),
		rec.Account.HomeSubpath,
		rec.Account.ReadOnly,
		rec.PasswordHash,
		allowJSON,
		rec.Account.QuotaMB,
		string(rec.Account.Status),
		rec.Account.ExpiresAt,
		updatedAt,
	)
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return access.ErrConflict
		}
		return fmt.Errorf("access/repo: update account: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return access.ErrNotFound
	}
	return nil
}

// DeleteAccount deletes an access account (cascading to access_ssh_keys via FK).
func (s *PostgresStore) DeleteAccount(ctx context.Context, accountID string) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `DELETE FROM access_accounts WHERE id = $1`, accountID)
	if err != nil {
		return fmt.Errorf("access/repo: delete account: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return access.ErrNotFound
	}
	return nil
}

// CreateSSHKey inserts a validated SSH public key into access_ssh_keys.
func (s *PostgresStore) CreateSSHKey(ctx context.Context, key access.SSHKey) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	createdAt := key.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	_, err = q.Exec(ctx, `
		INSERT INTO access_ssh_keys (
			id, account_id, app_id, label, public_key, fingerprint_sha256, key_type, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`,
		key.ID,
		key.AccountID,
		key.AppID,
		key.Label,
		key.PublicKey,
		key.FingerprintSHA256,
		key.KeyType,
		createdAt,
	)
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return access.ErrConflict
		}
		if isPGCode(err, pgCodeForeignKeyViolation) {
			return access.ErrNotFound
		}
		return fmt.Errorf("access/repo: create ssh key: %w", err)
	}
	return nil
}

// GetSSHKey retrieves a single SSH public key by ID.
func (s *PostgresStore) GetSSHKey(ctx context.Context, keyID string) (access.SSHKey, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return access.SSHKey{}, err
	}
	var (
		key       access.SSHKey
		createdAt time.Time
	)
	err = q.QueryRow(ctx, `
		SELECT id, account_id, app_id, label, public_key, fingerprint_sha256, key_type, created_at
		FROM access_ssh_keys
		WHERE id = $1
	`, keyID).Scan(
		&key.ID,
		&key.AccountID,
		&key.AppID,
		&key.Label,
		&key.PublicKey,
		&key.FingerprintSHA256,
		&key.KeyType,
		&createdAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return access.SSHKey{}, access.ErrNotFound
		}
		return access.SSHKey{}, fmt.Errorf("access/repo: get ssh key: %w", err)
	}
	key.CreatedAt = createdAt.UTC()
	return key, nil
}

func scanSSHKeys(rows pgx.Rows) ([]access.SSHKey, error) {
	out := make([]access.SSHKey, 0)
	for rows.Next() {
		var (
			key       access.SSHKey
			createdAt time.Time
		)
		if err := rows.Scan(
			&key.ID,
			&key.AccountID,
			&key.AppID,
			&key.Label,
			&key.PublicKey,
			&key.FingerprintSHA256,
			&key.KeyType,
			&createdAt,
		); err != nil {
			return nil, fmt.Errorf("access/repo: scan ssh key: %w", err)
		}
		key.CreatedAt = createdAt.UTC()
		out = append(out, key)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("access/repo: iterate ssh keys: %w", err)
	}
	return out, nil
}

// ListSSHKeysByApp lists all SSH public keys associated with appID.
func (s *PostgresStore) ListSSHKeysByApp(ctx context.Context, appID string) ([]access.SSHKey, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `
		SELECT id, account_id, app_id, label, public_key, fingerprint_sha256, key_type, created_at
		FROM access_ssh_keys
		WHERE app_id = $1
		ORDER BY created_at ASC, id ASC
	`, appID)
	if err != nil {
		return nil, fmt.Errorf("access/repo: list ssh keys by app: %w", err)
	}
	defer rows.Close()
	return scanSSHKeys(rows)
}

// ListSSHKeysByAccount lists all SSH public keys bound to accountID.
func (s *PostgresStore) ListSSHKeysByAccount(ctx context.Context, accountID string) ([]access.SSHKey, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `
		SELECT id, account_id, app_id, label, public_key, fingerprint_sha256, key_type, created_at
		FROM access_ssh_keys
		WHERE account_id = $1
		ORDER BY created_at ASC, id ASC
	`, accountID)
	if err != nil {
		return nil, fmt.Errorf("access/repo: list ssh keys by account: %w", err)
	}
	defer rows.Close()
	return scanSSHKeys(rows)
}

// DeleteSSHKey deletes a single SSH public key row by ID.
func (s *PostgresStore) DeleteSSHKey(ctx context.Context, keyID string) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `DELETE FROM access_ssh_keys WHERE id = $1`, keyID)
	if err != nil {
		return fmt.Errorf("access/repo: delete ssh key: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return access.ErrNotFound
	}
	return nil
}
