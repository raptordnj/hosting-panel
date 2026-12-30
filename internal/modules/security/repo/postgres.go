package repo

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/security"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	_ security.Store    = (*PostgresStore)(nil)
	_ security.TxRunner = (*TxRunner)(nil)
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

// TxRunner adapts platform db.TxManager to security.TxRunner, propagating pgx.Tx
// through ctx and flushing deferred cache invalidations strictly post-commit.
type TxRunner struct {
	txManager db.TxManager
}

// NewTxRunner creates a security.TxRunner backed by a PostgreSQL db.TxManager.
func NewTxRunner(txManager db.TxManager) *TxRunner {
	return &TxRunner{txManager: txManager}
}

// RunInTx executes fn inside a PostgreSQL transaction and flushes deferred evictions
// strictly after Commit succeeds (discarding them on rollback or panic).
func (r *TxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx security.TxContext) error) error {
	if r == nil || r.txManager == nil {
		return errors.New("security/repo: tx manager is nil")
	}
	if fn == nil {
		return errors.New("security/repo: transaction callback is nil")
	}
	return r.txManager.RunInTx(ctx, func(ctx context.Context, uow *db.UnitOfWork) error {
		return fn(withTx(ctx, uow.Tx()), txContextAdapter{uow: uow})
	})
}

// PostgresStore implements security.Store over security_firewall_rules,
// security_site_rules, and identity_totp_factors.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore constructs a PostgreSQL-backed security.Store.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) querier(ctx context.Context) (querier, error) {
	if tx := txFromContext(ctx); tx != nil {
		return tx, nil
	}
	if s == nil || s.pool == nil {
		return nil, errors.New("security/repo: pool is nil")
	}
	return s.pool, nil
}

func isPGCode(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}

// --- Firewall Rules (security_firewall_rules) ---

// CreateFirewallRule inserts a new host firewall rule.
func (s *PostgresStore) CreateFirewallRule(ctx context.Context, rule security.FirewallRule) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	createdAt := rule.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	updatedAt := rule.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}

	_, err = q.Exec(ctx, `
		INSERT INTO security_firewall_rules (
			id, node_id, direction, action, protocol,
			port_range, source_cidr, comment, enabled,
			created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`,
		rule.ID,
		rule.NodeID,
		rule.Direction,
		rule.Action,
		rule.Protocol,
		rule.PortRange,
		rule.SourceCIDR,
		rule.Comment,
		rule.Enabled,
		createdAt,
		updatedAt,
	)
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return security.ErrConflict
		}
		return fmt.Errorf("security/repo: create firewall rule: %w", err)
	}
	return nil
}

// GetFirewallRule fetches a single firewall rule scoped to nodeID.
func (s *PostgresStore) GetFirewallRule(ctx context.Context, nodeID, ruleID string) (security.FirewallRule, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return security.FirewallRule{}, err
	}
	var (
		rule      security.FirewallRule
		createdAt time.Time
		updatedAt time.Time
	)
	err = q.QueryRow(ctx, `
		SELECT id, node_id, direction, action, protocol,
		       port_range, source_cidr, comment, enabled,
		       created_at, updated_at
		FROM security_firewall_rules
		WHERE node_id = $1 AND id = $2
	`, nodeID, ruleID).Scan(
		&rule.ID,
		&rule.NodeID,
		&rule.Direction,
		&rule.Action,
		&rule.Protocol,
		&rule.PortRange,
		&rule.SourceCIDR,
		&rule.Comment,
		&rule.Enabled,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return security.FirewallRule{}, security.ErrNotFound
		}
		return security.FirewallRule{}, fmt.Errorf("security/repo: get firewall rule: %w", err)
	}
	rule.CreatedAt = createdAt.UTC()
	rule.UpdatedAt = updatedAt.UTC()
	return rule, nil
}

// ListFirewallRules returns all firewall rules for nodeID in deterministic creation order.
func (s *PostgresStore) ListFirewallRules(ctx context.Context, nodeID string) ([]security.FirewallRule, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `
		SELECT id, node_id, direction, action, protocol,
		       port_range, source_cidr, comment, enabled,
		       created_at, updated_at
		FROM security_firewall_rules
		WHERE node_id = $1
		ORDER BY created_at ASC, id ASC
	`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("security/repo: list firewall rules: %w", err)
	}
	defer rows.Close()

	out := make([]security.FirewallRule, 0)
	for rows.Next() {
		var (
			rule      security.FirewallRule
			createdAt time.Time
			updatedAt time.Time
		)
		if err := rows.Scan(
			&rule.ID,
			&rule.NodeID,
			&rule.Direction,
			&rule.Action,
			&rule.Protocol,
			&rule.PortRange,
			&rule.SourceCIDR,
			&rule.Comment,
			&rule.Enabled,
			&createdAt,
			&updatedAt,
		); err != nil {
			return nil, fmt.Errorf("security/repo: scan firewall rule: %w", err)
		}
		rule.CreatedAt = createdAt.UTC()
		rule.UpdatedAt = updatedAt.UTC()
		out = append(out, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("security/repo: iterate firewall rules: %w", err)
	}
	return out, nil
}

// DeleteFirewallRule removes a firewall rule scoped to nodeID.
func (s *PostgresStore) DeleteFirewallRule(ctx context.Context, nodeID, ruleID string) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `
		DELETE FROM security_firewall_rules
		WHERE node_id = $1 AND id = $2
	`, nodeID, ruleID)
	if err != nil {
		return fmt.Errorf("security/repo: delete firewall rule: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return security.ErrNotFound
	}
	return nil
}

// --- Per-Site Security Rules (security_site_rules) ---

// CreateSiteRule inserts a new encrypted per-site security rule.
func (s *PostgresStore) CreateSiteRule(ctx context.Context, rec security.SiteRuleRecord) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	createdAt := rec.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	updatedAt := rec.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}
	ct := make([]byte, len(rec.ValueCiphertext))
	copy(ct, rec.ValueCiphertext)

	_, err = q.Exec(ctx, `
		INSERT INTO security_site_rules (
			id, app_id, kind, path_prefix, value_ciphertext,
			label, enabled, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`,
		rec.ID,
		rec.AppID,
		string(rec.Kind),
		rec.PathPrefix,
		ct,
		rec.Label,
		rec.Enabled,
		createdAt,
		updatedAt,
	)
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return security.ErrConflict
		}
		return fmt.Errorf("security/repo: create site rule: %w", err)
	}
	return nil
}

// GetSiteRule fetches a single encrypted site rule scoped to appID.
func (s *PostgresStore) GetSiteRule(ctx context.Context, appID, ruleID string) (security.SiteRuleRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return security.SiteRuleRecord{}, err
	}
	var (
		rec       security.SiteRuleRecord
		kind      string
		createdAt time.Time
		updatedAt time.Time
	)
	err = q.QueryRow(ctx, `
		SELECT id, app_id, kind, path_prefix, value_ciphertext,
		       label, enabled, created_at, updated_at
		FROM security_site_rules
		WHERE app_id = $1 AND id = $2
	`, appID, ruleID).Scan(
		&rec.ID,
		&rec.AppID,
		&kind,
		&rec.PathPrefix,
		&rec.ValueCiphertext,
		&rec.Label,
		&rec.Enabled,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return security.SiteRuleRecord{}, security.ErrNotFound
		}
		return security.SiteRuleRecord{}, fmt.Errorf("security/repo: get site rule: %w", err)
	}
	rec.Kind = security.SiteRuleKind(kind)
	rec.CreatedAt = createdAt.UTC()
	rec.UpdatedAt = updatedAt.UTC()
	return rec, nil
}

// ListSiteRules returns all encrypted site rules for appID in deterministic creation order.
func (s *PostgresStore) ListSiteRules(ctx context.Context, appID string) ([]security.SiteRuleRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `
		SELECT id, app_id, kind, path_prefix, value_ciphertext,
		       label, enabled, created_at, updated_at
		FROM security_site_rules
		WHERE app_id = $1
		ORDER BY created_at ASC, id ASC
	`, appID)
	if err != nil {
		return nil, fmt.Errorf("security/repo: list site rules: %w", err)
	}
	defer rows.Close()

	out := make([]security.SiteRuleRecord, 0)
	for rows.Next() {
		var (
			rec       security.SiteRuleRecord
			kind      string
			createdAt time.Time
			updatedAt time.Time
		)
		if err := rows.Scan(
			&rec.ID,
			&rec.AppID,
			&kind,
			&rec.PathPrefix,
			&rec.ValueCiphertext,
			&rec.Label,
			&rec.Enabled,
			&createdAt,
			&updatedAt,
		); err != nil {
			return nil, fmt.Errorf("security/repo: scan site rule: %w", err)
		}
		rec.Kind = security.SiteRuleKind(kind)
		rec.CreatedAt = createdAt.UTC()
		rec.UpdatedAt = updatedAt.UTC()
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("security/repo: iterate site rules: %w", err)
	}
	return out, nil
}

// DeleteSiteRule removes a site rule scoped to appID.
func (s *PostgresStore) DeleteSiteRule(ctx context.Context, appID, ruleID string) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `
		DELETE FROM security_site_rules
		WHERE app_id = $1 AND id = $2
	`, appID, ruleID)
	if err != nil {
		return fmt.Errorf("security/repo: delete site rule: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return security.ErrNotFound
	}
	return nil
}

// --- TOTP 2FA Factors (identity_totp_factors) ---

// UpsertTOTPFactor creates or replaces a pending TOTP factor row for userID.
func (s *PostgresStore) UpsertTOTPFactor(ctx context.Context, rec security.TOTPFactorRecord) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	createdAt := rec.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	updatedAt := rec.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}
	secretCT := make([]byte, len(rec.SecretCiphertext))
	copy(secretCT, rec.SecretCiphertext)
	recoveryCT := make([]byte, len(rec.RecoveryCodesCiphertext))
	copy(recoveryCT, rec.RecoveryCodesCiphertext)

	var verifiedAt any
	if rec.VerifiedAt != nil {
		t := rec.VerifiedAt.UTC()
		verifiedAt = t
	}

	_, err = q.Exec(ctx, `
		INSERT INTO identity_totp_factors (
			user_id, secret_ciphertext, recovery_codes_ciphertext,
			enabled, verified_at, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (user_id) DO UPDATE SET
			secret_ciphertext         = EXCLUDED.secret_ciphertext,
			recovery_codes_ciphertext = EXCLUDED.recovery_codes_ciphertext,
			enabled                   = EXCLUDED.enabled,
			verified_at               = EXCLUDED.verified_at,
			updated_at                = EXCLUDED.updated_at
	`,
		rec.UserID,
		secretCT,
		recoveryCT,
		rec.Enabled,
		verifiedAt,
		createdAt,
		updatedAt,
	)
	if err != nil {
		if isPGCode(err, pgCodeForeignKeyViolation) {
			return security.ErrNotFound
		}
		return fmt.Errorf("security/repo: upsert totp factor: %w", err)
	}
	return nil
}

// GetTOTPFactor fetches a user's encrypted TOTP factor, locking the row FOR UPDATE when
// called inside an active transaction to prevent single-use recovery code double-spend races.
func (s *PostgresStore) GetTOTPFactor(ctx context.Context, userID string) (security.TOTPFactorRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return security.TOTPFactorRecord{}, err
	}
	query := `
		SELECT user_id, secret_ciphertext, recovery_codes_ciphertext,
		       enabled, verified_at, created_at, updated_at
		FROM identity_totp_factors
		WHERE user_id = $1
	`
	if txFromContext(ctx) != nil {
		query += ` FOR UPDATE`
	}

	var (
		rec        security.TOTPFactorRecord
		verifiedAt *time.Time
		createdAt  time.Time
		updatedAt  time.Time
	)
	err = q.QueryRow(ctx, query, userID).Scan(
		&rec.UserID,
		&rec.SecretCiphertext,
		&rec.RecoveryCodesCiphertext,
		&rec.Enabled,
		&verifiedAt,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return security.TOTPFactorRecord{}, security.ErrNotFound
		}
		return security.TOTPFactorRecord{}, fmt.Errorf("security/repo: get totp factor: %w", err)
	}
	if verifiedAt != nil {
		t := verifiedAt.UTC()
		rec.VerifiedAt = &t
	}
	rec.CreatedAt = createdAt.UTC()
	rec.UpdatedAt = updatedAt.UTC()
	return rec, nil
}

// UpdateTOTPFactor updates an existing TOTP factor row.
func (s *PostgresStore) UpdateTOTPFactor(ctx context.Context, rec security.TOTPFactorRecord) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	updatedAt := rec.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	secretCT := make([]byte, len(rec.SecretCiphertext))
	copy(secretCT, rec.SecretCiphertext)
	recoveryCT := make([]byte, len(rec.RecoveryCodesCiphertext))
	copy(recoveryCT, rec.RecoveryCodesCiphertext)

	var verifiedAt any
	if rec.VerifiedAt != nil {
		t := rec.VerifiedAt.UTC()
		verifiedAt = t
	}

	tag, err := q.Exec(ctx, `
		UPDATE identity_totp_factors SET
			secret_ciphertext         = $2,
			recovery_codes_ciphertext = $3,
			enabled                   = $4,
			verified_at               = $5,
			updated_at                = $6
		WHERE user_id = $1
	`,
		rec.UserID,
		secretCT,
		recoveryCT,
		rec.Enabled,
		verifiedAt,
		updatedAt,
	)
	if err != nil {
		return fmt.Errorf("security/repo: update totp factor: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return security.ErrNotFound
	}
	return nil
}

// DeleteTOTPFactor permanently deletes a user's TOTP factor row on 2FA disable.
func (s *PostgresStore) DeleteTOTPFactor(ctx context.Context, userID string) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `
		DELETE FROM identity_totp_factors
		WHERE user_id = $1
	`, userID)
	if err != nil {
		return fmt.Errorf("security/repo: delete totp factor: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return security.ErrNotFound
	}
	return nil
}
