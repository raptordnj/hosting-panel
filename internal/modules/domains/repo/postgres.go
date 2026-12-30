package repo

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/domains"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	_ domains.Store    = (*PostgresStore)(nil)
	_ domains.TxRunner = (*TxRunner)(nil)
)

const (
	pgCodeUniqueViolation     = "23505"
	pgCodeForeignKeyViolation = "23503"

	encryptedKeyPathPrefix = "enc:v1:"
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

// TxRunner adapts platform db.TxManager to domains.TxRunner, propagating the active
// pgx.Tx through ctx and flushing DeferEvict strictly after Commit succeeds.
type TxRunner struct {
	txManager db.TxManager
}

// NewTxRunner creates a domains.TxRunner backed by a PostgreSQL db.TxManager.
func NewTxRunner(txManager db.TxManager) *TxRunner {
	return &TxRunner{txManager: txManager}
}

// RunInTx executes fn inside a PostgreSQL transaction and flushes deferred cache
// evictions strictly post-commit (discarding them on error, commit failure, or panic).
func (r *TxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx domains.TxContext) error) error {
	if r == nil || r.txManager == nil {
		return errors.New("domains/repo: tx manager is nil")
	}
	if fn == nil {
		return errors.New("domains/repo: transaction callback is nil")
	}
	return r.txManager.RunInTx(ctx, func(ctx context.Context, uow *db.UnitOfWork) error {
		return fn(withTx(ctx, uow.Tx()), txContextAdapter{uow: uow})
	})
}

// PostgresStore implements domains.Store strictly over domains_certificates,
// domains_redirects, and apps_nginx_settings.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore constructs a PostgreSQL-backed domains.Store.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) querier(ctx context.Context) (querier, error) {
	if tx := txFromContext(ctx); tx != nil {
		return tx, nil
	}
	if s == nil || s.pool == nil {
		return nil, errors.New("domains/repo: pool is nil")
	}
	return s.pool, nil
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

func encodeStoredKeyPath(rec domains.CertificateRecord) string {
	if len(rec.EncryptedPrivateKey) > 0 {
		return encryptedKeyPathPrefix + base64.StdEncoding.EncodeToString(rec.EncryptedPrivateKey)
	}
	return rec.KeyPath
}

func decodeStoredKeyPath(raw string) (keyPath string, encKey []byte, hasKey bool, err error) {
	if encoded, ok := strings.CutPrefix(raw, encryptedKeyPathPrefix); ok {
		b, derr := base64.StdEncoding.DecodeString(encoded)
		if derr != nil {
			return "", nil, false, fmt.Errorf("domains/repo: decode encrypted private key: %w", derr)
		}
		return "", b, len(b) > 0, nil
	}
	return raw, nil, strings.TrimSpace(raw) != "", nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanCertificateRecord(row rowScanner) (domains.CertificateRecord, error) {
	var (
		rec        domains.CertificateRecord
		status     string
		rawKeyPath string
		expiresAt  *time.Time
		createdAt  time.Time
		updatedAt  time.Time
	)
	err := row.Scan(
		&rec.Cert.ID,
		&rec.Cert.AppID,
		&rec.Cert.Domain,
		&rec.Cert.Issuer,
		&status,
		&rec.Cert.CertPath,
		&rawKeyPath,
		&expiresAt,
		&rec.Cert.AutoRenew,
		&rec.Cert.IsCustom,
		&rec.Cert.ForceHTTPS,
		&rec.Cert.HSTSEnabled,
		&rec.Cert.LastError,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		return domains.CertificateRecord{}, err
	}

	keyPath, encKey, hasKey, derr := decodeStoredKeyPath(rawKeyPath)
	if derr != nil {
		return domains.CertificateRecord{}, derr
	}
	rec.KeyPath = keyPath
	rec.EncryptedPrivateKey = encKey
	rec.Cert.HasPrivateKey = hasKey
	rec.Cert.Status = domains.CertificateStatus(status)
	if expiresAt != nil {
		t := expiresAt.UTC()
		rec.Cert.ExpiresAt = &t
	}
	rec.Cert.CreatedAt = createdAt.UTC()
	rec.Cert.UpdatedAt = updatedAt.UTC()
	return rec, nil
}

// UpsertCertificate inserts or updates a certificate record for (app_id, domain),
// storing custom private keys strictly as AES-256-GCM ciphertext.
func (s *PostgresStore) UpsertCertificate(ctx context.Context, rec domains.CertificateRecord) (domains.CertificateRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return domains.CertificateRecord{}, err
	}

	now := time.Now().UTC()
	createdAt := rec.Cert.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = now
	}
	updatedAt := rec.Cert.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = now
	}

	storedKeyPath := encodeStoredKeyPath(rec)
	domain := domains.NormalizeDomain(rec.Cert.Domain)

	saved, err := scanCertificateRecord(q.QueryRow(ctx, `
		INSERT INTO domains_certificates (
			id, app_id, domain, issuer, status, cert_path, key_path, expires_at,
			auto_renew, is_custom, force_https, hsts_enabled, last_error, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8,
			$9, $10, $11, $12, $13, $14, $15
		)
		ON CONFLICT (app_id, domain) DO UPDATE SET
			issuer       = EXCLUDED.issuer,
			status       = EXCLUDED.status,
			cert_path    = EXCLUDED.cert_path,
			key_path     = EXCLUDED.key_path,
			expires_at   = EXCLUDED.expires_at,
			auto_renew   = EXCLUDED.auto_renew,
			is_custom    = EXCLUDED.is_custom,
			force_https  = EXCLUDED.force_https,
			hsts_enabled = EXCLUDED.hsts_enabled,
			last_error   = EXCLUDED.last_error,
			updated_at   = EXCLUDED.updated_at
		RETURNING
			id, app_id, domain, issuer, status, cert_path, key_path, expires_at,
			auto_renew, is_custom, force_https, hsts_enabled, last_error, created_at, updated_at
	`,
		rec.Cert.ID,
		rec.Cert.AppID,
		domain,
		rec.Cert.Issuer,
		string(rec.Cert.Status),
		rec.Cert.CertPath,
		storedKeyPath,
		optionalTimeArg(rec.Cert.ExpiresAt),
		rec.Cert.AutoRenew,
		rec.Cert.IsCustom,
		rec.Cert.ForceHTTPS,
		rec.Cert.HSTSEnabled,
		rec.Cert.LastError,
		createdAt,
		updatedAt,
	))
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return domains.CertificateRecord{}, domains.ErrConflict
		}
		return domains.CertificateRecord{}, fmt.Errorf("domains/repo: upsert certificate: %w", err)
	}
	return saved, nil
}

// GetCertificate fetches a single certificate scoped strictly to (app_id, id).
func (s *PostgresStore) GetCertificate(ctx context.Context, appID, certID string) (domains.CertificateRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return domains.CertificateRecord{}, err
	}

	rec, err := scanCertificateRecord(q.QueryRow(ctx, `
		SELECT
			id, app_id, domain, issuer, status, cert_path, key_path, expires_at,
			auto_renew, is_custom, force_https, hsts_enabled, last_error, created_at, updated_at
		FROM domains_certificates
		WHERE app_id = $1 AND id = $2
	`, appID, certID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domains.CertificateRecord{}, domains.ErrNotFound
		}
		return domains.CertificateRecord{}, fmt.Errorf("domains/repo: get certificate: %w", err)
	}
	return rec, nil
}

// ListCertificates lists all certificates for appID ordered deterministically by domain.
func (s *PostgresStore) ListCertificates(ctx context.Context, appID string) ([]domains.CertificateRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := q.Query(ctx, `
		SELECT
			id, app_id, domain, issuer, status, cert_path, key_path, expires_at,
			auto_renew, is_custom, force_https, hsts_enabled, last_error, created_at, updated_at
		FROM domains_certificates
		WHERE app_id = $1
		ORDER BY domain ASC, id ASC
	`, appID)
	if err != nil {
		return nil, fmt.Errorf("domains/repo: list certificates: %w", err)
	}
	defer rows.Close()

	out := make([]domains.CertificateRecord, 0)
	for rows.Next() {
		rec, err := scanCertificateRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("domains/repo: scan certificate: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("domains/repo: iterate certificates: %w", err)
	}
	return out, nil
}

// DeleteCertificate removes a certificate owned by appID.
func (s *PostgresStore) DeleteCertificate(ctx context.Context, appID, certID string) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `DELETE FROM domains_certificates WHERE app_id = $1 AND id = $2`, appID, certID)
	if err != nil {
		return fmt.Errorf("domains/repo: delete certificate: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domains.ErrNotFound
	}
	return nil
}

// CreateRedirect inserts a new redirect rule into domains_redirects.
func (s *PostgresStore) CreateRedirect(ctx context.Context, red domains.Redirect) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	createdAt := red.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = now
	}
	updatedAt := red.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}

	_, err = q.Exec(ctx, `
		INSERT INTO domains_redirects (
			id, app_id, source_host, source_path, target_url, status_code,
			preserve_query, enabled, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`,
		red.ID,
		red.AppID,
		red.SourceHost,
		red.SourcePath,
		red.TargetURL,
		red.StatusCode,
		red.PreserveQuery,
		red.Enabled,
		createdAt,
		updatedAt,
	)
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return domains.ErrConflict
		}
		return fmt.Errorf("domains/repo: create redirect: %w", err)
	}
	return nil
}

// GetRedirect fetches a single redirect scoped strictly to (app_id, id).
func (s *PostgresStore) GetRedirect(ctx context.Context, appID, redirectID string) (domains.Redirect, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return domains.Redirect{}, err
	}

	var (
		red       domains.Redirect
		createdAt time.Time
		updatedAt time.Time
	)
	err = q.QueryRow(ctx, `
		SELECT
			id, app_id, source_host, source_path, target_url, status_code,
			preserve_query, enabled, created_at, updated_at
		FROM domains_redirects
		WHERE app_id = $1 AND id = $2
	`, appID, redirectID).Scan(
		&red.ID,
		&red.AppID,
		&red.SourceHost,
		&red.SourcePath,
		&red.TargetURL,
		&red.StatusCode,
		&red.PreserveQuery,
		&red.Enabled,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domains.Redirect{}, domains.ErrNotFound
		}
		return domains.Redirect{}, fmt.Errorf("domains/repo: get redirect: %w", err)
	}
	red.CreatedAt = createdAt.UTC()
	red.UpdatedAt = updatedAt.UTC()
	return red, nil
}

// ListRedirects lists all redirects for appID ordered deterministically.
func (s *PostgresStore) ListRedirects(ctx context.Context, appID string) ([]domains.Redirect, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := q.Query(ctx, `
		SELECT
			id, app_id, source_host, source_path, target_url, status_code,
			preserve_query, enabled, created_at, updated_at
		FROM domains_redirects
		WHERE app_id = $1
		ORDER BY source_host ASC, source_path ASC, id ASC
	`, appID)
	if err != nil {
		return nil, fmt.Errorf("domains/repo: list redirects: %w", err)
	}
	defer rows.Close()

	out := make([]domains.Redirect, 0)
	for rows.Next() {
		var (
			red       domains.Redirect
			createdAt time.Time
			updatedAt time.Time
		)
		if err := rows.Scan(
			&red.ID,
			&red.AppID,
			&red.SourceHost,
			&red.SourcePath,
			&red.TargetURL,
			&red.StatusCode,
			&red.PreserveQuery,
			&red.Enabled,
			&createdAt,
			&updatedAt,
		); err != nil {
			return nil, fmt.Errorf("domains/repo: scan redirect: %w", err)
		}
		red.CreatedAt = createdAt.UTC()
		red.UpdatedAt = updatedAt.UTC()
		out = append(out, red)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("domains/repo: iterate redirects: %w", err)
	}
	return out, nil
}

// DeleteRedirect deletes a redirect rule owned by appID.
func (s *PostgresStore) DeleteRedirect(ctx context.Context, appID, redirectID string) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `DELETE FROM domains_redirects WHERE app_id = $1 AND id = $2`, appID, redirectID)
	if err != nil {
		return fmt.Errorf("domains/repo: delete redirect: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domains.ErrNotFound
	}
	return nil
}

// GetNginxSettings reads per-app Nginx tuning from apps_nginx_settings.
func (s *PostgresStore) GetNginxSettings(ctx context.Context, appID string) (domains.NginxSettings, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return domains.NginxSettings{}, err
	}

	var (
		cfg       domains.NginxSettings
		updatedAt time.Time
	)
	err = q.QueryRow(ctx, `
		SELECT
			app_id, http2_enabled, http3_enabled, gzip_enabled, brotli_enabled,
			websocket_enabled, grpc_enabled, fastcgi_cache_enabled, cache_ttl_seconds,
			rate_limit_rps, client_max_body_mb, custom_directives, updated_at
		FROM apps_nginx_settings
		WHERE app_id = $1
	`, appID).Scan(
		&cfg.AppID,
		&cfg.HTTP2Enabled,
		&cfg.HTTP3Enabled,
		&cfg.GzipEnabled,
		&cfg.BrotliEnabled,
		&cfg.WebSocketEnabled,
		&cfg.GRPCEnabled,
		&cfg.FastCGICacheEnabled,
		&cfg.CacheTTLSeconds,
		&cfg.RateLimitRPS,
		&cfg.ClientMaxBodyMB,
		&cfg.CustomDirectives,
		&updatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domains.NginxSettings{}, domains.ErrNotFound
		}
		return domains.NginxSettings{}, fmt.Errorf("domains/repo: get nginx settings: %w", err)
	}
	cfg.UpdatedAt = updatedAt.UTC()
	return cfg, nil
}

// UpsertNginxSettings inserts or updates per-app Nginx tuning in apps_nginx_settings.
func (s *PostgresStore) UpsertNginxSettings(ctx context.Context, settings domains.NginxSettings) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	updatedAt := settings.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}

	_, err = q.Exec(ctx, `
		INSERT INTO apps_nginx_settings (
			app_id, http2_enabled, http3_enabled, gzip_enabled, brotli_enabled,
			websocket_enabled, grpc_enabled, fastcgi_cache_enabled, cache_ttl_seconds,
			rate_limit_rps, client_max_body_mb, custom_directives, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (app_id) DO UPDATE SET
			http2_enabled         = EXCLUDED.http2_enabled,
			http3_enabled         = EXCLUDED.http3_enabled,
			gzip_enabled          = EXCLUDED.gzip_enabled,
			brotli_enabled        = EXCLUDED.brotli_enabled,
			websocket_enabled     = EXCLUDED.websocket_enabled,
			grpc_enabled          = EXCLUDED.grpc_enabled,
			fastcgi_cache_enabled = EXCLUDED.fastcgi_cache_enabled,
			cache_ttl_seconds     = EXCLUDED.cache_ttl_seconds,
			rate_limit_rps        = EXCLUDED.rate_limit_rps,
			client_max_body_mb    = EXCLUDED.client_max_body_mb,
			custom_directives     = EXCLUDED.custom_directives,
			updated_at            = EXCLUDED.updated_at
	`,
		settings.AppID,
		settings.HTTP2Enabled,
		settings.HTTP3Enabled,
		settings.GzipEnabled,
		settings.BrotliEnabled,
		settings.WebSocketEnabled,
		settings.GRPCEnabled,
		settings.FastCGICacheEnabled,
		settings.CacheTTLSeconds,
		settings.RateLimitRPS,
		settings.ClientMaxBodyMB,
		settings.CustomDirectives,
		updatedAt,
	)
	if err != nil {
		if isPGCode(err, pgCodeForeignKeyViolation) {
			return domains.ErrNotFound
		}
		return fmt.Errorf("domains/repo: upsert nginx settings: %w", err)
	}
	return nil
}
