package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const auditMetadataUserAgentKey = "_user_agent"

// Compile-time checks ensuring PostgresRepository satisfies both Repository and APITokenStoreExt.
var (
	_ identity.Repository       = (*PostgresRepository)(nil)
	_ identity.APITokenStoreExt = (*PostgresRepository)(nil)
	_ identity.PasswordStoreExt = (*PostgresRepository)(nil)
)

// PostgresRepository implements identity.Repository and identity.APITokenStoreExt
// strictly over identity_users, identity_sessions, identity_api_tokens, and identity_audit_logs.
type PostgresRepository struct {
	pool *pgxpool.Pool
}

type dbQuerier interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (r *PostgresRepository) querier(ctx context.Context) dbQuerier {
	if tx, ok := db.TxFromContext(ctx); ok {
		return tx
	}
	return r.pool
}

// NewPostgresRepository constructs a PostgreSQL-backed identity repository.
func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	if pool == nil {
		panic("identity/repo: nil pgxpool.Pool")
	}
	return &PostgresRepository{pool: pool}
}

func normalizeEmailKey(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func normalizeUsernameKey(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

func nullableString(s string) *string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func nullableStringPtr(s *string) *string {
	if s == nil {
		return nil
	}
	return nullableString(*s)
}

func mapPGError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // unique_violation
			return fmt.Errorf("%w: %s", identity.ErrAlreadyExists, pgErr.ConstraintName)
		case "23503": // foreign_key_violation
			return fmt.Errorf("%w: %s", identity.ErrNotFound, pgErr.ConstraintName)
		case "23514", "23502": // check_violation, not_null_violation
			return fmt.Errorf("%w: %s", identity.ErrInvalidInput, pgErr.Message)
		}
	}
	return err
}

// CreateUser persists a new user into identity_users.
func (r *PostgresRepository) CreateUser(ctx context.Context, user identity.User) error {
	email := normalizeEmailKey(user.Email)
	username := nullableString(normalizeUsernameKey(user.Username))
	persona := user.Persona
	if persona == "" {
		persona = identity.PersonaZoneUser
	}
	ownerResellerID := nullableStringPtr(user.OwnerResellerID)
	status := user.Status
	if status == "" {
		status = identity.UserStatusActive
	}
	createdAt := user.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	updatedAt := user.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}

	const q = `
		INSERT INTO identity_users (
			id, email, username, persona, owner_reseller_id,
			password_hash, display_name, status, created_at, updated_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		user.ID,
		email,
		username,
		string(persona),
		ownerResellerID,
		user.PasswordHash,
		user.DisplayName,
		status,
		createdAt,
		updatedAt,
	)
	return mapPGError(err)
}

func scanUser(row pgx.Row) (identity.User, error) {
	var (
		u        identity.User
		username *string
		persona  string
	)
	err := row.Scan(
		&u.ID,
		&u.Email,
		&username,
		&persona,
		&u.OwnerResellerID,
		&u.PasswordHash,
		&u.DisplayName,
		&u.Status,
		&u.CreatedAt,
		&u.UpdatedAt,
	)
	if err != nil {
		return identity.User{}, mapPGError(err)
	}
	if username != nil {
		u.Username = *username
	}
	u.Persona = identity.Persona(persona)
	u.CreatedAt = u.CreatedAt.UTC()
	u.UpdatedAt = u.UpdatedAt.UTC()
	return u, nil
}

// GetUserByEmail fetches a user by case-insensitive normalized email from identity_users.
func (r *PostgresRepository) GetUserByEmail(ctx context.Context, email string) (identity.User, error) {
	const q = `
		SELECT id, email, username, persona, owner_reseller_id, password_hash, display_name, status, created_at, updated_at
		FROM identity_users
		WHERE email = $1
	`
	return scanUser(r.querier(ctx).QueryRow(ctx, q, normalizeEmailKey(email)))
}

// GetUserByUsername fetches a user by case-insensitive username from identity_users.
func (r *PostgresRepository) GetUserByUsername(ctx context.Context, username string) (identity.User, error) {
	key := normalizeUsernameKey(username)
	if key == "" {
		return identity.User{}, identity.ErrNotFound
	}
	const q = `
		SELECT id, email, username, persona, owner_reseller_id, password_hash, display_name, status, created_at, updated_at
		FROM identity_users
		WHERE LOWER(username) = $1
		  AND username IS NOT NULL
		  AND length(trim(username)) > 0
	`
	return scanUser(r.querier(ctx).QueryRow(ctx, q, key))
}

// GetUserByID fetches a user by ID from identity_users.
func (r *PostgresRepository) GetUserByID(ctx context.Context, id string) (identity.User, error) {
	const q = `
		SELECT id, email, username, persona, owner_reseller_id, password_hash, display_name, status, created_at, updated_at
		FROM identity_users
		WHERE id = $1
	`
	return scanUser(r.querier(ctx).QueryRow(ctx, q, id))
}

// UpdateUserPasswordHash updates a user's Argon2id password hash in identity_users.
func (r *PostgresRepository) UpdateUserPasswordHash(ctx context.Context, userID, passwordHash string, updatedAt time.Time) error {
	ts := updatedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	const q = `
		UPDATE identity_users
		SET password_hash = $2,
		    updated_at = $3
		WHERE id = $1
	`
	tag, err := r.querier(ctx).Exec(ctx, q, userID, passwordHash, ts)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return identity.ErrNotFound
	}
	return nil
}

// CreateSession persists a server-side session into identity_sessions.
func (r *PostgresRepository) CreateSession(ctx context.Context, session identity.Session) error {
	createdAt := session.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	var revokedAt *time.Time
	if session.RevokedAt != nil {
		t := session.RevokedAt.UTC()
		revokedAt = &t
	}

	const q = `
		INSERT INTO identity_sessions (
			id, user_id, token_hash, csrf_token, ip_address, user_agent,
			impersonator_user_id, impersonated_reseller_id, impersonated_account_id,
			expires_at, revoked_at, created_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		session.ID,
		session.UserID,
		session.TokenHash,
		session.CSRFToken,
		session.IPAddress,
		session.UserAgent,
		nullableStringPtr(session.ImpersonatorUserID),
		nullableStringPtr(session.ImpersonatedResellerID),
		nullableStringPtr(session.ImpersonatedAccountID),
		session.ExpiresAt.UTC(),
		revokedAt,
		createdAt,
	)
	return mapPGError(err)
}

// GetSessionByHash looks up a session by its SHA-256 token hash in identity_sessions.
func (r *PostgresRepository) GetSessionByHash(ctx context.Context, tokenHash string) (identity.Session, error) {
	const q = `
		SELECT id, user_id, token_hash, csrf_token, ip_address, user_agent,
			impersonator_user_id, impersonated_reseller_id, impersonated_account_id,
			expires_at, revoked_at, created_at
		FROM identity_sessions
		WHERE token_hash = $1
	`
	var s identity.Session
	err := r.querier(ctx).QueryRow(ctx, q, tokenHash).Scan(
		&s.ID,
		&s.UserID,
		&s.TokenHash,
		&s.CSRFToken,
		&s.IPAddress,
		&s.UserAgent,
		&s.ImpersonatorUserID,
		&s.ImpersonatedResellerID,
		&s.ImpersonatedAccountID,
		&s.ExpiresAt,
		&s.RevokedAt,
		&s.CreatedAt,
	)
	if err != nil {
		return identity.Session{}, mapPGError(err)
	}
	s.ExpiresAt = s.ExpiresAt.UTC()
	s.CreatedAt = s.CreatedAt.UTC()
	if s.RevokedAt != nil {
		t := s.RevokedAt.UTC()
		s.RevokedAt = &t
	}
	return s, nil
}

// RevokeSession marks a session as revoked in identity_sessions (idempotent if already revoked).
func (r *PostgresRepository) RevokeSession(ctx context.Context, sessionID string, revokedAt time.Time) error {
	const q = `
		UPDATE identity_sessions
		SET revoked_at = COALESCE(revoked_at, $2)
		WHERE id = $1
	`
	tag, err := r.querier(ctx).Exec(ctx, q, sessionID, revokedAt.UTC())
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return identity.ErrNotFound
	}
	return nil
}

// RevokeUserSessions revokes all active sessions owned by or impersonated by userID.
func (r *PostgresRepository) RevokeUserSessions(ctx context.Context, userID string, revokedAt time.Time) error {
	const q = `
		UPDATE identity_sessions
		SET revoked_at = COALESCE(revoked_at, $2)
		WHERE (user_id = $1 OR impersonator_user_id = $1) AND revoked_at IS NULL
	`
	_, err := r.querier(ctx).Exec(ctx, q, userID, revokedAt.UTC())
	return mapPGError(err)
}

// CreateAPIToken persists a scoped API token into identity_api_tokens.
func (r *PostgresRepository) CreateAPIToken(ctx context.Context, token identity.APIToken) error {
	scopes := token.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	createdAt := token.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	var expiresAt *time.Time
	if token.ExpiresAt != nil {
		t := token.ExpiresAt.UTC()
		expiresAt = &t
	}
	var revokedAt *time.Time
	if token.RevokedAt != nil {
		t := token.RevokedAt.UTC()
		revokedAt = &t
	}

	const q = `
		INSERT INTO identity_api_tokens (id, user_id, name, token_hash, scopes, expires_at, revoked_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		token.ID,
		token.UserID,
		token.Name,
		token.TokenHash,
		scopes,
		expiresAt,
		revokedAt,
		createdAt,
	)
	return mapPGError(err)
}

func scanAPIToken(row pgx.Row) (identity.APIToken, error) {
	var t identity.APIToken
	var scopes []string
	err := row.Scan(
		&t.ID,
		&t.UserID,
		&t.Name,
		&t.TokenHash,
		&scopes,
		&t.ExpiresAt,
		&t.RevokedAt,
		&t.CreatedAt,
	)
	if err != nil {
		return identity.APIToken{}, mapPGError(err)
	}
	if len(scopes) > 0 {
		t.Scopes = scopes
	}
	t.CreatedAt = t.CreatedAt.UTC()
	if t.ExpiresAt != nil {
		ts := t.ExpiresAt.UTC()
		t.ExpiresAt = &ts
	}
	if t.RevokedAt != nil {
		ts := t.RevokedAt.UTC()
		t.RevokedAt = &ts
	}
	return t, nil
}

// GetAPITokenByHash fetches an API token by its SHA-256 hash from identity_api_tokens.
func (r *PostgresRepository) GetAPITokenByHash(ctx context.Context, tokenHash string) (identity.APIToken, error) {
	const q = `
		SELECT id, user_id, name, token_hash, scopes, expires_at, revoked_at, created_at
		FROM identity_api_tokens
		WHERE token_hash = $1
	`
	return scanAPIToken(r.querier(ctx).QueryRow(ctx, q, tokenHash))
}

// GetAPITokenByID fetches an API token by ID from identity_api_tokens (implements APITokenStoreExt).
func (r *PostgresRepository) GetAPITokenByID(ctx context.Context, tokenID string) (identity.APIToken, error) {
	const q = `
		SELECT id, user_id, name, token_hash, scopes, expires_at, revoked_at, created_at
		FROM identity_api_tokens
		WHERE id = $1
	`
	return scanAPIToken(r.querier(ctx).QueryRow(ctx, q, tokenID))
}

// ListAPITokensByUser returns all API tokens belonging to userID from identity_api_tokens (implements APITokenStoreExt).
func (r *PostgresRepository) ListAPITokensByUser(ctx context.Context, userID string) ([]identity.APIToken, error) {
	const q = `
		SELECT id, user_id, name, token_hash, scopes, expires_at, revoked_at, created_at
		FROM identity_api_tokens
		WHERE user_id = $1
		ORDER BY created_at DESC, id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, userID)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	out := make([]identity.APIToken, 0)
	for rows.Next() {
		tok, err := scanAPIToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, tok)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGError(err)
	}
	return out, nil
}

// RevokeAPIToken marks an API token as revoked in identity_api_tokens (idempotent if already revoked).
func (r *PostgresRepository) RevokeAPIToken(ctx context.Context, tokenID string, revokedAt time.Time) error {
	const q = `
		UPDATE identity_api_tokens
		SET revoked_at = COALESCE(revoked_at, $2)
		WHERE id = $1
	`
	tag, err := r.querier(ctx).Exec(ctx, q, tokenID, revokedAt.UTC())
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return identity.ErrNotFound
	}
	return nil
}

// InsertAuditLog inserts a security audit entry into identity_audit_logs.
func (r *PostgresRepository) InsertAuditLog(ctx context.Context, entry identity.AuditLog) error {
	createdAt := entry.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	var actorUserID *string
	if entry.ActorUserID != "" {
		v := entry.ActorUserID
		actorUserID = &v
	}

	meta := make(map[string]string, len(entry.Metadata)+1)
	for k, v := range entry.Metadata {
		meta[k] = v
	}
	if entry.UserAgent != "" {
		meta[auditMetadataUserAgentKey] = entry.UserAgent
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("identity/repo: marshal audit metadata: %w", err)
	}

	const q = `
		INSERT INTO identity_audit_logs (
			id, actor_user_id, actor_email, impersonator_user_id, reseller_id, account_id,
			action, resource_type, resource_id, metadata_json, ip_address, created_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`
	_, err = r.querier(ctx).Exec(ctx, q,
		entry.ID,
		actorUserID,
		entry.ActorEmail,
		nullableString(entry.ImpersonatorUserID),
		nullableString(entry.ResellerID),
		nullableString(entry.AccountID),
		entry.Action,
		entry.ResourceType,
		entry.ResourceID,
		metaJSON,
		entry.IPAddress,
		createdAt,
	)
	return mapPGError(err)
}

// ListAuditLogs queries identity_audit_logs newest-first with optional filtering and pagination.
func (r *PostgresRepository) ListAuditLogs(ctx context.Context, filter identity.AuditLogFilter) ([]identity.AuditLog, error) {
	var (
		where []string
		args  []any
		argN  = 1
	)
	if filter.ActorUserID != "" {
		where = append(where, fmt.Sprintf("actor_user_id = $%d", argN))
		args = append(args, filter.ActorUserID)
		argN++
	}
	if filter.ImpersonatorUserID != "" {
		where = append(where, fmt.Sprintf("impersonator_user_id = $%d", argN))
		args = append(args, filter.ImpersonatorUserID)
		argN++
	}
	if filter.ResellerID != "" {
		where = append(where, fmt.Sprintf("reseller_id = $%d", argN))
		args = append(args, filter.ResellerID)
		argN++
	}
	if filter.AccountID != "" {
		where = append(where, fmt.Sprintf("account_id = $%d", argN))
		args = append(args, filter.AccountID)
		argN++
	}
	if filter.Action != "" {
		where = append(where, fmt.Sprintf("action = $%d", argN))
		args = append(args, filter.Action)
		argN++
	}
	if filter.ResourceType != "" {
		where = append(where, fmt.Sprintf("resource_type = $%d", argN))
		args = append(args, filter.ResourceType)
		argN++
	}

	var sb strings.Builder
	sb.WriteString(`SELECT id, actor_user_id, actor_email, impersonator_user_id, reseller_id, account_id, action, resource_type, resource_id, metadata_json, ip_address, created_at FROM identity_audit_logs`)
	if len(where) > 0 {
		sb.WriteString(" WHERE ")
		sb.WriteString(strings.Join(where, " AND "))
	}
	sb.WriteString(" ORDER BY created_at DESC, id DESC")
	if filter.Limit > 0 {
		sb.WriteString(fmt.Sprintf(" LIMIT $%d", argN))
		args = append(args, filter.Limit)
		argN++
	}
	if filter.Offset > 0 {
		sb.WriteString(fmt.Sprintf(" OFFSET $%d", argN))
		args = append(args, filter.Offset)
	}

	rows, err := r.querier(ctx).Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	out := make([]identity.AuditLog, 0)
	for rows.Next() {
		var (
			entry              identity.AuditLog
			actorUserID        *string
			impersonatorUserID *string
			resellerID         *string
			accountID          *string
			metaBytes          []byte
		)
		if err := rows.Scan(
			&entry.ID,
			&actorUserID,
			&entry.ActorEmail,
			&impersonatorUserID,
			&resellerID,
			&accountID,
			&entry.Action,
			&entry.ResourceType,
			&entry.ResourceID,
			&metaBytes,
			&entry.IPAddress,
			&entry.CreatedAt,
		); err != nil {
			return nil, mapPGError(err)
		}
		if actorUserID != nil {
			entry.ActorUserID = *actorUserID
		}
		if impersonatorUserID != nil {
			entry.ImpersonatorUserID = *impersonatorUserID
		}
		if resellerID != nil {
			entry.ResellerID = *resellerID
		}
		if accountID != nil {
			entry.AccountID = *accountID
		}
		entry.CreatedAt = entry.CreatedAt.UTC()
		if len(metaBytes) > 0 {
			var meta map[string]string
			if err := json.Unmarshal(metaBytes, &meta); err == nil && len(meta) > 0 {
				if ua, ok := meta[auditMetadataUserAgentKey]; ok {
					entry.UserAgent = ua
					delete(meta, auditMetadataUserAgentKey)
				}
				if len(meta) > 0 {
					entry.Metadata = meta
				}
			}
		}
		out = append(out, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, mapPGError(err)
	}
	return out, nil
}
