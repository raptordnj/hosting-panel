package repo

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
	"github.com/jackc/pgx/v5"
)

// --- End-User Resource Persistence DTOs ---

// HostingDatabase represents a user-scoped database (<username>_*) in hosting_databases.
type HostingDatabase struct {
	ID              string    `json:"id"`
	AccountID       string    `json:"account_id"`
	AccountUsername string    `json:"account_username"`
	Engine          string    `json:"engine"`
	DBName          string    `json:"db_name"`
	SizeBytes       int64     `json:"size_bytes"`
	CreatedAt       time.Time `json:"created_at"`
}

// HostingDBUser represents a user-scoped database role (<username>_*) in hosting_db_users.
type HostingDBUser struct {
	ID                 string    `json:"id"`
	AccountID          string    `json:"account_id"`
	AccountUsername    string    `json:"account_username"`
	Engine             string    `json:"engine"`
	DBUsername         string    `json:"db_username"`
	PasswordCiphertext []byte    `json:"password_ciphertext"`
	MaxConnections     int       `json:"max_connections"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// HostingDBPrivilege represents a database-to-user grant in hosting_db_privileges.
type HostingDBPrivilege struct {
	DatabaseID string    `json:"database_id"`
	DBUserID   string    `json:"db_user_id"`
	Privileges []string  `json:"privileges"`
	GrantedAt  time.Time `json:"granted_at"`
}

// HostingFTPAccount represents a chrooted virtual FTP sub-account in hosting_ftp_accounts.
type HostingFTPAccount struct {
	ID           string    `json:"id"`
	AccountID    string    `json:"account_id"`
	Login        string    `json:"login"`
	HomeRelpath  string    `json:"home_relpath"`
	PasswordHash string    `json:"password_hash"`
	QuotaMB      int       `json:"quota_mb"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// HostingCronJob represents a user-scoped scheduled command in hosting_cron_jobs.
type HostingCronJob struct {
	ID             string     `json:"id"`
	AccountID      string     `json:"account_id"`
	Name           string     `json:"name"`
	Schedule       string     `json:"schedule"`
	CommandArgv    []string   `json:"command_argv"`
	Enabled        bool       `json:"enabled"`
	LastRunAt      *time.Time `json:"last_run_at,omitempty"`
	LastExitCode   *int       `json:"last_exit_code,omitempty"`
	LastOutputTail string     `json:"last_output_tail"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// HostingAccountBackup represents a user-scoped backup archive in hosting_account_backups.
type HostingAccountBackup struct {
	ID           string     `json:"id"`
	AccountID    string     `json:"account_id"`
	TargetID     *string    `json:"target_id,omitempty"`
	Kind         string     `json:"kind"`
	Status       string     `json:"status"`
	StoragePath  string     `json:"storage_path"`
	SizeBytes    int64      `json:"size_bytes"`
	SHA256       string     `json:"sha256"`
	ErrorMessage string     `json:"error_message"`
	CreatedAt    time.Time  `json:"created_at"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
}

// --- hosting_databases ---

func scanDatabase(row pgx.Row) (HostingDatabase, error) {
	var d HostingDatabase
	if err := row.Scan(
		&d.ID,
		&d.AccountID,
		&d.AccountUsername,
		&d.Engine,
		&d.DBName,
		&d.SizeBytes,
		&d.CreatedAt,
	); err != nil {
		return HostingDatabase{}, mapHostingPGError(err)
	}
	d.CreatedAt = d.CreatedAt.UTC()
	return d, nil
}

func (r *PostgresRepository) CreateDatabase(ctx context.Context, d HostingDatabase) error {
	createdAt, _ := normalizeTimestamps(d.CreatedAt, d.CreatedAt)
	const q = `
		INSERT INTO hosting_databases (id, account_id, account_username, engine, db_name, size_bytes, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		d.ID,
		d.AccountID,
		d.AccountUsername,
		d.Engine,
		d.DBName,
		d.SizeBytes,
		createdAt,
	)
	return mapHostingPGError(err)
}

func (r *PostgresRepository) GetDatabase(ctx context.Context, accountID, id string) (HostingDatabase, error) {
	const q = `
		SELECT id, account_id, account_username, engine, db_name, size_bytes, created_at
		FROM hosting_databases
		WHERE id = $1 AND account_id = $2
	`
	return scanDatabase(r.querier(ctx).QueryRow(ctx, q, id, accountID))
}

func (r *PostgresRepository) ListDatabasesByAccount(ctx context.Context, accountID string) ([]HostingDatabase, error) {
	const q = `
		SELECT id, account_id, account_username, engine, db_name, size_bytes, created_at
		FROM hosting_databases
		WHERE account_id = $1
		ORDER BY db_name ASC, id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, accountID)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]HostingDatabase, 0)
	for rows.Next() {
		item, err := scanDatabase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) UpdateDatabaseSize(ctx context.Context, accountID, id string, sizeBytes int64) error {
	const q = `
		UPDATE hosting_databases
		SET size_bytes = $3
		WHERE id = $1 AND account_id = $2
	`
	tag, err := r.querier(ctx).Exec(ctx, q, id, accountID, sizeBytes)
	if err != nil {
		return mapHostingPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) DeleteDatabase(ctx context.Context, accountID, id string) error {
	const q = `DELETE FROM hosting_databases WHERE id = $1 AND account_id = $2`
	tag, err := r.querier(ctx).Exec(ctx, q, id, accountID)
	if err != nil {
		return mapHostingDeletePGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

// --- hosting_db_users ---

func scanDBUser(row pgx.Row) (HostingDBUser, error) {
	var u HostingDBUser
	if err := row.Scan(
		&u.ID,
		&u.AccountID,
		&u.AccountUsername,
		&u.Engine,
		&u.DBUsername,
		&u.PasswordCiphertext,
		&u.MaxConnections,
		&u.CreatedAt,
		&u.UpdatedAt,
	); err != nil {
		return HostingDBUser{}, mapHostingPGError(err)
	}
	u.CreatedAt = u.CreatedAt.UTC()
	u.UpdatedAt = u.UpdatedAt.UTC()
	return u, nil
}

func (r *PostgresRepository) CreateDBUser(ctx context.Context, u HostingDBUser) error {
	createdAt, updatedAt := normalizeTimestamps(u.CreatedAt, u.UpdatedAt)
	maxConns := u.MaxConnections
	if maxConns == 0 {
		maxConns = 25
	}
	const q = `
		INSERT INTO hosting_db_users (
			id, account_id, account_username, engine, db_username,
			password_ciphertext, max_connections, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		u.ID,
		u.AccountID,
		u.AccountUsername,
		u.Engine,
		u.DBUsername,
		u.PasswordCiphertext,
		maxConns,
		createdAt,
		updatedAt,
	)
	return mapHostingPGError(err)
}

func (r *PostgresRepository) GetDBUser(ctx context.Context, accountID, id string) (HostingDBUser, error) {
	const q = `
		SELECT id, account_id, account_username, engine, db_username,
		       password_ciphertext, max_connections, created_at, updated_at
		FROM hosting_db_users
		WHERE id = $1 AND account_id = $2
	`
	return scanDBUser(r.querier(ctx).QueryRow(ctx, q, id, accountID))
}

func (r *PostgresRepository) ListDBUsersByAccount(ctx context.Context, accountID string) ([]HostingDBUser, error) {
	const q = `
		SELECT id, account_id, account_username, engine, db_username,
		       password_ciphertext, max_connections, created_at, updated_at
		FROM hosting_db_users
		WHERE account_id = $1
		ORDER BY db_username ASC, id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, accountID)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]HostingDBUser, 0)
	for rows.Next() {
		item, err := scanDBUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) UpdateDBUser(ctx context.Context, u HostingDBUser) error {
	_, updatedAt := normalizeTimestamps(u.CreatedAt, u.UpdatedAt)
	const q = `
		UPDATE hosting_db_users
		SET password_ciphertext = $3,
		    max_connections = $4,
		    updated_at = $5
		WHERE id = $1 AND account_id = $2
	`
	tag, err := r.querier(ctx).Exec(ctx, q, u.ID, u.AccountID, u.PasswordCiphertext, u.MaxConnections, updatedAt)
	if err != nil {
		return mapHostingPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) DeleteDBUser(ctx context.Context, accountID, id string) error {
	const q = `DELETE FROM hosting_db_users WHERE id = $1 AND account_id = $2`
	tag, err := r.querier(ctx).Exec(ctx, q, id, accountID)
	if err != nil {
		return mapHostingDeletePGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

// --- hosting_db_privileges ---

// GrantDBPrivilege upserts privileges between a database and DB user after verifying
// BOTH belong to accountID (preventing cross-account privilege grants).
func (r *PostgresRepository) GrantDBPrivilege(ctx context.Context, accountID string, p HostingDBPrivilege) error {
	var validPair bool
	const checkQ = `
		SELECT EXISTS (
			SELECT 1
			FROM hosting_databases d
			JOIN hosting_db_users u ON u.account_id = d.account_id AND u.engine = d.engine
			WHERE d.id = $1 AND u.id = $2 AND d.account_id = $3
		)
	`
	if err := r.querier(ctx).QueryRow(ctx, checkQ, p.DatabaseID, p.DBUserID, accountID).Scan(&validPair); err != nil {
		return mapHostingPGError(err)
	}
	if !validPair {
		return hosting.ErrNotFound
	}

	privs := p.Privileges
	if len(privs) == 0 {
		privs = []string{"ALL"}
	}
	grantedAt, _ := normalizeTimestamps(p.GrantedAt, p.GrantedAt)
	const q = `
		INSERT INTO hosting_db_privileges (database_id, db_user_id, privileges, granted_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (database_id, db_user_id) DO UPDATE
		SET privileges = EXCLUDED.privileges,
		    granted_at = EXCLUDED.granted_at
	`
	_, err := r.querier(ctx).Exec(ctx, q, p.DatabaseID, p.DBUserID, privs, grantedAt)
	return mapHostingPGError(err)
}

func (r *PostgresRepository) ListDBPrivilegesByDatabase(ctx context.Context, accountID, databaseID string) ([]HostingDBPrivilege, error) {
	if _, err := r.GetDatabase(ctx, accountID, databaseID); err != nil {
		return nil, err
	}
	const q = `
		SELECT p.database_id, p.db_user_id, p.privileges, p.granted_at
		FROM hosting_db_privileges p
		JOIN hosting_databases d ON d.id = p.database_id
		WHERE p.database_id = $1 AND d.account_id = $2
		ORDER BY p.db_user_id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, databaseID, accountID)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]HostingDBPrivilege, 0)
	for rows.Next() {
		var item HostingDBPrivilege
		if err := rows.Scan(&item.DatabaseID, &item.DBUserID, &item.Privileges, &item.GrantedAt); err != nil {
			return nil, mapHostingPGError(err)
		}
		item.GrantedAt = item.GrantedAt.UTC()
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) ListDBPrivilegesByAccount(ctx context.Context, accountID string) ([]HostingDBPrivilege, error) {
	const q = `
		SELECT p.database_id, p.db_user_id, p.privileges, p.granted_at
		FROM hosting_db_privileges p
		JOIN hosting_databases d ON d.id = p.database_id
		WHERE d.account_id = $1
		ORDER BY p.database_id ASC, p.db_user_id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, accountID)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]HostingDBPrivilege, 0)
	for rows.Next() {
		var item HostingDBPrivilege
		if err := rows.Scan(&item.DatabaseID, &item.DBUserID, &item.Privileges, &item.GrantedAt); err != nil {
			return nil, mapHostingPGError(err)
		}
		item.GrantedAt = item.GrantedAt.UTC()
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) RevokeDBPrivilege(ctx context.Context, accountID, databaseID, dbUserID string) error {
	const q = `
		DELETE FROM hosting_db_privileges p
		USING hosting_databases d
		WHERE p.database_id = d.id
		  AND p.database_id = $1
		  AND p.db_user_id = $2
		  AND d.account_id = $3
	`
	tag, err := r.querier(ctx).Exec(ctx, q, databaseID, dbUserID, accountID)
	if err != nil {
		return mapHostingDeletePGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

// --- hosting_ftp_accounts ---

func scanFTPAccount(row pgx.Row) (HostingFTPAccount, error) {
	var f HostingFTPAccount
	if err := row.Scan(
		&f.ID,
		&f.AccountID,
		&f.Login,
		&f.HomeRelpath,
		&f.PasswordHash,
		&f.QuotaMB,
		&f.Status,
		&f.CreatedAt,
		&f.UpdatedAt,
	); err != nil {
		return HostingFTPAccount{}, mapHostingPGError(err)
	}
	f.CreatedAt = f.CreatedAt.UTC()
	f.UpdatedAt = f.UpdatedAt.UTC()
	return f, nil
}

func (r *PostgresRepository) CreateFTPAccount(ctx context.Context, f HostingFTPAccount) error {
	status := f.Status
	if status == "" {
		status = "active"
	}
	createdAt, updatedAt := normalizeTimestamps(f.CreatedAt, f.UpdatedAt)
	const q = `
		INSERT INTO hosting_ftp_accounts (
			id, account_id, login, home_relpath, password_hash, quota_mb, status, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		f.ID,
		f.AccountID,
		strings.ToLower(strings.TrimSpace(f.Login)),
		f.HomeRelpath,
		f.PasswordHash,
		f.QuotaMB,
		status,
		createdAt,
		updatedAt,
	)
	return mapHostingPGError(err)
}

func (r *PostgresRepository) GetFTPAccount(ctx context.Context, accountID, id string) (HostingFTPAccount, error) {
	const q = `
		SELECT id, account_id, login, home_relpath, password_hash, quota_mb, status, created_at, updated_at
		FROM hosting_ftp_accounts
		WHERE id = $1 AND account_id = $2
	`
	return scanFTPAccount(r.querier(ctx).QueryRow(ctx, q, id, accountID))
}

func (r *PostgresRepository) ListFTPAccountsByAccount(ctx context.Context, accountID string) ([]HostingFTPAccount, error) {
	const q = `
		SELECT id, account_id, login, home_relpath, password_hash, quota_mb, status, created_at, updated_at
		FROM hosting_ftp_accounts
		WHERE account_id = $1
		ORDER BY login ASC, id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, accountID)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]HostingFTPAccount, 0)
	for rows.Next() {
		item, err := scanFTPAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) UpdateFTPAccount(ctx context.Context, f HostingFTPAccount) error {
	status := f.Status
	if status == "" {
		status = "active"
	}
	_, updatedAt := normalizeTimestamps(f.CreatedAt, f.UpdatedAt)
	const q = `
		UPDATE hosting_ftp_accounts
		SET home_relpath = $3,
		    password_hash = $4,
		    quota_mb = $5,
		    status = $6,
		    updated_at = $7
		WHERE id = $1 AND account_id = $2
	`
	tag, err := r.querier(ctx).Exec(ctx, q,
		f.ID,
		f.AccountID,
		f.HomeRelpath,
		f.PasswordHash,
		f.QuotaMB,
		status,
		updatedAt,
	)
	if err != nil {
		return mapHostingPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) DeleteFTPAccount(ctx context.Context, accountID, id string) error {
	const q = `DELETE FROM hosting_ftp_accounts WHERE id = $1 AND account_id = $2`
	tag, err := r.querier(ctx).Exec(ctx, q, id, accountID)
	if err != nil {
		return mapHostingDeletePGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

// --- hosting_cron_jobs ---

func scanCronJob(row pgx.Row) (HostingCronJob, error) {
	var (
		c          HostingCronJob
		cmdArgvRaw []byte
	)
	if err := row.Scan(
		&c.ID,
		&c.AccountID,
		&c.Name,
		&c.Schedule,
		&cmdArgvRaw,
		&c.Enabled,
		&c.LastRunAt,
		&c.LastExitCode,
		&c.LastOutputTail,
		&c.CreatedAt,
		&c.UpdatedAt,
	); err != nil {
		return HostingCronJob{}, mapHostingPGError(err)
	}
	if len(cmdArgvRaw) > 0 {
		var argv []string
		if err := json.Unmarshal(cmdArgvRaw, &argv); err != nil {
			return HostingCronJob{}, fmt.Errorf("hosting/repo: decode command_argv: %w", err)
		}
		if len(argv) > 0 {
			c.CommandArgv = argv
		}
	}
	c.LastRunAt = utcTimePtr(c.LastRunAt)
	c.CreatedAt = c.CreatedAt.UTC()
	c.UpdatedAt = c.UpdatedAt.UTC()
	return c, nil
}

func (r *PostgresRepository) CreateCronJob(ctx context.Context, c HostingCronJob) error {
	cmdJSON, err := marshalJSONStringArray(c.CommandArgv)
	if err != nil {
		return err
	}
	createdAt, updatedAt := normalizeTimestamps(c.CreatedAt, c.UpdatedAt)
	const q = `
		INSERT INTO hosting_cron_jobs (
			id, account_id, name, schedule, command_argv, enabled,
			last_run_at, last_exit_code, last_output_tail, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11)
	`
	_, err = r.querier(ctx).Exec(ctx, q,
		c.ID,
		c.AccountID,
		c.Name,
		c.Schedule,
		string(cmdJSON),
		c.Enabled,
		utcTimePtr(c.LastRunAt),
		c.LastExitCode,
		c.LastOutputTail,
		createdAt,
		updatedAt,
	)
	return mapHostingPGError(err)
}

func (r *PostgresRepository) GetCronJob(ctx context.Context, accountID, id string) (HostingCronJob, error) {
	const q = `
		SELECT id, account_id, name, schedule, command_argv, enabled,
		       last_run_at, last_exit_code, last_output_tail, created_at, updated_at
		FROM hosting_cron_jobs
		WHERE id = $1 AND account_id = $2
	`
	return scanCronJob(r.querier(ctx).QueryRow(ctx, q, id, accountID))
}

func (r *PostgresRepository) ListCronJobsByAccount(ctx context.Context, accountID string) ([]HostingCronJob, error) {
	const q = `
		SELECT id, account_id, name, schedule, command_argv, enabled,
		       last_run_at, last_exit_code, last_output_tail, created_at, updated_at
		FROM hosting_cron_jobs
		WHERE account_id = $1
		ORDER BY created_at ASC, id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, accountID)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]HostingCronJob, 0)
	for rows.Next() {
		item, err := scanCronJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) UpdateCronJob(ctx context.Context, c HostingCronJob) error {
	cmdJSON, err := marshalJSONStringArray(c.CommandArgv)
	if err != nil {
		return err
	}
	_, updatedAt := normalizeTimestamps(c.CreatedAt, c.UpdatedAt)
	const q = `
		UPDATE hosting_cron_jobs
		SET name = $3,
		    schedule = $4,
		    command_argv = $5::jsonb,
		    enabled = $6,
		    updated_at = $7
		WHERE id = $1 AND account_id = $2
	`
	tag, err := r.querier(ctx).Exec(ctx, q, c.ID, c.AccountID, c.Name, c.Schedule, string(cmdJSON), c.Enabled, updatedAt)
	if err != nil {
		return mapHostingPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) RecordCronJobRun(ctx context.Context, accountID, id string, ranAt time.Time, exitCode int, outputTail string) error {
	ts := ranAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	const q = `
		UPDATE hosting_cron_jobs
		SET last_run_at = $3,
		    last_exit_code = $4,
		    last_output_tail = $5,
		    updated_at = $3
		WHERE id = $1 AND account_id = $2
	`
	tag, err := r.querier(ctx).Exec(ctx, q, id, accountID, ts, exitCode, outputTail)
	if err != nil {
		return mapHostingPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) DeleteCronJob(ctx context.Context, accountID, id string) error {
	const q = `DELETE FROM hosting_cron_jobs WHERE id = $1 AND account_id = $2`
	tag, err := r.querier(ctx).Exec(ctx, q, id, accountID)
	if err != nil {
		return mapHostingDeletePGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

// --- hosting_account_backups ---

func scanAccountBackup(row pgx.Row) (HostingAccountBackup, error) {
	var b HostingAccountBackup
	if err := row.Scan(
		&b.ID,
		&b.AccountID,
		&b.TargetID,
		&b.Kind,
		&b.Status,
		&b.StoragePath,
		&b.SizeBytes,
		&b.SHA256,
		&b.ErrorMessage,
		&b.CreatedAt,
		&b.CompletedAt,
	); err != nil {
		return HostingAccountBackup{}, mapHostingPGError(err)
	}
	b.CreatedAt = b.CreatedAt.UTC()
	b.CompletedAt = utcTimePtr(b.CompletedAt)
	return b, nil
}

func (r *PostgresRepository) CreateAccountBackup(ctx context.Context, b HostingAccountBackup) error {
	kind := b.Kind
	if kind == "" {
		kind = "full"
	}
	status := b.Status
	if status == "" {
		status = "pending"
	}
	createdAt, _ := normalizeTimestamps(b.CreatedAt, b.CreatedAt)
	const q = `
		INSERT INTO hosting_account_backups (
			id, account_id, target_id, kind, status, storage_path,
			size_bytes, sha256, error_message, created_at, completed_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		b.ID,
		b.AccountID,
		normalizeOptionalString(b.TargetID),
		kind,
		status,
		b.StoragePath,
		b.SizeBytes,
		b.SHA256,
		b.ErrorMessage,
		createdAt,
		utcTimePtr(b.CompletedAt),
	)
	return mapHostingPGError(err)
}

func (r *PostgresRepository) GetAccountBackup(ctx context.Context, accountID, id string) (HostingAccountBackup, error) {
	const q = `
		SELECT id, account_id, target_id, kind, status, storage_path,
		       size_bytes, sha256, error_message, created_at, completed_at
		FROM hosting_account_backups
		WHERE id = $1 AND account_id = $2
	`
	return scanAccountBackup(r.querier(ctx).QueryRow(ctx, q, id, accountID))
}

func (r *PostgresRepository) ListAccountBackupsByAccount(ctx context.Context, accountID string) ([]HostingAccountBackup, error) {
	const q = `
		SELECT id, account_id, target_id, kind, status, storage_path,
		       size_bytes, sha256, error_message, created_at, completed_at
		FROM hosting_account_backups
		WHERE account_id = $1
		ORDER BY created_at DESC, id DESC
	`
	rows, err := r.querier(ctx).Query(ctx, q, accountID)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]HostingAccountBackup, 0)
	for rows.Next() {
		item, err := scanAccountBackup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) UpdateAccountBackupStatus(
	ctx context.Context,
	accountID, id, status string,
	sizeBytes int64,
	sha256, errMsg string,
	completedAt *time.Time,
) error {
	const q = `
		UPDATE hosting_account_backups
		SET status = $3,
		    size_bytes = $4,
		    sha256 = $5,
		    error_message = $6,
		    completed_at = $7
		WHERE id = $1 AND account_id = $2
	`
	tag, err := r.querier(ctx).Exec(ctx, q, id, accountID, status, sizeBytes, sha256, errMsg, utcTimePtr(completedAt))
	if err != nil {
		return mapHostingPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) DeleteAccountBackup(ctx context.Context, accountID, id string) error {
	const q = `DELETE FROM hosting_account_backups WHERE id = $1 AND account_id = $2`
	tag, err := r.querier(ctx).Exec(ctx, q, id, accountID)
	if err != nil {
		return mapHostingDeletePGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

// --- hosting_account_usage ---

// UpsertAccountUsage inserts or updates measured filesystem, database, backup, inode,
// and monthly bandwidth usage counters for u.AccountID.
func (r *PostgresRepository) UpsertAccountUsage(ctx context.Context, u hosting.AccountUsage) error {
	measuredAt := u.MeasuredAt.UTC()
	if measuredAt.IsZero() {
		measuredAt = time.Now().UTC()
	}
	bwMonth := strings.TrimSpace(u.BandwidthMonth)
	if bwMonth == "" {
		bwMonth = measuredAt.Format("2006-01")
	}

	const q = `
		INSERT INTO hosting_account_usage (
			account_id, fs_disk_bytes, db_disk_bytes, backup_disk_bytes,
			inodes_used, bandwidth_month, bandwidth_bytes, over_disk_quota, measured_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (account_id) DO UPDATE
		SET fs_disk_bytes = EXCLUDED.fs_disk_bytes,
		    db_disk_bytes = EXCLUDED.db_disk_bytes,
		    backup_disk_bytes = EXCLUDED.backup_disk_bytes,
		    inodes_used = EXCLUDED.inodes_used,
		    bandwidth_month = EXCLUDED.bandwidth_month,
		    bandwidth_bytes = EXCLUDED.bandwidth_bytes,
		    over_disk_quota = EXCLUDED.over_disk_quota,
		    measured_at = EXCLUDED.measured_at
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		u.AccountID,
		u.FSDiskBytes,
		u.DBDiskBytes,
		u.BackupDiskBytes,
		u.InodesUsed,
		bwMonth,
		u.BandwidthBytes,
		u.OverDiskQuota,
		measuredAt,
	)
	return mapHostingPGError(err)
}
