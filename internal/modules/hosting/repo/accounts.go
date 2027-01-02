package repo

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
	"github.com/jackc/pgx/v5"
)

const accountColumns = `
	id, username, linux_uid, linux_gid, node_id, owner_reseller_id,
	identity_user_id, package_id, primary_domain, home_dir, contact_email,
	is_reseller_self, status, suspended_by, suspend_reason, suspended_at,
	created_at, updated_at
`

func scanAccount(row pgx.Row) (hosting.Account, error) {
	var (
		acct        hosting.Account
		status      string
		suspendedBy string
	)
	if err := row.Scan(
		&acct.ID,
		&acct.Username,
		&acct.LinuxUID,
		&acct.LinuxGID,
		&acct.NodeID,
		&acct.OwnerResellerID,
		&acct.IdentityUserID,
		&acct.PackageID,
		&acct.PrimaryDomain,
		&acct.HomeDir,
		&acct.ContactEmail,
		&acct.IsResellerSelf,
		&status,
		&suspendedBy,
		&acct.SuspendReason,
		&acct.SuspendedAt,
		&acct.CreatedAt,
		&acct.UpdatedAt,
	); err != nil {
		return hosting.Account{}, mapHostingPGError(err)
	}
	acct.Status = hosting.AccountStatus(status)
	acct.SuspendedBy = hosting.SuspendedBy(suspendedBy)
	acct.SuspendedAt = utcTimePtr(acct.SuspendedAt)
	acct.CreatedAt = acct.CreatedAt.UTC()
	acct.UpdatedAt = acct.UpdatedAt.UTC()
	return acct.Clone(), nil
}

// NextLinuxUID allocates a unique OS UID from hosting_linux_uid_seq [2000..60000].
func (r *PostgresRepository) NextLinuxUID(ctx context.Context) (int, error) {
	var uid int
	if err := r.querier(ctx).QueryRow(ctx, `SELECT nextval('hosting_linux_uid_seq')::INTEGER`).Scan(&uid); err != nil {
		return 0, mapHostingPGError(err)
	}
	return uid, nil
}

func (r *PostgresRepository) CreateAccount(ctx context.Context, acct hosting.Account) error {
	status := acct.Status
	if status == "" {
		status = hosting.AccountStatusActive
	}
	createdAt, updatedAt := normalizeTimestamps(acct.CreatedAt, acct.UpdatedAt)

	const q = `
		INSERT INTO hosting_accounts (
			id, username, linux_uid, linux_gid, node_id, owner_reseller_id,
			identity_user_id, package_id, primary_domain, home_dir, contact_email,
			is_reseller_self, status, suspended_by, suspend_reason, suspended_at,
			created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10, $11,
			$12, $13, $14, $15, $16,
			$17, $18
		)
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		acct.ID,
		acct.Username,
		acct.LinuxUID,
		acct.LinuxGID,
		acct.NodeID,
		normalizeOptionalString(acct.OwnerResellerID),
		acct.IdentityUserID,
		acct.PackageID,
		acct.PrimaryDomain,
		acct.HomeDir,
		acct.ContactEmail,
		acct.IsResellerSelf,
		string(status),
		string(acct.SuspendedBy),
		acct.SuspendReason,
		utcTimePtr(acct.SuspendedAt),
		createdAt,
		updatedAt,
	)
	return mapHostingPGError(err)
}

func (r *PostgresRepository) GetAccount(ctx context.Context, id string) (hosting.Account, error) {
	const q = `SELECT ` + accountColumns + ` FROM hosting_accounts WHERE id = $1`
	return scanAccount(r.querier(ctx).QueryRow(ctx, q, id))
}

// GetAccountForOwner enforces owner_reseller_id scoping in SQL so cross-reseller
// or root-owned lookups by a non-owning reseller fail closed with ErrNotFound.
func (r *PostgresRepository) GetAccountForOwner(ctx context.Context, id string, ownerResellerID *string) (hosting.Account, error) {
	owner := normalizeOptionalString(ownerResellerID)
	if owner == nil {
		const q = `SELECT ` + accountColumns + ` FROM hosting_accounts WHERE id = $1 AND owner_reseller_id IS NULL`
		return scanAccount(r.querier(ctx).QueryRow(ctx, q, id))
	}
	const q = `SELECT ` + accountColumns + ` FROM hosting_accounts WHERE id = $1 AND owner_reseller_id = $2`
	return scanAccount(r.querier(ctx).QueryRow(ctx, q, id, *owner))
}

func (r *PostgresRepository) GetAccountByUsername(ctx context.Context, username string) (hosting.Account, error) {
	const q = `SELECT ` + accountColumns + ` FROM hosting_accounts WHERE username = $1`
	return scanAccount(r.querier(ctx).QueryRow(ctx, q, strings.ToLower(strings.TrimSpace(username))))
}

func (r *PostgresRepository) GetAccountByIdentityUserID(ctx context.Context, identityUserID string) (hosting.Account, error) {
	const q = `SELECT ` + accountColumns + ` FROM hosting_accounts WHERE identity_user_id = $1 ORDER BY is_reseller_self ASC, id ASC LIMIT 1`
	return scanAccount(r.querier(ctx).QueryRow(ctx, q, strings.TrimSpace(identityUserID)))
}

// GetAccountForUpdate acquires an exclusive PostgreSQL row lock (SELECT ... FOR UPDATE)
// on the hosting_accounts row prior to status, package, ownership, or domain mutations.
func (r *PostgresRepository) GetAccountForUpdate(ctx context.Context, id string) (hosting.Account, error) {
	const q = `SELECT ` + accountColumns + ` FROM hosting_accounts WHERE id = $1 FOR UPDATE`
	return scanAccount(r.querier(ctx).QueryRow(ctx, q, id))
}

func (r *PostgresRepository) ListAccounts(ctx context.Context, filter hosting.AccountFilter) ([]hosting.Account, error) {
	owner := normalizeOptionalString(filter.OwnerResellerID)
	if filter.OnlyRootOwned && owner != nil {
		return []hosting.Account{}, nil
	}

	var (
		where []string
		args  []any
		argN  = 1
	)
	if filter.OnlyRootOwned {
		where = append(where, "owner_reseller_id IS NULL")
	}
	if owner != nil {
		where = append(where, fmt.Sprintf("owner_reseller_id = $%d", argN))
		args = append(args, *owner)
		argN++
	}
	if filter.Status != "" {
		where = append(where, fmt.Sprintf("status = $%d", argN))
		args = append(args, string(filter.Status))
		argN++
	}
	if nodeID := strings.TrimSpace(filter.NodeID); nodeID != "" {
		where = append(where, fmt.Sprintf("node_id = $%d", argN))
		args = append(args, nodeID)
	}

	var sb strings.Builder
	sb.WriteString("SELECT ")
	sb.WriteString(accountColumns)
	sb.WriteString(" FROM hosting_accounts")
	if len(where) > 0 {
		sb.WriteString(" WHERE ")
		sb.WriteString(strings.Join(where, " AND "))
	}
	sb.WriteString(" ORDER BY username ASC, id ASC")

	rows, err := r.querier(ctx).Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]hosting.Account, 0)
	for rows.Next() {
		item, err := scanAccount(rows)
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

func (r *PostgresRepository) UpdateAccount(ctx context.Context, acct hosting.Account) error {
	status := acct.Status
	if status == "" {
		status = hosting.AccountStatusActive
	}
	_, updatedAt := normalizeTimestamps(acct.CreatedAt, acct.UpdatedAt)

	const q = `
		UPDATE hosting_accounts
		SET owner_reseller_id = $2,
		    package_id = $3,
		    contact_email = $4,
		    status = $5,
		    suspended_by = $6,
		    suspend_reason = $7,
		    suspended_at = $8,
		    updated_at = $9
		WHERE id = $1
	`
	tag, err := r.querier(ctx).Exec(ctx, q,
		acct.ID,
		normalizeOptionalString(acct.OwnerResellerID),
		acct.PackageID,
		acct.ContactEmail,
		string(status),
		string(acct.SuspendedBy),
		acct.SuspendReason,
		utcTimePtr(acct.SuspendedAt),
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

func (r *PostgresRepository) DeleteAccount(ctx context.Context, id string) error {
	const q = `DELETE FROM hosting_accounts WHERE id = $1`
	tag, err := r.querier(ctx).Exec(ctx, q, id)
	if err != nil {
		return mapHostingDeletePGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

// CascadeSuspendResellerAccounts suspends ONLY currently active child accounts owned by resellerID
// with suspended_by='root_reseller_cascade', preserving already 'reseller', 'root', or
// 'bandwidth_limit' suspended accounts and excluding reseller self-accounts.
func (r *PostgresRepository) CascadeSuspendResellerAccounts(ctx context.Context, resellerID, reason string, at time.Time) ([]hosting.Account, error) {
	ts := at.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	const q = `
		UPDATE hosting_accounts
		SET status = 'suspended',
		    suspended_by = 'root_reseller_cascade',
		    suspend_reason = $2,
		    suspended_at = $3,
		    updated_at = $3
		WHERE owner_reseller_id = $1
		  AND is_reseller_self = FALSE
		  AND status = 'active'
		RETURNING ` + accountColumns
	rows, err := r.querier(ctx).Query(ctx, q, resellerID, reason, ts)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]hosting.Account, 0)
	for rows.Next() {
		item, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// CascadeUnsuspendResellerAccounts reactivates ONLY child accounts suspended via
// 'root_reseller_cascade', leaving 'reseller', 'root', and 'bandwidth_limit' suspensions intact.
func (r *PostgresRepository) CascadeUnsuspendResellerAccounts(ctx context.Context, resellerID string, at time.Time) ([]hosting.Account, error) {
	ts := at.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	const q = `
		UPDATE hosting_accounts
		SET status = 'active',
		    suspended_by = '',
		    suspend_reason = '',
		    suspended_at = NULL,
		    updated_at = $2
		WHERE owner_reseller_id = $1
		  AND is_reseller_self = FALSE
		  AND status = 'suspended'
		  AND suspended_by = 'root_reseller_cascade'
		RETURNING ` + accountColumns
	rows, err := r.querier(ctx).Query(ctx, q, resellerID, ts)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]hosting.Account, 0)
	for rows.Next() {
		item, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// GetAccountUsage loads measured storage, inode, and monthly bandwidth usage for accountID,
// returning zeroed counters when no measurement row has been ingested yet.
func (r *PostgresRepository) GetAccountUsage(ctx context.Context, accountID string) (hosting.AccountUsage, error) {
	const q = `
		SELECT account_id, fs_disk_bytes, db_disk_bytes, backup_disk_bytes,
		       inodes_used, bandwidth_month, bandwidth_bytes, over_disk_quota, measured_at
		FROM hosting_account_usage
		WHERE account_id = $1
	`
	var u hosting.AccountUsage
	err := r.querier(ctx).QueryRow(ctx, q, accountID).Scan(
		&u.AccountID,
		&u.FSDiskBytes,
		&u.DBDiskBytes,
		&u.BackupDiskBytes,
		&u.InodesUsed,
		&u.BandwidthMonth,
		&u.BandwidthBytes,
		&u.OverDiskQuota,
		&u.MeasuredAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return hosting.AccountUsage{AccountID: accountID}, nil
		}
		return hosting.AccountUsage{}, mapHostingPGError(err)
	}
	u.MeasuredAt = u.MeasuredAt.UTC()
	return u, nil
}
