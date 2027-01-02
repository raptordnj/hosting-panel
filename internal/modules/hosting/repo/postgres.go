package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/eventbus"
	"github.com/hosting-panel/hosting-panel/internal/platform/outbox"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type pgTxCtxKey struct{}

// Compile-time checks ensuring PostgresRepository satisfies both hosting.Repository
// and hosting.TxRunner, and PostgresTxRunner satisfies hosting.TxRunner.
var (
	_ hosting.Repository                  = (*PostgresRepository)(nil)
	_ hosting.ResourceRepository          = (*PostgresRepository)(nil)
	_ hosting.DomainSubResourceRepository = (*PostgresRepository)(nil)
	_ hosting.IdentityUserLookupRepo      = (*PostgresRepository)(nil)
	_ hosting.TxRunner                    = (*PostgresRepository)(nil)
	_ hosting.TxRunner                    = (*PostgresTxRunner)(nil)
)

type dbQuerier interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type uowTxAdapter struct {
	uow *db.UnitOfWork
}

func (a uowTxAdapter) DeferEvict(keys, tags []string) {
	a.uow.DeferEvict(keys, tags)
}

func (a uowTxAdapter) DeferEvent(evt eventbus.Event) {
	a.uow.DeferEvent(evt)
}

// PostgresTxRunner implements hosting.TxRunner over db.TxManager so callers with
// an application-wide *db.PgTxManager can share one transactional runner.
type PostgresTxRunner struct {
	txMgr db.TxManager
}

// NewPostgresTxRunner constructs a hosting.TxRunner backed by txMgr.
func NewPostgresTxRunner(txMgr db.TxManager) *PostgresTxRunner {
	if txMgr == nil {
		panic("hosting/repo: nil db.TxManager")
	}
	return &PostgresTxRunner{txMgr: txMgr}
}

// RunInTx executes fn inside a PostgreSQL transaction managed by db.TxManager.
// Deferred cache evictions and post-commit event publishes execute strictly after
// COMMIT succeeds and are discarded on rollback.
func (r *PostgresTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx hosting.Tx) error) error {
	if fn == nil {
		return fmt.Errorf("%w: transaction callback is nil", hosting.ErrInvalidInput)
	}
	return r.txMgr.RunInTx(ctx, func(txCtx context.Context, uow *db.UnitOfWork) error {
		wrappedCtx := db.ContextWithTx(context.WithValue(txCtx, pgTxCtxKey{}, uow.Tx()), uow.Tx())
		return fn(wrappedCtx, uowTxAdapter{uow: uow})
	})
}

// Option customizes a PostgresRepository constructed via NewPostgresRepositoryWithOptions.
type Option func(*repoOptions)

type repoOptions struct {
	txMgr       db.TxManager
	invalidator cache.Invalidator
	bus         db.EventPublisher
	outbox      db.OutboxWriter
}

// WithTxManager attaches an externally configured db.TxManager to the repository.
func WithTxManager(txMgr db.TxManager) Option {
	return func(o *repoOptions) { o.txMgr = txMgr }
}

// WithCacheInvalidator wires a post-commit cache.Invalidator into the repository's TxManager.
func WithCacheInvalidator(inv cache.Invalidator) Option {
	return func(o *repoOptions) { o.invalidator = inv }
}

// WithEventPublisher wires a post-commit domain event publisher into the repository's TxManager.
func WithEventPublisher(pub db.EventPublisher) Option {
	return func(o *repoOptions) { o.bus = pub }
}

// WithOutboxWriter overrides the transactional outbox writer used inside RunInTx.
func WithOutboxWriter(w db.OutboxWriter) Option {
	return func(o *repoOptions) { o.outbox = w }
}

// PostgresRepository implements hosting.Repository and hosting.TxRunner strictly over
// hosting_* tables, hosting_linux_uid_seq, and the transactional outbox store.
type PostgresRepository struct {
	pool  *pgxpool.Pool
	txMgr db.TxManager
}

// NewPostgresRepository constructs a PostgreSQL-backed hosting repository with a
// built-in transactional outbox writer and post-commit unit-of-work transaction runner.
func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	return NewPostgresRepositoryWithOptions(pool)
}

// NewPostgresRepositoryWithOptions constructs a PostgreSQL-backed hosting repository
// with optional custom TxManager, cache.Invalidator, EventPublisher, or OutboxWriter.
func NewPostgresRepositoryWithOptions(pool *pgxpool.Pool, opts ...Option) *PostgresRepository {
	if pool == nil {
		panic("hosting/repo: nil pgxpool.Pool")
	}
	var cfg repoOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	txMgr := cfg.txMgr
	if txMgr == nil {
		outboxWriter := cfg.outbox
		if outboxWriter == nil {
			store, err := outbox.NewStore(pool)
			if err != nil {
				panic(fmt.Sprintf("hosting/repo: init outbox store: %v", err))
			}
			outboxWriter = store
		}
		txMgr = db.NewTxManager(pool, cfg.invalidator, cfg.bus, db.WithOutboxWriter(outboxWriter))
	}
	return &PostgresRepository{
		pool:  pool,
		txMgr: txMgr,
	}
}

// RunInTx executes fn inside a PostgreSQL transaction. Deferred outbox events are written
// inside the same SQL transaction before Commit; deferred cache evictions and eventbus
// dispatches execute strictly after Commit and are discarded on rollback.
func (r *PostgresRepository) RunInTx(ctx context.Context, fn func(ctx context.Context, tx hosting.Tx) error) error {
	if fn == nil {
		return fmt.Errorf("%w: transaction callback is nil", hosting.ErrInvalidInput)
	}
	return r.txMgr.RunInTx(ctx, func(txCtx context.Context, uow *db.UnitOfWork) error {
		wrappedCtx := db.ContextWithTx(context.WithValue(txCtx, pgTxCtxKey{}, uow.Tx()), uow.Tx())
		return fn(wrappedCtx, uowTxAdapter{uow: uow})
	})
}

func (r *PostgresRepository) querier(ctx context.Context) dbQuerier {
	if ctx != nil {
		if tx, ok := ctx.Value(pgTxCtxKey{}).(pgx.Tx); ok && tx != nil {
			return tx
		}
	}
	return r.pool
}

func mapHostingPGError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return hosting.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // unique_violation
			switch pgErr.ConstraintName {
			case "hosting_claimed_root_domains_pkey", "hosting_accounts_primary_domain_key", "hosting_domains_domain_key":
				return fmt.Errorf("%w: %s", hosting.ErrDomainConflict, pgErr.ConstraintName)
			}
			return fmt.Errorf("%w: %s", hosting.ErrConflict, pgErr.ConstraintName)
		case "23503": // foreign_key_violation
			return fmt.Errorf("%w: %s", hosting.ErrNotFound, pgErr.ConstraintName)
		case "23514", "23502", "22003", "22P02": // check_violation, not_null_violation, numeric_value_out_of_range, invalid_text_representation
			return fmt.Errorf("%w: %s", hosting.ErrInvalidInput, pgErr.Message)
		case "2200H": // sequence_generator_limit_exceeded
			return fmt.Errorf("%w: %s", hosting.ErrQuotaExceeded, pgErr.Message)
		}
	}
	return err
}

func mapHostingDeletePGError(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23503" {
		return fmt.Errorf("%w: %s", hosting.ErrConflict, pgErr.ConstraintName)
	}
	return mapHostingPGError(err)
}

func nonNilSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return in
}

func normalizeOptionalString(p *string) *string {
	if p == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*p)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func normalizeTimestamps(createdAt, updatedAt time.Time) (time.Time, time.Time) {
	c := createdAt.UTC()
	if c.IsZero() {
		c = time.Now().UTC()
	}
	u := updatedAt.UTC()
	if u.IsZero() {
		u = c
	}
	return c, u
}

func utcTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.UTC()
	return &v
}

func marshalJSONObject(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal json: %v", hosting.ErrInvalidInput, err)
	}
	if string(raw) == "null" {
		return []byte(`{}`), nil
	}
	return raw, nil
}

func marshalJSONStringArray(in []string) ([]byte, error) {
	if len(in) == 0 {
		return []byte(`[]`), nil
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal json array: %v", hosting.ErrInvalidInput, err)
	}
	return raw, nil
}

// --- ACL Lists ---

func scanACLList(row pgx.Row) (hosting.ACLList, error) {
	var (
		list    hosting.ACLList
		aclJSON []byte
	)
	if err := row.Scan(
		&list.ID,
		&list.Name,
		&aclJSON,
		&list.IsDefault,
		&list.CreatedAt,
		&list.UpdatedAt,
	); err != nil {
		return hosting.ACLList{}, mapHostingPGError(err)
	}
	list.ACL = hosting.ResellerACL{}
	if len(aclJSON) > 0 {
		if err := json.Unmarshal(aclJSON, &list.ACL); err != nil {
			return hosting.ACLList{}, fmt.Errorf("hosting/repo: decode acl_json: %w", err)
		}
	}
	list.CreatedAt = list.CreatedAt.UTC()
	list.UpdatedAt = list.UpdatedAt.UTC()
	return list.Clone(), nil
}

func (r *PostgresRepository) CreateACLList(ctx context.Context, list hosting.ACLList) error {
	aclJSON, err := marshalJSONObject(list.ACL)
	if err != nil {
		return err
	}
	createdAt, updatedAt := normalizeTimestamps(list.CreatedAt, list.UpdatedAt)
	const q = `
		INSERT INTO hosting_acl_lists (id, name, acl_json, is_default, created_at, updated_at)
		VALUES ($1, $2, $3::jsonb, $4, $5, $6)
	`
	_, err = r.querier(ctx).Exec(ctx, q, list.ID, list.Name, string(aclJSON), list.IsDefault, createdAt, updatedAt)
	return mapHostingPGError(err)
}

func (r *PostgresRepository) GetACLList(ctx context.Context, id string) (hosting.ACLList, error) {
	const q = `
		SELECT id, name, acl_json, is_default, created_at, updated_at
		FROM hosting_acl_lists
		WHERE id = $1
	`
	return scanACLList(r.querier(ctx).QueryRow(ctx, q, id))
}

func (r *PostgresRepository) ListACLLists(ctx context.Context) ([]hosting.ACLList, error) {
	const q = `
		SELECT id, name, acl_json, is_default, created_at, updated_at
		FROM hosting_acl_lists
		ORDER BY is_default DESC, LOWER(name) ASC, id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]hosting.ACLList, 0)
	for rows.Next() {
		item, err := scanACLList(rows)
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

func (r *PostgresRepository) UpdateACLList(ctx context.Context, list hosting.ACLList) error {
	aclJSON, err := marshalJSONObject(list.ACL)
	if err != nil {
		return err
	}
	_, updatedAt := normalizeTimestamps(list.CreatedAt, list.UpdatedAt)
	const q = `
		UPDATE hosting_acl_lists
		SET name = $2,
		    acl_json = $3::jsonb,
		    is_default = $4,
		    updated_at = $5
		WHERE id = $1
	`
	tag, err := r.querier(ctx).Exec(ctx, q, list.ID, list.Name, string(aclJSON), list.IsDefault, updatedAt)
	if err != nil {
		return mapHostingPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) DeleteACLList(ctx context.Context, id string) error {
	const q = `DELETE FROM hosting_acl_lists WHERE id = $1`
	tag, err := r.querier(ctx).Exec(ctx, q, id)
	if err != nil {
		return mapHostingDeletePGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

// --- Resellers & Pool Rollups ---

const resellerColumns = `
	id, username, identity_user_id, company_name, owns_self_account, self_account_id,
	acl_list_id, acl_json, max_accounts, disk_quota_mb, bandwidth_quota_mb, max_inodes,
	cpu_millicores, memory_mb, max_databases, overselling_disk, overselling_bandwidth,
	allowed_node_ids, allowed_runtimes, nameservers, branding_json, status, suspended_by,
	suspend_reason, created_at, updated_at
`

func scanReseller(row pgx.Row) (hosting.Reseller, error) {
	var (
		res          hosting.Reseller
		aclJSON      []byte
		brandingJSON []byte
		status       string
		suspendedBy  string
		allowedNodes []string
		allowedRT    []string
		nameservers  []string
	)
	if err := row.Scan(
		&res.ID,
		&res.Username,
		&res.IdentityUserID,
		&res.CompanyName,
		&res.OwnsSelfAccount,
		&res.SelfAccountID,
		&res.ACLListID,
		&aclJSON,
		&res.MaxAccounts,
		&res.DiskQuotaMB,
		&res.BandwidthQuotaMB,
		&res.MaxInodes,
		&res.CPUMillicores,
		&res.MemoryMB,
		&res.MaxDatabases,
		&res.OversellingDisk,
		&res.OversellingBandwidth,
		&allowedNodes,
		&allowedRT,
		&nameservers,
		&brandingJSON,
		&status,
		&suspendedBy,
		&res.SuspendReason,
		&res.CreatedAt,
		&res.UpdatedAt,
	); err != nil {
		return hosting.Reseller{}, mapHostingPGError(err)
	}
	res.ACL = hosting.ResellerACL{}
	if len(aclJSON) > 0 {
		if err := json.Unmarshal(aclJSON, &res.ACL); err != nil {
			return hosting.Reseller{}, fmt.Errorf("hosting/repo: decode reseller acl_json: %w", err)
		}
	}
	if len(brandingJSON) > 0 {
		if err := json.Unmarshal(brandingJSON, &res.Branding); err != nil {
			return hosting.Reseller{}, fmt.Errorf("hosting/repo: decode reseller branding_json: %w", err)
		}
	}
	if len(allowedNodes) > 0 {
		res.AllowedNodeIDs = allowedNodes
	}
	if len(allowedRT) > 0 {
		res.AllowedRuntimes = allowedRT
	}
	if len(nameservers) > 0 {
		res.Nameservers = nameservers
	}
	res.Status = hosting.ResellerStatus(status)
	res.SuspendedBy = hosting.SuspendedBy(suspendedBy)
	res.CreatedAt = res.CreatedAt.UTC()
	res.UpdatedAt = res.UpdatedAt.UTC()
	return res.Clone(), nil
}

func (r *PostgresRepository) CreateReseller(ctx context.Context, res hosting.Reseller) error {
	aclJSON, err := marshalJSONObject(res.ACL)
	if err != nil {
		return err
	}
	brandingJSON, err := marshalJSONObject(res.Branding)
	if err != nil {
		return err
	}
	status := res.Status
	if status == "" {
		status = hosting.ResellerStatusActive
	}
	createdAt, updatedAt := normalizeTimestamps(res.CreatedAt, res.UpdatedAt)

	const q = `
		INSERT INTO hosting_resellers (
			id, username, identity_user_id, company_name, owns_self_account, self_account_id,
			acl_list_id, acl_json, max_accounts, disk_quota_mb, bandwidth_quota_mb, max_inodes,
			cpu_millicores, memory_mb, max_databases, overselling_disk, overselling_bandwidth,
			allowed_node_ids, allowed_runtimes, nameservers, branding_json, status, suspended_by,
			suspend_reason, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8::jsonb, $9, $10, $11, $12,
			$13, $14, $15, $16, $17,
			$18, $19, $20, $21::jsonb, $22, $23,
			$24, $25, $26
		)
	`
	_, err = r.querier(ctx).Exec(ctx, q,
		res.ID,
		res.Username,
		res.IdentityUserID,
		res.CompanyName,
		res.OwnsSelfAccount,
		normalizeOptionalString(res.SelfAccountID),
		normalizeOptionalString(res.ACLListID),
		string(aclJSON),
		res.MaxAccounts,
		res.DiskQuotaMB,
		res.BandwidthQuotaMB,
		res.MaxInodes,
		res.CPUMillicores,
		res.MemoryMB,
		res.MaxDatabases,
		res.OversellingDisk,
		res.OversellingBandwidth,
		nonNilSlice(res.AllowedNodeIDs),
		nonNilSlice(res.AllowedRuntimes),
		nonNilSlice(res.Nameservers),
		string(brandingJSON),
		string(status),
		string(res.SuspendedBy),
		res.SuspendReason,
		createdAt,
		updatedAt,
	)
	return mapHostingPGError(err)
}

func (r *PostgresRepository) GetReseller(ctx context.Context, id string) (hosting.Reseller, error) {
	const q = `SELECT ` + resellerColumns + ` FROM hosting_resellers WHERE id = $1`
	return scanReseller(r.querier(ctx).QueryRow(ctx, q, id))
}

func (r *PostgresRepository) GetResellerByUsername(ctx context.Context, username string) (hosting.Reseller, error) {
	const q = `SELECT ` + resellerColumns + ` FROM hosting_resellers WHERE username = $1`
	return scanReseller(r.querier(ctx).QueryRow(ctx, q, strings.ToLower(strings.TrimSpace(username))))
}

func (r *PostgresRepository) GetResellerByIdentityUserID(ctx context.Context, identityUserID string) (hosting.Reseller, error) {
	const q = `SELECT ` + resellerColumns + ` FROM hosting_resellers WHERE identity_user_id = $1`
	return scanReseller(r.querier(ctx).QueryRow(ctx, q, strings.TrimSpace(identityUserID)))
}

// GetResellerForUpdate acquires an exclusive row-level PostgreSQL lock (SELECT ... FOR UPDATE)
// on the hosting_resellers row to serialize concurrent pool quota allocations and mutations.
func (r *PostgresRepository) GetResellerForUpdate(ctx context.Context, id string) (hosting.Reseller, error) {
	const q = `SELECT ` + resellerColumns + ` FROM hosting_resellers WHERE id = $1 FOR UPDATE`
	return scanReseller(r.querier(ctx).QueryRow(ctx, q, id))
}

func (r *PostgresRepository) ListResellers(ctx context.Context) ([]hosting.Reseller, error) {
	const q = `SELECT ` + resellerColumns + ` FROM hosting_resellers ORDER BY username ASC, id ASC`
	rows, err := r.querier(ctx).Query(ctx, q)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]hosting.Reseller, 0)
	for rows.Next() {
		item, err := scanReseller(rows)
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

func (r *PostgresRepository) UpdateReseller(ctx context.Context, res hosting.Reseller) error {
	aclJSON, err := marshalJSONObject(res.ACL)
	if err != nil {
		return err
	}
	brandingJSON, err := marshalJSONObject(res.Branding)
	if err != nil {
		return err
	}
	status := res.Status
	if status == "" {
		status = hosting.ResellerStatusActive
	}
	_, updatedAt := normalizeTimestamps(res.CreatedAt, res.UpdatedAt)

	const q = `
		UPDATE hosting_resellers
		SET company_name = $2,
		    owns_self_account = $3,
		    self_account_id = $4,
		    acl_list_id = $5,
		    acl_json = $6::jsonb,
		    max_accounts = $7,
		    disk_quota_mb = $8,
		    bandwidth_quota_mb = $9,
		    max_inodes = $10,
		    cpu_millicores = $11,
		    memory_mb = $12,
		    max_databases = $13,
		    overselling_disk = $14,
		    overselling_bandwidth = $15,
		    allowed_node_ids = $16,
		    allowed_runtimes = $17,
		    nameservers = $18,
		    branding_json = $19::jsonb,
		    status = $20,
		    suspended_by = $21,
		    suspend_reason = $22,
		    updated_at = $23
		WHERE id = $1
	`
	tag, err := r.querier(ctx).Exec(ctx, q,
		res.ID,
		res.CompanyName,
		res.OwnsSelfAccount,
		normalizeOptionalString(res.SelfAccountID),
		normalizeOptionalString(res.ACLListID),
		string(aclJSON),
		res.MaxAccounts,
		res.DiskQuotaMB,
		res.BandwidthQuotaMB,
		res.MaxInodes,
		res.CPUMillicores,
		res.MemoryMB,
		res.MaxDatabases,
		res.OversellingDisk,
		res.OversellingBandwidth,
		nonNilSlice(res.AllowedNodeIDs),
		nonNilSlice(res.AllowedRuntimes),
		nonNilSlice(res.Nameservers),
		string(brandingJSON),
		string(status),
		string(res.SuspendedBy),
		res.SuspendReason,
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

func (r *PostgresRepository) DeleteReseller(ctx context.Context, id string) error {
	const q = `DELETE FROM hosting_resellers WHERE id = $1`
	tag, err := r.querier(ctx).Exec(ctx, q, id)
	if err != nil {
		return mapHostingDeletePGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

// GetResellerPoolAllocation computes the strict package-allocated totals across all non-terminating
// child accounts owned by resellerID, strictly excluding reseller self-accounts.
func (r *PostgresRepository) GetResellerPoolAllocation(ctx context.Context, resellerID string) (hosting.PoolUsage, error) {
	const q = `
		SELECT
			COUNT(*)::INTEGER AS accounts,
			COALESCE(SUM(p.disk_quota_mb), 0)::BIGINT AS disk_mb,
			COALESCE(SUM(p.bandwidth_quota_mb), 0)::BIGINT AS bandwidth_mb,
			COALESCE(SUM(CASE WHEN p.max_databases > 0 THEN p.max_databases ELSE 0 END), 0)::INTEGER AS databases
		FROM hosting_accounts a
		JOIN hosting_packages p ON p.id = a.package_id
		WHERE a.owner_reseller_id = $1
		  AND a.is_reseller_self = FALSE
		  AND a.status <> 'terminating'
	`
	var usage hosting.PoolUsage
	err := r.querier(ctx).QueryRow(ctx, q, resellerID).Scan(
		&usage.Accounts,
		&usage.DiskMB,
		&usage.BandwidthMB,
		&usage.Databases,
	)
	if err != nil {
		return hosting.PoolUsage{}, mapHostingPGError(err)
	}
	return usage, nil
}

// GetResellerPoolMeasuredUsage computes measured disk, bandwidth (MiB ceiling), and actual database
// counts across all non-terminating child accounts owned by resellerID (for overselling checks).
func (r *PostgresRepository) GetResellerPoolMeasuredUsage(ctx context.Context, resellerID string) (hosting.PoolUsage, error) {
	const q = `
		SELECT
			COUNT(a.id)::INTEGER AS accounts,
			COALESCE(SUM(
				CASE
					WHEN COALESCE(u.fs_disk_bytes, 0) + COALESCE(u.db_disk_bytes, 0) + COALESCE(u.backup_disk_bytes, 0) > 0
					THEN (COALESCE(u.fs_disk_bytes, 0) + COALESCE(u.db_disk_bytes, 0) + COALESCE(u.backup_disk_bytes, 0) + 1048575) / 1048576
					ELSE 0
				END
			), 0)::BIGINT AS disk_mb,
			COALESCE(SUM(
				CASE
					WHEN COALESCE(u.bandwidth_bytes, 0) > 0
					THEN (COALESCE(u.bandwidth_bytes, 0) + 1048575) / 1048576
					ELSE 0
				END
			), 0)::BIGINT AS bandwidth_mb,
			(
				SELECT COUNT(*)::INTEGER
				FROM hosting_databases d
				JOIN hosting_accounts a2 ON a2.id = d.account_id
				WHERE a2.owner_reseller_id = $1
				  AND a2.is_reseller_self = FALSE
				  AND a2.status <> 'terminating'
			) AS databases
		FROM hosting_accounts a
		LEFT JOIN hosting_account_usage u ON u.account_id = a.id
		WHERE a.owner_reseller_id = $1
		  AND a.is_reseller_self = FALSE
		  AND a.status <> 'terminating'
	`
	var usage hosting.PoolUsage
	err := r.querier(ctx).QueryRow(ctx, q, resellerID).Scan(
		&usage.Accounts,
		&usage.DiskMB,
		&usage.BandwidthMB,
		&usage.Databases,
	)
	if err != nil {
		return hosting.PoolUsage{}, mapHostingPGError(err)
	}
	return usage, nil
}

// --- Feature Lists ---

func scanFeatureList(row pgx.Row) (hosting.FeatureList, error) {
	var (
		fl           hosting.FeatureList
		featuresJSON []byte
	)
	if err := row.Scan(
		&fl.ID,
		&fl.OwnerResellerID,
		&fl.Name,
		&fl.IsSystem,
		&featuresJSON,
		&fl.CreatedAt,
		&fl.UpdatedAt,
	); err != nil {
		return hosting.FeatureList{}, mapHostingPGError(err)
	}
	fl.Features = hosting.FeatureMap{}
	if len(featuresJSON) > 0 {
		if err := json.Unmarshal(featuresJSON, &fl.Features); err != nil {
			return hosting.FeatureList{}, fmt.Errorf("hosting/repo: decode features_json: %w", err)
		}
	}
	fl.CreatedAt = fl.CreatedAt.UTC()
	fl.UpdatedAt = fl.UpdatedAt.UTC()
	return fl.Clone(), nil
}

func (r *PostgresRepository) CreateFeatureList(ctx context.Context, fl hosting.FeatureList) error {
	featuresJSON, err := marshalJSONObject(fl.Features)
	if err != nil {
		return err
	}
	createdAt, updatedAt := normalizeTimestamps(fl.CreatedAt, fl.UpdatedAt)
	const q = `
		INSERT INTO hosting_feature_lists (id, owner_reseller_id, name, is_system, features_json, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7)
	`
	_, err = r.querier(ctx).Exec(ctx, q,
		fl.ID,
		normalizeOptionalString(fl.OwnerResellerID),
		fl.Name,
		fl.IsSystem,
		string(featuresJSON),
		createdAt,
		updatedAt,
	)
	return mapHostingPGError(err)
}

func (r *PostgresRepository) GetFeatureList(ctx context.Context, id string) (hosting.FeatureList, error) {
	const q = `
		SELECT id, owner_reseller_id, name, is_system, features_json, created_at, updated_at
		FROM hosting_feature_lists
		WHERE id = $1
	`
	return scanFeatureList(r.querier(ctx).QueryRow(ctx, q, id))
}

// GetFeatureListForOwner enforces owner_reseller_id scoping so cross-reseller lookups return ErrNotFound.
func (r *PostgresRepository) GetFeatureListForOwner(ctx context.Context, id string, ownerResellerID *string) (hosting.FeatureList, error) {
	owner := normalizeOptionalString(ownerResellerID)
	if owner == nil {
		const q = `
			SELECT id, owner_reseller_id, name, is_system, features_json, created_at, updated_at
			FROM hosting_feature_lists
			WHERE id = $1 AND owner_reseller_id IS NULL
		`
		return scanFeatureList(r.querier(ctx).QueryRow(ctx, q, id))
	}
	const q = `
		SELECT id, owner_reseller_id, name, is_system, features_json, created_at, updated_at
		FROM hosting_feature_lists
		WHERE id = $1 AND owner_reseller_id = $2
	`
	return scanFeatureList(r.querier(ctx).QueryRow(ctx, q, id, *owner))
}

func (r *PostgresRepository) GetFeatureListByOwnerAndName(ctx context.Context, ownerResellerID *string, name string) (hosting.FeatureList, error) {
	ownerKey := "__root__"
	if owner := normalizeOptionalString(ownerResellerID); owner != nil {
		ownerKey = *owner
	}
	const q = `
		SELECT id, owner_reseller_id, name, is_system, features_json, created_at, updated_at
		FROM hosting_feature_lists
		WHERE COALESCE(owner_reseller_id, '__root__') = $1
		  AND LOWER(name) = LOWER($2)
	`
	return scanFeatureList(r.querier(ctx).QueryRow(ctx, q, ownerKey, strings.TrimSpace(name)))
}

func (r *PostgresRepository) ListFeatureListsByOwner(ctx context.Context, ownerResellerID *string) ([]hosting.FeatureList, error) {
	var (
		rows pgx.Rows
		err  error
	)
	if owner := normalizeOptionalString(ownerResellerID); owner == nil {
		const q = `
			SELECT id, owner_reseller_id, name, is_system, features_json, created_at, updated_at
			FROM hosting_feature_lists
			WHERE owner_reseller_id IS NULL
			ORDER BY is_system DESC, LOWER(name) ASC, id ASC
		`
		rows, err = r.querier(ctx).Query(ctx, q)
	} else {
		const q = `
			SELECT id, owner_reseller_id, name, is_system, features_json, created_at, updated_at
			FROM hosting_feature_lists
			WHERE owner_reseller_id = $1
			ORDER BY LOWER(name) ASC, id ASC
		`
		rows, err = r.querier(ctx).Query(ctx, q, *owner)
	}
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]hosting.FeatureList, 0)
	for rows.Next() {
		item, err := scanFeatureList(rows)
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

func (r *PostgresRepository) UpdateFeatureList(ctx context.Context, fl hosting.FeatureList) error {
	featuresJSON, err := marshalJSONObject(fl.Features)
	if err != nil {
		return err
	}
	_, updatedAt := normalizeTimestamps(fl.CreatedAt, fl.UpdatedAt)
	const q = `
		UPDATE hosting_feature_lists
		SET name = $2,
		    features_json = $3::jsonb,
		    updated_at = $4
		WHERE id = $1
	`
	tag, err := r.querier(ctx).Exec(ctx, q, fl.ID, fl.Name, string(featuresJSON), updatedAt)
	if err != nil {
		return mapHostingPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) DeleteFeatureList(ctx context.Context, id string) error {
	const q = `DELETE FROM hosting_feature_lists WHERE id = $1`
	tag, err := r.querier(ctx).Exec(ctx, q, id)
	if err != nil {
		return mapHostingDeletePGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

// --- Hosting Packages ---

const packageColumns = `
	id, owner_reseller_id, name, shared_with_resellers, feature_list_id,
	disk_quota_mb, bandwidth_quota_mb, max_inodes, cpu_millicores, memory_mb,
	io_mbps, max_processes, max_addon_domains, max_subdomains, max_parked_domains,
	max_databases, max_db_connections, max_ftp_accounts, max_cron_jobs,
	shell_access, allowed_runtimes, created_at, updated_at
`

func scanPackage(row pgx.Row) (hosting.Package, error) {
	var (
		pkg         hosting.Package
		shellAccess string
		runtimes    []string
	)
	if err := row.Scan(
		&pkg.ID,
		&pkg.OwnerResellerID,
		&pkg.Name,
		&pkg.SharedWithResellers,
		&pkg.FeatureListID,
		&pkg.DiskQuotaMB,
		&pkg.BandwidthQuotaMB,
		&pkg.MaxInodes,
		&pkg.CPUMillicores,
		&pkg.MemoryMB,
		&pkg.IOMbps,
		&pkg.MaxProcesses,
		&pkg.MaxAddonDomains,
		&pkg.MaxSubdomains,
		&pkg.MaxParkedDomains,
		&pkg.MaxDatabases,
		&pkg.MaxDBConnections,
		&pkg.MaxFTPAccounts,
		&pkg.MaxCronJobs,
		&shellAccess,
		&runtimes,
		&pkg.CreatedAt,
		&pkg.UpdatedAt,
	); err != nil {
		return hosting.Package{}, mapHostingPGError(err)
	}
	pkg.ShellAccess = hosting.ShellAccess(shellAccess)
	if len(runtimes) > 0 {
		pkg.AllowedRuntimes = runtimes
	}
	pkg.CreatedAt = pkg.CreatedAt.UTC()
	pkg.UpdatedAt = pkg.UpdatedAt.UTC()
	return pkg.Clone(), nil
}

func (r *PostgresRepository) CreatePackage(ctx context.Context, pkg hosting.Package) error {
	shell := pkg.ShellAccess
	if shell == "" {
		shell = hosting.ShellAccessDisabled
	}
	createdAt, updatedAt := normalizeTimestamps(pkg.CreatedAt, pkg.UpdatedAt)

	const q = `
		INSERT INTO hosting_packages (
			id, owner_reseller_id, name, shared_with_resellers, feature_list_id,
			disk_quota_mb, bandwidth_quota_mb, max_inodes, cpu_millicores, memory_mb,
			io_mbps, max_processes, max_addon_domains, max_subdomains, max_parked_domains,
			max_databases, max_db_connections, max_ftp_accounts, max_cron_jobs,
			shell_access, allowed_runtimes, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5,
			$6, $7, $8, $9, $10,
			$11, $12, $13, $14, $15,
			$16, $17, $18, $19,
			$20, $21, $22, $23
		)
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		pkg.ID,
		normalizeOptionalString(pkg.OwnerResellerID),
		pkg.Name,
		pkg.SharedWithResellers,
		pkg.FeatureListID,
		pkg.DiskQuotaMB,
		pkg.BandwidthQuotaMB,
		pkg.MaxInodes,
		pkg.CPUMillicores,
		pkg.MemoryMB,
		pkg.IOMbps,
		pkg.MaxProcesses,
		pkg.MaxAddonDomains,
		pkg.MaxSubdomains,
		pkg.MaxParkedDomains,
		pkg.MaxDatabases,
		pkg.MaxDBConnections,
		pkg.MaxFTPAccounts,
		pkg.MaxCronJobs,
		string(shell),
		nonNilSlice(pkg.AllowedRuntimes),
		createdAt,
		updatedAt,
	)
	return mapHostingPGError(err)
}

func (r *PostgresRepository) GetPackage(ctx context.Context, id string) (hosting.Package, error) {
	const q = `SELECT ` + packageColumns + ` FROM hosting_packages WHERE id = $1`
	return scanPackage(r.querier(ctx).QueryRow(ctx, q, id))
}

func (r *PostgresRepository) GetPackageForUpdate(ctx context.Context, id string) (hosting.Package, error) {
	const q = `SELECT ` + packageColumns + ` FROM hosting_packages WHERE id = $1 FOR UPDATE`
	return scanPackage(r.querier(ctx).QueryRow(ctx, q, id))
}

// GetPackageForOwner enforces owner_reseller_id scoping (and optional shared root package
// visibility) so cross-reseller lookups fail closed with ErrNotFound.
func (r *PostgresRepository) GetPackageForOwner(ctx context.Context, id string, ownerResellerID *string, includeShared bool) (hosting.Package, error) {
	owner := normalizeOptionalString(ownerResellerID)
	if owner == nil {
		const q = `SELECT ` + packageColumns + ` FROM hosting_packages WHERE id = $1 AND owner_reseller_id IS NULL`
		return scanPackage(r.querier(ctx).QueryRow(ctx, q, id))
	}
	if includeShared {
		const q = `
			SELECT ` + packageColumns + `
			FROM hosting_packages
			WHERE id = $1
			  AND (owner_reseller_id = $2 OR (owner_reseller_id IS NULL AND shared_with_resellers = TRUE))
		`
		return scanPackage(r.querier(ctx).QueryRow(ctx, q, id, *owner))
	}
	const q = `
		SELECT ` + packageColumns + `
		FROM hosting_packages
		WHERE id = $1 AND owner_reseller_id = $2
	`
	return scanPackage(r.querier(ctx).QueryRow(ctx, q, id, *owner))
}

func (r *PostgresRepository) ListPackagesByOwner(ctx context.Context, ownerResellerID *string, includeShared bool) ([]hosting.Package, error) {
	var (
		rows pgx.Rows
		err  error
	)
	owner := normalizeOptionalString(ownerResellerID)
	switch {
	case owner == nil:
		const q = `
			SELECT ` + packageColumns + `
			FROM hosting_packages
			WHERE owner_reseller_id IS NULL
			ORDER BY LOWER(name) ASC, id ASC
		`
		rows, err = r.querier(ctx).Query(ctx, q)
	case includeShared:
		const q = `
			SELECT ` + packageColumns + `
			FROM hosting_packages
			WHERE owner_reseller_id = $1
			   OR (owner_reseller_id IS NULL AND shared_with_resellers = TRUE)
			ORDER BY LOWER(name) ASC, id ASC
		`
		rows, err = r.querier(ctx).Query(ctx, q, *owner)
	default:
		const q = `
			SELECT ` + packageColumns + `
			FROM hosting_packages
			WHERE owner_reseller_id = $1
			ORDER BY LOWER(name) ASC, id ASC
		`
		rows, err = r.querier(ctx).Query(ctx, q, *owner)
	}
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]hosting.Package, 0)
	for rows.Next() {
		item, err := scanPackage(rows)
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

func (r *PostgresRepository) UpdatePackage(ctx context.Context, pkg hosting.Package) error {
	shell := pkg.ShellAccess
	if shell == "" {
		shell = hosting.ShellAccessDisabled
	}
	_, updatedAt := normalizeTimestamps(pkg.CreatedAt, pkg.UpdatedAt)

	const q = `
		UPDATE hosting_packages
		SET name = $2,
		    shared_with_resellers = $3,
		    feature_list_id = $4,
		    disk_quota_mb = $5,
		    bandwidth_quota_mb = $6,
		    max_inodes = $7,
		    cpu_millicores = $8,
		    memory_mb = $9,
		    io_mbps = $10,
		    max_processes = $11,
		    max_addon_domains = $12,
		    max_subdomains = $13,
		    max_parked_domains = $14,
		    max_databases = $15,
		    max_db_connections = $16,
		    max_ftp_accounts = $17,
		    max_cron_jobs = $18,
		    shell_access = $19,
		    allowed_runtimes = $20,
		    updated_at = $21
		WHERE id = $1
	`
	tag, err := r.querier(ctx).Exec(ctx, q,
		pkg.ID,
		pkg.Name,
		pkg.SharedWithResellers,
		pkg.FeatureListID,
		pkg.DiskQuotaMB,
		pkg.BandwidthQuotaMB,
		pkg.MaxInodes,
		pkg.CPUMillicores,
		pkg.MemoryMB,
		pkg.IOMbps,
		pkg.MaxProcesses,
		pkg.MaxAddonDomains,
		pkg.MaxSubdomains,
		pkg.MaxParkedDomains,
		pkg.MaxDatabases,
		pkg.MaxDBConnections,
		pkg.MaxFTPAccounts,
		pkg.MaxCronJobs,
		string(shell),
		nonNilSlice(pkg.AllowedRuntimes),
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

func (r *PostgresRepository) DeletePackage(ctx context.Context, id string) error {
	const q = `DELETE FROM hosting_packages WHERE id = $1`
	tag, err := r.querier(ctx).Exec(ctx, q, id)
	if err != nil {
		return mapHostingDeletePGError(err)
	}
	if tag.RowsAffected() == 0 {
		return hosting.ErrNotFound
	}
	return nil
}

// ListResellerIDsUsingPackage returns deterministically sorted distinct reseller IDs
// owning non-terminating child accounts assigned to packageID (for deterministic FOR UPDATE lock ordering).
func (r *PostgresRepository) ListResellerIDsUsingPackage(ctx context.Context, packageID string) ([]string, error) {
	const q = `
		SELECT DISTINCT owner_reseller_id
		FROM hosting_accounts
		WHERE package_id = $1
		  AND owner_reseller_id IS NOT NULL
		  AND is_reseller_self = FALSE
		  AND status <> 'terminating'
		ORDER BY owner_reseller_id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, packageID)
	if err != nil {
		return nil, mapHostingPGError(err)
	}
	defer rows.Close()

	out := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, mapHostingPGError(err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, mapHostingPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) ListAccountsByPackage(ctx context.Context, packageID string) ([]hosting.Account, error) {
	const q = `
		SELECT ` + accountColumns + `
		FROM hosting_accounts
		WHERE package_id = $1
		  AND status <> 'terminating'
		ORDER BY id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, packageID)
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
