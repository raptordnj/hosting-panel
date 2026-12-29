package repo

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// directQuotaSentinelSlug is a reserved internal slug (underscore is forbidden in user slugs)
	// stored transactionally in tenancy_subzones (with ON DELETE CASCADE to tenancy_zones) to track
	// direct zone app quota reservations atomically under the parent zone's FOR UPDATE row lock.
	directQuotaSentinelSlug     = "__direct_quota__"
	directQuotaSentinelIDPrefix = "__direct_quota__:"
)

type pgTxCtxKey struct{}

// Compile-time checks ensuring PostgresRepository and PostgresTxRunner satisfy tenancy contracts.
var (
	_ tenancy.Repository = (*PostgresRepository)(nil)
	_ tenancy.TxRunner   = (*PostgresTxRunner)(nil)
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

// PostgresTxRunner implements tenancy.TxRunner over db.TxManager (*db.PgTxManager) and db.UnitOfWork,
// propagating the active pgx.Tx in context and forwarding DeferEvict strictly to uow.DeferEvict
// so cache evictions execute ONLY after PostgreSQL COMMIT succeeds.
type PostgresTxRunner struct {
	txMgr db.TxManager
}

// NewPostgresTxRunner constructs a PostgresTxRunner backed by txMgr.
func NewPostgresTxRunner(txMgr db.TxManager) *PostgresTxRunner {
	if txMgr == nil {
		panic("tenancy/repo: nil db.TxManager")
	}
	return &PostgresTxRunner{txMgr: txMgr}
}

// RunInTx executes fn inside a PostgreSQL transaction managed by db.TxManager.
func (r *PostgresTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx tenancy.Tx) error) error {
	if fn == nil {
		return fmt.Errorf("%w: transaction callback is nil", tenancy.ErrInvalidInput)
	}
	return r.txMgr.RunInTx(ctx, func(txCtx context.Context, uow *db.UnitOfWork) error {
		wrappedCtx := context.WithValue(txCtx, pgTxCtxKey{}, uow.Tx())
		return fn(wrappedCtx, uowTxAdapter{uow: uow})
	})
}

// PostgresRepository implements tenancy.Repository strictly over
// tenancy_zones, tenancy_subzones, and tenancy_role_bindings.
type PostgresRepository struct {
	pool *pgxpool.Pool
}

// NewPostgresRepository constructs a PostgreSQL-backed tenancy repository.
func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	if pool == nil {
		panic("tenancy/repo: nil pgxpool.Pool")
	}
	return &PostgresRepository{pool: pool}
}

func (r *PostgresRepository) querier(ctx context.Context) dbQuerier {
	if ctx != nil {
		if tx, ok := ctx.Value(pgTxCtxKey{}).(pgx.Tx); ok && tx != nil {
			return tx
		}
	}
	return r.pool
}

func directQuotaSentinelID(zoneID string) string {
	return directQuotaSentinelIDPrefix + zoneID
}

func validatePGQuota(q tenancy.Quota) error {
	if err := q.Validate(); err != nil {
		return err
	}
	if q.MaxApps > math.MaxInt32 || q.CPUMillicores > math.MaxInt32 || q.MemoryMB > math.MaxInt32 || q.DiskGB > math.MaxInt32 {
		return fmt.Errorf("%w: quota dimension exceeds integer range", tenancy.ErrInvalidInput)
	}
	return nil
}

func nonNilSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return in
}

func mapTenancyPGError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return tenancy.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // unique_violation
			return fmt.Errorf("%w: %s", tenancy.ErrConflict, pgErr.ConstraintName)
		case "23503": // foreign_key_violation
			return fmt.Errorf("%w: %s", tenancy.ErrNotFound, pgErr.ConstraintName)
		case "23514", "23502", "22003": // check_violation, not_null_violation, numeric_value_out_of_range
			return fmt.Errorf("%w: %s", tenancy.ErrInvalidInput, pgErr.Message)
		}
	}
	return err
}

func scanZone(row pgx.Row) (tenancy.Zone, error) {
	var (
		z      tenancy.Zone
		status string
		doms   []string
		nodes  []string
	)
	err := row.Scan(
		&z.ID,
		&z.Slug,
		&z.Name,
		&status,
		&doms,
		&nodes,
		&z.Quota.MaxApps,
		&z.Quota.CPUMillicores,
		&z.Quota.MemoryMB,
		&z.Quota.DiskGB,
		&z.CreatedAt,
		&z.UpdatedAt,
	)
	if err != nil {
		return tenancy.Zone{}, mapTenancyPGError(err)
	}
	z.Status = tenancy.Status(status)
	if len(doms) > 0 {
		z.AllowedDomains = doms
	}
	if len(nodes) > 0 {
		z.AssignedNodeIDs = nodes
	}
	z.CreatedAt = z.CreatedAt.UTC()
	z.UpdatedAt = z.UpdatedAt.UTC()
	return z.Clone(), nil
}

func scanSubzone(row pgx.Row) (tenancy.Subzone, error) {
	var (
		sz     tenancy.Subzone
		status string
		doms   []string
	)
	err := row.Scan(
		&sz.ID,
		&sz.ZoneID,
		&sz.Slug,
		&sz.Name,
		&status,
		&doms,
		&sz.Quota.MaxApps,
		&sz.Quota.CPUMillicores,
		&sz.Quota.MemoryMB,
		&sz.Quota.DiskGB,
		&sz.CreatedAt,
		&sz.UpdatedAt,
	)
	if err != nil {
		return tenancy.Subzone{}, mapTenancyPGError(err)
	}
	sz.Status = tenancy.Status(status)
	if len(doms) > 0 {
		sz.AllowedDomains = doms
	}
	sz.CreatedAt = sz.CreatedAt.UTC()
	sz.UpdatedAt = sz.UpdatedAt.UTC()
	return sz.Clone(), nil
}

func scanRoleBinding(row pgx.Row) (tenancy.RoleBinding, error) {
	var (
		b         tenancy.RoleBinding
		scopeType string
		role      string
	)
	err := row.Scan(
		&b.ID,
		&b.UserID,
		&scopeType,
		&b.ZoneID,
		&b.SubzoneID,
		&role,
		&b.CreatedAt,
	)
	if err != nil {
		return tenancy.RoleBinding{}, mapTenancyPGError(err)
	}
	b.ScopeType = tenancy.ScopeType(scopeType)
	b.Role = tenancy.Role(role)
	b.CreatedAt = b.CreatedAt.UTC()
	return b.Clone(), nil
}

// --- Zone CRUD ---

func (r *PostgresRepository) CreateZone(ctx context.Context, z tenancy.Zone) error {
	if err := validatePGQuota(z.Quota); err != nil {
		return err
	}
	status := z.Status
	if status == "" {
		status = tenancy.StatusActive
	}
	createdAt := z.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	updatedAt := z.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}

	const q = `
		INSERT INTO tenancy_zones (
			id, slug, name, status, allowed_domains, assigned_node_ids,
			max_apps, cpu_millicores, memory_mb, disk_gb, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		z.ID,
		z.Slug,
		z.Name,
		string(status),
		nonNilSlice(z.AllowedDomains),
		nonNilSlice(z.AssignedNodeIDs),
		z.Quota.MaxApps,
		z.Quota.CPUMillicores,
		z.Quota.MemoryMB,
		z.Quota.DiskGB,
		createdAt,
		updatedAt,
	)
	return mapTenancyPGError(err)
}

func (r *PostgresRepository) GetZone(ctx context.Context, id string) (tenancy.Zone, error) {
	const q = `
		SELECT id, slug, name, status, allowed_domains, assigned_node_ids,
		       max_apps, cpu_millicores, memory_mb, disk_gb, created_at, updated_at
		FROM tenancy_zones
		WHERE id = $1
	`
	return scanZone(r.querier(ctx).QueryRow(ctx, q, id))
}

// GetZoneForUpdate acquires an exclusive PostgreSQL row-level lock (SELECT ... FOR UPDATE)
// on the parent tenancy_zones row so concurrent Subzone and direct-zone quota mutations serialize cleanly.
func (r *PostgresRepository) GetZoneForUpdate(ctx context.Context, id string) (tenancy.Zone, error) {
	const q = `
		SELECT id, slug, name, status, allowed_domains, assigned_node_ids,
		       max_apps, cpu_millicores, memory_mb, disk_gb, created_at, updated_at
		FROM tenancy_zones
		WHERE id = $1
		FOR UPDATE
	`
	return scanZone(r.querier(ctx).QueryRow(ctx, q, id))
}

func (r *PostgresRepository) ListZones(ctx context.Context, filter tenancy.ScopeFilter) ([]tenancy.Zone, error) {
	if filter.IsEmpty() {
		return []tenancy.Zone{}, nil
	}

	var (
		rows pgx.Rows
		err  error
	)
	if filter.AllAccess {
		const q = `
			SELECT id, slug, name, status, allowed_domains, assigned_node_ids,
			       max_apps, cpu_millicores, memory_mb, disk_gb, created_at, updated_at
			FROM tenancy_zones
			ORDER BY slug ASC, id ASC
		`
		rows, err = r.querier(ctx).Query(ctx, q)
	} else {
		visibleIDs := make([]string, 0, len(filter.ZoneCascadeIDs)+len(filter.ZoneOnlyIDs))
		visibleIDs = append(visibleIDs, filter.ZoneCascadeIDs...)
		visibleIDs = append(visibleIDs, filter.ZoneOnlyIDs...)
		if len(visibleIDs) == 0 {
			return []tenancy.Zone{}, nil
		}
		const q = `
			SELECT id, slug, name, status, allowed_domains, assigned_node_ids,
			       max_apps, cpu_millicores, memory_mb, disk_gb, created_at, updated_at
			FROM tenancy_zones
			WHERE id = ANY($1)
			ORDER BY slug ASC, id ASC
		`
		rows, err = r.querier(ctx).Query(ctx, q, visibleIDs)
	}
	if err != nil {
		return nil, mapTenancyPGError(err)
	}
	defer rows.Close()

	out := make([]tenancy.Zone, 0)
	for rows.Next() {
		z, err := scanZone(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, z)
	}
	if err := rows.Err(); err != nil {
		return nil, mapTenancyPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) UpdateZone(ctx context.Context, z tenancy.Zone) error {
	if err := validatePGQuota(z.Quota); err != nil {
		return err
	}
	status := z.Status
	if status == "" {
		status = tenancy.StatusActive
	}
	updatedAt := z.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}

	const q = `
		UPDATE tenancy_zones
		SET slug = $2,
		    name = $3,
		    status = $4,
		    allowed_domains = $5,
		    assigned_node_ids = $6,
		    max_apps = $7,
		    cpu_millicores = $8,
		    memory_mb = $9,
		    disk_gb = $10,
		    updated_at = $11
		WHERE id = $1
	`
	tag, err := r.querier(ctx).Exec(ctx, q,
		z.ID,
		z.Slug,
		z.Name,
		string(status),
		nonNilSlice(z.AllowedDomains),
		nonNilSlice(z.AssignedNodeIDs),
		z.Quota.MaxApps,
		z.Quota.CPUMillicores,
		z.Quota.MemoryMB,
		z.Quota.DiskGB,
		updatedAt,
	)
	if err != nil {
		return mapTenancyPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return tenancy.ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) DeleteZone(ctx context.Context, id string) error {
	const q = `DELETE FROM tenancy_zones WHERE id = $1`
	tag, err := r.querier(ctx).Exec(ctx, q, id)
	if err != nil {
		return mapTenancyPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return tenancy.ErrNotFound
	}
	return nil
}

// --- Subzone CRUD ---

func (r *PostgresRepository) CreateSubzone(ctx context.Context, sz tenancy.Subzone) error {
	if sz.Slug == directQuotaSentinelSlug || strings.HasPrefix(sz.ID, directQuotaSentinelIDPrefix) {
		return fmt.Errorf("%w: reserved subzone identifier", tenancy.ErrInvalidInput)
	}
	if err := validatePGQuota(sz.Quota); err != nil {
		return err
	}
	status := sz.Status
	if status == "" {
		status = tenancy.StatusActive
	}
	createdAt := sz.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	updatedAt := sz.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}

	const q = `
		INSERT INTO tenancy_subzones (
			id, zone_id, slug, name, status, allowed_domains,
			max_apps, cpu_millicores, memory_mb, disk_gb, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		sz.ID,
		sz.ZoneID,
		sz.Slug,
		sz.Name,
		string(status),
		nonNilSlice(sz.AllowedDomains),
		sz.Quota.MaxApps,
		sz.Quota.CPUMillicores,
		sz.Quota.MemoryMB,
		sz.Quota.DiskGB,
		createdAt,
		updatedAt,
	)
	return mapTenancyPGError(err)
}

func (r *PostgresRepository) GetSubzone(ctx context.Context, id string) (tenancy.Subzone, error) {
	const q = `
		SELECT id, zone_id, slug, name, status, allowed_domains,
		       max_apps, cpu_millicores, memory_mb, disk_gb, created_at, updated_at
		FROM tenancy_subzones
		WHERE id = $1 AND slug <> $2
	`
	return scanSubzone(r.querier(ctx).QueryRow(ctx, q, id, directQuotaSentinelSlug))
}

func (r *PostgresRepository) ListSubzonesByZone(ctx context.Context, zoneID string, filter tenancy.ScopeFilter) ([]tenancy.Subzone, error) {
	var zoneExists bool
	if err := r.querier(ctx).QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tenancy_zones WHERE id = $1)`, zoneID).Scan(&zoneExists); err != nil {
		return nil, mapTenancyPGError(err)
	}
	if !zoneExists {
		return nil, tenancy.ErrNotFound
	}
	if filter.IsEmpty() {
		return []tenancy.Subzone{}, nil
	}

	var (
		rows pgx.Rows
		err  error
	)
	if filter.AllAccess || slices.Contains(filter.ZoneCascadeIDs, zoneID) {
		const q = `
			SELECT id, zone_id, slug, name, status, allowed_domains,
			       max_apps, cpu_millicores, memory_mb, disk_gb, created_at, updated_at
			FROM tenancy_subzones
			WHERE zone_id = $1 AND slug <> $2
			ORDER BY slug ASC, id ASC
		`
		rows, err = r.querier(ctx).Query(ctx, q, zoneID, directQuotaSentinelSlug)
	} else if len(filter.SubzoneOnlyIDs) > 0 {
		const q = `
			SELECT id, zone_id, slug, name, status, allowed_domains,
			       max_apps, cpu_millicores, memory_mb, disk_gb, created_at, updated_at
			FROM tenancy_subzones
			WHERE zone_id = $1 AND slug <> $2 AND id = ANY($3)
			ORDER BY slug ASC, id ASC
		`
		rows, err = r.querier(ctx).Query(ctx, q, zoneID, directQuotaSentinelSlug, filter.SubzoneOnlyIDs)
	} else {
		return []tenancy.Subzone{}, nil
	}
	if err != nil {
		return nil, mapTenancyPGError(err)
	}
	defer rows.Close()

	out := make([]tenancy.Subzone, 0)
	for rows.Next() {
		sz, err := scanSubzone(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sz)
	}
	if err := rows.Err(); err != nil {
		return nil, mapTenancyPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) ListAllSubzonesInZone(ctx context.Context, zoneID string) ([]tenancy.Subzone, error) {
	const q = `
		SELECT id, zone_id, slug, name, status, allowed_domains,
		       max_apps, cpu_millicores, memory_mb, disk_gb, created_at, updated_at
		FROM tenancy_subzones
		WHERE zone_id = $1 AND slug <> $2
		ORDER BY slug ASC, id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, zoneID, directQuotaSentinelSlug)
	if err != nil {
		return nil, mapTenancyPGError(err)
	}
	defer rows.Close()

	out := make([]tenancy.Subzone, 0)
	for rows.Next() {
		sz, err := scanSubzone(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sz)
	}
	if err := rows.Err(); err != nil {
		return nil, mapTenancyPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) UpdateSubzone(ctx context.Context, sz tenancy.Subzone) error {
	if sz.Slug == directQuotaSentinelSlug || strings.HasPrefix(sz.ID, directQuotaSentinelIDPrefix) {
		return fmt.Errorf("%w: reserved subzone identifier", tenancy.ErrInvalidInput)
	}
	if err := validatePGQuota(sz.Quota); err != nil {
		return err
	}
	status := sz.Status
	if status == "" {
		status = tenancy.StatusActive
	}
	updatedAt := sz.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}

	const q = `
		UPDATE tenancy_subzones
		SET slug = $3,
		    name = $4,
		    status = $5,
		    allowed_domains = $6,
		    max_apps = $7,
		    cpu_millicores = $8,
		    memory_mb = $9,
		    disk_gb = $10,
		    updated_at = $11
		WHERE id = $1 AND zone_id = $2 AND slug <> $12
	`
	tag, err := r.querier(ctx).Exec(ctx, q,
		sz.ID,
		sz.ZoneID,
		sz.Slug,
		sz.Name,
		string(status),
		nonNilSlice(sz.AllowedDomains),
		sz.Quota.MaxApps,
		sz.Quota.CPUMillicores,
		sz.Quota.MemoryMB,
		sz.Quota.DiskGB,
		updatedAt,
		directQuotaSentinelSlug,
	)
	if err != nil {
		return mapTenancyPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return tenancy.ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) DeleteSubzone(ctx context.Context, id string) error {
	const q = `DELETE FROM tenancy_subzones WHERE id = $1 AND slug <> $2`
	tag, err := r.querier(ctx).Exec(ctx, q, id, directQuotaSentinelSlug)
	if err != nil {
		return mapTenancyPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return tenancy.ErrNotFound
	}
	return nil
}

// --- Direct Zone Quota Usage (transactional under parent zone FOR UPDATE lock) ---

func (r *PostgresRepository) GetDirectZoneQuotaUsage(ctx context.Context, zoneID string) (tenancy.Quota, error) {
	const q = `
		SELECT max_apps, cpu_millicores, memory_mb, disk_gb
		FROM tenancy_subzones
		WHERE id = $1 AND zone_id = $2 AND slug = $3
	`
	var used tenancy.Quota
	err := r.querier(ctx).QueryRow(ctx, q, directQuotaSentinelID(zoneID), zoneID, directQuotaSentinelSlug).Scan(
		&used.MaxApps,
		&used.CPUMillicores,
		&used.MemoryMB,
		&used.DiskGB,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return tenancy.Quota{}, nil
		}
		return tenancy.Quota{}, mapTenancyPGError(err)
	}
	return used, nil
}

func (r *PostgresRepository) SetDirectZoneQuotaUsage(ctx context.Context, zoneID string, used tenancy.Quota) error {
	if err := validatePGQuota(used); err != nil {
		return err
	}
	if used == (tenancy.Quota{}) {
		var zoneExists bool
		if err := r.querier(ctx).QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tenancy_zones WHERE id = $1)`, zoneID).Scan(&zoneExists); err != nil {
			return mapTenancyPGError(err)
		}
		if !zoneExists {
			return tenancy.ErrNotFound
		}
		_, err := r.querier(ctx).Exec(ctx,
			`DELETE FROM tenancy_subzones WHERE id = $1 AND zone_id = $2 AND slug = $3`,
			directQuotaSentinelID(zoneID), zoneID, directQuotaSentinelSlug,
		)
		return mapTenancyPGError(err)
	}

	const q = `
		INSERT INTO tenancy_subzones (
			id, zone_id, slug, name, status, allowed_domains,
			max_apps, cpu_millicores, memory_mb, disk_gb, created_at, updated_at
		) VALUES ($1, $2, $3, $3, 'active', '{}', $4, $5, $6, $7, NOW(), NOW())
		ON CONFLICT (id) DO UPDATE SET
			max_apps = EXCLUDED.max_apps,
			cpu_millicores = EXCLUDED.cpu_millicores,
			memory_mb = EXCLUDED.memory_mb,
			disk_gb = EXCLUDED.disk_gb,
			updated_at = NOW()
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		directQuotaSentinelID(zoneID),
		zoneID,
		directQuotaSentinelSlug,
		used.MaxApps,
		used.CPUMillicores,
		used.MemoryMB,
		used.DiskGB,
	)
	return mapTenancyPGError(err)
}

// --- RoleBinding CRUD ---

func (r *PostgresRepository) CreateRoleBinding(ctx context.Context, b tenancy.RoleBinding) error {
	createdAt := b.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	const q = `
		INSERT INTO tenancy_role_bindings (id, user_id, scope_type, zone_id, subzone_id, role, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`
	_, err := r.querier(ctx).Exec(ctx, q,
		b.ID,
		b.UserID,
		string(b.ScopeType),
		b.ZoneID,
		b.SubzoneID,
		string(b.Role),
		createdAt,
	)
	return mapTenancyPGError(err)
}

func (r *PostgresRepository) GetRoleBinding(ctx context.Context, id string) (tenancy.RoleBinding, error) {
	const q = `
		SELECT id, user_id, scope_type, zone_id, subzone_id, role, created_at
		FROM tenancy_role_bindings
		WHERE id = $1
	`
	return scanRoleBinding(r.querier(ctx).QueryRow(ctx, q, id))
}

func (r *PostgresRepository) ListRoleBindingsByUser(ctx context.Context, userID string) ([]tenancy.RoleBinding, error) {
	const q = `
		SELECT id, user_id, scope_type, zone_id, subzone_id, role, created_at
		FROM tenancy_role_bindings
		WHERE user_id = $1
		ORDER BY id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, userID)
	if err != nil {
		return nil, mapTenancyPGError(err)
	}
	defer rows.Close()

	out := make([]tenancy.RoleBinding, 0)
	for rows.Next() {
		b, err := scanRoleBinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, mapTenancyPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) ListRoleBindings(ctx context.Context, filter tenancy.RoleBindingFilter) ([]tenancy.RoleBinding, error) {
	var (
		where []string
		args  []any
		argN  = 1
	)
	if filter.UserID != "" {
		where = append(where, fmt.Sprintf("user_id = $%d", argN))
		args = append(args, filter.UserID)
		argN++
	}
	if filter.ZoneID != "" {
		where = append(where, fmt.Sprintf("zone_id = $%d", argN))
		args = append(args, filter.ZoneID)
		argN++
	}
	if filter.SubzoneID != "" {
		where = append(where, fmt.Sprintf("subzone_id = $%d", argN))
		args = append(args, filter.SubzoneID)
	}

	var sb strings.Builder
	sb.WriteString(`SELECT id, user_id, scope_type, zone_id, subzone_id, role, created_at FROM tenancy_role_bindings`)
	if len(where) > 0 {
		sb.WriteString(" WHERE ")
		sb.WriteString(strings.Join(where, " AND "))
	}
	sb.WriteString(" ORDER BY id ASC")

	rows, err := r.querier(ctx).Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, mapTenancyPGError(err)
	}
	defer rows.Close()

	out := make([]tenancy.RoleBinding, 0)
	for rows.Next() {
		b, err := scanRoleBinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, mapTenancyPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) DeleteRoleBinding(ctx context.Context, id string) error {
	const q = `DELETE FROM tenancy_role_bindings WHERE id = $1`
	tag, err := r.querier(ctx).Exec(ctx, q, id)
	if err != nil {
		return mapTenancyPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return tenancy.ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) ListUserIDsByZone(ctx context.Context, zoneID string) ([]string, error) {
	const q = `
		SELECT DISTINCT user_id
		FROM tenancy_role_bindings
		WHERE zone_id = $1
		ORDER BY user_id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, zoneID)
	if err != nil {
		return nil, mapTenancyPGError(err)
	}
	defer rows.Close()

	out := make([]string, 0)
	for rows.Next() {
		var uid string
		if err := rows.Scan(&uid); err != nil {
			return nil, mapTenancyPGError(err)
		}
		out = append(out, uid)
	}
	if err := rows.Err(); err != nil {
		return nil, mapTenancyPGError(err)
	}
	return out, nil
}

func (r *PostgresRepository) ListUserIDsBySubzone(ctx context.Context, subzoneID string) ([]string, error) {
	const q = `
		SELECT DISTINCT user_id
		FROM tenancy_role_bindings
		WHERE subzone_id = $1
		ORDER BY user_id ASC
	`
	rows, err := r.querier(ctx).Query(ctx, q, subzoneID)
	if err != nil {
		return nil, mapTenancyPGError(err)
	}
	defer rows.Close()

	out := make([]string, 0)
	for rows.Next() {
		var uid string
		if err := rows.Scan(&uid); err != nil {
			return nil, mapTenancyPGError(err)
		}
		out = append(out, uid)
	}
	if err := rows.Err(); err != nil {
		return nil, mapTenancyPGError(err)
	}
	return out, nil
}
