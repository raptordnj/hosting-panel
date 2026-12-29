package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	_ applications.AppStore = (*PostgresStore)(nil)
	_ applications.TxRunner = (*TxRunner)(nil)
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

// TxRunner adapts platform db.TxManager to applications.TxRunner, propagating the active
// pgx.Tx through ctx and forwarding DeferEvict strictly post-commit.
type TxRunner struct {
	txManager db.TxManager
}

// NewTxRunner creates an applications.TxRunner backed by a PostgreSQL db.TxManager.
func NewTxRunner(txManager db.TxManager) *TxRunner {
	return &TxRunner{txManager: txManager}
}

// RunInTx executes fn inside a PostgreSQL transaction and flushes deferred cache
// invalidations strictly after Commit succeeds (discarding them on error or panic).
func (r *TxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx applications.TxContext) error) error {
	if r == nil || r.txManager == nil {
		return errors.New("applications/repo: tx manager is nil")
	}
	if fn == nil {
		return errors.New("applications/repo: transaction callback is nil")
	}
	return r.txManager.RunInTx(ctx, func(ctx context.Context, uow *db.UnitOfWork) error {
		return fn(withTx(ctx, uow.Tx()), txContextAdapter{uow: uow})
	})
}

// PostgresStore implements applications.AppStore strictly over apps_applications,
// apps_domains, apps_secrets, apps_db_engines, and apps_db_attachments tables.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore constructs a PostgreSQL-backed applications.AppStore.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) querier(ctx context.Context) (querier, error) {
	if tx := txFromContext(ctx); tx != nil {
		return tx, nil
	}
	if s == nil || s.pool == nil {
		return nil, errors.New("applications/repo: pool is nil")
	}
	return s.pool, nil
}

func (s *PostgresStore) runAtomic(ctx context.Context, fn func(q querier) error) error {
	if tx := txFromContext(ctx); tx != nil {
		return fn(tx)
	}
	if s == nil || s.pool == nil {
		return errors.New("applications/repo: pool is nil")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("applications/repo: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("applications/repo: commit tx: %w", err)
	}
	return nil
}

type appSpecMeta struct {
	TasksMaxZero bool `json:"tasks_max_zero,omitempty"`
}

func isPGCode(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}

func optionalStringArg(s *string) any {
	if s == nil || strings.TrimSpace(*s) == "" {
		return nil
	}
	return strings.TrimSpace(*s)
}

func nullableText(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return strings.TrimSpace(s)
}

func nullablePort(port int) any {
	if port == 0 {
		return nil
	}
	return port
}

func appEnvironment(stagingOf *string) string {
	if stagingOf != nil && strings.TrimSpace(*stagingOf) != "" {
		return "staging"
	}
	return "production"
}

func migrationPolicyToDB(p applications.MigrationPolicy) string {
	switch p {
	case applications.MigrationPolicyAuto:
		return "AUTO_UNSAFE"
	case applications.MigrationPolicyAutoWithSnapshot:
		return "AUTO_WITH_SNAPSHOT"
	case applications.MigrationPolicyManualOnly, "":
		return "MANUAL_ONLY"
	default:
		return string(p)
	}
}

func migrationPolicyFromDB(s string) applications.MigrationPolicy {
	switch s {
	case "AUTO_UNSAFE":
		return applications.MigrationPolicyAuto
	case "AUTO_WITH_SNAPSHOT":
		return applications.MigrationPolicyAutoWithSnapshot
	case "MANUAL_ONLY", "":
		return applications.MigrationPolicyManualOnly
	default:
		return applications.MigrationPolicy(s)
	}
}

func dbEngineTypeToDB(t applications.DBEngineType) string {
	if t == applications.DBEnginePostgres {
		return "postgresql"
	}
	return string(t)
}

func dbEngineTypeFromDB(s string) applications.DBEngineType {
	if s == "postgresql" {
		return applications.DBEnginePostgres
	}
	return applications.DBEngineType(s)
}

func resolveEnginePort(host string, engineType applications.DBEngineType) int {
	if _, portStr, err := net.SplitHostPort(strings.TrimSpace(host)); err == nil {
		if p, convErr := strconv.Atoi(portStr); convErr == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	switch engineType {
	case applications.DBEnginePostgres:
		return 5432
	case applications.DBEngineMySQL:
		return 3306
	case applications.DBEngineRedis, applications.DBEngineValkey:
		return 6379
	default:
		return 5432
	}
}

// CreateApp persists an application row and its domain bindings atomically.
func (s *PostgresStore) CreateApp(ctx context.Context, app applications.AppSpec) error {
	now := time.Now().UTC()
	createdAt := app.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = now
	}
	updatedAt := app.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}

	tasksMax := app.Resources.TasksMax
	meta := appSpecMeta{}
	if tasksMax <= 0 {
		tasksMax = 128
		meta.TasksMaxZero = true
	}
	specJSON, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("applications/repo: marshal spec_json: %w", err)
	}

	return s.runAtomic(ctx, func(q querier) error {
		_, err := q.Exec(ctx, `
			INSERT INTO apps_applications (
				id, zone_id, subzone_id, slug, name,
				runtime_provider, runtime_version, target_node_id, build_node_id,
				status, environment, parent_app_id, active_release_id, listen_port,
				cpu_millicores, memory_mb, disk_gb, tasks_max,
				migration_policy, spec_json, created_at, updated_at
			) VALUES (
				$1, $2, $3, $4, $5,
				$6, $7, $8, $9,
				$10, $11, $12, $13, $14,
				$15, $16, $17, $18,
				$19, $20, $21, $22
			)
		`,
			app.ID,
			app.ZoneID,
			optionalStringArg(app.SubzoneID),
			app.Slug,
			app.Name,
			app.ProviderID,
			app.RuntimeVersion,
			app.TargetNodeID,
			app.BuildNodeID,
			string(app.Status),
			appEnvironment(app.StagingOfAppID),
			optionalStringArg(app.StagingOfAppID),
			nullableText(app.ActiveReleaseID),
			nullablePort(app.Port),
			app.Resources.CPUMillicores,
			app.Resources.MemoryMB,
			app.Resources.DiskGB,
			tasksMax,
			migrationPolicyToDB(app.MigrationPolicy),
			specJSON,
			createdAt,
			updatedAt,
		)
		if err != nil {
			if isPGCode(err, pgCodeUniqueViolation) {
				return applications.ErrConflict
			}
			if isPGCode(err, pgCodeForeignKeyViolation) {
				return applications.ErrNotFound
			}
			return fmt.Errorf("applications/repo: insert app: %w", err)
		}

		return insertAppDomains(ctx, q, app, createdAt)
	})
}

func insertAppDomains(ctx context.Context, q querier, app applications.AppSpec, ts time.Time) error {
	primaryNorm := applications.NormalizeDomain(app.PrimaryDomain)
	for _, fqdn := range app.AllDomains() {
		id := fmt.Sprintf("dom:%s:%s", app.ID, fqdn)
		isPrimary := primaryNorm != "" && fqdn == primaryNorm
		_, err := q.Exec(ctx, `
			INSERT INTO apps_domains (id, app_id, fqdn, is_primary, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $5)
		`, id, app.ID, fqdn, isPrimary, ts)
		if err != nil {
			if isPGCode(err, pgCodeUniqueViolation) {
				return applications.ErrConflict
			}
			return fmt.Errorf("applications/repo: insert domain %q: %w", fqdn, err)
		}
	}
	return nil
}

// GetApp loads a single non-deleted application and its domain bindings.
func (s *PostgresStore) GetApp(ctx context.Context, appID string) (applications.AppSpec, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return applications.AppSpec{}, err
	}

	app, err := scanAppRow(q.QueryRow(ctx, `
		SELECT
			id, zone_id, subzone_id, slug, name,
			runtime_provider, runtime_version, target_node_id, build_node_id,
			status, parent_app_id, active_release_id, listen_port,
			cpu_millicores, memory_mb, disk_gb, tasks_max,
			migration_policy, spec_json, created_at, updated_at
		FROM apps_applications
		WHERE id = $1 AND status <> 'deleted'
	`, appID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return applications.AppSpec{}, applications.ErrNotFound
		}
		return applications.AppSpec{}, fmt.Errorf("applications/repo: get app: %w", err)
	}

	if err := loadDomainsForApps(ctx, q, []*applications.AppSpec{&app}); err != nil {
		return applications.AppSpec{}, err
	}
	return app, nil
}

// UpdateApp updates an application and replaces its bound domains atomically.
func (s *PostgresStore) UpdateApp(ctx context.Context, app applications.AppSpec) error {
	updatedAt := app.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}

	tasksMax := app.Resources.TasksMax
	meta := appSpecMeta{}
	if tasksMax <= 0 {
		tasksMax = 128
		meta.TasksMaxZero = true
	}
	specJSON, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("applications/repo: marshal spec_json: %w", err)
	}

	return s.runAtomic(ctx, func(q querier) error {
		tag, err := q.Exec(ctx, `
			UPDATE apps_applications SET
				name              = $2,
				runtime_provider  = $3,
				runtime_version   = $4,
				target_node_id    = $5,
				build_node_id     = $6,
				status            = $7,
				environment       = $8,
				parent_app_id     = $9,
				active_release_id = $10,
				listen_port       = $11,
				cpu_millicores    = $12,
				memory_mb         = $13,
				disk_gb           = $14,
				tasks_max         = $15,
				migration_policy  = $16,
				spec_json         = $17,
				updated_at        = $18
			WHERE id = $1 AND status <> 'deleted'
		`,
			app.ID,
			app.Name,
			app.ProviderID,
			app.RuntimeVersion,
			app.TargetNodeID,
			app.BuildNodeID,
			string(app.Status),
			appEnvironment(app.StagingOfAppID),
			optionalStringArg(app.StagingOfAppID),
			nullableText(app.ActiveReleaseID),
			nullablePort(app.Port),
			app.Resources.CPUMillicores,
			app.Resources.MemoryMB,
			app.Resources.DiskGB,
			tasksMax,
			migrationPolicyToDB(app.MigrationPolicy),
			specJSON,
			updatedAt,
		)
		if err != nil {
			if isPGCode(err, pgCodeUniqueViolation) {
				return applications.ErrConflict
			}
			return fmt.Errorf("applications/repo: update app: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return applications.ErrNotFound
		}

		if _, err := q.Exec(ctx, `DELETE FROM apps_domains WHERE app_id = $1`, app.ID); err != nil {
			return fmt.Errorf("applications/repo: clear domains: %w", err)
		}
		return insertAppDomains(ctx, q, app, updatedAt)
	})
}

// DeleteApp deletes an application (cascading to apps_domains, apps_secrets, and apps_db_attachments).
func (s *PostgresStore) DeleteApp(ctx context.Context, appID string) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `DELETE FROM apps_applications WHERE id = $1 AND status <> 'deleted'`, appID)
	if err != nil {
		return fmt.Errorf("applications/repo: delete app: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return applications.ErrNotFound
	}
	return nil
}

// ListAppsByScope returns all non-deleted applications strictly matching the 4-scope RBAC filter.
func (s *PostgresStore) ListAppsByScope(ctx context.Context, scope applications.ScopeFilter) ([]applications.AppSpec, error) {
	if scope.IsEmpty() {
		return []applications.AppSpec{}, nil
	}
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}

	var (
		whereClauses = []string{"status <> 'deleted'"}
		args         []any
		argIdx       = 1
	)

	if !scope.All {
		var scopeOr []string
		if len(scope.ZoneCascadeIDs) > 0 {
			scopeOr = append(scopeOr, fmt.Sprintf("zone_id = ANY($%d)", argIdx))
			args = append(args, scope.ZoneCascadeIDs)
			argIdx++
		}
		if len(scope.ZoneOnlyIDs) > 0 {
			scopeOr = append(scopeOr, fmt.Sprintf("(zone_id = ANY($%d) AND (subzone_id IS NULL OR subzone_id = ''))", argIdx))
			args = append(args, scope.ZoneOnlyIDs)
			argIdx++
		}
		if len(scope.SubzoneOnly) > 0 {
			subParts := make([]string, 0, len(scope.SubzoneOnly))
			for _, ref := range scope.SubzoneOnly {
				subParts = append(subParts, fmt.Sprintf("(zone_id = $%d AND subzone_id = $%d)", argIdx, argIdx+1))
				args = append(args, ref.ZoneID, ref.SubzoneID)
				argIdx += 2
			}
			scopeOr = append(scopeOr, "("+strings.Join(subParts, " OR ")+")")
		}
		whereClauses = append(whereClauses, "("+strings.Join(scopeOr, " OR ")+")")
	}

	query := `
		SELECT
			id, zone_id, subzone_id, slug, name,
			runtime_provider, runtime_version, target_node_id, build_node_id,
			status, parent_app_id, active_release_id, listen_port,
			cpu_millicores, memory_mb, disk_gb, tasks_max,
			migration_policy, spec_json, created_at, updated_at
		FROM apps_applications
		WHERE ` + strings.Join(whereClauses, " AND ") + `
		ORDER BY created_at ASC, id ASC
	`

	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("applications/repo: list apps by scope: %w", err)
	}
	defer rows.Close()

	apps := make([]applications.AppSpec, 0)
	for rows.Next() {
		app, err := scanAppRow(rows)
		if err != nil {
			return nil, fmt.Errorf("applications/repo: scan app: %w", err)
		}
		apps = append(apps, app)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("applications/repo: iterate apps: %w", err)
	}
	if len(apps) == 0 {
		return apps, nil
	}

	ptrs := make([]*applications.AppSpec, len(apps))
	for i := range apps {
		ptrs[i] = &apps[i]
	}
	if err := loadDomainsForApps(ctx, q, ptrs); err != nil {
		return nil, err
	}
	return apps, nil
}

// ResolveDomain resolves a normalized FQDN to its DomainRouting metadata.
func (s *PostgresStore) ResolveDomain(ctx context.Context, fqdn string) (applications.DomainRouting, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return applications.DomainRouting{}, err
	}
	norm := applications.NormalizeDomain(fqdn)
	if norm == "" {
		return applications.DomainRouting{}, applications.ErrNotFound
	}

	var (
		route     applications.DomainRouting
		subzoneID *string
		port      *int
	)
	err = q.QueryRow(ctx, `
		SELECT d.fqdn, a.id, a.zone_id, a.subzone_id, a.target_node_id, a.listen_port, a.runtime_provider
		FROM apps_domains d
		JOIN apps_applications a ON a.id = d.app_id
		WHERE d.fqdn = $1 AND a.status <> 'deleted'
	`, norm).Scan(
		&route.FQDN,
		&route.AppID,
		&route.ZoneID,
		&subzoneID,
		&route.TargetNodeID,
		&port,
		&route.ProviderID,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return applications.DomainRouting{}, applications.ErrNotFound
		}
		return applications.DomainRouting{}, fmt.Errorf("applications/repo: resolve domain: %w", err)
	}
	if subzoneID != nil && *subzoneID != "" {
		s := *subzoneID
		route.SubzoneID = &s
	}
	if port != nil {
		route.Port = *port
	}
	return route, nil
}

// ListDependentApps returns sorted IDs of active or paused apps referencing (nodeID, providerID, version).
func (s *PostgresStore) ListDependentApps(ctx context.Context, nodeID, providerID, version string) ([]string, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := q.Query(ctx, `
		SELECT id
		FROM apps_applications
		WHERE status IN ('active', 'paused')
		  AND runtime_provider = $1
		  AND runtime_version = $2
		  AND (target_node_id = $3 OR build_node_id = $3)
		ORDER BY id ASC
	`, providerID, version, nodeID)
	if err != nil {
		return nil, fmt.Errorf("applications/repo: list dependent apps: %w", err)
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("applications/repo: scan dependent app id: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("applications/repo: iterate dependent apps: %w", err)
	}
	return ids, nil
}

// UpsertSecrets stores encrypted secret ciphertexts in apps_secrets atomically.
func (s *PostgresStore) UpsertSecrets(ctx context.Context, appID string, records []applications.SecretRecord) error {
	return s.runAtomic(ctx, func(q querier) error {
		exists, err := appExists(ctx, q, appID)
		if err != nil {
			return err
		}
		if !exists {
			return applications.ErrNotFound
		}

		for _, rec := range records {
			updatedAt := rec.UpdatedAt.UTC()
			if updatedAt.IsZero() {
				updatedAt = time.Now().UTC()
			}
			ct := make([]byte, len(rec.Ciphertext))
			copy(ct, rec.Ciphertext)
			id := fmt.Sprintf("sec:%s:%s", appID, rec.Key)

			_, err := q.Exec(ctx, `
				INSERT INTO apps_secrets (
					id, app_id, key_name, ciphertext, is_secret, key_version, created_at, updated_at
				) VALUES ($1, $2, $3, $4, TRUE, 1, $5, $5)
				ON CONFLICT (app_id, key_name) DO UPDATE SET
					ciphertext = EXCLUDED.ciphertext,
					updated_at = EXCLUDED.updated_at
			`, id, appID, rec.Key, ct, updatedAt)
			if err != nil {
				return fmt.Errorf("applications/repo: upsert secret %q: %w", rec.Key, err)
			}
		}
		return nil
	})
}

// ListSecretRecords reads encrypted secret records directly from apps_secrets (never cached).
func (s *PostgresStore) ListSecretRecords(ctx context.Context, appID string) ([]applications.SecretRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}
	exists, err := appExists(ctx, q, appID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, applications.ErrNotFound
	}

	rows, err := q.Query(ctx, `
		SELECT app_id, key_name, ciphertext, updated_at
		FROM apps_secrets
		WHERE app_id = $1
		ORDER BY key_name ASC
	`, appID)
	if err != nil {
		return nil, fmt.Errorf("applications/repo: list secrets: %w", err)
	}
	defer rows.Close()

	out := make([]applications.SecretRecord, 0)
	for rows.Next() {
		var (
			rec       applications.SecretRecord
			updatedAt time.Time
		)
		if err := rows.Scan(&rec.AppID, &rec.Key, &rec.Ciphertext, &updatedAt); err != nil {
			return nil, fmt.Errorf("applications/repo: scan secret: %w", err)
		}
		rec.UpdatedAt = updatedAt.UTC()
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("applications/repo: iterate secrets: %w", err)
	}
	return out, nil
}

// CreateDBEngine registers a managed database/cache engine in apps_db_engines.
func (s *PostgresStore) CreateDBEngine(ctx context.Context, rec applications.DBEngineRecord) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	createdAt := rec.Engine.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	ct := make([]byte, len(rec.EncryptedAdminDSN))
	copy(ct, rec.EncryptedAdminDSN)

	_, err = q.Exec(ctx, `
		INSERT INTO apps_db_engines (
			id, name, engine_type, host, port, credentials_ciphertext, tls_mode, status, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, 'prefer', 'active', $7, $7)
	`,
		rec.Engine.ID,
		rec.Engine.Name,
		dbEngineTypeToDB(rec.Engine.EngineType),
		rec.Engine.Host,
		resolveEnginePort(rec.Engine.Host, rec.Engine.EngineType),
		ct,
		createdAt,
	)
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return applications.ErrConflict
		}
		return fmt.Errorf("applications/repo: create db engine: %w", err)
	}
	return nil
}

// GetDBEngine retrieves a managed DB engine record including encrypted admin credentials.
func (s *PostgresStore) GetDBEngine(ctx context.Context, engineID string) (applications.DBEngineRecord, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return applications.DBEngineRecord{}, err
	}

	var (
		rec        applications.DBEngineRecord
		engineType string
		createdAt  time.Time
	)
	err = q.QueryRow(ctx, `
		SELECT id, name, engine_type, host, credentials_ciphertext, created_at
		FROM apps_db_engines
		WHERE id = $1
	`, engineID).Scan(
		&rec.Engine.ID,
		&rec.Engine.Name,
		&engineType,
		&rec.Engine.Host,
		&rec.EncryptedAdminDSN,
		&createdAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return applications.DBEngineRecord{}, applications.ErrNotFound
		}
		return applications.DBEngineRecord{}, fmt.Errorf("applications/repo: get db engine: %w", err)
	}
	rec.Engine.EngineType = dbEngineTypeFromDB(engineType)
	rec.Engine.MaskedAdminDSN = applications.MaskedSecretValue
	rec.Engine.CreatedAt = createdAt.UTC()
	return rec, nil
}

// ListDBEngines lists all registered managed DB/cache engines with masked credentials.
func (s *PostgresStore) ListDBEngines(ctx context.Context) ([]applications.DBEngine, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := q.Query(ctx, `
		SELECT id, name, engine_type, host, created_at
		FROM apps_db_engines
		ORDER BY name ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("applications/repo: list db engines: %w", err)
	}
	defer rows.Close()

	out := make([]applications.DBEngine, 0)
	for rows.Next() {
		var (
			eng        applications.DBEngine
			engineType string
			createdAt  time.Time
		)
		if err := rows.Scan(&eng.ID, &eng.Name, &engineType, &eng.Host, &createdAt); err != nil {
			return nil, fmt.Errorf("applications/repo: scan db engine: %w", err)
		}
		eng.EngineType = dbEngineTypeFromDB(engineType)
		eng.MaskedAdminDSN = applications.MaskedSecretValue
		eng.CreatedAt = createdAt.UTC()
		out = append(out, eng)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("applications/repo: iterate db engines: %w", err)
	}
	return out, nil
}

// CreateDBAttachment attaches a logical DB/user profile to an application in apps_db_attachments.
func (s *PostgresStore) CreateDBAttachment(ctx context.Context, rec applications.DBAttachmentRecord) error {
	q, err := s.querier(ctx)
	if err != nil {
		return err
	}
	exists, err := appExists(ctx, q, rec.Attachment.AppID)
	if err != nil {
		return err
	}
	if !exists {
		return applications.ErrNotFound
	}

	createdAt := rec.Attachment.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	envVar := strings.TrimSpace(rec.Attachment.EnvPrefix)
	if envVar == "" {
		envVar = "DATABASE"
	}
	ct := make([]byte, len(rec.EncryptedDSN))
	copy(ct, rec.EncryptedDSN)

	_, err = q.Exec(ctx, `
		INSERT INTO apps_db_attachments (
			id, app_id, engine_id, database_name, username, env_var_name, connection_ciphertext, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
	`,
		rec.Attachment.ID,
		rec.Attachment.AppID,
		rec.Attachment.EngineID,
		rec.Attachment.LogicalDBName,
		rec.Attachment.DBUser,
		envVar,
		ct,
		createdAt,
	)
	if err != nil {
		if isPGCode(err, pgCodeUniqueViolation) {
			return applications.ErrConflict
		}
		if isPGCode(err, pgCodeForeignKeyViolation) {
			return applications.ErrNotFound
		}
		return fmt.Errorf("applications/repo: create db attachment: %w", err)
	}
	return nil
}

// ListDBAttachments lists masked DB/cache attachments for an application.
func (s *PostgresStore) ListDBAttachments(ctx context.Context, appID string) ([]applications.DBAttachment, error) {
	q, err := s.querier(ctx)
	if err != nil {
		return nil, err
	}
	exists, err := appExists(ctx, q, appID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, applications.ErrNotFound
	}

	rows, err := q.Query(ctx, `
		SELECT a.id, a.app_id, a.engine_id, e.engine_type, a.database_name, a.username, a.env_var_name, a.created_at
		FROM apps_db_attachments a
		JOIN apps_db_engines e ON e.id = a.engine_id
		WHERE a.app_id = $1
		ORDER BY a.created_at ASC, a.id ASC
	`, appID)
	if err != nil {
		return nil, fmt.Errorf("applications/repo: list db attachments: %w", err)
	}
	defer rows.Close()

	out := make([]applications.DBAttachment, 0)
	for rows.Next() {
		var (
			att        applications.DBAttachment
			engineType string
			createdAt  time.Time
		)
		if err := rows.Scan(
			&att.ID,
			&att.AppID,
			&att.EngineID,
			&engineType,
			&att.LogicalDBName,
			&att.DBUser,
			&att.EnvPrefix,
			&createdAt,
		); err != nil {
			return nil, fmt.Errorf("applications/repo: scan db attachment: %w", err)
		}
		att.EngineType = dbEngineTypeFromDB(engineType)
		att.MaskedDSN = applications.MaskedSecretValue
		att.CreatedAt = createdAt.UTC()
		out = append(out, att)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("applications/repo: iterate db attachments: %w", err)
	}
	return out, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanAppRow(row rowScanner) (applications.AppSpec, error) {
	var (
		app             applications.AppSpec
		subzoneID       *string
		status          string
		parentAppID     *string
		activeReleaseID *string
		listenPort      *int
		migrationPolicy string
		specJSON        []byte
		createdAt       time.Time
		updatedAt       time.Time
	)
	err := row.Scan(
		&app.ID,
		&app.ZoneID,
		&subzoneID,
		&app.Slug,
		&app.Name,
		&app.ProviderID,
		&app.RuntimeVersion,
		&app.TargetNodeID,
		&app.BuildNodeID,
		&status,
		&parentAppID,
		&activeReleaseID,
		&listenPort,
		&app.Resources.CPUMillicores,
		&app.Resources.MemoryMB,
		&app.Resources.DiskGB,
		&app.Resources.TasksMax,
		&migrationPolicy,
		&specJSON,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		return applications.AppSpec{}, err
	}
	if subzoneID != nil && *subzoneID != "" {
		s := *subzoneID
		app.SubzoneID = &s
	}
	if parentAppID != nil && *parentAppID != "" {
		s := *parentAppID
		app.StagingOfAppID = &s
	}
	if activeReleaseID != nil {
		app.ActiveReleaseID = *activeReleaseID
	}
	if listenPort != nil {
		app.Port = *listenPort
	}
	app.Status = applications.AppStatus(status)
	app.MigrationPolicy = migrationPolicyFromDB(migrationPolicy)
	app.CreatedAt = createdAt.UTC()
	app.UpdatedAt = updatedAt.UTC()

	if len(specJSON) > 0 {
		var meta appSpecMeta
		if err := json.Unmarshal(specJSON, &meta); err == nil && meta.TasksMaxZero {
			app.Resources.TasksMax = 0
		}
	}
	return app, nil
}

func loadDomainsForApps(ctx context.Context, q querier, apps []*applications.AppSpec) error {
	if len(apps) == 0 {
		return nil
	}
	ids := make([]string, len(apps))
	byID := make(map[string]*applications.AppSpec, len(apps))
	for i, app := range apps {
		ids[i] = app.ID
		byID[app.ID] = app
	}

	rows, err := q.Query(ctx, `
		SELECT app_id, fqdn, is_primary
		FROM apps_domains
		WHERE app_id = ANY($1)
		ORDER BY app_id ASC, is_primary DESC, fqdn ASC
	`, ids)
	if err != nil {
		return fmt.Errorf("applications/repo: load domains: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			appID     string
			fqdn      string
			isPrimary bool
		)
		if err := rows.Scan(&appID, &fqdn, &isPrimary); err != nil {
			return fmt.Errorf("applications/repo: scan domain: %w", err)
		}
		target := byID[appID]
		if target == nil {
			continue
		}
		if isPrimary && target.PrimaryDomain == "" {
			target.PrimaryDomain = fqdn
		} else {
			target.Domains = append(target.Domains, fqdn)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("applications/repo: iterate domains: %w", err)
	}
	return nil
}

func appExists(ctx context.Context, q querier, appID string) (bool, error) {
	var exists bool
	err := q.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM apps_applications WHERE id = $1 AND status <> 'deleted')
	`, appID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("applications/repo: check app exists: %w", err)
	}
	return exists, nil
}
