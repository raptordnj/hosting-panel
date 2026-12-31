package db

import (
	"context"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

const migrationAdvisoryLockKey int64 = 74291834120987

const (
	// DefaultMaxConns is the default PostgreSQL connection pool cap.
	DefaultMaxConns int32 = 25
	// DefaultMinConns is the default warm idle connection floor.
	DefaultMinConns int32 = 2
	// DefaultMaxConnLifetime is the default maximum lifetime of a pooled connection.
	DefaultMaxConnLifetime = 30 * time.Minute
	// DefaultMaxConnIdleTime is the default idle timeout before recycling a connection.
	DefaultMaxConnIdleTime = 5 * time.Minute
	// DefaultHealthCheckPeriod is the default interval between pool health probes.
	DefaultHealthCheckPeriod = 30 * time.Second
	// DefaultStatementTimeout is the default PostgreSQL statement_timeout budget.
	DefaultStatementTimeout = 30 * time.Second
)

// PoolOptions configures explicit PostgreSQL pool budgets and statement timeouts.
// Zero-valued fields fall back to safe production defaults from DefaultPoolOptions().
type PoolOptions struct {
	MaxConns          int32
	MinConns          int32
	MaxConnLifetime   time.Duration
	MaxConnIdleTime   time.Duration
	HealthCheckPeriod time.Duration
	StatementTimeout  time.Duration
}

// DefaultPoolOptions returns the standard production pool budget defaults.
func DefaultPoolOptions() PoolOptions {
	return PoolOptions{
		MaxConns:          DefaultMaxConns,
		MinConns:          DefaultMinConns,
		MaxConnLifetime:   DefaultMaxConnLifetime,
		MaxConnIdleTime:   DefaultMaxConnIdleTime,
		HealthCheckPeriod: DefaultHealthCheckPeriod,
		StatementTimeout:  DefaultStatementTimeout,
	}
}

// BuildPoolConfig parses dsn and applies explicit PoolOptions with safe defaults.
func BuildPoolConfig(dsn string, opts PoolOptions) (*pgxpool.Config, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, fmt.Errorf("db: dsn must not be empty")
	}

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("db: parse dsn: %w", err)
	}

	if opts.MaxConns < 0 {
		return nil, fmt.Errorf("db: max conns must not be negative: %d", opts.MaxConns)
	}
	if opts.MinConns < 0 {
		return nil, fmt.Errorf("db: min conns must not be negative: %d", opts.MinConns)
	}

	maxConns := opts.MaxConns
	if maxConns == 0 {
		maxConns = DefaultMaxConns
	}
	minConns := opts.MinConns
	if minConns == 0 {
		minConns = DefaultMinConns
		if minConns > maxConns {
			minConns = maxConns
		}
	} else if minConns > maxConns {
		return nil, fmt.Errorf("db: min conns (%d) must not exceed max conns (%d)", minConns, maxConns)
	}

	maxConnLifetime := opts.MaxConnLifetime
	if maxConnLifetime <= 0 {
		maxConnLifetime = DefaultMaxConnLifetime
	}

	maxConnIdleTime := opts.MaxConnIdleTime
	if maxConnIdleTime <= 0 {
		maxConnIdleTime = DefaultMaxConnIdleTime
	}

	healthCheckPeriod := opts.HealthCheckPeriod
	if healthCheckPeriod <= 0 {
		healthCheckPeriod = DefaultHealthCheckPeriod
	}

	cfg.MaxConns = maxConns
	cfg.MinConns = minConns
	cfg.MaxConnLifetime = maxConnLifetime
	cfg.MaxConnIdleTime = maxConnIdleTime
	cfg.HealthCheckPeriod = healthCheckPeriod

	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	if opts.StatementTimeout > 0 {
		ms := opts.StatementTimeout.Milliseconds()
		if ms < 1 {
			ms = 1
		}
		cfg.ConnConfig.RuntimeParams["statement_timeout"] = strconv.FormatInt(ms, 10)
	} else if _, exists := cfg.ConnConfig.RuntimeParams["statement_timeout"]; !exists {
		cfg.ConnConfig.RuntimeParams["statement_timeout"] = strconv.FormatInt(DefaultStatementTimeout.Milliseconds(), 10)
	}

	return cfg, nil
}

// OpenPoolWithOptions parses dsn, applies explicit pool budgets and statement_timeout,
// opens a pgxpool.Pool, and verifies connectivity via Ping.
func OpenPoolWithOptions(ctx context.Context, dsn string, opts PoolOptions) (*pgxpool.Pool, error) {
	cfg, err := BuildPoolConfig(dsn, opts)
	if err != nil {
		return nil, err
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("db: open pool: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("db: ping database: %w", err)
	}

	return pool, nil
}

// OpenPool parses dsn, opens a pgxpool.Pool with default production budgets, and
// verifies connectivity via Ping.
func OpenPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	return OpenPoolWithOptions(ctx, dsn, DefaultPoolOptions())
}

// RunMigrations applies all embedded SQL migrations in lexicographical order
// using an idempotent schema_migrations tracking table and advisory locking.
func RunMigrations(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return fmt.Errorf("db: pool must not be nil")
	}

	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		return fmt.Errorf("db: read embedded migrations: %w", err)
	}

	var files []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		files = append(files, entry.Name())
	}
	sort.Strings(files)

	// Bootstrap schema_migrations under an advisory transaction lock.
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("db: begin migration bootstrap tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, migrationAdvisoryLockKey); err != nil {
		return fmt.Errorf("db: acquire migration lock: %w", err)
	}

	const createTrackingTable = `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)
	`
	if _, err := tx.Exec(ctx, createTrackingTable); err != nil {
		return fmt.Errorf("db: create schema_migrations table: %w", err)
	}

	for _, name := range files {
		var alreadyApplied bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, name).Scan(&alreadyApplied); err != nil {
			return fmt.Errorf("db: check migration %s: %w", name, err)
		}
		if alreadyApplied {
			continue
		}

		sqlBytes, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			return fmt.Errorf("db: read migration %s: %w", name, err)
		}

		if _, err := tx.Exec(ctx, string(sqlBytes)); err != nil {
			return fmt.Errorf("db: execute migration %s: %w", name, err)
		}

		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, name); err != nil {
			return fmt.Errorf("db: record migration %s: %w", name, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("db: commit migrations: %w", err)
	}
	return nil
}
