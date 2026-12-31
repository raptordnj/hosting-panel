package rpc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"net/url"
	"regexp"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/jackc/pgx/v5"
)

var strictRoleRegex = regexp.MustCompile(`^addon_role_[a-z0-9][a-z0-9_]{1,47}$`)

// ProvisionedSchema describes an isolated PostgreSQL schema and least-privilege role
// provisioned for a Tier-2 out-of-process addon.
type ProvisionedSchema struct {
	AddonID    string
	SchemaName string
	RoleName   string
	Password   string
	DSN        string
}

// ExpectedRoleName derives the canonical least-privilege PostgreSQL role name
// (`addon_role_<slug>`) for addonID after strict identifier validation.
func ExpectedRoleName(addonID string) (string, error) {
	if !sdk.IsValidAddonID(addonID) {
		return "", fmt.Errorf("%w: invalid addon id %q", addons.ErrInvalidSchemaName, addonID)
	}
	role := "addon_role_" + strings.ReplaceAll(addonID, "-", "_")
	if len(role) > 63 || !strictRoleRegex.MatchString(role) {
		return "", fmt.Errorf("%w: derived role name %q failed strict addon_role_<slug> validation", addons.ErrInvalidSchemaName, role)
	}
	return role, nil
}

// SchemaProvisioner provisions isolated PostgreSQL `addon_<slug>` schemas and
// least-privilege `addon_role_<slug>` roles with zero access to `public` or sibling schemas.
type SchemaProvisioner struct {
	db      addons.TxDBExecutor
	baseDSN string
}

// NewSchemaProvisioner creates a PostgreSQL SchemaProvisioner.
// baseDSN is optional; when provided, Provision populates ProvisionedSchema.DSN
// with the role's credentials and confined search_path.
func NewSchemaProvisioner(db addons.TxDBExecutor, baseDSN string) (*SchemaProvisioner, error) {
	if db == nil {
		return nil, addons.ErrNilDB
	}
	return &SchemaProvisioner{
		db:      db,
		baseDSN: strings.TrimSpace(baseDSN),
	}, nil
}

// Provision idempotently creates the addon's isolated `addon_<slug>` schema and
// least-privilege `addon_role_<slug>` LOGIN role with a fresh random password,
// revokes all privileges on `public` and every sibling `addon_*` schema, and grants
// privileges exclusively on `addon_<slug>`.
func (p *SchemaProvisioner) Provision(ctx context.Context, addonID string) (ProvisionedSchema, error) {
	schemaName, err := addons.ExpectedSchemaName(addonID)
	if err != nil {
		return ProvisionedSchema{}, err
	}
	roleName, err := ExpectedRoleName(addonID)
	if err != nil {
		return ProvisionedSchema{}, err
	}

	password, err := generateRandomHexPassword(32)
	if err != nil {
		return ProvisionedSchema{}, fmt.Errorf("addonrpc: generate role password: %w", err)
	}

	tx, err := p.db.Begin(ctx)
	if err != nil {
		return ProvisionedSchema{}, fmt.Errorf("addonrpc: begin provision tx for %q: %w", addonID, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, provisionLockKey(addonID)); err != nil {
		return ProvisionedSchema{}, fmt.Errorf("addonrpc: acquire provision lock for %q: %w", addonID, err)
	}

	var dbName string
	if err := tx.QueryRow(ctx, `SELECT current_database()`).Scan(&dbName); err != nil {
		return ProvisionedSchema{}, fmt.Errorf("addonrpc: query current_database: %w", err)
	}

	quotedSchema := pgx.Identifier{schemaName}.Sanitize()
	quotedRole := pgx.Identifier{roleName}.Sanitize()
	quotedDB := pgx.Identifier{dbName}.Sanitize()

	// 1. Create isolated schema and revoke PUBLIC access so sibling roles cannot inspect it.
	if _, err := tx.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+quotedSchema); err != nil {
		return ProvisionedSchema{}, fmt.Errorf("addonrpc: create schema %q: %w", schemaName, err)
	}
	if _, err := tx.Exec(ctx, "REVOKE ALL ON SCHEMA "+quotedSchema+" FROM PUBLIC"); err != nil {
		return ProvisionedSchema{}, fmt.Errorf("addonrpc: revoke PUBLIC on schema %q: %w", schemaName, err)
	}

	// 2. Idempotently create or update least-privilege role (hex-only password has zero quoting ambiguity).
	var roleExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, roleName).Scan(&roleExists); err != nil {
		return ProvisionedSchema{}, fmt.Errorf("addonrpc: check role %q: %w", roleName, err)
	}
	if !roleExists {
		// Rely on PostgreSQL's least-privilege defaults (NOSUPERUSER, NOCREATEDB,
		// NOCREATEROLE, NOREPLICATION, NOBYPASSRLS) so non-superuser CREATEROLE
		// control-plane roles without CREATEDB succeed cleanly on PostgreSQL 16/17.
		createSQL := fmt.Sprintf(
			"CREATE ROLE %s LOGIN NOINHERIT PASSWORD '%s'",
			quotedRole, password,
		)
		if _, err := tx.Exec(ctx, createSQL); err != nil {
			return ProvisionedSchema{}, fmt.Errorf("addonrpc: create role %q: %w", roleName, err)
		}
	} else {
		// On PostgreSQL 16/17, non-superuser CREATEROLE accounts without CREATEDB
		// cannot specify CREATEDB/NOCREATEDB/NOSUPERUSER/NOREPLICATION/NOBYPASSRLS
		// on ALTER ROLE; rotate password & LOGIN/NOINHERIT only.
		alterSQL := fmt.Sprintf(
			"ALTER ROLE %s WITH LOGIN NOINHERIT PASSWORD '%s'",
			quotedRole, password,
		)
		if _, err := tx.Exec(ctx, alterSQL); err != nil {
			return ProvisionedSchema{}, fmt.Errorf("addonrpc: alter role %q: %w", roleName, err)
		}
	}

	// 3. Confine role search_path strictly to its own isolated schema (excluding public).
	if _, err := tx.Exec(ctx, fmt.Sprintf("ALTER ROLE %s SET search_path TO %s", quotedRole, quotedSchema)); err != nil {
		return ProvisionedSchema{}, fmt.Errorf("addonrpc: confine search_path for %q: %w", roleName, err)
	}

	// 4. Hard-revoke database CREATE and all privileges on schema public (plus CREATE on public from PUBLIC for PG14 safety).
	revokeStatements := []string{
		fmt.Sprintf("REVOKE CREATE ON DATABASE %s FROM %s", quotedDB, quotedRole),
		fmt.Sprintf("REVOKE CREATE ON SCHEMA public FROM PUBLIC"),
		fmt.Sprintf("REVOKE ALL ON SCHEMA public FROM %s", quotedRole),
		fmt.Sprintf("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %s", quotedRole),
		fmt.Sprintf("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %s", quotedRole),
		fmt.Sprintf("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM %s", quotedRole),
		fmt.Sprintf("GRANT CONNECT ON DATABASE %s TO %s", quotedDB, quotedRole),
	}
	for _, stmt := range revokeStatements {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			return ProvisionedSchema{}, fmt.Errorf("addonrpc: enforce confinement (%s): %w", stmt, err)
		}
	}

	// 5. Explicitly revoke privileges on every sibling addon_* schema.
	siblingRows, err := tx.Query(ctx, `SELECT nspname FROM pg_namespace WHERE nspname LIKE 'addon\_%' ESCAPE '\' AND nspname <> $1`, schemaName)
	if err != nil {
		return ProvisionedSchema{}, fmt.Errorf("addonrpc: list sibling addon schemas: %w", err)
	}
	var siblings []string
	for siblingRows.Next() {
		var s string
		if scanErr := siblingRows.Scan(&s); scanErr != nil {
			siblingRows.Close()
			return ProvisionedSchema{}, fmt.Errorf("addonrpc: scan sibling schema: %w", scanErr)
		}
		siblings = append(siblings, s)
	}
	siblingRows.Close()
	if err := siblingRows.Err(); err != nil {
		return ProvisionedSchema{}, fmt.Errorf("addonrpc: iterate sibling schemas: %w", err)
	}
	for _, sib := range siblings {
		qSib := pgx.Identifier{sib}.Sanitize()
		if _, err := tx.Exec(ctx, fmt.Sprintf("REVOKE ALL ON SCHEMA %s FROM %s", qSib, quotedRole)); err != nil {
			return ProvisionedSchema{}, fmt.Errorf("addonrpc: revoke sibling schema %q from %q: %w", sib, roleName, err)
		}
		if _, err := tx.Exec(ctx, fmt.Sprintf("REVOKE ALL ON ALL TABLES IN SCHEMA %s FROM %s", qSib, quotedRole)); err != nil {
			return ProvisionedSchema{}, fmt.Errorf("addonrpc: revoke sibling tables in %q from %q: %w", sib, roleName, err)
		}
		if _, err := tx.Exec(ctx, fmt.Sprintf("REVOKE ALL ON ALL SEQUENCES IN SCHEMA %s FROM %s", qSib, quotedRole)); err != nil {
			return ProvisionedSchema{}, fmt.Errorf("addonrpc: revoke sibling sequences in %q from %q: %w", sib, roleName, err)
		}
	}

	// 6. Grant least-privilege ONLY on the addon's own isolated schema.
	grantStatements := []string{
		fmt.Sprintf("GRANT USAGE, CREATE ON SCHEMA %s TO %s", quotedSchema, quotedRole),
		fmt.Sprintf("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %s TO %s", quotedSchema, quotedRole),
		fmt.Sprintf("GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA %s TO %s", quotedSchema, quotedRole),
		fmt.Sprintf("ALTER DEFAULT PRIVILEGES IN SCHEMA %s GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %s", quotedSchema, quotedRole),
		fmt.Sprintf("ALTER DEFAULT PRIVILEGES IN SCHEMA %s GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO %s", quotedSchema, quotedRole),
	}
	for _, stmt := range grantStatements {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			return ProvisionedSchema{}, fmt.Errorf("addonrpc: grant isolated schema privileges (%s): %w", stmt, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return ProvisionedSchema{}, fmt.Errorf("addonrpc: commit provision tx for %q: %w", addonID, err)
	}

	var dsn string
	if p.baseDSN != "" {
		built, dsnErr := BuildRoleDSN(p.baseDSN, roleName, password, schemaName)
		if dsnErr != nil {
			return ProvisionedSchema{}, dsnErr
		}
		dsn = built
	}

	return ProvisionedSchema{
		AddonID:    addonID,
		SchemaName: schemaName,
		RoleName:   roleName,
		Password:   password,
		DSN:        dsn,
	}, nil
}

// Deprovision revokes privileges from `addon_role_<slug>`, optionally drops `addon_<slug>`,
// and removes the role cleanly.
func (p *SchemaProvisioner) Deprovision(ctx context.Context, addonID string, dropSchema bool) error {
	schemaName, err := addons.ExpectedSchemaName(addonID)
	if err != nil {
		return err
	}
	roleName, err := ExpectedRoleName(addonID)
	if err != nil {
		return err
	}

	tx, err := p.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("addonrpc: begin deprovision tx for %q: %w", addonID, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	quotedSchema := pgx.Identifier{schemaName}.Sanitize()
	quotedRole := pgx.Identifier{roleName}.Sanitize()

	if dropSchema {
		if _, err := tx.Exec(ctx, "DROP SCHEMA IF EXISTS "+quotedSchema+" CASCADE"); err != nil {
			return fmt.Errorf("addonrpc: drop schema %q: %w", schemaName, err)
		}
	}

	var roleExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, roleName).Scan(&roleExists); err != nil {
		return fmt.Errorf("addonrpc: check role %q: %w", roleName, err)
	}
	if roleExists {
		var dbName string
		if err := tx.QueryRow(ctx, `SELECT current_database()`).Scan(&dbName); err != nil {
			return fmt.Errorf("addonrpc: query current_database: %w", err)
		}
		quotedDB := pgx.Identifier{dbName}.Sanitize()

		if !dropSchema {
			var schemaExists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)`, schemaName).Scan(&schemaExists); err != nil {
				return fmt.Errorf("addonrpc: check schema %q: %w", schemaName, err)
			}
			if schemaExists {
				revokeStmts := []string{
					fmt.Sprintf("ALTER DEFAULT PRIVILEGES IN SCHEMA %s REVOKE ALL ON TABLES FROM %s", quotedSchema, quotedRole),
					fmt.Sprintf("ALTER DEFAULT PRIVILEGES IN SCHEMA %s REVOKE ALL ON SEQUENCES FROM %s", quotedSchema, quotedRole),
					fmt.Sprintf("REVOKE ALL ON ALL TABLES IN SCHEMA %s FROM %s", quotedSchema, quotedRole),
					fmt.Sprintf("REVOKE ALL ON ALL SEQUENCES IN SCHEMA %s FROM %s", quotedSchema, quotedRole),
					fmt.Sprintf("REVOKE ALL ON SCHEMA %s FROM %s", quotedSchema, quotedRole),
				}
				for _, stmt := range revokeStmts {
					if _, err := tx.Exec(ctx, stmt); err != nil {
						return fmt.Errorf("addonrpc: revoke schema privileges (%s): %w", stmt, err)
					}
				}
			}
		}
		if _, err := tx.Exec(ctx, fmt.Sprintf("REVOKE ALL ON DATABASE %s FROM %s", quotedDB, quotedRole)); err != nil {
			return fmt.Errorf("addonrpc: revoke database privileges for %q: %w", roleName, err)
		}
		if _, err := tx.Exec(ctx, fmt.Sprintf("DROP OWNED BY %s CASCADE", quotedRole)); err != nil {
			return fmt.Errorf("addonrpc: drop owned objects for %q: %w", roleName, err)
		}
		if _, err := tx.Exec(ctx, "DROP ROLE "+quotedRole); err != nil {
			return fmt.Errorf("addonrpc: drop role %q: %w", roleName, err)
		}
	}

	return tx.Commit(ctx)
}

// BuildRoleDSN derives a PostgreSQL connection URL from baseDSN replacing credentials
// with roleName/password and pinning search_path to schemaName.
func BuildRoleDSN(baseDSN, roleName, password, schemaName string) (string, error) {
	if strings.TrimSpace(baseDSN) == "" {
		return "", errors.New("addonrpc: base DSN must not be empty")
	}
	u, err := url.Parse(strings.TrimSpace(baseDSN))
	if err != nil {
		return "", fmt.Errorf("addonrpc: parse base DSN: %w", err)
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return "", fmt.Errorf("addonrpc: unsupported DSN scheme %q", u.Scheme)
	}
	u.User = url.UserPassword(roleName, password)
	q := u.Query()
	q.Set("search_path", schemaName)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func generateRandomHexPassword(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func provisionLockKey(addonID string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("hosting-panel:addon-provision:"))
	_, _ = h.Write([]byte(addonID))
	return int64(h.Sum64() & 0x7fffffffffffffff)
}
