package rpc_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/internal/core/addons/rpc"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func startEphemeralPG(t *testing.T) (string, *pgxpool.Pool) {
	t.Helper()

	initdbPath, err := exec.LookPath("initdb")
	if err != nil {
		t.Skipf("initdb not found in PATH: %v", err)
	}
	pgCtlPath, err := exec.LookPath("pg_ctl")
	if err != nil {
		t.Skipf("pg_ctl not found in PATH: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate ephemeral port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dataDir := filepath.Join(t.TempDir(), "pgdata")
	sockDir := shortTempDir(t)
	logFile := filepath.Join(t.TempDir(), "postgres.log")

	initCmd := exec.Command(initdbPath, "-D", dataDir, "--no-sync", "-A", "trust", "-U", "postgres")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("initdb failed: %v\n%s", err, string(out))
	}

	opts := fmt.Sprintf("-p %d -h 127.0.0.1 -k %s -F", port, sockDir)
	startCmd := exec.Command(pgCtlPath, "-D", dataDir, "-l", logFile, "-o", opts, "start")
	if out, err := startCmd.CombinedOutput(); err != nil {
		t.Fatalf("pg_ctl start failed: %v\n%s", err, string(out))
	}
	t.Cleanup(func() {
		stopCmd := exec.Command(pgCtlPath, "-D", dataDir, "-m", "immediate", "stop")
		_ = stopCmd.Run()
	})

	dsn := "postgres://postgres@127.0.0.1:" + strconv.Itoa(port) + "/postgres?sslmode=disable"
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pool, err := db.OpenPool(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPool failed: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("RunMigrations failed: %v", err)
	}
	return dsn, pool
}

func TestExpectedRoleNameValidation(t *testing.T) {
	role, err := rpc.ExpectedRoleName("docker-compose")
	if err != nil || role != "addon_role_docker_compose" {
		t.Fatalf("ExpectedRoleName(docker-compose) = (%q, %v)", role, err)
	}

	for _, bad := range []string{"", "UPPER", "bad;DROP", "a", "bad_underscore", "../evil"} {
		if _, err := rpc.ExpectedRoleName(bad); !errors.Is(err, addons.ErrInvalidSchemaName) {
			t.Errorf("ExpectedRoleName(%q) = %v, want ErrInvalidSchemaName", bad, err)
		}
	}
}

func TestSchemaProvisionerPostgresConfinement(t *testing.T) {
	baseDSN, pool := startEphemeralPG(t)
	ctx := context.Background()

	prov, err := rpc.NewSchemaProvisioner(pool, baseDSN)
	if err != nil {
		t.Fatalf("NewSchemaProvisioner: %v", err)
	}

	// Provision two separate addons to verify cross-addon isolation as well as public isolation.
	alpha, err := prov.Provision(ctx, "alpha-ext")
	if err != nil {
		t.Fatalf("Provision alpha-ext: %v", err)
	}
	if alpha.SchemaName != "addon_alpha_ext" || alpha.RoleName != "addon_role_alpha_ext" || alpha.DSN == "" {
		t.Fatalf("unexpected alpha provisioning result: %+v", alpha)
	}

	beta, err := prov.Provision(ctx, "beta-ext")
	if err != nil {
		t.Fatalf("Provision beta-ext: %v", err)
	}
	if beta.SchemaName != "addon_beta_ext" || beta.RoleName != "addon_role_beta_ext" {
		t.Fatalf("unexpected beta provisioning result: %+v", beta)
	}
	if _, err := pool.Exec(ctx, `CREATE TABLE addon_beta_ext.secrets (id TEXT PRIMARY KEY, secret TEXT NOT NULL)`); err != nil {
		t.Fatalf("seed sibling addon table: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO addon_beta_ext.secrets (id, secret) VALUES ('s1', 'top-secret')`); err != nil {
		t.Fatalf("insert sibling row: %v", err)
	}

	// Re-provision alpha idempotently after beta exists (tests sibling revoke loop + password rotation).
	alpha, err = prov.Provision(ctx, "alpha-ext")
	if err != nil {
		t.Fatalf("idempotent re-Provision alpha-ext: %v", err)
	}

	// Connect as least-privilege role addon_role_alpha_ext.
	alphaConn, err := pgx.Connect(ctx, alpha.DSN)
	if err != nil {
		t.Fatalf("connect as addon_role_alpha_ext: %v", err)
	}
	t.Cleanup(func() { _ = alphaConn.Close(context.Background()) })

	// 1. Role CAN create, insert, update, query inside its own addon_alpha_ext schema.
	if _, err := alphaConn.Exec(ctx, `CREATE TABLE items (id TEXT PRIMARY KEY, label TEXT NOT NULL)`); err != nil {
		t.Fatalf("create table in own schema: %v", err)
	}
	if _, err := alphaConn.Exec(ctx, `INSERT INTO items (id, label) VALUES ('i1', 'hello')`); err != nil {
		t.Fatalf("insert into own schema: %v", err)
	}
	var label string
	if err := alphaConn.QueryRow(ctx, `SELECT label FROM addon_alpha_ext.items WHERE id = 'i1'`).Scan(&label); err != nil || label != "hello" {
		t.Fatalf("select from own schema: label=%q err=%v", label, err)
	}

	// 2. Role MUST receive permission denied (SQLSTATE 42501) on public tables, public DDL,
	//    sibling addon schemas, and creating new schemas.
	deniedQueries := []struct {
		name string
		sql  string
	}{
		{"read_public_identity_users", `SELECT id FROM public.identity_users LIMIT 1`},
		{"read_public_identity_sessions", `SELECT id FROM public.identity_sessions LIMIT 1`},
		{"read_public_core_addons", `SELECT id FROM public.core_addons LIMIT 1`},
		{"create_in_public", `CREATE TABLE public.pwned (id INT)`},
		{"read_sibling_addon", `SELECT secret FROM addon_beta_ext.secrets LIMIT 1`},
		{"create_in_sibling_addon", `CREATE TABLE addon_beta_ext.pwned (id INT)`},
		{"create_rogue_schema", `CREATE SCHEMA rogue_schema`},
	}
	for _, tc := range deniedQueries {
		t.Run(tc.name, func(t *testing.T) {
			_, err := alphaConn.Exec(ctx, tc.sql)
			if err == nil {
				t.Fatalf("expected permission denied for %q, but query succeeded!", tc.sql)
			}
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Fatalf("expected PostgreSQL insufficient_privilege (42501) for %q, got %v", tc.sql, err)
			}
		})
	}

	// 3. Tables created by SchemaMigrator (running as postgres) inside addon_alpha_ext
	//    are automatically accessible to addon_role_alpha_ext via ALTER DEFAULT PRIVILEGES.
	migrator, err := addons.NewSchemaMigrator(pool)
	if err != nil {
		t.Fatalf("NewSchemaMigrator: %v", err)
	}
	if _, err := migrator.Migrate(ctx, "alpha-ext", "addon_alpha_ext", []sdk.MigrationSpec{
		{Version: "0001_migrated", SQL: `CREATE TABLE migrated_notes (id TEXT PRIMARY KEY, body TEXT NOT NULL);`},
	}); err != nil {
		t.Fatalf("SchemaMigrator.Migrate: %v", err)
	}
	if _, err := alphaConn.Exec(ctx, `INSERT INTO migrated_notes (id, body) VALUES ('n1', 'ok')`); err != nil {
		t.Fatalf("expected addon_role_alpha_ext to write migrated table via default privileges: %v", err)
	}

	// 4. Deprovision(dropSchema=false) cleanly drops role while preserving schema,
	//    AND Deprovision(dropSchema=false) on a pre-dropped missing schema does NOT abort the tx (25P02).
	_ = alphaConn.Close(ctx)
	if err := prov.Deprovision(ctx, "alpha-ext", false); err != nil {
		t.Fatalf("Deprovision(dropSchema=false) on existing schema: %v", err)
	}
	var alphaRoleExists, alphaSchemaExists bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'addon_role_alpha_ext')`).Scan(&alphaRoleExists); err != nil || alphaRoleExists {
		t.Fatalf("expected addon_role_alpha_ext dropped, exists=%v err=%v", alphaRoleExists, err)
	}
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'addon_alpha_ext')`).Scan(&alphaSchemaExists); err != nil || !alphaSchemaExists {
		t.Fatalf("expected addon_alpha_ext schema preserved when dropSchema=false, exists=%v err=%v", alphaSchemaExists, err)
	}

	// Now drop beta's schema directly first, then call Deprovision(dropSchema=false):
	// must NOT hit PostgreSQL 25P02 aborted-transaction error and must still drop addon_role_beta_ext!
	if _, err := pool.Exec(ctx, `DROP SCHEMA addon_beta_ext CASCADE`); err != nil {
		t.Fatalf("pre-drop addon_beta_ext: %v", err)
	}
	if err := prov.Deprovision(ctx, "beta-ext", false); err != nil {
		t.Fatalf("Deprovision(dropSchema=false) on missing schema must succeed without 25P02: %v", err)
	}
	var betaRoleExists bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'addon_role_beta_ext')`).Scan(&betaRoleExists); err != nil || betaRoleExists {
		t.Fatalf("expected addon_role_beta_ext dropped even when schema already missing, exists=%v err=%v", betaRoleExists, err)
	}

	// Clean up preserved alpha schema.
	if err := prov.Deprovision(ctx, "alpha-ext", true); err != nil {
		t.Fatalf("final Deprovision(dropSchema=true) alpha-ext: %v", err)
	}
}

func TestSchemaProvisionerNonSuperuserCreateRoleRestartIdempotency(t *testing.T) {
	dsn, superPool := startEphemeralPG(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Mirror production install.sh: non-superuser hosting_panel role with CREATEROLE owning hosting_panel DB.
	if _, err := superPool.Exec(ctx, `CREATE ROLE panel_owner LOGIN CREATEROLE PASSWORD 'panel-owner-secret'`); err != nil {
		t.Fatalf("create panel_owner role: %v", err)
	}
	if _, err := superPool.Exec(ctx, `CREATE DATABASE panel_test_db OWNER panel_owner`); err != nil {
		t.Fatalf("create panel_test_db: %v", err)
	}

	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	parsed.User = url.UserPassword("panel_owner", "panel-owner-secret")
	parsed.Path = "/panel_test_db"
	ownerDSN := parsed.String()

	ownerPool, err := db.OpenPool(ctx, ownerDSN)
	if err != nil {
		t.Fatalf("OpenPool as panel_owner: %v", err)
	}
	defer ownerPool.Close()

	if err := db.RunMigrations(ctx, ownerPool); err != nil {
		t.Fatalf("RunMigrations as panel_owner: %v", err)
	}

	prov, err := rpc.NewSchemaProvisioner(ownerPool, ownerDSN)
	if err != nil {
		t.Fatalf("NewSchemaProvisioner: %v", err)
	}

	// First boot: CREATE ROLE path.
	first, err := prov.Provision(ctx, "docker-apps")
	if err != nil {
		t.Fatalf("Provision (1st boot) as non-superuser CREATEROLE: %v", err)
	}
	// Second boot (server restart): ALTER ROLE path — previously failed on PG 16/17 with SQLSTATE 42501.
	second, err := prov.Provision(ctx, "docker-apps")
	if err != nil {
		t.Fatalf("Provision (2nd boot / restart) as non-superuser CREATEROLE: %v", err)
	}

	var rolSuper, rolRepl, rolBypassRLS, rolCreateRole, rolCreateDB bool
	if err := ownerPool.QueryRow(ctx,
		`SELECT rolsuper, rolreplication, rolbypassrls, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = $1`,
		second.RoleName,
	).Scan(&rolSuper, &rolRepl, &rolBypassRLS, &rolCreateRole, &rolCreateDB); err != nil {
		t.Fatalf("query pg_roles: %v", err)
	}
	if rolSuper || rolRepl || rolBypassRLS || rolCreateRole || rolCreateDB {
		t.Fatalf("addon role must be strictly least-privilege, got super=%v repl=%v bypassrls=%v createrole=%v createdb=%v",
			rolSuper, rolRepl, rolBypassRLS, rolCreateRole, rolCreateDB)
	}
	if first.RoleName != second.RoleName || second.DSN == "" {
		t.Fatalf("unexpected provisioned result: first=%+v second=%+v", first, second)
	}

	// Connect as addon role using rotated credentials from second boot and verify confinement.
	addonConn, err := pgx.Connect(ctx, second.DSN)
	if err != nil {
		t.Fatalf("connect as addon role after restart rotation: %v", err)
	}
	defer func() { _ = addonConn.Close(ctx) }()

	if _, err := addonConn.Exec(ctx, `CREATE TABLE addon_docker_apps.smoke (id TEXT PRIMARY KEY)`); err != nil {
		t.Fatalf("create table in own schema: %v", err)
	}
	if _, err := addonConn.Exec(ctx, `SELECT id FROM public.identity_users LIMIT 1`); err == nil {
		t.Fatal("expected permission denied on public.identity_users, succeeded")
	} else {
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("expected SQLSTATE 42501 on public.identity_users, got %v", err)
		}
	}
}
