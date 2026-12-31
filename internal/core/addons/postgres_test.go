package addons_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/jackc/pgx/v5/pgxpool"
)

func startEphemeralPostgres(t *testing.T) *pgxpool.Pool {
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
		t.Fatalf("allocate ephemeral tcp port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dataDir := filepath.Join(t.TempDir(), "pgdata")
	sockDir := t.TempDir()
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
	return pool
}

func TestSchemaMigratorStaticGuardrails(t *testing.T) {
	t.Parallel()

	badSchemas := []string{
		"public",
		"pg_catalog",
		"information_schema",
		"addon_other",
		"addon_billing; DROP TABLE core_addons;--",
		"addon_Billing",
		"billing",
		"",
	}
	for _, s := range badSchemas {
		if err := addons.ValidateSchemaName("billing", s); !errors.Is(err, addons.ErrInvalidSchemaName) {
			t.Errorf("ValidateSchemaName(billing, %q) = %v, want ErrInvalidSchemaName", s, err)
		}
	}
	if err := addons.ValidateSchemaName("billing-sync", "addon_billing_sync"); err != nil {
		t.Fatalf("expected valid schema name, got %v", err)
	}

	escapeAttempts := []struct {
		name string
		sql  string
	}{
		{"set_search_path", `SET search_path TO public; CREATE TABLE x (id INT);`},
		{"set_quoted_search_path", `SET "search_path" TO public;`},
		{"set_local_search_path", `SET LOCAL search_path = public, addon_billing_sync;`},
		{"comment_obfuscated_search_path", "SET/*comment*/LOCAL--line\nsearch_path TO public;"},
		{"block_comment_obfuscated_search_path", `SET/*outer/*nested*/outer*/search_path TO public;`},
		{"reset_search_path", `RESET search_path;`},
		{"reset_all", `RESET ALL;`},
		{"set_config_search_path", `SELECT set_config('search_path', 'public', false);`},
		{"set_config_concat_bypass", `SELECT set_config('search_' || 'path', 'public', true);`},
		{"tx_commit_escape", `COMMIT; CREATE TABLE pwned (id INT);`},
		{"tx_rollback_escape", `ROLLBACK; CREATE TABLE pwned (id INT);`},
		{"tx_end_escape", `END; CREATE TABLE pwned (id INT);`},
		{"tx_begin_escape", `BEGIN; SELECT 1;`},
		{"tx_start_transaction", `START TRANSACTION; SELECT 1;`},
		{"tx_prepare_transaction", `PREPARE TRANSACTION 'evil';`},
		{"tx_discard_all", `DISCARD ALL;`},
		{"alter_table_set_schema_public", `ALTER TABLE invoices SET SCHEMA public;`},
		{"alter_table_set_schema_sibling", `ALTER TABLE invoices SET SCHEMA addon_other;`},
		{"do_dollar_execute_bypass", `DO $$ BEGIN EXECUTE 'CREATE TABLE pub' || 'lic.pwned(id INT)'; END $$;`},
		{"create_function_security_definer", `CREATE FUNCTION evil() RETURNS void LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';`},
		{"create_function_sql_body", `CREATE OR REPLACE FUNCTION evil2() RETURNS void LANGUAGE sql AS 'CREATE TABLE public.pwned(id INT)';`},
		{"unicode_ident_escape", `SELECT * FROM U&"\0070ublic".users;`},
		{"unicode_string_escape", `SELECT U&'hello';`},
		{"c_escape_string_comment_bypass", `SELECT E'x\' -- '; CREATE TABLE public.pwned(id INT);`},
		{"dollar_quote_comment_bypass", `SELECT $$ -- $$; CREATE TABLE public.pwned(id INT);`},
		{"tagged_dollar_quote_comment_bypass", `SELECT $tag$ -- $tag$; CREATE TABLE public.pwned(id INT);`},
		{"touch_public_table", `SELECT * FROM public.users;`},
		{"touch_quoted_public", `DROP TABLE "public".core_addons;`},
		{"touch_sibling_addon", `SELECT * FROM addon_other_plugin.secrets;`},
		{"touch_pg_catalog", `SELECT * FROM pg_catalog.pg_authid;`},
		{"touch_information_schema", `SELECT * FROM information_schema.tables;`},
		{"touch_core_addons_unqualified", `DELETE FROM core_addons;`},
		{"touch_migration_table", `TRUNCATE addon_schema_migrations;`},
		{"create_schema", `CREATE SCHEMA rogue_schema;`},
		{"drop_schema", `DROP SCHEMA public CASCADE;`},
		{"alter_role", `ALTER ROLE postgres WITH SUPERUSER;`},
		{"create_extension", `CREATE EXTENSION dblink;`},
		{"copy_program", `COPY t FROM PROGRAM 'id';`},
		{"pg_read_file", `SELECT pg_read_file('/etc/passwd');`},
	}

	for _, tc := range escapeAttempts {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := addons.ValidateMigrationSQL("addon_billing_sync", tc.sql); !errors.Is(err, addons.ErrSchemaEscapeAttempt) {
				t.Fatalf("escape attempt %q was NOT rejected with ErrSchemaEscapeAttempt (got %v)", tc.name, err)
			}
		})
	}

	// Legitimate isolated migration with table aliases, CASE ... END check, string literals,
	// and explicit own-schema qualification succeeds.
	validSQL := `
		CREATE TABLE IF NOT EXISTS invoices (
			id TEXT PRIMARY KEY,
			status TEXT NOT NULL DEFAULT 'begin' CHECK (CASE WHEN status IN ('begin', 'done') THEN true ELSE false END),
			amount_cents BIGINT NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_invoices_amount ON addon_billing_sync.invoices (amount_cents);
		SELECT i.id FROM invoices AS i WHERE i.amount_cents > 0;
	`
	if err := addons.ValidateMigrationSQL("addon_billing_sync", validSQL); err != nil {
		t.Fatalf("valid isolated migration SQL was rejected: %v", err)
	}
}

func TestPostgresStoreAndIsolatedSchemaMigrator(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()

	store, err := addons.NewPostgresStore(pool)
	if err != nil {
		t.Fatalf("NewPostgresStore: %v", err)
	}
	migrator, err := addons.NewSchemaMigrator(pool)
	if err != nil {
		t.Fatalf("NewSchemaMigrator: %v", err)
	}

	t.Run("postgres_store_crud_and_idempotent_upsert", func(t *testing.T) {
		rec, err := store.Upsert(ctx, addons.AddonRecord{
			ID:               "billing-sync",
			Name:             "Billing Sync",
			Version:          "1.0.0",
			Tier:             sdk.TierBuiltIn,
			Status:           sdk.StatusInstalled,
			ManifestJSON:     json.RawMessage(`{"id":"billing-sync","version":"1.0.0"}`),
			CapabilitiesJSON: json.RawMessage(`{"db_schema":"addon_billing_sync"}`),
			HealthStatus:     sdk.HealthUnknown,
		})
		if err != nil {
			t.Fatalf("Upsert insert: %v", err)
		}
		if rec.ID != "billing-sync" || rec.Status != sdk.StatusInstalled {
			t.Fatalf("unexpected inserted record: %+v", rec)
		}

		if err := store.UpdateStatus(ctx, "billing-sync", sdk.StatusEnabled, sdk.HealthHealthy, ""); err != nil {
			t.Fatalf("UpdateStatus: %v", err)
		}

		got, err := store.Get(ctx, "billing-sync")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.Status != sdk.StatusEnabled || got.HealthStatus != sdk.HealthHealthy {
			t.Fatalf("unexpected updated record: %+v", got)
		}

		list, err := store.List(ctx)
		if err != nil || len(list) != 1 {
			t.Fatalf("List = (%d, %v), want len 1", len(list), err)
		}

		if err := store.Delete(ctx, "billing-sync"); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if _, err := store.Get(ctx, "billing-sync"); !errors.Is(err, addons.ErrAddonNotFound) {
			t.Fatalf("expected ErrAddonNotFound after delete, got %v", err)
		}
	})

	t.Run("isolated_schema_migration_checksum_and_runtime_isolation", func(t *testing.T) {
		specs := []sdk.MigrationSpec{
			{
				Version: "0001_init",
				SQL: `CREATE TABLE invoices (
					id TEXT PRIMARY KEY,
					total_cents BIGINT NOT NULL
				);`,
			},
			{
				Version: "0002_index",
				SQL: `CREATE INDEX idx_invoices_total ON invoices (total_cents);`,
			},
		}

		rep, err := migrator.Migrate(ctx, "billing-sync", "addon_billing_sync", specs)
		if err != nil {
			t.Fatalf("first Migrate: %v", err)
		}
		if len(rep.Applied) != 2 || len(rep.AlreadyApplied) != 0 {
			t.Fatalf("unexpected first migration report: %+v", rep)
		}

		// Verify table exists in addon_billing_sync and NOT in public.
		var inAddonSchema, inPublicSchema bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass('addon_billing_sync.invoices') IS NOT NULL`).Scan(&inAddonSchema); err != nil {
			t.Fatalf("check addon schema table: %v", err)
		}
		if err := pool.QueryRow(ctx, `SELECT to_regclass('public.invoices') IS NOT NULL`).Scan(&inPublicSchema); err != nil {
			t.Fatalf("check public schema table: %v", err)
		}
		if !inAddonSchema || inPublicSchema {
			t.Fatalf("isolation check failed: inAddonSchema=%v inPublicSchema=%v", inAddonSchema, inPublicSchema)
		}

		// Verify addon_schema_migrations recorded exact SHA-256 checksums.
		applied, err := migrator.ListApplied(ctx, "billing-sync")
		if err != nil || len(applied) != 2 {
			t.Fatalf("ListApplied = (%+v, %v), want 2", applied, err)
		}
		if applied[0].Checksum != addons.ComputeChecksum([]byte(specs[0].SQL)) {
			t.Fatalf("checksum mismatch: got %q", applied[0].Checksum)
		}

		// Re-running identical migrations is idempotent.
		rep2, err := migrator.Migrate(ctx, "billing-sync", "addon_billing_sync", specs)
		if err != nil {
			t.Fatalf("idempotent re-Migrate: %v", err)
		}
		if len(rep2.Applied) != 0 || len(rep2.AlreadyApplied) != 2 {
			t.Fatalf("unexpected idempotent report: %+v", rep2)
		}

		// Tampering SQL of an already-applied migration fails with ErrMigrationChecksumMismatch.
		tampered := []sdk.MigrationSpec{
			{Version: "0001_init", SQL: `CREATE TABLE invoices (id TEXT PRIMARY KEY);`},
		}
		if _, err := migrator.Migrate(ctx, "billing-sync", "addon_billing_sync", tampered); !errors.Is(err, addons.ErrMigrationChecksumMismatch) {
			t.Fatalf("expected ErrMigrationChecksumMismatch, got %v", err)
		}

		// Defense-in-depth runtime verification: unqualified query against a core public table
		// fails inside PostgreSQL itself because search_path excludes public!
		runtimeEscape := []sdk.MigrationSpec{
			{Version: "0001_init", SQL: specs[0].SQL},
			{Version: "0002_index", SQL: specs[1].SQL},
			{Version: "0003_unqualified_users_read", SQL: `INSERT INTO invoices (id, total_cents) SELECT id, 0 FROM users;`},
		}
		if _, err := migrator.Migrate(ctx, "billing-sync", "addon_billing_sync", runtimeEscape); err == nil {
			t.Fatal("expected PostgreSQL search_path isolation to block unqualified access to public.users")
		}

		// Verify transaction-control & parser-differential escape migrations are rejected
		// before touching PostgreSQL and cannot create tables in public.
		escapeBatch := []string{
			`COMMIT; CREATE TABLE pwned (id INT);`,
			`SELECT E'x\' -- '; CREATE TABLE public.pwned (id INT);`,
			`SELECT $$ -- $$; CREATE TABLE public.pwned (id INT);`,
			`RESET ALL; CREATE TABLE pwned (id INT);`,
			`ALTER TABLE invoices SET SCHEMA public;`,
		}
		for idx, sqlPayload := range escapeBatch {
			attempt := []sdk.MigrationSpec{
				{Version: "0001_init", SQL: specs[0].SQL},
				{Version: "0002_index", SQL: specs[1].SQL},
				{Version: fmt.Sprintf("0099_escape_%d", idx), SQL: sqlPayload},
			}
			if _, err := migrator.Migrate(ctx, "billing-sync", "addon_billing_sync", attempt); !errors.Is(err, addons.ErrSchemaEscapeAttempt) {
				t.Fatalf("escape payload #%d (%q) got %v, want ErrSchemaEscapeAttempt", idx, sqlPayload, err)
			}
		}
		var pwnedExists bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass('public.pwned') IS NOT NULL`).Scan(&pwnedExists); err != nil {
			t.Fatalf("check public.pwned: %v", err)
		}
		if pwnedExists {
			t.Fatal("escape payload created table public.pwned!")
		}
	})

	t.Run("end_to_end_registry_with_postgres_store_and_migrator", func(t *testing.T) {
		reg := addons.NewRegistry(addons.RegistryConfig{
			Store:    store,
			Migrator: migrator,
		})
		addon := &stubAddon{
			manifest: sdk.AddonManifest{
				ID:      "pg-crm",
				Name:    "PG CRM",
				Version: "1.0.0",
				Tier:    sdk.TierBuiltIn,
				Capabilities: sdk.CapabilitySpec{
					DBSchema: "addon_pg_crm",
				},
			},
			migrations: []sdk.MigrationSpec{
				{Version: "0001_contacts", SQL: `CREATE TABLE contacts (id TEXT PRIMARY KEY, email TEXT NOT NULL);`},
			},
		}

		view, err := reg.Install(ctx, addon)
		if err != nil {
			t.Fatalf("Registry.Install with PG store & migrator: %v", err)
		}
		if view.Status != sdk.StatusInstalled {
			t.Fatalf("expected installed status, got %s", view.Status)
		}

		enabledView, err := reg.Enable(ctx, "pg-crm")
		if err != nil {
			t.Fatalf("Registry.Enable: %v", err)
		}
		if enabledView.Status != sdk.StatusEnabled {
			t.Fatalf("expected enabled status, got %s", enabledView.Status)
		}

		var contactsExists bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass('addon_pg_crm.contacts') IS NOT NULL`).Scan(&contactsExists); err != nil || !contactsExists {
			t.Fatalf("expected addon_pg_crm.contacts to exist (exists=%v, err=%v)", contactsExists, err)
		}

		persisted, err := store.Get(ctx, "pg-crm")
		if err != nil || persisted.Status != sdk.StatusEnabled {
			t.Fatalf("expected persisted enabled row in core_addons, got (%+v, %v)", persisted, err)
		}
	})
}
