package migrations_test

import (
	"context"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

func startEphemeralPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()

	initdbPath, err := exec.LookPath("initdb")
	if err != nil {
		t.Fatalf("required binary initdb not found in PATH: %v", err)
	}
	pgCtlPath, err := exec.LookPath("pg_ctl")
	if err != nil {
		t.Fatalf("required binary pg_ctl not found in PATH: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate ephemeral tcp port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dataDir := filepath.Join(t.TempDir(), "pgdata")
	sockDir, err := os.MkdirTemp("/tmp", "hp-pg-*")
	if err != nil {
		t.Fatalf("create short socket dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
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
	return pool
}

func TestEmbeddedMigrationsFilesPresent(t *testing.T) {
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatalf("ReadDir(migrations.FS): %v", err)
	}
	var sqlFiles []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			sqlFiles = append(sqlFiles, e.Name())
		}
	}
	sort.Strings(sqlFiles)

	want := []string{
		"0001_initial_schema.sql",
		"0002_panel_expansion.sql",
		"0003_enterprise_core.sql",
		"0004_cpanel_reseller_accounts.sql",
	}
	if len(sqlFiles) != len(want) {
		t.Fatalf("embedded sql files = %v, want %v", sqlFiles, want)
	}
	for i := range want {
		if sqlFiles[i] != want[i] {
			t.Fatalf("embedded sql[%d] = %q, want %q", i, sqlFiles[i], want[i])
		}
	}
}

func TestRealPostgresMigrationsIdempotencyTablesAndConstraints(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()

	// 1. Apply migrations twice via db.RunMigrations and confirm idempotency + schema_migrations recording.
	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("first db.RunMigrations failed: %v", err)
	}

	readVersions := func() map[string]time.Time {
		rows, err := pool.Query(ctx, `SELECT version, applied_at FROM schema_migrations ORDER BY version`)
		if err != nil {
			t.Fatalf("query schema_migrations: %v", err)
		}
		defer rows.Close()
		out := make(map[string]time.Time)
		for rows.Next() {
			var v string
			var ts time.Time
			if err := rows.Scan(&v, &ts); err != nil {
				t.Fatalf("scan schema_migrations: %v", err)
			}
			out[v] = ts
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("rows schema_migrations: %v", err)
		}
		return out
	}

	firstVersions := readVersions()
	expectedVersions := []string{
		"0001_initial_schema.sql",
		"0002_panel_expansion.sql",
		"0003_enterprise_core.sql",
		"0004_cpanel_reseller_accounts.sql",
	}
	if len(firstVersions) != len(expectedVersions) {
		t.Fatalf("schema_migrations count = %d (%v), want %v", len(firstVersions), firstVersions, expectedVersions)
	}
	for _, v := range expectedVersions {
		if _, ok := firstVersions[v]; !ok {
			t.Fatalf("schema_migrations missing version %q", v)
		}
	}

	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("second db.RunMigrations (idempotency) failed: %v", err)
	}
	secondVersions := readVersions()
	if len(secondVersions) != len(firstVersions) {
		t.Fatalf("re-running migrations changed schema_migrations count: %d -> %d", len(firstVersions), len(secondVersions))
	}
	for _, v := range expectedVersions {
		if !secondVersions[v].Equal(firstVersions[v]) {
			t.Fatalf("re-running migrations altered applied_at for %s: %v -> %v", v, firstVersions[v], secondVersions[v])
		}
	}

	// Also verify 0002..0004 are directly re-executable (CREATE TABLE/INDEX IF NOT EXISTS).
	for _, idempotentSQL := range []string{
		"0002_panel_expansion.sql",
		"0003_enterprise_core.sql",
		"0004_cpanel_reseller_accounts.sql",
	} {
		sqlBytes, err := fs.ReadFile(migrations.FS, idempotentSQL)
		if err != nil {
			t.Fatalf("ReadFile %s: %v", idempotentSQL, err)
		}
		if _, err := pool.Exec(ctx, string(sqlBytes)); err != nil {
			t.Fatalf("direct re-execution of %s failed: %v", idempotentSQL, err)
		}
	}

	// 2. Assert all 23 initial tables (0001) and all 13 v0.3.0 expansion tables (0002) exist.
	initialTables := []string{
		"identity_users",
		"identity_sessions",
		"identity_api_tokens",
		"identity_audit_logs",
		"tenancy_zones",
		"tenancy_subzones",
		"tenancy_role_bindings",
		"nodes_hosts",
		"nodes_drift_reports",
		"runtimes_installed",
		"runtimes_compatibility_matrix",
		"apps_applications",
		"apps_domains",
		"apps_secrets",
		"apps_db_engines",
		"apps_db_attachments",
		"deployments_releases",
		"orchestrator_workflows",
		"orchestrator_workflow_steps",
		"orchestrator_dead_letters",
		"telemetry_probe_results",
		"telemetry_alert_rules",
		"telemetry_alerts",
	}
	expansionTables := []string{
		"access_accounts",
		"access_ssh_keys",
		"domains_certificates",
		"domains_redirects",
		"apps_nginx_settings",
		"cron_jobs",
		"cron_runs",
		"backup_targets",
		"backup_policies",
		"backup_snapshots",
		"security_firewall_rules",
		"security_site_rules",
		"identity_totp_factors",
	}

	enterpriseCoreTables := []string{
		"core_outbox_events",
		"core_leader_leases",
		"core_addons",
		"addon_schema_migrations",
	}

	hostingTables := []string{
		"hosting_acl_lists",
		"hosting_resellers",
		"hosting_feature_lists",
		"hosting_packages",
		"hosting_accounts",
		"hosting_domains",
		"hosting_domain_env_vars",
		"hosting_domain_redirects",
		"hosting_domain_security_rules",
		"hosting_claimed_root_domains",
		"hosting_databases",
		"hosting_db_users",
		"hosting_db_privileges",
		"hosting_ftp_accounts",
		"hosting_cron_jobs",
		"hosting_account_backups",
		"hosting_account_usage",
	}

	assertTableExists := func(tbl string) {
		t.Helper()
		var exists bool
		err := pool.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = $1)`,
			tbl,
		).Scan(&exists)
		if err != nil || !exists {
			t.Fatalf("expected table %q in public schema (exists=%v, err=%v)", tbl, exists, err)
		}
	}

	for _, tbl := range initialTables {
		assertTableExists(tbl)
	}
	for _, tbl := range expansionTables {
		assertTableExists(tbl)
	}
	for _, tbl := range enterpriseCoreTables {
		assertTableExists(tbl)
	}
	for _, tbl := range hostingTables {
		assertTableExists(tbl)
	}
	assertTableExists("schema_migrations")

	// 3. Verify FK cascades, restrictions, set-nulls, unique constraints, and check constraints.
	t.Run("identity_users cascades to sessions, api_tokens, and identity_totp_factors", func(t *testing.T) {
		mustExec(t, ctx, pool, `INSERT INTO identity_users (id, email, password_hash) VALUES ('u1', 'alice@example.com', 'hash')`)
		mustFail(t, ctx, pool, `INSERT INTO identity_users (id, email, password_hash) VALUES ('u2', 'alice@example.com', 'hash')`, "duplicate user email")

		mustExec(t, ctx, pool, `INSERT INTO identity_sessions (id, user_id, token_hash, csrf_token, expires_at) VALUES ('sess1', 'u1', 'tokhash1', 'csrf1', NOW() + INTERVAL '1 hour')`)
		mustExec(t, ctx, pool, `INSERT INTO identity_api_tokens (id, user_id, name, token_hash) VALUES ('tok1', 'u1', 'ci', 'apihash1')`)
		mustExec(t, ctx, pool, `INSERT INTO identity_totp_factors (user_id, secret_ciphertext, enabled) VALUES ('u1', '\xdeadbeef'::bytea, TRUE)`)

		mustExec(t, ctx, pool, `DELETE FROM identity_users WHERE id = 'u1'`)
		assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM identity_sessions WHERE user_id = 'u1'`, 0)
		assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM identity_api_tokens WHERE user_id = 'u1'`, 0)
		assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM identity_totp_factors WHERE user_id = 'u1'`, 0)
	})

	t.Run("tenancy_zones cascades and composite subzone FK rejects cross-zone binding", func(t *testing.T) {
		mustExec(t, ctx, pool, `INSERT INTO tenancy_zones (id, slug, name) VALUES ('z1', 'zone-a', 'Zone A'), ('z2', 'zone-b', 'Zone B')`)
		mustExec(t, ctx, pool, `INSERT INTO tenancy_subzones (id, zone_id, slug, name) VALUES ('s1', 'z1', 'sub-a', 'Sub A')`)
		mustFail(t, ctx, pool, `INSERT INTO tenancy_subzones (id, zone_id, slug, name) VALUES ('s1_dup', 'z1', 'sub-a', 'Dup')`, "duplicate (zone_id, slug)")

		// Cross-zone subzone reference must fail composite FK (subzone_id, zone_id).
		mustFail(t, ctx, pool, `INSERT INTO tenancy_role_bindings (id, user_id, scope_type, zone_id, subzone_id, role) VALUES ('rb_bad', 'u9', 'subzone_only', 'z2', 's1', 'viewer')`, "cross-zone subzone FK")

		mustExec(t, ctx, pool, `INSERT INTO tenancy_role_bindings (id, user_id, scope_type, zone_id, subzone_id, role) VALUES ('rb_ok', 'u9', 'subzone_only', 'z1', 's1', 'viewer')`)
		mustExec(t, ctx, pool, `DELETE FROM tenancy_zones WHERE id = 'z1'`)
		assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM tenancy_subzones WHERE zone_id = 'z1'`, 0)
		assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM tenancy_role_bindings WHERE id = 'rb_ok'`, 0)
	})

	t.Run("apps_applications cascades to domains, secrets, db_attachments, apps_nginx_settings and sets parent_app_id null", func(t *testing.T) {
		mustExec(t, ctx, pool, `INSERT INTO apps_applications (id, zone_id, slug, name, runtime_provider, target_node_id, build_node_id) VALUES ('app_parent', 'z2', 'web', 'Web', 'go', 'n1', 'n1')`)
		// Unique slug index handles NULL subzone_id via COALESCE(subzone_id, '').
		mustFail(t, ctx, pool, `INSERT INTO apps_applications (id, zone_id, slug, name, runtime_provider, target_node_id, build_node_id) VALUES ('app_dup', 'z2', 'web', 'Web Dup', 'go', 'n1', 'n1')`, "duplicate app slug with null subzone")

		mustExec(t, ctx, pool, `INSERT INTO apps_applications (id, zone_id, slug, name, runtime_provider, target_node_id, build_node_id, environment, parent_app_id) VALUES ('app_stg', 'z2', 'web-stg', 'Web Staging', 'go', 'n1', 'n1', 'staging', 'app_parent')`)
		mustExec(t, ctx, pool, `INSERT INTO apps_domains (id, app_id, fqdn) VALUES ('dom1', 'app_parent', 'web.example.com')`)
		mustExec(t, ctx, pool, `INSERT INTO apps_secrets (id, app_id, key_name, ciphertext) VALUES ('sec1', 'app_parent', 'API_KEY', '\x0102'::bytea)`)
		mustExec(t, ctx, pool, `INSERT INTO apps_db_engines (id, name, engine_type, host, port, credentials_ciphertext) VALUES ('eng1', 'pg-main', 'postgresql', '127.0.0.1', 5432, '\x01'::bytea)`)
		mustExec(t, ctx, pool, `INSERT INTO apps_db_attachments (id, app_id, engine_id, database_name, username, connection_ciphertext) VALUES ('att1', 'app_parent', 'eng1', 'webdb', 'webu', '\x02'::bytea)`)
		mustExec(t, ctx, pool, `INSERT INTO apps_nginx_settings (app_id, client_max_body_mb) VALUES ('app_parent', 128)`)
		mustFail(t, ctx, pool, `INSERT INTO apps_nginx_settings (app_id, client_max_body_mb) VALUES ('app_stg', 0)`, "client_max_body_mb > 0 check")

		// ON DELETE RESTRICT on apps_db_engines while attached.
		mustFail(t, ctx, pool, `DELETE FROM apps_db_engines WHERE id = 'eng1'`, "db engine ON DELETE RESTRICT")

		// Deleting parent app cascades to domains, secrets, db_attachments, nginx_settings and nulls staging parent_app_id.
		mustExec(t, ctx, pool, `DELETE FROM apps_applications WHERE id = 'app_parent'`)
		assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM apps_domains WHERE app_id = 'app_parent'`, 0)
		assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM apps_secrets WHERE app_id = 'app_parent'`, 0)
		assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM apps_db_attachments WHERE app_id = 'app_parent'`, 0)
		assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM apps_nginx_settings WHERE app_id = 'app_parent'`, 0)

		var parentID *string
		if err := pool.QueryRow(ctx, `SELECT parent_app_id FROM apps_applications WHERE id = 'app_stg'`).Scan(&parentID); err != nil {
			t.Fatalf("query staging parent_app_id: %v", err)
		}
		if parentID != nil {
			t.Fatalf("expected staging parent_app_id to be NULL after parent delete, got %q", *parentID)
		}
	})

	t.Run("nodes_hosts and orchestrator_workflows cascades and unique constraints", func(t *testing.T) {
		mustExec(t, ctx, pool, `INSERT INTO nodes_hosts (id, name, address) VALUES ('nh1', 'node-01', '10.0.0.1:9443')`)
		mustExec(t, ctx, pool, `INSERT INTO nodes_drift_reports (id, node_id, asset_path, drift_type) VALUES ('dr1', 'nh1', '/etc/nginx/a.conf', 'CHECKSUM_MISMATCH')`)
		mustExec(t, ctx, pool, `DELETE FROM nodes_hosts WHERE id = 'nh1'`)
		assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM nodes_drift_reports WHERE node_id = 'nh1'`, 0)

		mustExec(t, ctx, pool, `INSERT INTO orchestrator_workflows (id, workflow_type, idempotency_key) VALUES ('wf1', 'DEPLOY_APP', 'idem-unique-1')`)
		mustFail(t, ctx, pool, `INSERT INTO orchestrator_workflows (id, workflow_type, idempotency_key) VALUES ('wf2', 'DEPLOY_APP', 'idem-unique-1')`, "duplicate workflow idempotency_key")
		mustExec(t, ctx, pool, `INSERT INTO orchestrator_workflow_steps (id, workflow_id, stage_name, attempt) VALUES ('st1', 'wf1', 'build', 1)`)
		mustExec(t, ctx, pool, `INSERT INTO orchestrator_dead_letters (id, workflow_id, stream_name, message_id, reason) VALUES ('dlq1', 'wf1', 'panel:workflows:v1', '1-0', 'timeout')`)

		mustExec(t, ctx, pool, `DELETE FROM orchestrator_workflows WHERE id = 'wf1'`)
		assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM orchestrator_workflow_steps WHERE workflow_id = 'wf1'`, 0)
		var dlqWF *string
		if err := pool.QueryRow(ctx, `SELECT workflow_id FROM orchestrator_dead_letters WHERE id = 'dlq1'`).Scan(&dlqWF); err != nil {
			t.Fatalf("query dead_letter workflow_id: %v", err)
		}
		if dlqWF != nil {
			t.Fatalf("expected dead_letter workflow_id to be NULL after workflow delete, got %q", *dlqWF)
		}
	})

	t.Run("v0.3.0 access_accounts -> access_ssh_keys cascade and uniques", func(t *testing.T) {
		mustExec(t, ctx, pool, `INSERT INTO access_accounts (id, app_id, username, protocol) VALUES ('acc1', 'app1', 'deploy', 'sftp')`)
		mustFail(t, ctx, pool, `INSERT INTO access_accounts (id, app_id, username, protocol) VALUES ('acc2', 'app1', 'deploy', 'ssh')`, "duplicate (app_id, username)")
		mustFail(t, ctx, pool, `INSERT INTO access_accounts (id, app_id, username, protocol) VALUES ('acc3', 'app1', 'badproto', 'telnet')`, "invalid protocol check")
		mustFail(t, ctx, pool, `INSERT INTO access_accounts (id, app_id, username, ip_allowlist) VALUES ('acc4', 'app1', 'badjson', '{}'::jsonb)`, "ip_allowlist must be json array")

		mustExec(t, ctx, pool, `INSERT INTO access_ssh_keys (id, account_id, app_id, public_key, fingerprint_sha256) VALUES ('key1', 'acc1', 'app1', 'ssh-ed25519 AAAA', 'SHA256:abc')`)
		mustFail(t, ctx, pool, `INSERT INTO access_ssh_keys (id, account_id, app_id, public_key, fingerprint_sha256) VALUES ('key2', 'acc1', 'app1', 'ssh-ed25519 BBBB', 'SHA256:abc')`, "duplicate (account_id, fingerprint_sha256)")

		mustExec(t, ctx, pool, `DELETE FROM access_accounts WHERE id = 'acc1'`)
		assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM access_ssh_keys WHERE account_id = 'acc1'`, 0)
	})

	t.Run("v0.3.0 domains_certificates and domains_redirects uniques and checks", func(t *testing.T) {
		mustExec(t, ctx, pool, `INSERT INTO domains_certificates (id, app_id, domain, status) VALUES ('cert1', 'app1', 'a.example.com', 'active')`)
		mustFail(t, ctx, pool, `INSERT INTO domains_certificates (id, app_id, domain, status) VALUES ('cert2', 'app1', 'a.example.com', 'pending')`, "duplicate (app_id, domain)")
		mustFail(t, ctx, pool, `INSERT INTO domains_certificates (id, app_id, domain, status) VALUES ('cert3', 'app1', 'b.example.com', 'bogus')`, "invalid cert status")

		mustExec(t, ctx, pool, `INSERT INTO domains_redirects (id, app_id, source_host, source_path, target_url, status_code) VALUES ('red1', 'app1', 'a.example.com', '/old', 'https://a.example.com/new', 301)`)
		mustFail(t, ctx, pool, `INSERT INTO domains_redirects (id, app_id, source_host, source_path, target_url, status_code) VALUES ('red2', 'app1', 'a.example.com', '/old', 'https://a.example.com/other', 302)`, "duplicate (app_id, source_host, source_path)")
		mustFail(t, ctx, pool, `INSERT INTO domains_redirects (id, app_id, source_host, source_path, target_url, status_code) VALUES ('red3', 'app1', 'a.example.com', '/bad', 'https://a.example.com/x', 200)`, "invalid redirect status_code")
	})

	t.Run("v0.3.0 cron_jobs -> cron_runs cascade and checks", func(t *testing.T) {
		mustExec(t, ctx, pool, `INSERT INTO cron_jobs (id, app_id, name, schedule, command_argv) VALUES ('cj1', 'app1', 'nightly', '0 0 * * *', '["/usr/bin/php","artisan"]'::jsonb)`)
		mustFail(t, ctx, pool, `INSERT INTO cron_jobs (id, app_id, name, schedule, timeout_seconds) VALUES ('cj2', 'app1', 'bad', '@daily', 0)`, "timeout_seconds > 0 check")
		mustFail(t, ctx, pool, `INSERT INTO cron_jobs (id, app_id, name, schedule, command_argv) VALUES ('cj3', 'app1', 'badargv', '@daily', '"not-array"'::jsonb)`, "command_argv json array check")

		mustExec(t, ctx, pool, `INSERT INTO cron_runs (id, job_id, app_id, exit_code) VALUES ('cr1', 'cj1', 'app1', 0)`)
		mustExec(t, ctx, pool, `DELETE FROM cron_jobs WHERE id = 'cj1'`)
		assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM cron_runs WHERE job_id = 'cj1'`, 0)
	})

	t.Run("v0.3.0 backup_targets RESTRICT on policies and SET NULL on snapshots", func(t *testing.T) {
		mustExec(t, ctx, pool, `INSERT INTO backup_targets (id, name, kind, config_ciphertext) VALUES ('bt1', 'local-1', 'local', '\x01'::bytea)`)
		mustFail(t, ctx, pool, `INSERT INTO backup_targets (id, name, kind, config_ciphertext) VALUES ('bt2', 'local-1', 's3', '\x01'::bytea)`, "duplicate backup_targets.name")
		mustFail(t, ctx, pool, `INSERT INTO backup_targets (id, name, kind, config_ciphertext) VALUES ('bt3', 'bad-kind', 'ftp', '\x01'::bytea)`, "invalid backup target kind")

		mustExec(t, ctx, pool, `INSERT INTO backup_policies (id, app_id, target_id, schedule, retention_count) VALUES ('bp1', 'app1', 'bt1', '@daily', 7)`)
		mustFail(t, ctx, pool, `INSERT INTO backup_policies (id, app_id, target_id, schedule, retention_count) VALUES ('bp2', 'app1', 'bt1', '@daily', 0)`, "retention_count > 0 check")

		mustExec(t, ctx, pool, `INSERT INTO backup_snapshots (id, app_id, policy_id, target_id, status, size_bytes) VALUES ('bs1', 'app1', 'bp1', 'bt1', 'completed', 1024)`)
		mustFail(t, ctx, pool, `INSERT INTO backup_snapshots (id, app_id, status, size_bytes) VALUES ('bs2', 'app1', 'completed', -1)`, "size_bytes >= 0 check")

		// Deleting backup_target while referenced by backup_policies must fail (ON DELETE RESTRICT).
		mustFail(t, ctx, pool, `DELETE FROM backup_targets WHERE id = 'bt1'`, "backup_targets ON DELETE RESTRICT")

		// Deleting policy sets backup_snapshots.policy_id = NULL (ON DELETE SET NULL).
		mustExec(t, ctx, pool, `DELETE FROM backup_policies WHERE id = 'bp1'`)
		var snapPolicyID, snapTargetID *string
		if err := pool.QueryRow(ctx, `SELECT policy_id, target_id FROM backup_snapshots WHERE id = 'bs1'`).Scan(&snapPolicyID, &snapTargetID); err != nil {
			t.Fatalf("query snapshot after policy delete: %v", err)
		}
		if snapPolicyID != nil || snapTargetID == nil || *snapTargetID != "bt1" {
			t.Fatalf("expected policy_id=NULL and target_id=bt1, got policy=%v target=%v", snapPolicyID, snapTargetID)
		}

		// Now target can be deleted and sets backup_snapshots.target_id = NULL (ON DELETE SET NULL).
		mustExec(t, ctx, pool, `DELETE FROM backup_targets WHERE id = 'bt1'`)
		if err := pool.QueryRow(ctx, `SELECT target_id FROM backup_snapshots WHERE id = 'bs1'`).Scan(&snapTargetID); err != nil {
			t.Fatalf("query snapshot after target delete: %v", err)
		}
		if snapTargetID != nil {
			t.Fatalf("expected target_id=NULL after target delete, got %q", *snapTargetID)
		}
	})

	t.Run("v0.3.0 security_firewall_rules and security_site_rules checks", func(t *testing.T) {
		mustExec(t, ctx, pool, `INSERT INTO security_firewall_rules (id, node_id, direction, action, protocol, port_range) VALUES ('fw1', 'n1', 'in', 'allow', 'tcp', '443')`)
		mustFail(t, ctx, pool, `INSERT INTO security_firewall_rules (id, node_id, direction, action, protocol) VALUES ('fw2', 'n1', 'sideways', 'allow', 'tcp')`, "invalid firewall direction")
		mustFail(t, ctx, pool, `INSERT INTO security_firewall_rules (id, node_id, direction, action, protocol) VALUES ('fw3', 'n1', 'in', 'drop_it', 'tcp')`, "invalid firewall action")

		mustExec(t, ctx, pool, `INSERT INTO security_site_rules (id, app_id, kind, value_ciphertext) VALUES ('sr1', 'app1', 'ip_allow', '\x01'::bytea)`)
		mustFail(t, ctx, pool, `INSERT INTO security_site_rules (id, app_id, kind, value_ciphertext) VALUES ('sr2', 'app1', 'waf_magic', '\x01'::bytea)`, "invalid site rule kind")
	})

	t.Run("0003 core_outbox_events constraints, partial unique idempotency index, and pending scan index", func(t *testing.T) {
		// Verify required indexes exist with expected properties.
		var idempIdxDef string
		if err := pool.QueryRow(ctx,
			`SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'core_outbox_events' AND indexname = 'idx_core_outbox_events_idempotency_key'`,
		).Scan(&idempIdxDef); err != nil {
			t.Fatalf("expected idx_core_outbox_events_idempotency_key to exist: %v", err)
		}
		if !strings.Contains(strings.ToUpper(idempIdxDef), "UNIQUE") || !strings.Contains(idempIdxDef, "WHERE") {
			t.Fatalf("expected partial unique index on idempotency_key, got: %s", idempIdxDef)
		}

		var scanIdxDef string
		if err := pool.QueryRow(ctx,
			`SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'core_outbox_events' AND indexname = 'idx_core_outbox_events_pending_scan'`,
		).Scan(&scanIdxDef); err != nil {
			t.Fatalf("expected idx_core_outbox_events_pending_scan to exist: %v", err)
		}
		for _, col := range []string{"status", "available_at", "created_at"} {
			if !strings.Contains(scanIdxDef, col) {
				t.Fatalf("expected pending scan index to contain %q, got: %s", col, scanIdxDef)
			}
		}

		// Multiple NULL and empty idempotency keys must be permitted by the partial unique index.
		mustExec(t, ctx, pool, `INSERT INTO core_outbox_events (id, event_name, payload_json, idempotency_key) VALUES ('ob_null_1', 'app.created', '{"id":"1"}'::jsonb, NULL)`)
		mustExec(t, ctx, pool, `INSERT INTO core_outbox_events (id, event_name, payload_json, idempotency_key) VALUES ('ob_null_2', 'app.created', '{"id":"2"}'::jsonb, NULL)`)
		mustExec(t, ctx, pool, `INSERT INTO core_outbox_events (id, event_name, payload_json, idempotency_key) VALUES ('ob_empty_1', 'app.created', '{"id":"3"}'::jsonb, '')`)
		mustExec(t, ctx, pool, `INSERT INTO core_outbox_events (id, event_name, payload_json, idempotency_key) VALUES ('ob_empty_2', 'app.created', '{"id":"4"}'::jsonb, '')`)

		// Non-empty idempotency_key must enforce uniqueness.
		mustExec(t, ctx, pool, `INSERT INTO core_outbox_events (id, event_name, payload_json, idempotency_key) VALUES ('ob_idem_1', 'app.created', '{"id":"5"}'::jsonb, 'idem-key-1')`)
		mustFail(t, ctx, pool, `INSERT INTO core_outbox_events (id, event_name, payload_json, idempotency_key) VALUES ('ob_idem_2', 'app.created', '{"id":"6"}'::jsonb, 'idem-key-1')`, "duplicate non-empty idempotency_key")

		// Status and attempts CHECK constraints.
		mustExec(t, ctx, pool, `INSERT INTO core_outbox_events (id, event_name, payload_json, status, attempts) VALUES ('ob_pub', 'app.created', '{}'::jsonb, 'published', 1)`)
		mustExec(t, ctx, pool, `INSERT INTO core_outbox_events (id, event_name, payload_json, status, attempts) VALUES ('ob_dlq', 'app.created', '{}'::jsonb, 'dead_letter', 5)`)
		mustFail(t, ctx, pool, `INSERT INTO core_outbox_events (id, event_name, payload_json, status) VALUES ('ob_bad_status', 'app.created', '{}'::jsonb, 'bogus')`, "invalid outbox status")
		mustFail(t, ctx, pool, `INSERT INTO core_outbox_events (id, event_name, payload_json, attempts) VALUES ('ob_bad_att', 'app.created', '{}'::jsonb, -1)`, "negative attempts")
		mustFail(t, ctx, pool, `INSERT INTO core_outbox_events (id, event_name, payload_json) VALUES ('   ', 'app.created', '{}'::jsonb)`, "blank outbox id")
		mustFail(t, ctx, pool, `INSERT INTO core_outbox_events (id, event_name, payload_json) VALUES ('ob_blank_evt', '   ', '{}'::jsonb)`, "blank event_name")
	})

	t.Run("0003 core_leader_leases constraints", func(t *testing.T) {
		mustExec(t, ctx, pool, `INSERT INTO core_leader_leases (lease_name, holder_id, fencing_token, expires_at) VALUES ('outbox-relay', 'node-1', 1, NOW() + INTERVAL '5 seconds')`)
		mustFail(t, ctx, pool, `INSERT INTO core_leader_leases (lease_name, holder_id, fencing_token, expires_at) VALUES ('outbox-relay', 'node-2', 2, NOW() + INTERVAL '5 seconds')`, "duplicate lease_name PK")
		mustFail(t, ctx, pool, `INSERT INTO core_leader_leases (lease_name, holder_id, fencing_token, expires_at) VALUES ('bad-token', 'node-1', 0, NOW() + INTERVAL '5 seconds')`, "fencing_token < 1")
		mustFail(t, ctx, pool, `INSERT INTO core_leader_leases (lease_name, holder_id, fencing_token, expires_at) VALUES ('', 'node-1', 1, NOW() + INTERVAL '5 seconds')`, "empty lease_name")
		mustFail(t, ctx, pool, `INSERT INTO core_leader_leases (lease_name, holder_id, fencing_token, expires_at) VALUES ('bad-holder', '', 1, NOW() + INTERVAL '5 seconds')`, "empty holder_id")
	})

	t.Run("0003 core_addons and addon_schema_migrations constraints", func(t *testing.T) {
		for _, tc := range []struct {
			id     string
			tier   string
			status string
		}{
			{"addon_builtin", "built_in", "enabled"},
			{"addon_oop", "out_of_process", "installed"},
			{"addon_wasm", "wasm", "isolated"},
			{"addon_deg", "built_in", "degraded"},
			{"addon_dis", "out_of_process", "disabled"},
		} {
			mustExec(t, ctx, pool, fmt.Sprintf(
				`INSERT INTO core_addons (id, name, version, tier, status, manifest_json) VALUES ('%s', '%s', '1.0.0', '%s', '%s', '{"id":"%s"}'::jsonb)`,
				tc.id, tc.id, tc.tier, tc.status, tc.id,
			))
		}
		mustFail(t, ctx, pool, `INSERT INTO core_addons (id, name, version, tier, status, manifest_json) VALUES ('addon_bad_tier', 'Bad', '1.0.0', 'kernel_module', 'installed', '{}'::jsonb)`, "invalid addon tier")
		mustFail(t, ctx, pool, `INSERT INTO core_addons (id, name, version, tier, status, manifest_json) VALUES ('addon_bad_status', 'Bad', '1.0.0', 'wasm', 'crashed', '{}'::jsonb)`, "invalid addon status")

		// Verify default capabilities_json = '{}' and health_status = 'unknown'.
		var capsJSON, healthStatus string
		if err := pool.QueryRow(ctx, `SELECT capabilities_json::text, health_status FROM core_addons WHERE id = 'addon_builtin'`).Scan(&capsJSON, &healthStatus); err != nil {
			t.Fatalf("query core_addons defaults: %v", err)
		}
		if capsJSON != "{}" || healthStatus != "unknown" {
			t.Fatalf("unexpected core_addons defaults: capabilities_json=%q health_status=%q", capsJSON, healthStatus)
		}

		// addon_schema_migrations composite PK (addon_id, version).
		mustExec(t, ctx, pool, `INSERT INTO addon_schema_migrations (addon_id, version, checksum) VALUES ('addon_builtin', '0001_init.sql', 'sha256:aaa')`)
		mustExec(t, ctx, pool, `INSERT INTO addon_schema_migrations (addon_id, version, checksum) VALUES ('addon_builtin', '0002_idx.sql', 'sha256:bbb')`)
		mustExec(t, ctx, pool, `INSERT INTO addon_schema_migrations (addon_id, version, checksum) VALUES ('addon_oop', '0001_init.sql', 'sha256:ccc')`)
		mustFail(t, ctx, pool, `INSERT INTO addon_schema_migrations (addon_id, version, checksum) VALUES ('addon_builtin', '0001_init.sql', 'sha256:dup')`, "duplicate (addon_id, version)")
		mustFail(t, ctx, pool, `INSERT INTO addon_schema_migrations (addon_id, version, checksum) VALUES ('', '0001_init.sql', 'sha256:bad')`, "empty addon_id")
	})
}

func mustExec(t *testing.T, ctx context.Context, pool *pgxpool.Pool, sql string) {
	t.Helper()
	if _, err := pool.Exec(ctx, sql); err != nil {
		t.Fatalf("expected SQL to succeed: %s\nerr: %v", sql, err)
	}
}

func mustFail(t *testing.T, ctx context.Context, pool *pgxpool.Pool, sql, reason string) {
	t.Helper()
	if _, err := pool.Exec(ctx, sql); err == nil {
		t.Fatalf("expected SQL to fail (%s), but succeeded: %s", reason, sql)
	}
}

func assertRowCount(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string, want int) {
	t.Helper()
	var got int
	if err := pool.QueryRow(ctx, query).Scan(&got); err != nil {
		t.Fatalf("row count query failed (%s): %v", query, err)
	}
	if got != want {
		t.Fatalf("query %q: got count=%d, want %d", query, got, want)
	}
}

func TestMigration0004PersonaBackfillAndHostingConstraints(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()

	// Simulate an existing pre-0004 installation by applying 0001..0003 first.
	mustExec(t, ctx, pool, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)
	`)
	for _, name := range []string{"0001_initial_schema.sql", "0002_panel_expansion.sql", "0003_enterprise_core.sql"} {
		raw, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			t.Fatalf("ReadFile %s: %v", name, err)
		}
		if _, err := pool.Exec(ctx, string(raw)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
		mustExec(t, ctx, pool, fmt.Sprintf(`INSERT INTO schema_migrations (version) VALUES ('%s')`, name))
	}

	// Pre-populate users and role bindings prior to 0004 backfill.
	mustExec(t, ctx, pool, `INSERT INTO identity_users (id, email, password_hash) VALUES ('u_admin', 'root@example.com', 'hash')`)
	mustExec(t, ctx, pool, `INSERT INTO identity_users (id, email, password_hash) VALUES ('u_subzone_owner', 'subowner@example.com', 'hash')`)
	mustExec(t, ctx, pool, `INSERT INTO identity_users (id, email, password_hash) VALUES ('u_unbound', 'plain@example.com', 'hash')`)

	mustExec(t, ctx, pool, `INSERT INTO tenancy_zones (id, slug, name) VALUES ('z_pre', 'pre-zone', 'Pre Zone')`)
	mustExec(t, ctx, pool, `INSERT INTO tenancy_subzones (id, zone_id, slug, name) VALUES ('sz_pre', 'z_pre', 'pre-sub', 'Pre Sub')`)
	mustExec(t, ctx, pool, `INSERT INTO tenancy_role_bindings (id, user_id, scope_type, role) VALUES ('rb_ga', 'u_admin', 'global', 'global_admin')`)
	mustExec(t, ctx, pool, `INSERT INTO tenancy_role_bindings (id, user_id, scope_type, zone_id, subzone_id, role) VALUES ('rb_so', 'u_subzone_owner', 'subzone_only', 'z_pre', 'sz_pre', 'owner')`)

	// Run db.RunMigrations (applies 0004).
	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("first db.RunMigrations applying 0004 failed: %v", err)
	}

	// 1. Verify persona backfill: global_admin -> root_admin; subzone_only owner -> zone_user (NEVER root_admin).
	assertPersona := func(userID, want string) {
		t.Helper()
		var got string
		if err := pool.QueryRow(ctx, `SELECT persona FROM identity_users WHERE id = $1`, userID).Scan(&got); err != nil {
			t.Fatalf("query persona for %s: %v", userID, err)
		}
		if got != want {
			t.Fatalf("user %s persona = %q, want %q", userID, got, want)
		}
	}
	assertPersona("u_admin", "root_admin")
	assertPersona("u_subzone_owner", "zone_user")
	assertPersona("u_unbound", "zone_user")

	// Verify seeded Root feature lists ('disabled' & 'default') and default ACL list ('standard_reseller').
	var disabledDocker, disabledGit, disabledDomains, defaultDomains bool
	if err := pool.QueryRow(ctx, `
		SELECT
			COALESCE((features_json->>'docker_apps')::boolean, TRUE),
			COALESCE((features_json->>'git_deploy')::boolean, TRUE),
			COALESCE((features_json->>'domains')::boolean, FALSE)
		FROM hosting_feature_lists
		WHERE id = 'fl_root_disabled' AND name = 'disabled' AND is_system = TRUE AND owner_reseller_id IS NULL
	`).Scan(&disabledDocker, &disabledGit, &disabledDomains); err != nil {
		t.Fatalf("expected seeded fl_root_disabled feature list: %v", err)
	}
	if disabledDocker || disabledGit || !disabledDomains {
		t.Fatalf("unexpected fl_root_disabled flags: docker=%v git=%v domains=%v", disabledDocker, disabledGit, disabledDomains)
	}
	if err := pool.QueryRow(ctx, `
		SELECT COALESCE((features_json->>'domains')::boolean, FALSE)
		FROM hosting_feature_lists
		WHERE id = 'fl_root_default' AND name = 'default' AND is_system = TRUE AND owner_reseller_id IS NULL
	`).Scan(&defaultDomains); err != nil || !defaultDomains {
		t.Fatalf("expected seeded fl_root_default feature list with domains=true (got %v, err=%v)", defaultDomains, err)
	}
	assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM hosting_acl_lists WHERE id = 'acl_standard_reseller' AND name = 'standard_reseller' AND is_default = TRUE`, 1)

	// Setup prerequisite node, reseller, package, and end-user account for constraint checks.
	mustExec(t, ctx, pool, `INSERT INTO nodes_hosts (id, name, address) VALUES ('node_h1', 'host-1', '127.0.0.1:9443')`)
	mustExec(t, ctx, pool, `INSERT INTO identity_users (id, email, username, persona, password_hash) VALUES ('u_res1', 'res1@example.com', 'reseller1', 'reseller', 'hash')`)
	mustExec(t, ctx, pool, `INSERT INTO hosting_resellers (id, username, identity_user_id, acl_list_id) VALUES ('res_1', 'reseller1', 'u_res1', 'acl_standard_reseller')`)
	mustExec(t, ctx, pool, `INSERT INTO hosting_packages (id, owner_reseller_id, name, feature_list_id, disk_quota_mb, bandwidth_quota_mb) VALUES ('pkg_1', 'res_1', 'reseller1_starter', 'fl_root_default', 1024, 10240)`)
	mustExec(t, ctx, pool, `INSERT INTO identity_users (id, email, username, persona, owner_reseller_id, password_hash) VALUES ('u_alice', 'alice@alice.test', 'alice', 'end_user', 'res_1', 'hash')`)

	var aliceUID int
	if err := pool.QueryRow(ctx, `SELECT nextval('hosting_linux_uid_seq')`).Scan(&aliceUID); err != nil {
		t.Fatalf("nextval hosting_linux_uid_seq: %v", err)
	}
	if aliceUID < 2000 || aliceUID > 60000 {
		t.Fatalf("expected UID in [2000,60000], got %d", aliceUID)
	}

	mustExec(t, ctx, pool, fmt.Sprintf(`
		INSERT INTO hosting_accounts (
			id, username, linux_uid, linux_gid, node_id, owner_reseller_id, identity_user_id,
			package_id, primary_domain, home_dir, contact_email, is_reseller_self
		) VALUES (
			'acct_alice', 'alice', %d, %d, 'node_h1', 'res_1', 'u_alice',
			'pkg_1', 'alice.test', '/home/alice', 'agency@example.com', FALSE
		)
	`, aliceUID, aliceUID))

	// 2. hosting_databases must accept alice_wp and reject bob_wp (and alicexwp) for account_username='alice'.
	mustExec(t, ctx, pool, `INSERT INTO hosting_databases (id, account_id, account_username, engine, db_name) VALUES ('db_ok', 'acct_alice', 'alice', 'postgres', 'alice_wp')`)
	mustFail(t, ctx, pool, `INSERT INTO hosting_databases (id, account_id, account_username, engine, db_name) VALUES ('db_bad_bob', 'acct_alice', 'alice', 'postgres', 'bob_wp')`, "cross-account db_name prefix")
	mustFail(t, ctx, pool, `INSERT INTO hosting_databases (id, account_id, account_username, engine, db_name) VALUES ('db_bad_under', 'acct_alice', 'alice', 'postgres', 'alicexwp')`, "underscore wildcard bypass")

	// 3. hosting_accounts must reject is_reseller_self=true with non-null owner_reseller_id.
	var selfUID int
	if err := pool.QueryRow(ctx, `SELECT nextval('hosting_linux_uid_seq')`).Scan(&selfUID); err != nil {
		t.Fatalf("nextval hosting_linux_uid_seq (self): %v", err)
	}
	mustFail(t, ctx, pool, fmt.Sprintf(`
		INSERT INTO hosting_accounts (
			id, username, linux_uid, linux_gid, node_id, owner_reseller_id, identity_user_id,
			package_id, primary_domain, home_dir, contact_email, is_reseller_self
		) VALUES (
			'acct_self_bad', 'reseller1', %d, %d, 'node_h1', 'res_1', 'u_res1',
			'pkg_1', 'reseller1.test', '/home/reseller1', 'res1@example.com', TRUE
		)
	`, selfUID, selfUID), "is_reseller_self=true with non-null owner_reseller_id")

	// With owner_reseller_id IS NULL, is_reseller_self=true is allowed.
	mustExec(t, ctx, pool, fmt.Sprintf(`
		INSERT INTO hosting_accounts (
			id, username, linux_uid, linux_gid, node_id, owner_reseller_id, identity_user_id,
			package_id, primary_domain, home_dir, contact_email, is_reseller_self
		) VALUES (
			'acct_self_ok', 'reseller1', %d, %d, 'node_h1', NULL, 'u_res1',
			'pkg_1', 'reseller1.test', '/home/reseller1', 'res1@example.com', TRUE
		)
	`, selfUID, selfUID))

	// 4. Running db.RunMigrations twice (and direct SQL re-execution) is 100% idempotent.
	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("second db.RunMigrations failed: %v", err)
	}
	sqlBytes, err := fs.ReadFile(migrations.FS, "0004_cpanel_reseller_accounts.sql")
	if err != nil {
		t.Fatalf("ReadFile 0004: %v", err)
	}
	if _, err := pool.Exec(ctx, string(sqlBytes)); err != nil {
		t.Fatalf("direct re-execution of 0004 failed: %v", err)
	}
	assertPersona("u_admin", "root_admin")
	assertPersona("u_subzone_owner", "zone_user")
	assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM hosting_feature_lists WHERE id IN ('fl_root_disabled', 'fl_root_default')`, 2)
	assertRowCount(t, ctx, pool, `SELECT COUNT(*) FROM hosting_acl_lists WHERE id = 'acl_standard_reseller'`, 1)
}
