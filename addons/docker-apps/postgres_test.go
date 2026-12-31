package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func startEphemeralPostgres(t *testing.T) (string, *pgxpool.Pool) {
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
	sockDir, err := os.MkdirTemp("", "hp-pg-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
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

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatalf("pool.Ping: %v", err)
	}
	t.Cleanup(pool.Close)
	return dsn, pool
}

func TestMigrationsStrictLexerCompliance(t *testing.T) {
	a := NewDockerAppsAddon()
	migs := a.Migrations()
	if len(migs) != 1 || migs[0].Version != "0001_docker_apps_schema" {
		t.Fatalf("unexpected migrations: %+v", migs)
	}
	sqlText := migs[0].SQL

	// Lex SQL mirroring internal/core/addons/migrator.go rules (without importing internal/...).
	forbiddenKeywords := map[string]bool{
		"begin": true, "commit": true, "rollback": true, "savepoint": true,
		"discard": true, "reset": true, "do": true, "execute": true,
		"prepare": true, "copy": true, "end": true,
		"core_addons": true, "core_outbox_events": true,
		"core_leader_leases": true, "addon_schema_migrations": true,
		"schema_migrations": true,
	}
	forbiddenSchemas := map[string]bool{
		"public": true, "pg_catalog": true, "information_schema": true,
		"pg_toast": true, "pg_temp": true,
	}

	type tok struct {
		ident bool
		raw   string
	}
	var tokens []tok
	for i := 0; i < len(sqlText); {
		ch := sqlText[i]
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			i++
			continue
		}
		if ch == '-' && i+1 < len(sqlText) && sqlText[i+1] == '-' {
			for i < len(sqlText) && sqlText[i] != '\n' {
				i++
			}
			continue
		}
		if ch == '$' && i+1 < len(sqlText) && (sqlText[i+1] == '$' || (sqlText[i+1] >= 'a' && sqlText[i+1] <= 'z') || (sqlText[i+1] >= 'A' && sqlText[i+1] <= 'Z') || sqlText[i+1] == '_') {
			t.Fatalf("migration SQL contains forbidden dollar-quote construct near offset %d", i)
		}
		if ch == '\'' {
			i++
			for i < len(sqlText) {
				if sqlText[i] == '\'' {
					i++
					if i < len(sqlText) && sqlText[i] == '\'' {
						i++
						continue
					}
					break
				}
				i++
			}
			continue
		}
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' {
			start := i
			i++
			for i < len(sqlText) && ((sqlText[i] >= 'a' && sqlText[i] <= 'z') || (sqlText[i] >= 'A' && sqlText[i] <= 'Z') || (sqlText[i] >= '0' && sqlText[i] <= '9') || sqlText[i] == '_') {
				i++
			}
			word := sqlText[start:i]
			if (word == "E" || word == "e") && i < len(sqlText) && sqlText[i] == '\'' {
				t.Fatalf("migration SQL contains forbidden E'...' escape literal")
			}
			if (word == "U" || word == "u") && i+1 < len(sqlText) && sqlText[i] == '&' && (sqlText[i+1] == '\'' || sqlText[i+1] == '"') {
				t.Fatalf("migration SQL contains forbidden U& escape literal")
			}
			tokens = append(tokens, tok{ident: true, raw: strings.ToLower(word)})
			continue
		}
		tokens = append(tokens, tok{ident: false, raw: string(ch)})
		i++
	}

	for i, tk := range tokens {
		if !tk.ident {
			continue
		}
		if forbiddenKeywords[tk.raw] {
			t.Errorf("migration SQL contains forbidden keyword %q", tk.raw)
		}
		if tk.raw == "set" && i+1 < len(tokens) && tokens[i+1].ident {
			next := tokens[i+1].raw
			if next == "search_path" || next == "role" || next == "schema" {
				t.Errorf("migration SQL contains forbidden SET %s directive", next)
			}
		}
		if i+1 < len(tokens) && !tokens[i+1].ident && tokens[i+1].raw == "." && forbiddenSchemas[tk.raw] {
			t.Errorf("migration SQL references forbidden schema %q", tk.raw)
		}
	}
}

func TestDockerAppsPostgresIsolatedSchemaAndConfinement(t *testing.T) {
	baseDSN, adminPool := startEphemeralPostgres(t)
	ctx := context.Background()

	// 1. Seed a core control-plane table in public that addon_role_docker_apps MUST NOT access.
	if _, err := adminPool.Exec(ctx, `CREATE TABLE public.core_sentinel (id TEXT PRIMARY KEY, secret TEXT NOT NULL)`); err != nil {
		t.Fatalf("create public.core_sentinel: %v", err)
	}
	if _, err := adminPool.Exec(ctx, `INSERT INTO public.core_sentinel (id, secret) VALUES ('k1', 'core-secret')`); err != nil {
		t.Fatalf("insert core_sentinel: %v", err)
	}

	// 2. Provision isolated schema `addon_docker_apps` and least-privilege role `addon_role_docker_apps`
	//    mirroring internal/core/addons/rpc/provisioner.go.
	const (
		schemaName = "addon_docker_apps"
		roleName   = "addon_role_docker_apps"
		rolePass   = "0123456789abcdef0123456789abcdef"
	)
	provisionStmts := []string{
		`CREATE SCHEMA IF NOT EXISTS addon_docker_apps`,
		`REVOKE ALL ON SCHEMA addon_docker_apps FROM PUBLIC`,
		fmt.Sprintf(`CREATE ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '%s'`, roleName, rolePass),
		fmt.Sprintf(`ALTER ROLE %s SET search_path TO %s`, roleName, schemaName),
		fmt.Sprintf(`REVOKE CREATE ON DATABASE postgres FROM %s`, roleName),
		`REVOKE CREATE ON SCHEMA public FROM PUBLIC`,
		fmt.Sprintf(`REVOKE ALL ON SCHEMA public FROM %s`, roleName),
		fmt.Sprintf(`REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %s`, roleName),
		fmt.Sprintf(`GRANT CONNECT ON DATABASE postgres TO %s`, roleName),
		fmt.Sprintf(`GRANT USAGE, CREATE ON SCHEMA %s TO %s`, schemaName, roleName),
		fmt.Sprintf(`ALTER DEFAULT PRIVILEGES IN SCHEMA %s GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %s`, schemaName, roleName),
		fmt.Sprintf(`ALTER DEFAULT PRIVILEGES IN SCHEMA %s GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO %s`, schemaName, roleName),
	}
	for _, stmt := range provisionStmts {
		if _, err := adminPool.Exec(ctx, stmt); err != nil {
			t.Fatalf("provision stmt %q: %v", stmt, err)
		}
	}

	// 3. Apply Migrations() inside a transaction confined strictly to `SET LOCAL search_path TO addon_docker_apps`.
	addon := NewDockerAppsAddon()
	tx, err := adminPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin migration tx: %v", err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL search_path TO addon_docker_apps`); err != nil {
		t.Fatalf("set local search_path: %v", err)
	}
	for _, mig := range addon.Migrations() {
		if _, err := tx.Exec(ctx, mig.SQL); err != nil {
			t.Fatalf("execute migration %q: %v", mig.Version, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit migrations: %v", err)
	}

	// Verify all 5 tables exist in addon_docker_apps and ZERO exist in public.
	for _, tbl := range []string{"docker_apps", "docker_deployments", "docker_env_vars", "docker_registries", "docker_volumes"} {
		var inAddon, inPublic bool
		if err := adminPool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "addon_docker_apps."+tbl).Scan(&inAddon); err != nil || !inAddon {
			t.Fatalf("expected addon_docker_apps.%s to exist (exists=%v, err=%v)", tbl, inAddon, err)
		}
		if err := adminPool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "public."+tbl).Scan(&inPublic); err != nil || inPublic {
			t.Fatalf("expected public.%s NOT to exist (exists=%v, err=%v)", tbl, inPublic, err)
		}
	}

	// 4. Construct least-privilege role DSN and verify 42501 permission denied on `public`.
	roleDSN := strings.Replace(baseDSN, "postgres://postgres@", fmt.Sprintf("postgres://%s:%s@", roleName, rolePass), 1) + "&search_path=addon_docker_apps"

	roleConn, err := pgx.Connect(ctx, roleDSN)
	if err != nil {
		t.Fatalf("connect as %s: %v", roleName, err)
	}
	t.Cleanup(func() { _ = roleConn.Close(context.Background()) })

	for _, deniedSQL := range []string{
		`SELECT secret FROM public.core_sentinel LIMIT 1`,
		`CREATE TABLE public.pwned (id INT)`,
		`CREATE SCHEMA rogue_schema`,
	} {
		_, qErr := roleConn.Exec(ctx, deniedSQL)
		if qErr == nil {
			t.Fatalf("expected SQLSTATE 42501 permission denied for %q, but succeeded!", deniedSQL)
		}
		var pgErr *pgconn.PgError
		if !errors.As(qErr, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("expected SQLSTATE 42501 for %q, got %v", deniedSQL, qErr)
		}
	}

	// 5. Initialize DockerAppsAddon with the least-privilege role DSN + mock broker and run full PG CRUD & deploy history!
	brokerSrv := newMockHostBrokerServer(t)
	brokerSock := brokerSrv.startUnix(t)

	if err := addon.Init(ctx, sdk.HostServices{
		AddonID: AddonID,
		DBSchema: &sdk.DBSchemaInfo{
			SchemaName: schemaName,
			AddonID:    AddonID,
		},
		Cache: newTestScopedCache("addon:docker-apps:"),
		Config: sdk.NewMapConfig(map[string]string{
			"db_dsn":                           roleDSN,
			addonrpc.ConfigKeyHostBrokerSocket: brokerSock,
		}),
	}); err != nil {
		t.Fatalf("addon.Init with postgres role DSN: %v", err)
	}
	if err := addon.Start(ctx); err != nil {
		t.Fatalf("addon.Start: %v", err)
	}
	defer func() { _ = addon.Stop(ctx) }()

	if h := addon.Health(ctx); h.State != sdk.HealthHealthy || h.Details["storage_mode"] != "postgres" {
		t.Fatalf("expected healthy postgres storage_mode, got %+v", h)
	}

	// Registry CRUD + verify BYTEA ciphertext stored in PG (zero plaintext!)
	reg, err := addon.CreateRegistry(ctx, CreateRegistryRequest{
		Name:     "Private Registry",
		Server:   "registry.example.com",
		Username: "deploy-bot",
		Password: "super-secret-pg-password",
	}, "admin@example.com")
	if err != nil {
		t.Fatalf("CreateRegistry: %v", err)
	}
	if reg.Password != maskedSecretValue {
		t.Fatalf("expected masked password, got %q", reg.Password)
	}
	var rawPassBytes []byte
	if err := adminPool.QueryRow(ctx, `SELECT password_ciphertext FROM addon_docker_apps.docker_registries WHERE id = $1`, reg.ID).Scan(&rawPassBytes); err != nil {
		t.Fatalf("inspect registry ciphertext: %v", err)
	}
	if len(rawPassBytes) == 0 || strings.Contains(string(rawPassBytes), "super-secret-pg-password") {
		t.Fatalf("expected encrypted BYTEA ciphertext in PG, got %q", string(rawPassBytes))
	}

	// App create with initial encrypted secret env + volume + custom TLS cert/key paths
	created, err := addon.CreateApp(ctx, CreateAppRequest{
		ID:            "pg-api",
		Name:          "PG Backed API",
		DeployMode:    "image",
		Image:         "registry.example.com/org/api:1.0.0",
		RegistryID:    reg.ID,
		ContainerPort: 8080,
		Domain:        "pg-api.example.com",
		TLSEnabled:    true,
		ForceHTTPS:    true,
		TLSCertPath:   "/etc/ssl/certs/pg-api.pem",
		TLSKeyPath:    "/etc/ssl/private/pg-api.key",
		HealthPath:    "/healthz",
		Env: []EnvVarInput{
			{Key: "MODE", Value: "prod", IsSecret: false},
			{Key: "JWT_SECRET", Value: "jwt-ultra-secret", IsSecret: true},
		},
		Volumes: []VolumeMount{
			{Source: "hp_pg-api_data", Target: "/var/lib/app"},
		},
	}, "admin@example.com")
	if err != nil {
		t.Fatalf("CreateApp in PG: %v", err)
	}
	if created.ID != "pg-api" || created.RegistryID != reg.ID || created.TLSCertPath != "/etc/ssl/certs/pg-api.pem" || created.TLSKeyPath != "/etc/ssl/private/pg-api.key" {
		t.Fatalf("unexpected created PG app: %+v", created)
	}

	// Verify secret plaintext never touched docker_env_vars.value_plain in PostgreSQL.
	var storedPlain string
	var storedCipher []byte
	if err := adminPool.QueryRow(ctx, `SELECT value_plain, value_ciphertext FROM addon_docker_apps.docker_env_vars WHERE app_id = $1 AND env_key = 'JWT_SECRET'`, "pg-api").Scan(&storedPlain, &storedCipher); err != nil {
		t.Fatalf("inspect docker_env_vars: %v", err)
	}
	if storedPlain != "" || len(storedCipher) == 0 || strings.Contains(string(storedCipher), "jwt-ultra-secret") {
		t.Fatalf("secret env var was not encrypted cleanly in PG: plain=%q cipherLen=%d", storedPlain, len(storedCipher))
	}

	// Deploy #1, Deploy #2, Rollback to #1 in PostgreSQL!
	d1, err := addon.DeployApp(ctx, "pg-api", DeployAppRequest{}, "admin@example.com")
	if err != nil || !d1.OK || d1.Deployment.ReleaseNumber != 1 {
		t.Fatalf("PG Deploy #1 failed: res=%+v err=%v", d1, err)
	}
	d2, err := addon.DeployApp(ctx, "pg-api", DeployAppRequest{Image: "registry.example.com/org/api:2.0.0"}, "admin@example.com")
	if err != nil || !d2.OK || d2.Deployment.ReleaseNumber != 2 {
		t.Fatalf("PG Deploy #2 failed: res=%+v err=%v", d2, err)
	}
	rb, err := addon.RollbackApp(ctx, "pg-api", RollbackAppRequest{}, "admin@example.com")
	if err != nil || !rb.OK || rb.Deployment.ReleaseNumber != 3 || rb.Deployment.Action != "rollback" || rb.Deployment.SourceDeploymentID != d1.Deployment.ID {
		t.Fatalf("PG Rollback failed: res=%+v err=%v", rb, err)
	}

	history, err := addon.ListDeployments(ctx, "pg-api", 10)
	if err != nil || len(history) != 3 {
		t.Fatalf("ListDeployments PG = (%d, %v), want 3", len(history), err)
	}

	// Update app + verify persistence
	newName := "PG Backed API Renamed"
	updated, err := addon.UpdateApp(ctx, "pg-api", UpdateAppRequest{Name: &newName})
	if err != nil || updated.Name != newName {
		t.Fatalf("UpdateApp PG = (%+v, %v)", updated, err)
	}

	// Volumes combine PG rows + live broker volumes
	vols, err := addon.GetVolumes(ctx, "pg-api")
	if err != nil || len(vols.Configured) != 1 || len(vols.Live) != 1 {
		t.Fatalf("GetVolumes PG = (%+v, %v)", vols, err)
	}

	// DeleteApp cascades deployments, env_vars, and volumes via ON DELETE CASCADE!
	if _, err := addon.DeleteApp(ctx, "pg-api", false); err != nil {
		t.Fatalf("DeleteApp PG: %v", err)
	}
	for _, tbl := range []string{"docker_apps", "docker_deployments", "docker_env_vars", "docker_volumes"} {
		var count int
		q := fmt.Sprintf(`SELECT COUNT(*) FROM addon_docker_apps.%s`, tbl)
		if err := adminPool.QueryRow(ctx, q).Scan(&count); err != nil || count != 0 {
			t.Fatalf("expected cascade delete to leave 0 rows in %s, got count=%d err=%v", tbl, count, err)
		}
	}

	if err := addon.DeleteRegistry(ctx, reg.ID); err != nil {
		t.Fatalf("DeleteRegistry PG: %v", err)
	}
}
