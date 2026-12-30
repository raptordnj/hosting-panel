package ops

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestValidateDBIdentifier_RejectsSQLInjectionAndInvalidNames(t *testing.T) {
	valid := []string{"app_db", "shop01", "a1", "tenant_prod_db_2026"}
	for _, id := range valid {
		if err := ValidateDBIdentifier(id); err != nil {
			t.Fatalf("expected valid DB identifier %q, got error: %v", id, err)
		}
	}

	invalid := []string{
		"",
		"a", // too short (min 2 chars per ^[a-z][a-z0-9_]{1,47}$)
		"1abc",
		"_abc",
		"AppDB",
		"my-db",
		"db; DROP TABLE users;--",
		"db' OR '1'='1",
		`db"name`,
		"db`name",
		"db\nDROP DATABASE prod;",
		"db name",
		strings.Repeat("a", 49), // >48 chars
		"postgres",
		"mysql",
		"root",
		"template1",
		"information_schema",
	}
	for _, id := range invalid {
		if err := ValidateDBIdentifier(id); !errors.Is(err, ErrInvalidDBIdentifier) {
			t.Fatalf("identifier %q: got %v, want ErrInvalidDBIdentifier", id, err)
		}
	}
}

func TestDatabaseManager_ProvisionRotateDrop_PostgresAndMySQL(t *testing.T) {
	runner := &mockRunner{}
	mgr := NewDatabaseManager(runner, DatabaseConfig{
		PostgresHost:     "127.0.0.1",
		PostgresPort:     5432,
		PostgresAdmin:    "postgres",
		PostgresPassword: "admin-pg-secret",
		MySQLHost:        "127.0.0.1",
		MySQLPort:        3306,
		MySQLAdmin:       "root",
		MySQLPassword:    "admin-mysql-secret",
	})

	secretWithQuotes := `P@ss'w0rd\with;quotes--$$!`

	// Postgres provision
	if err := mgr.ProvisionDatabase(context.Background(), DBEnginePostgres, "app_shop", "user_shop", secretWithQuotes); err != nil {
		t.Fatalf("ProvisionDatabase postgres: %v", err)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("expected 2 psql calls, got %d", len(runner.calls))
	}
	for _, c := range runner.calls {
		if c.Spec.Binary != "psql" {
			t.Fatalf("expected psql, got %q", c.Spec.Binary)
		}
		// Secret MUST NOT appear in argv.
		for _, a := range c.Spec.Args {
			if strings.Contains(a, secretWithQuotes) || strings.Contains(a, "admin-pg-secret") {
				t.Fatalf("password leaked into argv: %v", c.Spec.Args)
			}
		}
	}
	if !strings.Contains(runner.calls[0].Stdin, "SET standard_conforming_strings = on;") {
		t.Fatalf("missing standard_conforming_strings in role SQL: %s", runner.calls[0].Stdin)
	}
	// Verify password containing $$, ', and \ is NEVER interpolated inside DO $$ ... $$,
	// and is instead passed in a separate top-level ALTER ROLE statement after END $$;.
	roleStdin := runner.calls[0].Stdin
	doEndIdx := strings.Index(roleStdin, "END $$;")
	if doEndIdx < 0 {
		t.Fatalf("missing DO $$ block terminator in role SQL: %s", roleStdin)
	}
	doBlock := roleStdin[:doEndIdx+len("END $$;")]
	afterDo := roleStdin[doEndIdx+len("END $$;"):]
	if strings.Contains(doBlock, "PASSWORD") || strings.Contains(doBlock, "P@ss") {
		t.Fatalf("password must NEVER be interpolated inside DO $$ block:\n%s", doBlock)
	}
	wantAlter := `ALTER ROLE "user_shop" WITH LOGIN PASSWORD 'P@ss''w0rd\with;quotes--$$!';`
	if !strings.Contains(afterDo, wantAlter) {
		t.Fatalf("expected top-level ALTER ROLE after DO $$ block:\ngot:  %s\nwant: %s", afterDo, wantAlter)
	}
	if !strings.Contains(runner.calls[1].Stdin, `CREATE DATABASE "app_shop" OWNER "user_shop"`) {
		t.Fatalf("unexpected postgres CREATE DATABASE SQL: %s", runner.calls[1].Stdin)
	}

	// MySQL provision
	runner.calls = nil
	if err := mgr.ProvisionDatabase(context.Background(), DBEngineMySQL, "app_blog", "user_blog", secretWithQuotes); err != nil {
		t.Fatalf("ProvisionDatabase mysql: %v", err)
	}
	if len(runner.calls) != 1 || runner.calls[0].Spec.Binary != "mysql" {
		t.Fatalf("expected 1 mysql call, got %+v", runner.calls)
	}
	if !strings.Contains(runner.calls[0].Stdin, "NO_BACKSLASH_ESCAPES") {
		t.Fatalf("mysql provision missing NO_BACKSLASH_ESCAPES: %s", runner.calls[0].Stdin)
	}
	if !strings.Contains(runner.calls[0].Stdin, `'P@ss''w0rd\with;quotes--$$!'`) {
		t.Fatalf("mysql password escaping mismatch: %s", runner.calls[0].Stdin)
	}

	// RotatePassword (MariaDB)
	runner.calls = nil
	if err := mgr.RotatePassword(context.Background(), DBEngineMariaDB, "user_blog", "NewStrong'Pass123!"); err != nil {
		t.Fatalf("RotatePassword mariadb: %v", err)
	}
	if len(runner.calls) != 1 || !strings.Contains(runner.calls[0].Stdin, `ALTER USER 'user_blog'@'localhost' IDENTIFIED BY 'NewStrong''Pass123!'`) {
		t.Fatalf("unexpected mariadb rotate SQL: %s", runner.calls[0].Stdin)
	}

	// DropDatabase (Postgres & MySQL)
	runner.calls = nil
	if err := mgr.DropDatabase(context.Background(), DBEnginePostgres, "app_shop", "user_shop"); err != nil {
		t.Fatalf("DropDatabase postgres: %v", err)
	}
	if !strings.Contains(runner.calls[0].Stdin, `DROP DATABASE IF EXISTS "app_shop"`) || !strings.Contains(runner.calls[0].Stdin, `DROP ROLE IF EXISTS "user_shop"`) {
		t.Fatalf("unexpected drop postgres SQL: %s", runner.calls[0].Stdin)
	}
	runner.calls = nil
	if err := mgr.DropDatabase(context.Background(), DBEngineMySQL, "app_blog", "user_blog"); err != nil {
		t.Fatalf("DropDatabase mysql: %v", err)
	}
	if !strings.Contains(runner.calls[0].Stdin, "DROP DATABASE IF EXISTS `app_blog`;") || !strings.Contains(runner.calls[0].Stdin, "DROP USER IF EXISTS 'user_blog'@'localhost';") {
		t.Fatalf("unexpected drop mysql SQL: %s", runner.calls[0].Stdin)
	}

	// Reject SQL injection on all operations
	if err := mgr.ProvisionDatabase(context.Background(), DBEnginePostgres, "bad;drop", "user_ok", "ValidPass123!"); !errors.Is(err, ErrInvalidDBIdentifier) {
		t.Fatalf("expected ErrInvalidDBIdentifier, got %v", err)
	}
	if err := mgr.RotatePassword(context.Background(), DBEnginePostgres, "user_ok", "short"); !errors.Is(err, ErrInvalidDBPassword) {
		t.Fatalf("expected ErrInvalidDBPassword for short password, got %v", err)
	}
	if err := mgr.ProvisionDatabase(context.Background(), DBEngine("sqlite"), "app_ok", "user_ok", "ValidPass123!"); !errors.Is(err, ErrInvalidDBEngine) {
		t.Fatalf("expected ErrInvalidDBEngine, got %v", err)
	}
}

func TestDatabaseManager_DumpAndRestoreRoundTrip(t *testing.T) {
	sampleSQL := "-- PostgreSQL database dump\nCREATE TABLE items (id INT);\nINSERT INTO items VALUES (1);\n"

	var restoredSQL string
	runner := &mockRunner{
		handler: func(ctx context.Context, spec CommandSpec) (CommandResult, error) {
			switch spec.Binary {
			case "pg_dump":
				if spec.Stdout == nil {
					t.Fatalf("pg_dump expected streaming Stdout writer")
				}
				_, err := io.WriteString(spec.Stdout, sampleSQL)
				return CommandResult{}, err
			case "psql":
				// mockRunner already drained spec.Stdin into recordedCall.Stdin,
				// wait: mockRunner drains before handler! Let's read from recorded call after.
				return CommandResult{}, nil
			default:
				return CommandResult{}, nil
			}
		},
	}

	mgr := NewDatabaseManager(runner, DatabaseConfig{})

	var gzBuf bytes.Buffer
	if err := mgr.DumpDatabase(context.Background(), DBEnginePostgres, "app_orders", &gzBuf); err != nil {
		t.Fatalf("DumpDatabase: %v", err)
	}

	// Verify output is genuinely gzip-compressed and matches sampleSQL.
	gzr, err := gzip.NewReader(bytes.NewReader(gzBuf.Bytes()))
	if err != nil {
		t.Fatalf("DumpDatabase output is not valid gzip: %v", err)
	}
	plain, err := io.ReadAll(gzr)
	_ = gzr.Close()
	if err != nil {
		t.Fatalf("read gunzipped dump: %v", err)
	}
	if string(plain) != sampleSQL {
		t.Fatalf("dump content mismatch: got %q, want %q", string(plain), sampleSQL)
	}

	// Restore from gzipped dump
	runner.calls = nil
	if err := mgr.RestoreDatabase(context.Background(), DBEnginePostgres, "app_orders", bytes.NewReader(gzBuf.Bytes())); err != nil {
		t.Fatalf("RestoreDatabase gzipped: %v", err)
	}
	restoredSQL = runner.calls[0].Stdin
	if restoredSQL != sampleSQL {
		t.Fatalf("restored gzip SQL mismatch: got %q, want %q", restoredSQL, sampleSQL)
	}

	// Restore from raw plain SQL dump
	runner.calls = nil
	if err := mgr.RestoreDatabase(context.Background(), DBEngineMySQL, "app_orders", strings.NewReader(sampleSQL)); err != nil {
		t.Fatalf("RestoreDatabase plain: %v", err)
	}
	if runner.calls[0].Spec.Binary != "mysql" || runner.calls[0].Stdin != sampleSQL {
		t.Fatalf("restored plain mysql mismatch: bin=%q stdin=%q", runner.calls[0].Spec.Binary, runner.calls[0].Stdin)
	}
}

func TestDatabaseManager_ValkeyStatsAndSafePrefixFlush(t *testing.T) {
	infoRaw := strings.Join([]string{
		"# Server",
		"valkey_version:8.0.1",
		"redis_mode:standalone",
		"uptime_in_seconds:86400",
		"# Clients",
		"connected_clients:14",
		"# Memory",
		"used_memory:10485760",
		"used_memory_human:10.00M",
		"maxmemory:268435456",
		"# Stats",
		"total_commands_processed:987654",
		"keyspace_hits:5000",
		"keyspace_misses:250",
		"# Keyspace",
		"db0:keys=120,expires=40,avg_ttl=3600000",
		"db1:keys=30,expires=5,avg_ttl=60000",
	}, "\r\n")

	scanPage := 0
	var unlinkedKeys []string
	runner := &mockRunner{
		handler: func(ctx context.Context, spec CommandSpec) (CommandResult, error) {
			if spec.Binary != "valkey-cli" {
				t.Fatalf("unexpected binary %q", spec.Binary)
			}
			for _, a := range spec.Args {
				if strings.EqualFold(a, "FLUSHALL") || strings.EqualFold(a, "FLUSHDB") || strings.EqualFold(a, "KEYS") {
					t.Fatalf("forbidden destructive valkey command invoked: %v", spec.Args)
				}
			}
			last := spec.Args[len(spec.Args)-1]
			if last == "INFO" {
				return CommandResult{Stdout: infoRaw}, nil
			}
			// Handle SCAN
			for i, a := range spec.Args {
				if a == "SCAN" {
					scanPage++
					if scanPage == 1 {
						// Include a rogue key without prefix to verify defense-in-depth filter!
						return CommandResult{Stdout: "42\napp_shop:sess:1\napp_shop:sess:2\nother_app:secret\n"}, nil
					}
					return CommandResult{Stdout: "0\napp_shop:sess:3\n"}, nil
				}
				if a == "UNLINK" {
					batch := spec.Args[i+1:]
					unlinkedKeys = append(unlinkedKeys, batch...)
					return CommandResult{Stdout: "2\n"}, nil
				}
			}
			return CommandResult{}, nil
		},
	}

	mgr := NewDatabaseManager(runner, DatabaseConfig{ValkeyHost: "127.0.0.1", ValkeyPort: 6379, ValkeyPassword: "vk-secret"})

	stats, err := mgr.ValkeyStats(context.Background())
	if err != nil {
		t.Fatalf("ValkeyStats: %v", err)
	}
	if stats.Version != "8.0.1" || stats.Mode != "standalone" || stats.UptimeSeconds != 86400 {
		t.Fatalf("unexpected server stats: %+v", stats)
	}
	if stats.UsedMemoryBytes != 10485760 || stats.TotalKeys != 150 || stats.Keyspace["db0"].Expires != 40 {
		t.Fatalf("unexpected memory/keyspace stats: %+v", stats)
	}

	deleted, err := mgr.FlushValkeyPrefix(context.Background(), "app_shop:")
	if err != nil {
		t.Fatalf("FlushValkeyPrefix: %v", err)
	}
	if deleted != 4 { // mock returned "2" for both batches
		t.Fatalf("deleted=%d, want 4", deleted)
	}
	if len(unlinkedKeys) != 3 {
		t.Fatalf("expected 3 prefix-verified keys unlinked, got %v", unlinkedKeys)
	}
	for _, k := range unlinkedKeys {
		if !strings.HasPrefix(k, "app_shop:") {
			t.Fatalf("non-matching key %q was passed to UNLINK!", k)
		}
	}

	// Dangerous/invalid prefixes MUST be rejected fail-closed.
	for _, badPrefix := range []string{"", "*", "app*", "app:", "a:", "app_shop", "app_shop:*", "app_shop:?", "app_shop:[a-z]:"} {
		if badPrefix == "app:" {
			// "app:" is valid (>=2 chars before ':'), skip from bad list
			continue
		}
		if _, err := mgr.FlushValkeyPrefix(context.Background(), badPrefix); !errors.Is(err, ErrInvalidValkeyPrefix) {
			t.Fatalf("prefix %q: got %v, want ErrInvalidValkeyPrefix", badPrefix, err)
		}
	}
}
