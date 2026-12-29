package db_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/eventbus"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type testEvent struct {
	name string
	id   string
}

func (e testEvent) EventName() string { return e.name }

type evictCall struct {
	keys []string
	tags []string
}

type spyInvalidator struct {
	mu    sync.Mutex
	calls []evictCall
	err   error
}

func (s *spyInvalidator) Evict(_ context.Context, keys []string, tags []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kCopy := append([]string(nil), keys...)
	tCopy := append([]string(nil), tags...)
	s.calls = append(s.calls, evictCall{keys: kCopy, tags: tCopy})
	return s.err
}

func (s *spyInvalidator) StartSubscriber(_ context.Context) error { return nil }

func (s *spyInvalidator) Calls() []evictCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]evictCall, len(s.calls))
	copy(out, s.calls)
	return out
}

type fakeTx struct {
	commitErr   error
	rollbackErr error
	committed   bool
	rolledBack  bool
	onCommit    func()
}

func (f *fakeTx) Begin(context.Context) (pgx.Tx, error) { return f, nil }
func (f *fakeTx) Commit(context.Context) error {
	if f.onCommit != nil {
		f.onCommit()
	}
	if f.commitErr != nil {
		return f.commitErr
	}
	f.committed = true
	return nil
}
func (f *fakeTx) Rollback(context.Context) error {
	f.rolledBack = true
	return f.rollbackErr
}
func (f *fakeTx) CopyFrom(context.Context, pgx.Identifier, []string, pgx.CopyFromSource) (int64, error) {
	return 0, nil
}
func (f *fakeTx) SendBatch(context.Context, *pgx.Batch) pgx.BatchResults { return nil }
func (f *fakeTx) LargeObjects() pgx.LargeObjects                         { return pgx.LargeObjects{} }
func (f *fakeTx) Prepare(context.Context, string, string) (*pgconn.StatementDescription, error) {
	return nil, nil
}
func (f *fakeTx) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, nil
}
func (f *fakeTx) Query(context.Context, string, ...any) (pgx.Rows, error) { return nil, nil }
func (f *fakeTx) QueryRow(context.Context, string, ...any) pgx.Row        { return nil }
func (f *fakeTx) Conn() *pgx.Conn                                         { return nil }

type fakeBeginner struct {
	tx  *fakeTx
	err error
}

func (b *fakeBeginner) Begin(context.Context) (pgx.Tx, error) {
	if b.err != nil {
		return nil, b.err
	}
	return b.tx, nil
}

func TestUnitOfWorkEvictsAndPublishesOnlyAfterCommit(t *testing.T) {
	inv := &spyInvalidator{}
	bus := eventbus.New()

	var mu sync.Mutex
	var received []eventbus.Event
	bus.Subscribe("tenancy.binding.changed", func(_ context.Context, evt eventbus.Event) error {
		mu.Lock()
		defer mu.Unlock()
		received = append(received, evt)
		return nil
	})

	var callsAtCommit int
	var eventsAtCommit int
	tx := &fakeTx{
		onCommit: func() {
			callsAtCommit = len(inv.Calls())
			mu.Lock()
			eventsAtCommit = len(received)
			mu.Unlock()
		},
	}

	mgr := db.NewTxManager(&fakeBeginner{tx: tx}, inv, bus)
	err := mgr.RunInTx(context.Background(), func(_ context.Context, uow *db.UnitOfWork) error {
		if uow.Tx() != tx {
			t.Fatalf("expected uow.Tx() to return active transaction")
		}
		uow.DeferEvict([]string{"tenancy:grants:v1:user:u1"}, []string{"tenancy:zone:z1"})
		uow.DeferEvent(testEvent{name: "tenancy.binding.changed", id: "b1"})

		if got := len(inv.Calls()); got != 0 {
			t.Fatalf("expected 0 evictions before commit, got %d", got)
		}
		mu.Lock()
		evCount := len(received)
		mu.Unlock()
		if evCount != 0 {
			t.Fatalf("expected 0 published events before commit, got %d", evCount)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunInTx returned unexpected error: %v", err)
	}
	if !tx.committed {
		t.Fatalf("expected tx to be committed")
	}
	if callsAtCommit != 0 || eventsAtCommit != 0 {
		t.Fatalf("evictions/events ran before commit completed: evicts=%d events=%d", callsAtCommit, eventsAtCommit)
	}
	if got := len(inv.Calls()); got != 1 {
		t.Fatalf("expected 1 eviction call after commit, got %d", got)
	}
	if len(inv.Calls()[0].keys) != 1 || inv.Calls()[0].keys[0] != "tenancy:grants:v1:user:u1" {
		t.Fatalf("unexpected evicted keys: %+v", inv.Calls()[0].keys)
	}
	if len(inv.Calls()[0].tags) != 1 || inv.Calls()[0].tags[0] != "tenancy:zone:z1" {
		t.Fatalf("unexpected evicted tags: %+v", inv.Calls()[0].tags)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 {
		t.Fatalf("expected 1 event published after commit, got %d", len(received))
	}
}

func TestUnitOfWorkDiscardsEvictionsOnRollback(t *testing.T) {
	inv := &spyInvalidator{}
	bus := eventbus.New()

	published := 0
	bus.Subscribe("tenancy.binding.changed", func(_ context.Context, _ eventbus.Event) error {
		published++
		return nil
	})

	tx := &fakeTx{}
	mgr := db.NewTxManager(&fakeBeginner{tx: tx}, inv, bus)

	wantErr := errors.New("constraint violation")
	err := mgr.RunInTx(context.Background(), func(_ context.Context, uow *db.UnitOfWork) error {
		uow.DeferEvict([]string{"tenancy:grants:v1:user:u1"}, []string{"tenancy:zone:z1"})
		uow.DeferEvent(testEvent{name: "tenancy.binding.changed", id: "b1"})
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected %v, got %v", wantErr, err)
	}
	if !tx.rolledBack {
		t.Fatalf("expected transaction rollback")
	}
	if tx.committed {
		t.Fatalf("transaction must not commit on error")
	}
	if got := len(inv.Calls()); got != 0 {
		t.Fatalf("expected 0 evictions on rollback, got %d", got)
	}
	if published != 0 {
		t.Fatalf("expected 0 published events on rollback, got %d", published)
	}
}

func TestUnitOfWorkDiscardsEvictionsOnCommitFailureAndPanic(t *testing.T) {
	t.Run("commit error", func(t *testing.T) {
		inv := &spyInvalidator{}
		bus := eventbus.New()
		published := 0
		bus.Subscribe("evt", func(_ context.Context, _ eventbus.Event) error {
			published++
			return nil
		})

		commitErr := errors.New("serialization failure")
		tx := &fakeTx{commitErr: commitErr}
		mgr := db.NewTxManager(&fakeBeginner{tx: tx}, inv, bus)

		err := mgr.RunInTx(context.Background(), func(_ context.Context, uow *db.UnitOfWork) error {
			uow.DeferEvict([]string{"k1"}, []string{"t1"})
			uow.DeferEvent(testEvent{name: "evt"})
			return nil
		})
		if !errors.Is(err, commitErr) {
			t.Fatalf("expected commitErr, got %v", err)
		}
		if len(inv.Calls()) != 0 || published != 0 {
			t.Fatalf("expected 0 post-commit actions on commit failure, got evicts=%d events=%d", len(inv.Calls()), published)
		}
	})

	t.Run("panic rolls back and discards", func(t *testing.T) {
		inv := &spyInvalidator{}
		bus := eventbus.New()
		published := 0
		bus.Subscribe("evt", func(_ context.Context, _ eventbus.Event) error {
			published++
			return nil
		})

		tx := &fakeTx{}
		mgr := db.NewTxManager(&fakeBeginner{tx: tx}, inv, bus)

		defer func() {
			r := recover()
			if r == nil {
				t.Fatalf("expected panic to propagate")
			}
			if !tx.rolledBack {
				t.Fatalf("expected rollback on panic")
			}
			if len(inv.Calls()) != 0 || published != 0 {
				t.Fatalf("expected 0 post-commit actions on panic, got evicts=%d events=%d", len(inv.Calls()), published)
			}
		}()

		_ = mgr.RunInTx(context.Background(), func(_ context.Context, uow *db.UnitOfWork) error {
			uow.DeferEvict([]string{"k1"}, []string{"t1"})
			uow.DeferEvent(testEvent{name: "evt"})
			panic("boom")
		})
	})
}

func startEphemeralPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Skip("initdb not installed; skipping real PostgreSQL migration test")
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Skip("pg_ctl not installed; skipping real PostgreSQL migration test")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dataDir := filepath.Join(t.TempDir(), "pgdata")
	sockDir := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "postgres.log")

	initCmd := exec.Command("initdb", "-D", dataDir, "--no-sync", "-A", "trust", "-U", "postgres")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("initdb failed: %v\n%s", err, string(out))
	}

	opts := fmt.Sprintf("-p %d -h 127.0.0.1 -k %s -F", port, sockDir)
	startCmd := exec.Command("pg_ctl", "-D", dataDir, "-l", logFile, "-o", opts, "start")
	if out, err := startCmd.CombinedOutput(); err != nil {
		t.Fatalf("pg_ctl start failed: %v\n%s", err, string(out))
	}
	t.Cleanup(func() {
		stopCmd := exec.Command("pg_ctl", "-D", dataDir, "-m", "immediate", "stop")
		_ = stopCmd.Run()
	})

	dsn := "postgres://postgres@127.0.0.1:" + strconv.Itoa(port) + "/postgres?sslmode=disable"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := db.OpenPool(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPool failed: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestMigrationsSchemaConstraintsAndRealTxManager(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()

	// Run twice to guarantee idempotency.
	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("first RunMigrations failed: %v", err)
	}
	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("second RunMigrations (idempotency) failed: %v", err)
	}

	expectedTables := []string{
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
	for _, tbl := range expectedTables {
		var exists bool
		err := pool.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = $1)`,
			tbl,
		).Scan(&exists)
		if err != nil || !exists {
			t.Fatalf("expected table %q to exist (err=%v)", tbl, err)
		}
	}

	// Verify orchestrator_workflows and orchestrator_workflow_steps required columns.
	requiredWorkflowCols := []string{
		"id", "workflow_type", "app_id", "node_id", "build_node_id",
		"idempotency_key", "status", "current_stage", "attempt", "max_attempts",
		"lease_owner", "lease_expires_at", "payload_json", "last_error",
		"created_at", "updated_at",
	}
	for _, col := range requiredWorkflowCols {
		var exists bool
		err := pool.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'orchestrator_workflows' AND column_name = $1)`,
			col,
		).Scan(&exists)
		if err != nil || !exists {
			t.Fatalf("expected orchestrator_workflows.%s to exist (err=%v)", col, err)
		}
	}

	requiredStepCols := []string{
		"workflow_id", "stage_name", "status", "attempt",
		"output_json", "error_message", "started_at", "finished_at",
	}
	for _, col := range requiredStepCols {
		var exists bool
		err := pool.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'orchestrator_workflow_steps' AND column_name = $1)`,
			col,
		).Scan(&exists)
		if err != nil || !exists {
			t.Fatalf("expected orchestrator_workflow_steps.%s to exist (err=%v)", col, err)
		}
	}

	// Verify tenancy_role_bindings CHECK constraint on all valid and invalid scope combinations.
	_, err := pool.Exec(ctx, `INSERT INTO tenancy_zones (id, slug, name) VALUES ('z1', 'zone-1', 'Zone 1')`)
	if err != nil {
		t.Fatalf("insert zone: %v", err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO tenancy_subzones (id, zone_id, slug, name) VALUES ('s1', 'z1', 'sub-1', 'Sub 1')`)
	if err != nil {
		t.Fatalf("insert subzone: %v", err)
	}

	validBindings := []struct {
		id        string
		scopeType string
		zoneID    any
		subzoneID any
		role      string
	}{
		{"b_global", "global", nil, nil, "global_admin"},
		{"b_cascade", "zone_cascade", "z1", nil, "owner"},
		{"b_zone_only", "zone_only", "z1", nil, "operator"},
		{"b_subzone", "subzone_only", "z1", "s1", "viewer"},
	}
	for _, b := range validBindings {
		if _, err := pool.Exec(ctx,
			`INSERT INTO tenancy_role_bindings (id, user_id, scope_type, zone_id, subzone_id, role) VALUES ($1, 'u1', $2, $3, $4, $5)`,
			b.id, b.scopeType, b.zoneID, b.subzoneID, b.role,
		); err != nil {
			t.Fatalf("valid binding %s failed: %v", b.id, err)
		}
	}

	invalidBindings := []struct {
		name      string
		scopeType string
		zoneID    any
		subzoneID any
	}{
		{"global_with_zone", "global", "z1", nil},
		{"global_with_subzone", "global", "z1", "s1"},
		{"zone_cascade_without_zone", "zone_cascade", nil, nil},
		{"zone_cascade_with_subzone", "zone_cascade", "z1", "s1"},
		{"zone_only_without_zone", "zone_only", nil, nil},
		{"zone_only_with_subzone", "zone_only", "z1", "s1"},
		{"subzone_only_without_zone", "subzone_only", nil, "s1"},
		{"subzone_only_without_subzone", "subzone_only", "z1", nil},
	}
	for _, b := range invalidBindings {
		if _, err := pool.Exec(ctx,
			`INSERT INTO tenancy_role_bindings (id, user_id, scope_type, zone_id, subzone_id, role) VALUES ($1, 'u1', $2, $3, $4, 'viewer')`,
			"bad_"+b.name, b.scopeType, b.zoneID, b.subzoneID,
		); err == nil {
			t.Fatalf("expected CHECK constraint failure for %s, but insert succeeded", b.name)
		}
	}

	// Verify real PgTxManager commits + evicts and rolls back + discards.
	inv := &spyInvalidator{}
	bus := eventbus.New()
	mgr := db.NewTxManager(pool, inv, bus)

	if err := mgr.RunInTx(ctx, func(ctx context.Context, uow *db.UnitOfWork) error {
		_, err := uow.Tx().Exec(ctx, `INSERT INTO tenancy_zones (id, slug, name) VALUES ('z2', 'zone-2', 'Zone 2')`)
		if err != nil {
			return err
		}
		uow.DeferEvict([]string{"tenancy:zone:v1:z2"}, nil)
		return nil
	}); err != nil {
		t.Fatalf("real commit RunInTx failed: %v", err)
	}
	if len(inv.Calls()) != 1 {
		t.Fatalf("expected 1 eviction after real commit, got %d", len(inv.Calls()))
	}

	_ = mgr.RunInTx(ctx, func(ctx context.Context, uow *db.UnitOfWork) error {
		_, err := uow.Tx().Exec(ctx, `INSERT INTO tenancy_zones (id, slug, name) VALUES ('z3', 'zone-3', 'Zone 3')`)
		if err != nil {
			return err
		}
		uow.DeferEvict([]string{"tenancy:zone:v1:z3"}, nil)
		return errors.New("abort")
	})
	if len(inv.Calls()) != 1 {
		t.Fatalf("expected eviction count to remain 1 after rollback, got %d", len(inv.Calls()))
	}
	var z3Count int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM tenancy_zones WHERE id = 'z3'`).Scan(&z3Count); err != nil {
		t.Fatalf("count z3: %v", err)
	}
	if z3Count != 0 {
		t.Fatalf("expected z3 to be rolled back, got count=%d", z3Count)
	}
}
