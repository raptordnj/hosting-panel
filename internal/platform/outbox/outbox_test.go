package outbox_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/coordination"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/eventbus"
	"github.com/hosting-panel/hosting-panel/internal/platform/outbox"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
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

func startEphemeralDurableValkey(t *testing.T) *redis.Client {
	t.Helper()

	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server is required for outbox tests: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cmd := exec.Command(bin,
		"--bind", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"--maxmemory-policy", queue.PolicyNoEviction,
		"--appendonly", "yes",
		"--dir", t.TempDir(),
		"--loglevel", "warning",
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start valkey-server: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = client.Close() })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		err := client.Ping(ctx).Err()
		cancel()
		if err == nil {
			if err := queue.VerifyValkeyPolicy(context.Background(), client, queue.PolicyNoEviction); err != nil {
				t.Fatalf("VerifyValkeyPolicy: %v", err)
			}
			return client
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("valkey-server (%s) did not become ready in time", addr)
	return nil
}

type richDomainEvent struct {
	Name   string `json:"name"`
	AppID  string `json:"app_id"`
	Action string `json:"action"`
	idem   string
	trace  string
}

func (e richDomainEvent) EventName() string      { return e.Name }
func (e richDomainEvent) AggregateID() string    { return e.AppID }
func (e richDomainEvent) IdempotencyKey() string { return e.idem }
func (e richDomainEvent) TraceID() string        { return e.trace }

type traceCtxKey struct{}

// faultyQueue delegates to a real queue.DurableQueue while injecting controlled Enqueue failures.
type faultyQueue struct {
	queue.DurableQueue
	failRemaining atomic.Int32
	failErr       error
}

func (f *faultyQueue) Enqueue(ctx context.Context, stream string, payload []byte) (string, error) {
	for {
		cur := f.failRemaining.Load()
		if cur <= 0 {
			break
		}
		if f.failRemaining.CompareAndSwap(cur, cur-1) {
			return "", f.failErr
		}
	}
	return f.DurableQueue.Enqueue(ctx, stream, payload)
}

func TestComputeBackoffExponentialAndCapped(t *testing.T) {
	base := 1 * time.Second
	max := 10 * time.Second

	cases := []struct {
		attempt int
		want    time.Duration
	}{
		{0, 1 * time.Second},
		{1, 1 * time.Second},
		{2, 2 * time.Second},
		{3, 4 * time.Second},
		{4, 8 * time.Second},
		{5, 10 * time.Second},
		{64, 10 * time.Second}, // overflow-safe cap
	}
	for _, tc := range cases {
		if got := outbox.ComputeBackoff(tc.attempt, base, max); got != tc.want {
			t.Fatalf("ComputeBackoff(%d) = %s, want %s", tc.attempt, got, tc.want)
		}
	}
}

func TestStoreAndRelayValidation(t *testing.T) {
	if _, err := outbox.NewStore(nil); !errors.Is(err, outbox.ErrNilDB) {
		t.Fatalf("expected ErrNilDB, got %v", err)
	}
	if _, err := outbox.NewRelay(outbox.RelayConfig{}); err == nil {
		t.Fatalf("expected NewRelay error on missing dependencies")
	}
}

func TestStoreInsertClaimSkipLockedVisibilityAndPendingLag(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()
	clk := coordination.NewFakeClock(time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC))

	store, err := outbox.NewStore(pool, outbox.WithClock(clk))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Insert validation errors.
	if _, err := store.InsertTx(ctx, nil, outbox.InsertInput{EventName: "a"}); !errors.Is(err, outbox.ErrNilTx) {
		t.Fatalf("expected ErrNilTx, got %v", err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := store.InsertTx(ctx, tx, outbox.InsertInput{EventName: ""}); !errors.Is(err, outbox.ErrEmptyEventName) {
		t.Fatalf("expected ErrEmptyEventName, got %v", err)
	}
	if _, err := store.InsertTx(ctx, tx, outbox.InsertInput{EventName: "x", PayloadJSON: []byte("{invalid")}); !errors.Is(err, outbox.ErrInvalidPayload) {
		t.Fatalf("expected ErrInvalidPayload, got %v", err)
	}

	// Insert 3 events: 2 due now, 1 scheduled +30s in the future.
	e1, err := store.InsertTx(ctx, tx, outbox.InsertInput{
		ID:             "evt-1",
		EventName:      "app.deployed",
		AggregateID:    "app-1",
		PayloadJSON:    []byte(`{"seq":1}`),
		TraceID:        "trace-1",
		IdempotencyKey: "deploy:app-1:v1",
	})
	if err != nil {
		t.Fatalf("InsertTx e1: %v", err)
	}
	clk.Advance(10 * time.Millisecond)
	e2, err := store.InsertTx(ctx, tx, outbox.InsertInput{
		ID:          "evt-2",
		EventName:   "app.deployed",
		AggregateID: "app-2",
		PayloadJSON: []byte(`{"seq":2}`),
	})
	if err != nil {
		t.Fatalf("InsertTx e2: %v", err)
	}
	clk.Advance(10 * time.Millisecond)
	e3, err := store.InsertTx(ctx, tx, outbox.InsertInput{
		ID:          "evt-3",
		EventName:   "app.scheduled",
		AggregateID: "app-3",
		PayloadJSON: []byte(`{"seq":3}`),
		AvailableAt: clk.Now().Add(30 * time.Second),
	})
	if err != nil {
		t.Fatalf("InsertTx e3: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Duplicate non-empty idempotency_key must return ErrDuplicateIdempotencyKey.
	dupTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("Begin dupTx: %v", err)
	}
	if _, err := store.InsertTx(ctx, dupTx, outbox.InsertInput{
		EventName:      "app.deployed",
		PayloadJSON:    []byte(`{}`),
		IdempotencyKey: "deploy:app-1:v1",
	}); !errors.Is(err, outbox.ErrDuplicateIdempotencyKey) {
		t.Fatalf("expected ErrDuplicateIdempotencyKey, got %v", err)
	}
	_ = dupTx.Rollback(ctx)

	// Duplicate primary key id with a distinct non-empty idempotency_key must NOT be misclassified as ErrDuplicateIdempotencyKey.
	dupPKTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("Begin dupPKTx: %v", err)
	}
	_, pkErr := store.InsertTx(ctx, dupPKTx, outbox.InsertInput{
		ID:             e1.ID,
		EventName:      "app.deployed",
		PayloadJSON:    []byte(`{}`),
		IdempotencyKey: "deploy:app-1:distinct-key",
	})
	if pkErr == nil {
		t.Fatalf("expected primary key violation error on duplicate ID")
	}
	if errors.Is(pkErr, outbox.ErrDuplicateIdempotencyKey) {
		t.Fatalf("duplicate primary key id must NOT be classified as ErrDuplicateIdempotencyKey: %v", pkErr)
	}
	_ = dupPKTx.Rollback(ctx)

	// PendingLag reflects 3 pending events and age of oldest.
	clk.Advance(5 * time.Second)
	lag, err := store.PendingLag(ctx)
	if err != nil {
		t.Fatalf("PendingLag: %v", err)
	}
	if lag.PendingCount != 3 || lag.DeadLetters != 0 {
		t.Fatalf("unexpected lag counts: %+v", lag)
	}
	if lag.OldestAge < 5*time.Second {
		t.Fatalf("expected OldestAge >= 5s, got %s", lag.OldestAge)
	}

	// Prove FOR UPDATE SKIP LOCKED: hold an explicit row lock on evt-1 in another tx;
	// ClaimBatch MUST skip evt-1 without blocking and immediately claim evt-2!
	lockTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("Begin lockTx: %v", err)
	}
	var lockedID string
	if err := lockTx.QueryRow(ctx, `SELECT id FROM core_outbox_events WHERE id = $1 FOR UPDATE`, e1.ID).Scan(&lockedID); err != nil {
		t.Fatalf("lock evt-1: %v", err)
	}

	batch1, err := store.ClaimBatch(ctx, 10, 10*time.Second)
	if err != nil {
		t.Fatalf("ClaimBatch while evt-1 locked: %v", err)
	}
	if len(batch1) != 1 || batch1[0].ID != e2.ID || batch1[0].Attempts != 1 {
		t.Fatalf("expected only unlocked due event evt-2 (attempts=1), got %+v", batch1)
	}
	_ = lockTx.Rollback(ctx)

	// Now evt-1 is unlocked -> next ClaimBatch claims evt-1 (evt-2 is leased for 10s, evt-3 is due at +30s).
	batch2, err := store.ClaimBatch(ctx, 10, 10*time.Second)
	if err != nil {
		t.Fatalf("ClaimBatch after unlock: %v", err)
	}
	if len(batch2) != 1 || batch2[0].ID != e1.ID || batch2[0].Attempts != 1 {
		t.Fatalf("expected evt-1, got %+v", batch2)
	}

	// Mark evt-1 published; leave evt-2 unacknowledged to simulate relay crash.
	if err := store.MarkPublished(ctx, e1.ID); err != nil {
		t.Fatalf("MarkPublished evt-1: %v", err)
	}
	gotE1, err := store.Get(ctx, e1.ID)
	if err != nil || gotE1.Status != outbox.StatusPublished || gotE1.PublishedAt == nil {
		t.Fatalf("unexpected published evt-1: err=%v evt=%+v", err, gotE1)
	}
	// Re-marking an already published event returns ErrEventNotFound.
	if err := store.MarkPublished(ctx, e1.ID); !errors.Is(err, outbox.ErrEventNotFound) {
		t.Fatalf("expected ErrEventNotFound on double publish, got %v", err)
	}

	// Crash recovery: advance clock past claimTTL (10s) -> evt-2 is reclaimed with attempts=2!
	clk.Advance(10 * time.Second)
	reclaimed, err := store.ClaimBatch(ctx, 10, 10*time.Second)
	if err != nil {
		t.Fatalf("ClaimBatch reclaim evt-2: %v", err)
	}
	if len(reclaimed) != 1 || reclaimed[0].ID != e2.ID || reclaimed[0].Attempts != 2 {
		t.Fatalf("expected reclaimed evt-2 with attempts=2, got %+v", reclaimed)
	}

	// Mark evt-2 dead_letter.
	if err := store.MarkDeadLetter(ctx, e2.ID, "poison message"); err != nil {
		t.Fatalf("MarkDeadLetter evt-2: %v", err)
	}

	// Advance clock past evt-3's scheduled AvailableAt -> evt-3 becomes claimable.
	clk.Advance(20 * time.Second)
	batch3, err := store.ClaimBatch(ctx, 10, 10*time.Second)
	if err != nil {
		t.Fatalf("ClaimBatch evt-3: %v", err)
	}
	if len(batch3) != 1 || batch3[0].ID != e3.ID {
		t.Fatalf("expected evt-3, got %+v", batch3)
	}

	lag2, err := store.PendingLag(ctx)
	if err != nil {
		t.Fatalf("PendingLag after transitions: %v", err)
	}
	if lag2.PendingCount != 1 || lag2.DeadLetters != 1 {
		t.Fatalf("expected pending=1 dead_letters=1, got %+v", lag2)
	}
}

func TestStoreConcurrentClaimBatchDisjoint(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()

	store, err := outbox.NewStore(pool)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	const totalEvents = 40
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	for i := 0; i < totalEvents; i++ {
		if _, err := store.InsertTx(ctx, tx, outbox.InsertInput{
			ID:          fmt.Sprintf("conc-evt-%03d", i),
			EventName:   "batch.item",
			PayloadJSON: []byte(fmt.Sprintf(`{"i":%d}`, i)),
		}); err != nil {
			t.Fatalf("InsertTx %d: %v", i, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	const workers = 5
	startCh := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	seen := make(map[string]int, totalEvents)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startCh
			for {
				batch, err := store.ClaimBatch(ctx, 4, 30*time.Second)
				if err != nil {
					t.Errorf("ClaimBatch: %v", err)
					return
				}
				if len(batch) == 0 {
					return
				}
				mu.Lock()
				for _, evt := range batch {
					seen[evt.ID]++
				}
				mu.Unlock()
			}
		}()
	}

	close(startCh)
	wg.Wait()

	if len(seen) != totalEvents {
		t.Fatalf("claimed %d unique events, want %d", len(seen), totalEvents)
	}
	for id, count := range seen {
		if count != 1 {
			t.Fatalf("event %q claimed %d times, want strictly 1", id, count)
		}
	}
}

func TestTransactionalOutboxWithPgTxManagerAndCrashSafety(t *testing.T) {
	pool := startEphemeralPostgres(t)
	valkey := startEphemeralDurableValkey(t)
	ctx := context.Background()

	store, err := outbox.NewStore(pool, outbox.WithTraceIDExtractor(func(c context.Context) string {
		if v, ok := c.Value(traceCtxKey{}).(string); ok {
			return v
		}
		return ""
	}))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	bus := eventbus.New()
	var inProcCount atomic.Int32
	bus.Subscribe("tenancy.zone.created", func(_ context.Context, _ eventbus.Event) error {
		inProcCount.Add(1)
		return nil
	})

	txMgr := db.NewTxManager(pool, nil, bus, db.WithOutboxWriter(store))
	tracedCtx := context.WithValue(ctx, traceCtxKey{}, "trace-abc-123")

	// 1. Committed tx writes BOTH business row and outbox row atomically + notifies in-process bus.
	err = txMgr.RunInTx(tracedCtx, func(txCtx context.Context, uow *db.UnitOfWork) error {
		if _, err := uow.Tx().Exec(txCtx, `INSERT INTO tenancy_zones (id, slug, name) VALUES ('z-ok', 'zone-ok', 'Zone OK')`); err != nil {
			return err
		}
		uow.DeferEvent(richDomainEvent{
			Name:   "tenancy.zone.created",
			AppID:  "z-ok",
			Action: "create",
			idem:   "zone-create-z-ok",
		})
		return nil
	})
	if err != nil {
		t.Fatalf("RunInTx commit failed: %v", err)
	}
	if inProcCount.Load() != 1 {
		t.Fatalf("expected 1 in-process bus notification, got %d", inProcCount.Load())
	}

	// 2. Rolled-back tx leaves ZERO business rows and ZERO outbox rows.
	_ = txMgr.RunInTx(tracedCtx, func(txCtx context.Context, uow *db.UnitOfWork) error {
		if _, err := uow.Tx().Exec(txCtx, `INSERT INTO tenancy_zones (id, slug, name) VALUES ('z-rb', 'zone-rb', 'Zone RB')`); err != nil {
			return err
		}
		uow.DeferEvent(richDomainEvent{
			Name:   "tenancy.zone.created",
			AppID:  "z-rb",
			Action: "create",
			idem:   "zone-create-z-rb",
		})
		return errors.New("abort transaction")
	})
	if inProcCount.Load() != 1 {
		t.Fatalf("rolled-back tx must not notify bus, got %d", inProcCount.Load())
	}

	// 3. Simulated immediate crash right after commit (no bus wired): event is still durably saved in PG!
	crashMgr := db.NewTxManager(pool, nil, nil, db.WithOutboxWriter(store))
	err = crashMgr.RunInTx(tracedCtx, func(txCtx context.Context, uow *db.UnitOfWork) error {
		if _, err := uow.Tx().Exec(txCtx, `INSERT INTO tenancy_zones (id, slug, name) VALUES ('z-crash', 'zone-crash', 'Zone Crash')`); err != nil {
			return err
		}
		uow.DeferEvent(richDomainEvent{
			Name:   "tenancy.zone.created",
			AppID:  "z-crash",
			Action: "create",
			idem:   "zone-create-z-crash",
			trace:  "explicit-trace-999",
		})
		return nil
	})
	if err != nil {
		t.Fatalf("crashMgr RunInTx failed: %v", err)
	}

	// Relay both committed events to real durable Valkey Stream panel:events:v1.
	streamQueue := queue.NewRedisStreamQueue(valkey)
	elector, err := coordination.NewElector(pool, coordination.Config{
		LeaseName: "test-outbox-relay",
		HolderID:  "relay-1",
		LeaseTTL:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewElector: %v", err)
	}
	relay, err := outbox.NewRelay(outbox.RelayConfig{
		Store:   store,
		Queue:   streamQueue,
		Elector: elector,
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}

	processed, err := relay.ProcessOnce(ctx)
	if err != nil {
		t.Fatalf("ProcessOnce failed: %v", err)
	}
	if processed != 2 {
		t.Fatalf("expected 2 committed outbox events relayed, got %d", processed)
	}

	entries, err := valkey.XRange(ctx, outbox.DefaultStream, "-", "+").Result()
	if err != nil {
		t.Fatalf("XRange %s: %v", outbox.DefaultStream, err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries in %s, got %d", outbox.DefaultStream, len(entries))
	}

	var env1, env2 outbox.Envelope
	if err := json.Unmarshal([]byte(entries[0].Values["payload"].(string)), &env1); err != nil {
		t.Fatalf("unmarshal env1: %v", err)
	}
	if err := json.Unmarshal([]byte(entries[1].Values["payload"].(string)), &env2); err != nil {
		t.Fatalf("unmarshal env2: %v", err)
	}

	if env1.EventName != "tenancy.zone.created" || env1.AggregateID != "z-ok" || env1.TraceID != "trace-abc-123" || env1.IdempotencyKey != "zone-create-z-ok" {
		t.Fatalf("unexpected env1: %+v", env1)
	}
	if env2.EventName != "tenancy.zone.created" || env2.AggregateID != "z-crash" || env2.TraceID != "explicit-trace-999" || env2.IdempotencyKey != "zone-create-z-crash" {
		t.Fatalf("unexpected env2: %+v", env2)
	}

	lag, err := store.PendingLag(ctx)
	if err != nil {
		t.Fatalf("PendingLag: %v", err)
	}
	if lag.PendingCount != 0 || lag.DeadLetters != 0 {
		t.Fatalf("expected 0 pending and 0 dead_letters after relay, got %+v", lag)
	}
}

func TestRelayBackoffRetryAndDLQToRealValkey(t *testing.T) {
	pool := startEphemeralPostgres(t)
	valkey := startEphemeralDurableValkey(t)
	ctx := context.Background()
	clk := coordination.NewFakeClock(time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC))

	store, err := outbox.NewStore(pool, outbox.WithClock(clk))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Insert two events: one poison event (fails all 3 attempts -> DLQ), one transient event (fails once, then succeeds).
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	poisonEvt, err := store.InsertTx(ctx, tx, outbox.InsertInput{
		ID:          "poison-1",
		EventName:   "billing.charge.failed",
		AggregateID: "acct-9",
		PayloadJSON: []byte(`{"amount":500}`),
	})
	if err != nil {
		t.Fatalf("InsertTx poison: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	realQueue := queue.NewRedisStreamQueue(valkey)
	fq := &faultyQueue{
		DurableQueue: realQueue,
		failErr:      errors.New("valkey stream quota exceeded"),
	}
	fq.failRemaining.Store(3) // fail all 3 attempts for poison-1

	elector, err := coordination.NewElector(pool, coordination.Config{
		LeaseName: "dlq-relay-test",
		HolderID:  "relay-1",
		LeaseTTL:  5 * time.Second,
		Clock:     clk,
	})
	if err != nil {
		t.Fatalf("NewElector: %v", err)
	}

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		Store:       store,
		Queue:       fq,
		Elector:     elector,
		MaxAttempts: 3,
		BaseBackoff: 2 * time.Second,
		MaxBackoff:  30 * time.Second,
		Clock:       clk,
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}

	// Attempt 1 fails -> backoff 2s.
	n, err := relay.ProcessOnce(ctx)
	if n != 1 || err == nil {
		t.Fatalf("attempt 1: n=%d err=%v, want n=1 and error", n, err)
	}
	// Before 2s elapses, event must NOT be claimed!
	clk.Advance(1 * time.Second)
	if n, err := relay.ProcessOnce(ctx); err != nil || n != 0 {
		t.Fatalf("expected 0 claimed during backoff window, got n=%d err=%v", n, err)
	}

	// At +2s total, Attempt 2 runs and fails -> backoff 4s (2 * 2s).
	clk.Advance(1 * time.Second)
	n, err = relay.ProcessOnce(ctx)
	if n != 1 || err == nil {
		t.Fatalf("attempt 2: n=%d err=%v, want n=1 and error", n, err)
	}
	// At +3s (less than 4s), must NOT be claimed!
	clk.Advance(3 * time.Second)
	if n, err := relay.ProcessOnce(ctx); err != nil || n != 0 {
		t.Fatalf("expected 0 claimed before 4s backoff expires, got n=%d err=%v", n, err)
	}

	// At +4s total, Attempt 3 (MaxAttempts) runs, fails, moves to panel:events:dlq:v1, and marks PG dead_letter!
	clk.Advance(1 * time.Second)
	n, err = relay.ProcessOnce(ctx)
	if n != 1 || err == nil {
		t.Fatalf("attempt 3: n=%d err=%v, want n=1 and error", n, err)
	}

	row, err := store.Get(ctx, poisonEvt.ID)
	if err != nil {
		t.Fatalf("Get poison-1: %v", err)
	}
	if row.Status != outbox.StatusDeadLetter || row.Attempts != 3 || row.LastError == "" {
		t.Fatalf("expected dead_letter after 3 attempts, got %+v", row)
	}

	dlqEntries, err := valkey.XRange(ctx, outbox.DefaultDLQStream, "-", "+").Result()
	if err != nil {
		t.Fatalf("XRange DLQ: %v", err)
	}
	if len(dlqEntries) != 1 {
		t.Fatalf("expected 1 DLQ stream entry, got %d", len(dlqEntries))
	}
	if dlqEntries[0].Values["original_msg_id"] != poisonEvt.ID {
		t.Fatalf("DLQ original_msg_id = %v, want %q", dlqEntries[0].Values["original_msg_id"], poisonEvt.ID)
	}
	if dlqEntries[0].Values["reason"] != "valkey stream quota exceeded" {
		t.Fatalf("unexpected DLQ reason: %v", dlqEntries[0].Values["reason"])
	}

	// Now test transient failure -> recovery on attempt 2!
	tx2, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("Begin tx2: %v", err)
	}
	transientEvt, err := store.InsertTx(ctx, tx2, outbox.InsertInput{
		ID:          "transient-1",
		EventName:   "domain.tls.renewed",
		PayloadJSON: []byte(`{"domain":"ok.example.com"}`),
	})
	if err != nil {
		t.Fatalf("InsertTx transient: %v", err)
	}
	if err := tx2.Commit(ctx); err != nil {
		t.Fatalf("Commit tx2: %v", err)
	}

	fq.failRemaining.Store(1) // fail attempt 1 only
	if _, err := relay.ProcessOnce(ctx); err == nil {
		t.Fatalf("expected attempt 1 of transient-1 to fail")
	}
	clk.Advance(2 * time.Second)
	if n, err := relay.ProcessOnce(ctx); err != nil || n != 1 {
		t.Fatalf("expected attempt 2 of transient-1 to succeed: n=%d err=%v", n, err)
	}

	recRow, err := store.Get(ctx, transientEvt.ID)
	if err != nil || recRow.Status != outbox.StatusPublished || recRow.Attempts != 2 {
		t.Fatalf("expected transient-1 published on attempt 2, got err=%v row=%+v", err, recRow)
	}

	stats := relay.Stats()
	if stats.Published != 1 || stats.Retried != 3 || stats.DeadLettered != 1 {
		t.Fatalf("unexpected relay stats: %+v", stats)
	}
}

func TestRelayLeaderGatedLoopAndCleanFailoverShutdown(t *testing.T) {
	pool := startEphemeralPostgres(t)
	valkey := startEphemeralDurableValkey(t)
	ctx := context.Background()

	store, err := outbox.NewStore(pool)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	streamQueue := queue.NewRedisStreamQueue(valkey)

	electorA, err := coordination.NewElector(pool, coordination.Config{
		LeaseName:     "outbox-relay-ha",
		HolderID:      "relay-a",
		LeaseTTL:      500 * time.Millisecond,
		RenewInterval: 100 * time.Millisecond,
		RetryInterval: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewElector A: %v", err)
	}
	electorB, err := coordination.NewElector(pool, coordination.Config{
		LeaseName:     "outbox-relay-ha",
		HolderID:      "relay-b",
		LeaseTTL:      500 * time.Millisecond,
		RenewInterval: 100 * time.Millisecond,
		RetryInterval: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewElector B: %v", err)
	}

	var lagCallbacks atomic.Int64
	relayA, err := outbox.NewRelay(outbox.RelayConfig{
		Store:        store,
		Queue:        streamQueue,
		Elector:      electorA,
		PollInterval: 25 * time.Millisecond,
		OnLag:        func(outbox.LagStats) { lagCallbacks.Add(1) },
	})
	if err != nil {
		t.Fatalf("NewRelay A: %v", err)
	}
	relayB, err := outbox.NewRelay(outbox.RelayConfig{
		Store:        store,
		Queue:        streamQueue,
		Elector:      electorB,
		PollInterval: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewRelay B: %v", err)
	}

	ctxA, cancelA := context.WithCancel(ctx)
	defer cancelA()
	ctxB, cancelB := context.WithCancel(ctx)
	defer cancelB()

	doneA := make(chan error, 1)
	go func() { doneA <- relayA.Run(ctxA) }()

	// Wait until relay-a wins leadership before starting standby relay-b.
	waitUntil(t, 3*time.Second, func() bool { return electorA.IsLeader() }, "relay-a to become leader")

	doneB := make(chan error, 1)
	go func() { doneB <- relayB.Run(ctxB) }()

	// Insert 3 events; ONLY leader relay-a should publish them while relay-b stays standby.
	insertBatch := func(prefix string, count int) {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatalf("Begin: %v", err)
		}
		for i := 0; i < count; i++ {
			if _, err := store.InsertTx(ctx, tx, outbox.InsertInput{
				ID:          fmt.Sprintf("%s-%d", prefix, i),
				EventName:   "ha.event",
				PayloadJSON: []byte(fmt.Sprintf(`{"batch":%q,"i":%d}`, prefix, i)),
			}); err != nil {
				t.Fatalf("InsertTx: %v", err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("Commit: %v", err)
		}
	}

	insertBatch("phase1", 3)
	waitUntil(t, 3*time.Second, func() bool {
		return relayA.Stats().Published == 3
	}, "relay-a to publish phase1 events")

	if relayB.Stats().Published != 0 {
		t.Fatalf("standby relay-b must not publish while relay-a is leader, got %d", relayB.Stats().Published)
	}
	if lagCallbacks.Load() == 0 {
		t.Fatalf("expected OnLag callback to be invoked by active leader relay")
	}

	// Shut down relay-a cleanly; standby relay-b must take over leadership and relay phase2 events!
	cancelA()
	if err := <-doneA; !errors.Is(err, context.Canceled) {
		t.Fatalf("relay-a Run exit = %v, want context.Canceled", err)
	}

	waitUntil(t, 3*time.Second, func() bool { return electorB.IsLeader() }, "relay-b to take over leadership")

	insertBatch("phase2", 2)
	waitUntil(t, 3*time.Second, func() bool {
		return relayB.Stats().Published == 2
	}, "relay-b to publish phase2 events")

	entries, err := valkey.XRange(ctx, outbox.DefaultStream, "-", "+").Result()
	if err != nil {
		t.Fatalf("XRange %s: %v", outbox.DefaultStream, err)
	}
	if len(entries) != 5 {
		t.Fatalf("expected 5 total events in %s, got %d", outbox.DefaultStream, len(entries))
	}

	cancelB()
	if err := <-doneB; !errors.Is(err, context.Canceled) {
		t.Fatalf("relay-b Run exit = %v, want context.Canceled", err)
	}
}

// cancelOnEnqueueQueue cancels ctx during Enqueue to simulate shutdown or leader lease loss mid-publish.
type cancelOnEnqueueQueue struct {
	queue.DurableQueue
	cancel context.CancelFunc
	called atomic.Bool
}

func (q *cancelOnEnqueueQueue) Enqueue(ctx context.Context, stream string, payload []byte) (string, error) {
	if q.called.CompareAndSwap(false, true) {
		q.cancel()
		return "", ctx.Err()
	}
	return q.DurableQueue.Enqueue(ctx, stream, payload)
}

func TestRelayContextCancelDuringEnqueueAtMaxAttemptsLeavesEventPending(t *testing.T) {
	pool := startEphemeralPostgres(t)
	valkey := startEphemeralDurableValkey(t)
	ctx := context.Background()
	clk := coordination.NewFakeClock(time.Date(2026, 9, 2, 0, 0, 0, 0, time.UTC))

	store, err := outbox.NewStore(pool, outbox.WithClock(clk))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	evt, err := store.InsertTx(ctx, tx, outbox.InsertInput{
		ID:          "cancel-at-max-1",
		EventName:   "apps.deploy.completed",
		AggregateID: "app-42",
		PayloadJSON: []byte(`{"ok":true}`),
	})
	if err != nil {
		t.Fatalf("InsertTx: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	realQueue := queue.NewRedisStreamQueue(valkey)
	runCtx, cancelRun := context.WithCancel(ctx)
	cancelQ := &cancelOnEnqueueQueue{
		DurableQueue: realQueue,
		cancel:       cancelRun,
	}

	elector, err := coordination.NewElector(pool, coordination.Config{
		LeaseName: "cancel-safety-test",
		HolderID:  "relay-1",
		LeaseTTL:  5 * time.Second,
		Clock:     clk,
	})
	if err != nil {
		t.Fatalf("NewElector: %v", err)
	}

	// MaxAttempts = 1 so the very first claim puts evt.Attempts == MaxAttempts!
	const claimTTL = 10 * time.Second
	relay, err := outbox.NewRelay(outbox.RelayConfig{
		Store:       store,
		Queue:       cancelQ,
		Elector:     elector,
		ClaimTTL:    claimTTL,
		MaxAttempts: 1,
		Clock:       clk,
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}

	_, err = relay.ProcessOnce(runCtx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled when ctx cancels during Enqueue, got %v", err)
	}

	// Row MUST remain pending (NOT dead_letter) and DLQ stream MUST have 0 entries!
	row, err := store.Get(ctx, evt.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if row.Status != outbox.StatusPending {
		t.Fatalf("expected status=%q after ctx cancel during Enqueue, got %q (last_error=%q)", outbox.StatusPending, row.Status, row.LastError)
	}
	dlqEntries, err := valkey.XRange(ctx, outbox.DefaultDLQStream, "-", "+").Result()
	if err != nil {
		t.Fatalf("XRange DLQ: %v", err)
	}
	if len(dlqEntries) != 0 {
		t.Fatalf("expected 0 DLQ entries when ctx was cancelled, got %d", len(dlqEntries))
	}
	stats := relay.Stats()
	if stats.DeadLettered != 0 || stats.Retried != 0 {
		t.Fatalf("expected 0 dead_lettered and 0 retried on ctx cancel, got %+v", stats)
	}

	// Once visibility lease expires, the next leader reclaims and publishes cleanly!
	clk.Advance(claimTTL)
	recoveryRelay, err := outbox.NewRelay(outbox.RelayConfig{
		Store:       store,
		Queue:       realQueue,
		Elector:     elector,
		ClaimTTL:    claimTTL,
		MaxAttempts: 3,
		Clock:       clk,
	})
	if err != nil {
		t.Fatalf("NewRelay recovery: %v", err)
	}
	n, err := recoveryRelay.ProcessOnce(ctx)
	if err != nil || n != 1 {
		t.Fatalf("recovery ProcessOnce: n=%d err=%v, want n=1 nil", n, err)
	}
	publishedRow, err := store.Get(ctx, evt.ID)
	if err != nil || publishedRow.Status != outbox.StatusPublished {
		t.Fatalf("expected event published by next leader, got err=%v row=%+v", err, publishedRow)
	}
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, desc)
}
