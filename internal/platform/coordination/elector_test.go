package coordination_test

import (
	"context"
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
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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
		t.Fatalf("allocate ephemeral port: %v", err)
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

// flippableExecutor wraps a real QueryExecutor and allows simulating network/DB partitions.
type flippableExecutor struct {
	inner   coordination.QueryExecutor
	failing atomic.Bool
}

func (f *flippableExecutor) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if f.failing.Load() {
		return errRow{err: errors.New("simulated database partition")}
	}
	return f.inner.QueryRow(ctx, sql, args...)
}

func (f *flippableExecutor) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if f.failing.Load() {
		return pgconn.CommandTag{}, errors.New("simulated database partition")
	}
	return f.inner.Exec(ctx, sql, args...)
}

type errRow struct{ err error }

func (r errRow) Scan(...any) error { return r.err }

func TestFakeClockDeterministicTimers(t *testing.T) {
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := coordination.NewFakeClock(t0)

	if !clk.Now().Equal(t0) {
		t.Fatalf("Now() = %v, want %v", clk.Now(), t0)
	}

	ch5 := clk.After(5 * time.Second)
	ch2 := clk.After(2 * time.Second)
	if got := clk.PendingTimers(); got != 2 {
		t.Fatalf("PendingTimers() = %d, want 2", got)
	}

	clk.Advance(1 * time.Second)
	select {
	case <-ch2:
		t.Fatalf("ch2 fired early")
	default:
	}

	clk.Advance(1 * time.Second)
	select {
	case got := <-ch2:
		if !got.Equal(t0.Add(2 * time.Second)) {
			t.Fatalf("ch2 time = %v, want %v", got, t0.Add(2*time.Second))
		}
	default:
		t.Fatalf("expected ch2 to fire at +2s")
	}

	select {
	case <-ch5:
		t.Fatalf("ch5 should not have fired yet")
	default:
	}

	clk.Set(t0.Add(10 * time.Second))
	select {
	case got := <-ch5:
		if !got.Equal(t0.Add(10 * time.Second)) {
			t.Fatalf("ch5 time = %v, want %v", got, t0.Add(10*time.Second))
		}
	default:
		t.Fatalf("expected ch5 to fire after Set(+10s)")
	}
	if got := clk.PendingTimers(); got != 0 {
		t.Fatalf("PendingTimers() = %d, want 0", got)
	}
}

func TestNewElectorValidation(t *testing.T) {
	dummy := &flippableExecutor{}
	if _, err := coordination.NewElector(nil, coordination.Config{LeaseName: "l1"}); !errors.Is(err, coordination.ErrNilExecutor) {
		t.Fatalf("expected ErrNilExecutor, got %v", err)
	}
	if _, err := coordination.NewElector(dummy, coordination.Config{LeaseName: "   "}); !errors.Is(err, coordination.ErrEmptyLeaseName) {
		t.Fatalf("expected ErrEmptyLeaseName, got %v", err)
	}
	if _, err := coordination.NewElector(dummy, coordination.Config{
		LeaseName:     "l1",
		LeaseTTL:      5 * time.Second,
		RenewInterval: 5 * time.Second,
	}); !errors.Is(err, coordination.ErrInvalidTiming) {
		t.Fatalf("expected ErrInvalidTiming, got %v", err)
	}

	e, err := coordination.NewElector(dummy, coordination.Config{LeaseName: "l1"})
	if err != nil {
		t.Fatalf("unexpected NewElector error: %v", err)
	}
	if e.LeaseName() != "l1" || e.HolderID() == "" {
		t.Fatalf("unexpected elector metadata: lease=%q holder=%q", e.LeaseName(), e.HolderID())
	}
}

func TestElectorPostgresAcquireRenewReleaseAndMonotonicFencingTokens(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()
	clk := coordination.NewFakeClock(time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC))

	const ttl = 6 * time.Second
	electorA, err := coordination.NewElector(pool, coordination.Config{
		LeaseName: "outbox-relay",
		HolderID:  "node-a",
		LeaseTTL:  ttl,
		Clock:     clk,
	})
	if err != nil {
		t.Fatalf("NewElector A: %v", err)
	}
	electorB, err := coordination.NewElector(pool, coordination.Config{
		LeaseName: "outbox-relay",
		HolderID:  "node-b",
		LeaseTTL:  ttl,
		Clock:     clk,
	})
	if err != nil {
		t.Fatalf("NewElector B: %v", err)
	}

	// 1. Node A acquires initial lease -> fencing_token = 1.
	leaseA, ok, err := electorA.TryAcquire(ctx)
	if err != nil || !ok {
		t.Fatalf("node-a initial TryAcquire failed: ok=%v err=%v", ok, err)
	}
	if leaseA.HolderID != "node-a" || leaseA.FencingToken != 1 {
		t.Fatalf("unexpected leaseA: %+v", leaseA)
	}
	if !leaseA.ExpiresAt.Equal(clk.Now().Add(ttl)) {
		t.Fatalf("leaseA.ExpiresAt = %v, want %v", leaseA.ExpiresAt, clk.Now().Add(ttl))
	}

	// 2. Node B cannot steal active lease.
	if _, ok, err := electorB.TryAcquire(ctx); err != nil || ok {
		t.Fatalf("node-b TryAcquire should fail while lease active: ok=%v err=%v", ok, err)
	}

	// 3. Advance clock 3s (< ttl): Node A renews, keeping fencing_token = 1 and extending expiry.
	clk.Advance(3 * time.Second)
	renewedA, err := electorA.Renew(ctx, leaseA)
	if err != nil {
		t.Fatalf("node-a Renew failed: %v", err)
	}
	if renewedA.FencingToken != 1 || !renewedA.ExpiresAt.Equal(clk.Now().Add(ttl)) {
		t.Fatalf("unexpected renewedA: %+v", renewedA)
	}

	// Still active for 6 more seconds; at +5s Node B must still be rejected.
	clk.Advance(5 * time.Second)
	if _, ok, err := electorB.TryAcquire(ctx); err != nil || ok {
		t.Fatalf("node-b TryAcquire at +5s after renew should fail: ok=%v err=%v", ok, err)
	}

	// 4. Advance clock by 1s (exact expiry boundary: expires_at <= now): Node B takes over with fencing_token = 2.
	clk.Advance(1 * time.Second)
	leaseB, ok, err := electorB.TryAcquire(ctx)
	if err != nil || !ok {
		t.Fatalf("node-b TryAcquire at expiry failed: ok=%v err=%v", ok, err)
	}
	if leaseB.HolderID != "node-b" || leaseB.FencingToken != 2 {
		t.Fatalf("expected node-b token=2, got %+v", leaseB)
	}

	// 5. Stale Node A MUST fail both Renew and Release without affecting Node B's lease.
	if _, err := electorA.Renew(ctx, renewedA); !errors.Is(err, coordination.ErrLeaseLost) {
		t.Fatalf("stale node-a Renew expected ErrLeaseLost, got %v", err)
	}
	if err := electorA.Release(ctx, renewedA); !errors.Is(err, coordination.ErrLeaseLost) {
		t.Fatalf("stale node-a Release expected ErrLeaseLost, got %v", err)
	}

	// Confirm Node B still holds active lease.
	cur, exists, err := electorB.Inspect(ctx)
	if err != nil || !exists || cur.HolderID != "node-b" || cur.FencingToken != 2 {
		t.Fatalf("inspect after stale release: exists=%v err=%v cur=%+v", exists, err, cur)
	}

	// 6. Node B releases cleanly -> row retained with expired timestamp, so next acquire bumps token to 3!
	if err := electorB.Release(ctx, leaseB); err != nil {
		t.Fatalf("node-b Release failed: %v", err)
	}
	// Double-release returns ErrLeaseLost.
	if err := electorB.Release(ctx, leaseB); !errors.Is(err, coordination.ErrLeaseLost) {
		t.Fatalf("double Release expected ErrLeaseLost, got %v", err)
	}

	leaseA2, ok, err := electorA.TryAcquire(ctx)
	if err != nil || !ok {
		t.Fatalf("node-a TryAcquire after release failed: ok=%v err=%v", ok, err)
	}
	if leaseA2.HolderID != "node-a" || leaseA2.FencingToken != 3 {
		t.Fatalf("expected monotonic token=3 after release, got %+v", leaseA2)
	}

	// 7. Same-holder restart re-acquisition (holder_id = $holder) also strictly increments fencing_token to 4.
	leaseA3, ok, err := electorA.TryAcquire(ctx)
	if err != nil || !ok {
		t.Fatalf("node-a same-holder re-acquire failed: ok=%v err=%v", ok, err)
	}
	if leaseA3.FencingToken != 4 {
		t.Fatalf("expected monotonic token=4 on same-holder re-acquire, got %+v", leaseA3)
	}
}

func TestElectorConcurrentStampedeSingleWinner(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()
	clk := coordination.NewFakeClock(time.Date(2026, 7, 2, 0, 0, 0, 0, time.UTC))

	const contenders = 10
	startCh := make(chan struct{})
	var wg sync.WaitGroup
	var winners atomic.Int32
	var tokens []int64
	var mu sync.Mutex

	for i := 0; i < contenders; i++ {
		holder := fmt.Sprintf("replica-%02d", i)
		e, err := coordination.NewElector(pool, coordination.Config{
			LeaseName: "stampede-lease",
			HolderID:  holder,
			LeaseTTL:  5 * time.Second,
			Clock:     clk,
		})
		if err != nil {
			t.Fatalf("NewElector %s: %v", holder, err)
		}
		wg.Add(1)
		go func(el *coordination.Elector) {
			defer wg.Done()
			<-startCh
			lease, ok, err := el.TryAcquire(ctx)
			if err != nil {
				t.Errorf("TryAcquire(%s): %v", el.HolderID(), err)
				return
			}
			if ok {
				winners.Add(1)
				mu.Lock()
				tokens = append(tokens, lease.FencingToken)
				mu.Unlock()
			}
		}(e)
	}

	close(startCh)
	wg.Wait()

	if winners.Load() != 1 {
		t.Fatalf("expected exactly 1 leader winner among %d contenders, got %d", contenders, winners.Load())
	}
	if len(tokens) != 1 || tokens[0] != 1 {
		t.Fatalf("expected winning fencing token 1, got %v", tokens)
	}
}

func TestRunAsLeaderDeterministicPartitionFailover(t *testing.T) {
	pool := startEphemeralPostgres(t)
	clk := coordination.NewFakeClock(time.Date(2026, 7, 3, 0, 0, 0, 0, time.UTC))

	execA := &flippableExecutor{inner: pool}
	electorA, err := coordination.NewElector(execA, coordination.Config{
		LeaseName:     "failover-lease",
		HolderID:      "leader-a",
		LeaseTTL:      6 * time.Second,
		RenewInterval: 2 * time.Second,
		RetryInterval: 2 * time.Second,
		Clock:         clk,
	})
	if err != nil {
		t.Fatalf("NewElector A: %v", err)
	}

	electorB, err := coordination.NewElector(pool, coordination.Config{
		LeaseName:     "failover-lease",
		HolderID:      "leader-b",
		LeaseTTL:      6 * time.Second,
		RenewInterval: 2 * time.Second,
		RetryInterval: 2 * time.Second,
		Clock:         clk,
	})
	if err != nil {
		t.Fatalf("NewElector B: %v", err)
	}

	var activeLeaders atomic.Int32
	var maxConcurrent atomic.Int32
	recordEnter := func() {
		cur := activeLeaders.Add(1)
		for {
			prev := maxConcurrent.Load()
			if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
				break
			}
		}
	}

	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()

	electedA := make(chan coordination.Lease, 4)
	steppedDownA := make(chan struct{}, 4)
	doneA := make(chan error, 1)
	go func() {
		doneA <- electorA.RunAsLeader(ctxA, func(lCtx context.Context, lease coordination.Lease) error {
			recordEnter()
			defer func() {
				activeLeaders.Add(-1)
				steppedDownA <- struct{}{}
			}()
			electedA <- lease
			<-lCtx.Done()
			return lCtx.Err()
		})
	}()

	// Wait for Leader A to be elected with fencing_token=1.
	var lease1 coordination.Lease
	select {
	case lease1 = <-electedA:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for leader-a election")
	}
	if lease1.FencingToken != 1 || !electorA.IsLeader() {
		t.Fatalf("expected leader-a active with token=1, got lease=%+v isLeader=%v", lease1, electorA.IsLeader())
	}

	// Start standby B. It should block waiting on RetryInterval timer.
	electedB := make(chan coordination.Lease, 4)
	doneB := make(chan error, 1)
	go func() {
		doneB <- electorB.RunAsLeader(ctxB, func(lCtx context.Context, lease coordination.Lease) error {
			recordEnter()
			defer activeLeaders.Add(-1)
			electedB <- lease
			<-lCtx.Done()
			return lCtx.Err()
		})
	}()

	// Wait until both A (renew timer) and B (retry timer) are waiting on the FakeClock.
	if !clk.WaitForTimers(2, 2*time.Second) {
		t.Fatalf("timed out waiting for both electors to register timers (pending=%d)", clk.PendingTimers())
	}

	// Advance 2s: A renews successfully, B stays standby.
	clk.Advance(2 * time.Second)
	if !clk.WaitForTimers(2, 2*time.Second) {
		t.Fatalf("expected both timers re-armed after normal renew")
	}
	select {
	case unexpected := <-electedB:
		t.Fatalf("standby B must not be elected while A is healthy: %+v", unexpected)
	default:
	}

	// Simulate network partition on Leader A (DB unreachable) and advance past LeaseTTL (6s).
	execA.failing.Store(true)
	clk.Advance(6 * time.Second)

	// Leader A MUST immediately cancel leaderCtx and step down, and Standby B MUST take over with token=2!
	select {
	case <-steppedDownA:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for partitioned leader-a to step down")
	}

	var lease2 coordination.Lease
	select {
	case lease2 = <-electedB:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for standby leader-b failover election")
	}

	if lease2.HolderID != "leader-b" || lease2.FencingToken != 2 {
		t.Fatalf("expected leader-b failover with token=2, got %+v", lease2)
	}
	if maxConcurrent.Load() != 1 {
		t.Fatalf("split-brain detected: max concurrent leaders = %d, want 1", maxConcurrent.Load())
	}

	cancelA()
	cancelB()
	if err := <-doneA; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader-a RunAsLeader exit = %v, want context.Canceled", err)
	}
	if err := <-doneB; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader-b RunAsLeader exit = %v, want context.Canceled", err)
	}
}

func TestRunAsLeaderRealClockGracefulHandoff(t *testing.T) {
	pool := startEphemeralPostgres(t)

	electorA, err := coordination.NewElector(pool, coordination.Config{
		LeaseName:     "graceful-handoff",
		HolderID:      "node-a",
		LeaseTTL:      400 * time.Millisecond,
		RenewInterval: 100 * time.Millisecond,
		RetryInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewElector A: %v", err)
	}
	electorB, err := coordination.NewElector(pool, coordination.Config{
		LeaseName:     "graceful-handoff",
		HolderID:      "node-b",
		LeaseTTL:      400 * time.Millisecond,
		RenewInterval: 100 * time.Millisecond,
		RetryInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewElector B: %v", err)
	}

	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()

	gotA := make(chan coordination.Lease, 1)
	doneA := make(chan error, 1)
	go func() {
		doneA <- electorA.RunAsLeader(ctxA, func(lCtx context.Context, lease coordination.Lease) error {
			gotA <- lease
			<-lCtx.Done()
			return lCtx.Err()
		})
	}()

	var l1 coordination.Lease
	select {
	case l1 = <-gotA:
	case <-time.After(3 * time.Second):
		t.Fatalf("node-a was not elected")
	}

	gotB := make(chan coordination.Lease, 1)
	doneB := make(chan error, 1)
	go func() {
		doneB <- electorB.RunAsLeader(ctxB, func(lCtx context.Context, lease coordination.Lease) error {
			gotB <- lease
			<-lCtx.Done()
			return lCtx.Err()
		})
	}()

	// Gracefully cancel node-a; its Release() should hand leadership to node-b rapidly.
	start := time.Now()
	cancelA()
	if err := <-doneA; !errors.Is(err, context.Canceled) {
		t.Fatalf("node-a exit err = %v", err)
	}

	var l2 coordination.Lease
	select {
	case l2 = <-gotB:
	case <-time.After(3 * time.Second):
		t.Fatalf("node-b did not take over after node-a graceful shutdown")
	}
	if l2.FencingToken <= l1.FencingToken {
		t.Fatalf("expected strictly increasing fencing token: %d -> %d", l1.FencingToken, l2.FencingToken)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("graceful handoff took too long: %s", elapsed)
	}

	cancelB()
	if err := <-doneB; !errors.Is(err, context.Canceled) {
		t.Fatalf("node-b exit err = %v", err)
	}
}

type hangingRenewExecutor struct {
	inner     coordination.QueryExecutor
	blockNext atomic.Bool
}

func (h *hangingRenewExecutor) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if h.blockNext.Load() {
		<-ctx.Done()
		return errRow{err: ctx.Err()}
	}
	return h.inner.QueryRow(ctx, sql, args...)
}

func (h *hangingRenewExecutor) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return h.inner.Exec(ctx, sql, args...)
}

func TestRunAsLeaderBoundsHungRenewToRemainingLeaseTTL(t *testing.T) {
	pool := startEphemeralPostgres(t)
	exec := &hangingRenewExecutor{inner: pool}

	elector, err := coordination.NewElector(exec, coordination.Config{
		LeaseName:     "hung-renew-lease",
		HolderID:      "node-hung",
		LeaseTTL:      250 * time.Millisecond,
		RenewInterval: 60 * time.Millisecond,
		RetryInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewElector: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	elected := make(chan struct{}, 1)
	steppedDown := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- elector.RunAsLeader(ctx, func(lCtx context.Context, _ coordination.Lease) error {
			exec.blockNext.Store(true)
			select {
			case elected <- struct{}{}:
			default:
			}
			<-lCtx.Done()
			if elector.IsLeader() {
				t.Errorf("expected IsLeader() == false immediately while unwinding after lease loss")
			}
			if _, ok := elector.CurrentLease(); ok {
				t.Errorf("expected CurrentLease() == false immediately while unwinding after lease loss")
			}
			select {
			case steppedDown <- struct{}{}:
			default:
			}
			return lCtx.Err()
		})
	}()

	select {
	case <-elected:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for initial election")
	}

	// Even though DB renew hangs indefinitely, RunAsLeader must bound the renew call
	// to remaining TTL and cancel leaderCtx right as the lease expires.
	select {
	case <-steppedDown:
	case <-time.After(2 * time.Second):
		t.Fatalf("leader did not step down when DB renew hung past lease TTL")
	}

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("RunAsLeader exit = %v, want context.Canceled", err)
	}
}
