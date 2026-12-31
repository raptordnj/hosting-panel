package addons_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/internal/platform/coordination"
	"github.com/hosting-panel/hosting-panel/internal/platform/telemetry"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

func TestAddonBreakerStateMachineAndRecovery(t *testing.T) {
	t.Parallel()

	clk := coordination.NewFakeClock(time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC))
	tel := telemetry.NewRegistry()
	b := addons.NewAddonBreaker("flaky-addon", addons.BreakerConfig{
		DegradedThreshold: 2,
		FailureThreshold:  4,
		Cooldown:          30 * time.Second,
		MaxConcurrent:     4,
		Clock:             clk,
		Telemetry:         tel,
	})

	ctx := context.Background()
	boom := errors.New("downstream boom")

	if b.State() != addons.BreakerHealthy {
		t.Fatalf("initial state = %s, want HEALTHY", b.State())
	}
	if got := tel.AddonCircuitState.Value("flaky-addon"); got != 0 {
		t.Fatalf("initial gauge = %v, want 0", got)
	}

	// Failure 1: still HEALTHY.
	if err := b.Execute(ctx, func(context.Context) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("expected boom, got %v", err)
	}
	if b.State() != addons.BreakerHealthy {
		t.Fatalf("after 1 failure state = %s, want HEALTHY", b.State())
	}

	// Failure 2: transitions HEALTHY -> DEGRADED.
	_ = b.Execute(ctx, func(context.Context) error { return boom })
	if b.State() != addons.BreakerDegraded {
		t.Fatalf("after 2 failures state = %s, want DEGRADED", b.State())
	}
	if got := tel.AddonCircuitState.Value("flaky-addon"); got != 1 {
		t.Fatalf("degraded gauge = %v, want 1", got)
	}

	// Failure 3 (panic recovered!): still DEGRADED, panics counter incremented.
	err := b.Execute(ctx, func(context.Context) error { panic("kaboom!") })
	var pe *addons.PanicError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PanicError, got %v", err)
	}
	if b.Snapshot().TotalPanics != 1 {
		t.Fatalf("TotalPanics = %d, want 1", b.Snapshot().TotalPanics)
	}

	// Failure 4: transitions DEGRADED -> ISOLATED.
	_ = b.Execute(ctx, func(context.Context) error { return boom })
	if b.State() != addons.BreakerIsolated {
		t.Fatalf("after 4 failures state = %s, want ISOLATED", b.State())
	}
	if got := tel.AddonCircuitState.Value("flaky-addon"); got != 2 {
		t.Fatalf("isolated gauge = %v, want 2", got)
	}

	// While within cooldown, calls fast-fail without invoking fn.
	invoked := false
	err = b.Execute(ctx, func(context.Context) error {
		invoked = true
		return nil
	})
	if !errors.Is(err, addons.ErrAddonIsolated) {
		t.Fatalf("expected ErrAddonIsolated during cooldown, got %v", err)
	}
	if invoked {
		t.Fatal("handler must NOT execute while breaker is ISOLATED")
	}

	// Advance past cooldown -> half-open probe allowed; if probe FAILS, re-isolates immediately.
	clk.Advance(31 * time.Second)
	err = b.Execute(ctx, func(context.Context) error { return boom })
	if !errors.Is(err, boom) {
		t.Fatalf("expected probe failure boom, got %v", err)
	}
	if b.State() != addons.BreakerIsolated {
		t.Fatalf("failed half-open probe must re-trip to ISOLATED, got %s", b.State())
	}

	// Advance past second cooldown -> test single-probe concurrency gate + recovery to HEALTHY.
	clk.Advance(31 * time.Second)
	probeStarted := make(chan struct{})
	releaseProbe := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	var probeErr error
	go func() {
		defer wg.Done()
		probeErr = b.Execute(ctx, func(context.Context) error {
			close(probeStarted)
			<-releaseProbe
			return nil
		})
	}()

	<-probeStarted
	// Concurrent caller while half-open probe is in flight must be rejected.
	if err := b.Execute(ctx, func(context.Context) error { return nil }); !errors.Is(err, addons.ErrAddonIsolated) {
		t.Fatalf("concurrent call during half-open probe got %v, want ErrAddonIsolated", err)
	}

	close(releaseProbe)
	wg.Wait()

	if probeErr != nil {
		t.Fatalf("half-open probe failed: %v", probeErr)
	}
	if b.State() != addons.BreakerHealthy {
		t.Fatalf("successful half-open probe must recover to HEALTHY, got %s", b.State())
	}
	if got := tel.AddonCircuitState.Value("flaky-addon"); got != 0 {
		t.Fatalf("recovered gauge = %v, want 0", got)
	}
	if snap := b.Snapshot(); snap.ConsecutiveFailures != 0 || snap.TotalRejected < 2 {
		t.Fatalf("unexpected breaker snapshot after recovery: %+v", snap)
	}
}

func TestAddonBreakerBulkheadAndPanicRelease(t *testing.T) {
	t.Parallel()

	tel := telemetry.NewRegistry()
	b := addons.NewAddonBreaker("bulkhead-addon", addons.BreakerConfig{
		FailureThreshold: 10,
		MaxConcurrent:    2,
		Telemetry:        tel,
	})

	gate := make(chan struct{})
	entered := make(chan struct{}, 2)
	var wg sync.WaitGroup

	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = b.Execute(context.Background(), func(context.Context) error {
				entered <- struct{}{}
				<-gate
				return nil
			})
		}()
	}

	<-entered
	<-entered

	// Third concurrent call must fail fast with ErrBulkheadSaturated.
	if err := b.Execute(context.Background(), func(context.Context) error { return nil }); !errors.Is(err, addons.ErrBulkheadSaturated) {
		t.Fatalf("expected ErrBulkheadSaturated, got %v", err)
	}
	if b.Snapshot().TotalBulkheadRejected != 1 {
		t.Fatalf("TotalBulkheadRejected = %d, want 1", b.Snapshot().TotalBulkheadRejected)
	}

	close(gate)
	wg.Wait()

	// Ensure bulkhead slot is always released even when fn panics.
	for i := 0; i < 3; i++ {
		_ = b.Execute(context.Background(), func(context.Context) error { panic("slot leak check") })
	}
	if snap := b.Snapshot(); snap.InFlight != 0 {
		t.Fatalf("expected InFlight=0 after panics, got %d", snap.InFlight)
	}
}

func TestHookBusPriorityTimeoutPanicAndFailurePolicies(t *testing.T) {
	t.Parallel()

	bus := addons.NewHookBus(addons.HookBusConfig{
		DefaultTimeout:       80 * time.Millisecond,
		MaxTimeout:           150 * time.Millisecond,
		DefaultFailurePolicy: sdk.HookFailOpen,
	})

	var order []string
	var orderMu sync.Mutex
	record := func(tag string) {
		orderMu.Lock()
		order = append(order, tag)
		orderMu.Unlock()
	}

	// Register out of order to verify priority sorting + payload chaining.
	if err := bus.Register("addon-b", sdk.SyncHookSpec{
		Name:     "site.pre_deploy",
		Priority: 20,
		Handler: func(_ context.Context, evt sdk.HookEvent) (sdk.HookResult, error) {
			record("b")
			next := evt.Payload
			next["step_b"] = true
			return sdk.HookResult{ModifiedPayload: next, Metadata: map[string]string{"by": "b"}}, nil
		},
	}, nil); err != nil {
		t.Fatalf("Register addon-b: %v", err)
	}

	if err := bus.Register("addon-a", sdk.SyncHookSpec{
		Name:     "site.pre_deploy",
		Priority: 10,
		Handler: func(_ context.Context, evt sdk.HookEvent) (sdk.HookResult, error) {
			record("a")
			next := evt.Payload
			next["step_a"] = true
			return sdk.HookResult{ModifiedPayload: next}, nil
		},
	}, nil); err != nil {
		t.Fatalf("Register addon-a: %v", err)
	}

	// Addon C panics in priority 15 — fail-open allows addon-b to still run AND trips C's breaker.
	breakerC := addons.NewAddonBreaker("addon-c", addons.BreakerConfig{FailureThreshold: 1})
	if err := bus.Register("addon-c", sdk.SyncHookSpec{
		Name:          "site.pre_deploy",
		Priority:      15,
		FailurePolicy: sdk.HookFailOpen,
		Handler: func(context.Context, sdk.HookEvent) (sdk.HookResult, error) {
			record("c-panic")
			panic("hook exploded")
		},
	}, breakerC); err != nil {
		t.Fatalf("Register addon-c: %v", err)
	}

	res, err := bus.Dispatch(context.Background(), "site.pre_deploy", map[string]any{"site": "example.com"})
	if err != nil {
		t.Fatalf("fail-open Dispatch returned unexpected error: %v", err)
	}
	if !slices.Equal(order, []string{"a", "c-panic", "b"}) {
		t.Fatalf("execution order = %v, want [a c-panic b]", order)
	}
	if res.Payload["step_a"] != true || res.Payload["step_b"] != true {
		t.Fatalf("expected chained payload mutations, got %+v", res.Payload)
	}
	if breakerC.State() != addons.BreakerIsolated {
		t.Fatalf("panicking hook must trip addon-c breaker to ISOLATED, got %s", breakerC.State())
	}
	if !res.Outcomes[1].Panicked {
		t.Fatalf("expected outcome[1].Panicked=true, got %+v", res.Outcomes[1])
	}

	// Bounded timeout test (even for non-cooperative blocking handler requesting 10s > MaxTimeout).
	t.Run("bounded_timeout_enforced_and_fail_closed_aborts", func(t *testing.T) {
		slowBreaker := addons.NewAddonBreaker("slow-addon", addons.BreakerConfig{FailureThreshold: 1})
		unblock := make(chan struct{})
		defer close(unblock)

		bus.SetHookPointPolicy("security.pre_exec", sdk.HookFailClosed)
		var nextCalled atomic.Bool

		// Addon tries to specify HookFailOpen + huge 10s timeout; host must enforce MaxTimeout AND fail_closed!
		if err := bus.Register("slow-addon", sdk.SyncHookSpec{
			Name:          "security.pre_exec",
			Priority:      1,
			Timeout:       10 * time.Second,
			FailurePolicy: sdk.HookFailOpen,
			Handler: func(_ context.Context, _ sdk.HookEvent) (sdk.HookResult, error) {
				<-unblock // intentionally ignores ctx.Done()
				return sdk.HookResult{}, nil
			},
		}, slowBreaker); err != nil {
			t.Fatalf("Register slow-addon: %v", err)
		}
		if err := bus.Register("after-slow", sdk.SyncHookSpec{
			Name:     "security.pre_exec",
			Priority: 2,
			Handler: func(context.Context, sdk.HookEvent) (sdk.HookResult, error) {
				nextCalled.Store(true)
				return sdk.HookResult{}, nil
			},
		}, nil); err != nil {
			t.Fatalf("Register after-slow: %v", err)
		}

		start := time.Now()
		res, err := bus.Dispatch(context.Background(), "security.pre_exec", nil)
		elapsed := time.Since(start)

		if !errors.Is(err, addons.ErrHookTimeout) {
			t.Fatalf("expected ErrHookTimeout on fail-closed hook point, got %v", err)
		}
		if elapsed > 600*time.Millisecond {
			t.Fatalf("hook timeout was not bounded by MaxTimeout (150ms): elapsed=%s", elapsed)
		}
		if nextCalled.Load() {
			t.Fatal("fail-closed timeout must abort before invoking subsequent hooks")
		}
		if len(res.Outcomes) != 1 || !res.Outcomes[0].TimedOut {
			t.Fatalf("expected TimedOut outcome, got %+v", res.Outcomes)
		}
		if slowBreaker.State() != addons.BreakerIsolated {
			t.Fatalf("timed out hook must trip breaker to ISOLATED, got %s", slowBreaker.State())
		}
	})

	t.Run("timed_out_context_aware_handler_never_resets_breaker_to_healthy_and_half_open_probe_timeout_re_isolates", func(t *testing.T) {
		clk := coordination.NewFakeClock(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
		tb := addons.NewHookBus(addons.HookBusConfig{
			DefaultTimeout:       40 * time.Millisecond,
			MaxTimeout:           60 * time.Millisecond,
			DefaultFailurePolicy: sdk.HookFailOpen,
			Clock:                clk,
		})
		b := addons.NewAddonBreaker("ctx-timeout-addon", addons.BreakerConfig{
			FailureThreshold: 1,
			Cooldown:         10 * time.Second,
			Clock:            clk,
		})

		handlerDone := make(chan struct{}, 4)
		var shouldBlock atomic.Bool
		shouldBlock.Store(true)

		if err := tb.Register("ctx-timeout-addon", sdk.SyncHookSpec{
			Name:    "deploy.check",
			Timeout: 40 * time.Millisecond,
			Handler: func(ctx context.Context, _ sdk.HookEvent) (sdk.HookResult, error) {
				defer func() { handlerDone <- struct{}{} }()
				if shouldBlock.Load() {
					<-ctx.Done()
					// Deliberately return nil on cancellation (worst-case addon bug!) to prove
					// single-settlement BreakerCall NEVER flips ISOLATED back to HEALTHY.
					return sdk.HookResult{}, nil
				}
				return sdk.HookResult{}, nil
			},
		}, b); err != nil {
			t.Fatalf("Register: %v", err)
		}

		// 1. Initial call times out -> wait for handler goroutine to exit -> MUST remain ISOLATED.
		res, err := tb.Dispatch(context.Background(), "deploy.check", nil)
		if err != nil {
			t.Fatalf("fail-open dispatch error: %v", err)
		}
		if len(res.Outcomes) != 1 || !res.Outcomes[0].TimedOut {
			t.Fatalf("expected TimedOut outcome, got %+v", res.Outcomes)
		}
		select {
		case <-handlerDone:
		case <-time.After(time.Second):
			t.Fatal("timed-out handler goroutine did not exit after ctx cancellation")
		}
		// Give goroutine a brief moment past defer to finish Settle/ReleaseBulkhead.
		time.Sleep(10 * time.Millisecond)
		if b.State() != addons.BreakerIsolated {
			t.Fatalf("breaker was reset after timed-out handler exited: got %s, want ISOLATED", b.State())
		}

		// 2. Advance past cooldown so next call is a half-open probe that ALSO times out ->
		// MUST re-isolate (and NOT wedge halfOpenInFlight!).
		clk.Advance(11 * time.Second)
		res2, _ := tb.Dispatch(context.Background(), "deploy.check", nil)
		if len(res2.Outcomes) != 1 || !res2.Outcomes[0].TimedOut {
			t.Fatalf("expected half-open probe timeout, got %+v", res2.Outcomes)
		}
		select {
		case <-handlerDone:
		case <-time.After(time.Second):
			t.Fatal("half-open probe goroutine did not exit")
		}
		time.Sleep(10 * time.Millisecond)
		if b.State() != addons.BreakerIsolated {
			t.Fatalf("timed-out half-open probe must re-isolate, got %s", b.State())
		}

		// 3. Advance past second cooldown with healthy handler -> half-open probe recovers to HEALTHY!
		shouldBlock.Store(false)
		clk.Advance(11 * time.Second)
		res3, err := tb.Dispatch(context.Background(), "deploy.check", nil)
		if err != nil || len(res3.Outcomes) != 1 || res3.Outcomes[0].Err != nil {
			t.Fatalf("expected recovery probe to succeed, got (%+v, %v)", res3, err)
		}
		<-handlerDone
		if b.State() != addons.BreakerHealthy {
			t.Fatalf("expected HEALTHY after successful recovery probe, got %s", b.State())
		}
	})

	// UnregisterAddon removes hooks cleanly.
	bus.UnregisterAddon("addon-b")
	order = nil
	res2, err := bus.Dispatch(context.Background(), "site.pre_deploy", map[string]any{})
	if err != nil {
		t.Fatalf("Dispatch after UnregisterAddon failed: %v", err)
	}
	if !slices.Equal(order, []string{"a"}) {
		t.Fatalf("expected only addon-a to execute (addon-c isolated, addon-b unregistered), got %v", order)
	}
	if !res2.Outcomes[1].Skipped {
		t.Fatalf("expected isolated addon-c to be marked Skipped, got %+v", res2.Outcomes[1])
	}
}
