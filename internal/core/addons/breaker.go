package addons

import (
	"context"
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/coordination"
	"github.com/hosting-panel/hosting-panel/internal/platform/telemetry"
)

// BreakerState represents the circuit breaker state machine for an addon.
type BreakerState string

const (
	BreakerHealthy  BreakerState = "HEALTHY"
	BreakerDegraded BreakerState = "DEGRADED"
	BreakerIsolated BreakerState = "ISOLATED"

	defaultFailureThreshold = 5
	defaultCooldown         = 30 * time.Second
	defaultMaxConcurrent    = 32
)

// BreakerConfig configures per-addon concurrency bulkhead and circuit breaker parameters.
type BreakerConfig struct {
	// DegradedThreshold is the number of consecutive failures before entering DEGRADED.
	// Defaults to max(1, FailureThreshold/2).
	DegradedThreshold int
	// FailureThreshold is the number of consecutive failures before tripping to ISOLATED.
	// Defaults to 5.
	FailureThreshold int
	// Cooldown is how long an ISOLATED addon fast-fails before permitting a single half-open probe.
	// Defaults to 30s.
	Cooldown time.Duration
	// MaxConcurrent is the concurrency bulkhead semaphore capacity (default 32).
	MaxConcurrent int
	// BulkheadWaitTimeout optionally waits briefly for a bulkhead slot before returning ErrBulkheadSaturated.
	// When <= 0, saturated calls fail immediately.
	BulkheadWaitTimeout time.Duration
	// Clock supplies time for cooldown expiry; defaults to coordination.SystemClock.
	Clock coordination.Clock
	// Telemetry optionally records breaker state and execution counters.
	Telemetry *telemetry.Registry
}

// BreakerSnapshot is an immutable point-in-time snapshot of an AddonBreaker's state and counters.
type BreakerSnapshot struct {
	AddonID               string       `json:"addon_id"`
	State                 BreakerState `json:"state"`
	ConsecutiveFailures   int          `json:"consecutive_failures"`
	TotalRequests         int64        `json:"total_requests"`
	TotalFailures         int64        `json:"total_failures"`
	TotalPanics           int64        `json:"total_panics"`
	TotalRejected         int64        `json:"total_rejected"`
	TotalBulkheadRejected int64        `json:"total_bulkhead_rejected"`
	LastError             string       `json:"last_error,omitempty"`
	LastFailureAt         *time.Time   `json:"last_failure_at,omitempty"`
	IsolatedUntil         *time.Time   `json:"isolated_until,omitempty"`
	InFlight              int          `json:"in_flight"`
	BulkheadCapacity      int          `json:"bulkhead_capacity"`
}

// AddonBreaker enforces per-addon concurrency bulkheading, panic recovery, and a
// HEALTHY -> DEGRADED -> ISOLATED circuit breaker with half-open probe recovery.
type AddonBreaker struct {
	addonID             string
	degradedThreshold   int
	failureThreshold    int
	cooldown            time.Duration
	sem                 chan struct{}
	bulkheadWaitTimeout time.Duration
	clock               coordination.Clock

	telemetry        *telemetry.Registry
	reqCounter       *telemetry.Counter
	panicCounter     *telemetry.Counter
	bulkheadRejected *telemetry.Counter

	mu                    sync.Mutex
	state                 BreakerState
	consecutiveFailures   int
	halfOpenInFlight      bool
	isolatedUntil         time.Time
	totalRequests         int64
	totalFailures         int64
	totalPanics           int64
	totalRejected         int64
	totalBulkheadRejected int64
	lastError             string
	lastFailureAt         time.Time
}

// NewAddonBreaker creates a configured AddonBreaker for addonID starting in HEALTHY state.
func NewAddonBreaker(addonID string, cfg BreakerConfig) *AddonBreaker {
	failThresh := cfg.FailureThreshold
	if failThresh <= 0 {
		failThresh = defaultFailureThreshold
	}
	degThresh := cfg.DegradedThreshold
	if degThresh <= 0 {
		degThresh = failThresh / 2
		if degThresh < 1 {
			degThresh = 1
		}
	}
	if degThresh > failThresh {
		degThresh = failThresh
	}
	cooldown := cfg.Cooldown
	if cooldown <= 0 {
		cooldown = defaultCooldown
	}
	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = defaultMaxConcurrent
	}
	clk := cfg.Clock
	if clk == nil {
		clk = coordination.SystemClock{}
	}

	b := &AddonBreaker{
		addonID:             addonID,
		degradedThreshold:   degThresh,
		failureThreshold:    failThresh,
		cooldown:            cooldown,
		sem:                 make(chan struct{}, maxConc),
		bulkheadWaitTimeout: cfg.BulkheadWaitTimeout,
		clock:               clk,
		telemetry:           cfg.Telemetry,
		state:               BreakerHealthy,
	}

	if cfg.Telemetry != nil {
		b.reqCounter = cfg.Telemetry.NewCounter(
			"panel_addon_requests_total",
			"Total addon invocations handled through AddonBreaker.",
			"addon", "outcome",
		)
		b.panicCounter = cfg.Telemetry.NewCounter(
			"panel_addon_panics_total",
			"Total panics recovered from addon invocations.",
			"addon",
		)
		b.bulkheadRejected = cfg.Telemetry.NewCounter(
			"panel_addon_bulkhead_rejected_total",
			"Total addon invocations rejected by concurrency bulkhead saturation.",
			"addon",
		)
		b.emitStateMetricLocked()
	}

	return b
}

// BreakerCall represents an admitted, bulkhead-protected invocation whose outcome is
// settled at most once (eliminating timeout-vs-completion breaker races).
type BreakerCall struct {
	b           *AddonBreaker
	wasProbe    bool
	settleOnce  sync.Once
	releaseOnce sync.Once
}

// Settle records the call outcome once. Subsequent Settle calls (e.g. when a timed-out
// goroutine later finishes) are guaranteed no-ops so a timed-out call can never reset
// an ISOLATED/DEGRADED breaker back to HEALTHY.
func (c *BreakerCall) Settle(err error, panicked bool) {
	if c == nil || c.b == nil {
		return
	}
	c.settleOnce.Do(func() {
		if err != nil {
			c.b.recordFailure(err, panicked, c.wasProbe)
		} else {
			c.b.recordSuccess(c.wasProbe)
		}
	})
}

// Cancel aborts settlement for caller-cancelled invocations without marking the addon
// healthy or recording a failure; if this call held the half-open probe lease, the
// breaker returns cleanly to ISOLATED so future probes are never wedged.
func (c *BreakerCall) Cancel() {
	if c == nil || c.b == nil {
		return
	}
	c.settleOnce.Do(func() {
		if c.wasProbe {
			c.b.mu.Lock()
			c.b.halfOpenInFlight = false
			c.b.state = BreakerIsolated
			c.b.emitStateMetricLocked()
			c.b.mu.Unlock()
		}
	})
}

// ReleaseBulkhead returns the call's concurrency bulkhead slot exactly once.
func (c *BreakerCall) ReleaseBulkhead() {
	if c == nil || c.b == nil {
		return
	}
	c.releaseOnce.Do(func() {
		<-c.b.sem
	})
}

// Start admits a single invocation through the circuit breaker and concurrency bulkhead.
// Callers MUST settle the returned *BreakerCall via Settle(...) and release its slot
// via ReleaseBulkhead().
func (b *AddonBreaker) Start(ctx context.Context) (*BreakerCall, error) {
	wasProbe, err := b.allow()
	if err != nil {
		return nil, err
	}

	if !b.acquireBulkhead(ctx) {
		b.mu.Lock()
		b.totalBulkheadRejected++
		if wasProbe {
			// Restore isolated state if the half-open probe couldn't acquire a bulkhead slot.
			b.halfOpenInFlight = false
			b.state = BreakerIsolated
			b.emitStateMetricLocked()
		}
		b.mu.Unlock()
		if b.bulkheadRejected != nil {
			b.bulkheadRejected.Inc(b.addonID)
		}
		if b.reqCounter != nil {
			b.reqCounter.Inc(b.addonID, "bulkhead_rejected")
		}
		return nil, ErrBulkheadSaturated
	}

	return &BreakerCall{
		b:        b,
		wasProbe: wasProbe,
	}, nil
}

// Execute runs fn inside the addon's circuit breaker, concurrency bulkhead semaphore,
// and panic recovery boundary.
func (b *AddonBreaker) Execute(ctx context.Context, fn func(ctx context.Context) error) error {
	if fn == nil {
		return nil
	}

	call, err := b.Start(ctx)
	if err != nil {
		return err
	}
	defer call.ReleaseBulkhead()

	callErr, panicked := b.invokeRecovered(ctx, fn)
	call.Settle(callErr, panicked)
	return callErr
}

// State returns the current BreakerState (reflecting cooldown readiness cleanly).
func (b *AddonBreaker) State() BreakerState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

// Snapshot returns an immutable point-in-time view of breaker state and counters.
func (b *AddonBreaker) Snapshot() BreakerSnapshot {
	b.mu.Lock()
	defer b.mu.Unlock()

	snap := BreakerSnapshot{
		AddonID:               b.addonID,
		State:                 b.state,
		ConsecutiveFailures:   b.consecutiveFailures,
		TotalRequests:         b.totalRequests,
		TotalFailures:         b.totalFailures,
		TotalPanics:           b.totalPanics,
		TotalRejected:         b.totalRejected,
		TotalBulkheadRejected: b.totalBulkheadRejected,
		LastError:             b.lastError,
		InFlight:              len(b.sem),
		BulkheadCapacity:      cap(b.sem),
	}
	if !b.lastFailureAt.IsZero() {
		t := b.lastFailureAt
		snap.LastFailureAt = &t
	}
	if !b.isolatedUntil.IsZero() {
		t := b.isolatedUntil
		snap.IsolatedUntil = &t
	}
	return snap
}

// Reset restores the breaker to HEALTHY and clears failure counters (e.g. on operator re-enable).
func (b *AddonBreaker) Reset() {
	b.mu.Lock()
	b.state = BreakerHealthy
	b.consecutiveFailures = 0
	b.halfOpenInFlight = false
	b.isolatedUntil = time.Time{}
	b.lastError = ""
	b.emitStateMetricLocked()
	b.mu.Unlock()
}

// Trip forcibly isolates the addon for its configured cooldown window.
func (b *AddonBreaker) Trip(reason string) {
	now := b.clock.Now().UTC()
	b.mu.Lock()
	b.state = BreakerIsolated
	b.halfOpenInFlight = false
	b.isolatedUntil = now.Add(b.cooldown)
	b.lastFailureAt = now
	b.lastError = reason
	b.emitStateMetricLocked()
	b.mu.Unlock()
}

// RecordExternalFailure records a failure observed outside Execute (such as a timed-out goroutine).
func (b *AddonBreaker) RecordExternalFailure(err error, panicked bool) {
	b.recordFailure(err, panicked, false)
}

func (b *AddonBreaker) allow() (wasProbe bool, err error) {
	now := b.clock.Now().UTC()

	b.mu.Lock()
	defer b.mu.Unlock()

	b.totalRequests++

	switch b.state {
	case BreakerIsolated:
		if now.Before(b.isolatedUntil) || b.halfOpenInFlight {
			b.totalRejected++
			if b.reqCounter != nil {
				b.reqCounter.Inc(b.addonID, "rejected_isolated")
			}
			return false, fmt.Errorf("%w: %s (retry after %s)", ErrAddonIsolated, b.addonID, b.isolatedUntil.Format(time.RFC3339))
		}
		// Cooldown expired: allow exactly one half-open probe in DEGRADED state.
		b.state = BreakerDegraded
		b.halfOpenInFlight = true
		b.emitStateMetricLocked()
		return true, nil

	case BreakerDegraded:
		if b.halfOpenInFlight {
			b.totalRejected++
			if b.reqCounter != nil {
				b.reqCounter.Inc(b.addonID, "rejected_probe_inflight")
			}
			return false, fmt.Errorf("%w: %s (half-open probe in flight)", ErrAddonIsolated, b.addonID)
		}
		return false, nil

	default:
		return false, nil
	}
}

func (b *AddonBreaker) acquireBulkhead(ctx context.Context) bool {
	select {
	case b.sem <- struct{}{}:
		return true
	default:
	}

	if b.bulkheadWaitTimeout <= 0 {
		return false
	}

	timer := time.NewTimer(b.bulkheadWaitTimeout)
	defer timer.Stop()

	select {
	case b.sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}

func (b *AddonBreaker) invokeRecovered(ctx context.Context, fn func(ctx context.Context) error) (err error, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			panicked = true
			err = &PanicError{
				AddonID: b.addonID,
				Value:   r,
				Stack:   string(debug.Stack()),
			}
		}
	}()
	return fn(ctx), false
}

func (b *AddonBreaker) recordSuccess(_ bool) {
	b.mu.Lock()
	b.consecutiveFailures = 0
	b.halfOpenInFlight = false
	b.isolatedUntil = time.Time{}
	b.lastError = ""
	b.state = BreakerHealthy
	b.emitStateMetricLocked()
	b.mu.Unlock()

	if b.reqCounter != nil {
		b.reqCounter.Inc(b.addonID, "success")
	}
}

func (b *AddonBreaker) recordFailure(err error, panicked bool, wasProbe bool) {
	now := b.clock.Now().UTC()

	b.mu.Lock()
	b.totalFailures++
	b.consecutiveFailures++
	b.lastFailureAt = now
	if err != nil {
		b.lastError = err.Error()
	}
	if panicked {
		b.totalPanics++
	}

	if wasProbe {
		// Failed half-open probe immediately re-isolates the addon for another cooldown.
		b.halfOpenInFlight = false
		b.state = BreakerIsolated
		b.isolatedUntil = now.Add(b.cooldown)
	} else if b.consecutiveFailures >= b.failureThreshold {
		b.halfOpenInFlight = false
		b.state = BreakerIsolated
		b.isolatedUntil = now.Add(b.cooldown)
	} else if b.consecutiveFailures >= b.degradedThreshold {
		b.state = BreakerDegraded
	}
	b.emitStateMetricLocked()
	b.mu.Unlock()

	if panicked && b.panicCounter != nil {
		b.panicCounter.Inc(b.addonID)
	}
	if b.reqCounter != nil {
		if panicked {
			b.reqCounter.Inc(b.addonID, "panic")
		} else {
			b.reqCounter.Inc(b.addonID, "error")
		}
	}
}

func (b *AddonBreaker) emitStateMetricLocked() {
	if b.telemetry == nil || b.telemetry.AddonCircuitState == nil {
		return
	}
	var val float64
	switch b.state {
	case BreakerHealthy:
		val = 0
	case BreakerDegraded:
		val = 1
	case BreakerIsolated:
		val = 2
	}
	b.telemetry.AddonCircuitState.Set(val, b.addonID)
}
