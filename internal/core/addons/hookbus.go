package addons

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/coordination"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

const (
	defaultHookTimeout = 500 * time.Millisecond
	defaultMaxHookTTL  = 5 * time.Second
)

// HookBusConfig configures timeouts and default failure policy for HookBus.
type HookBusConfig struct {
	// DefaultTimeout is applied when a SyncHookSpec leaves Timeout unset (default 500ms).
	DefaultTimeout time.Duration
	// MaxTimeout is the hard upper bound enforced on every sync hook (default 5s).
	MaxTimeout time.Duration
	// DefaultFailurePolicy governs hooks without an explicit hook-point or spec policy (default fail_open).
	DefaultFailurePolicy sdk.HookFailurePolicy
	// Clock supplies timestamps for HookEvent; defaults to coordination.SystemClock.
	Clock coordination.Clock
}

// HookExecutionOutcome captures per-addon execution telemetry for a single Dispatch call.
type HookExecutionOutcome struct {
	AddonID     string            `json:"addon_id"`
	HookName    string            `json:"hook_name"`
	Priority    int               `json:"priority"`
	Duration    time.Duration     `json:"duration"`
	TimedOut    bool              `json:"timed_out,omitempty"`
	Panicked    bool              `json:"panicked,omitempty"`
	Skipped     bool              `json:"skipped,omitempty"`
	Aborted     bool              `json:"aborted,omitempty"`
	AbortReason string            `json:"abort_reason,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	Err         error             `json:"-"`
}

// HookDispatchResult aggregates the final payload, abort status, and individual outcomes of Dispatch.
type HookDispatchResult struct {
	HookName    string
	Payload     map[string]any
	Aborted     bool
	AbortReason string
	Outcomes    []HookExecutionOutcome
}

type registeredHook struct {
	addonID string
	spec    sdk.SyncHookSpec
	breaker *AddonBreaker
	seq     uint64
}

// HookBus dispatches bounded-timeout synchronous lifecycle hooks in priority order
// with panic containment, circuit-breaker integration, and configurable fail-open/fail-closed policies.
type HookBus struct {
	defaultTimeout time.Duration
	maxTimeout     time.Duration
	defaultPolicy  sdk.HookFailurePolicy
	clock          coordination.Clock

	mu         sync.RWMutex
	hooks      map[string][]registeredHook
	pointRules map[string]sdk.HookFailurePolicy
	seq        uint64
}

// NewHookBus constructs a HookBus with bounded timeout caps.
func NewHookBus(cfg HookBusConfig) *HookBus {
	defTimeout := cfg.DefaultTimeout
	if defTimeout <= 0 {
		defTimeout = defaultHookTimeout
	}
	maxTimeout := cfg.MaxTimeout
	if maxTimeout <= 0 {
		maxTimeout = defaultMaxHookTTL
	}
	if defTimeout > maxTimeout {
		defTimeout = maxTimeout
	}
	defPolicy := cfg.DefaultFailurePolicy
	if defPolicy == "" || !defPolicy.IsValid() {
		defPolicy = sdk.HookFailOpen
	}
	clk := cfg.Clock
	if clk == nil {
		clk = coordination.SystemClock{}
	}
	return &HookBus{
		defaultTimeout: defTimeout,
		maxTimeout:     maxTimeout,
		defaultPolicy:  defPolicy,
		clock:          clk,
		hooks:          make(map[string][]registeredHook),
		pointRules:     make(map[string]sdk.HookFailurePolicy),
	}
}

// SetHookPointPolicy configures the host-enforced failure policy for a specific hook point.
// A host-level HookFailClosed policy cannot be downgraded by an addon specifying fail_open.
func (b *HookBus) SetHookPointPolicy(hookName string, policy sdk.HookFailurePolicy) {
	hookName = strings.TrimSpace(hookName)
	if hookName == "" || !policy.IsValid() {
		return
	}
	b.mu.Lock()
	if policy == "" {
		delete(b.pointRules, hookName)
	} else {
		b.pointRules[hookName] = policy
	}
	b.mu.Unlock()
}

// Register attaches a validated SyncHookSpec owned by addonID (optionally guarded by breaker).
func (b *HookBus) Register(addonID string, spec sdk.SyncHookSpec, breaker *AddonBreaker) error {
	if strings.TrimSpace(addonID) == "" {
		return fmt.Errorf("%w: hook registration requires addonID", ErrInvalidManifest)
	}
	if err := ValidateSyncHook(spec); err != nil {
		return err
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	b.seq++
	entry := registeredHook{
		addonID: addonID,
		spec:    spec,
		breaker: breaker,
		seq:     b.seq,
	}
	list := append(b.hooks[spec.Name], entry)
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].spec.Priority != list[j].spec.Priority {
			return list[i].spec.Priority < list[j].spec.Priority
		}
		if list[i].addonID != list[j].addonID {
			return list[i].addonID < list[j].addonID
		}
		return list[i].seq < list[j].seq
	})
	b.hooks[spec.Name] = list
	return nil
}

// UnregisterAddon removes all sync hooks previously registered by addonID.
func (b *HookBus) UnregisterAddon(addonID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for name, list := range b.hooks {
		filtered := list[:0]
		for _, h := range list {
			if h.addonID != addonID {
				filtered = append(filtered, h)
			}
		}
		if len(filtered) == 0 {
			delete(b.hooks, name)
		} else {
			b.hooks[name] = filtered
		}
	}
}

// Dispatch invokes all hooks registered for hookName in ascending Priority order.
func (b *HookBus) Dispatch(ctx context.Context, hookName string, payload map[string]any) (HookDispatchResult, error) {
	b.mu.RLock()
	registered := b.hooks[hookName]
	snapshot := make([]registeredHook, len(registered))
	copy(snapshot, registered)
	pointPolicy := b.pointRules[hookName]
	b.mu.RUnlock()

	currentPayload := cloneAnyMap(payload)
	result := HookDispatchResult{
		HookName: hookName,
		Payload:  currentPayload,
		Outcomes: make([]HookExecutionOutcome, 0, len(snapshot)),
	}

	for _, entry := range snapshot {
		policy := b.effectivePolicy(pointPolicy, entry.spec.FailurePolicy)
		timeout := b.effectiveTimeout(entry.spec.Timeout)
		start := b.clock.Now().UTC()

		evt := sdk.HookEvent{
			Name:      hookName,
			AddonID:   entry.addonID,
			Payload:   cloneAnyMap(currentPayload),
			Timestamp: start,
		}

		hookRes, outcome := b.invokeHook(ctx, entry, evt, timeout)
		outcome.Duration = b.clock.Now().UTC().Sub(start)
		if outcome.Duration < 0 {
			outcome.Duration = 0
		}
		result.Outcomes = append(result.Outcomes, outcome)

		if outcome.Err != nil {
			if policy == sdk.HookFailClosed {
				return result, fmt.Errorf("addons: fail-closed sync hook %q failed in addon %q: %w", hookName, entry.addonID, outcome.Err)
			}
			continue
		}

		if hookRes.ModifiedPayload != nil {
			currentPayload = cloneAnyMap(hookRes.ModifiedPayload)
			result.Payload = currentPayload
		}
		if hookRes.Abort {
			result.Aborted = true
			result.AbortReason = hookRes.AbortReason
			return result, nil
		}
	}

	return result, nil
}

func (b *HookBus) invokeHook(
	parentCtx context.Context,
	entry registeredHook,
	evt sdk.HookEvent,
	timeout time.Duration,
) (sdk.HookResult, HookExecutionOutcome) {
	outcome := HookExecutionOutcome{
		AddonID:  entry.addonID,
		HookName: entry.spec.Name,
		Priority: entry.spec.Priority,
	}

	hookCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	// Admit through circuit breaker & bulkhead before launching the hook goroutine so
	// single-settlement BreakerCall handles timeout vs completion races cleanly (including
	// half-open probes).
	var breakerCall *BreakerCall
	if entry.breaker != nil {
		call, err := entry.breaker.Start(hookCtx)
		if err != nil {
			outcome.Err = err
			if errors.Is(err, ErrAddonIsolated) || errors.Is(err, ErrBulkheadSaturated) {
				outcome.Skipped = true
			}
			return sdk.HookResult{}, outcome
		}
		breakerCall = call
	}

	type callOutput struct {
		res      sdk.HookResult
		err      error
		panicked bool
	}

	doneCh := make(chan callOutput, 1)

	go func() {
		defer breakerCall.ReleaseBulkhead()

		var out callOutput
		func() {
			defer func() {
				if r := recover(); r != nil {
					out.panicked = true
					out.err = &PanicError{
						AddonID: entry.addonID,
						Value:   r,
						Stack:   string(debug.Stack()),
					}
				}
			}()
			res, err := entry.spec.Handler(hookCtx, evt)
			out.res = res
			out.err = err
		}()

		if parentCtx.Err() != nil {
			breakerCall.Cancel()
		} else {
			if out.err == nil && errors.Is(hookCtx.Err(), context.DeadlineExceeded) {
				out.err = context.DeadlineExceeded
			}
			settleErr := out.err
			if errors.Is(settleErr, context.DeadlineExceeded) {
				settleErr = fmt.Errorf("%w: addon %q hook %q exceeded %s", ErrHookTimeout, entry.addonID, entry.spec.Name, timeout)
			}
			// Single-settlement: if the timeout branch already settled this call as a failure,
			// this call is a guaranteed no-op and can NEVER flip an ISOLATED breaker back to HEALTHY.
			breakerCall.Settle(settleErr, out.panicked)
		}

		doneCh <- out
	}()

	select {
	case out := <-doneCh:
		outcome.Metadata = cloneStringMap(out.res.Metadata)
		outcome.Aborted = out.res.Abort
		outcome.AbortReason = out.res.AbortReason
		outcome.Panicked = out.panicked
		outcome.Err = out.err
		if errors.Is(out.err, context.DeadlineExceeded) && parentCtx.Err() == nil {
			outcome.TimedOut = true
			outcome.Err = fmt.Errorf("%w (%s)", ErrHookTimeout, timeout)
		}
		return out.res, outcome

	case <-hookCtx.Done():
		if parentCtx.Err() != nil {
			// Parent cancelled; neither penalize the addon nor flip an isolated probe to HEALTHY.
			breakerCall.Cancel()
			outcome.Err = parentCtx.Err()
			return sdk.HookResult{}, outcome
		}
		timeoutErr := fmt.Errorf("%w: addon %q hook %q exceeded %s", ErrHookTimeout, entry.addonID, entry.spec.Name, timeout)
		breakerCall.Settle(timeoutErr, false)
		outcome.TimedOut = true
		outcome.Err = timeoutErr
		return sdk.HookResult{}, outcome
	}
}

func (b *HookBus) effectiveTimeout(requested time.Duration) time.Duration {
	if requested <= 0 {
		return b.defaultTimeout
	}
	if requested > b.maxTimeout {
		return b.maxTimeout
	}
	return requested
}

func (b *HookBus) effectivePolicy(pointPolicy, specPolicy sdk.HookFailurePolicy) sdk.HookFailurePolicy {
	// Host-level fail_closed cannot be weakened by addon specs.
	if pointPolicy == sdk.HookFailClosed {
		return sdk.HookFailClosed
	}
	if specPolicy != "" && specPolicy.IsValid() {
		return specPolicy
	}
	if pointPolicy != "" && pointPolicy.IsValid() {
		return pointPolicy
	}
	return b.defaultPolicy
}

func cloneAnyMap(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	maps.Copy(out, in)
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	maps.Copy(out, in)
	return out
}
