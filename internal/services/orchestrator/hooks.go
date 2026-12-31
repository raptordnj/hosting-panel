package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"runtime/debug"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

const (
	// Canonical bounded deployment lifecycle hook points.
	HookDeployBeforeBuild       = "deploy.before_build"
	HookDeployAfterStageSecrets = "deploy.after_stage_secrets"
	HookDeployBeforeCutover     = "deploy.before_cutover"
	HookNginxBeforeRender       = "nginx.before_render"

	defaultDeployHookTimeout = 5 * time.Second
	maxHookAnnotations       = 64
	maxHookAnnotationKeyLen  = 128
	maxHookAnnotationValLen  = 1024
)

// HookFailurePolicy governs whether hook failures/timeouts abort deployment (fail_closed)
// or emit a warning and allow deployment to proceed (fail_open).
type HookFailurePolicy = sdk.HookFailurePolicy

const (
	HookFailOpen   HookFailurePolicy = sdk.HookFailOpen
	HookFailClosed HookFailurePolicy = sdk.HookFailClosed
)

// HookPayload carries structured, non-sensitive deployment stage metadata to lifecycle hooks.
// Plaintext secret values are NEVER included in HookPayload.
type HookPayload struct {
	HookName     string            `json:"hook_name"`
	WorkflowID   string            `json:"workflow_id"`
	AppID        string            `json:"app_id"`
	ReleaseID    string            `json:"release_id"`
	Stage        StageName         `json:"stage"`
	TargetNodeID string            `json:"target_node_id"`
	BuildNodeID  string            `json:"build_node_id,omitempty"`
	Domains      []string          `json:"domains,omitempty"`
	TargetPort   int32             `json:"target_port,omitempty"`
	ReleaseDir   string            `json:"release_dir,omitempty"`
	SecretsPath  string            `json:"secrets_path,omitempty"`
	StagedUnit   string            `json:"staged_unit,omitempty"`
	StagedNginx  string            `json:"staged_nginx,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
	Extra        map[string]any    `json:"extra,omitempty"`
}

// Clone returns a defensive deep copy of HookPayload.
func (p HookPayload) Clone() HookPayload {
	if len(p.Domains) > 0 {
		p.Domains = append([]string(nil), p.Domains...)
	}
	if len(p.Annotations) > 0 {
		p.Annotations = cloneStringMap(p.Annotations)
	}
	if len(p.Extra) > 0 {
		extra := make(map[string]any, len(p.Extra))
		maps.Copy(extra, p.Extra)
		p.Extra = extra
	}
	return p
}

// ToMap converts HookPayload into a defensive map[string]any for addons.HookBus.Dispatch.
func (p HookPayload) ToMap() map[string]any {
	m := map[string]any{
		"hook_name":      p.HookName,
		"workflow_id":    p.WorkflowID,
		"app_id":         p.AppID,
		"release_id":     p.ReleaseID,
		"stage":          string(p.Stage),
		"target_node_id": p.TargetNodeID,
	}
	if p.BuildNodeID != "" {
		m["build_node_id"] = p.BuildNodeID
	}
	if len(p.Domains) > 0 {
		m["domains"] = append([]string(nil), p.Domains...)
	}
	if p.TargetPort > 0 {
		m["target_port"] = p.TargetPort
	}
	if p.ReleaseDir != "" {
		m["release_dir"] = p.ReleaseDir
	}
	if p.SecretsPath != "" {
		m["secrets_path"] = p.SecretsPath
	}
	if p.StagedUnit != "" {
		m["staged_unit"] = p.StagedUnit
	}
	if p.StagedNginx != "" {
		m["staged_nginx"] = p.StagedNginx
	}
	if len(p.Annotations) > 0 {
		m["annotations"] = cloneStringMap(p.Annotations)
	}
	if len(p.Extra) > 0 {
		extra := make(map[string]any, len(p.Extra))
		maps.Copy(extra, p.Extra)
		m["extra"] = extra
	}
	return m
}

// HookOutcome captures the aggregated result of a synchronous deployment lifecycle hook.
type HookOutcome struct {
	HookName    string            `json:"hook_name"`
	Aborted     bool              `json:"aborted,omitempty"`
	AbortReason string            `json:"abort_reason,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Warnings    []string          `json:"warnings,omitempty"`
	SDKResult   sdk.HookResult    `json:"-"`
}

// HookDispatcher dispatches bounded synchronous deployment lifecycle hooks.
type HookDispatcher interface {
	Dispatch(ctx context.Context, payload HookPayload) (HookOutcome, error)
}

// HookDispatcherFunc adapts a function to HookDispatcher.
type HookDispatcherFunc func(ctx context.Context, payload HookPayload) (HookOutcome, error)

// Dispatch invokes f(ctx, payload).
func (f HookDispatcherFunc) Dispatch(ctx context.Context, payload HookPayload) (HookOutcome, error) {
	return f(ctx, payload)
}

// AddonsHookBusAdapter bridges Phase 2 *addons.HookBus to orchestrator.HookDispatcher,
// translating bounded timeouts, circuit breaker isolation, fail-open warnings,
// fail-closed aborts, and non-destructive metadata/annotations cleanly.
type AddonsHookBusAdapter struct {
	bus *addons.HookBus
}

// Compile-time check.
var _ HookDispatcher = (*AddonsHookBusAdapter)(nil)

// NewAddonsHookBusAdapter wraps bus as an orchestrator.HookDispatcher.
func NewAddonsHookBusAdapter(bus *addons.HookBus) *AddonsHookBusAdapter {
	if bus == nil {
		return nil
	}
	return &AddonsHookBusAdapter{bus: bus}
}

// Bus returns the underlying *addons.HookBus.
func (a *AddonsHookBusAdapter) Bus() *addons.HookBus {
	if a == nil {
		return nil
	}
	return a.bus
}

// Dispatch invokes all addons registered on payload.HookName through *addons.HookBus.
func (a *AddonsHookBusAdapter) Dispatch(ctx context.Context, payload HookPayload) (HookOutcome, error) {
	if a == nil || a.bus == nil {
		return HookOutcome{HookName: payload.HookName}, nil
	}

	res, err := a.bus.Dispatch(ctx, payload.HookName, payload.ToMap())

	annotations := extractHookAnnotations(res)
	warnings := make([]string, 0)
	for _, out := range res.Outcomes {
		if out.Err == nil && !out.TimedOut && !out.Panicked && !out.Skipped {
			continue
		}
		switch {
		case out.TimedOut:
			warnings = append(warnings, fmt.Sprintf("addon %q hook %q timed out (%s): %v", out.AddonID, out.HookName, out.Duration, out.Err))
		case out.Panicked:
			warnings = append(warnings, fmt.Sprintf("addon %q hook %q panicked: %v", out.AddonID, out.HookName, out.Err))
		case out.Skipped:
			warnings = append(warnings, fmt.Sprintf("addon %q hook %q skipped (isolated/saturated): %v", out.AddonID, out.HookName, out.Err))
		default:
			warnings = append(warnings, fmt.Sprintf("addon %q hook %q failed: %v", out.AddonID, out.HookName, out.Err))
		}
	}

	outcome := HookOutcome{
		HookName:    payload.HookName,
		Aborted:     res.Aborted,
		AbortReason: res.AbortReason,
		Annotations: annotations,
		Warnings:    warnings,
		SDKResult: sdk.HookResult{
			ModifiedPayload: res.Payload,
			Metadata:        cloneStringMap(annotations),
			Abort:           res.Aborted,
			AbortReason:     res.AbortReason,
		},
	}

	if err != nil {
		// HookBus.Dispatch only returns a non-nil error when a fail-closed hook failed,
		// timed out, panicked, or was isolated. Preserve the underlying error chain via %w.
		return outcome, fmt.Errorf("%w: %w", ErrHookFailClosed, err)
	}
	return outcome, nil
}

func extractHookAnnotations(res addons.HookDispatchResult) map[string]string {
	var merged map[string]string
	add := func(k, v string) {
		k = strings.TrimSpace(k)
		if k == "" || len(k) > maxHookAnnotationKeyLen || len(v) > maxHookAnnotationValLen || !isSafeAnnotationText(k) || !isSafeAnnotationText(v) {
			return
		}
		if merged == nil {
			merged = make(map[string]string)
		}
		if _, exists := merged[k]; !exists && len(merged) >= maxHookAnnotations {
			return
		}
		merged[k] = v
	}

	// Non-destructive annotations from ModifiedPayload["annotations"].
	if rawAnns, ok := res.Payload["annotations"]; ok && rawAnns != nil {
		switch typed := rawAnns.(type) {
		case map[string]string:
			for k, v := range typed {
				add(k, v)
			}
		case map[string]any:
			for k, v := range typed {
				if s, ok := v.(string); ok {
					add(k, s)
				}
			}
		}
	}

	// Non-destructive metadata emitted via sdk.HookResult.Metadata.
	for _, out := range res.Outcomes {
		if out.Err != nil || out.TimedOut || out.Panicked || out.Skipped {
			continue
		}
		for k, v := range out.Metadata {
			add(k, v)
		}
	}

	return merged
}

func sanitizeAnnotations(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	var out map[string]string
	for k, v := range in {
		k = strings.TrimSpace(k)
		if k == "" || len(k) > maxHookAnnotationKeyLen || len(v) > maxHookAnnotationValLen || !isSafeAnnotationText(k) || !isSafeAnnotationText(v) {
			continue
		}
		if out == nil {
			out = make(map[string]string, min(len(in), maxHookAnnotations))
		}
		if _, exists := out[k]; !exists && len(out) >= maxHookAnnotations {
			continue
		}
		out[k] = v
	}
	return out
}

func isSafeAnnotationText(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func isNilHookDispatcher(d HookDispatcher) bool {
	if d == nil {
		return true
	}
	if ad, ok := d.(*AddonsHookBusAdapter); ok {
		return ad == nil || ad.bus == nil
	}
	v := reflect.ValueOf(d)
	switch v.Kind() {
	case reflect.Func, reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

func (o *Orchestrator) hookPolicyFor(hookName string) HookFailurePolicy {
	if o.cfg.HookPolicies != nil {
		if p, ok := o.cfg.HookPolicies[hookName]; ok && p != "" && p.IsValid() {
			return p
		}
	}
	if o.cfg.DefaultHookPolicy != "" && o.cfg.DefaultHookPolicy.IsValid() {
		return o.cfg.DefaultHookPolicy
	}
	return HookFailClosed
}

// dispatchDeployHook fires a bounded deployment lifecycle hook if Hooks is configured.
// When Hooks is nil, this is a zero-overhead no-op.
func (o *Orchestrator) dispatchDeployHook(
	ctx context.Context,
	wf *Workflow,
	payload HookPayload,
) (HookOutcome, error) {
	if o.deps.Hooks == nil {
		return HookOutcome{}, nil
	}

	if wf != nil && payload.WorkflowID == "" {
		payload.WorkflowID = wf.ID
	}

	timeout := o.cfg.HookTimeout
	if timeout <= 0 {
		timeout = defaultDeployHookTimeout
	}

	hookCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type dispatchRes struct {
		outcome  HookOutcome
		err      error
		panicked bool
	}

	doneCh := make(chan dispatchRes, 1)
	go func() {
		var r dispatchRes
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					r.panicked = true
					r.err = fmt.Errorf("%w: deployment hook %q panicked: %v\n%s", ErrPanicRecovered, payload.HookName, rec, string(debug.Stack()))
				}
			}()
			r.outcome, r.err = o.deps.Hooks.Dispatch(hookCtx, payload.Clone())
		}()
		doneCh <- r
	}()

	var outcome HookOutcome
	var hookErr error
	var timedOut bool

	select {
	case res := <-doneCh:
		outcome = res.outcome
		hookErr = res.err
		if hookErr == nil && errors.Is(hookCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			timedOut = true
			hookErr = fmt.Errorf("%w: hook %q exceeded %s", ErrHookTimeout, payload.HookName, timeout)
		} else if errors.Is(hookErr, context.DeadlineExceeded) && ctx.Err() == nil {
			timedOut = true
			hookErr = fmt.Errorf("%w: hook %q exceeded %s", ErrHookTimeout, payload.HookName, timeout)
		}
	case <-hookCtx.Done():
		if ctx.Err() != nil {
			return HookOutcome{}, ctx.Err()
		}
		timedOut = true
		hookErr = fmt.Errorf("%w: hook %q exceeded %s", ErrHookTimeout, payload.HookName, timeout)
	}

	// Emit structured warnings for any fail-open outcomes reported by the dispatcher.
	for _, w := range outcome.Warnings {
		o.logger.Warn("deployment lifecycle hook warning (fail-open)",
			"hook", payload.HookName,
			"workflow_id", payload.WorkflowID,
			"app_id", payload.AppID,
			"release_id", payload.ReleaseID,
			"stage", string(payload.Stage),
			"warning", w,
		)
	}

	outcome.Annotations = sanitizeAnnotations(outcome.Annotations)

	if hookErr != nil {
		// Never swallow parent context cancellation or lease loss as a fail-open hook error.
		if ctx.Err() != nil {
			return outcome, ctx.Err()
		}
		policy := o.hookPolicyFor(payload.HookName)
		// An explicit ErrHookFailClosed (e.g., from AddonsHookBusAdapter when HookBus enforced
		// fail-closed on the hook point or addon spec) cannot be silently downgraded.
		if !errors.Is(hookErr, ErrHookFailClosed) && policy == HookFailOpen {
			o.logger.Warn("deployment lifecycle hook failed (fail-open); continuing deployment",
				"hook", payload.HookName,
				"workflow_id", payload.WorkflowID,
				"app_id", payload.AppID,
				"release_id", payload.ReleaseID,
				"stage", string(payload.Stage),
				"timed_out", timedOut,
				"error", hookErr,
			)
			outcome.Warnings = append(outcome.Warnings, hookErr.Error())
			return outcome, nil
		}

		o.logger.Error("deployment lifecycle hook failed (fail-closed); aborting deployment",
			"hook", payload.HookName,
			"workflow_id", payload.WorkflowID,
			"app_id", payload.AppID,
			"release_id", payload.ReleaseID,
			"stage", string(payload.Stage),
			"timed_out", timedOut,
			"error", hookErr,
		)
		return outcome, MarkNonRetryable(fmt.Errorf("%w: %s: %w", ErrHookAborted, payload.HookName, hookErr))
	}

	if outcome.Aborted {
		reason := strings.TrimSpace(outcome.AbortReason)
		if reason == "" {
			reason = "aborted by hook"
		}
		o.logger.Error("deployment lifecycle hook explicitly aborted deployment",
			"hook", payload.HookName,
			"workflow_id", payload.WorkflowID,
			"app_id", payload.AppID,
			"release_id", payload.ReleaseID,
			"stage", string(payload.Stage),
			"reason", reason,
		)
		return outcome, MarkNonRetryable(fmt.Errorf("%w: %s: %s", ErrHookAborted, payload.HookName, reason))
	}

	return outcome, nil
}
