package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

const (
	defaultAddonWorkflowTimeout = 5 * time.Minute
	maxAddonWorkflowTimeout     = 30 * time.Minute
)

// addonWorkflowKindRegexp enforces strict `addon.<addon-id>.<workflow-name>` naming.
var addonWorkflowKindRegexp = regexp.MustCompile(`^addon\.[a-z0-9][a-z0-9-]{1,47}\.[a-z0-9][a-z0-9._-]{1,63}$`)

// IsBuiltInWorkflowKind reports whether kind matches one of the orchestrator's
// reserved built-in core workflow kinds (checked case-insensitively to prevent
// shadow/hijack attempts).
func IsBuiltInWorkflowKind(kind WorkflowType) bool {
	switch WorkflowType(strings.ToUpper(strings.TrimSpace(string(kind)))) {
	case WorkflowDeployApp,
		WorkflowRollbackApp,
		WorkflowInstallRuntime,
		WorkflowUpgradeRuntime,
		WorkflowUninstallRuntime,
		WorkflowReconcileNodeDrift:
		return true
	default:
		return false
	}
}

// HasAddonWorkflowPrefix reports whether kind starts with the `addon.` namespace prefix.
func HasAddonWorkflowPrefix(kind WorkflowType) bool {
	return strings.HasPrefix(string(kind), "addon.")
}

// ValidateAddonWorkflowKind enforces strict naming for addon workflows
// (`addon.<addon-id>.<workflow-name>`) and rejects built-in core workflow kinds.
func ValidateAddonWorkflowKind(kind string) error {
	if kind == "" {
		return fmt.Errorf("%w: workflow kind must not be empty", ErrValidation)
	}
	if IsBuiltInWorkflowKind(WorkflowType(kind)) {
		return fmt.Errorf("%w: cannot register or override built-in workflow kind %q", ErrValidation, kind)
	}
	if strings.Contains(kind, "..") {
		return fmt.Errorf("%w: invalid addon workflow kind %q: must not contain '..'", ErrValidation, kind)
	}
	if !addonWorkflowKindRegexp.MatchString(kind) {
		return fmt.Errorf("%w: invalid addon workflow kind %q (must match ^addon\\.[a-z0-9][a-z0-9-]{1,47}\\.[a-z0-9][a-z0-9._-]{1,63}$)", ErrValidation, kind)
	}
	return nil
}

// IsAddonWorkflowKind reports whether kind is a syntactically valid `addon.<id>.<workflow>` kind.
func IsAddonWorkflowKind(kind WorkflowType) bool {
	return ValidateAddonWorkflowKind(string(kind)) == nil
}

// WorkflowHandlerResult captures optional JSON output and result metadata returned by
// an addon workflow handler.
type WorkflowHandlerResult struct {
	OutputJSON json.RawMessage `json:"output_json,omitempty"`
	Metadata   map[string]any  `json:"metadata,omitempty"`
}

// WorkflowHandler executes a registered durable addon workflow.
type WorkflowHandler interface {
	Execute(ctx context.Context, wf Workflow) (WorkflowHandlerResult, error)
}

// WorkflowHandlerFunc adapts a plain function to WorkflowHandler.
type WorkflowHandlerFunc func(ctx context.Context, wf Workflow) (WorkflowHandlerResult, error)

// Execute invokes f(ctx, wf).
func (f WorkflowHandlerFunc) Execute(ctx context.Context, wf Workflow) (WorkflowHandlerResult, error) {
	return f(ctx, wf)
}

// TimeoutWorkflowHandler may optionally be implemented by a WorkflowHandler to declare
// a per-workflow bounded execution timeout (capped by Config.MaxAddonWorkflowTimeout).
type TimeoutWorkflowHandler interface {
	WorkflowTimeout() time.Duration
}

// CompensatingWorkflowHandler may optionally be implemented by a WorkflowHandler to
// perform best-effort compensating cleanup when execution fails, times out, or panics.
type CompensatingWorkflowHandler interface {
	Compensate(ctx context.Context, wf Workflow, causeErr error) error
}

type sdkWorkflowHandlerAdapter struct {
	spec sdk.WorkflowHandlerSpec
}

// NewSDKWorkflowHandler adapts a public pkg/sdk.WorkflowHandlerSpec to an
// orchestrator.WorkflowHandler supporting bounded timeouts and optional compensation.
func NewSDKWorkflowHandler(spec sdk.WorkflowHandlerSpec) (WorkflowHandler, error) {
	if strings.TrimSpace(spec.Name) == "" {
		return nil, fmt.Errorf("%w: sdk workflow handler name is required", ErrValidation)
	}
	if spec.Execute == nil {
		return nil, fmt.Errorf("%w: sdk workflow handler %q requires non-nil Execute func", ErrValidation, spec.Name)
	}
	if spec.Timeout < 0 {
		return nil, fmt.Errorf("%w: sdk workflow handler %q timeout must not be negative", ErrValidation, spec.Name)
	}
	return &sdkWorkflowHandlerAdapter{spec: spec}, nil
}

func (a *sdkWorkflowHandlerAdapter) WorkflowTimeout() time.Duration {
	return a.spec.Timeout
}

func (a *sdkWorkflowHandlerAdapter) Execute(ctx context.Context, wf Workflow) (WorkflowHandlerResult, error) {
	inner, err := unwrapPayloadEnvelope(wf.PayloadJSON)
	if err != nil {
		return WorkflowHandlerResult{}, fmt.Errorf("%w: decode addon workflow payload: %v", ErrValidation, err)
	}
	out, err := a.spec.Execute(ctx, sdk.WorkflowStepInput{
		WorkflowID: wf.ID,
		StepName:   a.spec.Name,
		Payload:    json.RawMessage(inner),
	})
	if err != nil {
		return WorkflowHandlerResult{}, err
	}
	return WorkflowHandlerResult{OutputJSON: out.Payload}, nil
}

func (a *sdkWorkflowHandlerAdapter) Compensate(ctx context.Context, wf Workflow, _ error) error {
	if a.spec.Compensate == nil {
		return nil
	}
	inner, err := unwrapPayloadEnvelope(wf.PayloadJSON)
	if err != nil {
		inner = wf.PayloadJSON
	}
	_, err = a.spec.Compensate(ctx, sdk.WorkflowStepInput{
		WorkflowID: wf.ID,
		StepName:   a.spec.Name,
		Payload:    json.RawMessage(inner),
	})
	return err
}

func isNilWorkflowHandler(h WorkflowHandler) bool {
	if h == nil {
		return true
	}
	v := reflect.ValueOf(h)
	switch v.Kind() {
	case reflect.Func, reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// RegisterWorkflowHandler registers handler for an addon workflow kind matching
// `addon.<addon-id>.<workflow-name>`. Built-in core workflow kinds cannot be
// registered or overwritten, and duplicate registrations are rejected until
// explicitly unregistered via UnregisterWorkflowHandler.
func (o *Orchestrator) RegisterWorkflowHandler(kind string, handler WorkflowHandler) error {
	if err := ValidateAddonWorkflowKind(kind); err != nil {
		return err
	}
	if isNilWorkflowHandler(handler) {
		return fmt.Errorf("%w: workflow handler for %q must not be nil", ErrValidation, kind)
	}

	o.handlersMu.Lock()
	defer o.handlersMu.Unlock()
	if _, exists := o.handlers[kind]; exists {
		return fmt.Errorf("%w: %s", ErrWorkflowHandlerExists, kind)
	}
	o.handlers[kind] = handler
	return nil
}

// UnregisterWorkflowHandler removes a previously registered addon workflow handler.
// Built-in core workflows are unaffected.
func (o *Orchestrator) UnregisterWorkflowHandler(kind string) {
	o.handlersMu.Lock()
	delete(o.handlers, kind)
	o.handlersMu.Unlock()
}

// RegisteredWorkflowKinds returns a sorted snapshot of all currently registered
// addon workflow kinds.
func (o *Orchestrator) RegisteredWorkflowKinds() []string {
	o.handlersMu.RLock()
	defer o.handlersMu.RUnlock()

	kinds := make([]string, 0, len(o.handlers))
	for kind := range o.handlers {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	return kinds
}

func (o *Orchestrator) lookupWorkflowHandler(kind string) (WorkflowHandler, bool) {
	o.handlersMu.RLock()
	h, ok := o.handlers[kind]
	o.handlersMu.RUnlock()
	return h, ok
}

func (o *Orchestrator) effectiveAddonWorkflowTimeout(handler WorkflowHandler) time.Duration {
	timeout := o.cfg.DefaultAddonWorkflowTimeout
	if th, ok := handler.(TimeoutWorkflowHandler); ok && th != nil {
		if d := th.WorkflowTimeout(); d > 0 {
			timeout = d
		}
	}
	if timeout <= 0 {
		timeout = defaultAddonWorkflowTimeout
	}
	if o.cfg.MaxAddonWorkflowTimeout > 0 && timeout > o.cfg.MaxAddonWorkflowTimeout {
		timeout = o.cfg.MaxAddonWorkflowTimeout
	}
	return timeout
}

func (o *Orchestrator) runAddonWorkflow(
	execCtx context.Context,
	wf *Workflow,
	currentStage *StageName,
	leaseLost *atomic.Bool,
) error {
	*currentStage = StageAddonExecute
	kind := string(wf.WorkflowType)

	if err := ValidateAddonWorkflowKind(kind); err != nil {
		o.logger.Warn("rejected invalid addon workflow kind",
			"workflow_id", wf.ID,
			"workflow_type", kind,
			"error", err,
		)
		return MarkNonRetryable(err)
	}

	if wf.Attempt > wf.MaxAttempts {
		return fmt.Errorf("%w: attempt %d exceeds max_attempts %d", ErrWorkflowExhausted, wf.Attempt, wf.MaxAttempts)
	}

	// Crash-recovery idempotency: if ADDON_EXECUTE already checkpointed SUCCEEDED
	// before a previous replica crashed prior to updating workflow status, finalize cleanly.
	steps, err := o.deps.Store.ListSteps(execCtx, wf.ID)
	if err != nil {
		return err
	}
	for _, st := range steps {
		if st.StageName == StageAddonExecute && st.Status == StepSucceeded {
			if leaseLost.Load() {
				return ErrLeaseConflict
			}
			if err := o.deps.Store.UpdateWorkflowState(execCtx, wf.ID, o.cfg.InstanceID, StatusSucceeded, StageAddonExecute, wf.Attempt, "", o.clock.Now()); err != nil {
				if errors.Is(err, ErrLeaseConflict) {
					leaseLost.Store(true)
				}
				return err
			}
			return nil
		}
	}

	handler, ok := o.lookupWorkflowHandler(kind)
	if !ok {
		notFoundErr := MarkNonRetryable(fmt.Errorf("%w: no handler registered for addon workflow %q", ErrWorkflowHandlerNotFound, kind))
		now := o.clock.Now()
		_ = o.deps.Store.RecordStep(execCtx, WorkflowStep{
			WorkflowID:   wf.ID,
			StageName:    StageAddonExecute,
			Status:       StepFailed,
			Attempt:      maxInt(wf.Attempt, 1),
			ErrorMessage: notFoundErr.Error(),
			StartedAt:    now,
			FinishedAt:   now,
		})
		o.logger.Warn("addon workflow failed: handler not registered or addon disabled",
			"workflow_id", wf.ID,
			"workflow_type", kind,
			"app_id", wf.AppID,
		)
		o.emitAddonWorkflowAudit(execCtx, wf, "workflow.addon_unregistered", notFoundErr.Error())
		return notFoundErr
	}

	timeout := o.effectiveAddonWorkflowTimeout(handler)
	maxAttempts := wf.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = o.cfg.DefaultMaxAttempts
	}
	if wf.Attempt <= 0 {
		wf.Attempt = 1
	}

	o.logger.Info("dispatching addon workflow",
		"workflow_id", wf.ID,
		"workflow_type", kind,
		"app_id", wf.AppID,
		"attempt", wf.Attempt,
		"max_attempts", maxAttempts,
		"timeout", timeout.String(),
	)

	for {
		if leaseLost.Load() {
			return ErrLeaseConflict
		}
		if err := execCtx.Err(); err != nil {
			return err
		}

		now := o.clock.Now()
		if err := o.deps.Store.UpdateWorkflowState(execCtx, wf.ID, o.cfg.InstanceID, StatusRunning, StageAddonExecute, wf.Attempt, "", now); err != nil {
			if errors.Is(err, ErrLeaseConflict) {
				leaseLost.Store(true)
			}
			return err
		}

		stepRec := WorkflowStep{
			WorkflowID: wf.ID,
			StageName:  StageAddonExecute,
			Status:     StepRunning,
			Attempt:    wf.Attempt,
			StartedAt:  now,
		}
		if err := o.deps.Store.RecordStep(execCtx, stepRec); err != nil {
			return err
		}

		res, runErr := o.invokeAddonHandlerBounded(execCtx, handler, wf.Clone(), timeout, leaseLost)
		if runErr == nil {
			outBytes, encErr := encodeAddonWorkflowOutput(res)
			if encErr != nil {
				runErr = MarkNonRetryable(encErr)
			} else {
				stepRec.Status = StepSucceeded
				stepRec.OutputJSON = outBytes
				stepRec.FinishedAt = o.clock.Now()
				if err := o.deps.Store.RecordStep(execCtx, stepRec); err != nil {
					return err
				}
				if leaseLost.Load() {
					return ErrLeaseConflict
				}
				if err := o.deps.Store.UpdateWorkflowState(execCtx, wf.ID, o.cfg.InstanceID, StatusSucceeded, StageAddonExecute, wf.Attempt, "", o.clock.Now()); err != nil {
					if errors.Is(err, ErrLeaseConflict) {
						leaseLost.Store(true)
					}
					return err
				}
				o.logger.Info("addon workflow succeeded",
					"workflow_id", wf.ID,
					"workflow_type", kind,
					"app_id", wf.AppID,
					"attempt", wf.Attempt,
				)
				o.emitAddonWorkflowAudit(execCtx, wf, "workflow.addon_succeeded", "addon workflow completed")
				return nil
			}
		}

		if leaseLost.Load() || errors.Is(runErr, ErrLeaseConflict) {
			leaseLost.Store(true)
			return ErrLeaseConflict
		}
		if execCtx.Err() != nil {
			return execCtx.Err()
		}

		retryable := IsRetryable(runErr) && wf.Attempt < maxAttempts
		if retryable {
			stepRec.Status = StepFailed
			stepRec.ErrorMessage = runErr.Error()
			stepRec.FinishedAt = o.clock.Now()
			_ = o.deps.Store.RecordStep(execCtx, stepRec)

			delay := o.cfg.Backoff.Delay(wf.Attempt)
			o.logger.Warn("addon workflow transient error; scheduling retry",
				"workflow_id", wf.ID,
				"workflow_type", kind,
				"attempt", wf.Attempt,
				"max_attempts", maxAttempts,
				"backoff", delay.String(),
				"error", runErr,
			)
			if sleepErr := Sleep(execCtx, delay); sleepErr != nil {
				if leaseLost.Load() {
					return ErrLeaseConflict
				}
				return sleepErr
			}
			wf.Attempt++
			continue
		}

		if IsRetryable(runErr) && wf.Attempt >= maxAttempts {
			runErr = fmt.Errorf("%w: %v", ErrWorkflowExhausted, runErr)
		}

		// Optional best-effort compensation on terminal addon workflow failure/timeout/panic.
		if compErr := o.compensateAddonHandlerBounded(execCtx, handler, wf.Clone(), runErr); compErr != nil {
			o.logger.Warn("addon workflow compensation failed",
				"workflow_id", wf.ID,
				"workflow_type", kind,
				"error", compErr,
			)
			runErr = fmt.Errorf("%w (compensation error: %v)", runErr, compErr)
		}

		stepRec.Status = StepFailed
		stepRec.ErrorMessage = runErr.Error()
		stepRec.FinishedAt = o.clock.Now()
		recCtx, recCancel := context.WithTimeout(context.WithoutCancel(execCtx), o.cfg.CleanupTimeout)
		_ = o.deps.Store.RecordStep(recCtx, stepRec)
		o.emitAddonWorkflowAudit(recCtx, wf, "workflow.addon_failed", runErr.Error())
		recCancel()

		o.logger.Error("addon workflow failed",
			"workflow_id", wf.ID,
			"workflow_type", kind,
			"app_id", wf.AppID,
			"attempt", wf.Attempt,
			"error", runErr,
		)
		return runErr
	}
}

func (o *Orchestrator) invokeAddonHandlerBounded(
	parentCtx context.Context,
	handler WorkflowHandler,
	wf Workflow,
	timeout time.Duration,
	leaseLost *atomic.Bool,
) (WorkflowHandlerResult, error) {
	runCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	type callOut struct {
		res      WorkflowHandlerResult
		err      error
		panicked bool
	}

	doneCh := make(chan callOut, 1)
	go func() {
		var out callOut
		func() {
			defer func() {
				if r := recover(); r != nil {
					out.panicked = true
					out.err = fmt.Errorf("%w: addon workflow %q panicked: %v\n%s", ErrPanicRecovered, wf.WorkflowType, r, string(debug.Stack()))
				}
			}()
			out.res, out.err = handler.Execute(runCtx, wf)
		}()
		doneCh <- out
	}()

	select {
	case out := <-doneCh:
		if out.panicked {
			return WorkflowHandlerResult{}, out.err
		}
		if out.err == nil && errors.Is(runCtx.Err(), context.DeadlineExceeded) && parentCtx.Err() == nil {
			return WorkflowHandlerResult{}, MarkNonRetryable(fmt.Errorf("%w: addon workflow %q exceeded timeout %s", ErrWorkflowTimeout, wf.WorkflowType, timeout))
		}
		if errors.Is(out.err, context.DeadlineExceeded) && parentCtx.Err() == nil {
			return WorkflowHandlerResult{}, MarkNonRetryable(fmt.Errorf("%w: addon workflow %q exceeded timeout %s", ErrWorkflowTimeout, wf.WorkflowType, timeout))
		}
		return out.res, out.err

	case <-runCtx.Done():
		if leaseLost.Load() {
			return WorkflowHandlerResult{}, ErrLeaseConflict
		}
		if parentCtx.Err() != nil {
			return WorkflowHandlerResult{}, parentCtx.Err()
		}
		return WorkflowHandlerResult{}, MarkNonRetryable(fmt.Errorf("%w: addon workflow %q exceeded timeout %s", ErrWorkflowTimeout, wf.WorkflowType, timeout))
	}
}

func (o *Orchestrator) compensateAddonHandlerBounded(
	parentCtx context.Context,
	handler WorkflowHandler,
	wf Workflow,
	causeErr error,
) error {
	comp, ok := handler.(CompensatingWorkflowHandler)
	if !ok || comp == nil {
		return nil
	}

	compCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), o.cfg.CleanupTimeout)
	defer cancel()

	doneCh := make(chan error, 1)
	go func() {
		var err error
		func() {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("%w: addon workflow %q compensation panicked: %v", ErrPanicRecovered, wf.WorkflowType, r)
				}
			}()
			err = comp.Compensate(compCtx, wf, causeErr)
		}()
		doneCh <- err
	}()

	select {
	case err := <-doneCh:
		return err
	case <-compCtx.Done():
		return fmt.Errorf("compensation timed out after %s: %w", o.cfg.CleanupTimeout, compCtx.Err())
	}
}

func encodeAddonWorkflowOutput(res WorkflowHandlerResult) ([]byte, error) {
	trimmed := bytes.TrimSpace(res.OutputJSON)
	if len(trimmed) > 0 && !json.Valid(trimmed) {
		return nil, fmt.Errorf("%w: addon workflow handler returned invalid JSON output", ErrValidation)
	}
	if len(res.Metadata) == 0 {
		if len(trimmed) == 0 {
			return []byte("{}"), nil
		}
		return trimmed, nil
	}
	envelope := map[string]any{
		"metadata": res.Metadata,
	}
	if len(trimmed) > 0 {
		envelope["output"] = json.RawMessage(trimmed)
	}
	b, err := json.Marshal(envelope)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal addon workflow output: %v", ErrValidation, err)
	}
	return b, nil
}

func (o *Orchestrator) emitAddonWorkflowAudit(ctx context.Context, wf *Workflow, action, detail string) {
	if o.deps.AuditSink == nil || wf == nil {
		return
	}
	ev := AuditEvent{
		ActorUserID:  extractEnvelopeSubmittedBy(wf.PayloadJSON),
		Action:       action,
		ResourceType: "workflow",
		ResourceID:   wf.ID,
		WorkflowID:   wf.ID,
		AppID:        wf.AppID,
		Detail:       detail,
		Metadata: map[string]string{
			"workflow_type": string(wf.WorkflowType),
			"workflow_id":   wf.ID,
		},
		OccurredAt: o.clock.Now(),
	}
	if err := o.deps.AuditSink.RecordAudit(ctx, ev); err != nil {
		o.logger.Warn("failed to record addon workflow audit event",
			"workflow_id", wf.ID,
			"action", action,
			"error", err,
		)
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
