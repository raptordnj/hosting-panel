package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
)

// Config configures the fault-tolerant durable Workflow Orchestrator service.
type Config struct {
	InstanceID            string
	LeaseTTL              time.Duration
	LockTTL               time.Duration
	HeartbeatInterval     time.Duration
	SweepInterval         time.Duration
	SweepBatchSize        int
	MaxConcurrent         int
	CleanupTimeout        time.Duration
	DefaultMaxAttempts          int
	DefaultRetentionCount       int
	DefaultAddonWorkflowTimeout time.Duration
	MaxAddonWorkflowTimeout     time.Duration
	HookTimeout                 time.Duration
	HookPolicies                map[string]HookFailurePolicy
	DefaultHookPolicy           HookFailurePolicy
	Backoff                     BackoffPolicy
	CircuitBreaker              CircuitBreakerConfig
	Clock                       Clock
	LogSink                     LogSink
	Logger                      *slog.Logger
}

func (c Config) withDefaults() Config {
	if c.InstanceID == "" {
		c.InstanceID = fmt.Sprintf("orchestrator-%d", time.Now().UnixNano())
	}
	if c.LeaseTTL <= 0 {
		c.LeaseTTL = 30 * time.Second
	}
	if c.LockTTL <= 0 {
		c.LockTTL = c.LeaseTTL
	}
	if c.HeartbeatInterval <= 0 {
		c.HeartbeatInterval = c.LeaseTTL / 3
		if c.HeartbeatInterval <= 0 {
			c.HeartbeatInterval = 10 * time.Millisecond
		}
	}
	if c.SweepInterval <= 0 {
		c.SweepInterval = 5 * time.Second
	}
	if c.SweepBatchSize <= 0 {
		c.SweepBatchSize = 50
	}
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = 16
	}
	if c.CleanupTimeout <= 0 {
		c.CleanupTimeout = 10 * time.Second
	}
	if c.DefaultMaxAttempts <= 0 {
		c.DefaultMaxAttempts = 3
	}
	if c.DefaultRetentionCount <= 0 {
		c.DefaultRetentionCount = 5
	}
	if c.MaxAddonWorkflowTimeout <= 0 {
		c.MaxAddonWorkflowTimeout = maxAddonWorkflowTimeout
	}
	if c.DefaultAddonWorkflowTimeout <= 0 {
		c.DefaultAddonWorkflowTimeout = defaultAddonWorkflowTimeout
	}
	if c.DefaultAddonWorkflowTimeout > c.MaxAddonWorkflowTimeout {
		c.DefaultAddonWorkflowTimeout = c.MaxAddonWorkflowTimeout
	}
	if c.HookTimeout <= 0 {
		c.HookTimeout = defaultDeployHookTimeout
	}
	if len(c.HookPolicies) > 0 {
		copied := make(map[string]HookFailurePolicy, len(c.HookPolicies))
		maps.Copy(copied, c.HookPolicies)
		c.HookPolicies = copied
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	c.Backoff = c.Backoff.withDefaults()
	if c.Clock == nil {
		c.Clock = RealClock{}
	}
	if c.CircuitBreaker.Clock == nil {
		c.CircuitBreaker.Clock = c.Clock
	}
	c.CircuitBreaker = c.CircuitBreaker.withDefaults()
	return c
}

// Dependencies supplies the external ports required by Orchestrator.
type Dependencies struct {
	Store       WorkflowStore
	Locker      DistributedLocker
	Dialer      AgentDialer
	Blobs       BlobStore
	Invalidator CacheInvalidator
	DLQ         DLQPublisher
	AppHydrator AppHydrator
	AuditSink   AuditSink
	Hooks       HookDispatcher
}

// Orchestrator executes durable checkpointed deployment and rollback sagas with
// lease heartbeats, crash-recovery sweeping, backoff retries, per-node circuit
// breakers, panic-safe lock release, automatic rollback, DLQ routing, extensible
// addon workflow dispatch, and bounded deployment lifecycle hooks.
type Orchestrator struct {
	cfg      Config
	deps     Dependencies
	clock    Clock
	logger   *slog.Logger
	breakers *NodeCircuitBreakerRegistry
	sweeper  *Sweeper

	handlersMu sync.RWMutex
	handlers   map[string]WorkflowHandler
}

// New constructs a validated Orchestrator instance.
func New(cfg Config, deps Dependencies) (*Orchestrator, error) {
	if deps.Store == nil {
		return nil, fmt.Errorf("%w: WorkflowStore is required", ErrValidation)
	}
	if deps.Locker == nil {
		return nil, fmt.Errorf("%w: DistributedLocker is required", ErrValidation)
	}
	if deps.Dialer == nil {
		return nil, fmt.Errorf("%w: AgentDialer is required", ErrValidation)
	}
	if isNilHookDispatcher(deps.Hooks) {
		deps.Hooks = nil
	}

	cfg = cfg.withDefaults()
	o := &Orchestrator{
		cfg:      cfg,
		deps:     deps,
		clock:    cfg.Clock,
		logger:   cfg.Logger,
		breakers: NewNodeCircuitBreakerRegistry(cfg.CircuitBreaker),
		handlers: make(map[string]WorkflowHandler),
	}
	o.sweeper = newSweeper(o, cfg.SweepInterval, cfg.SweepBatchSize, cfg.MaxConcurrent)
	return o, nil
}

// InstanceID returns this orchestrator replica's unique lease owner ID.
func (o *Orchestrator) InstanceID() string { return o.cfg.InstanceID }

// CircuitBreakers returns the per-node circuit breaker registry.
func (o *Orchestrator) CircuitBreakers() *NodeCircuitBreakerRegistry { return o.breakers }

// Sweeper returns the crash-recovery sweeper owned by this orchestrator.
func (o *Orchestrator) Sweeper() *Sweeper { return o.sweeper }

// StartSweeper runs the background crash-recovery sweeper until ctx is canceled.
func (o *Orchestrator) StartSweeper(ctx context.Context) error {
	return o.sweeper.Run(ctx)
}

// SubmitAndRun persists wf in WorkflowStore and executes it immediately under this orchestrator's lease.
func (o *Orchestrator) SubmitAndRun(ctx context.Context, wf Workflow) (Workflow, error) {
	if wf.MaxAttempts <= 0 {
		wf.MaxAttempts = o.cfg.DefaultMaxAttempts
	}
	if err := o.deps.Store.CreateWorkflow(ctx, wf); err != nil {
		return Workflow{}, err
	}
	return o.ProcessWorkflow(ctx, wf.ID)
}

// ProcessWorkflow atomically claims the lease for workflowID and runs or resumes it.
func (o *Orchestrator) ProcessWorkflow(ctx context.Context, workflowID string) (Workflow, error) {
	claimedWf, claimed, err := o.deps.Store.ClaimLease(ctx, workflowID, o.cfg.InstanceID, o.cfg.LeaseTTL, o.clock.Now())
	if err != nil {
		return Workflow{}, err
	}
	if !claimed {
		return claimedWf, nil
	}
	return o.ResumeClaimedWorkflow(ctx, claimedWf)
}

// ResumeClaimedWorkflow executes a workflow whose lease has already been claimed
// by this orchestrator instance, with full panic-safety, heartbeat renewal, lock
// management, compensating rollback, and DLQ routing.
func (o *Orchestrator) ResumeClaimedWorkflow(ctx context.Context, wf Workflow) (finalWf Workflow, finalErr error) {
	if wf.MaxAttempts <= 0 {
		wf.MaxAttempts = o.cfg.DefaultMaxAttempts
	}

	execCtx, execCancel := context.WithCancel(ctx)
	defer execCancel()

	var leaseLost atomic.Bool
	var appLock LockLease
	var stopHB func()

	// Outer defer (runs VERY LAST in LIFO order): stop heartbeat goroutine, then
	// unconditionally release the distributed per-app lock using a fresh bounded context.
	defer func() {
		if stopHB != nil {
			stopHB()
		}
		if appLock != nil {
			rCtx, rCancel := context.WithTimeout(context.WithoutCancel(ctx), o.cfg.CleanupTimeout)
			_ = appLock.Release(rCtx)
			rCancel()
		}
	}()

	var currentStage StageName = wf.CurrentStage
	var deployState *deploySagaState

	// Inner defer (runs BEFORE outer lock release in LIFO order): catches any panic
	// so rollback, staged cleanup, dead-letter persistence, and status updates run
	// safely while the lock is still held, and the lock is guaranteed to be released next.
	defer func() {
		if r := recover(); r != nil {
			panicErr := fmt.Errorf("%w: %v\n%s", ErrPanicRecovered, r, string(debug.Stack()))
			finalWf, finalErr = o.handleFailure(ctx, wf, deployState, currentStage, panicErr, true, leaseLost.Load())
		}
	}()

	// Acquire per-app distributed lock (with backoff retry in case a crashed orchestrator's
	// lock TTL is moments away from expiring after lease reclaim). For app-less addon
	// workflows, scope the lock to the workflow ID to avoid global contention.
	lockKey := "lock:app:" + wf.AppID
	if strings.TrimSpace(wf.AppID) == "" {
		lockKey = "lock:workflow:" + wf.ID
	}
	lock, err := o.acquireAppLockWithRetry(execCtx, lockKey)
	if err != nil {
		return o.handleFailure(ctx, wf, deployState, currentStage, err, false, leaseLost.Load())
	}
	appLock = lock

	// Start heartbeat goroutine renewing both workflow lease and distributed lock.
	stopHB = o.startHeartbeat(execCtx, wf.ID, appLock, func() {
		leaseLost.Store(true)
		execCancel()
	})

	switch wf.WorkflowType {
	case WorkflowDeployApp:
		payload, err := decodeDeployPayload(wf)
		if err != nil {
			currentStage = StageLockValidate
			return o.handleFailure(ctx, wf, nil, currentStage, fmt.Errorf("%w: decode deploy payload: %v", ErrValidation, err), false, leaseLost.Load())
		}
		if o.deps.AppHydrator != nil {
			payload, err = o.deps.AppHydrator.HydrateDeployPayload(execCtx, wf, payload)
			if err != nil {
				currentStage = StageLockValidate
				return o.handleFailure(ctx, wf, nil, currentStage, err, false, leaseLost.Load())
			}
		}
		payload, err = finalizeDeployPayload(payload)
		if err != nil {
			currentStage = StageLockValidate
			return o.handleFailure(ctx, wf, nil, currentStage, err, false, leaseLost.Load())
		}
		steps, err := o.deps.Store.ListSteps(execCtx, wf.ID)
		if err != nil {
			return o.handleFailure(ctx, wf, nil, currentStage, err, false, leaseLost.Load())
		}
		var completed map[StageName]WorkflowStep
		deployState, completed = hydrateDeployState(payload, steps)

		// If reclaimed after crash and attempts are already exhausted, execute compensating
		// rollback (if past Stage 5) and route to DLQ instead of looping forever.
		if wf.Attempt > wf.MaxAttempts {
			if currentStage == "" {
				currentStage = latestCompletedOrFailedStage(steps)
			}
			exhaustedErr := fmt.Errorf("%w: attempt %d exceeds max_attempts %d after crash recovery", ErrWorkflowExhausted, wf.Attempt, wf.MaxAttempts)
			return o.handleFailure(ctx, wf, deployState, currentStage, exhaustedErr, false, leaseLost.Load())
		}

		if err := o.runDeploySaga(execCtx, &wf, deployState, completed, &currentStage, &leaseLost); err != nil {
			return o.handleFailure(ctx, wf, deployState, currentStage, err, false, leaseLost.Load())
		}

	case WorkflowRollbackApp:
		payload, err := decodeRollbackPayload(wf)
		if err != nil {
			currentStage = StageRollbackValidate
			return o.handleFailure(ctx, wf, nil, currentStage, fmt.Errorf("%w: decode rollback payload: %v", ErrValidation, err), false, leaseLost.Load())
		}
		if rh, ok := o.deps.AppHydrator.(RollbackHydrator); ok && rh != nil {
			payload, err = rh.HydrateRollbackPayload(execCtx, wf, payload)
			if err != nil {
				currentStage = StageRollbackValidate
				return o.handleFailure(ctx, wf, nil, currentStage, err, false, leaseLost.Load())
			}
		}
		if wf.Attempt > wf.MaxAttempts {
			exhaustedErr := fmt.Errorf("%w: attempt %d exceeds max_attempts %d", ErrWorkflowExhausted, wf.Attempt, wf.MaxAttempts)
			return o.handleFailure(ctx, wf, nil, currentStage, exhaustedErr, false, leaseLost.Load())
		}
		if err := o.runRollbackWorkflow(execCtx, &wf, payload, &currentStage, &leaseLost); err != nil {
			return o.handleFailure(ctx, wf, nil, currentStage, err, false, leaseLost.Load())
		}

	default:
		if HasAddonWorkflowPrefix(wf.WorkflowType) {
			if err := o.runAddonWorkflow(execCtx, &wf, &currentStage, &leaseLost); err != nil {
				return o.handleFailure(ctx, wf, nil, currentStage, err, errors.Is(err, ErrPanicRecovered), leaseLost.Load())
			}
		} else {
			return o.handleFailure(ctx, wf, nil, currentStage, fmt.Errorf("%w: unsupported workflow type %q", ErrValidation, wf.WorkflowType), false, leaseLost.Load())
		}
	}

	latest, err := o.deps.Store.GetWorkflow(execCtx, wf.ID)
	if err != nil {
		return wf, nil
	}
	return latest, nil
}

func latestCompletedOrFailedStage(steps []WorkflowStep) StageName {
	highest := StageLockValidate
	highestIdx := -1
	for _, st := range steps {
		if idx := StageIndex(st.StageName); idx > highestIdx {
			highestIdx = idx
			highest = st.StageName
		}
	}
	return highest
}

func (o *Orchestrator) acquireAppLockWithRetry(ctx context.Context, lockKey string) (LockLease, error) {
	deadline := o.clock.Now().Add(o.cfg.LockTTL + o.cfg.LeaseTTL)
	attempt := 0
	for {
		attempt++
		lease, err := o.deps.Locker.Acquire(ctx, lockKey, o.cfg.LockTTL)
		if err == nil {
			return lease, nil
		}
		if !errors.Is(err, ErrLockHeld) {
			return nil, err
		}
		if o.clock.Now().After(deadline) || ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %v", ErrWorkflowExhausted, err)
		}
		delay := o.cfg.Backoff.Delay(attempt)
		if delay > o.cfg.HeartbeatInterval && o.cfg.HeartbeatInterval > 0 {
			delay = o.cfg.HeartbeatInterval
		}
		if sleepErr := Sleep(ctx, delay); sleepErr != nil {
			return nil, sleepErr
		}
	}
}

func (o *Orchestrator) startHeartbeat(
	ctx context.Context,
	workflowID string,
	appLock LockLease,
	onLeaseLost func(),
) func() {
	hbCtx, hbCancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)

	lastRenewed := o.clock.Now()

	go func() {
		defer wg.Done()
		ticker := time.NewTicker(o.cfg.HeartbeatInterval)
		defer ticker.Stop()

		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				now := o.clock.Now()
				renewErr := o.deps.Store.RenewLease(hbCtx, workflowID, o.cfg.InstanceID, o.cfg.LeaseTTL, now)
				if errors.Is(renewErr, ErrLeaseConflict) {
					onLeaseLost()
					return
				}
				lockErr := appLock.Extend(hbCtx, o.cfg.LockTTL)
				if errors.Is(lockErr, ErrLeaseConflict) {
					onLeaseLost()
					return
				}
				if renewErr == nil && lockErr == nil {
					lastRenewed = now
					continue
				}
				// If renewals keep failing until the original LeaseTTL expires,
				// self-fence immediately so a healthy orchestrator can safely take over.
				if now.Sub(lastRenewed) >= o.cfg.LeaseTTL {
					onLeaseLost()
					return
				}
			}
		}
	}()

	var once sync.Once
	return func() {
		once.Do(func() {
			hbCancel()
			wg.Wait()
		})
	}
}

// callNodeWithRetry executes an agent RPC guarded by the per-node circuit breaker
// and retries transient failures using exponential backoff with bounded jitter.
func (o *Orchestrator) callNodeWithRetry(
	ctx context.Context,
	nodeID string,
	maxAttempts int,
	op func(ctx context.Context, client agentv1.NodeAgentServiceClient) error,
) (int, error) {
	if maxAttempts <= 0 {
		maxAttempts = o.cfg.DefaultMaxAttempts
	}

	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return attempt - 1, err
		}

		err := o.breakers.Execute(nodeID, IsNodeInfrastructureFailure, func() error {
			client, closeFn, dialErr := o.deps.Dialer.Dial(ctx, nodeID)
			if dialErr != nil {
				return dialErr
			}
			if closeFn != nil {
				defer func() { _ = closeFn() }()
			}
			return op(ctx, client)
		})
		if err == nil {
			return attempt, nil
		}
		lastErr = err

		// Never retry if caller context expired/canceled or if error is non-retryable.
		if ctx.Err() != nil || !IsRetryable(err) {
			return attempt, err
		}

		if attempt == maxAttempts {
			return attempt, fmt.Errorf("%w: %v", ErrWorkflowExhausted, lastErr)
		}

		if sleepErr := Sleep(ctx, o.cfg.Backoff.Delay(attempt)); sleepErr != nil {
			return attempt, sleepErr
		}
	}

	return maxAttempts, fmt.Errorf("%w: %v", ErrWorkflowExhausted, lastErr)
}

func (o *Orchestrator) handleFailure(
	origCtx context.Context,
	wf Workflow,
	state *deploySagaState,
	failedStage StageName,
	causeErr error,
	fromPanic bool,
	leaseLost bool,
) (Workflow, error) {
	// If we lost our lease to another healthy orchestrator, self-fence without
	// mutating workflow state or rolling back the new owner's execution.
	if leaseLost || errors.Is(causeErr, ErrLeaseConflict) {
		return wf, ErrLeaseConflict
	}

	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(origCtx), o.cfg.CleanupTimeout)
	defer cancel()

	pastStage5 := false
	var rollbackErr error
	if wf.WorkflowType == WorkflowDeployApp && state != nil {
		pastStage5 = StageIndex(failedStage) >= StageIndex(StageProvisionStage) ||
			state.SecretsWritten ||
			state.StagedUnitName != "" ||
			state.StagedNginxPath != "" ||
			state.CutoverAttempted

		// Best-effort cleanup of staged split-build blob that will not go live.
		if (!pastStage5 || failedStage == StageStageSecrets) && state.ArtifactBlobKey != "" && o.deps.Blobs != nil {
			_ = o.deps.Blobs.Delete(cleanupCtx, state.ArtifactBlobKey)
		}

		if pastStage5 {
			rollbackErr = o.rollbackDeploy(cleanupCtx, wf, state, failedStage)
			if rollbackErr == nil {
				_ = o.deps.Store.RecordStep(cleanupCtx, WorkflowStep{
					WorkflowID:   wf.ID,
					StageName:    failedStage,
					Status:       StepRolledBack,
					Attempt:      wf.Attempt,
					ErrorMessage: causeErr.Error(),
					FinishedAt:   o.clock.Now(),
				})
			}
		}
	}

	exhausted := fromPanic ||
		errors.Is(causeErr, ErrPanicRecovered) ||
		errors.Is(causeErr, ErrWorkflowExhausted) ||
		wf.Attempt > wf.MaxAttempts ||
		rollbackErr != nil

	reason := causeErr.Error()
	if rollbackErr != nil {
		reason = fmt.Sprintf("%s (rollback error: %v)", reason, rollbackErr)
	}

	if exhausted {
		dlRec := DeadLetterRecord{
			ID:             "dlq-" + wf.ID,
			WorkflowID:     wf.ID,
			WorkflowType:   wf.WorkflowType,
			AppID:          wf.AppID,
			LastStage:      failedStage,
			Attempt:        wf.Attempt,
			Reason:         reason,
			PayloadJSON:    wf.PayloadJSON,
			DeadLetteredAt: o.clock.Now(),
		}
		_ = o.deps.Store.SaveDeadLetter(cleanupCtx, dlRec)
		if o.deps.DLQ != nil {
			_ = o.deps.DLQ.PublishDeadLetter(cleanupCtx, dlRec)
		}
	}

	finalStatus := StatusFailed
	if pastStage5 && rollbackErr == nil {
		finalStatus = StatusRolledBack
	} else if exhausted {
		finalStatus = StatusDeadLettered
	}

	_ = o.deps.Store.UpdateWorkflowState(cleanupCtx, wf.ID, o.cfg.InstanceID, finalStatus, failedStage, wf.Attempt, reason, o.clock.Now())

	latest, err := o.deps.Store.GetWorkflow(cleanupCtx, wf.ID)
	if err != nil {
		wf.Status = finalStatus
		wf.CurrentStage = failedStage
		wf.LastError = reason
		return wf, causeErr
	}
	return latest, causeErr
}
