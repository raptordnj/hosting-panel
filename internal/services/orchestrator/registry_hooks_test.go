package orchestrator_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/internal/platform/coordination"
	"github.com/hosting-panel/hosting-panel/internal/platform/storage"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type extensibleTestHarness struct {
	store       *orchestrator.MemoryWorkflowStore
	locker      *orchestrator.MemoryDistributedLocker
	dialer      *orchestrator.MemoryAgentDialer
	blobs       *storage.LocalFSBlobStore
	invalidator *orchestrator.MemoryCacheInvalidator
	dlq         *orchestrator.MemoryDLQPublisher
	audit       *orchestrator.MemoryAuditSink
	logs        *syncBuffer
	orch        *orchestrator.Orchestrator
}

func newExtensibleTestHarness(
	t *testing.T,
	hooks orchestrator.HookDispatcher,
	cfgOpts ...func(*orchestrator.Config),
) *extensibleTestHarness {
	t.Helper()

	blobs, err := storage.NewLocalFSBlobStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalFSBlobStore: %v", err)
	}
	store := orchestrator.NewMemoryWorkflowStore()
	locker := orchestrator.NewMemoryDistributedLocker(nil)
	dialer := orchestrator.NewMemoryAgentDialer()
	invalidator := orchestrator.NewMemoryCacheInvalidator()
	dlq := orchestrator.NewMemoryDLQPublisher()
	audit := orchestrator.NewMemoryAuditSink()
	logBuf := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	cfg := orchestrator.Config{
		InstanceID:                  "orch-ext-1",
		LeaseTTL:                    2 * time.Second,
		LockTTL:                     2 * time.Second,
		HeartbeatInterval:           50 * time.Millisecond,
		SweepInterval:               30 * time.Millisecond,
		CleanupTimeout:              2 * time.Second,
		DefaultMaxAttempts:          3,
		DefaultRetentionCount:       5,
		DefaultAddonWorkflowTimeout: 2 * time.Second,
		MaxAddonWorkflowTimeout:     5 * time.Second,
		HookTimeout:                 2 * time.Second,
		Backoff: orchestrator.BackoffPolicy{
			InitialDelay: 5 * time.Millisecond,
			MaxDelay:     25 * time.Millisecond,
			Multiplier:   2.0,
			JitterRatio:  0.1,
		},
		CircuitBreaker: orchestrator.CircuitBreakerConfig{
			FailureThreshold: 5,
			Cooldown:         50 * time.Millisecond,
		},
		Logger: logger,
	}
	for _, fn := range cfgOpts {
		if fn != nil {
			fn(&cfg)
		}
	}

	orch, err := orchestrator.New(cfg, orchestrator.Dependencies{
		Store:       store,
		Locker:      locker,
		Dialer:      dialer,
		Blobs:       blobs,
		Invalidator: invalidator,
		DLQ:         dlq,
		AuditSink:   audit,
		Hooks:       hooks,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}

	return &extensibleTestHarness{
		store:       store,
		locker:      locker,
		dialer:      dialer,
		blobs:       blobs,
		invalidator: invalidator,
		dlq:         dlq,
		audit:       audit,
		logs:        logBuf,
		orch:        orch,
	}
}

type customTimeoutCompensatingHandler struct {
	timeout    time.Duration
	execFn     func(ctx context.Context, wf orchestrator.Workflow) (orchestrator.WorkflowHandlerResult, error)
	compFn     func(ctx context.Context, wf orchestrator.Workflow, causeErr error) error
}

func (h *customTimeoutCompensatingHandler) WorkflowTimeout() time.Duration { return h.timeout }

func (h *customTimeoutCompensatingHandler) Execute(ctx context.Context, wf orchestrator.Workflow) (orchestrator.WorkflowHandlerResult, error) {
	return h.execFn(ctx, wf)
}

func (h *customTimeoutCompensatingHandler) Compensate(ctx context.Context, wf orchestrator.Workflow, causeErr error) error {
	if h.compFn == nil {
		return nil
	}
	return h.compFn(ctx, wf, causeErr)
}

func TestWorkflowHandlerRegistryValidationAndCoreHijackRejection(t *testing.T) {
	h := newExtensibleTestHarness(t, nil)

	noop := orchestrator.WorkflowHandlerFunc(func(_ context.Context, _ orchestrator.Workflow) (orchestrator.WorkflowHandlerResult, error) {
		return orchestrator.WorkflowHandlerResult{}, nil
	})

	// Reject all built-in core workflow kinds (exact + lowercase) to prevent hijacking.
	coreKinds := []string{
		string(orchestrator.WorkflowDeployApp),
		string(orchestrator.WorkflowRollbackApp),
		string(orchestrator.WorkflowInstallRuntime),
		string(orchestrator.WorkflowUpgradeRuntime),
		string(orchestrator.WorkflowUninstallRuntime),
		string(orchestrator.WorkflowReconcileNodeDrift),
		"deploy_app",
		"rollback_app",
	}
	for _, kind := range coreKinds {
		if err := h.orch.RegisterWorkflowHandler(kind, noop); !errors.Is(err, orchestrator.ErrValidation) {
			t.Fatalf("expected ErrValidation rejecting built-in kind %q, got %v", kind, err)
		}
	}

	// Reject invalid addon workflow kind formats.
	invalidKinds := []string{
		"",
		"addon.",
		"addon.backup",
		"addon.a.sync",                     // addon-id too short (requires 2..48 chars)
		"addon.backup.a",                   // workflow name too short (requires 2..64 chars)
		"addon.Backup.sync",                // uppercase disallowed
		"addon.backup.Sync",                // uppercase disallowed
		"addon.backup_s3.sync",             // underscore in addon-id disallowed
		"addon.-backup.sync",               // leading hyphen in addon-id disallowed
		"addon.backup.-sync",               // leading hyphen in workflow name disallowed
		"addon.backup.sync..bad",           // double dot disallowed
		"addon.backup.sync bad",            // whitespace disallowed
		"addon." + strings.Repeat("a", 49) + ".sync", // addon-id > 48 chars
		"addon.backup." + strings.Repeat("x", 65),    // workflow name > 64 chars
		"custom.backup.sync",               // wrong prefix
	}
	for _, kind := range invalidKinds {
		if err := h.orch.RegisterWorkflowHandler(kind, noop); !errors.Is(err, orchestrator.ErrValidation) {
			t.Fatalf("expected ErrValidation rejecting invalid kind %q, got %v", kind, err)
		}
	}

	// Reject nil handler and typed-nil handler.
	if err := h.orch.RegisterWorkflowHandler("addon.backup-s3.snapshot", nil); !errors.Is(err, orchestrator.ErrValidation) {
		t.Fatalf("expected ErrValidation for nil handler, got %v", err)
	}
	var typedNil orchestrator.WorkflowHandlerFunc
	if err := h.orch.RegisterWorkflowHandler("addon.backup-s3.snapshot", typedNil); !errors.Is(err, orchestrator.ErrValidation) {
		t.Fatalf("expected ErrValidation for typed-nil handler, got %v", err)
	}

	// Register valid kinds and verify sorted snapshot + duplicate rejection + unregister/re-register.
	if err := h.orch.RegisterWorkflowHandler("addon.waf-pro.sync_rules.v2", noop); err != nil {
		t.Fatalf("register waf-pro failed: %v", err)
	}
	if err := h.orch.RegisterWorkflowHandler("addon.backup-s3.snapshot-full", noop); err != nil {
		t.Fatalf("register backup-s3 failed: %v", err)
	}
	if err := h.orch.RegisterWorkflowHandler("addon.backup-s3.snapshot-full", noop); !errors.Is(err, orchestrator.ErrWorkflowHandlerExists) {
		t.Fatalf("expected ErrWorkflowHandlerExists on duplicate registration, got %v", err)
	}

	got := h.orch.RegisteredWorkflowKinds()
	want := []string{"addon.backup-s3.snapshot-full", "addon.waf-pro.sync_rules.v2"}
	if !slices.Equal(got, want) {
		t.Fatalf("RegisteredWorkflowKinds() = %v, want %v", got, want)
	}

	h.orch.UnregisterWorkflowHandler("addon.backup-s3.snapshot-full")
	if kinds := h.orch.RegisteredWorkflowKinds(); !slices.Equal(kinds, []string{"addon.waf-pro.sync_rules.v2"}) {
		t.Fatalf("after Unregister, RegisteredWorkflowKinds() = %v", kinds)
	}

	// Re-registration succeeds after unregister.
	if err := h.orch.RegisterWorkflowHandler("addon.backup-s3.snapshot-full", noop); err != nil {
		t.Fatalf("re-register after Unregister failed: %v", err)
	}
}

func TestAddonWorkflowDispatchSuccessErrorPanicTimeoutUnregisteredAndRetry(t *testing.T) {
	ctx := context.Background()

	t.Run("success_with_output_metadata_and_appless_lock", func(t *testing.T) {
		h := newExtensibleTestHarness(t, nil)

		var seenPayload string
		err := h.orch.RegisterWorkflowHandler("addon.backup-s3.snapshot", orchestrator.WorkflowHandlerFunc(
			func(_ context.Context, wf orchestrator.Workflow) (orchestrator.WorkflowHandlerResult, error) {
				seenPayload = string(wf.PayloadJSON)
				return orchestrator.WorkflowHandlerResult{
					OutputJSON: json.RawMessage(`{"snapshot_id":"snap-42","bytes":1024}`),
					Metadata: map[string]any{
						"bucket": "prod-backups",
					},
				}, nil
			},
		))
		if err != nil {
			t.Fatalf("RegisterWorkflowHandler: %v", err)
		}

		wf := orchestrator.Workflow{
			ID:           "wf-addon-ok-1",
			WorkflowType: orchestrator.WorkflowType("addon.backup-s3.snapshot"),
			// Intentionally omit AppID to verify lock:workflow:<id> scoping.
			PayloadJSON: []byte(`{"target":"pg-main"}`),
			MaxAttempts: 3,
		}
		res, err := h.orch.SubmitAndRun(ctx, wf)
		if err != nil {
			t.Fatalf("SubmitAndRun failed: %v", err)
		}
		if res.Status != orchestrator.StatusSucceeded {
			t.Fatalf("status = %s, want SUCCEEDED (err=%s)", res.Status, res.LastError)
		}
		if res.CurrentStage != orchestrator.StageAddonExecute {
			t.Fatalf("stage = %s, want ADDON_EXECUTE", res.CurrentStage)
		}
		if seenPayload != `{"target":"pg-main"}` {
			t.Fatalf("unexpected payload delivered to handler: %q", seenPayload)
		}
		if h.locker.IsHeld("lock:workflow:" + wf.ID) {
			t.Fatal("workflow lock still held after completion")
		}
		if res.ResultMetadata["bucket"] != "prod-backups" {
			t.Fatalf("expected hydrated ResultMetadata[bucket]=prod-backups, got %+v", res.ResultMetadata)
		}
		steps, err := h.store.ListSteps(ctx, wf.ID)
		if err != nil || len(steps) != 1 || steps[0].Status != orchestrator.StepSucceeded {
			t.Fatalf("expected 1 SUCCEEDED step, got %+v (err=%v)", steps, err)
		}
		events := h.audit.Events()
		if len(events) != 1 || events[0].Action != "workflow.addon_succeeded" {
			t.Fatalf("expected workflow.addon_succeeded audit event, got %+v", events)
		}
	})

	t.Run("sdk_workflow_handler_adapter_and_compensation", func(t *testing.T) {
		h := newExtensibleTestHarness(t, nil)

		var compensated atomic.Bool
		sdkHandler, err := orchestrator.NewSDKWorkflowHandler(sdk.WorkflowHandlerSpec{
			Name:     "provision_cdn",
			StepType: "addon.cdn-edge.provision",
			Timeout:  500 * time.Millisecond,
			Execute: func(_ context.Context, in sdk.WorkflowStepInput) (sdk.WorkflowStepOutput, error) {
				var p map[string]any
				if err := json.Unmarshal(in.Payload, &p); err != nil {
					return sdk.WorkflowStepOutput{}, err
				}
				if p["fail"] == true {
					return sdk.WorkflowStepOutput{}, errors.New("edge API rejected zone")
				}
				return sdk.WorkflowStepOutput{Payload: json.RawMessage(`{"zone_id":"zn-99"}`)}, nil
			},
			Compensate: func(_ context.Context, _ sdk.WorkflowStepInput) (sdk.WorkflowStepOutput, error) {
				compensated.Store(true)
				return sdk.WorkflowStepOutput{}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewSDKWorkflowHandler: %v", err)
		}
		if err := h.orch.RegisterWorkflowHandler("addon.cdn-edge.provision", sdkHandler); err != nil {
			t.Fatalf("RegisterWorkflowHandler: %v", err)
		}

		// Envelope-wrapped payload should unwrap transparently for SDK handler.
		wfOK := orchestrator.Workflow{
			ID:           "wf-sdk-ok",
			WorkflowType: "addon.cdn-edge.provision",
			AppID:        "app-cdn-1",
			PayloadJSON:  []byte(`{"_v":1,"submitted_by":"usr_1","payload":{"domain":"cdn.test"}}`),
		}
		resOK, err := h.orch.SubmitAndRun(ctx, wfOK)
		if err != nil || resOK.Status != orchestrator.StatusSucceeded {
			t.Fatalf("SDK handler success case failed: status=%s err=%v", resOK.Status, err)
		}

		wfFail := orchestrator.Workflow{
			ID:           "wf-sdk-fail",
			WorkflowType: "addon.cdn-edge.provision",
			AppID:        "app-cdn-1",
			PayloadJSON:  []byte(`{"fail":true}`),
		}
		resFail, err := h.orch.SubmitAndRun(ctx, wfFail)
		if err == nil || resFail.Status != orchestrator.StatusFailed {
			t.Fatalf("expected StatusFailed for non-retryable SDK error, got status=%s err=%v", resFail.Status, err)
		}
		if !compensated.Load() {
			t.Fatal("expected SDK Compensate callback to run on handler failure")
		}
		if h.locker.IsHeld("lock:app:app-cdn-1") {
			t.Fatal("app lock leaked after addon workflow failure")
		}
	})

	t.Run("transient_retry_then_success_and_exhaustion_to_dlq", func(t *testing.T) {
		h := newExtensibleTestHarness(t, nil)

		var calls atomic.Int32
		if err := h.orch.RegisterWorkflowHandler("addon.dns-sync.apply", orchestrator.WorkflowHandlerFunc(
			func(_ context.Context, wf orchestrator.Workflow) (orchestrator.WorkflowHandlerResult, error) {
				n := calls.Add(1)
				if strings.Contains(string(wf.PayloadJSON), `"always_fail":true`) {
					return orchestrator.WorkflowHandlerResult{}, orchestrator.MarkTransient(errors.New("temporary dns 503"))
				}
				if n == 1 {
					return orchestrator.WorkflowHandlerResult{}, orchestrator.MarkTransient(errors.New("transient blip"))
				}
				return orchestrator.WorkflowHandlerResult{OutputJSON: json.RawMessage(`{"synced":true}`)}, nil
			},
		)); err != nil {
			t.Fatalf("RegisterWorkflowHandler: %v", err)
		}

		res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-retry-ok",
			WorkflowType: "addon.dns-sync.apply",
			AppID:        "app-dns-1",
			MaxAttempts:  3,
			PayloadJSON:  []byte(`{}`),
		})
		if err != nil || res.Status != orchestrator.StatusSucceeded || res.Attempt != 2 {
			t.Fatalf("expected retry success on attempt 2, got status=%s attempt=%d err=%v", res.Status, res.Attempt, err)
		}

		resDLQ, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-retry-dlq",
			WorkflowType: "addon.dns-sync.apply",
			AppID:        "app-dns-1",
			MaxAttempts:  2,
			PayloadJSON:  []byte(`{"always_fail":true}`),
		})
		if !errors.Is(err, orchestrator.ErrWorkflowExhausted) {
			t.Fatalf("expected ErrWorkflowExhausted, got %v", err)
		}
		if resDLQ.Status != orchestrator.StatusDeadLettered {
			t.Fatalf("expected DEAD_LETTERED after exhausting retries, got %s", resDLQ.Status)
		}
		if len(h.dlq.Records()) != 1 || h.dlq.Records()[0].WorkflowID != "wf-retry-dlq" {
			t.Fatalf("expected DLQ record for wf-retry-dlq, got %+v", h.dlq.Records())
		}
	})

	t.Run("panic_recovery_does_not_crash_worker_and_releases_lock", func(t *testing.T) {
		h := newExtensibleTestHarness(t, nil)

		if err := h.orch.RegisterWorkflowHandler("addon.buggy-ext.crash", orchestrator.WorkflowHandlerFunc(
			func(_ context.Context, _ orchestrator.Workflow) (orchestrator.WorkflowHandlerResult, error) {
				panic("nil pointer inside buggy addon")
			},
		)); err != nil {
			t.Fatalf("RegisterWorkflowHandler crash: %v", err)
		}
		if err := h.orch.RegisterWorkflowHandler("addon.healthy-ext.ping", orchestrator.WorkflowHandlerFunc(
			func(_ context.Context, _ orchestrator.Workflow) (orchestrator.WorkflowHandlerResult, error) {
				return orchestrator.WorkflowHandlerResult{OutputJSON: json.RawMessage(`{"pong":true}`)}, nil
			},
		)); err != nil {
			t.Fatalf("RegisterWorkflowHandler ping: %v", err)
		}

		res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-addon-panic",
			WorkflowType: "addon.buggy-ext.crash",
			AppID:        "app-shared",
			PayloadJSON:  []byte(`{}`),
		})
		if !errors.Is(err, orchestrator.ErrPanicRecovered) {
			t.Fatalf("expected ErrPanicRecovered, got %v", err)
		}
		if res.Status != orchestrator.StatusDeadLettered {
			t.Fatalf("expected StatusDeadLettered on panic, got %s", res.Status)
		}
		if !strings.Contains(res.LastError, "nil pointer inside buggy addon") {
			t.Fatalf("expected panic value in LastError, got %q", res.LastError)
		}
		if h.locker.IsHeld("lock:app:app-shared") {
			t.Fatal("distributed lock still held after addon workflow panic")
		}
		if len(h.dlq.Records()) != 1 {
			t.Fatalf("expected 1 DLQ record on panic, got %d", len(h.dlq.Records()))
		}

		// Subsequent healthy workflow on the exact same AppID must succeed cleanly.
		res2, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-addon-after-panic",
			WorkflowType: "addon.healthy-ext.ping",
			AppID:        "app-shared",
			PayloadJSON:  []byte(`{}`),
		})
		if err != nil || res2.Status != orchestrator.StatusSucceeded {
			t.Fatalf("subsequent workflow after panic failed: status=%s err=%v", res2.Status, err)
		}
	})

	t.Run("bounded_timeout_enforced_and_capped_by_max_timeout", func(t *testing.T) {
		h := newExtensibleTestHarness(t, nil, func(cfg *orchestrator.Config) {
			cfg.DefaultAddonWorkflowTimeout = 80 * time.Millisecond
			cfg.MaxAddonWorkflowTimeout = 100 * time.Millisecond
		})

		unblock := make(chan struct{})
		defer close(unblock)
		var compensated atomic.Bool

		// Handler requests an excessive 10s timeout; orchestrator MUST cap it to MaxAddonWorkflowTimeout (100ms).
		slowHandler := &customTimeoutCompensatingHandler{
			timeout: 10 * time.Second,
			execFn: func(_ context.Context, _ orchestrator.Workflow) (orchestrator.WorkflowHandlerResult, error) {
				<-unblock // non-cooperative blocking handler
				return orchestrator.WorkflowHandlerResult{}, nil
			},
			compFn: func(_ context.Context, _ orchestrator.Workflow, _ error) error {
				compensated.Store(true)
				return nil
			},
		}
		if err := h.orch.RegisterWorkflowHandler("addon.slow-ext.hang", slowHandler); err != nil {
			t.Fatalf("RegisterWorkflowHandler: %v", err)
		}

		start := time.Now()
		res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-addon-timeout",
			WorkflowType: "addon.slow-ext.hang",
			AppID:        "app-timeout",
			PayloadJSON:  []byte(`{}`),
		})
		elapsed := time.Since(start)

		if !errors.Is(err, orchestrator.ErrWorkflowTimeout) {
			t.Fatalf("expected ErrWorkflowTimeout, got %v", err)
		}
		if elapsed > 600*time.Millisecond {
			t.Fatalf("timeout was not bounded by MaxAddonWorkflowTimeout (100ms): elapsed=%s", elapsed)
		}
		if res.Status != orchestrator.StatusFailed {
			t.Fatalf("expected StatusFailed on timeout, got %s", res.Status)
		}
		if !compensated.Load() {
			t.Fatal("expected Compensate to run after addon workflow timeout")
		}
		if h.locker.IsHeld("lock:app:app-timeout") {
			t.Fatal("lock still held after addon workflow timeout")
		}
	})

	t.Run("unregistered_or_disabled_addon_kind_fails_cleanly_without_wedging", func(t *testing.T) {
		h := newExtensibleTestHarness(t, nil)

		res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-unreg-1",
			WorkflowType: "addon.disabled-addon.sync",
			AppID:        "app-unreg",
			PayloadJSON:  []byte(`{}`),
		})
		if !errors.Is(err, orchestrator.ErrWorkflowHandlerNotFound) {
			t.Fatalf("expected ErrWorkflowHandlerNotFound, got %v", err)
		}
		if res.Status != orchestrator.StatusFailed || !res.Status.IsTerminal() {
			t.Fatalf("expected terminal StatusFailed for unregistered kind, got %s", res.Status)
		}
		if h.locker.IsHeld("lock:app:app-unreg") {
			t.Fatal("lock still held after unregistered workflow kind failure")
		}
		steps, err := h.store.ListSteps(ctx, "wf-unreg-1")
		if err != nil || len(steps) != 1 || steps[0].Status != orchestrator.StepFailed {
			t.Fatalf("expected 1 FAILED step for unregistered kind, got %+v (err=%v)", steps, err)
		}

		// Register a healthy addon workflow and confirm worker loop proceeds cleanly.
		if err := h.orch.RegisterWorkflowHandler("addon.active-addon.ok", orchestrator.WorkflowHandlerFunc(
			func(_ context.Context, _ orchestrator.Workflow) (orchestrator.WorkflowHandlerResult, error) {
				return orchestrator.WorkflowHandlerResult{OutputJSON: json.RawMessage(`{"ok":true}`)}, nil
			},
		)); err != nil {
			t.Fatalf("RegisterWorkflowHandler: %v", err)
		}
		res2, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-after-unreg",
			WorkflowType: "addon.active-addon.ok",
			AppID:        "app-unreg",
			PayloadJSON:  []byte(`{}`),
		})
		if err != nil || res2.Status != orchestrator.StatusSucceeded {
			t.Fatalf("worker wedged after unregistered kind: status=%s err=%v", res2.Status, err)
		}
	})

	t.Run("crash_recovery_idempotency_skips_reexecution_when_step_already_succeeded", func(t *testing.T) {
		h := newExtensibleTestHarness(t, nil)

		var calls atomic.Int32
		if err := h.orch.RegisterWorkflowHandler("addon.idemp-ext.sync", orchestrator.WorkflowHandlerFunc(
			func(_ context.Context, _ orchestrator.Workflow) (orchestrator.WorkflowHandlerResult, error) {
				calls.Add(1)
				return orchestrator.WorkflowHandlerResult{OutputJSON: json.RawMessage(`{"ran":true}`)}, nil
			},
		)); err != nil {
			t.Fatalf("RegisterWorkflowHandler: %v", err)
		}

		// Seed an orphaned RUNNING workflow whose ADDON_EXECUTE step already succeeded prior to crash.
		wf := orchestrator.Workflow{
			ID:             "wf-addon-idemp-1",
			WorkflowType:   "addon.idemp-ext.sync",
			AppID:          "app-idemp",
			Status:         orchestrator.StatusRunning,
			CurrentStage:   orchestrator.StageAddonExecute,
			Attempt:        1,
			MaxAttempts:    3,
			LeaseOwner:     "dead-orch",
			LeaseExpiresAt: time.Now().UTC().Add(-5 * time.Second),
			PayloadJSON:    []byte(`{}`),
		}
		if err := h.store.CreateWorkflow(ctx, wf); err != nil {
			t.Fatalf("CreateWorkflow: %v", err)
		}
		if err := h.store.RecordStep(ctx, orchestrator.WorkflowStep{
			WorkflowID: wf.ID,
			StageName:  orchestrator.StageAddonExecute,
			Status:     orchestrator.StepSucceeded,
			Attempt:    1,
			OutputJSON: []byte(`{"metadata":{"recovered":true}}`),
		}); err != nil {
			t.Fatalf("RecordStep: %v", err)
		}

		res, err := h.orch.ProcessWorkflow(ctx, wf.ID)
		if err != nil || res.Status != orchestrator.StatusSucceeded {
			t.Fatalf("crash recovery failed: status=%s err=%v", res.Status, err)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected handler NOT to re-execute when ADDON_EXECUTE already succeeded; got %d calls", calls.Load())
		}
	})
}

func TestAddonWorkflowConcurrentRegistrationAndDispatchRace(t *testing.T) {
	h := newExtensibleTestHarness(t, nil)
	h.dialer.RegisterNode("node-1")

	ctx := context.Background()
	var executed atomic.Int64

	// Pre-register a stable handler that runs throughout concurrent churn.
	if err := h.orch.RegisterWorkflowHandler("addon.stable-ext.work", orchestrator.WorkflowHandlerFunc(
		func(_ context.Context, wf orchestrator.Workflow) (orchestrator.WorkflowHandlerResult, error) {
			executed.Add(1)
			return orchestrator.WorkflowHandlerResult{OutputJSON: json.RawMessage(`{"done":true}`)}, nil
		},
	)); err != nil {
		t.Fatalf("RegisterWorkflowHandler stable: %v", err)
	}

	var wg sync.WaitGroup

	// Concurrent churn of registration / unregistration / listing.
	for i := 0; i < 6; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			kind := fmt.Sprintf("addon.churn-%d.task", idx)
			for j := 0; j < 20; j++ {
				_ = h.orch.RegisterWorkflowHandler(kind, orchestrator.WorkflowHandlerFunc(
					func(_ context.Context, _ orchestrator.Workflow) (orchestrator.WorkflowHandlerResult, error) {
						return orchestrator.WorkflowHandlerResult{OutputJSON: json.RawMessage(`{"ok":true}`)}, nil
					},
				))
				_ = h.orch.RegisteredWorkflowKinds()
				h.orch.UnregisterWorkflowHandler(kind)
			}
		}()
	}

	// Concurrent workflow execution across distinct apps + unregistered + core DEPLOY_APP.
	for i := 0; i < 12; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
				ID:           fmt.Sprintf("wf-conc-stable-%d", idx),
				WorkflowType: "addon.stable-ext.work",
				AppID:        fmt.Sprintf("app-conc-%d", idx),
				PayloadJSON:  []byte(`{}`),
			})
			if err != nil || res.Status != orchestrator.StatusSucceeded {
				t.Errorf("concurrent stable workflow %d failed: status=%s err=%v", idx, res.Status, err)
			}
		}()
	}

	// Concurrent core DEPLOY_APP runs cleanly alongside addon workflow registry churn.
	wg.Add(1)
	go func() {
		defer wg.Done()
		appID := "app-core-conc"
		res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-core-conc-1",
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        appID,
			NodeID:       "node-1",
			BuildNodeID:  "node-1",
			PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload(appID, "rel-1", "node-1")),
		})
		if err != nil || res.Status != orchestrator.StatusSucceeded {
			t.Errorf("concurrent core deploy failed: status=%s err=%v", res.Status, err)
		}
	}()

	wg.Wait()

	if executed.Load() != 12 {
		t.Fatalf("expected 12 stable addon executions, got %d", executed.Load())
	}
}

func TestDeploymentLifecycleHooksExactStageOrderAndAnnotations(t *testing.T) {
	var mu sync.Mutex
	var events []string
	var payloads []orchestrator.HookPayload

	record := func(ev string) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}

	dispatcher := orchestrator.HookDispatcherFunc(func(_ context.Context, p orchestrator.HookPayload) (orchestrator.HookOutcome, error) {
		mu.Lock()
		events = append(events, "hook:"+p.HookName)
		payloads = append(payloads, p.Clone())
		mu.Unlock()

		// Verify plaintext secret values are NEVER leaked into any HookPayload!
		rawMapJSON, _ := json.Marshal(p.ToMap())
		if strings.Contains(string(rawMapJSON), "TOP_SECRET_TOKEN_XYZ") {
			t.Errorf("hook %q received plaintext secret value in payload!", p.HookName)
		}

		if p.HookName == orchestrator.HookNginxBeforeRender {
			return orchestrator.HookOutcome{
				HookName: p.HookName,
				Annotations: map[string]string{
					"waf.mode":     "blocking",
					"cache.tier":   "edge",
					"bad\ninjected": "should-be-dropped",
				},
			}, nil
		}
		return orchestrator.HookOutcome{HookName: p.HookName}, nil
	})

	h := newExtensibleTestHarness(t, dispatcher)
	agent := h.dialer.RegisterNode("node-1")

	agent.OnRunBuild = func(_ context.Context, _ *agentv1.RunBuildRequest) ([]*agentv1.BuildLogChunk, error) {
		record("rpc:RunBuild")
		return []*agentv1.BuildLogChunk{{Done: true, ExitCode: 0}}, nil
	}
	agent.OnWriteSecretsFile = func(_ context.Context, in *agentv1.WriteSecretsFileRequest) (*agentv1.WriteSecretsFileResponse, error) {
		record("rpc:WriteSecretsFile")
		return &agentv1.WriteSecretsFileResponse{
			Path:     "/etc/platform/secrets/" + in.GetAppId() + ".env",
			Sha256:   "sec-sha-1",
			KeyCount: int32(len(in.GetEnv())),
		}, nil
	}
	agent.OnApplyServiceUnit = func(_ context.Context, in *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error) {
		record("rpc:ApplyServiceUnit")
		return &agentv1.ApplyServiceUnitResponse{UnitName: in.GetUnitName(), UnitPath: "/etc/systemd/system/" + in.GetUnitName()}, nil
	}
	agent.OnStageAndValidateNginx = func(_ context.Context, in *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error) {
		record("rpc:StageAndValidateNginx")
		return &agentv1.StageAndValidateNginxResponse{
			StagedPath:   "/etc/nginx/conf.d/platform-managed/.staged-" + in.GetAppId() + ".conf",
			ConfigSha256: "nginx-sha-1",
			Valid:        true,
		}, nil
	}
	agent.OnRunHealthProbe = func(_ context.Context, _ *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error) {
		record("rpc:RunHealthProbe")
		return &agentv1.RunHealthProbeResponse{Healthy: true, StatusCode: 200, LatencyMs: 2}, nil
	}
	agent.OnAtomicCutover = func(_ context.Context, in *agentv1.AtomicCutoverRequest) (*agentv1.AtomicCutoverResponse, error) {
		record("rpc:AtomicCutover")
		return &agentv1.AtomicCutoverResponse{
			ActiveReleaseDir: in.GetTargetReleaseDir(),
			NginxConfigPath:  "/etc/nginx/conf.d/platform-managed/" + in.GetAppId() + ".conf",
		}, nil
	}

	appID := "app-hooks-order"
	deployPayload := baseDeployPayload(appID, "rel-1", "node-1")
	deployPayload.Env["API_SECRET"] = "TOP_SECRET_TOKEN_XYZ"

	res, err := h.orch.SubmitAndRun(context.Background(), orchestrator.Workflow{
		ID:           "wf-hooks-order-1",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        appID,
		NodeID:       "node-1",
		BuildNodeID:  "node-1",
		PayloadJSON:  mustDeployPayloadJSON(t, deployPayload),
	})
	if err != nil {
		t.Fatalf("SubmitAndRun failed: %v", err)
	}
	if res.Status != orchestrator.StatusSucceeded {
		t.Fatalf("status = %s, want SUCCEEDED (err=%s)", res.Status, res.LastError)
	}

	wantOrder := []string{
		"hook:" + orchestrator.HookDeployBeforeBuild,
		"rpc:RunBuild",
		"rpc:WriteSecretsFile",
		"hook:" + orchestrator.HookDeployAfterStageSecrets,
		"rpc:ApplyServiceUnit",
		"hook:" + orchestrator.HookNginxBeforeRender,
		"rpc:StageAndValidateNginx",
		"rpc:RunHealthProbe",
		"hook:" + orchestrator.HookDeployBeforeCutover,
		"rpc:AtomicCutover",
	}
	if !slices.Equal(events, wantOrder) {
		t.Fatalf("hook & RPC execution order mismatch:\ngot:  %v\nwant: %v", events, wantOrder)
	}

	// Verify stage payloads and forwarded sanitized nginx annotations.
	if len(payloads) != 4 {
		t.Fatalf("expected 4 hook payloads, got %d", len(payloads))
	}
	if payloads[1].SecretsPath != "/etc/platform/secrets/app-hooks-order.env" {
		t.Fatalf("deploy.after_stage_secrets missing SecretsPath: %+v", payloads[1])
	}
	if payloads[3].Annotations["waf.mode"] != "blocking" || payloads[3].Annotations["cache.tier"] != "edge" {
		t.Fatalf("deploy.before_cutover missing nginx annotations: %+v", payloads[3].Annotations)
	}
	if _, leaked := payloads[3].Annotations["bad\ninjected"]; leaked {
		t.Fatal("unsafe control-char annotation should have been dropped")
	}

	// Verify annotations persisted in Stage 6 output and hydrated onto Workflow.ResultMetadata.
	anns, ok := res.ResultMetadata["nginx_hook_annotations"].(map[string]any)
	if !ok || anns["waf.mode"] != "blocking" {
		t.Fatalf("expected hydrated nginx_hook_annotations on workflow, got %+v", res.ResultMetadata)
	}
}

func TestDeploymentLifecycleHooksFailClosedErrorAndTimeoutRollback(t *testing.T) {
	ctx := context.Background()

	seedLiveRel1 := func(t *testing.T, h *extensibleTestHarness, appID string) {
		t.Helper()
		p1 := baseDeployPayload(appID, "rel-1", "node-1")
		p1.Env = map[string]string{"LIVE_SECRET": "v1-pinned-secret"}
		res1, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-seed-" + appID,
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        appID,
			NodeID:       "node-1",
			BuildNodeID:  "node-1",
			PayloadJSON:  mustDeployPayloadJSON(t, p1),
		})
		if err != nil || res1.Status != orchestrator.StatusSucceeded {
			t.Fatalf("seed rel-1 failed: status=%s err=%v", res1.Status, err)
		}
	}

	cases := []struct {
		name                   string
		failHook               string
		failMode               string // "error", "timeout", "abort"
		wantStatus             orchestrator.WorkflowStatus
		wantRunBuildDelta      int
		wantNginxDelta         int
		wantCutoverDelta       int
		wantStopStagedUnit     bool
		wantRestoredV1Secrets  bool
	}{
		{
			name:              "before_build_error_aborts_before_build",
			failHook:          orchestrator.HookDeployBeforeBuild,
			failMode:          "error",
			wantStatus:        orchestrator.StatusFailed,
			wantRunBuildDelta: 0,
			wantNginxDelta:    0,
			wantCutoverDelta:  0,
		},
		{
			name:                  "after_stage_secrets_error_restores_v1_secrets",
			failHook:              orchestrator.HookDeployAfterStageSecrets,
			failMode:              "error",
			wantStatus:            orchestrator.StatusRolledBack,
			wantRunBuildDelta:     1,
			wantNginxDelta:        0,
			wantCutoverDelta:      0,
			wantStopStagedUnit:    false,
			wantRestoredV1Secrets: true,
		},
		{
			name:                  "nginx_before_render_explicit_abort_rolls_back_staged_unit",
			failHook:              orchestrator.HookNginxBeforeRender,
			failMode:              "abort",
			wantStatus:            orchestrator.StatusRolledBack,
			wantRunBuildDelta:     1,
			wantNginxDelta:        0,
			wantCutoverDelta:      0,
			wantStopStagedUnit:    true,
			wantRestoredV1Secrets: true,
		},
		{
			name:                  "before_cutover_error_rolls_back_without_touching_live_traffic",
			failHook:              orchestrator.HookDeployBeforeCutover,
			failMode:              "error",
			wantStatus:            orchestrator.StatusRolledBack,
			wantRunBuildDelta:     1,
			wantNginxDelta:        1,
			wantCutoverDelta:      0,
			wantStopStagedUnit:    true,
			wantRestoredV1Secrets: true,
		},
		{
			name:                  "before_cutover_timeout_rolls_back_without_touching_live_traffic",
			failHook:              orchestrator.HookDeployBeforeCutover,
			failMode:              "timeout",
			wantStatus:            orchestrator.StatusRolledBack,
			wantRunBuildDelta:     1,
			wantNginxDelta:        1,
			wantCutoverDelta:      0,
			wantStopStagedUnit:    true,
			wantRestoredV1Secrets: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			unblock := make(chan struct{})
			defer close(unblock)

			var failActive atomic.Bool
			dispatcher := orchestrator.HookDispatcherFunc(func(_ context.Context, p orchestrator.HookPayload) (orchestrator.HookOutcome, error) {
				if !failActive.Load() || p.HookName != tc.failHook {
					return orchestrator.HookOutcome{HookName: p.HookName}, nil
				}
				switch tc.failMode {
				case "error":
					return orchestrator.HookOutcome{HookName: p.HookName}, errors.New("policy check rejected release")
				case "timeout":
					<-unblock // non-cooperative hang past HookTimeout
					return orchestrator.HookOutcome{HookName: p.HookName}, nil
				case "abort":
					return orchestrator.HookOutcome{
						HookName:    p.HookName,
						Aborted:     true,
						AbortReason: "waf policy vetoed nginx template",
					}, nil
				default:
					return orchestrator.HookOutcome{HookName: p.HookName}, nil
				}
			})

			h := newExtensibleTestHarness(t, dispatcher, func(cfg *orchestrator.Config) {
				cfg.HookTimeout = 60 * time.Millisecond
				cfg.DefaultHookPolicy = orchestrator.HookFailClosed
			})
			agent := h.dialer.RegisterNode("node-1")

			appID := "app-fc-" + strings.ReplaceAll(tc.failHook, ".", "-") + "-" + tc.failMode
			seedLiveRel1(t, h, appID)

			// Track post-seed RPC calls and final secrets written.
			var lastSecretsMu sync.Mutex
			var lastSecrets map[string]string
			var stoppedUnits []string
			agent.OnWriteSecretsFile = func(_ context.Context, in *agentv1.WriteSecretsFileRequest) (*agentv1.WriteSecretsFileResponse, error) {
				lastSecretsMu.Lock()
				lastSecrets = make(map[string]string, len(in.GetEnv()))
				for k, v := range in.GetEnv() {
					lastSecrets[k] = v
				}
				lastSecretsMu.Unlock()
				return &agentv1.WriteSecretsFileResponse{Path: "/etc/platform/secrets/" + in.GetAppId() + ".env"}, nil
			}
			agent.OnManageProcess = func(_ context.Context, in *agentv1.ManageProcessRequest) (*agentv1.ManageProcessResponse, error) {
				if in.GetAction() == agentv1.ProcessAction_PROCESS_ACTION_STOP {
					lastSecretsMu.Lock()
					stoppedUnits = append(stoppedUnits, in.GetUnitName())
					lastSecretsMu.Unlock()
				}
				return &agentv1.ManageProcessResponse{UnitName: in.GetUnitName()}, nil
			}

			buildsBefore := agent.CountCalls("RunBuild")
			nginxBefore := agent.CountCalls("StageAndValidateNginx")
			cutoverBefore := agent.CountCalls("AtomicCutover")

			failActive.Store(true)
			p2 := baseDeployPayload(appID, "rel-2", "node-1")
			p2.Env = map[string]string{"LIVE_SECRET": "v2-unverified-secret"}

			start := time.Now()
			res2, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
				ID:           "wf-rel2-" + tc.name,
				WorkflowType: orchestrator.WorkflowDeployApp,
				AppID:        appID,
				NodeID:       "node-1",
				BuildNodeID:  "node-1",
				PayloadJSON:  mustDeployPayloadJSON(t, p2),
			})
			elapsed := time.Since(start)

			if !errors.Is(err, orchestrator.ErrHookAborted) {
				t.Fatalf("expected ErrHookAborted, got %v", err)
			}
			if tc.failMode == "timeout" {
				if !errors.Is(err, orchestrator.ErrHookTimeout) {
					t.Fatalf("expected wrapped ErrHookTimeout, got %v", err)
				}
				if elapsed > 600*time.Millisecond {
					t.Fatalf("fail-closed timeout was not bounded (60ms): elapsed=%s", elapsed)
				}
			}
			if res2.Status != tc.wantStatus {
				t.Fatalf("status = %s, want %s (err=%s)", res2.Status, tc.wantStatus, res2.LastError)
			}
			if got := agent.CountCalls("RunBuild") - buildsBefore; got != tc.wantRunBuildDelta {
				t.Fatalf("RunBuild delta = %d, want %d", got, tc.wantRunBuildDelta)
			}
			if got := agent.CountCalls("StageAndValidateNginx") - nginxBefore; got != tc.wantNginxDelta {
				t.Fatalf("StageAndValidateNginx delta = %d, want %d", got, tc.wantNginxDelta)
			}
			if got := agent.CountCalls("AtomicCutover") - cutoverBefore; got != tc.wantCutoverDelta {
				t.Fatalf("AtomicCutover delta = %d, want %d (live traffic must remain untouched!)", got, tc.wantCutoverDelta)
			}
			if tc.wantStopStagedUnit {
				wantUnit := fmt.Sprintf("app-%s-rel-2.service", appID)
				if !slices.Contains(stoppedUnits, wantUnit) {
					t.Fatalf("expected rollback to stop staged unit %q, stopped=%v", wantUnit, stoppedUnits)
				}
			}
			if tc.wantRestoredV1Secrets {
				lastSecretsMu.Lock()
				gotSecret := lastSecrets["LIVE_SECRET"]
				lastSecretsMu.Unlock()
				if gotSecret != "v1-pinned-secret" {
					t.Fatalf("expected rollback to restore v1 secrets, got %q", gotSecret)
				}
			}

			// Active release in store MUST still be rel-1 and lock must be released.
			active, ok, err := h.store.GetActiveRelease(ctx, appID)
			if err != nil || !ok || active.ReleaseID != "rel-1" {
				t.Fatalf("expected active release rel-1 untouched, got ok=%v rel=%+v err=%v", ok, active, err)
			}
			if h.locker.IsHeld("lock:app:" + appID) {
				t.Fatal("distributed app lock still held after fail-closed hook rollback")
			}
		})
	}
}

func TestDeploymentLifecycleHooksFailOpenErrorAndTimeoutProceed(t *testing.T) {
	ctx := context.Background()

	t.Run("fail_open_errors_log_warning_and_complete_deploy", func(t *testing.T) {
		var fired []string
		dispatcher := orchestrator.HookDispatcherFunc(func(_ context.Context, p orchestrator.HookPayload) (orchestrator.HookOutcome, error) {
			fired = append(fired, p.HookName)
			return orchestrator.HookOutcome{HookName: p.HookName}, fmt.Errorf("advisory addon error on %s", p.HookName)
		})

		h := newExtensibleTestHarness(t, dispatcher, func(cfg *orchestrator.Config) {
			cfg.DefaultHookPolicy = orchestrator.HookFailOpen
		})
		h.dialer.RegisterNode("node-1")

		appID := "app-failopen-err"
		res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-failopen-err-1",
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        appID,
			NodeID:       "node-1",
			BuildNodeID:  "node-1",
			PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload(appID, "rel-1", "node-1")),
		})
		if err != nil {
			t.Fatalf("fail-open deploy failed unexpectedly: %v", err)
		}
		if res.Status != orchestrator.StatusSucceeded {
			t.Fatalf("status = %s, want SUCCEEDED", res.Status)
		}
		wantFired := []string{
			orchestrator.HookDeployBeforeBuild,
			orchestrator.HookDeployAfterStageSecrets,
			orchestrator.HookNginxBeforeRender,
			orchestrator.HookDeployBeforeCutover,
		}
		if !slices.Equal(fired, wantFired) {
			t.Fatalf("fired hooks = %v, want %v", fired, wantFired)
		}

		logOutput := h.logs.String()
		for _, hk := range wantFired {
			if !strings.Contains(logOutput, hk) || !strings.Contains(logOutput, `"level":"WARN"`) {
				t.Fatalf("expected WARN log mentioning fail-open hook %q; logs=%s", hk, logOutput)
			}
		}
	})

	t.Run("fail_open_timeout_logs_warning_and_completes_deploy", func(t *testing.T) {
		unblock := make(chan struct{})
		defer close(unblock)

		dispatcher := orchestrator.HookDispatcherFunc(func(_ context.Context, p orchestrator.HookPayload) (orchestrator.HookOutcome, error) {
			if p.HookName == orchestrator.HookDeployBeforeBuild || p.HookName == orchestrator.HookDeployBeforeCutover {
				<-unblock
			}
			return orchestrator.HookOutcome{HookName: p.HookName}, nil
		})

		h := newExtensibleTestHarness(t, dispatcher, func(cfg *orchestrator.Config) {
			cfg.HookTimeout = 45 * time.Millisecond
			cfg.HookPolicies = map[string]orchestrator.HookFailurePolicy{
				orchestrator.HookDeployBeforeBuild:   orchestrator.HookFailOpen,
				orchestrator.HookDeployBeforeCutover: orchestrator.HookFailOpen,
			}
		})
		h.dialer.RegisterNode("node-1")

		appID := "app-failopen-to"
		start := time.Now()
		res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-failopen-to-1",
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        appID,
			NodeID:       "node-1",
			BuildNodeID:  "node-1",
			PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload(appID, "rel-1", "node-1")),
		})
		elapsed := time.Since(start)

		if err != nil || res.Status != orchestrator.StatusSucceeded {
			t.Fatalf("fail-open timeout deploy failed: status=%s err=%v", res.Status, err)
		}
		if elapsed > 800*time.Millisecond {
			t.Fatalf("fail-open hook timeouts were not bounded: elapsed=%s", elapsed)
		}
		if !strings.Contains(h.logs.String(), `"timed_out":true`) {
			t.Fatalf("expected timed_out=true WARN log; got logs=%s", h.logs.String())
		}
	})
}

func TestAddonsHookBusAdapterEndToEndTimeoutAndCircuitBreakerIsolation(t *testing.T) {
	ctx := context.Background()
	clk := coordination.NewFakeClock(time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC))

	bus := addons.NewHookBus(addons.HookBusConfig{
		DefaultTimeout:       45 * time.Millisecond,
		MaxTimeout:           60 * time.Millisecond,
		DefaultFailurePolicy: sdk.HookFailOpen,
		Clock:                clk,
	})

	// Real AddonBreaker for a flaky fail-open pre-build scanner addon: trips to ISOLATED after 2 timeouts.
	slowBreaker := addons.NewAddonBreaker("slow-scanner", addons.BreakerConfig{
		DegradedThreshold: 1,
		FailureThreshold:  2,
		Cooldown:          30 * time.Second,
		MaxConcurrent:     4,
		Clock:             clk,
	})
	var slowInvocations atomic.Int32
	if err := bus.Register("slow-scanner", sdk.SyncHookSpec{
		Name:          orchestrator.HookDeployBeforeBuild,
		Priority:      10,
		Timeout:       10 * time.Second, // intentionally exceeds HookBus MaxTimeout (60ms)
		FailurePolicy: sdk.HookFailOpen,
		Handler: func(hookCtx context.Context, _ sdk.HookEvent) (sdk.HookResult, error) {
			slowInvocations.Add(1)
			<-hookCtx.Done()
			return sdk.HookResult{}, nil
		},
	}, slowBreaker); err != nil {
		t.Fatalf("bus.Register slow-scanner: %v", err)
	}

	// Healthy nginx annotation addon on nginx.before_render.
	if err := bus.Register("edge-headers", sdk.SyncHookSpec{
		Name:          orchestrator.HookNginxBeforeRender,
		Priority:      5,
		FailurePolicy: sdk.HookFailOpen,
		Handler: func(_ context.Context, evt sdk.HookEvent) (sdk.HookResult, error) {
			return sdk.HookResult{
				Metadata: map[string]string{
					"edge.addon":   "edge-headers",
					"edge.release": fmt.Sprint(evt.Payload["release_id"]),
				},
			}, nil
		},
	}, nil); err != nil {
		t.Fatalf("bus.Register edge-headers: %v", err)
	}

	// Fail-closed cutover compliance gate controlled by atomic toggle.
	var failCutoverGate atomic.Bool
	cutoverBreaker := addons.NewAddonBreaker("compliance-gate", addons.BreakerConfig{
		FailureThreshold: 3,
		Cooldown:         30 * time.Second,
		Clock:            clk,
	})
	bus.SetHookPointPolicy(orchestrator.HookDeployBeforeCutover, sdk.HookFailClosed)
	if err := bus.Register("compliance-gate", sdk.SyncHookSpec{
		Name:          orchestrator.HookDeployBeforeCutover,
		Priority:      1,
		Timeout:       45 * time.Millisecond,
		FailurePolicy: sdk.HookFailOpen, // host fail_closed point policy MUST override this!
		Handler: func(hookCtx context.Context, _ sdk.HookEvent) (sdk.HookResult, error) {
			if failCutoverGate.Load() {
				<-hookCtx.Done()
				return sdk.HookResult{}, hookCtx.Err()
			}
			return sdk.HookResult{}, nil
		},
	}, cutoverBreaker); err != nil {
		t.Fatalf("bus.Register compliance-gate: %v", err)
	}

	adapter := orchestrator.NewAddonsHookBusAdapter(bus)
	h := newExtensibleTestHarness(t, adapter, func(cfg *orchestrator.Config) {
		cfg.HookTimeout = 2 * time.Second
	})
	agent := h.dialer.RegisterNode("node-1")
	appID := "app-hookbus-e2e"

	runDeploy := func(relID string) (orchestrator.Workflow, error) {
		return h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-" + relID,
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        appID,
			NodeID:       "node-1",
			BuildNodeID:  "node-1",
			PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload(appID, relID, "node-1")),
		})
	}

	// Deploy 1: slow-scanner times out at ~60ms (bounded!), breaker -> DEGRADED, deploy SUCCEEDS.
	res1, err := runDeploy("rel-1")
	if err != nil || res1.Status != orchestrator.StatusSucceeded {
		t.Fatalf("deploy 1 failed: status=%s err=%v", res1.Status, err)
	}
	if slowBreaker.State() != addons.BreakerDegraded {
		t.Fatalf("after 1st timeout slowBreaker = %s, want DEGRADED", slowBreaker.State())
	}
	if anns, _ := res1.ResultMetadata["nginx_hook_annotations"].(map[string]any); anns["edge.addon"] != "edge-headers" {
		t.Fatalf("expected edge-headers annotation on rel-1, got %+v", res1.ResultMetadata)
	}

	// Deploy 2: slow-scanner times out 2nd time -> breaker trips to ISOLATED, deploy STILL SUCCEEDS!
	res2, err := runDeploy("rel-2")
	if err != nil || res2.Status != orchestrator.StatusSucceeded {
		t.Fatalf("deploy 2 failed: status=%s err=%v", res2.Status, err)
	}
	if slowBreaker.State() != addons.BreakerIsolated {
		t.Fatalf("after 2nd timeout slowBreaker = %s, want ISOLATED", slowBreaker.State())
	}
	if slowInvocations.Load() != 2 {
		t.Fatalf("expected 2 slow-scanner invocations before isolation, got %d", slowInvocations.Load())
	}

	// Deploy 3: slow-scanner is ISOLATED -> HookBus fast-fails/skips WITHOUT invoking handler at all!
	start3 := time.Now()
	res3, err := runDeploy("rel-3")
	elapsed3 := time.Since(start3)
	if err != nil || res3.Status != orchestrator.StatusSucceeded {
		t.Fatalf("deploy 3 failed: status=%s err=%v", res3.Status, err)
	}
	if slowInvocations.Load() != 2 {
		t.Fatalf("isolated slow-scanner handler must NOT be invoked on deploy 3; got %d invocations", slowInvocations.Load())
	}
	if elapsed3 > 500*time.Millisecond {
		t.Fatalf("deploy 3 should have fast-failed isolated hook without waiting for timeout; elapsed=%s", elapsed3)
	}
	if !strings.Contains(h.logs.String(), "skipped (isolated/saturated)") {
		t.Fatalf("expected fail-open warning log for isolated hook skip; logs=%s", h.logs.String())
	}

	// Deploy 4: toggle fail-closed compliance-gate timeout on deploy.before_cutover ->
	// MUST abort, roll back staged unit/secrets, NOT call AtomicCutover, and keep rel-3 live!
	cutoversBefore := agent.CountCalls("AtomicCutover")
	failCutoverGate.Store(true)

	res4, err := runDeploy("rel-4")
	if !errors.Is(err, orchestrator.ErrHookAborted) || !errors.Is(err, orchestrator.ErrHookFailClosed) || !errors.Is(err, addons.ErrHookTimeout) {
		t.Fatalf("expected ErrHookAborted + ErrHookFailClosed + addons.ErrHookTimeout, got %v", err)
	}
	if res4.Status != orchestrator.StatusRolledBack {
		t.Fatalf("expected StatusRolledBack on fail-closed HookBus timeout, got %s", res4.Status)
	}
	if agent.CountCalls("AtomicCutover") != cutoversBefore {
		t.Fatalf("AtomicCutover must NOT be called when deploy.before_cutover fails closed! before=%d after=%d", cutoversBefore, agent.CountCalls("AtomicCutover"))
	}
	active, ok, err := h.store.GetActiveRelease(ctx, appID)
	if err != nil || !ok || active.ReleaseID != "rel-3" {
		t.Fatalf("expected live release rel-3 untouched after deploy 4 rollback, got ok=%v rel=%+v err=%v", ok, active, err)
	}
}
