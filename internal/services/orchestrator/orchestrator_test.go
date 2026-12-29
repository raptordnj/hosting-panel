package orchestrator_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/platform/storage"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func mustDeployPayloadJSON(t *testing.T, p orchestrator.DeployPayload) []byte {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal deploy payload: %v", err)
	}
	return b
}

func mustRollbackPayloadJSON(t *testing.T, p orchestrator.RollbackPayload) []byte {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal rollback payload: %v", err)
	}
	return b
}

func baseDeployPayload(appID, releaseID, targetNodeID string) orchestrator.DeployPayload {
	return orchestrator.DeployPayload{
		AppID:          appID,
		ShortID:        "a1b2c3",
		ReleaseID:      releaseID,
		TargetNodeID:   targetNodeID,
		BuildNodeID:    targetNodeID,
		ProviderID:     "nodejs",
		RuntimeVersion: "22.12.0",
		SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_GIT,
		GitURL:         "https://git.example.com/acme/web.git",
		GitRef:         "main",
		GitCommitSHA:   "deadbeef" + releaseID,
		BuildCommand:   []string{"/opt/runtimes/node/22.12.0/bin/npm", "run", "build"},
		WorkingDir:     ".",
		Env: map[string]string{
			"NODE_ENV": "production",
			"RELEASE":  releaseID,
		},
		ExecStart:       []string{"/opt/runtimes/node/22.12.0/bin/node", "dist/server.js"},
		ServiceType:     "simple",
		Port:            18080,
		AlternatePort:   18081,
		Domains:         []string{"app.acme.test"},
		UpstreamKind:    agentv1.UpstreamKind_UPSTREAM_KIND_HTTP,
		DrainTimeoutSec: 5,
		RetentionCount:  5,
		CgroupLimits: orchestrator.CgroupConfig{
			CPUQuotaPercent: 100,
			MemoryHighMB:    450,
			MemoryMaxMB:     512,
			TasksMax:        128,
			OOMPolicy:       "kill",
		},
		ReadinessProbe: orchestrator.ProbeConfig{
			ProbeType:          agentv1.ProbeType_PROBE_TYPE_HTTP,
			Host:               "127.0.0.1",
			Path:               "/healthz",
			ExpectedStatusCode: 200,
			TimeoutMS:          1000,
		},
	}
}

type testHarness struct {
	store       *orchestrator.MemoryWorkflowStore
	locker      *orchestrator.MemoryDistributedLocker
	dialer      *orchestrator.MemoryAgentDialer
	blobs       *storage.LocalFSBlobStore
	invalidator *orchestrator.MemoryCacheInvalidator
	dlq         *orchestrator.MemoryDLQPublisher
	orch        *orchestrator.Orchestrator
}

func newTestHarness(t *testing.T, opts ...func(*orchestrator.Config)) *testHarness {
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

	cfg := orchestrator.Config{
		InstanceID:            "orch-test-1",
		LeaseTTL:              2 * time.Second,
		LockTTL:               2 * time.Second,
		HeartbeatInterval:     50 * time.Millisecond,
		SweepInterval:         30 * time.Millisecond,
		CleanupTimeout:        2 * time.Second,
		DefaultMaxAttempts:    3,
		DefaultRetentionCount: 5,
		Backoff: orchestrator.BackoffPolicy{
			InitialDelay: 5 * time.Millisecond,
			MaxDelay:     25 * time.Millisecond,
			Multiplier:   2.0,
			JitterRatio:  0.2,
		},
		CircuitBreaker: orchestrator.CircuitBreakerConfig{
			FailureThreshold: 5,
			Cooldown:         50 * time.Millisecond,
		},
	}
	for _, fn := range opts {
		fn(&cfg)
	}

	orch, err := orchestrator.New(cfg, orchestrator.Dependencies{
		Store:       store,
		Locker:      locker,
		Dialer:      dialer,
		Blobs:       blobs,
		Invalidator: invalidator,
		DLQ:         dlq,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	return &testHarness{
		store:       store,
		locker:      locker,
		dialer:      dialer,
		blobs:       blobs,
		invalidator: invalidator,
		dlq:         dlq,
		orch:        orch,
	}
}

func TestHappyPathAll9StagesAndRetentionPrune(t *testing.T) {
	h := newTestHarness(t)
	agent := h.dialer.RegisterNode("node-1")

	ctx := context.Background()
	appID := "app-happy-1"

	for i := 1; i <= 6; i++ {
		relID := "rel-" + string(rune('0'+i))
		wf := orchestrator.Workflow{
			ID:             "wf-" + relID,
			WorkflowType:   orchestrator.WorkflowDeployApp,
			AppID:          appID,
			NodeID:         "node-1",
			BuildNodeID:    "node-1",
			IdempotencyKey: "idem-" + relID,
			MaxAttempts:    3,
			PayloadJSON:    mustDeployPayloadJSON(t, baseDeployPayload(appID, relID, "node-1")),
		}

		res, err := h.orch.SubmitAndRun(ctx, wf)
		if err != nil {
			t.Fatalf("deploy %s failed: %v", relID, err)
		}
		if res.Status != orchestrator.StatusSucceeded {
			t.Fatalf("deploy %s: expected status SUCCEEDED, got %s (err=%s)", relID, res.Status, res.LastError)
		}
		if h.locker.IsHeld("lock:app:" + appID) {
			t.Fatalf("deploy %s: distributed lock still held after completion", relID)
		}

		steps, err := h.store.ListSteps(ctx, wf.ID)
		if err != nil {
			t.Fatalf("ListSteps(%s): %v", wf.ID, err)
		}
		if len(steps) != len(orchestrator.DeploymentStages) {
			t.Fatalf("deploy %s: expected %d checkpointed stages, got %d", relID, len(orchestrator.DeploymentStages), len(steps))
		}
		for idx, expectedStage := range orchestrator.DeploymentStages {
			if steps[idx].StageName != expectedStage {
				t.Fatalf("deploy %s step %d: expected stage %s, got %s", relID, idx, expectedStage, steps[idx].StageName)
			}
			if steps[idx].Status != orchestrator.StepSucceeded {
				t.Fatalf("deploy %s stage %s: expected SUCCEEDED, got %s", relID, expectedStage, steps[idx].Status)
			}
		}
	}

	// Verify exact last-5 retention pruning: rel-2..rel-6 kept, rel-1 pruned.
	releases, err := h.store.ListReleases(ctx, appID)
	if err != nil {
		t.Fatalf("ListReleases: %v", err)
	}
	if len(releases) != 5 {
		t.Fatalf("expected exactly 5 retained releases, got %d", len(releases))
	}
	wantIDs := []string{"rel-2", "rel-3", "rel-4", "rel-5", "rel-6"}
	for idx, want := range wantIDs {
		if releases[idx].ReleaseID != want {
			t.Fatalf("retained[%d]: expected %s, got %s", idx, want, releases[idx].ReleaseID)
		}
	}
	if _, ok, _ := h.store.GetRelease(ctx, appID, "rel-1"); ok {
		t.Fatal("expected rel-1 to be pruned after 6th deployment")
	}

	active, ok, err := h.store.GetActiveRelease(ctx, appID)
	if err != nil || !ok {
		t.Fatalf("expected active release, got ok=%v err=%v", ok, err)
	}
	if active.ReleaseID != "rel-6" {
		t.Fatalf("expected active release rel-6, got %s", active.ReleaseID)
	}

	// Verify post-commit cache invalidation evicted apps:spec:v1:{appId}.
	evictions := h.invalidator.Records()
	if len(evictions) != 6 {
		t.Fatalf("expected 6 cache evictions (1 per deploy), got %d", len(evictions))
	}
	wantKey := "apps:spec:v1:" + appID
	for i, ev := range evictions {
		found := false
		for _, k := range ev.Keys {
			if k == wantKey {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("eviction %d missing expected key %q: got %v", i, wantKey, ev.Keys)
		}
	}

	// Verify agent received cutover calls.
	if agent.CountCalls("AtomicCutover") != 6 {
		t.Fatalf("expected 6 AtomicCutover RPCs, got %d", agent.CountCalls("AtomicCutover"))
	}
}

func TestFailureAndRollbackAtEveryStage(t *testing.T) {
	cases := []struct {
		name           string
		injectFailure  func(p *orchestrator.DeployPayload, agent *orchestrator.FakeNodeAgentClient)
		wantStatus     orchestrator.WorkflowStatus
		wantFailStage  orchestrator.StageName
		wantStopStaged bool
		wantRevertCut  bool
	}{
		{
			name: "stage1_validation_failure",
			injectFailure: func(p *orchestrator.DeployPayload, _ *orchestrator.FakeNodeAgentClient) {
				p.Domains = nil
				p.Port = 80 // invalid managed port
			},
			wantStatus:    orchestrator.StatusFailed,
			wantFailStage: orchestrator.StageLockValidate,
		},
		{
			name: "stage3_acquire_artifact_failure",
			injectFailure: func(_ *orchestrator.DeployPayload, agent *orchestrator.FakeNodeAgentClient) {
				agent.OnStageRelease = func(_ context.Context, _ *agentv1.StageReleaseRequest) (*agentv1.StageReleaseResponse, error) {
					return nil, status.Error(codes.InvalidArgument, "git commit not found")
				}
			},
			wantStatus:    orchestrator.StatusFailed,
			wantFailStage: orchestrator.StageAcquireArtifact,
		},
		{
			name: "stage4_build_nonzero_exit",
			injectFailure: func(_ *orchestrator.DeployPayload, agent *orchestrator.FakeNodeAgentClient) {
				agent.OnRunBuild = func(_ context.Context, _ *agentv1.RunBuildRequest) ([]*agentv1.BuildLogChunk, error) {
					return []*agentv1.BuildLogChunk{
						{Stream: "stderr", Data: []byte("compilation failed\n")},
						{Done: true, ExitCode: 1, ErrorMessage: "npm build exited with code 1"},
					}, nil
				}
			},
			wantStatus:    orchestrator.StatusFailed,
			wantFailStage: orchestrator.StageBuild,
		},
		{
			name: "stage6_nginx_test_failure_rolls_back",
			injectFailure: func(_ *orchestrator.DeployPayload, agent *orchestrator.FakeNodeAgentClient) {
				agent.OnStageAndValidateNginx = func(_ context.Context, _ *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error) {
					return &agentv1.StageAndValidateNginxResponse{
						Valid:            false,
						ValidationOutput: "nginx: [emerg] invalid directive",
					}, nil
				}
			},
			wantStatus:     orchestrator.StatusRolledBack,
			wantFailStage:  orchestrator.StageProvisionStage,
			wantStopStaged: true,
		},
		{
			name: "stage7_readiness_probe_unhealthy_rolls_back",
			injectFailure: func(_ *orchestrator.DeployPayload, agent *orchestrator.FakeNodeAgentClient) {
				agent.OnRunHealthProbe = func(_ context.Context, _ *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error) {
					return &agentv1.RunHealthProbeResponse{
						Healthy:    false,
						StatusCode: 503,
						Message:    "service unavailable",
					}, nil
				}
			},
			wantStatus:     orchestrator.StatusRolledBack,
			wantFailStage:  orchestrator.StageBootProbe,
			wantStopStaged: true,
		},
		{
			name: "stage8_atomic_cutover_failure_rolls_back",
			injectFailure: func(_ *orchestrator.DeployPayload, agent *orchestrator.FakeNodeAgentClient) {
				var failedOnce atomic.Bool
				agent.OnAtomicCutover = func(_ context.Context, req *agentv1.AtomicCutoverRequest) (*agentv1.AtomicCutoverResponse, error) {
					if req.GetReleaseId() == "rel-2" && failedOnce.CompareAndSwap(false, true) {
						return nil, status.Error(codes.FailedPrecondition, "nginx reload failed")
					}
					return &agentv1.AtomicCutoverResponse{
						ActiveReleaseDir: req.GetTargetReleaseDir(),
						NginxConfigPath:  "/etc/nginx/conf.d/platform-managed/" + req.GetAppId() + ".conf",
					}, nil
				}
			},
			wantStatus:     orchestrator.StatusRolledBack,
			wantFailStage:  orchestrator.StageAtomicCutover,
			wantStopStaged: true,
			wantRevertCut:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t)
			agent := h.dialer.RegisterNode("node-1")
			ctx := context.Background()
			appID := "app-" + tc.name

			// Deploy baseline rel-1 successfully.
			wf1 := orchestrator.Workflow{
				ID:           "wf-base-" + tc.name,
				WorkflowType: orchestrator.WorkflowDeployApp,
				AppID:        appID,
				NodeID:       "node-1",
				BuildNodeID:  "node-1",
				MaxAttempts:  3,
				PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload(appID, "rel-1", "node-1")),
			}
			res1, err := h.orch.SubmitAndRun(ctx, wf1)
			if err != nil || res1.Status != orchestrator.StatusSucceeded {
				t.Fatalf("baseline deploy failed: status=%s err=%v", res1.Status, err)
			}
			evictBefore := len(h.invalidator.Records())

			// Inject stage failure for rel-2.
			p2 := baseDeployPayload(appID, "rel-2", "node-1")
			tc.injectFailure(&p2, agent)

			wf2 := orchestrator.Workflow{
				ID:           "wf-fail-" + tc.name,
				WorkflowType: orchestrator.WorkflowDeployApp,
				AppID:        appID,
				NodeID:       "node-1",
				BuildNodeID:  "node-1",
				MaxAttempts:  3,
				PayloadJSON:  mustDeployPayloadJSON(t, p2),
			}
			res2, err := h.orch.SubmitAndRun(ctx, wf2)
			if err == nil {
				t.Fatalf("expected error on %s, got nil", tc.name)
			}
			if res2.Status != tc.wantStatus {
				t.Fatalf("expected status %s, got %s (err=%s)", tc.wantStatus, res2.Status, res2.LastError)
			}
			if res2.CurrentStage != tc.wantFailStage {
				t.Fatalf("expected failed stage %s, got %s", tc.wantFailStage, res2.CurrentStage)
			}

			// Lock MUST be released.
			if h.locker.IsHeld("lock:app:" + appID) {
				t.Fatalf("distributed lock leaked after %s failure", tc.name)
			}

			// Live release MUST remain rel-1 untouched.
			active, ok, err := h.store.GetActiveRelease(ctx, appID)
			if err != nil || !ok || active.ReleaseID != "rel-1" {
				t.Fatalf("expected active release to stay rel-1, got ok=%v rel=%s err=%v", ok, active.ReleaseID, err)
			}

			// No post-commit cache invalidation for failed deployment.
			if len(h.invalidator.Records()) != evictBefore {
				t.Fatalf("cache invalidation should not fire on failed deployment")
			}

			if tc.wantStopStaged {
				if agent.CountProcessActions(agentv1.ProcessAction_PROCESS_ACTION_STOP) == 0 {
					t.Fatalf("expected staged unit STOP during rollback")
				}
			}
			if tc.wantRevertCut {
				// 1 for rel-1 + 1 failed attempt for rel-2 + 1 compensating cutover back to rel-1
				if agent.CountCalls("AtomicCutover") < 3 {
					t.Fatalf("expected compensating AtomicCutover back to rel-1, got %d calls", agent.CountCalls("AtomicCutover"))
				}
			}
		})
	}
}

func TestManualRollbackAppWorkflowRestoresPinnedEnv(t *testing.T) {
	h := newTestHarness(t)
	agent := h.dialer.RegisterNode("node-1")
	ctx := context.Background()
	appID := "app-manual-rb"

	// Deploy rel-1 with SECRET_VER=v1, then rel-2 with SECRET_VER=v2.
	p1 := baseDeployPayload(appID, "rel-1", "node-1")
	p1.Env["SECRET_VER"] = "v1"
	if _, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-r1",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        appID,
		NodeID:       "node-1",
		PayloadJSON:  mustDeployPayloadJSON(t, p1),
	}); err != nil {
		t.Fatalf("deploy rel-1: %v", err)
	}

	p2 := baseDeployPayload(appID, "rel-2", "node-1")
	p2.Env["SECRET_VER"] = "v2"
	if _, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-r2",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        appID,
		NodeID:       "node-1",
		PayloadJSON:  mustDeployPayloadJSON(t, p2),
	}); err != nil {
		t.Fatalf("deploy rel-2: %v", err)
	}

	var restoredEnv map[string]string
	agent.OnWriteSecretsFile = func(_ context.Context, req *agentv1.WriteSecretsFileRequest) (*agentv1.WriteSecretsFileResponse, error) {
		restoredEnv = make(map[string]string, len(req.GetEnv()))
		for k, v := range req.GetEnv() {
			restoredEnv[k] = v
		}
		return &agentv1.WriteSecretsFileResponse{
			Path:     "/etc/platform/secrets/" + req.GetAppId() + ".env",
			FileMode: 0o640,
			KeyCount: int32(len(req.GetEnv())),
		}, nil
	}

	rbWf := orchestrator.Workflow{
		ID:           "wf-rb-1",
		WorkflowType: orchestrator.WorkflowRollbackApp,
		AppID:        appID,
		NodeID:       "node-1",
		MaxAttempts:  3,
		PayloadJSON: mustRollbackPayloadJSON(t, orchestrator.RollbackPayload{
			AppID:           appID,
			ShortID:         "a1b2c3",
			TargetNodeID:    "node-1",
			TargetReleaseID: "rel-1",
			Domains:         []string{"app.acme.test"},
			ExecStart:       []string{"/opt/runtimes/node/22.12.0/bin/node", "dist/server.js"},
			ServiceType:     "simple",
			DrainTimeoutSec: 5,
			CgroupLimits: orchestrator.CgroupConfig{
				CPUQuotaPercent: 100,
				MemoryHighMB:    450,
				MemoryMaxMB:     512,
				TasksMax:        128,
				OOMPolicy:       "kill",
			},
			ReadinessProbe: orchestrator.ProbeConfig{
				ProbeType:          agentv1.ProbeType_PROBE_TYPE_HTTP,
				Host:               "127.0.0.1",
				Path:               "/healthz",
				ExpectedStatusCode: 200,
				TimeoutMS:          1000,
			},
		}),
	}

	res, err := h.orch.SubmitAndRun(ctx, rbWf)
	if err != nil {
		t.Fatalf("rollback workflow failed: %v", err)
	}
	if res.Status != orchestrator.StatusSucceeded {
		t.Fatalf("expected SUCCEEDED for manual rollback, got %s", res.Status)
	}
	if restoredEnv["SECRET_VER"] != "v1" {
		t.Fatalf("expected pinned env SECRET_VER=v1 restored, got %v", restoredEnv)
	}
	active, ok, err := h.store.GetActiveRelease(ctx, appID)
	if err != nil || !ok || active.ReleaseID != "rel-1" {
		t.Fatalf("expected active release rel-1 after rollback, got ok=%v rel=%s err=%v", ok, active.ReleaseID, err)
	}
	if h.locker.IsHeld("lock:app:" + appID) {
		t.Fatal("distributed lock still held after manual rollback")
	}
	if len(h.invalidator.Records()) != 3 {
		t.Fatalf("expected 3 cache invalidations (2 deploys + 1 rollback), got %d", len(h.invalidator.Records()))
	}
}

func TestPanicStage4AndTimeoutStage7ReleaseLockAndPreserveLiveRelease(t *testing.T) {
	t.Run("panic_in_stage_4", func(t *testing.T) {
		h := newTestHarness(t)
		agent := h.dialer.RegisterNode("node-1")
		ctx := context.Background()
		appID := "app-panic-4"

		// Baseline rel-1
		if _, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-p-base",
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        appID,
			NodeID:       "node-1",
			PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload(appID, "rel-1", "node-1")),
		}); err != nil {
			t.Fatalf("baseline deploy: %v", err)
		}

		// Inject panic in Stage 4 (RunBuild).
		agent.OnRunBuild = func(_ context.Context, _ *agentv1.RunBuildRequest) ([]*agentv1.BuildLogChunk, error) {
			panic("simulated nil-pointer panic in stage 4 build")
		}

		res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-p-crash",
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        appID,
			NodeID:       "node-1",
			MaxAttempts:  3,
			PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload(appID, "rel-2", "node-1")),
		})
		if err == nil {
			t.Fatal("expected error from recovered panic, got nil")
		}
		if !errors.Is(err, orchestrator.ErrPanicRecovered) {
			t.Fatalf("expected ErrPanicRecovered, got %v", err)
		}
		if res.Status != orchestrator.StatusDeadLettered {
			t.Fatalf("expected DEAD_LETTERED after panic, got %s", res.Status)
		}
		if h.locker.IsHeld("lock:app:" + appID) {
			t.Fatal("Review Focus #4 violation: distributed lock leaked after Stage 4 panic!")
		}
		active, ok, _ := h.store.GetActiveRelease(ctx, appID)
		if !ok || active.ReleaseID != "rel-1" {
			t.Fatalf("expected live release rel-1 preserved, got ok=%v rel=%s", ok, active.ReleaseID)
		}
		dls, _ := h.store.ListDeadLetters(ctx)
		if len(dls) != 1 || dls[0].WorkflowID != "wf-p-crash" {
			t.Fatalf("expected dead-letter persisted in orchestrator_dead_letters, got %+v", dls)
		}
		if len(h.dlq.Records()) != 1 || h.dlq.Records()[0].WorkflowID != "wf-p-crash" {
			t.Fatalf("expected dead-letter published to DLQPublisher, got %+v", h.dlq.Records())
		}
	})

	t.Run("deadline_exceeded_in_stage_7", func(t *testing.T) {
		h := newTestHarness(t)
		agent := h.dialer.RegisterNode("node-1")
		ctx := context.Background()
		appID := "app-timeout-7"

		// Baseline rel-1
		if _, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-t-base",
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        appID,
			NodeID:       "node-1",
			PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload(appID, "rel-1", "node-1")),
		}); err != nil {
			t.Fatalf("baseline deploy: %v", err)
		}

		// Inject Stage 7 hang until workflow ctx expires.
		agent.OnRunHealthProbe = func(probeCtx context.Context, _ *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error) {
			<-probeCtx.Done()
			return nil, probeCtx.Err()
		}

		timeoutCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
		defer cancel()

		res, err := h.orch.SubmitAndRun(timeoutCtx, orchestrator.Workflow{
			ID:           "wf-t-stage7",
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        appID,
			NodeID:       "node-1",
			MaxAttempts:  3,
			PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload(appID, "rel-2", "node-1")),
		})
		if err == nil {
			t.Fatal("expected DeadlineExceeded error, got nil")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if res.Status != orchestrator.StatusRolledBack {
			t.Fatalf("expected ROLLED_BACK after Stage 7 timeout, got %s", res.Status)
		}
		if h.locker.IsHeld("lock:app:" + appID) {
			t.Fatal("Review Focus #4 violation: distributed lock leaked after Stage 7 timeout!")
		}
		if agent.CountProcessActions(agentv1.ProcessAction_PROCESS_ACTION_STOP) == 0 {
			t.Fatal("expected compensating rollback to stop staged unit using fresh cleanupCtx")
		}
		active, ok, _ := h.store.GetActiveRelease(ctx, appID)
		if !ok || active.ReleaseID != "rel-1" {
			t.Fatalf("expected live release rel-1 preserved, got ok=%v rel=%s", ok, active.ReleaseID)
		}
	})

	t.Run("panic_in_stage_7_rolls_back_releases_lock_and_dlqs", func(t *testing.T) {
		h := newTestHarness(t)
		agent := h.dialer.RegisterNode("node-1")
		ctx := context.Background()
		appID := "app-panic-7"

		if _, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-p7-base",
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        appID,
			NodeID:       "node-1",
			PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload(appID, "rel-1", "node-1")),
		}); err != nil {
			t.Fatalf("baseline deploy: %v", err)
		}

		agent.OnRunHealthProbe = func(_ context.Context, _ *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error) {
			panic("simulated panic during stage 7 health probe")
		}

		res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-p7-crash",
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        appID,
			NodeID:       "node-1",
			MaxAttempts:  3,
			PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload(appID, "rel-2", "node-1")),
		})
		if !errors.Is(err, orchestrator.ErrPanicRecovered) {
			t.Fatalf("expected ErrPanicRecovered, got %v", err)
		}
		if res.Status != orchestrator.StatusRolledBack {
			t.Fatalf("expected ROLLED_BACK after Stage 7 panic, got %s", res.Status)
		}
		if h.locker.IsHeld("lock:app:" + appID) {
			t.Fatal("Review Focus #4 violation: distributed lock leaked after Stage 7 panic!")
		}
		if agent.CountProcessActions(agentv1.ProcessAction_PROCESS_ACTION_STOP) == 0 {
			t.Fatal("expected staged unit STOP during Stage 7 panic rollback")
		}
		if len(h.dlq.Records()) != 1 || h.dlq.Records()[0].WorkflowID != "wf-p7-crash" {
			t.Fatalf("expected Stage 7 panic dead-lettered, got %+v", h.dlq.Records())
		}
		active, ok, _ := h.store.GetActiveRelease(ctx, appID)
		if !ok || active.ReleaseID != "rel-1" {
			t.Fatalf("expected live release rel-1 preserved, got ok=%v rel=%s", ok, active.ReleaseID)
		}
	})
}

func TestSplitBuildAndRuntimeNodesViaLocalFSBlobStore(t *testing.T) {
	h := newTestHarness(t)
	buildAgent := h.dialer.RegisterNode("node-build")
	runtimeAgent := h.dialer.RegisterNode("node-runtime")

	builtArtifact := []byte("compiled-go-binary-elf-payload-v1")
	buildAgent.OnRunBuild = func(_ context.Context, _ *agentv1.RunBuildRequest) ([]*agentv1.BuildLogChunk, error) {
		return []*agentv1.BuildLogChunk{
			{Stream: "stdout", Data: []byte("go build -o app ./cmd/app\n")},
			{Stream: "artifact", Data: builtArtifact},
			{Done: true, ExitCode: 0},
		}, nil
	}

	var receivedBlobReq *agentv1.StageReleaseRequest
	runtimeAgent.OnStageRelease = func(_ context.Context, req *agentv1.StageReleaseRequest) (*agentv1.StageReleaseResponse, error) {
		receivedBlobReq = req
		return &agentv1.StageReleaseResponse{
			ReleaseDir:     "/srv/apps/" + req.GetAppId() + "/releases/" + req.GetReleaseId(),
			ArtifactSha256: req.GetExpectedSha256(),
			SizeBytes:      int64(len(req.GetInlineArtifact())),
		}, nil
	}

	p := baseDeployPayload("app-split", "rel-1", "node-runtime")
	p.BuildNodeID = "node-build"
	p.TargetNodeID = "node-runtime"

	res, err := h.orch.SubmitAndRun(context.Background(), orchestrator.Workflow{
		ID:           "wf-split-1",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        "app-split",
		NodeID:       "node-runtime",
		BuildNodeID:  "node-build",
		MaxAttempts:  3,
		PayloadJSON:  mustDeployPayloadJSON(t, p),
	})
	if err != nil {
		t.Fatalf("split deploy failed: %v", err)
	}
	if res.Status != orchestrator.StatusSucceeded {
		t.Fatalf("expected SUCCEEDED, got %s", res.Status)
	}

	// Build node ran Stages 3-4 only (no secrets/systemd/nginx/cutover).
	if buildAgent.CountCalls("StageRelease") != 1 || buildAgent.CountCalls("RunBuild") != 1 {
		t.Fatalf("expected build node to run StageRelease(1) + RunBuild(1), got %d / %d",
			buildAgent.CountCalls("StageRelease"), buildAgent.CountCalls("RunBuild"))
	}
	if buildAgent.CountCalls("WriteSecretsFile") != 0 || buildAgent.CountCalls("AtomicCutover") != 0 {
		t.Fatalf("build node should NOT run runtime stages 5-8")
	}

	// Runtime node ran NO build, pulled artifact via BlobStore, and ran Stages 5-8.
	if runtimeAgent.CountCalls("RunBuild") != 0 {
		t.Fatalf("runtime node should NOT run RunBuild, got %d", runtimeAgent.CountCalls("RunBuild"))
	}
	if receivedBlobReq == nil {
		t.Fatal("expected runtime node to receive StageRelease with blob artifact")
	}
	if receivedBlobReq.GetSourceType() != agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB {
		t.Fatalf("expected RELEASE_SOURCE_TYPE_BLOB, got %v", receivedBlobReq.GetSourceType())
	}
	if !bytes.Equal(receivedBlobReq.GetInlineArtifact(), builtArtifact) {
		t.Fatalf("runtime node artifact mismatch: got %q want %q", receivedBlobReq.GetInlineArtifact(), builtArtifact)
	}
	if runtimeAgent.CountCalls("WriteSecretsFile") != 1 || runtimeAgent.CountCalls("AtomicCutover") != 1 {
		t.Fatalf("expected runtime node to execute Stages 5-8")
	}

	// Confirm artifact exists in LocalFSBlobStore.
	rc, err := h.blobs.Open(context.Background(), receivedBlobReq.GetArtifactPath())
	if err != nil {
		t.Fatalf("expected blob %q persisted in LocalFSBlobStore: %v", receivedBlobReq.GetArtifactPath(), err)
	}
	defer rc.Close()
	stored, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(stored, builtArtifact) {
		t.Fatalf("stored blob content mismatch: got %q err=%v", stored, err)
	}
}

func TestPerNodeCircuitBreakerLifecycleAndIsolation(t *testing.T) {
	clk := orchestrator.NewFakeClock(time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC))
	reg := orchestrator.NewNodeCircuitBreakerRegistry(orchestrator.CircuitBreakerConfig{
		FailureThreshold:  3,
		Cooldown:          10 * time.Second,
		SuccessThreshold:  1,
		HalfOpenMaxProbes: 1,
		Clock:             clk,
	})

	if got := reg.State("node-a"); got != orchestrator.CircuitClosed {
		t.Fatalf("initial state: expected CLOSED, got %s", got)
	}

	// 2 failures stay Closed.
	for i := 0; i < 2; i++ {
		if err := reg.Allow("node-a"); err != nil {
			t.Fatalf("attempt %d should be allowed: %v", i, err)
		}
		reg.RecordFailure("node-a")
	}
	if got := reg.State("node-a"); got != orchestrator.CircuitClosed {
		t.Fatalf("after 2 failures: expected CLOSED, got %s", got)
	}

	// 3rd consecutive failure transitions Closed -> Open.
	if err := reg.Allow("node-a"); err != nil {
		t.Fatalf("3rd attempt should be allowed: %v", err)
	}
	reg.RecordFailure("node-a")
	if got := reg.State("node-a"); got != orchestrator.CircuitOpen {
		t.Fatalf("after 3 failures: expected OPEN, got %s", got)
	}
	if err := reg.Allow("node-a"); !errors.Is(err, orchestrator.ErrCircuitOpen) {
		t.Fatalf("expected ErrCircuitOpen while open, got %v", err)
	}

	// Isolation: node-b remains Closed.
	if got := reg.State("node-b"); got != orchestrator.CircuitClosed {
		t.Fatalf("expected node-b isolated as CLOSED, got %s", got)
	}
	if err := reg.Allow("node-b"); err != nil {
		t.Fatalf("node-b should be allowed: %v", err)
	}

	// Advance past cooldown: Open -> HalfOpen on next Allow.
	clk.Advance(11 * time.Second)
	if err := reg.Allow("node-a"); err != nil {
		t.Fatalf("probe after cooldown should be allowed: %v", err)
	}
	if got := reg.State("node-a"); got != orchestrator.CircuitHalfOpen {
		t.Fatalf("expected HALF_OPEN during probe, got %s", got)
	}
	// Second concurrent probe rejected while first is in-flight.
	if err := reg.Allow("node-a"); !errors.Is(err, orchestrator.ErrCircuitOpen) {
		t.Fatalf("expected second concurrent half-open probe rejected, got %v", err)
	}

	// Probe failure: HalfOpen -> Open.
	reg.RecordFailure("node-a")
	if got := reg.State("node-a"); got != orchestrator.CircuitOpen {
		t.Fatalf("expected OPEN after failed probe, got %s", got)
	}

	// Advance cooldown again: Open -> HalfOpen -> probe success -> Closed.
	clk.Advance(11 * time.Second)
	if err := reg.Allow("node-a"); err != nil {
		t.Fatalf("second probe should be allowed: %v", err)
	}
	reg.RecordSuccess("node-a")
	if got := reg.State("node-a"); got != orchestrator.CircuitClosed {
		t.Fatalf("expected CLOSED after successful probe, got %s", got)
	}

	// Concurrent stress check for race detector.
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = reg.Allow("node-race")
				if (id+j)%2 == 0 {
					reg.RecordSuccess("node-race")
				} else {
					reg.RecordFailure("node-race")
				}
				_ = reg.State("node-race")
			}
		}(g)
	}
	wg.Wait()
}

type fakeTimeoutNetErr struct{}

func (fakeTimeoutNetErr) Error() string   { return "i/o timeout" }
func (fakeTimeoutNetErr) Timeout() bool   { return true }
func (fakeTimeoutNetErr) Temporary() bool { return true }

var _ net.Error = fakeTimeoutNetErr{}

func TestBackoffJitterClassifierRetryAndDLQ(t *testing.T) {
	t.Run("backoff_bounds_and_classifier", func(t *testing.T) {
		bp := orchestrator.BackoffPolicy{
			InitialDelay: 100 * time.Millisecond,
			MaxDelay:     500 * time.Millisecond,
			Multiplier:   2.0,
			JitterRatio:  0.25,
		}
		for attempt := 1; attempt <= 6; attempt++ {
			for sample := 0; sample < 20; sample++ {
				d := bp.Delay(attempt)
				if d < 0 || d > bp.MaxDelay {
					t.Fatalf("attempt %d delay %v out of [0, %v]", attempt, d, bp.MaxDelay)
				}
			}
		}

		// Verify deterministic exponential progression and exact jitter bounds.
		bpMid := bp
		bpMid.RandFloat64 = func() float64 { return 0.5 }
		if d1, d2, d3, d4 := bpMid.Delay(1), bpMid.Delay(2), bpMid.Delay(3), bpMid.Delay(4); d1 != 100*time.Millisecond || d2 != 200*time.Millisecond || d3 != 400*time.Millisecond || d4 != 500*time.Millisecond {
			t.Fatalf("unexpected deterministic backoff progression: %v, %v, %v, %v", d1, d2, d3, d4)
		}
		bpLow := bp
		bpLow.RandFloat64 = func() float64 { return 0.0 }
		if got := bpLow.Delay(2); got != 150*time.Millisecond {
			t.Fatalf("expected lower jitter bound 150ms for 200ms base (+/-25%%), got %v", got)
		}
		bpHigh := bp
		bpHigh.RandFloat64 = func() float64 { return 0.999999 }
		if got := bpHigh.Delay(2); got < 249*time.Millisecond || got > 250*time.Millisecond {
			t.Fatalf("expected upper jitter bound ~250ms for 200ms base (+/-25%%), got %v", got)
		}

		// Retryable errors.
		retryable := []error{
			status.Error(codes.Unavailable, "agent rebooting"),
			status.Error(codes.ResourceExhausted, "rate limited"),
			status.Error(codes.Aborted, "conflict"),
			fakeTimeoutNetErr{},
			io.ErrUnexpectedEOF,
			orchestrator.ErrLockHeld,
		}
		for _, err := range retryable {
			if !orchestrator.IsRetryable(err) {
				t.Fatalf("expected %v to be retryable", err)
			}
		}

		// Non-retryable errors.
		nonRetryable := []error{
			status.Error(codes.InvalidArgument, "bad domain"),
			status.Error(codes.PermissionDenied, "denied"),
			status.Error(codes.FailedPrecondition, "nginx invalid"),
			orchestrator.ErrValidation,
			context.Canceled,
			context.DeadlineExceeded,
		}
		for _, err := range nonRetryable {
			if orchestrator.IsRetryable(err) {
				t.Fatalf("expected %v to be non-retryable", err)
			}
		}
	})

	t.Run("transient_rpc_succeeds_on_retry", func(t *testing.T) {
		h := newTestHarness(t)
		agent := h.dialer.RegisterNode("node-1")

		var calls atomic.Int32
		agent.OnStageRelease = func(_ context.Context, req *agentv1.StageReleaseRequest) (*agentv1.StageReleaseResponse, error) {
			n := calls.Add(1)
			if n <= 2 {
				return nil, status.Error(codes.Unavailable, "transient network glitch")
			}
			return &agentv1.StageReleaseResponse{
				ReleaseDir:        "/srv/apps/" + req.GetAppId() + "/releases/" + req.GetReleaseId(),
				ResolvedCommitSha: req.GetGitCommitSha(),
			}, nil
		}

		res, err := h.orch.SubmitAndRun(context.Background(), orchestrator.Workflow{
			ID:           "wf-retry-ok",
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        "app-retry-ok",
			NodeID:       "node-1",
			MaxAttempts:  3,
			PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload("app-retry-ok", "rel-1", "node-1")),
		})
		if err != nil {
			t.Fatalf("expected retry to succeed, got %v", err)
		}
		if res.Status != orchestrator.StatusSucceeded {
			t.Fatalf("expected SUCCEEDED, got %s", res.Status)
		}
		if calls.Load() != 3 {
			t.Fatalf("expected 3 StageRelease attempts (2 transient failures + 1 success), got %d", calls.Load())
		}
		if len(h.dlq.Records()) != 0 {
			t.Fatalf("expected 0 DLQ entries on recovered retry, got %d", len(h.dlq.Records()))
		}
	})

	t.Run("transient_rpc_exhausted_routes_to_dlq", func(t *testing.T) {
		h := newTestHarness(t, func(c *orchestrator.Config) {
			// Ensure circuit breaker threshold > max_attempts so all 3 attempts execute.
			c.CircuitBreaker.FailureThreshold = 10
		})
		agent := h.dialer.RegisterNode("node-1")

		var calls atomic.Int32
		agent.OnStageRelease = func(_ context.Context, _ *agentv1.StageReleaseRequest) (*agentv1.StageReleaseResponse, error) {
			calls.Add(1)
			return nil, status.Error(codes.Unavailable, "node permanently unreachable")
		}

		res, err := h.orch.SubmitAndRun(context.Background(), orchestrator.Workflow{
			ID:           "wf-retry-dlq",
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        "app-retry-dlq",
			NodeID:       "node-1",
			MaxAttempts:  3,
			PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload("app-retry-dlq", "rel-1", "node-1")),
		})
		if err == nil {
			t.Fatal("expected error after exhausting max_attempts")
		}
		if res.Status != orchestrator.StatusDeadLettered {
			t.Fatalf("expected DEAD_LETTERED after exhausting max_attempts, got %s", res.Status)
		}
		if calls.Load() != 3 {
			t.Fatalf("expected exactly 3 attempts before DLQ, got %d", calls.Load())
		}
		dls, _ := h.store.ListDeadLetters(context.Background())
		if len(dls) != 1 || dls[0].WorkflowID != "wf-retry-dlq" {
			t.Fatalf("expected dead-letter in store, got %+v", dls)
		}
		if len(h.dlq.Records()) != 1 || h.dlq.Records()[0].WorkflowID != "wf-retry-dlq" {
			t.Fatalf("expected dead-letter in DLQPublisher, got %+v", h.dlq.Records())
		}
		if h.locker.IsHeld("lock:app:app-retry-dlq") {
			t.Fatal("distributed lock still held after DLQ exhaustion")
		}
	})
}

// crashableStore wraps a shared WorkflowStore for Orchestrator #1 so the test can
// simulate a hard process crash (RenewLease stops succeeding while the shared store
// keeps the RUNNING lease until it naturally expires).
type crashableStore struct {
	orchestrator.WorkflowStore
	crashed atomic.Bool
}

func (s *crashableStore) RenewLease(ctx context.Context, workflowID, ownerID string, ttl time.Duration, now time.Time) error {
	if s.crashed.Load() {
		return errors.New("simulated process crash: heartbeat halted")
	}
	return s.WorkflowStore.RenewLease(ctx, workflowID, ownerID, ttl, now)
}

type crashableLocker struct {
	orchestrator.DistributedLocker
	crashed *atomic.Bool
}

type crashableLease struct {
	inner   orchestrator.LockLease
	crashed *atomic.Bool
}

func (l *crashableLocker) Acquire(ctx context.Context, key string, ttl time.Duration) (orchestrator.LockLease, error) {
	lease, err := l.DistributedLocker.Acquire(ctx, key, ttl)
	if err != nil {
		return nil, err
	}
	return &crashableLease{inner: lease, crashed: l.crashed}, nil
}

func (l *crashableLease) Extend(ctx context.Context, ttl time.Duration) error {
	if l.crashed.Load() {
		return errors.New("simulated process crash: lock extend halted")
	}
	return l.inner.Extend(ctx, ttl)
}

func (l *crashableLease) Release(ctx context.Context) error {
	if l.crashed.Load() {
		// Real SIGKILL does not release the lock; it expires naturally via TTL.
		return nil
	}
	return l.inner.Release(ctx)
}

func TestLiveCrashFailoverSweeperReclaimsAndResumesWithoutRerunningStages1To3(t *testing.T) {
	blobs, err := storage.NewLocalFSBlobStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalFSBlobStore: %v", err)
	}
	sharedStore := orchestrator.NewMemoryWorkflowStore()
	sharedLocker := orchestrator.NewMemoryDistributedLocker(nil)
	sharedDialer := orchestrator.NewMemoryAgentDialer()
	sharedInvalidator := orchestrator.NewMemoryCacheInvalidator()
	sharedDLQ := orchestrator.NewMemoryDLQPublisher()

	agent := sharedDialer.RegisterNode("node-1")

	// Capture hydrated parameters on orch-2's resumed Stages 5-6 to prove checkpoint hydration.
	var resumedSecretsUID int32
	var resumedUnitWorkDir string
	var resumedUnitPort int32
	agent.OnWriteSecretsFile = func(_ context.Context, req *agentv1.WriteSecretsFileRequest) (*agentv1.WriteSecretsFileResponse, error) {
		resumedSecretsUID = req.GetUid()
		return &agentv1.WriteSecretsFileResponse{
			Path:     "/etc/platform/secrets/" + req.GetAppId() + ".env",
			FileMode: 0o640,
			KeyCount: int32(len(req.GetEnv())),
		}, nil
	}
	agent.OnApplyServiceUnit = func(_ context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error) {
		resumedUnitWorkDir = req.GetWorkingDir()
		resumedUnitPort = req.GetPort()
		return &agentv1.ApplyServiceUnitResponse{
			UnitName:    req.GetUnitName(),
			UnitPath:    "/etc/systemd/system/" + req.GetUnitName(),
			ActiveState: "inactive",
		}, nil
	}

	orch1Store := &crashableStore{WorkflowStore: sharedStore}
	orch1Locker := &crashableLocker{DistributedLocker: sharedLocker, crashed: &orch1Store.crashed}

	orch1ReachedStage4 := make(chan struct{})
	releaseOrch1Zombie := make(chan struct{})
	var orch1BuildEntered atomic.Bool

	agent.OnRunBuild = func(buildCtx context.Context, _ *agentv1.RunBuildRequest) ([]*agentv1.BuildLogChunk, error) {
		if orch1BuildEntered.CompareAndSwap(false, true) {
			// Simulate Orchestrator #1 crashing right as Stage 4 begins (Stages 1-3 are already SUCCEEDED!).
			orch1Store.crashed.Store(true)
			close(orch1ReachedStage4)
			select {
			case <-buildCtx.Done():
				return nil, buildCtx.Err()
			case <-releaseOrch1Zombie:
				return nil, errors.New("orch1 zombie killed")
			}
		}
		// Orchestrator #2's Stage 4 succeeds cleanly!
		return []*agentv1.BuildLogChunk{
			{Stream: "stdout", Data: []byte("resumed build succeeded on orch-2\n")},
			{Done: true, ExitCode: 0},
		}, nil
	}

	makeCfg := func(id string) orchestrator.Config {
		return orchestrator.Config{
			InstanceID:            id,
			LeaseTTL:              150 * time.Millisecond,
			LockTTL:               150 * time.Millisecond,
			HeartbeatInterval:     30 * time.Millisecond,
			SweepInterval:         25 * time.Millisecond,
			CleanupTimeout:        2 * time.Second,
			DefaultMaxAttempts:    3,
			DefaultRetentionCount: 5,
			Backoff: orchestrator.BackoffPolicy{
				InitialDelay: 10 * time.Millisecond,
				MaxDelay:     40 * time.Millisecond,
				Multiplier:   2.0,
				JitterRatio:  0.1,
			},
			CircuitBreaker: orchestrator.CircuitBreakerConfig{
				FailureThreshold: 5,
				Cooldown:         50 * time.Millisecond,
			},
		}
	}

	orch1, err := orchestrator.New(makeCfg("orch-1"), orchestrator.Dependencies{
		Store:       orch1Store,
		Locker:      orch1Locker,
		Dialer:      sharedDialer,
		Blobs:       blobs,
		Invalidator: sharedInvalidator,
		DLQ:         sharedDLQ,
	})
	if err != nil {
		t.Fatalf("new orch1: %v", err)
	}

	orch2, err := orchestrator.New(makeCfg("orch-2"), orchestrator.Dependencies{
		Store:       sharedStore,
		Locker:      sharedLocker,
		Dialer:      sharedDialer,
		Blobs:       blobs,
		Invalidator: sharedInvalidator,
		DLQ:         sharedDLQ,
	})
	if err != nil {
		t.Fatalf("new orch2: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	appID := "app-crash-failover"
	wf := orchestrator.Workflow{
		ID:           "wf-failover-1",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        appID,
		NodeID:       "node-1",
		BuildNodeID:  "node-1",
		MaxAttempts:  3,
		PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload(appID, "rel-1", "node-1")),
	}
	if err := sharedStore.CreateWorkflow(ctx, wf); err != nil {
		t.Fatalf("CreateWorkflow: %v", err)
	}

	// Launch Orchestrator #1 processing the workflow.
	orch1Done := make(chan error, 1)
	go func() {
		_, runErr := orch1.ProcessWorkflow(ctx, wf.ID)
		orch1Done <- runErr
	}()

	// Wait until Orchestrator #1 completes Stages 1-3 and crashes at Stage 4.
	select {
	case <-orch1ReachedStage4:
	case <-ctx.Done():
		t.Fatal("timed out waiting for orch-1 to finish stages 1-3")
	}

	// Confirm Stages 1-3 are already checkpointed as SUCCEEDED in shared store.
	stepsMid, err := sharedStore.ListSteps(ctx, wf.ID)
	if err != nil {
		t.Fatalf("ListSteps mid-flight: %v", err)
	}
	succeededMid := map[orchestrator.StageName]bool{}
	for _, st := range stepsMid {
		if st.Status == orchestrator.StepSucceeded {
			succeededMid[st.StageName] = true
		}
	}
	for _, want := range []orchestrator.StageName{
		orchestrator.StageLockValidate,
		orchestrator.StagePrepareRelease,
		orchestrator.StageAcquireArtifact,
	} {
		if !succeededMid[want] {
			t.Fatalf("expected %s to be SUCCEEDED before crash, steps=%+v", want, stepsMid)
		}
	}

	// Start Orchestrator #2's background Crash-Recovery Sweeper.
	sweepCtx, sweepCancel := context.WithCancel(ctx)
	sweepDone := make(chan error, 1)
	go func() {
		sweepDone <- orch2.StartSweeper(sweepCtx)
	}()

	// Wait until Orchestrator #2 reclaims the expired lease and finishes Stages 4-9.
	deadline := time.Now().Add(3 * time.Second)
	var finalWf orchestrator.Workflow
	for time.Now().Before(deadline) {
		cur, err := sharedStore.GetWorkflow(ctx, wf.ID)
		if err == nil && cur.Status == orchestrator.StatusSucceeded {
			finalWf = cur
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	sweepCancel()
	<-sweepDone
	close(releaseOrch1Zombie)
	<-orch1Done

	if finalWf.Status != orchestrator.StatusSucceeded {
		cur, _ := sharedStore.GetWorkflow(ctx, wf.ID)
		t.Fatalf("expected orch-2 sweeper to finish workflow as SUCCEEDED, got status=%s owner=%s err=%s",
			cur.Status, cur.LeaseOwner, cur.LastError)
	}
	if finalWf.LeaseOwner != "orch-2" {
		t.Fatalf("expected lease owner orch-2 after failover, got %s", finalWf.LeaseOwner)
	}

	// Crucial idempotency proof: Stages 1-3 were NOT re-run by orch-2!
	if got := agent.CountCalls("EnsureAppUser"); got != 1 {
		t.Fatalf("expected Stage 1 EnsureAppUser called exactly ONCE (not re-run after failover), got %d", got)
	}
	if got := agent.CountCalls("StageRelease"); got != 1 {
		t.Fatalf("expected Stage 3 StageRelease called exactly ONCE (not re-run after failover), got %d", got)
	}
	// Stages 5-8 ran once on orch-2.
	if got := agent.CountCalls("WriteSecretsFile"); got != 1 {
		t.Fatalf("expected WriteSecretsFile called once, got %d", got)
	}
	if got := agent.CountCalls("AtomicCutover"); got != 1 {
		t.Fatalf("expected AtomicCutover called once, got %d", got)
	}
	// Verify orch-2 hydrated UID, release working dir, and port from Stages 1-3 checkpoints.
	if resumedSecretsUID != 20001 {
		t.Fatalf("expected hydrated UID 20001 on resumed Stage 5, got %d", resumedSecretsUID)
	}
	if resumedUnitWorkDir != "/srv/apps/app-crash-failover/releases/rel-1" || resumedUnitPort != 18080 {
		t.Fatalf("expected hydrated working_dir/port on resumed Stage 6, got dir=%q port=%d", resumedUnitWorkDir, resumedUnitPort)
	}

	// Verify active release, lock release, and post-commit cache invalidation.
	active, ok, _ := sharedStore.GetActiveRelease(ctx, appID)
	if !ok || active.ReleaseID != "rel-1" {
		t.Fatalf("expected active release rel-1 after failover, got ok=%v rel=%s", ok, active.ReleaseID)
	}
	if sharedLocker.IsHeld("lock:app:" + appID) {
		t.Fatal("distributed lock still held after failover completion")
	}
	if len(sharedInvalidator.Records()) != 1 {
		t.Fatalf("expected 1 post-commit cache eviction, got %d", len(sharedInvalidator.Records()))
	}
}

func TestSweeperCompensatingRollbackWhenReclaimedWorkflowExhaustedPastStage5(t *testing.T) {
	h := newTestHarness(t)
	agent := h.dialer.RegisterNode("node-1")
	ctx := context.Background()
	appID := "app-sweeper-rb"

	// Baseline live release rel-1.
	if _, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-sw-base",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        appID,
		NodeID:       "node-1",
		PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload(appID, "rel-1", "node-1")),
	}); err != nil {
		t.Fatalf("baseline deploy: %v", err)
	}

	// Seed an orphaned RUNNING workflow that already hit MaxAttempts and crashed in Stage 7.
	expiredAt := time.Now().Add(-1 * time.Second)
	orphaned := orchestrator.Workflow{
		ID:             "wf-sw-orphaned",
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          appID,
		NodeID:         "node-1",
		BuildNodeID:    "node-1",
		Status:         orchestrator.StatusRunning,
		CurrentStage:   orchestrator.StageBootProbe,
		Attempt:        3,
		MaxAttempts:    3,
		LeaseOwner:     "dead-orch",
		LeaseExpiresAt: expiredAt,
		PayloadJSON:    mustDeployPayloadJSON(t, baseDeployPayload(appID, "rel-2", "node-1")),
	}
	if err := h.store.CreateWorkflow(ctx, orphaned); err != nil {
		t.Fatalf("seed orphaned workflow: %v", err)
	}
	stage6Out, _ := json.Marshal(map[string]any{
		"unit_name":         "app-" + appID + "-rel-2.service",
		"staged_nginx_path": "/etc/nginx/conf.d/platform-managed/.staged-" + appID + ".conf",
	})
	_ = h.store.RecordStep(ctx, orchestrator.WorkflowStep{
		WorkflowID: orphaned.ID,
		StageName:  orchestrator.StageProvisionStage,
		Status:     orchestrator.StepSucceeded,
		OutputJSON: stage6Out,
	})

	reclaimed, err := h.orch.Sweeper().SweepOnce(ctx)
	if err != nil {
		t.Fatalf("SweepOnce: %v", err)
	}
	if reclaimed != 1 {
		t.Fatalf("expected 1 reclaimed workflow, got %d", reclaimed)
	}

	// Wait briefly for reclaimed handler goroutine to finish.
	h.orch.Sweeper().Wait()

	finalWf, err := h.store.GetWorkflow(ctx, orphaned.ID)
	if err != nil {
		t.Fatalf("GetWorkflow: %v", err)
	}
	if finalWf.Status != orchestrator.StatusRolledBack {
		t.Fatalf("expected ROLLED_BACK for exhausted post-stage-5 orphaned workflow, got %s", finalWf.Status)
	}
	if agent.CountProcessActions(agentv1.ProcessAction_PROCESS_ACTION_STOP) == 0 {
		t.Fatal("expected compensating rollback to stop staged unit for orphaned workflow")
	}
	if len(h.dlq.Records()) != 1 || h.dlq.Records()[0].WorkflowID != orphaned.ID {
		t.Fatalf("expected exhausted orphaned workflow routed to DLQ, got %+v", h.dlq.Records())
	}
	active, ok, _ := h.store.GetActiveRelease(ctx, appID)
	if !ok || active.ReleaseID != "rel-1" {
		t.Fatalf("expected live release rel-1 preserved, got ok=%v rel=%s", ok, active.ReleaseID)
	}
}

// Compile-time check that grpc.ServerStreamingClient is imported cleanly if needed in tests.
var _ grpc.CallOption

func TestHeartbeatPreventsPrematureSweeperTakeover(t *testing.T) {
	blobs, err := storage.NewLocalFSBlobStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalFSBlobStore: %v", err)
	}
	store := orchestrator.NewMemoryWorkflowStore()
	locker := orchestrator.NewMemoryDistributedLocker(nil)
	dialer := orchestrator.NewMemoryAgentDialer()
	invalidator := orchestrator.NewMemoryCacheInvalidator()
	dlq := orchestrator.NewMemoryDLQPublisher()

	agent := dialer.RegisterNode("node-1")
	agent.OnRunBuild = func(buildCtx context.Context, _ *agentv1.RunBuildRequest) ([]*agentv1.BuildLogChunk, error) {
		// Longer than LeaseTTL (120ms) so lease would expire without active heartbeat renewal.
		select {
		case <-time.After(300 * time.Millisecond):
			return []*agentv1.BuildLogChunk{
				{Stream: "stdout", Data: []byte("long build done\n")},
				{Done: true, ExitCode: 0},
			}, nil
		case <-buildCtx.Done():
			return nil, buildCtx.Err()
		}
	}

	makeCfg := func(id string) orchestrator.Config {
		return orchestrator.Config{
			InstanceID:        id,
			LeaseTTL:          120 * time.Millisecond,
			LockTTL:           120 * time.Millisecond,
			HeartbeatInterval: 25 * time.Millisecond,
			SweepInterval:     25 * time.Millisecond,
			CleanupTimeout:    2 * time.Second,
		}
	}

	orch1, err := orchestrator.New(makeCfg("orch-alive"), orchestrator.Dependencies{
		Store: store, Locker: locker, Dialer: dialer, Blobs: blobs, Invalidator: invalidator, DLQ: dlq,
	})
	if err != nil {
		t.Fatalf("new orch1: %v", err)
	}
	orch2, err := orchestrator.New(makeCfg("orch-standby"), orchestrator.Dependencies{
		Store: store, Locker: locker, Dialer: dialer, Blobs: blobs, Invalidator: invalidator, DLQ: dlq,
	})
	if err != nil {
		t.Fatalf("new orch2: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	sweepCtx, sweepCancel := context.WithCancel(ctx)
	sweepDone := make(chan error, 1)
	go func() {
		sweepDone <- orch2.StartSweeper(sweepCtx)
	}()

	res, err := orch1.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-hb-keepalive",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        "app-hb-keepalive",
		NodeID:       "node-1",
		MaxAttempts:  3,
		PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload("app-hb-keepalive", "rel-1", "node-1")),
	})

	sweepCancel()
	<-sweepDone

	if err != nil {
		t.Fatalf("expected long workflow to finish under heartbeat keepalive, got %v", err)
	}
	if res.Status != orchestrator.StatusSucceeded {
		t.Fatalf("expected SUCCEEDED, got %s", res.Status)
	}
	if res.LeaseOwner != "orch-alive" {
		t.Fatalf("expected orch-alive to retain lease throughout build, got %s", res.LeaseOwner)
	}
	if agent.CountCalls("RunBuild") != 1 {
		t.Fatalf("expected RunBuild called once without standby takeover, got %d", agent.CountCalls("RunBuild"))
	}
}

func TestOrchestratorCircuitBreakerFastFailAndNodeIsolation(t *testing.T) {
	clk := orchestrator.NewFakeClock(time.Date(2026, 12, 29, 14, 0, 0, 0, time.UTC))
	h := newTestHarness(t, func(c *orchestrator.Config) {
		c.Clock = clk
		c.CircuitBreaker = orchestrator.CircuitBreakerConfig{
			FailureThreshold:  2,
			Cooldown:          15 * time.Second,
			SuccessThreshold:  1,
			HalfOpenMaxProbes: 1,
			Clock:             clk,
		}
		c.DefaultMaxAttempts = 1
	})

	badAgent := h.dialer.RegisterNode("node-bad")
	h.dialer.RegisterNode("node-good")

	var failBad atomic.Bool
	failBad.Store(true)
	badAgent.OnGetHostInfo = func(_ context.Context, _ *agentv1.GetHostInfoRequest) (*agentv1.GetHostInfoResponse, error) {
		if failBad.Load() {
			return nil, status.Error(codes.Unavailable, "node-bad down")
		}
		return &agentv1.GetHostInfoResponse{Hostname: "node-bad", DiskFreeBytes: 50 << 30}, nil
	}

	ctx := context.Background()
	// 2 consecutive failures open node-bad's circuit breaker.
	for i := 1; i <= 2; i++ {
		_, _ = h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-cb-trip-" + string(rune('0'+i)),
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        "app-cb-bad",
			NodeID:       "node-bad",
			MaxAttempts:  1,
			PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload("app-cb-bad", "rel-1", "node-bad")),
		})
	}
	if got := h.orch.CircuitBreakers().State("node-bad"); got != orchestrator.CircuitOpen {
		t.Fatalf("expected node-bad breaker OPEN, got %s", got)
	}
	callsBeforeOpen := badAgent.CountCalls("GetHostInfo")

	// Next deploy to node-bad fast-fails with ErrCircuitOpen without hitting agent.
	_, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-cb-fastfail",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        "app-cb-bad",
		NodeID:       "node-bad",
		MaxAttempts:  1,
		PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload("app-cb-bad", "rel-2", "node-bad")),
	})
	if !errors.Is(err, orchestrator.ErrCircuitOpen) {
		t.Fatalf("expected ErrCircuitOpen fast-fail, got %v", err)
	}
	if badAgent.CountCalls("GetHostInfo") != callsBeforeOpen {
		t.Fatalf("expected 0 RPC calls while circuit OPEN, got %d -> %d", callsBeforeOpen, badAgent.CountCalls("GetHostInfo"))
	}

	// Healthy node-good is completely unaffected.
	goodRes, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-cb-good",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        "app-cb-good",
		NodeID:       "node-good",
		MaxAttempts:  1,
		PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload("app-cb-good", "rel-1", "node-good")),
	})
	if err != nil || goodRes.Status != orchestrator.StatusSucceeded {
		t.Fatalf("expected node-good unaffected, got status=%s err=%v", goodRes.Status, err)
	}

	// Recover node-bad and advance clock past cooldown -> HalfOpen -> Closed!
	failBad.Store(false)
	clk.Advance(16 * time.Second)
	recRes, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-cb-recover",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        "app-cb-bad",
		NodeID:       "node-bad",
		MaxAttempts:  1,
		PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload("app-cb-bad", "rel-3", "node-bad")),
	})
	if err != nil || recRes.Status != orchestrator.StatusSucceeded {
		t.Fatalf("expected node-bad recovery after cooldown, got status=%s err=%v", recRes.Status, err)
	}
	if got := h.orch.CircuitBreakers().State("node-bad"); got != orchestrator.CircuitClosed {
		t.Fatalf("expected node-bad breaker CLOSED after recovery, got %s", got)
	}
}
