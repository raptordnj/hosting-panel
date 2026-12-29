package orchestrator_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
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

func TestMigrationPolicyManualOnlySkipsAndAudits(t *testing.T) {
	blobs, err := storage.NewLocalFSBlobStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalFSBlobStore: %v", err)
	}
	store := orchestrator.NewMemoryWorkflowStore()
	locker := orchestrator.NewMemoryDistributedLocker(nil)
	dialer := orchestrator.NewMemoryAgentDialer()
	invalidator := orchestrator.NewMemoryCacheInvalidator()
	dlq := orchestrator.NewMemoryDLQPublisher()
	auditSink := orchestrator.NewMemoryAuditSink()

	agent := dialer.RegisterNode("node-1")
	var buildCommands [][]string
	var cmdMu sync.Mutex
	agent.OnRunBuild = func(_ context.Context, req *agentv1.RunBuildRequest) ([]*agentv1.BuildLogChunk, error) {
		cmdMu.Lock()
		buildCommands = append(buildCommands, append([]string(nil), req.GetCommand()...))
		cmdMu.Unlock()
		return []*agentv1.BuildLogChunk{
			{Stream: "stdout", Data: []byte("ok\n")},
			{Done: true, ExitCode: 0},
		}, nil
	}

	orch, err := orchestrator.New(orchestrator.Config{
		InstanceID:         "orch-mig-manual",
		LeaseTTL:           2 * time.Second,
		LockTTL:            2 * time.Second,
		HeartbeatInterval:  50 * time.Millisecond,
		DefaultMaxAttempts: 3,
	}, orchestrator.Dependencies{
		Store:       store,
		Locker:      locker,
		Dialer:      dialer,
		Blobs:       blobs,
		Invalidator: invalidator,
		DLQ:         dlq,
		AuditSink:   auditSink,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}

	ctx := context.Background()
	p := baseDeployPayload("app-billing-api", "rel-mig-1", "node-1")
	p.ProviderID = "php"
	p.SkipBuild = true // Even when build step is skipped, Stage 4 migration gate MUST run!
	p.BuildCommand = nil
	p.MigrationPolicy = "" // Default MUST be MANUAL_ONLY!
	p.HasPendingMigrations = true
	p.MigrationCommand = []string{"/usr/bin/php", "artisan", "migrate", "--force"}

	res, err := orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-mig-manual-1",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        p.AppID,
		NodeID:       "node-1",
		BuildNodeID:  "node-1",
		MaxAttempts:  3,
		PayloadJSON:  mustDeployPayloadJSON(t, p),
	})
	if err != nil || res.Status != orchestrator.StatusSucceeded {
		t.Fatalf("deploy with MANUAL_ONLY pending migrations failed: status=%s err=%v lastErr=%s", res.Status, err, res.LastError)
	}

	// Migration command MUST NEVER be executed under MANUAL_ONLY!
	cmdMu.Lock()
	ranCmds := append([][]string(nil), buildCommands...)
	cmdMu.Unlock()
	for _, cmd := range ranCmds {
		if strings.Contains(strings.Join(cmd, " "), "migrate") {
			t.Fatalf("SECURITY VIOLATION: MigrationCommand executed under MANUAL_ONLY policy: %v", cmd)
		}
	}
	if len(ranCmds) != 0 {
		t.Fatalf("expected 0 RunBuild calls (SkipBuild=true + MANUAL_ONLY), got %v", ranCmds)
	}

	// Stage 4 step output JSON MUST record "migrations skipped by policy".
	steps, err := store.ListSteps(ctx, res.ID)
	if err != nil {
		t.Fatalf("ListSteps: %v", err)
	}
	var stage4Found bool
	for _, st := range steps {
		if st.StageName == orchestrator.StageBuild {
			stage4Found = true
			if !strings.Contains(string(st.OutputJSON), "migrations skipped by policy") {
				t.Fatalf("Stage 4 OutputJSON missing %q: %s", "migrations skipped by policy", string(st.OutputJSON))
			}
		}
	}
	if !stage4Found {
		t.Fatal("missing Stage 4 BUILD step")
	}

	// AuditSink MUST have recorded deployment.migration_skipped with "migrations skipped by policy".
	events := auditSink.Events()
	if len(events) != 1 {
		t.Fatalf("expected 1 AuditEvent, got %d: %+v", len(events), events)
	}
	if events[0].Action != "deployment.migration_skipped" ||
		events[0].Detail != "migrations skipped by policy" ||
		events[0].AppID != p.AppID ||
		events[0].WorkflowID != res.ID {
		t.Fatalf("unexpected AuditEvent: %+v", events[0])
	}

	// ReleaseRecord MUST NOT mark IrreversibleMigrationRan = true when skipped.
	active, ok, err := store.GetActiveRelease(ctx, p.AppID)
	if err != nil || !ok {
		t.Fatalf("GetActiveRelease: ok=%v err=%v", ok, err)
	}
	if active.IrreversibleMigrationRan {
		t.Fatal("expected IrreversibleMigrationRan=false when migrations were skipped")
	}

	// Verify shell invocations, env wrapper bypasses, control chars, and whitespace binaries are rejected fail-closed.
	bypassCmds := [][]string{
		{"sh", "-c", "php artisan migrate --force"},
		{"sh", "-ceu", "id"},
		{"bash", "-xc", "id"},
		{"/bin/ksh", "-c", "id"},
		{"busybox", "sh", "-c", "id"},
		{"sh", "/tmp/x.sh"},
		{"/bin/ASH", "/tmp/x.sh"},
		{"/usr/bin/env", "bash", "-c", "python manage.py migrate"},
		{"env", "-S", "sh -c id"},
		{"env", "-u", "FOO", "sh", "-c", "id"},
		{"env", "env", "sh", "-c", "id"},
		{"env", "--", "FOO=bar", "dash", "-c", "id"},
		{"env", "-u"},
		{"env", "--unknown-flag", "/usr/bin/php"},
		{"/usr/bin/php", "artisan\x07migrate"},
		{"/usr/bin/php", "artisan\x7f"},
		{" /usr/bin/php", "artisan"},
	}
	for _, badCmd := range bypassCmds {
		if err := orchestrator.ValidateMigrationCommand(badCmd); !errors.Is(err, orchestrator.ErrValidation) {
			t.Fatalf("ValidateMigrationCommand(%q) expected ErrValidation, got %v", badCmd, err)
		}
		badBuild := baseDeployPayload("app-val-cmd", "rel-bad-1", "node-1")
		badBuild.BuildCommand = badCmd
		if err := badBuild.Validate(); !errors.Is(err, orchestrator.ErrValidation) {
			t.Fatalf("DeployPayload.Validate(BuildCommand=%q) expected ErrValidation, got %v", badCmd, err)
		}
		badExec := baseDeployPayload("app-val-cmd", "rel-bad-2", "node-1")
		badExec.ExecStart = badCmd
		if err := badExec.Validate(); !errors.Is(err, orchestrator.ErrValidation) {
			t.Fatalf("DeployPayload.Validate(ExecStart=%q) expected ErrValidation, got %v", badCmd, err)
		}
	}
}

func TestRollbackAcrossIrreversibleMigrationEmitsWarning(t *testing.T) {
	h := newTestHarness(t)
	agent := h.dialer.RegisterNode("node-1")

	var ranCommands [][]string
	var cmdMu sync.Mutex
	agent.OnRunBuild = func(_ context.Context, req *agentv1.RunBuildRequest) ([]*agentv1.BuildLogChunk, error) {
		cmdMu.Lock()
		ranCommands = append(ranCommands, append([]string(nil), req.GetCommand()...))
		cmdMu.Unlock()
		return []*agentv1.BuildLogChunk{
			{Stream: "stdout", Data: []byte("ok\n")},
			{Done: true, ExitCode: 0},
		}, nil
	}

	ctx := context.Background()
	appID := "app-mig-rollback"

	// Deploy rel-1 (no migration).
	p1 := baseDeployPayload(appID, "rel-1", "node-1")
	p1.MigrationPolicy = orchestrator.MigrationPolicyManualOnly
	if res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID: "wf-rbm-1", WorkflowType: orchestrator.WorkflowDeployApp, AppID: appID, NodeID: "node-1",
		PayloadJSON: mustDeployPayloadJSON(t, p1),
	}); err != nil || res.Status != orchestrator.StatusSucceeded {
		t.Fatalf("deploy rel-1 failed: status=%s err=%v", res.Status, err)
	}

	// Deploy rel-2 with AUTO_WITH_SNAPSHOT and pending migration -> MUST run argv-only MigrationCommand & mark IrreversibleMigrationRan=true!
	p2 := baseDeployPayload(appID, "rel-2", "node-1")
	p2.MigrationPolicy = orchestrator.MigrationPolicyAutoWithSnapshot
	p2.HasPendingMigrations = true
	p2.MigrationCommand = []string{"/usr/bin/php", "artisan", "migrate", "--force"}
	if res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID: "wf-rbm-2", WorkflowType: orchestrator.WorkflowDeployApp, AppID: appID, NodeID: "node-1",
		PayloadJSON: mustDeployPayloadJSON(t, p2),
	}); err != nil || res.Status != orchestrator.StatusSucceeded {
		t.Fatalf("deploy rel-2 failed: status=%s err=%v lastErr=%s", res.Status, err, res.LastError)
	}

	rel2, ok, err := h.store.GetRelease(ctx, appID, "rel-2")
	if err != nil || !ok || !rel2.IrreversibleMigrationRan {
		t.Fatalf("expected rel-2 IrreversibleMigrationRan=true, got ok=%v rec=%+v err=%v", ok, rel2, err)
	}

	// Confirm migration command actually ran argv-only.
	cmdMu.Lock()
	foundMigrate := false
	for _, cmd := range ranCommands {
		if len(cmd) == 4 && cmd[0] == "/usr/bin/php" && cmd[1] == "artisan" && cmd[2] == "migrate" && cmd[3] == "--force" {
			foundMigrate = true
		}
	}
	cmdMu.Unlock()
	if !foundMigrate {
		t.Fatalf("expected argv-only migration command executed in Stage 4, saw: %v", ranCommands)
	}

	// Deploy rel-3 (no migration) on top of rel-2.
	p3 := baseDeployPayload(appID, "rel-3", "node-1")
	p3.MigrationPolicy = orchestrator.MigrationPolicyManualOnly
	if res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID: "wf-rbm-3", WorkflowType: orchestrator.WorkflowDeployApp, AppID: appID, NodeID: "node-1",
		PayloadJSON: mustDeployPayloadJSON(t, p3),
	}); err != nil || res.Status != orchestrator.StatusSucceeded {
		t.Fatalf("deploy rel-3 failed: status=%s err=%v", res.Status, err)
	}

	// Rollback from rel-3 -> rel-2 does NOT cross any migration newer than rel-2 -> NO warning!
	rbNoWarn, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID: "wf-rbm-nowarn", WorkflowType: orchestrator.WorkflowRollbackApp, AppID: appID, NodeID: "node-1",
		PayloadJSON: mustRollbackPayloadJSON(t, orchestrator.RollbackPayload{
			AppID: appID, ShortID: "a1b2c3", TargetNodeID: "node-1", TargetReleaseID: "rel-2",
			Domains: []string{"app.acme.test"},
		}),
	})
	if err != nil || rbNoWarn.Status != orchestrator.StatusSucceeded {
		t.Fatalf("rollback rel-3 -> rel-2 failed: status=%s err=%v", rbNoWarn.Status, err)
	}
	if rbNoWarn.IrreversibleMigrationWarning != "" {
		t.Fatalf("rollback rel-3 -> rel-2 should not emit migration warning, got %q", rbNoWarn.IrreversibleMigrationWarning)
	}

	// Rollback from rel-2 -> rel-1 crosses rel-2 (which ran irreversible migration!) -> MUST succeed AND emit explicit warning listing rel-2!
	rbWarn, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID: "wf-rbm-warn", WorkflowType: orchestrator.WorkflowRollbackApp, AppID: appID, NodeID: "node-1",
		PayloadJSON: mustRollbackPayloadJSON(t, orchestrator.RollbackPayload{
			AppID: appID, ShortID: "a1b2c3", TargetNodeID: "node-1", TargetReleaseID: "rel-1",
			Domains: []string{"app.acme.test"},
		}),
	})
	if err != nil || rbWarn.Status != orchestrator.StatusSucceeded {
		t.Fatalf("rollback rel-2 -> rel-1 failed: status=%s err=%v lastErr=%s", rbWarn.Status, err, rbWarn.LastError)
	}

	active, ok, _ := h.store.GetActiveRelease(ctx, appID)
	if !ok || active.ReleaseID != "rel-1" {
		t.Fatalf("expected active release rel-1 after rollback, got ok=%v rel=%s", ok, active.ReleaseID)
	}
	if rbWarn.IrreversibleMigrationWarning == "" || !strings.Contains(rbWarn.IrreversibleMigrationWarning, "rel-2") {
		t.Fatalf("expected Workflow.IrreversibleMigrationWarning listing rel-2, got %q", rbWarn.IrreversibleMigrationWarning)
	}
	if wm, ok := rbWarn.ResultMetadata["irreversible_migration_warning"].(string); !ok || !strings.Contains(wm, "rel-2") {
		t.Fatalf("expected Workflow.ResultMetadata[irreversible_migration_warning] listing rel-2, got %+v", rbWarn.ResultMetadata)
	}

	// Verify rollback step OutputJSON also contains the warning listing rel-2.
	steps, err := h.store.ListSteps(ctx, rbWarn.ID)
	if err != nil {
		t.Fatalf("ListSteps rollback: %v", err)
	}
	var stepWarnFound bool
	for _, st := range steps {
		if st.StageName == orchestrator.StageRollbackFinalize {
			var out map[string]any
			if err := json.Unmarshal(st.OutputJSON, &out); err != nil {
				t.Fatalf("unmarshal StageRollbackFinalize OutputJSON: %v", err)
			}
			if w, ok := out["irreversible_migration_warning"].(string); ok && strings.Contains(w, "rel-2") {
				stepWarnFound = true
			}
		}
	}
	if !stepWarnFound {
		t.Fatalf("StageRollbackFinalize OutputJSON missing irreversible_migration_warning listing rel-2; steps=%+v", steps)
	}
}

func reserveManagedTCPPort(t *testing.T, exclude int32) int32 {
	t.Helper()
	for port := int32(28000); port < 48000; port++ {
		if port == exclude {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			_ = ln.Close()
			return port
		}
	}
	t.Fatal("failed to find free managed port in [28000, 48000)")
	return 0
}

func TestBlueGreenAlternatePortCutoverZero5xxUnderLiveLoad(t *testing.T) {
	h := newTestHarness(t)
	agent := h.dialer.RegisterNode("node-bg-1")

	portA := reserveManagedTCPPort(t, 0)
	portB := reserveManagedTCPPort(t, portA)

	// Real local switching reverse proxy simulating Nginx atomic reload cutover
	// with per-backend in-flight drain synchronization (mirroring Nginx worker drain).
	type routedBackend struct {
		proxy *httputil.ReverseProxy
		wg    sync.WaitGroup
	}
	var (
		routeMu       sync.RWMutex
		activeBackend *routedBackend
	)
	newRoutedBackend := func(port int32) (*routedBackend, error) {
		u, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
		if err != nil {
			return nil, err
		}
		rp := &httputil.ReverseProxy{
			Rewrite: func(r *httputil.ProxyRequest) {
				r.SetURL(u)
			},
			Transport: &http.Transport{
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     5 * time.Second,
			},
		}
		return &routedBackend{proxy: rp}, nil
	}
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		routeMu.RLock()
		be := activeBackend
		if be != nil {
			be.wg.Add(1)
		}
		routeMu.RUnlock()
		if be == nil {
			http.Error(w, "no active backend", http.StatusServiceUnavailable)
			return
		}
		defer be.wg.Done()
		be.proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(proxySrv.Close)

	type unitRuntime struct {
		srv  *http.Server
		port int32
	}
	var (
		unitMu       sync.Mutex
		stagedPorts  = map[string]int32{} // releaseID -> port
		unitPorts    = map[string]int32{} // unitName -> port
		runningUnits = map[string]*unitRuntime{}
		drainedUnits []string
		stoppedUnits []string
	)
	t.Cleanup(func() {
		unitMu.Lock()
		defer unitMu.Unlock()
		for _, u := range runningUnits {
			sdCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = u.srv.Shutdown(sdCtx)
			cancel()
		}
	})

	agent.OnApplyServiceUnit = func(_ context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error) {
		unitMu.Lock()
		unitPorts[req.GetUnitName()] = req.GetPort()
		unitMu.Unlock()
		return &agentv1.ApplyServiceUnitResponse{
			UnitName:    req.GetUnitName(),
			UnitPath:    "/etc/systemd/system/" + req.GetUnitName(),
			ActiveState: "inactive",
		}, nil
	}

	agent.OnStageAndValidateNginx = func(_ context.Context, req *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error) {
		unitMu.Lock()
		stagedPorts[req.GetReleaseId()] = req.GetUpstream().GetPort()
		unitMu.Unlock()
		return &agentv1.StageAndValidateNginxResponse{
			StagedPath:       "/etc/nginx/conf.d/platform-managed/.staged-" + req.GetAppId() + "-" + req.GetReleaseId() + ".conf",
			ConfigSha256:     "sha-" + req.GetReleaseId(),
			Valid:            true,
			ValidationOutput: "syntax is ok",
		}, nil
	}

	agent.OnManageProcess = func(_ context.Context, req *agentv1.ManageProcessRequest) (*agentv1.ManageProcessResponse, error) {
		unitName := req.GetUnitName()
		switch req.GetAction() {
		case agentv1.ProcessAction_PROCESS_ACTION_START:
			unitMu.Lock()
			port := unitPorts[unitName]
			_, already := runningUnits[unitName]
			unitMu.Unlock()
			if !already {
				ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
				if err != nil {
					return nil, fmt.Errorf("listen %s on %d: %w", unitName, port, err)
				}
				mux := http.NewServeMux()
				isBad := strings.Contains(unitName, "v3-bad")
				label := "v1"
				if strings.Contains(unitName, "-v2.") {
					label = "v2"
				} else if isBad {
					label = "v3-bad"
				}
				mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
					if isBad {
						w.WriteHeader(http.StatusServiceUnavailable)
						_, _ = w.Write([]byte("unhealthy"))
						return
					}
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("ok:" + label))
				})
				mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
					if isBad {
						w.WriteHeader(http.StatusInternalServerError)
						_, _ = w.Write([]byte("broken:" + label))
						return
					}
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("release=" + label))
				})
				srv := &http.Server{Handler: mux}
				go func() { _ = srv.Serve(ln) }()
				unitMu.Lock()
				runningUnits[unitName] = &unitRuntime{srv: srv, port: port}
				unitMu.Unlock()
			}
			return &agentv1.ManageProcessResponse{
				UnitName:    unitName,
				Status:      agentv1.ProcessStatus_PROCESS_STATUS_ACTIVE,
				ActiveState: "active",
			}, nil

		case agentv1.ProcessAction_PROCESS_ACTION_STOP:
			unitMu.Lock()
			u := runningUnits[unitName]
			delete(runningUnits, unitName)
			stoppedUnits = append(stoppedUnits, unitName)
			unitMu.Unlock()
			if u != nil {
				sdCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = u.srv.Shutdown(sdCtx)
				cancel()
			}
			return &agentv1.ManageProcessResponse{
				UnitName:    unitName,
				Status:      agentv1.ProcessStatus_PROCESS_STATUS_INACTIVE,
				ActiveState: "inactive",
			}, nil
		}
		return &agentv1.ManageProcessResponse{UnitName: unitName, ActiveState: "active"}, nil
	}

	probeClient := &http.Client{Timeout: time.Second}
	agent.OnRunHealthProbe = func(probeCtx context.Context, req *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error) {
		probeURL := fmt.Sprintf("http://%s:%d%s", req.GetHost(), req.GetPort(), req.GetPath())
		httpReq, err := http.NewRequestWithContext(probeCtx, http.MethodGet, probeURL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := probeClient.Do(httpReq)
		if err != nil {
			return &agentv1.RunHealthProbeResponse{Healthy: false, StatusCode: 0, Message: err.Error()}, nil
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		expected := req.GetExpectedStatusCode()
		if expected == 0 {
			expected = http.StatusOK
		}
		return &agentv1.RunHealthProbeResponse{
			Healthy:    resp.StatusCode == int(expected),
			StatusCode: int32(resp.StatusCode),
			LatencyMs:  1,
			Message:    string(body),
		}, nil
	}

	agent.OnAtomicCutover = func(_ context.Context, req *agentv1.AtomicCutoverRequest) (*agentv1.AtomicCutoverResponse, error) {
		unitMu.Lock()
		newPort := stagedPorts[req.GetReleaseId()]
		prevUnit := req.GetPreviousUnitName()
		prevRuntime := runningUnits[prevUnit]
		unitMu.Unlock()

		// 1. Atomically switch reverse proxy to new alternate port BEFORE draining old unit!
		nextBackend, err := newRoutedBackend(newPort)
		if err != nil {
			return nil, err
		}
		routeMu.Lock()
		oldBackend := activeBackend
		activeBackend = nextBackend
		routeMu.Unlock()

		// 2. Wait for in-flight requests on old backend, then gracefully drain previous unit.
		if oldBackend != nil {
			oldBackend.wg.Wait()
		}
		if prevUnit != "" && prevRuntime != nil {
			sdCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = prevRuntime.srv.Shutdown(sdCtx)
			cancel()
			unitMu.Lock()
			delete(runningUnits, prevUnit)
			drainedUnits = append(drainedUnits, prevUnit)
			unitMu.Unlock()
		}

		return &agentv1.AtomicCutoverResponse{
			ActiveReleaseDir:       req.GetTargetReleaseDir(),
			NginxConfigPath:        "/etc/nginx/conf.d/platform-managed/" + req.GetAppId() + ".conf",
			CutoverCompletedUnixMs: time.Now().UnixMilli(),
		}, nil
	}

	ctx := context.Background()
	appID := "app-bg-zero5xx"
	makeBGPayload := func(relID string) orchestrator.DeployPayload {
		p := baseDeployPayload(appID, relID, "node-bg-1")
		p.SkipBuild = true
		p.BuildCommand = nil
		p.Port = portA
		p.AlternatePort = portB
		return p
	}

	// 1. Deploy v1 -> boots on Port A and sets initial proxy backend.
	res1, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID: "wf-bg-v1", WorkflowType: orchestrator.WorkflowDeployApp, AppID: appID, NodeID: "node-bg-1",
		PayloadJSON: mustDeployPayloadJSON(t, makeBGPayload("v1")),
	})
	if err != nil || res1.Status != orchestrator.StatusSucceeded {
		t.Fatalf("deploy v1 failed: status=%s err=%v lastErr=%s", res1.Status, err, res1.LastError)
	}
	rel1, ok, _ := h.store.GetActiveRelease(ctx, appID)
	if !ok || rel1.Port != portA {
		t.Fatalf("expected v1 active on portA %d, got ok=%v port=%d", portA, ok, rel1.Port)
	}

	// 2. Start continuous concurrent HTTP pollers hitting the switching reverse proxy.
	var (
		totalReqs     atomic.Int64
		status5xx     atomic.Int64
		transportErrs atomic.Int64
		v1Hits        atomic.Int64
		v2Hits        atomic.Int64
		v3Hits        atomic.Int64
	)
	pollCtx, stopPolling := context.WithCancel(ctx)
	var pollWG sync.WaitGroup
	for i := 0; i < 4; i++ {
		pollWG.Add(1)
		go func() {
			defer pollWG.Done()
			cli := &http.Client{Timeout: 2 * time.Second}
			for pollCtx.Err() == nil {
				req, _ := http.NewRequestWithContext(pollCtx, http.MethodGet, proxySrv.URL+"/", nil)
				resp, err := cli.Do(req)
				if err != nil {
					if pollCtx.Err() != nil {
						return
					}
					transportErrs.Add(1)
					continue
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				totalReqs.Add(1)
				if resp.StatusCode >= 500 {
					status5xx.Add(1)
				}
				switch string(body) {
				case "release=v1":
					v1Hits.Add(1)
				case "release=v2":
					v2Hits.Add(1)
				case "release=v3-bad":
					v3Hits.Add(1)
				}
				time.Sleep(2 * time.Millisecond)
			}
		}()
	}

	// Let pollers observe live v1 traffic first.
	deadline := time.Now().Add(2 * time.Second)
	for v1Hits.Load() < 5 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	// 3. Deploy v2 -> MUST select AlternatePort B, probe healthy, cut over atomically, and drain v1 with 0 5xx!
	res2, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID: "wf-bg-v2", WorkflowType: orchestrator.WorkflowDeployApp, AppID: appID, NodeID: "node-bg-1",
		PayloadJSON: mustDeployPayloadJSON(t, makeBGPayload("v2")),
	})
	if err != nil || res2.Status != orchestrator.StatusSucceeded {
		stopPolling()
		pollWG.Wait()
		t.Fatalf("deploy v2 failed: status=%s err=%v lastErr=%s", res2.Status, err, res2.LastError)
	}
	rel2, ok, _ := h.store.GetActiveRelease(ctx, appID)
	if !ok || rel2.ReleaseID != "v2" || rel2.Port != portB {
		stopPolling()
		pollWG.Wait()
		t.Fatalf("expected v2 active on AlternatePort %d, got ok=%v rel=%s port=%d", portB, ok, rel2.ReleaseID, rel2.Port)
	}

	// Let pollers confirm traffic switched cleanly to v2.
	deadline = time.Now().Add(2 * time.Second)
	for v2Hits.Load() < 5 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	// 4. Deploy broken v3-bad -> fails Stage 7 readiness probe -> MUST roll back cleanly, stop v3-bad, keep serving v2 with 0 5xx!
	res3, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID: "wf-bg-v3-bad", WorkflowType: orchestrator.WorkflowDeployApp, AppID: appID, NodeID: "node-bg-1",
		PayloadJSON: mustDeployPayloadJSON(t, makeBGPayload("v3-bad")),
	})
	if err == nil || res3.Status != orchestrator.StatusRolledBack {
		stopPolling()
		pollWG.Wait()
		t.Fatalf("expected v3-bad to fail Stage 7 and ROLLED_BACK, got status=%s err=%v", res3.Status, err)
	}

	// Keep polling briefly post-rollback to verify v2 remains live and serving cleanly.
	v2BeforePost := v2Hits.Load()
	deadline = time.Now().Add(2 * time.Second)
	for v2Hits.Load() < v2BeforePost+5 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	stopPolling()
	pollWG.Wait()

	// Final assertions.
	if status5xx.Load() != 0 {
		t.Fatalf("expected 0 HTTP 5xx during blue/green cutover and rollback, got %d (total=%d)", status5xx.Load(), totalReqs.Load())
	}
	if transportErrs.Load() != 0 {
		t.Fatalf("expected 0 HTTP transport errors during blue/green cutover and rollback, got %d", transportErrs.Load())
	}
	if v1Hits.Load() == 0 || v2Hits.Load() == 0 || v3Hits.Load() != 0 {
		t.Fatalf("unexpected release traffic distribution: v1=%d v2=%d v3=%d", v1Hits.Load(), v2Hits.Load(), v3Hits.Load())
	}

	activeAfter, ok, _ := h.store.GetActiveRelease(ctx, appID)
	if !ok || activeAfter.ReleaseID != "v2" {
		t.Fatalf("expected v2 preserved as active release after v3-bad rollback, got ok=%v rel=%s", ok, activeAfter.ReleaseID)
	}

	unitMu.Lock()
	drained := append([]string(nil), drainedUnits...)
	stopped := append([]string(nil), stoppedUnits...)
	unitMu.Unlock()

	v1Drained := false
	for _, u := range drained {
		if strings.Contains(u, "-v1.") {
			v1Drained = true
		}
	}
	if !v1Drained {
		t.Fatalf("expected old v1 unit to be drained during v2 cutover, drained=%v", drained)
	}
	v3Stopped := false
	for _, u := range stopped {
		if strings.Contains(u, "v3-bad") {
			v3Stopped = true
		}
	}
	if !v3Stopped {
		t.Fatalf("expected broken v3-bad unit stopped during Stage 7 rollback, stopped=%v", stopped)
	}
}
