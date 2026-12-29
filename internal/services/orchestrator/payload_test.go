package orchestrator_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/platform/storage"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
)

type stubHydrator struct {
	deployFn   func(ctx context.Context, wf orchestrator.Workflow, p orchestrator.DeployPayload) (orchestrator.DeployPayload, error)
	rollbackFn func(ctx context.Context, wf orchestrator.Workflow, p orchestrator.RollbackPayload) (orchestrator.RollbackPayload, error)
}

func (s *stubHydrator) HydrateDeployPayload(ctx context.Context, wf orchestrator.Workflow, p orchestrator.DeployPayload) (orchestrator.DeployPayload, error) {
	if s.deployFn != nil {
		return s.deployFn(ctx, wf, p)
	}
	return p, nil
}

func (s *stubHydrator) HydrateRollbackPayload(ctx context.Context, wf orchestrator.Workflow, p orchestrator.RollbackPayload) (orchestrator.RollbackPayload, error) {
	if s.rollbackFn != nil {
		return s.rollbackFn(ctx, wf, p)
	}
	return p, nil
}

func newTestHarnessWithHydrator(t *testing.T, hydrator orchestrator.AppHydrator) *testHarness {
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

	orch, err := orchestrator.New(orchestrator.Config{
		InstanceID:            "orch-hydrator-test",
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
	}, orchestrator.Dependencies{
		Store:       store,
		Locker:      locker,
		Dialer:      dialer,
		Blobs:       blobs,
		Invalidator: invalidator,
		DLQ:         dlq,
		AppHydrator: hydrator,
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

func TestEnvelopeV1UnwrappingForDeployAndRollbackWithHydrator(t *testing.T) {
	ctx := context.Background()
	appID := "app_env_unwrap"
	nodeID := "node-env-1"

	var hydratedSawReleaseID string
	var hydratedSawProbeType agentv1.ProbeType
	var hydratedSawBlobKey string
	var hydratedSawBinaryName string

	hydrator := &stubHydrator{
		deployFn: func(_ context.Context, wf orchestrator.Workflow, p orchestrator.DeployPayload) (orchestrator.DeployPayload, error) {
			hydratedSawReleaseID = p.ReleaseID
			hydratedSawProbeType = p.ReadinessProbe.ProbeType
			hydratedSawBlobKey = p.BlobKey
			hydratedSawBinaryName = p.BinaryName

			if p.ShortID == "" {
				p.ShortID = orchestrator.DeriveShortID(p.AppID)
			}
			if p.ReleaseID == "" {
				p.ReleaseID = wf.ID
			}
			if p.Port == 0 {
				p.Port = 18300
			}
			if len(p.Domains) == 0 {
				p.Domains = []string{"env-unwrap.acme.test"}
			}
			if len(p.ExecStart) == 0 {
				p.ExecStart = []string{"/usr/bin/env", "./demo-bin"}
			}
			p.Env = map[string]string{"DECRYPTED_SECRET": "top-secret-value"}
			return p, nil
		},
		rollbackFn: func(_ context.Context, _ orchestrator.Workflow, p orchestrator.RollbackPayload) (orchestrator.RollbackPayload, error) {
			if len(p.Domains) == 0 {
				p.Domains = []string{"env-unwrap.acme.test"}
			}
			return p, nil
		},
	}

	h := newTestHarnessWithHydrator(t, hydrator)
	agent := h.dialer.RegisterNode(nodeID)

	// Store a binary artifact in LocalFSBlobStore.
	binContent := []byte("#!/bin/sh\necho ok\n")
	sum := sha256.Sum256(binContent)
	sumHex := hex.EncodeToString(sum[:])
	if _, err := h.blobs.Put(ctx, "releases/demo/v1.bin", bytes.NewReader(binContent)); err != nil {
		t.Fatalf("blobs.Put: %v", err)
	}

	var stagedReq *agentv1.StageReleaseRequest
	agent.OnStageRelease = func(_ context.Context, req *agentv1.StageReleaseRequest) (*agentv1.StageReleaseResponse, error) {
		stagedReq = req
		return &agentv1.StageReleaseResponse{
			ReleaseDir:     "/srv/apps/" + req.GetAppId() + "/releases/" + req.GetReleaseId(),
			ArtifactSha256: req.GetExpectedSha256(),
			SizeBytes:      int64(len(req.GetInlineArtifact())),
		}, nil
	}
	var writtenSecrets map[string]string
	agent.OnWriteSecretsFile = func(_ context.Context, req *agentv1.WriteSecretsFileRequest) (*agentv1.WriteSecretsFileResponse, error) {
		writtenSecrets = make(map[string]string, len(req.GetEnv()))
		for k, v := range req.GetEnv() {
			writtenSecrets[k] = v
		}
		return &agentv1.WriteSecretsFileResponse{
			Path:     "/etc/platform/secrets/" + req.GetAppId() + ".env",
			FileMode: 0o640,
			KeyCount: int32(len(req.GetEnv())),
		}, nil
	}
	var probeReq *agentv1.RunHealthProbeRequest
	agent.OnRunHealthProbe = func(_ context.Context, req *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error) {
		probeReq = req
		return &agentv1.RunHealthProbeResponse{Healthy: true, StatusCode: 200}, nil
	}

	// 1. DEPLOY_APP stored inside workflows/repo _v:1 storedPayloadEnvelope.
	deployEnvelope := map[string]any{
		"_v":           1,
		"zone_id":      "zone-1",
		"subzone_id":   "sub-1",
		"submitted_by": "usr-admin",
		"payload": map[string]any{
			"idempotency_key":  "deploy-env-v1",
			"release_id":       "v1",
			"commit_sha":       "deadbeef1234",
			"artifact_blob_id": "releases/demo/v1.bin",
			"artifact_type":    "binary",
			"artifact_sha256":  sumHex,
			"binary_name":      "demo-bin",
			"skip_build":       true,
			"exec_start":       []string{"/usr/bin/env", "./demo-bin"},
			"readiness_probe": map[string]any{
				"probe_type": "tcp",
				"host":       "127.0.0.1",
				"port":       18300,
				"timeout_ms": 500,
			},
		},
	}
	deployRaw, err := json.Marshal(deployEnvelope)
	if err != nil {
		t.Fatalf("marshal deploy envelope: %v", err)
	}

	wf1, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:             "wf_deploy_env_1",
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          appID,
		NodeID:         nodeID,
		IdempotencyKey: "deploy-env-v1",
		MaxAttempts:    3,
		PayloadJSON:    deployRaw,
	})
	if err != nil {
		t.Fatalf("deploy with _v:1 envelope failed: %v", err)
	}
	if wf1.Status != orchestrator.StatusSucceeded {
		t.Fatalf("expected SUCCEEDED, got %s (err=%s)", wf1.Status, wf1.LastError)
	}
	if hydratedSawReleaseID != "v1" || hydratedSawProbeType != agentv1.ProbeType_PROBE_TYPE_TCP ||
		hydratedSawBlobKey != "releases/demo/v1.bin" || hydratedSawBinaryName != "demo-bin" {
		t.Fatalf("unexpected unwrapped deploy fields: rel=%q probe=%v blob=%q bin=%q",
			hydratedSawReleaseID, hydratedSawProbeType, hydratedSawBlobKey, hydratedSawBinaryName)
	}
	if stagedReq == nil || stagedReq.GetSourceType() != agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BINARY ||
		stagedReq.GetArtifactPath() != "/demo-bin" || !bytes.Equal(stagedReq.GetInlineArtifact(), binContent) {
		t.Fatalf("unexpected StageReleaseRequest: %+v", stagedReq)
	}
	if writtenSecrets["DECRYPTED_SECRET"] != "top-secret-value" {
		t.Fatalf("expected hydrated decrypted secret, got %v", writtenSecrets)
	}
	if probeReq == nil || probeReq.GetProbeType() != agentv1.ProbeType_PROBE_TYPE_TCP || probeReq.GetPort() != 18300 {
		t.Fatalf("unexpected RunHealthProbeRequest: %+v", probeReq)
	}
	// Stored workflow PayloadJSON must NEVER be polluted with plaintext secrets.
	storedWf, err := h.store.GetWorkflow(ctx, wf1.ID)
	if err != nil {
		t.Fatalf("GetWorkflow: %v", err)
	}
	if strings.Contains(string(storedWf.PayloadJSON), "top-secret-value") {
		t.Fatal("plaintext secret leaked into stored workflow payload_json!")
	}

	// 2. Deploy v2 so we can manually roll back to v1 via _v:1 enveloped ROLLBACK_APP.
	deployV2Env := map[string]any{
		"_v":           1,
		"zone_id":      "zone-1",
		"submitted_by": "usr-admin",
		"payload": map[string]any{
			"idempotency_key":  "deploy-env-v2",
			"release_id":       "v2",
			"artifact_blob_id": "releases/demo/v1.bin",
			"artifact_type":    "binary",
			"binary_name":      "demo-bin",
			"skip_build":       true,
			"exec_start":       []string{"/usr/bin/env", "./demo-bin"},
		},
	}
	deployV2Raw, _ := json.Marshal(deployV2Env)
	if _, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:             "wf_deploy_env_2",
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          appID,
		NodeID:         nodeID,
		IdempotencyKey: "deploy-env-v2",
		MaxAttempts:    3,
		PayloadJSON:    deployV2Raw,
	}); err != nil {
		t.Fatalf("deploy v2 failed: %v", err)
	}

	// 3. ROLLBACK_APP stored inside workflows/repo _v:1 storedPayloadEnvelope (ONLY target_release_id!).
	rollbackEnvelope := map[string]any{
		"_v":           1,
		"zone_id":      "zone-1",
		"subzone_id":   "sub-1",
		"submitted_by": "usr-admin",
		"payload": map[string]any{
			"idempotency_key":   "rb-env-v1",
			"target_release_id": "v1",
		},
	}
	rollbackRaw, err := json.Marshal(rollbackEnvelope)
	if err != nil {
		t.Fatalf("marshal rollback envelope: %v", err)
	}

	var rollbackUnitReq *agentv1.ApplyServiceUnitRequest
	agent.OnApplyServiceUnit = func(_ context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error) {
		rollbackUnitReq = req
		return &agentv1.ApplyServiceUnitResponse{
			UnitName: req.GetUnitName(),
			UnitPath: "/etc/systemd/system/" + req.GetUnitName(),
		}, nil
	}
	probeReq = nil

	rbWf, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:             "wf_rb_env_1",
		WorkflowType:   orchestrator.WorkflowRollbackApp,
		AppID:          appID,
		NodeID:         nodeID,
		IdempotencyKey: "rb-env-v1",
		MaxAttempts:    3,
		PayloadJSON:    rollbackRaw,
	})
	if err != nil {
		t.Fatalf("rollback with _v:1 envelope failed: %v", err)
	}
	if rbWf.Status != orchestrator.StatusSucceeded {
		t.Fatalf("expected rollback SUCCEEDED, got %s (err=%s)", rbWf.Status, rbWf.LastError)
	}
	// Rollback inherited v1's ExecStart and ReadinessProbe from ReleaseRecord!
	if rollbackUnitReq == nil || len(rollbackUnitReq.GetExecStart()) != 2 || rollbackUnitReq.GetExecStart()[1] != "./demo-bin" {
		t.Fatalf("expected rollback ApplyServiceUnit to inherit v1 ExecStart, got %+v", rollbackUnitReq)
	}
	if probeReq == nil || probeReq.GetProbeType() != agentv1.ProbeType_PROBE_TYPE_TCP || probeReq.GetPort() != 18300 {
		t.Fatalf("expected rollback RunHealthProbe to inherit v1 TCP probe, got %+v", probeReq)
	}
	active, ok, err := h.store.GetActiveRelease(ctx, appID)
	if err != nil || !ok || active.ReleaseID != "v1" {
		t.Fatalf("expected active release v1 after rollback, got ok=%v rel=%q err=%v", ok, active.ReleaseID, err)
	}
}

func TestDynamicReadWritePathsCustomAppsRootDeployAndRollback(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)
	agent := h.dialer.RegisterNode("node-custom-root")

	customAppsRoot := filepath.Join(t.TempDir(), "custom-apps-root")
	appID := "app_customroot1"
	expectedAppDir := filepath.Join(customAppsRoot, appID)
	expectedShared := filepath.Join(expectedAppDir, "shared")
	expectedLogs := filepath.Join(expectedAppDir, "logs")

	// Simulate node-agent running with --apps-root=<customAppsRoot> and enforcing ensureContained!
	agent.OnEnsureAppUser = func(_ context.Context, req *agentv1.EnsureAppUserRequest) (*agentv1.EnsureAppUserResponse, error) {
		appDir := filepath.Join(customAppsRoot, req.GetAppId())
		return &agentv1.EnsureAppUserResponse{
			Username:    "app_" + req.GetShortId(),
			GroupName:   "app_" + req.GetShortId(),
			Uid:         20010,
			Gid:         20010,
			AppDir:      appDir,
			ReleasesDir: filepath.Join(appDir, "releases"),
			SharedDir:   filepath.Join(appDir, "shared"),
			LogsDir:     filepath.Join(appDir, "logs"),
		}, nil
	}
	agent.OnStageRelease = func(_ context.Context, req *agentv1.StageReleaseRequest) (*agentv1.StageReleaseResponse, error) {
		return &agentv1.StageReleaseResponse{
			ReleaseDir:     filepath.Join(customAppsRoot, req.GetAppId(), "releases", req.GetReleaseId()),
			ArtifactSha256: "abc123",
		}, nil
	}

	var capturedRWPaths [][]string
	agent.OnApplyServiceUnit = func(_ context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error) {
		paths := append([]string(nil), req.GetHardening().GetReadWritePaths()...)
		capturedRWPaths = append(capturedRWPaths, paths)
		for _, p := range paths {
			if strings.HasPrefix(p, "/srv/apps") {
				t.Errorf("ReadWritePath %q escaped custom apps root %q into hardcoded /srv/apps", p, customAppsRoot)
			}
			rel, err := filepath.Rel(expectedAppDir, p)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				t.Errorf("ReadWritePath %q escapes appDir %q", p, expectedAppDir)
			}
		}
		return &agentv1.ApplyServiceUnitResponse{
			UnitName: req.GetUnitName(),
			UnitPath: "/etc/systemd/system/" + req.GetUnitName(),
		}, nil
	}

	// Deploy rel-1 and rel-2 (tests Stage 6).
	for _, relID := range []string{"rel-1", "rel-2"} {
		res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
			ID:           "wf-cr-" + relID,
			WorkflowType: orchestrator.WorkflowDeployApp,
			AppID:        appID,
			NodeID:       "node-custom-root",
			PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload(appID, relID, "node-custom-root")),
		})
		if err != nil || res.Status != orchestrator.StatusSucceeded {
			t.Fatalf("deploy %s failed: status=%s err=%v", relID, res.Status, err)
		}
	}

	// Manual rollback to rel-1 (tests Rollback Stage 3).
	rbRes, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-cr-rb-1",
		WorkflowType: orchestrator.WorkflowRollbackApp,
		AppID:        appID,
		NodeID:       "node-custom-root",
		PayloadJSON: mustRollbackPayloadJSON(t, orchestrator.RollbackPayload{
			AppID:           appID,
			ShortID:         "a1b2c3",
			TargetNodeID:    "node-custom-root",
			TargetReleaseID: "rel-1",
			Domains:         []string{"app.acme.test"},
			ExecStart:       []string{"/opt/runtimes/node/22.12.0/bin/node", "dist/server.js"},
		}),
	})
	if err != nil || rbRes.Status != orchestrator.StatusSucceeded {
		t.Fatalf("rollback failed: status=%s err=%v", rbRes.Status, err)
	}

	// All 3 ApplyServiceUnit calls (2 deploys + 1 rollback) MUST use custom shared/logs paths.
	if len(capturedRWPaths) != 3 {
		t.Fatalf("expected 3 ApplyServiceUnit calls, got %d", len(capturedRWPaths))
	}
	for i, paths := range capturedRWPaths {
		if len(paths) != 2 || paths[0] != expectedShared || paths[1] != expectedLogs {
			t.Fatalf("call %d: expected ReadWritePaths [%q, %q], got %v", i, expectedShared, expectedLogs, paths)
		}
	}
}

func TestDynamicReadWritePathsDerivedFromTargetAppDirOnResumeAndFallback(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)
	agent := h.dialer.RegisterNode("node-resume-root")

	customAppsRoot := filepath.Join(t.TempDir(), "resume-apps-root")
	appID := "app_resumeroot1"
	expectedAppDir := filepath.Join(customAppsRoot, appID)

	var gotPaths []string
	agent.OnApplyServiceUnit = func(_ context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error) {
		gotPaths = append([]string(nil), req.GetHardening().GetReadWritePaths()...)
		return &agentv1.ApplyServiceUnitResponse{
			UnitName: req.GetUnitName(),
			UnitPath: "/etc/systemd/system/" + req.GetUnitName(),
		}, nil
	}

	// Seed a workflow checkpointed after Stage 1 with ONLY target_app_dir (no target_shared_dir/target_logs_dir).
	wfID := "wf-resume-derive-1"
	if err := h.store.CreateWorkflow(ctx, orchestrator.Workflow{
		ID:             wfID,
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          appID,
		NodeID:         "node-resume-root",
		Status:         orchestrator.StatusRunning,
		CurrentStage:   orchestrator.StagePrepareRelease,
		LeaseOwner:     "dead-orch",
		LeaseExpiresAt: time.Now().UTC().Add(-time.Minute),
		PayloadJSON:    mustDeployPayloadJSON(t, baseDeployPayload(appID, "rel-1", "node-resume-root")),
	}); err != nil {
		t.Fatalf("CreateWorkflow: %v", err)
	}
	s1Out, _ := json.Marshal(map[string]any{
		"target_node_id":      "node-resume-root",
		"build_node_id":       "node-resume-root",
		"target_uid":          20010,
		"target_gid":          20010,
		"target_username":     "app_a1b2c3",
		"target_group_name":   "app_a1b2c3",
		"target_app_dir":      expectedAppDir,
		"target_releases_dir": filepath.Join(expectedAppDir, "releases"),
		"target_port":         18080,
	})
	if err := h.store.RecordStep(ctx, orchestrator.WorkflowStep{
		WorkflowID: wfID,
		StageName:  orchestrator.StageLockValidate,
		Status:     orchestrator.StepSucceeded,
		Attempt:    1,
		OutputJSON: s1Out,
	}); err != nil {
		t.Fatalf("RecordStep: %v", err)
	}

	res, err := h.orch.ProcessWorkflow(ctx, wfID)
	if err != nil || res.Status != orchestrator.StatusSucceeded {
		t.Fatalf("resumed deploy failed: status=%s err=%v", res.Status, err)
	}
	wantShared := filepath.Join(expectedAppDir, "shared")
	wantLogs := filepath.Join(expectedAppDir, "logs")
	if len(gotPaths) != 2 || gotPaths[0] != wantShared || gotPaths[1] != wantLogs {
		t.Fatalf("expected derived ReadWritePaths [%q, %q], got %v", wantShared, wantLogs, gotPaths)
	}

	// Fallback case: when EnsureAppUser returns empty AppDir/SharedDir/LogsDir, falls back to /srv/apps/<appID>.
	agent.OnEnsureAppUser = func(_ context.Context, req *agentv1.EnsureAppUserRequest) (*agentv1.EnsureAppUserResponse, error) {
		return &agentv1.EnsureAppUserResponse{
			Username:  "app_" + req.GetShortId(),
			GroupName: "app_" + req.GetShortId(),
			Uid:       20011,
			Gid:       20011,
		}, nil
	}
	gotPaths = nil
	res2, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-fallback-root",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        "app_fallbackroot",
		NodeID:       "node-resume-root",
		PayloadJSON:  mustDeployPayloadJSON(t, baseDeployPayload("app_fallbackroot", "rel-1", "node-resume-root")),
	})
	if err != nil || res2.Status != orchestrator.StatusSucceeded {
		t.Fatalf("fallback deploy failed: status=%s err=%v", res2.Status, err)
	}
	if len(gotPaths) != 2 || gotPaths[0] != "/srv/apps/app_fallbackroot/shared" || gotPaths[1] != "/srv/apps/app_fallbackroot/logs" {
		t.Fatalf("expected fallback /srv/apps paths, got %v", gotPaths)
	}
}

func TestDeployPayloadRejectsHostPathTraversalAndEmptyBlob(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)
	agent := h.dialer.RegisterNode("node-sec-1")

	// 1. Cross-tenant / host-file read attempts via artifact_blob_id MUST fail closed with ErrValidation
	// before any node-agent RPC is called.
	maliciousCases := []struct {
		name   string
		blobID string
	}{
		{"host_secrets_file", "/etc/platform/secrets/app_b.env"},
		{"host_shadow_file", "/etc/shadow"},
		{"path_traversal", "../escape"},
		{"nested_traversal", "releases/../secrets/app_b.env"},
	}

	for _, tc := range maliciousCases {
		t.Run(tc.name, func(t *testing.T) {
			envBytes, err := json.Marshal(map[string]any{
				"_v":           1,
				"zone_id":      "zone-1",
				"submitted_by": "usr-tenant-a",
				"payload": map[string]any{
					"idempotency_key":  "idem-" + tc.name,
					"release_id":       "v1",
					"artifact_blob_id": tc.blobID,
					"artifact_type":    "blob",
					"port":             18100,
					"domains":          []string{"a.acme.test"},
				},
			})
			if err != nil {
				t.Fatalf("marshal envelope: %v", err)
			}

			res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
				ID:           "wf-sec-" + tc.name,
				WorkflowType: orchestrator.WorkflowDeployApp,
				AppID:        "app_tenant_a",
				NodeID:       "node-sec-1",
				PayloadJSON:  envBytes,
			})
			if !errors.Is(err, orchestrator.ErrValidation) {
				t.Fatalf("artifact_blob_id=%q: expected ErrValidation, got status=%s err=%v", tc.blobID, res.Status, err)
			}
			if res.Status != orchestrator.StatusFailed {
				t.Fatalf("artifact_blob_id=%q: expected FAILED, got %s", tc.blobID, res.Status)
			}
		})
	}

	if agent.CountCalls("StageRelease") != 0 || agent.CountCalls("EnsureAppUser") != 0 {
		t.Fatalf("malicious artifact_blob_id must never reach node-agent RPCs (StageRelease=%d EnsureAppUser=%d)",
			agent.CountCalls("StageRelease"), agent.CountCalls("EnsureAppUser"))
	}

	// 2. Empty (0-byte) blob with binary_name MUST fail closed in Stage 3 with ErrValidation
	// so node-agent never falls through from empty InlineArtifact to os.ReadFile(ArtifactPath).
	if _, err := h.blobs.Put(ctx, "releases/empty/zero.bin", bytes.NewReader(nil)); err != nil {
		t.Fatalf("blobs.Put empty: %v", err)
	}
	emptyBlobEnv, _ := json.Marshal(map[string]any{
		"_v":           1,
		"zone_id":      "zone-1",
		"submitted_by": "usr-tenant-a",
		"payload": map[string]any{
			"idempotency_key":  "idem-empty-blob",
			"short_id":         "tenant_a",
			"release_id":       "v1",
			"artifact_blob_id": "releases/empty/zero.bin",
			"artifact_type":    "binary",
			"binary_name":      "app",
			"port":             18100,
			"domains":          []string{"a.acme.test"},
			"exec_start":       []string{"/usr/bin/env", "./app"},
		},
	})
	res, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-sec-empty-blob",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        "app_tenant_a",
		NodeID:       "node-sec-1",
		PayloadJSON:  emptyBlobEnv,
	})
	if !errors.Is(err, orchestrator.ErrValidation) {
		t.Fatalf("empty blob: expected ErrValidation, got status=%s err=%v", res.Status, err)
	}
	if agent.CountCalls("StageRelease") != 0 {
		t.Fatalf("empty blob must never invoke StageRelease, got %d calls", agent.CountCalls("StageRelease"))
	}
}
