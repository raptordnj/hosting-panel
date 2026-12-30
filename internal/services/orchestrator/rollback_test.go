package orchestrator_test

import (
	"context"
	"sync/atomic"
	"testing"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
)

func TestRollbackCutoverStartupGracePollingToleratesColdStart(t *testing.T) {
	h := newTestHarness(t)
	agent := h.dialer.RegisterNode("node-1")
	ctx := context.Background()
	appID := "app-rb-grace"

	// Seed rel-1 (target) and rel-2 (active) via real deploy workflows.
	p1 := baseDeployPayload(appID, "rel-1", "node-1")
	p1.Env["SECRET_VER"] = "v1"
	if _, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-grace-r1",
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
		ID:           "wf-grace-r2",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        appID,
		NodeID:       "node-1",
		PayloadJSON:  mustDeployPayloadJSON(t, p2),
	}); err != nil {
		t.Fatalf("deploy rel-2: %v", err)
	}

	// Simulate brief cold start during ROLLBACK_CUTOVER: 2 connection refused probes (status=0), then 200 OK.
	var probeCalls atomic.Int32
	agent.OnRunHealthProbe = func(_ context.Context, _ *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error) {
		n := probeCalls.Add(1)
		if n <= 2 {
			return &agentv1.RunHealthProbeResponse{
				Healthy:    false,
				StatusCode: 0,
				Message:    "dial tcp 127.0.0.1:10001: connect: connection refused",
			}, nil
		}
		return &agentv1.RunHealthProbeResponse{
			Healthy:    true,
			StatusCode: 200,
			LatencyMs:  5,
			Message:    "ok",
		}, nil
	}

	rbWf := orchestrator.Workflow{
		ID:           "wf-grace-rb",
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
				TimeoutMS:          5000,
			},
		}),
	}

	res, err := h.orch.SubmitAndRun(ctx, rbWf)
	if err != nil {
		t.Fatalf("rollback workflow failed during cold-start grace window: %v", err)
	}
	if res.Status != orchestrator.StatusSucceeded {
		t.Fatalf("expected SUCCEEDED, got %s (lastErr=%q)", res.Status, res.LastError)
	}
	if got := probeCalls.Load(); got != 3 {
		t.Fatalf("expected 3 health probe attempts (2 refused + 1 ok), got %d", got)
	}
	active, ok, err := h.store.GetActiveRelease(ctx, appID)
	if err != nil || !ok || active.ReleaseID != "rel-1" {
		t.Fatalf("expected active release rel-1 after rollback, got ok=%v rel=%s err=%v", ok, active.ReleaseID, err)
	}
}

func TestRollbackCutoverFailsFastOnNonZeroUnhealthyHTTPStatus(t *testing.T) {
	h := newTestHarness(t)
	agent := h.dialer.RegisterNode("node-1")
	ctx := context.Background()
	appID := "app-rb-500"

	p1 := baseDeployPayload(appID, "rel-1", "node-1")
	if _, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-500-r1",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        appID,
		NodeID:       "node-1",
		PayloadJSON:  mustDeployPayloadJSON(t, p1),
	}); err != nil {
		t.Fatalf("deploy rel-1: %v", err)
	}

	p2 := baseDeployPayload(appID, "rel-2", "node-1")
	if _, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-500-r2",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        appID,
		NodeID:       "node-1",
		PayloadJSON:  mustDeployPayloadJSON(t, p2),
	}); err != nil {
		t.Fatalf("deploy rel-2: %v", err)
	}

	var probeCalls atomic.Int32
	agent.OnRunHealthProbe = func(_ context.Context, _ *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error) {
		probeCalls.Add(1)
		return &agentv1.RunHealthProbeResponse{
			Healthy:    false,
			StatusCode: 500,
			Message:    "internal server error",
		}, nil
	}

	_, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-500-rb",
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
				TimeoutMS:          5000,
			},
		}),
	})
	if err == nil {
		t.Fatal("expected rollback to fail on HTTP 500 readiness probe")
	}
	if got := probeCalls.Load(); got != 1 {
		t.Fatalf("expected immediate fail-fast (1 probe call) on HTTP 500, got %d", got)
	}
}

func TestBlueGreenSecretsStripPortWhenTargetPortManaged(t *testing.T) {
	h := newTestHarness(t)
	agent := h.dialer.RegisterNode("node-1")
	ctx := context.Background()
	appID := "app-bg-port"

	var writtenEnvs []map[string]string
	var appliedPorts []int32
	agent.OnWriteSecretsFile = func(_ context.Context, req *agentv1.WriteSecretsFileRequest) (*agentv1.WriteSecretsFileResponse, error) {
		cp := make(map[string]string, len(req.GetEnv()))
		for k, v := range req.GetEnv() {
			cp[k] = v
		}
		writtenEnvs = append(writtenEnvs, cp)
		return &agentv1.WriteSecretsFileResponse{
			Path:     "/etc/platform/secrets/" + req.GetAppId() + ".env",
			FileMode: 0o640,
			KeyCount: int32(len(req.GetEnv())),
		}, nil
	}
	agent.OnApplyServiceUnit = func(_ context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error) {
		appliedPorts = append(appliedPorts, req.GetPort())
		return &agentv1.ApplyServiceUnitResponse{
			UnitName: req.GetUnitName(),
			UnitPath: "/etc/systemd/system/" + req.GetUnitName(),
		}, nil
	}

	// Deploy rel-1 on port 10001 with stale PORT=10001 inside Env.
	p1 := baseDeployPayload(appID, "rel-1", "node-1")
	p1.Port = 10001
	p1.AlternatePort = 10002
	p1.Env = map[string]string{"PORT": "10001", "APP_ENV": "prod", "VER": "v1"}
	if _, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-bg-r1",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        appID,
		NodeID:       "node-1",
		PayloadJSON:  mustDeployPayloadJSON(t, p1),
	}); err != nil {
		t.Fatalf("deploy rel-1: %v", err)
	}

	// Deploy rel-2 blue/green on AlternatePort 10002 while Env still carries PORT=10001.
	p2 := baseDeployPayload(appID, "rel-2", "node-1")
	p2.Port = 10001
	p2.AlternatePort = 10002
	p2.Env = map[string]string{"PORT": "10001", "APP_ENV": "prod", "VER": "v2"}
	if _, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-bg-r2",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        appID,
		NodeID:       "node-1",
		PayloadJSON:  mustDeployPayloadJSON(t, p2),
	}); err != nil {
		t.Fatalf("deploy rel-2: %v", err)
	}

	// Roll back to rel-1 (Port 10001).
	if _, err := h.orch.SubmitAndRun(ctx, orchestrator.Workflow{
		ID:           "wf-bg-rb",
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
	}); err != nil {
		t.Fatalf("rollback rel-1: %v", err)
	}

	if len(writtenEnvs) != 3 {
		t.Fatalf("expected 3 WriteSecretsFile calls, got %d", len(writtenEnvs))
	}
	for i, env := range writtenEnvs {
		if _, leaked := env["PORT"]; leaked {
			t.Fatalf("WriteSecretsFile call %d leaked PORT into app.env (would override Environment=PORT= under systemd.exec(5)): %+v", i, env)
		}
		if env["APP_ENV"] != "prod" {
			t.Fatalf("WriteSecretsFile call %d dropped APP_ENV: %+v", i, env)
		}
	}
	if len(appliedPorts) != 3 || appliedPorts[0] != 10001 || appliedPorts[1] != 10002 || appliedPorts[2] != 10001 {
		t.Fatalf("unexpected ApplyServiceUnit ports: got %v, want [10001 10002 10001]", appliedPorts)
	}
}
