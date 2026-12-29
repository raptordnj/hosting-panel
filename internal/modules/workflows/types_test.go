package workflows_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	wfhttp "github.com/hosting-panel/hosting-panel/internal/modules/workflows/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

func TestDeployRequestExtendedFieldsAndReadinessProbeDecoding(t *testing.T) {
	svc, _, enq := setupWorkflowService()
	mux := http.NewServeMux()
	wfhttp.RegisterRoutes(mux, svc)

	// 1. Deploy request with string readiness_probe.probe_type and all optional fields.
	body := `{
		"idempotency_key": "deploy-ext-1",
		"git_url": "https://git.example.com/acme/demo.git",
		"git_ref": "main",
		"commit_sha": "abcdef123456",
		"artifact_blob_id": "releases/demo/v2.bin",
		"release_id": "v2-bad",
		"exec_start": ["/usr/bin/env", "./demo"],
		"skip_build": true,
		"build_command": ["/usr/bin/go", "build", "."],
		"port": 18200,
		"alternate_port": 18201,
		"artifact_type": "binary",
		"artifact_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"binary_name": "demo",
		"readiness_probe": {
			"probe_type": "tcp",
			"host": "127.0.0.1",
			"port": 19999,
			"timeout_ms": 500
		}
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/apps/app-sub1/deploy", bytes.NewBufferString(body))
	req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "sub1-only-user"}))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST deploy expected 202, got %d: %s", rec.Code, rec.Body.String())
	}

	var wf workflows.Workflow
	if err := json.Unmarshal(rec.Body.Bytes(), &wf); err != nil {
		t.Fatalf("unmarshal workflow: %v", err)
	}
	var savedReq workflows.DeployRequest
	if err := json.Unmarshal(wf.Payload, &savedReq); err != nil {
		t.Fatalf("unmarshal saved payload: %v", err)
	}
	if savedReq.ReleaseID != "v2-bad" ||
		savedReq.ArtifactBlobID != "releases/demo/v2.bin" ||
		savedReq.ArtifactType != "binary" ||
		savedReq.BinaryName != "demo" ||
		savedReq.Port != 18200 ||
		savedReq.AlternatePort != 18201 ||
		!savedReq.SkipBuild ||
		len(savedReq.ExecStart) != 2 || savedReq.ExecStart[1] != "./demo" ||
		len(savedReq.BuildCommand) != 3 ||
		savedReq.ReadinessProbe == nil ||
		savedReq.ReadinessProbe.ProbeType != "tcp" ||
		savedReq.ReadinessProbe.Port != 19999 ||
		savedReq.ReadinessProbe.TimeoutMS != 500 {
		t.Fatalf("unexpected saved DeployRequest: %+v (probe=%+v)", savedReq, savedReq.ReadinessProbe)
	}

	// 2. Integer probe_type (agentv1.ProbeType enum) and "type" alias decode cleanly.
	var intProbeReq workflows.DeployRequest
	if err := json.Unmarshal([]byte(`{
		"idempotency_key": "deploy-int-probe",
		"readiness_probe": {"probe_type": 2, "port": 18888}
	}`), &intProbeReq); err != nil {
		t.Fatalf("unmarshal int probe_type failed: %v", err)
	}
	if intProbeReq.ReadinessProbe == nil || intProbeReq.ReadinessProbe.ProbeType != "tcp" || intProbeReq.ReadinessProbe.Port != 18888 {
		t.Fatalf("unexpected int probe decode: %+v", intProbeReq.ReadinessProbe)
	}

	var aliasProbeReq workflows.DeployRequest
	if err := json.Unmarshal([]byte(`{
		"idempotency_key": "deploy-alias-probe",
		"readiness_probe": {"type": "command", "command": ["/bin/true"]}
	}`), &aliasProbeReq); err != nil {
		t.Fatalf("unmarshal alias type failed: %v", err)
	}
	if aliasProbeReq.ReadinessProbe == nil || aliasProbeReq.ReadinessProbe.ProbeType != "command" || len(aliasProbeReq.ReadinessProbe.Command) != 1 {
		t.Fatalf("unexpected alias probe decode: %+v", aliasProbeReq.ReadinessProbe)
	}

	// 3. Backwards compatibility: minimal DeployRequest without new fields marshals cleanly without empty optional keys.
	minBytes, err := json.Marshal(workflows.DeployRequest{
		IdempotencyKey: "legacy-1",
		GitRef:         "main",
	})
	if err != nil {
		t.Fatalf("marshal minimal DeployRequest: %v", err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(minBytes, &rawMap); err != nil {
		t.Fatalf("unmarshal minimal map: %v", err)
	}
	if _, has := rawMap["release_id"]; has {
		t.Fatalf("expected omitempty on release_id, got %s", string(minBytes))
	}
	if _, has := rawMap["readiness_probe"]; has {
		t.Fatalf("expected omitempty on readiness_probe, got %s", string(minBytes))
	}
	if enq.calls.Load() != 1 {
		t.Fatalf("expected 1 enqueued workflow, got %d", enq.calls.Load())
	}
}

func TestSubmitDeployRejectsHostPathsAndTraversalInArtifactBlobID(t *testing.T) {
	ctx := context.Background()
	svc, _, enq := setupWorkflowService()
	mux := http.NewServeMux()
	wfhttp.RegisterRoutes(mux, svc)

	malicious := []string{
		"/etc/platform/secrets/app_b.env",
		"/etc/shadow",
		"../escape",
		"releases/../etc/passwd",
		"releases/app//bad",
		" /etc/passwd",
	}

	for i, badBlobID := range malicious {
		idemKey := "bad-blob-" + string(rune('a'+i))

		// Direct service call must fail closed with ErrInvalidInput.
		if _, err := svc.SubmitDeploy(ctx, "sub1-only-user", "app-sub1", workflows.DeployRequest{
			IdempotencyKey: idemKey,
			ArtifactBlobID: badBlobID,
		}); !errors.Is(err, workflows.ErrInvalidInput) {
			t.Fatalf("SubmitDeploy(%q): expected ErrInvalidInput, got %v", badBlobID, err)
		}

		// HTTP POST /api/v1/apps/{id}/deploy must return 400 Bad Request.
		body, _ := json.Marshal(map[string]any{
			"idempotency_key":  idemKey + "-http",
			"artifact_blob_id": badBlobID,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/apps/app-sub1/deploy", bytes.NewReader(body))
		req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "sub1-only-user"}))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("HTTP deploy(%q): expected 400 Bad Request, got %d: %s", badBlobID, rec.Code, rec.Body.String())
		}
	}

	if enq.calls.Load() != 0 {
		t.Fatalf("rejected malicious artifact_blob_id requests must never enqueue, got %d calls", enq.calls.Load())
	}
}
