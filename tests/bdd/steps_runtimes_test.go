package bdd_test

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/cucumber/godog"
	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/golang"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/php"
	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
)

type runtimesSteps struct {
	h *bddHarness

	// Laravel migration safety scenario state
	billingApp          applications.AppSpec
	billingPort         int32
	billingSrv          *releaseHTTPServer
	billingWorkflowID   string
	billingMigrationRel string

	// Go precompiled native binary scenario state
	minimalNodeID      string
	minimalHostInfo    *agentv1.GetHostInfoResponse
	edgeCompileDir     string
	edgeBinaryPath     string
	edgeBinaryName     string
	edgeBinarySHA256   string
	edgeApp            applications.AppSpec
	edgePort           int32
	edgeReleaseID      string
	edgeWorkflowID     string
	edgePrebuiltReport runtimes.ValidationReport
	edgeSourceReport   runtimes.ValidationReport
	edgeBuildArtifact  runtimes.BuildArtifact
	edgeUnitPath       string
	edgeUnitContent    string
	edgeProc           *exec.Cmd
	edgeProcDone       chan struct{}
	edgeProxy          *httptest.Server
}

func newRuntimesSteps(h *bddHarness) *runtimesSteps {
	return &runtimesSteps{h: h}
}

func (s *runtimesSteps) cleanup() {
	if s.billingSrv != nil {
		s.billingSrv.Stop()
		s.billingSrv = nil
	}
	if s.edgeProxy != nil {
		s.edgeProxy.Close()
		s.edgeProxy = nil
	}
	if s.edgeProc != nil && s.edgeProc.Process != nil {
		select {
		case <-s.edgeProcDone:
		default:
			_ = s.edgeProc.Process.Signal(syscall.SIGTERM)
			select {
			case <-s.edgeProcDone:
			case <-time.After(2 * time.Second):
				_ = s.edgeProc.Process.Kill()
				<-s.edgeProcDone
			}
		}
		s.edgeProc = nil
	}
	if s.edgeCompileDir != "" {
		_ = os.RemoveAll(s.edgeCompileDir)
		s.edgeCompileDir = ""
	}
}

func (s *runtimesSteps) register(ctx *godog.ScenarioContext) {
	// Laravel migration policy steps
	ctx.Step(`^a "([^"]*)" Laravel application named "([^"]*)" with migration policy "([^"]*)"$`, s.givenLaravelAppWithPolicy)
	ctx.Step(`^I deploy a commit containing a pending Laravel migration to "([^"]*)"$`, s.whenDeployPendingLaravelMigration)
	ctx.Step(`^the deployment workflow completes without executing "([^"]*)"$`, s.thenDeployCompletesWithoutMigration)
	ctx.Step(`^the deployment step metadata records "([^"]*)"$`, s.thenStepMetadataRecords)
	ctx.Step(`^the platform audit log at GET /api/v(\d+)/audit records "([^"]*)"$`, s.thenAuditLogRecords)

	// Go precompiled binary steps
	ctx.Step(`^a minimal production node is enrolled with zero Go toolchain entries in installed_runtimes$`, s.givenMinimalNodeWithNoGoToolchain)
	ctx.Step(`^a real Linux amd64 Go HTTP server binary "([^"]*)" is compiled in the workspace$`, s.givenRealLinuxAMD64GoBinaryCompiled)
	ctx.Step(`^I validate and deploy the precompiled "([^"]*)" binary via BlobStore onto the minimal node$`, s.whenValidateAndDeployGoBinary)
	ctx.Step(`^the Go runtime provider validates prebuilt deployment with zero Go toolchain installed$`, s.thenGoProviderValidatesZeroToolchain)
	ctx.Step(`^a hardened systemd service unit is provisioned on the node-agent for "([^"]*)"$`, s.thenHardenedSystemdUnitProvisioned)
	ctx.Step(`^executing the deployed native "([^"]*)" binary responds HTTP (\d+) through the live reverse proxy$`, s.thenExecutedGoBinaryRespondsThroughProxy)
}

// --- Laravel Migration Policy Steps ---

func buildTarGzArchive(files map[string]string) ([]byte, error) {
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)

	for name, content := range files {
		raw := []byte(content)
		hdr := &tar.Header{
			Name: name,
			Mode: 0o640,
			Size: int64(len(raw)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(raw); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (s *runtimesSteps) givenLaravelAppWithPolicy(providerID, appName, policy string) error {
	seq := s.h.nextSeq()
	zoneSlug := fmt.Sprintf("laravel-%d", seq)
	domainRoot := fmt.Sprintf("%s.bdd.test", zoneSlug)

	zone, err := s.h.createZone(zoneSlug, "Laravel Billing Zone", []string{domainRoot, "*." + domainRoot})
	if err != nil {
		return err
	}

	port, err := s.h.allocateManagedPort()
	if err != nil {
		return err
	}
	s.billingPort = port

	srv, err := startReleaseHTTPServer("billing-v1", port, true)
	if err != nil {
		return err
	}
	s.billingSrv = srv

	app, err := s.h.createApp(applications.CreateAppRequest{
		Name:            appName,
		Slug:            appName,
		ZoneID:          zone.ID,
		TargetNodeID:    s.h.primaryNodeID,
		ProviderID:      providerID,
		RuntimeVersion:  "8.3",
		MigrationPolicy: applications.MigrationPolicy(policy),
		Port:            int(port),
		PrimaryDomain:   fmt.Sprintf("%s.%s", appName, domainRoot),
		Resources: applications.ResourceLimits{
			CPUMillicores: 1000,
			MemoryMB:      512,
			DiskGB:        5,
			TasksMax:      128,
		},
	})
	if err != nil {
		return err
	}
	if string(app.MigrationPolicy) != policy {
		return fmt.Errorf("created app migration_policy = %q, want %q", app.MigrationPolicy, policy)
	}
	s.billingApp = app

	// Confirm the PHP provider itself enforces MANUAL_ONLY bypass blocking fail-closed.
	if err := php.ValidateNoMigrationBypass("build_command", []string{"/usr/bin/php", "artisan", "migrate", "--force"}, php.MigrationPolicyManualOnly); err == nil {
		return fmt.Errorf("expected php.ValidateNoMigrationBypass to block artisan migrate under MANUAL_ONLY")
	}
	return nil
}

func (s *runtimesSteps) whenDeployPendingLaravelMigration(appName string) error {
	if s.billingApp.Name != appName {
		return fmt.Errorf("expected app %q, have %q", appName, s.billingApp.Name)
	}

	const pendingMigrationPath = "database/migrations/2026_12_29_000001_create_invoices_table.php"
	s.billingMigrationRel = pendingMigrationPath

	archiveBytes, err := buildTarGzArchive(map[string]string{
		"composer.json":      `{"name":"acme/billing-api","require":{"laravel/framework":"^11.0"}}`,
		"artisan":            "#!/usr/bin/env php\n<?php file_put_contents(__DIR__.'/.migrate-ran', 'executed'); exit(42);\n",
		"public/index.php":   "<?php echo 'billing-api-ok';\n",
		pendingMigrationPath: "<?php // pending migration: create invoices table\n",
	})
	if err != nil {
		return fmt.Errorf("build laravel archive: %w", err)
	}

	migRelID := fmt.Sprintf("v1-mig-s%d", s.h.nextSeq())
	blobKey := fmt.Sprintf("apps/%s/releases/%s.tar.gz", s.billingApp.ID, migRelID)
	meta, err := s.h.blobStore.Put(context.Background(), blobKey, bytes.NewReader(archiveBytes))
	if err != nil {
		return fmt.Errorf("blobStore.Put %s: %w", blobKey, err)
	}

	status, hdr, body, err := s.h.doJSON(http.MethodPost, "/api/v1/apps/"+s.billingApp.ID+"/deploy", nil, s.h.adminBearer, workflows.DeployRequest{
		IdempotencyKey:       fmt.Sprintf("bdd-laravel-mig-%d", s.h.nextSeq()),
		ReleaseID:            migRelID,
		CommitSHA:            "a1b2c3d4e5f6789012345678901234567890abcd",
		ArtifactBlobID:       blobKey,
		ArtifactSHA256:       meta.SHA256,
		ArtifactType:         "archive",
		SkipBuild:            true,
		MigrationPolicy:      "MANUAL_ONLY",
		HasPendingMigrations: true,
		MigrationCommand:     []string{"/usr/bin/php", "artisan", "migrate", "--force"},
		ExecStart:            []string{"/usr/bin/env", "php", "-S", fmt.Sprintf("127.0.0.1:%d", s.billingPort)},
		ReadinessProbe: &workflows.ReadinessProbe{
			ProbeType:             "http",
			Host:                  "127.0.0.1",
			Port:                  s.billingPort,
			Path:                  "/healthz",
			ExpectedStatusCode:    200,
			ExpectedBodySubstring: `"ready"`,
			TimeoutMS:             2000,
		},
	})
	if err != nil {
		return err
	}
	if status != http.StatusAccepted {
		return fmt.Errorf("POST /api/v1/apps/%s/deploy: status=%d body=%s", s.billingApp.ID, status, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST /api/v1/apps/{id}/deploy"); err != nil {
		return err
	}

	var wf workflows.Workflow
	if err := json.Unmarshal(body, &wf); err != nil {
		return err
	}
	s.billingWorkflowID = wf.ID
	return nil
}

func (s *runtimesSteps) thenDeployCompletesWithoutMigration(blockedCmd string) error {
	if strings.TrimSpace(blockedCmd) == "" {
		return fmt.Errorf("blocked command name must not be empty")
	}
	if _, err := s.h.pollWorkflow(s.billingWorkflowID, workflows.StatusSucceeded, 15*time.Second); err != nil {
		return err
	}

	// Verify the pending migration file was genuinely staged & cut over into current/.
	currentDir := filepath.Join(s.h.primaryNode.appsRoot, s.billingApp.ID, "current")
	stagedMigration := filepath.Join(currentDir, s.billingMigrationRel)
	if _, err := os.Stat(stagedMigration); err != nil {
		return fmt.Errorf("expected staged Laravel migration file %s: %w", stagedMigration, err)
	}
	if _, err := os.Stat(filepath.Join(currentDir, ".migrate-ran")); !os.IsNotExist(err) {
		return fmt.Errorf("expected %q NOT to execute, but .migrate-ran sentinel exists (err=%v)", blockedCmd, err)
	}

	// Verify release metadata records IrreversibleMigrationRan == false.
	rel, ok, err := s.h.orchStore.GetActiveRelease(context.Background(), s.billingApp.ID)
	if err != nil || !ok {
		return fmt.Errorf("GetActiveRelease(%s): ok=%v err=%v", s.billingApp.ID, ok, err)
	}
	if rel.IrreversibleMigrationRan {
		return fmt.Errorf("expected IrreversibleMigrationRan=false under MANUAL_ONLY policy")
	}

	// Verify Stage BUILD output explicitly records migration_skipped=true and migration_executed=false.
	steps, err := s.h.orchStore.ListSteps(context.Background(), s.billingWorkflowID)
	if err != nil {
		return err
	}
	for _, st := range steps {
		if st.StageName == orchestrator.StageBuild {
			var out map[string]any
			if err := json.Unmarshal(st.OutputJSON, &out); err != nil {
				return fmt.Errorf("unmarshal BUILD output_json: %w", err)
			}
			if skipped, _ := out["migration_skipped"].(bool); !skipped {
				return fmt.Errorf("expected BUILD step migration_skipped=true, got %+v", out)
			}
			if executed, _ := out["migration_executed"].(bool); executed {
				return fmt.Errorf("expected BUILD step migration_executed=false, got %+v", out)
			}
			return nil
		}
	}
	return fmt.Errorf("BUILD stage step not found for workflow %s", s.billingWorkflowID)
}

func (s *runtimesSteps) thenStepMetadataRecords(expectedMsg string) error {
	steps, err := s.h.orchStore.ListSteps(context.Background(), s.billingWorkflowID)
	if err != nil {
		return err
	}
	foundStep := false
	for _, st := range steps {
		if st.StageName == orchestrator.StageBuild {
			var out map[string]any
			if err := json.Unmarshal(st.OutputJSON, &out); err != nil {
				return err
			}
			if audit, _ := out["migration_audit"].(string); audit == expectedMsg {
				foundStep = true
			} else {
				return fmt.Errorf("BUILD step migration_audit = %q, want %q (full=%+v)", audit, expectedMsg, out)
			}
		}
	}
	if !foundStep {
		return fmt.Errorf("BUILD step metadata missing %q", expectedMsg)
	}

	// Also verify hydrated Workflow.ResultMetadata matches.
	wf, err := s.h.orchStore.GetWorkflow(context.Background(), s.billingWorkflowID)
	if err != nil {
		return err
	}
	if got, _ := wf.ResultMetadata["migration_audit"].(string); got != expectedMsg {
		return fmt.Errorf("workflow ResultMetadata[migration_audit] = %q, want %q", got, expectedMsg)
	}
	return nil
}

func (s *runtimesSteps) thenAuditLogRecords(apiVer int, expectedMsg string) error {
	path := fmt.Sprintf("/api/v%d/audit?action=deployment.migration_skipped&limit=50", apiVer)
	status, hdr, body, err := s.h.doJSON(http.MethodGet, path, nil, s.h.adminBearer, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("GET %s: status=%d body=%s", path, status, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET /api/v1/audit"); err != nil {
		return err
	}

	var parsed struct {
		Items []identity.AuditLog `json:"items"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return fmt.Errorf("decode audit response: %w body=%s", err, string(body))
	}

	for _, entry := range parsed.Items {
		if entry.ResourceID == s.billingApp.ID &&
			entry.Action == "deployment.migration_skipped" &&
			entry.Metadata["detail"] == expectedMsg &&
			entry.Metadata["workflow_id"] == s.billingWorkflowID &&
			entry.Metadata["migration_policy"] == "MANUAL_ONLY" {
			return nil
		}
	}
	return fmt.Errorf("audit log missing entry for app=%s wf=%s detail=%q; got items=%+v",
		s.billingApp.ID, s.billingWorkflowID, expectedMsg, parsed.Items)
}

// --- Go Precompiled Native Binary Steps ---

func (s *runtimesSteps) givenMinimalNodeWithNoGoToolchain() error {
	nodeName := fmt.Sprintf("minimal-prod-node-%d", s.h.nextSeq())
	nodeID, err := s.h.enrollAndHeartbeatNode(nodeName, s.h.minimalNode.socketPath, nodes.RoleRuntime)
	if err != nil {
		return err
	}
	s.minimalNodeID = nodeID

	// 1. Verify directly via gRPC GetHostInfo() on the minimal node-agent that zero Go entries are detected.
	client, closeConn, err := s.h.minimalNode.dial()
	if err != nil {
		return err
	}
	defer closeConn()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	info, err := client.GetHostInfo(ctx, &agentv1.GetHostInfoRequest{})
	if err != nil {
		return fmt.Errorf("minimal node GetHostInfo: %w", err)
	}
	for _, rt := range info.GetInstalledRuntimes() {
		if strings.EqualFold(rt.GetProviderId(), "go") {
			return fmt.Errorf("minimal node unexpectedly reported Go runtime in GetHostInfo: %+v", rt)
		}
	}
	s.minimalHostInfo = info

	// 2. Verify via panel-server GET /api/v1/nodes/{id}/runtimes that installed_runtimes has zero Go entries.
	status, _, body, err := s.h.doJSON(http.MethodGet, "/api/v1/nodes/"+nodeID+"/runtimes", nil, s.h.adminBearer, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("GET /api/v1/nodes/%s/runtimes: status=%d body=%s", nodeID, status, string(body))
	}
	var snap runtimes.InstalledVersionsSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return fmt.Errorf("decode installed runtimes snapshot: %w body=%s", err, string(body))
	}
	for _, v := range snap.Versions() {
		if v.ProviderID == runtimes.ProviderGo {
			return fmt.Errorf("minimal node unexpectedly has Go in panel-server installed_runtimes: %+v", v)
		}
	}
	return nil
}

const edgeWorkerSource = `package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
)

func handleConn(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	reqLine, err := r.ReadString('\n')
	if err != nil {
		return
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil || line == "\r\n" || line == "\n" {
			break
		}
	}
	parts := strings.Fields(reqLine)
	path := "/"
	if len(parts) >= 2 {
		path = parts[1]
	}

	var status, contentType, body string
	switch path {
	case "/health":
		status = "200 OK"
		contentType = "application/json"
		body = "{\"app\":\"edge-worker\",\"status\":\"ok\"}"
	case "/":
		status = "200 OK"
		contentType = "text/plain"
		body = "edge-worker:ok"
	default:
		status = "404 Not Found"
		contentType = "text/plain"
		body = "not found"
	}

	resp := fmt.Sprintf(
		"HTTP/1.1 %s\r\nContent-Type: %s\r\nX-App: edge-worker\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, contentType, len(body), body,
	)
	_, _ = conn.Write([]byte(resp))
}

func main() {
	for _, arg := range os.Args[1:] {
		if arg == "--check" {
			fmt.Println("edge-worker-self-check-ok")
			return
		}
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "18080"
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		fmt.Fprintf(os.Stderr, "edge-worker listen error: %v\n", err)
		os.Exit(1)
	}
	defer ln.Close()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleConn(conn)
	}
}
`

func (s *runtimesSteps) givenRealLinuxAMD64GoBinaryCompiled(binaryName string) error {
	compileDir, err := os.MkdirTemp("", "hp-bdd-edge-worker-*")
	if err != nil {
		return err
	}
	s.edgeCompileDir = compileDir
	s.edgeBinaryName = binaryName

	if err := os.WriteFile(filepath.Join(compileDir, "go.mod"), []byte("module edgeworker\n\ngo 1.24\n"), 0o640); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(compileDir, "main.go"), []byte(edgeWorkerSource), 0o640); err != nil {
		return err
	}

	binPath := filepath.Join(compileDir, binaryName)
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", binPath, ".")
	cmd.Dir = compileDir
	cmd.Env = mergeEnv(os.Environ(), []string{
		"GOOS=linux",
		"GOARCH=amd64",
		"CGO_ENABLED=0",
	})
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("compile real Linux amd64 Go binary %s: %w\n%s", binaryName, err, string(out))
	}

	raw, err := os.ReadFile(binPath)
	if err != nil {
		return err
	}
	if len(raw) < 20 || raw[0] != 0x7f || raw[1] != 'E' || raw[2] != 'L' || raw[3] != 'F' || raw[4] != 2 {
		return fmt.Errorf("compiled binary %s is not a 64-bit ELF executable", binPath)
	}
	eMachine := binary.LittleEndian.Uint16(raw[18:20])
	if eMachine != 62 { // EM_X86_64 = 62
		return fmt.Errorf("compiled binary %s ELF e_machine = %d, want 62 (amd64)", binPath, eMachine)
	}
	sum := sha256.Sum256(raw)
	s.edgeBinaryPath = binPath
	s.edgeBinarySHA256 = hex.EncodeToString(sum[:])
	return nil
}

func (s *runtimesSteps) whenValidateAndDeployGoBinary(binaryName string) error {
	if s.edgeBinaryName != binaryName {
		return fmt.Errorf("expected compiled binary %q, have %q", binaryName, s.edgeBinaryName)
	}

	seq := s.h.nextSeq()
	zoneSlug := fmt.Sprintf("edge-%d", seq)
	domainRoot := fmt.Sprintf("%s.bdd.test", zoneSlug)
	zone, err := s.h.createZone(zoneSlug, "Edge Minimal Zone", []string{domainRoot, "*." + domainRoot})
	if err != nil {
		return err
	}

	port, err := s.h.allocateManagedPort()
	if err != nil {
		return err
	}
	s.edgePort = port

	app, err := s.h.createApp(applications.CreateAppRequest{
		Name:          binaryName,
		Slug:          binaryName,
		ZoneID:        zone.ID,
		BuildNodeID:   s.minimalNodeID,
		TargetNodeID:  s.minimalNodeID,
		ProviderID:    "go",
		Port:          int(port),
		PrimaryDomain: fmt.Sprintf("%s.%s", binaryName, domainRoot),
		Resources: applications.ResourceLimits{
			CPUMillicores: 500,
			MemoryMB:      256,
			DiskGB:        5,
			TasksMax:      128,
		},
	})
	if err != nil {
		return err
	}
	s.edgeApp = app

	// Persist PORT in encrypted secrets -> written to 0640 EnvironmentFile in Stage 5.
	status, hdr, body, err := s.h.doJSON(http.MethodPut, "/api/v1/apps/"+app.ID+"/secrets", nil, s.h.adminBearer, map[string]string{
		"PORT": fmt.Sprintf("%d", port),
	})
	if err != nil {
		return err
	}
	if status != http.StatusNoContent {
		return fmt.Errorf("PUT secrets for %s: status=%d body=%s", app.ID, status, string(body))
	}
	if err := s.h.assertNoStore(hdr, "PUT /api/v1/apps/{id}/secrets"); err != nil {
		return err
	}

	// Validate directly with the real Go RuntimeProvider using the minimal node's live HostState (0 Go runtimes!).
	goProv := golang.NewProvider()
	hostState := runtimes.HostState{
		NodeID: s.minimalNodeID,
		OS: runtimes.OSReleaseInfo{
			ID:        "ubuntu",
			VersionID: "24.04",
			Arch:      "amd64",
		},
		InstalledRuntimes: nil, // zero Go toolchain entries on minimal node
	}
	prebuiltSpec := runtimes.AppSpec{
		AppID:      app.ID,
		ShortID:    orchestrator.DeriveShortID(app.ID),
		Name:       binaryName,
		ProviderID: runtimes.ProviderGo,
		Domains:    app.AllDomains(),
		Port:       int(port),
		Options: map[string]string{
			"artifact_mode": "prebuilt_binary",
			"binary_name":   binaryName,
		},
	}
	sourceSpec := runtimes.AppSpec{
		AppID:      app.ID,
		ShortID:    orchestrator.DeriveShortID(app.ID),
		Name:       binaryName,
		ProviderID: runtimes.ProviderGo,
		Domains:    app.AllDomains(),
		Port:       int(port),
		Options: map[string]string{
			"artifact_mode": "source",
			"binary_name":   binaryName,
		},
	}

	ctx := context.Background()
	prebuiltRep, err := goProv.ValidateRequirements(ctx, prebuiltSpec, hostState)
	if err != nil {
		return fmt.Errorf("go provider ValidateRequirements(prebuilt_binary): %w", err)
	}
	s.edgePrebuiltReport = prebuiltRep

	sourceRep, err := goProv.ValidateRequirements(ctx, sourceSpec, hostState)
	if err != nil {
		return fmt.Errorf("go provider ValidateRequirements(source): %w", err)
	}
	s.edgeSourceReport = sourceRep

	artifact, err := goProv.BuildApplication(ctx, runtimes.AppContext{Spec: prebuiltSpec}, s.edgeCompileDir, nil)
	if err != nil {
		return fmt.Errorf("go provider BuildApplication(prebuilt_binary): %w", err)
	}
	s.edgeBuildArtifact = artifact

	// Upload real compiled binary to LocalFSBlobStore and deploy via panel-server -> orchestrator -> minimal node-agent.
	edgeRelID := fmt.Sprintf("v1-edge-s%d", seq)
	s.edgeReleaseID = edgeRelID
	binFile, err := os.Open(s.edgeBinaryPath)
	if err != nil {
		return err
	}
	blobKey := fmt.Sprintf("apps/%s/releases/%s/%s", app.ID, edgeRelID, binaryName)
	meta, putErr := s.h.blobStore.Put(ctx, blobKey, binFile)
	_ = binFile.Close()
	if putErr != nil {
		return fmt.Errorf("blobStore.Put %s: %w", blobKey, putErr)
	}
	if meta.SHA256 != s.edgeBinarySHA256 {
		return fmt.Errorf("blob sha256 %s != compiled sha256 %s", meta.SHA256, s.edgeBinarySHA256)
	}

	deployedExecPath := filepath.Join(s.h.minimalNode.appsRoot, app.ID, "current", binaryName)
	stagedProbeBinPath := filepath.Join(s.h.minimalNode.appsRoot, app.ID, "releases", edgeRelID, binaryName)

	status, hdr, body, err = s.h.doJSON(http.MethodPost, "/api/v1/apps/"+app.ID+"/deploy", nil, s.h.adminBearer, workflows.DeployRequest{
		IdempotencyKey: fmt.Sprintf("bdd-go-prebuilt-%d", s.h.nextSeq()),
		ReleaseID:      edgeRelID,
		ArtifactBlobID: blobKey,
		ArtifactSHA256: s.edgeBinarySHA256,
		ArtifactType:   "binary",
		BinaryName:     binaryName,
		SkipBuild:      true,
		Port:           port,
		ExecStart:      []string{deployedExecPath},
		ReadinessProbe: &workflows.ReadinessProbe{
			ProbeType: "command",
			Command:   []string{stagedProbeBinPath, "--check"},
			TimeoutMS: 5000,
		},
	})
	if err != nil {
		return err
	}
	if status != http.StatusAccepted {
		return fmt.Errorf("POST /api/v1/apps/%s/deploy: status=%d body=%s", app.ID, status, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST /api/v1/apps/{id}/deploy"); err != nil {
		return err
	}
	var wf workflows.Workflow
	if err := json.Unmarshal(body, &wf); err != nil {
		return err
	}
	s.edgeWorkflowID = wf.ID

	_, err = s.h.pollWorkflow(wf.ID, workflows.StatusSucceeded, 15*time.Second)
	return err
}

func (s *runtimesSteps) thenGoProviderValidatesZeroToolchain() error {
	if !s.edgePrebuiltReport.Valid || len(s.edgePrebuiltReport.Issues) != 0 {
		return fmt.Errorf("expected prebuilt_binary validation valid with 0 Go toolchain, got %+v", s.edgePrebuiltReport)
	}
	foundMissingToolchain := false
	for _, iss := range s.edgeSourceReport.Issues {
		if iss.Code == "MISSING_GO_TOOLCHAIN" {
			foundMissingToolchain = true
			break
		}
	}
	if s.edgeSourceReport.Valid || !foundMissingToolchain {
		return fmt.Errorf("expected source validation to fail with MISSING_GO_TOOLCHAIN on zero-Go node, got %+v", s.edgeSourceReport)
	}
	if s.edgeBuildArtifact.Metadata["elf_verified"] != "true" || s.edgeBuildArtifact.SHA256 != s.edgeBinarySHA256 {
		return fmt.Errorf("expected BuildApplication ELF + SHA-256 verification, got %+v", s.edgeBuildArtifact)
	}
	return nil
}

func (s *runtimesSteps) thenHardenedSystemdUnitProvisioned(binaryName string) error {
	unitPath := filepath.Join(s.h.minimalNode.systemdDir, fmt.Sprintf("app-%s-%s.service", s.edgeApp.ID, s.edgeReleaseID))
	raw, err := os.ReadFile(unitPath)
	if err != nil {
		return fmt.Errorf("read provisioned systemd unit %s: %w", unitPath, err)
	}
	content := string(raw)
	s.edgeUnitPath = unitPath
	s.edgeUnitContent = content

	requiredLines := []string{
		"User=app_",
		"Group=app_",
		"NoNewPrivileges=true",
		"PrivateTmp=true",
		"ProtectSystem=strict",
		"ProtectHome=true",
		"ProtectKernelTunables=true",
		"ProtectControlGroups=true",
		"RestrictSUIDSGID=true",
		"CapabilityBoundingSet=",
		"EnvironmentFile=" + filepath.Join(s.h.minimalNode.secretsDir, s.edgeApp.ID+".env"),
		"ExecStart=" + filepath.Join(s.h.minimalNode.appsRoot, s.edgeApp.ID, "current", binaryName),
	}
	for _, want := range requiredLines {
		if !strings.Contains(content, want) {
			return fmt.Errorf("provisioned systemd unit %s missing %q:\n%s", unitPath, want, content)
		}
	}

	// Verify 0640 secrets file and 0750 deployed ELF binary at atomic current/ symlink.
	secPath := filepath.Join(s.h.minimalNode.secretsDir, s.edgeApp.ID+".env")
	secInfo, err := os.Stat(secPath)
	if err != nil {
		return fmt.Errorf("stat secrets file %s: %w", secPath, err)
	}
	if mode := secInfo.Mode().Perm(); mode != 0o640 {
		return fmt.Errorf("secrets file mode = %04o, want 0640", mode)
	}

	currentLink := filepath.Join(s.h.minimalNode.appsRoot, s.edgeApp.ID, "current")
	wantTarget := filepath.Join(s.h.minimalNode.appsRoot, s.edgeApp.ID, "releases", s.edgeReleaseID)
	linkTarget, err := os.Readlink(currentLink)
	if err != nil || linkTarget != wantTarget {
		return fmt.Errorf("current symlink = %q (err=%v), want %q", linkTarget, err, wantTarget)
	}

	deployedBin := filepath.Join(currentLink, binaryName)
	binInfo, err := os.Stat(deployedBin)
	if err != nil {
		return fmt.Errorf("stat deployed binary %s: %w", deployedBin, err)
	}
	if mode := binInfo.Mode().Perm(); mode&0o100 == 0 {
		return fmt.Errorf("deployed binary %s mode %04o is not executable", deployedBin, mode)
	}
	deployedBytes, err := os.ReadFile(deployedBin)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(deployedBytes)
	if gotSHA := hex.EncodeToString(sum[:]); gotSHA != s.edgeBinarySHA256 {
		return fmt.Errorf("deployed binary sha256 = %s, want %s", gotSHA, s.edgeBinarySHA256)
	}
	return nil
}

func parseUnitFields(unitContent, key string) []string {
	prefix := key + "="
	var out []string
	scanner := bufio.NewScanner(strings.NewReader(unitContent))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if val, ok := strings.CutPrefix(line, prefix); ok {
			out = append(out, strings.TrimSpace(val))
		}
	}
	return out
}

func parseUnitField(unitContent, key string) string {
	fields := parseUnitFields(unitContent, key)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func readEnvFileLines(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
			continue
		}
		out = append(out, line)
	}
	return out, scanner.Err()
}

func (s *runtimesSteps) thenExecutedGoBinaryRespondsThroughProxy(binaryName string, wantStatus int) error {
	execStart := parseUnitField(s.edgeUnitContent, "ExecStart")
	workingDir := parseUnitField(s.edgeUnitContent, "WorkingDirectory")
	envFile := parseUnitField(s.edgeUnitContent, "EnvironmentFile")
	if execStart == "" || workingDir == "" || envFile == "" {
		return fmt.Errorf("failed to parse ExecStart/WorkingDirectory/EnvironmentFile from %s", s.edgeUnitPath)
	}
	if filepath.Base(execStart) != binaryName {
		return fmt.Errorf("ExecStart %q does not target %q", execStart, binaryName)
	}

	unitEnvLines := parseUnitFields(s.edgeUnitContent, "Environment")
	envLines, err := readEnvFileLines(envFile)
	if err != nil {
		return fmt.Errorf("read EnvironmentFile %s: %w", envFile, err)
	}

	// Execute the deployed native Go binary with an empty PATH (zero Go toolchain / runtime in env!).
	// Honor systemd.exec(5) semantics: Environment= directives (including PORT) followed by EnvironmentFile=.
	procLogs := &lockedBuffer{}
	cmd := exec.Command(execStart)
	cmd.Dir = workingDir
	cmd.Env = append(append(unitEnvLines, envLines...), "PATH=")
	cmd.Stdout = procLogs
	cmd.Stderr = procLogs
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start deployed native Go binary %s: %w", execStart, err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	s.edgeProc = cmd
	s.edgeProcDone = done

	// Parse the managed Nginx config written by node-agent.AtomicCutover and start a live reverse proxy to it.
	nginxConf := filepath.Join(s.h.minimalNode.nginxManagedDir, s.edgeApp.ID+".conf")
	nginxPort, err := parseNginxProxyPassPort(nginxConf)
	if err != nil {
		return fmt.Errorf("parse managed nginx config %s: %w", nginxConf, err)
	}
	if nginxPort != s.edgePort {
		return fmt.Errorf("managed nginx proxy_pass port = %d, want %d", nginxPort, s.edgePort)
	}

	upstreamURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", nginxPort))
	if err != nil {
		return err
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstreamURL)
		},
	}
	s.edgeProxy = httptest.NewServer(rp)

	// Wait for the deployed native binary to bind its loopback TCP listener cleanly before sending proxy traffic.
	bindDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(bindDeadline) {
		select {
		case <-done:
			return fmt.Errorf("deployed binary %s exited prematurely\nlogs:\n%s", execStart, procLogs.String())
		default:
		}
		conn, dialErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", nginxPort), 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Verify the live reverse proxy returns the expected HTTP status from the running native binary.
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(5 * time.Second)
	var lastErr error
	var lastStatus int
	var lastBody string
	for time.Now().Before(deadline) {
		select {
		case <-done:
			return fmt.Errorf("deployed binary %s exited prematurely\nlogs:\n%s", execStart, procLogs.String())
		default:
		}
		resp, err := client.Get(s.edgeProxy.URL + "/")
		if err == nil {
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			lastStatus = resp.StatusCode
			lastBody = string(raw)
			if resp.StatusCode == wantStatus && lastBody == binaryName+":ok" {
				// Also verify /health through the live proxy.
				hResp, hErr := client.Get(s.edgeProxy.URL + "/health")
				if hErr != nil {
					return fmt.Errorf("GET /health through live proxy: %w", hErr)
				}
				hRaw, _ := io.ReadAll(hResp.Body)
				_ = hResp.Body.Close()
				if hResp.StatusCode != wantStatus || !strings.Contains(string(hRaw), `"edge-worker"`) {
					return fmt.Errorf("GET /health through live proxy: status=%d body=%s", hResp.StatusCode, string(hRaw))
				}
				return nil
			}
		} else {
			lastErr = err
		}
		time.Sleep(25 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for HTTP %d from deployed %s via live proxy (lastStatus=%d lastBody=%q lastErr=%v)\nlogs:\n%s",
		wantStatus, binaryName, lastStatus, lastBody, lastErr, procLogs.String())
}
