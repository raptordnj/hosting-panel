package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	agentserver "github.com/hosting-panel/hosting-panel/internal/agent/server"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	appsrepo "github.com/hosting-panel/hosting-panel/internal/modules/applications/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	identityrepo "github.com/hosting-panel/hosting-panel/internal/modules/identity/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	nodesrepo "github.com/hosting-panel/hosting-panel/internal/modules/nodes/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	wfrepo "github.com/hosting-panel/hosting-panel/internal/modules/workflows/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	orchrepo "github.com/hosting-panel/hosting-panel/internal/services/orchestrator/repo"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func generateTestKEK(t *testing.T) ([]byte, string) {
	t.Helper()
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatalf("generate KEK: %v", err)
	}
	return kek, base64.StdEncoding.EncodeToString(kek)
}

func TestPostgresAppHydratorDecryptsSecretsAndFillsDefaults(t *testing.T) {
	pool, _ := startTestPostgres(t)
	ctx := context.Background()

	// Seed zone & node rows required by apps_applications foreign keys.
	now := time.Now().UTC()
	if _, err := pool.Exec(ctx, `
		INSERT INTO tenancy_zones (id, slug, name, status, created_at, updated_at)
		VALUES ('zone_hyd1', 'zone-hyd-1', 'Hydration Zone', 'active', $1, $1)
	`, now); err != nil {
		t.Fatalf("seed zone: %v", err)
	}
	nodeStore := nodesrepo.NewPostgresRepository(pool)
	if err := nodeStore.CreateNode(ctx, nodes.NodeInfo{
		ID:      "node_hyd1",
		Name:    "hyd-node-1",
		Address: "unix:///tmp/hyd1.sock",
		Role:    nodes.RoleBoth,
		Status:  nodes.StatusOnline,
	}); err != nil {
		t.Fatalf("seed node: %v", err)
	}

	kek, _ := generateTestKEK(t)
	enc, err := crypto.NewEncryptor(kek)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}

	appStore := appsrepo.NewPostgresStore(pool)
	appSpec := applications.AppSpec{
		ID:             "app_0123456789abcdef",
		Name:           "Demo Hydrated App",
		Slug:           "demo-hydrated",
		ZoneID:         "zone_hyd1",
		TargetNodeID:   "node_hyd1",
		BuildNodeID:    "node_hyd1",
		ProviderID:     "nodejs",
		RuntimeVersion: "22.12.0",
		Status:         applications.AppStatusActive,
		Port:           18400,
		PrimaryDomain:  "demo.hydrated.test",
		Domains:        []string{"www.hydrated.test"},
		Resources: applications.ResourceLimits{
			CPUMillicores: 1500,
			MemoryMB:      512,
			DiskGB:        10,
			TasksMax:      96,
		},
	}
	if err := appStore.CreateApp(ctx, appSpec); err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	dbPassCT, err := enc.Encrypt([]byte("s3cr3t-db-password"))
	if err != nil {
		t.Fatalf("encrypt DB_PASSWORD: %v", err)
	}
	apiKeyCT, err := enc.Encrypt([]byte("tok_live_98765"))
	if err != nil {
		t.Fatalf("encrypt API_KEY: %v", err)
	}
	if err := appStore.UpsertSecrets(ctx, appSpec.ID, []applications.SecretRecord{
		{AppID: appSpec.ID, Key: "DB_PASSWORD", Ciphertext: dbPassCT, UpdatedAt: now},
		{AppID: appSpec.ID, Key: "API_KEY", Ciphertext: apiKeyCT, UpdatedAt: now},
	}); err != nil {
		t.Fatalf("UpsertSecrets: %v", err)
	}

	hydrator := newPostgresAppHydrator(appStore, enc)
	wf := orchestrator.Workflow{
		ID:           "wf_hyd_001",
		WorkflowType: orchestrator.WorkflowDeployApp,
		AppID:        appSpec.ID,
		NodeID:       "node_hyd1",
	}

	// 1. Default hydration from AppSpec + decrypted apps_secrets.
	got, err := hydrator.HydrateDeployPayload(ctx, wf, orchestrator.DeployPayload{})
	if err != nil {
		t.Fatalf("HydrateDeployPayload: %v", err)
	}
	if got.AppID != appSpec.ID ||
		got.ShortID != "0123456789abcdef" ||
		got.ReleaseID != "wf_hyd_001" ||
		got.TargetNodeID != "node_hyd1" ||
		got.BuildNodeID != "node_hyd1" ||
		got.ProviderID != "nodejs" ||
		got.RuntimeVersion != "22.12.0" ||
		got.Port != 18400 ||
		!got.SkipBuild ||
		len(got.Domains) != 2 || got.Domains[0] != "demo.hydrated.test" || got.Domains[1] != "www.hydrated.test" ||
		got.CgroupLimits.CPUQuotaPercent != 150 ||
		got.CgroupLimits.MemoryMaxMB != 512 ||
		got.CgroupLimits.MemoryHighMB != 435 ||
		got.CgroupLimits.TasksMax != 96 ||
		len(got.ExecStart) == 0 || got.ExecStart[0] != "/usr/bin/node" ||
		got.Env["DB_PASSWORD"] != "s3cr3t-db-password" ||
		got.Env["API_KEY"] != "tok_live_98765" {
		t.Fatalf("unexpected hydrated deploy payload: %+v", got)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("hydrated deploy payload failed Validate(): %v", err)
	}

	// 2. Explicit DeployRequest overrides win over AppSpec defaults.
	overrideIn := orchestrator.DeployPayload{
		ReleaseID:     "v2-custom",
		Port:          18450,
		AlternatePort: 18451,
		ExecStart:     []string{"/usr/bin/custom-server", "--port", "18450"},
		BuildCommand:  []string{"/usr/bin/npm", "run", "build"},
		Env:           map[string]string{"API_KEY": "explicit-override"},
	}
	gotOverride, err := hydrator.HydrateDeployPayload(ctx, wf, overrideIn)
	if err != nil {
		t.Fatalf("HydrateDeployPayload with overrides: %v", err)
	}
	if gotOverride.ReleaseID != "v2-custom" ||
		gotOverride.Port != 18450 ||
		gotOverride.AlternatePort != 18451 ||
		gotOverride.SkipBuild ||
		len(gotOverride.ExecStart) != 3 || gotOverride.ExecStart[0] != "/usr/bin/custom-server" ||
		gotOverride.Env["DB_PASSWORD"] != "s3cr3t-db-password" ||
		gotOverride.Env["API_KEY"] != "explicit-override" {
		t.Fatalf("overrides not preserved cleanly: %+v", gotOverride)
	}

	// 3. Fail closed when secrets exist in apps_secrets but encryptor is nil.
	hydratorNoKEK := newPostgresAppHydrator(appStore, nil)
	if _, err := hydratorNoKEK.HydrateDeployPayload(ctx, wf, orchestrator.DeployPayload{}); err == nil {
		t.Fatal("expected fail-closed error when app has encrypted secrets and encryptor is nil")
	}

	// 4. Rollback hydration loads AppID, ShortID, TargetNodeID, Domains, CgroupLimits.
	rbGot, err := hydrator.HydrateRollbackPayload(ctx, orchestrator.Workflow{
		ID:           "wf_rb_001",
		WorkflowType: orchestrator.WorkflowRollbackApp,
		AppID:        appSpec.ID,
		NodeID:       "node_hyd1",
	}, orchestrator.RollbackPayload{
		TargetReleaseID: "v1",
	})
	if err != nil {
		t.Fatalf("HydrateRollbackPayload: %v", err)
	}
	if rbGot.AppID != appSpec.ID || rbGot.ShortID != "0123456789abcdef" ||
		rbGot.TargetNodeID != "node_hyd1" || len(rbGot.Domains) != 2 ||
		rbGot.CgroupLimits.MemoryMaxMB != 512 {
		t.Fatalf("unexpected hydrated rollback payload: %+v", rbGot)
	}
	if err := rbGot.Validate(); err != nil {
		t.Fatalf("hydrated rollback payload failed Validate(): %v", err)
	}
}

func TestDynamicPostgresNodeAddressResolverPrecedence(t *testing.T) {
	pool, _ := startTestPostgres(t)
	ctx := context.Background()

	nodeRepo := nodesrepo.NewPostgresRepository(pool)
	if err := nodeRepo.CreateNode(ctx, nodes.NodeInfo{
		ID:      "node_pg_unix",
		Name:    "pg-unix",
		Address: "unix:///tmp/enrolled-agent.sock",
		Role:    nodes.RoleBoth,
		Status:  nodes.StatusOnline,
	}); err != nil {
		t.Fatalf("CreateNode unix: %v", err)
	}
	if err := nodeRepo.CreateNode(ctx, nodes.NodeInfo{
		ID:      "node_pg_mtls",
		Name:    "pg-mtls",
		Address: "10.10.0.5:9443",
		Role:    nodes.RoleRuntime,
		Status:  nodes.StatusOnline,
	}); err != nil {
		t.Fatalf("CreateNode mtls: %v", err)
	}
	if err := nodeRepo.CreateNode(ctx, nodes.NodeInfo{
		ID:      "node_overridden",
		Name:    "pg-overridden",
		Address: "10.10.0.9:9443",
		Role:    nodes.RoleBoth,
		Status:  nodes.StatusOnline,
	}); err != nil {
		t.Fatalf("CreateNode overridden: %v", err)
	}

	resolver := newDynamicNodeAddressResolver(
		nodeRepo,
		map[string]string{"node_overridden": "unix:///tmp/static-override.sock"},
		"unix:///run/hosting-panel/agent.sock",
	)

	// 1. Static NODE_ADDRS override takes precedence over PostgreSQL.
	addr, err := resolver(ctx, "node_overridden")
	if err != nil || addr != "unix:///tmp/static-override.sock" {
		t.Fatalf("static override: got %q err=%v", addr, err)
	}

	// 2. Dynamically enrolled Unix-socket node resolved from PostgreSQL.
	addr, err = resolver(ctx, "node_pg_unix")
	if err != nil || addr != "unix:///tmp/enrolled-agent.sock" {
		t.Fatalf("dynamic PG unix node: got %q err=%v", addr, err)
	}

	// 3. Dynamically enrolled mTLS node resolved from PostgreSQL.
	addr, err = resolver(ctx, "node_pg_mtls")
	if err != nil || addr != "10.10.0.5:9443" {
		t.Fatalf("dynamic PG mTLS node: got %q err=%v", addr, err)
	}

	// 4. Unknown node falls back to defaultAddr when configured.
	addr, err = resolver(ctx, "node_unknown")
	if err != nil || addr != "unix:///run/hosting-panel/agent.sock" {
		t.Fatalf("default fallback: got %q err=%v", addr, err)
	}

	// 5. Unknown node returns nodes.ErrNotFound when defaultAddr is empty.
	strictResolver := newDynamicNodeAddressResolver(nodeRepo, nil, "")
	if _, err := strictResolver(ctx, "node_unknown"); !errors.Is(err, nodes.ErrNotFound) {
		t.Fatalf("expected nodes.ErrNotFound, got %v", err)
	}
}

// validatingTestAgent implements agent/server primitive interfaces with strict
// custom --apps-root containment checks mirroring cmd/node-agent/adapters.go.
type validatingTestAgent struct {
	appsRoot   string
	secretsDir string

	mu             sync.Mutex
	secretsWritten map[string]string
	unitRWPaths    [][]string
	cutovers       []string
	failProbePort  int32
}

func (a *validatingTestAgent) ensureContained(root, target string) error {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("path %q escapes root %q", target, root)
	}
	return nil
}

func (a *validatingTestAgent) GetHostInfo(context.Context, *agentv1.GetHostInfoRequest) (*agentv1.GetHostInfoResponse, error) {
	return &agentv1.GetHostInfoResponse{
		Hostname:       "live-agent-test",
		OsId:           "ubuntu",
		CgroupVersion:  2,
		CpuCores:       4,
		DiskTotalBytes: 100 << 30,
		DiskFreeBytes:  50 << 30,
	}, nil
}

func (a *validatingTestAgent) EnsureAppUser(_ context.Context, req *agentv1.EnsureAppUserRequest) (*agentv1.EnsureAppUserResponse, error) {
	appDir := filepath.Join(a.appsRoot, req.GetAppId())
	for _, sub := range []string{"releases", "shared", "logs"} {
		if err := os.MkdirAll(filepath.Join(appDir, sub), 0o750); err != nil {
			return nil, err
		}
	}
	user := "app_" + req.GetShortId()
	return &agentv1.EnsureAppUserResponse{
		Username:    user,
		GroupName:   user,
		Uid:         20001,
		Gid:         20001,
		AppDir:      appDir,
		ReleasesDir: filepath.Join(appDir, "releases"),
		SharedDir:   filepath.Join(appDir, "shared"),
		LogsDir:     filepath.Join(appDir, "logs"),
	}, nil
}

func (a *validatingTestAgent) StageRelease(_ context.Context, req *agentv1.StageReleaseRequest) (*agentv1.StageReleaseResponse, error) {
	relDir := filepath.Join(a.appsRoot, req.GetAppId(), "releases", req.GetReleaseId())
	if err := os.MkdirAll(relDir, 0o750); err != nil {
		return nil, err
	}
	return &agentv1.StageReleaseResponse{
		ReleaseDir:     relDir,
		ArtifactSha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		SizeBytes:      int64(len(req.GetInlineArtifact())),
	}, nil
}

func (a *validatingTestAgent) WriteSecretsFile(_ context.Context, req *agentv1.WriteSecretsFileRequest) (*agentv1.WriteSecretsFileResponse, error) {
	if err := os.MkdirAll(a.secretsDir, 0o750); err != nil {
		return nil, err
	}
	p := filepath.Join(a.secretsDir, req.GetAppId()+".env")
	a.mu.Lock()
	a.secretsWritten = make(map[string]string, len(req.GetEnv()))
	for k, v := range req.GetEnv() {
		a.secretsWritten[k] = v
	}
	a.mu.Unlock()
	return &agentv1.WriteSecretsFileResponse{
		Path:     p,
		FileMode: 0o640,
		KeyCount: int32(len(req.GetEnv())),
	}, nil
}

func (a *validatingTestAgent) AtomicCutover(_ context.Context, req *agentv1.AtomicCutoverRequest) (*agentv1.AtomicCutoverResponse, error) {
	appDir := filepath.Join(a.appsRoot, req.GetAppId())
	if err := a.ensureContained(appDir, req.GetTargetReleaseDir()); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "target_release_dir escapes app root: %v", err)
	}
	a.mu.Lock()
	a.cutovers = append(a.cutovers, req.GetReleaseId())
	a.mu.Unlock()
	return &agentv1.AtomicCutoverResponse{
		ActiveReleaseDir:       req.GetTargetReleaseDir(),
		NginxConfigPath:        filepath.Join(a.appsRoot, "nginx", req.GetAppId()+".conf"),
		CutoverCompletedUnixMs: time.Now().UnixMilli(),
	}, nil
}

func (a *validatingTestAgent) ApplyServiceUnit(_ context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error) {
	appRoot := filepath.Join(a.appsRoot, req.GetAppId())
	if err := a.ensureContained(appRoot, req.GetWorkingDir()); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "working_dir escapes app root: %v", err)
	}
	var rw []string
	if h := req.GetHardening(); h != nil {
		for _, p := range h.GetReadWritePaths() {
			if err := a.ensureContained(appRoot, p); err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "read_write_path %q escapes app root: %v", p, err)
			}
			rw = append(rw, p)
		}
	}
	a.mu.Lock()
	a.unitRWPaths = append(a.unitRWPaths, rw)
	a.mu.Unlock()
	return &agentv1.ApplyServiceUnitResponse{
		UnitName: req.GetUnitName(),
		UnitPath: filepath.Join(a.appsRoot, "systemd", req.GetUnitName()),
	}, nil
}

func (a *validatingTestAgent) ManageProcess(_ context.Context, req *agentv1.ManageProcessRequest) (*agentv1.ManageProcessResponse, error) {
	return &agentv1.ManageProcessResponse{
		UnitName:    req.GetUnitName(),
		Status:      agentv1.ProcessStatus_PROCESS_STATUS_ACTIVE,
		ActiveState: "active",
	}, nil
}

func (a *validatingTestAgent) StageAndValidateNginx(_ context.Context, req *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error) {
	return &agentv1.StageAndValidateNginxResponse{
		StagedPath:       filepath.Join(a.appsRoot, "nginx-staging", req.GetAppId()+"-"+req.GetReleaseId()+".conf"),
		ConfigSha256:     "staged-sha256",
		Valid:            true,
		ValidationOutput: "syntax is ok",
	}, nil
}

func (a *validatingTestAgent) RemoveNginxSite(_ context.Context, req *agentv1.RemoveNginxSiteRequest) (*agentv1.RemoveNginxSiteResponse, error) {
	return &agentv1.RemoveNginxSiteResponse{
		Removed:    true,
		ConfigPath: filepath.Join(a.appsRoot, "nginx-managed", req.GetAppId()+".conf"),
	}, nil
}

func (a *validatingTestAgent) RunHealthProbe(_ context.Context, req *agentv1.RunHealthProbeRequest) (*agentv1.RunHealthProbeResponse, error) {
	a.mu.Lock()
	failPort := a.failProbePort
	a.mu.Unlock()
	if failPort != 0 && req.GetPort() == failPort {
		return &agentv1.RunHealthProbeResponse{
			Healthy:    false,
			StatusCode: 503,
			Message:    "unreachable probe port",
		}, nil
	}
	return &agentv1.RunHealthProbeResponse{
		Healthy:    true,
		StatusCode: 200,
		Message:    "ok",
	}, nil
}

func TestOrchestratorEndToEndEnvelopeHydrationDynamicNodeLookupAndCustomAppsRoot(t *testing.T) {
	pool, dsn := startTestPostgres(t)
	queueVK := startTestValkey(t, queue.PolicyNoEviction, true)
	cacheVK := startTestValkey(t, queue.PolicyAllKeysLRU, false)

	kek, kekB64 := generateTestKEK(t)
	enc, err := crypto.NewEncryptor(kek)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}

	// Start a real gRPC AgentServer (with strict schema validators + custom --apps-root containment)
	// on a temporary Unix domain socket.
	tempRoot := t.TempDir()
	customAppsRoot := filepath.Join(tempRoot, "apps-root")
	secretsDir := filepath.Join(tempRoot, "secrets")
	sockDir, err := os.MkdirTemp("/tmp", "hp-orch-*")
	if err != nil {
		t.Fatalf("MkdirTemp sockDir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "node-agent.sock")

	fakeBackend := &validatingTestAgent{
		appsRoot:   customAppsRoot,
		secretsDir: secretsDir,
	}
	grpcSrv := grpc.NewServer()
	agentv1.RegisterNodeAgentServiceServer(grpcSrv, agentserver.New(agentserver.Dependencies{
		Host:    fakeBackend,
		Systemd: fakeBackend,
		Nginx:   fakeBackend,
		Probe:   fakeBackend,
	}))
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	go func() { _ = grpcSrv.Serve(unixLn) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = unixLn.Close()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Boot cmd/orchestrator BEFORE the node is enrolled in PostgreSQL, with NO NODE_ADDRS and NO AgentDialer override!
	runner, err := Start(ctx, Config{
		DatabaseURL:       dsn,
		CacheRedisURL:     cacheVK.url,
		QueueRedisURL:     queueVK.url,
		BlobDir:           t.TempDir(),
		InstanceID:        "orch-live-e2e",
		HealthAddr:        "127.0.0.1:0",
		MasterKEKB64:      kekB64,
		LeaseTTL:          1 * time.Second,
		SweepInterval:     100 * time.Millisecond,
		StreamBlock:       50 * time.Millisecond,
		ClaimMinIdle:      200 * time.Millisecond,
		ClaimInterval:     100 * time.Millisecond,
		HeartbeatInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Start orchestrator: %v", err)
	}
	t.Cleanup(func() {
		sd, c := context.WithTimeout(context.Background(), 3*time.Second)
		defer c()
		_ = runner.Shutdown(sd)
	})

	// Dynamically enroll node into PostgreSQL AFTER orchestrator started (as panel-server POST /api/v1/nodes does).
	now := time.Now().UTC()
	if _, err := pool.Exec(ctx, `
		INSERT INTO tenancy_zones (id, slug, name, status, created_at, updated_at)
		VALUES ('zone_e2e1', 'zone-e2e-1', 'E2E Zone', 'active', $1, $1)
	`, now); err != nil {
		t.Fatalf("seed zone: %v", err)
	}
	nodeID := "node_dyn_e2e_1"
	if err := nodesrepo.NewPostgresRepository(pool).CreateNode(ctx, nodes.NodeInfo{
		ID:      nodeID,
		Name:    "dynamic-unix-node",
		Address: "unix://" + sockPath,
		Role:    nodes.RoleBoth,
		Status:  nodes.StatusOnline,
	}); err != nil {
		t.Fatalf("enroll node dynamically: %v", err)
	}

	// Create App + encrypted secret via applications/repo (as panel-server does).
	appStore := appsrepo.NewPostgresStore(pool)
	appID := "app_e2e0123456789abc"
	if err := appStore.CreateApp(ctx, applications.AppSpec{
		ID:             appID,
		Name:           "Live E2E App",
		Slug:           "live-e2e-app",
		ZoneID:         "zone_e2e1",
		TargetNodeID:   nodeID,
		BuildNodeID:    nodeID,
		ProviderID:     "go",
		RuntimeVersion: "1.24",
		Status:         applications.AppStatusActive,
		Port:           18500,
		PrimaryDomain:  "e2e.acme.test",
		Resources:      applications.ResourceLimits{CPUMillicores: 500, MemoryMB: 256, DiskGB: 5, TasksMax: 64},
	}); err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	secretVal := "ultra-secret-deploy-token-v1"
	secretCT, err := enc.Encrypt([]byte(secretVal))
	if err != nil {
		t.Fatalf("encrypt secret: %v", err)
	}
	if err := appStore.UpsertSecrets(ctx, appID, []applications.SecretRecord{
		{AppID: appID, Key: "APP_SECRET", Ciphertext: secretCT, UpdatedAt: now},
	}); err != nil {
		t.Fatalf("UpsertSecrets: %v", err)
	}

	// Submit DEPLOY_APP v1 through workflows/repo (writes _v:1 storedPayloadEnvelope into orchestrator_workflows!).
	wfStore := wfrepo.NewPostgresStore(pool)
	q := queue.NewRedisStreamQueue(queueVK.client)

	submitAndWait := func(wf workflows.Workflow) orchestrator.Workflow {
		t.Helper()
		saved, created, err := wfStore.CreateOrGetByIdempotencyKey(ctx, wf)
		if err != nil || !created {
			t.Fatalf("CreateOrGetByIdempotencyKey(%s): created=%v err=%v", wf.ID, created, err)
		}
		if _, err := q.Enqueue(ctx, orchrepo.DefaultWorkflowStream, []byte(fmt.Sprintf(`{"workflow_id":%q}`, saved.ID))); err != nil {
			t.Fatalf("Enqueue(%s): %v", saved.ID, err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			cur, err := runner.Store().GetWorkflow(ctx, saved.ID)
			if err == nil && cur.Status.IsTerminal() {
				return cur
			}
			time.Sleep(25 * time.Millisecond)
		}
		cur, _ := runner.Store().GetWorkflow(ctx, saved.ID)
		t.Fatalf("workflow %s timed out; status=%s stage=%s err=%s", saved.ID, cur.Status, cur.CurrentStage, cur.LastError)
		return cur
	}

	deployV1Wf := submitAndWait(workflows.Workflow{
		ID:             "wf_live_deploy_v1",
		Kind:           workflows.KindDeployApp,
		Status:         workflows.StatusPending,
		IdempotencyKey: "live-deploy-v1",
		AppID:          appID,
		NodeID:         nodeID,
		ZoneID:         "zone_e2e1",
		SubmittedBy:    "usr_admin",
		Payload:        []byte(`{"idempotency_key":"live-deploy-v1","release_id":"v1","exec_start":["/usr/bin/env","./app"],"skip_build":true,"readiness_probe":{"probe_type":"http","path":"/healthz","expected_status_code":200,"timeout_ms":1000}}`),
		CreatedAt:      now,
		UpdatedAt:      now,
	})
	if deployV1Wf.Status != orchestrator.StatusSucceeded {
		t.Fatalf("deploy v1 expected SUCCEEDED, got status=%s stage=%s err=%s", deployV1Wf.Status, deployV1Wf.CurrentStage, deployV1Wf.LastError)
	}

	// Verify plaintext secret NEVER landed in orchestrator_workflows.payload_json!
	var rawPayloadText string
	if err := pool.QueryRow(ctx, `SELECT payload_json::text FROM orchestrator_workflows WHERE id = $1`, deployV1Wf.ID).Scan(&rawPayloadText); err != nil {
		t.Fatalf("query payload_json: %v", err)
	}
	if bytes.Contains([]byte(rawPayloadText), []byte(secretVal)) {
		t.Fatal("plaintext secret MUST NOT be stored in orchestrator_workflows.payload_json")
	}

	// Verify decrypted secret WAS delivered to node-agent Stage 5 WriteSecretsFile!
	fakeBackend.mu.Lock()
	gotSecret := fakeBackend.secretsWritten["APP_SECRET"]
	fakeBackend.mu.Unlock()
	if gotSecret != secretVal {
		t.Fatalf("expected decrypted secret %q delivered to node-agent, got %q", secretVal, gotSecret)
	}

	// Rotate secret and deploy v2-bad targeting an unreachable readiness probe port:
	// must fail Stage 7, automatically roll back, restore v1's pinned secret, and keep v1 active!
	secretV2Val := "ultra-secret-deploy-token-v2-bad"
	secretV2CT, err := enc.Encrypt([]byte(secretV2Val))
	if err != nil {
		t.Fatalf("encrypt secret v2: %v", err)
	}
	if err := appStore.UpsertSecrets(ctx, appID, []applications.SecretRecord{
		{AppID: appID, Key: "APP_SECRET", Ciphertext: secretV2CT, UpdatedAt: now.Add(500 * time.Millisecond)},
	}); err != nil {
		t.Fatalf("UpsertSecrets v2: %v", err)
	}
	fakeBackend.mu.Lock()
	fakeBackend.failProbePort = 59999
	fakeBackend.mu.Unlock()

	deployBadWf := submitAndWait(workflows.Workflow{
		ID:             "wf_live_deploy_v2_bad",
		Kind:           workflows.KindDeployApp,
		Status:         workflows.StatusPending,
		IdempotencyKey: "live-deploy-v2-bad",
		AppID:          appID,
		NodeID:         nodeID,
		ZoneID:         "zone_e2e1",
		SubmittedBy:    "usr_admin",
		Payload:        []byte(`{"idempotency_key":"live-deploy-v2-bad","release_id":"v2-bad","skip_build":true,"readiness_probe":{"probe_type":"tcp","host":"127.0.0.1","port":59999,"timeout_ms":300}}`),
		CreatedAt:      now.Add(500 * time.Millisecond),
		UpdatedAt:      now.Add(500 * time.Millisecond),
	})
	if deployBadWf.Status != orchestrator.StatusRolledBack {
		t.Fatalf("v2-bad expected ROLLED_BACK, got status=%s stage=%s err=%s", deployBadWf.Status, deployBadWf.CurrentStage, deployBadWf.LastError)
	}
	fakeBackend.mu.Lock()
	restoredSecret := fakeBackend.secretsWritten["APP_SECRET"]
	fakeBackend.mu.Unlock()
	if restoredSecret != secretVal {
		t.Fatalf("expected Stage 7 rollback to restore v1 secret %q, got %q", secretVal, restoredSecret)
	}

	// Deploy v2, then submit a minimal _v:1 enveloped ROLLBACK_APP targeting v1!
	deployV2Wf := submitAndWait(workflows.Workflow{
		ID:             "wf_live_deploy_v2",
		Kind:           workflows.KindDeployApp,
		Status:         workflows.StatusPending,
		IdempotencyKey: "live-deploy-v2",
		AppID:          appID,
		NodeID:         nodeID,
		ZoneID:         "zone_e2e1",
		SubmittedBy:    "usr_admin",
		Payload:        []byte(`{"idempotency_key":"live-deploy-v2","release_id":"v2","skip_build":true}`),
		CreatedAt:      now.Add(time.Second),
		UpdatedAt:      now.Add(time.Second),
	})
	if deployV2Wf.Status != orchestrator.StatusSucceeded {
		t.Fatalf("deploy v2 expected SUCCEEDED, got status=%s stage=%s err=%s", deployV2Wf.Status, deployV2Wf.CurrentStage, deployV2Wf.LastError)
	}

	rbWf := submitAndWait(workflows.Workflow{
		ID:             "wf_live_rb_v1",
		Kind:           workflows.KindRollbackApp,
		Status:         workflows.StatusPending,
		IdempotencyKey: "live-rb-v1",
		AppID:          appID,
		NodeID:         nodeID,
		ZoneID:         "zone_e2e1",
		SubmittedBy:    "usr_admin",
		Payload:        []byte(`{"idempotency_key":"live-rb-v1","target_release_id":"v1"}`),
		CreatedAt:      now.Add(2 * time.Second),
		UpdatedAt:      now.Add(2 * time.Second),
	})
	if rbWf.Status != orchestrator.StatusSucceeded {
		t.Fatalf("rollback v1 expected SUCCEEDED, got status=%s stage=%s err=%s", rbWf.Status, rbWf.CurrentStage, rbWf.LastError)
	}

	// Verify all 4 ApplyServiceUnit calls (v1 + v2-bad + v2 + rollback v1) used custom --apps-root ReadWritePaths!
	fakeBackend.mu.Lock()
	rwCalls := append([][]string(nil), fakeBackend.unitRWPaths...)
	cutovers := append([]string(nil), fakeBackend.cutovers...)
	fakeBackend.mu.Unlock()

	if len(rwCalls) != 4 {
		t.Fatalf("expected 4 ApplyServiceUnit calls, got %d", len(rwCalls))
	}
	wantShared := filepath.Join(customAppsRoot, appID, "shared")
	wantLogs := filepath.Join(customAppsRoot, appID, "logs")
	for i, paths := range rwCalls {
		if len(paths) != 2 || paths[0] != wantShared || paths[1] != wantLogs {
			t.Fatalf("ApplyServiceUnit[%d]: expected ReadWritePaths [%q %q], got %v", i, wantShared, wantLogs, paths)
		}
	}
	if len(cutovers) != 3 || cutovers[0] != "v1" || cutovers[1] != "v2" || cutovers[2] != "v1" {
		t.Fatalf("unexpected cutover sequence: %v", cutovers)
	}
}

func TestHydrateMigrationPolicyNeverWeakensManualOnlyAndAuditSinkPersistsIdentityAuditLog(t *testing.T) {
	pool, dsn := startTestPostgres(t)
	queueVK := startTestValkey(t, queue.PolicyNoEviction, true)
	cacheVK := startTestValkey(t, queue.PolicyAllKeysLRU, false)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	now := time.Now().UTC()
	if _, err := pool.Exec(ctx, `
		INSERT INTO tenancy_zones (id, slug, name, status, created_at, updated_at)
		VALUES ('zone_mig1', 'zone-mig-1', 'Migration Zone', 'active', $1, $1)
	`, now); err != nil {
		t.Fatalf("seed zone: %v", err)
	}

	tempRoot := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "hp-mig-*")
	if err != nil {
		t.Fatalf("MkdirTemp sockDir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "mig-agent.sock")
	fakeBackend := &validatingTestAgent{
		appsRoot:   filepath.Join(tempRoot, "apps"),
		secretsDir: filepath.Join(tempRoot, "secrets"),
	}
	grpcSrv := grpc.NewServer()
	agentv1.RegisterNodeAgentServiceServer(grpcSrv, agentserver.New(agentserver.Dependencies{
		Host:    fakeBackend,
		Systemd: fakeBackend,
		Nginx:   fakeBackend,
		Probe:   fakeBackend,
	}))
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	go func() { _ = grpcSrv.Serve(unixLn) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = unixLn.Close()
	})

	nodeID := "node_mig_1"
	if err := nodesrepo.NewPostgresRepository(pool).CreateNode(ctx, nodes.NodeInfo{
		ID:      nodeID,
		Name:    "mig-node-1",
		Address: "unix://" + sockPath,
		Role:    nodes.RoleBoth,
		Status:  nodes.StatusOnline,
	}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	appStore := appsrepo.NewPostgresStore(pool)
	manualApp := applications.AppSpec{
		ID:              "app_mig_manual_1",
		Name:            "Billing Laravel",
		Slug:            "billing-laravel",
		ZoneID:          "zone_mig1",
		TargetNodeID:    nodeID,
		BuildNodeID:     nodeID,
		ProviderID:      "php",
		RuntimeVersion:  "8.3.20",
		MigrationPolicy: applications.MigrationPolicyManualOnly,
		Status:          applications.AppStatusActive,
		Port:            18600,
		PrimaryDomain:   "billing.mig.test",
	}
	if err := appStore.CreateApp(ctx, manualApp); err != nil {
		t.Fatalf("CreateApp manual: %v", err)
	}

	autoApp := applications.AppSpec{
		ID:              "app_mig_auto_1",
		Name:            "Auto App",
		Slug:            "auto-app",
		ZoneID:          "zone_mig1",
		TargetNodeID:    nodeID,
		BuildNodeID:     nodeID,
		ProviderID:      "php",
		RuntimeVersion:  "8.3.20",
		MigrationPolicy: applications.MigrationPolicyAuto,
		Status:          applications.AppStatusActive,
		Port:            18601,
		PrimaryDomain:   "auto.mig.test",
	}
	if err := appStore.CreateApp(ctx, autoApp); err != nil {
		t.Fatalf("CreateApp auto: %v", err)
	}

	// 1. Hydrator MUST default MANUAL_ONLY and NEVER allow weakening MANUAL_ONLY -> AUTO.
	hydrator := newPostgresAppHydrator(appStore, nil)
	wf := orchestrator.Workflow{ID: "wf_hyd_mig_1", WorkflowType: orchestrator.WorkflowDeployApp, AppID: manualApp.ID, NodeID: nodeID}
	gotManual, err := hydrator.HydrateDeployPayload(ctx, wf, orchestrator.DeployPayload{
		MigrationPolicy:      orchestrator.MigrationPolicyAuto,
		HasPendingMigrations: true,
		MigrationCommand:     []string{"/usr/bin/php", "artisan", "migrate", "--force"},
	})
	if err != nil {
		t.Fatalf("HydrateDeployPayload manual: %v", err)
	}
	if gotManual.MigrationPolicy != orchestrator.MigrationPolicyManualOnly {
		t.Fatalf("hydrator weakened MANUAL_ONLY to %q!", gotManual.MigrationPolicy)
	}

	// Tightening AUTO -> MANUAL_ONLY IS permitted.
	wfAuto := orchestrator.Workflow{ID: "wf_hyd_mig_2", WorkflowType: orchestrator.WorkflowDeployApp, AppID: autoApp.ID, NodeID: nodeID}
	gotTightened, err := hydrator.HydrateDeployPayload(ctx, wfAuto, orchestrator.DeployPayload{
		MigrationPolicy: orchestrator.MigrationPolicyManualOnly,
	})
	if err != nil {
		t.Fatalf("HydrateDeployPayload tighten: %v", err)
	}
	if gotTightened.MigrationPolicy != orchestrator.MigrationPolicyManualOnly {
		t.Fatalf("expected tightened policy MANUAL_ONLY, got %q", gotTightened.MigrationPolicy)
	}

	// 2. End-to-end Start(ctx, cfg) wires AuditSink via identity/repo and inserts into identity_audit_logs!
	runner, err := Start(ctx, Config{
		DatabaseURL:       dsn,
		CacheRedisURL:     cacheVK.url,
		QueueRedisURL:     queueVK.url,
		BlobDir:           t.TempDir(),
		InstanceID:        "orch-mig-audit-e2e",
		HealthAddr:        "127.0.0.1:0",
		LeaseTTL:          1 * time.Second,
		SweepInterval:     100 * time.Millisecond,
		StreamBlock:       50 * time.Millisecond,
		ClaimMinIdle:      200 * time.Millisecond,
		ClaimInterval:     100 * time.Millisecond,
		HeartbeatInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Start orchestrator: %v", err)
	}
	t.Cleanup(func() {
		sd, c := context.WithTimeout(context.Background(), 3*time.Second)
		defer c()
		_ = runner.Shutdown(sd)
	})

	wfStore := wfrepo.NewPostgresStore(pool)
	q := queue.NewRedisStreamQueue(queueVK.client)

	saved, created, err := wfStore.CreateOrGetByIdempotencyKey(ctx, workflows.Workflow{
		ID:             "wf_mig_skip_audit",
		Kind:           workflows.KindDeployApp,
		Status:         workflows.StatusPending,
		IdempotencyKey: "mig-skip-audit-001",
		AppID:          manualApp.ID,
		NodeID:         nodeID,
		ZoneID:         "zone_mig1",
		SubmittedBy:    "usr_ops_1",
		Payload:        []byte(`{"idempotency_key":"mig-skip-audit-001","release_id":"v1-mig","skip_build":true,"migration_policy":"AUTO","has_pending_migrations":true,"migration_command":["/usr/bin/php","artisan","migrate","--force"]}`),
		CreatedAt:      now,
		UpdatedAt:      now,
	})
	if err != nil || !created {
		t.Fatalf("CreateOrGetByIdempotencyKey: created=%v err=%v", created, err)
	}
	if _, err := q.Enqueue(ctx, orchrepo.DefaultWorkflowStream, []byte(fmt.Sprintf(`{"workflow_id":%q}`, saved.ID))); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	var finalWf orchestrator.Workflow
	for time.Now().Before(deadline) {
		cur, err := runner.Store().GetWorkflow(ctx, saved.ID)
		if err == nil && cur.Status.IsTerminal() {
			finalWf = cur
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if finalWf.Status != orchestrator.StatusSucceeded {
		t.Fatalf("expected SUCCEEDED, got status=%s stage=%s err=%s", finalWf.Status, finalWf.CurrentStage, finalWf.LastError)
	}

	// Verify real identity_audit_logs row written by cmd/orchestrator's AuditSink!
	auditLogs, err := identityrepo.NewPostgresRepository(pool).ListAuditLogs(ctx, identity.AuditLogFilter{
		Action: "deployment.migration_skipped",
	})
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	if len(auditLogs) != 1 {
		t.Fatalf("expected 1 identity_audit_logs row for deployment.migration_skipped, got %d", len(auditLogs))
	}
	if auditLogs[0].ResourceID != manualApp.ID ||
		auditLogs[0].ActorUserID != "usr_ops_1" ||
		auditLogs[0].Metadata["detail"] != "migrations skipped by policy" {
		t.Fatalf("unexpected identity_audit_logs entry: %+v", auditLogs[0])
	}
}
