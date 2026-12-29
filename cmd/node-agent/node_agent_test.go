package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func startTestNodeAgent(t *testing.T, cfg AgentRuntimeConfig) (agentv1.NodeAgentServiceClient, func()) {
	t.Helper()

	srv, err := BuildServer(cfg)
	if err != nil {
		t.Fatalf("BuildServer: %v", err)
	}

	readyCh := make(chan server.BoundAddresses, 1)
	srvCfg := BuildServerConfig(cfg)
	srvCfg.OnReady = func(addrs server.BoundAddresses) {
		readyCh <- addrs
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.ListenAndServe(ctx, srvCfg, srv)
	}()

	var bound server.BoundAddresses
	select {
	case bound = <-readyCh:
	case err := <-errCh:
		cancel()
		t.Fatalf("ListenAndServe failed before ready: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for node-agent listener to become ready")
	}

	conn, err := grpc.NewClient(
		"unix://"+bound.UnixSocketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		cancel()
		<-errCh
		t.Fatalf("grpc.NewClient: %v", err)
	}

	cleanup := func() {
		_ = conn.Close()
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("ListenAndServe returned unexpected error on shutdown: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("timed out waiting for ListenAndServe shutdown")
		}
	}

	return agentv1.NewNodeAgentServiceClient(conn), cleanup
}

func testRuntimeConfig(t *testing.T, dryRunOS bool) AgentRuntimeConfig {
	t.Helper()
	root := t.TempDir()
	return AgentRuntimeConfig{
		UnixSocket:      filepath.Join(root, "run", "agent.sock"),
		AppsRoot:        filepath.Join(root, "srv", "apps"),
		SecretsDir:      filepath.Join(root, "etc", "platform", "secrets"),
		NginxManagedDir: filepath.Join(root, "etc", "nginx", "platform-managed"),
		NginxStagingDir: filepath.Join(root, "var", "lib", "nginx-staging"),
		SystemdUnitsDir: filepath.Join(root, "etc", "systemd", "system"),
		LockDir:         filepath.Join(root, "run", "locks"),
		CgroupRoot:      filepath.Join(root, "sys", "fs", "cgroup"),
		DryRunOS:        dryRunOS,
		AgentVersion:    "0.1.0-test",
	}
}

func makeTarGzBytes(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for name, body := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar WriteHeader %s: %v", name, err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatalf("tar Write %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	return buf.Bytes()
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestNodeAgentEndToEndUnixSocket(t *testing.T) {
	cfg := testRuntimeConfig(t, false)
	client, cleanup := startTestNodeAgent(t, cfg)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Verify Unix socket mode is 0660.
	sockInfo, err := os.Stat(cfg.UnixSocket)
	if err != nil {
		t.Fatalf("stat unix socket: %v", err)
	}
	if got := sockInfo.Mode().Perm(); got != 0o660 {
		t.Fatalf("unix socket mode = %04o, want 0660", got)
	}

	// 1. GetHostInfo
	hostInfo, err := client.GetHostInfo(ctx, &agentv1.GetHostInfoRequest{})
	if err != nil {
		t.Fatalf("GetHostInfo: %v", err)
	}
	if hostInfo.GetHostname() == "" {
		t.Fatal("expected non-empty hostname")
	}
	if hostInfo.GetArch() != runtime.GOARCH {
		t.Fatalf("arch = %q, want %q", hostInfo.GetArch(), runtime.GOARCH)
	}
	if hostInfo.GetCpuCores() <= 0 {
		t.Fatalf("cpu_cores = %d, want > 0", hostInfo.GetCpuCores())
	}
	if hostInfo.GetAgentVersion() != "0.1.0-test" {
		t.Fatalf("agent_version = %q, want %q", hostInfo.GetAgentVersion(), "0.1.0-test")
	}

	// 2. EnsureAppUser (0750 directories under AppsRoot)
	const (
		appID   = "demo-app"
		shortID = "demo01"
	)
	userResp, err := client.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{
		AppId:   appID,
		ShortId: shortID,
	})
	if err != nil {
		t.Fatalf("EnsureAppUser: %v", err)
	}
	if userResp.GetUsername() != "app_"+shortID {
		t.Fatalf("username = %q, want %q", userResp.GetUsername(), "app_"+shortID)
	}
	expectedAppDir := filepath.Join(cfg.AppsRoot, appID)
	if userResp.GetAppDir() != expectedAppDir {
		t.Fatalf("app_dir = %q, want %q", userResp.GetAppDir(), expectedAppDir)
	}
	for _, dir := range []string{
		userResp.GetAppDir(),
		userResp.GetReleasesDir(),
		userResp.GetSharedDir(),
		userResp.GetLogsDir(),
	} {
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}
		if !fi.IsDir() {
			t.Fatalf("%s is not a directory", dir)
		}
		if got := fi.Mode().Perm(); got != 0o750 {
			t.Fatalf("dir %s mode = %04o, want 0750", dir, got)
		}
	}

	// 3. WriteSecretsFile (atomic 0640 on disk)
	secretsResp, err := client.WriteSecretsFile(ctx, &agentv1.WriteSecretsFileRequest{
		AppId:   appID,
		ShortId: shortID,
		Uid:     userResp.GetUid(),
		Gid:     userResp.GetGid(),
		Env: map[string]string{
			"Z_KEY":        "zval",
			"DATABASE_URL": "postgres://localhost/demo",
		},
	})
	if err != nil {
		t.Fatalf("WriteSecretsFile: %v", err)
	}
	expectedSecretsPath := filepath.Join(cfg.SecretsDir, appID+".env")
	if secretsResp.GetPath() != expectedSecretsPath {
		t.Fatalf("secrets path = %q, want %q", secretsResp.GetPath(), expectedSecretsPath)
	}
	if secretsResp.GetFileMode() != 0o640 {
		t.Fatalf("secrets file_mode = %04o, want 0640", secretsResp.GetFileMode())
	}
	if secretsResp.GetKeyCount() != 2 {
		t.Fatalf("secrets key_count = %d, want 2", secretsResp.GetKeyCount())
	}
	secInfo, err := os.Stat(expectedSecretsPath)
	if err != nil {
		t.Fatalf("stat secrets file: %v", err)
	}
	if got := secInfo.Mode().Perm(); got != 0o640 {
		t.Fatalf("secrets disk mode = %04o, want 0640", got)
	}
	secBytes, err := os.ReadFile(expectedSecretsPath)
	if err != nil {
		t.Fatalf("read secrets file: %v", err)
	}
	wantSecContent := "DATABASE_URL=postgres://localhost/demo\nZ_KEY=zval\n"
	if string(secBytes) != wantSecContent {
		t.Fatalf("secrets content = %q, want %q", string(secBytes), wantSecContent)
	}
	if secretsResp.GetSha256() != sha256HexBytes(secBytes) {
		t.Fatalf("secrets sha256 = %q, want %q", secretsResp.GetSha256(), sha256HexBytes(secBytes))
	}

	// 4. StageRelease (archive + checksum verification + binary)
	archive1 := makeTarGzBytes(t, map[string]string{
		"index.html":   "<h1>release 1</h1>",
		"bin/app.conf": "port=18080\n",
	})
	archive1SHA := sha256HexBytes(archive1)

	// Checksum mismatch must fail closed.
	_, err = client.StageRelease(ctx, &agentv1.StageReleaseRequest{
		AppId:          appID,
		ReleaseId:      "rel-bad",
		SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_ARCHIVE,
		InlineArtifact: archive1,
		ExpectedSha256: strings.Repeat("0", 64),
	})
	if err == nil {
		t.Fatal("expected StageRelease with mismatched SHA-256 to fail")
	}

	stage1, err := client.StageRelease(ctx, &agentv1.StageReleaseRequest{
		AppId:          appID,
		ReleaseId:      "rel-001",
		SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_ARCHIVE,
		InlineArtifact: archive1,
		ExpectedSha256: archive1SHA,
	})
	if err != nil {
		t.Fatalf("StageRelease rel-001: %v", err)
	}
	if stage1.GetArtifactSha256() != archive1SHA {
		t.Fatalf("stage1 sha256 = %q, want %q", stage1.GetArtifactSha256(), archive1SHA)
	}
	if stage1.GetSizeBytes() <= 0 {
		t.Fatalf("stage1 size_bytes = %d, want > 0", stage1.GetSizeBytes())
	}
	extractedHTML, err := os.ReadFile(filepath.Join(stage1.GetReleaseDir(), "index.html"))
	if err != nil {
		t.Fatalf("read extracted index.html: %v", err)
	}
	if string(extractedHTML) != "<h1>release 1</h1>" {
		t.Fatalf("extracted index.html = %q", string(extractedHTML))
	}

	binPayload := []byte("#!/bin/sh\necho rel-002\n")
	stage2, err := client.StageRelease(ctx, &agentv1.StageReleaseRequest{
		AppId:          appID,
		ReleaseId:      "rel-002",
		SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BINARY,
		InlineArtifact: binPayload,
		ExpectedSha256: sha256HexBytes(binPayload),
	})
	if err != nil {
		t.Fatalf("StageRelease rel-002: %v", err)
	}

	// 5. AtomicCutover (atomic rename(2) current symlink flip)
	cut1, err := client.AtomicCutover(ctx, &agentv1.AtomicCutoverRequest{
		AppId:            appID,
		ReleaseId:        "rel-001",
		TargetReleaseDir: stage1.GetReleaseDir(),
	})
	if err != nil {
		t.Fatalf("AtomicCutover rel-001: %v", err)
	}
	if cut1.GetActiveReleaseDir() != stage1.GetReleaseDir() {
		t.Fatalf("cut1 active = %q, want %q", cut1.GetActiveReleaseDir(), stage1.GetReleaseDir())
	}
	if cut1.GetPreviousReleaseDir() != "" {
		t.Fatalf("cut1 previous = %q, want empty", cut1.GetPreviousReleaseDir())
	}
	currentLink := filepath.Join(cfg.AppsRoot, appID, "current")
	linkTarget, err := os.Readlink(currentLink)
	if err != nil {
		t.Fatalf("readlink current: %v", err)
	}
	if linkTarget != stage1.GetReleaseDir() {
		t.Fatalf("current symlink = %q, want %q", linkTarget, stage1.GetReleaseDir())
	}

	cut2, err := client.AtomicCutover(ctx, &agentv1.AtomicCutoverRequest{
		AppId:            appID,
		ReleaseId:        "rel-002",
		TargetReleaseDir: stage2.GetReleaseDir(),
	})
	if err != nil {
		t.Fatalf("AtomicCutover rel-002: %v", err)
	}
	if cut2.GetActiveReleaseDir() != stage2.GetReleaseDir() {
		t.Fatalf("cut2 active = %q, want %q", cut2.GetActiveReleaseDir(), stage2.GetReleaseDir())
	}
	if cut2.GetPreviousReleaseDir() != stage1.GetReleaseDir() {
		t.Fatalf("cut2 previous = %q, want %q", cut2.GetPreviousReleaseDir(), stage1.GetReleaseDir())
	}
	linkTarget, err = os.Readlink(currentLink)
	if err != nil {
		t.Fatalf("readlink current after flip: %v", err)
	}
	if linkTarget != stage2.GetReleaseDir() {
		t.Fatalf("current symlink after flip = %q, want %q", linkTarget, stage2.GetReleaseDir())
	}

	// 6. CheckDrift: clean -> checksum drift -> permission drift -> missing file
	cleanDrift, err := client.CheckDrift(ctx, &agentv1.CheckDriftRequest{
		AppId: appID,
		Assets: []*agentv1.ManagedAsset{
			{
				AssetType:      "secrets_env",
				Path:           expectedSecretsPath,
				ExpectedSha256: secretsResp.GetSha256(),
				ExpectedMode:   0o640,
			},
		},
	})
	if err != nil {
		t.Fatalf("CheckDrift clean: %v", err)
	}
	if cleanDrift.GetDrifted() || len(cleanDrift.GetItems()) != 0 {
		t.Fatalf("expected no drift on clean secrets file, got drifted=%v items=%v", cleanDrift.GetDrifted(), cleanDrift.GetItems())
	}

	// Tamper content AND permissions on secrets file.
	if err := os.WriteFile(expectedSecretsPath, []byte("TAMPERED=1\n"), 0o640); err != nil {
		t.Fatalf("tamper secrets content: %v", err)
	}
	if err := os.Chmod(expectedSecretsPath, 0o644); err != nil {
		t.Fatalf("tamper secrets mode: %v", err)
	}

	missingPath := filepath.Join(cfg.NginxManagedDir, appID+".conf")
	tamperedDrift, err := client.CheckDrift(ctx, &agentv1.CheckDriftRequest{
		AppId: appID,
		Assets: []*agentv1.ManagedAsset{
			{
				AssetType:      "secrets_env",
				Path:           expectedSecretsPath,
				ExpectedSha256: secretsResp.GetSha256(),
				ExpectedMode:   0o640,
			},
			{
				AssetType: "nginx_site",
				Path:      missingPath,
			},
		},
	})
	if err != nil {
		t.Fatalf("CheckDrift tampered: %v", err)
	}
	if !tamperedDrift.GetDrifted() {
		t.Fatal("expected drifted=true after tampering")
	}

	foundKinds := map[agentv1.DriftKind]bool{}
	for _, item := range tamperedDrift.GetItems() {
		foundKinds[item.GetDriftKind()] = true
	}
	for _, want := range []agentv1.DriftKind{
		agentv1.DriftKind_DRIFT_KIND_CHECKSUM_MISMATCH,
		agentv1.DriftKind_DRIFT_KIND_PERMISSION_DRIFT,
		agentv1.DriftKind_DRIFT_KIND_MISSING_FILE,
	} {
		if !foundKinds[want] {
			t.Fatalf("expected drift kind %v in items %+v", want, tamperedDrift.GetItems())
		}
	}
}

func TestNodeAgentBuildProbeMetricsLogsAndDryRunOS(t *testing.T) {
	cfg := testRuntimeConfig(t, true)
	client, cleanup := startTestNodeAgent(t, cfg)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	const appID = "webapp01"
	userResp, err := client.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{
		AppId:   appID,
		ShortId: "web01",
	})
	if err != nil {
		t.Fatalf("EnsureAppUser: %v", err)
	}

	stageResp, err := client.StageRelease(ctx, &agentv1.StageReleaseRequest{
		AppId:          appID,
		ReleaseId:      "rel-100",
		SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB,
		InlineArtifact: []byte("hello-world\n"),
	})
	if err != nil {
		t.Fatalf("StageRelease: %v", err)
	}

	// 1. RunBuild streams real argv output (no shell).
	buildStream, err := client.RunBuild(ctx, &agentv1.RunBuildRequest{
		AppId:          appID,
		ReleaseId:      "rel-100",
		ReleaseDir:     stageResp.GetReleaseDir(),
		Command:        []string{"/usr/bin/env", "GREETING=hi", "printenv", "GREETING"},
		TimeoutSeconds: 10,
	})
	if err != nil {
		t.Fatalf("RunBuild start: %v", err)
	}
	var outBuf bytes.Buffer
	var sawDone bool
	for {
		chunk, err := buildStream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("RunBuild Recv: %v", err)
		}
		if len(chunk.GetData()) > 0 {
			outBuf.Write(chunk.GetData())
		}
		if chunk.GetDone() {
			sawDone = true
			if chunk.GetExitCode() != 0 {
				t.Fatalf("RunBuild exit_code = %d, want 0 (err=%s)", chunk.GetExitCode(), chunk.GetErrorMessage())
			}
		}
	}
	if !sawDone {
		t.Fatal("expected final done=true chunk from RunBuild")
	}
	if strings.TrimSpace(outBuf.String()) != "hi" {
		t.Fatalf("RunBuild output = %q, want %q", outBuf.String(), "hi\n")
	}

	// Shell binary must be rejected fail-closed.
	badStream, err := client.RunBuild(ctx, &agentv1.RunBuildRequest{
		AppId:      appID,
		ReleaseId:  "rel-100",
		ReleaseDir: stageResp.GetReleaseDir(),
		Command:    []string{"/bin/sh", "-c", "echo pwn"},
	})
	if err == nil {
		_, err = badStream.Recv()
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for shell command, got %v", err)
	}

	// 2. ApplyServiceUnit (dry-run OS writes real hardened unit file).
	secResp, err := client.WriteSecretsFile(ctx, &agentv1.WriteSecretsFileRequest{
		AppId: appID,
		Env:   map[string]string{"PORT": "18080"},
	})
	if err != nil {
		t.Fatalf("WriteSecretsFile: %v", err)
	}
	unitResp, err := client.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
		AppId:           appID,
		ReleaseId:       "rel-100",
		UnitName:        "hp-webapp01.service",
		Username:        userResp.GetUsername(),
		GroupName:       userResp.GetGroupName(),
		WorkingDir:      stageResp.GetReleaseDir(),
		ExecStart:       []string{"/usr/bin/env", "node", "server.js"},
		EnvironmentFile: secResp.GetPath(),
		Limits: &agentv1.CgroupLimits{
			CpuQuotaPercent: 100,
			MemoryHighMb:    256,
			MemoryMaxMb:     512,
			TasksMax:        64,
			OomPolicy:       "kill",
		},
	})
	if err != nil {
		t.Fatalf("ApplyServiceUnit: %v", err)
	}
	unitBytes, err := os.ReadFile(unitResp.GetUnitPath())
	if err != nil {
		t.Fatalf("read applied unit file: %v", err)
	}
	if !strings.Contains(string(unitBytes), "NoNewPrivileges=true") {
		t.Fatalf("rendered unit missing hardening directive:\n%s", string(unitBytes))
	}

	// 3. StageAndValidateNginx + AtomicCutover promotion (dry-run OS).
	nginxResp, err := client.StageAndValidateNginx(ctx, &agentv1.StageAndValidateNginxRequest{
		AppId:       appID,
		ReleaseId:   "rel-100",
		ServerNames: []string{"webapp01.example.com"},
		Upstream: &agentv1.UpstreamTarget{
			Kind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP,
			Host: "127.0.0.1",
			Port: 18080,
		},
	})
	if err != nil {
		t.Fatalf("StageAndValidateNginx: %v", err)
	}
	if !nginxResp.GetValid() {
		t.Fatalf("expected valid=true, got %+v", nginxResp)
	}
	cutResp, err := client.AtomicCutover(ctx, &agentv1.AtomicCutoverRequest{
		AppId:            appID,
		ReleaseId:        "rel-100",
		TargetReleaseDir: stageResp.GetReleaseDir(),
		StagedNginxPath:  nginxResp.GetStagedPath(),
		ReloadNginx:      true,
	})
	if err != nil {
		t.Fatalf("AtomicCutover with nginx: %v", err)
	}
	liveNginxBytes, err := os.ReadFile(cutResp.GetNginxConfigPath())
	if err != nil {
		t.Fatalf("read promoted nginx config: %v", err)
	}
	if !strings.Contains(string(liveNginxBytes), "server_name webapp01.example.com;") {
		t.Fatalf("promoted nginx config missing server_name:\n%s", string(liveNginxBytes))
	}

	// 4. RunHealthProbe: HTTP, TCP, and Command probes.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ready"}`))
	}))
	defer ts.Close()

	httpProbe, err := client.RunHealthProbe(ctx, &agentv1.RunHealthProbeRequest{
		AppId:                 appID,
		ProbeType:             agentv1.ProbeType_PROBE_TYPE_HTTP,
		Url:                   ts.URL,
		ExpectedStatusCode:    200,
		ExpectedBodySubstring: `"ready"`,
		TimeoutMs:             3000,
	})
	if err != nil {
		t.Fatalf("RunHealthProbe HTTP: %v", err)
	}
	if !httpProbe.GetHealthy() || httpProbe.GetStatusCode() != 200 {
		t.Fatalf("expected healthy HTTP probe, got %+v", httpProbe)
	}

	// Bind a TCP listener in the managed port range 10000-60000.
	tcpLn, tcpPort := listenManagedPort(t)
	defer tcpLn.Close()

	tcpProbe, err := client.RunHealthProbe(ctx, &agentv1.RunHealthProbeRequest{
		AppId:     appID,
		ProbeType: agentv1.ProbeType_PROBE_TYPE_TCP,
		Host:      "127.0.0.1",
		Port:      tcpPort,
		TimeoutMs: 2000,
	})
	if err != nil {
		t.Fatalf("RunHealthProbe TCP: %v", err)
	}
	if !tcpProbe.GetHealthy() {
		t.Fatalf("expected healthy TCP probe, got %+v", tcpProbe)
	}

	cmdProbe, err := client.RunHealthProbe(ctx, &agentv1.RunHealthProbeRequest{
		AppId:     appID,
		ProbeType: agentv1.ProbeType_PROBE_TYPE_COMMAND,
		Command:   []string{"true"},
		TimeoutMs: 2000,
	})
	if err != nil {
		t.Fatalf("RunHealthProbe COMMAND: %v", err)
	}
	if !cmdProbe.GetHealthy() {
		t.Fatalf("expected healthy command probe, got %+v", cmdProbe)
	}

	// 5. GetMetrics against synthetic cgroups v2 directory.
	cgDir := filepath.Join(cfg.CgroupRoot, "system.slice", "hp-webapp01.service")
	if err := os.MkdirAll(cgDir, 0o755); err != nil {
		t.Fatalf("mkdir synthetic cgroup: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cgDir, "cpu.stat"), []byte("usage_usec 123456\nuser_usec 100000\nsystem_usec 23456\n"), 0o644); err != nil {
		t.Fatalf("write cpu.stat: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cgDir, "memory.current"), []byte("67108864\n"), 0o644); err != nil {
		t.Fatalf("write memory.current: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cgDir, "memory.max"), []byte("536870912\n"), 0o644); err != nil {
		t.Fatalf("write memory.max: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cgDir, "memory.events"), []byte("oom 1\noom_kill 2\n"), 0o644); err != nil {
		t.Fatalf("write memory.events: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cgDir, "pids.current"), []byte("7\n"), 0o644); err != nil {
		t.Fatalf("write pids.current: %v", err)
	}

	metricsResp, err := client.GetMetrics(ctx, &agentv1.GetMetricsRequest{
		AppId:      appID,
		CgroupPath: cgDir,
	})
	if err != nil {
		t.Fatalf("GetMetrics: %v", err)
	}
	if metricsResp.GetCpuUsageUsec() != 123456 || metricsResp.GetMemoryCurrentBytes() != 67108864 ||
		metricsResp.GetOomKillCount() != 2 || metricsResp.GetPidsCurrent() != 7 || metricsResp.GetDiskUsageBytes() == 0 {
		t.Fatalf("unexpected metrics response: %+v", metricsResp)
	}

	// 6. StreamLogs reading app nginx access log.
	logPath := filepath.Join(userResp.GetLogsDir(), "nginx-access.log")
	if err := os.WriteFile(logPath, []byte("line-1\nline-2\nline-3\n"), 0o640); err != nil {
		t.Fatalf("write nginx-access.log: %v", err)
	}
	logStream, err := client.StreamLogs(ctx, &agentv1.StreamLogsRequest{
		AppId:     appID,
		Source:    agentv1.LogSource_LOG_SOURCE_NGINX_ACCESS,
		TailLines: 2,
	})
	if err != nil {
		t.Fatalf("StreamLogs: %v", err)
	}
	var lines []string
	for {
		chunk, err := logStream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("StreamLogs Recv: %v", err)
		}
		lines = append(lines, chunk.GetLine())
	}
	if len(lines) != 2 || lines[0] != "line-2" || lines[1] != "line-3" {
		t.Fatalf("StreamLogs lines = %v, want [line-2 line-3]", lines)
	}
}

func TestParseConfigFlagsAndEnv(t *testing.T) {
	t.Setenv("NODE_AGENT_UNIX_SOCKET", "/tmp/env.sock")
	t.Setenv("NODE_AGENT_APPS_ROOT", "/tmp/env-apps")
	t.Setenv("NODE_AGENT_DRY_RUN_OS", "true")

	cfg, err := parseConfig([]string{
		"--apps-root=/tmp/flag-apps",
		"--secrets-dir=/tmp/flag-secrets",
		"--nginx-managed-dir=/tmp/flag-nginx-live",
		"--nginx-staging-dir=/tmp/flag-nginx-stage",
		"--systemd-dir=/tmp/flag-systemd",
		"--lock-dir=/tmp/flag-locks",
		"--mtls-addr=127.0.0.1:9443",
		"--ca-cert=/tmp/ca.pem",
		"--server-cert=/tmp/srv.pem",
		"--server-key=/tmp/srv.key",
	})
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.UnixSocket != "/tmp/env.sock" {
		t.Fatalf("UnixSocket = %q, want /tmp/env.sock", cfg.UnixSocket)
	}
	if cfg.AppsRoot != "/tmp/flag-apps" {
		t.Fatalf("AppsRoot = %q, want /tmp/flag-apps", cfg.AppsRoot)
	}
	if cfg.SecretsDir != "/tmp/flag-secrets" {
		t.Fatalf("SecretsDir = %q, want /tmp/flag-secrets", cfg.SecretsDir)
	}
	if cfg.NginxManagedDir != "/tmp/flag-nginx-live" || cfg.NginxStagingDir != "/tmp/flag-nginx-stage" {
		t.Fatalf("unexpected nginx dirs: managed=%q staging=%q", cfg.NginxManagedDir, cfg.NginxStagingDir)
	}
	if cfg.SystemdUnitsDir != "/tmp/flag-systemd" || cfg.LockDir != "/tmp/flag-locks" {
		t.Fatalf("unexpected systemd/lock dirs: systemd=%q lock=%q", cfg.SystemdUnitsDir, cfg.LockDir)
	}
	if cfg.MTLSAddr != "127.0.0.1:9443" || cfg.CACertFile != "/tmp/ca.pem" || cfg.ServerCertFile != "/tmp/srv.pem" || cfg.ServerKeyFile != "/tmp/srv.key" {
		t.Fatalf("unexpected mTLS config: %+v", cfg)
	}
	if !cfg.DryRunOS {
		t.Fatal("expected DryRunOS=true from env")
	}
}

func listenManagedPort(t *testing.T) (net.Listener, int32) {
	t.Helper()
	for port := int32(18400); port < 18500; port++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			return ln, port
		}
	}
	t.Fatal("could not find an open managed TCP port in 18400-18499")
	return nil, 0
}

func TestSecurityAndEdgeCases(t *testing.T) {
	cfg := testRuntimeConfig(t, true)
	client, cleanup := startTestNodeAgent(t, cfg)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	const appID = "sec-app01"
	if _, err := client.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{
		AppId:   appID,
		ShortId: "sec01",
	}); err != nil {
		t.Fatalf("EnsureAppUser: %v", err)
	}

	// 1. TarSlip path traversal archive must be rejected fail-closed.
	evilTar := makeTarGzBytes(t, map[string]string{
		"../escaped.txt": "pwned",
	})
	_, err := client.StageRelease(ctx, &agentv1.StageReleaseRequest{
		AppId:          appID,
		ReleaseId:      "rel-evil",
		SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_ARCHIVE,
		InlineArtifact: evilTar,
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for TarSlip archive, got %v", err)
	}

	// 2. AtomicCutover must reject target_release_dir outside the app's root directory.
	outsideDir := t.TempDir()
	_, err = client.AtomicCutover(ctx, &agentv1.AtomicCutoverRequest{
		AppId:            appID,
		ReleaseId:        "rel-out",
		TargetReleaseDir: outsideDir,
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for out-of-root cutover target, got %v", err)
	}

	// 3. Unhealthy HTTP and command probes report Healthy=false cleanly.
	ts500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer ts500.Close()

	httpFail, err := client.RunHealthProbe(ctx, &agentv1.RunHealthProbeRequest{
		AppId:              appID,
		ProbeType:          agentv1.ProbeType_PROBE_TYPE_HTTP,
		Url:                ts500.URL,
		ExpectedStatusCode: 200,
		TimeoutMs:          2000,
	})
	if err != nil {
		t.Fatalf("RunHealthProbe HTTP 500: %v", err)
	}
	if httpFail.GetHealthy() || httpFail.GetStatusCode() != 500 {
		t.Fatalf("expected unhealthy HTTP 500 probe, got %+v", httpFail)
	}

	cmdFail, err := client.RunHealthProbe(ctx, &agentv1.RunHealthProbeRequest{
		AppId:     appID,
		ProbeType: agentv1.ProbeType_PROBE_TYPE_COMMAND,
		Command:   []string{"false"},
		TimeoutMs: 2000,
	})
	if err != nil {
		t.Fatalf("RunHealthProbe COMMAND false: %v", err)
	}
	if cmdFail.GetHealthy() || cmdFail.GetStatusCode() == 0 {
		t.Fatalf("expected unhealthy command probe, got %+v", cmdFail)
	}

	// 4. ManageProcess dry-run checks unit existence on disk.
	_, err = client.ManageProcess(ctx, &agentv1.ManageProcessRequest{
		AppId:    appID,
		UnitName: "hp-missing.service",
		Action:   agentv1.ProcessAction_PROCESS_ACTION_STATUS,
	})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("expected NotFound for missing unit, got %v", err)
	}
}

func TestPerAppPathContainmentAndCutoverRollback(t *testing.T) {
	cfg := testRuntimeConfig(t, true)
	client, cleanup := startTestNodeAgent(t, cfg)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	const (
		appA = "tenant-a"
		appB = "tenant-b"
	)
	for _, pair := range [][2]string{{appA, "ta01"}, {appB, "tb01"}} {
		if _, err := client.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{
			AppId:   pair[0],
			ShortId: pair[1],
		}); err != nil {
			t.Fatalf("EnsureAppUser %s: %v", pair[0], err)
		}
	}

	secB, err := client.WriteSecretsFile(ctx, &agentv1.WriteSecretsFileRequest{
		AppId: appB,
		Env:   map[string]string{"SECRET_B": "top-secret"},
	})
	if err != nil {
		t.Fatalf("WriteSecretsFile appB: %v", err)
	}
	stageA1, err := client.StageRelease(ctx, &agentv1.StageReleaseRequest{
		AppId:          appA,
		ReleaseId:      "rel-001",
		SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB,
		InlineArtifact: []byte("v1"),
	})
	if err != nil {
		t.Fatalf("StageRelease appA rel-001: %v", err)
	}
	stageA2, err := client.StageRelease(ctx, &agentv1.StageReleaseRequest{
		AppId:          appA,
		ReleaseId:      "rel-002",
		SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB,
		InlineArtifact: []byte("v2"),
	})
	if err != nil {
		t.Fatalf("StageRelease appA rel-002: %v", err)
	}
	stageB1, err := client.StageRelease(ctx, &agentv1.StageReleaseRequest{
		AppId:          appB,
		ReleaseId:      "rel-001",
		SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB,
		InlineArtifact: []byte("b1"),
	})
	if err != nil {
		t.Fatalf("StageRelease appB rel-001: %v", err)
	}

	// (a1) RunBuild: reject cross-app EnvFilePath.
	st, err := client.RunBuild(ctx, &agentv1.RunBuildRequest{
		AppId:       appA,
		ReleaseId:   "rel-001",
		ReleaseDir:  stageA1.GetReleaseDir(),
		EnvFilePath: secB.GetPath(),
		Command:     []string{"/usr/bin/env"},
	})
	if err == nil {
		_, err = st.Recv()
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for cross-app EnvFilePath in RunBuild, got %v", err)
	}

	// (a2) RunBuild: reject cross-app ReleaseDir.
	st, err = client.RunBuild(ctx, &agentv1.RunBuildRequest{
		AppId:      appA,
		ReleaseId:  "rel-001",
		ReleaseDir: stageB1.GetReleaseDir(),
		Command:    []string{"/usr/bin/env"},
	})
	if err == nil {
		_, err = st.Recv()
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for cross-app ReleaseDir in RunBuild, got %v", err)
	}

	validLimits := &agentv1.CgroupLimits{
		CpuQuotaPercent: 100,
		MemoryHighMb:    128,
		MemoryMaxMb:     256,
		TasksMax:        32,
	}

	// (a3) ApplyServiceUnit: reject cross-app EnvironmentFile.
	_, err = client.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
		AppId:           appA,
		ReleaseId:       "rel-001",
		UnitName:        "hp-tenant-a.service",
		Username:        "app_ta01",
		GroupName:       "app_ta01",
		WorkingDir:      stageA1.GetReleaseDir(),
		ExecStart:       []string{"/usr/bin/env", "true"},
		EnvironmentFile: secB.GetPath(),
		Limits:          validLimits,
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for cross-app EnvironmentFile in ApplyServiceUnit, got %v", err)
	}

	// (a4) ApplyServiceUnit: reject cross-app WorkingDir.
	_, err = client.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
		AppId:      appA,
		ReleaseId:  "rel-001",
		UnitName:   "hp-tenant-a.service",
		Username:   "app_ta01",
		GroupName:  "app_ta01",
		WorkingDir: stageB1.GetReleaseDir(),
		ExecStart:  []string{"/usr/bin/env", "true"},
		Limits:     validLimits,
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for cross-app WorkingDir in ApplyServiceUnit, got %v", err)
	}

	// (a5) ApplyServiceUnit: reject cross-app Hardening.ReadWritePaths.
	_, err = client.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
		AppId:      appA,
		ReleaseId:  "rel-001",
		UnitName:   "hp-tenant-a.service",
		Username:   "app_ta01",
		GroupName:  "app_ta01",
		WorkingDir: stageA1.GetReleaseDir(),
		ExecStart:  []string{"/usr/bin/env", "true"},
		Limits:     validLimits,
		Hardening: &agentv1.HardeningOptions{
			ReadWritePaths: []string{filepath.Join(cfg.AppsRoot, appB, "shared")},
		},
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for cross-app ReadWritePaths in ApplyServiceUnit, got %v", err)
	}

	// (a6) GetMetrics: reject CgroupPath outside CgroupRoot.
	_, err = client.GetMetrics(ctx, &agentv1.GetMetricsRequest{
		AppId:      appA,
		CgroupPath: filepath.Join(cfg.AppsRoot, appB),
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for CgroupPath outside CgroupRoot, got %v", err)
	}

	// (b1) AtomicCutover failure on initial deploy (no prior current symlink) must remove current symlink.
	currentLinkA := filepath.Join(cfg.AppsRoot, appA, "current")
	missingStagedNginx := filepath.Join(cfg.NginxStagingDir, "does-not-exist.conf")
	_, err = client.AtomicCutover(ctx, &agentv1.AtomicCutoverRequest{
		AppId:            appA,
		ReleaseId:        "rel-001",
		TargetReleaseDir: stageA1.GetReleaseDir(),
		StagedNginxPath:  missingStagedNginx,
	})
	if err == nil {
		t.Fatal("expected AtomicCutover to fail when staged nginx config is missing")
	}
	if _, lerr := os.Lstat(currentLinkA); !os.IsNotExist(lerr) {
		t.Fatalf("expected current symlink to be removed after failed initial cutover, lstat err=%v", lerr)
	}

	// (b2) AtomicCutover failure after an active release must restore previous current symlink.
	if _, err := client.AtomicCutover(ctx, &agentv1.AtomicCutoverRequest{
		AppId:            appA,
		ReleaseId:        "rel-001",
		TargetReleaseDir: stageA1.GetReleaseDir(),
	}); err != nil {
		t.Fatalf("initial AtomicCutover rel-001: %v", err)
	}

	_, err = client.AtomicCutover(ctx, &agentv1.AtomicCutoverRequest{
		AppId:            appA,
		ReleaseId:        "rel-002",
		TargetReleaseDir: stageA2.GetReleaseDir(),
		StagedNginxPath:  missingStagedNginx,
	})
	if err == nil {
		t.Fatal("expected AtomicCutover rel-002 to fail when staged nginx config is missing")
	}
	gotTarget, err := os.Readlink(currentLinkA)
	if err != nil {
		t.Fatalf("readlink current after failed cutover: %v", err)
	}
	if gotTarget != stageA1.GetReleaseDir() {
		t.Fatalf("current symlink = %q after failed cutover, want restored %q", gotTarget, stageA1.GetReleaseDir())
	}
}

func TestRunGracefulShutdownAndSocketCleanup(t *testing.T) {
	root := t.TempDir()
	sockPath := filepath.Join(root, "run", "agent.sock")
	args := []string{
		"--unix-socket=" + sockPath,
		"--apps-root=" + filepath.Join(root, "apps"),
		"--secrets-dir=" + filepath.Join(root, "secrets"),
		"--nginx-managed-dir=" + filepath.Join(root, "nginx-live"),
		"--nginx-staging-dir=" + filepath.Join(root, "nginx-stage"),
		"--systemd-dir=" + filepath.Join(root, "systemd"),
		"--lock-dir=" + filepath.Join(root, "locks"),
		"--dry-run-os=false",
	}

	ctx, cancel := context.WithCancel(context.Background())
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, args, logger)
	}()

	// Wait until socket appears and responds to GetHostInfo.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("timed out waiting for node-agent unix socket")
		}
		time.Sleep(20 * time.Millisecond)
	}

	conn, err := grpc.NewClient("unix://"+sockPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		cancel()
		t.Fatalf("grpc.NewClient: %v", err)
	}
	rpcCtx, rpcCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer rpcCancel()
	if _, err := agentv1.NewNodeAgentServiceClient(conn).GetHostInfo(rpcCtx, &agentv1.GetHostInfoRequest{}); err != nil {
		_ = conn.Close()
		cancel()
		t.Fatalf("GetHostInfo via run(): %v", err)
	}
	_ = conn.Close()

	// Cancel context and verify clean shutdown and socket file removal.
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("run() returned error on cancel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for run() graceful shutdown")
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected unix socket %s to be removed on shutdown, stat err=%v", sockPath, err)
	}
}
