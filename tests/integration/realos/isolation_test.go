package realos_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

var (
	nodeAgentBuildOnce sync.Once
	nodeAgentBinDir    string
	nodeAgentBinPath   string
	nodeAgentBuildErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if nodeAgentBinDir != "" {
		_ = os.RemoveAll(nodeAgentBinDir)
	}
	os.Exit(code)
}

func findRepoRootForRealOS() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("could not locate go.mod walking up from working directory")
		}
		dir = parent
	}
}

func buildRealNodeAgentBinary(t *testing.T) string {
	t.Helper()
	nodeAgentBuildOnce.Do(func() {
		root, err := findRepoRootForRealOS()
		if err != nil {
			nodeAgentBuildErr = err
			return
		}
		binDir, err := os.MkdirTemp("", "hp-realos-agent-*")
		if err != nil {
			nodeAgentBuildErr = err
			return
		}
		out := filepath.Join(binDir, "node-agent")
		cmd := exec.Command("go", "build", "-o", out, "./cmd/node-agent")
		cmd.Dir = root
		if output, err := cmd.CombinedOutput(); err != nil {
			_ = os.RemoveAll(binDir)
			nodeAgentBuildErr = fmt.Errorf("build ./cmd/node-agent: %w\n%s", err, string(output))
			return
		}
		nodeAgentBinDir = binDir
		nodeAgentBinPath = out
	})
	if nodeAgentBuildErr != nil {
		t.Fatalf("build node-agent binary: %v", nodeAgentBuildErr)
	}
	return nodeAgentBinPath
}

type realNodeAgentHarness struct {
	sockPath   string
	appsRoot   string
	secretsDir string
	systemdDir string
	nginxLive  string
	nginxStage string
	lockDir    string
	cgroupRoot string
	client     agentv1.NodeAgentServiceClient
}

type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func startRealNodeAgentProcess(t *testing.T) *realNodeAgentHarness {
	t.Helper()

	bin := buildRealNodeAgentBinary(t)
	baseDir := t.TempDir()

	// Keep Unix socket path short so sun_path stays well below 108 bytes.
	sockDir, err := os.MkdirTemp("", "hp-iso-*")
	if err != nil {
		t.Fatalf("MkdirTemp socket dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	h := &realNodeAgentHarness{
		sockPath:   filepath.Join(sockDir, "agent.sock"),
		appsRoot:   filepath.Join(baseDir, "srv", "apps"),
		secretsDir: filepath.Join(baseDir, "etc", "platform", "secrets"),
		systemdDir: filepath.Join(baseDir, "etc", "systemd", "system"),
		nginxLive:  filepath.Join(baseDir, "etc", "nginx", "conf.d", "platform-managed"),
		nginxStage: filepath.Join(baseDir, "var", "lib", "hosting-panel", "nginx-staging"),
		lockDir:    filepath.Join(baseDir, "run", "locks"),
		cgroupRoot: filepath.Join(baseDir, "sys", "fs", "cgroup"),
	}

	for _, dir := range []string{
		h.appsRoot, h.secretsDir, h.systemdDir, h.nginxLive, h.nginxStage, h.lockDir, h.cgroupRoot,
	} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	logs := &syncBuf{}
	cmd := exec.Command(bin,
		"--unix-socket="+h.sockPath,
		"--socket-mode=0660",
		"--dry-run-os=true",
		"--apps-root="+h.appsRoot,
		"--secrets-dir="+h.secretsDir,
		"--nginx-managed-dir="+h.nginxLive,
		"--nginx-staging-dir="+h.nginxStage,
		"--systemd-dir="+h.systemdDir,
		"--lock-dir="+h.lockDir,
		"--cgroup-root="+h.cgroupRoot,
	)
	cmd.Stdout = logs
	cmd.Stderr = logs

	if err := cmd.Start(); err != nil {
		t.Fatalf("start real node-agent: %v", err)
	}
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- cmd.Wait()
	}()

	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
		select {
		case <-doneCh:
		case <-time.After(5 * time.Second):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-doneCh
		}
	})

	deadline := time.Now().Add(10 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		select {
		case exitErr := <-doneCh:
			t.Fatalf("node-agent exited prematurely: %v\nlogs:\n%s", exitErr, logs.String())
		default:
		}
		fi, err := os.Stat(h.sockPath)
		if err == nil && fi.Mode()&os.ModeSocket != 0 {
			conn, dialErr := grpc.NewClient(
				"unix://"+h.sockPath,
				grpc.WithTransportCredentials(insecure.NewCredentials()),
			)
			if dialErr == nil {
				rpcCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
				_, rpcErr := agentv1.NewNodeAgentServiceClient(conn).GetHostInfo(rpcCtx, &agentv1.GetHostInfoRequest{})
				cancel()
				if rpcErr == nil {
					t.Cleanup(func() { _ = conn.Close() })
					h.client = agentv1.NewNodeAgentServiceClient(conn)
					return h
				}
				_ = conn.Close()
				lastErr = rpcErr
			} else {
				lastErr = dialErr
			}
		} else {
			lastErr = err
		}
		time.Sleep(30 * time.Millisecond)
	}

	t.Fatalf("timed out waiting for node-agent unix socket %s: lastErr=%v\nlogs:\n%s", h.sockPath, lastErr, logs.String())
	return nil
}

func buildZipWithSymlink(t *testing.T, linkName, target string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	hdr := &zip.FileHeader{
		Name:   linkName,
		Method: zip.Store,
	}
	hdr.SetMode(os.ModeSymlink | 0o777)
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		t.Fatalf("zip CreateHeader: %v", err)
	}
	if _, err := io.WriteString(w, target); err != nil {
		t.Fatalf("zip Write symlink target: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip Close: %v", err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func TestRealNodeAgentPermissionsHardeningAndCrossTenantContainment(t *testing.T) {
	h := startRealNodeAgentProcess(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Assert the live node-agent Unix domain socket has exact mode 0660.
	sockInfo, err := os.Stat(h.sockPath)
	if err != nil {
		t.Fatalf("stat unix socket %s: %v", h.sockPath, err)
	}
	if sockInfo.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected Unix domain socket at %s, mode=%s", h.sockPath, sockInfo.Mode())
	}
	if got := sockInfo.Mode().Perm(); got != 0o660 {
		t.Fatalf("node-agent unix socket mode = %04o, want 0660", got)
	}

	// 2. Provision App A (app_a) and App B (app_b) with distinct 0640 secrets, 0750 directories,
	//    staged releases, atomic current symlinks, and hardened systemd units.
	const (
		secretAVal = "sk_live_tenant_a_only_88421"
		dbPassA    = "pg_secret_password_tenant_a"
		secretBVal = "sk_live_tenant_b_only_99731"
		dbPassB    = "pg_secret_password_tenant_b"
		sentinelB  = "TENANT_B_IMMUTABLE_RELEASE_PAYLOAD\n"
	)

	type provisionedApp struct {
		appID       string
		shortID     string
		userResp    *agentv1.EnsureAppUserResponse
		secretsResp *agentv1.WriteSecretsFileResponse
		stageResp   *agentv1.StageReleaseResponse
		unitResp    *agentv1.ApplyServiceUnitResponse
	}

	provision := func(appID, shortID, releaseID string, port int32, env map[string]string, files []fixtureTarEntry) provisionedApp {
		t.Helper()

		uResp, err := h.client.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{
			AppId:   appID,
			ShortId: shortID,
		})
		if err != nil {
			t.Fatalf("EnsureAppUser(%s): %v", appID, err)
		}

		sResp, err := h.client.WriteSecretsFile(ctx, &agentv1.WriteSecretsFileRequest{
			AppId:   appID,
			ShortId: shortID,
			Uid:     uResp.GetUid(),
			Gid:     uResp.GetGid(),
			Env:     env,
		})
		if err != nil {
			t.Fatalf("WriteSecretsFile(%s): %v", appID, err)
		}

		archiveBytes, archiveSHA := buildTarGzFixture(t, files)
		stResp, err := h.client.StageRelease(ctx, &agentv1.StageReleaseRequest{
			AppId:          appID,
			ReleaseId:      releaseID,
			SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_ARCHIVE,
			InlineArtifact: archiveBytes,
			ExpectedSha256: archiveSHA,
			Uid:            uResp.GetUid(),
			Gid:            uResp.GetGid(),
		})
		if err != nil {
			t.Fatalf("StageRelease(%s, %s): %v", appID, releaseID, err)
		}

		if _, err := h.client.AtomicCutover(ctx, &agentv1.AtomicCutoverRequest{
			AppId:            appID,
			ReleaseId:        releaseID,
			TargetReleaseDir: stResp.GetReleaseDir(),
		}); err != nil {
			t.Fatalf("AtomicCutover(%s): %v", appID, err)
		}

		currentDir := filepath.Join(uResp.GetAppDir(), "current")
		unitResp, err := h.client.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
			AppId:                 appID,
			ReleaseId:             releaseID,
			UnitName:              "hp-" + appID + ".service",
			Description:           "Isolated App " + appID,
			Username:              uResp.GetUsername(),
			GroupName:             uResp.GetGroupName(),
			WorkingDir:            currentDir,
			ExecStart:             []string{filepath.Join(currentDir, "bin", "server"), "--port", fmt.Sprintf("%d", port)},
			EnvironmentFile:       sResp.GetPath(),
			ServiceType:           "simple",
			Port:                  port,
			RestartPolicy:         "on-failure",
			RestartSec:            3,
			StartLimitIntervalSec: 60,
			StartLimitBurst:       5,
			TimeoutStopSec:        30,
			Limits: &agentv1.CgroupLimits{
				CpuQuotaPercent: 100,
				MemoryHighMb:    256,
				MemoryMaxMb:     512,
				TasksMax:        128,
				OomPolicy:       "kill",
			},
			Hardening: &agentv1.HardeningOptions{
				NoNewPrivileges:       true,
				PrivateTmp:            true,
				ProtectSystem:         "strict",
				ProtectHome:           true,
				ProtectKernelTunables: true,
				ProtectControlGroups:  true,
				RestrictSuidSgid:      true,
				ReadWritePaths:        []string{uResp.GetSharedDir(), uResp.GetLogsDir()},
			},
		})
		if err != nil {
			t.Fatalf("ApplyServiceUnit(%s): %v", appID, err)
		}

		return provisionedApp{
			appID:       appID,
			shortID:     shortID,
			userResp:    uResp,
			secretsResp: sResp,
			stageResp:   stResp,
			unitResp:    unitResp,
		}
	}

	appA := provision("app_a", "appa", "rel-a1", 18301,
		map[string]string{
			"APP_SECRET":   secretAVal,
			"DATABASE_URL": "postgres://app_a:" + dbPassA + "@127.0.0.1:5432/db_a",
		},
		[]fixtureTarEntry{
			{Name: "bin", Typeflag: tar.TypeDir, Mode: 0o755},
			{Name: "bin/server", Typeflag: tar.TypeReg, Mode: 0o750, Body: []byte("#!/bin/sh\necho app_a\n")},
			{Name: "sentinel.txt", Typeflag: tar.TypeReg, Mode: 0o640, Body: []byte("TENANT_A_DATA\n")},
		},
	)

	appB := provision("app_b", "appb", "rel-b1", 18302,
		map[string]string{
			"APP_SECRET":   secretBVal,
			"DATABASE_URL": "postgres://app_b:" + dbPassB + "@127.0.0.1:5432/db_b",
		},
		[]fixtureTarEntry{
			{Name: "bin", Typeflag: tar.TypeDir, Mode: 0o755},
			{Name: "bin/server", Typeflag: tar.TypeReg, Mode: 0o750, Body: []byte("#!/bin/sh\necho app_b\n")},
			{Name: "sentinel.txt", Typeflag: tar.TypeReg, Mode: 0o640, Body: []byte(sentinelB)},
		},
	)

	// 3. Stat real files/dirs on disk and assert exact Unix permissions (0750 app root, 0640 env file)
	//    and inspect generated systemd units for ALL mandatory Section D hardening directives.
	mandatoryDirectives := []string{
		"NoNewPrivileges=true",
		"PrivateTmp=true",
		"ProtectSystem=strict",
		"ProtectHome=true",
		"ProtectKernelTunables=true",
		"ProtectControlGroups=true",
		"RestrictSUIDSGID=true",
		"CapabilityBoundingSet=",
		"CPUQuota=100%",
		"MemoryHigh=256M",
		"MemoryMax=512M",
		"TasksMax=128",
		"OOMPolicy=kill",
		"Restart=on-failure",
		"StartLimitIntervalSec=60",
		"StartLimitBurst=5",
	}
	allSecretValues := []string{secretAVal, dbPassA, secretBVal, dbPassB}

	for _, app := range []provisionedApp{appA, appB} {
		for _, dir := range []string{
			app.userResp.GetAppDir(),
			app.userResp.GetReleasesDir(),
			app.userResp.GetSharedDir(),
			app.userResp.GetLogsDir(),
			app.stageResp.GetReleaseDir(),
		} {
			fi, err := os.Stat(dir)
			if err != nil {
				t.Fatalf("stat %s: %v", dir, err)
			}
			if !fi.IsDir() {
				t.Fatalf("expected directory at %s", dir)
			}
			if got := fi.Mode().Perm(); got != 0o750 {
				t.Fatalf("dir %s mode = %04o, want 0750", dir, got)
			}
		}

		secPath := app.secretsResp.GetPath()
		secInfo, err := os.Stat(secPath)
		if err != nil {
			t.Fatalf("stat secrets file %s: %v", secPath, err)
		}
		if !secInfo.Mode().IsRegular() {
			t.Fatalf("expected regular file at %s", secPath)
		}
		if got := secInfo.Mode().Perm(); got != 0o640 {
			t.Fatalf("secrets file %s mode = %04o, want 0640", secPath, got)
		}

		unitRaw, err := os.ReadFile(app.unitResp.GetUnitPath())
		if err != nil {
			t.Fatalf("read unit file %s: %v", app.unitResp.GetUnitPath(), err)
		}
		unitText := string(unitRaw)

		// Verify all mandatory Section D hardening & resource control directives are present.
		for _, directive := range mandatoryDirectives {
			if !strings.Contains(unitText, directive+"\n") {
				t.Errorf("unit %s missing mandatory Section D directive %q:\n%s", app.unitResp.GetUnitName(), directive, unitText)
			}
		}

		// Verify EnvironmentFile points strictly to the app's own 0640 env file.
		wantEnvDirective := "EnvironmentFile=" + secPath + "\n"
		if !strings.Contains(unitText, wantEnvDirective) {
			t.Fatalf("unit %s missing %q:\n%s", app.unitResp.GetUnitName(), wantEnvDirective, unitText)
		}

		// Verify NO plaintext secret values appear anywhere in the unit file or ExecStart args.
		for _, secret := range allSecretValues {
			if strings.Contains(unitText, secret) {
				t.Fatalf("unit %s leaked plaintext secret %q into unit file:\n%s", app.unitResp.GetUnitName(), secret, unitText)
			}
		}
	}

	// Verify distinct secrets on disk (no cross-contamination).
	secABytes, _ := sha256HexFile(t, appA.secretsResp.GetPath())
	secBBytes, secBSHA := sha256HexFile(t, appB.secretsResp.GetPath())
	if !strings.Contains(string(secABytes), secretAVal) || strings.Contains(string(secABytes), secretBVal) {
		t.Fatalf("app_a secrets file content invalid: %q", string(secABytes))
	}
	if !strings.Contains(string(secBBytes), secretBVal) || strings.Contains(string(secBBytes), secretAVal) {
		t.Fatalf("app_b secrets file content invalid: %q", string(secBBytes))
	}

	// Snapshot App B's immutable state prior to cross-tenant escape attacks from App A.
	appBSentinelPath := filepath.Join(appB.stageResp.GetReleaseDir(), "sentinel.txt")
	_, sentinelBSHA := sha256HexFile(t, appBSentinelPath)
	_, unitBSHA := sha256HexFile(t, appB.unitResp.GetUnitPath())
	appBCurrentLink := filepath.Join(appB.userResp.GetAppDir(), "current")
	appBCurrentBefore, err := os.Readlink(appBCurrentLink)
	if err != nil {
		t.Fatalf("readlink app_b current: %v", err)
	}
	appACurrentLink := filepath.Join(appA.userResp.GetAppDir(), "current")
	appACurrentBefore, err := os.Readlink(appACurrentLink)
	if err != nil {
		t.Fatalf("readlink app_a current: %v", err)
	}

	// 4. Send real gRPC requests targeting App A attempting path traversal (../app_b/...),
	//    symlink escape, and peer secret path access, asserting fail-closed rejection!
	tarSlipPayload, tarSlipSHA := buildTarGzFixture(t, []fixtureTarEntry{
		{Name: "../../app_b/releases/rel-b1/sentinel.txt", Typeflag: tar.TypeReg, Mode: 0o644, Body: []byte("OVERWRITTEN_BY_APP_A")},
	})
	tarSymEscapePayload, tarSymEscapeSHA := buildTarGzFixture(t, []fixtureTarEntry{
		{Name: "leak_b_release", Typeflag: tar.TypeSymlink, Linkname: "../../../app_b/releases/rel-b1/sentinel.txt"},
	})
	tarSymSecretPayload, tarSymSecretSHA := buildTarGzFixture(t, []fixtureTarEntry{
		{Name: "leak_b_secret", Typeflag: tar.TypeSymlink, Linkname: appB.secretsResp.GetPath()},
	})
	zipSymEscapePayload, zipSymEscapeSHA := buildZipWithSymlink(t, "escape_b", "../../../app_b/current")

	attackCases := []struct {
		name string
		call func() error
	}{
		{
			name: "AtomicCutover relative traversal ../app_b",
			call: func() error {
				_, err := h.client.AtomicCutover(ctx, &agentv1.AtomicCutoverRequest{
					AppId:            "app_a",
					ReleaseId:        "rel-a1",
					TargetReleaseDir: h.appsRoot + "/app_a/releases/../../app_b/releases/rel-b1",
				})
				return err
			},
		},
		{
			name: "AtomicCutover direct cross-tenant target app_b",
			call: func() error {
				_, err := h.client.AtomicCutover(ctx, &agentv1.AtomicCutoverRequest{
					AppId:            "app_a",
					ReleaseId:        "rel-a1",
					TargetReleaseDir: appB.stageResp.GetReleaseDir(),
				})
				return err
			},
		},
		{
			name: "StageRelease traversal release_id ../app_b",
			call: func() error {
				_, err := h.client.StageRelease(ctx, &agentv1.StageReleaseRequest{
					AppId:          "app_a",
					ReleaseId:      "../app_b",
					SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB,
					InlineArtifact: []byte("evil"),
				})
				return err
			},
		},
		{
			name: "StageRelease TarSlip overwrite into app_b",
			call: func() error {
				_, err := h.client.StageRelease(ctx, &agentv1.StageReleaseRequest{
					AppId:          "app_a",
					ReleaseId:      "rel-tarslip",
					SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_ARCHIVE,
					InlineArtifact: tarSlipPayload,
					ExpectedSha256: tarSlipSHA,
				})
				return err
			},
		},
		{
			name: "StageRelease tar symlink escape to app_b release",
			call: func() error {
				_, err := h.client.StageRelease(ctx, &agentv1.StageReleaseRequest{
					AppId:          "app_a",
					ReleaseId:      "rel-sym-release",
					SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_ARCHIVE,
					InlineArtifact: tarSymEscapePayload,
					ExpectedSha256: tarSymEscapeSHA,
				})
				return err
			},
		},
		{
			name: "StageRelease tar symlink escape to app_b peer secret",
			call: func() error {
				_, err := h.client.StageRelease(ctx, &agentv1.StageReleaseRequest{
					AppId:          "app_a",
					ReleaseId:      "rel-sym-secret",
					SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_ARCHIVE,
					InlineArtifact: tarSymSecretPayload,
					ExpectedSha256: tarSymSecretSHA,
				})
				return err
			},
		},
		{
			name: "StageRelease zip symlink escape to app_b",
			call: func() error {
				_, err := h.client.StageRelease(ctx, &agentv1.StageReleaseRequest{
					AppId:          "app_a",
					ReleaseId:      "rel-zip-sym",
					SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_ARCHIVE,
					InlineArtifact: zipSymEscapePayload,
					ExpectedSha256: zipSymEscapeSHA,
				})
				return err
			},
		},
		{
			name: "ApplyServiceUnit peer secret EnvironmentFile app_b.env",
			call: func() error {
				_, err := h.client.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
					AppId:           "app_a",
					ReleaseId:       "rel-a1",
					UnitName:        "hp-app_a-steal.service",
					Username:        appA.userResp.GetUsername(),
					GroupName:       appA.userResp.GetGroupName(),
					WorkingDir:      filepath.Join(appA.userResp.GetAppDir(), "current"),
					ExecStart:       []string{"/usr/bin/env", "printenv"},
					EnvironmentFile: appB.secretsResp.GetPath(),
					Limits:          &agentv1.CgroupLimits{CpuQuotaPercent: 100, MemoryHighMb: 128, MemoryMaxMb: 256, TasksMax: 64, OomPolicy: "kill"},
				})
				return err
			},
		},
		{
			name: "ApplyServiceUnit peer secret traversal ../secrets/app_b.env",
			call: func() error {
				_, err := h.client.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
					AppId:           "app_a",
					ReleaseId:       "rel-a1",
					UnitName:        "hp-app_a-steal-trav.service",
					Username:        appA.userResp.GetUsername(),
					GroupName:       appA.userResp.GetGroupName(),
					WorkingDir:      filepath.Join(appA.userResp.GetAppDir(), "current"),
					ExecStart:       []string{"/usr/bin/env", "printenv"},
					EnvironmentFile: h.secretsDir + "/../secrets/app_b.env",
					Limits:          &agentv1.CgroupLimits{CpuQuotaPercent: 100, MemoryHighMb: 128, MemoryMaxMb: 256, TasksMax: 64, OomPolicy: "kill"},
				})
				return err
			},
		},
		{
			name: "ApplyServiceUnit traversal WorkingDir ../app_b",
			call: func() error {
				_, err := h.client.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
					AppId:           "app_a",
					ReleaseId:       "rel-a1",
					UnitName:        "hp-app_a-trav.service",
					Username:        appA.userResp.GetUsername(),
					GroupName:       appA.userResp.GetGroupName(),
					WorkingDir:      h.appsRoot + "/app_a/../app_b/current",
					ExecStart:       []string{"/usr/bin/env", "printenv"},
					EnvironmentFile: appA.secretsResp.GetPath(),
					Limits:          &agentv1.CgroupLimits{CpuQuotaPercent: 100, MemoryHighMb: 128, MemoryMaxMb: 256, TasksMax: 64, OomPolicy: "kill"},
				})
				return err
			},
		},
		{
			name: "ApplyServiceUnit direct cross-tenant WorkingDir app_b",
			call: func() error {
				_, err := h.client.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
					AppId:           "app_a",
					ReleaseId:       "rel-a1",
					UnitName:        "hp-app_a-peerwd.service",
					Username:        appA.userResp.GetUsername(),
					GroupName:       appA.userResp.GetGroupName(),
					WorkingDir:      filepath.Join(appB.userResp.GetAppDir(), "current"),
					ExecStart:       []string{"/usr/bin/env", "printenv"},
					EnvironmentFile: appA.secretsResp.GetPath(),
					Limits:          &agentv1.CgroupLimits{CpuQuotaPercent: 100, MemoryHighMb: 128, MemoryMaxMb: 256, TasksMax: 64, OomPolicy: "kill"},
				})
				return err
			},
		},
		{
			name: "ApplyServiceUnit cross-tenant ReadWritePaths into app_b",
			call: func() error {
				_, err := h.client.ApplyServiceUnit(ctx, &agentv1.ApplyServiceUnitRequest{
					AppId:           "app_a",
					ReleaseId:       "rel-a1",
					UnitName:        "hp-app_a-rw.service",
					Username:        appA.userResp.GetUsername(),
					GroupName:       appA.userResp.GetGroupName(),
					WorkingDir:      filepath.Join(appA.userResp.GetAppDir(), "current"),
					ExecStart:       []string{"/usr/bin/env", "printenv"},
					EnvironmentFile: appA.secretsResp.GetPath(),
					Limits:          &agentv1.CgroupLimits{CpuQuotaPercent: 100, MemoryHighMb: 128, MemoryMaxMb: 256, TasksMax: 64, OomPolicy: "kill"},
					Hardening:       &agentv1.HardeningOptions{ReadWritePaths: []string{appB.userResp.GetSharedDir()}},
				})
				return err
			},
		},
		{
			name: "RunBuild peer secret EnvFilePath app_b.env",
			call: func() error {
				stream, err := h.client.RunBuild(ctx, &agentv1.RunBuildRequest{
					AppId:       "app_a",
					ReleaseId:   "rel-a1",
					ReleaseDir:  appA.stageResp.GetReleaseDir(),
					Command:     []string{"/usr/bin/printenv"},
					EnvFilePath: appB.secretsResp.GetPath(),
				})
				if err != nil {
					return err
				}
				var leaked bytes.Buffer
				for {
					chunk, rerr := stream.Recv()
					if errors.Is(rerr, io.EOF) {
						return nil
					}
					if rerr != nil {
						if strings.Contains(leaked.String(), secretBVal) || strings.Contains(leaked.String(), dbPassB) {
							t.Fatalf("app_b secrets leaked via RunBuild stream before error!")
						}
						return rerr
					}
					leaked.Write(chunk.GetData())
				}
			},
		},
		{
			name: "RunBuild cross-tenant ReleaseDir app_b",
			call: func() error {
				stream, err := h.client.RunBuild(ctx, &agentv1.RunBuildRequest{
					AppId:      "app_a",
					ReleaseId:  "rel-a1",
					ReleaseDir: appB.stageResp.GetReleaseDir(),
					Command:    []string{"/usr/bin/env"},
				})
				if err != nil {
					return err
				}
				_, err = stream.Recv()
				return err
			},
		},
		{
			name: "RunBuild relative WorkingDir traversal ../../../app_b",
			call: func() error {
				stream, err := h.client.RunBuild(ctx, &agentv1.RunBuildRequest{
					AppId:      "app_a",
					ReleaseId:  "rel-a1",
					ReleaseDir: appA.stageResp.GetReleaseDir(),
					WorkingDir: "../../../app_b/releases/rel-b1",
					Command:    []string{"/usr/bin/env"},
				})
				if err != nil {
					return err
				}
				_, err = stream.Recv()
				return err
			},
		},
		{
			name: "WriteSecretsFile traversal AppId ../app_b",
			call: func() error {
				_, err := h.client.WriteSecretsFile(ctx, &agentv1.WriteSecretsFileRequest{
					AppId: "../app_b",
					Env:   map[string]string{"PWNED": "1"},
				})
				return err
			},
		},
	}

	for _, tc := range attackCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if err == nil {
				t.Fatalf("attack %q unexpectedly succeeded", tc.name)
			}
			if code := status.Code(err); code != codes.InvalidArgument {
				t.Fatalf("attack %q returned gRPC code %s (%v), want InvalidArgument", tc.name, code, err)
			}
		})
	}

	// 5. Verify App B's files, secrets, permissions, symlink, and unit are 100% untouched,
	//    and App A's live current symlink was not hijacked.
	_, secBSHAAfter := sha256HexFile(t, appB.secretsResp.GetPath())
	if secBSHAAfter != secBSHA {
		t.Fatalf("app_b secrets file was modified during cross-tenant attacks")
	}
	if fi, err := os.Stat(appB.secretsResp.GetPath()); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("app_b secrets permissions altered: err=%v mode=%v", err, fi)
	}

	gotSentinelB, sentinelBSHAAfter := sha256HexFile(t, appBSentinelPath)
	if sentinelBSHAAfter != sentinelBSHA || string(gotSentinelB) != sentinelB {
		t.Fatalf("app_b release file was modified: got=%q", string(gotSentinelB))
	}

	_, unitBSHAAfter := sha256HexFile(t, appB.unitResp.GetUnitPath())
	if unitBSHAAfter != unitBSHA {
		t.Fatalf("app_b systemd unit was modified")
	}

	appBCurrentAfter, err := os.Readlink(appBCurrentLink)
	if err != nil || appBCurrentAfter != appBCurrentBefore {
		t.Fatalf("app_b current symlink changed: before=%q after=%q err=%v", appBCurrentBefore, appBCurrentAfter, err)
	}

	appACurrentAfter, err := os.Readlink(appACurrentLink)
	if err != nil || appACurrentAfter != appACurrentBefore {
		t.Fatalf("app_a current symlink hijacked: before=%q after=%q err=%v", appACurrentBefore, appACurrentAfter, err)
	}
}
