package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	agentdocker "github.com/hosting-panel/hosting-panel/internal/agent/docker"
	"github.com/hosting-panel/hosting-panel/internal/agent/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func TestNodeAgentDockerAppsGRPCUnaryAndStreamingEndToEnd(t *testing.T) {
	cfg := testRuntimeConfig(t, true)
	// Leave cfg.AddonGate nil so BuildAddonServer auto-registers docker-apps.

	srv, err := BuildServer(cfg)
	if err != nil {
		t.Fatalf("BuildServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	readyCh := make(chan server.BoundAddresses, 1)
	srvCfg := BuildServerConfig(cfg)
	srvCfg.OnReady = func(addrs server.BoundAddresses) { readyCh <- addrs }

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- server.ListenAndServe(ctx, srvCfg, srv) }()
	defer func() {
		cancel()
		if err := <-errCh; err != nil {
			t.Errorf("ListenAndServe shutdown error: %v", err)
		}
	}()

	bound := <-readyCh
	conn, err := grpc.NewClient("unix://"+bound.UnixSocketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer func() { _ = conn.Close() }()

	client := agentv1.NewAgentAddonServiceClient(conn)

	// 1. ListAgentAddons verifies all 11 docker-apps ops registered automatically.
	listResp, err := client.ListAgentAddons(context.Background(), &agentv1.ListAgentAddonsRequest{AddonId: agentdocker.AddonID})
	if err != nil || len(listResp.GetAddons()) != 1 {
		t.Fatalf("ListAgentAddons = (%+v, %v)", listResp, err)
	}
	if gotOps := len(listResp.GetAddons()[0].GetOperations()); gotOps != 11 {
		t.Fatalf("expected 11 registered docker-apps ops, got %d", gotOps)
	}

	invokeJSON := func(opName string, reqBody any, dst any) {
		t.Helper()
		raw, err := json.Marshal(reqBody)
		if err != nil {
			t.Fatalf("marshal %s: %v", opName, err)
		}
		resp, err := client.InvokeAddonOp(context.Background(), &agentv1.InvokeAddonOpRequest{
			AddonId:     agentdocker.AddonID,
			OpName:      opName,
			Payload:     raw,
			ContentType: "application/json",
		})
		if err != nil {
			t.Fatalf("InvokeAddonOp(%s): %v", opName, err)
		}
		if resp.GetContentType() != "application/json" {
			t.Fatalf("%s content_type = %q, want application/json", opName, resp.GetContentType())
		}
		if dst != nil {
			if err := json.Unmarshal(resp.GetPayload(), dst); err != nil {
				t.Fatalf("unmarshal %s response %q: %v", opName, string(resp.GetPayload()), err)
			}
		}
	}

	// 2. docker.detect
	var det agentdocker.DetectResponse
	invokeJSON(agentdocker.OpDetect, agentdocker.DetectRequest{}, &det)
	if !det.Installed || !det.DaemonRunning || det.Engine != "dry_run" || !det.ComposeAvailable {
		t.Fatalf("unexpected docker.detect response: %+v", det)
	}

	// 3. docker.install_engine
	var inst agentdocker.InstallEngineResponse
	invokeJSON(agentdocker.OpInstallEngine, agentdocker.InstallEngineRequest{}, &inst)
	if !inst.Installed || !inst.DaemonRunning || !inst.DryRun {
		t.Fatalf("unexpected docker.install_engine response: %+v", inst)
	}

	// 4. docker.deploy_image with real loopback readiness probe (success) + Nginx vhost created.
	okProbe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okProbe.Close()

	var dep agentdocker.DeployResponse
	invokeJSON(agentdocker.OpDeployImage, agentdocker.DeployImageRequest{
		AppID:         "e2eapp",
		ReleaseID:     "rel-001",
		Image:         "nginx:1.27-alpine",
		ContainerPort: 80,
		HostPort:      18500,
		Domain:        "e2e.example.com",
		Env:           map[string]string{"MODE": "test"},
		Probe: &agentdocker.ReadinessProbe{
			ProbeURL:       okProbe.URL,
			TimeoutSeconds: 2,
			IntervalMs:     25,
		},
	}, &dep)
	if !dep.Success || dep.RolledBack || dep.NginxConfigPath == "" {
		t.Fatalf("unexpected docker.deploy_image response: %+v", dep)
	}
	vhostBytes, err := os.ReadFile(dep.NginxConfigPath)
	if err != nil || !strings.Contains(string(vhostBytes), "server_name e2e.example.com;") {
		t.Fatalf("expected live Nginx vhost at %s, err=%v", dep.NginxConfigPath, err)
	}

	// 5. docker.deploy_image with failing loopback probe -> structured automatic rollback.
	failProbe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failProbe.Close()

	var rbDep agentdocker.DeployResponse
	invokeJSON(agentdocker.OpDeployImage, agentdocker.DeployImageRequest{
		AppID:                 "e2eapp",
		ReleaseID:             "rel-002",
		Image:                 "nginx:1.27-alpine",
		ContainerPort:         80,
		HostPort:              18501,
		Domain:                "e2e.example.com",
		PreviousContainerName: dep.ContainerName,
		Probe: &agentdocker.ReadinessProbe{
			ProbeURL:       failProbe.URL,
			TimeoutSeconds: 1,
			IntervalMs:     25,
		},
	}, &rbDep)
	if rbDep.Success || !rbDep.RolledBack || rbDep.PreviousContainerRemoved {
		t.Fatalf("expected structured rollback response, got %+v", rbDep)
	}

	// 6. docker.deploy_dockerfile & docker.deploy_compose
	var dfDep agentdocker.DeployResponse
	invokeJSON(agentdocker.OpDeployDockerfile, agentdocker.DeployDockerfileRequest{
		AppID:         "e2ebuild",
		ReleaseID:     "rel-df-1",
		GitURL:        "https://github.com/example/demo.git",
		ContainerPort: 8080,
	}, &dfDep)
	if !dfDep.Success || dfDep.BuildDir == "" {
		t.Fatalf("unexpected docker.deploy_dockerfile response: %+v", dfDep)
	}

	var compDep agentdocker.DeployResponse
	invokeJSON(agentdocker.OpDeployCompose, agentdocker.DeployComposeRequest{
		AppID:       "e2ecomp",
		ReleaseID:   "rel-c-1",
		ComposeYAML: "services:\n  web:\n    image: nginx:1.27-alpine\n",
	}, &compDep)
	if !compDep.Success || compDep.ComposeProject != "hp_e2ecomp" {
		t.Fatalf("unexpected docker.deploy_compose response: %+v", compDep)
	}

	// 7. docker.inspect, docker.stats, docker.exec_once, docker.volumes
	var insp agentdocker.InspectResponse
	invokeJSON(agentdocker.OpInspect, agentdocker.InspectRequest{AppID: "e2eapp", ContainerName: dep.ContainerName}, &insp)
	if len(insp.Containers) != 1 || !insp.Containers[0].Running {
		t.Fatalf("unexpected docker.inspect response: %+v", insp)
	}

	var st agentdocker.StatsResponse
	invokeJSON(agentdocker.OpStats, agentdocker.StatsRequest{AppID: "e2eapp", ContainerName: dep.ContainerName}, &st)
	if len(st.Stats) != 1 || st.Stats[0].MemoryLimitBytes == 0 {
		t.Fatalf("unexpected docker.stats response: %+v", st)
	}

	var ex agentdocker.ExecOnceResponse
	invokeJSON(agentdocker.OpExecOnce, agentdocker.ExecOnceRequest{
		AppID:         "e2eapp",
		ContainerName: dep.ContainerName,
		Command:       []string{"echo", "hello"},
	}, &ex)
	if ex.ExitCode != 0 || !strings.Contains(ex.Stdout, "dry-run") {
		t.Fatalf("unexpected docker.exec_once response: %+v", ex)
	}

	var vols agentdocker.VolumesResponse
	invokeJSON(agentdocker.OpVolumes, agentdocker.VolumesRequest{AppID: "e2eapp", Action: "list"}, &vols)
	if vols.Action != "list" {
		t.Fatalf("unexpected docker.volumes response: %+v", vols)
	}

	// 8. docker.logs BOTH unary InvokeAddonOp AND streaming StreamAddonOp!
	var unaryLogs agentdocker.LogsResponse
	invokeJSON(agentdocker.OpLogs, agentdocker.LogsRequest{
		AppID:         "e2eapp",
		ContainerName: dep.ContainerName,
		Tail:          50,
	}, &unaryLogs)
	if len(unaryLogs.Lines) == 0 {
		t.Fatalf("expected non-empty unary docker.logs lines: %+v", unaryLogs)
	}

	logPayload, _ := json.Marshal(agentdocker.LogsRequest{
		AppID:         "e2eapp",
		ContainerName: dep.ContainerName,
		Tail:          50,
		Follow:        true,
	})
	streamCtx, streamCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer streamCancel()
	logStream, err := client.StreamAddonOp(streamCtx, &agentv1.InvokeAddonOpRequest{
		AddonId:     agentdocker.AddonID,
		OpName:      agentdocker.OpLogs,
		Payload:     logPayload,
		ContentType: "application/json",
	})
	if err != nil {
		t.Fatalf("StreamAddonOp(docker.logs): %v", err)
	}
	var chunkCount int
	var sawDone bool
	for {
		ch, rerr := logStream.Recv()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			t.Fatalf("StreamAddonOp recv: %v", rerr)
		}
		chunkCount++
		if ch.GetDone() {
			sawDone = true
		}
	}
	if chunkCount < 2 || !sawDone {
		t.Fatalf("expected >=2 streamed log chunks ending with Done=true, got count=%d sawDone=%v", chunkCount, sawDone)
	}

	// 9. docker.lifecycle remove cleans up live Nginx vhost.
	var lc agentdocker.LifecycleResponse
	invokeJSON(agentdocker.OpLifecycle, agentdocker.LifecycleRequest{
		AppID:         "e2eapp",
		Action:        "remove",
		ContainerName: dep.ContainerName,
	}, &lc)
	if !lc.NginxRemoved || !lc.NetworkRemoved || lc.State != "removed" {
		t.Fatalf("unexpected lifecycle remove response: %+v", lc)
	}
	if _, statErr := os.Stat(filepath.Join(cfg.NginxManagedDir, "docker-e2eapp.conf")); !os.IsNotExist(statErr) {
		t.Fatalf("expected docker-e2eapp.conf removed after lifecycle remove, stat err=%v", statErr)
	}

	// 10. Fail-closed security checks over gRPC.
	badCompose, _ := json.Marshal(agentdocker.DeployComposeRequest{
		AppID:       "e2ecomp",
		ReleaseID:   "rel-evil",
		ComposeYAML: "services:\n  web:\n    image: alpine\n    privileged: true\n",
	})
	_, err = client.InvokeAddonOp(context.Background(), &agentv1.InvokeAddonOpRequest{
		AddonId: agentdocker.AddonID,
		OpName:  agentdocker.OpDeployCompose,
		Payload: badCompose,
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument for privileged compose, got %v", err)
	}

	// Streaming on non-streaming op fails closed with PermissionDenied.
	badStream, err := client.StreamAddonOp(context.Background(), &agentv1.InvokeAddonOpRequest{
		AddonId: agentdocker.AddonID,
		OpName:  agentdocker.OpDetect,
		Payload: []byte(`{}`),
	})
	if err == nil {
		_, err = badStream.Recv()
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for streaming on docker.detect, got %v", err)
	}
}
