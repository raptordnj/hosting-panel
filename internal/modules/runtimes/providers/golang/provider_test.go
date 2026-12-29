package golang_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/golang"
	"github.com/hosting-panel/hosting-panel/tests/conformance"
)

type fakeGoNode struct {
	id        string
	osInfo    runtimes.OSReleaseInfo
	commands  []runtimes.CommandRequest
	files     map[string]bool
	defaultEx bool
	installed []string
	goVerOut  string
	odOut     string
	shaOut    string
	buildExit int
	buildOut  string
	buildErr  string
}

func newFakeGoNode() *fakeGoNode {
	return &fakeGoNode{
		id: "node-go-1",
		osInfo: runtimes.OSReleaseInfo{
			ID:         "ubuntu",
			VersionID:  "24.04",
			PrettyName: "Ubuntu 24.04 LTS",
			Arch:       "amd64",
			CgroupVer:  2,
		},
		files:     map[string]bool{},
		defaultEx: true,
		installed: []string{"1.24.2", "1.23.8"},
		goVerOut:  "go version go1.24.2 linux/amd64\n",
		odOut:     " 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00 03 00 3e 00\n",
		shaOut:    strings.Repeat("a", 64) + "  /srv/apps/app_conformance_1/releases/rel-1/conformance-app\n",
		buildOut:  "go build ok\n",
	}
}

func (n *fakeGoNode) NodeID() string { return n.id }

func (n *fakeGoNode) OSInfo(context.Context) (runtimes.OSReleaseInfo, error) {
	return n.osInfo, nil
}

func (n *fakeGoNode) FileExists(_ context.Context, path string) (bool, error) {
	if v, ok := n.files[path]; ok {
		return v, nil
	}
	return n.defaultEx, nil
}

func (n *fakeGoNode) RunCommand(_ context.Context, req runtimes.CommandRequest) (runtimes.CommandResult, error) {
	n.commands = append(n.commands, req)
	if len(req.Command) == 0 {
		return runtimes.CommandResult{ExitCode: 1, Stderr: "empty command"}, nil
	}
	cmd0 := req.Command[0]
	switch {
	case cmd0 == "ls" && len(req.Command) >= 3 && req.Command[2] == "/opt/runtimes/go":
		if len(n.installed) == 0 {
			return runtimes.CommandResult{ExitCode: 2, Stderr: "No such file or directory"}, nil
		}
		return runtimes.CommandResult{ExitCode: 0, Stdout: strings.Join(n.installed, "\n") + "\n"}, nil
	case cmd0 == "go" && len(req.Command) >= 2 && req.Command[1] == "version":
		if n.goVerOut == "" {
			return runtimes.CommandResult{ExitCode: 127, Stderr: "go: not found"}, nil
		}
		return runtimes.CommandResult{ExitCode: 0, Stdout: n.goVerOut}, nil
	case cmd0 == "od":
		return runtimes.CommandResult{ExitCode: 0, Stdout: n.odOut}, nil
	case cmd0 == "sha256sum":
		return runtimes.CommandResult{ExitCode: 0, Stdout: n.shaOut}, nil
	case strings.HasSuffix(cmd0, "/bin/go") || cmd0 == "go":
		return runtimes.CommandResult{ExitCode: n.buildExit, Stdout: n.buildOut, Stderr: n.buildErr}, nil
	default:
		return runtimes.CommandResult{ExitCode: 0, Stdout: "ok\n"}, nil
	}
}

type logBuffer struct {
	buf bytes.Buffer
}

func (l *logBuffer) WriteLog(_ string, data []byte) error {
	_, err := l.buf.Write(data)
	return err
}

// minimalValidELF64 returns a valid 64-byte ELF64 little-endian PIE executable header.
func minimalValidELF64() []byte {
	b := make([]byte, 64)
	// e_ident: magic, class=ELFCLASS64(2), data=ELFDATA2LSB(1), version=1
	b[0] = 0x7f
	b[1] = 'E'
	b[2] = 'L'
	b[3] = 'F'
	b[4] = 2 // 64-bit
	b[5] = 1 // little-endian
	b[6] = 1 // EV_CURRENT
	// e_type = ET_DYN (3) little-endian at offset 16
	b[16] = 3
	b[17] = 0
	// e_machine = EM_X86_64 (62) at offset 18
	b[18] = 62
	b[19] = 0
	return b
}

func TestGoProviderConformanceSuite(t *testing.T) {
	p := golang.NewProvider()
	conformance.RunProviderContractSuite(t, p, newFakeGoNode())
}

func TestGoProviderCoexistingVersionsLifecycle(t *testing.T) {
	ctx := context.Background()
	p := golang.NewProvider()
	node := newFakeGoNode()

	installed, err := p.DetectInstalledVersions(ctx, node)
	if err != nil {
		t.Fatalf("DetectInstalledVersions error: %v", err)
	}
	if len(installed) != 2 {
		t.Fatalf("expected 2 coexisting Go versions, got %d (%+v)", len(installed), installed)
	}
	if installed[0].Version != "1.24.2" || installed[0].BinaryPath != "/opt/runtimes/go/1.24.2/bin/go" || installed[0].InstallDir != "/opt/runtimes/go/1.24.2" {
		t.Errorf("unexpected first installed Go version: %+v", installed[0])
	}
	if installed[1].Version != "1.23.8" || installed[1].BinaryPath != "/opt/runtimes/go/1.23.8/bin/go" {
		t.Errorf("unexpected second installed Go version: %+v", installed[1])
	}

	res, err := p.InstallVersion(ctx, node, "1.24.2", runtimes.InstallOptions{SetDefault: true})
	if err != nil {
		t.Fatalf("InstallVersion error: %v", err)
	}
	if res.BinaryPath != "/opt/runtimes/go/1.24.2/bin/go" || res.InstallDir != "/opt/runtimes/go/1.24.2" {
		t.Errorf("unexpected InstallResult: %+v", res)
	}

	up, err := p.UpgradeVersion(ctx, node, "1.23.8", "1.24.2", runtimes.UpgradeOptions{KeepPrevious: true})
	if err != nil {
		t.Fatalf("UpgradeVersion error: %v", err)
	}
	if up.FromVersion != "1.23.8" || up.ToVersion != "1.24.2" || up.BinaryPath != "/opt/runtimes/go/1.24.2/bin/go" {
		t.Errorf("unexpected UpgradeResult: %+v", up)
	}

	if err := p.UninstallVersion(ctx, node, "1.23.8", runtimes.UninstallOptions{}); err != nil {
		t.Fatalf("UninstallVersion(1.23.8) error: %v", err)
	}
}

func TestGoProviderZeroToolchainPrebuiltBinary(t *testing.T) {
	ctx := context.Background()
	p := golang.NewProvider()

	// Host with ZERO Go toolchain installed (Review Focus #4).
	emptyHost := runtimes.HostState{
		NodeID:            "node-minimal-edge",
		OS:                conformance.Tier1Distros[1],
		InstalledRuntimes: nil,
		FreeMemoryMB:      2048,
		FreeDiskMB:        10240,
		CPUCores:          2,
	}

	spec := runtimes.AppSpec{
		AppID:      "app_edge_worker",
		ShortID:    "edge1",
		Name:       "edge-worker",
		ProviderID: runtimes.ProviderGo,
		Domains:    []string{"edge.example.com"},
		Port:       18080,
		Options: map[string]string{
			"artifact_mode": "prebuilt_binary",
			"binary_name":   "edge-worker",
		},
	}

	rep, err := p.ValidateRequirements(ctx, spec, emptyHost)
	if err != nil {
		t.Fatalf("ValidateRequirements error: %v", err)
	}
	if !rep.Valid {
		t.Fatalf("expected prebuilt_binary validation to succeed with zero Go toolchain, got issues: %+v", rep.Issues)
	}

	// BuildApplication via local fallback (Node == nil) streams SHA-256 and verifies 20-byte ELF header.
	relDir := t.TempDir()
	elfBytes := minimalValidELF64()
	binPath := filepath.Join(relDir, "edge-worker")
	if err := os.WriteFile(binPath, elfBytes, 0o755); err != nil {
		t.Fatalf("write ELF fixture: %v", err)
	}

	localApp := runtimes.AppContext{
		Spec:        spec,
		Node:        nil,
		AppDir:      "/srv/apps/app_edge_worker",
		SharedDir:   "/srv/apps/app_edge_worker/shared",
		LogsDir:     "/srv/apps/app_edge_worker/logs",
		SecretsPath: "/etc/platform/secrets/app_edge_worker.env",
		Username:    "app_edge1",
		GroupName:   "app_edge1",
	}

	envRes, err := p.ConfigureEnvironment(ctx, localApp)
	if err != nil {
		t.Fatalf("ConfigureEnvironment error: %v", err)
	}
	if envRes.RuntimeBinDir != "" {
		t.Errorf("expected empty RuntimeBinDir for prebuilt_binary mode, got %q", envRes.RuntimeBinDir)
	}

	logs := &logBuffer{}
	artifact, err := p.BuildApplication(ctx, localApp, relDir, logs)
	if err != nil {
		t.Fatalf("BuildApplication(prebuilt_binary local) error: %v", err)
	}
	expectedSum := sha256.Sum256(elfBytes)
	expectedHex := hex.EncodeToString(expectedSum[:])
	if artifact.SHA256 != expectedHex {
		t.Errorf("SHA256 = %q, want %q", artifact.SHA256, expectedHex)
	}
	if artifact.SizeBytes != int64(len(elfBytes)) {
		t.Errorf("SizeBytes = %d, want %d", artifact.SizeBytes, len(elfBytes))
	}
	if artifact.ArtifactPath != binPath {
		t.Errorf("ArtifactPath = %q, want %q", artifact.ArtifactPath, binPath)
	}
	if artifact.Metadata["elf_verified"] != "true" {
		t.Errorf("Metadata[elf_verified] = %q, want true", artifact.Metadata["elf_verified"])
	}

	// Remote node path with zero Go toolchain installed executes od -N 20 + sha256sum and NEVER invokes go.
	t.Run("RemoteZeroToolchainAndNoControlPlaneDecoyRead", func(t *testing.T) {
		node := newFakeGoNode()
		node.installed = nil
		node.goVerOut = ""
		node.shaOut = strings.Repeat("c", 64) + "  " + binPath + "\n"
		remoteApp := localApp
		remoteApp.Node = node

		// Even though a valid local ELF decoy exists at binPath on the control plane,
		// BuildApplication MUST inspect via NodeClient and return the remote SHA, never the local file's SHA.
		art, err := p.BuildApplication(ctx, remoteApp, relDir, &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication(remote prebuilt_binary) error: %v", err)
		}
		if art.SHA256 != strings.Repeat("c", 64) {
			t.Fatalf("expected remote SHA256 %s, got %q (control-plane decoy file must not be read when node != nil)", strings.Repeat("c", 64), art.SHA256)
		}
		sawOd20 := false
		for _, cmd := range node.commands {
			if len(cmd.Command) > 0 && (cmd.Command[0] == "go" || strings.HasSuffix(cmd.Command[0], "/bin/go")) {
				t.Fatalf("prebuilt_binary mode must not invoke Go toolchain, ran: %v", cmd.Command)
			}
			if len(cmd.Command) >= 5 && cmd.Command[0] == "od" && cmd.Command[3] == "-N" && cmd.Command[4] == "20" {
				sawOd20 = true
			}
		}
		if !sawOd20 {
			t.Errorf("expected remote ELF inspection to run `od -An -tx1 -N 20`, ran: %+v", node.commands)
		}

		// When remote node reports file missing, control-plane decoy MUST NOT mask ErrNotFound.
		missingNode := newFakeGoNode()
		missingNode.files[binPath] = false
		missingApp := localApp
		missingApp.Node = missingNode
		if _, err := p.BuildApplication(ctx, missingApp, relDir, &logBuffer{}); !errors.Is(err, runtimes.ErrNotFound) {
			t.Fatalf("expected ErrNotFound when remote binary missing despite local decoy, got %v", err)
		}
	})

	// Non-ELF binary on disk (local fallback) MUST be rejected fail-closed.
	t.Run("RejectsNonELFLocalBinary", func(t *testing.T) {
		badDir := t.TempDir()
		badPath := filepath.Join(badDir, "edge-worker")
		if err := os.WriteFile(badPath, []byte("#!/bin/sh\necho not-an-elf\n"), 0o755); err != nil {
			t.Fatalf("write bad binary: %v", err)
		}
		if _, err := p.BuildApplication(ctx, localApp, badDir, &logBuffer{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for non-ELF binary, got %v", err)
		}
	})

	// Non-ELF remote binary reported by od MUST be rejected fail-closed.
	t.Run("RejectsNonELFRemoteBinary", func(t *testing.T) {
		remoteNode := newFakeGoNode()
		remoteNode.odOut = " 23 21 2f 62 69 6e 2f 73 68 0a 65 63 68 6f 20 68 69 0a 00 00\n"
		remoteApp := localApp
		remoteApp.Node = remoteNode
		if _, err := p.BuildApplication(ctx, remoteApp, "/srv/apps/app_edge_worker/releases/rel-remote", &logBuffer{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for remote non-ELF binary, got %v", err)
		}
	})

	// Remote ELF relocatable object (.o, e_type=ET_REL=1) MUST be rejected fail-closed.
	t.Run("RejectsRemoteELFRelocatableObject", func(t *testing.T) {
		remoteNode := newFakeGoNode()
		// Valid 20-byte ELF64 little-endian header except e_type = 0x0001 (ET_REL).
		remoteNode.odOut = " 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00 01 00 3e 00\n"
		remoteApp := localApp
		remoteApp.Node = remoteNode
		if _, err := p.BuildApplication(ctx, remoteApp, "/srv/apps/app_edge_worker/releases/rel-obj", &logBuffer{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for remote ET_REL ELF object, got %v", err)
		}
	})
}

func TestGoProviderSourceBuildAndMissingToolchain(t *testing.T) {
	ctx := context.Background()
	p := golang.NewProvider()

	sourceSpec := runtimes.AppSpec{
		AppID:          "app_go_api",
		ShortID:        "goapi",
		Name:           "go-api",
		ProviderID:     runtimes.ProviderGo,
		RuntimeVersion: "1.24.2",
		Framework:      "gin",
		Domains:        []string{"api.example.com"},
		Port:           18081,
		Options: map[string]string{
			"artifact_mode": "source",
			"main_package":  "./cmd/api",
			"goos":          "linux",
			"goarch":        "arm64",
			"cgo_enabled":   "0",
		},
	}

	// Missing Go toolchain MUST fail source build validation (Review Focus #4).
	emptyHost := runtimes.HostState{
		NodeID:            "node-no-go",
		OS:                conformance.Tier1Distros[1],
		InstalledRuntimes: nil,
	}
	repMissing, err := p.ValidateRequirements(ctx, sourceSpec, emptyHost)
	if err != nil {
		t.Fatalf("ValidateRequirements error: %v", err)
	}
	if repMissing.Valid {
		t.Fatal("expected source build validation to FAIL when Go toolchain is missing")
	}
	foundMissingCode := false
	for _, iss := range repMissing.Issues {
		if iss.Code == "MISSING_GO_TOOLCHAIN" {
			foundMissingCode = true
			break
		}
	}
	if !foundMissingCode {
		t.Errorf("expected MISSING_GO_TOOLCHAIN issue, got %+v", repMissing.Issues)
	}

	// Host with wrong Go version fails version check.
	wrongVerHost := runtimes.HostState{
		NodeID: "node-old-go",
		OS:     conformance.Tier1Distros[1],
		InstalledRuntimes: []runtimes.InstalledVersion{
			{
				ProviderID: runtimes.ProviderGo,
				Version:    "1.23.8",
				BinaryPath: "/opt/runtimes/go/1.23.8/bin/go",
				InstallDir: "/opt/runtimes/go/1.23.8",
			},
		},
	}
	repWrongVer, err := p.ValidateRequirements(ctx, sourceSpec, wrongVerHost)
	if err != nil {
		t.Fatalf("ValidateRequirements(wrong ver) error: %v", err)
	}
	if repWrongVer.Valid {
		t.Fatal("expected validation to fail when requested Go 1.24.2 is not installed")
	}

	// Host with matching Go 1.24.2 succeeds.
	validHost := runtimes.HostState{
		NodeID: "node-go-build",
		OS:     conformance.Tier1Distros[1],
		InstalledRuntimes: []runtimes.InstalledVersion{
			{
				ProviderID: runtimes.ProviderGo,
				Version:    "1.24.2",
				BinaryPath: "/opt/runtimes/go/1.24.2/bin/go",
				InstallDir: "/opt/runtimes/go/1.24.2",
			},
		},
	}
	repValid, err := p.ValidateRequirements(ctx, sourceSpec, validHost)
	if err != nil {
		t.Fatalf("ValidateRequirements(valid) error: %v", err)
	}
	if !repValid.Valid {
		t.Fatalf("expected valid source build with Go 1.24.2 installed, got issues: %+v", repValid.Issues)
	}

	// Source BuildApplication: verifies go.mod detection, -ldflags=-s -w, isolated GOMODCACHE, GOOS/GOARCH.
	node := newFakeGoNode()
	app := runtimes.AppContext{
		Spec:        sourceSpec,
		Node:        node,
		AppDir:      "/srv/apps/app_go_api",
		SharedDir:   "/srv/apps/app_go_api/shared",
		LogsDir:     "/srv/apps/app_go_api/logs",
		SecretsPath: "/etc/platform/secrets/app_go_api.env",
		Username:    "app_goapi",
		GroupName:   "app_goapi",
	}
	relDir := "/srv/apps/app_go_api/releases/rel-7"
	logs := &logBuffer{}
	artifact, err := p.BuildApplication(ctx, app, relDir, logs)
	if err != nil {
		t.Fatalf("BuildApplication(source) error: %v", err)
	}
	if artifact.Metadata["go_mod_detected"] != "true" {
		t.Errorf("Metadata[go_mod_detected] = %q, want true", artifact.Metadata["go_mod_detected"])
	}
	if artifact.Metadata["gomodcache"] != "/srv/apps/app_go_api/shared/gomodcache" {
		t.Errorf("Metadata[gomodcache] = %q, want /srv/apps/app_go_api/shared/gomodcache", artifact.Metadata["gomodcache"])
	}

	var buildReq *runtimes.CommandRequest
	for i := range node.commands {
		if len(node.commands[i].Command) >= 2 && node.commands[i].Command[0] == "/opt/runtimes/go/1.24.2/bin/go" && node.commands[i].Command[1] == "build" {
			buildReq = &node.commands[i]
			break
		}
	}
	if buildReq == nil {
		t.Fatalf("expected argv go build command using /opt/runtimes/go/1.24.2/bin/go, ran: %+v", node.commands)
	}
	joined := strings.Join(buildReq.Command, " ")
	if !strings.Contains(joined, "-ldflags=-s -w") {
		t.Errorf("expected -ldflags=-s -w in go build args, got %v", buildReq.Command)
	}
	if buildReq.Env["GOMODCACHE"] != "/srv/apps/app_go_api/shared/gomodcache" {
		t.Errorf("GOMODCACHE = %q, want isolated shared/gomodcache", buildReq.Env["GOMODCACHE"])
	}
	if buildReq.Env["GOOS"] != "linux" || buildReq.Env["GOARCH"] != "arm64" || buildReq.Env["CGO_ENABLED"] != "0" {
		t.Errorf("unexpected cross-compile env: %+v", buildReq.Env)
	}

	// BuildApplication fails when Go binary is missing on host.
	missingNode := newFakeGoNode()
	missingNode.files["/opt/runtimes/go/1.24.2/bin/go"] = false
	missingApp := app
	missingApp.Node = missingNode
	if _, err := p.BuildApplication(ctx, missingApp, relDir, &logBuffer{}); !errors.Is(err, runtimes.ErrVersionNotInstalled) {
		t.Fatalf("expected ErrVersionNotInstalled when Go binary missing on host, got %v", err)
	}
}

func TestGoProviderFrameworksWorkerAndSystemdTimer(t *testing.T) {
	ctx := context.Background()
	p := golang.NewProvider()
	node := newFakeGoNode()

	// Gin sets GIN_MODE=release; Fiber sets FIBER_PREFORK=false; Beego sets BEEGO_RUNMODE=prod.
	frameworkEnvChecks := []struct {
		fw     string
		envKey string
		envVal string
	}{
		{"gin", "GIN_MODE", "release"},
		{"fiber", "FIBER_PREFORK", "false"},
		{"beego", "BEEGO_RUNMODE", "prod"},
		{"echo", "APP_ENV", "production"},
		{"chi", "APP_ENV", "production"},
		{"net/http", "APP_ENV", "production"},
	}
	for _, tc := range frameworkEnvChecks {
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      "app_fw_" + strings.ReplaceAll(tc.fw, "/", "_"),
				ShortID:    "fw1",
				Name:       "fw-app",
				ProviderID: runtimes.ProviderGo,
				Framework:  tc.fw,
				Port:       18090,
			},
			Node:      node,
			AppDir:    "/srv/apps/app_fw",
			SharedDir: "/srv/apps/app_fw/shared",
		}
		res, err := p.ConfigureEnvironment(ctx, app)
		if err != nil {
			t.Fatalf("ConfigureEnvironment(%s) error: %v", tc.fw, err)
		}
		if res.Environment[tc.envKey] != tc.envVal {
			t.Errorf("framework %s: env[%s] = %q, want %q", tc.fw, tc.envKey, res.Environment[tc.envKey], tc.envVal)
		}
	}

	// Worker mode skips Nginx and provisions a worker systemd unit with Port=0.
	workerApp := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:      "app_worker_1",
			ShortID:    "wrk1",
			Name:       "queue-consumer",
			ProviderID: runtimes.ProviderGo,
			IsWorker:   true,
			Options:    map[string]string{"artifact_mode": "prebuilt_binary"},
		},
		Node:        node,
		AppDir:      "/srv/apps/app_worker_1",
		SharedDir:   "/srv/apps/app_worker_1/shared",
		SecretsPath: "/etc/platform/secrets/app_worker_1.env",
		Username:    "app_wrk1",
		GroupName:   "app_wrk1",
	}
	site, err := p.GenerateNginxConfig(ctx, workerApp, runtimes.UpstreamTarget{Kind: runtimes.UpstreamHTTP, Host: "127.0.0.1", Port: 8080})
	if err != nil {
		t.Fatalf("GenerateNginxConfig(worker) error: %v", err)
	}
	if site.Upstream.Kind != "" || len(site.ServerNames) != 0 {
		t.Errorf("expected worker mode to skip Nginx (empty spec), got %+v", site)
	}

	unit, err := p.ProvisionService(ctx, workerApp, runtimes.ReleaseContext{
		ReleaseID:  "rel-1",
		ReleaseDir: "/srv/apps/app_worker_1/releases/rel-1",
		Artifact: runtimes.BuildArtifact{
			ReleaseDir:   "/srv/apps/app_worker_1/releases/rel-1",
			ArtifactPath: "/srv/apps/app_worker_1/releases/rel-1/queue-consumer",
			EntryPoint:   []string{"/srv/apps/app_worker_1/releases/rel-1/queue-consumer"},
		},
	})
	if err != nil {
		t.Fatalf("ProvisionService(worker) error: %v", err)
	}
	if unit.UnitName != "app-wrk1-worker.service" || unit.Port != 0 {
		t.Errorf("unexpected worker unit: %+v", unit)
	}
	probe := p.GetHealthProbeDefaults(workerApp)
	if probe.Type != runtimes.ProbeCommand || len(probe.Command) == 0 {
		t.Errorf("expected ProbeCommand for worker, got %+v", probe)
	}

	// Scheduled systemd.timer metadata support.
	timerApp := workerApp
	timerApp.Spec.Options = map[string]string{
		"artifact_mode":  "prebuilt_binary",
		"timer_schedule": "*-*-* 03:00:00",
	}
	timerUnit, err := p.ProvisionService(ctx, timerApp, runtimes.ReleaseContext{
		ReleaseID:  "rel-2",
		ReleaseDir: "/srv/apps/app_worker_1/releases/rel-2",
		Artifact: runtimes.BuildArtifact{
			ReleaseDir:   "/srv/apps/app_worker_1/releases/rel-2",
			ArtifactPath: "/srv/apps/app_worker_1/releases/rel-2/queue-consumer",
		},
	})
	if err != nil {
		t.Fatalf("ProvisionService(timer) error: %v", err)
	}
	if timerUnit.ServiceType != "oneshot" || timerUnit.RestartPolicy != "no" {
		t.Errorf("expected oneshot/no restart for timer service, got type=%q restart=%q", timerUnit.ServiceType, timerUnit.RestartPolicy)
	}

	timerSpec, err := p.BuildTimerSpec(timerApp)
	if err != nil {
		t.Fatalf("BuildTimerSpec error: %v", err)
	}
	if timerSpec.UnitName != "app-wrk1.timer" || timerSpec.OnCalendar != "*-*-* 03:00:00" || timerSpec.ServiceUnit != "app-wrk1-worker.service" {
		t.Errorf("unexpected TimerUnitSpec: %+v", timerSpec)
	}
}

func TestGoProviderRejectsShellAndInjectionPayloads(t *testing.T) {
	ctx := context.Background()
	p := golang.NewProvider()
	node := newFakeGoNode()
	host := runtimes.HostState{
		NodeID: node.NodeID(),
		OS:     conformance.Tier1Distros[1],
		InstalledRuntimes: []runtimes.InstalledVersion{
			{ProviderID: runtimes.ProviderGo, Version: "1.24.2", BinaryPath: "/opt/runtimes/go/1.24.2/bin/go"},
		},
	}

	badCmds := [][]string{
		{"sh", "-c", "go build . && id"},
		{"bash", "-c", "go build ."},
		{"env", "sh", "-c", "go build ."},
	}
	for _, cmd := range badCmds {
		spec := runtimes.AppSpec{
			AppID:        "app_badcmd",
			ShortID:      "bad1",
			ProviderID:   runtimes.ProviderGo,
			BuildCommand: cmd,
			Options:      map[string]string{"artifact_mode": "source"},
		}
		if rep, err := p.ValidateRequirements(ctx, spec, host); err != nil {
			t.Fatalf("ValidateRequirements error: %v", err)
		} else if rep.Valid {
			t.Errorf("ValidateRequirements accepted shell build command %v", cmd)
		}
	}

	injSpec := runtimes.AppSpec{
		AppID:      "app_inj",
		ShortID:    "inj1",
		ProviderID: runtimes.ProviderGo,
		Domains:    []string{"safe.example.com"},
		Options: map[string]string{
			"artifact_mode":  "prebuilt_binary",
			"timer_schedule": "daily\nExecStart=/bin/sh",
		},
	}
	if rep, err := p.ValidateRequirements(ctx, injSpec, host); err != nil {
		t.Fatalf("ValidateRequirements(timer injection) error: %v", err)
	} else if rep.Valid {
		t.Error("ValidateRequirements accepted newline injection in timer_schedule")
	}

	// BuildTimerSpec MUST reject empty or injected app_id payloads.
	for _, badAppID := range []string{"", "   ", "app_1\nOnBootSec=1s", "app_1; rm -rf /"} {
		badTimerApp := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      badAppID,
				ShortID:    "tmr1",
				ProviderID: runtimes.ProviderGo,
				Options:    map[string]string{"timer_schedule": "daily"},
			},
		}
		if _, err := p.BuildTimerSpec(badTimerApp); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("BuildTimerSpec(app_id=%q) error = %v, want ErrInvalidInput", badAppID, err)
		}
	}
}
