package docker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/server"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type mockCommandRunner struct {
	mu       sync.Mutex
	lookFn   func(file string) (string, error)
	runFn    func(ctx context.Context, spec CommandSpec) (CommandResult, error)
	streamFn func(ctx context.Context, spec CommandSpec, cb StreamCallback) (int, error)
	recorded []CommandSpec
}

func (m *mockCommandRunner) LookPath(file string) (string, error) {
	if m.lookFn != nil {
		return m.lookFn(file)
	}
	if file == "docker" {
		return "/usr/bin/docker", nil
	}
	return "", errors.New("not found")
}

func (m *mockCommandRunner) Run(ctx context.Context, spec CommandSpec) (CommandResult, error) {
	m.mu.Lock()
	m.recorded = append(m.recorded, spec)
	m.mu.Unlock()
	if m.runFn != nil {
		return m.runFn(ctx, spec)
	}
	return CommandResult{ExitCode: 0}, nil
}

func (m *mockCommandRunner) Stream(ctx context.Context, spec CommandSpec, cb StreamCallback) (int, error) {
	m.mu.Lock()
	m.recorded = append(m.recorded, spec)
	m.mu.Unlock()
	if m.streamFn != nil {
		return m.streamFn(ctx, spec, cb)
	}
	return 0, nil
}

func (m *mockCommandRunner) calls() []CommandSpec {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]CommandSpec, len(m.recorded))
	copy(out, m.recorded)
	return out
}

func testProviderConfig(t *testing.T, runner CommandRunner, dryRun bool) Config {
	t.Helper()
	root := t.TempDir()
	return Config{
		AppsRoot:        filepath.Join(root, "srv", "apps"),
		NginxManagedDir: filepath.Join(root, "etc", "nginx", "managed"),
		NginxStagingDir: filepath.Join(root, "var", "lib", "nginx-staging"),
		LockDir:         filepath.Join(root, "run", "locks"),
		NginxBinary:     "nginx",
		OSReleasePath:   filepath.Join(root, "os-release"),
		AptKeyringsDir:  filepath.Join(root, "apt", "keyrings"),
		AptSourcesDir:   filepath.Join(root, "apt", "sources.list.d"),
		DryRunOS:        dryRun,
		Runner:          runner,
	}
}

func dockerInfoOK() CommandResult {
	return CommandResult{
		ExitCode: 0,
		Stdout:   `{"ServerVersion":"27.3.1","CgroupVersion":"2","ContainersRunning":2,"Containers":5,"SecurityOptions":["name=seccomp","name=rootless"]}`,
	}
}

func TestDetectDryRunDockerAndPodmanFallback(t *testing.T) {
	// 1. DryRunOS returns deterministic dry_run without invoking host binaries.
	neverCalled := &mockCommandRunner{
		lookFn: func(file string) (string, error) {
			t.Fatalf("LookPath(%q) must not be called in DryRunOS", file)
			return "", nil
		},
		runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
			t.Fatalf("Run(%+v) must not be called in DryRunOS", spec)
			return CommandResult{}, nil
		},
	}
	pDry := NewProvider(testProviderConfig(t, neverCalled, true))
	detDry, err := pDry.Detect(context.Background(), DetectRequest{})
	if err != nil {
		t.Fatalf("Detect dry-run: %v", err)
	}
	if !detDry.Installed || !detDry.DaemonRunning || detDry.Engine != "dry_run" || !detDry.ComposeAvailable || !detDry.DryRun {
		t.Fatalf("unexpected dry-run detect response: %+v", detDry)
	}

	// 2. Docker Engine + Compose v2 live detection.
	dockerRunner := &mockCommandRunner{
		lookFn: func(file string) (string, error) {
			if file == "docker" {
				return "/usr/bin/docker", nil
			}
			return "", errors.New("not found")
		},
		runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
			if len(spec.Args) >= 2 && spec.Args[0] == "compose" && spec.Args[1] == "version" {
				return CommandResult{Stdout: "v2.29.7\n"}, nil
			}
			if len(spec.Args) >= 1 && spec.Args[0] == "info" {
				return dockerInfoOK(), nil
			}
			return CommandResult{}, nil
		},
	}
	pDocker := NewProvider(testProviderConfig(t, dockerRunner, false))
	det, err := pDocker.Detect(context.Background(), DetectRequest{})
	if err != nil {
		t.Fatalf("Detect docker: %v", err)
	}
	if !det.Installed || !det.DaemonRunning || det.Engine != "docker" || det.ServerVersion != "27.3.1" ||
		!det.ComposeAvailable || det.ComposeVersion != "2.29.7" || !det.Rootless ||
		det.CgroupVersion != "2" || det.ContainersRunning != 2 || det.ContainersTotal != 5 {
		t.Fatalf("unexpected docker detect response: %+v", det)
	}

	// 3. Rootless Podman fallback when docker daemon is unreachable.
	podmanFallbackRunner := &mockCommandRunner{
		lookFn: func(file string) (string, error) {
			if file == "docker" {
				return "/usr/bin/docker", nil
			}
			if file == "podman" {
				return "/usr/bin/podman", nil
			}
			return "", errors.New("not found")
		},
		runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
			if strings.HasSuffix(spec.Binary, "docker") && len(spec.Args) > 0 && spec.Args[0] == "info" {
				return CommandResult{ExitCode: 1, Stderr: "Cannot connect to the Docker daemon"}, errors.New("exit 1")
			}
			if strings.HasSuffix(spec.Binary, "podman") {
				if len(spec.Args) >= 2 && spec.Args[0] == "compose" {
					return CommandResult{Stdout: "podman-compose version 1.2.0\n"}, nil
				}
				if len(spec.Args) >= 1 && spec.Args[0] == "info" {
					return CommandResult{
						Stdout: `{"version":{"Version":"5.2.0"},"host":{"cgroupVersion":"v2","security":{"rootless":true}},"store":{"containerStore":{"number":3,"running":1}}}`,
					}, nil
				}
			}
			return CommandResult{}, nil
		},
	}
	pPodman := NewProvider(testProviderConfig(t, podmanFallbackRunner, false))
	detP, err := pPodman.Detect(context.Background(), DetectRequest{})
	if err != nil {
		t.Fatalf("Detect podman fallback: %v", err)
	}
	if detP.Engine != "podman" || !detP.DaemonRunning || !detP.Rootless || detP.ServerVersion != "5.2.0" || detP.ContainersRunning != 1 || detP.ContainersTotal != 3 {
		t.Fatalf("unexpected podman fallback response: %+v", detP)
	}
}

func TestInstallEngineDebian13TrixieFallbackAndFlockSerialization(t *testing.T) {
	// 1. Debian 13 trixie where Docker CE upstream repo fails -> falls back cleanly to Debian native docker.io + docker-compose.
	var installed atomic.Bool
	runner := &mockCommandRunner{
		lookFn: func(file string) (string, error) {
			if file == "docker" && installed.Load() {
				return "/usr/bin/docker", nil
			}
			return "", errors.New("not found")
		},
		runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
			argsJoined := strings.Join(spec.Args, " ")
			if spec.Binary == "apt-get" && strings.Contains(argsJoined, "docker-ce") {
				return CommandResult{ExitCode: 100, Stderr: "E: Unable to locate package docker-ce"}, errors.New("exit 100")
			}
			if spec.Binary == "apt-get" && strings.Contains(argsJoined, "docker.io") {
				installed.Store(true)
				return CommandResult{ExitCode: 0}, nil
			}
			if strings.HasSuffix(spec.Binary, "docker") {
				if len(spec.Args) >= 1 && spec.Args[0] == "info" {
					return dockerInfoOK(), nil
				}
				if len(spec.Args) >= 1 && spec.Args[0] == "compose" {
					return CommandResult{Stdout: "2.27.1\n"}, nil
				}
			}
			return CommandResult{ExitCode: 0}, nil
		},
	}

	cfg := testProviderConfig(t, runner, false)
	if err := os.WriteFile(cfg.OSReleasePath, []byte("ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	p := NewProvider(cfg)
	resp, err := p.InstallEngine(context.Background(), InstallEngineRequest{})
	if err != nil {
		t.Fatalf("InstallEngine trixie fallback: %v", err)
	}
	if !resp.Installed || !resp.DaemonRunning || resp.PackageSource != "debian-native" || resp.DistroCodename != "trixie" {
		t.Fatalf("unexpected trixie install response: %+v", resp)
	}
	// Broken docker.list MUST have been removed before fallback.
	if _, statErr := os.Stat(filepath.Join(cfg.AptSourcesDir, "docker.list")); !os.IsNotExist(statErr) {
		t.Fatalf("expected broken docker.list removed on trixie fallback, stat err=%v", statErr)
	}
	// Second call must be idempotent (already installed).
	resp2, err := p.InstallEngine(context.Background(), InstallEngineRequest{})
	if err != nil || !resp2.AlreadyInstalled || resp2.PackageSource != "existing" {
		t.Fatalf("expected idempotent second install, got (%+v, %v)", resp2, err)
	}

	// 2. Host flock serialization proof under -race: two concurrent installers NEVER overlap.
	var inCritical atomic.Int32
	var maxConcurrent atomic.Int32
	enteredFirst := make(chan struct{}, 1)
	releaseFirst := make(chan struct{})

	serialRunner := &mockCommandRunner{
		lookFn: func(file string) (string, error) {
			return "", errors.New("not installed yet")
		},
		runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
			if spec.Binary == "dnf" && len(spec.Args) > 0 && spec.Args[0] == "install" {
				cur := inCritical.Add(1)
				for {
					prev := maxConcurrent.Load()
					if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
						break
					}
				}
				select {
				case enteredFirst <- struct{}{}:
					<-releaseFirst
				default:
				}
				inCritical.Add(-1)
			}
			return CommandResult{ExitCode: 0}, nil
		},
	}

	cfgLock := testProviderConfig(t, serialRunner, false)
	if err := os.WriteFile(cfgLock.OSReleasePath, []byte("ID=rocky\nVERSION_ID=\"9.4\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pLock := NewProvider(cfgLock)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = pLock.InstallEngine(context.Background(), InstallEngineRequest{ForceReinstall: true})
	}()
	// Wait until caller 1 holds the flock and is inside dnf install.
	<-enteredFirst
	go func() {
		defer wg.Done()
		_, _ = pLock.InstallEngine(context.Background(), InstallEngineRequest{ForceReinstall: true})
	}()
	// Give caller 2 time to contend on the flock, then release caller 1.
	time.Sleep(60 * time.Millisecond)
	close(releaseFirst)
	wg.Wait()

	if maxConcurrent.Load() != 1 {
		t.Fatalf("expected flock to serialize concurrent installs (maxConcurrent=1), got %d", maxConcurrent.Load())
	}
	if _, err := os.Stat(filepath.Join(cfgLock.LockDir, "docker-install.lock")); err != nil {
		t.Fatalf("expected flock file docker-install.lock to exist: %v", err)
	}

	// 3. Matrix coverage: Debian 12, Ubuntu 22.04, Ubuntu 24.04, Rocky 9, and unsupported distro rejection.
	distros := []struct {
		name       string
		osRelease  string
		wantSource string
		wantErr    bool
	}{
		{
			name:       "debian 12 bookworm",
			osRelease:  "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n",
			wantSource: "docker-ce-repo",
		},
		{
			name:       "ubuntu 22.04 jammy",
			osRelease:  "ID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\n",
			wantSource: "ubuntu-docker-ce",
		},
		{
			name:       "ubuntu 24.04 noble",
			osRelease:  "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
			wantSource: "ubuntu-docker-ce",
		},
		{
			name:       "rocky 9",
			osRelease:  "ID=rocky\nVERSION_ID=\"9.4\"\n",
			wantSource: "rocky-docker-ce",
		},
		{
			name:      "unsupported alpine",
			osRelease: "ID=alpine\nVERSION_ID=\"3.20\"\n",
			wantErr:   true,
		},
	}
	for _, tc := range distros {
		t.Run(tc.name, func(t *testing.T) {
			var installedNow atomic.Bool
			r := &mockCommandRunner{
				lookFn: func(file string) (string, error) {
					if file == "docker" && installedNow.Load() {
						return "/usr/bin/docker", nil
					}
					return "", errors.New("not found")
				},
				runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
					joined := strings.Join(spec.Args, " ")
					if (spec.Binary == "apt-get" || spec.Binary == "dnf") && strings.Contains(joined, "docker-ce") {
						installedNow.Store(true)
					}
					if strings.HasSuffix(spec.Binary, "docker") {
						if len(spec.Args) > 0 && spec.Args[0] == "info" {
							return dockerInfoOK(), nil
						}
						if len(spec.Args) > 0 && spec.Args[0] == "compose" {
							return CommandResult{Stdout: "2.29.0\n"}, nil
						}
					}
					return CommandResult{ExitCode: 0}, nil
				},
			}
			c := testProviderConfig(t, r, false)
			if err := os.WriteFile(c.OSReleasePath, []byte(tc.osRelease), 0o644); err != nil {
				t.Fatal(err)
			}
			res, err := NewProvider(c).InstallEngine(context.Background(), InstallEngineRequest{})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %s, got %+v", tc.name, res)
				}
				return
			}
			if err != nil || !res.Installed || !res.DaemonRunning || res.PackageSource != tc.wantSource {
				t.Fatalf("InstallEngine(%s) = (%+v, %v), want source %q", tc.name, res, err, tc.wantSource)
			}
		})
	}
}

func TestDeployImageBlueGreenSuccessAndAutomaticRollback(t *testing.T) {
	// Live healthy loopback probe server for success case.
	healthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer healthySrv.Close()

	// Unhealthy loopback probe server for automatic rollback case.
	unhealthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer unhealthySrv.Close()

	var runArgsCaptured []string
	var stoppedContainers []string
	var removedContainers []string
	var networkCreated bool
	var mu sync.Mutex

	runner := &mockCommandRunner{
		runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
			if strings.HasSuffix(spec.Binary, "docker") && len(spec.Args) > 0 {
				switch spec.Args[0] {
				case "info":
					return dockerInfoOK(), nil
				case "compose":
					return CommandResult{Stdout: "2.29.0\n"}, nil
				case "network":
					if len(spec.Args) > 1 && spec.Args[1] == "inspect" {
						return CommandResult{ExitCode: 1}, errors.New("not found")
					}
					if len(spec.Args) > 1 && spec.Args[1] == "create" {
						mu.Lock()
						networkCreated = true
						mu.Unlock()
					}
				case "inspect":
					target := spec.Args[len(spec.Args)-1]
					return CommandResult{
						Stdout: `[{"Id":"cid-prev","Name":"/` + target + `","Config":{"Image":"nginx:1.27-alpine","Labels":{"hp.managed":"true","hp.app_id":"demoapp"}},"State":{"Status":"running","Running":true}}]`,
					}, nil
				case "run":
					mu.Lock()
					runArgsCaptured = append([]string(nil), spec.Args...)
					mu.Unlock()
					return CommandResult{Stdout: "cid-new-123456\n"}, nil
				case "stop":
					mu.Lock()
					stoppedContainers = append(stoppedContainers, spec.Args[len(spec.Args)-1])
					mu.Unlock()
				case "rm":
					mu.Lock()
					removedContainers = append(removedContainers, spec.Args[len(spec.Args)-1])
					mu.Unlock()
				}
			}
			return CommandResult{ExitCode: 0}, nil
		},
	}

	cfg := testProviderConfig(t, runner, false)
	p := NewProvider(cfg)

	// 1. Blue/green deploy SUCCESS (container_port=80 => gets --cap-add=NET_BIND_SERVICE).
	resp, err := p.DeployImage(context.Background(), DeployImageRequest{
		AppID:                 "demoapp",
		ReleaseID:             "rel-2026-002",
		Image:                 "nginx:1.27-alpine",
		ContainerPort:         80,
		HostPort:              18088,
		Domain:                "demo.example.com",
		Env:                   map[string]string{"APP_ENV": "prod"},
		Volumes:               []VolumeMount{{Source: "hp_demoapp_cache", Target: "/var/cache/nginx"}},
		Limits:                ResourceLimits{CPUs: 1.5, MemoryMB: 256, PIDsLimit: 128},
		PreviousContainerName: "hp_demoapp_rel2026001",
		Probe: &ReadinessProbe{
			ProbeURL:       healthySrv.URL + "/healthz",
			TimeoutSeconds: 3,
			IntervalMs:     25,
		},
	})
	if err != nil {
		t.Fatalf("DeployImage success case: %v", err)
	}
	if !resp.Success || resp.RolledBack || !resp.PreviousContainerRemoved || resp.ContainerName != "hp_demoapp_rel2026002" {
		t.Fatalf("unexpected deploy success response: %+v", resp)
	}
	if !networkCreated {
		t.Fatal("expected isolated bridge network hp_net_demoapp to be created")
	}

	// Verify hardened `docker run` flags.
	for _, flag := range []string{
		"--detach",
		"--restart=unless-stopped",
		"--network", "hp_net_demoapp",
		"--security-opt=no-new-privileges:true",
		"--cap-drop=ALL",
		"--cap-add=NET_BIND_SERVICE",
		"--memory=256m",
		"--cpus=1.5",
		"--pids-limit=128",
		"127.0.0.1:18088:80",
		"hp.managed=true",
		"hp.app_id=demoapp",
		"hp.release_id=rel-2026-002",
		"hp_demoapp_cache:/var/cache/nginx",
	} {
		if !slices.Contains(runArgsCaptured, flag) {
			t.Errorf("expected hardened run arg %q in %v", flag, runArgsCaptured)
		}
	}

	// Verify staged env file has 0640 permissions.
	envFile := filepath.Join(cfg.AppsRoot, "docker_demoapp", "env", "rel-2026-002.env")
	fi, err := os.Stat(envFile)
	if err != nil {
		t.Fatalf("stat staged env file: %v", err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("staged env file mode = %o, want 0640", fi.Mode().Perm())
	}

	// Verify Nginx vhost written and previous container retired.
	liveVhostBytes, err := os.ReadFile(resp.NginxConfigPath)
	if err != nil || !strings.Contains(string(liveVhostBytes), "proxy_pass http://127.0.0.1:18088;") {
		t.Fatalf("unexpected live vhost: err=%v body=%s", err, string(liveVhostBytes))
	}
	if !slices.Contains(stoppedContainers, "hp_demoapp_rel2026001") || !slices.Contains(removedContainers, "hp_demoapp_rel2026001") {
		t.Fatalf("expected previous container retired, stopped=%v removed=%v", stoppedContainers, removedContainers)
	}

	// 2. Blue/green deploy ROLLBACK on readiness probe failure (container_port=8080 => NO NET_BIND_SERVICE).
	stoppedContainers = nil
	removedContainers = nil
	runArgsCaptured = nil

	rbResp, err := p.DeployImage(context.Background(), DeployImageRequest{
		AppID:                 "demoapp",
		ReleaseID:             "rel-2026-003",
		Image:                 "nginx:1.27-alpine",
		ContainerPort:         8080,
		HostPort:              18089,
		Domain:                "demo.example.com",
		PreviousContainerName: "hp_demoapp_rel2026002",
		Probe: &ReadinessProbe{
			ProbeURL:       unhealthySrv.URL + "/healthz",
			TimeoutSeconds: 1,
			IntervalMs:     25,
		},
	})
	if err != nil {
		t.Fatalf("DeployImage rollback case returned unexpected error: %v", err)
	}
	if rbResp.Success || !rbResp.RolledBack || rbResp.PreviousContainerRemoved || rbResp.RollbackReason == "" {
		t.Fatalf("expected structured rollback result, got %+v", rbResp)
	}
	// Container port >= 1024 must NOT receive NET_BIND_SERVICE.
	if slices.Contains(runArgsCaptured, "--cap-add=NET_BIND_SERVICE") {
		t.Fatalf("container_port 8080 must NOT grant NET_BIND_SERVICE: %v", runArgsCaptured)
	}
	// Candidate MUST be stopped & removed; previous live container MUST be untouched!
	if !slices.Contains(stoppedContainers, "hp_demoapp_rel2026003") || !slices.Contains(removedContainers, "hp_demoapp_rel2026003") {
		t.Fatalf("expected failed candidate removed, stopped=%v removed=%v", stoppedContainers, removedContainers)
	}
	if slices.Contains(stoppedContainers, "hp_demoapp_rel2026002") || slices.Contains(removedContainers, "hp_demoapp_rel2026002") {
		t.Fatalf("previous live container MUST NOT be touched on rollback! stopped=%v removed=%v", stoppedContainers, removedContainers)
	}
	// Live Nginx vhost MUST still point to old port 18088, NOT 18089!
	afterRollbackVhost, err := os.ReadFile(resp.NginxConfigPath)
	if err != nil || string(afterRollbackVhost) != string(liveVhostBytes) {
		t.Fatalf("live Nginx vhost was mutated during failed deploy rollback!\ngot:\n%s", string(afterRollbackVhost))
	}
}

func TestEphemeralDockerConfigPermissionsAndCleanupOnSuccessAndFailure(t *testing.T) {
	healthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer healthySrv.Close()

	for _, pullShouldFail := range []bool{false, true} {
		name := "pull_success"
		if pullShouldFail {
			name = "pull_failure"
		}
		t.Run(name, func(t *testing.T) {
			var observedCfgDir string
			runner := &mockCommandRunner{
				runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
					if strings.HasSuffix(spec.Binary, "docker") && len(spec.Args) > 0 {
						switch spec.Args[0] {
						case "info":
							return dockerInfoOK(), nil
						case "compose":
							return CommandResult{Stdout: "2.29.0\n"}, nil
						case "pull":
							for _, kv := range spec.Env {
								if dir, ok := strings.CutPrefix(kv, "DOCKER_CONFIG="); ok {
									observedCfgDir = dir
								}
							}
							if observedCfgDir == "" {
								t.Error("expected DOCKER_CONFIG env var during private registry pull")
								return CommandResult{ExitCode: 1}, errors.New("missing DOCKER_CONFIG")
							}
							dirInfo, err := os.Stat(observedCfgDir)
							if err != nil {
								t.Errorf("stat DOCKER_CONFIG dir during pull: %v", err)
							} else if dirInfo.Mode().Perm() != 0o700 {
								t.Errorf("DOCKER_CONFIG dir perm = %o, want 0700", dirInfo.Mode().Perm())
							}
							cfgFile := filepath.Join(observedCfgDir, "config.json")
							fileInfo, err := os.Stat(cfgFile)
							if err != nil {
								t.Errorf("stat config.json during pull: %v", err)
							} else if fileInfo.Mode().Perm() != 0o600 {
								t.Errorf("config.json perm = %o, want 0600", fileInfo.Mode().Perm())
							}
							raw, _ := os.ReadFile(cfgFile)
							wantAuth := base64.StdEncoding.EncodeToString([]byte("deploybot:super-secret-token"))
							if !strings.Contains(string(raw), wantAuth) {
								t.Errorf("config.json missing expected base64 auth token")
							}
							if pullShouldFail {
								return CommandResult{ExitCode: 1, Stderr: "unauthorized"}, errors.New("exit 1")
							}
						case "run":
							return CommandResult{Stdout: "cid-priv\n"}, nil
						}
					}
					return CommandResult{ExitCode: 0}, nil
				},
			}

			p := NewProvider(testProviderConfig(t, runner, false))
			_, err := p.DeployImage(context.Background(), DeployImageRequest{
				AppID:         "privapp",
				ReleaseID:     "rel-1",
				Image:         "ghcr.io/org/private:v1",
				ContainerPort: 8080,
				HostPort:      18111,
				RegistryAuth: &RegistryAuth{
					Server:   "ghcr.io",
					Username: "deploybot",
					Password: "super-secret-token",
				},
				Probe: &ReadinessProbe{
					ProbeURL:       healthySrv.URL,
					TimeoutSeconds: 2,
					IntervalMs:     25,
				},
			})
			if pullShouldFail && err == nil {
				t.Fatal("expected error when private pull fails")
			}
			if !pullShouldFail && err != nil {
				t.Fatalf("unexpected error on private pull success: %v", err)
			}
			if observedCfgDir == "" {
				t.Fatal("pull handler never saw DOCKER_CONFIG")
			}
			if _, statErr := os.Stat(observedCfgDir); !os.IsNotExist(statErr) {
				t.Fatalf("ephemeral DOCKER_CONFIG dir %s was NOT deleted after return (stat err=%v)", observedCfgDir, statErr)
			}
		})
	}
}

func TestDeployDockerfileAndCompose(t *testing.T) {
	healthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer healthySrv.Close()

	var sawGitClone, sawDockerBuild, sawComposeUp bool
	var buildArgsCaptured, composeUpArgsCaptured []string
	runner := &mockCommandRunner{
		runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
			if spec.Binary == "git" && len(spec.Args) > 0 && spec.Args[0] == "clone" {
				sawGitClone = true
				// Simulate cloned repo with Dockerfile.
				dst := spec.Args[len(spec.Args)-1]
				if err := os.MkdirAll(dst, 0o750); err != nil {
					return CommandResult{}, err
				}
				_ = os.WriteFile(filepath.Join(dst, "Dockerfile"), []byte("FROM scratch\n"), 0o644)
				return CommandResult{ExitCode: 0}, nil
			}
			if strings.HasSuffix(spec.Binary, "docker") && len(spec.Args) > 0 {
				switch spec.Args[0] {
				case "info":
					return dockerInfoOK(), nil
				case "compose":
					if len(spec.Args) >= 2 && spec.Args[1] == "version" {
						return CommandResult{Stdout: "2.29.0\n"}, nil
					}
					if slices.Contains(spec.Args, "up") {
						sawComposeUp = true
						composeUpArgsCaptured = append([]string(nil), spec.Args...)
					}
				case "build":
					sawDockerBuild = true
					buildArgsCaptured = append([]string(nil), spec.Args...)
				case "run":
					return CommandResult{Stdout: "cid-df-1\n"}, nil
				}
			}
			return CommandResult{ExitCode: 0}, nil
		},
	}

	cfg := testProviderConfig(t, runner, false)
	p := NewProvider(cfg)

	dfResp, err := p.DeployDockerfile(context.Background(), DeployDockerfileRequest{
		AppID:         "buildapp",
		ReleaseID:     "rel-build-1",
		GitURL:        "https://github.com/example/service.git",
		GitRef:        "main",
		ContainerPort: 3000,
		HostPort:      18200,
		Domain:        "build.example.com",
		Limits:        ResourceLimits{CPUs: 2, MemoryMB: 512, PIDsLimit: 256},
		Probe:         &ReadinessProbe{ProbeURL: healthySrv.URL, TimeoutSeconds: 2, IntervalMs: 25},
	})
	if err != nil || !dfResp.Success || !sawGitClone || !sawDockerBuild {
		t.Fatalf("DeployDockerfile = (%+v, %v), git=%v build=%v", dfResp, err, sawGitClone, sawDockerBuild)
	}
	// Verify docker build uses Buildx-compatible --cpu-period + --cpu-quota (NEVER --cpus).
	if !slices.Contains(buildArgsCaptured, "--cpu-period=100000") || !slices.Contains(buildArgsCaptured, "--cpu-quota=200000") || !slices.Contains(buildArgsCaptured, "--memory=512m") {
		t.Fatalf("expected --memory + --cpu-period + --cpu-quota on docker build, got %v", buildArgsCaptured)
	}
	for _, arg := range buildArgsCaptured {
		if strings.HasPrefix(arg, "--cpus") {
			t.Fatalf("docker build must NOT pass unsupported --cpus flag: %v", buildArgsCaptured)
		}
	}

	// Reject flag injection in GitURL before calling git.
	if _, err := p.DeployDockerfile(context.Background(), DeployDockerfileRequest{
		AppID:         "buildapp",
		ReleaseID:     "rel-bad",
		GitURL:        "--upload-pack=id",
		ContainerPort: 3000,
	}); err == nil {
		t.Fatal("expected flag injection GitURL to be rejected")
	}

	// Reject symlinked Dockerfile escaping cloned build directory before calling docker build.
	var builtEscaped bool
	escapeRunner := &mockCommandRunner{
		runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
			if spec.Binary == "git" && len(spec.Args) > 0 && spec.Args[0] == "clone" {
				dst := spec.Args[len(spec.Args)-1]
				if err := os.MkdirAll(dst, 0o750); err != nil {
					return CommandResult{}, err
				}
				_ = os.Symlink("/etc/passwd", filepath.Join(dst, "Dockerfile"))
				return CommandResult{ExitCode: 0}, nil
			}
			if strings.HasSuffix(spec.Binary, "docker") && len(spec.Args) > 0 {
				switch spec.Args[0] {
				case "info":
					return dockerInfoOK(), nil
				case "compose":
					return CommandResult{Stdout: "2.29.0\n"}, nil
				case "build":
					builtEscaped = true
				}
			}
			return CommandResult{ExitCode: 0}, nil
		},
	}
	if _, err := NewProvider(testProviderConfig(t, escapeRunner, false)).DeployDockerfile(context.Background(), DeployDockerfileRequest{
		AppID:         "buildapp",
		ReleaseID:     "rel-symlink",
		GitURL:        "https://github.com/example/evil.git",
		ContainerPort: 3000,
	}); err == nil || builtEscaped {
		t.Fatalf("expected symlink Dockerfile escape to be blocked before build: err=%v built=%v", err, builtEscaped)
	}

	// Compose deploy success + security override compose.security.yml generated & applied.
	cResp, err := p.DeployCompose(context.Background(), DeployComposeRequest{
		AppID:           "stackapp",
		ReleaseID:       "rel-comp-1",
		ComposeYAML:     "services:\n  web:\n    image: nginx:1.27-alpine\n    ports:\n      - \"127.0.0.1:18300:80\"\n",
		Env:             map[string]string{"DB_HOST": "db"},
		PrimaryHostPort: 18300,
		Domain:          "stack.example.com",
		Probe:           &ReadinessProbe{ProbeURL: healthySrv.URL, TimeoutSeconds: 2, IntervalMs: 25},
	})
	if err != nil || !cResp.Success || !sawComposeUp || cResp.ComposeProject != "hp_stackapp" {
		t.Fatalf("DeployCompose = (%+v, %v), up=%v", cResp, err, sawComposeUp)
	}
	envFi, err := os.Stat(filepath.Join(cfg.AppsRoot, "docker_stackapp", "compose", ".env"))
	if err != nil || envFi.Mode().Perm() != 0o640 {
		t.Fatalf("compose .env mode check failed: fi=%v err=%v", envFi, err)
	}
	secOverridePath := filepath.Join(cfg.AppsRoot, "docker_stackapp", "compose", "compose.security.yml")
	secBytes, err := os.ReadFile(secOverridePath)
	if err != nil || !strings.Contains(string(secBytes), "no-new-privileges:true") || !strings.Contains(string(secBytes), "- ALL") || !strings.Contains(string(secBytes), "privileged: false") {
		t.Fatalf("expected generated compose.security.yml with confinement rules, err=%v body=%s", err, string(secBytes))
	}
	if !slices.Contains(composeUpArgsCaptured, secOverridePath) {
		t.Fatalf("expected docker compose up to pass -f %s, got %v", secOverridePath, composeUpArgsCaptured)
	}

	// Pre-validate RenderDockerNginxVhost BEFORE invoking `docker compose up`.
	sawComposeUp = false
	if _, err := p.DeployCompose(context.Background(), DeployComposeRequest{
		AppID:           "stackapp",
		ReleaseID:       "rel-comp-badtls",
		ComposeYAML:     "services:\n  web:\n    image: nginx:1.27-alpine\n",
		PrimaryHostPort: 18300,
		Domain:          "stack.example.com",
		TLS: &TLSConfig{
			Enabled:  true,
			CertPath: "/etc/platform/secrets/cert.pem",
			KeyPath:  "/etc/ssl/key.pem",
		},
	}); err == nil || sawComposeUp {
		t.Fatalf("expected invalid Nginx TLS to fail BEFORE compose up: err=%v sawComposeUp=%v", err, sawComposeUp)
	}

	// Credential redaction in git clone, pull, build, and compose up error strings.
	t.Run("credential_redaction_in_errors", func(t *testing.T) {
		const (
			gitToken = "ghp_TopSecretGitToken98765"
			regPass  = "dckr_pat_SuperSecretRegistryPass42"
		)
		regB64 := base64.StdEncoding.EncodeToString([]byte("robot:" + regPass))
		leakRunner := &mockCommandRunner{
			runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
				if spec.Binary == "git" {
					msg := "fatal: repository 'https://oauth2:" + gitToken + "@github.com/org/private.git/' not found"
					return CommandResult{ExitCode: 128, Stderr: msg}, errors.New(msg)
				}
				if strings.HasSuffix(spec.Binary, "docker") && len(spec.Args) > 0 {
					switch spec.Args[0] {
					case "info":
						return dockerInfoOK(), nil
					case "compose":
						if len(spec.Args) >= 2 && spec.Args[1] == "version" {
							return CommandResult{Stdout: "2.29.0\n"}, nil
						}
						msg := "auth failed with " + regPass + " (" + regB64 + ")"
						return CommandResult{ExitCode: 1, Stderr: msg}, errors.New(msg)
					case "pull":
						msg := "unauthorized: password=" + regPass + " token=" + regB64
						return CommandResult{ExitCode: 1, Stderr: msg}, errors.New(msg)
					}
				}
				return CommandResult{ExitCode: 0}, nil
			},
		}
		lp := NewProvider(testProviderConfig(t, leakRunner, false))

		_, gitErr := lp.DeployDockerfile(context.Background(), DeployDockerfileRequest{
			AppID:         "secapp",
			ReleaseID:     "rel-1",
			GitURL:        "https://oauth2:" + gitToken + "@github.com/org/private.git",
			ContainerPort: 8080,
		})
		if gitErr == nil || strings.Contains(gitErr.Error(), gitToken) {
			t.Fatalf("git error leaked secret token or was nil: %v", gitErr)
		}

		_, pullErr := lp.DeployImage(context.Background(), DeployImageRequest{
			AppID:         "secapp",
			ReleaseID:     "rel-1",
			Image:         "ghcr.io/org/private:v1",
			ContainerPort: 8080,
			RegistryAuth:  &RegistryAuth{Server: "ghcr.io", Username: "robot", Password: regPass},
		})
		if pullErr == nil || strings.Contains(pullErr.Error(), regPass) || strings.Contains(pullErr.Error(), regB64) {
			t.Fatalf("pull error leaked registry credentials or was nil: %v", pullErr)
		}

		_, compErr := lp.DeployCompose(context.Background(), DeployComposeRequest{
			AppID:        "secapp",
			ReleaseID:    "rel-1",
			ComposeYAML:  "services:\n  web:\n    image: ghcr.io/org/private:v1\n",
			RegistryAuth: &RegistryAuth{Server: "ghcr.io", Username: "robot", Password: regPass},
		})
		if compErr == nil || strings.Contains(compErr.Error(), regPass) || strings.Contains(compErr.Error(), regB64) {
			t.Fatalf("compose error leaked registry credentials or was nil: %v", compErr)
		}
	})
}

func TestLogsStreamingExecOutputCapAndLifecycleInspectStatsVolumes(t *testing.T) {
	// 1. Streaming logs + clean cancellation + exec_once 64 KiB cap.
	runner := &mockCommandRunner{
		runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
			if strings.HasSuffix(spec.Binary, "docker") && len(spec.Args) > 0 {
				switch spec.Args[0] {
				case "info":
					return dockerInfoOK(), nil
				case "compose":
					return CommandResult{Stdout: "2.29.0\n"}, nil
				case "exec":
					// Return 100 KiB stdout to verify hard 64 KiB cap!
					return CommandResult{
						ExitCode: 0,
						Stdout:   strings.Repeat("A", 100*1024),
						Stderr:   "extra-stderr",
					}, nil
				case "inspect":
					return CommandResult{
						Stdout: `[{"Id":"abc123","Name":"/hp_obsapp_r1","Image":"sha256:deadbeef","RestartCount":2,"State":{"Status":"running","Running":true,"StartedAt":"2026-12-31T00:00:00Z","Health":{"Status":"healthy"}},"Config":{"Image":"nginx:1.27-alpine","Labels":{"hp.managed":"true","hp.app_id":"obsapp"}},"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"18400"}]}}}]`,
					}, nil
				case "stats":
					return CommandResult{
						Stdout: `{"ID":"abc123","Name":"hp_obsapp_r1","CPUPerc":"12.50%","MemUsage":"64MiB / 512MiB","MemPerc":"12.50%","NetIO":"1.5kB / 2.5MB","BlockIO":"10KiB / 20KiB","PIDs":"14"}` + "\n",
					}, nil
				case "volume":
					if len(spec.Args) > 1 && spec.Args[1] == "ls" {
						// Include both a foreign tenant volume AND a prefix-colliding volume!
						return CommandResult{
							Stdout: `{"Name":"hp_obsapp_data","Driver":"local","Mountpoint":"/var/lib/docker/volumes/hp_obsapp_data/_data"}` + "\n" +
								`{"Name":"hp_obsapp_sub_data","Driver":"local","Mountpoint":"/var/lib/docker/volumes/hp_obsapp_sub_data/_data"}` + "\n" +
								`{"Name":"hp_other_secret","Driver":"local","Mountpoint":"/var/lib/docker/volumes/hp_other_secret/_data"}` + "\n",
						}, nil
					}
					return CommandResult{ExitCode: 0}, nil
				case "logs":
					return CommandResult{Stdout: "line1\nline2\nline3\n"}, nil
				}
			}
			return CommandResult{ExitCode: 0}, nil
		},
		streamFn: func(ctx context.Context, _ CommandSpec, cb StreamCallback) (int, error) {
			if err := cb("stdout", []byte("hello stdout\n")); err != nil {
				return -1, err
			}
			if err := cb("stderr", []byte("hello stderr\n")); err != nil {
				return -1, err
			}
			return 0, ctx.Err()
		},
	}

	cfg := testProviderConfig(t, runner, false)
	p := NewProvider(cfg)

	// ExecOnce 64 KiB output cap verification.
	execResp, err := p.ExecOnce(context.Background(), ExecOnceRequest{
		AppID:          "obsapp",
		ContainerName:  "hp_obsapp_r1",
		Command:        []string{"/bin/echo", "big"},
		TimeoutSeconds: 10,
	})
	if err != nil {
		t.Fatalf("ExecOnce: %v", err)
	}
	if !execResp.Truncated || len(execResp.Stdout)+len(execResp.Stderr) != MaxExecOutputBytes {
		t.Fatalf("expected ExecOnce output capped at %d with Truncated=true, got len=%d truncated=%v",
			MaxExecOutputBytes, len(execResp.Stdout)+len(execResp.Stderr), execResp.Truncated)
	}

	// Streaming logs verification.
	var chunks []*agentv1.StreamAddonOpChunk
	err = p.LogsStream(context.Background(), LogsRequest{
		AppID:         "obsapp",
		ContainerName: "hp_obsapp_r1",
		Tail:          50,
		Follow:        true,
	}, func(ch *agentv1.StreamAddonOpChunk) error {
		chunks = append(chunks, ch)
		return nil
	})
	if err != nil {
		t.Fatalf("LogsStream: %v", err)
	}
	if len(chunks) != 3 || string(chunks[0].GetData()) != "hello stdout\n" || chunks[0].GetMetadata()["stream"] != "stdout" ||
		string(chunks[1].GetData()) != "hello stderr\n" || chunks[1].GetMetadata()["stream"] != "stderr" || !chunks[2].GetDone() {
		t.Fatalf("unexpected streamed log chunks: %+v", chunks)
	}

	// Unary logs verification + tail bounds check.
	unaryLogs, err := p.LogsUnary(context.Background(), LogsRequest{
		AppID:         "obsapp",
		ContainerName: "hp_obsapp_r1",
		Tail:          2,
	})
	if err != nil || len(unaryLogs.Lines) != 2 || unaryLogs.Lines[0] != "line2" || unaryLogs.Lines[1] != "line3" {
		t.Fatalf("unexpected unary logs: (%+v, %v)", unaryLogs, err)
	}
	if _, err := p.LogsUnary(context.Background(), LogsRequest{AppID: "obsapp", Tail: MaxLogTailLines + 1}); err == nil {
		t.Fatal("expected tail > 2000 to be rejected")
	}

	// Inspect verification.
	insp, err := p.Inspect(context.Background(), InspectRequest{AppID: "obsapp", ContainerName: "hp_obsapp_r1"})
	if err != nil || len(insp.Containers) != 1 || insp.Containers[0].Health != "healthy" || insp.Containers[0].RestartCount != 2 || insp.Containers[0].ImageDigest != "sha256:deadbeef" {
		t.Fatalf("unexpected inspect response: (%+v, %v)", insp, err)
	}

	// Stats verification.
	st, err := p.Stats(context.Background(), StatsRequest{AppID: "obsapp", ContainerName: "hp_obsapp_r1"})
	if err != nil || len(st.Stats) != 1 || st.Stats[0].CPUPercent != 12.5 ||
		st.Stats[0].MemoryUsageBytes != 64*1024*1024 || st.Stats[0].MemoryLimitBytes != 512*1024*1024 ||
		st.Stats[0].NetRxBytes != 1500 || st.Stats[0].NetTxBytes != 2500000 || st.Stats[0].PIDs != 14 {
		t.Fatalf("unexpected stats response: (%+v, %v)", st, err)
	}

	// Volumes scoping verification (must exclude hp_other_secret and reject cross-tenant remove,
	// and prune must only remove hp_obsapp_* volumes without ever calling global `volume prune`).
	vols, err := p.Volumes(context.Background(), VolumesRequest{AppID: "obsapp", Action: "list"})
	if err != nil || len(vols.Volumes) != 1 || vols.Volumes[0].Name != "hp_obsapp_data" {
		t.Fatalf("unexpected scoped volumes list: (%+v, %v)", vols, err)
	}
	pruned, err := p.Volumes(context.Background(), VolumesRequest{AppID: "obsapp", Action: "prune"})
	if err != nil || len(pruned.Removed) != 1 || pruned.Removed[0] != "hp_obsapp_data" {
		t.Fatalf("unexpected scoped volumes prune: (%+v, %v)", pruned, err)
	}
	for _, call := range runner.calls() {
		if len(call.Args) >= 2 && call.Args[0] == "volume" && call.Args[1] == "prune" {
			t.Fatalf("unscoped `docker volume prune` must NEVER be called: %+v", call)
		}
		if len(call.Args) >= 3 && call.Args[0] == "volume" && call.Args[1] == "rm" && call.Args[2] == "hp_other_secret" {
			t.Fatalf("foreign tenant volume must NEVER be removed: %+v", call)
		}
	}
	if _, err := p.Volumes(context.Background(), VolumesRequest{AppID: "obsapp", Action: "remove", VolumeName: "hp_other_secret"}); err == nil {
		t.Fatal("expected cross-tenant volume removal to be rejected")
	}

	// Streaming logs clean cancellation mid-stream.
	cancelRunner := &mockCommandRunner{
		runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
			if strings.HasSuffix(spec.Binary, "docker") && len(spec.Args) > 0 {
				switch spec.Args[0] {
				case "info":
					return dockerInfoOK(), nil
				case "inspect":
					return CommandResult{
						Stdout: `[{"Id":"abc123","Name":"/hp_obsapp_r1","Config":{"Image":"nginx","Labels":{"hp.managed":"true","hp.app_id":"obsapp"}},"State":{"Status":"running","Running":true}}]`,
					}, nil
				}
			}
			return CommandResult{ExitCode: 0}, nil
		},
		streamFn: func(ctx context.Context, _ CommandSpec, cb StreamCallback) (int, error) {
			_ = cb("stdout", []byte("chunk-1\n"))
			<-ctx.Done()
			return -1, ctx.Err()
		},
	}
	streamCtx, streamCancel := context.WithCancel(context.Background())
	err = NewProvider(testProviderConfig(t, cancelRunner, false)).LogsStream(streamCtx, LogsRequest{
		AppID:         "obsapp",
		ContainerName: "hp_obsapp_r1",
		Follow:        true,
	}, func(_ *agentv1.StreamAddonOpChunk) error {
		streamCancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on mid-stream cancel, got %v", err)
	}

	// Lifecycle remove cleans up container, hp_net_obsapp, and live Nginx vhost.
	if err := os.MkdirAll(cfg.NginxManagedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	vhostPath := filepath.Join(cfg.NginxManagedDir, "docker-obsapp.conf")
	if err := os.WriteFile(vhostPath, []byte("server {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lcResp, err := p.Lifecycle(context.Background(), LifecycleRequest{
		AppID:         "obsapp",
		Action:        "remove",
		ContainerName: "hp_obsapp_r1",
	})
	if err != nil || !lcResp.NetworkRemoved || !lcResp.NginxRemoved || lcResp.State != "removed" {
		t.Fatalf("unexpected lifecycle remove response: (%+v, %v)", lcResp, err)
	}
	if _, statErr := os.Stat(vhostPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected Nginx vhost deleted on lifecycle remove, stat err=%v", statErr)
	}
}

func TestCrossTenantContainerAndVolumeIsolationEnforcement(t *testing.T) {
	// Simulate three host containers:
	// 1. hp_web_prod_rel1: owned by tenant "web_prod" (underscore prefix collision with "web")
	// 2. hp_web-prod-api-1: compose container owned by tenant "web-prod" (hyphen prefix collision with "web")
	// 3. hp_web_unmanaged: unmanaged host container with NO hp.managed=true label
	inspectDB := map[string]string{
		"hp_web_prod_rel1":  `[{"Id":"c1","Name":"/hp_web_prod_rel1","Config":{"Image":"nginx","Labels":{"hp.managed":"true","hp.app_id":"web_prod"}},"State":{"Status":"running","Running":true}}]`,
		"hp_web-prod-api-1": `[{"Id":"c2","Name":"/hp_web-prod-api-1","Config":{"Image":"nginx","Labels":{"com.docker.compose.project":"hp_web-prod"}},"State":{"Status":"running","Running":true}}]`,
		"hp_web_unmanaged":  `[{"Id":"c3","Name":"/hp_web_unmanaged","Config":{"Image":"nginx","Labels":{"custom":"host-db"}},"State":{"Status":"running","Running":true}}]`,
	}

	var dangerousOpsExecuted []CommandSpec
	runner := &mockCommandRunner{
		runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
			if strings.HasSuffix(spec.Binary, "docker") && len(spec.Args) > 0 {
				switch spec.Args[0] {
				case "info":
					return dockerInfoOK(), nil
				case "compose":
					return CommandResult{Stdout: "2.29.0\n"}, nil
				case "inspect":
					target := spec.Args[len(spec.Args)-1]
					if payload, ok := inspectDB[target]; ok {
						return CommandResult{Stdout: payload}, nil
					}
					return CommandResult{ExitCode: 1, Stderr: "No such object"}, errors.New("not found")
				case "volume":
					if len(spec.Args) > 1 && spec.Args[1] == "ls" {
						return CommandResult{
							Stdout: `{"Name":"hp_web_prod_data","Driver":"local"}` + "\n" +
								`{"Name":"hp_web_cache","Driver":"local"}` + "\n",
						}, nil
					}
					if len(spec.Args) > 1 && spec.Args[1] == "rm" && spec.Args[2] == "hp_web_prod_data" {
						dangerousOpsExecuted = append(dangerousOpsExecuted, spec)
					}
					return CommandResult{ExitCode: 0}, nil
				case "exec", "stop", "rm", "start", "restart", "logs", "stats":
					dangerousOpsExecuted = append(dangerousOpsExecuted, spec)
					return CommandResult{ExitCode: 0}, nil
				}
			}
			return CommandResult{ExitCode: 0}, nil
		},
	}

	p := NewProvider(testProviderConfig(t, runner, false))

	// Tenant "web" attempting to touch web_prod, web-prod, or unmanaged host containers MUST fail closed across ALL ops!
	forbiddenTargets := []string{"hp_web_prod_rel1", "hp_web-prod-api-1", "hp_web_unmanaged"}
	for _, target := range forbiddenTargets {
		if _, err := p.Lifecycle(context.Background(), LifecycleRequest{AppID: "web", Action: "stop", ContainerName: target}); err == nil {
			t.Errorf("Lifecycle(web, %s) should fail closed", target)
		}
		if _, err := p.Inspect(context.Background(), InspectRequest{AppID: "web", ContainerName: target}); err == nil {
			t.Errorf("Inspect(web, %s) should fail closed", target)
		}
		if _, err := p.Stats(context.Background(), StatsRequest{AppID: "web", ContainerName: target}); err == nil {
			t.Errorf("Stats(web, %s) should fail closed", target)
		}
		if _, err := p.LogsUnary(context.Background(), LogsRequest{AppID: "web", ContainerName: target}); err == nil {
			t.Errorf("LogsUnary(web, %s) should fail closed", target)
		}
		if err := p.LogsStream(context.Background(), LogsRequest{AppID: "web", ContainerName: target}, func(*agentv1.StreamAddonOpChunk) error { return nil }); err == nil {
			t.Errorf("LogsStream(web, %s) should fail closed", target)
		}
		if _, err := p.ExecOnce(context.Background(), ExecOnceRequest{AppID: "web", ContainerName: target, Command: []string{"id"}}); err == nil {
			t.Errorf("ExecOnce(web, %s) should fail closed", target)
		}
		if _, err := p.DeployImage(context.Background(), DeployImageRequest{
			AppID:                 "web",
			ReleaseID:             "rel-new",
			Image:                 "nginx:1.27-alpine",
			ContainerPort:         80,
			HostPort:              18999,
			PreviousContainerName: target,
		}); err == nil {
			t.Errorf("DeployImage(web, PreviousContainerName=%s) should fail closed", target)
		}
	}

	// Specifically verify compose collision & unmanaged container map to ErrOwnershipDenied (PermissionDenied).
	if _, err := p.ExecOnce(context.Background(), ExecOnceRequest{AppID: "web", ContainerName: "hp_web-prod-api-1", Command: []string{"id"}}); !errors.Is(err, ErrOwnershipDenied) {
		t.Fatalf("expected ErrOwnershipDenied for cross-tenant compose container, got %v", err)
	}
	if _, err := p.ExecOnce(context.Background(), ExecOnceRequest{AppID: "web", ContainerName: "hp_web_unmanaged", Command: []string{"id"}}); !errors.Is(err, ErrOwnershipDenied) {
		t.Fatalf("expected ErrOwnershipDenied for unmanaged host container, got %v", err)
	}

	// Tenant "web" volume list/prune/remove MUST NOT touch hp_web_prod_data!
	vols, err := p.Volumes(context.Background(), VolumesRequest{AppID: "web", Action: "list"})
	if err != nil || len(vols.Volumes) != 1 || vols.Volumes[0].Name != "hp_web_cache" {
		t.Fatalf("Volumes(web, list) must exclude hp_web_prod_data: (%+v, %v)", vols, err)
	}
	pruned, err := p.Volumes(context.Background(), VolumesRequest{AppID: "web", Action: "prune"})
	if err != nil || len(pruned.Removed) != 1 || pruned.Removed[0] != "hp_web_cache" {
		t.Fatalf("Volumes(web, prune) must only prune hp_web_cache: (%+v, %v)", pruned, err)
	}
	if _, err := p.Volumes(context.Background(), VolumesRequest{AppID: "web", Action: "remove", VolumeName: "hp_web_prod_data"}); err == nil {
		t.Fatal("Volumes(web, remove, hp_web_prod_data) must fail closed")
	}

	if len(dangerousOpsExecuted) > 0 {
		t.Fatalf("expected ZERO mutating/exec/log/stats commands executed on foreign or unmanaged resources, got: %+v", dangerousOpsExecuted)
	}
}

func TestRegisterDockerAppsCapabilityGateIntegration(t *testing.T) {
	gate := server.NewCapabilityPolicyGate()
	cfg := testProviderConfig(t, nil, true)
	if err := RegisterDockerApps(gate, cfg); err != nil {
		t.Fatalf("RegisterDockerApps: %v", err)
	}

	addons, err := gate.ListAddons(AddonID)
	if err != nil || len(addons) != 1 {
		t.Fatalf("ListAddons = (%+v, %v)", addons, err)
	}
	if len(addons[0].GetOperations()) != 11 {
		t.Fatalf("expected 11 registered ops, got %d", len(addons[0].GetOperations()))
	}

	// Verify docker.logs authorizes BOTH unary and streaming, while docker.detect rejects streaming.
	if _, err := gate.Authorize(&agentv1.InvokeAddonOpRequest{AddonId: AddonID, OpName: OpLogs}, false); err != nil {
		t.Fatalf("expected docker.logs unary authorization to succeed: %v", err)
	}
	if _, err := gate.Authorize(&agentv1.InvokeAddonOpRequest{AddonId: AddonID, OpName: OpLogs}, true); err != nil {
		t.Fatalf("expected docker.logs streaming authorization to succeed: %v", err)
	}
	if _, err := gate.Authorize(&agentv1.InvokeAddonOpRequest{AddonId: AddonID, OpName: OpDetect}, true); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for streaming on unary op docker.detect, got %v", err)
	}

	// Verify end-to-end JSON roundtrip via AgentAddonServer.
	srv := server.NewAgentAddonServer(gate)
	resp, err := srv.InvokeAddonOp(context.Background(), &agentv1.InvokeAddonOpRequest{
		AddonId: AddonID,
		OpName:  OpDetect,
		Payload: []byte(`{}`),
	})
	if err != nil {
		t.Fatalf("InvokeAddonOp(docker.detect): %v", err)
	}
	var det DetectResponse
	if err := json.Unmarshal(resp.GetPayload(), &det); err != nil || det.Engine != "dry_run" {
		t.Fatalf("unexpected detect payload %q: err=%v", string(resp.GetPayload()), err)
	}
}

func TestDeployImageCleansUpCandidateContainerOnRunFailure(t *testing.T) {
	var cleanedUp bool
	runner := &mockCommandRunner{
		runFn: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
			if len(spec.Args) > 0 {
				switch spec.Args[0] {
				case "info":
					return dockerInfoOK(), nil
				case "compose":
					return CommandResult{Stdout: "2.29.0\n"}, nil
				case "run":
					return CommandResult{
						ExitCode: 125,
						Stderr:   "docker: Error response from daemon: Bind for 127.0.0.1:18555 failed: port is already allocated",
					}, errors.New("exit status 125")
				case "rm":
					if len(spec.Args) >= 3 && spec.Args[1] == "-f" && spec.Args[2] == "hp_failapp_rel1" {
						cleanedUp = true
					}
					return CommandResult{ExitCode: 0}, nil
				}
			}
			return CommandResult{ExitCode: 0}, nil
		},
	}

	p := NewProvider(testProviderConfig(t, runner, false))
	_, err := p.DeployImage(context.Background(), DeployImageRequest{
		AppID:         "failapp",
		ReleaseID:     "rel1",
		Image:         "nginxinc/nginx-unprivileged:1.27-alpine",
		ContainerPort: 8080,
		HostPort:      18555,
	})
	if err == nil || !strings.Contains(err.Error(), "port is already allocated") {
		t.Fatalf("expected port bind failure error, got %v", err)
	}
	if !cleanedUp {
		t.Fatal("expected best-effort rm -f hp_failapp_rel1 cleanup after failed docker run")
	}
}
