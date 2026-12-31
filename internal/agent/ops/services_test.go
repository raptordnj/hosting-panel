package ops

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type recordedCall struct {
	Spec  CommandSpec
	Stdin string
}

type mockRunner struct {
	calls   []recordedCall
	handler func(ctx context.Context, spec CommandSpec) (CommandResult, error)
}

func (m *mockRunner) Run(ctx context.Context, spec CommandSpec) (CommandResult, error) {
	if err := ValidateCommandSpec(spec); err != nil {
		return CommandResult{}, err
	}
	var stdinStr string
	if spec.Stdin != nil {
		buf := new(strings.Builder)
		tmp := make([]byte, 4096)
		for {
			n, err := spec.Stdin.Read(tmp)
			if n > 0 {
				buf.Write(tmp[:n])
			}
			if err != nil {
				break
			}
		}
		stdinStr = buf.String()
	}
	m.calls = append(m.calls, recordedCall{Spec: spec, Stdin: stdinStr})
	if m.handler != nil {
		return m.handler(ctx, spec)
	}
	return CommandResult{}, nil
}

func TestValidateCommandSpec_RejectsShellAndUnsafeInputs(t *testing.T) {
	badSpecs := []struct {
		name    string
		spec    CommandSpec
		wantErr error
	}{
		{"empty binary", CommandSpec{Binary: ""}, ErrInvalidCommand},
		{"whitespace binary", CommandSpec{Binary: " systemctl"}, ErrInvalidCommand},
		{"sh bare", CommandSpec{Binary: "sh", Args: []string{"-c", "id"}}, ErrShellForbidden},
		{"bash absolute", CommandSpec{Binary: "/bin/bash", Args: []string{"-c", "id"}}, ErrShellForbidden},
		{"usr bin dash", CommandSpec{Binary: "/usr/bin/dash"}, ErrShellForbidden},
		{"zsh", CommandSpec{Binary: "/bin/zsh"}, ErrShellForbidden},
		{"fish", CommandSpec{Binary: "fish"}, ErrShellForbidden},
		{"relative binary path", CommandSpec{Binary: "./bin/tool"}, ErrInvalidCommand},
		{"binary traversal", CommandSpec{Binary: "/usr/../bin/tool"}, ErrInvalidCommand},
		{"binary semicolon", CommandSpec{Binary: "systemctl;id"}, ErrInvalidCommand},
		{"arg nul byte", CommandSpec{Binary: "systemctl", Args: []string{"status", "nginx\x00"}}, ErrInvalidCommand},
		{"dir traversal", CommandSpec{Binary: "systemctl", Dir: "/var/../etc"}, ErrInvalidCommand},
		{"bad env format", CommandSpec{Binary: "systemctl", Env: []string{"NOEQUALS"}}, ErrInvalidCommand},
		{"env newline", CommandSpec{Binary: "systemctl", Env: []string{"FOO=bar\nbaz"}}, ErrInvalidCommand},
	}

	for _, tc := range badSpecs {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCommandSpec(tc.spec)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got error %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}
}

func TestOSCommandRunner_HelperProcess(t *testing.T) {
	if os.Getenv("OPS_TEST_HELPER") == "1" {
		_, _ = os.Stdout.WriteString("helper-ok:" + strings.Join(os.Args[len(os.Args)-2:], ","))
		os.Exit(0)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	runner := NewOSCommandRunner()
	res, err := runner.Run(context.Background(), CommandSpec{
		Binary:  exe,
		Args:    []string{"-test.run=TestOSCommandRunner_HelperProcess", "alpha", "beta"},
		Env:     []string{"OPS_TEST_HELPER=1"},
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("OSCommandRunner.Run failed: %v", err)
	}
	if !strings.Contains(res.Stdout, "helper-ok:alpha,beta") {
		t.Fatalf("unexpected helper stdout: %q", res.Stdout)
	}
}

func TestServiceManager_ListServices(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	showOut := strings.Join([]string{
		"Id=nginx.service",
		"LoadState=loaded",
		"ActiveState=active",
		"SubState=running",
		"MemoryCurrent=52428800",
		"ActiveEnterTimestamp=Wed 2026-12-30 10:00:00 UTC",
		"MainPID=1234",
		"Description=A high performance web server",
		"",
		"Id=postgresql.service",
		"LoadState=loaded",
		"ActiveState=active",
		"SubState=exited",
		"MemoryCurrent=18446744073709551615",
		"ActiveEnterTimestamp=@1798628400",
		"MainPID=0",
		"Description=PostgreSQL RDBMS",
		"",
		"Id=php8.2-fpm.service",
		"LoadState=not-found",
		"ActiveState=inactive",
		"SubState=dead",
		"MemoryCurrent=[not set]",
		"ActiveEnterTimestamp=",
		"MainPID=0",
		"Description=php8.2-fpm.service",
		"",
		"Id=evil-unlisted.service",
		"LoadState=loaded",
		"ActiveState=active",
		"SubState=running",
	}, "\n")

	runner := &mockRunner{
		handler: func(ctx context.Context, spec CommandSpec) (CommandResult, error) {
			if spec.Binary != "systemctl" {
				t.Fatalf("unexpected binary %q", spec.Binary)
			}
			if len(spec.Args) < 4 || spec.Args[0] != "show" || spec.Args[3] != "--" {
				t.Fatalf("unexpected args: %v", spec.Args)
			}
			return CommandResult{Stdout: showOut}, nil
		},
	}

	mgr := NewServiceManager(runner)
	mgr.Clock = func() time.Time { return now }

	svcs, err := mgr.ListServices(context.Background())
	if err != nil {
		t.Fatalf("ListServices: %v", err)
	}
	if len(svcs) != len(AllowedHostServices) {
		t.Fatalf("got %d services, want %d", len(svcs), len(AllowedHostServices))
	}

	byName := make(map[string]ServiceStatus, len(svcs))
	for _, s := range svcs {
		byName[s.Name] = s
	}

	if _, leaked := byName["evil-unlisted"]; leaked {
		t.Fatalf("unlisted service must not be returned")
	}

	ng := byName["nginx"]
	if !ng.Installed || ng.ActiveState != "active" || ng.SubState != "running" {
		t.Fatalf("unexpected nginx state: %+v", ng)
	}
	if ng.MemoryBytes != 52428800 {
		t.Fatalf("nginx MemoryBytes=%d, want 52428800", ng.MemoryBytes)
	}
	if ng.Uptime != 2*time.Hour {
		t.Fatalf("nginx Uptime=%v, want 2h", ng.Uptime)
	}
	if ng.MainPID != 1234 {
		t.Fatalf("nginx MainPID=%d, want 1234", ng.MainPID)
	}

	pg := byName["postgresql"]
	if pg.MemoryBytes != 0 {
		t.Fatalf("UINT64_MAX sentinel should map to 0 memory, got %d", pg.MemoryBytes)
	}
	if pg.Uptime != time.Hour {
		t.Fatalf("postgresql unix timestamp Uptime=%v, want 1h", pg.Uptime)
	}

	php := byName["php8.2-fpm"]
	if php.Installed {
		t.Fatalf("not-found service should report Installed=false")
	}
}

func TestServiceManager_ManageService_AllowlistEnforcement(t *testing.T) {
	runner := &mockRunner{}
	mgr := NewServiceManager(runner)

	if len(AllowedHostServices) != 18 {
		t.Fatalf("expected 18 allowlisted host services, got %d", len(AllowedHostServices))
	}

	expectedCalls := 0
	for _, svc := range AllowedHostServices {
		for _, act := range []string{"start", "stop", "restart", "reload"} {
			err := mgr.ManageService(context.Background(), svc, act)
			if act == "stop" && IsProtectedFromStop(svc) {
				if !errors.Is(err, ErrServiceProtected) {
					t.Fatalf("ManageService(%q, stop) expected ErrServiceProtected, got %v", svc, err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("ManageService(%q, %q) unexpected error: %v", svc, act, err)
			}
			expectedCalls++
		}
	}

	if len(runner.calls) != expectedCalls {
		t.Fatalf("recorded %d calls, want %d", len(runner.calls), expectedCalls)
	}
	first := runner.calls[0].Spec
	if first.Binary != "systemctl" || strings.Join(first.Args, " ") != "start -- nginx" {
		t.Fatalf("unexpected argv: %s %v", first.Binary, first.Args)
	}

	rejectedServices := []string{
		"",
		"systemd-journald",
		"networking",
		"nginx.service",
		"nginx; rm -rf /",
		"../nginx",
		"php8.1-fpm",
		"root",
	}
	for _, bad := range rejectedServices {
		err := mgr.ManageService(context.Background(), bad, "restart")
		if !errors.Is(err, ErrServiceNotAllowed) {
			t.Fatalf("service %q: got %v, want ErrServiceNotAllowed", bad, err)
		}
	}

	rejectedActions := []string{"", "disable", "enable", "mask", "kill", "edit", "status", "restart;id"}
	for _, act := range rejectedActions {
		err := mgr.ManageService(context.Background(), "nginx", act)
		if !errors.Is(err, ErrInvalidServiceAction) {
			t.Fatalf("action %q: got %v, want ErrInvalidServiceAction", act, err)
		}
	}
}

func TestServiceManager_HardeningUnitFileStateAliasCapabilitiesAndSingleflight(t *testing.T) {
	// 1. UnitFileState=disabled -> Enabled=false even when LoadState=loaded; sshd alias does not clobber ssh; CanReload & CanStop parsed.
	blocks := make([]string, 0, len(AllowedHostServices))
	for _, svc := range AllowedHostServices {
		switch svc {
		case "nginx":
			blocks = append(blocks, strings.Join([]string{
				"Id=nginx.service", "LoadState=loaded", "UnitFileState=enabled",
				"ActiveState=active", "SubState=running", "CanReload=yes",
				"MemoryCurrent=10485760", "MainPID=700", "NRestarts=0", "Result=success",
				"Description=Nginx",
			}, "\n"))
		case "valkey-server":
			blocks = append(blocks, strings.Join([]string{
				"Id=valkey-server.service", "LoadState=loaded", "UnitFileState=disabled",
				"ActiveState=failed", "SubState=failed", "CanReload=no",
				"MemoryCurrent=0", "MainPID=0", "NRestarts=5", "Result=start-limit-hit",
				"Description=Valkey",
			}, "\n"))
		case "ssh":
			blocks = append(blocks, strings.Join([]string{
				"Id=ssh.service", "LoadState=loaded", "UnitFileState=enabled",
				"ActiveState=active", "SubState=running", "CanReload=yes",
				"MemoryCurrent=4096000", "MainPID=730", "NRestarts=0", "Result=success",
				"Description=OpenBSD SSH",
			}, "\n"))
		case "sshd":
			// On Debian, querying sshd returns Id=ssh.service (alias)
			blocks = append(blocks, strings.Join([]string{
				"Id=ssh.service", "LoadState=loaded", "UnitFileState=enabled",
				"ActiveState=active", "SubState=running", "CanReload=yes",
				"MemoryCurrent=4096000", "MainPID=730", "NRestarts=0", "Result=success",
				"Description=OpenBSD SSH",
			}, "\n"))
		case "hosting-panel-telemetry":
			blocks = append(blocks, strings.Join([]string{
				"Id=hosting-panel-telemetry.service", "LoadState=loaded", "UnitFileState=enabled",
				"ActiveState=active", "SubState=running", "CanReload=no",
				"MemoryCurrent=25000000", "MainPID=810", "NRestarts=1", "Result=success",
				"Description=Telemetry",
			}, "\n"))
		default:
			blocks = append(blocks, strings.Join([]string{
				"Id=" + svc + ".service", "LoadState=not-found", "UnitFileState=",
				"ActiveState=inactive", "SubState=dead", "CanReload=no",
				"MemoryCurrent=[not set]", "MainPID=0", "NRestarts=0", "Result=success",
			}, "\n"))
		}
	}
	showOut := strings.Join(blocks, "\n\n")

	var runCount atomic.Int32
	gate := make(chan struct{})
	firstStarted := make(chan struct{}, 1)
	runner := &mockRunner{
		handler: func(ctx context.Context, spec CommandSpec) (CommandResult, error) {
			if spec.Timeout <= 0 {
				t.Errorf("ListServices must set CommandSpec.Timeout > 0")
			}
			n := runCount.Add(1)
			if n == 1 {
				select {
				case firstStarted <- struct{}{}:
				default:
				}
				<-gate
			}
			return CommandResult{Stdout: showOut}, nil
		},
	}

	mgr := NewServiceManager(runner)

	// 20 concurrent overlapping calls MUST coalesce into 1 Runner.Run invocation!
	const conc = 20
	var wg sync.WaitGroup
	errs := make(chan error, conc)
	results := make([][]ServiceStatus, conc)
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			svcs, err := mgr.ListServices(context.Background())
			if err != nil {
				errs <- err
				return
			}
			results[idx] = svcs
		}(i)
	}
	<-firstStarted
	time.Sleep(25 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent ListServices error: %v", err)
	}
	if got := runCount.Load(); got != 1 {
		t.Fatalf("expected 20 concurrent ListServices calls to coalesce into 1 subprocess, got %d", got)
	}

	// Sequential second call MUST NOT be cached (0ms TTL -> invokes Runner.Run a 2nd time).
	svcs, err := mgr.ListServices(context.Background())
	if err != nil {
		t.Fatalf("second sequential ListServices: %v", err)
	}
	if got := runCount.Load(); got != 2 {
		t.Fatalf("expected sequential ListServices to execute fresh (runCount=2), got %d", got)
	}

	byName := make(map[string]ServiceStatus, len(svcs))
	for _, s := range svcs {
		byName[s.Name] = s
	}

	if byName["valkey-server"].Enabled {
		t.Fatalf("disabled valkey-server MUST report Enabled=false, got true")
	}
	if byName["valkey-server"].NRestarts != 5 || byName["valkey-server"].Result != "start-limit-hit" {
		t.Fatalf("unexpected valkey-server restarts/result: %+v", byName["valkey-server"])
	}
	if !byName["ssh"].Installed || byName["ssh"].ActiveState != "active" || byName["ssh"].CanStop {
		t.Fatalf("unexpected ssh status: %+v", byName["ssh"])
	}
	if byName["sshd"].Installed || byName["sshd"].UnitFileState != "alias" {
		t.Fatalf("expected sshd Debian alias to be marked Installed=false UnitFileState=alias, got %+v", byName["sshd"])
	}
	if byName["hosting-panel-telemetry"].CanReload || !byName["hosting-panel-telemetry"].CanStop {
		t.Fatalf("unexpected telemetry capabilities: %+v", byName["hosting-panel-telemetry"])
	}
	if !byName["nginx"].CanReload || byName["nginx"].CanStop || byName["nginx"].ProtectionTier != "control_plane" {
		t.Fatalf("unexpected nginx capabilities: %+v", byName["nginx"])
	}
}

func TestServiceManager_DeferredSelfRestartNginxPreflightAndErrorClassification(t *testing.T) {
	t.Run("deferred self-restart schedules systemd-run for node-agent and panel-server", func(t *testing.T) {
		var seen CommandSpec
		runner := &mockRunner{
			handler: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
				seen = spec
				return CommandResult{ExitCode: 0}, nil
			},
		}
		mgr := NewServiceManager(runner)
		mgr.DeferSelfRestart = true
		mgr.SystemctlBinary = "/usr/bin/systemctl"
		mgr.SystemdRunBinary = "/usr/bin/systemd-run"

		outcome, err := mgr.ManageServiceWithOutcome(context.Background(), "hosting-panel-agent", "restart")
		if err != nil {
			t.Fatalf("ManageServiceWithOutcome: %v", err)
		}
		if !outcome.Deferred {
			t.Fatalf("expected Deferred=true for hosting-panel-agent restart")
		}
		if seen.Binary != "/usr/bin/systemd-run" {
			t.Fatalf("expected systemd-run binary, got %q", seen.Binary)
		}
		joined := strings.Join(seen.Args, " ")
		if !strings.Contains(joined, "--on-active=350ms") || !strings.Contains(joined, "/usr/bin/systemctl restart -- hosting-panel-agent") {
			t.Fatalf("unexpected systemd-run args: %q", joined)
		}
	})

	t.Run("nginx pre-validation blocks reload on invalid config", func(t *testing.T) {
		var calls []string
		runner := &mockRunner{
			handler: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
				calls = append(calls, spec.Binary+" "+strings.Join(spec.Args, " "))
				if spec.Binary == "nginx" {
					return CommandResult{ExitCode: 1, Stderr: "nginx: configuration file test failed"}, &CommandError{
						Binary: "nginx", ExitCode: 1, Stderr: "nginx: configuration file test failed",
					}
				}
				return CommandResult{}, nil
			},
		}
		mgr := NewServiceManager(runner)
		mgr.PreValidateNginx = true

		err := mgr.ManageService(context.Background(), "nginx", "reload")
		if !errors.Is(err, ErrServiceCommandFailed) {
			t.Fatalf("expected ErrServiceCommandFailed when nginx -t fails, got %v", err)
		}
		if len(calls) != 1 || calls[0] != "nginx -t" {
			t.Fatalf("expected only nginx -t call, got %v", calls)
		}
	})

	t.Run("systemctl CommandError maps to typed NotInstalled and ActionUnsupported", func(t *testing.T) {
		runner := &mockRunner{
			handler: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
				unit := spec.Args[len(spec.Args)-1]
				if unit == "hosting-panel-telemetry" && spec.Args[0] == "reload" {
					return CommandResult{ExitCode: 3, Stderr: "Job type reload is not applicable for unit hosting-panel-telemetry.service."}, &CommandError{
						Binary: "systemctl", ExitCode: 3, Stderr: "Job type reload is not applicable for unit hosting-panel-telemetry.service.",
					}
				}
				if unit == "php8.2-fpm" {
					return CommandResult{ExitCode: 5, Stderr: "Unit php8.2-fpm.service not found."}, &CommandError{
						Binary: "systemctl", ExitCode: 5, Stderr: "Unit php8.2-fpm.service not found.",
					}
				}
				return CommandResult{}, nil
			},
		}
		mgr := NewServiceManager(runner)

		if err := mgr.ManageService(context.Background(), "hosting-panel-telemetry", "reload"); !errors.Is(err, ErrServiceActionUnsupported) {
			t.Fatalf("expected ErrServiceActionUnsupported, got %v", err)
		}
		if err := mgr.ManageService(context.Background(), "php8.2-fpm", "start"); !errors.Is(err, ErrServiceNotInstalled) {
			t.Fatalf("expected ErrServiceNotInstalled, got %v", err)
		}
	})
}

func TestServiceManager_RejectsAliasAndMaskedUnits(t *testing.T) {
	t.Run("ListServices marks masked unit as uninstalled", func(t *testing.T) {
		var blocks []string
		for _, svc := range AllowedHostServices {
			if svc == "valkey-server" {
				blocks = append(blocks, strings.Join([]string{
					"Id=valkey-server.service",
					"LoadState=masked",
					"UnitFileState=masked",
					"ActiveState=inactive",
					"SubState=dead",
					"CanReload=no",
					"MainPID=0",
					"MemoryCurrent=[not set]",
					"NRestarts=0",
					"Result=success",
					"Description=valkey-server.service",
				}, "\n"))
				continue
			}
			blocks = append(blocks, strings.Join([]string{
				"Id=" + svc + ".service",
				"LoadState=not-found",
				"UnitFileState=",
				"ActiveState=inactive",
				"SubState=dead",
				"CanReload=no",
				"MainPID=0",
				"MemoryCurrent=[not set]",
				"NRestarts=0",
				"Result=success",
				"Description=" + svc + ".service",
			}, "\n"))
		}
		runner := &mockRunner{
			handler: func(_ context.Context, _ CommandSpec) (CommandResult, error) {
				return CommandResult{Stdout: strings.Join(blocks, "\n\n")}, nil
			},
		}
		mgr := NewServiceManager(runner)
		svcs, err := mgr.ListServices(context.Background())
		if err != nil {
			t.Fatalf("ListServices: %v", err)
		}
		for _, s := range svcs {
			if s.Name == "valkey-server" {
				if s.Installed || s.Enabled || s.CanReload || s.CanStop {
					t.Fatalf("masked valkey-server must be uninstalled/non-manageable, got %+v", s)
				}
			}
		}
	})

	t.Run("RejectUnitAliases blocks Debian sshd alias and masked units before executing action", func(t *testing.T) {
		var calls []string
		runner := &mockRunner{
			handler: func(_ context.Context, spec CommandSpec) (CommandResult, error) {
				calls = append(calls, spec.Binary+" "+strings.Join(spec.Args, " "))
				if len(spec.Args) > 0 && spec.Args[0] == "show" {
					unit := spec.Args[len(spec.Args)-1]
					switch unit {
					case "sshd.service":
						return CommandResult{Stdout: "Id=ssh.service\nLoadState=loaded\nUnitFileState=alias\n"}, nil
					case "redis-server.service":
						return CommandResult{Stdout: "Id=redis-server.service\nLoadState=masked\nUnitFileState=masked\n"}, nil
					case "nginx.service":
						return CommandResult{Stdout: "Id=nginx.service\nLoadState=loaded\nUnitFileState=enabled\n"}, nil
					}
				}
				return CommandResult{ExitCode: 0}, nil
			},
		}
		mgr := NewServiceManager(runner)
		mgr.RejectUnitAliases = true

		if err := mgr.ManageService(context.Background(), "sshd", "start"); !errors.Is(err, ErrServiceNotInstalled) {
			t.Fatalf("expected ErrServiceNotInstalled for sshd alias, got %v", err)
		}
		if err := mgr.ManageService(context.Background(), "redis-server", "start"); !errors.Is(err, ErrServiceNotInstalled) {
			t.Fatalf("expected ErrServiceNotInstalled for masked unit, got %v", err)
		}
		if err := mgr.ManageService(context.Background(), "nginx", "reload"); err != nil {
			t.Fatalf("expected real unit nginx reload to succeed, got %v", err)
		}
		for _, c := range calls {
			if strings.Contains(c, "start -- sshd") || strings.Contains(c, "start -- redis-server") {
				t.Fatalf("must never invoke systemctl start on alias/masked unit: %v", calls)
			}
		}
	})
}
