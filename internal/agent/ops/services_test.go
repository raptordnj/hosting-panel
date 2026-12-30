package ops

import (
	"context"
	"errors"
	"os"
	"strings"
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

	for _, svc := range AllowedHostServices {
		for _, act := range []string{"start", "stop", "restart", "reload"} {
			if err := mgr.ManageService(context.Background(), svc, act); err != nil {
				t.Fatalf("ManageService(%q, %q) unexpected error: %v", svc, act, err)
			}
		}
	}

	if len(runner.calls) != len(AllowedHostServices)*4 {
		t.Fatalf("recorded %d calls, want %d", len(runner.calls), len(AllowedHostServices)*4)
	}
	first := runner.calls[0].Spec
	if first.Binary != "systemctl" || strings.Join(first.Args, " ") != "start -- nginx" {
		t.Fatalf("unexpected argv: %s %v", first.Binary, first.Args)
	}

	rejectedServices := []string{
		"",
		"docker",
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
