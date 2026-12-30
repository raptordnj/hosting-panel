package systemd_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
	"github.com/hosting-panel/hosting-panel/internal/agent/systemd"
)

type fakeRunner struct {
	calls []agentexec.CmdSpec
}

func (f *fakeRunner) Run(_ context.Context, spec agentexec.CmdSpec, _ agentexec.LogSink) error {
	f.calls = append(f.calls, spec)
	return nil
}

func sampleUnitSpec() systemd.UnitSpec {
	return systemd.UnitSpec{
		UnitName:              "hosting-app_a1b2c3.service",
		Description:           "Hosting Panel App app_a1b2c3",
		User:                  "app_a1b2c3",
		Group:                 "app_a1b2c3",
		WorkingDirectory:      "/srv/apps/app_a1b2c3/current",
		EnvironmentFile:       "/etc/platform/secrets/app_a1b2c3.env",
		ServiceType:           "simple",
		ExecStart:             []string{"/srv/apps/app_a1b2c3/current/server", "--port", "10001"},
		CPUQuota:              "100%",
		MemoryHigh:            "450M",
		MemoryMax:             "512M",
		TasksMax:              128,
		OOMPolicy:             "kill",
		ReadWritePaths:        []string{"/srv/apps/app_a1b2c3/shared", "/srv/apps/app_a1b2c3/logs"},
		Restart:               "on-failure",
		RestartSec:            "3s",
		StartLimitIntervalSec: 60,
		StartLimitBurst:       5,
		TimeoutStopSec:        30,
	}
}

func TestRenderUnitContainsAllHardenedDirectives(t *testing.T) {
	backend := systemd.NewNativeBackend(t.TempDir(), &fakeRunner{})
	rendered, err := backend.RenderUnit(sampleUnitSpec())
	if err != nil {
		t.Fatalf("RenderUnit failed: %v", err)
	}

	required := []string{
		"User=app_a1b2c3",
		"Group=app_a1b2c3",
		"WorkingDirectory=/srv/apps/app_a1b2c3/current",
		"EnvironmentFile=/etc/platform/secrets/app_a1b2c3.env",
		"CPUQuota=100%",
		"MemoryHigh=450M",
		"MemoryMax=512M",
		"TasksMax=128",
		"OOMPolicy=kill",
		"NoNewPrivileges=true",
		"PrivateTmp=true",
		"ProtectSystem=strict",
		"ProtectHome=true",
		"ProtectKernelTunables=true",
		"ProtectControlGroups=true",
		"RestrictSUIDSGID=true",
		"ReadWritePaths=/srv/apps/app_a1b2c3/shared /srv/apps/app_a1b2c3/logs",
		"CapabilityBoundingSet=",
		"Restart=on-failure",
		"RestartSec=3s",
		"StartLimitIntervalSec=60",
		"StartLimitBurst=5",
	}
	for _, directive := range required {
		if !strings.Contains(rendered, directive) {
			t.Errorf("rendered unit missing directive %q:\n%s", directive, rendered)
		}
	}
}

func TestRenderUnitRejectsControlCharsAndInjection(t *testing.T) {
	backend := systemd.NewNativeBackend(t.TempDir(), &fakeRunner{})

	mutations := []struct {
		name   string
		mutate func(*systemd.UnitSpec)
	}{
		{"newline in description", func(s *systemd.UnitSpec) { s.Description = "ok\nExecStart=/bin/sh" }},
		{"carriage return in user", func(s *systemd.UnitSpec) { s.User = "app\rroot" }},
		{"nul in working dir", func(s *systemd.UnitSpec) { s.WorkingDirectory = "/srv/apps/a\x00" }},
		{"traversal in env file", func(s *systemd.UnitSpec) { s.EnvironmentFile = "/etc/platform/../shadow" }},
		{"newline in exec arg", func(s *systemd.UnitSpec) { s.ExecStart = []string{"/srv/apps/a/bin", "--flag\nUser=root"} }},
		{"newline in rw path", func(s *systemd.UnitSpec) { s.ReadWritePaths = []string{"/srv/apps/a/logs\nRootDirectory=/"} }},
		{"empty exec start", func(s *systemd.UnitSpec) { s.ExecStart = nil }},
		{"bad memory max", func(s *systemd.UnitSpec) { s.MemoryMax = "512M\nUser=root" }},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			spec := sampleUnitSpec()
			tc.mutate(&spec)
			if _, err := backend.RenderUnit(spec); err == nil {
				t.Fatalf("expected RenderUnit error for %s, got nil", tc.name)
			}
		})
	}
}

func TestApplyUnitAndManageInvokeSystemctlArgv(t *testing.T) {
	unitDir := t.TempDir()
	runner := &fakeRunner{}
	backend := systemd.NewNativeBackend(unitDir, runner)

	spec := sampleUnitSpec()
	if err := backend.ApplyUnit(context.Background(), spec); err != nil {
		t.Fatalf("ApplyUnit failed: %v", err)
	}
	unitPath := filepath.Join(unitDir, spec.UnitName)
	if _, err := os.Stat(unitPath); err != nil {
		t.Fatalf("expected unit file at %s: %v", unitPath, err)
	}
	if len(runner.calls) != 1 || runner.calls[0].Binary != "systemctl" || strings.Join(runner.calls[0].Args, " ") != "daemon-reload" {
		t.Fatalf("expected systemctl daemon-reload, got %+v", runner.calls)
	}

	if err := backend.Manage(context.Background(), spec.UnitName, "restart"); err != nil {
		t.Fatalf("Manage restart failed: %v", err)
	}
	if len(runner.calls) != 2 || strings.Join(runner.calls[1].Args, " ") != "restart hosting-app_a1b2c3.service" {
		t.Fatalf("unexpected manage call: %+v", runner.calls[1])
	}

	if err := backend.Manage(context.Background(), spec.UnitName, "rm -rf /"); err == nil {
		t.Fatal("expected invalid action to be rejected")
	}
}

func TestClassifyStateCrashLoopBackoff(t *testing.T) {
	backend := systemd.NewNativeBackend(t.TempDir(), &fakeRunner{})

	cases := []struct {
		name     string
		active   string
		sub      string
		restarts int32
		burst    int32
		want     systemd.ProcessStatus
	}{
		{"active running", "active", "running", 0, 5, systemd.StatusActive},
		{"failed below burst", "failed", "failed", 2, 5, systemd.StatusFailed},
		{"failed at burst", "failed", "failed", 5, 5, systemd.StatusCrashLoopBackoff},
		{"activating above burst", "activating", "auto-restart", 6, 5, systemd.StatusCrashLoopBackoff},
		{"inactive dead", "inactive", "dead", 5, 5, systemd.StatusInactive},
		{"deactivating", "deactivating", "stop-sigterm", 0, 5, systemd.StatusDeactivating},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := backend.ClassifyState(tc.active, tc.sub, tc.restarts, tc.burst)
			if got != tc.want {
				t.Fatalf("ClassifyState(%q,%q,%d,%d) = %s, want %s", tc.active, tc.sub, tc.restarts, tc.burst, got, tc.want)
			}
		})
	}
}

func TestRenderUnitEmitsPortBeforeEnvironmentFileWhenSet(t *testing.T) {
	backend := systemd.NewNativeBackend(t.TempDir(), &fakeRunner{})

	spec := sampleUnitSpec()
	spec.Port = 10002
	rendered, err := backend.RenderUnit(spec)
	if err != nil {
		t.Fatalf("RenderUnit with Port=10002 failed: %v", err)
	}
	envFileIdx := strings.Index(rendered, "EnvironmentFile=/etc/platform/secrets/app_a1b2c3.env\n")
	portEnvIdx := strings.Index(rendered, "Environment=PORT=10002\n")
	if envFileIdx < 0 || portEnvIdx < 0 {
		t.Fatalf("expected both EnvironmentFile and Environment=PORT=10002 in rendered unit:\n%s", rendered)
	}
	if portEnvIdx > envFileIdx {
		t.Fatalf("expected Environment=PORT=10002 before EnvironmentFile to match systemd.exec(5) semantics (orchestrator strips PORT from app.env):\n%s", rendered)
	}

	// Port=0 must omit Environment=PORT= to preserve golden snapshot parity.
	zeroSpec := sampleUnitSpec()
	zeroRendered, err := backend.RenderUnit(zeroSpec)
	if err != nil {
		t.Fatalf("RenderUnit with Port=0 failed: %v", err)
	}
	if strings.Contains(zeroRendered, "Environment=PORT=") {
		t.Fatalf("did not expect Environment=PORT= when Port=0:\n%s", zeroRendered)
	}

	// Invalid ports must fail closed.
	for _, badPort := range []int{-1, 65536, 99999} {
		badSpec := sampleUnitSpec()
		badSpec.Port = badPort
		if _, err := backend.RenderUnit(badSpec); err == nil {
			t.Errorf("expected RenderUnit to reject invalid Port=%d", badPort)
		}
	}
}
