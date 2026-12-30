package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
	"github.com/hosting-panel/hosting-panel/internal/agent/linux"
	"github.com/hosting-panel/hosting-panel/internal/agent/nginx"
	"github.com/hosting-panel/hosting-panel/internal/agent/systemd"
)

type recordingSystemctlRunner struct {
	calls []string
}

func (r *recordingSystemctlRunner) Run(_ context.Context, spec agentexec.CmdSpec, _ agentexec.LogSink) error {
	r.calls = append(r.calls, spec.Binary+" "+strings.Join(spec.Args, " "))
	return nil
}

func TestAtomicCutoverEnablesNewUnitAndDisablesPreviousUnit(t *testing.T) {
	root := t.TempDir()
	appsRoot := filepath.Join(root, "apps")
	appDir := filepath.Join(appsRoot, "app_cutover")
	relDir := filepath.Join(appDir, "releases", "rel_2")
	if err := os.MkdirAll(relDir, 0o750); err != nil {
		t.Fatal(err)
	}

	cfg := AgentRuntimeConfig{
		AppsRoot:        appsRoot,
		SecretsDir:      filepath.Join(root, "secrets"),
		NginxManagedDir: filepath.Join(root, "nginx-live"),
		NginxStagingDir: filepath.Join(root, "nginx-stage"),
		SystemdUnitsDir: filepath.Join(root, "systemd"),
		LockDir:         filepath.Join(root, "locks"),
		DryRunOS:        false,
	}
	runner := &recordingSystemctlRunner{}
	adapter := &hostAdapter{
		cfg:       cfg,
		host:      linux.NewHostManager(),
		flock:     linux.NewFlockManager(),
		nginx:     nginx.NewManager(cfg.NginxStagingDir, cfg.NginxManagedDir, nil),
		systemd:   systemd.NewNativeBackend(cfg.SystemdUnitsDir, runner),
		osDaemons: runner,
	}

	if _, err := adapter.AtomicCutover(context.Background(), &agentv1.AtomicCutoverRequest{
		AppId:            "app_cutover",
		ReleaseId:        "rel_2",
		TargetReleaseDir: relDir,
		NewUnitName:      "app-app_cutover-rel_2.service",
		PreviousUnitName: "app-app_cutover-rel_1.service",
	}); err != nil {
		t.Fatalf("AtomicCutover: %v", err)
	}

	want := []string{
		"systemctl start app-app_cutover-rel_2.service",
		"systemctl enable app-app_cutover-rel_2.service",
		"systemctl stop app-app_cutover-rel_1.service",
		"systemctl disable app-app_cutover-rel_1.service",
	}
	if !reflect.DeepEqual(runner.calls, want) {
		t.Fatalf("systemctl calls mismatch:\ngot:  %v\nwant: %v", runner.calls, want)
	}

	// Single-unit cutover (same unit name): restart + enable, never disable itself.
	runner.calls = nil
	if _, err := adapter.AtomicCutover(context.Background(), &agentv1.AtomicCutoverRequest{
		AppId:            "app_cutover",
		ReleaseId:        "rel_2",
		TargetReleaseDir: relDir,
		NewUnitName:      "app-app_cutover-rel_2.service",
		PreviousUnitName: "app-app_cutover-rel_2.service",
	}); err != nil {
		t.Fatalf("AtomicCutover same-unit: %v", err)
	}
	wantSame := []string{
		"systemctl restart app-app_cutover-rel_2.service",
		"systemctl enable app-app_cutover-rel_2.service",
	}
	if !reflect.DeepEqual(runner.calls, wantSame) {
		t.Fatalf("same-unit systemctl calls mismatch:\ngot:  %v\nwant: %v", runner.calls, wantSame)
	}
}
