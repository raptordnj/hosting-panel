package main

import (
	"context"
	"errors"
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
	calls  []string
	failOn string
}

func (r *recordingSystemctlRunner) Run(_ context.Context, spec agentexec.CmdSpec, _ agentexec.LogSink) error {
	cmd := spec.Binary + " " + strings.Join(spec.Args, " ")
	r.calls = append(r.calls, cmd)
	if r.failOn != "" && cmd == r.failOn {
		return errors.New("simulated failure: " + cmd)
	}
	return nil
}

func newCutoverTestFixture(t *testing.T, runner *recordingSystemctlRunner) (*hostAdapter, string, string, string, string, string) {
	t.Helper()
	root := t.TempDir()
	appsRoot := filepath.Join(root, "apps")
	appDir := filepath.Join(appsRoot, "app_cutover")
	rel1Dir := filepath.Join(appDir, "releases", "rel_1")
	rel2Dir := filepath.Join(appDir, "releases", "rel_2")
	nginxLive := filepath.Join(root, "nginx-live")
	nginxStage := filepath.Join(root, "nginx-stage")
	for _, d := range []string{rel1Dir, rel2Dir, nginxLive, nginxStage} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	currentLink := filepath.Join(appDir, "current")
	if err := os.Symlink(rel1Dir, currentLink); err != nil {
		t.Fatal(err)
	}
	liveConf := filepath.Join(nginxLive, "app_cutover.conf")
	if err := os.WriteFile(liveConf, []byte("# old vhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stagedConf := filepath.Join(nginxStage, "app_cutover.conf")
	if err := os.WriteFile(stagedConf, []byte("# new vhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := AgentRuntimeConfig{
		AppsRoot:        appsRoot,
		SecretsDir:      filepath.Join(root, "secrets"),
		NginxManagedDir: nginxLive,
		NginxStagingDir: nginxStage,
		SystemdUnitsDir: filepath.Join(root, "systemd"),
		LockDir:         filepath.Join(root, "locks"),
		DryRunOS:        false,
	}
	adapter := &hostAdapter{
		cfg:       cfg,
		host:      linux.NewHostManager(),
		flock:     linux.NewFlockManager(),
		nginx:     nginx.NewManager(nginxStage, nginxLive, runner),
		systemd:   systemd.NewNativeBackend(cfg.SystemdUnitsDir, runner),
		osDaemons: runner,
	}
	return adapter, rel1Dir, rel2Dir, currentLink, liveConf, stagedConf
}

func TestAtomicCutoverEnablesNewUnitAndDisablesPreviousUnit(t *testing.T) {
	runner := &recordingSystemctlRunner{}
	adapter, _, rel2Dir, _, _, _ := newCutoverTestFixture(t, runner)

	if _, err := adapter.AtomicCutover(context.Background(), &agentv1.AtomicCutoverRequest{
		AppId:            "app_cutover",
		ReleaseId:        "rel_2",
		TargetReleaseDir: rel2Dir,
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
		TargetReleaseDir: rel2Dir,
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

func TestAtomicCutoverFailurePathsEnableStopAndBestEffortDisable(t *testing.T) {
	t.Run("enable_failure_reverts_and_reloads_nginx", func(t *testing.T) {
		runner := &recordingSystemctlRunner{failOn: "systemctl enable app-app_cutover-rel_2.service"}
		adapter, rel1Dir, rel2Dir, currentLink, liveConf, stagedConf := newCutoverTestFixture(t, runner)

		_, err := adapter.AtomicCutover(context.Background(), &agentv1.AtomicCutoverRequest{
			AppId:            "app_cutover",
			ReleaseId:        "rel_2",
			TargetReleaseDir: rel2Dir,
			StagedNginxPath:  stagedConf,
			NewUnitName:      "app-app_cutover-rel_2.service",
			PreviousUnitName: "app-app_cutover-rel_1.service",
			ReloadNginx:      true,
		})
		if err == nil {
			t.Fatal("expected error when enable fails")
		}
		if gotTarget, _ := os.Readlink(currentLink); gotTarget != rel1Dir {
			t.Fatalf("expected current symlink reverted to %s, got %s", rel1Dir, gotTarget)
		}
		if gotConf, _ := os.ReadFile(liveConf); string(gotConf) != "# old vhost\n" {
			t.Fatalf("expected live nginx config restored, got %q", string(gotConf))
		}
		want := []string{
			"nginx -s reload",
			"systemctl start app-app_cutover-rel_2.service",
			"systemctl enable app-app_cutover-rel_2.service",
			"systemctl stop app-app_cutover-rel_2.service",
			"nginx -s reload",
		}
		if !reflect.DeepEqual(runner.calls, want) {
			t.Fatalf("calls mismatch:\ngot:  %v\nwant: %v", runner.calls, want)
		}
	})

	t.Run("stop_failure_reverts_disables_new_and_reloads_nginx", func(t *testing.T) {
		runner := &recordingSystemctlRunner{failOn: "systemctl stop app-app_cutover-rel_1.service"}
		adapter, rel1Dir, rel2Dir, currentLink, liveConf, stagedConf := newCutoverTestFixture(t, runner)

		_, err := adapter.AtomicCutover(context.Background(), &agentv1.AtomicCutoverRequest{
			AppId:            "app_cutover",
			ReleaseId:        "rel_2",
			TargetReleaseDir: rel2Dir,
			StagedNginxPath:  stagedConf,
			NewUnitName:      "app-app_cutover-rel_2.service",
			PreviousUnitName: "app-app_cutover-rel_1.service",
			ReloadNginx:      true,
		})
		if err == nil {
			t.Fatal("expected error when stopping previous unit fails")
		}
		if gotTarget, _ := os.Readlink(currentLink); gotTarget != rel1Dir {
			t.Fatalf("expected current symlink reverted to %s, got %s", rel1Dir, gotTarget)
		}
		if gotConf, _ := os.ReadFile(liveConf); string(gotConf) != "# old vhost\n" {
			t.Fatalf("expected live nginx config restored, got %q", string(gotConf))
		}
		want := []string{
			"nginx -s reload",
			"systemctl start app-app_cutover-rel_2.service",
			"systemctl enable app-app_cutover-rel_2.service",
			"systemctl stop app-app_cutover-rel_1.service",
			"systemctl stop app-app_cutover-rel_2.service",
			"systemctl disable app-app_cutover-rel_2.service",
			"nginx -s reload",
		}
		if !reflect.DeepEqual(runner.calls, want) {
			t.Fatalf("calls mismatch:\ngot:  %v\nwant: %v", runner.calls, want)
		}
	})

	t.Run("disable_failure_on_previous_unit_is_best_effort", func(t *testing.T) {
		runner := &recordingSystemctlRunner{failOn: "systemctl disable app-app_cutover-rel_1.service"}
		adapter, _, rel2Dir, currentLink, liveConf, stagedConf := newCutoverTestFixture(t, runner)

		if _, err := adapter.AtomicCutover(context.Background(), &agentv1.AtomicCutoverRequest{
			AppId:            "app_cutover",
			ReleaseId:        "rel_2",
			TargetReleaseDir: rel2Dir,
			StagedNginxPath:  stagedConf,
			NewUnitName:      "app-app_cutover-rel_2.service",
			PreviousUnitName: "app-app_cutover-rel_1.service",
			ReloadNginx:      true,
		}); err != nil {
			t.Fatalf("disable failure on previous unit should be best-effort, got %v", err)
		}
		if gotTarget, _ := os.Readlink(currentLink); gotTarget != rel2Dir {
			t.Fatalf("expected current symlink to remain at %s, got %s", rel2Dir, gotTarget)
		}
		if gotConf, _ := os.ReadFile(liveConf); string(gotConf) != "# new vhost\n" {
			t.Fatalf("expected new nginx config kept live, got %q", string(gotConf))
		}
	})
}

func TestRemoveNginxSiteUsesCustomManagedDirAndFlock(t *testing.T) {
	root := t.TempDir()
	customLive := filepath.Join(root, "custom-nginx-managed")
	customStage := filepath.Join(root, "custom-nginx-stage")
	lockDir := filepath.Join(root, "locks")
	for _, d := range []string{customLive, customStage, lockDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	confPath := filepath.Join(customLive, "app_deadbeef.conf")
	if err := os.WriteFile(confPath, []byte("server {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	runner := &recordingSystemctlRunner{}
	flockMgr := linux.NewFlockManager()
	adapter := &nginxAdapter{
		cfg: AgentRuntimeConfig{
			NginxManagedDir: customLive,
			NginxStagingDir: customStage,
			LockDir:         lockDir,
		},
		mgr:   nginx.NewManager(customStage, customLive, runner),
		flock: flockMgr,
	}

	resp, err := adapter.RemoveNginxSite(context.Background(), &agentv1.RemoveNginxSiteRequest{AppId: "app_deadbeef"})
	if err != nil {
		t.Fatalf("RemoveNginxSite: %v", err)
	}
	if !resp.GetRemoved() || resp.GetConfigPath() != confPath {
		t.Fatalf("unexpected RemoveNginxSite response: %+v", resp)
	}
	if _, err := os.Stat(confPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s removed, got err=%v", confPath, err)
	}
	want := []string{"nginx -t", "nginx -s reload"}
	if !reflect.DeepEqual(runner.calls, want) {
		t.Fatalf("nginx reload calls mismatch: got %v, want %v", runner.calls, want)
	}

	// Idempotent second call when file is already absent skips nginx -t / reload.
	runner.calls = nil
	resp2, err := adapter.RemoveNginxSite(context.Background(), &agentv1.RemoveNginxSiteRequest{AppId: "app_deadbeef"})
	if err != nil {
		t.Fatalf("second RemoveNginxSite: %v", err)
	}
	if resp2.GetRemoved() || len(runner.calls) != 0 {
		t.Fatalf("expected idempotent no-op, got resp=%+v calls=%v", resp2, runner.calls)
	}

	// Respects "nginx" flock serialization (canceled ctx blocks while lock is held).
	unlock, err := flockMgr.Lock(context.Background(), lockDir, "nginx")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unlock() }()
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := adapter.RemoveNginxSite(cancelCtx, &agentv1.RemoveNginxSiteRequest{AppId: "app_deadbeef"}); err == nil {
		t.Fatal("expected RemoveNginxSite to respect nginx flock and fail when ctx canceled while lock held")
	}
}
