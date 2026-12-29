package nginx_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
	"github.com/hosting-panel/hosting-panel/internal/agent/nginx"
)

type stubNginxRunner struct {
	calls     []agentexec.CmdSpec
	failTest  bool
	stderrMsg string
}

func (s *stubNginxRunner) Run(_ context.Context, spec agentexec.CmdSpec, sink agentexec.LogSink) error {
	s.calls = append(s.calls, spec)
	if s.failTest && len(spec.Args) > 0 && spec.Args[0] == "-t" {
		if sink != nil && s.stderrMsg != "" {
			sink.WriteLog("stderr", []byte(s.stderrMsg))
		}
		return errors.New("exit status 1")
	}
	return nil
}

func TestStageAndValidateNeverTouchesLiveOnFailure(t *testing.T) {
	stagingDir := t.TempDir()
	liveDir := t.TempDir()
	livePath := filepath.Join(liveDir, "app_a1b2c3.conf")
	originalLive := "# original live config\n"
	if err := os.WriteFile(livePath, []byte(originalLive), 0o644); err != nil {
		t.Fatal(err)
	}

	runner := &stubNginxRunner{failTest: true, stderrMsg: "nginx: configuration file test failed"}
	mgr := nginx.NewManager(stagingDir, liveDir, runner)

	_, err := mgr.StageAndValidate(context.Background(), "app_a1b2c3", "invalid {")
	if err == nil {
		t.Fatal("expected StageAndValidate error when nginx -t fails")
	}
	if !strings.Contains(err.Error(), "test failed") {
		t.Fatalf("expected stderr detail in error, got: %v", err)
	}

	gotLive, err := os.ReadFile(livePath)
	if err != nil {
		t.Fatalf("read live config: %v", err)
	}
	if string(gotLive) != originalLive {
		t.Fatalf("live config was modified on failed validation")
	}
}

func TestStagePromoteAndReloadAtomicFlow(t *testing.T) {
	stagingDir := t.TempDir()
	liveDir := t.TempDir()
	runner := &stubNginxRunner{}
	mgr := nginx.NewManager(stagingDir, liveDir, runner)

	content := "# valid nginx config\nserver { listen 80; }\n"
	stagedPath, err := mgr.StageAndValidate(context.Background(), "app_a1b2c3", content)
	if err != nil {
		t.Fatalf("StageAndValidate failed: %v", err)
	}
	if len(runner.calls) != 1 || runner.calls[0].Binary != "nginx" || runner.calls[0].Args[0] != "-t" {
		t.Fatalf("expected nginx -t call, got %+v", runner.calls)
	}

	if err := mgr.PromoteAndReload(context.Background(), "app_a1b2c3", stagedPath); err != nil {
		t.Fatalf("PromoteAndReload failed: %v", err)
	}
	if len(runner.calls) != 2 || strings.Join(runner.calls[1].Args, " ") != "-s reload" {
		t.Fatalf("expected nginx -s reload, got %+v", runner.calls[1])
	}

	livePath := filepath.Join(liveDir, "app_a1b2c3.conf")
	got, err := os.ReadFile(livePath)
	if err != nil {
		t.Fatalf("read promoted live config: %v", err)
	}
	if string(got) != content {
		t.Fatalf("live config mismatch:\ngot: %q\nwant: %q", string(got), content)
	}
}

func TestParseAccessLogLine(t *testing.T) {
	line := []byte(`{"ts":"2026-12-29T12:00:00Z","app_id":"app_a1b2c3","host":"app.example.com","method":"GET","uri":"/health","status":200,"bytes_sent":128,"request_time":0.015,"upstream_response_time":"0.012","remote_addr":"10.0.0.1","user_agent":"curl/8.0"}`)
	entry, err := nginx.ParseAccessLogLine(line)
	if err != nil {
		t.Fatalf("ParseAccessLogLine failed: %v", err)
	}
	if entry.AppID != "app_a1b2c3" || entry.Status != 200 || entry.RequestTimeSec != 0.015 || entry.UpstreamResponseSec != 0.012 {
		t.Fatalf("unexpected parsed entry: %+v", entry)
	}

	// Nginx emits "-" when no upstream was contacted (e.g. static/redirect).
	dashLine := []byte(`{"ts":"2026-12-29T12:00:01Z","app_id":"app_a1b2c3","host":"app.example.com","method":"GET","uri":"/","status":301,"bytes_sent":0,"request_time":0.001,"upstream_response_time":"-","remote_addr":"10.0.0.1"}`)
	entry2, err := nginx.ParseAccessLogLine(dashLine)
	if err != nil {
		t.Fatalf("ParseAccessLogLine dash failed: %v", err)
	}
	if entry2.Status != 301 || entry2.UpstreamResponseSec != 0 {
		t.Fatalf("unexpected parsed dash entry: %+v", entry2)
	}

	if _, err := nginx.ParseAccessLogLine([]byte("not json")); err == nil {
		t.Fatal("expected error for malformed JSON line")
	}
}
