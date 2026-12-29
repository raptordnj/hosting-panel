package linux_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
	"github.com/hosting-panel/hosting-panel/internal/agent/linux"
)

type recordingRunner struct {
	mu    sync.Mutex
	calls []agentexec.CmdSpec
}

func (r *recordingRunner) Run(_ context.Context, spec agentexec.CmdSpec, _ agentexec.LogSink) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, spec)
	return nil
}

func TestWriteSecretsAtomicPermissionsAndNoPartialWrite(t *testing.T) {
	hm := linux.NewHostManager()
	dir := t.TempDir()
	path := filepath.Join(dir, "app_a1b2c3.env")

	err := hm.WriteSecretsAtomic(path, -1, -1, map[string]string{
		"Z_KEY":       "last",
		"APP_ENV":     "production",
		"DATABASE_URL": "postgres://user:pass@127.0.0.1:5432/app",
	})
	if err != nil {
		t.Fatalf("WriteSecretsAtomic failed: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat secrets file: %v", err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("expected mode 0640, got %04o", info.Mode().Perm())
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read secrets file: %v", err)
	}
	want := "APP_ENV=production\nDATABASE_URL=postgres://user:pass@127.0.0.1:5432/app\nZ_KEY=last\n"
	if string(raw) != want {
		t.Fatalf("unexpected secrets content:\ngot:\n%s\nwant:\n%s", string(raw), want)
	}

	// Ensure no leftover temp files remain in dir.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 file in dir, got %d", len(entries))
	}
}

func TestWriteSecretsAtomicRejectsMaliciousKeysAndValues(t *testing.T) {
	hm := linux.NewHostManager()
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.env")

	badEnvs := []map[string]string{
		{"BAD\nKEY": "val"},
		{"BAD=KEY": "val"},
		{"$(whoami)": "val"},
		{"lowercase": "val"},
		{"1STARTS_DIGIT": "val"},
		{"GOOD_KEY": "line1\nINJECTED=1"},
		{"GOOD_KEY": "val\rreturn"},
		{"GOOD_KEY": "val\x00nul"},
	}

	for _, env := range badEnvs {
		if err := hm.WriteSecretsAtomic(path, -1, -1, env); err == nil {
			t.Fatalf("expected error for malicious env %v, got nil", env)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("secrets file should not have been created on validation failure")
	}
}

func TestFlipSymlinkAtomicSwapsTarget(t *testing.T) {
	hm := linux.NewHostManager()
	dir := t.TempDir()
	v1 := filepath.Join(dir, "releases", "v1")
	v2 := filepath.Join(dir, "releases", "v2")
	if err := os.MkdirAll(v1, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(v2, 0o750); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(dir, "current")
	if err := hm.FlipSymlinkAtomic(link, v1); err != nil {
		t.Fatalf("initial FlipSymlinkAtomic failed: %v", err)
	}
	got, err := os.Readlink(link)
	if err != nil {
		t.Fatalf("Readlink v1: %v", err)
	}
	if got != v1 {
		t.Fatalf("expected %q, got %q", v1, got)
	}

	if err := hm.FlipSymlinkAtomic(link, v2); err != nil {
		t.Fatalf("swap FlipSymlinkAtomic failed: %v", err)
	}
	got, err = os.Readlink(link)
	if err != nil {
		t.Fatalf("Readlink v2: %v", err)
	}
	if got != v2 {
		t.Fatalf("expected %q, got %q", v2, got)
	}
}

func TestEnsureAppDirsCreates0750Layout(t *testing.T) {
	hm := linux.NewHostManager()
	root := t.TempDir()

	if err := hm.EnsureAppDirs(root, "app_a1b2c3", -1, -1); err != nil {
		t.Fatalf("EnsureAppDirs failed: %v", err)
	}

	for _, sub := range []string{"", "releases", "shared", "logs"} {
		p := filepath.Join(root, "app_a1b2c3", sub)
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if !info.IsDir() {
			t.Fatalf("expected directory at %s", p)
		}
		if info.Mode().Perm() != 0o750 {
			t.Fatalf("expected 0750 on %s, got %04o", p, info.Mode().Perm())
		}
	}

	if err := hm.EnsureAppDirs(root, "../escape", -1, -1); err == nil {
		t.Fatal("expected traversal appID to be rejected")
	}
}

func TestFlockMutualExclusionAndRelease(t *testing.T) {
	fm := linux.NewFlockManager()
	lockDir := t.TempDir()

	// Acquire lock in goroutine 1 and simulate a panic with defer unlock.
	lockedCh := make(chan struct{})
	releaseCh := make(chan struct{})
	doneCh := make(chan struct{})

	go func() {
		defer close(doneCh)
		defer func() { _ = recover() }()

		unlock, err := fm.Lock(context.Background(), lockDir, "deploy-app1")
		if err != nil {
			t.Errorf("goroutine 1 lock failed: %v", err)
			return
		}
		defer func() {
			if uerr := unlock(); uerr != nil {
				t.Errorf("unlock failed: %v", uerr)
			}
		}()

		close(lockedCh)
		<-releaseCh
		panic("simulated build panic")
	}()

	<-lockedCh

	// Goroutine 2 must fail to acquire within a short timeout while held.
	shortCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if unlock2, err := fm.Lock(shortCtx, lockDir, "deploy-app1"); err == nil {
		_ = unlock2()
		t.Fatal("expected contention error while lock is held, got nil")
	}

	// Trigger panic in goroutine 1; defer unlock must release kernel flock.
	close(releaseCh)
	<-doneCh

	// Now goroutine 2 acquires immediately.
	acquireCtx, cancel2 := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel2()
	unlock2, err := fm.Lock(acquireCtx, lockDir, "deploy-app1")
	if err != nil {
		t.Fatalf("expected lock acquisition after panic release, got: %v", err)
	}
	if err := unlock2(); err != nil {
		t.Fatalf("second unlock failed: %v", err)
	}
}

func TestSELinuxAdapterEnforcingExecutesArgvCommands(t *testing.T) {
	dir := t.TempDir()
	enforcePath := filepath.Join(dir, "enforce")
	osReleasePath := filepath.Join(dir, "os-release")
	if err := os.WriteFile(enforcePath, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(osReleasePath, []byte("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rec := &recordingRunner{}
	adapter := &linux.SELinuxAdapter{
		Runner:          rec,
		EnforceFilePath: enforcePath,
		OSReleasePath:   osReleasePath,
	}

	mode, err := adapter.DetectMode()
	if err != nil {
		t.Fatalf("DetectMode: %v", err)
	}
	if mode != linux.SELinuxEnforcing {
		t.Fatalf("expected Enforcing, got %s", mode)
	}
	isRHEL, err := adapter.IsRHELFamily()
	if err != nil || !isRHEL {
		t.Fatalf("expected RHEL family true, got %v (err=%v)", isRHEL, err)
	}

	if err := adapter.EnsureBooleans(context.Background()); err != nil {
		t.Fatalf("EnsureBooleans: %v", err)
	}
	if err := adapter.ApplyAppLabels(context.Background(), "/srv/apps/app1", "/run/php-fpm", "/etc/nginx/conf.d/platform-managed"); err != nil {
		t.Fatalf("ApplyAppLabels: %v", err)
	}

	if len(rec.calls) < 4 {
		t.Fatalf("expected at least 4 argv calls, got %d", len(rec.calls))
	}
	if rec.calls[0].Binary != "setsebool" || strings.Join(rec.calls[0].Args, " ") != "-P httpd_can_network_connect 1" {
		t.Fatalf("unexpected first SELinux call: %+v", rec.calls[0])
	}
}

func TestSoftQuotaEnforcerMeasuresAndFlags85PercentWarning(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.bin"), make([]byte, 900), 0o644); err != nil {
		t.Fatal(err)
	}
	enforcer := linux.NewSoftQuotaEnforcer(nil)
	usage, err := enforcer.CheckQuota(context.Background(), dir, 1000)
	if err != nil {
		t.Fatalf("CheckQuota: %v", err)
	}
	if usage.BytesUsed != 900 {
		t.Fatalf("expected 900 bytes, got %d", usage.BytesUsed)
	}
	if !usage.Warning85 || usage.Exceeded {
		t.Fatalf("expected Warning85=true Exceeded=false, got %+v", usage)
	}
}
