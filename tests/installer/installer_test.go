package installer_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to resolve test file path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func TestInstallerScriptsSyntaxAndPermissions(t *testing.T) {
	root := repoRoot(t)
	for _, script := range []string{"install.sh", "uninstall.sh"} {
		full := filepath.Join(root, script)
		info, err := os.Stat(full)
		if err != nil {
			t.Fatalf("stat %s: %v", script, err)
		}
		if info.Mode().Perm()&0o111 == 0 {
			t.Fatalf("%s must be executable (mode=%o)", script, info.Mode().Perm())
		}
		cmd := exec.Command("bash", "-n", full)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("bash -n %s failed: %v\n%s", script, err, string(out))
		}
	}
}

func TestInstallerHelpAndDryRunWithoutRoot(t *testing.T) {
	root := repoRoot(t)
	installSh := filepath.Join(root, "install.sh")
	uninstallSh := filepath.Join(root, "uninstall.sh")

	out, err := exec.Command("bash", installSh, "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("install.sh --help failed: %v\n%s", err, string(out))
	}
	for _, flag := range []string{"--port", "--domain", "--admin-email", "--from-source", "--dry-run"} {
		if !strings.Contains(string(out), flag) {
			t.Errorf("install.sh --help output missing %q", flag)
		}
	}

	out, err = exec.Command("bash", installSh, "--dry-run", "--port", "9443", "--domain", "panel.example.test").CombinedOutput()
	if err != nil {
		t.Fatalf("install.sh --dry-run failed: %v\n%s", err, string(out))
	}
	dryOut := string(out)
	for _, want := range []string{
		"Dry-Run Installation Plan",
		"https://panel.example.test:9443",
		"Admin Email:         admin@panel.local",
		"hosting-panel-cache.service",
		"hosting-panel-queue.service",
		"allkeys-lru",
		"noeviction",
		"SHA256SUMS",
	} {
		if !strings.Contains(dryOut, want) {
			t.Errorf("install.sh --dry-run missing %q\nOutput:\n%s", want, dryOut)
		}
	}

	badOut, badErr := exec.Command("bash", installSh, "--dry-run", "--admin-email", "admin@localhost").CombinedOutput()
	if badErr == nil {
		t.Fatalf("expected install.sh --admin-email admin@localhost to fail validation, but exited 0:\n%s", string(badOut))
	}
	if !strings.Contains(string(badOut), "Invalid ADMIN_EMAIL") {
		t.Errorf("expected clear ADMIN_EMAIL validation error, got:\n%s", string(badOut))
	}

	out, err = exec.Command("bash", uninstallSh, "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("uninstall.sh --help failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "--purge") {
		t.Errorf("uninstall.sh --help missing --purge")
	}

	out, err = exec.Command("bash", uninstallSh, "--dry-run", "--purge").CombinedOutput()
	if err != nil {
		t.Fatalf("uninstall.sh --dry-run failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "Hoist Panel Uninstall Dry-Run") {
		t.Errorf("unexpected uninstall.sh --dry-run output:\n%s", string(out))
	}
}

func TestInstallerSecurityAndPolicyInvariants(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "install.sh"))
	if err != nil {
		t.Fatalf("read install.sh: %v", err)
	}
	src := string(raw)

	required := []string{
		"set -euo pipefail",
		"--maxmemory-policy allkeys-lru",
		`--save ""`,
		"--appendonly no",
		"--maxmemory-policy noeviction",
		"--appendonly yes",
		"sha256sum -c",
		"chmod 0640",
		"chmod 0600",
		"--socket-mode 0660",
		"rm -f \"${PANEL_BOOTSTRAP_FILE}\"",
		"-f \"${PANEL_BOOTSTRAP_FILE}\"",
		"systemctl reset-failed",
		"systemctl restart",
		"NoNewPrivileges=true",
		"PrivateTmp=true",
		"ProtectSystem=strict",
		"ProtectHome=true",
		"StartLimitIntervalSec=0",
		"Restart=always",
		"RestartSec=1s",
		"LimitNOFILE=65536",
		"OOMScoreAdjust=-500",
		"10-hoist-resilience.conf",
		"--port 16379",
		"--port 16380",
		"CACHE_REDIS_URL=redis://127.0.0.1:16379/0",
		"QUEUE_REDIS_URL=redis://127.0.0.1:16380/0",
		"vm.overcommit_memory = 1",
		"postgresql@.service",
		"live-restore",
		"KillMode=mixed",
		"RestartMaxDelaySec=3s",
		"include ${NGINX_MANAGED_DIR}/*.conf;",
		"setsebool -P httpd_can_network_connect 1",
	}
	for _, needle := range required {
		if !strings.Contains(src, needle) {
			t.Errorf("install.sh missing mandatory security/policy directive: %q", needle)
		}
	}

	forbidden := []string{
		"setenforce 0",
		"SELINUX=disabled",
		"SELINUX=permissive",
		"Requires=postgresql.service",
	}
	for _, bad := range forbidden {
		if strings.Contains(src, bad) {
			t.Errorf("install.sh contains forbidden SELinux-weakening directive: %q", bad)
		}
	}
}
