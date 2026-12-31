package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate go.mod")
		}
		dir = parent
	}
}

func runCLI(args ...string) (string, string, error) {
	var stdout, stderr bytes.Buffer
	err := run(args, &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

func TestPanelAddonFullLifecycleCLI(t *testing.T) {
	repoRoot := findRepoRoot(t)
	workDir := t.TempDir()
	keysDir := filepath.Join(workDir, "keys")
	scaffoldDir := filepath.Join(workDir, "my-widget")
	addonsDir := filepath.Join(workDir, "addons")

	// 1. keygen
	out, _, err := runCLI("keygen", "--out-dir", keysDir, "--key-id", "test-2026", "--json")
	if err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	var kg struct {
		KeyID          string `json:"key_id"`
		PrivateKeyPath string `json:"private_key_path"`
		PublicKeyPath  string `json:"public_key_path"`
		TrustedKeys    string `json:"trusted_keys"`
	}
	if err := json.Unmarshal([]byte(out), &kg); err != nil {
		t.Fatalf("unmarshal keygen output: %v\n%s", err, out)
	}
	if kg.KeyID != "test-2026" || !strings.HasPrefix(kg.TrustedKeys, "test-2026:") {
		t.Fatalf("unexpected keygen result: %+v", kg)
	}
	privInfo, err := os.Stat(kg.PrivateKeyPath)
	if err != nil || privInfo.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode = %o, want 0600 (err=%v)", privInfo.Mode().Perm(), err)
	}

	// 2. scaffold
	out, _, err = runCLI("scaffold", "--id", "my-widget", "--name", "My Widget", "--out", scaffoldDir, "--with-db")
	if err != nil {
		t.Fatalf("scaffold failed: %v", err)
	}
	if !strings.Contains(out, `"scaffolded": true`) {
		t.Fatalf("unexpected scaffold output: %s", out)
	}

	// Compile the scaffolded Tier-2 addon binary and test --manifest auto-generation!
	bundleDir := filepath.Join(workDir, "bundle-my-widget")
	if err := os.MkdirAll(bundleDir, 0o755); err != nil {
		t.Fatalf("MkdirAll bundleDir: %v", err)
	}
	binPath := filepath.Join(bundleDir, "addon-my-widget")
	buildCmd := exec.Command("go", "build", "-o", binPath, filepath.Join(scaffoldDir, "main.go"))
	buildCmd.Dir = repoRoot
	if buildOut, buildErr := buildCmd.CombinedOutput(); buildErr != nil {
		t.Fatalf("compile scaffolded addon failed: %v\n%s", buildErr, string(buildOut))
	}

	// 3. sign (auto-generating addon.json from `<binary> --manifest`!)
	out, _, err = runCLI("sign", "--dir", bundleDir, "--key", kg.PrivateKeyPath, "--key-id", "test-2026", "--binary", "addon-my-widget")
	if err != nil {
		t.Fatalf("sign failed: %v", err)
	}
	if !strings.Contains(out, `"signed": true`) || !strings.Contains(out, `"id": "my-widget"`) {
		t.Fatalf("unexpected sign output: %s", out)
	}

	// 4. verify (valid passes, tampered fails closed)
	out, _, err = runCLI("verify", "--dir", bundleDir, "--trusted-keys", kg.TrustedKeys)
	if err != nil {
		t.Fatalf("verify valid failed: %v", err)
	}
	if !strings.Contains(out, `"verified": true`) {
		t.Fatalf("unexpected verify output: %s", out)
	}

	// Tamper a separate copy and confirm verify & install BOTH fail closed.
	tamperedDir := filepath.Join(workDir, "tampered")
	_ = os.MkdirAll(tamperedDir, 0o755)
	_ = copyBundleDirNoSymlinks(bundleDir, tamperedDir)
	_ = os.WriteFile(filepath.Join(tamperedDir, "addon-my-widget"), []byte("tampered"), 0o755)
	if _, _, err := runCLI("verify", "--dir", tamperedDir, "--trusted-keys", kg.TrustedKeys); err == nil {
		t.Fatal("expected verify to fail on tampered binary")
	}
	if _, _, err := runCLI("install", "--src", tamperedDir, "--addons-dir", addonsDir, "--trusted-keys", kg.TrustedKeys); err == nil {
		t.Fatal("expected install to reject tampered bundle")
	}

	// 5. install valid bundle
	out, _, err = runCLI("install", "--src", bundleDir, "--addons-dir", addonsDir, "--trusted-keys", kg.TrustedKeys)
	if err != nil {
		t.Fatalf("install valid failed: %v", err)
	}
	if !strings.Contains(out, `"installed": true`) {
		t.Fatalf("unexpected install output: %s", out)
	}

	// Duplicate install without --force fails; with --force succeeds.
	if _, _, err := runCLI("install", "--src", bundleDir, "--addons-dir", addonsDir, "--trusted-keys", kg.TrustedKeys); err == nil {
		t.Fatal("expected duplicate install without --force to fail")
	}
	if _, _, err := runCLI("install", "--src", bundleDir, "--addons-dir", addonsDir, "--trusted-keys", kg.TrustedKeys, "--force"); err != nil {
		t.Fatalf("install with --force failed: %v", err)
	}

	// 6. list (disk mode)
	out, _, err = runCLI("list", "--addons-dir", addonsDir)
	if err != nil {
		t.Fatalf("list disk failed: %v", err)
	}
	if !strings.Contains(out, `"id": "my-widget"`) || !strings.Contains(out, `"signed": true`) {
		t.Fatalf("unexpected list disk output: %s", out)
	}

	// 7. list / enable / disable / uninstall via mock panel API
	var seenCalls []string
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		seenCalls = append(seenCalls, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/addons":
			_, _ = w.Write([]byte(`{"addons":[{"id":"my-widget","status":"enabled"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/addons/my-widget/enable":
			_, _ = w.Write([]byte(`{"id":"my-widget","status":"enabled"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/addons/my-widget/disable":
			_, _ = w.Write([]byte(`{"id":"my-widget","status":"disabled"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/addons/my-widget":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apiSrv.Close()

	out, _, err = runCLI("list", "--api", apiSrv.URL, "--token", "tok-secret")
	if err != nil || !strings.Contains(out, `"my-widget"`) {
		t.Fatalf("list api failed: out=%s err=%v", out, err)
	}
	out, _, err = runCLI("enable", "--id", "my-widget", "--api", apiSrv.URL, "--token", "tok-secret")
	if err != nil || !strings.Contains(out, `"enabled"`) {
		t.Fatalf("enable failed: out=%s err=%v", out, err)
	}
	out, _, err = runCLI("disable", "--id", "my-widget", "--api", apiSrv.URL, "--token", "tok-secret")
	if err != nil || !strings.Contains(out, `"disabled"`) {
		t.Fatalf("disable failed: out=%s err=%v", out, err)
	}

	// Uninstall both API and disk copy; reject path traversal IDs.
	if _, _, err := runCLI("uninstall", "--id", "../escape", "--addons-dir", addonsDir); err == nil {
		t.Fatal("expected uninstall to reject invalid/traversal id")
	}
	out, _, err = runCLI("uninstall", "--id", "my-widget", "--api", apiSrv.URL, "--token", "tok-secret", "--addons-dir", addonsDir)
	if err != nil || !strings.Contains(out, `"disk_removed": true`) || !strings.Contains(out, `"api_removed": true`) {
		t.Fatalf("uninstall failed: out=%s err=%v", out, err)
	}
	if _, statErr := os.Stat(filepath.Join(addonsDir, "my-widget")); !os.IsNotExist(statErr) {
		t.Fatalf("expected installed bundle directory removed, statErr=%v", statErr)
	}
	if len(seenCalls) != 4 {
		t.Fatalf("expected 4 API calls, got %v", seenCalls)
	}
}
