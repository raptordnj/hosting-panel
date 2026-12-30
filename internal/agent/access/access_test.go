package access

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

type recordedCall struct {
	Binary string
	Args   []string
}

type fakeRunner struct {
	mu      sync.Mutex
	calls   []recordedCall
	handler func(ctx context.Context, binary string, args ...string) ([]byte, error)
}

func (f *fakeRunner) Run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, recordedCall{
		Binary: binary,
		Args:   append([]string(nil), args...),
	})
	h := f.handler
	f.mu.Unlock()
	if h != nil {
		return h(ctx, binary, args...)
	}
	return nil, nil
}

func (f *fakeRunner) snapshot() []recordedCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedCall, len(f.calls))
	copy(out, f.calls)
	return out
}

func generateTestEd25519Key(t *testing.T, comment string) (string, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		line += " " + comment
	}
	return line, ssh.FingerprintSHA256(sshPub)
}

func generateTestRSAKey(t *testing.T, bits int, comment string) (string, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate rsa-%d key: %v", bits, err)
	}
	sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		line += " " + comment
	}
	return line, ssh.FingerprintSHA256(sshPub)
}

func generateTestECDSAKey(t *testing.T, curve elliptic.Curve, comment string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		line += " " + comment
	}
	return line, ssh.FingerprintSHA256(sshPub)
}

func TestValidateUsername(t *testing.T) {
	valid := []string{
		"abc",
		"app_a1b2c3d4",
		"deploy-user_01",
		"sftp-site-99",
		"a1234567890123456789012345678901", // 32 chars
	}
	for _, u := range valid {
		if err := ValidateUsername(u); err != nil {
			t.Errorf("ValidateUsername(%q) unexpected error: %v", u, err)
		}
	}

	invalid := []string{
		"",
		"ab",                                // too short (2)
		"a12345678901234567890123456789012", // too long (33)
		"1user",                             // starts with digit
		"_user",                             // starts with underscore
		"-user",                             // starts with hyphen
		"Alice",                             // uppercase
		"user.name",                         // dot not allowed
		"user;id",                           // shell metachar
		"user\nroot",                        // newline injection
		"root",
		"admin",
		"www-data",
		"hosting-panel",
		"postgres",
	}
	for _, u := range invalid {
		if err := ValidateUsername(u); !errors.Is(err, ErrInvalidUsername) {
			t.Errorf("ValidateUsername(%q) = %v, want ErrInvalidUsername", u, err)
		}
	}
}

func TestValidateSubpathAndCIDR(t *testing.T) {
	subCases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"/", "", false},
		{".", "", false},
		{"site", "site", false},
		{"/site/public/", "site/public", false},
		{"wp-content/uploads", "wp-content/uploads", false},
		{"../etc", "", true},
		{"/site/../secrets", "", true},
		{"a/b/..", "", true},
		{"site\x00evil", "", true},
		{"site\nevil", "", true},
		{"site\revil", "", true},
		{"site\tevil", "", true},
		{"site\\evil", "", true},
		{"site:evil", "", true},
		{"site evil", "", true},
	}
	for _, tc := range subCases {
		got, err := ValidateSubpath(tc.in)
		if tc.wantErr {
			if !errors.Is(err, ErrInvalidSubpath) {
				t.Errorf("ValidateSubpath(%q) err = %v, want ErrInvalidSubpath", tc.in, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("ValidateSubpath(%q) unexpected err: %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ValidateSubpath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	gotCIDRs, err := ValidateCIDRs([]string{"2001:db8::1/32", "192.168.1.42/24", "10.0.0.5/32", "192.168.1.99/24"})
	if err != nil {
		t.Fatalf("ValidateCIDRs unexpected err: %v", err)
	}
	wantCIDRs := []string{"10.0.0.5/32", "192.168.1.0/24", "2001:db8::/32"}
	if strings.Join(gotCIDRs, ",") != strings.Join(wantCIDRs, ",") {
		t.Fatalf("ValidateCIDRs = %v, want %v", gotCIDRs, wantCIDRs)
	}

	badCIDRs := []string{
		"",
		"10.0.0.1",
		"10.0.0.0/33",
		"not-a-cidr",
		"10.0.0.0/24\nPermitRootLogin yes",
		" 10.0.0.0/24",
		"fe80::1%eth0/64",
	}
	for _, c := range badCIDRs {
		if _, err := ValidateCIDR(c); !errors.Is(err, ErrInvalidCIDR) {
			t.Errorf("ValidateCIDR(%q) err = %v, want ErrInvalidCIDR", c, err)
		}
	}
}

func TestExecCommandRunnerForbidsShells(t *testing.T) {
	runner := NewExecCommandRunner()
	for _, bad := range []string{"", "sh", "/bin/sh", "/bin/bash", "zsh", "bin/relative", "sshd -t", "sshd\n"} {
		_, err := runner.Run(context.Background(), bad)
		if !errors.Is(err, ErrInvalidCommand) {
			t.Errorf("Run(%q) err = %v, want ErrInvalidCommand", bad, err)
		}
	}
	if _, err := runner.Run(context.Background(), "echo", "ok\x00bad"); !errors.Is(err, ErrInvalidCommand) {
		t.Errorf("Run with NUL arg err = %v, want ErrInvalidCommand", err)
	}

	// Verify AgentExecAdapter works cleanly with internal/agent/exec.Runner and forbids shells.
	adapter := &AgentExecAdapter{Runner: agentexec.NewOSRunner()}
	if _, err := adapter.Run(context.Background(), "/bin/sh", "-c", "id"); !errors.Is(err, ErrInvalidCommand) {
		t.Errorf("AgentExecAdapter shell invocation err = %v, want ErrInvalidCommand", err)
	}
	out, err := adapter.Run(context.Background(), "uname", "-s")
	if err != nil {
		t.Fatalf("AgentExecAdapter uname -s failed: %v", err)
	}
	if !strings.Contains(strings.ToLower(string(out)), "linux") {
		t.Errorf("AgentExecAdapter uname -s = %q, want Linux", string(out))
	}
}

func TestParseAndValidateSSHPublicKey(t *testing.T) {
	edLine, edFP := generateTestEd25519Key(t, "alice@workstation")
	rsaLine, rsaFP := generateTestRSAKey(t, 2048, "deploy@ci")
	ec256Line, ec256FP := generateTestECDSAKey(t, elliptic.P256(), "ops@bastion")
	ec384Line, ec384FP := generateTestECDSAKey(t, elliptic.P384(), "")
	ec521Line, ec521FP := generateTestECDSAKey(t, elliptic.P521(), "sec@hq")

	validCases := []struct {
		name     string
		raw      string
		wantType string
		wantFP   string
	}{
		{"ed25519", edLine + "\n", "ssh-ed25519", edFP},
		{"rsa-2048", rsaLine, "ssh-rsa", rsaFP},
		{"ecdsa-p256", ec256Line, "ecdsa-sha2-nistp256", ec256FP},
		{"ecdsa-p384", ec384Line, "ecdsa-sha2-nistp384", ec384FP},
		{"ecdsa-p521", ec521Line, "ecdsa-sha2-nistp521", ec521FP},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseAndValidateSSHPublicKey(tc.raw)
			if err != nil {
				t.Fatalf("ParseAndValidateSSHPublicKey(%s) failed: %v", tc.name, err)
			}
			if parsed.Type != tc.wantType {
				t.Errorf("Type = %q, want %q", parsed.Type, tc.wantType)
			}
			if parsed.Fingerprint != tc.wantFP {
				t.Errorf("Fingerprint = %q, want %q", parsed.Fingerprint, tc.wantFP)
			}
			if !strings.HasPrefix(parsed.Fingerprint, "SHA256:") || len(parsed.Fingerprint) != len("SHA256:")+43 {
				t.Errorf("unexpected SHA256 fingerprint format: %q", parsed.Fingerprint)
			}
			if strings.ContainsAny(parsed.Authorized, "\n\r") {
				t.Errorf("Authorized key contains newline: %q", parsed.Authorized)
			}
		})
	}

	// Weak 1024-bit RSA must be rejected.
	weakRSA, _ := generateTestRSAKey(t, 1024, "weak")
	// Type-header mismatch (claim ssh-rsa with ed25519 wire blob).
	edFields := strings.Fields(edLine)
	mismatchedType := "ssh-rsa " + edFields[1] + " spoof"
	// Random garbage valid base64 that is not a valid SSH wire key.
	garbageB64 := "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("not-a-real-ssh-key"))

	invalidKeys := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"single-token", "ssh-ed25519"},
		{"unsupported-dss", "ssh-dss " + edFields[1]},
		{"prefix-option-injection", `command="/bin/sh" ` + edLine},
		{"multiline-injection", edLine + "\n" + rsaLine},
		{"crlf-injection", edLine + "\r\n"},
		{"nul-byte", edLine + "\x00"},
		{"invalid-base64", "ssh-ed25519 !!!notbase64!!! user"},
		{"garbage-wire-payload", garbageB64},
		{"type-mismatch", mismatchedType},
		{"weak-rsa-1024", weakRSA},
	}

	for _, tc := range invalidKeys {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			if _, err := ParseAndValidateSSHPublicKey(tc.raw); !errors.Is(err, ErrInvalidSSHKey) {
				t.Errorf("ParseAndValidateSSHPublicKey(%s) err = %v, want ErrInvalidSSHKey", tc.name, err)
			}
		})
	}
}

func TestSSHManagerRenderAndApply(t *testing.T) {
	runner := &fakeRunner{}
	mgr := NewSSHManager(runner)
	tmpDir := t.TempDir()
	mgr.ConfigPath = filepath.Join(tmpDir, "sshd_config.d", "50-hosting-panel-access.conf")

	usersA := []SSHUserConfig{
		{
			Username:     "dev_ssh",
			Mode:         AccessModeSSH,
			KeyOnly:      true,
			AllowedCIDRs: []string{"198.51.100.7/32", "10.0.0.5/8"},
			MaxSessions:  4,
		},
		{
			Username:  "app_sftp1",
			Mode:      AccessModeSFTP,
			ChrootDir: "/srv/apps/app_a1b2c3d4",
			KeyOnly:   true,
		},
	}
	usersB := []SSHUserConfig{usersA[1], usersA[0]} // reversed order

	renderedA, err := mgr.RenderConfig(usersA)
	if err != nil {
		t.Fatalf("RenderConfig(usersA): %v", err)
	}
	renderedB, err := mgr.RenderConfig(usersB)
	if err != nil {
		t.Fatalf("RenderConfig(usersB): %v", err)
	}
	if renderedA != renderedB {
		t.Fatalf("RenderConfig is not deterministic across input order:\nA:\n%s\nB:\n%s", renderedA, renderedB)
	}

	expectedSnippets := []string{
		"Match User app_sftp1\n",
		"    ChrootDirectory /srv/apps/app_a1b2c3d4\n",
		"    ForceCommand internal-sftp -d /site\n",
		"    AllowTcpForwarding no\n",
		"    X11Forwarding no\n",
		"    PermitTunnel no\n",
		"    AllowAgentForwarding no\n",
		"Match User dev_ssh\n",
		"    PasswordAuthentication no\n",
		"    KbdInteractiveAuthentication no\n",
		"    MaxSessions 4\n",
		"Match User dev_ssh Address *,!10.0.0.0/8,!198.51.100.7/32\n    DenyUsers dev_ssh\n",
	}
	for _, want := range expectedSnippets {
		if !strings.Contains(renderedA, want) {
			t.Errorf("rendered SSH config missing %q\nFull config:\n%s", want, renderedA)
		}
	}

	// Verify real OpenSSH syntax when sshd and ssh-keygen are available on host.
	if sshdPath, err := osexec.LookPath("sshd"); err == nil {
		if keygenPath, kerr := osexec.LookPath("ssh-keygen"); kerr == nil {
			hostKeyPath := filepath.Join(tmpDir, "test_host_ed25519")
			if out, err := osexec.Command(keygenPath, "-q", "-t", "ed25519", "-N", "", "-f", hostKeyPath).CombinedOutput(); err == nil {
				wrapper := filepath.Join(tmpDir, "real_sshd_check.conf")
				wrapperBody := fmt.Sprintf("HostKey %s\n%s", hostKeyPath, renderedA)
				if err := os.WriteFile(wrapper, []byte(wrapperBody), 0o600); err != nil {
					t.Fatalf("write wrapper: %v", err)
				}
				if out2, err := osexec.Command(sshdPath, "-t", "-f", wrapper).CombinedOutput(); err != nil {
					t.Fatalf("real sshd -t rejected generated config: %v\noutput: %s\nconfig:\n%s", err, string(out2), wrapperBody)
				}
			} else {
				t.Logf("skipping real sshd -t check (ssh-keygen failed: %v %s)", err, string(out))
			}
		}
	}

	// Apply succeeds: runs sshd -t -f <staged> then systemctl reload ssh.
	var stagedChecked string
	runner.handler = func(_ context.Context, binary string, args ...string) ([]byte, error) {
		if binary == "sshd" && len(args) == 3 && args[0] == "-t" && args[1] == "-f" {
			stagedChecked = args[2]
			data, err := os.ReadFile(stagedChecked)
			if err != nil {
				return nil, fmt.Errorf("staged file missing during sshd -t: %w", err)
			}
			if string(data) != renderedA {
				return nil, fmt.Errorf("staged content mismatch")
			}
			return nil, nil
		}
		if binary == "systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == "ssh" {
			return nil, nil
		}
		return nil, fmt.Errorf("unexpected command: %s %v", binary, args)
	}

	if err := mgr.Apply(context.Background(), usersA); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	liveBytes, err := os.ReadFile(mgr.ConfigPath)
	if err != nil {
		t.Fatalf("read live ssh config: %v", err)
	}
	if string(liveBytes) != renderedA {
		t.Fatalf("live ssh config mismatch")
	}
	if _, err := os.Stat(stagedChecked); !os.IsNotExist(err) {
		t.Errorf("staged file %s still exists after promote", stagedChecked)
	}

	// Verify sshd -t failure rejects & discards staged file and leaves existing live file untouched.
	var failedStaged string
	runner.handler = func(_ context.Context, binary string, args ...string) ([]byte, error) {
		if binary == "sshd" && len(args) == 3 && args[0] == "-t" && args[1] == "-f" {
			failedStaged = args[2]
			return []byte("line 4: Bad configuration option"), errors.New("exit status 255")
		}
		return nil, fmt.Errorf("systemctl reload should never run when sshd -t fails: %s %v", binary, args)
	}

	updatedUsers := []SSHUserConfig{
		{Username: "new_user", Mode: AccessModeSSH, KeyOnly: false},
	}
	err = mgr.Apply(context.Background(), updatedUsers)
	if !errors.Is(err, ErrValidationFailed) {
		t.Fatalf("Apply on sshd -t failure = %v, want ErrValidationFailed", err)
	}
	if failedStaged == "" {
		t.Fatalf("expected sshd -t to be invoked with staged path")
	}
	if _, err := os.Stat(failedStaged); !os.IsNotExist(err) {
		t.Errorf("failed staged file %s was NOT discarded after sshd -t rejection", failedStaged)
	}
	afterRollback, err := os.ReadFile(mgr.ConfigPath)
	if err != nil {
		t.Fatalf("read live config after failed apply: %v", err)
	}
	if string(afterRollback) != renderedA {
		t.Fatalf("existing live SSH config was modified despite sshd -t failure")
	}

	// Verify fallback from `systemctl reload ssh` to `systemctl reload sshd`.
	fallbackRunner := &fakeRunner{}
	fallbackRunner.handler = func(_ context.Context, binary string, args ...string) ([]byte, error) {
		if binary == "sshd" {
			return nil, nil
		}
		if binary == "systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == "ssh" {
			return []byte("Unit ssh.service not found"), errors.New("exit status 5")
		}
		if binary == "systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == "sshd" {
			return nil, nil
		}
		return nil, fmt.Errorf("unexpected cmd %s %v", binary, args)
	}
	mgr.Runner = fallbackRunner
	if err := mgr.Apply(context.Background(), usersA); err != nil {
		t.Fatalf("Apply with sshd fallback failed: %v", err)
	}
	calls := fallbackRunner.snapshot()
	if len(calls) != 3 || calls[1].Args[1] != "ssh" || calls[2].Args[1] != "sshd" {
		t.Fatalf("expected fallback ssh -> sshd reload sequence, got: %+v", calls)
	}
}

func TestSSHManagerSyncAuthorizedKeysAndUserProvisioning(t *testing.T) {
	homeDir := t.TempDir()
	edLine, edFP := generateTestEd25519Key(t, "ed@laptop")
	rsaLine, rsaFP := generateTestRSAKey(t, 2048, "rsa@ci")

	type chownCall struct {
		path string
		uid  int
		gid  int
	}
	var chownCalls []chownCall

	runner := &fakeRunner{}
	mgr := NewSSHManager(runner)
	mgr.Chown = func(path string, uid, gid int) error {
		chownCalls = append(chownCalls, chownCall{path: path, uid: uid, gid: gid})
		return nil
	}

	// Duplicate keys should be deduplicated deterministically.
	parsed, err := mgr.SyncAuthorizedKeys(homeDir, 2001, 2001, []string{rsaLine, edLine, edLine})
	if err != nil {
		t.Fatalf("SyncAuthorizedKeys: %v", err)
	}
	if len(parsed) != 2 {
		t.Fatalf("expected 2 deduplicated keys, got %d", len(parsed))
	}

	sshDir := filepath.Join(homeDir, ".ssh")
	dirInfo, err := os.Stat(sshDir)
	if err != nil {
		t.Fatalf("stat .ssh: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Errorf(".ssh mode = %04o, want 0700", perm)
	}

	authKeysPath := filepath.Join(sshDir, "authorized_keys")
	fileInfo, err := os.Stat(authKeysPath)
	if err != nil {
		t.Fatalf("stat authorized_keys: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Errorf("authorized_keys mode = %04o, want 0600", perm)
	}

	content, err := os.ReadFile(authKeysPath)
	if err != nil {
		t.Fatalf("read authorized_keys: %v", err)
	}
	if !strings.Contains(string(content), edLine) || !strings.Contains(string(content), rsaLine) {
		t.Errorf("authorized_keys missing expected keys:\n%s", string(content))
	}
	if len(chownCalls) != 2 {
		t.Fatalf("expected 2 chown calls (.ssh dir and staged file), got %d: %+v", len(chownCalls), chownCalls)
	}
	for _, cc := range chownCalls {
		if cc.uid != 2001 || cc.gid != 2001 {
			t.Errorf("chown call %+v has unexpected uid/gid", cc)
		}
	}

	// Verify fingerprints returned match real SHA256 fingerprints.
	fpSet := map[string]bool{parsed[0].Fingerprint: true, parsed[1].Fingerprint: true}
	if !fpSet[edFP] || !fpSet[rsaFP] {
		t.Errorf("returned fingerprints %v missing %s or %s", fpSet, edFP, rsaFP)
	}

	// Invalid key in batch must fail BEFORE modifying existing authorized_keys.
	if _, err := mgr.SyncAuthorizedKeys(homeDir, 2001, 2001, []string{edLine, "ssh-dss invalid"}); !errors.Is(err, ErrInvalidSSHKey) {
		t.Fatalf("SyncAuthorizedKeys with bad key = %v, want ErrInvalidSSHKey", err)
	}
	afterBad, err := os.ReadFile(authKeysPath)
	if err != nil {
		t.Fatalf("read authorized_keys after rejected batch: %v", err)
	}
	if !bytes.Equal(afterBad, content) {
		t.Fatalf("existing authorized_keys modified when invalid key batch failed")
	}

	// Chown failure must leave existing authorized_keys untouched and clean up temp files.
	origChown := mgr.Chown
	mgr.Chown = func(path string, uid, gid int) error {
		if strings.Contains(filepath.Base(path), ".authorized_keys-") {
			return errors.New("simulated chown failure")
		}
		return nil
	}
	if _, err := mgr.SyncAuthorizedKeys(homeDir, 2001, 2001, []string{edLine}); err == nil {
		t.Fatalf("expected SyncAuthorizedKeys to fail on chown error")
	}
	mgr.Chown = origChown
	afterChownErr, err := os.ReadFile(authKeysPath)
	if err != nil {
		t.Fatalf("read authorized_keys after chown failure: %v", err)
	}
	if !bytes.Equal(afterChownErr, content) {
		t.Fatalf("existing authorized_keys changed on chown failure")
	}

	// Empty key slice revokes all keys cleanly while keeping 0600 mode.
	revoked, err := mgr.SyncAuthorizedKeys(homeDir, 2001, 2001, nil)
	if err != nil {
		t.Fatalf("SyncAuthorizedKeys(nil): %v", err)
	}
	if len(revoked) != 0 {
		t.Fatalf("expected 0 keys after revoke, got %d", len(revoked))
	}
	emptyData, err := os.ReadFile(authKeysPath)
	if err != nil {
		t.Fatalf("read empty authorized_keys: %v", err)
	}
	if len(emptyData) != 0 {
		t.Fatalf("expected empty authorized_keys after revoke, got %q", string(emptyData))
	}

	// Symlink defense: refuse symlinked authorized_keys.
	symlinkHome := t.TempDir()
	symlinkSSHDir := filepath.Join(symlinkHome, ".ssh")
	if err := os.MkdirAll(symlinkSSHDir, 0o700); err != nil {
		t.Fatalf("mkdir symlink .ssh: %v", err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(symlinkSSHDir, "authorized_keys")); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, err := mgr.SyncAuthorizedKeys(symlinkHome, 2001, 2001, []string{edLine}); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("SyncAuthorizedKeys on symlink = %v, want ErrInvalidPath", err)
	}

	// Verify useradd / usermod argv-only invocation.
	err = mgr.EnsureSystemUser(context.Background(), SystemUserSpec{
		Username: "app_a1b2c3d4",
		UID:      2001,
		GID:      2001,
		HomeDir:  "/srv/apps/app_a1b2c3d4",
		Shell:    "/usr/sbin/nologin",
		Comment:  "App a1b2c3d4",
	})
	if err != nil {
		t.Fatalf("EnsureSystemUser: %v", err)
	}
	err = mgr.UpdateSystemUser(context.Background(), SystemUserSpec{
		Username: "app_a1b2c3d4",
		HomeDir:  "/srv/apps/app_a1b2c3d4",
		Shell:    "/bin/bash",
		Locked:   true,
	})
	if err != nil {
		t.Fatalf("UpdateSystemUser: %v", err)
	}
	calls := runner.snapshot()
	if len(calls) != 2 || calls[0].Binary != "useradd" || calls[1].Binary != "usermod" {
		t.Fatalf("unexpected useradd/usermod calls: %+v", calls)
	}
	if calls[0].Args[len(calls[0].Args)-2] != "--" || calls[0].Args[len(calls[0].Args)-1] != "app_a1b2c3d4" {
		t.Errorf("useradd missing '-- username' guard: %v", calls[0].Args)
	}
	if err := mgr.EnsureSystemUser(context.Background(), SystemUserSpec{
		Username: "app_a1b2c3d4",
		HomeDir:  "/srv/apps/app_a1b2c3d4",
		Shell:    "/bin/bash -c id",
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("EnsureSystemUser with injected shell = %v, want ErrInvalidConfig", err)
	}
}

func TestProFTPDManagerAuthUserFileTLSReadOnlyAndRollback(t *testing.T) {
	pwHash, err := HashFTPPasswordWithCost("SuperSecretFTPP@ss1", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("HashFTPPasswordWithCost: %v", err)
	}
	if !VerifyFTPPassword(pwHash, "SuperSecretFTPP@ss1") {
		t.Fatalf("VerifyFTPPassword returned false for matching password")
	}
	if VerifyFTPPassword(pwHash, "WrongPassword1") {
		t.Fatalf("VerifyFTPPassword returned true for wrong password")
	}

	// Valid SHA-512-crypt hash format should also be accepted.
	sha512Hash := "$6$rounds=5000$saltsaltsalt1234$" + strings.Repeat("a", 86)
	if err := ValidatePasswordHash(sha512Hash); err != nil {
		t.Fatalf("ValidatePasswordHash(sha512) failed: %v", err)
	}
	// Plaintext and weak hashes must be rejected.
	for _, badHash := range []string{"", "plaintextpassword", "$1$md5salt$abcdef", pwHash + ":extra"} {
		if err := ValidatePasswordHash(badHash); !errors.Is(err, ErrInvalidPassword) {
			t.Errorf("ValidatePasswordHash(%q) = %v, want ErrInvalidPassword", badHash, err)
		}
	}

	tmpDir := t.TempDir()
	runner := &fakeRunner{}
	mgr := NewProFTPDManager(runner)
	mgr.AuthUserFilePath = filepath.Join(tmpDir, "proftpd", "ftpd.passwd")
	mgr.ConfigPath = filepath.Join(tmpDir, "conf.d", "50-hosting-panel-ftp.conf")

	users := []FTPUserConfig{
		{
			Username:     "ftp_reader",
			PasswordHash: sha512Hash,
			AppUser:      "app_a1b2c3d4",
			UID:          2001,
			GID:          2001,
			AppRoot:      "/srv/apps/app_a1b2c3d4",
			Subdir:       "public/assets",
			ReadOnly:     true,
		},
		{
			Username:     "ftp_deploy",
			PasswordHash: pwHash,
			AppUser:      "app_a1b2c3d4",
			UID:          2001,
			GID:          2001,
			AppRoot:      "/srv/apps/app_a1b2c3d4",
			Subdir:       "",
			ReadOnly:     false,
			AllowedCIDRs: []string{"203.0.113.10/32"},
		},
	}

	passwdA, err := mgr.RenderAuthUserFile(users)
	if err != nil {
		t.Fatalf("RenderAuthUserFile: %v", err)
	}
	passwdB, err := mgr.RenderAuthUserFile([]FTPUserConfig{users[1], users[0]})
	if err != nil {
		t.Fatalf("RenderAuthUserFile reversed: %v", err)
	}
	if passwdA != passwdB {
		t.Fatalf("AuthUserFile is not deterministic:\n%s\nvs\n%s", passwdA, passwdB)
	}
	if strings.Contains(passwdA, "SuperSecretFTPP@ss1") {
		t.Fatalf("AuthUserFile must never contain plaintext password")
	}

	lines := strings.Split(strings.TrimSpace(passwdA), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines in ftpd.passwd, got %d: %q", len(lines), passwdA)
	}
	if lines[0] != fmt.Sprintf("ftp_deploy:%s:2001:2001:app_a1b2c3d4:/srv/apps/app_a1b2c3d4:/usr/sbin/nologin", pwHash) {
		t.Errorf("unexpected line[0]: %s", lines[0])
	}
	if lines[1] != fmt.Sprintf("ftp_reader:%s:2001:2001:app_a1b2c3d4:/srv/apps/app_a1b2c3d4/public/assets:/usr/sbin/nologin", sha512Hash) {
		t.Errorf("unexpected line[1]: %s", lines[1])
	}

	// UID 0 and path traversal in Subdir must be rejected.
	if _, err := mgr.RenderAuthUserFile([]FTPUserConfig{
		{Username: "ftp_bad", PasswordHash: pwHash, UID: 0, GID: 2001, AppRoot: "/srv/apps/a"},
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("expected ErrInvalidConfig for UID=0, got %v", err)
	}
	if _, err := mgr.RenderAuthUserFile([]FTPUserConfig{
		{Username: "ftp_bad", PasswordHash: pwHash, UID: 2001, GID: 2001, AppRoot: "/srv/apps/a", Subdir: "../../etc"},
	}); !errors.Is(err, ErrInvalidSubpath) {
		t.Errorf("expected ErrInvalidSubpath for traversal Subdir, got %v", err)
	}

	conf, err := mgr.RenderConfig(users)
	if err != nil {
		t.Fatalf("RenderConfig: %v", err)
	}
	for _, want := range []string{
		"AuthOrder mod_auth_file.c\n",
		"AuthUserFile " + mgr.AuthUserFilePath + "\n",
		"DefaultRoot ~\n",
		"PassivePorts 49152 65535\n",
		"TLSEngine on\n",
		"TLSProtocol TLSv1.2 TLSv1.3\n",
		"TLSRequired on\n",
		"<Directory /srv/apps/app_a1b2c3d4/public/assets>\n    <Limit WRITE>\n        DenyUser ftp_reader\n    </Limit>\n</Directory>\n",
		"<IfUser ftp_deploy>\n    <Limit LOGIN>\n        Order allow,deny\n        Allow from 203.0.113.10/32\n        Deny from all\n    </Limit>\n</IfUser>\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("ProFTPD config missing %q\nFull config:\n%s", want, conf)
		}
	}

	// Successful Apply writes 0600 ftpd.passwd, validates with proftpd -t -c, promotes, reloads.
	runner.handler = func(_ context.Context, binary string, args ...string) ([]byte, error) {
		if binary == "proftpd" && len(args) == 3 && args[0] == "-t" && args[1] == "-c" {
			return []byte("Syntax check complete."), nil
		}
		if binary == "systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == "proftpd" {
			return nil, nil
		}
		return nil, fmt.Errorf("unexpected cmd: %s %v", binary, args)
	}
	if err := mgr.Apply(context.Background(), users); err != nil {
		t.Fatalf("ProFTPD Apply failed: %v", err)
	}
	pInfo, err := os.Stat(mgr.AuthUserFilePath)
	if err != nil {
		t.Fatalf("stat ftpd.passwd: %v", err)
	}
	if perm := pInfo.Mode().Perm(); perm != 0o600 {
		t.Errorf("ftpd.passwd mode = %04o, want 0600", perm)
	}

	// Validation failure discards staged files and keeps previous live files intact.
	var failedConfPath string
	runner.handler = func(_ context.Context, binary string, args ...string) ([]byte, error) {
		if binary == "proftpd" && len(args) == 3 && args[0] == "-t" && args[1] == "-c" {
			failedConfPath = args[2]
			return []byte("fatal: unknown configuration directive"), errors.New("exit status 1")
		}
		return nil, fmt.Errorf("unexpected reload on failed proftpd -t: %s %v", binary, args)
	}
	err = mgr.Apply(context.Background(), []FTPUserConfig{users[1]})
	if !errors.Is(err, ErrValidationFailed) {
		t.Fatalf("ProFTPD Apply on failed validation = %v, want ErrValidationFailed", err)
	}
	if _, err := os.Stat(failedConfPath); !os.IsNotExist(err) {
		t.Errorf("failed staged proftpd config %s was not discarded", failedConfPath)
	}
	// Verify zero leftover staged temp files in both passwd and conf directories.
	for _, dir := range []string{filepath.Dir(mgr.AuthUserFilePath), filepath.Dir(mgr.ConfigPath)} {
		entries, derr := os.ReadDir(dir)
		if derr != nil {
			t.Fatalf("readdir %s: %v", dir, derr)
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".tmp") {
				t.Errorf("leftover temp file %s in %s after failed proftpd -t", e.Name(), dir)
			}
		}
	}
	livePasswdAfter, err := os.ReadFile(mgr.AuthUserFilePath)
	if err != nil {
		t.Fatalf("read live ftpd.passwd after rollback: %v", err)
	}
	if string(livePasswdAfter) != passwdA {
		t.Fatalf("live ftpd.passwd was overwritten despite proftpd -t failure")
	}
}

func TestGenerateFileZillaXML(t *testing.T) {
	xmlOut, err := GenerateFileZillaXML("ftp.example.com", 21, "ftp_deploy", "ftpes", "/public/uploads")
	if err != nil {
		t.Fatalf("GenerateFileZillaXML(ftpes): %v", err)
	}
	if strings.Contains(strings.ToLower(xmlOut), "<pass") {
		t.Fatalf("FileZilla XML must NEVER embed <Pass> element:\n%s", xmlOut)
	}

	var parsed struct {
		XMLName xml.Name `xml:"FileZilla3"`
		Server  struct {
			Host      string `xml:"Host"`
			Port      int    `xml:"Port"`
			Protocol  int    `xml:"Protocol"`
			User      string `xml:"User"`
			Logontype int    `xml:"Logontype"`
			PasvMode  string `xml:"PasvMode"`
			RemoteDir string `xml:"RemoteDir"`
		} `xml:"Servers>Server"`
	}
	if err := xml.Unmarshal([]byte(xmlOut), &parsed); err != nil {
		t.Fatalf("xml.Unmarshal FileZilla output: %v\n%s", err, xmlOut)
	}
	if parsed.Server.Host != "ftp.example.com" || parsed.Server.Port != 21 || parsed.Server.Protocol != 4 ||
		parsed.Server.User != "ftp_deploy" || parsed.Server.Logontype != 2 ||
		parsed.Server.PasvMode != "MODE_PASSIVE" || parsed.Server.RemoteDir != "/public/uploads" {
		t.Fatalf("unexpected FileZilla XML fields: %+v", parsed.Server)
	}

	// SFTP protocol with default port 0 -> 22.
	sftpXML, err := GenerateFileZillaXML("ssh.example.com", 0, "app_sftp1", "sftp", "/site")
	if err != nil {
		t.Fatalf("GenerateFileZillaXML(sftp): %v", err)
	}
	if !strings.Contains(sftpXML, "<Protocol>1</Protocol>") || !strings.Contains(sftpXML, "<Port>22</Port>") {
		t.Errorf("unexpected SFTP FileZilla XML:\n%s", sftpXML)
	}

	// Insecure plain FTP and traversal remoteDir must be rejected.
	if _, err := GenerateFileZillaXML("ftp.example.com", 21, "ftp_deploy", "ftp", "/"); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("plain ftp should be rejected, got %v", err)
	}
	if _, err := GenerateFileZillaXML("ftp.example.com", 21, "ftp_deploy", "ftpes", "../etc"); !errors.Is(err, ErrInvalidSubpath) {
		t.Errorf("traversal remoteDir should be rejected, got %v", err)
	}
	if _, err := GenerateFileZillaXML("bad host<script>", 21, "ftp_deploy", "ftpes", "/"); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("malicious host should be rejected, got %v", err)
	}
}

func TestSessionParsersAndKickSession(t *testing.T) {
	ftpwhoSample := `standalone FTP daemon [1001], up for 3 hrs 12 min
10421 ftp_deploy [ 0m15s] idle
      client: 203.0.113.42 [203.0.113.42]
      server: 198.51.100.1:21 (ProFTPD)
      protocol: ftps
10422 ftp_reader [ 1m05s] ( 45%) RETR backup.tar.gz
      client: client.example.net [198.51.100.77]
      protocol: ftps
Service class                      -   2 users
`
	ftpSessions := ParseFTPWhoOutput([]byte(ftpwhoSample))
	if len(ftpSessions) != 2 {
		t.Fatalf("ParseFTPWhoOutput len = %d, want 2: %+v", len(ftpSessions), ftpSessions)
	}
	if ftpSessions[0].PID != 10421 || ftpSessions[0].Username != "ftp_deploy" || ftpSessions[0].RemoteIP != "203.0.113.42" || ftpSessions[0].State != "idle" {
		t.Errorf("unexpected ftpSessions[0]: %+v", ftpSessions[0])
	}
	if ftpSessions[1].PID != 10422 || ftpSessions[1].Username != "ftp_reader" || ftpSessions[1].RemoteIP != "198.51.100.77" || !strings.Contains(ftpSessions[1].State, "RETR") {
		t.Errorf("unexpected ftpSessions[1]: %+v", ftpSessions[1])
	}

	whoSample := `alice    pts/0        2026-12-30 08:10 00:01       12345 (203.0.113.10)
bob      pts/1        2026-12-30 08:12   .         12399 (198.51.100.20)
`
	whoSessions := ParseWhoOutput([]byte(whoSample))
	if len(whoSessions) != 2 {
		t.Fatalf("ParseWhoOutput len = %d, want 2", len(whoSessions))
	}
	if whoSessions[0].Username != "alice" || whoSessions[0].PID != 12345 || whoSessions[0].RemoteIP != "203.0.113.10" || whoSessions[0].TTY != "pts/0" {
		t.Errorf("unexpected whoSessions[0]: %+v", whoSessions[0])
	}

	ssSample := `State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port   Process
ESTAB   0       0       10.0.0.5:22          203.0.113.10:54321  users:(("sshd",pid=4321,fd=4))
ESTAB   0       0       [2001:db8::5]:21     [2001:db8::99]:51234 users:(("proftpd",pid=5678,fd=3))
ESTAB   0       0       [::ffff:10.0.0.5]:22 [::ffff:198.51.100.8]:60000 users:(("sshd",pid=7777,fd=5))
`
	ssSessions := ParseSSOutput([]byte(ssSample))
	if len(ssSessions) != 3 {
		t.Fatalf("ParseSSOutput len = %d, want 3: %+v", len(ssSessions), ssSessions)
	}
	if ssSessions[0].Protocol != "ssh" || ssSessions[0].PID != 4321 || ssSessions[0].RemoteIP != "203.0.113.10" {
		t.Errorf("unexpected ssSessions[0]: %+v", ssSessions[0])
	}
	if ssSessions[1].Protocol != "ftps" || ssSessions[1].PID != 5678 || ssSessions[1].RemoteIP != "2001:db8::99" {
		t.Errorf("unexpected ssSessions[1]: %+v", ssSessions[1])
	}
	if ssSessions[2].Protocol != "ssh" || ssSessions[2].PID != 7777 || ssSessions[2].RemoteIP != "198.51.100.8" {
		t.Errorf("unexpected IPv4-mapped ssSessions[2]: %+v", ssSessions[2])
	}

	// Test ListActiveSessions fallback from ftpwho -> ss, ListActiveSSHSessions, and KickSession safety.
	runner := &fakeRunner{
		handler: func(_ context.Context, binary string, args ...string) ([]byte, error) {
			switch binary {
			case "ftpwho":
				return nil, errors.New("ftpwho missing")
			case "who":
				return []byte(whoSample), nil
			case "ss":
				return []byte(ssSample), nil
			case "kill":
				if len(args) == 2 && args[0] == "-TERM" && args[1] == "5678" {
					return nil, nil
				}
				return nil, fmt.Errorf("unexpected kill args: %v", args)
			default:
				return nil, fmt.Errorf("unexpected binary: %s", binary)
			}
		},
	}
	mgr := NewProFTPDManager(runner)
	live, err := mgr.ListActiveSessions(context.Background())
	if err != nil {
		t.Fatalf("ListActiveSessions fallback: %v", err)
	}
	if len(live) != 1 || live[0].PID != 5678 || live[0].Protocol != "ftps" {
		t.Fatalf("unexpected fallback sessions: %+v", live)
	}
	sshLive, err := mgr.ListActiveSSHSessions(context.Background())
	if err != nil {
		t.Fatalf("ListActiveSSHSessions: %v", err)
	}
	if len(sshLive) != 2 || sshLive[0].Username != "alice" || sshLive[0].PID != 12345 {
		t.Fatalf("unexpected SSH sessions: %+v", sshLive)
	}

	if err := mgr.KickSession(context.Background(), 5678); err != nil {
		t.Fatalf("KickSession(5678): %v", err)
	}
	for _, forbiddenPID := range []int{-1, 0, 1, os.Getpid()} {
		if err := mgr.KickSession(context.Background(), forbiddenPID); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("KickSession(%d) = %v, want ErrInvalidConfig", forbiddenPID, err)
		}
	}
}

func TestPTYManagerLiveLinuxSessionResizeEnvAndZeroLeaks(t *testing.T) {
	// Set a secret env var in the parent process to verify it NEVER leaks into the PTY child.
	t.Setenv("HOSTING_PANEL_PARENT_SECRET", "top-secret-must-not-leak")

	// Stabilize baseline goroutine count.
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baselineGoroutines := runtime.NumGoroutine()

	workDir := t.TempDir()
	mgr := NewPTYManager()

	// Reject disallowed shell injection attempts.
	if _, err := mgr.Spawn(context.Background(), PTYSpawnRequest{
		Shell:   "/bin/sh -c id",
		WorkDir: workDir,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Spawn with shell concatenation = %v, want ErrInvalidConfig", err)
	}
	if _, err := mgr.Spawn(context.Background(), PTYSpawnRequest{
		Shell:   "/bin/sh",
		WorkDir: workDir,
		ExtraEnv: map[string]string{
			"LD_PRELOAD": "/tmp/evil.so",
		},
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Spawn with LD_PRELOAD override = %v, want ErrInvalidConfig", err)
	}

	sess, err := mgr.Spawn(context.Background(), PTYSpawnRequest{
		Shell:       "/bin/sh",
		WorkDir:     workDir,
		Username:    "app_ptytest",
		Cols:        80,
		Rows:        24,
		IdleTimeout: 10 * time.Second,
		ExtraEnv: map[string]string{
			"APP_ENV": "staging",
		},
	})
	if err != nil {
		t.Fatalf("PTYManager.Spawn(/bin/sh): %v", err)
	}
	pid := sess.PID()
	if pid <= 1 {
		t.Fatalf("expected valid child PID > 1, got %d", pid)
	}

	// Verify Resize updates the real kernel PTY window size.
	if err := mgr.Resize(sess.ID(), 132, 43); err != nil {
		_ = sess.Close()
		t.Fatalf("PTY Resize(132, 43): %v", err)
	}
	cols, rows, err := sess.WindowSize()
	if err != nil {
		_ = sess.Close()
		t.Fatalf("PTY WindowSize: %v", err)
	}
	if cols != 132 || rows != 43 {
		_ = sess.Close()
		t.Fatalf("PTY WindowSize = %dx%d, want 132x43", cols, rows)
	}

	// Stream PTY output asynchronously while writing commands.
	var outMu sync.Mutex
	var outBuf bytes.Buffer
	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, rerr := sess.Read(buf)
			if n > 0 {
				outMu.Lock()
				outBuf.Write(buf[:n])
				outMu.Unlock()
			}
			if rerr != nil {
				readDone <- rerr
				return
			}
		}
	}()

	// Send echo PTY_OK, verify restricted ENV + WorkDir, and spawn a stubborn background child
	// ignoring HUP/TERM in the process group to verify Close() escalates to SIGKILL on -pid.
	commands := "echo PTY_OK\npwd\nprintf 'SECRET=[%s] APP=[%s]\\n' \"$HOSTING_PANEL_PARENT_SECRET\" \"$APP_ENV\"\n(trap '' HUP TERM; sleep 60) &\n"
	if _, err := sess.Write([]byte(commands)); err != nil {
		_ = sess.Close()
		t.Fatalf("PTY Write: %v", err)
	}

	waitForSubstring := func(substr string, timeout time.Duration) string {
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			outMu.Lock()
			s := outBuf.String()
			outMu.Unlock()
			if strings.Contains(s, substr) {
				return s
			}
			time.Sleep(15 * time.Millisecond)
		}
		outMu.Lock()
		defer outMu.Unlock()
		return outBuf.String()
	}

	output := waitForSubstring("SECRET=[] APP=[staging]", 3*time.Second)
	if !strings.Contains(output, "PTY_OK") {
		_ = sess.Close()
		t.Fatalf("expected PTY_OK in output, got:\n%q", output)
	}
	if !strings.Contains(output, workDir) {
		_ = sess.Close()
		t.Fatalf("expected WorkDir %q in pwd output, got:\n%q", workDir, output)
	}
	if !strings.Contains(output, "SECRET=[] APP=[staging]") {
		_ = sess.Close()
		t.Fatalf("parent secret leaked or APP_ENV missing in output:\n%q", output)
	}

	// Give the background `sleep 60 &` a brief moment to fork, then close the session cleanly.
	time.Sleep(50 * time.Millisecond)
	if err := sess.Close(); err != nil {
		t.Fatalf("PTY Close: %v", err)
	}

	select {
	case rerr := <-readDone:
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			t.Fatalf("unexpected PTY reader error after Close: %v", rerr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("PTY reader goroutine did not exit after Close()")
	}

	// Verify the entire process group (-pid) is completely dead (ESRCH).
	if err := syscall.Kill(-pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("expected process group -%d to be dead (ESRCH), got: %v", pid, err)
	}

	// Verify session removed from manager.
	if active := mgr.List(); len(active) != 0 {
		t.Fatalf("expected 0 active PTY sessions after Close, got %d", len(active))
	}

	// Verify idle timeout enforcement unblocks an active Read() with ErrIdleTimeout and kills -pid.
	idleSess, err := mgr.Spawn(context.Background(), PTYSpawnRequest{
		Shell:       "/bin/sh",
		WorkDir:     workDir,
		IdleTimeout: 120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Spawn idle test session: %v", err)
	}
	idlePID := idleSess.PID()
	idleReadErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 256)
		for {
			_, rerr := idleSess.Read(buf)
			if rerr != nil {
				idleReadErr <- rerr
				return
			}
		}
	}()

	select {
	case rerr := <-idleReadErr:
		if !errors.Is(rerr, ErrIdleTimeout) {
			t.Fatalf("idle Read error = %v, want ErrIdleTimeout", rerr)
		}
	case <-time.After(3 * time.Second):
		_ = idleSess.Close()
		t.Fatalf("idle PTY Read() did not unblock on idle timeout")
	}
	select {
	case <-idleSess.Done():
	case <-time.After(3 * time.Second):
		_ = idleSess.Close()
		t.Fatalf("idle PTY session was not reaped within timeout")
	}
	if !errors.Is(idleSess.TerminationReason(), ErrIdleTimeout) {
		t.Fatalf("idle session TerminationReason = %v, want ErrIdleTimeout", idleSess.TerminationReason())
	}
	_ = idleSess.Close() // ensure watchdogDone exited completely
	if err := syscall.Kill(-idlePID, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("expected idle process group -%d to be dead (ESRCH), got: %v", idlePID, err)
	}

	// Verify concurrent Read/Write/Resize/Close under -race and context cancellation.
	cancelCtx, cancel := context.WithCancel(context.Background())
	raceSess, err := mgr.Spawn(cancelCtx, PTYSpawnRequest{
		Shell:       "/bin/sh",
		WorkDir:     workDir,
		IdleTimeout: 10 * time.Second,
	})
	if err != nil {
		cancel()
		t.Fatalf("Spawn race test session: %v", err)
	}
	var raceWG sync.WaitGroup
	raceWG.Add(3)
	go func() {
		defer raceWG.Done()
		buf := make([]byte, 512)
		for {
			if _, rerr := raceSess.Read(buf); rerr != nil {
				return
			}
		}
	}()
	go func() {
		defer raceWG.Done()
		for i := 0; i < 10; i++ {
			_ = raceSess.Resize(uint16(80+i), uint16(24+i))
			time.Sleep(2 * time.Millisecond)
		}
	}()
	go func() {
		defer raceWG.Done()
		for i := 0; i < 5; i++ {
			_, _ = raceSess.Write([]byte("echo hi\n"))
			time.Sleep(3 * time.Millisecond)
		}
	}()
	time.Sleep(15 * time.Millisecond)
	cancel()
	_ = raceSess.Close()
	raceWG.Wait()

	// Also verify /bin/bash --noprofile --norc works when /bin/bash exists.
	if _, err := os.Stat("/bin/bash"); err == nil {
		bashSess, err := mgr.Spawn(context.Background(), PTYSpawnRequest{
			Shell:       "/bin/bash",
			WorkDir:     workDir,
			IdleTimeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("Spawn /bin/bash: %v", err)
		}
		if _, err := bashSess.Write([]byte("echo BASH_PTY_OK\nexit\n")); err != nil {
			_ = bashSess.Close()
			t.Fatalf("Write to bash PTY: %v", err)
		}
		out, err := io.ReadAll(bashSess)
		if err != nil && !errors.Is(err, io.EOF) {
			_ = bashSess.Close()
			t.Fatalf("ReadAll bash PTY: %v", err)
		}
		if !strings.Contains(string(out), "BASH_PTY_OK") {
			_ = bashSess.Close()
			t.Fatalf("expected BASH_PTY_OK in bash output, got %q", string(out))
		}
		if err := bashSess.Close(); err != nil {
			t.Fatalf("Close bash PTY: %v", err)
		}
	}

	// Verify zero leaked goroutines after all sessions have closed.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baselineGoroutines {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baselineGoroutines {
		t.Fatalf("goroutine leak detected: baseline=%d, after=%d", baselineGoroutines, afterGoroutines)
	}
}

func TestPTYManagerSpawnInvalidRequests(t *testing.T) {
	mgr := NewPTYManager()
	mgr.MaxSessions = 1

	if _, err := mgr.Spawn(context.Background(), PTYSpawnRequest{
		WorkDir: "relative/path",
	}); !errors.Is(err, ErrInvalidPath) {
		t.Errorf("relative WorkDir err = %v, want ErrInvalidPath", err)
	}

	if _, err := mgr.Spawn(context.Background(), PTYSpawnRequest{
		WorkDir: filepath.Join(t.TempDir(), "does-not-exist"),
	}); err == nil {
		t.Errorf("non-existent WorkDir should fail")
	}

	workDir := t.TempDir()
	if _, err := mgr.Spawn(context.Background(), PTYSpawnRequest{
		WorkDir: workDir,
		Cols:    MaxPTYDimension + 1,
		Rows:    24,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("oversized Cols err = %v, want ErrInvalidConfig", err)
	}

	// Enforce MaxSessions limit.
	s1, err := mgr.Spawn(context.Background(), PTYSpawnRequest{
		SessionID:   "sess-1",
		Shell:       "/bin/sh",
		WorkDir:     workDir,
		IdleTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Spawn sess-1: %v", err)
	}
	defer func() { _ = mgr.CloseAll() }()

	if _, err := mgr.Spawn(context.Background(), PTYSpawnRequest{
		SessionID: "sess-2",
		Shell:     "/bin/sh",
		WorkDir:   workDir,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("exceeding MaxSessions err = %v, want ErrInvalidConfig", err)
	}

	if got, ok := mgr.Get("sess-1"); !ok || got.PID() != s1.PID() {
		t.Errorf("Get(sess-1) failed: ok=%v", ok)
	}
	if err := mgr.CloseSession("sess-1"); err != nil {
		t.Errorf("CloseSession(sess-1): %v", err)
	}
	if err := mgr.CloseSession("nonexistent"); !errors.Is(err, ErrSessionNotFound) {
		t.Errorf("CloseSession(nonexistent) = %v, want ErrSessionNotFound", err)
	}

	// Validate Resize bounds on closed session and invalid dims.
	if err := s1.Resize(0, 24); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("Resize(0, 24) = %v, want ErrInvalidConfig", err)
	}
	if err := s1.Resize(80, 24); !errors.Is(err, ErrSessionClosed) {
		t.Errorf("Resize on closed session = %v, want ErrSessionClosed", err)
	}
	_ = strconv.Itoa(s1.PID())
}

func TestBuildPTYCredentialFailClosedAsRoot(t *testing.T) {
	if _, err := buildPTYCredential(0, 0, 1001); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for root euid with uid=0, got %v", err)
	}
	if _, err := buildPTYCredential(0, 1001, 0); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for root euid with gid=0, got %v", err)
	}
	cred, err := buildPTYCredential(0, 1001, 1002)
	if err != nil {
		t.Fatalf("unexpected error for non-root target under root euid: %v", err)
	}
	if cred == nil || cred.Uid != 1001 || cred.Gid != 1002 {
		t.Fatalf("unexpected credential: %+v", cred)
	}
	if cred.NoSetGroups {
		t.Fatalf("NoSetGroups must be false when dropping privileges from root so supplementary groups are cleared")
	}
	if len(cred.Groups) != 1 || cred.Groups[0] != 1002 {
		t.Fatalf("expected Groups=[1002], got %v", cred.Groups)
	}
	// Unprivileged callers (e.g. unit tests) return nil credential without error.
	if c, err := buildPTYCredential(1000, 0, 0); err != nil || c != nil {
		t.Fatalf("expected (nil, nil) for non-root euid, got (%+v, %v)", c, err)
	}
}
