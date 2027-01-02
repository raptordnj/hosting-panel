package hosting

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
)

type recordedCmd struct {
	Binary string
	Args   []string
	Stdin  string
}

type mockCommandRunner struct {
	mu      sync.Mutex
	calls   []recordedCmd
	handler func(spec ops.CommandSpec, stdin string) (ops.CommandResult, error)
}

func (m *mockCommandRunner) Run(_ context.Context, spec ops.CommandSpec) (ops.CommandResult, error) {
	if err := ops.ValidateCommandSpec(spec); err != nil {
		return ops.CommandResult{}, err
	}
	var stdinStr string
	if spec.Stdin != nil {
		raw, err := io.ReadAll(spec.Stdin)
		if err != nil {
			return ops.CommandResult{}, err
		}
		stdinStr = string(raw)
	}
	argsCopy := make([]string, len(spec.Args))
	copy(argsCopy, spec.Args)

	m.mu.Lock()
	m.calls = append(m.calls, recordedCmd{
		Binary: spec.Binary,
		Args:   argsCopy,
		Stdin:  stdinStr,
	})
	handler := m.handler
	m.mu.Unlock()

	if handler != nil {
		return handler(spec, stdinStr)
	}
	return ops.CommandResult{}, nil
}

func (m *mockCommandRunner) snapshot() []recordedCmd {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]recordedCmd, len(m.calls))
	copy(out, m.calls)
	return out
}

func newTestManager(t *testing.T, runner ops.CommandRunner) (*Manager, string) {
	t.Helper()
	root := t.TempDir()
	passwdFile := filepath.Join(root, "etc", "passwd")
	groupFile := filepath.Join(root, "etc", "group")
	mountsFile := filepath.Join(root, "proc", "mounts")

	if err := os.MkdirAll(filepath.Dir(passwdFile), 0o755); err != nil {
		t.Fatalf("mkdir etc: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(mountsFile), 0o755); err != nil {
		t.Fatalf("mkdir proc: %v", err)
	}
	if err := os.WriteFile(passwdFile, []byte("root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"), 0o644); err != nil {
		t.Fatalf("write passwd: %v", err)
	}
	if err := os.WriteFile(groupFile, []byte("root:x:0:\nwww-data:x:33:\n"), 0o644); err != nil {
		t.Fatalf("write group: %v", err)
	}
	if err := os.WriteFile(mountsFile, []byte("/dev/sda1 / ext4 rw,relatime 0 0\n/dev/sdb1 /home ext4 rw,relatime,usrquota 0 0\n"), 0o644); err != nil {
		t.Fatalf("write mounts: %v", err)
	}

	mgr := NewManager(runner)
	mgr.HomeRoot = filepath.Join(root, "home")
	mgr.SocketRoot = filepath.Join(root, "run", "hoist-users")
	mgr.CageRoot = filepath.Join(root, "var", "lib", "hosting-panel", "cages")
	mgr.BackupRoot = filepath.Join(root, "var", "lib", "hosting-panel", "account-backups")
	mgr.SystemdDir = filepath.Join(root, "etc", "systemd", "system")
	mgr.NginxConfDir = filepath.Join(root, "etc", "nginx", "conf.d")
	mgr.NginxStagingDir = filepath.Join(root, "var", "lib", "hosting-panel", "nginx-staging")
	mgr.SuspendedPageDir = filepath.Join(root, "var", "lib", "hosting-panel", "suspended-pages")
	mgr.PHPFPMRoot = filepath.Join(root, "etc", "php")
	mgr.SecretsRoot = filepath.Join(root, "etc", "platform", "hosting-secrets")
	mgr.HtpasswdRoot = filepath.Join(root, "etc", "platform", "hosting-htpasswd")
	mgr.FirewallRulesPath = filepath.Join(root, "etc", "nftables.d", "hoist-user-isolation.nft")
	mgr.PasswdPath = passwdFile
	mgr.GroupPath = groupFile
	mgr.ProcMountsPath = mountsFile
	mgr.QuotaMount = "/home"
	mgr.SkipChown = true
	return mgr, root
}

// Required Test 1: /home/alice/ssl, logs, tmp, .ssh strictly 0700, public_html 0750,
// and backups dir strictly outside /home/alice at <BackupRoot>/alice (0700).
func TestEnsureUserHomeLayoutPermissions(t *testing.T) {
	mgr, _ := newTestManager(t, &mockCommandRunner{})

	type chownCall struct {
		path string
		uid  int
		gid  int
	}
	var chownCalls []chownCall
	mgr.SkipChown = false
	mgr.ChownFunc = func(path string, uid, gid int) error {
		chownCalls = append(chownCalls, chownCall{path: path, uid: uid, gid: gid})
		return nil
	}

	layout, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001)
	if err != nil {
		t.Fatalf("EnsureUserHomeLayout: %v", err)
	}

	expectMode := func(path string, want os.FileMode) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if !info.IsDir() {
			t.Fatalf("expected %s to be a directory", path)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode(%s) = %#o, want %#o", path, got, want)
		}
	}

	expectMode(layout.HomeDir, 0o711)
	expectMode(layout.PublicHTMLDir, 0o750)
	expectMode(layout.AppsDir, 0o700)
	expectMode(layout.SSLDir, 0o700)
	expectMode(layout.LogsDir, 0o700)
	expectMode(layout.TmpDir, 0o700)
	expectMode(layout.SSHDir, 0o700)
	expectMode(layout.SocketDir, 0o710)
	expectMode(layout.BackupDir, 0o700)

	// Verify backups dir lives strictly outside /home/alice and /home/alice/backups does NOT exist.
	wantBackupDir := filepath.Join(mgr.BackupRoot, "alice")
	if layout.BackupDir != wantBackupDir {
		t.Fatalf("BackupDir = %q, want %q", layout.BackupDir, wantBackupDir)
	}
	if strings.HasPrefix(filepath.Clean(layout.BackupDir), filepath.Clean(layout.HomeDir)+string(os.PathSeparator)) {
		t.Fatalf("BackupDir %q must never reside inside HomeDir %q", layout.BackupDir, layout.HomeDir)
	}
	if _, err := os.Stat(filepath.Join(layout.HomeDir, "backups")); !os.IsNotExist(err) {
		t.Fatalf("unexpected backups directory inside %s", layout.HomeDir)
	}

	// Verify ownership assignments: public_html and socket dir use www-data GID (33),
	// private dirs use 2001:2001, backup dir uses root 0:0.
	chownMap := make(map[string][2]int, len(chownCalls))
	for _, c := range chownCalls {
		chownMap[c.path] = [2]int{c.uid, c.gid}
	}
	if got := chownMap[layout.PublicHTMLDir]; got != [2]int{2001, 33} {
		t.Errorf("chown(public_html) = %v, want [2001 33]", got)
	}
	if got := chownMap[layout.SocketDir]; got != [2]int{2001, 33} {
		t.Errorf("chown(socket_dir) = %v, want [2001 33]", got)
	}
	for _, priv := range []string{layout.SSLDir, layout.LogsDir, layout.TmpDir, layout.SSHDir, layout.AppsDir} {
		if got := chownMap[priv]; got != [2]int{2001, 2001} {
			t.Errorf("chown(%s) = %v, want [2001 2001]", priv, got)
		}
	}
	if got := chownMap[layout.BackupDir]; got != [2]int{0, 0} {
		t.Errorf("chown(backup_dir) = %v, want [0 0]", got)
	}

	// Verify default production BackupRoot path matches spec verbatim.
	prodMgr := NewManager(&mockCommandRunner{})
	if got := prodMgr.UserBackupDir("alice"); got != "/var/lib/hosting-panel/account-backups/alice" {
		t.Errorf("production UserBackupDir = %q, want /var/lib/hosting-panel/account-backups/alice", got)
	}
}

// Required Test 2: virtualized /var/lib/hosting-panel/cages/alice/passwd contains
// root, www-data, alice and NOT sibling hosting user bob (2002).
func TestVirtualizedPasswdHidesSiblingHostingUsers(t *testing.T) {
	mgr, _ := newTestManager(t, &mockCommandRunner{})

	samplePasswd := strings.Join([]string{
		"root:x:0:0:root:/root:/bin/bash",
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
		"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
		"ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash",
		"alice:x:2001:2001:Hoist Account alice:/home/alice:/usr/local/bin/hoist-cage",
		"bob:x:2002:2002:Hoist Account bob:/home/bob:/usr/local/bin/hoist-cage",
		"",
	}, "\n")
	sampleGroup := strings.Join([]string{
		"root:x:0:",
		"www-data:x:33:bob",
		"alice:x:2001:",
		"bob:x:2002:",
		"",
	}, "\n")
	if err := os.WriteFile(mgr.PasswdPath, []byte(samplePasswd), 0o644); err != nil {
		t.Fatalf("write passwd: %v", err)
	}
	if err := os.WriteFile(mgr.GroupPath, []byte(sampleGroup), 0o644); err != nil {
		t.Fatalf("write group: %v", err)
	}

	cageDir, err := mgr.SyncUserCage("alice", 2001, 2001)
	if err != nil {
		t.Fatalf("SyncUserCage: %v", err)
	}

	passwdBytes, err := os.ReadFile(filepath.Join(cageDir, "passwd"))
	if err != nil {
		t.Fatalf("read virtualized passwd: %v", err)
	}
	passwdOut := string(passwdBytes)

	for _, want := range []string{"root:x:0:0:", "www-data:x:33:33:", "alice:x:2001:2001:"} {
		if !strings.Contains(passwdOut, want) {
			t.Errorf("virtualized passwd missing %q:\n%s", want, passwdOut)
		}
	}
	for _, forbidden := range []string{"bob:", ":2002:", "ubuntu:"} {
		if strings.Contains(passwdOut, forbidden) {
			t.Errorf("virtualized passwd leaked %q:\n%s", forbidden, passwdOut)
		}
	}

	groupBytes, err := os.ReadFile(filepath.Join(cageDir, "group"))
	if err != nil {
		t.Fatalf("read virtualized group: %v", err)
	}
	groupOut := string(groupBytes)
	if !strings.Contains(groupOut, "root:x:0:") || !strings.Contains(groupOut, "www-data:x:33:") || !strings.Contains(groupOut, "alice:x:2001:") {
		t.Errorf("virtualized group missing expected entries:\n%s", groupOut)
	}
	if strings.Contains(groupOut, "bob") || strings.Contains(groupOut, ":2002:") {
		t.Errorf("virtualized group leaked sibling hosting user bob:\n%s", groupOut)
	}
}

// Required Test 3: hoist-user-alice.slice sets Slice=hoist-reseller-acme.slice,
// CPUQuota=100%, MemoryHigh=870M, MemoryMax=1024M, TasksMax=64, OOMPolicy=kill.
func TestCgroupSliceHierarchyRendersLVELimits(t *testing.T) {
	runner := &mockCommandRunner{}
	mgr, _ := newTestManager(t, runner)

	limits := &agentv1.HostingSliceLimits{
		ResellerUsername:      "acme",
		CpuMillicores:         1000,
		MemoryMb:              1024,
		MemoryHighMb:          0, // derives 85% -> 870M
		IoMbps:                50,
		MaxProcesses:          64,
		ResellerCpuMillicores: 4000,
		ResellerMemoryMb:      8192,
	}

	userSlice, resellerSlice, err := mgr.ApplyUserSlices(context.Background(), "alice", limits)
	if err != nil {
		t.Fatalf("ApplyUserSlices: %v", err)
	}
	if userSlice != "hoist-user-alice.slice" {
		t.Fatalf("userSlice = %q, want hoist-user-alice.slice", userSlice)
	}
	if resellerSlice != "hoist-reseller-acme.slice" {
		t.Fatalf("resellerSlice = %q, want hoist-reseller-acme.slice", resellerSlice)
	}

	// Verify hoist-hosting.slice exists.
	rootSliceRaw, err := os.ReadFile(filepath.Join(mgr.SystemdDir, "hoist-hosting.slice"))
	if err != nil {
		t.Fatalf("read hoist-hosting.slice: %v", err)
	}
	if !strings.Contains(string(rootSliceRaw), "CPUAccounting=true") {
		t.Errorf("hoist-hosting.slice missing CPUAccounting=true:\n%s", rootSliceRaw)
	}

	// Verify reseller slice hierarchy and aggregate limits.
	resellerRaw, err := os.ReadFile(filepath.Join(mgr.SystemdDir, "hoist-reseller-acme.slice"))
	if err != nil {
		t.Fatalf("read reseller slice: %v", err)
	}
	resellerContent := string(resellerRaw)
	for _, line := range []string{
		"Slice=hoist-hosting.slice",
		"CPUQuota=400%",
		"MemoryMax=8192M",
	} {
		if !strings.Contains(resellerContent, line) {
			t.Errorf("hoist-reseller-acme.slice missing %q:\n%s", line, resellerContent)
		}
	}

	// Verify user slice LVE directives verbatim.
	userRaw, err := os.ReadFile(filepath.Join(mgr.SystemdDir, "hoist-user-alice.slice"))
	if err != nil {
		t.Fatalf("read user slice: %v", err)
	}
	userContent := string(userRaw)
	for _, line := range []string{
		"Slice=hoist-reseller-acme.slice",
		"CPUAccounting=true",
		"MemoryAccounting=true",
		"IOAccounting=true",
		"TasksAccounting=true",
		"CPUQuota=100%",
		"MemoryHigh=870M",
		"MemoryMax=1024M",
		"IOReadBandwidthMax=/ 50M",
		"IOWriteBandwidthMax=/ 50M",
		"TasksMax=64",
		"OOMPolicy=kill",
	} {
		if !strings.Contains(userContent, line) {
			t.Errorf("hoist-user-alice.slice missing %q:\n%s", line, userContent)
		}
	}

	// Verify systemctl daemon-reload executed via argv.
	calls := runner.snapshot()
	if len(calls) != 1 || calls[0].Binary != "systemctl" || !reflect.DeepEqual(calls[0].Args, []string{"daemon-reload"}) {
		t.Fatalf("unexpected systemctl calls: %+v", calls)
	}

	// Verify root-owned user (no reseller) attaches directly under hoist-hosting.slice.
	rootOwnedContent, err := RenderUserSlice("charlie", &agentv1.HostingSliceLimits{
		CpuMillicores: 500,
		MemoryMb:      512,
		IoMbps:        25,
		MaxProcesses:  32,
	})
	if err != nil {
		t.Fatalf("RenderUserSlice root-owned: %v", err)
	}
	if !strings.Contains(rootOwnedContent, "Slice=hoist-hosting.slice") {
		t.Errorf("root-owned user slice must attach to hoist-hosting.slice:\n%s", rootOwnedContent)
	}
}

// Required Test 4: rendered nft ruleset rejects meta skuid 2000-60000 to 8080-8090,
// 16379, 16380, 169.254.169.254, and permits only uid 2001 + www-data to alice's port 10421.
func TestNftablesLoopbackRulesBlockControlPlaneAndCrossUID(t *testing.T) {
	runner := &mockCommandRunner{}
	mgr, _ := newTestManager(t, runner)

	req := &agentv1.SyncLoopbackFirewallRequest{
		UidRangeMin:               2000,
		UidRangeMax:               60000,
		BlockedControlPlanePorts:  []int32{8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089, 8090, 16379, 16380},
		AllowedSharedServicePorts: []int32{5432, 3306, 6379},
		PortBindings: []*agentv1.LoopbackPortBinding{
			{Uid: 2001, Username: "alice", Port: 10421, DomainId: "dom_1"},
		},
		BlockCloudMetadata: true,
		NginxUid:           33,
	}

	ruleset, rulesCount, err := mgr.RenderLoopbackFirewallRules(req)
	if err != nil {
		t.Fatalf("RenderLoopbackFirewallRules: %v", err)
	}
	if rulesCount < 8 {
		t.Fatalf("expected at least 8 nft rules, got %d", rulesCount)
	}

	requiredSnippets := []string{
		"table inet hoist_user_isolation",
		"type filter hook output priority 0; policy accept;",
		"meta skuid 2000-60000 ip daddr 169.254.169.254 drop",
		"meta skuid 2000-60000 ip daddr 127.0.0.0/8 tcp dport { 8080-8090, 16379, 16380 } reject with tcp reset",
		"meta skuid 2000-60000 ip6 daddr ::1 tcp dport { 8080-8090, 16379, 16380 } reject with tcp reset",
		"meta skuid 2000-60000 ip daddr 127.0.0.0/8 tcp dport { 3306, 5432, 6379 } accept",
		"meta skuid { 33, 2001 } ip daddr 127.0.0.0/8 tcp dport 10421 accept",
		"meta skuid { 33, 2001 } ip6 daddr ::1 tcp dport 10421 accept",
		"meta skuid 2000-60000 ip daddr 127.0.0.0/8 tcp dport 10000-60000 reject with tcp reset",
		"meta skuid 2000-60000 ip6 daddr ::1 tcp dport 10000-60000 reject with tcp reset",
	}
	for _, want := range requiredSnippets {
		if !strings.Contains(ruleset, want) {
			t.Errorf("nft ruleset missing %q:\n%s", want, ruleset)
		}
	}

	// Ensure alice's allow rule appears BEFORE the cross-UID 10000-60000 reject rule.
	allowIdx := strings.Index(ruleset, "tcp dport 10421 accept")
	rejectIdx := strings.Index(ruleset, "tcp dport 10000-60000 reject")
	if allowIdx < 0 || rejectIdx < 0 || allowIdx >= rejectIdx {
		t.Fatalf("expected port 10421 allow rule (idx=%d) before 10000-60000 reject rule (idx=%d)", allowIdx, rejectIdx)
	}

	// Ensure SyncLoopbackFirewall applies atomically via `nft -f -` stdin and writes persisted file.
	resp, err := mgr.SyncLoopbackFirewall(context.Background(), req)
	if err != nil {
		t.Fatalf("SyncLoopbackFirewall: %v", err)
	}
	if resp.GetTableName() != "inet hoist_user_isolation" || !resp.GetApplied() || len(resp.GetRulesetSha256()) != 64 {
		t.Fatalf("unexpected SyncLoopbackFirewallResponse: %+v", resp)
	}

	calls := runner.snapshot()
	if len(calls) != 1 || calls[0].Binary != "nft" || !reflect.DeepEqual(calls[0].Args, []string{"-f", "-"}) {
		t.Fatalf("unexpected nft invocation: %+v", calls)
	}
	if calls[0].Stdin != ruleset {
		t.Errorf("nft stdin did not match rendered ruleset")
	}
	persisted, err := os.ReadFile(mgr.FirewallRulesPath)
	if err != nil {
		t.Fatalf("read persisted nft ruleset: %v", err)
	}
	if string(persisted) != ruleset {
		t.Errorf("persisted nft ruleset mismatch")
	}
}

// Required Test 5: exact setquota -u argv (90% soft / 100% hard bytes & inodes)
// and graceful fallback when usrquota is absent.
func TestSetQuotaAndFallback(t *testing.T) {
	t.Run("active usrquota executes exact setquota argv", func(t *testing.T) {
		runner := &mockCommandRunner{}
		mgr, _ := newTestManager(t, runner)

		// 10 GiB = 10485760 KiB hard, 90% = 9437184 KiB soft; 250000 inodes hard, 90% = 225000 soft.
		active, err := mgr.ApplyUserQuota(context.Background(), "alice", &agentv1.HostingQuotaLimits{
			DiskQuotaBytes: 10 * 1024 * 1024 * 1024,
			MaxInodes:      250000,
		})
		if err != nil {
			t.Fatalf("ApplyUserQuota: %v", err)
		}
		if !active {
			t.Fatalf("expected kernel usrquota to be active")
		}

		calls := runner.snapshot()
		wantArgs := []string{"-u", "alice", "9437184", "10485760", "225000", "250000", "/home"}
		if len(calls) != 1 || calls[0].Binary != "setquota" || !reflect.DeepEqual(calls[0].Args, wantArgs) {
			t.Fatalf("setquota call = %+v, want binary=setquota args=%v", calls, wantArgs)
		}
	})

	t.Run("absent usrquota degrades gracefully without error", func(t *testing.T) {
		runner := &mockCommandRunner{}
		mgr, _ := newTestManager(t, runner)
		// Overwrite /proc/mounts without usrquota option.
		if err := os.WriteFile(mgr.ProcMountsPath, []byte("/dev/sda1 / ext4 rw,relatime 0 0\n"), 0o644); err != nil {
			t.Fatalf("write mounts: %v", err)
		}

		active, err := mgr.ApplyUserQuota(context.Background(), "alice", &agentv1.HostingQuotaLimits{
			DiskQuotaBytes: 5 * 1024 * 1024 * 1024,
			MaxInodes:      100000,
		})
		if err != nil {
			t.Fatalf("expected graceful fallback without error, got: %v", err)
		}
		if active {
			t.Fatalf("expected kernel_usrquota_active=false when usrquota is absent")
		}
		if calls := runner.snapshot(); len(calls) != 0 {
			t.Fatalf("expected zero setquota calls when mount lacks usrquota, got: %+v", calls)
		}
	})

	t.Run("setquota quota-not-enabled error falls back gracefully", func(t *testing.T) {
		runner := &mockCommandRunner{
			handler: func(spec ops.CommandSpec, _ string) (ops.CommandResult, error) {
				return ops.CommandResult{
					ExitCode: 1,
					Stderr:   "setquota: Mountpoint (or device) /home not found or has no quota enabled.",
				}, &ops.CommandError{
					Binary:   spec.Binary,
					ExitCode: 1,
					Stderr:   "setquota: Mountpoint (or device) /home not found or has no quota enabled.",
					Err:      errors.New("exit status 1"),
				}
			},
		}
		mgr, _ := newTestManager(t, runner)

		active, err := mgr.ApplyUserQuota(context.Background(), "alice", &agentv1.HostingQuotaLimits{
			DiskQuotaBytes: 1024 * 1024 * 1024,
			MaxInodes:      50000,
		})
		if err != nil {
			t.Fatalf("expected graceful fallback on quota-not-enabled stderr, got: %v", err)
		}
		if active {
			t.Fatalf("expected kernel_usrquota_active=false on fallback")
		}
	})
}

func TestBuildHoistCageArgv(t *testing.T) {
	mgr, _ := newTestManager(t, &mockCommandRunner{})

	argv, err := mgr.BuildHoistCageArgv("alice", filepath.Join(mgr.HomeRoot, "alice", "public_html"), []string{"/usr/bin/php", "artisan", "schedule:run"})
	if err != nil {
		t.Fatalf("BuildHoistCageArgv: %v", err)
	}

	joined := strings.Join(argv, " ")
	for _, want := range []string{
		"--unshare-user-try",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--die-with-parent",
		"--new-session",
		"--tmpfs /home",
		"--bind " + filepath.Join(mgr.HomeRoot, "alice") + " " + filepath.Join(mgr.HomeRoot, "alice"),
		"--bind " + filepath.Join(mgr.HomeRoot, "alice", "tmp") + " /tmp",
		"--bind " + filepath.Join(mgr.HomeRoot, "alice", "tmp") + " /var/tmp",
		"--ro-bind " + filepath.Join(mgr.CageRoot, "alice", "passwd") + " /etc/passwd",
		"--ro-bind " + filepath.Join(mgr.CageRoot, "alice", "group") + " /etc/group",
		"-- /usr/bin/php artisan schedule:run",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("bwrap argv missing %q:\n%s", want, joined)
		}
	}

	// Reject workdir escaping user home.
	if _, err := mgr.BuildHoistCageArgv("alice", "/etc", []string{"/bin/true"}); err == nil {
		t.Fatalf("expected error for workdir outside user home")
	}
	// Reject empty command.
	if _, err := mgr.BuildHoistCageArgv("alice", "", nil); err == nil {
		t.Fatalf("expected error for empty command argv")
	}
}

func TestProvisionUpdateSuspendTerminateLifecycle(t *testing.T) {
	runner := &mockCommandRunner{}
	mgr, _ := newTestManager(t, runner)
	ctx := context.Background()

	provResp, err := mgr.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
		AccountId:     "acct_alice",
		Username:      "alice",
		Uid:           2001,
		Gid:           2001,
		PrimaryDomain: "alice.example.com",
		PasswordHash:  "$6$rounds=5000$saltsalt$hashedvalue",
		ShellAccess:   agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_JAILED_SHELL,
		SliceLimits: &agentv1.HostingSliceLimits{
			ResellerUsername: "acme",
			CpuMillicores:    1000,
			MemoryMb:         1024,
			IoMbps:           50,
			MaxProcesses:     64,
		},
		QuotaLimits: &agentv1.HostingQuotaLimits{
			DiskQuotaBytes: 10 * 1024 * 1024 * 1024,
			MaxInodes:      250000,
		},
		EnableCage: true,
	})
	if err != nil {
		t.Fatalf("ProvisionHostingUser: %v", err)
	}
	if provResp.GetUid() != 2001 || provResp.GetUserSliceUnit() != "hoist-user-alice.slice" || provResp.GetResellerSliceUnit() != "hoist-reseller-acme.slice" || !provResp.GetKernelUsrquotaActive() {
		t.Fatalf("unexpected ProvisionHostingUserResponse: %+v", provResp)
	}

	// Ensure cage files were generated cleanly.
	if _, err := os.Stat(filepath.Join(provResp.GetCageDir(), "passwd")); err != nil {
		t.Fatalf("expected cage passwd file: %v", err)
	}

	// Verify chpasswd -e received password hash via stdin, never argv.
	var sawGroupadd, sawUseradd, sawChpasswd bool
	for _, c := range runner.snapshot() {
		if c.Binary == "sh" || c.Binary == "bash" {
			t.Fatalf("forbidden shell binary invoked: %+v", c)
		}
		switch c.Binary {
		case "groupadd":
			sawGroupadd = true
		case "useradd":
			sawUseradd = true
			for _, a := range c.Args {
				if strings.Contains(a, "hashedvalue") {
					t.Fatalf("password hash leaked into useradd argv: %v", c.Args)
				}
			}
		case "chpasswd":
			sawChpasswd = true
			if !reflect.DeepEqual(c.Args, []string{"-e"}) || !strings.HasPrefix(c.Stdin, "alice:$6$") {
				t.Fatalf("unexpected chpasswd invocation: %+v", c)
			}
		}
	}
	if !sawGroupadd || !sawUseradd || !sawChpasswd {
		t.Fatalf("expected groupadd=%v useradd=%v chpasswd=%v", sawGroupadd, sawUseradd, sawChpasswd)
	}

	// Update limits: raise CPU to 200% and disable shell.
	updResp, err := mgr.UpdateHostingUserLimits(ctx, &agentv1.UpdateHostingUserLimitsRequest{
		AccountId:   "acct_alice",
		Username:    "alice",
		Uid:         2001,
		ShellAccess: agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED,
		SliceLimits: &agentv1.HostingSliceLimits{
			ResellerUsername: "acme",
			CpuMillicores:    2000,
			MemoryMb:         2048,
			IoMbps:           100,
			MaxProcesses:     128,
		},
		QuotaLimits: &agentv1.HostingQuotaLimits{
			DiskQuotaBytes: 20 * 1024 * 1024 * 1024,
			MaxInodes:      500000,
		},
	})
	if err != nil {
		t.Fatalf("UpdateHostingUserLimits: %v", err)
	}
	if !updResp.GetSliceUpdated() || !updResp.GetQuotaUpdated() {
		t.Fatalf("unexpected UpdateHostingUserLimitsResponse: %+v", updResp)
	}

	// Suspend and unsuspend user.
	suspResp, err := mgr.SetHostingUserSuspended(ctx, &agentv1.SetHostingUserSuspendedRequest{
		AccountId:       "acct_alice",
		Username:        "alice",
		Uid:             2001,
		Suspended:       true,
		TemplateKind:    agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503,
		Domains:         []string{"alice.example.com"},
		LockShellAndFtp: true,
	})
	if err != nil {
		t.Fatalf("SetHostingUserSuspended(true): %v", err)
	}
	if !suspResp.GetSuspended() || !suspResp.GetUserLocked() || suspResp.GetUnitsAffected() < 1 {
		t.Fatalf("unexpected suspend response: %+v", suspResp)
	}

	unsuspResp, err := mgr.SetHostingUserSuspended(ctx, &agentv1.SetHostingUserSuspendedRequest{
		AccountId:       "acct_alice",
		Username:        "alice",
		Uid:             2001,
		Suspended:       false,
		LockShellAndFtp: true,
	})
	if err != nil {
		t.Fatalf("SetHostingUserSuspended(false): %v", err)
	}
	if unsuspResp.GetSuspended() || unsuspResp.GetUserLocked() {
		t.Fatalf("unexpected unsuspend response: %+v", unsuspResp)
	}

	// Terminate user and confirm home, cage, slice, and backups cleanup.
	termResp, err := mgr.TerminateHostingUser(ctx, &agentv1.TerminateHostingUserRequest{
		AccountId:     "acct_alice",
		Username:      "alice",
		Uid:           2001,
		RemoveHomeDir: true,
		RemoveBackups: true,
	})
	if err != nil {
		t.Fatalf("TerminateHostingUser: %v", err)
	}
	if !termResp.GetTerminated() || !termResp.GetHomeRemoved() || !termResp.GetCageRemoved() || termResp.GetUnitsRemoved() < 1 {
		t.Fatalf("unexpected TerminateHostingUserResponse: %+v", termResp)
	}
	if _, err := os.Stat(provResp.GetHomeDir()); !os.IsNotExist(err) {
		t.Errorf("expected home dir to be removed")
	}
	if _, err := os.Stat(provResp.GetCageDir()); !os.IsNotExist(err) {
		t.Errorf("expected cage dir to be removed")
	}
	if _, err := os.Stat(filepath.Join(mgr.SystemdDir, "hoist-user-alice.slice")); !os.IsNotExist(err) {
		t.Errorf("expected user slice file to be removed")
	}
	if _, err := os.Stat(provResp.GetBackupDir()); !os.IsNotExist(err) {
		t.Errorf("expected backup dir to be removed when RemoveBackups=true")
	}
}

func TestMeasureHostingUsageRepquotaAndFallback(t *testing.T) {
	t.Run("repquota active parses bytes and inodes", func(t *testing.T) {
		repquotaOut := strings.Join([]string{
			"*** Report for user quotas on device /dev/sdb1",
			"Block grace time: 7days; Inode grace time: 7days",
			"                        Space limits                File limits",
			"User            used    soft    hard  grace    used  soft  hard  grace",
			"----------------------------------------------------------------------",
			"root      -- 1234560       0       0              0 12345     0     0              0",
			"alice     --   10240 9437184 10485760          0   512 225000 250000          0",
			"",
		}, "\n")
		runner := &mockCommandRunner{
			handler: func(spec ops.CommandSpec, _ string) (ops.CommandResult, error) {
				if spec.Binary == "repquota" {
					return ops.CommandResult{Stdout: repquotaOut}, nil
				}
				return ops.CommandResult{}, nil
			},
		}
		mgr, _ := newTestManager(t, runner)
		if err := os.WriteFile(mgr.PasswdPath, []byte("root:x:0:0:root:/root:/bin/bash\nalice:x:2001:2001::/home/alice:/usr/sbin/nologin\n"), 0o644); err != nil {
			t.Fatalf("write passwd: %v", err)
		}
		// Seed a backup file outside /home/alice.
		backupDir := mgr.UserBackupDir("alice")
		if err := os.MkdirAll(backupDir, 0o700); err != nil {
			t.Fatalf("mkdir backupDir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(backupDir, "snap.tar.gz.enc"), make([]byte, 4096), 0o600); err != nil {
			t.Fatalf("write backup file: %v", err)
		}

		resp, err := mgr.MeasureHostingUsage(context.Background(), &agentv1.MeasureHostingUsageRequest{
			AccountId:      "acct_alice",
			Username:       "alice",
			BandwidthMonth: "2027-01",
			IncludeBackups: true,
		})
		if err != nil {
			t.Fatalf("MeasureHostingUsage: %v", err)
		}
		if len(resp.GetReports()) != 1 {
			t.Fatalf("expected 1 report, got %d", len(resp.GetReports()))
		}
		r := resp.GetReports()[0]
		if r.GetUid() != 2001 || r.GetFsDiskBytes() != 10240*1024 || r.GetInodesUsed() != 512 || r.GetBackupDiskBytes() != 4096 || !r.GetKernelUsrquotaActive() {
			t.Fatalf("unexpected usage report: %+v", r)
		}
	})

	t.Run("fallback walks home dir when usrquota is absent", func(t *testing.T) {
		mgr, _ := newTestManager(t, &mockCommandRunner{})
		if err := os.WriteFile(mgr.ProcMountsPath, []byte("/dev/sda1 / ext4 rw,relatime 0 0\n"), 0o644); err != nil {
			t.Fatalf("write mounts: %v", err)
		}
		layout, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001)
		if err != nil {
			t.Fatalf("EnsureUserHomeLayout: %v", err)
		}
		if err := os.WriteFile(filepath.Join(layout.PublicHTMLDir, "index.html"), make([]byte, 2048), 0o644); err != nil {
			t.Fatalf("write index.html: %v", err)
		}

		resp, err := mgr.MeasureHostingUsage(context.Background(), &agentv1.MeasureHostingUsageRequest{
			AccountId: "acct_alice",
			Username:  "alice",
		})
		if err != nil {
			t.Fatalf("MeasureHostingUsage fallback: %v", err)
		}
		if len(resp.GetReports()) != 1 {
			t.Fatalf("expected 1 report, got %d", len(resp.GetReports()))
		}
		r := resp.GetReports()[0]
		if r.GetKernelUsrquotaActive() {
			t.Errorf("expected KernelUsrquotaActive=false in fallback mode")
		}
		if r.GetFsDiskBytes() != 2048 {
			t.Errorf("FsDiskBytes = %d, want 2048", r.GetFsDiskBytes())
		}
		if r.GetInodesUsed() < 2 {
			t.Errorf("expected positive InodesUsed count in fallback mode, got %d", r.GetInodesUsed())
		}
	})

	t.Run("measure_all discovers hosting users from passwd", func(t *testing.T) {
		mgr, _ := newTestManager(t, &mockCommandRunner{})
		if err := os.WriteFile(mgr.ProcMountsPath, []byte("/dev/sda1 / ext4 rw,relatime 0 0\n"), 0o644); err != nil {
			t.Fatalf("write mounts: %v", err)
		}
		if err := os.WriteFile(mgr.PasswdPath, []byte(strings.Join([]string{
			"root:x:0:0:root:/root:/bin/bash",
			"alice:x:2001:2001::/home/alice:/usr/sbin/nologin",
			"bob:x:2002:2002::/home/bob:/usr/sbin/nologin",
			"",
		}, "\n")), 0o644); err != nil {
			t.Fatalf("write passwd: %v", err)
		}
		resp, err := mgr.MeasureHostingUsage(context.Background(), &agentv1.MeasureHostingUsageRequest{
			MeasureAll: true,
		})
		if err != nil {
			t.Fatalf("MeasureHostingUsage(MeasureAll): %v", err)
		}
		if len(resp.GetReports()) != 2 || resp.GetReports()[0].GetUsername() != "alice" || resp.GetReports()[1].GetUsername() != "bob" {
			t.Fatalf("unexpected MeasureAll reports: %+v", resp.GetReports())
		}
	})
}

func TestProvisionUIDConflictAndIdempotency(t *testing.T) {
	ctx := context.Background()

	t.Run("rejects UID owned by another user", func(t *testing.T) {
		runner := &mockCommandRunner{}
		mgr, _ := newTestManager(t, runner)
		if err := os.WriteFile(mgr.PasswdPath, []byte("root:x:0:0::/root:/bin/bash\nbob:x:2001:2001::/home/bob:/usr/sbin/nologin\n"), 0o644); err != nil {
			t.Fatalf("write passwd: %v", err)
		}
		_, err := mgr.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
			AccountId:     "acct_alice",
			Username:      "alice",
			Uid:           2001,
			Gid:           2001,
			PrimaryDomain: "alice.example.com",
			SliceLimits: &agentv1.HostingSliceLimits{
				CpuMillicores: 1000,
				MemoryMb:      1024,
				IoMbps:        50,
				MaxProcesses:  64,
			},
			QuotaLimits: &agentv1.HostingQuotaLimits{
				DiskQuotaBytes: 1024 * 1024 * 1024,
				MaxInodes:      50000,
			},
		})
		if !errors.Is(err, ErrUIDConflict) {
			t.Fatalf("expected ErrUIDConflict, got %v", err)
		}
	})

	t.Run("idempotent re-provision uses usermod instead of useradd", func(t *testing.T) {
		runner := &mockCommandRunner{}
		mgr, _ := newTestManager(t, runner)
		if err := os.WriteFile(mgr.PasswdPath, []byte("root:x:0:0::/root:/bin/bash\nalice:x:2001:2001::/home/alice:/usr/sbin/nologin\n"), 0o644); err != nil {
			t.Fatalf("write passwd: %v", err)
		}
		if err := os.WriteFile(mgr.GroupPath, []byte("root:x:0:\nwww-data:x:33:\nalice:x:2001:\n"), 0o644); err != nil {
			t.Fatalf("write group: %v", err)
		}
		_, err := mgr.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
			AccountId:     "acct_alice",
			Username:      "alice",
			Uid:           2001,
			Gid:           2001,
			PrimaryDomain: "alice.example.com",
			ShellAccess:   agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_JAILED_SHELL,
			SliceLimits: &agentv1.HostingSliceLimits{
				CpuMillicores: 1000,
				MemoryMb:      1024,
				IoMbps:        50,
				MaxProcesses:  64,
			},
			QuotaLimits: &agentv1.HostingQuotaLimits{
				DiskQuotaBytes: 1024 * 1024 * 1024,
				MaxInodes:      50000,
			},
		})
		if err != nil {
			t.Fatalf("idempotent ProvisionHostingUser: %v", err)
		}
		var sawUseradd, sawGroupadd, sawUsermod bool
		for _, c := range runner.snapshot() {
			switch c.Binary {
			case "useradd":
				sawUseradd = true
			case "groupadd":
				sawGroupadd = true
			case "usermod":
				sawUsermod = true
			}
		}
		if sawUseradd || sawGroupadd || !sawUsermod {
			t.Fatalf("expected usermod without useradd/groupadd on idempotent re-provision (useradd=%v groupadd=%v usermod=%v)", sawUseradd, sawGroupadd, sawUsermod)
		}
	})
}

func TestFirewallValidationRejectsControlPlaneAndPortConflicts(t *testing.T) {
	mgr, _ := newTestManager(t, &mockCommandRunner{})

	if _, _, err := mgr.RenderLoopbackFirewallRules(&agentv1.SyncLoopbackFirewallRequest{
		AllowedSharedServicePorts: []int32{16379},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for control-plane Valkey port 16379 in shared ports, got %v", err)
	}

	if _, _, err := mgr.RenderLoopbackFirewallRules(&agentv1.SyncLoopbackFirewallRequest{
		PortBindings: []*agentv1.LoopbackPortBinding{
			{Uid: 2001, Username: "alice", Port: 10421, DomainId: "dom_1"},
			{Uid: 2002, Username: "bob", Port: 10421, DomainId: "dom_2"},
		},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for cross-UID port binding conflict, got %v", err)
	}
}

func TestProbeUsrQuotaStackedRootMounts(t *testing.T) {
	mgr, _ := newTestManager(t, &mockCommandRunner{})

	// Typical Linux single-partition /proc/mounts where rootfs precedes the real ext4 root mount.
	stackedMounts := strings.Join([]string{
		"rootfs / rootfs rw 0 0",
		"/dev/sda1 / ext4 rw,relatime,usrquota 0 0",
		"",
	}, "\n")
	if err := os.WriteFile(mgr.ProcMountsPath, []byte(stackedMounts), 0o644); err != nil {
		t.Fatalf("write stacked mounts: %v", err)
	}

	active, err := mgr.ProbeUsrQuota("/home")
	if err != nil {
		t.Fatalf("ProbeUsrQuota(/home): %v", err)
	}
	if !active {
		t.Fatalf("expected ProbeUsrQuota(/home) = true when later / mount enables usrquota")
	}

	// Conversely, a later over-mount at the same mountpoint with noquota must win.
	overmountedNoQuota := strings.Join([]string{
		"/dev/sda1 /home ext4 rw,relatime,usrquota 0 0",
		"/dev/sdb1 /home/ ext4 rw,relatime,noquota 0 0",
		"",
	}, "\n")
	if err := os.WriteFile(mgr.ProcMountsPath, []byte(overmountedNoQuota), 0o644); err != nil {
		t.Fatalf("write overmounted mounts: %v", err)
	}

	active, err = mgr.ProbeUsrQuota("/home")
	if err != nil {
		t.Fatalf("ProbeUsrQuota(/home) overmount: %v", err)
	}
	if active {
		t.Fatalf("expected ProbeUsrQuota(/home) = false when later /home mount specifies noquota")
	}
}

func TestTerminateHostingUserUsesNumericUIDForIdempotentRetry(t *testing.T) {
	runner := &mockCommandRunner{
		handler: func(spec ops.CommandSpec, _ string) (ops.CommandResult, error) {
			switch spec.Binary {
			case "pkill":
				// Fail if username is passed instead of numeric UID, simulating procps-ng exit 2 on retry.
				if len(spec.Args) >= 3 && spec.Args[2] == "alice" {
					return ops.CommandResult{ExitCode: 2, Stderr: "pkill: invalid user name: alice"}, &ops.CommandError{
						Binary:   "pkill",
						ExitCode: 2,
						Stderr:   "pkill: invalid user name: alice",
						Err:      errors.New("exit status 2"),
					}
				}
				return ops.CommandResult{ExitCode: 1}, &ops.CommandError{
					Binary:   "pkill",
					ExitCode: 1,
					Err:      errors.New("exit status 1"),
				}
			case "userdel", "groupdel":
				return ops.CommandResult{ExitCode: 6}, &ops.CommandError{
					Binary:   spec.Binary,
					ExitCode: 6,
					Err:      errors.New("exit status 6"),
				}
			case "systemctl":
				if len(spec.Args) > 0 && spec.Args[0] == "stop" {
					return ops.CommandResult{ExitCode: 5}, &ops.CommandError{
						Binary:   "systemctl",
						ExitCode: 5,
						Err:      errors.New("exit status 5"),
					}
				}
			}
			return ops.CommandResult{}, nil
		},
	}
	mgr, _ := newTestManager(t, runner)

	resp, err := mgr.TerminateHostingUser(context.Background(), &agentv1.TerminateHostingUserRequest{
		AccountId:     "acct_alice",
		Username:      "alice",
		Uid:           2001,
		RemoveHomeDir: true,
	})
	if err != nil {
		t.Fatalf("TerminateHostingUser retry failed: %v", err)
	}
	if !resp.GetTerminated() {
		t.Fatalf("expected Terminated=true on idempotent retry")
	}

	var sawNumericPkill bool
	for _, c := range runner.snapshot() {
		if c.Binary == "pkill" && reflect.DeepEqual(c.Args, []string{"-KILL", "-u", "2001"}) {
			sawNumericPkill = true
		}
	}
	if !sawNumericPkill {
		t.Fatalf("expected pkill -KILL -u 2001, got calls: %+v", runner.snapshot())
	}
}

func TestUpdateHostingUserLimitsSyncsCageOnJailedShell(t *testing.T) {
	runner := &mockCommandRunner{}
	mgr, _ := newTestManager(t, runner)
	ctx := context.Background()

	// Provision initially with cage disabled and shell disabled.
	provResp, err := mgr.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
		AccountId:     "acct_alice",
		Username:      "alice",
		Uid:           2001,
		Gid:           2001,
		PrimaryDomain: "alice.example.com",
		ShellAccess:   agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED,
		SliceLimits: &agentv1.HostingSliceLimits{
			CpuMillicores: 1000,
			MemoryMb:      1024,
			IoMbps:        50,
			MaxProcesses:  64,
		},
		QuotaLimits: &agentv1.HostingQuotaLimits{
			DiskQuotaBytes: 1024 * 1024 * 1024,
			MaxInodes:      50000,
		},
		EnableCage: false,
	})
	if err != nil {
		t.Fatalf("ProvisionHostingUser: %v", err)
	}
	if provResp.GetCageDir() != "" {
		t.Fatalf("expected empty CageDir when EnableCage=false, got %q", provResp.GetCageDir())
	}
	cageDir := mgr.UserCageDir("alice")
	if _, err := os.Stat(filepath.Join(cageDir, "passwd")); !os.IsNotExist(err) {
		t.Fatalf("expected no cage passwd before enabling jailed shell")
	}

	// Upgrade to JAILED_SHELL: must materialize virtualized cage passwd/group.
	_, err = mgr.UpdateHostingUserLimits(ctx, &agentv1.UpdateHostingUserLimitsRequest{
		AccountId:   "acct_alice",
		Username:    "alice",
		Uid:         2001,
		ShellAccess: agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_JAILED_SHELL,
	})
	if err != nil {
		t.Fatalf("UpdateHostingUserLimits(JAILED_SHELL): %v", err)
	}

	passwdRaw, err := os.ReadFile(filepath.Join(cageDir, "passwd"))
	if err != nil {
		t.Fatalf("expected cage passwd to be created on JAILED_SHELL upgrade: %v", err)
	}
	if !strings.Contains(string(passwdRaw), "alice:x:2001:2001:") {
		t.Errorf("cage passwd missing alice entry:\n%s", passwdRaw)
	}
	if _, err := os.Stat(filepath.Join(cageDir, "group")); err != nil {
		t.Fatalf("expected cage group to be created on JAILED_SHELL upgrade: %v", err)
	}

	// Refresh test: add a new system account to /etc/passwd and update limits; existing cage must refresh.
	if err := os.WriteFile(mgr.PasswdPath, []byte(strings.Join([]string{
		"root:x:0:0:root:/root:/bin/bash",
		"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
		"sshd:x:110:65534::/run/sshd:/usr/sbin/nologin",
		"bob:x:2002:2002::/home/bob:/usr/sbin/nologin",
		"",
	}, "\n")), 0o644); err != nil {
		t.Fatalf("update passwd: %v", err)
	}

	_, err = mgr.UpdateHostingUserLimits(ctx, &agentv1.UpdateHostingUserLimitsRequest{
		AccountId:   "acct_alice",
		Username:    "alice",
		Uid:         2001,
		ShellAccess: agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED,
	})
	if err != nil {
		t.Fatalf("UpdateHostingUserLimits(refresh): %v", err)
	}
	refreshedRaw, err := os.ReadFile(filepath.Join(cageDir, "passwd"))
	if err != nil {
		t.Fatalf("read refreshed cage passwd: %v", err)
	}
	if !strings.Contains(string(refreshedRaw), "sshd:x:110:") || strings.Contains(string(refreshedRaw), "bob:") {
		t.Errorf("expected refreshed cage passwd to include sshd and exclude bob:\n%s", refreshedRaw)
	}
}

func TestSyncLoopbackFirewallPreservesLastKnownGoodFileWhenNftFails(t *testing.T) {
	runner := &mockCommandRunner{
		handler: func(spec ops.CommandSpec, _ string) (ops.CommandResult, error) {
			return ops.CommandResult{ExitCode: 1, Stderr: "nft: syntax error"}, &ops.CommandError{
				Binary:   spec.Binary,
				ExitCode: 1,
				Stderr:   "nft: syntax error",
				Err:      errors.New("exit status 1"),
			}
		},
	}
	mgr, _ := newTestManager(t, runner)

	lastKnownGood := "# last known good nft ruleset\n"
	if err := os.MkdirAll(filepath.Dir(mgr.FirewallRulesPath), 0o755); err != nil {
		t.Fatalf("mkdir nftables.d: %v", err)
	}
	if err := os.WriteFile(mgr.FirewallRulesPath, []byte(lastKnownGood), 0o640); err != nil {
		t.Fatalf("write last known good: %v", err)
	}

	_, err := mgr.SyncLoopbackFirewall(context.Background(), &agentv1.SyncLoopbackFirewallRequest{
		UidRangeMin:        2000,
		UidRangeMax:        60000,
		BlockCloudMetadata: true,
	})
	if err == nil {
		t.Fatalf("expected SyncLoopbackFirewall error when nft -f - fails")
	}

	after, readErr := os.ReadFile(mgr.FirewallRulesPath)
	if readErr != nil {
		t.Fatalf("read FirewallRulesPath after failure: %v", readErr)
	}
	if string(after) != lastKnownGood {
		t.Fatalf("FirewallRulesPath was overwritten before nft -f - succeeded: got %q, want %q", string(after), lastKnownGood)
	}
}

func TestSetHostingUserSuspendedExpiryAndExitCode5Tolerance(t *testing.T) {
	ctx := context.Background()

	t.Run("suspend expires account with usermod -L -e 1 and tolerates systemctl stop exit code 5", func(t *testing.T) {
		runner := &mockCommandRunner{
			handler: func(spec ops.CommandSpec, _ string) (ops.CommandResult, error) {
				if spec.Binary == "systemctl" && len(spec.Args) == 2 && spec.Args[0] == "stop" && spec.Args[1] == "hoist-user-alice.slice" {
					return ops.CommandResult{ExitCode: 5, Stderr: "Unit hoist-user-alice.slice not loaded."}, &ops.CommandError{
						Binary:   spec.Binary,
						ExitCode: 5,
						Stderr:   "Unit hoist-user-alice.slice not loaded.",
						Err:      errors.New("exit status 5"),
					}
				}
				return ops.CommandResult{}, nil
			},
		}
		mgr, _ := newTestManager(t, runner)

		resp, err := mgr.SetHostingUserSuspended(ctx, &agentv1.SetHostingUserSuspendedRequest{
			AccountId:       "acct_alice",
			Username:        "alice",
			Uid:             2001,
			Suspended:       true,
			TemplateKind:    agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503,
			LockShellAndFtp: true,
		})
		if err != nil {
			t.Fatalf("SetHostingUserSuspended(true) should tolerate systemctl stop exit code 5, got: %v", err)
		}
		if !resp.GetSuspended() || !resp.GetUserLocked() {
			t.Fatalf("unexpected suspend response: %+v", resp)
		}

		var sawUsermodLockExpire bool
		for _, c := range runner.snapshot() {
			if c.Binary == "usermod" && reflect.DeepEqual(c.Args, []string{"-L", "-e", "1", "--", "alice"}) {
				sawUsermodLockExpire = true
			}
		}
		if !sawUsermodLockExpire {
			t.Fatalf("expected usermod -L -e 1 -- alice, got calls: %+v", runner.snapshot())
		}
	})

	t.Run("unsuspend runs usermod -U -e empty and falls back to usermod -e empty on exit code 1", func(t *testing.T) {
		// Case 1: Normal account where usermod -U -e "" succeeds directly.
		runner1 := &mockCommandRunner{}
		mgr1, _ := newTestManager(t, runner1)
		resp1, err := mgr1.SetHostingUserSuspended(ctx, &agentv1.SetHostingUserSuspendedRequest{
			AccountId:       "acct_alice",
			Username:        "alice",
			Uid:             2001,
			Suspended:       false,
			LockShellAndFtp: true,
		})
		if err != nil {
			t.Fatalf("SetHostingUserSuspended(false): %v", err)
		}
		if resp1.GetSuspended() || resp1.GetUserLocked() {
			t.Fatalf("unexpected unsuspend response: %+v", resp1)
		}
		var sawUnlockUnexpire bool
		for _, c := range runner1.snapshot() {
			if c.Binary == "usermod" && reflect.DeepEqual(c.Args, []string{"-U", "-e", "", "--", "alice"}) {
				sawUnlockUnexpire = true
			}
		}
		if !sawUnlockUnexpire {
			t.Fatalf("expected usermod -U -e '' -- alice, got calls: %+v", runner1.snapshot())
		}

		// Case 2: Passwordless account where usermod -U returns exit code 1 -> falls back to usermod -e "" -- alice.
		runner2 := &mockCommandRunner{
			handler: func(spec ops.CommandSpec, _ string) (ops.CommandResult, error) {
				if spec.Binary == "usermod" && reflect.DeepEqual(spec.Args, []string{"-U", "-e", "", "--", "alice"}) {
					return ops.CommandResult{ExitCode: 1, Stderr: "usermod: unlocking the user's password would result in a passwordless account."}, &ops.CommandError{
						Binary:   spec.Binary,
						ExitCode: 1,
						Stderr:   "usermod: unlocking the user's password would result in a passwordless account.",
						Err:      errors.New("exit status 1"),
					}
				}
				return ops.CommandResult{}, nil
			},
		}
		mgr2, _ := newTestManager(t, runner2)
		if _, err := mgr2.SetHostingUserSuspended(ctx, &agentv1.SetHostingUserSuspendedRequest{
			AccountId:       "acct_alice",
			Username:        "alice",
			Uid:             2001,
			Suspended:       false,
			LockShellAndFtp: true,
		}); err != nil {
			t.Fatalf("unsuspend should tolerate usermod -U exit code 1 and clear expiry, got: %v", err)
		}
		var sawFallbackUnexpire bool
		for _, c := range runner2.snapshot() {
			if c.Binary == "usermod" && reflect.DeepEqual(c.Args, []string{"-e", "", "--", "alice"}) {
				sawFallbackUnexpire = true
			}
		}
		if !sawFallbackUnexpire {
			t.Fatalf("expected fallback usermod -e '' -- alice after exit code 1, got calls: %+v", runner2.snapshot())
		}
	})
}
