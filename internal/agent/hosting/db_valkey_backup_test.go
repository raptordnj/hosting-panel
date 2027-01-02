package hosting

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/sys/unix"
)

// Compile-time check that *Manager satisfies the complete 15-method HostingOps contract.
type hostingOpsContract interface {
	ProvisionHostingUser(ctx context.Context, req *agentv1.ProvisionHostingUserRequest) (*agentv1.ProvisionHostingUserResponse, error)
	UpdateHostingUserLimits(ctx context.Context, req *agentv1.UpdateHostingUserLimitsRequest) (*agentv1.UpdateHostingUserLimitsResponse, error)
	SetHostingUserSuspended(ctx context.Context, req *agentv1.SetHostingUserSuspendedRequest) (*agentv1.SetHostingUserSuspendedResponse, error)
	TerminateHostingUser(ctx context.Context, req *agentv1.TerminateHostingUserRequest) (*agentv1.TerminateHostingUserResponse, error)
	ApplyHostingDomainVhost(ctx context.Context, req *agentv1.ApplyHostingDomainVhostRequest) (*agentv1.ApplyHostingDomainVhostResponse, error)
	ProvisionUserDatabase(ctx context.Context, req *agentv1.ProvisionUserDatabaseRequest) (*agentv1.ProvisionUserDatabaseResponse, error)
	ProvisionValkeyACL(ctx context.Context, req *agentv1.ProvisionValkeyACLRequest) (*agentv1.ProvisionValkeyACLResponse, error)
	SyncLoopbackFirewall(ctx context.Context, req *agentv1.SyncLoopbackFirewallRequest) (*agentv1.SyncLoopbackFirewallResponse, error)
	MeasureHostingUsage(ctx context.Context, req *agentv1.MeasureHostingUsageRequest) (*agentv1.MeasureHostingUsageResponse, error)
	RunAccountBackup(ctx context.Context, req *agentv1.RunAccountBackupRequest) (*agentv1.RunAccountBackupResponse, error)
	RestoreAccountBackup(ctx context.Context, req *agentv1.RestoreAccountBackupRequest) (*agentv1.RestoreAccountBackupResponse, error)
	ManageHostingFTPAccount(ctx context.Context, req *agentv1.ManageHostingFTPAccountRequest) (*agentv1.ManageHostingFTPAccountResponse, error)
	ManageHostingCronJob(ctx context.Context, req *agentv1.ManageHostingCronJobRequest) (*agentv1.ManageHostingCronJobResponse, error)
	ManageHostingFiles(ctx context.Context, req *agentv1.ManageHostingFilesRequest) (*agentv1.ManageHostingFilesResponse, error)
	StreamAccountBackup(ctx context.Context, req *agentv1.StreamAccountBackupRequest, emit func(*agentv1.StreamAccountBackupChunk) error) error
}

var _ hostingOpsContract = (*Manager)(nil)

func TestValkeyACLCommandConfinement(t *testing.T) {
	t.Run("sets per-user ACL and saves without control-plane leakage", func(t *testing.T) {
		runner := &mockCommandRunner{}
		mgr, _ := newTestManager(t, runner)

		secret := "ValkeySecret99887766"
		resp, err := mgr.ProvisionValkeyACL(context.Background(), &agentv1.ProvisionValkeyACLRequest{
			AccountId: "acct_alice",
			Username:  "alice",
			Password:  secret,
			Enabled:   true,
			Host:      "127.0.0.1",
			Port:      6379,
		})
		if err != nil {
			t.Fatalf("ProvisionValkeyACL failed: %v", err)
		}
		if !resp.GetEnabled() || !resp.GetAclSaved() || resp.GetKeyPrefix() != "alice:" || resp.GetPort() != 6379 {
			t.Fatalf("unexpected ProvisionValkeyACLResponse: %+v", resp)
		}

		calls := runner.snapshot()
		if len(calls) != 2 {
			t.Fatalf("expected 2 valkey-cli invocations (ACL SETUSER + ACL SAVE), got %d: %+v", len(calls), calls)
		}
		if calls[0].Binary != "valkey-cli" || calls[1].Binary != "valkey-cli" {
			t.Fatalf("expected valkey-cli binary, got %q and %q", calls[0].Binary, calls[1].Binary)
		}

		wantSetArgs := []string{
			"-h", "127.0.0.1", "-p", "6379",
			"ACL", "SETUSER", "alice",
			"resetpass", "resetkeys", "resetchannels",
			"on", ">" + secret,
			"~alice:*", "&alice:*",
			"+@all", "-@admin", "-@dangerous", "-keys", "-flushdb", "-flushall",
		}
		if !slices.Equal(calls[0].Args, wantSetArgs) {
			t.Fatalf("ACL SETUSER args mismatch:\ngot:  %q\nwant: %q", calls[0].Args, wantSetArgs)
		}
		wantSaveArgs := []string{"-h", "127.0.0.1", "-p", "6379", "ACL", "SAVE"}
		if !slices.Equal(calls[1].Args, wantSaveArgs) {
			t.Fatalf("ACL SAVE args mismatch:\ngot:  %q\nwant: %q", calls[1].Args, wantSaveArgs)
		}
	})

	t.Run("defaults to --user hoist_admin when authenticating via ValkeyAdminPasswordFile", func(t *testing.T) {
		var capturedEnvs [][]string
		runner := &mockCommandRunner{
			handler: func(spec ops.CommandSpec, _ string) (ops.CommandResult, error) {
				capturedEnvs = append(capturedEnvs, append([]string(nil), spec.Env...))
				return ops.CommandResult{ExitCode: 0}, nil
			},
		}
		mgr, tmp := newTestManager(t, runner)
		passFile := filepath.Join(tmp, "valkey-tenant-admin.pass")
		const adminPass = "ProductionAdminValkeyPass!2027"
		if err := os.WriteFile(passFile, []byte(adminPass+"\n"), 0o600); err != nil {
			t.Fatalf("write pass file: %v", err)
		}
		// Rely on NewManager's default ValkeyAdminUser without manually setting it.
		mgr.ValkeyAdminPasswordFile = passFile

		secret := "ValkeyTenantSecret9988"
		if _, err := mgr.ProvisionValkeyACL(context.Background(), &agentv1.ProvisionValkeyACLRequest{
			AccountId: "acct_alice",
			Username:  "alice",
			Password:  secret,
			Enabled:   true,
			Host:      "127.0.0.1",
			Port:      6379,
		}); err != nil {
			t.Fatalf("ProvisionValkeyACL failed: %v", err)
		}

		calls := runner.snapshot()
		if len(calls) != 2 || len(capturedEnvs) != 2 {
			t.Fatalf("expected 2 valkey-cli invocations, got calls=%d envs=%d", len(calls), len(capturedEnvs))
		}
		wantPrefix := []string{"--no-auth-warning", "--user", DefaultValkeyAdminUser, "-h", "127.0.0.1", "-p", "6379"}
		for i, c := range calls {
			if len(c.Args) < len(wantPrefix) || !slices.Equal(c.Args[:len(wantPrefix)], wantPrefix) {
				t.Fatalf("call[%d] args prefix mismatch:\ngot:  %q\nwant: %q", i, c.Args, wantPrefix)
			}
			if !slices.Contains(capturedEnvs[i], "REDISCLI_AUTH="+adminPass) {
				t.Fatalf("call[%d] missing REDISCLI_AUTH env, got: %q", i, capturedEnvs[i])
			}
		}
	})

	t.Run("never exposes password in error messages", func(t *testing.T) {
		secret := "UltraSecretValkeyPass123!"
		adminSecret := "AdminRootValkeyPass987!"
		runner := &mockCommandRunner{
			handler: func(spec ops.CommandSpec, _ string) (ops.CommandResult, error) {
				return ops.CommandResult{}, &ops.CommandError{
					Binary:   spec.Binary,
					ExitCode: 1,
					Stderr:   "ERR Error in ACL SETUSER modifier '>" + secret + "' auth=" + adminSecret,
				}
			},
		}
		mgr, _ := newTestManager(t, runner)
		mgr.ValkeyAdminPassword = adminSecret

		_, err := mgr.ProvisionValkeyACL(context.Background(), &agentv1.ProvisionValkeyACLRequest{
			AccountId: "acct_alice",
			Username:  "alice",
			Password:  secret,
			Enabled:   true,
			Port:      6379,
		})
		if err == nil {
			t.Fatal("expected error from failing valkey-cli, got nil")
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaked user Valkey password: %v", err)
		}
		if strings.Contains(err.Error(), adminSecret) {
			t.Fatalf("error leaked admin Valkey password: %v", err)
		}
	})

	t.Run("rejects control-plane Valkey ports and cross-user prefix", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			req  *agentv1.ProvisionValkeyACLRequest
		}{
			{
				name: "control-plane cache port 16379",
				req: &agentv1.ProvisionValkeyACLRequest{
					AccountId: "acct_alice",
					Username:  "alice",
					Password:  "ValidSecret123456",
					Enabled:   true,
					Port:      16379,
				},
			},
			{
				name: "control-plane queue port 16380",
				req: &agentv1.ProvisionValkeyACLRequest{
					AccountId: "acct_alice",
					Username:  "alice",
					Password:  "ValidSecret123456",
					Enabled:   true,
					Port:      16380,
				},
			},
			{
				name: "cross-user key prefix bob:",
				req: &agentv1.ProvisionValkeyACLRequest{
					AccountId: "acct_alice",
					Username:  "alice",
					Password:  "ValidSecret123456",
					KeyPrefix: "bob:",
					Enabled:   true,
					Port:      6379,
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				runner := &mockCommandRunner{}
				mgr, _ := newTestManager(t, runner)
				_, err := mgr.ProvisionValkeyACL(context.Background(), tc.req)
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("expected ErrInvalidInput for %s, got %v", tc.name, err)
				}
				if len(runner.snapshot()) != 0 {
					t.Fatalf("expected 0 commands executed on invalid input, got %d", len(runner.snapshot()))
				}
			})
		}
	})

	t.Run("remove executes ACL DELUSER and ACL SAVE", func(t *testing.T) {
		runner := &mockCommandRunner{}
		mgr, _ := newTestManager(t, runner)

		resp, err := mgr.ProvisionValkeyACL(context.Background(), &agentv1.ProvisionValkeyACLRequest{
			AccountId: "acct_alice",
			Username:  "alice",
			Remove:    true,
		})
		if err != nil {
			t.Fatalf("ProvisionValkeyACL(remove) failed: %v", err)
		}
		if !resp.GetRemoved() || !resp.GetAclSaved() {
			t.Fatalf("unexpected remove response: %+v", resp)
		}
		calls := runner.snapshot()
		if len(calls) != 2 {
			t.Fatalf("expected 2 commands, got %d", len(calls))
		}
		if !slices.Contains(calls[0].Args, "DELUSER") || !slices.Contains(calls[0].Args, "alice") {
			t.Fatalf("expected ACL DELUSER alice, got %q", calls[0].Args)
		}
		if !slices.Contains(calls[1].Args, "SAVE") {
			t.Fatalf("expected ACL SAVE, got %q", calls[1].Args)
		}
	})
}

func TestProvisionUserDatabasePrefixAndConfinement(t *testing.T) {
	t.Run("postgres enforces prefix, REVOKE PUBLIC, and CONNECTION LIMIT without argv password", func(t *testing.T) {
		runner := &mockCommandRunner{}
		mgr, _ := newTestManager(t, runner)

		secret := "PgSuperSecret$$Pass1!"
		resp, err := mgr.ProvisionUserDatabase(context.Background(), &agentv1.ProvisionUserDatabaseRequest{
			AccountId:      "acct_alice",
			Username:       "alice",
			Engine:         agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
			DatabaseName:   "alice_wp",
			DbUsername:     "alice_app",
			DbPassword:     secret,
			MaxConnections: 25,
			Privileges:     []string{"ALL"},
		})
		if err != nil {
			t.Fatalf("ProvisionUserDatabase(postgres): %v", err)
		}
		if !resp.GetCreated() || resp.GetDatabaseName() != "alice_wp" || resp.GetDbUsername() != "alice_app" || resp.GetMaxConnections() != 25 {
			t.Fatalf("unexpected response: %+v", resp)
		}

		calls := runner.snapshot()
		if len(calls) < 2 {
			t.Fatalf("expected at least 2 psql calls, got %d", len(calls))
		}
		allStdin := ""
		for _, c := range calls {
			if c.Binary != "psql" {
				t.Fatalf("expected psql binary, got %q", c.Binary)
			}
			for _, arg := range c.Args {
				if strings.Contains(arg, secret) {
					t.Fatalf("database password leaked in argv: %q", c.Args)
				}
			}
			allStdin += c.Stdin + "\n"
		}
		for _, want := range []string{
			`NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`,
			`CONNECTION LIMIT 25`,
			`REVOKE ALL ON DATABASE "alice_wp" FROM PUBLIC`,
			`GRANT ALL PRIVILEGES ON DATABASE "alice_wp" TO "alice_app"`,
		} {
			if !strings.Contains(allStdin, want) {
				t.Errorf("expected psql stdin to contain %q, got:\n%s", want, allStdin)
			}
		}
	})

	t.Run("mysql enforces prefix and MAX_USER_CONNECTIONS", func(t *testing.T) {
		runner := &mockCommandRunner{}
		mgr, _ := newTestManager(t, runner)

		secret := "MySQLSecretPass99!"
		resp, err := mgr.ProvisionUserDatabase(context.Background(), &agentv1.ProvisionUserDatabaseRequest{
			AccountId:      "acct_alice",
			Username:       "alice",
			Engine:         agentv1.DatabaseEngine_DATABASE_ENGINE_MYSQL,
			DatabaseName:   "alice_shop",
			DbUsername:     "alice_shopuser",
			DbPassword:     secret,
			MaxConnections: 15,
			Privileges:     []string{"SELECT", "INSERT", "UPDATE"},
		})
		if err != nil {
			t.Fatalf("ProvisionUserDatabase(mysql): %v", err)
		}
		if !resp.GetCreated() || resp.GetMaxConnections() != 15 {
			t.Fatalf("unexpected response: %+v", resp)
		}
		calls := runner.snapshot()
		if len(calls) != 3 {
			t.Fatalf("expected 3 mysql calls (user/db, revoke, grant+flush), got %d: %+v", len(calls), calls)
		}
		var allMySQL strings.Builder
		for _, c := range calls {
			if c.Binary != "mysql" {
				t.Fatalf("expected mysql binary, got %q", c.Binary)
			}
			allMySQL.WriteString(c.Stdin)
			allMySQL.WriteByte('\n')
		}
		for _, want := range []string{
			"CREATE DATABASE IF NOT EXISTS `alice_shop`",
			"WITH MAX_USER_CONNECTIONS 15",
			"REVOKE ALL PRIVILEGES ON `alice_shop`.* FROM 'alice_shopuser'@'localhost'",
			"GRANT SELECT, INSERT, UPDATE ON `alice_shop`.* TO 'alice_shopuser'@'localhost'",
			"FLUSH PRIVILEGES;",
		} {
			if !strings.Contains(allMySQL.String(), want) {
				t.Errorf("expected mysql stdin to contain %q, got:\n%s", want, allMySQL.String())
			}
		}
	})

	t.Run("rejects unprefixed or cross-user DB names and redacts password on failure", func(t *testing.T) {
		runner := &mockCommandRunner{}
		mgr, _ := newTestManager(t, runner)

		_, err := mgr.ProvisionUserDatabase(context.Background(), &agentv1.ProvisionUserDatabaseRequest{
			AccountId:    "acct_alice",
			Username:     "alice",
			Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
			DatabaseName: "bob_wp",
			DbUsername:   "alice_app",
			DbPassword:   "ValidPassword123",
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for cross-user DB name, got %v", err)
		}
		if len(runner.snapshot()) != 0 {
			t.Fatalf("expected 0 commands on invalid DB name")
		}

		secret := "LeakCheckDBSecret88!"
		failRunner := &mockCommandRunner{
			handler: func(spec ops.CommandSpec, _ string) (ops.CommandResult, error) {
				return ops.CommandResult{}, &ops.CommandError{
					Binary:   spec.Binary,
					ExitCode: 1,
					Stderr:   "ERROR: failed near '" + secret + "'",
				}
			},
		}
		failMgr, _ := newTestManager(t, failRunner)
		_, err = failMgr.ProvisionUserDatabase(context.Background(), &agentv1.ProvisionUserDatabaseRequest{
			AccountId:    "acct_alice",
			Username:     "alice",
			Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
			DatabaseName: "alice_wp",
			DbUsername:   "alice_app",
			DbPassword:   secret,
		})
		if err == nil {
			t.Fatal("expected error from failing psql")
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("database error leaked password: %v", err)
		}
	})
}

func TestFTPSubAccountJailAndConfinement(t *testing.T) {
	runner := &mockCommandRunner{}
	mgr, root := newTestManager(t, runner)
	mgr.ProFTPDAuthUserFile = filepath.Join(root, "proftpd", "ftpd.passwd")

	if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
		t.Fatalf("EnsureUserHomeLayout: %v", err)
	}

	pwHashBytes, err := bcrypt.GenerateFromPassword([]byte("FtpStrongPass123!"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	pwHash := string(pwHashBytes)

	jailedPath, err := mgr.SyncUserFTPAccount(context.Background(), FTPSubAccountSpec{
		Username:     "alice",
		UID:          2001,
		GID:          2001,
		Login:        "deploy@alice.example",
		HomeRelpath:  "public_html",
		PasswordHash: pwHash,
		QuotaMB:      256,
	})
	if err != nil {
		t.Fatalf("SyncUserFTPAccount: %v", err)
	}
	wantJail := filepath.Join(mgr.UserHomeDir("alice"), "public_html")
	if jailedPath != wantJail {
		t.Fatalf("jailed path: got %q, want %q", jailedPath, wantJail)
	}

	raw, err := os.ReadFile(mgr.ProFTPDAuthUserFile)
	if err != nil {
		t.Fatalf("read ftpd.passwd: %v", err)
	}
	line := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(line, "deploy@alice.example:"+pwHash+":2001:2001:hoist-user-alice:"+wantJail+":/usr/sbin/nologin") {
		t.Fatalf("unexpected ftpd.passwd line: %q", line)
	}

	// Reject traversal outside /home/alice.
	if _, err := mgr.SyncUserFTPAccount(context.Background(), FTPSubAccountSpec{
		Username:     "alice",
		UID:          2001,
		GID:          2001,
		Login:        "evil@alice.example",
		HomeRelpath:  "../bob",
		PasswordHash: pwHash,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for traversal home_relpath, got %v", err)
	}

	// Reject symlink escape inside /home/alice.
	outsideDir := filepath.Join(root, "outside")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(mgr.UserHomeDir("alice"), "escape_link")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := mgr.SyncUserFTPAccount(context.Background(), FTPSubAccountSpec{
		Username:     "alice",
		UID:          2001,
		GID:          2001,
		Login:        "link@alice.example",
		HomeRelpath:  "escape_link",
		PasswordHash: pwHash,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for symlink escape, got %v", err)
	}

	// Reject cross-user removal.
	if err := mgr.RemoveUserFTPAccount(context.Background(), "bob", "deploy@alice.example"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on cross-user FTP removal, got %v", err)
	}
}

func TestUserCronTimerSliceAndHoistCage(t *testing.T) {
	runner := &mockCommandRunner{}
	mgr, _ := newTestManager(t, runner)

	if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
		t.Fatalf("EnsureUserHomeLayout: %v", err)
	}

	svcName, timerName, err := mgr.ApplyUserCronJob(context.Background(), UserCronJobSpec{
		Username:       "alice",
		UID:            2001,
		GID:            2001,
		JobID:          "nightly1",
		Name:           "Laravel Scheduler",
		Schedule:       "*/5 * * * *",
		CommandArgv:    []string{"/usr/bin/php", "artisan", "schedule:run"},
		WorkDirRelpath: "public_html",
		Enabled:        true,
	})
	if err != nil {
		t.Fatalf("ApplyUserCronJob: %v", err)
	}
	if svcName != "hoist-ucron-alice-nightly1.service" || timerName != "hoist-ucron-alice-nightly1.timer" {
		t.Fatalf("unexpected unit names: %q, %q", svcName, timerName)
	}

	svcBytes, err := os.ReadFile(filepath.Join(mgr.SystemdDir, svcName))
	if err != nil {
		t.Fatalf("read cron service unit: %v", err)
	}
	svcText := string(svcBytes)
	for _, want := range []string{
		"Slice=hoist-user-alice.slice",
		"User=alice",
		"Group=alice",
		"ExecStart=/usr/bin/bwrap ",
		"--unshare-pid",
		"--ro-bind " + filepath.Join(mgr.UserCageDir("alice"), "passwd") + " /etc/passwd",
		"--bind " + mgr.UserHomeDir("alice") + " " + mgr.UserHomeDir("alice"),
		"-- /usr/bin/php artisan schedule:run",
	} {
		if !strings.Contains(svcText, want) {
			t.Errorf("cron service unit missing %q:\n%s", want, svcText)
		}
	}

	timerBytes, err := os.ReadFile(filepath.Join(mgr.SystemdDir, timerName))
	if err != nil {
		t.Fatalf("read cron timer unit: %v", err)
	}
	timerText := string(timerBytes)
	if !strings.Contains(timerText, "OnCalendar=*-*-* *:0/5:00") || !strings.Contains(timerText, "Unit=hoist-ucron-alice-nightly1.service") {
		t.Fatalf("unexpected timer unit:\n%s", timerText)
	}

	// Reject raw shell invocation.
	if _, _, err := mgr.ApplyUserCronJob(context.Background(), UserCronJobSpec{
		Username:    "alice",
		UID:         2001,
		GID:         2001,
		JobID:       "bad1",
		Schedule:    "@daily",
		CommandArgv: []string{"/bin/sh", "-c", "id"},
		Enabled:     true,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for shell wrapper in cron, got %v", err)
	}

	// Reject non-absolute bwrap binary path (systemd rejects bare ExecStart paths).
	badBwrapMgr, _ := newTestManager(t, runner)
	badBwrapMgr.BwrapBinary = "bwrap"
	if _, _, err := badBwrapMgr.RenderUserCronUnits(UserCronJobSpec{
		Username:    "alice",
		UID:         2001,
		GID:         2001,
		JobID:       "bad2",
		Schedule:    "@daily",
		CommandArgv: []string{"/usr/bin/php", "cron.php"},
		Enabled:     true,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for non-absolute bwrap binary, got %v", err)
	}
}

func TestBackupHKDFAADRejectsCrossAccountRestore(t *testing.T) {
	masterKEK := bytes.Repeat([]byte{0x42}, 32)
	plaintext := []byte("sensitive alice home archive payload " + strings.Repeat("A", 128*1024))

	// 1. Direct EncryptAccountArchive / DecryptAccountArchive HKDF + AES-256-GCM AAD checks.
	var encrypted bytes.Buffer
	nEnc, err := EncryptAccountArchive(masterKEK, "acct_1", "alice", bytes.NewReader(plaintext), &encrypted)
	if err != nil {
		t.Fatalf("EncryptAccountArchive: %v", err)
	}
	if nEnc != int64(encrypted.Len()) || bytes.Contains(encrypted.Bytes(), []byte("sensitive alice home archive")) {
		t.Fatalf("expected encrypted stream without plaintext exposure (nEnc=%d, len=%d)", nEnc, encrypted.Len())
	}

	// Valid decrypt under matching (acct_1, alice).
	var decrypted bytes.Buffer
	if _, err := DecryptAccountArchive(masterKEK, "acct_1", "alice", bytes.NewReader(encrypted.Bytes()), &decrypted); err != nil {
		t.Fatalf("DecryptAccountArchive(matching): %v", err)
	}
	if !bytes.Equal(decrypted.Bytes(), plaintext) {
		t.Fatalf("decrypted payload mismatch: got %d bytes, want %d", decrypted.Len(), len(plaintext))
	}

	// Cross-account decrypt under (acct_2, bob) MUST fail with ErrBackupAuthFailed.
	var crossOut bytes.Buffer
	err = func() error {
		_, e := DecryptAccountArchive(masterKEK, "acct_2", "bob", bytes.NewReader(encrypted.Bytes()), &crossOut)
		return e
	}()
	if !errors.Is(err, ErrBackupAuthFailed) {
		t.Fatalf("expected ErrBackupAuthFailed for cross-account (acct_2, bob), got %v", err)
	}

	// Same accountID but wrong username AAD MUST also fail with ErrBackupAuthFailed.
	var wrongUserOut bytes.Buffer
	if _, err := DecryptAccountArchive(masterKEK, "acct_1", "bob", bytes.NewReader(encrypted.Bytes()), &wrongUserOut); !errors.Is(err, ErrBackupAuthFailed) {
		t.Fatalf("expected ErrBackupAuthFailed for wrong username AAD (acct_1, bob), got %v", err)
	}

	// Tampered ciphertext MUST fail with ErrBackupAuthFailed.
	tampered := append([]byte(nil), encrypted.Bytes()...)
	tampered[len(tampered)-1] ^= 0xff
	var tamperedOut bytes.Buffer
	if _, err := DecryptAccountArchive(masterKEK, "acct_1", "alice", bytes.NewReader(tampered), &tamperedOut); !errors.Is(err, ErrBackupAuthFailed) {
		t.Fatalf("expected ErrBackupAuthFailed for tampered archive, got %v", err)
	}

	// 2. End-to-end RunAccountBackup + RestoreAccountBackup RPC cross-account check.
	runner := &mockCommandRunner{}
	mgr, _ := newTestManager(t, runner)

	aliceLayout, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001)
	if err != nil {
		t.Fatalf("EnsureUserHomeLayout(alice): %v", err)
	}
	bobLayout, err := mgr.EnsureUserHomeLayout("bob", 2002, 2002)
	if err != nil {
		t.Fatalf("EnsureUserHomeLayout(bob): %v", err)
	}

	secretFile := filepath.Join(aliceLayout.PublicHTMLDir, "index.php")
	if err := os.WriteFile(secretFile, []byte("<?php echo 'alice-secret-data';"), 0o644); err != nil {
		t.Fatalf("write alice index.php: %v", err)
	}

	aliceKey, err := DeriveAccountBackupKey(masterKEK, "acct_1")
	if err != nil {
		t.Fatalf("DeriveAccountBackupKey(acct_1): %v", err)
	}
	bobKey, err := DeriveAccountBackupKey(masterKEK, "acct_2")
	if err != nil {
		t.Fatalf("DeriveAccountBackupKey(acct_2): %v", err)
	}

	// Destination inside /home/alice MUST be rejected.
	if _, err := mgr.RunAccountBackup(context.Background(), &agentv1.RunAccountBackupRequest{
		AccountId:     "acct_1",
		BackupId:      "bkp_bad",
		Username:      "alice",
		Uid:           2001,
		Kind:          agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME,
		LocalDestPath: filepath.Join(aliceLayout.HomeDir, "leak.tar.gz.enc"),
		EncryptionKey: aliceKey,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when backup destination is inside /home/alice, got %v", err)
	}

	aliceBackupPath := filepath.Join(aliceLayout.BackupDir, "bkp_1.tar.gz.enc")
	runResp, err := mgr.RunAccountBackup(context.Background(), &agentv1.RunAccountBackupRequest{
		AccountId:     "acct_1",
		BackupId:      "bkp_1",
		Username:      "alice",
		Uid:           2001,
		Kind:          agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME,
		LocalDestPath: aliceBackupPath,
		EncryptionKey: aliceKey,
	})
	if err != nil {
		t.Fatalf("RunAccountBackup(alice): %v", err)
	}
	if !runResp.GetEncrypted() || runResp.GetAadUsed() != "account:acct_1:alice" || len(runResp.GetSha256()) != 64 {
		t.Fatalf("unexpected RunAccountBackupResponse: %+v", runResp)
	}

	// Copy alice's encrypted archive into bob's backup directory to simulate an attacker trying to restore it under bob.
	stolenPath := filepath.Join(bobLayout.BackupDir, "stolen.tar.gz.enc")
	encBytes, err := os.ReadFile(aliceBackupPath)
	if err != nil {
		t.Fatalf("read alice backup: %v", err)
	}
	if err := os.WriteFile(stolenPath, encBytes, 0o600); err != nil {
		t.Fatalf("write stolen backup: %v", err)
	}

	_, err = mgr.RestoreAccountBackup(context.Background(), &agentv1.RestoreAccountBackupRequest{
		AccountId:      "acct_2",
		BackupId:       "bkp_1",
		Username:       "bob",
		Uid:            2002,
		Gid:            2002,
		Kind:           agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME,
		StoragePath:    stolenPath,
		EncryptionKey:  bobKey,
		ExpectedSha256: runResp.GetSha256(),
	})
	if !errors.Is(err, ErrBackupAuthFailed) {
		t.Fatalf("expected ErrBackupAuthFailed restoring alice archive under bob, got %v", err)
	}

	// Remove alice's index.php and restore validly under (acct_1, alice).
	if err := os.Remove(secretFile); err != nil {
		t.Fatalf("remove index.php: %v", err)
	}
	restoreResp, err := mgr.RestoreAccountBackup(context.Background(), &agentv1.RestoreAccountBackupRequest{
		AccountId:      "acct_1",
		BackupId:       "bkp_1",
		Username:       "alice",
		Uid:            2001,
		Gid:            2001,
		Kind:           agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME,
		StoragePath:    aliceBackupPath,
		EncryptionKey:  aliceKey,
		ExpectedSha256: runResp.GetSha256(),
	})
	if err != nil {
		t.Fatalf("RestoreAccountBackup(alice): %v", err)
	}
	if !restoreResp.GetRestored() || restoreResp.GetFilesRestored() < 1 {
		t.Fatalf("unexpected RestoreAccountBackupResponse: %+v", restoreResp)
	}
	restoredData, err := os.ReadFile(secretFile)
	if err != nil {
		t.Fatalf("read restored index.php: %v", err)
	}
	if string(restoredData) != "<?php echo 'alice-secret-data';" {
		t.Fatalf("restored content mismatch: %q", string(restoredData))
	}
}

func TestProvisionUserDatabaseOwnershipAndRevokeOnRegrant(t *testing.T) {
	t.Run("postgres avoids tenant OWNER escalation, grants schema tables for ALL, and revokes before re-grant", func(t *testing.T) {
		runner := &mockCommandRunner{}
		mgr, _ := newTestManager(t, runner)

		// 1. Grant SELECT-only to alice_ro: must NOT assign OWNER "alice_ro".
		if _, err := mgr.ProvisionUserDatabase(context.Background(), &agentv1.ProvisionUserDatabaseRequest{
			AccountId:      "acct_alice",
			Username:       "alice",
			Engine:         agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
			DatabaseName:   "alice_app",
			DbUsername:     "alice_ro",
			DbPassword:     "ReadOnlyPass123!",
			MaxConnections: 10,
			Privileges:     []string{"SELECT"},
		}); err != nil {
			t.Fatalf("ProvisionUserDatabase(SELECT): %v", err)
		}
		var roSQL strings.Builder
		for _, c := range runner.snapshot() {
			roSQL.WriteString(c.Stdin)
			roSQL.WriteByte('\n')
		}
		roText := roSQL.String()
		if strings.Contains(roText, `OWNER "alice_ro"`) {
			t.Fatalf("SELECT-only role must NOT be assigned database OWNER:\n%s", roText)
		}
		for _, want := range []string{
			`REVOKE ALL ON DATABASE "alice_app" FROM "alice_ro"`,
			`REVOKE ALL ON ALL TABLES IN SCHEMA public FROM "alice_ro"`,
			`GRANT SELECT ON ALL TABLES IN SCHEMA public TO "alice_ro"`,
		} {
			if !strings.Contains(roText, want) {
				t.Errorf("expected PG SQL to contain %q, got:\n%s", want, roText)
			}
		}

		// 2. Grant ALL to second user alice_rw: must ALSO receive schema/table/sequence grants.
		runner2 := &mockCommandRunner{}
		mgr2, _ := newTestManager(t, runner2)
		if _, err := mgr2.ProvisionUserDatabase(context.Background(), &agentv1.ProvisionUserDatabaseRequest{
			AccountId:      "acct_alice",
			Username:       "alice",
			Engine:         agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
			DatabaseName:   "alice_app",
			DbUsername:     "alice_rw",
			DbPassword:     "ReadWritePass123!",
			MaxConnections: 20,
			Privileges:     []string{"ALL"},
		}); err != nil {
			t.Fatalf("ProvisionUserDatabase(ALL): %v", err)
		}
		var rwSQL strings.Builder
		for _, c := range runner2.snapshot() {
			rwSQL.WriteString(c.Stdin)
			rwSQL.WriteByte('\n')
		}
		rwText := rwSQL.String()
		for _, want := range []string{
			`REVOKE ALL ON DATABASE "alice_app" FROM "alice_rw"`,
			`GRANT ALL PRIVILEGES ON DATABASE "alice_app" TO "alice_rw"`,
			`GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO "alice_rw"`,
			`GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO "alice_rw"`,
		} {
			if !strings.Contains(rwText, want) {
				t.Errorf("expected ALL PG SQL to contain %q, got:\n%s", want, rwText)
			}
		}
	})

	t.Run("mysql revokes prior grants before applying updated privileges and tolerates ERROR 1141 on first-time grant/idempotent revoke", func(t *testing.T) {
		runner := &mockCommandRunner{
			handler: func(spec ops.CommandSpec, stdin string) (ops.CommandResult, error) {
				if spec.Binary == "mysql" && strings.Contains(stdin, "REVOKE ALL PRIVILEGES") {
					return ops.CommandResult{}, &ops.CommandError{
						Binary:   "mysql",
						ExitCode: 1,
						Stderr:   "ERROR 1141 (42000) at line 1: There is no such grant defined for user 'alice_ro' on host 'localhost'",
					}
				}
				return ops.CommandResult{}, nil
			},
		}
		mgr, _ := newTestManager(t, runner)
		if _, err := mgr.ProvisionUserDatabase(context.Background(), &agentv1.ProvisionUserDatabaseRequest{
			AccountId:      "acct_alice",
			Username:       "alice",
			Engine:         agentv1.DatabaseEngine_DATABASE_ENGINE_MYSQL,
			DatabaseName:   "alice_shop",
			DbUsername:     "alice_ro",
			DbPassword:     "MySQLReadOnly123!",
			MaxConnections: 10,
			Privileges:     []string{"SELECT"},
		}); err != nil {
			t.Fatalf("ProvisionUserDatabase(mysql) must tolerate ERROR 1141 on first-time REVOKE, got: %v", err)
		}
		calls := runner.snapshot()
		if len(calls) != 3 {
			t.Fatalf("expected 3 mysql calls (create user/db, revoke, grant+flush), got %d", len(calls))
		}
		if !strings.Contains(calls[0].Stdin, "CREATE DATABASE IF NOT EXISTS `alice_shop`") {
			t.Fatalf("call 0 missing CREATE DATABASE: %s", calls[0].Stdin)
		}
		if !strings.Contains(calls[1].Stdin, "REVOKE ALL PRIVILEGES ON `alice_shop`.* FROM 'alice_ro'@'localhost'") {
			t.Fatalf("call 1 missing standalone REVOKE ALL: %s", calls[1].Stdin)
		}
		if !strings.Contains(calls[2].Stdin, "GRANT SELECT ON `alice_shop`.* TO 'alice_ro'@'localhost'") || !strings.Contains(calls[2].Stdin, "FLUSH PRIVILEGES;") {
			t.Fatalf("call 2 missing GRANT + FLUSH: %s", calls[2].Stdin)
		}

		// Idempotent standalone RevokeUserDatabasePrivileges tolerates ERROR 1141.
		if err := mgr.RevokeUserDatabasePrivileges(context.Background(), ops.DBEngineMySQL, "alice", "alice_shop", "alice_ro"); err != nil {
			t.Fatalf("RevokeUserDatabasePrivileges(mysql) must succeed idempotently on ERROR 1141, got: %v", err)
		}

		// Non-1141 MySQL errors must still fail.
		failRunner := &mockCommandRunner{
			handler: func(spec ops.CommandSpec, stdin string) (ops.CommandResult, error) {
				if spec.Binary == "mysql" && strings.Contains(stdin, "REVOKE ALL PRIVILEGES") {
					return ops.CommandResult{}, &ops.CommandError{
						Binary:   "mysql",
						ExitCode: 1,
						Stderr:   "ERROR 1045 (28000): Access denied for user 'root'@'localhost'",
					}
				}
				return ops.CommandResult{}, nil
			},
		}
		failMgr, _ := newTestManager(t, failRunner)
		if err := failMgr.RevokeUserDatabasePrivileges(context.Background(), ops.DBEngineMySQL, "alice", "alice_shop", "alice_ro"); err == nil {
			t.Fatal("expected non-1141 MySQL error to fail RevokeUserDatabasePrivileges")
		}
	})

	t.Run("DropUserDatabaseUser reassigns/drops owned objects and revokes grants across <username>_* DBs before DROP ROLE", func(t *testing.T) {
		runner := &mockCommandRunner{
			handler: func(spec ops.CommandSpec, stdin string) (ops.CommandResult, error) {
				if spec.Binary == "psql" && strings.Contains(stdin, "SELECT datname FROM pg_database") {
					return ops.CommandResult{Stdout: "alice_shop\nalice_wp\n"}, nil
				}
				return ops.CommandResult{}, nil
			},
		}
		mgr, _ := newTestManager(t, runner)

		if err := mgr.RevokeUserDatabasePrivileges(context.Background(), ops.DBEnginePostgres, "alice", "alice_wp", "alice_app"); err != nil {
			t.Fatalf("RevokeUserDatabasePrivileges(pg): %v", err)
		}
		if err := mgr.DropUserDatabaseUser(context.Background(), ops.DBEnginePostgres, "alice", "alice_app"); err != nil {
			t.Fatalf("DropUserDatabaseUser(pg): %v", err)
		}

		calls := runner.snapshot()
		var all strings.Builder
		dropRoleCallIdx := -1
		reassignShopIdx := -1
		reassignWPIdx := -1
		revokeWPIdx := -1
		for idx, c := range calls {
			all.WriteString(c.Stdin)
			all.WriteByte('\n')
			if strings.Contains(c.Stdin, `REASSIGN OWNED BY "alice_app" TO CURRENT_USER`) && strings.Contains(c.Stdin, `DROP OWNED BY "alice_app"`) {
				if slices.Contains(c.Args, "alice_shop") {
					reassignShopIdx = idx
				}
				if slices.Contains(c.Args, "alice_wp") {
					reassignWPIdx = idx
				}
			}
			if strings.Contains(c.Stdin, `REVOKE ALL PRIVILEGES ON DATABASE "alice_wp" FROM "alice_app"`) {
				revokeWPIdx = idx
			}
			if strings.Contains(c.Stdin, `DROP ROLE IF EXISTS "alice_app"`) {
				dropRoleCallIdx = idx
			}
		}
		if reassignShopIdx < 0 || reassignWPIdx < 0 || revokeWPIdx < 0 || dropRoleCallIdx < 0 {
			t.Fatalf("expected REASSIGN/DROP OWNED across alice_shop & alice_wp, REVOKE DATABASE, and DROP ROLE:\n%s", all.String())
		}
		if !(reassignShopIdx < dropRoleCallIdx && reassignWPIdx < dropRoleCallIdx && revokeWPIdx < dropRoleCallIdx) {
			t.Fatalf("expected owned-object cleanup & revokes strictly before DROP ROLE (shop=%d wp=%d revoke=%d drop=%d)",
				reassignShopIdx, reassignWPIdx, revokeWPIdx, dropRoleCallIdx)
		}
		if !strings.Contains(all.String(), `IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'alice_app')`) {
			t.Fatalf("expected pg_roles existence guard for idempotency:\n%s", all.String())
		}
	})
}

func TestBackupSymlinkSafetyAndRestoreParentDirOwnership(t *testing.T) {
	runner := &mockCommandRunner{}
	mgr, root := newTestManager(t, runner)

	chowned := make(map[string][2]int)
	mgr.SkipChown = false
	mgr.ChownFunc = func(path string, uid, gid int) error {
		chowned[filepath.Clean(path)] = [2]int{uid, gid}
		return nil
	}

	layout, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001)
	if err != nil {
		t.Fatalf("EnsureUserHomeLayout: %v", err)
	}

	// Seed real file + dangling symlink (node_modules/.bin/missing) + external symlink (/etc/hosts).
	if err := os.MkdirAll(filepath.Join(layout.HomeDir, "node_modules", ".bin"), 0o755); err != nil {
		t.Fatalf("mkdir node_modules: %v", err)
	}
	if err := os.Symlink("/nonexistent/target", filepath.Join(layout.HomeDir, "node_modules", ".bin", "dangling")); err != nil {
		t.Fatalf("symlink dangling: %v", err)
	}
	outsideSecret := filepath.Join(root, "host_secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("ROOT-HOST-SECRET-DO-NOT-EXFILTRATE"), 0o600); err != nil {
		t.Fatalf("write host secret: %v", err)
	}
	if err := os.Symlink(outsideSecret, filepath.Join(layout.PublicHTMLDir, "exfil_link.txt")); err != nil {
		t.Fatalf("symlink external: %v", err)
	}
	nestedFile := filepath.Join(layout.PublicHTMLDir, "sub", "deep", "app.txt")
	if err := os.MkdirAll(filepath.Dir(nestedFile), 0o755); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}
	if err := os.WriteFile(nestedFile, []byte("alice-app-body"), 0o644); err != nil {
		t.Fatalf("write nested: %v", err)
	}

	masterKEK := bytes.Repeat([]byte{0x55}, 32)
	aliceKey, err := DeriveAccountBackupKey(masterKEK, "acct_1")
	if err != nil {
		t.Fatalf("DeriveAccountBackupKey: %v", err)
	}
	backupPath := filepath.Join(layout.BackupDir, "bkp_symlinks.tar.gz.enc")

	// Backup MUST succeed even with dangling & external symlinks present, without reading outsideSecret.
	runResp, err := mgr.RunAccountBackup(context.Background(), &agentv1.RunAccountBackupRequest{
		AccountId:     "acct_1",
		BackupId:      "bkp_symlinks",
		Username:      "alice",
		Uid:           2001,
		Kind:          agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME,
		LocalDestPath: backupPath,
		EncryptionKey: aliceKey,
	})
	if err != nil {
		t.Fatalf("RunAccountBackup with symlinks should succeed, got: %v", err)
	}

	// Verify decrypted archive never contains outsideSecret contents.
	encBytes, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	var plainTarGz bytes.Buffer
	if _, err := DecryptAccountArchive(masterKEK, "acct_1", "alice", bytes.NewReader(encBytes), &plainTarGz); err != nil {
		t.Fatalf("DecryptAccountArchive: %v", err)
	}
	if bytes.Contains(plainTarGz.Bytes(), []byte("ROOT-HOST-SECRET")) {
		t.Fatal("backup archive leaked external symlink target contents")
	}

	// Simulate restore symlink attack: replace nestedFile with a symlink to outsideSecret.
	if err := os.Remove(nestedFile); err != nil {
		t.Fatalf("remove nestedFile: %v", err)
	}
	if err := os.Symlink(outsideSecret, nestedFile); err != nil {
		t.Fatalf("plant restore symlink: %v", err)
	}
	if _, err := mgr.RestoreAccountBackup(context.Background(), &agentv1.RestoreAccountBackupRequest{
		AccountId:      "acct_1",
		BackupId:       "bkp_symlinks",
		Username:       "alice",
		Uid:            2001,
		Gid:            2001,
		Kind:           agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME,
		StoragePath:    backupPath,
		EncryptionKey:  aliceKey,
		ExpectedSha256: runResp.GetSha256(),
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when restore encounters symlink at target, got %v", err)
	}
	hostData, err := os.ReadFile(outsideSecret)
	if err != nil || string(hostData) != "ROOT-HOST-SECRET-DO-NOT-EXFILTRATE" {
		t.Fatalf("outside host file was modified by symlink restore attack: %q (err=%v)", string(hostData), err)
	}

	// Remove sub/ tree completely and restore: implicitly created parent dirs MUST be chowned to 2001:2001.
	if err := os.RemoveAll(filepath.Join(layout.PublicHTMLDir, "sub")); err != nil {
		t.Fatalf("remove sub tree: %v", err)
	}
	clear(chowned)
	if _, err := mgr.RestoreAccountBackup(context.Background(), &agentv1.RestoreAccountBackupRequest{
		AccountId:      "acct_1",
		BackupId:       "bkp_symlinks",
		Username:       "alice",
		Uid:            2001,
		Gid:            2001,
		Kind:           agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME,
		StoragePath:    backupPath,
		EncryptionKey:  aliceKey,
		ExpectedSha256: runResp.GetSha256(),
	}); err != nil {
		t.Fatalf("RestoreAccountBackup(clean): %v", err)
	}
	for _, wantDir := range []string{
		filepath.Join(layout.PublicHTMLDir, "sub"),
		filepath.Join(layout.PublicHTMLDir, "sub", "deep"),
		nestedFile,
	} {
		got, ok := chowned[filepath.Clean(wantDir)]
		if !ok || got != [2]int{2001, 2001} {
			t.Errorf("expected %s to be chowned to 2001:2001, got ok=%v ids=%v", wantDir, ok, got)
		}
	}

	// Verify archive with ONLY a regular file entry (no explicit dir headers) chowns newly created
	// intermediate parent dirs to uid:gid without touching pre-existing public_html.
	var rawTarGz bytes.Buffer
	gzw := gzip.NewWriter(&rawTarGz)
	tw := tar.NewWriter(gzw)
	body := []byte("implicit-parent-file")
	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeReg,
		Name:     "home/public_html/implicit_a/implicit_b/only.txt",
		Size:     int64(len(body)),
		Mode:     0o644,
	}); err != nil {
		t.Fatalf("write implicit tar header: %v", err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatalf("write implicit tar body: %v", err)
	}
	_ = tw.Close()
	_ = gzw.Close()

	var encImplicit bytes.Buffer
	if _, err := EncryptAccountArchive(masterKEK, "acct_1", "alice", bytes.NewReader(rawTarGz.Bytes()), &encImplicit); err != nil {
		t.Fatalf("EncryptAccountArchive(implicit): %v", err)
	}
	implicitPath := filepath.Join(layout.BackupDir, "bkp_implicit.tar.gz.enc")
	if err := os.WriteFile(implicitPath, encImplicit.Bytes(), 0o600); err != nil {
		t.Fatalf("write implicit backup: %v", err)
	}
	implicitSum := sha256.Sum256(encImplicit.Bytes())

	clear(chowned)
	if _, err := mgr.RestoreAccountBackup(context.Background(), &agentv1.RestoreAccountBackupRequest{
		AccountId:      "acct_1",
		BackupId:       "bkp_implicit",
		Username:       "alice",
		Uid:            2001,
		Gid:            2001,
		Kind:           agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME,
		StoragePath:    implicitPath,
		EncryptionKey:  aliceKey,
		ExpectedSha256: hex.EncodeToString(implicitSum[:]),
	}); err != nil {
		t.Fatalf("RestoreAccountBackup(implicit): %v", err)
	}
	if _, touched := chowned[filepath.Clean(layout.PublicHTMLDir)]; touched {
		t.Errorf("pre-existing public_html dir should NOT be re-chowned by implicit parent creation")
	}
	for _, wantPath := range []string{
		filepath.Join(layout.PublicHTMLDir, "implicit_a"),
		filepath.Join(layout.PublicHTMLDir, "implicit_a", "implicit_b"),
		filepath.Join(layout.PublicHTMLDir, "implicit_a", "implicit_b", "only.txt"),
	} {
		got, ok := chowned[filepath.Clean(wantPath)]
		if !ok || got != [2]int{2001, 2001} {
			t.Errorf("expected implicit path %s to be chowned to 2001:2001, got ok=%v ids=%v", wantPath, ok, got)
		}
	}
}

func TestFTPConcurrencyAndSuspendTerminateCleanup(t *testing.T) {
	runner := &mockCommandRunner{}
	mgr, root := newTestManager(t, runner)
	mgr.ProFTPDAuthUserFile = filepath.Join(root, "proftpd", "ftpd.passwd")

	if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
		t.Fatalf("EnsureUserHomeLayout(alice): %v", err)
	}
	if _, err := mgr.EnsureUserHomeLayout("bob", 2002, 2002); err != nil {
		t.Fatalf("EnsureUserHomeLayout(bob): %v", err)
	}
	pwHashBytes, err := bcrypt.GenerateFromPassword([]byte("FtpStrongPass123!"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	pwHash := string(pwHashBytes)

	// Concurrent SyncUserFTPAccount calls must not lose entries under -race.
	errCh := make(chan error, 6)
	for i := 0; i < 5; i++ {
		go func(idx int) {
			_, e := mgr.SyncUserFTPAccount(context.Background(), FTPSubAccountSpec{
				Username:     "alice",
				UID:          2001,
				GID:          2001,
				Login:        "u" + string(rune('a'+idx)) + "@alice.example",
				HomeRelpath:  "public_html",
				PasswordHash: pwHash,
			})
			errCh <- e
		}(i)
	}
	go func() {
		_, e := mgr.SyncUserFTPAccount(context.Background(), FTPSubAccountSpec{
			Username:     "bob",
			UID:          2002,
			GID:          2002,
			Login:        "deploy@bob.example",
			HomeRelpath:  "public_html",
			PasswordHash: pwHash,
		})
		errCh <- e
	}()
	for i := 0; i < 6; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent SyncUserFTPAccount error: %v", err)
		}
	}

	// Create a cron timer for alice so we verify suspend disables it and unsuspend re-enables it.
	if _, _, err := mgr.ApplyUserCronJob(context.Background(), UserCronJobSpec{
		Username:    "alice",
		UID:         2001,
		GID:         2001,
		JobID:       "job1",
		Schedule:    "@hourly",
		CommandArgv: []string{"/usr/bin/php", "cron.php"},
		Enabled:     true,
	}); err != nil {
		t.Fatalf("ApplyUserCronJob: %v", err)
	}

	// Suspend alice -> locks alice's FTP entries with "!" and disables hoist-ucron-alice-job1.timer.
	if _, err := mgr.SetHostingUserSuspended(context.Background(), &agentv1.SetHostingUserSuspendedRequest{
		AccountId:       "acct_alice",
		Username:        "alice",
		Uid:             2001,
		Suspended:       true,
		TemplateKind:    agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503,
		LockShellAndFtp: true,
	}); err != nil {
		t.Fatalf("SetHostingUserSuspended(true): %v", err)
	}
	entries, err := readFTPAuthUserFile(mgr.ProFTPDAuthUserFile)
	if err != nil {
		t.Fatalf("readFTPAuthUserFile(suspended): %v", err)
	}
	if len(entries) != 6 {
		t.Fatalf("expected 6 FTP entries after concurrent sync, got %d", len(entries))
	}
	if !strings.HasPrefix(entries["ua@alice.example"].PasswordHash, "!") {
		t.Fatalf("expected alice FTP password hash to be locked with '!', got %q", entries["ua@alice.example"].PasswordHash)
	}
	if strings.HasPrefix(entries["deploy@bob.example"].PasswordHash, "!") {
		t.Fatalf("bob FTP entry must NOT be locked when alice is suspended")
	}
	var sawDisableTimer bool
	for _, c := range runner.snapshot() {
		if c.Binary == "systemctl" && slices.Equal(c.Args, []string{"disable", "--now", "hoist-ucron-alice-job1.timer"}) {
			sawDisableTimer = true
		}
	}
	if !sawDisableTimer {
		t.Fatal("expected SetHostingUserSuspended(true) to disable hoist-ucron-alice-job1.timer")
	}

	// Unsuspend alice -> restores alice's original FTP password hash and re-enables timer.
	if _, err := mgr.SetHostingUserSuspended(context.Background(), &agentv1.SetHostingUserSuspendedRequest{
		AccountId:       "acct_alice",
		Username:        "alice",
		Uid:             2001,
		Suspended:       false,
		LockShellAndFtp: true,
	}); err != nil {
		t.Fatalf("SetHostingUserSuspended(false): %v", err)
	}
	entries, err = readFTPAuthUserFile(mgr.ProFTPDAuthUserFile)
	if err != nil {
		t.Fatalf("readFTPAuthUserFile(unsuspended): %v", err)
	}
	if entries["ua@alice.example"].PasswordHash != pwHash {
		t.Fatalf("expected alice FTP password hash restored after unsuspend, got %q", entries["ua@alice.example"].PasswordHash)
	}

	// Terminate alice -> purges all alice FTP entries while keeping bob intact.
	if _, err := mgr.TerminateHostingUser(context.Background(), &agentv1.TerminateHostingUserRequest{
		AccountId: "acct_alice",
		Username:  "alice",
		Uid:       2001,
	}); err != nil {
		t.Fatalf("TerminateHostingUser: %v", err)
	}
	entries, err = readFTPAuthUserFile(mgr.ProFTPDAuthUserFile)
	if err != nil {
		t.Fatalf("readFTPAuthUserFile(terminated): %v", err)
	}
	if len(entries) != 1 || entries["deploy@bob.example"].Login != "deploy@bob.example" {
		t.Fatalf("expected only bob's FTP entry to remain after terminating alice, got %+v", entries)
	}
}

func TestFIFODoSPreventionInFileManagerBackupAndRestore(t *testing.T) {
	mgr, _ := newTestManager(t, &mockCommandRunner{})
	ctx := context.Background()

	layout, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001)
	if err != nil {
		t.Fatalf("EnsureUserHomeLayout: %v", err)
	}

	// Create a regular file and a tenant-crafted named pipe (FIFO) with no writer/reader.
	regularFile := filepath.Join(layout.PublicHTMLDir, "index.html")
	if err := os.WriteFile(regularFile, []byte("<h1>Hello</h1>"), 0o644); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	fifoPath := filepath.Join(layout.PublicHTMLDir, "trap.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	// 1. File Manager READ_FILE on FIFO MUST reject immediately (<100ms) with ErrInvalidInput without blocking.
	start := time.Now()
	_, err = mgr.ManageHostingFiles(ctx, &agentv1.ManageHostingFilesRequest{
		Username: "alice",
		Uid:      2001,
		Gid:      2001,
		Op:       agentv1.HostingFileOp_HOSTING_FILE_OP_READ_FILE,
		RelPath:  "public_html/trap.fifo",
	})
	elapsed := time.Since(start)
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ManageHostingFiles READ_FILE on FIFO expected ErrInvalidInput, got %v", err)
	}
	if elapsed >= 100*time.Millisecond {
		t.Fatalf("ManageHostingFiles READ_FILE on FIFO took %v (expected <100ms)", elapsed)
	}

	// 2. RunAccountBackup with FIFO inside /home/alice MUST skip FIFO immediately (<100ms) and still archive index.html.
	masterKEK := bytes.Repeat([]byte{0x42}, 32)
	aliceKey, err := DeriveAccountBackupKey(masterKEK, "acct_fifo")
	if err != nil {
		t.Fatalf("DeriveAccountBackupKey: %v", err)
	}
	backupPath := filepath.Join(layout.BackupDir, "bkp_fifo.tar.gz.enc")
	start = time.Now()
	runResp, err := mgr.RunAccountBackup(ctx, &agentv1.RunAccountBackupRequest{
		AccountId:     "acct_fifo",
		BackupId:      "bkp_fifo",
		Username:      "alice",
		Uid:           2001,
		Kind:          agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME,
		LocalDestPath: backupPath,
		EncryptionKey: aliceKey,
	})
	elapsed = time.Since(start)
	if err != nil {
		t.Fatalf("RunAccountBackup with FIFO failed: %v", err)
	}
	if elapsed >= 250*time.Millisecond {
		t.Fatalf("RunAccountBackup with FIFO took %v (expected fast non-blocking skip)", elapsed)
	}

	// 3. RestoreAccountBackup over a tenant-planted FIFO at the target regular file path MUST fail immediately (<100ms) without hanging.
	if err := os.Remove(regularFile); err != nil {
		t.Fatalf("remove index.html: %v", err)
	}
	if err := unix.Mkfifo(regularFile, 0o600); err != nil {
		t.Fatalf("Mkfifo over restore target: %v", err)
	}

	start = time.Now()
	_, err = mgr.RestoreAccountBackup(ctx, &agentv1.RestoreAccountBackupRequest{
		AccountId:      "acct_fifo",
		BackupId:       "bkp_fifo",
		Username:       "alice",
		Uid:            2001,
		Gid:            2001,
		Kind:           agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME,
		StoragePath:    backupPath,
		EncryptionKey:  aliceKey,
		ExpectedSha256: runResp.GetSha256(),
	})
	elapsed = time.Since(start)
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("RestoreAccountBackup over FIFO expected ErrInvalidInput, got %v", err)
	}
	if elapsed >= 100*time.Millisecond {
		t.Fatalf("RestoreAccountBackup over FIFO took %v (expected <100ms)", elapsed)
	}
}

func TestSuspendUnsuspendCronTimersRestoresOnlyPreviouslyEnabledTimers(t *testing.T) {
	ctx := context.Background()
	timerState := map[string]bool{
		"hoist-ucron-alice-jobenabled.timer":  true,
		"hoist-ucron-alice-jobdisabled.timer": false,
	}

	runner := &mockCommandRunner{
		handler: func(spec ops.CommandSpec, _ string) (ops.CommandResult, error) {
			if spec.Binary != "systemctl" || len(spec.Args) == 0 {
				return ops.CommandResult{}, nil
			}
			switch spec.Args[0] {
			case "is-enabled":
				unit := spec.Args[1]
				if timerState[unit] {
					return ops.CommandResult{Stdout: "enabled\n"}, nil
				}
				return ops.CommandResult{ExitCode: 1, Stdout: "disabled\n"}, &ops.CommandError{
					Binary:   spec.Binary,
					ExitCode: 1,
					Stderr:   "disabled\n",
					Err:      errors.New("exit status 1"),
				}
			case "disable":
				if len(spec.Args) >= 3 {
					timerState[spec.Args[2]] = false
				}
			case "enable":
				if len(spec.Args) >= 3 {
					timerState[spec.Args[2]] = true
				}
			}
			return ops.CommandResult{}, nil
		},
	}

	mgr, _ := newTestManager(t, runner)
	if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
		t.Fatalf("EnsureUserHomeLayout: %v", err)
	}

	// Provision one enabled and one disabled cron job.
	if _, _, err := mgr.ApplyUserCronJob(ctx, UserCronJobSpec{
		Username:    "alice",
		UID:         2001,
		GID:         2001,
		JobID:       "jobenabled",
		Schedule:    "@hourly",
		CommandArgv: []string{"/usr/bin/php", "a.php"},
		Enabled:     true,
	}); err != nil {
		t.Fatalf("ApplyUserCronJob(enabled): %v", err)
	}
	if _, _, err := mgr.ApplyUserCronJob(ctx, UserCronJobSpec{
		Username:    "alice",
		UID:         2001,
		GID:         2001,
		JobID:       "jobdisabled",
		Schedule:    "@daily",
		CommandArgv: []string{"/usr/bin/php", "b.php"},
		Enabled:     false,
	}); err != nil {
		t.Fatalf("ApplyUserCronJob(disabled): %v", err)
	}

	beforeSuspendCalls := len(runner.snapshot())

	// Suspend twice (verifying idempotency does not lose previously recorded enabled timer).
	for i := 0; i < 2; i++ {
		if _, err := mgr.SetHostingUserSuspended(ctx, &agentv1.SetHostingUserSuspendedRequest{
			AccountId:    "acct_alice",
			Username:     "alice",
			Uid:          2001,
			Suspended:    true,
			TemplateKind: agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503,
		}); err != nil {
			t.Fatalf("SetHostingUserSuspended(true) #%d: %v", i+1, err)
		}
	}

	if timerState["hoist-ucron-alice-jobenabled.timer"] {
		t.Fatal("expected enabled timer to be disabled during suspension")
	}

	// Unsuspend -> ONLY jobenabled must be re-enabled; jobdisabled must remain disabled!
	if _, err := mgr.SetHostingUserSuspended(ctx, &agentv1.SetHostingUserSuspendedRequest{
		AccountId: "acct_alice",
		Username:  "alice",
		Uid:       2001,
		Suspended: false,
	}); err != nil {
		t.Fatalf("SetHostingUserSuspended(false): %v", err)
	}

	if !timerState["hoist-ucron-alice-jobenabled.timer"] {
		t.Fatal("expected previously enabled timer to be re-enabled on unsuspend")
	}
	if timerState["hoist-ucron-alice-jobdisabled.timer"] {
		t.Fatal("previously disabled timer MUST NOT be enabled on unsuspend")
	}

	for _, c := range runner.snapshot()[beforeSuspendCalls:] {
		if c.Binary == "systemctl" && slices.Equal(c.Args, []string{"enable", "--now", "hoist-ucron-alice-jobdisabled.timer"}) {
			t.Fatalf("unexpected systemctl enable --now on previously disabled timer: %+v", c)
		}
	}
	if _, err := os.Stat(mgr.suspendedCronTimersMarkerPath("alice")); !os.IsNotExist(err) {
		t.Fatalf("expected suspended timers marker file to be removed after unsuspend, err=%v", err)
	}
}
