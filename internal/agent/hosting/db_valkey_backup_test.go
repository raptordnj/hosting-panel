package hosting

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
	"golang.org/x/crypto/bcrypt"
)

// Compile-time check that *Manager satisfies the complete 11-method HostingOps contract.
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
		if len(calls) != 1 || calls[0].Binary != "mysql" {
			t.Fatalf("expected 1 mysql call, got %+v", calls)
		}
		for _, want := range []string{
			"CREATE DATABASE IF NOT EXISTS `alice_shop`",
			"WITH MAX_USER_CONNECTIONS 15",
			"GRANT SELECT, INSERT, UPDATE ON `alice_shop`.* TO 'alice_shopuser'@'localhost'",
		} {
			if !strings.Contains(calls[0].Stdin, want) {
				t.Errorf("expected mysql stdin to contain %q, got:\n%s", want, calls[0].Stdin)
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
		"ExecStart=bwrap ",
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
