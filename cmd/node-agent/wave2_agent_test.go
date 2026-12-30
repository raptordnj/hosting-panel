package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/access"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type recordedOpsCall struct {
	Binary string
	Args   []string
	Stdin  string
}

type fakeOpsRunner struct {
	mu                     sync.Mutex
	calls                  []recordedOpsCall
	failCreateDBAlreadyExt bool
}

func (f *fakeOpsRunner) Run(_ context.Context, spec ops.CommandSpec) (ops.CommandResult, error) {
	if err := ops.ValidateCommandSpec(spec); err != nil {
		return ops.CommandResult{}, err
	}
	var stdinData string
	if spec.Stdin != nil {
		b, _ := io.ReadAll(spec.Stdin)
		stdinData = string(b)
	}
	f.mu.Lock()
	f.calls = append(f.calls, recordedOpsCall{
		Binary: spec.Binary,
		Args:   append([]string(nil), spec.Args...),
		Stdin:  stdinData,
	})
	failAlreadyExists := f.failCreateDBAlreadyExt
	f.mu.Unlock()

	if filepath.Base(spec.Binary) == "psql" && failAlreadyExists && strings.Contains(stdinData, "CREATE DATABASE") {
		return ops.CommandResult{Stderr: `ERROR:  database "app_shop" already exists`, ExitCode: 1},
			&ops.CommandError{Binary: spec.Binary, ExitCode: 1, Stderr: `ERROR:  database "app_shop" already exists`}
	}

	switch filepath.Base(spec.Binary) {
	case "pg_dump", "mysqldump":
		if spec.Stdout != nil {
			_, _ = io.WriteString(spec.Stdout, "CREATE TABLE demo(id int);\nINSERT INTO demo VALUES (1);\n")
		}
		return ops.CommandResult{ExitCode: 0}, nil
	case "journalctl":
		return ops.CommandResult{Stdout: "2026-12-30T10:00:00Z cron job executed cleanly\n", ExitCode: 0}, nil
	case "fail2ban-client":
		if len(spec.Args) == 1 && spec.Args[0] == "status" {
			return ops.CommandResult{Stdout: "Status\n|- Number of jail:\t1\n`- Jail list:\tsshd\n", ExitCode: 0}, nil
		}
		if len(spec.Args) == 2 && spec.Args[0] == "status" {
			return ops.CommandResult{Stdout: "Status for the jail: sshd\n|- Filter\n|  |- Currently failed:\t2\n|  |- Total failed:\t5\n`- Actions\n   |- Currently banned:\t1\n   |- Total banned:\t3\n   `- Banned IP list:\t198.51.100.42\n", ExitCode: 0}, nil
		}
		return ops.CommandResult{Stdout: "1\n", ExitCode: 0}, nil
	case "systemctl":
		if len(spec.Args) > 0 && spec.Args[0] == "show" {
			var b strings.Builder
			for i, svc := range ops.AllowedHostServices {
				if i > 0 {
					b.WriteByte('\n')
				}
				state := "inactive"
				sub := "dead"
				pid := 0
				if svc == "nginx" || svc == "postgresql" {
					state = "active"
					sub = "running"
					pid = 1000 + i
				}
				fmt.Fprintf(&b, "Id=%s.service\nLoadState=loaded\nActiveState=%s\nSubState=%s\nMemoryCurrent=1048576\nMainPID=%d\nDescription=%s daemon\n", svc, state, sub, pid, svc)
			}
			return ops.CommandResult{Stdout: b.String(), ExitCode: 0}, nil
		}
		return ops.CommandResult{Stdout: "ok\n", ExitCode: 0}, nil
	default:
		return ops.CommandResult{Stdout: "ok\n", ExitCode: 0}, nil
	}
}

type recordedAccessCall struct {
	Binary string
	Args   []string
}

type fakeAccessRunner struct {
	mu    sync.Mutex
	calls []recordedAccessCall
}

func (f *fakeAccessRunner) Run(_ context.Context, binary string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, recordedAccessCall{
		Binary: binary,
		Args:   append([]string(nil), args...),
	})
	f.mu.Unlock()

	switch filepath.Base(binary) {
	case "ftpwho":
		return []byte("12345 ftp_demo [0m5s] idle\n  client: 203.0.113.10 [203.0.113.10]\n  protocol: ftps\n"), nil
	case "who":
		return []byte("sftp_demo pts/0 2026-12-30 09:00 . 22345 (203.0.113.11)\n"), nil
	default:
		return []byte("ok\n"), nil
	}
}

func generateNodeAgentTestPubKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " deploy@panel"
}

func testWave2RuntimeConfig(t *testing.T, opsRunner ops.CommandRunner, accRunner access.CommandRunner) (AgentRuntimeConfig, string) {
	t.Helper()
	root := t.TempDir()
	cfg := AgentRuntimeConfig{
		UnixSocket:          filepath.Join(root, "run", "agent.sock"),
		AppsRoot:            filepath.Join(root, "srv", "apps"),
		SecretsDir:          filepath.Join(root, "etc", "platform", "secrets"),
		NginxManagedDir:     filepath.Join(root, "etc", "nginx", "platform-managed"),
		NginxStagingDir:     filepath.Join(root, "var", "lib", "nginx-staging"),
		SystemdUnitsDir:     filepath.Join(root, "etc", "systemd", "system"),
		LockDir:             filepath.Join(root, "run", "locks"),
		CgroupRoot:          filepath.Join(root, "sys", "fs", "cgroup"),
		SSHConfigPath:       filepath.Join(root, "etc", "ssh", "sshd_config.d", "50-hosting-panel-access.conf"),
		ProFTPDConfigPath:   filepath.Join(root, "etc", "proftpd", "conf.d", "50-hosting-panel-ftp.conf"),
		ProFTPDAuthUserFile: filepath.Join(root, "etc", "hosting-panel", "proftpd", "ftpd.passwd"),
		AccessStateDir:      filepath.Join(root, "var", "lib", "hosting-panel", "access"),
		BackupsDir:          filepath.Join(root, "var", "lib", "hosting-panel", "backups"),
		DumpsDir:            filepath.Join(root, "var", "lib", "hosting-panel", "dumps"),
		OpsRunner:           opsRunner,
		AccessRunner:        accRunner,
		DryRunOS:            true,
		AgentVersion:        "0.2.0-wave2",
	}
	return cfg, root
}

func TestNodeAgentWave2EndToEndAllEngines(t *testing.T) {
	opsRunner := &fakeOpsRunner{}
	accRunner := &fakeAccessRunner{}
	cfg, _ := testWave2RuntimeConfig(t, opsRunner, accRunner)

	client, cleanup := startTestNodeAgent(t, cfg)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const appID = "wave2-app"

	// Ensure app root exists first via existing RPC.
	userResp, err := client.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{
		AppId:   appID,
		ShortId: "wave2",
	})
	if err != nil {
		t.Fatalf("EnsureAppUser: %v", err)
	}

	// =========================================================================
	// 1. REAL FILE MANAGER ENGINE (12 RPCs)
	// =========================================================================
	t.Run("FileManager all 12 RPCs", func(t *testing.T) {
		if _, err := client.CreateEntry(ctx, &agentv1.CreateEntryRequest{
			AppId:   appID,
			RelPath: "site/nested",
			IsDir:   true,
			Mode:    0o750,
		}); err != nil {
			t.Fatalf("CreateEntry dir: %v", err)
		}

		w1, err := client.WriteFileAtomic(ctx, &agentv1.WriteFileAtomicRequest{
			AppId:   appID,
			RelPath: "site/nested/hello.txt",
			Content: []byte("hello wave2 file manager\nsecond line\n"),
			Mode:    0o640,
		})
		if err != nil {
			t.Fatalf("WriteFileAtomic initial: %v", err)
		}

		// Optimistic lock mismatch must return FailedPrecondition.
		if _, err := client.WriteFileAtomic(ctx, &agentv1.WriteFileAtomicRequest{
			AppId:          appID,
			RelPath:        "site/nested/hello.txt",
			Content:        []byte("stale"),
			ExpectedSha256: strings.Repeat("0", 64),
		}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("expected FailedPrecondition on expected_sha256 mismatch, got %v", err)
		}

		// Optimistic lock match + backup creation must succeed.
		w2, err := client.WriteFileAtomic(ctx, &agentv1.WriteFileAtomicRequest{
			AppId:          appID,
			RelPath:        "site/nested/hello.txt",
			Content:        []byte("hello wave2 updated\nneedle line\n"),
			CreateBackup:   true,
			ExpectedSha256: w1.GetSha256(),
		})
		if err != nil {
			t.Fatalf("WriteFileAtomic with backup: %v", err)
		}
		if w2.GetBackupRelPath() == "" {
			t.Fatal("expected backup_rel_path when create_backup=true")
		}

		// ReadFile full, bounded preview, and offset read.
		rfFull, err := client.ReadFile(ctx, &agentv1.ReadFileRequest{AppId: appID, RelPath: "site/nested/hello.txt"})
		if err != nil || string(rfFull.GetContent()) != "hello wave2 updated\nneedle line\n" || rfFull.GetTruncated() {
			t.Fatalf("ReadFile full: %+v err=%v", rfFull, err)
		}
		rfPart, err := client.ReadFile(ctx, &agentv1.ReadFileRequest{AppId: appID, RelPath: "site/nested/hello.txt", MaxBytes: 5})
		if err != nil || string(rfPart.GetContent()) != "hello" || !rfPart.GetTruncated() || rfPart.GetTotalSizeBytes() != rfFull.GetTotalSizeBytes() {
			t.Fatalf("ReadFile preview: %+v err=%v", rfPart, err)
		}
		rfOffset, err := client.ReadFile(ctx, &agentv1.ReadFileRequest{AppId: appID, RelPath: "site/nested/hello.txt", Offset: 6, MaxBytes: 5})
		if err != nil || string(rfOffset.GetContent()) != "wave2" || !rfOffset.GetTruncated() {
			t.Fatalf("ReadFile offset: %+v err=%v", rfOffset, err)
		}

		// StatEntry & ListDirectory
		stResp, err := client.StatEntry(ctx, &agentv1.StatEntryRequest{AppId: appID, RelPath: "site/nested/hello.txt"})
		if err != nil || stResp.GetEntry().GetSha256() != w2.GetSha256() {
			t.Fatalf("StatEntry: %+v err=%v", stResp, err)
		}
		lsResp, err := client.ListDirectory(ctx, &agentv1.ListDirectoryRequest{AppId: appID, RelPath: "site/nested"})
		if err != nil || len(lsResp.GetEntries()) < 2 {
			t.Fatalf("ListDirectory: %+v err=%v", lsResp, err)
		}

		// CopyEntry & MoveEntry (including overwrite)
		cpResp, err := client.CopyEntry(ctx, &agentv1.CopyEntryRequest{
			AppId:      appID,
			SrcRelPath: "site/nested/hello.txt",
			DstRelPath: "site/nested/copy.txt",
		})
		if err != nil || cpResp.GetFilesCopied() != 1 {
			t.Fatalf("CopyEntry: %+v err=%v", cpResp, err)
		}
		if _, err := client.MoveEntry(ctx, &agentv1.MoveEntryRequest{
			AppId:      appID,
			SrcRelPath: "site/nested/copy.txt",
			DstRelPath: "site/nested/hello.txt",
			Overwrite:  false,
		}); status.Code(err) != codes.AlreadyExists {
			t.Fatalf("expected AlreadyExists on non-overwrite MoveEntry, got %v", err)
		}
		mvResp, err := client.MoveEntry(ctx, &agentv1.MoveEntryRequest{
			AppId:      appID,
			SrcRelPath: "site/nested/copy.txt",
			DstRelPath: "site/nested/moved.txt",
		})
		if err != nil || mvResp.GetEntry().GetRelPath() != "site/nested/moved.txt" {
			t.Fatalf("MoveEntry: %+v err=%v", mvResp, err)
		}

		// ChmodEntries
		chResp, err := client.ChmodEntries(ctx, &agentv1.ChmodEntriesRequest{
			AppId:    appID,
			RelPaths: []string{"site/nested/moved.txt"},
			Mode:     0o600,
		})
		if err != nil || chResp.GetUpdatedCount() != 1 {
			t.Fatalf("ChmodEntries: %+v err=%v", chResp, err)
		}

		// SearchFiles (content)
		srResp, err := client.SearchFiles(ctx, &agentv1.SearchFilesRequest{
			AppId:         appID,
			RelPath:       "site",
			Query:         "needle",
			SearchContent: true,
		})
		if err != nil || len(srResp.GetMatches()) == 0 {
			t.Fatalf("SearchFiles: %+v err=%v", srResp, err)
		}

		// CompressEntries & ExtractArchiveFile
		zipResp, err := client.CompressEntries(ctx, &agentv1.CompressEntriesRequest{
			AppId:             appID,
			RelPaths:          []string{"site/nested"},
			DstArchiveRelPath: "site/bundle.tar.gz",
			Format:            agentv1.ArchiveFormat_ARCHIVE_FORMAT_TAR_GZ,
		})
		if err != nil || zipResp.GetEntryCount() < 2 {
			t.Fatalf("CompressEntries: %+v err=%v", zipResp, err)
		}
		extResp, err := client.ExtractArchiveFile(ctx, &agentv1.ExtractArchiveFileRequest{
			AppId:          appID,
			ArchiveRelPath: "site/bundle.tar.gz",
			DstDirRelPath:  "site/extracted",
		})
		if err != nil || extResp.GetExtractedCount() < 2 {
			t.Fatalf("ExtractArchiveFile: %+v err=%v", extResp, err)
		}

		// DeleteEntries (trash + permanent)
		delTrash, err := client.DeleteEntries(ctx, &agentv1.DeleteEntriesRequest{
			AppId:     appID,
			RelPaths:  []string{"site/nested/moved.txt"},
			Permanent: false,
		})
		if err != nil || delTrash.GetDeletedCount() != 1 || len(delTrash.GetTrashedIds()) != 1 {
			t.Fatalf("DeleteEntries trash: %+v err=%v", delTrash, err)
		}
		delPerm, err := client.DeleteEntries(ctx, &agentv1.DeleteEntriesRequest{
			AppId:     appID,
			RelPaths:  []string{"site/bundle.tar.gz"},
			Permanent: true,
		})
		if err != nil || delPerm.GetDeletedCount() != 1 {
			t.Fatalf("DeleteEntries permanent: %+v err=%v", delPerm, err)
		}

		// Symlink escape on disk MUST map to codes.PermissionDenied.
		if err := os.Symlink("/etc/passwd", filepath.Join(userResp.GetAppDir(), "evil_link")); err != nil {
			t.Fatalf("create escape symlink: %v", err)
		}
		if _, err := client.ReadFile(ctx, &agentv1.ReadFileRequest{
			AppId:   appID,
			RelPath: "evil_link",
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("expected PermissionDenied on escaping symlink ReadFile, got %v", err)
		}
		_ = os.Remove(filepath.Join(userResp.GetAppDir(), "evil_link"))
	})

	// =========================================================================
	// 2. REAL ACCESS & TERMINAL ENGINE (6 RPCs)
	// =========================================================================
	t.Run("Access & Terminal all 6 RPCs", func(t *testing.T) {
		pwHash, err := access.HashFTPPasswordWithCost("VeryStrongFTPPass1!", 4)
		if err != nil {
			t.Fatalf("HashFTPPasswordWithCost: %v", err)
		}

		syncResp, err := client.SyncAccessAccount(ctx, &agentv1.SyncAccessAccountRequest{
			AppId:        appID,
			AccountId:    "acc-1",
			Username:     "sftp_demo",
			Protocol:     agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS,
			HomeSubpath:  "site",
			ReadOnly:     true,
			PasswordHash: pwHash,
			IpAllowlist:  []string{"203.0.113.0/24"},
			Enabled:      true,
			Uid:          2001,
			Gid:          2001,
			ShortId:      "wave2",
		})
		if err != nil {
			t.Fatalf("SyncAccessAccount: %v", err)
		}
		if !syncResp.GetSshReloaded() || !syncResp.GetFtpReloaded() || syncResp.GetConfigSha256() == "" {
			t.Fatalf("unexpected SyncAccessAccount response: %+v", syncResp)
		}

		sshBytes, err := os.ReadFile(cfg.SSHConfigPath)
		if err != nil || !strings.Contains(string(sshBytes), "Match User sftp_demo") {
			t.Fatalf("expected rendered sshd drop-in at %s, err=%v content=%q", cfg.SSHConfigPath, err, string(sshBytes))
		}
		ftpBytes, err := os.ReadFile(cfg.ProFTPDAuthUserFile)
		if err != nil || !strings.Contains(string(ftpBytes), "sftp_demo:") {
			t.Fatalf("expected rendered ftpd.passwd at %s, err=%v", cfg.ProFTPDAuthUserFile, err)
		}

		// Cross-app SyncAccessAccount takeover and DeleteAccessAccount MUST fail closed.
		if _, err := client.SyncAccessAccount(ctx, &agentv1.SyncAccessAccountRequest{
			AppId:    "other-app",
			Username: "sftp_demo",
			Protocol: agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP,
			Enabled:  true,
		}); status.Code(err) != codes.AlreadyExists {
			t.Fatalf("expected AlreadyExists on cross-app SyncAccessAccount takeover, got %v", err)
		}
		if _, err := client.DeleteAccessAccount(ctx, &agentv1.DeleteAccessAccountRequest{
			AppId:    "other-app",
			Username: "sftp_demo",
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("expected PermissionDenied on cross-app DeleteAccessAccount, got %v", err)
		}

		// SyncSSHKeys writes real ~/.ssh/authorized_keys (0600) inside app root.
		keyResp, err := client.SyncSSHKeys(ctx, &agentv1.SyncSSHKeysRequest{
			AppId:    appID,
			Username: "sftp_demo",
			HomeDir:  userResp.GetAppDir(),
			Keys:     []*agentv1.SSHAuthorizedKey{{PublicKey: generateNodeAgentTestPubKey(t)}},
		})
		if err != nil || keyResp.GetKeyCount() != 1 || keyResp.GetSha256() == "" {
			t.Fatalf("SyncSSHKeys: %+v err=%v", keyResp, err)
		}
		if fi, err := os.Stat(keyResp.GetAuthorizedKeysPath()); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("authorized_keys stat=%v err=%v", fi, err)
		}

		// OpenTerminalStream live PTY + ListActiveAccessSessions + KickAccessSession!
		termCtx, termCancel := context.WithTimeout(ctx, 10*time.Second)
		defer termCancel()
		stream, err := client.OpenTerminalStream(termCtx)
		if err != nil {
			t.Fatalf("OpenTerminalStream: %v", err)
		}
		if err := stream.Send(&agentv1.TerminalInput{
			Payload: &agentv1.TerminalInput_Init{
				Init: &agentv1.TerminalInit{
					AppId:      appID,
					Username:   "sftp_demo",
					WorkingDir: "site",
					Cols:       80,
					Rows:       24,
				},
			},
		}); err != nil {
			t.Fatalf("send terminal init: %v", err)
		}
		firstFrame, err := stream.Recv()
		if err != nil || firstFrame.GetSessionId() == "" {
			t.Fatalf("terminal init recv: %+v err=%v", firstFrame, err)
		}

		// Verify ListActiveAccessSessions sees the live PTY session + host SSH/FTPS sessions.
		sessResp, err := client.ListActiveAccessSessions(ctx, &agentv1.ListActiveAccessSessionsRequest{AppId: appID})
		if err != nil {
			t.Fatalf("ListActiveAccessSessions: %v", err)
		}
		foundPTY := false
		for _, s := range sessResp.GetSessions() {
			if s.GetSessionId() == firstFrame.GetSessionId() {
				foundPTY = true
			}
		}
		if !foundPTY {
			t.Fatalf("expected live PTY session %q in ListActiveAccessSessions, got %+v", firstFrame.GetSessionId(), sessResp.GetSessions())
		}

		// Cross-app PTY session kick (by session_id and by pid) MUST fail closed with PermissionDenied.
		var ptyPID int32
		for _, s := range sessResp.GetSessions() {
			if s.GetSessionId() == firstFrame.GetSessionId() {
				ptyPID = s.GetPid()
			}
		}
		if _, err := client.KickAccessSession(ctx, &agentv1.KickAccessSessionRequest{
			AppId:     "other-app",
			SessionId: firstFrame.GetSessionId(),
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("expected PermissionDenied on cross-app KickAccessSession by session_id, got %v", err)
		}
		if _, err := client.KickAccessSession(ctx, &agentv1.KickAccessSessionRequest{
			AppId: "other-app",
			Pid:   ptyPID,
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("expected PermissionDenied on cross-app KickAccessSession by pid, got %v", err)
		}

		// Arbitrary host PID (not belonging to an active session of this app) MUST fail closed with NotFound and NEVER run kill.
		accRunner.mu.Lock()
		callsBeforeArbKick := len(accRunner.calls)
		accRunner.mu.Unlock()
		if _, err := client.KickAccessSession(ctx, &agentv1.KickAccessSessionRequest{
			AppId: appID,
			Pid:   99999,
		}); status.Code(err) != codes.NotFound {
			t.Fatalf("expected NotFound on arbitrary host PID kick, got %v", err)
		}
		accRunner.mu.Lock()
		for _, c := range accRunner.calls[callsBeforeArbKick:] {
			if filepath.Base(c.Binary) == "kill" {
				t.Fatalf("kill MUST NOT be invoked for arbitrary host PID: %+v", c)
			}
		}
		accRunner.mu.Unlock()

		// Verified active SSH session PID (22345 for sftp_demo from fakeAccessRunner `who`) MUST succeed.
		kickSSHResp, err := client.KickAccessSession(ctx, &agentv1.KickAccessSessionRequest{
			AppId: appID,
			Pid:   22345,
		})
		if err != nil || !kickSSHResp.GetTerminated() {
			t.Fatalf("KickAccessSession verified SSH PID 22345: %+v err=%v", kickSSHResp, err)
		}

		// Kick the live PTY session via KickAccessSession!
		kickResp, err := client.KickAccessSession(ctx, &agentv1.KickAccessSessionRequest{
			AppId:     appID,
			SessionId: firstFrame.GetSessionId(),
		})
		if err != nil || !kickResp.GetTerminated() {
			t.Fatalf("KickAccessSession PTY: %+v err=%v", kickResp, err)
		}
		for {
			_, rerr := stream.Recv()
			if errors.Is(rerr, io.EOF) {
				break
			}
			if rerr != nil {
				break
			}
		}
		_ = stream.CloseSend()

		// DeleteAccessAccount removes both SSH and FTPS entries.
		delResp, err := client.DeleteAccessAccount(ctx, &agentv1.DeleteAccessAccountRequest{
			AppId:    appID,
			Username: "sftp_demo",
		})
		if err != nil || !delResp.GetDeleted() || !delResp.GetSshReloaded() || !delResp.GetFtpReloaded() {
			t.Fatalf("DeleteAccessAccount: %+v err=%v", delResp, err)
		}
	})

	// =========================================================================
	// 3. REAL OPS ENGINES (15 RPCs: Cron, DB, Backups+S3, Security, Services)
	// =========================================================================
	t.Run("Ops Cron, Database, Encrypted Backup+S3, Security, Services all 15 RPCs", func(t *testing.T) {
		// Cron (3 RPCs)
		cronResp, err := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{
			AppId:          appID,
			ShortId:        "wave2",
			JobId:          "nightly",
			Name:           "Nightly cleanup",
			Schedule:       "0 2 * * *",
			CommandArgv:    []string{"/usr/bin/php", "artisan", "cleanup"},
			WorkingDir:     userResp.GetAppDir(),
			TimeoutSeconds: 120,
			MemoryMaxMb:    256,
			Enabled:        true,
		})
		if err != nil || cronResp.GetOnCalendar() != "*-*-* 02:00:00" || cronResp.GetUnitSha256() == "" {
			t.Fatalf("ApplyCronUnit: %+v err=%v", cronResp, err)
		}
		if _, err := os.Stat(filepath.Join(cfg.SystemdUnitsDir, cronResp.GetTimerUnitName())); err != nil {
			t.Fatalf("expected cron timer unit on disk: %v", err)
		}
		runResp, err := client.RunCronNow(ctx, &agentv1.RunCronNowRequest{AppId: appID, JobId: "nightly"})
		if err != nil || runResp.GetExitCode() != 0 || !strings.Contains(runResp.GetOutput(), "cron job executed cleanly") {
			t.Fatalf("RunCronNow: %+v err=%v", runResp, err)
		}
		rmCron, err := client.RemoveCronUnit(ctx, &agentv1.RemoveCronUnitRequest{AppId: appID, JobId: "nightly"})
		if err != nil || !rmCron.GetRemoved() {
			t.Fatalf("RemoveCronUnit: %+v err=%v", rmCron, err)
		}

		// Databases (4 RPCs)
		provResp, err := client.ProvisionDatabase(ctx, &agentv1.ProvisionDatabaseRequest{
			AppId:        appID,
			Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
			DatabaseName: "app_shop",
			Username:     "user_shop",
			Password:     "SecretPass!1234",
		})
		if err != nil || !provResp.GetCreated() || provResp.GetPort() != 5432 {
			t.Fatalf("ProvisionDatabase: %+v err=%v", provResp, err)
		}
		// PostgreSQL RotatePassword compatibility: if CREATE DATABASE fails with "already exists",
		// ProvisionDatabase falls back to RotatePassword and returns Created=false.
		opsRunner.mu.Lock()
		opsRunner.failCreateDBAlreadyExt = true
		opsRunner.mu.Unlock()
		rotResp, err := client.ProvisionDatabase(ctx, &agentv1.ProvisionDatabaseRequest{
			AppId:        appID,
			Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
			DatabaseName: "app_shop",
			Username:     "user_shop",
			Password:     "RotatedPass!5678",
		})
		opsRunner.mu.Lock()
		opsRunner.failCreateDBAlreadyExt = false
		opsRunner.mu.Unlock()
		if err != nil || rotResp.GetCreated() {
			t.Fatalf("ProvisionDatabase existing PG password rotation: resp=%+v err=%v", rotResp, err)
		}
		dumpPath := filepath.Join(cfg.DumpsDir, appID, "app_shop.sql.gz")
		// Cross-tenant and host paths MUST be rejected fail-closed with PermissionDenied.
		if _, err := client.DumpDatabase(ctx, &agentv1.DumpDatabaseRequest{
			AppId:        appID,
			Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
			DatabaseName: "app_shop",
			OutputPath:   filepath.Join(cfg.DumpsDir, "other-app", "evil.sql.gz"),
			Gzip:         true,
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("expected PermissionDenied on cross-tenant DumpDatabase, got %v", err)
		}
		if _, err := client.RestoreDatabase(ctx, &agentv1.RestoreDatabaseRequest{
			AppId:        appID,
			Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
			DatabaseName: "app_shop",
			InputPath:    "/etc/passwd",
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("expected PermissionDenied on host RestoreDatabase, got %v", err)
		}
		if _, err := client.CreateAppBackup(ctx, &agentv1.CreateAppBackupRequest{
			AppId:         appID,
			SnapshotId:    "bad-snap",
			IncludeFiles:  true,
			LocalDestPath: filepath.Join(cfg.BackupsDir, "other-app", "bad.tar.gz"),
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("expected PermissionDenied on cross-tenant CreateAppBackup, got %v", err)
		}
		dumpResp, err := client.DumpDatabase(ctx, &agentv1.DumpDatabaseRequest{
			AppId:        appID,
			Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
			DatabaseName: "app_shop",
			Username:     "postgres",
			OutputPath:   dumpPath,
			Gzip:         true,
		})
		if err != nil || dumpResp.GetSizeBytes() == 0 || dumpResp.GetSha256() == "" {
			t.Fatalf("DumpDatabase: %+v err=%v", dumpResp, err)
		}
		restDB, err := client.RestoreDatabase(ctx, &agentv1.RestoreDatabaseRequest{
			AppId:          appID,
			Engine:         agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
			DatabaseName:   "app_shop",
			Username:       "postgres",
			InputPath:      dumpPath,
			ExpectedSha256: dumpResp.GetSha256(),
		})
		if err != nil || !restDB.GetRestored() {
			t.Fatalf("RestoreDatabase: %+v err=%v", restDB, err)
		}
		dropResp, err := client.DropDatabase(ctx, &agentv1.DropDatabaseRequest{
			AppId:        appID,
			Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
			DatabaseName: "app_shop",
			Username:     "user_shop",
			DropUser:     true,
		})
		if err != nil || !dropResp.GetDropped() {
			t.Fatalf("DropDatabase: %+v err=%v", dropResp, err)
		}

		// Backups (2 RPCs: real AES-256-GCM encrypted backup + S3 SigV4 upload + S3 download + restore)
		var s3Mu sync.Mutex
		s3Objects := make(map[string][]byte)
		s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
				http.Error(w, "missing sigv4", http.StatusForbidden)
				return
			}
			s3Mu.Lock()
			defer s3Mu.Unlock()
			switch r.Method {
			case http.MethodPut:
				body, _ := io.ReadAll(r.Body)
				s3Objects[r.URL.Path] = body
				w.Header().Set("ETag", `"etag-1"`)
				w.WriteHeader(http.StatusOK)
			case http.MethodGet:
				data, ok := s3Objects[r.URL.Path]
				if !ok {
					http.NotFound(w, r)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(data)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		}))
		defer s3Srv.Close()

		encKey := bytes.Repeat([]byte{0x7a}, 32)
		s3Target := &agentv1.BackupS3Target{
			Endpoint:        s3Srv.URL,
			Region:          "us-east-1",
			Bucket:          "panel-backups",
			Prefix:          "nodes/n1",
			AccessKeyId:     "AKIAEXAMPLE",
			SecretAccessKey: "SECRETEXAMPLEKEY",
			ForcePathStyle:  true,
		}
		bkResp, err := client.CreateAppBackup(ctx, &agentv1.CreateAppBackupRequest{
			AppId:            appID,
			SnapshotId:       "snap-20261230",
			IncludeFiles:     true,
			IncludeDatabases: true,
			Databases: []*agentv1.BackupDatabaseSpec{{
				Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
				DatabaseName: "app_shop",
				Username:     "postgres",
			}},
			S3Target:      s3Target,
			EncryptionKey: encKey,
		})
		if err != nil || !bkResp.GetEncrypted() || !strings.HasPrefix(bkResp.GetStoragePath(), "s3://panel-backups/") {
			t.Fatalf("CreateAppBackup: %+v err=%v", bkResp, err)
		}

		restoreTarget := filepath.Join(userResp.GetAppDir(), "restored-copy")
		restBk, err := client.RestoreAppBackup(ctx, &agentv1.RestoreAppBackupRequest{
			AppId:            appID,
			SnapshotId:       "snap-20261230",
			StoragePath:      bkResp.GetStoragePath(),
			S3Target:         s3Target,
			TargetAppDir:     restoreTarget,
			RestoreFiles:     true,
			RestoreDatabases: true,
			Databases: []*agentv1.BackupDatabaseSpec{{
				Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
				DatabaseName: "app_shop",
				Username:     "postgres",
			}},
			EncryptionKey:  encKey,
			ExpectedSha256: bkResp.GetSha256(),
		})
		if err != nil || !restBk.GetRestored() || restBk.GetDatabasesRestored() != 1 {
			t.Fatalf("RestoreAppBackup: %+v err=%v", restBk, err)
		}
		restoredFile, err := os.ReadFile(filepath.Join(restoreTarget, "site", "nested", "hello.txt"))
		if err != nil || !strings.Contains(string(restoredFile), "hello wave2 updated") {
			t.Fatalf("expected restored file content, got %q err=%v", string(restoredFile), err)
		}

		// Security (4 RPCs: Firewall + Fail2Ban)
		fwAdd, err := client.ApplyFirewallRule(ctx, &agentv1.ApplyFirewallRuleRequest{
			RuleId:     "rule-443",
			Direction:  "in",
			Action:     "allow",
			Protocol:   "tcp",
			PortRange:  "443",
			SourceCidr: "any",
			Comment:    "https",
		})
		if err != nil || !fwAdd.GetApplied() {
			t.Fatalf("ApplyFirewallRule: %+v err=%v", fwAdd, err)
		}
		fwDel, err := client.DeleteFirewallRule(ctx, &agentv1.DeleteFirewallRuleRequest{
			RuleId:     "rule-443",
			Direction:  "in",
			Action:     "allow",
			Protocol:   "tcp",
			PortRange:  "443",
			SourceCidr: "any",
		})
		if err != nil || !fwDel.GetDeleted() {
			t.Fatalf("DeleteFirewallRule: %+v err=%v", fwDel, err)
		}
		jailsResp, err := client.ListFail2BanJails(ctx, &agentv1.ListFail2BanJailsRequest{})
		if err != nil || !jailsResp.GetAvailable() || len(jailsResp.GetJails()) != 1 || jailsResp.GetJails()[0].GetCurrentlyBanned() != 1 {
			t.Fatalf("ListFail2BanJails: %+v err=%v", jailsResp, err)
		}
		unbanResp, err := client.UnbanIP(ctx, &agentv1.UnbanIPRequest{Jail: "sshd", IpAddress: "198.51.100.42"})
		if err != nil || !unbanResp.GetUnbanned() {
			t.Fatalf("UnbanIP: %+v err=%v", unbanResp, err)
		}

		// Host Services (2 RPCs)
		svcsResp, err := client.ListHostServices(ctx, &agentv1.ListHostServicesRequest{})
		if err != nil || len(svcsResp.GetServices()) != len(ops.AllowedHostServices) {
			t.Fatalf("ListHostServices: count=%d want=%d err=%v", len(svcsResp.GetServices()), len(ops.AllowedHostServices), err)
		}
		mgrResp, err := client.ManageHostService(ctx, &agentv1.ManageHostServiceRequest{
			Name:   "nginx",
			Action: agentv1.ProcessAction_PROCESS_ACTION_RELOAD,
		})
		if err != nil || mgrResp.GetService().GetActiveState() != "active" {
			t.Fatalf("ManageHostService: %+v err=%v", mgrResp, err)
		}

		// Plain SQL DumpDatabase (gzip=false) + RestoreDatabase SHA-256 mismatch fail-closed.
		plainDumpPath := filepath.Join(cfg.DumpsDir, appID, "app_shop.sql")
		plainDump, err := client.DumpDatabase(ctx, &agentv1.DumpDatabaseRequest{
			AppId:        appID,
			Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
			DatabaseName: "app_shop",
			Username:     "postgres",
			OutputPath:   plainDumpPath,
			Gzip:         false,
		})
		if err != nil || plainDump.GetSizeBytes() == 0 {
			t.Fatalf("DumpDatabase plain SQL: %+v err=%v", plainDump, err)
		}
		rawSQL, err := os.ReadFile(plainDumpPath)
		if err != nil || !strings.Contains(string(rawSQL), "CREATE TABLE demo") {
			t.Fatalf("expected plain SQL dump contents, got %q err=%v", string(rawSQL), err)
		}
		if _, err := client.RestoreDatabase(ctx, &agentv1.RestoreDatabaseRequest{
			AppId:          appID,
			Engine:         agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
			DatabaseName:   "app_shop",
			Username:       "postgres",
			InputPath:      plainDumpPath,
			ExpectedSha256: strings.Repeat("0", 64),
		}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("expected FailedPrecondition on RestoreDatabase sha256 mismatch, got %v", err)
		}

		// Disabled Cron Unit write.
		disCron, err := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{
			AppId:       appID,
			ShortId:     "wave2",
			JobId:       "disabled-job",
			Schedule:    "@hourly",
			CommandArgv: []string{"/usr/bin/php", "artisan"},
			WorkingDir:  userResp.GetAppDir(),
			Enabled:     false,
		})
		if err != nil || disCron.GetEnabled() {
			t.Fatalf("ApplyCronUnit(enabled=false): %+v err=%v", disCron, err)
		}
	})
}

func TestNodeAgentWave2DefaultDryRunOSWiring(t *testing.T) {
	cfg, _ := testWave2RuntimeConfig(t, nil, nil)
	client, cleanup := startTestNodeAgent(t, cfg)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := client.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{
		AppId:   "dryrun-app",
		ShortId: "dryrun",
	}); err != nil {
		t.Fatalf("EnsureAppUser: %v", err)
	}

	svcs, err := client.ListHostServices(ctx, &agentv1.ListHostServicesRequest{})
	if err != nil || len(svcs.GetServices()) != len(ops.AllowedHostServices) {
		t.Fatalf("dry-run ListHostServices: %+v err=%v", svcs, err)
	}
	jails, err := client.ListFail2BanJails(ctx, &agentv1.ListFail2BanJailsRequest{})
	if err != nil || !jails.GetAvailable() {
		t.Fatalf("dry-run ListFail2BanJails: %+v err=%v", jails, err)
	}
	dumpPath := filepath.Join(cfg.DumpsDir, "dryrun-app", "dryrun-dump.sql.gz")
	if resp, err := client.DumpDatabase(ctx, &agentv1.DumpDatabaseRequest{
		AppId:        "dryrun-app",
		Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
		DatabaseName: "app_dry",
		OutputPath:   dumpPath,
		Gzip:         true,
	}); err != nil || resp.GetSizeBytes() == 0 {
		t.Fatalf("dry-run DumpDatabase: %+v err=%v", resp, err)
	}

	// Delegated empty OutputPath resolves strictly beneath cfg.DumpsDir/<appId>.
	if resp, err := client.DumpDatabase(ctx, &agentv1.DumpDatabaseRequest{
		AppId:        "dryrun-app",
		Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
		DatabaseName: "app_dry",
		OutputPath:   "",
		Gzip:         true,
	}); err != nil || resp.GetSizeBytes() == 0 || !strings.HasPrefix(resp.GetOutputPath(), filepath.Join(cfg.DumpsDir, "dryrun-app")+string(filepath.Separator)) || !strings.HasSuffix(resp.GetOutputPath(), ".sql.gz") {
		t.Fatalf("dry-run delegated DumpDatabase: %+v err=%v", resp, err)
	}

	// Delegated empty WorkingDir resolves strictly to cfg.AppsRoot/<appId>/current;
	// explicit escaping WorkingDir is still rejected PermissionDenied.
	cronResp, err := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{
		AppId:       "dryrun-app",
		ShortId:     "dryrun",
		JobId:       "delegated",
		Name:        "Delegated WorkingDir",
		Schedule:    "@hourly",
		CommandArgv: []string{"/bin/echo", "ok"},
		WorkingDir:  "",
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("ApplyCronUnit delegated WorkingDir: %v", err)
	}
	unitBytes, err := os.ReadFile(filepath.Join(cfg.SystemdUnitsDir, cronResp.GetServiceUnitName()))
	if err != nil {
		t.Fatalf("read delegated cron unit: %v", err)
	}
	wantWD := "WorkingDirectory=" + filepath.Join(cfg.AppsRoot, "dryrun-app", "current")
	if !strings.Contains(string(unitBytes), wantWD) {
		t.Fatalf("expected %q in cron unit:\n%s", wantWD, string(unitBytes))
	}
	if _, err := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{
		AppId:       "dryrun-app",
		ShortId:     "dryrun",
		JobId:       "escape",
		Name:        "Escape WorkingDir",
		Schedule:    "@hourly",
		CommandArgv: []string{"/bin/echo", "nope"},
		WorkingDir:  "/srv/apps/dryrun-app/current",
		Enabled:     true,
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for escaping WorkingDir, got %v", err)
	}
}

func TestResolveAppOwnerUIDGIDAndFailClosedRoot(t *testing.T) {
	// Root-owned directory (/tmp or /) must fail closed when running as euid=0.
	if _, _, err := resolveAppOwnerUIDGID("/", "root", 0); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for root-owned dir when euid=0, got %v", err)
	}

	// Non-root test dir resolves to the current user's non-zero UID/GID.
	dir := t.TempDir()
	uid, gid, err := resolveAppOwnerUIDGID(dir, "", os.Geteuid())
	if err != nil {
		t.Fatalf("resolveAppOwnerUIDGID(tempdir): %v", err)
	}
	if os.Geteuid() != 0 && (int(uid) != os.Geteuid() || int(gid) != os.Getegid()) {
		t.Fatalf("expected uid=%d gid=%d, got uid=%d gid=%d", os.Geteuid(), os.Getegid(), uid, gid)
	}
}
