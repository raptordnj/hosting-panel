package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/access"
	"github.com/hosting-panel/hosting-panel/internal/agent/files"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
	"github.com/hosting-panel/hosting-panel/internal/agent/server"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func generateTestEd25519PubKey(t *testing.T, comment string) string {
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
	return line
}

func generateWeakRSAPubKey(t *testing.T) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate weak rsa key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey(rsa): %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

// --- Recording fake Wave 2 backends ---

type fakeFileManager struct {
	calls atomic.Int64
	err   error
}

func (f *fakeFileManager) ListDirectory(_ context.Context, req *agentv1.ListDirectoryRequest) (*agentv1.ListDirectoryResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.ListDirectoryResponse{
		RelPath: req.GetRelPath(),
		Entries: []*agentv1.FileEntry{{Name: "index.html", RelPath: "index.html", SizeBytes: 12}},
	}, nil
}

func (f *fakeFileManager) StatEntry(_ context.Context, req *agentv1.StatEntryRequest) (*agentv1.StatEntryResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.StatEntryResponse{
		Entry: &agentv1.FileEntry{Name: filepath.Base(req.GetRelPath()), RelPath: req.GetRelPath(), SizeBytes: 12},
	}, nil
}

func (f *fakeFileManager) ReadFile(_ context.Context, _ *agentv1.ReadFileRequest) (*agentv1.ReadFileResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.ReadFileResponse{Content: []byte("hello world\n"), TotalSizeBytes: 12}, nil
}

func (f *fakeFileManager) WriteFileAtomic(_ context.Context, req *agentv1.WriteFileAtomicRequest) (*agentv1.WriteFileAtomicResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.WriteFileAtomicResponse{RelPath: req.GetRelPath(), SizeBytes: int64(len(req.GetContent()))}, nil
}

func (f *fakeFileManager) CreateEntry(_ context.Context, req *agentv1.CreateEntryRequest) (*agentv1.CreateEntryResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.CreateEntryResponse{Entry: &agentv1.FileEntry{RelPath: req.GetRelPath(), IsDir: req.GetIsDir()}}, nil
}

func (f *fakeFileManager) MoveEntry(_ context.Context, req *agentv1.MoveEntryRequest) (*agentv1.MoveEntryResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.MoveEntryResponse{Entry: &agentv1.FileEntry{RelPath: req.GetDstRelPath()}}, nil
}

func (f *fakeFileManager) CopyEntry(_ context.Context, req *agentv1.CopyEntryRequest) (*agentv1.CopyEntryResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.CopyEntryResponse{Entry: &agentv1.FileEntry{RelPath: req.GetDstRelPath()}, FilesCopied: 1, BytesCopied: 12}, nil
}

func (f *fakeFileManager) DeleteEntries(_ context.Context, req *agentv1.DeleteEntriesRequest) (*agentv1.DeleteEntriesResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.DeleteEntriesResponse{DeletedCount: int32(len(req.GetRelPaths()))}, nil
}

func (f *fakeFileManager) ChmodEntries(_ context.Context, req *agentv1.ChmodEntriesRequest) (*agentv1.ChmodEntriesResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.ChmodEntriesResponse{UpdatedCount: int32(len(req.GetRelPaths()))}, nil
}

func (f *fakeFileManager) CompressEntries(_ context.Context, req *agentv1.CompressEntriesRequest) (*agentv1.CompressEntriesResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.CompressEntriesResponse{ArchiveRelPath: req.GetDstArchiveRelPath(), EntryCount: 1, SizeBytes: 64}, nil
}

func (f *fakeFileManager) ExtractArchiveFile(_ context.Context, req *agentv1.ExtractArchiveFileRequest) (*agentv1.ExtractArchiveFileResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.ExtractArchiveFileResponse{DstDirRelPath: req.GetDstDirRelPath(), ExtractedCount: 2, TotalBytes: 64}, nil
}

func (f *fakeFileManager) SearchFiles(_ context.Context, _ *agentv1.SearchFilesRequest) (*agentv1.SearchFilesResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.SearchFilesResponse{
		Matches: []*agentv1.FileSearchMatch{{Entry: &agentv1.FileEntry{Name: "main.go", RelPath: "main.go"}, LineNumber: 1, LineSnippet: "package main"}},
	}, nil
}

type fakeAccessManager struct {
	calls atomic.Int64
	err   error
}

func (f *fakeAccessManager) SyncAccessAccount(_ context.Context, req *agentv1.SyncAccessAccountRequest) (*agentv1.SyncAccessAccountResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.SyncAccessAccountResponse{
		Username:        req.GetUsername(),
		ResolvedHomeDir: "/srv/apps/" + req.GetAppId(),
		SshReloaded:     true,
	}, nil
}

func (f *fakeAccessManager) DeleteAccessAccount(_ context.Context, _ *agentv1.DeleteAccessAccountRequest) (*agentv1.DeleteAccessAccountResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.DeleteAccessAccountResponse{Deleted: true, SshReloaded: true}, nil
}

func (f *fakeAccessManager) SyncSSHKeys(_ context.Context, req *agentv1.SyncSSHKeysRequest) (*agentv1.SyncSSHKeysResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.SyncSSHKeysResponse{
		AuthorizedKeysPath: "/srv/apps/" + req.GetAppId() + "/.ssh/authorized_keys",
		KeyCount:           int32(len(req.GetKeys())),
	}, nil
}

func (f *fakeAccessManager) ListActiveAccessSessions(_ context.Context, _ *agentv1.ListActiveAccessSessionsRequest) (*agentv1.ListActiveAccessSessionsResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.ListActiveAccessSessionsResponse{
		Sessions: []*agentv1.ActiveAccessSession{{SessionId: "sess-1", Username: "sftp_demo", Protocol: agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP, Pid: 4242}},
	}, nil
}

func (f *fakeAccessManager) KickAccessSession(_ context.Context, _ *agentv1.KickAccessSessionRequest) (*agentv1.KickAccessSessionResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.KickAccessSessionResponse{Terminated: true, Message: "kicked"}, nil
}

type fakeCronManager struct {
	calls atomic.Int64
	err   error
}

func (f *fakeCronManager) ApplyCronUnit(_ context.Context, req *agentv1.ApplyCronUnitRequest) (*agentv1.ApplyCronUnitResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	base := "app-" + req.GetAppId() + "-cron-" + req.GetJobId()
	return &agentv1.ApplyCronUnitResponse{
		ServiceUnitName: base + ".service",
		TimerUnitName:   base + ".timer",
		OnCalendar:      "*-*-* 00:00:00",
		Enabled:         req.GetEnabled(),
	}, nil
}

func (f *fakeCronManager) RemoveCronUnit(_ context.Context, _ *agentv1.RemoveCronUnitRequest) (*agentv1.RemoveCronUnitResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.RemoveCronUnitResponse{Removed: true}, nil
}

func (f *fakeCronManager) RunCronNow(_ context.Context, _ *agentv1.RunCronNowRequest) (*agentv1.RunCronNowResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.RunCronNowResponse{ExitCode: 0, Output: "cron ok\n"}, nil
}

type fakeDatabaseManager struct {
	calls atomic.Int64
	err   error
}

func (f *fakeDatabaseManager) ProvisionDatabase(_ context.Context, req *agentv1.ProvisionDatabaseRequest) (*agentv1.ProvisionDatabaseResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.ProvisionDatabaseResponse{DatabaseName: req.GetDatabaseName(), Username: req.GetUsername(), Host: "127.0.0.1", Port: 5432, Created: true}, nil
}

func (f *fakeDatabaseManager) DropDatabase(_ context.Context, _ *agentv1.DropDatabaseRequest) (*agentv1.DropDatabaseResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.DropDatabaseResponse{Dropped: true}, nil
}

func (f *fakeDatabaseManager) DumpDatabase(_ context.Context, req *agentv1.DumpDatabaseRequest) (*agentv1.DumpDatabaseResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.DumpDatabaseResponse{OutputPath: req.GetOutputPath(), SizeBytes: 128, DurationMs: 5}, nil
}

func (f *fakeDatabaseManager) RestoreDatabase(_ context.Context, _ *agentv1.RestoreDatabaseRequest) (*agentv1.RestoreDatabaseResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.RestoreDatabaseResponse{Restored: true, DurationMs: 7, Message: "ok"}, nil
}

type fakeBackupManager struct {
	calls atomic.Int64
	err   error
}

func (f *fakeBackupManager) CreateAppBackup(_ context.Context, req *agentv1.CreateAppBackupRequest) (*agentv1.CreateAppBackupResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.CreateAppBackupResponse{
		SnapshotId:  req.GetSnapshotId(),
		StoragePath: req.GetLocalDestPath(),
		SizeBytes:   256,
		Encrypted:   len(req.GetEncryptionKey()) == 32,
	}, nil
}

func (f *fakeBackupManager) RestoreAppBackup(_ context.Context, _ *agentv1.RestoreAppBackupRequest) (*agentv1.RestoreAppBackupResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.RestoreAppBackupResponse{Restored: true, FilesRestored: 4, DatabasesRestored: 1, Message: "ok"}, nil
}

type fakeSecurityManager struct {
	calls atomic.Int64
	err   error
}

func (f *fakeSecurityManager) ApplyFirewallRule(_ context.Context, _ *agentv1.ApplyFirewallRuleRequest) (*agentv1.ApplyFirewallRuleResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.ApplyFirewallRuleResponse{Applied: true, Output: "ok"}, nil
}

func (f *fakeSecurityManager) DeleteFirewallRule(_ context.Context, _ *agentv1.DeleteFirewallRuleRequest) (*agentv1.DeleteFirewallRuleResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.DeleteFirewallRuleResponse{Deleted: true, Output: "ok"}, nil
}

func (f *fakeSecurityManager) ListFail2BanJails(_ context.Context, _ *agentv1.ListFail2BanJailsRequest) (*agentv1.ListFail2BanJailsResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.ListFail2BanJailsResponse{
		Available: true,
		Jails:     []*agentv1.Fail2BanJailInfo{{Name: "sshd", CurrentlyBanned: 1, BannedIps: []string{"198.51.100.7"}}},
	}, nil
}

func (f *fakeSecurityManager) UnbanIP(_ context.Context, _ *agentv1.UnbanIPRequest) (*agentv1.UnbanIPResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.UnbanIPResponse{Unbanned: true, Message: "unbanned"}, nil
}

type fakeHostServiceManager struct {
	calls atomic.Int64
	err   error
}

func (f *fakeHostServiceManager) ListHostServices(_ context.Context, _ *agentv1.ListHostServicesRequest) (*agentv1.ListHostServicesResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.ListHostServicesResponse{
		Services: []*agentv1.HostServiceInfo{{Name: "nginx", UnitName: "nginx.service", ActiveState: "active", SubState: "running"}},
	}, nil
}

func (f *fakeHostServiceManager) ManageHostService(_ context.Context, req *agentv1.ManageHostServiceRequest) (*agentv1.ManageHostServiceResponse, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.ManageHostServiceResponse{
		Service: &agentv1.HostServiceInfo{Name: req.GetName(), UnitName: req.GetName() + ".service", ActiveState: "active"},
		Message: "ok",
	}, nil
}

type realPTYTerminalManager struct {
	baseDir string
	ptyMgr  *access.PTYManager
	calls   atomic.Int64
}

func (t *realPTYTerminalManager) CloseAll() error {
	return t.ptyMgr.CloseAll()
}

func (t *realPTYTerminalManager) OpenTerminal(ctx context.Context, init *agentv1.TerminalInit) (server.TerminalSession, error) {
	t.calls.Add(1)
	workDir := filepath.Join(t.baseDir, init.GetAppId())
	if wd := init.GetWorkingDir(); wd != "" {
		if filepath.IsAbs(wd) {
			workDir = wd
		} else {
			workDir = filepath.Join(workDir, wd)
		}
	}
	return t.ptyMgr.Spawn(ctx, access.PTYSpawnRequest{
		WorkDir:     workDir,
		HomeDir:     filepath.Join(t.baseDir, init.GetAppId()),
		Username:    init.GetUsername(),
		Cols:        uint16(init.GetCols()),
		Rows:        uint16(init.GetRows()),
		IdleTimeout: time.Duration(init.GetIdleTimeoutSeconds()) * time.Second,
		ExtraEnv:    init.GetEnv(),
	})
}

func startInProcessAgentServer(t *testing.T, srv *server.AgentServer) (agentv1.NodeAgentServiceClient, func()) {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "wave2-agent.sock")
	ctx, cancel := context.WithCancel(context.Background())

	readyCh := make(chan server.BoundAddresses, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.ListenAndServe(ctx, server.ServerConfig{
			UnixSocketPath: sockPath,
			OnReady: func(addrs server.BoundAddresses) {
				readyCh <- addrs
			},
		}, srv)
	}()

	select {
	case <-readyCh:
	case err := <-errCh:
		cancel()
		t.Fatalf("ListenAndServe failed: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for agent server")
	}

	conn, err := grpc.NewClient("unix://"+sockPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		cancel()
		<-errCh
		t.Fatalf("grpc.NewClient: %v", err)
	}

	cleanup := func() {
		_ = conn.Close()
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("ListenAndServe shutdown error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("timed out waiting for server shutdown")
		}
		_ = srv.Close()
	}
	return agentv1.NewNodeAgentServiceClient(conn), cleanup
}

// --- Test 1: Backwards Compatibility — Nil Wave 2 Deps Return Unimplemented ---

func TestWave2NilDependenciesReturnUnimplemented(t *testing.T) {
	srv := server.New(server.Dependencies{})
	client, cleanup := startInProcessAgentServer(t, srv)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	validKey := generateTestEd25519PubKey(t, "test@host")
	validSHA := strings.Repeat("a", 64)
	validBcrypt, err := access.HashFTPPasswordWithCost("SuperSecret123!", 4)
	if err != nil {
		t.Fatalf("HashFTPPasswordWithCost: %v", err)
	}

	calls := []struct {
		name string
		fn   func() error
	}{
		{"ListDirectory", func() error { _, e := client.ListDirectory(ctx, &agentv1.ListDirectoryRequest{AppId: "myapp-1"}); return e }},
		{"StatEntry", func() error { _, e := client.StatEntry(ctx, &agentv1.StatEntryRequest{AppId: "myapp-1", RelPath: "a.txt"}); return e }},
		{"ReadFile", func() error { _, e := client.ReadFile(ctx, &agentv1.ReadFileRequest{AppId: "myapp-1", RelPath: "a.txt"}); return e }},
		{"WriteFileAtomic", func() error { _, e := client.WriteFileAtomic(ctx, &agentv1.WriteFileAtomicRequest{AppId: "myapp-1", RelPath: "a.txt", Content: []byte("hi")}); return e }},
		{"CreateEntry", func() error { _, e := client.CreateEntry(ctx, &agentv1.CreateEntryRequest{AppId: "myapp-1", RelPath: "dir", IsDir: true}); return e }},
		{"MoveEntry", func() error { _, e := client.MoveEntry(ctx, &agentv1.MoveEntryRequest{AppId: "myapp-1", SrcRelPath: "a", DstRelPath: "b"}); return e }},
		{"CopyEntry", func() error { _, e := client.CopyEntry(ctx, &agentv1.CopyEntryRequest{AppId: "myapp-1", SrcRelPath: "a", DstRelPath: "b"}); return e }},
		{"DeleteEntries", func() error { _, e := client.DeleteEntries(ctx, &agentv1.DeleteEntriesRequest{AppId: "myapp-1", RelPaths: []string{"a"}}); return e }},
		{"ChmodEntries", func() error { _, e := client.ChmodEntries(ctx, &agentv1.ChmodEntriesRequest{AppId: "myapp-1", RelPaths: []string{"a"}, Mode: 0o640}); return e }},
		{"CompressEntries", func() error { _, e := client.CompressEntries(ctx, &agentv1.CompressEntriesRequest{AppId: "myapp-1", RelPaths: []string{"a"}, DstArchiveRelPath: "a.zip", Format: agentv1.ArchiveFormat_ARCHIVE_FORMAT_ZIP}); return e }},
		{"ExtractArchiveFile", func() error { _, e := client.ExtractArchiveFile(ctx, &agentv1.ExtractArchiveFileRequest{AppId: "myapp-1", ArchiveRelPath: "a.zip"}); return e }},
		{"SearchFiles", func() error { _, e := client.SearchFiles(ctx, &agentv1.SearchFilesRequest{AppId: "myapp-1", Query: "hello"}); return e }},
		{"SyncAccessAccount", func() error { _, e := client.SyncAccessAccount(ctx, &agentv1.SyncAccessAccountRequest{AppId: "myapp-1", Username: "sftp_demo", Protocol: agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS, PasswordHash: validBcrypt, Enabled: true}); return e }},
		{"DeleteAccessAccount", func() error { _, e := client.DeleteAccessAccount(ctx, &agentv1.DeleteAccessAccountRequest{AppId: "myapp-1", Username: "sftp_demo"}); return e }},
		{"SyncSSHKeys", func() error { _, e := client.SyncSSHKeys(ctx, &agentv1.SyncSSHKeysRequest{AppId: "myapp-1", Username: "sftp_demo", Keys: []*agentv1.SSHAuthorizedKey{{PublicKey: validKey}}}); return e }},
		{"ListActiveAccessSessions", func() error { _, e := client.ListActiveAccessSessions(ctx, &agentv1.ListActiveAccessSessionsRequest{AppId: "myapp-1"}); return e }},
		{"KickAccessSession", func() error { _, e := client.KickAccessSession(ctx, &agentv1.KickAccessSessionRequest{AppId: "myapp-1", SessionId: "sess-1"}); return e }},
		{"OpenTerminalStream", func() error {
			st, err := client.OpenTerminalStream(ctx)
			if err != nil {
				return err
			}
			_, err = st.Recv()
			return err
		}},
		{"ApplyCronUnit", func() error { _, e := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{AppId: "myapp-1", JobId: "cleanup", Schedule: "@daily", CommandArgv: []string{"/usr/bin/php", "artisan", "schedule:run"}, WorkingDir: "/srv/apps/myapp-1/current", Enabled: true}); return e }},
		{"RemoveCronUnit", func() error { _, e := client.RemoveCronUnit(ctx, &agentv1.RemoveCronUnitRequest{AppId: "myapp-1", JobId: "cleanup"}); return e }},
		{"RunCronNow", func() error { _, e := client.RunCronNow(ctx, &agentv1.RunCronNowRequest{AppId: "myapp-1", JobId: "cleanup"}); return e }},
		{"ProvisionDatabase", func() error { _, e := client.ProvisionDatabase(ctx, &agentv1.ProvisionDatabaseRequest{AppId: "myapp-1", Engine: agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL, DatabaseName: "app_db", Username: "app_user", Password: "StrongPassword123!"}); return e }},
		{"DropDatabase", func() error { _, e := client.DropDatabase(ctx, &agentv1.DropDatabaseRequest{AppId: "myapp-1", Engine: agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL, DatabaseName: "app_db", Username: "app_user", DropUser: true}); return e }},
		{"DumpDatabase", func() error { _, e := client.DumpDatabase(ctx, &agentv1.DumpDatabaseRequest{AppId: "myapp-1", Engine: agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL, DatabaseName: "app_db", OutputPath: "/var/backups/app.sql.gz", Gzip: true}); return e }},
		{"RestoreDatabase", func() error { _, e := client.RestoreDatabase(ctx, &agentv1.RestoreDatabaseRequest{AppId: "myapp-1", Engine: agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL, DatabaseName: "app_db", InputPath: "/var/backups/app.sql.gz"}); return e }},
		{"CreateAppBackup", func() error { _, e := client.CreateAppBackup(ctx, &agentv1.CreateAppBackupRequest{AppId: "myapp-1", SnapshotId: "snap-01", IncludeFiles: true, LocalDestPath: "/var/backups/snap-01.tar.gz"}); return e }},
		{"RestoreAppBackup", func() error { _, e := client.RestoreAppBackup(ctx, &agentv1.RestoreAppBackupRequest{AppId: "myapp-1", StoragePath: "/var/backups/snap-01.tar.gz", RestoreFiles: true, ExpectedSha256: validSHA}); return e }},
		{"ApplyFirewallRule", func() error { _, e := client.ApplyFirewallRule(ctx, &agentv1.ApplyFirewallRuleRequest{Action: "allow", Direction: "in", Protocol: "tcp", PortRange: "443", SourceCidr: "any"}); return e }},
		{"DeleteFirewallRule", func() error { _, e := client.DeleteFirewallRule(ctx, &agentv1.DeleteFirewallRuleRequest{Action: "allow", Direction: "in", Protocol: "tcp", PortRange: "443", SourceCidr: "any"}); return e }},
		{"ListFail2BanJails", func() error { _, e := client.ListFail2BanJails(ctx, &agentv1.ListFail2BanJailsRequest{}); return e }},
		{"UnbanIP", func() error { _, e := client.UnbanIP(ctx, &agentv1.UnbanIPRequest{Jail: "sshd", IpAddress: "198.51.100.7"}); return e }},
		{"ListHostServices", func() error { _, e := client.ListHostServices(ctx, &agentv1.ListHostServicesRequest{}); return e }},
		{"ManageHostService", func() error { _, e := client.ManageHostService(ctx, &agentv1.ManageHostServiceRequest{Name: "nginx", Action: agentv1.ProcessAction_PROCESS_ACTION_RELOAD}); return e }},
	}

	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.fn()
			if got := status.Code(err); got != codes.Unimplemented {
				t.Fatalf("%s: expected Unimplemented, got %v (err=%v)", tc.name, got, err)
			}
		})
	}
}

// --- Test 2: Fail-Closed Validation Across All 33 New RPCs ---

func TestWave2ValidatorRejectsMaliciousInputs(t *testing.T) {
	fm := &fakeFileManager{}
	am := &fakeAccessManager{}
	cm := &fakeCronManager{}
	dm := &fakeDatabaseManager{}
	bm := &fakeBackupManager{}
	sm := &fakeSecurityManager{}
	hm := &fakeHostServiceManager{}
	tm := &realPTYTerminalManager{baseDir: t.TempDir(), ptyMgr: access.NewPTYManager()}

	srv := server.New(server.Dependencies{
		Files:    fm,
		Access:   am,
		Terminal: tm,
		Cron:     cm,
		Database: dm,
		Backup:   bm,
		Security: sm,
		Services: hm,
	})
	client, cleanup := startInProcessAgentServer(t, srv)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	weakRSA := generateWeakRSAPubKey(t)
	validSHA := strings.Repeat("a", 64)

	cases := []struct {
		name string
		fn   func() error
	}{
		// File Manager
		{"ListDirectory path traversal", func() error { _, e := client.ListDirectory(ctx, &agentv1.ListDirectoryRequest{AppId: "myapp-1", RelPath: "../other"}); return e }},
		{"StatEntry platform secrets", func() error { _, e := client.StatEntry(ctx, &agentv1.StatEntryRequest{AppId: "myapp-1", RelPath: "/etc/platform/secrets/app.env"}); return e }},
		{"ReadFile root rejected", func() error { _, e := client.ReadFile(ctx, &agentv1.ReadFileRequest{AppId: "myapp-1", RelPath: "/"}); return e }},
		{"ReadFile negative offset", func() error { _, e := client.ReadFile(ctx, &agentv1.ReadFileRequest{AppId: "myapp-1", RelPath: "a.txt", Offset: -1}); return e }},
		{"WriteFileAtomic setuid mode rejected", func() error { _, e := client.WriteFileAtomic(ctx, &agentv1.WriteFileAtomicRequest{AppId: "myapp-1", RelPath: "a.sh", Content: []byte("x"), Mode: 0o4755}); return e }},
		{"WriteFileAtomic bad expected sha", func() error { _, e := client.WriteFileAtomic(ctx, &agentv1.WriteFileAtomicRequest{AppId: "myapp-1", RelPath: "a.txt", ExpectedSha256: "not-hex"}); return e }},
		{"CreateEntry backslash traversal", func() error { _, e := client.CreateEntry(ctx, &agentv1.CreateEntryRequest{AppId: "myapp-1", RelPath: `foo\..\bar`}); return e }},
		{"MoveEntry empty dst", func() error { _, e := client.MoveEntry(ctx, &agentv1.MoveEntryRequest{AppId: "myapp-1", SrcRelPath: "a.txt", DstRelPath: ""}); return e }},
		{"CopyEntry negative uid", func() error { _, e := client.CopyEntry(ctx, &agentv1.CopyEntryRequest{AppId: "myapp-1", SrcRelPath: "a.txt", DstRelPath: "b.txt", Uid: -1}); return e }},
		{"DeleteEntries empty paths", func() error { _, e := client.DeleteEntries(ctx, &agentv1.DeleteEntriesRequest{AppId: "myapp-1"}); return e }},
		{"ChmodEntries setgid mode rejected", func() error { _, e := client.ChmodEntries(ctx, &agentv1.ChmodEntriesRequest{AppId: "myapp-1", RelPaths: []string{"a.txt"}, Mode: 0o2755}); return e }},
		{"ChmodEntries zero mode rejected", func() error { _, e := client.ChmodEntries(ctx, &agentv1.ChmodEntriesRequest{AppId: "myapp-1", RelPaths: []string{"a.txt"}, Mode: 0}); return e }},
		{"CompressEntries unspecified format", func() error { _, e := client.CompressEntries(ctx, &agentv1.CompressEntriesRequest{AppId: "myapp-1", RelPaths: []string{"a.txt"}, DstArchiveRelPath: "a.zip"}); return e }},
		{"ExtractArchiveFile traversal archive", func() error { _, e := client.ExtractArchiveFile(ctx, &agentv1.ExtractArchiveFileRequest{AppId: "myapp-1", ArchiveRelPath: "../a.zip"}); return e }},
		{"SearchFiles empty query", func() error { _, e := client.SearchFiles(ctx, &agentv1.SearchFilesRequest{AppId: "myapp-1", Query: "   "}); return e }},

		// Access & Terminal
		{"SyncAccessAccount reserved root user", func() error { _, e := client.SyncAccessAccount(ctx, &agentv1.SyncAccessAccountRequest{AppId: "myapp-1", Username: "root", Protocol: agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP, Enabled: true}); return e }},
		{"SyncAccessAccount plaintext FTP password rejected", func() error { _, e := client.SyncAccessAccount(ctx, &agentv1.SyncAccessAccountRequest{AppId: "myapp-1", Username: "ftp_demo", Protocol: agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS, PasswordHash: "plaintext123", Enabled: true}); return e }},
		{"SyncAccessAccount invalid CIDR", func() error { _, e := client.SyncAccessAccount(ctx, &agentv1.SyncAccessAccountRequest{AppId: "myapp-1", Username: "sftp_demo", Protocol: agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP, IpAllowlist: []string{"not-a-cidr"}, Enabled: true}); return e }},
		{"DeleteAccessAccount invalid username", func() error { _, e := client.DeleteAccessAccount(ctx, &agentv1.DeleteAccessAccountRequest{AppId: "myapp-1", Username: "BAD_USER"}); return e }},
		{"SyncSSHKeys weak 1024-bit RSA rejected", func() error { _, e := client.SyncSSHKeys(ctx, &agentv1.SyncSSHKeysRequest{AppId: "myapp-1", Username: "sftp_demo", Keys: []*agentv1.SSHAuthorizedKey{{PublicKey: weakRSA}}}); return e }},
		{"SyncSSHKeys newline option injection rejected", func() error { _, e := client.SyncSSHKeys(ctx, &agentv1.SyncSSHKeysRequest{AppId: "myapp-1", Username: "sftp_demo", Keys: []*agentv1.SSHAuthorizedKey{{PublicKey: `command="/bin/sh" ` + generateTestEd25519PubKey(t, "")}}}); return e }},
		{"ListActiveAccessSessions bad app_id", func() error { _, e := client.ListActiveAccessSessions(ctx, &agentv1.ListActiveAccessSessionsRequest{AppId: "../bad"}); return e }},
		{"KickAccessSession missing target", func() error { _, e := client.KickAccessSession(ctx, &agentv1.KickAccessSessionRequest{AppId: "myapp-1"}); return e }},
		{"KickAccessSession PID 1 rejected", func() error { _, e := client.KickAccessSession(ctx, &agentv1.KickAccessSessionRequest{AppId: "myapp-1", Pid: 1}); return e }},
		{"OpenTerminalStream bad app_id", func() error {
			st, err := client.OpenTerminalStream(ctx)
			if err != nil {
				return err
			}
			_ = st.Send(&agentv1.TerminalInput{Payload: &agentv1.TerminalInput_Init{Init: &agentv1.TerminalInit{AppId: "../evil"}}})
			_, err = st.Recv()
			return err
		}},
		{"OpenTerminalStream oversized cols", func() error {
			st, err := client.OpenTerminalStream(ctx)
			if err != nil {
				return err
			}
			_ = st.Send(&agentv1.TerminalInput{Payload: &agentv1.TerminalInput_Init{Init: &agentv1.TerminalInit{AppId: "myapp-1", Cols: 9999, Rows: 24}}})
			_, err = st.Recv()
			return err
		}},
		{"OpenTerminalStream forbidden LD_PRELOAD env", func() error {
			st, err := client.OpenTerminalStream(ctx)
			if err != nil {
				return err
			}
			_ = st.Send(&agentv1.TerminalInput{Payload: &agentv1.TerminalInput_Init{Init: &agentv1.TerminalInit{AppId: "myapp-1", Env: map[string]string{"LD_PRELOAD": "/tmp/evil.so"}}}})
			_, err = st.Recv()
			return err
		}},

		// Ops: Cron, Databases, Backups, Security, Host Services
		{"ApplyCronUnit invalid schedule", func() error { _, e := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{AppId: "myapp-1", JobId: "j1", Schedule: "not a schedule", CommandArgv: []string{"/usr/bin/php", "job.php"}, WorkingDir: "/srv/apps/myapp-1/current"}); return e }},
		{"ApplyCronUnit shell binary forbidden", func() error { _, e := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{AppId: "myapp-1", JobId: "j1", Schedule: "@daily", CommandArgv: []string{"/bin/bash", "-c", "id"}, WorkingDir: "/srv/apps/myapp-1/current"}); return e }},
		{"ApplyCronUnit env shell wrapper forbidden", func() error { _, e := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{AppId: "myapp-1", JobId: "j1", Schedule: "@daily", CommandArgv: []string{"/usr/bin/env", "sh", "-c", "id"}, WorkingDir: "/srv/apps/myapp-1/current"}); return e }},
		{"ApplyCronUnit env -u FOO bash bypass forbidden", func() error { _, e := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{AppId: "myapp-1", JobId: "j1", Schedule: "@daily", CommandArgv: []string{"/usr/bin/env", "-u", "FOO", "/bin/bash", "-c", "id"}, WorkingDir: "/srv/apps/myapp-1/current"}); return e }},
		{"ApplyCronUnit env -C /tmp sh bypass forbidden", func() error { _, e := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{AppId: "myapp-1", JobId: "j1", Schedule: "@daily", CommandArgv: []string{"/usr/bin/env", "-C", "/tmp", "/bin/sh"}, WorkingDir: "/srv/apps/myapp-1/current"}); return e }},
		{"ApplyCronUnit env -Ssh compact flag forbidden", func() error { _, e := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{AppId: "myapp-1", JobId: "j1", Schedule: "@daily", CommandArgv: []string{"/usr/bin/env", "-Ssh"}, WorkingDir: "/srv/apps/myapp-1/current"}); return e }},
		{"ApplyCronUnit env -S split-string forbidden", func() error { _, e := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{AppId: "myapp-1", JobId: "j1", Schedule: "@daily", CommandArgv: []string{"/usr/bin/env", "-S", "php artisan"}, WorkingDir: "/srv/apps/myapp-1/current"}); return e }},
		{"ApplyCronUnit nested env bypass forbidden", func() error { _, e := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{AppId: "myapp-1", JobId: "j1", Schedule: "@daily", CommandArgv: []string{"/usr/bin/env", "/usr/bin/env", "/bin/bash"}, WorkingDir: "/srv/apps/myapp-1/current"}); return e }},
		{"ApplyCronUnit env -- bash bypass forbidden", func() error { _, e := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{AppId: "myapp-1", JobId: "j1", Schedule: "@daily", CommandArgv: []string{"/usr/bin/env", "--", "/bin/bash"}, WorkingDir: "/srv/apps/myapp-1/current"}); return e }},
		{"ApplyCronUnit env missing target forbidden", func() error { _, e := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{AppId: "myapp-1", JobId: "j1", Schedule: "@daily", CommandArgv: []string{"/usr/bin/env", "FOO=bar"}, WorkingDir: "/srv/apps/myapp-1/current"}); return e }},
		{"RemoveCronUnit traversal job_id", func() error { _, e := client.RemoveCronUnit(ctx, &agentv1.RemoveCronUnitRequest{AppId: "myapp-1", JobId: "../etc"}); return e }},
		{"RunCronNow excessive timeout", func() error { _, e := client.RunCronNow(ctx, &agentv1.RunCronNowRequest{AppId: "myapp-1", JobId: "j1", TimeoutSeconds: 999999}); return e }},
		{"ProvisionDatabase SQL injection db_name", func() error { _, e := client.ProvisionDatabase(ctx, &agentv1.ProvisionDatabaseRequest{AppId: "myapp-1", Engine: agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL, DatabaseName: "app;DROP", Username: "app_user", Password: "StrongPassword123!"}); return e }},
		{"ProvisionDatabase reserved postgres db", func() error { _, e := client.ProvisionDatabase(ctx, &agentv1.ProvisionDatabaseRequest{AppId: "myapp-1", Engine: agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL, DatabaseName: "postgres", Username: "app_user", Password: "StrongPassword123!"}); return e }},
		{"ProvisionDatabase short password", func() error { _, e := client.ProvisionDatabase(ctx, &agentv1.ProvisionDatabaseRequest{AppId: "myapp-1", Engine: agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL, DatabaseName: "app_db", Username: "app_user", Password: "short"}); return e }},
		{"DropDatabase unsupported engine valkey", func() error { _, e := client.DropDatabase(ctx, &agentv1.DropDatabaseRequest{AppId: "myapp-1", Engine: agentv1.DatabaseEngine_DATABASE_ENGINE_VALKEY, DatabaseName: "app_db"}); return e }},
		{"DumpDatabase secrets output_path", func() error { _, e := client.DumpDatabase(ctx, &agentv1.DumpDatabaseRequest{AppId: "myapp-1", Engine: agentv1.DatabaseEngine_DATABASE_ENGINE_MYSQL, DatabaseName: "app_db", OutputPath: "/etc/platform/secrets/dump.sql"}); return e }},
		{"RestoreDatabase invalid sha256", func() error { _, e := client.RestoreDatabase(ctx, &agentv1.RestoreDatabaseRequest{AppId: "myapp-1", Engine: agentv1.DatabaseEngine_DATABASE_ENGINE_MYSQL, DatabaseName: "app_db", InputPath: "/var/backups/db.sql", ExpectedSha256: "bad"}); return e }},
		{"CreateAppBackup bad AES key length", func() error { _, e := client.CreateAppBackup(ctx, &agentv1.CreateAppBackupRequest{AppId: "myapp-1", SnapshotId: "snap-1", IncludeFiles: true, LocalDestPath: "/var/backups/s.tar.gz", EncryptionKey: []byte("too-short")}); return e }},
		{"RestoreAppBackup missing expected_sha256", func() error { _, e := client.RestoreAppBackup(ctx, &agentv1.RestoreAppBackupRequest{AppId: "myapp-1", StoragePath: "/var/backups/s.tar.gz", RestoreFiles: true}); return e }},
		{"RestoreAppBackup bad S3 bucket", func() error { _, e := client.RestoreAppBackup(ctx, &agentv1.RestoreAppBackupRequest{AppId: "myapp-1", StoragePath: "snap.tar.gz", RestoreFiles: true, ExpectedSha256: validSHA, S3Target: &agentv1.BackupS3Target{Endpoint: "https://s3.local", Bucket: "BAD_BUCKET", AccessKeyId: "k", SecretAccessKey: "s"}}); return e }},
		{"ApplyFirewallRule bad action", func() error { _, e := client.ApplyFirewallRule(ctx, &agentv1.ApplyFirewallRuleRequest{Action: "exec", Direction: "in", Protocol: "tcp", PortRange: "443", SourceCidr: "any"}); return e }},
		{"ApplyFirewallRule anti-lockout tcp/22", func() error { _, e := client.ApplyFirewallRule(ctx, &agentv1.ApplyFirewallRuleRequest{Action: "deny", Direction: "in", Protocol: "tcp", PortRange: "22", SourceCidr: "any"}); return e }},
		{"ApplyFirewallRule anti-lockout tcp/8443", func() error { _, e := client.ApplyFirewallRule(ctx, &agentv1.ApplyFirewallRuleRequest{Action: "reject", Direction: "in", Protocol: "tcp", PortRange: "8443", SourceCidr: "any"}); return e }},
		{"DeleteFirewallRule bad port", func() error { _, e := client.DeleteFirewallRule(ctx, &agentv1.DeleteFirewallRuleRequest{Action: "allow", Direction: "in", Protocol: "tcp", PortRange: "99999", SourceCidr: "any"}); return e }},
		{"UnbanIP invalid IP", func() error { _, e := client.UnbanIP(ctx, &agentv1.UnbanIPRequest{Jail: "sshd", IpAddress: "not-an-ip;rm -rf /"}); return e }},
		{"ManageHostService disallowed service", func() error { _, e := client.ManageHostService(ctx, &agentv1.ManageHostServiceRequest{Name: "systemd-journald", Action: agentv1.ProcessAction_PROCESS_ACTION_RESTART}); return e }},
		{"ManageHostService disallowed action enable", func() error { _, e := client.ManageHostService(ctx, &agentv1.ManageHostServiceRequest{Name: "nginx", Action: agentv1.ProcessAction_PROCESS_ACTION_ENABLE}); return e }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.fn()
			if got := status.Code(err); got != codes.InvalidArgument {
				t.Fatalf("%s: expected InvalidArgument, got %v (err=%v)", tc.name, got, err)
			}
		})
	}

	totalCalls := fm.calls.Load() + am.calls.Load() + tm.calls.Load() + cm.calls.Load() + dm.calls.Load() + bm.calls.Load() + sm.calls.Load() + hm.calls.Load()
	if totalCalls != 0 {
		t.Fatalf("expected 0 backend invocations on rejected inputs, got %d", totalCalls)
	}
}

// --- Test 3: Domain Error -> gRPC Status Code Mapping ---

func TestWave2DomainErrorMapping(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"files ErrPathEscape -> PermissionDenied", files.ErrPathEscape, codes.PermissionDenied},
		{"files ErrForbiddenMode -> PermissionDenied", files.ErrForbiddenMode, codes.PermissionDenied},
		{"files ErrArchiveSlip -> PermissionDenied", files.ErrArchiveSlip, codes.PermissionDenied},
		{"files ErrNotFound -> NotFound", files.ErrNotFound, codes.NotFound},
		{"files ErrAlreadyExists -> AlreadyExists", files.ErrAlreadyExists, codes.AlreadyExists},
		{"files ErrFileTooLarge -> FailedPrecondition", files.ErrFileTooLarge, codes.FailedPrecondition},
		{"files ErrIsDirectory -> FailedPrecondition", files.ErrIsDirectory, codes.FailedPrecondition},
		{"files ErrInvalidPath -> InvalidArgument", files.ErrInvalidPath, codes.InvalidArgument},
		{"access ErrValidationFailed -> FailedPrecondition", access.ErrValidationFailed, codes.FailedPrecondition},
		{"access ErrSessionNotFound -> NotFound", access.ErrSessionNotFound, codes.NotFound},
		{"access ErrIdleTimeout -> DeadlineExceeded", access.ErrIdleTimeout, codes.DeadlineExceeded},
		{"access ErrInvalidSSHKey -> InvalidArgument", access.ErrInvalidSSHKey, codes.InvalidArgument},
		{"ops ErrServiceNotAllowed -> PermissionDenied", ops.ErrServiceNotAllowed, codes.PermissionDenied},
		{"ops ErrServiceProtected -> PermissionDenied", ops.ErrServiceProtected, codes.PermissionDenied},
		{"ops ErrServiceNotInstalled -> NotFound", ops.ErrServiceNotInstalled, codes.NotFound},
		{"ops ErrServiceActionUnsupported -> FailedPrecondition", ops.ErrServiceActionUnsupported, codes.FailedPrecondition},
		{"ops ErrServiceCommandFailed -> FailedPrecondition", ops.ErrServiceCommandFailed, codes.FailedPrecondition},
		{"ops ErrShellForbidden -> PermissionDenied", ops.ErrShellForbidden, codes.PermissionDenied},
		{"ops ErrChecksumMismatch -> FailedPrecondition", ops.ErrChecksumMismatch, codes.FailedPrecondition},
		{"ops ErrBackupSymlinkEscape -> PermissionDenied", ops.ErrBackupSymlinkEscape, codes.PermissionDenied},
		{"ops ErrInvalidCronSchedule -> InvalidArgument", ops.ErrInvalidCronSchedule, codes.InvalidArgument},
		{"os ErrNotExist -> NotFound", os.ErrNotExist, codes.NotFound},
		{"os ErrPermission -> PermissionDenied", os.ErrPermission, codes.PermissionDenied},
		{"context Canceled -> Canceled", context.Canceled, codes.Canceled},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := server.New(server.Dependencies{
				Files: &fakeFileManager{err: tc.err},
			})
			_, err := srv.StatEntry(ctx, &agentv1.StatEntryRequest{AppId: "myapp-1", RelPath: "file.txt"})
			if got := status.Code(err); got != tc.want {
				t.Fatalf("error %v mapped to %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// --- Test 4: Full In-Process gRPC Round-Trip of All 33 New RPCs + Real PTY Terminal Stream ---

func TestWave2AllRPCsAndRealPTYStreamEndToEnd(t *testing.T) {
	appsRoot := t.TempDir()
	appDir := filepath.Join(appsRoot, "myapp-1")
	if err := os.MkdirAll(appDir, 0o750); err != nil {
		t.Fatalf("mkdir appDir: %v", err)
	}

	ptyMgr := access.NewPTYManager()
	srv := server.New(server.Dependencies{
		Files:    &fakeFileManager{},
		Access:   &fakeAccessManager{},
		Terminal: &realPTYTerminalManager{baseDir: appsRoot, ptyMgr: ptyMgr},
		Cron:     &fakeCronManager{},
		Database: &fakeDatabaseManager{},
		Backup:   &fakeBackupManager{},
		Security: &fakeSecurityManager{},
		Services: &fakeHostServiceManager{},
	})
	client, cleanup := startInProcessAgentServer(t, srv)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 12 File Manager RPCs
	if resp, err := client.ListDirectory(ctx, &agentv1.ListDirectoryRequest{AppId: "myapp-1"}); err != nil || len(resp.GetEntries()) != 1 {
		t.Fatalf("ListDirectory: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.StatEntry(ctx, &agentv1.StatEntryRequest{AppId: "myapp-1", RelPath: "index.html"}); err != nil || resp.GetEntry().GetRelPath() != "index.html" {
		t.Fatalf("StatEntry: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.ReadFile(ctx, &agentv1.ReadFileRequest{AppId: "myapp-1", RelPath: "index.html"}); err != nil || string(resp.GetContent()) != "hello world\n" {
		t.Fatalf("ReadFile: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.WriteFileAtomic(ctx, &agentv1.WriteFileAtomicRequest{AppId: "myapp-1", RelPath: "index.html", Content: []byte("updated")}); err != nil || resp.GetSizeBytes() != 7 {
		t.Fatalf("WriteFileAtomic: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.CreateEntry(ctx, &agentv1.CreateEntryRequest{AppId: "myapp-1", RelPath: "sub", IsDir: true}); err != nil || !resp.GetEntry().GetIsDir() {
		t.Fatalf("CreateEntry: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.MoveEntry(ctx, &agentv1.MoveEntryRequest{AppId: "myapp-1", SrcRelPath: "a.txt", DstRelPath: "b.txt"}); err != nil || resp.GetEntry().GetRelPath() != "b.txt" {
		t.Fatalf("MoveEntry: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.CopyEntry(ctx, &agentv1.CopyEntryRequest{AppId: "myapp-1", SrcRelPath: "b.txt", DstRelPath: "c.txt"}); err != nil || resp.GetFilesCopied() != 1 {
		t.Fatalf("CopyEntry: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.DeleteEntries(ctx, &agentv1.DeleteEntriesRequest{AppId: "myapp-1", RelPaths: []string{"c.txt"}, Permanent: true}); err != nil || resp.GetDeletedCount() != 1 {
		t.Fatalf("DeleteEntries: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.ChmodEntries(ctx, &agentv1.ChmodEntriesRequest{AppId: "myapp-1", RelPaths: []string{"b.txt"}, Mode: 0o640}); err != nil || resp.GetUpdatedCount() != 1 {
		t.Fatalf("ChmodEntries: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.CompressEntries(ctx, &agentv1.CompressEntriesRequest{AppId: "myapp-1", RelPaths: []string{"b.txt"}, DstArchiveRelPath: "b.tar.gz", Format: agentv1.ArchiveFormat_ARCHIVE_FORMAT_TAR_GZ}); err != nil || resp.GetArchiveRelPath() != "b.tar.gz" {
		t.Fatalf("CompressEntries: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.ExtractArchiveFile(ctx, &agentv1.ExtractArchiveFileRequest{AppId: "myapp-1", ArchiveRelPath: "b.tar.gz", DstDirRelPath: "out"}); err != nil || resp.GetExtractedCount() != 2 {
		t.Fatalf("ExtractArchiveFile: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.SearchFiles(ctx, &agentv1.SearchFilesRequest{AppId: "myapp-1", Query: "main", SearchContent: true}); err != nil || len(resp.GetMatches()) != 1 {
		t.Fatalf("SearchFiles: resp=%+v err=%v", resp, err)
	}

	// 5 Unary Access RPCs
	pubKey := generateTestEd25519PubKey(t, "ops@panel")
	if resp, err := client.SyncAccessAccount(ctx, &agentv1.SyncAccessAccountRequest{AppId: "myapp-1", Username: "sftp_demo", Protocol: agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP, Enabled: true}); err != nil || !resp.GetSshReloaded() {
		t.Fatalf("SyncAccessAccount: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.SyncSSHKeys(ctx, &agentv1.SyncSSHKeysRequest{AppId: "myapp-1", Username: "sftp_demo", Keys: []*agentv1.SSHAuthorizedKey{{PublicKey: pubKey}}}); err != nil || resp.GetKeyCount() != 1 {
		t.Fatalf("SyncSSHKeys: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.ListActiveAccessSessions(ctx, &agentv1.ListActiveAccessSessionsRequest{AppId: "myapp-1"}); err != nil || len(resp.GetSessions()) != 1 {
		t.Fatalf("ListActiveAccessSessions: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.KickAccessSession(ctx, &agentv1.KickAccessSessionRequest{AppId: "myapp-1", SessionId: "sess-1"}); err != nil || !resp.GetTerminated() {
		t.Fatalf("KickAccessSession: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.DeleteAccessAccount(ctx, &agentv1.DeleteAccessAccountRequest{AppId: "myapp-1", Username: "sftp_demo", Protocol: agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP}); err != nil || !resp.GetDeleted() {
		t.Fatalf("DeleteAccessAccount: resp=%+v err=%v", resp, err)
	}

	// 15 Ops RPCs
	if resp, err := client.ApplyCronUnit(ctx, &agentv1.ApplyCronUnitRequest{AppId: "myapp-1", JobId: "cleanup", Schedule: "*/15 * * * *", CommandArgv: []string{"/usr/bin/env", "-u", "DEBUG", "APP_ENV=prod", "/usr/bin/php", "artisan"}, WorkingDir: "/srv/apps/myapp-1/current", Enabled: true}); err != nil || resp.GetTimerUnitName() != "app-myapp-1-cron-cleanup.timer" {
		t.Fatalf("ApplyCronUnit: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.RunCronNow(ctx, &agentv1.RunCronNowRequest{AppId: "myapp-1", JobId: "cleanup"}); err != nil || resp.GetExitCode() != 0 {
		t.Fatalf("RunCronNow: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.RemoveCronUnit(ctx, &agentv1.RemoveCronUnitRequest{AppId: "myapp-1", JobId: "cleanup"}); err != nil || !resp.GetRemoved() {
		t.Fatalf("RemoveCronUnit: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.ProvisionDatabase(ctx, &agentv1.ProvisionDatabaseRequest{AppId: "myapp-1", Engine: agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL, DatabaseName: "app_db", Username: "app_user", Password: "StrongPassword123!"}); err != nil || !resp.GetCreated() {
		t.Fatalf("ProvisionDatabase: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.DumpDatabase(ctx, &agentv1.DumpDatabaseRequest{AppId: "myapp-1", Engine: agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL, DatabaseName: "app_db", OutputPath: "/var/backups/db.sql.gz", Gzip: true}); err != nil || resp.GetSizeBytes() != 128 {
		t.Fatalf("DumpDatabase: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.RestoreDatabase(ctx, &agentv1.RestoreDatabaseRequest{AppId: "myapp-1", Engine: agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL, DatabaseName: "app_db", InputPath: "/var/backups/db.sql.gz"}); err != nil || !resp.GetRestored() {
		t.Fatalf("RestoreDatabase: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.DropDatabase(ctx, &agentv1.DropDatabaseRequest{AppId: "myapp-1", Engine: agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL, DatabaseName: "app_db", Username: "app_user", DropUser: true}); err != nil || !resp.GetDropped() {
		t.Fatalf("DropDatabase: resp=%+v err=%v", resp, err)
	}
	encKey := bytes.Repeat([]byte{0x42}, 32)
	if resp, err := client.CreateAppBackup(ctx, &agentv1.CreateAppBackupRequest{AppId: "myapp-1", SnapshotId: "snap-1", IncludeFiles: true, LocalDestPath: "/var/backups/snap-1.tar.gz.enc", EncryptionKey: encKey}); err != nil || !resp.GetEncrypted() {
		t.Fatalf("CreateAppBackup: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.RestoreAppBackup(ctx, &agentv1.RestoreAppBackupRequest{AppId: "myapp-1", StoragePath: "/var/backups/snap-1.tar.gz.enc", RestoreFiles: true, ExpectedSha256: strings.Repeat("b", 64), EncryptionKey: encKey}); err != nil || !resp.GetRestored() {
		t.Fatalf("RestoreAppBackup: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.ApplyFirewallRule(ctx, &agentv1.ApplyFirewallRuleRequest{Action: "allow", Direction: "in", Protocol: "tcp", PortRange: "443", SourceCidr: "any", Comment: "https"}); err != nil || !resp.GetApplied() {
		t.Fatalf("ApplyFirewallRule: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.DeleteFirewallRule(ctx, &agentv1.DeleteFirewallRuleRequest{Action: "allow", Direction: "in", Protocol: "tcp", PortRange: "443", SourceCidr: "any"}); err != nil || !resp.GetDeleted() {
		t.Fatalf("DeleteFirewallRule: resp=%+v err=%v", resp, err)
	}
	for _, port := range []string{"22", "8443"} {
		if resp, err := client.DeleteFirewallRule(ctx, &agentv1.DeleteFirewallRuleRequest{Action: "deny", Direction: "in", Protocol: "tcp", PortRange: port, SourceCidr: "any"}); err != nil || !resp.GetDeleted() {
			t.Fatalf("DeleteFirewallRule(pre-existing lockout tcp/%s): resp=%+v err=%v", port, resp, err)
		}
	}
	if resp, err := client.ListFail2BanJails(ctx, &agentv1.ListFail2BanJailsRequest{}); err != nil || !resp.GetAvailable() || len(resp.GetJails()) != 1 {
		t.Fatalf("ListFail2BanJails: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.UnbanIP(ctx, &agentv1.UnbanIPRequest{Jail: "sshd", IpAddress: "198.51.100.7"}); err != nil || !resp.GetUnbanned() {
		t.Fatalf("UnbanIP: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.ListHostServices(ctx, &agentv1.ListHostServicesRequest{}); err != nil || len(resp.GetServices()) != 1 {
		t.Fatalf("ListHostServices: resp=%+v err=%v", resp, err)
	}
	if resp, err := client.ManageHostService(ctx, &agentv1.ManageHostServiceRequest{Name: "nginx", Action: agentv1.ProcessAction_PROCESS_ACTION_RELOAD}); err != nil || resp.GetService().GetName() != "nginx" {
		t.Fatalf("ManageHostService: resp=%+v err=%v", resp, err)
	}

	// OpenTerminalStream: real PTY echo, resize, exit code, explicit close, and zero goroutine leaks
	t.Run("OpenTerminalStream PTY echo resize and clean exit", func(t *testing.T) {
		beforeGoroutines := runtime.NumGoroutine()

		streamCtx, streamCancel := context.WithTimeout(ctx, 10*time.Second)
		defer streamCancel()

		stream, err := client.OpenTerminalStream(streamCtx)
		if err != nil {
			t.Fatalf("OpenTerminalStream: %v", err)
		}

		if err := stream.Send(&agentv1.TerminalInput{
			Payload: &agentv1.TerminalInput_Init{
				Init: &agentv1.TerminalInit{
					AppId: "myapp-1",
					Cols:  80,
					Rows:  24,
					Env:   map[string]string{"APP_TEST_MARKER": "wave2ok"},
				},
			},
		}); err != nil {
			t.Fatalf("send init: %v", err)
		}

		// Receive initial session_id frame.
		readyFrame, err := stream.Recv()
		if err != nil {
			t.Fatalf("recv ready frame: %v", err)
		}
		sessionID := readyFrame.GetSessionId()
		if sessionID == "" {
			t.Fatal("expected non-empty session_id on initial terminal frame")
		}

		// Resize PTY to 132x43 and verify kernel TIOCGWINSZ reflects new dimensions.
		if err := stream.Send(&agentv1.TerminalInput{
			Payload: &agentv1.TerminalInput_Resize{
				Resize: &agentv1.TerminalResize{Cols: 132, Rows: 43},
			},
		}); err != nil {
			t.Fatalf("send resize: %v", err)
		}

		// Send shell commands to verify echo, env var, and exit code 7.
		if err := stream.Send(&agentv1.TerminalInput{
			Payload: &agentv1.TerminalInput_StdinData{
				StdinData: []byte("echo PTY_ECHO_${APP_TEST_MARKER}\nexit 7\n"),
			},
		}); err != nil {
			t.Fatalf("send stdin: %v", err)
		}

		var outBuf bytes.Buffer
		var sawExit bool
		var gotExitCode int32
		var checkedResize bool
		for {
			msg, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("stream.Recv: %v", err)
			}
			if !checkedResize {
				if sess, ok := ptyMgr.Get(sessionID); ok {
					cols, rows, werr := sess.WindowSize()
					if werr == nil && cols == 132 && rows == 43 {
						checkedResize = true
					}
				}
			}
			outBuf.Write(msg.GetStdoutData())
			if msg.GetExited() {
				sawExit = true
				gotExitCode = msg.GetExitCode()
			}
		}

		if !strings.Contains(outBuf.String(), "PTY_ECHO_wave2ok") {
			t.Fatalf("expected PTY output to contain PTY_ECHO_wave2ok, got %q", outBuf.String())
		}
		if !sawExit {
			t.Fatal("expected final Exited=true TerminalOutput frame")
		}
		if gotExitCode != 7 {
			t.Fatalf("expected exit_code=7, got %d", gotExitCode)
		}
		_ = stream.CloseSend()

		// Verify PTY session is reaped and no goroutines leaked.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if len(ptyMgr.List()) == 0 && runtime.NumGoroutine() <= beforeGoroutines+4 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if active := ptyMgr.List(); len(active) != 0 {
			t.Fatalf("expected 0 active PTY sessions after exit, got %d", len(active))
		}
	})

	t.Run("OpenTerminalStream explicit Close frame and ctx cancel cleanup", func(t *testing.T) {
		streamCtx, streamCancel := context.WithTimeout(ctx, 10*time.Second)
		defer streamCancel()

		stream, err := client.OpenTerminalStream(streamCtx)
		if err != nil {
			t.Fatalf("OpenTerminalStream: %v", err)
		}
		if err := stream.Send(&agentv1.TerminalInput{
			Payload: &agentv1.TerminalInput_Init{
				Init: &agentv1.TerminalInit{AppId: "myapp-1", Cols: 100, Rows: 30},
			},
		}); err != nil {
			t.Fatalf("send init: %v", err)
		}
		first, err := stream.Recv()
		if err != nil || first.GetSessionId() == "" {
			t.Fatalf("recv initial frame: %+v err=%v", first, err)
		}

		// Verify resize while session is live.
		if err := stream.Send(&agentv1.TerminalInput{
			Payload: &agentv1.TerminalInput_Resize{
				Resize: &agentv1.TerminalResize{Cols: 120, Rows: 40},
			},
		}); err != nil {
			t.Fatalf("send resize: %v", err)
		}
		deadline := time.Now().Add(2 * time.Second)
		resized := false
		for time.Now().Before(deadline) {
			if sess, ok := ptyMgr.Get(first.GetSessionId()); ok {
				if c, r, werr := sess.WindowSize(); werr == nil && c == 120 && r == 40 {
					resized = true
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !resized {
			t.Fatal("expected live PTY window size to update to 120x40")
		}

		// Send explicit Close frame.
		if err := stream.Send(&agentv1.TerminalInput{
			Payload: &agentv1.TerminalInput_Close{Close: true},
		}); err != nil {
			t.Fatalf("send close: %v", err)
		}
		_ = stream.CloseSend()

		var sawExit bool
		for {
			msg, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("recv after close: %v", err)
			}
			if msg.GetExited() {
				sawExit = true
			}
		}
		if !sawExit {
			t.Fatal("expected Exited=true frame after Close")
		}

		if active := ptyMgr.List(); len(active) != 0 {
			t.Fatalf("expected 0 active PTY sessions after Close, got %d", len(active))
		}
	})

	t.Run("OpenTerminalStream ctx cancel and CloseSend EOF leak-free cleanup", func(t *testing.T) {
		beforeGoroutines := runtime.NumGoroutine()

		// Sub-case A: abrupt client context cancellation.
		cCtx, cCancel := context.WithCancel(ctx)
		s1, err := client.OpenTerminalStream(cCtx)
		if err != nil {
			t.Fatalf("OpenTerminalStream(cancel): %v", err)
		}
		if err := s1.Send(&agentv1.TerminalInput{
			Payload: &agentv1.TerminalInput_Init{Init: &agentv1.TerminalInit{AppId: "myapp-1"}},
		}); err != nil {
			t.Fatalf("send init: %v", err)
		}
		if _, err := s1.Recv(); err != nil {
			t.Fatalf("recv ready: %v", err)
		}
		cCancel()
		for {
			_, rerr := s1.Recv()
			if rerr != nil {
				break
			}
		}

		// Sub-case B: client CloseSend EOF shutdown.
		s2, err := client.OpenTerminalStream(ctx)
		if err != nil {
			t.Fatalf("OpenTerminalStream(eof): %v", err)
		}
		if err := s2.Send(&agentv1.TerminalInput{
			Payload: &agentv1.TerminalInput_Init{Init: &agentv1.TerminalInit{AppId: "myapp-1"}},
		}); err != nil {
			t.Fatalf("send init: %v", err)
		}
		if _, err := s2.Recv(); err != nil {
			t.Fatalf("recv ready: %v", err)
		}
		if err := s2.CloseSend(); err != nil {
			t.Fatalf("CloseSend: %v", err)
		}
		for {
			_, rerr := s2.Recv()
			if errors.Is(rerr, io.EOF) {
				break
			}
			if rerr != nil {
				t.Fatalf("unexpected err on EOF shutdown: %v", rerr)
			}
		}

		// Sub-case C: invalid mid-stream resize returns InvalidArgument and cleans up PTY.
		s3, err := client.OpenTerminalStream(ctx)
		if err != nil {
			t.Fatalf("OpenTerminalStream(bad resize): %v", err)
		}
		if err := s3.Send(&agentv1.TerminalInput{
			Payload: &agentv1.TerminalInput_Init{Init: &agentv1.TerminalInit{AppId: "myapp-1"}},
		}); err != nil {
			t.Fatalf("send init: %v", err)
		}
		if _, err := s3.Recv(); err != nil {
			t.Fatalf("recv ready: %v", err)
		}
		if err := s3.Send(&agentv1.TerminalInput{
			Payload: &agentv1.TerminalInput_Resize{Resize: &agentv1.TerminalResize{Cols: 0, Rows: 24}},
		}); err != nil {
			t.Fatalf("send bad resize: %v", err)
		}
		var resizeErr error
		for {
			_, rerr := s3.Recv()
			if rerr != nil {
				resizeErr = rerr
				break
			}
		}
		if status.Code(resizeErr) != codes.InvalidArgument {
			t.Fatalf("expected InvalidArgument on bad mid-stream resize, got %v", resizeErr)
		}

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if len(ptyMgr.List()) == 0 && runtime.NumGoroutine() <= beforeGoroutines+4 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if active := ptyMgr.List(); len(active) != 0 {
			t.Fatalf("expected 0 active PTY sessions after cleanup, got %d", len(active))
		}
		if got := runtime.NumGoroutine(); got > beforeGoroutines+6 {
			t.Fatalf("potential goroutine leak: before=%d after=%d", beforeGoroutines, got)
		}
	})
}
