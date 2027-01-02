package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	agenthosting "github.com/hosting-panel/hosting-panel/internal/agent/hosting"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
	agentserver "github.com/hosting-panel/hosting-panel/internal/agent/server"
	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type recordedHostingCmd struct {
	Binary string
	Args   []string
	Stdin  string
}

type recordingHostingCmdRunner struct {
	mu   sync.Mutex
	cmds []recordedHostingCmd
}

func (r *recordingHostingCmdRunner) Run(_ context.Context, spec ops.CommandSpec) (ops.CommandResult, error) {
	var stdinStr string
	if spec.Stdin != nil {
		b, _ := io.ReadAll(spec.Stdin)
		stdinStr = string(b)
	}
	r.mu.Lock()
	r.cmds = append(r.cmds, recordedHostingCmd{
		Binary: spec.Binary,
		Args:   append([]string(nil), spec.Args...),
		Stdin:  stdinStr,
	})
	r.mu.Unlock()
	return ops.CommandResult{ExitCode: 0}, nil
}

func (r *recordingHostingCmdRunner) snapshot() []recordedHostingCmd {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]recordedHostingCmd, len(r.cmds))
	copy(out, r.cmds)
	return out
}

type loopbackNodeDialer struct {
	addr     string
	mu       sync.Mutex
	openConn int
}

func (d *loopbackNodeDialer) Dial(_ context.Context, _ nodes.NodeInfo) (agentv1.NodeAgentServiceClient, func() error, error) {
	conn, err := grpc.NewClient(d.addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, nil, err
	}
	d.mu.Lock()
	d.openConn++
	d.mu.Unlock()
	closed := false
	return agentv1.NewNodeAgentServiceClient(conn), func() error {
		d.mu.Lock()
		if !closed {
			closed = true
			d.openConn--
		}
		d.mu.Unlock()
		return conn.Close()
	}, nil
}

func (d *loopbackNodeDialer) openCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.openConn
}

func TestHostingAdaptersGRPCContractEndToEnd(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	runner := &recordingHostingCmdRunner{}
	mgr := agenthosting.NewManager(runner)
	mgr.SkipChown = true
	mgr.HomeRoot = filepath.Join(tmp, "home")
	mgr.SocketRoot = filepath.Join(tmp, "sockets")
	mgr.CageRoot = filepath.Join(tmp, "cages")
	mgr.BackupRoot = filepath.Join(tmp, "account-backups")
	mgr.SystemdDir = filepath.Join(tmp, "systemd")
	mgr.NginxConfDir = filepath.Join(tmp, "nginx-conf")
	mgr.NginxStagingDir = filepath.Join(tmp, "nginx-staging")
	mgr.SuspendedPageDir = filepath.Join(tmp, "suspended")
	mgr.SecretsRoot = filepath.Join(tmp, "secrets")
	mgr.ProFTPDAuthUserFile = filepath.Join(tmp, "proftpd", "ftpd.passwd")
	mgr.BwrapBinary = "/usr/bin/bwrap"

	aliceHome := filepath.Join(mgr.HomeRoot, "alice")
	if err := os.MkdirAll(filepath.Join(aliceHome, "public_html"), 0o750); err != nil {
		t.Fatalf("mkdir alice home: %v", err)
	}
	if err := os.MkdirAll(mgr.SystemdDir, 0o755); err != nil {
		t.Fatalf("mkdir systemd: %v", err)
	}

	// Start an in-process gRPC server hosting the real AgentServer + *agenthosting.Manager.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	grpcSrv := grpc.NewServer()
	agentSrv := agentserver.New(agentserver.Dependencies{
		Hosting: mgr,
	})
	agentv1.RegisterNodeAgentServiceServer(grpcSrv, agentSrv)
	go func() { _ = grpcSrv.Serve(ln) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = ln.Close()
	})

	// Register node-1 in nodes.Service.
	nodesRepo := nodes.NewMemoryRepository()
	if err := nodesRepo.CreateNode(ctx, nodes.NodeInfo{
		ID:      "node-1",
		Name:    "node-1",
		Address: ln.Addr().String(),
		Role:    nodes.RoleBoth,
		Status:  nodes.StatusOnline,
	}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	ca, err := nodes.GenerateCA(nodes.CAConfig{CommonName: "Contract Test CA"})
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	nodesSvc, err := nodes.NewService(nodesRepo, allowAllNodesAuthz{}, ca)
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}

	dialer := &loopbackNodeDialer{addr: ln.Addr().String()}
	resAdapter := newHostingResourceAgentAdapter(nodesSvc, dialer)
	fileAdapter := newHostingFileManagerAdapter(nodesSvc, dialer)
	bkpAdapter := newHostingBackupStreamAdapter(nodesSvc, dialer)

	// 1. SyncUserFTPAccount ("sub@brand.test") + RemoveUserFTPAccount end-to-end.
	pwHashBytes, err := bcrypt.GenerateFromPassword([]byte("FTPPass123!"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	if err := resAdapter.SyncUserFTPAccount(ctx, hosting.AgentSyncFTPAccountInput{
		NodeID:       "node-1",
		Username:     "alice",
		LinuxUID:     2001,
		LinuxGID:     2001,
		Login:        "sub@brand.test",
		HomeRelpath:  "public_html/uploads",
		PasswordHash: string(pwHashBytes),
	}); err != nil {
		t.Fatalf("SyncUserFTPAccount failed: %v", err)
	}
	ftpData, err := os.ReadFile(mgr.ProFTPDAuthUserFile)
	if err != nil {
		t.Fatalf("read ProFTPDAuthUserFile: %v", err)
	}
	if !strings.Contains(string(ftpData), "sub@brand.test:") || !strings.Contains(string(ftpData), filepath.Join(aliceHome, "public_html", "uploads")) {
		t.Fatalf("expected sub@brand.test entry jailed under alice home, got:\n%s", string(ftpData))
	}
	if err := resAdapter.RemoveUserFTPAccount(ctx, "node-1", "alice", "sub@brand.test"); err != nil {
		t.Fatalf("RemoveUserFTPAccount failed: %v", err)
	}
	ftpDataAfter, err := os.ReadFile(mgr.ProFTPDAuthUserFile)
	if err != nil {
		t.Fatalf("read ProFTPDAuthUserFile after remove: %v", err)
	}
	if strings.Contains(string(ftpDataAfter), "sub@brand.test:") {
		t.Fatalf("expected sub@brand.test removed, got:\n%s", string(ftpDataAfter))
	}

	// 2. ApplyUserCronJob + RemoveUserCronJob end-to-end.
	if err := resAdapter.ApplyUserCronJob(ctx, hosting.AgentApplyUserCronJobInput{
		NodeID:      "node-1",
		Username:    "alice",
		LinuxUID:    2001,
		LinuxGID:    2001,
		JobID:       "job_nightly",
		Name:        "Nightly Artisan",
		Schedule:    "0 2 * * *",
		CommandArgv: []string{"/usr/bin/php", "/home/alice/public_html/artisan", "schedule:run"},
		Enabled:     true,
	}); err != nil {
		t.Fatalf("ApplyUserCronJob failed: %v", err)
	}
	svcUnitPath := filepath.Join(mgr.SystemdDir, "hoist-ucron-alice-job_nightly.service")
	tmrUnitPath := filepath.Join(mgr.SystemdDir, "hoist-ucron-alice-job_nightly.timer")
	svcBytes, err := os.ReadFile(svcUnitPath)
	if err != nil {
		t.Fatalf("expected cron service unit at %s: %v", svcUnitPath, err)
	}
	if !strings.Contains(string(svcBytes), "Slice=hoist-user-alice.slice") || !strings.Contains(string(svcBytes), "/usr/bin/bwrap") {
		t.Fatalf("cron service unit missing slice or bwrap cage:\n%s", string(svcBytes))
	}
	if _, err := os.Stat(tmrUnitPath); err != nil {
		t.Fatalf("expected cron timer unit at %s: %v", tmrUnitPath, err)
	}
	if err := resAdapter.RemoveUserCronJob(ctx, "node-1", "alice", "job_nightly"); err != nil {
		t.Fatalf("RemoveUserCronJob failed: %v", err)
	}
	if _, err := os.Stat(svcUnitPath); !os.IsNotExist(err) {
		t.Fatalf("expected cron service unit removed, stat err=%v", err)
	}

	// 3. ManageHostingFiles (WriteFile, ListDir, ReadFile, DeleteEntry) strictly inside <homeRoot>/<username>.
	if err := fileAdapter.WriteFile(ctx, "node-1", "alice", 2001, "public_html/hello.txt", []byte("hello isolated home")); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	// Verify file landed strictly inside <homeRoot>/alice/public_html/hello.txt.
	diskBytes, err := os.ReadFile(filepath.Join(aliceHome, "public_html", "hello.txt"))
	if err != nil || string(diskBytes) != "hello isolated home" {
		t.Fatalf("expected file inside alice home, err=%v content=%q", err, string(diskBytes))
	}
	entries, err := fileAdapter.ListDir(ctx, "node-1", "alice", 2001, "public_html")
	if err != nil {
		t.Fatalf("ListDir failed: %v", err)
	}
	if len(entries) != 2 { // uploads dir + hello.txt
		t.Fatalf("expected 2 entries in public_html, got %+v", entries)
	}
	readBytes, err := fileAdapter.ReadFile(ctx, "node-1", "alice", 2001, "public_html/hello.txt")
	if err != nil || string(readBytes) != "hello isolated home" {
		t.Fatalf("ReadFile failed: err=%v content=%q", err, string(readBytes))
	}
	if err := fileAdapter.DeleteEntry(ctx, "node-1", "alice", 2001, "public_html/hello.txt"); err != nil {
		t.Fatalf("DeleteEntry failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(aliceHome, "public_html", "hello.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected hello.txt deleted, stat err=%v", err)
	}
	// Verify ../ traversal is rejected fail-closed with InvalidArgument.
	if _, err := fileAdapter.ReadFile(ctx, "node-1", "alice", 2001, "../bob/secret.txt"); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument on ../ traversal, got %v", err)
	}
	if err := fileAdapter.WriteFile(ctx, "node-1", "alice", 2001, "../escape.txt", []byte("x")); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument on ../ write traversal, got %v", err)
	}

	// 4. DropUserDBUser & RevokeUserDBPrivileges pass gRPC validation and invoke host SQL.
	beforeCmds := len(runner.snapshot())
	if err := resAdapter.RevokeUserDBPrivileges(ctx, hosting.AgentRevokeUserDBPrivilegesInput{
		NodeID:       "node-1",
		AccountID:    "acct_alice",
		Username:     "alice",
		Engine:       "postgres",
		DatabaseName: "alice_app",
		DBUsername:   "alice_user",
	}); err != nil {
		t.Fatalf("RevokeUserDBPrivileges failed: %v", err)
	}
	if err := resAdapter.DropUserDBUser(ctx, hosting.AgentDropUserDBUserInput{
		NodeID:     "node-1",
		AccountID:  "acct_alice",
		Username:   "alice",
		Engine:     "postgres",
		DBUsername: "alice_user",
	}); err != nil {
		t.Fatalf("DropUserDBUser failed: %v", err)
	}
	cmds := runner.snapshot()[beforeCmds:]
	var sawRevoke, sawDropRole bool
	for _, c := range cmds {
		if strings.Contains(c.Stdin, `REVOKE ALL ON DATABASE "alice_app" FROM "alice_user"`) {
			sawRevoke = true
		}
		if strings.Contains(c.Stdin, `DROP ROLE IF EXISTS "alice_user"`) {
			sawDropRole = true
		}
	}
	if !sawRevoke || !sawDropRole {
		t.Fatalf("expected host psql REVOKE and DROP ROLE commands, got: %+v", cmds)
	}

	// 5. OpenEncryptedBackup streams multi-chunk encrypted bytes over gRPC without local os.Open
	//    on panel-server, closes gRPC connection cleanly, and rejects outside/escaped paths.
	aliceBackupDir := filepath.Join(mgr.BackupRoot, "alice")
	if err := os.MkdirAll(aliceBackupDir, 0o700); err != nil {
		t.Fatalf("mkdir alice backup dir: %v", err)
	}
	// Create > 150 KiB payload to exercise multiple 64 KiB gRPC stream chunks via io.Pipe().
	wantPayload := bytes.Repeat([]byte("ENC-CHUNK-PAYLOAD-0123456789ABCDEF"), 5000)
	if err := os.WriteFile(filepath.Join(aliceBackupDir, "bkp_1.tar.gz.enc"), wantPayload, 0o600); err != nil {
		t.Fatalf("write encrypted archive fixture: %v", err)
	}
	canonicalPath := "/var/lib/hosting-panel/account-backups/alice/bkp_1.tar.gz.enc"
	// Confirm canonicalPath does NOT exist locally on the host filesystem, proving no local os.Open.
	if _, err := os.Stat(canonicalPath); err == nil {
		t.Fatalf("unexpected local file at %s", canonicalPath)
	}

	rc, err := bkpAdapter.OpenEncryptedBackup(ctx, "node-1", canonicalPath)
	if err != nil {
		t.Fatalf("OpenEncryptedBackup failed: %v", err)
	}
	gotPayload, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll streamed backup: %v", err)
	}
	if err := rc.Close(); err != nil {
		t.Fatalf("Close streamed backup: %v", err)
	}
	if !bytes.Equal(gotPayload, wantPayload) {
		t.Fatalf("streamed backup bytes mismatch: got %d bytes, want %d bytes", len(gotPayload), len(wantPayload))
	}
	if open := dialer.openCount(); open != 0 {
		t.Fatalf("expected all gRPC connections closed after ReadCloser.Close(), still open=%d", open)
	}

	// Reject paths outside /var/lib/hosting-panel/account-backups/<username>/ and symlink escapes.
	for _, badPath := range []string{
		"/etc/passwd",
		"/home/alice/backup.tar.gz.enc",
		"/var/lib/hosting-panel/account-backups/alice/../bob/bkp.enc",
		"/var/lib/hosting-panel/account-backups/root/bkp.enc",
	} {
		if _, err := bkpAdapter.OpenEncryptedBackup(ctx, "node-1", badPath); !errors.Is(err, hosting.ErrForbidden) {
			t.Fatalf("OpenEncryptedBackup(%q): expected hosting.ErrForbidden, got %v", badPath, err)
		}
	}

	// Symlink inside alice backup dir pointing outside must be rejected by O_NOFOLLOW on the node-agent.
	secretOutside := filepath.Join(tmp, "outside-secret.txt")
	_ = os.WriteFile(secretOutside, []byte("topsecret"), 0o600)
	if err := os.Symlink(secretOutside, filepath.Join(aliceBackupDir, "escape.tar.gz.enc")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := bkpAdapter.OpenEncryptedBackup(ctx, "node-1", "/var/lib/hosting-panel/account-backups/alice/escape.tar.gz.enc"); err == nil {
		t.Fatal("expected symlink escape in backup dir to fail closed, got nil")
	}
	if open := dialer.openCount(); open != 0 {
		t.Fatalf("expected 0 leaked gRPC connections after error, still open=%d", open)
	}
}
