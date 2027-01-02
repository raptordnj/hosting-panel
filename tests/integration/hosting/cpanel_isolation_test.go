package hosting_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	agenthosting "github.com/hosting-panel/hosting-panel/internal/agent/hosting"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
	agentserver "github.com/hosting-panel/hosting-panel/internal/agent/server"
	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
	hostinghttp "github.com/hosting-panel/hosting-panel/internal/modules/hosting/http"
	hostingrepo "github.com/hosting-panel/hosting-panel/internal/modules/hosting/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	identityhttp "github.com/hosting-panel/hosting-panel/internal/modules/identity/http"
	identityrepo "github.com/hosting-panel/hosting-panel/internal/modules/identity/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	nodesrepo "github.com/hosting-panel/hosting-panel/internal/modules/nodes/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	tenancyrepo "github.com/hosting-panel/hosting-panel/internal/modules/tenancy/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// --- Ephemeral Real PostgreSQL & 3-Port Isolated Valkey Helpers ---

func allocateFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func makeShortSocketDir(t *testing.T, prefix string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", prefix)
	if err != nil {
		t.Fatalf("MkdirTemp(/tmp, %s): %v", prefix, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func startEphemeralPostgres(t *testing.T) (string, int, *pgxpool.Pool) {
	t.Helper()
	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required for real PostgreSQL integration tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for real PostgreSQL integration tests: %v", err)
	}

	port := allocateFreePort(t)
	dataDir := filepath.Join(t.TempDir(), "pgdata")
	sockDir := makeShortSocketDir(t, "hp-cpanel-pg-*")
	logFile := filepath.Join(t.TempDir(), "postgres.log")

	initCmd := exec.Command("initdb", "-D", dataDir, "--no-sync", "-A", "trust", "-U", "postgres")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("initdb failed: %v\n%s", err, string(out))
	}

	// Enable password authentication for tenant roles (non-postgres) on 127.0.0.1 while keeping
	// postgres superuser trust auth so our integration test verifies real role password + DB isolation.
	hbaPath := filepath.Join(dataDir, "pg_hba.conf")
	hbaContent := strings.Join([]string{
		"local   all             postgres                                trust",
		"host    all             postgres        127.0.0.1/32            trust",
		"host    all             all             127.0.0.1/32            scram-sha-256",
		"host    all             all             ::1/128                 scram-sha-256",
	}, "\n") + "\n"
	if err := os.WriteFile(hbaPath, []byte(hbaContent), 0o600); err != nil {
		t.Fatalf("write pg_hba.conf: %v", err)
	}

	opts := fmt.Sprintf("-p %d -h 127.0.0.1 -k %s -F", port, sockDir)
	startCmd := exec.Command("pg_ctl", "-D", dataDir, "-l", logFile, "-o", opts, "start")
	if out, err := startCmd.CombinedOutput(); err != nil {
		t.Fatalf("pg_ctl start failed: %v\n%s", err, string(out))
	}
	t.Cleanup(func() {
		_ = exec.Command("pg_ctl", "-D", dataDir, "-m", "immediate", "stop").Run()
	})

	dsn := fmt.Sprintf("postgres://postgres@127.0.0.1:%d/postgres?sslmode=disable", port)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pool, err := db.OpenPool(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPool failed: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("RunMigrations failed: %v", err)
	}
	return dsn, port, pool
}

func startEphemeralValkey(t *testing.T, label, policy string, appendOnly bool, extraArgs ...string) (int, *redis.Client) {
	t.Helper()
	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server is required for real Valkey integration tests: %v", err)
	}
	port := allocateFreePort(t)
	dir := t.TempDir()
	aof := "no"
	if appendOnly {
		aof = "yes"
	}
	args := []string{
		"--bind", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"--maxmemory-policy", policy,
		"--appendonly", aof,
		"--dir", dir,
		"--loglevel", "warning",
	}
	if !appendOnly {
		args = append(args, "--save", "")
	}
	args = append(args, extraArgs...)

	var logs bytes.Buffer
	cmd := exec.Command(bin, args...)
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("start valkey-%s: %v", label, err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = client.Close() })

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		pingErr := client.Ping(ctx).Err()
		cancel()
		if pingErr == nil {
			if err := queue.VerifyValkeyPolicy(context.Background(), client, policy); err != nil {
				t.Fatalf("valkey-%s policy mismatch: %v", label, err)
			}
			return port, client
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("valkey-%s failed to become ready on %s\nlogs:\n%s", label, addr, logs.String())
	return 0, nil
}

func startTenantValkeyWithACLs(t *testing.T, adminUser, adminPass string) int {
	t.Helper()
	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server required: %v", err)
	}
	port := allocateFreePort(t)
	dir := t.TempDir()
	aclFile := filepath.Join(dir, "users.acl")
	aclContent := fmt.Sprintf("user default off\nuser %s on >%s ~* &* +@all\n", adminUser, adminPass)
	if err := os.WriteFile(aclFile, []byte(aclContent), 0o600); err != nil {
		t.Fatalf("write tenant aclfile: %v", err)
	}

	var logs bytes.Buffer
	cmd := exec.Command(bin,
		"--bind", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"--maxmemory-policy", "allkeys-lru",
		"--save", "",
		"--appendonly", "no",
		"--aclfile", aclFile,
		"--dir", dir,
		"--loglevel", "warning",
	)
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("start tenant valkey: %v", err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	adminClient := redis.NewClient(&redis.Options{
		Addr:     addr,
		Username: adminUser,
		Password: adminPass,
	})
	defer func() { _ = adminClient.Close() }()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		err := adminClient.Ping(ctx).Err()
		cancel()
		if err == nil {
			return port
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("tenant valkey failed to become ready on %s\nlogs:\n%s", addr, logs.String())
	return 0
}

// --- Real psql + valkey-cli Hybrid Runner for In-Process AgentServer ---

type hybridHostingRunner struct {
	real ops.CommandRunner
}

func (r *hybridHostingRunner) Run(ctx context.Context, spec ops.CommandSpec) (ops.CommandResult, error) {
	if err := ops.ValidateCommandSpec(spec); err != nil {
		return ops.CommandResult{}, err
	}
	base := filepath.Base(spec.Binary)
	switch base {
	case "psql", "valkey-cli", "redis-cli":
		return r.real.Run(ctx, spec)
	case "pg_dump":
		if spec.Stdout != nil {
			_, _ = io.WriteString(spec.Stdout, "-- real integration logical dump\nSELECT 1;\n")
		}
		return ops.CommandResult{ExitCode: 0}, nil
	default:
		if spec.Stdin != nil {
			_, _ = io.Copy(io.Discard, spec.Stdin)
		}
		return ops.CommandResult{Stdout: "ok\n", ExitCode: 0}, nil
	}
}

// --- SQL Query Counting Wrapper for 0-SQL Steady-State Cache Assertions ---

type countingHostingRepo struct {
	*hostingrepo.PostgresRepository
	accountGateReads  atomic.Int64
	identityAcctReads atomic.Int64
	resellerReads     atomic.Int64
	packageListReads  atomic.Int64
}

func (c *countingHostingRepo) resetCounts() {
	c.accountGateReads.Store(0)
	c.identityAcctReads.Store(0)
	c.resellerReads.Store(0)
	c.packageListReads.Store(0)
}

func (c *countingHostingRepo) GetAccount(ctx context.Context, id string) (hosting.Account, error) {
	c.accountGateReads.Add(1)
	return c.PostgresRepository.GetAccount(ctx, id)
}

func (c *countingHostingRepo) GetAccountByIdentityUserID(ctx context.Context, userID string) (hosting.Account, error) {
	c.identityAcctReads.Add(1)
	return c.PostgresRepository.GetAccountByIdentityUserID(ctx, userID)
}

func (c *countingHostingRepo) GetReseller(ctx context.Context, id string) (hosting.Reseller, error) {
	c.resellerReads.Add(1)
	return c.PostgresRepository.GetReseller(ctx, id)
}

func (c *countingHostingRepo) ListPackagesByOwner(ctx context.Context, ownerResellerID *string, includeShared bool) ([]hosting.Package, error) {
	c.packageListReads.Add(1)
	return c.PostgresRepository.ListPackagesByOwner(ctx, ownerResellerID, includeShared)
}

// --- gRPC Adapters bridging hosting.Service <-> in-process AgentServer ---

type unixAgentDialer struct {
	sockPath string
}

func (d *unixAgentDialer) dial() (agentv1.NodeAgentServiceClient, func() error, error) {
	conn, err := grpc.NewClient("unix://"+d.sockPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, nil, err
	}
	return agentv1.NewNodeAgentServiceClient(conn), conn.Close, nil
}

func (d *unixAgentDialer) Dial(_ context.Context, _ string) (agentv1.NodeAgentServiceClient, func() error, error) {
	return d.dial()
}

type testResourceAgentGW struct {
	dialer           *unixAgentDialer
	tenantValkeyPort int
	backupRoot       string
}

func mapEngineProto(engine string) agentv1.DatabaseEngine {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "postgres", "postgresql":
		return agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL
	case "mysql":
		return agentv1.DatabaseEngine_DATABASE_ENGINE_MYSQL
	case "mariadb":
		return agentv1.DatabaseEngine_DATABASE_ENGINE_MARIADB
	default:
		return agentv1.DatabaseEngine_DATABASE_ENGINE_UNSPECIFIED
	}
}

func mapBackupKindProto(kind string) agentv1.HostingBackupKind {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "home":
		return agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME
	case "databases":
		return agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_DATABASES
	default:
		return agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL
	}
}

func (g *testResourceAgentGW) ProvisionUserDatabase(ctx context.Context, req hosting.AgentProvisionUserDatabaseInput) error {
	c, closeFn, err := g.dialer.dial()
	if err != nil {
		return err
	}
	defer func() { _ = closeFn() }()
	_, err = c.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
		AccountId:      req.AccountID,
		Username:       req.Username,
		Engine:         mapEngineProto(req.Engine),
		DatabaseName:   req.DatabaseName,
		DbUsername:     req.DBUsername,
		DbPassword:     req.DBPassword,
		MaxConnections: int32(req.MaxConnections),
		Privileges:     req.Privileges,
		Drop:           req.Drop,
		DropUser:       req.DropUser,
	})
	return err
}

func (g *testResourceAgentGW) DropUserDBUser(ctx context.Context, req hosting.AgentDropUserDBUserInput) error {
	c, closeFn, err := g.dialer.dial()
	if err != nil {
		return err
	}
	defer func() { _ = closeFn() }()
	_, err = c.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
		AccountId:  req.AccountID,
		Username:   req.Username,
		Engine:     mapEngineProto(req.Engine),
		DbUsername: req.DBUsername,
		DropUser:   true,
	})
	return err
}

func (g *testResourceAgentGW) RevokeUserDBPrivileges(ctx context.Context, req hosting.AgentRevokeUserDBPrivilegesInput) error {
	c, closeFn, err := g.dialer.dial()
	if err != nil {
		return err
	}
	defer func() { _ = closeFn() }()
	_, err = c.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
		AccountId:        req.AccountID,
		Username:         req.Username,
		Engine:           mapEngineProto(req.Engine),
		DatabaseName:     req.DatabaseName,
		DbUsername:       req.DBUsername,
		RevokePrivileges: true,
	})
	return err
}

func (g *testResourceAgentGW) ProvisionValkeyACL(ctx context.Context, req hosting.AgentProvisionValkeyACLInput) (hosting.AgentProvisionValkeyACLResult, error) {
	c, closeFn, err := g.dialer.dial()
	if err != nil {
		return hosting.AgentProvisionValkeyACLResult{}, err
	}
	defer func() { _ = closeFn() }()
	port := req.Port
	if port == 0 || port == 6379 {
		port = g.tenantValkeyPort
	}
	resp, err := c.ProvisionValkeyACL(ctx, &agentv1.ProvisionValkeyACLRequest{
		AccountId: req.AccountID,
		Username:  req.Username,
		Password:  req.Password,
		KeyPrefix: req.KeyPrefix,
		Enabled:   req.Enabled,
		Remove:    req.Remove,
		Host:      "127.0.0.1",
		Port:      int32(port),
	})
	if err != nil {
		return hosting.AgentProvisionValkeyACLResult{}, err
	}
	return hosting.AgentProvisionValkeyACLResult{
		Host:      resp.GetHost(),
		Port:      int(resp.GetPort()),
		KeyPrefix: resp.GetKeyPrefix(),
		ACLSaved:  resp.GetAclSaved(),
	}, nil
}

func (g *testResourceAgentGW) SyncUserFTPAccount(ctx context.Context, req hosting.AgentSyncFTPAccountInput) error {
	c, closeFn, err := g.dialer.dial()
	if err != nil {
		return err
	}
	defer func() { _ = closeFn() }()
	_, err = c.ManageHostingFTPAccount(ctx, &agentv1.ManageHostingFTPAccountRequest{
		Username:     req.Username,
		Uid:          int32(req.LinuxUID),
		Gid:          int32(req.LinuxGID),
		Login:        req.Login,
		HomeRelpath:  req.HomeRelpath,
		PasswordHash: req.PasswordHash,
		Suspended:    req.Suspended,
	})
	return err
}

func (g *testResourceAgentGW) RemoveUserFTPAccount(ctx context.Context, _, username, login string) error {
	c, closeFn, err := g.dialer.dial()
	if err != nil {
		return err
	}
	defer func() { _ = closeFn() }()
	_, err = c.ManageHostingFTPAccount(ctx, &agentv1.ManageHostingFTPAccountRequest{
		Username: username,
		Login:    login,
		Remove:   true,
	})
	return err
}

func (g *testResourceAgentGW) ApplyUserCronJob(ctx context.Context, req hosting.AgentApplyUserCronJobInput) error {
	c, closeFn, err := g.dialer.dial()
	if err != nil {
		return err
	}
	defer func() { _ = closeFn() }()
	_, err = c.ManageHostingCronJob(ctx, &agentv1.ManageHostingCronJobRequest{
		Username:    req.Username,
		Uid:         int32(req.LinuxUID),
		Gid:         int32(req.LinuxGID),
		JobId:       req.JobID,
		Name:        req.Name,
		Schedule:    req.Schedule,
		CommandArgv: req.CommandArgv,
		Enabled:     req.Enabled,
	})
	return err
}

func (g *testResourceAgentGW) RemoveUserCronJob(ctx context.Context, _, username, jobID string) error {
	c, closeFn, err := g.dialer.dial()
	if err != nil {
		return err
	}
	defer func() { _ = closeFn() }()
	_, err = c.ManageHostingCronJob(ctx, &agentv1.ManageHostingCronJobRequest{
		Username: username,
		JobId:    jobID,
		Remove:   true,
	})
	return err
}

func (g *testResourceAgentGW) RunAccountBackup(ctx context.Context, req hosting.AgentRunAccountBackupInput) (hosting.AgentRunAccountBackupResult, error) {
	c, closeFn, err := g.dialer.dial()
	if err != nil {
		return hosting.AgentRunAccountBackupResult{}, err
	}
	defer func() { _ = closeFn() }()
	var dbs []*agentv1.BackupDatabaseSpec
	for _, d := range req.Databases {
		dbs = append(dbs, &agentv1.BackupDatabaseSpec{
			Engine:       mapEngineProto(d.Engine),
			DatabaseName: d.DBName,
		})
	}
	resp, err := c.RunAccountBackup(ctx, &agentv1.RunAccountBackupRequest{
		AccountId:     req.AccountID,
		BackupId:      req.BackupID,
		Username:      req.Username,
		Uid:           int32(req.LinuxUID),
		Kind:          mapBackupKindProto(req.Kind),
		Databases:     dbs,
		LocalDestPath: req.LocalDestPath,
		EncryptionKey: req.EncryptionKey,
		AadMetadata: &agentv1.HostingBackupAAD{
			AccountId: req.AccountID,
			Username:  req.Username,
			Aad:       req.AAD,
		},
	})
	if err != nil {
		return hosting.AgentRunAccountBackupResult{}, err
	}
	return hosting.AgentRunAccountBackupResult{
		StoragePath: resp.GetStoragePath(),
		SizeBytes:   resp.GetSizeBytes(),
		SHA256:      resp.GetSha256(),
	}, nil
}

func (g *testResourceAgentGW) RestoreAccountBackup(ctx context.Context, req hosting.AgentRestoreAccountBackupInput) error {
	c, closeFn, err := g.dialer.dial()
	if err != nil {
		return err
	}
	defer func() { _ = closeFn() }()
	_, err = c.RestoreAccountBackup(ctx, &agentv1.RestoreAccountBackupRequest{
		AccountId:      req.AccountID,
		BackupId:       req.BackupID,
		Username:       req.Username,
		Uid:            int32(req.LinuxUID),
		Gid:            int32(req.LinuxGID),
		Kind:           mapBackupKindProto(req.Kind),
		StoragePath:    req.StoragePath,
		EncryptionKey:  req.EncryptionKey,
		ExpectedSha256: req.ExpectedSHA256,
		AadMetadata: &agentv1.HostingBackupAAD{
			AccountId: req.AccountID,
			Username:  req.Username,
			Aad:       req.AAD,
		},
	})
	return err
}

func (g *testResourceAgentGW) OpenEncryptedBackup(ctx context.Context, _, storagePath string) (io.ReadCloser, error) {
	c, closeFn, err := g.dialer.dial()
	if err != nil {
		return nil, err
	}
	clean := filepath.Clean(storagePath)
	prefix := filepath.Clean(hosting.AccountBackupRootDir) + "/"
	rest, ok := strings.CutPrefix(clean, prefix)
	if !ok {
		_ = closeFn()
		return nil, hosting.ErrForbidden
	}
	username, _, hasSlash := strings.Cut(rest, "/")
	if !hasSlash || username == "" {
		_ = closeFn()
		return nil, hosting.ErrForbidden
	}
	stream, err := c.StreamAccountBackup(ctx, &agentv1.StreamAccountBackupRequest{
		Username:    username,
		StoragePath: clean,
	})
	if err != nil {
		_ = closeFn()
		return nil, err
	}
	var buf bytes.Buffer
	for {
		chunk, rerr := stream.Recv()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			_ = closeFn()
			return nil, rerr
		}
		buf.Write(chunk.GetData())
		if chunk.GetEof() {
			break
		}
	}
	_ = closeFn()
	return io.NopCloser(bytes.NewReader(buf.Bytes())), nil
}

func (g *testResourceAgentGW) ListDir(ctx context.Context, _, username string, uid int, relPath string) ([]hosting.UserFileEntry, error) {
	c, closeFn, err := g.dialer.dial()
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeFn() }()
	resp, err := c.ManageHostingFiles(ctx, &agentv1.ManageHostingFilesRequest{
		Op:       agentv1.HostingFileOp_HOSTING_FILE_OP_LIST_DIR,
		Username: username,
		Uid:      int32(uid),
		Gid:      int32(uid),
		RelPath:  relPath,
	})
	if err != nil {
		return nil, err
	}
	out := make([]hosting.UserFileEntry, 0, len(resp.GetEntries()))
	for _, e := range resp.GetEntries() {
		out = append(out, hosting.UserFileEntry{
			Path:      e.GetRelPath(),
			IsDir:     e.GetIsDir(),
			SizeBytes: e.GetSizeBytes(),
			Mode:      e.GetModeOctal(),
		})
	}
	return out, nil
}

func (g *testResourceAgentGW) ReadFile(ctx context.Context, _, username string, uid int, relPath string) ([]byte, error) {
	c, closeFn, err := g.dialer.dial()
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeFn() }()
	resp, err := c.ManageHostingFiles(ctx, &agentv1.ManageHostingFilesRequest{
		Op:       agentv1.HostingFileOp_HOSTING_FILE_OP_READ_FILE,
		Username: username,
		Uid:      int32(uid),
		Gid:      int32(uid),
		RelPath:  relPath,
	})
	if err != nil {
		return nil, err
	}
	return resp.GetContent(), nil
}

func (g *testResourceAgentGW) WriteFile(ctx context.Context, _, username string, uid int, relPath string, data []byte) error {
	c, closeFn, err := g.dialer.dial()
	if err != nil {
		return err
	}
	defer func() { _ = closeFn() }()
	_, err = c.ManageHostingFiles(ctx, &agentv1.ManageHostingFilesRequest{
		Op:       agentv1.HostingFileOp_HOSTING_FILE_OP_WRITE_FILE,
		Username: username,
		Uid:      int32(uid),
		Gid:      int32(uid),
		RelPath:  relPath,
		Content:  data,
	})
	return err
}

func (g *testResourceAgentGW) DeleteEntry(ctx context.Context, _, username string, uid int, relPath string) error {
	c, closeFn, err := g.dialer.dial()
	if err != nil {
		return err
	}
	defer func() { _ = closeFn() }()
	_, err = c.ManageHostingFiles(ctx, &agentv1.ManageHostingFilesRequest{
		Op:       agentv1.HostingFileOp_HOSTING_FILE_OP_DELETE_ENTRY,
		Username: username,
		Uid:      int32(uid),
		Gid:      int32(uid),
		RelPath:  relPath,
	})
	return err
}

// --- Multi-Replica Control Plane Test Harness ---

type replicaNode struct {
	name        string
	server      *httptest.Server
	twoTier     *cache.TwoTierCache
	invalidator *cache.RedisInvalidator
	repo        *countingHostingRepo
	hostingSvc  *hosting.Service
	identitySvc identity.Service
}

type apiClient struct {
	jar       *cookiejar.Jar
	client    *http.Client
	csrfToken string
}

func newAPIClient(t *testing.T) *apiClient {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	return &apiClient{
		jar:    jar,
		client: &http.Client{Jar: jar, Timeout: 15 * time.Second},
	}
}

func (c *apiClient) doJSON(t *testing.T, baseURL, method, path string, payload any) (int, http.Header, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, baseURL+path, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrfToken != "" && (method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete) {
		req.Header.Set("X-CSRF-Token", c.csrfToken)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp.StatusCode, resp.Header.Clone(), raw
}

func (c *apiClient) login(t *testing.T, baseURL, identifier, password string) {
	t.Helper()
	status, hdr, body := c.doJSON(t, baseURL, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"identifier": identifier,
		"password":   password,
	})
	if status != http.StatusOK {
		t.Fatalf("login(%s) failed: status=%d body=%s", identifier, status, string(body))
	}
	if cc := hdr.Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("login(%s) missing strict no-store header, got %q", identifier, cc)
	}
	var parsed struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.CSRFToken == "" {
		t.Fatalf("decode login csrf_token: err=%v body=%s", err, string(body))
	}
	c.csrfToken = parsed.CSRFToken
}

func buildReplica(
	t *testing.T,
	ctx context.Context,
	name string,
	pool *pgxpool.Pool,
	cacheClient *redis.Client,
	masterKEK []byte,
	agentGW *testResourceAgentGW,
) *replicaNode {
	t.Helper()

	tc := cache.NewTwoTierCache(cacheClient, cache.Options{InstanceID: name})
	inv := cache.NewRedisInvalidator(tc, cacheClient)
	subCtx, cancelSub := context.WithCancel(ctx)
	t.Cleanup(cancelSub)
	go func() { _ = inv.StartSubscriber(subCtx) }()
	// Allow subscription to attach to Redis Pub/Sub before serving mutations.
	time.Sleep(50 * time.Millisecond)

	txMgr := db.NewTxManager(pool, inv, nil)
	tRepo := tenancyrepo.NewPostgresRepository(pool)
	tCache := tenancyrepo.NewCacheAdapter(tc)
	tAuthz := tenancy.NewAuthorizer(tRepo, tCache)

	idRepo := identityrepo.NewPostgresRepository(pool)
	idSvc := identity.NewService(idRepo)

	hPG := hostingrepo.NewPostgresRepository(pool)
	hRepo := &countingHostingRepo{PostgresRepository: hPG}
	hTx := hostingrepo.NewPostgresTxRunner(txMgr)
	hCache := hosting.NewTwoTierHostingCache(tc)

	hSvc := hosting.NewService(
		hRepo,
		hTx,
		hosting.WithHostingCache(hCache),
		hosting.WithIdentityGateway(idSvc),
		hosting.WithResourceRepository(hPG),
		hosting.WithResourceAgentGateway(agentGW),
		hosting.WithBackupStreamGateway(agentGW),
		hosting.WithUserFileManagerGateway(agentGW),
		hosting.WithMasterKEK(masterKEK),
	)

	rootMux := http.NewServeMux()
	identityhttp.RegisterRoutes(rootMux, idSvc, identityhttp.WithSecureCookie(false))

	authedMux := http.NewServeMux()
	hostinghttp.RegisterRoutes(authedMux, hostinghttp.Deps{
		Hosting:  hSvc,
		Identity: idSvc,
		IsGlobalAdmin: func(rCtx context.Context, userID string) (bool, error) {
			snap, err := tAuthz.ResolveSnapshot(rCtx, userID)
			if err != nil {
				return false, err
			}
			return snap.IsGlobalAdmin(), nil
		},
		CallerExtractor: func(rCtx context.Context) (hostinghttp.CallerContext, bool) {
			u, ok := identityhttp.UserFromContext(rCtx)
			if !ok {
				return hostinghttp.CallerContext{}, false
			}
			var sPtr *identity.Session
			if s, has := identityhttp.SessionFromContext(rCtx); has {
				cp := s.Clone()
				sPtr = &cp
			}
			return hostinghttp.CallerContext{User: u, Session: sPtr}, true
		},
		SecureCookie: false,
	})

	rootMux.Handle("/api/v1/", identityhttp.AuthMiddleware(idSvc)(authedMux))
	srv := httptest.NewServer(rootMux)
	t.Cleanup(srv.Close)

	return &replicaNode{
		name:        name,
		server:      srv,
		twoTier:     tc,
		invalidator: inv,
		repo:        hRepo,
		hostingSvc:  hSvc,
		identitySvc: idSvc,
	}
}

func TestCPanelResellerMultiReplicaAdversarialIsolation(t *testing.T) {
	ctx := context.Background()

	// 1. Real ephemeral PostgreSQL + Real 3-port isolated Valkey (Cache :allkeys-lru, Queue :noeviction, Tenant ACLs).
	_, pgPort, pgPool := startEphemeralPostgres(t)
	_, cacheClient := startEphemeralValkey(t, "cache", queue.PolicyAllKeysLRU, false)
	_, queueClient := startEphemeralValkey(t, "queue", queue.PolicyNoEviction, true)
	_ = queueClient // isolated queue store verified noeviction + AOF

	const tenantValkeyAdmin = "hoist_admin"
	const tenantValkeyPass = "TenantAdminValkeySecret!2027"
	tenantValkeyPort := startTenantValkeyWithACLs(t, tenantValkeyAdmin, tenantValkeyPass)

	masterKEK := make([]byte, 32)
	if _, err := rand.Read(masterKEK); err != nil {
		t.Fatalf("rand KEK: %v", err)
	}

	// 2. Real in-process AgentServer wired to *agenthosting.Manager on a short Unix socket under /tmp.
	agentTmp := t.TempDir()
	mgr := agenthosting.NewManager(&hybridHostingRunner{real: ops.NewOSCommandRunner()})
	mgr.SkipChown = true
	mgr.HomeRoot = filepath.Join(agentTmp, "home")
	mgr.SocketRoot = filepath.Join(agentTmp, "sockets")
	mgr.CageRoot = filepath.Join(agentTmp, "cages")
	mgr.BackupRoot = filepath.Join(agentTmp, "account-backups")
	mgr.SystemdDir = filepath.Join(agentTmp, "systemd")
	mgr.NginxConfDir = filepath.Join(agentTmp, "nginx-conf")
	mgr.NginxStagingDir = filepath.Join(agentTmp, "nginx-staging")
	mgr.SuspendedPageDir = filepath.Join(agentTmp, "suspended")
	mgr.SecretsRoot = filepath.Join(agentTmp, "secrets")
	mgr.ProFTPDAuthUserFile = filepath.Join(agentTmp, "proftpd", "ftpd.passwd")
	mgr.BwrapBinary = "/usr/bin/bwrap"
	mgr.DBConfig = ops.DatabaseConfig{
		PostgresHost:  "127.0.0.1",
		PostgresPort:  pgPort,
		PostgresAdmin: "postgres",
		ValkeyHost:    "127.0.0.1",
		ValkeyPort:    tenantValkeyPort,
	}
	// Write the tenant Valkey admin password to a 0600 file and leave mgr.ValkeyAdminUser at
	// NewManager's production default ("hoist_admin") to verify end-to-end default ACL auth.
	valkeyAdminPassFile := filepath.Join(agentTmp, "valkey-tenant-admin.pass")
	if err := os.WriteFile(valkeyAdminPassFile, []byte(tenantValkeyPass+"\n"), 0o600); err != nil {
		t.Fatalf("write valkey admin pass file: %v", err)
	}
	mgr.ValkeyAdminPasswordFile = valkeyAdminPassFile

	var (
		bwMu        sync.Mutex
		bwByUser    = map[string]int64{}
		currentTime = time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	)
	mgr.MeasureBandwidthHook = func(_ context.Context, username, _ string) (int64, error) {
		bwMu.Lock()
		defer bwMu.Unlock()
		return bwByUser[username], nil
	}

	for _, d := range []string{mgr.HomeRoot, mgr.SocketRoot, mgr.CageRoot, mgr.BackupRoot, mgr.SystemdDir, mgr.NginxConfDir, mgr.NginxStagingDir, mgr.SuspendedPageDir, mgr.SecretsRoot} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	sockDir := makeShortSocketDir(t, "hp-cpanel-ag-*")
	agentSock := filepath.Join(sockDir, "agent.sock")
	ln, err := net.Listen("unix", agentSock)
	if err != nil {
		t.Fatalf("listen unix %s: %v", agentSock, err)
	}
	if err := os.Chmod(agentSock, 0o660); err != nil {
		t.Fatalf("chmod unix socket: %v", err)
	}
	grpcSrv := grpc.NewServer()
	agentSrv := agentserver.New(agentserver.Dependencies{Hosting: mgr})
	agentv1.RegisterNodeAgentServiceServer(grpcSrv, agentSrv)
	go func() { _ = grpcSrv.Serve(ln) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = ln.Close()
	})

	dialer := &unixAgentDialer{sockPath: agentSock}
	agentGW := &testResourceAgentGW{dialer: dialer, tenantValkeyPort: tenantValkeyPort, backupRoot: mgr.BackupRoot}

	// 3. Seed online node + root_admin global_admin in real PostgreSQL.
	const nodeID = "node-hosting-1"
	nRepo := nodesrepo.NewPostgresRepository(pgPool)
	if err := nRepo.CreateNode(ctx, nodes.NodeInfo{
		ID:      nodeID,
		Name:    "hosting-primary",
		Address: "unix://" + agentSock,
		Role:    nodes.RoleBoth,
		Status:  nodes.StatusOnline,
	}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	idRepo := identityrepo.NewPostgresRepository(pgPool)
	idSvc := identity.NewService(idRepo)
	rootUser, err := idSvc.CreateUser(ctx, identity.CreateUserInput{
		Email:       "root@whm.test",
		Username:    "whmroot",
		Persona:     identity.PersonaRootAdmin,
		DisplayName: "WHM Root",
		Password:    "RootAdminPass!2027",
	})
	if err != nil {
		t.Fatalf("CreateUser root: %v", err)
	}
	tRepo := tenancyrepo.NewPostgresRepository(pgPool)
	if err := tRepo.CreateRoleBinding(ctx, tenancy.RoleBinding{
		ID:        "rb_root_global",
		UserID:    rootUser.ID,
		ScopeType: tenancy.ScopeGlobal,
		Role:      tenancy.RoleGlobalAdmin,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("CreateRoleBinding root: %v", err)
	}

	// 4. Spin up TWO independent control-plane replicas sharing PG + Cache Valkey Pub/Sub + AgentServer.
	replicaA := buildReplica(t, ctx, "replica-A", pgPool, cacheClient, masterKEK, agentGW)
	replicaB := buildReplica(t, ctx, "replica-B", pgPool, cacheClient, masterKEK, agentGW)

	// =========================================================================
	// Scenario 1: Reseller A vs. Reseller B 404 IDOR Isolation & Nested SSO 403
	// =========================================================================
	rootClient := newAPIClient(t)
	rootClient.login(t, replicaA.server.URL, "root@whm.test", "RootAdminPass!2027")

	createReseller := func(username, email, password, company string) hosting.Reseller {
		st, _, body := rootClient.doJSON(t, replicaA.server.URL, http.MethodPost, "/api/v1/whm/resellers", map[string]any{
			"username":              username,
			"email":                 email,
			"password":              password,
			"company_name":          company,
			"max_accounts":          10,
			"disk_quota_mb":         50000,
			"bandwidth_quota_mb":    500000,
			"max_inodes":            250000,
			"max_databases":         20,
			"overselling_disk":      false,
			"overselling_bandwidth": false,
			"allowed_node_ids":      []string{nodeID},
			"allowed_runtimes":      []string{"static", "php", "nodejs"},
			"acl": map[string]bool{
				"create_acct":     true,
				"suspend_acct":    true,
				"kill_acct":       true,
				"upgrade_acct":    true,
				"modify_acct":     true,
				"passwd":          true,
				"quota":           true,
				"add_pkg":         true,
				"edit_pkg":        true,
				"delete_pkg":      true,
				"list_accts":      true,
				"show_bandwidth":  true,
				"manage_features": true,
				"ssl_manage":      true,
				"backup_manage":   true,
				"custom_branding": true,
			},
		})
		if st != http.StatusCreated {
			t.Fatalf("create reseller %s: status=%d body=%s", username, st, string(body))
		}
		var res hosting.Reseller
		if err := json.Unmarshal(body, &res); err != nil {
			t.Fatalf("unmarshal reseller: %v", err)
		}
		return res
	}

	resA := createReseller("resellera", "a@resellera.test", "ResellerAPass!2027", "Alpha Hosting")
	resB := createReseller("resellerb", "b@resellerb.test", "ResellerBPass!2027", "Beta Hosting")
	if resB.ID == "" || resB.ID == resA.ID {
		t.Fatalf("expected distinct reseller IDs, got A=%q B=%q", resA.ID, resB.ID)
	}

	resAClient := newAPIClient(t)
	resAClient.login(t, replicaA.server.URL, "resellera", "ResellerAPass!2027")

	resBClient := newAPIClient(t)
	resBClient.login(t, replicaB.server.URL, "resellerb", "ResellerBPass!2027")

	// Reseller A creates a package (200 MB bandwidth quota so we can test 509 auto-suspend cleanly).
	st, _, body := resAClient.doJSON(t, replicaA.server.URL, http.MethodPost, "/api/v1/reseller/packages", map[string]any{
		"name":            "Starter",
		"feature_list_id": "fl_root_default",
		"limits": map[string]any{
			"disk_quota_mb":      2048,
			"bandwidth_quota_mb": 200,
			"max_inodes":         100000,
			"cpu_millicores":     1000,
			"memory_mb":          512,
			"io_mbps":            50,
			"max_processes":      64,
			"max_addon_domains":  3,
			"max_subdomains":     5,
			"max_parked_domains": 2,
			"max_databases":      5,
			"max_db_connections": 15,
			"max_ftp_accounts":   5,
			"max_cron_jobs":      5,
			"shell_access":       "disabled",
			"allowed_runtimes":   []string{"static", "php"},
		},
	})
	if st != http.StatusCreated {
		t.Fatalf("reseller A create package: status=%d body=%s", st, string(body))
	}
	var pkgA hosting.Package
	_ = json.Unmarshal(body, &pkgA)

	// Reseller B creates its own package.
	st, _, body = resBClient.doJSON(t, replicaB.server.URL, http.MethodPost, "/api/v1/reseller/packages", map[string]any{
		"name":            "BetaPlan",
		"feature_list_id": "fl_root_default",
		"limits": map[string]any{
			"disk_quota_mb":      2048,
			"bandwidth_quota_mb": 500,
			"max_inodes":         100000,
			"cpu_millicores":     1000,
			"memory_mb":          512,
			"io_mbps":            50,
			"max_processes":      64,
			"max_addon_domains":  3,
			"max_subdomains":     5,
			"max_parked_domains": 2,
			"max_databases":      5,
			"max_db_connections": 15,
			"max_ftp_accounts":   5,
			"max_cron_jobs":      5,
			"shell_access":       "disabled",
			"allowed_runtimes":   []string{"static", "php"},
		},
	})
	if st != http.StatusCreated {
		t.Fatalf("reseller B create package: status=%d body=%s", st, string(body))
	}
	var pkgB hosting.Package
	_ = json.Unmarshal(body, &pkgB)

	// Reseller A creates alice (brand.com) and carol (carolbrand.com).
	createAcct := func(c *apiClient, baseURL, username, domain, email, password, pkgID string) hosting.Account {
		st, _, body := c.doJSON(t, baseURL, http.MethodPost, "/api/v1/reseller/accounts", map[string]any{
			"username":       username,
			"primary_domain": domain,
			"contact_email":  email,
			"password":       password,
			"package_id":     pkgID,
			"node_id":        nodeID,
		})
		if st != http.StatusCreated {
			t.Fatalf("create account %s: status=%d body=%s", username, st, string(body))
		}
		var acct hosting.Account
		_ = json.Unmarshal(body, &acct)
		// Provision the isolated home dir, slices, and cage on our in-process node-agent so file/backup/vhost ops work on real FS.
		if _, err := mgr.ProvisionHostingUser(ctx, &agentv1.ProvisionHostingUserRequest{
			AccountId:     acct.ID,
			Username:      acct.Username,
			Uid:           int32(acct.LinuxUID),
			Gid:           int32(acct.LinuxGID),
			PrimaryDomain: acct.PrimaryDomain,
			SliceLimits: &agentv1.HostingSliceLimits{
				CpuMillicores: 1000,
				MemoryMb:      512,
				IoMbps:        50,
				MaxProcesses:  64,
			},
			QuotaLimits: &agentv1.HostingQuotaLimits{
				DiskQuotaBytes: 2048 * (1 << 20),
				MaxInodes:      100000,
			},
		}); err != nil {
			t.Fatalf("ProvisionHostingUser(%s): %v", username, err)
		}
		return acct
	}

	const sharedContactEmail = "billing@shared-agency.test"
	alice := createAcct(resAClient, replicaA.server.URL, "alice", "brand.com", sharedContactEmail, "AlicePass!2027", pkgA.ID)
	carol := createAcct(resAClient, replicaA.server.URL, "carol", "carolbrand.com", "carol@agency.test", "CarolPass!2027", pkgA.ID)

	// Scenario 2a: Duplicate contact_email across different accounts MUST succeed!
	bob := createAcct(resBClient, replicaB.server.URL, "bob", "bobsite.org", sharedContactEmail, "BobPass!2027", pkgB.ID)

	// Verify Reseller B CANNOT list, inspect, suspend, reset password, or SSO into Reseller A's alice -> ALL 404!
	st, _, body = resBClient.doJSON(t, replicaB.server.URL, http.MethodGet, "/api/v1/reseller/accounts", nil)
	if st != http.StatusOK || strings.Contains(string(body), alice.ID) || strings.Contains(string(body), `"alice"`) {
		t.Fatalf("Reseller B list leaked Reseller A account alice: status=%d body=%s", st, string(body))
	}
	for _, probe := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/reseller/accounts/" + alice.ID, nil},
		{http.MethodPost, "/api/v1/reseller/accounts/" + alice.ID + "/suspend", map[string]string{"reason": "idor"}},
		{http.MethodPost, "/api/v1/reseller/accounts/" + alice.ID + "/password", map[string]string{"password": "HackedPassword!2027"}},
		{http.MethodPost, "/api/v1/reseller/accounts/" + alice.ID + "/sso", nil},
		{http.MethodPost, "/api/v1/reseller/accounts/" + alice.ID + "/terminate", nil},
	} {
		st, _, respBody := resBClient.doJSON(t, replicaB.server.URL, probe.method, probe.path, probe.body)
		if st != http.StatusNotFound {
			t.Fatalf("cross-reseller IDOR %s %s returned %d, want 404 Not Found: %s", probe.method, probe.path, st, string(respBody))
		}
	}

	// Verify Non-Chainable Nested SSO: Root -> Reseller A SSO succeeds (no-store),
	// then nested Reseller A -> alice SSO MUST fail with 403 Forbidden!
	ssoClient := newAPIClient(t)
	ssoClient.login(t, replicaA.server.URL, "root@whm.test", "RootAdminPass!2027")
	st, hdr, body := ssoClient.doJSON(t, replicaA.server.URL, http.MethodPost, "/api/v1/whm/resellers/"+resA.ID+"/sso", nil)
	if st != http.StatusOK {
		t.Fatalf("Root -> Reseller A SSO failed: status=%d body=%s", st, string(body))
	}
	if cc := hdr.Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("SSO response missing no-store header: %q", cc)
	}
	var ssoResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(body, &ssoResp)
	ssoClient.csrfToken = ssoResp.CSRFToken

	// Attempt nested SSO into alice while already impersonating Reseller A -> MUST be 403!
	st, _, body = ssoClient.doJSON(t, replicaA.server.URL, http.MethodPost, "/api/v1/reseller/accounts/"+alice.ID+"/sso", nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on nested SSO chain, got %d: %s", st, string(body))
	}

	// Exit SSO restores Root session.
	st, hdr, body = ssoClient.doJSON(t, replicaA.server.URL, http.MethodPost, "/api/v1/auth/sso/exit", nil)
	if st != http.StatusOK || hdr.Get("Cache-Control") != "no-store, max-age=0" {
		t.Fatalf("SSO exit failed: status=%d cc=%q body=%s", st, hdr.Get("Cache-Control"), string(body))
	}
	var exitResp struct {
		Restored  bool   `json:"restored"`
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(body, &exitResp)
	if !exitResp.Restored {
		t.Fatalf("expected SSO exit to restore Root session, body=%s", string(body))
	}

	// =========================================================================
	// Scenario 2b: alice vs. bob eTLD+1 Claim Lock (brand.com blocks sub.brand.com)
	// =========================================================================
	aliceClient := newAPIClient(t)
	aliceClient.login(t, replicaA.server.URL, "alice", "AlicePass!2027")

	bobClient := newAPIClient(t)
	bobClient.login(t, replicaB.server.URL, "bob", "BobPass!2027")

	// bob tries to claim sub.brand.com (whose eTLD+1 is brand.com, owned by alice) -> MUST fail 409 Conflict!
	st, _, body = bobClient.doJSON(t, replicaB.server.URL, http.MethodPost, "/api/v1/cpanel/domains", map[string]any{
		"domain":          "sub.brand.com",
		"kind":            "addon",
		"docroot_relpath": "domains/sub.brand.com/public_html",
		"runtime_type":    "static",
	})
	if st != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when bob claims sub.brand.com (alice eTLD+1), got %d: %s", st, string(body))
	}

	// alice CAN create subdomain blog.brand.com under her own primary domain!
	st, _, body = aliceClient.doJSON(t, replicaA.server.URL, http.MethodGet, "/api/v1/cpanel/domains", nil)
	if st != http.StatusOK {
		t.Fatalf("alice list domains failed: %d %s", st, string(body))
	}
	var aliceDoms struct {
		Items []hosting.Domain `json:"items"`
	}
	_ = json.Unmarshal(body, &aliceDoms)
	if len(aliceDoms.Items) != 1 || aliceDoms.Items[0].Domain != "brand.com" {
		t.Fatalf("unexpected alice initial domains: %+v", aliceDoms.Items)
	}
	primaryDomID := aliceDoms.Items[0].ID

	st, _, body = aliceClient.doJSON(t, replicaA.server.URL, http.MethodPost, "/api/v1/cpanel/domains", map[string]any{
		"domain":           "blog.brand.com",
		"kind":             "subdomain",
		"parent_domain_id": primaryDomID,
		"docroot_relpath":  "subdomains/blog",
		"runtime_type":     "php",
		"runtime_version":  "8.3",
	})
	if st != http.StatusCreated {
		t.Fatalf("alice create subdomain blog.brand.com failed: status=%d body=%s", st, string(body))
	}

	// =========================================================================
	// Scenario 3: <username>_* Real PostgreSQL DB & Real Tenant Valkey ACL Confinement
	// =========================================================================
	// Cross-user DB prefix confinement at BOTH layers:
	// 1. Control-plane HTTP forces `<username>_` prefix so submitting "bob_stolen" can NEVER claim "bob_stolen".
	st, _, body = aliceClient.doJSON(t, replicaA.server.URL, http.MethodPost, "/api/v1/cpanel/databases", map[string]any{
		"engine": "postgres",
		"name":   "bob_stolen",
	})
	if st == http.StatusCreated {
		var prefixedDB hosting.UserDatabase
		_ = json.Unmarshal(body, &prefixedDB)
		if prefixedDB.DBName != "alice_bob_stolen" {
			t.Fatalf("SECURITY FAILURE: alice created unprefixed DB %q", prefixedDB.DBName)
		}
		// Clean up the auto-prefixed DB so it doesn't count against subsequent checks.
		_, _, _ = aliceClient.doJSON(t, replicaA.server.URL, http.MethodDelete, "/api/v1/cpanel/databases/"+prefixedDB.ID, nil)
	} else if st != http.StatusBadRequest && st != http.StatusForbidden {
		t.Fatalf("unexpected status when alice creates bob_stolen DB: %d: %s", st, string(body))
	}
	// 2. Direct node-agent gRPC ProvisionUserDatabase rejects non-`<username>_*` identifier fail-closed.
	if err := agentGW.ProvisionUserDatabase(ctx, hosting.AgentProvisionUserDatabaseInput{
		NodeID:       nodeID,
		AccountID:    alice.ID,
		Username:     "alice",
		Engine:       "postgres",
		DatabaseName: "bob_stolen",
		DBUsername:   "alice_u1",
		DBPassword:   "AliceDBPass!2027",
	}); err == nil {
		t.Fatal("SECURITY FAILURE: node-agent allowed alice to provision database_name=bob_stolen")
	}

	// Create real PostgreSQL databases & roles for alice and bob and grant ALL within each account.
	createDBAndUser := func(c *apiClient, baseURL, dbName, dbUser, dbPass string) {
		st, _, b := c.doJSON(t, baseURL, http.MethodPost, "/api/v1/cpanel/databases", map[string]any{
			"engine": "postgres",
			"name":   dbName,
		})
		if st != http.StatusCreated {
			t.Fatalf("create DB %s: status=%d body=%s", dbName, st, string(b))
		}
		var dbRec hosting.UserDatabase
		_ = json.Unmarshal(b, &dbRec)

		st, _, b = c.doJSON(t, baseURL, http.MethodPost, "/api/v1/cpanel/db-users", map[string]any{
			"engine":   "postgres",
			"username": dbUser,
			"password": dbPass,
		})
		if st != http.StatusCreated {
			t.Fatalf("create DB user %s: status=%d body=%s", dbUser, st, string(b))
		}
		var userRec hosting.UserDBUser
		_ = json.Unmarshal(b, &userRec)

		st, _, b = c.doJSON(t, baseURL, http.MethodPost, "/api/v1/cpanel/db-privileges", map[string]any{
			"database_id": dbRec.ID,
			"db_user_id":  userRec.ID,
			"privileges":  []string{"ALL"},
		})
		if st != http.StatusOK && st != http.StatusCreated {
			t.Fatalf("grant DB privs %s -> %s: status=%d body=%s", dbUser, dbName, st, string(b))
		}
	}

	createDBAndUser(aliceClient, replicaA.server.URL, "alice_app", "alice_u1", "AliceDBPass!2027")
	createDBAndUser(bobClient, replicaB.server.URL, "bob_app", "bob_u1", "BobDBPass!2027")

	// Prove real PostgreSQL confinement: alice_u1 connects to alice_app (OK), denied on bob_app!
	aliceConn, err := pgx.Connect(ctx, fmt.Sprintf("postgres://alice_u1:AliceDBPass!2027@127.0.0.1:%d/alice_app?sslmode=disable", pgPort))
	if err != nil {
		t.Fatalf("alice_u1 should connect to alice_app: %v", err)
	}
	var one int
	if err := aliceConn.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("alice_u1 SELECT 1 failed: err=%v one=%d", err, one)
	}
	_ = aliceConn.Close(ctx)

	if crossConn, err := pgx.Connect(ctx, fmt.Sprintf("postgres://alice_u1:AliceDBPass!2027@127.0.0.1:%d/bob_app?sslmode=disable", pgPort)); err == nil {
		_ = crossConn.Close(ctx)
		t.Fatal("SECURITY FAILURE: alice_u1 connected to bob_app despite REVOKE ALL FROM PUBLIC!")
	}

	// Prove Real Tenant Valkey ACL confinement (`user default off`, `~alice:*`, `resetpass`).
	anonValkey := redis.NewClient(&redis.Options{Addr: fmt.Sprintf("127.0.0.1:%d", tenantValkeyPort)})
	defer func() { _ = anonValkey.Close() }()
	if err := anonValkey.Ping(ctx).Err(); err == nil {
		t.Fatal("SECURITY FAILURE: anonymous default user was permitted on tenant Valkey despite `user default off`")
	}

	rotateValkey := func(c *apiClient, baseURL string) string {
		st, hdr, b := c.doJSON(t, baseURL, http.MethodPost, "/api/v1/cpanel/valkey/rotate", nil)
		if st != http.StatusOK {
			t.Fatalf("valkey rotate failed: status=%d body=%s", st, string(b))
		}
		if cc := hdr.Get("Cache-Control"); cc != "no-store, max-age=0" {
			t.Fatalf("valkey rotate missing no-store header: %q", cc)
		}
		var creds struct {
			Username  string `json:"username"`
			Password  string `json:"password"`
			KeyPrefix string `json:"key_prefix"`
		}
		if err := json.Unmarshal(b, &creds); err != nil || creds.Password == "" || creds.KeyPrefix != "alice:" {
			t.Fatalf("unexpected valkey creds: err=%v body=%s", err, string(b))
		}
		return creds.Password
	}

	vkPass1 := rotateValkey(aliceClient, replicaA.server.URL)
	aliceVK1 := redis.NewClient(&redis.Options{
		Addr:     fmt.Sprintf("127.0.0.1:%d", tenantValkeyPort),
		Username: "alice",
		Password: vkPass1,
	})
	defer func() { _ = aliceVK1.Close() }()

	if err := aliceVK1.Set(ctx, "alice:session", "ok", time.Minute).Err(); err != nil {
		t.Fatalf("alice SET alice:session failed: %v", err)
	}
	if err := aliceVK1.Set(ctx, "bob:secret", "pwned", time.Minute).Err(); err == nil || !strings.Contains(err.Error(), "NOPERM") {
		t.Fatalf("expected NOPERM on bob:secret from alice Valkey ACL, got: %v", err)
	}
	if err := aliceVK1.FlushDB(ctx).Err(); err == nil || !strings.Contains(err.Error(), "NOPERM") {
		t.Fatalf("expected NOPERM on FLUSHDB from alice Valkey ACL, got: %v", err)
	}

	// Rotate again -> resetpass must immediately invalidate vkPass1!
	vkPass2 := rotateValkey(aliceClient, replicaA.server.URL)
	staleVK := redis.NewClient(&redis.Options{
		Addr:     fmt.Sprintf("127.0.0.1:%d", tenantValkeyPort),
		Username: "alice",
		Password: vkPass1,
	})
	defer func() { _ = staleVK.Close() }()
	if err := staleVK.Ping(ctx).Err(); err == nil {
		t.Fatal("SECURITY FAILURE: rotated Valkey password vkPass1 still worked (resetpass missing!)")
	}
	freshVK := redis.NewClient(&redis.Options{
		Addr:     fmt.Sprintf("127.0.0.1:%d", tenantValkeyPort),
		Username: "alice",
		Password: vkPass2,
	})
	defer func() { _ = freshVK.Close() }()
	if val, err := freshVK.Get(ctx, "alice:session").Result(); err != nil || val != "ok" {
		t.Fatalf("fresh Valkey password vkPass2 GET alice:session failed: err=%v val=%q", err, val)
	}

	// =========================================================================
	// Scenario 4: HKDF-AAD Backup Cross-Account Rejection + Streamed Download
	// =========================================================================
	// Write a secret file inside alice's home directory via jailed File Manager API.
	st, _, body = aliceClient.doJSON(t, replicaA.server.URL, http.MethodPut, "/api/v1/cpanel/files", map[string]any{
		"path":    "public_html/index.html",
		"content": "<h1>Alice Secret Production Site</h1>",
	})
	if st != http.StatusOK && st != http.StatusCreated && st != http.StatusNoContent {
		t.Fatalf("alice write index.html failed: status=%d body=%s", st, string(body))
	}

	// Trigger encrypted full account backup for alice.
	st, _, body = aliceClient.doJSON(t, replicaA.server.URL, http.MethodPost, "/api/v1/cpanel/backups", map[string]any{
		"kind": "full",
	})
	if st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("alice create backup failed: status=%d body=%s", st, string(body))
	}
	var aliceBkp hosting.AccountBackup
	_ = json.Unmarshal(body, &aliceBkp)
	if !strings.HasPrefix(aliceBkp.StoragePath, hosting.AccountBackupRootDir+"/alice/") {
		t.Fatalf("backup storage_path must live outside /home under %s/alice/, got %q", hosting.AccountBackupRootDir, aliceBkp.StoragePath)
	}

	// Streamed portable decrypted .tar.gz download (no-store, contains index.html, zero plaintext left on disk).
	st, hdr, dlBytes := aliceClient.doJSON(t, replicaA.server.URL, http.MethodGet, "/api/v1/cpanel/backups/"+aliceBkp.ID+"/download", nil)
	if st != http.StatusOK {
		t.Fatalf("alice download backup failed: status=%d body=%s", st, string(dlBytes))
	}
	if cc := hdr.Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("backup download missing no-store header: %q", cc)
	}
	gzr, err := gzip.NewReader(bytes.NewReader(dlBytes))
	if err != nil {
		t.Fatalf("downloaded backup is not valid gzip: %v", err)
	}
	tr := tar.NewReader(gzr)
	foundIndex := false
	for {
		th, terr := tr.Next()
		if errors.Is(terr, io.EOF) {
			break
		}
		if terr != nil {
			t.Fatalf("read tar entry: %v", terr)
		}
		if strings.HasSuffix(th.Name, "public_html/index.html") {
			data, _ := io.ReadAll(tr)
			if strings.Contains(string(data), "Alice Secret Production Site") {
				foundIndex = true
			}
		}
	}
	_ = gzr.Close()
	if !foundIndex {
		t.Fatal("streamed decrypted backup tar.gz did not contain alice's public_html/index.html")
	}

	// Cross-account HTTP restore attempt by bob -> 404 Not Found.
	st, _, body = bobClient.doJSON(t, replicaB.server.URL, http.MethodPost, "/api/v1/cpanel/backups/"+aliceBkp.ID+"/restore", nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 when bob tries to restore alice backup via HTTP, got %d: %s", st, string(body))
	}

	// Adversarial direct HKDF-AAD cross-account decryption attempt: try decrypting alice's archive as bob -> ErrBackupAuthFailed!
	aliceEncPath := filepath.Join(mgr.BackupRoot, "alice", filepath.Base(aliceBkp.StoragePath))
	encBytes, err := os.ReadFile(aliceEncPath)
	if err != nil {
		t.Fatalf("read alice encrypted archive %s: %v", aliceEncPath, err)
	}
	var decBuf bytes.Buffer
	if _, err := agenthosting.DecryptAccountArchive(masterKEK, bob.ID, "bob", bytes.NewReader(encBytes), &decBuf); !errors.Is(err, agenthosting.ErrBackupAuthFailed) {
		t.Fatalf("SECURITY FAILURE: expected ErrBackupAuthFailed restoring alice archive with bob HKDF/AAD, got: %v", err)
	}

	// =========================================================================
	// Scenario 5: Two-Tier Suspension Cascade Preserves Reseller-Suspended User
	// =========================================================================
	// Reseller A manually suspends carol -> suspended_by = 'reseller'.
	st, _, body = resAClient.doJSON(t, replicaA.server.URL, http.MethodPost, "/api/v1/reseller/accounts/"+carol.ID+"/suspend", map[string]string{
		"reason": "late invoice",
	})
	if st != http.StatusOK {
		t.Fatalf("reseller A suspend carol failed: status=%d body=%s", st, string(body))
	}
	var carolAfterRes hosting.Account
	_ = json.Unmarshal(body, &carolAfterRes)
	if carolAfterRes.SuspendedBy != hosting.SuspendedByReseller {
		t.Fatalf("expected carol suspended_by=reseller, got %q", carolAfterRes.SuspendedBy)
	}

	// Root cascades suspension on Reseller A: alice -> root_reseller_cascade, carol MUST stay reseller!
	st, _, body = rootClient.doJSON(t, replicaA.server.URL, http.MethodPost, "/api/v1/whm/resellers/"+resA.ID+"/suspend", map[string]any{
		"reason":           "upstream audit",
		"cascade_accounts": true,
	})
	if st != http.StatusOK {
		t.Fatalf("root suspend reseller A failed: status=%d body=%s", st, string(body))
	}

	getAcctAsRoot := func(id string) hosting.Account {
		st, _, b := rootClient.doJSON(t, replicaB.server.URL, http.MethodGet, "/api/v1/whm/accounts/"+id, nil)
		if st != http.StatusOK {
			t.Fatalf("root get account %s failed: %d %s", id, st, string(b))
		}
		var detail struct {
			hosting.Account
		}
		_ = json.Unmarshal(b, &detail)
		return detail.Account
	}

	aliceCascaded := getAcctAsRoot(alice.ID)
	carolCascaded := getAcctAsRoot(carol.ID)
	if aliceCascaded.Status != hosting.AccountStatusSuspended || aliceCascaded.SuspendedBy != hosting.SuspendedByRootResellerCascade {
		t.Fatalf("expected alice suspended/root_reseller_cascade, got %s/%s", aliceCascaded.Status, aliceCascaded.SuspendedBy)
	}
	if carolCascaded.Status != hosting.AccountStatusSuspended || carolCascaded.SuspendedBy != hosting.SuspendedByReseller {
		t.Fatalf("expected carol suspended_by=reseller preserved across cascade, got %s/%s", carolCascaded.Status, carolCascaded.SuspendedBy)
	}

	// Root unsuspends Reseller A -> alice becomes active, carol MUST stay suspended/reseller!
	st, _, body = rootClient.doJSON(t, replicaA.server.URL, http.MethodPost, "/api/v1/whm/resellers/"+resA.ID+"/unsuspend", nil)
	if st != http.StatusOK {
		t.Fatalf("root unsuspend reseller A failed: status=%d body=%s", st, string(body))
	}
	aliceRestored := getAcctAsRoot(alice.ID)
	carolPreserved := getAcctAsRoot(carol.ID)
	if aliceRestored.Status != hosting.AccountStatusActive || aliceRestored.SuspendedBy != "" {
		t.Fatalf("expected alice active after reseller unsuspend, got %s/%s", aliceRestored.Status, aliceRestored.SuspendedBy)
	}
	if carolPreserved.Status != hosting.AccountStatusSuspended || carolPreserved.SuspendedBy != hosting.SuspendedByReseller {
		t.Fatalf("expected carol STILL suspended by reseller after root unsuspend, got %s/%s", carolPreserved.Status, carolPreserved.SuspendedBy)
	}

	// =========================================================================
	// Scenario 6: 509 Bandwidth Auto-Suspension + 1st-of-Month UTC Reset
	// =========================================================================
	reconciler, err := orchestrator.NewHostingReconciler(orchestrator.HostingReconcilerConfig{
		Store:       hostingrepo.NewPostgresRepository(pgPool),
		Dialer:      dialer,
		Invalidator: replicaA.invalidator,
		Clock: func() time.Time {
			bwMu.Lock()
			defer bwMu.Unlock()
			return currentTime
		},
	})
	if err != nil {
		t.Fatalf("NewHostingReconciler: %v", err)
	}

	// Report 250 MiB bandwidth for alice (> 200 MiB Starter package limit).
	bwMu.Lock()
	bwByUser["alice"] = 250 * (1 << 20)
	bwMu.Unlock()

	if err := reconciler.RunBandwidthCycle(ctx); err != nil {
		t.Fatalf("RunBandwidthCycle (over limit): %v", err)
	}
	aliceBW := getAcctAsRoot(alice.ID)
	if aliceBW.Status != hosting.AccountStatusSuspended || aliceBW.SuspendedBy != hosting.SuspendedByBandwidthLimit {
		t.Fatalf("expected alice auto-suspended with bandwidth_limit, got %s/%s", aliceBW.Status, aliceBW.SuspendedBy)
	}
	// Verify 509 Nginx vhost was rendered on node-agent!
	vhostBytes, err := os.ReadFile(filepath.Join(mgr.NginxConfDir, agenthosting.HostingVhostFilename("alice", "brand.com")))
	if err != nil || !strings.Contains(string(vhostBytes), "509") {
		t.Fatalf("expected 509 suspended Nginx vhost for brand.com, err=%v content:\n%s", err, string(vhostBytes))
	}

	// Advance UTC clock to 1st of next month (2027-02-01 00:01 UTC) and zero bandwidth ->
	// ONLY alice (bandwidth_limit) auto-unsuspends; carol (reseller) MUST remain suspended!
	bwMu.Lock()
	currentTime = time.Date(2027, 2, 1, 0, 1, 0, 0, time.UTC)
	bwByUser["alice"] = 0
	bwMu.Unlock()

	if err := reconciler.RunBandwidthCycle(ctx); err != nil {
		t.Fatalf("RunBandwidthCycle (monthly reset): %v", err)
	}
	aliceAfterReset := getAcctAsRoot(alice.ID)
	carolAfterReset := getAcctAsRoot(carol.ID)
	if aliceAfterReset.Status != hosting.AccountStatusActive || aliceAfterReset.SuspendedBy != "" {
		t.Fatalf("expected alice active after 1st-of-month UTC reset, got %s/%s", aliceAfterReset.Status, aliceAfterReset.SuspendedBy)
	}
	if carolAfterReset.Status != hosting.AccountStatusSuspended || carolAfterReset.SuspendedBy != hosting.SuspendedByReseller {
		t.Fatalf("expected carol STILL suspended by reseller after monthly reset, got %s/%s", carolAfterReset.Status, carolAfterReset.SuspendedBy)
	}

	// =========================================================================
	// Scenario 7: 0-SQL Steady-State Cache Hits + Cross-Replica Pub/Sub Eviction
	// =========================================================================
	// Warm alice's EffectiveAccountGate + identity lookup on BOTH Replica A and Replica B.
	if _, err := replicaA.hostingSvc.ResolveEffectiveAccountGate(ctx, alice.ID); err != nil {
		t.Fatalf("warm gate on Replica A: %v", err)
	}
	if _, err := replicaB.hostingSvc.ResolveEffectiveAccountGate(ctx, alice.ID); err != nil {
		t.Fatalf("warm gate on Replica B: %v", err)
	}
	if _, err := replicaB.hostingSvc.ResolveAccountIDByIdentityUser(ctx, alice.IdentityUserID); err != nil {
		t.Fatalf("warm id2acct on Replica B: %v", err)
	}

	// Reset SQL counters and assert LITERALLY ZERO SQL queries on steady-state warm hits!
	replicaB.repo.resetCounts()
	for i := 0; i < 5; i++ {
		gate, err := replicaB.hostingSvc.ResolveEffectiveAccountGate(ctx, alice.ID)
		if err != nil || gate.Status != hosting.AccountStatusActive {
			t.Fatalf("warm gate read #%d on Replica B failed: err=%v status=%s", i, err, gate.Status)
		}
		if gotID, err := replicaB.hostingSvc.ResolveAccountIDByIdentityUser(ctx, alice.IdentityUserID); err != nil || gotID != alice.ID {
			t.Fatalf("warm id2acct read #%d on Replica B failed: err=%v id=%q", i, err, gotID)
		}
	}
	if got := replicaB.repo.accountGateReads.Load(); got != 0 {
		t.Fatalf("expected 0 SQL account reads on steady-state warm L1 cache hits, got %d", got)
	}
	if got := replicaB.repo.identityAcctReads.Load(); got != 0 {
		t.Fatalf("expected 0 SQL identity->account reads on steady-state warm L1 cache hits, got %d", got)
	}

	waitForCondition := func(desc string, fn func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if fn() {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for cross-replica Pub/Sub L1 eviction: %s", desc)
	}

	// 7a. Re-login Reseller A (prior session was revoked when Root suspended Reseller A in Scenario 5)
	//     and call UpdatePackage on Replica A -> Replica B's L1 immediately reflects new limits!
	resAClient.login(t, replicaA.server.URL, "resellera", "ResellerAPass!2027")
	updatedLimits := pkgA.PackageLimits
	updatedLimits.MaxDatabases = 9
	st, _, body = resAClient.doJSON(t, replicaA.server.URL, http.MethodPut, "/api/v1/reseller/packages/"+pkgA.ID, map[string]any{
		"name":            pkgA.Name,
		"feature_list_id": pkgA.FeatureListID,
		"limits":          updatedLimits,
	})
	if st != http.StatusOK {
		t.Fatalf("UpdatePackage on Replica A failed: status=%d body=%s", st, string(body))
	}
	waitForCondition("Replica B observes UpdatePackage max_databases=9", func() bool {
		g, err := replicaB.hostingSvc.ResolveEffectiveAccountGate(ctx, alice.ID)
		return err == nil && g.Limits.MaxDatabases == 9
	})

	// 7b. UpdateFeatureList (disable valkey_cache in Root master 'disabled' ceiling) on Replica A ->
	//     Replica B's L1 immediately drops valkey_cache and returns 403 on Valkey rotate!
	st, _, body = rootClient.doJSON(t, replicaA.server.URL, http.MethodGet, "/api/v1/whm/features", nil)
	if st != http.StatusOK {
		t.Fatalf("list features failed: %d %s", st, string(body))
	}
	var flList struct {
		Items []hosting.FeatureList `json:"items"`
	}
	_ = json.Unmarshal(body, &flList)
	var disabledFL hosting.FeatureList
	for _, fl := range flList.Items {
		if fl.Name == "disabled" {
			disabledFL = fl
			break
		}
	}
	if disabledFL.ID == "" {
		t.Fatalf("could not find root 'disabled' feature list in %+v", flList.Items)
	}
	newFeatures := make(hosting.FeatureMap, len(disabledFL.Features))
	for k, v := range disabledFL.Features {
		newFeatures[k] = v
	}
	newFeatures[hosting.FeatureValkeyCache] = false
	st, _, body = rootClient.doJSON(t, replicaA.server.URL, http.MethodPut, "/api/v1/whm/features/"+disabledFL.ID, map[string]any{
		"name":     disabledFL.Name,
		"features": newFeatures,
	})
	if st != http.StatusOK {
		t.Fatalf("UpdateFeatureList on Replica A failed: status=%d body=%s", st, string(body))
	}
	waitForCondition("Replica B observes UpdateFeatureList valkey_cache=false", func() bool {
		g, err := replicaB.hostingSvc.ResolveEffectiveAccountGate(ctx, alice.ID)
		return err == nil && !g.Features[hosting.FeatureValkeyCache]
	})
	// Re-login alice on Replica B (sessions share PG) and assert 403 Feature Disabled!
	aliceClientB := newAPIClient(t)
	aliceClientB.login(t, replicaB.server.URL, "alice", "AlicePass!2027")
	st, _, body = aliceClientB.doJSON(t, replicaB.server.URL, http.MethodPost, "/api/v1/cpanel/valkey/rotate", nil)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 Feature Disabled on Replica B after UpdateFeatureList on Replica A, got %d: %s", st, string(body))
	}

	// 7c. SuspendAccount on Replica A -> Replica B's L1 immediately drops alice's gate and blocks mutations!
	st, _, body = rootClient.doJSON(t, replicaA.server.URL, http.MethodPost, "/api/v1/whm/accounts/"+alice.ID+"/suspend", map[string]string{
		"reason": "cross-replica eviction check",
	})
	if st != http.StatusOK {
		t.Fatalf("SuspendAccount on Replica A failed: status=%d body=%s", st, string(body))
	}
	waitForCondition("Replica B observes SuspendAccount status=suspended", func() bool {
		g, err := replicaB.hostingSvc.ResolveEffectiveAccountGate(ctx, alice.ID)
		return err == nil && g.Status == hosting.AccountStatusSuspended
	})
}
