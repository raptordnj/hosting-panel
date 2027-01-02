package bdd_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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

	"github.com/cucumber/godog"
	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	identityrepo "github.com/hosting-panel/hosting-panel/internal/modules/identity/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/platform/storage"
	orchrepo "github.com/hosting-panel/hosting-panel/internal/services/orchestrator/repo"
	"github.com/hosting-panel/hosting-panel/internal/services/telemetry"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	bddAdminEmail    = "admin@bdd.hosting-panel.test"
	bddAdminPassword = "BDDAdminPassword!2026"
)

type builtBinaries struct {
	dir                string
	panelServer        string
	orchestrator       string
	nodeAgent          string
	telemetryService   string
	addonDockerCompose string
	addonAppToolkit    string
	addonDockerApps    string
}

var compiledBins builtBinaries

func TestMain(m *testing.M) {
	root, err := findRepoRoot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "bdd TestMain: find repo root: %v\n", err)
		os.Exit(1)
	}

	binDir, err := os.MkdirTemp("", "hp-m2-bdd-bins-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "bdd TestMain: create temp bin dir: %v\n", err)
		os.Exit(1)
	}

	compiledBins = builtBinaries{
		dir:                binDir,
		panelServer:        filepath.Join(binDir, "panel-server"),
		orchestrator:       filepath.Join(binDir, "orchestrator"),
		nodeAgent:          filepath.Join(binDir, "node-agent"),
		telemetryService:   filepath.Join(binDir, "telemetry-service"),
		addonDockerCompose: filepath.Join(binDir, "addon-docker-compose"),
		addonAppToolkit:    filepath.Join(binDir, "addon-app-toolkit"),
		addonDockerApps:    filepath.Join(binDir, "addon-docker-apps"),
	}

	targets := []struct {
		name string
		pkg  string
		out  string
	}{
		{"panel-server", "./cmd/panel-server", compiledBins.panelServer},
		{"orchestrator", "./cmd/orchestrator", compiledBins.orchestrator},
		{"node-agent", "./cmd/node-agent", compiledBins.nodeAgent},
		{"telemetry-service", "./cmd/telemetry-service", compiledBins.telemetryService},
		{"addon-docker-compose", "./addons/docker-compose", compiledBins.addonDockerCompose},
		{"addon-app-toolkit", "./addons/app-toolkit", compiledBins.addonAppToolkit},
		{"addon-docker-apps", "./addons/docker-apps", compiledBins.addonDockerApps},
	}

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		buildErr []error
	)
	for _, tgt := range targets {
		wg.Add(1)
		go func(name, pkg, out string) {
			defer wg.Done()
			cmd := exec.Command("go", "build", "-o", out, pkg)
			cmd.Dir = root
			output, err := cmd.CombinedOutput()
			if err != nil {
				mu.Lock()
				buildErr = append(buildErr, fmt.Errorf("build %s (%s): %w\n%s", name, pkg, err, string(output)))
				mu.Unlock()
			}
		}(tgt.name, tgt.pkg, tgt.out)
	}
	wg.Wait()

	if len(buildErr) > 0 {
		_ = os.RemoveAll(binDir)
		for _, e := range buildErr {
			fmt.Fprintf(os.Stderr, "bdd TestMain: %v\n", e)
		}
		os.Exit(1)
	}

	code := m.Run()
	_ = os.RemoveAll(binDir)
	os.Exit(code)
}

func findRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("could not locate go.mod walking up from working directory")
		}
		dir = parent
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type managedProc struct {
	name    string
	cmd     *exec.Cmd
	logs    *lockedBuffer
	done    chan struct{}
	exitErr error
}

func startManagedProc(t *testing.T, name, bin string, args []string, env []string, replaceEnv bool) *managedProc {
	t.Helper()

	logs := &lockedBuffer{}
	cmd := exec.Command(bin, args...)
	cmd.Stdout = logs
	cmd.Stderr = logs
	if replaceEnv {
		cmd.Env = append([]string(nil), env...)
	} else if len(env) > 0 {
		cmd.Env = mergeEnv(os.Environ(), env)
	}

	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s (%s): %v", name, bin, err)
	}

	proc := &managedProc{
		name: name,
		cmd:  cmd,
		logs: logs,
		done: make(chan struct{}),
	}
	go func() {
		proc.exitErr = cmd.Wait()
		close(proc.done)
	}()

	t.Cleanup(func() {
		proc.Stop()
	})
	return proc
}

func mergeEnv(base, overrides []string) []string {
	overrideKeys := make(map[string]struct{}, len(overrides))
	for _, kv := range overrides {
		if k, _, ok := strings.Cut(kv, "="); ok {
			overrideKeys[k] = struct{}{}
		}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		if k, _, ok := strings.Cut(kv, "="); ok {
			if _, drop := overrideKeys[k]; drop {
				continue
			}
		}
		out = append(out, kv)
	}
	return append(out, overrides...)
}

func (p *managedProc) Stop() {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	select {
	case <-p.done:
		return
	default:
	}

	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
		return
	case <-time.After(5 * time.Second):
	}
	_ = p.cmd.Process.Kill()
	select {
	case <-p.done:
	case <-time.After(2 * time.Second):
	}
}

func (p *managedProc) exited() (bool, error) {
	select {
	case <-p.done:
		return true, p.exitErr
	default:
		return false, nil
	}
}

type nodeAgentInstance struct {
	name                string
	proc                *managedProc
	socketPath          string
	appsRoot            string
	backupsDir          string
	dumpsDir            string
	secretsDir          string
	nginxManagedDir     string
	nginxStagingDir     string
	systemdDir          string
	lockDir             string
	cgroupRoot          string
	accessStateDir      string
	sshConfigPath       string
	proftpdConfigPath   string
	proftpdAuthUserFile string
}

func (n *nodeAgentInstance) dial() (agentv1.NodeAgentServiceClient, func(), error) {
	conn, err := grpc.NewClient(
		"unix://"+n.socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("dial node-agent %s (%s): %w", n.name, n.socketPath, err)
	}
	return agentv1.NewNodeAgentServiceClient(conn), func() { _ = conn.Close() }, nil
}

type apiSession struct {
	cookie    *http.Cookie
	csrfToken string
	userID    string
	email     string
}

type bddHarness struct {
	t           *testing.T
	pgDSN       string
	pgPool      *pgxpool.Pool
	cacheURL    string
	cacheClient *redis.Client
	queueURL    string
	queueClient *redis.Client
	masterKEK   []byte
	masterKEKB6 string
	encryptor   *crypto.Encryptor

	blobDir   string
	blobStore *storage.LocalFSBlobStore

	primaryNode  *nodeAgentInstance
	minimalNode  *nodeAgentInstance
	panel        *managedProc
	panelURL     string
	orch         *managedProc
	orchHealth   string
	telemetrySvc *managedProc
	telemetryURL string
	webhookSrv   *httptest.Server

	identitySvc identity.Service
	orchStore   *orchrepo.PostgresWorkflowStore

	adminSess     apiSession
	adminBearer   string
	primaryNodeID string

	seq atomic.Int64
}

func (h *bddHarness) nextSeq() int64 {
	return h.seq.Add(1)
}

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

func (h *bddHarness) allocateManagedPort(exclude ...int32) (int32, error) {
	excluded := make(map[int32]struct{}, len(exclude))
	for _, p := range exclude {
		excluded[p] = struct{}{}
	}
	for attempt := 0; attempt < 300; attempt++ {
		var b [2]byte
		_, _ = rand.Read(b[:])
		port := int32(15000 + int(uint16(b[0])<<8|uint16(b[1]))%35000)
		if _, skip := excluded[port]; skip {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			_ = ln.Close()
			return port, nil
		}
	}
	return 0, errors.New("failed to allocate free port in managed range [15000, 50000)")
}

func makeShortTempDir(t *testing.T, prefix string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", prefix)
	if err != nil {
		t.Fatalf("MkdirTemp(%s): %v", prefix, err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	return dir
}

func startEphemeralPostgres(t *testing.T) (string, *pgxpool.Pool) {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required for real PostgreSQL 18 BDD tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for real PostgreSQL 18 BDD tests: %v", err)
	}

	port := allocateFreePort(t)
	dataDir := filepath.Join(t.TempDir(), "pgdata")
	sockDir := makeShortTempDir(t, "hpbdd-pg-*")
	logFile := filepath.Join(t.TempDir(), "postgres.log")

	initCmd := exec.Command("initdb", "-D", dataDir, "--no-sync", "-A", "trust", "-U", "postgres")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("initdb failed: %v\n%s", err, string(out))
	}

	opts := fmt.Sprintf("-p %d -h 127.0.0.1 -k %s -F", port, sockDir)
	startCmd := exec.Command("pg_ctl", "-D", dataDir, "-l", logFile, "-o", opts, "start")
	if out, err := startCmd.CombinedOutput(); err != nil {
		t.Fatalf("pg_ctl start failed: %v\n%s", err, string(out))
	}
	t.Cleanup(func() {
		stopCmd := exec.Command("pg_ctl", "-D", dataDir, "-m", "immediate", "stop")
		_ = stopCmd.Run()
	})

	dsn := "postgres://postgres@127.0.0.1:" + strconv.Itoa(port) + "/postgres?sslmode=disable"
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pool, err := db.OpenPool(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPool failed: %v", err)
	}
	t.Cleanup(pool.Close)
	return dsn, pool
}

func startEphemeralValkey(t *testing.T, label, policy string, appendOnly bool) (string, *redis.Client) {
	t.Helper()

	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server is required for real Valkey BDD tests: %v", err)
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

	proc := startManagedProc(t, "valkey-"+label, bin, args, nil, false)

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	rawURL := "redis://" + addr + "/0"
	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = client.Close() })

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if exited, exitErr := proc.exited(); exited {
			t.Fatalf("valkey-%s exited prematurely: %v\nlogs:\n%s", label, exitErr, proc.logs.String())
		}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		err := client.Ping(ctx).Err()
		cancel()
		if err == nil {
			if err := queue.VerifyValkeyPolicy(context.Background(), client, policy); err != nil {
				t.Fatalf("valkey-%s policy verification failed (%s): %v", label, policy, err)
			}
			return rawURL, client
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("valkey-%s (%s) did not become ready in time\nlogs:\n%s", label, addr, proc.logs.String())
	return "", nil
}

func waitForHTTPReady(t *testing.T, url string, proc *managedProc, timeout time.Duration) {
	t.Helper()
	client := &http.Client{
		Timeout:   time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	var lastStatus int
	for time.Now().Before(deadline) {
		if exited, exitErr := proc.exited(); exited {
			t.Fatalf("%s exited prematurely before ready (%s): %v\nlogs:\n%s", proc.name, url, exitErr, proc.logs.String())
		}
		resp, err := client.Get(url)
		if err == nil {
			lastStatus = resp.StatusCode
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		} else {
			lastErr = err
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s (%s) ready: lastStatus=%d lastErr=%v\nlogs:\n%s",
		proc.name, url, lastStatus, lastErr, proc.logs.String())
}

func waitForNodeAgentReady(t *testing.T, sockPath string, proc *managedProc, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		if exited, exitErr := proc.exited(); exited {
			t.Fatalf("%s exited prematurely before socket ready: %v\nlogs:\n%s", proc.name, exitErr, proc.logs.String())
		}
		fi, err := os.Stat(sockPath)
		if err == nil {
			if mode := fi.Mode().Perm(); mode != 0o660 {
				t.Fatalf("node-agent unix socket mode = %04o, want 0660", mode)
			}
			conn, dialErr := grpc.NewClient(
				"unix://"+sockPath,
				grpc.WithTransportCredentials(insecure.NewCredentials()),
			)
			if dialErr == nil {
				ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
				_, rpcErr := agentv1.NewNodeAgentServiceClient(conn).GetHostInfo(ctx, &agentv1.GetHostInfoRequest{})
				cancel()
				_ = conn.Close()
				if rpcErr == nil {
					return
				}
				lastErr = rpcErr
			} else {
				lastErr = dialErr
			}
		} else {
			lastErr = err
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for node-agent unix socket %s: lastErr=%v\nlogs:\n%s",
		sockPath, lastErr, proc.logs.String())
}

func startNodeAgentInstance(t *testing.T, name string, extraEnv []string) *nodeAgentInstance {
	t.Helper()

	baseDir := t.TempDir()
	accessCfgDir := filepath.Join(baseDir, "access-cfg")
	inst := &nodeAgentInstance{
		name:                name,
		appsRoot:            filepath.Join(baseDir, "apps"),
		backupsDir:          filepath.Join(baseDir, "backups"),
		dumpsDir:            filepath.Join(baseDir, "dumps"),
		secretsDir:          filepath.Join(baseDir, "secrets"),
		nginxManagedDir:     filepath.Join(baseDir, "nginx-managed"),
		nginxStagingDir:     filepath.Join(baseDir, "nginx-staging"),
		systemdDir:          filepath.Join(baseDir, "systemd"),
		lockDir:             filepath.Join(baseDir, "locks"),
		cgroupRoot:          filepath.Join(baseDir, "cgroup"),
		accessStateDir:      filepath.Join(baseDir, "access-state"),
		sshConfigPath:       filepath.Join(accessCfgDir, "sshd_hosting_panel.conf"),
		proftpdConfigPath:   filepath.Join(accessCfgDir, "proftpd_hosting_panel.conf"),
		proftpdAuthUserFile: filepath.Join(accessCfgDir, "proftpd.passwd"),
	}
	for _, dir := range []string{
		inst.appsRoot, inst.backupsDir, inst.dumpsDir, inst.secretsDir,
		inst.nginxManagedDir, inst.nginxStagingDir, inst.systemdDir,
		inst.lockDir, inst.cgroupRoot, inst.accessStateDir, accessCfgDir,
	} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	sockDir := makeShortTempDir(t, "hpbdd-sock-*")
	inst.socketPath = filepath.Join(sockDir, "agent.sock")

	inst.proc = startManagedProc(t, name, compiledBins.nodeAgent, []string{
		"--unix-socket=" + inst.socketPath,
		"--socket-mode=0660",
		"--dry-run-os=true",
		"--apps-root=" + inst.appsRoot,
		"--backups-dir=" + inst.backupsDir,
		"--dumps-dir=" + inst.dumpsDir,
		"--secrets-dir=" + inst.secretsDir,
		"--nginx-managed-dir=" + inst.nginxManagedDir,
		"--nginx-staging-dir=" + inst.nginxStagingDir,
		"--systemd-dir=" + inst.systemdDir,
		"--lock-dir=" + inst.lockDir,
		"--cgroup-root=" + inst.cgroupRoot,
		"--ssh-config-path=" + inst.sshConfigPath,
		"--proftpd-config-path=" + inst.proftpdConfigPath,
		"--proftpd-auth-user-file=" + inst.proftpdAuthUserFile,
		"--access-state-dir=" + inst.accessStateDir,
	}, extraEnv, false)

	waitForNodeAgentReady(t, inst.socketPath, inst.proc, 10*time.Second)
	return inst
}

func startBDDHarness(t *testing.T) *bddHarness {
	t.Helper()

	h := &bddHarness{t: t}

	h.masterKEK = make([]byte, 32)
	if _, err := rand.Read(h.masterKEK); err != nil {
		t.Fatalf("generate master KEK: %v", err)
	}
	h.masterKEKB6 = base64.StdEncoding.EncodeToString(h.masterKEK)
	enc, err := crypto.NewEncryptor(h.masterKEK)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	h.encryptor = enc

	// 1. Real ephemeral PostgreSQL 18 + Dual Valkey (allkeys-lru + noeviction).
	h.pgDSN, h.pgPool = startEphemeralPostgres(t)
	h.cacheURL, h.cacheClient = startEphemeralValkey(t, "cache", queue.PolicyAllKeysLRU, false)
	h.queueURL, h.queueClient = startEphemeralValkey(t, "queue", queue.PolicyNoEviction, true)

	// 2. Shared LocalFSBlobStore.
	h.blobDir = filepath.Join(t.TempDir(), "blobs")
	if err := os.MkdirAll(h.blobDir, 0o750); err != nil {
		t.Fatalf("mkdir blob dir: %v", err)
	}
	bs, err := storage.NewLocalFSBlobStore(h.blobDir)
	if err != nil {
		t.Fatalf("NewLocalFSBlobStore: %v", err)
	}
	h.blobStore = bs

	// 3. Live node-agent instances:
	//    - primaryNode: standard production host
	//    - minimalNode: minimal production host with empty PATH so zero Go toolchain is detected
	h.primaryNode = startNodeAgentInstance(t, "node-agent-primary", nil)
	emptyPathDir := t.TempDir()
	h.minimalNode = startNodeAgentInstance(t, "node-agent-minimal", []string{"PATH=" + emptyPathDir})

	// 4. Live panel-server subprocess.
	panelPort := allocateFreePort(t)
	panelAddr := fmt.Sprintf("127.0.0.1:%d", panelPort)
	h.panelURL = "http://" + panelAddr

	h.panel = startManagedProc(t, "panel-server", compiledBins.panelServer, nil, []string{
		"PANEL_LISTEN_ADDR=" + panelAddr,
		"DATABASE_URL=" + h.pgDSN,
		"CACHE_REDIS_URL=" + h.cacheURL,
		"QUEUE_REDIS_URL=" + h.queueURL,
		"MASTER_KEK=" + h.masterKEKB6,
		"BLOB_STORE_DIR=" + h.blobDir,
		"AGENT_SOCKET_PATH=" + h.primaryNode.socketPath,
		"SESSION_COOKIE_SECURE=false",
		"BOOTSTRAP_ADMIN_EMAIL=" + bddAdminEmail,
		"BOOTSTRAP_ADMIN_PASSWORD=" + bddAdminPassword,
	}, false)
	waitForHTTPReady(t, h.panelURL+"/readyz", h.panel, 15*time.Second)

	// 5. Direct PG stores backed by the shared real PostgreSQL 18 cluster.
	h.identitySvc = identity.NewService(identityrepo.NewPostgresRepository(h.pgPool))
	orchStore, err := orchrepo.NewPostgresWorkflowStore(h.pgPool, orchrepo.WithEncryptor(h.encryptor))
	if err != nil {
		t.Fatalf("NewPostgresWorkflowStore: %v", err)
	}
	h.orchStore = orchStore

	// 6. Live orchestrator subprocess.
	orchPort := allocateFreePort(t)
	orchAddr := fmt.Sprintf("127.0.0.1:%d", orchPort)
	h.orchHealth = "http://" + orchAddr
	h.orch = startManagedProc(t, "orchestrator", compiledBins.orchestrator, []string{
		"--database-url=" + h.pgDSN,
		"--cache-redis-url=" + h.cacheURL,
		"--queue-redis-url=" + h.queueURL,
		"--blob-dir=" + h.blobDir,
		"--instance-id=bdd-orch-1",
		"--health-addr=" + orchAddr,
		"--agent-socket-path=" + h.primaryNode.socketPath,
		"--lease-ttl=2s",
		"--lock-ttl=2s",
		"--heartbeat-interval=300ms",
		"--sweep-interval=150ms",
		"--claim-min-idle=500ms",
	}, []string{"MASTER_KEK=" + h.masterKEKB6}, false)
	waitForHTTPReady(t, h.orchHealth+"/readyz", h.orch, 15*time.Second)

	// 7. Live telemetry-service subprocess + local HMAC webhook receiver.
	const webhookSecret = "bdd-telemetry-hmac-secret-2026"
	h.webhookSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if !telemetry.VerifyHMACSHA256(webhookSecret, body, r.Header.Get(telemetry.HeaderWebhookSignature)) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(h.webhookSrv.Close)

	telemetryPort := allocateFreePort(t)
	telemetryAddr := fmt.Sprintf("127.0.0.1:%d", telemetryPort)
	h.telemetryURL = "http://" + telemetryAddr
	h.telemetrySvc = startManagedProc(t, "telemetry-service", compiledBins.telemetryService, []string{
		"--queue-redis-url=" + h.queueURL,
		"--database-url=" + h.pgDSN,
		"--webhook-url=" + h.webhookSrv.URL,
		"--webhook-secret=" + webhookSecret,
		"--consumer-id=bdd-telemetry-1",
		"--health-addr=" + telemetryAddr,
	}, nil, false)
	waitForHTTPReady(t, h.telemetryURL+"/readyz", h.telemetrySvc, 15*time.Second)

	// 8. Authenticate bootstrapped global_admin and mint API bearer token.
	adminSess, err := h.login(bddAdminEmail, bddAdminPassword)
	if err != nil {
		t.Fatalf("bootstrap admin login: %v", err)
	}
	h.adminSess = adminSess

	status, hdr, body, err := h.doJSON(http.MethodPost, "/api/v1/auth/tokens", &adminSess, "", map[string]any{
		"name":   "bdd-admin-token",
		"scopes": []string{"*"},
	})
	if err != nil || status != http.StatusCreated {
		t.Fatalf("mint admin bearer token: status=%d err=%v body=%s", status, err, string(body))
	}
	if err := h.assertNoStore(hdr, "POST /api/v1/auth/tokens"); err != nil {
		t.Fatalf("%v", err)
	}
	var tokenResp struct {
		RawToken string `json:"raw_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil || tokenResp.RawToken == "" {
		t.Fatalf("decode admin bearer token: err=%v body=%s", err, string(body))
	}
	h.adminBearer = tokenResp.RawToken

	// 9. Enroll primary live Unix-socket node-agent and mark online.
	nodeID, err := h.enrollAndHeartbeatNode("bdd-primary-node", h.primaryNode.socketPath, nodes.RoleBoth)
	if err != nil {
		t.Fatalf("enroll primary node: %v", err)
	}
	h.primaryNodeID = nodeID

	return h
}

func (h *bddHarness) enrollAndHeartbeatNode(name, sockPath string, role nodes.NodeRole) (string, error) {
	status, _, body, err := h.doJSON(http.MethodPost, "/api/v1/nodes", nil, h.adminBearer, nodes.EnrollNodeRequest{
		Name:    name,
		Address: "unix://" + sockPath,
		Role:    role,
	})
	if err != nil {
		return "", err
	}
	if status != http.StatusCreated {
		return "", fmt.Errorf("POST /api/v1/nodes (%s): status=%d body=%s", name, status, string(body))
	}
	var bundle nodes.EnrollmentBundle
	if err := json.Unmarshal(body, &bundle); err != nil {
		return "", fmt.Errorf("decode node bundle (%s): %w", name, err)
	}
	nodeID := bundle.Node.ID

	status, _, body, err = h.doJSON(http.MethodPost, "/api/v1/nodes/"+nodeID+"/heartbeat", nil, h.adminBearer, nodes.HeartbeatRequest{
		Status: nodes.StatusOnline,
		OSInfo: nodes.OSInfo{
			Hostname:      name,
			OSID:          "ubuntu",
			OSVersionID:   "24.04",
			OSPrettyName:  "Ubuntu 24.04 LTS",
			Arch:          "amd64",
			CgroupVersion: 2,
		},
	})
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("POST /api/v1/nodes/%s/heartbeat: status=%d body=%s", nodeID, status, string(body))
	}
	return nodeID, nil
}

func (h *bddHarness) login(email, password string) (apiSession, error) {
	payload, err := json.Marshal(map[string]string{
		"email":    email,
		"password": password,
	})
	if err != nil {
		return apiSession{}, err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(h.panelURL+"/api/v1/auth/login", "application/json", bytes.NewReader(payload))
	if err != nil {
		return apiSession{}, fmt.Errorf("POST /api/v1/auth/login: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return apiSession{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return apiSession{}, fmt.Errorf("login %s failed: status=%d body=%s", email, resp.StatusCode, string(raw))
	}
	if err := h.assertNoStore(resp.Header, "POST /api/v1/auth/login"); err != nil {
		return apiSession{}, err
	}

	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "session" {
			sessCookie = c
			break
		}
	}
	if sessCookie == nil || sessCookie.Value == "" {
		return apiSession{}, fmt.Errorf("login %s missing session cookie", email)
	}

	var parsed struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return apiSession{}, fmt.Errorf("unmarshal login response: %w", err)
	}
	if parsed.User.ID == "" || parsed.CSRFToken == "" {
		return apiSession{}, fmt.Errorf("login response missing user.id or csrf_token: %s", string(raw))
	}
	return apiSession{
		cookie:    sessCookie,
		csrfToken: parsed.CSRFToken,
		userID:    parsed.User.ID,
		email:     email,
	}, nil
}

func (h *bddHarness) doJSON(method, path string, sess *apiSession, bearer string, payload any) (int, http.Header, []byte, error) {
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("marshal request payload: %w", err)
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, h.panelURL+path, bodyReader)
	if err != nil {
		return 0, nil, nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	} else if sess != nil {
		req.AddCookie(sess.cookie)
		if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete {
			req.Header.Set("X-CSRF-Token", sess.csrfToken)
		}
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header.Clone(), raw, nil
}

func (h *bddHarness) assertNoStore(hdr http.Header, label string) error {
	if cc := hdr.Get("Cache-Control"); cc != "no-store, max-age=0" {
		return fmt.Errorf("%s: expected Cache-Control %q, got %q", label, "no-store, max-age=0", cc)
	}
	if pragma := hdr.Get("Pragma"); pragma != "no-cache" {
		return fmt.Errorf("%s: expected Pragma %q, got %q", label, "no-cache", pragma)
	}
	return nil
}

func (h *bddHarness) pollWorkflow(wfID string, want workflows.WorkflowStatus, timeout time.Duration) (workflows.Workflow, error) {
	deadline := time.Now().Add(timeout)
	var latest workflows.Workflow
	for time.Now().Before(deadline) {
		status, hdr, body, err := h.doJSON(http.MethodGet, "/api/v1/workflows/"+wfID, nil, h.adminBearer, nil)
		if err != nil {
			return workflows.Workflow{}, err
		}
		if status != http.StatusOK {
			return workflows.Workflow{}, fmt.Errorf("GET /api/v1/workflows/%s: status=%d body=%s", wfID, status, string(body))
		}
		if err := h.assertNoStore(hdr, "GET /api/v1/workflows/{id}"); err != nil {
			return workflows.Workflow{}, err
		}
		if err := json.Unmarshal(body, &latest); err != nil {
			return workflows.Workflow{}, fmt.Errorf("decode workflow %s: %w body=%s", wfID, err, string(body))
		}
		if latest.Status == want {
			return latest, nil
		}
		if latest.Status == workflows.StatusFailed || latest.Status == workflows.StatusDeadLettered ||
			(latest.Status == workflows.StatusRolledBack && want != workflows.StatusRolledBack) ||
			(latest.Status == workflows.StatusSucceeded && want != workflows.StatusSucceeded) {
			var lastErr string
			_ = h.pgPool.QueryRow(context.Background(), `SELECT last_error FROM orchestrator_workflows WHERE id = $1`, wfID).Scan(&lastErr)
			return latest, fmt.Errorf("workflow %s reached unexpected status %s (want %s): last_error=%q\norch logs:\n%s\nprimary-agent logs:\n%s\nminimal-agent logs:\n%s",
				wfID, latest.Status, want, lastErr, h.orch.logs.String(), h.primaryNode.proc.logs.String(), h.minimalNode.proc.logs.String())
		}
		time.Sleep(40 * time.Millisecond)
	}
	var lastErr string
	_ = h.pgPool.QueryRow(context.Background(), `SELECT last_error FROM orchestrator_workflows WHERE id = $1`, wfID).Scan(&lastErr)
	return latest, fmt.Errorf("timed out waiting for workflow %s -> %s (current=%s last_error=%q)\norch logs:\n%s\nprimary-agent logs:\n%s\nminimal-agent logs:\n%s",
		wfID, want, latest.Status, lastErr, h.orch.logs.String(), h.primaryNode.proc.logs.String(), h.minimalNode.proc.logs.String())
}

func (h *bddHarness) createZone(slug, name string, allowedDomains []string) (tenancy.Zone, error) {
	status, _, body, err := h.doJSON(http.MethodPost, "/api/v1/zones", nil, h.adminBearer, tenancy.CreateZoneRequest{
		Slug:           slug,
		Name:           name,
		AllowedDomains: allowedDomains,
		Quota: tenancy.Quota{
			MaxApps:       20,
			CPUMillicores: 8000,
			MemoryMB:      16384,
			DiskGB:        200,
		},
	})
	if err != nil {
		return tenancy.Zone{}, err
	}
	if status != http.StatusCreated {
		return tenancy.Zone{}, fmt.Errorf("POST /api/v1/zones (%s): status=%d body=%s", slug, status, string(body))
	}
	var z tenancy.Zone
	if err := json.Unmarshal(body, &z); err != nil {
		return tenancy.Zone{}, err
	}
	return z, nil
}

func (h *bddHarness) createSubzone(zoneID, slug, name string, allowedDomains []string) (tenancy.Subzone, error) {
	status, _, body, err := h.doJSON(http.MethodPost, "/api/v1/zones/"+zoneID+"/subzones", nil, h.adminBearer, tenancy.CreateSubzoneRequest{
		Slug:           slug,
		Name:           name,
		AllowedDomains: allowedDomains,
		Quota: tenancy.Quota{
			MaxApps:       5,
			CPUMillicores: 2000,
			MemoryMB:      4096,
			DiskGB:        50,
		},
	})
	if err != nil {
		return tenancy.Subzone{}, err
	}
	if status != http.StatusCreated {
		return tenancy.Subzone{}, fmt.Errorf("POST /api/v1/zones/%s/subzones (%s): status=%d body=%s", zoneID, slug, status, string(body))
	}
	var sz tenancy.Subzone
	if err := json.Unmarshal(body, &sz); err != nil {
		return tenancy.Subzone{}, err
	}
	return sz, nil
}

func (h *bddHarness) createApp(req applications.CreateAppRequest) (applications.AppSpec, error) {
	status, _, body, err := h.doJSON(http.MethodPost, "/api/v1/apps", nil, h.adminBearer, req)
	if err != nil {
		return applications.AppSpec{}, err
	}
	if status != http.StatusCreated {
		return applications.AppSpec{}, fmt.Errorf("POST /api/v1/apps (%s): status=%d body=%s", req.Slug, status, string(body))
	}
	var app applications.AppSpec
	if err := json.Unmarshal(body, &app); err != nil {
		return applications.AppSpec{}, err
	}
	return app, nil
}

func strPtr(s string) *string { return &s }

func TestBDDFeatures(t *testing.T) {
	h := startBDDHarness(t)

	var outBuf bytes.Buffer
	out := io.Writer(&outBuf)
	if testing.Verbose() {
		out = io.MultiWriter(os.Stdout, &outBuf)
	}

	opts := &godog.Options{
		Format:      "pretty",
		Paths:       []string{"features"},
		Strict:      true,
		Concurrency: 1,
		TestingT:    t,
		Output:      out,
	}

	suite := godog.TestSuite{
		Name: "hosting-panel-m2-bdd",
		ScenarioInitializer: func(ctx *godog.ScenarioContext) {
			deploySt := newDeploySteps(h)
			runtimesSt := newRuntimesSteps(h)
			rbacSt := newRBACSteps(h)
			filesAccessSt := newFilesAccessSteps(h)
			panelModulesSt := newPanelModulesSteps(h)
			addonsSt := newAddonsSteps(h)
			dockerAppsSt := newDockerAppsSteps(h)
			hostingSt := newHostingSteps(h)

			deploySt.register(ctx)
			runtimesSt.register(ctx)
			rbacSt.register(ctx)
			filesAccessSt.register(ctx)
			panelModulesSt.register(ctx)
			addonsSt.register(ctx)
			dockerAppsSt.register(ctx)
			hostingSt.register(ctx)

			ctx.After(func(goCtx context.Context, _ *godog.Scenario, _ error) (context.Context, error) {
				deploySt.cleanup()
				runtimesSt.cleanup()
				filesAccessSt.cleanup()
				panelModulesSt.cleanup()
				addonsSt.cleanup()
				dockerAppsSt.cleanup()
				hostingSt.cleanup()
				return goCtx, nil
			})
		},
		Options: opts,
	}

	if status := suite.Run(); status != 0 {
		t.Fatalf("godog BDD suite failed with exit status %d\n%s", status, outBuf.String())
	}
}
