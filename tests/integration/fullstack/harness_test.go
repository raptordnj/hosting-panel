package fullstack_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	identityrepo "github.com/hosting-panel/hosting-panel/internal/modules/identity/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/services/telemetry"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	bootstrapAdminEmail    = "admin@fullstack.hosting-panel.test"
	bootstrapAdminPassword = "FullStackAdminPassword!2026"

	wsMagicGUID          = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsOpContinuation     = byte(0x0)
	wsOpText             = byte(0x1)
	wsOpBinary           = byte(0x2)
	wsOpClose            = byte(0x8)
	wsOpPing             = byte(0x9)
	wsOpPong             = byte(0xA)
	wsCloseNormal        = uint16(1000)
	wsMaxControlPayload  = 125
	wsDefaultWriteWait   = 5 * time.Second
	maxHTTPClientTimeout = 15 * time.Second
)

type builtBinaries struct {
	dir              string
	panelServer      string
	orchestrator     string
	nodeAgent        string
	telemetryService string
}

var compiledBins builtBinaries

func TestMain(m *testing.M) {
	root, err := findRepoRoot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "fullstack TestMain: find repo root: %v\n", err)
		os.Exit(1)
	}

	binDir, err := os.MkdirTemp("", "hp-fs-bins-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "fullstack TestMain: create temp bin dir: %v\n", err)
		os.Exit(1)
	}

	compiledBins = builtBinaries{
		dir:              binDir,
		panelServer:      filepath.Join(binDir, "panel-server"),
		orchestrator:     filepath.Join(binDir, "orchestrator"),
		nodeAgent:        filepath.Join(binDir, "node-agent"),
		telemetryService: filepath.Join(binDir, "telemetry-service"),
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
			fmt.Fprintf(os.Stderr, "fullstack TestMain: %v\n", e)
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

func startManagedProc(t *testing.T, name, bin string, args []string, env []string) *managedProc {
	t.Helper()

	logs := &lockedBuffer{}
	cmd := exec.Command(bin, args...)
	cmd.Stdout = logs
	cmd.Stderr = logs
	if len(env) > 0 {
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

type receivedWebhook struct {
	Body      []byte
	Signature string
	EventID   string
	DedupKey  string
	Method    string
}

type fullStackHarness struct {
	// Infrastructure
	pgDSN       string
	pgPool      *pgxpool.Pool
	cacheURL    string
	cacheClient *redis.Client
	queueURL    string
	queueClient *redis.Client
	masterKEK   []byte
	masterKEKB6 string

	// Isolated host directories & paths
	blobDir             string
	agentSocketPath     string
	appsRoot            string
	backupsDir          string
	dumpsDir            string
	secretsDir          string
	nginxManagedDir     string
	nginxStagingDir     string
	systemdDir          string
	lockDir             string
	cgroupRoot          string
	sshConfigPath       string
	proftpdConfigPath   string
	proftpdAuthUserFile string
	accessStateDir      string

	// Live subprocesses
	nodeAgent    *managedProc
	replicaA     *managedProc
	replicaB     *managedProc
	replicaAURL  string
	replicaBURL  string
	orch         *managedProc
	orchHealth   string
	telemetrySvc *managedProc
	telemetryURL string

	// Telemetry webhook receiver
	webhookSecret string
	webhookSrv    *httptest.Server
	webhooksCh    chan receivedWebhook

	// Enrolled local node & direct identity service
	nodeID      string
	identitySvc identity.Service
	adminSess   *httpSession
}

type httpSession struct {
	userID    string
	email     string
	bearer    string
	jar       *cookiejar.Jar
	client    *http.Client
	mu        sync.Mutex
	csrfToken string
}

func (s *httpSession) fetchCSRF(t *testing.T, baseURL string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/auth/csrf", nil)
	if err != nil {
		t.Fatalf("new csrf request: %v", err)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("GET %s/api/v1/auth/csrf: %v", baseURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read csrf response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s/api/v1/auth/csrf failed: status=%d body=%s", baseURL, resp.StatusCode, string(raw))
	}
	assertNoStore(t, resp.Header, "GET /api/v1/auth/csrf")

	var parsed struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal csrf response: %v body=%s", err, string(raw))
	}
	if parsed.CSRFToken == "" {
		t.Fatalf("GET /api/v1/auth/csrf returned empty csrf_token: %s", string(raw))
	}
	s.mu.Lock()
	s.csrfToken = parsed.CSRFToken
	s.mu.Unlock()
	return parsed.CSRFToken
}

func (s *httpSession) ensureCSRF(t *testing.T, baseURL string) string {
	t.Helper()
	s.mu.Lock()
	tok := s.csrfToken
	s.mu.Unlock()
	if tok != "" {
		return tok
	}
	return s.fetchCSRF(t, baseURL)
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

func allocateManagedPort(t *testing.T) int32 {
	t.Helper()
	for attempt := 0; attempt < 200; attempt++ {
		var b [2]byte
		_, _ = rand.Read(b[:])
		port := 15000 + int(uint16(b[0])<<8|uint16(b[1]))%35000
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			_ = ln.Close()
			return int32(port)
		}
	}
	t.Fatal("failed to allocate free port in managed range [15000, 50000)")
	return 0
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
		t.Fatalf("initdb is required for real PostgreSQL integration tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for real PostgreSQL integration tests: %v", err)
	}

	port := allocateFreePort(t)
	dataDir := filepath.Join(t.TempDir(), "pgdata")
	sockDir := makeShortTempDir(t, "hpfs-pg-*")
	logFile := filepath.Join(t.TempDir(), "postgres.log")

	initCmd := exec.Command("initdb", "-D", dataDir, "--no-sync", "-A", "trust", "-U", "postgres")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("initdb failed: %v\n%s", err, string(out))
	}

	opts := fmt.Sprintf("-p %d -h 127.0.0.1 -k %s -F -c stats_fetch_consistency=none", port, sockDir)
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

	proc := startManagedProc(t, "valkey-"+label, bin, args, nil)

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

func waitForHTTPReady(t *testing.T, rawURL string, proc *managedProc, timeout time.Duration) {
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
			t.Fatalf("%s exited prematurely before ready (%s): %v\nlogs:\n%s", proc.name, rawURL, exitErr, proc.logs.String())
		}
		resp, err := client.Get(rawURL)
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
		proc.name, rawURL, lastStatus, lastErr, proc.logs.String())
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

func startFullStackHarness(t *testing.T) *fullStackHarness {
	t.Helper()

	h := &fullStackHarness{
		webhookSecret: "fullstack-e2e-hmac-secret-2026",
		webhooksCh:    make(chan receivedWebhook, 32),
	}

	h.masterKEK = make([]byte, 32)
	if _, err := rand.Read(h.masterKEK); err != nil {
		t.Fatalf("generate master KEK: %v", err)
	}
	h.masterKEKB6 = base64.StdEncoding.EncodeToString(h.masterKEK)

	// 1. Real ephemeral PostgreSQL.
	h.pgDSN, h.pgPool = startEphemeralPostgres(t)

	// 2. Real isolated Cache Valkey (allkeys-lru, persistence off).
	h.cacheURL, h.cacheClient = startEphemeralValkey(t, "cache", queue.PolicyAllKeysLRU, false)

	// 3. Real isolated Queue Valkey (noeviction, AOF on).
	h.queueURL, h.queueClient = startEphemeralValkey(t, "queue", queue.PolicyNoEviction, true)

	// Isolated host filesystem directories & access config files.
	baseDir := t.TempDir()
	h.blobDir = filepath.Join(baseDir, "blobs")
	h.appsRoot = filepath.Join(baseDir, "apps")
	h.backupsDir = filepath.Join(baseDir, "backups")
	h.dumpsDir = filepath.Join(baseDir, "dumps")
	h.secretsDir = filepath.Join(baseDir, "secrets")
	h.nginxManagedDir = filepath.Join(baseDir, "nginx-managed")
	h.nginxStagingDir = filepath.Join(baseDir, "nginx-staging")
	h.systemdDir = filepath.Join(baseDir, "systemd")
	h.lockDir = filepath.Join(baseDir, "locks")
	h.cgroupRoot = filepath.Join(baseDir, "cgroup")
	h.accessStateDir = filepath.Join(baseDir, "access-state")
	accessCfgDir := filepath.Join(baseDir, "access-cfg")
	h.sshConfigPath = filepath.Join(accessCfgDir, "sshd_hosting_panel.conf")
	h.proftpdConfigPath = filepath.Join(accessCfgDir, "proftpd_hosting_panel.conf")
	h.proftpdAuthUserFile = filepath.Join(accessCfgDir, "proftpd.passwd")

	for _, dir := range []string{
		h.blobDir, h.appsRoot, h.backupsDir, h.dumpsDir, h.secretsDir,
		h.nginxManagedDir, h.nginxStagingDir, h.systemdDir, h.lockDir,
		h.cgroupRoot, h.accessStateDir, accessCfgDir,
	} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	sockDir := makeShortTempDir(t, "hpfs-sock-*")
	h.agentSocketPath = filepath.Join(sockDir, "agent.sock")

	// 4. Live node-agent subprocess (Unix socket 0660, --dry-run-os=true, all paths isolated).
	h.nodeAgent = startManagedProc(t, "node-agent", compiledBins.nodeAgent, []string{
		"--unix-socket=" + h.agentSocketPath,
		"--socket-mode=0660",
		"--dry-run-os=true",
		"--apps-root=" + h.appsRoot,
		"--backups-dir=" + h.backupsDir,
		"--dumps-dir=" + h.dumpsDir,
		"--secrets-dir=" + h.secretsDir,
		"--nginx-managed-dir=" + h.nginxManagedDir,
		"--nginx-staging-dir=" + h.nginxStagingDir,
		"--systemd-dir=" + h.systemdDir,
		"--lock-dir=" + h.lockDir,
		"--cgroup-root=" + h.cgroupRoot,
		"--ssh-config-path=" + h.sshConfigPath,
		"--proftpd-config-path=" + h.proftpdConfigPath,
		"--proftpd-auth-user-file=" + h.proftpdAuthUserFile,
		"--access-state-dir=" + h.accessStateDir,
	}, nil)
	waitForNodeAgentReady(t, h.agentSocketPath, h.nodeAgent, 10*time.Second)

	// 5. TWO live panel-server replicas sharing PG, dual Valkey, Master KEK, BlobStore, and node-agent.
	// Start Replica A first and wait until /readyz returns 200 so migrations, bootstrap admin,
	// and local node auto-enrollment complete cleanly before Replica B boots.
	replicaAPort := allocateFreePort(t)
	replicaBPort := allocateFreePort(t)
	replicaAAddr := fmt.Sprintf("127.0.0.1:%d", replicaAPort)
	replicaBAddr := fmt.Sprintf("127.0.0.1:%d", replicaBPort)
	h.replicaAURL = "http://" + replicaAAddr
	h.replicaBURL = "http://" + replicaBAddr

	basePanelEnv := []string{
		"DATABASE_URL=" + h.pgDSN,
		"CACHE_REDIS_URL=" + h.cacheURL,
		"QUEUE_REDIS_URL=" + h.queueURL,
		"MASTER_KEK=" + h.masterKEKB6,
		"BLOB_STORE_DIR=" + h.blobDir,
		"AGENT_SOCKET_PATH=" + h.agentSocketPath,
		"SESSION_COOKIE_SECURE=false",
		"BOOTSTRAP_ADMIN_EMAIL=" + bootstrapAdminEmail,
		"BOOTSTRAP_ADMIN_PASSWORD=" + bootstrapAdminPassword,
	}

	h.replicaA = startManagedProc(t, "panel-server-A", compiledBins.panelServer, nil,
		append(append([]string(nil), basePanelEnv...), "PANEL_LISTEN_ADDR="+replicaAAddr))
	waitForHTTPReady(t, h.replicaAURL+"/readyz", h.replicaA, 15*time.Second)

	h.replicaB = startManagedProc(t, "panel-server-B", compiledBins.panelServer, nil,
		append(append([]string(nil), basePanelEnv...), "PANEL_LISTEN_ADDR="+replicaBAddr))
	waitForHTTPReady(t, h.replicaBURL+"/readyz", h.replicaB, 15*time.Second)

	// Direct identity service backed by the shared real PostgreSQL DB for provisioning test users.
	h.identitySvc = identity.NewService(identityrepo.NewPostgresRepository(h.pgPool))

	// 6. Live orchestrator subprocess.
	orchPort := allocateFreePort(t)
	orchAddr := fmt.Sprintf("127.0.0.1:%d", orchPort)
	h.orchHealth = "http://" + orchAddr
	h.orch = startManagedProc(t, "orchestrator", compiledBins.orchestrator, []string{
		"--database-url=" + h.pgDSN,
		"--cache-redis-url=" + h.cacheURL,
		"--queue-redis-url=" + h.queueURL,
		"--blob-dir=" + h.blobDir,
		"--instance-id=fullstack-orch-1",
		"--health-addr=" + orchAddr,
		"--agent-socket-path=" + h.agentSocketPath,
		"--lease-ttl=2s",
		"--lock-ttl=2s",
		"--heartbeat-interval=300ms",
		"--sweep-interval=150ms",
		"--claim-min-idle=500ms",
	}, []string{"MASTER_KEK=" + h.masterKEKB6})
	waitForHTTPReady(t, h.orchHealth+"/readyz", h.orch, 15*time.Second)

	// 7. Live telemetry-service subprocess + local HMAC webhook receiver.
	h.webhookSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		sig := r.Header.Get(telemetry.HeaderWebhookSignature)
		if !telemetry.VerifyHMACSHA256(h.webhookSecret, body, sig) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		select {
		case h.webhooksCh <- receivedWebhook{
			Body:      body,
			Signature: sig,
			EventID:   r.Header.Get(telemetry.HeaderEventID),
			DedupKey:  r.Header.Get(telemetry.HeaderDedupKey),
			Method:    r.Method,
		}:
		default:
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
		"--webhook-secret=" + h.webhookSecret,
		"--consumer-id=fullstack-telemetry-1",
		"--health-addr=" + telemetryAddr,
	}, nil)
	waitForHTTPReady(t, h.telemetryURL+"/readyz", h.telemetrySvc, 15*time.Second)

	// 8. Authenticate bootstrapped global_admin and resolve auto-enrolled online local node.
	h.adminSess = loginAs(t, h.replicaAURL, bootstrapAdminEmail, bootstrapAdminPassword)
	h.nodeID = h.resolveLocalNodeID(t)

	return h
}

func (h *fullStackHarness) resolveLocalNodeID(t *testing.T) string {
	t.Helper()
	wantAddr := "unix://" + filepath.Clean(h.agentSocketPath)

	status, _, body := doJSON(t, h.replicaAURL, h.adminSess, http.MethodGet, "/api/v1/nodes", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /api/v1/nodes failed: status=%d body=%s", status, string(body))
	}

	var listResp struct {
		Nodes []nodes.NodeInfo `json:"nodes"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("decode GET /api/v1/nodes response: %v body=%s", err, string(body))
	}
	for _, n := range listResp.Nodes {
		if n.Address == wantAddr {
			if n.Status != nodes.StatusOnline {
				t.Fatalf("local node %s (%s) status = %q, want %q", n.ID, n.Address, n.Status, nodes.StatusOnline)
			}
			return n.ID
		}
	}
	t.Fatalf("auto-enrolled local node with address %q not found in /api/v1/nodes (%d nodes): %s",
		wantAddr, len(listResp.Nodes), string(body))
	return ""
}

func loginAs(t *testing.T, baseURL, email, password string) *httpSession {
	t.Helper()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	client := &http.Client{
		Jar:     jar,
		Timeout: maxHTTPClientTimeout,
	}

	payload, err := json.Marshal(map[string]string{
		"email":    email,
		"password": password,
	})
	if err != nil {
		t.Fatalf("marshal login payload: %v", err)
	}

	resp, err := client.Post(baseURL+"/api/v1/auth/login", "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("POST %s/api/v1/auth/login: %v", baseURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read login response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login %s on %s failed: status=%d body=%s", email, baseURL, resp.StatusCode, string(raw))
	}
	assertNoStore(t, resp.Header, "POST /api/v1/auth/login")

	parsedURL, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parse baseURL %q: %v", baseURL, err)
	}
	hasSessionCookie := false
	for _, c := range jar.Cookies(parsedURL) {
		if c.Name == "session" && c.Value != "" {
			hasSessionCookie = true
			break
		}
	}
	if !hasSessionCookie {
		t.Fatalf("login %s on %s did not persist session cookie in jar", email, baseURL)
	}

	var parsed struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal login response: %v body=%s", err, string(raw))
	}
	if parsed.User.ID == "" {
		t.Fatalf("login response missing user.id: %s", string(raw))
	}

	sess := &httpSession{
		userID: parsed.User.ID,
		email:  email,
		jar:    jar,
		client: client,
	}
	sess.fetchCSRF(t, baseURL)
	return sess
}

func (h *fullStackHarness) createScopedUser(t *testing.T, email, password string, bindings ...tenancy.CreateRoleBindingRequest) *httpSession {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	user, err := h.identitySvc.CreateUser(ctx, identity.CreateUserInput{
		Email:       email,
		DisplayName: email,
		Password:    password,
	})
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", email, err)
	}

	for i, b := range bindings {
		if b.UserID == "" {
			b.UserID = user.ID
		}
		status, _, body := doJSON(t, h.replicaAURL, h.adminSess, http.MethodPost, "/api/v1/role-bindings", b)
		if status != http.StatusCreated {
			t.Fatalf("POST /api/v1/role-bindings for %s binding[%d] failed: status=%d body=%s",
				email, i, status, string(body))
		}
	}

	return loginAs(t, h.replicaAURL, email, password)
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func doJSON(t *testing.T, baseURL string, sess *httpSession, method, path string, body any) (int, http.Header, []byte) {
	t.Helper()

	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request body for %s %s: %v", method, path, err)
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequest(method, baseURL+path, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest %s %s: %v", method, path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	client := &http.Client{Timeout: maxHTTPClientTimeout}
	if sess != nil {
		if sess.bearer != "" {
			req.Header.Set("Authorization", "Bearer "+sess.bearer)
		} else {
			client = sess.client
			if isMutatingMethod(method) {
				req.Header.Set("X-CSRF-Token", sess.ensureCSRF(t, baseURL))
			}
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s%s failed: %v", method, baseURL, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response %s %s%s: %v", method, baseURL, path, err)
	}
	return resp.StatusCode, resp.Header.Clone(), raw
}

func doMultipart(t *testing.T, baseURL string, sess *httpSession, method, path string, fields map[string]string, fileField, filename string, fileContent []byte) (int, http.Header, []byte) {
	t.Helper()

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatalf("multipart WriteField(%s): %v", k, err)
		}
	}
	if fileField != "" {
		fw, err := mw.CreateFormFile(fileField, filename)
		if err != nil {
			t.Fatalf("multipart CreateFormFile(%s): %v", fileField, err)
		}
		if _, err := fw.Write(fileContent); err != nil {
			t.Fatalf("multipart write file %s: %v", filename, err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("multipart close: %v", err)
	}

	req, err := http.NewRequest(method, baseURL+path, &buf)
	if err != nil {
		t.Fatalf("NewRequest multipart %s %s: %v", method, path, err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())

	client := &http.Client{Timeout: maxHTTPClientTimeout}
	if sess != nil {
		if sess.bearer != "" {
			req.Header.Set("Authorization", "Bearer "+sess.bearer)
		} else {
			client = sess.client
			if isMutatingMethod(method) {
				req.Header.Set("X-CSRF-Token", sess.ensureCSRF(t, baseURL))
			}
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("multipart %s %s%s failed: %v", method, baseURL, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read multipart response %s %s%s: %v", method, baseURL, path, err)
	}
	return resp.StatusCode, resp.Header.Clone(), raw
}

func assertNoStore(t *testing.T, hdr http.Header, label string) {
	t.Helper()
	if cc := hdr.Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("%s: expected Cache-Control %q, got %q", label, "no-store, max-age=0", cc)
	}
	if pragma := hdr.Get("Pragma"); pragma != "no-cache" {
		t.Fatalf("%s: expected Pragma %q, got %q", label, "no-cache", pragma)
	}
}

func (h *fullStackHarness) queryCountForTable(t *testing.T, tableName string) int64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Acquire a single connection so pg_stat_force_next_flush() flushes pending
	// stats accumulated on this backend before clearing the snapshot and reading.
	conn, err := h.pgPool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire pg conn for queryCountForTable(%q): %v", tableName, err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, `SELECT pg_stat_force_next_flush()`); err != nil {
		t.Fatalf("pg_stat_force_next_flush: %v", err)
	}
	if _, err := conn.Exec(ctx, `SELECT pg_stat_clear_snapshot()`); err != nil {
		t.Fatalf("pg_stat_clear_snapshot: %v", err)
	}

	var count int64
	if err := conn.QueryRow(ctx, `
		SELECT COALESCE(seq_scan, 0) + COALESCE(idx_scan, 0)
		FROM pg_stat_user_tables
		WHERE schemaname = 'public' AND relname = $1
	`, tableName).Scan(&count); err != nil {
		t.Fatalf("queryCountForTable(%q): %v", tableName, err)
	}
	return count
}

type wsClient struct {
	conn      net.Conn
	br        *bufio.Reader
	writeMu   sync.Mutex
	closeOnce sync.Once
	closed    bool
}

func dialTerminalWS(t *testing.T, baseURL string, sess *httpSession, appID string) *wsClient {
	t.Helper()
	client, status, hdr := dialTerminalWSRaw(t, baseURL, sess, appID, baseURL)
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("dialTerminalWS(%s, app=%s) expected HTTP 101, got %d", baseURL, appID, status)
	}
	assertNoStore(t, hdr, "GET /api/v1/apps/"+appID+"/terminal/ws")
	t.Cleanup(func() {
		_ = client.Close()
	})
	return client
}

func dialTerminalWSRaw(t *testing.T, baseURL string, sess *httpSession, appID, origin string) (*wsClient, int, http.Header) {
	t.Helper()

	u, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parse baseURL %q: %v", baseURL, err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
	if err != nil {
		t.Fatalf("tcp dial %s: %v", u.Host, err)
	}

	rawKey := make([]byte, 16)
	if _, err := rand.Read(rawKey); err != nil {
		_ = conn.Close()
		t.Fatalf("generate ws key: %v", err)
	}
	wsKey := base64.StdEncoding.EncodeToString(rawKey)
	wsPath := "/api/v1/apps/" + url.PathEscape(appID) + "/terminal/ws"

	var reqBuf strings.Builder
	reqBuf.WriteString("GET " + wsPath + " HTTP/1.1\r\n")
	reqBuf.WriteString("Host: " + u.Host + "\r\n")
	reqBuf.WriteString("Connection: keep-alive, Upgrade\r\n")
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	reqBuf.WriteString("Sec-WebSocket-Key: " + wsKey + "\r\n")
	if origin != "" {
		reqBuf.WriteString("Origin: " + origin + "\r\n")
	}
	if sess != nil {
		if sess.bearer != "" {
			reqBuf.WriteString("Authorization: Bearer " + sess.bearer + "\r\n")
		} else if sess.jar != nil {
			cookies := sess.jar.Cookies(u)
			if len(cookies) > 0 {
				parts := make([]string, 0, len(cookies))
				for _, c := range cookies {
					parts = append(parts, c.Name+"="+c.Value)
				}
				reqBuf.WriteString("Cookie: " + strings.Join(parts, "; ") + "\r\n")
			}
		}
	}
	reqBuf.WriteString("\r\n")

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		_ = conn.Close()
		t.Fatalf("write ws upgrade request: %v", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read ws upgrade response: %v", err)
	}
	_ = conn.SetDeadline(time.Time{})

	hdr := resp.Header.Clone()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, resp.StatusCode, hdr
	}

	sum := sha1.New()
	_, _ = io.WriteString(sum, wsKey+wsMagicGUID)
	wantAccept := base64.StdEncoding.EncodeToString(sum.Sum(nil))
	if got := hdr.Get("Sec-WebSocket-Accept"); got != wantAccept {
		_ = conn.Close()
		t.Fatalf("Sec-WebSocket-Accept mismatch: got %q, want %q", got, wantAccept)
	}

	return &wsClient{conn: conn, br: br}, resp.StatusCode, hdr
}

func (c *wsClient) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.closed {
		return net.ErrClosed
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(wsDefaultWriteWait))

	var maskKey [4]byte
	if _, err := rand.Read(maskKey[:]); err != nil {
		return err
	}

	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0f) // FIN=1
	n := len(payload)
	pos := 2
	switch {
	case n <= 125:
		hdr[1] = 0x80 | byte(n)
	case n <= 65535:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		pos = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		pos = 10
	}
	copy(hdr[pos:pos+4], maskKey[:])
	pos += 4

	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ maskKey[i&3]
	}

	if _, err := c.conn.Write(hdr[:pos]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := c.conn.Write(masked); err != nil {
			return err
		}
	}
	return nil
}

func (c *wsClient) SendText(text string) error {
	return c.writeFrame(wsOpText, []byte(text))
}

func (c *wsClient) SendJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.writeFrame(wsOpText, b)
}

func (c *wsClient) SendPing(data []byte) error {
	if len(data) > wsMaxControlPayload {
		data = data[:wsMaxControlPayload]
	}
	return c.writeFrame(wsOpPing, data)
}

func (c *wsClient) ReadMessage() (byte, []byte, error) {
	var (
		msgOp  byte
		msgBuf bytes.Buffer
	)

	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return 0, nil, err
		}
		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		payloadLen := uint64(hdr[1] & 0x7f)

		if masked {
			return 0, nil, errors.New("websocket: server frame must not be masked")
		}
		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			payloadLen = binary.BigEndian.Uint64(ext[:])
		}

		payload := make([]byte, payloadLen)
		if payloadLen > 0 {
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return 0, nil, err
			}
		}

		if opcode >= 0x8 {
			switch opcode {
			case wsOpPing:
				_ = c.writeFrame(wsOpPong, payload)
				continue
			case wsOpPong:
				continue
			case wsOpClose:
				_ = c.Close()
				return wsOpClose, payload, io.EOF
			default:
				return opcode, payload, fmt.Errorf("websocket: unknown control opcode %x", opcode)
			}
		}

		switch opcode {
		case wsOpText, wsOpBinary:
			if msgOp != 0 {
				return 0, nil, errors.New("websocket: expected continuation frame")
			}
			msgOp = opcode
			msgBuf.Write(payload)
		case wsOpContinuation:
			if msgOp == 0 {
				return 0, nil, errors.New("websocket: unexpected continuation frame")
			}
			msgBuf.Write(payload)
		default:
			return 0, nil, fmt.Errorf("websocket: unknown data opcode %x", opcode)
		}

		if fin {
			return msgOp, msgBuf.Bytes(), nil
		}
	}
}

func (c *wsClient) ReadUntil(substr string, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	_ = c.conn.SetReadDeadline(deadline)
	defer func() { _ = c.conn.SetReadDeadline(time.Time{}) }()

	var outputBuf strings.Builder
	var rawBuf strings.Builder

	for {
		op, payload, err := c.ReadMessage()
		if err != nil {
			return outputBuf.String(), fmt.Errorf("ReadUntil(%q) stopped before match (output=%q raw=%q): %w",
				substr, outputBuf.String(), rawBuf.String(), err)
		}
		if op != wsOpText && op != wsOpBinary {
			continue
		}
		rawBuf.Write(payload)
		rawBuf.WriteByte('\n')

		var frame struct {
			Type  string `json:"type"`
			Data  string `json:"data"`
			Error string `json:"error"`
		}
		if json.Unmarshal(payload, &frame) == nil && frame.Type == "output" {
			outputBuf.WriteString(frame.Data)
		}

		if strings.Contains(outputBuf.String(), substr) {
			return outputBuf.String(), nil
		}
		if strings.Contains(rawBuf.String(), substr) {
			return rawBuf.String(), nil
		}
	}
}

func (c *wsClient) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		payload := make([]byte, 2)
		binary.BigEndian.PutUint16(payload, wsCloseNormal)
		_ = c.writeFrame(wsOpClose, payload)
		c.writeMu.Lock()
		c.closed = true
		c.writeMu.Unlock()
		closeErr = c.conn.Close()
	})
	return closeErr
}

func strPtr(s string) *string { return &s }

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}

func TestFullStackHarnessBoot(t *testing.T) {
	h := startFullStackHarness(t)

	// 1. Verify both panel-server replicas report HTTP 200 "status":"ready" with strict no-store headers.
	type readyResp struct {
		Status     string            `json:"status"`
		Service    string            `json:"service"`
		InstanceID string            `json:"instance_id"`
		Checks     map[string]string `json:"checks"`
	}
	var instA, instB string
	for _, r := range []struct {
		name string
		url  string
		inst *string
	}{
		{"replicaA", h.replicaAURL, &instA},
		{"replicaB", h.replicaBURL, &instB},
	} {
		status, hdr, body := doJSON(t, r.url, nil, http.MethodGet, "/readyz", nil)
		if status != http.StatusOK {
			t.Fatalf("%s /readyz status=%d body=%s", r.name, status, string(body))
		}
		assertNoStore(t, hdr, r.name+" /readyz")
		var parsed readyResp
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Fatalf("%s /readyz decode: %v body=%s", r.name, err, string(body))
		}
		if parsed.Status != "ready" {
			t.Fatalf("%s /readyz status=%q, want %q", r.name, parsed.Status, "ready")
		}
		if parsed.Checks["postgres"] != "ok" ||
			parsed.Checks["cache_valkey"] != queue.PolicyAllKeysLRU ||
			parsed.Checks["queue_valkey"] != queue.PolicyNoEviction {
			t.Fatalf("%s /readyz unexpected checks: %+v", r.name, parsed.Checks)
		}
		*r.inst = parsed.InstanceID
	}
	if instA == "" || instB == "" || instA == instB {
		t.Fatalf("expected distinct non-empty instance_ids for replicas, got A=%q B=%q", instA, instB)
	}

	// 2. Verify schema migrations 0001 and 0002 are applied.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := h.pgPool.Query(ctx, `SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	defer rows.Close()
	applied := make(map[string]bool)
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			t.Fatalf("scan schema_migrations: %v", err)
		}
		applied[v] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows schema_migrations: %v", err)
	}
	for _, want := range []string{"0001_initial_schema.sql", "0002_panel_expansion.sql"} {
		if !applied[want] {
			t.Fatalf("schema_migrations missing %q (applied=%v)", want, applied)
		}
	}

	// 3. Verify dual Valkey isolation policies directly.
	if err := queue.VerifyValkeyPolicy(ctx, h.cacheClient, queue.PolicyAllKeysLRU); err != nil {
		t.Fatalf("cache Valkey policy check failed: %v", err)
	}
	if err := queue.VerifyValkeyPolicy(ctx, h.queueClient, queue.PolicyNoEviction); err != nil {
		t.Fatalf("queue Valkey policy check failed: %v", err)
	}
	cacheCfg, err := h.cacheClient.ConfigGet(ctx, "appendonly").Result()
	if err != nil || cacheCfg["appendonly"] != "no" {
		t.Fatalf("cache Valkey expected appendonly=no, got %v err=%v", cacheCfg, err)
	}
	queueCfg, err := h.queueClient.ConfigGet(ctx, "appendonly").Result()
	if err != nil || queueCfg["appendonly"] != "yes" {
		t.Fatalf("queue Valkey expected appendonly=yes, got %v err=%v", queueCfg, err)
	}

	// 4. Verify local node is enrolled & online on both replicas, and session works across both replicas.
	if h.nodeID == "" {
		t.Fatal("expected non-empty h.nodeID for enrolled local node")
	}
	for _, r := range []struct {
		name string
		url  string
	}{
		{"replicaA", h.replicaAURL},
		{"replicaB", h.replicaBURL},
	} {
		status, hdr, body := doJSON(t, r.url, h.adminSess, http.MethodGet, "/api/v1/auth/session", nil)
		if status != http.StatusOK {
			t.Fatalf("%s /api/v1/auth/session status=%d body=%s", r.name, status, string(body))
		}
		assertNoStore(t, hdr, r.name+" /api/v1/auth/session")

		status, _, body = doJSON(t, r.url, h.adminSess, http.MethodGet, "/api/v1/nodes/"+h.nodeID, nil)
		if status != http.StatusOK {
			t.Fatalf("%s /api/v1/nodes/%s status=%d body=%s", r.name, h.nodeID, status, string(body))
		}
		var node nodes.NodeInfo
		if err := json.Unmarshal(body, &node); err != nil {
			t.Fatalf("%s decode node: %v body=%s", r.name, err, string(body))
		}
		if node.Status != nodes.StatusOnline {
			t.Fatalf("%s node %s status=%q, want %q", r.name, h.nodeID, node.Status, nodes.StatusOnline)
		}
	}

	// 5. Verify isolated host directories exist.
	for _, dir := range []string{h.appsRoot, h.backupsDir, h.nginxManagedDir, h.systemdDir} {
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			t.Fatalf("expected isolated directory %q to exist: err=%v", dir, err)
		}
	}

	// 6. Verify queryCountForTable reports live pg_stat_user_tables deltas.
	before := h.queryCountForTable(t, "nodes_hosts")
	var cnt int
	if err := h.pgPool.QueryRow(ctx, `SELECT COUNT(*) FROM nodes_hosts`).Scan(&cnt); err != nil {
		t.Fatalf("count nodes_hosts: %v", err)
	}
	if cnt < 1 {
		t.Fatalf("expected at least 1 row in nodes_hosts, got %d", cnt)
	}
	after := h.queryCountForTable(t, "nodes_hosts")
	if after <= before {
		t.Fatalf("expected queryCountForTable(nodes_hosts) to advance after SELECT: before=%d after=%d", before, after)
	}
}
