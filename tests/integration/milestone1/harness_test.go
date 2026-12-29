package milestone1_test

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
	"sync"
	"syscall"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	identityrepo "github.com/hosting-panel/hosting-panel/internal/modules/identity/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/services/telemetry"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	bootstrapAdminEmail    = "admin@hosting-panel.test"
	bootstrapAdminPassword = "BootstrapAdminPassword!2026"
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
		fmt.Fprintf(os.Stderr, "milestone1 TestMain: find repo root: %v\n", err)
		os.Exit(1)
	}

	binDir, err := os.MkdirTemp("", "hp-m1-bins-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "milestone1 TestMain: create temp bin dir: %v\n", err)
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
		wg      sync.WaitGroup
		mu      sync.Mutex
		buildEr []error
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
				buildEr = append(buildEr, fmt.Errorf("build %s (%s): %w\n%s", name, pkg, err, string(output)))
				mu.Unlock()
			}
		}(tgt.name, tgt.pkg, tgt.out)
	}
	wg.Wait()

	if len(buildEr) > 0 {
		_ = os.RemoveAll(binDir)
		for _, e := range buildEr {
			fmt.Fprintf(os.Stderr, "milestone1 TestMain: %v\n", e)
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
		cmd.Env = append(os.Environ(), env...)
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

type milestone1Harness struct {
	// Infrastructure
	pgDSN       string
	pgPool      *pgxpool.Pool
	cacheURL    string
	cacheClient *redis.Client
	queueURL    string
	queueClient *redis.Client
	masterKEK   []byte
	masterKEKB6 string

	// Shared directories
	blobDir         string
	agentSocketPath string
	appsRoot        string
	secretsDir      string
	nginxManagedDir string
	nginxStagingDir string
	systemdDir      string
	lockDir         string
	cgroupRoot      string

	// Live subprocesses
	panelA       *managedProc
	panelB       *managedProc
	panelAURL    string
	panelBURL    string
	nodeAgent    *managedProc
	orchA        *managedProc
	orchB        *managedProc
	orchAHealth  string
	orchBHealth  string
	telemetrySvc *managedProc
	telemetryURL string

	// Telemetry webhook receiver
	webhookSecret string
	webhookSrv    *httptest.Server
	webhooksCh    chan receivedWebhook

	// Identity helper backed by the shared real PostgreSQL DB
	identitySvc identity.Service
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
	// Allocate a port inside the platform managed localhost range [10000, 60000].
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
	t.Fatal("failed to allocate free port in managed range [10000, 60000]")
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
		t.Fatalf("initdb is required for real PostgreSQL 18 integration tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for real PostgreSQL 18 integration tests: %v", err)
	}

	port := allocateFreePort(t)
	dataDir := filepath.Join(t.TempDir(), "pgdata")
	// Short socket dir to stay well under Unix sun_path 108-byte limit.
	sockDir := makeShortTempDir(t, "hpm1-pg-*")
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

func waitForHTTPReady(t *testing.T, url string, proc *managedProc, timeout time.Duration) {
	t.Helper()
	client := &http.Client{
		Timeout: 1 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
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

func startMilestone1Harness(t *testing.T) *milestone1Harness {
	t.Helper()

	h := &milestone1Harness{
		webhookSecret: "m1-e2e-hmac-secret-2026",
		webhooksCh:    make(chan receivedWebhook, 16),
	}

	h.masterKEK = make([]byte, 32)
	if _, err := rand.Read(h.masterKEK); err != nil {
		t.Fatalf("generate master KEK: %v", err)
	}
	h.masterKEKB6 = base64.StdEncoding.EncodeToString(h.masterKEK)

	// 1. Real ephemeral PostgreSQL 18
	h.pgDSN, h.pgPool = startEphemeralPostgres(t)

	// 2. Real ephemeral Cache Valkey (allkeys-lru, persistence off)
	h.cacheURL, h.cacheClient = startEphemeralValkey(t, "cache", queue.PolicyAllKeysLRU, false)

	// 3. Real ephemeral Queue Valkey (noeviction, AOF on)
	h.queueURL, h.queueClient = startEphemeralValkey(t, "queue", queue.PolicyNoEviction, true)

	// Shared hostfs temp directories
	baseDir := t.TempDir()
	h.blobDir = filepath.Join(baseDir, "blobs")
	h.appsRoot = filepath.Join(baseDir, "apps")
	h.secretsDir = filepath.Join(baseDir, "secrets")
	h.nginxManagedDir = filepath.Join(baseDir, "nginx-managed")
	h.nginxStagingDir = filepath.Join(baseDir, "nginx-staging")
	h.systemdDir = filepath.Join(baseDir, "systemd")
	h.lockDir = filepath.Join(baseDir, "locks")
	h.cgroupRoot = filepath.Join(baseDir, "cgroup")

	for _, dir := range []string{
		h.blobDir, h.appsRoot, h.secretsDir, h.nginxManagedDir,
		h.nginxStagingDir, h.systemdDir, h.lockDir, h.cgroupRoot,
	} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	// Short socket dir to stay safely below 108-byte Unix socket limit
	sockDir := makeShortTempDir(t, "hpm1-sock-*")
	h.agentSocketPath = filepath.Join(sockDir, "agent.sock")

	// 4. ONE live node-agent subprocess (Unix socket 0660, --dry-run-os=true)
	h.nodeAgent = startManagedProc(t, "node-agent", compiledBins.nodeAgent, []string{
		"--unix-socket=" + h.agentSocketPath,
		"--socket-mode=0660",
		"--dry-run-os=true",
		"--apps-root=" + h.appsRoot,
		"--secrets-dir=" + h.secretsDir,
		"--nginx-managed-dir=" + h.nginxManagedDir,
		"--nginx-staging-dir=" + h.nginxStagingDir,
		"--systemd-dir=" + h.systemdDir,
		"--lock-dir=" + h.lockDir,
		"--cgroup-root=" + h.cgroupRoot,
	}, nil)
	waitForNodeAgentReady(t, h.agentSocketPath, h.nodeAgent, 10*time.Second)

	// 5. TWO live panel-server subprocess replicas (Replica A and Replica B)
	panelAPort := allocateFreePort(t)
	panelBPort := allocateFreePort(t)
	panelAAddr := fmt.Sprintf("127.0.0.1:%d", panelAPort)
	panelBAddr := fmt.Sprintf("127.0.0.1:%d", panelBPort)
	h.panelAURL = "http://" + panelAAddr
	h.panelBURL = "http://" + panelBAddr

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

	h.panelA = startManagedProc(t, "panel-server-A", compiledBins.panelServer, nil,
		append(append([]string(nil), basePanelEnv...), "PANEL_LISTEN_ADDR="+panelAAddr))
	waitForHTTPReady(t, h.panelAURL+"/readyz", h.panelA, 15*time.Second)

	h.panelB = startManagedProc(t, "panel-server-B", compiledBins.panelServer, nil,
		append(append([]string(nil), basePanelEnv...), "PANEL_LISTEN_ADDR="+panelBAddr))
	waitForHTTPReady(t, h.panelBURL+"/readyz", h.panelB, 15*time.Second)

	// Identity service connected directly to the shared PostgreSQL DB for provisioning test users
	h.identitySvc = identity.NewService(identityrepo.NewPostgresRepository(h.pgPool))

	// 6. TWO live orchestrator subprocess instances (Orch A and Orch B)
	orchAPort := allocateFreePort(t)
	orchBPort := allocateFreePort(t)
	orchAAddr := fmt.Sprintf("127.0.0.1:%d", orchAPort)
	orchBAddr := fmt.Sprintf("127.0.0.1:%d", orchBPort)
	h.orchAHealth = "http://" + orchAAddr
	h.orchBHealth = "http://" + orchBAddr

	orchEnv := []string{
		"MASTER_KEK=" + h.masterKEKB6,
	}
	startOrch := func(name, instanceID, healthAddr string) *managedProc {
		return startManagedProc(t, name, compiledBins.orchestrator, []string{
			"--database-url=" + h.pgDSN,
			"--cache-redis-url=" + h.cacheURL,
			"--queue-redis-url=" + h.queueURL,
			"--blob-dir=" + h.blobDir,
			"--instance-id=" + instanceID,
			"--health-addr=" + healthAddr,
			"--agent-socket-path=" + h.agentSocketPath,
			"--lease-ttl=2s",
			"--lock-ttl=2s",
			"--heartbeat-interval=300ms",
			"--sweep-interval=150ms",
			"--claim-min-idle=500ms",
		}, orchEnv)
	}

	h.orchA = startOrch("orchestrator-A", "orch-a", orchAAddr)
	h.orchB = startOrch("orchestrator-B", "orch-b", orchBAddr)
	waitForHTTPReady(t, h.orchAHealth+"/readyz", h.orchA, 15*time.Second)
	waitForHTTPReady(t, h.orchBHealth+"/readyz", h.orchB, 15*time.Second)

	// 7. ONE live telemetry-service subprocess + real httptest.Server HMAC webhook receiver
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
		h.webhooksCh <- receivedWebhook{
			Body:      body,
			Signature: sig,
			EventID:   r.Header.Get(telemetry.HeaderEventID),
			DedupKey:  r.Header.Get(telemetry.HeaderDedupKey),
			Method:    r.Method,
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
		"--consumer-id=telemetry-e2e-1",
		"--health-addr=" + telemetryAddr,
	}, nil)
	waitForHTTPReady(t, h.telemetryURL+"/readyz", h.telemetrySvc, 15*time.Second)

	return h
}

func (h *milestone1Harness) dialNodeAgent(t *testing.T) (agentv1.NodeAgentServiceClient, func()) {
	t.Helper()
	conn, err := grpc.NewClient(
		"unix://"+h.agentSocketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("dial node-agent unix socket %s: %v", h.agentSocketPath, err)
	}
	return agentv1.NewNodeAgentServiceClient(conn), func() {
		_ = conn.Close()
	}
}

type apiSession struct {
	cookie    *http.Cookie
	csrfToken string
	userID    string
}

func mustLogin(t *testing.T, baseURL, email, password string) apiSession {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"email":    email,
		"password": password,
	})
	if err != nil {
		t.Fatalf("marshal login payload: %v", err)
	}
	resp, err := http.Post(baseURL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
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
	assertNoStoreHeaders(t, resp, "POST /api/v1/auth/login")

	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "session" {
			sessCookie = c
			break
		}
	}
	if sessCookie == nil || sessCookie.Value == "" {
		t.Fatalf("login %s did not return session cookie", email)
	}

	var parsed struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal login response: %v body=%s", err, string(raw))
	}
	if parsed.User.ID == "" || parsed.CSRFToken == "" {
		t.Fatalf("login response missing user.id or csrf_token: %s", string(raw))
	}
	return apiSession{
		cookie:    sessCookie,
		csrfToken: parsed.CSRFToken,
		userID:    parsed.User.ID,
	}
}

func doJSONRequest(t *testing.T, method, url string, sess *apiSession, bearer string, payload any) (*http.Response, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest %s %s: %v", method, url, err)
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
		t.Fatalf("%s %s failed: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response %s %s: %v", method, url, err)
	}
	return resp, raw
}

func assertNoStoreHeaders(t *testing.T, resp *http.Response, label string) {
	t.Helper()
	cc := resp.Header.Get("Cache-Control")
	if cc != "no-store, max-age=0" {
		t.Fatalf("%s: expected Cache-Control %q, got %q", label, "no-store, max-age=0", cc)
	}
	pragma := resp.Header.Get("Pragma")
	if pragma != "no-cache" {
		t.Fatalf("%s: expected Pragma %q, got %q", label, "no-cache", pragma)
	}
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
