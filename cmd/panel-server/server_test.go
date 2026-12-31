package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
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
	"testing"
	"testing/fstest"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	agentserver "github.com/hosting-panel/hosting-panel/internal/agent/server"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/modules/observability"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	"github.com/hosting-panel/hosting-panel/internal/platform/config"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/web"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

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

func startEphemeralPostgres(t *testing.T) (string, *pgxpool.Pool) {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required for real PostgreSQL tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for real PostgreSQL tests: %v", err)
	}

	port := allocateFreePort(t)
	dataDir := filepath.Join(t.TempDir(), "pgdata")
	sockDir := t.TempDir()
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
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := db.OpenPool(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPool failed: %v", err)
	}
	t.Cleanup(pool.Close)
	return dsn, pool
}

func startEphemeralValkey(t *testing.T, policy string, appendOnly bool) (string, *redis.Client) {
	t.Helper()

	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server is required for real Valkey tests: %v", err)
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

	cmd := exec.Command(bin, args...)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start valkey-server (%s): %v", policy, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	rawURL := "redis://" + addr + "/0"
	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = client.Close() })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		err := client.Ping(ctx).Err()
		cancel()
		if err == nil {
			if err := queue.VerifyValkeyPolicy(context.Background(), client, policy); err != nil {
				t.Fatalf("valkey policy verification failed for %s: %v", policy, err)
			}
			return rawURL, client
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("valkey-server (%s) on %s did not become ready in time", policy, addr)
	return "", nil
}

func testMasterKEK(t *testing.T) []byte {
	t.Helper()
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatalf("generate test KEK: %v", err)
	}
	return kek
}

func strPtr(s string) *string { return &s }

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
		t.Fatalf("marshal login body: %v", err)
	}
	resp, err := http.Post(baseURL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /api/v1/auth/login: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login %s failed: status=%d body=%s", email, resp.StatusCode, string(raw))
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
		t.Fatalf("decode login response: %v body=%s", err, string(raw))
	}
	if parsed.CSRFToken == "" || parsed.User.ID == "" {
		t.Fatalf("login response missing user id or csrf_token: %s", string(raw))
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
			t.Fatalf("marshal request payload: %v", err)
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		t.Fatalf("build request %s %s: %v", method, url, err)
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

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body %s %s: %v", method, url, err)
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

func TestBuildAppFailFastValkeyPolicies(t *testing.T) {
	pgDSN, _ := startEphemeralPostgres(t)
	lruURL1, _ := startEphemeralValkey(t, queue.PolicyAllKeysLRU, false)
	lruURL2, _ := startEphemeralValkey(t, queue.PolicyAllKeysLRU, false)
	noevictURL1, _ := startEphemeralValkey(t, queue.PolicyNoEviction, true)
	noevictURL2, _ := startEphemeralValkey(t, queue.PolicyNoEviction, true)
	kek := testMasterKEK(t)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	t.Run("RejectsSameRedisEndpoint", func(t *testing.T) {
		sameURLDifferentDB := strings.TrimSuffix(lruURL1, "/0") + "/1"
		app, err := BuildApp(ctx, config.Config{
			DatabaseURL:   pgDSN,
			CacheRedisURL: lruURL1,
			QueueRedisURL: sameURLDifferentDB,
			MasterKEK:     kek,
		})
		if err == nil {
			_ = app.Close(ctx)
			t.Fatal("expected BuildApp to fail when CACHE_REDIS_URL and QUEUE_REDIS_URL share the same server")
		}
	})

	t.Run("RejectsCacheRedisWithNoEvictionPolicy", func(t *testing.T) {
		app, err := BuildApp(ctx, config.Config{
			DatabaseURL:   pgDSN,
			CacheRedisURL: noevictURL1,
			QueueRedisURL: noevictURL2,
			MasterKEK:     kek,
		})
		if err == nil {
			_ = app.Close(ctx)
			t.Fatal("expected BuildApp to fail fast when CACHE_REDIS_URL uses noeviction policy")
		}
		if !strings.Contains(err.Error(), "allkeys-lru") {
			t.Fatalf("expected allkeys-lru mismatch error, got: %v", err)
		}
	})

	t.Run("RejectsQueueRedisWithAllKeysLRUPolicy", func(t *testing.T) {
		app, err := BuildApp(ctx, config.Config{
			DatabaseURL:   pgDSN,
			CacheRedisURL: lruURL1,
			QueueRedisURL: lruURL2,
			MasterKEK:     kek,
		})
		if err == nil {
			_ = app.Close(ctx)
			t.Fatal("expected BuildApp to fail fast when QUEUE_REDIS_URL uses allkeys-lru policy")
		}
		if !strings.Contains(err.Error(), "noeviction") {
			t.Fatalf("expected noeviction mismatch error, got: %v", err)
		}
	})

	t.Run("RejectsSwappedCacheAndQueueValkey", func(t *testing.T) {
		app, err := BuildApp(ctx, config.Config{
			DatabaseURL:   pgDSN,
			CacheRedisURL: noevictURL1,
			QueueRedisURL: lruURL1,
			MasterKEK:     kek,
		})
		if err == nil {
			_ = app.Close(ctx)
			t.Fatal("expected BuildApp to fail fast when Cache and Queue Valkey URLs are swapped")
		}
	})

	t.Run("RejectsInvalidMasterKEK", func(t *testing.T) {
		app, err := BuildApp(ctx, config.Config{
			DatabaseURL:   pgDSN,
			CacheRedisURL: lruURL1,
			QueueRedisURL: noevictURL1,
			MasterKEK:     []byte("too-short"),
		})
		if err == nil {
			_ = app.Close(ctx)
			t.Fatal("expected BuildApp to fail fast with invalid MasterKEK length")
		}
	})
}

func TestModularMonolithEndToEndTwoReplicas(t *testing.T) {
	pgDSN, pgPool := startEphemeralPostgres(t)
	cacheURL, cacheClient := startEphemeralValkey(t, queue.PolicyAllKeysLRU, false)
	queueURL, queueClient := startEphemeralValkey(t, queue.PolicyNoEviction, true)
	kek := testMasterKEK(t)

	const (
		adminEmail    = "bootstrap-admin@panel.test"
		adminPassword = "BootstrapAdminPassword!2026"
	)
	t.Setenv("BOOTSTRAP_ADMIN_EMAIL", adminEmail)
	t.Setenv("BOOTSTRAP_ADMIN_PASSWORD", adminPassword)

	cfg := config.Config{
		ListenAddr:          "127.0.0.1:0",
		DatabaseURL:         pgDSN,
		CacheRedisURL:       cacheURL,
		QueueRedisURL:       queueURL,
		MasterKEK:           kek,
		SessionCookieSecure: false,
	}

	buildCtx, cancelBuild := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelBuild()

	replicaA, err := BuildApp(buildCtx, cfg)
	if err != nil {
		t.Fatalf("BuildApp(Replica A): %v", err)
	}
	t.Cleanup(func() { _ = replicaA.Close(context.Background()) })

	// Boot Replica B against the same PG + Dual Valkey to verify idempotent migrations & bootstrap admin.
	replicaB, err := BuildApp(buildCtx, cfg)
	if err != nil {
		t.Fatalf("BuildApp(Replica B): %v", err)
	}
	t.Cleanup(func() { _ = replicaB.Close(context.Background()) })

	if replicaA.InstanceID() == "" || replicaB.InstanceID() == "" {
		t.Fatalf("expected non-empty InstanceIDs, got A=%q B=%q", replicaA.InstanceID(), replicaB.InstanceID())
	}
	if replicaA.InstanceID() == replicaB.InstanceID() {
		t.Fatalf("expected distinct InstanceIDs across replicas, both got %q", replicaA.InstanceID())
	}

	srvA := httptest.NewServer(replicaA.Handler())
	t.Cleanup(srvA.Close)
	srvB := httptest.NewServer(replicaB.Handler())
	t.Cleanup(srvB.Close)

	// 1. Verify /healthz and /readyz emit strict no-store headers and verify PG + both Valkey policies.
	for name, baseURL := range map[string]string{"ReplicaA": srvA.URL, "ReplicaB": srvB.URL} {
		resp, body := doJSONRequest(t, http.MethodGet, baseURL+"/healthz", nil, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s /healthz status=%d body=%s", name, resp.StatusCode, string(body))
		}
		assertNoStoreHeaders(t, resp, name+" /healthz")

		resp, body = doJSONRequest(t, http.MethodGet, baseURL+"/readyz", nil, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s /readyz status=%d body=%s", name, resp.StatusCode, string(body))
		}
		assertNoStoreHeaders(t, resp, name+" /readyz")
	}

	// 2. Authenticate bootstrap admin on Replica A, verify stateless session & no-store on Replica B.
	adminSess := mustLogin(t, srvA.URL, adminEmail, adminPassword)

	resp, body := doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/auth/session", &adminSess, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/session on Replica B: status=%d body=%s", resp.StatusCode, string(body))
	}
	assertNoStoreHeaders(t, resp, "GET /api/v1/auth/session")

	// Verify CSRF enforcement on cookie-authenticated mutations.
	reqNoCSRF, err := http.NewRequest(http.MethodPost, srvA.URL+"/api/v1/zones", strings.NewReader(`{"slug":"no-csrf","name":"No CSRF"}`))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	reqNoCSRF.Header.Set("Content-Type", "application/json")
	reqNoCSRF.AddCookie(adminSess.cookie)
	respNoCSRF, err := http.DefaultClient.Do(reqNoCSRF)
	if err != nil {
		t.Fatalf("POST without CSRF: %v", err)
	}
	_ = respNoCSRF.Body.Close()
	if respNoCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for cookie mutation missing X-CSRF-Token, got %d", respNoCSRF.StatusCode)
	}

	// Mint Bearer API token for bootstrap admin and verify cross-replica auth.
	resp, body = doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/auth/tokens", &adminSess, "", map[string]any{
		"name":   "e2e-admin-token",
		"scopes": []string{"*"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/auth/tokens: status=%d body=%s", resp.StatusCode, string(body))
	}
	assertNoStoreHeaders(t, resp, "POST /api/v1/auth/tokens")
	var tokenResp struct {
		RawToken string `json:"raw_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil || tokenResp.RawToken == "" {
		t.Fatalf("decode api token response: err=%v body=%s", err, string(body))
	}

	// 3. Create Zone Z1 + Subzones S1 and S2 + enroll online node.
	resp, body = doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/zones", nil, tokenResp.RawToken, tenancy.CreateZoneRequest{
		Slug:           "acme-zone",
		Name:           "Acme Production Zone",
		AllowedDomains: []string{"acme.example", "*.acme.example"},
		Quota: tenancy.Quota{
			MaxApps:       20,
			CPUMillicores: 8000,
			MemoryMB:      16384,
			DiskGB:        200,
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/zones: status=%d body=%s", resp.StatusCode, string(body))
	}
	var zone1 tenancy.Zone
	if err := json.Unmarshal(body, &zone1); err != nil {
		t.Fatalf("decode zone1: %v", err)
	}

	resp, body = doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/zones/"+zone1.ID+"/subzones", nil, tokenResp.RawToken, tenancy.CreateSubzoneRequest{
		Slug:           "payments",
		Name:           "Payments Subzone",
		AllowedDomains: []string{"*.pay.acme.example"},
		Quota: tenancy.Quota{
			MaxApps:       5,
			CPUMillicores: 2000,
			MemoryMB:      4096,
			DiskGB:        50,
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST subzone S1: status=%d body=%s", resp.StatusCode, string(body))
	}
	var sub1 tenancy.Subzone
	if err := json.Unmarshal(body, &sub1); err != nil {
		t.Fatalf("decode sub1: %v", err)
	}

	resp, body = doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/zones/"+zone1.ID+"/subzones", nil, tokenResp.RawToken, tenancy.CreateSubzoneRequest{
		Slug:           "shop",
		Name:           "Shop Subzone",
		AllowedDomains: []string{"*.shop.acme.example"},
		Quota: tenancy.Quota{
			MaxApps:       5,
			CPUMillicores: 2000,
			MemoryMB:      4096,
			DiskGB:        50,
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST subzone S2: status=%d body=%s", resp.StatusCode, string(body))
	}
	var sub2 tenancy.Subzone
	if err := json.Unmarshal(body, &sub2); err != nil {
		t.Fatalf("decode sub2: %v", err)
	}

	resp, body = doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/nodes", nil, tokenResp.RawToken, nodes.EnrollNodeRequest{
		Name:    "node-eu-1",
		Address: "unix:///run/hosting-panel/agent.sock",
		Role:    nodes.RoleBoth,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/nodes: status=%d body=%s", resp.StatusCode, string(body))
	}
	var bundle nodes.EnrollmentBundle
	if err := json.Unmarshal(body, &bundle); err != nil {
		t.Fatalf("decode node enrollment bundle: %v", err)
	}
	nodeID := bundle.Node.ID

	resp, body = doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/nodes/"+nodeID+"/heartbeat", nil, tokenResp.RawToken, nodes.HeartbeatRequest{
		Status: nodes.StatusOnline,
		OSInfo: nodes.OSInfo{
			Hostname:      "node-eu-1",
			OSID:          "ubuntu",
			OSVersionID:   "24.04",
			Arch:          "amd64",
			CgroupVersion: 2,
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/nodes/{id}/heartbeat: status=%d body=%s", resp.StatusCode, string(body))
	}

	// 4. Create scoped applications: direct Zone app, Subzone S1 app, and Subzone S2 app.
	createApp := func(req applications.CreateAppRequest) applications.AppSpec {
		resp, body := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps", nil, tokenResp.RawToken, req)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("POST /api/v1/apps (%s): status=%d body=%s", req.Slug, resp.StatusCode, string(body))
		}
		var spec applications.AppSpec
		if err := json.Unmarshal(body, &spec); err != nil {
			t.Fatalf("decode app spec: %v", err)
		}
		return spec
	}

	appDirect := createApp(applications.CreateAppRequest{
		Name:           "Acme Root App",
		Slug:           "acme-root",
		ZoneID:         zone1.ID,
		TargetNodeID:   nodeID,
		ProviderID:     "nodejs",
		RuntimeVersion: "22.14.0",
		Port:           10010,
		PrimaryDomain:  "root.acme.example",
		Resources:      applications.ResourceLimits{CPUMillicores: 500, MemoryMB: 512, DiskGB: 5, TasksMax: 128},
	})
	appSub1 := createApp(applications.CreateAppRequest{
		Name:           "Payments API",
		Slug:           "payments-api",
		ZoneID:         zone1.ID,
		SubzoneID:      strPtr(sub1.ID),
		TargetNodeID:   nodeID,
		ProviderID:     "go",
		RuntimeVersion: "1.24.0",
		Port:           10020,
		PrimaryDomain:  "api.pay.acme.example",
		Resources:      applications.ResourceLimits{CPUMillicores: 500, MemoryMB: 512, DiskGB: 5, TasksMax: 128},
	})
	appSub2 := createApp(applications.CreateAppRequest{
		Name:           "Shop API",
		Slug:           "shop-api",
		ZoneID:         zone1.ID,
		SubzoneID:      strPtr(sub2.ID),
		TargetNodeID:   nodeID,
		ProviderID:     "python",
		RuntimeVersion: "3.13.0",
		Port:           10030,
		PrimaryDomain:  "api.shop.acme.example",
		Resources:      applications.ResourceLimits{CPUMillicores: 500, MemoryMB: 512, DiskGB: 5, TasksMax: 128},
	})

	// 5. Create scoped users and grant 4-scope role bindings via HTTP.
	ctx := context.Background()
	createScopedUser := func(email, password string) identity.User {
		u, err := replicaA.Identity().CreateUser(ctx, identity.CreateUserInput{
			Email:       email,
			DisplayName: email,
			Password:    password,
		})
		if err != nil {
			t.Fatalf("CreateUser(%s): %v", email, err)
		}
		return u
	}

	userZoneOnly := createScopedUser("zone-only@acme.example", "ZoneOnlyPass!123")
	userSub1Only := createScopedUser("sub1-only@acme.example", "Sub1OnlyPass!123")
	userCascadeViewer := createScopedUser("cascade-viewer@acme.example", "CascadeViewer!123")
	userGlobalAuditor := createScopedUser("auditor@panel.test", "GlobalAuditor!123")

	grantBinding := func(req tenancy.CreateRoleBindingRequest) tenancy.RoleBinding {
		resp, body := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/role-bindings", nil, tokenResp.RawToken, req)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("POST /api/v1/role-bindings: status=%d body=%s", resp.StatusCode, string(body))
		}
		var b tenancy.RoleBinding
		if err := json.Unmarshal(body, &b); err != nil {
			t.Fatalf("decode role binding: %v", err)
		}
		return b
	}

	grantBinding(tenancy.CreateRoleBindingRequest{
		UserID:    userZoneOnly.ID,
		ScopeType: tenancy.ScopeZoneOnly,
		ZoneID:    strPtr(zone1.ID),
		Role:      tenancy.RoleOperator,
	})
	sub1Binding := grantBinding(tenancy.CreateRoleBindingRequest{
		UserID:    userSub1Only.ID,
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(zone1.ID),
		SubzoneID: strPtr(sub1.ID),
		Role:      tenancy.RoleOperator,
	})
	grantBinding(tenancy.CreateRoleBindingRequest{
		UserID:    userCascadeViewer.ID,
		ScopeType: tenancy.ScopeZoneCascade,
		ZoneID:    strPtr(zone1.ID),
		Role:      tenancy.RoleViewer,
	})
	grantBinding(tenancy.CreateRoleBindingRequest{
		UserID:    userGlobalAuditor.ID,
		ScopeType: tenancy.ScopeGlobal,
		Role:      tenancy.RoleGlobalAuditor,
	})

	sessZoneOnly := mustLogin(t, srvA.URL, userZoneOnly.Email, "ZoneOnlyPass!123")
	sessSub1Only := mustLogin(t, srvB.URL, userSub1Only.Email, "Sub1OnlyPass!123")
	sessCascadeViewer := mustLogin(t, srvA.URL, userCascadeViewer.Email, "CascadeViewer!123")
	sessGlobalAuditor := mustLogin(t, srvB.URL, userGlobalAuditor.Email, "GlobalAuditor!123")

	// 6. Verify Identity Audit Authorizer (global_admin & global_auditor read global audit logs; scoped user cannot).
	resp, body = doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/audit?actor_user_id="+userZoneOnly.ID, &adminSess, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("global_admin GET /api/v1/audit?actor_user_id=...: status=%d body=%s", resp.StatusCode, string(body))
	}
	assertNoStoreHeaders(t, resp, "GET /api/v1/audit (global_admin)")

	resp, body = doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/audit?actor_user_id="+userZoneOnly.ID, &sessGlobalAuditor, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("global_auditor GET /api/v1/audit?actor_user_id=...: status=%d body=%s", resp.StatusCode, string(body))
	}
	assertNoStoreHeaders(t, resp, "GET /api/v1/audit (global_auditor)")

	resp, _ = doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/"+appDirect.ID+"/deploy", &sessGlobalAuditor, "", workflows.DeployRequest{
		IdempotencyKey: "auditor-forbidden-deploy",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected global_auditor deploy mutation to return 403 Forbidden, got %d", resp.StatusCode)
	}

	resp, _ = doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/audit?actor_user_id="+adminSess.userID, &sessZoneOnly, "", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected scoped user reading admin audit logs to get 403 Forbidden, got %d", resp.StatusCode)
	}

	// 7. Verify 4-scope RBAC isolation & fail-closed 404 on cross-scope IDOR.
	t.Run("FourScopeRBACAnd404IDOR", func(t *testing.T) {
		// zone_only sees direct Zone app, gets 404 on child Subzones S1 & S2.
		resp, body := doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appDirect.ID, &sessZoneOnly, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("zone_only GET direct app: status=%d body=%s", resp.StatusCode, string(body))
		}
		resp, _ = doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appSub1.ID, &sessZoneOnly, "", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("zone_only GET subzone S1 app MUST return 404 IDOR, got %d", resp.StatusCode)
		}
		resp, _ = doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appSub2.ID, &sessZoneOnly, "", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("zone_only GET subzone S2 app MUST return 404 IDOR, got %d", resp.StatusCode)
		}
		resp, body = doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps", &sessZoneOnly, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("zone_only list apps: status=%d body=%s", resp.StatusCode, string(body))
		}
		var zApps []applications.AppSpec
		if err := json.Unmarshal(body, &zApps); err != nil || len(zApps) != 1 || zApps[0].ID != appDirect.ID {
			t.Fatalf("zone_only expected only [appDirect], got err=%v apps=%+v", err, zApps)
		}

		// subzone_only(S1) sees appSub1, gets 404 on direct Zone app, sibling Subzone S2 app, and parent Zone settings.
		resp, body = doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appSub1.ID, &sessSub1Only, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("subzone_only GET S1 app: status=%d body=%s", resp.StatusCode, string(body))
		}
		resp, _ = doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appDirect.ID, &sessSub1Only, "", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("subzone_only GET parent direct Zone app MUST return 404 IDOR, got %d", resp.StatusCode)
		}
		resp, _ = doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appSub2.ID, &sessSub1Only, "", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("subzone_only GET sibling Subzone S2 app MUST return 404 IDOR, got %d", resp.StatusCode)
		}
		resp, _ = doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/zones/"+zone1.ID, &sessSub1Only, "", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("subzone_only GET parent Zone MUST return 404 IDOR, got %d", resp.StatusCode)
		}

		// zone_cascade(viewer) sees all 3 apps, but gets 403 on secrets read and deploy.
		resp, body = doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/apps", &sessCascadeViewer, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("zone_cascade viewer list apps: status=%d body=%s", resp.StatusCode, string(body))
		}
		var cApps []applications.AppSpec
		if err := json.Unmarshal(body, &cApps); err != nil || len(cApps) != 3 {
			t.Fatalf("zone_cascade viewer expected 3 apps, got err=%v count=%d", err, len(cApps))
		}
		resp, _ = doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/apps/"+appSub1.ID+"/secrets", &sessCascadeViewer, "", nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("zone_cascade viewer GET secrets expected 403 Forbidden, got %d", resp.StatusCode)
		}
		assertNoStoreHeaders(t, resp, "GET /api/v1/apps/{id}/secrets (403)")
	})

	// 8. Verify encrypted secrets at rest + strict Cache-Control: no-store, max-age=0 on /api/v1/apps/{id}/secrets.
	t.Run("EncryptedSecretsAndStrictNoStore", func(t *testing.T) {
		const secretPlaintext = "sk_live_very_secret_payment_key_999"
		resp, body := doJSONRequest(t, http.MethodPut, srvA.URL+"/api/v1/apps/"+appSub1.ID+"/secrets", &sessSub1Only, "", map[string]string{
			"PAYMENT_API_KEY": secretPlaintext,
		})
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("PUT secrets: status=%d body=%s", resp.StatusCode, string(body))
		}
		assertNoStoreHeaders(t, resp, "PUT /api/v1/apps/{id}/secrets")

		// Verify raw PostgreSQL ciphertext does not contain plaintext.
		var rawCiphertext []byte
		if err := pgPool.QueryRow(ctx, `SELECT ciphertext FROM apps_secrets WHERE app_id = $1 AND key_name = 'PAYMENT_API_KEY'`, appSub1.ID).Scan(&rawCiphertext); err != nil {
			t.Fatalf("query apps_secrets ciphertext: %v", err)
		}
		if len(rawCiphertext) == 0 || bytes.Contains(rawCiphertext, []byte(secretPlaintext)) {
			t.Fatalf("expected AES-256-GCM ciphertext in apps_secrets, found plaintext or empty")
		}

		// Masked list never exposes plaintext.
		resp, body = doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appSub1.ID+"/secrets/masked", &sessSub1Only, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET masked secrets: status=%d body=%s", resp.StatusCode, string(body))
		}
		if strings.Contains(string(body), secretPlaintext) || !strings.Contains(string(body), applications.MaskedSecretValue) {
			t.Fatalf("masked secrets response invalid: %s", string(body))
		}

		// Decrypted secrets endpoint emits strict no-store and returns plaintext to authorized operator.
		resp, body = doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appSub1.ID+"/secrets", &sessSub1Only, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET decrypted secrets: status=%d body=%s", resp.StatusCode, string(body))
		}
		assertNoStoreHeaders(t, resp, "GET /api/v1/apps/{id}/secrets")
		var decrypted map[string]string
		if err := json.Unmarshal(body, &decrypted); err != nil || decrypted["PAYMENT_API_KEY"] != secretPlaintext {
			t.Fatalf("unexpected decrypted secrets: err=%v body=%s", err, string(body))
		}

		// Cross-scope IDOR on secrets returns 404 AND still sets no-store headers.
		resp, _ = doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appSub1.ID+"/secrets", &sessZoneOnly, "", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 on cross-scope GET secrets, got %d", resp.StatusCode)
		}
		assertNoStoreHeaders(t, resp, "GET /api/v1/apps/{id}/secrets (404 IDOR)")
	})

	// 9. Verify cross-replica Pub/Sub L1 cache invalidation when a role binding is revoked on Replica A.
	t.Run("CrossReplicaPubSubL1GrantRevocation", func(t *testing.T) {
		// Warm Replica B's L1 cache for userSub1Only (L1 TTL is 30s).
		resp, body := doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appSub1.ID, &sessSub1Only, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("warm Replica B L1 grant cache: status=%d body=%s", resp.StatusCode, string(body))
		}

		grantsKey := tenancy.GrantsCacheKey(userSub1Only.ID)
		exists, err := cacheClient.Exists(ctx, grantsKey).Result()
		if err != nil || exists != 1 {
			t.Fatalf("expected L2 Cache Valkey key %q to exist before revocation, exists=%d err=%v", grantsKey, exists, err)
		}

		beforeRemoteInv := replicaB.invalidator.RemoteInvalidationsCount()

		// Revoke userSub1Only's role binding on Replica A!
		resp, body = doJSONRequest(t, http.MethodDelete, srvA.URL+"/api/v1/role-bindings/"+sub1Binding.ID, nil, tokenResp.RawToken, nil)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("DELETE /api/v1/role-bindings/%s on Replica A: status=%d body=%s", sub1Binding.ID, resp.StatusCode, string(body))
		}

		// Wait briefly for Valkey Pub/Sub broadcast to arrive on Replica B (far below 30s L1 TTL).
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if replicaB.invalidator.RemoteInvalidationsCount() > beforeRemoteInv {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if replicaB.invalidator.RemoteInvalidationsCount() <= beforeRemoteInv {
			t.Fatalf("Replica B did not receive remote Pub/Sub L1 invalidation broadcast within timeout")
		}

		// Replica B must IMMEDIATELY enforce revocation (404 Not Found) without waiting for 30s L1 TTL.
		resp, body = doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appSub1.ID, &sessSub1Only, "", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected Replica B to immediately return 404 after cross-replica role revocation, got status=%d body=%s", resp.StatusCode, string(body))
		}
	})

	// 10. Verify all 7 providers registered at startup + L1-only catalog (DisableL2: true) + applications.Service.CountDependentApps wiring + preflight.
	t.Run("RuntimesL1OnlyCatalogUsageCounterAndPreflight", func(t *testing.T) {
		if got := len(replicaA.RuntimeRegistry().All()); got != 7 {
			t.Fatalf("expected all 7 runtime providers registered at startup, got %d", got)
		}

		resp, body := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/runtimes/matrix", nil, tokenResp.RawToken, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/runtimes/matrix: status=%d body=%s", resp.StatusCode, string(body))
		}
		for _, pid := range []string{"static", "proxy", "go", "dotnet", "nodejs", "python", "php"} {
			if !strings.Contains(string(body), `"provider_id":"`+pid+`"`) {
				t.Fatalf("expected %s matrix entry in response, got %s", pid, string(body))
			}
		}
		exists, err := cacheClient.Exists(ctx, runtimes.MatrixCacheKey).Result()
		if err != nil {
			t.Fatalf("check L2 key %s: %v", runtimes.MatrixCacheKey, err)
		}
		if exists != 0 {
			t.Fatalf("expected %s to remain strictly L1-only (0 L2 Valkey entries), found exists=%d", runtimes.MatrixCacheKey, exists)
		}

		// Verify DELETE /api/v1/nodes/{nodeId}/runtimes fails closed with 409 Conflict (ErrRuntimeInUse)
		// via runtimes.Service -> deferredRuntimeUsageCounter -> applications.Service.CountDependentApps.
		resp, body = doJSONRequest(t, http.MethodDelete, srvA.URL+"/api/v1/nodes/"+nodeID+"/runtimes?provider_id=nodejs&version=22.14.0", nil, tokenResp.RawToken, nil)
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("expected 409 Conflict blocking uninstall of in-use runtime, got status=%d body=%s", resp.StatusCode, string(body))
		}
		if !strings.Contains(string(body), appDirect.ID) {
			t.Fatalf("expected blocking app ID %s in runtime-in-use error body, got %s", appDirect.ID, string(body))
		}

		// Verify POST /api/v1/apps/preflight exercises tenancy + nodes + runtimes + quota adapters end-to-end.
		resp, body = doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/preflight", &sessZoneOnly, "", applications.PreflightRequest{
			ZoneID:        zone1.ID,
			TargetNodeID:  nodeID,
			ProviderID:    "static",
			PrimaryDomain: "docs.acme.example",
			Quota:         applications.QuotaRequest{Apps: 1, CPUMillicores: 250, MemoryMB: 128, DiskGB: 1},
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/v1/apps/preflight (valid): status=%d body=%s", resp.StatusCode, string(body))
		}
		var report applications.PreflightReport
		if err := json.Unmarshal(body, &report); err != nil || !report.Ready {
			t.Fatalf("expected Ready=true preflight report, got err=%v report=%+v", err, report)
		}

		resp, body = doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/preflight", &sessZoneOnly, "", applications.PreflightRequest{
			ZoneID:        zone1.ID,
			TargetNodeID:  nodeID,
			ProviderID:    "static",
			PrimaryDomain: "evil.other-tenant.example",
			Quota:         applications.QuotaRequest{Apps: 1, CPUMillicores: 250, MemoryMB: 128, DiskGB: 1},
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/v1/apps/preflight (bad domain): status=%d body=%s", resp.StatusCode, string(body))
		}
		var badReport applications.PreflightReport
		if err := json.Unmarshal(body, &badReport); err != nil || badReport.Ready {
			t.Fatalf("expected Ready=false for out-of-scope domain, got err=%v report=%+v", err, badReport)
		}
	})

	// 11. Verify POST /api/v1/apps/{id}/deploy writes durably to orchestrator_workflows + panel:workflows:v1 stream post-commit.
	t.Run("DeployWritesPostgresAndQueueStreamPostCommit", func(t *testing.T) {
		const idemKey = "deploy-e2e-direct-001"
		resp, body := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/"+appDirect.ID+"/deploy", &sessZoneOnly, "", workflows.DeployRequest{
			IdempotencyKey: idemKey,
			GitRef:         "main",
			CommitSHA:      "deadbeef1234",
		})
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("POST /api/v1/apps/%s/deploy: status=%d body=%s", appDirect.ID, resp.StatusCode, string(body))
		}
		assertNoStoreHeaders(t, resp, "POST /api/v1/apps/{id}/deploy")

		var wf workflows.Workflow
		if err := json.Unmarshal(body, &wf); err != nil {
			t.Fatalf("decode deploy workflow response: %v body=%s", err, string(body))
		}
		if wf.ID == "" || wf.Kind != workflows.KindDeployApp || wf.AppID != appDirect.ID || wf.IdempotencyKey != idemKey {
			t.Fatalf("unexpected deploy workflow response: %+v", wf)
		}

		// Verify durable row in PostgreSQL orchestrator_workflows.
		var dbType, dbAppID, dbStatus string
		if err := pgPool.QueryRow(ctx,
			`SELECT workflow_type, app_id, status FROM orchestrator_workflows WHERE id = $1 AND idempotency_key = $2`,
			wf.ID, idemKey,
		).Scan(&dbType, &dbAppID, &dbStatus); err != nil {
			t.Fatalf("query orchestrator_workflows: %v", err)
		}
		if dbType != string(workflows.KindDeployApp) || dbAppID != appDirect.ID || dbStatus != "pending" {
			t.Fatalf("unexpected orchestrator_workflows row: type=%q app_id=%q status=%q", dbType, dbAppID, dbStatus)
		}

		// Verify durable stream entry on Queue Valkey panel:workflows:v1 (and NOT on Cache Valkey!).
		msgs, err := queueClient.XRange(ctx, workflows.WorkflowStreamName, "-", "+").Result()
		if err != nil {
			t.Fatalf("XRANGE %s on Queue Valkey: %v", workflows.WorkflowStreamName, err)
		}
		if len(msgs) != 1 {
			t.Fatalf("expected exactly 1 message on %s, got %d", workflows.WorkflowStreamName, len(msgs))
		}
		rawPayload, ok := msgs[0].Values["payload"].(string)
		if !ok || rawPayload == "" {
			t.Fatalf("expected payload field in stream message, got %+v", msgs[0].Values)
		}
		var env workflows.WorkflowEnvelope
		if err := json.Unmarshal([]byte(rawPayload), &env); err != nil {
			t.Fatalf("unmarshal WorkflowEnvelope: %v payload=%s", err, rawPayload)
		}
		if env.WorkflowID != wf.ID || env.Kind != workflows.KindDeployApp || env.AppID != appDirect.ID || env.ZoneID != zone1.ID {
			t.Fatalf("unexpected WorkflowEnvelope: %+v", env)
		}

		// Verify Cache Valkey has 0 entries in panel:workflows:v1 (strict dual-Valkey isolation!).
		cacheStreamLen, err := cacheClient.XLen(ctx, workflows.WorkflowStreamName).Result()
		if err != nil {
			t.Fatalf("XLEN on Cache Valkey: %v", err)
		}
		if cacheStreamLen != 0 {
			t.Fatalf("expected 0 workflow stream entries on Cache Valkey, got %d", cacheStreamLen)
		}

		// Idempotent replay returns same workflow ID and must NOT append a duplicate stream entry.
		respReplay, bodyReplay := doJSONRequest(t, http.MethodPost, srvB.URL+"/api/v1/apps/"+appDirect.ID+"/deploy", &sessZoneOnly, "", workflows.DeployRequest{
			IdempotencyKey: idemKey,
			GitRef:         "main",
			CommitSHA:      "deadbeef1234",
		})
		if respReplay.StatusCode != http.StatusAccepted {
			t.Fatalf("idempotent deploy replay: status=%d body=%s", respReplay.StatusCode, string(bodyReplay))
		}
		var wfReplay workflows.Workflow
		if err := json.Unmarshal(bodyReplay, &wfReplay); err != nil || wfReplay.ID != wf.ID {
			t.Fatalf("expected identical workflow ID %q on replay, got %+v err=%v", wf.ID, wfReplay, err)
		}
		msgsAfter, err := queueClient.XRange(ctx, workflows.WorkflowStreamName, "-", "+").Result()
		if err != nil || len(msgsAfter) != 1 {
			t.Fatalf("expected still 1 stream entry after idempotent replay, got %d err=%v", len(msgsAfter), err)
		}

		// GET /api/v1/workflows/{id} on Replica B succeeds for authorized zone_only user and 404s for revoked sub1 user.
		resp, body = doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/workflows/"+wf.ID, &sessZoneOnly, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/workflows/%s: status=%d body=%s", wf.ID, resp.StatusCode, string(body))
		}
		assertNoStoreHeaders(t, resp, "GET /api/v1/workflows/{id}")

		resp, _ = doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/workflows/"+wf.ID, &sessSub1Only, "", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for unauthorized workflow lookup, got %d", resp.StatusCode)
		}
	})

	// 12. Verify Staging Clone & One-Click Promotion end-to-end across real Postgres + Valkey.
	t.Run("StagingCloneAndOneClickPromoteEndToEnd", func(t *testing.T) {
		// Fail-closed 404 when out-of-scope user attempts to clone direct zone app.
		resp404, _ := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/"+appDirect.ID+"/staging/clone", &sessSub1Only, "", applications.CloneToStagingRequest{
			Slug:          "unauth-clone",
			PrimaryDomain: "unauth-stg.acme.example",
		})
		if resp404.StatusCode != http.StatusNotFound {
			t.Fatalf("out-of-scope staging clone expected 404, got %d", resp404.StatusCode)
		}

		// Authorized zone_only user clones appDirect into isolated staging app with fresh secrets.
		respClone, cloneBody := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/"+appDirect.ID+"/staging/clone", &sessZoneOnly, "", applications.CloneToStagingRequest{
			Slug:          "api-direct-staging",
			PrimaryDomain: "staging-api.acme.example",
			Port:          18105,
			CloneSecrets:  true,
			Secrets: map[string]string{
				"STAGING_ONLY": "true",
			},
		})
		if respClone.StatusCode != http.StatusCreated {
			t.Fatalf("POST staging/clone expected 201, got %d: %s", respClone.StatusCode, string(cloneBody))
		}
		assertNoStoreHeaders(t, respClone, "POST /api/v1/apps/{id}/staging/clone")

		var stagingApp applications.AppSpec
		if err := json.Unmarshal(cloneBody, &stagingApp); err != nil {
			t.Fatalf("decode staging app: %v", err)
		}
		if stagingApp.StagingOfAppID == nil || *stagingApp.StagingOfAppID != appDirect.ID {
			t.Fatalf("expected StagingOfAppID=%q, got %v", appDirect.ID, stagingApp.StagingOfAppID)
		}

		// Promoting a non-staging app fails closed with 404.
		respNotStg, _ := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/"+appDirect.ID+"/staging/promote", &sessZoneOnly, "", workflows.StagingPromoteRequest{
			IdempotencyKey: "promote-non-staging",
			CommitSHA:      "abc123",
		})
		if respNotStg.StatusCode != http.StatusNotFound {
			t.Fatalf("promoting non-staging app expected 404, got %d", respNotStg.StatusCode)
		}

		// Seed a verified active release for stagingApp in deployments_releases.
		if _, err := pgPool.Exec(ctx, `
			INSERT INTO deployments_releases (
				id, app_id, version_seq, source_type, source_ref, artifact_key, artifact_sha256,
				status, is_active, irreversible_migration, created_by
			) VALUES (
				'rel_stg_verified_1', $1, 1, 'orchestrator', 'verified-stg-sha-999',
				'artifacts/staging/rel1.tar.gz', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
				'active', TRUE, FALSE, 'admin'
			)
		`, stagingApp.ID); err != nil {
			t.Fatalf("seed verified staging release: %v", err)
		}

		// Authorized one-click promote enqueues durable DEPLOY_APP for production appDirect!
		respPromote, promoteBody := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/"+stagingApp.ID+"/staging/promote", &sessZoneOnly, "", workflows.StagingPromoteRequest{
			IdempotencyKey: "promote-e2e-001",
		})
		if respPromote.StatusCode != http.StatusAccepted {
			t.Fatalf("POST staging/promote expected 202, got %d: %s", respPromote.StatusCode, string(promoteBody))
		}
		assertNoStoreHeaders(t, respPromote, "POST /api/v1/apps/{id}/staging/promote")

		var promotedWF workflows.Workflow
		if err := json.Unmarshal(promoteBody, &promotedWF); err != nil {
			t.Fatalf("decode promoted workflow: %v", err)
		}
		if promotedWF.Kind != workflows.KindDeployApp || promotedWF.AppID != appDirect.ID {
			t.Fatalf("expected promoted DEPLOY_APP targeting %s, got %+v", appDirect.ID, promotedWF)
		}
		var deployReq workflows.DeployRequest
		if err := json.Unmarshal(promotedWF.Payload, &deployReq); err != nil {
			t.Fatalf("decode promoted payload: %v", err)
		}
		if deployReq.CommitSHA != "verified-stg-sha-999" ||
			deployReq.ArtifactBlobID != "artifacts/staging/rel1.tar.gz" ||
			deployReq.PromotedFromAppID != stagingApp.ID ||
			deployReq.PromotedFromReleaseID != "rel_stg_verified_1" {
			t.Fatalf("unexpected promoted deploy payload: %+v", deployReq)
		}
	})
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

func TestMainRunStartupLogsAndGracefulShutdown(t *testing.T) {
	pgDSN, _ := startEphemeralPostgres(t)
	cacheURL, _ := startEphemeralValkey(t, queue.PolicyAllKeysLRU, false)
	queueURL, _ := startEphemeralValkey(t, queue.PolicyNoEviction, true)
	kekB64 := base64.StdEncoding.EncodeToString(testMasterKEK(t))

	env := map[string]string{
		"DATABASE_URL":          pgDSN,
		"CACHE_REDIS_URL":       cacheURL,
		"QUEUE_REDIS_URL":       queueURL,
		"MASTER_KEK":            kekB64,
		"LISTEN_ADDR":           "127.0.0.1:0",
		"SESSION_COOKIE_SECURE": "false",
	}

	var logBuf lockedBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, func(k string) string { return env[k] }, logger)
	}()

	var boundAddr string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		logs := logBuf.String()
		if idx := strings.Index(logs, "listening on "); idx >= 0 {
			rest := logs[idx+len("listening on "):]
			if end := strings.IndexAny(rest, "\" \n\r"); end > 0 {
				boundAddr = rest[:end]
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if boundAddr == "" {
		cancel()
		t.Fatalf("server did not log 'listening on <addr>'; logs=%s", logBuf.String())
	}

	resp, body := doJSONRequest(t, http.MethodGet, "http://"+boundAddr+"/readyz", nil, "", nil)
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("GET /readyz on live main server: status=%d body=%s", resp.StatusCode, string(body))
	}
	assertNoStoreHeaders(t, resp, "main GET /readyz")

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected clean graceful shutdown, got error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown")
	}
}

func assertProblemJSON(t *testing.T, resp *http.Response, body []byte, wantStatus int, label string) {
	t.Helper()
	if resp.StatusCode != wantStatus {
		t.Fatalf("%s: status=%d want %d body=%s", label, resp.StatusCode, wantStatus, string(body))
	}
	ct := resp.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "application/problem+json") {
		t.Fatalf("%s: expected Content-Type application/problem+json, got %q (body=%s)", label, ct, string(body))
	}
	var prob httpkit.ProblemDetail
	if err := json.Unmarshal(body, &prob); err != nil {
		t.Fatalf("%s: decode problem JSON: %v body=%s", label, err, string(body))
	}
	if prob.Status != wantStatus {
		t.Fatalf("%s: problem status=%d want %d", label, prob.Status, wantStatus)
	}
}

func TestSPAHandler(t *testing.T) {
	const (
		indexContent = "<!doctype html><html><body><div id=\"root\">SPA</div></body></html>"
		jsContent    = "console.log('panel-app');"
	)

	bundleFS := fstest.MapFS{
		".gitkeep":        &fstest.MapFile{Data: nil},
		"index.html":      &fstest.MapFile{Data: []byte(indexContent), ModTime: time.Unix(1700000000, 0)},
		"assets/app.js":   &fstest.MapFile{Data: []byte(jsContent), ModTime: time.Unix(1700000000, 0)},
		"assets/main.css": &fstest.MapFile{Data: []byte("body{margin:0}"), ModTime: time.Unix(1700000000, 0)},
		"favicon.ico":     &fstest.MapFile{Data: []byte("ICO"), ModTime: time.Unix(1700000000, 0)},
		"favicon.svg":     &fstest.MapFile{Data: []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"></svg>`), ModTime: time.Unix(1700000000, 0)},
	}

	h := NewSPAHandler(bundleFS)

	t.Run("HashedAssetsImmutable", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		resp := rec.Result()
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /assets/app.js: status=%d body=%s", resp.StatusCode, string(body))
		}
		if got := resp.Header.Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
			t.Fatalf("GET /assets/app.js Cache-Control=%q, want immutable", got)
		}
		if string(body) != jsContent {
			t.Fatalf("GET /assets/app.js body=%q, want %q", string(body), jsContent)
		}

		// Missing asset must return 404 no-store, NEVER index.html.
		reqMiss := httptest.NewRequest(http.MethodGet, "/assets/does-not-exist.js", nil)
		recMiss := httptest.NewRecorder()
		h.ServeHTTP(recMiss, reqMiss)
		respMiss := recMiss.Result()
		bodyMiss, _ := io.ReadAll(respMiss.Body)
		_ = respMiss.Body.Close()
		assertProblemJSON(t, respMiss, bodyMiss, http.StatusNotFound, "GET /assets/does-not-exist.js")
		assertNoStoreHeaders(t, respMiss, "GET /assets/does-not-exist.js")
	})

	t.Run("RootFaviconSVGServedWithSVGContentType", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/favicon.svg", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		resp := rec.Result()
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /favicon.svg: status=%d body=%s", resp.StatusCode, string(body))
		}
		if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "image/svg+xml") {
			t.Fatalf("GET /favicon.svg Content-Type=%q, want image/svg+xml", ct)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "public, max-age=300" {
			t.Fatalf("GET /favicon.svg Cache-Control=%q, want public, max-age=300", cc)
		}
		if !strings.Contains(string(body), "<svg") {
			t.Fatalf("GET /favicon.svg body=%q, want svg markup", string(body))
		}
	})

	t.Run("ClientSideRoutesFallbackToIndexWithNoStore", func(t *testing.T) {
		routes := []string{
			"/",
			"/index.html",
			"/wizard",
			"/apps/123",
			"/observability",
			"/runtimes",
			"/nodes",
			"/tenancy",
			"/login",
		}
		for _, p := range routes {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			resp := rec.Result()
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s: status=%d body=%s", p, resp.StatusCode, string(body))
			}
			assertNoStoreHeaders(t, resp, "GET "+p)
			if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
				t.Fatalf("GET %s: expected text/html Content-Type, got %q", p, ct)
			}
			if string(body) != indexContent {
				t.Fatalf("GET %s: expected index.html body, got %q", p, string(body))
			}
		}
	})

	t.Run("UnknownAPIRoutesReturn404JSONNeverIndexHTML", func(t *testing.T) {
		for _, p := range []string{"/api", "/api/unknown", "/api/v1/does-not-exist"} {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			resp := rec.Result()
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			assertProblemJSON(t, resp, body, http.StatusNotFound, "GET "+p)
			assertNoStoreHeaders(t, resp, "GET "+p)
			if strings.Contains(string(body), "<html") {
				t.Fatalf("GET %s must never return index.html, got %s", p, string(body))
			}
		}
	})

	t.Run("RejectsPathTraversalAndHiddenFiles", func(t *testing.T) {
		badRequests := []struct {
			name    string
			path    string
			rawPath string
		}{
			{name: "dotdot_in_assets", path: "/assets/../../etc/passwd"},
			{name: "encoded_dotdot", path: "/assets/../etc/passwd", rawPath: "/assets/%2e%2e/etc/passwd"},
			{name: "root_dotdot", path: "/.."},
			{name: "nul_byte", path: "/assets/app.js\x00.png"},
			{name: "encoded_nul", path: "/assets/app.js", rawPath: "/assets/app.js%00.png"},
			{name: "backslash", path: "/assets\\..\\secret"},
		}
		for _, tc := range badRequests {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.URL.Path = tc.path
			req.URL.RawPath = tc.rawPath
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			resp := rec.Result()
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			assertProblemJSON(t, resp, body, http.StatusBadRequest, tc.name)
			assertNoStoreHeaders(t, resp, tc.name)
			if strings.Contains(string(body), "<html") {
				t.Fatalf("%s must never serve index.html, got %s", tc.name, string(body))
			}
		}

		// .gitkeep placeholder must never be served as a static asset.
		reqKeep := httptest.NewRequest(http.MethodGet, "/.gitkeep", nil)
		recKeep := httptest.NewRecorder()
		h.ServeHTTP(recKeep, reqKeep)
		respKeep := recKeep.Result()
		bodyKeep, _ := io.ReadAll(respKeep.Body)
		_ = respKeep.Body.Close()
		assertProblemJSON(t, respKeep, bodyKeep, http.StatusNotFound, "GET /.gitkeep")
		assertNoStoreHeaders(t, respKeep, "GET /.gitkeep")
	})

	t.Run("MissingBundleReturns503NoStoreWithoutCrashing", func(t *testing.T) {
		for name, fsys := range map[string]fstest.MapFS{
			"gitkeep_only": {".gitkeep": &fstest.MapFile{Data: nil}},
			"empty_fs":     {},
		} {
			missingHandler := NewSPAHandler(fsys)
			req := httptest.NewRequest(http.MethodGet, "/wizard", nil)
			rec := httptest.NewRecorder()
			missingHandler.ServeHTTP(rec, req)
			resp := rec.Result()
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("%s GET /wizard: status=%d want 503 body=%s", name, resp.StatusCode, string(body))
			}
			assertNoStoreHeaders(t, resp, name+" GET /wizard")
		}

		// nil fs.FS must also fail gracefully with 503 no-store.
		nilHandler := NewSPAHandler(nil)
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		nilHandler.ServeHTTP(rec, req)
		resp := rec.Result()
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("nil fs GET /: status=%d want 503", resp.StatusCode)
		}
		assertNoStoreHeaders(t, resp, "nil fs GET /")
	})
}

// --- Real Unix-Socket Node-Agent Backend Stubs for Live gRPC Tests ---

type liveTestAgentBackend struct {
	mu                 sync.Mutex
	manageCalls        atomic.Int64
	metricsCalls       atomic.Int64
	streamLogCalls     atomic.Int64
	lastAction         agentv1.ProcessAction
	lastManageUnitName string
}

func (b *liveTestAgentBackend) ApplyServiceUnit(_ context.Context, req *agentv1.ApplyServiceUnitRequest) (*agentv1.ApplyServiceUnitResponse, error) {
	return &agentv1.ApplyServiceUnitResponse{UnitName: req.GetUnitName()}, nil
}

func (b *liveTestAgentBackend) ManageProcess(_ context.Context, req *agentv1.ManageProcessRequest) (*agentv1.ManageProcessResponse, error) {
	b.manageCalls.Add(1)
	b.mu.Lock()
	b.lastAction = req.GetAction()
	b.lastManageUnitName = req.GetUnitName()
	b.mu.Unlock()
	return &agentv1.ManageProcessResponse{
		UnitName:      req.GetUnitName(),
		Status:        agentv1.ProcessStatus_PROCESS_STATUS_ACTIVE,
		ActiveState:   "active",
		SubState:      "running",
		MainPid:       4242,
		RestartCount:  1,
		UptimeSeconds: 180,
	}, nil
}

func (b *liveTestAgentBackend) GetMetrics(_ context.Context, req *agentv1.GetMetricsRequest) (*agentv1.GetMetricsResponse, error) {
	n := b.metricsCalls.Add(1)
	return &agentv1.GetMetricsResponse{
		CpuUsageUsec:       uint64(500_000 + n*1000),
		CpuUserUsec:        300_000,
		CpuSystemUsec:      200_000,
		MemoryCurrentBytes: 128 * 1024 * 1024,
		MemoryMaxBytes:     512 * 1024 * 1024,
		OomKillCount:       0,
		PidsCurrent:        12,
		DiskUsageBytes:     64 * 1024 * 1024,
		ActiveState:        "active",
		SubState:           "running",
		RestartCount:       1,
		CollectedAtUnixMs:  time.Now().UTC().UnixMilli(),
	}, nil
}

func (b *liveTestAgentBackend) StreamLogs(_ context.Context, req *agentv1.StreamLogsRequest, emit func(*agentv1.LogChunk) error) error {
	b.streamLogCalls.Add(1)
	chunks := []*agentv1.LogChunk{
		{
			TimestampUnixMs: 1700000000000,
			Source:          req.GetSource(),
			Stream:          "stdout",
			Line:            "booted app on live unix-socket node-agent",
			UnitName:        req.GetUnitName(),
		},
		{
			TimestampUnixMs: 1700000001000,
			Source:          req.GetSource(),
			Stream:          "stderr",
			Line:            "ready to serve requests",
			UnitName:        req.GetUnitName(),
		},
	}
	for _, ch := range chunks {
		if err := emit(ch); err != nil {
			return err
		}
	}
	return nil
}

func startRealUnixSocketNodeAgent(t *testing.T) (string, *liveTestAgentBackend) {
	t.Helper()
	sockDir, err := os.MkdirTemp("/tmp", "hp-agent-*")
	if err != nil {
		t.Fatalf("create short temp dir for unix socket: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "agent.sock")

	backend := &liveTestAgentBackend{}
	srv := agentserver.New(agentserver.Dependencies{
		Systemd: backend,
		Cgroup:  backend,
		Logs:    backend,
	})

	ctx, cancel := context.WithCancel(context.Background())
	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- agentserver.ListenAndServe(ctx, agentserver.ServerConfig{
			UnixSocketPath: sockPath,
			OnReady: func(addrs agentserver.BoundAddresses) {
				readyCh <- addrs.UnixSocketPath
			},
		}, srv)
	}()

	select {
	case bound := <-readyCh:
		t.Cleanup(func() {
			cancel()
			<-errCh
		})
		return "unix://" + bound, backend
	case err := <-errCh:
		cancel()
		t.Fatalf("start real unix-socket node-agent failed: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for unix-socket node-agent to bind")
	}
	return "", nil
}

func TestObservabilityAndSPAEndToEnd(t *testing.T) {
	pgDSN, pgPool := startEphemeralPostgres(t)
	cacheURL, cacheClient := startEphemeralValkey(t, queue.PolicyAllKeysLRU, false)
	queueURL, _ := startEphemeralValkey(t, queue.PolicyNoEviction, true)
	kek := testMasterKEK(t)
	agentAddr, agentBackend := startRealUnixSocketNodeAgent(t)

	const (
		adminEmail    = "obs-admin@panel.test"
		adminPassword = "ObsAdminPassword!2026"
	)
	t.Setenv("BOOTSTRAP_ADMIN_EMAIL", adminEmail)
	t.Setenv("BOOTSTRAP_ADMIN_PASSWORD", adminPassword)

	cfg := config.Config{
		ListenAddr:          "127.0.0.1:0",
		DatabaseURL:         pgDSN,
		CacheRedisURL:       cacheURL,
		QueueRedisURL:       queueURL,
		MasterKEK:           kek,
		SessionCookieSecure: false,
	}

	buildCtx, cancelBuild := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelBuild()

	replicaA, err := BuildApp(buildCtx, cfg)
	if err != nil {
		t.Fatalf("BuildApp(Replica A): %v", err)
	}
	t.Cleanup(func() { _ = replicaA.Close(context.Background()) })

	replicaB, err := BuildApp(buildCtx, cfg)
	if err != nil {
		t.Fatalf("BuildApp(Replica B): %v", err)
	}
	t.Cleanup(func() { _ = replicaB.Close(context.Background()) })

	srvA := httptest.NewServer(replicaA.Handler())
	t.Cleanup(srvA.Close)
	srvB := httptest.NewServer(replicaB.Handler())
	t.Cleanup(srvB.Close)

	ctx := context.Background()
	adminSess := mustLogin(t, srvA.URL, adminEmail, adminPassword)

	// Create Zone Z1 + Subzones S1 and S2 + enroll node bound to our real Unix-socket node-agent!
	resp, body := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/zones", &adminSess, "", tenancy.CreateZoneRequest{
		Slug:           "obs-zone",
		Name:           "Observability Zone",
		AllowedDomains: []string{"obs.example", "*.obs.example"},
		Quota:          tenancy.Quota{MaxApps: 20, CPUMillicores: 8000, MemoryMB: 16384, DiskGB: 200},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/zones: status=%d body=%s", resp.StatusCode, string(body))
	}
	var zone1 tenancy.Zone
	if err := json.Unmarshal(body, &zone1); err != nil {
		t.Fatalf("decode zone1: %v", err)
	}

	resp, body = doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/zones/"+zone1.ID+"/subzones", &adminSess, "", tenancy.CreateSubzoneRequest{
		Slug:           "alpha",
		Name:           "Alpha Subzone",
		AllowedDomains: []string{"*.alpha.obs.example"},
		Quota:          tenancy.Quota{MaxApps: 5, CPUMillicores: 2000, MemoryMB: 4096, DiskGB: 50},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST subzone alpha: status=%d body=%s", resp.StatusCode, string(body))
	}
	var sub1 tenancy.Subzone
	if err := json.Unmarshal(body, &sub1); err != nil {
		t.Fatalf("decode sub1: %v", err)
	}

	resp, body = doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/nodes", &adminSess, "", nodes.EnrollNodeRequest{
		Name:    "node-unix-live",
		Address: agentAddr,
		Role:    nodes.RoleBoth,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/nodes: status=%d body=%s", resp.StatusCode, string(body))
	}
	var bundle nodes.EnrollmentBundle
	if err := json.Unmarshal(body, &bundle); err != nil {
		t.Fatalf("decode node bundle: %v", err)
	}
	nodeID := bundle.Node.ID

	resp, body = doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/nodes/"+nodeID+"/heartbeat", &adminSess, "", nodes.HeartbeatRequest{
		Status: nodes.StatusOnline,
		OSInfo: nodes.OSInfo{Hostname: "node-unix-live", OSID: "ubuntu", OSVersionID: "24.04", Arch: "amd64", CgroupVersion: 2},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat: status=%d body=%s", resp.StatusCode, string(body))
	}

	createApp := func(req applications.CreateAppRequest) applications.AppSpec {
		r, b := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps", &adminSess, "", req)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("create app %s: status=%d body=%s", req.Slug, r.StatusCode, string(b))
		}
		var spec applications.AppSpec
		if err := json.Unmarshal(b, &spec); err != nil {
			t.Fatalf("decode app spec: %v", err)
		}
		return spec
	}

	appDirect := createApp(applications.CreateAppRequest{
		Name:          "Direct Root App",
		Slug:          "direct-root",
		ZoneID:        zone1.ID,
		TargetNodeID:  nodeID,
		ProviderID:    "go",
		Port:          12010,
		PrimaryDomain: "root.obs.example",
		Resources:     applications.ResourceLimits{CPUMillicores: 500, MemoryMB: 512, DiskGB: 5, TasksMax: 128},
	})
	appSub1 := createApp(applications.CreateAppRequest{
		Name:          "Alpha Service",
		Slug:          "alpha-svc",
		ZoneID:        zone1.ID,
		SubzoneID:     strPtr(sub1.ID),
		TargetNodeID:  nodeID,
		ProviderID:    "nodejs",
		Port:          12020,
		PrimaryDomain: "api.alpha.obs.example",
		Resources:     applications.ResourceLimits{CPUMillicores: 500, MemoryMB: 512, DiskGB: 5, TasksMax: 128},
	})

	createScopedUser := func(email, password string, binding tenancy.CreateRoleBindingRequest) apiSession {
		u, err := replicaA.Identity().CreateUser(ctx, identity.CreateUserInput{
			Email:       email,
			DisplayName: email,
			Password:    password,
		})
		if err != nil {
			t.Fatalf("CreateUser(%s): %v", email, err)
		}
		binding.UserID = u.ID
		r, b := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/role-bindings", &adminSess, "", binding)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("grant binding for %s: status=%d body=%s", email, r.StatusCode, string(b))
		}
		return mustLogin(t, srvA.URL, email, password)
	}

	sessZoneOnly := createScopedUser("obs-zone-only@obs.example", "ObsZonePass!123", tenancy.CreateRoleBindingRequest{
		ScopeType: tenancy.ScopeZoneOnly,
		ZoneID:    strPtr(zone1.ID),
		Role:      tenancy.RoleOperator,
	})
	sessSub1Only := createScopedUser("obs-sub1-only@obs.example", "ObsSub1Pass!123", tenancy.CreateRoleBindingRequest{
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(zone1.ID),
		SubzoneID: strPtr(sub1.ID),
		Role:      tenancy.RoleOperator,
	})
	sessCascadeViewer := createScopedUser("obs-viewer@obs.example", "ObsViewerPass!123", tenancy.CreateRoleBindingRequest{
		ScopeType: tenancy.ScopeZoneCascade,
		ZoneID:    strPtr(zone1.ID),
		Role:      tenancy.RoleViewer,
	})

	// 1. Live GET /api/v1/wizard/schemas: L1-only, 0 L2 Valkey keys, all 7 runtimes present!
	t.Run("WizardSchemasL1OnlyAll7Runtimes", func(t *testing.T) {
		unauthResp, _ := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/wizard/schemas", nil, "", nil)
		if unauthResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET /api/v1/wizard/schemas: status=%d want 401", unauthResp.StatusCode)
		}

		r, b := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/wizard/schemas", &sessSub1Only, "", nil)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/wizard/schemas: status=%d body=%s", r.StatusCode, string(b))
		}
		var catalog struct {
			Steps    []observability.WizardStepDefinition `json:"steps"`
			Runtimes []observability.RuntimeWizardSchema  `json:"runtimes"`
		}
		if err := json.Unmarshal(b, &catalog); err != nil {
			t.Fatalf("decode wizard schemas: %v body=%s", err, string(b))
		}
		if len(catalog.Steps) != 10 {
			t.Fatalf("expected 10 wizard steps, got %d", len(catalog.Steps))
		}
		seen := make(map[string]bool, len(catalog.Runtimes))
		for _, rt := range catalog.Runtimes {
			seen[rt.ProviderID] = true
		}
		for _, want := range []string{"php", "nodejs", "python", "go", "dotnet", "static", "proxy"} {
			if !seen[want] {
				t.Fatalf("wizard schemas missing runtime %q (got=%v)", want, seen)
			}
		}

		// Second call hits L1 cache; verify strictly 0 L2 Valkey entries for wizard schemas.
		r2, _ := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/wizard/schemas", &sessSub1Only, "", nil)
		if r2.StatusCode != http.StatusOK {
			t.Fatalf("repeat GET /api/v1/wizard/schemas: status=%d", r2.StatusCode)
		}
		exists, err := cacheClient.Exists(ctx, observability.CacheKeyWizardSchemas).Result()
		if err != nil {
			t.Fatalf("check L2 wizard key: %v", err)
		}
		if exists != 0 {
			t.Fatalf("expected 0 L2 Valkey keys for %s (strict L1-only), got %d", observability.CacheKeyWizardSchemas, exists)
		}
		wizardKeys, err := cacheClient.Keys(ctx, "*wizard*").Result()
		if err != nil {
			t.Fatalf("scan L2 wizard keys: %v", err)
		}
		if len(wizardKeys) != 0 {
			t.Fatalf("expected 0 L2 Valkey keys matching *wizard*, got %v", wizardKeys)
		}
	})

	// 2. GET /api/v1/apps/{id}/metrics/summary?window=15m: cached hit + separate analytics tag telemetry:analytics:app:{id}.
	t.Run("MetricsSummaryTwoTierCachedAndSeparateAnalyticsTag", func(t *testing.T) {
		status200 := 200
		status502 := 502
		now := time.Now().UTC()
		for i, rec := range []observability.ProbeResultRecord{
			{ID: "prb_1", AppID: appSub1.ID, NodeID: nodeID, ProbeType: observability.ProbeTypeReadiness, Healthy: true, StatusCode: &status200, LatencyMS: 20, CheckedAt: now.Add(-2 * time.Minute)},
			{ID: "prb_2", AppID: appSub1.ID, NodeID: nodeID, ProbeType: observability.ProbeTypeReadiness, Healthy: true, StatusCode: &status200, LatencyMS: 40, CheckedAt: now.Add(-1 * time.Minute)},
			{ID: "prb_3", AppID: appSub1.ID, NodeID: nodeID, ProbeType: observability.ProbeTypeLiveness, Healthy: false, StatusCode: &status502, LatencyMS: 120, CheckedAt: now.Add(-30 * time.Second)},
		} {
			if err := replicaA.Observability().RecordProbeResult(ctx, rec); err != nil {
				t.Fatalf("seed probe result %d: %v", i, err)
			}
		}

		// Cross-scope IDOR must fail closed with 404 before cache lookup.
		r404, _ := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/apps/"+appSub1.ID+"/metrics/summary?window=15m", &sessZoneOnly, "", nil)
		if r404.StatusCode != http.StatusNotFound {
			t.Fatalf("cross-scope metrics/summary expected 404, got %d", r404.StatusCode)
		}

		beforeAgentMetrics := agentBackend.metricsCalls.Load()
		r1, b1 := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/apps/"+appSub1.ID+"/metrics/summary?window=15m", &sessSub1Only, "", nil)
		if r1.StatusCode != http.StatusOK {
			t.Fatalf("GET metrics/summary (miss): status=%d body=%s", r1.StatusCode, string(b1))
		}
		var sum1 observability.MetricsSummary
		if err := json.Unmarshal(b1, &sum1); err != nil {
			t.Fatalf("decode summary: %v body=%s", err, string(b1))
		}
		if sum1.AppID != appSub1.ID || sum1.Window != observability.Window15m || sum1.TotalSamples != 3 || sum1.Status5xxCount != 1 {
			t.Fatalf("unexpected metrics summary: %+v", sum1)
		}
		if sum1.MemoryCurrentBytes != 128*1024*1024 || sum1.DiskUsageBytes != 64*1024*1024 {
			t.Fatalf("expected live cgroup enrichment on cache miss, got %+v", sum1)
		}
		afterMissCalls := agentBackend.metricsCalls.Load()
		if afterMissCalls != beforeAgentMetrics+1 {
			t.Fatalf("expected exactly 1 agent GetMetrics call on cache miss, delta=%d", afterMissCalls-beforeAgentMetrics)
		}

		// Verify L2 Valkey key & separate analytics tag set telemetry:analytics:app:{id}.
		summaryKey := observability.CacheKeyMetricsSummary(appSub1.ID, observability.Window15m)
		exists, err := cacheClient.Exists(ctx, summaryKey).Result()
		if err != nil || exists != 1 {
			t.Fatalf("expected L2 key %q to exist, exists=%d err=%v", summaryKey, exists, err)
		}
		analyticsTagKey := "panel:cache:tag:v1:" + observability.CacheTagAnalyticsApp(appSub1.ID)
		isMember, err := cacheClient.SIsMember(ctx, analyticsTagKey, summaryKey).Result()
		if err != nil || !isMember {
			t.Fatalf("expected %q to be tracked under analytics tag %q, isMember=%v err=%v", summaryKey, analyticsTagKey, isMember, err)
		}

		// Steady-state hit on Replica A AND Replica B (via L2 Valkey) must make 0 additional agent GetMetrics calls!
		r2, b2 := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/apps/"+appSub1.ID+"/metrics/summary?window=15m", &sessSub1Only, "", nil)
		if r2.StatusCode != http.StatusOK {
			t.Fatalf("GET metrics/summary (L1 hit): status=%d body=%s", r2.StatusCode, string(b2))
		}
		r3, b3 := doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appSub1.ID+"/metrics/summary?window=15m", &sessSub1Only, "", nil)
		if r3.StatusCode != http.StatusOK {
			t.Fatalf("GET metrics/summary (Replica B L2 hit): status=%d body=%s", r3.StatusCode, string(b3))
		}
		if agentBackend.metricsCalls.Load() != afterMissCalls {
			t.Fatalf("expected 0 extra agent calls on L1/L2 cache hits, got %d vs %d", agentBackend.metricsCalls.Load(), afterMissCalls)
		}

		// Live metrics endpoint NEVER caches and emits strict no-store.
		rLive, bLive := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/apps/"+appSub1.ID+"/metrics/live", &sessSub1Only, "", nil)
		if rLive.StatusCode != http.StatusOK {
			t.Fatalf("GET metrics/live: status=%d body=%s", rLive.StatusCode, string(bLive))
		}
		assertNoStoreHeaders(t, rLive, "GET /api/v1/apps/{id}/metrics/live")
		if agentBackend.metricsCalls.Load() != afterMissCalls+1 {
			t.Fatalf("expected metrics/live to invoke node-agent directly without cache")
		}

		// Verify post-commit analytics tag eviction + cross-replica L1 invalidation on RecordProbeResult.
		beforeRemoteInv := replicaB.invalidator.RemoteInvalidationsCount()
		if err := replicaA.Observability().RecordProbeResult(ctx, observability.ProbeResultRecord{
			ID:         "prb_4",
			AppID:      appSub1.ID,
			NodeID:     nodeID,
			ProbeType:  observability.ProbeTypeReadiness,
			Healthy:    true,
			StatusCode: &status200,
			LatencyMS:  15,
			CheckedAt:  time.Now().UTC(),
		}); err != nil {
			t.Fatalf("record probe result 4: %v", err)
		}
		existsAfterEvict, err := cacheClient.Exists(ctx, summaryKey).Result()
		if err != nil || existsAfterEvict != 0 {
			t.Fatalf("expected L2 key %q evicted post-commit on RecordProbeResult, exists=%d err=%v", summaryKey, existsAfterEvict, err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if replicaB.invalidator.RemoteInvalidationsCount() > beforeRemoteInv {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if replicaB.invalidator.RemoteInvalidationsCount() <= beforeRemoteInv {
			t.Fatalf("Replica B did not receive cross-replica L1 invalidation for analytics tag")
		}
		r4, b4 := doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appSub1.ID+"/metrics/summary?window=15m", &sessSub1Only, "", nil)
		if r4.StatusCode != http.StatusOK {
			t.Fatalf("GET metrics/summary after eviction on Replica B: status=%d body=%s", r4.StatusCode, string(b4))
		}
		var sum4 observability.MetricsSummary
		if err := json.Unmarshal(b4, &sum4); err != nil {
			t.Fatalf("decode summary after eviction: %v", err)
		}
		if sum4.TotalSamples != 4 {
			t.Fatalf("expected refreshed TotalSamples=4 on Replica B after analytics tag eviction, got %d", sum4.TotalSamples)
		}
	})

	// 3. GET /api/v1/alerts/active & GET/POST/DELETE /api/v1/alert-rules (no-store, encrypted config, fail-closed 404 cross-scope).
	t.Run("AlertsAndAlertRulesNoStoreAndCrossScope404", func(t *testing.T) {
		summaryKey := observability.CacheKeyMetricsSummary(appSub1.ID, observability.Window15m)
		const secretWebhook = "https://hooks.slack.test/services/T000/B000/VERY_SECRET_TOKEN"

		// Cross-scope create MUST return 404 fail-closed with no-store.
		r404, _ := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/alert-rules", &sessZoneOnly, "", observability.CreateAlertRuleRequest{
			AppID:       strPtr(appSub1.ID),
			Name:        "Cross Scope Attempt",
			RuleType:    observability.RuleTypeCrashLoop,
			ChannelType: observability.ChannelWebhook,
		})
		if r404.StatusCode != http.StatusNotFound {
			t.Fatalf("cross-scope POST /api/v1/alert-rules expected 404, got %d", r404.StatusCode)
		}
		assertNoStoreHeaders(t, r404, "POST /api/v1/alert-rules (404)")

		// Viewer create MUST return 403 Forbidden with no-store.
		r403, _ := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/alert-rules", &sessCascadeViewer, "", observability.CreateAlertRuleRequest{
			AppID:       strPtr(appSub1.ID),
			Name:        "Viewer Attempt",
			RuleType:    observability.RuleTypeCrashLoop,
			ChannelType: observability.ChannelWebhook,
		})
		if r403.StatusCode != http.StatusForbidden {
			t.Fatalf("viewer POST /api/v1/alert-rules expected 403, got %d", r403.StatusCode)
		}
		assertNoStoreHeaders(t, r403, "POST /api/v1/alert-rules (403)")

		// Authorized create encrypts channel_config at rest and never returns plaintext secret.
		rCreate, bCreate := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/alert-rules", &sessSub1Only, "", observability.CreateAlertRuleRequest{
			AppID:         strPtr(appSub1.ID),
			Name:          "Alpha OOM Watch",
			RuleType:      observability.RuleTypeOOMKill,
			Threshold:     json.RawMessage(`{"max_ooms":1}`),
			ChannelType:   observability.ChannelSlack,
			ChannelConfig: json.RawMessage(`{"webhook_url":"` + secretWebhook + `"}`),
		})
		if rCreate.StatusCode != http.StatusCreated {
			t.Fatalf("POST /api/v1/alert-rules: status=%d body=%s", rCreate.StatusCode, string(bCreate))
		}
		assertNoStoreHeaders(t, rCreate, "POST /api/v1/alert-rules")
		if strings.Contains(string(bCreate), secretWebhook) {
			t.Fatalf("POST /api/v1/alert-rules leaked secret channel_config: %s", string(bCreate))
		}
		var createdRule observability.AlertRule
		if err := json.Unmarshal(bCreate, &createdRule); err != nil || createdRule.ID == "" || !createdRule.HasChannelConfig {
			t.Fatalf("unexpected created alert rule: err=%v rule=%+v", err, createdRule)
		}

		// Verify AES-256-GCM ciphertext stored in telemetry_alert_rules.
		var rawCT []byte
		if err := pgPool.QueryRow(ctx, `SELECT channel_config_ciphertext FROM telemetry_alert_rules WHERE id = $1`, createdRule.ID).Scan(&rawCT); err != nil {
			t.Fatalf("query channel_config_ciphertext: %v", err)
		}
		if len(rawCT) == 0 || bytes.Contains(rawCT, []byte(secretWebhook)) {
			t.Fatalf("expected encrypted channel_config_ciphertext in PostgreSQL")
		}

		// Verify separate analytics tag: creating alert rule MUST NOT evict metrics summary cache!
		exists, err := cacheClient.Exists(ctx, summaryKey).Result()
		if err != nil || exists != 1 {
			t.Fatalf("creating alert rule must NOT flush analytics summary key %q (exists=%d err=%v)", summaryKey, exists, err)
		}

		// GET /api/v1/alert-rules scoped cleanly.
		rListSub1, bListSub1 := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/alert-rules", &sessSub1Only, "", nil)
		if rListSub1.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/alert-rules (sub1): status=%d body=%s", rListSub1.StatusCode, string(bListSub1))
		}
		assertNoStoreHeaders(t, rListSub1, "GET /api/v1/alert-rules (sub1)")
		var sub1Rules []observability.AlertRule
		if err := json.Unmarshal(bListSub1, &sub1Rules); err != nil || len(sub1Rules) != 1 || sub1Rules[0].ID != createdRule.ID {
			t.Fatalf("expected 1 rule for sub1, got err=%v rules=%+v", err, sub1Rules)
		}

		rListZone, bListZone := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/alert-rules", &sessZoneOnly, "", nil)
		if rListZone.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/alert-rules (zone_only): status=%d body=%s", rListZone.StatusCode, string(bListZone))
		}
		assertNoStoreHeaders(t, rListZone, "GET /api/v1/alert-rules (zone_only)")
		var zoneRules []observability.AlertRule
		if err := json.Unmarshal(bListZone, &zoneRules); err != nil || len(zoneRules) != 0 {
			t.Fatalf("zone_only must NOT see subzone alert rules, got err=%v rules=%+v", err, zoneRules)
		}

		// Seed active alerts for appSub1 and appDirect in telemetry_alerts.
		if _, err := pgPool.Exec(ctx, `
			INSERT INTO telemetry_alerts (id, rule_id, app_id, node_id, severity, status, summary, details_json, fired_at)
			VALUES
				('alt_sub1_1', $1, $2, $3, 'critical', 'active', 'Alpha OOM detected', '{}', NOW()),
				('alt_direct_1', NULL, $4, $3, 'warning', 'active', 'Direct high latency', '{}', NOW())
		`, createdRule.ID, appSub1.ID, nodeID, appDirect.ID); err != nil {
			t.Fatalf("seed telemetry_alerts: %v", err)
		}

		rAlertsSub1, bAlertsSub1 := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/alerts/active", &sessSub1Only, "", nil)
		if rAlertsSub1.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/alerts/active (sub1): status=%d body=%s", rAlertsSub1.StatusCode, string(bAlertsSub1))
		}
		assertNoStoreHeaders(t, rAlertsSub1, "GET /api/v1/alerts/active (sub1)")
		var sub1Alerts []observability.Alert
		if err := json.Unmarshal(bAlertsSub1, &sub1Alerts); err != nil || len(sub1Alerts) != 1 || sub1Alerts[0].ID != "alt_sub1_1" {
			t.Fatalf("sub1 expected only alt_sub1_1, got err=%v alerts=%+v", err, sub1Alerts)
		}

		// Cross-scope app_id filter on /alerts/active fails closed with 404.
		rAlertsIDOR, _ := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/alerts/active?app_id="+appDirect.ID, &sessSub1Only, "", nil)
		if rAlertsIDOR.StatusCode != http.StatusNotFound {
			t.Fatalf("cross-scope GET /api/v1/alerts/active?app_id=... expected 404, got %d", rAlertsIDOR.StatusCode)
		}
		assertNoStoreHeaders(t, rAlertsIDOR, "GET /api/v1/alerts/active (404 IDOR)")

		// DELETE /api/v1/alert-rules/{id}: cross-scope 404, viewer 403, authorized 204.
		rDelIDOR, _ := doJSONRequest(t, http.MethodDelete, srvA.URL+"/api/v1/alert-rules/"+createdRule.ID, &sessZoneOnly, "", nil)
		if rDelIDOR.StatusCode != http.StatusNotFound {
			t.Fatalf("cross-scope DELETE alert-rule expected 404, got %d", rDelIDOR.StatusCode)
		}
		assertNoStoreHeaders(t, rDelIDOR, "DELETE /api/v1/alert-rules/{id} (404)")

		rDelViewer, _ := doJSONRequest(t, http.MethodDelete, srvA.URL+"/api/v1/alert-rules/"+createdRule.ID, &sessCascadeViewer, "", nil)
		if rDelViewer.StatusCode != http.StatusForbidden {
			t.Fatalf("viewer DELETE alert-rule expected 403, got %d", rDelViewer.StatusCode)
		}
		assertNoStoreHeaders(t, rDelViewer, "DELETE /api/v1/alert-rules/{id} (403)")

		rDelOK, bDelOK := doJSONRequest(t, http.MethodDelete, srvA.URL+"/api/v1/alert-rules/"+createdRule.ID, &sessSub1Only, "", nil)
		if rDelOK.StatusCode != http.StatusNoContent {
			t.Fatalf("DELETE /api/v1/alert-rules/%s: status=%d body=%s", createdRule.ID, rDelOK.StatusCode, string(bDelOK))
		}
		assertNoStoreHeaders(t, rDelOK, "DELETE /api/v1/alert-rules/{id}")
	})

	// 4. Real Unix-socket node-agent live process status/controls, SSE logs stream, and deployment progress SSE stream.
	t.Run("ProcessStatusLogsAndDeploymentStreamsOverLiveUnixSocketAgent", func(t *testing.T) {
		// Cross-scope process status fails closed with 404 + no-store and 0 agent calls.
		beforeManage := agentBackend.manageCalls.Load()
		r404, _ := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/apps/"+appSub1.ID+"/process/status", &sessZoneOnly, "", nil)
		if r404.StatusCode != http.StatusNotFound {
			t.Fatalf("cross-scope process/status expected 404, got %d", r404.StatusCode)
		}
		assertNoStoreHeaders(t, r404, "GET process/status (404)")
		if agentBackend.manageCalls.Load() != beforeManage {
			t.Fatalf("cross-scope process/status must NOT call node-agent")
		}

		// Authorized live GET /api/v1/apps/{id}/process/status over real Unix socket!
		rStat, bStat := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/apps/"+appSub1.ID+"/process/status", &sessSub1Only, "", nil)
		if rStat.StatusCode != http.StatusOK {
			t.Fatalf("GET process/status: status=%d body=%s", rStat.StatusCode, string(bStat))
		}
		assertNoStoreHeaders(t, rStat, "GET /api/v1/apps/{id}/process/status")
		var procStatus observability.ProcessStatus
		if err := json.Unmarshal(bStat, &procStatus); err != nil {
			t.Fatalf("decode process status: %v body=%s", err, string(bStat))
		}
		if procStatus.Status != "ACTIVE" || procStatus.MainPID != 4242 || procStatus.AppID != appSub1.ID {
			t.Fatalf("unexpected live process status: %+v", procStatus)
		}

		// POST /api/v1/apps/{id}/process/restart (viewer 403, operator 200 over real Unix socket).
		rViewerRestart, _ := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/"+appSub1.ID+"/process/restart", &sessCascadeViewer, "", nil)
		if rViewerRestart.StatusCode != http.StatusForbidden {
			t.Fatalf("viewer POST process/restart expected 403, got %d", rViewerRestart.StatusCode)
		}
		assertNoStoreHeaders(t, rViewerRestart, "POST process/restart (403)")

		rRestart, bRestart := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/"+appSub1.ID+"/process/restart", &sessSub1Only, "", nil)
		if rRestart.StatusCode != http.StatusOK {
			t.Fatalf("POST process/restart: status=%d body=%s", rRestart.StatusCode, string(bRestart))
		}
		assertNoStoreHeaders(t, rRestart, "POST process/restart")

		// Cross-scope SSE logs stream fails closed with 404 + no-store before SSE headers.
		rLog404, _ := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/apps/"+appSub1.ID+"/logs/stream?source=journald&follow=false", &sessZoneOnly, "", nil)
		if rLog404.StatusCode != http.StatusNotFound {
			t.Fatalf("cross-scope logs/stream expected 404, got %d", rLog404.StatusCode)
		}
		assertNoStoreHeaders(t, rLog404, "GET logs/stream (404)")

		// Authorized SSE GET /api/v1/apps/{id}/logs/stream over real Unix socket!
		rLog, bLog := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/apps/"+appSub1.ID+"/logs/stream?source=journald&tail=20&follow=false", &sessSub1Only, "", nil)
		if rLog.StatusCode != http.StatusOK {
			t.Fatalf("GET logs/stream: status=%d body=%s", rLog.StatusCode, string(bLog))
		}
		assertNoStoreHeaders(t, rLog, "GET /api/v1/apps/{id}/logs/stream")
		if ct := rLog.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
			t.Fatalf("expected text/event-stream Content-Type, got %q", ct)
		}
		if buf := rLog.Header.Get("X-Accel-Buffering"); buf != "no" {
			t.Fatalf("expected X-Accel-Buffering: no, got %q", buf)
		}
		if !strings.Contains(string(bLog), "event: log") || !strings.Contains(string(bLog), "booted app on live unix-socket node-agent") {
			t.Fatalf("unexpected SSE log stream payload: %s", string(bLog))
		}

		// Live GET /api/v1/deployments/{id}/stream wired via obsWorkflowReaderAdapter!
		rDep, bDep := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/"+appSub1.ID+"/deploy", &sessSub1Only, "", workflows.DeployRequest{
			IdempotencyKey: "obs-stream-deploy-001",
			GitRef:         "main",
		})
		if rDep.StatusCode != http.StatusAccepted {
			t.Fatalf("POST deploy: status=%d body=%s", rDep.StatusCode, string(bDep))
		}
		var wf workflows.Workflow
		if err := json.Unmarshal(bDep, &wf); err != nil {
			t.Fatalf("decode workflow: %v", err)
		}
		// Mark workflow terminal with a checkpointed step so SSE emits progress and closes cleanly.
		if _, err := pgPool.Exec(ctx, `UPDATE orchestrator_workflows SET status = 'succeeded', current_stage = 'POST_DEPLOY_PRUNE' WHERE id = $1`, wf.ID); err != nil {
			t.Fatalf("update workflow terminal status: %v", err)
		}
		if _, err := pgPool.Exec(ctx, `
			INSERT INTO orchestrator_workflow_steps (id, workflow_id, stage_name, status, attempt, output_json, started_at, finished_at)
			VALUES ($1, $2, 'ATOMIC_CUTOVER', 'succeeded', 1, '{"ok":true}', NOW(), NOW())
		`, wf.ID+":ATOMIC_CUTOVER:1", wf.ID); err != nil {
			t.Fatalf("seed workflow step: %v", err)
		}

		rDep404, _ := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/deployments/"+wf.ID+"/stream", &sessZoneOnly, "", nil)
		if rDep404.StatusCode != http.StatusNotFound {
			t.Fatalf("cross-scope deployments/{id}/stream expected 404, got %d", rDep404.StatusCode)
		}
		assertNoStoreHeaders(t, rDep404, "GET deployments/{id}/stream (404)")

		rDepStream, bDepStream := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/deployments/"+wf.ID+"/stream", &sessSub1Only, "", nil)
		if rDepStream.StatusCode != http.StatusOK {
			t.Fatalf("GET deployments/{id}/stream: status=%d body=%s", rDepStream.StatusCode, string(bDepStream))
		}
		assertNoStoreHeaders(t, rDepStream, "GET deployments/{id}/stream")
		if ct := rDepStream.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
			t.Fatalf("expected text/event-stream, got %q", ct)
		}
		if !strings.Contains(string(bDepStream), "event: progress") || !strings.Contains(string(bDepStream), "ATOMIC_CUTOVER") {
			t.Fatalf("unexpected deployment stream payload: %s", string(bDepStream))
		}
	})

	// 5. Verify live server mounted SPA & /api/... 404 JSON (never shadowed by index.html!).
	t.Run("MountedSPAAndUnknownAPI404JSON", func(t *testing.T) {
		// Unauthenticated AND authenticated unknown /api/v1/* and /api/* MUST return 404 RFC 9457 JSON with no-store.
		for _, tc := range []struct {
			label string
			url   string
			sess  *apiSession
		}{
			{label: "unauth /api/v1/does-not-exist", url: srvA.URL + "/api/v1/does-not-exist", sess: nil},
			{label: "auth /api/v1/does-not-exist", url: srvA.URL + "/api/v1/does-not-exist", sess: &sessSub1Only},
			{label: "unauth /api/does-not-exist", url: srvA.URL + "/api/does-not-exist", sess: nil},
		} {
			r, b := doJSONRequest(t, http.MethodGet, tc.url, tc.sess, "", nil)
			assertProblemJSON(t, r, b, http.StatusNotFound, tc.label)
			assertNoStoreHeaders(t, r, tc.label)
			if strings.Contains(string(b), "<html") {
				t.Fatalf("%s must never return index.html, got %s", tc.label, string(b))
			}
		}

		// Real protected API route without auth MUST still return 401 Unauthorized.
		r401, _ := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/apps", nil, "", nil)
		if r401.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET /api/v1/apps expected 401, got %d", r401.StatusCode)
		}

		// SPA route on live server returns 200 (when bundle built) or 503 (Go-only build), ALWAYS with no-store.
		rWizard, _ := doJSONRequest(t, http.MethodGet, srvA.URL+"/wizard", nil, "", nil)
		wantStatus := http.StatusServiceUnavailable
		if web.HasBundle() {
			wantStatus = http.StatusOK
		}
		if rWizard.StatusCode != wantStatus {
			t.Fatalf("GET /wizard on live server: status=%d want %d (HasBundle=%v)", rWizard.StatusCode, wantStatus, web.HasBundle())
		}
		assertNoStoreHeaders(t, rWizard, "GET /wizard")

		// Encoded path traversal on live server MUST return 400 JSON with no-store (never 301 -> index.html).
		clientNoRedirect := &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		rTrav, err := clientNoRedirect.Get(srvA.URL + "/assets/%2e%2e/etc/passwd")
		if err != nil {
			t.Fatalf("GET traversal: %v", err)
		}
		bTrav, _ := io.ReadAll(rTrav.Body)
		_ = rTrav.Body.Close()
		assertProblemJSON(t, rTrav, bTrav, http.StatusBadRequest, "GET /assets/%2e%2e/etc/passwd")
		assertNoStoreHeaders(t, rTrav, "GET /assets/%2e%2e/etc/passwd")
	})
}


