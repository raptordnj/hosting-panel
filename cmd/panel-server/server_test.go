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
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	"github.com/hosting-panel/hosting-panel/internal/platform/config"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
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

	// Clean end of server_test.go (all 7 real runtime providers registered in wire.go).

