package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"github.com/hosting-panel/hosting-panel/internal/platform/config"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	"google.golang.org/grpc"
)

type wave2FakeAgentServer struct {
	agentv1.UnimplementedNodeAgentServiceServer
}

func (s *wave2FakeAgentServer) GetHostInfo(context.Context, *agentv1.GetHostInfoRequest) (*agentv1.GetHostInfoResponse, error) {
	return &agentv1.GetHostInfoResponse{
		Hostname:      "wave2-node",
		OsId:          "ubuntu",
		OsVersionId:   "24.04",
		OsPrettyName:  "Ubuntu 24.04 LTS",
		Arch:          "amd64",
		CgroupVersion: 2,
		CpuCores:      4,
		AgentVersion:  "0.3.0",
	}, nil
}

func (s *wave2FakeAgentServer) ListDirectory(_ context.Context, req *agentv1.ListDirectoryRequest) (*agentv1.ListDirectoryResponse, error) {
	return &agentv1.ListDirectoryResponse{
		RelPath: req.GetRelPath(),
		Entries: []*agentv1.FileEntry{
			{
				Name:      "index.js",
				RelPath:   "index.js",
				IsDir:     false,
				SizeBytes: 128,
				ModeOctal: "0644",
				Mode:      0o644,
				Writable:  true,
			},
		},
	}, nil
}

func (s *wave2FakeAgentServer) SyncAccessAccount(_ context.Context, req *agentv1.SyncAccessAccountRequest) (*agentv1.SyncAccessAccountResponse, error) {
	return &agentv1.SyncAccessAccountResponse{
		Username:        req.GetUsername(),
		ResolvedHomeDir: "/srv/apps/" + req.GetAppId(),
		SshReloaded:     true,
	}, nil
}

func (s *wave2FakeAgentServer) DeleteAccessAccount(context.Context, *agentv1.DeleteAccessAccountRequest) (*agentv1.DeleteAccessAccountResponse, error) {
	return &agentv1.DeleteAccessAccountResponse{}, nil
}

func (s *wave2FakeAgentServer) OpenTerminalStream(stream grpc.BidiStreamingServer[agentv1.TerminalInput, agentv1.TerminalOutput]) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	initMsg := first.GetInit()
	greeting := "welcome:" + initMsg.GetAppId()
	if err := stream.Send(&agentv1.TerminalOutput{
		StdoutData: []byte(greeting),
		SessionId:  "term-test-1",
	}); err != nil {
		return err
	}
	for {
		in, err := stream.Recv()
		if err != nil {
			return nil
		}
		if data := in.GetStdinData(); len(data) > 0 {
			if err := stream.Send(&agentv1.TerminalOutput{
				StdoutData: append([]byte("echo:"), data...),
			}); err != nil {
				return err
			}
		}
		if in.GetClose() {
			return nil
		}
	}
}

func (s *wave2FakeAgentServer) StageAndValidateNginx(_ context.Context, req *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error) {
	return &agentv1.StageAndValidateNginxResponse{
		StagedPath:       "/etc/nginx/conf.d/" + req.GetAppId() + ".conf.staged",
		ConfigSha256:     "abc123",
		Valid:            true,
		ValidationOutput: "nginx: configuration file test is successful",
	}, nil
}

func (s *wave2FakeAgentServer) ApplyCronUnit(_ context.Context, req *agentv1.ApplyCronUnitRequest) (*agentv1.ApplyCronUnitResponse, error) {
	return &agentv1.ApplyCronUnitResponse{
		ServiceUnitName: "app-" + req.GetAppId() + "-cron-" + req.GetJobId() + ".service",
		TimerUnitName:   "app-" + req.GetAppId() + "-cron-" + req.GetJobId() + ".timer",
		OnCalendar:      req.GetSchedule(),
		Enabled:         req.GetEnabled(),
	}, nil
}

func (s *wave2FakeAgentServer) RemoveCronUnit(context.Context, *agentv1.RemoveCronUnitRequest) (*agentv1.RemoveCronUnitResponse, error) {
	return &agentv1.RemoveCronUnitResponse{}, nil
}

func (s *wave2FakeAgentServer) ProvisionDatabase(_ context.Context, req *agentv1.ProvisionDatabaseRequest) (*agentv1.ProvisionDatabaseResponse, error) {
	port := req.GetPort()
	if port == 0 {
		port = 5432
	}
	host := req.GetHost()
	if host == "" {
		host = "127.0.0.1"
	}
	return &agentv1.ProvisionDatabaseResponse{
		DatabaseName: req.GetDatabaseName(),
		Username:     req.GetUsername(),
		Host:         host,
		Port:         port,
		Created:      true,
	}, nil
}

func (s *wave2FakeAgentServer) DropDatabase(context.Context, *agentv1.DropDatabaseRequest) (*agentv1.DropDatabaseResponse, error) {
	return &agentv1.DropDatabaseResponse{}, nil
}

func (s *wave2FakeAgentServer) ApplyFirewallRule(context.Context, *agentv1.ApplyFirewallRuleRequest) (*agentv1.ApplyFirewallRuleResponse, error) {
	return &agentv1.ApplyFirewallRuleResponse{Applied: true, Output: "rule added"}, nil
}

func (s *wave2FakeAgentServer) DeleteFirewallRule(context.Context, *agentv1.DeleteFirewallRuleRequest) (*agentv1.DeleteFirewallRuleResponse, error) {
	return &agentv1.DeleteFirewallRuleResponse{Deleted: true, Output: "rule deleted"}, nil
}

func (s *wave2FakeAgentServer) ListFail2BanJails(context.Context, *agentv1.ListFail2BanJailsRequest) (*agentv1.ListFail2BanJailsResponse, error) {
	return &agentv1.ListFail2BanJailsResponse{
		Available: true,
		Jails: []*agentv1.Fail2BanJailInfo{
			{
				Name:            "sshd",
				CurrentlyBanned: 1,
				BannedIps:       []string{"198.51.100.42"},
			},
		},
	}, nil
}

func (s *wave2FakeAgentServer) ListHostServices(context.Context, *agentv1.ListHostServicesRequest) (*agentv1.ListHostServicesResponse, error) {
	return &agentv1.ListHostServicesResponse{
		Services: []*agentv1.HostServiceInfo{
			{
				Name:        "nginx",
				UnitName:    "nginx.service",
				LoadState:   "loaded",
				ActiveState: "active",
				SubState:    "running",
				Enabled:     true,
			},
		},
	}, nil
}

func writeMaskedClientTextFrame(t *testing.T, bw *bufio.Writer, payload []byte) {
	t.Helper()
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		t.Fatalf("read mask: %v", err)
	}
	if err := bw.WriteByte(0x81); err != nil { // FIN=1, opcode=text
		t.Fatalf("write ws header byte 0: %v", err)
	}
	n := len(payload)
	switch {
	case n <= 125:
		if err := bw.WriteByte(0x80 | byte(n)); err != nil {
			t.Fatalf("write ws len: %v", err)
		}
	case n <= 65535:
		if err := bw.WriteByte(0x80 | 126); err != nil {
			t.Fatalf("write ws len16 marker: %v", err)
		}
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		if _, err := bw.Write(ext[:]); err != nil {
			t.Fatalf("write ws len16: %v", err)
		}
	default:
		t.Fatalf("payload too large for test helper: %d", n)
	}
	if _, err := bw.Write(mask[:]); err != nil {
		t.Fatalf("write ws mask: %v", err)
	}
	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i&3]
	}
	if _, err := bw.Write(masked); err != nil {
		t.Fatalf("write ws payload: %v", err)
	}
	if err := bw.Flush(); err != nil {
		t.Fatalf("flush ws frame: %v", err)
	}
}

func readServerTextFrame(t *testing.T, br *bufio.Reader) []byte {
	t.Helper()
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		t.Fatalf("read server ws frame hdr: %v", err)
	}
	opcode := hdr[0] & 0x0f
	if opcode != 0x1 {
		t.Fatalf("expected text frame opcode 1, got %d", opcode)
	}
	if hdr[1]&0x80 != 0 {
		t.Fatal("server ws frame must not be masked")
	}
	length := uint64(hdr[1] & 0x7f)
	if length == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			t.Fatalf("read server ws len16: %v", err)
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(br, payload); err != nil {
		t.Fatalf("read server ws payload: %v", err)
	}
	return payload
}

func TestWave2ModulesWiringAuthRBACCacheAndTerminalWS(t *testing.T) {
	pgDSN, pgPool := startEphemeralPostgres(t)
	cacheURL, _ := startEphemeralValkey(t, queue.PolicyAllKeysLRU, false)
	queueURL, _ := startEphemeralValkey(t, queue.PolicyNoEviction, true)
	kek := testMasterKEK(t)

	// Start fake node-agent over a local Unix socket so every Wave 2 gRPC path (including
	// bidirectional OpenTerminalStream) is exercised over real gRPC transport.
	sockPath := filepath.Join(t.TempDir(), "wave2-agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix agent socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	grpcSrv := grpc.NewServer()
	agentv1.RegisterNodeAgentServiceServer(grpcSrv, &wave2FakeAgentServer{})
	go func() { _ = grpcSrv.Serve(ln) }()
	t.Cleanup(grpcSrv.Stop)

	const (
		adminEmail    = "wave2-admin@panel.test"
		adminPassword = "Wave2AdminPassword!2026"
		opEmail       = "wave2-operator@panel.test"
		opPassword    = "Wave2OpPassword!2026"
		otherEmail    = "wave2-other@panel.test"
		otherPassword = "Wave2OtherPassword!2026"
		auditorEmail  = "wave2-auditor@panel.test"
		auditorPass   = "Wave2AuditorPassword!2026"
	)
	t.Setenv("BOOTSTRAP_ADMIN_EMAIL", adminEmail)
	t.Setenv("BOOTSTRAP_ADMIN_PASSWORD", adminPassword)
	t.Setenv("BOOTSTRAP_LOCAL_NODE", "false")

	cfg := config.Config{
		ListenAddr:          "127.0.0.1:0",
		DatabaseURL:         pgDSN,
		CacheRedisURL:       cacheURL,
		QueueRedisURL:       queueURL,
		MasterKEK:           kek,
		AgentSocketPath:     sockPath,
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

	// 1. Verify all 7 Wave 2 modules are non-nil and migration 0002_panel_expansion.sql was applied.
	t.Run("All7ModulesWiredAndMigration0002Applied", func(t *testing.T) {
		if replicaA.Files() == nil || replicaA.Access() == nil || replicaA.Domains() == nil ||
			replicaA.Cron() == nil || replicaA.Databases() == nil || replicaA.Backups() == nil ||
			replicaA.Security() == nil {
			t.Fatal("one or more Wave 2 services are nil on App")
		}

		var applied bool
		if err := pgPool.QueryRow(context.Background(),
			`SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = '0002_panel_expansion.sql')`,
		).Scan(&applied); err != nil {
			t.Fatalf("query schema_migrations: %v", err)
		}
		if !applied {
			t.Fatal("expected migrations/0002_panel_expansion.sql to be applied automatically by BuildApp")
		}

		for _, tbl := range []string{
			"access_accounts",
			"access_ssh_keys",
			"domains_certificates",
			"domains_redirects",
			"apps_nginx_settings",
			"cron_jobs",
			"cron_runs",
			"backup_targets",
			"backup_policies",
			"backup_snapshots",
			"security_firewall_rules",
			"security_site_rules",
			"identity_totp_factors",
		} {
			var exists bool
			if err := pgPool.QueryRow(context.Background(),
				`SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = $1)`,
				tbl,
			).Scan(&exists); err != nil {
				t.Fatalf("check table %s: %v", tbl, err)
			}
			if !exists {
				t.Fatalf("expected Wave 2 table %q to exist after migrations", tbl)
			}
		}
	})

	srvA := httptest.NewServer(replicaA.Handler())
	t.Cleanup(srvA.Close)
	srvB := httptest.NewServer(replicaB.Handler())
	t.Cleanup(srvB.Close)

	adminSess := mustLogin(t, srvA.URL, adminEmail, adminPassword)

	// Enroll a node pointing at our fake Unix-socket gRPC agent.
	resp, body := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/nodes", &adminSess, "", map[string]any{
		"name":    "wave2-node",
		"address": "unix://" + sockPath,
		"role":    string(nodes.RoleBoth),
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll wave2 node: status=%d body=%s", resp.StatusCode, string(body))
	}
	var enrolled struct {
		Node struct {
			ID string `json:"id"`
		} `json:"node"`
	}
	if err := json.Unmarshal(body, &enrolled); err != nil || enrolled.Node.ID == "" {
		t.Fatalf("decode enrolled node: err=%v body=%s", err, string(body))
	}
	nodeID := enrolled.Node.ID

	// Create two zones (Zone A and Zone B) and one app in Zone A.
	resp, body = doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/zones", &adminSess, "", map[string]any{
		"slug":              "wave2-zone-a",
		"name":              "Wave2 Zone A",
		"allowed_domains":   []string{"zonea.test", "*.zonea.test"},
		"assigned_node_ids": []string{nodeID},
		"quota": map[string]int64{
			"max_apps":       10,
			"cpu_millicores": 4000,
			"memory_mb":      8192,
			"disk_gb":        100,
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create zone A: status=%d body=%s", resp.StatusCode, string(body))
	}
	var zoneA struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &zoneA); err != nil || zoneA.ID == "" {
		t.Fatalf("decode zone A: err=%v body=%s", err, string(body))
	}

	resp, body = doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/zones", &adminSess, "", map[string]any{
		"slug":              "wave2-zone-b",
		"name":              "Wave2 Zone B",
		"allowed_domains":   []string{"zoneb.test", "*.zoneb.test"},
		"assigned_node_ids": []string{nodeID},
		"quota": map[string]int64{
			"max_apps":       10,
			"cpu_millicores": 4000,
			"memory_mb":      8192,
			"disk_gb":        100,
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create zone B: status=%d body=%s", resp.StatusCode, string(body))
	}
	var zoneB struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &zoneB); err != nil || zoneB.ID == "" {
		t.Fatalf("decode zone B: err=%v body=%s", err, string(body))
	}

	// Create non-admin users: Zone A operator, Zone B operator (cross-tenant IDOR tester), and global_auditor.
	ctx := context.Background()
	opUser, err := replicaA.Identity().CreateUser(ctx, identity.CreateUserInput{
		Email: opEmail, DisplayName: "Zone A Operator", Password: opPassword,
	})
	if err != nil {
		t.Fatalf("create operator user: %v", err)
	}
	otherUser, err := replicaA.Identity().CreateUser(ctx, identity.CreateUserInput{
		Email: otherEmail, DisplayName: "Zone B Operator", Password: otherPassword,
	})
	if err != nil {
		t.Fatalf("create other user: %v", err)
	}
	auditorUser, err := replicaA.Identity().CreateUser(ctx, identity.CreateUserInput{
		Email: auditorEmail, DisplayName: "Global Auditor", Password: auditorPass,
	})
	if err != nil {
		t.Fatalf("create auditor user: %v", err)
	}

	for _, rb := range []map[string]any{
		{"user_id": opUser.ID, "scope_type": string(tenancy.ScopeZoneCascade), "zone_id": zoneA.ID, "role": string(tenancy.RoleOperator)},
		{"user_id": otherUser.ID, "scope_type": string(tenancy.ScopeZoneCascade), "zone_id": zoneB.ID, "role": string(tenancy.RoleOperator)},
		{"user_id": auditorUser.ID, "scope_type": string(tenancy.ScopeGlobal), "role": string(tenancy.RoleGlobalAuditor)},
	} {
		r, b := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/role-bindings", &adminSess, "", rb)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("create role binding %+v: status=%d body=%s", rb, r.StatusCode, string(b))
		}
	}

	opSess := mustLogin(t, srvA.URL, opEmail, opPassword)
	otherSess := mustLogin(t, srvA.URL, otherEmail, otherPassword)
	auditorSess := mustLogin(t, srvA.URL, auditorEmail, auditorPass)

	// Create an app in Zone A assigned to wave2-node.
	resp, body = doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps", &opSess, "", map[string]any{
		"name":           "Wave2 App",
		"slug":           "wave2-app",
		"zone_id":        zoneA.ID,
		"target_node_id": nodeID,
		"provider_id":    "nodejs",
		"port":           10500,
		"primary_domain": "app.zonea.test",
		"resources": map[string]int{
			"cpu_millicores": 500,
			"memory_mb":      512,
			"disk_gb":        5,
			"tasks_max":      128,
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create wave2 app: status=%d body=%s", resp.StatusCode, string(body))
	}
	var appCreated struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &appCreated); err != nil || appCreated.ID == "" {
		t.Fatalf("decode app: err=%v body=%s", err, string(body))
	}
	appID := appCreated.ID

	// 2. Unauthenticated requests to ALL 7 new modules' routes MUST return 401 Unauthorized.
	t.Run("UnauthenticatedReturns401AcrossAll7Modules", func(t *testing.T) {
		endpoints := []struct {
			method string
			path   string
		}{
			{http.MethodGet, "/api/v1/apps/" + appID + "/files/list"},
			{http.MethodGet, "/api/v1/apps/" + appID + "/access/accounts"},
			{http.MethodGet, "/api/v1/apps/" + appID + "/terminal/ws"},
			{http.MethodGet, "/api/v1/apps/" + appID + "/certificates"},
			{http.MethodGet, "/api/v1/apps/" + appID + "/redirects"},
			{http.MethodGet, "/api/v1/apps/" + appID + "/nginx"},
			{http.MethodGet, "/api/v1/apps/" + appID + "/cron"},
			{http.MethodGet, "/api/v1/apps/" + appID + "/databases"},
			{http.MethodGet, "/api/v1/backup-targets"},
			{http.MethodGet, "/api/v1/apps/" + appID + "/backup-policy"},
			{http.MethodGet, "/api/v1/apps/" + appID + "/backups"},
			{http.MethodGet, "/api/v1/nodes/" + nodeID + "/firewall"},
			{http.MethodGet, "/api/v1/nodes/" + nodeID + "/fail2ban"},
			{http.MethodGet, "/api/v1/nodes/" + nodeID + "/services"},
			{http.MethodGet, "/api/v1/apps/" + appID + "/security/rules"},
			{http.MethodGet, "/api/v1/auth/2fa/status"},
		}
		for _, ep := range endpoints {
			r, b := doJSONRequest(t, ep.method, srvA.URL+ep.path, nil, "", nil)
			if r.StatusCode != http.StatusUnauthorized {
				t.Fatalf("unauthenticated %s %s: status=%d want 401 body=%s", ep.method, ep.path, r.StatusCode, string(b))
			}
			assertNoStoreHeaders(t, r, "unauth "+ep.path)
		}
	})

	// 3. CSRF enforcement on cookie-authenticated mutations across new modules.
	t.Run("CSRFEnforcedOnNewMutations", func(t *testing.T) {
		for _, path := range []string{
			"/api/v1/auth/2fa/setup",
			"/api/v1/backup-targets",
			"/api/v1/nodes/" + nodeID + "/firewall",
			"/api/v1/apps/" + appID + "/redirects",
		} {
			req, err := http.NewRequest(http.MethodPost, srvA.URL+path, strings.NewReader(`{}`))
			if err != nil {
				t.Fatalf("new req %s: %v", path, err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.AddCookie(adminSess.cookie)
			r, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("POST %s without CSRF: %v", path, err)
			}
			_ = r.Body.Close()
			if r.StatusCode != http.StatusForbidden {
				t.Fatalf("POST %s without CSRF: status=%d want 403", path, r.StatusCode)
			}
		}
	})

	// 4. Non-admin requests to global-admin-only endpoints MUST return 403 Forbidden.
	t.Run("NonAdminGlobalAdminEndpointsReturn403", func(t *testing.T) {
		adminOnly := []struct {
			method  string
			path    string
			payload any
		}{
			{http.MethodGet, "/api/v1/nodes/" + nodeID + "/firewall", nil},
			{http.MethodPost, "/api/v1/nodes/" + nodeID + "/firewall", map[string]any{
				"direction": "in", "action": "allow", "protocol": "tcp", "port_range": "443", "source_cidr": "Anywhere",
			}},
			{http.MethodGet, "/api/v1/nodes/" + nodeID + "/fail2ban", nil},
			{http.MethodPost, "/api/v1/nodes/" + nodeID + "/fail2ban/unban", map[string]any{"jail": "sshd", "ip": "198.51.100.42"}},
			{http.MethodGet, "/api/v1/nodes/" + nodeID + "/services", nil},
			{http.MethodPost, "/api/v1/nodes/" + nodeID + "/services/nginx/reload", nil},
			{http.MethodGet, "/api/v1/backup-targets", nil},
			{http.MethodPost, "/api/v1/backup-targets", map[string]any{
				"name": "local-forbidden", "kind": "local", "config": map[string]any{"local_path": "/var/backups/hp"},
			}},
		}
		for _, tc := range []struct {
			label string
			sess  *apiSession
		}{
			{"zone_operator", &opSess},
			{"global_auditor", &auditorSess},
		} {
			for _, ep := range adminOnly {
				r, b := doJSONRequest(t, ep.method, srvA.URL+ep.path, tc.sess, "", ep.payload)
				if r.StatusCode != http.StatusForbidden {
					t.Fatalf("%s %s %s: status=%d want 403 body=%s", tc.label, ep.method, ep.path, r.StatusCode, string(b))
				}
			}
		}
	})

	// 5. Authenticated GET /api/v1/auth/2fa/status returns 200 with strict no-store,
	//    POST /api/v1/auth/2fa/setup works with MASTER_KEK encryption, and unknown /api/v1/auth/* returns 404 no-store.
	t.Run("Auth2FAStatusAndUnknownAuth404", func(t *testing.T) {
		for _, tc := range []struct {
			label string
			sess  *apiSession
		}{
			{"admin", &adminSess},
			{"operator", &opSess},
		} {
			r, b := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/auth/2fa/status", tc.sess, "", nil)
			if r.StatusCode != http.StatusOK {
				t.Fatalf("%s GET /api/v1/auth/2fa/status: status=%d body=%s", tc.label, r.StatusCode, string(b))
			}
			assertNoStoreHeaders(t, r, tc.label+" GET /api/v1/auth/2fa/status")
			var st struct {
				Enabled bool `json:"enabled"`
			}
			if err := json.Unmarshal(b, &st); err != nil {
				t.Fatalf("decode 2fa status: %v body=%s", err, string(b))
			}
			if st.Enabled {
				t.Fatalf("expected fresh user 2FA enabled=false, got true")
			}
		}

		// Setup 2FA for operator and verify no-store + secret + recovery codes.
		rSetup, bSetup := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/auth/2fa/setup", &opSess, "", nil)
		if rSetup.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/v1/auth/2fa/setup: status=%d body=%s", rSetup.StatusCode, string(bSetup))
		}
		assertNoStoreHeaders(t, rSetup, "POST /api/v1/auth/2fa/setup")
		var setupResp struct {
			Secret        string   `json:"secret"`
			OTPAuthURI    string   `json:"otpauth_uri"`
			RecoveryCodes []string `json:"recovery_codes"`
		}
		if err := json.Unmarshal(bSetup, &setupResp); err != nil {
			t.Fatalf("decode 2fa setup: %v", err)
		}
		if setupResp.Secret == "" || !strings.HasPrefix(setupResp.OTPAuthURI, "otpauth://totp/") || len(setupResp.RecoveryCodes) == 0 {
			t.Fatalf("unexpected 2FA setup response: %+v", setupResp)
		}

		// Unknown /api/v1/auth/* endpoint still returns 404 RFC 9457 JSON with no-store.
		r404, b404 := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/auth/does-not-exist", &opSess, "", nil)
		if r404.StatusCode != http.StatusNotFound {
			t.Fatalf("unknown /api/v1/auth/does-not-exist: status=%d want 404 body=%s", r404.StatusCode, string(b404))
		}
		assertNoStoreHeaders(t, r404, "GET /api/v1/auth/does-not-exist")
	})

	// 6. Cross-zone 4-scope IDOR returns 404 fail-closed on per-app Wave 2 routes.
	t.Run("CrossZoneIDORReturns404FailClosed", func(t *testing.T) {
		for _, path := range []string{
			"/api/v1/apps/" + appID + "/files/list",
			"/api/v1/apps/" + appID + "/access/accounts",
			"/api/v1/apps/" + appID + "/certificates",
			"/api/v1/apps/" + appID + "/redirects",
			"/api/v1/apps/" + appID + "/nginx",
			"/api/v1/apps/" + appID + "/cron",
			"/api/v1/apps/" + appID + "/databases",
			"/api/v1/apps/" + appID + "/backups",
			"/api/v1/apps/" + appID + "/security/rules",
		} {
			r, b := doJSONRequest(t, http.MethodGet, srvA.URL+path, &otherSess, "", nil)
			if r.StatusCode != http.StatusNotFound {
				t.Fatalf("cross-zone GET %s: status=%d want 404 body=%s", path, r.StatusCode, string(b))
			}
		}
	})

	// 7. End-to-end functional & cross-replica Pub/Sub cache invalidation across all 7 modules + WebSocket PTY hijack.
	t.Run("All7ModulesEndToEndAndCrossReplicaInvalidation", func(t *testing.T) {
		// 7a. Files module (strict no-store, real gRPC ListDirectory).
		rFiles, bFiles := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/apps/"+appID+"/files/list", &opSess, "", nil)
		if rFiles.StatusCode != http.StatusOK {
			t.Fatalf("GET files/list: status=%d body=%s", rFiles.StatusCode, string(bFiles))
		}
		assertNoStoreHeaders(t, rFiles, "GET /files/list")
		if !strings.Contains(string(bFiles), `"index.js"`) {
			t.Fatalf("expected index.js in files/list, got %s", string(bFiles))
		}

		// 7b. Access module: warm L1 on Replica B, create account on Replica A, verify Pub/Sub L1 invalidation on Replica B.
		rAccB1, bAccB1 := doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appID+"/access/accounts", &opSess, "", nil)
		if rAccB1.StatusCode != http.StatusOK || strings.TrimSpace(string(bAccB1)) != "[]" {
			t.Fatalf("initial GET access/accounts on B: status=%d body=%s", rAccB1.StatusCode, string(bAccB1))
		}
		rAccCreate, bAccCreate := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/"+appID+"/access/accounts", &opSess, "", map[string]any{
			"username": "sftp_wave2",
			"protocol": "sftp",
			"password": "StrongPassword!123",
		})
		if rAccCreate.StatusCode != http.StatusCreated {
			t.Fatalf("POST access/accounts on A: status=%d body=%s", rAccCreate.StatusCode, string(bAccCreate))
		}
		assertNoStoreHeaders(t, rAccCreate, "POST /access/accounts")
		waitForReplicaRead(t, srvB.URL+"/api/v1/apps/"+appID+"/access/accounts", &opSess, `"sftp_wave2"`)

		// 7c. Access WebSocket PTY terminal: verify RFC 6455 Hijack works through full panel-server middleware
		//     (cookie auth + Same-Origin passes and bridges gRPC OpenTerminalStream; cross-origin rejected 403).
		wsReqCross, err := http.NewRequest(http.MethodGet, srvA.URL+"/api/v1/apps/"+appID+"/terminal/ws", nil)
		if err != nil {
			t.Fatalf("new cross-origin ws req: %v", err)
		}
		wsReqCross.AddCookie(opSess.cookie)
		wsReqCross.Header.Set("Origin", "https://evil.example")
		wsReqCross.Header.Set("Connection", "Upgrade")
		wsReqCross.Header.Set("Upgrade", "websocket")
		wsReqCross.Header.Set("Sec-WebSocket-Version", "13")
		wsReqCross.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")))
		rCross, err := http.DefaultClient.Do(wsReqCross)
		if err != nil {
			t.Fatalf("cross-origin ws req: %v", err)
		}
		_ = rCross.Body.Close()
		if rCross.StatusCode != http.StatusForbidden {
			t.Fatalf("cross-origin terminal/ws expected 403, got %d", rCross.StatusCode)
		}
		assertNoStoreHeaders(t, rCross, "cross-origin terminal/ws")

		u, err := url.Parse(srvA.URL)
		if err != nil {
			t.Fatalf("parse srvA URL: %v", err)
		}
		conn, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
		if err != nil {
			t.Fatalf("dial srvA for terminal ws: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		wsKey := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210"))
		rawUpgrade := "GET /api/v1/apps/" + appID + "/terminal/ws HTTP/1.1\r\n" +
			"Host: " + u.Host + "\r\n" +
			"Origin: " + srvA.URL + "\r\n" +
			"Cookie: " + opSess.cookie.Name + "=" + opSess.cookie.Value + "\r\n" +
			"Connection: Upgrade\r\n" +
			"Upgrade: websocket\r\n" +
			"Sec-WebSocket-Version: 13\r\n" +
			"Sec-WebSocket-Key: " + wsKey + "\r\n\r\n"
		if _, err := io.WriteString(conn, rawUpgrade); err != nil {
			t.Fatalf("write ws upgrade: %v", err)
		}
		br := bufio.NewReader(conn)
		bw := bufio.NewWriter(conn)
		statusLine, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read ws status line: %v", err)
		}
		if !strings.Contains(statusLine, "101 Switching Protocols") {
			t.Fatalf("expected 101 Switching Protocols on /terminal/ws, got %q", statusLine)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("read ws response header: %v", err)
			}
			if line == "\r\n" {
				break
			}
		}
		greetingFrame := readServerTextFrame(t, br)
		if !strings.Contains(string(greetingFrame), "welcome:"+appID) {
			t.Fatalf("unexpected terminal greeting frame: %s", string(greetingFrame))
		}
		writeMaskedClientTextFrame(t, bw, []byte(`{"type":"input","data":"whoami\n"}`))
		echoFrame := readServerTextFrame(t, br)
		if !strings.Contains(string(echoFrame), `echo:whoami`) {
			t.Fatalf("unexpected terminal echo frame: %s", string(echoFrame))
		}
		writeMaskedClientTextFrame(t, bw, []byte(`{"type":"close"}`))

		// 7d. Domains module: redirects + nginx settings + live nginx validate + cross-replica invalidation.
		rNgxB1, _ := doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appID+"/nginx", &opSess, "", nil)
		if rNgxB1.StatusCode != http.StatusOK {
			t.Fatalf("GET nginx on B: status=%d", rNgxB1.StatusCode)
		}
		rNgxPut, bNgxPut := doJSONRequest(t, http.MethodPut, srvA.URL+"/api/v1/apps/"+appID+"/nginx", &opSess, "", map[string]any{
			"client_max_body_mb": 128,
			"rate_limit_rps":     50,
		})
		if rNgxPut.StatusCode != http.StatusOK {
			t.Fatalf("PUT nginx on A: status=%d body=%s", rNgxPut.StatusCode, string(bNgxPut))
		}
		waitForReplicaRead(t, srvB.URL+"/api/v1/apps/"+appID+"/nginx", &opSess, `"client_max_body_mb":128`)

		rNgxVal, bNgxVal := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/"+appID+"/nginx/validate", &opSess, "", map[string]any{
			"gzip_enabled": true,
		})
		if rNgxVal.StatusCode != http.StatusOK {
			t.Fatalf("POST nginx/validate: status=%d body=%s", rNgxVal.StatusCode, string(bNgxVal))
		}
		assertNoStoreHeaders(t, rNgxVal, "POST /nginx/validate")
		if !strings.Contains(string(bNgxVal), `"valid":true`) {
			t.Fatalf("expected valid:true in nginx/validate, got %s", string(bNgxVal))
		}

		// 7e. Cron module: warm B, create on A, verify Pub/Sub invalidation on B.
		rCronB1, _ := doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appID+"/cron", &opSess, "", nil)
		if rCronB1.StatusCode != http.StatusOK {
			t.Fatalf("GET cron on B: status=%d", rCronB1.StatusCode)
		}
		rCronCreate, bCronCreate := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/"+appID+"/cron", &opSess, "", map[string]any{
			"name":         "nightly-cleanup",
			"schedule":     "0 2 * * *",
			"command_argv": []string{"/usr/bin/env", "node", "cleanup.js"},
		})
		if rCronCreate.StatusCode != http.StatusCreated {
			t.Fatalf("POST cron on A: status=%d body=%s", rCronCreate.StatusCode, string(bCronCreate))
		}
		waitForReplicaRead(t, srvB.URL+"/api/v1/apps/"+appID+"/cron", &opSess, `"nightly-cleanup"`)

		// 7f. Databases module: warm B, create on A (encrypted DSN + no-store), verify masked list on B.
		rDBB1, _ := doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/apps/"+appID+"/databases", &opSess, "", nil)
		if rDBB1.StatusCode != http.StatusOK {
			t.Fatalf("GET databases on B: status=%d", rDBB1.StatusCode)
		}
		rDBCreate, bDBCreate := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/"+appID+"/databases", &opSess, "", map[string]any{
			"engine":        "postgres",
			"database_name": "wave2_app_db",
			"username":      "wave2_app_usr",
		})
		if rDBCreate.StatusCode != http.StatusCreated {
			t.Fatalf("POST databases on A: status=%d body=%s", rDBCreate.StatusCode, string(bDBCreate))
		}
		assertNoStoreHeaders(t, rDBCreate, "POST /databases")
		waitForReplicaRead(t, srvB.URL+"/api/v1/apps/"+appID+"/databases", &opSess, `"wave2_app_db"`)

		// 7g. Backups module: admin creates encrypted target on A, Pub/Sub invalidates B, operator configures policy.
		rTgtB1, _ := doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/backup-targets", &adminSess, "", nil)
		if rTgtB1.StatusCode != http.StatusOK {
			t.Fatalf("GET backup-targets on B: status=%d", rTgtB1.StatusCode)
		}
		rTgtCreate, bTgtCreate := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/backup-targets", &adminSess, "", map[string]any{
			"name":       "local-primary",
			"kind":       "local",
			"is_default": true,
			"config":     map[string]any{"local_path": "/var/backups/hosting-panel"},
		})
		if rTgtCreate.StatusCode != http.StatusCreated {
			t.Fatalf("POST backup-targets on A: status=%d body=%s", rTgtCreate.StatusCode, string(bTgtCreate))
		}
		assertNoStoreHeaders(t, rTgtCreate, "POST /backup-targets")
		waitForReplicaRead(t, srvB.URL+"/api/v1/backup-targets", &adminSess, `"local-primary"`)

		rSnaps, _ := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/apps/"+appID+"/backups", &opSess, "", nil)
		if rSnaps.StatusCode != http.StatusOK {
			t.Fatalf("GET apps/{id}/backups: status=%d", rSnaps.StatusCode)
		}
		assertNoStoreHeaders(t, rSnaps, "GET /backups")

		// 7h. Security module: firewall (admin + cross-replica Pub/Sub), fail2ban/services (no-store), site rules (per-app).
		rFWB1, _ := doJSONRequest(t, http.MethodGet, srvB.URL+"/api/v1/nodes/"+nodeID+"/firewall", &adminSess, "", nil)
		if rFWB1.StatusCode != http.StatusOK {
			t.Fatalf("GET firewall on B: status=%d", rFWB1.StatusCode)
		}
		rFWCreate, bFWCreate := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/nodes/"+nodeID+"/firewall", &adminSess, "", map[string]any{
			"direction":   "in",
			"action":      "allow",
			"protocol":    "tcp",
			"port_range":  "443",
			"source_cidr": "Anywhere",
			"comment":     "allow-https",
		})
		if rFWCreate.StatusCode != http.StatusCreated {
			t.Fatalf("POST firewall on A: status=%d body=%s", rFWCreate.StatusCode, string(bFWCreate))
		}
		assertNoStoreHeaders(t, rFWCreate, "POST /firewall")
		waitForReplicaRead(t, srvB.URL+"/api/v1/nodes/"+nodeID+"/firewall", &adminSess, `"allow-https"`)

		rF2B, bF2B := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/nodes/"+nodeID+"/fail2ban", &adminSess, "", nil)
		if rF2B.StatusCode != http.StatusOK || !strings.Contains(string(bF2B), `"sshd"`) {
			t.Fatalf("GET fail2ban: status=%d body=%s", rF2B.StatusCode, string(bF2B))
		}
		assertNoStoreHeaders(t, rF2B, "GET /fail2ban")

		rSvc, bSvc := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/nodes/"+nodeID+"/services", &adminSess, "", nil)
		if rSvc.StatusCode != http.StatusOK || !strings.Contains(string(bSvc), `"nginx"`) {
			t.Fatalf("GET services: status=%d body=%s", rSvc.StatusCode, string(bSvc))
		}
		assertNoStoreHeaders(t, rSvc, "GET /services")

		rRule, bRule := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/"+appID+"/security/rules", &opSess, "", map[string]any{
			"kind":        "basic_auth",
			"path_prefix": "/admin",
			"username":    "panelops",
			"password":    "SecretSitePass!99",
			"label":       "Admin Gate",
		})
		if rRule.StatusCode != http.StatusCreated {
			t.Fatalf("POST security/rules: status=%d body=%s", rRule.StatusCode, string(bRule))
		}
		assertNoStoreHeaders(t, rRule, "POST /security/rules")
		if strings.Contains(string(bRule), "SecretSitePass!99") {
			t.Fatalf("site rule response leaked plaintext password: %s", string(bRule))
		}
		waitForReplicaRead(t, srvB.URL+"/api/v1/apps/"+appID+"/security/rules", &opSess, `"Admin Gate"`)

		// 7i. Verify shared identity AuditSink recorded Wave 2 security & access audit events.
		rAudit, bAudit := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/audit?limit=100", &adminSess, "", nil)
		if rAudit.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/audit: status=%d body=%s", rAudit.StatusCode, string(bAudit))
		}
		auditBody := string(bAudit)
		for _, wantAction := range []string{
			`"access.account.create"`,
			`"access.terminal.open"`,
			`"security.firewall.created"`,
			`"security.site_rule.created"`,
			`"auth.2fa.setup"`,
		} {
			if !strings.Contains(auditBody, wantAction) {
				t.Fatalf("expected audit log to contain %s, got: %s", wantAction, auditBody)
			}
		}

		// 7j. Verify FileZilla XML export (no-store, zero password, resolved node host) & backup policy upsert + redirects.
		var createdAcc struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(bAccCreate, &createdAcc); err != nil || createdAcc.ID == "" {
			t.Fatalf("decode created access account: err=%v body=%s", err, string(bAccCreate))
		}
		rFZ, bFZ := doJSONRequest(t, http.MethodGet, srvA.URL+"/api/v1/apps/"+appID+"/access/accounts/"+createdAcc.ID+"/filezilla", &opSess, "", nil)
		if rFZ.StatusCode != http.StatusOK || !strings.Contains(string(bFZ), "<FileZilla3") || strings.Contains(string(bFZ), "<Pass") {
			t.Fatalf("GET filezilla: status=%d body=%s", rFZ.StatusCode, string(bFZ))
		}
		assertNoStoreHeaders(t, rFZ, "GET /filezilla")

		rRed, bRed := doJSONRequest(t, http.MethodPost, srvA.URL+"/api/v1/apps/"+appID+"/redirects", &opSess, "", map[string]any{
			"source_host": "app.zonea.test",
			"source_path": "/old",
			"target_url":  "https://app.zonea.test/new",
			"status_code": 301,
		})
		if rRed.StatusCode != http.StatusCreated {
			t.Fatalf("POST redirects: status=%d body=%s", rRed.StatusCode, string(bRed))
		}
		waitForReplicaRead(t, srvB.URL+"/api/v1/apps/"+appID+"/redirects", &opSess, `"/old"`)

		var createdTgt struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(bTgtCreate, &createdTgt); err != nil || createdTgt.ID == "" {
			t.Fatalf("decode created backup target: err=%v body=%s", err, string(bTgtCreate))
		}
		rPol, bPol := doJSONRequest(t, http.MethodPut, srvA.URL+"/api/v1/apps/"+appID+"/backup-policy", &opSess, "", map[string]any{
			"target_id":       createdTgt.ID,
			"schedule":        "0 3 * * *",
			"retention_count": 7,
		})
		if rPol.StatusCode != http.StatusOK {
			t.Fatalf("PUT backup-policy: status=%d body=%s", rPol.StatusCode, string(bPol))
		}
		waitForReplicaRead(t, srvB.URL+"/api/v1/apps/"+appID+"/backup-policy", &opSess, `"0 3 * * *"`)
	})
}

func waitForReplicaRead(t *testing.T, targetURL string, sess *apiSession, wantSubstr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var lastBody string
	for time.Now().Before(deadline) {
		r, b := doJSONRequest(t, http.MethodGet, targetURL, sess, "", nil)
		lastBody = string(b)
		if r.StatusCode == http.StatusOK && strings.Contains(lastBody, wantSubstr) {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s to contain %s (last body: %s)", targetURL, wantSubstr, lastBody)
}

func TestDeriveAppShortIDParityWithOrchestrator(t *testing.T) {
	cases := []string{
		"app_eb827d27be57fa1b",
		"app-a1b2c3",
		"myblog",
		"550e8400-e29b-41d4-a716-446655440000",
		"app_550e8400-e29b-41d4-a716-446655440000",
		"UPPER-CASE-UUID-550E8400-E29B-41D4-A716-446655440000",
	}

	store := applications.NewMemoryStore()
	ctx := context.Background()
	filesLookup := newFilesAppLookupAdapter(store, nil)
	accessLookup := newAccessAppLookupAdapter(store, nil, nil)
	cronLookup := newCronAppScopeLookupAdapter(store, nil)

	for _, appID := range cases {
		want := orchestrator.DeriveShortID(appID)
		if got := deriveAppShortID(appID); got != want {
			t.Fatalf("deriveAppShortID(%q) = %q, want orchestrator.DeriveShortID = %q", appID, got, want)
		}

		if err := store.CreateApp(ctx, applications.AppSpec{
			ID:           appID,
			Name:         "App " + appID,
			Slug:         "slug-" + want,
			ZoneID:       "zone-1",
			TargetNodeID: "node-1",
			ProviderID:   "nodejs",
			Status:       applications.AppStatusActive,
		}); err != nil {
			t.Fatalf("seed app %q: %v", appID, err)
		}

		fInfo, err := filesLookup.GetApp(ctx, appID)
		if err != nil {
			t.Fatalf("filesLookup.GetApp(%q): %v", appID, err)
		}
		if fInfo.ShortID != want {
			t.Fatalf("filesLookup(%q).ShortID = %q, want %q", appID, fInfo.ShortID, want)
		}

		aInfo, err := accessLookup.GetApp(ctx, appID)
		if err != nil {
			t.Fatalf("accessLookup.GetApp(%q): %v", appID, err)
		}
		if aInfo.ShortID != want {
			t.Fatalf("accessLookup(%q).ShortID = %q, want %q", appID, aInfo.ShortID, want)
		}

		cScope, err := cronLookup.GetAppScope(ctx, appID)
		if err != nil {
			t.Fatalf("cronLookup.GetAppScope(%q): %v", appID, err)
		}
		if cScope.ShortID != want || cScope.Username != "app_"+want || cScope.GroupName != "app_"+want {
			t.Fatalf("cronLookup(%q) = {ShortID:%q User:%q Group:%q}, want short=%q user=app_%s",
				appID, cScope.ShortID, cScope.Username, cScope.GroupName, want, want)
		}
	}
}
