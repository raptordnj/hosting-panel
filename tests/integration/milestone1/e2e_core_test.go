package milestone1_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/platform/storage"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	orchrepo "github.com/hosting-panel/hosting-panel/internal/services/orchestrator/repo"
	"github.com/hosting-panel/hosting-panel/internal/services/telemetry"
)

func TestMilestone1ZoneSubzoneRBACAndCrossReplicaCacheSync(t *testing.T) {
	h := startMilestone1Harness(t)
	ctx := context.Background()

	// 1. Log in as bootstrapped global_admin on Replica A and verify /api/v1/auth/session no-store on Replica B.
	adminSess := mustLogin(t, h.panelAURL, bootstrapAdminEmail, bootstrapAdminPassword)

	resp, body := doJSONRequest(t, http.MethodGet, h.panelBURL+"/api/v1/auth/session", &adminSess, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/session on Replica B: status=%d body=%s", resp.StatusCode, string(body))
	}
	assertNoStoreHeaders(t, resp, "GET /api/v1/auth/session")

	// Mint API token for admin mutations.
	resp, body = doJSONRequest(t, http.MethodPost, h.panelAURL+"/api/v1/auth/tokens", &adminSess, "", map[string]any{
		"name":   "m1-rbac-admin-token",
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
		t.Fatalf("decode token response: err=%v body=%s", err, string(body))
	}
	adminBearer := tokenResp.RawToken

	// 2. Create Zone "acme" and Subzones "staging" and "prod" on Replica A.
	resp, body = doJSONRequest(t, http.MethodPost, h.panelAURL+"/api/v1/zones", nil, adminBearer, tenancy.CreateZoneRequest{
		Slug:           "acme",
		Name:           "Acme Corp",
		AllowedDomains: []string{"acme.test", "*.acme.test"},
		Quota: tenancy.Quota{
			MaxApps:       20,
			CPUMillicores: 8000,
			MemoryMB:      16384,
			DiskGB:        200,
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/zones (acme): status=%d body=%s", resp.StatusCode, string(body))
	}
	var zoneAcme tenancy.Zone
	if err := json.Unmarshal(body, &zoneAcme); err != nil {
		t.Fatalf("decode zone acme: %v", err)
	}

	createSubzone := func(slug, name, domainPattern string) tenancy.Subzone {
		resp, body := doJSONRequest(t, http.MethodPost, h.panelAURL+"/api/v1/zones/"+zoneAcme.ID+"/subzones", nil, adminBearer, tenancy.CreateSubzoneRequest{
			Slug:           slug,
			Name:           name,
			AllowedDomains: []string{domainPattern},
			Quota: tenancy.Quota{
				MaxApps:       5,
				CPUMillicores: 2000,
				MemoryMB:      4096,
				DiskGB:        50,
			},
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("POST subzone %s: status=%d body=%s", slug, resp.StatusCode, string(body))
		}
		var sz tenancy.Subzone
		if err := json.Unmarshal(body, &sz); err != nil {
			t.Fatalf("decode subzone %s: %v", slug, err)
		}
		return sz
	}

	subStaging := createSubzone("staging", "Acme Staging", "*.staging.acme.test")
	subProd := createSubzone("prod", "Acme Production", "*.prod.acme.test")

	// Enroll the live Unix-socket node-agent so created apps reference a real online node.
	resp, body = doJSONRequest(t, http.MethodPost, h.panelAURL+"/api/v1/nodes", nil, adminBearer, nodes.EnrollNodeRequest{
		Name:    "node-local-rbac",
		Address: "unix://" + h.agentSocketPath,
		Role:    nodes.RoleBoth,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/nodes: status=%d body=%s", resp.StatusCode, string(body))
	}
	var nodeBundle nodes.EnrollmentBundle
	if err := json.Unmarshal(body, &nodeBundle); err != nil {
		t.Fatalf("decode node bundle: %v", err)
	}
	nodeID := nodeBundle.Node.ID

	resp, body = doJSONRequest(t, http.MethodPost, h.panelAURL+"/api/v1/nodes/"+nodeID+"/heartbeat", nil, adminBearer, nodes.HeartbeatRequest{
		Status: nodes.StatusOnline,
		OSInfo: nodes.OSInfo{
			Hostname:      "node-local-rbac",
			OSID:          "ubuntu",
			OSVersionID:   "24.04",
			Arch:          "amd64",
			CgroupVersion: 2,
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST heartbeat: status=%d body=%s", resp.StatusCode, string(body))
	}

	// 3. Create 3 apps: direct Zone acme, Subzone staging, Subzone prod.
	createApp := func(req applications.CreateAppRequest) applications.AppSpec {
		resp, body := doJSONRequest(t, http.MethodPost, h.panelAURL+"/api/v1/apps", nil, adminBearer, req)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("POST /api/v1/apps (%s): status=%d body=%s", req.Slug, resp.StatusCode, string(body))
		}
		var app applications.AppSpec
		if err := json.Unmarshal(body, &app); err != nil {
			t.Fatalf("decode app %s: %v", req.Slug, err)
		}
		return app
	}

	appDirect := createApp(applications.CreateAppRequest{
		Name:           "Acme Direct Root App",
		Slug:           "acme-direct",
		ZoneID:         zoneAcme.ID,
		TargetNodeID:   nodeID,
		ProviderID:     "nodejs",
		RuntimeVersion: "22.14.0",
		Port:           11010,
		PrimaryDomain:  "root.acme.test",
		Resources:      applications.ResourceLimits{CPUMillicores: 500, MemoryMB: 512, DiskGB: 5, TasksMax: 128},
	})
	appStaging := createApp(applications.CreateAppRequest{
		Name:           "Acme Staging API",
		Slug:           "staging-api",
		ZoneID:         zoneAcme.ID,
		SubzoneID:      strPtr(subStaging.ID),
		TargetNodeID:   nodeID,
		ProviderID:     "go",
		RuntimeVersion: "1.24.0",
		Port:           11020,
		PrimaryDomain:  "api.staging.acme.test",
		Resources:      applications.ResourceLimits{CPUMillicores: 500, MemoryMB: 512, DiskGB: 5, TasksMax: 128},
	})
	appProd := createApp(applications.CreateAppRequest{
		Name:           "Acme Prod API",
		Slug:           "prod-api",
		ZoneID:         zoneAcme.ID,
		SubzoneID:      strPtr(subProd.ID),
		TargetNodeID:   nodeID,
		ProviderID:     "python",
		RuntimeVersion: "3.13.0",
		Port:           11030,
		PrimaryDomain:  "api.prod.acme.test",
		Resources:      applications.ResourceLimits{CPUMillicores: 500, MemoryMB: 512, DiskGB: 5, TasksMax: 128},
	})

	// 4. Create scoped users: zone_only(acme), subzone_only(acme, staging), composed(zone_only + subzone_only).
	createUser := func(email, password string) identity.User {
		u, err := h.identitySvc.CreateUser(ctx, identity.CreateUserInput{
			Email:       email,
			DisplayName: email,
			Password:    password,
		})
		if err != nil {
			t.Fatalf("CreateUser(%s): %v", email, err)
		}
		return u
	}

	uZoneOnly := createUser("zone-only@acme.test", "ZoneOnlyPass!2026")
	uSubzoneOnly := createUser("subzone-staging@acme.test", "SubzoneOnlyPass!2026")
	uComposed := createUser("composed@acme.test", "ComposedPass!2026")

	grantBinding := func(req tenancy.CreateRoleBindingRequest) tenancy.RoleBinding {
		resp, body := doJSONRequest(t, http.MethodPost, h.panelAURL+"/api/v1/role-bindings", nil, adminBearer, req)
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
		UserID:    uZoneOnly.ID,
		ScopeType: tenancy.ScopeZoneOnly,
		ZoneID:    strPtr(zoneAcme.ID),
		Role:      tenancy.RoleOperator,
	})
	stagingBinding := grantBinding(tenancy.CreateRoleBindingRequest{
		UserID:    uSubzoneOnly.ID,
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(zoneAcme.ID),
		SubzoneID: strPtr(subStaging.ID),
		Role:      tenancy.RoleOperator,
	})
	grantBinding(tenancy.CreateRoleBindingRequest{
		UserID:    uComposed.ID,
		ScopeType: tenancy.ScopeZoneOnly,
		ZoneID:    strPtr(zoneAcme.ID),
		Role:      tenancy.RoleOperator,
	})
	grantBinding(tenancy.CreateRoleBindingRequest{
		UserID:    uComposed.ID,
		ScopeType: tenancy.ScopeSubzoneOnly,
		ZoneID:    strPtr(zoneAcme.ID),
		SubzoneID: strPtr(subStaging.ID),
		Role:      tenancy.RoleOperator,
	})

	sessZoneOnly := mustLogin(t, h.panelAURL, uZoneOnly.Email, "ZoneOnlyPass!2026")
	sessSubzoneOnly := mustLogin(t, h.panelBURL, uSubzoneOnly.Email, "SubzoneOnlyPass!2026")
	sessComposed := mustLogin(t, h.panelAURL, uComposed.Email, "ComposedPass!2026")

	// 5. Assert strict 4-scope RBAC isolation & fail-closed 404 IDOR across both replicas.
	// 5a. zone_only(acme): ONLY direct Zone app, 404 on staging and prod.
	resp, body = doJSONRequest(t, http.MethodGet, h.panelBURL+"/api/v1/apps/"+appDirect.ID, &sessZoneOnly, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("zone_only GET direct app: status=%d body=%s", resp.StatusCode, string(body))
	}
	for label, forbiddenAppID := range map[string]string{"staging": appStaging.ID, "prod": appProd.ID} {
		resp, _ = doJSONRequest(t, http.MethodGet, h.panelBURL+"/api/v1/apps/"+forbiddenAppID, &sessZoneOnly, "", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("zone_only GET %s app MUST return 404 IDOR, got %d", label, resp.StatusCode)
		}
	}
	resp, body = doJSONRequest(t, http.MethodGet, h.panelBURL+"/api/v1/apps", &sessZoneOnly, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("zone_only list apps: status=%d body=%s", resp.StatusCode, string(body))
	}
	var zoneApps []applications.AppSpec
	if err := json.Unmarshal(body, &zoneApps); err != nil || len(zoneApps) != 1 || zoneApps[0].ID != appDirect.ID {
		t.Fatalf("zone_only list apps expected [%s], got err=%v apps=%+v", appDirect.ID, err, zoneApps)
	}

	// 5b. subzone_only(acme, staging): ONLY staging app, 404 on direct Zone, prod, and parent Zone.
	resp, body = doJSONRequest(t, http.MethodGet, h.panelAURL+"/api/v1/apps/"+appStaging.ID, &sessSubzoneOnly, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("subzone_only GET staging app: status=%d body=%s", resp.StatusCode, string(body))
	}
	for label, forbiddenAppID := range map[string]string{"direct": appDirect.ID, "prod": appProd.ID} {
		resp, _ = doJSONRequest(t, http.MethodGet, h.panelAURL+"/api/v1/apps/"+forbiddenAppID, &sessSubzoneOnly, "", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("subzone_only GET %s app MUST return 404 IDOR, got %d", label, resp.StatusCode)
		}
	}
	resp, _ = doJSONRequest(t, http.MethodGet, h.panelAURL+"/api/v1/zones/"+zoneAcme.ID, &sessSubzoneOnly, "", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("subzone_only GET parent zone MUST return 404 IDOR, got %d", resp.StatusCode)
	}
	resp, body = doJSONRequest(t, http.MethodGet, h.panelAURL+"/api/v1/apps", &sessSubzoneOnly, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("subzone_only list apps: status=%d body=%s", resp.StatusCode, string(body))
	}
	var subApps []applications.AppSpec
	if err := json.Unmarshal(body, &subApps); err != nil || len(subApps) != 1 || subApps[0].ID != appStaging.ID {
		t.Fatalf("subzone_only list apps expected [%s], got err=%v apps=%+v", appStaging.ID, err, subApps)
	}

	// 5c. composed zone_only(acme) + subzone_only(acme, staging): exact union (direct + staging), 404 on prod.
	resp, body = doJSONRequest(t, http.MethodGet, h.panelBURL+"/api/v1/apps/"+appDirect.ID, &sessComposed, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("composed GET direct app: status=%d body=%s", resp.StatusCode, string(body))
	}
	resp, body = doJSONRequest(t, http.MethodGet, h.panelBURL+"/api/v1/apps/"+appStaging.ID, &sessComposed, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("composed GET staging app: status=%d body=%s", resp.StatusCode, string(body))
	}
	resp, _ = doJSONRequest(t, http.MethodGet, h.panelBURL+"/api/v1/apps/"+appProd.ID, &sessComposed, "", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("composed GET prod app MUST return 404 IDOR, got %d", resp.StatusCode)
	}
	resp, body = doJSONRequest(t, http.MethodGet, h.panelBURL+"/api/v1/apps", &sessComposed, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("composed list apps: status=%d body=%s", resp.StatusCode, string(body))
	}
	var compApps []applications.AppSpec
	if err := json.Unmarshal(body, &compApps); err != nil || len(compApps) != 2 {
		t.Fatalf("composed list apps expected 2 apps, got err=%v apps=%+v", err, compApps)
	}
	seenIDs := map[string]bool{}
	for _, a := range compApps {
		seenIDs[a.ID] = true
	}
	if !seenIDs[appDirect.ID] || !seenIDs[appStaging.ID] || seenIDs[appProd.ID] {
		t.Fatalf("composed list apps union mismatch: got %+v, want {%s, %s}", seenIDs, appDirect.ID, appStaging.ID)
	}

	// 6. Verify strict Cache-Control: no-store, max-age=0 on /api/v1/apps/{id}/secrets and default masked secret listing.
	const secretVal = "sk_live_m1_top_secret_value_8842"
	resp, body = doJSONRequest(t, http.MethodPut, h.panelAURL+"/api/v1/apps/"+appStaging.ID+"/secrets", &sessSubzoneOnly, "", map[string]string{
		"STRIPE_SECRET": secretVal,
	})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT secrets: status=%d body=%s", resp.StatusCode, string(body))
	}
	assertNoStoreHeaders(t, resp, "PUT /api/v1/apps/{id}/secrets")

	// Verify ciphertext at rest in PostgreSQL never contains plaintext.
	var ciphertext []byte
	if err := h.pgPool.QueryRow(ctx,
		`SELECT ciphertext FROM apps_secrets WHERE app_id = $1 AND key_name = 'STRIPE_SECRET'`,
		appStaging.ID,
	).Scan(&ciphertext); err != nil {
		t.Fatalf("query apps_secrets ciphertext: %v", err)
	}
	if len(ciphertext) == 0 || bytes.Contains(ciphertext, []byte(secretVal)) {
		t.Fatalf("expected encrypted AES-256-GCM ciphertext at rest in apps_secrets")
	}

	// Masked listing masks value by default and sets strict no-store.
	resp, body = doJSONRequest(t, http.MethodGet, h.panelBURL+"/api/v1/apps/"+appStaging.ID+"/secrets/masked", &sessSubzoneOnly, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET masked secrets: status=%d body=%s", resp.StatusCode, string(body))
	}
	assertNoStoreHeaders(t, resp, "GET /api/v1/apps/{id}/secrets/masked")
	if strings.Contains(string(body), secretVal) || !strings.Contains(string(body), applications.MaskedSecretValue) {
		t.Fatalf("masked secrets response invalid: %s", string(body))
	}

	// Decrypted secrets returns plaintext with strict Cache-Control: no-store, max-age=0.
	resp, body = doJSONRequest(t, http.MethodGet, h.panelBURL+"/api/v1/apps/"+appStaging.ID+"/secrets", &sessSubzoneOnly, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET decrypted secrets: status=%d body=%s", resp.StatusCode, string(body))
	}
	assertNoStoreHeaders(t, resp, "GET /api/v1/apps/{id}/secrets")
	var decrypted map[string]string
	if err := json.Unmarshal(body, &decrypted); err != nil || decrypted["STRIPE_SECRET"] != secretVal {
		t.Fatalf("unexpected decrypted secrets: err=%v body=%s", err, string(body))
	}

	// 7. Cross-replica L1 cache invalidation via real Valkey Pub/Sub!
	// Warm tenancy:grants:v1:user:{uid} in L1 on BOTH Replica A and Replica B (L1 TTL = 30s).
	for name, baseURL := range map[string]string{"Replica A": h.panelAURL, "Replica B": h.panelBURL} {
		resp, body = doJSONRequest(t, http.MethodGet, baseURL+"/api/v1/apps/"+appStaging.ID, &sessSubzoneOnly, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("warm %s L1 grant cache failed: status=%d body=%s", name, resp.StatusCode, string(body))
		}
	}

	grantsKey := tenancy.GrantsCacheKey(uSubzoneOnly.ID)
	exists, err := h.cacheClient.Exists(ctx, grantsKey).Result()
	if err != nil || exists != 1 {
		t.Fatalf("expected L2 Cache Valkey key %q to exist before revocation (exists=%d err=%v)", grantsKey, exists, err)
	}

	// Revoke uSubzoneOnly's staging role binding on Replica A!
	revokeAt := time.Now()
	resp, body = doJSONRequest(t, http.MethodDelete, h.panelAURL+"/api/v1/role-bindings/"+stagingBinding.ID, nil, adminBearer, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE /api/v1/role-bindings/%s on Replica A: status=%d body=%s", stagingBinding.ID, resp.StatusCode, string(body))
	}

	// Replica B MUST drop its 30s L1 cache via Valkey Pub/Sub and return 404 within 2s!
	waitUntil(t, 2*time.Second, "Replica B immediately enforces role revocation via Valkey Pub/Sub L1 sync", func() bool {
		r, _ := doJSONRequest(t, http.MethodGet, h.panelBURL+"/api/v1/apps/"+appStaging.ID, &sessSubzoneOnly, "", nil)
		return r.StatusCode == http.StatusNotFound
	})
	elapsed := time.Since(revokeAt)
	t.Logf("Cross-replica Pub/Sub L1 revocation propagated from Replica A -> Replica B in %v (L1 TTL = 30s)", elapsed)
}

func startReadinessResponder(t *testing.T) (int32, func()) {
	t.Helper()
	var (
		ln   net.Listener
		port int32
		err  error
	)
	for attempt := 0; attempt < 50; attempt++ {
		port = allocateManagedPort(t)
		ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			break
		}
	}
	if ln == nil {
		t.Fatalf("bind readiness responder on managed port: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ready"}`))
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	go func() { _ = srv.Serve(ln) }()

	cleanup := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	t.Cleanup(cleanup)
	return port, cleanup
}

func sha256FileHex(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s for sha256: %v", path, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestMilestone1EndToEndDeploymentRollbackCrashFailoverDriftAndAlert(t *testing.T) {
	h := startMilestone1Harness(t)
	ctx := context.Background()

	// 1. Authenticate bootstrap global_admin on Replica A and mint API token.
	adminSess := mustLogin(t, h.panelAURL, bootstrapAdminEmail, bootstrapAdminPassword)
	resp, body := doJSONRequest(t, http.MethodPost, h.panelAURL+"/api/v1/auth/tokens", &adminSess, "", map[string]any{
		"name":   "m1-deploy-admin-token",
		"scopes": []string{"*"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/auth/tokens: status=%d body=%s", resp.StatusCode, string(body))
	}
	var tokenResp struct {
		RawToken string `json:"raw_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil || tokenResp.RawToken == "" {
		t.Fatalf("decode token response: err=%v body=%s", err, string(body))
	}
	adminBearer := tokenResp.RawToken

	// 2. Enroll the live Unix-socket node-agent via panel-server API and mark it online.
	resp, body = doJSONRequest(t, http.MethodPost, h.panelAURL+"/api/v1/nodes", nil, adminBearer, nodes.EnrollNodeRequest{
		Name:    "node-m1-primary",
		Address: "unix://" + h.agentSocketPath,
		Role:    nodes.RoleBoth,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/nodes: status=%d body=%s", resp.StatusCode, string(body))
	}
	var nodeBundle nodes.EnrollmentBundle
	if err := json.Unmarshal(body, &nodeBundle); err != nil {
		t.Fatalf("decode node enrollment bundle: %v", err)
	}
	nodeID := nodeBundle.Node.ID

	resp, body = doJSONRequest(t, http.MethodPost, h.panelAURL+"/api/v1/nodes/"+nodeID+"/heartbeat", nil, adminBearer, nodes.HeartbeatRequest{
		Status: nodes.StatusOnline,
		OSInfo: nodes.OSInfo{
			Hostname:      "node-m1-primary",
			OSID:          "ubuntu",
			OSVersionID:   "24.04",
			Arch:          "amd64",
			CgroupVersion: 2,
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/nodes/%s/heartbeat: status=%d body=%s", nodeID, resp.StatusCode, string(body))
	}

	// 3. Create Zone "acme" and Application "web" targeting the enrolled live node.
	resp, body = doJSONRequest(t, http.MethodPost, h.panelAURL+"/api/v1/zones", nil, adminBearer, tenancy.CreateZoneRequest{
		Slug:           "acme-deploy",
		Name:           "Acme Deploy Zone",
		AllowedDomains: []string{"acme.test", "*.acme.test"},
		Quota: tenancy.Quota{
			MaxApps:       10,
			CPUMillicores: 4000,
			MemoryMB:      8192,
			DiskGB:        100,
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/zones: status=%d body=%s", resp.StatusCode, string(body))
	}
	var zone tenancy.Zone
	if err := json.Unmarshal(body, &zone); err != nil {
		t.Fatalf("decode zone: %v", err)
	}

	// Start a real local HTTP server on a managed localhost port so node-agent Stage 7 HTTP probe hits a real listener.
	liveProbePort, _ := startReadinessResponder(t)
	unreachablePort := allocateManagedPort(t)
	for unreachablePort == liveProbePort {
		unreachablePort = allocateManagedPort(t)
	}

	resp, body = doJSONRequest(t, http.MethodPost, h.panelAURL+"/api/v1/apps", nil, adminBearer, applications.CreateAppRequest{
		Name:           "Acme Web App",
		Slug:           "acme-web",
		ZoneID:         zone.ID,
		TargetNodeID:   nodeID,
		ProviderID:     "nodejs",
		RuntimeVersion: "22.14.0",
		Port:           int(liveProbePort),
		PrimaryDomain:  "web.acme.test",
		Resources: applications.ResourceLimits{
			CPUMillicores: 1000,
			MemoryMB:      512,
			DiskGB:        5,
			TasksMax:      128,
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/apps: status=%d body=%s", resp.StatusCode, string(body))
	}
	var app applications.AppSpec
	if err := json.Unmarshal(body, &app); err != nil {
		t.Fatalf("decode app: %v", err)
	}

	// 4. Set application secrets via panel-server API (encrypted at rest via AES-256-GCM).
	const (
		dbSecretVal  = "postgres://acme:super_secret_pw@db.internal:5432/acme"
		apiSecretVal = "sk_live_m1_deploy_token_9911"
	)
	resp, body = doJSONRequest(t, http.MethodPut, h.panelAURL+"/api/v1/apps/"+app.ID+"/secrets", nil, adminBearer, map[string]string{
		"DATABASE_URL": dbSecretVal,
		"API_KEY":      apiSecretVal,
	})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT /api/v1/apps/%s/secrets: status=%d body=%s", app.ID, resp.StatusCode, string(body))
	}
	assertNoStoreHeaders(t, resp, "PUT /api/v1/apps/{id}/secrets")

	// Seed real release artifact blobs into the shared LocalFSBlobStore.
	blobStore, err := storage.NewLocalFSBlobStore(h.blobDir)
	if err != nil {
		t.Fatalf("NewLocalFSBlobStore: %v", err)
	}
	v1BlobKey := fmt.Sprintf("apps/%s/releases/v1.bin", app.ID)
	v1Meta, err := blobStore.Put(ctx, v1BlobKey, bytes.NewReader([]byte("#!/bin/sh\necho release-v1\n")))
	if err != nil {
		t.Fatalf("blobStore.Put v1: %v", err)
	}
	v2BadBlobKey := fmt.Sprintf("apps/%s/releases/v2-bad.bin", app.ID)
	v2BadMeta, err := blobStore.Put(ctx, v2BadBlobKey, bytes.NewReader([]byte("#!/bin/sh\necho release-v2-bad\n")))
	if err != nil {
		t.Fatalf("blobStore.Put v2-bad: %v", err)
	}

	pollWorkflowStatus := func(wfID string, wantStatus workflows.WorkflowStatus, timeout time.Duration) workflows.Workflow {
		t.Helper()
		var latest workflows.Workflow
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			r, b := doJSONRequest(t, http.MethodGet, h.panelBURL+"/api/v1/workflows/"+wfID, nil, adminBearer, nil)
			if r.StatusCode != http.StatusOK {
				t.Fatalf("GET /api/v1/workflows/%s: status=%d body=%s", wfID, r.StatusCode, string(b))
			}
			assertNoStoreHeaders(t, r, "GET /api/v1/workflows/{id}")
			if err := json.Unmarshal(b, &latest); err != nil {
				t.Fatalf("decode workflow %s: %v body=%s", wfID, err, string(b))
			}
			if latest.Status == wantStatus {
				return latest
			}
			if latest.Status == workflows.StatusFailed || latest.Status == workflows.StatusDeadLettered ||
				(latest.Status == workflows.StatusRolledBack && wantStatus != workflows.StatusRolledBack) ||
				(latest.Status == workflows.StatusSucceeded && wantStatus != workflows.StatusSucceeded) {
				var lastErr string
				_ = h.pgPool.QueryRow(ctx, `SELECT last_error FROM orchestrator_workflows WHERE id = $1`, wfID).Scan(&lastErr)
				t.Fatalf("workflow %s reached unexpected terminal status %s (want %s): last_error=%q\norchA logs:\n%s\norchB logs:\n%s\nagent logs:\n%s",
					wfID, latest.Status, wantStatus, lastErr, h.orchA.logs.String(), h.orchB.logs.String(), h.nodeAgent.logs.String())
			}
			time.Sleep(50 * time.Millisecond)
		}
		var lastErr string
		_ = h.pgPool.QueryRow(ctx, `SELECT last_error FROM orchestrator_workflows WHERE id = $1`, wfID).Scan(&lastErr)
		t.Fatalf("timed out waiting for workflow %s to reach %s (current=%s last_error=%q)\norchA logs:\n%s\norchB logs:\n%s\nagent logs:\n%s",
			wfID, wantStatus, latest.Status, lastErr, h.orchA.logs.String(), h.orchB.logs.String(), h.nodeAgent.logs.String())
		return latest
	}

	// Warm apps:spec:v1:{appId} in Cache Valkey before v1 deploy so we can prove Stage 9 evicts it post-commit.
	resp, body = doJSONRequest(t, http.MethodGet, h.panelAURL+"/api/v1/apps/"+app.ID, nil, adminBearer, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("warm GET /api/v1/apps/%s: status=%d body=%s", app.ID, resp.StatusCode, string(body))
	}
	specCacheKey := applications.CacheKeySpec(app.ID)
	if exists, err := h.cacheClient.Exists(ctx, specCacheKey).Result(); err != nil || exists != 1 {
		t.Fatalf("expected %q warm in Cache Valkey before deploy, exists=%d err=%v", specCacheKey, exists, err)
	}

	// 5. Trigger v1 deployment via panel-server -> panel:workflows:v1 -> live orchestrator -> live node-agent!
	resp, body = doJSONRequest(t, http.MethodPost, h.panelAURL+"/api/v1/apps/"+app.ID+"/deploy", nil, adminBearer, workflows.DeployRequest{
		IdempotencyKey: "m1-deploy-v1",
		ReleaseID:      "v1",
		ArtifactBlobID: v1BlobKey,
		ArtifactSHA256: v1Meta.SHA256,
		ArtifactType:   "blob",
		SkipBuild:      true,
		ExecStart:      []string{"/usr/bin/env", "node", "server.js"},
		ReadinessProbe: &workflows.ReadinessProbe{
			ProbeType:             "http",
			Host:                  "127.0.0.1",
			Port:                  liveProbePort,
			Path:                  "/healthz",
			ExpectedStatusCode:    200,
			ExpectedBodySubstring: `"ready"`,
			TimeoutMS:             2000,
		},
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /api/v1/apps/%s/deploy (v1): status=%d body=%s", app.ID, resp.StatusCode, string(body))
	}
	assertNoStoreHeaders(t, resp, "POST /api/v1/apps/{id}/deploy")
	var wfV1 workflows.Workflow
	if err := json.Unmarshal(body, &wfV1); err != nil {
		t.Fatalf("decode v1 deploy workflow: %v", err)
	}

	// Verify plaintext secrets were NEVER written into orchestrator_workflows.payload_json!
	var rawWfPayload []byte
	if err := h.pgPool.QueryRow(ctx, `SELECT payload_json FROM orchestrator_workflows WHERE id = $1`, wfV1.ID).Scan(&rawWfPayload); err != nil {
		t.Fatalf("query orchestrator_workflows.payload_json: %v", err)
	}
	if bytes.Contains(rawWfPayload, []byte(dbSecretVal)) || bytes.Contains(rawWfPayload, []byte(apiSecretVal)) {
		t.Fatalf("plaintext app secrets leaked into orchestrator_workflows.payload_json!")
	}

	// Poll GET /api/v1/workflows/{id} on Replica B until SUCCEEDED.
	pollWorkflowStatus(wfV1.ID, workflows.StatusSucceeded, 15*time.Second)

	// Verify Stage 9 evicted apps:spec:v1:{appId} from Cache Valkey post-commit!
	if exists, err := h.cacheClient.Exists(ctx, specCacheKey).Result(); err != nil || exists != 0 {
		t.Fatalf("expected Stage 9 to evict %q from Cache Valkey, exists=%d err=%v", specCacheKey, exists, err)
	}

	// Assert on disk: 0640 secrets file exists with expected decrypted env vars.
	secretsPath := filepath.Join(h.secretsDir, app.ID+".env")
	secInfo, err := os.Stat(secretsPath)
	if err != nil {
		t.Fatalf("stat secrets file %s: %v", secretsPath, err)
	}
	if gotMode := secInfo.Mode().Perm(); gotMode != 0o640 {
		t.Fatalf("secrets file mode = %04o, want 0640", gotMode)
	}
	secContentBytes, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatalf("read secrets file: %v", err)
	}
	wantSecContent := fmt.Sprintf("API_KEY=%s\nDATABASE_URL=%s\n", apiSecretVal, dbSecretVal)
	if string(secContentBytes) != wantSecContent {
		t.Fatalf("secrets file content mismatch:\ngot:  %q\nwant: %q", string(secContentBytes), wantSecContent)
	}

	// Assert on disk: atomic current symlink points to release v1!
	currentLink := filepath.Join(h.appsRoot, app.ID, "current")
	expectedV1ReleaseDir := filepath.Join(h.appsRoot, app.ID, "releases", "v1")
	linkTarget, err := os.Readlink(currentLink)
	if err != nil {
		t.Fatalf("readlink %s: %v", currentLink, err)
	}
	if linkTarget != expectedV1ReleaseDir {
		t.Fatalf("current symlink = %q, want %q", linkTarget, expectedV1ReleaseDir)
	}

	// Assert managed Nginx config and hardened systemd unit were written on disk.
	nginxLivePath := filepath.Join(h.nginxManagedDir, app.ID+".conf")
	nginxBytes, err := os.ReadFile(nginxLivePath)
	if err != nil {
		t.Fatalf("read managed nginx config %s: %v", nginxLivePath, err)
	}
	if !strings.Contains(string(nginxBytes), "server_name web.acme.test;") {
		t.Fatalf("managed nginx config missing server_name:\n%s", string(nginxBytes))
	}

	unitV1Path := filepath.Join(h.systemdDir, fmt.Sprintf("app-%s-v1.service", app.ID))
	unitBytes, err := os.ReadFile(unitV1Path)
	if err != nil {
		t.Fatalf("read systemd unit %s: %v", unitV1Path, err)
	}
	if !strings.Contains(string(unitBytes), "NoNewPrivileges=true") ||
		!strings.Contains(string(unitBytes), filepath.Join(h.appsRoot, app.ID, "shared")) {
		t.Fatalf("rendered systemd unit missing hardening or dynamic ReadWritePaths:\n%s", string(unitBytes))
	}

	// 6. Trigger broken deployment (v2-bad failing Stage 7 readiness probe on unreachable port) -> ROLLED_BACK!
	resp, body = doJSONRequest(t, http.MethodPost, h.panelAURL+"/api/v1/apps/"+app.ID+"/deploy", nil, adminBearer, workflows.DeployRequest{
		IdempotencyKey: "m1-deploy-v2-bad",
		ReleaseID:      "v2-bad",
		ArtifactBlobID: v2BadBlobKey,
		ArtifactSHA256: v2BadMeta.SHA256,
		ArtifactType:   "blob",
		SkipBuild:      true,
		ExecStart:      []string{"/usr/bin/env", "node", "server.js"},
		ReadinessProbe: &workflows.ReadinessProbe{
			ProbeType:          "http",
			Host:               "127.0.0.1",
			Port:               unreachablePort,
			Path:               "/healthz",
			ExpectedStatusCode: 200,
			TimeoutMS:          500,
		},
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /api/v1/apps/%s/deploy (v2-bad): status=%d body=%s", app.ID, resp.StatusCode, string(body))
	}
	var wfV2Bad workflows.Workflow
	if err := json.Unmarshal(body, &wfV2Bad); err != nil {
		t.Fatalf("decode v2-bad deploy workflow: %v", err)
	}

	pollWorkflowStatus(wfV2Bad.ID, workflows.StatusRolledBack, 15*time.Second)

	// Assert current symlink STILL points to v1 after automatic Stage 7 rollback!
	linkTargetAfterBad, err := os.Readlink(currentLink)
	if err != nil {
		t.Fatalf("readlink current after v2-bad rollback: %v", err)
	}
	if linkTargetAfterBad != expectedV1ReleaseDir {
		t.Fatalf("after v2-bad rollback, current symlink = %q, want %q", linkTargetAfterBad, expectedV1ReleaseDir)
	}
	// Assert v1 secrets remain intact on disk with mode 0640.
	secAfterBad, err := os.ReadFile(secretsPath)
	if err != nil || string(secAfterBad) != wantSecContent {
		t.Fatalf("after v2-bad rollback, secrets file corrupted: err=%v got=%q", err, string(secAfterBad))
	}

	// 7. Live orchestrator crash-failover: seed an expired RUNNING workflow owned by dead instance "orch-dead"
	//    with Stages 1-3 already checkpointed SUCCEEDED in PostgreSQL, and assert live Orch A/Orch B sweeper
	//    reclaims the lease and drives Stages 4-9 to SUCCEEDED on the real node-agent!
	agentClient, closeAgent := h.dialNodeAgent(t)
	defer closeAgent()

	shortID := orchestrator.DeriveShortID(app.ID)
	ensureResp, err := agentClient.EnsureAppUser(ctx, &agentv1.EnsureAppUserRequest{
		AppId:   app.ID,
		ShortId: shortID,
	})
	if err != nil {
		t.Fatalf("EnsureAppUser for crash-failover pre-stage: %v", err)
	}
	v3Artifact := []byte("#!/bin/sh\necho release-v3-failover\n")
	v3Sum := sha256.Sum256(v3Artifact)
	v3SHA := hex.EncodeToString(v3Sum[:])
	stageV3Resp, err := agentClient.StageRelease(ctx, &agentv1.StageReleaseRequest{
		AppId:          app.ID,
		ReleaseId:      "v3-failover",
		SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB,
		InlineArtifact: v3Artifact,
		ExpectedSha256: v3SHA,
		Uid:            ensureResp.GetUid(),
		Gid:            ensureResp.GetGid(),
	})
	if err != nil {
		t.Fatalf("StageRelease v3-failover pre-stage: %v", err)
	}

	pgWfStore, err := orchrepo.NewPostgresWorkflowStore(h.pgPool)
	if err != nil {
		t.Fatalf("NewPostgresWorkflowStore: %v", err)
	}

	v3Payload, err := json.Marshal(orchestrator.DeployPayload{
		AppID:          app.ID,
		ShortID:        shortID,
		ReleaseID:      "v3-failover",
		TargetNodeID:   nodeID,
		BuildNodeID:    nodeID,
		ProviderID:     "nodejs",
		RuntimeVersion: "22.14.0",
		SourceType:     agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB,
		ExpectedSHA256: v3SHA,
		BuildCommand:   []string{"/usr/bin/env", "echo", "failover-stage4-build-ok"},
		WorkingDir:     ".",
		Env: map[string]string{
			"DATABASE_URL": dbSecretVal,
			"API_KEY":      apiSecretVal,
			"RELEASE_TAG":  "v3-failover",
		},
		ExecStart:    []string{"/usr/bin/env", "node", "server.js"},
		ServiceType:  "simple",
		Port:         liveProbePort,
		Domains:      []string{"web.acme.test"},
		UpstreamKind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP,
		ReadinessProbe: orchestrator.ProbeConfig{
			ProbeType:             agentv1.ProbeType_PROBE_TYPE_HTTP,
			Host:                  "127.0.0.1",
			Port:                  liveProbePort,
			Path:                  "/healthz",
			ExpectedStatusCode:    200,
			ExpectedBodySubstring: `"ready"`,
			TimeoutMS:             2000,
		},
		RetentionCount: 5,
	})
	if err != nil {
		t.Fatalf("marshal v3-failover deploy payload: %v", err)
	}

	// Seed workflow with a future lease first so live Orch A/Orch B sweepers cannot reclaim it
	// before Stages 1-3 checkpoints are durably written, then atomically expire the lease.
	const orphanWfID = "wf-m1-crash-failover-v3"
	if err := pgWfStore.CreateWorkflow(ctx, orchestrator.Workflow{
		ID:             orphanWfID,
		WorkflowType:   orchestrator.WorkflowDeployApp,
		AppID:          app.ID,
		NodeID:         nodeID,
		BuildNodeID:    nodeID,
		IdempotencyKey: "m1-crash-failover-v3",
		Status:         orchestrator.StatusRunning,
		CurrentStage:   orchestrator.StageBuild,
		Attempt:        1,
		MaxAttempts:    3,
		LeaseOwner:     "orch-dead",
		LeaseExpiresAt: time.Now().UTC().Add(5 * time.Minute),
		PayloadJSON:    v3Payload,
	}); err != nil {
		t.Fatalf("CreateWorkflow orphan failover: %v", err)
	}

	s1Out, _ := json.Marshal(map[string]any{
		"target_node_id":      nodeID,
		"build_node_id":       nodeID,
		"target_uid":          ensureResp.GetUid(),
		"target_gid":          ensureResp.GetGid(),
		"target_username":     ensureResp.GetUsername(),
		"target_group_name":   ensureResp.GetGroupName(),
		"target_app_dir":      ensureResp.GetAppDir(),
		"target_releases_dir": ensureResp.GetReleasesDir(),
		"target_shared_dir":   ensureResp.GetSharedDir(),
		"target_logs_dir":     ensureResp.GetLogsDir(),
		"build_uid":           ensureResp.GetUid(),
		"build_gid":           ensureResp.GetGid(),
		"build_releases_dir":  ensureResp.GetReleasesDir(),
		"target_port":         liveProbePort,
	})
	s2Out, _ := json.Marshal(map[string]any{
		"target_release_dir": stageV3Resp.GetReleaseDir(),
		"build_release_dir":  stageV3Resp.GetReleaseDir(),
	})
	s3Out, _ := json.Marshal(map[string]any{
		"build_release_dir": stageV3Resp.GetReleaseDir(),
		"artifact_sha256":   v3SHA,
		"size_bytes":        stageV3Resp.GetSizeBytes(),
	})
	for _, st := range []orchestrator.WorkflowStep{
		{WorkflowID: orphanWfID, StageName: orchestrator.StageLockValidate, Status: orchestrator.StepSucceeded, Attempt: 1, OutputJSON: s1Out, StartedAt: time.Now().UTC().Add(-10 * time.Second), FinishedAt: time.Now().UTC().Add(-9 * time.Second)},
		{WorkflowID: orphanWfID, StageName: orchestrator.StagePrepareRelease, Status: orchestrator.StepSucceeded, Attempt: 1, OutputJSON: s2Out, StartedAt: time.Now().UTC().Add(-9 * time.Second), FinishedAt: time.Now().UTC().Add(-8 * time.Second)},
		{WorkflowID: orphanWfID, StageName: orchestrator.StageAcquireArtifact, Status: orchestrator.StepSucceeded, Attempt: 1, OutputJSON: s3Out, StartedAt: time.Now().UTC().Add(-8 * time.Second), FinishedAt: time.Now().UTC().Add(-7 * time.Second)},
	} {
		if err := pgWfStore.RecordStep(ctx, st); err != nil {
			t.Fatalf("RecordStep %s: %v", st.StageName, err)
		}
	}

	// Simulate orch-dead's lease expiring so live Orch A / Orch B sweepers reclaim and resume Stages 4-9.
	if _, err := h.pgPool.Exec(ctx,
		`UPDATE orchestrator_workflows SET lease_expires_at = NOW() - INTERVAL '5 seconds' WHERE id = $1`,
		orphanWfID,
	); err != nil {
		t.Fatalf("expire orphan workflow lease: %v", err)
	}

	// Wait for live Orch A or Orch B sweeper to reclaim the expired lease and complete Stages 4-9!
	var recovered orchestrator.Workflow
	waitUntil(t, 15*time.Second, "live Orch A/Orch B sweeper reclaims orch-dead workflow and drives Stages 4-9 to SUCCEEDED", func() bool {
		wf, err := pgWfStore.GetWorkflow(ctx, orphanWfID)
		if err != nil {
			return false
		}
		if wf.Status == orchestrator.StatusSucceeded {
			recovered = wf
			return true
		}
		if wf.Status == orchestrator.StatusFailed || wf.Status == orchestrator.StatusRolledBack || wf.Status == orchestrator.StatusDeadLettered {
			t.Fatalf("failover workflow %s entered unexpected terminal status %s (owner=%s err=%q)\norchA logs:\n%s\norchB logs:\n%s\nagent logs:\n%s",
				orphanWfID, wf.Status, wf.LeaseOwner, wf.LastError, h.orchA.logs.String(), h.orchB.logs.String(), h.nodeAgent.logs.String())
		}
		return false
	})

	if recovered.LeaseOwner != "orch-a" && recovered.LeaseOwner != "orch-b" {
		t.Fatalf("expected reclaimed lease_owner to be orch-a or orch-b, got %q", recovered.LeaseOwner)
	}
	t.Logf("Crash-failover workflow %s reclaimed and completed by live replica %q", orphanWfID, recovered.LeaseOwner)

	// Confirm Stages 1-3 stayed at attempt 1 (skipped on resume) and Stages 4-9 all succeeded at attempt 2!
	steps, err := pgWfStore.ListSteps(ctx, orphanWfID)
	if err != nil {
		t.Fatalf("ListSteps(%s): %v", orphanWfID, err)
	}
	stepByStage := make(map[orchestrator.StageName]orchestrator.WorkflowStep, len(steps))
	for _, st := range steps {
		stepByStage[st.StageName] = st
	}
	for _, skipped := range []orchestrator.StageName{
		orchestrator.StageLockValidate,
		orchestrator.StagePrepareRelease,
		orchestrator.StageAcquireArtifact,
	} {
		st, ok := stepByStage[skipped]
		if !ok || st.Status != orchestrator.StepSucceeded || st.Attempt != 1 {
			t.Fatalf("expected pre-checkpointed stage %s to stay SUCCEEDED attempt=1 (not re-run), got ok=%v st=%+v", skipped, ok, st)
		}
	}
	for _, resumed := range []orchestrator.StageName{
		orchestrator.StageBuild,
		orchestrator.StageStageSecrets,
		orchestrator.StageProvisionStage,
		orchestrator.StageBootProbe,
		orchestrator.StageAtomicCutover,
		orchestrator.StagePostDeployPrune,
	} {
		st, ok := stepByStage[resumed]
		if !ok || st.Status != orchestrator.StepSucceeded || st.Attempt < 2 {
			t.Fatalf("expected resumed stage %s SUCCEEDED with attempt>=2, got ok=%v st=%+v", resumed, ok, st)
		}
	}

	// Assert current symlink on disk now points to v3-failover!
	linkTargetAfterFailover, err := os.Readlink(currentLink)
	if err != nil {
		t.Fatalf("readlink current after failover: %v", err)
	}
	if linkTargetAfterFailover != stageV3Resp.GetReleaseDir() {
		t.Fatalf("after failover, current symlink = %q, want %q", linkTargetAfterFailover, stageV3Resp.GetReleaseDir())
	}

	// 8. Tamper with managed Nginx & secrets files on disk -> CheckDrift over live Unix socket ->
	//    publish alert event onto panel:alerts:v1 -> live telemetry-service delivers HMAC-SHA256 webhook!
	cleanSecretsSHA := sha256FileHex(t, secretsPath)
	cleanNginxSHA := sha256FileHex(t, nginxLivePath)

	cleanDriftResp, err := agentClient.CheckDrift(ctx, &agentv1.CheckDriftRequest{
		AppId: app.ID,
		Assets: []*agentv1.ManagedAsset{
			{
				AssetType:      "secrets_env",
				Path:           secretsPath,
				ExpectedSha256: cleanSecretsSHA,
				ExpectedMode:   0o640,
			},
			{
				AssetType:      "nginx_site",
				Path:           nginxLivePath,
				ExpectedSha256: cleanNginxSHA,
				ExpectedMode:   0o644,
			},
		},
	})
	if err != nil {
		t.Fatalf("CheckDrift (clean): %v", err)
	}
	if cleanDriftResp.GetDrifted() || len(cleanDriftResp.GetItems()) != 0 {
		t.Fatalf("expected zero drift before tampering, got drifted=%v items=%+v", cleanDriftResp.GetDrifted(), cleanDriftResp.GetItems())
	}

	// Tamper with BOTH the secrets file (content + permissions 0640 -> 0644) and the managed Nginx config!
	if err := os.WriteFile(secretsPath, []byte("TAMPERED_SECRET=evil\n"), 0o640); err != nil {
		t.Fatalf("tamper secrets content: %v", err)
	}
	if err := os.Chmod(secretsPath, 0o644); err != nil {
		t.Fatalf("tamper secrets mode: %v", err)
	}
	if err := os.WriteFile(nginxLivePath, []byte("# manually tampered nginx site\nserver { listen 80; }\n"), 0o644); err != nil {
		t.Fatalf("tamper nginx config: %v", err)
	}

	driftResp, err := agentClient.CheckDrift(ctx, &agentv1.CheckDriftRequest{
		AppId: app.ID,
		Assets: []*agentv1.ManagedAsset{
			{
				AssetType:      "secrets_env",
				Path:           secretsPath,
				ExpectedSha256: cleanSecretsSHA,
				ExpectedMode:   0o640,
			},
			{
				AssetType:      "nginx_site",
				Path:           nginxLivePath,
				ExpectedSha256: cleanNginxSHA,
				ExpectedMode:   0o644,
			},
		},
	})
	if err != nil {
		t.Fatalf("CheckDrift (tampered): %v", err)
	}
	if !driftResp.GetDrifted() {
		t.Fatalf("expected drifted=true after tampering secrets & nginx config")
	}

	seenDriftKinds := map[agentv1.DriftKind]bool{}
	panelDriftItems := make([]nodes.DriftItem, 0, len(driftResp.GetItems()))
	for _, item := range driftResp.GetItems() {
		seenDriftKinds[item.GetDriftKind()] = true
		var kind nodes.DriftKind
		switch item.GetDriftKind() {
		case agentv1.DriftKind_DRIFT_KIND_CHECKSUM_MISMATCH:
			kind = nodes.DriftKindChecksumMismatch
		case agentv1.DriftKind_DRIFT_KIND_PERMISSION_DRIFT:
			kind = nodes.DriftKindPermissionDrift
		case agentv1.DriftKind_DRIFT_KIND_MISSING_FILE:
			kind = nodes.DriftKindMissingFile
		case agentv1.DriftKind_DRIFT_KIND_UNIT_STATE_DRIFT:
			kind = nodes.DriftKindUnitStateDrift
		}
		if kind != "" {
			panelDriftItems = append(panelDriftItems, nodes.DriftItem{
				AssetType:     item.GetAssetType(),
				Path:          item.GetPath(),
				DriftKind:     kind,
				ExpectedValue: item.GetExpectedValue(),
				ActualValue:   item.GetActualValue(),
				Detail:        item.GetDetail(),
			})
		}
	}
	if !seenDriftKinds[agentv1.DriftKind_DRIFT_KIND_CHECKSUM_MISMATCH] {
		t.Fatalf("expected CHECKSUM_MISMATCH in CheckDrift items, got %+v", driftResp.GetItems())
	}
	if !seenDriftKinds[agentv1.DriftKind_DRIFT_KIND_PERMISSION_DRIFT] {
		t.Fatalf("expected PERMISSION_DRIFT in CheckDrift items, got %+v", driftResp.GetItems())
	}

	// Report drift to panel-server API so it is persisted in nodes_drift_reports.
	resp, body = doJSONRequest(t, http.MethodPost, h.panelAURL+"/api/v1/nodes/"+nodeID+"/drift", nil, adminBearer, nodes.RecordDriftRequest{
		AppID:   app.ID,
		Drifted: true,
		Items:   panelDriftItems,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/nodes/%s/drift: status=%d body=%s", nodeID, resp.StatusCode, string(body))
	}

	// Publish structured DRIFT_DETECTED alert event onto durable Queue Valkey stream panel:alerts:v1!
	driftAlert := telemetry.AlertEvent{
		ID:               "alert-m1-drift-001",
		AppID:            app.ID,
		NodeID:           nodeID,
		Condition:        telemetry.ConditionDriftDetected,
		Severity:         telemetry.SeverityCritical,
		DeduplicationKey: app.ID + ":DRIFT_DETECTED",
		Summary:          fmt.Sprintf("detected %d configuration/permission drift item(s) on %s", len(driftResp.GetItems()), app.ID),
		Detail:           "CHECKSUM_MISMATCH and PERMISSION_DRIFT detected on managed secrets & nginx assets",
		Value:            float64(len(driftResp.GetItems())),
		Threshold:        1,
		FiredAt:          time.Now().UTC().Truncate(time.Millisecond),
	}
	alertPayload, err := json.Marshal(driftAlert)
	if err != nil {
		t.Fatalf("marshal drift alert: %v", err)
	}

	streamQ := queue.NewRedisStreamQueue(h.queueClient)
	if _, err := streamQ.Enqueue(ctx, "panel:alerts:v1", alertPayload); err != nil {
		t.Fatalf("Enqueue drift alert onto panel:alerts:v1: %v", err)
	}

	// Assert live telemetry-service subprocess delivers signed HMAC-SHA256 webhook to httptest.Server!
	select {
	case got := <-h.webhooksCh:
		if got.Method != http.MethodPost {
			t.Fatalf("webhook HTTP method = %q, want POST", got.Method)
		}
		if !telemetry.VerifyHMACSHA256(h.webhookSecret, got.Body, got.Signature) {
			t.Fatalf("webhook HMAC-SHA256 verification failed: sig=%q body=%s", got.Signature, string(got.Body))
		}
		if got.EventID != driftAlert.ID {
			t.Fatalf("webhook %s = %q, want %q", telemetry.HeaderEventID, got.EventID, driftAlert.ID)
		}
		if got.DedupKey != driftAlert.DeduplicationKey {
			t.Fatalf("webhook %s = %q, want %q", telemetry.HeaderDedupKey, got.DedupKey, driftAlert.DeduplicationKey)
		}
		var decoded telemetry.AlertEvent
		if err := json.Unmarshal(got.Body, &decoded); err != nil {
			t.Fatalf("decode webhook alert JSON: %v body=%s", err, string(got.Body))
		}
		if decoded.ID != driftAlert.ID || decoded.AppID != app.ID || decoded.NodeID != nodeID || decoded.Condition != telemetry.ConditionDriftDetected {
			t.Fatalf("decoded webhook alert mismatch: got %+v, want %+v", decoded, driftAlert)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for live telemetry-service HMAC-SHA256 webhook delivery\ntelemetry logs:\n%s",
			h.telemetrySvc.logs.String())
	}

	// Verify alert message was ACKed in panel:alerts:v1 consumer group and persisted in PostgreSQL telemetry_alerts!
	waitUntil(t, 5*time.Second, "telemetry-service XACKs panel:alerts:v1 and persists telemetry_alerts row", func() bool {
		pending, pErr := h.queueClient.XPending(ctx, "panel:alerts:v1", "telemetry").Result()
		if pErr != nil || pending.Count != 0 {
			return false
		}
		var dispatchedAt *time.Time
		err := h.pgPool.QueryRow(ctx,
			`SELECT last_dispatched_at FROM telemetry_alerts WHERE id = $1`,
			driftAlert.ID,
		).Scan(&dispatchedAt)
		return err == nil && dispatchedAt != nil
	})
}
