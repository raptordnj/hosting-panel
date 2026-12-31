package fullstack_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/jackc/pgx/v5/pgconn"
)

func pgErrSQLState(err error) string {
	if err == nil {
		return "ALLOWED"
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return err.Error()
}

func TestDockerAppsFullStackAndChaos(t *testing.T) {
	repoRoot, err := findRepoRoot()
	if err != nil {
		t.Fatalf("findRepoRoot: %v", err)
	}

	// 1. Compile panel-addon CLI and the real Tier-2 addon-docker-apps daemon binary.
	workDir := t.TempDir()
	panelAddonBin := filepath.Join(workDir, "panel-addon")
	compileBinaryForTest(t, repoRoot, "./cmd/panel-addon", panelAddonBin)

	stagingDir := filepath.Join(workDir, "stage-docker-apps")
	if err := os.MkdirAll(stagingDir, 0o755); err != nil {
		t.Fatalf("MkdirAll stagingDir: %v", err)
	}
	dockerAppsBin := filepath.Join(stagingDir, "addon-docker-apps")
	compileBinaryForTest(t, repoRoot, "./addons/docker-apps", dockerAppsBin)

	// 2. Generate Ed25519 keys via panel-addon keygen, sign, verify, and install into PANEL_ADDONS_DIR.
	keysDir := filepath.Join(workDir, "keys")
	kgOut, err := exec.Command(panelAddonBin, "keygen", "--out-dir", keysDir, "--key-id", "docker-apps-fs-2026", "--json").CombinedOutput()
	if err != nil {
		t.Fatalf("panel-addon keygen failed: %v\n%s", err, string(kgOut))
	}
	var kg struct {
		PrivateKeyPath string `json:"private_key_path"`
		TrustedKeys    string `json:"trusted_keys"`
	}
	if err := json.Unmarshal(kgOut, &kg); err != nil {
		t.Fatalf("decode keygen JSON: %v\n%s", err, string(kgOut))
	}

	if out, err := exec.Command(
		panelAddonBin, "sign",
		"--dir", stagingDir,
		"--key", kg.PrivateKeyPath,
		"--key-id", "docker-apps-fs-2026",
		"--binary", "addon-docker-apps",
	).CombinedOutput(); err != nil {
		t.Fatalf("panel-addon sign failed: %v\n%s", err, string(out))
	}

	if out, err := exec.Command(
		panelAddonBin, "verify",
		"--dir", stagingDir,
		"--trusted-keys", kg.TrustedKeys,
	).CombinedOutput(); err != nil {
		t.Fatalf("panel-addon verify failed: %v\n%s", err, string(out))
	}

	addonsDir := filepath.Join(workDir, "addons")
	if out, err := exec.Command(
		panelAddonBin, "install",
		"--src", stagingDir,
		"--addons-dir", addonsDir,
		"--trusted-keys", kg.TrustedKeys,
	).CombinedOutput(); err != nil {
		t.Fatalf("panel-addon install failed: %v\n%s", err, string(out))
	}

	// 3. Spin up real ephemeral PostgreSQL + Dual Valkey + live DryRunOS node-agent + live panel-server.
	pgDSN, pgPool := startEphemeralPostgres(t)
	cacheURL, _ := startEphemeralValkey(t, "da-cache", queue.PolicyAllKeysLRU, false)
	queueURL, _ := startEphemeralValkey(t, "da-queue", queue.PolicyNoEviction, true)

	// Seed a sibling addon schema to verify cross-addon PG role confinement alongside public.identity_users.
	ctx := context.Background()
	for _, stmt := range []string{
		`CREATE SCHEMA IF NOT EXISTS addon_sibling_docker_probe`,
		`REVOKE ALL ON SCHEMA addon_sibling_docker_probe FROM PUBLIC`,
		`CREATE TABLE IF NOT EXISTS addon_sibling_docker_probe.secrets (id TEXT PRIMARY KEY, secret TEXT NOT NULL)`,
		`INSERT INTO addon_sibling_docker_probe.secrets (id, secret) VALUES ('s1', 'isolated-secret') ON CONFLICT DO NOTHING`,
	} {
		if _, err := pgPool.Exec(ctx, stmt); err != nil {
			t.Fatalf("seed sibling schema (%s): %v", stmt, err)
		}
	}

	// Isolated host directories for live DryRunOS node-agent.
	agentBaseDir := filepath.Join(workDir, "agent")
	appsRoot := filepath.Join(agentBaseDir, "apps")
	backupsDir := filepath.Join(agentBaseDir, "backups")
	dumpsDir := filepath.Join(agentBaseDir, "dumps")
	secretsDir := filepath.Join(agentBaseDir, "secrets")
	nginxManagedDir := filepath.Join(agentBaseDir, "nginx-managed")
	nginxStagingDir := filepath.Join(agentBaseDir, "nginx-staging")
	systemdDir := filepath.Join(agentBaseDir, "systemd")
	lockDir := filepath.Join(agentBaseDir, "locks")
	cgroupRoot := filepath.Join(agentBaseDir, "cgroup")
	accessStateDir := filepath.Join(agentBaseDir, "access-state")
	accessCfgDir := filepath.Join(agentBaseDir, "access-cfg")
	for _, dir := range []string{
		appsRoot, backupsDir, dumpsDir, secretsDir,
		nginxManagedDir, nginxStagingDir, systemdDir, lockDir,
		cgroupRoot, accessStateDir, accessCfgDir,
	} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	agentSockDir := makeShortTempDir(t, "hpfs-da-ag-*")
	agentSocketPath := filepath.Join(agentSockDir, "agent.sock")
	nodeAgentProc := startManagedProc(t, "node-agent-docker-apps", compiledBins.nodeAgent, []string{
		"--unix-socket=" + agentSocketPath,
		"--socket-mode=0660",
		"--dry-run-os=true",
		"--apps-root=" + appsRoot,
		"--backups-dir=" + backupsDir,
		"--dumps-dir=" + dumpsDir,
		"--secrets-dir=" + secretsDir,
		"--nginx-managed-dir=" + nginxManagedDir,
		"--nginx-staging-dir=" + nginxStagingDir,
		"--systemd-dir=" + systemdDir,
		"--lock-dir=" + lockDir,
		"--cgroup-root=" + cgroupRoot,
		"--ssh-config-path=" + filepath.Join(accessCfgDir, "sshd_hosting_panel.conf"),
		"--proftpd-config-path=" + filepath.Join(accessCfgDir, "proftpd_hosting_panel.conf"),
		"--proftpd-auth-user-file=" + filepath.Join(accessCfgDir, "proftpd.passwd"),
		"--access-state-dir=" + accessStateDir,
	}, nil)
	waitForNodeAgentReady(t, agentSocketPath, nodeAgentProc, 10*time.Second)

	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatalf("rand KEK: %v", err)
	}
	kekB64 := base64.StdEncoding.EncodeToString(kek)
	runtimeDir := makeShortTempDir(t, "hpfs-da-rt-*")
	blobDir := filepath.Join(workDir, "blobs")
	if err := os.MkdirAll(blobDir, 0o750); err != nil {
		t.Fatalf("mkdir blobDir: %v", err)
	}

	port := allocateFreePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	baseURL := "http://" + addr

	panelEnv := []string{
		"DATABASE_URL=" + pgDSN,
		"CACHE_REDIS_URL=" + cacheURL,
		"QUEUE_REDIS_URL=" + queueURL,
		"MASTER_KEK=" + kekB64,
		"BLOB_STORE_DIR=" + blobDir,
		"AGENT_SOCKET_PATH=" + agentSocketPath,
		"BOOTSTRAP_LOCAL_NODE=true",
		"SESSION_COOKIE_SECURE=false",
		"BOOTSTRAP_ADMIN_EMAIL=" + bootstrapAdminEmail,
		"BOOTSTRAP_ADMIN_PASSWORD=" + bootstrapAdminPassword,
		"PANEL_LISTEN_ADDR=" + addr,
		"PANEL_ADDONS_DIR=" + addonsDir,
		"PANEL_ADDON_TRUSTED_KEYS=" + kg.TrustedKeys,
		"PANEL_ADDON_RUNTIME_DIR=" + runtimeDir,
		"PANEL_ADDON_RESTART_BACKOFF_MS=1500",
		"PANEL_ADDON_BREAKER_COOLDOWN_MS=2500",
	}

	panelProc := startManagedProc(t, "panel-server-docker-apps", compiledBins.panelServer, nil, panelEnv)
	waitForHTTPReady(t, baseURL+"/readyz", panelProc, 25*time.Second)

	adminSess := loginAs(t, baseURL, bootstrapAdminEmail, bootstrapAdminPassword)

	// 4. Verify addon_role_docker_apps least-privilege PostgreSQL schema confinement.
	t.Run("PostgreSQLSchemaConfinement", func(t *testing.T) {
		var canLogin, isSuper, createDB, createRole bool
		if err := pgPool.QueryRow(
			ctx,
			`SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = 'addon_role_docker_apps'`,
		).Scan(&canLogin, &isSuper, &createDB, &createRole); err != nil {
			t.Fatalf("lookup addon_role_docker_apps in pg_roles: %v", err)
		}
		if !canLogin || isSuper || createDB || createRole {
			t.Fatalf("unexpected addon_role_docker_apps flags: canLogin=%v super=%v createDB=%v createRole=%v",
				canLogin, isSuper, createDB, createRole)
		}

		tx, err := pgPool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin confinement tx: %v", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()

		if _, err := tx.Exec(ctx, `SET LOCAL ROLE addon_role_docker_apps`); err != nil {
			t.Fatalf("SET LOCAL ROLE addon_role_docker_apps: %v", err)
		}

		// Own schema addon_docker_apps MUST be accessible.
		var appCount int
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM addon_docker_apps.docker_apps`).Scan(&appCount); err != nil {
			t.Fatalf("addon_role_docker_apps must be able to read addon_docker_apps.docker_apps: %v", err)
		}

		// Reading public.identity_users MUST fail with PostgreSQL 42501 (insufficient_privilege).
		if _, err := tx.Exec(ctx, `SAVEPOINT sp_public_users`); err != nil {
			t.Fatalf("savepoint sp_public_users: %v", err)
		}
		_, pubUsersErr := tx.Exec(ctx, `SELECT id FROM public.identity_users LIMIT 1`)
		if got := pgErrSQLState(pubUsersErr); got != "42501" {
			t.Fatalf("SELECT public.identity_users as addon_role_docker_apps = %q, want SQLSTATE 42501", got)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT sp_public_users`); err != nil {
			t.Fatalf("rollback savepoint sp_public_users: %v", err)
		}

		// Reading sibling addon schema MUST fail with PostgreSQL 42501.
		if _, err := tx.Exec(ctx, `SAVEPOINT sp_sibling`); err != nil {
			t.Fatalf("savepoint sp_sibling: %v", err)
		}
		_, sibErr := tx.Exec(ctx, `SELECT secret FROM addon_sibling_docker_probe.secrets LIMIT 1`)
		if got := pgErrSQLState(sibErr); got != "42501" {
			t.Fatalf("SELECT sibling schema as addon_role_docker_apps = %q, want SQLSTATE 42501", got)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT sp_sibling`); err != nil {
			t.Fatalf("rollback savepoint sp_sibling: %v", err)
		}

		// Creating tables in public MUST fail with PostgreSQL 42501.
		if _, err := tx.Exec(ctx, `SAVEPOINT sp_public_ddl`); err != nil {
			t.Fatalf("savepoint sp_public_ddl: %v", err)
		}
		_, pubDDLErr := tx.Exec(ctx, `CREATE TABLE public.docker_apps_escape_probe (id INT)`)
		if got := pgErrSQLState(pubDDLErr); got != "42501" {
			t.Fatalf("CREATE TABLE in public as addon_role_docker_apps = %q, want SQLSTATE 42501", got)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT sp_public_ddl`); err != nil {
			t.Fatalf("rollback savepoint sp_public_ddl: %v", err)
		}
	})

	// 5. Verify GET /api/v1/addons, GET /api/v1/ui/manifest (4 slots), and GET /api/v1/addons/docker-apps/ui/entry.js.
	t.Run("AddonRegistrationManifestAndESM", func(t *testing.T) {
		st, hdr, body := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons", nil)
		if st != http.StatusOK {
			t.Fatalf("GET /api/v1/addons status=%d body=%s", st, string(body))
		}
		assertNoStore(t, hdr, "GET /api/v1/addons")

		var listResp struct {
			Addons []struct {
				ID     string `json:"id"`
				Tier   string `json:"tier"`
				Status string `json:"status"`
				Health struct {
					State   string            `json:"state"`
					Details map[string]string `json:"details"`
				} `json:"health"`
			} `json:"addons"`
		}
		if err := json.Unmarshal(body, &listResp); err != nil {
			t.Fatalf("decode /api/v1/addons: %v", err)
		}
		foundDockerApps := false
		for _, a := range listResp.Addons {
			if a.ID == "docker-apps" {
				foundDockerApps = true
				if a.Tier != "out_of_process" || a.Status != "enabled" || a.Health.State != "healthy" {
					t.Fatalf("unexpected docker-apps addon state: %+v", a)
				}
			}
		}
		if !foundDockerApps {
			t.Fatalf("docker-apps not listed in /api/v1/addons: %s", string(body))
		}

		// Verify 0600 Unix socket permissions for addon-docker-apps.
		sockPath := filepath.Join(runtimeDir, "docker-apps.sock")
		sockInfo, err := os.Lstat(sockPath)
		if err != nil {
			t.Fatalf("stat docker-apps unix socket %q: %v", sockPath, err)
		}
		if sockInfo.Mode().Perm() != 0o600 {
			t.Fatalf("docker-apps socket mode = %04o, want 0600", sockInfo.Mode().Perm())
		}

		// Verify GET /api/v1/ui/manifest exposes all 4 typed UI slots for docker-apps.
		st, hdr, uiBody := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/ui/manifest", nil)
		if st != http.StatusOK {
			t.Fatalf("GET /api/v1/ui/manifest status=%d body=%s", st, string(uiBody))
		}
		assertNoStore(t, hdr, "GET /api/v1/ui/manifest")

		var manifest struct {
			Slots map[string][]struct {
				ID       string `json:"id"`
				Slot     string `json:"slot"`
				AddonID  string `json:"addon_id"`
				EntryURL string `json:"entry_url"`
			} `json:"slots"`
		}
		if err := json.Unmarshal(uiBody, &manifest); err != nil {
			t.Fatalf("decode /api/v1/ui/manifest: %v", err)
		}
		requiredSlots := map[string]string{
			"sidebar.primary":         "docker-apps-nav",
			"wizard.app_types":        "docker-app-type",
			"dashboard.widgets":       "docker-apps-summary",
			"command_palette.actions": "deploy-docker-app",
		}
		for slotName, expectedID := range requiredSlots {
			matched := false
			for _, item := range manifest.Slots[slotName] {
				if item.AddonID == "docker-apps" && item.ID == expectedID && item.EntryURL == "/api/v1/addons/docker-apps/ui/entry.js" {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("expected slot %q with id=%q for docker-apps in /api/v1/ui/manifest, got %+v",
					slotName, expectedID, manifest.Slots[slotName])
			}
		}

		// Verify GET /api/v1/addons/docker-apps/ui/entry.js headers & ESM content.
		req, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/addons/docker-apps/ui/entry.js", nil)
		if err != nil {
			t.Fatalf("NewRequest entry.js: %v", err)
		}
		resp, err := adminSess.client.Do(req)
		if err != nil {
			t.Fatalf("GET /api/v1/addons/docker-apps/ui/entry.js: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		jsBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read entry.js: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET entry.js status=%d body=%s", resp.StatusCode, string(jsBytes))
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/javascript; charset=utf-8" {
			t.Fatalf("entry.js Content-Type = %q, want %q", ct, "application/javascript; charset=utf-8")
		}
		if nosniff := resp.Header.Get("X-Content-Type-Options"); nosniff != "nosniff" {
			t.Fatalf("entry.js X-Content-Type-Options = %q, want nosniff", nosniff)
		}
		assertNoStore(t, resp.Header, "GET /api/v1/addons/docker-apps/ui/entry.js")
		if !strings.Contains(string(jsBytes), "export const ADDON_ID = 'docker-apps'") {
			t.Fatalf("entry.js missing expected ESM export; first 200 bytes: %q", string(jsBytes[:min(200, len(jsBytes))]))
		}
	})

	// 6. Verify HostBroker -> node-agent CapabilityPolicyGate end-to-end: engine/status, nodes, templates, validate/compose.
	var targetNodeID string
	t.Run("HostBrokerAndComposeLinter", func(t *testing.T) {
		st, hdr, body := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/docker-apps/engine/status", nil)
		if st != http.StatusOK {
			t.Fatalf("GET /engine/status status=%d body=%s", st, string(body))
		}
		assertNoStore(t, hdr, "GET /engine/status")
		var engResp struct {
			BrokerConnected bool `json:"broker_connected"`
			Engine          struct {
				Installed        bool   `json:"installed"`
				DaemonRunning    bool   `json:"daemon_running"`
				Engine           string `json:"engine"`
				ComposeAvailable bool   `json:"compose_available"`
				DryRun           bool   `json:"dry_run"`
			} `json:"engine"`
		}
		if err := json.Unmarshal(body, &engResp); err != nil {
			t.Fatalf("decode /engine/status: %v", err)
		}
		if !engResp.BrokerConnected || !engResp.Engine.Installed || !engResp.Engine.DaemonRunning || !engResp.Engine.DryRun {
			t.Fatalf("unexpected /engine/status payload: %+v (body=%s)", engResp, string(body))
		}

		st, hdr, body = doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/docker-apps/nodes", nil)
		if st != http.StatusOK {
			t.Fatalf("GET /nodes status=%d body=%s", st, string(body))
		}
		assertNoStore(t, hdr, "GET /nodes")
		var nodesResp struct {
			BrokerConnected bool `json:"broker_connected"`
			Count           int  `json:"count"`
			Nodes           []struct {
				ID      string `json:"id"`
				Status  string `json:"status"`
				IsLocal bool   `json:"is_local"`
			} `json:"nodes"`
		}
		if err := json.Unmarshal(body, &nodesResp); err != nil {
			t.Fatalf("decode /nodes: %v", err)
		}
		if !nodesResp.BrokerConnected || nodesResp.Count < 1 || len(nodesResp.Nodes) < 1 {
			t.Fatalf("expected >= 1 broker node, got %+v (body=%s)", nodesResp, string(body))
		}
		targetNodeID = nodesResp.Nodes[0].ID

		st, _, body = doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/docker-apps/templates", nil)
		if st != http.StatusOK {
			t.Fatalf("GET /templates status=%d body=%s", st, string(body))
		}
		var tplResp struct {
			Count     int `json:"count"`
			Templates []struct {
				ID    string `json:"id"`
				Image string `json:"image"`
			} `json:"templates"`
		}
		if err := json.Unmarshal(body, &tplResp); err != nil {
			t.Fatalf("decode /templates: %v", err)
		}
		if tplResp.Count < 4 {
			t.Fatalf("expected curated templates catalog, got count=%d body=%s", tplResp.Count, string(body))
		}

		// Reject unsafe Compose YAML (privileged: true, network_mode: host, /var/run/docker.sock).
		unsafeYAML := `
services:
  evil:
    image: alpine:3.20
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
`
		st, hdr, body = doJSON(t, baseURL, adminSess, http.MethodPost, "/api/v1/addons/docker-apps/validate/compose", map[string]any{
			"compose_yaml": unsafeYAML,
		})
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for unsafe Compose YAML, got %d body=%s", st, string(body))
		}
		assertNoStore(t, hdr, "POST /validate/compose (unsafe)")
		var badVal struct {
			Valid      bool     `json:"valid"`
			Violations []string `json:"violations"`
		}
		if err := json.Unmarshal(body, &badVal); err != nil {
			t.Fatalf("decode unsafe validate/compose: %v", err)
		}
		joined := strings.ToLower(strings.Join(badVal.Violations, "\n"))
		if badVal.Valid || !strings.Contains(joined, "privileged") || !strings.Contains(joined, "network_mode") || !strings.Contains(joined, "docker.sock") {
			t.Fatalf("expected privileged, network_mode, and docker.sock violations, got %+v", badVal)
		}

		// Accept clean rootless Compose YAML.
		safeYAML := `
services:
  web:
    image: nginx:1.27-alpine
    ports:
      - "127.0.0.1:18080:80"
`
		st, hdr, body = doJSON(t, baseURL, adminSess, http.MethodPost, "/api/v1/addons/docker-apps/validate/compose", map[string]any{
			"compose_yaml": safeYAML,
		})
		if st != http.StatusOK {
			t.Fatalf("expected 200 for clean Compose YAML, got %d body=%s", st, string(body))
		}
		assertNoStore(t, hdr, "POST /validate/compose (clean)")
		var okVal struct {
			Valid    bool     `json:"valid"`
			Services []string `json:"services"`
		}
		if err := json.Unmarshal(body, &okVal); err != nil || !okVal.Valid || !containsString(okVal.Services, "web") {
			t.Fatalf("unexpected clean validate/compose response: %+v body=%s", okVal, string(body))
		}
	})

	// 7. Full app lifecycle: create -> encrypted/masked env -> deploy v1 (Nginx vhost on disk) ->
	//    status/stats/logs/exec (no-store) -> deploy v2 -> rollback to v1 -> stop -> start.
	const appID = "demo-web"
	const secretPlain = "super-secret-token-2026-xyz"
	var depV1ID string

	t.Run("FullAppLifecycleDeployRollbackAndSecrets", func(t *testing.T) {
		st, hdr, body := doJSON(t, baseURL, adminSess, http.MethodPost, "/api/v1/addons/docker-apps/apps", map[string]any{
			"id":             appID,
			"name":           "Demo Web",
			"node_id":        targetNodeID,
			"deploy_mode":    "image",
			"image":          "nginx:1.27-alpine",
			"container_port": 80,
			"domain":         "demo-web.docker.test",
			"health_path":    "/",
			"limits": map[string]any{
				"cpus":       0.5,
				"memory_mb":  256,
				"pids_limit": 128,
			},
		})
		if st != http.StatusCreated {
			t.Fatalf("POST /apps status=%d body=%s", st, string(body))
		}
		assertNoStore(t, hdr, "POST /apps")

		// PUT /apps/{id}/env with secret + plain variable -> verify encrypted at rest & masked on GET.
		st, hdr, body = doJSON(t, baseURL, adminSess, http.MethodPut, "/api/v1/addons/docker-apps/apps/"+appID+"/env", map[string]any{
			"env": []map[string]any{
				{"key": "APP_ENV", "value": "production", "is_secret": false},
				{"key": "API_SECRET", "value": secretPlain, "is_secret": true},
			},
		})
		if st != http.StatusOK {
			t.Fatalf("PUT /apps/%s/env status=%d body=%s", appID, st, string(body))
		}
		assertNoStore(t, hdr, "PUT /apps/{id}/env")
		if strings.Contains(string(body), secretPlain) {
			t.Fatalf("PUT /env response leaked plaintext secret: %s", string(body))
		}

		// Verify encrypted at rest in addon_docker_apps.docker_env_vars.
		var storedPlain string
		var storedCipher []byte
		if err := pgPool.QueryRow(
			ctx,
			`SELECT value_plain, value_ciphertext FROM addon_docker_apps.docker_env_vars WHERE app_id = $1 AND env_key = 'API_SECRET'`,
			appID,
		).Scan(&storedPlain, &storedCipher); err != nil {
			t.Fatalf("query stored secret in addon_docker_apps.docker_env_vars: %v", err)
		}
		if storedPlain != "" || len(storedCipher) == 0 || strings.Contains(string(storedCipher), secretPlain) {
			t.Fatalf("expected API_SECRET encrypted at rest (plain=%q cipherLen=%d)", storedPlain, len(storedCipher))
		}

		// GET /apps/{id}/env -> Cache-Control: no-store, max-age=0 and secret masked as ********.
		st, hdr, body = doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/docker-apps/apps/"+appID+"/env", nil)
		if st != http.StatusOK {
			t.Fatalf("GET /apps/%s/env status=%d body=%s", appID, st, string(body))
		}
		assertNoStore(t, hdr, "GET /apps/{id}/env")
		var envResp struct {
			Env []struct {
				Key      string `json:"key"`
				Value    string `json:"value"`
				IsSecret bool   `json:"is_secret"`
			} `json:"env"`
		}
		if err := json.Unmarshal(body, &envResp); err != nil {
			t.Fatalf("decode GET /env: %v", err)
		}
		foundPlain, foundMasked := false, false
		for _, ev := range envResp.Env {
			if ev.Key == "APP_ENV" && ev.Value == "production" && !ev.IsSecret {
				foundPlain = true
			}
			if ev.Key == "API_SECRET" && ev.Value == "********" && ev.IsSecret {
				foundMasked = true
			}
		}
		if !foundPlain || !foundMasked || strings.Contains(string(body), secretPlain) {
			t.Fatalf("unexpected GET /env masking result: %s", string(body))
		}

		// POST /apps/{id}/deploy (v1) -> creates real staged Nginx vhost /docker-demo-web.conf on disk!
		st, hdr, body = doJSON(t, baseURL, adminSess, http.MethodPost, "/api/v1/addons/docker-apps/apps/"+appID+"/deploy", map[string]any{})
		if st != http.StatusOK {
			t.Fatalf("POST /apps/%s/deploy v1 status=%d body=%s", appID, st, string(body))
		}
		assertNoStore(t, hdr, "POST /apps/{id}/deploy v1")

		var deployV1 struct {
			OK  bool `json:"ok"`
			App struct {
				Status          string `json:"status"`
				Image           string `json:"image"`
				ActiveReleaseID string `json:"active_release_id"`
				ContainerName   string `json:"container_name"`
				NginxConfigPath string `json:"nginx_config_path"`
				HostPort        int    `json:"host_port"`
			} `json:"app"`
			Deployment struct {
				ID            string `json:"id"`
				ReleaseNumber int    `json:"release_number"`
				Status        string `json:"status"`
			} `json:"deployment"`
		}
		if err := json.Unmarshal(body, &deployV1); err != nil {
			t.Fatalf("decode deploy v1: %v", err)
		}
		if !deployV1.OK || deployV1.App.Status != "running" || deployV1.Deployment.Status != "succeeded" || deployV1.Deployment.ReleaseNumber != 1 {
			t.Fatalf("unexpected deploy v1 response: %+v (body=%s)", deployV1, string(body))
		}
		depV1ID = deployV1.Deployment.ID

		expectedVhostPath := filepath.Join(nginxManagedDir, "docker-"+appID+".conf")
		if deployV1.App.NginxConfigPath != expectedVhostPath {
			t.Fatalf("nginx_config_path = %q, want %q", deployV1.App.NginxConfigPath, expectedVhostPath)
		}
		vhostBytes, err := os.ReadFile(expectedVhostPath)
		if err != nil {
			t.Fatalf("expected staged Nginx vhost file at %q: %v", expectedVhostPath, err)
		}
		vhostStr := string(vhostBytes)
		if !strings.Contains(vhostStr, "server_name demo-web.docker.test;") ||
			!strings.Contains(vhostStr, fmt.Sprintf("proxy_pass http://127.0.0.1:%d;", deployV1.App.HostPort)) {
			t.Fatalf("unexpected Nginx vhost content:\n%s", vhostStr)
		}

		// Live diagnostics: GET /status, /stats, /logs, POST /exec (all strictly no-store).
		st, hdr, body = doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/docker-apps/apps/"+appID+"/status", nil)
		if st != http.StatusOK || !strings.Contains(string(body), `"running":true`) {
			t.Fatalf("GET /apps/%s/status status=%d body=%s", appID, st, string(body))
		}
		assertNoStore(t, hdr, "GET /apps/{id}/status")

		st, hdr, body = doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/docker-apps/apps/"+appID+"/stats", nil)
		if st != http.StatusOK || !strings.Contains(string(body), `"stats"`) {
			t.Fatalf("GET /apps/%s/stats status=%d body=%s", appID, st, string(body))
		}
		assertNoStore(t, hdr, "GET /apps/{id}/stats")

		st, hdr, body = doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/docker-apps/apps/"+appID+"/logs?tail=50", nil)
		if st != http.StatusOK || !strings.Contains(string(body), "[dry-run]") {
			t.Fatalf("GET /apps/%s/logs status=%d body=%s", appID, st, string(body))
		}
		assertNoStore(t, hdr, "GET /apps/{id}/logs")

		st, hdr, body = doJSON(t, baseURL, adminSess, http.MethodPost, "/api/v1/addons/docker-apps/apps/"+appID+"/exec", map[string]any{
			"command": []string{"echo", "hello-docker-apps"},
		})
		if st != http.StatusOK {
			t.Fatalf("POST /apps/%s/exec status=%d body=%s", appID, st, string(body))
		}
		assertNoStore(t, hdr, "POST /apps/{id}/exec")
		var execResp struct {
			ExitCode int    `json:"exit_code"`
			Stdout   string `json:"stdout"`
		}
		if err := json.Unmarshal(body, &execResp); err != nil || execResp.ExitCode != 0 || !strings.Contains(execResp.Stdout, "[dry-run] exec echo ok") {
			t.Fatalf("unexpected POST /exec response: %+v body=%s", execResp, string(body))
		}

		// POST /apps/{id}/deploy (v2 with upgraded image).
		st, hdr, body = doJSON(t, baseURL, adminSess, http.MethodPost, "/api/v1/addons/docker-apps/apps/"+appID+"/deploy", map[string]any{
			"image": "nginx:1.27.3-alpine",
		})
		if st != http.StatusOK {
			t.Fatalf("POST /apps/%s/deploy v2 status=%d body=%s", appID, st, string(body))
		}
		assertNoStore(t, hdr, "POST /apps/{id}/deploy v2")
		var deployV2 struct {
			OK  bool `json:"ok"`
			App struct {
				Image           string `json:"image"`
				ActiveReleaseID string `json:"active_release_id"`
			} `json:"app"`
			Deployment struct {
				ID            string `json:"id"`
				ReleaseNumber int    `json:"release_number"`
			} `json:"deployment"`
		}
		if err := json.Unmarshal(body, &deployV2); err != nil || !deployV2.OK || deployV2.Deployment.ReleaseNumber != 2 || deployV2.App.Image != "nginx:1.27.3-alpine" {
			t.Fatalf("unexpected deploy v2 response: %+v body=%s", deployV2, string(body))
		}

		// POST /apps/{id}/rollback -> restores v1 (nginx:1.27-alpine) cleanly!
		st, hdr, body = doJSON(t, baseURL, adminSess, http.MethodPost, "/api/v1/addons/docker-apps/apps/"+appID+"/rollback", map[string]any{
			"deployment_id": depV1ID,
		})
		if st != http.StatusOK {
			t.Fatalf("POST /apps/%s/rollback status=%d body=%s", appID, st, string(body))
		}
		assertNoStore(t, hdr, "POST /apps/{id}/rollback")
		var rbResp struct {
			OK  bool `json:"ok"`
			App struct {
				Status          string `json:"status"`
				Image           string `json:"image"`
				ActiveReleaseID string `json:"active_release_id"`
			} `json:"app"`
			Deployment struct {
				ID                 string `json:"id"`
				Action             string `json:"action"`
				SourceDeploymentID string `json:"source_deployment_id"`
				ReleaseNumber      int    `json:"release_number"`
			} `json:"deployment"`
		}
		if err := json.Unmarshal(body, &rbResp); err != nil {
			t.Fatalf("decode rollback: %v", err)
		}
		if !rbResp.OK || rbResp.App.Image != "nginx:1.27-alpine" || rbResp.Deployment.Action != "rollback" || rbResp.Deployment.SourceDeploymentID != depV1ID || rbResp.Deployment.ReleaseNumber != 3 {
			t.Fatalf("unexpected rollback result: %+v body=%s", rbResp, string(body))
		}

		// POST /apps/{id}/stop -> stopped, then POST /apps/{id}/start -> running.
		st, hdr, body = doJSON(t, baseURL, adminSess, http.MethodPost, "/api/v1/addons/docker-apps/apps/"+appID+"/stop", map[string]any{})
		if st != http.StatusOK || !strings.Contains(string(body), `"status":"stopped"`) {
			t.Fatalf("POST /apps/%s/stop status=%d body=%s", appID, st, string(body))
		}
		assertNoStore(t, hdr, "POST /apps/{id}/stop")

		st, hdr, body = doJSON(t, baseURL, adminSess, http.MethodPost, "/api/v1/addons/docker-apps/apps/"+appID+"/start", map[string]any{})
		if st != http.StatusOK || !strings.Contains(string(body), `"status":"running"`) {
			t.Fatalf("POST /apps/%s/start status=%d body=%s", appID, st, string(body))
		}
		assertNoStore(t, hdr, "POST /apps/{id}/start")
	})

	// 8. LIVE SIGKILL CHAOS on addon-docker-apps PID:
	//    Core /api/v1/apps & /readyz stay 200 OK (reporting docker-apps degraded/isolated) ->
	//    supervisor auto-restarts addon-docker-apps with new PID -> recovers to HEALTHY and
	//    persisted apps/deployments/secrets in addon_docker_apps PG schema survive intact!
	var recoveredPID int
	t.Run("LiveSIGKILLChaosAndPersistenceRecovery", func(t *testing.T) {
		origPID := fetchAddonPID(t, baseURL, adminSess, "docker-apps")
		if err := syscall.Kill(origPID, syscall.SIGKILL); err != nil {
			t.Fatalf("syscall.Kill(%d, SIGKILL): %v", origPID, err)
		}

		// Wait for OS process termination well inside the 1500ms restart backoff.
		terminated := false
		killDeadline := time.Now().Add(800 * time.Millisecond)
		for time.Now().Before(killDeadline) {
			if err := syscall.Kill(origPID, 0); errors.Is(err, syscall.ESRCH) {
				terminated = true
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !terminated {
			t.Fatalf("timed out waiting for SIGKILLed addon-docker-apps pid %d to reach ESRCH", origPID)
		}

		// Core /api/v1/apps MUST remain 200 OK while docker-apps is dead.
		appsSt, _, appsBody := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/apps", nil)
		if appsSt != http.StatusOK {
			t.Fatalf("Core GET /api/v1/apps failed during docker-apps SIGKILL: status=%d body=%s", appsSt, string(appsBody))
		}

		// Poll /readyz within the 1500ms restart backoff asserting Status=="ready" on every attempt
		// until the supervisor surfaces docker-apps in degraded_ids/isolated_ids.
		var lastReady readyzPayload
		sawDegradedOrIsolated := false
		readyDeadline := time.Now().Add(1200 * time.Millisecond)
		for time.Now().Before(readyDeadline) {
			readyDead := fetchReadyz(t, baseURL)
			if readyDead.Status != "ready" {
				t.Fatalf("Core /readyz not ready during SIGKILL: %+v", readyDead)
			}
			lastReady = readyDead
			if readyDead.Addons.Degraded+readyDead.Addons.Isolated >= 1 &&
				(containsString(readyDead.Addons.DegradedIDs, "docker-apps") || containsString(readyDead.Addons.IsolatedIDs, "docker-apps")) {
				sawDegradedOrIsolated = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !sawDegradedOrIsolated {
			t.Fatalf("expected /readyz to report docker-apps degraded/isolated after SIGKILL, last addons=%+v", lastReady.Addons)
		}

		// Wait for supervisor auto-restart + breaker recovery with a NEW PID.
		recoverDeadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(recoverDeadline) {
			rSt, rHdr, rBody := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/docker-apps/status", nil)
			if rSt == http.StatusOK {
				assertNoStore(t, rHdr, "recovered /addons/docker-apps/status")
				pid := fetchAddonPID(t, baseURL, adminSess, "docker-apps")
				if pid > 0 && pid != origPID && strings.Contains(string(rBody), `"storage_mode":"postgres"`) {
					recoveredPID = pid
					break
				}
			}
			time.Sleep(200 * time.Millisecond)
		}
		if recoveredPID == 0 {
			t.Fatalf("addon-docker-apps did not auto-recover with a new PID after SIGKILL\npanel logs:\n%s", panelProc.logs.String())
		}

		// Verify /readyz and addon view are back to HEALTHY with restarts >= 1.
		readyRec := fetchReadyz(t, baseURL)
		if readyRec.Addons.Degraded != 0 || readyRec.Addons.Isolated != 0 {
			t.Fatalf("expected 0 degraded / 0 isolated after docker-apps recovery, got %+v", readyRec.Addons)
		}
		st, _, viewBody := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/docker-apps", nil)
		if st != http.StatusOK {
			t.Fatalf("GET /api/v1/addons/docker-apps after recovery: status=%d body=%s", st, string(viewBody))
		}
		var view struct {
			Status  string `json:"status"`
			Breaker struct {
				State string `json:"state"`
			} `json:"breaker"`
			Health struct {
				State   string            `json:"state"`
				Details map[string]string `json:"details"`
			} `json:"health"`
		}
		if err := json.Unmarshal(viewBody, &view); err != nil {
			t.Fatalf("decode recovered view: %v", err)
		}
		restarts, _ := strconv.Atoi(view.Health.Details["restarts"])
		if view.Status != "enabled" || view.Health.State != "healthy" || view.Breaker.State != "HEALTHY" || restarts < 1 {
			t.Fatalf("unexpected recovered docker-apps view: %+v", view)
		}

		// Verify persisted app, deployments, and encrypted secret survive intact in PostgreSQL!
		st, _, appBody := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/docker-apps/apps/"+appID, nil)
		if st != http.StatusOK || !strings.Contains(string(appBody), `"image":"nginx:1.27-alpine"`) || !strings.Contains(string(appBody), `"status":"running"`) {
			t.Fatalf("persisted app %q did not survive SIGKILL restart: status=%d body=%s", appID, st, string(appBody))
		}
		st, hdr, envBody := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/docker-apps/apps/"+appID+"/env", nil)
		if st != http.StatusOK || !strings.Contains(string(envBody), `"API_SECRET"`) || !strings.Contains(string(envBody), `"********"`) || strings.Contains(string(envBody), secretPlain) {
			t.Fatalf("persisted masked secret did not survive SIGKILL restart: status=%d body=%s", st, string(envBody))
		}
		assertNoStore(t, hdr, "GET /env after SIGKILL recovery")

		st, hdr, depsBody := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/docker-apps/apps/"+appID+"/deployments", nil)
		if st != http.StatusOK {
			t.Fatalf("GET /deployments after recovery: status=%d body=%s", st, string(depsBody))
		}
		assertNoStore(t, hdr, "GET /deployments after SIGKILL recovery")
		var depsResp struct {
			Count int `json:"count"`
		}
		if err := json.Unmarshal(depsBody, &depsResp); err != nil || depsResp.Count != 3 {
			t.Fatalf("expected 3 persisted deployments after SIGKILL recovery, got %+v body=%s", depsResp, string(depsBody))
		}
	})

	// 9. Graceful shutdown cleanly terminates child addon-docker-apps daemon (zero orphan processes).
	panelProc.Stop()
	if recoveredPID > 0 {
		waitForProcessGone(t, recoveredPID, 5*time.Second)
	}
}
