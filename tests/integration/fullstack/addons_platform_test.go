package fullstack_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
)

const chaosTier2AddonSource = `package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type chaosAddon struct {
	mu      sync.RWMutex
	started bool
	dbDSN   string
	schema  string
	hits    int
}

func (a *chaosAddon) Manifest() sdk.AddonManifest {
	return sdk.AddonManifest{
		ID:             "chaos-ext",
		Name:           "Chaos External Addon",
		Version:        "1.0.0",
		Tier:           sdk.TierOutOfProcess,
		Description:    "Live Tier-2 external addon for full-stack chaos & confinement verification",
		Author:         "Hosting Panel Tests",
		MinCoreVersion: "1.0.0",
		Capabilities: sdk.CapabilitySpec{
			DBSchema:    "addon_chaos_ext",
			Permissions: []string{"addon:chaos-ext:read", "addon:chaos-ext:write"},
			Routes:      []string{"GET /status", "POST /db-probe"},
			UISlots:     []sdk.UISlotID{sdk.SlotSiteDeckTabs},
			CgroupLimits: &sdk.CgroupLimits{
				CPUQuotaPercent: 50,
				MemoryMaxMB:     256,
				TasksMax:        64,
			},
		},
	}
}

func (a *chaosAddon) Init(_ context.Context, host sdk.HostServices) error {
	a.mu.Lock()
	if host.DBSchema != nil {
		a.schema = host.DBSchema.SchemaName
	}
	if host.Config != nil {
		a.dbDSN = host.Config.GetString("db_dsn", "")
	}
	if a.dbDSN == "" {
		a.dbDSN = os.Getenv(addonrpc.EnvDBDSN)
	}
	a.mu.Unlock()
	return nil
}

func (a *chaosAddon) Start(_ context.Context) error {
	a.mu.Lock()
	a.started = true
	a.mu.Unlock()
	return nil
}

func (a *chaosAddon) Stop(_ context.Context) error {
	a.mu.Lock()
	a.started = false
	a.mu.Unlock()
	return nil
}

func (a *chaosAddon) Health(_ context.Context) sdk.HealthStatus {
	a.mu.RLock()
	running := a.started
	a.mu.RUnlock()
	if !running {
		return sdk.HealthStatus{State: sdk.HealthDegraded, Message: "stopped", CheckedAt: time.Now().UTC()}
	}
	return sdk.HealthStatus{
		State:     sdk.HealthHealthy,
		Message:   "chaos-ext operational",
		Details:   map[string]string{"addon_pid": strconv.Itoa(os.Getpid())},
		CheckedAt: time.Now().UTC(),
	}
}

func (a *chaosAddon) Routes() []sdk.RouteSpec {
	return []sdk.RouteSpec{
		{
			Method:             http.MethodGet,
			Path:               "/status",
			RequiredPermission: "addon:chaos-ext:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler: func(w http.ResponseWriter, r *http.Request) {
				a.mu.Lock()
				a.hits++
				hits := a.hits
				schema := a.schema
				a.mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":     true,
					"pid":    os.Getpid(),
					"schema": schema,
					"hits":   hits,
					"user":   r.Header.Get(addonrpc.HeaderPrincipalUserID),
				})
			},
		},
		{
			Method:             http.MethodPost,
			Path:               "/db-probe",
			RequiredPermission: "addon:chaos-ext:write",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler: func(w http.ResponseWriter, r *http.Request) {
				a.mu.RLock()
				dsn := a.dbDSN
				a.mu.RUnlock()
				if dsn == "" {
					http.Error(w, "missing db_dsn", http.StatusInternalServerError)
					return
				}

				conn, err := pgx.Connect(r.Context(), dsn)
				if err != nil {
					http.Error(w, "connect failed: "+err.Error(), http.StatusInternalServerError)
					return
				}
				defer func() { _ = conn.Close(context.Background()) }()

				// 1. Own isolated schema MUST allow DDL + DML + SELECT.
				if _, err := conn.Exec(r.Context(), "CREATE TABLE IF NOT EXISTS probe_items (id TEXT PRIMARY KEY, val TEXT NOT NULL)"); err != nil {
					http.Error(w, "own schema create failed: "+err.Error(), http.StatusInternalServerError)
					return
				}
				if _, err := conn.Exec(r.Context(), "INSERT INTO probe_items (id, val) VALUES ('k1', 'isolated-ok') ON CONFLICT (id) DO UPDATE SET val = EXCLUDED.val"); err != nil {
					http.Error(w, "own schema insert failed: "+err.Error(), http.StatusInternalServerError)
					return
				}
				var gotVal string
				if err := conn.QueryRow(r.Context(), "SELECT val FROM addon_chaos_ext.probe_items WHERE id = 'k1'").Scan(&gotVal); err != nil {
					http.Error(w, "own schema select failed: "+err.Error(), http.StatusInternalServerError)
					return
				}

				// 2. Reading public.identity_users MUST fail with SQLSTATE 42501.
				_, publicErr := conn.Exec(r.Context(), "SELECT id FROM public.identity_users LIMIT 1")
				// 3. Reading sibling addon schema MUST fail with SQLSTATE 42501.
				_, siblingErr := conn.Exec(r.Context(), "SELECT secret FROM addon_sibling_ext.secrets LIMIT 1")
				// 4. Creating table in public MUST fail with SQLSTATE 42501.
				_, publicCreateErr := conn.Exec(r.Context(), "CREATE TABLE public.chaos_escape (id INT)")

				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"own_schema_value":       gotVal,
					"public_read_sqlstate":   pgSQLState(publicErr),
					"sibling_read_sqlstate":  pgSQLState(siblingErr),
					"public_create_sqlstate": pgSQLState(publicCreateErr),
				})
			},
		},
	}
}

func pgSQLState(err error) string {
	if err == nil {
		return "ALLOWED"
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return err.Error()
}

func (a *chaosAddon) SyncHooks() []sdk.SyncHookSpec               { return nil }
func (a *chaosAddon) AsyncEvents() []sdk.AsyncEventSpec           { return nil }
func (a *chaosAddon) WorkflowHandlers() []sdk.WorkflowHandlerSpec { return nil }

func (a *chaosAddon) UISlots() []sdk.UISlotContribution {
	a.mu.RLock()
	hits := a.hits
	a.mu.RUnlock()
	return []sdk.UISlotContribution{
		{
			ID:                 "chaos-ext-tab",
			Slot:               sdk.SlotSiteDeckTabs,
			Title:              "Chaos Ext",
			Icon:               "shield-check",
			Order:              88,
			RequiredPermission: "addon:chaos-ext:read",
			Schema: map[string]any{
				"kind":        "panel",
				"title":       "Chaos Tier-2 Panel",
				"description": fmt.Sprintf("Live Tier-2 hits: %d", hits),
			},
		},
	}
}

func main() {
	if err := addonrpc.RunMain(&chaosAddon{}); err != nil {
		fmt.Fprintf(os.Stderr, "chaos-ext: %v\n", err)
		os.Exit(1)
	}
}
`

func compileBinaryForTest(t *testing.T, repoRoot, target, outPath string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-o", outPath, target)
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s failed: %v\n%s", target, err, string(out))
	}
}

func TestAddonsPlatformFullStackAndLiveSIGKILLChaos(t *testing.T) {
	repoRoot, err := findRepoRoot()
	if err != nil {
		t.Fatalf("findRepoRoot: %v", err)
	}

	// 1. Compile panel-addon CLI and the real Tier-2 chaos-ext external daemon binary.
	workDir := t.TempDir()
	panelAddonBin := filepath.Join(workDir, "panel-addon")
	compileBinaryForTest(t, repoRoot, "./cmd/panel-addon", panelAddonBin)

	chaosSrcDir := filepath.Join(workDir, "chaos-src")
	if err := os.MkdirAll(chaosSrcDir, 0o755); err != nil {
		t.Fatalf("MkdirAll chaosSrcDir: %v", err)
	}
	chaosMainPath := filepath.Join(chaosSrcDir, "main.go")
	if err := os.WriteFile(chaosMainPath, []byte(chaosTier2AddonSource), 0o644); err != nil {
		t.Fatalf("WriteFile chaos main.go: %v", err)
	}

	stagingGood := filepath.Join(workDir, "stage-chaos-ext")
	if err := os.MkdirAll(stagingGood, 0o755); err != nil {
		t.Fatalf("MkdirAll stagingGood: %v", err)
	}
	chaosBinPath := filepath.Join(stagingGood, "addon-chaos-ext")
	compileBinaryForTest(t, repoRoot, chaosMainPath, chaosBinPath)

	// 2. Generate Ed25519 keys via panel-addon keygen, sign chaos-ext, and install into PANEL_ADDONS_DIR.
	keysDir := filepath.Join(workDir, "keys")
	kgOut, err := exec.Command(panelAddonBin, "keygen", "--out-dir", keysDir, "--key-id", "fullstack-2026", "--json").CombinedOutput()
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
		"--dir", stagingGood,
		"--key", kg.PrivateKeyPath,
		"--key-id", "fullstack-2026",
		"--binary", "addon-chaos-ext",
	).CombinedOutput(); err != nil {
		t.Fatalf("panel-addon sign failed: %v\n%s", err, string(out))
	}

	if out, err := exec.Command(
		panelAddonBin, "verify",
		"--dir", stagingGood,
		"--trusted-keys", kg.TrustedKeys,
	).CombinedOutput(); err != nil {
		t.Fatalf("panel-addon verify valid bundle failed: %v\n%s", err, string(out))
	}

	addonsDir := filepath.Join(workDir, "addons")
	if out, err := exec.Command(
		panelAddonBin, "install",
		"--src", stagingGood,
		"--addons-dir", addonsDir,
		"--trusted-keys", kg.TrustedKeys,
	).CombinedOutput(); err != nil {
		t.Fatalf("panel-addon install failed: %v\n%s", err, string(out))
	}

	// 3. Also plant a TAMPERED external bundle in PANEL_ADDONS_DIR to assert Ed25519 + SHA-256 rejection.
	tamperedDir := filepath.Join(addonsDir, "tampered-ext")
	if err := os.MkdirAll(tamperedDir, 0o755); err != nil {
		t.Fatalf("MkdirAll tamperedDir: %v", err)
	}
	goodManifestBytes, err := os.ReadFile(filepath.Join(stagingGood, "addon.json"))
	if err != nil {
		t.Fatalf("ReadFile addon.json: %v", err)
	}
	// Modify ID & tamper binary bytes so both signature and SHA-256 fail closed.
	tamperedManifest := strings.ReplaceAll(string(goodManifestBytes), "chaos-ext", "tampered-ext")
	if err := os.WriteFile(filepath.Join(tamperedDir, "addon.json"), []byte(tamperedManifest), 0o644); err != nil {
		t.Fatalf("write tampered addon.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tamperedDir, "addon-tampered-ext"), []byte("#!/bin/sh\necho pwned\n"), 0o755); err != nil {
		t.Fatalf("write tampered binary: %v", err)
	}
	if _, err := exec.Command(panelAddonBin, "verify", "--dir", tamperedDir, "--trusted-keys", kg.TrustedKeys).CombinedOutput(); err == nil {
		t.Fatal("expected panel-addon verify to reject tampered bundle")
	}

	// 4. Spin up real ephemeral PostgreSQL + Dual Valkey + live panel-server.
	pgDSN, pgPool := startEphemeralPostgres(t)
	cacheURL, _ := startEphemeralValkey(t, "addon-cache", queue.PolicyAllKeysLRU, false)
	queueURL, _ := startEphemeralValkey(t, "addon-queue", queue.PolicyNoEviction, true)

	// Seed a sibling addon schema to verify cross-addon role confinement.
	ctx := context.Background()
	for _, stmt := range []string{
		`CREATE SCHEMA IF NOT EXISTS addon_sibling_ext`,
		`REVOKE ALL ON SCHEMA addon_sibling_ext FROM PUBLIC`,
		`CREATE TABLE IF NOT EXISTS addon_sibling_ext.secrets (id TEXT PRIMARY KEY, secret TEXT NOT NULL)`,
		`INSERT INTO addon_sibling_ext.secrets (id, secret) VALUES ('s1', 'never-readable') ON CONFLICT DO NOTHING`,
	} {
		if _, err := pgPool.Exec(ctx, stmt); err != nil {
			t.Fatalf("seed sibling schema (%s): %v", stmt, err)
		}
	}

	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatalf("rand KEK: %v", err)
	}
	kekB64 := base64.StdEncoding.EncodeToString(kek)
	runtimeDir := makeShortTempDir(t, "hpfs-adn-*")
	blobDir := filepath.Join(workDir, "blobs")
	_ = os.MkdirAll(blobDir, 0o750)

	port := allocateFreePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	baseURL := "http://" + addr

	panelEnv := []string{
		"DATABASE_URL=" + pgDSN,
		"CACHE_REDIS_URL=" + cacheURL,
		"QUEUE_REDIS_URL=" + queueURL,
		"MASTER_KEK=" + kekB64,
		"BLOB_STORE_DIR=" + blobDir,
		"BOOTSTRAP_LOCAL_NODE=false",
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

	panelProc := startManagedProc(t, "panel-server-addons", compiledBins.panelServer, nil, panelEnv)
	waitForHTTPReady(t, baseURL+"/readyz", panelProc, 20*time.Second)

	adminSess := loginAs(t, baseURL, bootstrapAdminEmail, bootstrapAdminPassword)

	// 5. Verify /api/v1/addons lists all 15 built-in + 1 signed external Tier-2 addon (and NOT tampered-ext!).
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
		t.Fatalf("unmarshal /api/v1/addons: %v", err)
	}
	foundChaos := false
	for _, a := range listResp.Addons {
		if a.ID == "tampered-ext" {
			t.Fatal("tampered-ext must NOT be loaded or registered")
		}
		if a.ID == "chaos-ext" {
			foundChaos = true
			if a.Tier != "out_of_process" || a.Status != "enabled" || a.Health.State != "healthy" {
				t.Fatalf("unexpected chaos-ext state: %+v", a)
			}
		}
	}
	if !foundChaos || len(listResp.Addons) != 16 {
		t.Fatalf("expected 16 addons including chaos-ext, got %d (foundChaos=%v)", len(listResp.Addons), foundChaos)
	}

	// Verify 0600 socket permissions for chaos-ext.
	sockPath := filepath.Join(runtimeDir, "chaos-ext.sock")
	sockInfo, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("stat chaos-ext unix socket %q: %v", sockPath, err)
	}
	if sockInfo.Mode().Perm() != 0o600 {
		t.Fatalf("chaos-ext socket mode = %04o, want 0600", sockInfo.Mode().Perm())
	}

	// 6. Verify live /api/v1/addons/chaos-ext/status (no-store) and /api/v1/ui/manifest.
	st, hdr, body = doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/chaos-ext/status", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /api/v1/addons/chaos-ext/status status=%d body=%s", st, string(body))
	}
	assertNoStore(t, hdr, "GET /api/v1/addons/chaos-ext/status")
	var statusResp struct {
		OK     bool   `json:"ok"`
		PID    int    `json:"pid"`
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(body, &statusResp); err != nil || !statusResp.OK || statusResp.PID <= 0 || statusResp.Schema != "addon_chaos_ext" {
		t.Fatalf("unexpected chaos-ext /status response: %+v (body=%s)", statusResp, string(body))
	}

	st, hdr, uiBody := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/ui/manifest", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /api/v1/ui/manifest status=%d body=%s", st, string(uiBody))
	}
	assertNoStore(t, hdr, "GET /api/v1/ui/manifest")
	if !strings.Contains(string(uiBody), `"chaos-ext-tab"`) || !strings.Contains(string(uiBody), `"site_deck.tabs"`) {
		t.Fatalf("expected chaos-ext site_deck.tabs slot in /api/v1/ui/manifest: %s", string(uiBody))
	}

	// 7. Verify live PostgreSQL isolated addon_<slug> schema + least-privilege addon_role_<slug> confinement
	//    executed directly FROM the external Tier-2 addon binary using its injected DB DSN!
	st, hdr, probeBody := doJSON(t, baseURL, adminSess, http.MethodPost, "/api/v1/addons/chaos-ext/db-probe", map[string]any{})
	if st != http.StatusOK {
		t.Fatalf("POST /api/v1/addons/chaos-ext/db-probe status=%d body=%s", st, string(probeBody))
	}
	assertNoStore(t, hdr, "POST /api/v1/addons/chaos-ext/db-probe")
	var probeResp struct {
		OwnSchemaValue      string `json:"own_schema_value"`
		PublicReadSQLState  string `json:"public_read_sqlstate"`
		SiblingReadSQLState string `json:"sibling_read_sqlstate"`
		PublicCreateState   string `json:"public_create_sqlstate"`
	}
	if err := json.Unmarshal(probeBody, &probeResp); err != nil {
		t.Fatalf("unmarshal db-probe response: %v body=%s", err, string(probeBody))
	}
	if probeResp.OwnSchemaValue != "isolated-ok" {
		t.Fatalf("expected own_schema_value=isolated-ok, got %+v", probeResp)
	}
	if probeResp.PublicReadSQLState != "42501" || probeResp.SiblingReadSQLState != "42501" || probeResp.PublicCreateState != "42501" {
		t.Fatalf("least-privilege PG role confinement failed (want 42501 on all cross-schema ops): %+v", probeResp)
	}

	// 8. LIVE SIGKILL CHAOS against the real external addon OS PID!
	origPID := fetchAddonPID(t, baseURL, adminSess, "chaos-ext")
	if origPID <= 0 || origPID != statusResp.PID {
		t.Fatalf("PID mismatch: /api/v1/addons/chaos-ext pid=%d vs /status pid=%d", origPID, statusResp.PID)
	}
	if err := syscall.Kill(origPID, syscall.SIGKILL); err != nil {
		t.Fatalf("syscall.Kill(%d, SIGKILL): %v", origPID, err)
	}

	// Wait briefly for supervisor reaper to detect death (well within the 1500ms restart backoff).
	deadline := time.Now().Add(800 * time.Millisecond)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(origPID, 0); errors.Is(err, syscall.ESRCH) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Core /api/v1/apps AND /readyz MUST stay 200 OK while external addon is dead!
	appsSt, _, appsBody := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/apps", nil)
	if appsSt != http.StatusOK {
		t.Fatalf("Core GET /api/v1/apps failed during external addon SIGKILL: status=%d body=%s", appsSt, string(appsBody))
	}

	readyResp := fetchReadyz(t, baseURL)
	if readyResp.Status != "ready" {
		t.Fatalf("Core /readyz not ready during SIGKILL: %+v", readyResp)
	}
	if readyResp.Addons.Degraded+readyResp.Addons.Isolated < 1 {
		t.Fatalf("expected /readyz to report degraded/isolated chaos-ext right after SIGKILL, got %+v", readyResp.Addons)
	}

	// Rapid requests to the dead addon trip AddonBreaker cleanly to ISOLATED (default threshold=5).
	trippedIsolated := false
	for attempt := 0; attempt < 8; attempt++ {
		rSt, rHdr, rBody := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/chaos-ext/status", nil)
		if rSt != http.StatusServiceUnavailable {
			t.Fatalf("dead addon attempt #%d status=%d want 503 body=%s", attempt, rSt, string(rBody))
		}
		assertNoStore(t, rHdr, "dead addon 503")
		if rHdr.Get("Retry-After") == "5" && strings.Contains(strings.ToLower(string(rBody)), "isolated") {
			trippedIsolated = true
			break
		}
	}
	if !trippedIsolated {
		t.Fatal("expected dead addon requests to trip AddonBreaker into ISOLATED fast-fail (503 + Retry-After: 5)")
	}

	readyIso := fetchReadyz(t, baseURL)
	if readyIso.Addons.Isolated < 1 || !containsString(readyIso.Addons.IsolatedIDs, "chaos-ext") {
		t.Fatalf("expected /readyz to report chaos-ext in isolated_ids, got %+v", readyIso.Addons)
	}

	// Wait for supervisor auto-restart (1.5s) + breaker cooldown (2.5s) -> automatic recovery to HEALTHY & 200 OK!
	var recoveredPID int
	recoverDeadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(recoverDeadline) {
		rSt, rHdr, rBody := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/chaos-ext/status", nil)
		if rSt == http.StatusOK {
			assertNoStore(t, rHdr, "recovered /status")
			var recStatus struct {
				OK  bool `json:"ok"`
				PID int  `json:"pid"`
			}
			if json.Unmarshal(rBody, &recStatus) == nil && recStatus.OK && recStatus.PID > 0 && recStatus.PID != origPID {
				recoveredPID = recStatus.PID
				break
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if recoveredPID == 0 {
		t.Fatalf("chaos-ext did not recover automatically with a new PID after SIGKILL\npanel logs:\n%s", panelProc.logs.String())
	}

	// Confirm /readyz and /api/v1/addons/chaos-ext are back to HEALTHY with restarts >= 1.
	readyRecovered := fetchReadyz(t, baseURL)
	if readyRecovered.Addons.Healthy != 16 || readyRecovered.Addons.Degraded != 0 || readyRecovered.Addons.Isolated != 0 {
		t.Fatalf("expected 16 healthy / 0 degraded / 0 isolated after recovery, got %+v", readyRecovered.Addons)
	}

	st, _, viewBody := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/chaos-ext", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /api/v1/addons/chaos-ext after recovery: status=%d body=%s", st, string(viewBody))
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
		t.Fatalf("decode view: %v", err)
	}
	restarts, _ := strconv.Atoi(view.Health.Details["restarts"])
	if view.Status != "enabled" || view.Health.State != "healthy" || view.Breaker.State != "HEALTHY" || restarts < 1 {
		t.Fatalf("unexpected recovered addon view: %+v", view)
	}

	// 8b. Verify Disable -> Enable lifecycle cleanly stops and relaunches the external daemon
	//     and updates /api/v1/ui/manifest live.
	st, hdr, disBody := doJSON(t, baseURL, adminSess, http.MethodPost, "/api/v1/addons/chaos-ext/disable", nil)
	if st != http.StatusOK {
		t.Fatalf("POST /api/v1/addons/chaos-ext/disable status=%d body=%s", st, string(disBody))
	}
	assertNoStore(t, hdr, "POST /api/v1/addons/chaos-ext/disable")
	waitForProcessGone(t, recoveredPID, 5*time.Second)

	_, _, uiDisabled := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/ui/manifest", nil)
	if strings.Contains(string(uiDisabled), `"chaos-ext-tab"`) {
		t.Fatalf("disabled chaos-ext must not appear in /api/v1/ui/manifest: %s", string(uiDisabled))
	}
	st, _, _ = doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/chaos-ext/status", nil)
	if st != http.StatusServiceUnavailable {
		t.Fatalf("disabled chaos-ext /status = %d, want 503", st)
	}

	st, hdr, enBody := doJSON(t, baseURL, adminSess, http.MethodPost, "/api/v1/addons/chaos-ext/enable", nil)
	if st != http.StatusOK {
		t.Fatalf("POST /api/v1/addons/chaos-ext/enable status=%d body=%s", st, string(enBody))
	}
	assertNoStore(t, hdr, "POST /api/v1/addons/chaos-ext/enable")
	reenabledPID := fetchAddonPID(t, baseURL, adminSess, "chaos-ext")
	if reenabledPID <= 0 || reenabledPID == recoveredPID {
		t.Fatalf("expected fresh PID after re-enable, got %d (prev %d)", reenabledPID, recoveredPID)
	}
	st, hdr, _ = doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/addons/chaos-ext/status", nil)
	if st != http.StatusOK {
		t.Fatalf("re-enabled chaos-ext /status = %d, want 200", st)
	}
	assertNoStore(t, hdr, "re-enabled chaos-ext /status")
	_, _, uiReenabled := doJSON(t, baseURL, adminSess, http.MethodGet, "/api/v1/ui/manifest", nil)
	if !strings.Contains(string(uiReenabled), `"chaos-ext-tab"`) {
		t.Fatalf("re-enabled chaos-ext must reappear in /api/v1/ui/manifest: %s", string(uiReenabled))
	}

	// 9. Graceful shutdown terminates child daemon (zero orphan!) & --safe-mode keeps Tier-2 stopped
	//    without altering persisted core_addons status.
	panelProc.Stop()
	waitForProcessGone(t, reenabledPID, 5*time.Second)

	safePort := allocateFreePort(t)
	safeAddr := fmt.Sprintf("127.0.0.1:%d", safePort)
	safeURL := "http://" + safeAddr
	safeEnv := mergeEnv(panelEnv, []string{"PANEL_LISTEN_ADDR=" + safeAddr})
	safeProc := startManagedProc(t, "panel-server-safemode", compiledBins.panelServer, []string{"--safe-mode"}, safeEnv)
	waitForHTTPReady(t, safeURL+"/readyz", safeProc, 15*time.Second)

	safeReady := fetchReadyz(t, safeURL)
	if !safeReady.SafeMode || safeReady.Addons.Healthy != 15 || safeReady.Addons.Disabled != 1 {
		t.Fatalf("expected safe-mode /readyz (15 healthy core + 1 disabled external), got %+v", safeReady)
	}

	var persistedStatus string
	if err := pgPool.QueryRow(ctx, `SELECT status FROM core_addons WHERE id = 'chaos-ext'`).Scan(&persistedStatus); err != nil {
		t.Fatalf("query persisted core_addons status: %v", err)
	}
	if persistedStatus != "enabled" {
		t.Fatalf("safe mode must NOT overwrite persisted core_addons status; got %q want enabled", persistedStatus)
	}
}

type readyzPayload struct {
	Status   string `json:"status"`
	SafeMode bool   `json:"safe_mode"`
	Addons   struct {
		Total       int      `json:"total"`
		Healthy     int      `json:"healthy"`
		Degraded    int      `json:"degraded"`
		Isolated    int      `json:"isolated"`
		Disabled    int      `json:"disabled"`
		DegradedIDs []string `json:"degraded_ids"`
		IsolatedIDs []string `json:"isolated_ids"`
	} `json:"addons"`
}

func fetchReadyz(t *testing.T, baseURL string) readyzPayload {
	t.Helper()
	resp, err := http.Get(baseURL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /readyz status=%d want 200", resp.StatusCode)
	}
	assertNoStore(t, resp.Header, "GET /readyz")
	var out readyzPayload
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode /readyz: %v", err)
	}
	return out
}

func fetchAddonPID(t *testing.T, baseURL string, sess *httpSession, id string) int {
	t.Helper()
	st, _, body := doJSON(t, baseURL, sess, http.MethodGet, "/api/v1/addons/"+id, nil)
	if st != http.StatusOK {
		t.Fatalf("GET /api/v1/addons/%s status=%d body=%s", id, st, string(body))
	}
	var view struct {
		Health struct {
			Details map[string]string `json:"details"`
		} `json:"health"`
	}
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatalf("decode addon view: %v", err)
	}
	pid, err := strconv.Atoi(view.Health.Details["pid"])
	if err != nil || pid <= 0 {
		t.Fatalf("expected valid live PID in health.details.pid, got %q (body=%s)", view.Health.Details["pid"], string(body))
	}
	return pid
}

func waitForProcessGone(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected external addon process %d to terminate cleanly after panel-server shutdown", pid)
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
