package bdd_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cucumber/godog"
	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	addonrpcrt "github.com/hosting-panel/hosting-panel/internal/core/addons/rpc"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

var expectedBuiltInAddonIDs = []string{
	// 8 Tier-1 Ops addons
	"builtin-files",
	"builtin-access",
	"builtin-domains",
	"builtin-cron",
	"builtin-databases",
	"builtin-backups",
	"builtin-security",
	"builtin-observability",
	// 7 Tier-1 Runtime addons
	"runtime-php",
	"runtime-nodejs",
	"runtime-python",
	"runtime-go",
	"runtime-dotnet",
	"runtime-static",
	"runtime-proxy",
}

type addonListRespDTO struct {
	Addons   []addons.AddonView `json:"addons"`
	SafeMode bool               `json:"safe_mode"`
}

type uiManifestDTO struct {
	SafeMode bool `json:"safe_mode"`
	Addons   []struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Tier    string `json:"tier"`
		Status  string `json:"status"`
	} `json:"addons"`
	Slots map[string][]struct {
		ID      string `json:"id"`
		Slot    string `json:"slot"`
		Title   string `json:"title"`
		AddonID string `json:"addon_id"`
	} `json:"slots"`
}

type isolatedPanelInstance struct {
	proc        *managedProc
	baseURL     string
	adminBearer string
	dbName      string
	tempDirs    []string
}

func (inst *isolatedPanelInstance) stop(h *bddHarness) {
	if inst == nil {
		return
	}
	if inst.proc != nil {
		inst.proc.Stop()
	}
	for _, dir := range inst.tempDirs {
		_ = os.RemoveAll(dir)
	}
	if inst.dbName != "" && h != nil && h.pgPool != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = h.pgPool.Exec(ctx, fmt.Sprintf(`DROP DATABASE IF EXISTS %s WITH (FORCE)`, inst.dbName))
	}
}

func (inst *isolatedPanelInstance) doJSON(method, path string, payload any) (int, http.Header, []byte, error) {
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, inst.baseURL+path, bodyReader)
	if err != nil {
		return 0, nil, nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if inst.adminBearer != "" {
		req.Header.Set("Authorization", "Bearer "+inst.adminBearer)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header.Clone(), raw, nil
}

type addonsSteps struct {
	h *bddHarness

	lastListResp      addonListRespDTO
	lastActionView    addons.AddonView
	lastActionHeader  http.Header
	lastActionStatus  int
	lastTamperErr     error
	lastMigrationErr  error
	lastRouteStatus   int
	lastRouteHeaders  http.Header
	lastRouteBody     []byte
	sandboxSchemaName string
	sandboxAddonID    string

	keyID         string
	pubKey        ed25519.PublicKey
	privKey       ed25519.PrivateKey
	addonsDir     string
	tempDirs      []string
	isolatedPanel *isolatedPanelInstance
}

func newAddonsSteps(h *bddHarness) *addonsSteps {
	return &addonsSteps{h: h}
}

func (s *addonsSteps) cleanup() {
	if s.isolatedPanel != nil {
		s.isolatedPanel.stop(s.h)
		s.isolatedPanel = nil
	}
	for _, dir := range s.tempDirs {
		_ = os.RemoveAll(dir)
	}
	s.tempDirs = nil
	if s.sandboxSchemaName != "" && s.h != nil && s.h.pgPool != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = s.h.pgPool.Exec(ctx, fmt.Sprintf(`DROP SCHEMA IF EXISTS %s CASCADE`, s.sandboxSchemaName))
		_, _ = s.h.pgPool.Exec(ctx, `DELETE FROM public.addon_schema_migrations WHERE addon_id = $1`, s.sandboxAddonID)
		s.sandboxSchemaName = ""
		s.sandboxAddonID = ""
	}
}

func (s *addonsSteps) register(ctx *godog.ScenarioContext) {
	ctx.Step(`^I list installed addons from the control plane with Cache-Control no-store$`, s.iListInstalledAddons)
	ctx.Step(`^all 15 built-in Tier-1 ops and runtime addons are enabled and healthy$`, s.all15BuiltInAddonsEnabledAndHealthy)
	ctx.Step(`^the UI manifest endpoint returns HTTP 200 with Cache-Control no-store and all built-in addon metadata$`, s.uiManifestHasAllBuiltInAddons)

	ctx.Step(`^a compiled Tier-2 external addon "([^"]*)" signed with an Ed25519 keypair$`, s.prepareSignedTier2Addon)
	ctx.Step(`^I verify a tampered Tier-2 bundle manifest against the trusted key$`, s.verifyTamperedBundle)
	ctx.Step(`^the tampered Tier-2 bundle signature is rejected$`, s.tamperedSignatureRejected)
	ctx.Step(`^I boot an isolated panel-server with the valid signed Tier-2 "([^"]*)" bundle$`, s.bootIsolatedPanelWithAddonsDir)
	ctx.Step(`^addon "([^"]*)" appears enabled and healthy with tier "([^"]*)"$`, s.addonAppearsEnabledHealthyWithTier)
	ctx.Step(`^calling the Tier-2 addon route "([^"]*)" returns HTTP 200 with Cache-Control no-store$`, s.callTier2AddonRouteExpect200NoStore)

	ctx.Step(`^an isolated panel-server running with signed Tier-2 external addon "([^"]*)"$`, s.givenIsolatedPanelWithSignedAddon)
	ctx.Step(`^I disable addon "([^"]*)" via the addon lifecycle API$`, s.disableAddonViaAPI)
	ctx.Step(`^I enable addon "([^"]*)" via the addon lifecycle API$`, s.enableAddonViaAPI)
	ctx.Step(`^addon "([^"]*)" status is "([^"]*)" with Cache-Control no-store$`, s.addonStatusIsWithNoStore)
	ctx.Step(`^the UI manifest excludes addon "([^"]*)" and its "([^"]*)" slot$`, s.uiManifestExcludesAddonAndSlot)
	ctx.Step(`^the UI manifest includes addon "([^"]*)" and its "([^"]*)" slot$`, s.uiManifestIncludesAddonAndSlot)

	ctx.Step(`^I run a valid migration in isolated schema "([^"]*)" for addon "([^"]*)"$`, s.runValidIsolatedSchemaMigration)
	ctx.Step(`^the isolated schema "([^"]*)" migration succeeds and creates its table$`, s.isolatedSchemaMigrationSucceeded)
	ctx.Step(`^I attempt an escaping migration targeting "([^"]*)" and "([^"]*)" for addon "([^"]*)"$`, s.attemptEscapingMigration)
	ctx.Step(`^the schema escape migration is rejected and core tables remain untouched$`, s.schemaEscapeRejected)

	ctx.Step(`^a signed Tier-2 external addon "([^"]*)" installed in the addons directory$`, s.prepareSignedTier2Addon)
	ctx.Step(`^I boot an isolated panel-server in safe mode with the Tier-2 addons directory$`, s.bootIsolatedPanelSafeMode)
	ctx.Step(`^the safe-mode addons listing reports safe_mode true and all 15 core Tier-1 addons healthy$`, s.safeModeListingCoreHealthy)
	ctx.Step(`^non-core external addon "([^"]*)" is not enabled in safe mode$`, s.nonCoreExternalNotEnabledInSafeMode)

	ctx.Step(`^I send SIGKILL to the running Tier-2 "([^"]*)" process$`, s.sendSIGKILLToTier2Addon)
	ctx.Step(`^the Tier-2 "([^"]*)" route fails isolated without crashing panel-server$`, s.tier2RouteFailsIsolated)
	ctx.Step(`^panel-server core API endpoints and "/readyz" remain HTTP 200 with degraded addon health summary$`, s.coreAndReadyzRemain200WithDegradedAddon)
}

func (s *addonsSteps) iListInstalledAddons() error {
	status, hdr, body, err := s.h.doJSON(http.MethodGet, "/api/v1/addons", nil, s.h.adminBearer, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("GET /api/v1/addons returned %d: %s", status, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET /api/v1/addons"); err != nil {
		return err
	}
	if err := json.Unmarshal(body, &s.lastListResp); err != nil {
		return fmt.Errorf("decode /api/v1/addons: %w", err)
	}
	return nil
}

func (s *addonsSteps) all15BuiltInAddonsEnabledAndHealthy() error {
	return verifyBuiltIn15Healthy(s.lastListResp.Addons)
}

func verifyBuiltIn15Healthy(views []addons.AddonView) error {
	byID := make(map[string]addons.AddonView, len(views))
	for _, v := range views {
		byID[v.ID] = v
	}
	for _, id := range expectedBuiltInAddonIDs {
		v, ok := byID[id]
		if !ok {
			return fmt.Errorf("built-in Tier-1 addon %q missing from /api/v1/addons", id)
		}
		if v.Tier != sdk.TierBuiltIn {
			return fmt.Errorf("addon %q tier = %q, want %q", id, v.Tier, sdk.TierBuiltIn)
		}
		if !v.Core {
			return fmt.Errorf("addon %q core = false, want true", id)
		}
		if v.Status != sdk.StatusEnabled {
			return fmt.Errorf("addon %q status = %q, want enabled", id, v.Status)
		}
		if v.Health.State != sdk.HealthHealthy {
			return fmt.Errorf("addon %q health.state = %q, want healthy (msg=%q)", id, v.Health.State, v.Health.Message)
		}
	}
	return nil
}

func (s *addonsSteps) uiManifestHasAllBuiltInAddons() error {
	status, hdr, body, err := s.h.doJSON(http.MethodGet, "/api/v1/ui/manifest", nil, s.h.adminBearer, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("GET /api/v1/ui/manifest returned %d: %s", status, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET /api/v1/ui/manifest"); err != nil {
		return err
	}
	var manifest uiManifestDTO
	if err := json.Unmarshal(body, &manifest); err != nil {
		return fmt.Errorf("decode /api/v1/ui/manifest: %w", err)
	}
	seen := make(map[string]struct{}, len(manifest.Addons))
	for _, a := range manifest.Addons {
		seen[a.ID] = struct{}{}
	}
	for _, id := range expectedBuiltInAddonIDs {
		if _, ok := seen[id]; !ok {
			return fmt.Errorf("built-in addon %q missing from /api/v1/ui/manifest", id)
		}
	}
	return nil
}

func (s *addonsSteps) compiledAddonBinary(addonID string) (string, string, error) {
	switch addonID {
	case "docker-compose":
		return compiledBins.addonDockerCompose, "addon-docker-compose", nil
	case "app-toolkit":
		return compiledBins.addonAppToolkit, "addon-app-toolkit", nil
	default:
		return "", "", fmt.Errorf("unknown Tier-2 flagship addon %q", addonID)
	}
}

func (s *addonsSteps) prepareSignedTier2Addon(addonID string) error {
	srcBin, binName, err := s.compiledAddonBinary(addonID)
	if err != nil {
		return err
	}

	pub, priv, err := addons.GenerateTestKeyPair()
	if err != nil {
		return fmt.Errorf("GenerateTestKeyPair: %w", err)
	}
	s.keyID = "bdd-key-1"
	s.pubKey = pub
	s.privKey = priv

	addonsRoot, err := os.MkdirTemp("", "hp-bdd-addons-*")
	if err != nil {
		return fmt.Errorf("MkdirTemp addons root: %w", err)
	}
	s.tempDirs = append(s.tempDirs, addonsRoot)
	s.addonsDir = addonsRoot

	bundleDir := filepath.Join(addonsRoot, addonID)
	if err := os.MkdirAll(bundleDir, 0o755); err != nil {
		return err
	}
	dstBin := filepath.Join(bundleDir, binName)
	if err := copyExecutableFile(srcBin, dstBin); err != nil {
		return err
	}

	// Query canonical sdk.AddonManifest via `<binary> --manifest`.
	manifestOut, err := exec.Command(dstBin, "--manifest").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s --manifest failed: %w\n%s", binName, err, string(manifestOut))
	}
	var sdkManifest sdk.AddonManifest
	if err := json.Unmarshal(manifestOut, &sdkManifest); err != nil {
		return fmt.Errorf("unmarshal manifest from %s: %w", binName, err)
	}

	bundle := addonrpcrt.BundleManifest{
		ID:             sdkManifest.ID,
		Name:           sdkManifest.Name,
		Version:        sdkManifest.Version,
		Tier:           sdk.TierOutOfProcess,
		Description:    sdkManifest.Description,
		Author:         sdkManifest.Author,
		MinCoreVersion: sdkManifest.MinCoreVersion,
		Dependencies:   sdkManifest.Dependencies,
		Capabilities:   sdkManifest.Capabilities,
		Binary:         binName,
	}
	rawBundle, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(bundleDir, addonrpcrt.BundleManifestFile), rawBundle, 0o644); err != nil {
		return err
	}

	if _, err := addonrpcrt.SignBundle(bundleDir, s.privKey, s.keyID); err != nil {
		return fmt.Errorf("SignBundle(%s): %w", addonID, err)
	}
	return nil
}

func (s *addonsSteps) verifyTamperedBundle() error {
	tamperedDir, err := os.MkdirTemp("", "hp-bdd-tampered-*")
	if err != nil {
		return err
	}
	s.tempDirs = append(s.tempDirs, tamperedDir)

	entries, err := os.ReadDir(s.addonsDir)
	if err != nil || len(entries) == 0 {
		return fmt.Errorf("expected signed bundle in %s", s.addonsDir)
	}
	origBundleDir := filepath.Join(s.addonsDir, entries[0].Name())
	dstDir := filepath.Join(tamperedDir, entries[0].Name())
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}

	files, err := os.ReadDir(origBundleDir)
	if err != nil {
		return err
	}
	for _, f := range files {
		src := filepath.Join(origBundleDir, f.Name())
		dst := filepath.Join(dstDir, f.Name())
		if f.Name() == addonrpcrt.BundleManifestFile {
			raw, readErr := os.ReadFile(src)
			if readErr != nil {
				return readErr
			}
			var b addonrpcrt.BundleManifest
			if err := json.Unmarshal(raw, &b); err != nil {
				return err
			}
			b.Description = "TAMPERED-DESCRIPTION-SHOULD-FAIL"
			mod, _ := json.MarshalIndent(b, "", "  ")
			if err := os.WriteFile(dst, mod, 0o644); err != nil {
				return err
			}
		} else {
			if err := copyExecutableFile(src, dst); err != nil {
				return err
			}
		}
	}

	verifier, err := addons.NewSignatureVerifier(map[string]ed25519.PublicKey{
		s.keyID: s.pubKey,
	})
	if err != nil {
		return err
	}
	_, s.lastTamperErr = addonrpcrt.VerifyBundle(dstDir, verifier, false)
	return nil
}

func (s *addonsSteps) tamperedSignatureRejected() error {
	if s.lastTamperErr == nil {
		return errors.New("expected tampered Tier-2 bundle verification to fail, but it succeeded")
	}
	if !errors.Is(s.lastTamperErr, addons.ErrInvalidSignature) {
		return fmt.Errorf("expected ErrInvalidSignature for tampered bundle, got: %v", s.lastTamperErr)
	}
	return nil
}

func (s *addonsSteps) startIsolatedPanelServer(safeMode bool) error {
	if s.isolatedPanel != nil {
		s.isolatedPanel.stop(s.h)
		s.isolatedPanel = nil
	}

	// Create an isolated PostgreSQL database in the shared ephemeral PG 18 cluster.
	dbName := fmt.Sprintf("bdd_addons_%d", s.h.nextSeq())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s.h.pgPool.Exec(ctx, fmt.Sprintf(`CREATE DATABASE %s`, dbName)); err != nil {
		return fmt.Errorf("create isolated database %s: %w", dbName, err)
	}

	dsnURL, err := url.Parse(s.h.pgDSN)
	if err != nil {
		return err
	}
	dsnURL.Path = "/" + dbName
	isoDSN := dsnURL.String()

	runtimeSockDir, err := os.MkdirTemp("", "hpba-*")
	if err != nil {
		return fmt.Errorf("MkdirTemp addon runtime dir: %w", err)
	}

	port := allocateFreePort(s.h.t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	baseURL := "http://" + addr

	trustedKeySpec := fmt.Sprintf("%s:%s", s.keyID, base64.StdEncoding.EncodeToString(s.pubKey))

	env := []string{
		"PANEL_LISTEN_ADDR=" + addr,
		"DATABASE_URL=" + isoDSN,
		"CACHE_REDIS_URL=" + s.h.cacheURL,
		"QUEUE_REDIS_URL=" + s.h.queueURL,
		"MASTER_KEK=" + s.h.masterKEKB6,
		"BLOB_STORE_DIR=" + s.h.blobDir,
		"AGENT_SOCKET_PATH=" + s.h.primaryNode.socketPath,
		"SESSION_COOKIE_SECURE=false",
		"BOOTSTRAP_ADMIN_EMAIL=" + bddAdminEmail,
		"BOOTSTRAP_ADMIN_PASSWORD=" + bddAdminPassword,
		"PANEL_ADDONS_DIR=" + s.addonsDir,
		"PANEL_ADDON_TRUSTED_KEYS=" + trustedKeySpec,
		"PANEL_ADDON_RUNTIME_DIR=" + runtimeSockDir,
	}
	var args []string
	if safeMode {
		args = append(args, "--safe-mode")
	}

	proc := startManagedProc(s.h.t, "panel-server-addons-bdd", compiledBins.panelServer, args, env, false)
	inst := &isolatedPanelInstance{
		proc:     proc,
		baseURL:  baseURL,
		dbName:   dbName,
		tempDirs: []string{runtimeSockDir},
	}
	s.isolatedPanel = inst

	waitForHTTPReady(s.h.t, baseURL+"/readyz", proc, 20*time.Second)

	// Authenticate bootstrap admin and mint bearer token on isolated panel-server.
	token, err := mintAdminBearerOn(baseURL)
	if err != nil {
		return fmt.Errorf("authenticate isolated panel-server: %w\nlogs:\n%s", err, proc.logs.String())
	}
	inst.adminBearer = token
	return nil
}

func mintAdminBearerOn(baseURL string) (string, error) {
	loginBody, _ := json.Marshal(map[string]string{
		"email":    bddAdminEmail,
		"password": bddAdminPassword,
	})
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(baseURL+"/api/v1/auth/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		return "", err
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("login status=%d body=%s", resp.StatusCode, string(raw))
	}
	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "session" {
			sessCookie = c
			break
		}
	}
	var loginParsed struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(raw, &loginParsed); err != nil || sessCookie == nil || loginParsed.CSRFToken == "" {
		return "", fmt.Errorf("missing cookie/csrf on login: %s", string(raw))
	}

	tokPayload, _ := json.Marshal(map[string]any{
		"name":   "bdd-iso-admin-token",
		"scopes": []string{"*"},
	})
	req, err := http.NewRequest(http.MethodPost, baseURL+"/api/v1/auth/tokens", bytes.NewReader(tokPayload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", loginParsed.CSRFToken)
	req.AddCookie(sessCookie)

	tResp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	tRaw, _ := io.ReadAll(tResp.Body)
	_ = tResp.Body.Close()
	if tResp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("mint token status=%d body=%s", tResp.StatusCode, string(tRaw))
	}
	var tokParsed struct {
		RawToken string `json:"raw_token"`
	}
	if err := json.Unmarshal(tRaw, &tokParsed); err != nil || tokParsed.RawToken == "" {
		return "", fmt.Errorf("decode raw_token: %s", string(tRaw))
	}
	return tokParsed.RawToken, nil
}

func (s *addonsSteps) bootIsolatedPanelWithAddonsDir(_ string) error {
	return s.startIsolatedPanelServer(false)
}

func (s *addonsSteps) givenIsolatedPanelWithSignedAddon(addonID string) error {
	if err := s.prepareSignedTier2Addon(addonID); err != nil {
		return err
	}
	return s.startIsolatedPanelServer(false)
}

func (s *addonsSteps) addonAppearsEnabledHealthyWithTier(addonID, expectedTier string) error {
	status, hdr, body, err := s.isolatedPanel.doJSON(http.MethodGet, "/api/v1/addons/"+addonID, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("GET /api/v1/addons/%s returned %d: %s\nlogs:\n%s",
			addonID, status, string(body), s.isolatedPanel.proc.logs.String())
	}
	if err := s.h.assertNoStore(hdr, "GET /api/v1/addons/"+addonID); err != nil {
		return err
	}
	var view addons.AddonView
	if err := json.Unmarshal(body, &view); err != nil {
		return err
	}
	if string(view.Tier) != expectedTier {
		return fmt.Errorf("addon %s tier = %q, want %q", addonID, view.Tier, expectedTier)
	}
	if view.Status != sdk.StatusEnabled {
		return fmt.Errorf("addon %s status = %q, want enabled", addonID, view.Status)
	}
	if view.Health.State != sdk.HealthHealthy {
		return fmt.Errorf("addon %s health = %q (msg=%q), want healthy", addonID, view.Health.State, view.Health.Message)
	}
	return nil
}

func (s *addonsSteps) callTier2AddonRouteExpect200NoStore(methodAndPath string) error {
	method, path, ok := strings.Cut(strings.TrimSpace(methodAndPath), " ")
	if !ok {
		return fmt.Errorf("invalid route expression %q", methodAndPath)
	}
	status, hdr, body, err := s.isolatedPanel.doJSON(method, path, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("%s returned %d: %s", methodAndPath, status, string(body))
	}
	return s.h.assertNoStore(hdr, methodAndPath)
}

func (s *addonsSteps) disableAddonViaAPI(addonID string) error {
	status, hdr, body, err := s.isolatedPanel.doJSON(http.MethodPost, "/api/v1/addons/"+addonID+"/disable", nil)
	if err != nil {
		return err
	}
	s.lastActionStatus = status
	s.lastActionHeader = hdr
	if status != http.StatusOK {
		return fmt.Errorf("POST /api/v1/addons/%s/disable returned %d: %s", addonID, status, string(body))
	}
	return json.Unmarshal(body, &s.lastActionView)
}

func (s *addonsSteps) enableAddonViaAPI(addonID string) error {
	status, hdr, body, err := s.isolatedPanel.doJSON(http.MethodPost, "/api/v1/addons/"+addonID+"/enable", nil)
	if err != nil {
		return err
	}
	s.lastActionStatus = status
	s.lastActionHeader = hdr
	if status != http.StatusOK {
		return fmt.Errorf("POST /api/v1/addons/%s/enable returned %d: %s", addonID, status, string(body))
	}
	return json.Unmarshal(body, &s.lastActionView)
}

func (s *addonsSteps) addonStatusIsWithNoStore(addonID, expectedStatus string) error {
	if s.lastActionStatus != http.StatusOK {
		return fmt.Errorf("expected HTTP 200 for lifecycle transition, got %d", s.lastActionStatus)
	}
	if err := s.h.assertNoStore(s.lastActionHeader, "addon lifecycle"); err != nil {
		return err
	}
	if s.lastActionView.ID != addonID {
		return fmt.Errorf("lifecycle response addon id = %q, want %q", s.lastActionView.ID, addonID)
	}
	if string(s.lastActionView.Status) != expectedStatus {
		return fmt.Errorf("addon %s status = %q, want %q", addonID, s.lastActionView.Status, expectedStatus)
	}
	return nil
}

func (s *addonsSteps) fetchIsolatedUIManifest() (uiManifestDTO, error) {
	status, hdr, body, err := s.isolatedPanel.doJSON(http.MethodGet, "/api/v1/ui/manifest", nil)
	if err != nil {
		return uiManifestDTO{}, err
	}
	if status != http.StatusOK {
		return uiManifestDTO{}, fmt.Errorf("GET /api/v1/ui/manifest returned %d: %s", status, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET /api/v1/ui/manifest"); err != nil {
		return uiManifestDTO{}, err
	}
	var m uiManifestDTO
	if err := json.Unmarshal(body, &m); err != nil {
		return uiManifestDTO{}, err
	}
	return m, nil
}

func (s *addonsSteps) uiManifestExcludesAddonAndSlot(addonID, slotID string) error {
	m, err := s.fetchIsolatedUIManifest()
	if err != nil {
		return err
	}
	for _, a := range m.Addons {
		if a.ID == addonID {
			return fmt.Errorf("expected disabled addon %q to be excluded from /api/v1/ui/manifest addons", addonID)
		}
	}
	for _, contrib := range m.Slots[slotID] {
		if contrib.AddonID == addonID {
			return fmt.Errorf("expected disabled addon %q contribution to be excluded from slot %q", addonID, slotID)
		}
	}
	return nil
}

func (s *addonsSteps) uiManifestIncludesAddonAndSlot(addonID, slotID string) error {
	m, err := s.fetchIsolatedUIManifest()
	if err != nil {
		return err
	}
	foundAddon := false
	for _, a := range m.Addons {
		if a.ID == addonID {
			foundAddon = true
			break
		}
	}
	if !foundAddon {
		return fmt.Errorf("expected enabled addon %q in /api/v1/ui/manifest addons", addonID)
	}
	foundSlot := false
	for _, contrib := range m.Slots[slotID] {
		if contrib.AddonID == addonID {
			foundSlot = true
			break
		}
	}
	if !foundSlot {
		return fmt.Errorf("expected enabled addon %q contribution in slot %q", addonID, slotID)
	}
	return nil
}

func (s *addonsSteps) runValidIsolatedSchemaMigration(schemaName, addonID string) error {
	migrator, err := addons.NewSchemaMigrator(s.h.pgPool)
	if err != nil {
		return err
	}
	s.sandboxSchemaName = schemaName
	s.sandboxAddonID = addonID

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = migrator.Migrate(ctx, addonID, schemaName, []sdk.MigrationSpec{
		{
			Version: "001_create_sandbox",
			SQL:     `CREATE TABLE IF NOT EXISTS bdd_items (id TEXT PRIMARY KEY, label TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());`,
		},
	})
	return err
}

func (s *addonsSteps) isolatedSchemaMigrationSucceeded(schemaName string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var exists bool
	err := s.h.pgPool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = $1 AND table_name = 'bdd_items')`,
		schemaName,
	).Scan(&exists)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("expected table %s.bdd_items to exist", schemaName)
	}
	return nil
}

func (s *addonsSteps) attemptEscapingMigration(targetTable, setDirective, addonID string) error {
	migrator, err := addons.NewSchemaMigrator(s.h.pgPool)
	if err != nil {
		return err
	}
	schemaName, err := addons.ExpectedSchemaName(addonID)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, s.lastMigrationErr = migrator.Migrate(ctx, addonID, schemaName, []sdk.MigrationSpec{
		{
			Version: "002_escape_attempt",
			SQL:     fmt.Sprintf(`%s; DELETE FROM %s;`, setDirective, targetTable),
		},
	})
	return nil
}

func (s *addonsSteps) schemaEscapeRejected() error {
	if s.lastMigrationErr == nil {
		return errors.New("expected schema escape migration to be rejected, but it succeeded")
	}
	if !errors.Is(s.lastMigrationErr, addons.ErrSchemaEscapeAttempt) {
		return fmt.Errorf("expected ErrSchemaEscapeAttempt, got: %v", s.lastMigrationErr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var count int
	if err := s.h.pgPool.QueryRow(ctx, `SELECT COUNT(*) FROM public.core_addons`).Scan(&count); err != nil {
		return fmt.Errorf("verify public.core_addons intact: %w", err)
	}
	if count < 15 {
		return fmt.Errorf("expected >= 15 rows in public.core_addons, got %d", count)
	}
	return nil
}

func (s *addonsSteps) bootIsolatedPanelSafeMode() error {
	return s.startIsolatedPanelServer(true)
}

func (s *addonsSteps) safeModeListingCoreHealthy() error {
	status, hdr, body, err := s.isolatedPanel.doJSON(http.MethodGet, "/api/v1/addons", nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("safe-mode GET /api/v1/addons returned %d: %s", status, string(body))
	}
	if err := s.h.assertNoStore(hdr, "safe-mode GET /api/v1/addons"); err != nil {
		return err
	}
	if err := json.Unmarshal(body, &s.lastListResp); err != nil {
		return err
	}
	if !s.lastListResp.SafeMode {
		return errors.New("expected safe_mode=true in /api/v1/addons response")
	}
	return verifyBuiltIn15Healthy(s.lastListResp.Addons)
}

func (s *addonsSteps) nonCoreExternalNotEnabledInSafeMode(addonID string) error {
	for _, a := range s.lastListResp.Addons {
		if a.ID == addonID && a.Status == sdk.StatusEnabled {
			return fmt.Errorf("expected non-core external addon %q not to be enabled in safe mode, got status=%q", addonID, a.Status)
		}
	}
	return nil
}

func (s *addonsSteps) sendSIGKILLToTier2Addon(addonID string) error {
	status, _, body, err := s.isolatedPanel.doJSON(http.MethodGet, "/api/v1/addons/"+addonID, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("GET /api/v1/addons/%s returned %d: %s", addonID, status, string(body))
	}
	var view addons.AddonView
	if err := json.Unmarshal(body, &view); err != nil {
		return err
	}
	pidStr := strings.TrimSpace(view.Health.Details["pid"])
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid <= 0 {
		return fmt.Errorf("expected valid PID in health.details.pid for %s, got %q (details=%v)", addonID, pidStr, view.Health.Details)
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		return fmt.Errorf("SIGKILL pid %d (%s): %w", pid, addonID, err)
	}

	// Brief yield so the supervisor detects process exit before we probe route & /readyz
	// (well inside the 1.5s default auto-restart backoff window).
	time.Sleep(150 * time.Millisecond)

	s.lastRouteStatus, s.lastRouteHeaders, s.lastRouteBody, err = s.isolatedPanel.doJSON(
		http.MethodGet,
		"/api/v1/addons/"+addonID+"/status",
		nil,
	)
	if err != nil {
		return fmt.Errorf("panel-server unreachable after Tier-2 SIGKILL: %w", err)
	}
	return nil
}

func (s *addonsSteps) tier2RouteFailsIsolated(addonID string) error {
	if s.lastRouteStatus < 500 || s.lastRouteStatus > 503 {
		return fmt.Errorf("expected isolated 5xx from killed Tier-2 addon %s route, got HTTP %d body=%s",
			addonID, s.lastRouteStatus, string(s.lastRouteBody))
	}
	if err := s.h.assertNoStore(s.lastRouteHeaders, "killed Tier-2 route"); err != nil {
		return err
	}
	return nil
}

func (s *addonsSteps) coreAndReadyzRemain200WithDegradedAddon() error {
	// 1. Core API remains 200 OK.
	coreStatus, _, coreBody, err := s.isolatedPanel.doJSON(http.MethodGet, "/api/v1/zones", nil)
	if err != nil {
		return err
	}
	if coreStatus != http.StatusOK {
		return fmt.Errorf("core GET /api/v1/zones failed after Tier-2 SIGKILL: status=%d body=%s", coreStatus, string(coreBody))
	}

	// 2. /readyz remains 200 OK and surfaces degraded/isolated addon health summary.
	rStatus, rHdr, rBody, err := s.isolatedPanel.doJSON(http.MethodGet, "/readyz", nil)
	if err != nil {
		return err
	}
	if rStatus != http.StatusOK {
		return fmt.Errorf("/readyz failed after Tier-2 SIGKILL: status=%d body=%s", rStatus, string(rBody))
	}
	if err := s.h.assertNoStore(rHdr, "GET /readyz"); err != nil {
		return err
	}
	var readyz struct {
		Status string `json:"status"`
		Addons struct {
			Total       int      `json:"total"`
			Healthy     int      `json:"healthy"`
			Degraded    int      `json:"degraded"`
			Isolated    int      `json:"isolated"`
			DegradedIDs []string `json:"degraded_ids"`
			IsolatedIDs []string `json:"isolated_ids"`
		} `json:"addons"`
	}
	if err := json.Unmarshal(rBody, &readyz); err != nil {
		return fmt.Errorf("decode /readyz: %w body=%s", err, string(rBody))
	}
	if readyz.Status != "ready" {
		return fmt.Errorf("/readyz status = %q, want ready", readyz.Status)
	}
	degradedOrIsolated := readyz.Addons.Degraded > 0 || readyz.Addons.Isolated > 0 ||
		slices.Contains(readyz.Addons.DegradedIDs, "docker-compose") ||
		slices.Contains(readyz.Addons.IsolatedIDs, "docker-compose")
	if !degradedOrIsolated {
		return fmt.Errorf("expected /readyz addons summary to reflect degraded/isolated docker-compose after SIGKILL, got %+v", readyz.Addons)
	}
	return nil
}

func copyExecutableFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
