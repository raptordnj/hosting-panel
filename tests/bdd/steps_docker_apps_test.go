package bdd_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/jackc/pgx/v5/pgxpool"
)

type dockerAppsSteps struct {
	h *bddHarness

	isolatedPanel *isolatedPanelInstance
	isoDSN        string
	tempDirs      []string
	stagedVhosts  []string

	lastComposeStatus int
	lastComposeHeader http.Header
	lastComposeBody   []byte

	firstReleaseID      string
	origDaemonPID       int
	lastSecretPlaintext string
}

func newDockerAppsSteps(h *bddHarness) *dockerAppsSteps {
	return &dockerAppsSteps{h: h}
}

func (s *dockerAppsSteps) cleanup() {
	if s.isolatedPanel != nil {
		s.isolatedPanel.stop(s.h)
		s.isolatedPanel = nil
	}
	for _, vf := range s.stagedVhosts {
		_ = os.Remove(vf)
	}
	s.stagedVhosts = nil
	for _, dir := range s.tempDirs {
		_ = os.RemoveAll(dir)
	}
	s.tempDirs = nil
	s.isoDSN = ""
	s.firstReleaseID = ""
	s.origDaemonPID = 0
	s.lastSecretPlaintext = ""
}

func (s *dockerAppsSteps) register(ctx *godog.ScenarioContext) {
	ctx.Step(`^a running isolated panel-server with signed Tier-2 addon "([^"]*)"$`, s.startIsolatedPanelWithDockerApps)
	ctx.Step(`^I create and deploy OCI image Docker app "([^"]*)" with image "([^"]*)" and domain "([^"]*)"$`, s.createAndDeployDockerApp)
	ctx.Step(`^the Docker app "([^"]*)" reaches status "([^"]*)" with a staged Nginx vhost on disk$`, s.verifyDockerAppRunningWithNginxVhost)
	ctx.Step(`^live Docker app status, stats, and logs endpoints return HTTP 200 with Cache-Control no-store$`, s.verifyLiveDiagnosticsNoStore)

	ctx.Step(`^I validate an unsafe Compose YAML containing privileged mode, host network, and docker socket mount$`, s.validateUnsafeComposeYAML)
	ctx.Step(`^the Compose YAML validation rejects the payload with HTTP 400 and security violations$`, s.verifyComposeValidationRejected)

	ctx.Step(`^I create OCI image Docker app "([^"]*)" with image "([^"]*)"$`, s.createDockerAppOnly)
	ctx.Step(`^I store a secret env var "([^"]*)" with plaintext "([^"]*)" on Docker app "([^"]*)"$`, s.storeSecretEnvVar)
	ctx.Step(`^reading env vars for Docker app "([^"]*)" returns HTTP 200 with Cache-Control no-store and masks "([^"]*)" as "([^"]*)"$`, s.verifyMaskedEnvVarRead)
	ctx.Step(`^the secret value "([^"]*)" is encrypted in PostgreSQL schema "([^"]*)"$`, s.verifySecretEncryptedInPG)

	ctx.Step(`^I deploy a second release of Docker app "([^"]*)" with image "([^"]*)"$`, s.deploySecondRelease)
	ctx.Step(`^I roll back Docker app "([^"]*)" to its first release$`, s.rollbackToFirstRelease)
	ctx.Step(`^Docker app "([^"]*)" is running image "([^"]*)" with a recorded rollback release$`, s.verifyRolledBackAppState)

	ctx.Step(`^I send SIGKILL directly to the running "([^"]*)" daemon process$`, s.sigkillDockerAppsDaemon)
	ctx.Step(`^core panel APIs and "/readyz" remain HTTP 200 while "([^"]*)" is reported degraded or isolated$`, s.verifyCoreAndReadyzSurviveSIGKILL)
	ctx.Step(`^"([^"]*)" automatically restarts with a new PID and preserves Docker app "([^"]*)" in PostgreSQL$`, s.verifyAutoRestartAndPGPersistence)
}

func (s *dockerAppsSteps) startIsolatedPanelWithDockerApps(addonID string) error {
	if addonID != "docker-apps" {
		return fmt.Errorf("unsupported addon %q for docker-apps BDD suite", addonID)
	}
	s.cleanup()

	pub, priv, err := addons.GenerateTestKeyPair()
	if err != nil {
		return fmt.Errorf("GenerateTestKeyPair: %w", err)
	}
	const keyID = "bdd-docker-apps-key"

	addonsRoot, err := os.MkdirTemp("", "hp-bdd-da-addons-*")
	if err != nil {
		return err
	}
	s.tempDirs = append(s.tempDirs, addonsRoot)

	bundleDir := filepath.Join(addonsRoot, addonID)
	if err := os.MkdirAll(bundleDir, 0o755); err != nil {
		return err
	}
	dstBin := filepath.Join(bundleDir, "addon-docker-apps")
	if err := copyExecutableFile(compiledBins.addonDockerApps, dstBin); err != nil {
		return err
	}

	manifestOut, err := exec.Command(dstBin, "--manifest").CombinedOutput()
	if err != nil {
		return fmt.Errorf("addon-docker-apps --manifest: %w\n%s", err, string(manifestOut))
	}
	var sdkManifest sdk.AddonManifest
	if err := json.Unmarshal(manifestOut, &sdkManifest); err != nil {
		return fmt.Errorf("decode addon-docker-apps manifest: %w", err)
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
		Binary:         "addon-docker-apps",
	}
	rawBundle, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(bundleDir, addonrpcrt.BundleManifestFile), rawBundle, 0o644); err != nil {
		return err
	}
	if _, err := addonrpcrt.SignBundle(bundleDir, priv, keyID); err != nil {
		return fmt.Errorf("SignBundle(docker-apps): %w", err)
	}

	dbName := fmt.Sprintf("bdd_docker_apps_%d", s.h.nextSeq())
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
	s.isoDSN = dsnURL.String()

	runtimeSockDir, err := os.MkdirTemp("", "hpda-*")
	if err != nil {
		return err
	}
	s.tempDirs = append(s.tempDirs, runtimeSockDir)

	port := allocateFreePort(s.h.t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	baseURL := "http://" + addr
	trustedKeySpec := fmt.Sprintf("%s:%s", keyID, base64.StdEncoding.EncodeToString(pub))

	env := []string{
		"PANEL_LISTEN_ADDR=" + addr,
		"DATABASE_URL=" + s.isoDSN,
		"CACHE_REDIS_URL=" + s.h.cacheURL,
		"QUEUE_REDIS_URL=" + s.h.queueURL,
		"MASTER_KEK=" + s.h.masterKEKB6,
		"BLOB_STORE_DIR=" + s.h.blobDir,
		"AGENT_SOCKET_PATH=" + s.h.primaryNode.socketPath,
		"BOOTSTRAP_LOCAL_NODE=true",
		"SESSION_COOKIE_SECURE=false",
		"BOOTSTRAP_ADMIN_EMAIL=" + bddAdminEmail,
		"BOOTSTRAP_ADMIN_PASSWORD=" + bddAdminPassword,
		"PANEL_ADDONS_DIR=" + addonsRoot,
		"PANEL_ADDON_TRUSTED_KEYS=" + trustedKeySpec,
		"PANEL_ADDON_RUNTIME_DIR=" + runtimeSockDir,
		"PANEL_ADDON_RESTART_BACKOFF_MS=1000",
		"PANEL_ADDON_BREAKER_COOLDOWN_MS=2000",
	}

	proc := startManagedProc(s.h.t, "panel-server-docker-apps-bdd", compiledBins.panelServer, nil, env, false)
	inst := &isolatedPanelInstance{
		proc:     proc,
		baseURL:  baseURL,
		dbName:   dbName,
		tempDirs: []string{runtimeSockDir},
	}
	s.isolatedPanel = inst

	waitForHTTPReady(s.h.t, baseURL+"/readyz", proc, 25*time.Second)

	token, err := mintAdminBearerOn(baseURL)
	if err != nil {
		return fmt.Errorf("authenticate isolated panel-server: %w\nlogs:\n%s", err, proc.logs.String())
	}
	inst.adminBearer = token
	return nil
}

func (s *dockerAppsSteps) createDockerAppOnly(appID, image string) error {
	status, hdr, body, err := s.isolatedPanel.doJSON(http.MethodPost, "/api/v1/addons/docker-apps/apps", map[string]any{
		"id":             appID,
		"name":           appID,
		"node_id":        "local",
		"deploy_mode":    "image",
		"image":          image,
		"container_port": 80,
		"health_path":    "/",
	})
	if err != nil {
		return err
	}
	if status != http.StatusCreated {
		return fmt.Errorf("POST /apps (%s) status=%d body=%s", appID, status, string(body))
	}
	return s.h.assertNoStore(hdr, "POST /addons/docker-apps/apps")
}

func (s *dockerAppsSteps) createAndDeployDockerApp(appID, image, domain string) error {
	status, hdr, body, err := s.isolatedPanel.doJSON(http.MethodPost, "/api/v1/addons/docker-apps/apps", map[string]any{
		"id":             appID,
		"name":           appID,
		"node_id":        "local",
		"deploy_mode":    "image",
		"image":          image,
		"container_port": 80,
		"domain":         domain,
		"health_path":    "/",
	})
	if err != nil {
		return err
	}
	if status != http.StatusCreated {
		return fmt.Errorf("POST /apps (%s) status=%d body=%s", appID, status, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST /addons/docker-apps/apps"); err != nil {
		return err
	}

	status, hdr, body, err = s.isolatedPanel.doJSON(http.MethodPost, "/api/v1/addons/docker-apps/apps/"+appID+"/deploy", map[string]any{})
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("POST /apps/%s/deploy status=%d body=%s", appID, status, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST /addons/docker-apps/apps/{id}/deploy"); err != nil {
		return err
	}

	var parsed struct {
		OK  bool `json:"ok"`
		App struct {
			NginxConfigPath string `json:"nginx_config_path"`
		} `json:"app"`
		Deployment struct {
			ID string `json:"id"`
		} `json:"deployment"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return err
	}
	if !parsed.OK || parsed.Deployment.ID == "" {
		return fmt.Errorf("deploy response not ok: %s", string(body))
	}
	s.firstReleaseID = parsed.Deployment.ID
	if parsed.App.NginxConfigPath != "" {
		s.stagedVhosts = append(s.stagedVhosts, parsed.App.NginxConfigPath)
	}
	return nil
}

func (s *dockerAppsSteps) verifyDockerAppRunningWithNginxVhost(appID, expectedStatus string) error {
	status, _, body, err := s.isolatedPanel.doJSON(http.MethodGet, "/api/v1/addons/docker-apps/apps/"+appID, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("GET /apps/%s status=%d body=%s", appID, status, string(body))
	}
	var parsed struct {
		App struct {
			Status          string `json:"status"`
			Domain          string `json:"domain"`
			NginxConfigPath string `json:"nginx_config_path"`
		} `json:"app"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return err
	}
	if parsed.App.Status != expectedStatus {
		return fmt.Errorf("app %s status = %q, want %q", appID, parsed.App.Status, expectedStatus)
	}
	expectedPath := filepath.Join(s.h.primaryNode.nginxManagedDir, "docker-"+appID+".conf")
	if parsed.App.NginxConfigPath != expectedPath {
		return fmt.Errorf("nginx_config_path = %q, want %q", parsed.App.NginxConfigPath, expectedPath)
	}
	raw, err := os.ReadFile(expectedPath)
	if err != nil {
		return fmt.Errorf("read staged nginx vhost %q: %w", expectedPath, err)
	}
	if !strings.Contains(string(raw), "server_name "+parsed.App.Domain+";") || !strings.Contains(string(raw), "proxy_pass http://127.0.0.1:") {
		return fmt.Errorf("staged nginx vhost missing expected directives:\n%s", string(raw))
	}
	return nil
}

func (s *dockerAppsSteps) verifyLiveDiagnosticsNoStore() error {
	const appID = "web-demo"
	checks := []struct {
		path    string
		snippet string
	}{
		{"/api/v1/addons/docker-apps/apps/" + appID + "/status", `"running":true`},
		{"/api/v1/addons/docker-apps/apps/" + appID + "/stats", `"stats"`},
		{"/api/v1/addons/docker-apps/apps/" + appID + "/logs?tail=50", "[dry-run]"},
	}
	for _, c := range checks {
		st, hdr, body, err := s.isolatedPanel.doJSON(http.MethodGet, c.path, nil)
		if err != nil {
			return err
		}
		if st != http.StatusOK {
			return fmt.Errorf("GET %s status=%d body=%s", c.path, st, string(body))
		}
		if err := s.h.assertNoStore(hdr, "GET "+c.path); err != nil {
			return err
		}
		if !strings.Contains(string(body), c.snippet) {
			return fmt.Errorf("GET %s body missing %q: %s", c.path, c.snippet, string(body))
		}
	}
	return nil
}

func (s *dockerAppsSteps) validateUnsafeComposeYAML() error {
	unsafeYAML := `
services:
  escape:
    image: alpine:3.20
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
`
	st, hdr, body, err := s.isolatedPanel.doJSON(http.MethodPost, "/api/v1/addons/docker-apps/validate/compose", map[string]any{
		"compose_yaml": unsafeYAML,
	})
	if err != nil {
		return err
	}
	s.lastComposeStatus = st
	s.lastComposeHeader = hdr
	s.lastComposeBody = body
	return nil
}

func (s *dockerAppsSteps) verifyComposeValidationRejected() error {
	if s.lastComposeStatus != http.StatusBadRequest {
		return fmt.Errorf("expected HTTP 400 for unsafe Compose YAML, got %d body=%s", s.lastComposeStatus, string(s.lastComposeBody))
	}
	if err := s.h.assertNoStore(s.lastComposeHeader, "POST /validate/compose"); err != nil {
		return err
	}
	var res struct {
		Valid      bool     `json:"valid"`
		Violations []string `json:"violations"`
	}
	if err := json.Unmarshal(s.lastComposeBody, &res); err != nil {
		return err
	}
	joined := strings.ToLower(strings.Join(res.Violations, "\n"))
	if res.Valid || !strings.Contains(joined, "privileged") || !strings.Contains(joined, "network_mode") || !strings.Contains(joined, "docker.sock") {
		return fmt.Errorf("expected privileged, network_mode, and docker.sock violations, got %+v", res)
	}
	return nil
}

func (s *dockerAppsSteps) storeSecretEnvVar(key, plaintext, appID string) error {
	st, hdr, body, err := s.isolatedPanel.doJSON(http.MethodPut, "/api/v1/addons/docker-apps/apps/"+appID+"/env", map[string]any{
		"env": []map[string]any{
			{"key": key, "value": plaintext, "is_secret": true},
		},
	})
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("PUT /apps/%s/env status=%d body=%s", appID, st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "PUT /addons/docker-apps/apps/{id}/env"); err != nil {
		return err
	}
	if strings.Contains(string(body), plaintext) {
		return fmt.Errorf("PUT /env response leaked plaintext secret: %s", string(body))
	}
	s.lastSecretPlaintext = plaintext
	return nil
}

func (s *dockerAppsSteps) verifyMaskedEnvVarRead(appID, key, masked string) error {
	st, hdr, body, err := s.isolatedPanel.doJSON(http.MethodGet, "/api/v1/addons/docker-apps/apps/"+appID+"/env", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET /apps/%s/env status=%d body=%s", appID, st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "GET /addons/docker-apps/apps/{id}/env"); err != nil {
		return err
	}
	if s.lastSecretPlaintext != "" && strings.Contains(string(body), s.lastSecretPlaintext) {
		return fmt.Errorf("GET /apps/%s/env leaked plaintext secret in response body", appID)
	}
	var parsed struct {
		Env []struct {
			Key      string `json:"key"`
			Value    string `json:"value"`
			IsSecret bool   `json:"is_secret"`
		} `json:"env"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return err
	}
	for _, ev := range parsed.Env {
		if ev.Key == key && ev.Value == masked && ev.IsSecret {
			return nil
		}
	}
	return fmt.Errorf("expected secret %q masked as %q in GET /env, got %s", key, masked, string(body))
}

func (s *dockerAppsSteps) verifySecretEncryptedInPG(plaintext, schema string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, s.isoDSN)
	if err != nil {
		return err
	}
	defer pool.Close()

	var valuePlain string
	var valueCipher []byte
	q := fmt.Sprintf(`SELECT value_plain, value_ciphertext FROM %s.docker_env_vars WHERE env_key = 'DB_PASSWORD' LIMIT 1`, schema)
	if err := pool.QueryRow(ctx, q).Scan(&valuePlain, &valueCipher); err != nil {
		return fmt.Errorf("query %s.docker_env_vars: %w", schema, err)
	}
	if valuePlain != "" {
		return fmt.Errorf("expected empty value_plain for encrypted secret, got %q", valuePlain)
	}
	if len(valueCipher) == 0 || strings.Contains(string(valueCipher), plaintext) {
		return fmt.Errorf("expected non-empty encrypted ciphertext not containing plaintext (len=%d)", len(valueCipher))
	}
	return nil
}

func (s *dockerAppsSteps) deploySecondRelease(appID, image string) error {
	st, hdr, body, err := s.isolatedPanel.doJSON(http.MethodPost, "/api/v1/addons/docker-apps/apps/"+appID+"/deploy", map[string]any{
		"image": image,
	})
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("deploy v2 status=%d body=%s", st, string(body))
	}
	if err := s.h.assertNoStore(hdr, "POST /deploy v2"); err != nil {
		return err
	}
	var parsed struct {
		OK  bool `json:"ok"`
		App struct {
			Image string `json:"image"`
		} `json:"app"`
		Deployment struct {
			ReleaseNumber int `json:"release_number"`
		} `json:"deployment"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return err
	}
	if !parsed.OK || parsed.App.Image != image || parsed.Deployment.ReleaseNumber != 2 {
		return fmt.Errorf("unexpected v2 deploy response: %s", string(body))
	}
	return nil
}

func (s *dockerAppsSteps) rollbackToFirstRelease(appID string) error {
	if s.firstReleaseID == "" {
		return errors.New("missing firstReleaseID before rollback")
	}
	st, hdr, body, err := s.isolatedPanel.doJSON(http.MethodPost, "/api/v1/addons/docker-apps/apps/"+appID+"/rollback", map[string]any{
		"deployment_id": s.firstReleaseID,
	})
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("POST /apps/%s/rollback status=%d body=%s", appID, st, string(body))
	}
	return s.h.assertNoStore(hdr, "POST /rollback")
}

func (s *dockerAppsSteps) verifyRolledBackAppState(appID, expectedImage string) error {
	st, _, appBody, err := s.isolatedPanel.doJSON(http.MethodGet, "/api/v1/addons/docker-apps/apps/"+appID, nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET /apps/%s status=%d body=%s", appID, st, string(appBody))
	}
	var appParsed struct {
		App struct {
			Image  string `json:"image"`
			Status string `json:"status"`
		} `json:"app"`
	}
	if err := json.Unmarshal(appBody, &appParsed); err != nil {
		return err
	}
	if appParsed.App.Image != expectedImage || appParsed.App.Status != "running" {
		return fmt.Errorf("expected app %s running image %q, got %+v", appID, expectedImage, appParsed.App)
	}

	st, hdr, depBody, err := s.isolatedPanel.doJSON(http.MethodGet, "/api/v1/addons/docker-apps/apps/"+appID+"/deployments", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("GET /deployments status=%d body=%s", st, string(depBody))
	}
	if err := s.h.assertNoStore(hdr, "GET /deployments"); err != nil {
		return err
	}
	var depsParsed struct {
		Deployments []struct {
			Action             string `json:"action"`
			SourceDeploymentID string `json:"source_deployment_id"`
			Status             string `json:"status"`
		} `json:"deployments"`
	}
	if err := json.Unmarshal(depBody, &depsParsed); err != nil {
		return err
	}
	for _, d := range depsParsed.Deployments {
		if d.Action == "rollback" && d.SourceDeploymentID == s.firstReleaseID && d.Status == "succeeded" {
			return nil
		}
	}
	return fmt.Errorf("expected recorded rollback release targeting %q, got %s", s.firstReleaseID, string(depBody))
}

func (s *dockerAppsSteps) fetchIsolatedAddonPID(addonID string) (int, error) {
	st, _, body, err := s.isolatedPanel.doJSON(http.MethodGet, "/api/v1/addons/"+addonID, nil)
	if err != nil {
		return 0, err
	}
	if st != http.StatusOK {
		return 0, fmt.Errorf("GET /api/v1/addons/%s status=%d body=%s", addonID, st, string(body))
	}
	var view addons.AddonView
	if err := json.Unmarshal(body, &view); err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(view.Health.Details["pid"]))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("invalid pid in health.details for %s: %+v", addonID, view.Health.Details)
	}
	return pid, nil
}

func (s *dockerAppsSteps) sigkillDockerAppsDaemon(addonID string) error {
	pid, err := s.fetchIsolatedAddonPID(addonID)
	if err != nil {
		return err
	}
	s.origDaemonPID = pid
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		return fmt.Errorf("SIGKILL pid %d (%s): %w", pid, addonID, err)
	}
	terminated := false
	deadline := time.Now().Add(800 * time.Millisecond)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			terminated = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !terminated {
		return fmt.Errorf("timed out waiting for SIGKILLed %s process %d to reach ESRCH", addonID, pid)
	}
	return nil
}

func (s *dockerAppsSteps) verifyCoreAndReadyzSurviveSIGKILL(addonID string) error {
	appsSt, _, appsBody, err := s.isolatedPanel.doJSON(http.MethodGet, "/api/v1/apps", nil)
	if err != nil {
		return err
	}
	if appsSt != http.StatusOK {
		return fmt.Errorf("Core GET /api/v1/apps status=%d body=%s", appsSt, string(appsBody))
	}

	// Poll /readyz within the 1000ms restart backoff until the supervisor observes daemon death,
	// asserting HTTP 200 + Cache-Control no-store + status=="ready" on every attempt.
	var lastAddons struct {
		Degraded    int      `json:"degraded"`
		Isolated    int      `json:"isolated"`
		DegradedIDs []string `json:"degraded_ids"`
		IsolatedIDs []string `json:"isolated_ids"`
	}
	deadline := time.Now().Add(900 * time.Millisecond)
	for time.Now().Before(deadline) {
		rSt, rHdr, rBody, err := s.isolatedPanel.doJSON(http.MethodGet, "/readyz", nil)
		if err != nil {
			return err
		}
		if rSt != http.StatusOK {
			return fmt.Errorf("GET /readyz status=%d body=%s", rSt, string(rBody))
		}
		if err := s.h.assertNoStore(rHdr, "GET /readyz"); err != nil {
			return err
		}
		var readyz struct {
			Status string `json:"status"`
			Addons struct {
				Degraded    int      `json:"degraded"`
				Isolated    int      `json:"isolated"`
				DegradedIDs []string `json:"degraded_ids"`
				IsolatedIDs []string `json:"isolated_ids"`
			} `json:"addons"`
		}
		if err := json.Unmarshal(rBody, &readyz); err != nil {
			return err
		}
		if readyz.Status != "ready" {
			return fmt.Errorf("/readyz status = %q, want ready", readyz.Status)
		}
		lastAddons = readyz.Addons
		if readyz.Addons.Degraded+readyz.Addons.Isolated >= 1 &&
			(slices.Contains(readyz.Addons.DegradedIDs, addonID) || slices.Contains(readyz.Addons.IsolatedIDs, addonID)) {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return fmt.Errorf("expected /readyz to report %s degraded/isolated after SIGKILL, last addons=%+v", addonID, lastAddons)
}

func (s *dockerAppsSteps) verifyAutoRestartAndPGPersistence(addonID, appID string) error {
	deadline := time.Now().Add(15 * time.Second)
	var newPID int
	for time.Now().Before(deadline) {
		st, _, body, err := s.isolatedPanel.doJSON(http.MethodGet, "/api/v1/addons/"+addonID+"/status", nil)
		if err == nil && st == http.StatusOK && strings.Contains(string(body), `"storage_mode":"postgres"`) {
			pid, pidErr := s.fetchIsolatedAddonPID(addonID)
			if pidErr == nil && pid > 0 && pid != s.origDaemonPID {
				newPID = pid
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if newPID == 0 {
		return fmt.Errorf("%s did not recover with a new PID after SIGKILL\npanel logs:\n%s",
			addonID, s.isolatedPanel.proc.logs.String())
	}

	st, _, body, err := s.isolatedPanel.doJSON(http.MethodGet, "/api/v1/addons/"+addonID+"/apps/"+appID, nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK || !strings.Contains(string(body), `"id":"`+appID+`"`) || !strings.Contains(string(body), `"status":"running"`) {
		return fmt.Errorf("expected persisted app %q to survive SIGKILL restart, got status=%d body=%s", appID, st, string(body))
	}
	return nil
}
