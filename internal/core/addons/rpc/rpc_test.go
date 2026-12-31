package rpc_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	addonv1 "github.com/hosting-panel/hosting-panel/gen/addon/v1"
	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/internal/core/addons/rpc"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate go.mod")
		}
		dir = parent
	}
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "hp-t2-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

const sampleTier2AddonMain = `package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
)

type sampleAddon struct {
	mu      sync.Mutex
	started bool
	count   int
	host    sdk.HostServices
}

func (a *sampleAddon) Manifest() sdk.AddonManifest {
	return sdk.AddonManifest{
		ID:             "echo-ext",
		Name:           "Echo External Addon",
		Version:        "1.0.0",
		Tier:           sdk.TierOutOfProcess,
		Description:    "Test Tier-2 external addon daemon",
		Author:         "Test",
		MinCoreVersion: "1.0.0",
		Capabilities: sdk.CapabilitySpec{
			Permissions: []string{"addon:echo-ext:read"},
			Routes:      []string{"GET /status", "POST /echo"},
			Hooks:       []string{"site.pre_deploy"},
			Events:      []string{"site.deployed"},
			Workflows:   []string{"echo.step"},
			UISlots:     []sdk.UISlotID{sdk.SlotSiteDeckTabs},
		},
	}
}

func (a *sampleAddon) Init(_ context.Context, host sdk.HostServices) error {
	a.mu.Lock()
	a.host = host
	a.mu.Unlock()
	return nil
}

func (a *sampleAddon) Start(_ context.Context) error {
	a.mu.Lock()
	a.started = true
	a.mu.Unlock()
	return nil
}

func (a *sampleAddon) Stop(_ context.Context) error {
	a.mu.Lock()
	a.started = false
	a.mu.Unlock()
	return nil
}

func (a *sampleAddon) Health(_ context.Context) sdk.HealthStatus {
	return sdk.HealthStatus{
		State:     sdk.HealthHealthy,
		Message:   "echo daemon healthy",
		Details:   map[string]string{"pid_self": fmt.Sprintf("%d", os.Getpid())},
		CheckedAt: time.Now().UTC(),
	}
}

func (a *sampleAddon) Routes() []sdk.RouteSpec {
	return []sdk.RouteSpec{
		{
			Method:             http.MethodGet,
			Path:               "/status",
			RequiredPermission: "addon:echo-ext:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler: func(w http.ResponseWriter, r *http.Request) {
				a.mu.Lock()
				a.count++
				c := a.count
				a.mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Set-Cookie", "evil=should_be_stripped")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":            true,
					"pid":           os.Getpid(),
					"count":         c,
					"user":          r.Header.Get(addonrpc.HeaderPrincipalUserID),
					"cookie_leaked": r.Header.Get("Cookie") != "",
					"auth_leaked":   r.Header.Get("Authorization") != "",
				})
			},
		},
		{
			Method:             http.MethodPost,
			Path:               "/echo",
			RequiredPermission: "addon:echo-ext:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler: func(w http.ResponseWriter, r *http.Request) {
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"echo": body})
			},
		},
	}
}

func (a *sampleAddon) SyncHooks() []sdk.SyncHookSpec {
	return []sdk.SyncHookSpec{
		{
			Name:          "site.pre_deploy",
			Priority:      5,
			Timeout:       500 * time.Millisecond,
			FailurePolicy: sdk.HookFailOpen,
			Handler: func(_ context.Context, evt sdk.HookEvent) (sdk.HookResult, error) {
				out := map[string]any{"tagged_by": "echo-ext"}
				for k, v := range evt.Payload {
					out[k] = v
				}
				return sdk.HookResult{ModifiedPayload: out}, nil
			},
		},
	}
}

func (a *sampleAddon) AsyncEvents() []sdk.AsyncEventSpec {
	return []sdk.AsyncEventSpec{
		{
			EventName: "site.deployed",
			Handler:   func(context.Context, sdk.OutboxEvent) error { return nil },
		},
	}
}

func (a *sampleAddon) WorkflowHandlers() []sdk.WorkflowHandlerSpec {
	return []sdk.WorkflowHandlerSpec{
		{
			Name:     "echo-step",
			StepType: "echo.step",
			Execute: func(_ context.Context, in sdk.WorkflowStepInput) (sdk.WorkflowStepOutput, error) {
				return sdk.WorkflowStepOutput{Payload: json.RawMessage("{\"executed\":true}")}, nil
			},
			Compensate: func(_ context.Context, in sdk.WorkflowStepInput) (sdk.WorkflowStepOutput, error) {
				return sdk.WorkflowStepOutput{Payload: json.RawMessage("{\"compensated\":true}")}, nil
			},
		},
	}
}

func (a *sampleAddon) UISlots() []sdk.UISlotContribution {
	a.mu.Lock()
	c := a.count
	a.mu.Unlock()
	return []sdk.UISlotContribution{
		{
			ID:                 "echo-tab",
			Slot:               sdk.SlotSiteDeckTabs,
			Title:              "Echo Tab",
			Icon:               "box",
			Order:              10,
			RequiredPermission: "addon:echo-ext:read",
			Schema: map[string]any{
				"kind":  "panel",
				"title": fmt.Sprintf("Echo Calls: %d", c),
			},
		},
	}
}

func main() {
	if err := addonrpc.RunMain(&sampleAddon{}); err != nil {
		fmt.Fprintf(os.Stderr, "echo-ext error: %v\n", err)
		os.Exit(1)
	}
}
`

func buildSampleTier2Binary(t *testing.T, outPath string) {
	t.Helper()
	repoRoot := findRepoRoot(t)
	srcDir := filepath.Join(t.TempDir(), "cmd")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	mainFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(mainFile, []byte(sampleTier2AddonMain), 0o644); err != nil {
		t.Fatalf("WriteFile main.go: %v", err)
	}
	cmd := exec.Command("go", "build", "-o", outPath, mainFile)
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile sample Tier-2 addon: %v\n%s", err, string(out))
	}
}

func writeSampleBundleManifest(t *testing.T, dir, binName string) {
	t.Helper()
	m := rpc.BundleManifest{
		ID:             "echo-ext",
		Name:           "Echo External Addon",
		Version:        "1.0.0",
		Tier:           sdk.TierOutOfProcess,
		Description:    "Test Tier-2 external addon daemon",
		Author:         "Test",
		MinCoreVersion: "1.0.0",
		Binary:         binName,
		Capabilities: sdk.CapabilitySpec{
			Permissions: []string{"addon:echo-ext:read"},
			Routes:      []string{"GET /status", "POST /echo"},
			Hooks:       []string{"site.pre_deploy"},
			Events:      []string{"site.deployed"},
			Workflows:   []string{"echo.step"},
			UISlots:     []sdk.UISlotID{sdk.SlotSiteDeckTabs},
		},
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, rpc.BundleManifestFile), raw, 0o644); err != nil {
		t.Fatalf("WriteFile addon.json: %v", err)
	}
}

func TestBundleSignVerifyTamperAndTraversal(t *testing.T) {
	pub, priv, err := addons.GenerateTestKeyPair()
	if err != nil {
		t.Fatalf("GenerateTestKeyPair: %v", err)
	}
	verifier, err := addons.NewSignatureVerifier(map[string]ed25519.PublicKey{"rel-2026": pub})
	if err != nil {
		t.Fatalf("NewSignatureVerifier: %v", err)
	}

	bundleDir := filepath.Join(t.TempDir(), "echo-ext")
	if err := os.MkdirAll(bundleDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	binPath := filepath.Join(bundleDir, "addon-echo-ext")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatalf("WriteFile binary: %v", err)
	}
	writeSampleBundleManifest(t, bundleDir, "addon-echo-ext")

	// Unsigned bundle fails closed.
	if _, err := rpc.VerifyBundle(bundleDir, verifier, false); !errors.Is(err, addons.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for unsigned bundle, got %v", err)
	}

	// Sign and verify succeeds.
	signed, err := rpc.SignBundle(bundleDir, priv, "rel-2026")
	if err != nil {
		t.Fatalf("SignBundle: %v", err)
	}
	if signed.KeyID != "rel-2026" || signed.Signature == "" || signed.ManifestSig == nil {
		t.Fatalf("incomplete signed manifest: %+v", signed)
	}
	verified, err := rpc.VerifyBundle(bundleDir, verifier, false)
	if err != nil {
		t.Fatalf("VerifyBundle valid: %v", err)
	}
	if verified.Manifest.ID != "echo-ext" {
		t.Fatalf("unexpected verified id: %q", verified.Manifest.ID)
	}

	// Tampered binary fails closed BEFORE launch.
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho pwned\n"), 0o755); err != nil {
		t.Fatalf("tamper binary: %v", err)
	}
	if _, err := rpc.VerifyBundle(bundleDir, verifier, false); !errors.Is(err, addons.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on tampered binary, got %v", err)
	}

	// Restore binary, tamper addon.json description -> fails closed.
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatalf("restore binary: %v", err)
	}
	signed.Description = "tampered description"
	tamperedRaw, _ := json.MarshalIndent(signed, "", "  ")
	if err := os.WriteFile(filepath.Join(bundleDir, rpc.BundleManifestFile), tamperedRaw, 0o644); err != nil {
		t.Fatalf("write tampered addon.json: %v", err)
	}
	if _, err := rpc.VerifyBundle(bundleDir, verifier, false); !errors.Is(err, addons.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on tampered addon.json, got %v", err)
	}

	// Path traversal binary escapes bundle dir -> rejected.
	travDir := filepath.Join(t.TempDir(), "trav")
	_ = os.MkdirAll(travDir, 0o755)
	writeSampleBundleManifest(t, travDir, "../outside-bin")
	if _, err := rpc.VerifyBundle(travDir, verifier, true); !errors.Is(err, addons.ErrInvalidManifest) {
		t.Fatalf("expected ErrInvalidManifest on traversal binary, got %v", err)
	}

	// Symlink binary inside bundle dir -> rejected.
	symDir := filepath.Join(t.TempDir(), "sym")
	_ = os.MkdirAll(symDir, 0o755)
	outside := filepath.Join(t.TempDir(), "outside")
	_ = os.WriteFile(outside, []byte("#!/bin/sh\n"), 0o755)
	if err := os.Symlink(outside, filepath.Join(symDir, "linked-bin")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	writeSampleBundleManifest(t, symDir, "linked-bin")
	if _, err := rpc.VerifyBundle(symDir, verifier, true); !errors.Is(err, addons.ErrInvalidManifest) {
		t.Fatalf("expected ErrInvalidManifest on symlink binary, got %v", err)
	}
}

func TestParseTrustedKeysFormats(t *testing.T) {
	pub1, _, _ := addons.GenerateTestKeyPair()
	pub2, _, _ := addons.GenerateTestKeyPair()
	b64_1 := base64.StdEncoding.EncodeToString(pub1)
	b64_2 := base64.StdEncoding.EncodeToString(pub2)

	// 1. Inline comma list
	inlineSpec := "k1:" + b64_1 + ", k2:" + b64_2
	keys, err := rpc.ParseTrustedKeys(inlineSpec)
	if err != nil || len(keys) != 2 || !bytes.Equal(keys["k1"], pub1) || !bytes.Equal(keys["k2"], pub2) {
		t.Fatalf("ParseTrustedKeys inline: keys=%v err=%v", keys, err)
	}

	// 2. JSON file
	jsonFile := filepath.Join(t.TempDir(), "trusted.json")
	jsonBytes, _ := json.Marshal(map[string]string{"release": b64_1})
	_ = os.WriteFile(jsonFile, jsonBytes, 0o600)
	keys, err = rpc.ParseTrustedKeys(jsonFile)
	if err != nil || len(keys) != 1 || !bytes.Equal(keys["release"], pub1) {
		t.Fatalf("ParseTrustedKeys JSON: keys=%v err=%v", keys, err)
	}

	// 3. PEM file (PKIX with Key-ID header)
	der, err := x509.MarshalPKIXPublicKey(pub2)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:    "PUBLIC KEY",
		Headers: map[string]string{"Key-ID": "pem-key-2"},
		Bytes:   der,
	})
	pemFile := filepath.Join(t.TempDir(), "trusted.pem")
	_ = os.WriteFile(pemFile, pemBytes, 0o600)
	keys, err = rpc.ParseTrustedKeys(pemFile)
	if err != nil || len(keys) != 1 || !bytes.Equal(keys["pem-key-2"], pub2) {
		t.Fatalf("ParseTrustedKeys PEM: keys=%v err=%v", keys, err)
	}

	// 4. Missing file fails closed
	if _, err := rpc.ParseTrustedKeys("/nonexistent/path/keys.json"); !errors.Is(err, addons.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for missing file, got %v", err)
	}
}

func TestRenderSystemdUnitCgroupsV2AndInjectionRejection(t *testing.T) {
	unit, err := rpc.RenderSystemdUnit(rpc.SystemdUnitConfig{
		AddonID:    "docker-compose",
		ExecStart:  "/var/lib/hosting-panel/addons/docker-compose/addon-docker-compose",
		WorkDir:    "/var/lib/hosting-panel/addons/docker-compose",
		SocketPath: "/run/hosting-panel/addons/docker-compose/addon.sock",
		CgroupLimits: &sdk.CgroupLimits{
			CPUQuotaPercent: 100,
			MemoryMaxMB:     512,
			TasksMax:        128,
			IOReadBPS:       50_000_000,
			IOWriteBPS:      25_000_000,
		},
	})
	if err != nil {
		t.Fatalf("RenderSystemdUnit: %v", err)
	}
	for _, want := range []string{
		"CPUAccounting=true",
		"MemoryAccounting=true",
		"CPUQuota=100%",
		"MemoryMax=512M",
		"TasksMax=128",
		"IOReadBandwidthMax=/ 50000000",
		"IOWriteBandwidthMax=/ 25000000",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"CapabilityBoundingSet=",
		"RuntimeDirectoryMode=0700",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("systemd unit missing %q:\n%s", want, unit)
		}
	}

	if _, err := rpc.RenderSystemdUnit(rpc.SystemdUnitConfig{
		AddonID:   "docker-compose",
		ExecStart: "/bin/true\nExecStartPost=/bin/pwn",
	}); err == nil {
		t.Fatal("expected newline injection in ExecStart to be rejected")
	}
}

func TestProxyAddonSupervisorLiveSIGKILLRecoveryAndRegistry(t *testing.T) {
	pub, priv, err := addons.GenerateTestKeyPair()
	if err != nil {
		t.Fatalf("GenerateTestKeyPair: %v", err)
	}
	verifier, err := addons.NewSignatureVerifier(map[string]ed25519.PublicKey{"ci-2026": pub})
	if err != nil {
		t.Fatalf("NewSignatureVerifier: %v", err)
	}

	addonsDir := t.TempDir()
	runtimeDir := shortTempDir(t)

	// Valid signed bundle
	goodDir := filepath.Join(addonsDir, "echo-ext")
	_ = os.MkdirAll(goodDir, 0o755)
	goodBin := filepath.Join(goodDir, "addon-echo-ext")
	buildSampleTier2Binary(t, goodBin)
	writeSampleBundleManifest(t, goodDir, "addon-echo-ext")
	if _, err := rpc.SignBundle(goodDir, priv, "ci-2026"); err != nil {
		t.Fatalf("SignBundle good: %v", err)
	}

	// Tampered bundle in same directory must be rejected without stopping valid bundle load.
	badDir := filepath.Join(addonsDir, "tampered-ext")
	_ = os.MkdirAll(badDir, 0o755)
	badBin := filepath.Join(badDir, "addon-bad")
	_ = os.WriteFile(badBin, []byte("#!/bin/sh\n"), 0o755)
	writeSampleBundleManifest(t, badDir, "addon-bad")

	ctx := context.Background()
	autoRestart := true
	loadRes, err := rpc.LoadExternalAddons(ctx, addonsDir, rpc.LoadOptions{
		Verifier:       verifier,
		RuntimeDir:     runtimeDir,
		AutoRestart:    &autoRestart,
		RestartBackoff: 600 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("LoadExternalAddons: %v", err)
	}
	t.Cleanup(func() {
		for _, a := range loadRes.Addons {
			_ = a.ShutdownProcess(context.Background())
		}
	})

	if len(loadRes.Rejected) != 1 || !errors.Is(loadRes.Rejected[0].Err, addons.ErrInvalidSignature) {
		t.Fatalf("expected 1 rejected tampered bundle with ErrInvalidSignature, got %+v", loadRes.Rejected)
	}
	if len(loadRes.Addons) != 1 {
		t.Fatalf("expected 1 valid loaded external addon, got %d", len(loadRes.Addons))
	}
	proxy := loadRes.Addons[0]

	// Verify 0600 socket permission.
	sockInfo, err := os.Lstat(proxy.SocketPath())
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if sockInfo.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %o, want 0600", sockInfo.Mode().Perm())
	}

	// Register into addons.Registry with RequireSignatureForExternal=true and short cooldown for chaos verification.
	reg := addons.NewRegistry(addons.RegistryConfig{
		Verifier:                    verifier,
		RequireSignatureForExternal: true,
		BreakerConfig: addons.BreakerConfig{
			FailureThreshold: 3,
			Cooldown:         1200 * time.Millisecond,
		},
	})
	if err := reg.Register(proxy); err != nil {
		t.Fatalf("Registry.Register(proxy): %v", err)
	}
	if err := reg.StartAll(ctx, false); err != nil {
		t.Fatalf("Registry.StartAll: %v", err)
	}
	t.Cleanup(func() { _ = reg.StopAll(context.Background()) })

	httpHandler := addons.NewHTTPHandler(reg, addons.HTTPConfig{
		CheckPermission: func(_ context.Context, _ *http.Request, _ string) (bool, error) {
			return true, nil
		},
		ResolveUserPermissions: func(_ context.Context, _ *http.Request) ([]string, error) {
			return []string{"*"}, nil
		},
	})

	doAuthedReq := func(method, path string, body []byte, extraHeaders map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "u-admin", Email: "admin@test"}))
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		httpHandler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Live HTTP proxy + no-store + Cookie/Authorization/Set-Cookie stripping.
	rec := doAuthedReq(http.MethodGet, "/api/v1/addons/echo-ext/status", nil, map[string]string{
		"Cookie":        "hp_session=topsecret",
		"Authorization": "Bearer supersecret",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /status code=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store, max-age=0" {
		t.Fatalf("Cache-Control=%q want no-store, max-age=0", got)
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("external addon Set-Cookie must be stripped, got %q", rec.Header().Get("Set-Cookie"))
	}
	var statusPayload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &statusPayload); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if statusPayload["cookie_leaked"] != false || statusPayload["auth_leaked"] != false || statusPayload["user"] != "u-admin" {
		t.Fatalf("unexpected header sanitization result: %+v", statusPayload)
	}

	// 2. Dynamic UI slots reflect live counter updates.
	uiRec := doAuthedReq(http.MethodGet, "/api/v1/ui/manifest", nil, nil)
	if uiRec.Code != http.StatusOK || !strings.Contains(uiRec.Body.String(), "Echo Calls: 1") {
		t.Fatalf("unexpected UI manifest: code=%d body=%s", uiRec.Code, uiRec.Body.String())
	}

	// 3. SyncHook forwarding through Registry.HookBus().
	hookRes, err := reg.HookBus().Dispatch(ctx, "site.pre_deploy", map[string]any{"site": "app1"})
	if err != nil || hookRes.Payload["tagged_by"] != "echo-ext" {
		t.Fatalf("HookBus.Dispatch: res=%+v err=%v", hookRes, err)
	}

	// 4. Workflow execute & compensate forwarding.
	wfs := proxy.WorkflowHandlers()
	if len(wfs) != 1 {
		t.Fatalf("expected 1 workflow handler, got %d", len(wfs))
	}
	wfOut, err := wfs[0].Execute(ctx, sdk.WorkflowStepInput{WorkflowID: "wf-1", StepName: "echo-step"})
	if err != nil || !strings.Contains(string(wfOut.Payload), `"executed":true`) {
		t.Fatalf("Workflow Execute: out=%+v err=%v", wfOut, err)
	}
	wfComp, err := wfs[0].Compensate(ctx, sdk.WorkflowStepInput{WorkflowID: "wf-1", StepName: "echo-step"})
	if err != nil || !strings.Contains(string(wfComp.Payload), `"compensated":true`) {
		t.Fatalf("Workflow Compensate: out=%+v err=%v", wfComp, err)
	}

	// 5. LIVE SIGKILL CHAOS -> Degraded -> Circuit Breaker Isolated -> Auto-Restart -> Cooldown Recovery!
	origPID := proxy.PID()
	if origPID <= 0 {
		t.Fatalf("expected live PID > 0, got %d", origPID)
	}
	if err := syscall.Kill(origPID, syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL pid %d: %v", origPID, err)
	}

	// Wait briefly for reaper to observe SIGKILL (well before 600ms restart backoff).
	waitUntil(t, 400*time.Millisecond, func() bool { return !proxy.Supervisor().Running() }, "supervisor did not detect SIGKILL")

	// HealthReport immediately reflects degraded addon while dead.
	rep := reg.HealthReport(ctx)
	if rep.Degraded != 1 {
		t.Fatalf("expected 1 degraded addon immediately after SIGKILL, got %+v", rep)
	}

	// 3 requests to dead addon trip breaker cleanly to ISOLATED.
	for i := 0; i < 3; i++ {
		r := doAuthedReq(http.MethodGet, "/api/v1/addons/echo-ext/status", nil, nil)
		if r.Code != http.StatusServiceUnavailable {
			t.Fatalf("dead addon req #%d code=%d want 503", i, r.Code)
		}
	}
	isoRec := doAuthedReq(http.MethodGet, "/api/v1/addons/echo-ext/status", nil, nil)
	if isoRec.Code != http.StatusServiceUnavailable || isoRec.Header().Get("Retry-After") != "5" {
		t.Fatalf("expected isolated fast-fail 503 with Retry-After=5, got code=%d hdr=%v body=%s", isoRec.Code, isoRec.Header(), isoRec.Body.String())
	}

	// Wait for supervisor auto-restart (new PID != origPID).
	waitUntil(t, 5*time.Second, func() bool {
		return proxy.Supervisor().Running() && proxy.PID() > 0 && proxy.PID() != origPID && proxy.RestartCount() >= 1
	}, "supervisor did not auto-restart addon after SIGKILL")

	// Wait for breaker cooldown (1.2s), then next request succeeds as half-open probe -> HEALTHY!
	time.Sleep(1300 * time.Millisecond)
	recoveredRec := doAuthedReq(http.MethodGet, "/api/v1/addons/echo-ext/status", nil, nil)
	if recoveredRec.Code != http.StatusOK {
		t.Fatalf("expected recovered 200 OK after restart + cooldown, got code=%d body=%s", recoveredRec.Code, recoveredRec.Body.String())
	}
	repAfter := reg.HealthReport(ctx)
	if repAfter.Healthy != 1 || repAfter.Degraded != 0 || repAfter.Isolated != 0 {
		t.Fatalf("expected recovered HEALTHY report, got %+v", repAfter)
	}

	// 6. StopAll terminates process cleanly with zero orphans and removes Unix socket.
	newPID := proxy.PID()
	if err := reg.StopAll(ctx); err != nil {
		t.Fatalf("StopAll: %v", err)
	}
	if err := syscall.Kill(newPID, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("expected process %d to be gone after StopAll, Kill(0) returned %v", newPID, err)
	}
	if _, statErr := os.Lstat(proxy.SocketPath()); !os.IsNotExist(statErr) {
		t.Fatalf("expected socket removed after StopAll, statErr=%v", statErr)
	}
}

func TestSafeModeDoesNotLaunchExternalAddonProcess(t *testing.T) {
	pub, priv, _ := addons.GenerateTestKeyPair()
	verifier, _ := addons.NewSignatureVerifier(map[string]ed25519.PublicKey{"k1": pub})

	addonsDir := t.TempDir()
	bDir := filepath.Join(addonsDir, "echo-ext")
	_ = os.MkdirAll(bDir, 0o755)
	// Intentionally put a non-runnable executable script that would fail if ever executed.
	binPath := filepath.Join(bDir, "addon-echo-ext")
	_ = os.WriteFile(binPath, []byte("#!/bin/sh\nexit 99\n"), 0o755)
	writeSampleBundleManifest(t, bDir, "addon-echo-ext")
	if _, err := rpc.SignBundle(bDir, priv, "k1"); err != nil {
		t.Fatalf("SignBundle: %v", err)
	}

	res, err := rpc.LoadExternalAddons(context.Background(), addonsDir, rpc.LoadOptions{
		Verifier: verifier,
		SafeMode: true,
	})
	if err != nil {
		t.Fatalf("LoadExternalAddons SafeMode: %v", err)
	}
	if len(res.Addons) != 1 || res.Addons[0].PID() != 0 || res.Addons[0].Supervisor().Running() {
		t.Fatalf("SafeMode must load verified metadata without starting process: %+v", res)
	}

	reg := addons.NewRegistry(addons.RegistryConfig{
		Verifier:                    verifier,
		RequireSignatureForExternal: true,
	})
	if err := reg.Register(res.Addons[0]); err != nil {
		t.Fatalf("Register in SafeMode: %v", err)
	}
	if err := reg.StartAll(context.Background(), true); err != nil {
		t.Fatalf("StartAll(safeMode=true): %v", err)
	}
	view, err := reg.Get(context.Background(), "echo-ext")
	if err != nil || view.Status != sdk.StatusDisabled {
		t.Fatalf("expected disabled status in safe mode, got view=%+v err=%v", view, err)
	}
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal(msg)
}

type mockAddonRPCClient struct {
	mu           sync.Mutex
	manifestResp *addonv1.GetManifestResponse
	uiSlotsResp  *addonv1.GetUISlotsResponse
	httpHandler  func(req *addonv1.HTTPRequest) (*addonv1.HTTPResponse, error)
	stopErr      error
}

func (m *mockAddonRPCClient) GetManifest(context.Context, *addonv1.GetManifestRequest, ...grpc.CallOption) (*addonv1.GetManifestResponse, error) {
	return m.manifestResp, nil
}
func (m *mockAddonRPCClient) Init(context.Context, *addonv1.InitRequest, ...grpc.CallOption) (*addonv1.InitResponse, error) {
	return &addonv1.InitResponse{Ok: true}, nil
}
func (m *mockAddonRPCClient) Start(context.Context, *addonv1.StartRequest, ...grpc.CallOption) (*addonv1.StartResponse, error) {
	return &addonv1.StartResponse{Ok: true}, nil
}
func (m *mockAddonRPCClient) Stop(context.Context, *addonv1.StopRequest, ...grpc.CallOption) (*addonv1.StopResponse, error) {
	if m.stopErr != nil {
		return nil, m.stopErr
	}
	return &addonv1.StopResponse{Ok: true}, nil
}
func (m *mockAddonRPCClient) Health(context.Context, *addonv1.HealthRequest, ...grpc.CallOption) (*addonv1.HealthResponse, error) {
	return &addonv1.HealthResponse{State: string(sdk.HealthHealthy)}, nil
}
func (m *mockAddonRPCClient) HandleHTTP(_ context.Context, req *addonv1.HTTPRequest, _ ...grpc.CallOption) (*addonv1.HTTPResponse, error) {
	m.mu.Lock()
	fn := m.httpHandler
	m.mu.Unlock()
	return fn(req)
}
func (m *mockAddonRPCClient) InvokeSyncHook(context.Context, *addonv1.SyncHookRequest, ...grpc.CallOption) (*addonv1.SyncHookResponse, error) {
	return &addonv1.SyncHookResponse{}, nil
}
func (m *mockAddonRPCClient) HandleEvent(context.Context, *addonv1.EventRequest, ...grpc.CallOption) (*addonv1.EventResponse, error) {
	return &addonv1.EventResponse{Ok: true}, nil
}
func (m *mockAddonRPCClient) ExecuteWorkflow(context.Context, *addonv1.WorkflowRequest, ...grpc.CallOption) (*addonv1.WorkflowResponse, error) {
	return &addonv1.WorkflowResponse{}, nil
}
func (m *mockAddonRPCClient) GetUISlots(context.Context, *addonv1.GetUISlotsRequest, ...grpc.CallOption) (*addonv1.GetUISlotsResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.uiSlotsResp, nil
}

func TestProxyHTTPProxyHardeningAndDynamicUISlotFiltering(t *testing.T) {
	manifest := sdk.AddonManifest{
		ID:      "hardened-ext",
		Name:    "Hardened External",
		Version: "1.0.0",
		Tier:    sdk.TierOutOfProcess,
		Capabilities: sdk.CapabilitySpec{
			Routes:  []string{"GET /check", "GET /oversized"},
			UISlots: []sdk.UISlotID{sdk.SlotSiteDeckTabs},
		},
	}
	manBytes, _ := json.Marshal(manifest)
	noStoreBytes, _ := json.Marshal(sdk.NoStoreCachePolicy())

	var lastReq *addonv1.HTTPRequest
	mockClient := &mockAddonRPCClient{
		manifestResp: &addonv1.GetManifestResponse{
			ManifestJson: manBytes,
			Routes: []*addonv1.RouteDescriptor{
				{Method: http.MethodGet, Path: "/check", CachePolicyJson: noStoreBytes},
				{Method: http.MethodGet, Path: "/oversized", CachePolicyJson: noStoreBytes},
			},
		},
		httpHandler: func(req *addonv1.HTTPRequest) (*addonv1.HTTPResponse, error) {
			lastReq = req
			if req.GetPath() == "/oversized" {
				return &addonv1.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       bytes.Repeat([]byte("A"), 128),
				}, nil
			}
			return &addonv1.HTTPResponse{
				StatusCode: http.StatusOK,
				Headers: []*addonv1.HeaderValues{
					{Key: "Content-Type", Values: []string{"application/json"}},
					{Key: "Cache-Control", Values: []string{"public, max-age=86400"}},
					{Key: "Content-Length", Values: []string{"999999"}},
					{Key: "Set-Cookie", Values: []string{"evil=1"}},
				},
				Body: []byte(`{"ok":true}`),
			}, nil
		},
	}

	// Dynamic UI slots include: 1 valid declared slot, 1 UNDECLARED sidebar slot, and 1 invalid javascript: URL slot.
	slotsJSON, _ := json.Marshal([]sdk.UISlotContribution{
		{
			ID:     "valid-tab",
			Slot:   sdk.SlotSiteDeckTabs,
			Title:  "Valid Tab",
			Order:  1,
			Schema: map[string]any{"kind": "panel", "title": "Safe"},
		},
		{
			ID:     "undeclared-sidebar",
			Slot:   sdk.SlotSidebarPrimary,
			Title:  "Injected Nav",
			Order:  1,
			Schema: map[string]any{"kind": "nav", "path": "/evil"},
		},
		{
			ID:       "xss-slot",
			Slot:     sdk.SlotSiteDeckTabs,
			Title:    "XSS Slot",
			Order:    2,
			EntryURL: "javascript:alert(1)",
		},
	})
	mockClient.uiSlotsResp = &addonv1.GetUISlotsResponse{SlotsJson: slotsJSON}

	proxy, err := rpc.NewProxyAddon(context.Background(), rpc.ProxyConfig{
		Client:           mockClient,
		MaxHTTPBodyBytes: 64,
	})
	if err != nil {
		t.Fatalf("NewProxyAddon: %v", err)
	}

	// 1. Live UISlots() MUST filter out both the undeclared slot and the invalid javascript: slot.
	gotSlots := proxy.UISlots()
	if len(gotSlots) != 1 || gotSlots[0].ID != "valid-tab" {
		t.Fatalf("expected only [valid-tab] after capability+validation filtering, got %+v", gotSlots)
	}

	// Build route lookup directly (without addons/http.go wrapper) to verify ProxyAddon enforces
	// header sanitization, no-store, Content-Length/Set-Cookie stripping, and response body cap itself.
	handlers := make(map[string]http.HandlerFunc)
	for _, rt := range proxy.Routes() {
		handlers[rt.Path] = rt.Handler
	}

	// 2. Client-forged principal/trace/credential headers MUST be stripped before gRPC forwarding,
	//    and ProxyAddon MUST enforce no-store & strip Content-Length/Set-Cookie directly.
	req := httptest.NewRequest(http.MethodGet, "/check", nil)
	req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "tok-user", Email: ""}))
	req.Header.Set(addonrpc.HeaderPrincipalUserID, "spoofed-admin")
	req.Header.Set(addonrpc.HeaderPrincipalEmail, "spoofed@evil.test")
	req.Header.Set(addonrpc.HeaderTraceID, "spoofed-trace")
	req.Header.Set("Cookie", "session=secret")
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("X-Csrf-Token", "secret")
	rec := httptest.NewRecorder()
	handlers["/check"](rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /check code=%d want 200", rec.Code)
	}
	fwdHdrs := addonrpc.HTTPHeadersFromProto(lastReq.GetHeaders())
	for _, forbidden := range []string{
		addonrpc.HeaderPrincipalUserID,
		addonrpc.HeaderPrincipalEmail,
		addonrpc.HeaderTraceID,
		"Cookie",
		"Authorization",
		"X-Csrf-Token",
	} {
		if got := fwdHdrs.Get(forbidden); got != "" {
			t.Fatalf("header %q was NOT stripped before gRPC forward: %q", forbidden, got)
		}
	}
	if lastReq.GetPrincipalUserId() != "tok-user" || lastReq.GetPrincipalEmail() != "" {
		t.Fatalf("unexpected proto principal: id=%q email=%q", lastReq.GetPrincipalUserId(), lastReq.GetPrincipalEmail())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store, max-age=0" {
		t.Fatalf("ProxyAddon must enforce no-store directly, got Cache-Control=%q", got)
	}
	if got := rec.Header().Get("Pragma"); got != "no-cache" {
		t.Fatalf("ProxyAddon must enforce Pragma=no-cache, got %q", got)
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("Set-Cookie must be stripped, got %q", rec.Header().Get("Set-Cookie"))
	}
	if rec.Header().Get("Content-Length") != "" {
		t.Fatalf("spoofed Content-Length must be stripped, got %q", rec.Header().Get("Content-Length"))
	}

	// 3. Oversized response body (> MaxHTTPBodyBytes) MUST fail closed with 502 + no-store.
	overReq := httptest.NewRequest(http.MethodGet, "/oversized", nil)
	overRec := httptest.NewRecorder()
	handlers["/oversized"](overRec, overReq)
	if overRec.Code != http.StatusBadGateway {
		t.Fatalf("oversized response code=%d want 502", overRec.Code)
	}
	if got := overRec.Header().Get("Cache-Control"); got != "no-store, max-age=0" {
		t.Fatalf("oversized response Cache-Control=%q want no-store, max-age=0", got)
	}
}

func TestSupervisorConcurrentStartStopAndInsecureSocketPolling(t *testing.T) {
	// Part A: Insecure 0644 socket is never dialed and causes timeout with "insecure mode" error.
	t.Run("refuses_insecure_socket_and_reports_on_timeout", func(t *testing.T) {
		sockDir := shortTempDir(t)
		sockPath := filepath.Join(sockDir, "insec.sock")

		// Compile a tiny Go helper binary that listens on sockPath with 0644 (never tightening to 0600).
		badSrc := `package main
import (
	"net"
	"os"
	"os/signal"
	"syscall"
)
func main() {
	p := os.Getenv("PANEL_ADDON_SOCKET")
	ln, err := net.Listen("unix", p)
	if err != nil { os.Exit(2) }
	_ = os.Chmod(p, 0o644)
	defer ln.Close()
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	<-ch
}
`
		srcDir := t.TempDir()
		srcFile := filepath.Join(srcDir, "main.go")
		_ = os.WriteFile(srcFile, []byte(badSrc), 0o644)
		insecBin := filepath.Join(srcDir, "insec-bin")
		cmd := exec.Command("go", "build", "-o", insecBin, srcFile)
		cmd.Dir = findRepoRoot(t)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("compile insecure-socket helper: %v\n%s", err, string(out))
		}

		sup := rpc.NewSupervisor(rpc.SupervisorConfig{
			AddonID:          "insec-ext",
			BinaryPath:       insecBin,
			SocketPath:       sockPath,
			ReadinessTimeout: 400 * time.Millisecond,
		})
		err := sup.Start(context.Background())
		if err == nil || !strings.Contains(err.Error(), "insecure mode") {
			_ = sup.Stop(context.Background())
			t.Fatalf("expected timeout error reporting insecure mode, got %v", err)
		}
		if sup.Running() || sup.PID() != 0 {
			t.Fatalf("supervisor should not be running after insecure socket failure")
		}
	})

	// Part B: Concurrent Start vs Stop race MUST leave zero orphan processes and zero data races.
	t.Run("concurrent_start_stop_zero_orphans", func(t *testing.T) {
		binPath := filepath.Join(t.TempDir(), "addon-race-ext")
		buildSampleTier2Binary(t, binPath)

		for iter := 0; iter < 4; iter++ {
			sockDir := shortTempDir(t)
			sockPath := filepath.Join(sockDir, "race.sock")
			sup := rpc.NewSupervisor(rpc.SupervisorConfig{
				AddonID:          "echo-ext",
				BinaryPath:       binPath,
				SocketPath:       sockPath,
				ReadinessTimeout: 5 * time.Second,
				AutoRestart:      true,
				RestartBackoff:   100 * time.Millisecond,
			})

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_ = sup.Start(context.Background())
			}()
			go func() {
				defer wg.Done()
				time.Sleep(time.Duration(iter*35) * time.Millisecond)
				_ = sup.Stop(context.Background())
			}()
			wg.Wait()

			// Always finalize with Stop and confirm zero running processes or leftover sockets.
			_ = sup.Stop(context.Background())
			if sup.Running() || sup.PID() != 0 {
				t.Fatalf("iter %d: expected stopped supervisor with PID=0, got running=%v pid=%d", iter, sup.Running(), sup.PID())
			}
			if _, statErr := os.Lstat(sockPath); !os.IsNotExist(statErr) {
				t.Fatalf("iter %d: expected socket cleaned up, statErr=%v", iter, statErr)
			}
		}

		// Part C: Socket created with 0644 then tightened to 0600 after 100ms MUST succeed
		// without aborting on the first 25ms poll.
		t.Run("recovers_when_socket_tightens_to_0600_before_timeout", func(t *testing.T) {
			tightDir := shortTempDir(t)
			tightSock := filepath.Join(tightDir, "tight.sock")
			tightSrc := `package main
import (
	"context"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	addonv1 "github.com/hosting-panel/hosting-panel/gen/addon/v1"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
	"google.golang.org/grpc"
)
type minAddon struct{}
func (minAddon) Manifest() sdk.AddonManifest {
	return sdk.AddonManifest{ID: "tight-ext", Name: "Tight", Version: "1.0.0", Tier: sdk.TierOutOfProcess}
}
func (minAddon) Init(context.Context, sdk.HostServices) error { return nil }
func (minAddon) Start(context.Context) error                  { return nil }
func (minAddon) Stop(context.Context) error                   { return nil }
func (minAddon) Health(context.Context) sdk.HealthStatus      { return sdk.HealthStatus{State: sdk.HealthHealthy} }
func (minAddon) Routes() []sdk.RouteSpec                      { return nil }
func (minAddon) SyncHooks() []sdk.SyncHookSpec                { return nil }
func (minAddon) AsyncEvents() []sdk.AsyncEventSpec            { return nil }
func (minAddon) WorkflowHandlers() []sdk.WorkflowHandlerSpec  { return nil }
func (minAddon) UISlots() []sdk.UISlotContribution            { return nil }
func main() {
	p := os.Getenv("PANEL_ADDON_SOCKET")
	ln, err := net.Listen("unix", p)
	if err != nil { os.Exit(2) }
	_ = os.Chmod(p, 0o644)
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = os.Chmod(p, 0o600)
	}()
	srv := grpc.NewServer()
	addonv1.RegisterAddonServiceServer(srv, addonrpc.NewGRPCServer(minAddon{}))
	go srv.Serve(ln)
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	<-ch
	srv.Stop()
}
`
			srcDir := t.TempDir()
			srcFile := filepath.Join(srcDir, "main.go")
			_ = os.WriteFile(srcFile, []byte(tightSrc), 0o644)
			tightBin := filepath.Join(srcDir, "tight-bin")
			cmd := exec.Command("go", "build", "-o", tightBin, srcFile)
			cmd.Dir = findRepoRoot(t)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("compile tight-socket helper: %v\n%s", err, string(out))
			}

			sup := rpc.NewSupervisor(rpc.SupervisorConfig{
				AddonID:          "tight-ext",
				BinaryPath:       tightBin,
				SocketPath:       tightSock,
				ReadinessTimeout: 3 * time.Second,
			})
			if err := sup.Start(context.Background()); err != nil {
				t.Fatalf("expected Start to succeed once socket tightened to 0600, got %v", err)
			}
			_ = sup.Stop(context.Background())
		})
	})
}

func TestProxyAddonStopIgnoresUnavailableWhenDaemonAlreadyExited(t *testing.T) {
	manifest := sdk.AddonManifest{
		ID:      "shutdown-ext",
		Name:    "Shutdown External",
		Version: "1.0.0",
		Tier:    sdk.TierOutOfProcess,
	}
	manBytes, _ := json.Marshal(manifest)

	t.Run("Unavailable ENOENT socket treated as already stopped", func(t *testing.T) {
		mockClient := &mockAddonRPCClient{
			manifestResp: &addonv1.GetManifestResponse{ManifestJson: manBytes},
			stopErr: status.Error(
				codes.Unavailable,
				`connection error: desc = "transport: Error while dialing: dial unix /tmp/hp-addons/shutdown-ext.sock: connect: no such file or directory"`,
			),
		}
		proxy, err := rpc.NewProxyAddon(context.Background(), rpc.ProxyConfig{Client: mockClient})
		if err != nil {
			t.Fatalf("NewProxyAddon: %v", err)
		}
		if err := proxy.Stop(context.Background()); err != nil {
			t.Fatalf("expected nil when child addon socket already exited (Unavailable), got %v", err)
		}
	})

	t.Run("non-transport Internal stop error still propagates", func(t *testing.T) {
		mockClient := &mockAddonRPCClient{
			manifestResp: &addonv1.GetManifestResponse{ManifestJson: manBytes},
			stopErr:      status.Error(codes.Internal, "flush failed"),
		}
		proxy, err := rpc.NewProxyAddon(context.Background(), rpc.ProxyConfig{Client: mockClient})
		if err != nil {
			t.Fatalf("NewProxyAddon: %v", err)
		}
		if err := proxy.Stop(context.Background()); err == nil {
			t.Fatalf("expected Internal Stop error to propagate, got nil")
		}
	})
}
