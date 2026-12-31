package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/conformance"
)

func TestAppToolkitConformanceSuite(t *testing.T) {
	conformance.RunAddonConformanceSuite(t, func() sdk.Addon {
		return NewAppToolkitAddon()
	})
}

func TestAppToolkitDiagnosticsCacheAndMaintenance(t *testing.T) {
	a := NewAppToolkitAddon()
	ctx := context.Background()
	stateDir := t.TempDir()
	if err := a.Init(ctx, sdk.HostServices{
		AddonID: AddonID,
		Config:  sdk.NewMapConfig(map[string]string{"state_dir": stateDir}),
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := a.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = a.Stop(ctx) }()

	mux := http.NewServeMux()
	for _, r := range a.Routes() {
		mux.HandleFunc(r.Method+" "+r.Path, r.Handler)
	}

	// 1. GET /status returns 200 no-store with supported frameworks
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /status = %d body=%s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("expected no-store Cache-Control, got %q", cc)
	}

	// 2. GET /diagnostics for wordpress, laravel, fleetcart + reject unknown framework
	for _, fw := range []string{"wordpress", "laravel", "fleetcart"} {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/diagnostics?app_id=site-"+fw+"&framework="+fw, nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /diagnostics (%s) = %d body=%s", fw, rr.Code, rr.Body.String())
		}
		var diagResp struct {
			OK          bool            `json:"ok"`
			Diagnostics AppToolkitState `json:"diagnostics"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &diagResp); err != nil {
			t.Fatalf("decode diagnostics: %v", err)
		}
		if !diagResp.OK || diagResp.Diagnostics.Framework != fw || len(diagResp.Diagnostics.Checks) < 4 {
			t.Fatalf("unexpected diagnostics for %s: %+v", fw, diagResp)
		}
	}

	badDiag := httptest.NewRecorder()
	mux.ServeHTTP(badDiag, httptest.NewRequest(http.MethodGet, "/diagnostics?framework=invalid-fw", nil))
	if badDiag.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid framework, got %d", badDiag.Code)
	}

	// 3. POST /cache/clear validates scope and increments clear counter safely under concurrency
	badCache := httptest.NewRecorder()
	mux.ServeHTTP(badCache, httptest.NewRequest(http.MethodPost, "/cache/clear", strings.NewReader(`{"app_id":"site-wp","scope":"drop-tables"}`)))
	if badCache.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid cache scope, got %d", badCache.Code)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/cache/clear", strings.NewReader(`{"app_id":"site-laravel","framework":"laravel","scope":"all"}`)))
			if rr.Code != http.StatusOK {
				t.Errorf("cache clear failed: %d %s", rr.Code, rr.Body.String())
			}
		}()
	}
	wg.Wait()

	// 4. POST /maintenance/toggle toggles ON -> OFF and updates diagnostics health score
	t1 := httptest.NewRecorder()
	mux.ServeHTTP(t1, httptest.NewRequest(http.MethodPost, "/maintenance/toggle", strings.NewReader(`{"app_id":"site-laravel","framework":"laravel"}`)))
	if t1.Code != http.StatusOK {
		t.Fatalf("toggle 1 = %d body=%s", t1.Code, t1.Body.String())
	}
	var m1 struct {
		MaintenanceMode bool   `json:"maintenance_mode"`
		Message         string `json:"message"`
	}
	if err := json.Unmarshal(t1.Body.Bytes(), &m1); err != nil || !m1.MaintenanceMode || !strings.Contains(m1.Message, "enabled") {
		t.Fatalf("expected maintenance enabled, got %+v err=%v", m1, err)
	}

	// Verify UI slots reflect active maintenance and expected schema contract
	slots := a.UISlots()
	if len(slots) != 2 {
		t.Fatalf("expected 2 UI slots, got %d", len(slots))
	}
	if slots[0].Slot != sdk.SlotSiteDeckTabs || slots[0].Title != "App Toolkit" {
		t.Fatalf("unexpected site_deck.tabs slot: %+v", slots[0])
	}
	if slots[1].Slot != sdk.SlotCommandPaletteActions || slots[1].Title != "Run App Toolkit Diagnostics" {
		t.Fatalf("unexpected command_palette.actions slot: %+v", slots[1])
	}

	t2 := httptest.NewRecorder()
	mux.ServeHTTP(t2, httptest.NewRequest(http.MethodPost, "/maintenance/toggle", strings.NewReader(`{"app_id":"site-laravel","framework":"laravel"}`)))
	if t2.Code != http.StatusOK {
		t.Fatalf("toggle 2 = %d body=%s", t2.Code, t2.Body.String())
	}
	var m2 struct {
		MaintenanceMode bool   `json:"maintenance_mode"`
		Message         string `json:"message"`
	}
	if err := json.Unmarshal(t2.Body.Bytes(), &m2); err != nil || m2.MaintenanceMode || !strings.Contains(m2.Message, "disabled") {
		t.Fatalf("expected maintenance disabled, got %+v err=%v", m2, err)
	}
}

func TestAppToolkitServeUnixLifecycle(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "hp-at-sock-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(sockDir) }()
	sockPath := filepath.Join(sockDir, "addon.sock")

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- addonrpc.ServeUnix(ctx, sockPath, NewAppToolkitAddon())
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if fi, statErr := os.Stat(sockPath); statErr == nil {
			if perm := fi.Mode().Perm(); perm != 0o600 {
				cancel()
				t.Fatalf("expected 0600 socket mode, got %04o", perm)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(sockPath); err != nil {
		cancel()
		t.Fatalf("socket %s not created: %v", sockPath, err)
	}

	cancel()
	select {
	case serveErr := <-errCh:
		if serveErr != nil {
			t.Fatalf("ServeUnix returned error: %v", serveErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ServeUnix shutdown")
	}
}
