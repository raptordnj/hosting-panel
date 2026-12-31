package main

import (
	"bytes"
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

func TestDockerComposeConformanceSuite(t *testing.T) {
	conformance.RunAddonConformanceSuite(t, func() sdk.Addon {
		return NewDockerComposeAddon()
	})
}

func TestValidateComposeYAMLSecurityGuardrails(t *testing.T) {
	validYAML := `
services:
  app:
    image: nginx:1.27-alpine
    privileged: false
    network_mode: bridge
    volumes:
      - ./public:/usr/share/nginx/html:ro
  redis:
    image: valkey/valkey:8-alpine
    volumes:
      - type: volume
        source: redis_data
        target: /data
`
	res := ValidateComposeYAML(validYAML)
	if !res.Valid || !res.RootlessCompliant {
		t.Fatalf("expected valid rootless compose YAML, got violations: %v", res.Violations)
	}
	if len(res.Services) != 2 || res.Services[0] != "app" || res.Services[1] != "redis" {
		t.Fatalf("unexpected parsed services: %v", res.Services)
	}

	rejectedCases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "privileged flag",
			yaml: "services:\n  web:\n    image: alpine\n    privileged: true\n",
			want: "privileged",
		},
		{
			name: "privileged yaml 1.1 on",
			yaml: "services:\n  web:\n    image: alpine\n    privileged: on\n",
			want: "privileged",
		},
		{
			name: "privileged yaml 1.1 y",
			yaml: "services:\n  web:\n    image: alpine\n    privileged: y\n",
			want: "privileged",
		},
		{
			name: "inline flow mapping on service line",
			yaml: "services:\n  web: { image: alpine, privileged: true, network_mode: host }\n",
			want: "flow mappings",
		},
		{
			name: "flow object inside inline volumes",
			yaml: "services:\n  web:\n    image: alpine\n    volumes: [{ type: bind, source: /var/run/docker.sock, target: /sock }]\n",
			want: "flow mappings",
		},
		{
			name: "multiline privileged scalar",
			yaml: "services:\n  web:\n    image: alpine\n    privileged:\n      true\n",
			want: "privileged",
		},
		{
			name: "multiline network_mode scalar",
			yaml: "services:\n  web:\n    image: alpine\n    network_mode:\n      host\n",
			want: "network_mode",
		},
		{
			name: "multiline volume source scalar",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      - type: bind\n        source:\n          /etc\n        target: /mnt\n",
			want: "source",
		},
		{
			name: "multiline volume list item",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      -\n        /etc:/mnt\n",
			want: "multiline",
		},
		{
			name: "long-form bind docker socket on dash line",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      - source: /var/run/docker.sock\n        target: /sock\n",
			want: "docker.sock",
		},
		{
			name: "double-quoted yaml escape in volume",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      - \"\\x2fetc:/mnt\"\n",
			want: "backslash",
		},
		{
			name: "double-quoted yaml escape in key",
			yaml: "services:\n  web:\n    image: alpine\n    \"priv\\x69leged\": true\n",
			want: "backslash",
		},
		{
			name: "yaml anchor and alias",
			yaml: "x-base: &base\n  privileged: true\nservices:\n  web:\n    <<: *base\n    image: alpine\n",
			want: "anchors",
		},
		{
			name: "env var braced host mount expansion",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      - ${HOST_DIR}:/mnt\n",
			want: "brace",
		},
		{
			name: "env var unbraced host mount expansion",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      - $HOME:/mnt\n",
			want: "variable expansion",
		},
		{
			name: "host network mode",
			yaml: "services:\n  web:\n    image: alpine\n    network_mode: host\n",
			want: "network_mode",
		},
		{
			name: "host pid escape",
			yaml: "services:\n  web:\n    image: alpine\n    pid: \"host\"\n",
			want: "pid",
		},
		{
			name: "host ipc escape",
			yaml: "services:\n  web:\n    image: alpine\n    ipc: host\n",
			want: "ipc",
		},
		{
			name: "host userns escape",
			yaml: "services:\n  web:\n    image: alpine\n    userns_mode: host\n",
			want: "userns_mode",
		},
		{
			name: "dangerous capability",
			yaml: "services:\n  web:\n    image: alpine\n    cap_add:\n      - SYS_ADMIN\n",
			want: "SYS_ADMIN",
		},
		{
			name: "inline flow dangerous capability",
			yaml: "services:\n  web:\n    image: alpine\n    cap_add: [NET_ADMIN]\n",
			want: "NET_ADMIN",
		},
		{
			name: "expanded dangerous capabilities",
			yaml: "services:\n  web:\n    image: alpine\n    cap_add:\n      - DAC_READ_SEARCH\n      - SYS_CHROOT\n      - SYS_BOOT\n      - SYS_TIME\n      - BPF\n      - PERFMON\n      - NET_RAW\n      - MKNOD\n      - MAC_ADMIN\n      - MAC_OVERRIDE\n      - LINUX_IMMUTABLE\n      - SETUID\n      - CAP_SETGID\n",
			want: "DAC_READ_SEARCH",
		},
		{
			name: "security_opt unconfined",
			yaml: "services:\n  web:\n    image: alpine\n    security_opt:\n      - seccomp:unconfined\n",
			want: "security_opt",
		},
		{
			name: "host docker socket mount",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
			want: "docker.sock",
		},
		{
			name: "path traversal mount",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      - ../../etc:/mnt/etc\n",
			want: "traversal",
		},
		{
			name: "host device passthrough",
			yaml: "services:\n  web:\n    image: alpine\n    devices:\n      - /dev/sda:/dev/sda\n",
			want: "device passthrough",
		},
		{
			name: "empty yaml",
			yaml: "   \n  ",
			want: "empty",
		},
		{
			name: "missing services block",
			yaml: "version: '3.9'\nnetworks:\n  default:\n",
			want: "at least one service",
		},
	}

	for _, tc := range rejectedCases {
		t.Run(tc.name, func(t *testing.T) {
			out := ValidateComposeYAML(tc.yaml)
			if out.Valid {
				t.Fatalf("expected %s to be rejected, but got valid=true", tc.name)
			}
			joined := strings.ToLower(strings.Join(out.Violations, " | "))
			if !strings.Contains(joined, strings.ToLower(tc.want)) {
				t.Fatalf("expected violation containing %q, got %v", tc.want, out.Violations)
			}
		})
	}

	// Verify EVERY expanded dangerous capability is individually rejected.
	for _, capName := range []string{
		"DAC_READ_SEARCH", "SYS_CHROOT", "SYS_BOOT", "SYS_TIME",
		"BPF", "PERFMON", "NET_RAW", "MKNOD", "MAC_ADMIN",
		"MAC_OVERRIDE", "LINUX_IMMUTABLE", "SETUID", "SETGID", "CAP_BPF",
	} {
		t.Run("cap_"+capName, func(t *testing.T) {
			out := ValidateComposeYAML("services:\n  web:\n    image: alpine\n    cap_add:\n      - " + capName + "\n")
			if out.Valid {
				t.Fatalf("expected capability %s to be rejected", capName)
			}
		})
	}
}

func TestValidateWorkspacePath(t *testing.T) {
	for _, valid := range []string{"", "compose", "stacks/web", "docker/prod-1"} {
		if err := ValidateWorkspacePath(valid); err != nil {
			t.Fatalf("expected workspace path %q to be valid, got %v", valid, err)
		}
	}
	for _, bad := range []string{"/etc/passwd", "../secret", "a/../../b", "~/compose", "dir\\sub", "bad\x00path"} {
		if err := ValidateWorkspacePath(bad); err == nil {
			t.Fatalf("expected workspace path %q to be rejected", bad)
		}
	}
}

func TestDockerComposeRoutesAndConcurrentState(t *testing.T) {
	a := NewDockerComposeAddon()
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

	// 1. GET /status -> 200 no-store
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("expected no-store Cache-Control, got %q", cc)
	}

	// 2. POST /stacks/validate rejects privileged YAML with 400
	badBody := `{"compose_yaml":"services:\n  pwn:\n    image: alpine\n    privileged: true\n"}`
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/stacks/validate", strings.NewReader(badBody)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for privileged YAML, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 3. POST /stacks/deploy succeeds and persists stack state
	deployPayload := map[string]any{
		"app_id":         "app-101",
		"stack_name":     "storefront",
		"workspace_path": "compose/storefront",
		"compose_yaml":   "services:\n  api:\n    image: node:22-alpine\n  cache:\n    image: valkey/valkey:8-alpine\n",
	}
	b, _ := json.Marshal(deployPayload)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/stacks/deploy", bytes.NewReader(b)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /stacks/deploy = %d, body=%s", rec.Code, rec.Body.String())
	}

	// 4. Concurrent restarts + status reads under -race
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/stacks/restart", strings.NewReader(`{"app_id":"app-101","stack_name":"storefront"}`)))
			if rr.Code != http.StatusOK {
				t.Errorf("concurrent restart failed: %d %s", rr.Code, rr.Body.String())
			}
			sr := httptest.NewRecorder()
			mux.ServeHTTP(sr, httptest.NewRequest(http.MethodGet, "/stacks?app_id=app-101", nil))
			if sr.Code != http.StatusOK {
				t.Errorf("concurrent list failed: %d %s", sr.Code, sr.Body.String())
			}
		}()
	}
	wg.Wait()

	// 5. Verify final restart count == 8 and UI slots contain expected SchemaAddonView contracts
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/stacks?app_id=app-101", nil))
	var listResp struct {
		Stacks []StackRecord `json:"stacks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode stacks: %v", err)
	}
	if len(listResp.Stacks) != 1 || listResp.Stacks[0].Restarts != 8 {
		t.Fatalf("expected 1 stack with 8 restarts, got %+v", listResp.Stacks)
	}

	slots := a.UISlots()
	if len(slots) != 2 {
		t.Fatalf("expected 2 UI slots, got %d", len(slots))
	}
	if slots[0].Slot != sdk.SlotSiteDeckTabs || slots[0].Title != "Containers" {
		t.Fatalf("unexpected first UI slot: %+v", slots[0])
	}
	if slots[1].Slot != sdk.SlotDashboardWidgets || slots[1].Title != "Container Stacks" {
		t.Fatalf("unexpected second UI slot: %+v", slots[1])
	}
}

func TestDockerComposeServeUnixLifecycle(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "hp-dc-sock-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(sockDir) }()
	sockPath := filepath.Join(sockDir, "addon.sock")

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- addonrpc.ServeUnix(ctx, sockPath, NewDockerComposeAddon())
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
