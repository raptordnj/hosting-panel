package addonrpc_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	addonv1 "github.com/hosting-panel/hosting-panel/gen/addon/v1"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type testTier2Addon struct {
	mu           sync.Mutex
	host         sdk.HostServices
	started      bool
	stopped      bool
	eventsSeen   []sdk.OutboxEvent
	compensated  bool
	panicOnRoute bool
}

func (a *testTier2Addon) Manifest() sdk.AddonManifest {
	return sdk.AddonManifest{
		ID:             "demo-ext",
		Name:           "Demo External Addon",
		Version:        "1.2.3",
		Tier:           sdk.TierOutOfProcess,
		Description:    "Test Tier-2 addon",
		Author:         "Test",
		MinCoreVersion: "1.0.0",
		Capabilities: sdk.CapabilitySpec{
			DBSchema:    "addon_demo_ext",
			Permissions: []string{"addon:demo-ext:read"},
			Routes:      []string{"GET /status", "POST /items/{id}", "GET /panic"},
			Hooks:       []string{"app.before_deploy"},
			Events:      []string{"app.deployed"},
			Workflows:   []string{"demo.provision"},
			UISlots:     []sdk.UISlotID{sdk.SlotSiteDeckTabs},
			CgroupLimits: &sdk.CgroupLimits{
				CPUQuotaPercent: 50,
				MemoryMaxMB:     256,
				TasksMax:        64,
			},
		},
	}
}

func (a *testTier2Addon) Init(_ context.Context, host sdk.HostServices) error {
	a.mu.Lock()
	a.host = host
	a.mu.Unlock()
	return nil
}

func (a *testTier2Addon) Start(_ context.Context) error {
	a.mu.Lock()
	a.started = true
	a.mu.Unlock()
	return nil
}

func (a *testTier2Addon) Stop(_ context.Context) error {
	a.mu.Lock()
	a.stopped = true
	a.started = false
	a.mu.Unlock()
	return nil
}

func (a *testTier2Addon) Health(_ context.Context) sdk.HealthStatus {
	a.mu.Lock()
	started := a.started
	a.mu.Unlock()
	if !started {
		return sdk.HealthStatus{State: sdk.HealthDegraded, Message: "not started", CheckedAt: time.Now().UTC()}
	}
	return sdk.HealthStatus{
		State:     sdk.HealthHealthy,
		Message:   "ok",
		Details:   map[string]string{"mode": "tier2"},
		CheckedAt: time.Now().UTC(),
	}
}

func (a *testTier2Addon) Routes() []sdk.RouteSpec {
	return []sdk.RouteSpec{
		{
			Method:             http.MethodGet,
			Path:               "/status",
			RequiredPermission: "addon:demo-ext:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler: func(w http.ResponseWriter, r *http.Request) {
				a.mu.Lock()
				dsn := ""
				if a.host.Config != nil {
					dsn = a.host.Config.GetString("db_dsn", "")
				}
				schema := ""
				if a.host.DBSchema != nil {
					schema = a.host.DBSchema.SchemaName
				}
				a.mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Addon-Echo", r.Header.Get(addonrpc.HeaderPrincipalUserID))
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":     true,
					"schema": schema,
					"dsn":    dsn,
					"q":      r.URL.Query().Get("filter"),
					"trace":  r.Header.Get(addonrpc.HeaderTraceID),
					"user":   r.Header.Get(addonrpc.HeaderPrincipalUserID),
					"email":  r.Header.Get(addonrpc.HeaderPrincipalEmail),
				})
			},
		},
		{
			Method:             http.MethodPost,
			Path:               "/items/{id}",
			RequiredPermission: "addon:demo-ext:read",
			CachePolicy:        sdk.NoStoreCachePolicy(),
			Handler: func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":   r.PathValue("id"),
					"body": string(body),
				})
			},
		},
		{
			Method:      http.MethodGet,
			Path:        "/panic",
			CachePolicy: sdk.NoStoreCachePolicy(),
			Handler: func(http.ResponseWriter, *http.Request) {
				panic("simulated addon route panic")
			},
		},
	}
}

func (a *testTier2Addon) SyncHooks() []sdk.SyncHookSpec {
	return []sdk.SyncHookSpec{
		{
			Name:          "app.before_deploy",
			Priority:      10,
			Timeout:       500 * time.Millisecond,
			FailurePolicy: sdk.HookFailOpen,
			Handler: func(_ context.Context, evt sdk.HookEvent) (sdk.HookResult, error) {
				mod := make(map[string]any, len(evt.Payload)+1)
				for k, v := range evt.Payload {
					mod[k] = v
				}
				mod["checked_by"] = "demo-ext"
				return sdk.HookResult{
					ModifiedPayload: mod,
					Metadata:        map[string]string{"hook": "ok"},
				}, nil
			},
		},
	}
}

func (a *testTier2Addon) AsyncEvents() []sdk.AsyncEventSpec {
	return []sdk.AsyncEventSpec{
		{
			EventName: "app.deployed",
			Group:     "demo-group",
			Handler: func(_ context.Context, evt sdk.OutboxEvent) error {
				a.mu.Lock()
				a.eventsSeen = append(a.eventsSeen, evt)
				a.mu.Unlock()
				return nil
			},
		},
	}
}

func (a *testTier2Addon) WorkflowHandlers() []sdk.WorkflowHandlerSpec {
	return []sdk.WorkflowHandlerSpec{
		{
			Name:     "provision",
			StepType: "demo.provision",
			Timeout:  2 * time.Second,
			Execute: func(_ context.Context, in sdk.WorkflowStepInput) (sdk.WorkflowStepOutput, error) {
				return sdk.WorkflowStepOutput{
					Payload: json.RawMessage(`{"provisioned":true,"wf":"` + in.WorkflowID + `"}`),
				}, nil
			},
			Compensate: func(_ context.Context, _ sdk.WorkflowStepInput) (sdk.WorkflowStepOutput, error) {
				a.mu.Lock()
				a.compensated = true
				a.mu.Unlock()
				return sdk.WorkflowStepOutput{Payload: json.RawMessage(`{"rolled_back":true}`)}, nil
			},
		},
	}
}

func (a *testTier2Addon) UISlots() []sdk.UISlotContribution {
	return []sdk.UISlotContribution{
		{
			ID:                 "demo-tab",
			Slot:               sdk.SlotSiteDeckTabs,
			Title:              "Demo Tab",
			Icon:               "box",
			Order:              42,
			RequiredPermission: "addon:demo-ext:read",
			Schema: map[string]any{
				"kind":  "panel",
				"title": "Demo Panel",
			},
		},
	}
}

func (a *testTier2Addon) Migrations() []sdk.MigrationSpec {
	return []sdk.MigrationSpec{
		{Version: "0001_init", SQL: "CREATE TABLE demo_items (id TEXT PRIMARY KEY);"},
	}
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "hp-rpc-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func dialUnix(t *testing.T, sockPath string) addonv1.AddonServiceClient {
	t.Helper()
	conn, err := grpc.NewClient(
		"passthrough:///unix",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		}),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return addonv1.NewAddonServiceClient(conn)
}

func TestServeUnixAllRPCsAndSocketSecurity(t *testing.T) {
	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "demo.sock")

	// Pre-create a stale Unix socket file to verify safe cleanup on ServeUnix startup.
	staleLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("create stale socket: %v", err)
	}
	_ = staleLn.Close()
	// Re-create a stale socket path manually if Close removed it.
	if _, statErr := os.Lstat(sockPath); os.IsNotExist(statErr) {
		ln2, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("listen stale2: %v", err)
		}
		if f, ok := ln2.(*net.UnixListener); ok {
			f.SetUnlinkOnClose(false)
		}
		_ = ln2.Close()
	}

	addon := &testTier2Addon{}
	srvCtx, cancelSrv := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- addonrpc.ServeUnix(srvCtx, sockPath, addon)
	}()

	// Wait until socket is created and verify 0600 mode.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		info, err := os.Lstat(sockPath)
		if err == nil && info.Mode()&os.ModeSocket != 0 && info.Mode().Perm() == 0o600 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	info, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("socket not created: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %o, want 0600", info.Mode().Perm())
	}

	client := dialUnix(t, sockPath)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. GetManifest
	manResp, err := client.GetManifest(ctx, &addonv1.GetManifestRequest{})
	if err != nil {
		t.Fatalf("GetManifest: %v", err)
	}
	decoded, err := addonrpc.ManifestFromProto(manResp)
	if err != nil {
		t.Fatalf("ManifestFromProto: %v", err)
	}
	if decoded.Manifest.ID != "demo-ext" || decoded.Manifest.Version != "1.2.3" || len(decoded.Routes) != 3 || len(decoded.Migrations) != 1 {
		t.Fatalf("unexpected decoded manifest payload: %+v", decoded)
	}

	// 2. Init + Start + Health
	initResp, err := client.Init(ctx, &addonv1.InitRequest{
		AddonId:  "demo-ext",
		DbSchema: "addon_demo_ext",
		DbDsn:    "postgres://addon_role_demo_ext:secret@127.0.0.1:5432/postgres",
		Config:   map[string]string{"env": "test"},
	})
	if err != nil || !initResp.GetOk() {
		t.Fatalf("Init: resp=%+v err=%v", initResp, err)
	}
	if _, err := client.Start(ctx, &addonv1.StartRequest{}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	healthResp, err := client.Health(ctx, &addonv1.HealthRequest{})
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	h := addonrpc.HealthFromProto(healthResp)
	if h.State != sdk.HealthHealthy || h.Details["mode"] != "tier2" {
		t.Fatalf("unexpected health: %+v", h)
	}

	// 3. HandleHTTP (GET with query/headers, POST with path param + body, and panic isolation)
	getResp, err := client.HandleHTTP(ctx, &addonv1.HTTPRequest{
		Method:          http.MethodGet,
		Path:            "/status",
		RawQuery:        "filter=active",
		PrincipalUserId: "u-123",
		TraceId:         "trace-abc",
	})
	if err != nil {
		t.Fatalf("HandleHTTP GET /status: %v", err)
	}
	if getResp.GetStatusCode() != http.StatusOK {
		t.Fatalf("status=%d body=%s", getResp.GetStatusCode(), string(getResp.GetBody()))
	}
	hdrs := addonrpc.HTTPHeadersFromProto(getResp.GetHeaders())
	if hdrs.Get("X-Addon-Echo") != "u-123" {
		t.Fatalf("X-Addon-Echo=%q want u-123", hdrs.Get("X-Addon-Echo"))
	}
	var statusBody map[string]any
	if err := json.Unmarshal(getResp.GetBody(), &statusBody); err != nil {
		t.Fatalf("unmarshal status body: %v", err)
	}
	if statusBody["schema"] != "addon_demo_ext" || statusBody["q"] != "active" || statusBody["trace"] != "trace-abc" {
		t.Fatalf("unexpected status body: %+v", statusBody)
	}

	postResp, err := client.HandleHTTP(ctx, &addonv1.HTTPRequest{
		Method: http.MethodPost,
		Path:   "/items/stk-42",
		Body:   []byte(`{"name":"web"}`),
	})
	if err != nil {
		t.Fatalf("HandleHTTP POST /items/stk-42: %v", err)
	}
	if postResp.GetStatusCode() != http.StatusCreated || !strings.Contains(string(postResp.GetBody()), `"id":"stk-42"`) {
		t.Fatalf("unexpected POST response: code=%d body=%s", postResp.GetStatusCode(), string(postResp.GetBody()))
	}

	_, err = client.HandleHTTP(ctx, &addonv1.HTTPRequest{Method: http.MethodGet, Path: "/panic"})
	if status.Code(err) != codes.Internal {
		t.Fatalf("expected codes.Internal on handler panic, got %v", err)
	}

	// 4. InvokeSyncHook
	hookReq, err := addonrpc.HookEventToProto(sdk.HookEvent{
		Name:      "app.before_deploy",
		AddonID:   "demo-ext",
		Payload:   map[string]any{"app": "blog"},
		Timestamp: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("HookEventToProto: %v", err)
	}
	hookResp, err := client.InvokeSyncHook(ctx, hookReq)
	if err != nil {
		t.Fatalf("InvokeSyncHook: %v", err)
	}
	hookRes, err := addonrpc.HookResultFromProto(hookResp)
	if err != nil {
		t.Fatalf("HookResultFromProto: %v", err)
	}
	if hookRes.ModifiedPayload["checked_by"] != "demo-ext" || hookRes.Metadata["hook"] != "ok" {
		t.Fatalf("unexpected hook result: %+v", hookRes)
	}

	// 5. HandleEvent
	if _, err := client.HandleEvent(ctx, addonrpc.EventToProto(sdk.OutboxEvent{
		EventName:   "app.deployed",
		AggregateID: "app-1",
		PayloadJSON: json.RawMessage(`{"rev":1}`),
	})); err != nil {
		t.Fatalf("HandleEvent: %v", err)
	}
	addon.mu.Lock()
	seenEvents := len(addon.eventsSeen)
	addon.mu.Unlock()
	if seenEvents != 1 {
		t.Fatalf("eventsSeen=%d want 1", seenEvents)
	}

	// 6. ExecuteWorkflow (execute + compensate)
	wfResp, err := client.ExecuteWorkflow(ctx, addonrpc.WorkflowInputToProto("demo.provision", sdk.WorkflowStepInput{
		WorkflowID: "wf-99",
		StepName:   "provision",
		Payload:    json.RawMessage(`{}`),
	}, false))
	if err != nil || !strings.Contains(string(wfResp.GetPayloadJson()), `"wf":"wf-99"`) {
		t.Fatalf("ExecuteWorkflow: resp=%+v err=%v", wfResp, err)
	}
	compResp, err := client.ExecuteWorkflow(ctx, addonrpc.WorkflowInputToProto("demo.provision", sdk.WorkflowStepInput{
		WorkflowID: "wf-99",
		StepName:   "provision",
	}, true))
	if err != nil || !strings.Contains(string(compResp.GetPayloadJson()), `"rolled_back":true`) {
		t.Fatalf("ExecuteWorkflow compensate: resp=%+v err=%v", compResp, err)
	}

	// 7. GetUISlots
	slotsResp, err := client.GetUISlots(ctx, &addonv1.GetUISlotsRequest{})
	if err != nil {
		t.Fatalf("GetUISlots: %v", err)
	}
	slots, err := addonrpc.UISlotsFromProto(slotsResp)
	if err != nil || len(slots) != 1 || slots[0].ID != "demo-tab" {
		t.Fatalf("unexpected UI slots: %+v err=%v", slots, err)
	}

	// 8. Stop & graceful shutdown removes socket cleanly.
	if _, err := client.Stop(ctx, &addonv1.StopRequest{}); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	cancelSrv()
	select {
	case serveErr := <-errCh:
		if serveErr != nil {
			t.Fatalf("ServeUnix returned error: %v", serveErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeUnix did not shut down within 5s")
	}
	if _, statErr := os.Lstat(sockPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected socket to be removed after shutdown, statErr=%v", statErr)
	}
}

func TestServeUnixRefusesToOverwriteRegularFile(t *testing.T) {
	dir := shortTempDir(t)
	regularFile := filepath.Join(dir, "not-a-socket")
	if err := os.WriteFile(regularFile, []byte("precious"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	err := addonrpc.ServeUnix(context.Background(), regularFile, &testTier2Addon{})
	if err == nil || !strings.Contains(err.Error(), "non-socket") {
		t.Fatalf("expected refusal to overwrite regular file, got %v", err)
	}
	data, _ := os.ReadFile(regularFile)
	if string(data) != "precious" {
		t.Fatalf("regular file was modified!")
	}
}

func TestServeUnixAtomic0600AndPrincipalHeaderAntiSpoofing(t *testing.T) {
	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "atomic.sock")

	// Continuously observe sockPath from the moment ServeUnix starts to verify it is
	// NEVER visible with non-0600 permissions (eliminating Listen -> Chmod race).
	stopObserve := make(chan struct{})
	badPermCh := make(chan os.FileMode, 1)
	go func() {
		for {
			select {
			case <-stopObserve:
				return
			default:
				if info, err := os.Lstat(sockPath); err == nil {
					if perm := info.Mode().Perm(); perm != 0o600 {
						select {
						case badPermCh <- perm:
						default:
						}
						return
					}
				}
				time.Sleep(time.Millisecond)
			}
		}
	}()

	srvCtx, cancelSrv := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- addonrpc.ServeUnix(srvCtx, sockPath, &testTier2Addon{})
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if info, err := os.Lstat(sockPath); err == nil && info.Mode()&os.ModeSocket != 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(stopObserve)

	select {
	case perm := <-badPermCh:
		t.Fatalf("socket observed with insecure mode %04o before atomic 0600 publish", perm)
	default:
	}

	client := dialUnix(t, sockPath)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Send forged X-Panel-User-ID & X-Panel-User-Email in raw headers while PrincipalEmail is empty
	// (simulating API token authentication without email).
	resp, err := client.HandleHTTP(ctx, &addonv1.HTTPRequest{
		Method: http.MethodGet,
		Path:   "/status",
		Headers: []*addonv1.HeaderValues{
			{Key: addonrpc.HeaderPrincipalUserID, Values: []string{"spoofed-root"}},
			{Key: addonrpc.HeaderPrincipalEmail, Values: []string{"spoofed@evil.test"}},
		},
		PrincipalUserId: "real-token-user",
		PrincipalEmail:  "",
	})
	if err != nil {
		t.Fatalf("HandleHTTP: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(resp.GetBody(), &payload); err != nil {
		t.Fatalf("unmarshal body: %v", err)
	}
	if payload["user"] != "real-token-user" {
		t.Fatalf("expected user=real-token-user, got %v", payload["user"])
	}
	if payload["email"] != "" {
		t.Fatalf("forged X-Panel-User-Email was NOT stripped: got %q", payload["email"])
	}

	cancelSrv()
	if err := <-errCh; err != nil {
		t.Fatalf("ServeUnix exit error: %v", err)
	}
}
