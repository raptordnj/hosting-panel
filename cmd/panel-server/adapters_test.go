package main

import (
	"context"
	"errors"
	"reflect"
	"testing"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	"google.golang.org/grpc"
)

func TestBackupsAppScopeLookupAdapterLeavesAppDirEmpty(t *testing.T) {
	store := applications.NewMemoryStore()
	app := applications.AppSpec{
		ID:           "app_backup_scope",
		Name:         "Backup Scope App",
		Slug:         "backup-scope-app",
		ZoneID:       "zone-1",
		TargetNodeID: "node-1",
		ProviderID:   "go",
		Status:       applications.AppStatusActive,
	}
	if err := store.CreateApp(context.Background(), app); err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	adapter := newBackupsAppScopeLookupAdapter(store, nil)
	scope, err := adapter.GetAppScope(context.Background(), app.ID)
	if err != nil {
		t.Fatalf("GetAppScope: %v", err)
	}
	if scope.AppDir != "" {
		t.Fatalf("GetAppScope().AppDir = %q, want empty string so node-agent resolves AppsRoot", scope.AppDir)
	}
	if scope.AppID != app.ID || scope.NodeID != app.TargetNodeID || scope.ZoneID != app.ZoneID {
		t.Fatalf("unexpected scope metadata: %+v", scope)
	}
}

type stubReleaseReader struct {
	recs map[string]orchestrator.ReleaseRecord
	err  error
}

func (s stubReleaseReader) GetActiveRelease(_ context.Context, appID string) (orchestrator.ReleaseRecord, bool, error) {
	if s.err != nil {
		return orchestrator.ReleaseRecord{}, false, s.err
	}
	rec, ok := s.recs[appID]
	return rec, ok, nil
}

func TestObsActiveReleaseLookupAdapter(t *testing.T) {
	ctx := context.Background()
	adapter := newObsActiveReleaseLookupAdapter(stubReleaseReader{
		recs: map[string]orchestrator.ReleaseRecord{
			"app_1": {AppID: "app_1", ReleaseID: "rel_99"},
		},
	})
	relID, ok, err := adapter.GetActiveReleaseID(ctx, "app_1")
	if err != nil || !ok || relID != "rel_99" {
		t.Fatalf("GetActiveReleaseID(app_1) = (%q, %v, %v), want (\"rel_99\", true, nil)", relID, ok, err)
	}
	relID, ok, err = adapter.GetActiveReleaseID(ctx, "app_missing")
	if err != nil || ok || relID != "" {
		t.Fatalf("GetActiveReleaseID(app_missing) = (%q, %v, %v), want (\"\", false, nil)", relID, ok, err)
	}
}

type allowAllNodesAuthz struct{}

func (allowAllNodesAuthz) HasPermission(context.Context, string, string) (bool, error) {
	return true, nil
}

type recordingRuntimeCmdClient struct {
	agentv1.NodeAgentServiceClient
	cmds [][]string
}

func (c *recordingRuntimeCmdClient) RunHostRuntimeCommand(_ context.Context, req *agentv1.RunHostRuntimeCommandRequest, _ ...grpc.CallOption) (*agentv1.RunHostRuntimeCommandResponse, error) {
	cp := append([]string(nil), req.GetCommand()...)
	c.cmds = append(c.cmds, cp)
	return &agentv1.RunHostRuntimeCommandResponse{ExitCode: 0}, nil
}

type stubAgentDialer struct {
	client agentv1.NodeAgentServiceClient
	calls  int
}

func (d *stubAgentDialer) Dial(_ context.Context, _ nodes.NodeInfo) (agentv1.NodeAgentServiceClient, func() error, error) {
	d.calls++
	return d.client, func() error { return nil }, nil
}

func TestAppNginxDecommissionerAdapter(t *testing.T) {
	ctx := context.Background()
	nodesRepo := nodes.NewMemoryRepository()
	if err := nodesRepo.CreateNode(ctx, nodes.NodeInfo{
		ID:      "node-1",
		Name:    "node-1",
		Address: "unix:///run/hosting-panel/agent.sock",
		Role:    nodes.RoleBoth,
		Status:  nodes.StatusOnline,
	}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	ca, err := nodes.GenerateCA(nodes.CAConfig{})
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	nodesSvc, err := nodes.NewService(nodesRepo, allowAllNodesAuthz{}, ca)
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}

	client := &recordingRuntimeCmdClient{}
	dialer := &stubAgentDialer{client: client}
	adapter := newAppNginxDecommissionerAdapter(nodesSvc, dialer)

	// Invalid / traversal appID must fail closed without dialing node-agent.
	for _, bad := range []string{"", "../etc/nginx", "app;rm", "APP_UPPER"} {
		if err := adapter.RemoveAppVhost(ctx, "node-1", bad); !errors.Is(err, applications.ErrInvalidInput) {
			t.Fatalf("RemoveAppVhost(%q) = %v, want ErrInvalidInput", bad, err)
		}
	}
	if dialer.calls != 0 {
		t.Fatalf("expected 0 dial calls for invalid app IDs, got %d", dialer.calls)
	}

	// Valid appID removes managed vhost, validates with nginx -t, and reloads.
	if err := adapter.RemoveAppVhost(ctx, "node-1", "app_deadbeef"); err != nil {
		t.Fatalf("RemoveAppVhost valid: %v", err)
	}
	want := [][]string{
		{"rm", "-f", "--", "/etc/nginx/conf.d/platform-managed/app_deadbeef.conf"},
		{"nginx", "-t"},
		{"nginx", "-s", "reload"},
	}
	if !reflect.DeepEqual(client.cmds, want) {
		t.Fatalf("unexpected cleanup commands:\ngot:  %v\nwant: %v", client.cmds, want)
	}
}
