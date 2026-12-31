package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	addonrpc "github.com/hosting-panel/hosting-panel/internal/core/addons/rpc"
	"github.com/hosting-panel/hosting-panel/internal/core/fleet"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/modules/security"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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

type recordingRemoveNginxClient struct {
	agentv1.NodeAgentServiceClient
	appIDs []string
}

func (c *recordingRemoveNginxClient) RemoveNginxSite(_ context.Context, req *agentv1.RemoveNginxSiteRequest, _ ...grpc.CallOption) (*agentv1.RemoveNginxSiteResponse, error) {
	c.appIDs = append(c.appIDs, req.GetAppId())
	return &agentv1.RemoveNginxSiteResponse{Removed: true}, nil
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

	client := &recordingRemoveNginxClient{}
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

	// Valid appID delegates cleanly to RemoveNginxSite RPC on node-agent.
	if err := adapter.RemoveAppVhost(ctx, "node-1", "app_deadbeef"); err != nil {
		t.Fatalf("RemoveAppVhost valid: %v", err)
	}
	want := []string{"app_deadbeef"}
	if !reflect.DeepEqual(client.appIDs, want) {
		t.Fatalf("unexpected RemoveNginxSite appIDs: got %v, want %v", client.appIDs, want)
	}
}

type stubAgentAddonServer struct {
	agentv1.UnimplementedAgentAddonServiceServer
	label string
}

func (s *stubAgentAddonServer) InvokeAddonOp(_ context.Context, req *agentv1.InvokeAddonOpRequest) (*agentv1.InvokeAddonOpResponse, error) {
	return &agentv1.InvokeAddonOpResponse{
		AddonId:     req.GetAddonId(),
		OpName:      req.GetOpName(),
		Payload:     []byte(`{"target":"` + s.label + `","op":"` + req.GetOpName() + `"}`),
		ContentType: "application/json",
		Metadata:    map[string]string{"label": s.label, "content_type": req.GetContentType()},
	}, nil
}

func (s *stubAgentAddonServer) StreamAddonOp(req *agentv1.InvokeAddonOpRequest, stream grpc.ServerStreamingServer[agentv1.StreamAddonOpChunk]) error {
	chunks := []*agentv1.StreamAddonOpChunk{
		{
			AddonId:  req.GetAddonId(),
			OpName:   req.GetOpName(),
			Sequence: 1,
			Data:     []byte("stdout from " + s.label + "\n"),
			Metadata: map[string]string{"stream": "stdout"},
		},
		{
			AddonId:  req.GetAddonId(),
			OpName:   req.GetOpName(),
			Sequence: 2,
			Data:     []byte("stderr line\n"),
			Metadata: map[string]string{"stream": "stderr"},
		},
		{
			AddonId:  req.GetAddonId(),
			OpName:   req.GetOpName(),
			Sequence: 3,
			Done:     true,
		},
	}
	for _, ch := range chunks {
		if err := stream.Send(ch); err != nil {
			return err
		}
	}
	return nil
}

func startStubAgentAddonUnix(t *testing.T, label string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "hp-ag-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := grpc.NewServer()
	agentv1.RegisterAgentAddonServiceServer(srv, &stubAgentAddonServer{label: label})
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = ln.Close()
	})
	return sockPath
}

func TestAddonAgentOpInvokerAndNodeListerAdapters(t *testing.T) {
	ctx := context.Background()
	localSock := startStubAgentAddonUnix(t, "local-agent")
	remoteSock := startStubAgentAddonUnix(t, "enrolled-node-1")

	nodesRepo := nodes.NewMemoryRepository()
	if err := nodesRepo.CreateNode(ctx, nodes.NodeInfo{
		ID:      "node_enrolled_1",
		Name:    "worker-01",
		Address: "unix://" + remoteSock,
		Role:    nodes.RoleBoth,
		Status:  nodes.StatusOnline,
		OSInfo: nodes.OSInfo{
			Hostname:     "worker-01.internal",
			OSPrettyName: "Debian GNU/Linux 13 (trixie)",
			Arch:         "amd64",
		},
	}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	ca, err := nodes.GenerateCA(nodes.CAConfig{CommonName: "Test CA"})
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	nodesSvc, err := nodes.NewService(nodesRepo, allowAllNodesAuthz{}, ca)
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}

	directDialer, err := fleet.NewGRPCDirectDialer(fleet.GRPCDirectDialerConfig{})
	if err != nil {
		t.Fatalf("NewGRPCDirectDialer: %v", err)
	}
	fleetDialer := fleet.NewFleetDialer(fleet.FleetDialerConfig{
		Direct:       directDialer,
		PreferDirect: true,
	})

	invoker := newAddonAgentOpInvokerAdapter(localSock, nil, nil)
	invoker.Bind(nodesSvc, fleetDialer)

	// 1. Empty and "local" node IDs dial AGENT_SOCKET_PATH.
	for _, targetNode := range []string{"", "local"} {
		res, err := invoker.InvokeAddonOp(ctx, targetNode, "docker-apps", "docker.detect", []byte(`{}`), nil)
		if err != nil {
			t.Fatalf("InvokeAddonOp(%q): %v", targetNode, err)
		}
		if string(res.Payload) != `{"target":"local-agent","op":"docker.detect"}` {
			t.Fatalf("InvokeAddonOp(%q) payload=%s", targetNode, string(res.Payload))
		}
		if res.Metadata["content_type"] != "application/json" {
			t.Fatalf("expected default content_type=application/json, got %v", res.Metadata)
		}
	}

	// 2. Enrolled node ID dials enrolled node address via AgentAddonServiceClient.
	res, err := invoker.InvokeAddonOp(ctx, "node_enrolled_1", "docker-apps", "docker.stats", []byte(`{}`), nil)
	if err != nil {
		t.Fatalf("InvokeAddonOp enrolled: %v", err)
	}
	if string(res.Payload) != `{"target":"enrolled-node-1","op":"docker.stats"}` {
		t.Fatalf("unexpected enrolled payload: %s", string(res.Payload))
	}

	// 3. Unknown node returns codes.NotFound.
	if _, err := invoker.InvokeAddonOp(ctx, "node_missing", "docker-apps", "docker.detect", []byte(`{}`), nil); status.Code(err) != codes.NotFound {
		t.Fatalf("expected codes.NotFound for unknown node, got %v", err)
	}

	// 4. Streaming StreamAddonOp forwards stdout/stderr/status+EOF chunks cleanly.
	var chunks []addonrpc.AgentOpChunk
	err = invoker.StreamAddonOp(ctx, "local", "docker-apps", "docker.logs", []byte(`{"tail":10}`), nil, func(ch addonrpc.AgentOpChunk) error {
		chunks = append(chunks, ch)
		return nil
	})
	if err != nil {
		t.Fatalf("StreamAddonOp: %v", err)
	}
	if len(chunks) != 3 ||
		string(chunks[0].Data) != "stdout from local-agent\n" || chunks[0].Stream != "stdout" ||
		chunks[1].Stream != "stderr" ||
		chunks[2].Stream != "status" || !chunks[2].EOF {
		t.Fatalf("unexpected streamed chunks: %+v", chunks)
	}

	// 5. NodeLister lists enrolled nodes AND appends implicit "local" node when AGENT_SOCKET_PATH is not yet enrolled.
	lister := newAddonNodeListerAdapter(localSock, nil)
	lister.Bind(nodesSvc)

	listed, err := lister.ListBrokerNodes(ctx)
	if err != nil {
		t.Fatalf("ListBrokerNodes: %v", err)
	}
	if len(listed) != 2 {
		t.Fatalf("expected 2 broker nodes (1 enrolled + 1 implicit local), got %+v", listed)
	}
	if listed[0].ID != "node_enrolled_1" || listed[0].Hostname != "worker-01.internal" || listed[0].OSInfo != "Debian GNU/Linux 13 (trixie) (amd64)" {
		t.Fatalf("unexpected enrolled node entry: %+v", listed[0])
	}
	if listed[1].ID != "local" || !listed[1].IsLocal || listed[1].Status != string(nodes.StatusOnline) || listed[1].Address != "unix://"+localSock {
		t.Fatalf("unexpected implicit local node entry: %+v", listed[1])
	}

	// 6. Once local socket is enrolled in nodes_inventory, NodeLister does NOT duplicate it.
	if err := nodesRepo.CreateNode(ctx, nodes.NodeInfo{
		ID:      "node_local_enrolled",
		Name:    "panel-local",
		Address: "unix://" + localSock,
		Role:    nodes.RoleBoth,
		Status:  nodes.StatusOnline,
	}); err != nil {
		t.Fatalf("CreateNode local: %v", err)
	}
	listed2, err := lister.ListBrokerNodes(ctx)
	if err != nil {
		t.Fatalf("ListBrokerNodes after local enroll: %v", err)
	}
	if len(listed2) != 2 {
		t.Fatalf("expected no duplicate local node after enrollment, got %+v", listed2)
	}

	// 7. securityNodeAgentAdapter maps unknown nodeId to security.ErrNotFound (404), never ErrUnavailable (503).
	secAgent := newSecurityNodeAgentAdapter(nodesSvc, &stubAgentDialer{})
	if _, err := secAgent.ListHostServices(ctx, "node_missing_404", &agentv1.ListHostServicesRequest{}); !errors.Is(err, security.ErrNotFound) {
		t.Fatalf("expected security.ErrNotFound for missing node, got %v", err)
	}
}
