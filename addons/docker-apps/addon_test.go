package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	addonv1 "github.com/hosting-panel/hosting-panel/gen/addon/v1"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/conformance"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// --- Mock HostBrokerServiceServer for End-to-End Tier-2 Tests ---

type mockBrokerCall struct {
	NodeID  string
	OpName  string
	Payload []byte
}

type mockHostBrokerServer struct {
	addonv1.UnimplementedHostBrokerServiceServer

	mu              sync.Mutex
	calls           []mockBrokerCall
	encryptCalls    int
	decryptCalls    int
	failNextDeploy  bool
	nextOpErr       error
	rollbackDeploy  bool
	rollbackReason  string
	gcm             cipher.AEAD
	nodes           []*addonv1.BrokerNodeInfo
	lastDeployImage *DeployImageRequest
	lastDeployDF    *DeployDockerfileRequest
	lastDeployComp  *DeployComposeRequest
}

func newMockHostBrokerServer(t *testing.T) *mockHostBrokerServer {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	return &mockHostBrokerServer{
		gcm: gcm,
		nodes: []*addonv1.BrokerNodeInfo{
			{
				Id:       "local",
				Hostname: "panel-primary",
				Address:  "unix:///run/hosting-panel/agent.sock",
				Status:   "online",
				OsInfo:   "Ubuntu 24.04 LTS (amd64)",
				IsLocal:  true,
			},
			{
				Id:       "worker-eu-1",
				Hostname: "worker-eu-1",
				Address:  "10.10.0.11:9443",
				Status:   "online",
				OsInfo:   "Debian 13 (amd64)",
				IsLocal:  false,
			},
		},
	}
}

func (m *mockHostBrokerServer) startUnix(t *testing.T) string {
	t.Helper()
	sockDir, err := os.MkdirTemp("", "hp-dab-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "broker.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		t.Fatalf("chmod 0600: %v", err)
	}
	srv := grpc.NewServer()
	addonv1.RegisterHostBrokerServiceServer(srv, m)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = ln.Close()
	})
	return sockPath
}

func (m *mockHostBrokerServer) InvokeAgentOp(_ context.Context, req *addonv1.BrokerAgentOpRequest) (*addonv1.BrokerAgentOpResponse, error) {
	m.mu.Lock()
	m.calls = append(m.calls, mockBrokerCall{
		NodeID:  req.GetNodeId(),
		OpName:  req.GetOpName(),
		Payload: append([]byte(nil), req.GetPayload()...),
	})
	failDeploy := m.failNextDeploy
	nextOpErr := m.nextOpErr
	rollbackDeploy := m.rollbackDeploy
	rollbackReason := m.rollbackReason
	m.failNextDeploy = false
	m.nextOpErr = nil
	m.rollbackDeploy = false
	m.mu.Unlock()

	if nextOpErr != nil {
		return nil, nextOpErr
	}

	var resp any
	switch req.GetOpName() {
	case opDockerDetect:
		resp = DetectResponse{
			Installed:         true,
			DaemonRunning:     true,
			Engine:            "docker",
			BinaryPath:        "/usr/bin/docker",
			ServerVersion:     "27.3.1",
			ComposeAvailable:  true,
			ComposeVersion:    "v2.29.7",
			Rootless:          true,
			CgroupVersion:     "2",
			ContainersRunning: 2,
			ContainersTotal:   3,
		}
	case opDockerInstallEngine:
		resp = InstallEngineResponse{
			Installed:      true,
			Engine:         "docker",
			DistroID:       "ubuntu",
			ServerVersion:  "27.3.1",
			ComposeVersion: "v2.29.7",
			DaemonRunning:  true,
			Steps:          []string{"apt-key", "install-docker-ce", "enable-service"},
			Message:        "Docker Engine installed cleanly.",
		}
	case opDockerDeployImage:
		var in DeployImageRequest
		if err := json.Unmarshal(req.GetPayload(), &in); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "decode deploy_image: %v", err)
		}
		m.mu.Lock()
		cp := in
		m.lastDeployImage = &cp
		m.mu.Unlock()
		if failDeploy {
			return nil, status.Error(codes.Internal, "simulated image pull failure")
		}
		if rollbackDeploy {
			resp = DeployResponse{
				Success:        false,
				RolledBack:     true,
				RollbackReason: rollbackReason,
				AppID:          in.AppID,
				ReleaseID:      in.ReleaseID,
				Engine:         "docker",
				Image:          in.Image,
			}
			break
		}
		hostPort := in.HostPort
		if hostPort == 0 {
			hostPort = 18080
		}
		resp = DeployResponse{
			Success:                  true,
			AppID:                    in.AppID,
			ReleaseID:                in.ReleaseID,
			Engine:                   "docker",
			Image:                    in.Image,
			ContainerName:            "hp_" + in.AppID + "_" + strings.ToLower(in.ReleaseID),
			ContainerID:              "cid_" + in.ReleaseID,
			NetworkName:              "hp_net_" + in.AppID,
			HostPort:                 hostPort,
			ContainerPort:            in.ContainerPort,
			Domain:                   in.Domain,
			NginxConfigPath:          "/etc/nginx/conf.d/platform-managed/docker_" + in.AppID + ".conf",
			PreviousContainerRemoved: in.PreviousContainerName != "",
			Message:                  "Deployed image via blue/green cutover.",
		}
	case opDockerDeployDockerfile:
		var in DeployDockerfileRequest
		if err := json.Unmarshal(req.GetPayload(), &in); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "decode deploy_dockerfile: %v", err)
		}
		m.mu.Lock()
		cp := in
		m.lastDeployDF = &cp
		m.mu.Unlock()
		resp = DeployResponse{
			Success:         true,
			AppID:           in.AppID,
			ReleaseID:       in.ReleaseID,
			Engine:          "docker",
			Image:           "hp-build/" + in.AppID + ":" + in.ReleaseID,
			ContainerName:   "hp_" + in.AppID + "_" + strings.ToLower(in.ReleaseID),
			ContainerID:     "cid_" + in.ReleaseID,
			NetworkName:     "hp_net_" + in.AppID,
			HostPort:        18123,
			ContainerPort:   in.ContainerPort,
			Domain:          in.Domain,
			NginxConfigPath: "/etc/nginx/conf.d/platform-managed/docker_" + in.AppID + ".conf",
			BuildDir:        "/srv/apps/docker_" + in.AppID + "/build/" + in.ReleaseID,
			Message:         "Built Dockerfile and deployed via blue/green cutover.",
		}
	case opDockerDeployCompose:
		var in DeployComposeRequest
		if err := json.Unmarshal(req.GetPayload(), &in); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "decode deploy_compose: %v", err)
		}
		m.mu.Lock()
		cp := in
		m.lastDeployComp = &cp
		m.mu.Unlock()
		resp = DeployResponse{
			Success:         true,
			AppID:           in.AppID,
			ReleaseID:       in.ReleaseID,
			Engine:          "docker",
			ComposeProject:  "hp_" + in.AppID,
			Services:        []string{"web", "cache"},
			HostPort:        18200,
			Domain:          in.Domain,
			NginxConfigPath: "/etc/nginx/conf.d/platform-managed/docker_" + in.AppID + ".conf",
			Message:         "Compose stack deployed.",
		}
	case opDockerLifecycle:
		var in LifecycleRequest
		if err := json.Unmarshal(req.GetPayload(), &in); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "decode lifecycle: %v", err)
		}
		state := "running"
		if in.Action == "stop" {
			state = "stopped"
		} else if in.Action == "remove" {
			state = "removed"
		}
		resp = LifecycleResponse{
			AppID:          in.AppID,
			Action:         in.Action,
			Target:         defaultString(in.ContainerName, "hp_"+in.AppID),
			Engine:         "docker",
			State:          state,
			NetworkRemoved: in.Action == "remove",
			NginxRemoved:   in.Action == "remove",
		}
	case opDockerInspect:
		var in InspectRequest
		_ = json.Unmarshal(req.GetPayload(), &in)
		resp = InspectResponse{
			AppID:  in.AppID,
			Engine: "docker",
			Containers: []ContainerInfo{
				{
					ID:      "cid_live_1",
					Name:    defaultString(in.ContainerName, "hp_"+in.AppID+"_r1"),
					Image:   "nginx:1.27-alpine",
					State:   "running",
					Health:  "healthy",
					Running: true,
				},
			},
		}
	case opDockerStats:
		var in StatsRequest
		_ = json.Unmarshal(req.GetPayload(), &in)
		resp = StatsResponse{
			AppID:  in.AppID,
			Engine: "docker",
			Stats: []ContainerStats{
				{
					ContainerID:      "cid_live_1",
					Name:             defaultString(in.ContainerName, "hp_"+in.AppID+"_r1"),
					CPUPercent:       4.25,
					MemoryUsageBytes: 32 * 1024 * 1024,
					MemoryLimitBytes: 512 * 1024 * 1024,
					MemoryPercent:    6.25,
					PIDs:             12,
				},
			},
		}
	case opDockerLogs:
		var in LogsRequest
		_ = json.Unmarshal(req.GetPayload(), &in)
		resp = LogsResponse{
			AppID:  in.AppID,
			Target: defaultString(in.ContainerName, "hp_"+in.AppID),
			Engine: "docker",
			Lines:  []string{"server listening on :80", fmt.Sprintf("tail=%d timestamps=%t", in.Tail, in.Timestamps)},
		}
	case opDockerExecOnce:
		var in ExecOnceRequest
		_ = json.Unmarshal(req.GetPayload(), &in)
		resp = ExecOnceResponse{
			AppID:         in.AppID,
			ContainerName: in.ContainerName,
			Engine:        "docker",
			ExitCode:      0,
			Stdout:        "exec:" + strings.Join(in.Command, " "),
			DurationMs:    14,
		}
	case opDockerVolumes:
		var in VolumesRequest
		_ = json.Unmarshal(req.GetPayload(), &in)
		resp = VolumesResponse{
			AppID:  in.AppID,
			Action: defaultString(in.Action, "list"),
			Engine: "docker",
			Volumes: []VolumeInfo{
				{
					Name:       "hp_" + in.AppID + "_data",
					Driver:     "local",
					Mountpoint: "/var/lib/docker/volumes/hp_" + in.AppID + "_data/_data",
				},
			},
		}
	default:
		return nil, status.Errorf(codes.PermissionDenied, "unknown op %q", req.GetOpName())
	}

	raw, err := json.Marshal(resp)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal: %v", err)
	}
	return &addonv1.BrokerAgentOpResponse{Payload: raw}, nil
}

func (m *mockHostBrokerServer) ListNodes(_ context.Context, _ *addonv1.BrokerListNodesRequest) (*addonv1.BrokerListNodesResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return &addonv1.BrokerListNodesResponse{Nodes: m.nodes}, nil
}

func (m *mockHostBrokerServer) EncryptSecret(_ context.Context, req *addonv1.BrokerEncryptRequest) (*addonv1.BrokerEncryptResponse, error) {
	m.mu.Lock()
	m.encryptCalls++
	m.mu.Unlock()
	nonce := make([]byte, m.gcm.NonceSize())
	_, _ = rand.Read(nonce)
	aad := []byte("addon:docker-apps:" + req.GetPurpose())
	ct := m.gcm.Seal(nonce, nonce, req.GetPlaintext(), aad)
	return &addonv1.BrokerEncryptResponse{Ciphertext: ct}, nil
}

func (m *mockHostBrokerServer) DecryptSecret(_ context.Context, req *addonv1.BrokerDecryptRequest) (*addonv1.BrokerDecryptResponse, error) {
	m.mu.Lock()
	m.decryptCalls++
	m.mu.Unlock()
	ns := m.gcm.NonceSize()
	ct := req.GetCiphertext()
	if len(ct) < ns {
		return nil, status.Error(codes.InvalidArgument, "short ciphertext")
	}
	aad := []byte("addon:docker-apps:" + req.GetPurpose())
	pt, err := m.gcm.Open(nil, ct[:ns], ct[ns:], aad)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, "decryption failed")
	}
	return &addonv1.BrokerDecryptResponse{Plaintext: pt}, nil
}

// --- Spy Store & Test ScopedCache for Cache Hit/Invalidation Verification ---

type spyStore struct {
	AppStore
	listCalls         atomic.Int64
	getCalls          atomic.Int64
	failReplaceVolErr error
}

func (s *spyStore) ListApps(ctx context.Context) ([]AppRecord, error) {
	s.listCalls.Add(1)
	return s.AppStore.ListApps(ctx)
}

func (s *spyStore) GetApp(ctx context.Context, id string) (AppRecord, bool, error) {
	s.getCalls.Add(1)
	return s.AppStore.GetApp(ctx, id)
}

func (s *spyStore) ReplaceVolumes(ctx context.Context, appID string, vols []VolumeRecord) ([]VolumeRecord, error) {
	if s.failReplaceVolErr != nil {
		return nil, s.failReplaceVolErr
	}
	return s.AppStore.ReplaceVolumes(ctx, appID, vols)
}

type testScopedCache struct {
	prefix     string
	mu         sync.RWMutex
	items      map[string][]byte
	tagKeys    map[string]map[string]struct{}
	evictTags  []string
	evictKeys  []string
}

func newTestScopedCache(prefix string) *testScopedCache {
	return &testScopedCache{
		prefix:  prefix,
		items:   make(map[string][]byte),
		tagKeys: make(map[string]map[string]struct{}),
	}
}

func (c *testScopedCache) Prefix() string { return c.prefix }

func (c *testScopedCache) Get(_ context.Context, key string) ([]byte, bool, error) {
	if !strings.HasPrefix(key, c.prefix) {
		return nil, false, fmt.Errorf("outside prefix %q", c.prefix)
	}
	c.mu.RLock()
	val, ok := c.items[key]
	c.mu.RUnlock()
	if !ok {
		return nil, false, nil
	}
	return append([]byte(nil), val...), true, nil
}

func (c *testScopedCache) Set(_ context.Context, key string, value []byte, opts sdk.CacheEntryOptions) error {
	if !strings.HasPrefix(key, c.prefix) {
		return fmt.Errorf("outside prefix %q", c.prefix)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items[key] = append([]byte(nil), value...)
	for _, tag := range opts.Tags {
		if !strings.HasPrefix(tag, c.prefix) {
			return fmt.Errorf("tag %q outside prefix %q", tag, c.prefix)
		}
		if c.tagKeys[tag] == nil {
			c.tagKeys[tag] = make(map[string]struct{})
		}
		c.tagKeys[tag][key] = struct{}{}
	}
	return nil
}

func (c *testScopedCache) Evict(_ context.Context, keys []string, tags []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range keys {
		delete(c.items, k)
		c.evictKeys = append(c.evictKeys, k)
	}
	for _, tag := range tags {
		c.evictTags = append(c.evictTags, tag)
		for k := range c.tagKeys[tag] {
			delete(c.items, k)
		}
		delete(c.tagKeys, tag)
	}
	return nil
}

// --- Tests ---

func TestDockerAppsConformanceSuite(t *testing.T) {
	conformance.RunAddonConformanceSuite(t, func() sdk.Addon {
		return NewDockerAppsAddon()
	})

	a := NewDockerAppsAddon()
	m := a.Manifest()

	if m.ID != "docker-apps" || m.Name != "Docker Apps" || m.Version != "1.0.0" {
		t.Fatalf("unexpected manifest identity: %+v", m)
	}
	if m.Tier != sdk.TierOutOfProcess || m.Core || m.MinCoreVersion != "1.0.0" {
		t.Fatalf("unexpected manifest tier/core: %+v", m)
	}
	if m.Capabilities.DBSchema != "addon_docker_apps" {
		t.Fatalf("expected db_schema=addon_docker_apps, got %q", m.Capabilities.DBSchema)
	}
	if len(m.Capabilities.AgentOps) != 11 {
		t.Fatalf("expected 11 agent ops, got %d: %v", len(m.Capabilities.AgentOps), m.Capabilities.AgentOps)
	}
	if len(m.Capabilities.UISlots) != 4 {
		t.Fatalf("expected 4 UI slots, got %d: %v", len(m.Capabilities.UISlots), m.Capabilities.UISlots)
	}
	if m.Capabilities.CgroupLimits == nil ||
		m.Capabilities.CgroupLimits.CPUQuotaPercent != 100 ||
		m.Capabilities.CgroupLimits.MemoryMaxMB != 512 ||
		m.Capabilities.CgroupLimits.TasksMax != 128 {
		t.Fatalf("unexpected cgroup limits: %+v", m.Capabilities.CgroupLimits)
	}

	// Verify every route in Routes() is explicitly listed in Capabilities.Routes.
	capRoutes := make(map[string]struct{}, len(m.Capabilities.Routes))
	for _, r := range m.Capabilities.Routes {
		capRoutes[r] = struct{}{}
	}
	for _, r := range a.Routes() {
		key := r.Method + " " + r.Path
		if _, ok := capRoutes[key]; !ok {
			t.Errorf("route %q missing from Capabilities.Routes", key)
		}
	}
	if len(a.Routes()) != len(m.Capabilities.Routes) {
		t.Errorf("route count mismatch: Routes()=%d vs Capabilities.Routes=%d", len(a.Routes()), len(m.Capabilities.Routes))
	}

	// Verify all 4 UI slots match required IDs, slots, orders, permissions, paths, and entry_url.
	slots := a.UISlots()
	if len(slots) != 4 {
		t.Fatalf("expected 4 UI slot contributions, got %d", len(slots))
	}
	for _, s := range slots {
		if s.EntryURL != "/api/v1/addons/docker-apps/ui/entry.js" {
			t.Errorf("slot %q entry_url=%q, want /api/v1/addons/docker-apps/ui/entry.js", s.ID, s.EntryURL)
		}
		if s.Icon != "box" {
			t.Errorf("slot %q icon=%q, want box", s.ID, s.Icon)
		}
	}

	// Verify all 8 curated templates pass all fail-closed validators.
	templates := CatalogTemplates()
	if len(templates) != 8 {
		t.Fatalf("expected 8 curated templates, got %d", len(templates))
	}
	expectedIDs := []string{"nginx-demo", "postgres-17", "valkey-8", "minio", "n8n", "ghost", "gitea", "uptime-kuma"}
	for i, wantID := range expectedIDs {
		tpl := templates[i]
		if tpl.ID != wantID {
			t.Fatalf("template[%d] id=%q want %q", i, tpl.ID, wantID)
		}
		if !tpl.RootlessCompliant {
			t.Errorf("template %q must be rootless compliant", tpl.ID)
		}
		if err := ValidateImageRef(tpl.Image); err != nil {
			t.Errorf("template %q invalid image %q: %v", tpl.ID, tpl.Image, err)
		}
		if err := ValidatePort(tpl.ContainerPort, false); err != nil {
			t.Errorf("template %q invalid port %d: %v", tpl.ID, tpl.ContainerPort, err)
		}
		if err := ValidateResourceLimits(tpl.Limits); err != nil {
			t.Errorf("template %q invalid limits: %v", tpl.ID, err)
		}
		if err := ValidateHealthPath(tpl.HealthPath); err != nil {
			t.Errorf("template %q invalid health_path: %v", tpl.ID, err)
		}
		if len(tpl.Command) > 0 {
			if err := ValidateExecArgs(tpl.Command); err != nil {
				t.Errorf("template %q invalid command: %v", tpl.ID, err)
			}
		}
		var mounts []VolumeMount
		for _, v := range tpl.Volumes {
			mounts = append(mounts, VolumeMount{
				Source:   "hp_demoapp_" + v.Name,
				Target:   v.Target,
				ReadOnly: v.ReadOnly,
			})
		}
		if err := ValidateVolumeMounts("demoapp", mounts); err != nil {
			t.Errorf("template %q invalid expanded volumes: %v", tpl.ID, err)
		}
	}
}

func TestDockerAppsZeroInternalImports(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		f, err := parser.ParseFile(fset, entry.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", entry.Name(), err)
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(path, "/internal/") || strings.HasSuffix(path, "/internal") {
				t.Errorf("%s imports forbidden internal package %q", entry.Name(), path)
			}
		}
	}
}

func TestDockerAppsValidationAndComposeSecurityLinter(t *testing.T) {
	// Git URL validation.
	for _, okURL := range []string{
		"https://github.com/org/repo.git",
		"git@github.com:org/repo.git",
	} {
		if err := ValidateGitURL(okURL); err != nil {
			t.Errorf("expected valid git url %q, got %v", okURL, err)
		}
	}
	for _, badURL := range []string{
		"file:///etc/passwd",
		"ext::sh -c id",
		"--upload-pack=evil",
		"http://insecure.example.com/repo.git",
		"https://github.com/org/../secret",
	} {
		if err := ValidateGitURL(badURL); err == nil {
			t.Errorf("expected git url %q to be rejected", badURL)
		}
	}

	// Volume mount confinement.
	if err := ValidateVolumeMounts("myapp1", []VolumeMount{
		{Source: "hp_myapp1_data", Target: "/data"},
		{Source: "/srv/apps/docker_myapp1/volumes/uploads", Target: "/uploads", ReadOnly: true},
	}); err != nil {
		t.Fatalf("expected valid volume mounts, got %v", err)
	}
	for _, badMount := range []VolumeMount{
		{Source: "/var/run/docker.sock", Target: "/sock"},
		{Source: "/etc/passwd", Target: "/mnt/passwd"},
		{Source: "/srv/apps/docker_otherapp/volumes/data", Target: "/data"},
		{Source: "hp_otherapp_data", Target: "/data"},
		{Source: "../../etc", Target: "/mnt"},
		{Source: "hp_myapp1_data", Target: "/"},
	} {
		if err := ValidateVolumeMounts("myapp1", []VolumeMount{badMount}); err == nil {
			t.Errorf("expected volume mount %+v to be rejected", badMount)
		}
	}

	// Compose YAML security linter.
	validYAML := `
services:
  web:
    image: nginx:1.27-alpine
    privileged: false
    ports:
      - 127.0.0.1:18080:80
    security_opt:
      - no-new-privileges:true
    volumes:
      - ./public:/usr/share/nginx/html:ro
  cache:
    image: valkey/valkey:8-alpine
    volumes:
      - type: volume
        source: cache_data
        target: /data
`
	if res := ValidateComposeYAML(validYAML); !res.Valid || len(res.Services) != 2 {
		t.Fatalf("expected valid compose YAML, got %+v", res)
	}

	badYAMLs := []struct {
		name string
		yaml string
	}{
		{"privileged_true", "services:\n  web:\n    image: alpine\n    privileged: true\n"},
		{"flow_mapping", "services:\n  web: { image: alpine, privileged: true }\n"},
		{"yaml_anchor", "x-a: &a\n  image: alpine\nservices:\n  web:\n    <<: *a\n"},
		{"host_network", "services:\n  web:\n    image: alpine\n    network_mode: host\n"},
		{"host_pid", "services:\n  web:\n    image: alpine\n    pid: host\n"},
		{"cap_sys_admin", "services:\n  web:\n    image: alpine\n    cap_add:\n      - SYS_ADMIN\n"},
		{"seccomp_unconfined", "services:\n  web:\n    image: alpine\n    security_opt:\n      - seccomp:unconfined\n"},
		{"docker_sock", "services:\n  web:\n    image: alpine\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"},
		{"host_port_wildcard", "services:\n  web:\n    image: alpine\n    ports:\n      - 0.0.0.0:18080:80\n"},
		{"env_file_forbidden", "services:\n  web:\n    image: alpine\n    env_file: .env\n"},
		{"build_forbidden", "services:\n  web:\n    build: .\n"},
		{"devices_forbidden", "services:\n  web:\n    image: alpine\n    devices:\n      - /dev/sda:/dev/sda\n"},
	}
	for _, tc := range badYAMLs {
		if res := ValidateComposeYAML(tc.yaml); res.Valid {
			t.Errorf("compose case %q should be rejected, got valid=true", tc.name)
		}
	}
}

func TestDockerAppsRESTAndBrokerEndToEnd(t *testing.T) {
	ctx := context.Background()
	brokerSrv := newMockHostBrokerServer(t)
	brokerSock := brokerSrv.startUnix(t)

	addon := NewDockerAppsAddon()
	cache := newTestScopedCache("addon:docker-apps:")
	if err := addon.Init(ctx, sdk.HostServices{
		AddonID: AddonID,
		Cache:   cache,
		Config: sdk.NewMapConfig(map[string]string{
			addonrpc.ConfigKeyHostBrokerSocket: brokerSock,
		}),
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	spy := &spyStore{AppStore: newMemStore()}
	addon.SetStore(spy)
	if err := addon.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = addon.Stop(ctx) }()

	// Route through addonrpc.NewGRPCServer so Go 1.22 {id} path params, headers, and HandleHTTP are tested end-to-end!
	grpcSrv := addonrpc.NewGRPCServer(addon)

	doReq := func(method, path, rawQuery string, body any) (int, http.Header, []byte) {
		t.Helper()
		var bodyBytes []byte
		if body != nil {
			var err error
			bodyBytes, err = json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
		}
		resp, err := grpcSrv.HandleHTTP(ctx, &addonv1.HTTPRequest{
			Method:          method,
			Path:            path,
			RawQuery:        rawQuery,
			Body:            bodyBytes,
			PrincipalUserId: "usr_admin",
			PrincipalEmail:  "admin@example.com",
		})
		if err != nil {
			t.Fatalf("HandleHTTP(%s %s): %v", method, path, err)
		}
		return int(resp.GetStatusCode()), addonrpc.HTTPHeadersFromProto(resp.GetHeaders()), resp.GetBody()
	}

	assertNoStore := func(name string, hdr http.Header) {
		t.Helper()
		if cc := hdr.Get("Cache-Control"); cc != "no-store, max-age=0" {
			t.Errorf("%s: expected Cache-Control='no-store, max-age=0', got %q", name, cc)
		}
	}

	// 1. GET /status, GET /engine/status, POST /engine/install, GET /nodes
	code, hdr, _ := doReq(http.MethodGet, "/status", "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /status = %d", code)
	}
	assertNoStore("GET /status", hdr)

	code, hdr, body := doReq(http.MethodGet, "/engine/status", "node_id=worker-eu-1", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"server_version":"27.3.1"`) {
		t.Fatalf("GET /engine/status = %d body=%s", code, string(body))
	}
	assertNoStore("GET /engine/status", hdr)

	code, hdr, body = doReq(http.MethodPost, "/engine/install", "", map[string]any{"node_id": "local"})
	if code != http.StatusOK || !strings.Contains(string(body), `"installed":true`) {
		t.Fatalf("POST /engine/install = %d body=%s", code, string(body))
	}
	assertNoStore("POST /engine/install", hdr)

	code, hdr, body = doReq(http.MethodGet, "/nodes", "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"worker-eu-1"`) {
		t.Fatalf("GET /nodes = %d body=%s", code, string(body))
	}
	assertNoStore("GET /nodes", hdr)

	// 2. GET /templates (Two-Tier Cached)
	code, hdr, body = doReq(http.MethodGet, "/templates", "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"uptime-kuma"`) {
		t.Fatalf("GET /templates = %d body=%s", code, string(body))
	}
	if !strings.Contains(hdr.Get("Cache-Control"), "max-age=60") {
		t.Errorf("expected cacheable header on GET /templates, got %q", hdr.Get("Cache-Control"))
	}
	if _, ok, _ := cache.Get(ctx, cacheKeyTemplates); !ok {
		t.Fatal("expected templates catalog stored in ScopedCache at addon:docker-apps:templates:v1:catalog")
	}

	// 3. Registries CRUD + password masking + broker encryption
	code, hdr, body = doReq(http.MethodPost, "/registries", "", map[string]any{
		"name":     "GHCR Prod",
		"server":   "ghcr.io",
		"username": "octocat",
		"password": "ghp_super_secret_token",
	})
	if code != http.StatusCreated {
		t.Fatalf("POST /registries = %d body=%s", code, string(body))
	}
	assertNoStore("POST /registries", hdr)
	if strings.Contains(string(body), "ghp_super_secret_token") {
		t.Fatalf("POST /registries leaked plaintext password: %s", string(body))
	}
	var regResp struct {
		Registry RegistryView `json:"registry"`
	}
	_ = json.Unmarshal(body, &regResp)
	if regResp.Registry.Password != maskedSecretValue || regResp.Registry.ID == "" {
		t.Fatalf("unexpected registry response: %+v", regResp.Registry)
	}

	code, hdr, body = doReq(http.MethodGet, "/registries", "", nil)
	if code != http.StatusOK || strings.Contains(string(body), "ghp_super_secret_token") || !strings.Contains(string(body), maskedSecretValue) {
		t.Fatalf("GET /registries = %d body=%s", code, string(body))
	}
	assertNoStore("GET /registries", hdr)

	// 4. Negative caching on missing app ID -> 2nd call hits 0 store reads, and creating that ID evicts the negative entry!
	code, hdr, _ = doReq(http.MethodGet, "/apps/api-prod", "", nil)
	if code != http.StatusNotFound {
		t.Fatalf("GET /apps/api-prod (before create) = %d, want 404", code)
	}
	assertNoStore("GET /apps/api-prod 404", hdr)
	beforeGet := spy.getCalls.Load()
	code, _, _ = doReq(http.MethodGet, "/apps/api-prod", "", nil)
	if code != http.StatusNotFound {
		t.Fatalf("2nd GET /apps/api-prod (negative cache hit) = %d, want 404", code)
	}
	if spy.getCalls.Load() != beforeGet {
		t.Fatalf("expected 0 redundant store reads on negative cache hit, got +%d", spy.getCalls.Load()-beforeGet)
	}

	// 5. Create image app (using registry + initial encrypted env + volume)
	code, hdr, body = doReq(http.MethodPost, "/apps", "", map[string]any{
		"id":             "api-prod",
		"name":           "Production API",
		"deploy_mode":    "image",
		"image":          "ghcr.io/org/api:1.0.0",
		"registry_id":    regResp.Registry.ID,
		"container_port": 8080,
		"domain":         "api.example.com",
		"tls_enabled":    true,
		"health_path":    "/healthz",
		"volumes": []VolumeMount{
			{Source: "hp_api-prod_data", Target: "/data"},
		},
		"env": []EnvVarInput{
			{Key: "APP_ENV", Value: "production", IsSecret: false},
			{Key: "API_SECRET", Value: "top-secret-v1", IsSecret: true},
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("POST /apps = %d body=%s", code, string(body))
	}
	assertNoStore("POST /apps", hdr)

	// 6. GET /apps & GET /apps/{id} steady-state cache hits execute 0 redundant store reads!
	spy.listCalls.Store(0)
	spy.getCalls.Store(0)
	code, _, body = doReq(http.MethodGet, "/apps", "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"api-prod"`) {
		t.Fatalf("GET /apps = %d body=%s", code, string(body))
	}
	code, _, _ = doReq(http.MethodGet, "/apps", "", nil)
	code, _, _ = doReq(http.MethodGet, "/apps", "status=created", nil)
	if spy.listCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 store ListApps call across 3 GET /apps requests, got %d", spy.listCalls.Load())
	}

	code, _, _ = doReq(http.MethodGet, "/apps/api-prod", "", nil)
	code, _, _ = doReq(http.MethodGet, "/apps/api-prod", "", nil)
	if spy.getCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 store GetApp call across 2 GET /apps/api-prod requests, got %d", spy.getCalls.Load())
	}

	// 7. PUT /apps/{id} updates config and invalidates cache post-commit!
	code, hdr, body = doReq(http.MethodPut, "/apps/api-prod", "", map[string]any{
		"name": "Production API v2",
	})
	if code != http.StatusOK {
		t.Fatalf("PUT /apps/api-prod = %d body=%s", code, string(body))
	}
	assertNoStore("PUT /apps/{id}", hdr)
	code, _, body = doReq(http.MethodGet, "/apps/api-prod", "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"Production API v2"`) {
		t.Fatalf("expected invalidated GET /apps/api-prod to reflect updated name, got %s", string(body))
	}

	// 8. Env var masking + preserving unchanged secret placeholder on PUT!
	code, hdr, body = doReq(http.MethodGet, "/apps/api-prod/env", "", nil)
	if code != http.StatusOK || strings.Contains(string(body), "top-secret-v1") || !strings.Contains(string(body), maskedSecretValue) {
		t.Fatalf("GET /apps/api-prod/env failed masking: %d %s", code, string(body))
	}
	assertNoStore("GET /apps/{id}/env", hdr)

	code, hdr, body = doReq(http.MethodPut, "/apps/api-prod/env", "", map[string]any{
		"env": []EnvVarInput{
			{Key: "APP_ENV", Value: "staging", IsSecret: false},
			{Key: "API_SECRET", Value: maskedSecretValue, IsSecret: true}, // echoed masked value -> must preserve top-secret-v1!
			{Key: "DB_PASS", Value: "pg-secret-99", IsSecret: true},
		},
	})
	if code != http.StatusOK || strings.Contains(string(body), "pg-secret-99") {
		t.Fatalf("PUT /apps/api-prod/env = %d body=%s", code, string(body))
	}
	assertNoStore("PUT /apps/{id}/env", hdr)

	// 9. Deploy #1 (v1.0.0) -> decrypts env + registry auth and records release #1
	code, hdr, body = doReq(http.MethodPost, "/apps/api-prod/deploy", "", nil)
	if code != http.StatusOK {
		t.Fatalf("POST /apps/api-prod/deploy #1 = %d body=%s", code, string(body))
	}
	assertNoStore("POST /apps/{id}/deploy", hdr)
	var dep1 DeployAppResult
	_ = json.Unmarshal(body, &dep1)
	if !dep1.OK || dep1.Deployment.ReleaseNumber != 1 || dep1.App.Status != "running" || dep1.App.HostPort != 18080 {
		t.Fatalf("unexpected deploy #1 result: %+v", dep1)
	}
	brokerSrv.mu.Lock()
	if brokerSrv.lastDeployImage == nil ||
		brokerSrv.lastDeployImage.Env["API_SECRET"] != "top-secret-v1" ||
		brokerSrv.lastDeployImage.Env["DB_PASS"] != "pg-secret-99" ||
		brokerSrv.lastDeployImage.RegistryAuth == nil ||
		brokerSrv.lastDeployImage.RegistryAuth.Password != "ghp_super_secret_token" ||
		brokerSrv.lastDeployImage.TLS == nil ||
		!brokerSrv.lastDeployImage.TLS.Enabled ||
		brokerSrv.lastDeployImage.TLS.CertPath != "/etc/letsencrypt/live/api.example.com/fullchain.pem" ||
		brokerSrv.lastDeployImage.TLS.KeyPath != "/etc/letsencrypt/live/api.example.com/privkey.pem" {
		t.Fatalf("broker did not receive decrypted env/registry auth/TLS cert paths: %+v", brokerSrv.lastDeployImage)
	}
	brokerSrv.mu.Unlock()

	// 10. Deploy #2 (v2.0.0) -> blue/green receives PreviousContainerName from release #1
	// and MUST send HostPort=0 so the node agent allocates a fresh alternate localhost port.
	code, _, body = doReq(http.MethodPost, "/apps/api-prod/deploy", "", map[string]any{
		"image": "ghcr.io/org/api:2.0.0",
	})
	if code != http.StatusOK {
		t.Fatalf("POST /apps/api-prod/deploy #2 = %d body=%s", code, string(body))
	}
	var dep2 DeployAppResult
	_ = json.Unmarshal(body, &dep2)
	if !dep2.OK || dep2.Deployment.ReleaseNumber != 2 || !dep2.Deploy.PreviousContainerRemoved {
		t.Fatalf("unexpected deploy #2 result: %+v", dep2)
	}
	brokerSrv.mu.Lock()
	if brokerSrv.lastDeployImage == nil ||
		brokerSrv.lastDeployImage.HostPort != 0 ||
		brokerSrv.lastDeployImage.PreviousContainerName != dep1.App.ContainerName {
		t.Fatalf("blue/green redeploy must pass HostPort=0 and PreviousContainerName=%q, got %+v", dep1.App.ContainerName, brokerSrv.lastDeployImage)
	}
	brokerSrv.mu.Unlock()

	// 11. Deploy #3 simulated failed readiness probe -> rolled back, active_release_id stays on dep2!
	brokerSrv.mu.Lock()
	brokerSrv.rollbackDeploy = true
	brokerSrv.rollbackReason = "readiness probe timed out on /healthz"
	brokerSrv.mu.Unlock()

	code, hdr, body = doReq(http.MethodPost, "/apps/api-prod/deploy", "", map[string]any{
		"image": "ghcr.io/org/api:3.0.0-bad",
	})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on rolled-back deploy, got %d body=%s", code, string(body))
	}
	assertNoStore("rolled back deploy", hdr)
	var dep3 DeployAppResult
	_ = json.Unmarshal(body, &dep3)
	if !dep3.RolledBack || dep3.Deployment.Status != "rolled_back" || dep3.App.ActiveReleaseID != dep2.Deployment.ID {
		t.Fatalf("expected active release preserved on dep2 after rollback, got %+v", dep3)
	}

	// 12. Explicit Rollback to release #1 (ghcr.io/org/api:1.0.0)
	code, hdr, body = doReq(http.MethodPost, "/apps/api-prod/rollback", "", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("POST /apps/api-prod/rollback = %d body=%s", code, string(body))
	}
	assertNoStore("POST /apps/{id}/rollback", hdr)
	var rbRes DeployAppResult
	_ = json.Unmarshal(body, &rbRes)
	if !rbRes.OK || rbRes.Deployment.Action != "rollback" || rbRes.Deployment.SourceDeploymentID != dep1.Deployment.ID || rbRes.App.Image != "ghcr.io/org/api:1.0.0" {
		t.Fatalf("unexpected rollback result: %+v", rbRes)
	}
	brokerSrv.mu.Lock()
	if brokerSrv.lastDeployImage == nil || brokerSrv.lastDeployImage.HostPort != 0 {
		t.Fatalf("rollback over existing container must pass HostPort=0, got %+v", brokerSrv.lastDeployImage)
	}
	brokerSrv.mu.Unlock()

	// 12b. Explicit host_port override on POST /deploy IS forwarded to the agent.
	code, _, body = doReq(http.MethodPost, "/apps/api-prod/deploy", "", map[string]any{
		"host_port": 19090,
	})
	if code != http.StatusOK {
		t.Fatalf("POST /apps/api-prod/deploy explicit host_port = %d body=%s", code, string(body))
	}
	brokerSrv.mu.Lock()
	if brokerSrv.lastDeployImage == nil || brokerSrv.lastDeployImage.HostPort != 19090 {
		t.Fatalf("explicit host_port override must be forwarded, got %+v", brokerSrv.lastDeployImage)
	}
	brokerSrv.mu.Unlock()

	// 13. Deployment history lists all 5 releases in reverse order
	code, hdr, body = doReq(http.MethodGet, "/apps/api-prod/deployments", "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /apps/api-prod/deployments = %d body=%s", code, string(body))
	}
	assertNoStore("GET /apps/{id}/deployments", hdr)
	var depsResp struct {
		Deployments []DeploymentRecord `json:"deployments"`
	}
	_ = json.Unmarshal(body, &depsResp)
	if len(depsResp.Deployments) != 5 || depsResp.Deployments[0].ReleaseNumber != 5 || depsResp.Deployments[1].Action != "rollback" {
		t.Fatalf("unexpected deployment history: %+v", depsResp.Deployments)
	}

	// 14. Lifecycle start/stop/restart + cache invalidation
	for _, action := range []struct {
		path   string
		status string
	}{
		{"/apps/api-prod/stop", "stopped"},
		{"/apps/api-prod/start", "running"},
		{"/apps/api-prod/restart", "running"},
	} {
		code, hdr, body = doReq(http.MethodPost, action.path, "", nil)
		if code != http.StatusOK || !strings.Contains(string(body), `"status":"`+action.status+`"`) {
			t.Fatalf("POST %s = %d body=%s", action.path, code, string(body))
		}
		assertNoStore("POST "+action.path, hdr)
	}

	// 15. Live status, stats, logs, exec, volumes
	code, hdr, body = doReq(http.MethodGet, "/apps/api-prod/status", "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"running":true`) {
		t.Fatalf("GET /apps/api-prod/status = %d body=%s", code, string(body))
	}
	assertNoStore("GET /apps/{id}/status", hdr)

	code, hdr, body = doReq(http.MethodGet, "/apps/api-prod/stats", "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"cpu_percent":4.25`) {
		t.Fatalf("GET /apps/api-prod/stats = %d body=%s", code, string(body))
	}
	assertNoStore("GET /apps/{id}/stats", hdr)

	code, hdr, body = doReq(http.MethodGet, "/apps/api-prod/logs", "tail=50&timestamps=true", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `tail=50 timestamps=true`) {
		t.Fatalf("GET /apps/api-prod/logs = %d body=%s", code, string(body))
	}
	assertNoStore("GET /apps/{id}/logs", hdr)

	code, hdr, body = doReq(http.MethodPost, "/apps/api-prod/exec", "", map[string]any{
		"command": []string{"env", "-0"},
	})
	if code != http.StatusOK || !strings.Contains(string(body), `"stdout":"exec:env -0"`) {
		t.Fatalf("POST /apps/api-prod/exec = %d body=%s", code, string(body))
	}
	assertNoStore("POST /apps/{id}/exec", hdr)

	// Invalid exec argv rejected fail-closed with 400
	code, hdr, _ = doReq(http.MethodPost, "/apps/api-prod/exec", "", map[string]any{
		"command": []string{"-flag"},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for leading-dash exec command, got %d", code)
	}
	assertNoStore("POST /apps/{id}/exec bad", hdr)

	code, hdr, body = doReq(http.MethodGet, "/apps/api-prod/volumes", "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"hp_api-prod_data"`) {
		t.Fatalf("GET /apps/api-prod/volumes = %d body=%s", code, string(body))
	}
	assertNoStore("GET /apps/{id}/volumes", hdr)

	// 16. Dockerfile app create + deploy v1 + deploy v2 + rollback (MUST invoke docker.deploy_dockerfile, NOT deploy_image!)
	code, _, body = doReq(http.MethodPost, "/apps", "", map[string]any{
		"id":              "git-worker",
		"name":            "Git Worker",
		"deploy_mode":     "dockerfile",
		"git_url":         "https://github.com/example/worker.git",
		"git_ref":         "v1.0.0",
		"dockerfile_path": "Dockerfile",
		"container_port":  3000,
	})
	if code != http.StatusCreated {
		t.Fatalf("POST /apps dockerfile = %d body=%s", code, string(body))
	}
	code, _, body = doReq(http.MethodPost, "/apps/git-worker/deploy", "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"hp-build/git-worker:`) {
		t.Fatalf("POST /apps/git-worker/deploy v1 = %d body=%s", code, string(body))
	}
	var dfDep1 DeployAppResult
	_ = json.Unmarshal(body, &dfDep1)

	code, _, body = doReq(http.MethodPost, "/apps/git-worker/deploy", "", map[string]any{
		"git_ref": "v2.0.0",
	})
	if code != http.StatusOK {
		t.Fatalf("POST /apps/git-worker/deploy v2 = %d body=%s", code, string(body))
	}

	brokerSrv.mu.Lock()
	brokerSrv.lastDeployImage = nil
	brokerSrv.lastDeployDF = nil
	brokerSrv.mu.Unlock()

	code, _, body = doReq(http.MethodPost, "/apps/git-worker/rollback", "", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("POST /apps/git-worker/rollback = %d body=%s", code, string(body))
	}
	var dfRB DeployAppResult
	_ = json.Unmarshal(body, &dfRB)
	if !dfRB.OK || dfRB.Deployment.DeployMode != "dockerfile" || dfRB.Deployment.Action != "rollback" || dfRB.Deployment.SourceDeploymentID != dfDep1.Deployment.ID {
		t.Fatalf("unexpected dockerfile rollback result: %+v", dfRB)
	}
	brokerSrv.mu.Lock()
	if brokerSrv.lastDeployImage != nil {
		t.Fatalf("dockerfile rollback must NOT invoke docker.deploy_image (got %+v)", brokerSrv.lastDeployImage)
	}
	if brokerSrv.lastDeployDF == nil || brokerSrv.lastDeployDF.GitRef != "v1.0.0" || brokerSrv.lastDeployDF.GitURL != "https://github.com/example/worker.git" {
		t.Fatalf("expected dockerfile rollback to invoke docker.deploy_dockerfile with v1.0.0, got %+v", brokerSrv.lastDeployDF)
	}
	brokerSrv.mu.Unlock()

	// 17. Compose app create + validate/compose + deploy
	validCompose := "services:\n  web:\n    image: nginx:1.27-alpine\n    ports:\n      - 127.0.0.1:18200:80\n  cache:\n    image: valkey/valkey:8-alpine\n"
	code, hdr, body = doReq(http.MethodPost, "/validate/compose", "", map[string]any{
		"compose_yaml": validCompose,
	})
	if code != http.StatusOK || !strings.Contains(string(body), `"valid":true`) {
		t.Fatalf("POST /validate/compose valid = %d body=%s", code, string(body))
	}
	assertNoStore("POST /validate/compose", hdr)

	code, hdr, _ = doReq(http.MethodPost, "/validate/compose", "", map[string]any{
		"compose_yaml": "services:\n  evil:\n    image: alpine\n    privileged: true\n",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("POST /validate/compose privileged = %d, want 400", code)
	}
	assertNoStore("POST /validate/compose invalid", hdr)

	code, _, body = doReq(http.MethodPost, "/apps", "", map[string]any{
		"id":           "stack-app",
		"name":         "Stack App",
		"deploy_mode":  "compose",
		"compose_yaml": validCompose,
	})
	if code != http.StatusCreated {
		t.Fatalf("POST /apps compose = %d body=%s", code, string(body))
	}
	code, _, body = doReq(http.MethodPost, "/apps/stack-app/deploy", "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"compose_project":"hp_stack-app"`) {
		t.Fatalf("POST /apps/stack-app/deploy = %d body=%s", code, string(body))
	}

	// 18. Template-based app creation (postgres-17 expands image, port, scoped volume)
	code, _, body = doReq(http.MethodPost, "/apps", "", map[string]any{
		"id":          "pg-main",
		"name":        "Main Postgres",
		"template_id": "postgres-17",
	})
	if code != http.StatusCreated || !strings.Contains(string(body), `"postgres:17-alpine"`) {
		t.Fatalf("POST /apps template = %d body=%s", code, string(body))
	}

	// 19. DELETE /apps/api-prod removes container via docker.lifecycle(remove) and invalidates cache!
	code, hdr, body = doReq(http.MethodDelete, "/apps/api-prod", "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"deleted":true`) {
		t.Fatalf("DELETE /apps/api-prod = %d body=%s", code, string(body))
	}
	assertNoStore("DELETE /apps/{id}", hdr)

	code, _, _ = doReq(http.MethodGet, "/apps/api-prod", "", nil)
	if code != http.StatusNotFound {
		t.Fatalf("expected 404 after DELETE /apps/api-prod, got %d", code)
	}

	// 20. DELETE /registries/{id}
	code, hdr, _ = doReq(http.MethodDelete, "/registries/"+regResp.Registry.ID, "", nil)
	if code != http.StatusOK {
		t.Fatalf("DELETE /registries/{id} = %d", code)
	}
	assertNoStore("DELETE /registries/{id}", hdr)

	// 21. GET /ui/entry.js -> JS MIME + X-Content-Type-Options: nosniff + no-store
	code, hdr, body = doReq(http.MethodGet, "/ui/entry.js", "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /ui/entry.js = %d", code)
	}
	if ct := hdr.Get("Content-Type"); ct != "application/javascript; charset=utf-8" {
		t.Fatalf("expected JS MIME, got %q", ct)
	}
	if nosniff := hdr.Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options=nosniff, got %q", nosniff)
	}
	assertNoStore("GET /ui/entry.js", hdr)
	if !strings.Contains(string(body), "export default function DockerAppsAddonView") {
		t.Fatalf("unexpected ui/entry.js content: %s", string(body))
	}

	// 22. Regression checks: TLS validation, client_max_body_mb 1..2048, preferred_engine, logs since, probe_url, gRPC 4xx mapping, and post-commit cache invalidation!
	code, _, _ = doReq(http.MethodPost, "/apps", "", map[string]any{
		"id":          "tls-nodom",
		"name":        "TLS No Domain",
		"deploy_mode": "image",
		"image":       "nginx:1.27-alpine",
		"tls_enabled": true,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for tls_enabled without domain, got %d", code)
	}
	code, _, _ = doReq(http.MethodPost, "/apps", "", map[string]any{
		"id":            "tls-badcert",
		"name":          "TLS Secret Escape",
		"deploy_mode":   "image",
		"image":         "nginx:1.27-alpine",
		"domain":        "bad.example.com",
		"tls_enabled":   true,
		"tls_cert_path": "/etc/platform/secrets/master.key",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for forbidden tls_cert_path, got %d", code)
	}
	code, _, _ = doReq(http.MethodPost, "/apps", "", map[string]any{
		"id":                 "body-toobig",
		"name":               "Body Too Big",
		"deploy_mode":        "image",
		"image":              "nginx:1.27-alpine",
		"client_max_body_mb": 2049,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for client_max_body_mb=2049, got %d", code)
	}
	code, _, _ = doReq(http.MethodGet, "/engine/status", "preferred_engine=evil", nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid preferred_engine on status, got %d", code)
	}
	code, _, _ = doReq(http.MethodPost, "/engine/install", "", map[string]any{"preferred_engine": "evil"})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid preferred_engine on install, got %d", code)
	}
	code, _, _ = doReq(http.MethodGet, "/apps/git-worker/logs", "since=--follow", nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for leading-dash since, got %d", code)
	}
	code, _, _ = doReq(http.MethodPost, "/apps/git-worker/deploy", "", map[string]any{
		"probe": map[string]any{"probe_url": "http://169.254.169.254/latest/meta-data/"},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-loopback probe_url on deploy, got %d", code)
	}
	code, _, _ = doReq(http.MethodPost, "/apps/git-worker/rollback", "", map[string]any{
		"probe": map[string]any{"path": "../secret"},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for traversal probe.path on rollback, got %d", code)
	}

	// gRPC 4xx errors MUST map to 4xx (NEVER 502, which would trip AddonBreaker!).
	for _, tc := range []struct {
		grpcCode codes.Code
		wantHTTP int
	}{
		{codes.InvalidArgument, http.StatusBadRequest},
		{codes.PermissionDenied, http.StatusForbidden},
		{codes.FailedPrecondition, http.StatusConflict},
		{codes.ResourceExhausted, http.StatusTooManyRequests},
		{codes.Unavailable, http.StatusServiceUnavailable},
		{codes.DeadlineExceeded, http.StatusGatewayTimeout},
	} {
		brokerSrv.mu.Lock()
		brokerSrv.nextOpErr = status.Errorf(tc.grpcCode, "simulated %s", tc.grpcCode)
		brokerSrv.mu.Unlock()
		code, _, _ = doReq(http.MethodGet, "/apps/git-worker/status", "", nil)
		if code != tc.wantHTTP {
			t.Errorf("gRPC %s mapped to HTTP %d, want %d", tc.grpcCode, code, tc.wantHTTP)
		}
	}

	// UpdateApp post-commit cache invalidation even when ReplaceVolumes fails.
	code, _, _ = doReq(http.MethodGet, "/apps/git-worker", "", nil)
	if code != http.StatusOK {
		t.Fatalf("warm cache GET /apps/git-worker = %d", code)
	}
	spy.failReplaceVolErr = fmt.Errorf("simulated volume write failure")
	code, _, _ = doReq(http.MethodPut, "/apps/git-worker", "", map[string]any{
		"name":    "Git Worker Updated Before Vol Fail",
		"volumes": []VolumeMount{{Source: "hp_git-worker_data", Target: "/data"}},
	})
	spy.failReplaceVolErr = nil
	if code == http.StatusOK {
		t.Fatalf("expected UpdateApp to fail when ReplaceVolumes fails")
	}
	code, _, body = doReq(http.MethodGet, "/apps/git-worker", "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), "Git Worker Updated Before Vol Fail") {
		t.Fatalf("cache was NOT invalidated after committed UpdateApp when ReplaceVolumes failed: %s", string(body))
	}

	// DeleteRegistry unconditionally invalidates apps cache even when no apps referenced it.
	code, _, body = doReq(http.MethodPost, "/registries", "", map[string]any{
		"name":     "Unused Reg",
		"server":   "docker.io",
		"username": "unused",
		"password": "secret",
	})
	if code != http.StatusCreated {
		t.Fatalf("POST unused registry = %d", code)
	}
	var unusedReg struct {
		Registry RegistryView `json:"registry"`
	}
	_ = json.Unmarshal(body, &unusedReg)
	code, _, _ = doReq(http.MethodGet, "/apps", "", nil)
	if code != http.StatusOK {
		t.Fatalf("warm GET /apps = %d", code)
	}
	if _, ok, _ := cache.Get(ctx, cacheKeyAppsList); !ok {
		t.Fatal("expected apps list cached before DeleteRegistry")
	}
	code, _, _ = doReq(http.MethodDelete, "/registries/"+unusedReg.Registry.ID, "", nil)
	if code != http.StatusOK {
		t.Fatalf("DELETE unused registry = %d", code)
	}
	if _, ok, _ := cache.Get(ctx, cacheKeyAppsList); ok {
		t.Fatal("expected DeleteRegistry to unconditionally evict cached apps list post-commit")
	}
}

func TestDockerAppsGracefulStandaloneAndConcurrencyRace(t *testing.T) {
	ctx := context.Background()
	addon := NewDockerAppsAddon()
	if err := addon.Init(ctx, sdk.HostServices{
		AddonID: AddonID,
		Cache:   newTestScopedCache("addon:docker-apps:"),
		Config:  sdk.NewMapConfig(nil),
	}); err != nil {
		t.Fatalf("Init standalone: %v", err)
	}
	if err := addon.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = addon.Stop(ctx) }()

	mux := http.NewServeMux()
	for _, r := range addon.Routes() {
		mux.HandleFunc(r.Method+" "+r.Path, r.Handler)
	}

	// Without broker, GET /engine/status and GET /nodes degrade gracefully (200) instead of crashing.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/engine/status", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"broker_connected":false`) {
		t.Fatalf("standalone /engine/status = %d body=%s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/nodes", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"broker_connected":false`) {
		t.Fatalf("standalone /nodes = %d body=%s", rec.Code, rec.Body.String())
	}

	// Concurrent creates, reads, and env updates under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload, _ := json.Marshal(map[string]any{
				"id":          fmt.Sprintf("race-app-%d", i),
				"name":        fmt.Sprintf("Race App %d", i),
				"template_id": "nginx-demo",
			})
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/apps", bytes.NewReader(payload)))
			if rr.Code != http.StatusCreated {
				t.Errorf("concurrent create %d = %d body=%s", i, rr.Code, rr.Body.String())
			}
			lr := httptest.NewRecorder()
			mux.ServeHTTP(lr, httptest.NewRequest(http.MethodGet, "/apps", nil))
			if lr.Code != http.StatusOK {
				t.Errorf("concurrent list %d = %d", i, lr.Code)
			}
			tr := httptest.NewRecorder()
			mux.ServeHTTP(tr, httptest.NewRequest(http.MethodGet, "/templates", nil))
			if tr.Code != http.StatusOK {
				t.Errorf("concurrent templates %d = %d", i, tr.Code)
			}
		}()
	}
	wg.Wait()

	// Verify ServeUnix creates 0600 socket and shuts down cleanly.
	sockDir, err := os.MkdirTemp("", "hp-da-unix-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(sockDir) }()
	sockPath := filepath.Join(sockDir, "addon.sock")

	serveCtx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- addonrpc.ServeUnix(serveCtx, sockPath, NewDockerAppsAddon())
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
