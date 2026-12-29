package proxy_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/proxy"
	"github.com/hosting-panel/hosting-panel/tests/conformance"
)

type fakeProxyNode struct {
	id     string
	osInfo runtimes.OSReleaseInfo
}

func (n *fakeProxyNode) NodeID() string { return n.id }

func (n *fakeProxyNode) OSInfo(context.Context) (runtimes.OSReleaseInfo, error) {
	return n.osInfo, nil
}

func (n *fakeProxyNode) RunCommand(_ context.Context, req runtimes.CommandRequest) (runtimes.CommandResult, error) {
	if len(req.Command) >= 2 && req.Command[0] == "nginx" && req.Command[1] == "-v" {
		return runtimes.CommandResult{ExitCode: 0, Stderr: "nginx version: nginx/1.26.3\n"}, nil
	}
	return runtimes.CommandResult{ExitCode: 0, Stdout: "ok"}, nil
}

func (n *fakeProxyNode) FileExists(context.Context, string) (bool, error) {
	return true, nil
}

func newFakeNode() *fakeProxyNode {
	return &fakeProxyNode{
		id: "node-proxy-1",
		osInfo: runtimes.OSReleaseInfo{
			ID:         "rocky",
			VersionID:  "9",
			PrettyName: "Rocky Linux 9",
			Arch:       "amd64",
			SELinux:    "enforcing",
			CgroupVer:  2,
		},
	}
}

func TestProxyProviderConformanceSuite(t *testing.T) {
	p := proxy.NewProvider()
	conformance.RunProviderContractSuite(t, p, newFakeNode())
}

func TestProxyProviderZeroBackgroundProcessFootprint(t *testing.T) {
	ctx := context.Background()
	p := proxy.NewProvider()
	node := newFakeNode()
	app := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:      "app_proxy1",
			ShortID:    "prx1",
			Name:       "edge-proxy",
			ProviderID: runtimes.ProviderProxy,
			Domains:    []string{"api.example.com"},
			Options: map[string]string{
				"pool_addresses": "10.0.1.10:8080,10.0.1.11:8080",
			},
		},
		Node:   node,
		AppDir: "/srv/apps/app_proxy1",
	}
	rel := runtimes.ReleaseContext{
		ReleaseID:  "rel-1",
		ReleaseDir: "/srv/apps/app_proxy1/releases/rel-1",
	}

	unit, err := p.ProvisionService(ctx, app, rel)
	if err != nil {
		t.Fatalf("ProvisionService error: %v", err)
	}
	if unit.UnitName != "" {
		t.Fatalf("expected empty UnitName for reverse proxy (zero background process), got %q", unit.UnitName)
	}
	if len(unit.ExecStart) != 0 {
		t.Fatalf("expected empty ExecStart for reverse proxy, got %v", unit.ExecStart)
	}

	metrics, err := p.GetRuntimeMetrics(ctx, app)
	if err != nil {
		t.Fatalf("GetRuntimeMetrics error: %v", err)
	}
	if metrics.PIDsCurrent != 0 || metrics.ActiveWorkers != 0 {
		t.Fatalf("expected zero PIDs/workers for proxy provider, got pids=%d workers=%d", metrics.PIDsCurrent, metrics.ActiveWorkers)
	}
}

func TestProxyProviderUpstreamPoolWebSocketGRPCRateLimitHeaders(t *testing.T) {
	ctx := context.Background()
	p := proxy.NewProvider()
	node := newFakeNode()

	t.Run("LoadBalancedPoolWithWebSocketAndRateLimit", func(t *testing.T) {
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      "app_proxy_ws",
				ShortID:    "pws1",
				Name:       "ws-gateway",
				ProviderID: runtimes.ProviderProxy,
				Domains:    []string{"ws.example.com"},
				Options: map[string]string{
					"pool_addresses":         "10.0.1.10:8080, 10.0.1.11:8080",
					"websocket_enabled":      "true",
					"grpc_enabled":           "false",
					"rate_limit_rps":         "50",
					"tls_enabled":            "true",
					"force_https":            "true",
					"proxy_read_timeout_sec": "120",
					"client_max_body_size_mb": "50",
					"extra_headers":          "X-Proxy-Tier: edge | X-Content-Type-Options: nosniff",
				},
			},
			Node:   node,
			AppDir: "/srv/apps/app_proxy_ws",
		}

		site, err := p.GenerateNginxConfig(ctx, app, runtimes.UpstreamTarget{})
		if err != nil {
			t.Fatalf("GenerateNginxConfig error: %v", err)
		}
		if site.Upstream.Kind != runtimes.UpstreamProxyPool {
			t.Errorf("Upstream.Kind = %q, want %q", site.Upstream.Kind, runtimes.UpstreamProxyPool)
		}
		wantAddrs := []string{"10.0.1.10:8080", "10.0.1.11:8080"}
		if !reflect.DeepEqual(site.Upstream.PoolAddresses, wantAddrs) {
			t.Errorf("PoolAddresses = %v, want %v", site.Upstream.PoolAddresses, wantAddrs)
		}
		if !site.WebSocketEnabled {
			t.Error("expected WebSocketEnabled=true")
		}
		if site.GRPCEnabled {
			t.Error("expected GRPCEnabled=false")
		}
		if site.RateLimitRPS != 50 {
			t.Errorf("RateLimitRPS = %d, want 50", site.RateLimitRPS)
		}
		if !site.TLSEnabled || !site.ForceHTTPS {
			t.Errorf("expected TLSEnabled=true and ForceHTTPS=true, got tls=%v force=%v", site.TLSEnabled, site.ForceHTTPS)
		}
		if site.ProxyReadTimeoutSec != 120 {
			t.Errorf("ProxyReadTimeoutSec = %d, want 120", site.ProxyReadTimeoutSec)
		}
		if site.ClientMaxBodySizeMB != 50 {
			t.Errorf("ClientMaxBodySizeMB = %d, want 50", site.ClientMaxBodySizeMB)
		}
		if site.ExtraHeaders["X-Proxy-Tier"] != "edge" || site.ExtraHeaders["X-Content-Type-Options"] != "nosniff" {
			t.Errorf("unexpected ExtraHeaders: %+v", site.ExtraHeaders)
		}
	})

	t.Run("LoadBalancedPoolWithGRPC", func(t *testing.T) {
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      "app_proxy_grpc",
				ShortID:    "pgrpc",
				Name:       "grpc-gateway",
				ProviderID: runtimes.ProviderProxy,
				Domains:    []string{"grpc.example.com"},
				Options: map[string]string{
					"pool_addresses":  "10.0.2.10:50051,10.0.2.11:50051",
					"grpc_enabled":    "true",
					"tls_enabled":     "true",
					"rate_limit_rps":  "100",
					"header.X-Origin": "mesh",
				},
			},
			Node:   node,
			AppDir: "/srv/apps/app_proxy_grpc",
		}

		site, err := p.GenerateNginxConfig(ctx, app, runtimes.UpstreamTarget{})
		if err != nil {
			t.Fatalf("GenerateNginxConfig(grpc) error: %v", err)
		}
		if site.Upstream.Kind != runtimes.UpstreamProxyPool {
			t.Errorf("Upstream.Kind = %q, want %q", site.Upstream.Kind, runtimes.UpstreamProxyPool)
		}
		if !site.GRPCEnabled {
			t.Error("expected GRPCEnabled=true")
		}
		if site.RateLimitRPS != 100 {
			t.Errorf("RateLimitRPS = %d, want 100", site.RateLimitRPS)
		}
		if site.ExtraHeaders["X-Origin"] != "mesh" {
			t.Errorf("ExtraHeaders[X-Origin] = %q, want mesh", site.ExtraHeaders["X-Origin"])
		}
	})
}

func TestProxyProviderRejectsInjectionPayloads(t *testing.T) {
	ctx := context.Background()
	p := proxy.NewProvider()
	node := newFakeNode()
	hostState := runtimes.HostState{
		NodeID: node.NodeID(),
		OS:     conformance.Tier1Distros[3],
	}

	maliciousPoolAddrs := []string{
		"10.0.0.1:8080;\nreturn 200;",
		"10.0.0.1:8080; include /etc/passwd;",
		"10.0.0.1:8080} server {",
		"../etc/shadow:8080",
		"$(whoami):8080",
		"10.0.0.1:8080\x00evil",
		"10.0.0.1:99999",
		"not-a-host-port",
	}

	for _, payload := range maliciousPoolAddrs {
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      "app_pinj1",
				ShortID:    "pinj1",
				ProviderID: runtimes.ProviderProxy,
				Domains:    []string{"safe.example.com"},
				Options:    map[string]string{"pool_addresses": payload},
			},
			Node:   node,
			AppDir: "/srv/apps/app_pinj1",
		}
		if rep, err := p.ValidateRequirements(ctx, app.Spec, hostState); err != nil {
			t.Fatalf("ValidateRequirements(pool_addresses=%q) unexpected error: %v", payload, err)
		} else if rep.Valid {
			t.Errorf("ValidateRequirements accepted malicious pool_addresses %q", payload)
		}
		if _, err := p.GenerateNginxConfig(ctx, app, runtimes.UpstreamTarget{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("GenerateNginxConfig(pool_addresses=%q) error = %v, want ErrInvalidInput", payload, err)
		}

		// Also reject when passed via UpstreamTarget.PoolAddresses directly
		directApp := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      "app_pinj2",
				ShortID:    "pinj2",
				ProviderID: runtimes.ProviderProxy,
				Domains:    []string{"safe.example.com"},
			},
			Node:   node,
			AppDir: "/srv/apps/app_pinj2",
		}
		if _, err := p.GenerateNginxConfig(ctx, directApp, runtimes.UpstreamTarget{
			Kind:          runtimes.UpstreamProxyPool,
			PoolAddresses: []string{payload},
		}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("GenerateNginxConfig(upstream.PoolAddresses=%q) error = %v, want ErrInvalidInput", payload, err)
		}
	}

	maliciousHeaders := []string{
		"X-Custom: ok;\nreturn 200;",
		"X-Custom: ok; include /etc/passwd;",
		"X-Custom: ok} server {",
		"X-Custom: ../../etc/shadow",
		"X-Custom: $(id)",
		"X-Custom: ok\x00null",
	}

	for _, payload := range maliciousHeaders {
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      "app_pinj3",
				ShortID:    "pinj3",
				ProviderID: runtimes.ProviderProxy,
				Domains:    []string{"safe.example.com"},
				Port:       8080,
				Options:    map[string]string{"extra_headers": payload},
			},
			Node:   node,
			AppDir: "/srv/apps/app_pinj3",
		}
		if rep, err := p.ValidateRequirements(ctx, app.Spec, hostState); err != nil {
			t.Fatalf("ValidateRequirements(extra_headers=%q) unexpected error: %v", payload, err)
		} else if rep.Valid {
			t.Errorf("ValidateRequirements accepted malicious extra_headers %q", payload)
		}
		if _, err := p.GenerateNginxConfig(ctx, app, runtimes.UpstreamTarget{Kind: runtimes.UpstreamHTTP, Host: "127.0.0.1", Port: 8080}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("GenerateNginxConfig(extra_headers=%q) error = %v, want ErrInvalidInput", payload, err)
		}
	}
}
