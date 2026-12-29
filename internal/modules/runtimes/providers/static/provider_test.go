package static_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/static"
	"github.com/hosting-panel/hosting-panel/tests/conformance"
)

type fakeStaticNode struct {
	id       string
	osInfo   runtimes.OSReleaseInfo
	commands []runtimes.CommandRequest
	stdout   string
	stderr   string
	exitCode int
}

func (n *fakeStaticNode) NodeID() string { return n.id }

func (n *fakeStaticNode) OSInfo(context.Context) (runtimes.OSReleaseInfo, error) {
	return n.osInfo, nil
}

func (n *fakeStaticNode) RunCommand(_ context.Context, req runtimes.CommandRequest) (runtimes.CommandResult, error) {
	n.commands = append(n.commands, req)
	if len(req.Command) >= 2 && req.Command[0] == "nginx" && req.Command[1] == "-v" {
		return runtimes.CommandResult{ExitCode: 0, Stderr: "nginx version: nginx/1.26.3\n"}, nil
	}
	return runtimes.CommandResult{
		ExitCode: n.exitCode,
		Stdout:   n.stdout,
		Stderr:   n.stderr,
	}, nil
}

func (n *fakeStaticNode) FileExists(context.Context, string) (bool, error) {
	return true, nil
}

type logBuffer struct {
	buf bytes.Buffer
}

func (l *logBuffer) WriteLog(_ string, data []byte) error {
	_, err := l.buf.Write(data)
	return err
}

func newFakeNode() *fakeStaticNode {
	return &fakeStaticNode{
		id: "node-static-1",
		osInfo: runtimes.OSReleaseInfo{
			ID:         "ubuntu",
			VersionID:  "24.04",
			PrettyName: "Ubuntu 24.04 LTS",
			Arch:       "amd64",
			CgroupVer:  2,
		},
		stdout: "build ok\n",
	}
}

func TestStaticProviderConformanceSuite(t *testing.T) {
	p := static.NewProvider()
	conformance.RunProviderContractSuite(t, p, newFakeNode())
}

func TestStaticProviderZeroBackgroundProcessFootprint(t *testing.T) {
	ctx := context.Background()
	p := static.NewProvider()
	node := newFakeNode()
	app := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:      "app_static1",
			ShortID:    "stat1",
			Name:       "docs-site",
			ProviderID: runtimes.ProviderStatic,
			Domains:    []string{"docs.example.com"},
		},
		Node:   node,
		AppDir: "/srv/apps/app_static1",
	}
	rel := runtimes.ReleaseContext{
		ReleaseID:  "rel-1",
		ReleaseDir: "/srv/apps/app_static1/releases/rel-1",
	}

	unit, err := p.ProvisionService(ctx, app, rel)
	if err != nil {
		t.Fatalf("ProvisionService error: %v", err)
	}
	if unit.UnitName != "" {
		t.Fatalf("expected empty UnitName for static site (zero background process), got %q", unit.UnitName)
	}
	if len(unit.ExecStart) != 0 {
		t.Fatalf("expected empty ExecStart for static site, got %v", unit.ExecStart)
	}

	metrics, err := p.GetRuntimeMetrics(ctx, app)
	if err != nil {
		t.Fatalf("GetRuntimeMetrics error: %v", err)
	}
	if metrics.PIDsCurrent != 0 || metrics.ActiveWorkers != 0 {
		t.Fatalf("expected zero PIDs/workers for static provider, got pids=%d workers=%d", metrics.PIDsCurrent, metrics.ActiveWorkers)
	}
}

func TestStaticProviderSPAFallbackAndFrameworks(t *testing.T) {
	ctx := context.Background()
	p := static.NewProvider()
	node := newFakeNode()

	// Vite React SPA defaults to SPAFallback=true and dist publish dir
	spaApp := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:      "app_spa1",
			ShortID:    "spa1",
			Name:       "vite-spa",
			ProviderID: runtimes.ProviderStatic,
			Framework:  "vite",
			Domains:    []string{"spa.example.com"},
			Options: map[string]string{
				"tls_enabled":   "true",
				"force_https":   "true",
				"extra_headers": "X-Custom-App: spa-v1",
			},
		},
		Node:   node,
		AppDir: "/srv/apps/app_spa1",
	}

	site, err := p.GenerateNginxConfig(ctx, spaApp, runtimes.UpstreamTarget{Kind: runtimes.UpstreamStatic})
	if err != nil {
		t.Fatalf("GenerateNginxConfig(vite) error: %v", err)
	}
	if site.Upstream.Kind != runtimes.UpstreamStatic {
		t.Errorf("Upstream.Kind = %q, want %q", site.Upstream.Kind, runtimes.UpstreamStatic)
	}
	if !site.SPAFallback {
		t.Error("expected SPAFallback=true for vite framework")
	}
	if site.StaticRoot != "/srv/apps/app_spa1/current/dist" {
		t.Errorf("StaticRoot = %q, want /srv/apps/app_spa1/current/dist", site.StaticRoot)
	}
	if site.ExtraHeaders["X-Custom-App"] != "spa-v1" {
		t.Errorf("ExtraHeaders[X-Custom-App] = %q, want spa-v1", site.ExtraHeaders["X-Custom-App"])
	}

	// Hugo static site defaults to SPAFallback=false and public publish dir
	hugoApp := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:      "app_hugo1",
			ShortID:    "hugo1",
			Name:       "hugo-blog",
			ProviderID: runtimes.ProviderStatic,
			Framework:  "hugo",
			Domains:    []string{"blog.example.com"},
		},
		Node:   node,
		AppDir: "/srv/apps/app_hugo1",
	}
	hugoSite, err := p.GenerateNginxConfig(ctx, hugoApp, runtimes.UpstreamTarget{Kind: runtimes.UpstreamStatic})
	if err != nil {
		t.Fatalf("GenerateNginxConfig(hugo) error: %v", err)
	}
	if hugoSite.SPAFallback {
		t.Error("expected SPAFallback=false for hugo framework")
	}
	if hugoSite.StaticRoot != "/srv/apps/app_hugo1/current/public" {
		t.Errorf("StaticRoot = %q, want /srv/apps/app_hugo1/current/public", hugoSite.StaticRoot)
	}
}

func TestStaticProviderOptionalBuildCommands(t *testing.T) {
	ctx := context.Background()
	p := static.NewProvider()

	t.Run("ViteBuildCommand", func(t *testing.T) {
		node := newFakeNode()
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:        "app_vite1",
				ShortID:      "vite1",
				ProviderID:   runtimes.ProviderStatic,
				Framework:    "vite",
				BuildCommand: []string{"npm", "run", "build"},
			},
			Node:   node,
			AppDir: "/srv/apps/app_vite1",
		}
		logs := &logBuffer{}
		artifact, err := p.BuildApplication(ctx, app, "/srv/apps/app_vite1/releases/rel-1", logs)
		if err != nil {
			t.Fatalf("BuildApplication(vite) error: %v", err)
		}
		if artifact.ArtifactPath != "/srv/apps/app_vite1/releases/rel-1/dist" {
			t.Errorf("ArtifactPath = %q, want .../dist", artifact.ArtifactPath)
		}
		if len(node.commands) != 1 || strings.Join(node.commands[0].Command, " ") != "npm run build" {
			t.Fatalf("expected argv build command [npm run build], got %+v", node.commands)
		}
	})

	t.Run("HugoDefaultBuildCommand", func(t *testing.T) {
		node := newFakeNode()
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      "app_hugo2",
				ShortID:    "hugo2",
				ProviderID: runtimes.ProviderStatic,
				Framework:  "hugo",
			},
			Node:   node,
			AppDir: "/srv/apps/app_hugo2",
		}
		logs := &logBuffer{}
		artifact, err := p.BuildApplication(ctx, app, "/srv/apps/app_hugo2/releases/rel-2", logs)
		if err != nil {
			t.Fatalf("BuildApplication(hugo) error: %v", err)
		}
		if artifact.ArtifactPath != "/srv/apps/app_hugo2/releases/rel-2/public" {
			t.Errorf("ArtifactPath = %q, want .../public", artifact.ArtifactPath)
		}
		if len(node.commands) != 1 || strings.Join(node.commands[0].Command, " ") != "hugo --minify" {
			t.Fatalf("expected default argv command [hugo --minify], got %+v", node.commands)
		}
	})

	t.Run("PlainHTMLSkipsBuild", func(t *testing.T) {
		node := newFakeNode()
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      "app_html1",
				ShortID:    "html1",
				ProviderID: runtimes.ProviderStatic,
				Framework:  "html",
			},
			Node:   node,
			AppDir: "/srv/apps/app_html1",
		}
		artifact, err := p.BuildApplication(ctx, app, "/srv/apps/app_html1/releases/rel-3", &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication(html) error: %v", err)
		}
		if len(node.commands) != 0 {
			t.Fatalf("expected no build commands for plain html, got %+v", node.commands)
		}
		if artifact.ArtifactPath != "/srv/apps/app_html1/releases/rel-3" {
			t.Errorf("ArtifactPath = %q, want releaseDir", artifact.ArtifactPath)
		}
	})

	t.Run("RejectsShellWrapperBuildCommand", func(t *testing.T) {
		badCommands := [][]string{
			{"sh", "-c", "npm run build && rm -rf /"},
			{"sh", "-ec", "npm run build"},
			{"bash", "-e", "-c", "npm run build"},
			{"/bin/ash", "-c", "npm run build"},
			{"env", "sh", "-c", "npm run build"},
			{" npm ", "ci"},
		}
		for _, cmd := range badCommands {
			node := newFakeNode()
			app := runtimes.AppContext{
				Spec: runtimes.AppSpec{
					AppID:        "app_shell1",
					ShortID:      "sh1",
					ProviderID:   runtimes.ProviderStatic,
					BuildCommand: cmd,
				},
				Node:   node,
				AppDir: "/srv/apps/app_shell1",
			}
			if _, err := p.BuildApplication(ctx, app, "/srv/apps/app_shell1/releases/rel-1", &logBuffer{}); !errors.Is(err, runtimes.ErrInvalidInput) {
				t.Errorf("expected ErrInvalidInput for build command %q, got %v", cmd, err)
			}
		}
	})

	t.Run("SkipBuildSkipsExplicitAndDefaultBuildCommands", func(t *testing.T) {
		node := newFakeNode()
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:          "app_skip1",
				ShortID:        "skp1",
				ProviderID:     runtimes.ProviderStatic,
				Framework:      "vite",
				InstallCommand: []string{"npm", "ci"},
				BuildCommand:   []string{"npm", "run", "build"},
				Options: map[string]string{
					"skip_build": "true",
				},
			},
			Node:   node,
			AppDir: "/srv/apps/app_skip1",
		}
		artifact, err := p.BuildApplication(ctx, app, "/srv/apps/app_skip1/releases/rel-4", &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication(skip_build=true) error: %v", err)
		}
		if len(node.commands) != 0 {
			t.Fatalf("expected 0 commands executed when skip_build=true, got %+v", node.commands)
		}
		if artifact.ArtifactPath != "/srv/apps/app_skip1/releases/rel-4/dist" {
			t.Errorf("ArtifactPath = %q, want .../dist", artifact.ArtifactPath)
		}
	})
}

func TestStaticProviderRejectsInjectionPayloads(t *testing.T) {
	ctx := context.Background()
	p := static.NewProvider()
	node := newFakeNode()
	hostState := runtimes.HostState{
		NodeID: node.NodeID(),
		OS:     conformance.Tier1Distros[1],
	}

	payloads := []string{
		"/srv/apps/evil;\nreturn 200;",
		"/srv/apps/evil; include /etc/passwd;",
		"/srv/apps/evil} server {",
		"/srv/apps/../../etc/shadow",
		"/srv/apps/$(whoami)",
		"/srv/apps/evil\x00null",
	}

	for _, payload := range payloads {
		// Injection in static_root
		appRoot := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      "app_inj1",
				ShortID:    "inj1",
				ProviderID: runtimes.ProviderStatic,
				Domains:    []string{"safe.example.com"},
				Options:    map[string]string{"static_root": payload},
			},
			Node:   node,
			AppDir: "/srv/apps/app_inj1",
		}
		if rep, err := p.ValidateRequirements(ctx, appRoot.Spec, hostState); err != nil {
			t.Fatalf("ValidateRequirements(static_root=%q) unexpected error: %v", payload, err)
		} else if rep.Valid {
			t.Errorf("ValidateRequirements accepted injected static_root %q", payload)
		}
		if _, err := p.GenerateNginxConfig(ctx, appRoot, runtimes.UpstreamTarget{Kind: runtimes.UpstreamStatic}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("GenerateNginxConfig(static_root=%q) error = %v, want ErrInvalidInput", payload, err)
		}

		// Injection in extra_headers
		appHdr := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      "app_inj2",
				ShortID:    "inj2",
				ProviderID: runtimes.ProviderStatic,
				Domains:    []string{"safe.example.com"},
				Options:    map[string]string{"extra_headers": "X-Custom: " + payload},
			},
			Node:   node,
			AppDir: "/srv/apps/app_inj2",
		}
		if rep, err := p.ValidateRequirements(ctx, appHdr.Spec, hostState); err != nil {
			t.Fatalf("ValidateRequirements(extra_headers=%q) unexpected error: %v", payload, err)
		} else if rep.Valid {
			t.Errorf("ValidateRequirements accepted injected extra_headers %q", payload)
		}
		if _, err := p.GenerateNginxConfig(ctx, appHdr, runtimes.UpstreamTarget{Kind: runtimes.UpstreamStatic}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("GenerateNginxConfig(extra_headers=%q) error = %v, want ErrInvalidInput", payload, err)
		}

		// Injection in header.<Name>
		appHdrKey := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      "app_inj3",
				ShortID:    "inj3",
				ProviderID: runtimes.ProviderStatic,
				Domains:    []string{"safe.example.com"},
				Options:    map[string]string{"header.X-Custom": payload},
			},
			Node:   node,
			AppDir: "/srv/apps/app_inj3",
		}
		if _, err := p.GenerateNginxConfig(ctx, appHdrKey, runtimes.UpstreamTarget{Kind: runtimes.UpstreamStatic}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("GenerateNginxConfig(header.X-Custom=%q) error = %v, want ErrInvalidInput", payload, err)
		}

		// Injection in static_locations
		appStaticLoc := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      "app_inj4",
				ShortID:    "inj4",
				ProviderID: runtimes.ProviderStatic,
				Domains:    []string{"safe.example.com"},
				Options:    map[string]string{"static_locations": "/assets/=" + payload},
			},
			Node:   node,
			AppDir: "/srv/apps/app_inj4",
		}
		if rep, err := p.ValidateRequirements(ctx, appStaticLoc.Spec, hostState); err != nil {
			t.Fatalf("ValidateRequirements(static_locations=%q) unexpected error: %v", payload, err)
		} else if rep.Valid {
			t.Errorf("ValidateRequirements accepted injected static_locations %q", payload)
		}
		if _, err := p.GenerateNginxConfig(ctx, appStaticLoc, runtimes.UpstreamTarget{Kind: runtimes.UpstreamStatic}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("GenerateNginxConfig(static_locations=%q) error = %v, want ErrInvalidInput", payload, err)
		}
	}
}
