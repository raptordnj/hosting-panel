package nodejs_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/nodejs"
	"github.com/hosting-panel/hosting-panel/tests/conformance"
)

type fakeNodeClient struct {
	id            string
	osInfo        runtimes.OSReleaseInfo
	commands      []runtimes.CommandRequest
	files         map[string]bool
	defaultEx     bool
	installedNode []string
	installedBun  []string
	nodeVerOut    string
	bunVerOut     string
	shaOut        string
	cmdExit       map[string]int
	cmdOut        map[string]string
	cmdErr        map[string]string
}

func newFakeNodeClient() *fakeNodeClient {
	return &fakeNodeClient{
		id: "node-js-1",
		osInfo: runtimes.OSReleaseInfo{
			ID:         "ubuntu",
			VersionID:  "24.04",
			PrettyName: "Ubuntu 24.04 LTS",
			Arch:       "amd64",
			CgroupVer:  2,
		},
		files:         map[string]bool{},
		defaultEx:     true,
		installedNode: []string{"22.14.0", "20.19.0"},
		installedBun:  []string{"1.2.4"},
		nodeVerOut:    "v22.14.0\n",
		bunVerOut:     "1.2.4\n",
		shaOut:        strings.Repeat("b", 64) + "  /srv/apps/app_conformance_1/releases/rel-1/package.json\n",
		cmdExit:       map[string]int{},
		cmdOut:        map[string]string{},
		cmdErr:        map[string]string{},
	}
}

func (n *fakeNodeClient) NodeID() string { return n.id }

func (n *fakeNodeClient) OSInfo(context.Context) (runtimes.OSReleaseInfo, error) {
	return n.osInfo, nil
}

func (n *fakeNodeClient) FileExists(_ context.Context, path string) (bool, error) {
	if v, ok := n.files[path]; ok {
		return v, nil
	}
	return n.defaultEx, nil
}

func (n *fakeNodeClient) RunCommand(_ context.Context, req runtimes.CommandRequest) (runtimes.CommandResult, error) {
	n.commands = append(n.commands, req)
	if len(req.Command) == 0 {
		return runtimes.CommandResult{ExitCode: 1, Stderr: "empty command"}, nil
	}
	cmd0 := req.Command[0]
	if code, ok := n.cmdExit[cmd0]; ok {
		return runtimes.CommandResult{
			ExitCode: code,
			Stdout:   n.cmdOut[cmd0],
			Stderr:   n.cmdErr[cmd0],
		}, nil
	}
	switch {
	case cmd0 == "ls" && len(req.Command) >= 3 && req.Command[2] == "/opt/runtimes/node":
		if len(n.installedNode) == 0 {
			return runtimes.CommandResult{ExitCode: 2, Stderr: "No such file or directory"}, nil
		}
		return runtimes.CommandResult{ExitCode: 0, Stdout: strings.Join(n.installedNode, "\n") + "\n"}, nil
	case cmd0 == "ls" && len(req.Command) >= 3 && req.Command[2] == "/opt/runtimes/bun":
		if len(n.installedBun) == 0 {
			return runtimes.CommandResult{ExitCode: 2, Stderr: "No such file or directory"}, nil
		}
		return runtimes.CommandResult{ExitCode: 0, Stdout: strings.Join(n.installedBun, "\n") + "\n"}, nil
	case cmd0 == "node" && len(req.Command) >= 2 && req.Command[1] == "--version":
		if n.nodeVerOut == "" {
			return runtimes.CommandResult{ExitCode: 127, Stderr: "node: not found"}, nil
		}
		return runtimes.CommandResult{ExitCode: 0, Stdout: n.nodeVerOut}, nil
	case cmd0 == "bun" && len(req.Command) >= 2 && req.Command[1] == "--version":
		if n.bunVerOut == "" {
			return runtimes.CommandResult{ExitCode: 127, Stderr: "bun: not found"}, nil
		}
		return runtimes.CommandResult{ExitCode: 0, Stdout: n.bunVerOut}, nil
	case cmd0 == "sha256sum":
		if n.shaOut == "" {
			return runtimes.CommandResult{ExitCode: 1, Stderr: "sha256sum failed"}, nil
		}
		return runtimes.CommandResult{ExitCode: 0, Stdout: n.shaOut}, nil
	default:
		return runtimes.CommandResult{ExitCode: 0, Stdout: "ok\n"}, nil
	}
}

type logBuffer struct {
	buf bytes.Buffer
}

func (l *logBuffer) WriteLog(_ string, data []byte) error {
	_, err := l.buf.Write(data)
	return err
}

func makeAppCtx(spec runtimes.AppSpec, node runtimes.NodeClient) runtimes.AppContext {
	if spec.AppID == "" {
		spec.AppID = "app_node_1"
	}
	if spec.ShortID == "" {
		spec.ShortID = "node1"
	}
	if spec.Name == "" {
		spec.Name = "node-app"
	}
	if spec.ProviderID == "" {
		spec.ProviderID = runtimes.ProviderNodeJS
	}
	if spec.RuntimeVersion == "" {
		spec.RuntimeVersion = "22.14.0"
	}
	if len(spec.Domains) == 0 && !spec.IsWorker {
		spec.Domains = []string{"app.example.com"}
	}
	if spec.Port == 0 && !spec.IsWorker {
		spec.Port = 3000
	}
	return runtimes.AppContext{
		Spec:        spec,
		Node:        node,
		AppDir:      "/srv/apps/" + spec.AppID,
		SharedDir:   "/srv/apps/" + spec.AppID + "/shared",
		LogsDir:     "/srv/apps/" + spec.AppID + "/logs",
		SecretsPath: "/etc/platform/secrets/" + spec.AppID + ".env",
		Username:    "app_" + spec.ShortID,
		GroupName:   "app_" + spec.ShortID,
		UID:         20101,
		GID:         20101,
	}
}

func TestNodeJSProviderConformanceSuite(t *testing.T) {
	p := nodejs.NewProvider()
	conformance.RunProviderContractSuite(t, p, newFakeNodeClient())
}

func TestNodeJSProviderCoexistingNodeAndBunLifecycle(t *testing.T) {
	ctx := context.Background()
	p := nodejs.NewProvider()
	node := newFakeNodeClient()

	installed, err := p.DetectInstalledVersions(ctx, node)
	if err != nil {
		t.Fatalf("DetectInstalledVersions error: %v", err)
	}
	if len(installed) != 3 {
		t.Fatalf("expected 3 coexisting installs (2 Node + 1 Bun), got %d: %+v", len(installed), installed)
	}

	var foundNode22, foundNode20, foundBun bool
	for _, inst := range installed {
		switch {
		case inst.Version == "22.14.0" && inst.BinaryPath == "/opt/runtimes/node/22.14.0/bin/node" && inst.InstallDir == "/opt/runtimes/node/22.14.0":
			foundNode22 = true
			if !inst.IsDefault {
				t.Errorf("expected highest Node version 22.14.0 to be marked IsDefault")
			}
		case inst.Version == "20.19.0" && inst.BinaryPath == "/opt/runtimes/node/20.19.0/bin/node" && inst.InstallDir == "/opt/runtimes/node/20.19.0":
			foundNode20 = true
		case inst.Version == "1.2.4" && inst.BinaryPath == "/opt/runtimes/bun/1.2.4/bin/bun" && inst.InstallDir == "/opt/runtimes/bun/1.2.4":
			foundBun = true
		}
	}
	if !foundNode22 || !foundNode20 || !foundBun {
		t.Fatalf("missing expected coexisting runtime installs: node22=%v node20=%v bun=%v (got %+v)", foundNode22, foundNode20, foundBun, installed)
	}

	// Install Node LTS version under /opt/runtimes/node/<ver>.
	resNode, err := p.InstallVersion(ctx, node, "22.14.0", runtimes.InstallOptions{SetDefault: true})
	if err != nil {
		t.Fatalf("InstallVersion(node 22.14.0) error: %v", err)
	}
	if resNode.BinaryPath != "/opt/runtimes/node/22.14.0/bin/node" || resNode.InstallDir != "/opt/runtimes/node/22.14.0" {
		t.Errorf("unexpected Node InstallResult: %+v", resNode)
	}

	// Install optional Bun version under /opt/runtimes/bun/<ver>.
	resBun, err := p.InstallVersion(ctx, node, "1.2.4", runtimes.InstallOptions{})
	if err != nil {
		t.Fatalf("InstallVersion(bun 1.2.4) error: %v", err)
	}
	if resBun.BinaryPath != "/opt/runtimes/bun/1.2.4/bin/bun" || resBun.InstallDir != "/opt/runtimes/bun/1.2.4" {
		t.Errorf("unexpected Bun InstallResult: %+v", resBun)
	}

	// Upgrade Node 20.19.0 -> 22.14.0 keeping previous.
	upRes, err := p.UpgradeVersion(ctx, node, "20.19.0", "22.14.0", runtimes.UpgradeOptions{KeepPrevious: true})
	if err != nil {
		t.Fatalf("UpgradeVersion(20.19.0 -> 22.14.0) error: %v", err)
	}
	if upRes.FromVersion != "20.19.0" || upRes.ToVersion != "22.14.0" || upRes.BinaryPath != "/opt/runtimes/node/22.14.0/bin/node" {
		t.Errorf("unexpected UpgradeResult: %+v", upRes)
	}

	// Cross-engine upgrade (Node -> Bun) must fail closed.
	if _, err := p.UpgradeVersion(ctx, node, "20.19.0", "1.2.4", runtimes.UpgradeOptions{}); !errors.Is(err, runtimes.ErrInvalidInput) {
		t.Errorf("expected ErrInvalidInput on cross-engine upgrade Node->Bun, got %v", err)
	}

	// Uninstall Node and Bun versions cleanly.
	if err := p.UninstallVersion(ctx, node, "20.19.0", runtimes.UninstallOptions{}); err != nil {
		t.Fatalf("UninstallVersion(20.19.0) error: %v", err)
	}
	if err := p.UninstallVersion(ctx, node, "1.2.4", runtimes.UninstallOptions{}); err != nil {
		t.Fatalf("UninstallVersion(bun 1.2.4) error: %v", err)
	}

	// ValidateRequirements checks hostState.InstalledRuntimes when populated.
	hostWithNode20 := runtimes.HostState{
		NodeID: node.NodeID(),
		OS:     conformance.Tier1Distros[1],
		InstalledRuntimes: []runtimes.InstalledVersion{
			{
				ProviderID: runtimes.ProviderNodeJS,
				Version:    "20.19.0",
				BinaryPath: "/opt/runtimes/node/20.19.0/bin/node",
				InstallDir: "/opt/runtimes/node/20.19.0",
			},
		},
	}
	repMismatch, err := p.ValidateRequirements(ctx, runtimes.AppSpec{
		AppID:          "app_ver_check",
		ShortID:        "vc1",
		ProviderID:     runtimes.ProviderNodeJS,
		RuntimeVersion: "22.14.0",
		Domains:        []string{"vc.example.com"},
		Port:           3000,
	}, hostWithNode20)
	if err != nil {
		t.Fatalf("ValidateRequirements error: %v", err)
	}
	if repMismatch.Valid {
		t.Fatal("expected ValidateRequirements to fail when Node 22.14.0 is requested but only 20.19.0 is installed")
	}

	// Bun app fails validation on host with only Node installed.
	repMissingBun, err := p.ValidateRequirements(ctx, runtimes.AppSpec{
		AppID:          "app_bun_check",
		ShortID:        "bc1",
		ProviderID:     runtimes.ProviderNodeJS,
		RuntimeVersion: "1.2.4",
		Domains:        []string{"bun.example.com"},
		Port:           3000,
		Options:        map[string]string{"runtime_engine": "bun"},
	}, hostWithNode20)
	if err != nil {
		t.Fatalf("ValidateRequirements(bun missing) error: %v", err)
	}
	if repMissingBun.Valid {
		t.Fatal("expected ValidateRequirements to fail for Bun app when only Node is installed")
	}
}

func TestNodeJSProviderPackageManagersAndLockfileDetection(t *testing.T) {
	ctx := context.Background()
	p := nodejs.NewProvider()
	relDir := "/srv/apps/app_pm/releases/rel-1"

	cases := []struct {
		name           string
		runtimeVersion string
		opts           map[string]string
		files          map[string]bool
		wantInstall    []string
		wantPMMeta     string
		wantEngine     string
	}{
		{
			name:           "npm with package-lock.json uses npm ci",
			runtimeVersion: "22.14.0",
			opts:           map[string]string{"package_manager": "npm"},
			files: map[string]bool{
				"/opt/runtimes/node/22.14.0/bin/node": true,
				relDir + "/package-lock.json":         true,
				relDir + "/package.json":              true,
			},
			wantInstall: []string{"/opt/runtimes/node/22.14.0/bin/npm", "ci", "--no-audit", "--no-fund"},
			wantPMMeta:  "npm",
			wantEngine:  "node",
		},
		{
			name:           "npm without lockfile uses npm install",
			runtimeVersion: "22.14.0",
			opts:           map[string]string{"package_manager": "npm"},
			files: map[string]bool{
				"/opt/runtimes/node/22.14.0/bin/node": true,
				relDir + "/package-lock.json":         false,
				relDir + "/package.json":              true,
			},
			wantInstall: []string{"/opt/runtimes/node/22.14.0/bin/npm", "install", "--no-audit", "--no-fund"},
			wantPMMeta:  "npm",
			wantEngine:  "node",
		},
		{
			name:           "pnpm frozen lockfile",
			runtimeVersion: "22.14.0",
			opts:           map[string]string{"package_manager": "pnpm"},
			files: map[string]bool{
				"/opt/runtimes/node/22.14.0/bin/node": true,
				relDir + "/pnpm-lock.yaml":            true,
				relDir + "/package.json":              true,
			},
			wantInstall: []string{"pnpm", "install", "--frozen-lockfile"},
			wantPMMeta:  "pnpm",
			wantEngine:  "node",
		},
		{
			name:           "yarn immutable install",
			runtimeVersion: "22.14.0",
			opts:           map[string]string{"package_manager": "yarn"},
			files: map[string]bool{
				"/opt/runtimes/node/22.14.0/bin/node": true,
				relDir + "/yarn.lock":                 true,
				relDir + "/package.json":              true,
			},
			wantInstall: []string{"yarn", "install", "--immutable"},
			wantPMMeta:  "yarn",
			wantEngine:  "node",
		},
		{
			name:           "corepack delegates to yarn when yarn.lock present",
			runtimeVersion: "22.14.0",
			opts:           map[string]string{"package_manager": "corepack"},
			files: map[string]bool{
				"/opt/runtimes/node/22.14.0/bin/node": true,
				relDir + "/yarn.lock":                 true,
				relDir + "/package.json":              true,
			},
			wantInstall: []string{"/opt/runtimes/node/22.14.0/bin/corepack", "yarn", "install", "--immutable"},
			wantPMMeta:  "corepack",
			wantEngine:  "node",
		},
		{
			name:           "bun runtime and package manager",
			runtimeVersion: "1.2.4",
			opts:           map[string]string{"runtime_engine": "bun", "package_manager": "bun"},
			files: map[string]bool{
				"/opt/runtimes/bun/1.2.4/bin/bun": true,
				relDir + "/bun.lockb":             true,
				relDir + "/package.json":          true,
			},
			wantInstall: []string{"/opt/runtimes/bun/1.2.4/bin/bun", "install", "--frozen-lockfile"},
			wantPMMeta:  "bun",
			wantEngine:  "bun",
		},
		{
			name:           "auto-detects pnpm from remote lockfile on app.Node",
			runtimeVersion: "22.14.0",
			opts:           map[string]string{},
			files: map[string]bool{
				"/opt/runtimes/node/22.14.0/bin/node": true,
				relDir + "/pnpm-lock.yaml":            true,
				relDir + "/package.json":              true,
			},
			wantInstall: []string{"pnpm", "install", "--frozen-lockfile"},
			wantPMMeta:  "pnpm",
			wantEngine:  "node",
		},
		{
			name:           "runtime_engine=node with package_manager=bun uses bun on PATH instead of node bin dir",
			runtimeVersion: "22.14.0",
			opts:           map[string]string{"runtime_engine": "node", "package_manager": "bun"},
			files: map[string]bool{
				"/opt/runtimes/node/22.14.0/bin/node": true,
				relDir + "/bun.lockb":                 true,
				relDir + "/package.json":              true,
			},
			wantInstall: []string{"bun", "install", "--frozen-lockfile"},
			wantPMMeta:  "bun",
			wantEngine:  "node",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node := newFakeNodeClient()
			node.defaultEx = false
			node.files = tc.files
			app := makeAppCtx(runtimes.AppSpec{
				AppID:          "app_pm",
				ShortID:        "pm1",
				RuntimeVersion: tc.runtimeVersion,
				Framework:      "express",
				Options:        tc.opts,
			}, node)

			art, err := p.BuildApplication(ctx, app, relDir, &logBuffer{})
			if err != nil {
				t.Fatalf("BuildApplication error: %v", err)
			}
			if art.Metadata["package_manager"] != tc.wantPMMeta {
				t.Errorf("Metadata[package_manager] = %q, want %q", art.Metadata["package_manager"], tc.wantPMMeta)
			}
			if art.Metadata["runtime_engine"] != tc.wantEngine {
				t.Errorf("Metadata[runtime_engine] = %q, want %q", art.Metadata["runtime_engine"], tc.wantEngine)
			}

			foundInstall := false
			for _, cmd := range node.commands {
				if slices.Equal(cmd.Command, tc.wantInstall) {
					foundInstall = true
					break
				}
			}
			if !foundInstall {
				t.Errorf("expected install command %v, got commands: %+v", tc.wantInstall, node.commands)
			}
		})
	}
}

func TestNodeJSProviderFrameworkPresetsAndOverrides(t *testing.T) {
	ctx := context.Background()
	p := nodejs.NewProvider()
	relDir := "/srv/apps/app_fw/releases/rel-1"

	httpPresets := []struct {
		name           string
		framework      string
		opts           map[string]string
		wantBuild      bool
		wantEntryPoint []string
		wantEnvKey     string
		wantEnvVal     string
	}{
		{
			name:           "Next.js SSR",
			framework:      "nextjs",
			opts:           map[string]string{"nextjs_mode": "ssr"},
			wantBuild:      true,
			wantEntryPoint: []string{"/opt/runtimes/node/22.14.0/bin/node", "node_modules/.bin/next", "start", "-H", "127.0.0.1", "-p", "3000"},
			wantEnvKey:     "NEXT_TELEMETRY_DISABLED",
			wantEnvVal:     "1",
		},
		{
			name:           "Next.js Standalone",
			framework:      "nextjs",
			opts:           map[string]string{"nextjs_mode": "standalone"},
			wantBuild:      true,
			wantEntryPoint: []string{"/opt/runtimes/node/22.14.0/bin/node", ".next/standalone/server.js"},
			wantEnvKey:     "HOSTNAME",
			wantEnvVal:     "127.0.0.1",
		},
		{
			name:           "NestJS",
			framework:      "nestjs",
			wantBuild:      true,
			wantEntryPoint: []string{"/opt/runtimes/node/22.14.0/bin/node", "dist/main.js"},
			wantEnvKey:     "NODE_ENV",
			wantEnvVal:     "production",
		},
		{
			name:           "Express",
			framework:      "express",
			wantBuild:      false,
			wantEntryPoint: []string{"/opt/runtimes/node/22.14.0/bin/node", "server.js"},
			wantEnvKey:     "PORT",
			wantEnvVal:     "3000",
		},
		{
			name:           "Fastify",
			framework:      "fastify",
			wantBuild:      false,
			wantEntryPoint: []string{"/opt/runtimes/node/22.14.0/bin/node", "server.js"},
			wantEnvKey:     "HOST",
			wantEnvVal:     "127.0.0.1",
		},
		{
			name:           "Nuxt",
			framework:      "nuxt",
			wantBuild:      true,
			wantEntryPoint: []string{"/opt/runtimes/node/22.14.0/bin/node", ".output/server/index.mjs"},
			wantEnvKey:     "NITRO_PORT",
			wantEnvVal:     "3000",
		},
		{
			name:           "Remix",
			framework:      "remix",
			wantBuild:      true,
			wantEntryPoint: []string{"/opt/runtimes/node/22.14.0/bin/node", "node_modules/.bin/remix-serve", "./build/server/index.js"},
			wantEnvKey:     "NODE_ENV",
			wantEnvVal:     "production",
		},
		{
			name:           "SvelteKit",
			framework:      "sveltekit",
			wantBuild:      true,
			wantEntryPoint: []string{"/opt/runtimes/node/22.14.0/bin/node", "build/index.js"},
			wantEnvKey:     "HOST",
			wantEnvVal:     "127.0.0.1",
		},
		{
			name:           "Astro SSR",
			framework:      "astro",
			wantBuild:      true,
			wantEntryPoint: []string{"/opt/runtimes/node/22.14.0/bin/node", "dist/server/entry.mjs"},
			wantEnvKey:     "HOST",
			wantEnvVal:     "127.0.0.1",
		},
		{
			name:           "Generic HTTP",
			framework:      "",
			wantBuild:      false,
			wantEntryPoint: []string{"/opt/runtimes/node/22.14.0/bin/node", "index.js"},
			wantEnvKey:     "NODE_ENV",
			wantEnvVal:     "production",
		},
	}

	for _, tc := range httpPresets {
		t.Run(tc.name, func(t *testing.T) {
			node := newFakeNodeClient()
			app := makeAppCtx(runtimes.AppSpec{
				AppID:     "app_fw",
				ShortID:   "fw1",
				Framework: tc.framework,
				Port:      3000,
				Options:   tc.opts,
			}, node)

			envRes, err := p.ConfigureEnvironment(ctx, app)
			if err != nil {
				t.Fatalf("ConfigureEnvironment error: %v", err)
			}
			if envRes.Environment[tc.wantEnvKey] != tc.wantEnvVal {
				t.Errorf("env[%s] = %q, want %q", tc.wantEnvKey, envRes.Environment[tc.wantEnvKey], tc.wantEnvVal)
			}
			if envRes.RuntimeBinDir != "/opt/runtimes/node/22.14.0/bin" {
				t.Errorf("RuntimeBinDir = %q, want /opt/runtimes/node/22.14.0/bin", envRes.RuntimeBinDir)
			}

			art, err := p.BuildApplication(ctx, app, relDir, &logBuffer{})
			if err != nil {
				t.Fatalf("BuildApplication error: %v", err)
			}
			if !slices.Equal(art.EntryPoint, tc.wantEntryPoint) {
				t.Errorf("EntryPoint = %v, want %v", art.EntryPoint, tc.wantEntryPoint)
			}

			ranBuild := false
			for _, cmd := range node.commands {
				if len(cmd.Command) >= 3 && cmd.Command[1] == "run" && cmd.Command[2] == "build" {
					ranBuild = true
					break
				}
			}
			if ranBuild != tc.wantBuild {
				t.Errorf("ranBuild = %v, want %v (commands=%+v)", ranBuild, tc.wantBuild, node.commands)
			}

			unit, err := p.ProvisionService(ctx, app, runtimes.ReleaseContext{
				ReleaseID:  "rel-1",
				ReleaseDir: relDir,
				Artifact:   art,
			})
			if err != nil {
				t.Fatalf("ProvisionService error: %v", err)
			}
			if !slices.Equal(unit.ExecStart, tc.wantEntryPoint) {
				t.Errorf("unit.ExecStart = %v, want %v", unit.ExecStart, tc.wantEntryPoint)
			}
		})
	}

	// Next.js static export serves directly via Nginx UpstreamStatic with zero background process.
	t.Run("NextJSStaticExport", func(t *testing.T) {
		node := newFakeNodeClient()
		app := makeAppCtx(runtimes.AppSpec{
			AppID:     "app_next_static",
			ShortID:   "nxtst",
			Framework: "nextjs",
			Domains:   []string{"static-next.example.com"},
			Options:   map[string]string{"nextjs_mode": "static"},
		}, node)

		art, err := p.BuildApplication(ctx, app, "/srv/apps/app_next_static/releases/rel-1", &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication(next static) error: %v", err)
		}
		if art.Metadata["static_export"] != "true" || art.Metadata["output_dir"] != "out" {
			t.Errorf("unexpected static export metadata: %+v", art.Metadata)
		}

		unit, err := p.ProvisionService(ctx, app, runtimes.ReleaseContext{
			ReleaseID:  "rel-1",
			ReleaseDir: "/srv/apps/app_next_static/releases/rel-1",
			Artifact:   art,
		})
		if err != nil {
			t.Fatalf("ProvisionService(next static) error: %v", err)
		}
		if unit.UnitName != "" {
			t.Errorf("expected empty UnitName for Next.js static export, got %q", unit.UnitName)
		}

		site, err := p.GenerateNginxConfig(ctx, app, runtimes.UpstreamTarget{})
		if err != nil {
			t.Fatalf("GenerateNginxConfig(next static) error: %v", err)
		}
		if site.Upstream.Kind != runtimes.UpstreamStatic {
			t.Errorf("Upstream.Kind = %q, want %q", site.Upstream.Kind, runtimes.UpstreamStatic)
		}
		if site.StaticRoot != "/srv/apps/app_next_static/current/out" {
			t.Errorf("StaticRoot = %q, want /srv/apps/app_next_static/current/out", site.StaticRoot)
		}
	})

	// Astro static export serves dist/ via Nginx UpstreamStatic with zero background process.
	t.Run("AstroStaticExport", func(t *testing.T) {
		node := newFakeNodeClient()
		app := makeAppCtx(runtimes.AppSpec{
			AppID:     "app_astro_static",
			ShortID:   "ast1",
			Framework: "astro",
			Domains:   []string{"astro.example.com"},
			Options:   map[string]string{"output_mode": "static"},
		}, node)

		unit, err := p.ProvisionService(ctx, app, runtimes.ReleaseContext{
			ReleaseID:  "rel-1",
			ReleaseDir: "/srv/apps/app_astro_static/releases/rel-1",
		})
		if err != nil {
			t.Fatalf("ProvisionService(astro static) error: %v", err)
		}
		if unit.UnitName != "" {
			t.Errorf("expected empty UnitName for Astro static export, got %q", unit.UnitName)
		}

		site, err := p.GenerateNginxConfig(ctx, app, runtimes.UpstreamTarget{})
		if err != nil {
			t.Fatalf("GenerateNginxConfig(astro static) error: %v", err)
		}
		if site.Upstream.Kind != runtimes.UpstreamStatic || site.StaticRoot != "/srv/apps/app_astro_static/current/dist" {
			t.Errorf("unexpected Astro static NginxSiteSpec: %+v", site)
		}
	})

	// Explicit InstallCommand, BuildCommand, and StartCommand override preset defaults.
	t.Run("CustomCommandsOverridePreset", func(t *testing.T) {
		node := newFakeNodeClient()
		app := makeAppCtx(runtimes.AppSpec{
			AppID:          "app_override",
			ShortID:        "ovr1",
			Framework:      "nextjs",
			InstallCommand: []string{"pnpm", "install", "--offline"},
			BuildCommand:   []string{"pnpm", "exec", "next", "build", "--debug"},
			StartCommand:   []string{"/opt/runtimes/node/22.14.0/bin/node", "custom-server.mjs", "--port", "4000"},
			Port:           4000,
		}, node)

		art, err := p.BuildApplication(ctx, app, "/srv/apps/app_override/releases/rel-1", &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication(override) error: %v", err)
		}
		var sawInstall, sawBuild bool
		for _, cmd := range node.commands {
			if slices.Equal(cmd.Command, app.Spec.InstallCommand) {
				sawInstall = true
			}
			if slices.Equal(cmd.Command, app.Spec.BuildCommand) {
				sawBuild = true
			}
		}
		if !sawInstall || !sawBuild {
			t.Fatalf("expected custom install and build commands to run (install=%v build=%v, cmds=%+v)", sawInstall, sawBuild, node.commands)
		}

		unit, err := p.ProvisionService(ctx, app, runtimes.ReleaseContext{
			ReleaseID:  "rel-1",
			ReleaseDir: "/srv/apps/app_override/releases/rel-1",
			Artifact:   art,
		})
		if err != nil {
			t.Fatalf("ProvisionService(override) error: %v", err)
		}
		if !slices.Equal(unit.ExecStart, app.Spec.StartCommand) {
			t.Errorf("unit.ExecStart = %v, want %v", unit.ExecStart, app.Spec.StartCommand)
		}
	})

	// Blue/Green alternate-port cutover for Next.js SSR must bind the active app.Spec.Port,
	// not the stale build-time port baked into BuildArtifact.EntryPoint.
	t.Run("NextJSSSRBlueGreenAlternatePort", func(t *testing.T) {
		node := newFakeNodeClient()
		buildApp := makeAppCtx(runtimes.AppSpec{
			AppID:     "app_next_bg",
			ShortID:   "nxtbg",
			Framework: "nextjs",
			Port:      3000,
			Options:   map[string]string{"nextjs_mode": "ssr"},
		}, node)
		relDir := "/srv/apps/app_next_bg/releases/rel-2"

		art, err := p.BuildApplication(ctx, buildApp, relDir, &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication(next bg) error: %v", err)
		}
		if !slices.Equal(art.EntryPoint, []string{"/opt/runtimes/node/22.14.0/bin/node", "node_modules/.bin/next", "start", "-H", "127.0.0.1", "-p", "3000"}) {
			t.Fatalf("unexpected build EntryPoint: %v", art.EntryPoint)
		}

		// Stage 6/7 Blue/Green invokes ProvisionService with alternate port 3001.
		greenApp := buildApp
		greenApp.Spec.Port = 3001
		greenUnit, err := p.ProvisionService(ctx, greenApp, runtimes.ReleaseContext{
			ReleaseID:  "rel-2",
			ReleaseDir: relDir,
			Artifact:   art,
		})
		if err != nil {
			t.Fatalf("ProvisionService(next green port 3001) error: %v", err)
		}
		if greenUnit.Port != 3001 {
			t.Errorf("greenUnit.Port = %d, want 3001", greenUnit.Port)
		}
		wantGreenExec := []string{"/opt/runtimes/node/22.14.0/bin/node", "node_modules/.bin/next", "start", "-H", "127.0.0.1", "-p", "3001"}
		if !slices.Equal(greenUnit.ExecStart, wantGreenExec) {
			t.Errorf("greenUnit.ExecStart = %v, want %v", greenUnit.ExecStart, wantGreenExec)
		}
	})
}

func TestNodeJSProviderMonorepoWorkingDir(t *testing.T) {
	ctx := context.Background()
	p := nodejs.NewProvider()

	t.Run("SubdirWorkingDir", func(t *testing.T) {
		node := newFakeNodeClient()
		app := makeAppCtx(runtimes.AppSpec{
			AppID:      "app_mono_1",
			ShortID:    "mono1",
			Framework:  "nestjs",
			WorkingDir: "apps/api",
			Options:    map[string]string{"package_manager": "pnpm"},
		}, node)
		relDir := "/srv/apps/app_mono_1/releases/rel-2"

		art, err := p.BuildApplication(ctx, app, relDir, &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication(monorepo) error: %v", err)
		}
		wantWorkDir := relDir + "/apps/api"
		if art.Metadata["working_dir"] != wantWorkDir {
			t.Errorf("Metadata[working_dir] = %q, want %q", art.Metadata["working_dir"], wantWorkDir)
		}

		var sawBuildInSubdir bool
		for _, cmd := range node.commands {
			if slices.Equal(cmd.Command, []string{"pnpm", "run", "build"}) && cmd.WorkingDir == wantWorkDir {
				sawBuildInSubdir = true
			}
		}
		if !sawBuildInSubdir {
			t.Errorf("expected build command to execute in %s, ran: %+v", wantWorkDir, node.commands)
		}

		unit, err := p.ProvisionService(ctx, app, runtimes.ReleaseContext{
			ReleaseID:  "rel-2",
			ReleaseDir: relDir,
			Artifact:   art,
		})
		if err != nil {
			t.Fatalf("ProvisionService(monorepo) error: %v", err)
		}
		wantSvcWorkDir := "/srv/apps/app_mono_1/current/apps/api"
		if unit.WorkingDir != wantSvcWorkDir {
			t.Errorf("unit.WorkingDir = %q, want %q", unit.WorkingDir, wantSvcWorkDir)
		}
	})

	t.Run("TurborepoRootInstallAndFilteredBuild", func(t *testing.T) {
		node := newFakeNodeClient()
		app := makeAppCtx(runtimes.AppSpec{
			AppID:      "app_turbo",
			ShortID:    "trb1",
			Framework:  "nextjs",
			WorkingDir: "apps/web",
			Options: map[string]string{
				"package_manager": "pnpm",
				"monorepo_tool":   "turborepo",
				"monorepo_filter": "@acme/web",
				"nextjs_mode":     "standalone",
			},
		}, node)
		relDir := "/srv/apps/app_turbo/releases/rel-3"

		art, err := p.BuildApplication(ctx, app, relDir, &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication(turborepo) error: %v", err)
		}
		if art.Metadata["monorepo_tool"] != "turborepo" {
			t.Errorf("Metadata[monorepo_tool] = %q, want turborepo", art.Metadata["monorepo_tool"])
		}

		var sawRootInstall, sawTurboBuild bool
		for _, cmd := range node.commands {
			if slices.Equal(cmd.Command, []string{"pnpm", "install", "--frozen-lockfile"}) && cmd.WorkingDir == relDir {
				sawRootInstall = true
			}
			if slices.Equal(cmd.Command, []string{"pnpm", "exec", "turbo", "run", "build", "--filter=@acme/web"}) && cmd.WorkingDir == relDir {
				sawTurboBuild = true
			}
		}
		if !sawRootInstall || !sawTurboBuild {
			t.Errorf("expected root install and filtered turbo build (install=%v turbo=%v, cmds=%+v)", sawRootInstall, sawTurboBuild, node.commands)
		}
	})

	t.Run("NxMonorepoBuild", func(t *testing.T) {
		node := newFakeNodeClient()
		app := makeAppCtx(runtimes.AppSpec{
			AppID:      "app_nx",
			ShortID:    "nx1",
			Framework:  "nestjs",
			WorkingDir: "apps/billing",
			Options: map[string]string{
				"package_manager": "pnpm",
				"monorepo_tool":   "nx",
			},
		}, node)
		relDir := "/srv/apps/app_nx/releases/rel-4"

		art, err := p.BuildApplication(ctx, app, relDir, &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication(nx) error: %v", err)
		}
		if art.Metadata["monorepo_tool"] != "nx" {
			t.Errorf("Metadata[monorepo_tool] = %q, want nx", art.Metadata["monorepo_tool"])
		}
		var sawNxBuild bool
		for _, cmd := range node.commands {
			if slices.Equal(cmd.Command, []string{"pnpm", "exec", "nx", "build", "billing"}) && cmd.WorkingDir == relDir {
				sawNxBuild = true
			}
		}
		if !sawNxBuild {
			t.Errorf("expected nx build billing in %s, cmds=%+v", relDir, node.commands)
		}
	})
}

func TestNodeJSProviderNativeSystemdAndIsolatedPM2(t *testing.T) {
	ctx := context.Background()
	p := nodejs.NewProvider()
	node := newFakeNodeClient()

	// Default: native systemd without PM2.
	nativeApp := makeAppCtx(runtimes.AppSpec{
		AppID:     "app_native",
		ShortID:   "nat1",
		Framework: "fastify",
		Port:      3001,
	}, node)
	nativeUnit, err := p.ProvisionService(ctx, nativeApp, runtimes.ReleaseContext{
		ReleaseID:  "rel-1",
		ReleaseDir: "/srv/apps/app_native/releases/rel-1",
	})
	if err != nil {
		t.Fatalf("ProvisionService(native) error: %v", err)
	}
	if nativeUnit.UnitName != "app-nat1.service" || nativeUnit.ServiceType != "simple" {
		t.Errorf("unexpected native unit: %+v", nativeUnit)
	}
	if strings.Contains(strings.Join(nativeUnit.ExecStart, " "), "pm2") {
		t.Errorf("default native systemd mode must not invoke pm2, got %v", nativeUnit.ExecStart)
	}

	// Optional isolated per-app PM2 strictly under ONE systemd unit via pm2-runtime and PM2_HOME.
	pm2App := makeAppCtx(runtimes.AppSpec{
		AppID:     "app_pm2_42",
		ShortID:   "pm2a",
		Name:      "orders-api",
		Framework: "nestjs",
		Port:      3002,
		Options: map[string]string{
			"process_manager":  "pm2",
			"pm2_instances":    "2",
			"timeout_stop_sec": "45",
		},
	}, node)

	envRes, err := p.ConfigureEnvironment(ctx, pm2App)
	if err != nil {
		t.Fatalf("ConfigureEnvironment(pm2) error: %v", err)
	}
	wantPM2Home := "/srv/apps/app_pm2_42/.pm2"
	if envRes.Environment["PM2_HOME"] != wantPM2Home {
		t.Errorf("PM2_HOME = %q, want %q", envRes.Environment["PM2_HOME"], wantPM2Home)
	}
	if envRes.Environment["PM2_KILL_TIMEOUT"] != "45000" {
		t.Errorf("PM2_KILL_TIMEOUT = %q, want 45000", envRes.Environment["PM2_KILL_TIMEOUT"])
	}

	pm2Unit, err := p.ProvisionService(ctx, pm2App, runtimes.ReleaseContext{
		ReleaseID:  "rel-1",
		ReleaseDir: "/srv/apps/app_pm2_42/releases/rel-1",
		Artifact: runtimes.BuildArtifact{
			ReleaseDir: "/srv/apps/app_pm2_42/releases/rel-1",
			EntryPoint: []string{"/opt/runtimes/node/22.14.0/bin/node", "dist/main.js"},
		},
	})
	if err != nil {
		t.Fatalf("ProvisionService(pm2) error: %v", err)
	}
	if pm2Unit.UnitName != "app-pm2a.service" {
		t.Errorf("UnitName = %q, want app-pm2a.service", pm2Unit.UnitName)
	}
	if pm2Unit.ServiceType != "simple" {
		t.Errorf("ServiceType = %q, want simple (foreground pm2-runtime under single systemd unit)", pm2Unit.ServiceType)
	}
	if pm2Unit.TimeoutStopSec != 45 {
		t.Errorf("TimeoutStopSec = %d, want 45", pm2Unit.TimeoutStopSec)
	}

	if len(pm2Unit.ExecStart) == 0 || pm2Unit.ExecStart[0] != "/usr/bin/env" {
		t.Errorf("pm2 ExecStart[0] must be absolute /usr/bin/env for systemd, got %v", pm2Unit.ExecStart)
	}
	if len(pm2Unit.ExecReload) == 0 || pm2Unit.ExecReload[0] != "/usr/bin/env" {
		t.Errorf("pm2 ExecReload[0] must be absolute /usr/bin/env for systemd, got %v", pm2Unit.ExecReload)
	}

	execJoined := strings.Join(pm2Unit.ExecStart, " ")
	if !strings.Contains(execJoined, "PM2_HOME="+wantPM2Home) {
		t.Errorf("pm2 ExecStart must enforce PM2_HOME=%s, got %v", wantPM2Home, pm2Unit.ExecStart)
	}
	if !strings.Contains(execJoined, "pm2-runtime") {
		t.Errorf("pm2 ExecStart must use foreground pm2-runtime to avoid dual supervisors, got %v", pm2Unit.ExecStart)
	}
	if !strings.Contains(execJoined, "--instances 2") || !strings.Contains(execJoined, "--kill-timeout 45000") {
		t.Errorf("pm2 ExecStart missing instances/kill-timeout flags: %v", pm2Unit.ExecStart)
	}
	if len(pm2Unit.ExecReload) == 0 || !strings.Contains(strings.Join(pm2Unit.ExecReload, " "), "PM2_HOME="+wantPM2Home) {
		t.Errorf("expected pm2 ExecReload with isolated PM2_HOME, got %v", pm2Unit.ExecReload)
	}

	// Leading dashes in Spec.Name (e.g. "--all") must never pass as flags to pm2-runtime or pm2 reload.
	flagNameApp := pm2App
	flagNameApp.Spec.Name = "--all"
	flagNameUnit, err := p.ProvisionService(ctx, flagNameApp, runtimes.ReleaseContext{
		ReleaseID:  "rel-1",
		ReleaseDir: "/srv/apps/app_pm2_42/releases/rel-1",
	})
	if err != nil {
		t.Fatalf("ProvisionService(pm2 --all name) error: %v", err)
	}
	for i := 0; i < len(flagNameUnit.ExecStart)-1; i++ {
		if flagNameUnit.ExecStart[i] == "--name" && strings.HasPrefix(flagNameUnit.ExecStart[i+1], "-") {
			t.Errorf("pm2-runtime --name received leading-dash flag token %q: %v", flagNameUnit.ExecStart[i+1], flagNameUnit.ExecStart)
		}
	}
	if last := flagNameUnit.ExecReload[len(flagNameUnit.ExecReload)-1]; strings.HasPrefix(last, "-") {
		t.Errorf("pm2 reload received leading-dash flag token %q: %v", last, flagNameUnit.ExecReload)
	}

	// Custom AppDir overrides default /srv/apps/<app_id> for PM2_HOME derivation.
	customDirApp := pm2App
	customDirApp.AppDir = "/var/hosting/tenants/app_pm2_42"
	customEnv, err := p.ConfigureEnvironment(ctx, customDirApp)
	if err != nil {
		t.Fatalf("ConfigureEnvironment(custom AppDir pm2) error: %v", err)
	}
	if customEnv.Environment["PM2_HOME"] != "/var/hosting/tenants/app_pm2_42/.pm2" {
		t.Errorf("PM2_HOME = %q, want /var/hosting/tenants/app_pm2_42/.pm2", customEnv.Environment["PM2_HOME"])
	}

	// Empty AppDir falls back to /srv/apps/<app_id>/.pm2, and pm2_ecosystem is supported cleanly.
	ecoApp := pm2App
	ecoApp.AppDir = ""
	ecoApp.Spec.Options = map[string]string{
		"process_manager": "pm2",
		"pm2_ecosystem":   "ecosystem.config.cjs",
	}
	ecoUnit, err := p.ProvisionService(ctx, ecoApp, runtimes.ReleaseContext{
		ReleaseID:  "rel-2",
		ReleaseDir: "/srv/apps/app_pm2_42/releases/rel-2",
	})
	if err != nil {
		t.Fatalf("ProvisionService(pm2 ecosystem) error: %v", err)
	}
	wantEcoExec := []string{
		"/usr/bin/env",
		"PM2_HOME=/srv/apps/app_pm2_42/.pm2",
		"/opt/runtimes/node/22.14.0/bin/pm2-runtime",
		"start",
		"ecosystem.config.cjs",
	}
	if !slices.Equal(ecoUnit.ExecStart, wantEcoExec) {
		t.Errorf("ecoUnit.ExecStart = %v, want %v", ecoUnit.ExecStart, wantEcoExec)
	}
}

func TestNodeJSProviderWebSocketGracefulDrainAndWorkers(t *testing.T) {
	ctx := context.Background()
	p := nodejs.NewProvider()
	node := newFakeNodeClient()

	// WebSocket enabled by default with configurable ProxyReadTimeoutSec.
	wsApp := makeAppCtx(runtimes.AppSpec{
		AppID:     "app_ws",
		ShortID:   "ws1",
		Framework: "express",
		Domains:   []string{"ws.example.com"},
		Port:      3010,
		Options: map[string]string{
			"proxy_read_timeout_sec": "300",
			"timeout_stop_sec":       "60",
			"tls_enabled":            "true",
			"extra_headers":          "X-Frame-Options: DENY",
		},
	}, node)

	site, err := p.GenerateNginxConfig(ctx, wsApp, runtimes.UpstreamTarget{
		Kind: runtimes.UpstreamHTTP,
		Host: "127.0.0.1",
		Port: 3010,
	})
	if err != nil {
		t.Fatalf("GenerateNginxConfig(ws) error: %v", err)
	}
	if !site.WebSocketEnabled {
		t.Error("expected WebSocketEnabled = true by default for Node.js HTTP apps")
	}
	if site.ProxyReadTimeoutSec != 300 {
		t.Errorf("ProxyReadTimeoutSec = %d, want 300", site.ProxyReadTimeoutSec)
	}
	if !site.TLSEnabled || !site.ForceHTTPS {
		t.Errorf("expected TLS and ForceHTTPS enabled, got tls=%v force=%v", site.TLSEnabled, site.ForceHTTPS)
	}
	if site.ExtraHeaders["X-Frame-Options"] != "DENY" {
		t.Errorf("unexpected ExtraHeaders: %+v", site.ExtraHeaders)
	}

	wsUnit, err := p.ProvisionService(ctx, wsApp, runtimes.ReleaseContext{
		ReleaseID:  "rel-1",
		ReleaseDir: "/srv/apps/app_ws/releases/rel-1",
	})
	if err != nil {
		t.Fatalf("ProvisionService(ws) error: %v", err)
	}
	if wsUnit.TimeoutStopSec != 60 {
		t.Errorf("TimeoutStopSec = %d, want 60", wsUnit.TimeoutStopSec)
	}

	// Non-HTTP background worker (IsWorker: true / BullMQ / Agenda) skips Nginx vhost and exposes no port.
	workerApp := makeAppCtx(runtimes.AppSpec{
		AppID:     "app_bullmq",
		ShortID:   "bmq1",
		Framework: "bullmq",
		IsWorker:  true,
		Port:      3099, // should be stripped for workers
	}, node)

	workerEnv, err := p.ConfigureEnvironment(ctx, workerApp)
	if err != nil {
		t.Fatalf("ConfigureEnvironment(worker) error: %v", err)
	}
	if _, hasPort := workerEnv.Environment["PORT"]; hasPort {
		t.Errorf("background worker should not expose PORT env, got %+v", workerEnv.Environment)
	}

	workerSite, err := p.GenerateNginxConfig(ctx, workerApp, runtimes.UpstreamTarget{
		Kind: runtimes.UpstreamHTTP,
		Host: "127.0.0.1",
		Port: 3099,
	})
	if err != nil {
		t.Fatalf("GenerateNginxConfig(worker) error: %v", err)
	}
	if workerSite.Upstream.Kind != "" || workerSite.Upstream.Port != 0 || len(workerSite.ServerNames) != 0 {
		t.Errorf("worker must skip Nginx vhost without exposing port, got %+v", workerSite)
	}

	workerUnit, err := p.ProvisionService(ctx, workerApp, runtimes.ReleaseContext{
		ReleaseID:  "rel-1",
		ReleaseDir: "/srv/apps/app_bullmq/releases/rel-1",
	})
	if err != nil {
		t.Fatalf("ProvisionService(worker) error: %v", err)
	}
	if workerUnit.UnitName != "app-bmq1-worker.service" || workerUnit.Port != 0 {
		t.Errorf("unexpected worker ServiceUnitSpec: %+v", workerUnit)
	}
	if !slices.Equal(workerUnit.ExecStart, []string{"/opt/runtimes/node/22.14.0/bin/node", "worker.js"}) {
		t.Errorf("worker ExecStart = %v, want node worker.js", workerUnit.ExecStart)
	}

	probe := p.GetHealthProbeDefaults(workerApp)
	if probe.Type != runtimes.ProbeCommand || len(probe.Command) == 0 {
		t.Errorf("expected ProbeCommand health probe for worker, got %+v", probe)
	}

	// Agenda worker framework skips Nginx even if IsWorker is false, and websocket_enabled=false disables WS.
	agendaApp := makeAppCtx(runtimes.AppSpec{
		AppID:     "app_agenda",
		ShortID:   "agd1",
		Framework: "agenda",
	}, node)
	agendaSite, err := p.GenerateNginxConfig(ctx, agendaApp, runtimes.UpstreamTarget{Kind: runtimes.UpstreamHTTP, Host: "127.0.0.1", Port: 3000})
	if err != nil {
		t.Fatalf("GenerateNginxConfig(agenda) error: %v", err)
	}
	if agendaSite.Upstream.Kind != "" {
		t.Errorf("agenda worker should skip Nginx vhost, got %+v", agendaSite)
	}

	noWSApp := wsApp
	noWSApp.Spec.Options = map[string]string{"websocket_enabled": "false"}
	noWSSite, err := p.GenerateNginxConfig(ctx, noWSApp, runtimes.UpstreamTarget{Kind: runtimes.UpstreamHTTP, Host: "127.0.0.1", Port: 3010})
	if err != nil {
		t.Fatalf("GenerateNginxConfig(no ws) error: %v", err)
	}
	if noWSSite.WebSocketEnabled {
		t.Error("expected WebSocketEnabled = false when explicitly disabled")
	}
}

func TestNodeJSProviderRejectsShellInjectionAndControlPlaneDiskLeak(t *testing.T) {
	ctx := context.Background()
	p := nodejs.NewProvider()
	host := runtimes.HostState{
		NodeID: "node-sec-1",
		OS:     conformance.Tier1Distros[1],
		InstalledRuntimes: []runtimes.InstalledVersion{
			{
				ProviderID: runtimes.ProviderNodeJS,
				Version:    "22.14.0",
				BinaryPath: "/opt/runtimes/node/22.14.0/bin/node",
				InstallDir: "/opt/runtimes/node/22.14.0",
			},
		},
	}

	// Shell commands in Install/Build/Start MUST be rejected fail-closed.
	shellCmds := [][]string{
		{"sh", "-c", "npm install && id"},
		{"bash", "-c", "npm run build"},
		{"env", "sh", "-c", "node server.js"},
		{"env", "-S", "sh -c id"},
	}
	for _, cmd := range shellCmds {
		for _, field := range []string{"install", "build", "start"} {
			spec := runtimes.AppSpec{
				AppID:          "app_shell",
				ShortID:        "sh1",
				ProviderID:     runtimes.ProviderNodeJS,
				RuntimeVersion: "22.14.0",
				Domains:        []string{"safe.example.com"},
			}
			switch field {
			case "install":
				spec.InstallCommand = cmd
			case "build":
				spec.BuildCommand = cmd
			case "start":
				spec.StartCommand = cmd
			}
			rep, err := p.ValidateRequirements(ctx, spec, host)
			if err != nil {
				t.Fatalf("ValidateRequirements(%s=%v) error: %v", field, cmd, err)
			}
			if rep.Valid {
				t.Errorf("ValidateRequirements accepted shell command in %s: %v", field, cmd)
			}
		}
	}

	// Option injection payloads MUST be rejected fail-closed.
	injectionCases := []struct {
		name string
		spec runtimes.AppSpec
	}{
		{
			name: "extra_headers newline injection",
			spec: runtimes.AppSpec{
				AppID:          "app_inj1",
				ProviderID:     runtimes.ProviderNodeJS,
				RuntimeVersion: "22.14.0",
				Options:        map[string]string{"extra_headers": "X-Foo: bar\nlocation /evil {}"},
			},
		},
		{
			name: "static_locations traversal",
			spec: runtimes.AppSpec{
				AppID:          "app_inj2",
				ProviderID:     runtimes.ProviderNodeJS,
				RuntimeVersion: "22.14.0",
				Options:        map[string]string{"static_locations": "/assets/=/srv/apps/../etc/passwd"},
			},
		},
		{
			name: "working_dir traversal",
			spec: runtimes.AppSpec{
				AppID:          "app_inj3",
				ProviderID:     runtimes.ProviderNodeJS,
				RuntimeVersion: "22.14.0",
				WorkingDir:     "../../etc",
			},
		},
		{
			name: "monorepo_filter shell metachar",
			spec: runtimes.AppSpec{
				AppID:          "app_inj4",
				ProviderID:     runtimes.ProviderNodeJS,
				RuntimeVersion: "22.14.0",
				Options:        map[string]string{"monorepo_tool": "turborepo", "monorepo_filter": "web;rm -rf /"},
			},
		},
		{
			name: "invalid process_manager",
			spec: runtimes.AppSpec{
				AppID:          "app_inj5",
				ProviderID:     runtimes.ProviderNodeJS,
				RuntimeVersion: "22.14.0",
				Options:        map[string]string{"process_manager": "supervisord"},
			},
		},
		{
			name: "pm2_ecosystem traversal",
			spec: runtimes.AppSpec{
				AppID:          "app_inj6",
				ProviderID:     runtimes.ProviderNodeJS,
				RuntimeVersion: "22.14.0",
				Options:        map[string]string{"process_manager": "pm2", "pm2_ecosystem": "../evil.cjs"},
			},
		},
		{
			name: "entry_file traversal",
			spec: runtimes.AppSpec{
				AppID:          "app_inj7",
				ProviderID:     runtimes.ProviderNodeJS,
				RuntimeVersion: "22.14.0",
				Options:        map[string]string{"entry_file": "../../etc/shadow"},
			},
		},
		{
			name: "entry_file flag injection",
			spec: runtimes.AppSpec{
				AppID:          "app_inj8",
				ProviderID:     runtimes.ProviderNodeJS,
				RuntimeVersion: "22.14.0",
				Options:        map[string]string{"entry_file": "--eval"},
			},
		},
		{
			name: "pm2_ecosystem flag injection",
			spec: runtimes.AppSpec{
				AppID:          "app_inj9",
				ProviderID:     runtimes.ProviderNodeJS,
				RuntimeVersion: "22.14.0",
				Options:        map[string]string{"process_manager": "pm2", "pm2_ecosystem": "--interpreter"},
			},
		},
	}
	for _, tc := range injectionCases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := p.ValidateRequirements(ctx, tc.spec, host)
			if err != nil {
				t.Fatalf("ValidateRequirements error: %v", err)
			}
			if rep.Valid {
				t.Errorf("ValidateRequirements accepted injection payload (%s)", tc.name)
			}
		})
	}

	// AppDir traversal must be rejected before filepath.Clean in ConfigureEnvironment and ProvisionService.
	t.Run("RejectsAppDirTraversal", func(t *testing.T) {
		badApp := makeAppCtx(runtimes.AppSpec{
			AppID:   "app_trav",
			ShortID: "trv1",
			Options: map[string]string{"process_manager": "pm2"},
		}, newFakeNodeClient())
		badApp.AppDir = "/srv/apps/app_trav/../escape"
		if _, err := p.ConfigureEnvironment(ctx, badApp); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("ConfigureEnvironment(traversal AppDir) = %v, want ErrInvalidInput", err)
		}
		if _, err := p.ProvisionService(ctx, badApp, runtimes.ReleaseContext{ReleaseID: "r1"}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("ProvisionService(traversal AppDir) = %v, want ErrInvalidInput", err)
		}
	})

	// Strictly query app.Node (never control-plane local disk!):
	// Even if a decoy package.json/node binary exists locally on control plane,
	// missing runtime on app.Node MUST fail with ErrVersionNotInstalled.
	t.Run("StrictlyQueriesRemoteNodeNeverLocalDisk", func(t *testing.T) {
		decoyDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(decoyDir, "package.json"), []byte(`{"name":"decoy"}`), 0o644); err != nil {
			t.Fatalf("write decoy package.json: %v", err)
		}
		remoteNode := newFakeNodeClient()
		remoteNode.defaultEx = false
		remoteNode.files["/opt/runtimes/node/22.14.0/bin/node"] = false
		app := makeAppCtx(runtimes.AppSpec{
			AppID:          "app_remote_only",
			ShortID:        "rem1",
			RuntimeVersion: "22.14.0",
		}, remoteNode)

		if _, err := p.BuildApplication(ctx, app, decoyDir, &logBuffer{}); !errors.Is(err, runtimes.ErrVersionNotInstalled) {
			t.Fatalf("expected ErrVersionNotInstalled when node binary missing on app.Node, got %v", err)
		}

		// Nil NodeClient must fail closed in BuildApplication.
		nilNodeApp := app
		nilNodeApp.Node = nil
		if _, err := p.BuildApplication(ctx, nilNodeApp, decoyDir, &logBuffer{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput when app.Node is nil, got %v", err)
		}
	})
}
