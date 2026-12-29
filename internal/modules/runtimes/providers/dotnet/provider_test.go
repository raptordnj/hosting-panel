package dotnet_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/dotnet"
	"github.com/hosting-panel/hosting-panel/tests/conformance"
)

type fakeDotNetNode struct {
	id           string
	osInfo       runtimes.OSReleaseInfo
	commands     []runtimes.CommandRequest
	files        map[string]bool
	defaultEx    bool
	installedDir []string
	runtimesOut  string
	sdksOut      string
	odOut        string
	shaOut       string
	buildExit    int
	buildOut     string
	buildErr     string
}

func newFakeDotNetNode() *fakeDotNetNode {
	return &fakeDotNetNode{
		id: "node-dotnet-1",
		osInfo: runtimes.OSReleaseInfo{
			ID:         "ubuntu",
			VersionID:  "24.04",
			PrettyName: "Ubuntu 24.04 LTS",
			Arch:       "amd64",
			CgroupVer:  2,
		},
		files: map[string]bool{
			"/opt/runtimes/dotnet/8.0.14/runtime/dotnet": true,
			"/opt/runtimes/dotnet/8.0.14/sdk/dotnet":     false,
			"/opt/runtimes/dotnet/9.0.4/sdk/dotnet":      true,
			"/opt/runtimes/dotnet/9.0.4/runtime/dotnet":  false,
		},
		defaultEx:    true,
		installedDir: []string{"8.0.14", "9.0.4"},
		runtimesOut:  "Microsoft.AspNetCore.App 8.0.14 [/opt/runtimes/dotnet/8.0.14/runtime/shared/Microsoft.AspNetCore.App]\n",
		sdksOut:      "9.0.4 [/opt/runtimes/dotnet/9.0.4/sdk/sdk]\n",
		odOut:        " 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00 03 00 3e 00\n",
		shaOut:       strings.Repeat("b", 64) + "  /srv/apps/app_conformance_1/releases/rel-1/conformance-app\n",
		buildOut:     "dotnet publish ok\n",
	}
}

func (n *fakeDotNetNode) NodeID() string { return n.id }

func (n *fakeDotNetNode) OSInfo(context.Context) (runtimes.OSReleaseInfo, error) {
	return n.osInfo, nil
}

func (n *fakeDotNetNode) FileExists(_ context.Context, path string) (bool, error) {
	if v, ok := n.files[path]; ok {
		return v, nil
	}
	return n.defaultEx, nil
}

func (n *fakeDotNetNode) RunCommand(_ context.Context, req runtimes.CommandRequest) (runtimes.CommandResult, error) {
	n.commands = append(n.commands, req)
	if len(req.Command) == 0 {
		return runtimes.CommandResult{ExitCode: 1, Stderr: "empty command"}, nil
	}
	cmd0 := req.Command[0]
	switch {
	case cmd0 == "ls" && len(req.Command) >= 3 && req.Command[2] == "/opt/runtimes/dotnet":
		if len(n.installedDir) == 0 {
			return runtimes.CommandResult{ExitCode: 2, Stderr: "No such file or directory"}, nil
		}
		return runtimes.CommandResult{ExitCode: 0, Stdout: strings.Join(n.installedDir, "\n") + "\n"}, nil
	case cmd0 == "dotnet" && len(req.Command) >= 2 && req.Command[1] == "--list-runtimes":
		if n.runtimesOut == "" {
			return runtimes.CommandResult{ExitCode: 127, Stderr: "dotnet: not found"}, nil
		}
		return runtimes.CommandResult{ExitCode: 0, Stdout: n.runtimesOut}, nil
	case cmd0 == "dotnet" && len(req.Command) >= 2 && req.Command[1] == "--list-sdks":
		if n.sdksOut == "" {
			return runtimes.CommandResult{ExitCode: 127, Stderr: "dotnet: not found"}, nil
		}
		return runtimes.CommandResult{ExitCode: 0, Stdout: n.sdksOut}, nil
	case cmd0 == "od":
		return runtimes.CommandResult{ExitCode: 0, Stdout: n.odOut}, nil
	case cmd0 == "sha256sum":
		return runtimes.CommandResult{ExitCode: 0, Stdout: n.shaOut}, nil
	case strings.HasSuffix(cmd0, "/dotnet") || cmd0 == "dotnet":
		return runtimes.CommandResult{ExitCode: n.buildExit, Stdout: n.buildOut, Stderr: n.buildErr}, nil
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

func minimalValidELF64() []byte {
	b := make([]byte, 64)
	b[0] = 0x7f
	b[1] = 'E'
	b[2] = 'L'
	b[3] = 'F'
	b[4] = 2
	b[5] = 1
	b[6] = 1
	b[16] = 3
	b[18] = 62
	return b
}

func TestDotNetProviderConformanceSuite(t *testing.T) {
	p := dotnet.NewProvider()
	conformance.RunProviderContractSuite(t, p, newFakeDotNetNode())
}

func TestDotNetProviderRuntimeVsSDKSeparationInstallAndDetect(t *testing.T) {
	ctx := context.Background()
	p := dotnet.NewProvider()
	node := newFakeDotNetNode()

	// Production install: IncludeSDK=false -> runtime-only directory under /opt/runtimes/dotnet/<ver>/runtime.
	rt10, err := p.InstallVersion(ctx, node, "10.0.16", runtimes.InstallOptions{IncludeSDK: false})
	if err != nil {
		t.Fatalf("InstallVersion(10.0.16 runtime) error: %v", err)
	}
	if rt10.InstallDir != "/opt/runtimes/dotnet/10.0.16/runtime" || rt10.BinaryPath != "/opt/runtimes/dotnet/10.0.16/runtime/dotnet" {
		t.Errorf("unexpected .NET 10.0.16 runtime InstallResult: %+v", rt10)
	}

	// .NET 10 SDK install (auto-detected from patch >= 100 or explicit IncludeSDK=true).
	sdk10, err := p.InstallVersion(ctx, node, "10.0.405", runtimes.InstallOptions{})
	if err != nil {
		t.Fatalf("InstallVersion(10.0.405 sdk) error: %v", err)
	}
	if sdk10.InstallDir != "/opt/runtimes/dotnet/10.0.405/sdk" || sdk10.BinaryPath != "/opt/runtimes/dotnet/10.0.405/sdk/dotnet" {
		t.Errorf("unexpected .NET 10.0.405 SDK InstallResult: %+v", sdk10)
	}

	// Production install: IncludeSDK=false -> runtime-only directory under /opt/runtimes/dotnet/<ver>/runtime.
	rtRes, err := p.InstallVersion(ctx, node, "8.0.14", runtimes.InstallOptions{IncludeSDK: false})
	if err != nil {
		t.Fatalf("InstallVersion(runtime) error: %v", err)
	}
	if rtRes.InstallDir != "/opt/runtimes/dotnet/8.0.14/runtime" || rtRes.BinaryPath != "/opt/runtimes/dotnet/8.0.14/runtime/dotnet" {
		t.Errorf("unexpected runtime-only InstallResult: %+v", rtRes)
	}

	// Build node install: IncludeSDK=true -> SDK directory under /opt/runtimes/dotnet/<ver>/sdk.
	sdkRes, err := p.InstallVersion(ctx, node, "9.0.4", runtimes.InstallOptions{IncludeSDK: true})
	if err != nil {
		t.Fatalf("InstallVersion(sdk) error: %v", err)
	}
	if sdkRes.InstallDir != "/opt/runtimes/dotnet/9.0.4/sdk" || sdkRes.BinaryPath != "/opt/runtimes/dotnet/9.0.4/sdk/dotnet" {
		t.Errorf("unexpected SDK InstallResult: %+v", sdkRes)
	}

	detected, err := p.DetectInstalledVersions(ctx, node)
	if err != nil {
		t.Fatalf("DetectInstalledVersions error: %v", err)
	}
	if len(detected) != 2 {
		t.Fatalf("expected 2 detected versions (9.0.4 SDK + 8.0.14 Runtime), got %+v", detected)
	}
	if detected[0].Version != "9.0.4" || !strings.Contains(detected[0].InstallDir, "/sdk") {
		t.Errorf("expected 9.0.4 SDK first, got %+v", detected[0])
	}
	if detected[1].Version != "8.0.14" || !strings.Contains(detected[1].InstallDir, "/runtime") {
		t.Errorf("expected 8.0.14 runtime second, got %+v", detected[1])
	}
}

func TestDotNetProviderDeploymentModesRuntimeVsSDK(t *testing.T) {
	ctx := context.Background()
	p := dotnet.NewProvider()

	bareHost := runtimes.HostState{
		NodeID:            "node-bare",
		OS:                conformance.Tier1Distros[1],
		InstalledRuntimes: nil,
	}
	runtimeOnlyHost := runtimes.HostState{
		NodeID: "node-prod-runtime-only",
		OS:     conformance.Tier1Distros[1],
		InstalledRuntimes: []runtimes.InstalledVersion{
			{
				ProviderID: runtimes.ProviderDotNet,
				Version:    "8.0.14",
				BinaryPath: "/opt/runtimes/dotnet/8.0.14/runtime/dotnet",
				InstallDir: "/opt/runtimes/dotnet/8.0.14/runtime",
			},
		},
	}
	sdkHost := runtimes.HostState{
		NodeID: "node-build-sdk",
		OS:     conformance.Tier1Distros[1],
		InstalledRuntimes: []runtimes.InstalledVersion{
			{
				ProviderID: runtimes.ProviderDotNet,
				Version:    "8.0.14",
				BinaryPath: "/opt/runtimes/dotnet/8.0.14/sdk/dotnet",
				InstallDir: "/opt/runtimes/dotnet/8.0.14/sdk",
			},
		},
	}

	t.Run("SCDRequiresZeroRuntimeAndZeroSDK", func(t *testing.T) {
		spec := runtimes.AppSpec{
			AppID:      "app_dn_scd",
			ShortID:    "dnscd",
			Name:       "MyApi",
			ProviderID: runtimes.ProviderDotNet,
			Domains:    []string{"scd.example.com"},
			Port:       18100,
			Options: map[string]string{
				"deployment_mode": "scd",
				"binary_name":     "MyApi",
			},
		}
		rep, err := p.ValidateRequirements(ctx, spec, bareHost)
		if err != nil {
			t.Fatalf("ValidateRequirements(scd) error: %v", err)
		}
		if !rep.Valid {
			t.Fatalf("expected SCD to pass on bare host with zero runtime/SDK, got issues: %+v", rep.Issues)
		}

		// Local streaming ELF binary check (Node == nil) & zero dotnet invocations.
		relDir := t.TempDir()
		elf := minimalValidELF64()
		binPath := filepath.Join(relDir, "MyApi")
		if err := os.WriteFile(binPath, elf, 0o755); err != nil {
			t.Fatalf("write scd binary: %v", err)
		}
		localApp := runtimes.AppContext{
			Spec:        spec,
			Node:        nil,
			AppDir:      "/srv/apps/app_dn_scd",
			SharedDir:   "/srv/apps/app_dn_scd/shared",
			SecretsPath: "/etc/platform/secrets/app_dn_scd.env",
			Username:    "app_dnscd",
			GroupName:   "app_dnscd",
		}
		art, err := p.BuildApplication(ctx, localApp, relDir, &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication(scd local) error: %v", err)
		}
		wantSum := sha256.Sum256(elf)
		if art.SHA256 != hex.EncodeToString(wantSum[:]) {
			t.Errorf("SHA256 = %q, want %q", art.SHA256, hex.EncodeToString(wantSum[:]))
		}
		if art.SizeBytes != int64(len(elf)) {
			t.Errorf("SizeBytes = %d, want %d", art.SizeBytes, len(elf))
		}

		// Remote node path MUST use NodeClient (never read control-plane decoy) and reject ET_REL.
		node := newFakeDotNetNode()
		node.installedDir = nil
		node.runtimesOut = ""
		node.sdksOut = ""
		node.shaOut = strings.Repeat("d", 64) + "  " + binPath + "\n"
		remoteApp := localApp
		remoteApp.Node = node
		remoteArt, err := p.BuildApplication(ctx, remoteApp, relDir, &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication(scd remote) error: %v", err)
		}
		if remoteArt.SHA256 != strings.Repeat("d", 64) {
			t.Fatalf("expected remote SHA256 %s, got %q (control-plane decoy file must not be read)", strings.Repeat("d", 64), remoteArt.SHA256)
		}
		for _, c := range node.commands {
			if len(c.Command) > 0 && (c.Command[0] == "dotnet" || strings.HasSuffix(c.Command[0], "/dotnet")) {
				t.Fatalf("SCD build must not invoke dotnet, ran: %v", c.Command)
			}
		}

		missingNode := newFakeDotNetNode()
		missingNode.files[binPath] = false
		missingApp := localApp
		missingApp.Node = missingNode
		if _, err := p.BuildApplication(ctx, missingApp, relDir, &logBuffer{}); !errors.Is(err, runtimes.ErrNotFound) {
			t.Fatalf("expected ErrNotFound when remote SCD binary missing despite local decoy, got %v", err)
		}

		relocNode := newFakeDotNetNode()
		relocNode.odOut = " 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00 01 00 3e 00\n" // ET_REL (.o)
		relocApp := localApp
		relocApp.Node = relocNode
		if _, err := p.BuildApplication(ctx, relocApp, "/srv/apps/app_dn_scd/releases/rel-obj", &logBuffer{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for remote ET_REL ELF object in SCD mode, got %v", err)
		}

		unit, err := p.ProvisionService(ctx, localApp, runtimes.ReleaseContext{
			ReleaseID:  "rel-1",
			ReleaseDir: relDir,
			Artifact:   art,
		})
		if err != nil {
			t.Fatalf("ProvisionService(scd) error: %v", err)
		}
		if len(unit.ExecStart) != 1 || unit.ExecStart[0] != binPath {
			t.Errorf("SCD ExecStart = %v, want [%s]", unit.ExecStart, binPath)
		}

		// Non-ELF file MUST fail closed in local SCD mode.
		badDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(badDir, "MyApi"), []byte("MZnot-linux-elf"), 0o755); err != nil {
			t.Fatalf("write non-elf scd file: %v", err)
		}
		if _, err := p.BuildApplication(ctx, localApp, badDir, &logBuffer{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for non-ELF SCD binary, got %v", err)
		}
	})

	t.Run("FDDRequiresRuntimeOnlyZeroSDK", func(t *testing.T) {
		spec := runtimes.AppSpec{
			AppID:          "app_dn_fdd",
			ShortID:        "dnfdd",
			Name:           "OrdersApi",
			ProviderID:     runtimes.ProviderDotNet,
			RuntimeVersion: "8.0.14",
			Domains:        []string{"fdd.example.com"},
			Port:           18101,
			Options: map[string]string{
				"deployment_mode": "fdd",
				"entry_dll":       "OrdersApi.dll",
			},
		}

		// Fails on bare host.
		repBare, err := p.ValidateRequirements(ctx, spec, bareHost)
		if err != nil {
			t.Fatalf("ValidateRequirements(fdd bare) error: %v", err)
		}
		if repBare.Valid {
			t.Fatal("expected FDD to FAIL when ASP.NET Core Runtime is missing")
		}

		// Succeeds on runtime-only host (zero SDK!).
		repRT, err := p.ValidateRequirements(ctx, spec, runtimeOnlyHost)
		if err != nil {
			t.Fatalf("ValidateRequirements(fdd runtime-only) error: %v", err)
		}
		if !repRT.Valid {
			t.Fatalf("expected FDD to SUCCEED on runtime-only host (zero SDK), got issues: %+v", repRT.Issues)
		}

		node := newFakeDotNetNode()
		app := runtimes.AppContext{
			Spec:        spec,
			Node:        node,
			AppDir:      "/srv/apps/app_dn_fdd",
			SharedDir:   "/srv/apps/app_dn_fdd/shared",
			SecretsPath: "/etc/platform/secrets/app_dn_fdd.env",
			Username:    "app_dnfdd",
			GroupName:   "app_dnfdd",
		}
		relDir := "/srv/apps/app_dn_fdd/releases/rel-1"
		art, err := p.BuildApplication(ctx, app, relDir, &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication(fdd) error: %v", err)
		}
		unit, err := p.ProvisionService(ctx, app, runtimes.ReleaseContext{
			ReleaseID:  "rel-1",
			ReleaseDir: relDir,
			Artifact:   art,
		})
		if err != nil {
			t.Fatalf("ProvisionService(fdd) error: %v", err)
		}
		wantExec := []string{"/opt/runtimes/dotnet/8.0.14/runtime/dotnet", "/srv/apps/app_dn_fdd/releases/rel-1/OrdersApi.dll"}
		if strings.Join(unit.ExecStart, " ") != strings.Join(wantExec, " ") {
			t.Errorf("FDD ExecStart = %v, want %v", unit.ExecStart, wantExec)
		}
	})

	t.Run("SourceRequiresSDKRejectsRuntimeOnly", func(t *testing.T) {
		spec := runtimes.AppSpec{
			AppID:          "app_dn_src",
			ShortID:        "dnsrc",
			Name:           "BillingApi",
			ProviderID:     runtimes.ProviderDotNet,
			RuntimeVersion: "8.0.14",
			Domains:        []string{"src.example.com"},
			Port:           18102,
			Options: map[string]string{
				"deployment_mode": "source",
				"project_path":    "BillingApi.csproj",
				"entry_dll":       "BillingApi.dll",
			},
		}

		// Fails on bare host.
		if rep, err := p.ValidateRequirements(ctx, spec, bareHost); err != nil {
			t.Fatalf("ValidateRequirements(source bare) error: %v", err)
		} else if rep.Valid {
			t.Fatal("expected source mode to FAIL on bare host")
		}

		// Fails on runtime-only host (strict Runtime vs SDK separation!).
		repRT, err := p.ValidateRequirements(ctx, spec, runtimeOnlyHost)
		if err != nil {
			t.Fatalf("ValidateRequirements(source runtime-only) error: %v", err)
		}
		if repRT.Valid {
			t.Fatal("expected source mode to FAIL on runtime-only host without .NET SDK")
		}
		hasMissingSDK := false
		for _, iss := range repRT.Issues {
			if iss.Code == "MISSING_DOTNET_SDK" {
				hasMissingSDK = true
				break
			}
		}
		if !hasMissingSDK {
			t.Errorf("expected MISSING_DOTNET_SDK issue, got %+v", repRT.Issues)
		}

		// Succeeds on SDK host.
		repSDK, err := p.ValidateRequirements(ctx, spec, sdkHost)
		if err != nil {
			t.Fatalf("ValidateRequirements(source sdk) error: %v", err)
		}
		if !repSDK.Valid {
			t.Fatalf("expected source mode to SUCCEED on SDK host, got issues: %+v", repSDK.Issues)
		}

		// BuildApplication executes argv-only dotnet publish with isolated DOTNET_CLI_HOME & NUGET_PACKAGES.
		node := newFakeDotNetNode()
		node.files["/opt/runtimes/dotnet/8.0.14/sdk/dotnet"] = true
		app := runtimes.AppContext{
			Spec:        spec,
			Node:        node,
			AppDir:      "/srv/apps/app_dn_src",
			SharedDir:   "/srv/apps/app_dn_src/shared",
			SecretsPath: "/etc/platform/secrets/app_dn_src.env",
			Username:    "app_dnsrc",
			GroupName:   "app_dnsrc",
		}
		relDir := "/srv/apps/app_dn_src/releases/rel-5"
		if _, err := p.BuildApplication(ctx, app, relDir, &logBuffer{}); err != nil {
			t.Fatalf("BuildApplication(source) error: %v", err)
		}
		var pubReq *runtimes.CommandRequest
		for i := range node.commands {
			if len(node.commands[i].Command) >= 2 && node.commands[i].Command[0] == "/opt/runtimes/dotnet/8.0.14/sdk/dotnet" && node.commands[i].Command[1] == "publish" {
				pubReq = &node.commands[i]
				break
			}
		}
		if pubReq == nil {
			t.Fatalf("expected dotnet publish argv command, ran: %+v", node.commands)
		}
		if pubReq.Env["DOTNET_CLI_HOME"] != "/srv/apps/app_dn_src/shared/dotnet-home" || pubReq.Env["NUGET_PACKAGES"] != "/srv/apps/app_dn_src/shared/nuget" {
			t.Errorf("expected isolated DOTNET_CLI_HOME and NUGET_PACKAGES, got %+v", pubReq.Env)
		}

		// Fails when SDK binary is absent on node.
		nodeNoSDK := newFakeDotNetNode()
		nodeNoSDK.files["/opt/runtimes/dotnet/8.0.14/sdk/dotnet"] = false
		appNoSDK := app
		appNoSDK.Node = nodeNoSDK
		if _, err := p.BuildApplication(ctx, appNoSDK, relDir, &logBuffer{}); !errors.Is(err, runtimes.ErrVersionNotInstalled) {
			t.Fatalf("expected ErrVersionNotInstalled when SDK binary missing, got %v", err)
		}
	})
}

func TestDotNetProviderKestrelLocalhostAndUnixSocket(t *testing.T) {
	ctx := context.Background()
	p := dotnet.NewProvider()
	node := newFakeDotNetNode()

	// Localhost Kestrel binding + ASPNETCORE_ENVIRONMENT=Staging + forwarded headers enabled.
	httpApp := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:      "app_dn_http",
			ShortID:    "dnhttp",
			Name:       "WebPortal",
			ProviderID: runtimes.ProviderDotNet,
			Domains:    []string{"portal.example.com"},
			Port:       18110,
			Options: map[string]string{
				"deployment_mode":        "scd",
				"aspnetcore_environment": "Staging",
			},
		},
		Node:      node,
		AppDir:    "/srv/apps/app_dn_http",
		SharedDir: "/srv/apps/app_dn_http/shared",
	}
	envRes, err := p.ConfigureEnvironment(ctx, httpApp)
	if err != nil {
		t.Fatalf("ConfigureEnvironment(http) error: %v", err)
	}
	if envRes.Environment["ASPNETCORE_URLS"] != "http://127.0.0.1:18110" {
		t.Errorf("ASPNETCORE_URLS = %q, want http://127.0.0.1:18110", envRes.Environment["ASPNETCORE_URLS"])
	}
	if envRes.Environment["ASPNETCORE_ENVIRONMENT"] != "Staging" {
		t.Errorf("ASPNETCORE_ENVIRONMENT = %q, want Staging", envRes.Environment["ASPNETCORE_ENVIRONMENT"])
	}
	if envRes.Environment["ASPNETCORE_FORWARDEDHEADERS_ENABLED"] != "true" {
		t.Errorf("ASPNETCORE_FORWARDEDHEADERS_ENABLED = %q, want true", envRes.Environment["ASPNETCORE_FORWARDEDHEADERS_ENABLED"])
	}

	httpSite, err := p.GenerateNginxConfig(ctx, httpApp, runtimes.UpstreamTarget{Kind: runtimes.UpstreamHTTP, Host: "127.0.0.1", Port: 18110})
	if err != nil {
		t.Fatalf("GenerateNginxConfig(http) error: %v", err)
	}
	if httpSite.Upstream.Kind != runtimes.UpstreamHTTP || httpSite.Upstream.Port != 18110 {
		t.Errorf("unexpected HTTP upstream: %+v", httpSite.Upstream)
	}

	// Unix socket Kestrel binding.
	sockApp := httpApp
	sockApp.Spec.Options = map[string]string{
		"deployment_mode":   "scd",
		"kestrel_transport": "unix_socket",
		"unix_socket":       "/srv/apps/app_dn_http/shared/kestrel.sock",
	}
	sockEnv, err := p.ConfigureEnvironment(ctx, sockApp)
	if err != nil {
		t.Fatalf("ConfigureEnvironment(unix_socket) error: %v", err)
	}
	if sockEnv.Environment["ASPNETCORE_URLS"] != "http://unix:/srv/apps/app_dn_http/shared/kestrel.sock" {
		t.Errorf("ASPNETCORE_URLS = %q, want unix socket URL", sockEnv.Environment["ASPNETCORE_URLS"])
	}
	sockSite, err := p.GenerateNginxConfig(ctx, sockApp, runtimes.UpstreamTarget{})
	if err != nil {
		t.Fatalf("GenerateNginxConfig(unix_socket) error: %v", err)
	}
	if sockSite.Upstream.Kind != runtimes.UpstreamUnixSocket || sockSite.Upstream.UnixSocketPath != "/srv/apps/app_dn_http/shared/kestrel.sock" {
		t.Errorf("unexpected UnixSocket upstream: %+v", sockSite.Upstream)
	}
	sockProbe := p.GetHealthProbeDefaults(sockApp)
	if sockProbe.Type != runtimes.ProbeCommand || len(sockProbe.Command) == 0 {
		t.Errorf("expected ProbeCommand for unix_socket health probe, got %+v", sockProbe)
	}
}

func TestDotNetProviderSystemdNotifyAndIHostedServiceWorker(t *testing.T) {
	ctx := context.Background()
	p := dotnet.NewProvider()
	node := newFakeDotNetNode()

	// Type=notify when systemd_notify=true.
	notifyApp := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:      "app_dn_notify",
			ShortID:    "dnntf",
			Name:       "NotifyApi",
			ProviderID: runtimes.ProviderDotNet,
			Port:       18120,
			Options: map[string]string{
				"deployment_mode": "scd",
				"systemd_notify":  "true",
			},
		},
		Node:        node,
		AppDir:      "/srv/apps/app_dn_notify",
		SharedDir:   "/srv/apps/app_dn_notify/shared",
		SecretsPath: "/etc/platform/secrets/app_dn_notify.env",
		Username:    "app_dnntf",
		GroupName:   "app_dnntf",
	}
	notifyUnit, err := p.ProvisionService(ctx, notifyApp, runtimes.ReleaseContext{
		ReleaseID:  "rel-1",
		ReleaseDir: "/srv/apps/app_dn_notify/releases/rel-1",
		Artifact: runtimes.BuildArtifact{
			ReleaseDir:   "/srv/apps/app_dn_notify/releases/rel-1",
			ArtifactPath: "/srv/apps/app_dn_notify/releases/rel-1/NotifyApi",
			EntryPoint:   []string{"/srv/apps/app_dn_notify/releases/rel-1/NotifyApi"},
		},
	})
	if err != nil {
		t.Fatalf("ProvisionService(notify) error: %v", err)
	}
	if notifyUnit.ServiceType != "notify" {
		t.Errorf("ServiceType = %q, want notify", notifyUnit.ServiceType)
	}

	// Default ServiceType is simple.
	simpleApp := notifyApp
	simpleApp.Spec.Options = map[string]string{"deployment_mode": "scd"}
	simpleUnit, err := p.ProvisionService(ctx, simpleApp, runtimes.ReleaseContext{
		ReleaseID:  "rel-1",
		ReleaseDir: "/srv/apps/app_dn_notify/releases/rel-1",
		Artifact: runtimes.BuildArtifact{
			ReleaseDir:   "/srv/apps/app_dn_notify/releases/rel-1",
			ArtifactPath: "/srv/apps/app_dn_notify/releases/rel-1/NotifyApi",
			EntryPoint:   []string{"/srv/apps/app_dn_notify/releases/rel-1/NotifyApi"},
		},
	})
	if err != nil {
		t.Fatalf("ProvisionService(simple) error: %v", err)
	}
	if simpleUnit.ServiceType != "simple" {
		t.Errorf("ServiceType = %q, want simple", simpleUnit.ServiceType)
	}

	// Background IHostedService worker (IsWorker: true): skips Nginx, omits ASPNETCORE_URLS.
	workerApp := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:      "app_dn_worker",
			ShortID:    "dnwrk",
			Name:       "OrderWorker",
			ProviderID: runtimes.ProviderDotNet,
			IsWorker:   true,
			Options: map[string]string{
				"deployment_mode": "scd",
				"systemd_notify":  "true",
			},
		},
		Node:        node,
		AppDir:      "/srv/apps/app_dn_worker",
		SharedDir:   "/srv/apps/app_dn_worker/shared",
		SecretsPath: "/etc/platform/secrets/app_dn_worker.env",
		Username:    "app_dnwrk",
		GroupName:   "app_dnwrk",
	}
	wEnv, err := p.ConfigureEnvironment(ctx, workerApp)
	if err != nil {
		t.Fatalf("ConfigureEnvironment(worker) error: %v", err)
	}
	if _, hasURLs := wEnv.Environment["ASPNETCORE_URLS"]; hasURLs {
		t.Errorf("expected worker to omit ASPNETCORE_URLS, got %+v", wEnv.Environment)
	}
	if wEnv.Environment["DOTNET_ENVIRONMENT"] != "Production" {
		t.Errorf("DOTNET_ENVIRONMENT = %q, want Production", wEnv.Environment["DOTNET_ENVIRONMENT"])
	}
	wSite, err := p.GenerateNginxConfig(ctx, workerApp, runtimes.UpstreamTarget{Kind: runtimes.UpstreamHTTP, Host: "127.0.0.1", Port: 5000})
	if err != nil {
		t.Fatalf("GenerateNginxConfig(worker) error: %v", err)
	}
	if wSite.Upstream.Kind != "" || len(wSite.ServerNames) != 0 {
		t.Errorf("expected worker mode to skip Nginx (empty spec), got %+v", wSite)
	}
	wUnit, err := p.ProvisionService(ctx, workerApp, runtimes.ReleaseContext{
		ReleaseID:  "rel-1",
		ReleaseDir: "/srv/apps/app_dn_worker/releases/rel-1",
		Artifact: runtimes.BuildArtifact{
			ReleaseDir:   "/srv/apps/app_dn_worker/releases/rel-1",
			ArtifactPath: "/srv/apps/app_dn_worker/releases/rel-1/OrderWorker",
			EntryPoint:   []string{"/srv/apps/app_dn_worker/releases/rel-1/OrderWorker"},
		},
	})
	if err != nil {
		t.Fatalf("ProvisionService(worker) error: %v", err)
	}
	if wUnit.UnitName != "app-dnwrk-worker.service" || wUnit.Port != 0 || wUnit.ServiceType != "notify" {
		t.Errorf("unexpected worker ServiceUnitSpec: %+v", wUnit)
	}
	wProbe := p.GetHealthProbeDefaults(workerApp)
	if wProbe.Type != runtimes.ProbeCommand || len(wProbe.Command) == 0 {
		t.Errorf("expected ProbeCommand for IHostedService worker, got %+v", wProbe)
	}
}

func TestDotNetProviderRejectsShellAndInjectionPayloads(t *testing.T) {
	ctx := context.Background()
	p := dotnet.NewProvider()
	host := runtimes.HostState{
		NodeID: "node-sdk",
		OS:     conformance.Tier1Distros[1],
		InstalledRuntimes: []runtimes.InstalledVersion{
			{ProviderID: runtimes.ProviderDotNet, Version: "8.0.14", BinaryPath: "/opt/runtimes/dotnet/8.0.14/sdk/dotnet", InstallDir: "/opt/runtimes/dotnet/8.0.14/sdk"},
		},
	}

	for _, cmd := range [][]string{
		{"sh", "-c", "dotnet publish"},
		{"bash", "-c", "dotnet publish"},
		{"env", "sh", "-c", "dotnet publish"},
	} {
		spec := runtimes.AppSpec{
			AppID:        "app_dn_bad",
			ShortID:      "dnbad",
			ProviderID:   runtimes.ProviderDotNet,
			BuildCommand: cmd,
			Options:      map[string]string{"deployment_mode": "source"},
		}
		if rep, err := p.ValidateRequirements(ctx, spec, host); err != nil {
			t.Fatalf("ValidateRequirements error: %v", err)
		} else if rep.Valid {
			t.Errorf("ValidateRequirements accepted shell build command %v", cmd)
		}
	}

	badSockSpec := runtimes.AppSpec{
		AppID:      "app_dn_sock_inj",
		ShortID:    "dnski",
		ProviderID: runtimes.ProviderDotNet,
		Domains:    []string{"safe.example.com"},
		Options: map[string]string{
			"deployment_mode":   "scd",
			"kestrel_transport": "unix_socket",
			"unix_socket":       "/tmp/evil.sock;\nreturn 200;",
		},
	}
	if rep, err := p.ValidateRequirements(ctx, badSockSpec, host); err != nil {
		t.Fatalf("ValidateRequirements(socket injection) error: %v", err)
	} else if rep.Valid {
		t.Error("ValidateRequirements accepted injection payload in unix_socket")
	}
}

func TestDotNetProviderDynamicVersionFallbackMixedHost(t *testing.T) {
	ctx := context.Background()
	p := dotnet.NewProvider()

	// Mixed host: 9.0.4 runtime-only + 8.0.14 SDK, empty RuntimeVersion.
	t.Run("SourceFiltersBySDKOnMixedHost", func(t *testing.T) {
		node := newFakeDotNetNode()
		node.installedDir = []string{"9.0.4", "8.0.14"}
		node.runtimesOut = "Microsoft.AspNetCore.App 9.0.4 [/opt/runtimes/dotnet/9.0.4/runtime/shared/Microsoft.AspNetCore.App]\n"
		node.sdksOut = "8.0.14 [/opt/runtimes/dotnet/8.0.14/sdk/sdk]\n"
		node.files = map[string]bool{
			"/opt/runtimes/dotnet/9.0.4/runtime/dotnet":  true,
			"/opt/runtimes/dotnet/9.0.4/sdk/dotnet":      false,
			"/opt/runtimes/dotnet/8.0.14/sdk/dotnet":     true,
			"/opt/runtimes/dotnet/8.0.14/runtime/dotnet": false,
		}
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      "app_dn_mixed_src",
				ShortID:    "dnmxs",
				Name:       "MixedApi",
				ProviderID: runtimes.ProviderDotNet,
				// RuntimeVersion intentionally omitted.
				Options: map[string]string{
					"deployment_mode": "source",
					"entry_dll":       "MixedApi.dll",
				},
			},
			Node:      node,
			AppDir:    "/srv/apps/app_dn_mixed_src",
			SharedDir: "/srv/apps/app_dn_mixed_src/shared",
		}
		if _, err := p.BuildApplication(ctx, app, "/srv/apps/app_dn_mixed_src/releases/rel-1", &logBuffer{}); err != nil {
			t.Fatalf("BuildApplication(source mixed host) error: %v", err)
		}
		foundSDK8014 := false
		for _, c := range node.commands {
			if len(c.Command) >= 2 && c.Command[0] == "/opt/runtimes/dotnet/8.0.14/sdk/dotnet" && c.Command[1] == "publish" {
				foundSDK8014 = true
				break
			}
		}
		if !foundSDK8014 {
			t.Fatalf("expected source build to select 8.0.14 SDK (not 9.0.4 runtime-only), ran: %+v", node.commands)
		}
	})

	// FDD with empty RuntimeVersion on host that only has 9.0.4 SDK (no runtime/dotnet) falls back to sdk/dotnet.
	t.Run("FDDFallsBackToSDKBinaryWhenRuntimeOnlyAbsent", func(t *testing.T) {
		node := newFakeDotNetNode()
		node.installedDir = []string{"9.0.4"}
		node.runtimesOut = ""
		node.sdksOut = "9.0.4 [/opt/runtimes/dotnet/9.0.4/sdk/sdk]\n"
		node.files = map[string]bool{
			"/opt/runtimes/dotnet/9.0.4/runtime/dotnet": false,
			"/opt/runtimes/dotnet/9.0.4/sdk/dotnet":     true,
		}
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      "app_dn_fdd_sdk",
				ShortID:    "dnfsk",
				Name:       "OrdersApi",
				ProviderID: runtimes.ProviderDotNet,
				Options: map[string]string{
					"deployment_mode": "fdd",
					"entry_dll":       "OrdersApi.dll",
				},
			},
			Node:      node,
			AppDir:    "/srv/apps/app_dn_fdd_sdk",
			SharedDir: "/srv/apps/app_dn_fdd_sdk/shared",
		}
		art, err := p.BuildApplication(ctx, app, "/srv/apps/app_dn_fdd_sdk/releases/rel-1", &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication(fdd sdk fallback) error: %v", err)
		}
		want := []string{"/opt/runtimes/dotnet/9.0.4/sdk/dotnet", "/srv/apps/app_dn_fdd_sdk/releases/rel-1/OrdersApi.dll"}
		if strings.Join(art.EntryPoint, " ") != strings.Join(want, " ") {
			t.Errorf("EntryPoint = %v, want %v", art.EntryPoint, want)
		}
	})

	// FDD returns ErrVersionNotInstalled when neither runtime/dotnet nor sdk/dotnet exists for version.
	t.Run("FDDReturnsErrVersionNotInstalledWhenNeitherExists", func(t *testing.T) {
		node := newFakeDotNetNode()
		node.installedDir = nil
		node.runtimesOut = ""
		node.sdksOut = ""
		node.files = map[string]bool{
			"/opt/runtimes/dotnet/8.0.14/runtime/dotnet": false,
			"/opt/runtimes/dotnet/8.0.14/sdk/dotnet":     false,
		}
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:          "app_dn_fdd_miss",
				ShortID:        "dnfms",
				Name:           "OrdersApi",
				ProviderID:     runtimes.ProviderDotNet,
				RuntimeVersion: "8.0.14",
				Options: map[string]string{
					"deployment_mode": "fdd",
					"entry_dll":       "OrdersApi.dll",
				},
			},
			Node:      node,
			AppDir:    "/srv/apps/app_dn_fdd_miss",
			SharedDir: "/srv/apps/app_dn_fdd_miss/shared",
		}
		if _, err := p.BuildApplication(ctx, app, "/srv/apps/app_dn_fdd_miss/releases/rel-1", &logBuffer{}); !errors.Is(err, runtimes.ErrVersionNotInstalled) {
			t.Fatalf("expected ErrVersionNotInstalled when neither runtime nor sdk binary exists, got %v", err)
		}
	})
}

func TestDotNetProviderProvisionServiceSourceSelfContainedFallback(t *testing.T) {
	ctx := context.Background()
	p := dotnet.NewProvider()

	app := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:      "app_dn_src_sc",
			ShortID:    "dnssc",
			Name:       "MyApi",
			ProviderID: runtimes.ProviderDotNet,
			Port:       18130,
			Options: map[string]string{
				"deployment_mode": "source",
				"self_contained":  "true",
				"binary_name":     "MyApi",
			},
		},
		AppDir:      "/srv/apps/app_dn_src_sc",
		SharedDir:   "/srv/apps/app_dn_src_sc/shared",
		SecretsPath: "/etc/platform/secrets/app_dn_src_sc.env",
		Username:    "app_dnssc",
		GroupName:   "app_dnssc",
	}

	// Empty release.Artifact.EntryPoint triggers ProvisionService fallback.
	relDir := "/srv/apps/app_dn_src_sc/releases/rel-9"
	unit, err := p.ProvisionService(ctx, app, runtimes.ReleaseContext{
		ReleaseID:  "rel-9",
		ReleaseDir: relDir,
		Artifact:   runtimes.BuildArtifact{ReleaseDir: relDir},
	})
	if err != nil {
		t.Fatalf("ProvisionService error: %v", err)
	}
	wantBin := filepath.Join(relDir, "publish", "MyApi")
	if len(unit.ExecStart) != 1 || unit.ExecStart[0] != wantBin {
		t.Errorf("ExecStart = %v, want [%s]", unit.ExecStart, wantBin)
	}
}
