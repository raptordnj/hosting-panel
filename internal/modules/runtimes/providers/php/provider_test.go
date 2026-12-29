package php_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/php"
	"github.com/hosting-panel/hosting-panel/tests/conformance"
)

type fakePHPNode struct {
	id           string
	osInfo       runtimes.OSReleaseInfo
	commands     []runtimes.CommandRequest
	files        map[string]bool
	fileModes    map[string]string
	defaultEx    bool
	optVersions  []string
	binVersions  map[string]string // binary path -> `php -v` stdout
	failCmdMatch string            // substring of argv[0] or joined argv to fail
	failExitCode int
	failStderr   string
}

func newFakePHPNode(osInfo runtimes.OSReleaseInfo) *fakePHPNode {
	return &fakePHPNode{
		id:        "node-php-1",
		osInfo:    osInfo,
		files:     map[string]bool{},
		fileModes: map[string]string{},
		defaultEx: true,
		binVersions: map[string]string{
			"/usr/bin/php8.4": "PHP 8.4.6 (cli) (built: Apr 10 2025 12:00:00) (NTS)\n",
			"/usr/bin/php8.3": "PHP 8.3.20 (cli) (built: Apr 10 2025 12:00:00) (NTS)\n",
			"/usr/bin/php8.2": "PHP 8.2.28 (cli) (built: Apr 10 2025 12:00:00) (NTS)\n",
		},
	}
}

func (n *fakePHPNode) NodeID() string { return n.id }

func (n *fakePHPNode) OSInfo(context.Context) (runtimes.OSReleaseInfo, error) {
	return n.osInfo, nil
}

func (n *fakePHPNode) FileExists(_ context.Context, path string) (bool, error) {
	if v, ok := n.files[path]; ok {
		return v, nil
	}
	if strings.HasPrefix(path, "/opt/runtimes/php/") {
		for _, v := range n.optVersions {
			if path == "/opt/runtimes/php/"+v+"/bin/php" {
				return true, nil
			}
		}
		return false, nil
	}
	if strings.HasPrefix(path, "/usr/bin/php") {
		_, ok := n.binVersions[path]
		return ok, nil
	}
	return n.defaultEx, nil
}

func (n *fakePHPNode) RunCommand(_ context.Context, req runtimes.CommandRequest) (runtimes.CommandResult, error) {
	n.commands = append(n.commands, req)
	if len(req.Command) == 0 {
		return runtimes.CommandResult{ExitCode: 1, Stderr: "empty command"}, nil
	}
	joined := strings.Join(req.Command, " ")
	if n.failCmdMatch != "" && strings.Contains(joined, n.failCmdMatch) {
		code := n.failExitCode
		if code == 0 {
			code = 1
		}
		return runtimes.CommandResult{ExitCode: code, Stderr: n.failStderr}, nil
	}
	cmd0 := req.Command[0]
	if cmd0 == "ls" && len(req.Command) >= 3 && req.Command[2] == "/opt/runtimes/php" {
		if len(n.optVersions) == 0 {
			return runtimes.CommandResult{ExitCode: 2, Stderr: "No such file or directory"}, nil
		}
		return runtimes.CommandResult{ExitCode: 0, Stdout: strings.Join(n.optVersions, "\n") + "\n"}, nil
	}
	if cmd0 == "stat" && len(req.Command) == 4 && req.Command[1] == "-c" && req.Command[2] == "%a" {
		if m, ok := n.fileModes[req.Command[3]]; ok {
			return runtimes.CommandResult{ExitCode: 0, Stdout: m + "\n"}, nil
		}
		return runtimes.CommandResult{ExitCode: 0, Stdout: "640\n"}, nil
	}
	if len(req.Command) == 2 && req.Command[1] == "-v" {
		if out, ok := n.binVersions[cmd0]; ok {
			return runtimes.CommandResult{ExitCode: 0, Stdout: out}, nil
		}
		return runtimes.CommandResult{ExitCode: 127, Stderr: "not found"}, nil
	}
	return runtimes.CommandResult{ExitCode: 0, Stdout: "ok\n"}, nil
}

type minimalMemoryNode struct {
	osInfo runtimes.OSReleaseInfo
}

func (n *minimalMemoryNode) NodeID() string { return "node-minimal-mem" }
func (n *minimalMemoryNode) OSInfo(context.Context) (runtimes.OSReleaseInfo, error) {
	return n.osInfo, nil
}
func (n *minimalMemoryNode) RunCommand(context.Context, runtimes.CommandRequest) (runtimes.CommandResult, error) {
	return runtimes.CommandResult{ExitCode: 0, Stdout: "ok"}, nil
}
func (n *minimalMemoryNode) FileExists(context.Context, string) (bool, error) {
	return true, nil
}

type logBuffer struct {
	buf bytes.Buffer
}

func (l *logBuffer) WriteLog(_ string, data []byte) error {
	_, err := l.buf.Write(data)
	return err
}

func TestPHPProviderConformanceSuiteAllTier1Distros(t *testing.T) {
	p := php.NewProvider()
	if p.ID() != runtimes.ProviderPHP {
		t.Fatalf("ID() = %q, want %q", p.ID(), runtimes.ProviderPHP)
	}
	for _, distro := range conformance.Tier1Distros {
		t.Run(distro.ID+"-"+distro.VersionID, func(t *testing.T) {
			conformance.RunProviderContractSuite(t, p, newFakePHPNode(distro))
		})
	}
	t.Run("minimal-memory-node", func(t *testing.T) {
		conformance.RunProviderContractSuite(t, p, &minimalMemoryNode{osInfo: conformance.Tier1Distros[1]})
	})
}

func TestCalculateMaxChildren(t *testing.T) {
	tests := []struct {
		name        string
		memoryMaxMB int64
		perWorkerMB int64
		want        int
	}{
		{name: "zero memory clamps to min 2", memoryMaxMB: 0, perWorkerMB: 0, want: 2},
		{name: "negative memory clamps to min 2", memoryMaxMB: -128, perWorkerMB: 48, want: 2},
		{name: "64MB headroom only clamps to min 2", memoryMaxMB: 64, perWorkerMB: 48, want: 2},
		{name: "128MB with default 48MB clamps to min 2", memoryMaxMB: 128, perWorkerMB: 0, want: 2},
		{name: "160MB yields 2 workers", memoryMaxMB: 160, perWorkerMB: 48, want: 2},
		{name: "256MB default 48MB yields 4", memoryMaxMB: 256, perWorkerMB: 0, want: 4},
		{name: "512MB default 48MB yields 9", memoryMaxMB: 512, perWorkerMB: 0, want: 9},
		{name: "512MB explicit 48MB yields 9", memoryMaxMB: 512, perWorkerMB: 48, want: 9},
		{name: "1024MB custom 64MB yields 15", memoryMaxMB: 1024, perWorkerMB: 64, want: 15},
		{name: "negative perWorker falls back to 48MB", memoryMaxMB: 512, perWorkerMB: -10, want: 9},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := php.CalculateMaxChildren(tc.memoryMaxMB, tc.perWorkerMB)
			if got != tc.want {
				t.Fatalf("CalculateMaxChildren(%d, %d) = %d, want %d", tc.memoryMaxMB, tc.perWorkerMB, got, tc.want)
			}
		})
	}
}

func TestFPMPoolSocketGroupByDistro(t *testing.T) {
	tests := []struct {
		distro    runtimes.OSReleaseInfo
		wantGroup string
	}{
		{distro: conformance.Tier1Distros[0], wantGroup: "www-data"}, // Ubuntu 22.04
		{distro: conformance.Tier1Distros[1], wantGroup: "www-data"}, // Ubuntu 24.04
		{distro: conformance.Tier1Distros[2], wantGroup: "www-data"}, // Debian 12
		{distro: conformance.Tier1Distros[3], wantGroup: "nginx"},    // Rocky 9
	}

	for _, tc := range tests {
		t.Run(tc.distro.ID+"-"+tc.distro.VersionID, func(t *testing.T) {
			gotGroup := php.NginxSocketGroup(tc.distro)
			if gotGroup != tc.wantGroup {
				t.Fatalf("NginxSocketGroup(%s %s) = %q, want %q", tc.distro.ID, tc.distro.VersionID, gotGroup, tc.wantGroup)
			}

			app := runtimes.AppContext{
				Spec: runtimes.AppSpec{
					AppID:          "app_a1b2c3",
					ShortID:        "a1b2c3",
					Name:           "shop",
					ProviderID:     runtimes.ProviderPHP,
					RuntimeVersion: "8.3.20",
					Domains:        []string{"shop.example.com"},
					MemoryMaxMB:    512,
				},
				Node:        newFakePHPNode(tc.distro),
				AppDir:      "/srv/apps/app_a1b2c3",
				SharedDir:   "/srv/apps/app_a1b2c3/shared",
				LogsDir:     "/srv/apps/app_a1b2c3/logs",
				SecretsPath: "/etc/platform/secrets/app_a1b2c3.env",
				Username:    "app_a1b2c3",
				GroupName:   "app_a1b2c3",
			}

			poolSpec, err := php.BuildFPMPoolSpec(app, tc.distro)
			if err != nil {
				t.Fatalf("BuildFPMPoolSpec error: %v", err)
			}
			rendered, err := php.RenderFPMPool(poolSpec)
			if err != nil {
				t.Fatalf("RenderFPMPool error: %v", err)
			}

			mustContain := []string{
				"[app_a1b2c3]",
				"user = app_a1b2c3",
				"group = app_a1b2c3",
				"listen = /run/php-fpm/php8.3-app_a1b2c3.sock",
				"listen.owner = app_a1b2c3",
				"listen.group = " + tc.wantGroup,
				"listen.mode = 0660",
				"pm = dynamic",
				"pm.max_children = 9",
			}
			for _, line := range mustContain {
				if !strings.Contains(rendered, line) {
					t.Errorf("rendered pool missing %q:\n%s", line, rendered)
				}
			}
		})
	}
}

func TestRenderFPMPoolRejectsInjectionInEveryField(t *testing.T) {
	baseSpec := func() php.FPMPoolSpec {
		return php.FPMPoolSpec{
			ShortID:         "a1b2c3",
			PHPVersion:      "8.3",
			User:            "app_a1b2c3",
			Group:           "app_a1b2c3",
			ListenSocket:    "/run/php-fpm/php8.3-app_a1b2c3.sock",
			ListenOwner:     "app_a1b2c3",
			ListenGroup:     "www-data",
			ListenMode:      "0660",
			MemoryMaxMB:     512,
			PerWorkerMB:     48,
			OpenBasedir:     []string{"/srv/apps/app_a1b2c3/current", "/srv/apps/app_a1b2c3/shared"},
			UploadTmpDir:    "/srv/apps/app_a1b2c3/shared/tmp/uploads",
			SessionSavePath: "/srv/apps/app_a1b2c3/shared/tmp/sessions",
			ErrorLogPath:    "/srv/apps/app_a1b2c3/logs/php-fpm.log",
			Extensions:      []string{"pdo_pgsql", "mbstring", "redis"},
		}
	}

	if _, err := php.RenderFPMPool(baseSpec()); err != nil {
		t.Fatalf("valid baseSpec failed: %v", err)
	}

	payloads := []string{
		"evil\nuser = root",
		"evil\r\nlisten.mode = 0777",
		"evil;user=root",
		"evil} [root]",
		"../etc/passwd",
		"$(whoami)",
		"evil\x00null",
		"evil[section]",
		"evil=override",
	}

	for _, payload := range payloads {
		mutators := map[string]func(*php.FPMPoolSpec){
			"ShortID":         func(s *php.FPMPoolSpec) { s.ShortID = payload },
			"PHPVersion":      func(s *php.FPMPoolSpec) { s.PHPVersion = payload },
			"User":            func(s *php.FPMPoolSpec) { s.User = payload },
			"Group":           func(s *php.FPMPoolSpec) { s.Group = payload },
			"ListenSocket":    func(s *php.FPMPoolSpec) { s.ListenSocket = "/run/php-fpm/" + payload },
			"ListenOwner":     func(s *php.FPMPoolSpec) { s.ListenOwner = payload },
			"ListenGroup":     func(s *php.FPMPoolSpec) { s.ListenGroup = payload },
			"ListenMode":      func(s *php.FPMPoolSpec) { s.ListenMode = payload },
			"OpenBasedir":     func(s *php.FPMPoolSpec) { s.OpenBasedir = []string{"/srv/apps/" + payload} },
			"UploadTmpDir":    func(s *php.FPMPoolSpec) { s.UploadTmpDir = "/srv/apps/" + payload },
			"SessionSavePath": func(s *php.FPMPoolSpec) { s.SessionSavePath = "/srv/apps/" + payload },
			"ErrorLogPath":    func(s *php.FPMPoolSpec) { s.ErrorLogPath = "/srv/apps/" + payload },
			"SlowLogPath":     func(s *php.FPMPoolSpec) { s.SlowLogPath = "/srv/apps/" + payload },
			"Extensions":      func(s *php.FPMPoolSpec) { s.Extensions = []string{"mbstring", payload} },
			"INIAdminValKey":  func(s *php.FPMPoolSpec) { s.INIAdminValues = map[string]string{payload: "1"} },
			"INIAdminVal":     func(s *php.FPMPoolSpec) { s.INIAdminValues = map[string]string{"memory_limit": payload} },
			"INIAdminFlagKey": func(s *php.FPMPoolSpec) { s.INIAdminFlags = map[string]string{payload: "on"} },
			"INIAdminFlag":    func(s *php.FPMPoolSpec) { s.INIAdminFlags = map[string]string{"display_errors": payload} },
		}
		for field, mutate := range mutators {
			spec := baseSpec()
			mutate(&spec)
			if _, err := php.RenderFPMPool(spec); err == nil {
				t.Errorf("RenderFPMPool accepted injection payload %q in field %s", payload, field)
			}
		}
	}

	// OpenBasedir smuggling via colon separator must fail closed.
	colonSpec := baseSpec()
	colonSpec.OpenBasedir = []string{"/srv/apps/app_a1b2c3/current:/etc"}
	if _, err := php.RenderFPMPool(colonSpec); err == nil {
		t.Error("expected RenderFPMPool to reject colon delimiter inside open_basedir entry")
	}

	// World-accessible listen.mode must fail closed.
	worldModeSpec := baseSpec()
	worldModeSpec.ListenMode = "0666"
	if _, err := php.RenderFPMPool(worldModeSpec); err == nil {
		t.Error("expected RenderFPMPool to reject world-accessible listen.mode 0666")
	}

	// Attempting to override open_basedir via INIAdminValues must fail closed.
	overrideSpec := baseSpec()
	overrideSpec.INIAdminValues = map[string]string{"open_basedir": "/"}
	if _, err := php.RenderFPMPool(overrideSpec); err == nil {
		t.Error("expected RenderFPMPool to reject open_basedir override via INIAdminValues")
	}

	// Trailing newline smuggling in PHPVersion must fail closed.
	trailingNL := baseSpec()
	trailingNL.PHPVersion = "8.3\n"
	if _, err := php.RenderFPMPool(trailingNL); err == nil {
		t.Error("expected RenderFPMPool to reject trailing newline in PHPVersion")
	}
}

func TestCoexistingPHPVersionsLifecycle(t *testing.T) {
	ctx := context.Background()
	p := php.NewProvider()

	// Ubuntu 24.04 with coexisting PHP 8.2, 8.3, 8.4.
	ubuntuNode := newFakePHPNode(conformance.Tier1Distros[1])
	installed, err := p.DetectInstalledVersions(ctx, ubuntuNode)
	if err != nil {
		t.Fatalf("DetectInstalledVersions error: %v", err)
	}
	if len(installed) != 3 {
		t.Fatalf("expected 3 coexisting PHP versions (8.4, 8.3, 8.2), got %d: %+v", len(installed), installed)
	}
	if installed[0].Version != "8.4.6" || !installed[0].IsDefault {
		t.Errorf("expected newest version 8.4.6 as default, got %+v", installed[0])
	}
	if installed[1].Version != "8.3.20" || installed[2].Version != "8.2.28" {
		t.Errorf("expected descending versions [8.4.6, 8.3.20, 8.2.28], got %+v", installed)
	}

	// Install on Ubuntu uses apt-get with versioned packages + extensions.
	ubuntuNode.commands = nil
	res, err := p.InstallVersion(ctx, ubuntuNode, "8.3.20", runtimes.InstallOptions{
		Extensions: []string{"pgsql", "mbstring", "redis"},
	})
	if err != nil {
		t.Fatalf("InstallVersion(Ubuntu) error: %v", err)
	}
	if res.Version != "8.3.20" || res.BinaryPath != "/usr/bin/php8.3" {
		t.Errorf("unexpected Ubuntu InstallResult: %+v", res)
	}
	if len(ubuntuNode.commands) == 0 || ubuntuNode.commands[0].Command[0] != "apt-get" {
		t.Fatalf("expected apt-get install command on Ubuntu, got %+v", ubuntuNode.commands)
	}
	joinedApt := strings.Join(ubuntuNode.commands[0].Command, " ")
	for _, pkg := range []string{"php8.3-fpm", "php8.3-cli", "php8.3-pgsql", "php8.3-mbstring", "php8.3-redis"} {
		if !strings.Contains(joinedApt, pkg) {
			t.Errorf("expected apt-get args to include %q, got %q", pkg, joinedApt)
		}
	}

	// Reject injected extension name during InstallVersion.
	if _, err := p.InstallVersion(ctx, ubuntuNode, "8.3.20", runtimes.InstallOptions{
		Extensions: []string{"redis;rm -rf /"},
	}); !errors.Is(err, runtimes.ErrInvalidInput) {
		t.Errorf("expected ErrInvalidInput for injected extension, got %v", err)
	}

	// Install on Rocky 9 uses dnf with Remi coexisting SCL package naming.
	rockyNode := newFakePHPNode(conformance.Tier1Distros[3])
	rockyNode.binVersions = map[string]string{
		"/usr/bin/php83": "PHP 8.3.20 (cli) (built: Apr 10 2025 12:00:00) (NTS)\n",
		"/usr/bin/php82": "PHP 8.2.28 (cli) (built: Apr 10 2025 12:00:00) (NTS)\n",
	}
	rockyRes, err := p.InstallVersion(ctx, rockyNode, "8.4.6", runtimes.InstallOptions{
		Extensions: []string{"pgsql", "mbstring"},
	})
	if err != nil {
		t.Fatalf("InstallVersion(Rocky 9) error: %v", err)
	}
	if rockyRes.BinaryPath != "/usr/bin/php84" {
		t.Errorf("expected Rocky 9 binary /usr/bin/php84, got %q", rockyRes.BinaryPath)
	}
	if len(rockyNode.commands) == 0 || rockyNode.commands[0].Command[0] != "dnf" {
		t.Fatalf("expected dnf install command on Rocky 9, got %+v", rockyNode.commands)
	}
	joinedDnf := strings.Join(rockyNode.commands[0].Command, " ")
	for _, pkg := range []string{"php84-php-fpm", "php84-php-cli", "php84-php-pgsql", "php84-php-mbstring"} {
		if !strings.Contains(joinedDnf, pkg) {
			t.Errorf("expected dnf args to include %q, got %q", pkg, joinedDnf)
		}
	}

	// Upgrade keeping previous coexisting version.
	up, err := p.UpgradeVersion(ctx, ubuntuNode, "8.2.28", "8.4.6", runtimes.UpgradeOptions{KeepPrevious: true})
	if err != nil {
		t.Fatalf("UpgradeVersion error: %v", err)
	}
	if up.FromVersion != "8.2.28" || up.ToVersion != "8.4.6" {
		t.Errorf("unexpected UpgradeResult: %+v", up)
	}

	// Uninstall installed version succeeds.
	if err := p.UninstallVersion(ctx, ubuntuNode, "8.2.28", runtimes.UninstallOptions{}); err != nil {
		t.Fatalf("UninstallVersion(8.2.28) error: %v", err)
	}
}

func TestComposerAuthNeverInArgv(t *testing.T) {
	ctx := context.Background()
	p := php.NewProvider()
	secretToken := "ghp_super_secret_composer_token_987654"
	authJSON := `{"github-oauth":{"github.com":"` + secretToken + `"}}`

	t.Run("COMPOSER_AUTH env mode", func(t *testing.T) {
		node := newFakePHPNode(conformance.Tier1Distros[1])
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:          "app_composer_env",
				ShortID:        "cmp1",
				Name:           "billing-api",
				ProviderID:     runtimes.ProviderPHP,
				RuntimeVersion: "8.3.20",
				Framework:      "laravel",
				Domains:        []string{"billing.example.com"},
				MemoryMaxMB:    512,
				Options: map[string]string{
					"composer_auth": authJSON,
				},
			},
			Node:        node,
			AppDir:      "/srv/apps/app_composer_env",
			SharedDir:   "/srv/apps/app_composer_env/shared",
			LogsDir:     "/srv/apps/app_composer_env/logs",
			SecretsPath: "/etc/platform/secrets/app_composer_env.env",
			Username:    "app_cmp1",
			GroupName:   "app_cmp1",
		}

		logs := &logBuffer{}
		art, err := p.BuildApplication(ctx, app, "/srv/apps/app_composer_env/releases/rel-1", logs)
		if err != nil {
			t.Fatalf("BuildApplication error: %v", err)
		}

		sawComposer := false
		for _, req := range node.commands {
			// Secret token must NEVER appear in ANY CLI argv!
			for _, arg := range req.Command {
				if strings.Contains(arg, secretToken) || strings.Contains(arg, "COMPOSER_AUTH") {
					t.Fatalf("Composer secret leaked in CLI argv: %v", req.Command)
				}
			}
			if len(req.Command) >= 4 && req.Command[0] == "composer" &&
				req.Command[1] == "install" && req.Command[2] == "--no-dev" && req.Command[3] == "--optimize-autoloader" {
				sawComposer = true
				if req.Env["COMPOSER_AUTH"] != authJSON {
					t.Errorf("expected COMPOSER_AUTH env var on composer install command, got %q", req.Env["COMPOSER_AUTH"])
				}
			}
		}
		if !sawComposer {
			t.Fatalf("expected composer install --no-dev --optimize-autoloader invocation; commands=%+v", node.commands)
		}
		if strings.Contains(logs.buf.String(), secretToken) {
			t.Fatal("Composer secret leaked into build logs")
		}
		for k, v := range art.Metadata {
			if strings.Contains(v, secretToken) {
				t.Fatalf("Composer secret leaked into artifact metadata[%s]", k)
			}
		}
		if art.Metadata["composer_auth_mode"] != "env" {
			t.Errorf("expected composer_auth_mode=env, got %q", art.Metadata["composer_auth_mode"])
		}
	})

	t.Run("0640 auth.json file mode", func(t *testing.T) {
		node := newFakePHPNode(conformance.Tier1Distros[1])
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:          "app_composer_file",
				ShortID:        "cmp2",
				Name:           "billing-api",
				ProviderID:     runtimes.ProviderPHP,
				RuntimeVersion: "8.3.20",
				Framework:      "laravel",
				Domains:        []string{"billing2.example.com"},
				MemoryMaxMB:    512,
				Options: map[string]string{
					"composer_auth_json_path": "/etc/platform/secrets/app_composer_file/auth.json",
				},
			},
			Node:        node,
			AppDir:      "/srv/apps/app_composer_file",
			SharedDir:   "/srv/apps/app_composer_file/shared",
			LogsDir:     "/srv/apps/app_composer_file/logs",
			SecretsPath: "/etc/platform/secrets/app_composer_file.env",
			Username:    "app_cmp2",
			GroupName:   "app_cmp2",
		}

		art, err := p.BuildApplication(ctx, app, "/srv/apps/app_composer_file/releases/rel-1", &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication error: %v", err)
		}
		if art.Metadata["composer_auth_mode"] != "auth_json_0640" {
			t.Errorf("expected composer_auth_mode=auth_json_0640, got %q", art.Metadata["composer_auth_mode"])
		}
		sawComposerHome := false
		for _, req := range node.commands {
			if len(req.Command) > 0 && req.Command[0] == "composer" {
				if req.Env["COMPOSER_HOME"] == "/etc/platform/secrets/app_composer_file" {
					sawComposerHome = true
				}
			}
		}
		if !sawComposerHome {
			t.Error("expected COMPOSER_HOME pointing to directory of 0640 auth.json")
		}
	})

	t.Run("rejects world-readable 0644 auth.json file", func(t *testing.T) {
		node := newFakePHPNode(conformance.Tier1Distros[1])
		authPath := "/etc/platform/secrets/app_composer_badmode/auth.json"
		node.fileModes[authPath] = "644"
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:          "app_composer_badmode",
				ShortID:        "cmp3",
				Name:           "billing-api",
				ProviderID:     runtimes.ProviderPHP,
				RuntimeVersion: "8.3.20",
				Framework:      "laravel",
				Options: map[string]string{
					"composer_auth_json_path": authPath,
				},
			},
			Node:        node,
			AppDir:      "/srv/apps/app_composer_badmode",
			SharedDir:   "/srv/apps/app_composer_badmode/shared",
			LogsDir:     "/srv/apps/app_composer_badmode/logs",
			SecretsPath: "/etc/platform/secrets/app_composer_badmode.env",
			Username:    "app_cmp3",
			GroupName:   "app_cmp3",
		}
		if _, err := p.BuildApplication(ctx, app, "/srv/apps/app_composer_badmode/releases/rel-1", &logBuffer{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for 0644 auth.json, got %v", err)
		}
	})

	t.Run("rejects credentials in custom install argv", func(t *testing.T) {
		spec := runtimes.AppSpec{
			AppID:          "app_bad_argv",
			ShortID:        "bad1",
			ProviderID:     runtimes.ProviderPHP,
			RuntimeVersion: "8.3.20",
			Framework:      "laravel",
			InstallCommand: []string{"composer", "config", "github-oauth.github.com", secretToken},
		}
		rep, err := p.ValidateRequirements(ctx, spec, runtimes.HostState{OS: conformance.Tier1Distros[1]})
		if err != nil {
			t.Fatalf("ValidateRequirements error: %v", err)
		}
		if rep.Valid {
			t.Fatal("expected ValidateRequirements to reject Composer auth token in InstallCommand argv")
		}
	})

	t.Run("rejects malformed composer_auth JSON", func(t *testing.T) {
		spec := runtimes.AppSpec{
			AppID:          "app_bad_json",
			ShortID:        "bad2",
			ProviderID:     runtimes.ProviderPHP,
			RuntimeVersion: "8.3.20",
			Options:        map[string]string{"composer_auth": "not-json"},
		}
		rep, err := p.ValidateRequirements(ctx, spec, runtimes.HostState{OS: conformance.Tier1Distros[1]})
		if err != nil {
			t.Fatalf("ValidateRequirements error: %v", err)
		}
		if rep.Valid {
			t.Fatal("expected ValidateRequirements to reject invalid JSON in composer_auth")
		}
	})
}

func TestLaravelAutomationAndStrictMigrationPolicy(t *testing.T) {
	ctx := context.Background()
	p := php.NewProvider()

	makeLaravelApp := func(node *fakePHPNode, policy string) runtimes.AppContext {
		opts := map[string]string{}
		if policy != "" {
			opts["migration_policy"] = policy
		}
		return runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:          "app_billing",
				ShortID:        "bill1",
				Name:           "billing-api",
				ProviderID:     runtimes.ProviderPHP,
				RuntimeVersion: "8.3.20",
				Framework:      "laravel",
				Domains:        []string{"billing.example.com"},
				MemoryMaxMB:    512,
				Options:        opts,
			},
			Node:        node,
			AppDir:      "/srv/apps/app_billing",
			SharedDir:   "/srv/apps/app_billing/shared",
			LogsDir:     "/srv/apps/app_billing/logs",
			SecretsPath: "/etc/platform/secrets/app_billing.env",
			Username:    "app_bill1",
			GroupName:   "app_bill1",
		}
	}

	t.Run("default MANUAL_ONLY skips artisan migrate and records audit", func(t *testing.T) {
		node := newFakePHPNode(conformance.Tier1Distros[1])
		logs := &logBuffer{}
		art, err := p.BuildApplication(ctx, makeLaravelApp(node, ""), "/srv/apps/app_billing/releases/rel-1", logs)
		if err != nil {
			t.Fatalf("BuildApplication error: %v", err)
		}

		if art.Metadata["migration_policy"] != string(php.MigrationPolicyManualOnly) {
			t.Errorf("migration_policy = %q, want MANUAL_ONLY", art.Metadata["migration_policy"])
		}
		if art.Metadata["migration_audit"] != php.MigrationsSkippedAuditMessage {
			t.Errorf("migration_audit = %q, want %q", art.Metadata["migration_audit"], php.MigrationsSkippedAuditMessage)
		}
		if art.Metadata["irreversible_migration_ran"] != "false" {
			t.Errorf("irreversible_migration_ran = %q, want false", art.Metadata["irreversible_migration_ran"])
		}
		if !strings.Contains(logs.buf.String(), "migrations skipped by policy") {
			t.Errorf("expected build logs to include 'migrations skipped by policy', got: %s", logs.buf.String())
		}

		requiredSteps := map[string]bool{
			"composer install --no-dev --optimize-autoloader": false,
			"artisan storage:link":                            false,
			"artisan config:cache":                            false,
			"artisan route:cache":                             false,
			"artisan view:cache":                              false,
		}
		for _, req := range node.commands {
			joined := strings.Join(req.Command, " ")
			if strings.Contains(joined, "artisan migrate") {
				t.Fatalf("MANUAL_ONLY policy MUST NEVER execute artisan migrate, but ran: %v", req.Command)
			}
			for step := range requiredSteps {
				if strings.Contains(joined, step) {
					requiredSteps[step] = true
				}
			}
		}
		for step, ran := range requiredSteps {
			if !ran {
				t.Errorf("expected Laravel build to run %q; commands=%+v", step, node.commands)
			}
		}
	})

	t.Run("MANUAL_ONLY blocks artisan migrate smuggled via BuildCommand", func(t *testing.T) {
		node := newFakePHPNode(conformance.Tier1Distros[1])
		app := makeLaravelApp(node, "MANUAL_ONLY")
		app.Spec.BuildCommand = []string{"/usr/bin/php8.3", "artisan", "migrate", "--force"}

		rep, err := p.ValidateRequirements(ctx, app.Spec, runtimes.HostState{OS: conformance.Tier1Distros[1]})
		if err != nil {
			t.Fatalf("ValidateRequirements error: %v", err)
		}
		if rep.Valid {
			t.Fatal("expected ValidateRequirements to reject artisan migrate in BuildCommand under MANUAL_ONLY")
		}
		if _, err := p.BuildApplication(ctx, app, "/srv/apps/app_billing/releases/rel-1", &logBuffer{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Fatalf("expected BuildApplication to fail closed on smuggled artisan migrate, got %v", err)
		}

		// Also reject inline php -r (both split and attached -r<code>) migrate smuggling under MANUAL_ONLY.
		inlineApp := makeLaravelApp(node, "MANUAL_ONLY")
		inlineApp.Spec.BuildCommand = []string{"/usr/bin/php8.3", "-r", "Artisan::call('migrate');"}
		if _, err := p.BuildApplication(ctx, inlineApp, "/srv/apps/app_billing/releases/rel-1", &logBuffer{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Fatalf("expected BuildApplication to reject inline php -r migrate under MANUAL_ONLY, got %v", err)
		}
		attachedInline := makeLaravelApp(node, "MANUAL_ONLY")
		attachedInline.Spec.BuildCommand = []string{"/usr/bin/php8.3", "-rArtisan::call('migrate');"}
		if _, err := p.BuildApplication(ctx, attachedInline, "/srv/apps/app_billing/releases/rel-1", &logBuffer{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Fatalf("expected BuildApplication to reject attached -r<code> migrate under MANUAL_ONLY, got %v", err)
		}
	})

	t.Run("AUTO_WITH_SNAPSHOT supports mysql mysqldump without CLI password", func(t *testing.T) {
		node := newFakePHPNode(conformance.Tier1Distros[1])
		app := makeLaravelApp(node, "AUTO_WITH_SNAPSHOT")
		app.Spec.Options["db_engine"] = "mysql"
		art, err := p.BuildApplication(ctx, app, "/srv/apps/app_billing/releases/rel-mysql", &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication(AUTO_WITH_SNAPSHOT mysql) error: %v", err)
		}
		if art.Metadata["irreversible_migration_ran"] != "true" || art.Metadata["migration_snapshot_taken"] != "true" {
			t.Errorf("unexpected metadata: %+v", art.Metadata)
		}
		snapIdx, migIdx := -1, -1
		for i, req := range node.commands {
			if req.Command[0] == "mysqldump" {
				snapIdx = i
				for _, arg := range req.Command {
					if strings.HasPrefix(arg, "-p") || strings.Contains(arg, "--password") {
						t.Fatalf("mysqldump must never pass DB password in argv: %v", req.Command)
					}
				}
			}
			if strings.Contains(strings.Join(req.Command, " "), "artisan migrate --force") {
				migIdx = i
			}
		}
		if snapIdx < 0 || migIdx < 0 || snapIdx >= migIdx {
			t.Fatalf("expected mysqldump strictly before artisan migrate --force; commands=%+v", node.commands)
		}
	})

	t.Run("AUTO_WITH_SNAPSHOT takes DB snapshot before artisan migrate --force", func(t *testing.T) {
		node := newFakePHPNode(conformance.Tier1Distros[1])
		logs := &logBuffer{}
		art, err := p.BuildApplication(ctx, makeLaravelApp(node, "AUTO_WITH_SNAPSHOT"), "/srv/apps/app_billing/releases/rel-2", logs)
		if err != nil {
			t.Fatalf("BuildApplication(AUTO_WITH_SNAPSHOT) error: %v", err)
		}

		if art.Metadata["irreversible_migration_ran"] != "true" {
			t.Errorf("irreversible_migration_ran = %q, want true", art.Metadata["irreversible_migration_ran"])
		}
		if art.Metadata["migration_snapshot_taken"] != "true" {
			t.Errorf("migration_snapshot_taken = %q, want true", art.Metadata["migration_snapshot_taken"])
		}
		if art.Metadata["pre_migration_snapshot"] == "" {
			t.Error("expected non-empty pre_migration_snapshot path in metadata")
		}

		snapshotIdx := -1
		migrateIdx := -1
		for i, req := range node.commands {
			joined := strings.Join(req.Command, " ")
			if req.Command[0] == "pg_dump" || req.Command[0] == "mysqldump" {
				snapshotIdx = i
			}
			if strings.Contains(joined, "artisan migrate --force") {
				migrateIdx = i
			}
		}
		if snapshotIdx < 0 {
			t.Fatalf("expected pre-migration DB snapshot command before migrate; commands=%+v", node.commands)
		}
		if migrateIdx < 0 {
			t.Fatalf("expected artisan migrate --force command; commands=%+v", node.commands)
		}
		if snapshotIdx >= migrateIdx {
			t.Fatalf("snapshot command (idx %d) MUST execute strictly before artisan migrate --force (idx %d)", snapshotIdx, migrateIdx)
		}
	})

	t.Run("AUTO_WITH_SNAPSHOT aborts without running migrate if snapshot fails", func(t *testing.T) {
		node := newFakePHPNode(conformance.Tier1Distros[1])
		node.failCmdMatch = "pg_dump"
		node.failExitCode = 2
		node.failStderr = "pg_dump: connection refused"

		if _, err := p.BuildApplication(ctx, makeLaravelApp(node, "AUTO_WITH_SNAPSHOT"), "/srv/apps/app_billing/releases/rel-3", &logBuffer{}); err == nil {
			t.Fatal("expected BuildApplication to fail when pre-migration DB snapshot fails")
		}
		for _, req := range node.commands {
			if strings.Contains(strings.Join(req.Command, " "), "artisan migrate") {
				t.Fatalf("artisan migrate MUST NOT run after failed snapshot: %v", req.Command)
			}
		}
	})

	t.Run("AUTO executes artisan migrate --force and marks irreversible_migration_ran", func(t *testing.T) {
		node := newFakePHPNode(conformance.Tier1Distros[1])
		art, err := p.BuildApplication(ctx, makeLaravelApp(node, "AUTO"), "/srv/apps/app_billing/releases/rel-4", &logBuffer{})
		if err != nil {
			t.Fatalf("BuildApplication(AUTO) error: %v", err)
		}
		if art.Metadata["irreversible_migration_ran"] != "true" {
			t.Errorf("irreversible_migration_ran = %q, want true", art.Metadata["irreversible_migration_ran"])
		}
		sawMigrate := false
		for _, req := range node.commands {
			if strings.Contains(strings.Join(req.Command, " "), "artisan migrate --force") {
				sawMigrate = true
			}
		}
		if !sawMigrate {
			t.Error("expected artisan migrate --force under AUTO policy")
		}
	})

	t.Run("invalid migration policy fails closed", func(t *testing.T) {
		node := newFakePHPNode(conformance.Tier1Distros[1])
		app := makeLaravelApp(node, "YOLO_FORCE")
		rep, err := p.ValidateRequirements(ctx, app.Spec, runtimes.HostState{OS: conformance.Tier1Distros[1]})
		if err != nil {
			t.Fatalf("ValidateRequirements error: %v", err)
		}
		if rep.Valid {
			t.Fatal("expected ValidateRequirements to reject unknown migration_policy")
		}
		if _, err := p.BuildApplication(ctx, app, "/srv/apps/app_billing/releases/rel-5", &logBuffer{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for invalid migration_policy, got %v", err)
		}
	})
}

func TestLaravelCompanionUnitsAndTimers(t *testing.T) {
	ctx := context.Background()
	p := php.NewProvider()
	node := newFakePHPNode(conformance.Tier1Distros[1])

	baseApp := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:          "app_lar1",
			ShortID:        "lar1",
			Name:           "saas-app",
			ProviderID:     runtimes.ProviderPHP,
			RuntimeVersion: "8.3.20",
			Framework:      "laravel",
			Domains:        []string{"saas.example.com"},
			Port:           8000,
			MemoryMaxMB:    1024,
			CPUQuotaPct:    200,
			Options: map[string]string{
				"queue_enabled":       "true",
				"laravel_queue_names": "high,default",
				"reverb_enabled":      "true",
				"reverb_port":         "8085",
				"reverb_domain":       "ws.saas.example.com",
				"octane_enabled":      "true",
				"octane_server":       "frankenphp",
				"octane_workers":      "4",
				"scheduler_enabled":   "true",
				"scheduler_calendar":  "*-*-* *:*:00",
				"tls_enabled":         "true",
			},
		},
		Node:        node,
		AppDir:      "/srv/apps/app_lar1",
		SharedDir:   "/srv/apps/app_lar1/shared",
		LogsDir:     "/srv/apps/app_lar1/logs",
		SecretsPath: "/etc/platform/secrets/app_lar1.env",
		Username:    "app_lar1",
		GroupName:   "app_lar1",
	}
	rel := runtimes.ReleaseContext{
		ReleaseID:  "rel-1",
		ReleaseDir: "/srv/apps/app_lar1/releases/rel-1",
	}

	// Queue worker (queue:work)
	qUnit, err := php.BuildQueueWorkerUnit(baseApp, rel)
	if err != nil {
		t.Fatalf("BuildQueueWorkerUnit(queue:work) error: %v", err)
	}
	if qUnit.UnitName != "app-lar1-queue.service" || qUnit.Port != 0 {
		t.Errorf("unexpected queue unit: %+v", qUnit)
	}
	if !strings.Contains(strings.Join(qUnit.ExecStart, " "), "artisan queue:work") ||
		!strings.Contains(strings.Join(qUnit.ExecStart, " "), "--queue=high,default") {
		t.Errorf("unexpected queue ExecStart: %v", qUnit.ExecStart)
	}

	// Queue worker (Horizon)
	horizonApp := baseApp
	horizonOpts := map[string]string{"laravel_queue_mode": "horizon"}
	horizonApp.Spec.Options = horizonOpts
	hUnit, err := php.BuildQueueWorkerUnit(horizonApp, rel)
	if err != nil {
		t.Fatalf("BuildQueueWorkerUnit(horizon) error: %v", err)
	}
	if hUnit.UnitName != "app-lar1-horizon.service" || !strings.Contains(strings.Join(hUnit.ExecStart, " "), "artisan horizon") {
		t.Errorf("unexpected Horizon unit: %+v", hUnit)
	}

	// Laravel Reverb (WS server + Nginx WS proxy)
	reverbUnit, err := php.BuildReverbUnit(baseApp, rel)
	if err != nil {
		t.Fatalf("BuildReverbUnit error: %v", err)
	}
	if reverbUnit.UnitName != "app-lar1-reverb.service" || reverbUnit.Port != 8085 {
		t.Errorf("unexpected Reverb unit: %+v", reverbUnit)
	}
	if !strings.Contains(strings.Join(reverbUnit.ExecStart, " "), "artisan reverb:start --host=127.0.0.1 --port=8085") {
		t.Errorf("unexpected Reverb ExecStart: %v", reverbUnit.ExecStart)
	}
	reverbNginx, err := php.BuildReverbNginxConfig(baseApp)
	if err != nil {
		t.Fatalf("BuildReverbNginxConfig error: %v", err)
	}
	if !reverbNginx.WebSocketEnabled || reverbNginx.Upstream.Kind != runtimes.UpstreamHTTP || reverbNginx.Upstream.Port != 8085 {
		t.Errorf("unexpected Reverb Nginx config: %+v", reverbNginx)
	}
	if len(reverbNginx.ServerNames) != 1 || reverbNginx.ServerNames[0] != "ws.saas.example.com" {
		t.Errorf("unexpected Reverb ServerNames: %v", reverbNginx.ServerNames)
	}

	// Laravel Octane (Swoole / FrankenPHP / RoadRunner)
	for _, engine := range []string{"swoole", "frankenphp", "roadrunner"} {
		octApp := baseApp
		octApp.Spec.Options = map[string]string{
			"octane_enabled": "true",
			"octane_server":  engine,
			"octane_workers": "4",
		}
		octUnit, err := php.BuildOctaneUnit(octApp, rel)
		if err != nil {
			t.Fatalf("BuildOctaneUnit(%s) error: %v", engine, err)
		}
		joined := strings.Join(octUnit.ExecStart, " ")
		if !strings.Contains(joined, "artisan octane:start --server="+engine) {
			t.Errorf("expected octane --server=%s, got %v", engine, octUnit.ExecStart)
		}
	}
	// Invalid Octane engine fails closed.
	badOct := baseApp
	badOct.Spec.Options = map[string]string{"octane_enabled": "true", "octane_server": "swoole;rm -rf /"}
	if _, err := php.BuildOctaneUnit(badOct, rel); !errors.Is(err, runtimes.ErrInvalidInput) {
		t.Errorf("expected ErrInvalidInput for invalid octane_server, got %v", err)
	}

	// When Octane is enabled on primary app, ProvisionService returns Octane unit & GenerateNginxConfig proxies HTTP.
	primaryUnit, err := p.ProvisionService(ctx, baseApp, rel)
	if err != nil {
		t.Fatalf("ProvisionService(octane) error: %v", err)
	}
	if !strings.Contains(strings.Join(primaryUnit.ExecStart, " "), "artisan octane:start --server=frankenphp") {
		t.Errorf("expected primary unit to run Octane, got %v", primaryUnit.ExecStart)
	}
	octSite, err := p.GenerateNginxConfig(ctx, baseApp, runtimes.UpstreamTarget{})
	if err != nil {
		t.Fatalf("GenerateNginxConfig(octane) error: %v", err)
	}
	if octSite.Upstream.Kind != runtimes.UpstreamHTTP || octSite.Upstream.Port != 8000 {
		t.Errorf("expected HTTP upstream on port 8000 for Octane, got %+v", octSite.Upstream)
	}

	// Blue/Green alternate-port cutover on Octane overrides octane_port with active app.Spec.Port.
	bgOctApp := baseApp
	bgOctApp.Spec.Port = 18001
	bgOctApp.Spec.Options = map[string]string{
		"octane_enabled": "true",
		"octane_server":  "swoole",
		"octane_port":    "8000",
	}
	bgUnit, err := p.ProvisionService(ctx, bgOctApp, rel)
	if err != nil {
		t.Fatalf("ProvisionService(octane blue/green) error: %v", err)
	}
	if bgUnit.Port != 18001 || !strings.Contains(strings.Join(bgUnit.ExecStart, " "), "--port=18001") {
		t.Errorf("expected Blue/Green alternate port 18001 in Octane unit, got port=%d exec=%v", bgUnit.Port, bgUnit.ExecStart)
	}
	bgSite, err := p.GenerateNginxConfig(ctx, bgOctApp, runtimes.UpstreamTarget{Kind: runtimes.UpstreamHTTP, Host: "127.0.0.1", Port: 18001})
	if err != nil {
		t.Fatalf("GenerateNginxConfig(octane blue/green) error: %v", err)
	}
	if bgSite.Upstream.Port != 18001 {
		t.Errorf("expected Blue/Green Nginx upstream port 18001, got %+v", bgSite.Upstream)
	}

	// Scheduler systemd.timer for artisan schedule:run
	timerSpec, schedSvc, err := php.BuildSchedulerTimer(baseApp, rel)
	if err != nil {
		t.Fatalf("BuildSchedulerTimer error: %v", err)
	}
	if timerSpec.UnitName != "app-lar1-scheduler.timer" || timerSpec.ServiceUnit != "app-lar1-scheduler.service" {
		t.Errorf("unexpected timer spec: %+v", timerSpec)
	}
	if schedSvc.ServiceType != "oneshot" || !strings.Contains(strings.Join(schedSvc.ExecStart, " "), "artisan schedule:run") {
		t.Errorf("unexpected scheduler oneshot service: %+v", schedSvc)
	}
	renderedTimer, err := php.RenderTimerUnit(timerSpec)
	if err != nil {
		t.Fatalf("RenderTimerUnit error: %v", err)
	}
	if !strings.Contains(renderedTimer, "OnCalendar=*-*-* *:*:00") || !strings.Contains(renderedTimer, "Unit=app-lar1-scheduler.service") {
		t.Errorf("unexpected rendered timer:\n%s", renderedTimer)
	}
	// Timer injection fails closed.
	badTimer := timerSpec
	badTimer.OnCalendar = "minutely\nExecStart=/bin/sh"
	if _, err := php.RenderTimerUnit(badTimer); err == nil {
		t.Error("expected RenderTimerUnit to reject injected OnCalendar")
	}

	// Aggregated BuildCompanionUnits builds all enabled companions together.
	companions, err := php.BuildCompanionUnits(baseApp, rel)
	if err != nil {
		t.Fatalf("BuildCompanionUnits error: %v", err)
	}
	if companions.QueueWorker == nil || companions.Reverb == nil || companions.ReverbNginx == nil || companions.Octane == nil || companions.SchedulerTimer == nil || companions.SchedulerService == nil {
		t.Fatalf("expected all companion units populated, got %+v", companions)
	}

	// On Rocky 9, companion units resolve Remi SCL PHP binary (/usr/bin/php83).
	rockyNode := newFakePHPNode(conformance.Tier1Distros[3])
	rockyNode.binVersions = map[string]string{
		"/usr/bin/php83": "PHP 8.3.20 (cli)\n",
	}
	rockyApp := baseApp
	rockyApp.Node = rockyNode
	rockyQueue, err := php.BuildQueueWorkerUnit(rockyApp, rel)
	if err != nil {
		t.Fatalf("BuildQueueWorkerUnit(rocky) error: %v", err)
	}
	if rockyQueue.ExecStart[0] != "/usr/bin/php83" {
		t.Errorf("expected Rocky 9 companion binary /usr/bin/php83, got %q", rockyQueue.ExecStart[0])
	}
}

func TestFrameworksAndWorkerMode(t *testing.T) {
	ctx := context.Background()
	p := php.NewProvider()

	cases := []struct {
		framework   string
		wantDocRoot string
		wantEnvKey  string
		wantEnvVal  string
	}{
		{framework: "laravel", wantDocRoot: "/srv/apps/app_fw/current/public", wantEnvKey: "APP_ENV", wantEnvVal: "production"},
		{framework: "symfony", wantDocRoot: "/srv/apps/app_fw/current/public", wantEnvKey: "APP_ENV", wantEnvVal: "prod"},
		{framework: "wordpress", wantDocRoot: "/srv/apps/app_fw/current", wantEnvKey: "APP_ENV", wantEnvVal: "production"},
		{framework: "codeigniter", wantDocRoot: "/srv/apps/app_fw/current/public", wantEnvKey: "CI_ENVIRONMENT", wantEnvVal: "production"},
		{framework: "generic", wantDocRoot: "/srv/apps/app_fw/current", wantEnvKey: "APP_ENV", wantEnvVal: "production"},
	}

	for _, tc := range cases {
		t.Run(tc.framework, func(t *testing.T) {
			node := newFakePHPNode(conformance.Tier1Distros[1])
			app := runtimes.AppContext{
				Spec: runtimes.AppSpec{
					AppID:          "app_fw",
					ShortID:        "fw1",
					Name:           "demo-" + tc.framework,
					ProviderID:     runtimes.ProviderPHP,
					RuntimeVersion: "8.3.20",
					Framework:      tc.framework,
					Domains:        []string{"demo.example.com"},
					MemoryMaxMB:    512,
				},
				Node:        node,
				AppDir:      "/srv/apps/app_fw",
				SharedDir:   "/srv/apps/app_fw/shared",
				LogsDir:     "/srv/apps/app_fw/logs",
				SecretsPath: "/etc/platform/secrets/app_fw.env",
				Username:    "app_fw1",
				GroupName:   "app_fw1",
			}

			envRes, err := p.ConfigureEnvironment(ctx, app)
			if err != nil {
				t.Fatalf("ConfigureEnvironment(%s) error: %v", tc.framework, err)
			}
			if envRes.Environment[tc.wantEnvKey] != tc.wantEnvVal {
				t.Errorf("%s env[%s] = %q, want %q", tc.framework, tc.wantEnvKey, envRes.Environment[tc.wantEnvKey], tc.wantEnvVal)
			}

			art, err := p.BuildApplication(ctx, app, "/srv/apps/app_fw/releases/rel-1", &logBuffer{})
			if err != nil {
				t.Fatalf("BuildApplication(%s) error: %v", tc.framework, err)
			}
			if art.Metadata["framework"] != tc.framework {
				t.Errorf("artifact metadata framework = %q, want %q", art.Metadata["framework"], tc.framework)
			}

			site, err := p.GenerateNginxConfig(ctx, app, runtimes.UpstreamTarget{})
			if err != nil {
				t.Fatalf("GenerateNginxConfig(%s) error: %v", tc.framework, err)
			}
			if site.Upstream.Kind != runtimes.UpstreamFastCGI {
				t.Errorf("expected FastCGI upstream for %s, got %q", tc.framework, site.Upstream.Kind)
			}
			if site.Upstream.UnixSocketPath != "/run/php-fpm/php8.3-app_fw1.sock" {
				t.Errorf("unexpected FastCGI socket path %q", site.Upstream.UnixSocketPath)
			}
			if site.StaticRoot != tc.wantDocRoot {
				t.Errorf("StaticRoot = %q, want %q", site.StaticRoot, tc.wantDocRoot)
			}
		})
	}

	// Worker-only PHP app skips Nginx config and uses command health probe.
	workerApp := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:          "app_php_worker",
			ShortID:        "wrk1",
			ProviderID:     runtimes.ProviderPHP,
			RuntimeVersion: "8.3.20",
			Framework:      "laravel",
			IsWorker:       true,
		},
		Node:        newFakePHPNode(conformance.Tier1Distros[1]),
		AppDir:      "/srv/apps/app_php_worker",
		SharedDir:   "/srv/apps/app_php_worker/shared",
		LogsDir:     "/srv/apps/app_php_worker/logs",
		SecretsPath: "/etc/platform/secrets/app_php_worker.env",
		Username:    "app_wrk1",
		GroupName:   "app_wrk1",
	}
	site, err := p.GenerateNginxConfig(ctx, workerApp, runtimes.UpstreamTarget{})
	if err != nil {
		t.Fatalf("GenerateNginxConfig(worker) error: %v", err)
	}
	if site.AppID != "" || len(site.ServerNames) != 0 {
		t.Errorf("expected empty NginxSiteSpec for worker, got %+v", site)
	}
	probe := p.GetHealthProbeDefaults(workerApp)
	if probe.Type != runtimes.ProbeCommand || len(probe.Command) == 0 {
		t.Errorf("expected command health probe for worker, got %+v", probe)
	}
}

func TestValidationRejectsInjectionShellAndMissingVersion(t *testing.T) {
	ctx := context.Background()
	p := php.NewProvider()
	host := runtimes.HostState{
		NodeID: "node-1",
		OS:     conformance.Tier1Distros[1],
		InstalledRuntimes: []runtimes.InstalledVersion{
			{ProviderID: runtimes.ProviderPHP, Version: "8.3.20", BinaryPath: "/usr/bin/php8.3"},
		},
	}

	// Missing requested version when hostState reports installed runtimes.
	missingVer := runtimes.AppSpec{
		AppID:          "app_ver",
		ShortID:        "ver1",
		ProviderID:     runtimes.ProviderPHP,
		RuntimeVersion: "8.4.6",
		Domains:        []string{"ver.example.com"},
	}
	rep, err := p.ValidateRequirements(ctx, missingVer, host)
	if err != nil {
		t.Fatalf("ValidateRequirements error: %v", err)
	}
	if rep.Valid {
		t.Fatal("expected ValidateRequirements to fail when requested PHP 8.4.6 is not installed on host")
	}

	// Shell invocation in BuildCommand fails closed.
	shellSpec := runtimes.AppSpec{
		AppID:          "app_shell",
		ShortID:        "sh1",
		ProviderID:     runtimes.ProviderPHP,
		RuntimeVersion: "8.3.20",
		BuildCommand:   []string{"sh", "-c", "composer install"},
	}
	rep, err = p.ValidateRequirements(ctx, shellSpec, host)
	if err != nil {
		t.Fatalf("ValidateRequirements error: %v", err)
	}
	if rep.Valid {
		t.Fatal("expected ValidateRequirements to reject sh -c in BuildCommand")
	}

	// Injection payloads in provider options fail closed (Review Focus #2).
	badOptions := []map[string]string{
		{"open_basedir": "/srv/apps/app1;user=root"},
		{"open_basedir": "/srv/apps/app1\nlisten.mode=0777"},
		{"open_basedir": "/srv/apps/../etc/passwd"},
		{"open_basedir": "/srv/apps/$(whoami)"},
		{"open_basedir": "/srv/apps/app1\x00"},
		{"extensions": "mbstring,redis;rm -rf /"},
		{"extensions": "mbstring,evil}"},
		{"extensions": "mbstring,../evil"},
		{"extensions": "mbstring,$(id)"},
		{"upload_tmp_dir": "/tmp/a;b"},
		{"session_save_path": "/tmp/a\nb"},
		{"extra_headers": "X-Test: ok;\nreturn 200;"},
		{"static_locations": "/assets/=/srv/apps/../etc"},
	}
	for _, opts := range badOptions {
		spec := runtimes.AppSpec{
			AppID:          "app_inj",
			ShortID:        "inj1",
			ProviderID:     runtimes.ProviderPHP,
			RuntimeVersion: "8.3.20",
			Domains:        []string{"inj.example.com"},
			Options:        opts,
		}
		rep, err := p.ValidateRequirements(ctx, spec, host)
		if err != nil {
			t.Fatalf("ValidateRequirements(%v) error: %v", opts, err)
		}
		if rep.Valid {
			t.Errorf("expected ValidateRequirements to reject injected options %v", opts)
		}
	}
}

func TestLifecycleMetricsAndRollback(t *testing.T) {
	ctx := context.Background()
	p := php.NewProvider()
	node := newFakePHPNode(conformance.Tier1Distros[1])

	app := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:          "app_ops",
			ShortID:        "ops1",
			ProviderID:     runtimes.ProviderPHP,
			RuntimeVersion: "8.3.20",
			MemoryMaxMB:    512,
		},
		Node:      node,
		AppDir:    "/srv/apps/app_ops",
		SharedDir: "/srv/apps/app_ops/shared",
		LogsDir:   "/srv/apps/app_ops/logs",
		Username:  "app_ops1",
		GroupName: "app_ops1",
	}

	if err := p.ManageLifecycle(ctx, app, runtimes.LifecycleReload); err != nil {
		t.Fatalf("ManageLifecycle(reload) error: %v", err)
	}
	if len(node.commands) == 0 || node.commands[len(node.commands)-1].Command[0] != "systemctl" {
		t.Errorf("expected systemctl command for ManageLifecycle, got %+v", node.commands)
	}

	metrics, err := p.GetRuntimeMetrics(ctx, app)
	if err != nil {
		t.Fatalf("GetRuntimeMetrics error: %v", err)
	}
	if metrics.ProviderID != runtimes.ProviderPHP || metrics.ActiveWorkers != 9 {
		t.Errorf("unexpected metrics: %+v", metrics)
	}

	// PrepareRollback fails with ErrNotFound if target release dir does not exist on node.
	node.files["/srv/apps/app_ops/releases/rel-missing"] = false
	err = p.PrepareRollback(ctx, app, runtimes.ReleaseContext{
		ReleaseID:  "rel-missing",
		ReleaseDir: "/srv/apps/app_ops/releases/rel-missing",
	})
	if !errors.Is(err, runtimes.ErrNotFound) {
		t.Errorf("expected ErrNotFound for missing rollback target, got %v", err)
	}
}

func TestUpgradeVersionSameMinorKeepPreviousFalseDoesNotUninstall(t *testing.T) {
	ctx := context.Background()
	p := php.NewProvider()

	cases := []struct {
		name        string
		installedV  string
		fromVersion string
		toVersion   string
		wantRemove  bool
	}{
		{name: "minor to full same minor (8.3 -> 8.3.20)", installedV: "8.3.20", fromVersion: "8.3", toVersion: "8.3.20", wantRemove: false},
		{name: "full to minor same minor (8.3.20 -> 8.3)", installedV: "8.3.20", fromVersion: "8.3.20", toVersion: "8.3", wantRemove: false},
		{name: "patch upgrade same minor on distro pkg (8.3.19 -> 8.3.20)", installedV: "8.3.19", fromVersion: "8.3.19", toVersion: "8.3.20", wantRemove: false},
		{name: "cross-minor upgrade removes previous (8.2.28 -> 8.3.20)", installedV: "8.2.28", fromVersion: "8.2.28", toVersion: "8.3.20", wantRemove: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node := newFakePHPNode(conformance.Tier1Distros[1])
			node.binVersions = map[string]string{
				"/usr/bin/php" + php.NormalizePHPMinor(tc.installedV): "PHP " + tc.installedV + " (cli)\n",
			}

			up, err := p.UpgradeVersion(ctx, node, tc.fromVersion, tc.toVersion, runtimes.UpgradeOptions{KeepPrevious: false})
			if err != nil {
				t.Fatalf("UpgradeVersion(%s -> %s) error: %v", tc.fromVersion, tc.toVersion, err)
			}
			if up.ToVersion != "8.3.20" {
				t.Errorf("ToVersion = %q, want 8.3.20", up.ToVersion)
			}

			sawRemove := false
			for _, req := range node.commands {
				joined := strings.Join(req.Command, " ")
				if strings.Contains(joined, " remove ") {
					sawRemove = true
					if strings.Contains(joined, "php8.3") {
						t.Fatalf("UpgradeVersion uninstalled newly upgraded PHP 8.3: %v", req.Command)
					}
				}
			}
			if sawRemove != tc.wantRemove {
				t.Errorf("sawRemove = %v, want %v (commands=%+v)", sawRemove, tc.wantRemove, node.commands)
			}
		})
	}
}

func TestShortIDEdgeCasesAndManageLifecycleValidation(t *testing.T) {
	ctx := context.Background()
	p := php.NewProvider()

	for _, bad := range []string{"app_", "app_-foo", "app_a", strings.Repeat("a", 29), "evil\n--all", "foo;bar", "../etc"} {
		if _, err := php.PoolName(bad); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("PoolName(%q) error = %v, want ErrInvalidInput", bad, err)
		}
	}
	// Max valid 28-char token produces a 32-char POSIX pool name.
	okPool, err := php.PoolName(strings.Repeat("a", 28))
	if err != nil || len(okPool) != 32 {
		t.Fatalf("PoolName(28 chars) = (%q, %v), want 32-char valid pool", okPool, err)
	}

	// ManageLifecycle rejects injected ShortID before touching app.Node.
	for _, bad := range []string{"evil\n--all", "foo;bar", "../etc", "app_", "app_-foo"} {
		node := newFakePHPNode(conformance.Tier1Distros[1])
		app := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:      "app_safe",
				ShortID:    bad,
				ProviderID: runtimes.ProviderPHP,
			},
			Node: node,
		}
		if err := p.ManageLifecycle(ctx, app, runtimes.LifecycleRestart); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("ManageLifecycle(ShortID=%q) error = %v, want ErrInvalidInput", bad, err)
		}
		if len(node.commands) != 0 {
			t.Errorf("ManageLifecycle executed commands on node for invalid ShortID %q: %+v", bad, node.commands)
		}
	}
}

func TestMonorepoWorkingDirConsistentAcrossAllHooks(t *testing.T) {
	ctx := context.Background()
	p := php.NewProvider()
	node := newFakePHPNode(conformance.Tier1Distros[1])

	app := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:          "app_mono",
			ShortID:        "mono1",
			Name:           "monorepo-laravel",
			ProviderID:     runtimes.ProviderPHP,
			RuntimeVersion: "8.3.20",
			Framework:      "laravel",
			WorkingDir:     "apps/api",
			Domains:        []string{"api.mono.example.com"},
			Port:           8000,
			MemoryMaxMB:    512,
		},
		Node:        node,
		AppDir:      "/srv/apps/app_mono",
		SharedDir:   "/srv/apps/app_mono/shared",
		LogsDir:     "/srv/apps/app_mono/logs",
		SecretsPath: "/etc/platform/secrets/app_mono.env",
		Username:    "app_mono1",
		GroupName:   "app_mono1",
	}
	rel := runtimes.ReleaseContext{ReleaseID: "rel-1", ReleaseDir: "/srv/apps/app_mono/releases/rel-1"}

	art, err := p.BuildApplication(ctx, app, rel.ReleaseDir, &logBuffer{})
	if err != nil {
		t.Fatalf("BuildApplication(monorepo) error: %v", err)
	}
	if art.Metadata["document_root"] != "/srv/apps/app_mono/releases/rel-1/apps/api/public" {
		t.Errorf("document_root = %q, want .../apps/api/public", art.Metadata["document_root"])
	}

	fpmUnit, err := p.ProvisionService(ctx, app, rel)
	if err != nil {
		t.Fatalf("ProvisionService(monorepo FPM) error: %v", err)
	}
	if fpmUnit.WorkingDir != "/srv/apps/app_mono/current/apps/api" {
		t.Errorf("FPM WorkingDir = %q, want /srv/apps/app_mono/current/apps/api", fpmUnit.WorkingDir)
	}

	site, err := p.GenerateNginxConfig(ctx, app, runtimes.UpstreamTarget{})
	if err != nil {
		t.Fatalf("GenerateNginxConfig(monorepo) error: %v", err)
	}
	if site.StaticRoot != "/srv/apps/app_mono/current/apps/api/public" {
		t.Errorf("StaticRoot = %q, want /srv/apps/app_mono/current/apps/api/public", site.StaticRoot)
	}

	qUnit, err := php.BuildQueueWorkerUnit(app, rel)
	if err != nil {
		t.Fatalf("BuildQueueWorkerUnit(monorepo) error: %v", err)
	}
	if qUnit.WorkingDir != "/srv/apps/app_mono/current/apps/api" {
		t.Errorf("Queue WorkingDir = %q, want /srv/apps/app_mono/current/apps/api", qUnit.WorkingDir)
	}

	// ProvisionService falls back cleanly when both AppDir and ReleaseDir are empty.
	emptyDirApp := app
	emptyDirApp.AppDir = ""
	fallbackUnit, err := p.ProvisionService(ctx, emptyDirApp, runtimes.ReleaseContext{ReleaseID: "rel-2"})
	if err != nil {
		t.Fatalf("ProvisionService(empty dirs) error: %v", err)
	}
	if fallbackUnit.WorkingDir != "/srv/apps/app_mono1/current/apps/api" {
		t.Errorf("fallback WorkingDir = %q, want /srv/apps/app_mono1/current/apps/api", fallbackUnit.WorkingDir)
	}

	// Traversal in WorkingDir rejected consistently across all hooks.
	badWD := app
	badWD.Spec.WorkingDir = "../escape"
	if _, err := p.ConfigureEnvironment(ctx, badWD); !errors.Is(err, runtimes.ErrInvalidInput) {
		t.Errorf("ConfigureEnvironment(bad WorkingDir) = %v, want ErrInvalidInput", err)
	}
	if _, err := p.ProvisionService(ctx, badWD, rel); !errors.Is(err, runtimes.ErrInvalidInput) {
		t.Errorf("ProvisionService(bad WorkingDir) = %v, want ErrInvalidInput", err)
	}
	if _, err := p.GenerateNginxConfig(ctx, badWD, runtimes.UpstreamTarget{}); !errors.Is(err, runtimes.ErrInvalidInput) {
		t.Errorf("GenerateNginxConfig(bad WorkingDir) = %v, want ErrInvalidInput", err)
	}
}

func TestMigrationBypassFlagsComposerBinAndMaxChildrenOne(t *testing.T) {
	ctx := context.Background()
	p := php.NewProvider()
	host := runtimes.HostState{OS: conformance.Tier1Distros[1]}

	bypassCmds := [][]string{
		{"/usr/bin/php8.3", "-R", "Artisan::call('migrate');"},
		{"/usr/bin/php8.3", "-RArtisan::call('migrate');"},
		{"/usr/bin/php8.3", "-B", "Artisan::call('migrate');"},
		{"/usr/bin/php8.3", "-E", "Artisan::call('db:wipe');"},
		{"/usr/bin/php8.3", "--process-code=Artisan::call('migrate');"},
		{"/usr/bin/php8.3", "--process-begin", "Artisan::call('migrate');"},
		{"/usr/bin/php8.3", "--process-end=Artisan::call('migrate');"},
		{"/usr/bin/php8.3", "--file=artisan", "migrate", "--force"},
		{"/usr/bin/php8.3", "-fartisan", "migrate", "--force"},
		{"/usr/bin/php8.3", "-f", "/srv/apps/a/artisan", "migrate"},
	}

	for _, cmd := range bypassCmds {
		if err := php.ValidateNoMigrationBypass("build_command", cmd, php.MigrationPolicyManualOnly); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Errorf("ValidateNoMigrationBypass(%v) = %v, want ErrInvalidInput", cmd, err)
		}
	}

	// Non-Laravel BuildApplication also enforces ValidateNoMigrationBypass under MANUAL_ONLY.
	genericApp := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:          "app_gen_bypass",
			ShortID:        "gb1",
			ProviderID:     runtimes.ProviderPHP,
			RuntimeVersion: "8.3.20",
			Framework:      "generic",
			BuildCommand:   []string{"/usr/bin/php8.3", "--file=artisan", "migrate", "--force"},
		},
		Node:      newFakePHPNode(conformance.Tier1Distros[1]),
		AppDir:    "/srv/apps/app_gen_bypass",
		SharedDir: "/srv/apps/app_gen_bypass/shared",
		LogsDir:   "/srv/apps/app_gen_bypass/logs",
	}
	if _, err := p.BuildApplication(ctx, genericApp, "/srv/apps/app_gen_bypass/releases/rel-1", &logBuffer{}); !errors.Is(err, runtimes.ErrInvalidInput) {
		t.Errorf("BuildApplication(generic bypass) = %v, want ErrInvalidInput", err)
	}

	// Shell binary in options["composer_bin"] fails ValidateRequirements.
	for _, badBin := range []string{"/bin/sh", "/usr/bin/bash", "/usr/bin/env"} {
		spec := runtimes.AppSpec{
			AppID:          "app_bad_cbin",
			ShortID:        "cb1",
			ProviderID:     runtimes.ProviderPHP,
			RuntimeVersion: "8.3.20",
			Options:        map[string]string{"composer_bin": badBin},
		}
		rep, err := p.ValidateRequirements(ctx, spec, host)
		if err != nil {
			t.Fatalf("ValidateRequirements error: %v", err)
		}
		if rep.Valid {
			t.Errorf("expected ValidateRequirements to reject composer_bin=%q", badBin)
		}
	}

	// fpm_max_children=1 fails ValidateRequirements (matching minMaxChildren=2 in RenderFPMPool).
	maxOneSpec := runtimes.AppSpec{
		AppID:          "app_mc1",
		ShortID:        "mc1",
		ProviderID:     runtimes.ProviderPHP,
		RuntimeVersion: "8.3.20",
		Options:        map[string]string{"fpm_max_children": "1"},
	}
	rep, err := p.ValidateRequirements(ctx, maxOneSpec, host)
	if err != nil {
		t.Fatalf("ValidateRequirements error: %v", err)
	}
	if rep.Valid {
		t.Error("expected ValidateRequirements to reject fpm_max_children=1")
	}
}

func TestCoexistingOptRuntimesRockyFallbackAndOctaneHealthPort(t *testing.T) {
	p := php.NewProvider()
	rel := runtimes.ReleaseContext{ReleaseID: "rel-1", ReleaseDir: "/srv/apps/app_opt/releases/rel-1"}

	// Coexisting /opt/runtimes/php/<ver>/bin/php is picked by companion units when present on node.
	optNode := newFakePHPNode(conformance.Tier1Distros[1])
	optNode.optVersions = []string{"8.3.20"}
	optApp := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:          "app_opt",
			ShortID:        "opt1",
			ProviderID:     runtimes.ProviderPHP,
			RuntimeVersion: "8.3.20",
			Framework:      "laravel",
		},
		Node:      optNode,
		AppDir:    "/srv/apps/app_opt",
		SharedDir: "/srv/apps/app_opt/shared",
		LogsDir:   "/srv/apps/app_opt/logs",
	}
	qOpt, err := php.BuildQueueWorkerUnit(optApp, rel)
	if err != nil {
		t.Fatalf("BuildQueueWorkerUnit(opt) error: %v", err)
	}
	if qOpt.ExecStart[0] != "/opt/runtimes/php/8.3.20/bin/php" {
		t.Errorf("expected /opt/runtimes/php/8.3.20/bin/php, got %q", qOpt.ExecStart[0])
	}

	// Rocky 9 node with no existing PHP binary falls back to /usr/bin/php83 (not /usr/bin/php8.3).
	emptyRocky := newFakePHPNode(conformance.Tier1Distros[3])
	emptyRocky.binVersions = map[string]string{}
	emptyRocky.defaultEx = false
	rockyApp := optApp
	rockyApp.Node = emptyRocky
	qRocky, err := php.BuildQueueWorkerUnit(rockyApp, rel)
	if err != nil {
		t.Fatalf("BuildQueueWorkerUnit(empty rocky) error: %v", err)
	}
	if qRocky.ExecStart[0] != "/usr/bin/php83" {
		t.Errorf("expected Rocky fallback /usr/bin/php83, got %q", qRocky.ExecStart[0])
	}

	// GetHealthProbeDefaults respects options["octane_port"] when app.Spec.Port == 0.
	octProbeApp := optApp
	octProbeApp.Spec.Port = 0
	octProbeApp.Spec.Options = map[string]string{
		"octane_enabled": "true",
		"octane_server":  "swoole",
		"octane_port":    "8444",
	}
	probe := p.GetHealthProbeDefaults(octProbeApp)
	if probe.Type != runtimes.ProbeHTTP || probe.Port != 8444 {
		t.Errorf("expected Octane HTTP probe on port 8444, got %+v", probe)
	}
}
