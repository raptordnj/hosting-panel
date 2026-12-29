package python_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/python"
	"github.com/hosting-panel/hosting-panel/tests/conformance"
)

type fakePythonNode struct {
	id        string
	osInfo    runtimes.OSReleaseInfo
	commands  []runtimes.CommandRequest
	files     map[string]bool
	defaultEx bool
	installed []string
	cmdExit   map[string]int
	cmdOut    map[string]string
	cmdErr    map[string]string
}

func newFakePythonNode() *fakePythonNode {
	return &fakePythonNode{
		id: "node-py-1",
		osInfo: runtimes.OSReleaseInfo{
			ID:         "ubuntu",
			VersionID:  "24.04",
			PrettyName: "Ubuntu 24.04 LTS",
			Arch:       "amd64",
			CgroupVer:  2,
		},
		files:     map[string]bool{},
		defaultEx: true,
		installed: []string{"3.13.2", "3.12.9"},
		cmdExit:   map[string]int{},
		cmdOut:    map[string]string{},
		cmdErr:    map[string]string{},
	}
}

func (n *fakePythonNode) NodeID() string { return n.id }

func (n *fakePythonNode) OSInfo(context.Context) (runtimes.OSReleaseInfo, error) {
	return n.osInfo, nil
}

func (n *fakePythonNode) FileExists(_ context.Context, path string) (bool, error) {
	if v, ok := n.files[path]; ok {
		return v, nil
	}
	return n.defaultEx, nil
}

func (n *fakePythonNode) RunCommand(_ context.Context, req runtimes.CommandRequest) (runtimes.CommandResult, error) {
	n.commands = append(n.commands, req)
	if len(req.Command) == 0 {
		return runtimes.CommandResult{ExitCode: 1, Stderr: "empty command"}, nil
	}
	cmd0 := req.Command[0]
	if cmd0 == "ls" && len(req.Command) >= 3 && req.Command[2] == "/opt/runtimes/python" {
		if len(n.installed) == 0 {
			return runtimes.CommandResult{ExitCode: 2, Stderr: "No such file or directory"}, nil
		}
		return runtimes.CommandResult{ExitCode: 0, Stdout: strings.Join(n.installed, "\n") + "\n"}, nil
	}
	key := strings.Join(req.Command, " ")
	if code, ok := n.cmdExit[key]; ok {
		return runtimes.CommandResult{ExitCode: code, Stdout: n.cmdOut[key], Stderr: n.cmdErr[key]}, nil
	}
	if code, ok := n.cmdExit[cmd0]; ok {
		return runtimes.CommandResult{ExitCode: code, Stdout: n.cmdOut[cmd0], Stderr: n.cmdErr[cmd0]}, nil
	}
	return runtimes.CommandResult{ExitCode: 0, Stdout: "ok\n"}, nil
}

type logBuffer struct {
	buf bytes.Buffer
}

func (l *logBuffer) WriteLog(_ string, data []byte) error {
	_, err := l.buf.Write(data)
	return err
}

func assertNoSystemPythonCommands(t *testing.T, cmds []runtimes.CommandRequest) {
	t.Helper()
	for _, req := range cmds {
		if len(req.Command) == 0 {
			continue
		}
		bin := req.Command[0]
		if bin == "/usr/bin/pip" || bin == "/usr/bin/pip3" || bin == "/usr/local/bin/pip" || bin == "/usr/local/bin/pip3" ||
			bin == "/usr/bin/python" || bin == "/usr/bin/python3" || bin == "/usr/local/bin/python3" ||
			bin == "pip" || bin == "pip3" || bin == "python" || bin == "python3" {
			t.Fatalf("STRICT INVARIANT VIOLATION: command invoked system Python/pip: %v", req.Command)
		}
		for _, arg := range req.Command[1:] {
			if arg == "--break-system-packages" || arg == "--system" {
				t.Fatalf("STRICT INVARIANT VIOLATION: command used forbidden system-package flag %q: %v", arg, req.Command)
			}
		}
	}
}

func TestPythonProviderConformanceSuite(t *testing.T) {
	p := python.NewProvider()
	conformance.RunProviderContractSuite(t, p, newFakePythonNode())
}

func TestPythonProviderCoexistingVersionsLifecycle(t *testing.T) {
	ctx := context.Background()
	p := python.NewProvider()
	node := newFakePythonNode()

	installed, err := p.DetectInstalledVersions(ctx, node)
	if err != nil {
		t.Fatalf("DetectInstalledVersions error: %v", err)
	}
	if len(installed) != 2 {
		t.Fatalf("expected 2 coexisting Python versions, got %d (%+v)", len(installed), installed)
	}
	if installed[0].Version != "3.13.2" || installed[0].BinaryPath != "/opt/runtimes/python/3.13.2/bin/python3" || installed[0].InstallDir != "/opt/runtimes/python/3.13.2" || !installed[0].IsDefault {
		t.Errorf("unexpected first installed Python version: %+v", installed[0])
	}
	if installed[1].Version != "3.12.9" || installed[1].BinaryPath != "/opt/runtimes/python/3.12.9/bin/python3" {
		t.Errorf("unexpected second installed Python version: %+v", installed[1])
	}

	res, err := p.InstallVersion(ctx, node, "3.12.9", runtimes.InstallOptions{SetDefault: true})
	if err != nil {
		t.Fatalf("InstallVersion error: %v", err)
	}
	if res.BinaryPath != "/opt/runtimes/python/3.12.9/bin/python3" || res.InstallDir != "/opt/runtimes/python/3.12.9" {
		t.Errorf("unexpected InstallResult: %+v", res)
	}

	// Unsupported OS rejected fail-closed.
	badOSNode := newFakePythonNode()
	badOSNode.osInfo = runtimes.OSReleaseInfo{ID: "alpine", VersionID: "3.19", Arch: "amd64"}
	if _, err := p.InstallVersion(ctx, badOSNode, "3.12.9", runtimes.InstallOptions{}); !errors.Is(err, runtimes.ErrUnsupportedDistro) {
		t.Errorf("InstallVersion(unsupported OS) error = %v, want ErrUnsupportedDistro", err)
	}

	up, err := p.UpgradeVersion(ctx, node, "3.12.9", "3.13.2", runtimes.UpgradeOptions{KeepPrevious: true})
	if err != nil {
		t.Fatalf("UpgradeVersion error: %v", err)
	}
	if up.FromVersion != "3.12.9" || up.ToVersion != "3.13.2" || up.BinaryPath != "/opt/runtimes/python/3.13.2/bin/python3" {
		t.Errorf("unexpected UpgradeResult: %+v", up)
	}

	if err := p.UninstallVersion(ctx, node, "3.12.9", runtimes.UninstallOptions{}); err != nil {
		t.Fatalf("UninstallVersion(3.12.9) error: %v", err)
	}
}

func TestPythonProviderStrictVenvIsolationAllPackageManagers(t *testing.T) {
	ctx := context.Background()
	p := python.NewProvider()

	relDir := "/srv/apps/app_py_pm/releases/rel-1"
	venvDir := filepath.Join(relDir, ".venv")
	venvPython := filepath.Join(venvDir, "bin", "python")
	venvPip := filepath.Join(venvDir, "bin", "pip")
	optPython := "/opt/runtimes/python/3.12.9/bin/python3"

	cases := []struct {
		name           string
		pkgMgr         string
		files          map[string]bool
		wantCmdContain []string
	}{
		{
			name:   "pip_requirements_txt",
			pkgMgr: "pip",
			files: map[string]bool{
				optPython: true,
				filepath.Join(relDir, "requirements.txt"): true,
				filepath.Join(relDir, "pyproject.toml"):   false,
			},
			wantCmdContain: []string{
				optPython + " -m venv " + venvDir,
				venvPip + " install --no-cache-dir -r " + filepath.Join(relDir, "requirements.txt"),
			},
		},
		{
			name:   "venv_pyproject_toml",
			pkgMgr: "venv",
			files: map[string]bool{
				optPython: true,
				filepath.Join(relDir, "requirements.txt"): false,
				filepath.Join(relDir, "pyproject.toml"):   true,
			},
			wantCmdContain: []string{
				optPython + " -m venv " + venvDir,
				venvPip + " install --no-cache-dir " + relDir,
			},
		},
		{
			name:   "uv_lock",
			pkgMgr: "uv",
			files: map[string]bool{
				optPython:                        true,
				filepath.Join(relDir, "uv.lock"): true,
			},
			wantCmdContain: []string{
				"uv venv --python " + optPython + " " + venvDir,
				"uv sync --frozen --no-dev --python " + optPython,
			},
		},
		{
			name:   "uv_requirements_txt",
			pkgMgr: "uv",
			files: map[string]bool{
				optPython:                                 true,
				filepath.Join(relDir, "uv.lock"):          false,
				filepath.Join(relDir, "requirements.txt"): true,
			},
			wantCmdContain: []string{
				"uv venv --python " + optPython + " " + venvDir,
				"uv pip install --python " + venvPython + " -r " + filepath.Join(relDir, "requirements.txt"),
			},
		},
		{
			name:   "poetry",
			pkgMgr: "poetry",
			files: map[string]bool{
				optPython:                            true,
				filepath.Join(relDir, "poetry.lock"): true,
			},
			wantCmdContain: []string{
				optPython + " -m venv " + venvDir,
				"poetry env use " + venvPython,
				"poetry install --only main --no-interaction --no-ansi",
			},
		},
		{
			name:   "pdm",
			pkgMgr: "pdm",
			files: map[string]bool{
				optPython:                         true,
				filepath.Join(relDir, "pdm.lock"): true,
			},
			wantCmdContain: []string{
				optPython + " -m venv " + venvDir,
				"pdm use -f " + venvPython,
				"pdm install --prod --no-editable",
			},
		},
		{
			name:   "pip_tools_compile_from_in",
			pkgMgr: "pip-tools",
			files: map[string]bool{
				optPython:                                 true,
				filepath.Join(relDir, "requirements.in"):  true,
				filepath.Join(relDir, "requirements.txt"): false,
			},
			wantCmdContain: []string{
				optPython + " -m venv " + venvDir,
				venvPip + " install --no-cache-dir pip-tools",
				filepath.Join(venvDir, "bin", "pip-compile") + " --output-file " + filepath.Join(relDir, "requirements.txt") + " " + filepath.Join(relDir, "requirements.in"),
				filepath.Join(venvDir, "bin", "pip-sync") + " " + filepath.Join(relDir, "requirements.txt"),
			},
		},
		{
			name:   "pip_tools",
			pkgMgr: "pip-tools",
			files: map[string]bool{
				optPython:                                 true,
				filepath.Join(relDir, "requirements.in"):  true,
				filepath.Join(relDir, "requirements.txt"): true,
			},
			wantCmdContain: []string{
				optPython + " -m venv " + venvDir,
				venvPip + " install --no-cache-dir pip-tools",
				filepath.Join(venvDir, "bin", "pip-sync") + " " + filepath.Join(relDir, "requirements.txt"),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node := newFakePythonNode()
			node.defaultEx = false
			node.files = tc.files

			app := runtimes.AppContext{
				Spec: runtimes.AppSpec{
					AppID:          "app_py_pm",
					ShortID:        "pypm",
					Name:           "py-service",
					ProviderID:     runtimes.ProviderPython,
					RuntimeVersion: "3.12.9",
					Framework:      "flask",
					Domains:        []string{"py.example.com"},
					Port:           18080,
					Options: map[string]string{
						"package_manager": tc.pkgMgr,
					},
				},
				Node:        node,
				AppDir:      "/srv/apps/app_py_pm",
				SharedDir:   "/srv/apps/app_py_pm/shared",
				LogsDir:     "/srv/apps/app_py_pm/logs",
				SecretsPath: "/etc/platform/secrets/app_py_pm.env",
				Username:    "app_pypm",
				GroupName:   "app_pypm",
			}

			art, err := p.BuildApplication(ctx, app, relDir, &logBuffer{})
			if err != nil {
				t.Fatalf("BuildApplication(%s) error: %v", tc.pkgMgr, err)
			}
			assertNoSystemPythonCommands(t, node.commands)

			if art.Metadata["venv_dir"] != venvDir {
				t.Errorf("Metadata[venv_dir] = %q, want %q", art.Metadata["venv_dir"], venvDir)
			}
			if art.Metadata["package_manager"] != tc.pkgMgr {
				t.Errorf("Metadata[package_manager] = %q, want %q", art.Metadata["package_manager"], tc.pkgMgr)
			}

			var rendered []string
			for _, cmd := range node.commands {
				rendered = append(rendered, strings.Join(cmd.Command, " "))
				if cmd.Env["VIRTUAL_ENV"] != venvDir {
					t.Errorf("command %v missing VIRTUAL_ENV=%s (got %q)", cmd.Command, venvDir, cmd.Env["VIRTUAL_ENV"])
				}
				if cmd.Env["PIP_REQUIRE_VIRTUALENV"] != "1" {
					t.Errorf("command %v missing PIP_REQUIRE_VIRTUALENV=1 (got %q)", cmd.Command, cmd.Env["PIP_REQUIRE_VIRTUALENV"])
				}
			}
			joinedAll := strings.Join(rendered, "\n")
			for _, want := range tc.wantCmdContain {
				if !strings.Contains(joinedAll, want) {
					t.Errorf("expected command %q to run; got:\n%s", want, joinedAll)
				}
			}
		})
	}

	// Reject explicit user install commands targeting system Python/pip.
	t.Run("RejectsSystemPythonInCustomCommands", func(t *testing.T) {
		host := runtimes.HostState{
			NodeID: "node-py-1",
			OS:     conformance.Tier1Distros[1],
			InstalledRuntimes: []runtimes.InstalledVersion{
				{ProviderID: runtimes.ProviderPython, Version: "3.12.9", BinaryPath: optPython, InstallDir: "/opt/runtimes/python/3.12.9"},
			},
		}
		forbiddenCmds := [][]string{
			{"/usr/bin/pip", "install", "django"},
			{"/usr/bin/pip3", "install", "flask"},
			{"/usr/bin/python3", "-m", "pip", "install", "fastapi"},
			{"pip", "install", "requests"},
			{"pip3", "install", "--break-system-packages", "requests"},
			{"uv", "pip", "install", "--system", "requests"},
			{"env", "env", "/usr/bin/pip", "install", "requests"},
			{"/opt/runtimes/python/3.12.9/bin/pip", "install", "django"},
			{"/opt/runtimes/python/3.12.9/bin/python3", "-m", "pip", "install", "django"},
			{"/opt/runtimes/python/3.12.9/bin/python3", "-mpip", "install", "django"},
			{"/opt/runtimes/python/3.12.9/bin/python3", "-m", "pip.__main__", "install", "django"},
			{"/opt/runtimes/python/3.12.9/bin/python3", "-m", "ensurepip"},
			{"/opt/runtimes/python/3.12.9/bin/python3", "-mensurepip"},
			{"/opt/runtimes/python/3.12.9/bin/python3", "-Im", "pip", "install", "django"},
			{"../../usr/bin/pip", "install", "django"},
			{"./bin/python3", "-m", "pip", "install", "django"},
			{"uv", "pip", "install", "--python", "/usr/bin/python3", "requests"},
			{"uv", "pip", "install", "--python=/opt/runtimes/python/3.12.9/bin/python3", "requests"},
			{"uv", "pip", "install", "-p", "/opt/runtimes/python/3.12.9/bin/python3", "requests"},
			{"poetry", "env", "use", "/usr/bin/python3"},
			{"pdm", "use", "-f", "/opt/runtimes/python/3.12.9/bin/python3"},
		}
		for _, badCmd := range forbiddenCmds {
			spec := runtimes.AppSpec{
				AppID:          "app_sys_bad",
				ShortID:        "sysbad",
				ProviderID:     runtimes.ProviderPython,
				RuntimeVersion: "3.12.9",
				InstallCommand: badCmd,
			}
			rep, err := p.ValidateRequirements(ctx, spec, host)
			if err != nil {
				t.Fatalf("ValidateRequirements error: %v", err)
			}
			if rep.Valid {
				t.Errorf("ValidateRequirements accepted forbidden system Python/pip command %v", badCmd)
			}

			node := newFakePythonNode()
			app := runtimes.AppContext{Spec: spec, Node: node, AppDir: "/srv/apps/app_sys_bad", SharedDir: "/srv/apps/app_sys_bad/shared"}
			if _, err := p.BuildApplication(ctx, app, "/srv/apps/app_sys_bad/releases/rel-1", &logBuffer{}); !errors.Is(err, runtimes.ErrInvalidInput) {
				t.Errorf("BuildApplication accepted forbidden system Python/pip command %v, got err=%v", badCmd, err)
			}
		}

		// Legitimate custom command targeting the app virtualenv MUST be allowed.
		okSpec := runtimes.AppSpec{
			AppID:          "app_sys_ok",
			ShortID:        "sysok",
			ProviderID:     runtimes.ProviderPython,
			RuntimeVersion: "3.12.9",
			InstallCommand: []string{"uv", "pip", "install", "--python", "/srv/apps/app_sys_ok/releases/rel-1/.venv/bin/python", "-r", "requirements.txt"},
		}
		if rep, err := p.ValidateRequirements(ctx, okSpec, host); err != nil {
			t.Fatalf("ValidateRequirements(venv uv) error: %v", err)
		} else if !rep.Valid {
			t.Errorf("ValidateRequirements rejected legitimate venv uv command: %+v", rep.Issues)
		}
	})
}

func TestPythonProviderDjangoMigrationPolicyCollectstaticAndNginx(t *testing.T) {
	ctx := context.Background()
	p := python.NewProvider()

	relDir := "/srv/apps/app_django_1/releases/rel-42"
	venvDir := filepath.Join(relDir, ".venv")
	venvPython := filepath.Join(venvDir, "bin", "python")
	managePy := filepath.Join(relDir, "manage.py")
	optPython := "/opt/runtimes/python/3.12.9/bin/python3"

	makeDjangoApp := func(node *fakePythonNode, opts map[string]string) runtimes.AppContext {
		return runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:          "app_django_1",
				ShortID:        "dj1",
				Name:           "billing-django",
				ProviderID:     runtimes.ProviderPython,
				RuntimeVersion: "3.12.9",
				Framework:      "django",
				Domains:        []string{"billing.example.com"},
				Port:           18200,
				Options:        opts,
			},
			Node:        node,
			AppDir:      "/srv/apps/app_django_1",
			SharedDir:   "/srv/apps/app_django_1/shared",
			LogsDir:     "/srv/apps/app_django_1/logs",
			SecretsPath: "/etc/platform/secrets/app_django_1.env",
			Username:    "app_dj1",
			GroupName:   "app_dj1",
		}
	}

	// Review Focus #3: Default (unset) and explicit MANUAL_ONLY MUST NEVER run migrate
	// and MUST record "migrations skipped by policy" in BuildArtifact.Metadata["migration_audit"].
	for _, policyOpt := range []string{"", "MANUAL_ONLY"} {
		name := "DefaultManualOnly"
		if policyOpt != "" {
			name = "ExplicitManualOnly"
		}
		t.Run(name, func(t *testing.T) {
			node := newFakePythonNode()
			node.defaultEx = false
			node.files = map[string]bool{
				optPython: true,
				filepath.Join(relDir, "requirements.txt"): true,
				managePy: true,
			}
			opts := map[string]string{
				"package_manager":        "pip",
				"django_settings_module": "billing.settings.prod",
			}
			if policyOpt != "" {
				opts["migration_policy"] = policyOpt
			}
			app := makeDjangoApp(node, opts)
			logs := &logBuffer{}

			art, err := p.BuildApplication(ctx, app, relDir, logs)
			if err != nil {
				t.Fatalf("BuildApplication(django %s) error: %v", name, err)
			}
			assertNoSystemPythonCommands(t, node.commands)

			if art.Metadata["migration_policy"] != "MANUAL_ONLY" {
				t.Errorf("Metadata[migration_policy] = %q, want MANUAL_ONLY", art.Metadata["migration_policy"])
			}
			if art.Metadata["migration_audit"] != "migrations skipped by policy" {
				t.Errorf("Metadata[migration_audit] = %q, want %q", art.Metadata["migration_audit"], "migrations skipped by policy")
			}
			if art.Metadata["migrations_executed"] != "false" {
				t.Errorf("Metadata[migrations_executed] = %q, want false", art.Metadata["migrations_executed"])
			}
			if art.Metadata["collectstatic_executed"] != "true" {
				t.Errorf("Metadata[collectstatic_executed] = %q, want true", art.Metadata["collectstatic_executed"])
			}
			if !strings.Contains(logs.buf.String(), "migrations skipped by policy") {
				t.Errorf("expected build logs to record \"migrations skipped by policy\", got %q", logs.buf.String())
			}

			sawCollectstatic := false
			for _, cmd := range node.commands {
				joined := strings.Join(cmd.Command, " ")
				if strings.Contains(joined, "migrate") {
					t.Fatalf("REVIEW FOCUS #3 VIOLATION: migrate executed under MANUAL_ONLY: %v", cmd.Command)
				}
				if len(cmd.Command) == 4 && cmd.Command[0] == venvPython && cmd.Command[1] == managePy && cmd.Command[2] == "collectstatic" && cmd.Command[3] == "--noinput" {
					sawCollectstatic = true
					if cmd.Env["DJANGO_SETTINGS_MODULE"] != "billing.settings.prod" {
						t.Errorf("expected DJANGO_SETTINGS_MODULE=billing.settings.prod on collectstatic, got %q", cmd.Env["DJANGO_SETTINGS_MODULE"])
					}
				}
			}
			if !sawCollectstatic {
				t.Fatalf("expected manage.py collectstatic --noinput inside app venv, ran: %+v", node.commands)
			}
		})
	}

	// Policy AUTO and AUTO_WITH_SNAPSHOT execute migrate --noinput inside app venv.
	for _, policy := range []string{"AUTO", "AUTO_WITH_SNAPSHOT"} {
		t.Run("Policy_"+policy, func(t *testing.T) {
			node := newFakePythonNode()
			node.defaultEx = false
			node.files = map[string]bool{
				optPython: true,
				filepath.Join(relDir, "requirements.txt"): true,
				managePy: true,
			}
			app := makeDjangoApp(node, map[string]string{
				"package_manager":  "pip",
				"migration_policy": policy,
			})

			art, err := p.BuildApplication(ctx, app, relDir, &logBuffer{})
			if err != nil {
				t.Fatalf("BuildApplication(django %s) error: %v", policy, err)
			}
			assertNoSystemPythonCommands(t, node.commands)

			if art.Metadata["migration_policy"] != policy {
				t.Errorf("Metadata[migration_policy] = %q, want %q", art.Metadata["migration_policy"], policy)
			}
			if art.Metadata["migrations_executed"] != "true" {
				t.Errorf("Metadata[migrations_executed] = %q, want true", art.Metadata["migrations_executed"])
			}
			if policy == "AUTO_WITH_SNAPSHOT" && art.Metadata["pre_migration_snapshot"] != "required" {
				t.Errorf("Metadata[pre_migration_snapshot] = %q, want required", art.Metadata["pre_migration_snapshot"])
			}

			sawMigrate := false
			for _, cmd := range node.commands {
				if len(cmd.Command) == 4 && cmd.Command[0] == venvPython && cmd.Command[1] == managePy && cmd.Command[2] == "migrate" && cmd.Command[3] == "--noinput" {
					sawMigrate = true
					break
				}
			}
			if !sawMigrate {
				t.Fatalf("expected manage.py migrate --noinput inside app venv under %s, ran: %+v", policy, node.commands)
			}
		})
	}

	// Invalid migration policy fails closed.
	t.Run("InvalidMigrationPolicyFailsClosed", func(t *testing.T) {
		node := newFakePythonNode()
		app := makeDjangoApp(node, map[string]string{"migration_policy": "FORCE_ALL"})
		host := runtimes.HostState{
			NodeID: node.NodeID(),
			OS:     conformance.Tier1Distros[1],
			InstalledRuntimes: []runtimes.InstalledVersion{
				{ProviderID: runtimes.ProviderPython, Version: "3.12.9", BinaryPath: optPython},
			},
		}
		rep, err := p.ValidateRequirements(ctx, app.Spec, host)
		if err != nil {
			t.Fatalf("ValidateRequirements error: %v", err)
		}
		if rep.Valid {
			t.Fatal("expected invalid migration_policy to fail validation")
		}
		if _, err := p.BuildApplication(ctx, app, relDir, &logBuffer{}); !errors.Is(err, runtimes.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for invalid migration_policy, got %v", err)
		}
	})

	// Missing Django manage.py fails closed with ErrNotFound.
	t.Run("DjangoMissingManagePyFailsClosed", func(t *testing.T) {
		node := newFakePythonNode()
		node.defaultEx = false
		node.files = map[string]bool{
			optPython: true,
			filepath.Join(relDir, "requirements.txt"): true,
			managePy: false,
		}
		app := makeDjangoApp(node, map[string]string{"package_manager": "pip"})
		if _, err := p.BuildApplication(ctx, app, relDir, &logBuffer{}); !errors.Is(err, runtimes.ErrNotFound) {
			t.Fatalf("expected ErrNotFound when manage.py missing, got %v", err)
		}
	})

	// Django Nginx StaticLocations directly serve /static/ and /media/.
	t.Run("DjangoNginxStaticAndMediaLocations", func(t *testing.T) {
		node := newFakePythonNode()
		app := makeDjangoApp(node, nil)
		site, err := p.GenerateNginxConfig(ctx, app, runtimes.UpstreamTarget{
			Kind: runtimes.UpstreamHTTP,
			Host: "127.0.0.1",
			Port: 18200,
		})
		if err != nil {
			t.Fatalf("GenerateNginxConfig(django) error: %v", err)
		}
		if site.StaticLocations["/static/"] != "/srv/apps/app_django_1/current/staticfiles" {
			t.Errorf("StaticLocations[/static/] = %q, want /srv/apps/app_django_1/current/staticfiles", site.StaticLocations["/static/"])
		}
		if site.StaticLocations["/media/"] != "/srv/apps/app_django_1/shared/media" {
			t.Errorf("StaticLocations[/media/] = %q, want /srv/apps/app_django_1/shared/media", site.StaticLocations["/media/"])
		}

		// Custom static_dir / media_dir override.
		customApp := makeDjangoApp(node, map[string]string{
			"static_dir": "/srv/apps/app_django_1/shared/collected_static",
			"media_dir":  "/srv/apps/app_django_1/shared/uploads",
		})
		customSite, err := p.GenerateNginxConfig(ctx, customApp, runtimes.UpstreamTarget{
			Kind: runtimes.UpstreamHTTP,
			Host: "127.0.0.1",
			Port: 18200,
		})
		if err != nil {
			t.Fatalf("GenerateNginxConfig(django custom) error: %v", err)
		}
		if customSite.StaticLocations["/static/"] != "/srv/apps/app_django_1/shared/collected_static" {
			t.Errorf("custom StaticLocations[/static/] = %q", customSite.StaticLocations["/static/"])
		}
		if customSite.StaticLocations["/media/"] != "/srv/apps/app_django_1/shared/uploads" {
			t.Errorf("custom StaticLocations[/media/] = %q", customSite.StaticLocations["/media/"])
		}
	})
}

func TestPythonProviderFrameworksServersAndGunicornStability(t *testing.T) {
	ctx := context.Background()
	p := python.NewProvider()
	node := newFakePythonNode()
	relDir := "/srv/apps/app_web/releases/rel-1"
	venvBin := filepath.Join(relDir, ".venv", "bin")

	cases := []struct {
		name           string
		framework      string
		options        map[string]string
		wantBin        string
		wantArgs       []string
		wantExecReload []string
	}{
		{
			name:           "django_gunicorn_defaults",
			framework:      "django",
			options:        map[string]string{"app_module": "myproj.wsgi:application"},
			wantBin:        filepath.Join(venvBin, "gunicorn"),
			wantArgs:       []string{"--bind", "127.0.0.1:18300", "--max-requests", "1000", "--max-requests-jitter", "100", "myproj.wsgi:application"},
			wantExecReload: []string{"/bin/kill", "-HUP", "$MAINPID"},
		},
		{
			name:           "flask_gunicorn_custom_max_requests",
			framework:      "flask",
			options:        map[string]string{"max_requests": "2500", "max_requests_jitter": "250", "workers": "4"},
			wantBin:        filepath.Join(venvBin, "gunicorn"),
			wantArgs:       []string{"--workers", "4", "--max-requests", "2500", "--max-requests-jitter", "250", "app:app"},
			wantExecReload: []string{"/bin/kill", "-HUP", "$MAINPID"},
		},
		{
			name:      "fastapi_uvicorn_default",
			framework: "fastapi",
			options:   map[string]string{"app_module": "api.main:app"},
			wantBin:   filepath.Join(venvBin, "uvicorn"),
			wantArgs:  []string{"api.main:app", "--host", "127.0.0.1", "--port", "18300", "--proxy-headers"},
		},
		{
			name:           "fastapi_gunicorn_uvicorn_worker",
			framework:      "fastapi",
			options:        map[string]string{"server": "gunicorn", "app_module": "api.main:app"},
			wantBin:        filepath.Join(venvBin, "gunicorn"),
			wantArgs:       []string{"-k", "uvicorn.workers.UvicornWorker", "--max-requests", "1000", "--max-requests-jitter", "100", "api.main:app"},
			wantExecReload: []string{"/bin/kill", "-HUP", "$MAINPID"},
		},
		{
			name:      "starlette_hypercorn",
			framework: "starlette",
			options:   map[string]string{"server": "hypercorn"},
			wantBin:   filepath.Join(venvBin, "hypercorn"),
			wantArgs:  []string{"--bind", "127.0.0.1:18300", "main:app"},
		},
		{
			name:      "sanic_uvicorn",
			framework: "sanic",
			options:   nil,
			wantBin:   filepath.Join(venvBin, "uvicorn"),
			wantArgs:  []string{"server:app", "--host", "127.0.0.1", "--port", "18300"},
		},
		{
			name:      "pyramid_waitress",
			framework: "pyramid",
			options:   map[string]string{"server": "waitress"},
			wantBin:   filepath.Join(venvBin, "waitress-serve"),
			wantArgs:  []string{"--listen=127.0.0.1:18300", "app:application"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := runtimes.AppContext{
				Spec: runtimes.AppSpec{
					AppID:          "app_web",
					ShortID:        "web1",
					Name:           "web-svc",
					ProviderID:     runtimes.ProviderPython,
					RuntimeVersion: "3.12.9",
					Framework:      tc.framework,
					Domains:        []string{"web.example.com"},
					Port:           18300,
					Options:        tc.options,
				},
				Node:        node,
				AppDir:      "/srv/apps/app_web",
				SharedDir:   "/srv/apps/app_web/shared",
				SecretsPath: "/etc/platform/secrets/app_web.env",
				Username:    "app_web1",
				GroupName:   "app_web1",
			}

			unit, err := p.ProvisionService(ctx, app, runtimes.ReleaseContext{
				ReleaseID:  "rel-1",
				ReleaseDir: relDir,
			})
			if err != nil {
				t.Fatalf("ProvisionService(%s) error: %v", tc.name, err)
			}
			if len(unit.ExecStart) == 0 || unit.ExecStart[0] != tc.wantBin {
				t.Fatalf("ExecStart[0] = %v, want %q", unit.ExecStart, tc.wantBin)
			}
			joined := strings.Join(unit.ExecStart, " ")
			for _, arg := range tc.wantArgs {
				if !strings.Contains(joined, arg) {
					t.Errorf("ExecStart %v missing expected token %q", unit.ExecStart, arg)
				}
			}
			if len(tc.wantExecReload) > 0 {
				if strings.Join(unit.ExecReload, " ") != strings.Join(tc.wantExecReload, " ") {
					t.Errorf("ExecReload = %v, want %v", unit.ExecReload, tc.wantExecReload)
				}
			}
		})
	}
}

func TestPythonProviderCompanionWorkersAndTimers(t *testing.T) {
	ctx := context.Background()
	p := python.NewProvider()
	node := newFakePythonNode()
	relDir := "/srv/apps/app_django_1/releases/rel-7"
	venvBin := filepath.Join(relDir, ".venv", "bin")
	rel := runtimes.ReleaseContext{ReleaseID: "rel-7", ReleaseDir: relDir}

	baseApp := func(opts map[string]string, isWorker bool) runtimes.AppContext {
		return runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:          "app_django_1",
				ShortID:        "dj1",
				Name:           "billing-django",
				ProviderID:     runtimes.ProviderPython,
				RuntimeVersion: "3.12.9",
				Framework:      "django",
				IsWorker:       isWorker,
				Options:        opts,
			},
			Node:        node,
			AppDir:      "/srv/apps/app_django_1",
			SharedDir:   "/srv/apps/app_django_1/shared",
			SecretsPath: "/etc/platform/secrets/app_django_1.env",
			Username:    "app_dj1",
			GroupName:   "app_dj1",
		}
	}

	t.Run("CeleryWorkerUnit", func(t *testing.T) {
		app := baseApp(map[string]string{
			"worker_type":        "celery",
			"celery_app":         "billing",
			"worker_concurrency": "4",
			"worker_queues":      "default,emails",
		}, false)
		unit, err := p.BuildWorkerUnitSpec(app, rel)
		if err != nil {
			t.Fatalf("BuildWorkerUnitSpec(celery) error: %v", err)
		}
		if unit.UnitName != "app-dj1-celery.service" || unit.Port != 0 {
			t.Errorf("unexpected celery unit: %+v", unit)
		}
		joined := strings.Join(unit.ExecStart, " ")
		wantTokens := []string{
			filepath.Join(venvBin, "celery"),
			"-A billing",
			"worker",
			"--concurrency=4",
			"-Q default,emails",
		}
		for _, tok := range wantTokens {
			if !strings.Contains(joined, tok) {
				t.Errorf("celery ExecStart %v missing %q", unit.ExecStart, tok)
			}
		}
	})

	t.Run("DramatiqWorkerUnit", func(t *testing.T) {
		app := baseApp(map[string]string{
			"worker_type":        "dramatiq",
			"worker_module":      "billing.tasks",
			"worker_concurrency": "3",
		}, true)
		unit, err := p.ProvisionService(ctx, app, rel)
		if err != nil {
			t.Fatalf("ProvisionService(dramatiq worker) error: %v", err)
		}
		if unit.UnitName != "app-dj1-dramatiq.service" || unit.Port != 0 {
			t.Errorf("unexpected dramatiq unit: %+v", unit)
		}
		joined := strings.Join(unit.ExecStart, " ")
		if !strings.Contains(joined, filepath.Join(venvBin, "dramatiq")) || !strings.Contains(joined, "billing.tasks") || !strings.Contains(joined, "--processes 3") {
			t.Errorf("unexpected dramatiq ExecStart: %v", unit.ExecStart)
		}

		// Worker mode skips Nginx and uses ProbeCommand.
		site, err := p.GenerateNginxConfig(ctx, app, runtimes.UpstreamTarget{Kind: runtimes.UpstreamHTTP, Host: "127.0.0.1", Port: 8000})
		if err != nil {
			t.Fatalf("GenerateNginxConfig(worker) error: %v", err)
		}
		if site.Upstream.Kind != "" || len(site.ServerNames) != 0 {
			t.Errorf("expected worker to skip Nginx, got %+v", site)
		}
		probe := p.GetHealthProbeDefaults(app)
		if probe.Type != runtimes.ProbeCommand || len(probe.Command) == 0 {
			t.Errorf("expected ProbeCommand for worker, got %+v", probe)
		}
	})

	t.Run("RQWorkerUnit", func(t *testing.T) {
		app := baseApp(map[string]string{
			"worker_type":   "rq",
			"worker_queues": "high,default",
		}, false)
		unit, err := p.BuildWorkerUnitSpec(app, rel)
		if err != nil {
			t.Fatalf("BuildWorkerUnitSpec(rq) error: %v", err)
		}
		if unit.UnitName != "app-dj1-rq.service" || unit.Port != 0 {
			t.Errorf("unexpected rq unit: %+v", unit)
		}
		want := []string{filepath.Join(venvBin, "rq"), "worker", "high", "default"}
		if strings.Join(unit.ExecStart, " ") != strings.Join(want, " ") {
			t.Errorf("rq ExecStart = %v, want %v", unit.ExecStart, want)
		}
	})

	t.Run("SystemdTimerMetadata", func(t *testing.T) {
		app := baseApp(map[string]string{
			"timer_schedule":             "*-*-* 02:30:00",
			"timer_persistent":           "true",
			"timer_randomized_delay_sec": "60",
		}, false)
		spec, err := p.BuildTimerSpec(app, rel)
		if err != nil {
			t.Fatalf("BuildTimerSpec(systemd_timer) error: %v", err)
		}
		if spec.Mode != "systemd_timer" || spec.UnitName != "app-dj1.timer" || spec.OnCalendar != "*-*-* 02:30:00" || !spec.Persistent || spec.RandomizedDelaySec != 60 {
			t.Errorf("unexpected TimerUnitSpec: %+v", spec)
		}
	})

	t.Run("CeleryBeatMetadata", func(t *testing.T) {
		app := baseApp(map[string]string{
			"scheduler_mode": "celery_beat",
			"celery_app":     "billing",
		}, false)
		spec, err := p.BuildTimerSpec(app, rel)
		if err != nil {
			t.Fatalf("BuildTimerSpec(celery_beat) error: %v", err)
		}
		if spec.Mode != "celery_beat" || spec.UnitName != "app-dj1-celery-beat.service" {
			t.Errorf("unexpected celery_beat TimerUnitSpec: %+v", spec)
		}
		joined := strings.Join(spec.ExecStart, " ")
		if !strings.Contains(joined, filepath.Join(venvBin, "celery")) || !strings.Contains(joined, "-A billing beat") {
			t.Errorf("unexpected celery_beat ExecStart: %v", spec.ExecStart)
		}
	})
}

func TestPythonProviderRejectsShellAndInjectionPayloads(t *testing.T) {
	ctx := context.Background()
	p := python.NewProvider()
	host := runtimes.HostState{
		NodeID: "node-py-1",
		OS:     conformance.Tier1Distros[1],
		InstalledRuntimes: []runtimes.InstalledVersion{
			{ProviderID: runtimes.ProviderPython, Version: "3.12.9", BinaryPath: "/opt/runtimes/python/3.12.9/bin/python3"},
		},
	}

	for _, cmd := range [][]string{
		{"sh", "-c", "python3 manage.py migrate"},
		{"bash", "-c", "gunicorn app:app"},
		{"env", "sh", "-c", "id"},
	} {
		spec := runtimes.AppSpec{
			AppID:        "app_py_bad",
			ShortID:      "pybad",
			ProviderID:   runtimes.ProviderPython,
			BuildCommand: cmd,
		}
		if rep, err := p.ValidateRequirements(ctx, spec, host); err != nil {
			t.Fatalf("ValidateRequirements error: %v", err)
		} else if rep.Valid {
			t.Errorf("ValidateRequirements accepted shell build command %v", cmd)
		}
	}

	injectionOpts := []map[string]string{
		{"extra_headers": "X-Test: ok\nreturn 200;"},
		{"static_locations": "/static/=/srv/apps/../../etc/passwd"},
		{"static_dir": "/srv/static;\nreturn 200;"},
		{"media_dir": "/srv/media/../../etc"},
		{"app_module": "app:app; rm -rf /"},
		{"django_settings_module": "settings$(id)"},
		{"timer_schedule": "daily\nExecStart=/bin/sh"},
		{"celery_app": "proj;id"},
		{"unix_socket": "/tmp/app.sock;"},
	}
	for _, opts := range injectionOpts {
		spec := runtimes.AppSpec{
			AppID:          "app_py_inj",
			ShortID:        "pyinj",
			ProviderID:     runtimes.ProviderPython,
			RuntimeVersion: "3.12.9",
			Framework:      "django",
			Domains:        []string{"safe.example.com"},
			Port:           18400,
			Options:        opts,
		}
		rep, err := p.ValidateRequirements(ctx, spec, host)
		if err != nil {
			t.Fatalf("ValidateRequirements(%v) error: %v", opts, err)
		}
		if rep.Valid {
			t.Errorf("ValidateRequirements accepted injection payload %v", opts)
		}
	}
}

func TestPythonProviderMissingInterpreterAndRollbackChecks(t *testing.T) {
	ctx := context.Background()
	p := python.NewProvider()

	// Missing interpreter on node fails BuildApplication with ErrVersionNotInstalled.
	node := newFakePythonNode()
	node.files["/opt/runtimes/python/3.12.9/bin/python3"] = false
	app := runtimes.AppContext{
		Spec: runtimes.AppSpec{
			AppID:          "app_py_miss",
			ShortID:        "pym1",
			ProviderID:     runtimes.ProviderPython,
			RuntimeVersion: "3.12.9",
			Domains:        []string{"miss.example.com"},
			Port:           18500,
		},
		Node:      node,
		AppDir:    "/srv/apps/app_py_miss",
		SharedDir: "/srv/apps/app_py_miss/shared",
	}
	if _, err := p.BuildApplication(ctx, app, "/srv/apps/app_py_miss/releases/rel-1", &logBuffer{}); !errors.Is(err, runtimes.ErrVersionNotInstalled) {
		t.Fatalf("BuildApplication(missing python) error = %v, want ErrVersionNotInstalled", err)
	}

	// ValidateRequirements fails when hostState reports installed runtimes but requested Python version is absent.
	hostOtherVer := runtimes.HostState{
		NodeID: "node-py-old",
		OS:     conformance.Tier1Distros[1],
		InstalledRuntimes: []runtimes.InstalledVersion{
			{ProviderID: runtimes.ProviderPython, Version: "3.11.11", BinaryPath: "/opt/runtimes/python/3.11.11/bin/python3"},
		},
	}
	rep, err := p.ValidateRequirements(ctx, app.Spec, hostOtherVer)
	if err != nil {
		t.Fatalf("ValidateRequirements error: %v", err)
	}
	if rep.Valid {
		t.Fatal("expected ValidateRequirements to fail when requested Python 3.12.9 is not installed on host")
	}

	// PrepareRollback fails with ErrNotFound when target release dir does not exist on node.
	node.files["/srv/apps/app_py_miss/releases/rel-missing"] = false
	err = p.PrepareRollback(ctx, app, runtimes.ReleaseContext{
		ReleaseID:  "rel-missing",
		ReleaseDir: "/srv/apps/app_py_miss/releases/rel-missing",
	})
	if !errors.Is(err, runtimes.ErrNotFound) {
		t.Fatalf("PrepareRollback(missing dir) error = %v, want ErrNotFound", err)
	}
}

func TestPythonProviderBlueGreenAlternatePortAndExecReloadScoping(t *testing.T) {
	ctx := context.Background()
	p := python.NewProvider()
	relDir := "/srv/apps/app_bg/releases/rel-9"
	venvBin := filepath.Join(relDir, ".venv", "bin")

	t.Run("BlueGreenAlternatePortRecomputesServerBind", func(t *testing.T) {
		cases := []struct {
			name      string
			framework string
			server    string
			wantBind  string
			staleBind string
		}{
			{"gunicorn", "flask", "gunicorn", "127.0.0.1:18902", "127.0.0.1:18901"},
			{"uvicorn", "fastapi", "uvicorn", "--port 18902", "--port 18901"},
			{"waitress", "pyramid", "waitress", "--listen=127.0.0.1:18902", "--listen=127.0.0.1:18901"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				node := newFakePythonNode()
				buildApp := runtimes.AppContext{
					Spec: runtimes.AppSpec{
						AppID:          "app_bg",
						ShortID:        "bg1",
						Name:           "bg-svc",
						ProviderID:     runtimes.ProviderPython,
						RuntimeVersion: "3.12.9",
						Framework:      tc.framework,
						Domains:        []string{"bg.example.com"},
						Port:           18901,
						Options: map[string]string{
							"package_manager": "pip",
							"server":          tc.server,
						},
					},
					Node:        node,
					AppDir:      "/srv/apps/app_bg",
					SharedDir:   "/srv/apps/app_bg/shared",
					SecretsPath: "/etc/platform/secrets/app_bg.env",
					Username:    "app_bg1",
					GroupName:   "app_bg1",
				}

				art, err := p.BuildApplication(ctx, buildApp, relDir, &logBuffer{})
				if err != nil {
					t.Fatalf("BuildApplication(%s) error: %v", tc.name, err)
				}
				if !strings.Contains(strings.Join(art.EntryPoint, " "), tc.staleBind) {
					t.Fatalf("expected build artifact EntryPoint to contain %q, got %v", tc.staleBind, art.EntryPoint)
				}

				// Stage 6/7 Blue/Green provisions the same artifact on alternate port 18902.
				greenApp := buildApp
				greenApp.Spec.Port = 18902
				unit, err := p.ProvisionService(ctx, greenApp, runtimes.ReleaseContext{
					ReleaseID:  "rel-9",
					ReleaseDir: relDir,
					Artifact:   art,
				})
				if err != nil {
					t.Fatalf("ProvisionService(%s green) error: %v", tc.name, err)
				}
				if unit.Port != 18902 {
					t.Errorf("unit.Port = %d, want 18902", unit.Port)
				}
				joined := strings.Join(unit.ExecStart, " ")
				if !strings.Contains(joined, tc.wantBind) {
					t.Errorf("green ExecStart = %v, want bind %q", unit.ExecStart, tc.wantBind)
				}
				if strings.Contains(joined, tc.staleBind) {
					t.Errorf("green ExecStart %v still contains stale build-time bind %q", unit.ExecStart, tc.staleBind)
				}
				if tc.server == "gunicorn" {
					if strings.Join(unit.ExecReload, " ") != "/bin/kill -HUP $MAINPID" {
						t.Errorf("gunicorn ExecReload = %v, want [/bin/kill -HUP $MAINPID]", unit.ExecReload)
					}
				} else if len(unit.ExecReload) != 0 {
					t.Errorf("%s should not attach Gunicorn ExecReload, got %v", tc.server, unit.ExecReload)
				}
			})
		}
	})

	t.Run("ExecReloadNotAttachedToWorkersOrNonGunicornStartCommand", func(t *testing.T) {
		// Generic worker with EntryPoint (options["server"] unset) MUST NOT get Gunicorn HUP ExecReload.
		workerApp := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:          "app_wrk_gen",
				ShortID:        "wrkg",
				ProviderID:     runtimes.ProviderPython,
				RuntimeVersion: "3.12.9",
				IsWorker:       true,
			},
			AppDir:      "/srv/apps/app_wrk_gen",
			SharedDir:   "/srv/apps/app_wrk_gen/shared",
			SecretsPath: "/etc/platform/secrets/app_wrk_gen.env",
			Username:    "app_wrkg",
			GroupName:   "app_wrkg",
		}
		wUnit, err := p.ProvisionService(ctx, workerApp, runtimes.ReleaseContext{
			ReleaseID:  "rel-9",
			ReleaseDir: relDir,
			Artifact: runtimes.BuildArtifact{
				ReleaseDir: relDir,
				EntryPoint: []string{filepath.Join(venvBin, "python"), "-m", "worker"},
			},
		})
		if err != nil {
			t.Fatalf("ProvisionService(generic worker) error: %v", err)
		}
		if len(wUnit.ExecReload) != 0 {
			t.Errorf("generic worker must not have ExecReload, got %v", wUnit.ExecReload)
		}

		// Custom StartCommand running uvicorn (options["server"] unset) MUST NOT get Gunicorn HUP ExecReload.
		uvicornCustomApp := runtimes.AppContext{
			Spec: runtimes.AppSpec{
				AppID:          "app_custom_uv",
				ShortID:        "cuv",
				ProviderID:     runtimes.ProviderPython,
				RuntimeVersion: "3.12.9",
				Port:           18910,
				StartCommand:   []string{filepath.Join(venvBin, "uvicorn"), "main:app", "--host", "127.0.0.1", "--port", "18910"},
			},
			AppDir:      "/srv/apps/app_custom_uv",
			SharedDir:   "/srv/apps/app_custom_uv/shared",
			SecretsPath: "/etc/platform/secrets/app_custom_uv.env",
			Username:    "app_cuv",
			GroupName:   "app_cuv",
		}
		uvUnit, err := p.ProvisionService(ctx, uvicornCustomApp, runtimes.ReleaseContext{ReleaseID: "rel-9", ReleaseDir: relDir})
		if err != nil {
			t.Fatalf("ProvisionService(custom uvicorn) error: %v", err)
		}
		if len(uvUnit.ExecReload) != 0 {
			t.Errorf("custom uvicorn StartCommand must not attach Gunicorn ExecReload, got %v", uvUnit.ExecReload)
		}

		// Custom StartCommand running `python -m gunicorn` SHOULD attach Gunicorn HUP ExecReload.
		gunicornModApp := uvicornCustomApp
		gunicornModApp.Spec.StartCommand = []string{filepath.Join(venvBin, "python"), "-m", "gunicorn", "--bind", "127.0.0.1:18910", "app:app"}
		gUnit, err := p.ProvisionService(ctx, gunicornModApp, runtimes.ReleaseContext{ReleaseID: "rel-9", ReleaseDir: relDir})
		if err != nil {
			t.Fatalf("ProvisionService(custom python -m gunicorn) error: %v", err)
		}
		if strings.Join(gUnit.ExecReload, " ") != "/bin/kill -HUP $MAINPID" {
			t.Errorf("custom python -m gunicorn ExecReload = %v, want [/bin/kill -HUP $MAINPID]", gUnit.ExecReload)
		}
	})
}
