package hosting

import (
	"context"
	"errors"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
)

func newRuntimeTestManager(t *testing.T, runner ops.CommandRunner) (*Manager, string) {
	t.Helper()
	mgr, root := newTestManager(t, runner)
	mgr.NginxConfDir = filepath.Join(root, "etc", "nginx", "conf.d")
	mgr.NginxStagingDir = filepath.Join(root, "var", "lib", "hosting-panel", "nginx-staging")
	mgr.SuspendedPageDir = filepath.Join(root, "var", "lib", "hosting-panel", "suspended-pages")
	mgr.PHPFPMRoot = filepath.Join(root, "etc", "php")
	mgr.SecretsRoot = filepath.Join(root, "etc", "platform", "hosting-secrets")
	mgr.HtpasswdRoot = filepath.Join(root, "etc", "platform", "hosting-htpasswd")
	return mgr, root
}

func assertRealNginxSyntaxValid(t *testing.T, name, vhostConf string) {
	t.Helper()
	nginxPath, err := osexec.LookPath("nginx")
	if err != nil {
		return
	}
	testConf := vhostConf
	if os.Geteuid() != 0 {
		// Unprivileged nginx -t attempts bind() on listening sockets; remap :80 to
		// an unprivileged loopback port so syntax + semantic validation runs rootless.
		testConf = strings.ReplaceAll(testConf, "listen 80;", "listen 127.0.0.1:18080;")
		testConf = strings.ReplaceAll(testConf, "listen [::]:80;", "listen [::1]:18080;")
	}
	realMgr, _ := newRuntimeTestManager(t, ops.NewOSCommandRunner())
	realMgr.NginxBinary = nginxPath
	if err := realMgr.ValidateNginxConfig(context.Background(), name, testConf); err != nil {
		t.Fatalf("real nginx -t rejected %s config: %v\nconfig:\n%s", name, err, testConf)
	}
}

func TestEnsurePHPFPMUserPoolHardening(t *testing.T) {
	runner := &mockCommandRunner{}
	mgr, root := newRuntimeTestManager(t, runner)
	ctx := context.Background()

	// Pure renderer verification against canonical production paths.
	prodConf, err := RenderPHPFPMUserPool(PHPFPMUserPoolSpec{
		Username:    "alice",
		UID:         2001,
		GID:         2001,
		PHPVersion:  "8.3.14",
		MemoryMB:    1024,
		ShellAccess: agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED,
	})
	if err != nil {
		t.Fatalf("RenderPHPFPMUserPool: %v", err)
	}
	for _, want := range []string{
		"[alice]",
		"user = alice",
		"group = alice",
		"listen = /run/hoist-users/alice/php-8.3.sock",
		"listen.owner = alice",
		"listen.group = www-data",
		"listen.mode = 0660",
		"pm = ondemand",
		"pm.max_children = 21",
		"pm.process_idle_timeout = 30s",
		"php_admin_value[open_basedir] = /home/alice:/tmp",
		"php_admin_value[sys_temp_dir] = /home/alice/tmp",
		"php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,dl",
	} {
		if !strings.Contains(prodConf, want) {
			t.Errorf("PHP-FPM pool config missing %q:\n%s", want, prodConf)
		}
	}

	// Jailed shell lifts disable_functions restriction.
	jailedConf, err := RenderPHPFPMUserPool(PHPFPMUserPoolSpec{
		Username:    "alice",
		UID:         2001,
		GID:         2001,
		PHPVersion:  "8.3",
		MemoryMB:    512,
		ShellAccess: agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_JAILED_SHELL,
	})
	if err != nil {
		t.Fatalf("RenderPHPFPMUserPool(jailed): %v", err)
	}
	if strings.Contains(jailedConf, "disable_functions") {
		t.Errorf("expected disable_functions omitted for jailed_shell, got:\n%s", jailedConf)
	}

	// Full Manager.EnsurePHPFPMUserPool writes pool conf, systemd unit inside user slice, and reloads systemd.
	if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
		t.Fatalf("EnsureUserHomeLayout: %v", err)
	}
	if err := mgr.EnsurePHPFPMUserPool(ctx, PHPFPMUserPoolSpec{
		Username:    "alice",
		UID:         2001,
		GID:         2001,
		PHPVersion:  "8.3",
		MemoryMB:    1024,
		ShellAccess: agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED,
	}); err != nil {
		t.Fatalf("EnsurePHPFPMUserPool: %v", err)
	}

	poolPath := filepath.Join(root, "etc", "php", "8.3", "fpm", "hoist-users", "alice.conf")
	poolRaw, err := os.ReadFile(poolPath)
	if err != nil {
		t.Fatalf("read written pool config: %v", err)
	}
	if !strings.Contains(string(poolRaw), "user = alice") || !strings.Contains(string(poolRaw), "pm = ondemand") {
		t.Errorf("unexpected pool file content:\n%s", poolRaw)
	}

	unitPath := filepath.Join(mgr.SystemdDir, "hoist-php-8.3-alice.service")
	unitRaw, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatalf("read written php-fpm systemd unit: %v", err)
	}
	for _, want := range []string{
		"Slice=hoist-user-alice.slice",
		"--nodaemonize",
		"--fpm-config " + poolPath,
		"PrivateTmp=true",
		"ProtectSystem=strict",
	} {
		if !strings.Contains(string(unitRaw), want) {
			t.Errorf("php-fpm unit missing %q:\n%s", want, unitRaw)
		}
	}

	var sawReload, sawRestart bool
	for _, c := range runner.snapshot() {
		if c.Binary == "systemctl" && len(c.Args) == 1 && c.Args[0] == "daemon-reload" {
			sawReload = true
		}
		if c.Binary == "systemctl" && len(c.Args) == 2 && c.Args[0] == "reload-or-restart" && c.Args[1] == "hoist-php-8.3-alice.service" {
			sawRestart = true
		}
	}
	if !sawReload || !sawRestart {
		t.Fatalf("expected systemctl daemon-reload and reload-or-restart, got calls: %+v", runner.snapshot())
	}

	// Reject invalid version or escaped socket path.
	if err := mgr.EnsurePHPFPMUserPool(ctx, PHPFPMUserPoolSpec{
		Username:   "alice",
		UID:        2001,
		PHPVersion: "8.3;rm -rf /",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid php version, got %v", err)
	}
	if err := mgr.EnsurePHPFPMUserPool(ctx, PHPFPMUserPoolSpec{
		Username:   "alice",
		UID:        2001,
		PHPVersion: "8.3",
		SocketPath: filepath.Join(mgr.SocketRoot, "bob", "php-8.3.sock"),
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for cross-user socket path, got %v", err)
	}
}

func TestApplyUserAppUnitSliceAndSecretsHardening(t *testing.T) {
	runner := &mockCommandRunner{}
	mgr, root := newRuntimeTestManager(t, runner)
	ctx := context.Background()

	type chownCall struct {
		path string
		uid  int
		gid  int
	}
	var chowns []chownCall
	mgr.SkipChown = false
	mgr.ChownFunc = func(path string, uid, gid int) error {
		chowns = append(chowns, chownCall{path: path, uid: uid, gid: gid})
		return nil
	}

	if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
		t.Fatalf("EnsureUserHomeLayout: %v", err)
	}
	appDir := filepath.Join(mgr.UserHomeDir("alice"), "apps", "api")
	if err := os.MkdirAll(appDir, 0o750); err != nil {
		t.Fatalf("mkdir appDir: %v", err)
	}

	// 1. Unix-socket mode (HOIST_SOCKET).
	sockPath := filepath.Join(mgr.UserSocketDir("alice"), "dom_node1.sock")
	err := mgr.ApplyUserAppUnit(ctx, UserAppUnitSpec{
		Username:    "alice",
		UID:         2001,
		GID:         2001,
		DomainID:    "dom_node1",
		RuntimeType: agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
		WorkingDir:  appDir,
		EntryArgv:   []string{"/opt/runtimes/node-22/bin/node", "server.js"},
		SocketPath:  sockPath,
		Env: map[string]string{
			"NODE_ENV":     "production",
			"API_SECRET":   "super-secret-value",
			"HOIST_SOCKET": "/tmp/hijack.sock", // must be ignored/stripped so unit's socket stays authoritative
		},
	})
	if err != nil {
		t.Fatalf("ApplyUserAppUnit(socket): %v", err)
	}

	envPath := filepath.Join(root, "etc", "platform", "hosting-secrets", "alice", "dom_node1.env")
	envInfo, err := os.Stat(envPath)
	if err != nil {
		t.Fatalf("stat env file: %v", err)
	}
	if envInfo.Mode().Perm() != 0o640 {
		t.Errorf("env file mode = %#o, want 0640", envInfo.Mode().Perm())
	}
	envRaw, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("read env file: %v", err)
	}
	if !strings.Contains(string(envRaw), "API_SECRET=") || !strings.Contains(string(envRaw), "NODE_ENV=production") {
		t.Errorf("env file missing expected keys:\n%s", envRaw)
	}
	if strings.Contains(string(envRaw), "HOIST_SOCKET=") {
		t.Errorf("env file must not allow user override of HOIST_SOCKET:\n%s", envRaw)
	}

	foundEnvChown := false
	for _, c := range chowns {
		if c.uid == 0 && c.gid == 2001 && strings.HasPrefix(c.path, filepath.Dir(envPath)) {
			foundEnvChown = true
			break
		}
	}
	if !foundEnvChown {
		t.Errorf("expected secrets file chown to 0:2001 (root:alice), got: %+v", chowns)
	}

	unitPath := filepath.Join(mgr.SystemdDir, "hoist-uapp-alice-dom_node1.service")
	unitRaw, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatalf("read app unit: %v", err)
	}
	for _, want := range []string{
		"Slice=hoist-user-alice.slice",
		"User=alice",
		"Group=alice",
		"WorkingDirectory=" + appDir,
		"Environment=HOIST_SOCKET=" + sockPath,
		"EnvironmentFile=" + envPath,
		"ExecStart=/opt/runtimes/node-22/bin/node server.js",
		"NoNewPrivileges=true",
		"PrivateTmp=true",
		"ProtectSystem=strict",
		"ReadWritePaths=" + mgr.UserHomeDir("alice"),
	} {
		if !strings.Contains(string(unitRaw), want) {
			t.Errorf("app unit missing %q:\n%s", want, unitRaw)
		}
	}

	// 2. TCP loopback PORT mode (127.0.0.1:<port>) with canonical secrets path check via RenderUserAppUnit.
	tcpUnit, err := RenderUserAppUnit(UserAppUnitSpec{
		Username:        "alice",
		UID:             2001,
		GID:             2001,
		DomainID:        "dom_py1",
		RuntimeType:     agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PYTHON,
		HomeDir:         "/home/alice",
		WorkingDir:      "/home/alice/apps/py",
		EnvironmentFile: "/etc/platform/hosting-secrets/alice/dom_py1.env",
		EntryArgv:       []string{"/opt/runtimes/python-3.12/bin/gunicorn", "app:wsgi"},
		ListenPort:      12345,
	})
	if err != nil {
		t.Fatalf("RenderUserAppUnit(tcp): %v", err)
	}
	for _, want := range []string{
		"Slice=hoist-user-alice.slice",
		"User=alice",
		"Group=alice",
		"Environment=HOST=127.0.0.1",
		"Environment=PORT=12345",
		"EnvironmentFile=/etc/platform/hosting-secrets/alice/dom_py1.env",
		"NoNewPrivileges=true",
		"PrivateTmp=true",
		"ProtectSystem=strict",
		"ReadWritePaths=/home/alice",
	} {
		if !strings.Contains(tcpUnit, want) {
			t.Errorf("tcp app unit missing %q:\n%s", want, tcpUnit)
		}
	}

	// 3. Security rejections: working dir outside home, control-plane Valkey port, shell wrapper.
	if err := mgr.ApplyUserAppUnit(ctx, UserAppUnitSpec{
		Username:    "alice",
		UID:         2001,
		GID:         2001,
		DomainID:    "dom_bad1",
		RuntimeType: agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
		WorkingDir:  filepath.Join(mgr.UserHomeDir("bob"), "apps"),
		EntryArgv:   []string{"/usr/bin/node", "index.js"},
		ListenPort:  12000,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for cross-user WorkingDir, got %v", err)
	}
	if err := mgr.ApplyUserAppUnit(ctx, UserAppUnitSpec{
		Username:    "alice",
		UID:         2001,
		GID:         2001,
		DomainID:    "dom_bad2",
		RuntimeType: agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
		WorkingDir:  appDir,
		EntryArgv:   []string{"/usr/bin/node", "index.js"},
		ListenPort:  16379,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for control-plane Valkey port 16379, got %v", err)
	}
	if err := mgr.ApplyUserAppUnit(ctx, UserAppUnitSpec{
		Username:    "alice",
		UID:         2001,
		GID:         2001,
		DomainID:    "dom_bad3",
		RuntimeType: agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
		WorkingDir:  appDir,
		EntryArgv:   []string{"/bin/sh", "-c", "node index.js"},
		ListenPort:  12001,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for shell wrapper /bin/sh -c, got %v", err)
	}
}

func TestApplyDomainVhostMultiDomainKindsRedirectsAndSecurity(t *testing.T) {
	runner := &mockCommandRunner{}
	mgr, root := newRuntimeTestManager(t, runner)
	ctx := context.Background()

	if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
		t.Fatalf("EnsureUserHomeLayout: %v", err)
	}
	// Create AutoSSL cert files under /home/alice/ssl/alice.example.com/.
	sslDir := filepath.Join(mgr.UserHomeDir("alice"), "ssl", "alice.example.com")
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		t.Fatalf("mkdir sslDir: %v", err)
	}
	certPath := filepath.Join(sslDir, "fullchain.pem")
	keyPath := filepath.Join(sslDir, "privkey.pem")
	if err := os.WriteFile(certPath, []byte("CERT"), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte("KEY"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	// Primary PHP domain with alias, TLS AutoSSL, force HTTPS, redirect, ip_deny, and dir_privacy.
	err := mgr.ApplyDomainVhost(ctx, DomainVhostSpec{
		Username:       "alice",
		UID:            2001,
		DomainID:       "dom_primary",
		Domain:         "alice.example.com",
		AliasDomains:   []string{"www.alice.example.com", "parked.example.org"},
		Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
		DocrootRelpath: "public_html",
		RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PHP,
		RuntimeVersion: "8.3",
		ForceHTTPS:     true,
		TLSEnabled:     true,
		Redirects: []*agentv1.HostingDomainRedirect{
			{
				SourcePath:    "/old-blog",
				TargetUrl:     "https://alice.example.com/blog",
				StatusCode:    301,
				PreserveQuery: true,
				Enabled:       true,
			},
			{
				SourcePath: "/disabled",
				TargetUrl:  "https://alice.example.com/nope",
				StatusCode: 302,
				Enabled:    false,
			},
		},
		SecurityRules: []*agentv1.HostingDomainSecurityRule{
			{Kind: "ip_deny", PathPrefix: "/", Value: "203.0.113.0/24", Enabled: true},
			{Kind: "ip_allow", PathPrefix: "/admin", Value: "198.51.100.10", Enabled: true},
			{Kind: "ip_deny", PathPrefix: "/admin", Value: "0.0.0.0/0", Enabled: true},
			{Kind: "dir_privacy", PathPrefix: "/admin", Value: "admin:$apr1$salt$hashvalue", Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("ApplyDomainVhost(primary): %v", err)
	}

	vhostPath := filepath.Join(mgr.NginxConfDir, "hoist-alice-alice.example.com.conf")
	rawBytes, err := os.ReadFile(vhostPath)
	if err != nil {
		t.Fatalf("read vhost: %v", err)
	}
	conf := string(rawBytes)
	for _, want := range []string{
		"server_name alice.example.com www.alice.example.com parked.example.org;",
		"return 301 https://$host$request_uri;",
		"location ^~ /.well-known/acme-challenge/",
		"ssl_certificate " + certPath + ";",
		"ssl_certificate_key " + keyPath + ";",
		"root " + filepath.Join(mgr.UserHomeDir("alice"), "public_html") + ";",
		"fastcgi_pass unix:" + filepath.Join(mgr.UserSocketDir("alice"), "php-8.3.sock") + ";",
		"return 301 https://alice.example.com/blog$is_args$args;",
		"deny 203.0.113.0/24;",
		"allow 198.51.100.10;",
		`auth_basic "Restricted Area";`,
		"auth_basic_user_file " + filepath.Join(root, "etc", "platform", "hosting-htpasswd", "alice"),
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("vhost missing %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "/disabled") {
		t.Errorf("disabled redirect must not be emitted:\n%s", conf)
	}

	// Verify nginx -t ran before nginx -s reload.
	calls := runner.snapshot()
	var testIdx, reloadIdx = -1, -1
	for i, c := range calls {
		if c.Binary == "nginx" && len(c.Args) >= 2 && c.Args[0] == "-t" {
			testIdx = i
		}
		if c.Binary == "nginx" && len(c.Args) == 2 && c.Args[0] == "-s" && c.Args[1] == "reload" {
			reloadIdx = i
		}
	}
	if testIdx < 0 || reloadIdx < 0 || testIdx >= reloadIdx {
		t.Fatalf("expected nginx -t before nginx -s reload, got calls: %+v", calls)
	}

	// Test addon, subdomain, and alias kinds cleanly.
	for _, tc := range []struct {
		name string
		spec DomainVhostSpec
		want string
	}{
		{
			name: "addon static",
			spec: DomainVhostSpec{
				Username:       "alice",
				UID:            2001,
				DomainID:       "dom_addon",
				Domain:         "shop.example.org",
				Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_ADDON,
				DocrootRelpath: "domains/shop.example.org/public_html",
				RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
			},
			want: "try_files $uri $uri/ =404;",
		},
		{
			name: "subdomain nodejs unix socket",
			spec: DomainVhostSpec{
				Username:       "alice",
				UID:            2001,
				DomainID:       "dom_sub",
				Domain:         "api.alice.example.com",
				Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_SUBDOMAIN,
				DocrootRelpath: "subdomains/api",
				RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
				SocketPath:     filepath.Join(mgr.UserSocketDir("alice"), "dom_sub.sock"),
			},
			want: "proxy_pass http://unix:" + filepath.Join(mgr.UserSocketDir("alice"), "dom_sub.sock") + ":;",
		},
		{
			name: "alias python loopback tcp",
			spec: DomainVhostSpec{
				Username:       "alice",
				UID:            2001,
				DomainID:       "dom_alias",
				Domain:         "alias.example.net",
				Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_ALIAS,
				DocrootRelpath: "public_html",
				RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PYTHON,
				ListenPort:     12456,
			},
			want: "proxy_pass http://127.0.0.1:12456;",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := mgr.ApplyDomainVhost(ctx, tc.spec); err != nil {
				t.Fatalf("ApplyDomainVhost(%s): %v", tc.name, err)
			}
			p := filepath.Join(mgr.NginxConfDir, HostingVhostFilename("alice", tc.spec.Domain))
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read vhost %s: %v", p, err)
			}
			if !strings.Contains(string(b), tc.want) {
				t.Errorf("vhost for %s missing %q:\n%s", tc.name, tc.want, b)
			}
		})
	}

	// Reject TLS cert path outside /home/alice/ssl/.
	err = mgr.ApplyDomainVhost(ctx, DomainVhostSpec{
		Username:       "alice",
		UID:            2001,
		DomainID:       "dom_badtls",
		Domain:         "badtls.example.com",
		Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_ADDON,
		DocrootRelpath: "public_html",
		RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
		TLSEnabled:     true,
		TLSCertPath:    "/etc/ssl/private/other.pem",
		TLSKeyPath:     "/etc/ssl/private/other.key",
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for TLS cert outside user ssl dir, got %v", err)
	}
}

func TestRenderSuspendedVhost503And509XSSAndRollback(t *testing.T) {
	ctx := context.Background()

	xssBranding := &agentv1.HostingSuspendBranding{
		CompanyName:  `Acme <script>alert("xss")</script> Host`,
		SupportUrl:   `https://support.acme.test/help?q="><script>alert(2)</script>`,
		SupportEmail: `help@acme.test"><svg onload=alert(3)>`,
		LogoUrl:      `https://cdn.acme.test/logo.png" onload="alert(4)`,
		PrimaryColor: "#1a2b3c",
		Reason:       `Invoice overdue <img src=x onerror=alert(5)>`,
	}

	for _, tc := range []struct {
		name       string
		kind       agentv1.HostingSuspendTemplateKind
		statusCode string
		headline   string
	}{
		{
			name:       "503 account suspended",
			kind:       agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503,
			statusCode: "503",
			headline:   "Account Suspended",
		},
		{
			name:       "509 bandwidth limit exceeded",
			kind:       agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_BANDWIDTH_EXCEEDED_509,
			statusCode: "509",
			headline:   "Bandwidth Limit Exceeded",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &mockCommandRunner{}
			mgr, _ := newRuntimeTestManager(t, runner)

			err := mgr.RenderSuspendedVhost(ctx, SuspendedVhostSpec{
				Username:     "alice",
				Domain:       "alice.example.com",
				TemplateKind: tc.kind,
				Branding:     xssBranding,
			})
			if err != nil {
				t.Fatalf("RenderSuspendedVhost: %v", err)
			}

			htmlPath := filepath.Join(mgr.SuspendedPageDir, "alice", "alice.example.com.html")
			htmlRaw, err := os.ReadFile(htmlPath)
			if err != nil {
				t.Fatalf("read suspended html: %v", err)
			}
			htmlStr := string(htmlRaw)

			// Verify title, status, valid hex color (no ZgotmplZ), and strict XSS escaping.
			if !strings.Contains(htmlStr, tc.headline) || !strings.Contains(htmlStr, tc.statusCode) {
				t.Errorf("suspended HTML missing headline/status %s/%s:\n%s", tc.headline, tc.statusCode, htmlStr)
			}
			if !strings.Contains(htmlStr, "#1a2b3c") || strings.Contains(htmlStr, "ZgotmplZ") {
				t.Errorf("expected clean hex primary_color #1a2b3c without ZgotmplZ:\n%s", htmlStr)
			}
			for _, rawPayload := range []string{
				`<script>`,
				`<img src=x`,
				`<svg onload=`,
				`" onload="alert(4)`,
			} {
				if strings.Contains(htmlStr, rawPayload) {
					t.Errorf("unescaped XSS payload %q found in suspended HTML:\n%s", rawPayload, htmlStr)
				}
			}
			if !strings.Contains(htmlStr, "&lt;script&gt;") {
				t.Errorf("expected escaped &lt;script&gt; in HTML:\n%s", htmlStr)
			}

			vhostPath := filepath.Join(mgr.NginxConfDir, HostingVhostFilename("alice", "alice.example.com"))
			vhostRaw, err := os.ReadFile(vhostPath)
			if err != nil {
				t.Fatalf("read suspended vhost: %v", err)
			}
			vhostStr := string(vhostRaw)
			if !strings.Contains(vhostStr, "error_page "+tc.statusCode+" /alice.example.com.html;") ||
				!strings.Contains(vhostStr, "return "+tc.statusCode+";") {
				t.Errorf("suspended vhost missing %s directives:\n%s", tc.statusCode, vhostStr)
			}

			// Verify real nginx -t syntax when nginx binary is installed on host.
			assertRealNginxSyntaxValid(t, "real-check-"+tc.statusCode, vhostStr)
		})
	}

	// Reject malicious primary_color CSS injection and javascript: / data: URLs.
	mgr, _ := newRuntimeTestManager(t, &mockCommandRunner{})
	for _, bad := range []struct {
		name     string
		branding *agentv1.HostingSuspendBranding
	}{
		{
			name:     "css injection primary_color",
			branding: &agentv1.HostingSuspendBranding{PrimaryColor: "#fff; } body { background:red }"},
		},
		{
			name:     "javascript support_url",
			branding: &agentv1.HostingSuspendBranding{SupportUrl: "javascript:alert(1)"},
		},
		{
			name:     "data logo_url",
			branding: &agentv1.HostingSuspendBranding{LogoUrl: "data:text/html,<script>alert(1)</script>"},
		},
	} {
		t.Run(bad.name, func(t *testing.T) {
			err := mgr.RenderSuspendedVhost(ctx, SuspendedVhostSpec{
				Username:     "alice",
				Domain:       "alice.example.com",
				TemplateKind: agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503,
				Branding:     bad.branding,
			})
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for %s, got %v", bad.name, err)
			}
		})
	}

	// Rollback on nginx -t failure: staged config removed, live vhost & HTML remain untouched!
	t.Run("rollback on nginx -t failure preserves live config", func(t *testing.T) {
		failRunner := &mockCommandRunner{
			handler: func(spec ops.CommandSpec, _ string) (ops.CommandResult, error) {
				if spec.Binary == "nginx" && len(spec.Args) > 0 && spec.Args[0] == "-t" {
					return ops.CommandResult{ExitCode: 1, Stderr: "nginx: invalid directive"}, &ops.CommandError{
						Binary:   spec.Binary,
						ExitCode: 1,
						Stderr:   "nginx: invalid directive",
						Err:      errors.New("exit status 1"),
					}
				}
				return ops.CommandResult{}, nil
			},
		}
		failMgr, _ := newRuntimeTestManager(t, failRunner)
		if err := os.MkdirAll(failMgr.NginxConfDir, 0o755); err != nil {
			t.Fatalf("mkdir nginx dir: %v", err)
		}
		livePath := filepath.Join(failMgr.NginxConfDir, HostingVhostFilename("alice", "alice.example.com"))
		originalConf := "# known-good active vhost\nserver { listen 80; server_name alice.example.com; }\n"
		if err := os.WriteFile(livePath, []byte(originalConf), 0o644); err != nil {
			t.Fatalf("write live vhost: %v", err)
		}

		err := failMgr.RenderSuspendedVhost(ctx, SuspendedVhostSpec{
			Username:     "alice",
			Domain:       "alice.example.com",
			TemplateKind: agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503,
			Branding:     &agentv1.HostingSuspendBranding{CompanyName: "Acme"},
		})
		if err == nil {
			t.Fatalf("expected error when nginx -t fails")
		}

		gotLive, err := os.ReadFile(livePath)
		if err != nil {
			t.Fatalf("read live vhost after rollback: %v", err)
		}
		if string(gotLive) != originalConf {
			t.Errorf("live vhost mutated on nginx -t failure:\ngot:  %q\nwant: %q", string(gotLive), originalConf)
		}

		// Ensure no staged .conf remains in staging dir.
		entries, _ := os.ReadDir(failMgr.NginxStagingDir)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".conf") {
				t.Errorf("staged config %q was not rolled back after nginx -t failure", e.Name())
			}
		}
		// Ensure live suspended HTML was not created on failed validation.
		htmlPath := filepath.Join(failMgr.SuspendedPageDir, "alice", "alice.example.com.html")
		if _, err := os.Stat(htmlPath); !os.IsNotExist(err) {
			t.Errorf("expected suspended HTML %s not to be promoted on nginx -t failure", htmlPath)
		}
	})
}

func TestNginxConfigInjectionAndPathTraversalRejected(t *testing.T) {
	mgr, _ := newRuntimeTestManager(t, &mockCommandRunner{})
	ctx := context.Background()

	if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
		t.Fatalf("EnsureUserHomeLayout: %v", err)
	}
	// Create symlink inside alice's home pointing outside to test symlink escape defense.
	symlinkPath := filepath.Join(mgr.UserHomeDir("alice"), "escape")
	if err := os.Symlink("/etc", symlinkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	cases := []struct {
		name string
		spec DomainVhostSpec
	}{
		{
			name: "domain newline injection",
			spec: DomainVhostSpec{
				Username: "alice", UID: 2001, DomainID: "dom_1",
				Domain:         "evil.com;\n} server { listen 80;",
				Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
				DocrootRelpath: "public_html",
				RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
			},
		},
		{
			name: "docroot traversal ..",
			spec: DomainVhostSpec{
				Username: "alice", UID: 2001, DomainID: "dom_2",
				Domain:         "alice.example.com",
				Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
				DocrootRelpath: "../bob/public_html",
				RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
			},
		},
		{
			name: "docroot absolute path",
			spec: DomainVhostSpec{
				Username: "alice", UID: 2001, DomainID: "dom_3",
				Domain:         "alice.example.com",
				Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
				DocrootRelpath: "/etc/passwd",
				RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
			},
		},
		{
			name: "docroot symlink escape",
			spec: DomainVhostSpec{
				Username: "alice", UID: 2001, DomainID: "dom_4",
				Domain:         "alice.example.com",
				Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
				DocrootRelpath: "escape",
				RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
			},
		},
		{
			name: "redirect target nginx injection",
			spec: DomainVhostSpec{
				Username: "alice", UID: 2001, DomainID: "dom_5",
				Domain:         "alice.example.com",
				Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
				DocrootRelpath: "public_html",
				RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
				Redirects: []*agentv1.HostingDomainRedirect{
					{SourcePath: "/a", TargetUrl: "https://evil.com/; add_header X-Pwned 1;", StatusCode: 301, Enabled: true},
				},
			},
		},
		{
			name: "security rule invalid CIDR",
			spec: DomainVhostSpec{
				Username: "alice", UID: 2001, DomainID: "dom_6",
				Domain:         "alice.example.com",
				Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
				DocrootRelpath: "public_html",
				RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
				SecurityRules: []*agentv1.HostingDomainSecurityRule{
					{Kind: "ip_deny", PathPrefix: "/", Value: "all; allow 1.2.3.4", Enabled: true},
				},
			},
		},
		{
			name: "cross-user socket path rejected",
			spec: DomainVhostSpec{
				Username: "alice", UID: 2001, DomainID: "dom_7",
				Domain:         "alice.example.com",
				Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
				DocrootRelpath: "public_html",
				RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
				SocketPath:     filepath.Join(mgr.SocketRoot, "bob", "dom_bob.sock"),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := mgr.ApplyDomainVhost(ctx, tc.spec)
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestApplyHostingDomainVhostRPCAndManagerDefaults(t *testing.T) {
	runner := &mockCommandRunner{}
	mgr, _ := newRuntimeTestManager(t, runner)
	ctx := context.Background()

	if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
		t.Fatalf("EnsureUserHomeLayout: %v", err)
	}

	// 1. Apply PHP domain via HostingOps RPC: creates PHP-FPM pool + Nginx vhost.
	phpResp, err := mgr.ApplyHostingDomainVhost(ctx, &agentv1.ApplyHostingDomainVhostRequest{
		AccountId:      "acct_alice",
		DomainId:       "dom_php1",
		Username:       "alice",
		Uid:            2001,
		Domain:         "alice.example.com",
		AliasDomains:   []string{"www.alice.example.com"},
		Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
		DocrootRelpath: "public_html",
		RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PHP,
		RuntimeVersion: "8.3",
		ShellAccess:    agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED,
		SliceLimits: &agentv1.HostingSliceLimits{
			CpuMillicores: 1000,
			MemoryMb:      1024,
			IoMbps:        50,
			MaxProcesses:  64,
		},
	})
	if err != nil {
		t.Fatalf("ApplyHostingDomainVhost(php): %v", err)
	}
	if !phpResp.GetApplied() || phpResp.GetConfigSha256() == "" || phpResp.GetRuntimeUnitName() != "hoist-php-8.3-alice.service" {
		t.Fatalf("unexpected php ApplyHostingDomainVhostResponse: %+v", phpResp)
	}
	if !strings.HasSuffix(phpResp.GetSocketPath(), "/alice/php-8.3.sock") {
		t.Errorf("unexpected php socket path: %q", phpResp.GetSocketPath())
	}

	// Verify real nginx -t syntax for rendered PHP vhost with redirects, ip_deny, ip_allow, and dir_privacy.
	if err := mgr.ApplyDomainVhost(ctx, DomainVhostSpec{
		Username:       "alice",
		UID:            2001,
		DomainID:       "dom_complex",
		Domain:         "complex.alice.example.com",
		AliasDomains:   []string{"www.complex.alice.example.com"},
		Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_SUBDOMAIN,
		DocrootRelpath: "public_html",
		RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PHP,
		RuntimeVersion: "8.3",
		Redirects: []*agentv1.HostingDomainRedirect{
			{SourcePath: "/legacy", TargetUrl: "https://complex.alice.example.com/new", StatusCode: 301, PreserveQuery: true, Enabled: true},
		},
		SecurityRules: []*agentv1.HostingDomainSecurityRule{
			{Kind: "ip_deny", PathPrefix: "/", Value: "203.0.113.0/24", Enabled: true},
			{Kind: "ip_allow", PathPrefix: "/admin", Value: "198.51.100.10", Enabled: true},
			{Kind: "ip_deny", PathPrefix: "/admin", Value: "0.0.0.0/0", Enabled: true},
			{Kind: "dir_privacy", PathPrefix: "/admin", Value: "admin:$apr1$salt$hashvalue", Enabled: true},
		},
	}); err != nil {
		t.Fatalf("ApplyDomainVhost(complex): %v", err)
	}
	complexRaw, err := os.ReadFile(filepath.Join(mgr.NginxConfDir, HostingVhostFilename("alice", "complex.alice.example.com")))
	if err != nil {
		t.Fatalf("read complex vhost: %v", err)
	}
	assertRealNginxSyntaxValid(t, "real-check-complex-php", string(complexRaw))

	// Verify real nginx -t syntax for rendered PHP vhost too when nginx binary exists.
	vhostRaw, err := os.ReadFile(phpResp.GetVhostPath())
	if err != nil {
		t.Fatalf("read php vhost: %v", err)
	}
	assertRealNginxSyntaxValid(t, "real-check-php", string(vhostRaw))

	// 2. UpdateHostingUserLimits with php_versions updates PHP-FPM pool by default (no custom hook needed).
	updResp, err := mgr.UpdateHostingUserLimits(ctx, &agentv1.UpdateHostingUserLimitsRequest{
		AccountId:   "acct_alice",
		Username:    "alice",
		Uid:         2001,
		ShellAccess: agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_JAILED_SHELL,
		SliceLimits: &agentv1.HostingSliceLimits{
			CpuMillicores: 2000,
			MemoryMb:      2048,
			IoMbps:        100,
			MaxProcesses:  128,
		},
		PhpVersions: []string{"8.3"},
	})
	if err != nil {
		t.Fatalf("UpdateHostingUserLimits: %v", err)
	}
	if len(updResp.GetUpdatedPhpPools()) != 1 || updResp.GetUpdatedPhpPools()[0] != "hoist-php-8.3-alice.service" {
		t.Fatalf("expected updated_php_pools=[hoist-php-8.3-alice.service], got %v", updResp.GetUpdatedPhpPools())
	}

	// 3. SetHostingUserSuspended(true, 509) swaps live vhost to 509; unsuspend restores original PHP vhost!
	suspResp, err := mgr.SetHostingUserSuspended(ctx, &agentv1.SetHostingUserSuspendedRequest{
		AccountId:    "acct_alice",
		Username:     "alice",
		Uid:          2001,
		Suspended:    true,
		TemplateKind: agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_BANDWIDTH_EXCEEDED_509,
		Domains:      []string{"alice.example.com"},
		Branding:     &agentv1.HostingSuspendBranding{CompanyName: "Acme Hosting"},
	})
	if err != nil {
		t.Fatalf("SetHostingUserSuspended(true): %v", err)
	}
	if suspResp.GetVhostsUpdated() != 1 {
		t.Fatalf("expected VhostsUpdated=1 on suspend, got %d", suspResp.GetVhostsUpdated())
	}
	suspVhost, _ := os.ReadFile(phpResp.GetVhostPath())
	if !strings.Contains(string(suspVhost), "return 509;") {
		t.Errorf("expected live vhost to be swapped to 509:\n%s", suspVhost)
	}
	if !strings.Contains(string(suspVhost), "server_name alice.example.com www.alice.example.com;") {
		t.Errorf("expected alias domain preserved on suspended vhost:\n%s", suspVhost)
	}

	unsuspResp, err := mgr.SetHostingUserSuspended(ctx, &agentv1.SetHostingUserSuspendedRequest{
		AccountId: "acct_alice",
		Username:  "alice",
		Uid:       2001,
		Suspended: false,
		Domains:   []string{"alice.example.com"},
	})
	if err != nil {
		t.Fatalf("SetHostingUserSuspended(false): %v", err)
	}
	if unsuspResp.GetVhostsUpdated() != 1 {
		t.Fatalf("expected VhostsUpdated=1 on unsuspend restore, got %d", unsuspResp.GetVhostsUpdated())
	}
	restoredVhost, _ := os.ReadFile(phpResp.GetVhostPath())
	if !strings.Contains(string(restoredVhost), "fastcgi_pass unix:") {
		t.Errorf("expected original PHP vhost restored after unsuspend:\n%s", restoredVhost)
	}

	// 4. Apply non-PHP Node.js domain and then remove via remove=true.
	nodeResp, err := mgr.ApplyHostingDomainVhost(ctx, &agentv1.ApplyHostingDomainVhostRequest{
		AccountId:      "acct_alice",
		DomainId:       "dom_node2",
		Username:       "alice",
		Uid:            2001,
		Domain:         "api.alice.example.com",
		Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_SUBDOMAIN,
		DocrootRelpath: "subdomains/api",
		RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
		EntryArgv:      []string{"/opt/runtimes/node-22/bin/node", "server.js"},
		ListenPort:     12500,
		Env:            map[string]string{"APP_MODE": "prod"},
	})
	if err != nil {
		t.Fatalf("ApplyHostingDomainVhost(node): %v", err)
	}
	if !nodeResp.GetApplied() || nodeResp.GetRuntimeUnitName() != "hoist-uapp-alice-dom_node2.service" || nodeResp.GetListenPort() != 12500 {
		t.Fatalf("unexpected node ApplyHostingDomainVhostResponse: %+v", nodeResp)
	}

	remResp, err := mgr.ApplyHostingDomainVhost(ctx, &agentv1.ApplyHostingDomainVhostRequest{
		AccountId: "acct_alice",
		DomainId:  "dom_node2",
		Username:  "alice",
		Uid:       2001,
		Domain:    "api.alice.example.com",
		Remove:    true,
	})
	if err != nil {
		t.Fatalf("ApplyHostingDomainVhost(remove): %v", err)
	}
	if !remResp.GetRemoved() {
		t.Fatalf("expected removed=true, got %+v", remResp)
	}
	if _, err := os.Stat(nodeResp.GetVhostPath()); !os.IsNotExist(err) {
		t.Errorf("expected removed vhost %s to not exist", nodeResp.GetVhostPath())
	}
	if _, err := os.Stat(filepath.Join(mgr.SystemdDir, "hoist-uapp-alice-dom_node2.service")); !os.IsNotExist(err) {
		t.Errorf("expected removed app unit to not exist")
	}

	// 5. TerminateHostingUser cleans up remaining vhosts and PHP-FPM units by default.
	termResp, err := mgr.TerminateHostingUser(ctx, &agentv1.TerminateHostingUserRequest{
		AccountId:     "acct_alice",
		Username:      "alice",
		Uid:           2001,
		Domains:       []string{"alice.example.com"},
		RemoveHomeDir: true,
	})
	if err != nil {
		t.Fatalf("TerminateHostingUser: %v", err)
	}
	if termResp.GetVhostsRemoved() < 1 {
		t.Errorf("expected VhostsRemoved >= 1 on terminate, got %d", termResp.GetVhostsRemoved())
	}
	if _, err := os.Stat(phpResp.GetVhostPath()); !os.IsNotExist(err) {
		t.Errorf("expected alice.example.com vhost removed on terminate")
	}
	if _, err := os.Stat(filepath.Join(mgr.SystemdDir, "hoist-php-8.3-alice.service")); !os.IsNotExist(err) {
		t.Errorf("expected php-fpm unit removed on terminate")
	}
}

func TestSuspendedVhostRejectsOutOfTreeAndSymlinkedTLS(t *testing.T) {
	ctx := context.Background()

	// 1. RenderSuspendedNginxConfig rejects TLS paths outside /home/<username>/ssl/.
	_, err := RenderSuspendedNginxConfig(SuspendedVhostSpec{
		Username:     "alice",
		Domain:       "alice.example.com",
		TemplateKind: agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503,
		TLSEnabled:   true,
		TLSCertPath:  "/home/bob/ssl/bob.example.com/fullchain.pem",
		TLSKeyPath:   "/home/bob/ssl/bob.example.com/privkey.pem",
	}, "/var/lib/hosting-panel/suspended-pages/alice")
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("RenderSuspendedNginxConfig: expected ErrInvalidInput for cross-tenant TLS path, got %v", err)
	}

	// 2. RenderSuspendedVhost rejects out-of-tree TLS paths and symlinked certs/keys.
	t.Run("RenderSuspendedVhost rejects out-of-tree and symlinked certs", func(t *testing.T) {
		mgr, _ := newRuntimeTestManager(t, &mockCommandRunner{})
		if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
			t.Fatalf("EnsureUserHomeLayout(alice): %v", err)
		}
		if _, err := mgr.EnsureUserHomeLayout("bob", 2002, 2002); err != nil {
			t.Fatalf("EnsureUserHomeLayout(bob): %v", err)
		}

		bobSSLDir := filepath.Join(mgr.UserHomeDir("bob"), "ssl", "bob.example.com")
		if err := os.MkdirAll(bobSSLDir, 0o700); err != nil {
			t.Fatalf("mkdir bob ssl: %v", err)
		}
		bobCert := filepath.Join(bobSSLDir, "fullchain.pem")
		bobKey := filepath.Join(bobSSLDir, "privkey.pem")
		if err := os.WriteFile(bobCert, []byte("BOB-CERT"), 0o600); err != nil {
			t.Fatalf("write bob cert: %v", err)
		}
		if err := os.WriteFile(bobKey, []byte("BOB-KEY"), 0o600); err != nil {
			t.Fatalf("write bob key: %v", err)
		}

		// Out-of-tree cross-tenant paths.
		err := mgr.RenderSuspendedVhost(ctx, SuspendedVhostSpec{
			Username:     "alice",
			Domain:       "alice.example.com",
			TemplateKind: agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503,
			TLSEnabled:   true,
			TLSCertPath:  bobCert,
			TLSKeyPath:   bobKey,
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for cross-tenant TLS paths, got %v", err)
		}

		// Symlinked privkey.pem inside /home/alice/ssl/alice.example.com/ pointing to bob's key.
		aliceSSLDir := filepath.Join(mgr.UserHomeDir("alice"), "ssl", "alice.example.com")
		if err := os.MkdirAll(aliceSSLDir, 0o700); err != nil {
			t.Fatalf("mkdir alice ssl: %v", err)
		}
		aliceCert := filepath.Join(aliceSSLDir, "fullchain.pem")
		aliceKey := filepath.Join(aliceSSLDir, "privkey.pem")
		if err := os.WriteFile(aliceCert, []byte("ALICE-CERT"), 0o600); err != nil {
			t.Fatalf("write alice cert: %v", err)
		}
		if err := os.Symlink(bobKey, aliceKey); err != nil {
			t.Fatalf("symlink alice key -> bob key: %v", err)
		}

		err = mgr.RenderSuspendedVhost(ctx, SuspendedVhostSpec{
			Username:     "alice",
			Domain:       "alice.example.com",
			TemplateKind: agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503,
			TLSEnabled:   true,
			TLSCertPath:  aliceCert,
			TLSKeyPath:   aliceKey,
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for symlinked privkey.pem, got %v", err)
		}

		// Symlinked /home/alice/ssl directory itself pointing to /home/bob/ssl.
		aliceSSLRoot := filepath.Join(mgr.UserHomeDir("alice"), "ssl")
		if err := os.RemoveAll(aliceSSLRoot); err != nil {
			t.Fatalf("remove alice ssl root: %v", err)
		}
		if err := os.Symlink(filepath.Join(mgr.UserHomeDir("bob"), "ssl"), aliceSSLRoot); err != nil {
			t.Fatalf("symlink alice ssl root -> bob ssl root: %v", err)
		}
		err = mgr.RenderSuspendedVhost(ctx, SuspendedVhostSpec{
			Username:     "alice",
			Domain:       "bob.example.com",
			TemplateKind: agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503,
			TLSEnabled:   true,
			TLSCertPath:  filepath.Join(aliceSSLRoot, "bob.example.com", "fullchain.pem"),
			TLSKeyPath:   filepath.Join(aliceSSLRoot, "bob.example.com", "privkey.pem"),
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput when /home/alice/ssl itself is a symlink, got %v", err)
		}
	})

	// 3. SetHostingUserSuspended ignores symlinked SSL cert/key under /home/alice/ssl/ and falls back safely to HTTP-only.
	t.Run("SetHostingUserSuspended refuses symlinked ssl files during auto-detect", func(t *testing.T) {
		mgr, _ := newRuntimeTestManager(t, &mockCommandRunner{})
		if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
			t.Fatalf("EnsureUserHomeLayout(alice): %v", err)
		}
		if _, err := mgr.EnsureUserHomeLayout("bob", 2002, 2002); err != nil {
			t.Fatalf("EnsureUserHomeLayout(bob): %v", err)
		}
		bobSSLDir := filepath.Join(mgr.UserHomeDir("bob"), "ssl", "bob.example.com")
		if err := os.MkdirAll(bobSSLDir, 0o700); err != nil {
			t.Fatalf("mkdir bob ssl: %v", err)
		}
		bobCert := filepath.Join(bobSSLDir, "fullchain.pem")
		bobKey := filepath.Join(bobSSLDir, "privkey.pem")
		if err := os.WriteFile(bobCert, []byte("BOB-CERT"), 0o600); err != nil {
			t.Fatalf("write bob cert: %v", err)
		}
		if err := os.WriteFile(bobKey, []byte("BOB-KEY"), 0o600); err != nil {
			t.Fatalf("write bob key: %v", err)
		}

		aliceSSLDir := filepath.Join(mgr.UserHomeDir("alice"), "ssl", "alice.example.com")
		if err := os.MkdirAll(aliceSSLDir, 0o700); err != nil {
			t.Fatalf("mkdir alice ssl: %v", err)
		}
		if err := os.Symlink(bobCert, filepath.Join(aliceSSLDir, "fullchain.pem")); err != nil {
			t.Fatalf("symlink cert: %v", err)
		}
		if err := os.Symlink(bobKey, filepath.Join(aliceSSLDir, "privkey.pem")); err != nil {
			t.Fatalf("symlink key: %v", err)
		}

		resp, err := mgr.SetHostingUserSuspended(ctx, &agentv1.SetHostingUserSuspendedRequest{
			AccountId:    "acct_alice",
			Username:     "alice",
			Uid:          2001,
			Suspended:    true,
			TemplateKind: agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503,
			Domains:      []string{"alice.example.com"},
		})
		if err != nil {
			t.Fatalf("SetHostingUserSuspended: %v", err)
		}
		if resp.GetVhostsUpdated() != 1 {
			t.Fatalf("expected VhostsUpdated=1, got %d", resp.GetVhostsUpdated())
		}
		vhostRaw, err := os.ReadFile(filepath.Join(mgr.NginxConfDir, HostingVhostFilename("alice", "alice.example.com")))
		if err != nil {
			t.Fatalf("read suspended vhost: %v", err)
		}
		if strings.Contains(string(vhostRaw), "ssl_certificate") {
			t.Fatalf("suspended vhost must NOT enable TLS for symlinked cert/key:\n%s", vhostRaw)
		}
	})
}

func TestACMEChallengeBypassesRootSecurityRules(t *testing.T) {
	mgr, _ := newRuntimeTestManager(t, &mockCommandRunner{})
	ctx := context.Background()

	if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
		t.Fatalf("EnsureUserHomeLayout: %v", err)
	}

	err := mgr.ApplyDomainVhost(ctx, DomainVhostSpec{
		Username:       "alice",
		UID:            2001,
		DomainID:       "dom_rootsec",
		Domain:         "locked.alice.example.com",
		Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_SUBDOMAIN,
		DocrootRelpath: "public_html",
		RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
		SecurityRules: []*agentv1.HostingDomainSecurityRule{
			{Kind: "ip_deny", PathPrefix: "/", Value: "0.0.0.0/0", Enabled: true},
			{Kind: "dir_privacy", PathPrefix: "/", Value: "admin:$apr1$salt$hashvalue", Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("ApplyDomainVhost: %v", err)
	}

	vhostRaw, err := os.ReadFile(filepath.Join(mgr.NginxConfDir, HostingVhostFilename("alice", "locked.alice.example.com")))
	if err != nil {
		t.Fatalf("read vhost: %v", err)
	}
	conf := string(vhostRaw)
	acmeIdx := strings.Index(conf, "location ^~ /.well-known/acme-challenge/ {")
	if acmeIdx < 0 {
		t.Fatalf("missing ACME challenge location:\n%s", conf)
	}
	acmeBlockEnd := strings.Index(conf[acmeIdx:], "\n    }")
	if acmeBlockEnd < 0 {
		t.Fatalf("malformed ACME block:\n%s", conf)
	}
	acmeBlock := conf[acmeIdx : acmeIdx+acmeBlockEnd]
	if !strings.Contains(acmeBlock, "allow all;") {
		t.Errorf("ACME location missing 'allow all;':\n%s", acmeBlock)
	}
	if !strings.Contains(acmeBlock, "auth_basic off;") {
		t.Errorf("ACME location missing 'auth_basic off;':\n%s", acmeBlock)
	}
	assertRealNginxSyntaxValid(t, "real-check-acme-bypass", conf)
}

func TestProtectedSubpathDeniesDotfiles(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name        string
		runtimeType agentv1.HostingRuntimeType
		phpVer      string
	}{
		{name: "static", runtimeType: agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC},
		{name: "php", runtimeType: agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PHP, phpVer: "8.3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr, _ := newRuntimeTestManager(t, &mockCommandRunner{})
			if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
				t.Fatalf("EnsureUserHomeLayout: %v", err)
			}
			domain := tc.name + ".alice.example.com"
			err := mgr.ApplyDomainVhost(ctx, DomainVhostSpec{
				Username:       "alice",
				UID:            2001,
				DomainID:       "dom_" + tc.name,
				Domain:         domain,
				Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_SUBDOMAIN,
				DocrootRelpath: "public_html",
				RuntimeType:    tc.runtimeType,
				RuntimeVersion: tc.phpVer,
				SecurityRules: []*agentv1.HostingDomainSecurityRule{
					{Kind: "dir_privacy", PathPrefix: "/admin", Value: "admin:$apr1$salt$hashvalue", Enabled: true},
				},
			})
			if err != nil {
				t.Fatalf("ApplyDomainVhost(%s): %v", tc.name, err)
			}

			vhostRaw, err := os.ReadFile(filepath.Join(mgr.NginxConfDir, HostingVhostFilename("alice", domain)))
			if err != nil {
				t.Fatalf("read vhost: %v", err)
			}
			conf := string(vhostRaw)
			adminIdx := strings.Index(conf, "location ^~ /admin {")
			if adminIdx < 0 {
				t.Fatalf("missing location ^~ /admin block:\n%s", conf)
			}
			adminBlock := conf[adminIdx:]
			dotIdx := strings.Index(adminBlock, `location ~ /\.(?!well-known) {`)
			if dotIdx < 0 || !strings.Contains(adminBlock[dotIdx:], "deny all;") {
				t.Errorf("protected subpath /admin missing nested dotfile deny rule:\n%s", adminBlock)
			}
			if tc.runtimeType == agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PHP {
				phpIdx := strings.Index(adminBlock, `location ~ \.php$ {`)
				if phpIdx < 0 || dotIdx >= phpIdx {
					t.Errorf("dotfile deny rule must appear before nested .php location inside /admin:\n%s", adminBlock)
				}
			}
			assertRealNginxSyntaxValid(t, "real-check-subpath-dotfile-"+tc.name, conf)
		})
	}
}

func TestApplyUserAppUnitConfinesEnvironmentFile(t *testing.T) {
	ctx := context.Background()
	mgr, root := newRuntimeTestManager(t, &mockCommandRunner{})

	if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
		t.Fatalf("EnsureUserHomeLayout: %v", err)
	}
	appDir := filepath.Join(mgr.UserHomeDir("alice"), "apps", "api")
	if err := os.MkdirAll(appDir, 0o750); err != nil {
		t.Fatalf("mkdir appDir: %v", err)
	}

	// 1. Cross-user secrets path rejected.
	err := mgr.ApplyUserAppUnit(ctx, UserAppUnitSpec{
		Username:        "alice",
		UID:             2001,
		GID:             2001,
		DomainID:        "dom_env1",
		RuntimeType:     agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
		WorkingDir:      appDir,
		EntryArgv:       []string{"/usr/bin/node", "server.js"},
		ListenPort:      12600,
		EnvironmentFile: filepath.Join(mgr.SecretsRoot, "bob", "dom_env1.env"),
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for cross-user EnvironmentFile, got %v", err)
	}

	// 2. Arbitrary outside path rejected.
	outsideTarget := filepath.Join(root, "outside.env")
	if err := os.WriteFile(outsideTarget, []byte("KEEP=1\n"), 0o600); err != nil {
		t.Fatalf("write outsideTarget: %v", err)
	}
	err = mgr.ApplyUserAppUnit(ctx, UserAppUnitSpec{
		Username:        "alice",
		UID:             2001,
		GID:             2001,
		DomainID:        "dom_env2",
		RuntimeType:     agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
		WorkingDir:      appDir,
		EntryArgv:       []string{"/usr/bin/node", "server.js"},
		ListenPort:      12601,
		EnvironmentFile: outsideTarget,
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for outside EnvironmentFile, got %v", err)
	}

	// 3. Symlinked env file inside alice's secrets dir rejected without touching target.
	aliceSecretsDir := filepath.Join(mgr.SecretsRoot, "alice")
	if err := os.MkdirAll(aliceSecretsDir, 0o750); err != nil {
		t.Fatalf("mkdir aliceSecretsDir: %v", err)
	}
	symlinkEnv := filepath.Join(aliceSecretsDir, "dom_env3.env")
	if err := os.Symlink(outsideTarget, symlinkEnv); err != nil {
		t.Fatalf("symlink env: %v", err)
	}
	err = mgr.ApplyUserAppUnit(ctx, UserAppUnitSpec{
		Username:        "alice",
		UID:             2001,
		GID:             2001,
		DomainID:        "dom_env3",
		RuntimeType:     agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
		WorkingDir:      appDir,
		EntryArgv:       []string{"/usr/bin/node", "server.js"},
		ListenPort:      12602,
		EnvironmentFile: symlinkEnv,
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for symlinked EnvironmentFile, got %v", err)
	}
	rawOutside, _ := os.ReadFile(outsideTarget)
	if string(rawOutside) != "KEEP=1\n" {
		t.Fatalf("outside symlink target was modified: %q", string(rawOutside))
	}

	// 4. Symlinked secrets parent dir (<SecretsRoot>/alice -> /tmp/...) rejected.
	if err := os.RemoveAll(aliceSecretsDir); err != nil {
		t.Fatalf("remove aliceSecretsDir: %v", err)
	}
	outsideDir := filepath.Join(root, "outside-dir")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatalf("mkdir outsideDir: %v", err)
	}
	if err := os.Symlink(outsideDir, aliceSecretsDir); err != nil {
		t.Fatalf("symlink aliceSecretsDir: %v", err)
	}
	err = mgr.ApplyUserAppUnit(ctx, UserAppUnitSpec{
		Username:        "alice",
		UID:             2001,
		GID:             2001,
		DomainID:        "dom_env4",
		RuntimeType:     agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
		WorkingDir:      appDir,
		EntryArgv:       []string{"/usr/bin/node", "server.js"},
		ListenPort:      12603,
		EnvironmentFile: filepath.Join(aliceSecretsDir, "dom_env4.env"),
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for symlinked secrets parent dir, got %v", err)
	}
}

func TestUpdateUserPHPPoolsPreservesMaxChildrenWhenSliceLimitsNil(t *testing.T) {
	ctx := context.Background()
	mgr, _ := newRuntimeTestManager(t, &mockCommandRunner{})

	if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
		t.Fatalf("EnsureUserHomeLayout: %v", err)
	}

	// 1. Create PHP 8.3 pool with 2048 MiB memory -> pm.max_children = 2048/48 = 42.
	if err := mgr.EnsurePHPFPMUserPool(ctx, PHPFPMUserPoolSpec{
		Username:    "alice",
		UID:         2001,
		GID:         2001,
		PHPVersion:  "8.3",
		MemoryMB:    2048,
		ShellAccess: agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED,
	}); err != nil {
		t.Fatalf("EnsurePHPFPMUserPool: %v", err)
	}

	// Update shell access ONLY (SliceLimits == nil) -> pm.max_children MUST stay 42 (not reset to 4!).
	if _, err := mgr.UpdateHostingUserLimits(ctx, &agentv1.UpdateHostingUserLimitsRequest{
		AccountId:   "acct_alice",
		Username:    "alice",
		Uid:         2001,
		ShellAccess: agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_JAILED_SHELL,
		PhpVersions: []string{"8.3"},
	}); err != nil {
		t.Fatalf("UpdateHostingUserLimits(nil slice limits): %v", err)
	}

	confRaw, err := os.ReadFile(mgr.PHPFPMUserPoolConfigPath("alice", "8.3"))
	if err != nil {
		t.Fatalf("read php pool conf: %v", err)
	}
	if !strings.Contains(string(confRaw), "pm.max_children = 42\n") {
		t.Fatalf("expected existing pm.max_children = 42 to be preserved when SliceLimits is nil, got:\n%s", confRaw)
	}
	if strings.Contains(string(confRaw), "disable_functions") {
		t.Fatalf("expected disable_functions removed when upgraded to JAILED_SHELL, got:\n%s", confRaw)
	}

	// 2. When no existing pool conf exists yet for PHP 8.4, derive pm.max_children from existing user slice MemoryMax=1536M -> 32.
	if _, _, err := mgr.ApplyUserSlices(ctx, "alice", &agentv1.HostingSliceLimits{
		CpuMillicores: 1000,
		MemoryMb:      1536,
		IoMbps:        50,
		MaxProcesses:  64,
	}); err != nil {
		t.Fatalf("ApplyUserSlices: %v", err)
	}
	if _, err := mgr.UpdateHostingUserLimits(ctx, &agentv1.UpdateHostingUserLimitsRequest{
		AccountId:   "acct_alice",
		Username:    "alice",
		Uid:         2001,
		ShellAccess: agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED,
		PhpVersions: []string{"8.4"},
	}); err != nil {
		t.Fatalf("UpdateHostingUserLimits(derive from slice): %v", err)
	}
	conf84, err := os.ReadFile(mgr.PHPFPMUserPoolConfigPath("alice", "8.4"))
	if err != nil {
		t.Fatalf("read php 8.4 pool conf: %v", err)
	}
	if !strings.Contains(string(conf84), "pm.max_children = 32\n") {
		t.Fatalf("expected pm.max_children = 32 derived from slice MemoryMax=1536M, got:\n%s", conf84)
	}
}

func TestConcurrentNginxValidateAndStagePromoteRaceFree(t *testing.T) {
	ctx := context.Background()
	runner := &mockCommandRunner{
		handler: func(spec ops.CommandSpec, _ string) (ops.CommandResult, error) {
			if spec.Binary == "nginx" && len(spec.Args) == 3 && spec.Args[0] == "-t" && spec.Args[1] == "-c" {
				// Verify the wrapper config file exists and is readable at validation time (not clobbered by concurrent callers).
				raw, err := os.ReadFile(spec.Args[2])
				if err != nil {
					return ops.CommandResult{ExitCode: 1, Stderr: err.Error()}, err
				}
				if !strings.Contains(string(raw), "include ") {
					return ops.CommandResult{ExitCode: 1, Stderr: "invalid wrapper"}, errors.New("invalid wrapper")
				}
			}
			return ops.CommandResult{}, nil
		},
	}
	mgr, _ := newRuntimeTestManager(t, runner)
	if _, err := mgr.EnsureUserHomeLayout("alice", 2001, 2001); err != nil {
		t.Fatalf("EnsureUserHomeLayout: %v", err)
	}

	const workers = 12
	var wg sync.WaitGroup
	errCh := make(chan error, workers*2)

	for i := 0; i < workers; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			// Concurrent ValidateNginxConfig calls using the exact same logical name.
			cfg := "server { listen 80; server_name v" + strconv.Itoa(idx) + ".alice.example.com; }\n"
			if err := mgr.ValidateNginxConfig(ctx, "shared-check", cfg); err != nil {
				errCh <- err
			}
		}(i)
		go func(idx int) {
			defer wg.Done()
			// Concurrent ApplyDomainVhost calls sharing the same domain AND distinct domains.
			domain := "concurrent.alice.example.com"
			if idx%2 == 1 {
				domain = "sub" + strconv.Itoa(idx) + ".alice.example.com"
			}
			if err := mgr.ApplyDomainVhost(ctx, DomainVhostSpec{
				Username:       "alice",
				UID:            2001,
				DomainID:       "dom_c" + strconv.Itoa(idx),
				Domain:         domain,
				Kind:           agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_SUBDOMAIN,
				DocrootRelpath: "public_html",
				RuntimeType:    agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC,
			}); err != nil {
				errCh <- err
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent nginx validation/promotion error: %v", err)
	}

	// Staging directory must have zero leftover temporary directories or wrapper files.
	leftover, err := os.ReadDir(mgr.NginxStagingDir)
	if err != nil {
		t.Fatalf("readdir NginxStagingDir: %v", err)
	}
	if len(leftover) != 0 {
		names := make([]string, 0, len(leftover))
		for _, e := range leftover {
			names = append(names, e.Name())
		}
		t.Fatalf("expected 0 leftover staging artifacts, found: %v", names)
	}
}
