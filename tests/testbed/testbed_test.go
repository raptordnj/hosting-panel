package testbed_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	forbiddenSELinuxPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bsetenforce\s+0\b`),
		regexp.MustCompile(`(?i)\bSELINUX\s*=\s*disabled\b`),
		regexp.MustCompile(`(?i)\bSELINUX\s*=\s*permissive\b`),
	}
	unsafeShellPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(^|[;&|\s])eval(\s|$)`),
		regexp.MustCompile("`[^`]+`"),
	}
)

func testbedRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if _, err := os.Stat(filepath.Join(wd, "docker-compose.testbed.yml")); err == nil {
		return wd
	}
	candidate := filepath.Join(wd, "tests", "testbed")
	if _, err := os.Stat(filepath.Join(candidate, "docker-compose.testbed.yml")); err == nil {
		return candidate
	}
	t.Fatalf("could not locate tests/testbed directory from %s", wd)
	return ""
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(raw)
}

func TestSystemdDockerfiles(t *testing.T) {
	root := testbedRoot(t)

	cases := []struct {
		distro   string
		baseFrom string
		isRocky  bool
	}{
		{distro: "ubuntu-22.04", baseFrom: "FROM ubuntu:22.04"},
		{distro: "ubuntu-24.04", baseFrom: "FROM ubuntu:24.04"},
		{distro: "debian-12", baseFrom: "FROM debian:12"},
		{distro: "rocky-9", baseFrom: "FROM rockylinux:9", isRocky: true},
	}

	requiredTokens := []string{
		"systemd",
		"nginx",
		"ca-certificates",
		"curl",
		"git",
		"acl",
		"openssl",
		"/srv/apps",
		"/etc/platform/secrets",
		"0750",
		"/opt/runtimes",
		"systemctl enable nginx.service",
		"STOPSIGNAL SIGRTMIN+3",
		"/sbin/init",
	}

	for _, tc := range cases {
		t.Run(tc.distro, func(t *testing.T) {
			path := filepath.Join(root, "docker", tc.distro+".Dockerfile")
			content := readFileString(t, path)

			if !strings.Contains(content, tc.baseFrom) {
				t.Errorf("%s: expected base image %q", path, tc.baseFrom)
			}
			for _, tok := range requiredTokens {
				if !strings.Contains(content, tok) {
					t.Errorf("%s: missing required token %q", path, tok)
				}
			}

			if tc.isRocky {
				for _, selinuxTool := range []string{"policycoreutils", "libselinux-utils"} {
					if !strings.Contains(content, selinuxTool) {
						t.Errorf("%s: Rocky 9 image must preserve SELinux tooling (%q)", path, selinuxTool)
					}
				}
				for _, re := range forbiddenSELinuxPatterns {
					if re.MatchString(content) {
						t.Errorf("%s: forbidden SELinux weakening pattern matched: %s", path, re.String())
					}
				}
			}
		})
	}
}

// parseComposeServices splits the top-level `services:` mapping of a Compose YAML
// file into per-service raw blocks so assertions are scoped strictly to each service.
func parseComposeServices(content string) map[string]string {
	services := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(content))

	inServices := false
	currentService := ""
	var buf strings.Builder

	flush := func() {
		if currentService != "" {
			services[currentService] = buf.String()
			buf.Reset()
			currentService = ""
		}
	}

	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		// Top-level key (0 leading spaces).
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			flush()
			if trimmed == "services:" {
				inServices = true
			} else {
				inServices = false
			}
			continue
		}

		if !inServices {
			continue
		}

		// Service name key (exactly 2 leading spaces, ending with ':').
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") && strings.HasSuffix(trimmed, ":") {
			flush()
			currentService = strings.TrimSuffix(trimmed, ":")
			continue
		}

		if currentService != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	flush()
	return services
}

func TestDockerComposeTestbed(t *testing.T) {
	root := testbedRoot(t)
	composePath := filepath.Join(root, "docker-compose.testbed.yml")
	content := readFileString(t, composePath)

	services := parseComposeServices(content)
	if len(services) == 0 {
		t.Fatalf("%s: failed to parse any services under services:", composePath)
	}

	requireServiceTokens := func(svc string, tokens ...string) string {
		t.Helper()
		block, ok := services[svc]
		if !ok {
			t.Fatalf("%s: missing required service %q", composePath, svc)
		}
		for _, tok := range tokens {
			if !strings.Contains(block, tok) {
				t.Errorf("%s: service %q missing required setting %q", composePath, svc, tok)
			}
		}
		return block
	}

	// 1. PostgreSQL 18 with healthcheck.
	requireServiceTokens("postgres", "postgres:18", "healthcheck:", "pg_isready")

	// 2. Strict dual-Valkey isolation: LRU evictable cache (persistence OFF) vs durable noeviction queue (AOF ON).
	cacheBlock := requireServiceTokens("valkey-cache",
		"valkey/valkey",
		"valkey-server",
		"--maxmemory",
		"256mb",
		"--maxmemory-policy",
		"allkeys-lru",
		"--save",
		`""`,
		"--appendonly",
		`"no"`,
		"healthcheck:",
	)
	for _, forbidden := range []string{"noeviction", `"yes"`, "--appendfsync", ":/data"} {
		if strings.Contains(cacheBlock, forbidden) {
			t.Errorf("%s: valkey-cache must not contain durable queue setting %q", composePath, forbidden)
		}
	}

	queueBlock := requireServiceTokens("valkey-queue",
		"valkey/valkey",
		"valkey-server",
		"--maxmemory-policy",
		"noeviction",
		"--appendonly",
		`"yes"`,
		"--appendfsync",
		"everysec",
		":/data",
		"healthcheck:",
	)
	for _, forbidden := range []string{"allkeys-lru", `"no"`, "--save"} {
		if strings.Contains(queueBlock, forbidden) {
			t.Errorf("%s: valkey-queue must not contain volatile cache setting %q", composePath, forbidden)
		}
	}

	// 3. Let's Encrypt Pebble + challtestsrv.
	requireServiceTokens("pebble",
		"ghcr.io/letsencrypt/pebble:latest",
		"./pebble/pebble-config.json",
		"PEBBLE_VA_NOSLEEP",
		`"1"`,
	)
	requireServiceTokens("challtestsrv",
		"ghcr.io/letsencrypt/pebble-challtestsrv:latest",
		"-http01",
		"-dns01",
		"-management",
	)

	// 4. Local Gitea server for Git deploy & webhook E2E tests.
	requireServiceTokens("gitea",
		"gitea/gitea:",
		":3000",
		":22",
	)

	// 5. All 4 systemd target nodes with cgroupfs host mount and tmpfs /run + /tmp.
	distroNodes := map[string]string{
		"node-ubuntu-2204": "ubuntu-22.04.Dockerfile",
		"node-ubuntu-2404": "ubuntu-24.04.Dockerfile",
		"node-debian-12":   "debian-12.Dockerfile",
		"node-rocky-9":     "rocky-9.Dockerfile",
	}
	for svc, dockerfile := range distroNodes {
		requireServiceTokens(svc,
			dockerfile,
			"cgroup: host",
			"/sys/fs/cgroup",
			"tmpfs:",
			"- /run",
			"- /tmp",
		)
	}
}

func TestIncusCloudInitProfiles(t *testing.T) {
	root := testbedRoot(t)

	distros := []string{"ubuntu-22.04", "ubuntu-24.04", "debian-12", "rocky-9"}
	commonTokens := []string{
		"nginx",
		"ca-certificates",
		"curl",
		"git",
		"acl",
		"openssl",
		"/srv/apps",
		"/etc/platform/secrets",
		"0750",
		"/opt/runtimes",
		"nginx.service",
	}

	for _, distro := range distros {
		t.Run(distro, func(t *testing.T) {
			path := filepath.Join(root, "incus", distro+".cloud-init.yaml")
			content := readFileString(t, path)

			firstLine, _, _ := strings.Cut(content, "\n")
			if strings.TrimSpace(firstLine) != "#cloud-config" {
				t.Errorf("%s: first line must be #cloud-config, got %q", path, firstLine)
			}

			for _, tok := range commonTokens {
				if !strings.Contains(content, tok) {
					t.Errorf("%s: missing required cloud-init token %q", path, tok)
				}
			}

			if distro == "rocky-9" {
				if !strings.Contains(content, "httpd_can_network_connect") || !strings.Contains(content, "setsebool") {
					t.Errorf("%s: Rocky 9 cloud-init must configure setsebool -P httpd_can_network_connect 1", path)
				}
				if !strings.Contains(content, "Enforcing") {
					t.Errorf("%s: Rocky 9 cloud-init must assert SELinux Enforcing mode", path)
				}
				for _, re := range forbiddenSELinuxPatterns {
					if re.MatchString(content) {
						t.Errorf("%s: Rocky 9 cloud-init must NEVER weaken SELinux (matched %s)", path, re.String())
					}
				}
			}
		})
	}
}

type pebbleConfigFile struct {
	Pebble struct {
		ListenAddress                  string   `json:"listenAddress"`
		ManagementListenAddress        string   `json:"managementListenAddress"`
		Certificate                    string   `json:"certificate"`
		PrivateKey                     string   `json:"privateKey"`
		HTTPPort                       int      `json:"httpPort"`
		TLSPort                        int      `json:"tlsPort"`
		OCSPResponderURL               *string  `json:"ocspResponderURL"`
		ExternalAccountBindingRequired *bool    `json:"externalAccountBindingRequired"`
		DomainBlocklist                []string `json:"domainBlocklist"`
	} `json:"pebble"`
}

func TestPebbleConfigAndDocs(t *testing.T) {
	root := testbedRoot(t)

	cfgPath := filepath.Join(root, "pebble", "pebble-config.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read %s: %v", cfgPath, err)
	}

	var cfg pebbleConfigFile
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse %s as JSON: %v", cfgPath, err)
	}

	p := cfg.Pebble
	if p.ListenAddress == "" {
		t.Errorf("%s: pebble.listenAddress must be non-empty", cfgPath)
	}
	if p.ManagementListenAddress == "" {
		t.Errorf("%s: pebble.managementListenAddress must be non-empty", cfgPath)
	}
	if p.Certificate == "" {
		t.Errorf("%s: pebble.certificate must be non-empty", cfgPath)
	}
	if p.PrivateKey == "" {
		t.Errorf("%s: pebble.privateKey must be non-empty", cfgPath)
	}
	if p.HTTPPort <= 0 || p.HTTPPort > 65535 {
		t.Errorf("%s: pebble.httpPort invalid: %d", cfgPath, p.HTTPPort)
	}
	if p.TLSPort <= 0 || p.TLSPort > 65535 {
		t.Errorf("%s: pebble.tlsPort invalid: %d", cfgPath, p.TLSPort)
	}
	if p.OCSPResponderURL == nil {
		t.Errorf("%s: pebble.ocspResponderURL key must be explicitly present", cfgPath)
	}
	if p.ExternalAccountBindingRequired == nil {
		t.Errorf("%s: pebble.externalAccountBindingRequired key must be explicitly present", cfgPath)
	} else if *p.ExternalAccountBindingRequired {
		t.Errorf("%s: pebble.externalAccountBindingRequired must be false", cfgPath)
	}

	readmePath := filepath.Join(root, "pebble", "README.md")
	readme := readFileString(t, readmePath)
	if strings.TrimSpace(readme) == "" {
		t.Fatalf("%s: README.md must not be empty", readmePath)
	}
	for _, tok := range []string{"Pebble", "challtestsrv", "PEBBLE_VA_NOSLEEP"} {
		if !strings.Contains(readme, tok) {
			t.Errorf("%s: expected documentation mention of %q", readmePath, tok)
		}
	}
}

func TestMatrixScripts(t *testing.T) {
	root := testbedRoot(t)

	scripts := []string{
		filepath.Join(root, "scripts", "run-docker-matrix.sh"),
		filepath.Join(root, "scripts", "run-incus-matrix.sh"),
	}

	for _, scriptPath := range scripts {
		t.Run(filepath.Base(scriptPath), func(t *testing.T) {
			info, err := os.Stat(scriptPath)
			if err != nil {
				t.Fatalf("stat %s: %v", scriptPath, err)
			}
			if info.Mode().Perm()&0o111 == 0 {
				t.Errorf("%s: must be executable (mode=%#o)", scriptPath, info.Mode().Perm())
			}

			content := readFileString(t, scriptPath)
			firstLine, _, _ := strings.Cut(content, "\n")
			if strings.TrimSpace(firstLine) != "#!/usr/bin/env bash" {
				t.Errorf("%s: must start with #!/usr/bin/env bash, got %q", scriptPath, firstLine)
			}
			if !strings.Contains(content, "set -euo pipefail") {
				t.Errorf("%s: must enable strict mode (set -euo pipefail)", scriptPath)
			}
			if !strings.Contains(content, "go test -race") {
				t.Errorf("%s: must execute go test -race against target distros", scriptPath)
			}

			for _, re := range unsafeShellPatterns {
				if re.MatchString(content) {
					t.Errorf("%s: unsafe shell pattern detected: %s", scriptPath, re.String())
				}
			}

			cmd := exec.Command("bash", "-n", scriptPath)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("bash -n %s failed: %v\nstderr: %s", scriptPath, err, stderr.String())
			}
		})
	}
}
