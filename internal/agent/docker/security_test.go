package docker

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateAppID(t *testing.T) {
	valid := []string{"app1", "my-web_01", "a0b", "demo-app-2026"}
	for _, id := range valid {
		if err := ValidateAppID(id); err != nil {
			t.Errorf("ValidateAppID(%q) unexpected error: %v", id, err)
		}
	}

	invalid := []string{
		"", "ab", "-bad", "UpperCase", "has space", "bad;id",
		"../etc", "app/sub", "app\x00id", strings.Repeat("a", 33),
	}
	for _, id := range invalid {
		if err := ValidateAppID(id); err == nil {
			t.Errorf("ValidateAppID(%q) expected error, got nil", id)
		}
	}
}

func TestValidateImageRef(t *testing.T) {
	valid := []string{
		"nginx",
		"nginx:1.27-alpine",
		"library/postgres:16.4",
		"ghcr.io/org-name/my_app.web:v1.2.3",
		"registry.example.com:5000/team/svc:latest",
		"localhost:5000/app:dev",
		"ghcr.io/org/app@sha256:" + strings.Repeat("a", 64),
		"ghcr.io/org/app:1.0@sha256:" + strings.Repeat("01234567", 8),
	}
	for _, ref := range valid {
		if err := ValidateImageRef(ref); err != nil {
			t.Errorf("ValidateImageRef(%q) unexpected error: %v", ref, err)
		}
	}

	invalid := []string{
		"",
		"-v",
		"--privileged",
		"-e=FOO=bar",
		"nginx:latest;rm -rf /",
		"nginx:latest$(id)",
		"nginx:latest`id`",
		"nginx:latest | cat /etc/passwd",
		"nginx:tag with space",
		"nginx\n:latest",
		"nginx\x00:latest",
		"UPPERCASE/image:1.0",
		"registry.example.com:99999/org/app:1.0",
		"ghcr.io/org/../evil:latest",
		"nginx@md5:1234567890",
		"nginx@sha256:short",
		strings.Repeat("a", 256),
	}
	for _, ref := range invalid {
		if err := ValidateImageRef(ref); err == nil {
			t.Errorf("ValidateImageRef(%q) expected error, got nil", ref)
		}
	}
}

func TestValidateDomain(t *testing.T) {
	valid := []string{"example.com", "app-1.sub.example.io", "a.co", "api01.prod-eu.hosting.dev"}
	for _, d := range valid {
		if err := ValidateDomain(d); err != nil {
			t.Errorf("ValidateDomain(%q) unexpected error: %v", d, err)
		}
	}

	invalid := []string{
		"",
		"localhost",
		"singlelabel",
		"-bad.example.com",
		"bad-.example.com",
		".example.com",
		"example.com.",
		"a..b.com",
		"127.0.0.1",
		"app.123",
		"app_under.example.com",
		"evil.com; return 200;",
		"evil.com\nserver_name pwn.com",
		"evil.com/path",
		"evil.com:8080",
	}
	for _, d := range invalid {
		if err := ValidateDomain(d); err == nil {
			t.Errorf("ValidateDomain(%q) expected error, got nil", d)
		}
	}
}

func TestValidatePort(t *testing.T) {
	for _, p := range []int{1, 80, 443, 8080, 65535} {
		if err := ValidatePort(p, false); err != nil {
			t.Errorf("ValidatePort(%d, false) unexpected error: %v", p, err)
		}
	}
	for _, p := range []int{-1, 0, 65536, 70000} {
		if err := ValidatePort(p, false); err == nil {
			t.Errorf("ValidatePort(%d, false) expected error, got nil", p)
		}
	}

	for _, p := range []int{10000, 18080, 60000} {
		if err := ValidatePort(p, true); err != nil {
			t.Errorf("ValidatePort(%d, true) unexpected error: %v", p, err)
		}
	}
	for _, p := range []int{0, 80, 9999, 60001, 65535} {
		if err := ValidatePort(p, true); err == nil {
			t.Errorf("ValidatePort(%d, true) expected error, got nil", p)
		}
	}
}

func TestValidateResourceLimits(t *testing.T) {
	valid := []ResourceLimits{
		{CPUs: 0.1, MemoryMB: 32, PIDsLimit: 16},
		{CPUs: 2.5, MemoryMB: 1024, PIDsLimit: 256},
		{CPUs: 64, MemoryMB: 65536, PIDsLimit: 4096},
	}
	for _, l := range valid {
		if err := ValidateResourceLimits(l); err != nil {
			t.Errorf("ValidateResourceLimits(%+v) unexpected error: %v", l, err)
		}
	}

	invalid := []ResourceLimits{
		{CPUs: 0, MemoryMB: 512, PIDsLimit: 256},
		{CPUs: 0.05, MemoryMB: 512, PIDsLimit: 256},
		{CPUs: -1, MemoryMB: 512, PIDsLimit: 256},
		{CPUs: 64.1, MemoryMB: 512, PIDsLimit: 256},
		{CPUs: math.NaN(), MemoryMB: 512, PIDsLimit: 256},
		{CPUs: math.Inf(1), MemoryMB: 512, PIDsLimit: 256},
		{CPUs: 1, MemoryMB: 31, PIDsLimit: 256},
		{CPUs: 1, MemoryMB: 65537, PIDsLimit: 256},
		{CPUs: 1, MemoryMB: 512, PIDsLimit: 15},
		{CPUs: 1, MemoryMB: 512, PIDsLimit: 4097},
	}
	for _, l := range invalid {
		if err := ValidateResourceLimits(l); err == nil {
			t.Errorf("ValidateResourceLimits(%+v) expected error, got nil", l)
		}
	}

	// Normalize defaults zeroes, but still rejects negatives.
	norm, err := NormalizeResourceLimits(ResourceLimits{})
	if err != nil || norm.CPUs != DefaultCPUs || norm.MemoryMB != DefaultMemoryMB || norm.PIDsLimit != DefaultPIDsLimit {
		t.Fatalf("NormalizeResourceLimits(zero) = (%+v, %v)", norm, err)
	}
	if _, err := NormalizeResourceLimits(ResourceLimits{CPUs: -0.5}); err == nil {
		t.Fatal("NormalizeResourceLimits must reject negative CPUs")
	}
}

func TestValidateVolumeMountsAndSymlinkEscapes(t *testing.T) {
	appsRoot := filepath.Join(t.TempDir(), "srv", "apps")
	volRoot := filepath.Join(appsRoot, "docker_myapp", "volumes")
	if err := os.MkdirAll(filepath.Join(volRoot, "data"), 0o750); err != nil {
		t.Fatal(err)
	}

	// Symlink escape inside allowed volumes directory pointing to /etc and dangling path.
	escapeLink := filepath.Join(volRoot, "escape-etc")
	if err := os.Symlink("/etc", escapeLink); err != nil {
		t.Fatal(err)
	}
	danglingLink := filepath.Join(volRoot, "dangling")
	if err := os.Symlink("/nonexistent/host/target", danglingLink); err != nil {
		t.Fatal(err)
	}

	// Tenant app dir / volumes dir symlinked to another tenant must fail closed!
	otherVolDir := filepath.Join(appsRoot, "docker_victim", "volumes")
	if err := os.MkdirAll(filepath.Join(otherVolDir, "data"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(appsRoot, "docker_victim"), filepath.Join(appsRoot, "docker_symapp")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(appsRoot, "docker_symvol"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(otherVolDir, filepath.Join(appsRoot, "docker_symvol", "volumes")); err != nil {
		t.Fatal(err)
	}

	valid := []VolumeMount{
		{Source: filepath.Join(volRoot, "data"), Target: "/app/data"},
		{Source: filepath.Join(volRoot, "uploads"), Target: "/var/uploads", ReadOnly: true},
		{Source: "hp_myapp_pgdata", Target: "/var/lib/postgresql/data"},
		{Source: "hp_myapp_pg-data", Target: "/var/lib/postgresql/data2"},
	}
	if err := ValidateVolumeMounts("myapp", appsRoot, valid); err != nil {
		t.Fatalf("ValidateVolumeMounts(valid) unexpected error: %v", err)
	}
	if err := ValidateVolumeMounts("web_prod", appsRoot, []VolumeMount{{Source: "hp_web_prod_data", Target: "/data"}}); err != nil {
		t.Fatalf("ValidateVolumeMounts(web_prod) unexpected error: %v", err)
	}

	// Cross-tenant symlinked app root and symlinked volumes dir MUST fail closed.
	if err := ValidateVolumeMounts("symapp", appsRoot, []VolumeMount{
		{Source: filepath.Join(appsRoot, "docker_symapp", "volumes", "data"), Target: "/mnt"},
	}); err == nil {
		t.Fatal("expected symlinked docker_<app_id> root pointing to another tenant to be rejected")
	}
	if err := ValidateVolumeMounts("symvol", appsRoot, []VolumeMount{
		{Source: filepath.Join(appsRoot, "docker_symvol", "volumes", "data"), Target: "/mnt"},
	}); err == nil {
		t.Fatal("expected symlinked docker_<app_id>/volumes pointing to another tenant to be rejected")
	}

	// Cross-tenant prefix collision tests: app_id="web" MUST NOT match web_prod / web-prod containers or volumes!
	if err := ValidateVolumeMounts("web", appsRoot, []VolumeMount{{Source: "hp_web_prod_data", Target: "/mnt"}}); err == nil {
		t.Fatal("expected app_id=web to reject web_prod volume hp_web_prod_data")
	}
	if err := ValidateContainerName("web", "hp_web_prod_rel1"); err == nil {
		t.Fatal("expected app_id=web to reject web_prod single container hp_web_prod_rel1")
	}
	if err := ValidateSingleContainerName("web", "hp_web_prod_rel1"); err == nil {
		t.Fatal("expected ValidateSingleContainerName(web, hp_web_prod_rel1) to fail")
	}
	if err := ValidateSingleContainerName("web", "hp_web-prod-api-1"); err == nil {
		t.Fatal("expected ValidateSingleContainerName(web, hp_web-prod-api-1) to fail")
	}
	if err := ValidateContainerName("web_prod", "hp_web_prod_rel1"); err != nil {
		t.Fatalf("expected web_prod to accept its own container hp_web_prod_rel1: %v", err)
	}

	blocked := []struct {
		name  string
		mount VolumeMount
	}{
		{"host /etc", VolumeMount{Source: "/etc", Target: "/mnt"}},
		{"host /etc/passwd", VolumeMount{Source: "/etc/passwd", Target: "/mnt/passwd"}},
		{"host /proc", VolumeMount{Source: "/proc", Target: "/mnt/proc"}},
		{"host /sys", VolumeMount{Source: "/sys", Target: "/mnt/sys"}},
		{"host /dev", VolumeMount{Source: "/dev", Target: "/mnt/dev"}},
		{"host /root", VolumeMount{Source: "/root", Target: "/mnt/root"}},
		{"docker.sock", VolumeMount{Source: "/var/run/docker.sock", Target: "/var/run/docker.sock"}},
		{"run podman", VolumeMount{Source: "/run/podman/podman.sock", Target: "/run/podman.sock"}},
		{"platform secrets", VolumeMount{Source: "/etc/platform/secrets", Target: "/secrets"}},
		{"dot-dot traversal", VolumeMount{Source: volRoot + "/../../etc", Target: "/mnt"}},
		{"symlink escape to /etc", VolumeMount{Source: filepath.Join(escapeLink, "passwd"), Target: "/mnt"}},
		{"dangling symlink escape", VolumeMount{Source: danglingLink, Target: "/mnt"}},
		{"other app volume dir", VolumeMount{Source: filepath.Join(appsRoot, "docker_otherapp", "volumes", "data"), Target: "/mnt"}},
		{"other app named volume", VolumeMount{Source: "hp_otherapp_data", Target: "/mnt"}},
		{"unscoped named volume", VolumeMount{Source: "shared_data", Target: "/mnt"}},
		{"flag injection source", VolumeMount{Source: "-v", Target: "/mnt"}},
		{"env expansion source", VolumeMount{Source: "$HOME/data", Target: "/mnt"}},
		{"relative path source", VolumeMount{Source: "./data", Target: "/mnt"}},
		{"container root target", VolumeMount{Source: "hp_myapp_data", Target: "/"}},
		{"container traversal target", VolumeMount{Source: "hp_myapp_data", Target: "/app/../etc"}},
		{"colon smuggling in source", VolumeMount{Source: "hp_myapp_data:/etc", Target: "/mnt"}},
	}
	for _, tc := range blocked {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateVolumeMounts("myapp", appsRoot, []VolumeMount{tc.mount}); err == nil {
				t.Fatalf("expected ValidateVolumeMounts to reject %s (%+v)", tc.name, tc.mount)
			}
		})
	}
}

func TestValidateEnvMapAndExecArgs(t *testing.T) {
	if err := ValidateEnvMap(map[string]string{"APP_ENV": "production", "_PORT": "8080"}); err != nil {
		t.Fatalf("ValidateEnvMap valid: %v", err)
	}
	badEnvs := []map[string]string{
		{"": "val"},
		{"1BAD": "val"},
		{"BAD-KEY": "val"},
		{"BAD\nKEY": "val"},
		{"BAD\x00KEY": "val"},
		{"GOOD_KEY": "line1\nINJECTED=1"},
		{"GOOD_KEY": "has\x00nul"},
		{"GOOD_KEY": "has\rcr"},
	}
	for _, env := range badEnvs {
		if err := ValidateEnvMap(env); err == nil {
			t.Errorf("ValidateEnvMap(%v) expected error", env)
		}
	}

	if err := ValidateExecArgs([]string{"/usr/bin/env", "FOO=1"}); err != nil {
		t.Fatalf("ValidateExecArgs valid: %v", err)
	}
	badExec := [][]string{
		nil,
		{},
		{""},
		{"-c", "id"},
		{"echo", "hello\x00world"},
		{"echo\nnewline"},
		make([]string, maxExecArgs+1),
	}
	for i, args := range badExec {
		if len(args) > maxExecArgs {
			for j := range args {
				args[j] = "a"
			}
		}
		if err := ValidateExecArgs(args); err == nil {
			t.Errorf("ValidateExecArgs case %d (%v) expected error", i, args)
		}
	}
}

func TestValidateGitURL(t *testing.T) {
	valid := []string{
		"https://github.com/org/repo.git",
		"https://gitlab.example.com:8443/team/project",
		"git@github.com:org/repo.git",
		"git@git.example.io:team/sub/repo.git",
	}
	for _, u := range valid {
		if err := ValidateGitURL(u); err != nil {
			t.Errorf("ValidateGitURL(%q) unexpected error: %v", u, err)
		}
	}

	invalid := []string{
		"",
		"file:///etc/passwd",
		"FILE:///tmp/repo",
		"ext::sh -c touch% /tmp/pwn",
		"fd::3",
		"--upload-pack=touch /tmp/pwn",
		"-uhttps://github.com/org/repo.git",
		"http://github.com/org/repo.git",
		"git://github.com/org/repo.git",
		"ssh://github.com/org/repo.git",
		"https://github.com/org/repo.git;id",
		"https://github.com/org/../etc/passwd",
		"git@localhost:org/repo.git",
		"git@github.com:/absolute/path",
		"git@github.com:-flag",
	}
	for _, u := range invalid {
		if err := ValidateGitURL(u); err == nil {
			t.Errorf("ValidateGitURL(%q) expected error, got nil", u)
		}
	}
}

func TestValidateComposeYAMLSecurityFuzzAndBypasses(t *testing.T) {
	validCompose := `services:
  web:
    image: nginx:1.27-alpine
    privileged: false
    network_mode: bridge
    pid: private
    ipc: private
    uts: private
    cgroup: private
    cap_add:
      - NET_BIND_SERVICE
    security_opt:
      - no-new-privileges:true
    ports:
      - "127.0.0.1:18080:8080/tcp"
    volumes:
      - ./public:/usr/share/nginx/html:ro
      - webdata:/var/cache/nginx
  db:
    image: postgres:16-alpine
    volumes:
      - type: volume
        source: pgdata
        target: /var/lib/postgresql/data
`
	res := ValidateComposeYAML(validCompose)
	if !res.Valid || len(res.Services) != 2 || res.Services[0] != "db" || res.Services[1] != "web" {
		t.Fatalf("expected valid compose, got %+v", res)
	}

	bypasses := []struct {
		name string
		yaml string
	}{
		{
			name: "privileged true",
			yaml: "services:\n  web:\n    image: alpine\n    privileged: true\n",
		},
		{
			name: "privileged yes",
			yaml: "services:\n  web:\n    image: alpine\n    privileged: yes\n",
		},
		{
			name: "privileged on",
			yaml: "services:\n  web:\n    image: alpine\n    privileged: on\n",
		},
		{
			name: "privileged multiline block scalar",
			yaml: "services:\n  web:\n    image: alpine\n    privileged: |\n      true\n",
		},
		{
			name: "inline flow mapping smuggling",
			yaml: "services:\n  web: {image: alpine, privileged: true}\n",
		},
		{
			name: "yaml anchor and alias escape",
			yaml: "x-bad: &bad\n  privileged: true\nservices:\n  web:\n    image: alpine\n    <<: *bad\n",
		},
		{
			name: "yaml explicit type tag",
			yaml: "services:\n  web:\n    image: !!str alpine\n",
		},
		{
			name: "backslash hex escape bypass",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      - \"\\x2fetc:/host\"\n",
		},
		{
			name: "host network_mode",
			yaml: "services:\n  web:\n    image: alpine\n    network_mode: host\n",
		},
		{
			name: "container network_mode",
			yaml: "services:\n  web:\n    image: alpine\n    network_mode: container:other\n",
		},
		{
			name: "host pid namespace",
			yaml: "services:\n  web:\n    image: alpine\n    pid: host\n",
		},
		{
			name: "host ipc namespace",
			yaml: "services:\n  web:\n    image: alpine\n    ipc: host\n",
		},
		{
			name: "host uts namespace",
			yaml: "services:\n  web:\n    image: alpine\n    uts: host\n",
		},
		{
			name: "host userns_mode",
			yaml: "services:\n  web:\n    image: alpine\n    userns_mode: host\n",
		},
		{
			name: "host cgroup namespace",
			yaml: "services:\n  web:\n    image: alpine\n    cgroup: host\n",
		},
		{
			name: "dangerous cap_add list",
			yaml: "services:\n  web:\n    image: alpine\n    cap_add:\n      - SYS_ADMIN\n",
		},
		{
			name: "dangerous cap_add flow list with CAP_ prefix",
			yaml: "services:\n  web:\n    image: alpine\n    cap_add: [CAP_NET_ADMIN]\n",
		},
		{
			name: "host devices passthrough",
			yaml: "services:\n  web:\n    image: alpine\n    devices:\n      - /dev/sda:/dev/sda\n",
		},
		{
			name: "seccomp unconfined",
			yaml: "services:\n  web:\n    image: alpine\n    security_opt:\n      - seccomp:unconfined\n",
		},
		{
			name: "apparmor unconfined",
			yaml: "services:\n  web:\n    image: alpine\n    security_opt: [apparmor=unconfined]\n",
		},
		{
			name: "disable no-new-privileges",
			yaml: "services:\n  web:\n    image: alpine\n    security_opt:\n      - no-new-privileges:false\n",
		},
		{
			name: "docker socket mount",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
		},
		{
			name: "podman socket mount",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      - /run/podman:/run/podman\n",
		},
		{
			name: "platform secrets mount",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      - /etc/platform/secrets:/secrets\n",
		},
		{
			name: "long-form sensitive mount",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      - type: bind\n        source: /etc\n        target: /host-etc\n",
		},
		{
			name: "dollar env host mount expansion",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      - $HOST_PATH:/mnt\n",
		},
		{
			name: "brace env host mount expansion",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      - ${HOST_PATH}:/mnt\n",
		},
		{
			name: "dot-dot volume traversal",
			yaml: "services:\n  web:\n    image: alpine\n    volumes:\n      - ../../etc:/mnt\n",
		},
		{
			name: "tab indentation",
			yaml: "services:\n\tweb:\n\t\timage: alpine\n",
		},
		{
			name: "null byte",
			yaml: "services:\n  web:\n    image: alpine\x00\n",
		},
		{
			name: "empty compose",
			yaml: "   \n",
		},
		{
			name: "no services",
			yaml: "networks:\n  default:\n",
		},
		{
			name: "env_file host secrets read",
			yaml: "services:\n  web:\n    image: alpine\n    env_file:\n      - /etc/platform/secrets/app.env\n",
		},
		{
			name: "compose secrets file bind",
			yaml: "services:\n  web:\n    image: alpine\n    secrets:\n      - hostsec\nsecrets:\n  hostsec:\n    file: /etc/shadow\n",
		},
		{
			name: "compose configs file bind",
			yaml: "services:\n  web:\n    image: alpine\n    configs:\n      - cfg\nconfigs:\n  cfg:\n    file: /etc/passwd\n",
		},
		{
			name: "compose inline build context exfiltration",
			yaml: "services:\n  web:\n    build:\n      context: /etc/platform/secrets\n      dockerfile: Dockerfile\n",
		},
		{
			name: "compose additional_contexts",
			yaml: "services:\n  web:\n    image: alpine\n    additional_contexts:\n      - root=/\n",
		},
		{
			name: "compose include host yaml",
			yaml: "include:\n  - /etc/other.yml\nservices:\n  web:\n    image: alpine\n",
		},
		{
			name: "compose extends cross-tenant file",
			yaml: "services:\n  web:\n    extends:\n      service: other\n",
		},
		{
			name: "compose external volume attachment",
			yaml: "services:\n  web:\n    image: alpine\nvolumes:\n  stolen:\n    external: true\n",
		},
		{
			name: "compose explicit volume name override",
			yaml: "services:\n  web:\n    image: alpine\nvolumes:\n  stolen:\n    name: hp_other_data\n",
		},
		{
			name: "compose device_cgroup_rules",
			yaml: "services:\n  web:\n    image: alpine\n    device_cgroup_rules:\n      - \"b *:* rwm\"\n",
		},
		{
			name: "compose volumes_from cross-tenant container",
			yaml: "services:\n  web:\n    image: alpine\n    volumes_from:\n      - hp_other_rel1\n",
		},
		{
			name: "compose explicit container_name spoofing",
			yaml: "services:\n  web:\n    image: alpine\n    container_name: hp_other_rel1\n",
		},
		{
			name: "compose sysctls tuning",
			yaml: "services:\n  web:\n    image: alpine\n    sysctls:\n      - net.core.somaxconn=65535\n",
		},
		{
			name: "compose cgroup_parent override",
			yaml: "services:\n  web:\n    image: alpine\n    cgroup_parent: /system.slice\n",
		},
		{
			name: "compose custom runtime override",
			yaml: "services:\n  web:\n    image: alpine\n    runtime: runc\n",
		},
		{
			name: "cap_add non-allowlisted CHECKPOINT_RESTORE",
			yaml: "services:\n  web:\n    image: alpine\n    cap_add: [CHECKPOINT_RESTORE]\n",
		},
		{
			name: "cap_add non-allowlisted SETFCAP",
			yaml: "services:\n  web:\n    image: alpine\n    cap_add:\n      - SETFCAP\n",
		},
		{
			name: "cap_add non-allowlisted FOWNER",
			yaml: "services:\n  web:\n    image: alpine\n    cap_add:\n      - FOWNER\n",
		},
		{
			name: "security_opt selinux spc_t escape",
			yaml: "services:\n  web:\n    image: alpine\n    security_opt:\n      - label:type:spc_t\n",
		},
		{
			name: "security_opt custom seccomp profile path",
			yaml: "services:\n  web:\n    image: alpine\n    security_opt:\n      - seccomp=/etc/seccomp.json\n",
		},
		{
			name: "security_opt no-new-privileges zero bypass",
			yaml: "services:\n  web:\n    image: alpine\n    security_opt:\n      - no-new-privileges:0\n",
		},
		{
			name: "ports wildcard 0.0.0.0 binding",
			yaml: "services:\n  web:\n    image: alpine\n    ports:\n      - \"0.0.0.0:22:22\"\n",
		},
		{
			name: "ports omitted loopback IP",
			yaml: "services:\n  web:\n    image: alpine\n    ports:\n      - \"18080:80\"\n",
		},
		{
			name: "ports privileged host port outside managed range",
			yaml: "services:\n  web:\n    image: alpine\n    ports:\n      - \"127.0.0.1:80:80\"\n",
		},
		{
			name: "ports long-form omitting host_ip",
			yaml: "services:\n  web:\n    image: alpine\n    ports:\n      - target: 80\n        published: 18080\n",
		},
	}

	for _, tc := range bypasses {
		t.Run(tc.name, func(t *testing.T) {
			r := ValidateComposeYAML(tc.yaml)
			if r.Valid {
				t.Fatalf("expected ValidateComposeYAML to reject %s, but it passed: %+v", tc.name, r)
			}
			if len(r.Violations) == 0 {
				t.Fatalf("expected non-empty violations for %s", tc.name)
			}
		})
	}
}

func TestOSCommandRunnerBlocksShellsAndNulBytes(t *testing.T) {
	r := NewOSCommandRunner()
	for _, shell := range []string{"sh", "/bin/sh", "/bin/bash", "dash", "zsh"} {
		if _, err := r.Run(context.Background(), CommandSpec{Binary: shell, Args: []string{"-c", "echo hi"}}); err == nil {
			t.Fatalf("expected shell binary %q to be blocked", shell)
		}
		if _, err := r.LookPath(shell); err == nil {
			t.Fatalf("expected LookPath(%q) to be blocked", shell)
		}
	}
	if _, err := r.Run(context.Background(), CommandSpec{Binary: "echo", Args: []string{"bad\x00arg"}}); err == nil {
		t.Fatal("expected NUL byte in arg to be blocked")
	}
}
