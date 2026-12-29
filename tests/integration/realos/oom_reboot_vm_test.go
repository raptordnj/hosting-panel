package realos_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/agent/cgroups"
	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
	"github.com/hosting-panel/hosting-panel/internal/agent/linux"
	"github.com/hosting-panel/hosting-panel/internal/agent/runtimeops"
	"github.com/hosting-panel/hosting-panel/internal/agent/systemd"
)

func requireRealOSVM(t *testing.T) {
	t.Helper()
	if os.Getenv("REALOS_VM_TARGET") != "1" || os.Geteuid() != 0 {
		t.Skip("requires REALOS_VM_TARGET=1 and root inside systemd VM")
	}
}

func randomVMSuffix(t *testing.T) string {
	t.Helper()
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return hex.EncodeToString(b[:])
}

func buildVMWorkloadBinary(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("chmod workload dir: %v", err)
	}

	const src = `package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"
)

func main() {
	mode := flag.String("mode", "neighbor", "workload mode: neighbor | oombomb")
	addr := flag.String("addr", "127.0.0.1:18880", "listen address for neighbor mode")
	flag.Parse()

	switch *mode {
	case "neighbor":
		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("neighbor-ok"))
		})
		srv := &http.Server{
			Addr:              *addr,
			Handler:           mux,
			ReadHeaderTimeout: 3 * time.Second,
		}
		if err := srv.ListenAndServe(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "oombomb":
		const chunkSize = 8 * 1024 * 1024 // 8 MiB
		var chunks [][]byte
		for i := 0; i < 64; i++ { // Up to 512 MiB to decisively exceed MemoryMax=128M
			buf := make([]byte, chunkSize)
			for off := 0; off < len(buf); off += 4096 {
				buf[off] = byte((i + off) & 0xff)
			}
			chunks = append(chunks, buf)
			time.Sleep(25 * time.Millisecond)
		}
		// Keep chunks referenced in case kernel OOM kill is slightly delayed.
		time.Sleep(10 * time.Second)
		fmt.Println(len(chunks))
	default:
		fmt.Fprintf(os.Stderr, "unknown mode %q\n", *mode)
		os.Exit(2)
	}
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module vmworkload\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatalf("write workload go.mod: %v", err)
	}
	srcPath := filepath.Join(dir, "main.go")
	if err := os.WriteFile(srcPath, []byte(src), 0o644); err != nil {
		t.Fatalf("write workload main.go: %v", err)
	}
	binPath := filepath.Join(dir, "vm-workload")
	cmd := exec.Command("go", "build", "-o", binPath, ".")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile VM workload helper: %v\n%s", err, string(out))
	}
	if err := os.Chmod(binPath, 0o755); err != nil {
		t.Fatalf("chmod workload binary: %v", err)
	}
	return binPath
}

func readOOMKillFromCgroup(cgReader *cgroups.Reader, dir string) (uint64, bool) {
	if stats, err := cgReader.ReadStats(dir); err == nil {
		return stats.OOMKillCount, true
	}
	raw, err := os.ReadFile(filepath.Join(dir, "memory.events"))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "oom_kill" {
			if n, perr := strconv.ParseUint(fields[1], 10, 64); perr == nil {
				return n, true
			}
		}
	}
	return 0, false
}

func systemctlShowProps(t *testing.T, unit string, props ...string) map[string]string {
	t.Helper()
	args := []string{"show", "--no-pager", "--property=" + strings.Join(props, ","), unit}
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("systemctl %v failed: %v\n%s", args, err, string(out))
	}
	res := make(map[string]string)
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			res[k] = v
		}
	}
	return res
}

func ensureVMSystemUser(t *testing.T, username, homeDir string) (uid, gid int) {
	t.Helper()
	if u, err := user.Lookup(username); err == nil {
		uid, _ = strconv.Atoi(u.Uid)
		gid, _ = strconv.Atoi(u.Gid)
		return uid, gid
	}

	if _, err := user.LookupGroup(username); err != nil {
		if out, err := exec.Command("groupadd", "--system", username).CombinedOutput(); err != nil {
			t.Fatalf("groupadd %s: %v\n%s", username, err, string(out))
		}
		t.Cleanup(func() { _ = exec.Command("groupdel", username).Run() })
	}

	if out, err := exec.Command(
		"useradd", "--system", "--no-create-home",
		"--home-dir", homeDir,
		"--shell", "/usr/sbin/nologin",
		"--gid", username,
		username,
	).CombinedOutput(); err != nil {
		t.Fatalf("useradd %s: %v\n%s", username, err, string(out))
	}
	t.Cleanup(func() { _ = exec.Command("userdel", username).Run() })

	u, err := user.Lookup(username)
	if err != nil {
		t.Fatalf("lookup created user %s: %v", username, err)
	}
	uid, err = strconv.Atoi(u.Uid)
	if err != nil {
		t.Fatalf("parse uid %q: %v", u.Uid, err)
	}
	gid, err = strconv.Atoi(u.Gid)
	if err != nil {
		t.Fatalf("parse gid %q: %v", u.Gid, err)
	}
	return uid, gid
}

// TestVM_CgroupsV2_OOMBombIsolation verifies on a real Linux kernel with cgroups v2 and
// systemd that a MemoryMax=128M OOM bomb unit is terminated exclusively by the kernel OOM
// killer (memory.events oom_kill > 0, Result=oom-kill) while a healthy neighbor unit stays
// active (running) and serves HTTP 200 uninterrupted.
func TestVM_CgroupsV2_OOMBombIsolation(t *testing.T) {
	requireRealOSVM(t)

	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		t.Fatalf("cgroups v2 unified hierarchy not mounted at /sys/fs/cgroup: %v", err)
	}

	workloadBin := buildVMWorkloadBinary(t)
	suffix := randomVMSuffix(t)
	sliceName := "hp-oomtest-" + suffix + ".slice"
	anchorUnit := "hp-oomanchor-" + suffix + ".service"
	bombUnit := "hp-oombomb-" + suffix + ".service"
	neighborUnit := "hp-neighbor-" + suffix + ".service"

	t.Cleanup(func() {
		for _, u := range []string{bombUnit, anchorUnit, neighborUnit, sliceName} {
			_ = exec.Command("systemctl", "stop", u).Run()
			_ = exec.Command("systemctl", "reset-failed", u).Run()
		}
	})

	// 1. Launch healthy neighbor unit serving HTTP 200.
	neighborPort := allocateLocalPort(t)
	neighborAddr := fmt.Sprintf("127.0.0.1:%d", neighborPort)
	if out, err := exec.Command(
		"systemd-run",
		"--unit="+neighborUnit,
		"-p", "CPUAccounting=yes",
		"-p", "MemoryAccounting=yes",
		"-p", "MemoryMax=128M",
		"-p", "MemorySwapMax=0",
		"-p", "OOMPolicy=kill",
		"-p", "Restart=on-failure",
		"--",
		workloadBin, "-mode=neighbor", "-addr="+neighborAddr,
	).CombinedOutput(); err != nil {
		t.Fatalf("start neighbor unit %s: %v\n%s", neighborUnit, err, string(out))
	}

	neighborURL := "http://" + neighborAddr + "/healthz"
	httpClient := &http.Client{Timeout: 2 * time.Second}

	readyDeadline := time.Now().Add(10 * time.Second)
	neighborReady := false
	for time.Now().Before(readyDeadline) {
		resp, err := httpClient.Get(neighborURL)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				neighborReady = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !neighborReady {
		t.Fatalf("neighbor unit %s did not serve HTTP 200 at %s", neighborUnit, neighborURL)
	}

	// Start continuous HTTP polling against the healthy neighbor throughout the OOM bomb.
	var (
		neighborReqs atomic.Int64
		neighborErrs atomic.Int64
	)
	stopPoll := make(chan struct{})
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		for {
			select {
			case <-stopPoll:
				return
			default:
			}
			resp, err := httpClient.Get(neighborURL)
			neighborReqs.Add(1)
			if err != nil {
				neighborErrs.Add(1)
			} else {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					neighborErrs.Add(1)
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
	}()

	// 2. Pin a dedicated slice with an idle anchor so its hierarchical cgroup v2 memory.events
	//    remains mounted for deterministic inspection via cgroups.Reader even after bombUnit dies.
	sleepBin, err := exec.LookPath("sleep")
	if err != nil {
		close(stopPoll)
		<-pollDone
		t.Fatalf("lookup sleep binary: %v", err)
	}
	if out, err := exec.Command(
		"systemd-run",
		"--unit="+anchorUnit,
		"--slice="+sliceName,
		"-p", "CPUAccounting=yes",
		"-p", "MemoryAccounting=yes",
		"--",
		sleepBin, "120",
	).CombinedOutput(); err != nil {
		close(stopPoll)
		<-pollDone
		t.Fatalf("start slice anchor %s: %v\n%s", anchorUnit, err, string(out))
	}

	// 3. Launch OOM bomb transient systemd unit capped at MemoryMax=128M, MemorySwapMax=0, OOMPolicy=kill.
	if out, err := exec.Command(
		"systemd-run",
		"--unit="+bombUnit,
		"--slice="+sliceName,
		"-p", "CPUAccounting=yes",
		"-p", "MemoryAccounting=yes",
		"-p", "MemoryMax=128M",
		"-p", "MemorySwapMax=0",
		"-p", "OOMPolicy=kill",
		"--",
		workloadBin, "-mode=oombomb",
	).CombinedOutput(); err != nil {
		close(stopPoll)
		<-pollDone
		t.Fatalf("start OOM bomb unit %s: %v\n%s", bombUnit, err, string(out))
	}

	// 4. Poll until the kernel OOM-kills bombUnit and inspect real cgroups v2 memory.events.
	cgReader := cgroups.NewReader()
	sliceCgroupDir := filepath.Join("/sys/fs/cgroup", sliceName)
	bombCgroupDir := filepath.Join(sliceCgroupDir, bombUnit)

	var (
		maxOOMKill uint64
		bombProps  map[string]string
	)
	oomDeadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(oomDeadline) {
		for _, dir := range []string{bombCgroupDir, sliceCgroupDir} {
			if n, ok := readOOMKillFromCgroup(cgReader, dir); ok && n > maxOOMKill {
				maxOOMKill = n
			}
		}
		bombProps = systemctlShowProps(t, bombUnit, "ActiveState", "SubState", "Result")
		if bombProps["ActiveState"] == "failed" || bombProps["Result"] == "oom-kill" {
			// Re-read hierarchical slice memory.events after unit enters failed state.
			if n, ok := readOOMKillFromCgroup(cgReader, sliceCgroupDir); ok && n > maxOOMKill {
				maxOOMKill = n
			}
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	close(stopPoll)
	<-pollDone

	if bombProps["Result"] != "oom-kill" && maxOOMKill == 0 {
		t.Fatalf("expected OOM bomb unit %s to be OOM-killed (Result=oom-kill, oom_kill>0); got props=%+v maxOOMKill=%d",
			bombUnit, bombProps, maxOOMKill)
	}
	if maxOOMKill == 0 {
		t.Fatalf("expected cgroups v2 memory.events oom_kill > 0 for %s (props=%+v)", bombUnit, bombProps)
	}

	// 5. Assert neighbor unit remained active (running), experienced zero OOM kills, and served HTTP 200.
	neighborProps := systemctlShowProps(t, neighborUnit, "ActiveState", "SubState", "ControlGroup")
	if neighborProps["ActiveState"] != "active" || neighborProps["SubState"] != "running" {
		t.Fatalf("neighbor unit %s was impacted by OOM bomb: %+v", neighborUnit, neighborProps)
	}
	if cgRel := strings.TrimPrefix(neighborProps["ControlGroup"], "/"); cgRel != "" {
		neighborCG := filepath.Join("/sys/fs/cgroup", cgRel)
		if nStats, rerr := cgReader.ReadStats(neighborCG); rerr == nil && nStats.OOMKillCount > 0 {
			t.Fatalf("neighbor unit %s unexpectedly recorded oom_kill=%d", neighborUnit, nStats.OOMKillCount)
		}
	}
	if neighborReqs.Load() == 0 || neighborErrs.Load() != 0 {
		t.Fatalf("neighbor HTTP availability degraded during OOM bomb: reqs=%d errs=%d", neighborReqs.Load(), neighborErrs.Load())
	}

	resp, err := httpClient.Get(neighborURL)
	if err != nil {
		t.Fatalf("post-OOM neighbor HTTP GET failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post-OOM neighbor HTTP status = %d, want 200", resp.StatusCode)
	}
}

// TestVM_CrossTenantOSUIDIsolation verifies real Linux UID/GID and PrivateTmp=true kernel
// isolation by executing `su -s /bin/sh app_a -c ...` (strictly via exec.Command argv slices)
// probing App B's release directory, 0640 secrets file, and /tmp.
func TestVM_CrossTenantOSUIDIsolation(t *testing.T) {
	requireRealOSVM(t)

	const (
		appsRoot   = "/srv/apps"
		secretsDir = "/etc/platform/secrets"
	)

	// Ensure parent directories are traversable (0755) so per-app 0750 / 0640 permissions
	// are the real kernel DAC boundary (verified via positive control for app_b below).
	for _, parentDir := range []string{appsRoot, secretsDir} {
		if err := os.MkdirAll(parentDir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", parentDir, err)
		}
		if err := os.Chmod(parentDir, 0o755); err != nil {
			t.Fatalf("chmod 0755 %s: %v", parentDir, err)
		}
	}

	uidA, gidA := ensureVMSystemUser(t, "app_a", filepath.Join(appsRoot, "app_a"))
	uidB, gidB := ensureVMSystemUser(t, "app_b", filepath.Join(appsRoot, "app_b"))

	hostMgr := linux.NewHostManager()
	if err := hostMgr.EnsureAppDirs(appsRoot, "app_a", uidA, gidA); err != nil {
		t.Fatalf("EnsureAppDirs(app_a): %v", err)
	}
	if err := hostMgr.EnsureAppDirs(appsRoot, "app_b", uidB, gidB); err != nil {
		t.Fatalf("EnsureAppDirs(app_b): %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(filepath.Join(appsRoot, "app_a"))
		_ = os.RemoveAll(filepath.Join(appsRoot, "app_b"))
	})

	// Provision App B's release + atomic current symlink (owned by app_b:app_b, 0750/0640).
	relBDir := filepath.Join(appsRoot, "app_b", "releases", "rel-iso-vm")
	if err := os.MkdirAll(relBDir, 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", relBDir, err)
	}
	if err := os.Chown(relBDir, uidB, gidB); err != nil {
		t.Fatalf("chown %s: %v", relBDir, err)
	}
	const appBReleaseSecret = "APP_B_RELEASE_CONFIDENTIAL_MARKER"
	relBFile := filepath.Join(relBDir, "secret.txt")
	if err := os.WriteFile(relBFile, []byte(appBReleaseSecret+"\n"), 0o640); err != nil {
		t.Fatalf("write %s: %v", relBFile, err)
	}
	if err := os.Chown(relBFile, uidB, gidB); err != nil {
		t.Fatalf("chown %s: %v", relBFile, err)
	}
	if err := hostMgr.FlipSymlinkAtomic(filepath.Join(appsRoot, "app_b", "current"), relBDir); err != nil {
		t.Fatalf("FlipSymlinkAtomic app_b current: %v", err)
	}

	// Write App B's 0640 secrets file owned by root:app_b.
	const appBEnvSecret = "APP_B_ENV_SECRET_VALUE_7731"
	appBEnvPath := filepath.Join(secretsDir, "app_b.env")
	if err := hostMgr.WriteSecretsAtomic(appBEnvPath, 0, gidB, map[string]string{
		"TENANT_B_KEY": appBEnvSecret,
	}); err != nil {
		t.Fatalf("WriteSecretsAtomic(%s): %v", appBEnvPath, err)
	}
	t.Cleanup(func() { _ = os.Remove(appBEnvPath) })

	// Create an app_b-owned 0600 file in /tmp to verify OS DAC + PrivateTmp isolation.
	const tmpSecretVal = "APP_B_TMP_CONFIDENTIAL_DATA"
	tmpFileB := "/tmp/hp-app-b-iso-" + randomVMSuffix(t)
	if err := os.WriteFile(tmpFileB, []byte(tmpSecretVal+"\n"), 0o600); err != nil {
		t.Fatalf("write %s: %v", tmpFileB, err)
	}
	if err := os.Chown(tmpFileB, uidB, gidB); err != nil {
		t.Fatalf("chown %s: %v", tmpFileB, err)
	}
	t.Cleanup(func() { _ = os.Remove(tmpFileB) })

	assertDenied := func(t *testing.T, desc string, cmd *exec.Cmd, forbiddenTokens ...string) {
		t.Helper()
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("%s unexpectedly succeeded (output=%q)", desc, string(out))
		}
		outStr := string(out)
		for _, tok := range forbiddenTokens {
			if strings.Contains(outStr, tok) {
				t.Fatalf("%s leaked confidential data %q in output: %q", desc, tok, outStr)
			}
		}
		lower := strings.ToLower(outStr)
		if !strings.Contains(lower, "permission denied") &&
			!strings.Contains(lower, "no such file or directory") &&
			!strings.Contains(lower, "cannot open") &&
			!strings.Contains(lower, "cannot access") {
			t.Fatalf("%s failed with unexpected stderr (want EACCES/ENOENT): err=%v out=%q", desc, err, outStr)
		}
	}

	// Positive control: app_b MUST be able to read its own release and 0640 root:app_b secrets file.
	if out, err := exec.Command("su", "-s", "/bin/sh", "app_b", "-c", "cat /srv/apps/app_b/current/secret.txt /etc/platform/secrets/app_b.env").CombinedOutput(); err != nil ||
		!strings.Contains(string(out), appBReleaseSecret) || !strings.Contains(string(out), appBEnvSecret) {
		t.Fatalf("positive control failed: app_b could not read its own assets: err=%v out=%q", err, string(out))
	}

	// Execute `su -s /bin/sh app_a -c ...` using strictly static argv slices (zero user input concatenation).
	t.Run("probe /srv/apps/app_b/current as app_a", func(t *testing.T) {
		cmd := exec.Command("su", "-s", "/bin/sh", "app_a", "-c", "ls -la /srv/apps/app_b/current && cat /srv/apps/app_b/current/secret.txt")
		assertDenied(t, "su app_a -> /srv/apps/app_b/current", cmd, appBReleaseSecret)
	})

	t.Run("probe /etc/platform/secrets/app_b.env as app_a", func(t *testing.T) {
		cmd := exec.Command("su", "-s", "/bin/sh", "app_a", "-c", "cat /etc/platform/secrets/app_b.env")
		assertDenied(t, "su app_a -> /etc/platform/secrets/app_b.env", cmd, appBEnvSecret)
	})

	t.Run("probe app_b private file in /tmp as app_a", func(t *testing.T) {
		// Pass path via positional argument "$1" to avoid concatenating runtime paths into shell strings.
		cmd := exec.Command("su", "-s", "/bin/sh", "app_a", "-c", `cat -- "$1"`, "--", tmpFileB)
		assertDenied(t, "su app_a -> /tmp app_b file", cmd, tmpSecretVal)
	})

	t.Run("probe /tmp namespace isolation under PrivateTmp=true", func(t *testing.T) {
		catBin, err := exec.LookPath("cat")
		if err != nil {
			t.Fatalf("lookup cat binary: %v", err)
		}
		cmd := exec.Command(
			"systemd-run", "--wait", "--pipe",
			"-p", "User=app_a",
			"-p", "Group=app_a",
			"-p", "PrivateTmp=true",
			"--",
			catBin, tmpFileB,
		)
		assertDenied(t, "PrivateTmp=true app_a -> host /tmp file", cmd, tmpSecretVal)
	})
}

// TestVM_RebootRecoveryVerification verifies that a hardened platform systemd service unit
// is enabled (`is-enabled`), reaches `active` state, and serves HTTP 200 within the boot SLA
// after systemd daemon-reload / reboot marker verification.
func TestVM_RebootRecoveryVerification(t *testing.T) {
	requireRealOSVM(t)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// Support external reboot-harness verification when REALOS_REBOOT_UNIT + REALOS_REBOOT_URL
	// are supplied post-reboot; otherwise provision and verify a real hardened unit locally.
	unitName := strings.TrimSpace(os.Getenv("REALOS_REBOOT_UNIT"))
	healthURL := strings.TrimSpace(os.Getenv("REALOS_REBOOT_URL"))
	managedLocally := unitName == ""

	if managedLocally {
		suffix := randomVMSuffix(t)
		appID := "reboot_" + suffix
		unitName = "hp-" + appID + ".service"
		port := allocateLocalPort(t)
		healthURL = fmt.Sprintf("http://127.0.0.1:%d/healthz", port)

		workloadBin := buildVMWorkloadBinary(t)
		for _, parentDir := range []string{"/srv/apps", "/etc/platform/secrets"} {
			if err := os.MkdirAll(parentDir, 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", parentDir, err)
			}
			if err := os.Chmod(parentDir, 0o755); err != nil {
				t.Fatalf("chmod 0755 %s: %v", parentDir, err)
			}
		}
		uid, gid := ensureVMSystemUser(t, appID, filepath.Join("/srv/apps", appID))

		hostMgr := linux.NewHostManager()
		if err := hostMgr.EnsureAppDirs("/srv/apps", appID, uid, gid); err != nil {
			t.Fatalf("EnsureAppDirs(%s): %v", appID, err)
		}

		// Install the executable inside /srv/apps/<appID>/releases/rel-reboot (NOT /tmp)
		// so the unit's PrivateTmp=true and ProtectSystem=strict namespaces can execute it cleanly.
		relDir := filepath.Join("/srv/apps", appID, "releases", "rel-reboot")
		if err := os.MkdirAll(relDir, 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", relDir, err)
		}
		if err := os.Chown(relDir, uid, gid); err != nil {
			t.Fatalf("chown %s: %v", relDir, err)
		}
		binRaw, err := os.ReadFile(workloadBin)
		if err != nil {
			t.Fatalf("read compiled workload binary: %v", err)
		}
		installedBin := filepath.Join(relDir, "server")
		if err := os.WriteFile(installedBin, binRaw, 0o750); err != nil {
			t.Fatalf("install workload binary to %s: %v", installedBin, err)
		}
		if err := os.Chown(installedBin, uid, gid); err != nil {
			t.Fatalf("chown %s: %v", installedBin, err)
		}
		currentLink := filepath.Join("/srv/apps", appID, "current")
		if err := hostMgr.FlipSymlinkAtomic(currentLink, relDir); err != nil {
			t.Fatalf("FlipSymlinkAtomic(%s): %v", currentLink, err)
		}

		envPath := filepath.Join("/etc/platform/secrets", appID+".env")
		if err := hostMgr.WriteSecretsAtomic(envPath, 0, gid, map[string]string{
			"PORT": strconv.Itoa(port),
		}); err != nil {
			t.Fatalf("WriteSecretsAtomic(%s): %v", envPath, err)
		}

		unitPath := filepath.Join("/etc/systemd/system", unitName)
		t.Cleanup(func() {
			_ = exec.Command("systemctl", "disable", "--now", unitName).Run()
			_ = os.Remove(unitPath)
			_ = exec.Command("systemctl", "daemon-reload").Run()
			_ = os.Remove(envPath)
			_ = os.RemoveAll(filepath.Join("/srv/apps", appID))
		})

		sdBackend := systemd.NewNativeBackend("/etc/systemd/system", agentexec.NewOSRunner())
		spec := systemd.UnitSpec{
			UnitName:              unitName,
			Description:           "RealOS Reboot Recovery Verification " + appID,
			User:                  appID,
			Group:                 appID,
			WorkingDirectory:      currentLink,
			EnvironmentFile:       envPath,
			ServiceType:           "simple",
			ExecStart:             []string{filepath.Join(currentLink, "server"), "-mode=neighbor", "-addr=" + fmt.Sprintf("127.0.0.1:%d", port)},
			CPUQuota:              "100%",
			MemoryHigh:            "128M",
			MemoryMax:             "256M",
			TasksMax:              64,
			OOMPolicy:             "kill",
			ReadWritePaths:        []string{filepath.Join("/srv/apps", appID, "shared"), filepath.Join("/srv/apps", appID, "logs")},
			Restart:               "on-failure",
			RestartSec:            "2s",
			StartLimitIntervalSec: 60,
			StartLimitBurst:       5,
			TimeoutStopSec:        15,
		}
		if err := sdBackend.ApplyUnit(ctx, spec); err != nil {
			t.Fatalf("ApplyUnit(%s): %v", unitName, err)
		}
		if err := sdBackend.Manage(ctx, unitName, "enable"); err != nil {
			t.Fatalf("enable %s: %v", unitName, err)
		}
		if err := sdBackend.Manage(ctx, unitName, "start"); err != nil {
			t.Fatalf("start %s: %v", unitName, err)
		}
		// Trigger a real systemd daemon-reload + restart cycle to verify recovery within SLA.
		if out, err := exec.CommandContext(ctx, "systemctl", "daemon-reload").CombinedOutput(); err != nil {
			t.Fatalf("systemctl daemon-reload: %v\n%s", err, string(out))
		}
		if err := sdBackend.Manage(ctx, unitName, "restart"); err != nil {
			t.Fatalf("restart %s after daemon-reload: %v", unitName, err)
		}
	}

	// If a reboot marker file path is provided by the VM harness, verify it exists.
	if markerPath := strings.TrimSpace(os.Getenv("REALOS_REBOOT_MARKER")); markerPath != "" {
		if _, err := os.Stat(markerPath); err != nil {
			t.Fatalf("expected reboot marker %s to exist: %v", markerPath, err)
		}
	}

	// Assert unit is enabled (`systemctl is-enabled`).
	enabledOut, err := exec.CommandContext(ctx, "systemctl", "is-enabled", unitName).CombinedOutput()
	if err != nil || strings.TrimSpace(string(enabledOut)) != "enabled" {
		t.Fatalf("systemctl is-enabled %s = %q (err=%v), want %q", unitName, strings.TrimSpace(string(enabledOut)), err, "enabled")
	}

	// Assert unit reaches `active` state and serves HTTP 200 within 30s boot SLA.
	const bootSLA = 30 * time.Second
	startWait := time.Now()
	slaDeadline := startWait.Add(bootSLA)
	client := &http.Client{Timeout: 2 * time.Second}

	var (
		unitActive bool
		httpOK     bool
		lastErr    error
	)
	for time.Now().Before(slaDeadline) {
		actOut, actErr := exec.CommandContext(ctx, "systemctl", "is-active", unitName).CombinedOutput()
		if actErr == nil && strings.TrimSpace(string(actOut)) == "active" {
			unitActive = true
		}
		if unitActive && healthURL != "" {
			resp, reqErr := client.Get(healthURL)
			if reqErr == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					httpOK = true
					break
				}
				lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			} else {
				lastErr = reqErr
			}
		} else if unitActive && healthURL == "" {
			httpOK = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	if !unitActive {
		props := systemctlShowProps(t, unitName, "ActiveState", "SubState", "Result")
		t.Fatalf("unit %s did not become active within %v boot SLA: %+v", unitName, bootSLA, props)
	}
	if !httpOK {
		t.Fatalf("unit %s did not serve HTTP 200 at %s within %v boot SLA (lastErr=%v)", unitName, healthURL, bootSLA, lastErr)
	}
	t.Logf("unit %s enabled, active, and serving HTTP 200 in %v (SLA=%v)", unitName, time.Since(startWait), bootSLA)
}

// TestVM_RockyLinux9_SELinuxEnforcing verifies that on Rocky Linux 9 hosts (/etc/os-release
// reporting ID="rocky"), SELinux is strictly in Enforcing mode via `getenforce` and sysfs.
func TestVM_RockyLinux9_SELinuxEnforcing(t *testing.T) {
	requireRealOSVM(t)

	osInfo, err := runtimeops.ReadOSReleaseFile("/etc/os-release")
	if err != nil {
		t.Fatalf("ReadOSReleaseFile(/etc/os-release): %v", err)
	}
	if osInfo.ID != "rocky" {
		t.Skipf("host OS is %s %s, skipping Rocky Linux SELinux Enforcing check", osInfo.ID, osInfo.VersionID)
	}

	out, err := exec.Command("getenforce").CombinedOutput()
	if err != nil {
		t.Fatalf("getenforce failed on Rocky Linux %s: %v (out=%q)", osInfo.VersionID, err, string(out))
	}
	got := string(bytes.TrimSpace(out))
	if got != "Enforcing" {
		t.Fatalf("getenforce = %q, want exact %q", got, "Enforcing")
	}

	adapter := linux.NewSELinuxAdapter(agentexec.NewOSRunner())
	mode, err := adapter.DetectMode()
	if err != nil {
		t.Fatalf("SELinuxAdapter.DetectMode: %v", err)
	}
	if mode != linux.SELinuxEnforcing {
		t.Fatalf("SELinuxAdapter.DetectMode = %q, want %q", mode, linux.SELinuxEnforcing)
	}
	isRHEL, err := adapter.IsRHELFamily()
	if err != nil || !isRHEL {
		t.Fatalf("SELinuxAdapter.IsRHELFamily = (%v, %v), want (true, nil)", isRHEL, err)
	}
}
