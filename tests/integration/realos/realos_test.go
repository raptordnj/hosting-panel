package realos_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
	"github.com/hosting-panel/hosting-panel/internal/agent/linux"
	"github.com/hosting-panel/hosting-panel/internal/agent/runtimeops"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/nodejs"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

type fixtureTarEntry struct {
	Name     string
	Typeflag byte
	Mode     int64
	Body     []byte
	Linkname string
}

func buildTarGzFixture(t *testing.T, entries []fixtureTarEntry) ([]byte, string) {
	t.Helper()

	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)

	for _, e := range entries {
		mode := e.Mode
		if mode == 0 {
			if e.Typeflag == tar.TypeDir {
				mode = 0o755
			} else {
				mode = 0o644
			}
		}
		hdr := &tar.Header{
			Name:     e.Name,
			Typeflag: e.Typeflag,
			Mode:     mode,
			Size:     int64(len(e.Body)),
			Linkname: e.Linkname,
		}
		if e.Typeflag != tar.TypeReg && e.Typeflag != 0 {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %q: %v", e.Name, err)
		}
		if len(e.Body) > 0 && (e.Typeflag == tar.TypeReg || e.Typeflag == 0) {
			if _, err := tw.Write(e.Body); err != nil {
				t.Fatalf("write tar body %q: %v", e.Name, err)
			}
		}
	}

	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}

	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func buildExecutableRuntimeTarGz(t *testing.T, version string) ([]byte, string) {
	t.Helper()

	// Real executable script that resolves its own sibling lib/version.env relative to $0,
	// independent of PATH, so coexisting versions prove zero PATH or library collision.
	script := fmt.Sprintf(`#!/bin/sh
set -eu
SCRIPT_PATH="$0"
if [ -L "$SCRIPT_PATH" ]; then
    LINK_DIR=$(CDPATH= cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd)
    LINK_TARGET=$(readlink "$SCRIPT_PATH")
    case "$LINK_TARGET" in
        /*) SCRIPT_PATH="$LINK_TARGET" ;;
        *)  SCRIPT_PATH="$LINK_DIR/$LINK_TARGET" ;;
    esac
fi
ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$SCRIPT_PATH")/.." && pwd)
. "$ROOT_DIR/lib/version.env"
if [ "${1:-}" = "--version" ] || [ "${1:-}" = "-v" ]; then
    printf 'v%s (lib=%%s root=%%s)\n' "$RUNTIME_LIB" "$ROOT_DIR"
    exit 0
fi
printf 'runtime=%s lib=%%s\n' "$RUNTIME_LIB"
`, version, version)

	libEnv := fmt.Sprintf("RUNTIME_LIB=node-lib-%s\n", version)

	return buildTarGzFixture(t, []fixtureTarEntry{
		{Name: "bin", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "bin/node", Typeflag: tar.TypeReg, Mode: 0o755, Body: []byte(script)},
		{Name: "bin/nodejs", Typeflag: tar.TypeSymlink, Linkname: "node"},
		{Name: "lib", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "lib/version.env", Typeflag: tar.TypeReg, Mode: 0o644, Body: []byte(libEnv)},
	})
}

func downloadFixtureToFile(t *testing.T, client *http.Client, archiveURL, shaURL, dstDir, filename string) (string, string) {
	t.Helper()

	resp, err := client.Get(archiveURL)
	if err != nil {
		t.Fatalf("GET %s: %v", archiveURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status=%d", archiveURL, resp.StatusCode)
	}
	archiveBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %s: %v", archiveURL, err)
	}

	shaResp, err := client.Get(shaURL)
	if err != nil {
		t.Fatalf("GET %s: %v", shaURL, err)
	}
	defer func() { _ = shaResp.Body.Close() }()
	if shaResp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status=%d", shaURL, shaResp.StatusCode)
	}
	shaRaw, err := io.ReadAll(shaResp.Body)
	if err != nil {
		t.Fatalf("read sha %s: %v", shaURL, err)
	}

	dstPath := filepath.Join(dstDir, filename)
	if err := os.WriteFile(dstPath, archiveBytes, 0o644); err != nil {
		t.Fatalf("write downloaded archive %s: %v", dstPath, err)
	}
	return dstPath, strings.TrimSpace(string(shaRaw))
}

// --- Real local-rootfs NodeClient jailed strictly to temp RuntimesRoot ---

type jailedRuntimeNodeClient struct {
	nodeID       string
	runtimesRoot string
	lockDir      string
	emptyBinDir  string
	runner       *agentexec.OSRunner
	flock        *linux.FlockManager
}

func newJailedRuntimeNodeClient(t *testing.T, nodeID, runtimesRoot, lockDir string) *jailedRuntimeNodeClient {
	t.Helper()
	emptyBinDir := filepath.Join(t.TempDir(), "empty-path")
	if err := os.MkdirAll(emptyBinDir, 0o755); err != nil {
		t.Fatalf("mkdir empty-path: %v", err)
	}
	return &jailedRuntimeNodeClient{
		nodeID:       nodeID,
		runtimesRoot: runtimesRoot,
		lockDir:      lockDir,
		emptyBinDir:  emptyBinDir,
		runner:       agentexec.NewOSRunner(),
		flock:        linux.NewFlockManager(),
	}
}

func (c *jailedRuntimeNodeClient) NodeID() string { return c.nodeID }

func (c *jailedRuntimeNodeClient) OSInfo(_ context.Context) (runtimes.OSReleaseInfo, error) {
	return runtimes.OSReleaseInfo{
		ID:         "ubuntu",
		VersionID:  "24.04",
		PrettyName: "Ubuntu 24.04 LTS",
		Arch:       "amd64",
		CgroupVer:  2,
	}, nil
}

func (c *jailedRuntimeNodeClient) mapOptRuntimesPath(raw string) (string, bool, error) {
	const prefix = "/opt/runtimes"
	if raw != prefix && !strings.HasPrefix(raw, prefix+"/") {
		return raw, false, nil
	}
	rel := strings.TrimPrefix(raw, prefix)
	rel = strings.TrimPrefix(rel, "/")
	mapped := c.runtimesRoot
	if rel != "" {
		mapped = filepath.Join(c.runtimesRoot, rel)
	}
	absRoot, err := filepath.Abs(c.runtimesRoot)
	if err != nil {
		return "", false, err
	}
	absMapped, err := filepath.Abs(mapped)
	if err != nil {
		return "", false, err
	}
	checkRel, err := filepath.Rel(absRoot, absMapped)
	if err != nil || checkRel == ".." || strings.HasPrefix(checkRel, ".."+string(filepath.Separator)) || filepath.IsAbs(checkRel) {
		return "", false, fmt.Errorf("mapped path %q escapes runtimes root %q", mapped, c.runtimesRoot)
	}
	return mapped, true, nil
}

func (c *jailedRuntimeNodeClient) FileExists(_ context.Context, path string) (bool, error) {
	mapped, ok, err := c.mapOptRuntimesPath(path)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, fmt.Errorf("refusing to inspect non-runtime path %q", path)
	}
	_, statErr := os.Stat(mapped)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return false, nil
		}
		return false, statErr
	}
	return true, nil
}

func (c *jailedRuntimeNodeClient) RunCommand(ctx context.Context, req runtimes.CommandRequest) (runtimes.CommandResult, error) {
	if len(req.Command) == 0 {
		return runtimes.CommandResult{}, errors.New("empty command")
	}

	bin := req.Command[0]
	// Isolate host node/bun discovery so DetectInstalledVersions strictly inspects the temp RuntimesRoot.
	if bin == "node" || bin == "bun" {
		return runtimes.CommandResult{ExitCode: 127, Stderr: "not on isolated PATH"}, nil
	}

	mappedArgs := make([]string, len(req.Command)-1)
	isMutation := bin == "rm" || bin == "mkdir"
	for idx, arg := range req.Command[1:] {
		mapped, _, err := c.mapOptRuntimesPath(arg)
		if err != nil {
			return runtimes.CommandResult{}, err
		}
		if isMutation && strings.HasPrefix(arg, "/") && mapped == arg {
			return runtimes.CommandResult{}, fmt.Errorf("refusing mutating command %q outside runtimes root: %q", bin, arg)
		}
		mappedArgs[idx] = mapped
	}

	if isMutation {
		unlock, err := c.flock.Lock(ctx, c.lockDir, "runtime-node.lock")
		if err != nil {
			return runtimes.CommandResult{}, err
		}
		defer func() { _ = unlock() }()
	}

	resolvedBin, err := exec.LookPath(bin)
	if err != nil {
		return runtimes.CommandResult{ExitCode: 127, Stderr: err.Error()}, nil
	}

	var stdout, stderr bytes.Buffer
	timeout := time.Duration(req.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	runErr := c.runner.Run(ctx, agentexec.CmdSpec{
		Binary:   resolvedBin,
		Args:     mappedArgs,
		ClearEnv: true,
		Env:      []string{"PATH=" + c.emptyBinDir},
		Timeout:  timeout,
	}, agentexec.LogSinkFunc(func(stream string, data []byte) {
		if stream == "stderr" {
			stderr.Write(data)
		} else {
			stdout.Write(data)
		}
	}))

	if runErr == nil {
		return runtimes.CommandResult{
			ExitCode: 0,
			Stdout:   stdout.String(),
			Stderr:   stderr.String(),
		}, nil
	}
	var exitErr *agentexec.ExitError
	if errors.As(runErr, &exitErr) {
		return runtimes.CommandResult{
			ExitCode: exitErr.ExitCode,
			Stdout:   stdout.String(),
			Stderr:   stderr.String(),
		}, nil
	}
	return runtimes.CommandResult{}, runErr
}

type staticNodeClientFactory struct {
	clients map[string]runtimes.NodeClient
}

func (f *staticNodeClientFactory) ClientForNode(_ context.Context, nodeID string) (runtimes.NodeClient, error) {
	if c, ok := f.clients[nodeID]; ok {
		return c, nil
	}
	return nil, fmt.Errorf("%w: unknown node %s", runtimes.ErrNotFound, nodeID)
}

type allowManageAuthorizer struct {
	allowedUserID string
}

func (a allowManageAuthorizer) HasPermission(_ context.Context, principal httpkit.Principal, perm string) (bool, error) {
	return principal.UserID == a.allowedUserID && perm == runtimes.PermissionRuntimesManage, nil
}

type allowAppsAuthorizer struct {
	adminUserID string
}

func (a allowAppsAuthorizer) CanAccess(_ context.Context, userID, _, _ string, _ *string) (bool, error) {
	return userID == a.adminUserID, nil
}

func (a allowAppsAuthorizer) AllowedScope(_ context.Context, userID string) (applications.ScopeFilter, error) {
	if userID == a.adminUserID {
		return applications.ScopeFilter{All: true}, nil
	}
	return applications.ScopeFilter{}, nil
}

type allowAppsQuota struct{}

func (allowAppsQuota) VerifyDomainAllowed(context.Context, string, *string, string) error {
	return nil
}

func (allowAppsQuota) CheckQuotaHeadroom(context.Context, string, *string, applications.QuotaRequest) error {
	return nil
}

func TestDualVersionRuntimeCoexistenceAndSafeUninstall(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Build two real executable fixture runtimes (20.18.0 and 22.11.0) + malicious fixtures
	//    and serve them with real SHA-256 digests over a live httptest.Server.
	tar20, sha20 := buildExecutableRuntimeTarGz(t, "20.18.0")
	tar22, sha22 := buildExecutableRuntimeTarGz(t, "22.11.0")
	tarSlip, shaTarSlip := buildTarGzFixture(t, []fixtureTarEntry{
		{Name: "../../escape.txt", Typeflag: tar.TypeReg, Mode: 0o644, Body: []byte("escaped")},
	})
	tarSymlinkEscape, shaSymlinkEscape := buildTarGzFixture(t, []fixtureTarEntry{
		{Name: "bin", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "bin/escape", Typeflag: tar.TypeSymlink, Linkname: "../../../../etc/passwd"},
	})

	artifacts := map[string][]byte{
		"/runtimes/node-20.18.0.tar.gz":        tar20,
		"/runtimes/node-20.18.0.tar.gz.sha256": []byte(sha20 + "\n"),
		"/runtimes/node-22.11.0.tar.gz":        tar22,
		"/runtimes/node-22.11.0.tar.gz.sha256": []byte(sha22 + "\n"),
		"/runtimes/tampered.tar.gz":            tar20,
		"/runtimes/tampered.tar.gz.sha256":     []byte(strings.Repeat("a", 64) + "\n"),
		"/runtimes/tarslip.tar.gz":             tarSlip,
		"/runtimes/tarslip.tar.gz.sha256":      []byte(shaTarSlip + "\n"),
		"/runtimes/symescape.tar.gz":           tarSymlinkEscape,
		"/runtimes/symescape.tar.gz.sha256":    []byte(shaSymlinkEscape + "\n"),
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload, ok := artifacts[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	downloadDir := t.TempDir()
	httpClient := srv.Client()
	archive20Path, downloadedSHA20 := downloadFixtureToFile(t, httpClient,
		srv.URL+"/runtimes/node-20.18.0.tar.gz", srv.URL+"/runtimes/node-20.18.0.tar.gz.sha256",
		downloadDir, "node-20.18.0.tar.gz")
	archive22Path, downloadedSHA22 := downloadFixtureToFile(t, httpClient,
		srv.URL+"/runtimes/node-22.11.0.tar.gz", srv.URL+"/runtimes/node-22.11.0.tar.gz.sha256",
		downloadDir, "node-22.11.0.tar.gz")
	tamperedPath, tamperedSHA := downloadFixtureToFile(t, httpClient,
		srv.URL+"/runtimes/tampered.tar.gz", srv.URL+"/runtimes/tampered.tar.gz.sha256",
		downloadDir, "tampered.tar.gz")
	tarSlipPath, tarSlipSHA := downloadFixtureToFile(t, httpClient,
		srv.URL+"/runtimes/tarslip.tar.gz", srv.URL+"/runtimes/tarslip.tar.gz.sha256",
		downloadDir, "tarslip.tar.gz")
	symEscapePath, symEscapeSHA := downloadFixtureToFile(t, httpClient,
		srv.URL+"/runtimes/symescape.tar.gz", srv.URL+"/runtimes/symescape.tar.gz.sha256",
		downloadDir, "symescape.tar.gz")

	baseDir := t.TempDir()
	runtimesRoot := filepath.Join(baseDir, "opt", "runtimes")
	lockDir := filepath.Join(baseDir, "locks")
	flockMgr := linux.NewFlockManager()
	installer := runtimeops.NewInstaller(runtimeops.InstallerConfig{
		RuntimesRoot: runtimesRoot,
		LockDir:      lockDir,
		Flock:        flockMgr,
	})

	// 2. Prove fail-closed SHA-256 verification, TarSlip rejection, and symlink escape rejection.
	if _, err := installer.InstallTarball(ctx, runtimeops.TarballInstallRequest{
		RuntimeName:    "node",
		Version:        "20.18.0-bad",
		ArchivePath:    tamperedPath,
		ExpectedSHA256: tamperedSHA,
	}); !errors.Is(err, crypto.ErrChecksumMismatch) {
		t.Fatalf("expected crypto.ErrChecksumMismatch for tampered archive, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(runtimesRoot, "node", "20.18.0-bad")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("tampered install must leave destination absent, stat err=%v", err)
	}

	if _, err := installer.InstallTarball(ctx, runtimeops.TarballInstallRequest{
		RuntimeName:    "node",
		Version:        "20.18.0-slip",
		ArchivePath:    tarSlipPath,
		ExpectedSHA256: tarSlipSHA,
	}); !errors.Is(err, runtimeops.ErrTarSlip) {
		t.Fatalf("expected runtimeops.ErrTarSlip for TarSlip archive, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(runtimesRoot, "escape.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("TarSlip escaped file must not exist, stat err=%v", err)
	}

	if _, err := installer.InstallTarball(ctx, runtimeops.TarballInstallRequest{
		RuntimeName:    "node",
		Version:        "20.18.0-sym",
		ArchivePath:    symEscapePath,
		ExpectedSHA256: symEscapeSHA,
	}); !errors.Is(err, runtimeops.ErrSymlinkEscape) {
		t.Fatalf("expected runtimeops.ErrSymlinkEscape for escaping symlink archive, got %v", err)
	}

	// 3. Install BOTH 20.18.0 and 22.11.0 concurrently while proving real kernel flock(2) serialization.
	unlockExternal, err := flockMgr.Lock(ctx, lockDir, "runtime-node.lock")
	if err != nil {
		t.Fatalf("acquire external runtime-node.lock: %v", err)
	}

	type installResult struct {
		outcome runtimeops.InstallOutcome
		err     error
	}
	res20Ch := make(chan installResult, 1)
	res22Ch := make(chan installResult, 1)

	go func() {
		out, ierr := installer.InstallTarball(ctx, runtimeops.TarballInstallRequest{
			RuntimeName:    "node",
			Version:        "20.18.0",
			ArchivePath:    archive20Path,
			ExpectedSHA256: downloadedSHA20,
		})
		res20Ch <- installResult{outcome: out, err: ierr}
	}()
	go func() {
		out, ierr := installer.InstallTarball(ctx, runtimeops.TarballInstallRequest{
			RuntimeName:    "node",
			Version:        "22.11.0",
			ArchivePath:    archive22Path,
			ExpectedSHA256: downloadedSHA22,
		})
		res22Ch <- installResult{outcome: out, err: ierr}
	}()

	// Neither concurrent install may bypass the active kernel flock(2).
	select {
	case r := <-res20Ch:
		_ = unlockExternal()
		t.Fatalf("20.18.0 install completed while external flock was held: %+v", r)
	case r := <-res22Ch:
		_ = unlockExternal()
		t.Fatalf("22.11.0 install completed while external flock was held: %+v", r)
	case <-time.After(60 * time.Millisecond):
	}

	if err := unlockExternal(); err != nil {
		t.Fatalf("release external runtime-node.lock: %v", err)
	}

	r20 := <-res20Ch
	r22 := <-res22Ch
	if r20.err != nil {
		t.Fatalf("install node 20.18.0 failed: %v", r20.err)
	}
	if r22.err != nil {
		t.Fatalf("install node 22.11.0 failed: %v", r22.err)
	}
	if r20.outcome.AlreadyHad || r22.outcome.AlreadyHad {
		t.Fatalf("expected fresh installs, got 20=%+v 22=%+v", r20.outcome, r22.outcome)
	}
	if _, err := os.Stat(filepath.Join(lockDir, "runtime-node.lock")); err != nil {
		t.Fatalf("expected real flock file runtime-node.lock on disk: %v", err)
	}

	// Verify idempotent reinstall returns AlreadyHad=true without clobbering.
	reinstall, err := installer.InstallTarball(ctx, runtimeops.TarballInstallRequest{
		RuntimeName:    "node",
		Version:        "20.18.0",
		ArchivePath:    archive20Path,
		ExpectedSHA256: downloadedSHA20,
	})
	if err != nil || !reinstall.AlreadyHad {
		t.Fatalf("expected idempotent AlreadyHad=true, got outcome=%+v err=%v", reinstall, err)
	}

	// 4. Confirm coexistence discovery detects both versions cleanly.
	detected, err := installer.DetectVersions("node", "bin/node")
	if err != nil {
		t.Fatalf("DetectVersions: %v", err)
	}
	if len(detected) != 2 || detected[0].Version != "20.18.0" || detected[1].Version != "22.11.0" {
		t.Fatalf("expected coexisting versions [20.18.0, 22.11.0], got %+v", detected)
	}

	bin20 := detected[0].BinaryPath
	bin22 := detected[1].BinaryPath
	sym20 := filepath.Join(detected[0].InstallDir, "bin", "nodejs")
	sym22 := filepath.Join(detected[1].InstallDir, "bin", "nodejs")

	// 5. Execute BOTH installed runtime binaries concurrently with adversarial PATH
	//    pointing to the sibling version's bin directory to prove zero PATH or library collision.
	var execWG sync.WaitGroup
	execErrs := make(chan error, 40)

	runBinaryCheck := func(execPath, otherBinDir, wantPrefix, wantLib, wantRoot string) {
		defer execWG.Done()
		cmd := exec.CommandContext(ctx, execPath, "--version")
		cmd.Env = []string{"PATH=" + otherBinDir + ":/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			execErrs <- fmt.Errorf("exec %s failed: %w (out=%q)", execPath, err, string(out))
			return
		}
		got := strings.TrimSpace(string(out))
		want := fmt.Sprintf("%s (lib=%s root=%s)", wantPrefix, wantLib, wantRoot)
		if got != want {
			execErrs <- fmt.Errorf("exec %s output = %q, want %q", execPath, got, want)
		}
	}

	for i := 0; i < 10; i++ {
		execWG.Add(4)
		go runBinaryCheck(bin20, filepath.Dir(bin22), "v20.18.0", "node-lib-20.18.0", detected[0].InstallDir)
		go runBinaryCheck(sym20, filepath.Dir(bin22), "v20.18.0", "node-lib-20.18.0", detected[0].InstallDir)
		go runBinaryCheck(bin22, filepath.Dir(bin20), "v22.11.0", "node-lib-22.11.0", detected[1].InstallDir)
		go runBinaryCheck(sym22, filepath.Dir(bin20), "v22.11.0", "node-lib-22.11.0", detected[1].InstallDir)
	}
	execWG.Wait()
	close(execErrs)
	for err := range execErrs {
		t.Fatal(err)
	}

	// 6. Wire real applications.Service (RuntimeUsageCounter) + real runtimes.Service +
	//    real nodejs.Provider backed by our jailed local-rootfs NodeClient.
	const (
		nodeID      = "node-realos-1"
		adminUserID = "user-realos-admin"
	)
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatalf("generate kek: %v", err)
	}
	enc, err := crypto.NewEncryptor(kek)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}

	appsStore := applications.NewMemoryStore()
	appsSvc := applications.NewService(applications.Dependencies{
		Store:      appsStore,
		Authorizer: allowAppsAuthorizer{adminUserID: adminUserID},
		Quota:      allowAppsQuota{},
		Encryptor:  enc,
	})

	nodeProv := nodejs.NewProvider()
	reg := runtimes.NewRegistry()
	if err := reg.Register(nodeProv); err != nil {
		t.Fatalf("register nodejs provider: %v", err)
	}

	nodeClient := newJailedRuntimeNodeClient(t, nodeID, runtimesRoot, lockDir)

	// Confirm the real nodejs.Provider detects both coexisting versions on disk.
	provDetected, err := nodeProv.DetectInstalledVersions(ctx, nodeClient)
	if err != nil {
		t.Fatalf("nodejs.Provider.DetectInstalledVersions: %v", err)
	}
	var provVersions []string
	for _, v := range provDetected {
		provVersions = append(provVersions, v.Version)
	}
	if !slices.Contains(provVersions, "20.18.0") || !slices.Contains(provVersions, "22.11.0") {
		t.Fatalf("nodejs.Provider did not detect both versions: %+v", provDetected)
	}

	rtStore := runtimes.NewMemoryStore()
	for _, d := range detected {
		if err := rtStore.UpsertInstalled(ctx, nodeID, runtimes.InstalledVersion{
			ProviderID:  runtimes.ProviderNodeJS,
			Version:     d.Version,
			BinaryPath:  d.BinaryPath,
			InstallDir:  d.InstallDir,
			IsDefault:   d.Version == "22.11.0",
			InstalledAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("UpsertInstalled %s: %v", d.Version, err)
		}
	}

	runtimesSvc := runtimes.NewService(runtimes.ServiceConfig{
		Registry:     reg,
		Store:        rtStore,
		Authorizer:   allowManageAuthorizer{allowedUserID: adminUserID},
		UsageCounter: appsSvc, // Real applications.Service.CountDependentApps
		NodeFactory: &staticNodeClientFactory{
			clients: map[string]runtimes.NodeClient{nodeID: nodeClient},
		},
	})

	adminPrincipal := httpkit.Principal{UserID: adminUserID, Email: "admin@realos.test"}
	viewerPrincipal := httpkit.Principal{UserID: "user-realos-viewer", Email: "viewer@realos.test"}

	// Unauthorized caller without runtimes:manage must be denied fail-closed.
	if err := runtimesSvc.UninstallVersion(ctx, viewerPrincipal, nodeID, runtimes.ProviderNodeJS, "20.18.0", runtimes.UninstallOptions{Force: false}); !errors.Is(err, runtimes.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for non-admin uninstall, got %v", err)
	}

	// Bind an active application to node 20.18.0.
	boundApp, err := appsSvc.CreateApp(ctx, adminUserID, applications.CreateAppRequest{
		Name:           "Legacy Node 20 Service",
		Slug:           "legacy-node20",
		ZoneID:         "zone-realos",
		TargetNodeID:   nodeID,
		ProviderID:     string(runtimes.ProviderNodeJS),
		RuntimeVersion: "20.18.0",
		Port:           18200,
		PrimaryDomain:  "legacy20.realos.test",
		Resources:      applications.ResourceLimits{CPUMillicores: 500, MemoryMB: 256, DiskGB: 5, TasksMax: 64},
	})
	if err != nil {
		t.Fatalf("CreateApp bound to 20.18.0: %v", err)
	}

	// Attempt UninstallVersion for 20.18.0 while active app depends on it -> MUST refuse with ErrRuntimeInUse.
	err = runtimesSvc.UninstallVersion(ctx, adminPrincipal, nodeID, runtimes.ProviderNodeJS, "20.18.0", runtimes.UninstallOptions{Force: false})
	if !errors.Is(err, runtimes.ErrRuntimeInUse) {
		t.Fatalf("expected ErrRuntimeInUse while active app %s depends on 20.18.0, got %v", boundApp.ID, err)
	}
	var inUseErr *runtimes.RuntimeInUseError
	if !errors.As(err, &inUseErr) || !slices.Contains(inUseErr.BlockingAppIDs, boundApp.ID) {
		t.Fatalf("expected RuntimeInUseError listing %s, got %#v", boundApp.ID, err)
	}

	// Verify 20.18.0 remains intact and executable on disk after refused uninstall.
	if out, execErr := exec.CommandContext(ctx, bin20, "--version").CombinedOutput(); execErr != nil || !strings.HasPrefix(string(out), "v20.18.0") {
		t.Fatalf("20.18.0 binary was damaged after refused uninstall: err=%v out=%q", execErr, string(out))
	}

	// Paused applications must also block unsafe uninstall.
	pausedStatus := applications.AppStatusPaused
	if _, err := appsSvc.UpdateApp(ctx, adminUserID, boundApp.ID, applications.UpdateAppRequest{
		Status: &pausedStatus,
	}); err != nil {
		t.Fatalf("pause bound app: %v", err)
	}
	if err := runtimesSvc.UninstallVersion(ctx, adminPrincipal, nodeID, runtimes.ProviderNodeJS, "20.18.0", runtimes.UninstallOptions{Force: false}); !errors.Is(err, runtimes.ErrRuntimeInUse) {
		t.Fatalf("expected ErrRuntimeInUse while paused app depends on 20.18.0, got %v", err)
	}

	// Unbind/remove the app reference, then call UninstallVersion again -> MUST cleanly remove 20.18.0!
	if err := appsSvc.DeleteApp(ctx, adminUserID, boundApp.ID); err != nil {
		t.Fatalf("DeleteApp %s: %v", boundApp.ID, err)
	}
	if err := runtimesSvc.UninstallVersion(ctx, adminPrincipal, nodeID, runtimes.ProviderNodeJS, "20.18.0", runtimes.UninstallOptions{Force: false}); err != nil {
		t.Fatalf("UninstallVersion after app removal failed: %v", err)
	}

	// Verify 20.18.0 is completely removed from disk and store, while 22.11.0 remains intact and executable!
	if _, err := os.Stat(detected[0].InstallDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s to be deleted after uninstall, stat err=%v", detected[0].InstallDir, err)
	}

	remaining, err := installer.DetectVersions("node", "bin/node")
	if err != nil {
		t.Fatalf("DetectVersions after uninstall: %v", err)
	}
	if len(remaining) != 1 || remaining[0].Version != "22.11.0" {
		t.Fatalf("expected only [22.11.0] remaining on disk, got %+v", remaining)
	}

	snap, err := runtimesSvc.ListInstalledVersions(ctx, nodeID)
	if err != nil {
		t.Fatalf("ListInstalledVersions after uninstall: %v", err)
	}
	if snap.Len() != 1 || snap.At(0).Version != "22.11.0" {
		t.Fatalf("expected only [22.11.0] in runtimes store, got %+v", snap.Versions())
	}

	out22, err := exec.CommandContext(ctx, bin22, "--version").CombinedOutput()
	if err != nil {
		t.Fatalf("execute remaining 22.11.0 binary failed: %v (out=%q)", err, string(out22))
	}
	want22 := fmt.Sprintf("v22.11.0 (lib=node-lib-22.11.0 root=%s)", detected[1].InstallDir)
	if strings.TrimSpace(string(out22)) != want22 {
		t.Fatalf("remaining 22.11.0 output = %q, want %q", strings.TrimSpace(string(out22)), want22)
	}
}
