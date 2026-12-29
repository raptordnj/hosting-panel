package runtimeops

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentexec "github.com/hosting-panel/hosting-panel/internal/agent/exec"
	"github.com/hosting-panel/hosting-panel/internal/agent/linux"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

type tarEntry struct {
	Name     string
	Typeflag byte
	Body     []byte
	Mode     int64
	Linkname string
}

func writeTestTarGz(t *testing.T, entries []tarEntry) (archivePath string, shaHex string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	for _, e := range entries {
		mode := e.Mode
		if mode == 0 {
			switch e.Typeflag {
			case tar.TypeDir:
				mode = 0o755
			default:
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
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}

	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	archivePath = filepath.Join(t.TempDir(), "runtime.tar.gz")
	if err := os.WriteFile(archivePath, raw, 0o644); err != nil {
		t.Fatalf("write archive file: %v", err)
	}
	return archivePath, hex.EncodeToString(sum[:])
}

type fakeGPGVerifier struct {
	fn func(ctx context.Context, payload, sig io.Reader, keyring []byte) error
}

func (f *fakeGPGVerifier) VerifyDetachedSignature(ctx context.Context, payload, sig io.Reader, keyring []byte) error {
	if f.fn != nil {
		return f.fn(ctx, payload, sig, keyring)
	}
	return nil
}

type spyRunner struct {
	mu          sync.Mutex
	specs       []agentexec.CmdSpec
	active      atomic.Int32
	maxActive   atomic.Int32
	runDelay    time.Duration
	returnError error
}

func (r *spyRunner) Run(ctx context.Context, spec agentexec.CmdSpec, sink agentexec.LogSink) error {
	cur := r.active.Add(1)
	for {
		prev := r.maxActive.Load()
		if cur <= prev || r.maxActive.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer r.active.Add(-1)

	if r.runDelay > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(r.runDelay):
		}
	}

	r.mu.Lock()
	r.specs = append(r.specs, spec)
	r.mu.Unlock()
	return r.returnError
}

func TestParseOSReleaseAndDetectPackageManager(t *testing.T) {
	cases := []struct {
		name        string
		content     string
		wantID      string
		wantVer     string
		wantPretty  string
		wantPM      PackageManager
		wantDMErr   bool
		wantParseOk bool
	}{
		{
			name: "ubuntu 22.04",
			content: `
# comment line
PRETTY_NAME="Ubuntu 22.04.4 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
ID=ubuntu
`,
			wantID:      "ubuntu",
			wantVer:     "22.04",
			wantPretty:  "Ubuntu 22.04.4 LTS",
			wantPM:      PkgApt,
			wantParseOk: true,
		},
		{
			name: "ubuntu 24.04",
			content: `
PRETTY_NAME="Ubuntu 24.04.1 LTS"
ID="ubuntu"
VERSION_ID="24.04"
ARCH="amd64"
`,
			wantID:      "ubuntu",
			wantVer:     "24.04",
			wantPretty:  "Ubuntu 24.04.1 LTS",
			wantPM:      PkgApt,
			wantParseOk: true,
		},
		{
			name: "ubuntu 26.04",
			content: `
PRETTY_NAME="Ubuntu 26.04 LTS"
ID="ubuntu"
VERSION_ID="26.04"
ARCH="amd64"
`,
			wantID:      "ubuntu",
			wantVer:     "26.04",
			wantPretty:  "Ubuntu 26.04 LTS",
			wantPM:      PkgApt,
			wantParseOk: true,
		},
		{
			name: "debian 12",
			content: `
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
ID=debian
VERSION_ID="12"
`,
			wantID:      "debian",
			wantVer:     "12",
			wantPretty:  "Debian GNU/Linux 12 (bookworm)",
			wantPM:      PkgApt,
			wantParseOk: true,
		},
		{
			name: "rocky linux 9",
			content: `
PRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"
ID="rocky"
VERSION_ID="9.4"
`,
			wantID:      "rocky",
			wantVer:     "9.4",
			wantPretty:  "Rocky Linux 9.4 (Blue Onyx)",
			wantPM:      PkgDnf,
			wantParseOk: true,
		},
		{
			name: "unsupported alpine",
			content: `
PRETTY_NAME="Alpine Linux v3.20"
ID=alpine
VERSION_ID="3.20.0"
`,
			wantID:      "alpine",
			wantVer:     "3.20.0",
			wantPretty:  "Alpine Linux v3.20",
			wantDMErr:   true,
			wantParseOk: true,
		},
		{
			name: "unsupported ubuntu 18.04",
			content: `
PRETTY_NAME="Ubuntu 18.04 LTS"
ID=ubuntu
VERSION_ID="18.04"
`,
			wantID:      "ubuntu",
			wantVer:     "18.04",
			wantPretty:  "Ubuntu 18.04 LTS",
			wantDMErr:   true,
			wantParseOk: true,
		},
		{
			name:        "missing ID fails parse",
			content:     `VERSION_ID="24.04"`,
			wantParseOk: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info, err := ParseOSRelease(strings.NewReader(tc.content))
			if !tc.wantParseOk {
				if err == nil {
					t.Fatalf("expected ParseOSRelease error, got nil (%+v)", info)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseOSRelease failed: %v", err)
			}
			if info.ID != tc.wantID || info.VersionID != tc.wantVer || info.PrettyName != tc.wantPretty {
				t.Fatalf("parsed %+v, want ID=%q VersionID=%q PrettyName=%q", info, tc.wantID, tc.wantVer, tc.wantPretty)
			}
			if info.Arch == "" {
				t.Fatalf("expected Arch to be populated, got empty string")
			}

			pm, err := DetectPackageManager(info)
			if tc.wantDMErr {
				if !errors.Is(err, ErrUnsupportedDistro) {
					t.Fatalf("expected ErrUnsupportedDistro, got pm=%q err=%v", pm, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("DetectPackageManager failed: %v", err)
			}
			if pm != tc.wantPM {
				t.Fatalf("DetectPackageManager = %q, want %q", pm, tc.wantPM)
			}
		})
	}

	t.Run("valid apt-get and dnf argv-only install args", func(t *testing.T) {
		aptArgs, err := PackageInstallArgs(PkgApt, []string{"php8.3-fpm", "php8.3-cli", "libssl3"})
		if err != nil {
			t.Fatalf("PackageInstallArgs(apt) failed: %v", err)
		}
		wantApt := []string{"-y", "-o", "Dpkg::Options::=--force-confdef", "install", "--", "php8.3-fpm", "php8.3-cli", "libssl3"}
		if !reflect.DeepEqual(aptArgs, wantApt) {
			t.Fatalf("apt args = %#v, want %#v", aptArgs, wantApt)
		}

		dnfArgs, err := PackageInstallArgs(PkgDnf, []string{"php-fpm", "php-cli"})
		if err != nil {
			t.Fatalf("PackageInstallArgs(dnf) failed: %v", err)
		}
		wantDnf := []string{"-y", "install", "--", "php-fpm", "php-cli"}
		if !reflect.DeepEqual(dnfArgs, wantDnf) {
			t.Fatalf("dnf args = %#v, want %#v", dnfArgs, wantDnf)
		}
	})

	t.Run("rejects unsafe package names and empty lists", func(t *testing.T) {
		if _, err := PackageInstallArgs(PkgApt, nil); !errors.Is(err, ErrEmptyPackageList) {
			t.Fatalf("expected ErrEmptyPackageList, got %v", err)
		}

		unsafePkgs := []string{
			"php8.3;rm -rf /",
			"$(whoami)",
			"`id`",
			"php8.3 | cat /etc/passwd",
			"php8.3 && id",
			"-o",
			"--force",
			"pkg/sub",
			"pkg\nnewline",
			"",
			strings.Repeat("a", 129),
		}
		for _, bad := range unsafePkgs {
			if _, err := PackageInstallArgs(PkgApt, []string{bad}); !errors.Is(err, ErrInvalidPackageName) {
				t.Fatalf("expected ErrInvalidPackageName for %q, got %v", bad, err)
			}
			if _, err := PackageInstallArgs(PkgDnf, []string{bad}); !errors.Is(err, ErrInvalidPackageName) {
				t.Fatalf("expected ErrInvalidPackageName for %q on dnf, got %v", bad, err)
			}
		}
	})
}

func TestVerifyAndExtractTarGzRejectsTamperedDigestMissingGPGAndTarSlip(t *testing.T) {
	ctx := context.Background()

	t.Run("valid tarball extraction into /opt/runtimes/go/1.23.0", func(t *testing.T) {
		archivePath, digest := writeTestTarGz(t, []tarEntry{
			{Name: "bin", Typeflag: tar.TypeDir, Mode: 0o755},
			{Name: "bin/go", Typeflag: tar.TypeReg, Mode: 0o755, Body: []byte("#!/bin/sh\necho go1.23.0\n")},
			{Name: "bin/gofmt", Typeflag: tar.TypeSymlink, Linkname: "go"},
			{Name: "VERSION", Typeflag: tar.TypeReg, Mode: 0o644, Body: []byte("go1.23.0")},
		})
		sigPath := filepath.Join(t.TempDir(), "runtime.tar.gz.asc")
		if err := os.WriteFile(sigPath, []byte("FAKE-SIG"), 0o644); err != nil {
			t.Fatalf("write sig: %v", err)
		}

		gpgCalled := false
		gpg := &fakeGPGVerifier{
			fn: func(ctx context.Context, payload, sig io.Reader, keyring []byte) error {
				gpgCalled = true
				pBytes, err := io.ReadAll(payload)
				if err != nil || len(pBytes) == 0 {
					return errors.New("empty payload")
				}
				sBytes, err := io.ReadAll(sig)
				if err != nil || string(sBytes) != "FAKE-SIG" {
					return errors.New("unexpected signature bytes")
				}
				return nil
			},
		}

		destDir := filepath.Join(t.TempDir(), "opt", "runtimes", "go", "1.23.0")
		if err := VerifyAndExtractTarGz(ctx, archivePath, destDir, digest, true, sigPath, gpg); err != nil {
			t.Fatalf("VerifyAndExtractTarGz failed: %v", err)
		}
		if !gpgCalled {
			t.Fatalf("expected GPGVerifier to be invoked")
		}

		binPath := filepath.Join(destDir, "bin", "go")
		info, err := os.Stat(binPath)
		if err != nil {
			t.Fatalf("expected extracted binary %s: %v", binPath, err)
		}
		if info.Mode().Perm()&0o111 == 0 {
			t.Fatalf("expected executable bit on %s, got %o", binPath, info.Mode().Perm())
		}
		verBytes, err := os.ReadFile(filepath.Join(destDir, "VERSION"))
		if err != nil || string(verBytes) != "go1.23.0" {
			t.Fatalf("unexpected VERSION content: %q err=%v", string(verBytes), err)
		}
	})

	t.Run("tampered SHA-256 fails closed leaving dest untouched", func(t *testing.T) {
		archivePath, _ := writeTestTarGz(t, []tarEntry{
			{Name: "bin/go", Typeflag: tar.TypeReg, Mode: 0o755, Body: []byte("good")},
		})
		destDir := filepath.Join(t.TempDir(), "opt", "runtimes", "go", "1.23.0")
		badDigest := strings.Repeat("0", 64)

		err := VerifyAndExtractTarGz(ctx, archivePath, destDir, badDigest, false, "", nil)
		if !errors.Is(err, crypto.ErrChecksumMismatch) {
			t.Fatalf("expected crypto.ErrChecksumMismatch, got %v", err)
		}
		if _, statErr := os.Stat(destDir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected destDir %s to remain absent, stat err=%v", destDir, statErr)
		}
	})

	t.Run("verifyGPG=true with nil or failing GPGVerifier fails closed", func(t *testing.T) {
		archivePath, digest := writeTestTarGz(t, []tarEntry{
			{Name: "bin/go", Typeflag: tar.TypeReg, Mode: 0o755, Body: []byte("good")},
		})
		sigPath := filepath.Join(t.TempDir(), "runtime.tar.gz.asc")
		if err := os.WriteFile(sigPath, []byte("BAD-SIG"), 0o644); err != nil {
			t.Fatalf("write sig: %v", err)
		}

		destNil := filepath.Join(t.TempDir(), "opt", "runtimes", "go", "1.23.0")
		if err := VerifyAndExtractTarGz(ctx, archivePath, destNil, digest, true, sigPath, nil); err == nil {
			t.Fatalf("expected error when verifyGPG=true and GPGVerifier is nil")
		}
		if _, statErr := os.Stat(destNil); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected destNil untouched, stat err=%v", statErr)
		}

		failingGPG := &fakeGPGVerifier{
			fn: func(ctx context.Context, payload, sig io.Reader, keyring []byte) error {
				return crypto.ErrInvalidSignature
			},
		}
		destFail := filepath.Join(t.TempDir(), "opt", "runtimes", "go", "1.23.0")
		err := VerifyAndExtractTarGz(ctx, archivePath, destFail, digest, true, sigPath, failingGPG)
		if !errors.Is(err, crypto.ErrInvalidSignature) {
			t.Fatalf("expected crypto.ErrInvalidSignature, got %v", err)
		}
		if _, statErr := os.Stat(destFail); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected destFail untouched, stat err=%v", statErr)
		}
	})

	t.Run("TarSlip relative traversal fails closed leaving dest untouched", func(t *testing.T) {
		archivePath, digest := writeTestTarGz(t, []tarEntry{
			{Name: "../escape", Typeflag: tar.TypeReg, Mode: 0o644, Body: []byte("pwned")},
		})
		root := t.TempDir()
		destDir := filepath.Join(root, "opt", "runtimes", "go", "1.23.0")

		err := VerifyAndExtractTarGz(ctx, archivePath, destDir, digest, false, "", nil)
		if !errors.Is(err, ErrTarSlip) {
			t.Fatalf("expected ErrTarSlip, got %v", err)
		}
		if _, statErr := os.Stat(destDir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected destDir untouched, stat err=%v", statErr)
		}
		if _, statErr := os.Stat(filepath.Join(root, "opt", "runtimes", "go", "escape")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected escaped file not created, stat err=%v", statErr)
		}
	})

	t.Run("absolute path entry fails closed", func(t *testing.T) {
		archivePath, digest := writeTestTarGz(t, []tarEntry{
			{Name: "/etc/pwned", Typeflag: tar.TypeReg, Mode: 0o644, Body: []byte("pwned")},
		})
		destDir := filepath.Join(t.TempDir(), "opt", "runtimes", "go", "1.23.0")

		err := VerifyAndExtractTarGz(ctx, archivePath, destDir, digest, false, "", nil)
		if !errors.Is(err, ErrTarSlip) {
			t.Fatalf("expected ErrTarSlip for absolute path, got %v", err)
		}
		if _, statErr := os.Stat(destDir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected destDir untouched, stat err=%v", statErr)
		}
	})

	t.Run("symlink escaping root fails closed", func(t *testing.T) {
		relEscapeArchive, relDigest := writeTestTarGz(t, []tarEntry{
			{Name: "bin", Typeflag: tar.TypeDir, Mode: 0o755},
			{Name: "bin/escape", Typeflag: tar.TypeSymlink, Linkname: "../../../etc/passwd"},
		})
		destRel := filepath.Join(t.TempDir(), "opt", "runtimes", "go", "1.23.0")
		err := VerifyAndExtractTarGz(ctx, relEscapeArchive, destRel, relDigest, false, "", nil)
		if !errors.Is(err, ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape for relative escape, got %v", err)
		}
		if _, statErr := os.Stat(destRel); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected destRel untouched, stat err=%v", statErr)
		}

		absEscapeArchive, absDigest := writeTestTarGz(t, []tarEntry{
			{Name: "bin/abs", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		})
		destAbs := filepath.Join(t.TempDir(), "opt", "runtimes", "go", "1.23.0")
		err = VerifyAndExtractTarGz(ctx, absEscapeArchive, destAbs, absDigest, false, "", nil)
		if !errors.Is(err, ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape for absolute symlink, got %v", err)
		}
		if _, statErr := os.Stat(destAbs); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected destAbs untouched, stat err=%v", statErr)
		}

		// Chained symlink escape: sub/dir -> .. (stageRoot), then sub/dir/link -> ../outside
		chainedArchive, chainedDigest := writeTestTarGz(t, []tarEntry{
			{Name: "sub", Typeflag: tar.TypeDir, Mode: 0o755},
			{Name: "sub/dir", Typeflag: tar.TypeSymlink, Linkname: ".."},
			{Name: "sub/dir/link", Typeflag: tar.TypeSymlink, Linkname: "../outside"},
		})
		destChained := filepath.Join(t.TempDir(), "opt", "runtimes", "go", "1.23.0")
		err = VerifyAndExtractTarGz(ctx, chainedArchive, destChained, chainedDigest, false, "", nil)
		if !errors.Is(err, ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape for chained symlink, got %v", err)
		}
		if _, statErr := os.Stat(destChained); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected destChained untouched, stat err=%v", statErr)
		}

		// POSIX symlink/.. collapse escape: a/b -> .. (stageRoot), c -> a/b/../outside
		posixCollapseArchive, posixDigest := writeTestTarGz(t, []tarEntry{
			{Name: "a", Typeflag: tar.TypeDir, Mode: 0o755},
			{Name: "a/b", Typeflag: tar.TypeSymlink, Linkname: ".."},
			{Name: "c", Typeflag: tar.TypeSymlink, Linkname: "a/b/../outside"},
		})
		destCollapse := filepath.Join(t.TempDir(), "opt", "runtimes", "go", "1.23.0")
		err = VerifyAndExtractTarGz(ctx, posixCollapseArchive, destCollapse, posixDigest, false, "", nil)
		if !errors.Is(err, ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape for symlink/.. escape, got %v", err)
		}
		if _, statErr := os.Stat(destCollapse); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected destCollapse untouched, stat err=%v", statErr)
		}
	})

	t.Run("failed extraction preserves pre-existing destination directory untouched", func(t *testing.T) {
		destDir := filepath.Join(t.TempDir(), "opt", "runtimes", "go", "1.23.0")
		if err := os.MkdirAll(destDir, 0o755); err != nil {
			t.Fatalf("mkdir existing dest: %v", err)
		}
		sentinel := filepath.Join(destDir, "KEEP")
		if err := os.WriteFile(sentinel, []byte("intact"), 0o644); err != nil {
			t.Fatalf("write sentinel: %v", err)
		}

		badArchive, digest := writeTestTarGz(t, []tarEntry{
			{Name: "good.txt", Typeflag: tar.TypeReg, Mode: 0o644, Body: []byte("partial")},
			{Name: "../escape", Typeflag: tar.TypeReg, Mode: 0o644, Body: []byte("pwned")},
		})
		if err := VerifyAndExtractTarGz(ctx, badArchive, destDir, digest, false, "", nil); !errors.Is(err, ErrTarSlip) {
			t.Fatalf("expected ErrTarSlip, got %v", err)
		}
		got, err := os.ReadFile(sentinel)
		if err != nil || string(got) != "intact" {
			t.Fatalf("existing dest was altered: got=%q err=%v", string(got), err)
		}
		if _, statErr := os.Stat(filepath.Join(destDir, "good.txt")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("partial file leaked into existing destDir: stat err=%v", statErr)
		}
	})

	t.Run("device node and FIFO entries fail closed", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			typeflag byte
		}{
			{"char device", tar.TypeChar},
			{"block device", tar.TypeBlock},
			{"fifo", tar.TypeFifo},
		} {
			archivePath, digest := writeTestTarGz(t, []tarEntry{
				{Name: "dev/null", Typeflag: tc.typeflag, Mode: 0o600},
			})
			destDir := filepath.Join(t.TempDir(), "opt", "runtimes", "go", "1.23.0")
			err := VerifyAndExtractTarGz(ctx, archivePath, destDir, digest, false, "", nil)
			if !errors.Is(err, ErrUnsafeTarEntry) {
				t.Fatalf("%s: expected ErrUnsafeTarEntry, got %v", tc.name, err)
			}
			if _, statErr := os.Stat(destDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("%s: expected destDir untouched, stat err=%v", tc.name, statErr)
			}
		}
	})
}

func TestInstallerFlockSerializationAndMultiVersionCoexistence(t *testing.T) {
	ctx := context.Background()
	tmpRoot := t.TempDir()
	runtimesRoot := filepath.Join(tmpRoot, "opt", "runtimes")
	lockDir := filepath.Join(tmpRoot, "locks")
	flock := linux.NewFlockManager()
	runner := &spyRunner{runDelay: 35 * time.Millisecond}

	archive20, sha20 := writeTestTarGz(t, []tarEntry{
		{Name: "bin", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "bin/node", Typeflag: tar.TypeReg, Mode: 0o755, Body: []byte("#!/bin/sh\necho v20.18.0\n")},
	})
	archive22, sha22 := writeTestTarGz(t, []tarEntry{
		{Name: "bin", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "bin/node", Typeflag: tar.TypeReg, Mode: 0o755, Body: []byte("#!/bin/sh\necho v22.14.0\n")},
	})
	sigPath := filepath.Join(tmpRoot, "node.asc")
	if err := os.WriteFile(sigPath, []byte("VALID"), 0o644); err != nil {
		t.Fatalf("write sig: %v", err)
	}

	var activeInstalls atomic.Int32
	var maxConcurrentInstalls atomic.Int32
	serializingGPG := &fakeGPGVerifier{
		fn: func(ctx context.Context, payload, sig io.Reader, keyring []byte) error {
			cur := activeInstalls.Add(1)
			for {
				prev := maxConcurrentInstalls.Load()
				if cur <= prev || maxConcurrentInstalls.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer activeInstalls.Add(-1)
			time.Sleep(40 * time.Millisecond)
			return nil
		},
	}

	installer := NewInstaller(InstallerConfig{
		RuntimesRoot: runtimesRoot,
		LockDir:      lockDir,
		Runner:       runner,
		Flock:        flock,
		GPGVerifier:  serializingGPG,
	})

	// 1. Prove external kernel flock on runtime-node.lock blocks InstallTarball until released.
	unlockExternal, err := flock.Lock(ctx, lockDir, "runtime-node.lock")
	if err != nil {
		t.Fatalf("acquire external runtime-node.lock: %v", err)
	}

	done20 := make(chan error, 1)
	go func() {
		_, installErr := installer.InstallTarball(ctx, TarballInstallRequest{
			RuntimeName:    "node",
			Version:        "20.18.0",
			ArchivePath:    archive20,
			ExpectedSHA256: sha20,
			VerifyGPG:      true,
			SigPath:        sigPath,
		})
		done20 <- installErr
	}()

	select {
	case err := <-done20:
		t.Fatalf("InstallTarball completed while external runtime-node.lock was held (err=%v)", err)
	case <-time.After(50 * time.Millisecond):
		// Expected: blocked waiting for flock.
	}

	if err := unlockExternal(); err != nil {
		t.Fatalf("unlock external lock: %v", err)
	}

	// Launch 22.14.0 concurrently while 20.18.0 is running inside the flock critical section.
	done22 := make(chan error, 1)
	go func() {
		_, installErr := installer.InstallTarball(ctx, TarballInstallRequest{
			RuntimeName:    "node",
			Version:        "22.14.0",
			ArchivePath:    archive22,
			ExpectedSHA256: sha22,
			VerifyGPG:      true,
			SigPath:        sigPath,
		})
		done22 <- installErr
	}()

	if err := <-done20; err != nil {
		t.Fatalf("install node 20.18.0 failed: %v", err)
	}
	if err := <-done22; err != nil {
		t.Fatalf("install node 22.14.0 failed: %v", err)
	}

	if got := maxConcurrentInstalls.Load(); got != 1 {
		t.Fatalf("expected concurrent installs on runtime-node.lock to serialize (maxConcurrent=1), got %d", got)
	}

	if _, err := os.Stat(filepath.Join(lockDir, "runtime-node.lock")); err != nil {
		t.Fatalf("expected runtime-node.lock file to exist: %v", err)
	}

	// 2. Verify DetectVersions returns both coexisting versions cleanly.
	versions, err := installer.DetectVersions("node", "bin/node")
	if err != nil {
		t.Fatalf("DetectVersions failed: %v", err)
	}
	if len(versions) != 2 {
		t.Fatalf("expected 2 coexisting node versions, got %d (%+v)", len(versions), versions)
	}
	if versions[0].Version != "20.18.0" || versions[1].Version != "22.14.0" {
		t.Fatalf("unexpected detected versions order/values: %+v", versions)
	}
	for _, v := range versions {
		wantDir := filepath.Join(runtimesRoot, "node", v.Version)
		wantBin := filepath.Join(wantDir, "bin", "node")
		if v.InstallDir != wantDir || v.BinaryPath != wantBin {
			t.Fatalf("unexpected paths for %s: %+v", v.Version, v)
		}
	}

	// 3. Verify InstallPackages serializes on pkg.lock and passes strict argv-only commands.
	ubuntu := OSRelease{ID: "ubuntu", VersionID: "24.04", PrettyName: "Ubuntu 24.04 LTS", Arch: "amd64"}
	var pkgWG sync.WaitGroup
	pkgErrs := make(chan error, 2)
	for _, pkgs := range [][]string{{"php8.3-fpm"}, {"php8.3-cli"}} {
		pkgWG.Add(1)
		go func(p []string) {
			defer pkgWG.Done()
			pkgErrs <- installer.InstallPackages(ctx, ubuntu, p)
		}(pkgs)
	}
	pkgWG.Wait()
	close(pkgErrs)
	for err := range pkgErrs {
		if err != nil {
			t.Fatalf("InstallPackages failed: %v", err)
		}
	}
	if got := runner.maxActive.Load(); got != 1 {
		t.Fatalf("expected InstallPackages to serialize on pkg.lock (maxActive=1), got %d", got)
	}
	if _, err := os.Stat(filepath.Join(lockDir, "pkg.lock")); err != nil {
		t.Fatalf("expected pkg.lock file to exist: %v", err)
	}
	if len(runner.specs) != 2 {
		t.Fatalf("expected 2 package install invocations, got %d", len(runner.specs))
	}
	for _, spec := range runner.specs {
		if spec.Binary != "apt-get" {
			t.Fatalf("expected binary apt-get, got %q", spec.Binary)
		}
		if err := agentexec.ValidateCmdSpec(spec); err != nil {
			t.Fatalf("CmdSpec failed argv-only validation: %v", err)
		}
	}

	// Verify Rocky Linux 9 uses dnf and unsafe package names are rejected before invoking runner.
	rocky := OSRelease{ID: "rocky", VersionID: "9.4", PrettyName: "Rocky Linux 9.4", Arch: "amd64"}
	if err := installer.InstallPackages(ctx, rocky, []string{"php-fpm"}); err != nil {
		t.Fatalf("InstallPackages(rocky) failed: %v", err)
	}
	if err := installer.InstallPackages(ctx, rocky, []string{"php-fpm;rm -rf /"}); !errors.Is(err, ErrInvalidPackageName) {
		t.Fatalf("expected ErrInvalidPackageName for shell injection, got %v", err)
	}
	if len(runner.specs) != 3 || runner.specs[2].Binary != "dnf" {
		t.Fatalf("expected 3rd invocation to be dnf and rejected pkg not executed, got %+v", runner.specs)
	}
}
