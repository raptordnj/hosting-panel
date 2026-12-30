package files

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type chownRecord struct {
	path string
	uid  int
	gid  int
}

type testEnv struct {
	baseDir    string
	outsideDir string
	app1Dir    string
	app2Dir    string
	jail1      Jail
	jail2      Jail
	mgr        *Manager
	mu         sync.Mutex
	chowns     []chownRecord
	clock      time.Time
}

func newTestEnv(t *testing.T, opts ...func(*Config)) *testEnv {
	t.Helper()
	root := t.TempDir()
	baseDir := filepath.Join(root, "apps")
	outsideDir := filepath.Join(root, "outside")
	app1Dir := filepath.Join(baseDir, "app_alpha")
	app2Dir := filepath.Join(baseDir, "app_alpha10") // intentional prefix-collision neighbor!

	for _, d := range []string{baseDir, outsideDir, app1Dir, app2Dir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	env := &testEnv{
		baseDir:    baseDir,
		outsideDir: outsideDir,
		app1Dir:    app1Dir,
		app2Dir:    app2Dir,
		jail1: Jail{
			AppID: "app_alpha",
			UID:   10001,
			GID:   10001,
		},
		jail2: Jail{
			AppID: "app_alpha10",
			UID:   10002,
			GID:   10002,
		},
		clock: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC),
	}

	cfg := Config{
		BaseDir: baseDir,
		Chown: func(path string, uid, gid int) error {
			env.mu.Lock()
			env.chowns = append(env.chowns, chownRecord{path: path, uid: uid, gid: gid})
			env.mu.Unlock()
			return nil
		},
		Now: func() time.Time {
			env.mu.Lock()
			defer env.mu.Unlock()
			return env.clock
		},
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	env.mgr = NewManager(cfg)
	return env
}

func (e *testEnv) resetChowns() {
	e.mu.Lock()
	e.chowns = nil
	e.mu.Unlock()
}

func (e *testEnv) getChowns() []chownRecord {
	e.mu.Lock()
	defer e.mu.Unlock()
	cp := make([]chownRecord, len(e.chowns))
	copy(cp, e.chowns)
	return cp
}

func mustWriteHostFile(t *testing.T, p string, data []byte, mode fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatalf("mkdir parent %s: %v", p, err)
	}
	if err := os.WriteFile(p, data, mode); err != nil {
		t.Fatalf("write host file %s: %v", p, err)
	}
}

func TestTraversalAndForbiddenPathsRejected(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	mustWriteHostFile(t, filepath.Join(env.app2Dir, "tenant2.env"), []byte("SECRET=tenant2"), 0o640)
	mustWriteHostFile(t, filepath.Join(env.outsideDir, "host.txt"), []byte("HOST_DATA"), 0o640)

	escapePaths := []string{
		"..",
		"../app_alpha10/tenant2.env",
		"sub/../../app_alpha10/tenant2.env",
		"a/../b",
		`..\app_alpha10\tenant2.env`,
		"/etc/platform/secrets",
		"/etc/platform/secrets/app_alpha.env",
		"etc/platform/secrets/app_alpha.env",
		"/etc/platform//secrets/app_alpha.env",
		"nested/etc/platform/secrets/foo.env",
	}

	for _, bad := range escapePaths {
		if _, err := env.mgr.ListDirectory(ctx, env.jail1, bad, true); !errors.Is(err, ErrPathEscape) {
			t.Errorf("ListDirectory(%q): got err=%v, want ErrPathEscape", bad, err)
		}
		if _, err := env.mgr.StatEntry(ctx, env.jail1, bad); !errors.Is(err, ErrPathEscape) {
			t.Errorf("StatEntry(%q): got err=%v, want ErrPathEscape", bad, err)
		}
		if _, err := env.mgr.ReadFile(ctx, env.jail1, bad, 0); !errors.Is(err, ErrPathEscape) {
			t.Errorf("ReadFile(%q): got err=%v, want ErrPathEscape", bad, err)
		}
		if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, bad, []byte("x"), false, 0); !errors.Is(err, ErrPathEscape) {
			t.Errorf("WriteFileAtomic(%q): got err=%v, want ErrPathEscape", bad, err)
		}
		if _, err := env.mgr.CreateEntry(ctx, env.jail1, bad, false, 0); !errors.Is(err, ErrPathEscape) {
			t.Errorf("CreateEntry(%q): got err=%v, want ErrPathEscape", bad, err)
		}
		if _, err := env.mgr.DeleteEntries(ctx, env.jail1, []string{bad}, true); !errors.Is(err, ErrPathEscape) {
			t.Errorf("DeleteEntries(%q): got err=%v, want ErrPathEscape", bad, err)
		}
		if _, err := env.mgr.ChmodEntries(ctx, env.jail1, []string{bad}, 0o640, false); !errors.Is(err, ErrPathEscape) {
			t.Errorf("ChmodEntries(%q): got err=%v, want ErrPathEscape", bad, err)
		}
		if _, err := env.mgr.SearchFiles(ctx, env.jail1, bad, "secret", true, 10); !errors.Is(err, ErrPathEscape) {
			t.Errorf("SearchFiles(%q): got err=%v, want ErrPathEscape", bad, err)
		}
	}

	invalidPaths := []string{
		"foo\x00bar.txt",
		"foo\nbar.txt",
		"foo\rbar.txt",
		"foo\x1fbar.txt",
		"foo\x7fbar.txt",
		`foo\bar.txt`,
	}
	for _, bad := range invalidPaths {
		if _, err := env.mgr.ReadFile(ctx, env.jail1, bad, 0); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("ReadFile(%q): got err=%v, want ErrInvalidPath", bad, err)
		}
		if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, bad, []byte("x"), false, 0); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("WriteFileAtomic(%q): got err=%v, want ErrInvalidPath", bad, err)
		}
	}

	// BaseDir pointing to /etc/platform/secrets must also fail closed.
	secretsJail := Jail{AppID: "app_alpha", BaseDir: "/etc/platform/secrets"}
	if _, err := env.mgr.ListDirectory(ctx, secretsJail, "", true); !errors.Is(err, ErrPathEscape) {
		t.Errorf("BaseDir=/etc/platform/secrets: got %v, want ErrPathEscape", err)
	}

	// Invalid AppIDs must fail closed.
	for _, badApp := range []string{"", ".", "..", "../outside", "app/evil", "UPPER", "a", "app.dot", "app\x00id"} {
		if _, err := env.mgr.ListDirectory(ctx, Jail{AppID: badApp}, "", true); !errors.Is(err, ErrInvalidAppID) {
			t.Errorf("AppID=%q: got %v, want ErrInvalidAppID", badApp, err)
		}
	}
}

func TestSymlinkEscapeBlockedBothOpenat2AndFallback(t *testing.T) {
	modes := []struct {
		name           string
		disableOpenat2 bool
	}{
		{name: "openat2", disableOpenat2: false},
		{name: "fallback_openat_nofollow", disableOpenat2: true},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			env := newTestEnv(t, func(c *Config) {
				c.DisableOpenat2 = tc.disableOpenat2
			})

			hostSecretPath := filepath.Join(env.outsideDir, "shadow_sim")
			mustWriteHostFile(t, hostSecretPath, []byte("root:TOP_SECRET"), 0o640)

			otherAppFile := filepath.Join(env.app2Dir, "db_pass.txt")
			mustWriteHostFile(t, otherAppFile, []byte("OTHER_TENANT_DB_PASS"), 0o640)

			// Plant malicious symlinks inside app1Dir.
			fileEscapeLink := filepath.Join(env.app1Dir, "escape_host")
			crossTenantLink := filepath.Join(env.app1Dir, "escape_tenant2")
			dirEscapeLink := filepath.Join(env.app1Dir, "escape_dir")
			danglingEscapeLink := filepath.Join(env.app1Dir, "dangling_out")
			danglingTarget := filepath.Join(env.outsideDir, "should_never_exist.txt")

			if err := os.Symlink(hostSecretPath, fileEscapeLink); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(otherAppFile, crossTenantLink); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(env.outsideDir, dirEscapeLink); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(danglingTarget, danglingEscapeLink); err != nil {
				t.Fatal(err)
			}

			// Plant a safe internal file + safe internal symlink.
			mustWriteHostFile(t, filepath.Join(env.app1Dir, "safe.txt"), []byte("hello"), 0o640)
			if err := os.Symlink("safe.txt", filepath.Join(env.app1Dir, "internal_link")); err != nil {
				t.Fatal(err)
			}

			// 1. ReadFile & OpenReadStream on file symlink & dir symlink & cross-tenant symlink.
			for _, rel := range []string{"escape_host", "escape_tenant2", "escape_dir/shadow_sim", "dangling_out"} {
				if _, err := env.mgr.ReadFile(ctx, env.jail1, rel, 0); !errors.Is(err, ErrPathEscape) {
					t.Errorf("ReadFile(%q): got %v, want ErrPathEscape", rel, err)
				}
				if rc, _, err := env.mgr.OpenReadStream(ctx, env.jail1, rel, 0); !errors.Is(err, ErrPathEscape) {
					if rc != nil {
						_ = rc.Close()
					}
					t.Errorf("OpenReadStream(%q): got %v, want ErrPathEscape", rel, err)
				}
			}

			// 2. StatEntry on escaping symlinks MUST return ErrPathEscape; internal symlink succeeds with IsSymlink=true.
			for _, rel := range []string{"escape_host", "escape_tenant2", "escape_dir", "escape_dir/shadow_sim", "dangling_out"} {
				if _, err := env.mgr.StatEntry(ctx, env.jail1, rel); !errors.Is(err, ErrPathEscape) {
					t.Errorf("StatEntry(%q): got %v, want ErrPathEscape", rel, err)
				}
			}
			internalStat, err := env.mgr.StatEntry(ctx, env.jail1, "internal_link")
			if err != nil {
				t.Fatalf("StatEntry(internal_link) failed: %v", err)
			}
			if !internalStat.IsSymlink || internalStat.LinkTarget != "safe.txt" {
				t.Errorf("StatEntry(internal_link) = %+v, want IsSymlink=true LinkTarget=safe.txt", internalStat)
			}

			// 3. ListDirectory on dir symlink MUST fail closed; ListDirectory on root safely shows symlinks without following.
			if _, err := env.mgr.ListDirectory(ctx, env.jail1, "escape_dir", true); !errors.Is(err, ErrPathEscape) {
				t.Errorf("ListDirectory(escape_dir): got %v, want ErrPathEscape", err)
			}
			rootEntries, err := env.mgr.ListDirectory(ctx, env.jail1, "", true)
			if err != nil {
				t.Fatalf("ListDirectory(root) failed: %v", err)
			}
			foundSym := false
			for _, e := range rootEntries {
				if e.Name == "escape_host" {
					foundSym = true
					if !e.IsSymlink || e.IsDir || e.Writable || e.MimeType != "inode/symlink" {
						t.Errorf("unexpected symlink listing entry: %+v", e)
					}
				}
			}
			if !foundSym {
				t.Error("expected escape_host symlink entry in ListDirectory")
			}

			// 4. WriteFileAtomic & CreateEntry through/over symlinks MUST fail closed and never touch host files.
			for _, rel := range []string{"escape_host", "escape_dir/pwned.txt", "dangling_out"} {
				if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, rel, []byte("PWNED"), true, 0o640); !errors.Is(err, ErrPathEscape) {
					t.Errorf("WriteFileAtomic(%q): got %v, want ErrPathEscape", rel, err)
				}
			}
			for _, isDir := range []bool{false, true} {
				if _, err := env.mgr.CreateEntry(ctx, env.jail1, "escape_dir/created", isDir, 0); !errors.Is(err, ErrPathEscape) {
					t.Errorf("CreateEntry(escape_dir/created, isDir=%v): got %v, want ErrPathEscape", isDir, err)
				}
			}
			if _, err := os.Stat(danglingTarget); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("dangling symlink target %s should never have been created", danglingTarget)
			}
			hostBytes, _ := os.ReadFile(hostSecretPath)
			if string(hostBytes) != "root:TOP_SECRET" {
				t.Errorf("host secret was modified: %q", string(hostBytes))
			}

			// 5. ChmodEntries on symlink & through symlink dir MUST fail closed.
			for _, rel := range []string{"escape_host", "escape_dir/shadow_sim"} {
				if _, err := env.mgr.ChmodEntries(ctx, env.jail1, []string{rel}, 0o600, false); !errors.Is(err, ErrPathEscape) {
					t.Errorf("ChmodEntries(%q): got %v, want ErrPathEscape", rel, err)
				}
			}

			// 6. CopyEntry on escaping symlink & directory containing escaping symlink MUST fail closed.
			if err := env.mgr.CopyEntry(ctx, env.jail1, "escape_host", "copied_host"); !errors.Is(err, ErrPathEscape) {
				t.Errorf("CopyEntry(escape_host): got %v, want ErrPathEscape", err)
			}
			nestedDir := filepath.Join(env.app1Dir, "nested_trap")
			if err := os.MkdirAll(nestedDir, 0o750); err != nil {
				t.Fatal(err)
			}
			mustWriteHostFile(t, filepath.Join(nestedDir, "ok.txt"), []byte("ok"), 0o640)
			if err := os.Symlink(hostSecretPath, filepath.Join(nestedDir, "trap_link")); err != nil {
				t.Fatal(err)
			}
			if err := env.mgr.CopyEntry(ctx, env.jail1, "nested_trap", "copied_trap"); !errors.Is(err, ErrPathEscape) {
				t.Errorf("CopyEntry(nested_trap): got %v, want ErrPathEscape", err)
			}
			// Partial destination must be cleaned up!
			if _, err := os.Stat(filepath.Join(env.app1Dir, "copied_trap")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("expected failed CopyEntry to clean up copied_trap")
			}

			// 7. DeleteEntries through escaping dir symlink MUST fail closed and leave host file intact!
			if _, err := env.mgr.DeleteEntries(ctx, env.jail1, []string{"escape_dir/shadow_sim"}, true); !errors.Is(err, ErrPathEscape) {
				t.Errorf("DeleteEntries(escape_dir/shadow_sim): got %v, want ErrPathEscape", err)
			}
			if _, err := os.Stat(hostSecretPath); err != nil {
				t.Fatalf("host secret deleted via symlink traversal: %v", err)
			}

			// 8. CompressEntries containing escaping symlink MUST fail closed.
			if _, err := env.mgr.CompressEntries(ctx, env.jail1, []string{"nested_trap"}, "leak.zip", ArchiveFormatZip); !errors.Is(err, ErrPathEscape) {
				t.Errorf("CompressEntries(nested_trap): got %v, want ErrPathEscape", err)
			}

			// 9. SearchFiles on dir symlink MUST fail closed; SearchFiles on root skips symlinks and never leaks TOP_SECRET.
			if _, err := env.mgr.SearchFiles(ctx, env.jail1, "escape_dir", "TOP_SECRET", true, 10); !errors.Is(err, ErrPathEscape) {
				t.Errorf("SearchFiles(escape_dir): got %v, want ErrPathEscape", err)
			}
			searchRes, err := env.mgr.SearchFiles(ctx, env.jail1, "", "TOP_SECRET", true, 50)
			if err != nil {
				t.Fatalf("SearchFiles(root): %v", err)
			}
			if len(searchRes.Matches) != 0 {
				t.Errorf("SearchFiles leaked host secret via symlink: %+v", searchRes.Matches)
			}

			// 10. Jail root itself replaced by a symlink pointing outside baseDir MUST fail closed.
			symlinkApp := filepath.Join(env.baseDir, "app_symlinked")
			if err := os.Symlink(env.outsideDir, symlinkApp); err != nil {
				t.Fatal(err)
			}
			if _, err := env.mgr.ListDirectory(ctx, Jail{AppID: "app_symlinked"}, "", true); !errors.Is(err, ErrPathEscape) {
				t.Errorf("symlinked app jail root: got %v, want ErrPathEscape", err)
			}

			// 11. Deleting the symlink itself permanently unlinks ONLY the symlink, never the target!
			if _, err := env.mgr.DeleteEntries(ctx, env.jail1, []string{"escape_host"}, true); err != nil {
				t.Fatalf("DeleteEntries(escape_host) failed: %v", err)
			}
			if _, err := os.Stat(hostSecretPath); err != nil {
				t.Fatalf("deleting symlink removed host target: %v", err)
			}
		})
	}
}

func TestChmodSetuidSetgidStickyRejectedFailClosed(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "script.sh", []byte("#!/bin/sh\necho hi\n"), false, 0o640); err != nil {
		t.Fatal(err)
	}

	forbiddenModes := []fs.FileMode{
		0o4755,
		0o2755,
		0o1777,
		0o6755,
		0o7777,
		0o4000,
		0o2000,
		0o1000,
		os.ModeSetuid | 0o755,
		os.ModeSetgid | 0o750,
		os.ModeSticky | 0o755,
		os.ModeDir | 0o750,
	}

	for _, badMode := range forbiddenModes {
		if _, err := env.mgr.ChmodEntries(ctx, env.jail1, []string{"script.sh"}, badMode, false); !errors.Is(err, ErrForbiddenMode) {
			t.Errorf("ChmodEntries(mode=%#o): got %v, want ErrForbiddenMode", uint32(badMode), err)
		}
		if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "other.sh", []byte("x"), false, badMode); !errors.Is(err, ErrForbiddenMode) {
			t.Errorf("WriteFileAtomic(mode=%#o): got %v, want ErrForbiddenMode", uint32(badMode), err)
		}
		if _, err := env.mgr.CreateEntry(ctx, env.jail1, "badfile", false, badMode); !errors.Is(err, ErrForbiddenMode) {
			t.Errorf("CreateEntry(mode=%#o): got %v, want ErrForbiddenMode", uint32(badMode), err)
		}
	}

	// Verify script.sh retained its original 0640 mode.
	st, err := env.mgr.StatEntry(ctx, env.jail1, "script.sh")
	if err != nil {
		t.Fatal(err)
	}
	if st.ModeOctal != "0640" {
		t.Errorf("expected script.sh mode 0640, got %s", st.ModeOctal)
	}

	// Valid recursive chmod on nested directory (with an internal symlink safely skipped).
	if _, err := env.mgr.CreateEntry(ctx, env.jail1, "tree/sub", true, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "tree/a.txt", []byte("a"), false, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "tree/sub/b.txt", []byte("b"), false, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.txt", filepath.Join(env.app1Dir, "tree/link_a")); err != nil {
		t.Fatal(err)
	}

	res, err := env.mgr.ChmodEntries(ctx, env.jail1, []string{"tree"}, 0o755, true)
	if err != nil {
		t.Fatalf("ChmodEntries recursive failed: %v", err)
	}
	if res.ModeOctal != "0755" || res.UpdatedCount != 4 {
		t.Errorf("ChmodEntries recursive = %+v, want ModeOctal=0755 UpdatedCount=4", res)
	}
	stB, err := env.mgr.StatEntry(ctx, env.jail1, "tree/sub/b.txt")
	if err != nil {
		t.Fatal(err)
	}
	if stB.ModeOctal != "0755" {
		t.Errorf("expected tree/sub/b.txt mode 0755, got %s", stB.ModeOctal)
	}
}

func TestWriteFileAtomicBackupOwnershipAndLimits(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, func(c *Config) {
		c.MaxInlineBytes = 1024 // 1 KiB inline cap for test
		c.MaxStreamBytes = 4096 // 4 KiB stream cap for test
		c.MaxHashBytes = 2048   // 2 KiB hash cap for test
	})

	// 1. Initial write with default mode 0640 and ownership enforcement.
	env.resetChowns()
	w1, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "config.json", []byte(`{"v":1}`), true, 0)
	if err != nil {
		t.Fatalf("WriteFileAtomic initial: %v", err)
	}
	if w1.ModeOctal != "0640" || w1.BackupRelPath != "" {
		t.Errorf("unexpected initial write result: %+v", w1)
	}
	wantSum := sha256.Sum256([]byte(`{"v":1}`))
	if w1.SHA256 != hex.EncodeToString(wantSum[:]) {
		t.Errorf("SHA256 mismatch: got %s", w1.SHA256)
	}
	if chowns := env.getChowns(); len(chowns) == 0 || chowns[0].uid != 10001 || chowns[0].gid != 10001 {
		t.Errorf("expected ChownFunc called with 10001:10001, got %+v", chowns)
	}

	// 2. Overwrite with createBackup=true creates .bak.<timestamp> with previous content.
	env.resetChowns()
	w2, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "config.json", []byte(`{"v":2}`), true, 0o600)
	if err != nil {
		t.Fatalf("WriteFileAtomic overwrite: %v", err)
	}
	if !strings.HasPrefix(w2.BackupRelPath, "config.json.bak.20261230T120000Z") {
		t.Errorf("unexpected backup rel path: %q", w2.BackupRelPath)
	}
	if w2.ModeOctal != "0600" {
		t.Errorf("expected mode 0600, got %s", w2.ModeOctal)
	}
	bakRead, err := env.mgr.ReadFile(ctx, env.jail1, w2.BackupRelPath, 0)
	if err != nil {
		t.Fatalf("read backup file: %v", err)
	}
	if string(bakRead.Content) != `{"v":1}` {
		t.Errorf("backup content = %q, want %q", string(bakRead.Content), `{"v":1}`)
	}
	curRead, err := env.mgr.ReadFile(ctx, env.jail1, "config.json", 0)
	if err != nil {
		t.Fatalf("read updated file: %v", err)
	}
	if string(curRead.Content) != `{"v":2}` {
		t.Errorf("updated content = %q, want %q", string(curRead.Content), `{"v":2}`)
	}

	// 3. Second backup in the same second gets unique suffix without clobbering first backup.
	w3, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "config.json", []byte(`{"v":3}`), true, 0o640)
	if err != nil {
		t.Fatalf("WriteFileAtomic second backup: %v", err)
	}
	if w3.BackupRelPath == "" || w3.BackupRelPath == w2.BackupRelPath {
		t.Errorf("expected distinct second backup path, got %q vs %q", w3.BackupRelPath, w2.BackupRelPath)
	}

	// Verify zero leftover .hp-atomic-* temp files.
	entries, err := env.mgr.ListDirectory(ctx, env.jail1, "", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name, ".hp-") {
			t.Errorf("leftover temp file found: %s", e.Name)
		}
	}

	// 4. Inline size limit enforcement (1024 bytes).
	tooBigInline := bytes.Repeat([]byte("A"), 1025)
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "big.txt", tooBigInline, false, 0); !errors.Is(err, ErrFileTooLarge) {
		t.Errorf("WriteFileAtomic(>MaxInlineBytes): got %v, want ErrFileTooLarge", err)
	}

	// 5. Streaming write & read handle >MaxInlineBytes up to MaxStreamBytes (4096 bytes), reject >MaxStreamBytes.
	streamPayload := bytes.Repeat([]byte("B"), 3000)
	sw, err := env.mgr.WriteFileStreamAtomic(ctx, env.jail1, "stream.bin", bytes.NewReader(streamPayload), 0, false, 0o640)
	if err != nil {
		t.Fatalf("WriteFileStreamAtomic(3000B): %v", err)
	}
	if sw.Size != 3000 {
		t.Errorf("stream write size = %d, want 3000", sw.Size)
	}
	// Inline ReadFile on 3000B file (>1024 inline limit) MUST reject with ErrFileTooLarge.
	if _, err := env.mgr.ReadFile(ctx, env.jail1, "stream.bin", 0); !errors.Is(err, ErrFileTooLarge) {
		t.Errorf("ReadFile(3000B > 1024 limit): got %v, want ErrFileTooLarge", err)
	}
	// OpenReadStream succeeds for 3000B.
	rc, st, err := env.mgr.OpenReadStream(ctx, env.jail1, "stream.bin", 0)
	if err != nil {
		t.Fatalf("OpenReadStream(3000B): %v", err)
	}
	gotStream, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll stream: %v", err)
	}
	if !bytes.Equal(gotStream, streamPayload) || st.Size != 3000 {
		t.Errorf("stream read mismatch: len=%d stat.Size=%d", len(gotStream), st.Size)
	}
	// StatEntry omits SHA-256 when file > MaxHashBytes (2048B), computes it when <= 2048B.
	bigStat, err := env.mgr.StatEntry(ctx, env.jail1, "stream.bin")
	if err != nil {
		t.Fatal(err)
	}
	if bigStat.SHA256 != "" {
		t.Errorf("expected empty SHA256 for file > MaxHashBytes, got %q", bigStat.SHA256)
	}
	smallStat, err := env.mgr.StatEntry(ctx, env.jail1, "config.json")
	if err != nil {
		t.Fatal(err)
	}
	if smallStat.SHA256 == "" {
		t.Error("expected SHA256 populated for small file")
	}

	// Stream upload exceeding MaxStreamBytes (4096) fails closed.
	tooBigStream := bytes.Repeat([]byte("C"), 4097)
	if _, err := env.mgr.WriteFileStreamAtomic(ctx, env.jail1, "huge.bin", bytes.NewReader(tooBigStream), 0, false, 0); !errors.Is(err, ErrFileTooLarge) {
		t.Errorf("WriteFileStreamAtomic(4097B > 4096): got %v, want ErrFileTooLarge", err)
	}
}

func TestCreateMoveCopyAndListDirectory(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	// Create nested directory & files + hidden file.
	dirStat, err := env.mgr.CreateEntry(ctx, env.jail1, "src/components", true, 0)
	if err != nil {
		t.Fatalf("CreateEntry dir: %v", err)
	}
	if !dirStat.IsDir || dirStat.ModeOctal != "0750" {
		t.Errorf("unexpected dir stat: %+v", dirStat)
	}
	if _, err := env.mgr.CreateEntry(ctx, env.jail1, "src/components/App.tsx", false, 0); err != nil {
		t.Fatalf("CreateEntry file: %v", err)
	}
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "src/components/App.tsx", []byte("export const App = () => null;\n"), false, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, ".env.local", []byte("FOO=bar\n"), false, 0o640); err != nil {
		t.Fatal(err)
	}
	// Internal symlink inside src/components to verify recursive copy preserves safe internal symlinks.
	if err := os.Symlink("App.tsx", filepath.Join(env.app1Dir, "src/components/Index.tsx")); err != nil {
		t.Fatal(err)
	}

	// ListDirectory with showHidden=false hides .env.local; showHidden=true shows it.
	noHidden, err := env.mgr.ListDirectory(ctx, env.jail1, "/", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(noHidden) != 1 || noHidden[0].Name != "src" || !noHidden[0].IsDir {
		t.Errorf("ListDirectory(showHidden=false) = %+v", noHidden)
	}
	withHidden, err := env.mgr.ListDirectory(ctx, env.jail1, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(withHidden) != 2 || withHidden[0].Name != "src" || withHidden[1].Name != ".env.local" {
		t.Errorf("ListDirectory(showHidden=true) = %+v", withHidden)
	}

	// Recursive CopyEntry preserves tree + internal symlink + enforces ownership.
	env.resetChowns()
	if err := env.mgr.CopyEntry(ctx, env.jail1, "src", "src_copy"); err != nil {
		t.Fatalf("CopyEntry(src -> src_copy): %v", err)
	}
	if len(env.getChowns()) < 3 {
		t.Errorf("expected chown calls during recursive CopyEntry, got %d", len(env.getChowns()))
	}
	cpRead, err := env.mgr.ReadFile(ctx, env.jail1, "src_copy/components/App.tsx", 0)
	if err != nil || string(cpRead.Content) != "export const App = () => null;\n" {
		t.Errorf("copied file mismatch: err=%v res=%+v", err, cpRead)
	}
	cpLinkStat, err := env.mgr.StatEntry(ctx, env.jail1, "src_copy/components/Index.tsx")
	if err != nil || !cpLinkStat.IsSymlink {
		t.Errorf("expected copied internal symlink, got err=%v stat=%+v", err, cpLinkStat)
	}
	// Copying into itself or existing destination must fail.
	if err := env.mgr.CopyEntry(ctx, env.jail1, "src", "src/sub"); !errors.Is(err, ErrInvalidPath) {
		t.Errorf("CopyEntry into self: got %v, want ErrInvalidPath", err)
	}
	if err := env.mgr.CopyEntry(ctx, env.jail1, "src", "src_copy"); !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("CopyEntry over existing: got %v, want ErrAlreadyExists", err)
	}

	// MoveEntry renames/moves cleanly and rejects collision / move into self.
	if err := env.mgr.MoveEntry(ctx, env.jail1, "src_copy", "src_moved"); err != nil {
		t.Fatalf("MoveEntry: %v", err)
	}
	if _, err := env.mgr.StatEntry(ctx, env.jail1, "src_copy"); !errors.Is(err, ErrNotFound) {
		t.Errorf("expected src_copy gone after move, got %v", err)
	}
	if _, err := env.mgr.StatEntry(ctx, env.jail1, "src_moved/components/App.tsx"); err != nil {
		t.Errorf("expected src_moved/components/App.tsx present: %v", err)
	}
	if err := env.mgr.MoveEntry(ctx, env.jail1, "src_moved", "src_moved/nested"); !errors.Is(err, ErrInvalidPath) {
		t.Errorf("MoveEntry into self: got %v, want ErrInvalidPath", err)
	}
}

func TestTrashRestoreAndEmptyTrash(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	if _, err := env.mgr.CreateEntry(ctx, env.jail1, "docs/guides", true, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "docs/guides/readme.md", []byte("# Guide\n"), false, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "temp.log", []byte("line1\n"), false, 0o640); err != nil {
		t.Fatal(err)
	}

	// Move to trash (permanent=false).
	delRes, err := env.mgr.DeleteEntries(ctx, env.jail1, []string{"docs/guides/readme.md", "temp.log"}, false)
	if err != nil {
		t.Fatalf("DeleteEntries(permanent=false): %v", err)
	}
	if len(delRes.Trashed) != 2 {
		t.Fatalf("expected 2 trashed items, got %d", len(delRes.Trashed))
	}
	readmeTrashID := delRes.Trashed[0].ID
	if !strings.HasSuffix(readmeTrashID, "_readme.md") {
		t.Errorf("expected trash ID format <ts>_<name>, got %q", readmeTrashID)
	}

	// Verify metadata JSON file exists in .trash/.
	metaPath := filepath.Join(env.app1Dir, TrashDirName, readmeTrashID+".meta.json")
	if _, err := os.Stat(metaPath); err != nil {
		t.Fatalf("expected trash metadata JSON at %s: %v", metaPath, err)
	}

	// ListTrash returns both items.
	trashList, err := env.mgr.ListTrash(ctx, env.jail1)
	if err != nil || len(trashList) != 2 {
		t.Fatalf("ListTrash: err=%v len=%d", err, len(trashList))
	}

	// Delete the original parent directory `docs` permanently, then RestoreFromTrash MUST recreate parent and restore file!
	if _, err := env.mgr.DeleteEntries(ctx, env.jail1, []string{"docs"}, true); err != nil {
		t.Fatalf("DeleteEntries(docs, permanent=true): %v", err)
	}
	restoredPath, err := env.mgr.RestoreFromTrash(ctx, env.jail1, readmeTrashID)
	if err != nil {
		t.Fatalf("RestoreFromTrash: %v", err)
	}
	if restoredPath != "docs/guides/readme.md" {
		t.Errorf("restored path = %q, want docs/guides/readme.md", restoredPath)
	}
	readBack, err := env.mgr.ReadFile(ctx, env.jail1, "docs/guides/readme.md", 0)
	if err != nil || string(readBack.Content) != "# Guide\n" {
		t.Errorf("restored file content mismatch: err=%v res=%+v", err, readBack)
	}

	// Tampered trash metadata trying to restore outside jail MUST fail closed with ErrPathEscape!
	tamperedID := "999999_evil.txt"
	mustWriteHostFile(t, filepath.Join(env.app1Dir, TrashDirName, tamperedID), []byte("evil"), 0o640)
	tamperedMeta, _ := json.Marshal(TrashMetadata{
		ID:           tamperedID,
		OriginalPath: "../../outside/pwned.txt",
		Name:         "evil.txt",
		DeletedAt:    env.clock,
	})
	mustWriteHostFile(t, filepath.Join(env.app1Dir, TrashDirName, tamperedID+".meta.json"), tamperedMeta, 0o640)
	if _, err := env.mgr.RestoreFromTrash(ctx, env.jail1, tamperedID); !errors.Is(err, ErrPathEscape) {
		t.Errorf("RestoreFromTrash(tampered traversal meta): got %v, want ErrPathEscape", err)
	}

	// EmptyTrash removes remaining trashed items without following symlinks outside jail.
	hostKeep := filepath.Join(env.outsideDir, "keep_me.txt")
	mustWriteHostFile(t, hostKeep, []byte("KEEP"), 0o640)
	if err := os.Symlink(hostKeep, filepath.Join(env.app1Dir, TrashDirName, "sym_in_trash")); err != nil {
		t.Fatal(err)
	}
	removed, err := env.mgr.EmptyTrash(ctx, env.jail1)
	if err != nil {
		t.Fatalf("EmptyTrash: %v", err)
	}
	if removed < 2 {
		t.Errorf("expected at least 2 removed items from EmptyTrash, got %d", removed)
	}
	if _, err := os.Stat(hostKeep); err != nil {
		t.Fatalf("EmptyTrash followed symlink and deleted host file: %v", err)
	}
	afterEmpty, err := env.mgr.ListTrash(ctx, env.jail1)
	if err != nil || len(afterEmpty) != 0 {
		t.Errorf("expected empty trash after EmptyTrash, got err=%v len=%d", err, len(afterEmpty))
	}
}

func TestCompressAndExtractZipAndTarGzRoundTrip(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	if _, err := env.mgr.CreateEntry(ctx, env.jail1, "site/public", true, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.CreateEntry(ctx, env.jail1, "site/config", true, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "site/public/index.html", []byte("<h1>Hello</h1>"), false, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "site/config/index.html", []byte("<h1>Config</h1>"), false, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "root.txt", []byte("root-data"), false, 0o640); err != nil {
		t.Fatal(err)
	}

	formats := []struct {
		fmt     ArchiveFormat
		archive string
		dstDir  string
	}{
		{fmt: ArchiveFormatZip, archive: "bundle.zip", dstDir: "extracted_zip"},
		{fmt: ArchiveFormatTarGz, archive: "bundle.tar.gz", dstDir: "extracted_targz"},
	}

	for _, tc := range formats {
		t.Run(string(tc.fmt), func(t *testing.T) {
			env.resetChowns()
			compRes, err := env.mgr.CompressEntries(ctx, env.jail1, []string{"site", "root.txt"}, tc.archive, tc.fmt)
			if err != nil {
				t.Fatalf("CompressEntries(%s): %v", tc.fmt, err)
			}
			if compRes.SizeBytes <= 0 || compRes.EntryCount < 5 || compRes.SHA256 == "" {
				t.Errorf("unexpected compress result: %+v", compRes)
			}

			extRes, err := env.mgr.ExtractArchive(ctx, env.jail1, tc.archive, tc.dstDir)
			if err != nil {
				t.Fatalf("ExtractArchive(%s): %v", tc.fmt, err)
			}
			if extRes.ExtractedFiles != 3 || extRes.TotalBytes != int64(len("<h1>Hello</h1>")+len("<h1>Config</h1>")+len("root-data")) {
				t.Errorf("unexpected extract result: %+v", extRes)
			}

			// Verify both identically-named files in different subdirs extracted cleanly without collision.
			pubRead, err := env.mgr.ReadFile(ctx, env.jail1, tc.dstDir+"/site/public/index.html", 0)
			if err != nil || string(pubRead.Content) != "<h1>Hello</h1>" {
				t.Errorf("public/index.html mismatch: err=%v res=%+v", err, pubRead)
			}
			cfgRead, err := env.mgr.ReadFile(ctx, env.jail1, tc.dstDir+"/site/config/index.html", 0)
			if err != nil || string(cfgRead.Content) != "<h1>Config</h1>" {
				t.Errorf("config/index.html mismatch: err=%v res=%+v", err, cfgRead)
			}
			rootRead, err := env.mgr.ReadFile(ctx, env.jail1, tc.dstDir+"/root.txt", 0)
			if err != nil || string(rootRead.Content) != "root-data" {
				t.Errorf("root.txt mismatch: err=%v res=%+v", err, rootRead)
			}
			if len(env.getChowns()) == 0 {
				t.Errorf("expected chown enforcement during compress+extract")
			}
		})
	}
}

func TestExtractArchiveSecurityZipSlipSymlinkHardlinkZipBombAndSetuidStrip(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, func(c *Config) {
		c.MaxArchiveBytes = 64 * 1024 // 64 KiB cap for fast zip-bomb testing
		c.MaxArchiveFiles = 20
	})

	// Helper to write a custom ZIP file directly inside app1Dir.
	writeCustomZip := func(relName string, build func(zw *zip.Writer)) {
		t.Helper()
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		build(zw)
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		mustWriteHostFile(t, filepath.Join(env.app1Dir, relName), buf.Bytes(), 0o640)
	}

	// Helper to write a custom TAR.GZ file directly inside app1Dir.
	writeCustomTarGz := func(relName string, build func(tw *tar.Writer)) {
		t.Helper()
		var buf bytes.Buffer
		gzw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gzw)
		build(tw)
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gzw.Close(); err != nil {
			t.Fatal(err)
		}
		mustWriteHostFile(t, filepath.Join(env.app1Dir, relName), buf.Bytes(), 0o640)
	}

	// 1. Zip-slip traversal in ZIP (../../, absolute /, backslash \, /etc/platform/secrets).
	zipSlipNames := []string{
		"../../outside_pwn.txt",
		"/etc/passwd",
		`..\..\outside_win.txt`,
		"sub/../../../outside_nested.txt",
		"etc/platform/secrets/app.env",
	}
	for i, evilName := range zipSlipNames {
		arch := fmt.Sprintf("slip_%d.zip", i)
		writeCustomZip(arch, func(zw *zip.Writer) {
			w, _ := zw.Create(evilName)
			_, _ = w.Write([]byte("pwned"))
		})
		_, err := env.mgr.ExtractArchive(ctx, env.jail1, arch, "out_zip")
		if !errors.Is(err, ErrPathEscape) || !errors.Is(err, ErrArchiveSlip) {
			t.Errorf("ZIP slip (%q): got %v, want ErrPathEscape + ErrArchiveSlip", evilName, err)
		}
	}

	// 2. Symlink inside ZIP MUST be rejected fail-closed.
	writeCustomZip("sym.zip", func(zw *zip.Writer) {
		hdr := &zip.FileHeader{Name: "evil_sym"}
		hdr.SetMode(os.ModeSymlink | 0o777)
		w, _ := zw.CreateHeader(hdr)
		_, _ = w.Write([]byte("/etc/shadow"))
	})
	if _, err := env.mgr.ExtractArchive(ctx, env.jail1, "sym.zip", "out_zip"); !errors.Is(err, ErrPathEscape) || !errors.Is(err, ErrArchiveSlip) {
		t.Errorf("ZIP symlink: got %v, want ErrPathEscape + ErrArchiveSlip", err)
	}

	// 3. Zip-bomb (decompressed > 64 KiB cap) MUST be rejected with ErrArchiveTooLarge.
	writeCustomZip("bomb.zip", func(zw *zip.Writer) {
		w, _ := zw.Create("zeros.bin")
		_, _ = w.Write(bytes.Repeat([]byte("0"), 128*1024))
	})
	if _, err := env.mgr.ExtractArchive(ctx, env.jail1, "bomb.zip", "out_bomb"); !errors.Is(err, ErrArchiveTooLarge) {
		t.Errorf("ZIP bomb: got %v, want ErrArchiveTooLarge", err)
	}

	// 4. Too many files in ZIP (> 20) MUST be rejected with ErrArchiveTooLarge.
	writeCustomZip("many.zip", func(zw *zip.Writer) {
		for i := 0; i < 25; i++ {
			w, _ := zw.Create(fmt.Sprintf("f_%02d.txt", i))
			_, _ = w.Write([]byte("x"))
		}
	})
	if _, err := env.mgr.ExtractArchive(ctx, env.jail1, "many.zip", "out_many"); !errors.Is(err, ErrArchiveTooLarge) {
		t.Errorf("ZIP too many files: got %v, want ErrArchiveTooLarge", err)
	}

	// 5. Tar.gz zip-slip, symlink, hardlink, and tar.gz bomb MUST ALL be rejected fail-closed!
	writeCustomTarGz("slip.tar.gz", func(tw *tar.Writer) {
		data := []byte("pwned")
		_ = tw.WriteHeader(&tar.Header{Name: "../../outside_tar.txt", Typeflag: tar.TypeReg, Size: int64(len(data)), Mode: 0o644})
		_, _ = tw.Write(data)
	})
	if _, err := env.mgr.ExtractArchive(ctx, env.jail1, "slip.tar.gz", "out_tar"); !errors.Is(err, ErrPathEscape) || !errors.Is(err, ErrArchiveSlip) {
		t.Errorf("TAR slip: got %v, want ErrPathEscape + ErrArchiveSlip", err)
	}

	writeCustomTarGz("sym.tar.gz", func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "link_etc", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow", Mode: 0o777})
	})
	if _, err := env.mgr.ExtractArchive(ctx, env.jail1, "sym.tar.gz", "out_tar"); !errors.Is(err, ErrPathEscape) || !errors.Is(err, ErrArchiveSlip) {
		t.Errorf("TAR symlink: got %v, want ErrPathEscape + ErrArchiveSlip", err)
	}

	writeCustomTarGz("hardlink.tar.gz", func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "hl", Typeflag: tar.TypeLink, Linkname: "/etc/passwd", Mode: 0o644})
	})
	if _, err := env.mgr.ExtractArchive(ctx, env.jail1, "hardlink.tar.gz", "out_tar"); !errors.Is(err, ErrPathEscape) || !errors.Is(err, ErrArchiveSlip) {
		t.Errorf("TAR hardlink: got %v, want ErrPathEscape + ErrArchiveSlip", err)
	}

	writeCustomTarGz("bomb.tar.gz", func(tw *tar.Writer) {
		payload := bytes.Repeat([]byte("Z"), 128*1024)
		_ = tw.WriteHeader(&tar.Header{Name: "huge.bin", Typeflag: tar.TypeReg, Size: int64(len(payload)), Mode: 0o644})
		_, _ = tw.Write(payload)
	})
	if _, err := env.mgr.ExtractArchive(ctx, env.jail1, "bomb.tar.gz", "out_tar_bomb"); !errors.Is(err, ErrArchiveTooLarge) {
		t.Errorf("TAR bomb: got %v, want ErrArchiveTooLarge", err)
	}

	// 6. Setuid/setgid/world-write bits inside an archive MUST be stripped safely on extraction.
	writeCustomTarGz("suid.tar.gz", func(tw *tar.Writer) {
		data := []byte("echo ok")
		_ = tw.WriteHeader(&tar.Header{Name: "bin/tool", Typeflag: tar.TypeReg, Size: int64(len(data)), Mode: 0o4777})
		_, _ = tw.Write(data)
	})
	if _, err := env.mgr.ExtractArchive(ctx, env.jail1, "suid.tar.gz", "out_suid"); err != nil {
		t.Fatalf("ExtractArchive(suid.tar.gz): %v", err)
	}
	fi, err := os.Lstat(filepath.Join(env.app1Dir, "out_suid/bin/tool"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		t.Errorf("extracted archive retained special mode bits: %v", fi.Mode())
	}
	if fi.Mode().Perm()&0o002 != 0 {
		t.Errorf("extracted archive retained world-writable bit: %04o", fi.Mode().Perm())
	}

	// 7. Extracting over a pre-existing symlink inside dstDir MUST fail closed with ErrPathEscape.
	hostFile := filepath.Join(env.outsideDir, "untouched.txt")
	mustWriteHostFile(t, hostFile, []byte("ORIGINAL"), 0o640)
	if err := os.MkdirAll(filepath.Join(env.app1Dir, "pre_sym_dst"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hostFile, filepath.Join(env.app1Dir, "pre_sym_dst/target.txt")); err != nil {
		t.Fatal(err)
	}
	writeCustomZip("overwrite_sym.zip", func(zw *zip.Writer) {
		w, _ := zw.Create("target.txt")
		_, _ = w.Write([]byte("OVERWRITTEN"))
	})
	if _, err := env.mgr.ExtractArchive(ctx, env.jail1, "overwrite_sym.zip", "pre_sym_dst"); !errors.Is(err, ErrPathEscape) {
		t.Errorf("ExtractArchive over existing symlink: got %v, want ErrPathEscape", err)
	}
	afterHost, _ := os.ReadFile(hostFile)
	if string(afterHost) != "ORIGINAL" {
		t.Errorf("host file overwritten through pre-existing symlink: %q", string(afterHost))
	}
}

func TestSearchFilesAndBinaryDetection(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, func(c *Config) {
		c.MaxSearchDepth = 2
		c.MaxSearchFileBytes = 512
	})

	// Binary detection unit checks.
	if IsBinaryContent([]byte("")) {
		t.Error("empty content should not be binary")
	}
	if IsBinaryContent([]byte("Hello world! বাংলা 日本語 🚀\n\t\"json\": true")) {
		t.Error("valid UTF-8 text should not be binary")
	}
	// >8192 bytes UTF-8 with a 3-byte rune straddling byte 8192 boundary.
	utf8Boundary := append(bytes.Repeat([]byte("a"), 8191), []byte("বhello")...)
	if IsBinaryContent(utf8Boundary) {
		t.Error("valid >8KiB UTF-8 content straddling sniff boundary should not be binary")
	}
	if !IsBinaryContent([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00}) {
		t.Error("PNG header must be detected as binary")
	}
	if !IsBinaryContent([]byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00}) {
		t.Error("ELF header must be detected as binary")
	}
	if !IsBinaryContent([]byte{0xff, 0xfe, 0xfd}) {
		t.Error("invalid UTF-8 bytes must be detected as binary")
	}

	// Build test files for SearchFiles and ReadFile binary check.
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "app_config.yaml", []byte("service: billing\nendpoint: https://api.example.com\n"), false, 0o640); err != nil {
		t.Fatal(err)
	}
	pngData := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 'b', 'i', 'l', 'l', 'i', 'n', 'g'}
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "logo.png", pngData, false, 0o640); err != nil {
		t.Fatal(err)
	}
	// Oversized text file (> 512 bytes) skipped by content search.
	oversized := strings.Repeat("x", 600) + "\nbilling\n"
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "oversized.txt", []byte(oversized), false, 0o640); err != nil {
		t.Fatal(err)
	}
	// Deeply nested file beyond MaxSearchDepth=2 (depth 0=root, 1=d1, 2=d2, 3=d3 -> d3/deep.txt at depth 3 skipped).
	if _, err := env.mgr.CreateEntry(ctx, env.jail1, "d1/d2/d3", true, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "d1/d2/shallow.txt", []byte("billing inside depth 2\n"), false, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "d1/d2/d3/too_deep.txt", []byte("billing too deep\n"), false, 0o640); err != nil {
		t.Fatal(err)
	}

	// Verify ReadFile binary detection.
	binRead, err := env.mgr.ReadFile(ctx, env.jail1, "logo.png", 0)
	if err != nil || !binRead.IsBinary {
		t.Errorf("ReadFile(logo.png): err=%v IsBinary=%v, want true", err, binRead.IsBinary)
	}
	txtRead, err := env.mgr.ReadFile(ctx, env.jail1, "app_config.yaml", 0)
	if err != nil || txtRead.IsBinary {
		t.Errorf("ReadFile(app_config.yaml): err=%v IsBinary=%v, want false", err, txtRead.IsBinary)
	}

	// Search content for "billing": should match app_config.yaml and d1/d2/shallow.txt,
	// skipping logo.png (binary), oversized.txt (>512B), and d1/d2/d3/too_deep.txt (>MaxSearchDepth).
	res, err := env.mgr.SearchFiles(ctx, env.jail1, "", "BILLING", true, 20)
	if err != nil {
		t.Fatalf("SearchFiles: %v", err)
	}
	if len(res.Matches) != 2 {
		t.Fatalf("expected 2 content matches, got %d: %+v", len(res.Matches), res.Matches)
	}
	if res.Matches[0].RelPath != "app_config.yaml" || res.Matches[0].LineNumber != 1 || res.Matches[0].MatchType != "content" {
		t.Errorf("unexpected first match: %+v", res.Matches[0])
	}
	if res.Matches[1].RelPath != "d1/d2/shallow.txt" || res.Matches[1].LineNumber != 1 {
		t.Errorf("unexpected second match: %+v", res.Matches[1])
	}

	// Test maxResults truncation.
	truncRes, err := env.mgr.SearchFiles(ctx, env.jail1, "", "billing", true, 1)
	if err != nil {
		t.Fatalf("SearchFiles(maxResults=1): %v", err)
	}
	if len(truncRes.Matches) != 1 || !truncRes.Truncated {
		t.Errorf("expected 1 match + Truncated=true, got %+v", truncRes)
	}

	// Filename-only search.
	nameRes, err := env.mgr.SearchFiles(ctx, env.jail1, "", "config", false, 10)
	if err != nil {
		t.Fatalf("SearchFiles(name only): %v", err)
	}
	if len(nameRes.Matches) != 1 || nameRes.Matches[0].MatchType != "name" || nameRes.Matches[0].RelPath != "app_config.yaml" {
		t.Errorf("unexpected filename search result: %+v", nameRes)
	}
}

func TestConcurrentAtomicWritesAndReadsRaceFree(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "shared.txt", []byte("init"), false, 0o640); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 64)

	for i := 0; i < 8; i++ {
		workerID := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				payload := fmt.Sprintf("worker-%d-iter-%d", workerID, j)
				if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "shared.txt", []byte(payload), false, 0o640); err != nil {
					errCh <- err
					return
				}
				r, err := env.mgr.ReadFile(ctx, env.jail1, "shared.txt", 0)
				if err != nil {
					errCh <- err
					return
				}
				if !strings.HasPrefix(string(r.Content), "worker-") && string(r.Content) != "init" {
					errCh <- fmt.Errorf("torn read detected: %q", string(r.Content))
					return
				}
			}
		}()
	}

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if _, err := env.mgr.ListDirectory(ctx, env.jail1, "", false); err != nil {
					errCh <- err
					return
				}
				if _, err := env.mgr.StatEntry(ctx, env.jail1, "shared.txt"); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent error: %v", err)
	}
}

func TestChainedDanglingSymlinksLoopsAndContextCancel(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	// 1. Chained dangling symlink: chain_a -> chain_b -> /outside/nonexistent.
	if err := os.Symlink(filepath.Join(env.outsideDir, "never_exists"), filepath.Join(env.app1Dir, "chain_b")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("chain_b", filepath.Join(env.app1Dir, "chain_a")); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.StatEntry(ctx, env.jail1, "chain_a"); !errors.Is(err, ErrPathEscape) {
		t.Errorf("StatEntry(chained dangling symlink): got %v, want ErrPathEscape", err)
	}
	if err := env.mgr.CopyEntry(ctx, env.jail1, "chain_a", "copied_chain"); !errors.Is(err, ErrPathEscape) {
		t.Errorf("CopyEntry(chained dangling symlink): got %v, want ErrPathEscape", err)
	}

	// 2. Dangling symlink via intermediate directory symlink: dir_out -> /outside, link_via_dir -> dir_out/nonexistent.
	if err := os.Symlink(env.outsideDir, filepath.Join(env.app1Dir, "dir_out")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("dir_out/nonexistent", filepath.Join(env.app1Dir, "link_via_dir")); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.StatEntry(ctx, env.jail1, "link_via_dir"); !errors.Is(err, ErrPathEscape) {
		t.Errorf("StatEntry(dangling via dir symlink): got %v, want ErrPathEscape", err)
	}

	// 3. Symlink loop: loop1 -> loop2, loop2 -> loop1.
	if err := os.Symlink("loop2", filepath.Join(env.app1Dir, "loop1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop1", filepath.Join(env.app1Dir, "loop2")); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.StatEntry(ctx, env.jail1, "loop1"); !errors.Is(err, ErrPathEscape) {
		t.Errorf("StatEntry(symlink loop): got %v, want ErrPathEscape", err)
	}

	// 4. Nested atomic write backup path & unsupported archive format.
	if _, err := env.mgr.CreateEntry(ctx, env.jail1, "cfg/sub", true, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "cfg/sub/db.yml", []byte("v1"), false, 0o640); err != nil {
		t.Fatal(err)
	}
	w2, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "cfg/sub/db.yml", []byte("v2"), true, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(w2.BackupRelPath, "cfg/sub/db.yml.bak.") {
		t.Errorf("expected nested backup rel path, got %q", w2.BackupRelPath)
	}
	if _, err := env.mgr.CompressEntries(ctx, env.jail1, []string{"cfg"}, "out.rar", ArchiveFormat("rar")); !errors.Is(err, ErrUnsupportedFormat) {
		t.Errorf("CompressEntries(rar): got %v, want ErrUnsupportedFormat", err)
	}
	if _, err := env.mgr.ExtractArchive(ctx, env.jail1, "cfg/sub/db.yml", "ext_bad"); !errors.Is(err, ErrUnsupportedFormat) {
		t.Errorf("ExtractArchive(plain text): got %v, want ErrUnsupportedFormat", err)
	}

	// 5. Cancelled context returns context.Canceled immediately.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := env.mgr.ListDirectory(cctx, env.jail1, "", true); !errors.Is(err, context.Canceled) {
		t.Errorf("ListDirectory(canceled): got %v, want context.Canceled", err)
	}
}

func TestRelativeSymlinkRelocationEscapeBlocked(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)

	// Create valid internal file <jail>/ok.txt and deeply nested valid relative symlink:
	// <jail>/a/b/link -> ../../ok.txt (resolves to <jail>/ok.txt, completely valid at source!).
	if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "ok.txt", []byte("safe-root-file"), false, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := env.mgr.CreateEntry(ctx, env.jail1, "a/b", true, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../ok.txt", filepath.Join(env.app1Dir, "a/b/link")); err != nil {
		t.Fatal(err)
	}
	// Sanity check: symlink is strictly contained at its original depth a/b/link.
	if st, err := env.mgr.StatEntry(ctx, env.jail1, "a/b/link"); err != nil || !st.IsSymlink {
		t.Fatalf("expected a/b/link to be valid contained symlink at source, got err=%v stat=%+v", err, st)
	}

	// 1. CopyEntry on relative symlink to shallower path (<jail>/escaped -> ../../ok.txt) MUST fail closed!
	if err := env.mgr.CopyEntry(ctx, env.jail1, "a/b/link", "escaped_copy"); !errors.Is(err, ErrPathEscape) {
		t.Errorf("CopyEntry(file symlink relocation escape): got %v, want ErrPathEscape", err)
	}
	if _, err := os.Lstat(filepath.Join(env.app1Dir, "escaped_copy")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("escaping symlink escaped_copy should not exist on disk")
	}

	// 2. CopyEntry on directory containing relative symlink to shallower path (a/b -> b_copy) MUST fail closed!
	if err := env.mgr.CopyEntry(ctx, env.jail1, "a/b", "b_copy"); !errors.Is(err, ErrPathEscape) {
		t.Errorf("CopyEntry(dir symlink relocation escape): got %v, want ErrPathEscape", err)
	}
	if _, err := os.Lstat(filepath.Join(env.app1Dir, "b_copy")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("partial directory b_copy should not exist on disk")
	}

	// 3. MoveEntry on relative symlink to shallower path (<jail>/escaped_move) MUST fail closed!
	if err := env.mgr.MoveEntry(ctx, env.jail1, "a/b/link", "escaped_move"); !errors.Is(err, ErrPathEscape) {
		t.Errorf("MoveEntry(file symlink relocation escape): got %v, want ErrPathEscape", err)
	}
	if _, err := os.Lstat(filepath.Join(env.app1Dir, "escaped_move")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("escaping symlink escaped_move should not exist on disk")
	}
	// Original link must remain untouched.
	if _, err := os.Lstat(filepath.Join(env.app1Dir, "a/b/link")); err != nil {
		t.Errorf("original a/b/link should still exist after rejected MoveEntry: %v", err)
	}

	// 4. MoveEntry on directory containing relative symlink to shallower path (a/b -> b_moved) MUST fail closed!
	if err := env.mgr.MoveEntry(ctx, env.jail1, "a/b", "b_moved"); !errors.Is(err, ErrPathEscape) {
		t.Errorf("MoveEntry(dir symlink relocation escape): got %v, want ErrPathEscape", err)
	}
	if _, err := os.Lstat(filepath.Join(env.app1Dir, "b_moved")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("escaped directory b_moved should not exist on disk")
	}
	if _, err := os.Lstat(filepath.Join(env.app1Dir, "a/b/link")); err != nil {
		t.Errorf("original a/b/link should still exist after rejected dir MoveEntry: %v", err)
	}

	// 5. Same-depth or deeper relocation where relative symlink STILL stays inside jail MUST succeed!
	if _, err := env.mgr.CreateEntry(ctx, env.jail1, "x/y", true, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := env.mgr.CopyEntry(ctx, env.jail1, "a/b/link", "x/y/link_ok"); err != nil {
		t.Errorf("CopyEntry(safe same-depth relative symlink): unexpected error %v", err)
	}
	if err := env.mgr.CopyEntry(ctx, env.jail1, "a/b", "x/b_ok"); err != nil {
		t.Errorf("CopyEntry(safe same-depth dir with relative symlink): unexpected error %v", err)
	}
	if err := env.mgr.MoveEntry(ctx, env.jail1, "x/b_ok", "x/b_renamed"); err != nil {
		t.Errorf("MoveEntry(safe same-depth dir with relative symlink): unexpected error %v", err)
	}
}
