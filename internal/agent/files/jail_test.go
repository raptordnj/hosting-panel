package files

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJailEdgeCasesTraversalNullByteAndDoubleDotNormalization(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantRel string
		wantErr error
	}{
		{"deep relative escape", "a/b/../../../etc/passwd", "", ErrPathEscape},
		{"deeper relative escape", "a/b/c/../../../../etc/shadow", "", ErrPathEscape},
		{"leading dot-slash escape", "./a/../../etc/passwd", "", ErrPathEscape},
		{"backslash traversal", `a\b\..\..\..\etc\passwd`, "", ErrPathEscape},
		{"null byte in filename", "safe.txt\x00.png", "", ErrInvalidPath},
		{"null byte in dir", "dir/\x00file", "", ErrInvalidPath},
		{"newline in path", "dir/evil\nname", "", ErrInvalidPath},
		{"forbidden platform secrets", "/etc/platform/secrets/app.env", "", ErrPathEscape},
		{"double-dot inside normal filename", "foo..bar.txt", "foo..bar.txt", nil},
		{"dot and redundant slashes normalized", "./a/./b//c.txt", "a/b/c.txt", nil},
		{"root empty path", "", "", nil},
		{"root dot path", ".", "", nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _, err := validateRelPath(tc.raw)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("validateRelPath(%q) err = %v, want %v", tc.raw, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateRelPath(%q) unexpected err = %v", tc.raw, err)
			}
			if got != tc.wantRel {
				t.Fatalf("validateRelPath(%q) = %q, want %q", tc.raw, got, tc.wantRel)
			}
		})
	}
}

func TestJailChainedSymlinksAndBrokenSymlinkWriteBlocked(t *testing.T) {
	ctx := context.Background()

	for _, disableOpenat2 := range []bool{false, true} {
		modeName := "openat2"
		if disableOpenat2 {
			modeName = "fallback"
		}
		t.Run(modeName, func(t *testing.T) {
			env := newTestEnv(t, func(c *Config) {
				c.DisableOpenat2 = disableOpenat2
			})

			secretFile := filepath.Join(env.outsideDir, "secret.txt")
			if err := os.WriteFile(secretFile, []byte("top-secret"), 0o600); err != nil {
				t.Fatal(err)
			}

			// 1. 3-hop chained symlink escaping jail: hop1 -> sub/hop2 -> ../hop3 -> /outside/secret.txt.
			if err := os.MkdirAll(filepath.Join(env.app1Dir, "sub"), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(secretFile, filepath.Join(env.app1Dir, "hop3")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("../hop3", filepath.Join(env.app1Dir, "sub/hop2")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("sub/hop2", filepath.Join(env.app1Dir, "hop1")); err != nil {
				t.Fatal(err)
			}
			if _, err := env.mgr.ReadFile(ctx, env.jail1, "hop1", 0); !errors.Is(err, ErrPathEscape) {
				t.Errorf("ReadFile(chained escape): got %v, want ErrPathEscape", err)
			}
			if _, err := env.mgr.StatEntry(ctx, env.jail1, "hop1"); !errors.Is(err, ErrPathEscape) {
				t.Errorf("StatEntry(chained escape): got %v, want ErrPathEscape", err)
			}

			// 2. Broken/dangling symlink write targeting outside directory MUST fail closed
			// and MUST NOT create the outside file.
			outsideTarget := filepath.Join(env.outsideDir, "must-not-exist.txt")
			if err := os.Symlink(outsideTarget, filepath.Join(env.app1Dir, "dangling_out")); err != nil {
				t.Fatal(err)
			}
			if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "dangling_out", []byte("pwned"), false, 0o640); !errors.Is(err, ErrPathEscape) {
				t.Errorf("WriteFileAtomic(dangling symlink out): got %v, want ErrPathEscape", err)
			}
			if _, err := os.Lstat(outsideTarget); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("outside target %s must not be created via broken symlink write", outsideTarget)
			}

			// 3. Broken/dangling symlink inside nested dir via relative escape.
			relTarget := filepath.Join("..", "..", "..", "outside", "rel-pwned.txt")
			if err := os.Symlink(relTarget, filepath.Join(env.app1Dir, "sub/dangling_rel")); err != nil {
				t.Fatal(err)
			}
			if _, err := env.mgr.WriteFileAtomic(ctx, env.jail1, "sub/dangling_rel", []byte("pwned"), false, 0o640); !errors.Is(err, ErrPathEscape) {
				t.Errorf("WriteFileAtomic(nested relative dangling symlink): got %v, want ErrPathEscape", err)
			}
		})
	}
}

func FuzzValidateRelPathRejectsEscape(f *testing.F) {
	seeds := []string{
		"a/b/../../../etc/passwd",
		"safe.txt\x00.png",
		"/etc/platform/secrets/app.env",
		`..\etc\shadow`,
		"dir/../secret",
		"normal/path/foo..bar.txt",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, input string) {
		rel, _, err := validateRelPath(input)
		if err != nil {
			return
		}
		if strings.ContainsRune(rel, '\x00') || strings.ContainsRune(rel, '\\') {
			t.Fatalf("validateRelPath(%q) returned forbidden char in %q", input, rel)
		}
		for _, seg := range strings.Split(rel, "/") {
			if seg == ".." {
				t.Fatalf("validateRelPath(%q) allowed '..' segment in %q", input, rel)
			}
		}
		if isForbiddenPlatformPath("/" + rel) {
			t.Fatalf("validateRelPath(%q) allowed forbidden secrets path %q", input, rel)
		}
	})
}
