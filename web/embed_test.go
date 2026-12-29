package web

import (
	"io/fs"
	"testing"
	"testing/fstest"
)

func TestDistFSContainsPlaceholderAndMatchesHasBundle(t *testing.T) {
	sub, err := DistFS()
	if err != nil {
		t.Fatalf("DistFS() returned error: %v", err)
	}
	if sub == nil {
		t.Fatal("DistFS() returned nil fs.FS")
	}

	// .gitkeep MUST always be embedded so go build/test succeed even before `pnpm build`.
	info, err := fs.Stat(sub, ".gitkeep")
	if err != nil {
		t.Fatalf("expected embedded .gitkeep in DistFS(): %v", err)
	}
	if info.IsDir() {
		t.Fatal("expected .gitkeep to be a regular file, got directory")
	}

	// HasBundle() must match whether index.html exists as a non-directory entry in DistFS().
	indexInfo, indexErr := fs.Stat(sub, "index.html")
	wantBundle := indexErr == nil && !indexInfo.IsDir()
	if got := HasBundle(); got != wantBundle {
		t.Fatalf("HasBundle() = %v, want %v (stat index.html err=%v)", got, wantBundle, indexErr)
	}
}

func TestHasBundleInFS(t *testing.T) {
	tests := []struct {
		name string
		fsys fs.FS
		want bool
	}{
		{
			name: "nil fs returns false",
			fsys: nil,
			want: false,
		},
		{
			name: "gitkeep only without built bundle returns false",
			fsys: fstest.MapFS{
				".gitkeep": &fstest.MapFile{Data: nil},
			},
			want: false,
		},
		{
			name: "built bundle with index.html returns true",
			fsys: fstest.MapFS{
				".gitkeep":   &fstest.MapFile{Data: nil},
				"index.html": &fstest.MapFile{Data: []byte("<!doctype html><html></html>")},
			},
			want: true,
		},
		{
			name: "index.html directory is rejected",
			fsys: fstest.MapFS{
				"index.html/nested.txt": &fstest.MapFile{Data: []byte("nope")},
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasBundleInFS(tc.fsys); got != tc.want {
				t.Fatalf("hasBundleInFS() = %v, want %v", got, tc.want)
			}
		})
	}
}
