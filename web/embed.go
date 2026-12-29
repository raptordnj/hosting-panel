package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var distFiles embed.FS

// DistFS returns the embedded SPA bundle filesystem rooted at web/dist.
func DistFS() (fs.FS, error) {
	return fs.Sub(distFiles, "dist")
}

// HasBundle reports whether a built SPA bundle (index.html) is present inside DistFS().
func HasBundle() bool {
	sub, err := DistFS()
	if err != nil {
		return false
	}
	return hasBundleInFS(sub)
}

func hasBundleInFS(fsys fs.FS) bool {
	if fsys == nil {
		return false
	}
	info, err := fs.Stat(fsys, "index.html")
	return err == nil && !info.IsDir()
}
