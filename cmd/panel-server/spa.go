package main

import (
	"bytes"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

const (
	immutableAssetCacheControl = "public, max-age=31536000, immutable"
	staticRootCacheControl     = "public, max-age=300"
	missingBundlePlaceholder   = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Hosting Panel UI Unavailable</title></head><body><h1>Hosting Panel UI bundle not built</h1><p>Run <code>make web-build</code> (or <code>make build</code>) to embed the web frontend.</p></body></html>\n"
)

type spaHandler struct {
	fsys      fs.FS
	indexHTML []byte
	hasBundle bool
}

// NewSPAHandler serves the embedded React SPA bundle from fsys:
//   - Any /api or /api/... path returns RFC 9457 JSON 404 Not Found with Cache-Control: no-store.
//   - Path traversal ("..", NUL bytes, control chars, backslashes) is rejected cleanly with 400 JSON.
//   - Hashed assets under /assets/* emit Cache-Control: public, max-age=31536000, immutable (missing /assets/* return 404 no-store).
//   - index.html and all client-side SPA routes emit Cache-Control: no-store, max-age=0 and Pragma: no-cache.
//   - When fsys has no built index.html (Go-only build), SPA routes return a clean 503 HTML placeholder with no-store.
func NewSPAHandler(fsys fs.FS) http.Handler {
	h := &spaHandler{fsys: fsys}
	if fsys != nil {
		if info, err := fs.Stat(fsys, "index.html"); err == nil && !info.IsDir() {
			if data, readErr := fs.ReadFile(fsys, "index.html"); readErr == nil && len(data) > 0 {
				h.indexHTML = data
				h.hasBundle = true
			}
		}
	}
	return h
}

func (h *spaHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if hasUnsafePath(r) {
		setNoStoreHeaders(w)
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid request path")
		return
	}

	if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
		setNoStoreHeaders(w)
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "unknown API endpoint")
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		setNoStoreHeaders(w)
		w.Header().Set("Allow", "GET, HEAD")
		httpkit.WriteProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "only GET and HEAD are supported")
		return
	}

	cleanPath := path.Clean("/" + r.URL.Path)
	relPath := strings.TrimPrefix(cleanPath, "/")

	// Never expose dotfiles such as .gitkeep embedded to satisfy go:embed in Go-only builds.
	if isHiddenRelPath(relPath) {
		setNoStoreHeaders(w)
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "resource not found")
		return
	}

	// Serve existing static files (excluding index.html, which always takes the no-store SPA path).
	if relPath != "" && relPath != "index.html" {
		if h.fsys != nil {
			if info, err := fs.Stat(h.fsys, relPath); err == nil && !info.IsDir() {
				h.serveStaticFile(w, r, relPath, info)
				return
			}
		}
		// Missing hashed assets must never fall back to index.html (prevents MIME mismatch in browsers).
		if relPath == "assets" || strings.HasPrefix(relPath, "assets/") {
			setNoStoreHeaders(w)
			httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "asset not found")
			return
		}
	}

	h.serveIndex(w, r)
}

func (h *spaHandler) serveStaticFile(w http.ResponseWriter, r *http.Request, relPath string, info fs.FileInfo) {
	f, err := h.fsys.Open(relPath)
	if err != nil {
		setNoStoreHeaders(w)
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "resource not found")
		return
	}
	defer func() { _ = f.Close() }()

	if strings.HasPrefix(relPath, "assets/") {
		w.Header().Set("Cache-Control", immutableAssetCacheControl)
	} else {
		w.Header().Set("Cache-Control", staticRootCacheControl)
	}

	var modTime time.Time
	if info != nil {
		modTime = info.ModTime()
	}

	if rs, ok := f.(io.ReadSeeker); ok {
		http.ServeContent(w, r, path.Base(relPath), modTime, rs)
		return
	}
	data, err := io.ReadAll(f)
	if err != nil {
		setNoStoreHeaders(w)
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to read static asset")
		return
	}
	http.ServeContent(w, r, path.Base(relPath), modTime, bytes.NewReader(data))
}

func (h *spaHandler) serveIndex(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if !h.hasBundle {
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, missingBundlePlaceholder)
		}
		return
	}

	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(h.indexHTML)
	}
}

func setNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
}

func isHiddenRelPath(relPath string) bool {
	if relPath == "" {
		return false
	}
	for _, seg := range strings.Split(relPath, "/") {
		if strings.HasPrefix(seg, ".") && seg != ".well-known" {
			return true
		}
	}
	return false
}

// hasUnsafePath rejects path traversal ("..", encoded "%2e%2e"), NUL bytes, control chars,
// and backslashes across both decoded URL.Path and raw URL.RawPath.
func hasUnsafePath(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return true
	}
	if containsUnsafePathChars(r.URL.Path) || hasDotDotSegment(r.URL.Path) {
		return true
	}
	if raw := r.URL.RawPath; raw != "" {
		if containsUnsafePathChars(raw) {
			return true
		}
		lower := strings.ToLower(raw)
		if strings.Contains(lower, "%00") || strings.Contains(lower, "%5c") {
			return true
		}
		normalized := strings.ReplaceAll(lower, "%2f", "/")
		normalized = strings.ReplaceAll(normalized, "%2e", ".")
		if hasDotDotSegment(normalized) {
			return true
		}
	}
	return false
}

func containsUnsafePathChars(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f || b == '\\' {
			return true
		}
	}
	return false
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// rejectPathTraversalMiddleware rejects traversal/NUL attempts before http.ServeMux can
// canonicalize and 301-redirect them into a benign SPA path.
func rejectPathTraversalMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasUnsafePath(r) {
			setNoStoreHeaders(w)
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid request path")
			return
		}
		next.ServeHTTP(w, r)
	})
}
