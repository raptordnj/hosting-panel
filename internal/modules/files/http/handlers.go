package http

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/modules/files"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

const (
	maxControlJSONBytes  int64 = 1 << 20                 // 1 MiB for metadata/action requests
	maxContentJSONBytes  int64 = files.DefaultMaxReadBytes + (256 << 10)
	maxMultipartMemBytes int64 = 8 << 20                 // 8 MiB RAM buffer for multipart parsing
	maxUploadBodyBytes   int64 = files.MaxUploadBytes + (1 << 20)
)

// Handler serves HTTP endpoints for the application file manager module.
type Handler struct {
	svc *files.Service
}

// RegisterRoutes wires all file manager HTTP routes onto mux.
// Strict Cache-Control: no-store is unconditionally enforced on EVERY route.
func RegisterRoutes(mux *http.ServeMux, svc *files.Service) {
	h := &Handler{svc: svc}
	noStore := func(fn http.HandlerFunc) http.Handler {
		return httpkit.NoStoreMiddleware(fn)
	}

	mux.Handle("GET /api/v1/apps/{id}/files/list", noStore(h.listDirectory))
	mux.Handle("GET /api/v1/apps/{id}/files/stat", noStore(h.statEntry))
	mux.Handle("GET /api/v1/apps/{id}/files/content", noStore(h.readContent))
	mux.Handle("PUT /api/v1/apps/{id}/files/content", noStore(h.writeContent))
	mux.Handle("POST /api/v1/apps/{id}/files/create", noStore(h.createEntry))
	mux.Handle("POST /api/v1/apps/{id}/files/move", noStore(h.moveEntry))
	mux.Handle("POST /api/v1/apps/{id}/files/copy", noStore(h.copyEntry))
	mux.Handle("POST /api/v1/apps/{id}/files/delete", noStore(h.deleteEntries))
	mux.Handle("POST /api/v1/apps/{id}/files/chmod", noStore(h.chmodEntries))
	mux.Handle("POST /api/v1/apps/{id}/files/compress", noStore(h.compressEntries))
	mux.Handle("POST /api/v1/apps/{id}/files/extract", noStore(h.extractArchive))
	mux.Handle("GET /api/v1/apps/{id}/files/search", noStore(h.searchFiles))
	mux.Handle("POST /api/v1/apps/{id}/files/upload", noStore(h.uploadFile))
	mux.Handle("GET /api/v1/apps/{id}/files/download", noStore(h.downloadFile))
}

func requirePrincipal(w http.ResponseWriter, r *http.Request) (httpkit.Principal, bool) {
	p, ok := httpkit.PrincipalFromContext(r.Context())
	if !ok || strings.TrimSpace(p.UserID) == "" {
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
		return httpkit.Principal{}, false
	}
	return p, true
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, files.ErrUnauthorized):
		httpkit.WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "authentication required")
	case errors.Is(err, files.ErrNotFound):
		httpkit.WriteProblem(w, http.StatusNotFound, "Not Found", "resource not found")
	case errors.Is(err, files.ErrForbidden):
		httpkit.WriteProblem(w, http.StatusForbidden, "Forbidden", "access denied")
	case errors.Is(err, files.ErrInvalidInput):
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
	case errors.Is(err, files.ErrConflict):
		httpkit.WriteProblem(w, http.StatusConflict, "Conflict", err.Error())
	case errors.Is(err, files.ErrTooLarge):
		httpkit.WriteProblem(w, http.StatusRequestEntityTooLarge, "Payload Too Large", err.Error())
	case errors.Is(err, files.ErrUnavailable):
		httpkit.WriteProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "node agent unavailable")
	default:
		httpkit.WriteProblem(w, http.StatusInternalServerError, "Internal Server Error", "internal error")
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			httpkit.WriteProblem(w, http.StatusRequestEntityTooLarge, "Payload Too Large", "request body exceeds maximum allowed size")
			return false
		}
		if errors.Is(err, files.ErrInvalidInput) {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", err.Error())
			return false
		}
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid JSON payload")
		return false
	}
	return true
}

func parseOptionalBool(raw string) (bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false, nil
	}
	return strconv.ParseBool(trimmed)
}

func (h *Handler) listDirectory(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	hidden, err := parseOptionalBool(q.Get("hidden"))
	if err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "hidden must be a boolean")
		return
	}
	res, err := h.svc.ListDirectory(r.Context(), p.UserID, r.PathValue("id"), q.Get("path"), hidden)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) statEntry(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	entry, err := h.svc.StatEntry(r.Context(), p.UserID, r.PathValue("id"), r.URL.Query().Get("path"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, entry)
}

func (h *Handler) readContent(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	var maxBytes, offset int64
	if rawMax := strings.TrimSpace(q.Get("max_bytes")); rawMax != "" {
		n, err := strconv.ParseInt(rawMax, 10, 64)
		if err != nil || n < 0 {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "max_bytes must be a non-negative integer")
			return
		}
		maxBytes = n
	}
	if rawOff := strings.TrimSpace(q.Get("offset")); rawOff != "" {
		n, err := strconv.ParseInt(rawOff, 10, 64)
		if err != nil || n < 0 {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "offset must be a non-negative integer")
			return
		}
		offset = n
	}

	res, err := h.svc.ReadContent(r.Context(), p.UserID, r.PathValue("id"), q.Get("path"), maxBytes, offset)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) writeContent(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req files.WriteFileRequest
	if !decodeJSON(w, r, maxContentJSONBytes, &req) {
		return
	}
	res, err := h.svc.WriteContent(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) createEntry(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req files.CreateEntryRequest
	if !decodeJSON(w, r, maxControlJSONBytes, &req) {
		return
	}
	entry, err := h.svc.CreateEntry(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, entry)
}

func (h *Handler) moveEntry(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req files.MoveEntryRequest
	if !decodeJSON(w, r, maxControlJSONBytes, &req) {
		return
	}
	entry, err := h.svc.MoveEntry(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, entry)
}

func (h *Handler) copyEntry(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req files.CopyEntryRequest
	if !decodeJSON(w, r, maxControlJSONBytes, &req) {
		return
	}
	res, err := h.svc.CopyEntry(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) deleteEntries(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req files.DeleteEntriesRequest
	if !decodeJSON(w, r, maxControlJSONBytes, &req) {
		return
	}
	res, err := h.svc.DeleteEntries(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) chmodEntries(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req files.ChmodEntriesRequest
	if !decodeJSON(w, r, maxControlJSONBytes, &req) {
		return
	}
	res, err := h.svc.ChmodEntries(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) compressEntries(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req files.CompressEntriesRequest
	if !decodeJSON(w, r, maxControlJSONBytes, &req) {
		return
	}
	res, err := h.svc.CompressEntries(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) extractArchive(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	var req files.ExtractArchiveRequest
	if !decodeJSON(w, r, maxControlJSONBytes, &req) {
		return
	}
	res, err := h.svc.ExtractArchive(r.Context(), p.UserID, r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) searchFiles(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	searchContent, err := parseOptionalBool(q.Get("content"))
	if err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "content must be a boolean")
		return
	}
	caseSensitive, err := parseOptionalBool(q.Get("case_sensitive"))
	if err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "case_sensitive must be a boolean")
		return
	}
	var maxResults int32
	if rawMax := strings.TrimSpace(q.Get("max_results")); rawMax != "" {
		n, err := strconv.ParseInt(rawMax, 10, 32)
		if err != nil || n < 0 {
			httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "max_results must be a non-negative integer")
			return
		}
		maxResults = int32(n)
	}

	res, err := h.svc.SearchFiles(r.Context(), p.UserID, r.PathValue("id"), files.SearchFilesRequest{
		Path:          q.Get("path"),
		Query:         q.Get("q"),
		SearchContent: searchContent,
		CaseSensitive: caseSensitive,
		MaxResults:    maxResults,
	})
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) uploadFile(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBodyBytes)
	if err := r.ParseMultipartForm(maxMultipartMemBytes); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			httpkit.WriteProblem(w, http.StatusRequestEntityTooLarge, "Payload Too Large", "upload exceeds 64 MiB limit")
			return
		}
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "invalid multipart/form-data payload")
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()

	filePart, fh, err := r.FormFile("file")
	if err != nil {
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "missing multipart field 'file'")
		return
	}
	defer func() { _ = filePart.Close() }()

	// Read at most MaxUploadBytes + 1 to strictly enforce the 64 MiB file limit.
	data, err := io.ReadAll(io.LimitReader(filePart, files.MaxUploadBytes+1))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			httpkit.WriteProblem(w, http.StatusRequestEntityTooLarge, "Payload Too Large", "upload exceeds 64 MiB limit")
			return
		}
		httpkit.WriteProblem(w, http.StatusBadRequest, "Bad Request", "failed reading uploaded file")
		return
	}
	if int64(len(data)) > files.MaxUploadBytes {
		httpkit.WriteProblem(w, http.StatusRequestEntityTooLarge, "Payload Too Large", "uploaded file exceeds 64 MiB limit")
		return
	}

	var mode files.FileMode
	if rawMode := strings.TrimSpace(r.FormValue("mode")); rawMode != "" {
		parsedMode, merr := files.ParseFileMode(rawMode)
		if merr != nil {
			writeServiceError(w, merr)
			return
		}
		mode = parsedMode
	}

	res, err := h.svc.UploadFile(r.Context(), p.UserID, r.PathValue("id"), files.UploadFileRequest{
		Path:     r.FormValue("path"),
		Filename: fh.Filename,
		Content:  data,
		Mode:     mode,
	})
	if err != nil {
		writeServiceError(w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusCreated, res)
}

func (h *Handler) downloadFile(w http.ResponseWriter, r *http.Request) {
	p, ok := requirePrincipal(w, r)
	if !ok {
		return
	}
	res, err := h.svc.DownloadFile(r.Context(), p.UserID, r.PathValue("id"), r.URL.Query().Get("path"))
	if err != nil {
		writeServiceError(w, err)
		return
	}

	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": res.Filename})
	if disposition == "" {
		disposition = `attachment; filename="download"`
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(res.Content)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(res.Content)
}
