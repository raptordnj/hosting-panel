package http_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/files"
	fileshttp "github.com/hosting-panel/hosting-panel/internal/modules/files/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"google.golang.org/grpc"
)

type httpAuthz struct {
	scopes map[string]files.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *httpAuthz) AllowedScope(_ context.Context, userID string) (files.ScopeFilter, error) {
	return a.scopes[userID].Clone(), nil
}

func (a *httpAuthz) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if !a.scopes[userID].Allows(zoneID, subzoneID) {
		return false, nil
	}
	return a.perms[userID][perm], nil
}

type httpApps map[string]files.AppInfo

func (m httpApps) GetApp(_ context.Context, appID string) (files.AppInfo, error) {
	a, ok := m[appID]
	if !ok {
		return files.AppInfo{}, files.ErrNotFound
	}
	return a.Clone(), nil
}

type mockAgent struct {
	agentv1.NodeAgentServiceClient
	lastWrite *agentv1.WriteFileAtomicRequest
}

func (m *mockAgent) ListDirectory(_ context.Context, in *agentv1.ListDirectoryRequest, _ ...grpc.CallOption) (*agentv1.ListDirectoryResponse, error) {
	return &agentv1.ListDirectoryResponse{
		RelPath: in.GetRelPath(),
		Entries: []*agentv1.FileEntry{{Name: "hello.txt", RelPath: "hello.txt", SizeBytes: 5, ModeOctal: "0644", Mode: 0o644}},
	}, nil
}

func (m *mockAgent) StatEntry(_ context.Context, in *agentv1.StatEntryRequest, _ ...grpc.CallOption) (*agentv1.StatEntryResponse, error) {
	return &agentv1.StatEntryResponse{
		Entry: &agentv1.FileEntry{Name: "hello.txt", RelPath: in.GetRelPath(), SizeBytes: 5, ModeOctal: "0644", Mode: 0o644},
	}, nil
}

func (m *mockAgent) ReadFile(_ context.Context, _ *agentv1.ReadFileRequest, _ ...grpc.CallOption) (*agentv1.ReadFileResponse, error) {
	return &agentv1.ReadFileResponse{
		Content:        []byte("hello-file-bytes"),
		TotalSizeBytes: 16,
		MimeType:       "text/plain",
		Sha256:         "abc",
	}, nil
}

func (m *mockAgent) WriteFileAtomic(_ context.Context, in *agentv1.WriteFileAtomicRequest, _ ...grpc.CallOption) (*agentv1.WriteFileAtomicResponse, error) {
	m.lastWrite = in
	return &agentv1.WriteFileAtomicResponse{
		RelPath:   in.GetRelPath(),
		SizeBytes: int64(len(in.GetContent())),
		Sha256:    "def",
	}, nil
}

func (m *mockAgent) CreateEntry(_ context.Context, in *agentv1.CreateEntryRequest, _ ...grpc.CallOption) (*agentv1.CreateEntryResponse, error) {
	return &agentv1.CreateEntryResponse{Entry: &agentv1.FileEntry{RelPath: in.GetRelPath(), IsDir: in.GetIsDir()}}, nil
}

func (m *mockAgent) MoveEntry(_ context.Context, in *agentv1.MoveEntryRequest, _ ...grpc.CallOption) (*agentv1.MoveEntryResponse, error) {
	return &agentv1.MoveEntryResponse{Entry: &agentv1.FileEntry{RelPath: in.GetDstRelPath()}}, nil
}

func (m *mockAgent) CopyEntry(_ context.Context, in *agentv1.CopyEntryRequest, _ ...grpc.CallOption) (*agentv1.CopyEntryResponse, error) {
	return &agentv1.CopyEntryResponse{Entry: &agentv1.FileEntry{RelPath: in.GetDstRelPath()}, BytesCopied: 10, FilesCopied: 1}, nil
}

func (m *mockAgent) DeleteEntries(_ context.Context, in *agentv1.DeleteEntriesRequest, _ ...grpc.CallOption) (*agentv1.DeleteEntriesResponse, error) {
	return &agentv1.DeleteEntriesResponse{DeletedCount: int32(len(in.GetRelPaths())), TrashedIds: []string{"t1"}}, nil
}

func (m *mockAgent) ChmodEntries(_ context.Context, in *agentv1.ChmodEntriesRequest, _ ...grpc.CallOption) (*agentv1.ChmodEntriesResponse, error) {
	return &agentv1.ChmodEntriesResponse{UpdatedCount: int32(len(in.GetRelPaths()))}, nil
}

func (m *mockAgent) CompressEntries(_ context.Context, in *agentv1.CompressEntriesRequest, _ ...grpc.CallOption) (*agentv1.CompressEntriesResponse, error) {
	return &agentv1.CompressEntriesResponse{ArchiveRelPath: in.GetDstArchiveRelPath(), SizeBytes: 100, EntryCount: 1}, nil
}

func (m *mockAgent) ExtractArchiveFile(_ context.Context, in *agentv1.ExtractArchiveFileRequest, _ ...grpc.CallOption) (*agentv1.ExtractArchiveFileResponse, error) {
	return &agentv1.ExtractArchiveFileResponse{DstDirRelPath: in.GetDstDirRelPath(), ExtractedCount: 2, TotalBytes: 20}, nil
}

func (m *mockAgent) SearchFiles(_ context.Context, _ *agentv1.SearchFilesRequest, _ ...grpc.CallOption) (*agentv1.SearchFilesResponse, error) {
	return &agentv1.SearchFilesResponse{
		Matches: []*agentv1.FileSearchMatch{{Entry: &agentv1.FileEntry{Name: "hello.txt", RelPath: "hello.txt"}, LineNumber: 1, LineSnippet: "hello"}},
	}, nil
}

type mockDialer struct{ agent *mockAgent }

func (d mockDialer) Dial(_ context.Context, _ string) (agentv1.NodeAgentServiceClient, func() error, error) {
	return d.agent, func() error { return nil }, nil
}

func setupFilesHTTP(t *testing.T) (*http.ServeMux, *mockAgent) {
	t.Helper()
	subID := "sub-1"
	agent := &mockAgent{}
	svc := files.NewService(files.Dependencies{
		Authorizer: &httpAuthz{
			scopes: map[string]files.ScopeFilter{
				"admin":      {All: true},
				"sub1-op":    {SubzoneOnly: []files.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
				"sub1-view":  {SubzoneOnly: []files.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
				"zone1-only": {ZoneOnlyIDs: []string{"zone-1"}},
				"zone2-op":   {ZoneCascadeIDs: []string{"zone-2"}},
			},
			perms: map[string]map[string]bool{
				"admin":      {files.PermFilesRead: true, files.PermFilesWrite: true},
				"sub1-op":    {files.PermFilesRead: true, files.PermFilesWrite: true},
				"sub1-view":  {files.PermFilesRead: true, files.PermFilesWrite: false},
				"zone1-only": {files.PermFilesRead: true, files.PermFilesWrite: true},
				"zone2-op":   {files.PermFilesRead: true, files.PermFilesWrite: true},
			},
		},
		AppLookup: httpApps{
			"app-1": {AppID: "app-1", TargetNodeID: "node-1", ZoneID: "zone-1", SubzoneID: &subID, ShortID: "a1"},
		},
		Dialer: mockDialer{agent: agent},
	})
	mux := http.NewServeMux()
	fileshttp.RegisterRoutes(mux, svc)
	return mux, agent
}

func doJSONReq(mux *http.ServeMux, method, target, userID string, body any) *httptest.ResponseRecorder {
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, target, r)
	if userID != "" {
		req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: userID, Email: userID + "@test.local"}))
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func assertNoStore(t *testing.T, label string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("%s: expected Cache-Control 'no-store, max-age=0', got %q", label, cc)
	}
	if pr := rec.Header().Get("Pragma"); pr != "no-cache" {
		t.Fatalf("%s: expected Pragma 'no-cache', got %q", label, pr)
	}
}

func TestAll14RoutesEnforceNoStoreAndSuccess(t *testing.T) {
	mux, agent := setupFilesHTTP(t)

	cases := []struct {
		name       string
		method     string
		path       string
		body       any
		wantStatus int
	}{
		{"list", http.MethodGet, "/api/v1/apps/app-1/files/list?path=public&hidden=true", nil, http.StatusOK},
		{"stat", http.MethodGet, "/api/v1/apps/app-1/files/stat?path=hello.txt", nil, http.StatusOK},
		{"read_content", http.MethodGet, "/api/v1/apps/app-1/files/content?path=hello.txt", nil, http.StatusOK},
		{"write_content", http.MethodPut, "/api/v1/apps/app-1/files/content", map[string]any{"path": "hello.txt", "content": "hi", "create_backup": true, "mode": "0644"}, http.StatusOK},
		{"create", http.MethodPost, "/api/v1/apps/app-1/files/create", map[string]any{"path": "sub", "is_dir": true, "mode": "0750"}, http.StatusCreated},
		{"move", http.MethodPost, "/api/v1/apps/app-1/files/move", map[string]any{"src": "a.txt", "dst": "b.txt"}, http.StatusOK},
		{"copy", http.MethodPost, "/api/v1/apps/app-1/files/copy", map[string]any{"src": "b.txt", "dst": "c.txt"}, http.StatusOK},
		{"delete", http.MethodPost, "/api/v1/apps/app-1/files/delete", map[string]any{"paths": []string{"c.txt"}, "permanent": false}, http.StatusOK},
		{"chmod", http.MethodPost, "/api/v1/apps/app-1/files/chmod", map[string]any{"paths": []string{"b.txt"}, "mode": "0640", "recursive": false}, http.StatusOK},
		{"compress", http.MethodPost, "/api/v1/apps/app-1/files/compress", map[string]any{"paths": []string{"b.txt"}, "destination": "a.tar.gz", "format": "tar.gz"}, http.StatusOK},
		{"extract", http.MethodPost, "/api/v1/apps/app-1/files/extract", map[string]any{"archive_path": "a.tar.gz", "destination": "out"}, http.StatusOK},
		{"search", http.MethodGet, "/api/v1/apps/app-1/files/search?path=&q=hello&content=true", nil, http.StatusOK},
		{"download", http.MethodGet, "/api/v1/apps/app-1/files/download?path=hello.txt", nil, http.StatusOK},
	}

	for _, tc := range cases {
		rec := doJSONReq(mux, tc.method, tc.path, "sub1-op", tc.body)
		if rec.Code != tc.wantStatus {
			t.Fatalf("%s: expected %d, got %d (%s)", tc.name, tc.wantStatus, rec.Code, rec.Body.String())
		}
		assertNoStore(t, tc.name, rec)
		if tc.name == "download" {
			if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") || !strings.Contains(cd, "hello.txt") {
				t.Fatalf("download: unexpected Content-Disposition %q", cd)
			}
			if nosniff := rec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
				t.Fatalf("download: expected X-Content-Type-Options nosniff, got %q", nosniff)
			}
			if rec.Body.String() != "hello-file-bytes" {
				t.Fatalf("download: unexpected body %q", rec.Body.String())
			}
		}
	}

	// Route 14: POST /upload (multipart/form-data)
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("path", "assets")
	fw, err := mw.CreateFormFile("file", "logo.txt")
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	_, _ = fw.Write([]byte("uploaded-payload"))
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/apps/app-1/files/upload", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "sub1-op"}))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload: expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	assertNoStore(t, "upload", rec)
	if agent.lastWrite == nil || agent.lastWrite.GetRelPath() != "assets/logo.txt" || string(agent.lastWrite.GetContent()) != "uploaded-payload" {
		t.Fatalf("upload: unexpected WriteFileAtomic request: %+v", agent.lastWrite)
	}
}

func TestFilesHTTPAuthRBACIDORAndValidation(t *testing.T) {
	mux, _ := setupFilesHTTP(t)

	// Unauthenticated -> 401 + no-store
	rec := doJSONReq(mux, http.MethodGet, "/api/v1/apps/app-1/files/list", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth expected 401, got %d", rec.Code)
	}
	assertNoStore(t, "unauth", rec)

	// Cross-zone IDOR -> 404 Not Found + RFC 9457 Problem JSON + no-store
	for _, user := range []string{"zone2-op", "zone1-only"} {
		rec = doJSONReq(mux, http.MethodGet, "/api/v1/apps/app-1/files/list", user, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s IDOR expected 404, got %d (%s)", user, rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
			t.Fatalf("expected application/problem+json, got %q", ct)
		}
		assertNoStore(t, "idor-"+user, rec)
	}

	// Viewer on write -> 403 Forbidden
	rec = doJSONReq(mux, http.MethodPut, "/api/v1/apps/app-1/files/content", "sub1-view", map[string]any{"path": "a.txt", "content": "x"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer write expected 403, got %d", rec.Code)
	}
	assertNoStore(t, "viewer-write", rec)

	// Setuid mode in JSON -> 400 Bad Request
	rec = doJSONReq(mux, http.MethodPost, "/api/v1/apps/app-1/files/chmod", "sub1-op", map[string]any{"paths": []string{"a.txt"}, "mode": "4755"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("setuid chmod expected 400, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Path traversal -> 400 Bad Request
	rec = doJSONReq(mux, http.MethodGet, "/api/v1/apps/app-1/files/download?path=../../etc/shadow", "sub1-op", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("traversal download expected 400, got %d", rec.Code)
	}

	// Oversize upload (> 64 MiB) -> 413 Payload Too Large + no-store
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		_ = mw.WriteField("path", "big")
		fw, err := mw.CreateFormFile("file", "huge.bin")
		if err == nil {
			chunk := make([]byte, 1<<20)
			for i := 0; i < 66; i++ {
				if _, werr := fw.Write(chunk); werr != nil {
					break
				}
			}
		}
		_ = mw.Close()
		_ = pw.Close()
	}()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/apps/app-1/files/upload", pr)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: "sub1-op"}))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	_ = pr.Close()
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize upload expected 413, got %d (%s)", rec.Code, rec.Body.String())
	}
	assertNoStore(t, "oversize-upload", rec)
}
