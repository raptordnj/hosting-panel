package files_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/files"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type stubAuthz struct {
	scopes map[string]files.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *stubAuthz) AllowedScope(_ context.Context, userID string) (files.ScopeFilter, error) {
	return a.scopes[userID].Clone(), nil
}

func (a *stubAuthz) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	sf := a.scopes[userID]
	if !sf.Allows(zoneID, subzoneID) {
		return false, nil
	}
	return a.perms[userID][perm], nil
}

type stubApps map[string]files.AppInfo

func (m stubApps) GetApp(_ context.Context, appID string) (files.AppInfo, error) {
	info, ok := m[appID]
	if !ok {
		return files.AppInfo{}, files.ErrNotFound
	}
	return info.Clone(), nil
}

type spyAudit struct {
	mu     sync.Mutex
	events []files.AuditEvent
}

func (s *spyAudit) RecordAudit(_ context.Context, evt files.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, evt)
	return nil
}

func (s *spyAudit) list() []files.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]files.AuditEvent, len(s.events))
	copy(out, s.events)
	return out
}

type fakeAgentClient struct {
	agentv1.NodeAgentServiceClient

	mu sync.Mutex

	lastListReq     *agentv1.ListDirectoryRequest
	lastStatReq     *agentv1.StatEntryRequest
	lastReadReq     *agentv1.ReadFileRequest
	lastWriteReq    *agentv1.WriteFileAtomicRequest
	lastCreateReq   *agentv1.CreateEntryRequest
	lastMoveReq     *agentv1.MoveEntryRequest
	lastCopyReq     *agentv1.CopyEntryRequest
	lastDeleteReq   *agentv1.DeleteEntriesRequest
	lastChmodReq    *agentv1.ChmodEntriesRequest
	lastCompressReq *agentv1.CompressEntriesRequest
	lastExtractReq  *agentv1.ExtractArchiveFileRequest
	lastSearchReq   *agentv1.SearchFilesRequest

	readResp *agentv1.ReadFileResponse
	err      error
}

func (f *fakeAgentClient) ListDirectory(_ context.Context, in *agentv1.ListDirectoryRequest, _ ...grpc.CallOption) (*agentv1.ListDirectoryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastListReq = in
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.ListDirectoryResponse{
		RelPath: in.GetRelPath(),
		Entries: []*agentv1.FileEntry{
			{
				Name:          "index.html",
				RelPath:       "public/index.html",
				IsDir:         false,
				SizeBytes:     42,
				ModeOctal:     "0644",
				Mode:          0o644,
				ModTimeUnixMs: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).UnixMilli(),
				MimeType:      "text/html",
				Writable:      true,
			},
		},
	}, nil
}

func (f *fakeAgentClient) StatEntry(_ context.Context, in *agentv1.StatEntryRequest, _ ...grpc.CallOption) (*agentv1.StatEntryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastStatReq = in
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.StatEntryResponse{
		Entry: &agentv1.FileEntry{
			Name:      "index.html",
			RelPath:   in.GetRelPath(),
			SizeBytes: 42,
			ModeOctal: "0644",
			Mode:      0o644,
			Sha256:    "abc123",
		},
	}, nil
}

func (f *fakeAgentClient) ReadFile(_ context.Context, in *agentv1.ReadFileRequest, _ ...grpc.CallOption) (*agentv1.ReadFileResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastReadReq = in
	if f.err != nil {
		return nil, f.err
	}
	if f.readResp != nil {
		return f.readResp, nil
	}
	return &agentv1.ReadFileResponse{
		Content:        []byte("hello world"),
		TotalSizeBytes: 11,
		IsBinary:       false,
		MimeType:       "text/plain; charset=utf-8",
		Sha256:         "deadbeef",
		ModTimeUnixMs:  time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).UnixMilli(),
	}, nil
}

func (f *fakeAgentClient) WriteFileAtomic(_ context.Context, in *agentv1.WriteFileAtomicRequest, _ ...grpc.CallOption) (*agentv1.WriteFileAtomicResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastWriteReq = in
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.WriteFileAtomicResponse{
		RelPath:       in.GetRelPath(),
		SizeBytes:     int64(len(in.GetContent())),
		Sha256:        "cafebabe",
		BackupRelPath: ".backups/file.bak",
		ModTimeUnixMs: time.Now().UTC().UnixMilli(),
	}, nil
}

func (f *fakeAgentClient) CreateEntry(_ context.Context, in *agentv1.CreateEntryRequest, _ ...grpc.CallOption) (*agentv1.CreateEntryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastCreateReq = in
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.CreateEntryResponse{
		Entry: &agentv1.FileEntry{
			Name:    "newdir",
			RelPath: in.GetRelPath(),
			IsDir:   in.GetIsDir(),
			Mode:    in.GetMode(),
		},
	}, nil
}

func (f *fakeAgentClient) MoveEntry(_ context.Context, in *agentv1.MoveEntryRequest, _ ...grpc.CallOption) (*agentv1.MoveEntryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastMoveReq = in
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.MoveEntryResponse{
		Entry: &agentv1.FileEntry{RelPath: in.GetDstRelPath()},
	}, nil
}

func (f *fakeAgentClient) CopyEntry(_ context.Context, in *agentv1.CopyEntryRequest, _ ...grpc.CallOption) (*agentv1.CopyEntryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastCopyReq = in
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.CopyEntryResponse{
		Entry:       &agentv1.FileEntry{RelPath: in.GetDstRelPath()},
		BytesCopied: 128,
		FilesCopied: 2,
	}, nil
}

func (f *fakeAgentClient) DeleteEntries(_ context.Context, in *agentv1.DeleteEntriesRequest, _ ...grpc.CallOption) (*agentv1.DeleteEntriesResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastDeleteReq = in
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.DeleteEntriesResponse{
		DeletedCount: int32(len(in.GetRelPaths())),
		TrashedIds:   []string{"tr_1"},
	}, nil
}

func (f *fakeAgentClient) ChmodEntries(_ context.Context, in *agentv1.ChmodEntriesRequest, _ ...grpc.CallOption) (*agentv1.ChmodEntriesResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastChmodReq = in
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.ChmodEntriesResponse{UpdatedCount: int32(len(in.GetRelPaths()))}, nil
}

func (f *fakeAgentClient) CompressEntries(_ context.Context, in *agentv1.CompressEntriesRequest, _ ...grpc.CallOption) (*agentv1.CompressEntriesResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastCompressReq = in
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.CompressEntriesResponse{
		ArchiveRelPath: in.GetDstArchiveRelPath(),
		SizeBytes:      512,
		Sha256:         "feedface",
		EntryCount:     3,
	}, nil
}

func (f *fakeAgentClient) ExtractArchiveFile(_ context.Context, in *agentv1.ExtractArchiveFileRequest, _ ...grpc.CallOption) (*agentv1.ExtractArchiveFileResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastExtractReq = in
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.ExtractArchiveFileResponse{
		DstDirRelPath:  in.GetDstDirRelPath(),
		ExtractedCount: 5,
		TotalBytes:     1024,
	}, nil
}

func (f *fakeAgentClient) SearchFiles(_ context.Context, in *agentv1.SearchFilesRequest, _ ...grpc.CallOption) (*agentv1.SearchFilesResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastSearchReq = in
	if f.err != nil {
		return nil, f.err
	}
	return &agentv1.SearchFilesResponse{
		Matches: []*agentv1.FileSearchMatch{
			{
				Entry:       &agentv1.FileEntry{Name: "app.go", RelPath: "src/app.go"},
				LineNumber:  12,
				LineSnippet: "func main()",
			},
		},
		Truncated: false,
	}, nil
}

type fakeDialer struct {
	client *fakeAgentClient
	closed int
	err    error
}

func (d *fakeDialer) Dial(_ context.Context, _ string) (agentv1.NodeAgentServiceClient, func() error, error) {
	if d.err != nil {
		return nil, nil, d.err
	}
	return d.client, func() error {
		d.closed++
		return nil
	}, nil
}

func strPtr(s string) *string { return &s }

func newTestService(t *testing.T) (*files.Service, *fakeAgentClient, *spyAudit) {
	t.Helper()
	authz := &stubAuthz{
		scopes: map[string]files.ScopeFilter{
			"admin":        {All: true},
			"zone1-only":   {ZoneOnlyIDs: []string{"zone-1"}},
			"zone1-casc":   {ZoneCascadeIDs: []string{"zone-1"}},
			"sub1-op":      {SubzoneOnly: []files.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"sub1-viewer":  {SubzoneOnly: []files.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"zone2-op":     {ZoneCascadeIDs: []string{"zone-2"}},
		},
		perms: map[string]map[string]bool{
			"admin":       {files.PermFilesRead: true, files.PermFilesWrite: true},
			"zone1-only":  {files.PermFilesRead: true, files.PermFilesWrite: true},
			"zone1-casc":  {files.PermFilesRead: true, files.PermFilesWrite: true},
			"sub1-op":     {files.PermFilesRead: true, files.PermFilesWrite: true},
			"sub1-viewer": {files.PermFilesRead: true, files.PermFilesWrite: false},
			"zone2-op":    {files.PermFilesRead: true, files.PermFilesWrite: true},
		},
	}
	apps := stubApps{
		"app-z1": {AppID: "app-z1", TargetNodeID: "node-1", ZoneID: "zone-1", ShortID: "z1"},
		"app-s1": {AppID: "app-s1", TargetNodeID: "node-1", ZoneID: "zone-1", SubzoneID: strPtr("sub-1"), ShortID: "s1"},
	}
	agent := &fakeAgentClient{}
	audit := &spyAudit{}
	svc := files.NewService(files.Dependencies{
		Authorizer: authz,
		AppLookup:  apps,
		Dialer:     &fakeDialer{client: agent},
		Audit:      audit,
	})
	return svc, agent, audit
}

func TestServiceFourScopeIDORAndRBAC(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()

	// Cross-zone caller MUST receive ErrNotFound (404), never leaking app existence.
	if _, err := svc.ListDirectory(ctx, "zone2-op", "app-z1", "", false); !errors.Is(err, files.ErrNotFound) {
		t.Fatalf("cross-zone expected ErrNotFound, got %v", err)
	}
	// zone_only(zone-1) MUST NOT see child subzone app-s1 -> ErrNotFound (404).
	if _, err := svc.ListDirectory(ctx, "zone1-only", "app-s1", "", false); !errors.Is(err, files.ErrNotFound) {
		t.Fatalf("zone_only on subzone app expected ErrNotFound, got %v", err)
	}
	// subzone_only(zone-1, sub-1) MUST NOT see direct zone app-z1 -> ErrNotFound (404).
	if _, err := svc.ListDirectory(ctx, "sub1-op", "app-z1", "", false); !errors.Is(err, files.ErrNotFound) {
		t.Fatalf("subzone_only on direct zone app expected ErrNotFound, got %v", err)
	}
	// zone_cascade(zone-1) CAN access both direct zone app and child subzone app.
	if _, err := svc.ListDirectory(ctx, "zone1-casc", "app-s1", "", false); err != nil {
		t.Fatalf("zone_cascade on subzone app expected nil, got %v", err)
	}
	// Viewer CAN read, MUST get ErrForbidden (403) on write.
	if _, err := svc.ListDirectory(ctx, "sub1-viewer", "app-s1", "", false); err != nil {
		t.Fatalf("viewer read expected nil, got %v", err)
	}
	if _, err := svc.WriteContent(ctx, "sub1-viewer", "app-s1", files.WriteFileRequest{Path: "a.txt", Content: "x"}); !errors.Is(err, files.ErrForbidden) {
		t.Fatalf("viewer write expected ErrForbidden, got %v", err)
	}
	// Empty userID -> ErrUnauthorized.
	if _, err := svc.ListDirectory(ctx, "", "app-z1", "", false); !errors.Is(err, files.ErrUnauthorized) {
		t.Fatalf("empty userID expected ErrUnauthorized, got %v", err)
	}
}

func TestServiceOperationsValidationAndAudit(t *testing.T) {
	svc, agent, audit := newTestService(t)
	ctx := httpkit.WithPrincipal(context.Background(), httpkit.Principal{UserID: "sub1-op", Email: "op@acme.test"})

	// List, Stat, Read (UTF-8 and binary)
	listResp, err := svc.ListDirectory(ctx, "sub1-op", "app-s1", "/public/", true)
	if err != nil || len(listResp.Entries) != 1 || agent.lastListReq.GetRelPath() != "public" || !agent.lastListReq.GetShowHidden() {
		t.Fatalf("ListDirectory unexpected: resp=%+v err=%v req=%+v", listResp, err, agent.lastListReq)
	}

	statResp, err := svc.StatEntry(ctx, "sub1-op", "app-s1", "public/index.html")
	if err != nil || statResp.SHA256 != "abc123" {
		t.Fatalf("StatEntry unexpected: resp=%+v err=%v", statResp, err)
	}

	contentResp, err := svc.ReadContent(ctx, "sub1-op", "app-s1", "public/index.html", 0, 0)
	if err != nil || contentResp.Encoding != "utf-8" || contentResp.Content != "hello world" {
		t.Fatalf("ReadContent text unexpected: resp=%+v err=%v", contentResp, err)
	}

	agent.readResp = &agentv1.ReadFileResponse{
		Content:        []byte{0x00, 0xff, 0x01},
		TotalSizeBytes: 3,
		IsBinary:       true,
		MimeType:       "application/octet-stream",
	}
	binResp, err := svc.ReadContent(ctx, "sub1-op", "app-s1", "bin.dat", 1024, 0)
	if err != nil || !binResp.IsBinary || binResp.Encoding != "base64" || binResp.ContentBase64 == "" || binResp.Content != "" {
		t.Fatalf("ReadContent binary unexpected: resp=%+v err=%v", binResp, err)
	}
	agent.readResp = nil

	// WriteContent + Audit
	wResp, err := svc.WriteContent(ctx, "sub1-op", "app-s1", files.WriteFileRequest{
		Path:         "config/app.yaml",
		Content:      "port: 8080\n",
		CreateBackup: true,
		Mode:         files.FileMode(0o640),
	})
	if err != nil || wResp.SizeBytes != 11 || agent.lastWriteReq.GetMode() != 0o640 || !agent.lastWriteReq.GetCreateBackup() {
		t.Fatalf("WriteContent unexpected: resp=%+v err=%v req=%+v", wResp, err, agent.lastWriteReq)
	}

	// Create, Move, Copy, Delete, Chmod, Compress, Extract, Search, Upload, Download
	if _, err := svc.CreateEntry(ctx, "sub1-op", "app-s1", files.CreateEntryRequest{Path: "logs", IsDir: true, Mode: files.FileMode(0o750)}); err != nil {
		t.Fatalf("CreateEntry: %v", err)
	}
	if _, err := svc.MoveEntry(ctx, "sub1-op", "app-s1", files.MoveEntryRequest{Src: "a.txt", Dst: "b.txt", Overwrite: true}); err != nil {
		t.Fatalf("MoveEntry: %v", err)
	}
	if _, err := svc.CopyEntry(ctx, "sub1-op", "app-s1", files.CopyEntryRequest{Src: "b.txt", Dst: "c.txt"}); err != nil {
		t.Fatalf("CopyEntry: %v", err)
	}
	if delResp, err := svc.DeleteEntries(ctx, "sub1-op", "app-s1", files.DeleteEntriesRequest{Paths: []string{"c.txt"}, Permanent: false}); err != nil || delResp.DeletedCount != 1 {
		t.Fatalf("DeleteEntries: resp=%+v err=%v", delResp, err)
	}
	if chResp, err := svc.ChmodEntries(ctx, "sub1-op", "app-s1", files.ChmodEntriesRequest{Paths: []string{"b.txt"}, Mode: files.FileMode(0o644), Recursive: false}); err != nil || chResp.ModeOctal != "0644" {
		t.Fatalf("ChmodEntries: resp=%+v err=%v", chResp, err)
	}
	if compResp, err := svc.CompressEntries(ctx, "sub1-op", "app-s1", files.CompressEntriesRequest{Paths: []string{"b.txt"}, Destination: "bundle.zip", Format: "zip"}); err != nil || compResp.ArchivePath != "bundle.zip" || agent.lastCompressReq.GetFormat() != agentv1.ArchiveFormat_ARCHIVE_FORMAT_ZIP {
		t.Fatalf("CompressEntries: resp=%+v err=%v", compResp, err)
	}
	if extResp, err := svc.ExtractArchive(ctx, "sub1-op", "app-s1", files.ExtractArchiveRequest{ArchivePath: "bundle.zip", Destination: "out"}); err != nil || extResp.ExtractedCount != 5 {
		t.Fatalf("ExtractArchive: resp=%+v err=%v", extResp, err)
	}
	if srchResp, err := svc.SearchFiles(ctx, "sub1-op", "app-s1", files.SearchFilesRequest{Path: "src", Query: "main", SearchContent: true}); err != nil || len(srchResp.Matches) != 1 {
		t.Fatalf("SearchFiles: resp=%+v err=%v", srchResp, err)
	}
	if upResp, err := svc.UploadFile(ctx, "sub1-op", "app-s1", files.UploadFileRequest{Path: "uploads", Filename: "pic.png", Content: []byte("PNGDATA"), Mode: files.FileMode(0o640)}); err != nil || upResp.Path != "uploads/pic.png" {
		t.Fatalf("UploadFile: resp=%+v err=%v", upResp, err)
	}
	if dlResp, err := svc.DownloadFile(ctx, "sub1-op", "app-s1", "uploads/pic.png"); err != nil || dlResp.Filename != "pic.png" || string(dlResp.Content) != "hello world" {
		t.Fatalf("DownloadFile: resp=%+v err=%v", dlResp, err)
	}

	// Verify 9 mutating operations each emitted an audit event with actor email.
	events := audit.list()
	if len(events) != 9 {
		t.Fatalf("expected 9 audit events for mutating operations, got %d", len(events))
	}
	if events[0].ActorEmail != "op@acme.test" || events[0].Action != "files.write" {
		t.Fatalf("unexpected first audit event: %+v", events[0])
	}

	// Path traversal, control bytes, forbidden modes, and oversize uploads must fail closed.
	badPaths := []string{"../etc/passwd", "a/../../b", "foo\x00bar", "bad\npath", `win\path`}
	for _, bp := range badPaths {
		if _, err := svc.ListDirectory(ctx, "sub1-op", "app-s1", bp, false); !errors.Is(err, files.ErrInvalidInput) {
			t.Fatalf("bad path %q expected ErrInvalidInput, got %v", bp, err)
		}
	}
	if _, err := svc.ChmodEntries(ctx, "sub1-op", "app-s1", files.ChmodEntriesRequest{Paths: []string{"a.txt"}, Mode: files.FileMode(0o4755)}); !errors.Is(err, files.ErrInvalidInput) {
		t.Fatalf("setuid chmod expected ErrInvalidInput, got %v", err)
	}
	if _, err := svc.UploadFile(ctx, "sub1-op", "app-s1", files.UploadFileRequest{Path: "uploads", Filename: "../evil.sh", Content: []byte("x")}); !errors.Is(err, files.ErrInvalidInput) {
		t.Fatalf("traversal filename expected ErrInvalidInput, got %v", err)
	}
	if _, err := svc.CompressEntries(ctx, "sub1-op", "app-s1", files.CompressEntriesRequest{Paths: []string{"a.txt"}, Destination: "x.rar", Format: "rar"}); !errors.Is(err, files.ErrInvalidInput) {
		t.Fatalf("unsupported format expected ErrInvalidInput, got %v", err)
	}

	// gRPC error translation check
	agent.err = status.Error(codes.NotFound, "missing file")
	if _, err := svc.StatEntry(ctx, "sub1-op", "app-s1", "missing.txt"); !errors.Is(err, files.ErrNotFound) {
		t.Fatalf("gRPC NotFound expected ErrNotFound, got %v", err)
	}
	agent.err = status.Error(codes.ResourceExhausted, "too big")
	if _, err := svc.ReadContent(ctx, "sub1-op", "app-s1", "huge.bin", 10, 0); !errors.Is(err, files.ErrTooLarge) {
		t.Fatalf("gRPC ResourceExhausted expected ErrTooLarge, got %v", err)
	}
	agent.err = nil

	// Upload exceeding 64 MiB rejected at service layer too.
	if _, err := svc.UploadFile(ctx, "sub1-op", "app-s1", files.UploadFileRequest{
		Path:     "uploads",
		Filename: "big.bin",
		Content:  make([]byte, files.MaxUploadBytes+1),
	}); !errors.Is(err, files.ErrTooLarge) {
		t.Fatalf("oversize upload expected ErrTooLarge, got %v", err)
	}
}

func TestFileModeUnmarshal(t *testing.T) {
	var m files.FileMode
	if err := m.UnmarshalJSON([]byte(`"0644"`)); err != nil || m != 0o644 || m.Octal() != "0644" {
		t.Fatalf("octal string failed: m=%o err=%v", m, err)
	}
	if err := m.UnmarshalJSON([]byte(`493`)); err != nil || m != 0o755 {
		t.Fatalf("int mode failed: m=%o err=%v", m, err)
	}
	for _, bad := range []string{`"4755"`, `"2755"`, `"1777"`, `-1`, `4096`, `"notoctal"`} {
		if err := m.UnmarshalJSON([]byte(bad)); err == nil || !strings.Contains(err.Error(), "invalid input") {
			t.Fatalf("bad mode %s expected ErrInvalidInput, got %v", bad, err)
		}
	}
}
