package files

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Dependencies wires all narrow consumer ports required by Service.
type Dependencies struct {
	Authorizer Authorizer
	AppLookup  AppLookup
	Dialer     AgentDialer
	Audit      AuditSink
}

// Service implements RBAC-scoped, jail-safe application file management backed by node-agent RPCs.
// File content and directory listings are NEVER cached (strict no-store boundary).
type Service struct {
	authz  Authorizer
	apps   AppLookup
	dialer AgentDialer
	audit  AuditSink
}

// NewService constructs a files Service from its narrow dependencies.
func NewService(deps Dependencies) *Service {
	return &Service{
		authz:  deps.Authorizer,
		apps:   deps.AppLookup,
		dialer: deps.Dialer,
		audit:  deps.Audit,
	}
}

func (s *Service) authorizeApp(ctx context.Context, userID, appID, perm string) (AppInfo, error) {
	if strings.TrimSpace(userID) == "" {
		return AppInfo{}, ErrUnauthorized
	}
	if strings.TrimSpace(appID) == "" {
		return AppInfo{}, fmt.Errorf("%w: app_id is required", ErrInvalidInput)
	}
	if s.apps == nil {
		return AppInfo{}, ErrNotFound
	}
	if s.authz == nil {
		return AppInfo{}, ErrForbidden
	}

	app, err := s.apps.GetApp(ctx, appID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return AppInfo{}, ErrNotFound
		}
		return AppInfo{}, err
	}

	// Fail-closed 4-scope IDOR check: out-of-scope callers MUST receive ErrNotFound (404),
	// never leaking whether the application exists in another Zone or Subzone.
	scope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return AppInfo{}, err
	}
	if !scope.Allows(app.ZoneID, app.SubzoneID) {
		return AppInfo{}, ErrNotFound
	}

	allowed, err := s.authz.CanAccess(ctx, userID, perm, app.ZoneID, app.SubzoneID)
	if err != nil {
		return AppInfo{}, err
	}
	if !allowed {
		return AppInfo{}, ErrForbidden
	}
	return app.Clone(), nil
}

func (s *Service) dialAppNode(ctx context.Context, app AppInfo) (agentv1.NodeAgentServiceClient, func() error, error) {
	if s.dialer == nil || strings.TrimSpace(app.TargetNodeID) == "" {
		return nil, nil, fmt.Errorf("%w: target node is not configured for app %q", ErrUnavailable, app.AppID)
	}
	client, closeFn, err := s.dialer.Dial(ctx, app.TargetNodeID)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: dial node %q: %v", ErrUnavailable, app.TargetNodeID, err)
	}
	if closeFn == nil {
		closeFn = func() error { return nil }
	}
	return client, closeFn, nil
}

func (s *Service) recordAudit(ctx context.Context, userID, action, appID string, meta map[string]string) {
	if s.audit == nil {
		return
	}
	email := ""
	if p, ok := httpkit.PrincipalFromContext(ctx); ok && p.UserID == userID {
		email = p.Email
	}
	_ = s.audit.RecordAudit(ctx, AuditEvent{
		ActorUserID:  userID,
		ActorEmail:   email,
		Action:       action,
		ResourceType: "app_file",
		ResourceID:   appID,
		Metadata:     meta,
	})
}

func mapAgentError(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	switch st.Code() {
	case codes.InvalidArgument:
		return fmt.Errorf("%w: %s", ErrInvalidInput, st.Message())
	case codes.NotFound:
		return fmt.Errorf("%w: %s", ErrNotFound, st.Message())
	case codes.AlreadyExists, codes.FailedPrecondition:
		return fmt.Errorf("%w: %s", ErrConflict, st.Message())
	case codes.PermissionDenied:
		return fmt.Errorf("%w: %s", ErrForbidden, st.Message())
	case codes.ResourceExhausted:
		return fmt.Errorf("%w: %s", ErrTooLarge, st.Message())
	case codes.Unavailable, codes.DeadlineExceeded, codes.Unimplemented:
		return fmt.Errorf("%w: %s", ErrUnavailable, st.Message())
	default:
		return err
	}
}

// sanitizeRelPath validates and normalizes a relative path inside an app jail.
// It rejects NUL bytes, ASCII control chars, backslashes, and any ".." path segment.
func sanitizeRelPath(raw string, allowRoot bool) (string, error) {
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: path contains forbidden control characters", ErrInvalidInput)
		}
	}
	if strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: path must not contain backslashes", ErrInvalidInput)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path traversal is forbidden", ErrInvalidInput)
		}
	}

	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "/" || trimmed == "." {
		if !allowRoot {
			return "", fmt.Errorf("%w: path is required", ErrInvalidInput)
		}
		return "", nil
	}

	cleaned := strings.TrimPrefix(path.Clean("/"+trimmed), "/")
	if cleaned == "" || cleaned == "." {
		if !allowRoot {
			return "", fmt.Errorf("%w: path is required", ErrInvalidInput)
		}
		return "", nil
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path escapes application root", ErrInvalidInput)
		}
	}
	return cleaned, nil
}

func sanitizeFilename(name string) (string, error) {
	if strings.TrimSpace(name) == "" {
		return "", fmt.Errorf("%w: filename is required", ErrInvalidInput)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: filename contains forbidden control characters", ErrInvalidInput)
		}
	}
	if strings.ContainsAny(name, "/\\") || name == "." || name == ".." || strings.Contains(name, "..") {
		return "", fmt.Errorf("%w: invalid filename %q", ErrInvalidInput, name)
	}
	return name, nil
}

func sanitizeRelPathList(rawPaths []string) ([]string, error) {
	if len(rawPaths) == 0 {
		return nil, fmt.Errorf("%w: at least one path is required", ErrInvalidInput)
	}
	if len(rawPaths) > MaxBatchPaths {
		return nil, fmt.Errorf("%w: too many paths (max %d)", ErrInvalidInput, MaxBatchPaths)
	}
	out := make([]string, 0, len(rawPaths))
	for _, p := range rawPaths {
		clean, err := sanitizeRelPath(p, false)
		if err != nil {
			return nil, err
		}
		out = append(out, clean)
	}
	return out, nil
}

func parseArchiveFormat(raw string) (agentv1.ArchiveFormat, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "tar.gz", "tgz", "targz":
		return agentv1.ArchiveFormat_ARCHIVE_FORMAT_TAR_GZ, nil
	case "zip":
		return agentv1.ArchiveFormat_ARCHIVE_FORMAT_ZIP, nil
	default:
		return agentv1.ArchiveFormat_ARCHIVE_FORMAT_UNSPECIFIED, fmt.Errorf("%w: unsupported archive format %q (allowed: zip, tar.gz)", ErrInvalidInput, raw)
	}
}

func entryFromProto(p *agentv1.FileEntry) FileEntry {
	if p == nil {
		return FileEntry{}
	}
	var modTime time.Time
	if p.GetModTimeUnixMs() > 0 {
		modTime = time.UnixMilli(p.GetModTimeUnixMs()).UTC()
	}
	return FileEntry{
		Name:          p.GetName(),
		RelPath:       p.GetRelPath(),
		IsDir:         p.GetIsDir(),
		IsSymlink:     p.GetIsSymlink(),
		SizeBytes:     p.GetSizeBytes(),
		ModeOctal:     p.GetModeOctal(),
		Mode:          p.GetMode(),
		UID:           p.GetUid(),
		GID:           p.GetGid(),
		ModTime:       modTime,
		MimeType:      p.GetMimeType(),
		Writable:      p.GetWritable(),
		SHA256:        p.GetSha256(),
		SymlinkTarget: p.GetSymlinkTarget(),
	}
}

// ListDirectory lists entries in relPath inside the application jail.
func (s *Service) ListDirectory(ctx context.Context, userID, appID, relPath string, showHidden bool) (ListDirectoryResponse, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermFilesRead)
	if err != nil {
		return ListDirectoryResponse{}, err
	}
	cleanPath, err := sanitizeRelPath(relPath, true)
	if err != nil {
		return ListDirectoryResponse{}, err
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return ListDirectoryResponse{}, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.ListDirectory(ctx, &agentv1.ListDirectoryRequest{
		AppId:      app.AppID,
		RelPath:    cleanPath,
		ShowHidden: showHidden,
	})
	if err != nil {
		return ListDirectoryResponse{}, mapAgentError(err)
	}

	entries := make([]FileEntry, 0, len(resp.GetEntries()))
	for _, e := range resp.GetEntries() {
		entries = append(entries, entryFromProto(e))
	}
	return ListDirectoryResponse{
		Path:    resp.GetRelPath(),
		Entries: entries,
	}, nil
}

// StatEntry returns metadata for a single file or directory inside the application jail.
func (s *Service) StatEntry(ctx context.Context, userID, appID, relPath string) (FileEntry, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermFilesRead)
	if err != nil {
		return FileEntry{}, err
	}
	cleanPath, err := sanitizeRelPath(relPath, true)
	if err != nil {
		return FileEntry{}, err
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return FileEntry{}, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.StatEntry(ctx, &agentv1.StatEntryRequest{
		AppId:   app.AppID,
		RelPath: cleanPath,
	})
	if err != nil {
		return FileEntry{}, mapAgentError(err)
	}
	return entryFromProto(resp.GetEntry()), nil
}

// ReadContent reads file content for inline viewing/editing.
func (s *Service) ReadContent(ctx context.Context, userID, appID, relPath string, maxBytes, offset int64) (FileContentResponse, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermFilesRead)
	if err != nil {
		return FileContentResponse{}, err
	}
	cleanPath, err := sanitizeRelPath(relPath, false)
	if err != nil {
		return FileContentResponse{}, err
	}
	if offset < 0 {
		return FileContentResponse{}, fmt.Errorf("%w: offset must be non-negative", ErrInvalidInput)
	}
	if maxBytes <= 0 || maxBytes > DefaultMaxReadBytes {
		maxBytes = DefaultMaxReadBytes
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return FileContentResponse{}, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.ReadFile(ctx, &agentv1.ReadFileRequest{
		AppId:    app.AppID,
		RelPath:  cleanPath,
		MaxBytes: maxBytes,
		Offset:   offset,
	})
	if err != nil {
		return FileContentResponse{}, mapAgentError(err)
	}

	var modTime time.Time
	if resp.GetModTimeUnixMs() > 0 {
		modTime = time.UnixMilli(resp.GetModTimeUnixMs()).UTC()
	}

	out := FileContentResponse{
		Path:           cleanPath,
		TotalSizeBytes: resp.GetTotalSizeBytes(),
		Truncated:      resp.GetTruncated(),
		IsBinary:       resp.GetIsBinary(),
		MimeType:       resp.GetMimeType(),
		SHA256:         resp.GetSha256(),
		ModTime:        modTime,
	}
	if resp.GetIsBinary() {
		out.Encoding = "base64"
		out.ContentBase64 = base64.StdEncoding.EncodeToString(resp.GetContent())
	} else {
		out.Encoding = "utf-8"
		out.Content = string(resp.GetContent())
	}
	return out, nil
}

// WriteContent atomically writes inline file content via node-agent and records an audit event.
func (s *Service) WriteContent(ctx context.Context, userID, appID string, req WriteFileRequest) (WriteFileResponse, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermFilesWrite)
	if err != nil {
		return WriteFileResponse{}, err
	}
	cleanPath, err := sanitizeRelPath(req.Path, false)
	if err != nil {
		return WriteFileResponse{}, err
	}
	if err := validateModeBits(uint32(req.Mode)); err != nil {
		return WriteFileResponse{}, err
	}
	if int64(len(req.Content)) > DefaultMaxReadBytes {
		return WriteFileResponse{}, fmt.Errorf("%w: inline content exceeds %d bytes", ErrTooLarge, DefaultMaxReadBytes)
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return WriteFileResponse{}, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.WriteFileAtomic(ctx, &agentv1.WriteFileAtomicRequest{
		AppId:          app.AppID,
		RelPath:        cleanPath,
		Content:        []byte(req.Content),
		CreateBackup:   req.CreateBackup,
		Mode:           uint32(req.Mode),
		ExpectedSha256: strings.TrimSpace(req.ExpectedSHA256),
	})
	if err != nil {
		return WriteFileResponse{}, mapAgentError(err)
	}

	s.recordAudit(ctx, userID, "files.write", app.AppID, map[string]string{
		"app_id":        app.AppID,
		"path":          cleanPath,
		"size_bytes":    strconv.FormatInt(resp.GetSizeBytes(), 10),
		"create_backup": strconv.FormatBool(req.CreateBackup),
	})

	var modTime time.Time
	if resp.GetModTimeUnixMs() > 0 {
		modTime = time.UnixMilli(resp.GetModTimeUnixMs()).UTC()
	}
	return WriteFileResponse{
		Path:          resp.GetRelPath(),
		SizeBytes:     resp.GetSizeBytes(),
		SHA256:        resp.GetSha256(),
		BackupRelPath: resp.GetBackupRelPath(),
		ModTime:       modTime,
	}, nil
}

// CreateEntry creates an empty file or directory inside the application jail.
func (s *Service) CreateEntry(ctx context.Context, userID, appID string, req CreateEntryRequest) (FileEntry, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermFilesWrite)
	if err != nil {
		return FileEntry{}, err
	}
	cleanPath, err := sanitizeRelPath(req.Path, false)
	if err != nil {
		return FileEntry{}, err
	}
	if err := validateModeBits(uint32(req.Mode)); err != nil {
		return FileEntry{}, err
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return FileEntry{}, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.CreateEntry(ctx, &agentv1.CreateEntryRequest{
		AppId:   app.AppID,
		RelPath: cleanPath,
		IsDir:   req.IsDir,
		Mode:    uint32(req.Mode),
	})
	if err != nil {
		return FileEntry{}, mapAgentError(err)
	}

	s.recordAudit(ctx, userID, "files.create", app.AppID, map[string]string{
		"app_id": app.AppID,
		"path":   cleanPath,
		"is_dir": strconv.FormatBool(req.IsDir),
	})
	return entryFromProto(resp.GetEntry()), nil
}

// MoveEntry moves or renames an entry inside the application jail.
func (s *Service) MoveEntry(ctx context.Context, userID, appID string, req MoveEntryRequest) (FileEntry, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermFilesWrite)
	if err != nil {
		return FileEntry{}, err
	}
	src, err := sanitizeRelPath(req.Src, false)
	if err != nil {
		return FileEntry{}, err
	}
	dst, err := sanitizeRelPath(req.Dst, false)
	if err != nil {
		return FileEntry{}, err
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return FileEntry{}, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.MoveEntry(ctx, &agentv1.MoveEntryRequest{
		AppId:      app.AppID,
		SrcRelPath: src,
		DstRelPath: dst,
		Overwrite:  req.Overwrite,
	})
	if err != nil {
		return FileEntry{}, mapAgentError(err)
	}

	s.recordAudit(ctx, userID, "files.move", app.AppID, map[string]string{
		"app_id": app.AppID,
		"src":    src,
		"dst":    dst,
	})
	return entryFromProto(resp.GetEntry()), nil
}

// CopyEntry copies a file or directory inside the application jail.
func (s *Service) CopyEntry(ctx context.Context, userID, appID string, req CopyEntryRequest) (CopyEntryResponse, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermFilesWrite)
	if err != nil {
		return CopyEntryResponse{}, err
	}
	src, err := sanitizeRelPath(req.Src, false)
	if err != nil {
		return CopyEntryResponse{}, err
	}
	dst, err := sanitizeRelPath(req.Dst, false)
	if err != nil {
		return CopyEntryResponse{}, err
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return CopyEntryResponse{}, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.CopyEntry(ctx, &agentv1.CopyEntryRequest{
		AppId:      app.AppID,
		SrcRelPath: src,
		DstRelPath: dst,
	})
	if err != nil {
		return CopyEntryResponse{}, mapAgentError(err)
	}

	s.recordAudit(ctx, userID, "files.copy", app.AppID, map[string]string{
		"app_id": app.AppID,
		"src":    src,
		"dst":    dst,
	})
	return CopyEntryResponse{
		Entry:       entryFromProto(resp.GetEntry()),
		BytesCopied: resp.GetBytesCopied(),
		FilesCopied: resp.GetFilesCopied(),
	}, nil
}

// DeleteEntries moves entries to app trash or permanently deletes them.
func (s *Service) DeleteEntries(ctx context.Context, userID, appID string, req DeleteEntriesRequest) (DeleteEntriesResponse, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermFilesWrite)
	if err != nil {
		return DeleteEntriesResponse{}, err
	}
	paths, err := sanitizeRelPathList(req.Paths)
	if err != nil {
		return DeleteEntriesResponse{}, err
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return DeleteEntriesResponse{}, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.DeleteEntries(ctx, &agentv1.DeleteEntriesRequest{
		AppId:     app.AppID,
		RelPaths:  paths,
		Permanent: req.Permanent,
	})
	if err != nil {
		return DeleteEntriesResponse{}, mapAgentError(err)
	}

	s.recordAudit(ctx, userID, "files.delete", app.AppID, map[string]string{
		"app_id":    app.AppID,
		"count":     strconv.Itoa(len(paths)),
		"permanent": strconv.FormatBool(req.Permanent),
	})
	trashed := resp.GetTrashedIds()
	if trashed == nil {
		trashed = []string{}
	}
	return DeleteEntriesResponse{
		DeletedCount: resp.GetDeletedCount(),
		TrashedIDs:   trashed,
	}, nil
}

// ChmodEntries updates POSIX permissions on one or more entries (rejecting setuid/setgid/sticky).
func (s *Service) ChmodEntries(ctx context.Context, userID, appID string, req ChmodEntriesRequest) (ChmodEntriesResponse, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermFilesWrite)
	if err != nil {
		return ChmodEntriesResponse{}, err
	}
	paths, err := sanitizeRelPathList(req.Paths)
	if err != nil {
		return ChmodEntriesResponse{}, err
	}
	if req.Mode == 0 {
		return ChmodEntriesResponse{}, fmt.Errorf("%w: mode is required", ErrInvalidInput)
	}
	if err := validateModeBits(uint32(req.Mode)); err != nil {
		return ChmodEntriesResponse{}, err
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return ChmodEntriesResponse{}, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.ChmodEntries(ctx, &agentv1.ChmodEntriesRequest{
		AppId:     app.AppID,
		RelPaths:  paths,
		Mode:      uint32(req.Mode),
		Recursive: req.Recursive,
	})
	if err != nil {
		return ChmodEntriesResponse{}, mapAgentError(err)
	}

	s.recordAudit(ctx, userID, "files.chmod", app.AppID, map[string]string{
		"app_id":    app.AppID,
		"mode":      req.Mode.Octal(),
		"count":     strconv.Itoa(len(paths)),
		"recursive": strconv.FormatBool(req.Recursive),
	})
	return ChmodEntriesResponse{
		UpdatedCount: resp.GetUpdatedCount(),
		ModeOctal:    req.Mode.Octal(),
	}, nil
}

// CompressEntries creates a zip or tar.gz archive inside the application jail.
func (s *Service) CompressEntries(ctx context.Context, userID, appID string, req CompressEntriesRequest) (CompressEntriesResponse, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermFilesWrite)
	if err != nil {
		return CompressEntriesResponse{}, err
	}
	paths, err := sanitizeRelPathList(req.Paths)
	if err != nil {
		return CompressEntriesResponse{}, err
	}
	dst, err := sanitizeRelPath(req.Destination, false)
	if err != nil {
		return CompressEntriesResponse{}, err
	}
	format, err := parseArchiveFormat(req.Format)
	if err != nil {
		return CompressEntriesResponse{}, err
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return CompressEntriesResponse{}, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.CompressEntries(ctx, &agentv1.CompressEntriesRequest{
		AppId:             app.AppID,
		RelPaths:          paths,
		DstArchiveRelPath: dst,
		Format:            format,
	})
	if err != nil {
		return CompressEntriesResponse{}, mapAgentError(err)
	}

	s.recordAudit(ctx, userID, "files.compress", app.AppID, map[string]string{
		"app_id":      app.AppID,
		"destination": dst,
		"format":      strings.ToLower(strings.TrimSpace(req.Format)),
		"count":       strconv.Itoa(len(paths)),
	})
	return CompressEntriesResponse{
		ArchivePath: resp.GetArchiveRelPath(),
		SizeBytes:   resp.GetSizeBytes(),
		SHA256:      resp.GetSha256(),
		EntryCount:  resp.GetEntryCount(),
	}, nil
}

// ExtractArchive extracts an archive safely inside the application jail.
func (s *Service) ExtractArchive(ctx context.Context, userID, appID string, req ExtractArchiveRequest) (ExtractArchiveResponse, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermFilesWrite)
	if err != nil {
		return ExtractArchiveResponse{}, err
	}
	archivePath, err := sanitizeRelPath(req.ArchivePath, false)
	if err != nil {
		return ExtractArchiveResponse{}, err
	}
	dstDir, err := sanitizeRelPath(req.Destination, true)
	if err != nil {
		return ExtractArchiveResponse{}, err
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return ExtractArchiveResponse{}, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.ExtractArchiveFile(ctx, &agentv1.ExtractArchiveFileRequest{
		AppId:          app.AppID,
		ArchiveRelPath: archivePath,
		DstDirRelPath:  dstDir,
	})
	if err != nil {
		return ExtractArchiveResponse{}, mapAgentError(err)
	}

	s.recordAudit(ctx, userID, "files.extract", app.AppID, map[string]string{
		"app_id":       app.AppID,
		"archive_path": archivePath,
		"destination":  dstDir,
	})
	return ExtractArchiveResponse{
		Destination:    resp.GetDstDirRelPath(),
		ExtractedCount: resp.GetExtractedCount(),
		TotalBytes:     resp.GetTotalBytes(),
	}, nil
}

// SearchFiles searches filenames and optionally file contents inside the application jail.
func (s *Service) SearchFiles(ctx context.Context, userID, appID string, req SearchFilesRequest) (SearchFilesResponse, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermFilesRead)
	if err != nil {
		return SearchFilesResponse{}, err
	}
	cleanPath, err := sanitizeRelPath(req.Path, true)
	if err != nil {
		return SearchFilesResponse{}, err
	}
	query := strings.TrimSpace(req.Query)
	if query == "" {
		return SearchFilesResponse{}, fmt.Errorf("%w: search query q is required", ErrInvalidInput)
	}
	maxResults := req.MaxResults
	if maxResults <= 0 {
		maxResults = DefaultSearchMaxResult
	}
	if maxResults > MaxSearchResultCap {
		maxResults = MaxSearchResultCap
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return SearchFilesResponse{}, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.SearchFiles(ctx, &agentv1.SearchFilesRequest{
		AppId:         app.AppID,
		RelPath:       cleanPath,
		Query:         query,
		SearchContent: req.SearchContent,
		MaxResults:    maxResults,
		CaseSensitive: req.CaseSensitive,
	})
	if err != nil {
		return SearchFilesResponse{}, mapAgentError(err)
	}

	matches := make([]SearchMatch, 0, len(resp.GetMatches()))
	for _, m := range resp.GetMatches() {
		matches = append(matches, SearchMatch{
			Entry:       entryFromProto(m.GetEntry()),
			LineNumber:  m.GetLineNumber(),
			LineSnippet: m.GetLineSnippet(),
		})
	}
	return SearchFilesResponse{
		Matches:   matches,
		Truncated: resp.GetTruncated(),
	}, nil
}

// UploadFile validates size/path bounds (max 64 MiB), writes the uploaded file atomically via node-agent,
// and emits an audit event.
func (s *Service) UploadFile(ctx context.Context, userID, appID string, req UploadFileRequest) (WriteFileResponse, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermFilesWrite)
	if err != nil {
		return WriteFileResponse{}, err
	}
	if int64(len(req.Content)) > MaxUploadBytes {
		return WriteFileResponse{}, fmt.Errorf("%w: uploaded file exceeds %d bytes", ErrTooLarge, MaxUploadBytes)
	}
	if err := validateModeBits(uint32(req.Mode)); err != nil {
		return WriteFileResponse{}, err
	}

	safeName, err := sanitizeFilename(req.Filename)
	if err != nil {
		return WriteFileResponse{}, err
	}
	cleanDirOrPath, err := sanitizeRelPath(req.Path, true)
	if err != nil {
		return WriteFileResponse{}, err
	}

	var targetRelPath string
	switch {
	case cleanDirOrPath == "":
		targetRelPath = safeName
	case strings.HasSuffix(strings.TrimSpace(req.Path), "/"):
		targetRelPath = path.Join(cleanDirOrPath, safeName)
	case path.Base(cleanDirOrPath) == safeName:
		targetRelPath = cleanDirOrPath
	default:
		targetRelPath = path.Join(cleanDirOrPath, safeName)
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return WriteFileResponse{}, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.WriteFileAtomic(ctx, &agentv1.WriteFileAtomicRequest{
		AppId:   app.AppID,
		RelPath: targetRelPath,
		Content: req.Content,
		Mode:    uint32(req.Mode),
	})
	if err != nil {
		return WriteFileResponse{}, mapAgentError(err)
	}

	s.recordAudit(ctx, userID, "files.upload", app.AppID, map[string]string{
		"app_id":     app.AppID,
		"path":       targetRelPath,
		"size_bytes": strconv.FormatInt(resp.GetSizeBytes(), 10),
	})

	var modTime time.Time
	if resp.GetModTimeUnixMs() > 0 {
		modTime = time.UnixMilli(resp.GetModTimeUnixMs()).UTC()
	}
	return WriteFileResponse{
		Path:          resp.GetRelPath(),
		SizeBytes:     resp.GetSizeBytes(),
		SHA256:        resp.GetSha256(),
		BackupRelPath: resp.GetBackupRelPath(),
		ModTime:       modTime,
	}, nil
}

// DownloadFile retrieves a file's raw bytes for attachment download.
func (s *Service) DownloadFile(ctx context.Context, userID, appID, relPath string) (DownloadFileResult, error) {
	app, err := s.authorizeApp(ctx, userID, appID, PermFilesRead)
	if err != nil {
		return DownloadFileResult{}, err
	}
	cleanPath, err := sanitizeRelPath(relPath, false)
	if err != nil {
		return DownloadFileResult{}, err
	}

	client, closeFn, err := s.dialAppNode(ctx, app)
	if err != nil {
		return DownloadFileResult{}, err
	}
	defer func() { _ = closeFn() }()

	resp, err := client.ReadFile(ctx, &agentv1.ReadFileRequest{
		AppId:    app.AppID,
		RelPath:  cleanPath,
		MaxBytes: MaxDownloadBytes,
	})
	if err != nil {
		return DownloadFileResult{}, mapAgentError(err)
	}

	filename := path.Base(cleanPath)
	if filename == "" || filename == "." || filename == "/" {
		filename = "download"
	}

	return DownloadFileResult{
		Path:           cleanPath,
		Filename:       filename,
		Content:        resp.GetContent(),
		TotalSizeBytes: resp.GetTotalSizeBytes(),
		MimeType:       resp.GetMimeType(),
		SHA256:         resp.GetSha256(),
	}, nil
}
