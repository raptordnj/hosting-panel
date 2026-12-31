package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/files"
	"github.com/hosting-panel/hosting-panel/internal/agent/linux"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// --- 9. FileManager Adapter ---

type fileAdapter struct {
	cfg   AgentRuntimeConfig
	mgr   *files.Manager
	flock *linux.FlockManager
}

func (a *fileAdapter) jail(appID string, uid, gid int32) files.Jail {
	resolvedUID := int(uid)
	resolvedGID := int(gid)
	if resolvedUID == 0 || resolvedGID == 0 {
		if fi, err := os.Stat(filepath.Join(a.cfg.AppsRoot, appID)); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid > 0 && st.Gid > 0 {
				resolvedUID = int(st.Uid)
				resolvedGID = int(st.Gid)
			}
		}
	}
	return files.Jail{
		AppID:   appID,
		BaseDir: a.cfg.AppsRoot,
		UID:     resolvedUID,
		GID:     resolvedGID,
	}
}

func cleanProtoRelPath(rel string) string {
	trimmed := strings.Trim(strings.ReplaceAll(rel, "\\", "/"), "/")
	if trimmed == "" || trimmed == "." {
		return ""
	}
	cleaned := path.Clean("/" + trimmed)
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "." {
		return ""
	}
	return cleaned
}

func fileEntryToProto(e files.FileEntry) *agentv1.FileEntry {
	return &agentv1.FileEntry{
		Name:          e.Name,
		RelPath:       e.RelPath,
		IsDir:         e.IsDir,
		IsSymlink:     e.IsSymlink,
		SizeBytes:     e.Size,
		ModeOctal:     e.ModeOctal,
		Mode:          uint32(e.Mode),
		Uid:           int32(e.UID),
		Gid:           int32(e.GID),
		ModTimeUnixMs: e.ModTime.UnixMilli(),
		MimeType:      e.MimeType,
		Writable:      e.Writable,
	}
}

func fileStatToProto(st *files.FileStat) *agentv1.FileEntry {
	if st == nil {
		return nil
	}
	out := fileEntryToProto(st.FileEntry)
	out.Sha256 = st.SHA256
	out.SymlinkTarget = st.LinkTarget
	return out
}

func (a *fileAdapter) ListDirectory(ctx context.Context, req *agentv1.ListDirectoryRequest) (*agentv1.ListDirectoryResponse, error) {
	entries, err := a.mgr.ListDirectory(ctx, a.jail(req.GetAppId(), 0, 0), req.GetRelPath(), req.GetShowHidden())
	if err != nil {
		return nil, err
	}
	pbEntries := make([]*agentv1.FileEntry, 0, len(entries))
	for _, e := range entries {
		pbEntries = append(pbEntries, fileEntryToProto(e))
	}
	return &agentv1.ListDirectoryResponse{
		RelPath: cleanProtoRelPath(req.GetRelPath()),
		Entries: pbEntries,
	}, nil
}

func (a *fileAdapter) StatEntry(ctx context.Context, req *agentv1.StatEntryRequest) (*agentv1.StatEntryResponse, error) {
	st, err := a.mgr.StatEntry(ctx, a.jail(req.GetAppId(), 0, 0), req.GetRelPath())
	if err != nil {
		return nil, err
	}
	return &agentv1.StatEntryResponse{
		Entry: fileStatToProto(st),
	}, nil
}

func (a *fileAdapter) ReadFile(ctx context.Context, req *agentv1.ReadFileRequest) (*agentv1.ReadFileResponse, error) {
	jail := a.jail(req.GetAppId(), 0, 0)
	offset := req.GetOffset()
	maxBytes := req.GetMaxBytes()

	if offset == 0 {
		res, err := a.mgr.ReadFile(ctx, jail, req.GetRelPath(), maxBytes)
		if err == nil {
			return &agentv1.ReadFileResponse{
				Content:        res.Content,
				TotalSizeBytes: res.Size,
				Truncated:      false,
				IsBinary:       res.IsBinary,
				MimeType:       res.MimeType,
				Sha256:         res.SHA256,
				ModTimeUnixMs:  res.ModTime.UnixMilli(),
			}, nil
		}
		if !errors.Is(err, files.ErrFileTooLarge) || maxBytes <= 0 {
			return nil, err
		}
	}

	// Ranged or bounded preview read via jail-hardened OpenReadStream.
	rc, st, err := a.mgr.OpenReadStream(ctx, jail, req.GetRelPath(), 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()

	totalSize := st.Size
	if offset >= totalSize {
		return &agentv1.ReadFileResponse{
			Content:        nil,
			TotalSizeBytes: totalSize,
			Truncated:      false,
			IsBinary:       false,
			MimeType:       st.MimeType,
			ModTimeUnixMs:  st.ModTime.UnixMilli(),
		}, nil
	}

	if offset > 0 {
		if _, err := io.CopyN(io.Discard, rc, offset); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
	}

	readLimit := files.DefaultMaxInlineBytes
	if maxBytes > 0 && maxBytes < readLimit {
		readLimit = maxBytes
	}
	content, err := io.ReadAll(io.LimitReader(rc, readLimit))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(content)
	isBin := files.IsBinaryContent(content)
	mimeType := st.MimeType
	if (mimeType == "" || mimeType == "application/octet-stream") && len(content) > 0 {
		sniff := content
		if len(sniff) > 512 {
			sniff = sniff[:512]
		}
		mimeType = http.DetectContentType(sniff)
	}
	return &agentv1.ReadFileResponse{
		Content:        content,
		TotalSizeBytes: totalSize,
		Truncated:      offset+int64(len(content)) < totalSize,
		IsBinary:       isBin,
		MimeType:       mimeType,
		Sha256:         hex.EncodeToString(sum[:]),
		ModTimeUnixMs:  st.ModTime.UnixMilli(),
	}, nil
}

func (a *fileAdapter) WriteFileAtomic(ctx context.Context, req *agentv1.WriteFileAtomicRequest) (*agentv1.WriteFileAtomicResponse, error) {
	jail := a.jail(req.GetAppId(), req.GetUid(), req.GetGid())

	if expected := strings.ToLower(strings.TrimSpace(req.GetExpectedSha256())); expected != "" {
		unlock, err := a.flock.Lock(ctx, a.cfg.LockDir, "app-"+req.GetAppId())
		if err != nil {
			return nil, mapPrimitiveErr(err)
		}
		defer func() { _ = unlock() }()

		st, err := a.mgr.StatEntry(ctx, jail, req.GetRelPath())
		if err != nil {
			if errors.Is(err, files.ErrNotFound) {
				return nil, status.Errorf(codes.FailedPrecondition, "file %q does not exist for expected_sha256 check", req.GetRelPath())
			}
			return nil, err
		}
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(st.SHA256)), []byte(expected)) != 1 {
			return nil, status.Errorf(codes.FailedPrecondition, "file %q modified concurrently: expected sha256 %s, got %s", req.GetRelPath(), expected, st.SHA256)
		}
	}

	res, err := a.mgr.WriteFileAtomic(ctx, jail, req.GetRelPath(), req.GetContent(), req.GetCreateBackup(), fs.FileMode(req.GetMode()))
	if err != nil {
		return nil, err
	}
	return &agentv1.WriteFileAtomicResponse{
		RelPath:       res.RelPath,
		SizeBytes:     res.Size,
		Sha256:        res.SHA256,
		BackupRelPath: res.BackupRelPath,
		ModTimeUnixMs: res.ModTime.UnixMilli(),
	}, nil
}

func (a *fileAdapter) CreateEntry(ctx context.Context, req *agentv1.CreateEntryRequest) (*agentv1.CreateEntryResponse, error) {
	st, err := a.mgr.CreateEntry(ctx, a.jail(req.GetAppId(), req.GetUid(), req.GetGid()), req.GetRelPath(), req.GetIsDir(), fs.FileMode(req.GetMode()))
	if err != nil {
		return nil, err
	}
	return &agentv1.CreateEntryResponse{
		Entry: fileStatToProto(st),
	}, nil
}

func (a *fileAdapter) MoveEntry(ctx context.Context, req *agentv1.MoveEntryRequest) (*agentv1.MoveEntryResponse, error) {
	jail := a.jail(req.GetAppId(), 0, 0)
	err := a.mgr.MoveEntry(ctx, jail, req.GetSrcRelPath(), req.GetDstRelPath())
	if err != nil && errors.Is(err, files.ErrAlreadyExists) && req.GetOverwrite() {
		unlock, lerr := a.flock.Lock(ctx, a.cfg.LockDir, "app-"+req.GetAppId())
		if lerr != nil {
			return nil, mapPrimitiveErr(lerr)
		}
		defer func() { _ = unlock() }()

		if _, derr := a.mgr.DeleteEntries(ctx, jail, []string{req.GetDstRelPath()}, true); derr != nil {
			return nil, derr
		}
		err = a.mgr.MoveEntry(ctx, jail, req.GetSrcRelPath(), req.GetDstRelPath())
	}
	if err != nil {
		return nil, err
	}
	st, err := a.mgr.StatEntry(ctx, jail, req.GetDstRelPath())
	if err != nil {
		return nil, err
	}
	return &agentv1.MoveEntryResponse{
		Entry: fileStatToProto(st),
	}, nil
}

func (a *fileAdapter) CopyEntry(ctx context.Context, req *agentv1.CopyEntryRequest) (*agentv1.CopyEntryResponse, error) {
	jail := a.jail(req.GetAppId(), req.GetUid(), req.GetGid())
	if err := a.mgr.CopyEntry(ctx, jail, req.GetSrcRelPath(), req.GetDstRelPath()); err != nil {
		return nil, err
	}
	st, err := a.mgr.StatEntry(ctx, jail, req.GetDstRelPath())
	if err != nil {
		return nil, err
	}

	var bytesCopied int64
	var filesCopied int32
	if !st.IsDir {
		bytesCopied = st.Size
		filesCopied = 1
	} else {
		bytesCopied, filesCopied = a.measureCopiedTree(ctx, jail, st.RelPath, 0)
	}

	return &agentv1.CopyEntryResponse{
		Entry:       fileStatToProto(st),
		BytesCopied: bytesCopied,
		FilesCopied: filesCopied,
	}, nil
}

func (a *fileAdapter) measureCopiedTree(ctx context.Context, jail files.Jail, relPath string, depth int) (int64, int32) {
	if depth > 64 {
		return 0, 0
	}
	entries, err := a.mgr.ListDirectory(ctx, jail, relPath, true)
	if err != nil {
		return 0, 0
	}
	var totalBytes int64
	var totalFiles int32
	for _, e := range entries {
		if e.IsSymlink {
			totalFiles++
			continue
		}
		if e.IsDir {
			b, c := a.measureCopiedTree(ctx, jail, e.RelPath, depth+1)
			totalBytes += b
			totalFiles += c
			continue
		}
		totalBytes += e.Size
		totalFiles++
	}
	return totalBytes, totalFiles
}

func (a *fileAdapter) DeleteEntries(ctx context.Context, req *agentv1.DeleteEntriesRequest) (*agentv1.DeleteEntriesResponse, error) {
	res, err := a.mgr.DeleteEntries(ctx, a.jail(req.GetAppId(), 0, 0), req.GetRelPaths(), req.GetPermanent())
	if err != nil {
		return nil, err
	}
	if req.GetPermanent() {
		return &agentv1.DeleteEntriesResponse{
			DeletedCount: int32(len(res.Deleted)),
		}, nil
	}
	ids := make([]string, 0, len(res.Trashed))
	for _, t := range res.Trashed {
		ids = append(ids, t.ID)
	}
	return &agentv1.DeleteEntriesResponse{
		DeletedCount: int32(len(res.Trashed)),
		TrashedIds:   ids,
	}, nil
}

func (a *fileAdapter) ChmodEntries(ctx context.Context, req *agentv1.ChmodEntriesRequest) (*agentv1.ChmodEntriesResponse, error) {
	res, err := a.mgr.ChmodEntries(ctx, a.jail(req.GetAppId(), 0, 0), req.GetRelPaths(), fs.FileMode(req.GetMode()), req.GetRecursive())
	if err != nil {
		return nil, err
	}
	return &agentv1.ChmodEntriesResponse{
		UpdatedCount: int32(res.UpdatedCount),
	}, nil
}

func (a *fileAdapter) CompressEntries(ctx context.Context, req *agentv1.CompressEntriesRequest) (*agentv1.CompressEntriesResponse, error) {
	var format files.ArchiveFormat
	switch req.GetFormat() {
	case agentv1.ArchiveFormat_ARCHIVE_FORMAT_ZIP:
		format = files.ArchiveFormatZip
	case agentv1.ArchiveFormat_ARCHIVE_FORMAT_TAR_GZ:
		format = files.ArchiveFormatTarGz
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported archive format %v", req.GetFormat())
	}

	res, err := a.mgr.CompressEntries(ctx, a.jail(req.GetAppId(), req.GetUid(), req.GetGid()), req.GetRelPaths(), req.GetDstArchiveRelPath(), format)
	if err != nil {
		return nil, err
	}
	return &agentv1.CompressEntriesResponse{
		ArchiveRelPath: res.RelPath,
		SizeBytes:      res.SizeBytes,
		Sha256:         res.SHA256,
		EntryCount:     int32(res.EntryCount),
	}, nil
}

func (a *fileAdapter) ExtractArchiveFile(ctx context.Context, req *agentv1.ExtractArchiveFileRequest) (*agentv1.ExtractArchiveFileResponse, error) {
	mgr := a.mgr
	if maxBytes := req.GetMaxTotalBytes(); maxBytes > 0 && maxBytes < files.DefaultMaxArchiveBytes {
		mgr = files.NewManager(files.Config{
			BaseDir:         a.cfg.AppsRoot,
			MaxArchiveBytes: maxBytes,
		})
	}
	res, err := mgr.ExtractArchive(ctx, a.jail(req.GetAppId(), req.GetUid(), req.GetGid()), req.GetArchiveRelPath(), req.GetDstDirRelPath())
	if err != nil {
		return nil, err
	}
	return &agentv1.ExtractArchiveFileResponse{
		DstDirRelPath:  res.DstDirRel,
		ExtractedCount: int32(res.ExtractedFiles + res.ExtractedDirs),
		TotalBytes:     res.TotalBytes,
	}, nil
}

func (a *fileAdapter) SearchFiles(ctx context.Context, req *agentv1.SearchFilesRequest) (*agentv1.SearchFilesResponse, error) {
	jail := a.jail(req.GetAppId(), 0, 0)
	maxResults := int(req.GetMaxResults())
	fetchLimit := maxResults
	if req.GetCaseSensitive() {
		fetchLimit = files.MaxSearchResultsCap
	}

	res, err := a.mgr.SearchFiles(ctx, jail, req.GetRelPath(), req.GetQuery(), req.GetSearchContent(), fetchLimit)
	if err != nil {
		return nil, err
	}

	query := req.GetQuery()
	effectiveMax := maxResults
	if effectiveMax <= 0 {
		effectiveMax = files.DefaultMaxSearchResults
	}

	statCache := make(map[string]*agentv1.FileEntry)
	matches := make([]*agentv1.FileSearchMatch, 0, len(res.Matches))
	truncated := res.Truncated

	for _, m := range res.Matches {
		if req.GetCaseSensitive() {
			if m.MatchType == "name" && !strings.Contains(m.Name, query) {
				continue
			}
			if m.MatchType == "content" && !strings.Contains(m.LineText, query) {
				continue
			}
		}
		if len(matches) >= effectiveMax {
			truncated = true
			break
		}

		pbEntry, ok := statCache[m.RelPath]
		if !ok {
			if st, serr := a.mgr.StatEntry(ctx, jail, m.RelPath); serr == nil {
				pbEntry = fileStatToProto(st)
			} else {
				pbEntry = &agentv1.FileEntry{
					Name:    m.Name,
					RelPath: m.RelPath,
					IsDir:   m.IsDir,
				}
			}
			statCache[m.RelPath] = pbEntry
		}

		matches = append(matches, &agentv1.FileSearchMatch{
			Entry:       pbEntry,
			LineNumber:  int32(m.LineNumber),
			LineSnippet: m.LineText,
		})
	}

	return &agentv1.SearchFilesResponse{
		Matches:   matches,
		Truncated: truncated,
	}, nil
}
