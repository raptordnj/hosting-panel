package files

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
)

// Domain sentinel errors returned by the files module.
var (
	ErrNotFound     = errors.New("files: not found")
	ErrForbidden    = errors.New("files: forbidden")
	ErrUnauthorized = errors.New("files: unauthorized")
	ErrInvalidInput = errors.New("files: invalid input")
	ErrConflict     = errors.New("files: conflict")
	ErrTooLarge     = errors.New("files: payload too large")
	ErrUnavailable  = errors.New("files: node agent unavailable")
)

// Permission constants checked against the narrow Authorizer interface.
const (
	PermFilesRead  = "apps:read"
	PermFilesWrite = "apps:write"
)

// Size and safety limits enforced by the files module.
const (
	DefaultMaxReadBytes    int64 = 16 << 20 // 16 MiB inline editor cap
	MaxUploadBytes         int64 = 64 << 20 // 64 MiB per upload request
	MaxDownloadBytes       int64 = 64 << 20 // 64 MiB per download request
	DefaultSearchMaxResult int32 = 200
	MaxSearchResultCap     int32 = 1000
	MaxBatchPaths                = 1000
	ForbiddenModeMask            = uint32(0o7000)
	MaxPermMode                  = uint32(0o777)
)

// SubzoneRef uniquely identifies a Subzone within its parent Zone.
type SubzoneRef struct {
	ZoneID    string
	SubzoneID string
}

// ScopeFilter expresses fail-closed 4-scope RBAC visibility across
// global, zone_cascade, zone_only, and subzone_only bindings.
type ScopeFilter struct {
	All            bool
	ZoneCascadeIDs []string
	ZoneOnlyIDs    []string
	SubzoneOnly    []SubzoneRef
}

// Clone returns a deep defensive copy of ScopeFilter.
func (f ScopeFilter) Clone() ScopeFilter {
	out := ScopeFilter{All: f.All}
	if len(f.ZoneCascadeIDs) > 0 {
		out.ZoneCascadeIDs = make([]string, len(f.ZoneCascadeIDs))
		copy(out.ZoneCascadeIDs, f.ZoneCascadeIDs)
	}
	if len(f.ZoneOnlyIDs) > 0 {
		out.ZoneOnlyIDs = make([]string, len(f.ZoneOnlyIDs))
		copy(out.ZoneOnlyIDs, f.ZoneOnlyIDs)
	}
	if len(f.SubzoneOnly) > 0 {
		out.SubzoneOnly = make([]SubzoneRef, len(f.SubzoneOnly))
		copy(out.SubzoneOnly, f.SubzoneOnly)
	}
	return out
}

// IsEmpty reports whether the caller has zero authorized scopes.
func (f ScopeFilter) IsEmpty() bool {
	return !f.All && len(f.ZoneCascadeIDs) == 0 && len(f.ZoneOnlyIDs) == 0 && len(f.SubzoneOnly) == 0
}

// Allows reports whether the caller's scope grants visibility to (zoneID, subzoneID).
func (f ScopeFilter) Allows(zoneID string, subzoneID *string) bool {
	if f.All {
		return true
	}
	if zoneID == "" {
		return false
	}
	for _, z := range f.ZoneCascadeIDs {
		if z == zoneID {
			return true
		}
	}
	if subzoneID == nil || *subzoneID == "" {
		// Direct Zone resource: allowed by zone_only(zoneID); NEVER allowed by subzone_only.
		for _, z := range f.ZoneOnlyIDs {
			if z == zoneID {
				return true
			}
		}
		return false
	}
	// Subzone resource: NEVER allowed by zone_only; allowed by explicit subzone_only(zoneID, *subzoneID).
	for _, ref := range f.SubzoneOnly {
		if ref.ZoneID == zoneID && ref.SubzoneID == *subzoneID {
			return true
		}
	}
	return false
}

// AppInfo carries the narrow application metadata needed to authorize and route file RPCs.
type AppInfo struct {
	AppID        string
	TargetNodeID string
	ZoneID       string
	SubzoneID    *string
	ShortID      string
}

// Clone returns a deep defensive copy of AppInfo.
func (a AppInfo) Clone() AppInfo {
	out := a
	if a.SubzoneID != nil {
		s := *a.SubzoneID
		out.SubzoneID = &s
	}
	return out
}

// AuditEvent represents a security audit record emitted for mutating file operations.
type AuditEvent struct {
	ActorUserID  string
	ActorEmail   string
	Action       string
	ResourceType string
	ResourceID   string
	IPAddress    string
	UserAgent    string
	Metadata     map[string]string
}

// --- Narrow Consumer Ports ---

// Authorizer enforces hierarchical 4-scope RBAC fail-closed.
type Authorizer interface {
	CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error)
	AllowedScope(ctx context.Context, userID string) (ScopeFilter, error)
}

// AppLookup resolves an application's node and tenancy scope (returning ErrNotFound if unknown).
type AppLookup interface {
	GetApp(ctx context.Context, appID string) (AppInfo, error)
}

// AgentDialer opens a gRPC client connection to a managed node-agent daemon by node ID.
type AgentDialer interface {
	Dial(ctx context.Context, nodeID string) (agentv1.NodeAgentServiceClient, func() error, error)
}

// AuditSink persists security audit events for mutating file operations.
type AuditSink interface {
	RecordAudit(ctx context.Context, evt AuditEvent) error
}

// --- File Mode Helper ---

// FileMode represents a POSIX file permission mode (0..0o777) that unmarshals from
// either an octal JSON string (e.g. "0644", "755") or an unsigned JSON integer (e.g. 420).
type FileMode uint32

// ParseFileMode parses an octal string (e.g. "0644", "644") into a validated FileMode.
func ParseFileMode(raw string) (FileMode, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid octal file mode %q", ErrInvalidInput, raw)
	}
	mode := uint32(v)
	if err := validateModeBits(mode); err != nil {
		return 0, err
	}
	return FileMode(mode), nil
}

// UnmarshalJSON accepts either a JSON octal string ("0644") or a JSON integer (420).
func (m *FileMode) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*m = 0
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return fmt.Errorf("%w: invalid file mode string", ErrInvalidInput)
		}
		parsed, err := ParseFileMode(s)
		if err != nil {
			return err
		}
		*m = parsed
		return nil
	}
	var num int64
	if err := json.Unmarshal(trimmed, &num); err != nil {
		return fmt.Errorf("%w: file mode must be an octal string or unsigned integer", ErrInvalidInput)
	}
	if num < 0 || num > int64(MaxPermMode) {
		return fmt.Errorf("%w: file mode %d out of allowed range 0..0777", ErrInvalidInput, num)
	}
	if err := validateModeBits(uint32(num)); err != nil {
		return err
	}
	*m = FileMode(num)
	return nil
}

// Octal returns the 4-digit octal string representation (e.g. "0644").
func (m FileMode) Octal() string {
	return fmt.Sprintf("%04o", uint32(m))
}

func validateModeBits(mode uint32) error {
	if mode&ForbiddenModeMask != 0 || mode > MaxPermMode {
		return fmt.Errorf("%w: forbidden file mode bits 0%o (setuid/setgid/sticky disallowed; max 0777)", ErrInvalidInput, mode)
	}
	return nil
}

// --- Request & Response DTOs ---

// FileEntry describes a file or directory entry inside an app jail.
type FileEntry struct {
	Name          string    `json:"name"`
	RelPath       string    `json:"rel_path"`
	IsDir         bool      `json:"is_dir"`
	IsSymlink     bool      `json:"is_symlink"`
	SizeBytes     int64     `json:"size_bytes"`
	ModeOctal     string    `json:"mode_octal"`
	Mode          uint32    `json:"mode"`
	UID           int32     `json:"uid"`
	GID           int32     `json:"gid"`
	ModTime       time.Time `json:"mod_time"`
	MimeType      string    `json:"mime_type,omitempty"`
	Writable      bool      `json:"writable"`
	SHA256        string    `json:"sha256,omitempty"`
	SymlinkTarget string    `json:"symlink_target,omitempty"`
}

// ListDirectoryResponse is returned by GET /api/v1/apps/{id}/files/list.
type ListDirectoryResponse struct {
	Path    string      `json:"path"`
	Entries []FileEntry `json:"entries"`
}

// FileContentResponse is returned by GET /api/v1/apps/{id}/files/content.
type FileContentResponse struct {
	Path           string    `json:"path"`
	Content        string    `json:"content"`
	ContentBase64  string    `json:"content_base64,omitempty"`
	Encoding       string    `json:"encoding"`
	TotalSizeBytes int64     `json:"total_size_bytes"`
	Truncated      bool      `json:"truncated"`
	IsBinary       bool      `json:"is_binary"`
	MimeType       string    `json:"mime_type,omitempty"`
	SHA256         string    `json:"sha256,omitempty"`
	ModTime        time.Time `json:"mod_time"`
}

// DownloadFileResult holds raw file bytes and safe metadata for GET /files/download.
type DownloadFileResult struct {
	Path           string
	Filename       string
	Content        []byte
	TotalSizeBytes int64
	MimeType       string
	SHA256         string
}

// WriteFileRequest is accepted by PUT /api/v1/apps/{id}/files/content.
type WriteFileRequest struct {
	Path           string   `json:"path"`
	Content        string   `json:"content"`
	CreateBackup   bool     `json:"create_backup,omitempty"`
	Mode           FileMode `json:"mode,omitempty"`
	ExpectedSHA256 string   `json:"expected_sha256,omitempty"`
}

// WriteFileResponse is returned by PUT /files/content and POST /files/upload.
type WriteFileResponse struct {
	Path          string    `json:"path"`
	SizeBytes     int64     `json:"size_bytes"`
	SHA256        string    `json:"sha256,omitempty"`
	BackupRelPath string    `json:"backup_rel_path,omitempty"`
	ModTime       time.Time `json:"mod_time"`
}

// CreateEntryRequest is accepted by POST /api/v1/apps/{id}/files/create.
type CreateEntryRequest struct {
	Path  string   `json:"path"`
	IsDir bool     `json:"is_dir"`
	Mode  FileMode `json:"mode,omitempty"`
}

// MoveEntryRequest is accepted by POST /api/v1/apps/{id}/files/move.
type MoveEntryRequest struct {
	Src       string `json:"src"`
	Dst       string `json:"dst"`
	Overwrite bool   `json:"overwrite,omitempty"`
}

// CopyEntryRequest is accepted by POST /api/v1/apps/{id}/files/copy.
type CopyEntryRequest struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
}

// CopyEntryResponse is returned by POST /api/v1/apps/{id}/files/copy.
type CopyEntryResponse struct {
	Entry       FileEntry `json:"entry"`
	BytesCopied int64     `json:"bytes_copied"`
	FilesCopied int32     `json:"files_copied"`
}

// DeleteEntriesRequest is accepted by POST /api/v1/apps/{id}/files/delete.
type DeleteEntriesRequest struct {
	Paths     []string `json:"paths"`
	Permanent bool     `json:"permanent,omitempty"`
}

// DeleteEntriesResponse is returned by POST /api/v1/apps/{id}/files/delete.
type DeleteEntriesResponse struct {
	DeletedCount int32    `json:"deleted_count"`
	TrashedIDs   []string `json:"trashed_ids"`
}

// ChmodEntriesRequest is accepted by POST /api/v1/apps/{id}/files/chmod.
type ChmodEntriesRequest struct {
	Paths     []string `json:"paths"`
	Mode      FileMode `json:"mode"`
	Recursive bool     `json:"recursive,omitempty"`
}

// ChmodEntriesResponse is returned by POST /api/v1/apps/{id}/files/chmod.
type ChmodEntriesResponse struct {
	UpdatedCount int32  `json:"updated_count"`
	ModeOctal    string `json:"mode_octal"`
}

// CompressEntriesRequest is accepted by POST /api/v1/apps/{id}/files/compress.
type CompressEntriesRequest struct {
	Paths       []string `json:"paths"`
	Destination string   `json:"destination"`
	Format      string   `json:"format"`
}

// CompressEntriesResponse is returned by POST /api/v1/apps/{id}/files/compress.
type CompressEntriesResponse struct {
	ArchivePath string `json:"archive_path"`
	SizeBytes   int64  `json:"size_bytes"`
	SHA256      string `json:"sha256,omitempty"`
	EntryCount  int32  `json:"entry_count"`
}

// ExtractArchiveRequest is accepted by POST /api/v1/apps/{id}/files/extract.
type ExtractArchiveRequest struct {
	ArchivePath string `json:"archive_path"`
	Destination string `json:"destination"`
}

// ExtractArchiveResponse is returned by POST /api/v1/apps/{id}/files/extract.
type ExtractArchiveResponse struct {
	Destination    string `json:"destination"`
	ExtractedCount int32  `json:"extracted_count"`
	TotalBytes     int64  `json:"total_bytes"`
}

// SearchFilesRequest configures GET /api/v1/apps/{id}/files/search.
type SearchFilesRequest struct {
	Path          string
	Query         string
	SearchContent bool
	CaseSensitive bool
	MaxResults    int32
}

// SearchMatch represents a single filename or file-content search hit.
type SearchMatch struct {
	Entry       FileEntry `json:"entry"`
	LineNumber  int32     `json:"line_number,omitempty"`
	LineSnippet string    `json:"line_snippet,omitempty"`
}

// SearchFilesResponse is returned by GET /api/v1/apps/{id}/files/search.
type SearchFilesResponse struct {
	Matches   []SearchMatch `json:"matches"`
	Truncated bool          `json:"truncated"`
}

// UploadFileRequest carries validated multipart file upload inputs.
type UploadFileRequest struct {
	Path     string
	Filename string
	Content  []byte
	Mode     FileMode
}
