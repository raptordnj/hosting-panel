package files

import (
	"errors"
	"io/fs"
	"time"
)

const (
	// DefaultBaseDir is the production root containing per-application jail directories (/srv/apps/<app_id>).
	DefaultBaseDir = "/srv/apps"

	// DefaultFileMode is the safe default POSIX permission mode for newly created files.
	DefaultFileMode fs.FileMode = 0o640

	// DefaultDirMode is the safe default POSIX permission mode for newly created directories.
	DefaultDirMode fs.FileMode = 0o750

	// DefaultMaxInlineBytes is the default maximum size (16 MiB) for inline editor reads and atomic writes.
	DefaultMaxInlineBytes int64 = 16 << 20

	// DefaultMaxStreamBytes is the default maximum size (512 MiB) for streaming uploads, downloads, and copies.
	DefaultMaxStreamBytes int64 = 512 << 20

	// DefaultMaxHashBytes is the maximum regular file size (64 MiB) for automatic SHA-256 computation in StatEntry.
	DefaultMaxHashBytes int64 = 64 << 20

	// DefaultMaxArchiveBytes is the hard decompression and compression bound (512 MiB) for zip-bomb protection.
	DefaultMaxArchiveBytes int64 = 512 << 20

	// DefaultMaxArchiveFiles is the maximum number of entries permitted in a single archive or recursive copy.
	DefaultMaxArchiveFiles = 50000

	// DefaultMaxSearchDepth is the maximum directory depth traversed by SearchFiles.
	DefaultMaxSearchDepth = 16

	// DefaultMaxSearchFileBytes is the maximum file size (2 MiB) scanned when SearchFiles searches file content.
	DefaultMaxSearchFileBytes int64 = 2 << 20

	// DefaultMaxSearchResults is the default upper bound on matches returned by SearchFiles.
	DefaultMaxSearchResults = 200

	// MaxSearchResultsCap is the absolute upper bound on SearchFiles results regardless of caller input.
	MaxSearchResultsCap = 1000

	// TrashDirName is the per-app trash directory name inside the jail root.
	TrashDirName = ".trash"

	// ForbiddenModeMask matches POSIX setuid (04000), setgid (02000), and sticky (01000) bits.
	ForbiddenModeMask fs.FileMode = 0o7000
)

var (
	// ErrPathEscape indicates an attempt to traverse outside the app jail, follow a symlink escape,
	// or access forbidden platform paths such as /etc/platform/secrets.
	ErrPathEscape = errors.New("path escapes application jail")

	// ErrInvalidPath indicates a malformed path (NUL byte, control character, invalid name, etc.).
	ErrInvalidPath = errors.New("invalid filesystem path")

	// ErrInvalidAppID indicates an application identifier failed strict allowlist validation.
	ErrInvalidAppID = errors.New("invalid application id")

	// ErrForbiddenMode indicates an attempt to set forbidden permission bits (setuid/setgid/sticky 07000 or non-perm bits).
	ErrForbiddenMode = errors.New("forbidden file mode bits")

	// ErrFileTooLarge indicates a file exceeds the configured inline or streaming size bound.
	ErrFileTooLarge = errors.New("file exceeds maximum allowed size")

	// ErrArchiveTooLarge indicates archive compression or extraction exceeded safety bounds (zip-bomb protection).
	ErrArchiveTooLarge = errors.New("archive exceeds maximum allowed bounds")

	// ErrArchiveSlip indicates a zip-slip, symlink, or hardlink attack inside an archive.
	ErrArchiveSlip = errors.New("archive entry attempts path or link escape")

	// ErrUnsupportedFormat indicates an unsupported archive format.
	ErrUnsupportedFormat = errors.New("unsupported archive format")

	// ErrNotFound indicates the requested file or directory does not exist inside the jail.
	ErrNotFound = errors.New("file or directory not found")

	// ErrAlreadyExists indicates a destination file or directory already exists.
	ErrAlreadyExists = errors.New("file or directory already exists")

	// ErrIsDirectory indicates a file operation was invoked on a directory.
	ErrIsDirectory = errors.New("path is a directory")

	// ErrNotDirectory indicates a directory operation was invoked on a non-directory.
	ErrNotDirectory = errors.New("path is not a directory")

	// ErrTrashNotFound indicates the requested trash entry or metadata file does not exist.
	ErrTrashNotFound = errors.New("trash entry not found")
)

// ArchiveFormat specifies the archive container format for CompressEntries.
type ArchiveFormat string

const (
	ArchiveFormatZip   ArchiveFormat = "zip"
	ArchiveFormatTarGz ArchiveFormat = "tar.gz"
)

// ChownFunc applies POSIX ownership (UID/GID) to a path.
// It is injectable so unprivileged unit tests can verify ownership enforcement.
type ChownFunc func(path string, uid, gid int) error

// Config configures the File Manager engine. Zero values fall back to secure defaults.
type Config struct {
	BaseDir            string
	MaxInlineBytes     int64
	MaxStreamBytes     int64
	MaxHashBytes       int64
	MaxArchiveBytes    int64
	MaxArchiveFiles    int
	MaxSearchDepth     int
	MaxSearchFileBytes int64
	Chown              ChownFunc
	Now                func() time.Time
	// DisableOpenat2 forces the component-by-component openat(O_NOFOLLOW) + EvalSymlinks
	// fallback path. Intended for testing both kernel openat2 and fallback containment paths.
	DisableOpenat2 bool
}

// Jail defines the strict per-application jail boundary and target POSIX ownership.
type Jail struct {
	AppID   string
	BaseDir string // optional per-call override; defaults to Manager.BaseDir ("/srv/apps")
	UID     int
	GID     int
}

// FileEntry describes a single directory entry returned by ListDirectory.
type FileEntry struct {
	Name      string      `json:"name"`
	RelPath   string      `json:"rel_path"`
	IsDir     bool        `json:"is_dir"`
	IsSymlink bool        `json:"is_symlink"`
	Size      int64       `json:"size"`
	ModeOctal string      `json:"mode_octal"`
	Mode      fs.FileMode `json:"mode"`
	UID       uint32      `json:"uid"`
	GID       uint32      `json:"gid"`
	ModTime   time.Time   `json:"mod_time"`
	MimeType  string      `json:"mime_type"`
	Writable  bool        `json:"writable"`
}

// FileStat describes detailed metadata for a single file or directory returned by StatEntry.
type FileStat struct {
	FileEntry
	SHA256     string `json:"sha256,omitempty"`
	LinkTarget string `json:"link_target,omitempty"`
}

// ReadFileResult contains inline file content and metadata returned by ReadFile.
type ReadFileResult struct {
	RelPath   string    `json:"rel_path"`
	Content   []byte    `json:"content"`
	Size      int64     `json:"size"`
	IsBinary  bool      `json:"is_binary"`
	MimeType  string    `json:"mime_type"`
	ModeOctal string    `json:"mode_octal"`
	ModTime   time.Time `json:"mod_time"`
	SHA256    string    `json:"sha256"`
}

// WriteFileResult describes the outcome of WriteFileAtomic or WriteFileStreamAtomic.
type WriteFileResult struct {
	RelPath       string    `json:"rel_path"`
	Size          int64     `json:"size"`
	SHA256        string    `json:"sha256"`
	ModeOctal     string    `json:"mode_octal"`
	ModTime       time.Time `json:"mod_time"`
	BackupRelPath string    `json:"backup_rel_path,omitempty"`
}

// TrashMetadata is persisted as <jail>/.trash/<id>.meta.json so Trash Restore works reliably.
type TrashMetadata struct {
	ID           string    `json:"id"`
	OriginalPath string    `json:"original_path"`
	Name         string    `json:"name"`
	IsDir        bool      `json:"is_dir"`
	Size         int64     `json:"size"`
	DeletedAt    time.Time `json:"deleted_at"`
}

// DeleteResult summarizes DeleteEntries output.
type DeleteResult struct {
	Deleted []string        `json:"deleted,omitempty"`
	Trashed []TrashMetadata `json:"trashed,omitempty"`
}

// ChmodResult summarizes ChmodEntries output.
type ChmodResult struct {
	ModeOctal    string `json:"mode_octal"`
	UpdatedCount int    `json:"updated_count"`
}

// ArchiveResult summarizes CompressEntries output.
type ArchiveResult struct {
	RelPath    string        `json:"rel_path"`
	Format     ArchiveFormat `json:"format"`
	SizeBytes  int64         `json:"size_bytes"`
	EntryCount int           `json:"entry_count"`
	SHA256     string        `json:"sha256"`
}

// ExtractResult summarizes ExtractArchive output.
type ExtractResult struct {
	DstDirRel      string `json:"dst_dir_rel"`
	ExtractedFiles int    `json:"extracted_files"`
	ExtractedDirs  int    `json:"extracted_dirs"`
	TotalBytes     int64  `json:"total_bytes"`
}

// SearchMatch represents a single filename or content hit from SearchFiles.
type SearchMatch struct {
	RelPath    string `json:"rel_path"`
	Name       string `json:"name"`
	IsDir      bool   `json:"is_dir"`
	MatchType  string `json:"match_type"` // "name" or "content"
	LineNumber int    `json:"line_number,omitempty"`
	LineText   string `json:"line_text,omitempty"`
}

// SearchResult summarizes SearchFiles output.
type SearchResult struct {
	Query        string        `json:"query"`
	Matches      []SearchMatch `json:"matches"`
	Truncated    bool          `json:"truncated"`
	ScannedFiles int           `json:"scanned_files"`
}
