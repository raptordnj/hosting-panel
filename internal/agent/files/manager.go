package files

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	binarySniffBytes = 8192
	copyMaxDepth     = 64
	streamChunkSize  = 32 * 1024
)

var customMimeByExt = map[string]string{
	".ts":         "text/typescript; charset=utf-8",
	".tsx":        "text/typescript; charset=utf-8",
	".jsx":        "text/javascript; charset=utf-8",
	".mjs":        "text/javascript; charset=utf-8",
	".cjs":        "text/javascript; charset=utf-8",
	".json":       "application/json",
	".yaml":       "text/yaml; charset=utf-8",
	".yml":        "text/yaml; charset=utf-8",
	".toml":       "text/toml; charset=utf-8",
	".ini":        "text/plain; charset=utf-8",
	".conf":       "text/plain; charset=utf-8",
	".cfg":        "text/plain; charset=utf-8",
	".env":        "text/plain; charset=utf-8",
	".log":        "text/plain; charset=utf-8",
	".md":         "text/markdown; charset=utf-8",
	".markdown":   "text/markdown; charset=utf-8",
	".go":         "text/x-go; charset=utf-8",
	".py":         "text/x-python; charset=utf-8",
	".php":        "text/x-php; charset=utf-8",
	".rb":         "text/x-ruby; charset=utf-8",
	".rs":         "text/x-rust; charset=utf-8",
	".sh":         "text/x-shellscript; charset=utf-8",
	".bash":       "text/x-shellscript; charset=utf-8",
	".sql":        "application/sql",
	".proto":      "text/plain; charset=utf-8",
	".dockerfile": "text/plain; charset=utf-8",
	".lock":       "text/plain; charset=utf-8",
	".gz":         "application/gzip",
	".tgz":        "application/gzip",
	".tar":        "application/x-tar",
	".zip":        "application/zip",
}

// ListDirectory lists entries in relPath inside the app jail without following symlinks.
func (m *Manager) ListDirectory(ctx context.Context, jail Jail, relPath string, showHidden bool) ([]FileEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanRel, _, err := validateRelPath(relPath)
	if err != nil {
		return nil, err
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return nil, err
	}
	defer func() { _ = jh.Close() }()

	dirFD, dirReal, err := m.openBeneath(jh.fd, jh.rootReal, cleanRel, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	dirFile := os.NewFile(uintptr(dirFD), dirReal)
	defer func() { _ = dirFile.Close() }()

	names, err := dirFile.Readdirnames(-1)
	if err != nil {
		return nil, mapOSError(err)
	}

	entries := make([]FileEntry, 0, len(names))
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !showHidden && strings.HasPrefix(name, ".") {
			continue
		}

		var st unix.Stat_t
		if err := unix.Fstatat(int(dirFile.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return nil, mapOSError(err)
		}

		entryRel := name
		if cleanRel != "" {
			entryRel = cleanRel + "/" + name
		}

		entry := m.statToFileEntry(name, entryRel, &st, jh)
		if !entry.IsDir && !entry.IsSymlink && (st.Mode&unix.S_IFMT) == unix.S_IFREG {
			entry.MimeType = m.detectMimeForDirEntry(int(dirFile.Fd()), dirReal, name, st.Size)
		}
		entries = append(entries, entry)
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		li := strings.ToLower(entries[i].Name)
		lj := strings.ToLower(entries[j].Name)
		if li != lj {
			return li < lj
		}
		return entries[i].Name < entries[j].Name
	})

	return entries, nil
}

// StatEntry returns detailed metadata for relPath inside the app jail, including SHA-256
// for regular files up to MaxHashBytes (default 64 MiB). Escaping symlinks always fail closed with ErrPathEscape.
func (m *Manager) StatEntry(ctx context.Context, jail Jail, relPath string) (*FileStat, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanRel, parts, err := validateRelPath(relPath)
	if err != nil {
		return nil, err
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return nil, err
	}
	defer func() { _ = jh.Close() }()

	// Special case: jail root itself.
	if len(parts) == 0 {
		var st unix.Stat_t
		if err := unix.Fstat(jh.fd, &st); err != nil {
			return nil, mapOSError(err)
		}
		entry := m.statToFileEntry(jh.appID, "", &st, jh)
		return &FileStat{FileEntry: entry}, nil
	}

	parentFD, parentReal, baseName, err := m.openParentDir(jh, cleanRel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(parentFD) }()

	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, baseName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, mapOSError(err)
	}

	entry := m.statToFileEntry(baseName, cleanRel, &st, jh)
	result := &FileStat{FileEntry: entry}

	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		target, err := verifySymlinkContained(jh.rootReal, parentFD, parentReal, baseName)
		if err != nil {
			return nil, err
		}
		result.LinkTarget = target
	case unix.S_IFREG:
		result.MimeType = m.detectMimeForDirEntry(parentFD, parentReal, baseName, st.Size)
		if st.Size <= m.maxHashBytes {
			digest, err := m.hashRegularFileFD(ctx, parentFD, parentReal, baseName, m.maxHashBytes)
			if err != nil {
				return nil, err
			}
			result.SHA256 = digest
		}
	}

	return result, nil
}

// ReadFile reads a regular file inline up to maxBytes (default and hard cap: MaxInlineBytes = 16 MiB)
// and detects binary vs UTF-8 text content.
func (m *Manager) ReadFile(ctx context.Context, jail Jail, relPath string, maxBytes int64) (*ReadFileResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanRel, parts, err := validateRelPath(relPath)
	if err != nil {
		return nil, err
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("%w: cannot read jail root directory", ErrIsDirectory)
	}

	limit := m.maxInlineBytes
	if maxBytes > 0 && maxBytes < limit {
		limit = maxBytes
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return nil, err
	}
	defer func() { _ = jh.Close() }()

	fd, fullPath, err := m.openBeneath(jh.fd, jh.rootReal, cleanRel, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), fullPath)
	defer func() { _ = f.Close() }()

	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, mapOSError(err)
	}
	if (st.Mode & unix.S_IFMT) == unix.S_IFDIR {
		return nil, fmt.Errorf("%w: %s", ErrIsDirectory, cleanRel)
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalidPath, cleanRel)
	}
	if st.Size > limit {
		return nil, fmt.Errorf("%w: %s is %d bytes (limit %d)", ErrFileTooLarge, cleanRel, st.Size, limit)
	}

	data, err := readAllWithContext(ctx, f, limit+1)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrFileTooLarge, cleanRel, limit)
	}

	sum := sha256.Sum256(data)
	isBin := IsBinaryContent(data)
	mimeType := detectMimeFromNameAndSample(parts[len(parts)-1], data)

	return &ReadFileResult{
		RelPath:   cleanRel,
		Content:   data,
		Size:      int64(len(data)),
		IsBinary:  isBin,
		MimeType:  mimeType,
		ModeOctal: fmt.Sprintf("%04o", st.Mode&0o777),
		ModTime:   time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC(),
		SHA256:    hex.EncodeToString(sum[:]),
	}, nil
}

// OpenReadStream opens a bounded read stream for large file downloads (default cap: MaxStreamBytes = 512 MiB).
// The caller MUST close the returned io.ReadCloser.
func (m *Manager) OpenReadStream(ctx context.Context, jail Jail, relPath string, maxBytes int64) (io.ReadCloser, *FileStat, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	cleanRel, parts, err := validateRelPath(relPath)
	if err != nil {
		return nil, nil, err
	}
	if len(parts) == 0 {
		return nil, nil, fmt.Errorf("%w: cannot stream jail root directory", ErrIsDirectory)
	}

	limit := m.maxStreamBytes
	if maxBytes > 0 && maxBytes < limit {
		limit = maxBytes
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = jh.Close() }()

	fd, fullPath, err := m.openBeneath(jh.fd, jh.rootReal, cleanRel, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), fullPath)

	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		_ = f.Close()
		return nil, nil, mapOSError(err)
	}
	if (st.Mode & unix.S_IFMT) == unix.S_IFDIR {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: %s", ErrIsDirectory, cleanRel)
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalidPath, cleanRel)
	}
	if st.Size > limit {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: %s is %d bytes (stream limit %d)", ErrFileTooLarge, cleanRel, st.Size, limit)
	}

	baseName := parts[len(parts)-1]
	entry := m.statToFileEntry(baseName, cleanRel, &st, jh)
	entry.MimeType = detectMimeFromName(baseName)
	if entry.MimeType == "" {
		entry.MimeType = "application/octet-stream"
	}

	rc := &limitedFileReadCloser{
		file:      f,
		remaining: limit,
	}
	return rc, &FileStat{FileEntry: entry}, nil
}

type limitedFileReadCloser struct {
	file      *os.File
	remaining int64
}

func (l *limitedFileReadCloser) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		var probe [1]byte
		n, err := l.file.Read(probe[:])
		if n > 0 {
			return 0, ErrFileTooLarge
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.file.Read(p)
	l.remaining -= int64(n)
	return n, err
}

func (l *limitedFileReadCloser) Close() error {
	return l.file.Close()
}

// WriteFileAtomic atomically writes inline file data (<= MaxInlineBytes = 16 MiB) using:
// temp file in same directory -> Sync() -> Chmod/Chown -> optional .bak.<timestamp> -> atomic Rename.
func (m *Manager) WriteFileAtomic(ctx context.Context, jail Jail, relPath string, data []byte, createBackup bool, mode fs.FileMode) (*WriteFileResult, error) {
	if int64(len(data)) > m.maxInlineBytes {
		return nil, fmt.Errorf("%w: inline write %d bytes exceeds limit %d", ErrFileTooLarge, len(data), m.maxInlineBytes)
	}
	return m.writeStreamAtomic(ctx, jail, relPath, bytes.NewReader(data), m.maxInlineBytes, createBackup, mode)
}

// WriteFileStreamAtomic atomically writes a streamed upload (<= MaxStreamBytes = 512 MiB) using:
// temp file in same directory -> Sync() -> Chmod/Chown -> optional .bak.<timestamp> -> atomic Rename.
func (m *Manager) WriteFileStreamAtomic(ctx context.Context, jail Jail, relPath string, r io.Reader, maxBytes int64, createBackup bool, mode fs.FileMode) (*WriteFileResult, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: nil reader", ErrInvalidPath)
	}
	limit := m.maxStreamBytes
	if maxBytes > 0 && maxBytes < limit {
		limit = maxBytes
	}
	return m.writeStreamAtomic(ctx, jail, relPath, r, limit, createBackup, mode)
}

func (m *Manager) writeStreamAtomic(ctx context.Context, jail Jail, relPath string, r io.Reader, limit int64, createBackup bool, mode fs.FileMode) (*WriteFileResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if mode == 0 {
		mode = DefaultFileMode
	}
	if err := validateFileMode(mode); err != nil {
		return nil, err
	}
	cleanRel, parts, err := validateRelPath(relPath)
	if err != nil {
		return nil, err
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("%w: cannot overwrite jail root", ErrIsDirectory)
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return nil, err
	}
	defer func() { _ = jh.Close() }()

	parentFD, parentReal, baseName, err := m.openParentDir(jh, cleanRel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(parentFD) }()

	// Inspect target via AT_SYMLINK_NOFOLLOW to reject symlinks and directories before writing.
	var existingSt unix.Stat_t
	existed := false
	if err := unix.Fstatat(parentFD, baseName, &existingSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		switch existingSt.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			return nil, fmt.Errorf("%w: %s", ErrIsDirectory, cleanRel)
		case unix.S_IFLNK:
			return nil, fmt.Errorf("%w: refusing atomic write over symlink %s", ErrPathEscape, cleanRel)
		case unix.S_IFREG:
			existed = true
		default:
			return nil, fmt.Errorf("%w: refusing write over special file %s", ErrInvalidPath, cleanRel)
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return nil, mapOSError(err)
	}

	tmpFD, tmpName, tmpFullPath, err := m.createTempFileBeneath(parentFD, parentReal, ".hp-atomic-", mode)
	if err != nil {
		return nil, err
	}
	tmpFile := os.NewFile(uintptr(tmpFD), tmpFullPath)
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmpFile.Close()
			_ = unix.Unlinkat(parentFD, tmpName, 0)
		}
	}()

	hasher := sha256.New()
	written, err := copyWithContextAndLimit(ctx, io.MultiWriter(tmpFile, hasher), r, limit)
	if err != nil {
		return nil, err
	}
	if err := tmpFile.Sync(); err != nil {
		return nil, fmt.Errorf("sync temp file: %w", err)
	}
	if err := unix.Fchmod(int(tmpFile.Fd()), uint32(mode&fs.ModePerm)); err != nil {
		return nil, fmt.Errorf("chmod temp file: %w", err)
	}
	if err := m.applyOwnershipFD(int(tmpFile.Fd()), tmpFullPath, jh.uid, jh.gid); err != nil {
		return nil, err
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("close temp file: %w", err)
	}

	var backupRel string
	if createBackup && existed {
		bakName, err := m.createBackupFile(ctx, jh, parentFD, parentReal, baseName, fs.FileMode(existingSt.Mode&0o777))
		if err != nil {
			return nil, err
		}
		if len(parts) > 1 {
			backupRel = strings.Join(parts[:len(parts)-1], "/") + "/" + bakName
		} else {
			backupRel = bakName
		}
	}

	// Re-verify target is still not a symlink right before rename.
	var preRenameSt unix.Stat_t
	if err := unix.Fstatat(parentFD, baseName, &preRenameSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if (preRenameSt.Mode & unix.S_IFMT) == unix.S_IFLNK {
			return nil, fmt.Errorf("%w: target %s became a symlink before rename", ErrPathEscape, cleanRel)
		}
	}

	if err := unix.Renameat(parentFD, tmpName, parentFD, baseName); err != nil {
		return nil, fmt.Errorf("atomic rename %s: %w", cleanRel, mapOSError(err))
	}
	cleanupTmp = false
	_ = unix.Fsync(parentFD)

	var finalSt unix.Stat_t
	modTime := m.nowFn().UTC()
	if err := unix.Fstatat(parentFD, baseName, &finalSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		modTime = time.Unix(finalSt.Mtim.Sec, finalSt.Mtim.Nsec).UTC()
	}

	return &WriteFileResult{
		RelPath:       cleanRel,
		Size:          written,
		SHA256:        hex.EncodeToString(hasher.Sum(nil)),
		ModeOctal:     fmt.Sprintf("%04o", mode&fs.ModePerm),
		ModTime:       modTime,
		BackupRelPath: backupRel,
	}, nil
}

func (m *Manager) createBackupFile(ctx context.Context, jh *jailHandle, parentFD int, parentReal, baseName string, origPerm fs.FileMode) (string, error) {
	if origPerm == 0 {
		origPerm = DefaultFileMode
	}
	origPerm &= fs.ModePerm

	srcFD, srcFull, err := m.openBeneath(parentFD, parentReal, baseName, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	srcFile := os.NewFile(uintptr(srcFD), srcFull)
	defer func() { _ = srcFile.Close() }()

	var srcSt unix.Stat_t
	if err := unix.Fstat(int(srcFile.Fd()), &srcSt); err != nil {
		return "", mapOSError(err)
	}
	if (srcSt.Mode & unix.S_IFMT) != unix.S_IFREG {
		return "", fmt.Errorf("%w: backup source %s is not a regular file", ErrInvalidPath, baseName)
	}
	if srcSt.Size > m.maxStreamBytes {
		return "", fmt.Errorf("%w: backup source %s exceeds max stream bytes", ErrFileTooLarge, baseName)
	}

	ts := m.nowFn().UTC().Format("20060102T150405Z")
	bakName := fmt.Sprintf("%s.bak.%s", baseName, ts)
	var existsSt unix.Stat_t
	if err := unix.Fstatat(parentFD, bakName, &existsSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		suffix, rErr := randomHex(4)
		if rErr != nil {
			return "", rErr
		}
		bakName = fmt.Sprintf("%s.bak.%s-%s", baseName, ts, suffix)
	}

	tmpFD, tmpName, tmpFull, err := m.createTempFileBeneath(parentFD, parentReal, ".hp-bak-", origPerm)
	if err != nil {
		return "", err
	}
	tmpFile := os.NewFile(uintptr(tmpFD), tmpFull)
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmpFile.Close()
			_ = unix.Unlinkat(parentFD, tmpName, 0)
		}
	}()

	if _, err := copyWithContextAndLimit(ctx, tmpFile, srcFile, m.maxStreamBytes); err != nil {
		return "", err
	}
	if err := tmpFile.Sync(); err != nil {
		return "", fmt.Errorf("sync backup file: %w", err)
	}
	if err := unix.Fchmod(int(tmpFile.Fd()), uint32(origPerm)); err != nil {
		return "", fmt.Errorf("chmod backup file: %w", err)
	}
	if err := m.applyOwnershipFD(int(tmpFile.Fd()), tmpFull, jh.uid, jh.gid); err != nil {
		return "", err
	}
	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("close backup file: %w", err)
	}

	if err := unix.Renameat(parentFD, tmpName, parentFD, bakName); err != nil {
		return "", fmt.Errorf("rename backup file: %w", mapOSError(err))
	}
	cleanup = false
	return bakName, nil
}

// CreateEntry creates a new empty file or directory (creating missing parents for directories)
// strictly inside the jail with validated permissions and target UID/GID ownership.
func (m *Manager) CreateEntry(ctx context.Context, jail Jail, relPath string, isDir bool, mode fs.FileMode) (*FileStat, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if mode == 0 {
		if isDir {
			mode = DefaultDirMode
		} else {
			mode = DefaultFileMode
		}
	}
	if err := validateFileMode(mode); err != nil {
		return nil, err
	}
	cleanRel, parts, err := validateRelPath(relPath)
	if err != nil {
		return nil, err
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("%w: cannot create jail root", ErrInvalidPath)
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return nil, err
	}
	defer func() { _ = jh.Close() }()

	parentRel := strings.Join(parts[:len(parts)-1], "/")
	baseName := parts[len(parts)-1]

	var parentFD int
	var parentReal string
	if isDir {
		parentFD, parentReal, err = m.mkdirAllBeneath(jh, parentRel, DefaultDirMode)
	} else {
		parentFD, parentReal, err = m.openBeneath(jh.fd, jh.rootReal, parentRel, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(parentFD) }()

	if isDir {
		var existingSt unix.Stat_t
		if err := unix.Fstatat(parentFD, baseName, &existingSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			if (existingSt.Mode & unix.S_IFMT) == unix.S_IFLNK {
				return nil, fmt.Errorf("%w: symlink exists at %s", ErrPathEscape, cleanRel)
			}
			return nil, fmt.Errorf("%w: %s", ErrAlreadyExists, cleanRel)
		} else if !errors.Is(err, unix.ENOENT) {
			return nil, mapOSError(err)
		}

		if err := unix.Mkdirat(parentFD, baseName, uint32(mode&fs.ModePerm)); err != nil {
			return nil, mapOSError(err)
		}
		dirFD, dirFull, err := m.openBeneath(parentFD, parentReal, baseName, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return nil, err
		}
		if err := unix.Fchmod(dirFD, uint32(mode&fs.ModePerm)); err != nil {
			_ = unix.Close(dirFD)
			return nil, mapOSError(err)
		}
		if err := m.applyOwnershipFD(dirFD, dirFull, jh.uid, jh.gid); err != nil {
			_ = unix.Close(dirFD)
			return nil, err
		}
		_ = unix.Close(dirFD)
		_ = unix.Fsync(parentFD)
	} else {
		var existingSt unix.Stat_t
		if err := unix.Fstatat(parentFD, baseName, &existingSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			if (existingSt.Mode & unix.S_IFMT) == unix.S_IFLNK {
				return nil, fmt.Errorf("%w: symlink exists at %s", ErrPathEscape, cleanRel)
			}
			return nil, fmt.Errorf("%w: %s", ErrAlreadyExists, cleanRel)
		} else if !errors.Is(err, unix.ENOENT) {
			return nil, mapOSError(err)
		}

		fd, fullPath, err := m.openBeneath(
			parentFD,
			parentReal,
			baseName,
			unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY,
			uint32(mode&fs.ModePerm),
		)
		if err != nil {
			return nil, err
		}
		f := os.NewFile(uintptr(fd), fullPath)
		if err := unix.Fchmod(int(f.Fd()), uint32(mode&fs.ModePerm)); err != nil {
			_ = f.Close()
			return nil, mapOSError(err)
		}
		if err := m.applyOwnershipFD(int(f.Fd()), fullPath, jh.uid, jh.gid); err != nil {
			_ = f.Close()
			return nil, err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
		_ = unix.Fsync(parentFD)
	}

	return m.StatEntry(ctx, jail, cleanRel)
}

// MoveEntry atomically moves or renames an entry strictly inside the app jail.
func (m *Manager) MoveEntry(ctx context.Context, jail Jail, srcRel, dstRel string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	srcClean, srcParts, err := validateRelPath(srcRel)
	if err != nil {
		return err
	}
	dstClean, dstParts, err := validateRelPath(dstRel)
	if err != nil {
		return err
	}
	if len(srcParts) == 0 || len(dstParts) == 0 {
		return fmt.Errorf("%w: cannot move jail root", ErrInvalidPath)
	}
	if srcClean == dstClean {
		return nil
	}
	if strings.HasPrefix(dstClean, srcClean+"/") {
		return fmt.Errorf("%w: cannot move %q into its own subdirectory %q", ErrInvalidPath, srcClean, dstClean)
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return err
	}
	defer func() { _ = jh.Close() }()

	srcParentFD, srcParentReal, srcBase, err := m.openParentDir(jh, srcClean)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(srcParentFD) }()

	dstParentFD, dstParentReal, dstBase, err := m.openParentDir(jh, dstClean)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dstParentFD) }()

	var srcSt unix.Stat_t
	if err := unix.Fstatat(srcParentFD, srcBase, &srcSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return mapOSError(err)
	}
	switch srcSt.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		target, err := verifySymlinkContained(jh.rootReal, srcParentFD, srcParentReal, srcBase)
		if err != nil {
			return err
		}
		if err := verifyRelocatedSymlinkTarget(jh.rootReal, dstParentReal, target); err != nil {
			return err
		}
	case unix.S_IFDIR:
		srcDirFD, srcDirReal, err := m.openBeneath(srcParentFD, srcParentReal, srcBase, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		dstDirReal := filepath.Join(dstParentReal, dstBase)
		checkErr := m.verifyRelocatedDirSymlinks(ctx, jh, srcDirFD, srcDirReal, dstDirReal, 0)
		_ = unix.Close(srcDirFD)
		if checkErr != nil {
			return checkErr
		}
	}

	var dstSt unix.Stat_t
	if err := unix.Fstatat(dstParentFD, dstBase, &dstSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return fmt.Errorf("%w: destination %s already exists", ErrAlreadyExists, dstClean)
	} else if !errors.Is(err, unix.ENOENT) {
		return mapOSError(err)
	}

	if err := unix.Renameat(srcParentFD, srcBase, dstParentFD, dstBase); err != nil {
		return mapOSError(err)
	}
	_ = unix.Fsync(srcParentFD)
	_ = unix.Fsync(dstParentFD)
	return nil
}

func (m *Manager) verifyRelocatedDirSymlinks(ctx context.Context, jh *jailHandle, srcDirFD int, srcDirReal, dstDirReal string, depth int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > copyMaxDepth {
		return fmt.Errorf("%w: move directory depth exceeds %d", ErrInvalidPath, copyMaxDepth)
	}

	dupFD, err := unix.FcntlInt(uintptr(srcDirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return mapOSError(err)
	}
	dirFile := os.NewFile(uintptr(dupFD), srcDirReal)
	names, readErr := dirFile.Readdirnames(-1)
	_ = dirFile.Close()
	if readErr != nil {
		return mapOSError(readErr)
	}

	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		var st unix.Stat_t
		if err := unix.Fstatat(srcDirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return mapOSError(err)
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			target, err := verifySymlinkContained(jh.rootReal, srcDirFD, srcDirReal, name)
			if err != nil {
				return err
			}
			if err := verifyRelocatedSymlinkTarget(jh.rootReal, dstDirReal, target); err != nil {
				return err
			}
		case unix.S_IFDIR:
			subFD, subReal, err := m.openBeneath(srcDirFD, srcDirReal, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
			if err != nil {
				return err
			}
			subErr := m.verifyRelocatedDirSymlinks(ctx, jh, subFD, subReal, filepath.Join(dstDirReal, name), depth+1)
			_ = unix.Close(subFD)
			if subErr != nil {
				return subErr
			}
		}
	}
	return nil
}

type copyBudget struct {
	maxBytes int64
	bytes    int64
	maxFiles int
	files    int
}

// CopyEntry recursively copies a file or directory strictly within the app jail without
// ever following escaping symlinks. Strips special mode bits and applies app UID/GID.
func (m *Manager) CopyEntry(ctx context.Context, jail Jail, srcRel, dstRel string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	srcClean, srcParts, err := validateRelPath(srcRel)
	if err != nil {
		return err
	}
	dstClean, dstParts, err := validateRelPath(dstRel)
	if err != nil {
		return err
	}
	if len(srcParts) == 0 || len(dstParts) == 0 {
		return fmt.Errorf("%w: cannot copy jail root", ErrInvalidPath)
	}
	if srcClean == dstClean || strings.HasPrefix(dstClean, srcClean+"/") {
		return fmt.Errorf("%w: cannot copy %q into itself or descendant %q", ErrInvalidPath, srcClean, dstClean)
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return err
	}
	defer func() { _ = jh.Close() }()

	srcParentFD, srcParentReal, srcBase, err := m.openParentDir(jh, srcClean)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(srcParentFD) }()

	dstParentFD, dstParentReal, dstBase, err := m.openParentDir(jh, dstClean)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dstParentFD) }()

	var dstSt unix.Stat_t
	if err := unix.Fstatat(dstParentFD, dstBase, &dstSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return fmt.Errorf("%w: destination %s already exists", ErrAlreadyExists, dstClean)
	} else if !errors.Is(err, unix.ENOENT) {
		return mapOSError(err)
	}

	budget := &copyBudget{
		maxBytes: m.maxStreamBytes,
		maxFiles: m.maxArchiveFiles,
	}

	if err := m.copyNodeFD(ctx, jh, srcParentFD, srcParentReal, srcBase, dstParentFD, dstParentReal, dstBase, 0, budget); err != nil {
		// Clean up partial destination on error without following symlinks.
		_ = m.removeEntryFD(dstParentFD, dstParentReal, dstBase)
		return err
	}
	_ = unix.Fsync(dstParentFD)
	return nil
}

func (m *Manager) copyNodeFD(
	ctx context.Context,
	jh *jailHandle,
	srcParentFD int,
	srcParentReal, srcName string,
	dstParentFD int,
	dstParentReal, dstName string,
	depth int,
	budget *copyBudget,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > copyMaxDepth {
		return fmt.Errorf("%w: copy depth exceeds %d", ErrInvalidPath, copyMaxDepth)
	}
	budget.files++
	if budget.files > budget.maxFiles {
		return fmt.Errorf("%w: copy entry count exceeds %d", ErrFileTooLarge, budget.maxFiles)
	}

	var st unix.Stat_t
	if err := unix.Fstatat(srcParentFD, srcName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return mapOSError(err)
	}

	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		// Never follow symlinks; reject escaping symlinks fail-closed at BOTH source and destination
		// before recreating safe internal symlinks.
		target, err := verifySymlinkContained(jh.rootReal, srcParentFD, srcParentReal, srcName)
		if err != nil {
			return err
		}
		if err := verifyRelocatedSymlinkTarget(jh.rootReal, dstParentReal, target); err != nil {
			return err
		}
		if err := unix.Symlinkat(target, dstParentFD, dstName); err != nil {
			return mapOSError(err)
		}
		if _, err := verifySymlinkContained(jh.rootReal, dstParentFD, dstParentReal, dstName); err != nil {
			_ = unix.Unlinkat(dstParentFD, dstName, 0)
			return err
		}
		return m.applyOwnershipLchown(filepath.Join(dstParentReal, dstName), jh.uid, jh.gid)

	case unix.S_IFREG:
		safeMode := fs.FileMode(st.Mode) & fs.ModePerm
		if safeMode == 0 {
			safeMode = DefaultFileMode
		}
		remaining := budget.maxBytes - budget.bytes
		if remaining < 0 || st.Size > remaining {
			return fmt.Errorf("%w: copy size exceeds %d bytes", ErrFileTooLarge, budget.maxBytes)
		}

		srcFD, srcFull, err := m.openBeneath(srcParentFD, srcParentReal, srcName, unix.O_RDONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		srcFile := os.NewFile(uintptr(srcFD), srcFull)
		defer func() { _ = srcFile.Close() }()

		dstFD, dstFull, err := m.openBeneath(
			dstParentFD,
			dstParentReal,
			dstName,
			unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY,
			uint32(safeMode),
		)
		if err != nil {
			return err
		}
		dstFile := os.NewFile(uintptr(dstFD), dstFull)

		n, copyErr := copyWithContextAndLimit(ctx, dstFile, srcFile, remaining)
		if copyErr != nil {
			_ = dstFile.Close()
			return copyErr
		}
		budget.bytes += n

		if err := dstFile.Sync(); err != nil {
			_ = dstFile.Close()
			return err
		}
		if err := unix.Fchmod(int(dstFile.Fd()), uint32(safeMode)); err != nil {
			_ = dstFile.Close()
			return mapOSError(err)
		}
		if err := m.applyOwnershipFD(int(dstFile.Fd()), dstFull, jh.uid, jh.gid); err != nil {
			_ = dstFile.Close()
			return err
		}
		return dstFile.Close()

	case unix.S_IFDIR:
		finalMode := fs.FileMode(st.Mode) & fs.ModePerm
		if finalMode == 0 {
			finalMode = DefaultDirMode
		}
		// Ensure owner rwx while populating directory, then restore finalMode at end.
		workMode := finalMode | 0o700

		srcDirFD, srcDirReal, err := m.openBeneath(srcParentFD, srcParentReal, srcName, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		srcDirFile := os.NewFile(uintptr(srcDirFD), srcDirReal)
		defer func() { _ = srcDirFile.Close() }()

		if err := unix.Mkdirat(dstParentFD, dstName, uint32(workMode)); err != nil {
			return mapOSError(err)
		}
		dstDirFD, dstDirReal, err := m.openBeneath(dstParentFD, dstParentReal, dstName, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(dstDirFD) }()

		names, err := srcDirFile.Readdirnames(-1)
		if err != nil {
			return mapOSError(err)
		}
		for _, child := range names {
			if err := m.copyNodeFD(ctx, jh, int(srcDirFile.Fd()), srcDirReal, child, dstDirFD, dstDirReal, child, depth+1, budget); err != nil {
				return err
			}
		}

		if err := unix.Fchmod(dstDirFD, uint32(finalMode)); err != nil {
			return mapOSError(err)
		}
		if err := m.applyOwnershipFD(dstDirFD, dstDirReal, jh.uid, jh.gid); err != nil {
			return err
		}
		return nil

	default:
		return fmt.Errorf("%w: cannot copy special file %q", ErrInvalidPath, srcName)
	}
}

// ChmodEntries updates POSIX permissions on one or more jailed entries, optionally recursively.
// Rejects setuid/setgid/sticky bits (07000) and any non-permission bits fail-closed with ErrForbiddenMode.
func (m *Manager) ChmodEntries(ctx context.Context, jail Jail, relPaths []string, mode fs.FileMode, recursive bool) (*ChmodResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateFileMode(mode); err != nil {
		return nil, err
	}
	if len(relPaths) == 0 {
		return nil, fmt.Errorf("%w: at least one path is required", ErrInvalidPath)
	}

	// Pre-validate all paths before mutating anything.
	cleanPaths := make([]string, 0, len(relPaths))
	for _, rp := range relPaths {
		cleanRel, parts, err := validateRelPath(rp)
		if err != nil {
			return nil, err
		}
		if len(parts) == 0 {
			return nil, fmt.Errorf("%w: cannot chmod jail root", ErrInvalidPath)
		}
		cleanPaths = append(cleanPaths, cleanRel)
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return nil, err
	}
	defer func() { _ = jh.Close() }()

	updated := 0
	for _, cleanRel := range cleanPaths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		parentFD, parentReal, baseName, err := m.openParentDir(jh, cleanRel)
		if err != nil {
			return nil, err
		}

		count, chErr := m.chmodEntryFD(ctx, parentFD, parentReal, baseName, mode, recursive, true, 0)
		_ = unix.Close(parentFD)
		if chErr != nil {
			return nil, chErr
		}
		updated += count
	}

	return &ChmodResult{
		ModeOctal:    fmt.Sprintf("%04o", mode&fs.ModePerm),
		UpdatedCount: updated,
	}, nil
}

func (m *Manager) chmodEntryFD(ctx context.Context, parentFD int, parentReal, name string, mode fs.FileMode, recursive, failOnSymlink bool, depth int) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if depth > copyMaxDepth {
		return 0, fmt.Errorf("%w: chmod recursion depth exceeds %d", ErrInvalidPath, copyMaxDepth)
	}

	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return 0, mapOSError(err)
	}

	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		if failOnSymlink {
			return 0, fmt.Errorf("%w: refusing chmod on symlink %q", ErrPathEscape, name)
		}
		return 0, nil

	case unix.S_IFDIR:
		updated := 0
		if recursive {
			dirFD, dirReal, err := m.openBeneath(parentFD, parentReal, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
			if err != nil {
				return 0, err
			}
			dirFile := os.NewFile(uintptr(dirFD), dirReal)
			names, readErr := dirFile.Readdirnames(-1)
			if readErr != nil {
				_ = dirFile.Close()
				return 0, mapOSError(readErr)
			}
			for _, child := range names {
				n, cErr := m.chmodEntryFD(ctx, int(dirFile.Fd()), dirReal, child, mode, true, false, depth+1)
				if cErr != nil {
					_ = dirFile.Close()
					return updated, cErr
				}
				updated += n
			}
			// Apply chmod to the directory itself AFTER processing children (post-order).
			if err := unix.Fchmod(int(dirFile.Fd()), uint32(mode&fs.ModePerm)); err != nil {
				_ = dirFile.Close()
				return updated, mapOSError(err)
			}
			_ = dirFile.Close()
			return updated + 1, nil
		}

		if err := m.fchmodNoFollow(parentFD, parentReal, name, mode); err != nil {
			return 0, err
		}
		return 1, nil

	case unix.S_IFREG:
		if err := m.fchmodNoFollow(parentFD, parentReal, name, mode); err != nil {
			return 0, err
		}
		return 1, nil

	default:
		return 0, fmt.Errorf("%w: cannot chmod special file %q", ErrInvalidPath, name)
	}
}

func (m *Manager) fchmodNoFollow(parentFD int, parentReal, name string, mode fs.FileMode) error {
	fd, _, err := m.openBeneath(parentFD, parentReal, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err == nil {
		chErr := unix.Fchmod(fd, uint32(mode&fs.ModePerm))
		_ = unix.Close(fd)
		return mapOSError(chErr)
	}
	if !errors.Is(err, unix.EACCES) {
		return err
	}
	// Fallback for unreadable (e.g. 0000) non-symlink files when unprivileged.
	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return mapOSError(err)
	}
	if (st.Mode & unix.S_IFMT) == unix.S_IFLNK {
		return fmt.Errorf("%w: refusing chmod on symlink %q", ErrPathEscape, name)
	}
	if err := unix.Fchmodat(parentFD, name, uint32(mode&fs.ModePerm), unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
			// Re-verify non-symlink immediately before fallback fchmodat.
			if err := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return mapOSError(err)
			}
			if (st.Mode & unix.S_IFMT) == unix.S_IFLNK {
				return fmt.Errorf("%w: refusing chmod on symlink %q", ErrPathEscape, name)
			}
			return mapOSError(unix.Fchmodat(parentFD, name, uint32(mode&fs.ModePerm), 0))
		}
		return mapOSError(err)
	}
	return nil
}

// IsBinaryContent reports whether data appears to be binary rather than valid UTF-8 text.
func IsBinaryContent(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	sample := data
	truncated := false
	if len(sample) > binarySniffBytes {
		sample = sample[:binarySniffBytes]
		truncated = true
	}

	if bytes.IndexByte(sample, 0x00) >= 0 {
		return true
	}

	// When checking a truncated prefix, strip trailing partial UTF-8 bytes so valid multi-byte
	// runes split at binarySniffBytes are not misclassified as binary.
	utf8Sample := sample
	if truncated {
		utf8Sample = trimIncompleteUTF8Tail(sample)
	}
	if !utf8.Valid(utf8Sample) {
		return true
	}
	// If the full buffer was already small enough, validate the entire buffer.
	if !truncated && !utf8.Valid(data) {
		return true
	}

	suspiciousCtrl := 0
	for _, b := range sample {
		if b < 0x20 && b != '\t' && b != '\n' && b != '\r' && b != '\f' && b != '\v' && b != 0x1b {
			suspiciousCtrl++
		}
	}
	return suspiciousCtrl >= 4 || (suspiciousCtrl > 0 && suspiciousCtrl*100/len(sample) >= 5)
}

func trimIncompleteUTF8Tail(b []byte) []byte {
	n := len(b)
	for i := 1; i <= 3 && i <= n; i++ {
		c := b[n-i]
		if c&0x80 == 0 {
			// ASCII byte; no incomplete rune spans the end.
			return b
		}
		if c&0xC0 != 0x80 {
			// Found leading byte of last UTF-8 sequence.
			var expected int
			switch {
			case c&0xE0 == 0xC0:
				expected = 2
			case c&0xF0 == 0xE0:
				expected = 3
			case c&0xF8 == 0xF0:
				expected = 4
			default:
				return b
			}
			if i < expected {
				return b[:n-i]
			}
			return b
		}
	}
	return b
}

func (m *Manager) statToFileEntry(name, relPath string, st *unix.Stat_t, jh *jailHandle) FileEntry {
	isDir := (st.Mode & unix.S_IFMT) == unix.S_IFDIR
	isSymlink := (st.Mode & unix.S_IFMT) == unix.S_IFLNK
	perm := fs.FileMode(st.Mode) & fs.ModePerm

	mimeType := "application/octet-stream"
	if isDir {
		mimeType = "inode/directory"
	} else if isSymlink {
		mimeType = "inode/symlink"
	}

	return FileEntry{
		Name:      name,
		RelPath:   relPath,
		IsDir:     isDir,
		IsSymlink: isSymlink,
		Size:      st.Size,
		ModeOctal: fmt.Sprintf("%04o", perm),
		Mode:      perm,
		UID:       st.Uid,
		GID:       st.Gid,
		ModTime:   time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC(),
		MimeType:  mimeType,
		Writable:  computeWritable(st, perm, isSymlink, jh),
	}
}

func computeWritable(st *unix.Stat_t, perm fs.FileMode, isSymlink bool, jh *jailHandle) bool {
	if isSymlink {
		return false
	}
	fileType := st.Mode & unix.S_IFMT
	if fileType != unix.S_IFREG && fileType != unix.S_IFDIR {
		return false
	}
	if jh.uid > 0 {
		if st.Uid == uint32(jh.uid) {
			return perm&0o200 != 0
		}
		if jh.gid > 0 && st.Gid == uint32(jh.gid) {
			return perm&0o020 != 0
		}
		return perm&0o002 != 0
	}
	euid := uint32(os.Geteuid())
	if euid == 0 {
		return true
	}
	if st.Uid == euid {
		return perm&0o200 != 0
	}
	if st.Gid == uint32(os.Getegid()) {
		return perm&0o020 != 0
	}
	return perm&0o002 != 0
}

func detectMimeFromName(name string) string {
	lowerBase := strings.ToLower(path.Base(name))
	if lowerBase == "dockerfile" || lowerBase == "makefile" || lowerBase == ".env" || strings.HasPrefix(lowerBase, ".env.") {
		return "text/plain; charset=utf-8"
	}
	ext := strings.ToLower(filepath.Ext(name))
	if ext != "" {
		if mt, ok := customMimeByExt[ext]; ok {
			return mt
		}
		if mt := mime.TypeByExtension(ext); mt != "" {
			return mt
		}
	}
	return ""
}

func detectMimeFromNameAndSample(name string, sample []byte) string {
	if mt := detectMimeFromName(name); mt != "" {
		return mt
	}
	if len(sample) == 0 {
		return "text/plain; charset=utf-8"
	}
	sniff := sample
	if len(sniff) > 512 {
		sniff = sniff[:512]
	}
	return http.DetectContentType(sniff)
}

func (m *Manager) detectMimeForDirEntry(dirFD int, dirReal, name string, size int64) string {
	if mt := detectMimeFromName(name); mt != "" {
		return mt
	}
	if size == 0 {
		return "text/plain; charset=utf-8"
	}
	fd, fullPath, err := m.openBeneath(dirFD, dirReal, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return "application/octet-stream"
	}
	f := os.NewFile(uintptr(fd), fullPath)
	defer func() { _ = f.Close() }()

	buf := make([]byte, 512)
	n, _ := f.Read(buf)
	if n == 0 {
		return "application/octet-stream"
	}
	return http.DetectContentType(buf[:n])
}

func (m *Manager) hashRegularFileFD(ctx context.Context, parentFD int, parentReal, baseName string, limit int64) (string, error) {
	fd, fullPath, err := m.openBeneath(parentFD, parentReal, baseName, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), fullPath)
	defer func() { _ = f.Close() }()

	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return "", mapOSError(err)
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return "", nil
	}

	h := sha256.New()
	n, err := copyWithContextAndLimit(ctx, h, f, limit)
	if err != nil {
		if errors.Is(err, ErrFileTooLarge) {
			return "", nil
		}
		return "", err
	}
	_ = n
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readAllWithContext(ctx context.Context, r io.Reader, maxRead int64) ([]byte, error) {
	var buf bytes.Buffer
	chunk := make([]byte, streamChunkSize)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		toRead := int64(len(chunk))
		if maxRead-total < toRead {
			toRead = maxRead - total
		}
		if toRead <= 0 {
			break
		}
		n, err := r.Read(chunk[:toRead])
		if n > 0 {
			buf.Write(chunk[:n])
			total += int64(n)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

func copyWithContextAndLimit(ctx context.Context, dst io.Writer, src io.Reader, limit int64) (int64, error) {
	buf := make([]byte, streamChunkSize)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, readErr := src.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > limit {
				return total, fmt.Errorf("%w: data exceeds limit of %d bytes", ErrFileTooLarge, limit)
			}
			written := 0
			for written < n {
				w, writeErr := dst.Write(buf[written:n])
				written += w
				if writeErr != nil {
					return total, writeErr
				}
			}
		}
		if errors.Is(readErr, io.EOF) {
			return total, nil
		}
		if readErr != nil {
			return total, readErr
		}
	}
}
