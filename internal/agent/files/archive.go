package files

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const archiveMaxDepth = 64

type archiveBudget struct {
	maxBytes int64
	bytes    int64
	maxFiles int
	files    int
}

// CompressEntries streams relPaths inside the jail into a zip or tar.gz archive written atomically
// to dstArchiveRel. Enforces safe size/file bounds, strips special mode bits, never follows symlinks,
// and fails closed with ErrPathEscape on escaping symlinks.
func (m *Manager) CompressEntries(ctx context.Context, jail Jail, relPaths []string, dstArchiveRel string, format ArchiveFormat) (*ArchiveResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if format != ArchiveFormatZip && format != ArchiveFormatTarGz {
		return nil, fmt.Errorf("%w: %q (supported: zip, tar.gz)", ErrUnsupportedFormat, format)
	}
	if len(relPaths) == 0 {
		return nil, fmt.Errorf("%w: at least one source path is required", ErrInvalidPath)
	}

	dstClean, dstParts, err := validateRelPath(dstArchiveRel)
	if err != nil {
		return nil, err
	}
	if len(dstParts) == 0 {
		return nil, fmt.Errorf("%w: destination archive path cannot be jail root", ErrInvalidPath)
	}

	srcCleans := make([]string, 0, len(relPaths))
	for _, rp := range relPaths {
		cleanRel, _, err := validateRelPath(rp)
		if err != nil {
			return nil, err
		}
		srcCleans = append(srcCleans, cleanRel)
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return nil, err
	}
	defer func() { _ = jh.Close() }()

	dstParentFD, dstParentReal, dstBase, err := m.openParentDir(jh, dstClean)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(dstParentFD) }()

	var existingDst unix.Stat_t
	if err := unix.Fstatat(dstParentFD, dstBase, &existingDst, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if (existingDst.Mode & unix.S_IFMT) == unix.S_IFLNK {
			return nil, fmt.Errorf("%w: refusing to overwrite symlink %s", ErrPathEscape, dstClean)
		}
		if (existingDst.Mode & unix.S_IFMT) == unix.S_IFDIR {
			return nil, fmt.Errorf("%w: destination %s is a directory", ErrIsDirectory, dstClean)
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return nil, mapOSError(err)
	}

	tmpFD, tmpName, tmpFull, err := m.createTempFileBeneath(dstParentFD, dstParentReal, ".hp-archive-", DefaultFileMode)
	if err != nil {
		return nil, err
	}
	tmpFile := os.NewFile(uintptr(tmpFD), tmpFull)
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmpFile.Close()
			_ = unix.Unlinkat(dstParentFD, tmpName, 0)
		}
	}()

	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(tmpFile, hasher)}
	budget := &archiveBudget{
		maxBytes: m.maxArchiveBytes,
		maxFiles: m.maxArchiveFiles,
	}

	var entryCount int
	switch format {
	case ArchiveFormatZip:
		zw := zip.NewWriter(cw)
		for _, srcClean := range srcCleans {
			if err := m.addPathToZip(ctx, jh, zw, srcClean, dstClean, tmpName, budget, &entryCount); err != nil {
				_ = zw.Close()
				return nil, err
			}
		}
		if err := zw.Close(); err != nil {
			return nil, fmt.Errorf("finalize zip archive: %w", err)
		}

	case ArchiveFormatTarGz:
		gzw := gzip.NewWriter(cw)
		tw := tar.NewWriter(gzw)
		for _, srcClean := range srcCleans {
			if err := m.addPathToTar(ctx, jh, tw, srcClean, dstClean, tmpName, budget, &entryCount); err != nil {
				_ = tw.Close()
				_ = gzw.Close()
				return nil, err
			}
		}
		if err := tw.Close(); err != nil {
			_ = gzw.Close()
			return nil, fmt.Errorf("finalize tar archive: %w", err)
		}
		if err := gzw.Close(); err != nil {
			return nil, fmt.Errorf("finalize gzip stream: %w", err)
		}
	}

	if err := tmpFile.Sync(); err != nil {
		return nil, fmt.Errorf("sync archive file: %w", err)
	}
	if err := unix.Fchmod(int(tmpFile.Fd()), uint32(DefaultFileMode)); err != nil {
		return nil, mapOSError(err)
	}
	if err := m.applyOwnershipFD(int(tmpFile.Fd()), tmpFull, jh.uid, jh.gid); err != nil {
		return nil, err
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("close archive file: %w", err)
	}

	if err := unix.Renameat(dstParentFD, tmpName, dstParentFD, dstBase); err != nil {
		return nil, mapOSError(err)
	}
	cleanupTmp = false
	_ = unix.Fsync(dstParentFD)

	return &ArchiveResult{
		RelPath:    dstClean,
		Format:     format,
		SizeBytes:  cw.n,
		EntryCount: entryCount,
		SHA256:     hex.EncodeToString(hasher.Sum(nil)),
	}, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type archiveEntrySink func(archivePath string, st *unix.Stat_t, file *os.File) error

func (m *Manager) addPathToZip(ctx context.Context, jh *jailHandle, zw *zip.Writer, srcClean, dstClean, tmpName string, budget *archiveBudget, count *int) error {
	sink := func(archivePath string, st *unix.Stat_t, file *os.File) error {
		modTime := time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC()
		if (st.Mode & unix.S_IFMT) == unix.S_IFDIR {
			hdr := &zip.FileHeader{
				Name:     strings.TrimSuffix(archivePath, "/") + "/",
				Method:   zip.Store,
				Modified: modTime,
			}
			hdr.SetMode(fs.ModeDir | (fs.FileMode(st.Mode) & fs.ModePerm))
			if _, err := zw.CreateHeader(hdr); err != nil {
				return err
			}
			*count++
			return nil
		}
		hdr := &zip.FileHeader{
			Name:     archivePath,
			Method:   zip.Deflate,
			Modified: modTime,
		}
		hdr.SetMode(fs.FileMode(st.Mode) & fs.ModePerm)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		remaining := budget.maxBytes - budget.bytes
		n, err := copyWithContextAndLimit(ctx, w, file, remaining)
		if err != nil {
			if errors.Is(err, ErrFileTooLarge) {
				return fmt.Errorf("%w: archive input exceeds %d bytes", ErrArchiveTooLarge, budget.maxBytes)
			}
			return err
		}
		budget.bytes += n
		*count++
		return nil
	}
	return m.walkArchiveSource(ctx, jh, srcClean, dstClean, tmpName, budget, sink)
}

func (m *Manager) addPathToTar(ctx context.Context, jh *jailHandle, tw *tar.Writer, srcClean, dstClean, tmpName string, budget *archiveBudget, count *int) error {
	sink := func(archivePath string, st *unix.Stat_t, file *os.File) error {
		modTime := time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC()
		if (st.Mode & unix.S_IFMT) == unix.S_IFDIR {
			hdr := &tar.Header{
				Name:     strings.TrimSuffix(archivePath, "/") + "/",
				Typeflag: tar.TypeDir,
				Mode:     int64(st.Mode & 0o777),
				ModTime:  modTime,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			*count++
			return nil
		}
		remaining := budget.maxBytes - budget.bytes
		if st.Size > remaining {
			return fmt.Errorf("%w: archive input exceeds %d bytes", ErrArchiveTooLarge, budget.maxBytes)
		}
		hdr := &tar.Header{
			Name:     archivePath,
			Typeflag: tar.TypeReg,
			Size:     st.Size,
			Mode:     int64(st.Mode & 0o777),
			ModTime:  modTime,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		n, err := copyWithContextAndLimit(ctx, tw, io.LimitReader(file, st.Size), remaining)
		if err != nil {
			if errors.Is(err, ErrFileTooLarge) {
				return fmt.Errorf("%w: archive input exceeds %d bytes", ErrArchiveTooLarge, budget.maxBytes)
			}
			return err
		}
		if n != st.Size {
			return fmt.Errorf("short read archiving %s: got %d expected %d", archivePath, n, st.Size)
		}
		budget.bytes += n
		*count++
		return nil
	}
	return m.walkArchiveSource(ctx, jh, srcClean, dstClean, tmpName, budget, sink)
}

func (m *Manager) walkArchiveSource(ctx context.Context, jh *jailHandle, srcClean, dstClean, tmpName string, budget *archiveBudget, sink archiveEntrySink) error {
	if srcClean == "" {
		// Compressing entire jail root: walk its children directly.
		dirFD, dirReal, err := m.openBeneath(jh.fd, jh.rootReal, "", unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		dirFile := os.NewFile(uintptr(dirFD), dirReal)
		defer func() { _ = dirFile.Close() }()
		names, err := dirFile.Readdirnames(-1)
		if err != nil {
			return mapOSError(err)
		}
		for _, child := range names {
			if child == TrashDirName || child == tmpName || child == dstClean {
				continue
			}
			if err := m.walkArchiveNodeFD(ctx, jh, int(dirFile.Fd()), dirReal, child, child, child, dstClean, tmpName, 0, budget, sink); err != nil {
				return err
			}
		}
		return nil
	}

	parentFD, parentReal, baseName, err := m.openParentDir(jh, srcClean)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(parentFD) }()

	return m.walkArchiveNodeFD(ctx, jh, parentFD, parentReal, baseName, srcClean, srcClean, dstClean, tmpName, 0, budget, sink)
}

func (m *Manager) walkArchiveNodeFD(
	ctx context.Context,
	jh *jailHandle,
	parentFD int,
	parentReal, name, curRel, archiveRel, dstClean, tmpName string,
	depth int,
	budget *archiveBudget,
	sink archiveEntrySink,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > archiveMaxDepth {
		return fmt.Errorf("%w: archive nesting depth exceeds %d", ErrArchiveTooLarge, archiveMaxDepth)
	}
	if curRel == dstClean || name == tmpName {
		return nil
	}

	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return mapOSError(err)
	}

	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		// Fail closed if symlink escapes jail; never archive or follow symlinks.
		if _, err := verifySymlinkContained(jh.rootReal, parentFD, parentReal, name); err != nil {
			return err
		}
		return nil

	case unix.S_IFREG:
		budget.files++
		if budget.files > budget.maxFiles {
			return fmt.Errorf("%w: archive entry count exceeds %d", ErrArchiveTooLarge, budget.maxFiles)
		}
		fd, fullPath, err := m.openBeneath(parentFD, parentReal, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		f := os.NewFile(uintptr(fd), fullPath)
		defer func() { _ = f.Close() }()
		if err := unix.Fstat(int(f.Fd()), &st); err != nil {
			return mapOSError(err)
		}
		if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
			return fmt.Errorf("%w: %s changed type during archiving", ErrPathEscape, curRel)
		}
		return sink(archiveRel, &st, f)

	case unix.S_IFDIR:
		budget.files++
		if budget.files > budget.maxFiles {
			return fmt.Errorf("%w: archive entry count exceeds %d", ErrArchiveTooLarge, budget.maxFiles)
		}
		dirFD, dirReal, err := m.openBeneath(parentFD, parentReal, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		dirFile := os.NewFile(uintptr(dirFD), dirReal)
		defer func() { _ = dirFile.Close() }()

		if err := sink(archiveRel, &st, nil); err != nil {
			return err
		}
		names, err := dirFile.Readdirnames(-1)
		if err != nil {
			return mapOSError(err)
		}
		for _, child := range names {
			childRel := child
			if curRel != "" {
				childRel = curRel + "/" + child
			}
			childArchiveRel := archiveRel + "/" + child
			if childRel == dstClean || child == tmpName {
				continue
			}
			if err := m.walkArchiveNodeFD(ctx, jh, int(dirFile.Fd()), dirReal, child, childRel, childArchiveRel, dstClean, tmpName, depth+1, budget, sink); err != nil {
				return err
			}
		}
		return nil

	default:
		// Skip special files (sockets/FIFOs/devices) safely.
		return nil
	}
}

// ExtractArchive safely extracts a .zip or .tar.gz archive located inside the app jail into dstDirRel.
// Protects fail-closed against zip-slip traversal, absolute paths, symlinks, hardlinks, special files,
// setuid/setgid/sticky mode bits, and zip-bombs exceeding MaxArchiveBytes (default 512 MiB).
func (m *Manager) ExtractArchive(ctx context.Context, jail Jail, archiveRel, dstDirRel string) (*ExtractResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	archClean, archParts, err := validateRelPath(archiveRel)
	if err != nil {
		return nil, err
	}
	if len(archParts) == 0 {
		return nil, fmt.Errorf("%w: archive path cannot be jail root", ErrIsDirectory)
	}
	dstClean, _, err := validateRelPath(dstDirRel)
	if err != nil {
		return nil, err
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return nil, err
	}
	defer func() { _ = jh.Close() }()

	archFD, archFull, err := m.openBeneath(jh.fd, jh.rootReal, archClean, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	archFile := os.NewFile(uintptr(archFD), archFull)
	defer func() { _ = archFile.Close() }()

	var archSt unix.Stat_t
	if err := unix.Fstat(int(archFile.Fd()), &archSt); err != nil {
		return nil, mapOSError(err)
	}
	if (archSt.Mode & unix.S_IFMT) == unix.S_IFDIR {
		return nil, fmt.Errorf("%w: %s", ErrIsDirectory, archClean)
	}
	if (archSt.Mode & unix.S_IFMT) != unix.S_IFREG {
		return nil, fmt.Errorf("%w: archive %s is not a regular file", ErrInvalidPath, archClean)
	}
	if archSt.Size > m.maxArchiveBytes {
		return nil, fmt.Errorf("%w: archive %s (%d bytes) exceeds limit %d", ErrArchiveTooLarge, archClean, archSt.Size, m.maxArchiveBytes)
	}

	format, err := detectArchiveFormat(archClean, archFile)
	if err != nil {
		return nil, err
	}
	if _, err := archFile.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}

	dstDirFD, dstDirReal, err := m.mkdirAllBeneath(jh, dstClean, DefaultDirMode)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(dstDirFD) }()

	switch format {
	case ArchiveFormatZip:
		return m.extractZip(ctx, jh, archFile, archSt.Size, dstClean, dstDirFD, dstDirReal)
	case ArchiveFormatTarGz:
		return m.extractTarGz(ctx, jh, archFile, dstClean, dstDirFD, dstDirReal)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedFormat, archClean)
	}
}

func detectArchiveFormat(name string, f *os.File) (ArchiveFormat, error) {
	lower := strings.ToLower(name)
	var magic [4]byte
	n, _ := f.ReadAt(magic[:], 0)

	isZipMagic := n >= 4 && magic[0] == 'P' && magic[1] == 'K' &&
		((magic[2] == 0x03 && magic[3] == 0x04) || (magic[2] == 0x05 && magic[3] == 0x06) || (magic[2] == 0x07 && magic[3] == 0x08))
	isGzipMagic := n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b

	switch {
	case strings.HasSuffix(lower, ".zip"):
		if !isZipMagic {
			return "", fmt.Errorf("%w: invalid zip header for %s", ErrUnsupportedFormat, name)
		}
		return ArchiveFormatZip, nil
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
		if !isGzipMagic {
			return "", fmt.Errorf("%w: invalid gzip header for %s", ErrUnsupportedFormat, name)
		}
		return ArchiveFormatTarGz, nil
	case isZipMagic:
		return ArchiveFormatZip, nil
	case isGzipMagic:
		return ArchiveFormatTarGz, nil
	default:
		return "", fmt.Errorf("%w: %s", ErrUnsupportedFormat, name)
	}
}

// validateArchiveEntryPath strictly validates an archive member name against zip-slip,
// absolute paths, backslashes, NUL/control chars, and /etc/platform/secrets.
// Returns ("", nil, nil) when the entry refers harmlessly to the archive root ("." or "./").
func validateArchiveEntryPath(raw string) (string, []string, error) {
	if raw == "" || raw == "." || raw == "./" {
		return "", nil, nil
	}
	if len(raw) > maxPathBytes {
		return "", nil, fmt.Errorf("%w: %w: archive entry path too long", ErrPathEscape, ErrArchiveSlip)
	}
	if hasControlOrNul(raw) {
		return "", nil, fmt.Errorf("%w: %w: control/NUL byte in archive entry %q", ErrPathEscape, ErrArchiveSlip, raw)
	}
	if strings.Contains(raw, "\\") {
		return "", nil, fmt.Errorf("%w: %w: backslash forbidden in archive entry %q", ErrPathEscape, ErrArchiveSlip, raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", nil, fmt.Errorf("%w: %w: absolute path %q forbidden in archive", ErrPathEscape, ErrArchiveSlip, raw)
	}
	if isForbiddenPlatformPath(raw) {
		return "", nil, fmt.Errorf("%w: %w: forbidden path %q in archive", ErrPathEscape, ErrArchiveSlip, raw)
	}

	rawSegs := strings.Split(raw, "/")
	parts := make([]string, 0, len(rawSegs))
	for _, seg := range rawSegs {
		if seg == ".." {
			return "", nil, fmt.Errorf("%w: %w: traversal segment \"..\" in archive entry %q", ErrPathEscape, ErrArchiveSlip, raw)
		}
		if seg == "" || seg == "." {
			continue
		}
		if len(seg) > maxSegmentBytes {
			return "", nil, fmt.Errorf("%w: %w: archive entry segment too long", ErrPathEscape, ErrArchiveSlip)
		}
		parts = append(parts, seg)
	}
	if len(parts) > archiveMaxDepth {
		return "", nil, fmt.Errorf("%w: archive entry nesting exceeds %d", ErrArchiveTooLarge, archiveMaxDepth)
	}
	clean := path.Join(parts...)
	if clean == "." || clean == "" {
		return "", nil, nil
	}
	if isForbiddenPlatformPath("/" + clean) {
		return "", nil, fmt.Errorf("%w: %w: forbidden path %q in archive", ErrPathEscape, ErrArchiveSlip, raw)
	}
	return clean, parts, nil
}

func (m *Manager) extractZip(ctx context.Context, jh *jailHandle, archFile *os.File, archSize int64, dstClean string, dstDirFD int, dstDirReal string) (*ExtractResult, error) {
	zr, err := zip.NewReader(archFile, archSize)
	if err != nil {
		return nil, fmt.Errorf("open zip archive: %w", err)
	}

	// Pre-scan all central directory entries fail-closed BEFORE writing anything to disk.
	if len(zr.File) > m.maxArchiveFiles {
		return nil, fmt.Errorf("%w: zip contains %d entries (limit %d)", ErrArchiveTooLarge, len(zr.File), m.maxArchiveFiles)
	}
	var declaredTotal uint64
	for _, zf := range zr.File {
		if _, _, err := validateArchiveEntryPath(zf.Name); err != nil {
			return nil, err
		}
		mode := zf.Mode()
		if mode&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %w: symlink entry %q forbidden in zip archive", ErrPathEscape, ErrArchiveSlip, zf.Name)
		}
		if mode&(os.ModeDevice|os.ModeCharDevice|os.ModeNamedPipe|os.ModeSocket) != 0 {
			return nil, fmt.Errorf("%w: %w: special file entry %q forbidden in zip archive", ErrPathEscape, ErrArchiveSlip, zf.Name)
		}
		if zf.UncompressedSize64 > uint64(m.maxArchiveBytes) || declaredTotal > uint64(m.maxArchiveBytes)-zf.UncompressedSize64 {
			return nil, fmt.Errorf("%w: zip declared uncompressed size exceeds %d bytes", ErrArchiveTooLarge, m.maxArchiveBytes)
		}
		declaredTotal += zf.UncompressedSize64
	}

	res := &ExtractResult{DstDirRel: dstClean}
	for _, zf := range zr.File {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		entryClean, parts, err := validateArchiveEntryPath(zf.Name)
		if err != nil {
			return res, err
		}
		if len(parts) == 0 {
			continue
		}

		isDir := zf.FileInfo().IsDir() || strings.HasSuffix(zf.Name, "/")
		if isDir {
			dirMode := sanitizeExtractedMode(zf.Mode(), true)
			if err := m.ensureSubdirChain(jh, dstDirFD, dstDirReal, parts, dirMode); err != nil {
				return res, err
			}
			res.ExtractedDirs++
			continue
		}

		fileMode := sanitizeExtractedMode(zf.Mode(), false)
		rc, err := zf.Open()
		if err != nil {
			return res, fmt.Errorf("open zip entry %s: %w", entryClean, err)
		}
		remaining := m.maxArchiveBytes - res.TotalBytes
		n, extractErr := m.extractRegularFile(ctx, jh, dstDirFD, dstDirReal, parts, rc, remaining, fileMode)
		_ = rc.Close()
		if extractErr != nil {
			return res, extractErr
		}
		res.TotalBytes += n
		res.ExtractedFiles++
	}

	_ = unix.Fsync(dstDirFD)
	return res, nil
}

func (m *Manager) extractTarGz(ctx context.Context, jh *jailHandle, archFile *os.File, dstClean string, dstDirFD int, dstDirReal string) (*ExtractResult, error) {
	gzr, err := gzip.NewReader(archFile)
	if err != nil {
		return nil, fmt.Errorf("open gzip stream: %w", err)
	}
	defer func() { _ = gzr.Close() }()

	// Bound total decompressed tar stream itself against gzip bombs made of zero padding/headers.
	// Allow headroom for tar 512-byte headers on top of payload budget.
	maxTarStream := m.maxArchiveBytes + int64(m.maxArchiveFiles)*1024 + (1 << 20)
	tr := tar.NewReader(&limitErrReader{
		r:         gzr,
		remaining: maxTarStream,
		limitErr:  fmt.Errorf("%w: decompressed tar stream exceeds safe bound", ErrArchiveTooLarge),
	})

	res := &ExtractResult{DstDirRel: dstClean}
	totalEntries := 0

	for {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return res, fmt.Errorf("read tar header: %w", err)
		}

		// Ignore global PAX headers safely.
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
		}

		totalEntries++
		if totalEntries > m.maxArchiveFiles {
			return res, fmt.Errorf("%w: tar archive exceeds %d entries", ErrArchiveTooLarge, m.maxArchiveFiles)
		}

		// Reject symlinks, hardlinks, and special device/FIFO entries fail-closed BEFORE any write.
		switch hdr.Typeflag {
		case tar.TypeSymlink:
			return res, fmt.Errorf("%w: %w: symlink entry %q -> %q forbidden in tar archive", ErrPathEscape, ErrArchiveSlip, hdr.Name, hdr.Linkname)
		case tar.TypeLink:
			return res, fmt.Errorf("%w: %w: hardlink entry %q -> %q forbidden in tar archive", ErrPathEscape, ErrArchiveSlip, hdr.Name, hdr.Linkname)
		case tar.TypeReg, tar.TypeRegA, tar.TypeDir:
			// Allowed types; validate path below.
		default:
			return res, fmt.Errorf("%w: %w: unsupported tar entry type %q for %q", ErrPathEscape, ErrArchiveSlip, hdr.Typeflag, hdr.Name)
		}

		_, parts, err := validateArchiveEntryPath(hdr.Name)
		if err != nil {
			return res, err
		}
		if len(parts) == 0 {
			continue
		}

		if hdr.Typeflag == tar.TypeDir {
			dirMode := sanitizeExtractedMode(fs.FileMode(hdr.Mode), true)
			if err := m.ensureSubdirChain(jh, dstDirFD, dstDirReal, parts, dirMode); err != nil {
				return res, err
			}
			res.ExtractedDirs++
			continue
		}

		remaining := m.maxArchiveBytes - res.TotalBytes
		if hdr.Size < 0 || hdr.Size > remaining {
			return res, fmt.Errorf("%w: tar entry %q (%d bytes) exceeds extraction limit %d", ErrArchiveTooLarge, hdr.Name, hdr.Size, m.maxArchiveBytes)
		}
		fileMode := sanitizeExtractedMode(fs.FileMode(hdr.Mode), false)
		n, extractErr := m.extractRegularFile(ctx, jh, dstDirFD, dstDirReal, parts, tr, remaining, fileMode)
		if extractErr != nil {
			return res, extractErr
		}
		res.TotalBytes += n
		res.ExtractedFiles++
	}

	_ = unix.Fsync(dstDirFD)
	return res, nil
}

func sanitizeExtractedMode(raw fs.FileMode, isDir bool) fs.FileMode {
	// Strip setuid/setgid/sticky (07000) and all non-perm bits; enforce safe owner access.
	perm := raw & fs.ModePerm
	if isDir {
		if perm == 0 {
			return DefaultDirMode
		}
		// Keep owner rwx so nested entries in the same archive can be extracted cleanly,
		// and strip world-write bits for multi-tenant safety.
		perm = (perm | 0o700) &^ 0o002
		return perm
	}
	if perm == 0 {
		return DefaultFileMode
	}
	// Strip world-write bit on extracted files.
	return perm &^ 0o002
}

func (m *Manager) ensureSubdirChain(jh *jailHandle, rootFD int, rootReal string, parts []string, finalMode fs.FileMode) error {
	curFD, curReal, err := m.openBeneath(rootFD, rootReal, "", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(curFD) }()

	for i, seg := range parts {
		mode := DefaultDirMode
		if i == len(parts)-1 && finalMode != 0 {
			mode = finalMode
		}
		nextFD, nextReal, openErr := m.openBeneath(curFD, curReal, seg, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if openErr == nil {
			_ = unix.Close(curFD)
			curFD = nextFD
			curReal = nextReal
			continue
		}
		if !errors.Is(openErr, ErrNotFound) {
			return openErr
		}
		if mkErr := unix.Mkdirat(curFD, seg, uint32(mode)); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
			return mapOSError(mkErr)
		}
		nextFD, nextReal, openErr = m.openBeneath(curFD, curReal, seg, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if openErr != nil {
			return openErr
		}
		if err := unix.Fchmod(nextFD, uint32(mode)); err != nil {
			_ = unix.Close(nextFD)
			return mapOSError(err)
		}
		if err := m.applyOwnershipFD(nextFD, nextReal, jh.uid, jh.gid); err != nil {
			_ = unix.Close(nextFD)
			return err
		}
		_ = unix.Close(curFD)
		curFD = nextFD
		curReal = nextReal
	}
	return nil
}

func (m *Manager) extractRegularFile(
	ctx context.Context,
	jh *jailHandle,
	rootFD int,
	rootReal string,
	parts []string,
	r io.Reader,
	remainingBytes int64,
	mode fs.FileMode,
) (int64, error) {
	parentParts := parts[:len(parts)-1]
	baseName := parts[len(parts)-1]

	if len(parentParts) > 0 {
		if err := m.ensureSubdirChain(jh, rootFD, rootReal, parentParts, DefaultDirMode); err != nil {
			return 0, err
		}
	}

	parentRel := strings.Join(parentParts, "/")
	parentFD, parentReal, err := m.openBeneath(rootFD, rootReal, parentRel, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(parentFD) }()

	// Refuse extracting over an existing symlink or directory.
	var existingSt unix.Stat_t
	if err := unix.Fstatat(parentFD, baseName, &existingSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if (existingSt.Mode & unix.S_IFMT) == unix.S_IFLNK {
			return 0, fmt.Errorf("%w: %w: refusing to extract over symlink %q", ErrPathEscape, ErrArchiveSlip, filepath.Join(parentRel, baseName))
		}
		if (existingSt.Mode & unix.S_IFMT) == unix.S_IFDIR {
			return 0, fmt.Errorf("%w: cannot extract file over directory %q", ErrIsDirectory, baseName)
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return 0, mapOSError(err)
	}

	tmpFD, tmpName, tmpFull, err := m.createTempFileBeneath(parentFD, parentReal, ".hp-ext-", mode)
	if err != nil {
		return 0, err
	}
	tmpFile := os.NewFile(uintptr(tmpFD), tmpFull)
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmpFile.Close()
			_ = unix.Unlinkat(parentFD, tmpName, 0)
		}
	}()

	n, copyErr := copyWithContextAndLimit(ctx, tmpFile, r, remainingBytes)
	if copyErr != nil {
		if errors.Is(copyErr, ErrFileTooLarge) {
			return n, fmt.Errorf("%w: archive extraction exceeded %d bytes", ErrArchiveTooLarge, m.maxArchiveBytes)
		}
		return n, copyErr
	}
	if err := tmpFile.Sync(); err != nil {
		return n, err
	}
	if err := unix.Fchmod(int(tmpFile.Fd()), uint32(mode&fs.ModePerm)); err != nil {
		return n, mapOSError(err)
	}
	if err := m.applyOwnershipFD(int(tmpFile.Fd()), tmpFull, jh.uid, jh.gid); err != nil {
		return n, err
	}
	if err := tmpFile.Close(); err != nil {
		return n, err
	}

	if err := unix.Renameat(parentFD, tmpName, parentFD, baseName); err != nil {
		return n, mapOSError(err)
	}
	cleanup = false
	return n, nil
}

type limitErrReader struct {
	r         io.Reader
	remaining int64
	limitErr  error
}

func (l *limitErrReader) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		var probe [1]byte
		n, err := l.r.Read(probe[:])
		if n > 0 {
			return 0, l.limitErr
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}
