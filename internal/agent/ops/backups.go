package ops

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	backupEncMagic          = "HPBKENC1"
	backupEncChunkSize      = 64 * 1024 // 64 KiB AEAD chunks
	backupEncNonceSize      = 12
	backupEncHeaderSize     = len(backupEncMagic) + 4 + backupEncNonceSize
	backupEncFlagMore  byte = 0x00
	backupEncFlagFinal byte = 0x01

	maxBackupTarEntries  = 100_000
	maxBackupExtractSize = int64(4) << 30 // 4 GiB safety cap
	maxBackupSymlinkHops = 40

	emptySHA256Hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

var (
	// ErrInvalidEncryptionKey indicates an AES-256 key is neither empty (plaintext) nor 32 bytes.
	ErrInvalidEncryptionKey = errors.New("ops: encryption key must be 32 bytes (AES-256)")
	// ErrEncryptionKeyRequired indicates an encrypted snapshot was opened without a decryption key.
	ErrEncryptionKeyRequired = errors.New("ops: snapshot is encrypted and requires a 32-byte key")
	// ErrUnexpectedPlaintext indicates a decryption key was supplied for an unencrypted snapshot.
	ErrUnexpectedPlaintext = errors.New("ops: expected encrypted snapshot but file is plaintext")
	// ErrChecksumMismatch indicates SHA-256 verification failed.
	ErrChecksumMismatch = errors.New("ops: snapshot SHA-256 checksum mismatch")
	// ErrInvalidSHA256 indicates an invalid or empty expected SHA-256 digest.
	ErrInvalidSHA256 = errors.New("ops: invalid expected SHA-256 digest")
	// ErrBackupTarSlip indicates a tar entry attempts path traversal or absolute extraction.
	ErrBackupTarSlip = errors.New("ops: archive entry attempts path traversal")
	// ErrBackupSymlinkEscape indicates a symlink escapes the archive root.
	ErrBackupSymlinkEscape = errors.New("ops: archive symlink escapes destination root")
	// ErrUnsafeArchiveEntry indicates a disallowed tar entry type (device/FIFO/etc.).
	ErrUnsafeArchiveEntry = errors.New("ops: disallowed archive entry type")
	// ErrArchiveLimitExceeded indicates extraction exceeded entry or byte safety limits.
	ErrArchiveLimitExceeded = errors.New("ops: archive exceeded safety limit")
	// ErrInvalidS3Config indicates S3Client configuration failed validation.
	ErrInvalidS3Config = errors.New("ops: invalid S3 configuration")
	// ErrInvalidS3Key indicates an S3 object key failed validation.
	ErrInvalidS3Key = errors.New("ops: invalid S3 object key")

	s3BucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	sha256Re   = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
)

// SnapshotResult describes a created snapshot archive.
type SnapshotResult struct {
	Path      string
	SHA256    string
	SizeBytes int64
	Encrypted bool
	FileCount int
}

// RestoreResult describes a safely restored snapshot.
type RestoreResult struct {
	TargetDir      string
	AppDir         string
	DBDumpsDir     string
	SHA256         string
	ExtractedFiles int
	ExtractedBytes int64
}

// BackupManager creates and restores deterministic, optionally AES-256-GCM encrypted snapshots.
type BackupManager struct {
	MaxExtractBytes int64
	MaxTarEntries   int
}

// NewBackupManager constructs a BackupManager with safe extraction caps.
func NewBackupManager() *BackupManager {
	return &BackupManager{
		MaxExtractBytes: maxBackupExtractSize,
		MaxTarEntries:   maxBackupTarEntries,
	}
}

// CreateSnapshot packages appDir and optional dbDumps into a deterministic .tar.gz
// (or chunked AES-256-GCM encrypted .tar.gz.enc when encKey32 is 32 bytes), returning
// the SHA-256 hex digest and byte count.
func (b *BackupManager) CreateSnapshot(
	ctx context.Context,
	appDir string,
	dbDumps []string,
	dstPath string,
	encKey32 []byte,
) (SnapshotResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return SnapshotResult{}, err
	}
	if err := validateSafePath(appDir); err != nil {
		return SnapshotResult{}, fmt.Errorf("appDir: %w", err)
	}
	if err := validateSafePath(dstPath); err != nil {
		return SnapshotResult{}, fmt.Errorf("dstPath: %w", err)
	}
	if len(encKey32) != 0 && len(encKey32) != 32 {
		return SnapshotResult{}, ErrInvalidEncryptionKey
	}

	absAppDir, err := filepath.Abs(appDir)
	if err != nil {
		return SnapshotResult{}, fmt.Errorf("resolve appDir: %w", err)
	}
	appInfo, err := os.Stat(absAppDir)
	if err != nil || !appInfo.IsDir() {
		return SnapshotResult{}, fmt.Errorf("appDir %q must be an existing directory", appDir)
	}
	realAppDir, err := filepath.EvalSymlinks(absAppDir)
	if err != nil {
		return SnapshotResult{}, fmt.Errorf("eval symlinks appDir: %w", err)
	}

	absDst, err := filepath.Abs(dstPath)
	if err != nil {
		return SnapshotResult{}, fmt.Errorf("resolve dstPath: %w", err)
	}
	if isWithinDir(absAppDir, absDst) || isWithinDir(realAppDir, absDst) {
		return SnapshotResult{}, fmt.Errorf("%w: destination path must not be inside appDir", ErrInvalidPath)
	}

	// Validate dbDumps paths and check duplicate basenames up front.
	seenDumps := make(map[string]struct{}, len(dbDumps))
	sortedDumps := make([]string, 0, len(dbDumps))
	for _, dp := range dbDumps {
		if err := validateSafePath(dp); err != nil {
			return SnapshotResult{}, fmt.Errorf("dbDump %q: %w", dp, err)
		}
		fi, err := os.Stat(dp)
		if err != nil || !fi.Mode().IsRegular() {
			return SnapshotResult{}, fmt.Errorf("dbDump %q must be an existing regular file", dp)
		}
		base := filepath.Base(dp)
		if base == "." || base == ".." || base == "" {
			return SnapshotResult{}, fmt.Errorf("%w: invalid dbDump filename %q", ErrInvalidPath, dp)
		}
		if _, dup := seenDumps[base]; dup {
			return SnapshotResult{}, fmt.Errorf("%w: duplicate dbDump basename %q", ErrInvalidPath, base)
		}
		seenDumps[base] = struct{}{}
		sortedDumps = append(sortedDumps, dp)
	}
	sort.Slice(sortedDumps, func(i, j int) bool {
		return filepath.Base(sortedDumps[i]) < filepath.Base(sortedDumps[j])
	})

	dstDir := filepath.Dir(absDst)
	if err := os.MkdirAll(dstDir, 0o750); err != nil {
		return SnapshotResult{}, fmt.Errorf("create backup dir: %w", err)
	}
	tmp, err := os.CreateTemp(dstDir, ".snapshot-*.tmp")
	if err != nil {
		return SnapshotResult{}, fmt.Errorf("create temp snapshot: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return SnapshotResult{}, fmt.Errorf("chmod temp snapshot: %w", err)
	}

	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(tmp, hasher)}

	var targetWriter io.Writer = cw
	var encWriter *chunkedGCMWriter
	encrypted := len(encKey32) == 32
	if encrypted {
		encWriter, err = newChunkedGCMWriter(cw, encKey32, backupEncChunkSize)
		if err != nil {
			_ = tmp.Close()
			return SnapshotResult{}, err
		}
		targetWriter = encWriter
	}

	gzw, err := gzip.NewWriterLevel(targetWriter, gzip.DefaultCompression)
	if err != nil {
		_ = tmp.Close()
		return SnapshotResult{}, fmt.Errorf("init gzip writer: %w", err)
	}
	// Deterministic gzip header fields.
	gzw.ModTime = time.Unix(0, 0).UTC()
	gzw.OS = 255

	tw := tar.NewWriter(gzw)
	fileCount, err := writeDeterministicSnapshotTar(ctx, tw, realAppDir, sortedDumps)
	if err != nil {
		_ = tw.Close()
		_ = gzw.Close()
		_ = tmp.Close()
		return SnapshotResult{}, err
	}

	if err := tw.Close(); err != nil {
		_ = gzw.Close()
		_ = tmp.Close()
		return SnapshotResult{}, fmt.Errorf("close tar writer: %w", err)
	}
	if err := gzw.Close(); err != nil {
		_ = tmp.Close()
		return SnapshotResult{}, fmt.Errorf("close gzip writer: %w", err)
	}
	if encWriter != nil {
		if err := encWriter.Close(); err != nil {
			_ = tmp.Close()
			return SnapshotResult{}, fmt.Errorf("finalize encrypted snapshot: %w", err)
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return SnapshotResult{}, fmt.Errorf("sync snapshot: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return SnapshotResult{}, fmt.Errorf("close snapshot: %w", err)
	}
	if err := os.Rename(tmpPath, absDst); err != nil {
		return SnapshotResult{}, fmt.Errorf("rename snapshot: %w", err)
	}
	cleanup = false

	return SnapshotResult{
		Path:      absDst,
		SHA256:    hex.EncodeToString(hasher.Sum(nil)),
		SizeBytes: cw.n,
		Encrypted: encrypted,
		FileCount: fileCount,
	}, nil
}

func writeDeterministicSnapshotTar(ctx context.Context, tw *tar.Writer, realAppDir string, sortedDumps []string) (int, error) {
	type entry struct {
		rel  string
		full string
	}
	var entries []entry
	err := filepath.WalkDir(realAppDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if path == realAppDir {
			return nil
		}
		rel, err := filepath.Rel(realAppDir, path)
		if err != nil {
			return err
		}
		entries = append(entries, entry{
			rel:  filepath.ToSlash(rel),
			full: path,
		})
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("walk appDir: %w", err)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].rel < entries[j].rel
	})

	fixedTime := time.Unix(0, 0).UTC()
	var fileCount int

	// Write deterministic root app/ directory header.
	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeDir,
		Name:     "app/",
		Mode:     0o755,
		ModTime:  fixedTime,
		Format:   tar.FormatUSTAR,
	}); err != nil {
		return 0, fmt.Errorf("write app/ tar header: %w", err)
	}

	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		fi, err := os.Lstat(e.full)
		if err != nil {
			return 0, fmt.Errorf("lstat %s: %w", e.full, err)
		}

		tarName := "app/" + e.rel
		mode := int64(fi.Mode().Perm())

		switch {
		case fi.IsDir():
			hdr := &tar.Header{
				Typeflag: tar.TypeDir,
				Name:     tarName + "/",
				Mode:     mode,
				ModTime:  fixedTime,
				Format:   tar.FormatPAX,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return 0, fmt.Errorf("write dir header %s: %w", tarName, err)
			}

		case fi.Mode()&os.ModeSymlink != 0:
			linkTarget, err := os.Readlink(e.full)
			if err != nil {
				return 0, fmt.Errorf("readlink %s: %w", e.full, err)
			}
			// Fail-closed: refuse to archive symlinks that escape appDir.
			if _, err := resolvePathWithinRoot(realAppDir, filepath.Dir(e.full), linkTarget, 0); err != nil {
				return 0, fmt.Errorf("%w: source symlink %q -> %q escapes appDir", ErrBackupSymlinkEscape, e.rel, linkTarget)
			}
			hdr := &tar.Header{
				Typeflag: tar.TypeSymlink,
				Name:     tarName,
				Linkname: linkTarget,
				Mode:     0o777,
				ModTime:  fixedTime,
				Format:   tar.FormatPAX,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return 0, fmt.Errorf("write symlink header %s: %w", tarName, err)
			}
			fileCount++

		case fi.Mode().IsRegular():
			hdr := &tar.Header{
				Typeflag: tar.TypeReg,
				Name:     tarName,
				Size:     fi.Size(),
				Mode:     mode,
				ModTime:  fixedTime,
				Format:   tar.FormatPAX,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return 0, fmt.Errorf("write file header %s: %w", tarName, err)
			}
			f, err := os.Open(e.full)
			if err != nil {
				return 0, fmt.Errorf("open %s: %w", e.full, err)
			}
			_, copyErr := io.Copy(tw, io.LimitReader(f, fi.Size()))
			closeErr := f.Close()
			if copyErr != nil {
				return 0, fmt.Errorf("archive %s: %w", e.full, copyErr)
			}
			if closeErr != nil {
				return 0, fmt.Errorf("close %s: %w", e.full, closeErr)
			}
			fileCount++

		default:
			// Skip special files (sockets/FIFOs/devices) safely.
			continue
		}
	}

	if len(sortedDumps) > 0 {
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeDir,
			Name:     "db/",
			Mode:     0o750,
			ModTime:  fixedTime,
			Format:   tar.FormatUSTAR,
		}); err != nil {
			return 0, fmt.Errorf("write db/ tar header: %w", err)
		}

		for _, dp := range sortedDumps {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			fi, err := os.Stat(dp)
			if err != nil {
				return 0, fmt.Errorf("stat db dump %s: %w", dp, err)
			}
			tarName := "db/" + filepath.Base(dp)
			hdr := &tar.Header{
				Typeflag: tar.TypeReg,
				Name:     tarName,
				Size:     fi.Size(),
				Mode:     0o600,
				ModTime:  fixedTime,
				Format:   tar.FormatPAX,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return 0, fmt.Errorf("write db dump header %s: %w", tarName, err)
			}
			f, err := os.Open(dp)
			if err != nil {
				return 0, fmt.Errorf("open db dump %s: %w", dp, err)
			}
			_, copyErr := io.Copy(tw, io.LimitReader(f, fi.Size()))
			closeErr := f.Close()
			if copyErr != nil {
				return 0, fmt.Errorf("archive db dump %s: %w", dp, copyErr)
			}
			if closeErr != nil {
				return 0, fmt.Errorf("close db dump %s: %w", dp, closeErr)
			}
			fileCount++
		}
	}

	return fileCount, nil
}

// RestoreSnapshot verifies SHA-256 on the pinned file descriptor, decrypts chunked
// AES-256-GCM if encrypted, and safely extracts the archive into targetDir with
// strict zero zip-slip and zero symlink-escape guarantees.
func (b *BackupManager) RestoreSnapshot(
	ctx context.Context,
	snapshotPath string,
	targetDir string,
	encKey32 []byte,
	expectedSHA256 string,
) (RestoreResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return RestoreResult{}, err
	}
	if err := validateSafePath(snapshotPath); err != nil {
		return RestoreResult{}, fmt.Errorf("snapshotPath: %w", err)
	}
	if err := validateSafePath(targetDir); err != nil {
		return RestoreResult{}, fmt.Errorf("targetDir: %w", err)
	}
	cleanTarget := filepath.Clean(targetDir)
	if cleanTarget == "/" || cleanTarget == "." {
		return RestoreResult{}, fmt.Errorf("%w: refusing to restore into %q", ErrInvalidPath, cleanTarget)
	}
	if len(encKey32) != 0 && len(encKey32) != 32 {
		return RestoreResult{}, ErrInvalidEncryptionKey
	}
	if !sha256Re.MatchString(strings.TrimSpace(expectedSHA256)) {
		return RestoreResult{}, fmt.Errorf("%w: must be 64 hex characters", ErrInvalidSHA256)
	}
	expectedLower := strings.ToLower(strings.TrimSpace(expectedSHA256))

	// Open once and keep the same FD across SHA-256 verification and extraction (prevents TOCTOU swaps).
	f, err := os.Open(snapshotPath)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("open snapshot %s: %w", snapshotPath, err)
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return RestoreResult{}, fmt.Errorf("hash snapshot: %w", err)
	}
	actualSHA := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expectedLower)) != 1 {
		return RestoreResult{}, fmt.Errorf("%w: expected %s, got %s", ErrChecksumMismatch, expectedLower, actualSHA)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return RestoreResult{}, fmt.Errorf("rewind snapshot: %w", err)
	}

	br := bufio.NewReader(f)
	magicBytes, peekErr := br.Peek(len(backupEncMagic))
	isEncrypted := peekErr == nil && string(magicBytes) == backupEncMagic

	var stream io.Reader = br
	if isEncrypted {
		if len(encKey32) != 32 {
			return RestoreResult{}, ErrEncryptionKeyRequired
		}
		dec, err := newChunkedGCMReader(br, encKey32)
		if err != nil {
			return RestoreResult{}, err
		}
		stream = dec
	} else if len(encKey32) == 32 {
		return RestoreResult{}, ErrUnexpectedPlaintext
	}

	// Stage into sibling temp dir so final swap is atomic.
	parentDir := filepath.Dir(cleanTarget)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return RestoreResult{}, fmt.Errorf("create restore parent dir: %w", err)
	}
	stageDir, err := os.MkdirTemp(parentDir, ".restore-*")
	if err != nil {
		return RestoreResult{}, fmt.Errorf("create restore staging dir: %w", err)
	}
	keepStage := false
	defer func() {
		if !keepStage {
			_ = os.RemoveAll(stageDir)
		}
	}()
	if err := os.Chmod(stageDir, 0o755); err != nil {
		return RestoreResult{}, fmt.Errorf("chmod staging dir: %w", err)
	}

	stageAbs, err := filepath.Abs(stageDir)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("abs staging dir: %w", err)
	}
	stageRoot, err := filepath.EvalSymlinks(stageAbs)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("resolve staging dir: %w", err)
	}

	gzr, err := gzip.NewReader(stream)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("open gzip stream: %w", err)
	}

	maxEntries := b.MaxTarEntries
	if maxEntries <= 0 {
		maxEntries = maxBackupTarEntries
	}
	maxBytes := b.MaxExtractBytes
	if maxBytes <= 0 {
		maxBytes = maxBackupExtractSize
	}

	tr := tar.NewReader(gzr)
	var entryCount int
	var extractedFiles int
	var totalBytes int64

	for {
		if err := ctx.Err(); err != nil {
			_ = gzr.Close()
			return RestoreResult{}, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = gzr.Close()
			return RestoreResult{}, fmt.Errorf("read tar header: %w", err)
		}

		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
		}

		entryCount++
		if entryCount > maxEntries {
			_ = gzr.Close()
			return RestoreResult{}, fmt.Errorf("%w: exceeded %d entries", ErrArchiveLimitExceeded, maxEntries)
		}

		relPath, err := sanitizeArchivePath(hdr.Name)
		if err != nil {
			_ = gzr.Close()
			return RestoreResult{}, err
		}
		if relPath == "." {
			if hdr.Typeflag == tar.TypeDir {
				continue
			}
			_ = gzr.Close()
			return RestoreResult{}, fmt.Errorf("%w: non-directory entry targeting root %q", ErrBackupTarSlip, hdr.Name)
		}

		targetPath := filepath.Join(stageRoot, relPath)
		if !isWithinDir(stageRoot, targetPath) {
			_ = gzr.Close()
			return RestoreResult{}, fmt.Errorf("%w: %q resolves outside root", ErrBackupTarSlip, hdr.Name)
		}

		realParent, err := ensureParentDirsWithinRoot(stageRoot, filepath.Dir(targetPath))
		if err != nil {
			_ = gzr.Close()
			return RestoreResult{}, err
		}
		realTarget := filepath.Join(realParent, filepath.Base(targetPath))
		if !isWithinDir(stageRoot, realTarget) {
			_ = gzr.Close()
			return RestoreResult{}, fmt.Errorf("%w: %q parent resolves outside root", ErrBackupSymlinkEscape, hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := extractSafeDir(realTarget, hdr.Mode); err != nil {
				_ = gzr.Close()
				return RestoreResult{}, err
			}

		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 {
				_ = gzr.Close()
				return RestoreResult{}, fmt.Errorf("%w: negative size for %q", ErrUnsafeArchiveEntry, hdr.Name)
			}
			if totalBytes+hdr.Size > maxBytes {
				_ = gzr.Close()
				return RestoreResult{}, fmt.Errorf("%w: exceeded %d bytes", ErrArchiveLimitExceeded, maxBytes)
			}
			written, err := extractSafeFile(realTarget, tr, hdr.Size, hdr.Mode, maxBytes-totalBytes)
			if err != nil {
				_ = gzr.Close()
				return RestoreResult{}, err
			}
			totalBytes += written
			extractedFiles++

		case tar.TypeSymlink:
			if err := extractSafeSymlink(stageRoot, realParent, realTarget, hdr.Linkname); err != nil {
				_ = gzr.Close()
				return RestoreResult{}, err
			}
			extractedFiles++

		case tar.TypeLink:
			if err := extractSafeHardlink(stageRoot, realTarget, hdr.Linkname); err != nil {
				_ = gzr.Close()
				return RestoreResult{}, err
			}
			extractedFiles++

		default:
			_ = gzr.Close()
			return RestoreResult{}, fmt.Errorf("%w: entry %q has disallowed typeflag %q", ErrUnsafeArchiveEntry, hdr.Name, hdr.Typeflag)
		}
	}

	if err := gzr.Close(); err != nil {
		return RestoreResult{}, fmt.Errorf("verify gzip trailer: %w", err)
	}
	// Drain decryptor to ensure final AEAD chunk and no unauthenticated trailing bytes.
	if dec, ok := stream.(*chunkedGCMReader); ok {
		if err := dec.VerifyEOF(); err != nil {
			return RestoreResult{}, err
		}
	}

	if err := verifyTreeNoSymlinkEscapes(stageRoot); err != nil {
		return RestoreResult{}, err
	}

	if err := atomicReplaceDir(stageDir, cleanTarget); err != nil {
		return RestoreResult{}, err
	}
	keepStage = true

	return RestoreResult{
		TargetDir:      cleanTarget,
		AppDir:         filepath.Join(cleanTarget, "app"),
		DBDumpsDir:     filepath.Join(cleanTarget, "db"),
		SHA256:         actualSHA,
		ExtractedFiles: extractedFiles,
		ExtractedBytes: totalBytes,
	}, nil
}

// ---- Chunked AES-256-GCM framing ----

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func deriveChunkNonce(baseNonce []byte, chunkIndex uint64) []byte {
	nonce := make([]byte, backupEncNonceSize)
	copy(nonce, baseNonce)
	var idxBytes [8]byte
	binary.BigEndian.PutUint64(idxBytes[:], chunkIndex)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= idxBytes[i]
	}
	return nonce
}

func buildChunkAAD(chunkIndex uint64, flag byte) []byte {
	aad := make([]byte, len(backupEncMagic)+8+1)
	copy(aad[:len(backupEncMagic)], backupEncMagic)
	binary.BigEndian.PutUint64(aad[len(backupEncMagic):len(backupEncMagic)+8], chunkIndex)
	aad[len(backupEncMagic)+8] = flag
	return aad
}

type chunkedGCMWriter struct {
	w          io.Writer
	aead       cipher.AEAD
	baseNonce  []byte
	chunkSize  int
	chunkIndex uint64
	buf        []byte
	closed     bool
}

func newChunkedGCMWriter(w io.Writer, key []byte, chunkSize int) (*chunkedGCMWriter, error) {
	if len(key) != 32 {
		return nil, ErrInvalidEncryptionKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init GCM: %w", err)
	}
	baseNonce := make([]byte, backupEncNonceSize)
	if _, err := io.ReadFull(rand.Reader, baseNonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	header := make([]byte, backupEncHeaderSize)
	copy(header[:len(backupEncMagic)], backupEncMagic)
	binary.BigEndian.PutUint32(header[len(backupEncMagic):len(backupEncMagic)+4], uint32(chunkSize))
	copy(header[len(backupEncMagic)+4:], baseNonce)
	if _, err := w.Write(header); err != nil {
		return nil, fmt.Errorf("write encrypted header: %w", err)
	}

	return &chunkedGCMWriter{
		w:         w,
		aead:      aead,
		baseNonce: baseNonce,
		chunkSize: chunkSize,
		buf:       make([]byte, 0, chunkSize),
	}, nil
}

func (cw *chunkedGCMWriter) Write(p []byte) (int, error) {
	if cw.closed {
		return 0, errors.New("ops: write to closed encrypted stream")
	}
	total := 0
	for len(p) > 0 {
		space := cw.chunkSize - len(cw.buf)
		take := len(p)
		if take > space {
			take = space
		}
		cw.buf = append(cw.buf, p[:take]...)
		p = p[take:]
		total += take

		// Flush full buffer only when more data arrives so the final chunk always carries backupEncFlagFinal.
		if len(cw.buf) == cw.chunkSize && len(p) > 0 {
			if err := cw.flushChunk(backupEncFlagMore); err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

func (cw *chunkedGCMWriter) Close() error {
	if cw.closed {
		return nil
	}
	cw.closed = true
	return cw.flushChunk(backupEncFlagFinal)
}

func (cw *chunkedGCMWriter) flushChunk(flag byte) error {
	nonce := deriveChunkNonce(cw.baseNonce, cw.chunkIndex)
	aad := buildChunkAAD(cw.chunkIndex, flag)
	sealed := cw.aead.Seal(nil, nonce, cw.buf, aad)

	var frameHdr [5]byte
	frameHdr[0] = flag
	binary.BigEndian.PutUint32(frameHdr[1:5], uint32(len(sealed)))
	if _, err := cw.w.Write(frameHdr[:]); err != nil {
		return err
	}
	if _, err := cw.w.Write(sealed); err != nil {
		return err
	}
	cw.buf = cw.buf[:0]
	cw.chunkIndex++
	return nil
}

type chunkedGCMReader struct {
	r          io.Reader
	aead       cipher.AEAD
	baseNonce  []byte
	chunkSize  int
	chunkIndex uint64
	plain      []byte
	done       bool
}

func newChunkedGCMReader(r io.Reader, key []byte) (*chunkedGCMReader, error) {
	if len(key) != 32 {
		return nil, ErrInvalidEncryptionKey
	}
	header := make([]byte, backupEncHeaderSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, fmt.Errorf("read encrypted header: %w", err)
	}
	if string(header[:len(backupEncMagic)]) != backupEncMagic {
		return nil, errors.New("ops: invalid encrypted snapshot header")
	}
	chunkSize := int(binary.BigEndian.Uint32(header[len(backupEncMagic) : len(backupEncMagic)+4]))
	if chunkSize <= 0 || chunkSize > 16*1024*1024 {
		return nil, fmt.Errorf("ops: invalid encrypted chunk size %d", chunkSize)
	}
	baseNonce := make([]byte, backupEncNonceSize)
	copy(baseNonce, header[len(backupEncMagic)+4:])

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init GCM: %w", err)
	}

	return &chunkedGCMReader{
		r:         r,
		aead:      aead,
		baseNonce: baseNonce,
		chunkSize: chunkSize,
	}, nil
}

func (cr *chunkedGCMReader) Read(p []byte) (int, error) {
	for len(cr.plain) == 0 {
		if cr.done {
			return 0, io.EOF
		}
		if err := cr.readNextChunk(); err != nil {
			return 0, err
		}
	}
	n := copy(p, cr.plain)
	cr.plain = cr.plain[n:]
	return n, nil
}

func (cr *chunkedGCMReader) VerifyEOF() error {
	for !cr.done {
		if err := cr.readNextChunk(); err != nil {
			return err
		}
		if len(cr.plain) > 0 {
			return errors.New("ops: unexpected trailing plaintext inside encrypted snapshot")
		}
	}
	var extra [1]byte
	n, err := cr.r.Read(extra[:])
	if n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		return errors.New("ops: trailing unauthenticated data after final encrypted chunk")
	}
	return nil
}

func (cr *chunkedGCMReader) readNextChunk() error {
	var frameHdr [5]byte
	if _, err := io.ReadFull(cr.r, frameHdr[:]); err != nil {
		return fmt.Errorf("truncated encrypted stream: %w", err)
	}
	flag := frameHdr[0]
	if flag != backupEncFlagMore && flag != backupEncFlagFinal {
		return fmt.Errorf("ops: invalid encrypted chunk flag 0x%02x", flag)
	}
	cipherLen := int(binary.BigEndian.Uint32(frameHdr[1:5]))
	maxCipherLen := cr.chunkSize + cr.aead.Overhead()
	if cipherLen < cr.aead.Overhead() || cipherLen > maxCipherLen {
		return fmt.Errorf("ops: invalid encrypted chunk length %d", cipherLen)
	}

	ciphertext := make([]byte, cipherLen)
	if _, err := io.ReadFull(cr.r, ciphertext); err != nil {
		return fmt.Errorf("truncated encrypted chunk: %w", err)
	}

	nonce := deriveChunkNonce(cr.baseNonce, cr.chunkIndex)
	aad := buildChunkAAD(cr.chunkIndex, flag)
	plaintext, err := cr.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return fmt.Errorf("decrypt chunk %d: %w", cr.chunkIndex, err)
	}

	cr.chunkIndex++
	cr.plain = plaintext
	if flag == backupEncFlagFinal {
		cr.done = true
	}
	return nil
}

// ---- Safe tar extraction helpers ----

func sanitizeArchivePath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: invalid entry name %q", ErrBackupTarSlip, raw)
	}
	if strings.HasPrefix(raw, "/") || filepath.IsAbs(raw) {
		return "", fmt.Errorf("%w: absolute entry path %q", ErrBackupTarSlip, raw)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: traversal segment in %q", ErrBackupTarSlip, raw)
		}
	}
	cleaned := filepath.Clean(raw)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("%w: normalized path escapes root %q", ErrBackupTarSlip, raw)
	}
	return cleaned, nil
}

func isWithinDir(root, candidate string) bool {
	cleanRoot := filepath.Clean(root)
	cleanCand := filepath.Clean(candidate)
	if cleanCand == cleanRoot {
		return true
	}
	prefix := cleanRoot
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	return strings.HasPrefix(cleanCand, prefix)
}

func ensureParentDirsWithinRoot(stageRoot, parentDir string) (string, error) {
	rel, err := filepath.Rel(stageRoot, parentDir)
	if err != nil {
		return "", fmt.Errorf("%w: parent relative path: %v", ErrBackupTarSlip, err)
	}
	if rel == "." {
		return stageRoot, nil
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: parent %q outside root", ErrBackupTarSlip, parentDir)
	}

	cur := stageRoot
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", fmt.Errorf("%w: parent traversal", ErrBackupTarSlip)
		}
		next := filepath.Join(cur, seg)
		fi, err := os.Lstat(next)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if mkErr := os.Mkdir(next, 0o755); mkErr != nil {
					return "", fmt.Errorf("mkdir parent %s: %w", next, mkErr)
				}
				cur = next
				continue
			}
			return "", fmt.Errorf("lstat parent %s: %w", next, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			linkTarget, rErr := os.Readlink(next)
			if rErr != nil {
				return "", fmt.Errorf("readlink parent %s: %w", next, rErr)
			}
			resolved, rErr := resolvePathWithinRoot(stageRoot, cur, linkTarget, 0)
			if rErr != nil {
				return "", rErr
			}
			cur = resolved
			continue
		}
		if !fi.IsDir() {
			return "", fmt.Errorf("%w: non-directory parent component %q", ErrUnsafeArchiveEntry, next)
		}
		cur = next
	}
	return cur, nil
}

func extractSafeDir(target string, rawMode int64) error {
	fi, err := os.Lstat(target)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: directory entry collides with symlink %q", ErrBackupSymlinkEscape, target)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%w: directory entry collides with non-directory %q", ErrUnsafeArchiveEntry, target)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("lstat dir %s: %w", target, err)
	}
	mode := (os.FileMode(rawMode) & 0o777) | 0o700
	return os.Mkdir(target, mode)
}

func extractSafeFile(target string, r io.Reader, expectedSize, rawMode, remainingBudget int64) (int64, error) {
	if fi, err := os.Lstat(target); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return 0, fmt.Errorf("%w: regular file collides with symlink %q", ErrBackupSymlinkEscape, target)
		}
		if fi.IsDir() {
			return 0, fmt.Errorf("%w: regular file collides with directory %q", ErrUnsafeArchiveEntry, target)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("lstat file %s: %w", target, err)
	}

	mode := os.FileMode(rawMode) & 0o777
	if mode == 0 {
		mode = 0o644
	}
	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, mode|0o600)
	if err != nil {
		return 0, fmt.Errorf("create file %s: %w", target, err)
	}
	written, copyErr := io.Copy(f, io.LimitReader(r, remainingBudget+1))
	closeErr := f.Close()
	if copyErr != nil {
		return 0, fmt.Errorf("write file %s: %w", target, copyErr)
	}
	if closeErr != nil {
		return 0, fmt.Errorf("close file %s: %w", target, closeErr)
	}
	if written > remainingBudget {
		return 0, fmt.Errorf("%w: exceeded byte budget", ErrArchiveLimitExceeded)
	}
	if written != expectedSize {
		return 0, fmt.Errorf("file %s size mismatch: wrote %d, header %d", target, written, expectedSize)
	}
	if err := os.Chmod(target, mode); err != nil {
		return 0, fmt.Errorf("chmod %s: %w", target, err)
	}
	return written, nil
}

func extractSafeSymlink(stageRoot, realParent, realTarget, linkname string) error {
	if linkname == "" || strings.ContainsRune(linkname, '\x00') || strings.ContainsRune(linkname, '\\') {
		return fmt.Errorf("%w: invalid symlink target %q", ErrBackupSymlinkEscape, linkname)
	}
	if strings.HasPrefix(linkname, "/") || filepath.IsAbs(linkname) {
		return fmt.Errorf("%w: absolute symlink target %q", ErrBackupSymlinkEscape, linkname)
	}
	if _, err := resolvePathWithinRoot(stageRoot, realParent, linkname, 0); err != nil {
		return fmt.Errorf("%w: symlink %q -> %q escapes root", ErrBackupSymlinkEscape, realTarget, linkname)
	}
	return os.Symlink(linkname, realTarget)
}

func extractSafeHardlink(stageRoot, realTarget, linkname string) error {
	relLink, err := sanitizeArchivePath(linkname)
	if err != nil {
		return err
	}
	if relLink == "." {
		return fmt.Errorf("%w: invalid hardlink target %q", ErrBackupTarSlip, linkname)
	}
	linkParentRel := filepath.Dir(relLink)
	realLinkParent := stageRoot
	if linkParentRel != "." {
		realLinkParent, err = resolvePathWithinRoot(stageRoot, stageRoot, linkParentRel, 0)
		if err != nil {
			return fmt.Errorf("%w: hardlink %q parent escapes root", ErrBackupTarSlip, linkname)
		}
	}
	linkAbs := filepath.Join(realLinkParent, filepath.Base(relLink))
	if !isWithinDir(stageRoot, linkAbs) {
		return fmt.Errorf("%w: hardlink %q escapes root", ErrBackupTarSlip, linkname)
	}
	fi, err := os.Lstat(linkAbs)
	if err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: hardlink target %q must be an existing regular file", ErrUnsafeArchiveEntry, linkname)
	}
	return os.Link(linkAbs, realTarget)
}

func resolvePathWithinRoot(root, baseDir, relTarget string, depth int) (string, error) {
	if depth > maxBackupSymlinkHops {
		return "", fmt.Errorf("%w: symlink chain exceeded %d hops", ErrBackupSymlinkEscape, maxBackupSymlinkHops)
	}
	if relTarget == "" || strings.ContainsRune(relTarget, '\x00') || strings.ContainsRune(relTarget, '\\') {
		return "", fmt.Errorf("%w: invalid symlink target %q", ErrBackupSymlinkEscape, relTarget)
	}
	if strings.HasPrefix(relTarget, "/") || filepath.IsAbs(relTarget) {
		return "", fmt.Errorf("%w: absolute symlink target %q", ErrBackupSymlinkEscape, relTarget)
	}
	if !isWithinDir(root, baseDir) {
		return "", fmt.Errorf("%w: base outside root", ErrBackupSymlinkEscape)
	}

	cur := filepath.Clean(baseDir)
	for _, seg := range strings.Split(relTarget, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			if !isWithinDir(root, cur) {
				return "", fmt.Errorf("%w: %q escapes root", ErrBackupSymlinkEscape, cur)
			}
		default:
			next := filepath.Join(cur, seg)
			if !isWithinDir(root, next) {
				return "", fmt.Errorf("%w: %q escapes root", ErrBackupSymlinkEscape, next)
			}
			fi, err := os.Lstat(next)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					cur = next
					continue
				}
				return "", err
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				target, rErr := os.Readlink(next)
				if rErr != nil {
					return "", rErr
				}
				resolved, rErr := resolvePathWithinRoot(root, cur, target, depth+1)
				if rErr != nil {
					return "", rErr
				}
				cur = resolved
				continue
			}
			cur = next
		}
	}
	return cur, nil
}

func verifyTreeNoSymlinkEscapes(stageRoot string) error {
	return filepath.WalkDir(stageRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink == 0 {
			return nil
		}
		target, err := os.Readlink(path)
		if err != nil {
			return err
		}
		resolved, err := resolvePathWithinRoot(stageRoot, filepath.Dir(path), target, 0)
		if err != nil {
			return err
		}
		if !isWithinDir(stageRoot, resolved) {
			return fmt.Errorf("%w: %q resolves outside root", ErrBackupSymlinkEscape, path)
		}
		return nil
	})
}

func atomicReplaceDir(stageDir, destDir string) error {
	_, err := os.Lstat(destDir)
	if errors.Is(err, os.ErrNotExist) {
		return os.Rename(stageDir, destDir)
	}
	if err != nil {
		return err
	}
	parentDir := filepath.Dir(destDir)
	backupDir, err := os.MkdirTemp(parentDir, ".restore-old-*")
	if err != nil {
		return err
	}
	if err := os.Remove(backupDir); err != nil {
		return err
	}
	if err := os.Rename(destDir, backupDir); err != nil {
		return err
	}
	if err := os.Rename(stageDir, destDir); err != nil {
		_ = os.Rename(backupDir, destDir)
		return err
	}
	_ = os.RemoveAll(backupDir)
	return nil
}

// ---- Pure-Go Stdlib AWS SigV4 S3 Client ----

// S3Config configures an S3-compatible object storage client (AWS S3, R2, MinIO, Backblaze B2).
type S3Config struct {
	Endpoint        string
	Region          string
	Bucket          string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	UsePathStyle    bool
	HTTPClient      *http.Client
	Clock           func() time.Time
}

// S3PutResult summarizes a completed S3 PutObject upload.
type S3PutResult struct {
	ETag   string
	SHA256 string
}

// S3ObjectMeta holds response metadata from GetObject.
type S3ObjectMeta struct {
	ContentLength int64
	ContentType   string
	ETag          string
}

// S3Client is a lightweight pure-Go stdlib AWS SigV4 HTTP client.
type S3Client struct {
	endpoint        *url.URL
	region          string
	bucket          string
	accessKeyID     string
	secretAccessKey string
	sessionToken    string
	usePathStyle    bool
	httpClient      *http.Client
	clock           func() time.Time
}

// NewS3Client validates cfg and creates an S3Client.
func NewS3Client(cfg S3Config) (*S3Client, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, fmt.Errorf("%w: endpoint is required", ErrInvalidS3Config)
	}
	parsed, err := url.Parse(strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/"))
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return nil, fmt.Errorf("%w: invalid endpoint URL %q", ErrInvalidS3Config, cfg.Endpoint)
	}
	if !s3BucketRe.MatchString(cfg.Bucket) || strings.Contains(cfg.Bucket, "..") {
		return nil, fmt.Errorf("%w: invalid bucket name %q", ErrInvalidS3Config, cfg.Bucket)
	}
	if strings.TrimSpace(cfg.AccessKeyID) == "" || strings.TrimSpace(cfg.SecretAccessKey) == "" {
		return nil, fmt.Errorf("%w: access key and secret key are required", ErrInvalidS3Config)
	}
	if hasControlChars(cfg.AccessKeyID) || hasControlChars(cfg.SecretAccessKey) || hasControlChars(cfg.SessionToken) {
		return nil, fmt.Errorf("%w: credentials contain forbidden control characters", ErrInvalidS3Config)
	}

	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = "us-east-1"
	}
	if hasControlChars(region) || strings.ContainsAny(region, " /\t") {
		return nil, fmt.Errorf("%w: invalid region %q", ErrInvalidS3Config, region)
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}

	return &S3Client{
		endpoint:        parsed,
		region:          region,
		bucket:          cfg.Bucket,
		accessKeyID:     cfg.AccessKeyID,
		secretAccessKey: cfg.SecretAccessKey,
		sessionToken:    cfg.SessionToken,
		usePathStyle:    cfg.UsePathStyle,
		httpClient:      client,
		clock:           clk,
	}, nil
}

func validateS3Key(key string) (string, error) {
	if strings.TrimSpace(key) == "" || hasControlChars(key) {
		return "", fmt.Errorf("%w: key is empty or contains control characters", ErrInvalidS3Key)
	}
	if strings.HasPrefix(key, "/") || hasPathTraversal(key) {
		return "", fmt.Errorf("%w: key must be a clean relative object path: %q", ErrInvalidS3Key, key)
	}
	return key, nil
}

func (c *S3Client) buildObjectURL(key string) (*url.URL, string) {
	u := *c.endpoint
	var unescapedPath, rawPath string
	if c.usePathStyle {
		if key == "" {
			unescapedPath = "/" + c.bucket
			rawPath = "/" + awsURIEncode(c.bucket, true)
		} else {
			unescapedPath = "/" + c.bucket + "/" + key
			rawPath = "/" + awsURIEncode(c.bucket, true) + "/" + awsURIEncode(key, false)
		}
	} else {
		u.Host = c.bucket + "." + u.Host
		if key == "" {
			unescapedPath = "/"
			rawPath = "/"
		} else {
			unescapedPath = "/" + key
			rawPath = "/" + awsURIEncode(key, false)
		}
	}
	u.Path = unescapedPath
	u.RawPath = rawPath
	return &u, rawPath
}

// SignRequest signs an HTTP request with AWS Signature Version 4 (AWS4-HMAC-SHA256).
func (c *S3Client) SignRequest(req *http.Request, canonicalURI, payloadHash string, now time.Time) {
	utc := now.UTC()
	amzDate := utc.Format("20060102T150405Z")
	dateStamp := utc.Format("20060102")

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	req.Host = host

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if c.sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", c.sessionToken)
	}

	// Build canonical headers (sorted lowercase keys).
	hdrMap := map[string]string{
		"host":                 strings.TrimSpace(host),
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if ct := strings.TrimSpace(req.Header.Get("Content-Type")); ct != "" {
		hdrMap["content-type"] = ct
	}
	if c.sessionToken != "" {
		hdrMap["x-amz-security-token"] = strings.TrimSpace(c.sessionToken)
	}

	keys := make([]string, 0, len(hdrMap))
	for k := range hdrMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonHdrs strings.Builder
	for _, k := range keys {
		canonHdrs.WriteString(k)
		canonHdrs.WriteByte(':')
		canonHdrs.WriteString(hdrMap[k])
		canonHdrs.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")

	canonQuery := canonicalQueryString(req.URL.Query())
	if canonicalURI == "" {
		canonicalURI = "/"
	}

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonQuery,
		canonHdrs.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, c.region)
	canonReqHash := sha256Hex([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		canonReqHash,
	}, "\n")

	signingKey := deriveSigV4Key(c.secretAccessKey, dateStamp, c.region, "s3")
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	authHeader := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		c.accessKeyID, scope, signedHeaders, signature,
	)
	req.Header.Set("Authorization", authHeader)
}

// PutObject uploads body to key in the configured bucket using SigV4 signing.
func (c *S3Client) PutObject(ctx context.Context, key string, body io.Reader, size int64, contentType string) (S3PutResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleanKey, err := validateS3Key(key)
	if err != nil {
		return S3PutResult{}, err
	}
	if body == nil {
		body = bytes.NewReader(nil)
		size = 0
	}

	var payloadHash string
	var reqBody io.Reader = body
	switch rs := body.(type) {
	case io.ReadSeeker:
		startPos, err := rs.Seek(0, io.SeekCurrent)
		if err != nil {
			return S3PutResult{}, fmt.Errorf("seek payload: %w", err)
		}
		h := sha256.New()
		n, err := io.Copy(h, rs)
		if err != nil {
			return S3PutResult{}, fmt.Errorf("hash payload: %w", err)
		}
		if _, err := rs.Seek(startPos, io.SeekStart); err != nil {
			return S3PutResult{}, fmt.Errorf("rewind payload: %w", err)
		}
		payloadHash = hex.EncodeToString(h.Sum(nil))
		if size < 0 {
			size = n
		}
	default:
		payloadHash = "UNSIGNED-PAYLOAD"
	}

	u, canonURI := c.buildObjectURL(cleanKey)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), reqBody)
	if err != nil {
		return S3PutResult{}, fmt.Errorf("build PutObject request: %w", err)
	}
	if size >= 0 {
		req.ContentLength = size
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	req.Header.Set("Content-Type", contentType)

	c.SignRequest(req, canonURI, payloadHash, c.clock())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return S3PutResult{}, fmt.Errorf("s3 PutObject %s: %w", cleanKey, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return S3PutResult{}, readS3Error("PutObject", cleanKey, resp)
	}

	return S3PutResult{
		ETag:   strings.Trim(resp.Header.Get("ETag"), `"`),
		SHA256: payloadHash,
	}, nil
}

// GetObject downloads key from the configured bucket; caller must close the returned ReadCloser.
func (c *S3Client) GetObject(ctx context.Context, key string) (io.ReadCloser, S3ObjectMeta, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleanKey, err := validateS3Key(key)
	if err != nil {
		return nil, S3ObjectMeta{}, err
	}

	u, canonURI := c.buildObjectURL(cleanKey)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, S3ObjectMeta{}, fmt.Errorf("build GetObject request: %w", err)
	}
	c.SignRequest(req, canonURI, emptySHA256Hex, c.clock())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, S3ObjectMeta{}, fmt.Errorf("s3 GetObject %s: %w", cleanKey, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer func() { _ = resp.Body.Close() }()
		return nil, S3ObjectMeta{}, readS3Error("GetObject", cleanKey, resp)
	}

	meta := S3ObjectMeta{
		ContentLength: resp.ContentLength,
		ContentType:   resp.Header.Get("Content-Type"),
		ETag:          strings.Trim(resp.Header.Get("ETag"), `"`),
	}
	return resp.Body, meta, nil
}

// DeleteObject removes key from the configured bucket.
func (c *S3Client) DeleteObject(ctx context.Context, key string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	cleanKey, err := validateS3Key(key)
	if err != nil {
		return err
	}

	u, canonURI := c.buildObjectURL(cleanKey)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u.String(), nil)
	if err != nil {
		return fmt.Errorf("build DeleteObject request: %w", err)
	}
	c.SignRequest(req, canonURI, emptySHA256Hex, c.clock())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("s3 DeleteObject %s: %w", cleanKey, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return readS3Error("DeleteObject", cleanKey, resp)
	}
	return nil
}

// HeadBucket verifies bucket existence and credentials.
func (c *S3Client) HeadBucket(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	u, canonURI := c.buildObjectURL("")
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u.String(), nil)
	if err != nil {
		return fmt.Errorf("build HeadBucket request: %w", err)
	}
	c.SignRequest(req, canonURI, emptySHA256Hex, c.clock())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("s3 HeadBucket %s: %w", c.bucket, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return readS3Error("HeadBucket", c.bucket, resp)
	}
	return nil
}

func readS3Error(op, target string, resp *http.Response) error {
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	msg := strings.TrimSpace(string(bodyBytes))
	if msg != "" {
		return fmt.Errorf("s3 %s %s failed (HTTP %d): %s", op, target, resp.StatusCode, msg)
	}
	return fmt.Errorf("s3 %s %s failed (HTTP %d)", op, target, resp.StatusCode)
}

func awsURIEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= 'A' && ch <= 'Z') ||
			(ch >= 'a' && ch <= 'z') ||
			(ch >= '0' && ch <= '9') ||
			ch == '_' || ch == '-' || ch == '~' || ch == '.' {
			b.WriteByte(ch)
		} else if ch == '/' && !encodeSlash {
			b.WriteByte('/')
		} else {
			fmt.Fprintf(&b, "%%%02X", ch)
		}
	}
	return b.String()
}

func canonicalQueryString(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	type kv struct{ k, v string }
	pairs := make([]kv, 0, len(q))
	for k, vals := range q {
		ek := awsURIEncode(k, true)
		if len(vals) == 0 {
			pairs = append(pairs, kv{k: ek, v: ""})
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, kv{k: ek, v: awsURIEncode(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k == pairs[j].k {
			return pairs[i].v < pairs[j].v
		}
		return pairs[i].k < pairs[j].k
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&")
}

func deriveSigV4Key(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
