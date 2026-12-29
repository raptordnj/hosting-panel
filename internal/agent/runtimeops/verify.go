package runtimeops

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

const (
	maxTarEntries     = 100_000
	maxExtractedBytes = int64(2) << 30 // 2 GiB safety cap against tar bombs
	maxSymlinkHops    = 40
)

var (
	// ErrInvalidPath indicates a caller-supplied filesystem path failed safety validation.
	ErrInvalidPath = errors.New("runtimeops: invalid filesystem path")
	// ErrMissingGPGVerifier indicates verifyGPG=true was requested without a GPGVerifier.
	ErrMissingGPGVerifier = errors.New("runtimeops: GPG verification requested but GPGVerifier is nil")
	// ErrMissingGPGSignature indicates verifyGPG=true was requested without a valid signature path.
	ErrMissingGPGSignature = errors.New("runtimeops: GPG verification requested without signature path")
	// ErrTarSlip indicates a tar archive entry attempts path traversal or absolute extraction.
	ErrTarSlip = errors.New("runtimeops: tar entry attempts path traversal (TarSlip)")
	// ErrSymlinkEscape indicates a symlink in the archive escapes the destination root.
	ErrSymlinkEscape = errors.New("runtimeops: tar symlink escapes destination root")
	// ErrUnsafeTarEntry indicates a disallowed tar entry type (e.g. device node or FIFO).
	ErrUnsafeTarEntry = errors.New("runtimeops: disallowed tar entry type")
	// ErrArchiveTooLarge indicates the archive exceeds extraction safety caps.
	ErrArchiveTooLarge = errors.New("runtimeops: archive exceeds extraction safety limit")
)

// VerifyAndExtractTarGz verifies the archive's SHA-256 digest and optional detached
// GPG signature BEFORE opening gzip/tar, rejects TarSlip, absolute paths, escaping
// symlinks/hardlinks, and device nodes, stages into a sibling temp directory, and
// atomically renames the staged tree into destDir.
func VerifyAndExtractTarGz(
	ctx context.Context,
	archivePath, destDir, expectedSHA256 string,
	verifyGPG bool,
	sigPath string,
	gpg crypto.GPGVerifier,
) error {
	return verifyAndExtractTarGz(ctx, archivePath, destDir, expectedSHA256, verifyGPG, sigPath, gpg, nil, 0)
}

func verifyAndExtractTarGz(
	ctx context.Context,
	archivePath, destDir, expectedSHA256 string,
	verifyGPG bool,
	sigPath string,
	gpg crypto.GPGVerifier,
	keyring []byte,
	stripComponents int,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateSafeHostPath(archivePath); err != nil {
		return fmt.Errorf("archivePath: %w", err)
	}
	if err := validateSafeHostPath(destDir); err != nil {
		return fmt.Errorf("destDir: %w", err)
	}
	cleanDest := filepath.Clean(destDir)
	if cleanDest == "/" || cleanDest == "." {
		return fmt.Errorf("%w: refusing to extract into %q", ErrInvalidPath, cleanDest)
	}
	if stripComponents < 0 {
		return fmt.Errorf("%w: negative stripComponents %d", ErrInvalidPath, stripComponents)
	}

	if verifyGPG {
		if gpg == nil {
			return ErrMissingGPGVerifier
		}
		if err := validateSafeHostPath(sigPath); err != nil {
			return fmt.Errorf("%w: %v", ErrMissingGPGSignature, err)
		}
	}

	// Open the archive once and reuse the same file descriptor across SHA-256,
	// GPG verification, and tar extraction to prevent path-based TOCTOU swaps.
	archiveFile, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("open archive %s: %w", archivePath, err)
	}
	defer func() { _ = archiveFile.Close() }()

	// Step 1: Mandatory SHA-256 verification BEFORE touching gzip/tar or destDir.
	if err := crypto.VerifySHA256(archiveFile, expectedSHA256); err != nil {
		return fmt.Errorf("verify archive sha256: %w", err)
	}

	// Step 2: Optional detached GPG verification BEFORE touching gzip/tar or destDir.
	if verifyGPG {
		if _, err := archiveFile.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("rewind archive for gpg verify: %w", err)
		}
		sigFile, err := os.Open(sigPath)
		if err != nil {
			return fmt.Errorf("open gpg signature %s: %w", sigPath, err)
		}
		verifyErr := gpg.VerifyDetachedSignature(ctx, archiveFile, sigFile, keyring)
		_ = sigFile.Close()
		if verifyErr != nil {
			return fmt.Errorf("verify archive gpg signature: %w", verifyErr)
		}
	}

	if _, err := archiveFile.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind archive for extraction: %w", err)
	}

	// Step 3: Stage extraction in a sibling temp directory so final rename(2) is atomic.
	parentDir := filepath.Dir(cleanDest)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return fmt.Errorf("create destination parent dir %s: %w", parentDir, err)
	}

	stageDir, err := os.MkdirTemp(parentDir, ".extract-*")
	if err != nil {
		return fmt.Errorf("create staging dir: %w", err)
	}
	keepStage := false
	defer func() {
		if !keepStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	if err := os.Chmod(stageDir, 0o755); err != nil {
		return fmt.Errorf("chmod staging dir: %w", err)
	}

	stageAbs, err := filepath.Abs(stageDir)
	if err != nil {
		return fmt.Errorf("abs staging dir: %w", err)
	}
	stageRoot, err := filepath.EvalSymlinks(stageAbs)
	if err != nil {
		return fmt.Errorf("resolve staging dir: %w", err)
	}

	// Step 4: Extract archive with strict TarSlip, symlink, hardlink, and entry-type enforcement.
	gzr, err := gzip.NewReader(archiveFile)
	if err != nil {
		return fmt.Errorf("open gzip stream: %w", err)
	}

	tr := tar.NewReader(gzr)
	var entryCount int
	var totalBytes int64

	for {
		if err := ctx.Err(); err != nil {
			_ = gzr.Close()
			return err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = gzr.Close()
			return fmt.Errorf("read tar header: %w", err)
		}

		// PAX global metadata headers do not represent filesystem entries.
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
		}

		entryCount++
		if entryCount > maxTarEntries {
			_ = gzr.Close()
			return fmt.Errorf("%w: exceeded %d entries", ErrArchiveTooLarge, maxTarEntries)
		}

		relPath, skip, err := sanitizeTarPath(hdr.Name, stripComponents)
		if err != nil {
			_ = gzr.Close()
			return err
		}
		if skip {
			continue
		}

		if relPath == "." {
			if hdr.Typeflag == tar.TypeDir {
				continue
			}
			_ = gzr.Close()
			return fmt.Errorf("%w: non-directory entry targeting root %q", ErrTarSlip, hdr.Name)
		}

		targetPath := filepath.Join(stageRoot, relPath)
		if !isWithinDir(stageRoot, targetPath) {
			_ = gzr.Close()
			return fmt.Errorf("%w: %q resolves outside root", ErrTarSlip, hdr.Name)
		}

		realParent, err := ensureParentDirsWithinRoot(stageRoot, filepath.Dir(targetPath))
		if err != nil {
			_ = gzr.Close()
			return err
		}
		realTarget := filepath.Join(realParent, filepath.Base(targetPath))
		if !isWithinDir(stageRoot, realTarget) {
			_ = gzr.Close()
			return fmt.Errorf("%w: %q parent resolves outside root", ErrSymlinkEscape, hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := extractDir(realTarget, hdr.Mode); err != nil {
				_ = gzr.Close()
				return err
			}

		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 {
				_ = gzr.Close()
				return fmt.Errorf("%w: negative size for %q", ErrUnsafeTarEntry, hdr.Name)
			}
			if totalBytes+hdr.Size > maxExtractedBytes {
				_ = gzr.Close()
				return fmt.Errorf("%w: exceeded %d bytes", ErrArchiveTooLarge, maxExtractedBytes)
			}
			written, err := extractRegularFile(realTarget, tr, hdr.Size, hdr.Mode, maxExtractedBytes-totalBytes)
			if err != nil {
				_ = gzr.Close()
				return err
			}
			totalBytes += written

		case tar.TypeSymlink:
			if err := extractSymlink(stageRoot, realParent, realTarget, hdr.Linkname); err != nil {
				_ = gzr.Close()
				return err
			}

		case tar.TypeLink:
			if err := extractHardlink(stageRoot, realTarget, hdr.Linkname, stripComponents); err != nil {
				_ = gzr.Close()
				return err
			}

		default:
			_ = gzr.Close()
			return fmt.Errorf("%w: entry %q has disallowed typeflag %q", ErrUnsafeTarEntry, hdr.Name, hdr.Typeflag)
		}
	}

	if err := gzr.Close(); err != nil {
		return fmt.Errorf("verify gzip stream trailer: %w", err)
	}

	// Step 5: Post-extraction whole-tree symlink verification to catch any
	// order-dependent or chained symlink escapes.
	if err := verifyNoSymlinkEscapes(stageRoot); err != nil {
		return err
	}

	// Step 6: Atomically swap staged directory into destDir.
	if err := atomicReplaceDir(stageDir, cleanDest); err != nil {
		return err
	}
	keepStage = true
	return nil
}

func sanitizeTarPath(raw string, stripComponents int) (relPath string, skip bool, err error) {
	if raw == "" || strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') {
		return "", false, fmt.Errorf("%w: invalid entry name %q", ErrTarSlip, raw)
	}
	if strings.HasPrefix(raw, "/") || filepath.IsAbs(raw) {
		return "", false, fmt.Errorf("%w: absolute entry path %q", ErrTarSlip, raw)
	}

	rawParts := strings.Split(raw, "/")
	for _, seg := range rawParts {
		if seg == ".." {
			return "", false, fmt.Errorf("%w: traversal segment in %q", ErrTarSlip, raw)
		}
	}

	cleaned := filepath.Clean(raw)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || filepath.IsAbs(cleaned) {
		return "", false, fmt.Errorf("%w: normalized path escapes root %q", ErrTarSlip, raw)
	}

	if stripComponents > 0 {
		if cleaned == "." {
			return ".", true, nil
		}
		parts := strings.Split(cleaned, string(filepath.Separator))
		if len(parts) <= stripComponents {
			return "", true, nil
		}
		cleaned = filepath.Join(parts[stripComponents:]...)
	}

	return cleaned, false, nil
}

func ensureParentDirsWithinRoot(stageRoot, parentDir string) (string, error) {
	rel, err := filepath.Rel(stageRoot, parentDir)
	if err != nil {
		return "", fmt.Errorf("%w: parent relative path: %v", ErrTarSlip, err)
	}
	if rel == "." {
		return stageRoot, nil
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: parent %q outside root", ErrTarSlip, parentDir)
	}

	cur := stageRoot
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", fmt.Errorf("%w: parent traversal", ErrTarSlip)
		}
		next := filepath.Join(cur, seg)
		fi, err := os.Lstat(next)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if mkErr := os.Mkdir(next, 0o755); mkErr != nil {
					return "", fmt.Errorf("create parent dir %s: %w", next, mkErr)
				}
				cur = next
				continue
			}
			return "", fmt.Errorf("lstat parent dir %s: %w", next, err)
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
			return "", fmt.Errorf("%w: non-directory parent component %q", ErrUnsafeTarEntry, next)
		}
		cur = next
	}
	return cur, nil
}

func extractDir(target string, rawMode int64) error {
	fi, err := os.Lstat(target)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: directory entry collides with symlink %q", ErrSymlinkEscape, target)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%w: directory entry collides with non-directory %q", ErrUnsafeTarEntry, target)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("lstat dir %s: %w", target, err)
	}
	// Strip setuid/setgid/sticky bits and guarantee owner rwx so subsequent entries can be extracted.
	mode := (os.FileMode(rawMode) & 0o777) | 0o700
	if err := os.Mkdir(target, mode); err != nil {
		return fmt.Errorf("mkdir %s: %w", target, err)
	}
	return nil
}

func extractRegularFile(target string, r io.Reader, expectedSize, rawMode, remainingBudget int64) (int64, error) {
	if fi, err := os.Lstat(target); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return 0, fmt.Errorf("%w: regular file collides with symlink %q", ErrSymlinkEscape, target)
		}
		if fi.IsDir() {
			return 0, fmt.Errorf("%w: regular file collides with directory %q", ErrUnsafeTarEntry, target)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("lstat file %s: %w", target, err)
	}

	// Strip setuid, setgid, and sticky bits.
	mode := os.FileMode(rawMode) & 0o777
	if mode == 0 {
		mode = 0o644
	}
	createMode := mode | 0o600

	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, createMode)
	if err != nil {
		return 0, fmt.Errorf("create file %s: %w", target, err)
	}

	limit := remainingBudget + 1
	written, copyErr := io.Copy(f, io.LimitReader(r, limit))
	closeErr := f.Close()
	if copyErr != nil {
		return 0, fmt.Errorf("write file %s: %w", target, copyErr)
	}
	if closeErr != nil {
		return 0, fmt.Errorf("close file %s: %w", target, closeErr)
	}
	if written > remainingBudget {
		return 0, fmt.Errorf("%w: exceeded %d bytes", ErrArchiveTooLarge, maxExtractedBytes)
	}
	if written != expectedSize {
		return 0, fmt.Errorf("file %s size mismatch: wrote %d, header %d", target, written, expectedSize)
	}
	if err := os.Chmod(target, mode); err != nil {
		return 0, fmt.Errorf("chmod %s: %w", target, err)
	}
	return written, nil
}

func extractSymlink(stageRoot, realParent, realTarget, linkname string) error {
	if linkname == "" || strings.ContainsRune(linkname, '\x00') || strings.ContainsRune(linkname, '\\') {
		return fmt.Errorf("%w: invalid symlink target %q", ErrSymlinkEscape, linkname)
	}
	if strings.HasPrefix(linkname, "/") || filepath.IsAbs(linkname) {
		return fmt.Errorf("%w: absolute symlink target %q", ErrSymlinkEscape, linkname)
	}

	if _, err := resolvePathWithinRoot(stageRoot, realParent, linkname, 0); err != nil {
		return fmt.Errorf("%w: symlink %q -> %q escapes root: %v", ErrSymlinkEscape, realTarget, linkname, err)
	}

	if err := os.Symlink(linkname, realTarget); err != nil {
		return fmt.Errorf("create symlink %s: %w", realTarget, err)
	}
	return nil
}

func extractHardlink(stageRoot, realTarget, linkname string, stripComponents int) error {
	relLink, skip, err := sanitizeTarPath(linkname, stripComponents)
	if err != nil {
		return fmt.Errorf("hardlink target: %w", err)
	}
	if skip || relLink == "." {
		return fmt.Errorf("%w: invalid hardlink target %q", ErrTarSlip, linkname)
	}

	linkParentRel := filepath.Dir(relLink)
	realLinkParent := stageRoot
	if linkParentRel != "." {
		realLinkParent, err = resolvePathWithinRoot(stageRoot, stageRoot, linkParentRel, 0)
		if err != nil {
			return fmt.Errorf("%w: hardlink %q parent escapes root: %v", ErrTarSlip, linkname, err)
		}
	}
	linkAbs := filepath.Join(realLinkParent, filepath.Base(relLink))
	if !isWithinDir(stageRoot, linkAbs) {
		return fmt.Errorf("%w: hardlink %q escapes root", ErrTarSlip, linkname)
	}

	fi, err := os.Lstat(linkAbs)
	if err != nil {
		return fmt.Errorf("%w: hardlink target %q missing or unreadable: %v", ErrUnsafeTarEntry, linkname, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: hardlink target %q must be a regular file", ErrUnsafeTarEntry, linkname)
	}
	if err := os.Link(linkAbs, realTarget); err != nil {
		return fmt.Errorf("create hardlink %s -> %s: %w", realTarget, linkAbs, err)
	}
	return nil
}

// resolvePathWithinRoot walks relTarget component-by-component from baseDir using
// POSIX kernel symlink semantics (never collapsing `symlink/..` lexically before
// resolving `symlink`) and fails closed if any intermediate or final step leaves root.
func resolvePathWithinRoot(root, baseDir, relTarget string, depth int) (string, error) {
	if depth > maxSymlinkHops {
		return "", fmt.Errorf("%w: symlink chain exceeded %d hops", ErrSymlinkEscape, maxSymlinkHops)
	}
	if relTarget == "" || strings.ContainsRune(relTarget, '\x00') || strings.ContainsRune(relTarget, '\\') {
		return "", fmt.Errorf("%w: invalid symlink target %q", ErrSymlinkEscape, relTarget)
	}
	if strings.HasPrefix(relTarget, "/") || filepath.IsAbs(relTarget) {
		return "", fmt.Errorf("%w: absolute symlink target %q", ErrSymlinkEscape, relTarget)
	}
	if !isWithinDir(root, baseDir) {
		return "", fmt.Errorf("%w: base %q outside root %q", ErrSymlinkEscape, baseDir, root)
	}

	cur := filepath.Clean(baseDir)
	for _, seg := range strings.Split(relTarget, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			if !isWithinDir(root, cur) {
				return "", fmt.Errorf("%w: %q escapes root %q", ErrSymlinkEscape, cur, root)
			}
		default:
			next := filepath.Join(cur, seg)
			if !isWithinDir(root, next) {
				return "", fmt.Errorf("%w: %q escapes root %q", ErrSymlinkEscape, next, root)
			}
			fi, err := os.Lstat(next)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					cur = next
					continue
				}
				return "", fmt.Errorf("lstat symlink chain %s: %w", next, err)
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				target, rErr := os.Readlink(next)
				if rErr != nil {
					return "", fmt.Errorf("readlink %s: %w", next, rErr)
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

func verifyNoSymlinkEscapes(stageRoot string) error {
	return filepath.WalkDir(stageRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink == 0 {
			return nil
		}
		target, err := os.Readlink(path)
		if err != nil {
			return fmt.Errorf("readlink %s: %w", path, err)
		}
		resolved, err := resolvePathWithinRoot(stageRoot, filepath.Dir(path), target, 0)
		if err != nil {
			return err
		}
		if !isWithinDir(stageRoot, resolved) {
			return fmt.Errorf("%w: %q resolves outside root", ErrSymlinkEscape, path)
		}
		return nil
	})
}

func atomicReplaceDir(stageDir, destDir string) error {
	_, err := os.Lstat(destDir)
	if errors.Is(err, os.ErrNotExist) {
		if renameErr := os.Rename(stageDir, destDir); renameErr != nil {
			return fmt.Errorf("atomic rename %s -> %s: %w", stageDir, destDir, renameErr)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("lstat destination %s: %w", destDir, err)
	}

	// Destination already exists: move aside into a sibling backup path, rename
	// stageDir into destDir, and remove backup only after the swap succeeds.
	parentDir := filepath.Dir(destDir)
	backupDir, err := os.MkdirTemp(parentDir, ".backup-*")
	if err != nil {
		return fmt.Errorf("allocate backup dir: %w", err)
	}
	// Remove the empty placeholder dir so os.Rename(destDir, backupDir) succeeds cleanly.
	if err := os.Remove(backupDir); err != nil {
		return fmt.Errorf("prepare backup path: %w", err)
	}

	if err := os.Rename(destDir, backupDir); err != nil {
		return fmt.Errorf("move existing dest aside: %w", err)
	}
	if err := os.Rename(stageDir, destDir); err != nil {
		_ = os.Rename(backupDir, destDir)
		return fmt.Errorf("atomic replace %s -> %s: %w", stageDir, destDir, err)
	}
	_ = os.RemoveAll(backupDir)
	return nil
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

func validateSafeHostPath(p string) error {
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidPath)
	}
	if strings.ContainsAny(p, "\x00\n\r") {
		return fmt.Errorf("%w: contains forbidden control character", ErrInvalidPath)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: path traversal not allowed", ErrInvalidPath)
		}
	}
	return nil
}
