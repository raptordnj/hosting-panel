package files

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	trashMetaSuffix   = ".meta.json"
	maxTrashMetaBytes = 64 * 1024
)

// DeleteEntries removes relPaths from the app jail.
// When permanent=false, entries are atomically moved to <jail>/.trash/<ts>_<name> along with
// a metadata JSON file (<id>.meta.json) so RestoreFromTrash can restore them safely.
// When permanent=true, entries are unlinked recursively via open FDs without following symlinks.
func (m *Manager) DeleteEntries(ctx context.Context, jail Jail, relPaths []string, permanent bool) (*DeleteResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(relPaths) == 0 {
		return nil, fmt.Errorf("%w: at least one path is required", ErrInvalidPath)
	}

	// Pre-validate all paths before performing mutations.
	cleanPaths := make([]string, 0, len(relPaths))
	for _, rp := range relPaths {
		cleanRel, parts, err := validateRelPath(rp)
		if err != nil {
			return nil, err
		}
		if len(parts) == 0 {
			return nil, fmt.Errorf("%w: cannot delete jail root", ErrInvalidPath)
		}
		if !permanent && (cleanRel == TrashDirName || strings.HasPrefix(cleanRel, TrashDirName+"/")) {
			return nil, fmt.Errorf("%w: cannot trash %s; use permanent delete or EmptyTrash", ErrInvalidPath, cleanRel)
		}
		if cleanRel == TrashDirName {
			return nil, fmt.Errorf("%w: use EmptyTrash to clear %s", ErrInvalidPath, TrashDirName)
		}
		cleanPaths = append(cleanPaths, cleanRel)
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return nil, err
	}
	defer func() { _ = jh.Close() }()

	res := &DeleteResult{}
	if permanent {
		for _, cleanRel := range cleanPaths {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			parentFD, parentReal, baseName, err := m.openParentDir(jh, cleanRel)
			if err != nil {
				return res, err
			}
			rmErr := m.removeEntryFD(parentFD, parentReal, baseName)
			_ = unix.Fsync(parentFD)
			_ = unix.Close(parentFD)
			if rmErr != nil {
				return res, rmErr
			}
			res.Deleted = append(res.Deleted, cleanRel)
		}
		return res, nil
	}

	// Non-permanent delete: ensure <jail>/.trash exists and move entries there with metadata JSON.
	trashFD, trashReal, err := m.mkdirAllBeneath(jh, TrashDirName, DefaultDirMode)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(trashFD) }()

	for _, cleanRel := range cleanPaths {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		parentFD, _, baseName, err := m.openParentDir(jh, cleanRel)
		if err != nil {
			return res, err
		}

		var st unix.Stat_t
		if err := unix.Fstatat(parentFD, baseName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			_ = unix.Close(parentFD)
			return res, mapOSError(err)
		}

		now := m.nowFn().UTC()
		trashID, err := m.allocateTrashID(trashFD, now.UnixNano(), baseName)
		if err != nil {
			_ = unix.Close(parentFD)
			return res, err
		}

		meta := TrashMetadata{
			ID:           trashID,
			OriginalPath: cleanRel,
			Name:         baseName,
			IsDir:        (st.Mode & unix.S_IFMT) == unix.S_IFDIR,
			Size:         st.Size,
			DeletedAt:    now,
		}

		if err := unix.Renameat(parentFD, baseName, trashFD, trashID); err != nil {
			_ = unix.Close(parentFD)
			return res, mapOSError(err)
		}

		if err := m.writeTrashMetadata(jh, trashFD, trashReal, meta); err != nil {
			// Best-effort rollback back to original location if metadata persistence fails.
			_ = unix.Renameat(trashFD, trashID, parentFD, baseName)
			_ = unix.Close(parentFD)
			return res, err
		}

		_ = unix.Fsync(parentFD)
		_ = unix.Close(parentFD)
		res.Trashed = append(res.Trashed, meta)
	}
	_ = unix.Fsync(trashFD)
	return res, nil
}

// RestoreFromTrash restores a previously trashed item back to its recorded original path inside the jail.
func (m *Manager) RestoreFromTrash(ctx context.Context, jail Jail, trashID string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := validateSingleName(trashID); err != nil {
		return "", err
	}
	if strings.HasSuffix(trashID, trashMetaSuffix) {
		return "", fmt.Errorf("%w: cannot restore metadata file directly", ErrInvalidPath)
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return "", err
	}
	defer func() { _ = jh.Close() }()

	trashFD, trashReal, err := m.openBeneath(jh.fd, jh.rootReal, TrashDirName, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", fmt.Errorf("%w: %s", ErrTrashNotFound, trashID)
		}
		return "", err
	}
	defer func() { _ = unix.Close(trashFD) }()

	meta, err := m.readTrashMetadata(ctx, trashFD, trashReal, trashID)
	if err != nil {
		return "", err
	}

	// Re-validate original path strictly (defends against tampered .meta.json).
	origClean, origParts, err := validateRelPath(meta.OriginalPath)
	if err != nil {
		return "", err
	}
	if len(origParts) == 0 || origClean == TrashDirName || strings.HasPrefix(origClean, TrashDirName+"/") {
		return "", fmt.Errorf("%w: invalid restore target %q", ErrPathEscape, meta.OriginalPath)
	}

	// Verify trashed payload exists.
	var payloadSt unix.Stat_t
	if err := unix.Fstatat(trashFD, trashID, &payloadSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return "", fmt.Errorf("%w: payload missing for %s", ErrTrashNotFound, trashID)
		}
		return "", mapOSError(err)
	}

	dstParentRel := strings.Join(origParts[:len(origParts)-1], "/")
	dstBase := origParts[len(origParts)-1]
	dstParentFD, _, err := m.mkdirAllBeneath(jh, dstParentRel, DefaultDirMode)
	if err != nil {
		return "", err
	}
	defer func() { _ = unix.Close(dstParentFD) }()

	var existingSt unix.Stat_t
	if err := unix.Fstatat(dstParentFD, dstBase, &existingSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return "", fmt.Errorf("%w: restore target %s already exists", ErrAlreadyExists, origClean)
	} else if !errors.Is(err, unix.ENOENT) {
		return "", mapOSError(err)
	}

	if err := unix.Renameat(trashFD, trashID, dstParentFD, dstBase); err != nil {
		return "", mapOSError(err)
	}
	_ = unix.Unlinkat(trashFD, trashID+trashMetaSuffix, 0)
	_ = unix.Fsync(dstParentFD)
	_ = unix.Fsync(trashFD)
	return origClean, nil
}

// ListTrash returns all trashed item metadata records in <jail>/.trash, sorted newest first.
func (m *Manager) ListTrash(ctx context.Context, jail Jail) ([]TrashMetadata, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return nil, err
	}
	defer func() { _ = jh.Close() }()

	trashFD, trashReal, err := m.openBeneath(jh.fd, jh.rootReal, TrashDirName, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return []TrashMetadata{}, nil
		}
		return nil, err
	}
	trashFile := os.NewFile(uintptr(trashFD), trashReal)
	defer func() { _ = trashFile.Close() }()

	names, err := trashFile.Readdirnames(-1)
	if err != nil {
		return nil, mapOSError(err)
	}

	items := make([]TrashMetadata, 0)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !strings.HasSuffix(name, trashMetaSuffix) {
			continue
		}
		id := strings.TrimSuffix(name, trashMetaSuffix)
		meta, err := m.readTrashMetadata(ctx, int(trashFile.Fd()), trashReal, id)
		if err != nil {
			continue
		}
		items = append(items, meta)
	}

	sort.Slice(items, func(i, j int) bool {
		if !items[i].DeletedAt.Equal(items[j].DeletedAt) {
			return items[i].DeletedAt.After(items[j].DeletedAt)
		}
		return items[i].ID > items[j].ID
	})
	return items, nil
}

// EmptyTrash permanently deletes all trashed entries and metadata inside <jail>/.trash
// without following symlinks. Returns the number of trashed items removed.
func (m *Manager) EmptyTrash(ctx context.Context, jail Jail) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return 0, err
	}
	defer func() { _ = jh.Close() }()

	trashFD, trashReal, err := m.openBeneath(jh.fd, jh.rootReal, TrashDirName, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return 0, nil
		}
		return 0, err
	}
	trashFile := os.NewFile(uintptr(trashFD), trashReal)
	defer func() { _ = trashFile.Close() }()

	names, err := trashFile.Readdirnames(-1)
	if err != nil {
		return 0, mapOSError(err)
	}

	removedItems := 0
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return removedItems, err
		}
		if err := m.removeEntryFD(int(trashFile.Fd()), trashReal, name); err != nil {
			return removedItems, err
		}
		if !strings.HasSuffix(name, trashMetaSuffix) && !strings.HasPrefix(name, ".hp-") {
			removedItems++
		}
	}
	_ = unix.Fsync(int(trashFile.Fd()))
	return removedItems, nil
}

func (m *Manager) allocateTrashID(trashFD int, tsNano int64, baseName string) (string, error) {
	safeBase := strings.ReplaceAll(baseName, "/", "_")
	if len(safeBase) > 180 {
		safeBase = safeBase[:180]
	}
	candidate := fmt.Sprintf("%d_%s", tsNano, safeBase)
	var st unix.Stat_t
	if err := unix.Fstatat(trashFD, candidate, &st, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
		return candidate, nil
	}
	for i := 0; i < 16; i++ {
		suffix, err := randomHex(4)
		if err != nil {
			return "", err
		}
		candidate = fmt.Sprintf("%d_%s_%s", tsNano, suffix, safeBase)
		if err := unix.Fstatat(trashFD, candidate, &st, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("%w: could not allocate unique trash id", ErrAlreadyExists)
}

func (m *Manager) writeTrashMetadata(jh *jailHandle, trashFD int, trashReal string, meta TrashMetadata) error {
	payload, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal trash metadata: %w", err)
	}
	payload = append(payload, '\n')

	tmpFD, tmpName, tmpFull, err := m.createTempFileBeneath(trashFD, trashReal, ".hp-trashmeta-", DefaultFileMode)
	if err != nil {
		return err
	}
	tmpFile := os.NewFile(uintptr(tmpFD), tmpFull)
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmpFile.Close()
			_ = unix.Unlinkat(trashFD, tmpName, 0)
		}
	}()

	if _, err := tmpFile.Write(payload); err != nil {
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		return err
	}
	if err := unix.Fchmod(int(tmpFile.Fd()), uint32(DefaultFileMode)); err != nil {
		return mapOSError(err)
	}
	if err := m.applyOwnershipFD(int(tmpFile.Fd()), tmpFull, jh.uid, jh.gid); err != nil {
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}

	metaName := meta.ID + trashMetaSuffix
	if err := unix.Renameat(trashFD, tmpName, trashFD, metaName); err != nil {
		return mapOSError(err)
	}
	cleanup = false
	return nil
}

func (m *Manager) readTrashMetadata(ctx context.Context, trashFD int, trashReal, trashID string) (TrashMetadata, error) {
	metaName := trashID + trashMetaSuffix
	fd, fullPath, err := m.openBeneath(trashFD, trashReal, metaName, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return TrashMetadata{}, fmt.Errorf("%w: %s", ErrTrashNotFound, trashID)
		}
		return TrashMetadata{}, err
	}
	f := os.NewFile(uintptr(fd), fullPath)
	defer func() { _ = f.Close() }()

	raw, err := readAllWithContext(ctx, f, maxTrashMetaBytes+1)
	if err != nil {
		return TrashMetadata{}, err
	}
	if len(raw) > maxTrashMetaBytes {
		return TrashMetadata{}, fmt.Errorf("%w: trash metadata too large", ErrInvalidPath)
	}
	var meta TrashMetadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		return TrashMetadata{}, fmt.Errorf("parse trash metadata %s: %w", trashID, err)
	}
	if meta.ID != trashID {
		return TrashMetadata{}, fmt.Errorf("%w: trash metadata id mismatch", ErrInvalidPath)
	}
	return meta, nil
}

// removeEntryFD removes a file, symlink, or directory tree rooted at parentFD/name using
// open directory file descriptors only — never following symlinks and immune to rename races.
func (m *Manager) removeEntryFD(parentFD int, parentReal, name string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return mapOSError(err)
	}

	if (st.Mode & unix.S_IFMT) != unix.S_IFDIR {
		return mapOSError(unix.Unlinkat(parentFD, name, 0))
	}

	// Ensure directory is readable/writable/traversable for deletion if owned by us.
	dirFD, dirReal, err := m.openBeneath(parentFD, parentReal, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		if errors.Is(err, unix.EACCES) {
			_ = m.fchmodNoFollow(parentFD, parentReal, name, 0o700)
			dirFD, dirReal, err = m.openBeneath(parentFD, parentReal, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		}
		if err != nil {
			return err
		}
	}
	dirFile := os.NewFile(uintptr(dirFD), dirReal)
	names, readErr := dirFile.Readdirnames(-1)
	if readErr != nil {
		_ = dirFile.Close()
		return mapOSError(readErr)
	}

	for _, child := range names {
		if err := m.removeEntryFD(int(dirFile.Fd()), dirReal, child); err != nil {
			_ = dirFile.Close()
			return err
		}
	}
	_ = dirFile.Close()

	return mapOSError(unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR))
}
