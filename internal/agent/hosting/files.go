package hosting

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"golang.org/x/sys/unix"
)

const (
	maxHostingFileBytes = 16 << 20 // 16 MiB safety cap per jailed file read/write
	maxDeleteDepth      = 64
)

// ManageHostingFiles implements the HostingOps ManageHostingFiles RPC strictly jailed
// inside /home/<username> using pinned O_DIRECTORY file descriptors, openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)
// / O_NOFOLLOW traversal, and fchownFD(uid, uid) ownership enforcement on writes.
func (m *Manager) ManageHostingFiles(ctx context.Context, req *agentv1.ManageHostingFilesRequest) (*agentv1.ManageHostingFilesResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is nil", ErrInvalidInput)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	username := req.GetUsername()
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if err := ValidateUIDGID(req.GetUid(), req.GetGid()); err != nil {
		return nil, err
	}

	allowRoot := req.GetOp() == agentv1.HostingFileOp_HOSTING_FILE_OP_LIST_DIR
	segs, cleanRel, err := splitHostingFileRelPath(req.GetRelPath(), allowRoot)
	if err != nil {
		return nil, err
	}

	homeDir := filepath.Clean(m.UserHomeDir(username))
	homeRootFD, err := openPinnedHomeRootFD(homeDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(homeRootFD) }()

	switch req.GetOp() {
	case agentv1.HostingFileOp_HOSTING_FILE_OP_LIST_DIR:
		return m.hostingListDir(homeRootFD, segs, cleanRel)
	case agentv1.HostingFileOp_HOSTING_FILE_OP_READ_FILE:
		return m.hostingReadFile(homeRootFD, segs, cleanRel)
	case agentv1.HostingFileOp_HOSTING_FILE_OP_WRITE_FILE:
		return m.hostingWriteFile(homeRootFD, homeDir, segs, cleanRel, req.GetUid(), req.GetGid(), req.GetContent())
	case agentv1.HostingFileOp_HOSTING_FILE_OP_DELETE_ENTRY:
		return m.hostingDeleteEntry(homeRootFD, segs, cleanRel)
	default:
		return nil, fmt.Errorf("%w: unsupported hosting file op %v", ErrInvalidInput, req.GetOp())
	}
}

func splitHostingFileRelPath(raw string, allowRoot bool) ([]string, string, error) {
	if hasControlChars(raw) || strings.Contains(raw, "\\") {
		return nil, "", fmt.Errorf("%w: invalid rel_path %q", ErrInvalidInput, raw)
	}
	if strings.HasPrefix(raw, "/") {
		return nil, "", fmt.Errorf("%w: rel_path %q must be relative", ErrInvalidInput, raw)
	}
	var segs []string
	for _, seg := range strings.Split(raw, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return nil, "", fmt.Errorf("%w: path traversal \"..\" forbidden in %q", ErrInvalidInput, raw)
		}
		segs = append(segs, seg)
	}
	if len(segs) == 0 {
		if !allowRoot {
			return nil, "", fmt.Errorf("%w: rel_path must target a file or directory beneath home root", ErrInvalidInput)
		}
		return nil, "", nil
	}
	return segs, strings.Join(segs, "/"), nil
}

func openDirChainBeneathFD(rootFD int, segs []string) (int, bool, error) {
	if len(segs) == 0 {
		return rootFD, false, nil
	}
	curFD := rootFD
	closeCur := false
	for _, seg := range segs {
		nextFD, err := openNoFollowBeneathFD(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if closeCur {
			_ = unix.Close(curFD)
		}
		if err != nil {
			return -1, false, err
		}
		curFD = nextFD
		closeCur = true
	}
	return curFD, closeCur, nil
}

func (m *Manager) hostingListDir(homeRootFD int, segs []string, cleanRel string) (*agentv1.ManageHostingFilesResponse, error) {
	dirFD, closeDir, err := openDirChainBeneathFD(homeRootFD, segs)
	if err != nil {
		return nil, err
	}
	if closeDir {
		defer func() { _ = unix.Close(dirFD) }()
	}

	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("dup hosting dir fd: %w", err)
	}
	dirFile := os.NewFile(uintptr(dupFD), cleanRel)
	names, readErr := dirFile.Readdirnames(-1)
	_ = dirFile.Close()
	if readErr != nil {
		return nil, fmt.Errorf("readdir %q: %w", cleanRel, readErr)
	}
	sort.Strings(names)

	entries := make([]*agentv1.FileEntry, 0, len(names))
	for _, name := range names {
		if name == "." || name == ".." {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return nil, fmt.Errorf("fstatat %q: %w", name, err)
		}
		entryRel := name
		if cleanRel != "" {
			entryRel = cleanRel + "/" + name
		}
		modeBits := uint32(st.Mode & 0o777)
		entries = append(entries, &agentv1.FileEntry{
			Name:          name,
			RelPath:       entryRel,
			IsDir:         (st.Mode & unix.S_IFMT) == unix.S_IFDIR,
			IsSymlink:     (st.Mode & unix.S_IFMT) == unix.S_IFLNK,
			SizeBytes:     st.Size,
			Mode:          modeBits,
			ModeOctal:     fmt.Sprintf("%04o", modeBits),
			Uid:           int32(st.Uid),
			Gid:           int32(st.Gid),
			ModTimeUnixMs: time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC().UnixMilli(),
		})
	}
	return &agentv1.ManageHostingFilesResponse{Entries: entries}, nil
}

func (m *Manager) hostingReadFile(homeRootFD int, segs []string, cleanRel string) (*agentv1.ManageHostingFilesResponse, error) {
	parentFD, closeParent, err := openDirChainBeneathFD(homeRootFD, segs[:len(segs)-1])
	if err != nil {
		return nil, err
	}
	if closeParent {
		defer func() { _ = unix.Close(parentFD) }()
	}

	leaf := segs[len(segs)-1]
	fileFD, err := openNoFollowBeneathFD(parentFD, leaf, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}

	var st unix.Stat_t
	if err := unix.Fstat(fileFD, &st); err != nil {
		_ = unix.Close(fileFD)
		return nil, err
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		_ = unix.Close(fileFD)
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrInvalidInput, cleanRel)
	}
	if st.Size > maxHostingFileBytes {
		_ = unix.Close(fileFD)
		return nil, fmt.Errorf("%w: file %q exceeds %d byte limit", ErrInvalidInput, cleanRel, maxHostingFileBytes)
	}

	f := os.NewFile(uintptr(fileFD), cleanRel)
	data, readErr := io.ReadAll(io.LimitReader(f, maxHostingFileBytes+1))
	_ = f.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read %q: %w", cleanRel, readErr)
	}
	if len(data) > maxHostingFileBytes {
		return nil, fmt.Errorf("%w: file %q exceeds %d byte limit", ErrInvalidInput, cleanRel, maxHostingFileBytes)
	}
	return &agentv1.ManageHostingFilesResponse{Content: data}, nil
}

func (m *Manager) hostingWriteFile(homeRootFD int, homeDir string, segs []string, cleanRel string, uid, gid int32, content []byte) (*agentv1.ManageHostingFilesResponse, error) {
	if len(content) > maxHostingFileBytes {
		return nil, fmt.Errorf("%w: content exceeds %d byte limit", ErrInvalidInput, maxHostingFileBytes)
	}

	parentFD := homeRootFD
	closeParent := false
	if len(segs) > 1 {
		parentRel := strings.Join(segs[:len(segs)-1], "/")
		pfd, err := m.mkdirAllBeneathFD(homeRootFD, homeDir, parentRel, 0o750, int(uid), int(gid))
		if err != nil {
			return nil, fmt.Errorf("ensure parent dir %q: %w", parentRel, err)
		}
		parentFD = pfd
		closeParent = true
	}
	if closeParent {
		defer func() { _ = unix.Close(parentFD) }()
	}

	leaf := segs[len(segs)-1]
	// Reject overwriting an existing symlink or directory.
	var existingSt unix.Stat_t
	if err := unix.Fstatat(parentFD, leaf, &existingSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		switch existingSt.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			return nil, fmt.Errorf("%w: refusing to write through symlink %q", ErrInvalidInput, cleanRel)
		case unix.S_IFDIR:
			return nil, fmt.Errorf("%w: target %q is a directory", ErrInvalidInput, cleanRel)
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return nil, err
	}

	var randBuf [8]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return nil, err
	}
	tmpName := ".hoist-fm-" + hex.EncodeToString(randBuf[:]) + ".tmp"
	tmpFD, err := openNoFollowBeneathFD(parentFD, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0o640)
	if err != nil {
		return nil, fmt.Errorf("create temp file for %q: %w", cleanRel, err)
	}

	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = unix.Unlinkat(parentFD, tmpName, 0)
		}
	}()

	logicalTarget := filepath.Join(homeDir, cleanRel)
	tmpFile := os.NewFile(uintptr(tmpFD), logicalTarget)
	if _, err := tmpFile.Write(content); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("write %q: %w", cleanRel, err)
	}
	if err := unix.Fchmod(tmpFD, 0o640); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("fchmod %q: %w", cleanRel, err)
	}
	if err := m.fchownFD(tmpFD, logicalTarget, int(uid), int(gid)); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("fchown %q: %w", cleanRel, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("fsync %q: %w", cleanRel, err)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("close %q: %w", cleanRel, err)
	}

	if err := unix.Renameat(parentFD, tmpName, parentFD, leaf); err != nil {
		return nil, fmt.Errorf("rename %q: %w", cleanRel, err)
	}
	cleanupTmp = false
	return &agentv1.ManageHostingFilesResponse{}, nil
}

func (m *Manager) hostingDeleteEntry(homeRootFD int, segs []string, cleanRel string) (*agentv1.ManageHostingFilesResponse, error) {
	parentFD, closeParent, err := openDirChainBeneathFD(homeRootFD, segs[:len(segs)-1])
	if err != nil {
		return nil, err
	}
	if closeParent {
		defer func() { _ = unix.Close(parentFD) }()
	}

	leaf := segs[len(segs)-1]
	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, leaf, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, fmt.Errorf("%w: %s", os.ErrNotExist, cleanRel)
		}
		return nil, err
	}

	if (st.Mode & unix.S_IFMT) == unix.S_IFDIR {
		if err := removeDirTreeBeneathFD(parentFD, leaf, 0); err != nil {
			return nil, fmt.Errorf("delete directory %q: %w", cleanRel, err)
		}
	} else {
		if err := unix.Unlinkat(parentFD, leaf, 0); err != nil {
			return nil, fmt.Errorf("delete file %q: %w", cleanRel, err)
		}
	}
	return &agentv1.ManageHostingFilesResponse{Deleted: true}, nil
}

func removeDirTreeBeneathFD(parentFD int, name string, depth int) error {
	if depth > maxDeleteDepth {
		return fmt.Errorf("%w: directory nesting depth exceeded", ErrInvalidInput)
	}
	childFD, err := openNoFollowBeneathFD(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	dupFD, err := unix.FcntlInt(uintptr(childFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(childFD)
		return err
	}
	dirFile := os.NewFile(uintptr(dupFD), name)
	names, readErr := dirFile.Readdirnames(-1)
	_ = dirFile.Close()
	if readErr != nil {
		_ = unix.Close(childFD)
		return readErr
	}
	for _, entry := range names {
		if entry == "." || entry == ".." {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(childFD, entry, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			_ = unix.Close(childFD)
			return err
		}
		if (st.Mode & unix.S_IFMT) == unix.S_IFDIR {
			if err := removeDirTreeBeneathFD(childFD, entry, depth+1); err != nil {
				_ = unix.Close(childFD)
				return err
			}
		} else {
			if err := unix.Unlinkat(childFD, entry, 0); err != nil && !errors.Is(err, unix.ENOENT) {
				_ = unix.Close(childFD)
				return err
			}
		}
	}
	_ = unix.Close(childFD)
	return unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
}
