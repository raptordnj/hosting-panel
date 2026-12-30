package files

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	maxSearchLineScanBytes = 256 * 1024
	maxSearchPreviewRunes  = 240
)

// SearchFiles searches filenames (and optionally UTF-8 text file contents) starting at relPath
// inside the app jail. Enforces bounded directory depth, bounded file size, bounded result count,
// skips binary files and symlinks, and never traverses outside the jail.
func (m *Manager) SearchFiles(ctx context.Context, jail Jail, relPath, query string, searchContent bool, maxResults int) (*SearchResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(query) == "" {
		return nil, fmt.Errorf("%w: search query must not be empty", ErrInvalidPath)
	}
	if hasControlOrNul(query) {
		return nil, fmt.Errorf("%w: search query contains NUL or control character", ErrInvalidPath)
	}

	cleanRel, _, err := validateRelPath(relPath)
	if err != nil {
		return nil, err
	}

	if maxResults <= 0 {
		maxResults = DefaultMaxSearchResults
	}
	if maxResults > MaxSearchResultsCap {
		maxResults = MaxSearchResultsCap
	}

	jh, err := m.openJailRoot(jail)
	if err != nil {
		return nil, err
	}
	defer func() { _ = jh.Close() }()

	startFD, startReal, err := m.openBeneath(jh.fd, jh.rootReal, cleanRel, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(startFD) }()

	state := &searchState{
		queryLower:    strings.ToLower(query),
		searchContent: searchContent,
		maxResults:    maxResults,
		skipTrash:     cleanRel == "",
		result: &SearchResult{
			Query:   query,
			Matches: make([]SearchMatch, 0),
		},
	}

	if err := m.searchDirFD(ctx, startFD, startReal, cleanRel, 0, state); err != nil {
		return nil, err
	}
	return state.result, nil
}

type searchState struct {
	queryLower    string
	searchContent bool
	maxResults    int
	skipTrash     bool
	result        *SearchResult
}

func (s *searchState) addMatch(match SearchMatch) bool {
	if len(s.result.Matches) >= s.maxResults {
		s.result.Truncated = true
		return false
	}
	s.result.Matches = append(s.result.Matches, match)
	if len(s.result.Matches) >= s.maxResults {
		return false
	}
	return true
}

func (m *Manager) searchDirFD(ctx context.Context, dirFD int, dirReal, curRel string, depth int, st *searchState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > m.maxSearchDepth {
		return nil
	}
	if len(st.result.Matches) >= st.maxResults {
		st.result.Truncated = true
		return nil
	}

	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return mapOSError(err)
	}
	dirFile := os.NewFile(uintptr(dupFD), dirReal)
	names, readErr := dirFile.Readdirnames(-1)
	_ = dirFile.Close()
	if readErr != nil {
		return mapOSError(readErr)
	}
	sort.Strings(names)

	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(st.result.Matches) >= st.maxResults {
			st.result.Truncated = true
			return nil
		}
		if depth == 0 && st.skipTrash && name == TrashDirName {
			continue
		}

		var entrySt unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &entrySt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}

		// Never follow symlinks during search.
		fileType := entrySt.Mode & unix.S_IFMT
		if fileType == unix.S_IFLNK {
			continue
		}

		entryRel := name
		if curRel != "" {
			entryRel = curRel + "/" + name
		}

		isDir := fileType == unix.S_IFDIR
		if strings.Contains(strings.ToLower(name), st.queryLower) {
			if !st.addMatch(SearchMatch{
				RelPath:   entryRel,
				Name:      name,
				IsDir:     isDir,
				MatchType: "name",
			}) {
				// Reached maxResults; continue checking whether more matches exist? Mark truncated on next item.
			}
		}

		if isDir {
			if depth < m.maxSearchDepth {
				subFD, subReal, err := m.openBeneath(dirFD, dirReal, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
				if err != nil {
					continue
				}
				walkErr := m.searchDirFD(ctx, subFD, subReal, entryRel, depth+1, st)
				_ = unix.Close(subFD)
				if walkErr != nil {
					return walkErr
				}
			}
			continue
		}

		if fileType == unix.S_IFREG && st.searchContent && entrySt.Size > 0 && entrySt.Size <= m.maxSearchFileBytes {
			if len(st.result.Matches) >= st.maxResults {
				st.result.Truncated = true
				return nil
			}
			if err := m.searchFileContentFD(ctx, dirFD, dirReal, name, entryRel, st); err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return err
				}
				// Skip unreadable or vanished files safely.
			}
		}
	}
	return nil
}

func (m *Manager) searchFileContentFD(ctx context.Context, parentFD int, parentReal, name, entryRel string, st *searchState) error {
	fd, fullPath, err := m.openBeneath(parentFD, parentReal, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), fullPath)
	defer func() { _ = f.Close() }()

	var fileSt unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &fileSt); err != nil {
		return err
	}
	if (fileSt.Mode&unix.S_IFMT) != unix.S_IFREG || fileSt.Size > m.maxSearchFileBytes {
		return nil
	}

	// Sniff up to binarySniffBytes+1 bytes so files larger than binarySniffBytes trigger
	// partial-UTF-8-tail trimming in IsBinaryContent instead of misclassifying a split rune.
	head := make([]byte, binarySniffBytes+1)
	n, readErr := readUpTo(f, head)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return readErr
	}
	head = head[:n]
	if n == 0 || IsBinaryContent(head) {
		return nil
	}
	st.result.ScannedFiles++

	combined := io.MultiReader(bytes.NewReader(head), io.LimitReader(f, m.maxSearchFileBytes-int64(n)))
	scanner := bufio.NewScanner(combined)
	scanner.Buffer(make([]byte, 4096), maxSearchLineScanBytes)

	lineNum := 0
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		lineNum++
		line := scanner.Text()
		if strings.Contains(strings.ToLower(line), st.queryLower) {
			if len(st.result.Matches) >= st.maxResults {
				st.result.Truncated = true
				return nil
			}
			st.addMatch(SearchMatch{
				RelPath:    entryRel,
				Name:       name,
				IsDir:      false,
				MatchType:  "content",
				LineNumber: lineNum,
				LineText:   truncatePreview(strings.TrimSpace(line), maxSearchPreviewRunes),
			})
		}
	}
	return nil
}

func truncatePreview(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "..."
}

func readUpTo(r io.Reader, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			break
		}
	}
	return total, nil
}
