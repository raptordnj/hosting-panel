package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	// ErrInvalidKey indicates a blob key failed strict validation or attempted path traversal.
	ErrInvalidKey = errors.New("storage: invalid blob key")
	// ErrNotFound indicates the requested blob does not exist.
	ErrNotFound = errors.New("storage: blob not found")

	validKeyPattern = regexp.MustCompile(`^[a-zA-Z0-9._/-]+$`)
)

// BlobMeta describes an immutable stored blob.
type BlobMeta struct {
	Key    string
	Size   int64
	SHA256 string
}

// BlobStore persists build artifacts, uploaded archives/binaries, staging artifacts,
// and pre-migration database snapshots.
type BlobStore interface {
	Put(ctx context.Context, key string, r io.Reader) (BlobMeta, error)
	Open(ctx context.Context, key string) (io.ReadCloser, error)
	// Delete removes the blob for key; deleting a non-existent valid key is idempotent (returns nil).
	Delete(ctx context.Context, key string) error
}

// LocalFSBlobStore implements BlobStore on a local directory using atomic temp-file
// writes followed by os.Rename and strict path-traversal rejection.
type LocalFSBlobStore struct {
	rootDir string
}

// NewLocalFSBlobStore initializes a LocalFSBlobStore rooted at rootDir.
func NewLocalFSBlobStore(rootDir string) (*LocalFSBlobStore, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, errors.New("storage: rootDir must not be empty")
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("storage: resolve rootDir: %w", err)
	}
	if err := os.MkdirAll(absRoot, 0o750); err != nil {
		return nil, fmt.Errorf("storage: create rootDir: %w", err)
	}
	return &LocalFSBlobStore{rootDir: absRoot}, nil
}

// ValidateKey checks that key uses only safe path characters and contains no
// absolute prefix, empty segments, or '.'/'..' traversal segments.
func ValidateKey(key string) error {
	if key == "" || strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") {
		return ErrInvalidKey
	}
	if !validKeyPattern.MatchString(key) {
		return ErrInvalidKey
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return ErrInvalidKey
		}
	}
	return nil
}

func (s *LocalFSBlobStore) resolvePath(key string) (string, error) {
	if err := ValidateKey(key); err != nil {
		return "", err
	}
	target := filepath.Clean(filepath.Join(s.rootDir, filepath.FromSlash(key)))
	rel, err := filepath.Rel(s.rootDir, target)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", ErrInvalidKey
	}
	return target, nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr ctxReader) Read(p []byte) (int, error) {
	if err := cr.ctx.Err(); err != nil {
		return 0, err
	}
	return cr.r.Read(p)
}

// Put writes a blob atomically via a temporary file in the destination directory and os.Rename.
func (s *LocalFSBlobStore) Put(ctx context.Context, key string, r io.Reader) (BlobMeta, error) {
	destPath, err := s.resolvePath(key)
	if err != nil {
		return BlobMeta{}, err
	}
	if r == nil {
		return BlobMeta{}, errors.New("storage: nil reader")
	}
	if err := ctx.Err(); err != nil {
		return BlobMeta{}, err
	}

	parentDir := filepath.Dir(destPath)
	if err := os.MkdirAll(parentDir, 0o750); err != nil {
		return BlobMeta{}, fmt.Errorf("storage: create parent dir: %w", err)
	}

	tmp, err := os.CreateTemp(parentDir, ".blob-*.tmp")
	if err != nil {
		return BlobMeta{}, fmt.Errorf("storage: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmp, hasher), ctxReader{ctx: ctx, r: r})
	if err != nil {
		return BlobMeta{}, fmt.Errorf("storage: write blob: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return BlobMeta{}, fmt.Errorf("storage: sync temp blob: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return BlobMeta{}, fmt.Errorf("storage: close temp blob: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o640); err != nil {
		return BlobMeta{}, fmt.Errorf("storage: chmod temp blob: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return BlobMeta{}, fmt.Errorf("storage: atomic rename blob: %w", err)
	}
	committed = true

	return BlobMeta{
		Key:    key,
		Size:   written,
		SHA256: hex.EncodeToString(hasher.Sum(nil)),
	}, nil
}

// Open opens a stored blob for reading.
func (s *LocalFSBlobStore) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	destPath, err := s.resolvePath(key)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.Open(destPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("storage: open blob: %w", err)
	}
	return f, nil
}

// Delete removes a stored blob. Removing a non-existent valid key succeeds cleanly.
func (s *LocalFSBlobStore) Delete(ctx context.Context, key string) error {
	destPath, err := s.resolvePath(key)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Remove(destPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("storage: delete blob: %w", err)
	}
	return nil
}
