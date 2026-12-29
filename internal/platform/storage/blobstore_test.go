package storage_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/platform/storage"
)

func TestLocalFSBlobStoreRoundTripAndRejectsTraversal(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.NewLocalFSBlobStore(dir)
	if err != nil {
		t.Fatalf("NewLocalFSBlobStore failed: %v", err)
	}

	var iface storage.BlobStore = store
	ctx := context.Background()

	payload := []byte("compiled-release-artifact-payload")
	expectedSum := sha256.Sum256(payload)
	expectedHex := hex.EncodeToString(expectedSum[:])

	meta, err := iface.Put(ctx, "apps/app_123/releases/rel_1.tar.gz", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	if meta.Size != int64(len(payload)) {
		t.Fatalf("expected size %d, got %d", len(payload), meta.Size)
	}
	if meta.SHA256 != expectedHex {
		t.Fatalf("expected sha256 %s, got %s", expectedHex, meta.SHA256)
	}

	rc, err := iface.Open(ctx, "apps/app_123/releases/rel_1.tar.gz")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("content mismatch: got %q want %q", got, payload)
	}

	if err := iface.Delete(ctx, "apps/app_123/releases/rel_1.tar.gz"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	if _, err := iface.Open(ctx, "apps/app_123/releases/rel_1.tar.gz"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}

	invalidKeys := []string{
		"../../etc/passwd",
		"../secret",
		"apps/../outside",
		"/etc/passwd",
		"apps//double",
		"apps/./dot",
		"",
		"apps/bad;key",
		"apps/bad\x00key",
		`apps\windows\sep`,
	}
	for _, key := range invalidKeys {
		if _, err := iface.Put(ctx, key, bytes.NewReader(payload)); !errors.Is(err, storage.ErrInvalidKey) {
			t.Fatalf("Put(%q): expected ErrInvalidKey, got %v", key, err)
		}
		if _, err := iface.Open(ctx, key); !errors.Is(err, storage.ErrInvalidKey) {
			t.Fatalf("Open(%q): expected ErrInvalidKey, got %v", key, err)
		}
		if err := iface.Delete(ctx, key); !errors.Is(err, storage.ErrInvalidKey) {
			t.Fatalf("Delete(%q): expected ErrInvalidKey, got %v", key, err)
		}
	}
}
