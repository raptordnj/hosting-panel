package ops

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBackupManager_DeterministicPlainSnapshot(t *testing.T) {
	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "public", "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "public", "index.html"), []byte("<h1>Hello</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "public", "assets", "app.js"), []byte("console.log(1);"), 0o644); err != nil {
		t.Fatal(err)
	}

	dumpDir := t.TempDir()
	dumpFile := filepath.Join(dumpDir, "main.sql.gz")
	if err := os.WriteFile(dumpFile, []byte("fake-gzip-db-dump"), 0o600); err != nil {
		t.Fatal(err)
	}

	outDir := t.TempDir()
	snap1 := filepath.Join(outDir, "snap1.tar.gz")
	snap2 := filepath.Join(outDir, "snap2.tar.gz")

	bm := NewBackupManager()
	res1, err := bm.CreateSnapshot(context.Background(), srcDir, []string{dumpFile}, snap1, nil)
	if err != nil {
		t.Fatalf("CreateSnapshot 1: %v", err)
	}
	res2, err := bm.CreateSnapshot(context.Background(), srcDir, []string{dumpFile}, snap2, nil)
	if err != nil {
		t.Fatalf("CreateSnapshot 2: %v", err)
	}

	if res1.Encrypted || res2.Encrypted {
		t.Fatalf("expected unencrypted snapshot")
	}
	if res1.SHA256 != res2.SHA256 || res1.SizeBytes != res2.SizeBytes {
		t.Fatalf("plain snapshots are not deterministic: %+v vs %+v", res1, res2)
	}

	// Verify round-trip restore
	restoreDir := filepath.Join(t.TempDir(), "restored")
	restored, err := bm.RestoreSnapshot(context.Background(), snap1, restoreDir, nil, res1.SHA256)
	if err != nil {
		t.Fatalf("RestoreSnapshot plain: %v", err)
	}
	gotHTML, err := os.ReadFile(filepath.Join(restored.AppDir, "public", "index.html"))
	if err != nil || string(gotHTML) != "<h1>Hello</h1>" {
		t.Fatalf("restored index.html mismatch: %q err=%v", string(gotHTML), err)
	}
	gotDump, err := os.ReadFile(filepath.Join(restored.DBDumpsDir, "main.sql.gz"))
	if err != nil || string(gotDump) != "fake-gzip-db-dump" {
		t.Fatalf("restored db dump mismatch: %q err=%v", string(gotDump), err)
	}

	// Passing a key when snapshot is plaintext must fail closed.
	key := make([]byte, 32)
	_, err = bm.RestoreSnapshot(context.Background(), snap1, filepath.Join(t.TempDir(), "r2"), key, res1.SHA256)
	if !errors.Is(err, ErrUnexpectedPlaintext) {
		t.Fatalf("expected ErrUnexpectedPlaintext, got %v", err)
	}
}

func TestBackupManager_EncryptedMultiChunkRoundTripAndTamperDetection(t *testing.T) {
	srcDir := t.TempDir()
	// Create >180 KiB of high-entropy data to span multiple 64 KiB AES-256-GCM chunks.
	bigPayload := make([]byte, 190*1024)
	if _, err := rand.Read(bigPayload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "blob.bin"), bigPayload, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "nested", "config.json"), []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Safe relative symlink inside appDir.
	if err := os.Symlink("../blob.bin", filepath.Join(srcDir, "nested", "blob.link")); err != nil {
		t.Fatal(err)
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	snapPath := filepath.Join(t.TempDir(), "app.tar.gz.enc")
	bm := NewBackupManager()
	res, err := bm.CreateSnapshot(context.Background(), srcDir, nil, snapPath, key)
	if err != nil {
		t.Fatalf("CreateSnapshot encrypted: %v", err)
	}
	if !res.Encrypted || res.SizeBytes == 0 || len(res.SHA256) != 64 {
		t.Fatalf("unexpected encrypted SnapshotResult: %+v", res)
	}

	// Verify file permissions are 0600.
	fi, err := os.Stat(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("encrypted backup mode = %o, want 0600", fi.Mode().Perm())
	}

	// Successful encrypted restore.
	targetDir := filepath.Join(t.TempDir(), "restored")
	restored, err := bm.RestoreSnapshot(context.Background(), snapPath, targetDir, key, res.SHA256)
	if err != nil {
		t.Fatalf("RestoreSnapshot encrypted: %v", err)
	}
	gotBlob, err := os.ReadFile(filepath.Join(restored.AppDir, "blob.bin"))
	if err != nil || !bytes.Equal(gotBlob, bigPayload) {
		t.Fatalf("restored multi-chunk blob mismatch (err=%v, len=%d)", err, len(gotBlob))
	}
	linkTarget, err := os.Readlink(filepath.Join(restored.AppDir, "nested", "blob.link"))
	if err != nil || linkTarget != "../blob.bin" {
		t.Fatalf("restored internal symlink mismatch: %q err=%v", linkTarget, err)
	}

	// Missing key on encrypted archive must fail closed.
	if _, err := bm.RestoreSnapshot(context.Background(), snapPath, filepath.Join(t.TempDir(), "nokey"), nil, res.SHA256); !errors.Is(err, ErrEncryptionKeyRequired) {
		t.Fatalf("expected ErrEncryptionKeyRequired, got %v", err)
	}

	// Wrong key must fail GCM decryption.
	wrongKey := make([]byte, 32)
	copy(wrongKey, key)
	wrongKey[0] ^= 0xff
	if _, err := bm.RestoreSnapshot(context.Background(), snapPath, filepath.Join(t.TempDir(), "wrongkey"), wrongKey, res.SHA256); err == nil {
		t.Fatalf("expected error with wrong encryption key")
	}

	// Wrong SHA-256 must fail before decrypting.
	badSHA := strings.Repeat("0", 64)
	if _, err := bm.RestoreSnapshot(context.Background(), snapPath, filepath.Join(t.TempDir(), "badsha"), key, badSHA); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}

	// Bit-flip tamper WITH recomputed SHA-256 must fail GCM tag authentication.
	raw, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-10] ^= 0x01
	tamperedPath := filepath.Join(t.TempDir(), "tampered.tar.gz.enc")
	if err := os.WriteFile(tamperedPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	tamperedSum := sha256.Sum256(tampered)
	if _, err := bm.RestoreSnapshot(context.Background(), tamperedPath, filepath.Join(t.TempDir(), "tampered"), key, hex.EncodeToString(tamperedSum[:])); err == nil {
		t.Fatalf("expected GCM auth failure on tampered ciphertext")
	}

	// Appending trailing garbage after final chunk must fail VerifyEOF.
	trailing := append(append([]byte(nil), raw...), []byte("junk")...)
	trailingPath := filepath.Join(t.TempDir(), "trailing.tar.gz.enc")
	if err := os.WriteFile(trailingPath, trailing, 0o600); err != nil {
		t.Fatal(err)
	}
	trailingSum := sha256.Sum256(trailing)
	if _, err := bm.RestoreSnapshot(context.Background(), trailingPath, filepath.Join(t.TempDir(), "trailing"), key, hex.EncodeToString(trailingSum[:])); err == nil {
		t.Fatalf("expected failure on trailing data after final encrypted chunk")
	}
}

func buildTestTarGz(t *testing.T, entries func(*tar.Writer)) (string, string) {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	entries(tw)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "evil.tar.gz")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return p, hex.EncodeToString(sum[:])
}

func TestBackupManager_RejectsZipSlipAndSymlinkEscape(t *testing.T) {
	bm := NewBackupManager()

	t.Run("zip-slip dotdot", func(t *testing.T) {
		p, sha := buildTestTarGz(t, func(tw *tar.Writer) {
			data := []byte("pwned")
			_ = tw.WriteHeader(&tar.Header{Name: "../../evil.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))})
			_, _ = tw.Write(data)
		})
		_, err := bm.RestoreSnapshot(context.Background(), p, filepath.Join(t.TempDir(), "out"), nil, sha)
		if !errors.Is(err, ErrBackupTarSlip) {
			t.Fatalf("got %v, want ErrBackupTarSlip", err)
		}
	})

	t.Run("absolute path", func(t *testing.T) {
		p, sha := buildTestTarGz(t, func(tw *tar.Writer) {
			data := []byte("pwned")
			_ = tw.WriteHeader(&tar.Header{Name: "/etc/cron.d/pwn", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))})
			_, _ = tw.Write(data)
		})
		_, err := bm.RestoreSnapshot(context.Background(), p, filepath.Join(t.TempDir(), "out"), nil, sha)
		if !errors.Is(err, ErrBackupTarSlip) {
			t.Fatalf("got %v, want ErrBackupTarSlip", err)
		}
	})

	t.Run("escaping relative symlink", func(t *testing.T) {
		p, sha := buildTestTarGz(t, func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "app/escape", Typeflag: tar.TypeSymlink, Linkname: "../../../etc/passwd", Mode: 0o777})
		})
		_, err := bm.RestoreSnapshot(context.Background(), p, filepath.Join(t.TempDir(), "out"), nil, sha)
		if !errors.Is(err, ErrBackupSymlinkEscape) {
			t.Fatalf("got %v, want ErrBackupSymlinkEscape", err)
		}
	})

	t.Run("absolute symlink", func(t *testing.T) {
		p, sha := buildTestTarGz(t, func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "app/abslink", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow", Mode: 0o777})
		})
		_, err := bm.RestoreSnapshot(context.Background(), p, filepath.Join(t.TempDir(), "out"), nil, sha)
		if !errors.Is(err, ErrBackupSymlinkEscape) {
			t.Fatalf("got %v, want ErrBackupSymlinkEscape", err)
		}
	})

	t.Run("disallowed fifo entry", func(t *testing.T) {
		p, sha := buildTestTarGz(t, func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "app/pipe", Typeflag: tar.TypeFifo, Mode: 0o644})
		})
		_, err := bm.RestoreSnapshot(context.Background(), p, filepath.Join(t.TempDir(), "out"), nil, sha)
		if !errors.Is(err, ErrUnsafeArchiveEntry) {
			t.Fatalf("got %v, want ErrUnsafeArchiveEntry", err)
		}
	})

	t.Run("dstPath inside appDir rejected", func(t *testing.T) {
		appDir := t.TempDir()
		_, err := bm.CreateSnapshot(context.Background(), appDir, nil, filepath.Join(appDir, "snap.tar.gz"), nil)
		if !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected ErrInvalidPath for dstPath inside appDir, got %v", err)
		}
	})

	t.Run("escaping symlink in source appDir rejected during CreateSnapshot", func(t *testing.T) {
		appDir := t.TempDir()
		if err := os.Symlink("/etc/passwd", filepath.Join(appDir, "badlink")); err != nil {
			t.Fatal(err)
		}
		_, err := bm.CreateSnapshot(context.Background(), appDir, nil, filepath.Join(t.TempDir(), "out.tar.gz"), nil)
		if !errors.Is(err, ErrBackupSymlinkEscape) {
			t.Fatalf("expected ErrBackupSymlinkEscape for escaping source symlink, got %v", err)
		}
	})
}

func TestS3Client_SigV4KnownVectorAndSpecialKeyChars(t *testing.T) {
	// Verify against deterministic SigV4 canonical signing vector (AWS S3 GetObject style).
	client, err := NewS3Client(S3Config{
		Endpoint:        "https://s3.amazonaws.com",
		Region:          "us-east-1",
		Bucket:          "examplebucket",
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		UsePathStyle:    false,
	})
	if err != nil {
		t.Fatalf("NewS3Client: %v", err)
	}

	u, canonURI := client.buildObjectURL("backups/my file+1.tar.gz")
	if u.Host != "examplebucket.s3.amazonaws.com" {
		t.Fatalf("virtual-hosted host = %q", u.Host)
	}
	if canonURI != "/backups/my%20file%2B1.tar.gz" {
		t.Fatalf("canonicalURI = %q, want /backups/my%%20file%%2B1.tar.gz", canonURI)
	}
	if !strings.HasSuffix(u.String(), "/backups/my%20file%2B1.tar.gz") {
		t.Fatalf("encoded URL = %q (must not double-escape %%20)", u.String())
	}

	req, err := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	vecTime := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	client.SignRequest(req, "/test.txt", emptySHA256Hex, vecTime)

	// Recompute expected HMAC independently from AWS SigV4 spec steps.
	wantCanon := "GET\n/test.txt\n\nhost:examplebucket.s3.amazonaws.com\nx-amz-content-sha256:" + emptySHA256Hex + "\nx-amz-date:20130524T000000Z\n\nhost;x-amz-content-sha256;x-amz-date\n" + emptySHA256Hex
	wantSTS := "AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n" + sha256Hex([]byte(wantCanon))
	wantKey := deriveSigV4Key("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "20130524", "us-east-1", "s3")
	wantSig := hex.EncodeToString(hmacSHA256(wantKey, []byte(wantSTS)))
	wantAuth := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" + wantSig

	if got := req.Header.Get("Authorization"); got != wantAuth {
		t.Fatalf("Authorization mismatch:\ngot:  %s\nwant: %s", got, wantAuth)
	}
}

func TestS3Client_SigV4SigningAndRoundTrip(t *testing.T) {
	const (
		accessKey = "AKIAIOSFODNN7EXAMPLE"
		secretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
		region    = "us-east-1"
		bucket    = "panel-backups-prod"
	)

	fixedTime := time.Date(2026, 12, 30, 8, 30, 0, 0, time.UTC)

	var mu sync.Mutex
	store := make(map[string][]byte)
	var authHeaders []string

	// Recompute expected SigV4 signature on the server side to verify correctness end-to-end.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		amzDate := r.Header.Get("X-Amz-Date")
		payloadHash := r.Header.Get("X-Amz-Content-Sha256")

		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
			http.Error(w, "missing AWS4-HMAC-SHA256 authorization", http.StatusForbidden)
			return
		}
		if amzDate != "20261230T083000Z" {
			http.Error(w, "unexpected X-Amz-Date: "+amzDate, http.StatusForbidden)
			return
		}
		if payloadHash == "" {
			http.Error(w, "missing X-Amz-Content-Sha256", http.StatusBadRequest)
			return
		}

		// Verify signature independently using a fresh verifier client.
		verifier, _ := NewS3Client(S3Config{
			Endpoint:        "http://" + r.Host,
			Region:          region,
			Bucket:          bucket,
			AccessKeyID:     accessKey,
			SecretAccessKey: secretKey,
			UsePathStyle:    true,
		})
		cloneReq, _ := http.NewRequest(r.Method, "http://"+r.Host+r.URL.RequestURI(), nil)
		cloneReq.Host = r.Host
		if ct := r.Header.Get("Content-Type"); ct != "" {
			cloneReq.Header.Set("Content-Type", ct)
		}
		verifier.SignRequest(cloneReq, r.URL.EscapedPath(), payloadHash, fixedTime)
		if cloneReq.Header.Get("Authorization") != auth {
			http.Error(w, "signature mismatch:\ngot:  "+auth+"\nwant: "+cloneReq.Header.Get("Authorization"), http.StatusForbidden)
			return
		}

		mu.Lock()
		authHeaders = append(authHeaders, auth)
		defer mu.Unlock()

		prefix := "/" + bucket
		if r.Method == http.MethodHead && r.URL.Path == prefix {
			w.WriteHeader(http.StatusOK)
			return
		}
		if !strings.HasPrefix(r.URL.Path, prefix+"/") {
			http.NotFound(w, r)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, prefix+"/")

		switch r.Method {
		case http.MethodPut:
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			// If signed payload hash was sent (not UNSIGNED-PAYLOAD), verify body hash matches!
			if payloadHash != "UNSIGNED-PAYLOAD" {
				sum := sha256.Sum256(body)
				if hex.EncodeToString(sum[:]) != payloadHash {
					http.Error(w, "payload sha256 mismatch", http.StatusBadRequest)
					return
				}
			}
			store[key] = body
			w.Header().Set("ETag", `"etag-12345"`)
			w.WriteHeader(http.StatusOK)

		case http.MethodGet:
			data, ok := store[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("ETag", `"etag-12345"`)
			_, _ = w.Write(data)

		case http.MethodDelete:
			delete(store, key)
			w.WriteHeader(http.StatusNoContent)

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	client, err := NewS3Client(S3Config{
		Endpoint:        srv.URL,
		Region:          region,
		Bucket:          bucket,
		AccessKeyID:     accessKey,
		SecretAccessKey: secretKey,
		UsePathStyle:    true,
		HTTPClient:      srv.Client(),
		Clock:           func() time.Time { return fixedTime },
	})
	if err != nil {
		t.Fatalf("NewS3Client: %v", err)
	}

	// HeadBucket
	if err := client.HeadBucket(context.Background()); err != nil {
		t.Fatalf("HeadBucket: %v", err)
	}

	// PutObject with seekable reader (verifies exact SHA-256 payload signing)
	payload := []byte("encrypted-backup-payload-bytes")
	putRes, err := client.PutObject(context.Background(), "apps/shop/2026-12-30.tar.gz.enc", bytes.NewReader(payload), int64(len(payload)), "application/octet-stream")
	if err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	if putRes.ETag != "etag-12345" || putRes.SHA256 != sha256Hex(payload) {
		t.Fatalf("unexpected PutResult: %+v", putRes)
	}

	// PutObject with non-seekable reader (verifies UNSIGNED-PAYLOAD streaming path)
	streamPayload := []byte("streamed-object-content")
	streamRes, err := client.PutObject(context.Background(), "apps/shop/stream.bin", io.NopCloser(bytes.NewReader(streamPayload)), int64(len(streamPayload)), "")
	if err != nil {
		t.Fatalf("PutObject stream: %v", err)
	}
	if streamRes.SHA256 != "UNSIGNED-PAYLOAD" {
		t.Fatalf("expected UNSIGNED-PAYLOAD for non-seekable reader, got %q", streamRes.SHA256)
	}

	// GetObject
	rc, meta, err := client.GetObject(context.Background(), "apps/shop/2026-12-30.tar.gz.enc")
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, payload) || meta.ETag != "etag-12345" {
		t.Fatalf("GetObject mismatch: got=%q meta=%+v err=%v", string(got), meta, err)
	}

	// DeleteObject
	if err := client.DeleteObject(context.Background(), "apps/shop/2026-12-30.tar.gz.enc"); err != nil {
		t.Fatalf("DeleteObject: %v", err)
	}

	// Subsequent GetObject should return 404 error.
	if _, _, err := client.GetObject(context.Background(), "apps/shop/2026-12-30.tar.gz.enc"); err == nil {
		t.Fatalf("expected 404 after DeleteObject")
	}

	// Reject traversal keys and bad config.
	if _, err := client.PutObject(context.Background(), "../escape.bin", bytes.NewReader(nil), 0, ""); !errors.Is(err, ErrInvalidS3Key) {
		t.Fatalf("expected ErrInvalidS3Key, got %v", err)
	}
	if _, err := NewS3Client(S3Config{Endpoint: "ftp://bad", Bucket: "ok-bucket", AccessKeyID: "k", SecretAccessKey: "s"}); !errors.Is(err, ErrInvalidS3Config) {
		t.Fatalf("expected ErrInvalidS3Config for ftp endpoint, got %v", err)
	}
}
