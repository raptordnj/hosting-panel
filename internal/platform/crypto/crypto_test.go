package crypto_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

func TestArgon2idHashAndVerify(t *testing.T) {
	hash, err := crypto.HashPassword("S3cur3-P@ssphrase!")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("expected PHC argon2id prefix, got %q", hash)
	}

	ok, err := crypto.VerifyPassword("S3cur3-P@ssphrase!", hash)
	if err != nil {
		t.Fatalf("VerifyPassword valid password failed: %v", err)
	}
	if !ok {
		t.Fatal("expected VerifyPassword to return true for matching password")
	}

	ok, err = crypto.VerifyPassword("wrong-password", hash)
	if err != nil {
		t.Fatalf("VerifyPassword wrong password returned error: %v", err)
	}
	if ok {
		t.Fatal("expected VerifyPassword to return false for wrong password")
	}

	if _, err := crypto.VerifyPassword("S3cur3-P@ssphrase!", "$argon2id$tampered"); err == nil {
		t.Fatal("expected error for tampered hash format")
	}

	if _, err := crypto.HashPassword(""); err == nil {
		t.Fatal("expected error for empty password")
	}
}

func TestAES256GCMEnvelopeRoundTrip(t *testing.T) {
	kek := bytes.Repeat([]byte{0x42}, 32)
	enc, err := crypto.NewEncryptor(kek)
	if err != nil {
		t.Fatalf("NewEncryptor failed: %v", err)
	}

	// Mutating caller slice must not affect Encryptor key.
	kek[0] = 0xFF

	plaintext := []byte("DB_PASSWORD=super-secret-value")
	ct1, err := enc.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("first Encrypt failed: %v", err)
	}
	ct2, err := enc.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("second Encrypt failed: %v", err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("expected distinct nonces/ciphertexts across repeated Encrypt calls")
	}
	if bytes.Contains(ct1, plaintext) {
		t.Fatal("ciphertext must not contain raw plaintext")
	}

	got, err := enc.Decrypt(ct1)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("plaintext mismatch: got %q want %q", got, plaintext)
	}

	// Tamper with ciphertext auth tag.
	tampered := append([]byte(nil), ct1...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := enc.Decrypt(tampered); err == nil {
		t.Fatal("expected Decrypt to fail on tampered ciphertext")
	}

	if _, err := crypto.NewEncryptor([]byte("short-key")); err == nil {
		t.Fatal("expected NewEncryptor to reject non-32-byte key")
	}
}

func TestVerifySHA256(t *testing.T) {
	payload := []byte("hosting-panel-runtime-tarball-bytes")
	sum := sha256.Sum256(payload)
	expectedHex := hex.EncodeToString(sum[:])

	if err := crypto.VerifySHA256(bytes.NewReader(payload), expectedHex); err != nil {
		t.Fatalf("expected matching SHA-256 to succeed, got %v", err)
	}

	if err := crypto.VerifySHA256(bytes.NewReader(payload), strings.ToUpper(expectedHex)); err != nil {
		t.Fatalf("expected uppercase matching SHA-256 to succeed, got %v", err)
	}

	badHex := strings.Repeat("0", 64)
	if err := crypto.VerifySHA256(bytes.NewReader(payload), badHex); err == nil {
		t.Fatal("expected mismatched SHA-256 to return error")
	}

	if err := crypto.VerifySHA256(bytes.NewReader(payload), "not-valid-hex"); err == nil {
		t.Fatal("expected invalid hex digest to return error")
	}
}

type noopGPGVerifier struct{}

func (noopGPGVerifier) VerifyDetachedSignature(_ context.Context, _ io.Reader, _ io.Reader, _ []byte) error {
	return nil
}

func TestGPGVerifierInterfaceCompiles(t *testing.T) {
	var v crypto.GPGVerifier = noopGPGVerifier{}
	if err := v.VerifyDetachedSignature(context.Background(), strings.NewReader("data"), strings.NewReader("sig"), nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}
