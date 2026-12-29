package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argon2Time    uint32 = 3
	argon2Memory  uint32 = 64 * 1024
	argon2Threads uint8  = 4
	argon2KeyLen  uint32 = 32
	argon2SaltLen        = 16

	maxVerifyMemory  uint32 = 512 * 1024 // 512 MiB safety cap
	maxVerifyThreads uint8  = 64

	aes256KeyBytes = 32
)

var (
	ErrEmptyPassword    = errors.New("crypto: password must not be empty")
	ErrInvalidHash      = errors.New("crypto: invalid password hash format")
	ErrInvalidKeyLength = errors.New("crypto: master key must be exactly 32 bytes")
	ErrDecryptionFailed = errors.New("crypto: decryption failed")
	ErrInvalidChecksum  = errors.New("crypto: invalid expected sha256 hex digest")
	ErrChecksumMismatch = errors.New("crypto: sha256 checksum mismatch")
	ErrInvalidSignature = errors.New("crypto: invalid GPG signature")
)

// GPGVerifier verifies detached OpenPGP signatures for downloaded runtime artifacts.
type GPGVerifier interface {
	VerifyDetachedSignature(ctx context.Context, payload io.Reader, signature io.Reader, keyring []byte) error
}

// HashPassword hashes a plaintext password with Argon2id using a random 16-byte salt
// and returns a PHC-encoded string.
func HashPassword(pw string) (string, error) {
	if pw == "" {
		return "", ErrEmptyPassword
	}

	salt := make([]byte, argon2SaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("crypto: generate salt: %w", err)
	}

	hash := argon2.IDKey([]byte(pw), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	encoded := fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argon2Memory,
		argon2Time,
		argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	)
	return encoded, nil
}

// VerifyPassword verifies a plaintext password against a PHC-encoded Argon2id hash.
func VerifyPassword(pw, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, ErrInvalidHash
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, ErrInvalidHash
	}

	memory, timeCost, threads, err := parseArgon2Params(parts[3])
	if err != nil {
		return false, err
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return false, ErrInvalidHash
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expectedHash) < 16 {
		return false, ErrInvalidHash
	}

	computed := argon2.IDKey([]byte(pw), salt, timeCost, memory, threads, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(computed, expectedHash) == 1, nil
}

func parseArgon2Params(raw string) (memory, timeCost uint32, threads uint8, err error) {
	kvs := strings.Split(raw, ",")
	if len(kvs) != 3 {
		return 0, 0, 0, ErrInvalidHash
	}

	var seenM, seenT, seenP bool
	for _, kv := range kvs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return 0, 0, 0, ErrInvalidHash
		}
		switch k {
		case "m":
			n, parseErr := strconv.ParseUint(v, 10, 32)
			if parseErr != nil || n == 0 || uint32(n) > maxVerifyMemory {
				return 0, 0, 0, ErrInvalidHash
			}
			memory = uint32(n)
			seenM = true
		case "t":
			n, parseErr := strconv.ParseUint(v, 10, 32)
			if parseErr != nil || n == 0 || n > 64 {
				return 0, 0, 0, ErrInvalidHash
			}
			timeCost = uint32(n)
			seenT = true
		case "p":
			n, parseErr := strconv.ParseUint(v, 10, 8)
			if parseErr != nil || n == 0 || uint8(n) > maxVerifyThreads {
				return 0, 0, 0, ErrInvalidHash
			}
			threads = uint8(n)
			seenP = true
		default:
			return 0, 0, 0, ErrInvalidHash
		}
	}
	if !seenM || !seenT || !seenP {
		return 0, 0, 0, ErrInvalidHash
	}
	return memory, timeCost, threads, nil
}

// Encryptor provides authenticated AES-256-GCM encryption for secrets at rest.
type Encryptor struct {
	aead cipher.AEAD
}

// NewEncryptor constructs an AES-256-GCM Encryptor from a 32-byte key.
func NewEncryptor(kek []byte) (*Encryptor, error) {
	if len(kek) != aes256KeyBytes {
		return nil, ErrInvalidKeyLength
	}
	keyCopy := make([]byte, aes256KeyBytes)
	copy(keyCopy, kek)

	block, err := aes.NewCipher(keyCopy)
	if err != nil {
		return nil, fmt.Errorf("crypto: init aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: init gcm: %w", err)
	}
	return &Encryptor{aead: aead}, nil
}

// Encrypt seals plaintext using a freshly generated 12-byte random nonce prepended
// to the resulting ciphertext and authentication tag.
func (e *Encryptor) Encrypt(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, e.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("crypto: generate nonce: %w", err)
	}
	return e.aead.Seal(nonce, nonce, plaintext, nil), nil
}

// Decrypt authenticates and decrypts a nonce-prefixed AES-256-GCM ciphertext.
func (e *Encryptor) Decrypt(ciphertext []byte) ([]byte, error) {
	nonceSize := e.aead.NonceSize()
	if len(ciphertext) < nonceSize+e.aead.Overhead() {
		return nil, ErrDecryptionFailed
	}
	nonce := ciphertext[:nonceSize]
	sealed := ciphertext[nonceSize:]
	plaintext, err := e.aead.Open(nil, nonce, sealed, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
	}
	return plaintext, nil
}

// VerifySHA256 hashes all bytes read from r and compares the digest in constant time
// against the expected 64-character hex-encoded SHA-256 digest.
func VerifySHA256(r io.Reader, expectedHex string) error {
	if r == nil {
		return errors.New("crypto: nil reader")
	}
	if len(expectedHex) != sha256.Size*2 {
		return ErrInvalidChecksum
	}
	expectedBytes, err := hex.DecodeString(expectedHex)
	if err != nil || len(expectedBytes) != sha256.Size {
		return ErrInvalidChecksum
	}

	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return fmt.Errorf("crypto: read stream for sha256: %w", err)
	}
	actual := h.Sum(nil)
	if subtle.ConstantTimeCompare(actual, expectedBytes) != 1 {
		return fmt.Errorf("%w: expected %s, got %s", ErrChecksumMismatch, strings.ToLower(expectedHex), hex.EncodeToString(actual))
	}
	return nil
}
