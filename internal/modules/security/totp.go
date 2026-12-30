package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/url"
	"strings"
	"time"
)

const (
	// TOTPSecretBytes is the RFC 6238 recommended 160-bit (20-byte) shared secret size for HMAC-SHA1.
	TOTPSecretBytes = 20
	// TOTPDigits is the standard 6-digit TOTP code length.
	TOTPDigits = 6
	// TOTPPeriodSeconds is the standard 30-second RFC 6238 time step.
	TOTPPeriodSeconds = 30
	// TOTPSkewSteps checks [-1, 0, +1] steps around the current step to tolerate clock skew.
	TOTPSkewSteps = 1

	// RecoveryCodeCount is the number of single-use recovery codes generated per enrollment.
	RecoveryCodeCount = 8
	// recoveryCodeBytes yields 64 bits of entropy per recovery code (16 uppercase hex chars formatted XXXX-XXXX-XXXX-XXXX).
	recoveryCodeBytes = 8
	recoverySaltBytes = 16
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret generates a 20-byte cryptographically random secret encoded as
// unpadded uppercase RFC 4648 base32.
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, TOTPSecretBytes)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", fmt.Errorf("security/totp: generate secret: %w", err)
	}
	return base32NoPad.EncodeToString(raw), nil
}

// DecodeTOTPSecret decodes a base32-encoded TOTP secret, tolerating optional whitespace,
// hyphens, lowercase letters, and trailing '=' padding.
func DecodeTOTPSecret(secretBase32 string) ([]byte, error) {
	cleaned := strings.ToUpper(strings.TrimSpace(secretBase32))
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.TrimRight(cleaned, "=")
	if cleaned == "" {
		return nil, fmt.Errorf("%w: empty TOTP secret", ErrInvalidInput)
	}
	raw, err := base32NoPad.DecodeString(cleaned)
	if err != nil || len(raw) == 0 {
		return nil, fmt.Errorf("%w: invalid base32 TOTP secret", ErrInvalidInput)
	}
	return raw, nil
}

// BuildOTPAuthURI constructs a standard otpauth://totp URI matching:
// otpauth://totp/HostingPanel:<email>?secret=...&issuer=HostingPanel&digits=6&period=30
func BuildOTPAuthURI(issuer, account, secretBase32 string) string {
	iss := strings.TrimSpace(issuer)
	if iss == "" {
		iss = DefaultTOTPIssuer
	}
	acct := strings.TrimSpace(account)
	sec := strings.ToUpper(strings.TrimRight(strings.TrimSpace(secretBase32), "="))

	label := url.PathEscape(iss) + ":" + url.PathEscape(acct)
	return fmt.Sprintf(
		"otpauth://totp/%s?secret=%s&issuer=%s&digits=%d&period=%d",
		label,
		url.QueryEscape(sec),
		url.QueryEscape(iss),
		TOTPDigits,
		TOTPPeriodSeconds,
	)
}

// TOTPAlgorithm identifies the HMAC hash function for RFC 6238 generation.
type TOTPAlgorithm string

const (
	TOTPAlgSHA1   TOTPAlgorithm = "SHA1"
	TOTPAlgSHA256 TOTPAlgorithm = "SHA256"
	TOTPAlgSHA512 TOTPAlgorithm = "SHA512"
)

// GenerateHOTPWithAlg computes an RFC 4226 / RFC 6238 HOTP value for raw secret bytes,
// counter, digit count (6..9), and hash algorithm using pure Go stdlib crypto/hmac.
func GenerateHOTPWithAlg(secret []byte, counter uint64, digits int, alg TOTPAlgorithm) (string, error) {
	if len(secret) == 0 {
		return "", fmt.Errorf("%w: empty TOTP secret", ErrInvalidInput)
	}
	if digits < 6 || digits > 9 {
		return "", fmt.Errorf("%w: unsupported TOTP digits %d", ErrInvalidInput, digits)
	}

	var hashFn func() hash.Hash
	switch alg {
	case "", TOTPAlgSHA1:
		hashFn = sha1.New
	case TOTPAlgSHA256:
		hashFn = sha256.New
	case TOTPAlgSHA512:
		hashFn = sha512.New
	default:
		return "", fmt.Errorf("%w: unsupported TOTP algorithm %q", ErrInvalidInput, alg)
	}

	var counterBuf [8]byte
	binary.BigEndian.PutUint64(counterBuf[:], counter)

	mac := hmac.New(hashFn, secret)
	_, _ = mac.Write(counterBuf[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	if int(offset)+4 > len(sum) {
		return "", errors.New("security/totp: invalid HMAC digest length")
	}

	truncated := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	mod := pow10(digits)
	return fmt.Sprintf("%0*d", digits, truncated%mod), nil
}

// GenerateTOTPAt computes the RFC 6238 TOTP code for raw secret bytes at timestamp at
// with the given period (seconds), digit count, and HMAC algorithm.
func GenerateTOTPAt(secret []byte, at time.Time, periodSeconds int64, digits int, alg TOTPAlgorithm) (string, error) {
	if periodSeconds <= 0 {
		return "", fmt.Errorf("%w: period must be positive", ErrInvalidInput)
	}
	unixSec := at.Unix()
	if unixSec < 0 {
		return "", fmt.Errorf("%w: timestamp before unix epoch", ErrInvalidInput)
	}
	step := uint64(unixSec / periodSeconds)
	return GenerateHOTPWithAlg(secret, step, digits, alg)
}

// GenerateTOTP computes a standard 6-digit, 30-second HMAC-SHA1 TOTP code for a base32 secret at at.
func GenerateTOTP(secretBase32 string, at time.Time) (string, error) {
	raw, err := DecodeTOTPSecret(secretBase32)
	if err != nil {
		return "", err
	}
	return GenerateTOTPAt(raw, at, TOTPPeriodSeconds, TOTPDigits, TOTPAlgSHA1)
}

// VerifyTOTP validates a 6-digit TOTP code against secretBase32 across the [-1, 0, +1]
// 30-second time steps around now using constant-time comparison across all candidate steps.
func VerifyTOTP(secretBase32, code string, now time.Time) (bool, error) {
	normalized := strings.TrimSpace(code)
	if !isExactDigits(normalized, TOTPDigits) {
		return false, nil
	}
	raw, err := DecodeTOTPSecret(secretBase32)
	if err != nil {
		return false, err
	}
	unixSec := now.Unix()
	if unixSec < 0 {
		return false, fmt.Errorf("%w: timestamp before unix epoch", ErrInvalidInput)
	}
	baseStep := unixSec / TOTPPeriodSeconds

	codeBytes := []byte(normalized)
	matched := 0
	for delta := int64(-TOTPSkewSteps); delta <= int64(TOTPSkewSteps); delta++ {
		step := baseStep + delta
		if step < 0 {
			continue
		}
		candidate, err := GenerateHOTPWithAlg(raw, uint64(step), TOTPDigits, TOTPAlgSHA1)
		if err != nil {
			return false, err
		}
		matched |= subtle.ConstantTimeCompare([]byte(candidate), codeBytes)
	}
	return matched == 1, nil
}

func isExactDigits(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func pow10(n int) uint32 {
	var p uint32 = 1
	for i := 0; i < n; i++ {
		p *= 10
	}
	return p
}

// --- Single-Use Recovery Codes ---

// HashedRecoveryCode stores a salted SHA-256 digest of a single-use recovery code.
// Serialized as JSON and encrypted via platform/crypto.Encryptor before persisting in identity_totp_factors.
type HashedRecoveryCode struct {
	SaltHex   string `json:"salt"`
	DigestHex string `json:"digest"`
}

// GenerateRecoveryCodes generates count (default RecoveryCodeCount = 8) high-entropy
// single-use recovery codes (64-bit random, formatted XXXX-XXXX-XXXX-XXXX) alongside
// their salted SHA-256 hashes.
func GenerateRecoveryCodes(count int) ([]string, []HashedRecoveryCode, error) {
	if count <= 0 {
		count = RecoveryCodeCount
	}
	plain := make([]string, 0, count)
	hashed := make([]HashedRecoveryCode, 0, count)

	for i := 0; i < count; i++ {
		raw := make([]byte, recoveryCodeBytes)
		if _, err := io.ReadFull(rand.Reader, raw); err != nil {
			return nil, nil, fmt.Errorf("security/totp: generate recovery code: %w", err)
		}
		hexStr := strings.ToUpper(hex.EncodeToString(raw))
		formatted := hexStr[0:4] + "-" + hexStr[4:8] + "-" + hexStr[8:12] + "-" + hexStr[12:16]

		h, err := hashRecoveryCode(formatted)
		if err != nil {
			return nil, nil, err
		}
		plain = append(plain, formatted)
		hashed = append(hashed, h)
	}
	return plain, hashed, nil
}

func normalizeRecoveryCode(code string) string {
	s := strings.ToUpper(strings.TrimSpace(code))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

func hashRecoveryCode(code string) (HashedRecoveryCode, error) {
	norm := normalizeRecoveryCode(code)
	if norm == "" {
		return HashedRecoveryCode{}, fmt.Errorf("%w: empty recovery code", ErrInvalidInput)
	}
	salt := make([]byte, recoverySaltBytes)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return HashedRecoveryCode{}, fmt.Errorf("security/totp: generate recovery salt: %w", err)
	}
	digest := computeSaltedRecoveryDigest(salt, norm)
	return HashedRecoveryCode{
		SaltHex:   hex.EncodeToString(salt),
		DigestHex: hex.EncodeToString(digest),
	}, nil
}

func computeSaltedRecoveryDigest(salt []byte, normalizedCode string) []byte {
	h := sha256.New()
	_, _ = h.Write(salt)
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(normalizedCode))
	return h.Sum(nil)
}

// ConsumeRecoveryCode checks candidate against every entry in hashes in constant time
// (evaluating all entries without early return). If matched, it returns the remaining
// slice with the single-use code removed and matched=true.
func ConsumeRecoveryCode(hashes []HashedRecoveryCode, candidate string) ([]HashedRecoveryCode, bool) {
	norm := normalizeRecoveryCode(candidate)
	if norm == "" || len(hashes) == 0 {
		return hashes, false
	}

	matchIdx := -1
	for i, entry := range hashes {
		salt, err1 := hex.DecodeString(entry.SaltHex)
		expected, err2 := hex.DecodeString(entry.DigestHex)
		if err1 != nil || err2 != nil || len(salt) == 0 || len(expected) != sha256.Size {
			continue
		}
		computed := computeSaltedRecoveryDigest(salt, norm)
		if subtle.ConstantTimeCompare(computed, expected) == 1 && matchIdx == -1 {
			matchIdx = i
		}
	}

	if matchIdx < 0 {
		return hashes, false
	}

	remaining := make([]HashedRecoveryCode, 0, len(hashes)-1)
	remaining = append(remaining, hashes[:matchIdx]...)
	remaining = append(remaining, hashes[matchIdx+1:]...)
	return remaining, true
}

func marshalRecoveryHashes(hashes []HashedRecoveryCode) ([]byte, error) {
	if hashes == nil {
		hashes = []HashedRecoveryCode{}
	}
	return json.Marshal(hashes)
}

func unmarshalRecoveryHashes(data []byte) ([]HashedRecoveryCode, error) {
	if len(data) == 0 {
		return []HashedRecoveryCode{}, nil
	}
	var out []HashedRecoveryCode
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("security/totp: decode recovery codes: %w", err)
	}
	if out == nil {
		out = []HashedRecoveryCode{}
	}
	return out, nil
}
