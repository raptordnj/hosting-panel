package addons

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
)

const (
	// SignatureAlgorithmEd25519 is the sole accepted asymmetric signature algorithm.
	SignatureAlgorithmEd25519 = "ed25519"
	signatureDomainPrefix     = "hosting-panel-addon-v1:"
)

// ComputeChecksum returns the lowercase hex-encoded SHA-256 digest of payload.
func ComputeChecksum(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// CanonicalManifestBytes returns deterministic JSON bytes of m with Signature cleared
// so signatures cover the entire manifest identity and capabilities.
func CanonicalManifestBytes(m sdk.AddonManifest) ([]byte, error) {
	clone := m
	clone.Signature = nil
	b, err := json.Marshal(clone)
	if err != nil {
		return nil, fmt.Errorf("addons: marshal canonical manifest: %w", err)
	}
	return b, nil
}

// GenerateTestKeyPair creates a fresh Ed25519 keypair for tests and local signing workflows.
func GenerateTestKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// SignPayload computes the SHA-256 digest of payload and signs a domain-separated digest
// message using priv, returning SignatureMetadata suitable for Verification.
func SignPayload(priv ed25519.PrivateKey, keyID string, payload []byte) (sdk.SignatureMetadata, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return sdk.SignatureMetadata{}, fmt.Errorf("%w: invalid ed25519 private key length %d", ErrInvalidSignature, len(priv))
	}
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		return sdk.SignatureMetadata{}, fmt.Errorf("%w: key_id must not be empty", ErrInvalidSignature)
	}

	checksum := ComputeChecksum(payload)
	msg := signingMessage(checksum)
	sig := ed25519.Sign(priv, msg)

	return sdk.SignatureMetadata{
		Algorithm:       SignatureAlgorithmEd25519,
		KeyID:           keyID,
		ChecksumSHA256:  checksum,
		SignatureBase64: base64.StdEncoding.EncodeToString(sig),
		SignedAt:        time.Now().UTC(),
	}, nil
}

// SignManifest computes the Ed25519 + SHA-256 signature over m's canonical manifest bytes
// and returns a copy of m carrying the signature metadata and checksum.
func SignManifest(priv ed25519.PrivateKey, keyID string, m sdk.AddonManifest) (sdk.AddonManifest, error) {
	canonical, err := CanonicalManifestBytes(m)
	if err != nil {
		return sdk.AddonManifest{}, err
	}
	sig, err := SignPayload(priv, keyID, canonical)
	if err != nil {
		return sdk.AddonManifest{}, err
	}
	out := m
	out.Signature = &sig
	return out, nil
}

// SignatureVerifier verifies Ed25519 + SHA-256 package and manifest signatures against
// an allow-list of trusted public keys keyed by KeyID.
type SignatureVerifier struct {
	mu   sync.RWMutex
	keys map[string]ed25519.PublicKey
}

// NewSignatureVerifier creates a SignatureVerifier pre-populated with optional trusted keys.
func NewSignatureVerifier(trusted map[string]ed25519.PublicKey) (*SignatureVerifier, error) {
	v := &SignatureVerifier{
		keys: make(map[string]ed25519.PublicKey, len(trusted)),
	}
	for id, pub := range trusted {
		if err := v.AddTrustedKey(id, pub); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// AddTrustedKey registers an Ed25519 public key under keyID.
func (v *SignatureVerifier) AddTrustedKey(keyID string, pub ed25519.PublicKey) error {
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		return fmt.Errorf("%w: trusted key_id must not be empty", ErrInvalidSignature)
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid ed25519 public key length %d for key %q", ErrInvalidSignature, len(pub), keyID)
	}
	cp := make(ed25519.PublicKey, len(pub))
	copy(cp, pub)

	v.mu.Lock()
	v.keys[keyID] = cp
	v.mu.Unlock()
	return nil
}

// VerifyPayload verifies that payload matches sig.ChecksumSHA256 and that sig.SignatureBase64
// is a valid Ed25519 signature by the trusted public key identified by sig.KeyID.
func (v *SignatureVerifier) VerifyPayload(payload []byte, sig sdk.SignatureMetadata) error {
	if v == nil {
		return fmt.Errorf("%w: verifier is nil", ErrInvalidSignature)
	}
	if strings.ToLower(strings.TrimSpace(sig.Algorithm)) != SignatureAlgorithmEd25519 {
		return fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidSignature, sig.Algorithm)
	}
	keyID := strings.TrimSpace(sig.KeyID)
	if keyID == "" {
		return fmt.Errorf("%w: signature missing key_id", ErrInvalidSignature)
	}

	v.mu.RLock()
	pub, ok := v.keys[keyID]
	v.mu.RUnlock()
	if !ok {
		return fmt.Errorf("%w: untrusted signing key_id %q", ErrInvalidSignature, keyID)
	}

	declaredChecksum := strings.ToLower(strings.TrimSpace(sig.ChecksumSHA256))
	if len(declaredChecksum) != 64 {
		return fmt.Errorf("%w: invalid checksum_sha256 length", ErrInvalidSignature)
	}
	if _, err := hex.DecodeString(declaredChecksum); err != nil {
		return fmt.Errorf("%w: checksum_sha256 is not valid hex", ErrInvalidSignature)
	}

	actualChecksum := ComputeChecksum(payload)
	if subtle.ConstantTimeCompare([]byte(declaredChecksum), []byte(actualChecksum)) != 1 {
		return fmt.Errorf("%w: payload SHA-256 checksum mismatch", ErrInvalidSignature)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig.SignatureBase64))
	if err != nil {
		return fmt.Errorf("%w: signature_base64 decode failed: %v", ErrInvalidSignature, err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid ed25519 signature size %d", ErrInvalidSignature, len(sigBytes))
	}

	if !ed25519.Verify(pub, signingMessage(actualChecksum), sigBytes) {
		return fmt.Errorf("%w: ed25519 signature verification failed", ErrInvalidSignature)
	}
	return nil
}

// VerifyManifest verifies m.Signature against m's canonical manifest JSON bytes.
func (v *SignatureVerifier) VerifyManifest(m sdk.AddonManifest) error {
	if m.Signature == nil {
		return fmt.Errorf("%w: manifest %q has no signature metadata", ErrInvalidSignature, m.ID)
	}
	canonical, err := CanonicalManifestBytes(m)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	return v.VerifyPayload(canonical, *m.Signature)
}

func signingMessage(checksumHex string) []byte {
	return []byte(signatureDomainPrefix + checksumHex)
}
