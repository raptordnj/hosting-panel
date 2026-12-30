package security

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

// TestRFC6238OfficialTestVectors validates the pure-Go stdlib TOTP implementation
// against ALL official RFC 6238 Appendix B test vectors (SHA-1, SHA-256, SHA-512)
// and standard 6-digit SHA-1 derivation.
func TestRFC6238OfficialTestVectors(t *testing.T) {
	seedSHA1 := []byte("12345678901234567890")
	seedSHA256 := []byte("12345678901234567890123456789012")
	seedSHA512 := []byte("1234567890123456789012345678901234567890123456789012345678901234")
	secretSHA1Base32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(seedSHA1)

	vectors := []struct {
		unixSec int64
		sha1    string
		sha256  string
		sha512  string
	}{
		{59, "94287082", "46119246", "90693936"},
		{1111111109, "07081804", "68084774", "25091201"},
		{1111111111, "14050471", "67062674", "99943326"},
		{1234567890, "89005924", "91819424", "93441116"},
		{2000000000, "69279037", "90698825", "38618901"},
		{20000000000, "65353130", "77737706", "47863826"},
	}

	for _, tc := range vectors {
		at := time.Unix(tc.unixSec, 0).UTC()

		got1, err := GenerateTOTPAt(seedSHA1, at, 30, 8, TOTPAlgSHA1)
		if err != nil || got1 != tc.sha1 {
			t.Fatalf("RFC6238 SHA1 T=%d: got (%q, %v), want %q", tc.unixSec, got1, err, tc.sha1)
		}
		got256, err := GenerateTOTPAt(seedSHA256, at, 30, 8, TOTPAlgSHA256)
		if err != nil || got256 != tc.sha256 {
			t.Fatalf("RFC6238 SHA256 T=%d: got (%q, %v), want %q", tc.unixSec, got256, err, tc.sha256)
		}
		got512, err := GenerateTOTPAt(seedSHA512, at, 30, 8, TOTPAlgSHA512)
		if err != nil || got512 != tc.sha512 {
			t.Fatalf("RFC6238 SHA512 T=%d: got (%q, %v), want %q", tc.unixSec, got512, err, tc.sha512)
		}

		// Standard 6-digit SHA-1 TOTP must equal the last 6 digits of the 8-digit vector.
		want6 := tc.sha1[2:]
		got6, err := GenerateTOTP(secretSHA1Base32, at)
		if err != nil || got6 != want6 {
			t.Fatalf("6-digit TOTP T=%d: got (%q, %v), want %q", tc.unixSec, got6, err, want6)
		}
		ok, err := VerifyTOTP(secretSHA1Base32, got6, at)
		if err != nil || !ok {
			t.Fatalf("VerifyTOTP T=%d code=%s: got (%v, %v), want true", tc.unixSec, got6, ok, err)
		}
	}
}

func TestTOTPSecretGenerationURIAndSkewWindow(t *testing.T) {
	sec1, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret 1: %v", err)
	}
	sec2, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret 2: %v", err)
	}
	if sec1 == sec2 {
		t.Fatalf("expected distinct random secrets, got identical %q", sec1)
	}
	// 20 bytes base32 unpadded = 32 chars.
	if len(sec1) != 32 || strings.Contains(sec1, "=") {
		t.Fatalf("expected 32-char unpadded base32 secret, got %q (len=%d)", sec1, len(sec1))
	}
	raw, err := DecodeTOTPSecret(sec1)
	if err != nil || len(raw) != TOTPSecretBytes {
		t.Fatalf("DecodeTOTPSecret failed: len=%d err=%v", len(raw), err)
	}

	uri := BuildOTPAuthURI("HostingPanel", "admin@example.com", sec1)
	wantURI := "otpauth://totp/HostingPanel:admin@example.com?secret=" + sec1 + "&issuer=HostingPanel&digits=6&period=30"
	if uri != wantURI {
		t.Fatalf("BuildOTPAuthURI mismatch:\n got: %s\nwant: %s", uri, wantURI)
	}

	// Verify [-1, 0, +1] window acceptance and [-2, +2] rejection.
	now := time.Unix(1700000015, 0).UTC()
	codePrev2, _ := GenerateTOTP(sec1, now.Add(-60*time.Second))
	codePrev1, _ := GenerateTOTP(sec1, now.Add(-30*time.Second))
	codeCurr, _ := GenerateTOTP(sec1, now)
	codeNext1, _ := GenerateTOTP(sec1, now.Add(30*time.Second))
	codeNext2, _ := GenerateTOTP(sec1, now.Add(60*time.Second))

	for label, code := range map[string]string{"-1": codePrev1, "0": codeCurr, "+1": codeNext1} {
		ok, err := VerifyTOTP(sec1, code, now)
		if err != nil || !ok {
			t.Fatalf("expected step %s code %s to verify, got ok=%v err=%v", label, code, ok, err)
		}
	}
	for label, code := range map[string]string{"-2": codePrev2, "+2": codeNext2} {
		if code == codePrev1 || code == codeCurr || code == codeNext1 {
			continue
		}
		ok, err := VerifyTOTP(sec1, code, now)
		if err != nil || ok {
			t.Fatalf("expected out-of-window step %s code %s to be rejected, got ok=%v err=%v", label, code, ok, err)
		}
	}

	// Reject malformed codes fail-closed.
	for _, bad := range []string{"", "12345", "1234567", "12a456", "000000 "} {
		if bad == codeCurr+" " {
			continue
		}
		ok, err := VerifyTOTP(sec1, bad, now)
		if err != nil || ok {
			t.Fatalf("expected malformed code %q rejected, got ok=%v err=%v", bad, ok, err)
		}
	}
}

func TestRecoveryCodesGenerationAndSingleUseConsumption(t *testing.T) {
	plain, hashed, err := GenerateRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}
	if len(plain) != RecoveryCodeCount || len(hashed) != RecoveryCodeCount {
		t.Fatalf("expected %d recovery codes, got plain=%d hashed=%d", RecoveryCodeCount, len(plain), len(hashed))
	}

	seen := make(map[string]struct{}, len(plain))
	for _, c := range plain {
		if len(c) != 19 { // XXXX-XXXX-XXXX-XXXX
			t.Fatalf("unexpected recovery code format %q", c)
		}
		if _, dup := seen[c]; dup {
			t.Fatalf("duplicate recovery code generated: %q", c)
		}
		seen[c] = struct{}{}
	}

	// Consume code #3 case-insensitively without hyphens.
	candidate := strings.ToLower(strings.ReplaceAll(plain[3], "-", ""))
	remaining, ok := ConsumeRecoveryCode(hashed, candidate)
	if !ok {
		t.Fatalf("expected recovery code %q to match", candidate)
	}
	if len(remaining) != RecoveryCodeCount-1 {
		t.Fatalf("expected %d remaining codes, got %d", RecoveryCodeCount-1, len(remaining))
	}

	// Replay of the same recovery code must fail!
	remaining2, ok := ConsumeRecoveryCode(remaining, plain[3])
	if ok || len(remaining2) != RecoveryCodeCount-1 {
		t.Fatalf("expected replayed recovery code to be rejected, ok=%v len=%d", ok, len(remaining2))
	}

	// Invalid code must fail and leave remaining intact.
	remaining3, ok := ConsumeRecoveryCode(remaining, "0000-0000-0000-0000")
	if ok || len(remaining3) != RecoveryCodeCount-1 {
		t.Fatalf("expected invalid recovery code rejected, ok=%v len=%d", ok, len(remaining3))
	}
}
