package domains

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var domainLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ParsedCustomCert holds validated X.509 metadata extracted from an uploaded PEM pair.
type ParsedCustomCert struct {
	Domain       string
	Issuer       string
	ExpiresAt    time.Time
	FullChainPEM []byte
	KeyPEM       []byte
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

// ValidateDomain enforces strict RFC 1123 hostnames with optional leading "*." wildcard.
func ValidateDomain(raw string) (string, error) {
	if strings.ContainsAny(raw, "\n\r;\x00 \t\"'`$\\/{}") || hasControlChars(raw) || strings.Contains(raw, "..") {
		return "", fmt.Errorf("%w: unsafe characters in domain %q", ErrInvalidInput, raw)
	}
	d := NormalizeDomain(raw)
	if d == "" || len(d) > 253 {
		return "", fmt.Errorf("%w: invalid domain %q", ErrInvalidInput, raw)
	}
	check := strings.TrimPrefix(d, "*.")
	labels := strings.Split(check, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%w: domain must contain at least two labels: %q", ErrInvalidInput, raw)
	}
	for _, lbl := range labels {
		if !domainLabelRe.MatchString(lbl) {
			return "", fmt.Errorf("%w: invalid domain label %q in %q", ErrInvalidInput, lbl, raw)
		}
	}
	return d, nil
}

// ValidateCustomCertPair parses and cryptographically validates an uploaded PEM certificate
// (with optional intermediate chain) and matching private key, rejecting malformed PEM,
// mismatched keypairs, expired certificates, and hostname mismatches.
func ValidateCustomCertPair(req UploadCertificateRequest, now time.Time) (ParsedCustomCert, error) {
	certRaw := strings.TrimSpace(req.CertificatePEM)
	keyRaw := strings.TrimSpace(req.PrivateKeyPEM)
	chainRaw := strings.TrimSpace(req.ChainPEM)

	if certRaw == "" {
		return ParsedCustomCert{}, fmt.Errorf("%w: certificate_pem is required", ErrInvalidInput)
	}
	if keyRaw == "" {
		return ParsedCustomCert{}, fmt.Errorf("%w: private_key_pem is required", ErrInvalidInput)
	}
	if strings.ContainsRune(certRaw, '\x00') || strings.ContainsRune(keyRaw, '\x00') || strings.ContainsRune(chainRaw, '\x00') {
		return ParsedCustomCert{}, fmt.Errorf("%w: PEM input must not contain NUL bytes", ErrInvalidInput)
	}

	fullChain := certRaw
	if chainRaw != "" {
		fullChain = certRaw + "\n" + chainRaw
	}
	fullChainBytes := []byte(fullChain + "\n")
	keyBytes := []byte(keyRaw + "\n")

	// Validate PEM block structure for certificate chain.
	if err := validateCertificatePEMBlocks(fullChainBytes); err != nil {
		return ParsedCustomCert{}, err
	}
	// Validate PEM block structure for private key (single private key block).
	if err := validatePrivateKeyPEMBlock(keyBytes); err != nil {
		return ParsedCustomCert{}, err
	}

	// Cryptographically verify that private key matches the leaf certificate's public key.
	pair, err := tls.X509KeyPair(fullChainBytes, keyBytes)
	if err != nil {
		return ParsedCustomCert{}, fmt.Errorf("%w: certificate and private key pair invalid or mismatched: %v", ErrInvalidInput, err)
	}
	if len(pair.Certificate) == 0 {
		return ParsedCustomCert{}, fmt.Errorf("%w: certificate_pem contains no X.509 certificates", ErrInvalidInput)
	}

	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return ParsedCustomCert{}, fmt.Errorf("%w: parse leaf X.509 certificate: %v", ErrInvalidInput, err)
	}
	for i := 1; i < len(pair.Certificate); i++ {
		if _, err := x509.ParseCertificate(pair.Certificate[i]); err != nil {
			return ParsedCustomCert{}, fmt.Errorf("%w: parse chain certificate #%d: %v", ErrInvalidInput, i, err)
		}
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !leaf.NotAfter.After(leaf.NotBefore) {
		return ParsedCustomCert{}, fmt.Errorf("%w: certificate validity window is invalid", ErrInvalidInput)
	}
	if now.After(leaf.NotAfter) {
		return ParsedCustomCert{}, fmt.Errorf("%w: certificate expired at %s", ErrInvalidInput, leaf.NotAfter.UTC().Format(time.RFC3339))
	}

	domain := strings.TrimSpace(req.Domain)
	if domain != "" {
		norm, err := ValidateDomain(domain)
		if err != nil {
			return ParsedCustomCert{}, err
		}
		if err := verifyCertMatchesDomain(leaf, norm); err != nil {
			return ParsedCustomCert{}, err
		}
		domain = norm
	} else {
		derived, err := deriveDomainFromCert(leaf)
		if err != nil {
			return ParsedCustomCert{}, err
		}
		domain = derived
	}

	issuer := extractCertIssuer(leaf)

	return ParsedCustomCert{
		Domain:       domain,
		Issuer:       issuer,
		ExpiresAt:    leaf.NotAfter.UTC(),
		FullChainPEM: fullChainBytes,
		KeyPEM:       keyBytes,
	}, nil
}

func validateCertificatePEMBlocks(data []byte) error {
	rest := data
	certCount := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("%w: unexpected PEM block type %q in certificate_pem", ErrInvalidInput, block.Type)
		}
		certCount++
	}
	if certCount == 0 {
		return fmt.Errorf("%w: certificate_pem does not contain a valid PEM CERTIFICATE block", ErrInvalidInput)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return fmt.Errorf("%w: certificate_pem contains trailing non-PEM data", ErrInvalidInput)
	}
	return nil
}

func validatePrivateKeyPEMBlock(data []byte) error {
	block, rest := pem.Decode(data)
	if block == nil {
		return fmt.Errorf("%w: private_key_pem does not contain a valid PEM block", ErrInvalidInput)
	}
	if !strings.HasSuffix(block.Type, "PRIVATE KEY") {
		return fmt.Errorf("%w: unexpected PEM block type %q in private_key_pem", ErrInvalidInput, block.Type)
	}
	if next, _ := pem.Decode(rest); next != nil {
		return fmt.Errorf("%w: private_key_pem must contain exactly one private key block", ErrInvalidInput)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return fmt.Errorf("%w: private_key_pem contains trailing non-PEM data", ErrInvalidInput)
	}
	return nil
}

func verifyCertMatchesDomain(leaf *x509.Certificate, domain string) error {
	checkHost := domain
	if strings.HasPrefix(domain, "*.") {
		// Verify wildcard coverage by checking a concrete subdomain under the wildcard.
		checkHost = "wildcard-probe." + strings.TrimPrefix(domain, "*.")
		// Also require an explicit matching wildcard DNSName in the certificate SANs.
		matchedWildcard := false
		for _, san := range leaf.DNSNames {
			if NormalizeDomain(san) == domain {
				matchedWildcard = true
				break
			}
		}
		if !matchedWildcard {
			return fmt.Errorf("%w: certificate does not cover wildcard domain %q", ErrInvalidInput, domain)
		}
	}
	if err := leaf.VerifyHostname(checkHost); err != nil {
		return fmt.Errorf("%w: certificate does not match domain %q: %v", ErrInvalidInput, domain, err)
	}
	return nil
}

func deriveDomainFromCert(leaf *x509.Certificate) (string, error) {
	for _, san := range leaf.DNSNames {
		if norm, err := ValidateDomain(san); err == nil {
			return norm, nil
		}
	}
	if cn := strings.TrimSpace(leaf.Subject.CommonName); cn != "" {
		if norm, err := ValidateDomain(cn); err == nil {
			return norm, nil
		}
	}
	return "", fmt.Errorf("%w: domain is required when certificate has no valid DNS SAN or CN", ErrInvalidInput)
}

func extractCertIssuer(leaf *x509.Certificate) string {
	if cn := strings.TrimSpace(leaf.Issuer.CommonName); cn != "" && !hasControlChars(cn) {
		return cn
	}
	for _, org := range leaf.Issuer.Organization {
		if o := strings.TrimSpace(org); o != "" && !hasControlChars(o) {
			return o
		}
	}
	return "custom"
}
