package nodes

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
)

const (
	defaultCAValidity   = 10 * 365 * 24 * time.Hour
	defaultLeafValidity = 365 * 24 * time.Hour
	clockSkewGrace      = 5 * time.Minute
)

// CAConfig configures generation of a new internal platform root CA.
type CAConfig struct {
	CommonName          string
	Organization        string
	Validity            time.Duration
	DefaultLeafValidity time.Duration
	Now                 func() time.Time
}

// MintCertRequest specifies subject identity, SANs, and validity window for a leaf mTLS certificate.
type MintCertRequest struct {
	CommonName  string
	DNSNames    []string
	IPAddresses []net.IP
	Validity    time.Duration
}

// MintedCert holds an immutable leaf mTLS certificate bundle minted by InternalCA.
type MintedCert struct {
	CertPEM      string
	KeyPEM       string
	CACertPEM    string
	SerialNumber string
	Fingerprint  string
	NotBefore    time.Time
	NotAfter     time.Time
}

// InternalCA manages the platform's ECDSA P-256 root CA and mints per-node mTLS leaf certificates.
// Once constructed, all fields are immutable and safe for concurrent use.
type InternalCA struct {
	cert                *x509.Certificate
	key                 *ecdsa.PrivateKey
	certPEM             string
	keyPEM              string
	defaultLeafValidity time.Duration
	now                 func() time.Time
}

// GenerateCA creates a new self-signed ECDSA P-256 root Certificate Authority.
func GenerateCA(cfg CAConfig) (*InternalCA, error) {
	cn := strings.TrimSpace(cfg.CommonName)
	if cn == "" {
		cn = "Hosting Panel Internal Root CA"
	}
	org := strings.TrimSpace(cfg.Organization)
	if org == "" {
		org = "Hosting Panel"
	}
	validity := cfg.Validity
	if validity <= 0 {
		validity = defaultCAValidity
	}
	leafValidity := cfg.DefaultLeafValidity
	if leafValidity <= 0 {
		leafValidity = defaultLeafValidity
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("%w: generate CA key: %v", ErrInvalidCA, err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, fmt.Errorf("%w: generate CA serial: %v", ErrInvalidCA, err)
	}
	ski, err := subjectKeyID(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: compute CA SKI: %v", ErrInvalidCA, err)
	}

	now := nowFn().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{org},
		},
		NotBefore:             now.Add(-clockSkewGrace),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("%w: create CA cert: %v", ErrInvalidCA, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%w: parse CA cert: %v", ErrInvalidCA, err)
	}

	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal CA key: %v", ErrInvalidCA, err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))

	return &InternalCA{
		cert:                cert,
		key:                 priv,
		certPEM:             certPEM,
		keyPEM:              keyPEM,
		defaultLeafValidity: leafValidity,
		now:                 nowFn,
	}, nil
}

// LoadCA parses and validates an existing PEM-encoded ECDSA root CA certificate and private key.
func LoadCA(certPEM, keyPEM []byte) (*InternalCA, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%w: invalid certificate PEM", ErrInvalidCA)
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse certificate: %v", ErrInvalidCA, err)
	}
	if !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, fmt.Errorf("%w: certificate is not a valid CA", ErrInvalidCA)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("%w: invalid private key PEM", ErrInvalidCA)
	}
	priv, err := parseECDSAPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCA, err)
	}

	certPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !certPub.Equal(&priv.PublicKey) {
		return nil, fmt.Errorf("%w: private key does not match CA certificate public key", ErrInvalidCA)
	}

	return &InternalCA{
		cert:                cert,
		key:                 priv,
		certPEM:             string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
		keyPEM:              string(keyPEM),
		defaultLeafValidity: defaultLeafValidity,
		now:                 time.Now,
	}, nil
}

// MintNodeCert issues an ECDSA P-256 leaf mTLS certificate signed by this root CA.
func (ca *InternalCA) MintNodeCert(req MintCertRequest) (MintedCert, error) {
	if ca == nil || ca.cert == nil || ca.key == nil {
		return MintedCert{}, fmt.Errorf("%w: CA is not initialized", ErrInvalidCA)
	}
	cn := strings.TrimSpace(req.CommonName)
	if cn == "" || containsUnsafeControl(cn) {
		return MintedCert{}, fmt.Errorf("%w: invalid certificate common name", ErrInvalidInput)
	}

	validity := req.Validity
	if validity < 0 {
		return MintedCert{}, fmt.Errorf("%w: certificate validity must be positive", ErrInvalidInput)
	}
	if validity == 0 {
		validity = ca.defaultLeafValidity
	}

	now := ca.now().UTC()
	notBefore := now.Add(-clockSkewGrace)
	notAfter := now.Add(validity)
	if notAfter.After(ca.cert.NotAfter) {
		notAfter = ca.cert.NotAfter
	}
	if !notAfter.After(now) {
		return MintedCert{}, fmt.Errorf("%w: CA certificate has expired", ErrInvalidCA)
	}

	dnsNames := dedupeDNSNames(req.DNSNames)
	for _, d := range dnsNames {
		if d == "" || containsUnsafeControl(d) {
			return MintedCert{}, fmt.Errorf("%w: invalid DNS SAN %q", ErrInvalidInput, d)
		}
	}
	ips := dedupeIPs(req.IPAddresses)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return MintedCert{}, fmt.Errorf("nodes: generate leaf key: %w", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return MintedCert{}, fmt.Errorf("nodes: generate leaf serial: %w", err)
	}
	ski, err := subjectKeyID(&leafKey.PublicKey)
	if err != nil {
		return MintedCert{}, fmt.Errorf("nodes: compute leaf SKI: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: ca.cert.Subject.Organization,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ca.cert.SubjectKeyId,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &leafKey.PublicKey, ca.key)
	if err != nil {
		return MintedCert{}, fmt.Errorf("nodes: sign leaf certificate: %w", err)
	}

	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return MintedCert{}, fmt.Errorf("nodes: marshal leaf key: %w", err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))

	sum := sha256.Sum256(der)
	return MintedCert{
		CertPEM:      certPEM,
		KeyPEM:       keyPEM,
		CACertPEM:    ca.certPEM,
		SerialNumber: serial.Text(16),
		Fingerprint:  hex.EncodeToString(sum[:]),
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}, nil
}

// CertPEM returns the PEM-encoded root CA certificate.
func (ca *InternalCA) CertPEM() string {
	if ca == nil {
		return ""
	}
	return ca.certPEM
}

// KeyPEM returns the PEM-encoded root CA private key.
func (ca *InternalCA) KeyPEM() string {
	if ca == nil {
		return ""
	}
	return ca.keyPEM
}

// CertPool returns a fresh x509.CertPool containing this root CA certificate.
func (ca *InternalCA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	if ca != nil && ca.cert != nil {
		pool.AddCert(ca.cert)
	}
	return pool
}

func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		n = big.NewInt(1)
	}
	return n, nil
}

func subjectKeyID(pub *ecdsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return sum[:20], nil
}

func parseECDSAPrivateKey(der []byte) (*ecdsa.PrivateKey, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		ecKey, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("expected ECDSA private key, got %T", k)
		}
		return ecKey, nil
	}
	if ecKey, err := x509.ParseECPrivateKey(der); err == nil {
		return ecKey, nil
	}
	return nil, fmt.Errorf("unsupported or malformed ECDSA private key")
}

func dedupeDNSNames(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

func dedupeIPs(in []net.IP) []net.IP {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]net.IP, 0, len(in))
	for _, ip := range in {
		if ip == nil {
			continue
		}
		key := ip.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		copied := make(net.IP, len(ip))
		copy(copied, ip)
		out = append(out, copied)
	}
	return out
}

func containsUnsafeControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
