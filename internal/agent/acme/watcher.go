package acme

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// DefaultRenewThreshold flags certificates expiring in less than 14 days.
	DefaultRenewThreshold = 14 * 24 * time.Hour

	defaultWatchInterval = 1 * time.Hour
	privKeyFilename      = "privkey.pem"
	fullchainFilename    = "fullchain.pem"
	maxCertFileBytes     = 2 << 20 // 2 MiB
)

// CertPairPaths returns the canonical traversal-safe paths for privkey.pem and fullchain.pem
// under <certDir>/<domain>/.
func CertPairPaths(certDir, domain string) (keyPath, fullchainPath string, err error) {
	if err := validateSafeDirPath(certDir); err != nil {
		return "", "", fmt.Errorf("certDir: %w", err)
	}
	normDomain, err := validateStorageDomain(domain)
	if err != nil {
		return "", "", err
	}

	absCertDir, err := filepath.Abs(certDir)
	if err != nil {
		return "", "", fmt.Errorf("resolve certDir: %w", err)
	}
	domainDir := filepath.Join(absCertDir, normDomain)
	rel, err := filepath.Rel(absCertDir, domainDir)
	if err != nil || rel != normDomain || strings.ContainsAny(rel, `/\`) || strings.Contains(rel, "..") {
		return "", "", fmt.Errorf("%w: domain directory escapes certDir", ErrInvalidDomain)
	}

	return filepath.Join(domainDir, privKeyFilename), filepath.Join(domainDir, fullchainFilename), nil
}

// WriteCertPairAtomic validates domain and PEM payloads, then writes privkey.pem (strict 0600)
// and fullchain.pem (0644) under <certDir>/<domain>/ via temp file + fsync + atomic os.Rename.
func WriteCertPairAtomic(certDir, domain string, keyPEM, fullchainPEM []byte) error {
	keyPath, fullchainPath, err := CertPairPaths(certDir, domain)
	if err != nil {
		return err
	}
	if err := validatePrivateKeyPEM(keyPEM); err != nil {
		return fmt.Errorf("invalid private key PEM: %w", err)
	}
	if _, err := parseLeafCertificatePEM(fullchainPEM); err != nil {
		return fmt.Errorf("invalid fullchain PEM: %w", err)
	}

	domainDir := filepath.Dir(keyPath)
	if info, statErr := os.Lstat(domainDir); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: certificate domain directory must not be a symlink", ErrInvalidPath)
	}
	if err := os.MkdirAll(domainDir, 0o755); err != nil {
		return fmt.Errorf("create certificate domain dir: %w", err)
	}

	// Enforce 0600 BEFORE writing any private key material to disk.
	if err := writeFileAtomic(keyPath, keyPEM, 0o600, true); err != nil {
		return fmt.Errorf("write private key atomically: %w", err)
	}
	if err := writeFileAtomic(fullchainPath, fullchainPEM, 0o644, false); err != nil {
		return fmt.Errorf("write fullchain atomically: %w", err)
	}
	return nil
}

// CertStatus describes the parsed expiry state of an on-disk TLS certificate.
type CertStatus struct {
	Domain       string
	CertPath     string
	Subject      string
	DNSNames     []string
	SerialNumber string
	NotBefore    time.Time
	NotAfter     time.Time
	TimeUntilExp time.Duration
	Expired      bool
	ExpiringSoon bool
}

// CertWatcherConfig configures a CertWatcher that scans managed certificate directories.
type CertWatcherConfig struct {
	CertDirs       []string
	RenewThreshold time.Duration
	Interval       time.Duration
	Now            func() time.Time
	OnExpiring     func(ctx context.Context, status CertStatus) error
}

// CertWatcher scans certificate directories, parses leaf X.509 NotAfter timestamps,
// flags certificates expiring within the configured threshold (default < 14 days) or expired,
// and invokes an optional OnExpiring callback.
type CertWatcher struct {
	certDirs       []string
	renewThreshold time.Duration
	interval       time.Duration
	now            func() time.Time
	onExpiring     func(ctx context.Context, status CertStatus) error
}

// NewCertWatcher constructs a validated CertWatcher.
func NewCertWatcher(cfg CertWatcherConfig) (*CertWatcher, error) {
	if len(cfg.CertDirs) == 0 {
		return nil, fmt.Errorf("%w: at least one certificate directory is required", ErrInvalidConfig)
	}
	dirs := make([]string, 0, len(cfg.CertDirs))
	for _, d := range cfg.CertDirs {
		if err := validateSafeDirPath(d); err != nil {
			return nil, fmt.Errorf("cert watcher dir: %w", err)
		}
		absDir, err := filepath.Abs(d)
		if err != nil {
			return nil, fmt.Errorf("resolve cert watcher dir %q: %w", d, err)
		}
		dirs = append(dirs, absDir)
	}

	threshold := cfg.RenewThreshold
	if threshold <= 0 {
		threshold = DefaultRenewThreshold
	}
	interval := cfg.Interval
	if interval <= 0 {
		interval = defaultWatchInterval
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &CertWatcher{
		certDirs:       dirs,
		renewThreshold: threshold,
		interval:       interval,
		now:            nowFn,
		onExpiring:     cfg.OnExpiring,
	}, nil
}

// Scan inspects every configured certificate directory, returns the status of every discovered
// certificate, and invokes OnExpiring for each certificate expiring within the threshold or expired.
func (w *CertWatcher) Scan(ctx context.Context) ([]CertStatus, error) {
	now := w.now().UTC()
	var results []CertStatus
	var errs []error

	for _, root := range w.certDirs {
		if err := ctx.Err(); err != nil {
			return results, err
		}

		entries, err := os.ReadDir(root)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			errs = append(errs, fmt.Errorf("read cert dir %s: %w", root, err))
			continue
		}

		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})

		// Support direct <root>/fullchain.pem as well as <root>/<domain>/fullchain.pem.
		directCert := filepath.Join(root, fullchainFilename)
		if info, statErr := os.Lstat(directCert); statErr == nil && info.Mode().IsRegular() {
			st, parseErr := w.inspectCertFile(directCert, "", now)
			if parseErr != nil {
				errs = append(errs, parseErr)
			} else {
				results = append(results, st)
				if st.ExpiringSoon && w.onExpiring != nil {
					if cbErr := w.onExpiring(ctx, st); cbErr != nil {
						errs = append(errs, fmt.Errorf("onExpiring callback for %s: %w", st.Domain, cbErr))
					}
				}
			}
		}

		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return results, err
			}
			if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			certPath := filepath.Join(root, entry.Name(), fullchainFilename)
			info, statErr := os.Lstat(certPath)
			if statErr != nil {
				if os.IsNotExist(statErr) {
					continue
				}
				errs = append(errs, fmt.Errorf("stat %s: %w", certPath, statErr))
				continue
			}
			if !info.Mode().IsRegular() {
				continue
			}

			st, parseErr := w.inspectCertFile(certPath, entry.Name(), now)
			if parseErr != nil {
				errs = append(errs, parseErr)
				continue
			}
			results = append(results, st)
			if st.ExpiringSoon && w.onExpiring != nil {
				if cbErr := w.onExpiring(ctx, st); cbErr != nil {
					errs = append(errs, fmt.Errorf("onExpiring callback for %s: %w", st.Domain, cbErr))
				}
			}
		}
	}

	return results, errors.Join(errs...)
}

// Run executes an initial Scan and continues scanning at the configured interval until ctx is cancelled.
func (w *CertWatcher) Run(ctx context.Context) error {
	if _, err := w.Scan(ctx); err != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			_, _ = w.Scan(ctx)
		}
	}
}

func (w *CertWatcher) inspectCertFile(certPath, domainHint string, now time.Time) (CertStatus, error) {
	info, err := os.Lstat(certPath)
	if err != nil {
		return CertStatus{}, fmt.Errorf("stat certificate %s: %w", certPath, err)
	}
	if info.Size() > maxCertFileBytes {
		return CertStatus{}, fmt.Errorf("certificate %s exceeds maximum size (%d bytes)", certPath, maxCertFileBytes)
	}
	data, err := os.ReadFile(certPath)
	if err != nil {
		return CertStatus{}, fmt.Errorf("read certificate %s: %w", certPath, err)
	}
	leaf, err := parseLeafCertificatePEM(data)
	if err != nil {
		return CertStatus{}, fmt.Errorf("parse certificate %s: %w", certPath, err)
	}

	domain := domainHint
	if domain == "" {
		if len(leaf.DNSNames) > 0 {
			domain = leaf.DNSNames[0]
		} else {
			domain = leaf.Subject.CommonName
		}
	}

	remaining := leaf.NotAfter.Sub(now)
	expired := !leaf.NotAfter.After(now)
	expiringSoon := expired || remaining < w.renewThreshold

	dnsNames := append([]string(nil), leaf.DNSNames...)

	return CertStatus{
		Domain:       domain,
		CertPath:     certPath,
		Subject:      leaf.Subject.CommonName,
		DNSNames:     dnsNames,
		SerialNumber: leaf.SerialNumber.String(),
		NotBefore:    leaf.NotBefore.UTC(),
		NotAfter:     leaf.NotAfter.UTC(),
		TimeUntilExp: remaining,
		Expired:      expired,
		ExpiringSoon: expiringSoon,
	}, nil
}

func validateStorageDomain(domain string) (string, error) {
	if strings.Contains(domain, "*") {
		return "", fmt.Errorf("%w: wildcard domain %q is not a valid certificate directory name", ErrInvalidDomain, domain)
	}
	if err := ValidateDomain(domain); err != nil {
		return "", err
	}
	return strings.ToLower(domain), nil
}

func validatePrivateKeyPEM(keyPEM []byte) error {
	if len(keyPEM) == 0 {
		return errors.New("empty private key PEM")
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return errors.New("no PEM block found")
	}
	switch block.Type {
	case "EC PRIVATE KEY":
		_, err := x509.ParseECPrivateKey(block.Bytes)
		return err
	case "PRIVATE KEY":
		_, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		return err
	case "RSA PRIVATE KEY":
		_, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		return err
	default:
		return fmt.Errorf("unsupported private key PEM block type %q", block.Type)
	}
}
