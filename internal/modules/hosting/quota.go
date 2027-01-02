package hosting

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

var (
	// usernamePattern matches Spec §3.1 and migrations/0004_cpanel_reseller_accounts.sql.
	usernamePattern = regexp.MustCompile(`^[a-z][a-z0-9]{2,15}$`)

	// reservedUsernames matches Tasks 1 & 2 and Spec §3.1 verbatim.
	reservedUsernames = map[string]struct{}{
		"root":          {},
		"admin":         {},
		"daemon":        {},
		"bin":           {},
		"sys":           {},
		"sync":          {},
		"www-data":      {},
		"nginx":         {},
		"postgres":      {},
		"mysql":         {},
		"mariadb":       {},
		"valkey":        {},
		"redis":         {},
		"docker":        {},
		"ubuntu":        {},
		"debian":        {},
		"hosting-panel": {},
		"hoist":         {},
		"nobody":        {},
		"sshd":          {},
		"mail":          {},
		"ftp":           {},
		"test":          {},
	}

	// multiPartPublicSuffixes is a deterministic RFC-compliant multi-label public suffix table
	// covering major ccSLDs without external network or extra module dependencies.
	multiPartPublicSuffixes = map[string]struct{}{
		// UK
		"co.uk": {}, "org.uk": {}, "gov.uk": {}, "ac.uk": {}, "net.uk": {}, "me.uk": {}, "ltd.uk": {}, "plc.uk": {},
		// Australia
		"com.au": {}, "net.au": {}, "org.au": {}, "edu.au": {}, "gov.au": {}, "asn.au": {}, "id.au": {},
		// Japan
		"co.jp": {}, "ne.jp": {}, "or.jp": {}, "go.jp": {}, "ac.jp": {}, "ed.jp": {}, "gr.jp": {}, "lg.jp": {},
		// New Zealand
		"co.nz": {}, "net.nz": {}, "org.nz": {}, "govt.nz": {}, "ac.nz": {}, "school.nz": {},
		// Brazil
		"com.br": {}, "net.br": {}, "org.br": {}, "gov.br": {}, "edu.br": {},
		// Singapore
		"com.sg": {}, "net.sg": {}, "org.sg": {}, "gov.sg": {}, "edu.sg": {},
		// Bangladesh
		"com.bd": {}, "org.bd": {}, "gov.bd": {}, "edu.bd": {}, "net.bd": {}, "ac.bd": {}, "mil.bd": {},
		// India
		"co.in": {}, "org.in": {}, "net.in": {}, "gov.in": {}, "ac.in": {}, "edu.in": {}, "res.in": {}, "firm.in": {}, "gen.in": {}, "ind.in": {},
		// South Africa
		"co.za": {}, "org.za": {}, "net.za": {}, "gov.za": {}, "ac.za": {}, "edu.za": {}, "web.za": {},
		// Turkey
		"com.tr": {}, "net.tr": {}, "org.tr": {}, "gov.tr": {}, "edu.tr": {}, "gen.tr": {}, "biz.tr": {},
		// Mexico
		"com.mx": {}, "org.mx": {}, "gob.mx": {}, "edu.mx": {}, "net.mx": {},
		// Hong Kong
		"com.hk": {}, "org.hk": {}, "net.hk": {}, "gov.hk": {}, "edu.hk": {}, "idv.hk": {},
		// China
		"com.cn": {}, "net.cn": {}, "org.cn": {}, "gov.cn": {}, "edu.cn": {}, "ac.cn": {},
		// Taiwan
		"com.tw": {}, "org.tw": {}, "net.tw": {}, "gov.tw": {}, "edu.tw": {},
		// South Korea
		"co.kr": {}, "or.kr": {}, "ne.kr": {}, "go.kr": {}, "ac.kr": {},
		// Israel
		"co.il": {}, "org.il": {}, "net.il": {}, "gov.il": {}, "ac.il": {},
		// Indonesia
		"co.id": {}, "or.id": {}, "go.id": {}, "ac.id": {}, "web.id": {}, "my.id": {},
		// Malaysia
		"com.my": {}, "org.my": {}, "net.my": {}, "gov.my": {}, "edu.my": {},
		// Philippines
		"com.ph": {}, "org.ph": {}, "net.ph": {}, "gov.ph": {}, "edu.ph": {},
		// Pakistan
		"com.pk": {}, "org.pk": {}, "net.pk": {}, "gov.pk": {}, "edu.pk": {},
		// Argentina
		"com.ar": {}, "org.ar": {}, "gov.ar": {}, "edu.ar": {},
		// Colombia
		"com.co": {}, "org.co": {}, "gov.co": {}, "edu.co": {},
		// Ukraine
		"com.ua": {}, "org.ua": {}, "net.ua": {}, "gov.ua": {}, "edu.ua": {},
		// Poland
		"com.pl": {}, "net.pl": {}, "org.pl": {}, "gov.pl": {}, "edu.pl": {},
		// Kenya
		"co.ke": {}, "or.ke": {}, "go.ke": {}, "ac.ke": {},
		// Nigeria
		"com.ng": {}, "org.ng": {}, "gov.ng": {}, "edu.ng": {},
		// Egypt
		"com.eg": {}, "org.eg": {}, "gov.eg": {}, "edu.eg": {},
		// Saudi Arabia
		"com.sa": {}, "org.sa": {}, "net.sa": {}, "gov.sa": {}, "edu.sa": {},
		// Thailand
		"co.th": {}, "or.th": {}, "in.th": {}, "go.th": {}, "ac.th": {},
		// Vietnam
		"com.vn": {}, "org.vn": {}, "net.vn": {}, "gov.vn": {}, "edu.vn": {},
	}
)

// ValidateUsername normalizes and validates a Linux/cPanel username against
// ^[a-z][a-z0-9]{2,15}$ and the reserved OS/panel account blocklist.
func ValidateUsername(raw string) (string, error) {
	u := strings.ToLower(strings.TrimSpace(raw))
	if !usernamePattern.MatchString(u) {
		return "", fmt.Errorf("%w: invalid username %q (must match ^[a-z][a-z0-9]{2,15}$)", ErrInvalidInput, raw)
	}
	if _, reserved := reservedUsernames[u]; reserved {
		return "", fmt.Errorf("%w: username %q is reserved", ErrInvalidInput, u)
	}
	return u, nil
}

// ValidatePackageLimits verifies that package resource ceilings satisfy migrations/0004 CHECK constraints.
func ValidatePackageLimits(l PackageLimits) error {
	if l.DiskQuotaMB <= 0 {
		return fmt.Errorf("%w: disk_quota_mb must be > 0", ErrInvalidInput)
	}
	if l.BandwidthQuotaMB <= 0 {
		return fmt.Errorf("%w: bandwidth_quota_mb must be > 0", ErrInvalidInput)
	}
	if l.MaxInodes <= 0 {
		return fmt.Errorf("%w: max_inodes must be > 0", ErrInvalidInput)
	}
	if l.CPUMillicores < 100 {
		return fmt.Errorf("%w: cpu_millicores must be >= 100", ErrInvalidInput)
	}
	if l.MemoryMB < 128 {
		return fmt.Errorf("%w: memory_mb must be >= 128", ErrInvalidInput)
	}
	if l.IOMbps < 5 {
		return fmt.Errorf("%w: io_mbps must be >= 5", ErrInvalidInput)
	}
	if l.MaxProcesses < 16 {
		return fmt.Errorf("%w: max_processes must be >= 16", ErrInvalidInput)
	}
	if l.MaxAddonDomains < -1 || l.MaxSubdomains < -1 || l.MaxParkedDomains < -1 ||
		l.MaxDatabases < -1 || l.MaxFTPAccounts < -1 || l.MaxCronJobs < -1 {
		return fmt.Errorf("%w: count limits must be >= -1", ErrInvalidInput)
	}
	if l.MaxDBConnections < 5 {
		return fmt.Errorf("%w: max_db_connections must be >= 5", ErrInvalidInput)
	}
	if !l.ShellAccess.IsValid() {
		return fmt.Errorf("%w: invalid shell_access %q", ErrInvalidInput, l.ShellAccess)
	}
	if len(l.AllowedRuntimes) == 0 {
		return fmt.Errorf("%w: allowed_runtimes must not be empty", ErrInvalidInput)
	}
	for _, rt := range l.AllowedRuntimes {
		if !IsValidRuntime(rt) {
			return fmt.Errorf("%w: invalid runtime %q", ErrInvalidInput, rt)
		}
	}
	return nil
}

// EvaluateResellerPool enforces Reseller account, disk, bandwidth, database, and single-package
// capacity ceilings when provisioning or transferring a hosting account into reseller's pool.
//
// Overselling semantics (Spec §3.3):
//   - OversellingDisk == false: SUM(child_packages.disk_quota_mb) + delta.DiskQuotaMB <= reseller.DiskQuotaMB
//   - OversellingDisk == true:  SUM(child_usage.total_disk_mb) <= reseller.DiskQuotaMB
//     AND delta.DiskQuotaMB <= reseller.DiskQuotaMB
//   - OversellingBandwidth follows identical rules against reseller.BandwidthQuotaMB.
func EvaluateResellerPool(reseller Reseller, existingAlloc, existingUsage PoolUsage, delta PackageLimits) error {
	allocDelta := PoolUsage{
		Accounts:    1,
		DiskMB:      delta.DiskQuotaMB,
		BandwidthMB: delta.BandwidthQuotaMB,
	}
	if delta.MaxDatabases > 0 {
		allocDelta.Databases = delta.MaxDatabases
	}
	return evaluateResellerPoolDelta(reseller, existingAlloc, existingUsage, delta, allocDelta)
}

func evaluateResellerPoolDelta(
	reseller Reseller,
	existingAlloc PoolUsage,
	existingUsage PoolUsage,
	pkgLimits PackageLimits,
	allocDelta PoolUsage,
) error {
	// 1. Account count cap (-1 = unlimited); checked only when adding accounts so
	// grandfathered resellers above MaxAccounts can still adjust existing accounts.
	if allocDelta.Accounts > 0 && reseller.MaxAccounts >= 0 && existingAlloc.Accounts+allocDelta.Accounts > reseller.MaxAccounts {
		return fmt.Errorf("%w: reseller max_accounts limit (%d) reached", ErrQuotaExceeded, reseller.MaxAccounts)
	}

	// 2. Single-package ceiling vs reseller pool (always enforced, even when overselling is true).
	if pkgLimits.DiskQuotaMB > reseller.DiskQuotaMB {
		return fmt.Errorf("%w: package disk_quota_mb (%d) exceeds reseller pool (%d)", ErrQuotaExceeded, pkgLimits.DiskQuotaMB, reseller.DiskQuotaMB)
	}
	if pkgLimits.BandwidthQuotaMB > reseller.BandwidthQuotaMB {
		return fmt.Errorf("%w: package bandwidth_quota_mb (%d) exceeds reseller pool (%d)", ErrQuotaExceeded, pkgLimits.BandwidthQuotaMB, reseller.BandwidthQuotaMB)
	}
	if reseller.MaxInodes > 0 && pkgLimits.MaxInodes > reseller.MaxInodes {
		return fmt.Errorf("%w: package max_inodes (%d) exceeds reseller limit (%d)", ErrQuotaExceeded, pkgLimits.MaxInodes, reseller.MaxInodes)
	}
	if reseller.CPUMillicores > 0 && pkgLimits.CPUMillicores > reseller.CPUMillicores {
		return fmt.Errorf("%w: package cpu_millicores (%d) exceeds reseller slice cap (%d)", ErrQuotaExceeded, pkgLimits.CPUMillicores, reseller.CPUMillicores)
	}
	if reseller.MemoryMB > 0 && int64(pkgLimits.MemoryMB) > reseller.MemoryMB {
		return fmt.Errorf("%w: package memory_mb (%d) exceeds reseller slice cap (%d)", ErrQuotaExceeded, pkgLimits.MemoryMB, reseller.MemoryMB)
	}

	// 3. Aggregate Disk check (strict reservation vs measured-usage overselling).
	if !reseller.OversellingDisk {
		if existingAlloc.DiskMB+allocDelta.DiskMB > reseller.DiskQuotaMB {
			return fmt.Errorf(
				"%w: reseller strict disk pool exceeded (allocated %d + delta %d > pool %d MB)",
				ErrQuotaExceeded, existingAlloc.DiskMB, allocDelta.DiskMB, reseller.DiskQuotaMB,
			)
		}
	} else {
		if existingUsage.DiskMB > reseller.DiskQuotaMB {
			return fmt.Errorf(
				"%w: reseller oversold disk pool exceeded (measured usage %d > pool %d MB)",
				ErrQuotaExceeded, existingUsage.DiskMB, reseller.DiskQuotaMB,
			)
		}
	}

	// 4. Aggregate Bandwidth check (strict reservation vs measured-usage overselling).
	if !reseller.OversellingBandwidth {
		if existingAlloc.BandwidthMB+allocDelta.BandwidthMB > reseller.BandwidthQuotaMB {
			return fmt.Errorf(
				"%w: reseller strict bandwidth pool exceeded (allocated %d + delta %d > pool %d MB)",
				ErrQuotaExceeded, existingAlloc.BandwidthMB, allocDelta.BandwidthMB, reseller.BandwidthQuotaMB,
			)
		}
	} else {
		if existingUsage.BandwidthMB > reseller.BandwidthQuotaMB {
			return fmt.Errorf(
				"%w: reseller oversold bandwidth pool exceeded (measured usage %d > pool %d MB)",
				ErrQuotaExceeded, existingUsage.BandwidthMB, reseller.BandwidthQuotaMB,
			)
		}
	}

	// 5. Database cap check (-1 = unlimited). Single-package unlimited (-1) or oversized DB caps
	// are always rejected under a finite reseller max_databases cap, even in overselling mode.
	if reseller.MaxDatabases >= 0 {
		if pkgLimits.MaxDatabases < 0 {
			return fmt.Errorf("%w: unlimited package databases disallowed under finite reseller max_databases (%d)", ErrQuotaExceeded, reseller.MaxDatabases)
		}
		if pkgLimits.MaxDatabases > reseller.MaxDatabases {
			return fmt.Errorf("%w: package max_databases (%d) exceeds reseller max_databases (%d)", ErrQuotaExceeded, pkgLimits.MaxDatabases, reseller.MaxDatabases)
		}
		if !reseller.OversellingDisk {
			if existingAlloc.Databases+allocDelta.Databases > reseller.MaxDatabases {
				return fmt.Errorf("%w: reseller max_databases pool (%d) exceeded", ErrQuotaExceeded, reseller.MaxDatabases)
			}
		} else {
			if existingUsage.Databases > reseller.MaxDatabases {
				return fmt.Errorf("%w: reseller measured database count (%d) exceeds pool (%d)", ErrQuotaExceeded, existingUsage.Databases, reseller.MaxDatabases)
			}
		}
	}

	return nil
}

// NormalizeAndExtractETLDPlusOne normalizes a hostname to lowercase without trailing dot,
// validates strict RFC 1035/1123 DNS labels, rejects IPv4/IPv6 literals, localhost/.local/.internal/.arpa,
// bare public suffixes, and any hostname matching reservedHosts (or their subdomains),
// and deterministically extracts its eTLD+1 registrable root domain.
func NormalizeAndExtractETLDPlusOne(domain string, reservedHosts []string) (fqdn, etld string, err error) {
	raw := strings.TrimSpace(domain)
	if raw == "" {
		return "", "", fmt.Errorf("%w: domain must not be empty", ErrInvalidInput)
	}
	if strings.ContainsAny(raw, " \t\r\n/:@*\\") {
		return "", "", fmt.Errorf("%w: domain %q contains illegal characters", ErrInvalidInput, domain)
	}

	lower := strings.ToLower(raw)
	if strings.HasSuffix(lower, ".") {
		lower = strings.TrimSuffix(lower, ".")
		if strings.HasSuffix(lower, ".") {
			return "", "", fmt.Errorf("%w: invalid trailing dots in domain %q", ErrInvalidInput, domain)
		}
	}

	if lower == "" || len(lower) > 253 {
		return "", "", fmt.Errorf("%w: invalid domain length %q", ErrInvalidInput, domain)
	}

	// Reject IPv4 and IPv6 literals (including bracketed IPv6).
	unbracketed := strings.TrimSuffix(strings.TrimPrefix(lower, "["), "]")
	if net.ParseIP(lower) != nil || net.ParseIP(unbracketed) != nil {
		return "", "", fmt.Errorf("%w: IP addresses are not valid hosting domains: %q", ErrInvalidInput, domain)
	}

	labels := strings.Split(lower, ".")
	if len(labels) < 2 {
		return "", "", fmt.Errorf("%w: domain %q must contain at least two DNS labels", ErrInvalidInput, domain)
	}

	for _, label := range labels {
		if !isValidDNSLabel(label) {
			return "", "", fmt.Errorf("%w: invalid DNS label %q in domain %q", ErrInvalidInput, label, domain)
		}
	}

	tld := labels[len(labels)-1]
	if len(tld) < 2 || isAllDigits(tld) {
		return "", "", fmt.Errorf("%w: invalid top-level domain %q", ErrInvalidInput, tld)
	}

	// Reject local, internal, and arpa hostnames.
	if lower == "localhost" ||
		strings.HasSuffix(lower, ".localhost") ||
		strings.HasSuffix(lower, ".local") ||
		strings.HasSuffix(lower, ".internal") ||
		strings.HasSuffix(lower, ".arpa") {
		return "", "", fmt.Errorf("%w: local or internal domain %q is not allowed", ErrInvalidInput, lower)
	}

	// Reject reserved panel/infrastructure hosts and any of their subdomains.
	for _, rh := range reservedHosts {
		norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rh)), ".")
		if norm == "" {
			continue
		}
		if lower == norm || strings.HasSuffix(lower, "."+norm) {
			return "", "", fmt.Errorf("%w: domain %q is reserved", ErrInvalidInput, lower)
		}
	}

	last2 := labels[len(labels)-2] + "." + tld
	if _, isMultiPart := multiPartPublicSuffixes[last2]; isMultiPart {
		if len(labels) < 3 {
			return "", "", fmt.Errorf("%w: %q is a public suffix, not a registrable domain", ErrInvalidInput, lower)
		}
		etld = labels[len(labels)-3] + "." + last2
	} else {
		etld = last2
	}

	return lower, etld, nil
}

// ZoneChainToETLD returns the ordered DNS zone ancestry from most-specific (fqdn)
// down to least-specific registrable root (etld). For example:
//   - ("brand.com", "brand.com") -> ["brand.com"]
//   - ("awit.envaysoft.com", "envaysoft.com") -> ["awit.envaysoft.com", "envaysoft.com"]
//   - ("a.b.envaysoft.com", "envaysoft.com") -> ["a.b.envaysoft.com", "b.envaysoft.com", "envaysoft.com"]
func ZoneChainToETLD(fqdn, etld string) []string {
	cur := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	root := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(etld)), ".")
	if cur == "" {
		return nil
	}
	if root == "" || cur == root || !strings.HasSuffix(cur, "."+root) {
		return []string{cur}
	}
	chain := []string{cur}
	for cur != root {
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			break
		}
		cur = cur[dot+1:]
		chain = append(chain, cur)
	}
	return chain
}

func isValidDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ValidateDocrootRelpath ensures a domain document root is strictly relative under /home/<username>
// with no leading slash, backslashes, control chars, or parent-directory traversal.
func ValidateDocrootRelpath(rel string) (string, error) {
	trimmed := strings.TrimSpace(rel)
	if trimmed == "" {
		return "", fmt.Errorf("%w: docroot_relpath must not be empty", ErrInvalidInput)
	}
	if strings.HasPrefix(trimmed, "/") || strings.Contains(trimmed, "\\") || strings.ContainsAny(trimmed, "\x00\r\n") {
		return "", fmt.Errorf("%w: invalid docroot_relpath %q", ErrInvalidInput, rel)
	}
	parts := strings.Split(trimmed, "/")
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return "", fmt.Errorf("%w: docroot_relpath %q must not contain traversal or empty segments", ErrInvalidInput, rel)
		}
		clean = append(clean, p)
	}
	return strings.Join(clean, "/"), nil
}

// --- Two-Tier Suspension State Machine (Spec §5 Layer 8) ---

// SuspensionAction enumerates every legal suspension or unsuspension event on an account.
type SuspensionAction string

const (
	SuspendActionResellerSuspend       SuspensionAction = "reseller_suspend"
	SuspendActionRootSuspend           SuspensionAction = "root_suspend"
	SuspendActionRootResellerCascade   SuspensionAction = "root_reseller_cascade"
	SuspendActionRootResellerUnsuspend SuspensionAction = "root_reseller_unsuspend"
	SuspendActionResellerUnsuspend     SuspensionAction = "reseller_unsuspend"
	SuspendActionRootUnsuspend         SuspensionAction = "root_unsuspend"
	SuspendActionBandwidthExceeded     SuspensionAction = "bandwidth_exceeded"
	SuspendActionMonthlyBandwidthReset SuspensionAction = "monthly_bandwidth_reset"
)

// SuspensionTransition describes the resulting state from EvaluateAccountSuspensionTransition.
type SuspensionTransition struct {
	NextStatus      AccountStatus
	NextSuspendedBy SuspendedBy
	Changed         bool
}

// EvaluateAccountSuspensionTransition evaluates the exact 8-row suspension truth table from Spec §5 Layer 8.
func EvaluateAccountSuspensionTransition(
	currentStatus AccountStatus,
	currentBy SuspendedBy,
	action SuspensionAction,
) (SuspensionTransition, error) {
	if currentStatus != AccountStatusActive && currentStatus != AccountStatusSuspended {
		return SuspensionTransition{}, fmt.Errorf("%w: cannot apply %s when account status is %s", ErrInvalidStateTransition, action, currentStatus)
	}

	switch action {
	case SuspendActionResellerSuspend:
		if currentStatus == AccountStatusActive {
			return SuspensionTransition{NextStatus: AccountStatusSuspended, NextSuspendedBy: SuspendedByReseller, Changed: true}, nil
		}
		switch currentBy {
		case SuspendedByRoot, SuspendedByRootResellerCascade:
			return SuspensionTransition{}, fmt.Errorf("%w: reseller cannot overwrite root suspension", ErrForbidden)
		case SuspendedByReseller:
			return SuspensionTransition{NextStatus: AccountStatusSuspended, NextSuspendedBy: SuspendedByReseller, Changed: false}, nil
		default: // bandwidth_limit -> upgrade to manual reseller suspension
			return SuspensionTransition{NextStatus: AccountStatusSuspended, NextSuspendedBy: SuspendedByReseller, Changed: true}, nil
		}

	case SuspendActionRootSuspend:
		if currentStatus == AccountStatusSuspended && currentBy == SuspendedByRoot {
			return SuspensionTransition{NextStatus: AccountStatusSuspended, NextSuspendedBy: SuspendedByRoot, Changed: false}, nil
		}
		return SuspensionTransition{NextStatus: AccountStatusSuspended, NextSuspendedBy: SuspendedByRoot, Changed: true}, nil

	case SuspendActionRootResellerCascade:
		if currentStatus == AccountStatusActive {
			return SuspensionTransition{NextStatus: AccountStatusSuspended, NextSuspendedBy: SuspendedByRootResellerCascade, Changed: true}, nil
		}
		// Preserve existing suspended_by (especially 'reseller', 'root', or 'bandwidth_limit')!
		return SuspensionTransition{NextStatus: AccountStatusSuspended, NextSuspendedBy: currentBy, Changed: false}, nil

	case SuspendActionRootResellerUnsuspend:
		if currentStatus == AccountStatusSuspended && currentBy == SuspendedByRootResellerCascade {
			return SuspensionTransition{NextStatus: AccountStatusActive, NextSuspendedBy: SuspendedByNone, Changed: true}, nil
		}
		// Preserve 'reseller', 'root', and 'bandwidth_limit' suspensions!
		return SuspensionTransition{NextStatus: currentStatus, NextSuspendedBy: currentBy, Changed: false}, nil

	case SuspendActionResellerUnsuspend:
		if currentStatus == AccountStatusActive {
			return SuspensionTransition{NextStatus: AccountStatusActive, NextSuspendedBy: SuspendedByNone, Changed: false}, nil
		}
		if currentBy == SuspendedByRoot || currentBy == SuspendedByRootResellerCascade {
			return SuspensionTransition{}, fmt.Errorf("%w: reseller cannot unsuspend account suspended by %s", ErrForbidden, currentBy)
		}
		return SuspensionTransition{NextStatus: AccountStatusActive, NextSuspendedBy: SuspendedByNone, Changed: true}, nil

	case SuspendActionRootUnsuspend:
		if currentStatus == AccountStatusActive {
			return SuspensionTransition{NextStatus: AccountStatusActive, NextSuspendedBy: SuspendedByNone, Changed: false}, nil
		}
		return SuspensionTransition{NextStatus: AccountStatusActive, NextSuspendedBy: SuspendedByNone, Changed: true}, nil

	case SuspendActionBandwidthExceeded:
		if currentStatus == AccountStatusActive {
			return SuspensionTransition{NextStatus: AccountStatusSuspended, NextSuspendedBy: SuspendedByBandwidthLimit, Changed: true}, nil
		}
		// Never downgrade a manual root/reseller suspension into bandwidth_limit.
		return SuspensionTransition{NextStatus: AccountStatusSuspended, NextSuspendedBy: currentBy, Changed: false}, nil

	case SuspendActionMonthlyBandwidthReset:
		if currentStatus == AccountStatusSuspended && currentBy == SuspendedByBandwidthLimit {
			return SuspensionTransition{NextStatus: AccountStatusActive, NextSuspendedBy: SuspendedByNone, Changed: true}, nil
		}
		// Never clear manual root/reseller/cascade suspensions on monthly reset!
		return SuspensionTransition{NextStatus: currentStatus, NextSuspendedBy: currentBy, Changed: false}, nil

	default:
		return SuspensionTransition{}, fmt.Errorf("%w: unknown suspension action %q", ErrInvalidInput, action)
	}
}
