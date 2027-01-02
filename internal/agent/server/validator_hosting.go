package server

import (
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/access"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
)

const (
	HostingUIDMin int32 = 2000
	HostingUIDMax int32 = 60000

	HostingSliceMinCPUMillicores int32 = 100
	HostingSliceMinMemoryMB      int64 = 128
	HostingSliceMinIOMBps        int32 = 5
	HostingSliceMinProcesses     int32 = 16

	HostingMaxDBConnections int32 = 1000

	HostingSocketRootPrefix = "/run/hoist-users/"
	HostingBackupRootPrefix = "/var/lib/hosting-panel/account-backups/"

	ControlPlaneValkeyCachePort int32 = 16379
	ControlPlaneValkeyQueuePort int32 = 16380
)

var (
	// Matches migrations/0004_cpanel_reseller_accounts.sql & identity.ValidateUsername:
	// strictly lowercase POSIX hosting username without underscores so "<username>_"
	// is an unambiguous namespace separator for databases and packages.
	reHostingUsername       = regexp.MustCompile(`^[a-z][a-z0-9]{2,15}$`)
	reHostingDBIdent        = regexp.MustCompile(`^[a-z][a-z0-9_]{2,47}$`)
	reHostingRuntimeVersion = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$`)
	reBandwidthMonth        = regexp.MustCompile(`^20[0-9]{2}-(0[1-9]|1[0-2])$`)
	reValkeyKeyPrefix       = regexp.MustCompile(`^[a-z][a-z0-9_:-]{2,63}$`)
	reHostingFTPSubuser     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	reHostingBcryptHash     = regexp.MustCompile(`^\$2[aby]\$(0[4-9]|[12][0-9]|3[01])\$[./A-Za-z0-9]{53}$`)
	reHostingSHA512Hash     = regexp.MustCompile(`^\$6\$(rounds=[0-9]+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$`)

	reservedHostingUsernames = map[string]struct{}{
		"root":          {},
		"admin":         {},
		"administrator": {},
		"whm":           {},
		"cpanel":        {},
		"reseller":      {},
		"hoist":         {},
		"hosting-panel": {},
		"daemon":        {},
		"bin":           {},
		"sys":           {},
		"sync":          {},
		"www":           {},
		"www-data":      {},
		"nginx":         {},
		"apache":        {},
		"httpd":         {},
		"postgres":      {},
		"postgresql":    {},
		"mysql":         {},
		"mariadb":       {},
		"valkey":        {},
		"redis":         {},
		"docker":        {},
		"podman":        {},
		"ubuntu":        {},
		"debian":        {},
		"nobody":        {},
		"nogroup":       {},
		"sshd":          {},
		"mail":          {},
		"postfix":       {},
		"dovecot":       {},
		"ftp":           {},
		"sftp":          {},
		"test":          {},
		"system":        {},
		"systemd":       {},
		"wheel":         {},
		"sudo":          {},
		"staff":         {},
		"shadow":        {},
		"adm":           {},
		"operator":      {},
		"backup":        {},
		"proxy":         {},
	}

	allowedHostingSQLPrivileges = map[string]struct{}{
		"ALL":                     {},
		"SELECT":                  {},
		"INSERT":                  {},
		"UPDATE":                  {},
		"DELETE":                  {},
		"CREATE":                  {},
		"DROP":                    {},
		"ALTER":                   {},
		"INDEX":                   {},
		"REFERENCES":              {},
		"CREATE TEMPORARY TABLES": {},
		"LOCK TABLES":             {},
		"EXECUTE":                 {},
		"TRIGGER":                 {},
		"SHOW VIEW":               {},
		"CREATE VIEW":             {},
		"CREATE ROUTINE":          {},
		"ALTER ROUTINE":           {},
		"EVENT":                   {},
		"TRUNCATE":                {},
		"USAGE":                   {},
		"CONNECT":                 {},
		"TEMPORARY":               {},
	}
)

// ValidateHostingUsername enforces ^[a-z][a-z0-9]{2,15}$ (fail-closed, no silent normalization)
// and rejects reserved Linux/panel usernames.
func ValidateHostingUsername(username string) error {
	if !reHostingUsername.MatchString(username) {
		return invalidArg("invalid hosting username %q: must match ^[a-z][a-z0-9]{2,15}$", username)
	}
	if _, reserved := reservedHostingUsernames[username]; reserved {
		return invalidArg("invalid hosting username %q: reserved system or panel account", username)
	}
	return nil
}

// ValidateHostingUID enforces the isolated hosting POSIX UID range [2000, 60000].
func ValidateHostingUID(uid int32) error {
	if uid < HostingUIDMin || uid > HostingUIDMax {
		return invalidArg("invalid hosting uid %d: must be within [%d, %d]", uid, HostingUIDMin, HostingUIDMax)
	}
	return nil
}

// ValidateHostingUIDGID enforces UID in [2000, 60000] and GID == UID.
func ValidateHostingUIDGID(uid, gid int32) error {
	if err := ValidateHostingUID(uid); err != nil {
		return err
	}
	if gid != uid {
		return invalidArg("invalid hosting gid %d: must equal uid %d", gid, uid)
	}
	return nil
}

// ValidateHostingDomain enforces a strict lowercase, non-wildcard FQDN without injection chars.
func ValidateHostingDomain(domain string) error {
	if domain == "" {
		return invalidArg("domain is required")
	}
	if domain != strings.ToLower(domain) {
		return invalidArg("invalid domain %q: must be lowercase", domain)
	}
	if strings.HasPrefix(domain, "*.") {
		return invalidArg("invalid domain %q: wildcard domains are not allowed", domain)
	}
	if !strings.Contains(domain, ".") {
		return invalidArg("invalid domain %q: must be a fully qualified domain name", domain)
	}
	return ValidateDomain(domain)
}

// ValidateDocrootRelpath enforces a non-empty relative path strictly beneath /home/<username>.
func ValidateDocrootRelpath(rel string) error {
	if rel == "" {
		return invalidArg("docroot_relpath is required")
	}
	if strings.HasPrefix(rel, "/") || strings.HasSuffix(rel, "/") {
		return invalidArg("invalid docroot_relpath %q: must be a clean relative path", rel)
	}
	if hasControlChars(rel) || hasShellOrConfigMeta(rel) || strings.Contains(rel, "..") || strings.ContainsAny(rel, " \t\\") {
		return invalidArg("invalid docroot_relpath %q: forbidden sequence or control character", rel)
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return invalidArg("invalid docroot_relpath %q: invalid path segment %q", rel, seg)
		}
	}
	return nil
}

// ValidateHostingDBIdentifier enforces <username>_<suffix> naming and strict SQL identifier safety.
func ValidateHostingDBIdentifier(username, ident, field string) error {
	if !reHostingDBIdent.MatchString(ident) {
		return invalidArg("invalid %s %q: must match ^[a-z][a-z0-9_]{2,47}$", field, ident)
	}
	if err := ops.ValidateDBIdentifier(ident); err != nil {
		return invalidArg("invalid %s: %v", field, err)
	}
	prefix := username + "_"
	if !strings.HasPrefix(ident, prefix) || len(ident) <= len(prefix) {
		return invalidArg("invalid %s %q: must start with %q followed by a non-empty suffix", field, ident, prefix)
	}
	return nil
}

// ValidateHostingSliceLimits validates 2-tier LVE cgroup v2 limits.
func ValidateHostingSliceLimits(limits *agentv1.HostingSliceLimits) error {
	if limits == nil {
		return invalidArg("slice_limits are required")
	}
	if r := limits.GetResellerUsername(); r != "" {
		if err := ValidateHostingUsername(r); err != nil {
			return invalidArg("invalid slice_limits.reseller_username: %v", err)
		}
	}
	if limits.GetCpuMillicores() < HostingSliceMinCPUMillicores {
		return invalidArg("invalid slice_limits.cpu_millicores %d: must be >= %d", limits.GetCpuMillicores(), HostingSliceMinCPUMillicores)
	}
	if limits.GetMemoryMb() < HostingSliceMinMemoryMB {
		return invalidArg("invalid slice_limits.memory_mb %d: must be >= %d", limits.GetMemoryMb(), HostingSliceMinMemoryMB)
	}
	if limits.GetMemoryHighMb() < 0 || limits.GetMemoryHighMb() > limits.GetMemoryMb() {
		return invalidArg("invalid slice_limits.memory_high_mb %d: must be in [0, %d]", limits.GetMemoryHighMb(), limits.GetMemoryMb())
	}
	if limits.GetIoMbps() < HostingSliceMinIOMBps {
		return invalidArg("invalid slice_limits.io_mbps %d: must be >= %d", limits.GetIoMbps(), HostingSliceMinIOMBps)
	}
	if limits.GetMaxProcesses() < HostingSliceMinProcesses {
		return invalidArg("invalid slice_limits.max_processes %d: must be >= %d", limits.GetMaxProcesses(), HostingSliceMinProcesses)
	}
	if limits.GetResellerCpuMillicores() < 0 {
		return invalidArg("invalid slice_limits.reseller_cpu_millicores %d: must be non-negative", limits.GetResellerCpuMillicores())
	}
	if limits.GetResellerMemoryMb() < 0 {
		return invalidArg("invalid slice_limits.reseller_memory_mb %d: must be non-negative", limits.GetResellerMemoryMb())
	}
	return nil
}

// ValidateHostingQuotaLimits validates kernel usrquota byte and inode limits.
func ValidateHostingQuotaLimits(quota *agentv1.HostingQuotaLimits) error {
	if quota == nil {
		return invalidArg("quota_limits are required")
	}
	if quota.GetDiskQuotaBytes() <= 0 {
		return invalidArg("invalid quota_limits.disk_quota_bytes %d: must be > 0", quota.GetDiskQuotaBytes())
	}
	if quota.GetMaxInodes() <= 0 {
		return invalidArg("invalid quota_limits.max_inodes %d: must be > 0", quota.GetMaxInodes())
	}
	if quota.GetDiskSoftBytes() < 0 || quota.GetDiskSoftBytes() > quota.GetDiskQuotaBytes() {
		return invalidArg("invalid quota_limits.disk_soft_bytes %d: must be in [0, %d]", quota.GetDiskSoftBytes(), quota.GetDiskQuotaBytes())
	}
	if quota.GetInodeSoftLimit() < 0 || quota.GetInodeSoftLimit() > quota.GetMaxInodes() {
		return invalidArg("invalid quota_limits.inode_soft_limit %d: must be in [0, %d]", quota.GetInodeSoftLimit(), quota.GetMaxInodes())
	}
	if m := quota.GetQuotaMount(); m != "" {
		if err := ValidatePath(m, true); err != nil {
			return err
		}
		if filepath.Clean(m) != m {
			return invalidArg("invalid quota_limits.quota_mount %q: must be clean absolute path", m)
		}
	}
	return nil
}

func validateHostingShellAccess(shell agentv1.HostingShellAccess) error {
	switch shell {
	case agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_UNSPECIFIED,
		agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_DISABLED,
		agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_JAILED_SHELL:
		return nil
	default:
		return invalidArg("invalid shell_access %v", shell)
	}
}

func validateHostingSocketPath(username, p string) error {
	if err := ValidatePath(p, true); err != nil {
		return err
	}
	clean := filepath.Clean(p)
	if clean != p {
		return invalidArg("invalid socket_path %q: must be a clean absolute path", p)
	}
	expectedPrefix := HostingSocketRootPrefix + username + "/"
	if !strings.HasPrefix(clean, expectedPrefix) || len(clean) <= len(expectedPrefix) {
		return invalidArg("invalid socket_path %q: must reside strictly beneath %s", p, expectedPrefix)
	}
	return nil
}

func validateHostingBackupLocalPath(username, p string) error {
	if err := ValidatePath(p, true); err != nil {
		return err
	}
	if isForbiddenSecretsRef(p) {
		return invalidArg("backup path must not target %s", forbiddenSecretsPref)
	}
	clean := filepath.Clean(p)
	if clean != p {
		return invalidArg("invalid backup path %q: must be a clean absolute path", p)
	}
	expectedPrefix := HostingBackupRootPrefix + username + "/"
	if !strings.HasPrefix(clean, expectedPrefix) || len(clean) <= len(expectedPrefix) {
		return invalidArg("invalid backup path %q: must reside strictly beneath %s", p, expectedPrefix)
	}
	return nil
}

func validateHostingBackupAAD(accountID, username string, aad *agentv1.HostingBackupAAD) error {
	if aad == nil {
		return invalidArg("aad_metadata is required")
	}
	if aad.GetAccountId() != accountID {
		return invalidArg("aad_metadata.account_id %q does not match request account_id %q", aad.GetAccountId(), accountID)
	}
	if aad.GetUsername() != username {
		return invalidArg("aad_metadata.username %q does not match request username %q", aad.GetUsername(), username)
	}
	if hasControlChars(aad.GetHkdfSalt()) {
		return invalidArg("aad_metadata.hkdf_salt contains forbidden control characters")
	}
	if hasControlChars(aad.GetAad()) {
		return invalidArg("aad_metadata.aad contains forbidden control characters")
	}
	return nil
}

func validateHostingBackupKind(kind agentv1.HostingBackupKind) error {
	switch kind {
	case agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL,
		agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME,
		agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_DATABASES:
		return nil
	default:
		return invalidArg("invalid backup kind %v", kind)
	}
}

func validateHostingBackupDatabases(username string, dbs []*agentv1.BackupDatabaseSpec) error {
	for i, db := range dbs {
		if err := validateBackupDatabaseSpec(i, db); err != nil {
			return err
		}
		if err := ValidateHostingDBIdentifier(username, db.GetDatabaseName(), "databases.database_name"); err != nil {
			return invalidArg("databases[%d]: %v", i, err)
		}
		if db.GetUsername() != "" {
			if err := ValidateHostingDBIdentifier(username, db.GetUsername(), "databases.username"); err != nil {
				return invalidArg("databases[%d]: %v", i, err)
			}
		}
	}
	return nil
}

func validateHostingBranding(b *agentv1.HostingSuspendBranding) error {
	if b == nil {
		return nil
	}
	for name, val := range map[string]string{
		"company_name":  b.GetCompanyName(),
		"support_email": b.GetSupportEmail(),
		"primary_color": b.GetPrimaryColor(),
		"reason":        b.GetReason(),
	} {
		if hasControlChars(val) {
			return invalidArg("branding.%s contains forbidden control characters", name)
		}
	}
	for name, rawURL := range map[string]string{
		"support_url": b.GetSupportUrl(),
		"logo_url":    b.GetLogoUrl(),
	} {
		if rawURL == "" {
			continue
		}
		if hasControlChars(rawURL) {
			return invalidArg("branding.%s contains forbidden control characters", name)
		}
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return invalidArg("invalid branding.%s %q: must be an http or https URL", name, rawURL)
		}
	}
	return nil
}

func isForbiddenControlPlaneValkeyPort(port int32) bool {
	return port == ControlPlaneValkeyCachePort || port == ControlPlaneValkeyQueuePort
}

func validateHostingRedirect(idx int, r *agentv1.HostingDomainRedirect) error {
	if r == nil {
		return invalidArg("redirects[%d] must not be nil", idx)
	}
	if err := validateNginxLocationPath(r.GetSourcePath()); err != nil {
		return invalidArg("redirects[%d].source_path: %v", idx, err)
	}
	target := r.GetTargetUrl()
	if target == "" || hasControlChars(target) || hasShellOrConfigMeta(target) || strings.ContainsAny(target, " \t\\") {
		return invalidArg("redirects[%d].target_url %q is invalid", idx, target)
	}
	if !strings.HasPrefix(target, "/") {
		u, err := url.Parse(target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return invalidArg("redirects[%d].target_url %q must be a relative path or http(s) URL", idx, target)
		}
	}
	switch r.GetStatusCode() {
	case 301, 302, 307, 308:
	default:
		return invalidArg("redirects[%d].status_code %d must be one of 301, 302, 307, 308", idx, r.GetStatusCode())
	}
	return nil
}

func validateHostingSecurityRule(idx int, r *agentv1.HostingDomainSecurityRule) error {
	if r == nil {
		return invalidArg("security_rules[%d] must not be nil", idx)
	}
	if err := validateNginxLocationPath(r.GetPathPrefix()); err != nil {
		return invalidArg("security_rules[%d].path_prefix: %v", idx, err)
	}
	val := r.GetValue()
	if val == "" || strings.ContainsAny(val, "\x00\n\r") {
		return invalidArg("security_rules[%d].value is invalid", idx)
	}
	switch r.GetKind() {
	case "ip_deny", "ip_allow":
		if _, err := netip.ParsePrefix(val); err != nil {
			if addr, err2 := netip.ParseAddr(val); err2 != nil || addr.Zone() != "" {
				return invalidArg("security_rules[%d].value %q must be a valid IP or CIDR", idx, val)
			}
		}
	case "dir_privacy":
		if hasControlChars(val) {
			return invalidArg("security_rules[%d].value contains forbidden control characters", idx)
		}
	default:
		return invalidArg("security_rules[%d].kind %q must be ip_deny, ip_allow, or dir_privacy", idx, r.GetKind())
	}
	return nil
}

// =============================================================================
// HOSTING USER, CAGE, QUOTA, VALKEY ACL & LOOPBACK FIREWALL VALIDATORS (48-58)
// =============================================================================

func ValidateProvisionHostingUserRequest(req *agentv1.ProvisionHostingUserRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("account_id", req.GetAccountId(), true); err != nil {
		return err
	}
	if err := ValidateHostingUsername(req.GetUsername()); err != nil {
		return err
	}
	if err := ValidateHostingUIDGID(req.GetUid(), req.GetGid()); err != nil {
		return err
	}
	if err := ValidateHostingDomain(req.GetPrimaryDomain()); err != nil {
		return err
	}
	if req.GetPasswordHash() != "" {
		if err := access.ValidatePasswordHash(req.GetPasswordHash()); err != nil {
			return invalidArg("invalid password_hash: %v", err)
		}
	}
	if err := validateHostingShellAccess(req.GetShellAccess()); err != nil {
		return err
	}
	if err := ValidateHostingSliceLimits(req.GetSliceLimits()); err != nil {
		return err
	}
	return ValidateHostingQuotaLimits(req.GetQuotaLimits())
}

func ValidateUpdateHostingUserLimitsRequest(req *agentv1.UpdateHostingUserLimitsRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("account_id", req.GetAccountId(), true); err != nil {
		return err
	}
	if err := ValidateHostingUsername(req.GetUsername()); err != nil {
		return err
	}
	if err := ValidateHostingUID(req.GetUid()); err != nil {
		return err
	}
	if err := validateHostingShellAccess(req.GetShellAccess()); err != nil {
		return err
	}
	if req.GetSliceLimits() == nil && req.GetQuotaLimits() == nil &&
		req.GetShellAccess() == agentv1.HostingShellAccess_HOSTING_SHELL_ACCESS_UNSPECIFIED &&
		len(req.GetPhpVersions()) == 0 {
		return invalidArg("at least one of slice_limits, quota_limits, shell_access, or php_versions must be provided")
	}
	if req.GetSliceLimits() != nil {
		if err := ValidateHostingSliceLimits(req.GetSliceLimits()); err != nil {
			return err
		}
	}
	if req.GetQuotaLimits() != nil {
		if err := ValidateHostingQuotaLimits(req.GetQuotaLimits()); err != nil {
			return err
		}
	}
	for i, ver := range req.GetPhpVersions() {
		if !reHostingRuntimeVersion.MatchString(ver) {
			return invalidArg("invalid php_versions[%d] %q", i, ver)
		}
	}
	return nil
}

func ValidateSetHostingUserSuspendedRequest(req *agentv1.SetHostingUserSuspendedRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("account_id", req.GetAccountId(), true); err != nil {
		return err
	}
	if err := ValidateHostingUsername(req.GetUsername()); err != nil {
		return err
	}
	if err := ValidateHostingUID(req.GetUid()); err != nil {
		return err
	}
	switch req.GetTemplateKind() {
	case agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503,
		agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_BANDWIDTH_EXCEEDED_509:
	case agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_UNSPECIFIED:
		if req.GetSuspended() {
			return invalidArg("template_kind (503 or 509) is required when suspended is true")
		}
	default:
		return invalidArg("invalid template_kind %v", req.GetTemplateKind())
	}
	for i, d := range req.GetDomains() {
		if err := ValidateHostingDomain(d); err != nil {
			return invalidArg("domains[%d]: %v", i, err)
		}
	}
	return validateHostingBranding(req.GetBranding())
}

func ValidateTerminateHostingUserRequest(req *agentv1.TerminateHostingUserRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("account_id", req.GetAccountId(), true); err != nil {
		return err
	}
	if err := ValidateHostingUsername(req.GetUsername()); err != nil {
		return err
	}
	if err := ValidateHostingUID(req.GetUid()); err != nil {
		return err
	}
	if r := req.GetResellerUsername(); r != "" {
		if err := ValidateHostingUsername(r); err != nil {
			return invalidArg("invalid reseller_username: %v", err)
		}
	}
	for i, d := range req.GetDomains() {
		if err := ValidateHostingDomain(d); err != nil {
			return invalidArg("domains[%d]: %v", i, err)
		}
	}
	return nil
}

func ValidateApplyHostingDomainVhostRequest(req *agentv1.ApplyHostingDomainVhostRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("account_id", req.GetAccountId(), true); err != nil {
		return err
	}
	if err := validateSafeID("domain_id", req.GetDomainId(), true); err != nil {
		return err
	}
	if err := ValidateHostingUsername(req.GetUsername()); err != nil {
		return err
	}
	if err := ValidateHostingUID(req.GetUid()); err != nil {
		return err
	}
	if err := ValidateHostingDomain(req.GetDomain()); err != nil {
		return err
	}
	for i, alias := range req.GetAliasDomains() {
		if err := ValidateHostingDomain(alias); err != nil {
			return invalidArg("alias_domains[%d]: %v", i, err)
		}
	}
	if req.GetRemove() {
		return nil
	}

	switch req.GetKind() {
	case agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
		agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_ADDON,
		agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_SUBDOMAIN,
		agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_ALIAS:
	default:
		return invalidArg("invalid domain kind %v", req.GetKind())
	}
	if err := ValidateDocrootRelpath(req.GetDocrootRelpath()); err != nil {
		return err
	}
	switch req.GetRuntimeType() {
	case agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC:
		if len(req.GetEntryArgv()) > 0 {
			return invalidArg("entry_argv is not permitted for static runtime")
		}
	case agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PHP:
		if req.GetRuntimeVersion() == "" || !reHostingRuntimeVersion.MatchString(req.GetRuntimeVersion()) {
			return invalidArg("invalid runtime_version %q for PHP runtime", req.GetRuntimeVersion())
		}
		if len(req.GetEntryArgv()) > 0 {
			return invalidArg("entry_argv is not permitted for PHP runtime")
		}
	case agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
		agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PYTHON,
		agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_GO,
		agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_DOTNET:
		if req.GetRuntimeVersion() != "" && !reHostingRuntimeVersion.MatchString(req.GetRuntimeVersion()) {
			return invalidArg("invalid runtime_version %q", req.GetRuntimeVersion())
		}
		if len(req.GetEntryArgv()) > 0 {
			if err := validateCommandArgv(req.GetEntryArgv()); err != nil {
				return err
			}
		}
	default:
		return invalidArg("invalid runtime_type %v", req.GetRuntimeType())
	}
	if req.GetRuntimeType() != agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PHP &&
		req.GetRuntimeType() != agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC &&
		len(req.GetEntryArgv()) == 0 && req.GetSocketPath() == "" && req.GetListenPort() == 0 {
		return invalidArg("entry_argv, socket_path, or listen_port is required for runtime %v", req.GetRuntimeType())
	}
	if sp := req.GetSocketPath(); sp != "" {
		if err := validateHostingSocketPath(req.GetUsername(), sp); err != nil {
			return err
		}
	}
	if req.GetListenPort() != 0 {
		if err := ValidatePort(req.GetListenPort()); err != nil {
			return err
		}
		if isForbiddenControlPlaneValkeyPort(req.GetListenPort()) {
			return invalidArg("invalid listen_port %d: control-plane Valkey ports (%d, %d) are reserved",
				req.GetListenPort(), ControlPlaneValkeyCachePort, ControlPlaneValkeyQueuePort)
		}
	}
	if err := ValidateEnvMap(req.GetEnv()); err != nil {
		return err
	}
	if req.GetTlsEnabled() {
		if err := ValidatePath(req.GetTlsCertPath(), true); err != nil {
			return err
		}
		if err := ValidatePath(req.GetTlsKeyPath(), true); err != nil {
			return err
		}
		if isForbiddenSecretsRef(req.GetTlsCertPath()) || isForbiddenSecretsRef(req.GetTlsKeyPath()) {
			return invalidArg("tls paths must not target %s", forbiddenSecretsPref)
		}
	} else {
		if req.GetTlsCertPath() != "" {
			if err := ValidatePath(req.GetTlsCertPath(), true); err != nil {
				return err
			}
			if isForbiddenSecretsRef(req.GetTlsCertPath()) {
				return invalidArg("tls paths must not target %s", forbiddenSecretsPref)
			}
		}
		if req.GetTlsKeyPath() != "" {
			if err := ValidatePath(req.GetTlsKeyPath(), true); err != nil {
				return err
			}
			if isForbiddenSecretsRef(req.GetTlsKeyPath()) {
				return invalidArg("tls paths must not target %s", forbiddenSecretsPref)
			}
		}
	}
	for i, r := range req.GetRedirects() {
		if err := validateHostingRedirect(i, r); err != nil {
			return err
		}
	}
	for i, sr := range req.GetSecurityRules() {
		if err := validateHostingSecurityRule(i, sr); err != nil {
			return err
		}
	}
	if err := validateHostingShellAccess(req.GetShellAccess()); err != nil {
		return err
	}
	if req.GetSliceLimits() != nil {
		if err := ValidateHostingSliceLimits(req.GetSliceLimits()); err != nil {
			return err
		}
	}
	return nil
}

func ValidateProvisionUserDatabaseRequest(req *agentv1.ProvisionUserDatabaseRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("account_id", req.GetAccountId(), true); err != nil {
		return err
	}
	if err := ValidateHostingUsername(req.GetUsername()); err != nil {
		return err
	}
	if err := validateSQLDatabaseEngine(req.GetEngine()); err != nil {
		return err
	}
	if req.GetMaxConnections() < 0 || req.GetMaxConnections() > HostingMaxDBConnections {
		return invalidArg("invalid max_connections %d: must be in [0, %d]", req.GetMaxConnections(), HostingMaxDBConnections)
	}
	if err := validateHostOrIP(req.GetHost()); err != nil {
		return err
	}
	if err := validateAnyPort(req.GetPort()); err != nil {
		return err
	}
	if hasControlChars(req.GetAdminDsn()) {
		return invalidArg("admin_dsn contains forbidden control characters")
	}

	// Mode 1: Drop database user/role only (drop_user == true && database_name == "").
	if req.GetDropUser() && req.GetDatabaseName() == "" {
		if req.GetDrop() || req.GetRevokePrivileges() {
			return invalidArg("drop_user without database_name cannot be combined with drop or revoke_privileges")
		}
		if err := ValidateHostingDBIdentifier(req.GetUsername(), req.GetDbUsername(), "db_username"); err != nil {
			return err
		}
		if strings.ContainsAny(req.GetDbPassword(), "\x00\n\r") {
			return invalidArg("db_password contains forbidden control characters")
		}
		return nil
	}

	// Mode 2: Revoke privileges held by db_username on database_name (revoke_privileges == true).
	if req.GetRevokePrivileges() {
		if req.GetDrop() || req.GetDropUser() {
			return invalidArg("revoke_privileges cannot be combined with drop or drop_user")
		}
		if err := ValidateHostingDBIdentifier(req.GetUsername(), req.GetDatabaseName(), "database_name"); err != nil {
			return err
		}
		if err := ValidateHostingDBIdentifier(req.GetUsername(), req.GetDbUsername(), "db_username"); err != nil {
			return err
		}
		if strings.ContainsAny(req.GetDbPassword(), "\x00\n\r") {
			return invalidArg("db_password contains forbidden control characters")
		}
		return nil
	}

	// Mode 3: Provision database/grants or drop database (optionally with drop_user).
	if err := ValidateHostingDBIdentifier(req.GetUsername(), req.GetDatabaseName(), "database_name"); err != nil {
		return err
	}
	if !req.GetDrop() || req.GetDropUser() || req.GetDbUsername() != "" {
		if err := ValidateHostingDBIdentifier(req.GetUsername(), req.GetDbUsername(), "db_username"); err != nil {
			return err
		}
	}
	if !req.GetDrop() {
		if err := ops.ValidateDBPassword(req.GetDbPassword()); err != nil {
			return invalidArg("invalid db_password: %v", err)
		}
	} else if strings.ContainsAny(req.GetDbPassword(), "\x00\n\r") {
		return invalidArg("db_password contains forbidden control characters")
	}
	for i, priv := range req.GetPrivileges() {
		norm := strings.ToUpper(strings.TrimSpace(priv))
		if _, ok := allowedHostingSQLPrivileges[norm]; !ok {
			return invalidArg("invalid privileges[%d] %q", i, priv)
		}
	}
	return nil
}

func ValidateProvisionValkeyACLRequest(req *agentv1.ProvisionValkeyACLRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("account_id", req.GetAccountId(), true); err != nil {
		return err
	}
	if err := ValidateHostingUsername(req.GetUsername()); err != nil {
		return err
	}
	if kp := req.GetKeyPrefix(); kp != "" {
		if !reValkeyKeyPrefix.MatchString(kp) {
			return invalidArg("invalid key_prefix %q", kp)
		}
		expected := req.GetUsername() + ":"
		if !strings.HasPrefix(kp, expected) {
			return invalidArg("invalid key_prefix %q: must start with %q", kp, expected)
		}
	}
	if !req.GetRemove() && req.GetEnabled() {
		pw := req.GetPassword()
		if len(pw) < 12 || hasControlChars(pw) || strings.ContainsAny(pw, " \t\"'`\\") {
			return invalidArg("invalid password: must be at least 12 characters without whitespace, quotes, or control characters")
		}
	} else if req.GetPassword() != "" && (hasControlChars(req.GetPassword()) || strings.ContainsAny(req.GetPassword(), " \t\"'`\\")) {
		return invalidArg("invalid password: contains forbidden whitespace, quote, or control characters")
	}
	if err := validateHostOrIP(req.GetHost()); err != nil {
		return err
	}
	if err := validateAnyPort(req.GetPort()); err != nil {
		return err
	}
	if isForbiddenControlPlaneValkeyPort(req.GetPort()) {
		return invalidArg("invalid valkey port %d: control-plane Valkey ports (%d, %d) are forbidden for tenant ACLs",
			req.GetPort(), ControlPlaneValkeyCachePort, ControlPlaneValkeyQueuePort)
	}
	return nil
}

func ValidateSyncLoopbackFirewallRequest(req *agentv1.SyncLoopbackFirewallRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	uidMin := req.GetUidRangeMin()
	uidMax := req.GetUidRangeMax()
	if uidMin != 0 {
		if err := ValidateHostingUID(uidMin); err != nil {
			return invalidArg("invalid uid_range_min: %v", err)
		}
	} else {
		uidMin = HostingUIDMin
	}
	if uidMax != 0 {
		if err := ValidateHostingUID(uidMax); err != nil {
			return invalidArg("invalid uid_range_max: %v", err)
		}
	} else {
		uidMax = HostingUIDMax
	}
	if uidMin > uidMax {
		return invalidArg("uid_range_min (%d) must be <= uid_range_max (%d)", uidMin, uidMax)
	}
	blockedPorts := make(map[int32]struct{}, len(req.GetBlockedControlPlanePorts()))
	for i, p := range req.GetBlockedControlPlanePorts() {
		if p < 1 || p > 65535 {
			return invalidArg("invalid blocked_control_plane_ports[%d] %d: must be in [1, 65535]", i, p)
		}
		blockedPorts[p] = struct{}{}
	}
	for i, p := range req.GetAllowedSharedServicePorts() {
		if p < 1 || p > 65535 {
			return invalidArg("invalid allowed_shared_service_ports[%d] %d: must be in [1, 65535]", i, p)
		}
		if isForbiddenControlPlaneValkeyPort(p) {
			return invalidArg("invalid allowed_shared_service_ports[%d] %d: control-plane Valkey ports (%d, %d) are forbidden",
				i, p, ControlPlaneValkeyCachePort, ControlPlaneValkeyQueuePort)
		}
		if _, blocked := blockedPorts[p]; blocked {
			return invalidArg("invalid allowed_shared_service_ports[%d] %d: overlaps blocked_control_plane_ports", i, p)
		}
	}
	seenPorts := make(map[int32]int32, len(req.GetPortBindings()))
	for i, b := range req.GetPortBindings() {
		if b == nil {
			return invalidArg("port_bindings[%d] must not be nil", i)
		}
		if err := ValidateHostingUID(b.GetUid()); err != nil {
			return invalidArg("port_bindings[%d].uid: %v", i, err)
		}
		if b.GetUid() < uidMin || b.GetUid() > uidMax {
			return invalidArg("port_bindings[%d].uid %d is outside configured uid range [%d, %d]", i, b.GetUid(), uidMin, uidMax)
		}
		if err := ValidateHostingUsername(b.GetUsername()); err != nil {
			return invalidArg("port_bindings[%d].username: %v", i, err)
		}
		if err := ValidatePort(b.GetPort()); err != nil {
			return invalidArg("port_bindings[%d].port: %v", i, err)
		}
		if isForbiddenControlPlaneValkeyPort(b.GetPort()) {
			return invalidArg("port_bindings[%d].port %d: control-plane Valkey ports (%d, %d) are forbidden",
				i, b.GetPort(), ControlPlaneValkeyCachePort, ControlPlaneValkeyQueuePort)
		}
		if _, blocked := blockedPorts[b.GetPort()]; blocked {
			return invalidArg("port_bindings[%d].port %d overlaps blocked_control_plane_ports", i, b.GetPort())
		}
		if prevUID, exists := seenPorts[b.GetPort()]; exists && prevUID != b.GetUid() {
			return invalidArg("port_bindings[%d].port %d conflicts with existing binding for uid %d", i, b.GetPort(), prevUID)
		}
		seenPorts[b.GetPort()] = b.GetUid()
		if err := validateSafeID("port_bindings.domain_id", b.GetDomainId(), false); err != nil {
			return err
		}
	}
	if req.GetNginxUid() < 0 {
		return invalidArg("nginx_uid must be non-negative")
	}
	return nil
}

func ValidateMeasureHostingUsageRequest(req *agentv1.MeasureHostingUsageRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("account_id", req.GetAccountId(), false); err != nil {
		return err
	}
	if req.GetUsername() == "" && len(req.GetUsernames()) == 0 && !req.GetMeasureAll() {
		return invalidArg("at least one of username, usernames, or measure_all is required")
	}
	if req.GetUsername() != "" {
		if err := ValidateHostingUsername(req.GetUsername()); err != nil {
			return err
		}
	}
	for i, u := range req.GetUsernames() {
		if err := ValidateHostingUsername(u); err != nil {
			return invalidArg("usernames[%d]: %v", i, err)
		}
	}
	if m := req.GetBandwidthMonth(); m != "" && !reBandwidthMonth.MatchString(m) {
		return invalidArg("invalid bandwidth_month %q: must match YYYY-MM", m)
	}
	return nil
}

func ValidateRunAccountBackupRequest(req *agentv1.RunAccountBackupRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("account_id", req.GetAccountId(), true); err != nil {
		return err
	}
	if err := validateSafeID("backup_id", req.GetBackupId(), true); err != nil {
		return err
	}
	if err := ValidateHostingUsername(req.GetUsername()); err != nil {
		return err
	}
	if err := ValidateHostingUID(req.GetUid()); err != nil {
		return err
	}
	if err := validateHostingBackupKind(req.GetKind()); err != nil {
		return err
	}
	if req.GetLocalDestPath() == "" && req.GetS3Target() == nil {
		return invalidArg("local_dest_path or s3_target is required")
	}
	if req.GetLocalDestPath() != "" {
		if err := validateHostingBackupLocalPath(req.GetUsername(), req.GetLocalDestPath()); err != nil {
			return err
		}
	}
	if req.GetS3Target() != nil {
		if err := validateS3Target(req.GetS3Target()); err != nil {
			return err
		}
	}
	if len(req.GetEncryptionKey()) != 32 {
		return invalidArg("encryption_key must be exactly 32 bytes (HKDF-derived AES-256 key), got %d", len(req.GetEncryptionKey()))
	}
	if err := validateHostingBackupAAD(req.GetAccountId(), req.GetUsername(), req.GetAadMetadata()); err != nil {
		return err
	}
	return validateHostingBackupDatabases(req.GetUsername(), req.GetDatabases())
}

func ValidateRestoreAccountBackupRequest(req *agentv1.RestoreAccountBackupRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("account_id", req.GetAccountId(), true); err != nil {
		return err
	}
	if err := validateSafeID("backup_id", req.GetBackupId(), false); err != nil {
		return err
	}
	if err := ValidateHostingUsername(req.GetUsername()); err != nil {
		return err
	}
	if err := ValidateHostingUIDGID(req.GetUid(), req.GetGid()); err != nil {
		return err
	}
	if err := validateHostingBackupKind(req.GetKind()); err != nil {
		return err
	}
	if req.GetS3Target() != nil {
		if err := validateS3Target(req.GetS3Target()); err != nil {
			return err
		}
		sp := strings.TrimSpace(req.GetStoragePath())
		if sp == "" || hasControlChars(sp) || strings.Contains(sp, "..") || strings.Contains(sp, "\\") {
			return invalidArg("invalid s3 storage_path %q", req.GetStoragePath())
		}
	} else {
		if err := validateHostingBackupLocalPath(req.GetUsername(), req.GetStoragePath()); err != nil {
			return err
		}
	}
	if len(req.GetEncryptionKey()) != 32 {
		return invalidArg("encryption_key must be exactly 32 bytes (HKDF-derived AES-256 key), got %d", len(req.GetEncryptionKey()))
	}
	if err := validateHostingBackupAAD(req.GetAccountId(), req.GetUsername(), req.GetAadMetadata()); err != nil {
		return err
	}
	if !reSHA256Hex.MatchString(strings.TrimSpace(req.GetExpectedSha256())) {
		return invalidArg("expected_sha256 must be a 64-character hex digest")
	}
	return validateHostingBackupDatabases(req.GetUsername(), req.GetDatabases())
}

// =============================================================================
// HOSTING FTP, CRON, JAILED FILES & BACKUP STREAM VALIDATORS (59-62)
// =============================================================================

const maxHostingFileContentBytes = 16 << 20 // 16 MiB

func validateHostingFTPLogin(login string) error {
	if hasControlChars(login) || strings.ContainsAny(login, " \t:/\\") {
		return invalidArg("invalid ftp login %q", login)
	}
	at := strings.IndexByte(login, '@')
	if at <= 0 || at != strings.LastIndexByte(login, '@') {
		return invalidArg("invalid ftp login %q: must be formatted as <subuser>@<domain>", login)
	}
	subuser := login[:at]
	domain := login[at+1:]
	if !reHostingFTPSubuser.MatchString(subuser) || strings.Contains(subuser, "..") {
		return invalidArg("invalid ftp subuser %q", subuser)
	}
	return ValidateHostingDomain(domain)
}

func validateHostingFTPPasswordHash(hash string) error {
	if hash == "" || hasControlChars(hash) || strings.Contains(hash, ":") {
		return invalidArg("invalid ftp password_hash")
	}
	if reHostingBcryptHash.MatchString(hash) || reHostingSHA512Hash.MatchString(hash) {
		return nil
	}
	return invalidArg("invalid ftp password_hash: must be bcrypt ($2a$/$2b$/$2y$) or SHA-512-crypt ($6$)")
}

func ValidateManageHostingFTPAccountRequest(req *agentv1.ManageHostingFTPAccountRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("account_id", req.GetAccountId(), false); err != nil {
		return err
	}
	if err := ValidateHostingUsername(req.GetUsername()); err != nil {
		return err
	}
	if err := validateHostingFTPLogin(req.GetLogin()); err != nil {
		return err
	}
	if req.GetRemove() {
		if req.GetUid() != 0 || req.GetGid() != 0 {
			if err := ValidateHostingUIDGID(req.GetUid(), req.GetGid()); err != nil {
				return err
			}
		}
		return nil
	}
	if err := ValidateHostingUIDGID(req.GetUid(), req.GetGid()); err != nil {
		return err
	}
	if hr := req.GetHomeRelpath(); hr != "" {
		if err := ValidateDocrootRelpath(hr); err != nil {
			return err
		}
	}
	if !req.GetSuspended() {
		if err := validateHostingFTPPasswordHash(req.GetPasswordHash()); err != nil {
			return err
		}
	} else if req.GetPasswordHash() != "" && (hasControlChars(req.GetPasswordHash()) || strings.Contains(req.GetPasswordHash(), ":")) {
		return invalidArg("invalid ftp password_hash")
	}
	return nil
}

func ValidateManageHostingCronJobRequest(req *agentv1.ManageHostingCronJobRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("account_id", req.GetAccountId(), false); err != nil {
		return err
	}
	if err := ValidateHostingUsername(req.GetUsername()); err != nil {
		return err
	}
	if err := validateSafeID("job_id", req.GetJobId(), true); err != nil {
		return err
	}
	if req.GetRemove() {
		if req.GetUid() != 0 || req.GetGid() != 0 {
			if err := ValidateHostingUIDGID(req.GetUid(), req.GetGid()); err != nil {
				return err
			}
		}
		return nil
	}
	if err := ValidateHostingUIDGID(req.GetUid(), req.GetGid()); err != nil {
		return err
	}
	if hasControlChars(req.GetName()) {
		return invalidArg("name contains forbidden control characters")
	}
	if _, err := ops.CronToOnCalendar(req.GetSchedule()); err != nil {
		return invalidArg("invalid cron schedule: %v", err)
	}
	argv := req.GetCommandArgv()
	if err := validateCommandArgv(argv); err != nil {
		return err
	}
	if !strings.HasPrefix(argv[0], "/") {
		return invalidArg("command_argv[0] %q must be an absolute path", argv[0])
	}
	baseBin := strings.ToLower(filepath.Base(argv[0]))
	if _, isShell := forbiddenShellNames[baseBin]; isShell {
		return invalidArg("shell binary %q is forbidden in hosting cron command_argv", argv[0])
	}
	if baseBin == "env" {
		if err := validateCronEnvWrapper(argv[1:]); err != nil {
			return err
		}
	}
	for i, arg := range argv {
		if hasControlChars(arg) {
			return invalidArg("command_argv[%d] contains forbidden control characters", i)
		}
	}
	return nil
}

func ValidateManageHostingFilesRequest(req *agentv1.ManageHostingFilesRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("account_id", req.GetAccountId(), false); err != nil {
		return err
	}
	if err := ValidateHostingUsername(req.GetUsername()); err != nil {
		return err
	}
	if err := ValidateHostingUIDGID(req.GetUid(), req.GetGid()); err != nil {
		return err
	}
	rel := req.GetRelPath()
	if strings.HasPrefix(rel, "/") {
		return invalidArg("invalid rel_path %q: must be relative to /home/%s", rel, req.GetUsername())
	}
	switch req.GetOp() {
	case agentv1.HostingFileOp_HOSTING_FILE_OP_LIST_DIR:
		if err := ValidateJailRelPath(rel, false); err != nil {
			return err
		}
		if len(req.GetContent()) > 0 {
			return invalidArg("content must be empty for LIST_DIR")
		}
	case agentv1.HostingFileOp_HOSTING_FILE_OP_READ_FILE:
		if err := ValidateJailRelPath(rel, true); err != nil {
			return err
		}
		if len(req.GetContent()) > 0 {
			return invalidArg("content must be empty for READ_FILE")
		}
	case agentv1.HostingFileOp_HOSTING_FILE_OP_WRITE_FILE:
		if err := ValidateJailRelPath(rel, true); err != nil {
			return err
		}
		if len(req.GetContent()) > maxHostingFileContentBytes {
			return invalidArg("content exceeds maximum size of %d bytes", maxHostingFileContentBytes)
		}
	case agentv1.HostingFileOp_HOSTING_FILE_OP_DELETE_ENTRY:
		if err := ValidateJailRelPath(rel, true); err != nil {
			return err
		}
		if len(req.GetContent()) > 0 {
			return invalidArg("content must be empty for DELETE_ENTRY")
		}
	default:
		return invalidArg("invalid hosting file op %v", req.GetOp())
	}
	return nil
}

func ValidateStreamAccountBackupRequest(req *agentv1.StreamAccountBackupRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("account_id", req.GetAccountId(), false); err != nil {
		return err
	}
	if err := ValidateHostingUsername(req.GetUsername()); err != nil {
		return err
	}
	return validateHostingBackupLocalPath(req.GetUsername(), req.GetStoragePath())
}
