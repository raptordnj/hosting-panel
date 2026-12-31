package server

import (
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	ManagedPortMin int32 = 10000
	ManagedPortMax int32 = 60000
)

var (
	reAppID        = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{2,31}$`)
	reShortID      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,23}$`)
	reReleaseID    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	reUnitName     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127}$`)
	reUnixName     = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	reEnvKey       = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	reDNSLabel     = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	reSHA256Hex    = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
	reGitCommitSHA = regexp.MustCompile(`^[a-fA-F0-9]{7,64}$`)
	reHeaderName   = regexp.MustCompile(`^[a-zA-Z0-9-]+$`)
	reAssetType    = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
	reActiveState  = regexp.MustCompile(`^[a-z-]+$`)
	reSafeID       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
)

func invalidArg(format string, args ...any) error {
	return status.Errorf(codes.InvalidArgument, format, args...)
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

func hasShellOrConfigMeta(s string) bool {
	return strings.ContainsAny(s, ";\"'`$|&<>{}\x00\n\r")
}

// ValidateAppID enforces ^[a-z0-9][a-z0-9_-]{2,31}$ (fail-closed).
func ValidateAppID(appID string) error {
	if !reAppID.MatchString(appID) {
		return invalidArg("invalid app_id %q: must match ^[a-z0-9][a-z0-9_-]{2,31}$", appID)
	}
	return nil
}

// ValidateShortID enforces a safe POSIX username suffix for app_<short_id>.
func ValidateShortID(shortID string) error {
	if !reShortID.MatchString(shortID) {
		return invalidArg("invalid short_id %q: must match ^[a-z0-9][a-z0-9_-]{1,23}$", shortID)
	}
	return nil
}

// ValidateReleaseID rejects empty values, traversal (".."), and injection characters.
func ValidateReleaseID(releaseID string) error {
	if releaseID == "" || strings.Contains(releaseID, "..") || !reReleaseID.MatchString(releaseID) {
		return invalidArg("invalid release_id %q", releaseID)
	}
	return nil
}

// ValidateUnitName enforces safe systemd unit names without path traversal or control bytes.
func ValidateUnitName(unitName string) error {
	if unitName == "" || strings.Contains(unitName, "..") || !reUnitName.MatchString(unitName) {
		return invalidArg("invalid unit_name %q", unitName)
	}
	return nil
}

// ValidateDomain enforces strict RFC 1123 hostnames with optional leading "*.".
func ValidateDomain(domain string) error {
	if domain == "" || len(domain) > 253 {
		return invalidArg("invalid domain %q: length out of range", domain)
	}
	if hasControlChars(domain) || hasShellOrConfigMeta(domain) || strings.Contains(domain, "..") ||
		strings.ContainsAny(domain, " \t/\\") {
		return invalidArg("invalid domain %q: forbidden characters", domain)
	}

	host := domain
	isWildcard := false
	if strings.HasPrefix(host, "*.") {
		isWildcard = true
		host = strings.TrimPrefix(host, "*.")
		if host == "" {
			return invalidArg("invalid domain %q: empty wildcard target", domain)
		}
	}

	labels := strings.Split(host, ".")
	if isWildcard && len(labels) < 2 {
		return invalidArg("invalid domain %q: wildcard requires at least two labels", domain)
	}
	for _, label := range labels {
		if !reDNSLabel.MatchString(label) {
			return invalidArg("invalid domain %q: invalid RFC 1123 label %q", domain, label)
		}
	}
	return nil
}

// ValidateEnvMap validates environment keys (^[A-Z_][A-Z0-9_]*$) and values (no \n, \r, \x00).
func ValidateEnvMap(env map[string]string) error {
	for k, v := range env {
		if !reEnvKey.MatchString(k) {
			return invalidArg("invalid env key %q: must match ^[A-Z_][A-Z0-9_]*$", k)
		}
		if strings.ContainsAny(v, "\n\r\x00") {
			return invalidArg("invalid env value for key %q: contains forbidden control character", k)
		}
	}
	return nil
}

// ValidatePort enforces the managed localhost port pool (10000-60000).
func ValidatePort(port int32) error {
	if port < ManagedPortMin || port > ManagedPortMax {
		return invalidArg("invalid port %d: must be within managed pool %d-%d", port, ManagedPortMin, ManagedPortMax)
	}
	return nil
}

// ValidateCgroupLimits enforces strict positive resource limits and MemoryHigh <= MemoryMax.
func ValidateCgroupLimits(limits *agentv1.CgroupLimits) error {
	if limits == nil {
		return invalidArg("cgroup limits are required")
	}
	if limits.GetCpuQuotaPercent() <= 0 {
		return invalidArg("invalid cpu_quota_percent %d: must be > 0", limits.GetCpuQuotaPercent())
	}
	if limits.GetMemoryMaxMb() <= 0 {
		return invalidArg("invalid memory_max_mb %d: must be > 0", limits.GetMemoryMaxMb())
	}
	if limits.GetMemoryHighMb() < 0 || limits.GetMemoryHighMb() > limits.GetMemoryMaxMb() {
		return invalidArg("invalid memory_high_mb %d: must be between 0 and memory_max_mb (%d)", limits.GetMemoryHighMb(), limits.GetMemoryMaxMb())
	}
	if limits.GetTasksMax() <= 0 {
		return invalidArg("invalid tasks_max %d: must be > 0", limits.GetTasksMax())
	}
	switch limits.GetOomPolicy() {
	case "", "kill", "stop", "continue":
	default:
		return invalidArg("invalid oom_policy %q", limits.GetOomPolicy())
	}
	return nil
}

// ValidatePath rejects empty paths, NUL/control bytes, whitespace, traversal (".."), and shell/config metacharacters.
func ValidatePath(p string, requireAbsolute bool) error {
	if p == "" {
		return invalidArg("path must not be empty")
	}
	if hasControlChars(p) || hasShellOrConfigMeta(p) || strings.Contains(p, "..") || strings.ContainsAny(p, " \t\\") {
		return invalidArg("invalid path %q: forbidden sequence or control byte", p)
	}
	if requireAbsolute && !strings.HasPrefix(p, "/") {
		return invalidArg("invalid path %q: must be absolute", p)
	}
	return nil
}

func validateCommandArgv(argv []string) error {
	if len(argv) == 0 {
		return invalidArg("command argv must not be empty")
	}
	bin := argv[0]
	if bin == "" || hasControlChars(bin) || hasShellOrConfigMeta(bin) ||
		strings.Contains(bin, "..") || strings.ContainsAny(bin, " \t\\") {
		return invalidArg("invalid command executable %q", bin)
	}
	base := filepath.Base(bin)
	isShell := base == "sh" || base == "bash" || base == "dash" || base == "zsh" || base == "ash" || base == "ksh"
	for i, arg := range argv {
		if strings.ContainsAny(arg, "\x00\n\r") {
			return invalidArg("invalid command argument at index %d: contains forbidden newline or NUL byte", i)
		}
		if i > 0 && isShell {
			if arg == "-c" || (strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.ContainsRune(arg, 'c')) {
				return invalidArg("shell command string execution (%s %s) is forbidden", base, arg)
			}
		}
	}
	return nil
}

func validateHostOrIP(host string) error {
	if host == "" {
		return nil
	}
	if net.ParseIP(host) != nil {
		return nil
	}
	return ValidateDomain(host)
}

func validateGitURL(raw string) error {
	if raw == "" {
		return invalidArg("git_url is required")
	}
	if strings.HasPrefix(raw, "-") {
		return invalidArg("invalid git_url %q: leading dash forbidden", raw)
	}
	if hasControlChars(raw) || hasShellOrConfigMeta(raw) || strings.ContainsAny(raw, " \t") || strings.Contains(raw, "..") {
		return invalidArg("invalid git_url %q: forbidden characters", raw)
	}
	if strings.HasPrefix(raw, "git@") {
		parts := strings.SplitN(strings.TrimPrefix(raw, "git@"), ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return invalidArg("invalid git_url %q", raw)
		}
		return ValidateDomain(parts[0])
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http" && u.Scheme != "ssh") {
		return invalidArg("invalid git_url %q: must use https, http, ssh, or git@ scheme", raw)
	}
	return nil
}

func validateGitRef(ref string) error {
	if ref == "" {
		return nil
	}
	if strings.HasPrefix(ref, "-") || hasControlChars(ref) || hasShellOrConfigMeta(ref) ||
		strings.Contains(ref, "..") || strings.ContainsAny(ref, " \t\\") {
		return invalidArg("invalid git_ref %q", ref)
	}
	return nil
}

func validateSafeID(field, val string, required bool) error {
	if val == "" {
		if required {
			return invalidArg("%s is required", field)
		}
		return nil
	}
	if strings.Contains(val, "..") || !reSafeID.MatchString(val) {
		return invalidArg("invalid %s %q", field, val)
	}
	return nil
}

func validateAnyPort(port int32) error {
	if port < 0 || port > 65535 {
		return invalidArg("invalid port %d: must be in 0..65535", port)
	}
	return nil
}

// --- Core Host, Staging, Secrets, Cutover & Drift Validators ---

func ValidateGetHostInfoRequest(req *agentv1.GetHostInfoRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	return nil
}

func ValidateEnsureAppUserRequest(req *agentv1.EnsureAppUserRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	return ValidateShortID(req.GetShortId())
}

func ValidateStageReleaseRequest(req *agentv1.StageReleaseRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateReleaseID(req.GetReleaseId()); err != nil {
		return err
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	if req.GetExpectedSha256() != "" && !reSHA256Hex.MatchString(req.GetExpectedSha256()) {
		return invalidArg("invalid expected_sha256")
	}
	if req.GetWorkingDir() != "" {
		if err := ValidatePath(req.GetWorkingDir(), false); err != nil {
			return err
		}
	}

	switch req.GetSourceType() {
	case agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_GIT:
		if err := validateGitURL(req.GetGitUrl()); err != nil {
			return err
		}
		if err := validateGitRef(req.GetGitRef()); err != nil {
			return err
		}
		if req.GetGitCommitSha() != "" && !reGitCommitSHA.MatchString(req.GetGitCommitSha()) {
			return invalidArg("invalid git_commit_sha %q", req.GetGitCommitSha())
		}
	case agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_ARCHIVE,
		agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BINARY,
		agentv1.ReleaseSourceType_RELEASE_SOURCE_TYPE_BLOB:
		if req.GetArtifactPath() == "" && len(req.GetInlineArtifact()) == 0 {
			return invalidArg("artifact_path or inline_artifact is required for source_type %v", req.GetSourceType())
		}
		if req.GetArtifactPath() != "" {
			if err := ValidatePath(req.GetArtifactPath(), true); err != nil {
				return err
			}
		}
	default:
		return invalidArg("invalid source_type %v", req.GetSourceType())
	}
	return nil
}

func ValidateWriteSecretsFileRequest(req *agentv1.WriteSecretsFileRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if req.GetShortId() != "" {
		if err := ValidateShortID(req.GetShortId()); err != nil {
			return err
		}
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	return ValidateEnvMap(req.GetEnv())
}

func ValidateAtomicCutoverRequest(req *agentv1.AtomicCutoverRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateReleaseID(req.GetReleaseId()); err != nil {
		return err
	}
	if err := ValidatePath(req.GetTargetReleaseDir(), true); err != nil {
		return err
	}
	if req.GetStagedNginxPath() != "" {
		if err := ValidatePath(req.GetStagedNginxPath(), true); err != nil {
			return err
		}
	}
	if req.GetNewUnitName() != "" {
		if err := ValidateUnitName(req.GetNewUnitName()); err != nil {
			return err
		}
	}
	if req.GetPreviousUnitName() != "" {
		if err := ValidateUnitName(req.GetPreviousUnitName()); err != nil {
			return err
		}
	}
	if req.GetDrainTimeoutSec() < 0 {
		return invalidArg("drain_timeout_sec must be non-negative")
	}
	return nil
}

func ValidateCheckDriftRequest(req *agentv1.CheckDriftRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	for i, asset := range req.GetAssets() {
		if asset == nil {
			return invalidArg("assets[%d] must not be nil", i)
		}
		if !reAssetType.MatchString(asset.GetAssetType()) {
			return invalidArg("invalid assets[%d].asset_type %q", i, asset.GetAssetType())
		}
		if asset.GetPath() == "" && asset.GetExpectedUnitName() == "" {
			return invalidArg("assets[%d] must specify path or expected_unit_name", i)
		}
		if asset.GetPath() != "" {
			if err := ValidatePath(asset.GetPath(), true); err != nil {
				return err
			}
		}
		if asset.GetExpectedSha256() != "" && !reSHA256Hex.MatchString(asset.GetExpectedSha256()) {
			return invalidArg("invalid assets[%d].expected_sha256", i)
		}
		if asset.GetExpectedUnitName() != "" {
			if err := ValidateUnitName(asset.GetExpectedUnitName()); err != nil {
				return err
			}
		}
		if asset.GetExpectedActiveState() != "" && !reActiveState.MatchString(asset.GetExpectedActiveState()) {
			return invalidArg("invalid assets[%d].expected_active_state %q", i, asset.GetExpectedActiveState())
		}
	}
	return nil
}
