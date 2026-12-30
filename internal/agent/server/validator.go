package server

import (
	"net"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/access"
	"github.com/hosting-panel/hosting-panel/internal/agent/files"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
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

func validateNginxLocationPath(loc string) error {
	if !strings.HasPrefix(loc, "/") || hasControlChars(loc) || hasShellOrConfigMeta(loc) ||
		strings.Contains(loc, "..") || strings.ContainsAny(loc, " \t\\") {
		return invalidArg("invalid nginx static_location %q", loc)
	}
	return nil
}

func validateNginxHeaders(headers map[string]string) error {
	for k, v := range headers {
		if !reHeaderName.MatchString(k) {
			return invalidArg("invalid header name %q", k)
		}
		if v == "" || hasControlChars(v) || hasShellOrConfigMeta(v) {
			return invalidArg("invalid nginx header value for %q", k)
		}
	}
	return nil
}

func validateProbeHeaders(headers map[string]string) error {
	for k, v := range headers {
		if !reHeaderName.MatchString(k) {
			return invalidArg("invalid header name %q", k)
		}
		if strings.ContainsAny(v, "\n\r\x00") {
			return invalidArg("invalid probe header value for %q", k)
		}
	}
	return nil
}

// --- Per-RPC Validators ---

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

func ValidateRunBuildRequest(req *agentv1.RunBuildRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateReleaseID(req.GetReleaseId()); err != nil {
		return err
	}
	if err := ValidatePath(req.GetReleaseDir(), true); err != nil {
		return err
	}
	if req.GetWorkingDir() != "" {
		if err := ValidatePath(req.GetWorkingDir(), false); err != nil {
			return err
		}
	}
	if err := validateCommandArgv(req.GetCommand()); err != nil {
		return err
	}
	if err := ValidateEnvMap(req.GetEnv()); err != nil {
		return err
	}
	if req.GetEnvFilePath() != "" {
		if err := ValidatePath(req.GetEnvFilePath(), true); err != nil {
			return err
		}
	}
	if req.GetLimits() != nil {
		if err := ValidateCgroupLimits(req.GetLimits()); err != nil {
			return err
		}
	}
	if req.GetTimeoutSeconds() < 0 {
		return invalidArg("timeout_seconds must be non-negative")
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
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

func ValidateApplyServiceUnitRequest(req *agentv1.ApplyServiceUnitRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateReleaseID(req.GetReleaseId()); err != nil {
		return err
	}
	if err := ValidateUnitName(req.GetUnitName()); err != nil {
		return err
	}
	if req.GetDescription() != "" && strings.ContainsAny(req.GetDescription(), "\n\r\x00") {
		return invalidArg("description contains forbidden control character")
	}
	if !reUnixName.MatchString(req.GetUsername()) {
		return invalidArg("invalid username %q", req.GetUsername())
	}
	if !reUnixName.MatchString(req.GetGroupName()) {
		return invalidArg("invalid group_name %q", req.GetGroupName())
	}
	if req.GetWorkingDir() != "" {
		if err := ValidatePath(req.GetWorkingDir(), true); err != nil {
			return err
		}
	}
	if err := validateCommandArgv(req.GetExecStart()); err != nil {
		return err
	}
	if len(req.GetExecReload()) > 0 {
		if err := validateCommandArgv(req.GetExecReload()); err != nil {
			return err
		}
	}
	if req.GetEnvironmentFile() != "" {
		if err := ValidatePath(req.GetEnvironmentFile(), true); err != nil {
			return err
		}
	}
	switch req.GetServiceType() {
	case "", "simple", "exec", "forking", "oneshot", "notify":
	default:
		return invalidArg("invalid service_type %q", req.GetServiceType())
	}
	if req.GetPort() != 0 {
		if err := ValidatePort(req.GetPort()); err != nil {
			return err
		}
	}
	if err := ValidateCgroupLimits(req.GetLimits()); err != nil {
		return err
	}
	if h := req.GetHardening(); h != nil {
		switch h.GetProtectSystem() {
		case "", "strict", "full", "true", "false":
		default:
			return invalidArg("invalid hardening.protect_system %q", h.GetProtectSystem())
		}
		if capSet := h.GetCapabilityBoundingSet(); capSet != "" {
			if hasControlChars(capSet) || hasShellOrConfigMeta(capSet) {
				return invalidArg("invalid hardening.capability_bounding_set %q", capSet)
			}
		}
		for _, p := range h.GetReadWritePaths() {
			if err := ValidatePath(p, true); err != nil {
				return err
			}
		}
	}
	switch req.GetRestartPolicy() {
	case "", "no", "on-success", "on-failure", "on-abnormal", "on-watchdog", "on-abort", "always":
	default:
		return invalidArg("invalid restart_policy %q", req.GetRestartPolicy())
	}
	if req.GetRestartSec() < 0 || req.GetStartLimitIntervalSec() < 0 ||
		req.GetStartLimitBurst() < 0 || req.GetTimeoutStopSec() < 0 {
		return invalidArg("restart and timeout values must be non-negative")
	}
	switch req.GetIsolationBackend() {
	case "", "systemd_native", "rootless_podman":
	default:
		return invalidArg("invalid isolation_backend %q", req.GetIsolationBackend())
	}
	return nil
}

func ValidateRemoveNginxSiteRequest(req *agentv1.RemoveNginxSiteRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	return ValidateAppID(req.GetAppId())
}

func ValidateStageAndValidateNginxRequest(req *agentv1.StageAndValidateNginxRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateReleaseID(req.GetReleaseId()); err != nil {
		return err
	}
	if len(req.GetServerNames()) == 0 {
		return invalidArg("at least one server_name is required")
	}
	for _, d := range req.GetServerNames() {
		if err := ValidateDomain(d); err != nil {
			return err
		}
	}

	up := req.GetUpstream()
	if up == nil {
		return invalidArg("upstream is required")
	}
	switch up.GetKind() {
	case agentv1.UpstreamKind_UPSTREAM_KIND_HTTP:
		if err := validateHostOrIP(up.GetHost()); err != nil {
			return err
		}
		if err := ValidatePort(up.GetPort()); err != nil {
			return err
		}
	case agentv1.UpstreamKind_UPSTREAM_KIND_FASTCGI:
		if up.GetUnixSocketPath() != "" {
			if err := ValidatePath(up.GetUnixSocketPath(), true); err != nil {
				return err
			}
		} else {
			if err := validateHostOrIP(up.GetHost()); err != nil {
				return err
			}
			if err := ValidatePort(up.GetPort()); err != nil {
				return err
			}
		}
	case agentv1.UpstreamKind_UPSTREAM_KIND_STATIC:
		if err := ValidatePath(req.GetStaticRoot(), true); err != nil {
			return err
		}
	case agentv1.UpstreamKind_UPSTREAM_KIND_UNIX_SOCKET:
		if err := ValidatePath(up.GetUnixSocketPath(), true); err != nil {
			return err
		}
	case agentv1.UpstreamKind_UPSTREAM_KIND_PROXY_POOL:
		if len(up.GetPoolAddresses()) == 0 {
			return invalidArg("upstream.pool_addresses must not be empty for PROXY_POOL")
		}
		for _, addr := range up.GetPoolAddresses() {
			if hasControlChars(addr) || hasShellOrConfigMeta(addr) {
				return invalidArg("invalid pool address %q", addr)
			}
			h, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return invalidArg("invalid pool address %q: %v", addr, err)
			}
			if err := validateHostOrIP(h); err != nil {
				return err
			}
			p, err := strconv.Atoi(portStr)
			if err != nil {
				return invalidArg("invalid pool port in %q", addr)
			}
			if err := ValidatePort(int32(p)); err != nil {
				return err
			}
		}
	default:
		return invalidArg("invalid upstream.kind %v", up.GetKind())
	}

	if req.GetTlsEnabled() {
		if err := ValidatePath(req.GetTlsCertPath(), true); err != nil {
			return err
		}
		if err := ValidatePath(req.GetTlsKeyPath(), true); err != nil {
			return err
		}
	} else {
		if req.GetTlsCertPath() != "" {
			if err := ValidatePath(req.GetTlsCertPath(), true); err != nil {
				return err
			}
		}
		if req.GetTlsKeyPath() != "" {
			if err := ValidatePath(req.GetTlsKeyPath(), true); err != nil {
				return err
			}
		}
	}

	if req.GetStaticRoot() != "" {
		if err := ValidatePath(req.GetStaticRoot(), true); err != nil {
			return err
		}
	}
	for loc, fsPath := range req.GetStaticLocations() {
		if err := validateNginxLocationPath(loc); err != nil {
			return err
		}
		if err := ValidatePath(fsPath, true); err != nil {
			return err
		}
	}
	if err := validateNginxHeaders(req.GetExtraHeaders()); err != nil {
		return err
	}
	if req.GetProxyReadTimeoutSec() < 0 || req.GetClientMaxBodySizeMb() < 0 || req.GetRateLimitRps() < 0 {
		return invalidArg("nginx numeric limits must be non-negative")
	}
	return nil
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

func ValidateManageProcessRequest(req *agentv1.ManageProcessRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateUnitName(req.GetUnitName()); err != nil {
		return err
	}
	switch req.GetAction() {
	case agentv1.ProcessAction_PROCESS_ACTION_START,
		agentv1.ProcessAction_PROCESS_ACTION_STOP,
		agentv1.ProcessAction_PROCESS_ACTION_RESTART,
		agentv1.ProcessAction_PROCESS_ACTION_RELOAD,
		agentv1.ProcessAction_PROCESS_ACTION_STATUS,
		agentv1.ProcessAction_PROCESS_ACTION_ENABLE,
		agentv1.ProcessAction_PROCESS_ACTION_DISABLE:
		return nil
	default:
		return invalidArg("invalid process action %v", req.GetAction())
	}
}

func ValidateRunHealthProbeRequest(req *agentv1.RunHealthProbeRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if req.GetTimeoutMs() < 0 {
		return invalidArg("timeout_ms must be non-negative")
	}
	if err := validateProbeHeaders(req.GetHeaders()); err != nil {
		return err
	}

	switch req.GetProbeType() {
	case agentv1.ProbeType_PROBE_TYPE_HTTP:
		if req.GetUrl() != "" {
			if hasControlChars(req.GetUrl()) {
				return invalidArg("probe url contains control characters")
			}
			u, err := url.Parse(req.GetUrl())
			if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				return invalidArg("invalid probe url %q", req.GetUrl())
			}
		} else {
			if err := validateHostOrIP(req.GetHost()); err != nil {
				return err
			}
			if err := ValidatePort(req.GetPort()); err != nil {
				return err
			}
		}
		if req.GetPort() != 0 {
			if err := ValidatePort(req.GetPort()); err != nil {
				return err
			}
		}
		if req.GetPath() != "" {
			if !strings.HasPrefix(req.GetPath(), "/") || hasControlChars(req.GetPath()) ||
				strings.Contains(req.GetPath(), "..") || strings.ContainsAny(req.GetPath(), " \t") {
				return invalidArg("invalid probe path %q", req.GetPath())
			}
		}
		if code := req.GetExpectedStatusCode(); code != 0 && (code < 100 || code > 599) {
			return invalidArg("invalid expected_status_code %d", code)
		}
	case agentv1.ProbeType_PROBE_TYPE_TCP:
		if err := validateHostOrIP(req.GetHost()); err != nil {
			return err
		}
		if err := ValidatePort(req.GetPort()); err != nil {
			return err
		}
	case agentv1.ProbeType_PROBE_TYPE_COMMAND:
		if err := validateCommandArgv(req.GetCommand()); err != nil {
			return err
		}
	default:
		return invalidArg("invalid probe_type %v", req.GetProbeType())
	}
	return nil
}

func ValidateGetMetricsRequest(req *agentv1.GetMetricsRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if req.GetUnitName() == "" && req.GetCgroupPath() == "" {
		return invalidArg("unit_name or cgroup_path is required")
	}
	if req.GetUnitName() != "" {
		if err := ValidateUnitName(req.GetUnitName()); err != nil {
			return err
		}
	}
	if req.GetCgroupPath() != "" {
		if err := ValidatePath(req.GetCgroupPath(), true); err != nil {
			return err
		}
	}
	return nil
}

func ValidateStreamLogsRequest(req *agentv1.StreamLogsRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	switch req.GetSource() {
	case agentv1.LogSource_LOG_SOURCE_JOURNALD:
		if err := ValidateUnitName(req.GetUnitName()); err != nil {
			return err
		}
	case agentv1.LogSource_LOG_SOURCE_NGINX_ACCESS,
		agentv1.LogSource_LOG_SOURCE_NGINX_ERROR,
		agentv1.LogSource_LOG_SOURCE_BUILD:
		if req.GetUnitName() != "" {
			if err := ValidateUnitName(req.GetUnitName()); err != nil {
				return err
			}
		}
	default:
		return invalidArg("invalid log source %v", req.GetSource())
	}
	if req.GetTailLines() < 0 || req.GetSinceUnixMs() < 0 {
		return invalidArg("tail_lines and since_unix_ms must be non-negative")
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

const (
	hostRuntimeRootPrefix = "/opt/runtimes/"
	hostRuntimeTmpPrefix  = "/tmp/hosting-panel-rt-"
	maxHostRuntimeTimeout = 900
)

func isSafeHostRuntimePath(p string, allowTmp bool) bool {
	if p == "" || ValidatePath(p, true) != nil {
		return false
	}
	clean := filepath.Clean(p)
	if clean != p {
		return false
	}
	if strings.HasPrefix(clean, hostRuntimeRootPrefix) {
		return true
	}
	if allowTmp && strings.HasPrefix(clean, hostRuntimeTmpPrefix) {
		return true
	}
	return false
}

func isSafeHostRuntimeRemovePath(p string) bool {
	if !isSafeHostRuntimePath(p, true) {
		return false
	}
	clean := filepath.Clean(p)
	if strings.HasPrefix(clean, hostRuntimeTmpPrefix) {
		return len(clean) > len(hostRuntimeTmpPrefix)
	}
	// Require at least /opt/runtimes/<runtime>/<version> (4 segments after leading slash).
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	return len(parts) >= 4 && parts[0] == "opt" && parts[1] == "runtimes" && parts[2] != "" && parts[3] != ""
}

// ValidateRunHostRuntimeCommandRequest enforces a strict, fail-closed allowlist for
// host runtime lifecycle commands (zero shells, traversal-proof path containment).
func ValidateRunHostRuntimeCommandRequest(req *agentv1.RunHostRuntimeCommandRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	argv := req.GetCommand()
	if err := validateCommandArgv(argv); err != nil {
		return err
	}
	if req.GetWorkingDir() != "" {
		if err := ValidatePath(req.GetWorkingDir(), true); err != nil {
			return err
		}
	}
	if err := ValidateEnvMap(req.GetEnv()); err != nil {
		return err
	}
	if req.GetTimeoutSeconds() < 0 || req.GetTimeoutSeconds() > maxHostRuntimeTimeout {
		return invalidArg("timeout_seconds must be in [0, %d]", maxHostRuntimeTimeout)
	}

	cmd0 := argv[0]
	args := argv[1:]

	// Allow executing an installed runtime binary directly under /opt/runtimes/.
	if strings.HasPrefix(cmd0, hostRuntimeRootPrefix) {
		if !isSafeHostRuntimePath(cmd0, false) {
			return invalidArg("invalid runtime binary path %q", cmd0)
		}
		return nil
	}

	switch cmd0 {
	case "mkdir":
		sawPath := false
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				if a != "-p" {
					return invalidArg("disallowed mkdir flag %q", a)
				}
				continue
			}
			if !isSafeHostRuntimePath(a, true) {
				return invalidArg("mkdir path %q must be inside /opt/runtimes/ or /tmp/hosting-panel-rt-*", a)
			}
			sawPath = true
		}
		if !sawPath {
			return invalidArg("mkdir requires a target path")
		}
		return nil

	case "rm":
		sawPath := false
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				if a != "-f" && a != "-rf" && a != "-r" {
					return invalidArg("disallowed rm flag %q", a)
				}
				continue
			}
			if !isSafeHostRuntimeRemovePath(a) {
				return invalidArg("rm path %q must target a versioned directory under /opt/runtimes/<runtime>/<version> or /tmp/hosting-panel-rt-*", a)
			}
			sawPath = true
		}
		if !sawPath {
			return invalidArg("rm requires a target path")
		}
		return nil

	case "ls":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if ValidatePath(a, true) != nil {
				return invalidArg("invalid ls path %q", a)
			}
			clean := filepath.Clean(a)
			if clean != "/opt/runtimes" && !strings.HasPrefix(clean, hostRuntimeRootPrefix) &&
				clean != "/usr/bin" && clean != "/usr/sbin" && clean != "/etc/php" && !strings.HasPrefix(clean, "/etc/php/") {
				return invalidArg("ls path %q is outside allowed runtime directories", a)
			}
		}
		return nil

	case "curl":
		sawHTTPS := false
		sawOut := false
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-o" || a == "--output" {
				if i+1 >= len(args) {
					return invalidArg("curl %s requires a path argument", a)
				}
				i++
				if !isSafeHostRuntimeRemovePath(args[i]) || !strings.HasPrefix(args[i], hostRuntimeTmpPrefix) {
					return invalidArg("curl output path %q must be inside /tmp/hosting-panel-rt-*", args[i])
				}
				sawOut = true
				continue
			}
			if strings.HasPrefix(a, "https://") {
				sawHTTPS = true
				continue
			}
			if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "file://") {
				return invalidArg("curl URL %q must use https://", a)
			}
		}
		if !sawHTTPS || !sawOut {
			return invalidArg("curl must specify an https:// URL and -o /tmp/hosting-panel-rt-* output path")
		}
		return nil

	case "tar":
		sawArchive := false
		sawDest := false
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-C" || a == "--directory" {
				if i+1 >= len(args) {
					return invalidArg("tar %s requires a destination directory", a)
				}
				i++
				if !isSafeHostRuntimePath(args[i], false) {
					return invalidArg("tar destination %q must be inside /opt/runtimes/", args[i])
				}
				sawDest = true
				continue
			}
			if a == "-f" || a == "-xzf" || a == "-xJf" || a == "-xf" {
				if i+1 >= len(args) {
					return invalidArg("tar %s requires an archive path", a)
				}
				i++
				if !strings.HasPrefix(args[i], hostRuntimeTmpPrefix) || ValidatePath(args[i], true) != nil {
					return invalidArg("tar archive %q must be inside /tmp/hosting-panel-rt-*", args[i])
				}
				sawArchive = true
				continue
			}
		}
		if !sawArchive || !sawDest {
			return invalidArg("tar must extract an archive from /tmp/hosting-panel-rt-* into /opt/runtimes/")
		}
		return nil

	case "sha256sum", "sha512sum", "gpg", "od",
		"apt-get", "dnf",
		"dotnet", "node", "npm", "pnpm", "bun", "python3", "go", "php", "php-fpm", "nginx", "which":
		return nil

	default:
		return invalidArg("command %q is not permitted for host runtime operations", cmd0)
	}
}

// =============================================================================
// WAVE 2 VALIDATORS: FILE MANAGER (15-26), ACCESS & TERMINAL (27-32), OPS (33-47)
// =============================================================================

const (
	maxJailRelPathBytes  = 4096
	maxJailSegmentBytes  = 255
	forbiddenSecretsPref = "/etc/platform/secrets"
	maxTerminalIdleSec   = 86400
)

var (
	reSafeID        = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	reCronShortID   = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,23}$`)
	reDBLoginUser   = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)
	reS3BucketName  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	reSessionIDSafe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:@-]{0,127}$`)

	forbiddenShellNames = map[string]struct{}{
		"sh":         {},
		"bash":       {},
		"dash":       {},
		"ash":        {},
		"zsh":        {},
		"ksh":        {},
		"csh":        {},
		"tcsh":       {},
		"fish":       {},
		"cmd":        {},
		"cmd.exe":    {},
		"powershell": {},
		"pwsh":       {},
	}

	forbiddenTerminalEnvKeys = map[string]struct{}{
		"LD_PRELOAD":      {},
		"LD_LIBRARY_PATH": {},
		"LD_AUDIT":        {},
		"BASH_ENV":        {},
		"ENV":             {},
		"PROMPT_COMMAND":  {},
		"IFS":             {},
		"PATH":            {},
		"SHELL":           {},
		"HOME":            {},
		"USER":            {},
		"LOGNAME":         {},
		"TERM":            {},
	}
)

func isForbiddenSecretsRef(p string) bool {
	if p == "" {
		return false
	}
	norm := strings.ReplaceAll(p, "\\", "/")
	if strings.Contains(norm, forbiddenSecretsPref) {
		return true
	}
	cleaned := path.Clean("/" + norm)
	return cleaned == forbiddenSecretsPref || strings.HasPrefix(cleaned, forbiddenSecretsPref+"/")
}

// ValidateJailRelPath strictly validates a relative path inside an app jail.
// It rejects NUL/control bytes, backslashes, ".." segments, /etc/platform/secrets references,
// and oversized paths/segments. If requireNonRoot is true, root paths ("", "/", ".") are rejected.
func ValidateJailRelPath(relPath string, requireNonRoot bool) error {
	if len(relPath) > maxJailRelPathBytes {
		return invalidArg("invalid rel_path: exceeds maximum length %d", maxJailRelPathBytes)
	}
	if hasControlChars(relPath) {
		return invalidArg("invalid rel_path %q: contains NUL or control character", relPath)
	}
	if strings.Contains(relPath, "\\") {
		return invalidArg("invalid rel_path %q: backslash is forbidden", relPath)
	}
	if isForbiddenSecretsRef(relPath) {
		return invalidArg("invalid rel_path %q: access to %s is forbidden", relPath, forbiddenSecretsPref)
	}
	segments := strings.Split(relPath, "/")
	nonEmpty := 0
	for _, seg := range segments {
		if seg == ".." {
			return invalidArg("invalid rel_path %q: parent traversal \"..\" is forbidden", relPath)
		}
		if seg == "" || seg == "." {
			continue
		}
		if len(seg) > maxJailSegmentBytes {
			return invalidArg("invalid rel_path: segment exceeds %d bytes", maxJailSegmentBytes)
		}
		nonEmpty++
	}
	if requireNonRoot && nonEmpty == 0 {
		return invalidArg("rel_path must not be empty or jail root")
	}
	return nil
}

func validateSafeFileMode(mode uint32, allowZero bool) error {
	if mode == 0 {
		if allowZero {
			return nil
		}
		return invalidArg("mode must be a non-zero POSIX permission in 0001..0777")
	}
	if mode&uint32(files.ForbiddenModeMask) != 0 || mode&^0o777 != 0 {
		return invalidArg("invalid mode %#o: special (setuid/setgid/sticky) or non-permission bits are forbidden", mode)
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

func validateAccessProtocol(proto agentv1.AccessProtocol, allowUnspecified bool) error {
	switch proto {
	case agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP,
		agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH,
		agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS,
		agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS:
		return nil
	case agentv1.AccessProtocol_ACCESS_PROTOCOL_UNSPECIFIED:
		if allowUnspecified {
			return nil
		}
		return invalidArg("protocol is required")
	default:
		return invalidArg("invalid access protocol %v", proto)
	}
}

func validateSQLDatabaseEngine(engine agentv1.DatabaseEngine) error {
	switch engine {
	case agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
		agentv1.DatabaseEngine_DATABASE_ENGINE_MYSQL,
		agentv1.DatabaseEngine_DATABASE_ENGINE_MARIADB:
		return nil
	default:
		return invalidArg("unsupported database engine %v (supported: POSTGRESQL, MYSQL, MARIADB)", engine)
	}
}

func validateAnyPort(port int32) error {
	if port < 0 || port > 65535 {
		return invalidArg("invalid port %d: must be in 0..65535", port)
	}
	return nil
}

func validateS3Target(target *agentv1.BackupS3Target) error {
	if target == nil {
		return invalidArg("s3_target must not be nil")
	}
	ep := strings.TrimSpace(target.GetEndpoint())
	if ep == "" || hasControlChars(ep) {
		return invalidArg("s3_target.endpoint is required")
	}
	u, err := url.Parse(ep)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return invalidArg("invalid s3_target.endpoint %q", ep)
	}
	bucket := target.GetBucket()
	if !reS3BucketName.MatchString(bucket) || strings.Contains(bucket, "..") {
		return invalidArg("invalid s3_target.bucket %q", bucket)
	}
	if strings.TrimSpace(target.GetAccessKeyId()) == "" || strings.TrimSpace(target.GetSecretAccessKey()) == "" {
		return invalidArg("s3_target.access_key_id and secret_access_key are required")
	}
	if hasControlChars(target.GetAccessKeyId()) || hasControlChars(target.GetSecretAccessKey()) {
		return invalidArg("s3_target credentials contain forbidden control characters")
	}
	if region := strings.TrimSpace(target.GetRegion()); region != "" {
		if hasControlChars(region) || strings.ContainsAny(region, " /\t") {
			return invalidArg("invalid s3_target.region %q", region)
		}
	}
	if prefix := target.GetPrefix(); prefix != "" {
		if hasControlChars(prefix) || strings.Contains(prefix, "\\") || strings.Contains(prefix, "..") {
			return invalidArg("invalid s3_target.prefix %q", prefix)
		}
	}
	return nil
}

func validateBackupDatabaseSpec(idx int, spec *agentv1.BackupDatabaseSpec) error {
	if spec == nil {
		return invalidArg("databases[%d] must not be nil", idx)
	}
	if err := validateSQLDatabaseEngine(spec.GetEngine()); err != nil {
		return invalidArg("databases[%d]: %v", idx, err)
	}
	if err := ops.ValidateDBIdentifier(spec.GetDatabaseName()); err != nil {
		return invalidArg("databases[%d].database_name: %v", idx, err)
	}
	if u := spec.GetUsername(); u != "" && !reDBLoginUser.MatchString(u) {
		return invalidArg("databases[%d].username %q is invalid", idx, u)
	}
	if strings.ContainsAny(spec.GetPassword(), "\x00\n\r") {
		return invalidArg("databases[%d].password contains forbidden control characters", idx)
	}
	if err := validateHostOrIP(spec.GetHost()); err != nil {
		return invalidArg("databases[%d].host: %v", idx, err)
	}
	if err := validateAnyPort(spec.GetPort()); err != nil {
		return invalidArg("databases[%d].port: %v", idx, err)
	}
	return nil
}

// --- File Manager RPC Validators (15-26) ---

func ValidateListDirectoryRequest(req *agentv1.ListDirectoryRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	return ValidateJailRelPath(req.GetRelPath(), false)
}

func ValidateStatEntryRequest(req *agentv1.StatEntryRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	return ValidateJailRelPath(req.GetRelPath(), false)
}

func ValidateReadFileRequest(req *agentv1.ReadFileRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetRelPath(), true); err != nil {
		return err
	}
	if req.GetMaxBytes() < 0 {
		return invalidArg("max_bytes must be non-negative")
	}
	if req.GetOffset() < 0 {
		return invalidArg("offset must be non-negative")
	}
	return nil
}

func ValidateWriteFileAtomicRequest(req *agentv1.WriteFileAtomicRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetRelPath(), true); err != nil {
		return err
	}
	if err := validateSafeFileMode(req.GetMode(), true); err != nil {
		return err
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	if req.GetExpectedSha256() != "" && !reSHA256Hex.MatchString(req.GetExpectedSha256()) {
		return invalidArg("invalid expected_sha256")
	}
	return nil
}

func ValidateCreateEntryRequest(req *agentv1.CreateEntryRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetRelPath(), true); err != nil {
		return err
	}
	if err := validateSafeFileMode(req.GetMode(), true); err != nil {
		return err
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	return nil
}

func ValidateMoveEntryRequest(req *agentv1.MoveEntryRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetSrcRelPath(), true); err != nil {
		return err
	}
	return ValidateJailRelPath(req.GetDstRelPath(), true)
}

func ValidateCopyEntryRequest(req *agentv1.CopyEntryRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetSrcRelPath(), true); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetDstRelPath(), true); err != nil {
		return err
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	return nil
}

func ValidateDeleteEntriesRequest(req *agentv1.DeleteEntriesRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if len(req.GetRelPaths()) == 0 {
		return invalidArg("rel_paths must not be empty")
	}
	for _, p := range req.GetRelPaths() {
		if err := ValidateJailRelPath(p, true); err != nil {
			return err
		}
	}
	return nil
}

func ValidateChmodEntriesRequest(req *agentv1.ChmodEntriesRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if len(req.GetRelPaths()) == 0 {
		return invalidArg("rel_paths must not be empty")
	}
	for _, p := range req.GetRelPaths() {
		if err := ValidateJailRelPath(p, true); err != nil {
			return err
		}
	}
	return validateSafeFileMode(req.GetMode(), false)
}

func ValidateCompressEntriesRequest(req *agentv1.CompressEntriesRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if len(req.GetRelPaths()) == 0 {
		return invalidArg("rel_paths must not be empty")
	}
	for _, p := range req.GetRelPaths() {
		if err := ValidateJailRelPath(p, false); err != nil {
			return err
		}
	}
	if err := ValidateJailRelPath(req.GetDstArchiveRelPath(), true); err != nil {
		return err
	}
	switch req.GetFormat() {
	case agentv1.ArchiveFormat_ARCHIVE_FORMAT_ZIP,
		agentv1.ArchiveFormat_ARCHIVE_FORMAT_TAR_GZ:
	default:
		return invalidArg("invalid archive format %v", req.GetFormat())
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	return nil
}

func ValidateExtractArchiveFileRequest(req *agentv1.ExtractArchiveFileRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetArchiveRelPath(), true); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetDstDirRelPath(), false); err != nil {
		return err
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	if req.GetMaxTotalBytes() < 0 {
		return invalidArg("max_total_bytes must be non-negative")
	}
	return nil
}

func ValidateSearchFilesRequest(req *agentv1.SearchFilesRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := ValidateJailRelPath(req.GetRelPath(), false); err != nil {
		return err
	}
	if strings.TrimSpace(req.GetQuery()) == "" {
		return invalidArg("query must not be empty")
	}
	if hasControlChars(req.GetQuery()) {
		return invalidArg("query contains forbidden control characters")
	}
	if req.GetMaxResults() < 0 {
		return invalidArg("max_results must be non-negative")
	}
	return nil
}

// --- Access & Terminal RPC Validators (27-32) ---

func ValidateSyncAccessAccountRequest(req *agentv1.SyncAccessAccountRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSafeID("account_id", req.GetAccountId(), false); err != nil {
		return err
	}
	if err := access.ValidateUsername(req.GetUsername()); err != nil {
		return invalidArg("invalid username: %v", err)
	}
	if err := validateAccessProtocol(req.GetProtocol(), false); err != nil {
		return err
	}
	if _, err := access.ValidateSubpath(req.GetHomeSubpath()); err != nil {
		return invalidArg("invalid home_subpath: %v", err)
	}
	if _, err := access.ValidateCIDRs(req.GetIpAllowlist()); err != nil {
		return invalidArg("invalid ip_allowlist: %v", err)
	}
	if req.GetQuotaMb() < 0 {
		return invalidArg("quota_mb must be non-negative")
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	if req.GetShortId() != "" {
		if err := ValidateShortID(req.GetShortId()); err != nil {
			return err
		}
	}
	if req.GetPasswordHash() != "" {
		if err := access.ValidatePasswordHash(req.GetPasswordHash()); err != nil {
			return invalidArg("invalid password_hash: %v", err)
		}
	} else if req.GetEnabled() && (req.GetProtocol() == agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS || req.GetProtocol() == agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS) {
		return invalidArg("password_hash is required for enabled FTPS accounts")
	}
	return nil
}

func ValidateDeleteAccessAccountRequest(req *agentv1.DeleteAccessAccountRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSafeID("account_id", req.GetAccountId(), false); err != nil {
		return err
	}
	if err := access.ValidateUsername(req.GetUsername()); err != nil {
		return invalidArg("invalid username: %v", err)
	}
	return validateAccessProtocol(req.GetProtocol(), true)
}

func ValidateSyncSSHKeysRequest(req *agentv1.SyncSSHKeysRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSafeID("account_id", req.GetAccountId(), false); err != nil {
		return err
	}
	if err := access.ValidateUsername(req.GetUsername()); err != nil {
		return invalidArg("invalid username: %v", err)
	}
	if req.GetHomeDir() != "" {
		if err := ValidatePath(req.GetHomeDir(), true); err != nil {
			return err
		}
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	for i, k := range req.GetKeys() {
		if k == nil {
			return invalidArg("keys[%d] must not be nil", i)
		}
		parsed, err := access.ParseAndValidateSSHPublicKey(k.GetPublicKey())
		if err != nil {
			return invalidArg("keys[%d]: %v", i, err)
		}
		if fp := strings.TrimSpace(k.GetFingerprintSha256()); fp != "" {
			if hasControlChars(fp) || fp != parsed.Fingerprint {
				return invalidArg("keys[%d].fingerprint_sha256 does not match public key", i)
			}
		}
	}
	return nil
}

func ValidateListActiveAccessSessionsRequest(req *agentv1.ListActiveAccessSessionsRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if req.GetAppId() != "" {
		if err := ValidateAppID(req.GetAppId()); err != nil {
			return err
		}
	}
	if req.GetUsername() != "" {
		if err := access.ValidateUsername(req.GetUsername()); err != nil {
			return invalidArg("invalid username: %v", err)
		}
	}
	return nil
}

func ValidateKickAccessSessionRequest(req *agentv1.KickAccessSessionRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if req.GetAppId() != "" {
		if err := ValidateAppID(req.GetAppId()); err != nil {
			return err
		}
	}
	if req.GetUsername() != "" {
		if err := access.ValidateUsername(req.GetUsername()); err != nil {
			return invalidArg("invalid username: %v", err)
		}
	}
	if err := validateAccessProtocol(req.GetProtocol(), true); err != nil {
		return err
	}
	sid := req.GetSessionId()
	pid := req.GetPid()
	if sid == "" && pid == 0 {
		return invalidArg("session_id or pid is required")
	}
	if sid != "" && !reSessionIDSafe.MatchString(sid) {
		return invalidArg("invalid session_id %q", sid)
	}
	if pid < 0 || pid == 1 {
		return invalidArg("invalid pid %d", pid)
	}
	return nil
}

// ValidateTerminalInit validates the initial frame of OpenTerminalStream fail-closed.
func ValidateTerminalInit(init *agentv1.TerminalInit) error {
	if init == nil {
		return invalidArg("first terminal frame must contain init")
	}
	if err := ValidateAppID(init.GetAppId()); err != nil {
		return err
	}
	if init.GetUsername() != "" {
		if err := access.ValidateUsername(init.GetUsername()); err != nil {
			return invalidArg("invalid username: %v", err)
		}
	}
	if init.GetUid() < 0 || init.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	if wd := init.GetWorkingDir(); wd != "" {
		if err := ValidatePath(wd, false); err != nil {
			return err
		}
		if isForbiddenSecretsRef(wd) {
			return invalidArg("working_dir must not reference %s", forbiddenSecretsPref)
		}
	}
	if init.GetCols() > uint32(access.MaxPTYDimension) || init.GetRows() > uint32(access.MaxPTYDimension) {
		return invalidArg("terminal dimensions %dx%d exceed maximum %dx%d", init.GetCols(), init.GetRows(), access.MaxPTYDimension, access.MaxPTYDimension)
	}
	if init.GetIdleTimeoutSeconds() < 0 || init.GetIdleTimeoutSeconds() > maxTerminalIdleSec {
		return invalidArg("idle_timeout_seconds must be in [0, %d]", maxTerminalIdleSec)
	}
	if err := ValidateEnvMap(init.GetEnv()); err != nil {
		return err
	}
	for k := range init.GetEnv() {
		if _, forbidden := forbiddenTerminalEnvKeys[k]; forbidden {
			return invalidArg("terminal env key %q cannot be overridden", k)
		}
	}
	return nil
}

// ValidateTerminalResize validates a PTY window resize frame fail-closed.
func ValidateTerminalResize(resize *agentv1.TerminalResize) error {
	if resize == nil {
		return invalidArg("resize payload must not be nil")
	}
	if resize.GetCols() == 0 || resize.GetRows() == 0 ||
		resize.GetCols() > uint32(access.MaxPTYDimension) ||
		resize.GetRows() > uint32(access.MaxPTYDimension) {
		return invalidArg("invalid terminal resize dimensions %dx%d (allowed 1..%d)", resize.GetCols(), resize.GetRows(), access.MaxPTYDimension)
	}
	return nil
}

// --- Ops RPC Validators (33-47) ---

func validateCronEnvWrapper(args []string) error {
	inOptions := true
	targetIdx := -1
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if inOptions {
			if arg == "--" {
				inOptions = false
				continue
			}
			if arg == "-S" || strings.HasPrefix(arg, "-S") ||
				arg == "--split-string" || strings.HasPrefix(arg, "--split-string=") {
				return invalidArg("env split-string flag %q is forbidden in cron command_argv", arg)
			}
			if arg == "-u" || arg == "--unset" || arg == "-C" || arg == "--chdir" {
				if i+1 >= len(args) {
					return invalidArg("env %s requires an argument in cron command_argv", arg)
				}
				i++
				continue
			}
			if strings.HasPrefix(arg, "-u") || strings.HasPrefix(arg, "--unset=") ||
				strings.HasPrefix(arg, "-C") || strings.HasPrefix(arg, "--chdir=") ||
				arg == "-i" || arg == "--ignore-environment" || arg == "-" {
				continue
			}
			if strings.HasPrefix(arg, "-") {
				return invalidArg("disallowed env flag %q in cron command_argv", arg)
			}
			inOptions = false
		}
		if strings.Contains(arg, "=") && !strings.HasPrefix(arg, "=") && !strings.HasPrefix(arg, "/") {
			continue
		}
		targetIdx = i
		break
	}
	if targetIdx < 0 {
		return invalidArg("env wrapper in cron command_argv must specify a target executable")
	}
	targetBin := strings.ToLower(filepath.Base(args[targetIdx]))
	if targetBin == "env" {
		return invalidArg("nested env wrapper is forbidden in cron command_argv")
	}
	if _, isShell := forbiddenShellNames[targetBin]; isShell {
		return invalidArg("shell binary %q via env wrapper is forbidden in cron command_argv", args[targetIdx])
	}
	return nil
}

func ValidateApplyCronUnitRequest(req *agentv1.ApplyCronUnitRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if _, err := ops.CronUnitBaseName(req.GetAppId(), req.GetJobId()); err != nil {
		return invalidArg("invalid cron job_id: %v", err)
	}
	if req.GetShortId() != "" && !reCronShortID.MatchString(req.GetShortId()) {
		return invalidArg("invalid short_id %q: must match ^[a-z0-9][a-z0-9_]{0,23}$", req.GetShortId())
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
	if _, isShell := forbiddenShellNames[strings.ToLower(filepath.Base(argv[0]))]; isShell {
		return invalidArg("shell binary %q is forbidden in cron command_argv", argv[0])
	}
	if strings.ToLower(filepath.Base(argv[0])) == "env" {
		if err := validateCronEnvWrapper(argv[1:]); err != nil {
			return err
		}
	}
	for i, arg := range argv {
		if hasControlChars(arg) {
			return invalidArg("command_argv[%d] contains forbidden control characters", i)
		}
	}
	if req.GetWorkingDir() != "" {
		if err := ValidatePath(req.GetWorkingDir(), true); err != nil {
			return err
		}
	}
	if req.GetUsername() != "" && !reUnixName.MatchString(req.GetUsername()) {
		return invalidArg("invalid username %q", req.GetUsername())
	}
	if req.GetGroupName() != "" && !reUnixName.MatchString(req.GetGroupName()) {
		return invalidArg("invalid group_name %q", req.GetGroupName())
	}
	if req.GetEnvironmentFile() != "" {
		if err := ValidatePath(req.GetEnvironmentFile(), true); err != nil {
			return err
		}
	}
	if req.GetTimeoutSeconds() < 0 || req.GetTimeoutSeconds() > 86400 {
		return invalidArg("timeout_seconds must be in [0, 86400]")
	}
	if req.GetMemoryMaxMb() < 0 {
		return invalidArg("memory_max_mb must be non-negative")
	}
	return nil
}

func ValidateRemoveCronUnitRequest(req *agentv1.RemoveCronUnitRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if _, err := ops.CronUnitBaseName(req.GetAppId(), req.GetJobId()); err != nil {
		return invalidArg("invalid cron job_id: %v", err)
	}
	return nil
}

func ValidateRunCronNowRequest(req *agentv1.RunCronNowRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if _, err := ops.CronUnitBaseName(req.GetAppId(), req.GetJobId()); err != nil {
		return invalidArg("invalid cron job_id: %v", err)
	}
	if req.GetTimeoutSeconds() < 0 || req.GetTimeoutSeconds() > 86400 {
		return invalidArg("timeout_seconds must be in [0, 86400]")
	}
	return nil
}

func ValidateProvisionDatabaseRequest(req *agentv1.ProvisionDatabaseRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSQLDatabaseEngine(req.GetEngine()); err != nil {
		return err
	}
	if err := ops.ValidateDBIdentifier(req.GetDatabaseName()); err != nil {
		return invalidArg("invalid database_name: %v", err)
	}
	if err := ops.ValidateDBIdentifier(req.GetUsername()); err != nil {
		return invalidArg("invalid username: %v", err)
	}
	if err := ops.ValidateDBPassword(req.GetPassword()); err != nil {
		return invalidArg("invalid password: %v", err)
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
	return nil
}

func ValidateDropDatabaseRequest(req *agentv1.DropDatabaseRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSQLDatabaseEngine(req.GetEngine()); err != nil {
		return err
	}
	if err := ops.ValidateDBIdentifier(req.GetDatabaseName()); err != nil {
		return invalidArg("invalid database_name: %v", err)
	}
	if req.GetDropUser() || req.GetUsername() != "" {
		if err := ops.ValidateDBIdentifier(req.GetUsername()); err != nil {
			return invalidArg("invalid username: %v", err)
		}
	}
	if hasControlChars(req.GetAdminDsn()) {
		return invalidArg("admin_dsn contains forbidden control characters")
	}
	return nil
}

func ValidateDumpDatabaseRequest(req *agentv1.DumpDatabaseRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSQLDatabaseEngine(req.GetEngine()); err != nil {
		return err
	}
	if err := ops.ValidateDBIdentifier(req.GetDatabaseName()); err != nil {
		return invalidArg("invalid database_name: %v", err)
	}
	if u := req.GetUsername(); u != "" && !reDBLoginUser.MatchString(u) {
		return invalidArg("invalid username %q", u)
	}
	if strings.ContainsAny(req.GetPassword(), "\x00\n\r") {
		return invalidArg("password contains forbidden control characters")
	}
	if err := validateHostOrIP(req.GetHost()); err != nil {
		return err
	}
	if err := validateAnyPort(req.GetPort()); err != nil {
		return err
	}
	if req.GetOutputPath() != "" {
		if err := ValidatePath(req.GetOutputPath(), true); err != nil {
			return err
		}
		if isForbiddenSecretsRef(req.GetOutputPath()) {
			return invalidArg("output_path must not target %s", forbiddenSecretsPref)
		}
	}
	return nil
}

func ValidateRestoreDatabaseRequest(req *agentv1.RestoreDatabaseRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSQLDatabaseEngine(req.GetEngine()); err != nil {
		return err
	}
	if err := ops.ValidateDBIdentifier(req.GetDatabaseName()); err != nil {
		return invalidArg("invalid database_name: %v", err)
	}
	if u := req.GetUsername(); u != "" && !reDBLoginUser.MatchString(u) {
		return invalidArg("invalid username %q", u)
	}
	if strings.ContainsAny(req.GetPassword(), "\x00\n\r") {
		return invalidArg("password contains forbidden control characters")
	}
	if err := validateHostOrIP(req.GetHost()); err != nil {
		return err
	}
	if err := validateAnyPort(req.GetPort()); err != nil {
		return err
	}
	if err := ValidatePath(req.GetInputPath(), true); err != nil {
		return err
	}
	if req.GetExpectedSha256() != "" && !reSHA256Hex.MatchString(req.GetExpectedSha256()) {
		return invalidArg("invalid expected_sha256")
	}
	return nil
}

func ValidateCreateAppBackupRequest(req *agentv1.CreateAppBackupRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSafeID("snapshot_id", req.GetSnapshotId(), true); err != nil {
		return err
	}
	if req.GetAppDir() != "" {
		if err := ValidatePath(req.GetAppDir(), true); err != nil {
			return err
		}
	}
	if !req.GetIncludeFiles() && !req.GetIncludeDatabases() {
		return invalidArg("at least one of include_files or include_databases must be true")
	}
	if req.GetLocalDestPath() == "" && req.GetS3Target() == nil {
		return invalidArg("local_dest_path or s3_target is required")
	}
	if req.GetLocalDestPath() != "" {
		if err := ValidatePath(req.GetLocalDestPath(), true); err != nil {
			return err
		}
		if isForbiddenSecretsRef(req.GetLocalDestPath()) {
			return invalidArg("local_dest_path must not target %s", forbiddenSecretsPref)
		}
	}
	if req.GetS3Target() != nil {
		if err := validateS3Target(req.GetS3Target()); err != nil {
			return err
		}
	}
	if n := len(req.GetEncryptionKey()); n != 0 && n != 32 {
		return invalidArg("encryption_key must be 0 or 32 bytes (AES-256), got %d", n)
	}
	for i, db := range req.GetDatabases() {
		if err := validateBackupDatabaseSpec(i, db); err != nil {
			return err
		}
	}
	return nil
}

func ValidateRestoreAppBackupRequest(req *agentv1.RestoreAppBackupRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ValidateAppID(req.GetAppId()); err != nil {
		return err
	}
	if err := validateSafeID("snapshot_id", req.GetSnapshotId(), false); err != nil {
		return err
	}
	if !req.GetRestoreFiles() && !req.GetRestoreDatabases() {
		return invalidArg("at least one of restore_files or restore_databases must be true")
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
		if err := ValidatePath(req.GetStoragePath(), true); err != nil {
			return err
		}
	}
	if req.GetTargetAppDir() != "" {
		if err := ValidatePath(req.GetTargetAppDir(), true); err != nil {
			return err
		}
	}
	if n := len(req.GetEncryptionKey()); n != 0 && n != 32 {
		return invalidArg("encryption_key must be 0 or 32 bytes (AES-256), got %d", n)
	}
	if !reSHA256Hex.MatchString(strings.TrimSpace(req.GetExpectedSha256())) {
		return invalidArg("expected_sha256 must be a 64-character hex digest")
	}
	if req.GetUid() < 0 || req.GetGid() < 0 {
		return invalidArg("uid and gid must be non-negative")
	}
	for i, db := range req.GetDatabases() {
		if err := validateBackupDatabaseSpec(i, db); err != nil {
			return err
		}
	}
	return nil
}

func ValidateApplyFirewallRuleRequest(req *agentv1.ApplyFirewallRuleRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("rule_id", req.GetRuleId(), false); err != nil {
		return err
	}
	if _, err := ops.ValidateFirewallRule(ops.FirewallRule{
		Action:    req.GetAction(),
		Direction: req.GetDirection(),
		Protocol:  req.GetProtocol(),
		Port:      req.GetPortRange(),
		Source:    req.GetSourceCidr(),
		Comment:   req.GetComment(),
	}); err != nil {
		return invalidArg("invalid firewall rule: %v", err)
	}
	return nil
}

func ValidateDeleteFirewallRuleRequest(req *agentv1.DeleteFirewallRuleRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := validateSafeID("rule_id", req.GetRuleId(), false); err != nil {
		return err
	}
	if _, err := ops.ValidateFirewallRule(ops.FirewallRule{
		Action:    req.GetAction(),
		Direction: req.GetDirection(),
		Protocol:  req.GetProtocol(),
		Port:      req.GetPortRange(),
		Source:    req.GetSourceCidr(),
	}); err != nil {
		return invalidArg("invalid firewall rule: %v", err)
	}
	return nil
}

func ValidateListFail2BanJailsRequest(req *agentv1.ListFail2BanJailsRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	return nil
}

func ValidateUnbanIPRequest(req *agentv1.UnbanIPRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ops.ValidateFail2BanJail(req.GetJail()); err != nil {
		return invalidArg("invalid jail: %v", err)
	}
	rawIP := req.GetIpAddress()
	if rawIP == "" || rawIP != strings.TrimSpace(rawIP) || hasControlChars(rawIP) {
		return invalidArg("invalid ip_address %q", rawIP)
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil || addr.Zone() != "" {
		return invalidArg("invalid ip_address %q", rawIP)
	}
	return nil
}

func ValidateListHostServicesRequest(req *agentv1.ListHostServicesRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	return nil
}

func ValidateManageHostServiceRequest(req *agentv1.ManageHostServiceRequest) error {
	if req == nil {
		return invalidArg("request must not be nil")
	}
	if err := ops.ValidateServiceName(req.GetName()); err != nil {
		return invalidArg("invalid host service %q: %v", req.GetName(), err)
	}
	switch req.GetAction() {
	case agentv1.ProcessAction_PROCESS_ACTION_START,
		agentv1.ProcessAction_PROCESS_ACTION_STOP,
		agentv1.ProcessAction_PROCESS_ACTION_RESTART,
		agentv1.ProcessAction_PROCESS_ACTION_RELOAD,
		agentv1.ProcessAction_PROCESS_ACTION_STATUS:
		return nil
	default:
		return invalidArg("invalid host service action %v (allowed: START, STOP, RESTART, RELOAD, STATUS)", req.GetAction())
	}
}
