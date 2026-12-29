package server

import (
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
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
	if err := ValidatePath(req.GetWorkingDir(), true); err != nil {
		return err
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
