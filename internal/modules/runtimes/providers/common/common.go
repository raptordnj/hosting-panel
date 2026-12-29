package common

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
)

var (
	safeVersionRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,2}(-[0-9A-Za-z.-]+)?$`)
	headerNameRe  = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	domainLabelRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	urlPathRe     = regexp.MustCompile(`^/[a-zA-Z0-9._/-]*$`)
	nginxVerRe    = regexp.MustCompile(`nginx/([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
)

// Tier1Distros returns the canonical Tier-1 Linux distribution compatibility
// matrix (Ubuntu 22.04/24.04, Debian 12, Rocky Linux 9 across amd64 and arm64).
func Tier1Distros(id runtimes.ProviderID, minVer, maxVer string) []runtimes.DistroCompatibilityMatrix {
	type distroSpec struct {
		distroID string
		version  string
		notes    string
	}
	specs := []distroSpec{
		{distroID: "ubuntu", version: "22.04"},
		{distroID: "ubuntu", version: "24.04"},
		{distroID: "ubuntu", version: "26.04"},
		{distroID: "debian", version: "12"},
		{distroID: "rocky", version: "9", notes: "SELinux enforcing supported"},
	}
	arches := []string{"amd64", "arm64"}
	out := make([]runtimes.DistroCompatibilityMatrix, 0, len(specs)*len(arches))
	for _, s := range specs {
		for _, arch := range arches {
			out = append(out, runtimes.DistroCompatibilityMatrix{
				ProviderID:    id,
				DistroID:      s.distroID,
				DistroVersion: s.version,
				Arch:          arch,
				Support:       runtimes.SupportTier1,
				MinVersion:    minVer,
				MaxVersion:    maxVer,
				Notes:         s.notes,
			})
		}
	}
	return out
}

// ReportTier1Compatibility evaluates osInfo against the platform Tier-1 Linux
// support matrix and returns a structured CompatibilityReport.
func ReportTier1Compatibility(id runtimes.ProviderID, osInfo runtimes.OSReleaseInfo, recommended string) runtimes.CompatibilityReport {
	osID := strings.ToLower(strings.TrimSpace(osInfo.ID))
	ver := strings.TrimSpace(osInfo.VersionID)
	arch := normalizeArch(osInfo.Arch)

	supportedArch := arch == "amd64" || arch == "arm64"
	supportedDistro := false
	switch osID {
	case "ubuntu":
		supportedDistro = ver == "22.04" || strings.HasPrefix(ver, "22.04.") ||
			ver == "24.04" || strings.HasPrefix(ver, "24.04.") ||
			ver == "26.04" || strings.HasPrefix(ver, "26.04.")
	case "debian":
		supportedDistro = ver == "12" || strings.HasPrefix(ver, "12.") ||
			ver == "13" || strings.HasPrefix(ver, "13.")
	case "rocky", "almalinux", "rhel":
		supportedDistro = ver == "9" || strings.HasPrefix(ver, "9.") ||
			ver == "10" || strings.HasPrefix(ver, "10.")
	}

	if supportedDistro && supportedArch {
		var warnings []string
		if osInfo.CgroupVer == 1 {
			warnings = append(warnings, "cgroup v1 detected; cgroup v2 is recommended for full resource isolation")
		}
		return runtimes.CompatibilityReport{
			ProviderID:  id,
			OS:          osInfo,
			Supported:   true,
			Support:     runtimes.SupportTier1,
			Warnings:    warnings,
			Recommended: recommended,
		}
	}

	return runtimes.CompatibilityReport{
		ProviderID: id,
		OS:         osInfo,
		Supported:  false,
		Support:    runtimes.SupportUnsupported,
		Blockers:   []string{fmt.Sprintf("unsupported distribution %s %s (%s)", osInfo.ID, osInfo.VersionID, osInfo.Arch)},
	}
}

func normalizeArch(arch string) string {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "", "amd64", "x86_64":
		return "amd64"
	case "arm64", "aarch64":
		return "arm64"
	default:
		return strings.ToLower(strings.TrimSpace(arch))
	}
}

// ValidateNoInjection rejects control characters (including \n, \r, \x00),
// shell/Nginx directive injection tokens (;, {, }, ", ', `, \, $), and path
// traversal sequences (..).
func ValidateNoInjection(field, val string) error {
	for _, r := range val {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: %s contains control character", runtimes.ErrInvalidInput, field)
		}
	}
	if strings.ContainsAny(val, ";\"'{}$`\\") {
		return fmt.Errorf("%w: %s contains forbidden characters", runtimes.ErrInvalidInput, field)
	}
	if strings.Contains(val, "..") {
		return fmt.Errorf("%w: %s contains path traversal sequence", runtimes.ErrInvalidInput, field)
	}
	return nil
}

// ValidateSafeVersion validates that v is a safe semver-like version string
// free of control characters, shell metacharacters, and path traversal.
func ValidateSafeVersion(v string) error {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" || trimmed != v {
		return fmt.Errorf("%w: version must be non-empty without surrounding whitespace", runtimes.ErrInvalidInput)
	}
	if err := ValidateNoInjection("version", v); err != nil {
		return err
	}
	if !safeVersionRe.MatchString(v) {
		return fmt.Errorf("%w: invalid version format %q", runtimes.ErrInvalidInput, v)
	}
	return nil
}

// ValidateAbsolutePath verifies p is a clean absolute filesystem path free of
// whitespace, traversal, and injection tokens.
func ValidateAbsolutePath(field, p string) error {
	if p == "" || !filepath.IsAbs(p) {
		return fmt.Errorf("%w: %s must be an absolute path", runtimes.ErrInvalidInput, field)
	}
	if err := ValidateNoInjection(field, p); err != nil {
		return err
	}
	if strings.ContainsAny(p, " \t") {
		return fmt.Errorf("%w: %s must not contain whitespace", runtimes.ErrInvalidInput, field)
	}
	return nil
}

// ValidateRelativeSubdir verifies p is a relative subdirectory path (or ".")
// free of traversal, leading slash, whitespace, and injection tokens.
func ValidateRelativeSubdir(field, p string) error {
	if p == "" || p == "." {
		return nil
	}
	if filepath.IsAbs(p) {
		return fmt.Errorf("%w: %s must be a relative path", runtimes.ErrInvalidInput, field)
	}
	if err := ValidateNoInjection(field, p); err != nil {
		return err
	}
	if strings.ContainsAny(p, " \t") {
		return fmt.Errorf("%w: %s must not contain whitespace", runtimes.ErrInvalidInput, field)
	}
	return nil
}

// ValidateHeaderName verifies an HTTP header name consists strictly of [A-Za-z0-9-].
func ValidateHeaderName(name string) error {
	if !headerNameRe.MatchString(name) {
		return fmt.Errorf("%w: invalid header name %q", runtimes.ErrInvalidInput, name)
	}
	return nil
}

// ValidateHeaderValue verifies an HTTP header value is non-empty and injection-free.
func ValidateHeaderValue(name, val string) error {
	if strings.TrimSpace(val) == "" {
		return fmt.Errorf("%w: header %q value must not be empty", runtimes.ErrInvalidInput, name)
	}
	return ValidateNoInjection("header:"+name, val)
}

// ValidateHost verifies host is a valid IP address or DNS hostname free of injection.
func ValidateHost(host string) error {
	if host == "" {
		return fmt.Errorf("%w: host must not be empty", runtimes.ErrInvalidInput)
	}
	if err := ValidateNoInjection("host", host); err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip != nil {
		return nil
	}
	return ValidateServerName(host)
}

// ValidateServerName verifies a single Nginx server_name domain label set.
func ValidateServerName(name string) error {
	if name == "" || len(name) > 253 {
		return fmt.Errorf("%w: invalid server_name %q", runtimes.ErrInvalidInput, name)
	}
	if err := ValidateNoInjection("server_name", name); err != nil {
		return err
	}
	check := strings.TrimPrefix(name, "*.")
	for _, label := range strings.Split(check, ".") {
		if !domainLabelRe.MatchString(label) {
			return fmt.Errorf("%w: invalid domain label %q in %q", runtimes.ErrInvalidInput, label, name)
		}
	}
	return nil
}

// ValidateServerNames validates every server name in domains.
func ValidateServerNames(domains []string) error {
	for _, d := range domains {
		if err := ValidateServerName(d); err != nil {
			return err
		}
	}
	return nil
}

// ValidatePoolAddress validates a single upstream pool host:port address.
func ValidatePoolAddress(addr string) error {
	if addr == "" || strings.TrimSpace(addr) != addr {
		return fmt.Errorf("%w: invalid pool address %q", runtimes.ErrInvalidInput, addr)
	}
	if err := ValidateNoInjection("pool_address", addr); err != nil {
		return err
	}
	if strings.ContainsAny(addr, " \t()") {
		return fmt.Errorf("%w: pool address %q contains forbidden characters", runtimes.ErrInvalidInput, addr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: invalid pool address %q: %v", runtimes.ErrInvalidInput, addr, err)
	}
	if err := ValidateHost(host); err != nil {
		return fmt.Errorf("%w: invalid pool host in %q: %v", runtimes.ErrInvalidInput, addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portStr {
		return fmt.Errorf("%w: invalid pool port in %q", runtimes.ErrInvalidInput, addr)
	}
	return nil
}

// ParsePoolAddresses parses a comma-separated list of host:port addresses,
// failing closed if any entry is malformed or contains injection payloads.
func ParsePoolAddresses(raw string) ([]string, error) {
	if err := ValidateNoInjection("pool_addresses", raw); err != nil {
		return nil, err
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		addr := strings.TrimSpace(part)
		if addr == "" {
			return nil, fmt.Errorf("%w: empty entry in pool_addresses", runtimes.ErrInvalidInput)
		}
		if err := ValidatePoolAddress(addr); err != nil {
			return nil, err
		}
		out = append(out, addr)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: pool_addresses must not be empty", runtimes.ErrInvalidInput)
	}
	return out, nil
}

// ParseExtraHeaders extracts and strictly validates custom HTTP headers from
// options["extra_headers"] ("Name: Value | Name2: Value2") and
// options["header.<Name>"] = "<Value>".
func ParseExtraHeaders(opts map[string]string) (map[string]string, error) {
	if len(opts) == 0 {
		return nil, nil
	}
	headers := make(map[string]string)

	if raw, ok := opts["extra_headers"]; ok && raw != "" {
		if err := ValidateNoInjection("extra_headers", raw); err != nil {
			return nil, err
		}
		for _, entry := range strings.Split(raw, "|") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				return nil, fmt.Errorf("%w: empty entry in extra_headers", runtimes.ErrInvalidInput)
			}
			idx := strings.IndexByte(entry, ':')
			if idx <= 0 {
				idx = strings.IndexByte(entry, '=')
			}
			if idx <= 0 {
				return nil, fmt.Errorf("%w: malformed extra_headers entry %q", runtimes.ErrInvalidInput, entry)
			}
			name := strings.TrimSpace(entry[:idx])
			val := strings.TrimSpace(entry[idx+1:])
			if err := ValidateHeaderName(name); err != nil {
				return nil, err
			}
			if err := ValidateHeaderValue(name, val); err != nil {
				return nil, err
			}
			headers[name] = val
		}
	}

	// Deterministic processing of header.<Name> keys.
	keys := make([]string, 0, len(opts))
	for k := range opts {
		if strings.HasPrefix(k, "header.") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		name := strings.TrimPrefix(k, "header.")
		val := opts[k]
		if err := ValidateHeaderName(name); err != nil {
			return nil, err
		}
		if err := ValidateHeaderValue(name, val); err != nil {
			return nil, err
		}
		headers[name] = strings.TrimSpace(val)
	}

	if len(headers) == 0 {
		return nil, nil
	}
	return headers, nil
}

// ParseStaticLocations extracts and strictly validates static alias mappings
// from options["static_locations"] ("/url/=/abs/path, /other/=/abs/other").
func ParseStaticLocations(opts map[string]string) (map[string]string, error) {
	if len(opts) == 0 {
		return nil, nil
	}
	raw, ok := opts["static_locations"]
	if !ok || raw == "" {
		return nil, nil
	}
	if err := ValidateNoInjection("static_locations", raw); err != nil {
		return nil, err
	}
	out := make(map[string]string)
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return nil, fmt.Errorf("%w: empty entry in static_locations", runtimes.ErrInvalidInput)
		}
		parts := strings.SplitN(entry, "=", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("%w: malformed static_locations entry %q", runtimes.ErrInvalidInput, entry)
		}
		loc := strings.TrimSpace(parts[0])
		fsPath := strings.TrimSpace(parts[1])
		if !urlPathRe.MatchString(loc) || strings.Contains(loc, "..") {
			return nil, fmt.Errorf("%w: invalid static location path %q", runtimes.ErrInvalidInput, loc)
		}
		if err := ValidateAbsolutePath("static_locations:"+loc, fsPath); err != nil {
			return nil, err
		}
		out[loc] = fsPath
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

var forbiddenShellBinaries = map[string]struct{}{
	"sh":      {},
	"bash":    {},
	"zsh":     {},
	"dash":    {},
	"ash":     {},
	"ksh":     {},
	"mksh":    {},
	"pdksh":   {},
	"csh":     {},
	"tcsh":    {},
	"fish":    {},
	"rbash":   {},
	"busybox": {},
}

func isForbiddenShellBinary(bin string) bool {
	base := strings.ToLower(filepath.Base(bin))
	_, forbidden := forbiddenShellBinaries[base]
	return forbidden
}

// ValidateArgv ensures an argv-only command slice is safe and does not invoke
// a shell binary (directly or via env wrappers) or contain control characters
// or leading/trailing whitespace in the executable name.
func ValidateArgv(field string, argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("%w: %s command must not be empty", runtimes.ErrInvalidInput, field)
	}
	for i, arg := range argv {
		for _, r := range arg {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("%w: %s[%d] contains control character", runtimes.ErrInvalidInput, field, i)
			}
		}
	}
	bin := argv[0]
	if bin == "" || strings.TrimSpace(bin) != bin {
		return fmt.Errorf("%w: %s binary must be non-empty without surrounding whitespace", runtimes.ErrInvalidInput, field)
	}
	if isForbiddenShellBinary(bin) {
		return fmt.Errorf("%w: %s must use direct argv commands, not shell binary %q", runtimes.ErrInvalidInput, field, filepath.Base(bin))
	}

	// Unwrap `env` invocations to prevent `env sh -c ...` or `env -S ...` bypasses.
	if strings.EqualFold(filepath.Base(bin), "env") {
		if err := validateEnvWrapperTarget(field, argv[1:]); err != nil {
			return err
		}
	}
	return nil
}

func validateEnvWrapperTarget(field string, args []string) error {
	skipNext := false
	seenDoubleDash := false
	for i, arg := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if !seenDoubleDash {
			if arg == "--" {
				seenDoubleDash = true
				continue
			}
			// Allowlist only explicitly handled safe env options; fail closed on all other flags.
			switch {
			case arg == "-", arg == "-i", arg == "--ignore-environment":
				continue
			case arg == "-u", arg == "--unset", arg == "-C", arg == "--chdir":
				skipNext = true
				continue
			case strings.HasPrefix(arg, "--unset="), strings.HasPrefix(arg, "--chdir="):
				continue
			case strings.HasPrefix(arg, "-"):
				return fmt.Errorf("%w: %s uses unsupported env flag %q", runtimes.ErrInvalidInput, field, arg)
			}
		}

		// GNU/POSIX env still parses NAME=VALUE assignments even after "--".
		if strings.Contains(arg, "=") {
			continue
		}

		// First non-option, non-assignment argument is the wrapped command binary.
		if arg == "" || strings.TrimSpace(arg) != arg {
			return fmt.Errorf("%w: %s env target binary must be non-empty without surrounding whitespace", runtimes.ErrInvalidInput, field)
		}
		if isForbiddenShellBinary(arg) {
			return fmt.Errorf("%w: %s must not wrap shell binary %q via env", runtimes.ErrInvalidInput, field, filepath.Base(arg))
		}
		if strings.EqualFold(filepath.Base(arg), "env") {
			return validateEnvWrapperTarget(field, args[i+1:])
		}
		return nil
	}
	return fmt.Errorf("%w: %s env invocation missing target command", runtimes.ErrInvalidInput, field)
}

// ParseOptionalBool parses a boolean option from opts, returning defaultVal if unset.
func ParseOptionalBool(opts map[string]string, key string, defaultVal bool) (bool, error) {
	if len(opts) == 0 {
		return defaultVal, nil
	}
	raw, ok := opts[key]
	if !ok || strings.TrimSpace(raw) == "" {
		return defaultVal, nil
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "yes":
		return true, nil
	case "false", "0", "no":
		return false, nil
	default:
		return false, fmt.Errorf("%w: invalid boolean option %s=%q", runtimes.ErrInvalidInput, key, raw)
	}
}

// ParseOptionalInt parses an integer option within [minVal, maxVal].
func ParseOptionalInt(opts map[string]string, key string, defaultVal, minVal, maxVal int) (int, error) {
	if len(opts) == 0 {
		return defaultVal, nil
	}
	raw, ok := opts[key]
	if !ok || strings.TrimSpace(raw) == "" {
		return defaultVal, nil
	}
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("%w: invalid integer option %s=%q", runtimes.ErrInvalidInput, key, raw)
	}
	if v < minVal || (maxVal > 0 && v > maxVal) {
		return 0, fmt.Errorf("%w: option %s=%d out of range", runtimes.ErrInvalidInput, key, v)
	}
	return v, nil
}

// ValidateLifecycleAction validates that action is a known LifecycleAction.
func ValidateLifecycleAction(action runtimes.LifecycleAction) error {
	switch action {
	case runtimes.LifecycleStart, runtimes.LifecycleStop, runtimes.LifecycleRestart, runtimes.LifecycleReload, runtimes.LifecycleStatus:
		return nil
	default:
		return fmt.Errorf("%w: %q", runtimes.ErrInvalidLifecycleAction, action)
	}
}

// DetectNginxVersion runs argv-only `nginx -v` via node and extracts the version string.
func DetectNginxVersion(ctx context.Context, node runtimes.NodeClient) (string, error) {
	if node == nil {
		return "", fmt.Errorf("%w: node client is required", runtimes.ErrInvalidInput)
	}
	res, err := node.RunCommand(ctx, runtimes.CommandRequest{
		Command:        []string{"nginx", "-v"},
		TimeoutSeconds: 10,
	})
	if err != nil {
		return "", err
	}
	combined := res.Stderr + "\n" + res.Stdout
	if m := nginxVerRe.FindStringSubmatch(combined); len(m) == 2 {
		return m[1], nil
	}
	return "", nil
}

// SortAvailableDesc sorts versions in place in strictly descending semver order.
func SortAvailableDesc(versions []runtimes.AvailableVersion) {
	sort.SliceStable(versions, func(i, j int) bool {
		a, errA := parseSemver(versions[i].Version)
		b, errB := parseSemver(versions[j].Version)
		if errA != nil || errB != nil {
			return versions[i].Version > versions[j].Version
		}
		return compareSemver(a, b) > 0
	})
}

// FilterAvailableByChannel returns a freshly allocated slice of versions matching
// channel, sorted in strictly descending semver order.
func FilterAvailableByChannel(versions []runtimes.AvailableVersion, channel runtimes.VersionChannel) []runtimes.AvailableVersion {
	out := make([]runtimes.AvailableVersion, 0, len(versions))
	for _, v := range versions {
		if channel == "" || channel == runtimes.ChannelAll || v.Channel == channel {
			out = append(out, v)
		}
	}
	SortAvailableDesc(out)
	return out
}

type semver struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemver(raw string) (semver, error) {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if s == "" {
		return semver{}, fmt.Errorf("empty version")
	}
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return semver{}, fmt.Errorf("expected MAJOR.MINOR[.PATCH], got %q", raw)
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil || major < 0 {
		return semver{}, fmt.Errorf("invalid major %q", parts[0])
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil || minor < 0 {
		return semver{}, fmt.Errorf("invalid minor %q", parts[1])
	}
	patch := 0
	if len(parts) == 3 {
		patch, err = strconv.Atoi(parts[2])
		if err != nil || patch < 0 {
			return semver{}, fmt.Errorf("invalid patch %q", parts[2])
		}
	}
	return semver{major: major, minor: minor, patch: patch, pre: pre}, nil
}

func compareSemver(a, b semver) int {
	if a.major != b.major {
		if a.major < b.major {
			return -1
		}
		return 1
	}
	if a.minor != b.minor {
		if a.minor < b.minor {
			return -1
		}
		return 1
	}
	if a.patch != b.patch {
		if a.patch < b.patch {
			return -1
		}
		return 1
	}
	if a.pre == "" && b.pre != "" {
		return 1
	}
	if a.pre != "" && b.pre == "" {
		return -1
	}
	return strings.Compare(a.pre, b.pre)
}
