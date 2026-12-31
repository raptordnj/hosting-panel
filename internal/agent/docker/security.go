package docker

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	maxComposeYAMLBytes = 256 * 1024
	maxEnvEntries       = 512
	maxEnvValueBytes    = 64 * 1024
	maxExecArgs         = 64
	maxExecTotalBytes   = 16 * 1024
)

var (
	reAppID          = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{2,31}$`)
	reReleaseID      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	reDNSLabel       = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	reDigitsOnly     = regexp.MustCompile(`^[0-9]+$`)
	reEnvKey            = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	reServiceName       = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	// Forbid '_' in volume suffix so the last '_' unambiguously separates hp_<app_id> from <suffix>
	// even when app_id itself contains '_' or '-'.
	reVolumeSuffix      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)
	reContainerName     = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{1,127}$`)
	reSingleRelSuffix   = regexp.MustCompile(`^[a-z0-9]{1,12}$`)
	reComposeContSuffix = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}-[0-9]{1,4}$`)
	reGitRef            = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,128}$`)
	reGitSSHRepoPath = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$`)
	reSafeSince      = regexp.MustCompile(`^[0-9A-Za-zT:+._-]{1,64}$`)
	reExecUser       = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,64}$`)
	reHealthPath     = regexp.MustCompile(`^/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*$`)

	// Strict OCI image reference regex:
	//   [registry[:port]/]repository[:tag][@sha256:<64hex>|@sha512:<128hex>]
	reOCIImageRef = regexp.MustCompile(
		`^(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+|localhost)(?::[0-9]{1,5})?/)?` +
			`[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*)*` +
			`(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?` +
			`(?:@(?:sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128}))?$`,
	)

	// Strict allowlist of capabilities permitted in Compose cap_add (normalized without "CAP_").
	allowedComposeCapabilities = map[string]struct{}{
		"NET_BIND_SERVICE": {},
	}

	// Compose directives strictly forbidden fail-closed to prevent host file reads,
	// arbitrary builds, external cross-tenant attachments, container spoofing, or kernel escapes.
	forbiddenComposeKeys = map[string]string{
		"env_file":            "env_file is forbidden (use explicit env map instead)",
		"secrets":             "compose secrets host-file bindings are forbidden",
		"configs":             "compose configs host-file bindings are forbidden",
		"file":                "host file references in compose are forbidden",
		"build":               "compose build is forbidden (use docker.deploy_dockerfile instead)",
		"context":             "compose build context is forbidden",
		"dockerfile":          "compose inline dockerfile directive is forbidden",
		"additional_contexts": "compose additional_contexts is forbidden",
		"include":             "compose include is forbidden",
		"extends":             "compose extends is forbidden",
		"external":            "external volumes or networks are forbidden in tenant isolation",
		"name":                "explicit project, volume, or network name override is forbidden",
		"device_cgroup_rules": "device_cgroup_rules is forbidden",
		"volumes_from":        "volumes_from is forbidden in tenant isolation",
		"container_name":      "explicit container_name is forbidden (managed names are scoped automatically)",
		"sysctls":             "sysctls tuning is forbidden",
		"cgroup_parent":       "cgroup_parent override is forbidden",
		"runtime":             "custom container runtime override is forbidden",
	}

	forbiddenHostMountPrefixes = []string{
		"/var/run/docker.sock",
		"/run/docker.sock",
		"/run/podman",
		"/var/lib/docker",
		"/var/lib/containers",
		"/etc/platform/secrets",
		"/etc",
		"/proc",
		"/sys",
		"/dev",
		"/root",
		"/boot",
		"/usr",
		"/bin",
		"/sbin",
		"/lib",
		"/lib64",
	}
)

func validationErr(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrValidation}, args...)...)
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func hasShellMeta(s string) bool {
	return strings.ContainsAny(s, ";\"'`$|&<>{}()\\*?!~\x00\n\r")
}

func hasPathTraversal(p string) bool {
	for _, seg := range strings.Split(strings.ReplaceAll(p, "\\", "/"), "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// ValidateAppID enforces ^[a-z0-9][a-z0-9_-]{2,31}$ (fail-closed).
func ValidateAppID(appID string) error {
	if !reAppID.MatchString(appID) {
		return validationErr("invalid app_id %q: must match ^[a-z0-9][a-z0-9_-]{2,31}$", appID)
	}
	return nil
}

// ValidateReleaseID enforces safe release identifiers without traversal or control bytes.
func ValidateReleaseID(releaseID string) error {
	if releaseID == "" || strings.Contains(releaseID, "..") || !reReleaseID.MatchString(releaseID) {
		return validationErr("invalid release_id %q", releaseID)
	}
	return nil
}

// ShortReleaseID produces a deterministic safe lowercase suffix (<= 12 chars) for container/image names.
func ShortReleaseID(releaseID string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(releaseID) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			if b.Len() >= 12 {
				break
			}
		}
	}
	if b.Len() > 0 {
		return b.String()
	}
	sum := sha256.Sum256([]byte(releaseID))
	return hex.EncodeToString(sum[:6])
}

// ValidateSingleContainerName ensures containerName strictly matches hp_<app_id>_<rel>
// where <rel> is lowercase alphanumeric [a-z0-9]{1,12} (collision-free across all app_ids).
func ValidateSingleContainerName(appID, containerName string) error {
	if err := ValidateAppID(appID); err != nil {
		return err
	}
	if containerName == "" || strings.HasPrefix(containerName, "-") || strings.Contains(containerName, "..") || !reContainerName.MatchString(containerName) {
		return validationErr("invalid container_name %q", containerName)
	}
	prefix := "hp_" + appID + "_"
	if !strings.HasPrefix(containerName, prefix) {
		return validationErr("container_name %q is not scoped to app %q", containerName, appID)
	}
	suffix := strings.TrimPrefix(containerName, prefix)
	if !reSingleRelSuffix.MatchString(suffix) {
		return validationErr("container_name %q has invalid release suffix %q for app %q", containerName, suffix, appID)
	}
	return nil
}

// ValidateContainerName ensures containerName is syntactically scoped to appID:
// either a managed single-container name `hp_<app_id>_[a-z0-9]{1,12}` (collision-free)
// or a Compose v2 container name `hp_<app_id>-<service>-<replica>` (which is additionally
// verified against Docker labels at runtime).
func ValidateContainerName(appID, containerName string) error {
	if err := ValidateAppID(appID); err != nil {
		return err
	}
	if containerName == "" || strings.HasPrefix(containerName, "-") || strings.Contains(containerName, "..") || !reContainerName.MatchString(containerName) {
		return validationErr("invalid container_name %q", containerName)
	}
	if suffix, ok := strings.CutPrefix(containerName, "hp_"+appID+"_"); ok {
		if reSingleRelSuffix.MatchString(suffix) {
			return nil
		}
		return validationErr("container_name %q has invalid release suffix %q for app %q", containerName, suffix, appID)
	}
	if suffix, ok := strings.CutPrefix(containerName, "hp_"+appID+"-"); ok {
		if reComposeContSuffix.MatchString(suffix) {
			return nil
		}
		return validationErr("container_name %q has invalid compose suffix %q for app %q", containerName, suffix, appID)
	}
	return validationErr("container_name %q is not scoped to app %q", containerName, appID)
}

// ValidateImageRef strictly validates an OCI image reference and rejects flag injection,
// whitespace, control characters, shell metacharacters, and path traversal.
func ValidateImageRef(ref string) error {
	if ref == "" || len(ref) > 255 {
		return validationErr("invalid image ref %q: length out of range", ref)
	}
	if strings.HasPrefix(ref, "-") {
		return validationErr("invalid image ref %q: leading dash flag injection forbidden", ref)
	}
	if hasControlChars(ref) || strings.ContainsAny(ref, " \t\n\r") || hasShellMeta(ref) || strings.Contains(ref, "..") {
		return validationErr("invalid image ref %q: contains forbidden characters", ref)
	}
	if !reOCIImageRef.MatchString(ref) {
		return validationErr("invalid OCI image reference %q", ref)
	}
	// Validate explicit registry port if present (1..65535).
	if slashIdx := strings.IndexByte(ref, '/'); slashIdx > 0 {
		first := ref[:slashIdx]
		if colonIdx := strings.LastIndexByte(first, ':'); colonIdx > 0 && (strings.Contains(first, ".") || strings.HasPrefix(first, "localhost:")) {
			portStr := first[colonIdx+1:]
			port, err := strconv.Atoi(portStr)
			if err != nil || port < ContainerPortMin || port > ContainerPortMax {
				return validationErr("invalid registry port in image ref %q", ref)
			}
		}
	}
	return nil
}

// ValidateDomain enforces a strict RFC 1123 FQDN (at least two valid DNS labels, non-numeric TLD).
func ValidateDomain(domain string) error {
	if domain == "" || len(domain) > 253 {
		return validationErr("invalid domain %q: length out of range", domain)
	}
	if strings.HasPrefix(domain, "-") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return validationErr("invalid domain %q: invalid leading or trailing punctuation", domain)
	}
	if hasControlChars(domain) || hasShellMeta(domain) || strings.Contains(domain, "..") || strings.ContainsAny(domain, " \t/\\:") {
		return validationErr("invalid domain %q: contains forbidden characters", domain)
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return validationErr("invalid domain %q: must be an RFC 1123 FQDN with at least two labels", domain)
	}
	for _, label := range labels {
		if !reDNSLabel.MatchString(label) {
			return validationErr("invalid domain %q: invalid RFC 1123 label %q", domain, label)
		}
	}
	if reDigitsOnly.MatchString(labels[len(labels)-1]) {
		return validationErr("invalid domain %q: numeric TLD is forbidden", domain)
	}
	return nil
}

// ValidatePort validates either a container port (1..65535) or a managed localhost host port (10000..60000).
func ValidatePort(port int, isHostPort bool) error {
	if isHostPort {
		if port < HostPortMin || port > HostPortMax {
			return validationErr("invalid host_port %d: must be within %d..%d", port, HostPortMin, HostPortMax)
		}
		return nil
	}
	if port < ContainerPortMin || port > ContainerPortMax {
		return validationErr("invalid container_port %d: must be within %d..%d", port, ContainerPortMin, ContainerPortMax)
	}
	return nil
}

// ValidateResourceLimits strictly validates CPU (0.1..64), Memory (32..65536 MB), and PIDs (16..4096).
func ValidateResourceLimits(limits ResourceLimits) error {
	if math.IsNaN(limits.CPUs) || math.IsInf(limits.CPUs, 0) || limits.CPUs < MinCPUs || limits.CPUs > MaxCPUs {
		return validationErr("invalid cpus %v: must be within %.1f..%.1f", limits.CPUs, MinCPUs, MaxCPUs)
	}
	if limits.MemoryMB < MinMemoryMB || limits.MemoryMB > MaxMemoryMB {
		return validationErr("invalid memory_mb %d: must be within %d..%d", limits.MemoryMB, MinMemoryMB, MaxMemoryMB)
	}
	if limits.PIDsLimit < MinPIDsLimit || limits.PIDsLimit > MaxPIDsLimit {
		return validationErr("invalid pids_limit %d: must be within %d..%d", limits.PIDsLimit, MinPIDsLimit, MaxPIDsLimit)
	}
	return nil
}

// NormalizeResourceLimits fills safe defaults for omitted (zero) fields, then strictly validates.
func NormalizeResourceLimits(limits ResourceLimits) (ResourceLimits, error) {
	out := limits
	if out.CPUs == 0 {
		out.CPUs = DefaultCPUs
	}
	if out.MemoryMB == 0 {
		out.MemoryMB = DefaultMemoryMB
	}
	if out.PIDsLimit == 0 {
		out.PIDsLimit = DefaultPIDsLimit
	}
	if err := ValidateResourceLimits(out); err != nil {
		return ResourceLimits{}, err
	}
	return out, nil
}

// ValidateVolumeMounts enforces fail-closed volume isolation:
// bind mounts MUST stay strictly inside <appsRoot>/docker_<app_id>/volumes/... (with symlink check),
// and named volumes MUST strictly match hp_<app_id>_*. Sensitive host paths and traversal are blocked.
func ValidateVolumeMounts(appID, appsRoot string, mounts []VolumeMount) error {
	if err := ValidateAppID(appID); err != nil {
		return err
	}
	if strings.TrimSpace(appsRoot) == "" {
		appsRoot = DefaultAppsRoot
	}
	cleanRoot := filepath.Clean(appsRoot)
	if !filepath.IsAbs(cleanRoot) || hasPathTraversal(cleanRoot) {
		return validationErr("invalid apps_root %q", appsRoot)
	}
	allowedVolRoot := filepath.Join(cleanRoot, "docker_"+appID, "volumes")
	namedPrefix := "hp_" + appID + "_"

	for i, m := range mounts {
		// Validate container target path.
		if err := validateContainerMountTarget(m.Target); err != nil {
			return validationErr("volumes[%d].target: %v", i, err)
		}
		src := m.Source
		if src == "" {
			return validationErr("volumes[%d].source must not be empty", i)
		}
		if strings.HasPrefix(src, "-") {
			return validationErr("volumes[%d].source %q: leading dash forbidden", i, src)
		}
		if hasControlChars(src) || strings.ContainsAny(src, " \t\n\r:$\\~") || hasShellMeta(src) {
			return validationErr("volumes[%d].source %q contains forbidden characters", i, src)
		}
		if hasPathTraversal(src) {
			return validationErr("volumes[%d].source %q contains path traversal '..'", i, src)
		}

		if strings.HasPrefix(src, "/") {
			cleaned := filepath.Clean(src)
			if err := checkForbiddenHostPath(cleaned); err != nil {
				return validationErr("volumes[%d].source: %v", i, err)
			}
			if !pathWithinRoot(cleaned, allowedVolRoot) {
				return validationErr("volumes[%d].source %q escapes allowed volume root %q", i, src, allowedVolRoot)
			}
			// Fail-closed symlink containment anchored from appsRoot so symlinking
			// docker_<app_id> or docker_<app_id>/volumes to another tenant cannot bypass.
			resolvedAppsRoot, err := resolvePathFailClosed(cleanRoot)
			if err != nil {
				return validationErr("volumes[%d]: cannot resolve apps_root %q: %v", i, cleanRoot, err)
			}
			expectedVolRoot := filepath.Join(resolvedAppsRoot, "docker_"+appID, "volumes")
			resolvedVolRoot, err := resolvePathFailClosed(allowedVolRoot)
			if err != nil {
				return validationErr("volumes[%d]: cannot resolve allowed volume root %q: %v", i, allowedVolRoot, err)
			}
			if resolvedVolRoot != expectedVolRoot {
				return validationErr("volumes[%d]: allowed volume root %q resolves via symlink outside expected tenant path", i, allowedVolRoot)
			}
			resolvedSrc, err := resolvePathFailClosed(cleaned)
			if err != nil {
				return validationErr("volumes[%d].source %q cannot be safely resolved: %v", i, src, err)
			}
			if err := checkForbiddenHostPath(resolvedSrc); err != nil {
				return validationErr("volumes[%d].source %q resolves to forbidden path: %v", i, src, err)
			}
			if !pathWithinRoot(resolvedSrc, expectedVolRoot) {
				return validationErr("volumes[%d].source %q resolves via symlink outside allowed volume root %q", i, src, allowedVolRoot)
			}
		} else {
			if strings.Contains(src, "/") {
				return validationErr("volumes[%d].source %q: relative host paths are forbidden; use %s... or named volume %s*", i, src, allowedVolRoot+"/", namedPrefix)
			}
			if err := validateScopedVolumeName(appID, src); err != nil {
				return validationErr("volumes[%d].source: %v", i, err)
			}
		}
	}
	return nil
}

func validateContainerMountTarget(target string) error {
	if target == "" || !strings.HasPrefix(target, "/") {
		return fmt.Errorf("mount target %q must be an absolute container path", target)
	}
	if hasControlChars(target) || strings.ContainsAny(target, " \t\n\r:\\") || hasShellMeta(target) {
		return fmt.Errorf("mount target %q contains forbidden characters", target)
	}
	if hasPathTraversal(target) {
		return fmt.Errorf("mount target %q contains path traversal '..'", target)
	}
	if filepath.Clean(target) == "/" {
		return fmt.Errorf("mount target %q cannot overwrite container root '/'", target)
	}
	return nil
}

func checkForbiddenHostPath(cleanPath string) error {
	if cleanPath == "/" {
		return fmt.Errorf("host root mount '/' is forbidden")
	}
	for _, prefix := range forbiddenHostMountPrefixes {
		if cleanPath == prefix || strings.HasPrefix(cleanPath, prefix+"/") {
			return fmt.Errorf("host path %q targets forbidden sensitive prefix %q", cleanPath, prefix)
		}
	}
	return nil
}

// ValidateEnvMap validates POSIX env variable keys and rejects NUL/newlines/control chars.
func ValidateEnvMap(env map[string]string) error {
	if len(env) > maxEnvEntries {
		return validationErr("too many env entries: %d exceeds max %d", len(env), maxEnvEntries)
	}
	for k, v := range env {
		if !reEnvKey.MatchString(k) {
			return validationErr("invalid env key %q: must match ^[A-Za-z_][A-Za-z0-9_]*$", k)
		}
		if strings.ContainsAny(k, "\x00\n\r") {
			return validationErr("invalid env key %q: contains forbidden control character", k)
		}
		if len(v) > maxEnvValueBytes {
			return validationErr("env value for %q exceeds max length %d", k, maxEnvValueBytes)
		}
		if strings.ContainsAny(v, "\x00\n\r") {
			return validationErr("invalid env value for key %q: contains NUL or newline", k)
		}
	}
	return nil
}

// ValidateExecArgs enforces a strict non-empty argv array for docker exec / container command.
func ValidateExecArgs(args []string) error {
	if len(args) == 0 {
		return validationErr("exec command argv must not be empty")
	}
	if len(args) > maxExecArgs {
		return validationErr("exec command argv length %d exceeds max %d", len(args), maxExecArgs)
	}
	if args[0] == "" || strings.HasPrefix(args[0], "-") || hasControlChars(args[0]) || strings.ContainsAny(args[0], " \t\n\r") {
		return validationErr("invalid exec binary %q", args[0])
	}
	total := 0
	for i, arg := range args {
		if strings.ContainsRune(arg, '\x00') {
			return validationErr("exec arg[%d] contains forbidden NUL byte", i)
		}
		total += len(arg)
		if total > maxExecTotalBytes {
			return validationErr("exec command total byte length exceeds max %d", maxExecTotalBytes)
		}
	}
	return nil
}

// ValidateGitURL strictly permits only https:// or git@<host>:<repo> URLs and blocks
// file://, ext::, leading-dash flag injection (--upload-pack), traversal, and shell metachars.
func ValidateGitURL(raw string) error {
	if raw == "" || len(raw) > 1024 {
		return validationErr("invalid git_url %q: length out of range", raw)
	}
	if strings.HasPrefix(raw, "-") {
		return validationErr("invalid git_url %q: leading dash flag injection forbidden", raw)
	}
	if hasControlChars(raw) || strings.ContainsAny(raw, " \t\n\r") || hasShellMeta(raw) || strings.Contains(raw, "..") {
		return validationErr("invalid git_url %q: contains forbidden characters", raw)
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "file://") || strings.HasPrefix(lower, "ext::") || strings.HasPrefix(lower, "fd::") {
		return validationErr("invalid git_url %q: forbidden git transport protocol", raw)
	}

	if strings.HasPrefix(raw, "git@") {
		rest := strings.TrimPrefix(raw, "git@")
		parts := strings.SplitN(rest, ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return validationErr("invalid git@ URL %q", raw)
		}
		if err := ValidateDomain(parts[0]); err != nil {
			return validationErr("invalid git@ host in %q: %v", raw, err)
		}
		if !reGitSSHRepoPath.MatchString(parts[1]) || strings.HasPrefix(parts[1], "/") || strings.HasPrefix(parts[1], "-") {
			return validationErr("invalid git@ repository path in %q", raw)
		}
		return nil
	}

	u, err := url.Parse(raw)
	if err != nil {
		return validationErr("invalid git_url %q: %v", raw, err)
	}
	if u.Scheme != "https" {
		return validationErr("invalid git_url %q: only https:// or git@ URLs are permitted", raw)
	}
	host := u.Hostname()
	if host == "" {
		return validationErr("invalid git_url %q: missing host", raw)
	}
	if err := ValidateDomain(host); err != nil {
		return validationErr("invalid git_url host %q: %v", host, err)
	}
	if p := u.Port(); p != "" {
		pn, perr := strconv.Atoi(p)
		if perr != nil || pn < ContainerPortMin || pn > ContainerPortMax {
			return validationErr("invalid git_url port %q", p)
		}
	}
	if u.Path == "" || u.Path == "/" {
		return validationErr("invalid git_url %q: missing repository path", raw)
	}
	if strings.Contains(u.RawPath, "..") || strings.Contains(u.Path, "..") {
		return validationErr("invalid git_url %q: path traversal forbidden", raw)
	}
	return nil
}

// ValidateGitRef validates an optional Git branch/tag/ref without flag injection or traversal.
func ValidateGitRef(ref string) error {
	if ref == "" {
		return nil
	}
	if strings.HasPrefix(ref, "-") || strings.Contains(ref, "..") || !reGitRef.MatchString(ref) {
		return validationErr("invalid git_ref %q", ref)
	}
	return nil
}

// ValidateRelativeBuildPath validates a relative Dockerfile path or build context directory.
func ValidateRelativeBuildPath(p, field string) error {
	if p == "" || p == "." {
		return nil
	}
	if strings.HasPrefix(p, "-") || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") {
		return validationErr("invalid %s %q: must be a safe relative path", field, p)
	}
	if hasControlChars(p) || strings.ContainsAny(p, " \t\n\r\\") || hasShellMeta(p) || hasPathTraversal(p) {
		return validationErr("invalid %s %q: contains forbidden characters or traversal", field, p)
	}
	cleaned := filepath.Clean(p)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || filepath.IsAbs(cleaned) {
		return validationErr("invalid %s %q: escapes build context", field, p)
	}
	return nil
}

// ValidateHealthPath validates an optional HTTP readiness probe path.
func ValidateHealthPath(p string) error {
	if p == "" {
		return nil
	}
	if hasControlChars(p) || strings.ContainsAny(p, " \t\n\r\\") || strings.Contains(p, "..") || !reHealthPath.MatchString(p) {
		return validationErr("invalid health_path %q", p)
	}
	return nil
}

// ValidateLoopbackProbeURL restricts optional probe_url overrides strictly to loopback HTTP targets.
func ValidateLoopbackProbeURL(raw string) error {
	if raw == "" {
		return nil
	}
	if hasControlChars(raw) || strings.ContainsAny(raw, " \t\n\r") {
		return validationErr("invalid probe_url %q", raw)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return validationErr("invalid probe_url %q: must be http(s) loopback URL", raw)
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return validationErr("invalid probe_url %q: non-loopback target forbidden", raw)
	}
	if p := u.Port(); p != "" {
		pn, perr := strconv.Atoi(p)
		if perr != nil || pn < ContainerPortMin || pn > ContainerPortMax {
			return validationErr("invalid probe_url port %q", p)
		}
	}
	return nil
}

// ValidateRegistryAuth validates private OCI registry authentication credentials.
func ValidateRegistryAuth(auth *RegistryAuth) error {
	if auth == nil {
		return nil
	}
	server := strings.TrimSpace(auth.Server)
	if server == "" {
		return validationErr("registry_auth.server is required")
	}
	if strings.HasPrefix(server, "-") || hasControlChars(server) || hasShellMeta(server) || strings.ContainsAny(server, " \t\n\r/") {
		return validationErr("invalid registry_auth.server %q", auth.Server)
	}
	// Accept host or host:port.
	host := server
	if h, p, err := net.SplitHostPort(server); err == nil {
		pn, perr := strconv.Atoi(p)
		if perr != nil || pn < ContainerPortMin || pn > ContainerPortMax {
			return validationErr("invalid registry_auth.server port in %q", auth.Server)
		}
		host = h
	}
	if host != "localhost" && net.ParseIP(host) == nil {
		if err := ValidateDomain(host); err != nil {
			return validationErr("invalid registry_auth.server %q: %v", auth.Server, err)
		}
	}
	if strings.ContainsAny(auth.Username, "\x00\n\r") {
		return validationErr("registry_auth.username contains forbidden control character")
	}
	if strings.ContainsAny(auth.Password, "\x00\n\r") {
		return validationErr("registry_auth.password contains forbidden control character")
	}
	if auth.Username == "" && auth.Password == "" {
		return validationErr("registry_auth must provide username or password")
	}
	return nil
}

// ValidateComposeYAML enforces fail-closed container security guardrails on Compose YAML.
// It rejects inline flow mappings ('{'/'}'), YAML anchors/aliases/merge keys ('&'/'*'/'<<'/'!!'),
// backslash escapes, privileged != false, host network/pid/ipc/uts/userns/cgroup namespaces,
// dangerous cap_add entries, host devices, unconfined/disabled security_opt profiles,
// '$' host mount expansions, sensitive/absolute host mounts, and path traversal.
func ValidateComposeYAML(yamlContent string) ComposeValidationResult {
	if len(yamlContent) == 0 || strings.TrimSpace(yamlContent) == "" {
		return ComposeValidationResult{
			Valid:      false,
			Violations: []string{"compose_yaml must not be empty"},
			Message:    "Compose YAML validation failed: content is empty.",
		}
	}
	if len(yamlContent) > maxComposeYAMLBytes {
		return ComposeValidationResult{
			Valid:      false,
			Violations: []string{fmt.Sprintf("compose_yaml exceeds maximum size of %d bytes", maxComposeYAMLBytes)},
			Message:    "Compose YAML validation failed: document too large.",
		}
	}
	for i := 0; i < len(yamlContent); i++ {
		ch := yamlContent[i]
		if ch == '\x00' {
			return ComposeValidationResult{
				Valid:      false,
				Violations: []string{"compose_yaml contains null byte"},
				Message:    "Compose YAML validation failed: null byte detected.",
			}
		}
		if (ch < 0x20 && ch != '\n' && ch != '\r' && ch != '\t') || ch == 0x7f {
			return ComposeValidationResult{
				Valid:      false,
				Violations: []string{"compose_yaml contains forbidden control character"},
				Message:    "Compose YAML validation failed: control character detected.",
			}
		}
	}

	var violations []string
	servicesSet := make(map[string]struct{})

	lines := strings.Split(strings.ReplaceAll(yamlContent, "\r\n", "\n"), "\n")
	inServices := false
	servicesIndent := -1
	serviceIndent := -1
	activeListKey := ""
	activeListIndent := -1

	for idx, rawLine := range lines {
		lineNo := idx + 1
		stripped := stripYAMLComment(rawLine)
		if strings.TrimSpace(stripped) == "" {
			continue
		}
		if strings.ContainsRune(stripped, '\t') {
			violations = append(violations, fmt.Sprintf("line %d: tab indentation is not allowed in compose YAML", lineNo))
			continue
		}
		if strings.ContainsRune(stripped, '\\') {
			violations = append(violations, fmt.Sprintf("line %d: backslash escapes are forbidden in compose YAML", lineNo))
			continue
		}
		if strings.ContainsAny(stripped, "{}") {
			violations = append(violations, fmt.Sprintf("line %d: inline YAML flow mappings and brace expressions ('{' or '}') are forbidden", lineNo))
			continue
		}
		if hasForbiddenYAMLDirective(stripped) {
			violations = append(violations, fmt.Sprintf("line %d: YAML anchors, aliases, or explicit type tags are forbidden", lineNo))
			continue
		}

		indent := countLeadingSpaces(stripped)
		trimmed := strings.TrimSpace(stripped)

		if indent <= activeListIndent && !strings.HasPrefix(trimmed, "-") {
			activeListKey = ""
			activeListIndent = -1
		}

		if indent == 0 {
			inServices = false
			servicesIndent = -1
			serviceIndent = -1
			if k, v, ok := splitYAMLKeyValue(trimmed); ok {
				topKey := strings.ToLower(unquoteYAML(k))
				if reason, forbidden := forbiddenComposeKeys[topKey]; forbidden {
					violations = append(violations, fmt.Sprintf("line %d: %s", lineNo, reason))
					continue
				}
				if topKey == "services" {
					if strings.TrimSpace(v) != "" {
						violations = append(violations, fmt.Sprintf("line %d: services section must use block mapping syntax", lineNo))
						continue
					}
					inServices = true
					servicesIndent = 0
					continue
				}
			}
		} else if inServices && indent > servicesIndent {
			if serviceIndent == -1 && !strings.HasPrefix(trimmed, "-") {
				serviceIndent = indent
			}
			if indent == serviceIndent && !strings.HasPrefix(trimmed, "-") {
				if k, v, ok := splitYAMLKeyValue(trimmed); ok {
					svcName := unquoteYAML(k)
					if svcName == "<<" {
						violations = append(violations, fmt.Sprintf("line %d: YAML merge key '<<' is forbidden", lineNo))
						continue
					}
					if !reServiceName.MatchString(svcName) {
						violations = append(violations, fmt.Sprintf("line %d: invalid service name %q", lineNo, svcName))
					} else {
						servicesSet[svcName] = struct{}{}
					}
					if strings.TrimSpace(v) != "" {
						violations = append(violations, fmt.Sprintf("line %d: service %q must declare properties as an indented block mapping", lineNo, svcName))
					}
				}
				activeListKey = ""
				activeListIndent = -1
				continue
			}
		}

		if strings.HasPrefix(trimmed, "-") {
			item := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			itemVal := unquoteYAML(item)
			switch activeListKey {
			case "volumes":
				if err := validateComposeVolumeSpec(itemVal); err != nil {
					violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
				}
			case "ports":
				if err := validateComposePortSpec(itemVal); err != nil {
					violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
				}
			case "cap_add":
				if err := validateComposeCapability(itemVal); err != nil {
					violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
				}
			case "security_opt":
				if err := validateComposeSecurityOpt(itemVal); err != nil {
					violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
				}
			case "devices":
				violations = append(violations, fmt.Sprintf("line %d: host device passthrough %q is forbidden", lineNo, itemVal))
			}
			if k, v, ok := splitYAMLKeyValue(item); ok {
				checkComposeKeyValue(lineNo, strings.ToLower(unquoteYAML(k)), unquoteYAML(v), &violations)
			}
			continue
		}

		key, val, ok := splitYAMLKeyValue(trimmed)
		if !ok {
			if activeListKey != "" {
				violations = append(violations, fmt.Sprintf("line %d: unexpected multiline continuation under %q is forbidden", lineNo, activeListKey))
			}
			continue
		}
		lowerKey := strings.ToLower(unquoteYAML(key))
		cleanVal := unquoteYAML(val)

		if lowerKey == "<<" {
			violations = append(violations, fmt.Sprintf("line %d: YAML merge key '<<' is forbidden", lineNo))
			continue
		}
		if reason, forbidden := forbiddenComposeKeys[lowerKey]; forbidden {
			violations = append(violations, fmt.Sprintf("line %d: %s", lineNo, reason))
			continue
		}

		switch lowerKey {
		case "volumes", "ports", "cap_add", "security_opt", "devices":
			activeListKey = lowerKey
			activeListIndent = indent
			if lowerKey == "devices" && cleanVal != "" && cleanVal != "[]" {
				violations = append(violations, fmt.Sprintf("line %d: host device passthrough is forbidden", lineNo))
			}
			if cleanVal == "" {
				continue
			}
			if strings.HasPrefix(cleanVal, "[") && strings.HasSuffix(cleanVal, "]") {
				for _, elem := range splitYAMLFlowList(cleanVal) {
					switch lowerKey {
					case "volumes":
						if err := validateComposeVolumeSpec(elem); err != nil {
							violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
						}
					case "ports":
						if err := validateComposePortSpec(elem); err != nil {
							violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
						}
					case "cap_add":
						if err := validateComposeCapability(elem); err != nil {
							violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
						}
					case "security_opt":
						if err := validateComposeSecurityOpt(elem); err != nil {
							violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
						}
					case "devices":
						if elem != "" {
							violations = append(violations, fmt.Sprintf("line %d: host device passthrough %q is forbidden", lineNo, elem))
						}
					}
				}
			} else {
				switch lowerKey {
				case "volumes":
					if err := validateComposeVolumeSpec(cleanVal); err != nil {
						violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
					} else {
						violations = append(violations, fmt.Sprintf("line %d: volumes must be declared as a YAML list", lineNo))
					}
				case "ports":
					if err := validateComposePortSpec(cleanVal); err != nil {
						violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
					} else {
						violations = append(violations, fmt.Sprintf("line %d: ports must be declared as a YAML list", lineNo))
					}
				case "cap_add":
					if err := validateComposeCapability(cleanVal); err != nil {
						violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
					} else {
						violations = append(violations, fmt.Sprintf("line %d: cap_add must be declared as a YAML list", lineNo))
					}
				case "security_opt":
					if err := validateComposeSecurityOpt(cleanVal); err != nil {
						violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
					} else {
						violations = append(violations, fmt.Sprintf("line %d: security_opt must be declared as a YAML list", lineNo))
					}
				}
			}
		default:
			checkComposeKeyValue(lineNo, lowerKey, cleanVal, &violations)
		}
	}

	services := make([]string, 0, len(servicesSet))
	for svc := range servicesSet {
		services = append(services, svc)
	}
	sort.Strings(services)

	if len(services) == 0 {
		violations = append(violations, "compose_yaml must declare at least one service under services:")
	}

	if len(violations) > 0 {
		return ComposeValidationResult{
			Valid:      false,
			Services:   services,
			Violations: violations,
			Message:    fmt.Sprintf("Compose YAML rejected with %d security/validation violation(s).", len(violations)),
		}
	}
	return ComposeValidationResult{
		Valid:    true,
		Services: services,
		Message:  fmt.Sprintf("Validated %d service(s): %s.", len(services), strings.Join(services, ", ")),
	}
}

func isEmptyOrBlockScalar(val string) bool {
	v := strings.TrimSpace(val)
	return v == "" || strings.HasPrefix(v, "|") || strings.HasPrefix(v, ">")
}

func checkComposeKeyValue(lineNo int, lowerKey, cleanVal string, violations *[]string) {
	if reason, forbidden := forbiddenComposeKeys[lowerKey]; forbidden {
		*violations = append(*violations, fmt.Sprintf("line %d: %s", lineNo, reason))
		return
	}
	lowerVal := strings.ToLower(strings.TrimSpace(cleanVal))
	switch lowerKey {
	case "privileged":
		if lowerVal != "false" {
			*violations = append(*violations, fmt.Sprintf("line %d: privileged containers are strictly forbidden (value %q)", lineNo, cleanVal))
		}
	case "network_mode":
		if isEmptyOrBlockScalar(cleanVal) {
			*violations = append(*violations, fmt.Sprintf("line %d: multiline or empty network_mode is forbidden", lineNo))
			return
		}
		if lowerVal == "host" || strings.HasPrefix(lowerVal, "container:") {
			*violations = append(*violations, fmt.Sprintf("line %d: network_mode %q is forbidden", lineNo, cleanVal))
			return
		}
		if lowerVal != "bridge" && lowerVal != "none" && !isValidComposeServiceRef(lowerVal) {
			*violations = append(*violations, fmt.Sprintf("line %d: unsupported network_mode %q (allowed: bridge, none, service:<name>)", lineNo, cleanVal))
		}
	case "pid":
		if isEmptyOrBlockScalar(cleanVal) || lowerVal != "private" {
			*violations = append(*violations, fmt.Sprintf("line %d: pid namespace mode %q is forbidden", lineNo, cleanVal))
		}
	case "ipc":
		if isEmptyOrBlockScalar(cleanVal) || lowerVal != "private" {
			*violations = append(*violations, fmt.Sprintf("line %d: ipc namespace mode %q is forbidden", lineNo, cleanVal))
		}
	case "uts":
		if isEmptyOrBlockScalar(cleanVal) || lowerVal != "private" {
			*violations = append(*violations, fmt.Sprintf("line %d: uts namespace mode %q is forbidden", lineNo, cleanVal))
		}
	case "userns_mode":
		if isEmptyOrBlockScalar(cleanVal) || lowerVal == "host" {
			*violations = append(*violations, fmt.Sprintf("line %d: userns_mode %q is forbidden", lineNo, cleanVal))
		}
	case "cgroup":
		if isEmptyOrBlockScalar(cleanVal) || lowerVal != "private" {
			*violations = append(*violations, fmt.Sprintf("line %d: cgroup namespace mode %q is forbidden", lineNo, cleanVal))
		}
	case "source":
		if isEmptyOrBlockScalar(cleanVal) {
			*violations = append(*violations, fmt.Sprintf("line %d: multiline or empty volume source is forbidden", lineNo))
			return
		}
		if err := validateComposeVolumeHostSource(cleanVal); err != nil {
			*violations = append(*violations, fmt.Sprintf("line %d: %v", lineNo, err))
		}
	case "image":
		if strings.HasPrefix(strings.TrimSpace(cleanVal), "-") {
			*violations = append(*violations, fmt.Sprintf("line %d: image %q must not start with '-'", lineNo, cleanVal))
		}
	}
}

func isValidComposeServiceRef(lowerVal string) bool {
	svc, ok := strings.CutPrefix(lowerVal, "service:")
	return ok && reServiceName.MatchString(svc)
}

func validateComposeCapability(raw string) error {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	if upper == "" {
		return fmt.Errorf("empty capability entry in cap_add is forbidden")
	}
	normalized := strings.TrimPrefix(upper, "CAP_")
	if _, ok := allowedComposeCapabilities[normalized]; !ok {
		return fmt.Errorf("capability %q in cap_add is not in the strict allowlist (only NET_BIND_SERVICE is allowed)", upper)
	}
	return nil
}

func validateComposeSecurityOpt(raw string) error {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch lower {
	case "no-new-privileges", "no-new-privileges:true", "no-new-privileges=true":
		return nil
	default:
		return fmt.Errorf("security_opt %q is not in the strict allowlist (only no-new-privileges:true is allowed)", raw)
	}
}

func validateComposePortSpec(spec string) error {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return fmt.Errorf("empty or multiline port entry is forbidden")
	}
	if strings.ContainsAny(trimmed, "{}$ \t") {
		return fmt.Errorf("port mapping %q contains forbidden characters or variable expansion", spec)
	}
	parts := strings.Split(trimmed, ":")
	if len(parts) != 3 {
		return fmt.Errorf("port mapping %q must strictly use format 127.0.0.1:<10000..60000>:<1..65535>[/tcp|/udp]", spec)
	}
	if parts[0] != "127.0.0.1" {
		return fmt.Errorf("port mapping %q must bind strictly to 127.0.0.1 (got %q)", spec, parts[0])
	}
	hostPort, err := strconv.Atoi(parts[1])
	if err != nil || strconv.Itoa(hostPort) != parts[1] || hostPort < HostPortMin || hostPort > HostPortMax {
		return fmt.Errorf("port mapping %q has invalid host port %q (must be %d..%d)", spec, parts[1], HostPortMin, HostPortMax)
	}
	cportPart := parts[2]
	if idx := strings.IndexByte(cportPart, '/'); idx >= 0 {
		proto := strings.ToLower(cportPart[idx+1:])
		if proto != "tcp" && proto != "udp" {
			return fmt.Errorf("port mapping %q has invalid protocol %q (allowed: tcp, udp)", spec, proto)
		}
		cportPart = cportPart[:idx]
	}
	cport, err := strconv.Atoi(cportPart)
	if err != nil || strconv.Itoa(cport) != cportPart || cport < ContainerPortMin || cport > ContainerPortMax {
		return fmt.Errorf("port mapping %q has invalid container port %q (must be %d..%d)", spec, parts[2], ContainerPortMin, ContainerPortMax)
	}
	return nil
}

func validateComposeVolumeSpec(spec string) error {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return fmt.Errorf("empty or multiline volume entry is forbidden")
	}
	if k, _, ok := splitYAMLKeyValue(trimmed); ok {
		lk := strings.ToLower(unquoteYAML(k))
		if lk == "type" || lk == "source" || lk == "target" || lk == "read_only" || lk == "bind" || lk == "volume" {
			return nil
		}
	}
	if strings.ContainsAny(trimmed, "{}$") {
		return fmt.Errorf("volume specification %q contains forbidden variable expansion or flow syntax", spec)
	}
	parts := strings.Split(trimmed, ":")
	if len(parts) < 2 {
		return nil
	}
	return validateComposeVolumeHostSource(parts[0])
}

func validateComposeVolumeHostSource(hostSrc string) error {
	src := strings.TrimSpace(hostSrc)
	if src == "" {
		return nil
	}
	if strings.ContainsRune(src, '\\') {
		return fmt.Errorf("volume source %q contains forbidden backslash", src)
	}
	if strings.ContainsRune(src, '$') {
		return fmt.Errorf("volume source %q must not contain environment variable expansion '$'", src)
	}
	if hasPathTraversal(src) {
		return fmt.Errorf("volume source %q contains path traversal '..'", src)
	}
	if strings.HasPrefix(src, "/") {
		cleaned := filepath.Clean(src)
		if err := checkForbiddenHostPath(cleaned); err != nil {
			return fmt.Errorf("volume source %q: %v", src, err)
		}
		return fmt.Errorf("absolute host volume mount %q is forbidden; use relative workspace paths or named volumes", src)
	}
	if strings.HasPrefix(src, "~") {
		return fmt.Errorf("home-relative volume mount %q is forbidden", src)
	}
	return nil
}

func hasForbiddenYAMLDirective(line string) bool {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch ch {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '&', '*':
			if !inSingle && !inDouble {
				if i == 0 || line[i-1] == ' ' || line[i-1] == ':' || line[i-1] == '-' || line[i-1] == '[' || line[i-1] == ',' {
					return true
				}
			}
		case '!':
			if !inSingle && !inDouble && i+1 < len(line) && line[i+1] == '!' {
				return true
			}
		}
	}
	return false
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle && (i == 0 || line[i-1] != '\\') {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				if i == 0 || line[i-1] == ' ' {
					return line[:i]
				}
			}
		}
	}
	return line
}

func countLeadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func splitYAMLKeyValue(line string) (string, string, bool) {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle && (i == 0 || line[i-1] != '\\') {
				inDouble = !inDouble
			}
		case ':':
			if !inSingle && !inDouble {
				if i+1 == len(line) || line[i+1] == ' ' {
					return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:]), true
				}
			}
		}
	}
	return "", "", false
}

func unquoteYAML(val string) string {
	v := strings.TrimSpace(val)
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

func splitYAMLFlowList(raw string) []string {
	inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(raw), "["), "]"))
	if inner == "" {
		return nil
	}
	parts := strings.Split(inner, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if item := unquoteYAML(p); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func pathWithinRoot(cleanPath, cleanRoot string) bool {
	if cleanPath == cleanRoot {
		return true
	}
	return strings.HasPrefix(cleanPath, cleanRoot+"/")
}

func resolvePathFailClosed(cleanPath string) (string, error) {
	cur := cleanPath
	var tail []string
	for {
		_, err := os.Lstat(cur)
		if err == nil {
			resolved, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				return "", evalErr
			}
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", err
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}
