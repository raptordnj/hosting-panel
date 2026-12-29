package php

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/common"
)

const (
	fpmHeadroomMB      int64 = 64
	defaultPerWorkerMB int64 = 48
	minMaxChildren     int   = 2
	maxMaxChildren     int   = 4096
	defaultMaxRequests int   = 500
	defaultSocketMode        = "0660"
	defaultSocketDir         = "/run/php-fpm"
)

var (
	shortIDTokenRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,27}$`)
	posixNameRe     = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	socketModeRe    = regexp.MustCompile(`^0[0-7]{2}0$`)
	extensionNameRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`)
	iniKeyRe        = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$`)
	pkgNameRe       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,127}$`)

	reservedIsolationINIKeys = map[string]struct{}{
		"open_basedir":      {},
		"upload_tmp_dir":    {},
		"session.save_path": {},
		"error_log":         {},
	}
)

// FPMPoolSpec describes a dedicated, isolated per-application PHP-FPM pool
// configuration rendered into deterministic PHP-FPM INI format.
type FPMPoolSpec struct {
	ShortID           string
	PHPVersion        string
	User              string
	Group             string
	ListenSocket      string
	ListenOwner       string
	ListenGroup       string
	ListenMode        string
	MemoryMaxMB       int64
	PerWorkerMB       int64
	MaxChildren       int
	StartServers      int
	MinSpareServers   int
	MaxSpareServers   int
	MaxRequests       int
	OpenBasedir       []string
	UploadTmpDir      string
	SessionSavePath   string
	ErrorLogPath      string
	SlowLogPath       string
	SlowLogTimeoutSec int
	Extensions        []string
	INIAdminValues    map[string]string
	INIAdminFlags     map[string]string
}

// CalculateMaxChildren derives pm.max_children from the cgroup MemoryMax limit
// by reserving 64 MiB headroom and dividing by perWorkerMB (defaulting to 48 MiB),
// enforcing a minimum of 2 workers.
func CalculateMaxChildren(memoryMaxMB, perWorkerMB int64) int {
	if perWorkerMB <= 0 {
		perWorkerMB = defaultPerWorkerMB
	}
	usable := memoryMaxMB - fpmHeadroomMB
	if usable <= 0 {
		return minMaxChildren
	}
	workers := int(usable / perWorkerMB)
	if workers < minMaxChildren {
		return minMaxChildren
	}
	return workers
}

// NginxSocketGroup returns the Linux group name under which Nginx connects to
// 0660 per-app PHP-FPM Unix sockets ("www-data" on Ubuntu/Debian, "nginx" on Rocky 9).
func NginxSocketGroup(osInfo runtimes.OSReleaseInfo) string {
	switch strings.ToLower(strings.TrimSpace(osInfo.ID)) {
	case "rocky", "rhel", "almalinux", "centos", "fedora":
		return "nginx"
	default:
		return "www-data"
	}
}

// NormalizePHPMinor extracts the MAJOR.MINOR string (e.g. "8.3" from "8.3.20").
func NormalizePHPMinor(version string) string {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if idx := strings.IndexByte(v, '-'); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) >= 2 {
		return parts[0] + "." + parts[1]
	}
	return v
}

// PoolName returns the canonical per-application PHP-FPM pool/user name
// `app_<short_id>` after strict validation.
func PoolName(shortID string) (string, error) {
	if err := validateShortID(shortID); err != nil {
		return "", err
	}
	if strings.HasPrefix(shortID, "app_") {
		return shortID, nil
	}
	return "app_" + shortID, nil
}

// DefaultFPMSocketPath returns the canonical per-version, per-app Unix socket path.
func DefaultFPMSocketPath(phpVersion, shortID string) (string, error) {
	if err := common.ValidateSafeVersion(phpVersion); err != nil {
		return "", err
	}
	poolName, err := PoolName(shortID)
	if err != nil {
		return "", err
	}
	minor := NormalizePHPMinor(phpVersion)
	return fmt.Sprintf("%s/php%s-%s.sock", defaultSocketDir, minor, poolName), nil
}

// PoolConfigPath returns the distro-appropriate PHP-FPM pool drop-in config path.
func PoolConfigPath(osInfo runtimes.OSReleaseInfo, phpVersion, shortID string) (string, error) {
	if err := common.ValidateSafeVersion(phpVersion); err != nil {
		return "", err
	}
	poolName, err := PoolName(shortID)
	if err != nil {
		return "", err
	}
	minor := NormalizePHPMinor(phpVersion)
	if isRockyFamily(osInfo) {
		nodot := strings.ReplaceAll(minor, ".", "")
		return fmt.Sprintf("/etc/opt/remi/php%s/php-fpm.d/%s.conf", nodot, poolName), nil
	}
	return fmt.Sprintf("/etc/php/%s/fpm/pool.d/%s.conf", minor, poolName), nil
}

// BuildFPMPoolSpec constructs a validated FPMPoolSpec from an AppContext and
// target node OSReleaseInfo, applying isolated paths and cgroup-derived tuning.
func BuildFPMPoolSpec(app runtimes.AppContext, osInfo runtimes.OSReleaseInfo) (FPMPoolSpec, error) {
	shortID := strings.TrimSpace(app.Spec.ShortID)
	if shortID == "" {
		shortID = deriveShortID(app.Spec.AppID)
	}
	poolName, err := PoolName(shortID)
	if err != nil {
		return FPMPoolSpec{}, err
	}

	phpVer := app.Spec.RuntimeVersion
	if phpVer == "" {
		phpVer = recommendedVersion
	}
	if err := common.ValidateSafeVersion(phpVer); err != nil {
		return FPMPoolSpec{}, err
	}
	minor := NormalizePHPMinor(phpVer)

	appDir := app.AppDir
	if appDir == "" {
		appDir = filepath.Join("/srv/apps", poolName)
	}
	if err := validateFPMPath("app_dir", appDir); err != nil {
		return FPMPoolSpec{}, err
	}

	sharedDir := app.SharedDir
	if sharedDir == "" {
		sharedDir = filepath.Join(appDir, "shared")
	}
	if err := validateFPMPath("shared_dir", sharedDir); err != nil {
		return FPMPoolSpec{}, err
	}

	logsDir := app.LogsDir
	if logsDir == "" {
		logsDir = filepath.Join(appDir, "logs")
	}
	if err := validateFPMPath("logs_dir", logsDir); err != nil {
		return FPMPoolSpec{}, err
	}

	uploadTmpDir := app.Spec.Options["upload_tmp_dir"]
	if uploadTmpDir == "" {
		uploadTmpDir = filepath.Join(sharedDir, "tmp", "uploads")
	}
	if err := validateFPMPath("upload_tmp_dir", uploadTmpDir); err != nil {
		return FPMPoolSpec{}, err
	}

	sessionSavePath := app.Spec.Options["session_save_path"]
	if sessionSavePath == "" {
		sessionSavePath = filepath.Join(sharedDir, "tmp", "sessions")
	}
	if err := validateFPMPath("session_save_path", sessionSavePath); err != nil {
		return FPMPoolSpec{}, err
	}

	openBasedir := []string{
		filepath.Join(appDir, "current"),
		sharedDir,
		uploadTmpDir,
		sessionSavePath,
	}
	if extraOBD := app.Spec.Options["open_basedir"]; extraOBD != "" {
		parsed, err := ParseOpenBasedirOption(extraOBD)
		if err != nil {
			return FPMPoolSpec{}, err
		}
		openBasedir = append(openBasedir, parsed...)
	}

	extensions, err := ParseExtensionsOption(app.Spec.Options["extensions"])
	if err != nil {
		return FPMPoolSpec{}, err
	}

	perWorkerMB, err := common.ParseOptionalInt(app.Spec.Options, "fpm_per_worker_mb", int(defaultPerWorkerMB), 16, 2048)
	if err != nil {
		return FPMPoolSpec{}, err
	}
	explicitMaxChildren, err := common.ParseOptionalInt(app.Spec.Options, "fpm_max_children", 0, 0, maxMaxChildren)
	if err != nil {
		return FPMPoolSpec{}, err
	}
	maxRequests, err := common.ParseOptionalInt(app.Spec.Options, "fpm_max_requests", defaultMaxRequests, 0, 100000)
	if err != nil {
		return FPMPoolSpec{}, err
	}

	user := strings.TrimSpace(app.Username)
	if user == "" {
		user = poolName
	}
	group := strings.TrimSpace(app.GroupName)
	if group == "" {
		group = poolName
	}

	sockPath, err := DefaultFPMSocketPath(minor, shortID)
	if err != nil {
		return FPMPoolSpec{}, err
	}

	return FPMPoolSpec{
		ShortID:         shortID,
		PHPVersion:      minor,
		User:            user,
		Group:           group,
		ListenSocket:    sockPath,
		ListenOwner:     user,
		ListenGroup:     NginxSocketGroup(osInfo),
		ListenMode:      defaultSocketMode,
		MemoryMaxMB:     app.Spec.MemoryMaxMB,
		PerWorkerMB:     int64(perWorkerMB),
		MaxChildren:     explicitMaxChildren,
		MaxRequests:     maxRequests,
		OpenBasedir:     openBasedir,
		UploadTmpDir:    uploadTmpDir,
		SessionSavePath: sessionSavePath,
		ErrorLogPath:    filepath.Join(logsDir, "php-fpm.log"),
		Extensions:      extensions,
	}, nil
}

// RenderFPMPool validates every field of spec fail-closed against INI/shell/path
// injection and renders a deterministic PHP-FPM pool INI configuration.
func RenderFPMPool(spec FPMPoolSpec) (string, error) {
	poolName, err := PoolName(spec.ShortID)
	if err != nil {
		return "", err
	}

	phpVer := spec.PHPVersion
	if phpVer == "" {
		return "", fmt.Errorf("%w: php_version is required", runtimes.ErrInvalidInput)
	}
	if err := common.ValidateSafeVersion(phpVer); err != nil {
		return "", err
	}
	phpMinor := NormalizePHPMinor(phpVer)

	user := spec.User
	if user == "" {
		user = poolName
	}
	if err := validatePOSIXName("user", user); err != nil {
		return "", err
	}

	group := spec.Group
	if group == "" {
		group = poolName
	}
	if err := validatePOSIXName("group", group); err != nil {
		return "", err
	}

	listenOwner := spec.ListenOwner
	if listenOwner == "" {
		listenOwner = user
	}
	if err := validatePOSIXName("listen.owner", listenOwner); err != nil {
		return "", err
	}

	listenGroup := spec.ListenGroup
	if listenGroup == "" {
		listenGroup = "www-data"
	}
	if err := validatePOSIXName("listen.group", listenGroup); err != nil {
		return "", err
	}

	listenMode := spec.ListenMode
	if listenMode == "" {
		listenMode = defaultSocketMode
	}
	if err := validateSocketMode(listenMode); err != nil {
		return "", err
	}

	listenSocket := spec.ListenSocket
	if listenSocket == "" {
		listenSocket, err = DefaultFPMSocketPath(phpMinor, spec.ShortID)
		if err != nil {
			return "", err
		}
	}
	if err := validateFPMPath("listen", listenSocket); err != nil {
		return "", err
	}

	if spec.MaxChildren < 0 || spec.MaxChildren > maxMaxChildren {
		return "", fmt.Errorf("%w: invalid pm.max_children %d", runtimes.ErrInvalidInput, spec.MaxChildren)
	}
	maxChildren := spec.MaxChildren
	if maxChildren == 0 {
		maxChildren = CalculateMaxChildren(spec.MemoryMaxMB, spec.PerWorkerMB)
	}
	if maxChildren < minMaxChildren {
		return "", fmt.Errorf("%w: pm.max_children must be at least %d", runtimes.ErrInvalidInput, minMaxChildren)
	}

	minSpare, startServers, maxSpare, err := resolveDynamicPMCounts(maxChildren, spec.MinSpareServers, spec.StartServers, spec.MaxSpareServers)
	if err != nil {
		return "", err
	}

	if spec.MaxRequests < 0 {
		return "", fmt.Errorf("%w: invalid pm.max_requests %d", runtimes.ErrInvalidInput, spec.MaxRequests)
	}
	maxRequests := spec.MaxRequests
	if maxRequests == 0 {
		maxRequests = defaultMaxRequests
	}

	if len(spec.OpenBasedir) == 0 {
		return "", fmt.Errorf("%w: open_basedir must specify at least one isolated directory", runtimes.ErrInvalidInput)
	}
	cleanOpenBasedir := make([]string, 0, len(spec.OpenBasedir))
	seenOBD := make(map[string]struct{}, len(spec.OpenBasedir))
	for _, entry := range spec.OpenBasedir {
		if err := validateFPMPath("open_basedir", entry); err != nil {
			return "", err
		}
		if _, dup := seenOBD[entry]; !dup {
			seenOBD[entry] = struct{}{}
			cleanOpenBasedir = append(cleanOpenBasedir, entry)
		}
	}

	if err := validateFPMPath("upload_tmp_dir", spec.UploadTmpDir); err != nil {
		return "", err
	}
	if err := validateFPMPath("session.save_path", spec.SessionSavePath); err != nil {
		return "", err
	}
	if spec.ErrorLogPath != "" {
		if err := validateFPMPath("error_log", spec.ErrorLogPath); err != nil {
			return "", err
		}
	}
	if spec.SlowLogPath != "" {
		if err := validateFPMPath("slowlog", spec.SlowLogPath); err != nil {
			return "", err
		}
		if spec.SlowLogTimeoutSec < 0 {
			return "", fmt.Errorf("%w: invalid slowlog timeout %d", runtimes.ErrInvalidInput, spec.SlowLogTimeoutSec)
		}
	}

	cleanExts, err := normalizeExtensions(spec.Extensions)
	if err != nil {
		return "", err
	}

	// Build deterministic php_admin_flag map.
	adminFlags := map[string]string{
		"expose_php": "off",
		"log_errors": "on",
	}
	for _, ext := range cleanExts {
		if ext == "opcache" {
			adminFlags["opcache.enable"] = "on"
		}
	}
	for k, v := range spec.INIAdminFlags {
		if err := validateINIKey("php_admin_flag", k); err != nil {
			return "", err
		}
		normFlag, err := validateINIFlagValue(k, v)
		if err != nil {
			return "", err
		}
		adminFlags[k] = normFlag
	}

	// Build deterministic php_admin_value map.
	adminValues := map[string]string{
		"open_basedir":      strings.Join(cleanOpenBasedir, ":"),
		"upload_tmp_dir":    spec.UploadTmpDir,
		"session.save_path": spec.SessionSavePath,
	}
	if spec.ErrorLogPath != "" {
		adminValues["error_log"] = spec.ErrorLogPath
	}
	for k, v := range spec.INIAdminValues {
		if err := validateINIKey("php_admin_value", k); err != nil {
			return "", err
		}
		if _, reserved := reservedIsolationINIKeys[strings.ToLower(k)]; reserved {
			return "", fmt.Errorf("%w: php_admin_value[%s] must be configured via dedicated FPMPoolSpec field", runtimes.ErrInvalidInput, k)
		}
		if err := validateFPMINIValue("php_admin_value:"+k, v); err != nil {
			return "", err
		}
		adminValues[k] = v
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("; Managed by hosting-panel (pool: %s, php: %s) - DO NOT EDIT MANUALLY\n", poolName, phpMinor))
	b.WriteString("[" + poolName + "]\n")
	b.WriteString("user = " + user + "\n")
	b.WriteString("group = " + group + "\n\n")

	b.WriteString("listen = " + listenSocket + "\n")
	b.WriteString("listen.owner = " + listenOwner + "\n")
	b.WriteString("listen.group = " + listenGroup + "\n")
	b.WriteString("listen.mode = " + listenMode + "\n\n")

	b.WriteString("pm = dynamic\n")
	b.WriteString("pm.max_children = " + strconv.Itoa(maxChildren) + "\n")
	b.WriteString("pm.start_servers = " + strconv.Itoa(startServers) + "\n")
	b.WriteString("pm.min_spare_servers = " + strconv.Itoa(minSpare) + "\n")
	b.WriteString("pm.max_spare_servers = " + strconv.Itoa(maxSpare) + "\n")
	b.WriteString("pm.max_requests = " + strconv.Itoa(maxRequests) + "\n\n")

	b.WriteString("clear_env = yes\n")
	b.WriteString("catch_workers_output = yes\n")
	b.WriteString("decorate_workers_output = no\n")

	if spec.SlowLogPath != "" {
		timeout := spec.SlowLogTimeoutSec
		if timeout == 0 {
			timeout = 5
		}
		b.WriteString("slowlog = " + spec.SlowLogPath + "\n")
		b.WriteString("request_slowlog_timeout = " + strconv.Itoa(timeout) + "s\n")
	}

	b.WriteString("\nenv[PHP_VERSION] = " + phpMinor + "\n")
	if len(cleanExts) > 0 {
		b.WriteString("env[PHP_EXTENSIONS] = " + strings.Join(cleanExts, ",") + "\n")
	}

	b.WriteString("\n")
	flagKeys := make([]string, 0, len(adminFlags))
	for k := range adminFlags {
		flagKeys = append(flagKeys, k)
	}
	sort.Strings(flagKeys)
	for _, k := range flagKeys {
		b.WriteString("php_admin_flag[" + k + "] = " + adminFlags[k] + "\n")
	}

	valKeys := make([]string, 0, len(adminValues))
	for k := range adminValues {
		valKeys = append(valKeys, k)
	}
	sort.Strings(valKeys)
	for _, k := range valKeys {
		b.WriteString("php_admin_value[" + k + "] = " + adminValues[k] + "\n")
	}

	return b.String(), nil
}

// ParseExtensionsOption parses a comma-separated extension list, validating
// every extension name fail-closed and returning a sorted, deduplicated slice.
func ParseExtensionsOption(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	if err := common.ValidateNoInjection("extensions", raw); err != nil {
		return nil, err
	}
	parts := strings.Split(raw, ",")
	rawExts := make([]string, 0, len(parts))
	for _, part := range parts {
		ext := strings.TrimSpace(part)
		if ext == "" {
			return nil, fmt.Errorf("%w: empty entry in extensions option", runtimes.ErrInvalidInput)
		}
		rawExts = append(rawExts, ext)
	}
	return normalizeExtensions(rawExts)
}

// ParseOpenBasedirOption parses a comma-separated list of additional isolated
// open_basedir paths, rejecting colons, traversal, relative paths, and injection.
func ParseOpenBasedirOption(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	if err := common.ValidateNoInjection("open_basedir", raw); err != nil {
		return nil, err
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		p := strings.TrimSpace(part)
		if p == "" {
			return nil, fmt.Errorf("%w: empty entry in open_basedir option", runtimes.ErrInvalidInput)
		}
		if err := validateFPMPath("open_basedir", p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// ValidateExtensionName strictly validates a PHP extension identifier.
func ValidateExtensionName(ext string) error {
	if ext == "" || strings.TrimSpace(ext) != ext {
		return fmt.Errorf("%w: extension name must be non-empty without surrounding whitespace", runtimes.ErrInvalidInput)
	}
	if err := common.ValidateNoInjection("extension", ext); err != nil {
		return err
	}
	if !extensionNameRe.MatchString(ext) {
		return fmt.Errorf("%w: invalid PHP extension name %q", runtimes.ErrInvalidInput, ext)
	}
	return nil
}

func normalizeExtensions(exts []string) ([]string, error) {
	if len(exts) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(exts))
	out := make([]string, 0, len(exts))
	for _, raw := range exts {
		if err := ValidateExtensionName(raw); err != nil {
			return nil, err
		}
		norm := strings.ToLower(raw)
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	sort.Strings(out)
	return out, nil
}

func resolveDynamicPMCounts(maxChildren, reqMinSpare, reqStart, reqMaxSpare int) (int, int, int, error) {
	if reqMinSpare < 0 || reqStart < 0 || reqMaxSpare < 0 {
		return 0, 0, 0, fmt.Errorf("%w: negative pm worker counts are not allowed", runtimes.ErrInvalidInput)
	}
	minSpare := reqMinSpare
	if minSpare == 0 {
		minSpare = maxChildren / 4
		if minSpare < 1 {
			minSpare = 1
		}
	}
	maxSpare := reqMaxSpare
	if maxSpare == 0 {
		maxSpare = (maxChildren * 3) / 4
		if maxSpare < minSpare+1 {
			maxSpare = minSpare + 1
		}
		if maxSpare > maxChildren {
			maxSpare = maxChildren
		}
	}
	startServers := reqStart
	if startServers == 0 {
		startServers = maxChildren / 2
		if startServers < minSpare {
			startServers = minSpare
		}
		if startServers > maxSpare {
			startServers = maxSpare
		}
	}
	if minSpare < 1 || minSpare > startServers || startServers > maxSpare || maxSpare > maxChildren {
		return 0, 0, 0, fmt.Errorf(
			"%w: invalid dynamic pm counts (require 1 <= min_spare(%d) <= start(%d) <= max_spare(%d) <= max_children(%d))",
			runtimes.ErrInvalidInput, minSpare, startServers, maxSpare, maxChildren,
		)
	}
	return minSpare, startServers, maxSpare, nil
}

func validateShortID(shortID string) error {
	if shortID == "" || strings.TrimSpace(shortID) != shortID {
		return fmt.Errorf("%w: short_id must be non-empty", runtimes.ErrInvalidInput)
	}
	if err := common.ValidateNoInjection("short_id", shortID); err != nil {
		return err
	}
	token := strings.TrimPrefix(shortID, "app_")
	if !shortIDTokenRe.MatchString(token) {
		return fmt.Errorf("%w: invalid short_id %q", runtimes.ErrInvalidInput, shortID)
	}
	return nil
}

func resolveShortToken(spec runtimes.AppSpec) (string, error) {
	if spec.ShortID != "" {
		if err := validateShortID(spec.ShortID); err != nil {
			return "", err
		}
		return strings.TrimPrefix(spec.ShortID, "app_"), nil
	}
	derived := deriveShortID(spec.AppID)
	if err := validateShortID(derived); err != nil {
		return "", err
	}
	return strings.TrimPrefix(derived, "app_"), nil
}

func validatePOSIXName(field, name string) error {
	if name == "" || strings.TrimSpace(name) != name {
		return fmt.Errorf("%w: %s must be non-empty", runtimes.ErrInvalidInput, field)
	}
	if err := common.ValidateNoInjection(field, name); err != nil {
		return err
	}
	if !posixNameRe.MatchString(name) {
		return fmt.Errorf("%w: invalid %s %q", runtimes.ErrInvalidInput, field, name)
	}
	return nil
}

func validateSocketMode(mode string) error {
	if err := common.ValidateNoInjection("listen.mode", mode); err != nil {
		return err
	}
	if !socketModeRe.MatchString(mode) {
		return fmt.Errorf("%w: listen.mode %q must be a non-world-accessible 4-digit octal mode (e.g. 0660)", runtimes.ErrInvalidInput, mode)
	}
	return nil
}

func validateFPMPath(field, p string) error {
	if err := common.ValidateAbsolutePath(field, p); err != nil {
		return err
	}
	if strings.ContainsAny(p, "[]()=:#") {
		return fmt.Errorf("%w: %s contains forbidden INI characters", runtimes.ErrInvalidInput, field)
	}
	return nil
}

func validateINIKey(field, key string) error {
	if err := common.ValidateNoInjection(field, key); err != nil {
		return err
	}
	if !iniKeyRe.MatchString(key) {
		return fmt.Errorf("%w: invalid %s key %q", runtimes.ErrInvalidInput, field, key)
	}
	return nil
}

func validateFPMINIValue(field, val string) error {
	if strings.TrimSpace(val) == "" {
		return fmt.Errorf("%w: %s must not be empty", runtimes.ErrInvalidInput, field)
	}
	if err := common.ValidateNoInjection(field, val); err != nil {
		return err
	}
	if strings.ContainsAny(val, "[]()=#") {
		return fmt.Errorf("%w: %s contains forbidden INI characters", runtimes.ErrInvalidInput, field)
	}
	return nil
}

func validateINIFlagValue(key, val string) (string, error) {
	if err := common.ValidateNoInjection("php_admin_flag:"+key, val); err != nil {
		return "", err
	}
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "on", "1", "true":
		return "on", nil
	case "off", "0", "false":
		return "off", nil
	default:
		return "", fmt.Errorf("%w: php_admin_flag[%s] must be on or off, got %q", runtimes.ErrInvalidInput, key, val)
	}
}

func isRockyFamily(osInfo runtimes.OSReleaseInfo) bool {
	switch strings.ToLower(strings.TrimSpace(osInfo.ID)) {
	case "rocky", "rhel", "almalinux", "centos", "fedora":
		return true
	default:
		return false
	}
}

func deriveShortID(appID string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(appID)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	s := strings.TrimPrefix(b.String(), "app_")
	s = strings.TrimLeft(s, "-_")
	if len(s) > 24 {
		s = s[:24]
	}
	if !shortIDTokenRe.MatchString(s) {
		return "phpapp"
	}
	return s
}
