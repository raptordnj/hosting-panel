package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	maxComposeYAMLBytes = 256 * 1024
	defaultComposeYAML  = `services:
  web:
    image: nginx:1.27-alpine
    read_only: true
    ports:
      - "127.0.0.1:8080:8080"
  worker:
    image: alpine:3.21
    command: ["sh", "-c", "echo ready"]
`
)

var (
	stackNameRegexp   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)
	serviceNameRegexp = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

	// Normalized without leading "CAP_" prefix.
	forbiddenCapabilities = map[string]struct{}{
		"ALL":             {},
		"SYS_ADMIN":       {},
		"SYS_PTRACE":      {},
		"SYS_MODULE":      {},
		"NET_ADMIN":       {},
		"DAC_OVERRIDE":    {},
		"DAC_READ_SEARCH": {},
		"SYS_RAWIO":       {},
		"SYS_CHROOT":      {},
		"SYS_BOOT":        {},
		"SYS_TIME":        {},
		"BPF":             {},
		"PERFMON":         {},
		"NET_RAW":         {},
		"MKNOD":           {},
		"MAC_ADMIN":       {},
		"MAC_OVERRIDE":    {},
		"LINUX_IMMUTABLE": {},
		"SETUID":          {},
		"SETGID":          {},
	}

	forbiddenHostMountPrefixes = []string{
		"/var/run/docker.sock",
		"/run/docker.sock",
		"/run/podman",
		"/var/lib/docker",
		"/var/lib/containers",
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
	}
)

// ComposeValidationResult reports the outcome of validating a rootless Compose YAML document.
type ComposeValidationResult struct {
	Valid             bool     `json:"valid"`
	Services          []string `json:"services,omitempty"`
	RootlessCompliant bool     `json:"rootless_compliant"`
	Violations        []string `json:"violations,omitempty"`
	Message           string   `json:"message"`
}

// RuntimeEnvironment describes the detected rootless container socket or safe local-state fallback.
type RuntimeEnvironment struct {
	Mode       string `json:"mode"`
	Engine     string `json:"engine"`
	SocketPath string `json:"socket_path,omitempty"`
	Rootless   bool   `json:"rootless"`
}

// DetectRuntimeEnvironment checks for an active rootless Podman or Docker socket and falls back
// cleanly to local_state mode in CI/dev environments where no container daemon is running.
func DetectRuntimeEnvironment(explicitSocket string) RuntimeEnvironment {
	candidates := make([]struct {
		engine   string
		path     string
		rootless bool
	}, 0, 5)

	if s := strings.TrimSpace(explicitSocket); s != "" {
		clean := strings.TrimPrefix(s, "unix://")
		candidates = append(candidates, struct {
			engine   string
			path     string
			rootless bool
		}{engine: "configured-socket", path: clean, rootless: true})
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
		candidates = append(candidates, struct {
			engine   string
			path     string
			rootless bool
		}{engine: "rootless-podman", path: filepath.Join(xdg, "podman", "podman.sock"), rootless: true})
	}
	if host := strings.TrimSpace(os.Getenv("CONTAINER_HOST")); strings.HasPrefix(host, "unix://") {
		candidates = append(candidates, struct {
			engine   string
			path     string
			rootless bool
		}{engine: "rootless-podman", path: strings.TrimPrefix(host, "unix://"), rootless: true})
	}

	for _, c := range candidates {
		if info, err := os.Stat(c.path); err == nil && (info.Mode()&os.ModeSocket != 0) {
			return RuntimeEnvironment{
				Mode:       "rootless_socket",
				Engine:     c.engine,
				SocketPath: c.path,
				Rootless:   c.rootless,
			}
		}
	}

	return RuntimeEnvironment{
		Mode:     "local_state",
		Engine:   "rootless-podman (local-state)",
		Rootless: true,
	}
}

// ValidateStackName validates a Compose stack identifier.
func ValidateStackName(name string) error {
	trimmed := strings.TrimSpace(name)
	if !stackNameRegexp.MatchString(trimmed) {
		return fmt.Errorf("invalid stack_name %q: must match ^[a-z0-9][a-z0-9_-]{0,47}$", name)
	}
	return nil
}

// ValidateWorkspacePath ensures a workspace path is relative (when specified), free of null bytes,
// control characters, backslashes, or dot-dot traversal segments.
func ValidateWorkspacePath(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if strings.ContainsRune(trimmed, '\x00') || strings.ContainsRune(trimmed, '\\') {
		return fmt.Errorf("workspace_path %q contains forbidden characters", raw)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return fmt.Errorf("workspace_path %q contains control characters", raw)
		}
	}
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "~") {
		return fmt.Errorf("workspace_path %q must be relative to the site workspace", raw)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." || seg == "." {
			return fmt.Errorf("workspace_path %q must not contain path traversal segments", raw)
		}
	}
	cleaned := filepath.Clean(trimmed)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || filepath.IsAbs(cleaned) {
		return fmt.Errorf("workspace_path %q escapes site workspace", raw)
	}
	return nil
}

// ValidateComposeYAML enforces fail-closed rootless container security guardrails on a Compose YAML file.
// It rejects privileged containers (anything other than explicit `false`), host namespace sharing
// (network/pid/ipc/uts/userns/cgroup), dangerous Linux capabilities, disabled seccomp/apparmor profiles,
// host device passthrough, sensitive host/traversal/env-var volume mounts, inline flow mappings (`{`/`}`),
// YAML anchors/aliases/merge keys (`&`/`*`/`<<`), backslash escapes, and multiline/empty security scalars.
func ValidateComposeYAML(yamlContent string) ComposeValidationResult {
	if len(yamlContent) == 0 || strings.TrimSpace(yamlContent) == "" {
		return ComposeValidationResult{
			Valid:             false,
			RootlessCompliant: false,
			Violations:        []string{"compose_yaml must not be empty"},
			Message:           "Compose YAML validation failed: content is empty.",
		}
	}
	if len(yamlContent) > maxComposeYAMLBytes {
		return ComposeValidationResult{
			Valid:             false,
			RootlessCompliant: false,
			Violations:        []string{fmt.Sprintf("compose_yaml exceeds maximum size of %d bytes", maxComposeYAMLBytes)},
			Message:           "Compose YAML validation failed: document too large.",
		}
	}
	for i := 0; i < len(yamlContent); i++ {
		ch := yamlContent[i]
		if ch == '\x00' {
			return ComposeValidationResult{
				Valid:             false,
				RootlessCompliant: false,
				Violations:        []string{"compose_yaml contains null byte"},
				Message:           "Compose YAML validation failed: binary or null byte detected.",
			}
		}
		if (ch < 0x20 && ch != '\n' && ch != '\r' && ch != '\t') || ch == 0x7f {
			return ComposeValidationResult{
				Valid:             false,
				RootlessCompliant: false,
				Violations:        []string{"compose_yaml contains forbidden control character"},
				Message:           "Compose YAML validation failed: control character detected.",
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
		// Fail closed on backslash escapes (prevents "\x2fetc:/mnt" and "priv\x69leged": true bypasses).
		if strings.ContainsRune(stripped, '\\') {
			violations = append(violations, fmt.Sprintf("line %d: backslash escapes are forbidden in compose YAML", lineNo))
			continue
		}
		// Fail closed on flow mappings (`{`/`}`), which also blocks inline object smuggling and `${VAR}` expansion.
		if strings.ContainsAny(stripped, "{}") {
			violations = append(violations, fmt.Sprintf("line %d: inline YAML flow mappings and brace expressions ('{' or '}') are forbidden", lineNo))
			continue
		}
		// Fail closed on YAML anchors (&), aliases (*), and explicit YAML type tags (!!).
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

		// Track top-level `services:` section and direct child service names.
		if indent == 0 {
			inServices = false
			servicesIndent = -1
			serviceIndent = -1
			if k, v, ok := splitYAMLKeyValue(trimmed); ok && strings.ToLower(unquoteYAML(k)) == "services" {
				if strings.TrimSpace(v) != "" {
					violations = append(violations, fmt.Sprintf("line %d: services section must use block mapping syntax", lineNo))
					continue
				}
				inServices = true
				servicesIndent = 0
				continue
			}
		} else if inServices {
			if indent > servicesIndent {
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
						if !serviceNameRegexp.MatchString(svcName) {
							violations = append(violations, fmt.Sprintf("line %d: invalid service name %q", lineNo, svcName))
						} else {
							servicesSet[svcName] = struct{}{}
						}
						// Fail closed if the service line carries an inline value (e.g. inline mapping/alias/scalar).
						if strings.TrimSpace(v) != "" {
							violations = append(violations, fmt.Sprintf("line %d: service %q must declare properties as an indented block mapping", lineNo, svcName))
						}
					}
					activeListKey = ""
					activeListIndent = -1
					continue
				}
			}
		}

		// List items under tracked keys (volumes, cap_add, security_opt, devices).
		if strings.HasPrefix(trimmed, "-") {
			item := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			itemVal := unquoteYAML(item)
			switch activeListKey {
			case "volumes":
				if err := validateVolumeSpec(itemVal); err != nil {
					violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
				}
			case "cap_add":
				if err := validateCapabilityName(itemVal); err != nil {
					violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
				}
			case "security_opt":
				if err := validateSecurityOpt(itemVal); err != nil {
					violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
				}
			case "devices":
				violations = append(violations, fmt.Sprintf("line %d: host device passthrough %q is forbidden in rootless mode", lineNo, itemVal))
			}
			// Also handle long-form volume object lines like "- type: bind" or "- source: /etc".
			if k, v, ok := splitYAMLKeyValue(item); ok {
				checkKeyValueRule(lineNo, strings.ToLower(unquoteYAML(k)), unquoteYAML(v), &violations)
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

		switch lowerKey {
		case "volumes", "cap_add", "security_opt", "devices":
			activeListKey = lowerKey
			activeListIndent = indent
			if lowerKey == "devices" && cleanVal != "" && cleanVal != "[]" {
				violations = append(violations, fmt.Sprintf("line %d: host device passthrough is forbidden in rootless mode", lineNo))
			}
			if cleanVal == "" {
				continue
			}
			if strings.HasPrefix(cleanVal, "[") && strings.HasSuffix(cleanVal, "]") {
				for _, elem := range splitFlowList(cleanVal) {
					switch lowerKey {
					case "volumes":
						if err := validateVolumeSpec(elem); err != nil {
							violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
						}
					case "cap_add":
						if err := validateCapabilityName(elem); err != nil {
							violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
						}
					case "security_opt":
						if err := validateSecurityOpt(elem); err != nil {
							violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
						}
					case "devices":
						if elem != "" {
							violations = append(violations, fmt.Sprintf("line %d: host device passthrough %q is forbidden in rootless mode", lineNo, elem))
						}
					}
				}
			} else {
				// Inline non-list scalar value on list-typed security keys: fail closed.
				switch lowerKey {
				case "volumes":
					if err := validateVolumeSpec(cleanVal); err != nil {
						violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
					} else {
						violations = append(violations, fmt.Sprintf("line %d: volumes must be declared as a YAML list", lineNo))
					}
				case "cap_add":
					if err := validateCapabilityName(cleanVal); err != nil {
						violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
					} else {
						violations = append(violations, fmt.Sprintf("line %d: cap_add must be declared as a YAML list", lineNo))
					}
				case "security_opt":
					if err := validateSecurityOpt(cleanVal); err != nil {
						violations = append(violations, fmt.Sprintf("line %d: %v", lineNo, err))
					} else {
						violations = append(violations, fmt.Sprintf("line %d: security_opt must be declared as a YAML list", lineNo))
					}
				}
			}
		default:
			checkKeyValueRule(lineNo, lowerKey, cleanVal, &violations)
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
			Valid:             false,
			Services:          services,
			RootlessCompliant: false,
			Violations:        violations,
			Message:           fmt.Sprintf("Compose YAML rejected with %d security/validation violation(s).", len(violations)),
		}
	}

	return ComposeValidationResult{
		Valid:             true,
		Services:          services,
		RootlessCompliant: true,
		Message:           fmt.Sprintf("Validated %d rootless service(s): %s.", len(services), strings.Join(services, ", ")),
	}
}

func isEmptyOrBlockScalar(val string) bool {
	v := strings.TrimSpace(val)
	return v == "" || strings.HasPrefix(v, "|") || strings.HasPrefix(v, ">")
}

func checkKeyValueRule(lineNo int, lowerKey, cleanVal string, violations *[]string) {
	lowerVal := strings.ToLower(strings.TrimSpace(cleanVal))
	switch lowerKey {
	case "privileged":
		// Fail closed: ONLY explicit `false` is permitted (blocks true/yes/on/y/1/empty/multiline).
		if lowerVal != "false" {
			*violations = append(*violations, fmt.Sprintf("line %d: privileged containers are strictly forbidden (value %q)", lineNo, cleanVal))
		}
	case "network_mode":
		if isEmptyOrBlockScalar(cleanVal) {
			*violations = append(*violations, fmt.Sprintf("line %d: multiline or empty network_mode is forbidden", lineNo))
			return
		}
		if lowerVal == "host" || strings.HasPrefix(lowerVal, "container:") {
			*violations = append(*violations, fmt.Sprintf("line %d: network_mode %q is forbidden in rootless isolation", lineNo, cleanVal))
			return
		}
		if lowerVal != "bridge" && lowerVal != "none" && !isValidServiceRef(lowerVal) {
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
			*violations = append(*violations, fmt.Sprintf("line %d: userns_mode %q is forbidden in rootless mode", lineNo, cleanVal))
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
		if err := validateVolumeHostSource(cleanVal); err != nil {
			*violations = append(*violations, fmt.Sprintf("line %d: %v", lineNo, err))
		}
	}
}

func isValidServiceRef(lowerVal string) bool {
	svc, ok := strings.CutPrefix(lowerVal, "service:")
	return ok && serviceNameRegexp.MatchString(svc)
}

func validateCapabilityName(raw string) error {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	if upper == "" {
		return fmt.Errorf("empty capability entry in cap_add is forbidden")
	}
	normalized := strings.TrimPrefix(upper, "CAP_")
	if _, bad := forbiddenCapabilities[normalized]; bad {
		return fmt.Errorf("forbidden capability %q in cap_add", upper)
	}
	return nil
}

func validateSecurityOpt(raw string) error {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "" {
		return fmt.Errorf("empty security_opt entry is forbidden")
	}
	if strings.Contains(lower, "unconfined") || strings.Contains(lower, "label:disable") || strings.Contains(lower, "label=disable") {
		return fmt.Errorf("forbidden security_opt %q disables container confinement", raw)
	}
	return nil
}

func validateVolumeSpec(spec string) error {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return fmt.Errorf("empty or multiline volume entry is forbidden")
	}
	// Long-form volume mapping list item (e.g. `- type: bind` or `- source: ./data`) is validated
	// via checkKeyValueRule on the key/value pair.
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
	return validateVolumeHostSource(parts[0])
}

func validateVolumeHostSource(hostSrc string) error {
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
	for _, seg := range strings.Split(src, "/") {
		if seg == ".." {
			return fmt.Errorf("volume source %q contains path traversal '..'", src)
		}
	}
	if strings.HasPrefix(src, "/") {
		cleaned := filepath.Clean(src)
		if cleaned == "/" {
			return fmt.Errorf("volume source %q mounts host root filesystem", src)
		}
		for _, prefix := range forbiddenHostMountPrefixes {
			if cleaned == prefix || strings.HasPrefix(cleaned, prefix+"/") {
				return fmt.Errorf("volume source %q targets forbidden host path %q", src, prefix)
			}
		}
		return fmt.Errorf("absolute host volume mount %q is forbidden; use relative workspace paths or named volumes", src)
	}
	if strings.HasPrefix(src, "~") {
		return fmt.Errorf("home-relative volume mount %q is forbidden", src)
	}
	return nil
}

// hasForbiddenYAMLDirective detects unquoted YAML anchors (&name), aliases (*name),
// or explicit YAML type tags (!!type) in a comment-stripped YAML line.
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
				// Anchor or alias token begins at line start or immediately after delimiter whitespace/punctuation.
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

func splitFlowList(raw string) []string {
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
