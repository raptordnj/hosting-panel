package security

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"golang.org/x/crypto/bcrypt"
)

var (
	resourceIDRe      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	firewallCommentRe = regexp.MustCompile(`^[a-zA-Z0-9 _.-]{0,64}$`)
	fail2banJailRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	basicAuthUserRe   = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	digitsOnlyRe      = regexp.MustCompile(`^[0-9]+$`)
)

// AllowedHostServices mirrors the strict 18-service allowlist enforced by node-agent.
var AllowedHostServices = map[string]struct{}{
	"nginx":                      {},
	"postgresql":                 {},
	"hosting-panel-cache":        {},
	"hosting-panel-queue":        {},
	"hosting-panel-server":       {},
	"hosting-panel-orchestrator": {},
	"hosting-panel-agent":        {},
	"hosting-panel-telemetry":    {},
	"docker":                     {},
	"ssh":                        {},
	"sshd":                       {},
	"valkey-server":              {},
	"redis-server":               {},
	"proftpd":                    {},
	"fail2ban":                   {},
	"php8.2-fpm":                 {},
	"php8.3-fpm":                 {},
	"php8.4-fpm":                 {},
}

// IsProtectedHostServiceStop reports whether anti-lockout policy forbids stopping name in-band.
func IsProtectedHostServiceStop(name string) bool {
	switch name {
	case "ssh", "sshd", "postgresql", "hosting-panel-cache", "hosting-panel-queue",
		"hosting-panel-agent", "hosting-panel-server", "nginx":
		return true
	default:
		return false
	}
}

func validateResourceID(kind, raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" || strings.Contains(id, "..") || !resourceIDRe.MatchString(id) {
		return "", fmt.Errorf("%w: invalid %s %q", ErrInvalidInput, kind, raw)
	}
	return id, nil
}

// ValidateFirewallRuleInput validates and canonicalizes a CreateFirewallRuleRequest fail-closed.
func ValidateFirewallRuleInput(req CreateFirewallRuleRequest) (CreateFirewallRuleRequest, error) {
	dir := strings.ToLower(strings.TrimSpace(req.Direction))
	if dir == "" {
		dir = "in"
	}
	if dir != "in" && dir != "out" {
		return CreateFirewallRuleRequest{}, fmt.Errorf("%w: direction must be 'in' or 'out', got %q", ErrInvalidInput, req.Direction)
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "allow", "deny", "limit":
	default:
		return CreateFirewallRuleRequest{}, fmt.Errorf("%w: action must be 'allow', 'deny', or 'limit', got %q", ErrInvalidInput, req.Action)
	}

	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	switch proto {
	case "tcp", "udp", "any":
	default:
		return CreateFirewallRuleRequest{}, fmt.Errorf("%w: protocol must be 'tcp', 'udp', or 'any', got %q", ErrInvalidInput, req.Protocol)
	}

	portRange, err := validatePortRange(req.PortRange)
	if err != nil {
		return CreateFirewallRuleRequest{}, err
	}

	if dir == "in" && action == "deny" && (proto == "tcp" || proto == "any") {
		if protectedPort, blocked := portRangeCoversProtected(portRange); blocked {
			return CreateFirewallRuleRequest{}, fmt.Errorf(
				"%w: anti-lockout forbids inbound deny rule covering TCP port %d", ErrInvalidInput, protectedPort,
			)
		}
	}

	sourceCIDR, err := validateFirewallSourceCIDR(req.SourceCIDR)
	if err != nil {
		return CreateFirewallRuleRequest{}, err
	}

	comment := strings.TrimSpace(req.Comment)
	if !firewallCommentRe.MatchString(comment) {
		return CreateFirewallRuleRequest{}, fmt.Errorf("%w: comment contains invalid characters or exceeds 64 chars", ErrInvalidInput)
	}

	return CreateFirewallRuleRequest{
		Direction:  dir,
		Action:     action,
		Protocol:   proto,
		PortRange:  portRange,
		SourceCIDR: sourceCIDR,
		Comment:    comment,
	}, nil
}

func validatePortRange(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("%w: port_range is required", ErrInvalidInput)
	}
	if strings.Contains(s, ":") {
		parts := strings.Split(s, ":")
		if len(parts) != 2 || !digitsOnlyRe.MatchString(parts[0]) || !digitsOnlyRe.MatchString(parts[1]) {
			return "", fmt.Errorf("%w: invalid port_range %q", ErrInvalidInput, raw)
		}
		start, err1 := strconv.Atoi(parts[0])
		end, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil || start < 1 || end > 65535 || start >= end {
			return "", fmt.Errorf("%w: port_range %q must satisfy 1 <= start < end <= 65535", ErrInvalidInput, raw)
		}
		return fmt.Sprintf("%d:%d", start, end), nil
	}
	if !digitsOnlyRe.MatchString(s) {
		return "", fmt.Errorf("%w: invalid port_range %q", ErrInvalidInput, raw)
	}
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("%w: port %q must be between 1 and 65535", ErrInvalidInput, raw)
	}
	return strconv.Itoa(port), nil
}

var protectedAntiLockoutPorts = []int{22, 8443}

func portRangeCoversProtected(portRange string) (int, bool) {
	start, end := 0, 0
	if strings.Contains(portRange, ":") {
		parts := strings.Split(portRange, ":")
		if len(parts) != 2 {
			return 0, false
		}
		var err1, err2 error
		start, err1 = strconv.Atoi(parts[0])
		end, err2 = strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil {
			return 0, false
		}
	} else {
		p, err := strconv.Atoi(portRange)
		if err != nil {
			return 0, false
		}
		start, end = p, p
	}
	for _, protected := range protectedAntiLockoutPorts {
		if start <= protected && protected <= end {
			return protected, true
		}
	}
	return 0, false
}

func validateFirewallSourceCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "Anywhere") {
		return "Anywhere", nil
	}
	prefix, err := netip.ParsePrefix(s)
	if err != nil || prefix.Addr().Zone() != "" {
		return "", fmt.Errorf("%w: source_cidr %q must be a valid IPv4/IPv6 CIDR or 'Anywhere'", ErrInvalidInput, raw)
	}
	return prefix.Masked().String(), nil
}

func validateFail2BanJail(raw string) (string, error) {
	jail := strings.TrimSpace(raw)
	if jail == "" || strings.Contains(jail, "..") || !fail2banJailRe.MatchString(jail) {
		return "", fmt.Errorf("%w: invalid fail2ban jail %q", ErrInvalidInput, raw)
	}
	return jail, nil
}

func validateIPAddress(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return "", fmt.Errorf("%w: invalid IP address %q", ErrInvalidInput, raw)
	}
	return addr.String(), nil
}

func validateHostServiceName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if _, ok := AllowedHostServices[name]; !ok {
		return "", fmt.Errorf("%w: host service %q is not allowlisted", ErrInvalidInput, raw)
	}
	return name, nil
}

func parseHostServiceAction(raw string) (string, agentv1.ProcessAction, error) {
	action := strings.ToLower(strings.TrimSpace(raw))
	switch action {
	case "start":
		return action, agentv1.ProcessAction_PROCESS_ACTION_START, nil
	case "stop":
		return action, agentv1.ProcessAction_PROCESS_ACTION_STOP, nil
	case "restart":
		return action, agentv1.ProcessAction_PROCESS_ACTION_RESTART, nil
	case "reload":
		return action, agentv1.ProcessAction_PROCESS_ACTION_RELOAD, nil
	default:
		return "", agentv1.ProcessAction_PROCESS_ACTION_UNSPECIFIED, fmt.Errorf(
			"%w: service action must be start, stop, restart, or reload; got %q", ErrInvalidInput, raw,
		)
	}
}

func validateSitePathPrefix(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "/", nil
	}
	if len(p) > 256 || !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("%w: path_prefix must start with '/' and be <= 256 chars", ErrInvalidInput)
	}
	if strings.Contains(p, "..") || strings.ContainsAny(p, " \t\r\n\x00;\"'{}|\\$`") {
		return "", fmt.Errorf("%w: path_prefix %q contains unsafe characters", ErrInvalidInput, raw)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: path_prefix contains control character", ErrInvalidInput)
		}
	}
	return p, nil
}

func validateSiteRuleLabel(raw string) (string, error) {
	label := strings.TrimSpace(raw)
	if len(label) > 128 {
		return "", fmt.Errorf("%w: label exceeds 128 characters", ErrInvalidInput)
	}
	for _, r := range label {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: label contains control character", ErrInvalidInput)
		}
	}
	return label, nil
}

func validateSiteIPOrCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("%w: cidr is required for ip_allow/ip_deny rules", ErrInvalidInput)
	}
	if prefix, err := netip.ParsePrefix(s); err == nil {
		if prefix.Addr().Zone() != "" {
			return "", fmt.Errorf("%w: IPv6 zone identifier not allowed in %q", ErrInvalidInput, raw)
		}
		return prefix.Masked().String(), nil
	}
	if addr, err := netip.ParseAddr(s); err == nil && addr.Zone() == "" {
		return addr.String(), nil
	}
	return "", fmt.Errorf("%w: invalid IP or CIDR %q", ErrInvalidInput, raw)
}

func buildBasicAuthHtpasswdEntry(username, password string, cost int) (string, string, error) {
	user := strings.TrimSpace(username)
	if !basicAuthUserRe.MatchString(user) {
		return "", "", fmt.Errorf("%w: invalid basic_auth username %q", ErrInvalidInput, username)
	}
	if password == "" || strings.ContainsAny(password, "\x00\n\r") {
		return "", "", fmt.Errorf("%w: basic_auth password must be non-empty without control characters", ErrInvalidInput)
	}
	if len(password) > 72 {
		return "", "", fmt.Errorf("%w: basic_auth password exceeds bcrypt 72-byte limit", ErrInvalidInput)
	}
	if cost == 0 {
		cost = bcrypt.DefaultCost
	}
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		return "", "", fmt.Errorf("%w: invalid bcrypt cost %d", ErrInvalidInput, cost)
	}
	hashBytes, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	if err != nil {
		return "", "", fmt.Errorf("security: hash basic_auth password: %w", err)
	}
	hash := string(hashBytes)
	if strings.HasPrefix(hash, "$2a$") {
		hash = "$2y$" + hash[4:]
	}
	return user, user + ":" + hash, nil
}
