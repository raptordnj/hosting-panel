package ops

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

var (
	// ErrInvalidFirewallRule indicates a UFW rule failed fail-closed validation.
	ErrInvalidFirewallRule = errors.New("ops: invalid firewall rule")
	// ErrInvalidFail2BanInput indicates a jail name or IP address failed validation.
	ErrInvalidFail2BanInput = errors.New("ops: invalid fail2ban input")
	// ErrInvalidHtpasswd indicates an htpasswd username, password, or cost failed validation.
	ErrInvalidHtpasswd = errors.New("ops: invalid htpasswd input")
	// ErrInvalidNginxAccess indicates an Nginx access snippet specification failed validation.
	ErrInvalidNginxAccess = errors.New("ops: invalid nginx access specification")

	ufwCommentRe     = regexp.MustCompile(`^[a-zA-Z0-9 _.-]{0,64}$`)
	ufwNumberedRe    = regexp.MustCompile(`^\[\s*([0-9]+)\]\s+(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s+(.+?)\s*$`)
	fail2banJailRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	htpasswdUserRe   = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	nginxRealmSafeRe = regexp.MustCompile(`^[a-zA-Z0-9 _.,:/()\-]{1,128}$`)
)

var allowedUFWActions = map[string]struct{}{
	"allow":  {},
	"deny":   {},
	"reject": {},
	"limit":  {},
}

var allowedUFWDirections = map[string]struct{}{
	"in":  {},
	"out": {},
}

var allowedUFWProtocols = map[string]struct{}{
	"tcp": {},
	"udp": {},
}

// SecurityManager aggregates host firewall, Fail2Ban, and per-site HTTP security adapters.
type SecurityManager struct {
	Firewall *UFWFirewall
	Fail2Ban *Fail2Ban
	Htpasswd *Htpasswd
}

// NewSecurityManager constructs a SecurityManager wired to runner.
func NewSecurityManager(runner CommandRunner) *SecurityManager {
	if runner == nil {
		runner = NewOSCommandRunner()
	}
	return &SecurityManager{
		Firewall: NewUFWFirewall(runner),
		Fail2Ban: NewFail2Ban(runner),
		Htpasswd: NewHtpasswd(),
	}
}

// ---- UFWFirewall ----

// FirewallRule specifies a validated UFW packet filter rule.
type FirewallRule struct {
	Action    string // allow, deny, reject, limit
	Direction string // in (default), out
	Protocol  string // tcp, udp
	Port      string // single port "443" or range "3000:3100"
	Source    string // IPv4/IPv6 addr, CIDR, or "Anywhere" / "any"
	Comment   string // optional safe comment
}

// UFWRuleStatus represents a parsed numbered rule from `ufw status numbered`.
type UFWRuleStatus struct {
	Number    int
	To        string
	Action    string
	Direction string
	From      string
	Raw       string
}

// UFWFirewall executes strictly validated UFW operations via argv-only CommandRunner.
type UFWFirewall struct {
	Runner    CommandRunner
	UFWBinary string
}

// NewUFWFirewall creates a UFWFirewall adapter.
func NewUFWFirewall(runner CommandRunner) *UFWFirewall {
	if runner == nil {
		runner = NewOSCommandRunner()
	}
	return &UFWFirewall{
		Runner:    runner,
		UFWBinary: "ufw",
	}
}

// ValidateFirewallRule validates and normalizes a FirewallRule fail-closed.
func ValidateFirewallRule(rule FirewallRule) (FirewallRule, error) {
	action := strings.ToLower(strings.TrimSpace(rule.Action))
	if _, ok := allowedUFWActions[action]; !ok {
		return FirewallRule{}, fmt.Errorf("%w: unsupported action %q", ErrInvalidFirewallRule, rule.Action)
	}

	dir := strings.ToLower(strings.TrimSpace(rule.Direction))
	if dir == "" {
		dir = "in"
	}
	if _, ok := allowedUFWDirections[dir]; !ok {
		return FirewallRule{}, fmt.Errorf("%w: unsupported direction %q", ErrInvalidFirewallRule, rule.Direction)
	}

	proto := strings.ToLower(strings.TrimSpace(rule.Protocol))
	if _, ok := allowedUFWProtocols[proto]; !ok {
		return FirewallRule{}, fmt.Errorf("%w: unsupported protocol %q (must be tcp or udp)", ErrInvalidFirewallRule, rule.Protocol)
	}

	port, err := validatePortSpec(rule.Port)
	if err != nil {
		return FirewallRule{}, err
	}

	src, err := validateUFWSource(rule.Source)
	if err != nil {
		return FirewallRule{}, err
	}

	comment := strings.TrimSpace(rule.Comment)
	if !ufwCommentRe.MatchString(comment) {
		return FirewallRule{}, fmt.Errorf("%w: invalid comment %q", ErrInvalidFirewallRule, rule.Comment)
	}

	return FirewallRule{
		Action:    action,
		Direction: dir,
		Protocol:  proto,
		Port:      port,
		Source:    src,
		Comment:   comment,
	}, nil
}

func validatePortSpec(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("%w: port is required", ErrInvalidFirewallRule)
	}
	if strings.Contains(s, ":") {
		parts := strings.Split(s, ":")
		if len(parts) != 2 {
			return "", fmt.Errorf("%w: invalid port range %q", ErrInvalidFirewallRule, raw)
		}
		start, err1 := strconv.Atoi(parts[0])
		end, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil || start < 1 || end > 65535 || start >= end {
			return "", fmt.Errorf("%w: invalid port range %q", ErrInvalidFirewallRule, raw)
		}
		return fmt.Sprintf("%d:%d", start, end), nil
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("%w: invalid port %q", ErrInvalidFirewallRule, raw)
	}
	return strconv.Itoa(p), nil
}

func portSpecCoversProtected(portSpec string) (int, bool) {
	start, end := 0, 0
	if strings.Contains(portSpec, ":") {
		parts := strings.Split(portSpec, ":")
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
		p, err := strconv.Atoi(portSpec)
		if err != nil {
			return 0, false
		}
		start, end = p, p
	}
	for _, protected := range []int{22, 8443} {
		if start <= protected && protected <= end {
			return protected, true
		}
	}
	return 0, false
}

func validateUFWSource(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "anywhere") || strings.EqualFold(s, "any") {
		return "any", nil
	}
	if prefix, err := netip.ParsePrefix(s); err == nil {
		return prefix.Masked().String(), nil
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.String(), nil
	}
	return "", fmt.Errorf("%w: invalid source CIDR/IP %q", ErrInvalidFirewallRule, raw)
}

func buildUFWRuleArgs(r FirewallRule, includeComment bool) []string {
	args := []string{
		r.Action,
		r.Direction,
		"proto", r.Protocol,
		"from", r.Source,
		"to", "any",
		"port", r.Port,
	}
	if includeComment && r.Comment != "" {
		args = append(args, "comment", r.Comment)
	}
	return args
}

// ValidateFirewallRuleForApply validates a firewall rule and additionally enforces
// anti-lockout protection forbidding inbound deny/reject rules covering TCP 22 or 8443.
// DeleteRule uses ValidateFirewallRule directly so pre-existing lockout rules can still be removed.
func ValidateFirewallRuleForApply(rule FirewallRule) (FirewallRule, error) {
	norm, err := ValidateFirewallRule(rule)
	if err != nil {
		return FirewallRule{}, err
	}
	if norm.Direction == "in" && (norm.Action == "deny" || norm.Action == "reject") && norm.Protocol == "tcp" {
		if protectedPort, blocked := portSpecCoversProtected(norm.Port); blocked {
			return FirewallRule{}, fmt.Errorf(
				"%w: anti-lockout forbids inbound %s rule covering TCP port %d", ErrInvalidFirewallRule, norm.Action, protectedPort,
			)
		}
	}
	return norm, nil
}

// ApplyRule validates and adds a firewall rule via `ufw`.
func (u *UFWFirewall) ApplyRule(ctx context.Context, rule FirewallRule) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if u.Runner == nil {
		return ErrMissingRunner
	}
	norm, err := ValidateFirewallRuleForApply(rule)
	if err != nil {
		return err
	}

	_, err = u.Runner.Run(ctx, CommandSpec{
		Binary: u.binary(),
		Args:   buildUFWRuleArgs(norm, true),
	})
	if err != nil {
		return fmt.Errorf("ufw apply rule: %w", err)
	}
	return nil
}

// DeleteRule validates and deletes a firewall rule via `ufw --force delete ...`.
func (u *UFWFirewall) DeleteRule(ctx context.Context, rule FirewallRule) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if u.Runner == nil {
		return ErrMissingRunner
	}
	norm, err := ValidateFirewallRule(rule)
	if err != nil {
		return err
	}

	args := append([]string{"--force", "delete"}, buildUFWRuleArgs(norm, false)...)
	_, err = u.Runner.Run(ctx, CommandSpec{
		Binary: u.binary(),
		Args:   args,
	})
	if err != nil {
		return fmt.Errorf("ufw delete rule: %w", err)
	}
	return nil
}

// ListRules invokes `ufw status numbered` and parses the active rule list.
func (u *UFWFirewall) ListRules(ctx context.Context) ([]UFWRuleStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if u.Runner == nil {
		return nil, ErrMissingRunner
	}

	res, err := u.Runner.Run(ctx, CommandSpec{
		Binary: u.binary(),
		Args:   []string{"status", "numbered"},
	})
	if err != nil {
		return nil, fmt.Errorf("ufw list rules: %w", err)
	}
	return parseUFWStatusNumbered(res.Stdout), nil
}

func parseUFWStatusNumbered(output string) []UFWRuleStatus {
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	var rules []UFWRuleStatus
	for _, line := range strings.Split(normalized, "\n") {
		trimmed := strings.TrimSpace(line)
		m := ufwNumberedRe.FindStringSubmatch(trimmed)
		if m == nil {
			continue
		}
		num, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		dir := m[4]
		if dir == "" {
			dir = "IN"
		}
		rules = append(rules, UFWRuleStatus{
			Number:    num,
			To:        strings.TrimSpace(m[2]),
			Action:    m[3],
			Direction: dir,
			From:      strings.TrimSpace(m[5]),
			Raw:       trimmed,
		})
	}
	return rules
}

func (u *UFWFirewall) binary() string {
	if u.UFWBinary != "" {
		return u.UFWBinary
	}
	return "ufw"
}

// ---- Fail2Ban ----

// Fail2BanJailStatus holds parsed metrics and banned IPs for a Fail2Ban jail.
type Fail2BanJailStatus struct {
	Jail            string
	CurrentlyFailed int
	TotalFailed     int
	FileList        []string
	CurrentlyBanned int
	TotalBanned     int
	BannedIPs       []string
}

// Fail2Ban interacts with fail2ban-client strictly via argv slices.
type Fail2Ban struct {
	Runner         CommandRunner
	Fail2BanBinary string
}

// NewFail2Ban constructs a Fail2Ban adapter.
func NewFail2Ban(runner CommandRunner) *Fail2Ban {
	if runner == nil {
		runner = NewOSCommandRunner()
	}
	return &Fail2Ban{
		Runner:         runner,
		Fail2BanBinary: "fail2ban-client",
	}
}

// ValidateFail2BanJail enforces strict jail identifier validation.
func ValidateFail2BanJail(jail string) error {
	if !fail2banJailRe.MatchString(jail) || strings.Contains(jail, "..") {
		return fmt.Errorf("%w: invalid jail name %q", ErrInvalidFail2BanInput, jail)
	}
	return nil
}

// ListJails executes `fail2ban-client status` and returns active jail names.
func (f *Fail2Ban) ListJails(ctx context.Context) ([]string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if f.Runner == nil {
		return nil, ErrMissingRunner
	}

	res, err := f.Runner.Run(ctx, CommandSpec{
		Binary: f.binary(),
		Args:   []string{"status"},
	})
	if err != nil {
		return nil, fmt.Errorf("fail2ban list jails: %w", err)
	}
	return parseFail2BanJailList(res.Stdout), nil
}

// JailStatus executes `fail2ban-client status <jail>` and parses fail/ban metrics.
func (f *Fail2Ban) JailStatus(ctx context.Context, jail string) (Fail2BanJailStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if f.Runner == nil {
		return Fail2BanJailStatus{}, ErrMissingRunner
	}
	if err := ValidateFail2BanJail(jail); err != nil {
		return Fail2BanJailStatus{}, err
	}

	res, err := f.Runner.Run(ctx, CommandSpec{
		Binary: f.binary(),
		Args:   []string{"status", jail},
	})
	if err != nil {
		return Fail2BanJailStatus{}, fmt.Errorf("fail2ban status %s: %w", jail, err)
	}
	return parseFail2BanJailStatus(jail, res.Stdout), nil
}

// UnbanIP validates jail and IP address and executes `fail2ban-client set <jail> unbanip <ip>`.
func (f *Fail2Ban) UnbanIP(ctx context.Context, jail, ip string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if f.Runner == nil {
		return ErrMissingRunner
	}
	if err := ValidateFail2BanJail(jail); err != nil {
		return err
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return fmt.Errorf("%w: invalid IP address %q", ErrInvalidFail2BanInput, ip)
	}

	_, err = f.Runner.Run(ctx, CommandSpec{
		Binary: f.binary(),
		Args:   []string{"set", jail, "unbanip", addr.String()},
	})
	if err != nil {
		return fmt.Errorf("fail2ban unban %s from %s: %w", addr.String(), jail, err)
	}
	return nil
}

func parseFail2BanJailList(output string) []string {
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		idx := strings.Index(line, "Jail list:")
		if idx < 0 {
			continue
		}
		rest := strings.TrimSpace(line[idx+len("Jail list:"):])
		if rest == "" {
			return nil
		}
		parts := strings.Split(rest, ",")
		jails := make([]string, 0, len(parts))
		for _, p := range parts {
			name := strings.TrimSpace(p)
			if name != "" {
				jails = append(jails, name)
			}
		}
		return jails
	}
	return nil
}

func parseFail2BanJailStatus(jail, output string) Fail2BanJailStatus {
	st := Fail2BanJailStatus{Jail: jail}
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		clean := strings.TrimLeft(line, " \t|`-")
		colon := strings.IndexByte(clean, ':')
		if colon <= 0 {
			continue
		}
		key := strings.TrimSpace(clean[:colon])
		val := strings.TrimSpace(clean[colon+1:])
		switch key {
		case "Currently failed":
			st.CurrentlyFailed, _ = strconv.Atoi(val)
		case "Total failed":
			st.TotalFailed, _ = strconv.Atoi(val)
		case "File list":
			if val != "" {
				st.FileList = strings.Fields(val)
			}
		case "Currently banned":
			st.CurrentlyBanned, _ = strconv.Atoi(val)
		case "Total banned":
			st.TotalBanned, _ = strconv.Atoi(val)
		case "Banned IP list":
			if val != "" {
				st.BannedIPs = strings.Fields(val)
			}
		}
	}
	return st
}

func (f *Fail2Ban) binary() string {
	if f.Fail2BanBinary != "" {
		return f.Fail2BanBinary
	}
	return "fail2ban-client"
}

// ---- Htpasswd & Nginx Access Snippet Generator ----

// NginxAccessConfig specifies per-site HTTP Basic Auth and IP allow/deny rules.
type NginxAccessConfig struct {
	AllowCIDRs        []string
	DenyCIDRs         []string
	DenyAll           bool
	AuthBasicRealm    string
	AuthBasicUserFile string
	Satisfy           string // optional: "all" or "any"
}

// Htpasswd generates nginx-compatible bcrypt htpasswd entries and Nginx access snippets.
type Htpasswd struct {
	DefaultCost int
}

// NewHtpasswd creates an Htpasswd helper with bcrypt.DefaultCost.
func NewHtpasswd() *Htpasswd {
	return &Htpasswd{DefaultCost: bcrypt.DefaultCost}
}

// GenerateEntry creates an nginx-compatible bcrypt entry `user:$2y$...`.
func (h *Htpasswd) GenerateEntry(username, password string, cost int) (string, error) {
	if !htpasswdUserRe.MatchString(username) {
		return "", fmt.Errorf("%w: invalid username %q", ErrInvalidHtpasswd, username)
	}
	if password == "" || strings.ContainsAny(password, "\x00\n\r") {
		return "", fmt.Errorf("%w: password must be non-empty without control characters", ErrInvalidHtpasswd)
	}
	if len(password) > 72 {
		return "", fmt.Errorf("%w: password exceeds bcrypt 72-byte limit", ErrInvalidHtpasswd)
	}
	if cost == 0 {
		cost = h.DefaultCost
		if cost == 0 {
			cost = bcrypt.DefaultCost
		}
	}
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		return "", fmt.Errorf("%w: bcrypt cost %d out of range [%d..%d]", ErrInvalidHtpasswd, cost, bcrypt.MinCost, bcrypt.MaxCost)
	}

	hashBytes, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	if err != nil {
		return "", fmt.Errorf("generate bcrypt hash: %w", err)
	}
	hash := string(hashBytes)
	if strings.HasPrefix(hash, "$2a$") {
		hash = "$2y$" + hash[4:]
	}
	return username + ":" + hash, nil
}

// VerifyEntry checks whether username and password match an `user:$2y$...` htpasswd entry.
func (h *Htpasswd) VerifyEntry(entry, username, password string) bool {
	colon := strings.IndexByte(entry, ':')
	if colon <= 0 {
		return false
	}
	if entry[:colon] != username {
		return false
	}
	hash := entry[colon+1:]
	if strings.HasPrefix(hash, "$2y$") {
		hash = "$2a$" + hash[4:]
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// WriteFile atomically writes validated htpasswd entries to path with 0640 permissions.
func (h *Htpasswd) WriteFile(path string, entries []string) error {
	var b strings.Builder
	for i, e := range entries {
		e = strings.TrimSpace(e)
		colon := strings.IndexByte(e, ':')
		if colon <= 0 || hasControlChars(e) {
			return fmt.Errorf("%w: invalid entry at index %d", ErrInvalidHtpasswd, i)
		}
		if !htpasswdUserRe.MatchString(e[:colon]) {
			return fmt.Errorf("%w: invalid username in entry %d", ErrInvalidHtpasswd, i)
		}
		if !strings.HasPrefix(e[colon+1:], "$2y$") && !strings.HasPrefix(e[colon+1:], "$2a$") && !strings.HasPrefix(e[colon+1:], "$2b$") {
			return fmt.Errorf("%w: entry %d is not a bcrypt hash", ErrInvalidHtpasswd, i)
		}
		b.WriteString(e)
		b.WriteByte('\n')
	}
	return writeFileAtomic(path, []byte(b.String()), 0o640)
}

// GenerateNginxAccessSnippet renders a strictly validated Nginx allow/deny and
// optional HTTP Basic Auth configuration snippet.
func (h *Htpasswd) GenerateNginxAccessSnippet(cfg NginxAccessConfig) (string, error) {
	var b strings.Builder

	if cfg.Satisfy != "" {
		sat := strings.ToLower(strings.TrimSpace(cfg.Satisfy))
		if sat != "all" && sat != "any" {
			return "", fmt.Errorf("%w: satisfy must be 'all' or 'any', got %q", ErrInvalidNginxAccess, cfg.Satisfy)
		}
		b.WriteString("satisfy " + sat + ";\n")
	}

	if cfg.AuthBasicRealm != "" || cfg.AuthBasicUserFile != "" {
		if cfg.AuthBasicRealm == "" || cfg.AuthBasicUserFile == "" {
			return "", fmt.Errorf("%w: both AuthBasicRealm and AuthBasicUserFile are required when enabling Basic Auth", ErrInvalidNginxAccess)
		}
		if !nginxRealmSafeRe.MatchString(cfg.AuthBasicRealm) {
			return "", fmt.Errorf("%w: invalid AuthBasicRealm %q", ErrInvalidNginxAccess, cfg.AuthBasicRealm)
		}
		if err := validateAbsolutePath(cfg.AuthBasicUserFile); err != nil {
			return "", fmt.Errorf("%w: AuthBasicUserFile: %v", ErrInvalidNginxAccess, err)
		}
		if strings.ContainsAny(cfg.AuthBasicUserFile, " \t;\"'{}$") {
			return "", fmt.Errorf("%w: AuthBasicUserFile contains forbidden Nginx characters", ErrInvalidNginxAccess)
		}
		b.WriteString("auth_basic \"" + cfg.AuthBasicRealm + "\";\n")
		b.WriteString("auth_basic_user_file " + cfg.AuthBasicUserFile + ";\n")
	}

	for i, raw := range cfg.AllowCIDRs {
		norm, err := validateNginxIPOrCIDR(raw)
		if err != nil {
			return "", fmt.Errorf("%w: AllowCIDRs[%d]: %v", ErrInvalidNginxAccess, i, err)
		}
		b.WriteString("allow " + norm + ";\n")
	}
	for i, raw := range cfg.DenyCIDRs {
		norm, err := validateNginxIPOrCIDR(raw)
		if err != nil {
			return "", fmt.Errorf("%w: DenyCIDRs[%d]: %v", ErrInvalidNginxAccess, i, err)
		}
		b.WriteString("deny " + norm + ";\n")
	}
	if cfg.DenyAll {
		b.WriteString("deny all;\n")
	}

	return b.String(), nil
}

func validateNginxIPOrCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty IP/CIDR")
	}
	if prefix, err := netip.ParsePrefix(s); err == nil {
		return prefix.Masked().String(), nil
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.String(), nil
	}
	return "", fmt.Errorf("invalid IP or CIDR %q", raw)
}
