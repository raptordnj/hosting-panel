package ops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestUFWFirewall_ApplyDeleteListAndValidation(t *testing.T) {
	ufwOut := strings.Join([]string{
		"Status: active",
		"",
		"     To                         Action      From",
		"     --                         ------      ----",
		"[ 1] 22/tcp                     LIMIT IN    Anywhere",
		"[ 2] 443/tcp                    ALLOW IN    Anywhere",
		"[ 3] 5432/tcp                   ALLOW IN    10.0.0.0/8",
		"[ 4] 3000:3100/tcp              ALLOW IN    2001:db8::/32",
	}, "\n")

	runner := &mockRunner{
		handler: func(ctx context.Context, spec CommandSpec) (CommandResult, error) {
			if len(spec.Args) == 2 && spec.Args[0] == "status" && spec.Args[1] == "numbered" {
				return CommandResult{Stdout: ufwOut}, nil
			}
			return CommandResult{}, nil
		},
	}

	fw := NewUFWFirewall(runner)

	// Apply valid single-port CIDR rule
	err := fw.ApplyRule(context.Background(), FirewallRule{
		Action:   "allow",
		Protocol: "tcp",
		Port:     "443",
		Source:   "Anywhere",
		Comment:  "HTTPS ingress",
	})
	if err != nil {
		t.Fatalf("ApplyRule HTTPS: %v", err)
	}
	gotArgs := strings.Join(runner.calls[0].Spec.Args, " ")
	wantArgs := "allow in proto tcp from any to any port 443 comment HTTPS ingress"
	if gotArgs != wantArgs {
		t.Fatalf("ApplyRule argv = %q, want %q", gotArgs, wantArgs)
	}

	// Apply valid port-range IPv6 CIDR rule + DeleteRule
	rangeRule := FirewallRule{
		Action:    "allow",
		Direction: "in",
		Protocol:  "udp",
		Port:      "3000:3100",
		Source:    "2001:db8::1/32",
	}
	if err := fw.ApplyRule(context.Background(), rangeRule); err != nil {
		t.Fatalf("ApplyRule range: %v", err)
	}
	if err := fw.DeleteRule(context.Background(), rangeRule); err != nil {
		t.Fatalf("DeleteRule range: %v", err)
	}
	delArgs := strings.Join(runner.calls[2].Spec.Args, " ")
	if delArgs != "--force delete allow in proto udp from 2001:db8::/32 to any port 3000:3100" {
		t.Fatalf("DeleteRule argv = %q", delArgs)
	}

	// ListRules
	rules, err := fw.ListRules(context.Background())
	if err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	if len(rules) != 4 {
		t.Fatalf("got %d UFW rules, want 4", len(rules))
	}
	if rules[0].Number != 1 || rules[0].Action != "LIMIT" || rules[2].From != "10.0.0.0/8" || rules[3].To != "3000:3100/tcp" {
		t.Fatalf("unexpected parsed UFW rules: %+v", rules)
	}

	// Fail-closed validation tests
	badRules := []FirewallRule{
		{Action: "reset", Protocol: "tcp", Port: "80", Source: "Anywhere"},
		{Action: "allow", Protocol: "icmp", Port: "80", Source: "Anywhere"},
		{Action: "allow", Protocol: "tcp", Port: "0", Source: "Anywhere"},
		{Action: "allow", Protocol: "tcp", Port: "65536", Source: "Anywhere"},
		{Action: "allow", Protocol: "tcp", Port: "443:80", Source: "Anywhere"},
		{Action: "allow", Protocol: "tcp", Port: "80:80", Source: "Anywhere"},
		{Action: "allow", Protocol: "tcp", Port: "80", Source: "not-a-cidr"},
		{Action: "allow", Protocol: "tcp", Port: "80", Source: "10.0.0.1; id"},
		{Action: "allow", Protocol: "tcp", Port: "80", Source: "Anywhere", Comment: "bad;comment"},
		// Anti-lockout: inbound deny/reject on TCP covering SSH (22) or Panel HTTPS (8443) must fail closed.
		{Action: "deny", Direction: "in", Protocol: "tcp", Port: "22", Source: "Anywhere"},
		{Action: "deny", Direction: "in", Protocol: "tcp", Port: "8443", Source: "Anywhere"},
		{Action: "reject", Direction: "in", Protocol: "tcp", Port: "22", Source: "Anywhere"},
		{Action: "deny", Direction: "in", Protocol: "tcp", Port: "1:100", Source: "Anywhere"},
		{Action: "reject", Direction: "in", Protocol: "tcp", Port: "8000:9000", Source: "Anywhere"},
	}
	for _, br := range badRules {
		if err := fw.ApplyRule(context.Background(), br); !errors.Is(err, ErrInvalidFirewallRule) {
			t.Fatalf("expected ErrInvalidFirewallRule for %+v, got %v", br, err)
		}
	}

	// Pre-existing lockout rules must remain removable via DeleteRule.
	for _, lockoutRule := range []FirewallRule{
		{Action: "deny", Direction: "in", Protocol: "tcp", Port: "22", Source: "Anywhere"},
		{Action: "reject", Direction: "in", Protocol: "tcp", Port: "8443", Source: "Anywhere"},
		{Action: "deny", Direction: "in", Protocol: "tcp", Port: "1:100", Source: "Anywhere"},
	} {
		if err := fw.DeleteRule(context.Background(), lockoutRule); err != nil {
			t.Fatalf("DeleteRule should allow removing pre-existing lockout rule %+v, got %v", lockoutRule, err)
		}
	}
}

func TestFail2Ban_ListStatusUnbanAndValidation(t *testing.T) {
	statusOut := "Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, nginx-http-auth\n"
	jailOut := strings.Join([]string{
		"Status for the jail: sshd",
		"|- Filter",
		"|  |- Currently failed:\t3",
		"|  |- Total failed:\t42",
		"|  `- File list:\t/var/log/auth.log",
		"`- Actions",
		"   |- Currently banned:\t2",
		"   |- Total banned:\t9",
		"   `- Banned IP list:\t203.0.113.10 2001:db8::99",
	}, "\n")

	runner := &mockRunner{
		handler: func(ctx context.Context, spec CommandSpec) (CommandResult, error) {
			if spec.Binary != "fail2ban-client" {
				t.Fatalf("unexpected binary %q", spec.Binary)
			}
			if len(spec.Args) == 1 && spec.Args[0] == "status" {
				return CommandResult{Stdout: statusOut}, nil
			}
			if len(spec.Args) == 2 && spec.Args[0] == "status" && spec.Args[1] == "sshd" {
				return CommandResult{Stdout: jailOut}, nil
			}
			return CommandResult{}, nil
		},
	}

	f2b := NewFail2Ban(runner)

	jails, err := f2b.ListJails(context.Background())
	if err != nil {
		t.Fatalf("ListJails: %v", err)
	}
	if len(jails) != 2 || jails[0] != "sshd" || jails[1] != "nginx-http-auth" {
		t.Fatalf("unexpected jails: %v", jails)
	}

	st, err := f2b.JailStatus(context.Background(), "sshd")
	if err != nil {
		t.Fatalf("JailStatus: %v", err)
	}
	if st.CurrentlyFailed != 3 || st.TotalFailed != 42 || st.CurrentlyBanned != 2 || st.TotalBanned != 9 {
		t.Fatalf("unexpected jail counters: %+v", st)
	}
	if len(st.BannedIPs) != 2 || st.BannedIPs[0] != "203.0.113.10" || st.BannedIPs[1] != "2001:db8::99" {
		t.Fatalf("unexpected banned IPs: %v", st.BannedIPs)
	}

	if err := f2b.UnbanIP(context.Background(), "sshd", "203.0.113.10"); err != nil {
		t.Fatalf("UnbanIP: %v", err)
	}
	lastArgs := strings.Join(runner.calls[len(runner.calls)-1].Spec.Args, " ")
	if lastArgs != "set sshd unbanip 203.0.113.10" {
		t.Fatalf("UnbanIP argv = %q", lastArgs)
	}

	// Reject bad jails and bad IPs.
	if _, err := f2b.JailStatus(context.Background(), "sshd; rm -rf /"); !errors.Is(err, ErrInvalidFail2BanInput) {
		t.Fatalf("expected ErrInvalidFail2BanInput for injected jail, got %v", err)
	}
	if err := f2b.UnbanIP(context.Background(), "sshd", "203.0.113.10; id"); !errors.Is(err, ErrInvalidFail2BanInput) {
		t.Fatalf("expected ErrInvalidFail2BanInput for injected IP, got %v", err)
	}
}

func TestHtpasswd_AndNginxAccessSnippet(t *testing.T) {
	sec := NewSecurityManager(&mockRunner{})

	entry, err := sec.Htpasswd.GenerateEntry("deploy_admin", "S3cur3P@ss!", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("GenerateEntry: %v", err)
	}
	if !strings.HasPrefix(entry, "deploy_admin:$2y$") {
		t.Fatalf("expected nginx-compatible $2y$ prefix, got %q", entry)
	}
	if !sec.Htpasswd.VerifyEntry(entry, "deploy_admin", "S3cur3P@ss!") {
		t.Fatalf("VerifyEntry failed for valid credentials")
	}
	if sec.Htpasswd.VerifyEntry(entry, "deploy_admin", "wrong") {
		t.Fatalf("VerifyEntry succeeded for wrong password")
	}
	if sec.Htpasswd.VerifyEntry(entry, "other_user", "S3cur3P@ss!") {
		t.Fatalf("VerifyEntry succeeded for wrong username")
	}

	// Reject invalid usernames / passwords
	if _, err := sec.Htpasswd.GenerateEntry("bad:user", "pass1234", bcrypt.MinCost); !errors.Is(err, ErrInvalidHtpasswd) {
		t.Fatalf("expected ErrInvalidHtpasswd for colon in username, got %v", err)
	}
	if _, err := sec.Htpasswd.GenerateEntry("good", strings.Repeat("x", 73), bcrypt.MinCost); !errors.Is(err, ErrInvalidHtpasswd) {
		t.Fatalf("expected ErrInvalidHtpasswd for >72 byte password, got %v", err)
	}

	// WriteFile atomically with 0640 permissions
	htPath := filepath.Join(t.TempDir(), ".htpasswd")
	if err := sec.Htpasswd.WriteFile(htPath, []string{entry}); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	fi, err := os.Stat(htPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("htpasswd file mode = %o, want 0640", fi.Mode().Perm())
	}

	// Nginx allow/deny + basic auth snippet
	snippet, err := sec.Htpasswd.GenerateNginxAccessSnippet(NginxAccessConfig{
		Satisfy:           "any",
		AuthBasicRealm:    "Restricted Staging",
		AuthBasicUserFile: "/etc/nginx/htpasswd/app_staging.htpasswd",
		AllowCIDRs:        []string{"10.20.0.1/16", "2001:db8::5"},
		DenyCIDRs:         []string{"198.51.100.42"},
		DenyAll:           true,
	})
	if err != nil {
		t.Fatalf("GenerateNginxAccessSnippet: %v", err)
	}
	expectedLines := []string{
		"satisfy any;",
		`auth_basic "Restricted Staging";`,
		"auth_basic_user_file /etc/nginx/htpasswd/app_staging.htpasswd;",
		"allow 10.20.0.0/16;",
		"allow 2001:db8::5;",
		"deny 198.51.100.42;",
		"deny all;",
	}
	for _, want := range expectedLines {
		if !strings.Contains(snippet, want) {
			t.Fatalf("nginx snippet missing %q:\n%s", want, snippet)
		}
	}

	// Reject Nginx config injection attempts
	badSnippets := []NginxAccessConfig{
		{AuthBasicRealm: `Bad"; add_header X-Pwn 1; #`, AuthBasicUserFile: "/etc/nginx/ht"},
		{AuthBasicRealm: "Ok", AuthBasicUserFile: "/etc/nginx/ht; evil"},
		{AllowCIDRs: []string{"1.2.3.4; proxy_pass http://evil"}},
		{Satisfy: "none"},
		{AuthBasicRealm: "Missing File"},
	}
	for _, bc := range badSnippets {
		if _, err := sec.Htpasswd.GenerateNginxAccessSnippet(bc); !errors.Is(err, ErrInvalidNginxAccess) {
			t.Fatalf("expected ErrInvalidNginxAccess for %+v, got %v", bc, err)
		}
	}
}
