package hosting

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/agent/ops"
)

const suspendedVhostMarker = "# hoist-suspended-vhost"

var (
	reHostingDomainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reNginxLocPath       = regexp.MustCompile(`^/[a-zA-Z0-9._/-]*$`)
	reHexColor           = regexp.MustCompile(`^#[0-9a-fA-F]{3}([0-9a-fA-F]{3})?$`)
	reHtpasswdLine       = regexp.MustCompile(`^[a-zA-Z0-9._@-]+:[^\s\r\n;"{}]+$`)
)

// DomainVhostSpec describes a multi-domain Nginx vhost for a hosting end user.
type DomainVhostSpec struct {
	Username          string
	UID               int32
	DomainID          string
	Domain            string
	AliasDomains      []string
	Kind              agentv1.HostingDomainKind
	HomeDir           string
	DocrootRelpath    string
	RuntimeType       agentv1.HostingRuntimeType
	RuntimeVersion    string
	SocketDir         string
	SocketPath        string
	ListenPort        int32
	ForceHTTPS        bool
	TLSEnabled        bool
	TLSCertPath       string
	TLSKeyPath        string
	ACMEChallengeRoot string
	Redirects         []*agentv1.HostingDomainRedirect
	SecurityRules     []*agentv1.HostingDomainSecurityRule
}

// SuspendedVhostSpec describes a branded 503 Account Suspended or 509 Bandwidth Limit Exceeded vhost.
type SuspendedVhostSpec struct {
	Username     string
	Domain       string
	AliasDomains []string
	HomeDir      string
	TemplateKind agentv1.HostingSuspendTemplateKind
	Branding     *agentv1.HostingSuspendBranding
	TLSEnabled   bool
	TLSCertPath  string
	TLSKeyPath   string
}

type suspendedPageTemplateData struct {
	StatusCode   int
	Title        string
	Domain       string
	CompanyName  string
	Reason       string
	SupportURL   string
	SupportEmail string
	LogoURL      string
	PrimaryColor template.CSS // strictly regex-validated ^#[0-9a-fA-F]{3}([0-9a-fA-F]{3})?$ before conversion
}

var suspendedPageTemplate = template.Must(template.New("suspended").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.StatusCode}} {{.Title}} - {{.CompanyName}}</title>
<style>
:root { --accent: {{.PrimaryColor}}; }
body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8fafc; color: #0f172a; display: flex; min-height: 100vh; align-items: center; justify-content: center; padding: 24px; }
.card { max-width: 560px; width: 100%; background: #ffffff; border: 1px solid #e2e8f0; border-top: 4px solid var(--accent); border-radius: 10px; padding: 32px; box-shadow: 0 10px 25px rgba(15, 23, 42, 0.06); }
.logo { max-height: 48px; max-width: 220px; margin-bottom: 16px; display: block; }
.badge { display: inline-block; font-size: 12px; font-weight: 700; letter-spacing: 0.06em; text-transform: uppercase; color: var(--accent); margin-bottom: 8px; }
h1 { margin: 0 0 12px; font-size: 24px; }
p { margin: 0 0 16px; line-height: 1.6; color: #334155; }
.meta { font-size: 13px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 16px; margin-top: 20px; }
.btn { display: inline-block; background: var(--accent); color: #ffffff; text-decoration: none; padding: 10px 18px; border-radius: 6px; font-weight: 600; font-size: 14px; }
</style>
</head>
<body>
<main class="card">
{{if .LogoURL}}<img class="logo" src="{{.LogoURL}}" alt="{{.CompanyName}}">{{end}}
<div class="badge">HTTP {{.StatusCode}}</div>
<h1>{{.Title}}</h1>
<p>{{.Reason}}</p>
{{if .SupportURL}}<p><a class="btn" href="{{.SupportURL}}" rel="noopener noreferrer">Contact Support</a></p>{{end}}
<div class="meta">
<div>Provider: <strong>{{.CompanyName}}</strong></div>
<div>Domain: {{.Domain}}</div>
{{if .SupportEmail}}<div>Support Email: {{.SupportEmail}}</div>{{end}}
</div>
</main>
</body>
</html>
`))

// HostingVhostFilename returns the deterministic Nginx drop-in filename for a user's domain.
func HostingVhostFilename(username, domain string) string {
	return "hoist-" + username + "-" + domain + ".conf"
}

// DefaultUserSSLCertPaths returns the AutoSSL cert and key paths strictly inside /home/<username>/ssl/<domain>/.
func DefaultUserSSLCertPaths(homeDir, domain string) (certPath, keyPath string) {
	dir := filepath.Join(filepath.Clean(homeDir), "ssl", domain)
	return filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
}

// ValidateHostingDomainName validates a strict lowercase non-wildcard FQDN without Nginx metacharacters.
func ValidateHostingDomainName(domain string) error {
	if domain == "" || len(domain) > 253 {
		return fmt.Errorf("%w: invalid domain length %q", ErrInvalidInput, domain)
	}
	if domain != strings.ToLower(domain) {
		return fmt.Errorf("%w: domain %q must be lowercase", ErrInvalidInput, domain)
	}
	if hasNginxForbiddenChars(domain) || strings.ContainsAny(domain, " \t") || strings.Contains(domain, "..") {
		return fmt.Errorf("%w: domain %q contains forbidden characters", ErrInvalidInput, domain)
	}
	if strings.HasPrefix(domain, "*.") {
		return fmt.Errorf("%w: wildcard domain %q is forbidden", ErrInvalidInput, domain)
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return fmt.Errorf("%w: domain %q must be a fully qualified domain name", ErrInvalidInput, domain)
	}
	for _, label := range labels {
		if !reHostingDomainLabel.MatchString(label) {
			return fmt.Errorf("%w: invalid domain label %q in %q", ErrInvalidInput, label, domain)
		}
	}
	return nil
}

// ValidateDocrootRelpath enforces a clean relative path strictly inside /home/<username>.
func ValidateDocrootRelpath(rel string) error {
	if rel == "" {
		return fmt.Errorf("%w: docroot_relpath is required", ErrInvalidInput)
	}
	if strings.HasPrefix(rel, "/") || strings.HasSuffix(rel, "/") {
		return fmt.Errorf("%w: docroot_relpath %q must be a clean relative path", ErrInvalidInput, rel)
	}
	if hasNginxForbiddenChars(rel) || strings.ContainsAny(rel, " \t\\") || strings.Contains(rel, "..") {
		return fmt.Errorf("%w: docroot_relpath %q contains forbidden characters or traversal", ErrInvalidInput, rel)
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: invalid docroot_relpath segment %q in %q", ErrInvalidInput, seg, rel)
		}
	}
	return nil
}

type pathSecurityGroup struct {
	PathPrefix   string
	Allows       []string
	Denies       []string
	HtpasswdFile string
}

// RenderDomainVhost validates spec fail-closed and renders a deterministic Nginx server config
// supporting primary, addon, subdomain, and alias domains, AutoSSL, redirects, and security rules.
func RenderDomainVhost(spec DomainVhostSpec, htpasswdPaths map[string]string) (string, error) {
	if err := ValidateUsername(spec.Username); err != nil {
		return "", err
	}
	if err := ValidateHostingDomainName(spec.Domain); err != nil {
		return "", err
	}
	switch spec.Kind {
	case agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_PRIMARY,
		agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_ADDON,
		agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_SUBDOMAIN,
		agentv1.HostingDomainKind_HOSTING_DOMAIN_KIND_ALIAS:
	default:
		return "", fmt.Errorf("%w: invalid domain kind %v", ErrInvalidInput, spec.Kind)
	}
	if err := ValidateDocrootRelpath(spec.DocrootRelpath); err != nil {
		return "", err
	}

	homeDir := strings.TrimSpace(spec.HomeDir)
	if homeDir == "" {
		homeDir = filepath.Join(DefaultHomeRoot, spec.Username)
	}
	if err := validateNginxSafePath("home_dir", homeDir); err != nil {
		return "", err
	}
	homeDir = filepath.Clean(homeDir)

	docroot := filepath.Clean(filepath.Join(homeDir, spec.DocrootRelpath))
	if !isStrictSubpath(homeDir, docroot) {
		return "", fmt.Errorf("%w: docroot %q escapes home %q", ErrInvalidInput, docroot, homeDir)
	}
	if err := validateNginxSafePath("docroot", docroot); err != nil {
		return "", err
	}

	serverNames := []string{spec.Domain}
	seenNames := map[string]struct{}{spec.Domain: {}}
	for _, alias := range spec.AliasDomains {
		if err := ValidateHostingDomainName(alias); err != nil {
			return "", fmt.Errorf("alias_domain: %w", err)
		}
		if _, dup := seenNames[alias]; !dup {
			seenNames[alias] = struct{}{}
			serverNames = append(serverNames, alias)
		}
	}

	// Runtime upstream validation.
	socketDir := strings.TrimSpace(spec.SocketDir)
	if socketDir == "" {
		socketDir = filepath.Join(DefaultSocketRoot, spec.Username)
	}
	if err := validateNginxSafePath("socket_dir", socketDir); err != nil {
		return "", err
	}
	socketDir = filepath.Clean(socketDir)

	switch spec.RuntimeType {
	case agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC:
	case agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PHP:
		if spec.SocketPath == "" {
			minor, err := NormalizePHPVersion(spec.RuntimeVersion)
			if err != nil {
				return "", err
			}
			spec.SocketPath = filepath.Join(socketDir, "php-"+minor+".sock")
		}
		if err := validateNginxSafePath("socket_path", spec.SocketPath); err != nil {
			return "", err
		}
		if !isStrictSubpath(socketDir, spec.SocketPath) {
			return "", fmt.Errorf("%w: socket_path %q must reside strictly beneath %q", ErrInvalidInput, spec.SocketPath, socketDir)
		}
	case agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
		agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PYTHON,
		agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_GO,
		agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_DOTNET:
		if spec.SocketPath != "" {
			if err := validateNginxSafePath("socket_path", spec.SocketPath); err != nil {
				return "", err
			}
			if !isStrictSubpath(socketDir, spec.SocketPath) {
				return "", fmt.Errorf("%w: socket_path %q must reside strictly beneath %q", ErrInvalidInput, spec.SocketPath, socketDir)
			}
		} else if spec.ListenPort > 0 {
			if err := validateHostingListenPort(spec.ListenPort); err != nil {
				return "", err
			}
		} else {
			return "", fmt.Errorf("%w: socket_path or listen_port required for runtime %v", ErrInvalidInput, spec.RuntimeType)
		}
	default:
		return "", fmt.Errorf("%w: invalid runtime_type %v", ErrInvalidInput, spec.RuntimeType)
	}

	// AutoSSL / TLS path validation strictly inside /home/<username>/ssl/.
	sslRoot := filepath.Join(homeDir, "ssl")
	certPath := strings.TrimSpace(spec.TLSCertPath)
	keyPath := strings.TrimSpace(spec.TLSKeyPath)
	if spec.TLSEnabled {
		if certPath == "" && keyPath == "" {
			certPath, keyPath = DefaultUserSSLCertPaths(homeDir, spec.Domain)
		}
		if err := validateNginxSafePath("tls_cert_path", certPath); err != nil {
			return "", err
		}
		if err := validateNginxSafePath("tls_key_path", keyPath); err != nil {
			return "", err
		}
		if !isStrictSubpath(sslRoot, certPath) || !isStrictSubpath(sslRoot, keyPath) {
			return "", fmt.Errorf("%w: TLS certificate and key paths must reside strictly beneath %s", ErrInvalidInput, sslRoot)
		}
	}

	acmeRoot := strings.TrimSpace(spec.ACMEChallengeRoot)
	if acmeRoot == "" {
		acmeRoot = docroot
	}
	if err := validateNginxSafePath("acme_challenge_root", acmeRoot); err != nil {
		return "", err
	}

	// Validate redirects.
	redirects := make([]*agentv1.HostingDomainRedirect, 0, len(spec.Redirects))
	for i, r := range spec.Redirects {
		if r == nil {
			return "", fmt.Errorf("%w: redirects[%d] is nil", ErrInvalidInput, i)
		}
		if !r.GetEnabled() {
			continue
		}
		if err := validateDomainRedirect(r); err != nil {
			return "", fmt.Errorf("redirects[%d]: %w", i, err)
		}
		redirects = append(redirects, r)
	}
	sort.Slice(redirects, func(i, j int) bool {
		return redirects[i].GetSourcePath() < redirects[j].GetSourcePath()
	})

	// Validate & group security rules by PathPrefix.
	secByPath := make(map[string]*pathSecurityGroup)
	for i, sr := range spec.SecurityRules {
		if sr == nil {
			return "", fmt.Errorf("%w: security_rules[%d] is nil", ErrInvalidInput, i)
		}
		if !sr.GetEnabled() {
			continue
		}
		if err := validateDomainSecurityRule(sr); err != nil {
			return "", fmt.Errorf("security_rules[%d]: %w", i, err)
		}
		p := sr.GetPathPrefix()
		grp, ok := secByPath[p]
		if !ok {
			grp = &pathSecurityGroup{PathPrefix: p}
			secByPath[p] = grp
		}
		switch sr.GetKind() {
		case "ip_allow":
			grp.Allows = append(grp.Allows, sr.GetValue())
		case "ip_deny":
			grp.Denies = append(grp.Denies, sr.GetValue())
		case "dir_privacy":
			htPath := htpasswdPaths[p]
			if htPath == "" {
				return "", fmt.Errorf("%w: missing htpasswd path for dir_privacy %q", ErrInvalidInput, p)
			}
			if err := validateNginxSafePath("htpasswd_path", htPath); err != nil {
				return "", err
			}
			grp.HtpasswdFile = htPath
		}
	}

	rootSec := secByPath["/"]
	subSecPaths := make([]string, 0, len(secByPath))
	for p := range secByPath {
		if p != "/" {
			subSecPaths = append(subSecPaths, p)
		}
	}
	sort.Strings(subSecPaths)

	accessLog := filepath.Join(homeDir, "logs", spec.Domain+".access.log")
	errorLog := filepath.Join(homeDir, "logs", spec.Domain+".error.log")
	serverNameLine := strings.Join(serverNames, " ")

	var b strings.Builder
	b.WriteString(fmt.Sprintf("# Managed by Hoist Panel node-agent (user: %s, domain: %s, kind: %s) - DO NOT EDIT MANUALLY\n",
		spec.Username, spec.Domain, spec.Kind.String()))

	// HTTP -> HTTPS redirect block when TLS + ForceHTTPS are enabled, preserving HTTP-01 AutoSSL.
	if spec.TLSEnabled && spec.ForceHTTPS {
		b.WriteString("server {\n")
		b.WriteString("    listen 80;\n")
		b.WriteString("    listen [::]:80;\n")
		b.WriteString("    server_name " + serverNameLine + ";\n\n")
		writeHostingACMELocation(&b, acmeRoot)
		b.WriteString("\n    location / {\n")
		b.WriteString("        return 301 https://$host$request_uri;\n")
		b.WriteString("    }\n")
		b.WriteString("}\n\n")
	}

	b.WriteString("server {\n")
	if spec.TLSEnabled {
		if !spec.ForceHTTPS {
			b.WriteString("    listen 80;\n")
			b.WriteString("    listen [::]:80;\n")
		}
		b.WriteString("    listen 443 ssl http2;\n")
		b.WriteString("    listen [::]:443 ssl http2;\n")
	} else {
		b.WriteString("    listen 80;\n")
		b.WriteString("    listen [::]:80;\n")
	}
	b.WriteString("    server_name " + serverNameLine + ";\n\n")

	if spec.TLSEnabled {
		b.WriteString("    ssl_certificate " + certPath + ";\n")
		b.WriteString("    ssl_certificate_key " + keyPath + ";\n")
		b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n\n")
	}

	b.WriteString("    access_log " + accessLog + ";\n")
	b.WriteString("    error_log " + errorLog + ";\n")
	b.WriteString("    client_max_body_size 64m;\n")

	if rootSec != nil {
		b.WriteString("\n")
		writeSecurityDirectives(&b, rootSec, "    ")
	}

	b.WriteString("\n")
	writeHostingACMELocation(&b, acmeRoot)

	// Deny dotfiles except .well-known.
	b.WriteString("\n    location ~ /\\.(?!well-known) {\n")
	b.WriteString("        deny all;\n")
	b.WriteString("    }\n")

	// Emit configured redirects.
	for _, r := range redirects {
		target := r.GetTargetUrl()
		if r.GetPreserveQuery() && !strings.Contains(target, "?") {
			target += "$is_args$args"
		}
		b.WriteString("\n    location = " + r.GetSourcePath() + " {\n")
		b.WriteString("        return " + strconv.Itoa(int(r.GetStatusCode())) + " " + target + ";\n")
		b.WriteString("    }\n")
	}

	// Emit subpath security rules (ip_allow/ip_deny/dir_privacy), preserving dotfile blocking and runtime dispatch inside protected subpaths.
	for _, p := range subSecPaths {
		grp := secByPath[p]
		b.WriteString("\n    location ^~ " + p + " {\n")
		writeSecurityDirectives(&b, grp, "        ")
		switch spec.RuntimeType {
		case agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC:
			b.WriteString("        location ~ /\\.(?!well-known) {\n")
			b.WriteString("            deny all;\n")
			b.WriteString("        }\n")
			b.WriteString("        try_files $uri $uri/ =404;\n")
		case agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PHP:
			b.WriteString("        location ~ /\\.(?!well-known) {\n")
			b.WriteString("            deny all;\n")
			b.WriteString("        }\n")
			b.WriteString("        try_files $uri $uri/ /index.php?$query_string;\n")
			b.WriteString("        location ~ \\.php$ {\n")
			writeFastCGIDirectives(&b, spec.SocketPath, "            ")
			b.WriteString("        }\n")
		default:
			writeProxyDirectives(&b, spec.SocketPath, spec.ListenPort, "        ")
		}
		b.WriteString("    }\n")
	}

	// Main runtime location handling.
	b.WriteString("\n")
	switch spec.RuntimeType {
	case agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC:
		b.WriteString("    root " + docroot + ";\n")
		b.WriteString("    index index.html index.htm;\n\n")
		b.WriteString("    location / {\n")
		b.WriteString("        try_files $uri $uri/ =404;\n")
		b.WriteString("    }\n")
	case agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PHP:
		b.WriteString("    root " + docroot + ";\n")
		b.WriteString("    index index.php index.html index.htm;\n\n")
		b.WriteString("    location / {\n")
		b.WriteString("        try_files $uri $uri/ /index.php?$query_string;\n")
		b.WriteString("    }\n\n")
		b.WriteString("    location ~ \\.php$ {\n")
		writeFastCGIDirectives(&b, spec.SocketPath, "        ")
		b.WriteString("    }\n")
	default:
		b.WriteString("    location / {\n")
		writeProxyDirectives(&b, spec.SocketPath, spec.ListenPort, "        ")
		b.WriteString("    }\n")
	}

	b.WriteString("}\n")
	return b.String(), nil
}

// RenderSuspendedPageHTML renders an HTML-escaped 503 Account Suspended or
// 509 Bandwidth Limit Exceeded page using Go's context-aware html/template.
func RenderSuspendedPageHTML(spec SuspendedVhostSpec) (string, error) {
	if err := ValidateUsername(spec.Username); err != nil {
		return "", err
	}
	if err := ValidateHostingDomainName(spec.Domain); err != nil {
		return "", err
	}

	var statusCode int
	var title string
	var defaultReason string
	switch spec.TemplateKind {
	case agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503:
		statusCode = 503
		title = "Account Suspended"
		defaultReason = "This hosting account has been suspended. Please contact your hosting provider for assistance."
	case agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_BANDWIDTH_EXCEEDED_509:
		statusCode = 509
		title = "Bandwidth Limit Exceeded"
		defaultReason = "This website has temporarily exceeded its monthly bandwidth allocation. Please contact your hosting provider or try again later."
	default:
		return "", fmt.Errorf("%w: invalid suspended template_kind %v (must be 503 or 509)", ErrInvalidInput, spec.TemplateKind)
	}

	companyName := "Hosting Provider"
	reason := defaultReason
	primaryColor := "#2563eb"
	var supportURL, supportEmail, logoURL string

	if b := spec.Branding; b != nil {
		if v := strings.TrimSpace(b.GetCompanyName()); v != "" {
			if hasControlChars(v) {
				return "", fmt.Errorf("%w: branding.company_name contains control characters", ErrInvalidInput)
			}
			companyName = v
		}
		if v := strings.TrimSpace(b.GetReason()); v != "" {
			if hasControlChars(v) {
				return "", fmt.Errorf("%w: branding.reason contains control characters", ErrInvalidInput)
			}
			reason = v
		}
		if v := strings.TrimSpace(b.GetSupportEmail()); v != "" {
			if hasControlChars(v) {
				return "", fmt.Errorf("%w: branding.support_email contains control characters", ErrInvalidInput)
			}
			supportEmail = v
		}
		if v := strings.TrimSpace(b.GetPrimaryColor()); v != "" {
			if !reHexColor.MatchString(v) {
				return "", fmt.Errorf("%w: branding.primary_color %q must be a valid hex color (#RGB or #RRGGBB)", ErrInvalidInput, v)
			}
			primaryColor = v
		}
		if v := strings.TrimSpace(b.GetSupportUrl()); v != "" {
			if err := validateSafeHTTPURL("branding.support_url", v); err != nil {
				return "", err
			}
			supportURL = v
		}
		if v := strings.TrimSpace(b.GetLogoUrl()); v != "" {
			if err := validateSafeHTTPURL("branding.logo_url", v); err != nil {
				return "", err
			}
			logoURL = v
		}
	}

	data := suspendedPageTemplateData{
		StatusCode:   statusCode,
		Title:        title,
		Domain:       spec.Domain,
		CompanyName:  companyName,
		Reason:       reason,
		SupportURL:   supportURL,
		SupportEmail: supportEmail,
		LogoURL:      logoURL,
		PrimaryColor: template.CSS(primaryColor), // safe: strictly validated by reHexColor
	}

	var buf bytes.Buffer
	if err := suspendedPageTemplate.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("render suspended HTML template: %w", err)
	}
	return buf.String(), nil
}

// RenderSuspendedNginxConfig renders the Nginx server block returning 503 or 509
// with the branded HTML page stored under htmlDir/<domain>.html.
func RenderSuspendedNginxConfig(spec SuspendedVhostSpec, htmlDir string) (string, error) {
	if err := ValidateUsername(spec.Username); err != nil {
		return "", err
	}
	if err := ValidateHostingDomainName(spec.Domain); err != nil {
		return "", err
	}
	if err := validateNginxSafePath("suspended_html_dir", htmlDir); err != nil {
		return "", err
	}
	htmlDir = filepath.Clean(htmlDir)

	var statusCode int
	switch spec.TemplateKind {
	case agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_ACCOUNT_SUSPENDED_503:
		statusCode = 503
	case agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_BANDWIDTH_EXCEEDED_509:
		statusCode = 509
	default:
		return "", fmt.Errorf("%w: invalid suspended template_kind %v", ErrInvalidInput, spec.TemplateKind)
	}

	serverNames := []string{spec.Domain}
	seen := map[string]struct{}{spec.Domain: {}}
	for _, alias := range spec.AliasDomains {
		if err := ValidateHostingDomainName(alias); err != nil {
			return "", fmt.Errorf("alias_domain: %w", err)
		}
		if _, dup := seen[alias]; !dup {
			seen[alias] = struct{}{}
			serverNames = append(serverNames, alias)
		}
	}
	serverNameLine := strings.Join(serverNames, " ")
	statusStr := strconv.Itoa(statusCode)
	pageURI := "/" + spec.Domain + ".html"

	homeDir := strings.TrimSpace(spec.HomeDir)
	if homeDir == "" {
		homeDir = filepath.Join(DefaultHomeRoot, spec.Username)
	}
	if err := validateNginxSafePath("home_dir", homeDir); err != nil {
		return "", err
	}
	homeDir = filepath.Clean(homeDir)

	sslRoot := filepath.Join(homeDir, "ssl")
	certPath := strings.TrimSpace(spec.TLSCertPath)
	keyPath := strings.TrimSpace(spec.TLSKeyPath)
	if spec.TLSEnabled {
		if certPath == "" && keyPath == "" {
			certPath, keyPath = DefaultUserSSLCertPaths(homeDir, spec.Domain)
		}
		if err := validateNginxSafePath("tls_cert_path", certPath); err != nil {
			return "", err
		}
		if err := validateNginxSafePath("tls_key_path", keyPath); err != nil {
			return "", err
		}
		certPath = filepath.Clean(certPath)
		keyPath = filepath.Clean(keyPath)
		if !isStrictSubpath(sslRoot, certPath) || !isStrictSubpath(sslRoot, keyPath) {
			return "", fmt.Errorf("%w: TLS certificate and key paths must reside strictly beneath %s", ErrInvalidInput, sslRoot)
		}
	}

	writeSuspendedServer := func(b *strings.Builder, tls bool) {
		b.WriteString("server {\n")
		if tls {
			b.WriteString("    listen 443 ssl http2;\n")
			b.WriteString("    listen [::]:443 ssl http2;\n")
		} else {
			b.WriteString("    listen 80;\n")
			b.WriteString("    listen [::]:80;\n")
		}
		b.WriteString("    server_name " + serverNameLine + ";\n")
		if tls {
			b.WriteString("    ssl_certificate " + certPath + ";\n")
			b.WriteString("    ssl_certificate_key " + keyPath + ";\n")
			b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
		}
		b.WriteString("\n    root " + htmlDir + ";\n")
		b.WriteString("    error_page " + statusStr + " " + pageURI + ";\n\n")
		b.WriteString("    location = " + pageURI + " {\n")
		b.WriteString("        internal;\n")
		b.WriteString("        default_type text/html;\n")
		b.WriteString("        add_header Cache-Control \"no-store\" always;\n")
		if statusCode == 503 {
			b.WriteString("        add_header Retry-After \"3600\" always;\n")
		}
		b.WriteString("    }\n\n")
		b.WriteString("    location / {\n")
		b.WriteString("        return " + statusStr + ";\n")
		b.WriteString("    }\n")
		b.WriteString("}\n")
	}

	var b strings.Builder
	b.WriteString(suspendedVhostMarker + "\n")
	b.WriteString(fmt.Sprintf("# Managed by Hoist Panel node-agent (suspended: %d, user: %s, domain: %s) - DO NOT EDIT MANUALLY\n",
		statusCode, spec.Username, spec.Domain))
	writeSuspendedServer(&b, false)
	if spec.TLSEnabled {
		b.WriteString("\n")
		writeSuspendedServer(&b, true)
	}
	return b.String(), nil
}

// ApplyDomainVhost validates spec, stages any htpasswd files and the Nginx vhost,
// runs `nginx -t` BEFORE atomic cutover (rolling back staged config on failure),
// and reloads Nginx.
func (m *Manager) ApplyDomainVhost(ctx context.Context, spec DomainVhostSpec) error {
	_, _, err := m.applyDomainVhostInternal(ctx, spec)
	return err
}

func (m *Manager) applyDomainVhostInternal(ctx context.Context, spec DomainVhostSpec) (vhostPath string, configSHA string, err error) {
	if err := ValidateUsername(spec.Username); err != nil {
		return "", "", err
	}
	if err := ValidateHostingDomainName(spec.Domain); err != nil {
		return "", "", err
	}
	if err := ValidateDocrootRelpath(spec.DocrootRelpath); err != nil {
		return "", "", err
	}

	resolved := spec
	if strings.TrimSpace(resolved.HomeDir) == "" {
		resolved.HomeDir = m.UserHomeDir(spec.Username)
	}
	if strings.TrimSpace(resolved.SocketDir) == "" {
		resolved.SocketDir = m.UserSocketDir(spec.Username)
	}
	if strings.TrimSpace(resolved.ACMEChallengeRoot) == "" && strings.TrimSpace(m.ACMEChallengeRoot) != "" {
		resolved.ACMEChallengeRoot = m.ACMEChallengeRoot
	}
	if resolved.RuntimeType == agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PHP && strings.TrimSpace(resolved.SocketPath) == "" {
		minor, err := NormalizePHPVersion(resolved.RuntimeVersion)
		if err != nil {
			return "", "", err
		}
		resolved.SocketPath = m.PHPFPMUserSocketPath(resolved.Username, minor)
	}

	// Enforce symlink-safe docroot confinement inside /home/<username>.
	docroot := filepath.Clean(filepath.Join(resolved.HomeDir, resolved.DocrootRelpath))
	if err := verifyPathWithinHomeNoSymlinkEscape(resolved.HomeDir, docroot); err != nil {
		return "", "", err
	}

	// Enforce symlink-safe TLS certificate/key confinement inside /home/<username>/ssl/.
	if resolved.TLSEnabled {
		sslRoot := filepath.Join(resolved.HomeDir, "ssl")
		certPath := strings.TrimSpace(resolved.TLSCertPath)
		keyPath := strings.TrimSpace(resolved.TLSKeyPath)
		if certPath == "" && keyPath == "" {
			certPath, keyPath = DefaultUserSSLCertPaths(resolved.HomeDir, resolved.Domain)
		}
		if err := verifyPathWithinHomeNoSymlinkEscape(sslRoot, certPath); err != nil {
			return "", "", err
		}
		if err := verifyPathWithinHomeNoSymlinkEscape(sslRoot, keyPath); err != nil {
			return "", "", err
		}
	}

	// Prepare dir_privacy htpasswd entries (written only AFTER nginx -t succeeds).
	htpasswdContents := make(map[string]string)
	htpasswdPaths := make(map[string]string)
	for i, sr := range resolved.SecurityRules {
		if sr == nil || !sr.GetEnabled() || sr.GetKind() != "dir_privacy" {
			continue
		}
		if err := validateDomainSecurityRule(sr); err != nil {
			return "", "", fmt.Errorf("security_rules[%d]: %w", i, err)
		}
		p := sr.GetPathPrefix()
		if _, exists := htpasswdPaths[p]; !exists {
			sum := sha256.Sum256([]byte(p))
			filename := fmt.Sprintf("%s-%s.htpasswd", resolved.Domain, hex.EncodeToString(sum[:8]))
			htpasswdPaths[p] = filepath.Join(m.htpasswdRoot(), resolved.Username, filename)
		}
		htpasswdContents[p] += strings.TrimSpace(sr.GetValue()) + "\n"
	}

	rendered, err := RenderDomainVhost(resolved, htpasswdPaths)
	if err != nil {
		return "", "", err
	}

	vhostFile := HostingVhostFilename(resolved.Username, resolved.Domain)
	webGID := m.resolveWebGID()
	postValidate := func() error {
		if len(htpasswdContents) == 0 {
			return nil
		}
		htDir := filepath.Join(m.htpasswdRoot(), resolved.Username)
		if err := os.MkdirAll(filepath.Dir(htDir), 0o755); err != nil {
			return fmt.Errorf("create htpasswd root: %w", err)
		}
		if err := ensureDirWithMode(htDir, 0o750, m.chown, 0, webGID); err != nil {
			return fmt.Errorf("ensure htpasswd dir: %w", err)
		}
		for p, body := range htpasswdContents {
			if err := writeFileAtomic(htpasswdPaths[p], []byte(body), 0o640, m.chown, 0, webGID); err != nil {
				return fmt.Errorf("write htpasswd %s: %w", htpasswdPaths[p], err)
			}
		}
		return nil
	}

	return m.stageValidatePromoteNginx(ctx, vhostFile, rendered, postValidate)
}

// RenderSuspendedVhost renders an HTML-escaped 503/509 suspended page and vhost,
// validates the vhost via `nginx -t` BEFORE atomic cutover, promotes both files
// atomically on success, and reloads Nginx (rolling back staged config on failure).
func (m *Manager) RenderSuspendedVhost(ctx context.Context, spec SuspendedVhostSpec) error {
	resolved := spec
	if strings.TrimSpace(resolved.HomeDir) == "" {
		resolved.HomeDir = m.UserHomeDir(spec.Username)
	}

	htmlContent, err := RenderSuspendedPageHTML(resolved)
	if err != nil {
		return err
	}

	if resolved.TLSEnabled {
		sslRoot := filepath.Join(filepath.Clean(resolved.HomeDir), "ssl")
		certPath := strings.TrimSpace(resolved.TLSCertPath)
		keyPath := strings.TrimSpace(resolved.TLSKeyPath)
		if certPath == "" && keyPath == "" {
			certPath, keyPath = DefaultUserSSLCertPaths(resolved.HomeDir, resolved.Domain)
		}
		if err := validateNginxSafePath("tls_cert_path", certPath); err != nil {
			return err
		}
		if err := validateNginxSafePath("tls_key_path", keyPath); err != nil {
			return err
		}
		certPath = filepath.Clean(certPath)
		keyPath = filepath.Clean(keyPath)
		if !isStrictSubpath(sslRoot, certPath) || !isStrictSubpath(sslRoot, keyPath) {
			return fmt.Errorf("%w: TLS certificate and key paths must reside strictly beneath %s", ErrInvalidInput, sslRoot)
		}
		if err := verifyPathWithinHomeNoSymlinkEscape(sslRoot, certPath); err != nil {
			return err
		}
		if err := verifyPathWithinHomeNoSymlinkEscape(sslRoot, keyPath); err != nil {
			return err
		}
		resolved.TLSCertPath = certPath
		resolved.TLSKeyPath = keyPath
	}

	userHTMLDir := filepath.Join(m.suspendedPageDir(), resolved.Username)
	vhostContent, err := RenderSuspendedNginxConfig(resolved, userHTMLDir)
	if err != nil {
		return err
	}

	htmlPath := filepath.Join(userHTMLDir, resolved.Domain+".html")
	postValidate := func() error {
		if err := os.MkdirAll(userHTMLDir, 0o755); err != nil {
			return fmt.Errorf("create suspended html dir %s: %w", userHTMLDir, err)
		}
		if err := writeFileAtomic(htmlPath, []byte(htmlContent), 0o644, m.chown, 0, 0); err != nil {
			return fmt.Errorf("write suspended html %s: %w", htmlPath, err)
		}
		return nil
	}

	vhostFile := HostingVhostFilename(resolved.Username, resolved.Domain)
	_, _, err = m.stageValidatePromoteNginx(ctx, vhostFile, vhostContent, postValidate)
	return err
}

// ValidateNginxConfig writes content into an isolated per-call temp staging directory
// and executes `nginx -t -c <wrapper>` via argv-only exec, removing all temporary artifacts afterward.
func (m *Manager) ValidateNginxConfig(ctx context.Context, name, content string) error {
	if strings.ContainsRune(content, '\x00') {
		return fmt.Errorf("%w: nginx config contains NUL byte", ErrInvalidInput)
	}
	stagingDir := m.nginxStagingDir()
	if err := os.MkdirAll(stagingDir, 0o750); err != nil {
		return fmt.Errorf("create nginx staging dir %s: %w", stagingDir, err)
	}
	safeName := strings.TrimSuffix(filepath.Base(name), ".conf")
	callDir, err := os.MkdirTemp(stagingDir, ".validate-*")
	if err != nil {
		return fmt.Errorf("create nginx validate temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(callDir) }()

	stagedPath := filepath.Join(callDir, safeName+".validate.conf")
	if err := writeFileAtomic(stagedPath, []byte(content), 0o644, m.chown, 0, 0); err != nil {
		return fmt.Errorf("write staged nginx config: %w", err)
	}

	return m.runIsolatedNginxTest(ctx, callDir, safeName, stagedPath)
}

func (m *Manager) stageValidatePromoteNginx(ctx context.Context, vhostFile, content string, postValidate func() error) (string, string, error) {
	if strings.ContainsRune(content, '\x00') {
		return "", "", fmt.Errorf("%w: nginx config contains NUL byte", ErrInvalidInput)
	}
	m.nginxMu.Lock()
	defer m.nginxMu.Unlock()

	stagingDir := m.nginxStagingDir()
	if err := os.MkdirAll(stagingDir, 0o750); err != nil {
		return "", "", fmt.Errorf("create nginx staging dir %s: %w", stagingDir, err)
	}

	callDir, err := os.MkdirTemp(stagingDir, ".stage-*")
	if err != nil {
		return "", "", fmt.Errorf("create nginx staging call dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(callDir) }()

	stagedPath := filepath.Join(callDir, vhostFile)
	if err := writeFileAtomic(stagedPath, []byte(content), 0o644, m.chown, 0, 0); err != nil {
		return "", "", fmt.Errorf("write staged nginx vhost: %w", err)
	}

	// Validate staged config with nginx -t BEFORE touching live vhost or auxiliary files.
	if err := m.runIsolatedNginxTest(ctx, callDir, strings.TrimSuffix(vhostFile, ".conf"), stagedPath); err != nil {
		return "", "", err
	}

	if postValidate != nil {
		if err := postValidate(); err != nil {
			return "", "", err
		}
	}

	liveDir := m.nginxConfDir()
	if err := os.MkdirAll(liveDir, 0o755); err != nil {
		return "", "", fmt.Errorf("create nginx live dir %s: %w", liveDir, err)
	}
	livePath := filepath.Join(liveDir, vhostFile)

	// Snapshot prior live config (if any) so reload failure rolls back cleanly.
	prevBytes, prevErr := os.ReadFile(livePath)
	hadPrev := prevErr == nil

	if err := os.Rename(stagedPath, livePath); err != nil {
		if errors.Is(err, syscall.EXDEV) {
			if werr := writeFileAtomic(livePath, []byte(content), 0o644, m.chown, 0, 0); werr != nil {
				return "", "", fmt.Errorf("promote nginx vhost across devices: %w", werr)
			}
		} else {
			return "", "", fmt.Errorf("promote nginx vhost: %w", err)
		}
	}

	nginxBin := m.binaryOrDefault(m.NginxBinary, "nginx")
	if _, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: nginxBin,
		Args:   []string{"-s", "reload"},
	}); err != nil {
		// Roll back live vhost on reload failure.
		if hadPrev {
			_ = writeFileAtomic(livePath, prevBytes, 0o644, m.chown, 0, 0)
		} else {
			_ = os.Remove(livePath)
		}
		return "", "", fmt.Errorf("nginx -s reload: %w", err)
	}

	sum := sha256.Sum256([]byte(content))
	return livePath, hex.EncodeToString(sum[:]), nil
}

func (m *Manager) runIsolatedNginxTest(ctx context.Context, stagingDir, name, stagedPath string) error {
	testDir, err := os.MkdirTemp(stagingDir, ".nginx-test-*")
	if err != nil {
		return fmt.Errorf("create nginx test temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(testDir) }()

	wrapperPath := filepath.Join(testDir, name+".test.conf")
	pidPath := filepath.Join(testDir, name+".test.pid")
	errLogPath := filepath.Join(testDir, name+".test.err.log")
	tmpSubdir := filepath.Join(testDir, "tmp")

	for _, sub := range []string{"body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		if err := os.MkdirAll(filepath.Join(tmpSubdir, sub), 0o750); err != nil {
			return fmt.Errorf("create nginx test temp dir: %w", err)
		}
	}

	wrapper := fmt.Sprintf(
		"pid %s;\nerror_log %s;\nevents {}\nhttp {\n    access_log off;\n    client_body_temp_path %s;\n    proxy_temp_path %s;\n    fastcgi_temp_path %s;\n    uwsgi_temp_path %s;\n    scgi_temp_path %s;\n    include %s;\n}\n",
		pidPath,
		errLogPath,
		filepath.Join(tmpSubdir, "body"),
		filepath.Join(tmpSubdir, "proxy"),
		filepath.Join(tmpSubdir, "fastcgi"),
		filepath.Join(tmpSubdir, "uwsgi"),
		filepath.Join(tmpSubdir, "scgi"),
		stagedPath,
	)
	if err := writeFileAtomic(wrapperPath, []byte(wrapper), 0o644, m.chown, 0, 0); err != nil {
		return fmt.Errorf("write nginx test wrapper: %w", err)
	}

	nginxBin := m.binaryOrDefault(m.NginxBinary, "nginx")
	res, err := m.runner().Run(ctx, ops.CommandSpec{
		Binary: nginxBin,
		Args:   []string{"-t", "-c", wrapperPath},
	})
	if err != nil {
		detail := strings.TrimSpace(res.Stderr)
		if detail != "" {
			return fmt.Errorf("nginx -t validation failed (%s): %w", detail, err)
		}
		return fmt.Errorf("nginx -t validation failed: %w", err)
	}
	return nil
}

// RemoveDomainVhost removes a managed domain vhost and reloads Nginx if removed.
func (m *Manager) RemoveDomainVhost(ctx context.Context, username, domain string) (string, bool, error) {
	if err := ValidateUsername(username); err != nil {
		return "", false, err
	}
	if err := ValidateHostingDomainName(domain); err != nil {
		return "", false, err
	}

	vhostFile := HostingVhostFilename(username, domain)
	livePath := filepath.Join(m.nginxConfDir(), vhostFile)

	removed := false
	if err := os.Remove(livePath); err == nil {
		removed = true
	} else if !os.IsNotExist(err) {
		return "", false, fmt.Errorf("remove vhost %s: %w", livePath, err)
	}

	// Also clean up any suspended backup, suspended HTML page, and domain htpasswd files.
	_ = os.Remove(m.suspendedBackupPath(username, domain))
	_ = os.Remove(filepath.Join(m.suspendedPageDir(), username, domain+".html"))
	if matches, globErr := filepath.Glob(filepath.Join(m.htpasswdRoot(), username, domain+"-*.htpasswd")); globErr == nil {
		for _, match := range matches {
			_ = os.Remove(match)
		}
	}

	if removed {
		nginxBin := m.binaryOrDefault(m.NginxBinary, "nginx")
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: nginxBin,
			Args:   []string{"-t"},
		}); err != nil {
			return livePath, true, fmt.Errorf("nginx -t after remove: %w", err)
		}
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: nginxBin,
			Args:   []string{"-s", "reload"},
		}); err != nil {
			return livePath, true, fmt.Errorf("nginx -s reload after remove: %w", err)
		}
	}

	return livePath, removed, nil
}

// ApplyHostingDomainVhost implements the HostingOps ApplyHostingDomainVhost RPC:
// provisions/updates the domain's PHP-FPM pool or non-PHP systemd service unit
// and atomically validates and applies (or removes) its Nginx vhost.
func (m *Manager) ApplyHostingDomainVhost(ctx context.Context, req *agentv1.ApplyHostingDomainVhostRequest) (*agentv1.ApplyHostingDomainVhostResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: request is nil", ErrInvalidInput)
	}
	username := req.GetUsername()
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if err := ValidateUID(req.GetUid()); err != nil {
		return nil, err
	}
	if err := validateDomainID(req.GetDomainId()); err != nil {
		return nil, err
	}
	if err := ValidateHostingDomainName(req.GetDomain()); err != nil {
		return nil, err
	}

	if req.GetRemove() {
		vhostPath, vhostRemoved, err := m.RemoveDomainVhost(ctx, username, req.GetDomain())
		if err != nil {
			return nil, err
		}
		unitRemoved, err := m.RemoveUserAppUnit(ctx, username, req.GetDomainId())
		if err != nil {
			return nil, err
		}
		return &agentv1.ApplyHostingDomainVhostResponse{
			DomainId:  req.GetDomainId(),
			Domain:    req.GetDomain(),
			VhostPath: vhostPath,
			Removed:   vhostRemoved || unitRemoved,
		}, nil
	}

	if err := ValidateDocrootRelpath(req.GetDocrootRelpath()); err != nil {
		return nil, err
	}

	homeDir := m.UserHomeDir(username)
	docroot := filepath.Clean(filepath.Join(homeDir, req.GetDocrootRelpath()))

	var runtimeUnitName string
	socketPath := strings.TrimSpace(req.GetSocketPath())
	listenPort := req.GetListenPort()

	switch req.GetRuntimeType() {
	case agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_STATIC:
	case agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PHP:
		minor, err := NormalizePHPVersion(req.GetRuntimeVersion())
		if err != nil {
			return nil, err
		}
		if socketPath == "" {
			socketPath = m.PHPFPMUserSocketPath(username, minor)
		}
		var memMB int64
		if req.GetSliceLimits() != nil {
			memMB = req.GetSliceLimits().GetMemoryMb()
		}
		if err := m.EnsurePHPFPMUserPool(ctx, PHPFPMUserPoolSpec{
			Username:    username,
			UID:         req.GetUid(),
			GID:         req.GetUid(),
			PHPVersion:  minor,
			MemoryMB:    memMB,
			ShellAccess: req.GetShellAccess(),
			HomeDir:     homeDir,
			SocketPath:  socketPath,
		}); err != nil {
			return nil, err
		}
		runtimeUnitName = PHPFPMUserUnitName(username, minor)
	case agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_NODEJS,
		agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_PYTHON,
		agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_GO,
		agentv1.HostingRuntimeType_HOSTING_RUNTIME_TYPE_DOTNET:
		if socketPath == "" && listenPort == 0 {
			socketPath = filepath.Join(m.UserSocketDir(username), req.GetDomainId()+".sock")
		}
		if len(req.GetEntryArgv()) > 0 {
			if err := m.ApplyUserAppUnit(ctx, UserAppUnitSpec{
				Username:    username,
				UID:         req.GetUid(),
				GID:         req.GetUid(),
				DomainID:    req.GetDomainId(),
				RuntimeType: req.GetRuntimeType(),
				HomeDir:     homeDir,
				WorkingDir:  docroot,
				EntryArgv:   req.GetEntryArgv(),
				SocketPath:  socketPath,
				ListenPort:  listenPort,
				Env:         req.GetEnv(),
			}); err != nil {
				return nil, err
			}
			runtimeUnitName = UserAppUnitName(username, req.GetDomainId())
		}
	default:
		return nil, fmt.Errorf("%w: unsupported runtime_type %v", ErrInvalidInput, req.GetRuntimeType())
	}

	vhostPath, configSHA, err := m.applyDomainVhostInternal(ctx, DomainVhostSpec{
		Username:       username,
		UID:            req.GetUid(),
		DomainID:       req.GetDomainId(),
		Domain:         req.GetDomain(),
		AliasDomains:   req.GetAliasDomains(),
		Kind:           req.GetKind(),
		HomeDir:        homeDir,
		DocrootRelpath: req.GetDocrootRelpath(),
		RuntimeType:    req.GetRuntimeType(),
		RuntimeVersion: req.GetRuntimeVersion(),
		SocketPath:     socketPath,
		ListenPort:     listenPort,
		ForceHTTPS:     req.GetForceHttps(),
		TLSEnabled:     req.GetTlsEnabled(),
		TLSCertPath:    req.GetTlsCertPath(),
		TLSKeyPath:     req.GetTlsKeyPath(),
		Redirects:      req.GetRedirects(),
		SecurityRules:  req.GetSecurityRules(),
	})
	if err != nil {
		return nil, err
	}

	return &agentv1.ApplyHostingDomainVhostResponse{
		DomainId:        req.GetDomainId(),
		Domain:          req.GetDomain(),
		VhostPath:       vhostPath,
		ConfigSha256:    configSHA,
		RuntimeUnitName: runtimeUnitName,
		SocketPath:      socketPath,
		ListenPort:      listenPort,
		Applied:         true,
	}, nil
}

// --- Default Manager Hook Implementations (Suspend / Unsuspend / Terminate) ---

func (m *Manager) suspendedBackupPath(username, domain string) string {
	return filepath.Join(m.nginxStagingDir(), "suspended-backups", HostingVhostFilename(username, domain))
}

func (m *Manager) discoverUserDomains(username string) []string {
	prefix := "hoist-" + username + "-"
	seen := make(map[string]struct{})
	scanDir := func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".conf") {
				dom := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".conf")
				if ValidateHostingDomainName(dom) == nil {
					seen[dom] = struct{}{}
				}
			}
		}
	}
	scanDir(m.nginxConfDir())
	scanDir(filepath.Join(m.nginxStagingDir(), "suspended-backups"))

	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func (m *Manager) suspendUserVhostsDefault(ctx context.Context, req *agentv1.SetHostingUserSuspendedRequest) (int32, error) {
	username := req.GetUsername()
	domains := req.GetDomains()
	if len(domains) == 0 {
		domains = m.discoverUserDomains(username)
	}

	var updated int32
	if req.GetSuspended() {
		homeDir := m.UserHomeDir(username)
		for _, domain := range domains {
			if err := ValidateHostingDomainName(domain); err != nil {
				return updated, err
			}
			// Preserve active vhost config and alias server_names before swapping to suspended vhost.
			var preservedAliases []string
			livePath := filepath.Join(m.nginxConfDir(), HostingVhostFilename(username, domain))
			if raw, err := os.ReadFile(livePath); err == nil {
				preservedAliases = extractServerNameAliases(string(raw), domain)
				if !strings.Contains(string(raw), suspendedVhostMarker) {
					if err := writeFileAtomic(m.suspendedBackupPath(username, domain), raw, 0o644, m.chown, 0, 0); err != nil {
						return updated, fmt.Errorf("backup active vhost %s: %w", domain, err)
					}
				}
			}

			spec := SuspendedVhostSpec{
				Username:     username,
				Domain:       domain,
				AliasDomains: preservedAliases,
				HomeDir:      homeDir,
				TemplateKind: req.GetTemplateKind(),
				Branding:     req.GetBranding(),
			}
			sslRoot := filepath.Join(filepath.Clean(homeDir), "ssl")
			certPath, keyPath := DefaultUserSSLCertPaths(homeDir, domain)
			if verifyPathWithinHomeNoSymlinkEscape(sslRoot, certPath) == nil &&
				verifyPathWithinHomeNoSymlinkEscape(sslRoot, keyPath) == nil {
				if info1, err1 := os.Lstat(certPath); err1 == nil && info1.Mode().IsRegular() {
					if info2, err2 := os.Lstat(keyPath); err2 == nil && info2.Mode().IsRegular() {
						spec.TLSEnabled = true
						spec.TLSCertPath = certPath
						spec.TLSKeyPath = keyPath
					}
				}
			}
			if err := m.RenderSuspendedVhost(ctx, spec); err != nil {
				return updated, err
			}
			updated++
		}
		return updated, nil
	}

	// Unsuspend: restore backed-up active vhosts or remove suspended-only vhosts.
	for _, domain := range domains {
		if err := ValidateHostingDomainName(domain); err != nil {
			return updated, err
		}
		backupPath := m.suspendedBackupPath(username, domain)
		if raw, err := os.ReadFile(backupPath); err == nil {
			vhostFile := HostingVhostFilename(username, domain)
			if _, _, err := m.stageValidatePromoteNginx(ctx, vhostFile, string(raw), nil); err != nil {
				return updated, fmt.Errorf("restore active vhost %s: %w", domain, err)
			}
			_ = os.Remove(backupPath)
			_ = os.Remove(filepath.Join(m.suspendedPageDir(), username, domain+".html"))
			updated++
			continue
		}

		livePath := filepath.Join(m.nginxConfDir(), HostingVhostFilename(username, domain))
		if raw, err := os.ReadFile(livePath); err == nil && strings.Contains(string(raw), suspendedVhostMarker) {
			if _, removed, err := m.RemoveDomainVhost(ctx, username, domain); err != nil {
				return updated, err
			} else if removed {
				updated++
			}
		}
	}
	return updated, nil
}

func (m *Manager) removeUserVhostsAndRuntimesDefault(ctx context.Context, username string, explicitDomains []string) (vhostsRemoved int32, unitsRemoved int32, err error) {
	seen := make(map[string]struct{})
	for _, d := range explicitDomains {
		if err := ValidateHostingDomainName(d); err != nil {
			return 0, 0, err
		}
		seen[d] = struct{}{}
	}
	for _, d := range m.discoverUserDomains(username) {
		seen[d] = struct{}{}
	}

	domains := make([]string, 0, len(seen))
	for d := range seen {
		domains = append(domains, d)
	}
	sort.Strings(domains)

	for _, domain := range domains {
		livePath := filepath.Join(m.nginxConfDir(), HostingVhostFilename(username, domain))
		if err := os.Remove(livePath); err == nil {
			vhostsRemoved++
		} else if !os.IsNotExist(err) {
			return vhostsRemoved, 0, fmt.Errorf("remove vhost %s: %w", livePath, err)
		}
		_ = os.Remove(m.suspendedBackupPath(username, domain))
	}

	_ = os.RemoveAll(filepath.Join(m.suspendedPageDir(), username))
	_ = os.RemoveAll(filepath.Join(m.htpasswdRoot(), username))

	if vhostsRemoved > 0 {
		nginxBin := m.binaryOrDefault(m.NginxBinary, "nginx")
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: nginxBin,
			Args:   []string{"-t"},
		}); err != nil {
			return vhostsRemoved, 0, fmt.Errorf("nginx -t after user vhost cleanup: %w", err)
		}
		if _, err := m.runner().Run(ctx, ops.CommandSpec{
			Binary: nginxBin,
			Args:   []string{"-s", "reload"},
		}); err != nil {
			return vhostsRemoved, 0, fmt.Errorf("nginx -s reload after user vhost cleanup: %w", err)
		}
	}

	unitsRemoved, err = m.removeUserRuntimeUnits(ctx, username)
	if err != nil {
		return vhostsRemoved, unitsRemoved, err
	}
	return vhostsRemoved, unitsRemoved, nil
}

// --- Nginx Validation & Directive Writing Helpers ---

func extractServerNameAliases(vhostConf, primaryDomain string) []string {
	seen := map[string]struct{}{primaryDomain: {}}
	var aliases []string
	for _, line := range strings.Split(vhostConf, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "server_name ") {
			continue
		}
		body := strings.TrimSuffix(strings.TrimPrefix(trimmed, "server_name "), ";")
		for _, tok := range strings.Fields(body) {
			if _, ok := seen[tok]; ok {
				continue
			}
			if ValidateHostingDomainName(tok) == nil {
				seen[tok] = struct{}{}
				aliases = append(aliases, tok)
			}
		}
	}
	return aliases
}

func hasNginxForbiddenChars(s string) bool {
	if hasControlChars(s) {
		return true
	}
	return strings.ContainsAny(s, ";\"'{}$`\\")
}

func validateNginxSafePath(field, p string) error {
	if err := validateSafeAbsolutePath(p); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	if hasNginxForbiddenChars(p) || strings.ContainsAny(p, " \t") {
		return fmt.Errorf("%w: %s %q contains forbidden Nginx characters", ErrInvalidInput, field, p)
	}
	return nil
}

func validateSafeHTTPURL(field, raw string) error {
	if hasControlChars(raw) {
		return fmt.Errorf("%w: %s contains forbidden control characters", ErrInvalidInput, field)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: %s %q must be an http or https URL", ErrInvalidInput, field, raw)
	}
	return nil
}

func validateDomainRedirect(r *agentv1.HostingDomainRedirect) error {
	src := r.GetSourcePath()
	if !reNginxLocPath.MatchString(src) || strings.Contains(src, "..") || hasNginxForbiddenChars(src) {
		return fmt.Errorf("%w: invalid source_path %q", ErrInvalidInput, src)
	}
	target := r.GetTargetUrl()
	if target == "" || hasNginxForbiddenChars(target) || strings.ContainsAny(target, " \t") {
		return fmt.Errorf("%w: invalid target_url %q", ErrInvalidInput, target)
	}
	if !strings.HasPrefix(target, "/") {
		if err := validateSafeHTTPURL("target_url", target); err != nil {
			return err
		}
	}
	switch r.GetStatusCode() {
	case 301, 302, 307, 308:
	default:
		return fmt.Errorf("%w: invalid redirect status_code %d", ErrInvalidInput, r.GetStatusCode())
	}
	return nil
}

func validateDomainSecurityRule(sr *agentv1.HostingDomainSecurityRule) error {
	prefix := sr.GetPathPrefix()
	if !reNginxLocPath.MatchString(prefix) || strings.Contains(prefix, "..") || hasNginxForbiddenChars(prefix) {
		return fmt.Errorf("%w: invalid path_prefix %q", ErrInvalidInput, prefix)
	}
	val := sr.GetValue()
	if val == "" || strings.ContainsAny(val, "\x00\n\r") {
		return fmt.Errorf("%w: invalid security rule value", ErrInvalidInput)
	}
	switch sr.GetKind() {
	case "ip_deny", "ip_allow":
		if _, err := netip.ParsePrefix(val); err != nil {
			if addr, err2 := netip.ParseAddr(val); err2 != nil || addr.Zone() != "" {
				return fmt.Errorf("%w: invalid IP/CIDR %q", ErrInvalidInput, val)
			}
		}
	case "dir_privacy":
		if hasControlChars(val) || !reHtpasswdLine.MatchString(strings.TrimSpace(val)) {
			return fmt.Errorf("%w: invalid dir_privacy htpasswd entry", ErrInvalidInput)
		}
	default:
		return fmt.Errorf("%w: unsupported security rule kind %q", ErrInvalidInput, sr.GetKind())
	}
	return nil
}

func writeHostingACMELocation(b *strings.Builder, acmeRoot string) {
	b.WriteString("    location ^~ /.well-known/acme-challenge/ {\n")
	b.WriteString("        allow all;\n")
	b.WriteString("        auth_basic off;\n")
	b.WriteString("        root " + acmeRoot + ";\n")
	b.WriteString("        default_type \"text/plain\";\n")
	b.WriteString("        try_files $uri =404;\n")
	b.WriteString("    }\n")
}

func writeSecurityDirectives(b *strings.Builder, grp *pathSecurityGroup, indent string) {
	allows := append([]string(nil), grp.Allows...)
	sort.Strings(allows)
	for _, a := range allows {
		b.WriteString(indent + "allow " + a + ";\n")
	}
	denies := append([]string(nil), grp.Denies...)
	sort.Strings(denies)
	for _, d := range denies {
		b.WriteString(indent + "deny " + d + ";\n")
	}
	if grp.HtpasswdFile != "" {
		b.WriteString(indent + "auth_basic \"Restricted Area\";\n")
		b.WriteString(indent + "auth_basic_user_file " + grp.HtpasswdFile + ";\n")
	}
}

func writeFastCGIDirectives(b *strings.Builder, socketPath, indent string) {
	b.WriteString(indent + "try_files $uri =404;\n")
	b.WriteString(indent + "fastcgi_split_path_info ^(.+\\.php)(/.+)$;\n")
	b.WriteString(indent + "fastcgi_param QUERY_STRING $query_string;\n")
	b.WriteString(indent + "fastcgi_param REQUEST_METHOD $request_method;\n")
	b.WriteString(indent + "fastcgi_param CONTENT_TYPE $content_type;\n")
	b.WriteString(indent + "fastcgi_param CONTENT_LENGTH $content_length;\n")
	b.WriteString(indent + "fastcgi_param SCRIPT_NAME $fastcgi_script_name;\n")
	b.WriteString(indent + "fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n")
	b.WriteString(indent + "fastcgi_param REQUEST_URI $request_uri;\n")
	b.WriteString(indent + "fastcgi_param DOCUMENT_URI $document_uri;\n")
	b.WriteString(indent + "fastcgi_param DOCUMENT_ROOT $document_root;\n")
	b.WriteString(indent + "fastcgi_param SERVER_PROTOCOL $server_protocol;\n")
	b.WriteString(indent + "fastcgi_param REQUEST_SCHEME $scheme;\n")
	b.WriteString(indent + "fastcgi_param HTTPS $https if_not_empty;\n")
	b.WriteString(indent + "fastcgi_param GATEWAY_INTERFACE CGI/1.1;\n")
	b.WriteString(indent + "fastcgi_param SERVER_SOFTWARE nginx/$nginx_version;\n")
	b.WriteString(indent + "fastcgi_param REMOTE_ADDR $remote_addr;\n")
	b.WriteString(indent + "fastcgi_param REMOTE_PORT $remote_port;\n")
	b.WriteString(indent + "fastcgi_param SERVER_ADDR $server_addr;\n")
	b.WriteString(indent + "fastcgi_param SERVER_PORT $server_port;\n")
	b.WriteString(indent + "fastcgi_param SERVER_NAME $server_name;\n")
	b.WriteString(indent + "fastcgi_param REDIRECT_STATUS 200;\n")
	b.WriteString(indent + "fastcgi_pass unix:" + socketPath + ";\n")
	b.WriteString(indent + "fastcgi_read_timeout 60s;\n")
}

func writeProxyDirectives(b *strings.Builder, socketPath string, listenPort int32, indent string) {
	if socketPath != "" {
		b.WriteString(indent + "proxy_pass http://unix:" + socketPath + ":;\n")
	} else {
		b.WriteString(indent + "proxy_pass http://127.0.0.1:" + strconv.Itoa(int(listenPort)) + ";\n")
	}
	b.WriteString(indent + "proxy_http_version 1.1;\n")
	b.WriteString(indent + "proxy_set_header Host $host;\n")
	b.WriteString(indent + "proxy_set_header X-Real-IP $remote_addr;\n")
	b.WriteString(indent + "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
	b.WriteString(indent + "proxy_set_header X-Forwarded-Proto $scheme;\n")
	b.WriteString(indent + "proxy_set_header Upgrade $http_upgrade;\n")
	b.WriteString(indent + "proxy_set_header Connection \"upgrade\";\n")
	b.WriteString(indent + "proxy_read_timeout 60s;\n")
}
