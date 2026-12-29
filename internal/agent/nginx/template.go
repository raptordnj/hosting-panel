package nginx

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// UpstreamKind selects how Nginx forwards or serves requests for a site.
type UpstreamKind string

const (
	UpstreamHTTP       UpstreamKind = "http"
	UpstreamFastCGI    UpstreamKind = "fastcgi"
	UpstreamStatic     UpstreamKind = "static"
	UpstreamUnixSocket UpstreamKind = "unix_socket"
	UpstreamProxyPool  UpstreamKind = "proxy_pool"
)

var (
	// ErrInvalidSiteSpec indicates an Nginx site specification failed strict sanitization.
	ErrInvalidSiteSpec = errors.New("invalid nginx site specification")

	appIDRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{2,31}$`)
	domainLabelRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	headerNameRe  = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	urlPathRe     = regexp.MustCompile(`^/[a-zA-Z0-9._/-]*$`)
)

// SiteSpec describes a platform-managed Nginx drop-in site configuration.
type SiteSpec struct {
	AppID              string
	ServerNames        []string
	UpstreamKind       UpstreamKind
	UpstreamHost       string
	UpstreamPort       int
	UpstreamSocketPath string
	PoolAddresses      []string
	StaticRoot         string
	SPAFallback        bool
	EnableCompression  bool
	TLSEnabled         bool
	TLSCertPath        string
	TLSKeyPath         string
	ForceHTTPS         bool
	HSTSEnabled        bool
	ACMEChallengeRoot  string
	WebSocketEnabled   bool
	GRPCEnabled        bool
	RateLimitRPS       int
	ProxyReadTimeout   int
	ClientMaxBodyMB    int
	ExtraHeaders       map[string]string
	StaticLocations    map[string]string
	AccessLogPath      string
	ErrorLogPath       string
}

func validateSiteSpec(spec SiteSpec) (SiteSpec, error) {
	if !appIDRe.MatchString(spec.AppID) {
		return spec, fmt.Errorf("%w: invalid app_id %q", ErrInvalidSiteSpec, spec.AppID)
	}
	if len(spec.ServerNames) == 0 {
		return spec, fmt.Errorf("%w: at least one server_name is required", ErrInvalidSiteSpec)
	}
	for _, name := range spec.ServerNames {
		if err := validateServerName(name); err != nil {
			return spec, err
		}
	}

	if spec.UpstreamKind == "" {
		spec.UpstreamKind = UpstreamHTTP
	}
	switch spec.UpstreamKind {
	case UpstreamHTTP:
		if err := validateHost(spec.UpstreamHost); err != nil {
			return spec, err
		}
		if spec.UpstreamPort < 1 || spec.UpstreamPort > 65535 {
			return spec, fmt.Errorf("%w: invalid upstream port %d", ErrInvalidSiteSpec, spec.UpstreamPort)
		}
	case UpstreamFastCGI, UpstreamUnixSocket:
		if err := validateNginxPath(spec.UpstreamSocketPath, "upstream_socket_path"); err != nil {
			return spec, err
		}
	case UpstreamStatic:
		if err := validateNginxPath(spec.StaticRoot, "static_root"); err != nil {
			return spec, err
		}
	case UpstreamProxyPool:
		if len(spec.PoolAddresses) == 0 {
			return spec, fmt.Errorf("%w: pool_addresses must not be empty for proxy_pool upstream", ErrInvalidSiteSpec)
		}
	default:
		return spec, fmt.Errorf("%w: unsupported upstream kind %q", ErrInvalidSiteSpec, spec.UpstreamKind)
	}

	for _, addr := range spec.PoolAddresses {
		if err := validatePoolAddress(addr); err != nil {
			return spec, err
		}
	}

	if spec.RateLimitRPS < 0 {
		return spec, fmt.Errorf("%w: invalid rate_limit_rps %d", ErrInvalidSiteSpec, spec.RateLimitRPS)
	}

	if spec.TLSEnabled {
		if err := validateNginxPath(spec.TLSCertPath, "tls_cert_path"); err != nil {
			return spec, err
		}
		if err := validateNginxPath(spec.TLSKeyPath, "tls_key_path"); err != nil {
			return spec, err
		}
	}
	if spec.ACMEChallengeRoot != "" {
		if err := validateNginxPath(spec.ACMEChallengeRoot, "acme_challenge_root"); err != nil {
			return spec, err
		}
	}
	if spec.AccessLogPath != "" {
		if err := validateNginxPath(spec.AccessLogPath, "access_log_path"); err != nil {
			return spec, err
		}
	}
	if spec.ErrorLogPath != "" {
		if err := validateNginxPath(spec.ErrorLogPath, "error_log_path"); err != nil {
			return spec, err
		}
	}

	for k, v := range spec.ExtraHeaders {
		if !headerNameRe.MatchString(k) {
			return spec, fmt.Errorf("%w: invalid header name %q", ErrInvalidSiteSpec, k)
		}
		if err := validateHeaderValue(v); err != nil {
			return spec, fmt.Errorf("%w: invalid header %q value: %v", ErrInvalidSiteSpec, k, err)
		}
	}

	for loc, fsPath := range spec.StaticLocations {
		if !urlPathRe.MatchString(loc) || strings.Contains(loc, "..") || hasForbiddenNginxChars(loc) {
			return spec, fmt.Errorf("%w: invalid static location %q", ErrInvalidSiteSpec, loc)
		}
		if err := validateNginxPath(fsPath, "static_location:"+loc); err != nil {
			return spec, err
		}
	}

	if spec.ProxyReadTimeout <= 0 {
		spec.ProxyReadTimeout = 60
	}
	if spec.ClientMaxBodyMB <= 0 {
		spec.ClientMaxBodyMB = 20
	}

	return spec, nil
}

func validatePoolAddress(addr string) error {
	if addr == "" || strings.TrimSpace(addr) != addr {
		return fmt.Errorf("%w: invalid pool address %q", ErrInvalidSiteSpec, addr)
	}
	if hasForbiddenNginxChars(addr) || strings.Contains(addr, "..") || strings.ContainsAny(addr, " \t()") {
		return fmt.Errorf("%w: pool address %q contains forbidden characters", ErrInvalidSiteSpec, addr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: invalid pool address %q: %v", ErrInvalidSiteSpec, addr, err)
	}
	if err := validateHost(host); err != nil {
		return fmt.Errorf("%w: invalid pool host in %q: %v", ErrInvalidSiteSpec, addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portStr {
		return fmt.Errorf("%w: invalid pool port in %q", ErrInvalidSiteSpec, addr)
	}
	return nil
}

func validateServerName(name string) error {
	if name == "" || len(name) > 253 {
		return fmt.Errorf("%w: invalid server_name length %q", ErrInvalidSiteSpec, name)
	}
	if hasForbiddenNginxChars(name) || strings.Contains(name, "..") {
		return fmt.Errorf("%w: forbidden character in server_name %q", ErrInvalidSiteSpec, name)
	}
	check := name
	if strings.HasPrefix(check, "*.") {
		check = check[2:]
	}
	labels := strings.Split(check, ".")
	for _, label := range labels {
		if !domainLabelRe.MatchString(label) {
			return fmt.Errorf("%w: invalid domain label %q in %q", ErrInvalidSiteSpec, label, name)
		}
	}
	return nil
}

func validateHost(host string) error {
	if host == "" || hasForbiddenNginxChars(host) || strings.Contains(host, "..") {
		return fmt.Errorf("%w: invalid upstream host %q", ErrInvalidSiteSpec, host)
	}
	if ip := net.ParseIP(host); ip != nil {
		return nil
	}
	return validateServerName(host)
}

func validateNginxPath(p, field string) error {
	if p == "" || !filepath.IsAbs(p) {
		return fmt.Errorf("%w: %s must be an absolute path", ErrInvalidSiteSpec, field)
	}
	if hasForbiddenNginxChars(p) || strings.ContainsAny(p, " \t") {
		return fmt.Errorf("%w: %s contains forbidden characters", ErrInvalidSiteSpec, field)
	}
	if strings.Contains(p, "..") {
		return fmt.Errorf("%w: %s must not contain path traversal", ErrInvalidSiteSpec, field)
	}
	return nil
}

func validateHeaderValue(v string) error {
	if strings.TrimSpace(v) == "" {
		return errors.New("empty value")
	}
	if hasForbiddenNginxChars(v) || strings.Contains(v, "..") {
		return errors.New("contains forbidden characters")
	}
	return nil
}

func hasForbiddenNginxChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return strings.ContainsAny(s, ";\"'{}$`\\")
}

func renderSite(spec SiteSpec) (string, error) {
	s, err := validateSiteSpec(spec)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	serverNames := strings.Join(s.ServerNames, " ")

	b.WriteString("# Managed by hosting-panel (app_id: " + s.AppID + ") - DO NOT EDIT MANUALLY\n")

	if s.UpstreamKind == UpstreamProxyPool {
		b.WriteString("upstream pool_" + s.AppID + " {\n")
		b.WriteString("    least_conn;\n")
		for _, addr := range s.PoolAddresses {
			b.WriteString("    server " + addr + ";\n")
		}
		b.WriteString("    keepalive 32;\n")
		b.WriteString("}\n\n")
	}

	if s.RateLimitRPS > 0 {
		b.WriteString("limit_req_zone $binary_remote_addr zone=rl_" + s.AppID + ":10m rate=" + strconv.Itoa(s.RateLimitRPS) + "r/s;\n\n")
	}

	if s.TLSEnabled && s.ForceHTTPS {
		b.WriteString("server {\n")
		b.WriteString("    listen 80;\n")
		b.WriteString("    listen [::]:80;\n")
		b.WriteString("    server_name " + serverNames + ";\n")
		if s.ACMEChallengeRoot != "" {
			b.WriteString("\n")
			writeACMELocation(&b, s.ACMEChallengeRoot)
		}
		b.WriteString("\n    location / {\n")
		b.WriteString("        return 301 https://$host$request_uri;\n")
		b.WriteString("    }\n")
		b.WriteString("}\n\n")
	}

	b.WriteString("server {\n")
	if s.TLSEnabled {
		b.WriteString("    listen 443 ssl http2;\n")
		b.WriteString("    listen [::]:443 ssl http2;\n")
	} else if s.GRPCEnabled {
		b.WriteString("    listen 80 http2;\n")
		b.WriteString("    listen [::]:80 http2;\n")
	} else {
		b.WriteString("    listen 80;\n")
		b.WriteString("    listen [::]:80;\n")
	}
	b.WriteString("    server_name " + serverNames + ";\n")

	if s.TLSEnabled {
		b.WriteString("\n    ssl_certificate " + s.TLSCertPath + ";\n")
		b.WriteString("    ssl_certificate_key " + s.TLSKeyPath + ";\n")
		b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
	}

	if s.AccessLogPath != "" {
		b.WriteString("\n    access_log " + s.AccessLogPath + ";\n")
	}
	if s.ErrorLogPath != "" {
		b.WriteString("    error_log " + s.ErrorLogPath + ";\n")
	}

	b.WriteString("\n    client_max_body_size " + strconv.Itoa(s.ClientMaxBodyMB) + "m;\n")

	if s.EnableCompression {
		b.WriteString("\n    gzip on;\n")
		b.WriteString("    gzip_vary on;\n")
		b.WriteString("    gzip_min_length 256;\n")
		b.WriteString("    gzip_types text/plain text/css application/json application/javascript text/xml application/xml application/xml+rss text/javascript image/svg+xml;\n")
		b.WriteString("    brotli on;\n")
		b.WriteString("    brotli_static on;\n")
		b.WriteString("    brotli_comp_level 5;\n")
		b.WriteString("    brotli_types text/plain text/css application/json application/javascript text/xml application/xml+rss image/svg+xml;\n")
	}

	// Deterministic headers (HSTS first when enabled, then sorted ExtraHeaders).
	hasHeaders := (s.TLSEnabled && s.HSTSEnabled) || len(s.ExtraHeaders) > 0
	if hasHeaders {
		b.WriteString("\n")
		writeServerHeaders(&b, s, "    ", false)
	}

	if s.ACMEChallengeRoot != "" {
		b.WriteString("\n")
		writeACMELocation(&b, s.ACMEChallengeRoot)
	}

	if len(s.StaticLocations) > 0 {
		locKeys := make([]string, 0, len(s.StaticLocations))
		for k := range s.StaticLocations {
			locKeys = append(locKeys, k)
		}
		sort.Strings(locKeys)
		for _, loc := range locKeys {
			b.WriteString("\n    location " + loc + " {\n")
			b.WriteString("        alias " + s.StaticLocations[loc] + ";\n")
			b.WriteString("        expires 30d;\n")
			b.WriteString("        add_header Cache-Control \"public, immutable\" always;\n")
			b.WriteString("    }\n")
		}
	}

	b.WriteString("\n")
	switch s.UpstreamKind {
	case UpstreamHTTP:
		b.WriteString("    location / {\n")
		writeRateLimit(&b, s)
		if s.GRPCEnabled {
			writeGRPCForward(&b, "grpc://"+s.UpstreamHost+":"+strconv.Itoa(s.UpstreamPort), s.ProxyReadTimeout)
		} else {
			b.WriteString("        proxy_pass http://" + s.UpstreamHost + ":" + strconv.Itoa(s.UpstreamPort) + ";\n")
			b.WriteString("        proxy_http_version 1.1;\n")
			b.WriteString("        proxy_set_header Host $host;\n")
			b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
			b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
			b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
			if s.WebSocketEnabled {
				b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
				b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
			}
			b.WriteString("        proxy_read_timeout " + strconv.Itoa(s.ProxyReadTimeout) + "s;\n")
		}
		b.WriteString("    }\n")
	case UpstreamUnixSocket:
		b.WriteString("    location / {\n")
		writeRateLimit(&b, s)
		if s.GRPCEnabled {
			writeGRPCForward(&b, "grpc://unix:"+s.UpstreamSocketPath, s.ProxyReadTimeout)
		} else {
			b.WriteString("        proxy_pass http://unix:" + s.UpstreamSocketPath + ":;\n")
			b.WriteString("        proxy_http_version 1.1;\n")
			b.WriteString("        proxy_set_header Host $host;\n")
			b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
			b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
			b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
			if s.WebSocketEnabled {
				b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
				b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
			}
			b.WriteString("        proxy_read_timeout " + strconv.Itoa(s.ProxyReadTimeout) + "s;\n")
		}
		b.WriteString("    }\n")
	case UpstreamProxyPool:
		b.WriteString("    location / {\n")
		writeRateLimit(&b, s)
		if s.GRPCEnabled {
			writeGRPCForward(&b, "grpc://pool_"+s.AppID, s.ProxyReadTimeout)
		} else {
			b.WriteString("        proxy_pass http://pool_" + s.AppID + ";\n")
			b.WriteString("        proxy_http_version 1.1;\n")
			b.WriteString("        proxy_set_header Host $host;\n")
			b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
			b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
			b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
			if s.WebSocketEnabled {
				b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
				b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
			} else {
				b.WriteString("        proxy_set_header Connection \"\";\n")
			}
			b.WriteString("        proxy_read_timeout " + strconv.Itoa(s.ProxyReadTimeout) + "s;\n")
		}
		b.WriteString("    }\n")
	case UpstreamFastCGI:
		b.WriteString("    location / {\n")
		writeRateLimit(&b, s)
		b.WriteString("        include fastcgi_params;\n")
		b.WriteString("        fastcgi_pass unix:" + s.UpstreamSocketPath + ";\n")
		b.WriteString("        fastcgi_read_timeout " + strconv.Itoa(s.ProxyReadTimeout) + "s;\n")
		b.WriteString("    }\n")
	case UpstreamStatic:
		b.WriteString("    root " + s.StaticRoot + ";\n")
		b.WriteString("    index index.html;\n\n")
		b.WriteString("    location ~* \\.(?:css|js|mjs|jpg|jpeg|gif|png|ico|svg|webp|avif|woff|woff2|ttf|eot)$ {\n")
		b.WriteString("        expires 1y;\n")
		writeServerHeaders(&b, s, "        ", true)
		b.WriteString("        add_header Cache-Control \"public, immutable\" always;\n")
		b.WriteString("        try_files $uri =404;\n")
		b.WriteString("    }\n\n")
		b.WriteString("    location / {\n")
		writeRateLimit(&b, s)
		if s.SPAFallback {
			b.WriteString("        try_files $uri $uri/ /index.html;\n")
		} else {
			b.WriteString("        try_files $uri $uri/ =404;\n")
		}
		b.WriteString("    }\n")
	}

	b.WriteString("}\n")
	return b.String(), nil
}

func writeServerHeaders(b *strings.Builder, s SiteSpec, indent string, skipCacheControl bool) {
	if s.TLSEnabled && s.HSTSEnabled {
		b.WriteString(indent + "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n")
	}
	headerKeys := make([]string, 0, len(s.ExtraHeaders))
	for k := range s.ExtraHeaders {
		if skipCacheControl && strings.EqualFold(k, "Cache-Control") {
			continue
		}
		headerKeys = append(headerKeys, k)
	}
	sort.Strings(headerKeys)
	for _, k := range headerKeys {
		b.WriteString(indent + "add_header " + k + " \"" + s.ExtraHeaders[k] + "\" always;\n")
	}
}

func writeRateLimit(b *strings.Builder, s SiteSpec) {
	if s.RateLimitRPS > 0 {
		burst := s.RateLimitRPS * 2
		b.WriteString("        limit_req zone=rl_" + s.AppID + " burst=" + strconv.Itoa(burst) + " nodelay;\n")
	}
}

func writeGRPCForward(b *strings.Builder, target string, timeoutSec int) {
	b.WriteString("        grpc_pass " + target + ";\n")
	b.WriteString("        grpc_set_header Host $host;\n")
	b.WriteString("        grpc_set_header X-Real-IP $remote_addr;\n")
	b.WriteString("        grpc_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
	b.WriteString("        grpc_read_timeout " + strconv.Itoa(timeoutSec) + "s;\n")
}

func writeACMELocation(b *strings.Builder, root string) {
	b.WriteString("    location ^~ /.well-known/acme-challenge/ {\n")
	b.WriteString("        root " + root + ";\n")
	b.WriteString("        default_type \"text/plain\";\n")
	b.WriteString("        try_files $uri =404;\n")
	b.WriteString("    }\n")
}
