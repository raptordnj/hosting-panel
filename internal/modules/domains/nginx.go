package domains

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// forbiddenCustomDirectivePrefixes enumerates Nginx directives that could escape the
// per-app server block, read arbitrary host files, execute embedded code, or override
// global worker/upstream security boundaries.
var forbiddenCustomDirectivePrefixes = []string{
	"include",
	"load_module",
	"user",
	"pid",
	"worker_",
	"events",
	"http",
	"stream",
	"mail",
	"server",
	"upstream",
	"lua_",
	"init_by_lua",
	"content_by_lua",
	"access_by_lua",
	"rewrite_by_lua",
	"body_filter_by_lua",
	"header_filter_by_lua",
	"perl_",
	"js_",
	"ssl_certificate",
	"ssl_certificate_key",
	"root",
	"alias",
	"proxy_pass",
	"fastcgi_pass",
	"uwsgi_pass",
	"scgi_pass",
	"grpc_pass",
}

// ValidateNginxSettings validates bounds and sanitizes custom_directives fail-closed.
func ValidateNginxSettings(s NginxSettings) error {
	if strings.TrimSpace(s.AppID) == "" {
		return fmt.Errorf("%w: app_id is required", ErrInvalidInput)
	}
	if s.CacheTTLSeconds < 0 || s.CacheTTLSeconds > MaxNginxCacheTTLSeconds {
		return fmt.Errorf("%w: cache_ttl_seconds must be between 0 and %d", ErrInvalidInput, MaxNginxCacheTTLSeconds)
	}
	if s.RateLimitRPS < 0 || s.RateLimitRPS > MaxNginxRateLimitRPS {
		return fmt.Errorf("%w: rate_limit_rps must be between 0 and %d", ErrInvalidInput, MaxNginxRateLimitRPS)
	}
	if s.ClientMaxBodyMB < 1 || s.ClientMaxBodyMB > MaxNginxClientMaxBodyMB {
		return fmt.Errorf("%w: client_max_body_mb must be between 1 and %d", ErrInvalidInput, MaxNginxClientMaxBodyMB)
	}
	return validateCustomDirectives(s.CustomDirectives)
}

func validateCustomDirectives(raw string) error {
	if len(raw) > MaxNginxCustomDirectivesLen {
		return fmt.Errorf("%w: custom_directives exceeds maximum length of %d bytes", ErrInvalidInput, MaxNginxCustomDirectivesLen)
	}
	if strings.TrimSpace(raw) == "" {
		return nil
	}

	stmts, err := parseCustomDirectives(raw)
	if err != nil {
		return err
	}

	for _, stmt := range stmts {
		fields := strings.Fields(stmt)
		if len(fields) == 0 {
			continue
		}
		keyword := strings.ToLower(fields[0])
		for _, forbidden := range forbiddenCustomDirectivePrefixes {
			if strings.HasSuffix(forbidden, "_") {
				if strings.HasPrefix(keyword, forbidden) {
					return fmt.Errorf("%w: directive %q is forbidden in custom_directives", ErrInvalidInput, fields[0])
				}
			} else if keyword == forbidden {
				return fmt.Errorf("%w: directive %q is forbidden in custom_directives", ErrInvalidInput, fields[0])
			}
		}
	}
	return nil
}

// parseCustomDirectives performs a single quote-, escape-, and comment-aware pass over
// Nginx custom directives:
//   - rejects control characters (except \n, \r, \t) everywhere (including comments & quotes)
//   - counts '{' and '}' strictly outside single/double quotes and unquoted '#' comments
//   - rejects negative or non-zero final brace depth and unclosed quotes at EOF
//   - extracts individual directive statements split on ';', '{', '}', '\n', '\r'
func parseCustomDirectives(raw string) ([]string, error) {
	var (
		stmts     []string
		cur       strings.Builder
		inQuote   byte
		escaped   bool
		inComment bool
		depth     int
	)
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			stmts = append(stmts, s)
		}
		cur.Reset()
	}

	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0x7f {
			return nil, fmt.Errorf("%w: custom_directives contains forbidden control character", ErrInvalidInput)
		}

		if inComment {
			if c == '\n' {
				inComment = false
			}
			continue
		}

		if inQuote != 0 {
			cur.WriteByte(c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}

		switch c {
		case '\'', '"':
			inQuote = c
			cur.WriteByte(c)
		case '#':
			flush()
			inComment = true
		case '{':
			flush()
			depth++
		case '}':
			flush()
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("%w: custom_directives has unbalanced closing brace", ErrInvalidInput)
			}
		case ';', '\n', '\r':
			flush()
		default:
			cur.WriteByte(c)
		}
	}

	if inQuote != 0 {
		return nil, fmt.Errorf("%w: custom_directives has unclosed quote", ErrInvalidInput)
	}
	if depth != 0 {
		return nil, fmt.Errorf("%w: custom_directives has unbalanced braces", ErrInvalidInput)
	}
	flush()
	return stmts, nil
}

// ValidateRedirect validates redirect rule fields fail-closed.
func ValidateRedirect(req CreateRedirectRequest) (sourceHost, sourcePath, targetURL string, statusCode int, preserveQuery, enabled bool, err error) {
	if strings.TrimSpace(req.SourceHost) != "" {
		sourceHost, err = ValidateDomain(req.SourceHost)
		if err != nil {
			return "", "", "", 0, false, false, fmt.Errorf("%w: source_host: %v", ErrInvalidInput, err)
		}
	}

	sourcePath = strings.TrimSpace(req.SourcePath)
	if sourcePath == "" {
		sourcePath = "/"
	}
	if !strings.HasPrefix(sourcePath, "/") || hasControlChars(sourcePath) ||
		strings.Contains(sourcePath, "..") || strings.ContainsAny(sourcePath, " \t;\"'{}$`\\") {
		return "", "", "", 0, false, false, fmt.Errorf("%w: invalid source_path %q", ErrInvalidInput, req.SourcePath)
	}

	targetURL = strings.TrimSpace(req.TargetURL)
	if targetURL == "" {
		return "", "", "", 0, false, false, fmt.Errorf("%w: target_url is required", ErrInvalidInput)
	}
	if hasControlChars(targetURL) || strings.ContainsAny(targetURL, " \t;\"'{}`\\") {
		return "", "", "", 0, false, false, fmt.Errorf("%w: unsafe characters in target_url", ErrInvalidInput)
	}
	if strings.HasPrefix(targetURL, "/") {
		if strings.HasPrefix(targetURL, "//") || strings.Contains(targetURL, "..") {
			return "", "", "", 0, false, false, fmt.Errorf("%w: invalid relative target_url %q", ErrInvalidInput, targetURL)
		}
	} else {
		u, parseErr := url.Parse(targetURL)
		if parseErr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", "", "", 0, false, false, fmt.Errorf("%w: target_url must be a valid http(s) URL or relative path", ErrInvalidInput)
		}
	}

	statusCode = req.StatusCode
	if statusCode == 0 {
		statusCode = 301
	}
	switch statusCode {
	case 301, 302, 307, 308:
	default:
		return "", "", "", 0, false, false, fmt.Errorf("%w: status_code must be 301, 302, 307, or 308", ErrInvalidInput)
	}

	preserveQuery = true
	if req.PreserveQuery != nil {
		preserveQuery = *req.PreserveQuery
	}
	enabled = true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	return sourceHost, sourcePath, targetURL, statusCode, preserveQuery, enabled, nil
}

// RenderNginxPreview renders a deterministic human-readable Nginx server block preview
// representing settings, active TLS posture, and enabled redirects for diff inspection.
func RenderNginxPreview(scope AppScope, settings NginxSettings, site SiteSnapshot) string {
	var b strings.Builder

	names := scope.AllDomains()
	if len(names) == 0 {
		if scope.Slug != "" {
			names = []string{scope.Slug + ".internal"}
		} else {
			names = []string{scope.AppID + ".internal"}
		}
	}

	var activeCert *Certificate
	for i := range site.Certificates {
		c := &site.Certificates[i]
		if c.Status == CertStatusActive {
			activeCert = c
			break
		}
	}

	b.WriteString("# Preview for app " + scope.AppID + "\n")
	if settings.RateLimitRPS > 0 {
		b.WriteString("limit_req_zone $binary_remote_addr zone=rl_" + scope.AppID + ":10m rate=" + strconv.Itoa(settings.RateLimitRPS) + "r/s;\n\n")
	}

	b.WriteString("server {\n")
	if activeCert != nil {
		proto := "ssl"
		if settings.HTTP2Enabled {
			proto += " http2"
		}
		b.WriteString("    listen 443 " + proto + ";\n")
		b.WriteString("    listen [::]:443 " + proto + ";\n")
		if settings.HTTP3Enabled {
			b.WriteString("    listen 443 quic;\n")
			b.WriteString("    listen [::]:443 quic;\n")
			b.WriteString("    add_header Alt-Svc 'h3=\":443\"; ma=86400' always;\n")
		}
	} else {
		if settings.HTTP2Enabled && settings.GRPCEnabled {
			b.WriteString("    listen 80 http2;\n")
			b.WriteString("    listen [::]:80 http2;\n")
		} else {
			b.WriteString("    listen 80;\n")
			b.WriteString("    listen [::]:80;\n")
		}
	}
	b.WriteString("    server_name " + strings.Join(names, " ") + ";\n")
	b.WriteString("    client_max_body_size " + strconv.Itoa(settings.ClientMaxBodyMB) + "m;\n")

	if settings.GzipEnabled {
		b.WriteString("    gzip on;\n")
	} else {
		b.WriteString("    gzip off;\n")
	}
	if settings.BrotliEnabled {
		b.WriteString("    brotli on;\n")
	}
	if settings.FastCGICacheEnabled {
		b.WriteString("    fastcgi_cache app_" + scope.AppID + ";\n")
		b.WriteString("    fastcgi_cache_valid 200 " + strconv.Itoa(settings.CacheTTLSeconds) + "s;\n")
	}

	for _, red := range site.Redirects {
		if !red.Enabled {
			continue
		}
		target := red.TargetURL
		if red.PreserveQuery {
			target += "$is_args$args"
		}
		b.WriteString("    location = " + red.SourcePath + " {\n")
		b.WriteString("        return " + strconv.Itoa(red.StatusCode) + " " + target + ";\n")
		b.WriteString("    }\n")
	}

	b.WriteString("    location / {\n")
	if settings.RateLimitRPS > 0 {
		b.WriteString("        limit_req zone=rl_" + scope.AppID + " burst=" + strconv.Itoa(settings.RateLimitRPS*2) + " nodelay;\n")
	}
	if settings.GRPCEnabled {
		b.WriteString("        grpc_pass grpc://127.0.0.1:" + strconv.Itoa(effectivePort(scope)) + ";\n")
	} else if scope.StaticRoot != "" && scope.Port == 0 {
		b.WriteString("        root " + scope.StaticRoot + ";\n")
	} else {
		b.WriteString("        proxy_pass http://127.0.0.1:" + strconv.Itoa(effectivePort(scope)) + ";\n")
		if settings.WebSocketEnabled {
			b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
			b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
		}
	}
	b.WriteString("    }\n")

	if custom := strings.TrimSpace(settings.CustomDirectives); custom != "" {
		b.WriteString("\n    # custom directives\n")
		for _, line := range strings.Split(custom, "\n") {
			b.WriteString("    " + strings.TrimRight(line, "\r") + "\n")
		}
	}

	b.WriteString("}\n")
	return b.String()
}

func effectivePort(scope AppScope) int {
	if scope.Port > 0 {
		return scope.Port
	}
	return 10000
}

// BuildUnifiedDiff computes a deterministic line-based unified diff between before and after.
// Returns an empty string when before and after are identical.
func BuildUnifiedDiff(fromName, toName, before, after string) string {
	if before == after {
		return ""
	}
	a := splitLines(before)
	b := splitLines(after)

	// Classic LCS DP table (config previews are small, ~30-200 lines).
	m, n := len(a), len(b)
	lcs := make([][]int, m+1)
	for i := range lcs {
		lcs[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}

	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n@@ -1,%d +1,%d @@\n", fromName, toName, m, n)
	i, j := 0, 0
	for i < m && j < n {
		switch {
		case a[i] == b[j]:
			out.WriteString(" " + a[i] + "\n")
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			out.WriteString("-" + a[i] + "\n")
			i++
		default:
			out.WriteString("+" + b[j] + "\n")
			j++
		}
	}
	for i < m {
		out.WriteString("-" + a[i] + "\n")
		i++
	}
	for j < n {
		out.WriteString("+" + b[j] + "\n")
		j++
	}
	return out.String()
}

func splitLines(s string) []string {
	trimmed := strings.TrimSuffix(s, "\n")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}
