package acme

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var httpHeaderNameRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// DNSChallengeProvider abstracts DNS-01 TXT record provisioning for apex and wildcard certificates.
type DNSChallengeProvider interface {
	Present(ctx context.Context, fqdn, value string) error
	CleanUp(ctx context.Context, fqdn, value string) error
}

// DNS01RecordFQDN computes the RFC 8555 Section 8.4 DNS-01 TXT record FQDN
// (`_acme-challenge.<domain>.`), stripping any leading "*." wildcard prefix.
func DNS01RecordFQDN(domain string) (string, error) {
	if err := ValidateDomain(domain); err != nil {
		return "", err
	}
	base := strings.ToLower(domain)
	base = strings.TrimPrefix(base, "*.")
	return "_acme-challenge." + base + ".", nil
}

// DNS01RecordValue computes base64url(SHA-256(keyAuthorization)) per RFC 8555 Section 8.4.
func DNS01RecordValue(keyAuthorization string) string {
	sum := sha256.Sum256([]byte(keyAuthorization))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// WebhookDNSConfig configures a WebhookDNSProvider speaking the Pebble challtestsrv HTTP API.
// Ephemeral credentials are kept strictly in memory and are redacted from all string/log representations.
type WebhookDNSConfig struct {
	Endpoint        string
	BearerToken     string
	AuthHeaderName  string
	AuthHeaderValue string
	RootCAPEM       []byte
	HTTPClient      *http.Client
	Timeout         time.Duration
}

// Redacted returns a safe string representation omitting all credentials.
func (c WebhookDNSConfig) Redacted() string {
	hasAuth := c.BearerToken != "" || (c.AuthHeaderName != "" && c.AuthHeaderValue != "")
	return fmt.Sprintf("WebhookDNSConfig{endpoint=%s, authConfigured=%t}", sanitizeEndpointForLog(c.Endpoint), hasAuth)
}

// String implements fmt.Stringer without exposing credentials.
func (c WebhookDNSConfig) String() string {
	return c.Redacted()
}

// GoString implements fmt.GoStringer so %#v formatting never exposes credentials.
func (c WebhookDNSConfig) GoString() string {
	return c.Redacted()
}

// LogValue implements slog.LogValuer so structured logs never expose credentials.
func (c WebhookDNSConfig) LogValue() slog.Value {
	hasAuth := c.BearerToken != "" || (c.AuthHeaderName != "" && c.AuthHeaderValue != "")
	return slog.GroupValue(
		slog.String("endpoint", sanitizeEndpointForLog(c.Endpoint)),
		slog.Bool("auth_configured", hasAuth),
	)
}

// MarshalJSON serializes only non-sensitive metadata, never credentials.
func (c WebhookDNSConfig) MarshalJSON() ([]byte, error) {
	hasAuth := c.BearerToken != "" || (c.AuthHeaderName != "" && c.AuthHeaderValue != "")
	return json.Marshal(struct {
		Endpoint       string `json:"endpoint"`
		AuthConfigured bool   `json:"auth_configured"`
	}{
		Endpoint:       sanitizeEndpointForLog(c.Endpoint),
		AuthConfigured: hasAuth,
	})
}

type redactedSecret struct {
	val string
}

func (s redactedSecret) String() string               { return "[REDACTED]" }
func (s redactedSecret) GoString() string             { return "[REDACTED]" }
func (s redactedSecret) LogValue() slog.Value         { return slog.StringValue("[REDACTED]") }
func (s redactedSecret) MarshalText() ([]byte, error) { return []byte("[REDACTED]"), nil }
func (s redactedSecret) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }

// WebhookDNSProvider implements DNSChallengeProvider using Pebble challtestsrv's
// POST /set-txt and POST /clear-txt JSON API with ephemeral in-memory authentication.
type WebhookDNSProvider struct {
	endpoint        string
	safeEndpoint    string
	httpClient      *http.Client
	authHeaderName  string
	authHeaderValue redactedSecret
	bearerToken     redactedSecret
}

// NewWebhookDNSProvider constructs a WebhookDNSProvider speaking POST /set-txt and POST /clear-txt.
func NewWebhookDNSProvider(cfg WebhookDNSConfig) (*WebhookDNSProvider, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, fmt.Errorf("%w: webhook DNS endpoint is required", ErrInvalidConfig)
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%w: invalid webhook DNS endpoint", ErrInvalidConfig)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: webhook DNS endpoint must not embed credentials in URL", ErrInvalidConfig)
	}

	if cfg.AuthHeaderName != "" || cfg.AuthHeaderValue != "" {
		if cfg.AuthHeaderName == "" || cfg.AuthHeaderValue == "" {
			return nil, fmt.Errorf("%w: auth header name and value must both be set", ErrInvalidConfig)
		}
		if !httpHeaderNameRe.MatchString(cfg.AuthHeaderName) {
			return nil, fmt.Errorf("%w: invalid auth header name", ErrInvalidConfig)
		}
		if hasControlBytes(cfg.AuthHeaderValue) {
			return nil, fmt.Errorf("%w: auth header value contains control characters", ErrInvalidConfig)
		}
	}
	if cfg.BearerToken != "" && hasControlBytes(cfg.BearerToken) {
		return nil, fmt.Errorf("%w: bearer token contains control characters", ErrInvalidConfig)
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	httpClient, err := buildHTTPClient(cfg.HTTPClient, cfg.RootCAPEM, timeout)
	if err != nil {
		return nil, err
	}

	normalized := strings.TrimRight(cfg.Endpoint, "/")
	return &WebhookDNSProvider{
		endpoint:        normalized,
		safeEndpoint:    sanitizeEndpointForLog(normalized),
		httpClient:      httpClient,
		authHeaderName:  cfg.AuthHeaderName,
		authHeaderValue: redactedSecret{val: cfg.AuthHeaderValue},
		bearerToken:     redactedSecret{val: cfg.BearerToken},
	}, nil
}

func (p WebhookDNSProvider) hasAuth() bool {
	return p.bearerToken.val != "" || (p.authHeaderName != "" && p.authHeaderValue.val != "")
}

// Redacted returns a log-safe summary of the provider without leaking credentials.
func (p WebhookDNSProvider) Redacted() string {
	return fmt.Sprintf("WebhookDNSProvider{endpoint=%s, authConfigured=%t}", p.safeEndpoint, p.hasAuth())
}

// String implements fmt.Stringer without leaking credentials.
func (p WebhookDNSProvider) String() string {
	return p.Redacted()
}

// GoString implements fmt.GoStringer so %#v never leaks credentials.
func (p WebhookDNSProvider) GoString() string {
	return p.Redacted()
}

// LogValue implements slog.LogValuer so structured logs never leak credentials.
func (p WebhookDNSProvider) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("endpoint", p.safeEndpoint),
		slog.Bool("auth_configured", p.hasAuth()),
	)
}

// MarshalJSON serializes only non-sensitive metadata, never credentials.
func (p WebhookDNSProvider) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Endpoint       string `json:"endpoint"`
		AuthConfigured bool   `json:"auth_configured"`
	}{
		Endpoint:       p.safeEndpoint,
		AuthConfigured: p.hasAuth(),
	})
}

// Present provisions a DNS-01 TXT record via POST /set-txt with {"host": fqdn, "value": value}.
func (p *WebhookDNSProvider) Present(ctx context.Context, fqdn, value string) error {
	return p.callWebhook(ctx, "/set-txt", fqdn, value)
}

// CleanUp removes a DNS-01 TXT record via POST /clear-txt with {"host": fqdn, "value": value}.
func (p *WebhookDNSProvider) CleanUp(ctx context.Context, fqdn, value string) error {
	return p.callWebhook(ctx, "/clear-txt", fqdn, value)
}

func (p *WebhookDNSProvider) callWebhook(ctx context.Context, path, fqdn, value string) error {
	if fqdn == "" || hasControlBytes(fqdn) {
		return fmt.Errorf("%w: invalid dns-01 fqdn", ErrInvalidDomain)
	}
	if value == "" || hasControlBytes(value) {
		return fmt.Errorf("%w: invalid dns-01 txt value", ErrInvalidToken)
	}

	payload, err := json.Marshal(struct {
		Host  string `json:"host"`
		Value string `json:"value"`
	}{
		Host:  fqdn,
		Value: value,
	})
	if err != nil {
		return fmt.Errorf("marshal webhook dns payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint+path, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build webhook dns request %s: %s", path, p.scrubSecrets(err.Error()))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", defaultUserAgent)

	if p.authHeaderName != "" && p.authHeaderValue.val != "" {
		req.Header.Set(p.authHeaderName, p.authHeaderValue.val)
	} else if p.bearerToken.val != "" {
		req.Header.Set("Authorization", "Bearer "+p.bearerToken.val)
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("webhook dns POST %s failed: %s", path, p.scrubSecrets(err.Error()))
	}
	defer resp.Body.Close()

	body, err := readBoundedBody(resp.Body)
	if err != nil {
		return fmt.Errorf("read webhook dns %s response: %s", path, p.scrubSecrets(err.Error()))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := strings.TrimSpace(string(body))
		if len(detail) > 256 {
			detail = detail[:256] + "..."
		}
		detail = p.scrubSecrets(detail)
		if detail != "" {
			return fmt.Errorf("webhook dns POST %s returned HTTP %d: %s", path, resp.StatusCode, detail)
		}
		return fmt.Errorf("webhook dns POST %s returned HTTP %d", path, resp.StatusCode)
	}
	return nil
}

func (p *WebhookDNSProvider) scrubSecrets(msg string) string {
	out := msg
	if p.bearerToken.val != "" {
		out = strings.ReplaceAll(out, "Bearer "+p.bearerToken.val, "[REDACTED]")
		out = strings.ReplaceAll(out, p.bearerToken.val, "[REDACTED]")
	}
	if p.authHeaderValue.val != "" {
		out = strings.ReplaceAll(out, p.authHeaderValue.val, "[REDACTED]")
	}
	return out
}

func sanitizeEndpointForLog(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid-endpoint>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}
