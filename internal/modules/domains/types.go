package domains

import (
	"context"
	"errors"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
)

// Domain sentinel errors returned by the domains module.
var (
	ErrNotFound     = errors.New("domains: not found")
	ErrForbidden    = errors.New("domains: forbidden")
	ErrUnauthorized = errors.New("domains: unauthorized")
	ErrInvalidInput = errors.New("domains: invalid input")
	ErrConflict     = errors.New("domains: conflict")
	ErrUnavailable  = errors.New("domains: service unavailable")
)

// Permission constants checked against the narrow Authorizer interface.
const (
	PermAppsRead  = "apps:read"
	PermAppsWrite = "apps:write"
)

// Global High-RPS Cache Policy defaults for domains and per-app Nginx snapshots.
const (
	DefaultCacheL1TTL   = 30 * time.Second
	DefaultCacheL2TTL   = 10 * time.Minute
	DefaultCacheMissTTL = 30 * time.Second

	DefaultNginxCacheTTLSeconds = 60
	DefaultNginxClientMaxBodyMB = 64
	MaxNginxCacheTTLSeconds     = 30 * 24 * 3600 // 30 days
	MaxNginxRateLimitRPS        = 100_000
	MaxNginxClientMaxBodyMB     = 4096
	MaxNginxCustomDirectivesLen = 16 * 1024
)

// CacheKeySite returns the deterministic versioned cache key for an app's certificates
// metadata (never private keys) and HTTP redirect rules.
func CacheKeySite(appID string) string {
	return "domains:site:v1:" + appID
}

// CacheKeyNginx returns the deterministic versioned cache key for an app's Nginx settings.
func CacheKeyNginx(appID string) string {
	return "apps:nginx:v1:" + appID
}

// CacheTagDomainsApp returns the transactional cache tag for an app's domains snapshot.
func CacheTagDomainsApp(appID string) string {
	return "domains:app:" + appID
}

// CacheTagAppsApp returns the transactional cache tag for an app's Nginx settings snapshot.
func CacheTagAppsApp(appID string) string {
	return "apps:app:" + appID
}

// NormalizeDomain canonicalizes an FQDN for storage, comparisons, and validation.
func NormalizeDomain(fqdn string) string {
	return strings.ToLower(strings.TrimSpace(fqdn))
}

// --- 4-Scope Hierarchical Tenancy Types ---

// SubzoneRef uniquely identifies a Subzone within its parent Zone.
type SubzoneRef struct {
	ZoneID    string
	SubzoneID string
}

// ScopeFilter expresses fail-closed 4-scope RBAC visibility across
// global, zone_cascade, zone_only, and subzone_only bindings.
type ScopeFilter struct {
	All            bool
	ZoneCascadeIDs []string
	ZoneOnlyIDs    []string
	SubzoneOnly    []SubzoneRef
}

// Clone returns a deep defensive copy of ScopeFilter.
func (f ScopeFilter) Clone() ScopeFilter {
	out := ScopeFilter{All: f.All}
	if len(f.ZoneCascadeIDs) > 0 {
		out.ZoneCascadeIDs = make([]string, len(f.ZoneCascadeIDs))
		copy(out.ZoneCascadeIDs, f.ZoneCascadeIDs)
	}
	if len(f.ZoneOnlyIDs) > 0 {
		out.ZoneOnlyIDs = make([]string, len(f.ZoneOnlyIDs))
		copy(out.ZoneOnlyIDs, f.ZoneOnlyIDs)
	}
	if len(f.SubzoneOnly) > 0 {
		out.SubzoneOnly = make([]SubzoneRef, len(f.SubzoneOnly))
		copy(out.SubzoneOnly, f.SubzoneOnly)
	}
	return out
}

// IsEmpty reports whether the caller has zero authorized scopes.
func (f ScopeFilter) IsEmpty() bool {
	return !f.All && len(f.ZoneCascadeIDs) == 0 && len(f.ZoneOnlyIDs) == 0 && len(f.SubzoneOnly) == 0
}

// Allows reports whether the caller's scope grants visibility to (zoneID, subzoneID).
func (f ScopeFilter) Allows(zoneID string, subzoneID *string) bool {
	if f.All {
		return true
	}
	if zoneID == "" {
		return false
	}
	for _, z := range f.ZoneCascadeIDs {
		if z == zoneID {
			return true
		}
	}
	if subzoneID == nil || *subzoneID == "" {
		// Direct Zone resource: allowed by zone_only(zoneID); NEVER allowed by subzone_only.
		for _, z := range f.ZoneOnlyIDs {
			if z == zoneID {
				return true
			}
		}
		return false
	}
	// Subzone resource: NEVER allowed by zone_only; allowed by explicit subzone_only(zoneID, *subzoneID).
	for _, ref := range f.SubzoneOnly {
		if ref.ZoneID == zoneID && ref.SubzoneID == *subzoneID {
			return true
		}
	}
	return false
}

// AppScope carries the narrow application metadata required by domains & Nginx operations.
type AppScope struct {
	AppID           string
	Slug            string
	ZoneID          string
	SubzoneID       *string
	NodeID          string
	PrimaryDomain   string
	Domains         []string
	Port            int
	StaticRoot      string
	UnixSocketPath  string
	ActiveReleaseID string
}

// Clone returns a deep defensive copy of AppScope.
func (a AppScope) Clone() AppScope {
	out := a
	if a.SubzoneID != nil {
		s := *a.SubzoneID
		out.SubzoneID = &s
	}
	if len(a.Domains) > 0 {
		out.Domains = make([]string, len(a.Domains))
		copy(out.Domains, a.Domains)
	}
	return out
}

// AllDomains returns the deduplicated canonical list of FQDNs bound to this app.
func (a AppScope) AllDomains() []string {
	seen := make(map[string]struct{}, len(a.Domains)+1)
	out := make([]string, 0, len(a.Domains)+1)
	if d := NormalizeDomain(a.PrimaryDomain); d != "" {
		seen[d] = struct{}{}
		out = append(out, d)
	}
	for _, raw := range a.Domains {
		d := NormalizeDomain(raw)
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}

// HasDomain reports whether fqdn matches one of the app's bound domains.
func (a AppScope) HasDomain(fqdn string) bool {
	norm := NormalizeDomain(fqdn)
	if norm == "" {
		return false
	}
	for _, d := range a.AllDomains() {
		if d == norm {
			return true
		}
	}
	return false
}

// --- TLS Certificates ---

// CertificateStatus matches the domains_certificates.status CHECK constraint.
type CertificateStatus string

const (
	CertStatusPending  CertificateStatus = "pending"
	CertStatusIssuing  CertificateStatus = "issuing"
	CertStatusActive   CertificateStatus = "active"
	CertStatusExpiring CertificateStatus = "expiring"
	CertStatusExpired  CertificateStatus = "expired"
	CertStatusFailed   CertificateStatus = "failed"
	CertStatusRevoked  CertificateStatus = "revoked"
)

// Valid reports whether s is a valid certificate status.
func (s CertificateStatus) Valid() bool {
	switch s {
	case CertStatusPending, CertStatusIssuing, CertStatusActive,
		CertStatusExpiring, CertStatusExpired, CertStatusFailed, CertStatusRevoked:
		return true
	default:
		return false
	}
}

// Certificate is the public immutable metadata DTO for a TLS certificate.
// Private keys and encrypted key material are NEVER stored on or serialized from this type.
type Certificate struct {
	ID            string            `json:"id"`
	AppID         string            `json:"app_id"`
	Domain        string            `json:"domain"`
	Issuer        string            `json:"issuer"`
	Status        CertificateStatus `json:"status"`
	CertPath      string            `json:"cert_path,omitempty"`
	ExpiresAt     *time.Time        `json:"expires_at,omitempty"`
	AutoRenew     bool              `json:"auto_renew"`
	IsCustom      bool              `json:"is_custom"`
	ForceHTTPS    bool              `json:"force_https"`
	HSTSEnabled   bool              `json:"hsts_enabled"`
	HasPrivateKey bool              `json:"has_private_key"`
	LastError     string            `json:"last_error,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

// Clone returns a deep defensive copy of Certificate.
func (c Certificate) Clone() Certificate {
	out := c
	if c.ExpiresAt != nil {
		t := *c.ExpiresAt
		out.ExpiresAt = &t
	}
	return out
}

// CertificateRecord is the internal persistence representation linking public metadata
// to either a node filesystem key path (ACME) or AES-256-GCM encrypted custom private key bytes.
type CertificateRecord struct {
	Cert                Certificate
	KeyPath             string
	EncryptedPrivateKey []byte
}

// Clone returns a deep defensive copy of CertificateRecord.
func (r CertificateRecord) Clone() CertificateRecord {
	out := CertificateRecord{
		Cert:    r.Cert.Clone(),
		KeyPath: r.KeyPath,
	}
	if len(r.EncryptedPrivateKey) > 0 {
		out.EncryptedPrivateKey = make([]byte, len(r.EncryptedPrivateKey))
		copy(out.EncryptedPrivateKey, r.EncryptedPrivateKey)
	}
	return out
}

// UploadCertificateRequest carries inputs for POST /api/v1/apps/{id}/certificates.
type UploadCertificateRequest struct {
	Domain         string `json:"domain,omitempty"`
	CertificatePEM string `json:"certificate_pem"`
	PrivateKeyPEM  string `json:"private_key_pem"`
	ChainPEM       string `json:"chain_pem,omitempty"`
	ForceHTTPS     *bool  `json:"force_https,omitempty"`
	HSTSEnabled    *bool  `json:"hsts_enabled,omitempty"`
}

// IssueACMERequest carries inputs for POST /api/v1/apps/{id}/certificates/issue-acme.
type IssueACMERequest struct {
	Domain        string `json:"domain,omitempty"`
	ChallengeType string `json:"challenge_type,omitempty"` // "http-01" (default) or "dns-01"
	AutoRenew     *bool  `json:"auto_renew,omitempty"`
	ForceHTTPS    *bool  `json:"force_https,omitempty"`
	HSTSEnabled   *bool  `json:"hsts_enabled,omitempty"`
}

// --- HTTP Redirect Rules ---

// Redirect represents an immutable HTTP redirect rule in domains_redirects.
type Redirect struct {
	ID            string    `json:"id"`
	AppID         string    `json:"app_id"`
	SourceHost    string    `json:"source_host"`
	SourcePath    string    `json:"source_path"`
	TargetURL     string    `json:"target_url"`
	StatusCode    int       `json:"status_code"`
	PreserveQuery bool      `json:"preserve_query"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// Clone returns a copy of Redirect (value-only scalar struct).
func (r Redirect) Clone() Redirect {
	return r
}

// CreateRedirectRequest carries inputs for POST /api/v1/apps/{id}/redirects.
type CreateRedirectRequest struct {
	SourceHost    string `json:"source_host,omitempty"`
	SourcePath    string `json:"source_path,omitempty"`
	TargetURL     string `json:"target_url"`
	StatusCode    int    `json:"status_code,omitempty"`
	PreserveQuery *bool  `json:"preserve_query,omitempty"`
	Enabled       *bool  `json:"enabled,omitempty"`
}

// --- Cached Site Snapshot (domains:site:v1:{appId}) ---

// SiteSnapshot is the deeply immutable per-app snapshot cached under domains:site:v1:{appId}.
// It contains certificate metadata (strictly without private keys) and HTTP redirect rules.
type SiteSnapshot struct {
	AppID        string        `json:"app_id"`
	Certificates []Certificate `json:"certificates"`
	Redirects    []Redirect    `json:"redirects"`
}

// Clone returns a deeply isolated copy of SiteSnapshot so cached L1 snapshots are never mutated.
func (s SiteSnapshot) Clone() SiteSnapshot {
	out := SiteSnapshot{
		AppID:        s.AppID,
		Certificates: make([]Certificate, len(s.Certificates)),
		Redirects:    make([]Redirect, len(s.Redirects)),
	}
	for i, c := range s.Certificates {
		out.Certificates[i] = c.Clone()
	}
	copy(out.Redirects, s.Redirects)
	return out
}

// --- Per-App Nginx Settings (apps:nginx:v1:{appId}) ---

// NginxSettings is a deeply immutable value-only snapshot of apps_nginx_settings
// cached under apps:nginx:v1:{appId}.
type NginxSettings struct {
	AppID               string    `json:"app_id"`
	HTTP2Enabled        bool      `json:"http2_enabled"`
	HTTP3Enabled        bool      `json:"http3_enabled"`
	GzipEnabled         bool      `json:"gzip_enabled"`
	BrotliEnabled       bool      `json:"brotli_enabled"`
	WebSocketEnabled    bool      `json:"websocket_enabled"`
	GRPCEnabled         bool      `json:"grpc_enabled"`
	FastCGICacheEnabled bool      `json:"fastcgi_cache_enabled"`
	CacheTTLSeconds     int       `json:"cache_ttl_seconds"`
	RateLimitRPS        int       `json:"rate_limit_rps"`
	ClientMaxBodyMB     int       `json:"client_max_body_mb"`
	CustomDirectives    string    `json:"custom_directives"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// Clone returns a value copy of NginxSettings.
func (n NginxSettings) Clone() NginxSettings {
	return n
}

// DefaultNginxSettings returns the canonical default per-app Nginx tuning matching
// the apps_nginx_settings table defaults in migration 0002.
func DefaultNginxSettings(appID string) NginxSettings {
	return NginxSettings{
		AppID:               appID,
		HTTP2Enabled:        true,
		HTTP3Enabled:        false,
		GzipEnabled:         true,
		BrotliEnabled:       false,
		WebSocketEnabled:    true,
		GRPCEnabled:         false,
		FastCGICacheEnabled: false,
		CacheTTLSeconds:     DefaultNginxCacheTTLSeconds,
		RateLimitRPS:        0,
		ClientMaxBodyMB:     DefaultNginxClientMaxBodyMB,
		CustomDirectives:    "",
	}
}

// UpdateNginxSettingsRequest carries inputs for PUT /api/v1/apps/{id}/nginx and
// POST /api/v1/apps/{id}/nginx/validate. Pointer fields distinguish explicit false/0
// values from omitted fields (which retain existing/default values).
type UpdateNginxSettingsRequest struct {
	HTTP2Enabled        *bool   `json:"http2_enabled,omitempty"`
	HTTP3Enabled        *bool   `json:"http3_enabled,omitempty"`
	GzipEnabled         *bool   `json:"gzip_enabled,omitempty"`
	BrotliEnabled       *bool   `json:"brotli_enabled,omitempty"`
	WebSocketEnabled    *bool   `json:"websocket_enabled,omitempty"`
	GRPCEnabled         *bool   `json:"grpc_enabled,omitempty"`
	FastCGICacheEnabled *bool   `json:"fastcgi_cache_enabled,omitempty"`
	CacheTTLSeconds     *int    `json:"cache_ttl_seconds,omitempty"`
	RateLimitRPS        *int    `json:"rate_limit_rps,omitempty"`
	ClientMaxBodyMB     *int    `json:"client_max_body_mb,omitempty"`
	CustomDirectives    *string `json:"custom_directives,omitempty"`
}

// NginxValidationResult summarizes live `nginx -t` validation output from node-agent
// alongside the rendered config diff preview before saving/applying.
type NginxValidationResult struct {
	Valid            bool          `json:"valid"`
	ValidationOutput string        `json:"validation_output"`
	StagedPath       string        `json:"staged_path,omitempty"`
	ConfigSHA256     string        `json:"config_sha256,omitempty"`
	DiffPreview      string        `json:"diff_preview"`
	CurrentConfig    string        `json:"current_config"`
	ProposedConfig   string        `json:"proposed_config"`
	Settings         NginxSettings `json:"settings"`
}

// --- Narrow Consumer Interfaces ---

// Authorizer enforces hierarchical 4-scope RBAC fail-closed.
type Authorizer interface {
	CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error)
	AllowedScope(ctx context.Context, userID string) (ScopeFilter, error)
}

// AppScopeLookup resolves an application's scope, domains, and target node metadata,
// returning ErrNotFound fail-closed when unknown or inaccessible.
type AppScopeLookup interface {
	GetAppScope(ctx context.Context, appID string) (AppScope, error)
}

// NodeAgentPort is the narrow RPC port to node-agent for live Nginx staging & `nginx -t` validation.
type NodeAgentPort interface {
	StageAndValidateNginx(ctx context.Context, nodeID string, req *agentv1.StageAndValidateNginxRequest) (*agentv1.StageAndValidateNginxResponse, error)
}

// ACMEIssueRequest carries parameters for triggering Let's Encrypt ACME issuance.
type ACMEIssueRequest struct {
	AppID         string
	NodeID        string
	Domain        string
	ChallengeType string
}

// ACMEIssueResult captures the outcome of an ACME certificate issuance attempt.
type ACMEIssueResult struct {
	Issuer    string
	Status    CertificateStatus
	CertPath  string
	KeyPath   string
	ExpiresAt *time.Time
}

// ACMEIssuer triggers Let's Encrypt ACME certificate issuance for an application domain.
type ACMEIssuer interface {
	IssueCertificate(ctx context.Context, req ACMEIssueRequest) (ACMEIssueResult, error)
}

// Cache provides two-tier immutable L1+L2 caching with single-flight coalescing
// and negative caching for domains:site:v1:{appId} and apps:nginx:v1:{appId}.
type Cache interface {
	GetOrLoadSite(ctx context.Context, key string, appID string, loader func(ctx context.Context) (SiteSnapshot, bool, error)) (SiteSnapshot, bool, error)
	GetOrLoadNginx(ctx context.Context, key string, appID string, loader func(ctx context.Context) (NginxSettings, bool, error)) (NginxSettings, bool, error)
	Evict(ctx context.Context, keys []string, tags []string) error
}

// TxContext carries deferred post-commit cache invalidations bound to an active DB transaction.
type TxContext interface {
	DeferEvict(keys []string, tags []string)
}

// TxRunner executes mutations inside an atomic DB transaction and flushes deferred
// evictions strictly AFTER commit succeeds (discarding them on error or panic).
type TxRunner interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error
}

// Store is the persistence interface strictly over domains_certificates,
// domains_redirects, and apps_nginx_settings.
type Store interface {
	UpsertCertificate(ctx context.Context, rec CertificateRecord) (CertificateRecord, error)
	GetCertificate(ctx context.Context, appID, certID string) (CertificateRecord, error)
	ListCertificates(ctx context.Context, appID string) ([]CertificateRecord, error)
	DeleteCertificate(ctx context.Context, appID, certID string) error

	CreateRedirect(ctx context.Context, red Redirect) error
	GetRedirect(ctx context.Context, appID, redirectID string) (Redirect, error)
	ListRedirects(ctx context.Context, appID string) ([]Redirect, error)
	DeleteRedirect(ctx context.Context, appID, redirectID string) error

	GetNginxSettings(ctx context.Context, appID string) (NginxSettings, error)
	UpsertNginxSettings(ctx context.Context, settings NginxSettings) error
}
