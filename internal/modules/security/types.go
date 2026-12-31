package security

import (
	"context"
	"errors"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
)

// Domain sentinel errors returned by the security module.
var (
	ErrNotFound     = errors.New("security: not found")
	ErrForbidden    = errors.New("security: forbidden")
	ErrUnauthorized = errors.New("security: unauthorized")
	ErrInvalidInput = errors.New("security: invalid input")
	ErrConflict     = errors.New("security: conflict")
	ErrInvalidCode  = errors.New("security: invalid verification code")
	ErrUnavailable  = errors.New("security: service unavailable")
)

// Permission constants checked against the narrow Authorizer interface.
const (
	PermAppsRead  = "apps:read"
	PermAppsWrite = "apps:write"
)

// Deterministic versioned cache keys, tags, TTLs, and masking constants.
const (
	FirewallCacheL1TTL   = 30 * time.Second
	FirewallCacheL2TTL   = 5 * time.Minute
	FirewallCacheMissTTL = 30 * time.Second

	SiteRulesCacheL1TTL   = 30 * time.Second
	SiteRulesCacheL2TTL   = 5 * time.Minute
	SiteRulesCacheMissTTL = 30 * time.Second

	MaskedCredentialValue = "********"
	DefaultTOTPIssuer     = "HoistPanel"
)

// CacheKeyFirewall returns the deterministic versioned cache key for a node's firewall rules.
func CacheKeyFirewall(nodeID string) string {
	return "sec:fw:v1:" + nodeID
}

// CacheTagFirewall returns the transactional invalidation tag for a node's firewall rules.
func CacheTagFirewall(nodeID string) string {
	return "sec:fw:" + nodeID
}

// CacheKeySiteRules returns the deterministic versioned cache key for an app's masked site security rules.
func CacheKeySiteRules(appID string) string {
	return "sec:site:v1:" + appID
}

// CacheTagSiteRules returns the transactional invalidation tag for an app's site security rules.
func CacheTagSiteRules(appID string) string {
	return "sec:site:" + appID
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

// IsEmpty reports whether the caller holds zero authorized scopes.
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

// AppScope carries the narrow application tenancy attributes required for 4-scope RBAC checks.
type AppScope struct {
	AppID        string
	ZoneID       string
	SubzoneID    *string
	TargetNodeID string
}

// Clone returns a deep defensive copy of AppScope.
func (a AppScope) Clone() AppScope {
	out := a
	if a.SubzoneID != nil {
		s := *a.SubzoneID
		out.SubzoneID = &s
	}
	return out
}

// --- 1. Host Firewall Manager Types ---

// FirewallRule is an immutable host firewall rule persisted in security_firewall_rules.
type FirewallRule struct {
	ID         string    `json:"id"`
	NodeID     string    `json:"node_id"`
	Direction  string    `json:"direction"`   // "in" | "out"
	Action     string    `json:"action"`      // "allow" | "deny" | "limit"
	Protocol   string    `json:"protocol"`    // "tcp" | "udp" | "any"
	PortRange  string    `json:"port_range"`  // "1..65535" or "start:end"
	SourceCIDR string    `json:"source_cidr"` // valid IPv4/IPv6 CIDR or "Anywhere"
	Comment    string    `json:"comment,omitempty"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// FirewallRulesSnapshot is a deeply immutable snapshot cached under sec:fw:v1:{nodeId}.
type FirewallRulesSnapshot struct {
	NodeID string         `json:"node_id"`
	Rules  []FirewallRule `json:"rules"`
}

// Clone returns a deep defensive copy of FirewallRulesSnapshot so cached slices are never mutated.
func (s FirewallRulesSnapshot) Clone() FirewallRulesSnapshot {
	out := FirewallRulesSnapshot{
		NodeID: s.NodeID,
		Rules:  make([]FirewallRule, len(s.Rules)),
	}
	copy(out.Rules, s.Rules)
	return out
}

// CreateFirewallRuleRequest carries inputs for POST /api/v1/nodes/{nodeId}/firewall.
type CreateFirewallRuleRequest struct {
	Direction  string `json:"direction"`
	Action     string `json:"action"`
	Protocol   string `json:"protocol"`
	PortRange  string `json:"port_range"`
	SourceCIDR string `json:"source_cidr"`
	Comment    string `json:"comment,omitempty"`
}

// --- 2. Fail2Ban & Host Services Types (Strict No-Store) ---

// Fail2BanJail represents live status for a single Fail2Ban jail.
type Fail2BanJail struct {
	Name            string   `json:"name"`
	CurrentlyFailed int32    `json:"currently_failed"`
	TotalFailed     int32    `json:"total_failed"`
	CurrentlyBanned int32    `json:"currently_banned"`
	TotalBanned     int32    `json:"total_banned"`
	BannedIPs       []string `json:"banned_ips"`
}

// Fail2BanStatus represents live Fail2Ban jail state fetched directly from node-agent (never cached).
type Fail2BanStatus struct {
	NodeID    string         `json:"node_id"`
	Available bool           `json:"available"`
	Jails     []Fail2BanJail `json:"jails"`
}

// UnbanIPRequest carries inputs for POST /api/v1/nodes/{nodeId}/fail2ban/unban.
type UnbanIPRequest struct {
	Jail string `json:"jail"`
	IP   string `json:"ip"`
}

// UnbanIPResult summarizes the outcome of a live Fail2Ban unban operation.
type UnbanIPResult struct {
	NodeID   string `json:"node_id"`
	Jail     string `json:"jail"`
	IP       string `json:"ip"`
	Unbanned bool   `json:"unbanned"`
	Message  string `json:"message,omitempty"`
}

// HostService represents live systemd state for an allowlisted host service (never cached).
type HostService struct {
	Name               string `json:"name"`
	UnitName           string `json:"unit_name"`
	LoadState          string `json:"load_state"`
	ActiveState        string `json:"active_state"`
	SubState           string `json:"sub_state"`
	MainPID            int32  `json:"main_pid"`
	MemoryCurrentBytes uint64 `json:"memory_current_bytes"`
	UptimeSeconds      int64  `json:"uptime_seconds"`
	Enabled            bool   `json:"enabled"`
	Description        string `json:"description,omitempty"`
	Installed          bool   `json:"installed"`
	UnitFileState      string `json:"unit_file_state,omitempty"`
	CanReload          bool   `json:"can_reload"`
	CanStop            bool   `json:"can_stop"`
	ProtectionTier     string `json:"protection_tier,omitempty"`
	NRestarts          uint32 `json:"n_restarts"`
	Result             string `json:"result,omitempty"`
	Deferred           bool   `json:"deferred,omitempty"`
}

// HostServicesStatus represents the live allowlisted host services list for a node.
type HostServicesStatus struct {
	NodeID   string        `json:"node_id"`
	Services []HostService `json:"services"`
}

// ManageHostServiceResult summarizes a live host service action (start/stop/restart/reload).
type ManageHostServiceResult struct {
	NodeID  string       `json:"node_id"`
	Action  string       `json:"action"`
	Service *HostService `json:"service,omitempty"`
	Message string       `json:"message,omitempty"`
}

// --- 3. Per-Site Security Rules Types ---

// SiteRuleKind enumerates the allowed security_site_rules.kind values.
type SiteRuleKind string

const (
	SiteRuleBasicAuth SiteRuleKind = "basic_auth"
	SiteRuleIPAllow   SiteRuleKind = "ip_allow"
	SiteRuleIPDeny    SiteRuleKind = "ip_deny"
)

// SiteRule is the masked public metadata DTO for a per-site security rule.
// For basic_auth rules, raw passwords, bcrypt hashes, and ciphertexts are NEVER stored here or returned.
type SiteRule struct {
	ID          string       `json:"id"`
	AppID       string       `json:"app_id"`
	Kind        SiteRuleKind `json:"kind"`
	PathPrefix  string       `json:"path_prefix"`
	Label       string       `json:"label,omitempty"`
	Username    string       `json:"username,omitempty"`
	CIDR        string       `json:"cidr,omitempty"`
	MaskedValue string       `json:"masked_value"`
	Enabled     bool         `json:"enabled"`
	CreatedAt   time.Time    `json:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at"`
}

// SiteRuleRecord is the persistence representation storing encrypted value_ciphertext at rest.
type SiteRuleRecord struct {
	ID              string
	AppID           string
	Kind            SiteRuleKind
	PathPrefix      string
	ValueCiphertext []byte
	Label           string
	Enabled         bool
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// Clone returns a deep defensive copy of SiteRuleRecord.
func (r SiteRuleRecord) Clone() SiteRuleRecord {
	out := r
	if len(r.ValueCiphertext) > 0 {
		out.ValueCiphertext = make([]byte, len(r.ValueCiphertext))
		copy(out.ValueCiphertext, r.ValueCiphertext)
	}
	return out
}

// SiteRulesSnapshot is a deeply immutable masked snapshot cached under sec:site:v1:{appId}.
type SiteRulesSnapshot struct {
	AppID string     `json:"app_id"`
	Rules []SiteRule `json:"rules"`
}

// Clone returns a deep defensive copy of SiteRulesSnapshot so cached slices are never mutated.
func (s SiteRulesSnapshot) Clone() SiteRulesSnapshot {
	out := SiteRulesSnapshot{
		AppID: s.AppID,
		Rules: make([]SiteRule, len(s.Rules)),
	}
	copy(out.Rules, s.Rules)
	return out
}

// CreateSiteRuleRequest carries inputs for POST /api/v1/apps/{id}/security/rules.
type CreateSiteRuleRequest struct {
	Kind       SiteRuleKind `json:"kind"`
	PathPrefix string       `json:"path_prefix,omitempty"`
	Username   string       `json:"username,omitempty"`
	Password   string       `json:"password,omitempty"`
	CIDR       string       `json:"cidr,omitempty"`
	Value      string       `json:"value,omitempty"`
	Label      string       `json:"label,omitempty"`
	Enabled    *bool        `json:"enabled,omitempty"`
}

// --- 4. Panel 2FA / TOTP Types (Strict No-Store) ---

// TOTPFactorRecord is the persistence representation of a row in identity_totp_factors.
type TOTPFactorRecord struct {
	UserID                  string
	SecretCiphertext        []byte
	RecoveryCodesCiphertext []byte
	Enabled                 bool
	VerifiedAt              *time.Time
	CreatedAt               time.Time
	UpdatedAt               time.Time
}

// Clone returns a deep defensive copy of TOTPFactorRecord.
func (r TOTPFactorRecord) Clone() TOTPFactorRecord {
	out := r
	if len(r.SecretCiphertext) > 0 {
		out.SecretCiphertext = make([]byte, len(r.SecretCiphertext))
		copy(out.SecretCiphertext, r.SecretCiphertext)
	}
	if len(r.RecoveryCodesCiphertext) > 0 {
		out.RecoveryCodesCiphertext = make([]byte, len(r.RecoveryCodesCiphertext))
		copy(out.RecoveryCodesCiphertext, r.RecoveryCodesCiphertext)
	}
	if r.VerifiedAt != nil {
		t := *r.VerifiedAt
		out.VerifiedAt = &t
	}
	return out
}

// TOTPStatus is returned by GET /api/v1/auth/2fa/status, verify, and disable (strict no-store).
type TOTPStatus struct {
	Enabled                bool       `json:"enabled"`
	VerifiedAt             *time.Time `json:"verified_at"`
	RecoveryCodesRemaining int        `json:"recovery_codes_remaining"`
}

// TOTPSetupResponse is returned ONCE by POST /api/v1/auth/2fa/setup (strict no-store).
type TOTPSetupResponse struct {
	Secret        string   `json:"secret"`
	OTPAuthURI    string   `json:"otpauth_uri"`
	RecoveryCodes []string `json:"recovery_codes"`
}

// TOTPVerifyRequest carries inputs for POST /api/v1/auth/2fa/verify.
type TOTPVerifyRequest struct {
	Code string `json:"code"`
}

// TOTPDisableRequest carries inputs for POST /api/v1/auth/2fa/disable.
type TOTPDisableRequest struct {
	Code         string `json:"code,omitempty"`
	RecoveryCode string `json:"recovery_code,omitempty"`
}

// --- Narrow Consumer Interfaces ---

// Authorizer enforces global_admin checks and 4-scope hierarchical RBAC fail-closed.
type Authorizer interface {
	IsGlobalAdmin(ctx context.Context, userID string) (bool, error)
	CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error)
	AllowedScope(ctx context.Context, userID string) (ScopeFilter, error)
}

// AppScopeLookup resolves an application's tenancy scope (returning ErrNotFound if unknown).
type AppScopeLookup interface {
	GetAppScope(ctx context.Context, appID string) (AppScope, error)
}

// NodeAgentPort is the narrow RPC boundary to the privileged node-agent for security & host services.
type NodeAgentPort interface {
	ApplyFirewallRule(ctx context.Context, nodeID string, req *agentv1.ApplyFirewallRuleRequest) (*agentv1.ApplyFirewallRuleResponse, error)
	DeleteFirewallRule(ctx context.Context, nodeID string, req *agentv1.DeleteFirewallRuleRequest) (*agentv1.DeleteFirewallRuleResponse, error)
	ListFail2BanJails(ctx context.Context, nodeID string, req *agentv1.ListFail2BanJailsRequest) (*agentv1.ListFail2BanJailsResponse, error)
	UnbanIP(ctx context.Context, nodeID string, req *agentv1.UnbanIPRequest) (*agentv1.UnbanIPResponse, error)
	ListHostServices(ctx context.Context, nodeID string, req *agentv1.ListHostServicesRequest) (*agentv1.ListHostServicesResponse, error)
	ManageHostService(ctx context.Context, nodeID string, req *agentv1.ManageHostServiceRequest) (*agentv1.ManageHostServiceResponse, error)
}

// AuditEvent captures a security-relevant mutation for the platform audit log.
type AuditEvent struct {
	ActorUserID  string
	ActorEmail   string
	Action       string
	ResourceType string
	ResourceID   string
	Metadata     map[string]string
}

// AuditSink records security audit events.
type AuditSink interface {
	RecordAudit(ctx context.Context, evt AuditEvent) error
}

// Cache provides two-tier immutable caching (L1 30s, L2 5m, Miss 30s, 128-stripe single-flight)
// ONLY for sec:fw:v1:{nodeId} and masked sec:site:v1:{appId}.
// Fail2Ban, host services, 2FA secrets/codes, and Basic Auth credentials are NEVER cached.
type Cache interface {
	GetOrLoadFirewallRules(ctx context.Context, nodeID string, loader func(ctx context.Context) (FirewallRulesSnapshot, bool, error)) (FirewallRulesSnapshot, bool, error)
	GetOrLoadSiteRules(ctx context.Context, appID string, loader func(ctx context.Context) (SiteRulesSnapshot, bool, error)) (SiteRulesSnapshot, bool, error)
	Evict(ctx context.Context, keys []string, tags []string) error
}

// TxContext carries deferred post-commit cache invalidations bound to an active DB transaction.
type TxContext interface {
	DeferEvict(keys []string, tags []string)
}

// TxRunner runs mutations inside an atomic DB transaction and flushes deferred evictions
// strictly AFTER commit succeeds (discarding them on rollback or panic).
type TxRunner interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error
}

// Store is the persistence interface strictly over security_firewall_rules,
// security_site_rules, and identity_totp_factors.
type Store interface {
	CreateFirewallRule(ctx context.Context, rule FirewallRule) error
	GetFirewallRule(ctx context.Context, nodeID, ruleID string) (FirewallRule, error)
	ListFirewallRules(ctx context.Context, nodeID string) ([]FirewallRule, error)
	DeleteFirewallRule(ctx context.Context, nodeID, ruleID string) error

	CreateSiteRule(ctx context.Context, rec SiteRuleRecord) error
	GetSiteRule(ctx context.Context, appID, ruleID string) (SiteRuleRecord, error)
	ListSiteRules(ctx context.Context, appID string) ([]SiteRuleRecord, error)
	DeleteSiteRule(ctx context.Context, appID, ruleID string) error

	UpsertTOTPFactor(ctx context.Context, rec TOTPFactorRecord) error
	GetTOTPFactor(ctx context.Context, userID string) (TOTPFactorRecord, error)
	UpdateTOTPFactor(ctx context.Context, rec TOTPFactorRecord) error
	DeleteTOTPFactor(ctx context.Context, userID string) error
}
