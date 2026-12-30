package access

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"google.golang.org/grpc"
)

// Domain sentinel errors returned by the access module.
var (
	ErrNotFound     = errors.New("access: not found")
	ErrForbidden    = errors.New("access: forbidden")
	ErrUnauthorized = errors.New("access: unauthorized")
	ErrInvalidInput = errors.New("access: invalid input")
	ErrConflict     = errors.New("access: conflict")
	ErrUnavailable  = errors.New("access: node agent unavailable")
)

// Permission constants checked against the narrow Authorizer interface.
const (
	PermAccessRead  = "apps:read"
	PermAccessWrite = "apps:write"
)

// Global High-RPS Cache Policy TTLs & versioned keys/tags for immutable account metadata snapshots.
const (
	AccountsCacheL1TTL   = 15 * time.Second
	AccountsCacheL2TTL   = 5 * time.Minute
	AccountsCacheMissTTL = 15 * time.Second

	DefaultTerminalCols uint32 = 80
	DefaultTerminalRows uint32 = 24
	MaxTerminalDim      uint32 = 1000
	DefaultIdleTimeout  int32  = 900 // 15 minutes
	MaxBcryptBytes             = 72
	MinPasswordLen             = 8
	GeneratedPasswordLen       = 24
)

// CacheKeyAccounts returns the deterministic versioned cache key for an app's account metadata snapshot.
func CacheKeyAccounts(appID string) string {
	return "access:accounts:v1:" + appID
}

// CacheTagApp returns the transactional cache tag for an application's access metadata.
func CacheTagApp(appID string) string {
	return "access:app:" + appID
}

// Protocol enumerates supported SFTP / SSH / FTPS access protocols (matching SQL CHECK constraint).
type Protocol string

const (
	ProtocolSFTP     Protocol = "sftp"
	ProtocolSSH      Protocol = "ssh"
	ProtocolFTPS     Protocol = "ftps"
	ProtocolSFTPFTPS Protocol = "sftp_ftps"
)

// Valid reports whether p is a recognized access protocol.
func (p Protocol) Valid() bool {
	switch p {
	case ProtocolSFTP, ProtocolSSH, ProtocolFTPS, ProtocolSFTPFTPS:
		return true
	default:
		return false
	}
}

// ToProto converts Protocol to its agentv1.AccessProtocol protobuf enum.
func (p Protocol) ToProto() agentv1.AccessProtocol {
	switch p {
	case ProtocolSFTP:
		return agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP
	case ProtocolSSH:
		return agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH
	case ProtocolFTPS:
		return agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS
	case ProtocolSFTPFTPS:
		return agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS
	default:
		return agentv1.AccessProtocol_ACCESS_PROTOCOL_UNSPECIFIED
	}
}

// ProtocolFromProto converts an agentv1.AccessProtocol protobuf enum to Protocol.
func ProtocolFromProto(p agentv1.AccessProtocol) Protocol {
	switch p {
	case agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP:
		return ProtocolSFTP
	case agentv1.AccessProtocol_ACCESS_PROTOCOL_SSH:
		return ProtocolSSH
	case agentv1.AccessProtocol_ACCESS_PROTOCOL_FTPS:
		return ProtocolFTPS
	case agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP_FTPS:
		return ProtocolSFTPFTPS
	default:
		return ""
	}
}

// AccountStatus enumerates lifecycle statuses for an access account (matching SQL CHECK constraint).
type AccountStatus string

const (
	StatusActive    AccountStatus = "active"
	StatusDisabled  AccountStatus = "disabled"
	StatusExpired   AccountStatus = "expired"
	StatusRevoked   AccountStatus = "revoked"
	StatusSuspended AccountStatus = "suspended"
)

// Valid reports whether st is a recognized AccountStatus.
func (st AccountStatus) Valid() bool {
	switch st {
	case StatusActive, StatusDisabled, StatusExpired, StatusRevoked, StatusSuspended:
		return true
	default:
		return false
	}
}

// --- 4-Scope Hierarchical RBAC Types ---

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
		out.ZoneCascadeIDs = slices.Clone(f.ZoneCascadeIDs)
	}
	if len(f.ZoneOnlyIDs) > 0 {
		out.ZoneOnlyIDs = slices.Clone(f.ZoneOnlyIDs)
	}
	if len(f.SubzoneOnly) > 0 {
		out.SubzoneOnly = slices.Clone(f.SubzoneOnly)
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
	if slices.Contains(f.ZoneCascadeIDs, zoneID) {
		return true
	}
	if subzoneID == nil || *subzoneID == "" {
		return slices.Contains(f.ZoneOnlyIDs, zoneID)
	}
	for _, ref := range f.SubzoneOnly {
		if ref.ZoneID == zoneID && ref.SubzoneID == *subzoneID {
			return true
		}
	}
	return false
}

// AppInfo carries the narrow application metadata required by access authorization,
// node-agent sync, FileZilla export, and web terminal routing.
type AppInfo struct {
	AppID         string
	TargetNodeID  string
	ZoneID        string
	SubzoneID     *string
	ShortID       string
	PrimaryDomain string
	NodeHost      string
}

// Clone returns a deep defensive copy of AppInfo.
func (a AppInfo) Clone() AppInfo {
	out := a
	if a.SubzoneID != nil {
		s := *a.SubzoneID
		out.SubzoneID = &s
	}
	return out
}

// AuditEvent represents a security audit record emitted for sensitive access operations.
type AuditEvent struct {
	ActorUserID  string
	ActorEmail   string
	Action       string
	ResourceType string
	ResourceID   string
	IPAddress    string
	UserAgent    string
	Metadata     map[string]string
}

// --- Domain Models ---

// AccessAccount is the public, cache-safe metadata view of a managed SFTP/SSH/FTPS account.
// It intentionally OMITS password_hash so credential hashes can NEVER enter L1/L2 caches
// or HTTP GET responses.
type AccessAccount struct {
	ID          string        `json:"id"`
	AppID       string        `json:"app_id"`
	Username    string        `json:"username"`
	Protocol    Protocol      `json:"protocol"`
	HomeSubpath string        `json:"home_subpath"`
	ReadOnly    bool          `json:"read_only"`
	HasPassword bool          `json:"has_password"`
	IPAllowlist []string      `json:"ip_allowlist"`
	QuotaMB     int           `json:"quota_mb"`
	Status      AccountStatus `json:"status"`
	ExpiresAt   *time.Time    `json:"expires_at,omitempty"`
	CreatedAt   time.Time     `json:"created_at"`
	UpdatedAt   time.Time     `json:"updated_at"`
}

// Clone returns a deep defensive copy of AccessAccount.
func (a AccessAccount) Clone() AccessAccount {
	out := a
	if len(a.IPAllowlist) > 0 {
		out.IPAllowlist = slices.Clone(a.IPAllowlist)
	} else {
		out.IPAllowlist = []string{}
	}
	if a.ExpiresAt != nil {
		t := a.ExpiresAt.UTC()
		out.ExpiresAt = &t
	}
	return out
}

// AccessAccountRecord is the persistence-only record storing the bcrypt password_hash.
// It is NEVER cached or returned from public read endpoints.
type AccessAccountRecord struct {
	Account      AccessAccount
	PasswordHash string
}

// Clone returns a deep defensive copy of AccessAccountRecord.
func (r AccessAccountRecord) Clone() AccessAccountRecord {
	return AccessAccountRecord{
		Account:      r.Account.Clone(),
		PasswordHash: r.PasswordHash,
	}
}

// AccountsSnapshot is a deeply immutable, zero-copy L1-safe snapshot of an application's
// public AccessAccount metadata (NEVER containing password_hash).
// All fields are unexported and defensively cloned at construction and read boundaries.
type AccountsSnapshot struct {
	appID    string
	accounts []AccessAccount
}

// NewAccountsSnapshot builds a deeply immutable AccountsSnapshot.
func NewAccountsSnapshot(appID string, accounts []AccessAccount) AccountsSnapshot {
	snap := AccountsSnapshot{appID: appID}
	if len(accounts) > 0 {
		copied := make([]AccessAccount, len(accounts))
		for i, a := range accounts {
			copied[i] = a.Clone()
		}
		snap.accounts = copied
	}
	return snap
}

// AppID returns the owning application ID of this snapshot.
func (s AccountsSnapshot) AppID() string { return s.appID }

// Len returns the number of accounts in the snapshot.
func (s AccountsSnapshot) Len() int { return len(s.accounts) }

// Accounts returns a fresh defensive copy of all AccessAccount entries (always non-nil).
func (s AccountsSnapshot) Accounts() []AccessAccount {
	out := make([]AccessAccount, len(s.accounts))
	for i, a := range s.accounts {
		out[i] = a.Clone()
	}
	return out
}

type accountsSnapshotWire struct {
	AppID    string          `json:"app_id"`
	Accounts []AccessAccount `json:"accounts,omitempty"`
}

// MarshalJSON encodes AccountsSnapshot for L2 Valkey storage (zero password hashes).
func (s AccountsSnapshot) MarshalJSON() ([]byte, error) {
	return json.Marshal(accountsSnapshotWire{
		AppID:    s.appID,
		Accounts: s.Accounts(),
	})
}

// UnmarshalJSON decodes AccountsSnapshot from L2 Valkey and reconstructs an immutable snapshot.
func (s *AccountsSnapshot) UnmarshalJSON(data []byte) error {
	var wire accountsSnapshotWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	*s = NewAccountsSnapshot(wire.AppID, wire.Accounts)
	return nil
}

// SSHKey represents a validated SSH public key bound to an access account.
type SSHKey struct {
	ID                string    `json:"id"`
	AccountID         string    `json:"account_id"`
	AppID             string    `json:"app_id"`
	Label             string    `json:"label"`
	PublicKey         string    `json:"public_key"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	KeyType           string    `json:"key_type"`
	CreatedAt         time.Time `json:"created_at"`
}

// Clone returns a defensive copy of SSHKey.
func (k SSHKey) Clone() SSHKey {
	return k
}

// ActiveSession represents a live uncached SFTP/SSH/FTPS session reported by node-agent.
type ActiveSession struct {
	SessionID       string    `json:"session_id"`
	Username        string    `json:"username"`
	Protocol        Protocol  `json:"protocol"`
	RemoteIP        string    `json:"remote_ip"`
	PID             int32     `json:"pid"`
	ConnectedSince  time.Time `json:"connected_since"`
	CurrentActivity string    `json:"current_activity,omitempty"`
}

// KickSessionResult is returned by POST /api/v1/apps/{id}/access/sessions/{pid}/kick.
type KickSessionResult struct {
	PID        int32  `json:"pid"`
	Terminated bool   `json:"terminated"`
	Message    string `json:"message,omitempty"`
}

// --- Request & Response DTOs ---

// CreateAccountRequest carries inputs for POST /api/v1/apps/{id}/access/accounts.
type CreateAccountRequest struct {
	Username    string     `json:"username"`
	Protocol    Protocol   `json:"protocol"`
	HomeSubpath string     `json:"home_subpath,omitempty"`
	ReadOnly    bool       `json:"read_only,omitempty"`
	Password    string     `json:"password,omitempty"`
	IPAllowlist []string   `json:"ip_allowlist,omitempty"`
	QuotaMB     int        `json:"quota_mb,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
}

// UpdateAccountRequest carries partial updates for PATCH /api/v1/apps/{id}/access/accounts/{accountId}.
type UpdateAccountRequest struct {
	Protocol    *Protocol      `json:"protocol,omitempty"`
	HomeSubpath *string        `json:"home_subpath,omitempty"`
	ReadOnly    *bool          `json:"read_only,omitempty"`
	IPAllowlist *[]string      `json:"ip_allowlist,omitempty"`
	QuotaMB     *int           `json:"quota_mb,omitempty"`
	Status      *AccountStatus `json:"status,omitempty"`
	ExpiresAt   *time.Time     `json:"expires_at,omitempty"`
	ClearExpiry bool           `json:"clear_expiry,omitempty"`
}

// RotatePasswordRequest carries optional input for POST /access/accounts/{accountId}/rotate-password.
type RotatePasswordRequest struct {
	Password string `json:"password,omitempty"`
}

// RotatePasswordResponse returns the newly generated password ONCE (strict no-store).
type RotatePasswordResponse struct {
	AccountID string    `json:"account_id"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	RotatedAt time.Time `json:"rotated_at"`
}

// AddSSHKeyRequest carries inputs for POST /api/v1/apps/{id}/access/ssh-keys.
type AddSSHKeyRequest struct {
	AccountID string `json:"account_id"`
	Label     string `json:"label"`
	PublicKey string `json:"public_key"`
}

// KickSessionRequest carries optional metadata for POST /access/sessions/{pid}/kick.
type KickSessionRequest struct {
	SessionID string   `json:"session_id,omitempty"`
	Username  string   `json:"username,omitempty"`
	Protocol  Protocol `json:"protocol,omitempty"`
}

// TerminalInitOptions configures an interactive web terminal PTY session.
type TerminalInitOptions struct {
	Username           string
	Cols               uint32
	Rows               uint32
	WorkingDir         string
	IdleTimeoutSeconds int32
}

// TerminalSession holds an active gRPC bidirectional PTY stream to node-agent.
type TerminalSession struct {
	AppID     string
	NodeID    string
	Username  string
	Stream    grpc.BidiStreamingClient[agentv1.TerminalInput, agentv1.TerminalOutput]
	CloseConn func() error
}

// --- Narrow Consumer Interfaces ---

// Authorizer enforces hierarchical 4-scope RBAC fail-closed.
type Authorizer interface {
	CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error)
	AllowedScope(ctx context.Context, userID string) (ScopeFilter, error)
}

// AppLookup resolves an application's target node, scope, and host metadata.
type AppLookup interface {
	GetApp(ctx context.Context, appID string) (AppInfo, error)
}

// AgentDialer opens a gRPC client connection to a managed node-agent daemon by node ID.
type AgentDialer interface {
	Dial(ctx context.Context, nodeID string) (agentv1.NodeAgentServiceClient, func() error, error)
}

// AuditSink persists security audit events for access mutations and terminal sessions.
type AuditSink interface {
	RecordAudit(ctx context.Context, evt AuditEvent) error
}

// AccountCache provides two-tier L1/L2 caching with single-flight coalescing and
// post-commit tag/key eviction for access:accounts:v1:{appId}.
type AccountCache interface {
	GetOrLoadAccounts(ctx context.Context, key string, appID string, loader func(ctx context.Context) (AccountsSnapshot, bool, error)) (AccountsSnapshot, bool, error)
	Evict(ctx context.Context, keys []string, tags []string) error
}

// TxContext stages post-commit cache invalidations bound to an active DB transaction.
type TxContext interface {
	DeferEvict(keys []string, tags []string)
}

// TxRunner runs mutations inside an atomic transaction and executes deferred evictions
// strictly AFTER commit succeeds (discarding them on rollback or panic).
type TxRunner interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error
}

// Store is the persistence contract strictly over access_accounts and access_ssh_keys.
type Store interface {
	CreateAccount(ctx context.Context, rec AccessAccountRecord) error
	GetAccount(ctx context.Context, accountID string) (AccessAccountRecord, error)
	ListAccountsByApp(ctx context.Context, appID string) ([]AccessAccount, error)
	UpdateAccount(ctx context.Context, rec AccessAccountRecord) error
	DeleteAccount(ctx context.Context, accountID string) error

	CreateSSHKey(ctx context.Context, key SSHKey) error
	GetSSHKey(ctx context.Context, keyID string) (SSHKey, error)
	ListSSHKeysByApp(ctx context.Context, appID string) ([]SSHKey, error)
	ListSSHKeysByAccount(ctx context.Context, accountID string) ([]SSHKey, error)
	DeleteSSHKey(ctx context.Context, keyID string) error
}
