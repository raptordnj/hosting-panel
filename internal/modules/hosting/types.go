package hosting

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/platform/eventbus"
)

// Domain sentinel errors returned by hosting validation, authorization, quota, and persistence layers.
var (
	ErrNotFound               = errors.New("hosting: not found")
	ErrForbidden              = errors.New("hosting: forbidden")
	ErrInvalidInput           = errors.New("hosting: invalid input")
	ErrConflict               = errors.New("hosting: conflict")
	ErrDomainConflict         = errors.New("hosting: domain root already owned by another account")
	ErrQuotaExceeded          = errors.New("hosting: quota exceeded")
	ErrFeatureDisabled        = errors.New("hosting: feature disabled by hosting package")
	ErrAccountSuspended       = errors.New("hosting: account suspended")
	ErrInvalidStateTransition = errors.New("hosting: invalid state transition")
)

// System seed identifiers and names matching migrations/0004_cpanel_reseller_accounts.sql.
const (
	RootDisabledFeatureListID   = "fl_root_disabled"
	RootDisabledFeatureListName = "disabled"
	RootDefaultFeatureListID    = "fl_root_default"
	RootDefaultFeatureListName  = "default"
	DefaultACLListID            = "acl_standard_reseller"

	MinLinuxUID = 2000
	MaxLinuxUID = 60000
)

// Transactional outbox domain event names emitted by hosting mutations.
const (
	EventPackageUpdated          = "hosting.package.updated"
	EventAccountProvisioned      = "hosting.account.provisioned"
	EventAccountSuspended        = "hosting.account.suspended"
	EventAccountUnsuspended      = "hosting.account.unsuspended"
	EventAccountUpgraded         = "hosting.account.upgraded"
	EventAccountOwnerTransferred = "hosting.account.owner_transferred"
	EventAccountTerminated       = "hosting.account.terminated"
	EventDomainCreated           = "hosting.domain.created"
	EventDomainDeleted           = "hosting.domain.deleted"
)

// ResellerStatus represents the lifecycle state of a hosting reseller.
type ResellerStatus string

const (
	ResellerStatusActive    ResellerStatus = "active"
	ResellerStatusSuspended ResellerStatus = "suspended"
)

// IsValid reports whether s is a valid ResellerStatus.
func (s ResellerStatus) IsValid() bool {
	return s == ResellerStatusActive || s == ResellerStatusSuspended
}

// AccountStatus represents the lifecycle state of an end-user hosting account.
type AccountStatus string

const (
	AccountStatusProvisioning AccountStatus = "provisioning"
	AccountStatusActive       AccountStatus = "active"
	AccountStatusSuspended    AccountStatus = "suspended"
	AccountStatusTerminating  AccountStatus = "terminating"
)

// IsValid reports whether s is a valid AccountStatus.
func (s AccountStatus) IsValid() bool {
	switch s {
	case AccountStatusProvisioning, AccountStatusActive, AccountStatusSuspended, AccountStatusTerminating:
		return true
	default:
		return false
	}
}

// SuspendedBy records the authoritative actor or policy that suspended an account or reseller.
type SuspendedBy string

const (
	SuspendedByNone                SuspendedBy = ""
	SuspendedByRoot                SuspendedBy = "root"
	SuspendedByReseller            SuspendedBy = "reseller"
	SuspendedByRootResellerCascade SuspendedBy = "root_reseller_cascade"
	SuspendedByBandwidthLimit      SuspendedBy = "bandwidth_limit"
)

// ShellAccess controls whether an account is permitted jailed SSH/terminal access.
type ShellAccess string

const (
	ShellAccessDisabled    ShellAccess = "disabled"
	ShellAccessJailedShell ShellAccess = "jailed_shell"
)

// IsValid reports whether s is a supported shell access mode.
func (s ShellAccess) IsValid() bool {
	return s == ShellAccessDisabled || s == ShellAccessJailedShell
}

// DomainKind classifies a domain attached to a hosting account.
type DomainKind string

const (
	DomainKindPrimary   DomainKind = "primary"
	DomainKindAddon     DomainKind = "addon"
	DomainKindSubdomain DomainKind = "subdomain"
	DomainKindAlias     DomainKind = "alias"
)

// IsValid reports whether k is a supported DomainKind.
func (k DomainKind) IsValid() bool {
	switch k {
	case DomainKindPrimary, DomainKindAddon, DomainKindSubdomain, DomainKindAlias:
		return true
	default:
		return false
	}
}

// Supported V1 runtime types (matching migrations/0004_cpanel_reseller_accounts.sql).
const (
	RuntimeStatic = "static"
	RuntimePHP    = "php"
	RuntimeNodeJS = "nodejs"
	RuntimePython = "python"
	RuntimeGo     = "go"
	RuntimeDotNet = "dotnet"
)

// SSLStatus represents certificate provisioning state for a hosting domain.
type SSLStatus string

const (
	SSLStatusPending SSLStatus = "pending"
	SSLStatusActive  SSLStatus = "active"
	SSLStatusFailed  SSLStatus = "failed"
	SSLStatusCustom  SSLStatus = "custom"
)

// DefaultResellerAllowedRuntimes returns a fresh slice of the 6 V1 runtimes.
func DefaultResellerAllowedRuntimes() []string {
	return []string{RuntimeStatic, RuntimePHP, RuntimeNodeJS, RuntimePython, RuntimeGo, RuntimeDotNet}
}

// DefaultPackageAllowedRuntimes returns a fresh slice of default package runtimes.
func DefaultPackageAllowedRuntimes() []string {
	return []string{RuntimeStatic, RuntimePHP}
}

// IsValidRuntime reports whether rt is one of the 6 V1 hosting runtimes.
func IsValidRuntime(rt string) bool {
	switch rt {
	case RuntimeStatic, RuntimePHP, RuntimeNodeJS, RuntimePython, RuntimeGo, RuntimeDotNet:
		return true
	default:
		return false
	}
}

// Actor identifies the authenticated caller executing a hosting operation.
// WHM Root authorization enforces defense-in-depth: BOTH PersonaRootAdmin AND IsGlobalAdmin.
type Actor struct {
	UserID             string
	Persona            identity.Persona
	IsGlobalAdmin      bool
	ResellerID         string
	AccountID          string
	ImpersonatorUserID string
}

// IsRootAdmin reports whether the actor holds both root_admin persona and global_admin role.
func (a Actor) IsRootAdmin() bool {
	return a.Persona == identity.PersonaRootAdmin && a.IsGlobalAdmin
}

// IsReseller reports whether the actor is an authenticated reseller with a bound ResellerID.
func (a Actor) IsReseller() bool {
	return a.Persona == identity.PersonaReseller && strings.TrimSpace(a.ResellerID) != ""
}

// IsEndUser reports whether the actor is an authenticated end user with a bound AccountID.
func (a Actor) IsEndUser() bool {
	return a.Persona == identity.PersonaEndUser && strings.TrimSpace(a.AccountID) != ""
}

// HostingNode summarizes an enrolled host node available for hosting account placement.
type HostingNode struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status,omitempty"`
}

// NodeDirectory exposes read-only node discovery to the hosting module without
// importing internal/modules/nodes/repo across Modular Monolith boundaries.
type NodeDirectory interface {
	ListHostingNodes(ctx context.Context) ([]HostingNode, error)
}

// ACLList is a reusable WHM Reseller ACL preset (hosting_acl_lists).
type ACLList struct {
	ID        string      `json:"id"`
	Name      string      `json:"name"`
	ACL       ResellerACL `json:"acl"`
	IsDefault bool        `json:"is_default"`
	CreatedAt time.Time   `json:"created_at"`
	UpdatedAt time.Time   `json:"updated_at"`
}

// Clone returns a deep copy of ACLList.
func (a ACLList) Clone() ACLList {
	out := a
	out.ACL = a.ACL.Clone()
	return out
}

// ResellerBranding holds white-label reseller branding settings stored in branding_json.
type ResellerBranding struct {
	CompanyName           string `json:"company_name,omitempty"`
	LogoURL               string `json:"logo_url,omitempty"`
	SupportURL            string `json:"support_url,omitempty"`
	SuspendedHTML         string `json:"suspended_html,omitempty"`
	BandwidthExceededHTML string `json:"bandwidth_exceeded_html,omitempty"`
	CustomCSS             string `json:"custom_css,omitempty"`
}

// Reseller is an immutable snapshot of a WHM Reseller account (hosting_resellers).
type Reseller struct {
	ID                   string           `json:"id"`
	Username             string           `json:"username"`
	IdentityUserID       string           `json:"identity_user_id"`
	CompanyName          string           `json:"company_name"`
	OwnsSelfAccount      bool             `json:"owns_self_account"`
	SelfAccountID        *string          `json:"self_account_id,omitempty"`
	ACLListID            *string          `json:"acl_list_id,omitempty"`
	ACL                  ResellerACL      `json:"acl"`
	MaxAccounts          int              `json:"max_accounts"`
	DiskQuotaMB          int64            `json:"disk_quota_mb"`
	BandwidthQuotaMB     int64            `json:"bandwidth_quota_mb"`
	MaxInodes            int64            `json:"max_inodes"`
	CPUMillicores        int              `json:"cpu_millicores"`
	MemoryMB             int64            `json:"memory_mb"`
	MaxDatabases         int              `json:"max_databases"`
	OversellingDisk      bool             `json:"overselling_disk"`
	OversellingBandwidth bool             `json:"overselling_bandwidth"`
	AllowedNodeIDs       []string         `json:"allowed_node_ids"`
	AllowedRuntimes      []string         `json:"allowed_runtimes"`
	Nameservers          []string         `json:"nameservers"`
	Branding             ResellerBranding `json:"branding"`
	Status               ResellerStatus   `json:"status"`
	SuspendedBy          SuspendedBy      `json:"suspended_by"`
	SuspendReason        string           `json:"suspend_reason"`
	CreatedAt            time.Time        `json:"created_at"`
	UpdatedAt            time.Time        `json:"updated_at"`
}

// Clone returns a deep copy of Reseller so callers cannot mutate cached maps/slices/pointers.
func (r Reseller) Clone() Reseller {
	out := r
	out.SelfAccountID = cloneStringPtr(r.SelfAccountID)
	out.ACLListID = cloneStringPtr(r.ACLListID)
	out.ACL = r.ACL.Clone()
	out.AllowedNodeIDs = cloneStrings(r.AllowedNodeIDs)
	out.AllowedRuntimes = cloneStrings(r.AllowedRuntimes)
	out.Nameservers = cloneStrings(r.Nameservers)
	return out
}

// FeatureList defines enabled/disabled cPanel features (hosting_feature_lists).
type FeatureList struct {
	ID              string     `json:"id"`
	OwnerResellerID *string    `json:"owner_reseller_id,omitempty"`
	Name            string     `json:"name"`
	IsSystem        bool       `json:"is_system"`
	Features        FeatureMap `json:"features"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// Clone returns a deep copy of FeatureList.
func (f FeatureList) Clone() FeatureList {
	out := f
	out.OwnerResellerID = cloneStringPtr(f.OwnerResellerID)
	out.Features = f.Features.Clone()
	return out
}

// PackageLimits encapsulates per-account resource and quota limits defined by a hosting package.
type PackageLimits struct {
	DiskQuotaMB      int64       `json:"disk_quota_mb"`
	BandwidthQuotaMB int64       `json:"bandwidth_quota_mb"`
	MaxInodes        int64       `json:"max_inodes"`
	CPUMillicores    int         `json:"cpu_millicores"`
	MemoryMB         int         `json:"memory_mb"`
	IOMbps           int         `json:"io_mbps"`
	MaxProcesses     int         `json:"max_processes"`
	MaxAddonDomains  int         `json:"max_addon_domains"`
	MaxSubdomains    int         `json:"max_subdomains"`
	MaxParkedDomains int         `json:"max_parked_domains"`
	MaxDatabases     int         `json:"max_databases"`
	MaxDBConnections int         `json:"max_db_connections"`
	MaxFTPAccounts   int         `json:"max_ftp_accounts"`
	MaxCronJobs      int         `json:"max_cron_jobs"`
	ShellAccess      ShellAccess `json:"shell_access"`
	AllowedRuntimes  []string    `json:"allowed_runtimes"`
}

// Clone returns a deep copy of PackageLimits.
func (p PackageLimits) Clone() PackageLimits {
	out := p
	out.AllowedRuntimes = cloneStrings(p.AllowedRuntimes)
	return out
}

// Package is an immutable hosting package definition (hosting_packages).
type Package struct {
	ID                  string  `json:"id"`
	OwnerResellerID     *string `json:"owner_reseller_id,omitempty"`
	Name                string  `json:"name"`
	SharedWithResellers bool    `json:"shared_with_resellers"`
	FeatureListID       string  `json:"feature_list_id"`
	PackageLimits
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Clone returns a deep copy of Package.
func (p Package) Clone() Package {
	out := p
	out.OwnerResellerID = cloneStringPtr(p.OwnerResellerID)
	out.PackageLimits = p.PackageLimits.Clone()
	return out
}

// Account is an immutable snapshot of an end-user cPanel hosting account (hosting_accounts).
type Account struct {
	ID              string        `json:"id"`
	Username        string        `json:"username"`
	LinuxUID        int           `json:"linux_uid"`
	LinuxGID        int           `json:"linux_gid"`
	NodeID          string        `json:"node_id"`
	OwnerResellerID *string       `json:"owner_reseller_id,omitempty"`
	IdentityUserID  string        `json:"identity_user_id"`
	PackageID       string        `json:"package_id"`
	PrimaryDomain   string        `json:"primary_domain"`
	HomeDir         string        `json:"home_dir"`
	ContactEmail    string        `json:"contact_email"`
	IsResellerSelf  bool          `json:"is_reseller_self"`
	Status          AccountStatus `json:"status"`
	SuspendedBy     SuspendedBy   `json:"suspended_by"`
	SuspendReason   string        `json:"suspend_reason"`
	SuspendedAt     *time.Time    `json:"suspended_at,omitempty"`
	CreatedAt       time.Time     `json:"created_at"`
	UpdatedAt       time.Time     `json:"updated_at"`
}

// Clone returns a deep copy of Account.
func (a Account) Clone() Account {
	out := a
	out.OwnerResellerID = cloneStringPtr(a.OwnerResellerID)
	out.SuspendedAt = cloneTimePtr(a.SuspendedAt)
	return out
}

// AccountUsage holds measured filesystem, database, backup, inode, and monthly bandwidth usage (hosting_account_usage).
type AccountUsage struct {
	AccountID       string    `json:"account_id"`
	FSDiskBytes     int64     `json:"fs_disk_bytes"`
	DBDiskBytes     int64     `json:"db_disk_bytes"`
	BackupDiskBytes int64     `json:"backup_disk_bytes"`
	InodesUsed      int64     `json:"inodes_used"`
	BandwidthMonth  string    `json:"bandwidth_month"`
	BandwidthBytes  int64     `json:"bandwidth_bytes"`
	OverDiskQuota   bool      `json:"over_disk_quota"`
	MeasuredAt      time.Time `json:"measured_at"`
}

// TotalDiskBytes returns total measured storage across filesystem, databases, and backups.
func (u AccountUsage) TotalDiskBytes() int64 {
	return u.FSDiskBytes + u.DBDiskBytes + u.BackupDiskBytes
}

// TotalDiskMB returns total measured storage rounded up to MiB.
func (u AccountUsage) TotalDiskMB() int64 {
	return BytesToMBCeil(u.TotalDiskBytes())
}

// BytesToMBCeil converts bytes into MiB using ceiling division.
func BytesToMBCeil(b int64) int64 {
	if b <= 0 {
		return 0
	}
	const mib = int64(1 << 20)
	return (b + mib - 1) / mib
}

// Domain represents a primary, addon, subdomain, or alias domain owned by an account (hosting_domains).
type Domain struct {
	ID             string     `json:"id"`
	AccountID      string     `json:"account_id"`
	Domain         string     `json:"domain"`
	ETLDPlusOne    string     `json:"etld_plus_one"`
	Kind           DomainKind `json:"kind"`
	ParentDomainID *string    `json:"parent_domain_id,omitempty"`
	DocrootRelpath string     `json:"docroot_relpath"`
	RuntimeType    string     `json:"runtime_type"`
	RuntimeVersion string     `json:"runtime_version"`
	EntryArgv      []string   `json:"entry_argv"`
	SocketPath     string     `json:"socket_path"`
	ListenPort     *int       `json:"listen_port,omitempty"`
	ForceHTTPS     bool       `json:"force_https"`
	SSLStatus      SSLStatus  `json:"ssl_status"`
	SSLExpiresAt   *time.Time `json:"ssl_expires_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// Clone returns a deep copy of Domain.
func (d Domain) Clone() Domain {
	out := d
	out.ParentDomainID = cloneStringPtr(d.ParentDomainID)
	out.EntryArgv = cloneStrings(d.EntryArgv)
	out.ListenPort = cloneIntPtr(d.ListenPort)
	out.SSLExpiresAt = cloneTimePtr(d.SSLExpiresAt)
	return out
}

// ClaimedRootDomain represents a global single-owner eTLD+1 lock (hosting_claimed_root_domains).
type ClaimedRootDomain struct {
	ETLDPlusOne string    `json:"etld_plus_one"`
	AccountID   string    `json:"account_id"`
	ClaimedAt   time.Time `json:"claimed_at"`
}

// PoolUsage aggregates reseller child-account allocations or measured resource consumption.
// Reseller self-accounts (is_reseller_self = true) are strictly excluded.
type PoolUsage struct {
	Accounts    int   `json:"accounts"`
	DiskMB      int64 `json:"disk_mb"`
	BandwidthMB int64 `json:"bandwidth_mb"`
	Databases   int   `json:"databases"`
}

// EffectiveAccountGate is the deeply immutable hot-path authorization, suspension,
// package-limit, and effective feature bitmap snapshot cached under cpanel:acct:v1:{accountId}.
type EffectiveAccountGate struct {
	AccountID       string        `json:"account_id"`
	Username        string        `json:"username"`
	LinuxUID        int           `json:"linux_uid"`
	NodeID          string        `json:"node_id"`
	OwnerResellerID *string       `json:"owner_reseller_id,omitempty"`
	PackageID       string        `json:"package_id"`
	IsResellerSelf  bool          `json:"is_reseller_self"`
	Status          AccountStatus `json:"status"`
	SuspendedBy     SuspendedBy   `json:"suspended_by"`
	SuspendReason   string        `json:"suspend_reason,omitempty"`
	Limits          PackageLimits `json:"limits"`
	Features        FeatureMap    `json:"features"`
}

// Clone returns a deep copy of EffectiveAccountGate so L1 cache hits remain strictly immutable.
func (g EffectiveAccountGate) Clone() EffectiveAccountGate {
	out := g
	out.OwnerResellerID = cloneStringPtr(g.OwnerResellerID)
	out.Limits = g.Limits.Clone()
	out.Features = g.Features.Clone()
	return out
}

// IsSuspended reports whether the account is currently suspended or terminating.
func (g EffectiveAccountGate) IsSuspended() bool {
	return g.Status == AccountStatusSuspended || g.Status == AccountStatusTerminating
}

// HasFeature reports whether featureName is enabled in the resolved effective feature bitmap.
func (g EffectiveAccountGate) HasFeature(featureName string) bool {
	return g.Features.Enabled(featureName)
}

// EstimatedBytes implements cache.ByteSizer to report an approximate L1 memory footprint.
func (g EffectiveAccountGate) EstimatedBytes() int64 {
	total := int64(256) + int64(len(g.AccountID)+len(g.Username)+len(g.NodeID)+len(g.PackageID)+len(g.SuspendReason))
	for _, rt := range g.Limits.AllowedRuntimes {
		total += int64(len(rt)) + 16
	}
	total += int64(len(g.Features)) * 32
	return total
}

// AccountFilter constrains ListAccounts repository queries.
type AccountFilter struct {
	OwnerResellerID *string
	OnlyRootOwned   bool
	Status          AccountStatus
	NodeID          string
}

// --- Outbox Domain Events ---

// PackageUpdatedEvent is emitted inside the UpdatePackage transaction so the orchestrator
// fans out UpdateHostingUserLimits asynchronously to every affected account's node.
type PackageUpdatedEvent struct {
	PackageID          string        `json:"package_id"`
	AffectedAccountIDs []string      `json:"affected_account_ids"`
	Limits             PackageLimits `json:"limits"`
	FeatureListID      string        `json:"feature_list_id"`
	UpdatedAt          time.Time     `json:"updated_at"`
}

// EventName implements eventbus.Event.
func (e PackageUpdatedEvent) EventName() string { return EventPackageUpdated }

// AggregateID implements outbox.AggregateEvent.
func (e PackageUpdatedEvent) AggregateID() string { return e.PackageID }

// PayloadJSON implements outbox.PayloadEvent.
func (e PackageUpdatedEvent) PayloadJSON() ([]byte, error) { return json.Marshal(e) }

// AccountLifecycleEvent is emitted transactionally on account provisioning, suspension,
// unsuspension, package upgrade, ownership transfer, or termination.
type AccountLifecycleEvent struct {
	Name            string        `json:"event_name"`
	AccountID       string        `json:"account_id"`
	Username        string        `json:"username"`
	NodeID          string        `json:"node_id"`
	OwnerResellerID *string       `json:"owner_reseller_id,omitempty"`
	PackageID       string        `json:"package_id,omitempty"`
	Status          AccountStatus `json:"status,omitempty"`
	SuspendedBy     SuspendedBy   `json:"suspended_by,omitempty"`
	Reason          string        `json:"reason,omitempty"`
	OccurredAt      time.Time     `json:"occurred_at"`
}

// EventName implements eventbus.Event.
func (e AccountLifecycleEvent) EventName() string { return e.Name }

// AggregateID implements outbox.AggregateEvent.
func (e AccountLifecycleEvent) AggregateID() string { return e.AccountID }

// PayloadJSON implements outbox.PayloadEvent.
func (e AccountLifecycleEvent) PayloadJSON() ([]byte, error) { return json.Marshal(e) }

// DomainLifecycleEvent is emitted transactionally on domain creation and deletion.
type DomainLifecycleEvent struct {
	Name        string     `json:"event_name"`
	DomainID    string     `json:"domain_id"`
	AccountID   string     `json:"account_id"`
	Domain      string     `json:"domain"`
	ETLDPlusOne string     `json:"etld_plus_one"`
	Kind        DomainKind `json:"kind"`
	OccurredAt  time.Time  `json:"occurred_at"`
}

// EventName implements eventbus.Event.
func (e DomainLifecycleEvent) EventName() string { return e.Name }

// AggregateID implements outbox.AggregateEvent.
func (e DomainLifecycleEvent) AggregateID() string { return e.DomainID }

// PayloadJSON implements outbox.PayloadEvent.
func (e DomainLifecycleEvent) PayloadJSON() ([]byte, error) { return json.Marshal(e) }

// --- Persistence, Transaction & Cross-Module Contracts ---

// Tx represents an active unit-of-work transaction capable of staging post-commit
// cache invalidations and transactional outbox events.
type Tx interface {
	DeferEvict(keys, tags []string)
	DeferEvent(evt eventbus.Event)
}

// TxRunner executes fn atomically inside a transaction.
// Deferred evictions and events MUST execute strictly after Commit and be discarded on rollback.
type TxRunner interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context, tx Tx) error) error
}

// IdentityGateway is the narrow cross-module contract to identity.Service for
// provisioning end-user/reseller logins and revoking sessions upon suspension.
type IdentityGateway interface {
	CreateUser(ctx context.Context, input identity.CreateUserInput) (identity.User, error)
	RevokeUserSessions(ctx context.Context, userID string) error
}

// Repository defines the persistence contract owned by the hosting module and implemented
// by internal/modules/hosting/repo (PostgreSQL).
type Repository interface {
	// ACL Lists
	CreateACLList(ctx context.Context, list ACLList) error
	GetACLList(ctx context.Context, id string) (ACLList, error)
	ListACLLists(ctx context.Context) ([]ACLList, error)
	UpdateACLList(ctx context.Context, list ACLList) error
	DeleteACLList(ctx context.Context, id string) error

	// Resellers & Pool Rollups
	CreateReseller(ctx context.Context, res Reseller) error
	GetReseller(ctx context.Context, id string) (Reseller, error)
	GetResellerByUsername(ctx context.Context, username string) (Reseller, error)
	GetResellerForUpdate(ctx context.Context, id string) (Reseller, error)
	ListResellers(ctx context.Context) ([]Reseller, error)
	UpdateReseller(ctx context.Context, res Reseller) error
	DeleteReseller(ctx context.Context, id string) error
	GetResellerPoolAllocation(ctx context.Context, resellerID string) (PoolUsage, error)
	GetResellerPoolMeasuredUsage(ctx context.Context, resellerID string) (PoolUsage, error)

	// Feature Lists
	CreateFeatureList(ctx context.Context, fl FeatureList) error
	GetFeatureList(ctx context.Context, id string) (FeatureList, error)
	GetFeatureListByOwnerAndName(ctx context.Context, ownerResellerID *string, name string) (FeatureList, error)
	ListFeatureListsByOwner(ctx context.Context, ownerResellerID *string) ([]FeatureList, error)
	UpdateFeatureList(ctx context.Context, fl FeatureList) error
	DeleteFeatureList(ctx context.Context, id string) error

	// Packages
	CreatePackage(ctx context.Context, pkg Package) error
	GetPackage(ctx context.Context, id string) (Package, error)
	GetPackageForUpdate(ctx context.Context, id string) (Package, error)
	ListPackagesByOwner(ctx context.Context, ownerResellerID *string, includeShared bool) ([]Package, error)
	UpdatePackage(ctx context.Context, pkg Package) error
	DeletePackage(ctx context.Context, id string) error
	ListResellerIDsUsingPackage(ctx context.Context, packageID string) ([]string, error)
	ListAccountsByPackage(ctx context.Context, packageID string) ([]Account, error)

	// Accounts & Suspension Cascade
	NextLinuxUID(ctx context.Context) (int, error)
	CreateAccount(ctx context.Context, acct Account) error
	GetAccount(ctx context.Context, id string) (Account, error)
	GetAccountByUsername(ctx context.Context, username string) (Account, error)
	GetAccountForUpdate(ctx context.Context, id string) (Account, error)
	ListAccounts(ctx context.Context, filter AccountFilter) ([]Account, error)
	UpdateAccount(ctx context.Context, acct Account) error
	DeleteAccount(ctx context.Context, id string) error
	CascadeSuspendResellerAccounts(ctx context.Context, resellerID, reason string, at time.Time) ([]Account, error)
	CascadeUnsuspendResellerAccounts(ctx context.Context, resellerID string, at time.Time) ([]Account, error)
	GetAccountUsage(ctx context.Context, accountID string) (AccountUsage, error)

	// Domains & Global eTLD+1 Claim Lock
	CreateDomain(ctx context.Context, d Domain) error
	GetDomain(ctx context.Context, id string) (Domain, error)
	ListDomainsByAccount(ctx context.Context, accountID string) ([]Domain, error)
	DeleteDomain(ctx context.Context, id string) error
	ClaimRootDomain(ctx context.Context, claim ClaimedRootDomain) error
	GetClaimedRootDomain(ctx context.Context, etldPlusOne string) (ClaimedRootDomain, error)
	ReleaseRootDomainIfUnused(ctx context.Context, etldPlusOne, accountID string) (bool, error)
}

// DomainTreeRepository is an optional Repository extension implemented by PostgresRepository
// and in-memory test repositories for transaction-scoped domain-tree locking and hierarchical
// ancestor/descendant claim inspection.
type DomainTreeRepository interface {
	LockDomainTree(ctx context.Context, etldPlusOne string) error
	GetDomainByFQDN(ctx context.Context, fqdn string) (Domain, error)
	ListClaimedDomainsUnderTree(ctx context.Context, treeRoot string) ([]ClaimedRootDomain, error)
	ListClaimedDomainsByAccount(ctx context.Context, accountID string) ([]ClaimedRootDomain, error)
}

func cloneStringPtr(s *string) *string {
	if s == nil {
		return nil
	}
	v := *s
	return &v
}

func cloneIntPtr(n *int) *int {
	if n == nil {
		return nil
	}
	v := *n
	return &v
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := *t
	return &v
}

func cloneStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}
