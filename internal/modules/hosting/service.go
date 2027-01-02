package hosting

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
)

// --- Request DTOs ---

// CreateResellerRequest carries parameters for creating a WHM Reseller (with or without personal cPanel account).
type CreateResellerRequest struct {
	Username             string           `json:"username"`
	IdentityUserID       string           `json:"identity_user_id,omitempty"`
	Email                string           `json:"email,omitempty"`
	Password             string           `json:"password,omitempty"`
	CompanyName          string           `json:"company_name,omitempty"`
	OwnsSelfAccount      bool             `json:"owns_self_account"`
	SelfPrimaryDomain    string           `json:"self_primary_domain,omitempty"`
	SelfPackageID        string           `json:"self_package_id,omitempty"`
	SelfNodeID           string           `json:"self_node_id,omitempty"`
	SelfContactEmail     string           `json:"self_contact_email,omitempty"`
	ACLListID            *string          `json:"acl_list_id,omitempty"`
	ACL                  ResellerACL      `json:"acl,omitempty"`
	MaxAccounts          int              `json:"max_accounts"`
	DiskQuotaMB          int64            `json:"disk_quota_mb"`
	BandwidthQuotaMB     int64            `json:"bandwidth_quota_mb"`
	MaxInodes            int64            `json:"max_inodes"`
	CPUMillicores        int              `json:"cpu_millicores"`
	MemoryMB             int64            `json:"memory_mb"`
	MaxDatabases         int              `json:"max_databases"`
	OversellingDisk      bool             `json:"overselling_disk"`
	OversellingBandwidth bool             `json:"overselling_bandwidth"`
	AllowedNodeIDs       []string         `json:"allowed_node_ids,omitempty"`
	AllowedRuntimes      []string         `json:"allowed_runtimes,omitempty"`
	Nameservers          []string         `json:"nameservers,omitempty"`
	Branding             ResellerBranding `json:"branding,omitempty"`
}

// UpdateResellerRequest carries mutable WHM Reseller limits, ACLs, and branding settings.
type UpdateResellerRequest struct {
	CompanyName          string           `json:"company_name,omitempty"`
	ACLListID            *string          `json:"acl_list_id,omitempty"`
	ACL                  ResellerACL      `json:"acl,omitempty"`
	MaxAccounts          int              `json:"max_accounts"`
	DiskQuotaMB          int64            `json:"disk_quota_mb"`
	BandwidthQuotaMB     int64            `json:"bandwidth_quota_mb"`
	MaxInodes            int64            `json:"max_inodes"`
	CPUMillicores        int              `json:"cpu_millicores"`
	MemoryMB             int64            `json:"memory_mb"`
	MaxDatabases         int              `json:"max_databases"`
	OversellingDisk      bool             `json:"overselling_disk"`
	OversellingBandwidth bool             `json:"overselling_bandwidth"`
	AllowedNodeIDs       []string         `json:"allowed_node_ids,omitempty"`
	AllowedRuntimes      []string         `json:"allowed_runtimes,omitempty"`
	Nameservers          []string         `json:"nameservers,omitempty"`
	Branding             ResellerBranding `json:"branding,omitempty"`
}

// SuspendResellerRequest configures reseller suspension and optional cascade to child accounts.
type SuspendResellerRequest struct {
	Reason          string `json:"reason"`
	CascadeAccounts bool   `json:"cascade_accounts"`
}

// CreateFeatureListRequest defines a new Root or Reseller Feature List.
type CreateFeatureListRequest struct {
	Name     string     `json:"name"`
	Features FeatureMap `json:"features"`
}

// UpdateFeatureListRequest updates an existing Feature List's feature toggles.
type UpdateFeatureListRequest struct {
	Name     string     `json:"name,omitempty"`
	Features FeatureMap `json:"features"`
}

// CreatePackageRequest defines a new Root or Reseller Hosting Package.
type CreatePackageRequest struct {
	Name                string        `json:"name"`
	SharedWithResellers bool          `json:"shared_with_resellers,omitempty"`
	FeatureListID       string        `json:"feature_list_id"`
	Limits              PackageLimits `json:"limits"`
}

// UpdatePackageRequest updates an existing Hosting Package with edit_pkg quota checks and grandfathering.
type UpdatePackageRequest struct {
	Name                string        `json:"name,omitempty"`
	SharedWithResellers *bool         `json:"shared_with_resellers,omitempty"`
	FeatureListID       string        `json:"feature_list_id"`
	Limits              PackageLimits `json:"limits"`
	ForceGrandfather    bool          `json:"force_grandfather,omitempty"`
}

// CreateAccountRequest carries parameters for provisioning a new cPanel End-User Account.
type CreateAccountRequest struct {
	Username        string  `json:"username"`
	PrimaryDomain   string  `json:"primary_domain"`
	ContactEmail    string  `json:"contact_email"`
	Password        string  `json:"password,omitempty"`
	IdentityUserID  string  `json:"identity_user_id,omitempty"`
	PackageID       string  `json:"package_id"`
	NodeID          string  `json:"node_id"`
	OwnerResellerID *string `json:"owner_reseller_id,omitempty"`
}

// ModifyAccountRequest updates non-package account metadata (contact email).
type ModifyAccountRequest struct {
	ContactEmail string `json:"contact_email"`
}

// CreateDomainRequest attaches an addon, subdomain, or alias domain to an account.
type CreateDomainRequest struct {
	Domain         string     `json:"domain"`
	Kind           DomainKind `json:"kind"`
	ParentDomainID *string    `json:"parent_domain_id,omitempty"`
	DocrootRelpath string     `json:"docroot_relpath"`
	RuntimeType    string     `json:"runtime_type"`
	RuntimeVersion string     `json:"runtime_version,omitempty"`
	EntryArgv      []string   `json:"entry_argv,omitempty"`
	ForceHTTPS     *bool      `json:"force_https,omitempty"`
}

// --- Service Options & Construction ---

// ServiceOption customizes a hosting Service.
type ServiceOption func(*Service)

// WithHostingCache attaches a Two-Tier HostingCache to the Service.
func WithHostingCache(c HostingCache) ServiceOption {
	return func(s *Service) { s.cache = c }
}

// WithIdentityGateway attaches the narrow identity.Service gateway for user provisioning and session revocation.
func WithIdentityGateway(gw IdentityGateway) ServiceOption {
	return func(s *Service) { s.identity = gw }
}

// WithNodeDirectory attaches a read-only node directory so reseller portals can list
// permitted nodes and CreateAccount/CreateReseller can resolve or validate target nodes.
func WithNodeDirectory(nd NodeDirectory) ServiceOption {
	return func(s *Service) { s.nodeDir = nd }
}

// WithReservedHosts configures panel/infrastructure hostnames blocked from customer domain claims.
func WithReservedHosts(hosts []string) ServiceOption {
	return func(s *Service) { s.reservedHosts = cloneStrings(hosts) }
}

// WithClock overrides the Service wall clock (for deterministic tests).
func WithClock(fn func() time.Time) ServiceOption {
	return func(s *Service) {
		if fn != nil {
			s.now = fn
		}
	}
}

// WithIDGenerator overrides the Service ID generator (for deterministic tests).
func WithIDGenerator(fn func() string) ServiceOption {
	return func(s *Service) {
		if fn != nil {
			s.newID = fn
		}
	}
}

// Service implements cPanel/WHM Reseller, Package, Feature List, Account, and Domain domain logic,
// quota/overselling enforcement, WHM ACLs, suspension cascade, and Two-Tier cache invalidation.
type Service struct {
	repo           Repository
	resRepo        ResourceRepository
	txRunner       TxRunner
	cache          HostingCache
	identity       IdentityGateway
	nodeDir        NodeDirectory
	agentGW        ResourceAgentGateway
	backupStreamGW BackupStreamGateway
	fileMgrGW      UserFileManagerGateway
	masterKEK      []byte
	reservedHosts  []string
	now            func() time.Time
	newID          func() string
}

// NewService constructs a hosting Service backed by repo and txRunner.
func NewService(repo Repository, txRunner TxRunner, opts ...ServiceOption) *Service {
	if repo == nil {
		panic("hosting: nil repository")
	}
	if txRunner == nil {
		panic("hosting: nil txRunner")
	}
	s := &Service{
		repo:     repo,
		txRunner: txRunner,
		now:      func() time.Time { return time.Now().UTC() },
		newID:    newUUIDv4,
	}
	if rr, ok := repo.(ResourceRepository); ok {
		s.resRepo = rr
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// --- Reseller Lifecycle ---

// CreateReseller creates a WHM Reseller (Root Admin only), optionally provisioning a
// root-owned personal cPanel self-account (is_reseller_self = true) outside the sales pool.
func (s *Service) CreateReseller(ctx context.Context, actor Actor, req CreateResellerRequest) (Reseller, error) {
	if !actor.IsRootAdmin() {
		return Reseller{}, ErrForbidden
	}

	username, err := ValidateUsername(req.Username)
	if err != nil {
		return Reseller{}, err
	}
	if err := validateResellerPoolConfig(req.MaxAccounts, req.DiskQuotaMB, req.BandwidthQuotaMB, req.MaxInodes, req.CPUMillicores, req.MemoryMB, req.MaxDatabases); err != nil {
		return Reseller{}, err
	}

	allowedRuntimes, err := normalizeAllowedRuntimes(req.AllowedRuntimes, DefaultResellerAllowedRuntimes())
	if err != nil {
		return Reseller{}, err
	}
	if req.ACL != nil {
		if err := req.ACL.Validate(); err != nil {
			return Reseller{}, err
		}
	}

	var selfFQDN, selfETLD, resolvedSelfNodeID string
	if req.OwnsSelfAccount {
		selfFQDN, selfETLD, err = NormalizeAndExtractETLDPlusOne(req.SelfPrimaryDomain, s.reservedHosts)
		if err != nil {
			return Reseller{}, err
		}
		resolvedSelfNodeID, err = s.resolveTargetNodeID(ctx, nil, req.SelfNodeID)
		if err != nil {
			return Reseller{}, err
		}
		if strings.TrimSpace(req.SelfPackageID) == "" || resolvedSelfNodeID == "" || strings.TrimSpace(req.SelfContactEmail) == "" {
			return Reseller{}, fmt.Errorf("%w: owns_self_account requires self_primary_domain, self_package_id, self_node_id, and self_contact_email", ErrInvalidInput)
		}
		req.SelfNodeID = resolvedSelfNodeID
	}

	identityUserID := strings.TrimSpace(req.IdentityUserID)
	if identityUserID == "" && s.identity == nil {
		return Reseller{}, fmt.Errorf("%w: identity_user_id is required when identity gateway is unconfigured", ErrInvalidInput)
	}

	now := s.now().UTC()
	var created Reseller
	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		effectiveACL, aclErr := s.resolveResellerACL(txCtx, req.ACLListID, req.ACL)
		if aclErr != nil {
			return aclErr
		}

		// Pre-check reseller username uniqueness before creating identity_users to avoid orphans.
		if _, rerr := s.repo.GetResellerByUsername(txCtx, username); rerr == nil {
			return ErrConflict
		} else if !errors.Is(rerr, ErrNotFound) {
			return rerr
		}

		var selfPkg Package
		if req.OwnsSelfAccount {
			var perr error
			selfPkg, perr = s.repo.GetPackage(txCtx, req.SelfPackageID)
			if perr != nil {
				return perr
			}
			if selfPkg.OwnerResellerID != nil {
				return fmt.Errorf("%w: reseller self-account requires a root-owned package", ErrInvalidInput)
			}
			if _, aerr := s.repo.GetAccountByUsername(txCtx, username); aerr == nil {
				return ErrConflict
			} else if !errors.Is(aerr, ErrNotFound) {
				return aerr
			}
			if err := s.validatePrimaryDomainClaim(txCtx, actor, selfFQDN, selfETLD); err != nil {
				return err
			}
		}

		resolvedIdentityUserID := identityUserID
		if resolvedIdentityUserID == "" {
			email := strings.TrimSpace(req.Email)
			if email == "" {
				email = strings.TrimSpace(req.SelfContactEmail)
			}
			if email == "" {
				email = username + ".reseller@hoist.internal"
			}
			u, uerr := s.identity.CreateUser(txCtx, identity.CreateUserInput{
				Email:       email,
				Username:    username,
				Persona:     identity.PersonaReseller,
				DisplayName: strings.TrimSpace(req.CompanyName),
				Password:    req.Password,
			})
			if uerr != nil {
				return mapIdentityErr(uerr)
			}
			resolvedIdentityUserID = u.ID
		}

		reseller := Reseller{
			ID:                   s.newID(),
			Username:             username,
			IdentityUserID:       resolvedIdentityUserID,
			CompanyName:          strings.TrimSpace(req.CompanyName),
			OwnsSelfAccount:      req.OwnsSelfAccount,
			ACLListID:            cloneStringPtr(req.ACLListID),
			ACL:                  effectiveACL,
			MaxAccounts:          req.MaxAccounts,
			DiskQuotaMB:          req.DiskQuotaMB,
			BandwidthQuotaMB:     req.BandwidthQuotaMB,
			MaxInodes:            req.MaxInodes,
			CPUMillicores:        req.CPUMillicores,
			MemoryMB:             req.MemoryMB,
			MaxDatabases:         req.MaxDatabases,
			OversellingDisk:      req.OversellingDisk,
			OversellingBandwidth: req.OversellingBandwidth,
			AllowedNodeIDs:       dedupeStrings(req.AllowedNodeIDs),
			AllowedRuntimes:      allowedRuntimes,
			Nameservers:          dedupeStrings(req.Nameservers),
			Branding:             req.Branding,
			Status:               ResellerStatusActive,
			SuspendedBy:          SuspendedByNone,
			CreatedAt:            now,
			UpdatedAt:            now,
		}

		evictKeys := []string{ResellerCacheKey(reseller.ID), ResellerIDByIdentityUserCacheKey(reseller.IdentityUserID)}
		evictTags := []string{ResellerTag(reseller.ID)}

		if req.OwnsSelfAccount {
			uid, uerr := s.repo.NextLinuxUID(txCtx)
			if uerr != nil {
				return uerr
			}
			if uid < MinLinuxUID || uid > MaxLinuxUID {
				return fmt.Errorf("%w: allocated linux_uid %d out of bounds [%d,%d]", ErrQuotaExceeded, uid, MinLinuxUID, MaxLinuxUID)
			}

			selfAcct := Account{
				ID:              s.newID(),
				Username:        username,
				LinuxUID:        uid,
				LinuxGID:        uid,
				NodeID:          strings.TrimSpace(req.SelfNodeID),
				OwnerResellerID: nil, // MUST be root-owned per Spec §3.1
				IdentityUserID:  resolvedIdentityUserID,
				PackageID:       selfPkg.ID,
				PrimaryDomain:   selfFQDN,
				HomeDir:         "/home/" + username,
				ContactEmail:    strings.TrimSpace(req.SelfContactEmail),
				IsResellerSelf:  true,
				Status:          AccountStatusActive,
				SuspendedBy:     SuspendedByNone,
				CreatedAt:       now,
				UpdatedAt:       now,
			}

			if err := s.repo.CreateAccount(txCtx, selfAcct); err != nil {
				return err
			}
			if err := s.repo.ClaimRootDomain(txCtx, ClaimedRootDomain{
				ETLDPlusOne: selfFQDN,
				AccountID:   selfAcct.ID,
				ClaimedAt:   now,
			}); err != nil {
				return err
			}
			primaryDom := Domain{
				ID:             s.newID(),
				AccountID:      selfAcct.ID,
				Domain:         selfFQDN,
				ETLDPlusOne:    selfETLD,
				Kind:           DomainKindPrimary,
				DocrootRelpath: "public_html",
				RuntimeType:    defaultDomainRuntime(selfPkg.AllowedRuntimes),
				ForceHTTPS:     true,
				SSLStatus:      SSLStatusPending,
				CreatedAt:      now,
				UpdatedAt:      now,
			}
			if err := s.repo.CreateDomain(txCtx, primaryDom); err != nil {
				return err
			}

			selfID := selfAcct.ID
			reseller.SelfAccountID = &selfID

			domKeys, domTags := domainOwnerEvictionTargets(selfFQDN, selfETLD)
			evictKeys = append(evictKeys, AccountGateCacheKey(selfAcct.ID), AccountIDByIdentityUserCacheKey(selfAcct.IdentityUserID))
			evictKeys = append(evictKeys, domKeys...)
			evictTags = append(evictTags, AccountTag(selfAcct.ID))
			evictTags = append(evictTags, domTags...)
			tx.DeferEvent(AccountLifecycleEvent{
				Name:       EventAccountProvisioned,
				AccountID:  selfAcct.ID,
				Username:   selfAcct.Username,
				NodeID:     selfAcct.NodeID,
				PackageID:  selfAcct.PackageID,
				Status:     selfAcct.Status,
				OccurredAt: now,
			})
		}

		if err := s.repo.CreateReseller(txCtx, reseller); err != nil {
			return err
		}

		tx.DeferEvict(evictKeys, evictTags)
		created = reseller.Clone()
		return nil
	})
	if err != nil {
		return Reseller{}, err
	}
	return created, nil
}

// UpdateReseller updates a WHM Reseller's pool limits, overselling flags, ACLs, and branding (Root Admin only).
func (s *Service) UpdateReseller(ctx context.Context, actor Actor, resellerID string, req UpdateResellerRequest) (Reseller, error) {
	if !actor.IsRootAdmin() {
		return Reseller{}, ErrForbidden
	}
	if err := validateResellerPoolConfig(req.MaxAccounts, req.DiskQuotaMB, req.BandwidthQuotaMB, req.MaxInodes, req.CPUMillicores, req.MemoryMB, req.MaxDatabases); err != nil {
		return Reseller{}, err
	}
	if req.ACL != nil {
		if err := req.ACL.Validate(); err != nil {
			return Reseller{}, err
		}
	}

	now := s.now().UTC()
	var updated Reseller
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		res, err := s.repo.GetResellerForUpdate(txCtx, resellerID)
		if err != nil {
			return err
		}

		allowedRuntimes := res.AllowedRuntimes
		if len(req.AllowedRuntimes) > 0 {
			allowedRuntimes, err = normalizeAllowedRuntimes(req.AllowedRuntimes, res.AllowedRuntimes)
			if err != nil {
				return err
			}
		}

		effectiveACL := res.ACL.Clone()
		if req.ACLListID != nil || req.ACL != nil {
			effectiveACL, err = s.resolveResellerACL(txCtx, req.ACLListID, req.ACL)
			if err != nil {
				return err
			}
		}

		res.CompanyName = strings.TrimSpace(req.CompanyName)
		res.ACLListID = cloneStringPtr(req.ACLListID)
		res.ACL = effectiveACL
		res.MaxAccounts = req.MaxAccounts
		res.DiskQuotaMB = req.DiskQuotaMB
		res.BandwidthQuotaMB = req.BandwidthQuotaMB
		res.MaxInodes = req.MaxInodes
		res.CPUMillicores = req.CPUMillicores
		res.MemoryMB = req.MemoryMB
		res.MaxDatabases = req.MaxDatabases
		res.OversellingDisk = req.OversellingDisk
		res.OversellingBandwidth = req.OversellingBandwidth
		res.AllowedNodeIDs = dedupeStrings(req.AllowedNodeIDs)
		res.AllowedRuntimes = allowedRuntimes
		res.Nameservers = dedupeStrings(req.Nameservers)
		res.Branding = req.Branding
		res.UpdatedAt = now

		if err := s.repo.UpdateReseller(txCtx, res); err != nil {
			return err
		}
		tx.DeferEvict([]string{ResellerCacheKey(res.ID)}, []string{ResellerTag(res.ID)})
		updated = res.Clone()
		return nil
	})
	if err != nil {
		return Reseller{}, err
	}
	return updated, nil
}

// SuspendReseller suspends a WHM Reseller (Root Admin only) and optionally cascades
// suspension (suspended_by='root_reseller_cascade') to active child accounts while
// preserving already reseller- or root-suspended accounts.
func (s *Service) SuspendReseller(ctx context.Context, actor Actor, resellerID string, req SuspendResellerRequest) (Reseller, error) {
	if !actor.IsRootAdmin() {
		return Reseller{}, ErrForbidden
	}

	now := s.now().UTC()
	var (
		updated  Reseller
		cascaded []Account
	)
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		res, err := s.repo.GetResellerForUpdate(txCtx, resellerID)
		if err != nil {
			return err
		}

		res.Status = ResellerStatusSuspended
		res.SuspendedBy = SuspendedByRoot
		res.SuspendReason = strings.TrimSpace(req.Reason)
		res.UpdatedAt = now
		if err := s.repo.UpdateReseller(txCtx, res); err != nil {
			return err
		}

		evictKeys := []string{ResellerCacheKey(res.ID)}
		evictTags := []string{ResellerTag(res.ID)}

		if req.CascadeAccounts {
			cascaded, err = s.repo.CascadeSuspendResellerAccounts(txCtx, res.ID, res.SuspendReason, now)
			if err != nil {
				return err
			}
			for _, acct := range cascaded {
				evictKeys = append(evictKeys, AccountGateCacheKey(acct.ID))
				evictTags = append(evictTags, AccountTag(acct.ID))
				tx.DeferEvent(AccountLifecycleEvent{
					Name:            EventAccountSuspended,
					AccountID:       acct.ID,
					Username:        acct.Username,
					NodeID:          acct.NodeID,
					OwnerResellerID: cloneStringPtr(acct.OwnerResellerID),
					Status:          acct.Status,
					SuspendedBy:     acct.SuspendedBy,
					Reason:          acct.SuspendReason,
					OccurredAt:      now,
				})
			}
		}

		tx.DeferEvict(evictKeys, evictTags)
		updated = res.Clone()
		return nil
	})
	if err != nil {
		return Reseller{}, err
	}

	// Revoke active sessions strictly post-commit so suspended logins terminate immediately.
	if s.identity != nil {
		_ = s.identity.RevokeUserSessions(ctx, updated.IdentityUserID)
		for _, acct := range cascaded {
			_ = s.identity.RevokeUserSessions(ctx, acct.IdentityUserID)
		}
	}
	return updated, nil
}

// UnsuspendReseller reactivates a WHM Reseller (Root Admin only) and restores ONLY child
// accounts suspended via 'root_reseller_cascade', leaving 'reseller', 'root', and
// 'bandwidth_limit' suspensions intact.
func (s *Service) UnsuspendReseller(ctx context.Context, actor Actor, resellerID string) (Reseller, error) {
	if !actor.IsRootAdmin() {
		return Reseller{}, ErrForbidden
	}

	now := s.now().UTC()
	var updated Reseller
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		res, err := s.repo.GetResellerForUpdate(txCtx, resellerID)
		if err != nil {
			return err
		}

		res.Status = ResellerStatusActive
		res.SuspendedBy = SuspendedByNone
		res.SuspendReason = ""
		res.UpdatedAt = now
		if err := s.repo.UpdateReseller(txCtx, res); err != nil {
			return err
		}

		restored, err := s.repo.CascadeUnsuspendResellerAccounts(txCtx, res.ID, now)
		if err != nil {
			return err
		}

		evictKeys := []string{ResellerCacheKey(res.ID)}
		evictTags := []string{ResellerTag(res.ID)}
		for _, acct := range restored {
			evictKeys = append(evictKeys, AccountGateCacheKey(acct.ID))
			evictTags = append(evictTags, AccountTag(acct.ID))
			tx.DeferEvent(AccountLifecycleEvent{
				Name:            EventAccountUnsuspended,
				AccountID:       acct.ID,
				Username:        acct.Username,
				NodeID:          acct.NodeID,
				OwnerResellerID: cloneStringPtr(acct.OwnerResellerID),
				Status:          acct.Status,
				SuspendedBy:     acct.SuspendedBy,
				OccurredAt:      now,
			})
		}

		tx.DeferEvict(evictKeys, evictTags)
		updated = res.Clone()
		return nil
	})
	if err != nil {
		return Reseller{}, err
	}
	return updated, nil
}

// --- Feature Lists ---

// CreateFeatureList creates a Root-owned or Reseller-owned cPanel Feature List.
func (s *Service) CreateFeatureList(ctx context.Context, actor Actor, req CreateFeatureListRequest) (FeatureList, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return FeatureList{}, fmt.Errorf("%w: feature list name is required", ErrInvalidInput)
	}
	if err := req.Features.Validate(); err != nil {
		return FeatureList{}, err
	}

	var ownerID *string
	switch {
	case actor.IsRootAdmin():
		ownerID = nil
	case actor.IsReseller():
		if strings.EqualFold(name, RootDisabledFeatureListName) || strings.EqualFold(name, RootDefaultFeatureListName) {
			return FeatureList{}, fmt.Errorf("%w: feature list name %q is reserved for root", ErrInvalidInput, name)
		}
		res, err := s.loadActiveResellerWithACL(ctx, actor.ResellerID, ACLManageFeatures)
		if err != nil {
			return FeatureList{}, err
		}
		id := res.ID
		ownerID = &id
	default:
		return FeatureList{}, ErrForbidden
	}

	now := s.now().UTC()
	fl := FeatureList{
		ID:              s.newID(),
		OwnerResellerID: cloneStringPtr(ownerID),
		Name:            name,
		IsSystem:        false,
		Features:        req.Features.Clone(),
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if fl.Features == nil {
		fl.Features = FeatureMap{}
	}

	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		if err := s.repo.CreateFeatureList(txCtx, fl); err != nil {
			return err
		}
		tx.DeferEvict(
			[]string{FeatureListsByOwnerCacheKey(ownerID)},
			[]string{OwnerFeatureListsTag(ownerID)},
		)
		return nil
	})
	if err != nil {
		return FeatureList{}, err
	}
	return fl.Clone(), nil
}

// UpdateFeatureList modifies an existing Feature List.
// Updating Root's master 'disabled' ceiling evicts cpanel:features:disabled post-commit.
// Resellers attempting to modify Root's or another Reseller's Feature List receive ErrNotFound.
func (s *Service) UpdateFeatureList(ctx context.Context, actor Actor, featureListID string, req UpdateFeatureListRequest) (FeatureList, error) {
	if !actor.IsRootAdmin() && !actor.IsReseller() {
		return FeatureList{}, ErrForbidden
	}
	if err := req.Features.Validate(); err != nil {
		return FeatureList{}, err
	}

	now := s.now().UTC()
	var updated FeatureList
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		fl, err := s.repo.GetFeatureList(txCtx, featureListID)
		if err != nil {
			return err
		}

		if actor.IsReseller() {
			// IDOR protection: cross-reseller or root feature lists return ErrNotFound.
			if fl.OwnerResellerID == nil || *fl.OwnerResellerID != actor.ResellerID {
				return ErrNotFound
			}
			if _, err := s.loadActiveResellerWithACL(txCtx, actor.ResellerID, ACLManageFeatures); err != nil {
				return err
			}
		}

		if strings.TrimSpace(req.Name) != "" && !fl.IsSystem {
			fl.Name = strings.TrimSpace(req.Name)
		}
		fl.Features = req.Features.Clone()
		if fl.Features == nil {
			fl.Features = FeatureMap{}
		}
		fl.UpdatedAt = now

		if err := s.repo.UpdateFeatureList(txCtx, fl); err != nil {
			return err
		}

		evictKeys := []string{FeatureListsByOwnerCacheKey(fl.OwnerResellerID)}
		evictTags := []string{OwnerFeatureListsTag(fl.OwnerResellerID)}
		if fl.OwnerResellerID == nil {
			// Root-owned feature list (including 'disabled' master ceiling or 'default'):
			// evict RootDisabledFeaturesTag so every cached EffectiveAccountGate refreshes.
			evictTags = append(evictTags, RootDisabledFeaturesTag)
		} else {
			evictTags = append(evictTags, ResellerTag(*fl.OwnerResellerID))
		}
		tx.DeferEvict(evictKeys, evictTags)
		updated = fl.Clone()
		return nil
	})
	if err != nil {
		return FeatureList{}, err
	}
	return updated, nil
}

// --- Hosting Packages ---

// CreatePackage creates a Root-owned or Reseller-owned Hosting Package.
func (s *Service) CreatePackage(ctx context.Context, actor Actor, req CreatePackageRequest) (Package, error) {
	rawName := strings.TrimSpace(req.Name)
	if rawName == "" {
		return Package{}, fmt.Errorf("%w: package name is required", ErrInvalidInput)
	}
	if strings.TrimSpace(req.FeatureListID) == "" {
		return Package{}, fmt.Errorf("%w: feature_list_id is required", ErrInvalidInput)
	}
	limits := req.Limits.Clone()
	if limits.ShellAccess == "" {
		limits.ShellAccess = ShellAccessDisabled
	}
	if len(limits.AllowedRuntimes) == 0 {
		limits.AllowedRuntimes = DefaultPackageAllowedRuntimes()
	}
	if err := ValidatePackageLimits(limits); err != nil {
		return Package{}, err
	}

	now := s.now().UTC()
	var created Package
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		var (
			ownerID *string
			pkgName = rawName
			shared  = req.SharedWithResellers
		)

		switch {
		case actor.IsRootAdmin():
			ownerID = nil
		case actor.IsReseller():
			if req.SharedWithResellers {
				return fmt.Errorf("%w: only root_admin may create shared packages", ErrForbidden)
			}
			res, err := s.loadActiveResellerWithACL(txCtx, actor.ResellerID, ACLAddPkg)
			if err != nil {
				return err
			}
			if err := validateResellerPackageConstraints(res, limits); err != nil {
				return err
			}
			id := res.ID
			ownerID = &id
			shared = false
			prefix := res.Username + "_"
			if !strings.HasPrefix(pkgName, prefix) {
				pkgName = prefix + pkgName
			}
		default:
			return ErrForbidden
		}

		fl, err := s.repo.GetFeatureList(txCtx, req.FeatureListID)
		if err != nil {
			return err
		}
		if err := ensureFeatureListUsableByOwner(fl, ownerID); err != nil {
			return err
		}

		pkg := Package{
			ID:                  s.newID(),
			OwnerResellerID:     cloneStringPtr(ownerID),
			Name:                pkgName,
			SharedWithResellers: shared,
			FeatureListID:       fl.ID,
			PackageLimits:       limits,
			CreatedAt:           now,
			UpdatedAt:           now,
		}
		if err := s.repo.CreatePackage(txCtx, pkg); err != nil {
			return err
		}

		evictTags := []string{OwnerPackagesTag(ownerID)}
		if ownerID == nil {
			evictTags = append(evictTags, SharedPackagesTag)
		}
		tx.DeferEvict(
			[]string{PackagesByOwnerCacheKey(ownerID)},
			evictTags,
		)
		created = pkg.Clone()
		return nil
	})
	if err != nil {
		return Package{}, err
	}
	return created, nil
}

// UpdatePackage implements WHM edit_pkg semantics (Spec §3.3):
//   - Cross-reseller or Root packages return ErrNotFound to non-owning resellers.
//   - Raising limits locks every affected reseller (FOR UPDATE) and returns ErrQuotaExceeded
//     if any non-oversold reseller's pool would be exceeded (unless Root passes ForceGrandfather on a Root package).
//   - Lowering limits or removing features grandfathers existing accounts without deleting data.
//   - Emits transactional outbox event 'hosting.package.updated' and evicts cpanel:pkg:{id} post-commit.
func (s *Service) UpdatePackage(ctx context.Context, actor Actor, packageID string, req UpdatePackageRequest) (Package, error) {
	if !actor.IsRootAdmin() && !actor.IsReseller() {
		return Package{}, ErrForbidden
	}
	limits := req.Limits.Clone()
	if limits.ShellAccess == "" {
		limits.ShellAccess = ShellAccessDisabled
	}
	if err := ValidatePackageLimits(limits); err != nil {
		return Package{}, err
	}

	now := s.now().UTC()
	var updated Package
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		pkg, err := s.repo.GetPackageForUpdate(txCtx, packageID)
		if err != nil {
			return err
		}

		if actor.IsReseller() {
			// IDOR check first: Reseller cannot discover or edit Root's or another Reseller's package.
			if pkg.OwnerResellerID == nil || *pkg.OwnerResellerID != actor.ResellerID {
				return ErrNotFound
			}
			res, err := s.loadActiveResellerWithACL(txCtx, actor.ResellerID, ACLEditPkg)
			if err != nil {
				return err
			}
			if err := validateResellerPackageConstraints(res, limits); err != nil {
				return err
			}
		}

		featureListID := pkg.FeatureListID
		if strings.TrimSpace(req.FeatureListID) != "" {
			fl, err := s.repo.GetFeatureList(txCtx, req.FeatureListID)
			if err != nil {
				return err
			}
			if err := ensureFeatureListUsableByOwner(fl, pkg.OwnerResellerID); err != nil {
				return err
			}
			featureListID = fl.ID
		}

		affectedAccounts, err := s.repo.ListAccountsByPackage(txCtx, pkg.ID)
		if err != nil {
			return err
		}
		affectedResellerIDs, err := s.repo.ListResellerIDsUsingPackage(txCtx, pkg.ID)
		if err != nil {
			return err
		}

		// Validate reseller pools when raising limits (unless Root passes ForceGrandfather on a Root package).
		skipQuotaCheck := actor.IsRootAdmin() && req.ForceGrandfather && pkg.OwnerResellerID == nil
		if !skipQuotaCheck && limitsIncreased(pkg.PackageLimits, limits) {
			accountsPerReseller := make(map[string]int)
			for _, acct := range affectedAccounts {
				if acct.IsResellerSelf || acct.OwnerResellerID == nil {
					continue
				}
				accountsPerReseller[*acct.OwnerResellerID]++
			}

			for _, resID := range affectedResellerIDs {
				n := int64(accountsPerReseller[resID])
				if n == 0 {
					continue
				}
				res, err := s.repo.GetResellerForUpdate(txCtx, resID)
				if err != nil {
					return err
				}
				existingAlloc, err := s.repo.GetResellerPoolAllocation(txCtx, resID)
				if err != nil {
					return err
				}
				existingUsage, err := s.repo.GetResellerPoolMeasuredUsage(txCtx, resID)
				if err != nil {
					return err
				}

				oldDBs := max(0, pkg.MaxDatabases)
				newDBs := max(0, limits.MaxDatabases)
				delta := PoolUsage{
					Accounts:    0,
					DiskMB:      n * (limits.DiskQuotaMB - pkg.DiskQuotaMB),
					BandwidthMB: n * (limits.BandwidthQuotaMB - pkg.BandwidthQuotaMB),
					Databases:   int(n) * (newDBs - oldDBs),
				}
				if err := evaluateResellerPoolDelta(res, existingAlloc, existingUsage, limits, delta); err != nil {
					return err
				}
			}
		}

		if strings.TrimSpace(req.Name) != "" {
			newName := strings.TrimSpace(req.Name)
			if actor.IsReseller() {
				res, err := s.repo.GetReseller(txCtx, actor.ResellerID)
				if err != nil {
					return err
				}
				prefix := res.Username + "_"
				if !strings.HasPrefix(newName, prefix) {
					newName = prefix + newName
				}
			}
			pkg.Name = newName
		}
		if req.SharedWithResellers != nil && actor.IsRootAdmin() && pkg.OwnerResellerID == nil {
			pkg.SharedWithResellers = *req.SharedWithResellers
		}
		pkg.FeatureListID = featureListID
		pkg.PackageLimits = limits
		pkg.UpdatedAt = now

		if err := s.repo.UpdatePackage(txCtx, pkg); err != nil {
			return err
		}

		affectedIDs := make([]string, 0, len(affectedAccounts))
		for _, acct := range affectedAccounts {
			affectedIDs = append(affectedIDs, acct.ID)
		}

		tx.DeferEvent(PackageUpdatedEvent{
			PackageID:          pkg.ID,
			AffectedAccountIDs: affectedIDs,
			Limits:             pkg.PackageLimits.Clone(),
			FeatureListID:      pkg.FeatureListID,
			UpdatedAt:          now,
		})
		evictTags := []string{OwnerPackagesTag(pkg.OwnerResellerID), PackageTag(pkg.ID)}
		if pkg.OwnerResellerID == nil {
			evictTags = append(evictTags, SharedPackagesTag)
		}
		tx.DeferEvict(
			[]string{PackagesByOwnerCacheKey(pkg.OwnerResellerID)},
			evictTags,
		)

		updated = pkg.Clone()
		return nil
	})
	if err != nil {
		return Package{}, err
	}
	return updated, nil
}

// --- End-User Hosting Accounts ---

// CreateAccount provisions a hard-isolated End-User hosting account under either Root or an
// active Reseller, atomically enforcing Reseller pool limits (FOR UPDATE) and the global eTLD+1 claim lock.
func (s *Service) CreateAccount(ctx context.Context, actor Actor, req CreateAccountRequest) (Account, error) {
	var ownerResellerID *string
	switch {
	case actor.IsRootAdmin():
		if req.OwnerResellerID != nil && strings.TrimSpace(*req.OwnerResellerID) != "" {
			id := strings.TrimSpace(*req.OwnerResellerID)
			ownerResellerID = &id
		}
	case actor.IsReseller():
		if req.OwnerResellerID != nil && strings.TrimSpace(*req.OwnerResellerID) != "" && strings.TrimSpace(*req.OwnerResellerID) != actor.ResellerID {
			return Account{}, ErrForbidden
		}
		id := actor.ResellerID
		ownerResellerID = &id
	default:
		return Account{}, ErrForbidden
	}

	username, err := ValidateUsername(req.Username)
	if err != nil {
		return Account{}, err
	}
	fqdn, etld, err := NormalizeAndExtractETLDPlusOne(req.PrimaryDomain, s.reservedHosts)
	if err != nil {
		return Account{}, err
	}
	contactEmail := strings.TrimSpace(req.ContactEmail)
	nodeID := strings.TrimSpace(req.NodeID)
	packageID := strings.TrimSpace(req.PackageID)
	if contactEmail == "" || packageID == "" {
		return Account{}, fmt.Errorf("%w: contact_email and package_id are required", ErrInvalidInput)
	}
	if nodeID == "" && s.nodeDir == nil {
		return Account{}, fmt.Errorf("%w: contact_email, node_id, and package_id are required", ErrInvalidInput)
	}

	now := s.now().UTC()
	var created Account
	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		pkg, err := s.repo.GetPackage(txCtx, packageID)
		if err != nil {
			return err
		}
		if actor.IsReseller() {
			if !packageUsableByReseller(pkg, actor.ResellerID) {
				return ErrNotFound
			}
		}

		var allowedNodeIDs []string
		if ownerResellerID != nil {
			res, err := s.repo.GetResellerForUpdate(txCtx, *ownerResellerID)
			if err != nil {
				return err
			}
			if res.Status != ResellerStatusActive {
				return fmt.Errorf("%w: reseller is suspended", ErrForbidden)
			}
			if actor.IsReseller() && !res.ACL.Has(ACLCreateAcct) {
				return fmt.Errorf("%w: missing reseller ACL %s", ErrForbidden, ACLCreateAcct)
			}
			if actor.IsReseller() {
				if err := validateResellerPackageConstraints(res, pkg.PackageLimits); err != nil {
					return err
				}
			}
			allowedNodeIDs = res.AllowedNodeIDs
			if nodeID != "" && len(res.AllowedNodeIDs) > 0 && !slices.Contains(res.AllowedNodeIDs, nodeID) {
				return fmt.Errorf("%w: node %q is not permitted for reseller", ErrForbidden, nodeID)
			}

			existingAlloc, err := s.repo.GetResellerPoolAllocation(txCtx, res.ID)
			if err != nil {
				return err
			}
			existingUsage, err := s.repo.GetResellerPoolMeasuredUsage(txCtx, res.ID)
			if err != nil {
				return err
			}
			if err := EvaluateResellerPool(res, existingAlloc, existingUsage, pkg.PackageLimits); err != nil {
				return err
			}
		}

		resolvedNodeID, err := s.resolveTargetNodeID(txCtx, allowedNodeIDs, nodeID)
		if err != nil {
			return err
		}
		if resolvedNodeID == "" {
			return fmt.Errorf("%w: node_id is required", ErrInvalidInput)
		}
		if len(allowedNodeIDs) > 0 && !slices.Contains(allowedNodeIDs, resolvedNodeID) {
			return fmt.Errorf("%w: node %q is not permitted for reseller", ErrForbidden, resolvedNodeID)
		}
		nodeID = resolvedNodeID

		// Acquire domain-tree lock and validate hierarchical ownership before provisioning
		// identity_users so conflicting claims fail fast with zero orphaned identity rows.
		if err := s.validatePrimaryDomainClaim(txCtx, actor, fqdn, etld); err != nil {
			return err
		}

		identityUserID := strings.TrimSpace(req.IdentityUserID)
		if identityUserID == "" {
			if s.identity == nil {
				return fmt.Errorf("%w: identity_user_id is required when identity gateway is unconfigured", ErrInvalidInput)
			}
			idUser, err := s.provisionEndUserIdentity(txCtx, username, fqdn, req.Password, ownerResellerID)
			if err != nil {
				return err
			}
			identityUserID = idUser.ID
		}

		uid, err := s.repo.NextLinuxUID(txCtx)
		if err != nil {
			return err
		}
		if uid < MinLinuxUID || uid > MaxLinuxUID {
			return fmt.Errorf("%w: allocated linux_uid %d out of bounds [%d,%d]", ErrQuotaExceeded, uid, MinLinuxUID, MaxLinuxUID)
		}

		acct := Account{
			ID:              s.newID(),
			Username:        username,
			LinuxUID:        uid,
			LinuxGID:        uid,
			NodeID:          nodeID,
			OwnerResellerID: cloneStringPtr(ownerResellerID),
			IdentityUserID:  identityUserID,
			PackageID:       pkg.ID,
			PrimaryDomain:   fqdn,
			HomeDir:         "/home/" + username,
			ContactEmail:    contactEmail,
			IsResellerSelf:  false,
			Status:          AccountStatusActive,
			SuspendedBy:     SuspendedByNone,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		if err := s.repo.CreateAccount(txCtx, acct); err != nil {
			return err
		}
		if err := s.repo.ClaimRootDomain(txCtx, ClaimedRootDomain{
			ETLDPlusOne: fqdn,
			AccountID:   acct.ID,
			ClaimedAt:   now,
		}); err != nil {
			return err
		}

		primaryDom := Domain{
			ID:             s.newID(),
			AccountID:      acct.ID,
			Domain:         fqdn,
			ETLDPlusOne:    etld,
			Kind:           DomainKindPrimary,
			DocrootRelpath: "public_html",
			RuntimeType:    defaultDomainRuntime(pkg.AllowedRuntimes),
			ForceHTTPS:     true,
			SSLStatus:      SSLStatusPending,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if err := s.repo.CreateDomain(txCtx, primaryDom); err != nil {
			return err
		}

		tx.DeferEvent(AccountLifecycleEvent{
			Name:            EventAccountProvisioned,
			AccountID:       acct.ID,
			Username:        acct.Username,
			NodeID:          acct.NodeID,
			OwnerResellerID: cloneStringPtr(acct.OwnerResellerID),
			PackageID:       acct.PackageID,
			Status:          acct.Status,
			OccurredAt:      now,
		})
		domKeys, domTags := domainOwnerEvictionTargets(fqdn, etld)
		evictKeys := append([]string{AccountGateCacheKey(acct.ID), AccountIDByIdentityUserCacheKey(acct.IdentityUserID)}, domKeys...)
		evictTags := append([]string{AccountTag(acct.ID)}, domTags...)
		tx.DeferEvict(evictKeys, evictTags)
		created = acct.Clone()
		return nil
	})
	if err != nil {
		return Account{}, err
	}
	return created, nil
}

// ModifyAccount updates an account's contact email while enforcing IDOR and self-account protection.
func (s *Service) ModifyAccount(ctx context.Context, actor Actor, accountID string, req ModifyAccountRequest) (Account, error) {
	if !actor.IsRootAdmin() && !actor.IsReseller() {
		return Account{}, ErrForbidden
	}
	contactEmail := strings.TrimSpace(req.ContactEmail)
	if contactEmail == "" {
		return Account{}, fmt.Errorf("%w: contact_email is required", ErrInvalidInput)
	}

	now := s.now().UTC()
	var updated Account
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		acct, err := s.repo.GetAccountForUpdate(txCtx, accountID)
		if err != nil {
			return err
		}
		if err := s.authorizeAccountMutation(txCtx, actor, acct, ACLModifyAcct); err != nil {
			return err
		}

		acct.ContactEmail = contactEmail
		acct.UpdatedAt = now
		if err := s.repo.UpdateAccount(txCtx, acct); err != nil {
			return err
		}
		tx.DeferEvict([]string{AccountGateCacheKey(acct.ID)}, []string{AccountTag(acct.ID)})
		updated = acct.Clone()
		return nil
	})
	if err != nil {
		return Account{}, err
	}
	return updated, nil
}

// UpgradeAccountPackage moves an account to newPackageID, re-validating the owning reseller's
// pool limits atomically under FOR UPDATE.
func (s *Service) UpgradeAccountPackage(ctx context.Context, actor Actor, accountID, newPackageID string) (Account, error) {
	if !actor.IsRootAdmin() && !actor.IsReseller() {
		return Account{}, ErrForbidden
	}
	newPackageID = strings.TrimSpace(newPackageID)
	if newPackageID == "" {
		return Account{}, fmt.Errorf("%w: package_id is required", ErrInvalidInput)
	}

	now := s.now().UTC()
	var updated Account
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		acct, err := s.repo.GetAccountForUpdate(txCtx, accountID)
		if err != nil {
			return err
		}
		if err := s.authorizeAccountMutation(txCtx, actor, acct, ACLUpgradeAcct); err != nil {
			return err
		}

		oldPkg, err := s.repo.GetPackage(txCtx, acct.PackageID)
		if err != nil {
			return err
		}
		newPkg, err := s.repo.GetPackage(txCtx, newPackageID)
		if err != nil {
			return err
		}
		if actor.IsReseller() && !packageUsableByReseller(newPkg, actor.ResellerID) {
			return ErrNotFound
		}

		if acct.OwnerResellerID != nil && !acct.IsResellerSelf {
			res, err := s.repo.GetResellerForUpdate(txCtx, *acct.OwnerResellerID)
			if err != nil {
				return err
			}
			if actor.IsReseller() {
				if err := validateResellerPackageConstraints(res, newPkg.PackageLimits); err != nil {
					return err
				}
			}

			// Allow pure package downgrades even when the reseller is grandfathered or
			// currently over measured usage; enforce pool expansion checks only when limits rise.
			if limitsIncreased(oldPkg.PackageLimits, newPkg.PackageLimits) {
				existingAlloc, err := s.repo.GetResellerPoolAllocation(txCtx, res.ID)
				if err != nil {
					return err
				}
				existingUsage, err := s.repo.GetResellerPoolMeasuredUsage(txCtx, res.ID)
				if err != nil {
					return err
				}

				delta := PoolUsage{
					Accounts:    0,
					DiskMB:      newPkg.DiskQuotaMB - oldPkg.DiskQuotaMB,
					BandwidthMB: newPkg.BandwidthQuotaMB - oldPkg.BandwidthQuotaMB,
					Databases:   max(0, newPkg.MaxDatabases) - max(0, oldPkg.MaxDatabases),
				}
				if err := evaluateResellerPoolDelta(res, existingAlloc, existingUsage, newPkg.PackageLimits, delta); err != nil {
					return err
				}
			}
		}

		acct.PackageID = newPkg.ID
		acct.UpdatedAt = now
		if err := s.repo.UpdateAccount(txCtx, acct); err != nil {
			return err
		}

		tx.DeferEvent(AccountLifecycleEvent{
			Name:            EventAccountUpgraded,
			AccountID:       acct.ID,
			Username:        acct.Username,
			NodeID:          acct.NodeID,
			OwnerResellerID: cloneStringPtr(acct.OwnerResellerID),
			PackageID:       acct.PackageID,
			Status:          acct.Status,
			OccurredAt:      now,
		})
		tx.DeferEvict(
			[]string{AccountGateCacheKey(acct.ID)},
			[]string{AccountTag(acct.ID)},
		)
		updated = acct.Clone()
		return nil
	})
	if err != nil {
		return Account{}, err
	}
	return updated, nil
}

// TransferAccountOwner transfers account ownership between Root and any Reseller (Root Admin only),
// re-validating package ownership compatibility, target Reseller quota pool, and allowed nodes atomically.
// An optional targetPackageID may be supplied to atomically reassign an account off its previous
// reseller's private package onto a Root-owned or target-reseller-owned package.
func (s *Service) TransferAccountOwner(ctx context.Context, actor Actor, accountID string, targetResellerID *string, targetPackageID ...string) (Account, error) {
	if !actor.IsRootAdmin() {
		return Account{}, ErrForbidden
	}

	var normTarget *string
	if targetResellerID != nil && strings.TrimSpace(*targetResellerID) != "" {
		id := strings.TrimSpace(*targetResellerID)
		normTarget = &id
	}
	requestedPkgID := ""
	if len(targetPackageID) > 0 {
		requestedPkgID = strings.TrimSpace(targetPackageID[0])
	}

	now := s.now().UTC()
	var updated Account
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		acct, err := s.repo.GetAccountForUpdate(txCtx, accountID)
		if err != nil {
			return err
		}
		if acct.IsResellerSelf {
			return fmt.Errorf("%w: reseller self-account must remain root-owned", ErrForbidden)
		}
		if acct.Status == AccountStatusTerminating {
			return fmt.Errorf("%w: cannot transfer terminating account", ErrInvalidStateTransition)
		}

		effectivePkgID := acct.PackageID
		if requestedPkgID != "" {
			effectivePkgID = requestedPkgID
		}
		pkg, err := s.repo.GetPackage(txCtx, effectivePkgID)
		if err != nil {
			return err
		}
		// Prevent cross-reseller package coupling: target owner must be compatible with pkg.OwnerResellerID.
		if normTarget == nil {
			if pkg.OwnerResellerID != nil {
				return fmt.Errorf("%w: account package %q belongs to a reseller; specify a root-owned target package", ErrInvalidInput, pkg.ID)
			}
		} else {
			if pkg.OwnerResellerID != nil && *pkg.OwnerResellerID != *normTarget {
				return fmt.Errorf("%w: account package %q belongs to another reseller; specify a root or target-reseller package", ErrInvalidInput, pkg.ID)
			}
		}

		oldOwner := cloneStringPtr(acct.OwnerResellerID)
		if stringPtrEqual(oldOwner, normTarget) {
			if acct.PackageID != pkg.ID {
				return fmt.Errorf("%w: use UpgradeAccountPackage to change package without changing owner", ErrInvalidInput)
			}
			updated = acct.Clone()
			return nil
		}

		if normTarget != nil && !stringPtrEqual(oldOwner, normTarget) {
			target, err := s.repo.GetResellerForUpdate(txCtx, *normTarget)
			if err != nil {
				return err
			}
			if target.Status != ResellerStatusActive {
				return fmt.Errorf("%w: target reseller is suspended", ErrForbidden)
			}
			if len(target.AllowedNodeIDs) > 0 && !slices.Contains(target.AllowedNodeIDs, acct.NodeID) {
				return fmt.Errorf("%w: account node %q not allowed for target reseller", ErrForbidden, acct.NodeID)
			}
			existingAlloc, err := s.repo.GetResellerPoolAllocation(txCtx, target.ID)
			if err != nil {
				return err
			}
			existingUsage, err := s.repo.GetResellerPoolMeasuredUsage(txCtx, target.ID)
			if err != nil {
				return err
			}
			if err := EvaluateResellerPool(target, existingAlloc, existingUsage, pkg.PackageLimits); err != nil {
				return err
			}
		}

		acct.OwnerResellerID = cloneStringPtr(normTarget)
		acct.PackageID = pkg.ID
		acct.UpdatedAt = now
		if err := s.repo.UpdateAccount(txCtx, acct); err != nil {
			return err
		}

		tx.DeferEvent(AccountLifecycleEvent{
			Name:            EventAccountOwnerTransferred,
			AccountID:       acct.ID,
			Username:        acct.Username,
			NodeID:          acct.NodeID,
			OwnerResellerID: cloneStringPtr(acct.OwnerResellerID),
			PackageID:       acct.PackageID,
			Status:          acct.Status,
			OccurredAt:      now,
		})
		tx.DeferEvict([]string{AccountGateCacheKey(acct.ID)}, []string{AccountTag(acct.ID)})
		updated = acct.Clone()
		return nil
	})
	if err != nil {
		return Account{}, err
	}
	return updated, nil
}

// SuspendAccount suspends a hosting account via the Spec §5 Layer 8 state machine,
// revoking active sessions and evicting cpanel:acct:v1:{accountId} strictly post-commit.
func (s *Service) SuspendAccount(ctx context.Context, actor Actor, accountID, reason string) (Account, error) {
	if !actor.IsRootAdmin() && !actor.IsReseller() {
		return Account{}, ErrForbidden
	}

	now := s.now().UTC()
	var (
		updated Account
		changed bool
	)
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		acct, err := s.repo.GetAccountForUpdate(txCtx, accountID)
		if err != nil {
			return err
		}
		if err := s.authorizeAccountMutation(txCtx, actor, acct, ACLSuspendAcct); err != nil {
			return err
		}

		action := SuspendActionResellerSuspend
		if actor.IsRootAdmin() {
			action = SuspendActionRootSuspend
		}
		tr, err := EvaluateAccountSuspensionTransition(acct.Status, acct.SuspendedBy, action)
		if err != nil {
			return err
		}

		changed = tr.Changed
		if tr.Changed {
			acct.Status = tr.NextStatus
			acct.SuspendedBy = tr.NextSuspendedBy
			acct.SuspendReason = strings.TrimSpace(reason)
			ts := now
			acct.SuspendedAt = &ts
			acct.UpdatedAt = now
			if err := s.repo.UpdateAccount(txCtx, acct); err != nil {
				return err
			}
			tx.DeferEvent(AccountLifecycleEvent{
				Name:            EventAccountSuspended,
				AccountID:       acct.ID,
				Username:        acct.Username,
				NodeID:          acct.NodeID,
				OwnerResellerID: cloneStringPtr(acct.OwnerResellerID),
				Status:          acct.Status,
				SuspendedBy:     acct.SuspendedBy,
				Reason:          acct.SuspendReason,
				OccurredAt:      now,
			})
			tx.DeferEvict([]string{AccountGateCacheKey(acct.ID)}, []string{AccountTag(acct.ID)})
		}
		updated = acct.Clone()
		return nil
	})
	if err != nil {
		return Account{}, err
	}

	if changed && s.identity != nil {
		_ = s.identity.RevokeUserSessions(ctx, updated.IdentityUserID)
	}
	return updated, nil
}

// UnsuspendAccount reactivates a suspended hosting account via the Spec §5 Layer 8 state machine.
// Resellers attempting to unsuspend a root- or cascade-suspended account receive ErrForbidden.
func (s *Service) UnsuspendAccount(ctx context.Context, actor Actor, accountID string) (Account, error) {
	if !actor.IsRootAdmin() && !actor.IsReseller() {
		return Account{}, ErrForbidden
	}

	now := s.now().UTC()
	var updated Account
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		acct, err := s.repo.GetAccountForUpdate(txCtx, accountID)
		if err != nil {
			return err
		}
		if err := s.authorizeAccountMutation(txCtx, actor, acct, ACLSuspendAcct); err != nil {
			return err
		}

		action := SuspendActionResellerUnsuspend
		if actor.IsRootAdmin() {
			action = SuspendActionRootUnsuspend
		}
		tr, err := EvaluateAccountSuspensionTransition(acct.Status, acct.SuspendedBy, action)
		if err != nil {
			return err
		}

		if tr.Changed {
			acct.Status = tr.NextStatus
			acct.SuspendedBy = tr.NextSuspendedBy
			acct.SuspendReason = ""
			acct.SuspendedAt = nil
			acct.UpdatedAt = now
			if err := s.repo.UpdateAccount(txCtx, acct); err != nil {
				return err
			}
			tx.DeferEvent(AccountLifecycleEvent{
				Name:            EventAccountUnsuspended,
				AccountID:       acct.ID,
				Username:        acct.Username,
				NodeID:          acct.NodeID,
				OwnerResellerID: cloneStringPtr(acct.OwnerResellerID),
				Status:          acct.Status,
				SuspendedBy:     acct.SuspendedBy,
				OccurredAt:      now,
			})
			tx.DeferEvict([]string{AccountGateCacheKey(acct.ID)}, []string{AccountTag(acct.ID)})
		}
		updated = acct.Clone()
		return nil
	})
	if err != nil {
		return Account{}, err
	}
	return updated, nil
}

// TerminateAccount deletes a hosting account, releases all eTLD+1 root domain claims,
// emits hosting.account.terminated, and revokes active sessions post-commit.
func (s *Service) TerminateAccount(ctx context.Context, actor Actor, accountID string) error {
	if !actor.IsRootAdmin() && !actor.IsReseller() {
		return ErrForbidden
	}

	now := s.now().UTC()
	var terminated Account
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		acct, err := s.repo.GetAccountForUpdate(txCtx, accountID)
		if err != nil {
			return err
		}
		if err := s.authorizeAccountMutation(txCtx, actor, acct, ACLKillAcct); err != nil {
			return err
		}

		domains, err := s.repo.ListDomainsByAccount(txCtx, acct.ID)
		if err != nil {
			return err
		}
		var claimedZones []string
		if treeRepo, ok := s.repo.(DomainTreeRepository); ok {
			claims, cerr := treeRepo.ListClaimedDomainsByAccount(txCtx, acct.ID)
			if cerr != nil {
				return cerr
			}
			for _, c := range claims {
				claimedZones = append(claimedZones, c.ETLDPlusOne)
			}
		}
		if err := s.repo.DeleteAccount(txCtx, acct.ID); err != nil {
			return err
		}

		evictKeys := []string{AccountGateCacheKey(acct.ID), AccountIDByIdentityUserCacheKey(acct.IdentityUserID)}
		evictTags := []string{AccountTag(acct.ID)}
		for _, d := range domains {
			claimedZones = append(claimedZones, d.Domain, d.ETLDPlusOne)
		}
		domKeys, domTags := domainOwnerEvictionTargets(claimedZones...)
		evictKeys = append(evictKeys, domKeys...)
		evictTags = append(evictTags, domTags...)

		tx.DeferEvent(AccountLifecycleEvent{
			Name:            EventAccountTerminated,
			AccountID:       acct.ID,
			Username:        acct.Username,
			NodeID:          acct.NodeID,
			OwnerResellerID: cloneStringPtr(acct.OwnerResellerID),
			Status:          AccountStatusTerminating,
			OccurredAt:      now,
		})
		tx.DeferEvict(evictKeys, evictTags)
		terminated = acct.Clone()
		return nil
	})
	if err != nil {
		return err
	}

	if s.identity != nil {
		_ = s.identity.RevokeUserSessions(ctx, terminated.IdentityUserID)
	}
	return nil
}

// --- Multi-Domain Engine & Global eTLD+1 Claim Lock ---

// CreateDomain attaches an addon, subdomain, or alias domain to accountID after enforcing
// ownership/IDOR checks, effective feature gates, package caps, docroot confinement, and
// global single-owner eTLD+1 claiming.
func (s *Service) CreateDomain(ctx context.Context, actor Actor, accountID string, req CreateDomainRequest) (Domain, error) {
	if req.Kind != DomainKindAddon && req.Kind != DomainKindSubdomain && req.Kind != DomainKindAlias {
		return Domain{}, fmt.Errorf("%w: domain kind must be addon, subdomain, or alias", ErrInvalidInput)
	}

	fqdn, etld, err := NormalizeAndExtractETLDPlusOne(req.Domain, s.reservedHosts)
	if err != nil {
		return Domain{}, err
	}
	docroot, err := ValidateDocrootRelpath(req.DocrootRelpath)
	if err != nil {
		return Domain{}, err
	}

	runtimeType := strings.ToLower(strings.TrimSpace(req.RuntimeType))
	if runtimeType == "" {
		runtimeType = RuntimeStatic
	}
	if !IsValidRuntime(runtimeType) {
		return Domain{}, fmt.Errorf("%w: invalid runtime_type %q", ErrInvalidInput, req.RuntimeType)
	}

	forceHTTPS := true
	if req.ForceHTTPS != nil {
		forceHTTPS = *req.ForceHTTPS
	}

	now := s.now().UTC()
	var created Domain
	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		acct, err := s.repo.GetAccountForUpdate(txCtx, accountID)
		if err != nil {
			return err
		}
		if err := s.authorizeAccountOperation(txCtx, actor, acct); err != nil {
			return err
		}

		gate, err := s.computeEffectiveAccountGate(txCtx, acct)
		if err != nil {
			return err
		}
		if gate.IsSuspended() {
			return ErrAccountSuspended
		}

		// Feature gate checks for domain kind and runtime.
		if err := checkDomainFeatureGates(gate, req.Kind, runtimeType); err != nil {
			return err
		}
		if !slices.Contains(gate.Limits.AllowedRuntimes, runtimeType) {
			return fmt.Errorf("%w: runtime %q not permitted by hosting package", ErrForbidden, runtimeType)
		}

		existingDomains, err := s.repo.ListDomainsByAccount(txCtx, acct.ID)
		if err != nil {
			return err
		}

		if err := checkDomainPackageCaps(gate.Limits, existingDomains, req.Kind); err != nil {
			return err
		}

		var parentID *string
		if req.Kind == DomainKindSubdomain {
			if req.ParentDomainID == nil || strings.TrimSpace(*req.ParentDomainID) == "" {
				return fmt.Errorf("%w: subdomain requires parent_domain_id", ErrInvalidInput)
			}
			pid := strings.TrimSpace(*req.ParentDomainID)
			var parent *Domain
			for i := range existingDomains {
				if existingDomains[i].ID == pid {
					parent = &existingDomains[i]
					break
				}
			}
			if parent == nil {
				return ErrNotFound
			}
			if !strings.HasSuffix(fqdn, "."+parent.Domain) {
				return fmt.Errorf("%w: subdomain %q must be a child of parent domain %q", ErrInvalidInput, fqdn, parent.Domain)
			}
			parentID = &pid
		}

		// Atomically validate hierarchical domain ownership and claim or confirm the owning zone.
		claimZone, err := s.resolveDomainClaimTarget(txCtx, acct.ID, fqdn, etld)
		if err != nil {
			return err
		}
		if err := s.repo.ClaimRootDomain(txCtx, ClaimedRootDomain{
			ETLDPlusOne: claimZone,
			AccountID:   acct.ID,
			ClaimedAt:   now,
		}); err != nil {
			return err
		}

		dom := Domain{
			ID:             s.newID(),
			AccountID:      acct.ID,
			Domain:         fqdn,
			ETLDPlusOne:    etld,
			Kind:           req.Kind,
			ParentDomainID: parentID,
			DocrootRelpath: docroot,
			RuntimeType:    runtimeType,
			RuntimeVersion: strings.TrimSpace(req.RuntimeVersion),
			EntryArgv:      cloneStrings(req.EntryArgv),
			ForceHTTPS:     forceHTTPS,
			SSLStatus:      SSLStatusPending,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if err := s.repo.CreateDomain(txCtx, dom); err != nil {
			return err
		}

		tx.DeferEvent(DomainLifecycleEvent{
			Name:        EventDomainCreated,
			DomainID:    dom.ID,
			AccountID:   acct.ID,
			Domain:      dom.Domain,
			ETLDPlusOne: dom.ETLDPlusOne,
			Kind:        dom.Kind,
			OccurredAt:  now,
		})
		domKeys, domTags := domainOwnerEvictionTargets(claimZone, fqdn, etld)
		tx.DeferEvict(domKeys, domTags)
		created = dom.Clone()
		return nil
	})
	if err != nil {
		return Domain{}, err
	}
	return created, nil
}

// DeleteDomain removes a non-primary domain from accountID and releases its eTLD+1 lock
// transactionally if it was the last remaining domain under that root.
func (s *Service) DeleteDomain(ctx context.Context, actor Actor, accountID, domainID string) error {
	now := s.now().UTC()
	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		acct, err := s.repo.GetAccountForUpdate(txCtx, accountID)
		if err != nil {
			return err
		}
		if err := s.authorizeAccountOperation(txCtx, actor, acct); err != nil {
			return err
		}
		if acct.Status == AccountStatusSuspended || acct.Status == AccountStatusTerminating {
			return ErrAccountSuspended
		}

		dom, err := s.repo.GetDomain(txCtx, domainID)
		if err != nil {
			return err
		}
		if dom.AccountID != acct.ID {
			return ErrNotFound
		}
		if dom.Kind == DomainKindPrimary {
			return fmt.Errorf("%w: primary domain cannot be deleted", ErrInvalidInput)
		}

		if err := s.repo.DeleteDomain(txCtx, dom.ID); err != nil {
			return err
		}
		if _, err := s.repo.ReleaseRootDomainIfUnused(txCtx, dom.ETLDPlusOne, acct.ID); err != nil {
			return err
		}

		tx.DeferEvent(DomainLifecycleEvent{
			Name:        EventDomainDeleted,
			DomainID:    dom.ID,
			AccountID:   acct.ID,
			Domain:      dom.Domain,
			ETLDPlusOne: dom.ETLDPlusOne,
			Kind:        dom.Kind,
			OccurredAt:  now,
		})
		domKeys, domTags := domainOwnerEvictionTargets(dom.Domain, dom.ETLDPlusOne)
		tx.DeferEvict(domKeys, domTags)
		return nil
	})
}

// --- Cached Hot-Path Reads & Feature Gate ---

// ResolveEffectiveAccountGate resolves an account's immutable status, package limits, and
// effective feature bitmap through the Two-Tier cache (cpanel:acct:v1:{accountId}) with
// 0 repository queries on steady-state hits and CachedBox negative caching on missing accounts.
func (s *Service) ResolveEffectiveAccountGate(ctx context.Context, accountID string) (EffectiveAccountGate, error) {
	accountID = strings.TrimSpace(accountID)
	if accountID == "" {
		return EffectiveAccountGate{}, ErrNotFound
	}

	loader := func(loadCtx context.Context) (EffectiveAccountGate, bool, error) {
		acct, err := s.repo.GetAccount(loadCtx, accountID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return EffectiveAccountGate{}, false, nil
			}
			return EffectiveAccountGate{}, false, err
		}
		gate, err := s.computeEffectiveAccountGate(loadCtx, acct)
		if err != nil {
			return EffectiveAccountGate{}, false, err
		}
		return gate, true, nil
	}

	if s.cache == nil {
		gate, found, err := loader(ctx)
		if err != nil {
			return EffectiveAccountGate{}, err
		}
		if !found {
			return EffectiveAccountGate{}, ErrNotFound
		}
		return gate, nil
	}

	gate, found, err := s.cache.GetOrLoadAccountGate(ctx, accountID, loader)
	if err != nil {
		return EffectiveAccountGate{}, err
	}
	if !found {
		return EffectiveAccountGate{}, ErrNotFound
	}
	return gate, nil
}

// CheckFeatureGate enforces both account suspension and the resolved effective feature ceiling
// on hot-path cPanel operations.
func (s *Service) CheckFeatureGate(ctx context.Context, accountID, featureName string) error {
	gate, err := s.ResolveEffectiveAccountGate(ctx, accountID)
	if err != nil {
		return err
	}
	if gate.IsSuspended() {
		return ErrAccountSuspended
	}
	if !gate.HasFeature(featureName) {
		return fmt.Errorf("%w: feature %q disabled by hosting package", ErrFeatureDisabled, featureName)
	}
	return nil
}

// GetReseller returns a cached Reseller profile (Root Admin or the Reseller itself; cross-reseller returns ErrNotFound).
func (s *Service) GetReseller(ctx context.Context, actor Actor, resellerID string) (Reseller, error) {
	if actor.IsReseller() && actor.ResellerID != resellerID {
		return Reseller{}, ErrNotFound
	}
	if !actor.IsRootAdmin() && !actor.IsReseller() {
		return Reseller{}, ErrForbidden
	}
	return s.loadResellerCached(ctx, resellerID)
}

func (s *Service) loadResellerCached(ctx context.Context, resellerID string) (Reseller, error) {
	loader := func(loadCtx context.Context) (Reseller, bool, error) {
		r, err := s.repo.GetReseller(loadCtx, resellerID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return Reseller{}, false, nil
			}
			return Reseller{}, false, err
		}
		return r, true, nil
	}

	if s.cache == nil {
		r, found, err := loader(ctx)
		if err != nil {
			return Reseller{}, err
		}
		if !found {
			return Reseller{}, ErrNotFound
		}
		return r, nil
	}

	r, found, err := s.cache.GetOrLoadReseller(ctx, resellerID, loader)
	if err != nil {
		return Reseller{}, err
	}
	if !found {
		return Reseller{}, ErrNotFound
	}
	return r, nil
}

// GetDomainOwner resolves the most-specific cached ClaimedRootDomain entry covering
// domainOrETLD (walking from exact FQDN down to registrable eTLD+1).
func (s *Service) GetDomainOwner(ctx context.Context, domainOrETLD string) (ClaimedRootDomain, error) {
	raw := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domainOrETLD)), ".")
	if raw == "" {
		return ClaimedRootDomain{}, ErrNotFound
	}
	zones := []string{raw}
	if fqdn, etld, err := NormalizeAndExtractETLDPlusOne(raw, nil); err == nil {
		zones = ZoneChainToETLD(fqdn, etld)
	}
	for _, z := range zones {
		c, err := s.getExactDomainOwnerCached(ctx, z)
		if err == nil {
			return c, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return ClaimedRootDomain{}, err
		}
	}
	return ClaimedRootDomain{}, ErrNotFound
}

func (s *Service) getExactDomainOwnerCached(ctx context.Context, zone string) (ClaimedRootDomain, error) {
	loader := func(loadCtx context.Context) (ClaimedRootDomain, bool, error) {
		c, err := s.repo.GetClaimedRootDomain(loadCtx, zone)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return ClaimedRootDomain{}, false, nil
			}
			return ClaimedRootDomain{}, false, err
		}
		return c, true, nil
	}

	if s.cache == nil {
		c, found, err := loader(ctx)
		if err != nil {
			return ClaimedRootDomain{}, err
		}
		if !found {
			return ClaimedRootDomain{}, ErrNotFound
		}
		return c, nil
	}

	c, found, err := s.cache.GetOrLoadDomainOwner(ctx, zone, loader)
	if err != nil {
		return ClaimedRootDomain{}, err
	}
	if !found {
		return ClaimedRootDomain{}, ErrNotFound
	}
	return c, nil
}

func domainOwnerEvictionTargets(zones ...string) (keys, tags []string) {
	seen := make(map[string]struct{}, len(zones))
	for _, raw := range zones {
		z := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if z == "" {
			continue
		}
		if _, dup := seen[z]; dup {
			continue
		}
		seen[z] = struct{}{}
		keys = append(keys, DomainOwnerCacheKey(z))
		tags = append(tags, DomainOwnerTag(z))
	}
	return keys, tags
}

// validatePrimaryDomainClaim enforces hierarchical zone ownership for account provisioning
// (CreateAccount / CreateReseller OwnsSelfAccount):
//   - Sibling subdomains under an unclaimed parent (e.g. awit.envaysoft.com & crm.envaysoft.com)
//     are independent primary zones and always permitted.
//   - Exact FQDN or exact claimed-zone collisions are always rejected with ErrDomainConflict.
//   - Ancestor/descendant claims owned by a different reseller (or root) reject a reseller with
//     ErrDomainConflict, whereas WHM Root or the same reseller may delegate a dedicated subdomain
//     into an isolated hosting account.
func (s *Service) validatePrimaryDomainClaim(txCtx context.Context, actor Actor, fqdn, etld string) error {
	chain := ZoneChainToETLD(fqdn, etld)
	claimsByZone := make(map[string]ClaimedRootDomain, len(chain))
	var treeClaims []ClaimedRootDomain

	if treeRepo, ok := s.repo.(DomainTreeRepository); ok {
		if err := treeRepo.LockDomainTree(txCtx, etld); err != nil {
			return err
		}
		if existingDom, err := treeRepo.GetDomainByFQDN(txCtx, fqdn); err == nil && existingDom.ID != "" {
			return ErrDomainConflict
		} else if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		var err error
		treeClaims, err = treeRepo.ListClaimedDomainsUnderTree(txCtx, etld)
		if err != nil {
			return err
		}
		for _, c := range treeClaims {
			claimsByZone[c.ETLDPlusOne] = c
		}
	} else {
		for _, z := range chain {
			c, err := s.repo.GetClaimedRootDomain(txCtx, z)
			if err == nil && c.AccountID != "" {
				claimsByZone[z] = c
				treeClaims = append(treeClaims, c)
			} else if err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
		}
	}

	if existing, ok := claimsByZone[fqdn]; ok && existing.AccountID != "" {
		return ErrDomainConflict
	}

	// Check the most-specific claimed strict ancestor zone.
	for _, anc := range chain[1:] {
		ancClaim, ok := claimsByZone[anc]
		if !ok || ancClaim.AccountID == "" {
			continue
		}
		if !actor.IsRootAdmin() {
			ancAcct, err := s.repo.GetAccount(txCtx, ancClaim.AccountID)
			if err != nil {
				return err
			}
			if ancAcct.IsResellerSelf || ancAcct.OwnerResellerID == nil || *ancAcct.OwnerResellerID != actor.ResellerID {
				return ErrDomainConflict
			}
		}
		break
	}

	// Check existing descendant claims when creating a parent/apex account (e.g. envaysoft.com while awit.envaysoft.com exists).
	if !actor.IsRootAdmin() {
		childSuffix := "." + fqdn
		for _, c := range treeClaims {
			if !strings.HasSuffix(c.ETLDPlusOne, childSuffix) {
				continue
			}
			descAcct, err := s.repo.GetAccount(txCtx, c.AccountID)
			if err != nil {
				return err
			}
			if descAcct.IsResellerSelf || descAcct.OwnerResellerID == nil || *descAcct.OwnerResellerID != actor.ResellerID {
				return ErrDomainConflict
			}
		}
	}

	return nil
}

// resolveDomainClaimTarget validates hierarchical ownership for cPanel CreateDomain
// (addon, subdomain, alias) and returns the zone key to lock/claim in hosting_claimed_root_domains.
func (s *Service) resolveDomainClaimTarget(txCtx context.Context, accountID, fqdn, etld string) (string, error) {
	chain := ZoneChainToETLD(fqdn, etld)
	claimsByZone := make(map[string]ClaimedRootDomain, len(chain))
	var treeClaims []ClaimedRootDomain

	if treeRepo, ok := s.repo.(DomainTreeRepository); ok {
		if err := treeRepo.LockDomainTree(txCtx, etld); err != nil {
			return "", err
		}
		if existingDom, err := treeRepo.GetDomainByFQDN(txCtx, fqdn); err == nil && existingDom.ID != "" {
			return "", ErrDomainConflict
		} else if err != nil && !errors.Is(err, ErrNotFound) {
			return "", err
		}
		var err error
		treeClaims, err = treeRepo.ListClaimedDomainsUnderTree(txCtx, etld)
		if err != nil {
			return "", err
		}
		for _, c := range treeClaims {
			claimsByZone[c.ETLDPlusOne] = c
		}
	} else {
		for _, z := range chain {
			c, err := s.repo.GetClaimedRootDomain(txCtx, z)
			if err == nil && c.AccountID != "" {
				claimsByZone[z] = c
				treeClaims = append(treeClaims, c)
			} else if err != nil && !errors.Is(err, ErrNotFound) {
				return "", err
			}
		}
	}

	// Find the most-specific claimed zone covering fqdn.
	var matched *ClaimedRootDomain
	for _, z := range chain {
		if c, ok := claimsByZone[z]; ok && c.AccountID != "" {
			cp := c
			matched = &cp
			break
		}
	}

	if matched != nil {
		if matched.AccountID != accountID {
			return "", ErrDomainConflict
		}
		childSuffix := "." + fqdn
		for _, c := range treeClaims {
			if strings.HasSuffix(c.ETLDPlusOne, childSuffix) && c.AccountID != accountID {
				return "", ErrDomainConflict
			}
		}
		// Reuse the account's existing enclosing zone (e.g. awit.envaysoft.com) without escalating to etld!
		return matched.ETLDPlusOne, nil
	}

	// Unclaimed external domain tree: reject if any other account owns a delegated zone under etld.
	for _, c := range treeClaims {
		if c.AccountID != accountID {
			return "", ErrDomainConflict
		}
	}
	return etld, nil
}

// --- Internal Helpers ---

func (s *Service) computeEffectiveAccountGate(ctx context.Context, acct Account) (EffectiveAccountGate, error) {
	pkg, err := s.repo.GetPackage(ctx, acct.PackageID)
	if err != nil {
		return EffectiveAccountGate{}, err
	}
	pkgFL, err := s.repo.GetFeatureList(ctx, pkg.FeatureListID)
	if err != nil {
		return EffectiveAccountGate{}, err
	}

	rootDisabledMap := DefaultRootDisabledFeatures()
	if rootDisabledFL, err := s.repo.GetFeatureListByOwnerAndName(ctx, nil, RootDisabledFeatureListName); err == nil {
		rootDisabledMap = rootDisabledFL.Features
	} else if !errors.Is(err, ErrNotFound) {
		return EffectiveAccountGate{}, err
	}

	limits := pkg.PackageLimits.Clone()
	var resellerACL ResellerACL
	if acct.OwnerResellerID != nil && strings.TrimSpace(*acct.OwnerResellerID) != "" {
		res, err := s.repo.GetReseller(ctx, *acct.OwnerResellerID)
		if err != nil {
			return EffectiveAccountGate{}, err
		}
		resellerACL = res.ACL
		// Clamp package runtimes and shell access by the owning reseller's ceilings so
		// Root shared packages or subsequent UpdateReseller tightenings take effect immediately.
		limits.AllowedRuntimes = intersectStrings(limits.AllowedRuntimes, res.AllowedRuntimes)
		if !res.ACL.Has(ACLAddPkgShell) {
			limits.ShellAccess = ShellAccessDisabled
		}
	}

	effectiveFeatures := ResolveEffectiveFeatures(rootDisabledMap, pkgFL.Features, resellerACL)
	if limits.ShellAccess == ShellAccessDisabled {
		effectiveFeatures[FeatureSSHTerminal] = false
	}
	for _, rt := range DefaultResellerAllowedRuntimes() {
		if rtFeature := RuntimeFeatureKey(rt); rtFeature != "" && !slices.Contains(limits.AllowedRuntimes, rt) {
			effectiveFeatures[rtFeature] = false
		}
	}

	return EffectiveAccountGate{
		AccountID:       acct.ID,
		Username:        acct.Username,
		LinuxUID:        acct.LinuxUID,
		NodeID:          acct.NodeID,
		OwnerResellerID: cloneStringPtr(acct.OwnerResellerID),
		PackageID:       acct.PackageID,
		IsResellerSelf:  acct.IsResellerSelf,
		Status:          acct.Status,
		SuspendedBy:     acct.SuspendedBy,
		SuspendReason:   acct.SuspendReason,
		Limits:          limits,
		Features:        effectiveFeatures,
	}, nil
}

func (s *Service) authorizeAccountMutation(ctx context.Context, actor Actor, acct Account, requiredACL string) error {
	if actor.IsRootAdmin() {
		return nil
	}
	if !actor.IsReseller() {
		return ErrForbidden
	}

	// Reseller self-account anti-escalation: modifiable ONLY by root_admin.
	if acct.IsResellerSelf {
		if acct.IdentityUserID == actor.UserID {
			return fmt.Errorf("%w: reseller self-account may only be modified by root_admin", ErrForbidden)
		}
		// Another reseller's self-account: fail closed as ErrNotFound to prevent IDOR enumeration.
		return ErrNotFound
	}

	// Cross-reseller or root-owned account: MUST return ErrNotFound (never ErrForbidden).
	if acct.OwnerResellerID == nil || *acct.OwnerResellerID != actor.ResellerID {
		return ErrNotFound
	}

	_, err := s.loadActiveResellerWithACL(ctx, actor.ResellerID, requiredACL)
	return err
}

func (s *Service) authorizeAccountOperation(ctx context.Context, actor Actor, acct Account) error {
	switch {
	case actor.IsRootAdmin():
		return nil
	case actor.IsEndUser():
		if actor.AccountID != acct.ID {
			return ErrNotFound
		}
		return nil
	case actor.IsReseller():
		// Reseller operating on their own personal cPanel self-account (via /cpanel/*)
		if acct.IsResellerSelf && acct.IdentityUserID == actor.UserID {
			return nil
		}
		if acct.OwnerResellerID == nil || *acct.OwnerResellerID != actor.ResellerID {
			return ErrNotFound
		}
		res, err := s.repo.GetReseller(ctx, actor.ResellerID)
		if err != nil {
			return err
		}
		if res.Status != ResellerStatusActive {
			return fmt.Errorf("%w: reseller is suspended", ErrForbidden)
		}
		return nil
	default:
		return ErrForbidden
	}
}

func (s *Service) loadActiveResellerWithACL(ctx context.Context, resellerID, requiredACL string) (Reseller, error) {
	res, err := s.repo.GetReseller(ctx, resellerID)
	if err != nil {
		return Reseller{}, err
	}
	if res.Status != ResellerStatusActive {
		return Reseller{}, fmt.Errorf("%w: reseller is suspended", ErrForbidden)
	}
	if requiredACL != "" && !res.ACL.Has(requiredACL) {
		return Reseller{}, fmt.Errorf("%w: missing reseller ACL %s", ErrForbidden, requiredACL)
	}
	return res, nil
}

func (s *Service) resolveResellerACL(ctx context.Context, aclListID *string, overrides ResellerACL) (ResellerACL, error) {
	effective := DefaultResellerACL()
	if aclListID != nil && strings.TrimSpace(*aclListID) != "" {
		preset, err := s.repo.GetACLList(ctx, strings.TrimSpace(*aclListID))
		if err != nil {
			return nil, err
		}
		effective = preset.ACL.Clone()
	}
	for k, v := range overrides {
		effective[k] = v
	}
	if err := effective.Validate(); err != nil {
		return nil, err
	}
	return effective, nil
}

func (s *Service) provisionEndUserIdentity(
	ctx context.Context,
	username, primaryFQDN, password string,
	ownerResellerID *string,
) (identity.User, error) {
	if strings.TrimSpace(password) == "" {
		return identity.User{}, fmt.Errorf("%w: password is required for new end-user account", ErrInvalidInput)
	}
	syntheticEmail := fmt.Sprintf("%s@%s", username, primaryFQDN)
	u, err := s.identity.CreateUser(ctx, identity.CreateUserInput{
		Email:           syntheticEmail,
		Username:        username,
		Persona:         identity.PersonaEndUser,
		OwnerResellerID: cloneStringPtr(ownerResellerID),
		DisplayName:     username,
		Password:        password,
	})
	if err != nil && errors.Is(err, identity.ErrAlreadyExists) {
		// Spec §3.1 fallback on synthetic email collision.
		fallbackEmail := fmt.Sprintf("%s.acct@hoist.internal", username)
		u, err = s.identity.CreateUser(ctx, identity.CreateUserInput{
			Email:           fallbackEmail,
			Username:        username,
			Persona:         identity.PersonaEndUser,
			OwnerResellerID: cloneStringPtr(ownerResellerID),
			DisplayName:     username,
			Password:        password,
		})
	}
	if err != nil {
		return identity.User{}, mapIdentityErr(err)
	}
	return u, nil
}

func validateResellerPoolConfig(maxAccts int, diskMB, bwMB, maxInodes int64, cpuMilli int, memMB int64, maxDBs int) error {
	if maxAccts < -1 {
		return fmt.Errorf("%w: max_accounts must be >= -1", ErrInvalidInput)
	}
	if diskMB < 0 {
		return fmt.Errorf("%w: disk_quota_mb must be >= 0", ErrInvalidInput)
	}
	if bwMB < 0 {
		return fmt.Errorf("%w: bandwidth_quota_mb must be >= 0", ErrInvalidInput)
	}
	if maxInodes < -1 {
		return fmt.Errorf("%w: max_inodes must be >= -1", ErrInvalidInput)
	}
	if cpuMilli < 0 {
		return fmt.Errorf("%w: cpu_millicores must be >= 0", ErrInvalidInput)
	}
	if memMB < 0 {
		return fmt.Errorf("%w: memory_mb must be >= 0", ErrInvalidInput)
	}
	if maxDBs < -1 {
		return fmt.Errorf("%w: max_databases must be >= -1", ErrInvalidInput)
	}
	return nil
}

func validateResellerPackageConstraints(res Reseller, limits PackageLimits) error {
	if limits.ShellAccess == ShellAccessJailedShell && !res.ACL.Has(ACLAddPkgShell) {
		return fmt.Errorf("%w: reseller lacks %s ACL for jailed_shell packages", ErrForbidden, ACLAddPkgShell)
	}
	for _, rt := range limits.AllowedRuntimes {
		if !slices.Contains(res.AllowedRuntimes, rt) {
			return fmt.Errorf("%w: runtime %q is not permitted in reseller allowed_runtimes", ErrForbidden, rt)
		}
	}
	return nil
}

func ensureFeatureListUsableByOwner(fl FeatureList, ownerResellerID *string) error {
	if ownerResellerID == nil {
		// Root packages may reference Root feature lists.
		if fl.OwnerResellerID != nil {
			return ErrNotFound
		}
		return nil
	}
	// Reseller packages may reference their own feature lists or Root's 'default' list (never 'disabled' or another reseller's list).
	if fl.OwnerResellerID == nil {
		if fl.ID == RootDisabledFeatureListID || strings.EqualFold(fl.Name, RootDisabledFeatureListName) {
			return fmt.Errorf("%w: master disabled list cannot be assigned directly to a package", ErrInvalidInput)
		}
		return nil
	}
	if *fl.OwnerResellerID != *ownerResellerID {
		return ErrNotFound
	}
	return nil
}

func packageUsableByReseller(pkg Package, resellerID string) bool {
	if pkg.OwnerResellerID != nil {
		return *pkg.OwnerResellerID == resellerID
	}
	return pkg.SharedWithResellers
}

func limitsIncreased(oldL, newL PackageLimits) bool {
	if newL.DiskQuotaMB > oldL.DiskQuotaMB ||
		newL.BandwidthQuotaMB > oldL.BandwidthQuotaMB ||
		newL.MaxInodes > oldL.MaxInodes ||
		newL.CPUMillicores > oldL.CPUMillicores ||
		newL.MemoryMB > oldL.MemoryMB {
		return true
	}
	// Changing finite DB limit to unlimited (-1) or a larger finite limit counts as an increase.
	if newL.MaxDatabases < 0 && oldL.MaxDatabases >= 0 {
		return true
	} else if oldL.MaxDatabases >= 0 && newL.MaxDatabases > oldL.MaxDatabases {
		return true
	}
	return false
}

func checkDomainFeatureGates(gate EffectiveAccountGate, kind DomainKind, runtimeType string) error {
	var kindFeature string
	switch kind {
	case DomainKindAddon:
		kindFeature = FeatureDomains
	case DomainKindSubdomain:
		kindFeature = FeatureSubdomains
	case DomainKindAlias:
		kindFeature = FeatureAliases
	}
	if kindFeature != "" && !gate.HasFeature(kindFeature) {
		return fmt.Errorf("%w: feature %q disabled by hosting package", ErrFeatureDisabled, kindFeature)
	}
	if rtFeature := RuntimeFeatureKey(runtimeType); rtFeature != "" && !gate.HasFeature(rtFeature) {
		return fmt.Errorf("%w: feature %q disabled by hosting package", ErrFeatureDisabled, rtFeature)
	}
	return nil
}

func checkDomainPackageCaps(limits PackageLimits, existing []Domain, kind DomainKind) error {
	count := 0
	for _, d := range existing {
		if d.Kind == kind {
			count++
		}
	}
	switch kind {
	case DomainKindAddon:
		if limits.MaxAddonDomains >= 0 && count >= limits.MaxAddonDomains {
			return fmt.Errorf("%w: max_addon_domains limit (%d) reached", ErrQuotaExceeded, limits.MaxAddonDomains)
		}
	case DomainKindSubdomain:
		if limits.MaxSubdomains >= 0 && count >= limits.MaxSubdomains {
			return fmt.Errorf("%w: max_subdomains limit (%d) reached", ErrQuotaExceeded, limits.MaxSubdomains)
		}
	case DomainKindAlias:
		if limits.MaxParkedDomains >= 0 && count >= limits.MaxParkedDomains {
			return fmt.Errorf("%w: max_parked_domains limit (%d) reached", ErrQuotaExceeded, limits.MaxParkedDomains)
		}
	}
	return nil
}

func normalizeAllowedRuntimes(in, fallback []string) ([]string, error) {
	src := in
	if len(src) == 0 {
		src = fallback
	}
	seen := make(map[string]struct{}, len(src))
	out := make([]string, 0, len(src))
	for _, raw := range src {
		rt := strings.ToLower(strings.TrimSpace(raw))
		if !IsValidRuntime(rt) {
			return nil, fmt.Errorf("%w: invalid runtime %q", ErrInvalidInput, raw)
		}
		if _, dup := seen[rt]; dup {
			continue
		}
		seen[rt] = struct{}{}
		out = append(out, rt)
	}
	return out, nil
}

func defaultDomainRuntime(allowed []string) string {
	if slices.Contains(allowed, RuntimeStatic) {
		return RuntimeStatic
	}
	if len(allowed) > 0 {
		return allowed[0]
	}
	return RuntimeStatic
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func intersectStrings(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	allowed := make(map[string]struct{}, len(b))
	for _, v := range b {
		allowed[v] = struct{}{}
	}
	out := make([]string, 0, len(a))
	for _, v := range a {
		if _, ok := allowed[v]; ok {
			out = append(out, v)
		}
	}
	return out
}

func stringPtrEqual(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func mapIdentityErr(err error) error {
	switch {
	case errors.Is(err, identity.ErrAlreadyExists):
		return fmt.Errorf("%w: %v", ErrConflict, err)
	case errors.Is(err, identity.ErrInvalidInput):
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	case errors.Is(err, identity.ErrForbidden):
		return fmt.Errorf("%w: %v", ErrForbidden, err)
	default:
		return err
	}
}

func newUUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("h-%d", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	)
}
