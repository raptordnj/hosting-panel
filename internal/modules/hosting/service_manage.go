package hosting

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// IdentityPasswordGateway is an optional extension implemented by identity.Service
// to support WHM/Reseller end-user password resets without breaking minimal IdentityGateway mocks.
type IdentityPasswordGateway interface {
	UpdateUserPassword(ctx context.Context, userID, newPassword string) error
}

// IdentityUserLookupRepo is an optional extension implemented by PostgresRepository for
// O(1) indexed resolution of Reseller and Account records by identity_user_id.
type IdentityUserLookupRepo interface {
	GetResellerByIdentityUserID(ctx context.Context, identityUserID string) (Reseller, error)
	GetAccountByIdentityUserID(ctx context.Context, identityUserID string) (Account, error)
}

// DomainEnvVar represents an encrypted per-domain environment variable (hosting_domain_env_vars).
type DomainEnvVar struct {
	DomainID        string    `json:"domain_id"`
	EnvKey          string    `json:"env_key"`
	ValueCiphertext []byte    `json:"value_ciphertext"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// DomainRedirect represents a per-domain HTTP redirect rule (hosting_domain_redirects).
type DomainRedirect struct {
	ID            string    `json:"id"`
	DomainID      string    `json:"domain_id"`
	SourcePath    string    `json:"source_path"`
	TargetURL     string    `json:"target_url"`
	StatusCode    int       `json:"status_code"`
	PreserveQuery bool      `json:"preserve_query"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at"`
}

// DomainSecurityRule represents an IP allow/deny or directory privacy rule (hosting_domain_security_rules).
type DomainSecurityRule struct {
	ID              string    `json:"id"`
	DomainID        string    `json:"domain_id"`
	Kind            string    `json:"kind"`
	PathPrefix      string    `json:"path_prefix"`
	ValueCiphertext []byte    `json:"value_ciphertext"`
	Enabled         bool      `json:"enabled"`
	CreatedAt       time.Time `json:"created_at"`
}

// DomainSecurityRuleView is the API-safe representation of a domain security rule.
type DomainSecurityRuleView struct {
	ID         string    `json:"id"`
	DomainID   string    `json:"domain_id"`
	Kind       string    `json:"kind"`
	PathPrefix string    `json:"path_prefix"`
	Value      string    `json:"value,omitempty"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
}

// DomainSubResourceRepository is an optional extension implemented by PostgresRepository
// for updating domains and managing encrypted domain env vars, redirects, and security rules.
type DomainSubResourceRepository interface {
	UpdateDomain(ctx context.Context, d Domain) error
	UpsertDomainEnvVar(ctx context.Context, accountID string, v DomainEnvVar) error
	ListDomainEnvVars(ctx context.Context, accountID, domainID string) ([]DomainEnvVar, error)
	DeleteDomainEnvVar(ctx context.Context, accountID, domainID, envKey string) error
	CreateDomainRedirect(ctx context.Context, accountID string, red DomainRedirect) error
	ListDomainRedirects(ctx context.Context, accountID, domainID string) ([]DomainRedirect, error)
	DeleteDomainRedirect(ctx context.Context, accountID, domainID, redirectID string) error
	CreateDomainSecurityRule(ctx context.Context, accountID string, rule DomainSecurityRule) error
	ListDomainSecurityRules(ctx context.Context, accountID, domainID string) ([]DomainSecurityRule, error)
	DeleteDomainSecurityRule(ctx context.Context, accountID, domainID, ruleID string) error
}

// --- Management & Read DTOs ---

// CreateACLListRequest defines a new WHM Reseller ACL preset.
type CreateACLListRequest struct {
	Name      string      `json:"name"`
	ACL       ResellerACL `json:"acl"`
	IsDefault bool        `json:"is_default,omitempty"`
}

// UpdateACLListRequest updates an existing WHM Reseller ACL preset.
type UpdateACLListRequest struct {
	Name      string      `json:"name,omitempty"`
	ACL       ResellerACL `json:"acl"`
	IsDefault *bool       `json:"is_default,omitempty"`
}

// UpdateResellerBrandingRequest updates a Reseller's white-label branding and custom nameservers.
type UpdateResellerBrandingRequest struct {
	CompanyName string           `json:"company_name,omitempty"`
	Nameservers []string         `json:"nameservers,omitempty"`
	Branding    ResellerBranding `json:"branding"`
}

// ResellerOverview summarizes a Reseller's pool quotas, allocated vs measured usage, and account counts.
type ResellerOverview struct {
	Reseller          Reseller      `json:"reseller"`
	Allocated         PoolUsage     `json:"allocated"`
	Measured          PoolUsage     `json:"measured"`
	ActiveAccounts    int           `json:"active_accounts"`
	SuspendedAccounts int           `json:"suspended_accounts"`
	AvailableNodes    []HostingNode `json:"available_nodes"`
}

// ResellerDetail embeds Reseller alongside live pool allocation and measured usage rollups.
type ResellerDetail struct {
	Reseller
	Allocated         PoolUsage `json:"allocated"`
	Measured          PoolUsage `json:"measured"`
	ActiveAccounts    int       `json:"active_accounts"`
	SuspendedAccounts int       `json:"suspended_accounts"`
}

// AccountDetail embeds Account alongside package, usage, domains, and effective gate metadata.
type AccountDetail struct {
	Account
	Package *Package              `json:"package,omitempty"`
	Usage   AccountUsage          `json:"usage"`
	Domains []Domain              `json:"domains"`
	Gate    *EffectiveAccountGate `json:"gate,omitempty"`
}

// AccountUsageSummary pairs live measured AccountUsage with package limits and resource counts.
type AccountUsageSummary struct {
	AccountID          string        `json:"account_id"`
	Username           string        `json:"username"`
	Status             AccountStatus `json:"status"`
	SuspendedBy        SuspendedBy   `json:"suspended_by"`
	SuspendReason      string        `json:"suspend_reason,omitempty"`
	Usage              AccountUsage  `json:"usage"`
	Limits             PackageLimits `json:"limits"`
	AddonDomainsUsed   int           `json:"addon_domains_used"`
	SubdomainsUsed     int           `json:"subdomains_used"`
	AliasesUsed        int           `json:"aliases_used"`
	DatabasesUsed      int           `json:"databases_used"`
	FTPAccountsUsed    int           `json:"ftp_accounts_used"`
	CronJobsUsed       int           `json:"cron_jobs_used"`
}

// UpdateDomainRequest updates mutable configuration on an existing hosting domain.
type UpdateDomainRequest struct {
	DocrootRelpath string   `json:"docroot_relpath,omitempty"`
	RuntimeType    string   `json:"runtime_type,omitempty"`
	RuntimeVersion string   `json:"runtime_version,omitempty"`
	EntryArgv      []string `json:"entry_argv,omitempty"`
	ForceHTTPS     *bool    `json:"force_https,omitempty"`
}

// CreateDomainRedirectRequest creates a per-domain HTTP redirect rule.
type CreateDomainRedirectRequest struct {
	SourcePath    string `json:"source_path"`
	TargetURL     string `json:"target_url"`
	StatusCode    int    `json:"status_code,omitempty"`
	PreserveQuery bool   `json:"preserve_query,omitempty"`
	Enabled       *bool  `json:"enabled,omitempty"`
}

// CreateDomainSecurityRuleRequest creates a per-domain IP allow/deny or dir_privacy rule.
type CreateDomainSecurityRuleRequest struct {
	Kind       string `json:"kind"`
	PathPrefix string `json:"path_prefix,omitempty"`
	Value      string `json:"value"`
	Enabled    *bool  `json:"enabled,omitempty"`
}

// --- Identity Resolution Helpers (Two-Tier Cached for 0-DB-Query Hot Path) ---

// ResolveResellerIDByIdentityUser resolves the reseller_id bound to identityUserID
// via Two-Tier cache (cpanel:id2res:v1:{userID}, 0 DB queries on warm hits).
func (s *Service) ResolveResellerIDByIdentityUser(ctx context.Context, identityUserID string) (string, error) {
	uid := strings.TrimSpace(identityUserID)
	if uid == "" {
		return "", ErrNotFound
	}
	loader := func(loadCtx context.Context) (string, bool, error) {
		if ext, ok := s.repo.(IdentityUserLookupRepo); ok {
			res, err := ext.GetResellerByIdentityUserID(loadCtx, uid)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					return "", false, nil
				}
				return "", false, err
			}
			return res.ID, true, nil
		}
		list, err := s.repo.ListResellers(loadCtx)
		if err != nil {
			return "", false, err
		}
		for _, r := range list {
			if r.IdentityUserID == uid {
				return r.ID, true, nil
			}
		}
		return "", false, nil
	}

	if s.cache == nil {
		id, found, err := loader(ctx)
		if err != nil {
			return "", err
		}
		if !found {
			return "", ErrNotFound
		}
		return id, nil
	}

	id, found, err := s.cache.GetOrLoadResellerIDByIdentityUser(ctx, uid, loader)
	if err != nil {
		return "", err
	}
	if !found {
		return "", ErrNotFound
	}
	return id, nil
}

// ResolveAccountIDByIdentityUser resolves the end-user hosting account_id bound to identityUserID
// via Two-Tier cache (cpanel:id2acct:v1:{userID}, 0 DB queries on warm hits).
func (s *Service) ResolveAccountIDByIdentityUser(ctx context.Context, identityUserID string) (string, error) {
	uid := strings.TrimSpace(identityUserID)
	if uid == "" {
		return "", ErrNotFound
	}
	loader := func(loadCtx context.Context) (string, bool, error) {
		if ext, ok := s.repo.(IdentityUserLookupRepo); ok {
			acct, err := ext.GetAccountByIdentityUserID(loadCtx, uid)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					return "", false, nil
				}
				return "", false, err
			}
			return acct.ID, true, nil
		}
		list, err := s.repo.ListAccounts(loadCtx, AccountFilter{})
		if err != nil {
			return "", false, err
		}
		for _, a := range list {
			if a.IdentityUserID == uid {
				return a.ID, true, nil
			}
		}
		return "", false, nil
	}

	if s.cache == nil {
		id, found, err := loader(ctx)
		if err != nil {
			return "", err
		}
		if !found {
			return "", ErrNotFound
		}
		return id, nil
	}

	id, found, err := s.cache.GetOrLoadAccountIDByIdentityUser(ctx, uid, loader)
	if err != nil {
		return "", err
	}
	if !found {
		return "", ErrNotFound
	}
	return id, nil
}

// ResolveResellerByIdentityUser finds the cached Reseller record bound to identityUserID
// (0 DB queries on steady-state L1/L2 cache hits).
func (s *Service) ResolveResellerByIdentityUser(ctx context.Context, identityUserID string) (Reseller, error) {
	resellerID, err := s.ResolveResellerIDByIdentityUser(ctx, identityUserID)
	if err != nil {
		return Reseller{}, err
	}
	return s.loadResellerCached(ctx, resellerID)
}

// ResolveAccountByIdentityUser finds the end-user hosting Account bound to identityUserID.
func (s *Service) ResolveAccountByIdentityUser(ctx context.Context, identityUserID string) (Account, error) {
	accountID, err := s.ResolveAccountIDByIdentityUser(ctx, identityUserID)
	if err != nil {
		return Account{}, err
	}
	return s.repo.GetAccount(ctx, accountID)
}

// --- WHM ACL Lists (Root Admin Only) ---

// ListACLLists lists all WHM Reseller ACL presets (Root Admin only).
func (s *Service) ListACLLists(ctx context.Context, actor Actor) ([]ACLList, error) {
	if !actor.IsRootAdmin() {
		return nil, ErrForbidden
	}
	return s.repo.ListACLLists(ctx)
}

// GetACLList retrieves a WHM Reseller ACL preset by ID (Root Admin only).
func (s *Service) GetACLList(ctx context.Context, actor Actor, id string) (ACLList, error) {
	if !actor.IsRootAdmin() {
		return ACLList{}, ErrForbidden
	}
	return s.repo.GetACLList(ctx, strings.TrimSpace(id))
}

// CreateACLList creates a new WHM Reseller ACL preset (Root Admin only).
func (s *Service) CreateACLList(ctx context.Context, actor Actor, req CreateACLListRequest) (ACLList, error) {
	if !actor.IsRootAdmin() {
		return ACLList{}, ErrForbidden
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return ACLList{}, fmt.Errorf("%w: acl list name is required", ErrInvalidInput)
	}
	acl := req.ACL.Clone()
	if acl == nil {
		acl = DefaultResellerACL()
	}
	if err := acl.Validate(); err != nil {
		return ACLList{}, err
	}
	now := s.now().UTC()
	item := ACLList{
		ID:        s.newID(),
		Name:      name,
		ACL:       acl,
		IsDefault: req.IsDefault,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		return s.repo.CreateACLList(txCtx, item)
	}); err != nil {
		return ACLList{}, err
	}
	return item.Clone(), nil
}

// UpdateACLList updates an existing WHM Reseller ACL preset (Root Admin only).
func (s *Service) UpdateACLList(ctx context.Context, actor Actor, id string, req UpdateACLListRequest) (ACLList, error) {
	if !actor.IsRootAdmin() {
		return ACLList{}, ErrForbidden
	}
	if req.ACL != nil {
		if err := req.ACL.Validate(); err != nil {
			return ACLList{}, err
		}
	}
	now := s.now().UTC()
	var updated ACLList
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		item, err := s.repo.GetACLList(txCtx, strings.TrimSpace(id))
		if err != nil {
			return err
		}
		if name := strings.TrimSpace(req.Name); name != "" {
			item.Name = name
		}
		if req.ACL != nil {
			item.ACL = req.ACL.Clone()
		}
		if req.IsDefault != nil {
			item.IsDefault = *req.IsDefault
		}
		item.UpdatedAt = now
		if err := s.repo.UpdateACLList(txCtx, item); err != nil {
			return err
		}
		updated = item.Clone()
		return nil
	})
	if err != nil {
		return ACLList{}, err
	}
	return updated, nil
}

// DeleteACLList removes a non-default WHM Reseller ACL preset (Root Admin only).
func (s *Service) DeleteACLList(ctx context.Context, actor Actor, id string) error {
	if !actor.IsRootAdmin() {
		return ErrForbidden
	}
	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		item, err := s.repo.GetACLList(txCtx, strings.TrimSpace(id))
		if err != nil {
			return err
		}
		if item.IsDefault || item.ID == DefaultACLListID {
			return fmt.Errorf("%w: default ACL list cannot be deleted", ErrInvalidInput)
		}
		return s.repo.DeleteACLList(txCtx, item.ID)
	})
}

// --- Resellers Management & Overview ---

// ListResellers lists all WHM Resellers (Root Admin only).
func (s *Service) ListResellers(ctx context.Context, actor Actor) ([]Reseller, error) {
	if !actor.IsRootAdmin() {
		return nil, ErrForbidden
	}
	return s.repo.ListResellers(ctx)
}

// DeleteReseller deletes a WHM Reseller that has no remaining child accounts (Root Admin only).
func (s *Service) DeleteReseller(ctx context.Context, actor Actor, resellerID string) error {
	if !actor.IsRootAdmin() {
		return ErrForbidden
	}
	rid := strings.TrimSpace(resellerID)
	var identityUserID string
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		res, err := s.repo.GetResellerForUpdate(txCtx, rid)
		if err != nil {
			return err
		}
		accts, err := s.repo.ListAccounts(txCtx, AccountFilter{OwnerResellerID: &res.ID})
		if err != nil {
			return err
		}
		if len(accts) > 0 {
			return fmt.Errorf("%w: cannot delete reseller with %d active child accounts", ErrConflict, len(accts))
		}
		if err := s.repo.DeleteReseller(txCtx, res.ID); err != nil {
			return err
		}
		identityUserID = res.IdentityUserID
		tx.DeferEvict(
			[]string{ResellerCacheKey(res.ID), ResellerIDByIdentityUserCacheKey(res.IdentityUserID)},
			[]string{ResellerTag(res.ID)},
		)
		return nil
	})
	if err != nil {
		return err
	}
	if s.identity != nil && identityUserID != "" {
		_ = s.identity.RevokeUserSessions(ctx, identityUserID)
	}
	return nil
}

// GetResellerOverview returns live pool allocation, measured usage, and account counts
// for Root Admin or the Reseller itself (cross-reseller returns ErrNotFound).
func (s *Service) GetResellerOverview(ctx context.Context, actor Actor, resellerID string) (ResellerOverview, error) {
	res, err := s.GetReseller(ctx, actor, strings.TrimSpace(resellerID))
	if err != nil {
		return ResellerOverview{}, err
	}
	alloc, err := s.repo.GetResellerPoolAllocation(ctx, res.ID)
	if err != nil {
		return ResellerOverview{}, err
	}
	measured, err := s.repo.GetResellerPoolMeasuredUsage(ctx, res.ID)
	if err != nil {
		return ResellerOverview{}, err
	}
	accts, err := s.repo.ListAccounts(ctx, AccountFilter{OwnerResellerID: &res.ID})
	if err != nil {
		return ResellerOverview{}, err
	}
	activeCount, suspCount := 0, 0
	for _, a := range accts {
		if a.IsResellerSelf {
			continue
		}
		switch a.Status {
		case AccountStatusActive:
			activeCount++
		case AccountStatusSuspended:
			suspCount++
		}
	}
	availableNodes, err := s.listPermittedNodes(ctx, res.AllowedNodeIDs)
	if err != nil {
		return ResellerOverview{}, err
	}
	return ResellerOverview{
		Reseller:          res,
		Allocated:         alloc,
		Measured:          measured,
		ActiveAccounts:    activeCount,
		SuspendedAccounts: suspCount,
		AvailableNodes:    availableNodes,
	}, nil
}

// listPermittedNodes resolves the ordered list of server nodes available to a reseller
// (or to root when allowedNodeIDs is empty), placing online nodes before offline nodes.
func (s *Service) listPermittedNodes(ctx context.Context, allowedNodeIDs []string) ([]HostingNode, error) {
	if s.nodeDir == nil {
		if len(allowedNodeIDs) == 0 {
			return []HostingNode{}, nil
		}
		out := make([]HostingNode, 0, len(allowedNodeIDs))
		for _, id := range allowedNodeIDs {
			trimmed := strings.TrimSpace(id)
			if trimmed != "" {
				out = append(out, HostingNode{ID: trimmed, Name: trimmed})
			}
		}
		return out, nil
	}

	allNodes, err := s.nodeDir.ListHostingNodes(ctx)
	if err != nil {
		return nil, err
	}
	var online, other []HostingNode
	for _, n := range allNodes {
		if strings.TrimSpace(n.ID) == "" {
			continue
		}
		if len(allowedNodeIDs) > 0 && !slices.Contains(allowedNodeIDs, n.ID) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(n.Status), "online") {
			online = append(online, n)
		} else {
			other = append(other, n)
		}
	}
	out := make([]HostingNode, 0, len(online)+len(other))
	out = append(out, online...)
	out = append(out, other...)
	return out, nil
}

// resolveTargetNodeID defaults an empty nodeID to the first permitted online node (when
// NodeDirectory is configured) and validates that an explicit nodeID exists in the directory
// BEFORE provisioning any identity_users row.
func (s *Service) resolveTargetNodeID(ctx context.Context, allowedNodeIDs []string, rawNodeID string) (string, error) {
	nodeID := strings.TrimSpace(rawNodeID)
	if s.nodeDir == nil {
		return nodeID, nil
	}
	permitted, err := s.listPermittedNodes(ctx, allowedNodeIDs)
	if err != nil {
		return "", err
	}
	if nodeID == "" {
		if len(permitted) == 0 {
			return "", fmt.Errorf("%w: no target server nodes available", ErrInvalidInput)
		}
		return permitted[0].ID, nil
	}
	for _, n := range permitted {
		if n.ID == nodeID {
			return nodeID, nil
		}
	}
	return "", fmt.Errorf("%w: unknown target node %q", ErrInvalidInput, nodeID)
}

// GetResellerDetail returns rich reseller details including pool allocation and measured usage.
func (s *Service) GetResellerDetail(ctx context.Context, actor Actor, resellerID string) (ResellerDetail, error) {
	ov, err := s.GetResellerOverview(ctx, actor, resellerID)
	if err != nil {
		return ResellerDetail{}, err
	}
	return ResellerDetail{
		Reseller:          ov.Reseller,
		Allocated:         ov.Allocated,
		Measured:          ov.Measured,
		ActiveAccounts:    ov.ActiveAccounts,
		SuspendedAccounts: ov.SuspendedAccounts,
	}, nil
}

// UpdateResellerBranding updates a Reseller's white-label branding and nameservers.
// Resellers require the custom_branding ACL and may only edit their own record.
func (s *Service) UpdateResellerBranding(ctx context.Context, actor Actor, resellerID string, req UpdateResellerBrandingRequest) (Reseller, error) {
	rid := strings.TrimSpace(resellerID)
	if actor.IsReseller() && actor.ResellerID != rid {
		return Reseller{}, ErrNotFound
	}
	if !actor.IsRootAdmin() && !actor.IsReseller() {
		return Reseller{}, ErrForbidden
	}

	now := s.now().UTC()
	var updated Reseller
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		res, err := s.repo.GetResellerForUpdate(txCtx, rid)
		if err != nil {
			return err
		}
		if actor.IsReseller() {
			if res.Status != ResellerStatusActive {
				return fmt.Errorf("%w: reseller is suspended", ErrForbidden)
			}
			if !res.ACL.Has(ACLCustomBranding) {
				return fmt.Errorf("%w: missing reseller ACL %s", ErrForbidden, ACLCustomBranding)
			}
		}
		if cn := strings.TrimSpace(req.CompanyName); cn != "" {
			res.CompanyName = cn
		}
		if req.Nameservers != nil {
			res.Nameservers = dedupeStrings(req.Nameservers)
		}
		res.Branding = req.Branding
		if res.Branding.CompanyName == "" {
			res.Branding.CompanyName = res.CompanyName
		}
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

// --- Feature Lists Read & Delete ---

// ListFeatureLists lists Root feature lists for Root Admin or Reseller-owned feature lists for a Reseller.
func (s *Service) ListFeatureLists(ctx context.Context, actor Actor) ([]FeatureList, error) {
	var ownerID *string
	switch {
	case actor.IsRootAdmin():
		ownerID = nil
	case actor.IsReseller():
		id := actor.ResellerID
		ownerID = &id
	default:
		return nil, ErrForbidden
	}

	loader := func(loadCtx context.Context) ([]FeatureList, bool, error) {
		items, err := s.repo.ListFeatureListsByOwner(loadCtx, ownerID)
		if err != nil {
			return nil, false, err
		}
		return items, true, nil
	}

	if s.cache != nil {
		items, _, err := s.cache.GetOrLoadFeatureListsByOwner(ctx, ownerID, loader)
		return items, err
	}
	items, _, err := loader(ctx)
	return items, err
}

// GetFeatureList returns a single feature list while enforcing strict cross-reseller IDOR isolation.
func (s *Service) GetFeatureList(ctx context.Context, actor Actor, id string) (FeatureList, error) {
	if !actor.IsRootAdmin() && !actor.IsReseller() {
		return FeatureList{}, ErrForbidden
	}
	fl, err := s.repo.GetFeatureList(ctx, strings.TrimSpace(id))
	if err != nil {
		return FeatureList{}, err
	}
	if actor.IsReseller() {
		if fl.OwnerResellerID == nil {
			// Allow resellers to read Root's 'default' list (used for packages), hide 'disabled' or other private lists if needed?
			// Allow reading 'default' and 'disabled' so reseller UI can show locked features, or restrict to own/system.
			if !fl.IsSystem {
				return FeatureList{}, ErrNotFound
			}
			return fl, nil
		}
		if *fl.OwnerResellerID != actor.ResellerID {
			return FeatureList{}, ErrNotFound
		}
	}
	return fl, nil
}

// DeleteFeatureList removes a non-system feature list with IDOR and ACL checks.
func (s *Service) DeleteFeatureList(ctx context.Context, actor Actor, id string) error {
	if !actor.IsRootAdmin() && !actor.IsReseller() {
		return ErrForbidden
	}
	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		fl, err := s.repo.GetFeatureList(txCtx, strings.TrimSpace(id))
		if err != nil {
			return err
		}
		if fl.IsSystem {
			return fmt.Errorf("%w: system feature list cannot be deleted", ErrInvalidInput)
		}
		if actor.IsReseller() {
			if fl.OwnerResellerID == nil || *fl.OwnerResellerID != actor.ResellerID {
				return ErrNotFound
			}
			if _, err := s.loadActiveResellerWithACL(txCtx, actor.ResellerID, ACLManageFeatures); err != nil {
				return err
			}
		}
		if err := s.repo.DeleteFeatureList(txCtx, fl.ID); err != nil {
			return err
		}
		evictTags := []string{OwnerFeatureListsTag(fl.OwnerResellerID)}
		if fl.OwnerResellerID != nil {
			evictTags = append(evictTags, ResellerTag(*fl.OwnerResellerID))
		}
		tx.DeferEvict([]string{FeatureListsByOwnerCacheKey(fl.OwnerResellerID)}, evictTags)
		return nil
	})
}

// --- Packages Read & Delete ---

// ListPackages lists Root packages for Root Admin or own + shared Root packages for a Reseller.
func (s *Service) ListPackages(ctx context.Context, actor Actor) ([]Package, error) {
	var (
		ownerID       *string
		includeShared bool
	)
	switch {
	case actor.IsRootAdmin():
		ownerID = nil
		includeShared = false
	case actor.IsReseller():
		id := actor.ResellerID
		ownerID = &id
		includeShared = true
	default:
		return nil, ErrForbidden
	}

	loader := func(loadCtx context.Context) ([]Package, bool, error) {
		items, err := s.repo.ListPackagesByOwner(loadCtx, ownerID, includeShared)
		if err != nil {
			return nil, false, err
		}
		return items, true, nil
	}

	if s.cache != nil {
		items, _, err := s.cache.GetOrLoadPackagesByOwner(ctx, ownerID, loader)
		return items, err
	}
	items, _, err := loader(ctx)
	return items, err
}

// DeletePackage deletes a package not referenced by any account, enforcing IDOR & ACLDeletePkg.
func (s *Service) DeletePackage(ctx context.Context, actor Actor, packageID string) error {
	if !actor.IsRootAdmin() && !actor.IsReseller() {
		return ErrForbidden
	}
	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		pkg, err := s.repo.GetPackageForUpdate(txCtx, strings.TrimSpace(packageID))
		if err != nil {
			return err
		}
		if actor.IsReseller() {
			if pkg.OwnerResellerID == nil || *pkg.OwnerResellerID != actor.ResellerID {
				return ErrNotFound
			}
			if _, err := s.loadActiveResellerWithACL(txCtx, actor.ResellerID, ACLDeletePkg); err != nil {
				return err
			}
		}
		accts, err := s.repo.ListAccountsByPackage(txCtx, pkg.ID)
		if err != nil {
			return err
		}
		if len(accts) > 0 {
			return fmt.Errorf("%w: package is in use by %d account(s)", ErrConflict, len(accts))
		}
		if err := s.repo.DeletePackage(txCtx, pkg.ID); err != nil {
			return err
		}
		evictTags := []string{OwnerPackagesTag(pkg.OwnerResellerID), PackageTag(pkg.ID)}
		if pkg.OwnerResellerID == nil {
			evictTags = append(evictTags, SharedPackagesTag)
		}
		tx.DeferEvict([]string{PackagesByOwnerCacheKey(pkg.OwnerResellerID)}, evictTags)
		return nil
	})
}

// --- Accounts Read, Detail, Usage & Password Reset ---

// ListAccounts lists accounts scoped to actor (Root sees all/filtered; Reseller sees strictly own child accounts).
func (s *Service) ListAccounts(ctx context.Context, actor Actor, filter AccountFilter) ([]Account, error) {
	switch {
	case actor.IsRootAdmin():
		return s.repo.ListAccounts(ctx, filter)
	case actor.IsReseller():
		if _, err := s.loadActiveResellerWithACL(ctx, actor.ResellerID, ACLListAccts); err != nil {
			return nil, err
		}
		id := actor.ResellerID
		scoped := AccountFilter{
			OwnerResellerID: &id,
			Status:          filter.Status,
			NodeID:          filter.NodeID,
		}
		accts, err := s.repo.ListAccounts(ctx, scoped)
		if err != nil {
			return nil, err
		}
		// Never expose reseller self-accounts in the reseller's customer list.
		out := make([]Account, 0, len(accts))
		for _, a := range accts {
			if !a.IsResellerSelf {
				out = append(out, a)
			}
		}
		return out, nil
	default:
		return nil, ErrForbidden
	}
}

// GetAccount loads a single account while enforcing strict IDOR protection (cross-reseller/root -> ErrNotFound).
func (s *Service) GetAccount(ctx context.Context, actor Actor, accountID string) (Account, error) {
	acct, err := s.repo.GetAccount(ctx, strings.TrimSpace(accountID))
	if err != nil {
		return Account{}, err
	}
	if err := s.authorizeAccountReadStrict(ctx, actor, acct); err != nil {
		return Account{}, err
	}
	return acct, nil
}

// GetAccountDetail returns rich account details (account, package, usage, domains, effective gate).
func (s *Service) GetAccountDetail(ctx context.Context, actor Actor, accountID string) (AccountDetail, error) {
	acct, err := s.GetAccount(ctx, actor, accountID)
	if err != nil {
		return AccountDetail{}, err
	}
	usage, err := s.repo.GetAccountUsage(ctx, acct.ID)
	if err != nil {
		return AccountDetail{}, err
	}
	domains, err := s.repo.ListDomainsByAccount(ctx, acct.ID)
	if err != nil {
		return AccountDetail{}, err
	}
	if domains == nil {
		domains = []Domain{}
	}
	var pkgPtr *Package
	if pkg, perr := s.repo.GetPackage(ctx, acct.PackageID); perr == nil {
		pkgCopy := pkg.Clone()
		pkgPtr = &pkgCopy
	}
	var gatePtr *EffectiveAccountGate
	if gate, gerr := s.ResolveEffectiveAccountGate(ctx, acct.ID); gerr == nil {
		gateCopy := gate.Clone()
		gatePtr = &gateCopy
	}
	return AccountDetail{
		Account: acct,
		Package: pkgPtr,
		Usage:   usage,
		Domains: domains,
		Gate:    gatePtr,
	}, nil
}

// GetAccountUsage returns live measured usage and resource counts. Allowed even when
// the account is suspended so cPanel can render suspended/509 status banners.
func (s *Service) GetAccountUsage(ctx context.Context, actor Actor, accountID string) (AccountUsageSummary, error) {
	acct, err := s.GetAccount(ctx, actor, accountID)
	if err != nil {
		return AccountUsageSummary{}, err
	}
	gate, err := s.ResolveEffectiveAccountGate(ctx, acct.ID)
	if err != nil {
		return AccountUsageSummary{}, err
	}
	usage, err := s.repo.GetAccountUsage(ctx, acct.ID)
	if err != nil {
		return AccountUsageSummary{}, err
	}
	domains, err := s.repo.ListDomainsByAccount(ctx, acct.ID)
	if err != nil {
		return AccountUsageSummary{}, err
	}
	summary := AccountUsageSummary{
		AccountID:     acct.ID,
		Username:      acct.Username,
		Status:        acct.Status,
		SuspendedBy:   acct.SuspendedBy,
		SuspendReason: acct.SuspendReason,
		Usage:         usage,
		Limits:        gate.Limits,
	}
	for _, d := range domains {
		switch d.Kind {
		case DomainKindAddon:
			summary.AddonDomainsUsed++
		case DomainKindSubdomain:
			summary.SubdomainsUsed++
		case DomainKindAlias:
			summary.AliasesUsed++
		}
	}
	if s.resRepo != nil {
		if dbs, err := s.resRepo.ListDatabasesByAccount(ctx, acct.ID); err == nil {
			summary.DatabasesUsed = len(dbs)
		}
		if ftps, err := s.resRepo.ListFTPAccountsByAccount(ctx, acct.ID); err == nil {
			summary.FTPAccountsUsed = len(ftps)
		}
		if crons, err := s.resRepo.ListCronJobsByAccount(ctx, acct.ID); err == nil {
			summary.CronJobsUsed = len(crons)
		}
	}
	return summary, nil
}

// ResetAccountPassword rotates an end-user account's login password (Root Admin or owning Reseller with ACLPasswd).
func (s *Service) ResetAccountPassword(ctx context.Context, actor Actor, accountID, newPassword string) error {
	if !actor.IsRootAdmin() && !actor.IsReseller() {
		return ErrForbidden
	}
	if len(newPassword) < 8 || len(newPassword) > 256 || strings.ContainsAny(newPassword, "\x00\n\r") {
		return fmt.Errorf("%w: password must be 8-256 characters without control characters", ErrInvalidInput)
	}
	acct, err := s.repo.GetAccount(ctx, strings.TrimSpace(accountID))
	if err != nil {
		return err
	}
	if err := s.authorizeAccountMutation(ctx, actor, acct, ACLPasswd); err != nil {
		return err
	}
	pwGW, ok := s.identity.(IdentityPasswordGateway)
	if !ok || pwGW == nil {
		return fmt.Errorf("%w: identity password rotation gateway unconfigured", ErrInvalidInput)
	}
	if err := pwGW.UpdateUserPassword(ctx, acct.IdentityUserID, newPassword); err != nil {
		return mapIdentityErr(err)
	}
	return nil
}

func (s *Service) authorizeAccountReadStrict(ctx context.Context, actor Actor, acct Account) error {
	switch {
	case actor.IsRootAdmin():
		return nil
	case actor.IsEndUser():
		if actor.AccountID != acct.ID {
			return ErrNotFound
		}
		return nil
	case actor.IsReseller():
		if acct.IsResellerSelf && acct.IdentityUserID == actor.UserID {
			return nil
		}
		if acct.OwnerResellerID == nil || *acct.OwnerResellerID != actor.ResellerID {
			return ErrNotFound
		}
		return nil
	default:
		return ErrForbidden
	}
}

// --- Domains Read, Update & Sub-Resources (Env, Redirects, Security) ---

// ListDomains lists all domains belonging to accountID.
func (s *Service) ListDomains(ctx context.Context, actor Actor, accountID string) ([]Domain, error) {
	id := strings.TrimSpace(accountID)
	if actor.IsEndUser() {
		if actor.AccountID != id {
			return nil, ErrNotFound
		}
		if _, err := s.ResolveEffectiveAccountGate(ctx, id); err != nil {
			return nil, err
		}
	} else {
		acct, err := s.GetAccount(ctx, actor, id)
		if err != nil {
			return nil, err
		}
		id = acct.ID
	}
	items, err := s.repo.ListDomainsByAccount(ctx, id)
	if err != nil {
		return nil, err
	}
	if items == nil {
		return []Domain{}, nil
	}
	return items, nil
}

// UpdateDomain updates mutable fields (docroot, runtime, entry_argv, force_https) of a domain owned by accountID.
func (s *Service) UpdateDomain(ctx context.Context, actor Actor, accountID, domainID string, req UpdateDomainRequest) (Domain, error) {
	subRepo, ok := s.repo.(DomainSubResourceRepository)
	if !ok {
		return Domain{}, fmt.Errorf("%w: domain update repository unconfigured", ErrInvalidInput)
	}
	acct, gate, err := s.authorizeAccountForMutation(ctx, actor, accountID)
	if err != nil {
		return Domain{}, err
	}
	dom, err := s.repo.GetDomain(ctx, strings.TrimSpace(domainID))
	if err != nil {
		return Domain{}, err
	}
	if dom.AccountID != acct.ID {
		return Domain{}, ErrNotFound
	}
	if doc := strings.TrimSpace(req.DocrootRelpath); doc != "" {
		cleanDoc, derr := ValidateDocrootRelpath(doc)
		if derr != nil {
			return Domain{}, derr
		}
		dom.DocrootRelpath = cleanDoc
	}
	if rt := strings.ToLower(strings.TrimSpace(req.RuntimeType)); rt != "" {
		if !IsValidRuntime(rt) {
			return Domain{}, fmt.Errorf("%w: invalid runtime_type %q", ErrInvalidInput, req.RuntimeType)
		}
		if rtFeature := RuntimeFeatureKey(rt); rtFeature != "" && !gate.HasFeature(rtFeature) {
			return Domain{}, fmt.Errorf("%w: feature %q disabled by hosting package", ErrFeatureDisabled, rtFeature)
		}
		if !slices.Contains(gate.Limits.AllowedRuntimes, rt) {
			return Domain{}, fmt.Errorf("%w: runtime %q not permitted by hosting package", ErrForbidden, rt)
		}
		dom.RuntimeType = rt
	}
	if req.RuntimeVersion != "" {
		dom.RuntimeVersion = strings.TrimSpace(req.RuntimeVersion)
	}
	if req.EntryArgv != nil {
		dom.EntryArgv = cloneStrings(req.EntryArgv)
	}
	if req.ForceHTTPS != nil {
		dom.ForceHTTPS = *req.ForceHTTPS
	}
	dom.UpdatedAt = s.now().UTC()
	if err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		return subRepo.UpdateDomain(txCtx, dom)
	}); err != nil {
		return Domain{}, err
	}
	return dom.Clone(), nil
}

// ListDomainEnvVars decrypts and returns per-domain environment variables (strictly no-store).
func (s *Service) ListDomainEnvVars(ctx context.Context, actor Actor, accountID, domainID string) (map[string]string, error) {
	subRepo, ok := s.repo.(DomainSubResourceRepository)
	if !ok {
		return nil, fmt.Errorf("%w: domain env repository unconfigured", ErrInvalidInput)
	}
	acct, _, err := s.authorizeAccountForRead(ctx, actor, accountID)
	if err != nil {
		return nil, err
	}
	rows, err := subRepo.ListDomainEnvVars(ctx, acct.ID, strings.TrimSpace(domainID))
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(rows))
	for _, row := range rows {
		val, derr := s.decryptSecret(row.ValueCiphertext)
		if derr != nil {
			return nil, derr
		}
		out[row.EnvKey] = val
	}
	return out, nil
}

// PutDomainEnvVars replaces a domain's encrypted environment variables atomically.
func (s *Service) PutDomainEnvVars(ctx context.Context, actor Actor, accountID, domainID string, env map[string]string) (map[string]string, error) {
	subRepo, ok := s.repo.(DomainSubResourceRepository)
	if !ok {
		return nil, fmt.Errorf("%w: domain env repository unconfigured", ErrInvalidInput)
	}
	acct, _, err := s.authorizeAccountForMutation(ctx, actor, accountID)
	if err != nil {
		return nil, err
	}
	domID := strings.TrimSpace(domainID)
	existing, err := subRepo.ListDomainEnvVars(ctx, acct.ID, domID)
	if err != nil {
		return nil, err
	}

	cleaned := make(map[string]string, len(env))
	encrypted := make(map[string][]byte, len(env))
	for k, v := range env {
		key := strings.TrimSpace(k)
		if key == "" || strings.ContainsAny(key, "=\x00\r\n \t") {
			return nil, fmt.Errorf("%w: invalid env key %q", ErrInvalidInput, k)
		}
		if strings.ContainsAny(v, "\x00") {
			return nil, fmt.Errorf("%w: invalid env value for %q", ErrInvalidInput, key)
		}
		ct, cerr := s.encryptSecret(v)
		if cerr != nil {
			return nil, cerr
		}
		cleaned[key] = v
		encrypted[key] = ct
	}

	now := s.now().UTC()
	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		for _, old := range existing {
			if _, keep := cleaned[old.EnvKey]; !keep {
				if derr := subRepo.DeleteDomainEnvVar(txCtx, acct.ID, domID, old.EnvKey); derr != nil && !errors.Is(derr, ErrNotFound) {
					return derr
				}
			}
		}
		for k, ct := range encrypted {
			if uerr := subRepo.UpsertDomainEnvVar(txCtx, acct.ID, DomainEnvVar{
				DomainID:        domID,
				EnvKey:          k,
				ValueCiphertext: ct,
				UpdatedAt:       now,
			}); uerr != nil {
				return uerr
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return cleaned, nil
}

// ListDomainRedirects lists HTTP redirects on domainID (requires redirects feature).
func (s *Service) ListDomainRedirects(ctx context.Context, actor Actor, accountID, domainID string) ([]DomainRedirect, error) {
	subRepo, ok := s.repo.(DomainSubResourceRepository)
	if !ok {
		return nil, fmt.Errorf("%w: domain redirect repository unconfigured", ErrInvalidInput)
	}
	acct, _, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureRedirects)
	if err != nil {
		return nil, err
	}
	items, err := subRepo.ListDomainRedirects(ctx, acct.ID, strings.TrimSpace(domainID))
	if err != nil {
		return nil, err
	}
	if items == nil {
		return []DomainRedirect{}, nil
	}
	return items, nil
}

// CreateDomainRedirect creates a redirect rule on domainID (requires redirects feature).
func (s *Service) CreateDomainRedirect(ctx context.Context, actor Actor, accountID, domainID string, req CreateDomainRedirectRequest) (DomainRedirect, error) {
	subRepo, ok := s.repo.(DomainSubResourceRepository)
	if !ok {
		return DomainRedirect{}, fmt.Errorf("%w: domain redirect repository unconfigured", ErrInvalidInput)
	}
	acct, _, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureRedirects)
	if err != nil {
		return DomainRedirect{}, err
	}
	sourcePath := strings.TrimSpace(req.SourcePath)
	if sourcePath == "" {
		sourcePath = "/"
	}
	if !strings.HasPrefix(sourcePath, "/") || strings.ContainsAny(sourcePath, "\x00\r\n") {
		return DomainRedirect{}, fmt.Errorf("%w: invalid source_path %q", ErrInvalidInput, req.SourcePath)
	}
	targetURL := strings.TrimSpace(req.TargetURL)
	if targetURL == "" || (!strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") && !strings.HasPrefix(targetURL, "/")) || strings.ContainsAny(targetURL, "\x00\r\n") {
		return DomainRedirect{}, fmt.Errorf("%w: invalid target_url %q", ErrInvalidInput, req.TargetURL)
	}
	statusCode := req.StatusCode
	if statusCode == 0 {
		statusCode = 301
	}
	if statusCode != 301 && statusCode != 302 && statusCode != 307 && statusCode != 308 {
		return DomainRedirect{}, fmt.Errorf("%w: status_code must be 301, 302, 307, or 308", ErrInvalidInput)
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	rec := DomainRedirect{
		ID:            s.newID(),
		DomainID:      strings.TrimSpace(domainID),
		SourcePath:    sourcePath,
		TargetURL:     targetURL,
		StatusCode:    statusCode,
		PreserveQuery: req.PreserveQuery,
		Enabled:       enabled,
		CreatedAt:     s.now().UTC(),
	}
	if err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		return subRepo.CreateDomainRedirect(txCtx, acct.ID, rec)
	}); err != nil {
		return DomainRedirect{}, err
	}
	return rec, nil
}

// DeleteDomainRedirect removes a redirect rule from domainID (requires redirects feature).
func (s *Service) DeleteDomainRedirect(ctx context.Context, actor Actor, accountID, domainID, redirectID string) error {
	subRepo, ok := s.repo.(DomainSubResourceRepository)
	if !ok {
		return fmt.Errorf("%w: domain redirect repository unconfigured", ErrInvalidInput)
	}
	acct, _, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, FeatureRedirects)
	if err != nil {
		return err
	}
	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		return subRepo.DeleteDomainRedirect(txCtx, acct.ID, strings.TrimSpace(domainID), strings.TrimSpace(redirectID))
	})
}

// ListDomainSecurityRules lists IP blocker and directory privacy rules on domainID.
func (s *Service) ListDomainSecurityRules(ctx context.Context, actor Actor, accountID, domainID string) ([]DomainSecurityRuleView, error) {
	subRepo, ok := s.repo.(DomainSubResourceRepository)
	if !ok {
		return nil, fmt.Errorf("%w: domain security repository unconfigured", ErrInvalidInput)
	}
	acct, gate, err := s.authorizeAccountForRead(ctx, actor, accountID)
	if err != nil {
		return nil, err
	}
	if !gate.HasFeature(FeatureIPBlocker) && !gate.HasFeature(FeatureDirPrivacy) {
		return nil, fmt.Errorf("%w: ip_blocker and dir_privacy features disabled", ErrFeatureDisabled)
	}
	rows, err := subRepo.ListDomainSecurityRules(ctx, acct.ID, strings.TrimSpace(domainID))
	if err != nil {
		return nil, err
	}
	out := make([]DomainSecurityRuleView, 0, len(rows))
	for _, r := range rows {
		view := DomainSecurityRuleView{
			ID:         r.ID,
			DomainID:   r.DomainID,
			Kind:       r.Kind,
			PathPrefix: r.PathPrefix,
			Enabled:    r.Enabled,
			CreatedAt:  r.CreatedAt,
		}
		if r.Kind != "dir_privacy" && len(r.ValueCiphertext) > 0 {
			if plain, derr := s.decryptSecret(r.ValueCiphertext); derr == nil {
				view.Value = plain
			}
		}
		out = append(out, view)
	}
	return out, nil
}

// CreateDomainSecurityRule creates an ip_deny, ip_allow, or dir_privacy rule on domainID.
func (s *Service) CreateDomainSecurityRule(ctx context.Context, actor Actor, accountID, domainID string, req CreateDomainSecurityRuleRequest) (DomainSecurityRuleView, error) {
	subRepo, ok := s.repo.(DomainSubResourceRepository)
	if !ok {
		return DomainSecurityRuleView{}, fmt.Errorf("%w: domain security repository unconfigured", ErrInvalidInput)
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	var requiredFeature string
	switch kind {
	case "ip_deny", "ip_allow":
		requiredFeature = FeatureIPBlocker
	case "dir_privacy":
		requiredFeature = FeatureDirPrivacy
	default:
		return DomainSecurityRuleView{}, fmt.Errorf("%w: invalid security rule kind %q", ErrInvalidInput, req.Kind)
	}
	acct, _, err := s.authorizeAndGateAccountResource(ctx, actor, accountID, requiredFeature)
	if err != nil {
		return DomainSecurityRuleView{}, err
	}
	pathPrefix := strings.TrimSpace(req.PathPrefix)
	if pathPrefix == "" {
		pathPrefix = "/"
	}
	if !strings.HasPrefix(pathPrefix, "/") || strings.ContainsAny(pathPrefix, "\x00\r\n") {
		return DomainSecurityRuleView{}, fmt.Errorf("%w: invalid path_prefix %q", ErrInvalidInput, req.PathPrefix)
	}
	val := strings.TrimSpace(req.Value)
	if val == "" || strings.ContainsAny(val, "\x00\r\n") {
		return DomainSecurityRuleView{}, fmt.Errorf("%w: security rule value is required", ErrInvalidInput)
	}
	ct, err := s.encryptSecret(val)
	if err != nil {
		return DomainSecurityRuleView{}, err
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	rec := DomainSecurityRule{
		ID:              s.newID(),
		DomainID:        strings.TrimSpace(domainID),
		Kind:            kind,
		PathPrefix:      pathPrefix,
		ValueCiphertext: ct,
		Enabled:         enabled,
		CreatedAt:       s.now().UTC(),
	}
	if err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		return subRepo.CreateDomainSecurityRule(txCtx, acct.ID, rec)
	}); err != nil {
		return DomainSecurityRuleView{}, err
	}
	view := DomainSecurityRuleView{
		ID:         rec.ID,
		DomainID:   rec.DomainID,
		Kind:       rec.Kind,
		PathPrefix: rec.PathPrefix,
		Enabled:    rec.Enabled,
		CreatedAt:  rec.CreatedAt,
	}
	if kind != "dir_privacy" {
		view.Value = val
	}
	return view, nil
}

// DeleteDomainSecurityRule deletes a security rule on domainID.
func (s *Service) DeleteDomainSecurityRule(ctx context.Context, actor Actor, accountID, domainID, ruleID string) error {
	subRepo, ok := s.repo.(DomainSubResourceRepository)
	if !ok {
		return fmt.Errorf("%w: domain security repository unconfigured", ErrInvalidInput)
	}
	acct, gate, err := s.authorizeAccountForMutation(ctx, actor, accountID)
	if err != nil {
		return err
	}
	if !gate.HasFeature(FeatureIPBlocker) && !gate.HasFeature(FeatureDirPrivacy) {
		return fmt.Errorf("%w: ip_blocker and dir_privacy features disabled", ErrFeatureDisabled)
	}
	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ Tx) error {
		return subRepo.DeleteDomainSecurityRule(txCtx, acct.ID, strings.TrimSpace(domainID), strings.TrimSpace(ruleID))
	})
}
