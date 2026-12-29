package tenancy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// QuotaChecker defines the narrow cross-module quota & domain validation contract consumed by applications.
type QuotaChecker interface {
	ReserveDirectZoneAllocation(ctx context.Context, zoneID string, delta Quota) error
	ReleaseDirectZoneAllocation(ctx context.Context, zoneID string, delta Quota) error
	VerifyDomainAllowed(ctx context.Context, zoneID string, subzoneID *string, fqdn string) error
}

// CreateZoneRequest specifies parameters to create a new top-level Zone.
type CreateZoneRequest struct {
	Slug            string   `json:"slug"`
	Name            string   `json:"name"`
	Status          Status   `json:"status,omitempty"`
	AllowedDomains  []string `json:"allowed_domains,omitempty"`
	Quota           Quota    `json:"quota"`
	AssignedNodeIDs []string `json:"assigned_node_ids,omitempty"`
}

// UpdateZoneRequest specifies parameters to update an existing Zone.
type UpdateZoneRequest struct {
	Slug            string   `json:"slug"`
	Name            string   `json:"name"`
	Status          Status   `json:"status,omitempty"`
	AllowedDomains  []string `json:"allowed_domains,omitempty"`
	Quota           Quota    `json:"quota"`
	AssignedNodeIDs []string `json:"assigned_node_ids,omitempty"`
}

// CreateSubzoneRequest specifies parameters to create a child Subzone under a Zone.
type CreateSubzoneRequest struct {
	Slug           string   `json:"slug"`
	Name           string   `json:"name"`
	Status         Status   `json:"status,omitempty"`
	AllowedDomains []string `json:"allowed_domains,omitempty"`
	Quota          Quota    `json:"quota"`
}

// UpdateSubzoneRequest specifies parameters to update an existing Subzone.
type UpdateSubzoneRequest struct {
	Slug           string   `json:"slug"`
	Name           string   `json:"name"`
	Status         Status   `json:"status,omitempty"`
	AllowedDomains []string `json:"allowed_domains,omitempty"`
	Quota          Quota    `json:"quota"`
}

// CreateRoleBindingRequest specifies parameters to grant a 4-scope RBAC role binding.
type CreateRoleBindingRequest struct {
	UserID    string    `json:"user_id"`
	ScopeType ScopeType `json:"scope_type"`
	ZoneID    *string   `json:"zone_id,omitempty"`
	SubzoneID *string   `json:"subzone_id,omitempty"`
	Role      Role      `json:"role"`
}

// ServiceOption customizes a tenancy Service.
type ServiceOption func(*Service)

// WithZoneCache attaches a ZoneCache (key tenancy:zone:v1:{zoneId}) to the Service.
func WithZoneCache(c ZoneCache) ServiceOption {
	return func(s *Service) { s.zoneCache = c }
}

// WithSubzoneCache attaches a SubzoneCache (key tenancy:subzone:v1:{subzoneId}) to the Service.
func WithSubzoneCache(c SubzoneCache) ServiceOption {
	return func(s *Service) { s.subzoneCache = c }
}

// WithClock overrides the Service wall clock (for deterministic tests).
func WithClock(fn func() time.Time) ServiceOption {
	return func(s *Service) {
		if fn != nil {
			s.now = fn
		}
	}
}

// WithIDGenerator overrides the Service UUID generator (for deterministic tests).
func WithIDGenerator(fn func() string) ServiceOption {
	return func(s *Service) {
		if fn != nil {
			s.newID = fn
		}
	}
}

// Service implements hierarchical Zone/Subzone management, 4-scope RBAC bindings,
// atomic hard quota reservation, domain subset enforcement, and post-commit cache invalidation.
type Service struct {
	repo         Repository
	txRunner     TxRunner
	authz        Authorizer
	zoneCache    ZoneCache
	subzoneCache SubzoneCache
	now          func() time.Time
	newID        func() string
}

// Compile-time check that *Service satisfies QuotaChecker.
var _ QuotaChecker = (*Service)(nil)

// NewService constructs a tenancy Service.
func NewService(repo Repository, txRunner TxRunner, authz Authorizer, opts ...ServiceOption) *Service {
	s := &Service{
		repo:     repo,
		txRunner: txRunner,
		authz:    authz,
		now:      func() time.Time { return time.Now().UTC() },
		newID:    newUUIDv4,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// Authorizer returns the Authorizer used by this Service.
func (s *Service) Authorizer() Authorizer { return s.authz }

// --- Zone CRUD ---

// CreateZone creates a new top-level Zone (global_admin only).
func (s *Service) CreateZone(ctx context.Context, actorUserID string, req CreateZoneRequest) (Zone, error) {
	snap, err := s.authz.ResolveSnapshot(ctx, actorUserID)
	if err != nil {
		return Zone{}, err
	}
	if !s.authz.CanAccess(snap, PermZonesManage, "", nil) {
		return Zone{}, ErrForbidden
	}

	status, domains, nodes, err := validateZoneFields(req.Slug, req.Name, req.Status, req.Quota, req.AllowedDomains, req.AssignedNodeIDs)
	if err != nil {
		return Zone{}, err
	}

	now := s.now()
	z := Zone{
		ID:              s.newID(),
		Slug:            req.Slug,
		Name:            strings.TrimSpace(req.Name),
		Status:          status,
		AllowedDomains:  domains,
		Quota:           req.Quota,
		AssignedNodeIDs: nodes,
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		if err := s.repo.CreateZone(txCtx, z); err != nil {
			return err
		}
		tx.DeferEvict([]string{ZoneCacheKey(z.ID)}, []string{ZoneTag(z.ID)})
		return nil
	})
	if err != nil {
		return Zone{}, err
	}
	return z.Clone(), nil
}

// GetZone returns a Zone if the caller has direct zone visibility; otherwise returns ErrNotFound
// to prevent cross-tenant existence enumeration.
func (s *Service) GetZone(ctx context.Context, actorUserID, zoneID string) (Zone, error) {
	snap, err := s.authz.ResolveSnapshot(ctx, actorUserID)
	if err != nil {
		return Zone{}, err
	}
	if !s.authz.CanAccess(snap, PermAppsRead, zoneID, nil) {
		return Zone{}, ErrNotFound
	}
	return s.loadZone(ctx, zoneID)
}

// ListZones returns all Zones visible to actorUserID under fail-closed SQLScopeFilter.
func (s *Service) ListZones(ctx context.Context, actorUserID string) ([]Zone, error) {
	snap, err := s.authz.ResolveSnapshot(ctx, actorUserID)
	if err != nil {
		return nil, err
	}
	filter := s.authz.SQLScopeFilter(snap)
	if !filter.AllAccess && len(filter.ZoneCascadeIDs) == 0 && len(filter.ZoneOnlyIDs) == 0 {
		return []Zone{}, nil
	}
	return s.repo.ListZones(ctx, filter)
}

// UpdateZone updates a Zone (global_admin only), enforcing hard quota reservation and domain invariants atomically.
func (s *Service) UpdateZone(ctx context.Context, actorUserID, zoneID string, req UpdateZoneRequest) (Zone, error) {
	snap, err := s.authz.ResolveSnapshot(ctx, actorUserID)
	if err != nil {
		return Zone{}, err
	}
	if !s.authz.CanAccess(snap, PermZonesManage, zoneID, nil) {
		return Zone{}, ErrForbidden
	}

	if req.Status != "" && !req.Status.IsValid() {
		return Zone{}, fmt.Errorf("%w: invalid status %q", ErrInvalidInput, req.Status)
	}
	_, domains, nodes, err := validateZoneFields(req.Slug, req.Name, StatusActive, req.Quota, req.AllowedDomains, req.AssignedNodeIDs)
	if err != nil {
		return Zone{}, err
	}

	var updated Zone
	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		existing, err := s.repo.GetZoneForUpdate(txCtx, zoneID)
		if err != nil {
			return err
		}
		status := req.Status
		if status == "" {
			status = existing.Status
			if status == "" {
				status = StatusActive
			}
		}
		subzones, err := s.repo.ListAllSubzonesInZone(txCtx, zoneID)
		if err != nil {
			return err
		}
		directUsage, err := s.repo.GetDirectZoneQuotaUsage(txCtx, zoneID)
		if err != nil {
			return err
		}
		if err := checkHardQuotaFit(subzones, directUsage, Quota{}, req.Quota); err != nil {
			return err
		}
		if len(domains) > 0 {
			for _, sz := range subzones {
				if err := validateSubzoneDomainsSubset(sz.AllowedDomains, domains); err != nil {
					return err
				}
			}
		}

		updated = Zone{
			ID:              existing.ID,
			Slug:            req.Slug,
			Name:            strings.TrimSpace(req.Name),
			Status:          status,
			AllowedDomains:  domains,
			Quota:           req.Quota,
			AssignedNodeIDs: nodes,
			CreatedAt:       existing.CreatedAt,
			UpdatedAt:       s.now(),
		}
		if err := s.repo.UpdateZone(txCtx, updated); err != nil {
			return err
		}

		affectedUsers, err := s.repo.ListUserIDsByZone(txCtx, zoneID)
		if err != nil {
			return err
		}
		keys, tags := buildZoneEvictionTargets(zoneID, nil, affectedUsers)
		tx.DeferEvict(keys, tags)
		return nil
	})
	if err != nil {
		return Zone{}, err
	}
	return updated.Clone(), nil
}

// DeleteZone deletes a Zone (global_admin only) and evicts all related zone, subzone, and user grant keys post-commit.
func (s *Service) DeleteZone(ctx context.Context, actorUserID, zoneID string) error {
	snap, err := s.authz.ResolveSnapshot(ctx, actorUserID)
	if err != nil {
		return err
	}
	if !s.authz.CanAccess(snap, PermZonesManage, zoneID, nil) {
		return ErrForbidden
	}

	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		if _, err := s.repo.GetZoneForUpdate(txCtx, zoneID); err != nil {
			return err
		}
		subzones, err := s.repo.ListAllSubzonesInZone(txCtx, zoneID)
		if err != nil {
			return err
		}
		affectedUsers, err := s.repo.ListUserIDsByZone(txCtx, zoneID)
		if err != nil {
			return err
		}
		if err := s.repo.DeleteZone(txCtx, zoneID); err != nil {
			return err
		}
		subzoneIDs := make([]string, len(subzones))
		for i, sz := range subzones {
			subzoneIDs[i] = sz.ID
		}
		keys, tags := buildZoneEvictionTargets(zoneID, subzoneIDs, affectedUsers)
		tx.DeferEvict(keys, tags)
		return nil
	})
}

// --- Subzone CRUD ---

// CreateSubzone creates a Subzone under zoneID (global_admin or zone_cascade owner),
// enforcing atomic hard quota reservation and parent Zone domain-subset rules.
func (s *Service) CreateSubzone(ctx context.Context, actorUserID, zoneID string, req CreateSubzoneRequest) (Subzone, error) {
	snap, err := s.authz.ResolveSnapshot(ctx, actorUserID)
	if err != nil {
		return Subzone{}, err
	}
	if !s.authz.CanAccess(snap, PermSubzonesManage, zoneID, nil) {
		return Subzone{}, ErrForbidden
	}

	status, domains, err := validateSubzoneFields(req.Slug, req.Name, req.Status, req.Quota, req.AllowedDomains)
	if err != nil {
		return Subzone{}, err
	}

	now := s.now()
	sz := Subzone{
		ID:             s.newID(),
		ZoneID:         zoneID,
		Slug:           req.Slug,
		Name:           strings.TrimSpace(req.Name),
		Status:         status,
		AllowedDomains: domains,
		Quota:          req.Quota,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		parentZone, err := s.repo.GetZoneForUpdate(txCtx, zoneID)
		if err != nil {
			return err
		}
		if err := validateSubzoneDomainsSubset(domains, parentZone.AllowedDomains); err != nil {
			return err
		}
		existingSubzones, err := s.repo.ListAllSubzonesInZone(txCtx, zoneID)
		if err != nil {
			return err
		}
		directUsage, err := s.repo.GetDirectZoneQuotaUsage(txCtx, zoneID)
		if err != nil {
			return err
		}
		if err := checkHardQuotaFit(existingSubzones, directUsage, req.Quota, parentZone.Quota); err != nil {
			return err
		}
		if err := s.repo.CreateSubzone(txCtx, sz); err != nil {
			return err
		}

		affectedUsers, err := s.repo.ListUserIDsByZone(txCtx, zoneID)
		if err != nil {
			return err
		}
		keys, tags := buildZoneEvictionTargets(zoneID, []string{sz.ID}, affectedUsers)
		tx.DeferEvict(keys, tags)
		return nil
	})
	if err != nil {
		return Subzone{}, err
	}
	return sz.Clone(), nil
}

// GetSubzone returns a Subzone if the caller has access to (zoneID, subzoneID); otherwise ErrNotFound.
func (s *Service) GetSubzone(ctx context.Context, actorUserID, zoneID, subzoneID string) (Subzone, error) {
	snap, err := s.authz.ResolveSnapshot(ctx, actorUserID)
	if err != nil {
		return Subzone{}, err
	}
	if !s.authz.CanAccess(snap, PermAppsRead, zoneID, &subzoneID) {
		return Subzone{}, ErrNotFound
	}
	sz, err := s.loadSubzone(ctx, subzoneID)
	if err != nil {
		return Subzone{}, err
	}
	if sz.ZoneID != zoneID {
		return Subzone{}, ErrNotFound
	}
	return sz, nil
}

// ListSubzones returns Subzones of zoneID visible to actorUserID under fail-closed SQLScopeFilter.
func (s *Service) ListSubzones(ctx context.Context, actorUserID, zoneID string) ([]Subzone, error) {
	snap, err := s.authz.ResolveSnapshot(ctx, actorUserID)
	if err != nil {
		return nil, err
	}
	filter := s.authz.SQLScopeFilter(snap)
	if !filter.MatchesZone(zoneID) && !hasSubzoneBindingInZone(snap, zoneID) {
		return nil, ErrNotFound
	}
	return s.repo.ListSubzonesByZone(ctx, zoneID, filter)
}

// UpdateSubzone updates a Subzone (global_admin or zone_cascade owner), validating quota & domain invariants atomically.
func (s *Service) UpdateSubzone(ctx context.Context, actorUserID, zoneID, subzoneID string, req UpdateSubzoneRequest) (Subzone, error) {
	snap, err := s.authz.ResolveSnapshot(ctx, actorUserID)
	if err != nil {
		return Subzone{}, err
	}
	if !s.authz.CanAccess(snap, PermAppsRead, zoneID, &subzoneID) {
		return Subzone{}, ErrNotFound
	}
	if !s.authz.CanAccess(snap, PermSubzonesManage, zoneID, &subzoneID) {
		return Subzone{}, ErrForbidden
	}

	if req.Status != "" && !req.Status.IsValid() {
		return Subzone{}, fmt.Errorf("%w: invalid status %q", ErrInvalidInput, req.Status)
	}
	_, domains, err := validateSubzoneFields(req.Slug, req.Name, StatusActive, req.Quota, req.AllowedDomains)
	if err != nil {
		return Subzone{}, err
	}

	var updated Subzone
	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		parentZone, err := s.repo.GetZoneForUpdate(txCtx, zoneID)
		if err != nil {
			return err
		}
		existing, err := s.repo.GetSubzone(txCtx, subzoneID)
		if err != nil {
			return err
		}
		if existing.ZoneID != zoneID {
			return ErrNotFound
		}
		status := req.Status
		if status == "" {
			status = existing.Status
			if status == "" {
				status = StatusActive
			}
		}
		if err := validateSubzoneDomainsSubset(domains, parentZone.AllowedDomains); err != nil {
			return err
		}
		allSubzones, err := s.repo.ListAllSubzonesInZone(txCtx, zoneID)
		if err != nil {
			return err
		}
		others := make([]Subzone, 0, len(allSubzones))
		for _, sz := range allSubzones {
			if sz.ID != subzoneID {
				others = append(others, sz)
			}
		}
		directUsage, err := s.repo.GetDirectZoneQuotaUsage(txCtx, zoneID)
		if err != nil {
			return err
		}
		if err := checkHardQuotaFit(others, directUsage, req.Quota, parentZone.Quota); err != nil {
			return err
		}

		updated = Subzone{
			ID:             existing.ID,
			ZoneID:         existing.ZoneID,
			Slug:           req.Slug,
			Name:           strings.TrimSpace(req.Name),
			Status:         status,
			AllowedDomains: domains,
			Quota:          req.Quota,
			CreatedAt:      existing.CreatedAt,
			UpdatedAt:      s.now(),
		}
		if err := s.repo.UpdateSubzone(txCtx, updated); err != nil {
			return err
		}

		zoneUsers, err := s.repo.ListUserIDsByZone(txCtx, zoneID)
		if err != nil {
			return err
		}
		subUsers, err := s.repo.ListUserIDsBySubzone(txCtx, subzoneID)
		if err != nil {
			return err
		}
		keys, tags := buildZoneEvictionTargets(zoneID, []string{subzoneID}, append(zoneUsers, subUsers...))
		tx.DeferEvict(keys, tags)
		return nil
	})
	if err != nil {
		return Subzone{}, err
	}
	return updated.Clone(), nil
}

// DeleteSubzone deletes a Subzone (global_admin or zone_cascade owner) and evicts affected keys post-commit.
func (s *Service) DeleteSubzone(ctx context.Context, actorUserID, zoneID, subzoneID string) error {
	snap, err := s.authz.ResolveSnapshot(ctx, actorUserID)
	if err != nil {
		return err
	}
	if !s.authz.CanAccess(snap, PermAppsRead, zoneID, &subzoneID) {
		return ErrNotFound
	}
	if !s.authz.CanAccess(snap, PermSubzonesManage, zoneID, &subzoneID) {
		return ErrForbidden
	}

	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		if _, err := s.repo.GetZoneForUpdate(txCtx, zoneID); err != nil {
			return err
		}
		existing, err := s.repo.GetSubzone(txCtx, subzoneID)
		if err != nil {
			return err
		}
		if existing.ZoneID != zoneID {
			return ErrNotFound
		}
		zoneUsers, err := s.repo.ListUserIDsByZone(txCtx, zoneID)
		if err != nil {
			return err
		}
		subUsers, err := s.repo.ListUserIDsBySubzone(txCtx, subzoneID)
		if err != nil {
			return err
		}
		if err := s.repo.DeleteSubzone(txCtx, subzoneID); err != nil {
			return err
		}
		keys, tags := buildZoneEvictionTargets(zoneID, []string{subzoneID}, append(zoneUsers, subUsers...))
		tx.DeferEvict(keys, tags)
		return nil
	})
}

// --- RoleBinding CRUD ---

// CreateRoleBinding creates a new 4-scope RoleBinding after validating invariants and preventing privilege escalation.
func (s *Service) CreateRoleBinding(ctx context.Context, actorUserID string, req CreateRoleBindingRequest) (RoleBinding, error) {
	snap, err := s.authz.ResolveSnapshot(ctx, actorUserID)
	if err != nil {
		return RoleBinding{}, err
	}

	b := RoleBinding{
		ID:        s.newID(),
		UserID:    strings.TrimSpace(req.UserID),
		ScopeType: req.ScopeType,
		ZoneID:    cloneStringPtr(req.ZoneID),
		SubzoneID: cloneStringPtr(req.SubzoneID),
		Role:      req.Role,
		CreatedAt: s.now(),
	}
	if err := ValidateRoleBinding(b); err != nil {
		return RoleBinding{}, err
	}
	if !canManageBinding(snap, b.ScopeType, b.ZoneID, b.SubzoneID) {
		return RoleBinding{}, ErrForbidden
	}

	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		if b.ZoneID != nil {
			if _, err := s.repo.GetZone(txCtx, *b.ZoneID); err != nil {
				return err
			}
		}
		if b.SubzoneID != nil {
			sz, err := s.repo.GetSubzone(txCtx, *b.SubzoneID)
			if err != nil {
				return err
			}
			if b.ZoneID == nil || sz.ZoneID != *b.ZoneID {
				return fmt.Errorf("%w: subzone %q does not belong to zone %q", ErrInvalidInput, *b.SubzoneID, *b.ZoneID)
			}
		}
		if err := s.repo.CreateRoleBinding(txCtx, b); err != nil {
			return err
		}
		tx.DeferEvict([]string{GrantsCacheKey(b.UserID)}, []string{GrantsTagUser(b.UserID)})
		return nil
	})
	if err != nil {
		return RoleBinding{}, err
	}
	return b.Clone(), nil
}

// ListRoleBindings returns bindings visible to actorUserID (global_admin, global_auditor, or scope owners).
func (s *Service) ListRoleBindings(ctx context.Context, actorUserID string, filter RoleBindingFilter) ([]RoleBinding, error) {
	snap, err := s.authz.ResolveSnapshot(ctx, actorUserID)
	if err != nil {
		return nil, err
	}
	if !snap.IsGlobalAdmin() && !snap.IsGlobalAuditor() && !hasAnyOwnerBinding(snap) {
		return nil, ErrForbidden
	}

	all, err := s.repo.ListRoleBindings(ctx, filter)
	if err != nil {
		return nil, err
	}
	if snap.IsGlobalAdmin() || snap.IsGlobalAuditor() {
		return all, nil
	}

	out := make([]RoleBinding, 0, len(all))
	for _, b := range all {
		if canManageBinding(snap, b.ScopeType, b.ZoneID, b.SubzoneID) {
			out = append(out, b.Clone())
		}
	}
	return out, nil
}

// DeleteRoleBinding removes a RoleBinding and evicts tenancy:grants:v1:user:{uid} strictly post-commit.
func (s *Service) DeleteRoleBinding(ctx context.Context, actorUserID, bindingID string) error {
	snap, err := s.authz.ResolveSnapshot(ctx, actorUserID)
	if err != nil {
		return err
	}

	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		b, err := s.repo.GetRoleBinding(txCtx, bindingID)
		if err != nil {
			return err
		}
		if !canManageBinding(snap, b.ScopeType, b.ZoneID, b.SubzoneID) {
			if snap.IsGlobalAuditor() || (b.ZoneID != nil && s.authz.CanAccess(snap, PermAppsRead, *b.ZoneID, b.SubzoneID)) {
				return ErrForbidden
			}
			return ErrNotFound
		}
		if err := s.repo.DeleteRoleBinding(txCtx, bindingID); err != nil {
			return err
		}
		tx.DeferEvict([]string{GrantsCacheKey(b.UserID)}, []string{GrantsTagUser(b.UserID)})
		return nil
	})
}

// --- QuotaChecker implementation ---

// ReserveDirectZoneAllocation atomically reserves quota for direct Zone apps (subzone_id IS NULL),
// enforcing sum(subzone.quota) + direct_zone_apps_quota + delta <= zone.quota.
func (s *Service) ReserveDirectZoneAllocation(ctx context.Context, zoneID string, delta Quota) error {
	if err := delta.Validate(); err != nil {
		return err
	}
	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		z, err := s.repo.GetZoneForUpdate(txCtx, zoneID)
		if err != nil {
			return err
		}
		subzones, err := s.repo.ListAllSubzonesInZone(txCtx, zoneID)
		if err != nil {
			return err
		}
		directUsage, err := s.repo.GetDirectZoneQuotaUsage(txCtx, zoneID)
		if err != nil {
			return err
		}
		if err := checkHardQuotaFit(subzones, directUsage, delta, z.Quota); err != nil {
			return err
		}
		nextDirect, ok := directUsage.AddChecked(delta)
		if !ok {
			return ErrQuotaExceeded
		}
		if err := s.repo.SetDirectZoneQuotaUsage(txCtx, zoneID, nextDirect); err != nil {
			return err
		}
		tx.DeferEvict([]string{ZoneCacheKey(zoneID)}, []string{ZoneTag(zoneID)})
		return nil
	})
}

// ReleaseDirectZoneAllocation atomically releases previously reserved direct Zone app quota.
func (s *Service) ReleaseDirectZoneAllocation(ctx context.Context, zoneID string, delta Quota) error {
	if err := delta.Validate(); err != nil {
		return err
	}
	return s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx Tx) error {
		if _, err := s.repo.GetZoneForUpdate(txCtx, zoneID); err != nil {
			return err
		}
		directUsage, err := s.repo.GetDirectZoneQuotaUsage(txCtx, zoneID)
		if err != nil {
			return err
		}
		nextDirect := directUsage.SubClamped(delta)
		if err := s.repo.SetDirectZoneQuotaUsage(txCtx, zoneID, nextDirect); err != nil {
			return err
		}
		tx.DeferEvict([]string{ZoneCacheKey(zoneID)}, []string{ZoneTag(zoneID)})
		return nil
	})
}

// VerifyDomainAllowed validates that concrete fqdn is permitted by Zone zoneID (and Subzone subzoneID if non-nil).
func (s *Service) VerifyDomainAllowed(ctx context.Context, zoneID string, subzoneID *string, fqdn string) error {
	normFQDN, err := normalizeAndValidateDomain(fqdn, false)
	if err != nil {
		return err
	}
	if subzoneID != nil && strings.TrimSpace(*subzoneID) == "" {
		return fmt.Errorf("%w: subzone_id must not be empty when provided", ErrInvalidInput)
	}

	z, err := s.loadZone(ctx, zoneID)
	if err != nil {
		return err
	}
	if len(z.AllowedDomains) > 0 && !domainAllowedByRules(normFQDN, z.AllowedDomains) {
		return fmt.Errorf("%w: %q is not within zone %q allowed_domains", ErrDomainOutOfScope, normFQDN, zoneID)
	}

	if subzoneID != nil {
		sz, err := s.loadSubzone(ctx, *subzoneID)
		if err != nil {
			return err
		}
		if sz.ZoneID != zoneID {
			return ErrNotFound
		}
		if len(sz.AllowedDomains) > 0 && !domainAllowedByRules(normFQDN, sz.AllowedDomains) {
			return fmt.Errorf("%w: %q is not within subzone %q allowed_domains", ErrDomainOutOfScope, normFQDN, *subzoneID)
		}
	}
	return nil
}

// --- Cached internal loaders ---

func (s *Service) loadZone(ctx context.Context, zoneID string) (Zone, error) {
	if s.zoneCache == nil {
		return s.repo.GetZone(ctx, zoneID)
	}
	z, found, err := s.zoneCache.GetOrLoadZone(ctx, ZoneCacheKey(zoneID), func(ctx context.Context) (Zone, bool, error) {
		z, err := s.repo.GetZone(ctx, zoneID)
		if errors.Is(err, ErrNotFound) {
			return Zone{}, false, nil
		}
		if err != nil {
			return Zone{}, false, err
		}
		return z, true, nil
	})
	if err != nil {
		return Zone{}, err
	}
	if !found {
		return Zone{}, ErrNotFound
	}
	return z, nil
}

func (s *Service) loadSubzone(ctx context.Context, subzoneID string) (Subzone, error) {
	if s.subzoneCache == nil {
		return s.repo.GetSubzone(ctx, subzoneID)
	}
	sz, found, err := s.subzoneCache.GetOrLoadSubzone(ctx, SubzoneCacheKey(subzoneID), func(ctx context.Context) (Subzone, bool, error) {
		sz, err := s.repo.GetSubzone(ctx, subzoneID)
		if errors.Is(err, ErrNotFound) {
			return Subzone{}, false, nil
		}
		if err != nil {
			return Subzone{}, false, err
		}
		return sz, true, nil
	})
	if err != nil {
		return Subzone{}, err
	}
	if !found {
		return Subzone{}, ErrNotFound
	}
	return sz, nil
}

// --- Validation & helper functions ---

func validateSlug(slug string) error {
	if len(slug) == 0 || len(slug) > 63 {
		return fmt.Errorf("%w: slug length must be 1..63", ErrInvalidInput)
	}
	for i := 0; i < len(slug); i++ {
		c := slug[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isHyphen := c == '-'
		if !isLower && !isDigit && !isHyphen {
			return fmt.Errorf("%w: slug %q contains invalid character", ErrInvalidInput, slug)
		}
		if isHyphen && (i == 0 || i == len(slug)-1) {
			return fmt.Errorf("%w: slug %q must start and end with alphanumeric", ErrInvalidInput, slug)
		}
	}
	return nil
}

func validateZoneFields(slug, name string, status Status, quota Quota, domains, nodes []string) (Status, []string, []string, error) {
	if err := validateSlug(slug); err != nil {
		return "", nil, nil, err
	}
	if strings.TrimSpace(name) == "" {
		return "", nil, nil, fmt.Errorf("%w: name is required", ErrInvalidInput)
	}
	if status == "" {
		status = StatusActive
	}
	if !status.IsValid() {
		return "", nil, nil, fmt.Errorf("%w: invalid status %q", ErrInvalidInput, status)
	}
	if err := quota.Validate(); err != nil {
		return "", nil, nil, err
	}
	normDomains, err := normalizeDomainList(domains)
	if err != nil {
		return "", nil, nil, err
	}
	var cleanNodes []string
	if len(nodes) > 0 {
		cleanNodes = make([]string, 0, len(nodes))
		for _, n := range nodes {
			trimmed := strings.TrimSpace(n)
			if trimmed == "" {
				return "", nil, nil, fmt.Errorf("%w: assigned_node_ids must not contain empty values", ErrInvalidInput)
			}
			cleanNodes = append(cleanNodes, trimmed)
		}
		cleanNodes = dedupStrings(cleanNodes)
	}
	return status, normDomains, cleanNodes, nil
}

func validateSubzoneFields(slug, name string, status Status, quota Quota, domains []string) (Status, []string, error) {
	if err := validateSlug(slug); err != nil {
		return "", nil, err
	}
	if strings.TrimSpace(name) == "" {
		return "", nil, fmt.Errorf("%w: name is required", ErrInvalidInput)
	}
	if status == "" {
		status = StatusActive
	}
	if !status.IsValid() {
		return "", nil, fmt.Errorf("%w: invalid status %q", ErrInvalidInput, status)
	}
	if err := quota.Validate(); err != nil {
		return "", nil, err
	}
	normDomains, err := normalizeDomainList(domains)
	if err != nil {
		return "", nil, err
	}
	return status, normDomains, nil
}

func normalizeDomainList(domains []string) ([]string, error) {
	if len(domains) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		norm, err := normalizeAndValidateDomain(d, true)
		if err != nil {
			return nil, err
		}
		out = append(out, norm)
	}
	return dedupStrings(out), nil
}

// normalizeAndValidateDomain enforces strict RFC 1123 hostname syntax (rejecting control characters,
// whitespace, NUL bytes, path traversal, shell/Nginx delimiters, and malformed wildcards).
func normalizeAndValidateDomain(raw string, allowWildcard bool) (string, error) {
	if raw == "" || len(raw) > 253 {
		return "", fmt.Errorf("%w: domain length must be 1..253", ErrInvalidInput)
	}
	lower := strings.ToLower(raw)
	prefix := ""
	host := lower
	if strings.HasPrefix(lower, "*.") {
		if !allowWildcard {
			return "", fmt.Errorf("%w: wildcard domain %q is not allowed here", ErrInvalidInput, raw)
		}
		prefix = "*."
		host = lower[2:]
	}
	if host == "" || strings.Contains(host, "*") {
		return "", fmt.Errorf("%w: invalid wildcard in domain %q", ErrInvalidInput, raw)
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%w: domain %q must be a fully qualified domain name", ErrInvalidInput, raw)
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("%w: invalid label in domain %q", ErrInvalidInput, raw)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlpha := c >= 'a' && c <= 'z'
			isDigit := c >= '0' && c <= '9'
			isHyphen := c == '-'
			if !isAlpha && !isDigit && !isHyphen {
				return "", fmt.Errorf("%w: invalid character in domain %q", ErrInvalidInput, raw)
			}
			if isHyphen && (i == 0 || i == len(label)-1) {
				return "", fmt.Errorf("%w: label in domain %q cannot start or end with hyphen", ErrInvalidInput, raw)
			}
		}
	}
	return prefix + host, nil
}

// domainPatternMatchesRule reports whether candidate (concrete FQDN or "*.base" pattern) is equal to
// or a strict subset/subdomain of parentRule (exact/suffix "acme.com" or wildcard "*.acme.com").
func domainPatternMatchesRule(candidate, parentRule string) bool {
	candWild := strings.HasPrefix(candidate, "*.")
	candBase := strings.TrimPrefix(candidate, "*.")

	parentWild := strings.HasPrefix(parentRule, "*.")
	parentBase := strings.TrimPrefix(parentRule, "*.")

	if parentWild {
		// Parent "*.acme.com" allows strict subdomains ("app.acme.com") and wildcards ("*.acme.com", "*.sub.acme.com"),
		// but strictly rejects apex "acme.com".
		if candWild {
			return candBase == parentBase || strings.HasSuffix(candBase, "."+parentBase)
		}
		return strings.HasSuffix(candBase, "."+parentBase)
	}

	// Parent "acme.com" allows "acme.com", strict subdomains ("app.acme.com"), and wildcards ("*.acme.com", "*.sub.acme.com").
	return candBase == parentBase || strings.HasSuffix(candBase, "."+parentBase)
}

func domainAllowedByRules(candidate string, rules []string) bool {
	for _, rule := range rules {
		if domainPatternMatchesRule(candidate, rule) {
			return true
		}
	}
	return false
}

func validateSubzoneDomainsSubset(subzoneDomains, parentDomains []string) error {
	if len(parentDomains) == 0 || len(subzoneDomains) == 0 {
		return nil
	}
	for _, d := range subzoneDomains {
		if !domainAllowedByRules(d, parentDomains) {
			return fmt.Errorf("%w: subzone domain %q is not a subset of parent zone allowed_domains", ErrDomainOutOfScope, d)
		}
	}
	return nil
}

func checkHardQuotaFit(subzones []Subzone, directUsage, extra, parentLimit Quota) error {
	total := directUsage
	for _, sz := range subzones {
		var ok bool
		total, ok = total.AddChecked(sz.Quota)
		if !ok {
			return ErrQuotaExceeded
		}
	}
	var ok bool
	total, ok = total.AddChecked(extra)
	if !ok || !total.FitsWithin(parentLimit) {
		return ErrQuotaExceeded
	}
	return nil
}

func buildZoneEvictionTargets(zoneID string, subzoneIDs, affectedUserIDs []string) (keys, tags []string) {
	keys = append(keys, ZoneCacheKey(zoneID))
	tags = append(tags, ZoneTag(zoneID))
	for _, sid := range subzoneIDs {
		keys = append(keys, SubzoneCacheKey(sid))
		tags = append(tags, SubzoneTag(sid))
	}
	for _, uid := range affectedUserIDs {
		keys = append(keys, GrantsCacheKey(uid))
		tags = append(tags, GrantsTagUser(uid))
	}
	return dedupStrings(keys), dedupStrings(tags)
}

func newUUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("tenancy: crypto/rand failed: " + err.Error())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], b[10:16])
	return string(out[:])
}
