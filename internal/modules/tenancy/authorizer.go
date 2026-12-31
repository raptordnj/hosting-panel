package tenancy

import (
	"context"
	"strings"
)

// Authorizer resolves immutable per-user AuthzSnapshots and evaluates fail-closed 4-scope RBAC.
type Authorizer interface {
	ResolveSnapshot(ctx context.Context, userID string) (AuthzSnapshot, error)
	CanAccess(snap AuthzSnapshot, perm Permission, zoneID string, subzoneID *string) bool
	SQLScopeFilter(snap AuthzSnapshot) ScopeFilter
}

type defaultAuthorizer struct {
	repo  RoleBindingReader
	cache GrantCache
}

// NewAuthorizer constructs a fail-closed 4-scope Authorizer backed by repo and optional GrantCache.
func NewAuthorizer(repo RoleBindingReader, cache GrantCache) Authorizer {
	return &defaultAuthorizer{
		repo:  repo,
		cache: cache,
	}
}

// ResolveSnapshot returns the immutable AuthzSnapshot for userID, caching under
// exact key tenancy:grants:v1:user:{userId} when a GrantCache is configured.
func (a *defaultAuthorizer) ResolveSnapshot(ctx context.Context, userID string) (AuthzSnapshot, error) {
	if strings.TrimSpace(userID) == "" {
		return NewAuthzSnapshot("", nil), nil
	}

	load := func(ctx context.Context) (AuthzSnapshot, bool, error) {
		bindings, err := a.repo.ListRoleBindingsByUser(ctx, userID)
		if err != nil {
			return AuthzSnapshot{}, false, err
		}
		snap := NewAuthzSnapshot(userID, bindings)
		return snap, snap.Len() > 0, nil
	}

	if a.cache == nil {
		snap, _, err := load(ctx)
		return snap, err
	}

	snap, found, err := a.cache.GetOrLoadGrants(ctx, GrantsCacheKey(userID), load)
	if err != nil {
		return AuthzSnapshot{}, err
	}
	if !found && snap.UserID() == "" {
		return NewAuthzSnapshot(userID, nil), nil
	}
	return snap, nil
}

// CanAccess evaluates whether snap grants perm on target (zoneID, subzoneID) with strict fail-closed semantics.
func (a *defaultAuthorizer) CanAccess(snap AuthzSnapshot, perm Permission, zoneID string, subzoneID *string) bool {
	if !perm.IsValid() || snap.Len() == 0 {
		return false
	}
	// Reject malformed empty subzoneID pointers fail-closed.
	if subzoneID != nil && strings.TrimSpace(*subzoneID) == "" {
		return false
	}

	allowed := false
	snap.forEachBinding(func(b authzBinding) bool {
		if !bindingGrantsPermission(b.scopeType, b.role, perm) {
			return true
		}
		if bindingMatchesTarget(b, zoneID, subzoneID) {
			allowed = true
			return false
		}
		return true
	})
	return allowed
}

// SQLScopeFilter produces explicit fail-closed scope buckets for SQL WHERE filtering.
func (a *defaultAuthorizer) SQLScopeFilter(snap AuthzSnapshot) ScopeFilter {
	if snap.IsGlobalAdmin() || snap.IsGlobalAuditor() {
		return ScopeFilter{AllAccess: true}
	}

	cascadeSet := make(map[string]struct{})
	zoneOnlySet := make(map[string]struct{})
	subzoneOnlySet := make(map[string]struct{})

	snap.forEachBinding(func(b authzBinding) bool {
		switch b.scopeType {
		case ScopeZoneCascade:
			if b.zoneID != "" && b.subzoneID == "" && b.role.IsScoped() {
				cascadeSet[b.zoneID] = struct{}{}
			}
		case ScopeZoneOnly:
			if b.zoneID != "" && b.subzoneID == "" && b.role.IsScoped() {
				zoneOnlySet[b.zoneID] = struct{}{}
			}
		case ScopeSubzoneOnly:
			if b.zoneID != "" && b.subzoneID != "" && b.role.IsScoped() {
				subzoneOnlySet[b.subzoneID] = struct{}{}
			}
		}
		return true
	})

	return ScopeFilter{
		AllAccess:      false,
		ZoneCascadeIDs: sortedKeys(cascadeSet),
		ZoneOnlyIDs:    sortedKeys(zoneOnlySet),
		SubzoneOnlyIDs: sortedKeys(subzoneOnlySet),
	}
}

func bindingGrantsPermission(scope ScopeType, role Role, perm Permission) bool {
	switch scope {
	case ScopeGlobal:
		switch role {
		case RoleGlobalAdmin:
			return perm.IsValid()
		case RoleGlobalAuditor:
			return perm == PermAppsRead || perm == PermLogsRead || dynamicPermAllowsRole(perm, RoleGlobalAuditor)
		default:
			return false
		}

	case ScopeZoneCascade, ScopeZoneOnly, ScopeSubzoneOnly:
		// Cluster/host/zone/addon-lifecycle admin permissions are strictly global_admin only.
		switch perm {
		case PermNodesManage, PermRuntimesManage, PermZonesManage, PermAddonsManage:
			return false
		}

		switch role {
		case RoleOwner:
			if perm == PermSubzonesManage {
				// Only zone_cascade owners may manage child Subzones.
				return scope == ScopeZoneCascade
			}
			switch perm {
			case PermAppsRead,
				PermAppsWrite,
				PermAppsDeploy,
				PermAppsLifecycle,
				PermSecretsRead,
				PermSecretsWrite,
				PermLogsRead,
				PermMembersManage:
				return true
			default:
				return dynamicPermAllowsRole(perm, RoleOwner)
			}
		case RoleOperator:
			switch perm {
			case PermAppsRead,
				PermAppsWrite,
				PermAppsDeploy,
				PermAppsLifecycle,
				PermSecretsRead,
				PermSecretsWrite,
				PermLogsRead:
				return true
			default:
				return dynamicPermAllowsRole(perm, RoleOperator)
			}
		case RoleViewer:
			return perm == PermAppsRead || perm == PermLogsRead || dynamicPermAllowsRole(perm, RoleViewer)
		default:
			return false
		}
	default:
		return false
	}
}

func bindingMatchesTarget(b authzBinding, zoneID string, subzoneID *string) bool {
	switch b.scopeType {
	case ScopeGlobal:
		return b.zoneID == "" && b.subzoneID == ""
	case ScopeZoneCascade:
		// Matches direct Zone Z (subzoneID == nil) AND any child Subzone of Z.
		return b.zoneID != "" && b.subzoneID == "" && zoneID != "" && zoneID == b.zoneID
	case ScopeZoneOnly:
		// Matches direct Zone Z (subzoneID == nil) ONLY; strictly DENIES child Subzones.
		return b.zoneID != "" && b.subzoneID == "" && zoneID != "" && zoneID == b.zoneID && subzoneID == nil
	case ScopeSubzoneOnly:
		// Matches Subzone S in Zone Z ONLY; strictly DENIES direct Zone Z and sibling Subzones.
		return b.zoneID != "" && b.subzoneID != "" &&
			zoneID != "" && zoneID == b.zoneID &&
			subzoneID != nil && *subzoneID == b.subzoneID
	default:
		return false
	}
}

// canManageBinding verifies whether snap is permitted to create, view (as owner), or delete
// a RoleBinding targeting (scopeType, zoneID, subzoneID) without privilege escalation.
func canManageBinding(snap AuthzSnapshot, scopeType ScopeType, zoneID, subzoneID *string) bool {
	if snap.IsGlobalAdmin() {
		return true
	}

	switch scopeType {
	case ScopeGlobal:
		return false
	case ScopeZoneCascade:
		if zoneID == nil || *zoneID == "" {
			return false
		}
		return hasBinding(snap, ScopeZoneCascade, *zoneID, "", RoleOwner)
	case ScopeZoneOnly:
		if zoneID == nil || *zoneID == "" {
			return false
		}
		return hasBinding(snap, ScopeZoneCascade, *zoneID, "", RoleOwner) ||
			hasBinding(snap, ScopeZoneOnly, *zoneID, "", RoleOwner)
	case ScopeSubzoneOnly:
		if zoneID == nil || *zoneID == "" || subzoneID == nil || *subzoneID == "" {
			return false
		}
		return hasBinding(snap, ScopeZoneCascade, *zoneID, "", RoleOwner) ||
			hasBinding(snap, ScopeSubzoneOnly, *zoneID, *subzoneID, RoleOwner)
	default:
		return false
	}
}

func hasBinding(snap AuthzSnapshot, scopeType ScopeType, zoneID, subzoneID string, role Role) bool {
	found := false
	snap.forEachBinding(func(b authzBinding) bool {
		if b.scopeType == scopeType && b.zoneID == zoneID && b.subzoneID == subzoneID && b.role == role {
			found = true
			return false
		}
		return true
	})
	return found
}

func hasAnyOwnerBinding(snap AuthzSnapshot) bool {
	found := false
	snap.forEachBinding(func(b authzBinding) bool {
		if b.role == RoleOwner && (b.scopeType == ScopeZoneCascade || b.scopeType == ScopeZoneOnly || b.scopeType == ScopeSubzoneOnly) {
			found = true
			return false
		}
		return true
	})
	return found
}

func hasSubzoneBindingInZone(snap AuthzSnapshot, zoneID string) bool {
	found := false
	snap.forEachBinding(func(b authzBinding) bool {
		if b.scopeType == ScopeSubzoneOnly && b.zoneID == zoneID && b.subzoneID != "" {
			found = true
			return false
		}
		return true
	})
	return found
}
