package tenancy

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
)

var (
	builtInPermissions = []Permission{
		PermAddonsManage,
		PermAppsDeploy,
		PermAppsLifecycle,
		PermAppsRead,
		PermAppsWrite,
		PermLogsRead,
		PermMembersManage,
		PermNodesManage,
		PermRuntimesManage,
		PermSecretsRead,
		PermSecretsWrite,
		PermSubzonesManage,
		PermZonesManage,
	}

	dynamicPermRegexp = regexp.MustCompile(`^[a-z][a-z0-9_.-]*(?::[a-z0-9][a-z0-9_.-]*)+$`)

	dynamicPermMu sync.RWMutex
	dynamicPerms  = make(map[Permission]map[Role]struct{})
)

// RegisterPermissions atomically validates and registers one or more dynamic addon
// permissions in the process-wide permission registry.
// By default, dynamically registered permissions are granted only to RoleGlobalAdmin
// (fail-closed for all other roles unless explicitly extended via RegisterPermissionWithRoles).
func RegisterPermissions(perms ...string) error {
	if len(perms) == 0 {
		return nil
	}

	normalized := make([]Permission, 0, len(perms))
	for _, raw := range perms {
		p, err := validateDynamicPermissionName(raw)
		if err != nil {
			return err
		}
		normalized = append(normalized, p)
	}

	dynamicPermMu.Lock()
	defer dynamicPermMu.Unlock()
	for _, p := range normalized {
		if p.isBuiltIn() {
			continue
		}
		if _, exists := dynamicPerms[p]; !exists {
			dynamicPerms[p] = nil
		}
	}
	return nil
}

// RegisterPermissionWithRoles registers a dynamic permission and optionally grants it
// to additional roles (e.g., RoleGlobalAuditor, RoleOwner, RoleOperator, RoleViewer).
// Built-in core permissions cannot have their role grants widened via this function.
func RegisterPermissionWithRoles(perm string, allowedRoles ...Role) error {
	p, err := validateDynamicPermissionName(perm)
	if err != nil {
		return err
	}
	if p.isBuiltIn() {
		return fmt.Errorf("%w: cannot override built-in permission %q", ErrInvalidInput, p)
	}

	roleSet := make(map[Role]struct{}, len(allowedRoles))
	for _, r := range allowedRoles {
		if !r.IsValid() {
			return fmt.Errorf("%w: invalid role %q for permission %q", ErrInvalidInput, r, p)
		}
		if r == RoleGlobalAdmin {
			// global_admin already receives every valid permission.
			continue
		}
		roleSet[r] = struct{}{}
	}

	dynamicPermMu.Lock()
	defer dynamicPermMu.Unlock()
	existing := dynamicPerms[p]
	if existing == nil && len(roleSet) > 0 {
		existing = make(map[Role]struct{}, len(roleSet))
		dynamicPerms[p] = existing
	}
	for r := range roleSet {
		existing[r] = struct{}{}
	}
	if _, ok := dynamicPerms[p]; !ok {
		dynamicPerms[p] = nil
	}
	return nil
}

// UnregisterPermissions removes dynamically registered permissions.
// Built-in core permissions are immutable and silently ignored.
func UnregisterPermissions(perms ...string) {
	if len(perms) == 0 {
		return
	}
	dynamicPermMu.Lock()
	defer dynamicPermMu.Unlock()
	for _, raw := range perms {
		p := Permission(strings.TrimSpace(raw))
		if p.isBuiltIn() {
			continue
		}
		delete(dynamicPerms, p)
	}
}

// KnownPermissions returns a sorted defensive snapshot of all built-in and dynamically
// registered permission strings.
func KnownPermissions() []string {
	dynamicPermMu.RLock()
	out := make([]string, 0, len(builtInPermissions)+len(dynamicPerms))
	for _, p := range builtInPermissions {
		out = append(out, string(p))
	}
	for p := range dynamicPerms {
		out = append(out, string(p))
	}
	dynamicPermMu.RUnlock()

	sort.Strings(out)
	return out
}

// IsKnownPermission reports whether perm is a recognized built-in or dynamically registered permission.
func IsKnownPermission(perm string) bool {
	return Permission(perm).IsValid()
}

// EffectivePermissions returns a sorted list of all known permissions granted by at least
// one binding in snap (suitable for filtering /api/v1/ui/manifest slot visibility).
func EffectivePermissions(snap AuthzSnapshot) []string {
	if snap.Len() == 0 {
		return nil
	}
	known := KnownPermissions()
	out := make([]string, 0, len(known))
	for _, raw := range known {
		perm := Permission(raw)
		granted := false
		snap.forEachBinding(func(b authzBinding) bool {
			if bindingGrantsPermission(b.scopeType, b.role, perm) {
				granted = true
				return false
			}
			return true
		})
		if granted {
			out = append(out, raw)
		}
	}
	return out
}

func validateDynamicPermissionName(raw string) (Permission, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 128 || !dynamicPermRegexp.MatchString(trimmed) {
		return "", fmt.Errorf("%w: invalid permission %q (must match namespace:action)", ErrInvalidInput, raw)
	}
	return Permission(trimmed), nil
}

func isDynamicPermission(p Permission) bool {
	dynamicPermMu.RLock()
	_, ok := dynamicPerms[p]
	dynamicPermMu.RUnlock()
	return ok
}

func dynamicPermAllowsRole(p Permission, role Role) bool {
	dynamicPermMu.RLock()
	roles, ok := dynamicPerms[p]
	if !ok || len(roles) == 0 {
		dynamicPermMu.RUnlock()
		return false
	}
	_, allowed := roles[role]
	dynamicPermMu.RUnlock()
	return allowed
}
