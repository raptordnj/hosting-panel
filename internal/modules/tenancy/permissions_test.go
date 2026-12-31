package tenancy_test

import (
	"slices"
	"sync"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
)

func TestDynamicPermissionRegistrationAndRBAC(t *testing.T) {
	const (
		adminOnlyPerm = "addon:dns-test:zones:write"
		viewerPerm    = "addon:dns-test:zones:read"
	)
	t.Cleanup(func() {
		tenancy.UnregisterPermissions(adminOnlyPerm, viewerPerm)
	})

	authz := tenancy.NewAuthorizer(tenancy.NewMemoryRepository(), nil)
	adminSnap := tenancy.NewAuthzSnapshot("u-admin", []tenancy.RoleBinding{
		{ID: "b1", UserID: "u-admin", ScopeType: tenancy.ScopeGlobal, Role: tenancy.RoleGlobalAdmin},
	})
	viewerSnap := tenancy.NewAuthzSnapshot("u-viewer", []tenancy.RoleBinding{
		{ID: "b2", UserID: "u-viewer", ScopeType: tenancy.ScopeZoneCascade, ZoneID: strPtr("z1"), Role: tenancy.RoleViewer},
	})

	// Fail closed prior to registration.
	if tenancy.IsKnownPermission(adminOnlyPerm) {
		t.Fatalf("expected %q to be unknown before registration", adminOnlyPerm)
	}
	if authz.CanAccess(adminSnap, tenancy.Permission(adminOnlyPerm), "", nil) {
		t.Fatal("unregistered permission must fail closed even for global_admin")
	}

	// Reject malformed permissions atomically (nothing registered on error).
	if err := tenancy.RegisterPermissions("addon:dns-test:valid", "INVALID SPACE"); err == nil {
		t.Fatal("expected error for malformed permission")
	}
	if tenancy.IsKnownPermission("addon:dns-test:valid") {
		t.Fatal("failed batch must not partially register permissions")
	}

	// Register admin-only dynamic permission.
	if err := tenancy.RegisterPermissions(adminOnlyPerm); err != nil {
		t.Fatalf("RegisterPermissions: %v", err)
	}
	if !tenancy.IsKnownPermission(adminOnlyPerm) {
		t.Fatalf("expected %q to be known after registration", adminOnlyPerm)
	}
	if !slices.Contains(tenancy.KnownPermissions(), adminOnlyPerm) {
		t.Fatalf("KnownPermissions missing %q", adminOnlyPerm)
	}
	if !authz.CanAccess(adminSnap, tenancy.Permission(adminOnlyPerm), "", nil) {
		t.Fatal("global_admin must be granted registered dynamic permission")
	}
	if authz.CanAccess(viewerSnap, tenancy.Permission(adminOnlyPerm), "z1", nil) {
		t.Fatal("viewer must NOT be granted admin-only dynamic permission")
	}

	// Register dynamic permission explicitly allowing viewer within scope.
	if err := tenancy.RegisterPermissionWithRoles(viewerPerm, tenancy.RoleViewer); err != nil {
		t.Fatalf("RegisterPermissionWithRoles: %v", err)
	}
	if !authz.CanAccess(viewerSnap, tenancy.Permission(viewerPerm), "z1", nil) {
		t.Fatal("viewer in z1 must be granted viewer-scoped dynamic permission")
	}
	if authz.CanAccess(viewerSnap, tenancy.Permission(viewerPerm), "z2", nil) {
		t.Fatal("viewer in z1 must be denied viewer-scoped dynamic permission on z2")
	}

	// Built-in permissions cannot be overridden or unregistered.
	if err := tenancy.RegisterPermissionWithRoles(string(tenancy.PermZonesManage), tenancy.RoleViewer); err == nil {
		t.Fatal("expected error overriding built-in permission")
	}
	tenancy.UnregisterPermissions(string(tenancy.PermAppsRead))
	if !tenancy.PermAppsRead.IsValid() {
		t.Fatal("built-in permission must never be unregistered")
	}

	// EffectivePermissions reflects global_admin + scoped viewer grants.
	adminPerms := tenancy.EffectivePermissions(adminSnap)
	if !slices.Contains(adminPerms, adminOnlyPerm) || !slices.Contains(adminPerms, string(tenancy.PermAddonsManage)) {
		t.Fatalf("EffectivePermissions(admin) missing expected perms: %v", adminPerms)
	}
	viewerPerms := tenancy.EffectivePermissions(viewerSnap)
	if !slices.Contains(viewerPerms, viewerPerm) || slices.Contains(viewerPerms, adminOnlyPerm) {
		t.Fatalf("EffectivePermissions(viewer) unexpected: %v", viewerPerms)
	}

	// Unregister removes dynamic permissions cleanly.
	tenancy.UnregisterPermissions(adminOnlyPerm, viewerPerm)
	if tenancy.IsKnownPermission(adminOnlyPerm) || tenancy.IsKnownPermission(viewerPerm) {
		t.Fatal("expected dynamic permissions to be removed after UnregisterPermissions")
	}
}

func TestDynamicPermissionRegistrationConcurrentRace(t *testing.T) {
	perms := []string{
		"addon:race-a:read",
		"addon:race-b:write",
		"addon:race-c:admin",
	}
	t.Cleanup(func() {
		tenancy.UnregisterPermissions(perms...)
	})

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			p := perms[idx%len(perms)]
			_ = tenancy.RegisterPermissions(p)
			_ = tenancy.KnownPermissions()
			_ = tenancy.IsKnownPermission(p)
			_ = tenancy.Permission(p).IsValid()
		}(i)
	}
	wg.Wait()
}
