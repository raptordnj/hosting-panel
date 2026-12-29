package tenancy_test

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
)

func strPtr(s string) *string {
	v := s
	return &v
}

var allPermissions = []tenancy.Permission{
	tenancy.PermAppsRead,
	tenancy.PermAppsWrite,
	tenancy.PermAppsDeploy,
	tenancy.PermAppsLifecycle,
	tenancy.PermSecretsRead,
	tenancy.PermSecretsWrite,
	tenancy.PermLogsRead,
	tenancy.PermSubzonesManage,
	tenancy.PermMembersManage,
	tenancy.PermNodesManage,
	tenancy.PermRuntimesManage,
	tenancy.PermZonesManage,
}

func permSet(perms ...tenancy.Permission) map[tenancy.Permission]bool {
	m := make(map[tenancy.Permission]bool, len(perms))
	for _, p := range perms {
		m[p] = true
	}
	return m
}

func TestFourScopeRBACTruthTable(t *testing.T) {
	t.Parallel()

	allPerms := permSet(allPermissions...)
	readOnlyPerms := permSet(tenancy.PermAppsRead, tenancy.PermLogsRead)
	operatorPerms := permSet(
		tenancy.PermAppsRead,
		tenancy.PermAppsWrite,
		tenancy.PermAppsDeploy,
		tenancy.PermAppsLifecycle,
		tenancy.PermSecretsRead,
		tenancy.PermSecretsWrite,
		tenancy.PermLogsRead,
	)
	scopedOwnerPerms := permSet(
		tenancy.PermAppsRead,
		tenancy.PermAppsWrite,
		tenancy.PermAppsDeploy,
		tenancy.PermAppsLifecycle,
		tenancy.PermSecretsRead,
		tenancy.PermSecretsWrite,
		tenancy.PermLogsRead,
		tenancy.PermMembersManage,
	)
	cascadeOwnerPerms := permSet(
		tenancy.PermAppsRead,
		tenancy.PermAppsWrite,
		tenancy.PermAppsDeploy,
		tenancy.PermAppsLifecycle,
		tenancy.PermSecretsRead,
		tenancy.PermSecretsWrite,
		tenancy.PermLogsRead,
		tenancy.PermSubzonesManage,
		tenancy.PermMembersManage,
	)
	noPerms := permSet()

	type target struct {
		name      string
		zoneID    string
		subzoneID *string
	}
	targets := []target{
		{name: "global_empty", zoneID: "", subzoneID: nil},
		{name: "zone_Z_direct", zoneID: "zone-Z", subzoneID: nil},
		{name: "zone_Z_subzone_S1", zoneID: "zone-Z", subzoneID: strPtr("sub-S1")},
		{name: "zone_Z_subzone_S2", zoneID: "zone-Z", subzoneID: strPtr("sub-S2")},
		{name: "zone_Z2_direct", zoneID: "zone-Z2", subzoneID: nil},
		{name: "zone_Z2_subzone_S9", zoneID: "zone-Z2", subzoneID: strPtr("sub-S9")},
	}

	cases := []struct {
		name     string
		bindings []tenancy.RoleBinding
		expected map[string]map[tenancy.Permission]bool
	}{
		{
			name: "global_admin",
			bindings: []tenancy.RoleBinding{
				{ID: "b1", UserID: "u1", ScopeType: tenancy.ScopeGlobal, Role: tenancy.RoleGlobalAdmin},
			},
			expected: map[string]map[tenancy.Permission]bool{
				"global_empty":       allPerms,
				"zone_Z_direct":      allPerms,
				"zone_Z_subzone_S1":  allPerms,
				"zone_Z_subzone_S2":  allPerms,
				"zone_Z2_direct":     allPerms,
				"zone_Z2_subzone_S9": allPerms,
			},
		},
		{
			name: "global_auditor_read_only",
			bindings: []tenancy.RoleBinding{
				{ID: "b1", UserID: "u1", ScopeType: tenancy.ScopeGlobal, Role: tenancy.RoleGlobalAuditor},
			},
			expected: map[string]map[tenancy.Permission]bool{
				"global_empty":       readOnlyPerms,
				"zone_Z_direct":      readOnlyPerms,
				"zone_Z_subzone_S1":  readOnlyPerms,
				"zone_Z_subzone_S2":  readOnlyPerms,
				"zone_Z2_direct":     readOnlyPerms,
				"zone_Z2_subzone_S9": readOnlyPerms,
			},
		},
		{
			name: "zone_cascade_Z_owner",
			bindings: []tenancy.RoleBinding{
				{ID: "b1", UserID: "u1", ScopeType: tenancy.ScopeZoneCascade, ZoneID: strPtr("zone-Z"), Role: tenancy.RoleOwner},
			},
			expected: map[string]map[tenancy.Permission]bool{
				"global_empty":       noPerms,
				"zone_Z_direct":      cascadeOwnerPerms,
				"zone_Z_subzone_S1":  cascadeOwnerPerms,
				"zone_Z_subzone_S2":  cascadeOwnerPerms,
				"zone_Z2_direct":     noPerms,
				"zone_Z2_subzone_S9": noPerms,
			},
		},
		{
			name: "zone_cascade_Z_operator",
			bindings: []tenancy.RoleBinding{
				{ID: "b1", UserID: "u1", ScopeType: tenancy.ScopeZoneCascade, ZoneID: strPtr("zone-Z"), Role: tenancy.RoleOperator},
			},
			expected: map[string]map[tenancy.Permission]bool{
				"global_empty":       noPerms,
				"zone_Z_direct":      operatorPerms,
				"zone_Z_subzone_S1":  operatorPerms,
				"zone_Z_subzone_S2":  operatorPerms,
				"zone_Z2_direct":     noPerms,
				"zone_Z2_subzone_S9": noPerms,
			},
		},
		{
			name: "zone_cascade_Z_viewer",
			bindings: []tenancy.RoleBinding{
				{ID: "b1", UserID: "u1", ScopeType: tenancy.ScopeZoneCascade, ZoneID: strPtr("zone-Z"), Role: tenancy.RoleViewer},
			},
			expected: map[string]map[tenancy.Permission]bool{
				"global_empty":       noPerms,
				"zone_Z_direct":      readOnlyPerms,
				"zone_Z_subzone_S1":  readOnlyPerms,
				"zone_Z_subzone_S2":  readOnlyPerms,
				"zone_Z2_direct":     noPerms,
				"zone_Z2_subzone_S9": noPerms,
			},
		},
		{
			name: "zone_only_Z_owner_strictly_denies_subzones",
			bindings: []tenancy.RoleBinding{
				{ID: "b1", UserID: "u1", ScopeType: tenancy.ScopeZoneOnly, ZoneID: strPtr("zone-Z"), Role: tenancy.RoleOwner},
			},
			expected: map[string]map[tenancy.Permission]bool{
				"global_empty":       noPerms,
				"zone_Z_direct":      scopedOwnerPerms,
				"zone_Z_subzone_S1":  noPerms,
				"zone_Z_subzone_S2":  noPerms,
				"zone_Z2_direct":     noPerms,
				"zone_Z2_subzone_S9": noPerms,
			},
		},
		{
			name: "zone_only_Z_operator_strictly_denies_subzones",
			bindings: []tenancy.RoleBinding{
				{ID: "b1", UserID: "u1", ScopeType: tenancy.ScopeZoneOnly, ZoneID: strPtr("zone-Z"), Role: tenancy.RoleOperator},
			},
			expected: map[string]map[tenancy.Permission]bool{
				"global_empty":       noPerms,
				"zone_Z_direct":      operatorPerms,
				"zone_Z_subzone_S1":  noPerms,
				"zone_Z_subzone_S2":  noPerms,
				"zone_Z2_direct":     noPerms,
				"zone_Z2_subzone_S9": noPerms,
			},
		},
		{
			name: "zone_only_Z_viewer_strictly_denies_subzones",
			bindings: []tenancy.RoleBinding{
				{ID: "b1", UserID: "u1", ScopeType: tenancy.ScopeZoneOnly, ZoneID: strPtr("zone-Z"), Role: tenancy.RoleViewer},
			},
			expected: map[string]map[tenancy.Permission]bool{
				"global_empty":       noPerms,
				"zone_Z_direct":      readOnlyPerms,
				"zone_Z_subzone_S1":  noPerms,
				"zone_Z_subzone_S2":  noPerms,
				"zone_Z2_direct":     noPerms,
				"zone_Z2_subzone_S9": noPerms,
			},
		},
		{
			name: "subzone_only_S1_owner_strictly_denies_parent_and_siblings",
			bindings: []tenancy.RoleBinding{
				{ID: "b1", UserID: "u1", ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: strPtr("zone-Z"), SubzoneID: strPtr("sub-S1"), Role: tenancy.RoleOwner},
			},
			expected: map[string]map[tenancy.Permission]bool{
				"global_empty":       noPerms,
				"zone_Z_direct":      noPerms,
				"zone_Z_subzone_S1":  scopedOwnerPerms,
				"zone_Z_subzone_S2":  noPerms,
				"zone_Z2_direct":     noPerms,
				"zone_Z2_subzone_S9": noPerms,
			},
		},
		{
			name: "subzone_only_S1_operator_strictly_denies_parent_and_siblings",
			bindings: []tenancy.RoleBinding{
				{ID: "b1", UserID: "u1", ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: strPtr("zone-Z"), SubzoneID: strPtr("sub-S1"), Role: tenancy.RoleOperator},
			},
			expected: map[string]map[tenancy.Permission]bool{
				"global_empty":       noPerms,
				"zone_Z_direct":      noPerms,
				"zone_Z_subzone_S1":  operatorPerms,
				"zone_Z_subzone_S2":  noPerms,
				"zone_Z2_direct":     noPerms,
				"zone_Z2_subzone_S9": noPerms,
			},
		},
		{
			name: "subzone_only_S1_viewer_strictly_denies_parent_and_siblings",
			bindings: []tenancy.RoleBinding{
				{ID: "b1", UserID: "u1", ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: strPtr("zone-Z"), SubzoneID: strPtr("sub-S1"), Role: tenancy.RoleViewer},
			},
			expected: map[string]map[tenancy.Permission]bool{
				"global_empty":       noPerms,
				"zone_Z_direct":      noPerms,
				"zone_Z_subzone_S1":  readOnlyPerms,
				"zone_Z_subzone_S2":  noPerms,
				"zone_Z2_direct":     noPerms,
				"zone_Z2_subzone_S9": noPerms,
			},
		},
		{
			name: "composable_zone_only_Z_plus_subzone_only_S1_denies_S2",
			bindings: []tenancy.RoleBinding{
				{ID: "b1", UserID: "u1", ScopeType: tenancy.ScopeZoneOnly, ZoneID: strPtr("zone-Z"), Role: tenancy.RoleViewer},
				{ID: "b2", UserID: "u1", ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: strPtr("zone-Z"), SubzoneID: strPtr("sub-S1"), Role: tenancy.RoleOwner},
			},
			expected: map[string]map[tenancy.Permission]bool{
				"global_empty":       noPerms,
				"zone_Z_direct":      readOnlyPerms,    // no role bleed from S1 owner!
				"zone_Z_subzone_S1":  scopedOwnerPerms, // S1 owner only!
				"zone_Z_subzone_S2":  noPerms,          // strictly denied!
				"zone_Z2_direct":     noPerms,
				"zone_Z2_subzone_S9": noPerms,
			},
		},
		{
			name: "composable_two_subzones_denies_parent_zone_Z",
			bindings: []tenancy.RoleBinding{
				{ID: "b1", UserID: "u1", ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: strPtr("zone-Z"), SubzoneID: strPtr("sub-S1"), Role: tenancy.RoleOperator},
				{ID: "b2", UserID: "u1", ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: strPtr("zone-Z"), SubzoneID: strPtr("sub-S2"), Role: tenancy.RoleViewer},
			},
			expected: map[string]map[tenancy.Permission]bool{
				"global_empty":       noPerms,
				"zone_Z_direct":      noPerms,
				"zone_Z_subzone_S1":  operatorPerms,
				"zone_Z_subzone_S2":  readOnlyPerms,
				"zone_Z2_direct":     noPerms,
				"zone_Z2_subzone_S9": noPerms,
			},
		},
	}

	repo := tenancy.NewMemoryRepository()
	authz := tenancy.NewAuthorizer(repo, nil)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			snap := tenancy.NewAuthzSnapshot("u1", tc.bindings)
			for _, tgt := range targets {
				wantSet := tc.expected[tgt.name]
				for _, perm := range allPermissions {
					got := authz.CanAccess(snap, perm, tgt.zoneID, tgt.subzoneID)
					want := wantSet[perm]
					if got != want {
						t.Errorf("CanAccess(%s, target=%s, perm=%s) = %v, want %v",
							tc.name, tgt.name, perm, got, want)
					}
				}
			}
		})
	}
}

func TestAuthorizerFailClosedEdgeCases(t *testing.T) {
	t.Parallel()

	authz := tenancy.NewAuthorizer(tenancy.NewMemoryRepository(), nil)

	// Empty snapshot denies everything.
	empty := tenancy.NewAuthzSnapshot("u-empty", nil)
	if authz.CanAccess(empty, tenancy.PermAppsRead, "zone-Z", nil) {
		t.Fatal("empty snapshot must deny access")
	}

	// Unknown permission denied even for global_admin.
	admin := tenancy.NewAuthzSnapshot("u-admin", []tenancy.RoleBinding{
		{ID: "b1", UserID: "u-admin", ScopeType: tenancy.ScopeGlobal, Role: tenancy.RoleGlobalAdmin},
	})
	if authz.CanAccess(admin, tenancy.Permission("unknown:perm"), "zone-Z", nil) {
		t.Fatal("unknown permission must fail closed")
	}
	if authz.CanAccess(admin, tenancy.Permission(""), "zone-Z", nil) {
		t.Fatal("empty permission must fail closed")
	}

	// Malformed empty subzoneID pointer fails closed.
	if authz.CanAccess(admin, tenancy.PermAppsRead, "zone-Z", strPtr("")) {
		t.Fatal("malformed empty subzoneID pointer must fail closed")
	}

	// Corrupted bindings (mismatched scope/role or missing required IDs) are ignored fail-closed.
	corrupted := tenancy.NewAuthzSnapshot("u-bad", []tenancy.RoleBinding{
		{ID: "c1", UserID: "u-bad", ScopeType: tenancy.ScopeZoneOnly, ZoneID: strPtr("zone-Z"), Role: tenancy.RoleGlobalAdmin},
		{ID: "c2", UserID: "u-bad", ScopeType: tenancy.ScopeGlobal, Role: tenancy.RoleOwner},
		{ID: "c3", UserID: "u-bad", ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: strPtr("zone-Z"), SubzoneID: nil, Role: tenancy.RoleOwner},
		{ID: "c4", UserID: "u-bad", ScopeType: tenancy.ScopeZoneCascade, ZoneID: nil, Role: tenancy.RoleOwner},
		{ID: "c5", UserID: "u-bad", ScopeType: tenancy.ScopeZoneOnly, ZoneID: strPtr("zone-Z"), SubzoneID: strPtr("sub-S1"), Role: tenancy.RoleOwner},
	})
	for _, perm := range allPermissions {
		if authz.CanAccess(corrupted, perm, "zone-Z", nil) {
			t.Fatalf("corrupted bindings must deny %s on zone-Z", perm)
		}
		if authz.CanAccess(corrupted, perm, "zone-Z", strPtr("sub-S1")) {
			t.Fatalf("corrupted bindings must deny %s on sub-S1", perm)
		}
	}
}

func TestSQLScopeFilter(t *testing.T) {
	t.Parallel()

	authz := tenancy.NewAuthorizer(tenancy.NewMemoryRepository(), nil)

	t.Run("global_admin_has_all_access", func(t *testing.T) {
		snap := tenancy.NewAuthzSnapshot("u1", []tenancy.RoleBinding{
			{ScopeType: tenancy.ScopeGlobal, Role: tenancy.RoleGlobalAdmin},
		})
		f := authz.SQLScopeFilter(snap)
		if !f.AllAccess {
			t.Fatal("expected AllAccess=true for global_admin")
		}
		if !f.MatchesResource("any-zone", nil) || !f.MatchesResource("any-zone", strPtr("any-sub")) {
			t.Fatal("AllAccess filter must match all resources")
		}
	})

	t.Run("global_auditor_has_all_access", func(t *testing.T) {
		snap := tenancy.NewAuthzSnapshot("u1", []tenancy.RoleBinding{
			{ScopeType: tenancy.ScopeGlobal, Role: tenancy.RoleGlobalAuditor},
		})
		f := authz.SQLScopeFilter(snap)
		if !f.AllAccess {
			t.Fatal("expected AllAccess=true for global_auditor")
		}
	})

	t.Run("composable_scopes_produce_sorted_deduplicated_ids", func(t *testing.T) {
		snap := tenancy.NewAuthzSnapshot("u1", []tenancy.RoleBinding{
			{ScopeType: tenancy.ScopeZoneCascade, ZoneID: strPtr("z-b"), Role: tenancy.RoleViewer},
			{ScopeType: tenancy.ScopeZoneCascade, ZoneID: strPtr("z-a"), Role: tenancy.RoleOwner},
			{ScopeType: tenancy.ScopeZoneCascade, ZoneID: strPtr("z-a"), Role: tenancy.RoleOperator},
			{ScopeType: tenancy.ScopeZoneOnly, ZoneID: strPtr("z-only-1"), Role: tenancy.RoleOwner},
			{ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: strPtr("z-only-1"), SubzoneID: strPtr("s-2"), Role: tenancy.RoleViewer},
			{ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: strPtr("z-only-1"), SubzoneID: strPtr("s-1"), Role: tenancy.RoleOwner},
		})
		f := authz.SQLScopeFilter(snap)
		if f.AllAccess {
			t.Fatal("expected AllAccess=false for scoped bindings")
		}
		if !slices.Equal(f.ZoneCascadeIDs, []string{"z-a", "z-b"}) {
			t.Fatalf("ZoneCascadeIDs = %v, want [z-a z-b]", f.ZoneCascadeIDs)
		}
		if !slices.Equal(f.ZoneOnlyIDs, []string{"z-only-1"}) {
			t.Fatalf("ZoneOnlyIDs = %v, want [z-only-1]", f.ZoneOnlyIDs)
		}
		if !slices.Equal(f.SubzoneOnlyIDs, []string{"s-1", "s-2"}) {
			t.Fatalf("SubzoneOnlyIDs = %v, want [s-1 s-2]", f.SubzoneOnlyIDs)
		}

		if !f.MatchesResource("z-a", nil) || !f.MatchesResource("z-a", strPtr("any-sub")) {
			t.Fatal("cascade z-a must match direct and any subzone")
		}
		if !f.MatchesResource("z-only-1", nil) {
			t.Fatal("zone_only z-only-1 must match direct zone")
		}
		if !f.MatchesResource("z-only-1", strPtr("s-1")) {
			t.Fatal("subzone_only s-1 must match s-1")
		}
		if f.MatchesResource("z-only-1", strPtr("s-3")) {
			t.Fatal("z-only-1 + s-1/s-2 must NOT match s-3")
		}
		if f.MatchesResource("z-unknown", nil) {
			t.Fatal("must NOT match unknown zone")
		}
	})
}

func TestAuthzSnapshotZeroCopyImmutabilityAndJSONRoundTrip(t *testing.T) {
	t.Parallel()

	zid := "zone-Z"
	sid := "sub-S1"
	input := []tenancy.RoleBinding{
		{
			ID:        "b1",
			UserID:    "u1",
			ScopeType: tenancy.ScopeSubzoneOnly,
			ZoneID:    &zid,
			SubzoneID: &sid,
			Role:      tenancy.RoleOwner,
		},
	}

	snap := tenancy.NewAuthzSnapshot("u1", input)

	// Mutate caller's input slice and referenced strings AFTER construction.
	zid = "zone-MUTATED"
	sid = "sub-MUTATED"
	input[0].ScopeType = tenancy.ScopeGlobal
	input[0].Role = tenancy.RoleGlobalAdmin

	// Mutate copy returned by Bindings().
	gotBindings := snap.Bindings()
	if len(gotBindings) != 1 {
		t.Fatalf("len(Bindings) = %d, want 1", len(gotBindings))
	}
	*gotBindings[0].ZoneID = "zone-HACKED"
	*gotBindings[0].SubzoneID = "sub-HACKED"
	gotBindings[0].ScopeType = tenancy.ScopeGlobal
	gotBindings[0].Role = tenancy.RoleGlobalAdmin

	// Verify snapshot was completely unaffected.
	authz := tenancy.NewAuthorizer(tenancy.NewMemoryRepository(), nil)
	if snap.IsGlobalAdmin() {
		t.Fatal("mutating input or returned copy corrupted snapshot IsGlobalAdmin")
	}
	if !authz.CanAccess(snap, tenancy.PermAppsWrite, "zone-Z", strPtr("sub-S1")) {
		t.Fatal("snapshot lost original sub-S1 access after external mutations")
	}
	if authz.CanAccess(snap, tenancy.PermZonesManage, "", nil) {
		t.Fatal("external mutation escalated snapshot privileges")
	}

	// Verify JSON round-trip (for L2 Redis/Valkey serialization).
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("json.Marshal(AuthzSnapshot): %v", err)
	}
	var decoded tenancy.AuthzSnapshot
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(AuthzSnapshot): %v", err)
	}
	if decoded.UserID() != "u1" {
		t.Fatalf("decoded.UserID() = %q, want u1", decoded.UserID())
	}
	if !authz.CanAccess(decoded, tenancy.PermAppsWrite, "zone-Z", strPtr("sub-S1")) {
		t.Fatal("decoded snapshot lost sub-S1 permission")
	}
	if authz.CanAccess(decoded, tenancy.PermAppsRead, "zone-Z", nil) {
		t.Fatal("decoded snapshot erroneously granted parent zone access")
	}
}

type countingGrantRepo struct {
	*tenancy.MemoryRepository
	listByUserCalls atomic.Int64
	loadDelay       time.Duration
}

func (r *countingGrantRepo) ListRoleBindingsByUser(ctx context.Context, userID string) ([]tenancy.RoleBinding, error) {
	r.listByUserCalls.Add(1)
	if r.loadDelay > 0 {
		time.Sleep(r.loadDelay)
	}
	return r.MemoryRepository.ListRoleBindingsByUser(ctx, userID)
}

type recordingGrantCache struct {
	inner    tenancy.GrantCache
	mu       sync.Mutex
	seenKeys []string
}

func (c *recordingGrantCache) GetOrLoadGrants(ctx context.Context, key string, loader func(context.Context) (tenancy.AuthzSnapshot, bool, error)) (tenancy.AuthzSnapshot, bool, error) {
	c.mu.Lock()
	c.seenKeys = append(c.seenKeys, key)
	c.mu.Unlock()
	return c.inner.GetOrLoadGrants(ctx, key, loader)
}

func TestAuthorizerResolveSnapshotCacheKeyZeroHitNegativeAndSingleFlight(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	memRepo := tenancy.NewMemoryRepository()
	repo := &countingGrantRepo{MemoryRepository: memRepo, loadDelay: 15 * time.Millisecond}

	if err := memRepo.CreateZone(ctx, tenancy.Zone{ID: "z1", Slug: "z1", Name: "Zone 1", Status: tenancy.StatusActive}); err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err := memRepo.CreateRoleBinding(ctx, tenancy.RoleBinding{
		ID: "b1", UserID: "user-42", ScopeType: tenancy.ScopeZoneOnly, ZoneID: strPtr("z1"), Role: tenancy.RoleOwner,
	}); err != nil {
		t.Fatalf("CreateRoleBinding: %v", err)
	}

	memCache := tenancy.NewMemoryCache(5*time.Minute, 40*time.Millisecond)
	recCache := &recordingGrantCache{inner: memCache}
	authz := tenancy.NewAuthorizer(repo, recCache)

	// 1. Concurrent misses coalesce via single-flight -> exactly 1 repo load!
	const workers = 32
	var wg sync.WaitGroup
	wg.Add(workers)
	errs := make(chan error, workers)
	for range workers {
		go func() {
			defer wg.Done()
			snap, err := authz.ResolveSnapshot(ctx, "user-42")
			if err != nil {
				errs <- err
				return
			}
			if !authz.CanAccess(snap, tenancy.PermAppsWrite, "z1", nil) {
				errs <- errUnexpected("expected z1 write access")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent ResolveSnapshot failed: %v", err)
	}
	if got := repo.listByUserCalls.Load(); got != 1 {
		t.Fatalf("single-flight repo calls = %d, want 1", got)
	}

	// Verify exact required cache key format.
	wantKey := "tenancy:grants:v1:user:user-42"
	recCache.mu.Lock()
	for _, k := range recCache.seenKeys {
		if k != wantKey {
			recCache.mu.Unlock()
			t.Fatalf("cache key = %q, want %q", k, wantKey)
		}
	}
	recCache.mu.Unlock()

	// 2. Steady-state hit executes 0 repo calls.
	for range 10 {
		snap, err := authz.ResolveSnapshot(ctx, "user-42")
		if err != nil {
			t.Fatalf("ResolveSnapshot hit: %v", err)
		}
		if !authz.CanAccess(snap, tenancy.PermAppsRead, "z1", nil) {
			t.Fatal("cached snapshot missing z1 read")
		}
	}
	if got := repo.listByUserCalls.Load(); got != 1 {
		t.Fatalf("steady-state hit repo calls = %d, want still 1 (0 new calls)", got)
	}

	// 3. Negative caching (user with 0 bindings) caches miss with short MissTTL.
	repo.loadDelay = 0
	beforeMiss := repo.listByUserCalls.Load()
	for range 5 {
		snap, err := authz.ResolveSnapshot(ctx, "ghost-user")
		if err != nil {
			t.Fatalf("ResolveSnapshot ghost: %v", err)
		}
		if snap.UserID() != "ghost-user" || snap.Len() != 0 {
			t.Fatalf("expected empty snapshot for ghost-user, got user=%q len=%d", snap.UserID(), snap.Len())
		}
	}
	if delta := repo.listByUserCalls.Load() - beforeMiss; delta != 1 {
		t.Fatalf("negative cache miss repo calls = %d, want 1", delta)
	}

	// After MissTTL expires, negative entry reloads.
	time.Sleep(60 * time.Millisecond)
	if _, err := authz.ResolveSnapshot(ctx, "ghost-user"); err != nil {
		t.Fatalf("ResolveSnapshot after miss TTL: %v", err)
	}
	if delta := repo.listByUserCalls.Load() - beforeMiss; delta != 2 {
		t.Fatalf("repo calls after miss TTL expiry = %d, want 2", delta)
	}
}

type errUnexpected string

func (e errUnexpected) Error() string { return string(e) }
