package tenancy_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
)

type spyInvalidator struct {
	mu      sync.Mutex
	calls   int
	keys    []string
	tags    []string
	inner   tenancy.CacheInvalidator
	onEvict func(keys, tags []string)
}

func (s *spyInvalidator) Evict(ctx context.Context, keys, tags []string) error {
	s.mu.Lock()
	s.calls++
	s.keys = append(s.keys, keys...)
	s.tags = append(s.tags, tags...)
	cb := s.onEvict
	s.mu.Unlock()
	if cb != nil {
		cb(keys, tags)
	}
	if s.inner != nil {
		return s.inner.Evict(ctx, keys, tags)
	}
	return nil
}

func (s *spyInvalidator) snapshot() (int, []string, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls, slices.Clone(s.keys), slices.Clone(s.tags)
}

func (s *spyInvalidator) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = 0
	s.keys = nil
	s.tags = nil
}

type testEnv struct {
	repo        *tenancy.MemoryRepository
	cache       *tenancy.MemoryCache
	invalidator *spyInvalidator
	txRunner    *tenancy.MemoryTxRunner
	authz       tenancy.Authorizer
	svc         *tenancy.Service
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	repo := tenancy.NewMemoryRepository()
	cache := tenancy.NewMemoryCache(5*time.Minute, 30*time.Second)
	inv := &spyInvalidator{inner: cache}
	txRunner := tenancy.NewMemoryTxRunner(repo, inv)
	authz := tenancy.NewAuthorizer(repo, cache)
	svc := tenancy.NewService(repo, txRunner, authz, tenancy.WithZoneCache(cache), tenancy.WithSubzoneCache(cache))

	// Bootstrap global_admin user "admin-1"
	ctx := context.Background()
	if err := repo.CreateRoleBinding(ctx, tenancy.RoleBinding{
		ID:        "rb-admin-1",
		UserID:    "admin-1",
		ScopeType: tenancy.ScopeGlobal,
		Role:      tenancy.RoleGlobalAdmin,
	}); err != nil {
		t.Fatalf("seed global_admin: %v", err)
	}
	return &testEnv{
		repo:        repo,
		cache:       cache,
		invalidator: inv,
		txRunner:    txRunner,
		authz:       authz,
		svc:         svc,
	}
}

func TestHardQuotaReservationRejectsSubzoneExceedingParentZone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newTestEnv(t)

	zone, err := env.svc.CreateZone(ctx, "admin-1", tenancy.CreateZoneRequest{
		Slug: "acme",
		Name: "Acme Corp",
		Quota: tenancy.Quota{
			MaxApps:       10,
			CPUMillicores: 4000,
			MemoryMB:      1024,
			DiskGB:        100,
		},
	})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}

	// Reserve 700 MB for S1 -> succeeds.
	s1, err := env.svc.CreateSubzone(ctx, "admin-1", zone.ID, tenancy.CreateSubzoneRequest{
		Slug:  "s1",
		Name:  "Subzone 1",
		Quota: tenancy.Quota{MaxApps: 4, CPUMillicores: 2000, MemoryMB: 700, DiskGB: 50},
	})
	if err != nil {
		t.Fatalf("CreateSubzone S1: %v", err)
	}

	// Attempt 400 MB for S2 (700 + 400 = 1100 > 1024) -> ErrQuotaExceeded.
	env.invalidator.reset()
	if _, err := env.svc.CreateSubzone(ctx, "admin-1", zone.ID, tenancy.CreateSubzoneRequest{
		Slug:  "s2-fail",
		Name:  "Subzone 2 Fail",
		Quota: tenancy.Quota{MaxApps: 2, CPUMillicores: 500, MemoryMB: 400, DiskGB: 10},
	}); !errors.Is(err, tenancy.ErrQuotaExceeded) {
		t.Fatalf("CreateSubzone S2(400MB) err = %v, want ErrQuotaExceeded", err)
	}
	if calls, _, _ := env.invalidator.snapshot(); calls != 0 {
		t.Fatalf("failed quota reservation must NOT evict cache; got %d evict calls", calls)
	}

	// Exact remaining 324 MB for S2 (700 + 324 = 1024 <= 1024) -> succeeds!
	s2, err := env.svc.CreateSubzone(ctx, "admin-1", zone.ID, tenancy.CreateSubzoneRequest{
		Slug:  "s2",
		Name:  "Subzone 2",
		Quota: tenancy.Quota{MaxApps: 6, CPUMillicores: 2000, MemoryMB: 324, DiskGB: 50},
	})
	if err != nil {
		t.Fatalf("CreateSubzone S2(324MB): %v", err)
	}

	// Updating S1 upward by 1 MB breaches zone limit -> ErrQuotaExceeded.
	if _, err := env.svc.UpdateSubzone(ctx, "admin-1", zone.ID, s1.ID, tenancy.UpdateSubzoneRequest{
		Slug:  s1.Slug,
		Name:  s1.Name,
		Quota: tenancy.Quota{MaxApps: 4, CPUMillicores: 2000, MemoryMB: 701, DiskGB: 50},
	}); !errors.Is(err, tenancy.ErrQuotaExceeded) {
		t.Fatalf("UpdateSubzone S1(701MB) err = %v, want ErrQuotaExceeded", err)
	}

	// Shrinking Zone quota below reserved sum -> ErrQuotaExceeded.
	if _, err := env.svc.UpdateZone(ctx, "admin-1", zone.ID, tenancy.UpdateZoneRequest{
		Slug:  zone.Slug,
		Name:  zone.Name,
		Quota: tenancy.Quota{MaxApps: 10, CPUMillicores: 4000, MemoryMB: 1000, DiskGB: 100},
	}); !errors.Is(err, tenancy.ErrQuotaExceeded) {
		t.Fatalf("UpdateZone shrink err = %v, want ErrQuotaExceeded", err)
	}

	// Deleting S2 frees 324 MB; direct zone allocation of 300 MB now succeeds, 25 MB more fails.
	if err := env.svc.DeleteSubzone(ctx, "admin-1", zone.ID, s2.ID); err != nil {
		t.Fatalf("DeleteSubzone S2: %v", err)
	}
	if err := env.svc.ReserveDirectZoneAllocation(ctx, zone.ID, tenancy.Quota{MaxApps: 2, CPUMillicores: 1000, MemoryMB: 300, DiskGB: 20}); err != nil {
		t.Fatalf("ReserveDirectZoneAllocation(300MB): %v", err)
	}
	if err := env.svc.ReserveDirectZoneAllocation(ctx, zone.ID, tenancy.Quota{MemoryMB: 25}); !errors.Is(err, tenancy.ErrQuotaExceeded) {
		t.Fatalf("ReserveDirectZoneAllocation(+25MB) err = %v, want ErrQuotaExceeded", err)
	}
	// Creating a subzone requesting 25 MB fails because 700 (S1) + 300 (direct) + 25 = 1025 > 1024!
	if _, err := env.svc.CreateSubzone(ctx, "admin-1", zone.ID, tenancy.CreateSubzoneRequest{
		Slug:  "s3-fail",
		Name:  "Subzone 3 Fail",
		Quota: tenancy.Quota{MemoryMB: 25},
	}); !errors.Is(err, tenancy.ErrQuotaExceeded) {
		t.Fatalf("CreateSubzone with direct usage err = %v, want ErrQuotaExceeded", err)
	}
	// Exact 24 MB succeeds (700 + 300 + 24 = 1024).
	if _, err := env.svc.CreateSubzone(ctx, "admin-1", zone.ID, tenancy.CreateSubzoneRequest{
		Slug:  "s3-ok",
		Name:  "Subzone 3 OK",
		Quota: tenancy.Quota{MemoryMB: 24},
	}); err != nil {
		t.Fatalf("CreateSubzone(24MB): %v", err)
	}

	// Releasing direct allocation restores headroom.
	if err := env.svc.ReleaseDirectZoneAllocation(ctx, zone.ID, tenancy.Quota{MemoryMB: 200}); err != nil {
		t.Fatalf("ReleaseDirectZoneAllocation: %v", err)
	}
	if _, err := env.svc.CreateSubzone(ctx, "admin-1", zone.ID, tenancy.CreateSubzoneRequest{
		Slug:  "s4-ok",
		Name:  "Subzone 4 OK",
		Quota: tenancy.Quota{MemoryMB: 200},
	}); err != nil {
		t.Fatalf("CreateSubzone(200MB after release): %v", err)
	}
}

func TestHardQuotaReservationConcurrentRaceSafety(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newTestEnv(t)

	zone, err := env.svc.CreateZone(ctx, "admin-1", tenancy.CreateZoneRequest{
		Slug:  "race-zone",
		Name:  "Race Zone",
		Quota: tenancy.Quota{MaxApps: 100, CPUMillicores: 10000, MemoryMB: 1000, DiskGB: 100},
	})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}

	// Launch 20 goroutines each trying to reserve 250 MB; at most 4 can succeed (4*250 = 1000).
	const attempts = 20
	var succeeded atomic.Int32
	var quotaErrors atomic.Int32
	var wg sync.WaitGroup
	wg.Add(attempts)
	for i := range attempts {
		go func(idx int) {
			defer wg.Done()
			slug := "sz-" + string(rune('a'+idx))
			_, err := env.svc.CreateSubzone(ctx, "admin-1", zone.ID, tenancy.CreateSubzoneRequest{
				Slug:  slug,
				Name:  "Subzone " + slug,
				Quota: tenancy.Quota{MemoryMB: 250},
			})
			switch {
			case err == nil:
				succeeded.Add(1)
			case errors.Is(err, tenancy.ErrQuotaExceeded):
				quotaErrors.Add(1)
			default:
				t.Errorf("unexpected error for %s: %v", slug, err)
			}
		}(i)
	}
	wg.Wait()

	if succeeded.Load() != 4 {
		t.Fatalf("concurrent subzone creations succeeded = %d, want exactly 4", succeeded.Load())
	}
	if quotaErrors.Load() != attempts-4 {
		t.Fatalf("concurrent quota errors = %d, want %d", quotaErrors.Load(), attempts-4)
	}
}

func TestSubzoneDomainSubsetAndVerifyDomainAllowed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newTestEnv(t)

	// Zone restricting to acme.com
	zoneAcme, err := env.svc.CreateZone(ctx, "admin-1", tenancy.CreateZoneRequest{
		Slug:           "acme",
		Name:           "Acme",
		AllowedDomains: []string{"acme.com"},
		Quota:          tenancy.Quota{MemoryMB: 2048},
	})
	if err != nil {
		t.Fatalf("CreateZone acme: %v", err)
	}

	// Valid strict subdomain subzone.
	szApp, err := env.svc.CreateSubzone(ctx, "admin-1", zoneAcme.ID, tenancy.CreateSubzoneRequest{
		Slug:           "app-team",
		Name:           "App Team",
		AllowedDomains: []string{"app.acme.com"},
		Quota:          tenancy.Quota{MemoryMB: 512},
	})
	if err != nil {
		t.Fatalf("CreateSubzone app.acme.com: %v", err)
	}

	// Wildcard subset of acme.com is allowed.
	if _, err := env.svc.CreateSubzone(ctx, "admin-1", zoneAcme.ID, tenancy.CreateSubzoneRequest{
		Slug:           "wildcard-team",
		Name:           "Wildcard Team",
		AllowedDomains: []string{"*.acme.com"},
		Quota:          tenancy.Quota{MemoryMB: 256},
	}); err != nil {
		t.Fatalf("CreateSubzone *.acme.com: %v", err)
	}

	// Out-of-scope domains rejected.
	for _, bad := range []string{"evil.org", "evilacme.com", "*.evil.org", "acme.org"} {
		if _, err := env.svc.CreateSubzone(ctx, "admin-1", zoneAcme.ID, tenancy.CreateSubzoneRequest{
			Slug:           "bad-sub",
			Name:           "Bad",
			AllowedDomains: []string{bad},
			Quota:          tenancy.Quota{MemoryMB: 128},
		}); !errors.Is(err, tenancy.ErrDomainOutOfScope) {
			t.Fatalf("CreateSubzone domain=%q err = %v, want ErrDomainOutOfScope", bad, err)
		}
	}

	// Injection / malformed domains rejected with ErrInvalidInput.
	for _, malformed := range []string{"acme.com;\nreturn 200;", "../etc/passwd", "bad\x00.acme.com", "a.*.acme.com", "not a domain"} {
		if _, err := env.svc.CreateSubzone(ctx, "admin-1", zoneAcme.ID, tenancy.CreateSubzoneRequest{
			Slug:           "malformed-sub",
			Name:           "Malformed",
			AllowedDomains: []string{malformed},
			Quota:          tenancy.Quota{MemoryMB: 128},
		}); !errors.Is(err, tenancy.ErrInvalidInput) {
			t.Fatalf("CreateSubzone malformed=%q err = %v, want ErrInvalidInput", malformed, err)
		}
	}

	// Subzone with empty AllowedDomains inherits parent Zone restriction.
	szInherit, err := env.svc.CreateSubzone(ctx, "admin-1", zoneAcme.ID, tenancy.CreateSubzoneRequest{
		Slug:  "inherit-team",
		Name:  "Inherit Team",
		Quota: tenancy.Quota{MemoryMB: 128},
	})
	if err != nil {
		t.Fatalf("CreateSubzone inherit: %v", err)
	}

	// VerifyDomainAllowed matrix.
	verifyCases := []struct {
		name      string
		zoneID    string
		subzoneID *string
		fqdn      string
		wantErr   error
	}{
		{"zone_direct_apex_ok", zoneAcme.ID, nil, "acme.com", nil},
		{"zone_direct_sub_ok", zoneAcme.ID, nil, "blog.acme.com", nil},
		{"zone_direct_evil_denied", zoneAcme.ID, nil, "evil.org", tenancy.ErrDomainOutOfScope},
		{"zone_direct_suffix_trap_denied", zoneAcme.ID, nil, "notacme.com", tenancy.ErrDomainOutOfScope},
		{"subzone_exact_ok", zoneAcme.ID, &szApp.ID, "app.acme.com", nil},
		{"subzone_deep_sub_ok", zoneAcme.ID, &szApp.ID, "api.app.acme.com", nil},
		{"subzone_parent_sibling_denied", zoneAcme.ID, &szApp.ID, "other.acme.com", tenancy.ErrDomainOutOfScope},
		{"subzone_parent_apex_denied", zoneAcme.ID, &szApp.ID, "acme.com", tenancy.ErrDomainOutOfScope},
		{"subzone_inherit_parent_ok", zoneAcme.ID, &szInherit.ID, "docs.acme.com", nil},
		{"subzone_inherit_parent_denied", zoneAcme.ID, &szInherit.ID, "evil.org", tenancy.ErrDomainOutOfScope},
		{"wildcard_fqdn_rejected", zoneAcme.ID, nil, "*.acme.com", tenancy.ErrInvalidInput},
		{"injection_fqdn_rejected", zoneAcme.ID, nil, "app.acme.com;drop", tenancy.ErrInvalidInput},
	}
	for _, tc := range verifyCases {
		err := env.svc.VerifyDomainAllowed(ctx, tc.zoneID, tc.subzoneID, tc.fqdn)
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("VerifyDomainAllowed(%s, fqdn=%q) = %v, want %v", tc.name, tc.fqdn, err, tc.wantErr)
		}
	}

	// Wildcard parent (*.wild.io) strictly rejects apex wild.io!
	zoneWild, err := env.svc.CreateZone(ctx, "admin-1", tenancy.CreateZoneRequest{
		Slug:           "wild",
		Name:           "Wild",
		AllowedDomains: []string{"*.wild.io"},
		Quota:          tenancy.Quota{MemoryMB: 1024},
	})
	if err != nil {
		t.Fatalf("CreateZone wild: %v", err)
	}
	if _, err := env.svc.CreateSubzone(ctx, "admin-1", zoneWild.ID, tenancy.CreateSubzoneRequest{
		Slug:           "apex-fail",
		Name:           "Apex Fail",
		AllowedDomains: []string{"wild.io"},
		Quota:          tenancy.Quota{MemoryMB: 128},
	}); !errors.Is(err, tenancy.ErrDomainOutOfScope) {
		t.Fatalf("wildcard parent must reject apex subzone domain; got %v", err)
	}
	if err := env.svc.VerifyDomainAllowed(ctx, zoneWild.ID, nil, "wild.io"); !errors.Is(err, tenancy.ErrDomainOutOfScope) {
		t.Fatalf("wildcard parent must reject apex fqdn; got %v", err)
	}
	if err := env.svc.VerifyDomainAllowed(ctx, zoneWild.ID, nil, "api.wild.io"); err != nil {
		t.Fatalf("wildcard parent should allow api.wild.io; got %v", err)
	}
}

func TestRoleBindingInvariantsPrivilegeEscalationAndScopeCRUD(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newTestEnv(t)

	z1, err := env.svc.CreateZone(ctx, "admin-1", tenancy.CreateZoneRequest{
		Slug: "z1", Name: "Zone 1", Quota: tenancy.Quota{MemoryMB: 2048},
	})
	if err != nil {
		t.Fatalf("CreateZone z1: %v", err)
	}
	s1, err := env.svc.CreateSubzone(ctx, "admin-1", z1.ID, tenancy.CreateSubzoneRequest{
		Slug: "s1", Name: "Subzone 1", Quota: tenancy.Quota{MemoryMB: 512},
	})
	if err != nil {
		t.Fatalf("CreateSubzone s1: %v", err)
	}
	s2, err := env.svc.CreateSubzone(ctx, "admin-1", z1.ID, tenancy.CreateSubzoneRequest{
		Slug: "s2", Name: "Subzone 2", Quota: tenancy.Quota{MemoryMB: 512},
	})
	if err != nil {
		t.Fatalf("CreateSubzone s2: %v", err)
	}

	// Scope invariant checks (mirrors SQL CHECK constraint).
	invalidBindings := []tenancy.CreateRoleBindingRequest{
		{UserID: "u1", ScopeType: tenancy.ScopeGlobal, ZoneID: &z1.ID, Role: tenancy.RoleGlobalAdmin},
		{UserID: "u1", ScopeType: tenancy.ScopeGlobal, Role: tenancy.RoleOwner},
		{UserID: "u1", ScopeType: tenancy.ScopeZoneCascade, ZoneID: nil, Role: tenancy.RoleOwner},
		{UserID: "u1", ScopeType: tenancy.ScopeZoneCascade, ZoneID: &z1.ID, SubzoneID: &s1.ID, Role: tenancy.RoleOwner},
		{UserID: "u1", ScopeType: tenancy.ScopeZoneCascade, ZoneID: &z1.ID, Role: tenancy.RoleGlobalAdmin},
		{UserID: "u1", ScopeType: tenancy.ScopeZoneOnly, ZoneID: &z1.ID, SubzoneID: &s1.ID, Role: tenancy.RoleOperator},
		{UserID: "u1", ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: &z1.ID, SubzoneID: nil, Role: tenancy.RoleViewer},
		{UserID: "", ScopeType: tenancy.ScopeZoneOnly, ZoneID: &z1.ID, Role: tenancy.RoleViewer},
	}
	for i, req := range invalidBindings {
		if _, err := env.svc.CreateRoleBinding(ctx, "admin-1", req); !errors.Is(err, tenancy.ErrInvalidInput) {
			t.Errorf("invalidBinding[%d] err = %v, want ErrInvalidInput", i, err)
		}
	}

	// Grant zone_cascade owner, zone_only owner, and subzone_only owner.
	if _, err := env.svc.CreateRoleBinding(ctx, "admin-1", tenancy.CreateRoleBindingRequest{
		UserID: "cascade-owner", ScopeType: tenancy.ScopeZoneCascade, ZoneID: &z1.ID, Role: tenancy.RoleOwner,
	}); err != nil {
		t.Fatalf("grant cascade-owner: %v", err)
	}
	if _, err := env.svc.CreateRoleBinding(ctx, "admin-1", tenancy.CreateRoleBindingRequest{
		UserID: "zone-only-owner", ScopeType: tenancy.ScopeZoneOnly, ZoneID: &z1.ID, Role: tenancy.RoleOwner,
	}); err != nil {
		t.Fatalf("grant zone-only-owner: %v", err)
	}
	if _, err := env.svc.CreateRoleBinding(ctx, "admin-1", tenancy.CreateRoleBindingRequest{
		UserID: "s1-owner", ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: &z1.ID, SubzoneID: &s1.ID, Role: tenancy.RoleOwner,
	}); err != nil {
		t.Fatalf("grant s1-owner: %v", err)
	}

	// zone_cascade owner CANNOT create/delete Zones, CAN create Subzones and manage members in z1 & s1.
	if _, err := env.svc.CreateZone(ctx, "cascade-owner", tenancy.CreateZoneRequest{Slug: "z2", Name: "Z2"}); !errors.Is(err, tenancy.ErrForbidden) {
		t.Fatalf("cascade-owner CreateZone err = %v, want ErrForbidden", err)
	}
	if _, err := env.svc.CreateSubzone(ctx, "cascade-owner", z1.ID, tenancy.CreateSubzoneRequest{
		Slug: "s3", Name: "S3", Quota: tenancy.Quota{MemoryMB: 256},
	}); err != nil {
		t.Fatalf("cascade-owner CreateSubzone: %v", err)
	}

	// zone_only owner CANNOT create subzones, CANNOT see s1 (404), and CANNOT escalate to zone_cascade or subzone_only!
	if _, err := env.svc.CreateSubzone(ctx, "zone-only-owner", z1.ID, tenancy.CreateSubzoneRequest{
		Slug: "s4", Name: "S4", Quota: tenancy.Quota{MemoryMB: 128},
	}); !errors.Is(err, tenancy.ErrForbidden) {
		t.Fatalf("zone-only-owner CreateSubzone err = %v, want ErrForbidden", err)
	}
	if _, err := env.svc.GetSubzone(ctx, "zone-only-owner", z1.ID, s1.ID); !errors.Is(err, tenancy.ErrNotFound) {
		t.Fatalf("zone-only-owner GetSubzone(s1) err = %v, want ErrNotFound", err)
	}
	if _, err := env.svc.CreateRoleBinding(ctx, "zone-only-owner", tenancy.CreateRoleBindingRequest{
		UserID: "friend", ScopeType: tenancy.ScopeZoneCascade, ZoneID: &z1.ID, Role: tenancy.RoleViewer,
	}); !errors.Is(err, tenancy.ErrForbidden) {
		t.Fatalf("zone-only-owner escalation to zone_cascade err = %v, want ErrForbidden", err)
	}
	if _, err := env.svc.CreateRoleBinding(ctx, "zone-only-owner", tenancy.CreateRoleBindingRequest{
		UserID: "friend", ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: &z1.ID, SubzoneID: &s1.ID, Role: tenancy.RoleViewer,
	}); !errors.Is(err, tenancy.ErrForbidden) {
		t.Fatalf("zone-only-owner escalation to subzone_only err = %v, want ErrForbidden", err)
	}
	// zone_only owner CAN grant zone_only in z1!
	if _, err := env.svc.CreateRoleBinding(ctx, "zone-only-owner", tenancy.CreateRoleBindingRequest{
		UserID: "friend", ScopeType: tenancy.ScopeZoneOnly, ZoneID: &z1.ID, Role: tenancy.RoleViewer,
	}); err != nil {
		t.Fatalf("zone-only-owner grant zone_only: %v", err)
	}

	// s1-owner CANNOT see parent zone z1 (404), CANNOT see sibling s2 (404), CANNOT escalate to s2 or zone_only!
	if _, err := env.svc.GetZone(ctx, "s1-owner", z1.ID); !errors.Is(err, tenancy.ErrNotFound) {
		t.Fatalf("s1-owner GetZone err = %v, want ErrNotFound", err)
	}
	if _, err := env.svc.GetSubzone(ctx, "s1-owner", z1.ID, s2.ID); !errors.Is(err, tenancy.ErrNotFound) {
		t.Fatalf("s1-owner GetSubzone(s2) err = %v, want ErrNotFound", err)
	}
	if _, err := env.svc.CreateRoleBinding(ctx, "s1-owner", tenancy.CreateRoleBindingRequest{
		UserID: "friend", ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: &z1.ID, SubzoneID: &s2.ID, Role: tenancy.RoleViewer,
	}); !errors.Is(err, tenancy.ErrForbidden) {
		t.Fatalf("s1-owner escalation to s2 err = %v, want ErrForbidden", err)
	}
	// s1-owner CAN grant subzone_only on s1!
	if _, err := env.svc.CreateRoleBinding(ctx, "s1-owner", tenancy.CreateRoleBindingRequest{
		UserID: "s1-member", ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: &z1.ID, SubzoneID: &s1.ID, Role: tenancy.RoleOperator,
	}); err != nil {
		t.Fatalf("s1-owner grant subzone_only on s1: %v", err)
	}
}

func TestRoleBindingCommitEvictsCacheAndRollbackDoesNot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	memRepo := tenancy.NewMemoryRepository()
	repo := &countingGrantRepo{MemoryRepository: memRepo}
	cache := tenancy.NewMemoryCache(5*time.Minute, 30*time.Second)
	inv := &spyInvalidator{inner: cache}
	txRunner := tenancy.NewMemoryTxRunner(memRepo, inv)
	authz := tenancy.NewAuthorizer(repo, cache)
	svc := tenancy.NewService(repo, txRunner, authz, tenancy.WithZoneCache(cache), tenancy.WithSubzoneCache(cache))

	if err := memRepo.CreateRoleBinding(ctx, tenancy.RoleBinding{
		ID: "rb-admin", UserID: "admin-1", ScopeType: tenancy.ScopeGlobal, Role: tenancy.RoleGlobalAdmin,
	}); err != nil {
		t.Fatalf("seed admin: %v", err)
	}

	z1, err := svc.CreateZone(ctx, "admin-1", tenancy.CreateZoneRequest{
		Slug: "z1", Name: "Zone 1", Quota: tenancy.Quota{MemoryMB: 1024},
	})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}

	// Warm cache for bob (initially has 0 bindings -> negative cached).
	snap, err := authz.ResolveSnapshot(ctx, "bob")
	if err != nil {
		t.Fatalf("ResolveSnapshot(bob): %v", err)
	}
	if authz.CanAccess(snap, tenancy.PermAppsRead, z1.ID, nil) {
		t.Fatal("bob should not have access yet")
	}
	callsAfterWarm := repo.listByUserCalls.Load()

	// Steady-state hit makes 0 repo calls.
	if _, err := authz.ResolveSnapshot(ctx, "bob"); err != nil {
		t.Fatalf("ResolveSnapshot hit: %v", err)
	}
	if repo.listByUserCalls.Load() != callsAfterWarm {
		t.Fatal("steady-state ResolveSnapshot hit must execute 0 repo calls")
	}

	// 1. Rolled-back transaction (commit error) MUST NOT evict cache or expose uncommitted data!
	inv.reset()
	txRunner.SetNextCommitErr(errors.New("simulated commit failure"))
	if _, err := svc.CreateRoleBinding(ctx, "admin-1", tenancy.CreateRoleBindingRequest{
		UserID: "bob", ScopeType: tenancy.ScopeZoneOnly, ZoneID: &z1.ID, Role: tenancy.RoleOperator,
	}); err == nil {
		t.Fatal("expected simulated commit error")
	}
	if calls, _, _ := inv.snapshot(); calls != 0 {
		t.Fatalf("rolled-back tx must execute 0 evictions, got %d", calls)
	}
	// Cache is untouched (0 new repo calls) and bob still has no access.
	snap, err = authz.ResolveSnapshot(ctx, "bob")
	if err != nil {
		t.Fatalf("ResolveSnapshot after rollback: %v", err)
	}
	if repo.listByUserCalls.Load() != callsAfterWarm {
		t.Fatal("rolled-back tx erroneously invalidated bob's cache")
	}
	if authz.CanAccess(snap, tenancy.PermAppsRead, z1.ID, nil) {
		t.Fatal("bob must NOT gain access from rolled-back tx")
	}

	// 2. Verify NO pre-commit eviction and NO dirty reads while tx is open.
	inTxChecked := false
	errRollback := txRunner.RunInTx(ctx, func(txCtx context.Context, tx tenancy.Tx) error {
		if err := memRepo.CreateRoleBinding(txCtx, tenancy.RoleBinding{
			ID: "rb-uncommitted", UserID: "bob", ScopeType: tenancy.ScopeZoneOnly, ZoneID: &z1.ID, Role: tenancy.RoleOwner,
		}); err != nil {
			return err
		}
		tx.DeferEvict([]string{tenancy.GrantsCacheKey("bob")}, []string{tenancy.GrantsTagUser("bob")})

		// While tx is still open: 0 evictions have fired!
		if calls, _, _ := inv.snapshot(); calls != 0 {
			t.Errorf("eviction fired BEFORE commit (%d calls)", calls)
		}
		// Concurrent reader outside tx sees ZERO uncommitted bindings!
		committed, err := memRepo.ListRoleBindingsByUser(context.Background(), "bob")
		if err != nil {
			return err
		}
		if len(committed) != 0 {
			t.Errorf("concurrent reader saw %d uncommitted bindings before commit", len(committed))
		}
		inTxChecked = true
		return errors.New("intentional rollback")
	})
	if errRollback == nil || !inTxChecked {
		t.Fatalf("expected rollback test to run, err=%v checked=%v", errRollback, inTxChecked)
	}
	if calls, _, _ := inv.snapshot(); calls != 0 {
		t.Fatalf("rolled-back RunInTx must execute 0 evictions, got %d", calls)
	}

	// 3. Committed CreateRoleBinding evicts exact key `tenancy:grants:v1:user:bob` AFTER commit!
	inv.reset()
	rb, err := svc.CreateRoleBinding(ctx, "admin-1", tenancy.CreateRoleBindingRequest{
		UserID: "bob", ScopeType: tenancy.ScopeZoneOnly, ZoneID: &z1.ID, Role: tenancy.RoleOperator,
	})
	if err != nil {
		t.Fatalf("CreateRoleBinding commit: %v", err)
	}
	calls, keys, tags := inv.snapshot()
	if calls != 1 {
		t.Fatalf("post-commit evict calls = %d, want 1", calls)
	}
	if !slices.Contains(keys, "tenancy:grants:v1:user:bob") {
		t.Fatalf("evicted keys = %v, want to contain tenancy:grants:v1:user:bob", keys)
	}
	if !slices.Contains(tags, "tenancy:grants:user:bob") {
		t.Fatalf("evicted tags = %v, want to contain tenancy:grants:user:bob", tags)
	}

	// Next ResolveSnapshot reloads fresh committed grant!
	snap, err = authz.ResolveSnapshot(ctx, "bob")
	if err != nil {
		t.Fatalf("ResolveSnapshot after commit: %v", err)
	}
	if !authz.CanAccess(snap, tenancy.PermAppsDeploy, z1.ID, nil) {
		t.Fatal("bob should immediately see committed zone_only operator grant")
	}

	// 4. DeleteRoleBinding also evicts post-commit and revokes access immediately.
	inv.reset()
	if err := svc.DeleteRoleBinding(ctx, "admin-1", rb.ID); err != nil {
		t.Fatalf("DeleteRoleBinding: %v", err)
	}
	calls, keys, _ = inv.snapshot()
	if calls != 1 || !slices.Contains(keys, "tenancy:grants:v1:user:bob") {
		t.Fatalf("DeleteRoleBinding eviction calls=%d keys=%v", calls, keys)
	}
	snap, err = authz.ResolveSnapshot(ctx, "bob")
	if err != nil {
		t.Fatalf("ResolveSnapshot after delete: %v", err)
	}
	if authz.CanAccess(snap, tenancy.PermAppsRead, z1.ID, nil) {
		t.Fatal("bob access should be revoked after DeleteRoleBinding commit")
	}

	// 5. Zone and Subzone updates evict tenancy:zone:v1:{zid} and tenancy:subzone:v1:{sid}.
	inv.reset()
	sz, err := svc.CreateSubzone(ctx, "admin-1", z1.ID, tenancy.CreateSubzoneRequest{
		Slug: "sz-evict", Name: "Evict Subzone", Quota: tenancy.Quota{MemoryMB: 256},
	})
	if err != nil {
		t.Fatalf("CreateSubzone: %v", err)
	}
	calls, keys, _ = inv.snapshot()
	if calls != 1 || !slices.Contains(keys, "tenancy:subzone:v1:"+sz.ID) || !slices.Contains(keys, "tenancy:zone:v1:"+z1.ID) {
		t.Fatalf("CreateSubzone evictions calls=%d keys=%v", calls, keys)
	}
}

type countingEntityRepo struct {
	*tenancy.MemoryRepository
	getZoneCalls    atomic.Int64
	getSubzoneCalls atomic.Int64
}

func (r *countingEntityRepo) GetZone(ctx context.Context, id string) (tenancy.Zone, error) {
	r.getZoneCalls.Add(1)
	return r.MemoryRepository.GetZone(ctx, id)
}

func (r *countingEntityRepo) GetSubzone(ctx context.Context, id string) (tenancy.Subzone, error) {
	r.getSubzoneCalls.Add(1)
	return r.MemoryRepository.GetSubzone(ctx, id)
}

func TestZoneSubzoneCacheHitsCascadeEvictionAndPanicRollback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	memRepo := tenancy.NewMemoryRepository()
	repo := &countingEntityRepo{MemoryRepository: memRepo}
	cache := tenancy.NewMemoryCache(5*time.Minute, 30*time.Second)
	inv := &spyInvalidator{inner: cache}
	txRunner := tenancy.NewMemoryTxRunner(memRepo, inv)
	authz := tenancy.NewAuthorizer(repo, cache)
	svc := tenancy.NewService(repo, txRunner, authz, tenancy.WithZoneCache(cache), tenancy.WithSubzoneCache(cache))

	if err := memRepo.CreateRoleBinding(ctx, tenancy.RoleBinding{
		ID: "rb-admin", UserID: "admin-1", ScopeType: tenancy.ScopeGlobal, Role: tenancy.RoleGlobalAdmin,
	}); err != nil {
		t.Fatalf("seed admin: %v", err)
	}

	z, err := svc.CreateZone(ctx, "admin-1", tenancy.CreateZoneRequest{
		Slug: "z-cache", Name: "Zone Cache", AllowedDomains: []string{"example.com"}, Quota: tenancy.Quota{MaxApps: 10, CPUMillicores: 4000, MemoryMB: 1024, DiskGB: 100},
	})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	sz, err := svc.CreateSubzone(ctx, "admin-1", z.ID, tenancy.CreateSubzoneRequest{
		Slug: "sz-cache", Name: "Subzone Cache", AllowedDomains: []string{"app.example.com"}, Quota: tenancy.Quota{MaxApps: 2, CPUMillicores: 1000, MemoryMB: 512, DiskGB: 20},
	})
	if err != nil {
		t.Fatalf("CreateSubzone: %v", err)
	}
	if _, err := svc.CreateRoleBinding(ctx, "admin-1", tenancy.CreateRoleBindingRequest{
		UserID: "alice", ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: &z.ID, SubzoneID: &sz.ID, Role: tenancy.RoleOwner,
	}); err != nil {
		t.Fatalf("CreateRoleBinding alice: %v", err)
	}

	// Steady-state GetZone & GetSubzone hits execute 0 repo calls after warm-up.
	repo.getZoneCalls.Store(0)
	repo.getSubzoneCalls.Store(0)
	for range 5 {
		if _, err := svc.GetZone(ctx, "admin-1", z.ID); err != nil {
			t.Fatalf("GetZone: %v", err)
		}
		if _, err := svc.GetSubzone(ctx, "alice", z.ID, sz.ID); err != nil {
			t.Fatalf("GetSubzone: %v", err)
		}
	}
	if repo.getZoneCalls.Load() != 1 || repo.getSubzoneCalls.Load() != 1 {
		t.Fatalf("cache hit repo calls zone=%d subzone=%d, want 1 and 1", repo.getZoneCalls.Load(), repo.getSubzoneCalls.Load())
	}

	// Tightening Zone AllowedDomains to a domain incompatible with existing Subzone fails with ErrDomainOutOfScope.
	inv.reset()
	if _, err := svc.UpdateZone(ctx, "admin-1", z.ID, tenancy.UpdateZoneRequest{
		Slug: z.Slug, Name: z.Name, AllowedDomains: []string{"other.org"}, Quota: z.Quota,
	}); !errors.Is(err, tenancy.ErrDomainOutOfScope) {
		t.Fatalf("UpdateZone incompatible domain err = %v, want ErrDomainOutOfScope", err)
	}
	if calls, _, _ := inv.snapshot(); calls != 0 {
		t.Fatalf("failed UpdateZone must execute 0 evictions, got %d", calls)
	}

	// Panic inside RunInTx rolls back staged writes, unlocks mutex, and triggers 0 evictions.
	inv.reset()
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("expected panic to propagate")
			}
		}()
		_ = txRunner.RunInTx(ctx, func(txCtx context.Context, tx tenancy.Tx) error {
			_ = memRepo.CreateZone(txCtx, tenancy.Zone{ID: "panic-zone", Slug: "panic-zone", Name: "Panic", Status: tenancy.StatusActive})
			tx.DeferEvict([]string{"tenancy:zone:v1:panic-zone"}, []string{"tenancy:zone:panic-zone"})
			panic("boom")
		})
	}()
	if calls, _, _ := inv.snapshot(); calls != 0 {
		t.Fatalf("panicked tx must execute 0 evictions, got %d", calls)
	}
	if _, err := memRepo.GetZone(ctx, "panic-zone"); !errors.Is(err, tenancy.ErrNotFound) {
		t.Fatalf("panicked tx write leaked to committed state: err=%v", err)
	}

	// Warm alice's AuthzSnapshot before DeleteZone, then verify DeleteZone evicts zone, subzone, AND alice's grants!
	snap, err := authz.ResolveSnapshot(ctx, "alice")
	if err != nil || !authz.CanAccess(snap, tenancy.PermAppsRead, z.ID, &sz.ID) {
		t.Fatalf("expected alice to have access before DeleteZone, err=%v", err)
	}
	inv.reset()
	if err := svc.DeleteZone(ctx, "admin-1", z.ID); err != nil {
		t.Fatalf("DeleteZone: %v", err)
	}
	calls, keys, _ := inv.snapshot()
	if calls != 1 ||
		!slices.Contains(keys, "tenancy:zone:v1:"+z.ID) ||
		!slices.Contains(keys, "tenancy:subzone:v1:"+sz.ID) ||
		!slices.Contains(keys, "tenancy:grants:v1:user:alice") {
		t.Fatalf("DeleteZone evictions calls=%d keys=%v", calls, keys)
	}
	snap, err = authz.ResolveSnapshot(ctx, "alice")
	if err != nil {
		t.Fatalf("ResolveSnapshot after DeleteZone: %v", err)
	}
	if authz.CanAccess(snap, tenancy.PermAppsRead, z.ID, &sz.ID) {
		t.Fatal("alice must immediately lose access after DeleteZone post-commit eviction")
	}
}

func TestMultiDimensionalQuotaAndOverflowGuard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newTestEnv(t)

	z, err := env.svc.CreateZone(ctx, "admin-1", tenancy.CreateZoneRequest{
		Slug:  "multi-dim",
		Name:  "Multi Dim",
		Quota: tenancy.Quota{MaxApps: 5, CPUMillicores: 2000, MemoryMB: 4096, DiskGB: 50},
	})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}

	// Exceeding MaxApps, CPUMillicores, DiskGB, or negative values all rejected.
	if _, err := env.svc.CreateSubzone(ctx, "admin-1", z.ID, tenancy.CreateSubzoneRequest{
		Slug: "over-apps", Name: "Over Apps", Quota: tenancy.Quota{MaxApps: 6},
	}); !errors.Is(err, tenancy.ErrQuotaExceeded) {
		t.Fatalf("MaxApps exceeded err = %v, want ErrQuotaExceeded", err)
	}
	if _, err := env.svc.CreateSubzone(ctx, "admin-1", z.ID, tenancy.CreateSubzoneRequest{
		Slug: "over-cpu", Name: "Over CPU", Quota: tenancy.Quota{CPUMillicores: 2001},
	}); !errors.Is(err, tenancy.ErrQuotaExceeded) {
		t.Fatalf("CPUMillicores exceeded err = %v, want ErrQuotaExceeded", err)
	}
	if _, err := env.svc.CreateSubzone(ctx, "admin-1", z.ID, tenancy.CreateSubzoneRequest{
		Slug: "over-disk", Name: "Over Disk", Quota: tenancy.Quota{DiskGB: 51},
	}); !errors.Is(err, tenancy.ErrQuotaExceeded) {
		t.Fatalf("DiskGB exceeded err = %v, want ErrQuotaExceeded", err)
	}
	if _, err := env.svc.CreateSubzone(ctx, "admin-1", z.ID, tenancy.CreateSubzoneRequest{
		Slug: "neg-mem", Name: "Neg Mem", Quota: tenancy.Quota{MemoryMB: -1},
	}); !errors.Is(err, tenancy.ErrInvalidInput) {
		t.Fatalf("negative quota err = %v, want ErrInvalidInput", err)
	}
	// Overflow check.
	if _, ok := (tenancy.Quota{MemoryMB: 1<<63 - 1}).AddChecked(tenancy.Quota{MemoryMB: 1}); ok {
		t.Fatal("expected int64 overflow to be caught by AddChecked")
	}
}
