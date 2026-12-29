package repo_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	tenancyrepo "github.com/hosting-panel/hosting-panel/internal/modules/tenancy/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/eventbus"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func startEphemeralPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required for real PostgreSQL tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for real PostgreSQL tests: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dataDir := filepath.Join(t.TempDir(), "pgdata")
	sockDir := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "postgres.log")

	initCmd := exec.Command("initdb", "-D", dataDir, "--no-sync", "-A", "trust", "-U", "postgres")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("initdb failed: %v\n%s", err, string(out))
	}

	opts := fmt.Sprintf("-p %d -h 127.0.0.1 -k %s -F", port, sockDir)
	startCmd := exec.Command("pg_ctl", "-D", dataDir, "-l", logFile, "-o", opts, "start")
	if out, err := startCmd.CombinedOutput(); err != nil {
		t.Fatalf("pg_ctl start failed: %v\n%s", err, string(out))
	}
	t.Cleanup(func() {
		stopCmd := exec.Command("pg_ctl", "-D", dataDir, "-m", "immediate", "stop")
		_ = stopCmd.Run()
	})

	dsn := "postgres://postgres@127.0.0.1:" + strconv.Itoa(port) + "/postgres?sslmode=disable"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := db.OpenPool(ctx, dsn)
	if err != nil {
		t.Fatalf("OpenPool failed: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("RunMigrations failed: %v", err)
	}
	return pool
}

func startEphemeralCacheValkey(t *testing.T) (*redis.Client, string) {
	t.Helper()

	bin, err := exec.LookPath("valkey-server")
	if err != nil {
		t.Fatalf("valkey-server is required for real Valkey tests: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dir := t.TempDir()
	cmd := exec.Command(
		bin,
		"--bind", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"--maxmemory-policy", "allkeys-lru",
		"--save", "",
		"--appendonly", "no",
		"--dir", dir,
		"--loglevel", "warning",
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start valkey-server: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = client.Close() })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		err := client.Ping(ctx).Err()
		cancel()
		if err == nil {
			return client, addr
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("valkey-server on %s did not become ready in time", addr)
	return nil, ""
}

func strPtr(s string) *string { return &s }

func TestTenancyPostgresRepositoryAndValkeyCache(t *testing.T) {
	pool := startEphemeralPostgres(t)
	valkeyA, valkeyAddr := startEphemeralCacheValkey(t)
	valkeyB := redis.NewClient(&redis.Options{Addr: valkeyAddr})
	t.Cleanup(func() { _ = valkeyB.Close() })

	ctx := context.Background()
	repo := tenancyrepo.NewPostgresRepository(pool)

	t.Run("ZoneSubzoneCRUDAndFailClosedScopeFilter", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		z1 := tenancy.Zone{
			ID:              "zone-1",
			Slug:            "acme-prod",
			Name:            "Acme Prod",
			Status:          tenancy.StatusActive,
			AllowedDomains:  []string{"acme.com", "*.acme.com"},
			AssignedNodeIDs: []string{"node-1", "node-2"},
			Quota:           tenancy.Quota{MaxApps: 20, CPUMillicores: 4000, MemoryMB: 8192, DiskGB: 100},
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		z2 := tenancy.Zone{
			ID:        "zone-2",
			Slug:      "beta-prod",
			Name:      "Beta Prod",
			Status:    tenancy.StatusActive,
			Quota:     tenancy.Quota{MaxApps: 10, CPUMillicores: 2000, MemoryMB: 4096, DiskGB: 50},
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := repo.CreateZone(ctx, z1); err != nil {
			t.Fatalf("CreateZone(z1): %v", err)
		}
		if err := repo.CreateZone(ctx, z2); err != nil {
			t.Fatalf("CreateZone(z2): %v", err)
		}
		// Duplicate slug -> ErrConflict.
		dupSlug := z2
		dupSlug.ID = "zone-dup"
		if err := repo.CreateZone(ctx, dupSlug); !errors.Is(err, tenancy.ErrConflict) {
			t.Fatalf("expected ErrConflict on duplicate zone slug, got %v", err)
		}

		gotZ1, err := repo.GetZone(ctx, z1.ID)
		if err != nil {
			t.Fatalf("GetZone(z1): %v", err)
		}
		if gotZ1.Slug != z1.Slug || len(gotZ1.AllowedDomains) != 2 || len(gotZ1.AssignedNodeIDs) != 2 || gotZ1.Quota != z1.Quota {
			t.Fatalf("unexpected z1: %+v", gotZ1)
		}

		// UpdateZone round-trip.
		gotZ1.Name = "Acme Production Updated"
		gotZ1.UpdatedAt = now.Add(time.Minute)
		if err := repo.UpdateZone(ctx, gotZ1); err != nil {
			t.Fatalf("UpdateZone(z1): %v", err)
		}
		reloadedZ1, err := repo.GetZone(ctx, z1.ID)
		if err != nil || reloadedZ1.Name != "Acme Production Updated" {
			t.Fatalf("expected updated zone name, got %+v err=%v", reloadedZ1, err)
		}

		// Create subzones.
		sz1 := tenancy.Subzone{
			ID:             "sub-1",
			ZoneID:         z1.ID,
			Slug:           "payments",
			Name:           "Payments",
			Status:         tenancy.StatusActive,
			AllowedDomains: []string{"pay.acme.com"},
			Quota:          tenancy.Quota{MaxApps: 5, CPUMillicores: 1000, MemoryMB: 2048, DiskGB: 20},
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		sz2 := tenancy.Subzone{
			ID:        "sub-2",
			ZoneID:    z1.ID,
			Slug:      "checkout",
			Name:      "Checkout",
			Status:    tenancy.StatusActive,
			Quota:     tenancy.Quota{MaxApps: 5, CPUMillicores: 1000, MemoryMB: 2048, DiskGB: 20},
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := repo.CreateSubzone(ctx, sz1); err != nil {
			t.Fatalf("CreateSubzone(sz1): %v", err)
		}
		if err := repo.CreateSubzone(ctx, sz2); err != nil {
			t.Fatalf("CreateSubzone(sz2): %v", err)
		}

		// Fail-closed ScopeFilter tests on ListZones.
		emptyZones, err := repo.ListZones(ctx, tenancy.ScopeFilter{})
		if err != nil || len(emptyZones) != 0 {
			t.Fatalf("expected 0 zones for empty filter, got %d err=%v", len(emptyZones), err)
		}
		subOnlyZones, err := repo.ListZones(ctx, tenancy.ScopeFilter{SubzoneOnlyIDs: []string{"sub-1"}})
		if err != nil || len(subOnlyZones) != 0 {
			t.Fatalf("subzone_only filter must NOT reveal parent zones, got %d err=%v", len(subOnlyZones), err)
		}
		zoneOnlyZones, err := repo.ListZones(ctx, tenancy.ScopeFilter{ZoneOnlyIDs: []string{"zone-1"}})
		if err != nil || len(zoneOnlyZones) != 1 || zoneOnlyZones[0].ID != "zone-1" {
			t.Fatalf("expected only zone-1, got %+v err=%v", zoneOnlyZones, err)
		}

		// Fail-closed ScopeFilter tests on ListSubzonesByZone.
		zoneOnlySubs, err := repo.ListSubzonesByZone(ctx, z1.ID, tenancy.ScopeFilter{ZoneOnlyIDs: []string{z1.ID}})
		if err != nil || len(zoneOnlySubs) != 0 {
			t.Fatalf("zone_only filter must NOT reveal child subzones, got %+v err=%v", zoneOnlySubs, err)
		}
		subOnlySubs, err := repo.ListSubzonesByZone(ctx, z1.ID, tenancy.ScopeFilter{SubzoneOnlyIDs: []string{"sub-2"}})
		if err != nil || len(subOnlySubs) != 1 || subOnlySubs[0].ID != "sub-2" {
			t.Fatalf("expected only sub-2, got %+v err=%v", subOnlySubs, err)
		}
		cascadeSubs, err := repo.ListSubzonesByZone(ctx, z1.ID, tenancy.ScopeFilter{ZoneCascadeIDs: []string{z1.ID}})
		if err != nil || len(cascadeSubs) != 2 || cascadeSubs[0].Slug != "checkout" || cascadeSubs[1].Slug != "payments" {
			t.Fatalf("expected both subzones ordered by slug, got %+v err=%v", cascadeSubs, err)
		}
		if _, err := repo.ListSubzonesByZone(ctx, "missing-zone", tenancy.ScopeFilter{AllAccess: true}); !errors.Is(err, tenancy.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for missing zone, got %v", err)
		}

		// Direct zone quota usage must never pollute subzone listings or lookups.
		used := tenancy.Quota{MaxApps: 2, CPUMillicores: 500, MemoryMB: 512, DiskGB: 5}
		if err := repo.SetDirectZoneQuotaUsage(ctx, z1.ID, used); err != nil {
			t.Fatalf("SetDirectZoneQuotaUsage: %v", err)
		}
		gotUsed, err := repo.GetDirectZoneQuotaUsage(ctx, z1.ID)
		if err != nil || gotUsed != used {
			t.Fatalf("expected direct usage %+v, got %+v err=%v", used, gotUsed, err)
		}
		allSubs, err := repo.ListAllSubzonesInZone(ctx, z1.ID)
		if err != nil || len(allSubs) != 2 {
			t.Fatalf("direct quota sentinel leaked into ListAllSubzonesInZone: %+v err=%v", allSubs, err)
		}
		if _, err := repo.GetSubzone(ctx, "__direct_quota__:"+z1.ID); !errors.Is(err, tenancy.ErrNotFound) {
			t.Fatalf("expected ErrNotFound fetching direct quota sentinel, got %v", err)
		}
		// Resetting back to zero cleans up sentinel row cleanly.
		if err := repo.SetDirectZoneQuotaUsage(ctx, z1.ID, tenancy.Quota{}); err != nil {
			t.Fatalf("SetDirectZoneQuotaUsage(zero): %v", err)
		}
		gotZero, err := repo.GetDirectZoneQuotaUsage(ctx, z1.ID)
		if err != nil || gotZero != (tenancy.Quota{}) {
			t.Fatalf("expected zero usage, got %+v err=%v", gotZero, err)
		}
		if err := repo.SetDirectZoneQuotaUsage(ctx, "missing-zone", tenancy.Quota{}); !errors.Is(err, tenancy.ErrNotFound) {
			t.Fatalf("expected ErrNotFound setting zero usage on missing zone, got %v", err)
		}

		// UpdateSubzone and DeleteSubzone.
		sz2.Name = "Checkout V2"
		if err := repo.UpdateSubzone(ctx, sz2); err != nil {
			t.Fatalf("UpdateSubzone: %v", err)
		}
		gotSz2, err := repo.GetSubzone(ctx, sz2.ID)
		if err != nil || gotSz2.Name != "Checkout V2" {
			t.Fatalf("unexpected updated subzone: %+v err=%v", gotSz2, err)
		}
		if err := repo.DeleteSubzone(ctx, sz2.ID); err != nil {
			t.Fatalf("DeleteSubzone: %v", err)
		}
		if _, err := repo.GetSubzone(ctx, sz2.ID); !errors.Is(err, tenancy.ErrNotFound) {
			t.Fatalf("expected ErrNotFound after DeleteSubzone, got %v", err)
		}
	})

	t.Run("SQLCheckConstraintsOnRoleBindings", func(t *testing.T) {
		now := time.Now().UTC()
		valid := []tenancy.RoleBinding{
			{ID: "rb-global", UserID: "u-admin", ScopeType: tenancy.ScopeGlobal, Role: tenancy.RoleGlobalAdmin, CreatedAt: now},
			{ID: "rb-cascade", UserID: "u-owner", ScopeType: tenancy.ScopeZoneCascade, ZoneID: strPtr("zone-1"), Role: tenancy.RoleOwner, CreatedAt: now},
			{ID: "rb-zone-only", UserID: "u-op", ScopeType: tenancy.ScopeZoneOnly, ZoneID: strPtr("zone-1"), Role: tenancy.RoleOperator, CreatedAt: now},
			{ID: "rb-sub-only", UserID: "u-view", ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: strPtr("zone-1"), SubzoneID: strPtr("sub-1"), Role: tenancy.RoleViewer, CreatedAt: now},
		}
		for _, b := range valid {
			if err := repo.CreateRoleBinding(ctx, b); err != nil {
				t.Fatalf("CreateRoleBinding(%s) failed: %v", b.ID, err)
			}
		}

		// Duplicate unique grant -> ErrConflict.
		dupGrant := valid[1]
		dupGrant.ID = "rb-cascade-dup"
		if err := repo.CreateRoleBinding(ctx, dupGrant); !errors.Is(err, tenancy.ErrConflict) {
			t.Fatalf("expected ErrConflict on duplicate grant, got %v", err)
		}

		// SQL CHECK constraint violations on tenancy_role_bindings.
		invalidCheck := []struct {
			name string
			b    tenancy.RoleBinding
		}{
			{"global_with_zone", tenancy.RoleBinding{ID: "bad-1", UserID: "u1", ScopeType: tenancy.ScopeGlobal, ZoneID: strPtr("zone-1"), Role: tenancy.RoleGlobalAdmin}},
			{"global_with_subzone", tenancy.RoleBinding{ID: "bad-2", UserID: "u1", ScopeType: tenancy.ScopeGlobal, ZoneID: strPtr("zone-1"), SubzoneID: strPtr("sub-1"), Role: tenancy.RoleGlobalAdmin}},
			{"zone_cascade_without_zone", tenancy.RoleBinding{ID: "bad-3", UserID: "u1", ScopeType: tenancy.ScopeZoneCascade, Role: tenancy.RoleOwner}},
			{"zone_cascade_with_subzone", tenancy.RoleBinding{ID: "bad-4", UserID: "u1", ScopeType: tenancy.ScopeZoneCascade, ZoneID: strPtr("zone-1"), SubzoneID: strPtr("sub-1"), Role: tenancy.RoleOwner}},
			{"zone_only_without_zone", tenancy.RoleBinding{ID: "bad-5", UserID: "u1", ScopeType: tenancy.ScopeZoneOnly, Role: tenancy.RoleOperator}},
			{"zone_only_with_subzone", tenancy.RoleBinding{ID: "bad-6", UserID: "u1", ScopeType: tenancy.ScopeZoneOnly, ZoneID: strPtr("zone-1"), SubzoneID: strPtr("sub-1"), Role: tenancy.RoleOperator}},
			{"subzone_only_without_zone", tenancy.RoleBinding{ID: "bad-7", UserID: "u1", ScopeType: tenancy.ScopeSubzoneOnly, SubzoneID: strPtr("sub-1"), Role: tenancy.RoleViewer}},
			{"subzone_only_without_subzone", tenancy.RoleBinding{ID: "bad-8", UserID: "u1", ScopeType: tenancy.ScopeSubzoneOnly, ZoneID: strPtr("zone-1"), Role: tenancy.RoleViewer}},
		}
		for _, tc := range invalidCheck {
			if err := repo.CreateRoleBinding(ctx, tc.b); !errors.Is(err, tenancy.ErrInvalidInput) {
				t.Fatalf("case %s: expected ErrInvalidInput from SQL CHECK constraint, got %v", tc.name, err)
			}
		}

		// Cross-zone composite FK violation (sub-1 belongs to zone-1, NOT zone-2).
		crossZone := tenancy.RoleBinding{
			ID:        "bad-cross-zone",
			UserID:    "u1",
			ScopeType: tenancy.ScopeSubzoneOnly,
			ZoneID:    strPtr("zone-2"),
			SubzoneID: strPtr("sub-1"),
			Role:      tenancy.RoleViewer,
		}
		if err := repo.CreateRoleBinding(ctx, crossZone); !errors.Is(err, tenancy.ErrNotFound) {
			t.Fatalf("expected FK violation (ErrNotFound) for mismatched (subzone_id, zone_id), got %v", err)
		}

		// Query helpers: ListUserIDsByZone, ListUserIDsBySubzone, ListRoleBindings.
		zoneUsers, err := repo.ListUserIDsByZone(ctx, "zone-1")
		if err != nil || len(zoneUsers) != 3 {
			t.Fatalf("expected 3 users in zone-1, got %v err=%v", zoneUsers, err)
		}
		subUsers, err := repo.ListUserIDsBySubzone(ctx, "sub-1")
		if err != nil || len(subUsers) != 1 || subUsers[0] != "u-view" {
			t.Fatalf("expected [u-view] in sub-1, got %v err=%v", subUsers, err)
		}
		filtered, err := repo.ListRoleBindings(ctx, tenancy.RoleBindingFilter{ZoneID: "zone-1", SubzoneID: "sub-1"})
		if err != nil || len(filtered) != 1 || filtered[0].ID != "rb-sub-only" {
			t.Fatalf("unexpected filtered bindings: %+v err=%v", filtered, err)
		}
	})

	t.Run("ForUpdateHardQuotaConcurrency", func(t *testing.T) {
		txMgr := db.NewTxManager(pool, nil, nil)
		txRunner := tenancyrepo.NewPostgresTxRunner(txMgr)
		authz := tenancy.NewAuthorizer(repo, nil)
		svc := tenancy.NewService(repo, txRunner, authz)

		// u-admin already has global_admin from previous subtest.
		z, err := svc.CreateZone(ctx, "u-admin", tenancy.CreateZoneRequest{
			Slug:  "quota-race-zone",
			Name:  "Quota Race Zone",
			Quota: tenancy.Quota{MaxApps: 10, CPUMillicores: 1000, MemoryMB: 1000, DiskGB: 10},
		})
		if err != nil {
			t.Fatalf("CreateZone(quota-race-zone): %v", err)
		}

		// 10 concurrent subzone creations each requesting 400m CPU; only 2 may succeed (800 <= 1000).
		const workers = 10
		start := make(chan struct{})
		var succeeded atomic.Int32
		var quotaExceeded atomic.Int32
		var otherErrs atomic.Int32

		var wg sync.WaitGroup
		wg.Add(workers)
		for i := range workers {
			go func(idx int) {
				defer wg.Done()
				<-start
				_, err := svc.CreateSubzone(ctx, "u-admin", z.ID, tenancy.CreateSubzoneRequest{
					Slug:  fmt.Sprintf("sub-race-%d", idx),
					Name:  fmt.Sprintf("Sub Race %d", idx),
					Quota: tenancy.Quota{MaxApps: 4, CPUMillicores: 400, MemoryMB: 400, DiskGB: 4},
				})
				switch {
				case err == nil:
					succeeded.Add(1)
				case errors.Is(err, tenancy.ErrQuotaExceeded):
					quotaExceeded.Add(1)
				default:
					otherErrs.Add(1)
					t.Errorf("unexpected concurrent CreateSubzone error: %v", err)
				}
			}(i)
		}
		close(start)
		wg.Wait()

		if succeeded.Load() != 2 || quotaExceeded.Load() != 8 || otherErrs.Load() != 0 {
			t.Fatalf("FOR UPDATE hard quota race failed: succeeded=%d quotaExceeded=%d other=%d (want 2, 8, 0)",
				succeeded.Load(), quotaExceeded.Load(), otherErrs.Load())
		}

		// Remaining capacity in zone is 2 apps, 200m CPU, 200MB RAM, 2GB Disk.
		// Launch 8 concurrent ReserveDirectZoneAllocation calls of 100m each; EXACTLY 2 must succeed!
		startDirect := make(chan struct{})
		var directOK atomic.Int32
		var directExceeded atomic.Int32

		wg.Add(8)
		for range 8 {
			go func() {
				defer wg.Done()
				<-startDirect
				err := svc.ReserveDirectZoneAllocation(ctx, z.ID, tenancy.Quota{
					MaxApps: 1, CPUMillicores: 100, MemoryMB: 100, DiskGB: 1,
				})
				if err == nil {
					directOK.Add(1)
				} else if errors.Is(err, tenancy.ErrQuotaExceeded) {
					directExceeded.Add(1)
				} else {
					t.Errorf("unexpected ReserveDirectZoneAllocation error: %v", err)
				}
			}()
		}
		close(startDirect)
		wg.Wait()

		if directOK.Load() != 2 || directExceeded.Load() != 6 {
			t.Fatalf("FOR UPDATE direct reservation race failed: ok=%d exceeded=%d (want 2, 6)",
				directOK.Load(), directExceeded.Load())
		}

		used, err := repo.GetDirectZoneQuotaUsage(ctx, z.ID)
		if err != nil {
			t.Fatalf("GetDirectZoneQuotaUsage: %v", err)
		}
		wantUsed := tenancy.Quota{MaxApps: 2, CPUMillicores: 200, MemoryMB: 200, DiskGB: 2}
		if used != wantUsed {
			t.Fatalf("expected direct usage %+v, got %+v", wantUsed, used)
		}

		// Release 100m and verify a new 100m subzone now fits.
		if err := svc.ReleaseDirectZoneAllocation(ctx, z.ID, tenancy.Quota{
			MaxApps: 1, CPUMillicores: 100, MemoryMB: 100, DiskGB: 1,
		}); err != nil {
			t.Fatalf("ReleaseDirectZoneAllocation: %v", err)
		}
		if _, err := svc.CreateSubzone(ctx, "u-admin", z.ID, tenancy.CreateSubzoneRequest{
			Slug:  "sub-after-release",
			Name:  "Sub After Release",
			Quota: tenancy.Quota{MaxApps: 1, CPUMillicores: 100, MemoryMB: 100, DiskGB: 1},
		}); err != nil {
			t.Fatalf("CreateSubzone after release failed: %v", err)
		}
	})

	t.Run("TwoTierCacheAndPostCommitUnitOfWorkInvalidationOnRealValkey", func(t *testing.T) {
		cacheA := cache.NewTwoTierCache(valkeyA, cache.Options{MaxEntries: 1024})
		cacheB := cache.NewTwoTierCache(valkeyB, cache.Options{MaxEntries: 1024})
		invA := cache.NewRedisInvalidator(cacheA, valkeyA)
		invB := cache.NewRedisInvalidator(cacheB, valkeyB)

		subCtx, cancelSub := context.WithCancel(ctx)
		t.Cleanup(cancelSub)
		if err := invA.StartSubscriber(subCtx); err != nil {
			t.Fatalf("StartSubscriber A: %v", err)
		}
		if err := invB.StartSubscriber(subCtx); err != nil {
			t.Fatalf("StartSubscriber B: %v", err)
		}

		adapterA := tenancyrepo.NewCacheAdapter(cacheA)
		adapterB := tenancyrepo.NewCacheAdapter(cacheB)
		txMgr := db.NewTxManager(pool, invA, eventbus.New())
		txRunner := tenancyrepo.NewPostgresTxRunner(txMgr)

		authzA := tenancy.NewAuthorizer(repo, adapterA)
		authzB := tenancy.NewAuthorizer(repo, adapterB)
		svcA := tenancy.NewService(repo, txRunner, authzA,
			tenancy.WithZoneCache(adapterA),
			tenancy.WithSubzoneCache(adapterA),
		)

		// 1. Populate Grants, Zone, and Subzone caches on both replicas.
		targetUser := "u-cache-test"
		snapBefore, err := authzA.ResolveSnapshot(ctx, targetUser)
		if err != nil {
			t.Fatalf("ResolveSnapshot(miss): %v", err)
		}
		if snapBefore.Len() != 0 {
			t.Fatalf("expected 0 grants before binding, got %d", snapBefore.Len())
		}
		// Verify negative cache TTL in Valkey L2 is ~30s (MissTTL), NOT 15m.
		missPTTL, err := valkeyA.PTTL(ctx, tenancy.GrantsCacheKey(targetUser)).Result()
		if err != nil {
			t.Fatalf("PTTL(miss grants): %v", err)
		}
		if missPTTL <= 0 || missPTTL > 35*time.Second {
			t.Fatalf("expected negative cache L2 PTTL <= 30s, got %v", missPTTL)
		}

		// Warm Replica B's L1 with the same negative entry.
		if _, err := authzB.ResolveSnapshot(ctx, targetUser); err != nil {
			t.Fatalf("ResolveSnapshot B(miss): %v", err)
		}

		// 2. Rolled-back transaction calling DeferEvict MUST NOT evict caches!
		zCache, err := svcA.CreateZone(ctx, "u-admin", tenancy.CreateZoneRequest{
			Slug:           "cached-zone",
			Name:           "Cached Zone",
			AllowedDomains: []string{"cached.example.com"},
			Quota:          tenancy.Quota{MaxApps: 5, CPUMillicores: 1000, MemoryMB: 1024, DiskGB: 10},
		})
		if err != nil {
			t.Fatalf("CreateZone(cached-zone): %v", err)
		}
		// Load zone into L1 + L2 (30m TTL) on Replica A and Replica B.
		gotZoneA, err := svcA.GetZone(ctx, "u-admin", zCache.ID)
		if err != nil {
			t.Fatalf("GetZone A: %v", err)
		}
		// Mutating returned slice must NOT corrupt L1 cached entry.
		gotZoneA.AllowedDomains[0] = "tampered.evil.com"
		gotZoneA2, err := svcA.GetZone(ctx, "u-admin", zCache.ID)
		if err != nil || len(gotZoneA2.AllowedDomains) != 1 || gotZoneA2.AllowedDomains[0] != "cached.example.com" {
			t.Fatalf("L1 zone cache mutated through returned slice: %+v err=%v", gotZoneA2, err)
		}
		zonePTTL, err := valkeyA.PTTL(ctx, tenancy.ZoneCacheKey(zCache.ID)).Result()
		if err != nil {
			t.Fatalf("PTTL(zone): %v", err)
		}
		if zonePTTL < 25*time.Minute || zonePTTL > 31*time.Minute {
			t.Fatalf("expected Zone L2 PTTL near 30m, got %v", zonePTTL)
		}

		// Rollback test: DeferEvict inside aborted tx must be discarded!
		abortErr := errors.New("intentional rollback")
		err = txRunner.RunInTx(ctx, func(_ context.Context, tx tenancy.Tx) error {
			tx.DeferEvict([]string{tenancy.ZoneCacheKey(zCache.ID)}, []string{tenancy.ZoneTag(zCache.ID)})
			return abortErr
		})
		if !errors.Is(err, abortErr) {
			t.Fatalf("expected abortErr, got %v", err)
		}
		if exists, err := valkeyA.Exists(ctx, tenancy.ZoneCacheKey(zCache.ID)).Result(); err != nil || exists != 1 {
			t.Fatalf("zone cache key was evicted despite rollback! exists=%d err=%v", exists, err)
		}

		// 3. Committed CreateRoleBinding MUST evict L1(A), L2, and L1(B) via Pub/Sub strictly post-commit.
		binding, err := svcA.CreateRoleBinding(ctx, "u-admin", tenancy.CreateRoleBindingRequest{
			UserID:    targetUser,
			ScopeType: tenancy.ScopeZoneCascade,
			ZoneID:    strPtr(zCache.ID),
			Role:      tenancy.RoleOwner,
		})
		if err != nil {
			t.Fatalf("CreateRoleBinding: %v", err)
		}

		// Wait briefly for Pub/Sub invalidation to drop Replica B's L1 negative entry.
		deadline := time.Now().Add(2 * time.Second)
		reloadedB := false
		for time.Now().Before(deadline) {
			snapB, err := authzB.ResolveSnapshot(ctx, targetUser)
			if err != nil {
				t.Fatalf("ResolveSnapshot B after commit: %v", err)
			}
			if snapB.Len() == 1 && authzB.CanAccess(snapB, tenancy.PermAppsDeploy, zCache.ID, nil) {
				reloadedB = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !reloadedB {
			t.Fatalf("expected Replica B to observe new grant after post-commit Pub/Sub eviction")
		}

		// Verify Grants hit L2 PTTL is near 15m.
		grantsPTTL, err := valkeyA.PTTL(ctx, tenancy.GrantsCacheKey(targetUser)).Result()
		if err != nil {
			t.Fatalf("PTTL(grants hit): %v", err)
		}
		if grantsPTTL < 10*time.Minute || grantsPTTL > 16*time.Minute {
			t.Fatalf("expected Grants L2 PTTL near 15m, got %v", grantsPTTL)
		}

		// 4. Subzone cache: 30m L2 TTL, defensive slice cloning, negative caching, and post-commit eviction.
		szCache, err := svcA.CreateSubzone(ctx, "u-admin", zCache.ID, tenancy.CreateSubzoneRequest{
			Slug:           "cached-sub",
			Name:           "Cached Subzone",
			AllowedDomains: []string{"app.cached.example.com"},
			Quota:          tenancy.Quota{MaxApps: 2, CPUMillicores: 200, MemoryMB: 256, DiskGB: 2},
		})
		if err != nil {
			t.Fatalf("CreateSubzone(cached-sub): %v", err)
		}
		gotSub, err := svcA.GetSubzone(ctx, "u-admin", zCache.ID, szCache.ID)
		if err != nil {
			t.Fatalf("GetSubzone: %v", err)
		}
		gotSub.AllowedDomains[0] = "tampered.cached.example.com"
		gotSub2, err := svcA.GetSubzone(ctx, "u-admin", zCache.ID, szCache.ID)
		if err != nil || len(gotSub2.AllowedDomains) != 1 || gotSub2.AllowedDomains[0] != "app.cached.example.com" {
			t.Fatalf("L1 subzone cache mutated through returned slice: %+v err=%v", gotSub2, err)
		}
		subPTTL, err := valkeyA.PTTL(ctx, tenancy.SubzoneCacheKey(szCache.ID)).Result()
		if err != nil {
			t.Fatalf("PTTL(subzone): %v", err)
		}
		if subPTTL < 25*time.Minute || subPTTL > 31*time.Minute {
			t.Fatalf("expected Subzone L2 PTTL near 30m, got %v", subPTTL)
		}
		// Missing subzone negative cache uses ~30s MissTTL and 0 extra loader calls on repeat lookup.
		var missLoads atomic.Int32
		for range 2 {
			_, found, err := adapterA.GetOrLoadSubzone(ctx, tenancy.SubzoneCacheKey("missing-sub"), func(context.Context) (tenancy.Subzone, bool, error) {
				missLoads.Add(1)
				return tenancy.Subzone{}, false, nil
			})
			if err != nil || found {
				t.Fatalf("expected negative cache miss, found=%v err=%v", found, err)
			}
		}
		if missLoads.Load() != 1 {
			t.Fatalf("expected 1 loader call for negative-cached subzone, got %d", missLoads.Load())
		}
		subMissPTTL, err := valkeyA.PTTL(ctx, tenancy.SubzoneCacheKey("missing-sub")).Result()
		if err != nil || subMissPTTL <= 0 || subMissPTTL > 35*time.Second {
			t.Fatalf("expected Subzone negative cache L2 PTTL <= 30s, got %v err=%v", subMissPTTL, err)
		}
		// Single-flight coalescing on concurrent cache misses (0 redundant DB loads).
		var sfLoads atomic.Int32
		sfStart := make(chan struct{})
		var sfWG sync.WaitGroup
		sfWG.Add(20)
		for range 20 {
			go func() {
				defer sfWG.Done()
				<-sfStart
				_, _, err := adapterA.GetOrLoadZone(ctx, tenancy.ZoneCacheKey("sf-zone-key"), func(context.Context) (tenancy.Zone, bool, error) {
					sfLoads.Add(1)
					time.Sleep(25 * time.Millisecond)
					return zCache, true, nil
				})
				if err != nil {
					t.Errorf("single-flight GetOrLoadZone error: %v", err)
				}
			}()
		}
		close(sfStart)
		sfWG.Wait()
		if sfLoads.Load() != 1 {
			t.Fatalf("expected exactly 1 single-flight loader call across 20 goroutines, got %d", sfLoads.Load())
		}

		// UpdateSubzone evicts subzone cache post-commit.
		if _, err := svcA.UpdateSubzone(ctx, "u-admin", zCache.ID, szCache.ID, tenancy.UpdateSubzoneRequest{
			Slug:           "cached-sub",
			Name:           "Cached Subzone V2",
			AllowedDomains: []string{"app.cached.example.com"},
			Quota:          tenancy.Quota{MaxApps: 2, CPUMillicores: 200, MemoryMB: 256, DiskGB: 2},
		}); err != nil {
			t.Fatalf("UpdateSubzone: %v", err)
		}
		gotSubUpdated, err := svcA.GetSubzone(ctx, "u-admin", zCache.ID, szCache.ID)
		if err != nil || gotSubUpdated.Name != "Cached Subzone V2" {
			t.Fatalf("expected updated subzone after post-commit eviction, got %+v err=%v", gotSubUpdated, err)
		}

		// 5. Committed DeleteRoleBinding revokes access across both replicas.
		if err := svcA.DeleteRoleBinding(ctx, "u-admin", binding.ID); err != nil {
			t.Fatalf("DeleteRoleBinding: %v", err)
		}
		snapAfterDeleteA, err := authzA.ResolveSnapshot(ctx, targetUser)
		if err != nil {
			t.Fatalf("ResolveSnapshot A after delete: %v", err)
		}
		if authzA.CanAccess(snapAfterDeleteA, tenancy.PermAppsDeploy, zCache.ID, nil) {
			t.Fatalf("expected access revoked immediately on Replica A after committed DeleteRoleBinding")
		}
	})

	t.Run("NoCrossModuleSQLReferences", func(t *testing.T) {
		for _, fname := range []string{"postgres.go", "cache_adapter.go"} {
			src, err := os.ReadFile(fname)
			if err != nil {
				t.Fatalf("read %s: %v", fname, err)
			}
			text := string(src)
			forbidden := []string{
				"identity_", "nodes_", "runtimes_", "apps_",
				"deployments_", "orchestrator_", "telemetry_", " JOIN ",
			}
			for _, tok := range forbidden {
				if strings.Contains(text, tok) {
					t.Fatalf("tenancy/repo/%s contains forbidden cross-module SQL reference %q", fname, tok)
				}
			}
		}
	})
}
