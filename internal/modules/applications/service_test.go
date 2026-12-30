package applications_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	appshttp "github.com/hosting-panel/hosting-panel/internal/modules/applications/http"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
)

type stubAuthorizer struct {
	mu          sync.RWMutex
	scopes      map[string]applications.ScopeFilter
	permissions map[string]map[string]bool // userID -> perm -> allowed (in addition to scope check)
}

func newStubAuthorizer() *stubAuthorizer {
	return &stubAuthorizer{
		scopes:      make(map[string]applications.ScopeFilter),
		permissions: make(map[string]map[string]bool),
	}
}

func (a *stubAuthorizer) grant(userID string, scope applications.ScopeFilter, perms ...string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.scopes[userID] = scope
	pm := make(map[string]bool, len(perms))
	for _, p := range perms {
		pm[p] = true
	}
	a.permissions[userID] = pm
}

func (a *stubAuthorizer) AllowedScope(_ context.Context, userID string) (applications.ScopeFilter, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	sf, ok := a.scopes[userID]
	if !ok {
		return applications.ScopeFilter{}, nil
	}
	return sf.Clone(), nil
}

func (a *stubAuthorizer) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	sf, ok := a.scopes[userID]
	if !ok {
		return false, nil
	}
	if zoneID == "" {
		if !sf.All {
			return false, nil
		}
	} else if !sf.Allows(zoneID, subzoneID) {
		return false, nil
	}
	return a.permissions[userID][perm], nil
}

type stubQuotaChecker struct {
	domainErr error
	quotaErr  error
	domainCalls atomic.Int64
	quotaCalls  atomic.Int64
}

func (q *stubQuotaChecker) VerifyDomainAllowed(_ context.Context, _ string, _ *string, _ string) error {
	q.domainCalls.Add(1)
	return q.domainErr
}

func (q *stubQuotaChecker) CheckQuotaHeadroom(_ context.Context, _ string, _ *string, _ applications.QuotaRequest) error {
	q.quotaCalls.Add(1)
	return q.quotaErr
}

type stubNodeLookup struct {
	nodes map[string]applications.NodeInfo
}

func (n *stubNodeLookup) GetNode(_ context.Context, nodeID string) (applications.NodeInfo, error) {
	info, ok := n.nodes[nodeID]
	if !ok {
		return applications.NodeInfo{}, applications.ErrNotFound
	}
	return info, nil
}

type stubRuntimeCatalog struct {
	installed map[string]bool // key: nodeID|providerID|version
}

func (r *stubRuntimeCatalog) IsVersionInstalled(_ context.Context, nodeID, providerID, version string) (bool, error) {
	return r.installed[nodeID+"|"+providerID+"|"+version], nil
}

type spyStore struct {
	*applications.MemoryStore
	getAppCalls    atomic.Int64
	getDomainCalls atomic.Int64
	loadDelay      time.Duration
}

func (s *spyStore) GetApp(ctx context.Context, appID string) (applications.AppSpec, error) {
	s.getAppCalls.Add(1)
	if s.loadDelay > 0 {
		time.Sleep(s.loadDelay)
	}
	return s.MemoryStore.GetApp(ctx, appID)
}

func (s *spyStore) ResolveDomain(ctx context.Context, fqdn string) (applications.DomainRouting, error) {
	s.getDomainCalls.Add(1)
	if s.loadDelay > 0 {
		time.Sleep(s.loadDelay)
	}
	return s.MemoryStore.ResolveDomain(ctx, fqdn)
}

type spyCache struct {
	*applications.MemoryAppCache
	specReads   atomic.Int64
	domainReads atomic.Int64
	evictCalls  atomic.Int64
	mu          sync.Mutex
	evictedKeys [][]string
}

func newSpyCache(hitTTL, missTTL time.Duration) *spyCache {
	return &spyCache{
		MemoryAppCache: applications.NewMemoryAppCache(hitTTL, missTTL),
	}
}

func (c *spyCache) GetOrLoadSpec(ctx context.Context, key string, loader func(context.Context) (applications.AppSpec, bool, error)) (applications.AppSpec, bool, error) {
	c.specReads.Add(1)
	return c.MemoryAppCache.GetOrLoadSpec(ctx, key, loader)
}

func (c *spyCache) GetOrLoadDomain(ctx context.Context, key string, loader func(context.Context) (applications.DomainRouting, bool, error)) (applications.DomainRouting, bool, error) {
	c.domainReads.Add(1)
	return c.MemoryAppCache.GetOrLoadDomain(ctx, key, loader)
}

func (c *spyCache) Evict(ctx context.Context, keys []string, tags []string) error {
	c.evictCalls.Add(1)
	c.mu.Lock()
	cp := make([]string, len(keys))
	copy(cp, keys)
	c.evictedKeys = append(c.evictedKeys, cp)
	c.mu.Unlock()
	return c.MemoryAppCache.Evict(ctx, keys, tags)
}

type failingTxRunner struct {
	inner     applications.TxRunner
	failAfter bool
	onBefore  func()
}

func (r *failingTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx applications.TxContext) error) error {
	return r.inner.RunInTx(ctx, func(ctx context.Context, tx applications.TxContext) error {
		if err := fn(ctx, tx); err != nil {
			return err
		}
		if r.onBefore != nil {
			r.onBefore()
		}
		if r.failAfter {
			return errors.New("simulated tx rollback")
		}
		return nil
	})
}

func mustEncryptor(t *testing.T) *crypto.Encryptor {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	return enc
}

func strPtr(s string) *string { return &s }

func allAppPerms() []string {
	return []string{
		applications.PermAppsRead,
		applications.PermAppsWrite,
		applications.PermAppsDelete,
		applications.PermAppsSecretsRead,
		applications.PermAppsSecretsWrite,
	}
}

func TestScopedAppAccessReturns404ForUnauthorizedZoneOrSubzone(t *testing.T) {
	ctx := context.Background()
	store := &spyStore{MemoryStore: applications.NewMemoryStore()}
	cache := newSpyCache(time.Minute, 15*time.Second)
	txRunner := applications.NewMemoryTxRunner(store, cache)
	authz := newStubAuthorizer()
	quota := &stubQuotaChecker{}
	nodes := &stubNodeLookup{nodes: map[string]applications.NodeInfo{
		"node-1": {ID: "node-1", Role: "both", Status: "online"},
	}}
	rt := &stubRuntimeCatalog{installed: map[string]bool{"node-1|go|1.24": true}}

	authz.grant("admin", applications.ScopeFilter{All: true}, append(allAppPerms(), applications.PermDBEngineManage)...)
	authz.grant("zone-only-user", applications.ScopeFilter{ZoneOnlyIDs: []string{"zone-1"}}, allAppPerms()...)
	authz.grant("sub1-only-user", applications.ScopeFilter{
		SubzoneOnly: []applications.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}},
	}, allAppPerms()...)
	authz.grant("zone-cascade-user", applications.ScopeFilter{ZoneCascadeIDs: []string{"zone-1"}}, allAppPerms()...)
	authz.grant("composed-user", applications.ScopeFilter{
		ZoneOnlyIDs: []string{"zone-1"},
		SubzoneOnly: []applications.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}},
	}, allAppPerms()...)
	authz.grant("sub1-viewer", applications.ScopeFilter{
		SubzoneOnly: []applications.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}},
	}, applications.PermAppsRead)

	svc := applications.NewService(applications.Dependencies{
		Store:     store,
		Authorizer: authz,
		Quota:     quota,
		Nodes:     nodes,
		Runtimes:  rt,
		Cache:     cache,
		TxRunner:  txRunner,
		Encryptor: mustEncryptor(t),
	})

	zoneDirectApp, err := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "Direct Zone App", Slug: "zone-direct", ZoneID: "zone-1",
		TargetNodeID: "node-1", ProviderID: "go", RuntimeVersion: "1.24", Port: 12000, PrimaryDomain: "direct.acme.com",
	})
	if err != nil {
		t.Fatalf("CreateApp zoneDirect: %v", err)
	}
	sub1App, err := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "Subzone 1 App", Slug: "sub1-app", ZoneID: "zone-1", SubzoneID: strPtr("sub-1"),
		TargetNodeID: "node-1", ProviderID: "go", RuntimeVersion: "1.24", Port: 12001, PrimaryDomain: "s1.acme.com",
	})
	if err != nil {
		t.Fatalf("CreateApp sub1: %v", err)
	}
	sub2App, err := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "Subzone 2 App", Slug: "sub2-app", ZoneID: "zone-1", SubzoneID: strPtr("sub-2"),
		TargetNodeID: "node-1", ProviderID: "go", RuntimeVersion: "1.24", Port: 12002, PrimaryDomain: "s2.acme.com",
	})
	if err != nil {
		t.Fatalf("CreateApp sub2: %v", err)
	}
	otherZoneApp, err := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "Other Zone App", Slug: "z2-app", ZoneID: "zone-2",
		TargetNodeID: "node-1", ProviderID: "go", RuntimeVersion: "1.24", Port: 12003, PrimaryDomain: "z2.other.com",
	})
	if err != nil {
		t.Fatalf("CreateApp z2: %v", err)
	}

	// Default migration policy check
	if zoneDirectApp.MigrationPolicy != applications.MigrationPolicyManualOnly {
		t.Fatalf("expected default MigrationPolicy MANUAL_ONLY, got %q", zoneDirectApp.MigrationPolicy)
	}

	// zone_only(zone-1): sees direct app ONLY; gets ErrNotFound for sub-1, sub-2, zone-2
	if _, err := svc.GetApp(ctx, "zone-only-user", zoneDirectApp.ID); err != nil {
		t.Fatalf("zone_only user should read direct zone app: %v", err)
	}
	for _, forbiddenID := range []string{sub1App.ID, sub2App.ID, otherZoneApp.ID} {
		if _, err := svc.GetApp(ctx, "zone-only-user", forbiddenID); !errors.Is(err, applications.ErrNotFound) {
			t.Fatalf("zone_only GetApp(%s): expected ErrNotFound, got %v", forbiddenID, err)
		}
		if _, err := svc.UpdateApp(ctx, "zone-only-user", forbiddenID, applications.UpdateAppRequest{Name: strPtr("tamper")}); !errors.Is(err, applications.ErrNotFound) {
			t.Fatalf("zone_only UpdateApp(%s): expected ErrNotFound, got %v", forbiddenID, err)
		}
		if err := svc.DeleteApp(ctx, "zone-only-user", forbiddenID); !errors.Is(err, applications.ErrNotFound) {
			t.Fatalf("zone_only DeleteApp(%s): expected ErrNotFound, got %v", forbiddenID, err)
		}
		if _, err := svc.ListSecretsMasked(ctx, "zone-only-user", forbiddenID); !errors.Is(err, applications.ErrNotFound) {
			t.Fatalf("zone_only ListSecretsMasked(%s): expected ErrNotFound, got %v", forbiddenID, err)
		}
		if _, err := svc.GetDecryptedSecrets(ctx, "zone-only-user", forbiddenID); !errors.Is(err, applications.ErrNotFound) {
			t.Fatalf("zone_only GetDecryptedSecrets(%s): expected ErrNotFound, got %v", forbiddenID, err)
		}
	}
	list, err := svc.ListApps(ctx, "zone-only-user")
	if err != nil || len(list) != 1 || list[0].ID != zoneDirectApp.ID {
		t.Fatalf("zone_only ListApps: got %v, err %v; want only [%s]", list, err, zoneDirectApp.ID)
	}

	// subzone_only(zone-1, sub-1): sees sub-1 ONLY; gets ErrNotFound for direct, sub-2, zone-2
	if _, err := svc.GetApp(ctx, "sub1-only-user", sub1App.ID); err != nil {
		t.Fatalf("sub1_only user should read sub-1 app: %v", err)
	}
	for _, forbiddenID := range []string{zoneDirectApp.ID, sub2App.ID, otherZoneApp.ID} {
		if _, err := svc.GetApp(ctx, "sub1-only-user", forbiddenID); !errors.Is(err, applications.ErrNotFound) {
			t.Fatalf("sub1_only GetApp(%s): expected ErrNotFound, got %v", forbiddenID, err)
		}
	}
	list, err = svc.ListApps(ctx, "sub1-only-user")
	if err != nil || len(list) != 1 || list[0].ID != sub1App.ID {
		t.Fatalf("sub1_only ListApps: got %v, err %v; want only [%s]", list, err, sub1App.ID)
	}

	// zone_cascade(zone-1): sees direct, sub-1, sub-2; gets ErrNotFound for zone-2
	list, err = svc.ListApps(ctx, "zone-cascade-user")
	if err != nil || len(list) != 3 {
		t.Fatalf("zone_cascade ListApps: expected 3 apps, got %d (err=%v)", len(list), err)
	}
	if _, err := svc.GetApp(ctx, "zone-cascade-user", otherZoneApp.ID); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("zone_cascade GetApp(zone-2): expected ErrNotFound, got %v", err)
	}

	// composed zone_only(zone-1) + subzone_only(zone-1, sub-1): sees direct and sub-1; ErrNotFound for sub-2
	list, err = svc.ListApps(ctx, "composed-user")
	if err != nil || len(list) != 2 {
		t.Fatalf("composed ListApps: expected 2 apps, got %d (err=%v)", len(list), err)
	}
	if _, err := svc.GetApp(ctx, "composed-user", sub2App.ID); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("composed GetApp(sub-2): expected ErrNotFound, got %v", err)
	}

	// In-scope viewer on sub-1: can read app & masked secrets, gets ErrForbidden on mutations/decrypted secrets,
	// and still gets ErrNotFound for out-of-scope sub-2!
	if _, err := svc.GetApp(ctx, "sub1-viewer", sub1App.ID); err != nil {
		t.Fatalf("sub1-viewer GetApp: %v", err)
	}
	if _, err := svc.GetDecryptedSecrets(ctx, "sub1-viewer", sub1App.ID); !errors.Is(err, applications.ErrForbidden) {
		t.Fatalf("sub1-viewer GetDecryptedSecrets: expected ErrForbidden, got %v", err)
	}
	if _, err := svc.UpdateApp(ctx, "sub1-viewer", sub1App.ID, applications.UpdateAppRequest{Name: strPtr("x")}); !errors.Is(err, applications.ErrForbidden) {
		t.Fatalf("sub1-viewer UpdateApp: expected ErrForbidden, got %v", err)
	}
	if _, err := svc.GetApp(ctx, "sub1-viewer", sub2App.ID); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("sub1-viewer GetApp(sub-2): expected ErrNotFound, got %v", err)
	}
}

func TestSecretsEncryptedAtRestMaskedByDefaultAndNeverCached(t *testing.T) {
	ctx := context.Background()
	store := &spyStore{MemoryStore: applications.NewMemoryStore()}
	cache := newSpyCache(time.Minute, 15*time.Second)
	txRunner := applications.NewMemoryTxRunner(store, cache)
	authz := newStubAuthorizer()
	authz.grant("admin", applications.ScopeFilter{All: true}, allAppPerms()...)

	svc := applications.NewService(applications.Dependencies{
		Store:     store,
		Authorizer: authz,
		Quota:     &stubQuotaChecker{},
		Cache:     cache,
		TxRunner:  txRunner,
		Encryptor: mustEncryptor(t),
	})

	app, err := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "Secret App", Slug: "secret-app", ZoneID: "zone-1",
		TargetNodeID: "node-1", ProviderID: "nodejs", RuntimeVersion: "22", Port: 13000, PrimaryDomain: "sec.acme.com",
	})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	// Reject malformed/injected env keys and secret values (\n, \r, \x00)
	if err := svc.SetSecrets(ctx, "admin", app.ID, map[string]string{"BAD;KEY": "v"}); !errors.Is(err, applications.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid env key, got %v", err)
	}
	if err := svc.SetSecrets(ctx, "admin", app.ID, map[string]string{"A\nB": "v"}); !errors.Is(err, applications.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for newline env key, got %v", err)
	}
	for _, badVal := range []string{"line1\nINJECTED=1", "line1\rINJECTED=1", "val\x00nul"} {
		if err := svc.SetSecrets(ctx, "admin", app.ID, map[string]string{"GOOD_KEY": badVal}); !errors.Is(err, applications.ErrInvalidInput) {
			t.Fatalf("secret value %q: expected ErrInvalidInput, got %v", badVal, err)
		}
	}

	if err := svc.SetSecrets(ctx, "admin", app.ID, map[string]string{
		"DB_PASSWORD": "super-secret-value-123",
		"API_KEY":     "tok_live_xyz",
	}); err != nil {
		t.Fatalf("SetSecrets: %v", err)
	}

	// Verify ciphertext at rest != plaintext
	rawRecords, err := store.ListSecretRecords(ctx, app.ID)
	if err != nil {
		t.Fatalf("ListSecretRecords: %v", err)
	}
	if len(rawRecords) != 2 {
		t.Fatalf("expected 2 stored secret records, got %d", len(rawRecords))
	}
	for _, rec := range rawRecords {
		if string(rec.Ciphertext) == "super-secret-value-123" || string(rec.Ciphertext) == "tok_live_xyz" {
			t.Fatalf("plaintext secret stored unencrypted for key %s", rec.Key)
		}
		if len(rec.Ciphertext) < 28 {
			t.Fatalf("expected AES-256-GCM nonce+tag ciphertext, got len=%d", len(rec.Ciphertext))
		}
	}

	// Default masked listing returns ********
	masked, err := svc.ListSecretsMasked(ctx, "admin", app.ID)
	if err != nil {
		t.Fatalf("ListSecretsMasked: %v", err)
	}
	if len(masked) != 2 || masked[0].Key != "API_KEY" || masked[0].MaskedValue != "********" || masked[1].Key != "DB_PASSWORD" || masked[1].MaskedValue != "********" {
		t.Fatalf("unexpected masked secrets: %+v", masked)
	}

	// Decrypted read must NEVER touch cache for secret values (only spec check uses cache at most;
	// verify repeated GetDecryptedSecrets always decrypts fresh from store and never stores secrets in cache).
	cacheSpecBefore := cache.specReads.Load()
	cacheDomainBefore := cache.domainReads.Load()
	plain, err := svc.GetDecryptedSecrets(ctx, "admin", app.ID)
	if err != nil {
		t.Fatalf("GetDecryptedSecrets: %v", err)
	}
	if plain["DB_PASSWORD"] != "super-secret-value-123" || plain["API_KEY"] != "tok_live_xyz" {
		t.Fatalf("unexpected decrypted secrets: %+v", plain)
	}
	// Ensure neither spec nor domain cache was touched during secret decryption
	if cache.specReads.Load() != cacheSpecBefore || cache.domainReads.Load() != cacheDomainBefore {
		t.Fatalf("GetDecryptedSecrets must never touch L1/L2 cache (specReads %d->%d, domainReads %d->%d)",
			cacheSpecBefore, cache.specReads.Load(), cacheDomainBefore, cache.domainReads.Load())
	}
}

func TestValidationRejectsInjectionPayloadsAndInvalidPorts(t *testing.T) {
	ctx := context.Background()
	authz := newStubAuthorizer()
	authz.grant("admin", applications.ScopeFilter{All: true}, allAppPerms()...)
	svc := applications.NewService(applications.Dependencies{
		Store:      applications.NewMemoryStore(),
		Authorizer: authz,
		Quota:      &stubQuotaChecker{},
		Encryptor:  mustEncryptor(t),
	})

	badDomains := []string{
		"evil.com;\nreturn 200;",
		"../etc/passwd",
		"a.com\x00b.com",
		"$(whoami).acme.com",
	}
	for _, bad := range badDomains {
		_, err := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
			Name: "Bad Domain", Slug: "bad-dom", ZoneID: "zone-1",
			ProviderID: "go", Port: 12000, PrimaryDomain: bad,
		})
		if !errors.Is(err, applications.ErrInvalidInput) {
			t.Fatalf("domain %q: expected ErrInvalidInput, got %v", bad, err)
		}
	}

	for _, badPort := range []int{80, 9999, 60001, 70000} {
		_, err := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
			Name: "Bad Port", Slug: "bad-port", ZoneID: "zone-1",
			ProviderID: "go", Port: badPort, PrimaryDomain: "ok.acme.com",
		})
		if !errors.Is(err, applications.ErrInvalidInput) {
			t.Fatalf("port %d: expected ErrInvalidInput, got %v", badPort, err)
		}
	}

	// Negative resource limits rejected on CreateApp
	_, err := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "Neg Mem", Slug: "neg-mem", ZoneID: "zone-1",
		ProviderID: "go", Port: 12000, PrimaryDomain: "neg.acme.com",
		Resources: applications.ResourceLimits{MemoryMB: -128},
	})
	if !errors.Is(err, applications.ErrInvalidInput) {
		t.Fatalf("negative MemoryMB: expected ErrInvalidInput, got %v", err)
	}
}

func TestAuthzAndValidationGuardrails(t *testing.T) {
	ctx := context.Background()
	store := applications.NewMemoryStore()
	quota := &stubQuotaChecker{}
	authz := newStubAuthorizer()
	authz.grant("admin", applications.ScopeFilter{All: true}, append(allAppPerms(), applications.PermDBEngineManage)...)
	authz.grant("zone1-only", applications.ScopeFilter{ZoneOnlyIDs: []string{"zone-1"}}, allAppPerms()...)
	authz.grant("sub1-only", applications.ScopeFilter{
		SubzoneOnly: []applications.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}},
	}, allAppPerms()...)
	// zero-scope user has no entry in authz

	svc := applications.NewService(applications.Dependencies{
		Store:      store,
		Authorizer: authz,
		Quota:      quota,
		Encryptor:  mustEncryptor(t),
	})

	// 1. ListDBEngines fails closed with ErrForbidden for zero-scope caller
	if _, err := svc.RegisterDBEngine(ctx, "admin", applications.RegisterDBEngineRequest{
		Name: "pg-main", EngineType: applications.DBEnginePostgres, AdminDSN: "postgres://u:p@127.0.0.1/db",
	}); err != nil {
		t.Fatalf("RegisterDBEngine: %v", err)
	}
	if _, err := svc.ListDBEngines(ctx, "unscoped-user"); !errors.Is(err, applications.ErrForbidden) {
		t.Fatalf("ListDBEngines for zero-scope user: expected ErrForbidden, got %v", err)
	}
	if engines, err := svc.ListDBEngines(ctx, "zone1-only"); err != nil || len(engines) != 1 {
		t.Fatalf("ListDBEngines for scoped user: got %+v, err=%v", engines, err)
	}

	// 2. UpdateApp rejects AppStatusDeleted and unknown status (cannot bypass PermAppsDelete or orphan domains)
	app, err := svc.CreateApp(ctx, "zone1-only", applications.CreateAppRequest{
		Name: "App 1", Slug: "app-1", ZoneID: "zone-1",
		ProviderID: "go", Port: 12500, PrimaryDomain: "a1.acme.com",
		Resources: applications.ResourceLimits{CPUMillicores: 500, MemoryMB: 256, DiskGB: 5},
	})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	if _, err := svc.UpdateApp(ctx, "zone1-only", app.ID, applications.UpdateAppRequest{
		Status: ptrStatus(applications.AppStatusDeleted),
	}); !errors.Is(err, applications.ErrInvalidInput) {
		t.Fatalf("UpdateApp(deleted): expected ErrInvalidInput, got %v", err)
	}
	if _, err := svc.UpdateApp(ctx, "zone1-only", app.ID, applications.UpdateAppRequest{
		Status: ptrStatus(applications.AppStatus("bogus")),
	}); !errors.Is(err, applications.ErrInvalidInput) {
		t.Fatalf("UpdateApp(bogus): expected ErrInvalidInput, got %v", err)
	}
	// Domain must still resolve (not orphaned)
	if r, err := svc.ResolveByDomain(ctx, "a1.acme.com"); err != nil || r.AppID != app.ID {
		t.Fatalf("domain should remain intact after rejected status update: %+v, err=%v", r, err)
	}

	// 3. UpdateApp rejects negative ResourceLimits and enforces positive quota deltas
	negRes := applications.ResourceLimits{CPUMillicores: -10, MemoryMB: 256, DiskGB: 5}
	if _, err := svc.UpdateApp(ctx, "zone1-only", app.ID, applications.UpdateAppRequest{
		Resources: &negRes,
	}); !errors.Is(err, applications.ErrInvalidInput) {
		t.Fatalf("UpdateApp(negative resources): expected ErrInvalidInput, got %v", err)
	}
	quota.quotaErr = errors.New("insufficient memory")
	quota.quotaCalls.Store(0)
	bumpRes := applications.ResourceLimits{CPUMillicores: 500, MemoryMB: 1024, DiskGB: 5}
	if _, err := svc.UpdateApp(ctx, "zone1-only", app.ID, applications.UpdateAppRequest{
		Resources: &bumpRes,
	}); !errors.Is(err, applications.ErrQuotaExceeded) {
		t.Fatalf("UpdateApp(positive memory delta): expected ErrQuotaExceeded, got %v", err)
	}
	if quota.quotaCalls.Load() != 1 {
		t.Fatalf("expected quota checker invoked for positive delta, got %d calls", quota.quotaCalls.Load())
	}
	// Shrinking resources does not require additional quota headroom
	shrinkRes := applications.ResourceLimits{CPUMillicores: 250, MemoryMB: 128, DiskGB: 5}
	if _, err := svc.UpdateApp(ctx, "zone1-only", app.ID, applications.UpdateAppRequest{
		Resources: &shrinkRes,
	}); err != nil {
		t.Fatalf("UpdateApp(shrinking resources) should succeed without headroom error: %v", err)
	}
	quota.quotaErr = nil

	// 4. StagingOfAppID validation: cross-scope parent -> ErrNotFound, cross-subzone parent -> ErrInvalidInput, same scope -> OK
	sub1Parent, err := svc.CreateApp(ctx, "sub1-only", applications.CreateAppRequest{
		Name: "Sub1 Parent", Slug: "sub1-parent", ZoneID: "zone-1", SubzoneID: strPtr("sub-1"),
		ProviderID: "go", Port: 12501, PrimaryDomain: "p.s1.acme.com",
	})
	if err != nil {
		t.Fatalf("CreateApp sub1Parent: %v", err)
	}
	// zone1-only cannot reference out-of-scope sub1Parent -> ErrNotFound
	if _, err := svc.CreateApp(ctx, "zone1-only", applications.CreateAppRequest{
		Name: "Bad Staging", Slug: "bad-stg", ZoneID: "zone-1",
		ProviderID: "go", Port: 12502, PrimaryDomain: "stg.acme.com",
		StagingOfAppID: strPtr(sub1Parent.ID),
	}); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("cross-scope StagingOfAppID: expected ErrNotFound, got %v", err)
	}
	// admin has access to both scopes, but staging in direct zone referencing sub-1 parent -> ErrInvalidInput
	if _, err := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "Cross Scope Staging", Slug: "cross-stg", ZoneID: "zone-1",
		ProviderID: "go", Port: 12503, PrimaryDomain: "xstg.acme.com",
		StagingOfAppID: strPtr(sub1Parent.ID),
	}); !errors.Is(err, applications.ErrInvalidInput) {
		t.Fatalf("cross-subzone StagingOfAppID: expected ErrInvalidInput, got %v", err)
	}
	// Same scope staging clone succeeds
	stg, err := svc.CreateApp(ctx, "sub1-only", applications.CreateAppRequest{
		Name: "Sub1 Staging", Slug: "sub1-stg", ZoneID: "zone-1", SubzoneID: strPtr("sub-1"),
		ProviderID: "go", Port: 12504, PrimaryDomain: "stg.s1.acme.com",
		StagingOfAppID: strPtr(sub1Parent.ID),
	})
	if err != nil || stg.StagingOfAppID == nil || *stg.StagingOfAppID != sub1Parent.ID {
		t.Fatalf("same-scope StagingOfAppID should succeed, got %+v err=%v", stg, err)
	}
}

func TestAppSpecAndDomainCacheHitNegativeCacheSingleFlightAndPostCommitEviction(t *testing.T) {
	ctx := context.Background()
	store := &spyStore{MemoryStore: applications.NewMemoryStore(), loadDelay: 25 * time.Millisecond}
	cache := newSpyCache(time.Minute, 5*time.Second)
	txRunner := applications.NewMemoryTxRunner(store, cache)
	authz := newStubAuthorizer()
	authz.grant("admin", applications.ScopeFilter{All: true}, allAppPerms()...)

	svc := applications.NewService(applications.Dependencies{
		Store:     store,
		Authorizer: authz,
		Quota:     &stubQuotaChecker{},
		Cache:     cache,
		TxRunner:  txRunner,
		Encryptor: mustEncryptor(t),
	})

	app, err := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "Cached App", Slug: "cached-app", ZoneID: "zone-1",
		TargetNodeID: "node-1", ProviderID: "go", RuntimeVersion: "1.24", Port: 14000, PrimaryDomain: "app.acme.com",
	})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	// Single-flight test: 30 concurrent goroutines on cold cache -> exactly 1 store load
	store.getAppCalls.Store(0)
	var wg sync.WaitGroup
	errs := make(chan error, 30)
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := svc.GetApp(ctx, "admin", app.ID)
			if err != nil {
				errs <- err
				return
			}
			if got.ID != app.ID {
				errs <- errors.New("wrong app ID")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent GetApp error: %v", e)
	}
	if calls := store.getAppCalls.Load(); calls != 1 {
		t.Fatalf("expected single-flight to coalesce 30 cold GetApp calls into 1 store load, got %d", calls)
	}

	// Steady-state cache hit: 0 store calls
	if _, err := svc.GetApp(ctx, "admin", app.ID); err != nil {
		t.Fatalf("cached GetApp: %v", err)
	}
	if calls := store.getAppCalls.Load(); calls != 1 {
		t.Fatalf("expected 0 store calls on steady-state GetApp cache hit, got total %d", calls)
	}

	// Domain cache hit: 1 load then 0 store calls
	store.getDomainCalls.Store(0)
	route1, err := svc.ResolveByDomain(ctx, "app.acme.com")
	if err != nil || route1.AppID != app.ID {
		t.Fatalf("ResolveByDomain first call: got %+v, err %v", route1, err)
	}
	route2, err := svc.ResolveByDomain(ctx, "APP.ACME.COM")
	if err != nil || route2.AppID != app.ID {
		t.Fatalf("ResolveByDomain second call: got %+v, err %v", route2, err)
	}
	if calls := store.getDomainCalls.Load(); calls != 1 {
		t.Fatalf("expected 0 store calls on steady-state ResolveByDomain cache hit, got %d", calls)
	}

	// Negative caching: missing domain hits store once, then 0 times
	store.getDomainCalls.Store(0)
	if _, err := svc.ResolveByDomain(ctx, "missing.acme.com"); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing domain, got %v", err)
	}
	if _, err := svc.ResolveByDomain(ctx, "missing.acme.com"); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("expected cached ErrNotFound for missing domain, got %v", err)
	}
	if calls := store.getDomainCalls.Load(); calls != 1 {
		t.Fatalf("expected negative cache to avoid repeat store load, got %d calls", calls)
	}

	// Post-commit eviction on update (0 evictions before commit, eviction after commit)
	evictsBefore := cache.evictCalls.Load()
	var evictsInsideTx int64
	wrappedTx := &failingTxRunner{
		inner: txRunner,
		onBefore: func() {
			evictsInsideTx = cache.evictCalls.Load()
		},
	}
	svcTx := applications.NewService(applications.Dependencies{
		Store:     store,
		Authorizer: authz,
		Quota:     &stubQuotaChecker{},
		Cache:     cache,
		TxRunner:  wrappedTx,
		Encryptor: mustEncryptor(t),
	})
	if _, err := svcTx.UpdateApp(ctx, "admin", app.ID, applications.UpdateAppRequest{
		PrimaryDomain: strPtr("v2.acme.com"),
	}); err != nil {
		t.Fatalf("UpdateApp domain: %v", err)
	}
	if evictsInsideTx != evictsBefore {
		t.Fatalf("eviction occurred BEFORE commit (before=%d, insideTx=%d)", evictsBefore, evictsInsideTx)
	}
	if cache.evictCalls.Load() <= evictsBefore {
		t.Fatalf("expected post-commit eviction after UpdateApp commit")
	}
	// Old domain must now miss and return ErrNotFound; new domain resolves to app
	if _, err := svcTx.ResolveByDomain(ctx, "app.acme.com"); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("expected old domain evicted and returning ErrNotFound, got %v", err)
	}
	if got, err := svcTx.ResolveByDomain(ctx, "v2.acme.com"); err != nil || got.AppID != app.ID {
		t.Fatalf("expected new domain v2.acme.com to resolve to %s, got %+v (err=%v)", app.ID, got, err)
	}

	// Rolled-back transaction MUST NOT evict existing cache entries
	evictsBeforeRollback := cache.evictCalls.Load()
	rollbackTx := &failingTxRunner{inner: txRunner, failAfter: true}
	svcRollback := applications.NewService(applications.Dependencies{
		Store:     store,
		Authorizer: authz,
		Quota:     &stubQuotaChecker{},
		Cache:     cache,
		TxRunner:  rollbackTx,
		Encryptor: mustEncryptor(t),
	})
	if _, err := svcRollback.UpdateApp(ctx, "admin", app.ID, applications.UpdateAppRequest{
		PrimaryDomain: strPtr("rolledback.acme.com"),
	}); err == nil {
		t.Fatalf("expected error from rolled-back tx")
	}
	if cache.evictCalls.Load() != evictsBeforeRollback {
		t.Fatalf("rolled-back tx must NOT evict cache entries (before=%d, after=%d)", evictsBeforeRollback, cache.evictCalls.Load())
	}
	// Cached v2.acme.com still resolves with 0 store calls
	store.getDomainCalls.Store(0)
	if got, err := svcTx.ResolveByDomain(ctx, "v2.acme.com"); err != nil || got.AppID != app.ID {
		t.Fatalf("cached domain after rollback: got %+v, err %v", got, err)
	}
	if store.getDomainCalls.Load() != 0 {
		t.Fatalf("expected 0 store calls after rolled-back update, got %d", store.getDomainCalls.Load())
	}
}

func TestManagedDBEngineAndAttachments(t *testing.T) {
	ctx := context.Background()
	store := &spyStore{MemoryStore: applications.NewMemoryStore()}
	cache := newSpyCache(time.Minute, 15*time.Second)
	txRunner := applications.NewMemoryTxRunner(store, cache)
	authz := newStubAuthorizer()
	authz.grant("admin", applications.ScopeFilter{All: true}, append(allAppPerms(), applications.PermDBEngineManage)...)
	authz.grant("zone-owner", applications.ScopeFilter{ZoneCascadeIDs: []string{"zone-1"}}, allAppPerms()...)
	authz.grant("other-owner", applications.ScopeFilter{ZoneCascadeIDs: []string{"zone-2"}}, allAppPerms()...)

	svc := applications.NewService(applications.Dependencies{
		Store:     store,
		Authorizer: authz,
		Quota:     &stubQuotaChecker{},
		Cache:     cache,
		TxRunner:  txRunner,
		Encryptor: mustEncryptor(t),
	})

	// Non-global_admin rejected for RegisterDBEngine
	if _, err := svc.RegisterDBEngine(ctx, "zone-owner", applications.RegisterDBEngineRequest{
		Name: "pg-main", EngineType: applications.DBEnginePostgres, AdminDSN: "postgres://admin:secret@10.0.0.5:5432/postgres",
	}); !errors.Is(err, applications.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for non-admin RegisterDBEngine, got %v", err)
	}

	// Global admin succeeds and encrypts DSN at rest
	engine, err := svc.RegisterDBEngine(ctx, "admin", applications.RegisterDBEngineRequest{
		Name: "pg-main", EngineType: applications.DBEnginePostgres, AdminDSN: "postgres://admin:secret@10.0.0.5:5432/postgres",
	})
	if err != nil {
		t.Fatalf("RegisterDBEngine: %v", err)
	}
	if engine.MaskedAdminDSN != "********" {
		t.Fatalf("expected masked admin DSN, got %q", engine.MaskedAdminDSN)
	}
	rawEnc, err := store.GetDBEngineCiphertext(ctx, engine.ID)
	if err != nil {
		t.Fatalf("GetDBEngineCiphertext: %v", err)
	}
	if string(rawEnc) == "postgres://admin:secret@10.0.0.5:5432/postgres" {
		t.Fatalf("admin DSN stored in plaintext!")
	}

	app, err := svc.CreateApp(ctx, "zone-owner", applications.CreateAppRequest{
		Name: "App With DB", Slug: "app-db", ZoneID: "zone-1",
		TargetNodeID: "node-1", ProviderID: "php", RuntimeVersion: "8.3", Port: 15000, PrimaryDomain: "db.acme.com",
	})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	// Cross-scope AttachDB returns ErrNotFound
	if _, err := svc.AttachDB(ctx, "other-owner", app.ID, applications.AttachDBRequest{
		EngineID: engine.ID, LogicalDBName: "app_db_prod", DBUser: "app_user", EnvPrefix: "DATABASE",
		ConnectionDSN: "postgres://app_user:pw@10.0.0.5:5432/app_db_prod",
	}); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("cross-scope AttachDB: expected ErrNotFound, got %v", err)
	}

	// Authorized AttachDB succeeds
	att, err := svc.AttachDB(ctx, "zone-owner", app.ID, applications.AttachDBRequest{
		EngineID: engine.ID, LogicalDBName: "app_db_prod", DBUser: "app_user", EnvPrefix: "DATABASE",
		ConnectionDSN: "postgres://app_user:pw@10.0.0.5:5432/app_db_prod",
	})
	if err != nil {
		t.Fatalf("AttachDB: %v", err)
	}
	if att.AppID != app.ID || att.EngineID != engine.ID || att.MaskedDSN != "********" {
		t.Fatalf("unexpected attachment: %+v", att)
	}
	atts, err := svc.ListDBAttachments(ctx, "zone-owner", app.ID)
	if err != nil || len(atts) != 1 || atts[0].ID != att.ID {
		t.Fatalf("ListDBAttachments: got %+v, err %v", atts, err)
	}
}

func TestRunPreflightChecks(t *testing.T) {
	ctx := context.Background()
	authz := newStubAuthorizer()
	authz.grant("zone-owner", applications.ScopeFilter{ZoneCascadeIDs: []string{"zone-1"}}, allAppPerms()...)
	quota := &stubQuotaChecker{}
	nodes := &stubNodeLookup{nodes: map[string]applications.NodeInfo{
		"node-both":    {ID: "node-both", Role: "both", Status: "online", AllowedZoneIDs: []string{"zone-1"}},
		"node-build":   {ID: "node-build", Role: "build", Status: "online", AllowedZoneIDs: []string{"zone-1"}},
		"node-runtime": {ID: "node-runtime", Role: "runtime", Status: "online", AllowedZoneIDs: []string{"zone-1"}},
		"node-other":   {ID: "node-other", Role: "both", Status: "online", AllowedZoneIDs: []string{"zone-2"}},
	}}
	rt := &stubRuntimeCatalog{installed: map[string]bool{
		"node-both|nodejs|22.14.0":   true,
		"node-build|dotnet|9.0-sdk":  true,
		"node-runtime|dotnet|9.0":    true,
	}}

	svc := applications.NewService(applications.Dependencies{
		Store:     applications.NewMemoryStore(),
		Authorizer: authz,
		Quota:     quota,
		Nodes:     nodes,
		Runtimes:  rt,
		Encryptor: mustEncryptor(t),
	})

	// Happy path
	rep, err := svc.RunPreflight(ctx, "zone-owner", applications.PreflightRequest{
		ZoneID: "zone-1", TargetNodeID: "node-both", ProviderID: "nodejs", RuntimeVersion: "22.14.0",
		PrimaryDomain: "web.acme.com", Port: 18080,
		Quota: applications.QuotaRequest{Apps: 1, CPUMillicores: 500, MemoryMB: 512, DiskGB: 5},
	})
	if err != nil {
		t.Fatalf("RunPreflight happy: %v", err)
	}
	if !rep.Ready || len(rep.Checks) != 6 {
		t.Fatalf("expected Ready=true with 6 checks, got %+v", rep)
	}

	// Unauthorized scope short-circuits fail-closed without probing domain/quota
	quota.domainCalls.Store(0)
	quota.quotaCalls.Store(0)
	rep, err = svc.RunPreflight(ctx, "zone-owner", applications.PreflightRequest{
		ZoneID: "zone-2", TargetNodeID: "node-other", ProviderID: "nodejs", RuntimeVersion: "22.14.0",
		PrimaryDomain: "x.other.com", Port: 18080,
	})
	if err != nil {
		t.Fatalf("RunPreflight unauth: %v", err)
	}
	if rep.Ready || len(rep.Checks) != 1 || rep.Checks[0].Name != "scope_auth" || rep.Checks[0].Passed {
		t.Fatalf("expected fail-closed single scope_auth failure, got %+v", rep)
	}
	if quota.domainCalls.Load() != 0 || quota.quotaCalls.Load() != 0 {
		t.Fatalf("unauthorized preflight must not probe downstream domain/quota checkers")
	}

	// Failing domain, node assignment, runtime presence, port validity, quota headroom
	quota.domainErr = errors.New("domain not whitelisted")
	quota.quotaErr = errors.New("memory quota exceeded")
	rep, err = svc.RunPreflight(ctx, "zone-owner", applications.PreflightRequest{
		ZoneID: "zone-1", TargetNodeID: "node-other", ProviderID: "nodejs", RuntimeVersion: "99.0.0",
		PrimaryDomain: "evil.org", Port: 80,
		Quota: applications.QuotaRequest{Apps: 1, MemoryMB: 999999},
	})
	if err != nil {
		t.Fatalf("RunPreflight failures: %v", err)
	}
	if rep.Ready {
		t.Fatalf("expected Ready=false, got true: %+v", rep)
	}
	failed := make(map[string]bool)
	for _, ch := range rep.Checks {
		if !ch.Passed {
			failed[ch.Name] = true
		}
	}
	for _, want := range []string{"domain_ownership", "node_assignment", "runtime_presence", "port_validity", "quota_headroom"} {
		if !failed[want] {
			t.Fatalf("expected check %q to fail; report=%+v", want, rep)
		}
	}

	// Split build & runtime nodes
	quota.domainErr = nil
	quota.quotaErr = nil
	rep, err = svc.RunPreflight(ctx, "zone-owner", applications.PreflightRequest{
		ZoneID: "zone-1", BuildNodeID: "node-build", TargetNodeID: "node-runtime",
		ProviderID: "dotnet", RuntimeVersion: "9.0", PrimaryDomain: "api.acme.com", Port: 20000,
	})
	if err != nil {
		t.Fatalf("RunPreflight split: %v", err)
	}
	if !rep.Ready {
		t.Fatalf("expected split build/runtime preflight ready, got %+v", rep)
	}
}

func TestCountDependentApps(t *testing.T) {
	ctx := context.Background()
	store := applications.NewMemoryStore()
	authz := newStubAuthorizer()
	authz.grant("admin", applications.ScopeFilter{All: true}, allAppPerms()...)

	svc := applications.NewService(applications.Dependencies{
		Store:     store,
		Authorizer: authz,
		Quota:     &stubQuotaChecker{},
		Encryptor: mustEncryptor(t),
	})

	a1, _ := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "Active PHP", Slug: "a1", ZoneID: "zone-1",
		TargetNodeID: "node-1", ProviderID: "php", RuntimeVersion: "8.3", Port: 16001, PrimaryDomain: "a1.acme.com",
	})
	a2, _ := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "Paused PHP", Slug: "a2", ZoneID: "zone-1",
		TargetNodeID: "node-1", ProviderID: "php", RuntimeVersion: "8.3", Port: 16002, PrimaryDomain: "a2.acme.com",
	})
	_, _ = svc.UpdateApp(ctx, "admin", a2.ID, applications.UpdateAppRequest{Status: ptrStatus(applications.AppStatusPaused)})

	a3, _ := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "Stopped PHP", Slug: "a3", ZoneID: "zone-1",
		TargetNodeID: "node-1", ProviderID: "php", RuntimeVersion: "8.3", Port: 16003, PrimaryDomain: "a3.acme.com",
	})
	_, _ = svc.UpdateApp(ctx, "admin", a3.ID, applications.UpdateAppRequest{Status: ptrStatus(applications.AppStatusStopped)})

	// Different version
	_, _ = svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "PHP 8.4", Slug: "a4", ZoneID: "zone-1",
		TargetNodeID: "node-1", ProviderID: "php", RuntimeVersion: "8.4", Port: 16004, PrimaryDomain: "a4.acme.com",
	})

	ids, err := svc.CountDependentApps(ctx, "node-1", "php", "8.3")
	if err != nil {
		t.Fatalf("CountDependentApps: %v", err)
	}
	want := []string{a1.ID, a2.ID}
	sort.Strings(want)
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("CountDependentApps: got %v, want %v", ids, want)
	}
}

func ptrStatus(s applications.AppStatus) *applications.AppStatus { return &s }

func TestCloneToStagingEnforcesScopeIsolationQuotaAndPostCommitEviction(t *testing.T) {
	ctx := context.Background()
	store := &spyStore{MemoryStore: applications.NewMemoryStore()}
	cache := newSpyCache(time.Minute, 15*time.Second)
	txRunner := applications.NewMemoryTxRunner(store, cache)
	authz := newStubAuthorizer()
	quota := &stubQuotaChecker{}
	enc := mustEncryptor(t)

	authz.grant("admin", applications.ScopeFilter{All: true}, append(allAppPerms(), applications.PermDBEngineManage)...)
	authz.grant("sub1-owner", applications.ScopeFilter{
		SubzoneOnly: []applications.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}},
	}, allAppPerms()...)
	authz.grant("zone1-only", applications.ScopeFilter{ZoneOnlyIDs: []string{"zone-1"}}, allAppPerms()...)
	authz.grant("sub1-viewer", applications.ScopeFilter{
		SubzoneOnly: []applications.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}},
	}, applications.PermAppsRead)

	var evictsInsideTx int64
	wrappedTx := &failingTxRunner{
		inner: txRunner,
		onBefore: func() {
			evictsInsideTx = cache.evictCalls.Load()
		},
	}

	nodes := &stubNodeLookup{nodes: map[string]applications.NodeInfo{
		"node-1":       {ID: "node-1", Role: "both", Status: "online", AllowedZoneIDs: []string{"zone-1"}},
		"node-build":   {ID: "node-build", Role: "build", Status: "online", AllowedZoneIDs: []string{"zone-1"}},
		"node-rt-z1":   {ID: "node-rt-z1", Role: "runtime", Status: "online", AllowedZoneIDs: []string{"zone-1"}},
		"node-zone2":   {ID: "node-zone2", Role: "both", Status: "online", AllowedZoneIDs: []string{"zone-2"}},
		"node-offline": {ID: "node-offline", Role: "both", Status: "offline", AllowedZoneIDs: []string{"zone-1"}},
	}}

	svc := applications.NewService(applications.Dependencies{
		Store:      store,
		Authorizer: authz,
		Quota:      quota,
		Nodes:      nodes,
		Cache:      cache,
		TxRunner:   wrappedTx,
		Encryptor:  enc,
	})

	engine, err := svc.RegisterDBEngine(ctx, "admin", applications.RegisterDBEngineRequest{
		Name:       "pg-shared",
		EngineType: applications.DBEnginePostgres,
		Host:       "10.0.0.10:5432",
		AdminDSN:   "postgres://admin:secret@10.0.0.10:5432/postgres",
	})
	if err != nil {
		t.Fatalf("RegisterDBEngine: %v", err)
	}

	prodApp, err := svc.CreateApp(ctx, "sub1-owner", applications.CreateAppRequest{
		Name:            "Billing API",
		Slug:            "billing-api",
		ZoneID:          "zone-1",
		SubzoneID:       strPtr("sub-1"),
		TargetNodeID:    "node-1",
		BuildNodeID:     "node-build",
		ProviderID:      "php",
		RuntimeVersion:  "8.3.20",
		MigrationPolicy: applications.MigrationPolicyManualOnly,
		Port:            18100,
		PrimaryDomain:   "billing.s1.acme.com",
		Resources:       applications.ResourceLimits{CPUMillicores: 500, MemoryMB: 512, DiskGB: 5, TasksMax: 128},
	})
	if err != nil {
		t.Fatalf("CreateApp prod: %v", err)
	}
	if err := svc.SetSecrets(ctx, "sub1-owner", prodApp.ID, map[string]string{
		"APP_KEY":     "prod-app-key-123",
		"STRIPE_MODE": "live",
	}); err != nil {
		t.Fatalf("SetSecrets prod: %v", err)
	}
	if _, err := svc.AttachDB(ctx, "sub1-owner", prodApp.ID, applications.AttachDBRequest{
		EngineID:      engine.ID,
		LogicalDBName: "billing_prod",
		DBUser:        "billing_prod_u",
		EnvPrefix:     "DATABASE",
		ConnectionDSN: "postgres://billing_prod_u:pw@10.0.0.10:5432/billing_prod",
	}); err != nil {
		t.Fatalf("AttachDB prod: %v", err)
	}

	// 1. Fail-closed 404 for out-of-scope caller (zone_only cannot access child subzone).
	if _, err := svc.CloneToStaging(ctx, "zone1-only", prodApp.ID, applications.CloneToStagingRequest{
		PrimaryDomain: "staging-billing.s1.acme.com",
	}); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("out-of-scope CloneToStaging expected ErrNotFound, got %v", err)
	}

	// 2. Fail-closed 403 for in-scope viewer lacking PermAppsWrite.
	if _, err := svc.CloneToStaging(ctx, "sub1-viewer", prodApp.ID, applications.CloneToStagingRequest{
		PrimaryDomain: "staging-billing.s1.acme.com",
	}); !errors.Is(err, applications.ErrForbidden) {
		t.Fatalf("viewer CloneToStaging expected ErrForbidden, got %v", err)
	}

	// 3. Domain overlapping prodApp rejected with ErrConflict.
	if _, err := svc.CloneToStaging(ctx, "sub1-owner", prodApp.ID, applications.CloneToStagingRequest{
		PrimaryDomain: "billing.s1.acme.com",
	}); !errors.Is(err, applications.ErrConflict) {
		t.Fatalf("overlapping staging domain expected ErrConflict, got %v", err)
	}

	// 3b. Reusing exact same localhost port on same target node rejected with ErrConflict.
	if _, err := svc.CloneToStaging(ctx, "sub1-owner", prodApp.ID, applications.CloneToStagingRequest{
		PrimaryDomain: "port-clash.s1.acme.com",
		Port:          prodApp.Port,
	}); !errors.Is(err, applications.ErrConflict) {
		t.Fatalf("same-node staging port collision expected ErrConflict, got %v", err)
	}

	// 4. Out-of-scope domain rejected by VerifyDomainAllowed -> ErrForbidden.
	quota.domainErr = errors.New("domain not allowed for subzone")
	if _, err := svc.CloneToStaging(ctx, "sub1-owner", prodApp.ID, applications.CloneToStagingRequest{
		PrimaryDomain: "evil.other.com",
	}); !errors.Is(err, applications.ErrForbidden) {
		t.Fatalf("disallowed staging domain expected ErrForbidden, got %v", err)
	}
	quota.domainErr = nil

	// 5. Quota exhaustion rejected -> ErrQuotaExceeded.
	quota.quotaErr = errors.New("subzone memory quota exceeded")
	if _, err := svc.CloneToStaging(ctx, "sub1-owner", prodApp.ID, applications.CloneToStagingRequest{
		PrimaryDomain: "staging-billing.s1.acme.com",
	}); !errors.Is(err, applications.ErrQuotaExceeded) {
		t.Fatalf("quota exceeded CloneToStaging expected ErrQuotaExceeded, got %v", err)
	}
	quota.quotaErr = nil

	// 6. Reject sharing production's exact same logical database!
	if _, err := svc.CloneToStaging(ctx, "sub1-owner", prodApp.ID, applications.CloneToStagingRequest{
		PrimaryDomain: "staging-billing.s1.acme.com",
		DBAttachment: &applications.AttachDBRequest{
			EngineID:      engine.ID,
			LogicalDBName: "billing_prod",
			DBUser:        "billing_stg_u",
			EnvPrefix:     "DATABASE",
			ConnectionDSN: "postgres://billing_stg_u:pw@10.0.0.10:5432/billing_prod",
		},
	}); !errors.Is(err, applications.ErrInvalidInput) {
		t.Fatalf("reusing prod logical DB in staging expected ErrInvalidInput, got %v", err)
	}

	// 6b. Node override validation: reject cross-zone nodes (ErrForbidden), missing nodes (ErrNotFound),
	// offline or role-mismatched nodes (ErrInvalidInput).
	if _, err := svc.CloneToStaging(ctx, "sub1-owner", prodApp.ID, applications.CloneToStagingRequest{
		PrimaryDomain: "cross-node-stg.s1.acme.com",
		TargetNodeID:  "node-zone2",
	}); !errors.Is(err, applications.ErrForbidden) {
		t.Fatalf("cross-zone TargetNodeID override expected ErrForbidden, got %v", err)
	}
	if _, err := svc.CloneToStaging(ctx, "sub1-owner", prodApp.ID, applications.CloneToStagingRequest{
		PrimaryDomain: "cross-bnode-stg.s1.acme.com",
		BuildNodeID:   "node-zone2",
	}); !errors.Is(err, applications.ErrForbidden) {
		t.Fatalf("cross-zone BuildNodeID override expected ErrForbidden, got %v", err)
	}
	if _, err := svc.CloneToStaging(ctx, "sub1-owner", prodApp.ID, applications.CloneToStagingRequest{
		PrimaryDomain: "missing-node-stg.s1.acme.com",
		TargetNodeID:  "node-does-not-exist",
	}); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("nonexistent TargetNodeID override expected ErrNotFound, got %v", err)
	}
	if _, err := svc.CloneToStaging(ctx, "sub1-owner", prodApp.ID, applications.CloneToStagingRequest{
		PrimaryDomain: "offline-node-stg.s1.acme.com",
		TargetNodeID:  "node-offline",
	}); !errors.Is(err, applications.ErrInvalidInput) {
		t.Fatalf("offline TargetNodeID override expected ErrInvalidInput, got %v", err)
	}
	if _, err := svc.CloneToStaging(ctx, "sub1-owner", prodApp.ID, applications.CloneToStagingRequest{
		PrimaryDomain: "role-bad-target-stg.s1.acme.com",
		TargetNodeID:  "node-build",
	}); !errors.Is(err, applications.ErrInvalidInput) {
		t.Fatalf("build-only TargetNodeID override expected ErrInvalidInput, got %v", err)
	}
	if _, err := svc.CloneToStaging(ctx, "sub1-owner", prodApp.ID, applications.CloneToStagingRequest{
		PrimaryDomain: "role-bad-build-stg.s1.acme.com",
		BuildNodeID:   "node-rt-z1",
	}); !errors.Is(err, applications.ErrInvalidInput) {
		t.Fatalf("runtime-only BuildNodeID override expected ErrInvalidInput, got %v", err)
	}

	// Prime negative domain cache for staging domain to verify post-commit eviction clears it!
	if _, err := svc.ResolveByDomain(ctx, "staging-billing.s1.acme.com"); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("expected staging domain initially missing, got %v", err)
	}
	evictsBefore := cache.evictCalls.Load()

	// 7. Happy-path CloneToStaging with isolated staging domain, separate logical DB, and cloned+overridden AES-256-GCM secrets.
	stagingApp, err := svc.CloneToStaging(ctx, "sub1-owner", prodApp.ID, applications.CloneToStagingRequest{
		PrimaryDomain: "staging-billing.s1.acme.com",
		Port:          18101,
		CloneSecrets:  true,
		Secrets: map[string]string{
			"STRIPE_MODE": "sandbox",
			"STAGING_TAG": "preview",
		},
		DBAttachment: &applications.AttachDBRequest{
			EngineID:      engine.ID,
			LogicalDBName: "billing_staging",
			DBUser:        "billing_stg_u",
			EnvPrefix:     "DATABASE",
			ConnectionDSN: "postgres://billing_stg_u:pw@10.0.0.10:5432/billing_staging",
		},
	})
	if err != nil {
		t.Fatalf("CloneToStaging happy path: %v", err)
	}
	if stagingApp.ZoneID != prodApp.ZoneID || stagingApp.SubzoneID == nil || *stagingApp.SubzoneID != "sub-1" {
		t.Fatalf("staging scope mismatch: got zone=%q subzone=%v", stagingApp.ZoneID, stagingApp.SubzoneID)
	}
	if stagingApp.StagingOfAppID == nil || *stagingApp.StagingOfAppID != prodApp.ID {
		t.Fatalf("expected StagingOfAppID=%q, got %v", prodApp.ID, stagingApp.StagingOfAppID)
	}
	if stagingApp.PrimaryDomain != "staging-billing.s1.acme.com" || stagingApp.Port != 18101 {
		t.Fatalf("unexpected staging domain/port: %+v", stagingApp)
	}
	if stagingApp.ProviderID != prodApp.ProviderID || stagingApp.RuntimeVersion != prodApp.RuntimeVersion {
		t.Fatalf("expected runtime inherited from prod, got %+v", stagingApp)
	}

	// Post-commit eviction check: 0 evictions inside tx, evicted strictly after commit!
	if evictsInsideTx != evictsBefore {
		t.Fatalf("eviction happened BEFORE commit (%d -> %d)", evictsBefore, evictsInsideTx)
	}
	if cache.evictCalls.Load() <= evictsBefore {
		t.Fatal("expected post-commit cache eviction after CloneToStaging")
	}
	// Staging domain now resolves cleanly (negative cache entry was evicted!).
	route, err := svc.ResolveByDomain(ctx, "staging-billing.s1.acme.com")
	if err != nil || route.AppID != stagingApp.ID {
		t.Fatalf("expected staging domain to resolve to %s, got %+v err=%v", stagingApp.ID, route, err)
	}

	// Verify separate AES-256-GCM ciphertexts and merged overrides.
	stgPlain, err := svc.GetDecryptedSecrets(ctx, "sub1-owner", stagingApp.ID)
	if err != nil {
		t.Fatalf("GetDecryptedSecrets staging: %v", err)
	}
	if stgPlain["APP_KEY"] != "prod-app-key-123" || stgPlain["STRIPE_MODE"] != "sandbox" || stgPlain["STAGING_TAG"] != "preview" {
		t.Fatalf("unexpected staging secrets: %+v", stgPlain)
	}
	prodSecRecs, _ := store.ListSecretRecords(ctx, prodApp.ID)
	stgSecRecs, _ := store.ListSecretRecords(ctx, stagingApp.ID)
	for _, ps := range prodSecRecs {
		for _, ss := range stgSecRecs {
			if ps.Key == ss.Key && bytes.Equal(ps.Ciphertext, ss.Ciphertext) {
				t.Fatalf("staging secret %q reused identical ciphertext bytes as prod!", ps.Key)
			}
		}
	}

	// Verify separate logical DB attachment persisted.
	stgAtts, err := svc.ListDBAttachments(ctx, "sub1-owner", stagingApp.ID)
	if err != nil || len(stgAtts) != 1 || stgAtts[0].LogicalDBName != "billing_staging" {
		t.Fatalf("unexpected staging DB attachments: %+v err=%v", stgAtts, err)
	}

	// 8. Cannot clone a staging app into a nested staging app.
	if _, err := svc.CloneToStaging(ctx, "sub1-owner", stagingApp.ID, applications.CloneToStagingRequest{
		PrimaryDomain: "nested-staging.s1.acme.com",
	}); !errors.Is(err, applications.ErrInvalidInput) {
		t.Fatalf("nested CloneToStaging expected ErrInvalidInput, got %v", err)
	}

	// 9. Rolled-back transaction discards evictions and leaves no partial staging app.
	evictsBeforeRB := cache.evictCalls.Load()
	svcRollback := applications.NewService(applications.Dependencies{
		Store:      store,
		Authorizer: authz,
		Quota:      quota,
		Cache:      cache,
		TxRunner:   &failingTxRunner{inner: txRunner, failAfter: true},
		Encryptor:  enc,
	})
	if _, err := svcRollback.CloneToStaging(ctx, "sub1-owner", prodApp.ID, applications.CloneToStagingRequest{
		Slug:          "billing-api-stg-rb",
		PrimaryDomain: "staging-rb.s1.acme.com",
	}); err == nil {
		t.Fatal("expected error from rolled-back CloneToStaging tx")
	}
	if cache.evictCalls.Load() != evictsBeforeRB {
		t.Fatalf("rolled-back CloneToStaging must NOT evict cache (%d -> %d)", evictsBeforeRB, cache.evictCalls.Load())
	}

	// 10. HTTP route POST /api/v1/apps/{id}/staging/clone returns 201 + no-store + fail-closed 404.
	mux := http.NewServeMux()
	appshttp.RegisterRoutes(mux, svc)

	send := func(userID, appID string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(body)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/apps/"+appID+"/staging/clone", &buf)
		if userID != "" {
			req = req.WithContext(httpkit.WithPrincipal(req.Context(), httpkit.Principal{UserID: userID}))
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	rec404 := send("zone1-only", prodApp.ID, applications.CloneToStagingRequest{
		Slug:          "unauth-stg",
		PrimaryDomain: "unauth-stg.s1.acme.com",
	})
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("HTTP out-of-scope staging clone expected 404, got %d: %s", rec404.Code, rec404.Body.String())
	}

	rec201 := send("sub1-owner", prodApp.ID, applications.CloneToStagingRequest{
		Slug:          "billing-api-stg-http",
		PrimaryDomain: "staging-http.s1.acme.com",
		Port:          18102,
	})
	if rec201.Code != http.StatusCreated {
		t.Fatalf("HTTP staging clone expected 201, got %d: %s", rec201.Code, rec201.Body.String())
	}
	if cc := rec201.Header().Get("Cache-Control"); cc != "no-store, max-age=0" {
		t.Fatalf("HTTP staging clone expected no-store, got %q", cc)
	}
	var clonedHTTP applications.AppSpec
	if err := json.Unmarshal(rec201.Body.Bytes(), &clonedHTTP); err != nil {
		t.Fatalf("decode cloned app: %v", err)
	}
	if clonedHTTP.StagingOfAppID == nil || *clonedHTTP.StagingOfAppID != prodApp.ID {
		t.Fatalf("HTTP cloned app missing StagingOfAppID=%q: %+v", prodApp.ID, clonedHTTP)
	}
}

type spyNginxDecommissioner struct {
	mu    sync.Mutex
	calls []struct {
		nodeID string
		appID  string
	}
	err        error
	onCallHook func()
}

func (s *spyNginxDecommissioner) RemoveAppVhost(_ context.Context, nodeID, appID string) error {
	if s.onCallHook != nil {
		s.onCallHook()
	}
	s.mu.Lock()
	s.calls = append(s.calls, struct {
		nodeID string
		appID  string
	}{nodeID: nodeID, appID: appID})
	err := s.err
	s.mu.Unlock()
	return err
}

func TestDeleteAppInvokesOptionalNginxDecommissionerPostCommit(t *testing.T) {
	ctx := context.Background()
	store := &spyStore{MemoryStore: applications.NewMemoryStore()}
	cache := newSpyCache(time.Minute, 15*time.Second)
	txRunner := applications.NewMemoryTxRunner(store, cache)
	authz := newStubAuthorizer()
	authz.grant("admin", applications.ScopeFilter{All: true}, allAppPerms()...)

	var appPresentDuringCleanup bool
	decomm := &spyNginxDecommissioner{
		onCallHook: func() {
			_, err := store.GetApp(ctx, "app_check")
			appPresentDuringCleanup = err == nil
		},
	}

	svc := applications.NewService(applications.Dependencies{
		Store:               store,
		Authorizer:          authz,
		Quota:               &stubQuotaChecker{},
		Cache:               cache,
		TxRunner:            txRunner,
		Encryptor:           mustEncryptor(t),
		NginxDecommissioner: decomm,
	})

	// 1. Delete invokes RemoveAppVhost strictly after DB commit.
	app1, err := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "Decomm App", Slug: "decomm-app", ZoneID: "zone-1",
		TargetNodeID: "node-1", ProviderID: "go", Port: 15000, PrimaryDomain: "decomm.acme.com",
	})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	decomm.onCallHook = func() {
		_, err := store.GetApp(ctx, app1.ID)
		appPresentDuringCleanup = err == nil
	}
	if err := svc.DeleteApp(ctx, "admin", app1.ID); err != nil {
		t.Fatalf("DeleteApp: %v", err)
	}
	if appPresentDuringCleanup {
		t.Fatalf("expected app to be deleted from DB before RemoveAppVhost ran")
	}
	if len(decomm.calls) != 1 || decomm.calls[0].nodeID != "node-1" || decomm.calls[0].appID != app1.ID {
		t.Fatalf("unexpected RemoveAppVhost calls: %+v", decomm.calls)
	}

	// 2. Node unavailable during cleanup is non-fatal (DB delete stays committed).
	app2, err := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "Decomm Offline", Slug: "decomm-offline", ZoneID: "zone-1",
		TargetNodeID: "node-offline", ProviderID: "go", Port: 15001, PrimaryDomain: "offline.acme.com",
	})
	if err != nil {
		t.Fatalf("CreateApp 2: %v", err)
	}
	decomm.calls = nil
	decomm.onCallHook = nil
	decomm.err = errors.New("node unavailable")
	if err := svc.DeleteApp(ctx, "admin", app2.ID); err != nil {
		t.Fatalf("DeleteApp should ignore decommission failure, got %v", err)
	}
	if len(decomm.calls) != 1 || decomm.calls[0].appID != app2.ID {
		t.Fatalf("expected RemoveAppVhost called once on offline node, got %+v", decomm.calls)
	}
	if _, err := store.GetApp(ctx, app2.ID); !errors.Is(err, applications.ErrNotFound) {
		t.Fatalf("expected app2 deleted despite node unavailable, got err=%v", err)
	}

	// 3. Rolled-back DB delete MUST NOT invoke RemoveAppVhost.
	app3, err := svc.CreateApp(ctx, "admin", applications.CreateAppRequest{
		Name: "Decomm Rollback", Slug: "decomm-rb", ZoneID: "zone-1",
		TargetNodeID: "node-1", ProviderID: "go", Port: 15002, PrimaryDomain: "rb.acme.com",
	})
	if err != nil {
		t.Fatalf("CreateApp 3: %v", err)
	}
	decomm.calls = nil
	decomm.err = nil
	svcRB := applications.NewService(applications.Dependencies{
		Store:               store,
		Authorizer:          authz,
		Quota:               &stubQuotaChecker{},
		Cache:               cache,
		TxRunner:            &failingTxRunner{inner: txRunner, failAfter: true},
		Encryptor:           mustEncryptor(t),
		NginxDecommissioner: decomm,
	})
	if err := svcRB.DeleteApp(ctx, "admin", app3.ID); err == nil {
		t.Fatal("expected error from rolled-back DeleteApp")
	}
	if len(decomm.calls) != 0 {
		t.Fatalf("RemoveAppVhost must NOT be called when DB delete rolls back, got %+v", decomm.calls)
	}
}
