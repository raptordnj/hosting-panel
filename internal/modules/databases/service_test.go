package databases_test

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/databases"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

type stubAuthorizer struct {
	scopes map[string]databases.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *stubAuthorizer) AllowedScope(_ context.Context, userID string) (databases.ScopeFilter, error) {
	return a.scopes[userID].Clone(), nil
}

func (a *stubAuthorizer) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	sf := a.scopes[userID]
	if !sf.Allows(zoneID, subzoneID) {
		return false, nil
	}
	return a.perms[userID][perm], nil
}

type stubApps map[string]databases.AppScope

func (a stubApps) GetAppScope(_ context.Context, appID string) (databases.AppScope, error) {
	sc, ok := a[appID]
	if !ok {
		return databases.AppScope{}, databases.ErrNotFound
	}
	return sc.Clone(), nil
}

type recordingNodeAgent struct {
	mu             sync.Mutex
	provisionCalls []*agentv1.ProvisionDatabaseRequest
	dropCalls      []*agentv1.DropDatabaseRequest
	dumpCalls      []*agentv1.DumpDatabaseRequest
	restoreCalls   []*agentv1.RestoreDatabaseRequest
	provisionErr   error
	dropErr        error
	dumpErr        error
	restoreErr     error
}

func (r *recordingNodeAgent) ProvisionDatabase(_ context.Context, _ string, req *agentv1.ProvisionDatabaseRequest) (*agentv1.ProvisionDatabaseResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.provisionCalls = append(r.provisionCalls, req)
	if r.provisionErr != nil {
		return nil, r.provisionErr
	}
	return &agentv1.ProvisionDatabaseResponse{
		DatabaseName: req.GetDatabaseName(),
		Username:     req.GetUsername(),
		Host:         req.GetHost(),
		Port:         req.GetPort(),
		Created:      true,
	}, nil
}

func (r *recordingNodeAgent) DropDatabase(_ context.Context, _ string, req *agentv1.DropDatabaseRequest) (*agentv1.DropDatabaseResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dropCalls = append(r.dropCalls, req)
	if r.dropErr != nil {
		return nil, r.dropErr
	}
	return &agentv1.DropDatabaseResponse{Dropped: true}, nil
}

func (r *recordingNodeAgent) DumpDatabase(_ context.Context, _ string, req *agentv1.DumpDatabaseRequest) (*agentv1.DumpDatabaseResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dumpCalls = append(r.dumpCalls, req)
	if r.dumpErr != nil {
		return nil, r.dumpErr
	}
	outPath := req.GetOutputPath()
	if outPath == "" {
		outPath = "/var/lib/hosting-panel/dumps/" + req.GetAppId() + "/" + req.GetDatabaseName() + ".sql.gz"
	}
	return &agentv1.DumpDatabaseResponse{
		OutputPath: outPath,
		SizeBytes:  4096,
		Sha256:     strings.Repeat("a", 64),
		DurationMs: 42,
	}, nil
}

func (r *recordingNodeAgent) RestoreDatabase(_ context.Context, _ string, req *agentv1.RestoreDatabaseRequest) (*agentv1.RestoreDatabaseResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.restoreCalls = append(r.restoreCalls, req)
	if r.restoreErr != nil {
		return nil, r.restoreErr
	}
	return &agentv1.RestoreDatabaseResponse{
		Restored:   true,
		DurationMs: 85,
		Message:    "restored cleanly",
	}, nil
}

type countingStore struct {
	*databases.MemoryStore
	listCalls atomic.Int64
	failNext  atomic.Bool
}

func (c *countingStore) ListAttachments(ctx context.Context, appID string) ([]databases.DatabaseAttachment, error) {
	c.listCalls.Add(1)
	return c.MemoryStore.ListAttachments(ctx, appID)
}

func (c *countingStore) CreateAttachment(ctx context.Context, rec databases.DatabaseAttachmentRecord) error {
	if c.failNext.Swap(false) {
		return errors.New("simulated persistence failure")
	}
	return c.MemoryStore.CreateAttachment(ctx, rec)
}

func newTestEnv(t *testing.T) (*databases.Service, *countingStore, *recordingNodeAgent, *crypto.Encryptor) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}

	sub1 := "sub-1"
	sub2 := "sub-2"
	apps := stubApps{
		"app-zone": {AppID: "app-zone", ZoneID: "zone-1", SubzoneID: nil, NodeID: "node-1"},
		"app-sub1": {AppID: "app-sub1", ZoneID: "zone-1", SubzoneID: &sub1, NodeID: "node-1"},
		"app-sub2": {AppID: "app-sub2", ZoneID: "zone-1", SubzoneID: &sub2, NodeID: "node-1"},
	}

	rw := map[string]bool{databases.PermAppsRead: true, databases.PermAppsWrite: true}
	ro := map[string]bool{databases.PermAppsRead: true}
	authz := &stubAuthorizer{
		scopes: map[string]databases.ScopeFilter{
			"admin":        {All: true},
			"zone-cascade": {ZoneCascadeIDs: []string{"zone-1"}},
			"zone-only":    {ZoneOnlyIDs: []string{"zone-1"}},
			"sub1-owner":   {SubzoneOnly: []databases.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"sub1-viewer":  {SubzoneOnly: []databases.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"no-scope":     {},
		},
		perms: map[string]map[string]bool{
			"admin":        rw,
			"zone-cascade": rw,
			"zone-only":    rw,
			"sub1-owner":   rw,
			"sub1-viewer":  ro,
			"no-scope":     rw,
		},
	}

	mem := databases.NewMemoryStore()
	store := &countingStore{MemoryStore: mem}
	cache := databases.NewMemoryDBCache(30*time.Second, 30*time.Second)
	agent := &recordingNodeAgent{}

	svc := databases.NewService(databases.Dependencies{
		Store:      store,
		Authorizer: authz,
		Apps:       apps,
		NodeAgent:  agent,
		Cache:      cache,
		TxRunner:   databases.NewMemoryTxRunner(mem, cache),
		Encryptor:  enc,
	})
	return svc, store, agent, enc
}

func TestIdentifierValidationAndEngines(t *testing.T) {
	svc, _, _, _ := newTestEnv(t)
	ctx := context.Background()

	badIdents := []string{
		"",
		"a",                         // too short (<2 chars)
		"1abc",                      // starts with digit
		"App_DB",                    // uppercase
		"app-db",                    // hyphen
		"app;drop",                  // SQL injection attempt
		"postgres",                  // reserved
		"template0",                 // reserved
		"template1",                 // reserved
		"mysql",                     // reserved
		"mariadb",                   // reserved
		"information_schema",        // reserved
		"root",                      // reserved
		"admin",                     // reserved
		strings.Repeat("a", 49),     // > 48 chars
	}
	for _, bad := range badIdents {
		if err := databases.ValidateIdentifier(bad); !errors.Is(err, databases.ErrInvalidInput) {
			t.Errorf("ValidateIdentifier(%q) = %v, want ErrInvalidInput", bad, err)
		}
	}

	// Invalid engine rejected
	if _, err := svc.CreateDatabase(ctx, "admin", "app-zone", databases.CreateDatabaseRequest{
		Engine:       "sqlite",
		DatabaseName: "valid_db",
		Username:     "valid_user",
	}); !errors.Is(err, databases.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unsupported engine, got %v", err)
	}

	// Valid engines: postgres, mysql, mariadb
	for _, tc := range []struct {
		engine   string
		dbName   string
		username string
		want     databases.EngineType
	}{
		{"postgres", "pg_app_db", "pg_app_user", databases.EnginePostgres},
		{"mysql", "my_app_db", "my_app_user", databases.EngineMySQL},
		{"mariadb", "ma_app_db", "ma_app_user", databases.EngineMariaDB},
	} {
		created, err := svc.CreateDatabase(ctx, "admin", "app-zone", databases.CreateDatabaseRequest{
			Engine:       tc.engine,
			DatabaseName: tc.dbName,
			Username:     tc.username,
		})
		if err != nil {
			t.Fatalf("CreateDatabase(%s): %v", tc.engine, err)
		}
		if created.Engine != tc.want {
			t.Errorf("engine = %q, want %q", created.Engine, tc.want)
		}
		if len(created.Password) < 32 {
			t.Errorf("expected strong random password >= 32 chars, got len=%d", len(created.Password))
		}
		if !strings.Contains(created.ConnectionDSN, created.Password) {
			t.Errorf("expected one-time ConnectionDSN to include raw password")
		}
		if strings.Contains(created.MaskedDSN, created.Password) || !strings.Contains(created.MaskedDSN, databases.MaskedPasswordToken) {
			t.Errorf("MaskedDSN leaked password or missing mask: %q", created.MaskedDSN)
		}
	}
}

func TestLifecycleEncryptMaskRotateDumpRestoreAndDrop(t *testing.T) {
	svc, store, agent, enc := newTestEnv(t)
	ctx := context.Background()

	created, err := svc.CreateDatabase(ctx, "sub1-owner", "app-sub1", databases.CreateDatabaseRequest{
		Engine:       "postgres",
		DatabaseName: "billing_db",
		Username:     "billing_user",
	})
	if err != nil {
		t.Fatalf("CreateDatabase: %v", err)
	}

	// Verify encrypted ciphertext at rest does not contain plaintext password and decrypts to exact DSN.
	storedRec, err := store.GetAttachment(ctx, "app-sub1", created.ID)
	if err != nil {
		t.Fatalf("GetAttachment: %v", err)
	}
	if strings.Contains(string(storedRec.ConnectionCiphertext), created.Password) {
		t.Fatalf("plaintext password found in ciphertext at rest!")
	}
	pt, err := enc.Decrypt(storedRec.ConnectionCiphertext)
	if err != nil {
		t.Fatalf("Decrypt stored DSN: %v", err)
	}
	if string(pt) != created.ConnectionDSN {
		t.Fatalf("decrypted DSN = %q, want %q", string(pt), created.ConnectionDSN)
	}

	// GET returns masked DSN only, never raw password.
	list, err := svc.ListDatabases(ctx, "sub1-owner", "app-sub1")
	if err != nil {
		t.Fatalf("ListDatabases: %v", err)
	}
	if len(list) != 1 || list[0].ID != created.ID {
		t.Fatalf("unexpected list: %+v", list)
	}
	if strings.Contains(list[0].MaskedDSN, created.Password) {
		t.Fatalf("raw password leaked in ListDatabases")
	}

	// Rotate password -> returns new one-time password, updates node-agent and encrypted ciphertext.
	rotated, err := svc.RotatePassword(ctx, "sub1-owner", "app-sub1", created.ID)
	if err != nil {
		t.Fatalf("RotatePassword: %v", err)
	}
	if rotated.Password == created.Password || len(rotated.Password) < 32 {
		t.Fatalf("rotated password invalid or unchanged")
	}
	if !strings.Contains(rotated.ConnectionDSN, rotated.Password) {
		t.Fatalf("rotated ConnectionDSN missing new password")
	}
	if strings.Contains(rotated.MaskedDSN, rotated.Password) {
		t.Fatalf("rotated MaskedDSN leaked password")
	}

	// DumpDatabase -> rejects unsafe/traversal/secrets paths; delegates default "" and clean custom
	// absolute paths to node-agent (authoritative --dumps-dir/<appId> containment guard).
	for _, badOut := range []string{
		"relative/dump.sql.gz",
		"/var/lib/hosting-panel/dumps/app-sub1/../app-sub2/pwn.sql.gz",
		"/var/lib/hosting-panel/dumps/app-sub1//pwn.sql.gz",
		"/etc/platform/secrets/app.env",
		"/etc/platform/secrets",
	} {
		if _, err := svc.DumpDatabase(ctx, "sub1-owner", "app-sub1", created.ID, databases.DumpDatabaseRequest{
			OutputPath: badOut,
		}); !errors.Is(err, databases.ErrInvalidInput) {
			t.Fatalf("DumpDatabase(output_path=%q) = %v, want ErrInvalidInput", badOut, err)
		}
	}
	dumpRes, err := svc.DumpDatabase(ctx, "sub1-owner", "app-sub1", created.ID, databases.DumpDatabaseRequest{})
	if err != nil {
		t.Fatalf("DumpDatabase: %v", err)
	}
	if !dumpRes.Gzip || dumpRes.SizeBytes != 4096 {
		t.Fatalf("unexpected dump result: %+v", dumpRes)
	}
	if len(agent.dumpCalls) != 1 || agent.dumpCalls[0].GetPassword() != rotated.Password || !agent.dumpCalls[0].GetGzip() || agent.dumpCalls[0].GetOutputPath() != "" {
		t.Fatalf("node-agent DumpDatabase call mismatch (expected delegated empty OutputPath): %+v", agent.dumpCalls)
	}
	customOut := "/custom/dumps/app-sub1/manual.sql.gz"
	if _, err := svc.DumpDatabase(ctx, "sub1-owner", "app-sub1", created.ID, databases.DumpDatabaseRequest{
		OutputPath: customOut,
	}); err != nil {
		t.Fatalf("DumpDatabase(custom output_path): %v", err)
	}
	if agent.dumpCalls[1].GetOutputPath() != customOut {
		t.Fatalf("expected custom output_path %q forwarded to node-agent, got %q", customOut, agent.dumpCalls[1].GetOutputPath())
	}

	// RestoreDatabase -> rejects relative, traversal, dirty, and secrets input paths + bad sha256.
	for _, badIn := range []string{
		"../etc/passwd",
		"/var/lib/hosting-panel/dumps/app-sub1/../app-sub2/secret.sql.gz",
		"/var/lib/hosting-panel/dumps/app-sub1//secret.sql.gz",
		"/etc/platform/secrets/app.env",
	} {
		if _, err := svc.RestoreDatabase(ctx, "sub1-owner", "app-sub1", created.ID, databases.RestoreDatabaseRequest{
			InputPath: badIn,
		}); !errors.Is(err, databases.ErrInvalidInput) {
			t.Fatalf("RestoreDatabase(input_path=%q) = %v, want ErrInvalidInput", badIn, err)
		}
	}
	if _, err := svc.RestoreDatabase(ctx, "sub1-owner", "app-sub1", created.ID, databases.RestoreDatabaseRequest{
		InputPath:      "/var/lib/hosting-panel/dumps/app-sub1/dump.sql.gz",
		ExpectedSHA256: "not-a-sha256",
	}); !errors.Is(err, databases.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad sha256, got %v", err)
	}
	restRes, err := svc.RestoreDatabase(ctx, "sub1-owner", "app-sub1", created.ID, databases.RestoreDatabaseRequest{
		InputPath:      dumpRes.OutputPath,
		ExpectedSHA256: dumpRes.SHA256,
	})
	if err != nil {
		t.Fatalf("RestoreDatabase: %v", err)
	}
	if !restRes.Restored {
		t.Fatalf("expected Restored=true")
	}

	// Internal ListBackupDatabaseSpecs returns decrypted credentials for backup orchestration.
	specs, err := svc.ListBackupDatabaseSpecs(ctx, "app-sub1")
	if err != nil || len(specs) != 1 || specs[0].GetPassword() != rotated.Password {
		t.Fatalf("ListBackupDatabaseSpecs = %+v, err=%v", specs, err)
	}

	// DeleteDatabase drops DB on node-agent and removes attachment.
	if err := svc.DeleteDatabase(ctx, "sub1-owner", "app-sub1", created.ID); err != nil {
		t.Fatalf("DeleteDatabase: %v", err)
	}
	if len(agent.dropCalls) != 1 || !agent.dropCalls[0].GetDropUser() {
		t.Fatalf("expected DropDatabase RPC with DropUser=true")
	}
	afterDrop, err := svc.ListDatabases(ctx, "sub1-owner", "app-sub1")
	if err != nil || len(afterDrop) != 0 {
		t.Fatalf("expected empty list after drop, got %+v, err=%v", afterDrop, err)
	}
}

func TestRBAC4ScopeAnd404IDOR(t *testing.T) {
	svc, _, _, _ := newTestEnv(t)
	ctx := context.Background()

	sub1DB, err := svc.CreateDatabase(ctx, "sub1-owner", "app-sub1", databases.CreateDatabaseRequest{
		Engine: "postgres", DatabaseName: "sub1_db", Username: "sub1_user",
	})
	if err != nil {
		t.Fatalf("seed sub1 db: %v", err)
	}

	// zone-only MUST NOT see subzone app (404 IDOR, NOT 403).
	if _, err := svc.ListDatabases(ctx, "zone-only", "app-sub1"); !errors.Is(err, databases.ErrNotFound) {
		t.Fatalf("zone-only ListDatabases(app-sub1) = %v, want ErrNotFound", err)
	}
	// sub1-owner MUST NOT see zone-level app or sibling sub2 app (404 IDOR).
	if _, err := svc.ListDatabases(ctx, "sub1-owner", "app-zone"); !errors.Is(err, databases.ErrNotFound) {
		t.Fatalf("sub1-owner ListDatabases(app-zone) = %v, want ErrNotFound", err)
	}
	if _, err := svc.ListDatabases(ctx, "sub1-owner", "app-sub2"); !errors.Is(err, databases.ErrNotFound) {
		t.Fatalf("sub1-owner ListDatabases(app-sub2) = %v, want ErrNotFound", err)
	}
	// Cross-app dbId IDOR: accessing sub1DB under app-zone by admin -> 404.
	if _, err := svc.RotatePassword(ctx, "admin", "app-zone", sub1DB.ID); !errors.Is(err, databases.ErrNotFound) {
		t.Fatalf("cross-app RotatePassword = %v, want ErrNotFound", err)
	}
	if err := svc.DeleteDatabase(ctx, "admin", "app-zone", sub1DB.ID); !errors.Is(err, databases.ErrNotFound) {
		t.Fatalf("cross-app DeleteDatabase = %v, want ErrNotFound", err)
	}
	// Viewer in sub-1 can read (200), but CANNOT create/rotate/dump/restore/delete (403 Forbidden).
	if list, err := svc.ListDatabases(ctx, "sub1-viewer", "app-sub1"); err != nil || len(list) != 1 {
		t.Fatalf("sub1-viewer ListDatabases = %v, err=%v", list, err)
	}
	if _, err := svc.CreateDatabase(ctx, "sub1-viewer", "app-sub1", databases.CreateDatabaseRequest{
		Engine: "postgres", DatabaseName: "viewer_db", Username: "viewer_user",
	}); !errors.Is(err, databases.ErrForbidden) {
		t.Fatalf("sub1-viewer CreateDatabase = %v, want ErrForbidden", err)
	}
	if _, err := svc.RotatePassword(ctx, "sub1-viewer", "app-sub1", sub1DB.ID); !errors.Is(err, databases.ErrForbidden) {
		t.Fatalf("sub1-viewer RotatePassword = %v, want ErrForbidden", err)
	}
	if err := svc.DeleteDatabase(ctx, "sub1-viewer", "app-sub1", sub1DB.ID); !errors.Is(err, databases.ErrForbidden) {
		t.Fatalf("sub1-viewer DeleteDatabase = %v, want ErrForbidden", err)
	}
	// zone_cascade CAN read subzone app.
	if list, err := svc.ListDatabases(ctx, "zone-cascade", "app-sub1"); err != nil || len(list) != 1 {
		t.Fatalf("zone-cascade ListDatabases(app-sub1) = %v, err=%v", list, err)
	}
}

func TestCacheHitPostCommitInvalidationAndRollbackSafety(t *testing.T) {
	svc, store, agent, _ := newTestEnv(t)
	ctx := context.Background()

	// Warm cache on empty list: 1 DB read.
	if _, err := svc.ListDatabases(ctx, "admin", "app-zone"); err != nil {
		t.Fatalf("ListDatabases 1: %v", err)
	}
	if got := store.listCalls.Load(); got != 1 {
		t.Fatalf("expected 1 store read, got %d", got)
	}

	// Repeat reads MUST hit cache (0 additional store queries).
	for i := 0; i < 5; i++ {
		if _, err := svc.ListDatabases(ctx, "admin", "app-zone"); err != nil {
			t.Fatalf("ListDatabases cached %d: %v", i, err)
		}
	}
	if got := store.listCalls.Load(); got != 1 {
		t.Fatalf("expected 0 extra store reads on cache hits, got %d total", got)
	}

	// Failed create rolls back tx, does NOT evict cache, and triggers best-effort DropDatabase cleanup.
	store.failNext.Store(true)
	if _, err := svc.CreateDatabase(ctx, "admin", "app-zone", databases.CreateDatabaseRequest{
		Engine: "postgres", DatabaseName: "rollback_db", Username: "rollback_user", EnvVarName: "DB_ROLLBACK",
	}); err == nil {
		t.Fatalf("expected error on simulated persistence failure")
	}
	if len(agent.dropCalls) != 1 {
		t.Fatalf("expected best-effort host cleanup DropDatabase call on tx rollback, got %d", len(agent.dropCalls))
	}
	// Cache should STILL be warm (not evicted by failed tx)!
	if _, err := svc.ListDatabases(ctx, "admin", "app-zone"); err != nil {
		t.Fatalf("ListDatabases after failed tx: %v", err)
	}
	if got := store.listCalls.Load(); got != 1 {
		t.Fatalf("cache was evicted on failed tx! listCalls=%d, want 1", got)
	}

	// Successful create commits and evicts cache post-commit.
	created, err := svc.CreateDatabase(ctx, "admin", "app-zone", databases.CreateDatabaseRequest{
		Engine: "postgres", DatabaseName: "live_db", Username: "live_user", EnvVarName: "DB_LIVE",
	})
	if err != nil {
		t.Fatalf("CreateDatabase: %v", err)
	}
	list, err := svc.ListDatabases(ctx, "admin", "app-zone")
	if err != nil || len(list) != 1 || list[0].ID != created.ID {
		t.Fatalf("expected freshly loaded list after post-commit eviction, got %+v, err=%v", list, err)
	}
	if got := store.listCalls.Load(); got != 2 {
		t.Fatalf("expected 2 total store reads after post-commit eviction, got %d", got)
	}

	// Mutating returned slice MUST NOT mutate L1 cached snapshot.
	list[0].DatabaseName = "mutated_in_caller"
	again, err := svc.ListDatabases(ctx, "admin", "app-zone")
	if err != nil {
		t.Fatalf("ListDatabases immutability check: %v", err)
	}
	if again[0].DatabaseName != "live_db" {
		t.Fatalf("L1 cached snapshot was mutated! got %q, want %q", again[0].DatabaseName, "live_db")
	}

	// Rotate password evicts cache post-commit.
	if _, err := svc.RotatePassword(ctx, "admin", "app-zone", created.ID); err != nil {
		t.Fatalf("RotatePassword: %v", err)
	}
	if _, err := svc.ListDatabases(ctx, "admin", "app-zone"); err != nil {
		t.Fatalf("ListDatabases after rotate: %v", err)
	}
	if got := store.listCalls.Load(); got != 3 {
		t.Fatalf("expected 3 total store reads after rotate eviction, got %d", got)
	}

	// Drop evicts cache post-commit.
	if err := svc.DeleteDatabase(ctx, "admin", "app-zone", created.ID); err != nil {
		t.Fatalf("DeleteDatabase: %v", err)
	}
	if list, err := svc.ListDatabases(ctx, "admin", "app-zone"); err != nil || len(list) != 0 {
		t.Fatalf("expected empty list after drop, got %+v, err=%v", list, err)
	}
	if got := store.listCalls.Load(); got != 4 {
		t.Fatalf("expected 4 total store reads after drop eviction, got %d", got)
	}
}
