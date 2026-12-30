package backups_test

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
	"github.com/hosting-panel/hosting-panel/internal/modules/backups"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

type stubAuthorizer struct {
	scopes map[string]backups.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *stubAuthorizer) AllowedScope(_ context.Context, userID string) (backups.ScopeFilter, error) {
	return a.scopes[userID].Clone(), nil
}

func (a *stubAuthorizer) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	sf := a.scopes[userID]
	if zoneID == "" {
		if !sf.All {
			return false, nil
		}
	} else if !sf.Allows(zoneID, subzoneID) {
		return false, nil
	}
	return a.perms[userID][perm], nil
}

type stubApps map[string]backups.AppScope

func (a stubApps) GetAppScope(_ context.Context, appID string) (backups.AppScope, error) {
	sc, ok := a[appID]
	if !ok {
		return backups.AppScope{}, backups.ErrNotFound
	}
	return sc.Clone(), nil
}

type stubDBLookup struct {
	specs map[string][]*agentv1.BackupDatabaseSpec
}

func (d *stubDBLookup) ListBackupDatabaseSpecs(_ context.Context, appID string) ([]*agentv1.BackupDatabaseSpec, error) {
	return d.specs[appID], nil
}

type recordingNodeAgent struct {
	mu           sync.Mutex
	createCalls  []*agentv1.CreateAppBackupRequest
	restoreCalls []*agentv1.RestoreAppBackupRequest
	createErr    error
	restoreErr   error
}

func (r *recordingNodeAgent) CreateAppBackup(_ context.Context, _ string, req *agentv1.CreateAppBackupRequest) (*agentv1.CreateAppBackupResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.createCalls = append(r.createCalls, req)
	if r.createErr != nil {
		return nil, r.createErr
	}
	sp := req.GetLocalDestPath()
	if sp == "" && req.GetS3Target() != nil {
		sp = "s3://" + req.GetS3Target().GetBucket() + "/" + req.GetS3Target().GetPrefix() + "/" + req.GetSnapshotId() + ".tar.gz.enc"
	}
	return &agentv1.CreateAppBackupResponse{
		SnapshotId:        req.GetSnapshotId(),
		StoragePath:       sp,
		SizeBytes:         8192,
		Sha256:            strings.Repeat("f", 64),
		Encrypted:         len(req.GetEncryptionKey()) == 32,
		CompletedAtUnixMs: time.Now().UTC().UnixMilli(),
	}, nil
}

func (r *recordingNodeAgent) RestoreAppBackup(_ context.Context, _ string, req *agentv1.RestoreAppBackupRequest) (*agentv1.RestoreAppBackupResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.restoreCalls = append(r.restoreCalls, req)
	if r.restoreErr != nil {
		return nil, r.restoreErr
	}
	return &agentv1.RestoreAppBackupResponse{
		Restored:          true,
		FilesRestored:     42,
		DatabasesRestored: int32(len(req.GetDatabases())),
		CompletedAtUnixMs: time.Now().UTC().UnixMilli(),
		Message:           "restore ok",
	}, nil
}

type countingStore struct {
	*backups.MemoryStore
	listTargetsCalls atomic.Int64
	getPolicyCalls   atomic.Int64
	listSnapsCalls   atomic.Int64
}

func (c *countingStore) ListTargetRecords(ctx context.Context) ([]backups.BackupTargetRecord, error) {
	c.listTargetsCalls.Add(1)
	return c.MemoryStore.ListTargetRecords(ctx)
}

func (c *countingStore) GetPolicy(ctx context.Context, appID string) (backups.BackupPolicy, error) {
	c.getPolicyCalls.Add(1)
	return c.MemoryStore.GetPolicy(ctx, appID)
}

func (c *countingStore) ListSnapshots(ctx context.Context, appID string) ([]backups.BackupSnapshot, error) {
	c.listSnapsCalls.Add(1)
	return c.MemoryStore.ListSnapshots(ctx, appID)
}

func newTestEnv(t *testing.T) (*backups.Service, *countingStore, *recordingNodeAgent, *crypto.Encryptor) {
	t.Helper()
	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	enc, err := crypto.NewEncryptor(kek)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	backupKey := make([]byte, 32)
	_, _ = rand.Read(backupKey)

	sub1 := "sub-1"
	sub2 := "sub-2"
	apps := stubApps{
		"app-zone": {AppID: "app-zone", ZoneID: "zone-1", SubzoneID: nil, NodeID: "node-1", AppDir: "/srv/apps/app-zone", UID: 2001, GID: 2001},
		"app-sub1": {AppID: "app-sub1", ZoneID: "zone-1", SubzoneID: &sub1, NodeID: "node-1", AppDir: "/srv/apps/app-sub1", UID: 2002, GID: 2002},
		"app-sub2": {AppID: "app-sub2", ZoneID: "zone-1", SubzoneID: &sub2, NodeID: "node-1", AppDir: "/srv/apps/app-sub2", UID: 2003, GID: 2003},
	}

	adminPerms := map[string]bool{
		backups.PermAppsRead:            true,
		backups.PermAppsWrite:           true,
		backups.PermBackupTargetsManage: true,
	}
	auditorPerms := map[string]bool{backups.PermAppsRead: true}
	rw := map[string]bool{backups.PermAppsRead: true, backups.PermAppsWrite: true}
	ro := map[string]bool{backups.PermAppsRead: true}

	authz := &stubAuthorizer{
		scopes: map[string]backups.ScopeFilter{
			"admin":        {All: true},
			"auditor":      {All: true},
			"zone-cascade": {ZoneCascadeIDs: []string{"zone-1"}},
			"zone-only":    {ZoneOnlyIDs: []string{"zone-1"}},
			"sub1-owner":   {SubzoneOnly: []backups.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"sub1-viewer":  {SubzoneOnly: []backups.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"no-scope":     {},
		},
		perms: map[string]map[string]bool{
			"admin":        adminPerms,
			"auditor":      auditorPerms,
			"zone-cascade": rw,
			"zone-only":    rw,
			"sub1-owner":   rw,
			"sub1-viewer":  ro,
			"no-scope":     rw,
		},
	}

	mem := backups.NewMemoryStore()
	store := &countingStore{MemoryStore: mem}
	cache := backups.NewMemoryBackupCache(30*time.Second, 30*time.Second)
	agent := &recordingNodeAgent{}
	dbs := &stubDBLookup{
		specs: map[string][]*agentv1.BackupDatabaseSpec{
			"app-sub1": {
				{
					Engine:       agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL,
					DatabaseName: "sub1_db",
					Username:     "sub1_user",
					Password:     "supersecret",
					Host:         "127.0.0.1",
					Port:         5432,
				},
			},
		},
	}

	svc := backups.NewService(backups.Dependencies{
		Store:               store,
		Authorizer:          authz,
		Apps:                apps,
		Databases:           dbs,
		NodeAgent:           agent,
		Cache:               cache,
		TxRunner:            backups.NewMemoryTxRunner(mem, cache),
		Encryptor:           enc,
		BackupEncryptionKey: backupKey,
	})
	return svc, store, agent, enc
}

func TestTargetsEncryptionMaskingAndGlobalAdminOnlyRBAC(t *testing.T) {
	svc, store, _, _ := newTestEnv(t)
	ctx := context.Background()

	// Non-admin roles MUST get 403 Forbidden on ListTargets, CreateTarget & DeleteTarget.
	for _, user := range []string{"auditor", "zone-cascade", "zone-only", "sub1-owner", "sub1-viewer", "no-scope"} {
		if _, err := svc.ListTargets(ctx, user); !errors.Is(err, backups.ErrForbidden) {
			t.Errorf("ListTargets(%s) = %v, want ErrForbidden", user, err)
		}
		if _, err := svc.CreateTarget(ctx, user, backups.CreateTargetRequest{
			Name:   "unauth-target",
			Kind:   backups.TargetKindLocal,
			Config: backups.TargetConfig{LocalPath: "/var/backups/panel"},
		}); !errors.Is(err, backups.ErrForbidden) {
			t.Errorf("CreateTarget(%s) = %v, want ErrForbidden", user, err)
		}
	}

	// Create S3/R2 target as global_admin -> credentials encrypted at rest and masked in response.
	s3Target, err := svc.CreateTarget(ctx, "admin", backups.CreateTargetRequest{
		Name: "r2-primary",
		Kind: backups.TargetKindS3,
		Config: backups.TargetConfig{
			Endpoint:        "https://acct123.r2.cloudflarestorage.com",
			Region:          "auto",
			Bucket:          "prod-panel-backups",
			Prefix:          "panel",
			AccessKeyID:     "AKIA_REAL_ACCESS_KEY",
			SecretAccessKey: "SUPER_SECRET_KEY_VALUE",
			ForcePathStyle:  true,
		},
		IsDefault: true,
	})
	if err != nil {
		t.Fatalf("CreateTarget s3: %v", err)
	}
	if s3Target.Config.AccessKeyID != backups.MaskedSecretValue || s3Target.Config.SecretAccessKey != backups.MaskedSecretValue {
		t.Fatalf("S3 credentials not masked in response: %+v", s3Target.Config)
	}

	// Verify ciphertext at rest never contains plaintext S3 keys.
	rawRec, err := store.GetTarget(ctx, s3Target.ID)
	if err != nil {
		t.Fatalf("GetTarget: %v", err)
	}
	if strings.Contains(string(rawRec.ConfigCiphertext), "AKIA_REAL_ACCESS_KEY") ||
		strings.Contains(string(rawRec.ConfigCiphertext), "SUPER_SECRET_KEY_VALUE") {
		t.Fatalf("plaintext S3 credentials leaked into ciphertext at rest!")
	}

	// Non-admin DeleteTarget -> 403 Forbidden.
	if err := svc.DeleteTarget(ctx, "auditor", s3Target.ID); !errors.Is(err, backups.ErrForbidden) {
		t.Fatalf("DeleteTarget(auditor) = %v, want ErrForbidden", err)
	}

	// Invalid local path traversal rejected.
	if _, err := svc.CreateTarget(ctx, "admin", backups.CreateTargetRequest{
		Name:   "bad-local",
		Kind:   backups.TargetKindLocal,
		Config: backups.TargetConfig{LocalPath: "/var/backups/../../etc"},
	}); !errors.Is(err, backups.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for traversal local_path, got %v", err)
	}

	// Create local target & verify cache hit + post-commit invalidation.
	list1, err := svc.ListTargets(ctx, "admin")
	if err != nil || len(list1) != 1 {
		t.Fatalf("ListTargets 1 = %+v, err=%v", list1, err)
	}
	if got := store.listTargetsCalls.Load(); got != 1 {
		t.Fatalf("expected 1 store call, got %d", got)
	}
	// Repeat reads hit cache (0 DB reads).
	for i := 0; i < 4; i++ {
		if _, err := svc.ListTargets(ctx, "admin"); err != nil {
			t.Fatalf("ListTargets cached %d: %v", i, err)
		}
	}
	if got := store.listTargetsCalls.Load(); got != 1 {
		t.Fatalf("expected 0 extra store calls on cache hit, got %d", got)
	}

	localTarget, err := svc.CreateTarget(ctx, "admin", backups.CreateTargetRequest{
		Name:   "local-disk",
		Kind:   backups.TargetKindLocal,
		Config: backups.TargetConfig{LocalPath: "/var/lib/hosting-panel/backups"},
	})
	if err != nil {
		t.Fatalf("CreateTarget local: %v", err)
	}
	list2, err := svc.ListTargets(ctx, "admin")
	if err != nil || len(list2) != 2 {
		t.Fatalf("expected 2 targets after post-commit eviction, got %+v, err=%v", list2, err)
	}
	if got := store.listTargetsCalls.Load(); got != 2 {
		t.Fatalf("expected 2 store calls after eviction, got %d", got)
	}

	// Mutating caller slice must not mutate L1 cache.
	list2[0].Name = "mutated"
	list3, _ := svc.ListTargets(ctx, "admin")
	if list3[0].Name == "mutated" {
		t.Fatalf("L1 targets snapshot was mutated!")
	}

	// Delete localTarget evicts cache.
	if err := svc.DeleteTarget(ctx, "admin", localTarget.ID); err != nil {
		t.Fatalf("DeleteTarget: %v", err)
	}
	list4, err := svc.ListTargets(ctx, "admin")
	if err != nil || len(list4) != 1 {
		t.Fatalf("expected 1 target after delete eviction, got %+v, err=%v", list4, err)
	}
}

func TestPolicyCachingSnapshotsRestoreAndRBAC404IDOR(t *testing.T) {
	svc, store, agent, _ := newTestEnv(t)
	ctx := context.Background()

	target, err := svc.CreateTarget(ctx, "admin", backups.CreateTargetRequest{
		Name: "s3-main",
		Kind: backups.TargetKindS3,
		Config: backups.TargetConfig{
			Endpoint:        "https://minio.local:9000",
			Region:          "us-east-1",
			Bucket:          "app-backups",
			Prefix:          "prod",
			AccessKeyID:     "MINIO_KEY",
			SecretAccessKey: "MINIO_SECRET",
			ForcePathStyle:  true,
		},
		IsDefault: true,
	})
	if err != nil {
		t.Fatalf("CreateTarget: %v", err)
	}

	// Negative caching on missing policy: 1st call misses DB, 2nd call hits negative cache (0 DB reads).
	if _, err := svc.GetPolicy(ctx, "sub1-owner", "app-sub1"); !errors.Is(err, backups.ErrNotFound) {
		t.Fatalf("initial GetPolicy = %v, want ErrNotFound", err)
	}
	if _, err := svc.GetPolicy(ctx, "sub1-owner", "app-sub1"); !errors.Is(err, backups.ErrNotFound) {
		t.Fatalf("cached negative GetPolicy = %v, want ErrNotFound", err)
	}
	if got := store.getPolicyCalls.Load(); got != 1 {
		t.Fatalf("expected 1 DB call for negative-cached policy, got %d", got)
	}

	// Upsert policy -> evicts negative cache post-commit.
	pol, err := svc.UpsertPolicy(ctx, "sub1-owner", "app-sub1", backups.UpsertPolicyRequest{
		TargetID:       target.ID,
		Schedule:       "0 2 * * *",
		RetentionCount: 14,
	})
	if err != nil {
		t.Fatalf("UpsertPolicy: %v", err)
	}
	if pol.Schedule != "0 2 * * *" || pol.RetentionCount != 14 {
		t.Fatalf("unexpected policy: %+v", pol)
	}

	// Policy in use -> DeleteTarget MUST return ErrConflict.
	if err := svc.DeleteTarget(ctx, "admin", target.ID); !errors.Is(err, backups.ErrConflict) {
		t.Fatalf("DeleteTarget in use = %v, want ErrConflict", err)
	}

	// Subsequent GetPolicy hits DB once (now populated), then caches!
	gotPol, err := svc.GetPolicy(ctx, "sub1-viewer", "app-sub1")
	if err != nil || gotPol.ID != pol.ID {
		t.Fatalf("GetPolicy after upsert = %+v, err=%v", gotPol, err)
	}
	if _, err := svc.GetPolicy(ctx, "sub1-viewer", "app-sub1"); err != nil {
		t.Fatalf("GetPolicy cached: %v", err)
	}
	if got := store.getPolicyCalls.Load(); got != 2 {
		t.Fatalf("expected 2 total policy DB calls, got %d", got)
	}

	// Cross-scope 404 IDOR checks: zone-only cannot read sub-1 policy or snapshots.
	if _, err := svc.GetPolicy(ctx, "zone-only", "app-sub1"); !errors.Is(err, backups.ErrNotFound) {
		t.Fatalf("zone-only GetPolicy(app-sub1) = %v, want ErrNotFound", err)
	}
	if _, err := svc.ListSnapshots(ctx, "zone-only", "app-sub1"); !errors.Is(err, backups.ErrNotFound) {
		t.Fatalf("zone-only ListSnapshots(app-sub1) = %v, want ErrNotFound", err)
	}
	if _, err := svc.CreateSnapshot(ctx, "sub1-owner", "app-sub2", backups.TriggerBackupRequest{}); !errors.Is(err, backups.ErrNotFound) {
		t.Fatalf("sub1-owner CreateSnapshot(app-sub2) = %v, want ErrNotFound", err)
	}
	// Viewer cannot upsert policy or trigger snapshot (403 Forbidden).
	if _, err := svc.UpsertPolicy(ctx, "sub1-viewer", "app-sub1", backups.UpsertPolicyRequest{
		TargetID: target.ID, Schedule: "@daily",
	}); !errors.Is(err, backups.ErrForbidden) {
		t.Fatalf("sub1-viewer UpsertPolicy = %v, want ErrForbidden", err)
	}
	if _, err := svc.CreateSnapshot(ctx, "sub1-viewer", "app-sub1", backups.TriggerBackupRequest{}); !errors.Is(err, backups.ErrForbidden) {
		t.Fatalf("sub1-viewer CreateSnapshot = %v, want ErrForbidden", err)
	}

	// Trigger on-demand snapshot -> delegates to node-agent with decrypted S3 creds, DB specs, and 32-byte encryption key.
	snap, err := svc.CreateSnapshot(ctx, "sub1-owner", "app-sub1", backups.TriggerBackupRequest{})
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	if snap.Status != backups.SnapshotStatusCompleted || !snap.Encrypted || snap.SizeBytes != 8192 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if len(agent.createCalls) != 1 || agent.createCalls[0].GetS3Target().GetSecretAccessKey() != "MINIO_SECRET" || len(agent.createCalls[0].GetDatabases()) != 1 {
		t.Fatalf("unexpected CreateAppBackup RPC call: %+v", agent.createCalls)
	}

	// Snapshots are NEVER cached (every ListSnapshots hits DB fresh).
	if _, err := svc.ListSnapshots(ctx, "sub1-viewer", "app-sub1"); err != nil {
		t.Fatalf("ListSnapshots 1: %v", err)
	}
	if _, err := svc.ListSnapshots(ctx, "sub1-viewer", "app-sub1"); err != nil {
		t.Fatalf("ListSnapshots 2: %v", err)
	}
	if got := store.listSnapsCalls.Load(); got != 2 {
		t.Fatalf("snapshots MUST NOT be cached; expected 2 store calls, got %d", got)
	}

	// Cross-app snapshotId IDOR -> 404.
	if _, err := svc.RestoreSnapshot(ctx, "admin", "app-zone", snap.ID, backups.RestoreBackupRequest{}); !errors.Is(err, backups.ErrNotFound) {
		t.Fatalf("cross-app RestoreSnapshot = %v, want ErrNotFound", err)
	}

	// Restore snapshot -> passes expected SHA-256, S3 target, encryption key, UID/GID, and DB specs.
	restRes, err := svc.RestoreSnapshot(ctx, "sub1-owner", "app-sub1", snap.ID, backups.RestoreBackupRequest{})
	if err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	if !restRes.Restored || restRes.FilesRestored != 42 || restRes.DatabasesRestored != 1 {
		t.Fatalf("unexpected RestoreSnapshot result: %+v", restRes)
	}
	if len(agent.restoreCalls) != 1 || agent.restoreCalls[0].GetExpectedSha256() != snap.SHA256 || len(agent.restoreCalls[0].GetEncryptionKey()) != 32 {
		t.Fatalf("unexpected RestoreAppBackup RPC call: %+v", agent.restoreCalls)
	}

	// Failed backup RPC marks snapshot as failed.
	agent.createErr = errors.New("disk full")
	if _, err := svc.CreateSnapshot(ctx, "sub1-owner", "app-sub1", backups.TriggerBackupRequest{}); err == nil {
		t.Fatalf("expected error on failed backup RPC")
	}
	agent.createErr = nil
	snaps, err := svc.ListSnapshots(ctx, "sub1-owner", "app-sub1")
	if err != nil || len(snaps) != 2 {
		t.Fatalf("expected 2 snapshots (1 completed, 1 failed), got %+v", snaps)
	}

	// Delete completed snapshot.
	if err := svc.DeleteSnapshot(ctx, "sub1-owner", "app-sub1", snap.ID); err != nil {
		t.Fatalf("DeleteSnapshot: %v", err)
	}
}

func TestLocalSnapshotDelegatesAppDirWhenEmptyAndMatchesAllowedDestPath(t *testing.T) {
	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	enc, err := crypto.NewEncryptor(kek)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	backupKey := make([]byte, 32)
	_, _ = rand.Read(backupKey)

	apps := stubApps{
		"app_local": {
			AppID:  "app_local",
			ZoneID: "zone-1",
			NodeID: "node-1",
			AppDir: "", // Must be forwarded empty so node-agent resolves filepath.Join(AppsRoot, appID).
			UID:    2010,
			GID:    2010,
		},
	}
	authz := &stubAuthorizer{
		scopes: map[string]backups.ScopeFilter{"admin": {All: true}},
		perms: map[string]map[string]bool{
			"admin": {
				backups.PermAppsRead:            true,
				backups.PermAppsWrite:           true,
				backups.PermBackupTargetsManage: true,
			},
		},
	}
	mem := backups.NewMemoryStore()
	cache := backups.NewMemoryBackupCache(30*time.Second, 30*time.Second)
	agent := &recordingNodeAgent{}
	svc := backups.NewService(backups.Dependencies{
		Store:               mem,
		Authorizer:          authz,
		Apps:                apps,
		NodeAgent:           agent,
		Cache:               cache,
		TxRunner:            backups.NewMemoryTxRunner(mem, cache),
		Encryptor:           enc,
		BackupEncryptionKey: backupKey,
	})

	ctx := context.Background()
	localBase := "/var/lib/hosting-panel/backups"
	tgt, err := svc.CreateTarget(ctx, "admin", backups.CreateTargetRequest{
		Name:      "local-default",
		Kind:      backups.TargetKindLocal,
		Config:    backups.TargetConfig{LocalPath: localBase},
		IsDefault: true,
	})
	if err != nil {
		t.Fatalf("CreateTarget: %v", err)
	}

	snap, err := svc.CreateSnapshot(ctx, "admin", "app_local", backups.TriggerBackupRequest{
		TargetID: tgt.ID,
	})
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	if len(agent.createCalls) != 1 {
		t.Fatalf("expected 1 CreateAppBackup call, got %d", len(agent.createCalls))
	}
	createReq := agent.createCalls[0]
	if createReq.GetAppDir() != "" {
		t.Fatalf("CreateAppBackupRequest.AppDir = %q, want empty string so node-agent uses its AppsRoot", createReq.GetAppDir())
	}
	wantDest := localBase + "/app_local/" + snap.ID + ".tar.gz.enc"
	if createReq.GetLocalDestPath() != wantDest {
		t.Fatalf("CreateAppBackupRequest.LocalDestPath = %q, want %q", createReq.GetLocalDestPath(), wantDest)
	}

	if _, err := svc.RestoreSnapshot(ctx, "admin", "app_local", snap.ID, backups.RestoreBackupRequest{}); err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	if len(agent.restoreCalls) != 1 {
		t.Fatalf("expected 1 RestoreAppBackup call, got %d", len(agent.restoreCalls))
	}
	if agent.restoreCalls[0].GetTargetAppDir() != "" {
		t.Fatalf("RestoreAppBackupRequest.TargetAppDir = %q, want empty string so node-agent uses its AppsRoot", agent.restoreCalls[0].GetTargetAppDir())
	}
}
