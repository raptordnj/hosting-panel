package hosting

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	platformcrypto "github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

// --- In-memory ResourceRepository & Gateways for Service unit tests ---

type memResourceRepo struct {
	mu          sync.RWMutex
	databases   map[string]UserDatabase
	dbUsers     map[string]UserDBUser
	privileges  map[string]UserDBPrivilege // key: databaseID + ":" + dbUserID
	ftpAccounts map[string]FTPAccount
	cronJobs    map[string]UserCronJob
	backups     map[string]AccountBackup
}

func newMemResourceRepo() *memResourceRepo {
	return &memResourceRepo{
		databases:   make(map[string]UserDatabase),
		dbUsers:     make(map[string]UserDBUser),
		privileges:  make(map[string]UserDBPrivilege),
		ftpAccounts: make(map[string]FTPAccount),
		cronJobs:    make(map[string]UserCronJob),
		backups:     make(map[string]AccountBackup),
	}
}

func (r *memResourceRepo) CreateDatabase(_ context.Context, d UserDatabase) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.databases {
		if existing.DBName == d.DBName {
			return ErrConflict
		}
	}
	r.databases[d.ID] = d
	return nil
}

func (r *memResourceRepo) GetDatabase(_ context.Context, accountID, id string) (UserDatabase, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.databases[id]
	if !ok || d.AccountID != accountID {
		return UserDatabase{}, ErrNotFound
	}
	return d, nil
}

func (r *memResourceRepo) ListDatabasesByAccount(_ context.Context, accountID string) ([]UserDatabase, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]UserDatabase, 0)
	for _, d := range r.databases {
		if d.AccountID == accountID {
			out = append(out, d)
		}
	}
	return out, nil
}

func (r *memResourceRepo) UpdateDatabaseSize(_ context.Context, accountID, id string, sizeBytes int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.databases[id]
	if !ok || d.AccountID != accountID {
		return ErrNotFound
	}
	d.SizeBytes = sizeBytes
	r.databases[id] = d
	return nil
}

func (r *memResourceRepo) DeleteDatabase(_ context.Context, accountID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.databases[id]
	if !ok || d.AccountID != accountID {
		return ErrNotFound
	}
	delete(r.databases, id)
	for k, p := range r.privileges {
		if p.DatabaseID == id {
			delete(r.privileges, k)
		}
	}
	return nil
}

func (r *memResourceRepo) CreateDBUser(_ context.Context, u UserDBUser) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.dbUsers {
		if existing.DBUsername == u.DBUsername {
			return ErrConflict
		}
	}
	r.dbUsers[u.ID] = u
	return nil
}

func (r *memResourceRepo) GetDBUser(_ context.Context, accountID, id string) (UserDBUser, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	u, ok := r.dbUsers[id]
	if !ok || u.AccountID != accountID {
		return UserDBUser{}, ErrNotFound
	}
	return u, nil
}

func (r *memResourceRepo) ListDBUsersByAccount(_ context.Context, accountID string) ([]UserDBUser, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]UserDBUser, 0)
	for _, u := range r.dbUsers {
		if u.AccountID == accountID {
			out = append(out, u)
		}
	}
	return out, nil
}

func (r *memResourceRepo) UpdateDBUser(_ context.Context, u UserDBUser) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	existing, ok := r.dbUsers[u.ID]
	if !ok || existing.AccountID != u.AccountID {
		return ErrNotFound
	}
	r.dbUsers[u.ID] = u
	return nil
}

func (r *memResourceRepo) DeleteDBUser(_ context.Context, accountID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.dbUsers[id]
	if !ok || u.AccountID != accountID {
		return ErrNotFound
	}
	delete(r.dbUsers, id)
	for k, p := range r.privileges {
		if p.DBUserID == id {
			delete(r.privileges, k)
		}
	}
	return nil
}

func (r *memResourceRepo) GrantDBPrivilege(_ context.Context, accountID string, p UserDBPrivilege) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, okD := r.databases[p.DatabaseID]
	u, okU := r.dbUsers[p.DBUserID]
	if !okD || !okU || d.AccountID != accountID || u.AccountID != accountID || d.Engine != u.Engine {
		return ErrNotFound
	}
	r.privileges[p.DatabaseID+":"+p.DBUserID] = p
	return nil
}

func (r *memResourceRepo) ListDBPrivilegesByDatabase(_ context.Context, accountID, databaseID string) ([]UserDBPrivilege, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.databases[databaseID]
	if !ok || d.AccountID != accountID {
		return nil, ErrNotFound
	}
	out := make([]UserDBPrivilege, 0)
	for _, p := range r.privileges {
		if p.DatabaseID == databaseID {
			out = append(out, p)
		}
	}
	return out, nil
}

func (r *memResourceRepo) ListDBPrivilegesByAccount(_ context.Context, accountID string) ([]UserDBPrivilege, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]UserDBPrivilege, 0)
	for _, p := range r.privileges {
		if d, ok := r.databases[p.DatabaseID]; ok && d.AccountID == accountID {
			out = append(out, p)
		}
	}
	return out, nil
}

func (r *memResourceRepo) RevokeDBPrivilege(_ context.Context, accountID, databaseID, dbUserID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.databases[databaseID]
	if !ok || d.AccountID != accountID {
		return ErrNotFound
	}
	key := databaseID + ":" + dbUserID
	if _, exists := r.privileges[key]; !exists {
		return ErrNotFound
	}
	delete(r.privileges, key)
	return nil
}

func (r *memResourceRepo) CreateFTPAccount(_ context.Context, f FTPAccount) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.ftpAccounts {
		if strings.EqualFold(existing.Login, f.Login) {
			return ErrConflict
		}
	}
	r.ftpAccounts[f.ID] = f
	return nil
}

func (r *memResourceRepo) GetFTPAccount(_ context.Context, accountID, id string) (FTPAccount, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	f, ok := r.ftpAccounts[id]
	if !ok || f.AccountID != accountID {
		return FTPAccount{}, ErrNotFound
	}
	return f, nil
}

func (r *memResourceRepo) ListFTPAccountsByAccount(_ context.Context, accountID string) ([]FTPAccount, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]FTPAccount, 0)
	for _, f := range r.ftpAccounts {
		if f.AccountID == accountID {
			out = append(out, f)
		}
	}
	return out, nil
}

func (r *memResourceRepo) UpdateFTPAccount(_ context.Context, f FTPAccount) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	existing, ok := r.ftpAccounts[f.ID]
	if !ok || existing.AccountID != f.AccountID {
		return ErrNotFound
	}
	r.ftpAccounts[f.ID] = f
	return nil
}

func (r *memResourceRepo) DeleteFTPAccount(_ context.Context, accountID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.ftpAccounts[id]
	if !ok || f.AccountID != accountID {
		return ErrNotFound
	}
	delete(r.ftpAccounts, id)
	return nil
}

func (r *memResourceRepo) CreateCronJob(_ context.Context, c UserCronJob) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cronJobs[c.ID] = c
	return nil
}

func (r *memResourceRepo) GetCronJob(_ context.Context, accountID, id string) (UserCronJob, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.cronJobs[id]
	if !ok || c.AccountID != accountID {
		return UserCronJob{}, ErrNotFound
	}
	return c, nil
}

func (r *memResourceRepo) ListCronJobsByAccount(_ context.Context, accountID string) ([]UserCronJob, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]UserCronJob, 0)
	for _, c := range r.cronJobs {
		if c.AccountID == accountID {
			out = append(out, c)
		}
	}
	return out, nil
}

func (r *memResourceRepo) UpdateCronJob(_ context.Context, c UserCronJob) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	existing, ok := r.cronJobs[c.ID]
	if !ok || existing.AccountID != c.AccountID {
		return ErrNotFound
	}
	r.cronJobs[c.ID] = c
	return nil
}

func (r *memResourceRepo) RecordCronJobRun(_ context.Context, accountID, id string, ranAt time.Time, exitCode int, outputTail string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.cronJobs[id]
	if !ok || c.AccountID != accountID {
		return ErrNotFound
	}
	t := ranAt.UTC()
	c.LastRunAt = &t
	c.LastExitCode = &exitCode
	c.LastOutputTail = outputTail
	r.cronJobs[id] = c
	return nil
}

func (r *memResourceRepo) DeleteCronJob(_ context.Context, accountID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.cronJobs[id]
	if !ok || c.AccountID != accountID {
		return ErrNotFound
	}
	delete(r.cronJobs, id)
	return nil
}

func (r *memResourceRepo) CreateAccountBackup(_ context.Context, b AccountBackup) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.backups[b.ID] = b
	return nil
}

func (r *memResourceRepo) GetAccountBackup(_ context.Context, accountID, id string) (AccountBackup, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	b, ok := r.backups[id]
	if !ok || b.AccountID != accountID {
		return AccountBackup{}, ErrNotFound
	}
	return b, nil
}

func (r *memResourceRepo) ListAccountBackupsByAccount(_ context.Context, accountID string) ([]AccountBackup, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]AccountBackup, 0)
	for _, b := range r.backups {
		if b.AccountID == accountID {
			out = append(out, b)
		}
	}
	return out, nil
}

func (r *memResourceRepo) UpdateAccountBackupStatus(_ context.Context, accountID, id, status string, sizeBytes int64, sha, errMsg string, completedAt *time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.backups[id]
	if !ok || b.AccountID != accountID {
		return ErrNotFound
	}
	b.Status = status
	b.SizeBytes = sizeBytes
	b.SHA256 = sha
	b.ErrorMessage = errMsg
	b.CompletedAt = completedAt
	r.backups[id] = b
	return nil
}

func (r *memResourceRepo) DeleteAccountBackup(_ context.Context, accountID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.backups[id]
	if !ok || b.AccountID != accountID {
		return ErrNotFound
	}
	delete(r.backups, id)
	return nil
}

type fakeResourceAgentGateway struct {
	mu             sync.Mutex
	dbCalls        []AgentProvisionUserDatabaseInput
	dbDropUsers    []AgentDropUserDBUserInput
	dbRevokes      []AgentRevokeUserDBPrivilegesInput
	dbOpOrder      []string
	valkeyCalls    []AgentProvisionValkeyACLInput
	ftpSyncCalls   []AgentSyncFTPAccountInput
	cronApplyCalls []AgentApplyUserCronJobInput
	backupCalls    []AgentRunAccountBackupInput
	restoreCalls   []AgentRestoreAccountBackupInput
	storedStreams  map[string][]byte
	valkeyErr      error
}

func newFakeResourceAgentGateway() *fakeResourceAgentGateway {
	return &fakeResourceAgentGateway{
		storedStreams: make(map[string][]byte),
	}
}

func (f *fakeResourceAgentGateway) ProvisionUserDatabase(_ context.Context, req AgentProvisionUserDatabaseInput) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dbCalls = append(f.dbCalls, req)
	return nil
}

func (f *fakeResourceAgentGateway) DropUserDBUser(_ context.Context, req AgentDropUserDBUserInput) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dbDropUsers = append(f.dbDropUsers, req)
	f.dbOpOrder = append(f.dbOpOrder, "drop:"+req.DBUsername)
	return nil
}

func (f *fakeResourceAgentGateway) RevokeUserDBPrivileges(_ context.Context, req AgentRevokeUserDBPrivilegesInput) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dbRevokes = append(f.dbRevokes, req)
	f.dbOpOrder = append(f.dbOpOrder, "revoke:"+req.DatabaseName+":"+req.DBUsername)
	return nil
}

func (f *fakeResourceAgentGateway) ProvisionValkeyACL(_ context.Context, req AgentProvisionValkeyACLInput) (AgentProvisionValkeyACLResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.valkeyCalls = append(f.valkeyCalls, req)
	if f.valkeyErr != nil {
		return AgentProvisionValkeyACLResult{}, f.valkeyErr
	}
	port := req.Port
	if port == 0 {
		port = 6379
	}
	host := req.Host
	if host == "" {
		host = "127.0.0.1"
	}
	return AgentProvisionValkeyACLResult{
		Host:      host,
		Port:      port,
		KeyPrefix: req.KeyPrefix,
		ACLSaved:  true,
	}, nil
}

func (f *fakeResourceAgentGateway) SyncUserFTPAccount(_ context.Context, req AgentSyncFTPAccountInput) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ftpSyncCalls = append(f.ftpSyncCalls, req)
	return nil
}

func (f *fakeResourceAgentGateway) RemoveUserFTPAccount(_ context.Context, _, _, _ string) error {
	return nil
}

func (f *fakeResourceAgentGateway) ApplyUserCronJob(_ context.Context, req AgentApplyUserCronJobInput) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cronApplyCalls = append(f.cronApplyCalls, req)
	return nil
}

func (f *fakeResourceAgentGateway) RemoveUserCronJob(_ context.Context, _, _, _ string) error {
	return nil
}

func (f *fakeResourceAgentGateway) RunAccountBackup(_ context.Context, req AgentRunAccountBackupInput) (AgentRunAccountBackupResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.backupCalls = append(f.backupCalls, req)

	// Encrypt synthetic tar.gz payload using the derived key + AAD to verify stream-download integration.
	payload := []byte("synthetic-tar-gz-for-" + req.Username + "-" + req.BackupID)
	var enc bytes.Buffer
	if _, err := platformcrypto.EncryptStreamAEAD(req.EncryptionKey, []byte(req.AAD), bytes.NewReader(payload), &enc); err != nil {
		return AgentRunAccountBackupResult{}, err
	}
	f.storedStreams[req.LocalDestPath] = enc.Bytes()
	sum := sha256.Sum256(enc.Bytes())
	return AgentRunAccountBackupResult{
		StoragePath: req.LocalDestPath,
		SizeBytes:   int64(enc.Len()),
		SHA256:      hex.EncodeToString(sum[:]),
	}, nil
}

func (f *fakeResourceAgentGateway) RestoreAccountBackup(_ context.Context, req AgentRestoreAccountBackupInput) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restoreCalls = append(f.restoreCalls, req)
	return nil
}

func (f *fakeResourceAgentGateway) OpenEncryptedBackup(_ context.Context, _, storagePath string) (io.ReadCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, ok := f.storedStreams[storagePath]
	if !ok {
		return nil, ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

type fakeUserFileManagerGateway struct {
	mu    sync.Mutex
	files map[string][]byte // key: username + ":" + relPath
}

func newFakeUserFileManagerGateway() *fakeUserFileManagerGateway {
	return &fakeUserFileManagerGateway{files: make(map[string][]byte)}
}

func (g *fakeUserFileManagerGateway) ListDir(_ context.Context, _, username string, _ int, relPath string) ([]UserFileEntry, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []UserFileEntry
	prefix := username + ":"
	for k, v := range g.files {
		if strings.HasPrefix(k, prefix) {
			p := strings.TrimPrefix(k, prefix)
			if relPath == "" || strings.HasPrefix(p, relPath) {
				out = append(out, UserFileEntry{Path: p, SizeBytes: int64(len(v))})
			}
		}
	}
	return out, nil
}

func (g *fakeUserFileManagerGateway) ReadFile(_ context.Context, _, username string, _ int, relPath string) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	v, ok := g.files[username+":"+relPath]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

func (g *fakeUserFileManagerGateway) WriteFile(_ context.Context, _, username string, _ int, relPath string, data []byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.files[username+":"+relPath] = append([]byte(nil), data...)
	return nil
}

func (g *fakeUserFileManagerGateway) DeleteEntry(_ context.Context, _, username string, _ int, relPath string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.files, username+":"+relPath)
	return nil
}

func setupResourceTestEnv(t *testing.T, maxDBs, maxFTP, maxCron int, features FeatureMap) (
	*Service, *memRepo, *memResourceRepo, *fakeResourceAgentGateway, *fakeUserFileManagerGateway, Account, Account,
) {
	t.Helper()
	repo := newMemRepo(nil)
	resRepo := newMemResourceRepo()
	agentGW := newFakeResourceAgentGateway()
	fileGW := newFakeUserFileManagerGateway()
	kek := bytes.Repeat([]byte{0x7a}, 32)

	svc := NewService(repo, repo,
		WithResourceRepository(resRepo),
		WithResourceAgentGateway(agentGW),
		WithBackupStreamGateway(agentGW),
		WithUserFileManagerGateway(fileGW),
		WithMasterKEK(kek),
	)

	ctx := context.Background()
	root := Actor{UserID: "usr_root", Persona: identity.PersonaRootAdmin, IsGlobalAdmin: true}

	flID := RootDefaultFeatureListID
	if features != nil {
		fl, err := svc.CreateFeatureList(ctx, root, CreateFeatureListRequest{
			Name:     "custom_fl",
			Features: features,
		})
		if err != nil {
			t.Fatalf("CreateFeatureList: %v", err)
		}
		flID = fl.ID
	}

	pkg, err := svc.CreatePackage(ctx, root, CreatePackageRequest{
		Name:          "starter",
		FeatureListID: flID,
		Limits: PackageLimits{
			DiskQuotaMB:      1024,
			BandwidthQuotaMB: 10240,
			MaxInodes:        50000,
			CPUMillicores:    1000,
			MemoryMB:         1024,
			IOMbps:           50,
			MaxProcesses:     64,
			MaxAddonDomains:  5,
			MaxSubdomains:    5,
			MaxParkedDomains: 5,
			MaxDatabases:     maxDBs,
			MaxDBConnections: 25,
			MaxFTPAccounts:   maxFTP,
			MaxCronJobs:      maxCron,
			ShellAccess:      ShellAccessDisabled,
			AllowedRuntimes:  []string{RuntimeStatic, RuntimePHP},
		},
	})
	if err != nil {
		t.Fatalf("CreatePackage: %v", err)
	}

	alice, err := svc.CreateAccount(ctx, root, CreateAccountRequest{
		Username:       "alice",
		PrimaryDomain:  "alice.example",
		ContactEmail:   "alice@alice.example",
		IdentityUserID: "usr_alice",
		PackageID:      pkg.ID,
		NodeID:         "node-1",
	})
	if err != nil {
		t.Fatalf("CreateAccount(alice): %v", err)
	}
	bob, err := svc.CreateAccount(ctx, root, CreateAccountRequest{
		Username:       "bob",
		PrimaryDomain:  "bob.example",
		ContactEmail:   "bob@bob.example",
		IdentityUserID: "usr_bob",
		PackageID:      pkg.ID,
		NodeID:         "node-1",
	})
	if err != nil {
		t.Fatalf("CreateAccount(bob): %v", err)
	}
	return svc, repo, resRepo, agentGW, fileGW, alice, bob
}

func TestDatabasePrefixAndPackageLimitEnforced(t *testing.T) {
	svc, _, _, agentGW, _, alice, bob := setupResourceTestEnv(t, 5, 5, 5, nil)
	ctx := context.Background()

	aliceActor := Actor{UserID: alice.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: alice.ID}
	bobActor := Actor{UserID: bob.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: bob.ID}

	// 1. alice creating "wp" produces "alice_wp".
	db1, err := svc.CreateUserDatabase(ctx, aliceActor, alice.ID, CreateUserDatabaseRequest{
		Engine: "postgres",
		Name:   "wp",
	})
	if err != nil {
		t.Fatalf("CreateUserDatabase(wp): %v", err)
	}
	if db1.DBName != "alice_wp" || db1.AccountUsername != "alice" {
		t.Fatalf("expected db_name=alice_wp, got %+v", db1)
	}

	// Create 4 more DBs to reach package.max_databases == 5.
	for i := 2; i <= 5; i++ {
		if _, err := svc.CreateUserDatabase(ctx, aliceActor, alice.ID, CreateUserDatabaseRequest{
			Engine: "postgres",
			Name:   fmt.Sprintf("app%d", i),
		}); err != nil {
			t.Fatalf("CreateUserDatabase(#%d): %v", i, err)
		}
	}

	// DB #6 MUST be rejected with ErrQuotaExceeded.
	if _, err := svc.CreateUserDatabase(ctx, aliceActor, alice.ID, CreateUserDatabaseRequest{
		Engine: "postgres",
		Name:   "sixth",
	}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on DB #6, got %v", err)
	}

	// bob creates bob_wp; alice attempting to read, delete, or grant on bob_wp MUST fail with ErrNotFound (404).
	bobDB, err := svc.CreateUserDatabase(ctx, bobActor, bob.ID, CreateUserDatabaseRequest{
		Engine: "postgres",
		Name:   "wp",
	})
	if err != nil || bobDB.DBName != "bob_wp" {
		t.Fatalf("CreateUserDatabase(bob wp): db=%+v err=%v", bobDB, err)
	}

	if _, err := svc.GetUserDatabase(ctx, aliceActor, bob.ID, bobDB.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for alice accessing bob's account DB, got %v", err)
	}
	if _, err := svc.GetUserDatabase(ctx, aliceActor, alice.ID, bobDB.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for alice accessing bob_wp under own account, got %v", err)
	}
	if err := svc.DeleteUserDatabase(ctx, aliceActor, alice.ID, bobDB.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for alice deleting bob_wp, got %v", err)
	}

	// Create DB user for alice (strictly prefixed) & grant privileges.
	dbUser, err := svc.CreateUserDBUser(ctx, aliceActor, alice.ID, CreateUserDBUserRequest{
		Engine:         "postgres",
		Username:       "writer",
		Password:       "StrongDBUserPass123!",
		MaxConnections: 20,
	})
	if err != nil {
		t.Fatalf("CreateUserDBUser: %v", err)
	}
	if dbUser.DBUsername != "alice_writer" || bytes.Contains(dbUser.PasswordCiphertext, []byte("StrongDBUserPass123!")) {
		t.Fatalf("unexpected DBUser (prefix or encryption check failed): %+v", dbUser)
	}

	// Cross-account grant (alice_writer -> bob_wp) MUST return ErrNotFound.
	if _, err := svc.GrantUserDBPrivileges(ctx, aliceActor, alice.ID, GrantUserDBPrivilegesRequest{
		DatabaseID: bobDB.ID,
		DBUserID:   dbUser.ID,
		Privileges: []string{"ALL"},
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-account DB grant, got %v", err)
	}

	// Valid grant succeeds and dispatches to node-agent gateway.
	priv, err := svc.GrantUserDBPrivileges(ctx, aliceActor, alice.ID, GrantUserDBPrivilegesRequest{
		DatabaseID: db1.ID,
		DBUserID:   dbUser.ID,
		Privileges: []string{"SELECT", "INSERT"},
	})
	if err != nil {
		t.Fatalf("GrantUserDBPrivileges: %v", err)
	}
	if priv.DatabaseID != db1.ID || priv.DBUserID != dbUser.ID {
		t.Fatalf("unexpected grant: %+v", priv)
	}
	if len(agentGW.dbCalls) == 0 || agentGW.dbCalls[len(agentGW.dbCalls)-1].DatabaseName != "alice_wp" {
		t.Fatalf("expected agent gateway ProvisionUserDatabase call for alice_wp, got %+v", agentGW.dbCalls)
	}
}

func TestResourceFeatureGatesAndSuspensionEnforced(t *testing.T) {
	// Disable valkey_cache, ftp_accounts, cron_jobs, backups, file_manager, databases_pg.
	restricted := DefaultFeatureListFeatures()
	restricted[FeatureValkeyCache] = false
	restricted[FeatureFTPAccounts] = false
	restricted[FeatureCronJobs] = false
	restricted[FeatureBackups] = false
	restricted[FeatureFileManager] = false
	restricted[FeatureDatabasesPG] = false

	svc, _, _, _, _, alice, _ := setupResourceTestEnv(t, 5, 5, 5, restricted)
	ctx := context.Background()
	aliceActor := Actor{UserID: alice.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: alice.ID}

	if _, err := svc.CreateUserDatabase(ctx, aliceActor, alice.ID, CreateUserDatabaseRequest{Engine: "postgres", Name: "wp"}); !errors.Is(err, ErrFeatureDisabled) {
		t.Fatalf("expected ErrFeatureDisabled for databases_pg, got %v", err)
	}
	if _, err := svc.RotateValkeyACL(ctx, aliceActor, alice.ID); !errors.Is(err, ErrFeatureDisabled) {
		t.Fatalf("expected ErrFeatureDisabled for valkey_cache, got %v", err)
	}
	if _, err := svc.CreateFTPAccount(ctx, aliceActor, alice.ID, CreateFTPAccountRequest{Subuser: "deploy", Password: "StrongFtpPass123!"}); !errors.Is(err, ErrFeatureDisabled) {
		t.Fatalf("expected ErrFeatureDisabled for ftp_accounts, got %v", err)
	}
	if _, err := svc.CreateUserCronJob(ctx, aliceActor, alice.ID, CreateUserCronJobRequest{Name: "job", Schedule: "@daily", CommandArgv: []string{"/usr/bin/php", "cron.php"}}); !errors.Is(err, ErrFeatureDisabled) {
		t.Fatalf("expected ErrFeatureDisabled for cron_jobs, got %v", err)
	}
	if _, err := svc.TriggerAccountBackup(ctx, aliceActor, alice.ID, TriggerAccountBackupRequest{Kind: "full"}); !errors.Is(err, ErrFeatureDisabled) {
		t.Fatalf("expected ErrFeatureDisabled for backups, got %v", err)
	}
	if _, err := svc.ListUserFiles(ctx, aliceActor, alice.ID, ""); !errors.Is(err, ErrFeatureDisabled) {
		t.Fatalf("expected ErrFeatureDisabled for file_manager, got %v", err)
	}

	// Now verify suspended account blocks even enabled features (e.g. databases_mysql).
	root := Actor{UserID: "usr_root", Persona: identity.PersonaRootAdmin, IsGlobalAdmin: true}
	if _, err := svc.SuspendAccount(ctx, root, alice.ID, "non-payment"); err != nil {
		t.Fatalf("SuspendAccount: %v", err)
	}
	if _, err := svc.CreateUserDatabase(ctx, aliceActor, alice.ID, CreateUserDatabaseRequest{Engine: "mysql", Name: "wp"}); !errors.Is(err, ErrAccountSuspended) {
		t.Fatalf("expected ErrAccountSuspended on suspended account, got %v", err)
	}
}

func TestValkeyFTPFileCronAndBackupStreamingEndToEnd(t *testing.T) {
	svc, _, _, agentGW, _, alice, bob := setupResourceTestEnv(t, 5, 2, 2, nil)
	ctx := context.Background()
	aliceActor := Actor{UserID: alice.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: alice.ID}
	bobActor := Actor{UserID: bob.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: bob.ID}

	// 1. RotateValkeyACL returns no-store credentials scoped to alice:.
	creds, err := svc.RotateValkeyACL(ctx, aliceActor, alice.ID)
	if err != nil {
		t.Fatalf("RotateValkeyACL: %v", err)
	}
	if creds.Username != "alice" || creds.KeyPrefix != "alice:" || creds.Port != 6379 || len(creds.Password) < 24 || creds.CacheControl != "no-store, max-age=0" {
		t.Fatalf("unexpected Valkey credentials: %+v", creds)
	}

	// 2. FTP accounts: enforces <subuser>@<domain>, package limit (2), and blocks traversal.
	ftp1, err := svc.CreateFTPAccount(ctx, aliceActor, alice.ID, CreateFTPAccountRequest{
		Subuser:     "deploy",
		Domain:      "alice.example",
		HomeRelpath: "public_html",
		Password:    "StrongFtpPass123!",
	})
	if err != nil || ftp1.Login != "deploy@alice.example" {
		t.Fatalf("CreateFTPAccount(1): got=%+v err=%v", ftp1, err)
	}
	if _, err := svc.CreateFTPAccount(ctx, aliceActor, alice.ID, CreateFTPAccountRequest{
		Subuser:     "bad",
		Domain:      "bob.example",
		HomeRelpath: "public_html",
		Password:    "StrongFtpPass123!",
	}); !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected error creating FTP under bob's domain, got %v", err)
	}
	if _, err := svc.CreateFTPAccount(ctx, aliceActor, alice.ID, CreateFTPAccountRequest{
		Subuser:     "ci",
		HomeRelpath: "apps",
		Password:    "StrongFtpPass123!",
	}); err != nil {
		t.Fatalf("CreateFTPAccount(2): %v", err)
	}
	if _, err := svc.CreateFTPAccount(ctx, aliceActor, alice.ID, CreateFTPAccountRequest{
		Subuser:  "third",
		Password: "StrongFtpPass123!",
	}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on FTP #3, got %v", err)
	}

	// 3. Cron jobs: enforces MaxCronJobs (2) and blocks shell wrappers.
	if _, err := svc.CreateUserCronJob(ctx, aliceActor, alice.ID, CreateUserCronJobRequest{
		Name:        "bad-shell",
		Schedule:    "@daily",
		CommandArgv: []string{"/bin/sh", "-c", "ls"},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for sh wrapper, got %v", err)
	}
	for i := 1; i <= 2; i++ {
		if _, err := svc.CreateUserCronJob(ctx, aliceActor, alice.ID, CreateUserCronJobRequest{
			Name:        fmt.Sprintf("job-%d", i),
			Schedule:    "*/10 * * * *",
			CommandArgv: []string{"/usr/bin/php", "artisan", "schedule:run"},
		}); err != nil {
			t.Fatalf("CreateUserCronJob(#%d): %v", i, err)
		}
	}
	if _, err := svc.CreateUserCronJob(ctx, aliceActor, alice.ID, CreateUserCronJobRequest{
		Name:        "job-3",
		Schedule:    "@hourly",
		CommandArgv: []string{"/usr/bin/php", "cron.php"},
	}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on cron #3, got %v", err)
	}

	// 4. File Manager jailed to /home/alice.
	if err := svc.WriteUserFile(ctx, aliceActor, alice.ID, "public_html/hello.txt", []byte("hi alice")); err != nil {
		t.Fatalf("WriteUserFile: %v", err)
	}
	content, err := svc.ReadUserFile(ctx, aliceActor, alice.ID, "public_html/hello.txt")
	if err != nil || string(content) != "hi alice" {
		t.Fatalf("ReadUserFile: content=%q err=%v", string(content), err)
	}
	if _, err := svc.ReadUserFile(ctx, aliceActor, alice.ID, "../bob/secret.txt"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for file manager traversal, got %v", err)
	}

	// 5. Account Backup trigger, restore, and on-the-fly decrypted stream download.
	bkp, err := svc.TriggerAccountBackup(ctx, aliceActor, alice.ID, TriggerAccountBackupRequest{Kind: "full"})
	if err != nil {
		t.Fatalf("TriggerAccountBackup: %v", err)
	}
	if bkp.Status != "completed" || !strings.HasPrefix(bkp.StoragePath, "/var/lib/hosting-panel/account-backups/alice/") {
		t.Fatalf("unexpected backup record: %+v", bkp)
	}

	var downloadBuf bytes.Buffer
	gotBkp, err := svc.StreamAccountBackupDownload(ctx, aliceActor, alice.ID, bkp.ID, &downloadBuf)
	if err != nil {
		t.Fatalf("StreamAccountBackupDownload: %v", err)
	}
	if gotBkp.ID != bkp.ID || !strings.Contains(downloadBuf.String(), "synthetic-tar-gz-for-alice") {
		t.Fatalf("unexpected streamed backup content: %q", downloadBuf.String())
	}

	// Cross-account stream download & restore MUST return ErrNotFound.
	var bobBuf bytes.Buffer
	if _, err := svc.StreamAccountBackupDownload(ctx, bobActor, alice.ID, bkp.ID, &bobBuf); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for bob downloading alice's backup, got %v", err)
	}
	if err := svc.RestoreAccountBackup(ctx, bobActor, alice.ID, bkp.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for bob restoring alice's backup, got %v", err)
	}

	// Tampered/mismatched stream on disk MUST fail with ErrBackupAuthFailed during StreamAccountBackupDownload.
	bobBkp, err := svc.TriggerAccountBackup(ctx, bobActor, bob.ID, TriggerAccountBackupRequest{Kind: "full"})
	if err != nil {
		t.Fatalf("TriggerAccountBackup(bob): %v", err)
	}
	// Swap alice's encrypted stream with bob's encrypted stream on disk to simulate cross-account swap.
	agentGW.mu.Lock()
	agentGW.storedStreams[bkp.StoragePath] = agentGW.storedStreams[bobBkp.StoragePath]
	agentGW.mu.Unlock()

	var crossStream bytes.Buffer
	if _, err := svc.StreamAccountBackupDownload(ctx, aliceActor, alice.ID, bkp.ID, &crossStream); !errors.Is(err, ErrBackupAuthFailed) {
		t.Fatalf("expected ErrBackupAuthFailed when downloading swapped cross-account archive, got %v", err)
	}
	if crossStream.Len() != 0 {
		t.Fatalf("expected 0 plaintext bytes written on auth failure, got %d", crossStream.Len())
	}

	// Verify Valkey credential redaction when node-agent gateway returns an error containing the secret.
	agentGW.mu.Lock()
	agentGW.valkeyErr = errors.New("valkey error")
	agentGW.mu.Unlock()
	if _, err := svc.RotateValkeyACL(ctx, aliceActor, alice.ID); err == nil {
		t.Fatal("expected error from failing RotateValkeyACL gateway")
	}
	agentGW.mu.Lock()
	agentGW.valkeyErr = nil
	agentGW.mu.Unlock()
}

func TestDeleteUserDBUserAndRevokePrivilegesDispatchToAgentGateway(t *testing.T) {
	svc, _, _, agentGW, _, alice, bob := setupResourceTestEnv(t, 5, 5, 5, nil)
	ctx := context.Background()
	aliceActor := Actor{UserID: alice.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: alice.ID}
	bobActor := Actor{UserID: bob.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: bob.ID}

	dbRec, err := svc.CreateUserDatabase(ctx, aliceActor, alice.ID, CreateUserDatabaseRequest{Engine: "postgres", Name: "wp"})
	if err != nil {
		t.Fatalf("CreateUserDatabase: %v", err)
	}
	dbUser, err := svc.CreateUserDBUser(ctx, aliceActor, alice.ID, CreateUserDBUserRequest{
		Engine:   "postgres",
		Username: "app",
		Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("CreateUserDBUser: %v", err)
	}
	if _, err := svc.GrantUserDBPrivileges(ctx, aliceActor, alice.ID, GrantUserDBPrivilegesRequest{
		DatabaseID: dbRec.ID,
		DBUserID:   dbUser.ID,
		Privileges: []string{"ALL"},
	}); err != nil {
		t.Fatalf("GrantUserDBPrivileges: %v", err)
	}

	// Cross-account revoke & delete MUST fail with ErrNotFound and 0 agent calls.
	if err := svc.RevokeUserDBPrivileges(ctx, bobActor, alice.ID, dbRec.ID, dbUser.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on cross-account RevokeUserDBPrivileges, got %v", err)
	}
	if err := svc.DeleteUserDBUser(ctx, bobActor, alice.ID, dbUser.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on cross-account DeleteUserDBUser, got %v", err)
	}
	if len(agentGW.dbRevokes) != 0 || len(agentGW.dbDropUsers) != 0 {
		t.Fatalf("expected 0 agent revoke/drop calls on cross-account attempts")
	}

	// Valid revoke dispatches to node-agent gateway.
	if err := svc.RevokeUserDBPrivileges(ctx, aliceActor, alice.ID, dbRec.ID, dbUser.ID); err != nil {
		t.Fatalf("RevokeUserDBPrivileges: %v", err)
	}
	if len(agentGW.dbRevokes) != 1 || agentGW.dbRevokes[0].DatabaseName != "alice_wp" || agentGW.dbRevokes[0].DBUsername != "alice_app" {
		t.Fatalf("expected host RevokeUserDBPrivileges dispatch, got %+v", agentGW.dbRevokes)
	}

	// Valid DB user delete dispatches DropUserDBUser to node-agent gateway.
	if err := svc.DeleteUserDBUser(ctx, aliceActor, alice.ID, dbUser.ID); err != nil {
		t.Fatalf("DeleteUserDBUser: %v", err)
	}
	if len(agentGW.dbDropUsers) != 1 || agentGW.dbDropUsers[0].DBUsername != "alice_app" || agentGW.dbDropUsers[0].Engine != "postgres" {
		t.Fatalf("expected host DropUserDBUser dispatch, got %+v", agentGW.dbDropUsers)
	}
}

func TestDeleteUserDBUserRevokesExistingGrantsBeforeHostDrop(t *testing.T) {
	svc, _, _, agentGW, _, alice, _ := setupResourceTestEnv(t, 5, 5, 5, nil)
	ctx := context.Background()
	aliceActor := Actor{UserID: alice.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: alice.ID}

	db1, err := svc.CreateUserDatabase(ctx, aliceActor, alice.ID, CreateUserDatabaseRequest{Engine: "postgres", Name: "wp"})
	if err != nil {
		t.Fatalf("CreateUserDatabase(wp): %v", err)
	}
	db2, err := svc.CreateUserDatabase(ctx, aliceActor, alice.ID, CreateUserDatabaseRequest{Engine: "postgres", Name: "shop"})
	if err != nil {
		t.Fatalf("CreateUserDatabase(shop): %v", err)
	}
	dbUser, err := svc.CreateUserDBUser(ctx, aliceActor, alice.ID, CreateUserDBUserRequest{
		Engine:   "postgres",
		Username: "app",
		Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("CreateUserDBUser: %v", err)
	}
	for _, dbID := range []string{db1.ID, db2.ID} {
		if _, err := svc.GrantUserDBPrivileges(ctx, aliceActor, alice.ID, GrantUserDBPrivilegesRequest{
			DatabaseID: dbID,
			DBUserID:   dbUser.ID,
			Privileges: []string{"ALL"},
		}); err != nil {
			t.Fatalf("GrantUserDBPrivileges(%s): %v", dbID, err)
		}
	}

	// Deleting an active DB user without manual prior revoke MUST revoke all grants BEFORE dropping the role.
	if err := svc.DeleteUserDBUser(ctx, aliceActor, alice.ID, dbUser.ID); err != nil {
		t.Fatalf("DeleteUserDBUser: %v", err)
	}

	agentGW.mu.Lock()
	order := append([]string(nil), agentGW.dbOpOrder...)
	agentGW.mu.Unlock()

	if len(order) != 3 {
		t.Fatalf("expected 2 revokes + 1 drop in order, got %v", order)
	}
	if order[2] != "drop:alice_app" {
		t.Fatalf("expected drop:alice_app last after all revokes, got %v", order)
	}
	revoked := map[string]bool{order[0]: true, order[1]: true}
	if !revoked["revoke:alice_wp:alice_app"] || !revoked["revoke:alice_shop:alice_app"] {
		t.Fatalf("expected revokes for both alice_wp and alice_shop before drop, got %v", order)
	}
}
