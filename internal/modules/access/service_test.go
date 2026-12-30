package access_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/access"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type stubAuthz struct {
	scopes map[string]access.ScopeFilter
	perms  map[string]map[string]bool
}

func (a *stubAuthz) AllowedScope(_ context.Context, userID string) (access.ScopeFilter, error) {
	return a.scopes[userID].Clone(), nil
}

func (a *stubAuthz) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if !a.scopes[userID].Allows(zoneID, subzoneID) {
		return false, nil
	}
	return a.perms[userID][perm], nil
}

type stubApps map[string]access.AppInfo

func (m stubApps) GetApp(_ context.Context, appID string) (access.AppInfo, error) {
	a, ok := m[appID]
	if !ok {
		return access.AppInfo{}, access.ErrNotFound
	}
	return a.Clone(), nil
}

type spyAudit struct {
	mu     sync.Mutex
	events []access.AuditEvent
}

func (s *spyAudit) RecordAudit(_ context.Context, evt access.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, evt)
	return nil
}

func (s *spyAudit) list() []access.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]access.AuditEvent, len(s.events))
	copy(out, s.events)
	return out
}

type countingStore struct {
	*access.MemoryStore
	listAccountsCalls atomic.Int64
}

func (s *countingStore) ListAccountsByApp(ctx context.Context, appID string) ([]access.AccessAccount, error) {
	s.listAccountsCalls.Add(1)
	return s.MemoryStore.ListAccountsByApp(ctx, appID)
}

type fakeAgent struct {
	agentv1.NodeAgentServiceClient
	mu             sync.Mutex
	syncAccountReq *agentv1.SyncAccessAccountRequest
	delAccountReq  *agentv1.DeleteAccessAccountRequest
	syncSSHKeysReq *agentv1.SyncSSHKeysRequest
	kickReq        *agentv1.KickAccessSessionRequest
	syncErr        error
	sessions       []*agentv1.ActiveAccessSession
}

func (f *fakeAgent) SyncAccessAccount(_ context.Context, in *agentv1.SyncAccessAccountRequest, _ ...grpc.CallOption) (*agentv1.SyncAccessAccountResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.syncAccountReq = in
	if f.syncErr != nil {
		return nil, f.syncErr
	}
	return &agentv1.SyncAccessAccountResponse{Username: in.GetUsername(), SshReloaded: true}, nil
}

func (f *fakeAgent) DeleteAccessAccount(_ context.Context, in *agentv1.DeleteAccessAccountRequest, _ ...grpc.CallOption) (*agentv1.DeleteAccessAccountResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delAccountReq = in
	if f.syncErr != nil {
		return nil, f.syncErr
	}
	return &agentv1.DeleteAccessAccountResponse{Deleted: true, SshReloaded: true}, nil
}

func (f *fakeAgent) SyncSSHKeys(_ context.Context, in *agentv1.SyncSSHKeysRequest, _ ...grpc.CallOption) (*agentv1.SyncSSHKeysResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.syncSSHKeysReq = in
	if f.syncErr != nil {
		return nil, f.syncErr
	}
	return &agentv1.SyncSSHKeysResponse{KeyCount: int32(len(in.GetKeys()))}, nil
}

func (f *fakeAgent) ListActiveAccessSessions(_ context.Context, _ *agentv1.ListActiveAccessSessionsRequest, _ ...grpc.CallOption) (*agentv1.ListActiveAccessSessionsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &agentv1.ListActiveAccessSessionsResponse{Sessions: f.sessions}, nil
}

func (f *fakeAgent) KickAccessSession(_ context.Context, in *agentv1.KickAccessSessionRequest, _ ...grpc.CallOption) (*agentv1.KickAccessSessionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kickReq = in
	return &agentv1.KickAccessSessionResponse{Terminated: true, Message: "terminated"}, nil
}

type fakeDialer struct{ agent *fakeAgent }

func (d fakeDialer) Dial(_ context.Context, _ string) (agentv1.NodeAgentServiceClient, func() error, error) {
	return d.agent, func() error { return nil }, nil
}

func mustEd25519Key(t *testing.T, comment string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		line += " " + comment
	}
	return line
}

func mustRSAKey(t *testing.T, bits int) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(%d): %v", bits, err)
	}
	sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func strPtr(s string) *string { return &s }

func setupAccessService(t *testing.T) (*access.Service, *countingStore, *fakeAgent, *spyAudit) {
	t.Helper()
	memStore := access.NewMemoryStore()
	cStore := &countingStore{MemoryStore: memStore}
	memCache := access.NewMemoryAccountCache(access.AccountsCacheL1TTL, access.AccountsCacheMissTTL)
	txRunner := access.NewMemoryTxRunner(memStore, memCache)
	agent := &fakeAgent{}
	audit := &spyAudit{}

	authz := &stubAuthz{
		scopes: map[string]access.ScopeFilter{
			"admin":       {All: true},
			"sub1-op":     {SubzoneOnly: []access.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"sub1-viewer": {SubzoneOnly: []access.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-1"}}},
			"zone1-only":  {ZoneOnlyIDs: []string{"zone-1"}},
			"zone2-op":    {ZoneCascadeIDs: []string{"zone-2"}},
		},
		perms: map[string]map[string]bool{
			"admin":       {access.PermAccessRead: true, access.PermAccessWrite: true},
			"sub1-op":     {access.PermAccessRead: true, access.PermAccessWrite: true},
			"sub1-viewer": {access.PermAccessRead: true, access.PermAccessWrite: false},
			"zone1-only":  {access.PermAccessRead: true, access.PermAccessWrite: true},
			"zone2-op":    {access.PermAccessRead: true, access.PermAccessWrite: true},
		},
	}

	apps := stubApps{
		"app-s1": {
			AppID:         "app-s1",
			TargetNodeID:  "node-1",
			ZoneID:        "zone-1",
			SubzoneID:     strPtr("sub-1"),
			ShortID:       "s1",
			PrimaryDomain: "s1.acme.com",
			NodeHost:      "node1.acme.com:9443",
		},
		"app-z1": {
			AppID:         "app-z1",
			TargetNodeID:  "node-1",
			ZoneID:        "zone-1",
			ShortID:       "z1",
			PrimaryDomain: "z1.acme.com",
		},
	}

	svc := access.NewService(access.Dependencies{
		Store:      cStore,
		Authorizer: authz,
		AppLookup:  apps,
		Dialer:     fakeDialer{agent: agent},
		Cache:      memCache,
		TxRunner:   txRunner,
		Audit:      audit,
		BcryptCost: bcrypt.MinCost,
	})
	return svc, cStore, agent, audit
}

func TestAccessAccountsCRUDCacheHitPostCommitInvalidationAndRollback(t *testing.T) {
	svc, store, agent, audit := setupAccessService(t)
	ctx := context.Background()

	// 1. Prime empty accounts cache -> 1 store read, repeat -> 0 store reads.
	list, err := svc.ListAccounts(ctx, "sub1-op", "app-s1")
	if err != nil || len(list) != 0 {
		t.Fatalf("initial ListAccounts: list=%+v err=%v", list, err)
	}
	list2, err := svc.ListAccounts(ctx, "sub1-op", "app-s1")
	if err != nil || len(list2) != 0 {
		t.Fatalf("cached ListAccounts: list=%+v err=%v", list2, err)
	}
	if store.listAccountsCalls.Load() != 1 {
		t.Fatalf("expected 1 store call (cache hit on repeat), got %d", store.listAccountsCalls.Load())
	}

	// 2. CreateAccount: hashes with bcrypt, syncs to node-agent, evicts cache post-commit, writes audit.
	acct, err := svc.CreateAccount(ctx, "sub1-op", "app-s1", access.CreateAccountRequest{
		Username:    "deploy_s1",
		Protocol:    access.ProtocolSFTP,
		HomeSubpath: "public/uploads",
		ReadOnly:    false,
		Password:    "MyStr0ng!Pass",
		IPAllowlist: []string{"192.0.2.55", "203.0.113.0/24"},
		QuotaMB:     512,
	})
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if !acct.HasPassword || acct.Username != "deploy_s1" || acct.Protocol != access.ProtocolSFTP {
		t.Fatalf("unexpected account: %+v", acct)
	}
	if agent.syncAccountReq == nil || agent.syncAccountReq.GetUsername() != "deploy_s1" {
		t.Fatalf("expected SyncAccessAccount called, got %+v", agent.syncAccountReq)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(agent.syncAccountReq.GetPasswordHash()), []byte("MyStr0ng!Pass")); err != nil {
		t.Fatalf("password_hash sent to agent does not verify with bcrypt: %v", err)
	}

	// Cache MUST have been evicted post-commit -> next ListAccounts hits store and returns 1 account.
	list3, err := svc.ListAccounts(ctx, "sub1-op", "app-s1")
	if err != nil || len(list3) != 1 || list3[0].ID != acct.ID {
		t.Fatalf("post-create ListAccounts unexpected: list=%+v err=%v", list3, err)
	}
	if store.listAccountsCalls.Load() != 2 {
		t.Fatalf("expected 2 store calls after eviction, got %d", store.listAccountsCalls.Load())
	}
	// Mutating returned slice must NOT corrupt cached snapshot (zero-copy immutability).
	list3[0].Username = "corrupted"
	list3[0].IPAllowlist[0] = "0.0.0.0/0"
	list4, err := svc.ListAccounts(ctx, "sub1-op", "app-s1")
	if err != nil || list4[0].Username != "deploy_s1" || list4[0].IPAllowlist[0] != "192.0.2.55/32" {
		t.Fatalf("cached snapshot was mutated externally: %+v", list4)
	}
	if store.listAccountsCalls.Load() != 2 {
		t.Fatalf("expected 0 extra store calls on repeat read, got %d", store.listAccountsCalls.Load())
	}

	// 3. Rollback safety: if node-agent SyncAccessAccount fails, DB rolls back AND cache stays warm.
	agent.syncErr = status.Error(codes.Internal, "sshd -t failed")
	if _, err := svc.CreateAccount(ctx, "sub1-op", "app-s1", access.CreateAccountRequest{
		Username: "rollback_user",
		Protocol: access.ProtocolSFTP,
		Password: "MyStr0ng!Pass",
	}); err == nil {
		t.Fatalf("expected error when SyncAccessAccount fails")
	}
	agent.syncErr = nil
	listAfterRb, err := svc.ListAccounts(ctx, "sub1-op", "app-s1")
	if err != nil || len(listAfterRb) != 1 {
		t.Fatalf("expected rolled-back account absent, got %+v err=%v", listAfterRb, err)
	}
	if store.listAccountsCalls.Load() != 2 {
		t.Fatalf("rolled-back tx must NOT evict cache; store calls=%d", store.listAccountsCalls.Load())
	}

	// 4. UpdateAccount + post-commit eviction
	ro := true
	disabled := access.StatusDisabled
	updated, err := svc.UpdateAccount(ctx, "sub1-op", "app-s1", acct.ID, access.UpdateAccountRequest{
		ReadOnly: &ro,
		Status:   &disabled,
	})
	if err != nil || !updated.ReadOnly || updated.Status != access.StatusDisabled || agent.syncAccountReq.GetEnabled() {
		t.Fatalf("UpdateAccount unexpected: updated=%+v err=%v enabled=%v", updated, err, agent.syncAccountReq.GetEnabled())
	}

	// 5. RotatePassword: returns new password once, updates bcrypt hash, evicts cache, never audits password!
	rot, err := svc.RotatePassword(ctx, "sub1-op", "app-s1", acct.ID, access.RotatePasswordRequest{})
	if err != nil || len(rot.Password) != access.GeneratedPasswordLen {
		t.Fatalf("RotatePassword unexpected: rot=%+v err=%v", rot, err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(agent.syncAccountReq.GetPasswordHash()), []byte(rot.Password)); err != nil {
		t.Fatalf("rotated password does not match synced bcrypt hash: %v", err)
	}
	for _, ev := range audit.list() {
		for k, v := range ev.Metadata {
			if strings.Contains(v, rot.Password) || strings.Contains(k, "password") && v == rot.Password {
				t.Fatalf("plaintext password leaked into audit event %+v", ev)
			}
		}
	}

	// 6. FileZilla XML profile: valid XML, Logontype=2, ZERO password or hash embedded!
	xmlBytes, filename, err := svc.GetFileZillaProfile(ctx, "sub1-op", "app-s1", acct.ID)
	if err != nil || filename != "filezilla-deploy_s1.xml" {
		t.Fatalf("GetFileZillaProfile: filename=%q err=%v", filename, err)
	}
	xmlStr := string(xmlBytes)
	if !strings.Contains(xmlStr, "<Host>node1.acme.com</Host>") ||
		!strings.Contains(xmlStr, "<Protocol>1</Protocol>") ||
		!strings.Contains(xmlStr, "<Logontype>2</Logontype>") ||
		!strings.Contains(xmlStr, "<User>deploy_s1</User>") {
		t.Fatalf("unexpected FileZilla XML:\n%s", xmlStr)
	}
	if strings.Contains(xmlStr, "<Pass") || strings.Contains(xmlStr, rot.Password) || strings.Contains(xmlStr, "$2a$") {
		t.Fatalf("FileZilla XML must NEVER embed passwords or hashes:\n%s", xmlStr)
	}

	// 7. DeleteAccount + post-commit eviction
	if err := svc.DeleteAccount(ctx, "sub1-op", "app-s1", acct.ID); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}
	if agent.delAccountReq == nil || agent.delAccountReq.GetAccountId() != acct.ID {
		t.Fatalf("expected DeleteAccessAccount RPC called")
	}
	finalList, err := svc.ListAccounts(ctx, "sub1-op", "app-s1")
	if err != nil || len(finalList) != 0 {
		t.Fatalf("expected 0 accounts after delete, got %+v err=%v", finalList, err)
	}
}

func TestSSHKeysSessionsValidationAndIDOR(t *testing.T) {
	svc, _, agent, _ := setupAccessService(t)
	ctx := context.Background()

	acct, err := svc.CreateAccount(ctx, "sub1-op", "app-s1", access.CreateAccountRequest{
		Username: "ssh_user1",
		Protocol: access.ProtocolSSH,
	})
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	// Valid ed25519 key accepted and synced
	edKey := mustEd25519Key(t, "laptop")
	k1, err := svc.AddSSHKey(ctx, "sub1-op", "app-s1", access.AddSSHKeyRequest{
		AccountID: acct.ID,
		Label:     "Work Laptop",
		PublicKey: edKey,
	})
	if err != nil || k1.KeyType != "ssh-ed25519" || !strings.HasPrefix(k1.FingerprintSHA256, "SHA256:") {
		t.Fatalf("AddSSHKey ed25519: key=%+v err=%v", k1, err)
	}
	if agent.syncSSHKeysReq == nil || len(agent.syncSSHKeysReq.GetKeys()) != 1 {
		t.Fatalf("expected SyncSSHKeys called with 1 key, got %+v", agent.syncSSHKeysReq)
	}

	// Duplicate fingerprint rejected with ErrConflict
	if _, err := svc.AddSSHKey(ctx, "sub1-op", "app-s1", access.AddSSHKeyRequest{
		AccountID: acct.ID,
		Label:     "Dup",
		PublicKey: edKey,
	}); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("duplicate ssh key expected ErrConflict, got %v", err)
	}

	// Weak 1024-bit RSA and options/newline injection MUST be rejected!
	weakRSA := mustRSAKey(t, 1024)
	for _, bad := range []string{
		weakRSA,
		`command="/bin/sh" ` + edKey,
		edKey + "\n" + edKey,
		"ssh-dss AAAAB3NzaC1kc3M=",
	} {
		if _, err := svc.AddSSHKey(ctx, "sub1-op", "app-s1", access.AddSSHKeyRequest{
			AccountID: acct.ID,
			Label:     "Bad",
			PublicKey: bad,
		}); !errors.Is(err, access.ErrInvalidInput) {
			t.Fatalf("bad SSH key expected ErrInvalidInput, got %v", err)
		}
	}

	// Cross-app IDOR: adding SSH key to app-z1 referencing app-s1's account MUST return ErrNotFound!
	if _, err := svc.AddSSHKey(ctx, "admin", "app-z1", access.AddSSHKeyRequest{
		AccountID: acct.ID,
		Label:     "CrossApp",
		PublicKey: mustEd25519Key(t, "other"),
	}); !errors.Is(err, access.ErrNotFound) {
		t.Fatalf("cross-app account_id expected ErrNotFound, got %v", err)
	}

	// DeleteSSHKey re-syncs empty key list
	if err := svc.DeleteSSHKey(ctx, "sub1-op", "app-s1", k1.ID); err != nil {
		t.Fatalf("DeleteSSHKey: %v", err)
	}
	if len(agent.syncSSHKeysReq.GetKeys()) != 0 {
		t.Fatalf("expected SyncSSHKeys called with 0 remaining keys, got %d", len(agent.syncSSHKeysReq.GetKeys()))
	}

	// Active sessions & KickSession
	agent.sessions = []*agentv1.ActiveAccessSession{
		{SessionId: "s1", Username: "ssh_user1", Protocol: agentv1.AccessProtocol_ACCESS_PROTOCOL_SFTP, RemoteIp: "203.0.113.10", Pid: 4321, ConnectedSinceUnixMs: time.Now().UnixMilli()},
	}
	sessions, err := svc.ListActiveSessions(ctx, "sub1-viewer", "app-s1", "")
	if err != nil || len(sessions) != 1 || sessions[0].PID != 4321 {
		t.Fatalf("ListActiveSessions: %+v err=%v", sessions, err)
	}
	// Viewer cannot kick sessions
	if _, err := svc.KickSession(ctx, "sub1-viewer", "app-s1", 4321, access.KickSessionRequest{}); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("viewer kick expected ErrForbidden, got %v", err)
	}
	// PID <= 1 rejected
	if _, err := svc.KickSession(ctx, "sub1-op", "app-s1", 1, access.KickSessionRequest{}); !errors.Is(err, access.ErrInvalidInput) {
		t.Fatalf("pid=1 kick expected ErrInvalidInput, got %v", err)
	}
	kicked, err := svc.KickSession(ctx, "sub1-op", "app-s1", 4321, access.KickSessionRequest{Username: "ssh_user1"})
	if err != nil || !kicked.Terminated || agent.kickReq.GetPid() != 4321 {
		t.Fatalf("KickSession: %+v err=%v", kicked, err)
	}

	// Cross-zone & zone_only IDOR MUST return ErrNotFound (404)
	for _, user := range []string{"zone2-op", "zone1-only"} {
		if _, err := svc.ListAccounts(ctx, user, "app-s1"); !errors.Is(err, access.ErrNotFound) {
			t.Fatalf("%s ListAccounts IDOR expected ErrNotFound, got %v", user, err)
		}
		if _, err := svc.OpenTerminal(ctx, user, "app-s1", access.TerminalInitOptions{}); !errors.Is(err, access.ErrNotFound) {
			t.Fatalf("%s OpenTerminal IDOR expected ErrNotFound, got %v", user, err)
		}
	}
	// Viewer cannot open terminal -> ErrForbidden (403)
	if _, err := svc.OpenTerminal(ctx, "sub1-viewer", "app-s1", access.TerminalInitOptions{}); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("viewer OpenTerminal expected ErrForbidden, got %v", err)
	}
	// OpenTerminal rejects absolute host paths, traversal working_dir, and foreign/reserved usernames!
	for _, badOpts := range []access.TerminalInitOptions{
		{WorkingDir: "/etc"},
		{WorkingDir: "/srv/apps/other-app"},
		{WorkingDir: "../other-app"},
		{Username: "root"},
		{Username: "other_tenant_user"},
	} {
		if _, err := svc.OpenTerminal(ctx, "sub1-op", "app-s1", badOpts); !errors.Is(err, access.ErrInvalidInput) {
			t.Fatalf("OpenTerminal(%+v) expected ErrInvalidInput, got %v", badOpts, err)
		}
	}
}

func TestAccountsCacheSingleFlightCoalescing(t *testing.T) {
	svc, store, _, _ := setupAccessService(t)
	ctx := context.Background()

	// Create 1 account, then warm concurrently with 24 goroutines -> only 1 store query!
	if _, err := svc.CreateAccount(ctx, "sub1-op", "app-s1", access.CreateAccountRequest{
		Username: "sf_user",
		Protocol: access.ProtocolSFTP,
		Password: "Str0ngPassword!",
	}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	store.listAccountsCalls.Store(0)

	const readers = 24
	var wg sync.WaitGroup
	start := make(chan struct{})
	errCh := make(chan error, readers)
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			accts, err := svc.ListAccounts(ctx, "sub1-op", "app-s1")
			if err != nil {
				errCh <- err
				return
			}
			if len(accts) != 1 || accts[0].Username != "sf_user" {
				errCh <- errors.New("unexpected accounts snapshot")
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent ListAccounts error: %v", err)
	}
	if calls := store.listAccountsCalls.Load(); calls != 1 {
		t.Fatalf("single-flight coalescing expected exactly 1 store call across %d readers, got %d", readers, calls)
	}
}
