package repo_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
	hostingrepo "github.com/hosting-panel/hosting-panel/internal/modules/hosting/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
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
	// Short socket directory under /tmp to stay well below Linux's 108-byte sun_path limit.
	sockDir, err := os.MkdirTemp("/tmp", "hp-hostrepo-*")
	if err != nil {
		t.Fatalf("create short socket dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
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
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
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

// pgTestIdentityGateway implements hosting.IdentityGateway directly against the
// ephemeral PostgreSQL identity_users table so tests exercise real FK, email UNIQUE,
// and username UNIQUE constraints without violating modular monolith import boundaries.
type pgTestIdentityGateway struct {
	pool *pgxpool.Pool

	mu      sync.Mutex
	revoked []string
}

func (g *pgTestIdentityGateway) CreateUser(ctx context.Context, input identity.CreateUserInput) (identity.User, error) {
	email := strings.ToLower(strings.TrimSpace(input.Email))
	username := strings.ToLower(strings.TrimSpace(input.Username))
	if email == "" {
		return identity.User{}, identity.ErrInvalidInput
	}
	persona := input.Persona
	if persona == "" {
		persona = identity.PersonaZoneUser
	}
	var b [12]byte
	_, _ = rand.Read(b[:])
	id := "usr_" + hex.EncodeToString(b[:])
	now := time.Now().UTC().Truncate(time.Microsecond)

	var usernameArg any
	if username != "" {
		usernameArg = username
	}
	_, err := g.pool.Exec(ctx, `
		INSERT INTO identity_users (id, email, username, persona, owner_reseller_id, password_hash, display_name, status, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $8)
	`, id, email, usernameArg, string(persona), input.OwnerResellerID, "$argon2id$test$hash", input.DisplayName, now)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return identity.User{}, identity.ErrAlreadyExists
		}
		return identity.User{}, err
	}
	return identity.User{
		ID:              id,
		Email:           email,
		Username:        username,
		Persona:         persona,
		OwnerResellerID: input.OwnerResellerID,
		DisplayName:     input.DisplayName,
		Status:          identity.UserStatusActive,
		CreatedAt:       now,
		UpdatedAt:       now,
	}, nil
}

func (g *pgTestIdentityGateway) RevokeUserSessions(_ context.Context, userID string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.revoked = append(g.revoked, userID)
	return nil
}

func (g *pgTestIdentityGateway) RevokedUserIDs() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, len(g.revoked))
	copy(out, g.revoked)
	return out
}

type spyInvalidator struct {
	mu      sync.Mutex
	calls   int
	keys    []string
	tags    []string
	onEvict func(ctx context.Context, keys, tags []string)
}

func (s *spyInvalidator) Evict(ctx context.Context, keys, tags []string) error {
	s.mu.Lock()
	s.calls++
	s.keys = append(s.keys, keys...)
	s.tags = append(s.tags, tags...)
	cb := s.onEvict
	s.mu.Unlock()
	if cb != nil {
		cb(ctx, keys, tags)
	}
	return nil
}

func (s *spyInvalidator) StartSubscriber(_ context.Context) error {
	return nil
}

func (s *spyInvalidator) CallCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func seedTestNode(t *testing.T, ctx context.Context, pool *pgxpool.Pool, nodeID string) {
	t.Helper()
	_, err := pool.Exec(ctx, `
		INSERT INTO nodes_hosts (id, name, address)
		VALUES ($1, $2, '127.0.0.1:9443')
		ON CONFLICT (id) DO NOTHING
	`, nodeID, "host-"+nodeID)
	if err != nil {
		t.Fatalf("seed node %s: %v", nodeID, err)
	}
}

func rootActor() hosting.Actor {
	return hosting.Actor{
		UserID:        "usr_root_admin",
		Persona:       identity.PersonaRootAdmin,
		IsGlobalAdmin: true,
	}
}

func standardPkgLimits() hosting.PackageLimits {
	return hosting.PackageLimits{
		DiskQuotaMB:      1024,
		BandwidthQuotaMB: 10240,
		MaxInodes:        100000,
		CPUMillicores:    1000,
		MemoryMB:         1024,
		IOMbps:           50,
		MaxProcesses:     64,
		MaxAddonDomains:  5,
		MaxSubdomains:    10,
		MaxParkedDomains: 5,
		MaxDatabases:     5,
		MaxDBConnections: 25,
		MaxFTPAccounts:   5,
		MaxCronJobs:      10,
		ShellAccess:      hosting.ShellAccessDisabled,
		AllowedRuntimes:  []string{hosting.RuntimeStatic, hosting.RuntimePHP},
	}
}

func TestConcurrentCreateAccountSerializesResellerPoolLock(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()
	seedTestNode(t, ctx, pool, "node-1")

	repo := hostingrepo.NewPostgresRepository(pool)
	// Compile-time / runtime assertions matching Task 4 contract.
	var _ hosting.Repository = repo
	var _ hosting.TxRunner = repo

	idGW := &pgTestIdentityGateway{pool: pool}
	svc := hosting.NewService(repo, repo, hosting.WithIdentityGateway(idGW))

	aclID := hosting.DefaultACLListID
	res, err := svc.CreateReseller(ctx, rootActor(), hosting.CreateResellerRequest{
		Username:         "acmehost",
		Email:            "acme@reseller.test",
		Password:         "strong-reseller-pass-123",
		CompanyName:      "Acme Hosting",
		ACLListID:        &aclID,
		MaxAccounts:      2,
		DiskQuotaMB:      20480,
		BandwidthQuotaMB: 204800,
		MaxInodes:        500000,
		CPUMillicores:    4000,
		MemoryMB:         8192,
		MaxDatabases:     50,
		AllowedNodeIDs:   []string{"node-1"},
	})
	if err != nil {
		t.Fatalf("CreateReseller: %v", err)
	}

	resActor := hosting.Actor{
		UserID:     res.IdentityUserID,
		Persona:    identity.PersonaReseller,
		ResellerID: res.ID,
	}

	pkg, err := svc.CreatePackage(ctx, resActor, hosting.CreatePackageRequest{
		Name:          "starter",
		FeatureListID: hosting.RootDefaultFeatureListID,
		Limits:        standardPkgLimits(),
	})
	if err != nil {
		t.Fatalf("CreatePackage: %v", err)
	}

	const goroutines = 5
	startCh := make(chan struct{})
	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		quotaErrs atomic.Int32
		otherErrs sync.Mutex
		errs      []error
		acctMu    sync.Mutex
		created   []hosting.Account
	)

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		idx := i
		go func() {
			defer wg.Done()
			<-startCh
			acct, err := svc.CreateAccount(ctx, resActor, hosting.CreateAccountRequest{
				Username:      fmt.Sprintf("user%d", idx+1),
				PrimaryDomain: fmt.Sprintf("site%d.test", idx+1),
				ContactEmail:  fmt.Sprintf("user%d@agency.test", idx+1),
				Password:      "strong-user-pass-123",
				PackageID:     pkg.ID,
				NodeID:        "node-1",
			})
			if err == nil {
				succeeded.Add(1)
				acctMu.Lock()
				created = append(created, acct)
				acctMu.Unlock()
				return
			}
			if errors.Is(err, hosting.ErrQuotaExceeded) {
				quotaErrs.Add(1)
				return
			}
			otherErrs.Lock()
			errs = append(errs, err)
			otherErrs.Unlock()
		}()
	}

	close(startCh)
	wg.Wait()

	if len(errs) > 0 {
		t.Fatalf("unexpected non-quota errors during concurrent CreateAccount: %v", errs)
	}
	if got := succeeded.Load(); got != 2 {
		t.Fatalf("expected exactly 2 accounts to succeed under max_accounts=2 FOR UPDATE lock, got %d (quotaErrs=%d)", got, quotaErrs.Load())
	}
	if got := quotaErrs.Load(); got != 3 {
		t.Fatalf("expected exactly 3 ErrQuotaExceeded failures, got %d", got)
	}

	// Verify DB holds exactly 2 accounts with distinct linux_uid values from hosting_linux_uid_seq.
	listed, err := repo.ListAccounts(ctx, hosting.AccountFilter{OwnerResellerID: &res.ID})
	if err != nil {
		t.Fatalf("ListAccounts: %v", err)
	}
	if len(listed) != 2 {
		t.Fatalf("expected 2 persisted accounts for reseller, got %d", len(listed))
	}
	if listed[0].LinuxUID == listed[1].LinuxUID || listed[0].LinuxUID < hosting.MinLinuxUID || listed[1].LinuxUID < hosting.MinLinuxUID {
		t.Fatalf("expected distinct valid linux_uid values >= %d, got %d and %d", hosting.MinLinuxUID, listed[0].LinuxUID, listed[1].LinuxUID)
	}
}

func TestDuplicateContactEmailAllowedAcrossEndUsers(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()
	seedTestNode(t, ctx, pool, "node-1")

	repo := hostingrepo.NewPostgresRepository(pool)
	idGW := &pgTestIdentityGateway{pool: pool}
	svc := hosting.NewService(repo, repo, hosting.WithIdentityGateway(idGW))

	pkg, err := svc.CreatePackage(ctx, rootActor(), hosting.CreatePackageRequest{
		Name:                "shared_basic",
		SharedWithResellers: true,
		FeatureListID:       hosting.RootDefaultFeatureListID,
		Limits:              standardPkgLimits(),
	})
	if err != nil {
		t.Fatalf("CreatePackage: %v", err)
	}

	alice, err := svc.CreateAccount(ctx, rootActor(), hosting.CreateAccountRequest{
		Username:      "alice",
		PrimaryDomain: "alice.test",
		ContactEmail:  "owner@agency.test",
		Password:      "alice-pass-1234",
		PackageID:     pkg.ID,
		NodeID:        "node-1",
	})
	if err != nil {
		t.Fatalf("CreateAccount(alice): %v", err)
	}

	bob, err := svc.CreateAccount(ctx, rootActor(), hosting.CreateAccountRequest{
		Username:      "bob",
		PrimaryDomain: "bob.test",
		ContactEmail:  "owner@agency.test",
		Password:      "bob-pass-1234",
		PackageID:     pkg.ID,
		NodeID:        "node-1",
	})
	if err != nil {
		t.Fatalf("CreateAccount(bob) with duplicate contact_email failed: %v", err)
	}

	if alice.ContactEmail != "owner@agency.test" || bob.ContactEmail != "owner@agency.test" {
		t.Fatalf("expected both accounts to persist contact_email='owner@agency.test', got alice=%q bob=%q", alice.ContactEmail, bob.ContactEmail)
	}
	if alice.IdentityUserID == bob.IdentityUserID {
		t.Fatalf("expected distinct identity_user_id rows, both got %q", alice.IdentityUserID)
	}

	var count int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM identity_users WHERE id IN ($1, $2)`, alice.IdentityUserID, bob.IdentityUserID).Scan(&count); err != nil {
		t.Fatalf("count identity_users: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 distinct identity_users rows, got %d", count)
	}
}

func TestClaimedETLDPlusOneBlocksCrossAccountSubdomain(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()
	seedTestNode(t, ctx, pool, "node-1")

	repo := hostingrepo.NewPostgresRepository(pool)
	idGW := &pgTestIdentityGateway{pool: pool}
	svc := hosting.NewService(repo, repo, hosting.WithIdentityGateway(idGW))

	pkg, err := svc.CreatePackage(ctx, rootActor(), hosting.CreatePackageRequest{
		Name:          "root_standard",
		FeatureListID: hosting.RootDefaultFeatureListID,
		Limits:        standardPkgLimits(),
	})
	if err != nil {
		t.Fatalf("CreatePackage: %v", err)
	}

	alice, err := svc.CreateAccount(ctx, rootActor(), hosting.CreateAccountRequest{
		Username:      "alice",
		PrimaryDomain: "brand.com",
		ContactEmail:  "alice@agency.test",
		Password:      "alice-pass-1234",
		PackageID:     pkg.ID,
		NodeID:        "node-1",
	})
	if err != nil {
		t.Fatalf("CreateAccount(alice): %v", err)
	}

	bob, err := svc.CreateAccount(ctx, rootActor(), hosting.CreateAccountRequest{
		Username:      "bob",
		PrimaryDomain: "other.com",
		ContactEmail:  "bob@agency.test",
		Password:      "bob-pass-1234",
		PackageID:     pkg.ID,
		NodeID:        "node-1",
	})
	if err != nil {
		t.Fatalf("CreateAccount(bob): %v", err)
	}

	aliceActor := hosting.Actor{UserID: alice.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: alice.ID}
	bobActor := hosting.Actor{UserID: bob.IdentityUserID, Persona: identity.PersonaEndUser, AccountID: bob.ID}

	// Bob attempting to add brand.com as an addon domain MUST fail with ErrDomainConflict.
	if _, err := svc.CreateDomain(ctx, bobActor, bob.ID, hosting.CreateDomainRequest{
		Domain:         "brand.com",
		Kind:           hosting.DomainKindAddon,
		DocrootRelpath: "brand",
		RuntimeType:    hosting.RuntimeStatic,
	}); !errors.Is(err, hosting.ErrDomainConflict) {
		t.Fatalf("expected ErrDomainConflict when bob adds brand.com, got %v", err)
	}

	// Bob attempting to add api.brand.com as an addon domain MUST fail with ErrDomainConflict.
	if _, err := svc.CreateDomain(ctx, bobActor, bob.ID, hosting.CreateDomainRequest{
		Domain:         "api.brand.com",
		Kind:           hosting.DomainKindAddon,
		DocrootRelpath: "api",
		RuntimeType:    hosting.RuntimeStatic,
	}); !errors.Is(err, hosting.ErrDomainConflict) {
		t.Fatalf("expected ErrDomainConflict when bob adds api.brand.com, got %v", err)
	}

	// Alice CAN add api.brand.com as a subdomain under her own primary domain.
	aliceDomains, err := repo.ListDomainsByAccount(ctx, alice.ID)
	if err != nil || len(aliceDomains) != 1 {
		t.Fatalf("expected 1 primary domain for alice, got len=%d err=%v", len(aliceDomains), err)
	}
	parentID := aliceDomains[0].ID
	sub, err := svc.CreateDomain(ctx, aliceActor, alice.ID, hosting.CreateDomainRequest{
		Domain:         "api.brand.com",
		Kind:           hosting.DomainKindSubdomain,
		ParentDomainID: &parentID,
		DocrootRelpath: "subdomains/api",
		RuntimeType:    hosting.RuntimePHP,
	})
	if err != nil {
		t.Fatalf("expected alice to create subdomain api.brand.com, got %v", err)
	}
	if sub.ETLDPlusOne != "brand.com" {
		t.Fatalf("expected etld_plus_one=brand.com, got %q", sub.ETLDPlusOne)
	}

	// Addon domain claim + release lifecycle: alice adds temp.org, deletes it, then bob claims temp.org.
	tempDom, err := svc.CreateDomain(ctx, aliceActor, alice.ID, hosting.CreateDomainRequest{
		Domain:         "temp.org",
		Kind:           hosting.DomainKindAddon,
		DocrootRelpath: "temp",
		RuntimeType:    hosting.RuntimeStatic,
	})
	if err != nil {
		t.Fatalf("alice CreateDomain(temp.org): %v", err)
	}
	if err := svc.DeleteDomain(ctx, aliceActor, alice.ID, tempDom.ID); err != nil {
		t.Fatalf("alice DeleteDomain(temp.org): %v", err)
	}
	if _, err := repo.GetClaimedRootDomain(ctx, "temp.org"); !errors.Is(err, hosting.ErrNotFound) {
		t.Fatalf("expected temp.org claim released after deleting last domain, got %v", err)
	}
	if _, err := svc.CreateDomain(ctx, bobActor, bob.ID, hosting.CreateDomainRequest{
		Domain:         "temp.org",
		Kind:           hosting.DomainKindAddon,
		DocrootRelpath: "temp",
		RuntimeType:    hosting.RuntimeStatic,
	}); err != nil {
		t.Fatalf("expected bob to claim released temp.org, got %v", err)
	}

	// Concurrent cross-account ClaimRootDomain race on race.org: exactly 1 succeeds, 1 gets ErrDomainConflict.
	raceStart := make(chan struct{})
	var raceWG sync.WaitGroup
	var raceOK, raceConflict atomic.Int32
	for _, tc := range []struct {
		actor  hosting.Actor
		acctID string
		dom    string
	}{
		{aliceActor, alice.ID, "app.race.org"},
		{bobActor, bob.ID, "www.race.org"},
	} {
		raceWG.Add(1)
		tc := tc
		go func() {
			defer raceWG.Done()
			<-raceStart
			_, err := svc.CreateDomain(ctx, tc.actor, tc.acctID, hosting.CreateDomainRequest{
				Domain:         tc.dom,
				Kind:           hosting.DomainKindAddon,
				DocrootRelpath: "race",
				RuntimeType:    hosting.RuntimeStatic,
			})
			if err == nil {
				raceOK.Add(1)
			} else if errors.Is(err, hosting.ErrDomainConflict) {
				raceConflict.Add(1)
			} else {
				t.Errorf("unexpected error in concurrent claim (%s): %v", tc.dom, err)
			}
		}()
	}
	close(raceStart)
	raceWG.Wait()
	if raceOK.Load() != 1 || raceConflict.Load() != 1 {
		t.Fatalf("expected 1 winner and 1 ErrDomainConflict in concurrent eTLD+1 race, got ok=%d conflict=%d", raceOK.Load(), raceConflict.Load())
	}
}

func TestConcurrentCreateAccountSamePrimaryDomainReturnsErrDomainConflict(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()
	seedTestNode(t, ctx, pool, "node-1")

	repo := hostingrepo.NewPostgresRepository(pool)
	idGW := &pgTestIdentityGateway{pool: pool}
	svc := hosting.NewService(repo, repo, hosting.WithIdentityGateway(idGW))

	pkg, err := svc.CreatePackage(ctx, rootActor(), hosting.CreatePackageRequest{
		Name:          "root_race_pkg",
		FeatureListID: hosting.RootDefaultFeatureListID,
		Limits:        standardPkgLimits(),
	})
	if err != nil {
		t.Fatalf("CreatePackage: %v", err)
	}

	// 1. Deterministic reproduction: direct duplicate primary_domain insert hits
	// hosting_accounts_primary_domain_key and MUST map to hosting.ErrDomainConflict.
	first, err := svc.CreateAccount(ctx, rootActor(), hosting.CreateAccountRequest{
		Username:      "firstdom",
		PrimaryDomain: "deterministic.test",
		ContactEmail:  "first@agency.test",
		Password:      "first-pass-1234",
		PackageID:     pkg.ID,
		NodeID:        "node-1",
	})
	if err != nil {
		t.Fatalf("CreateAccount(firstdom): %v", err)
	}
	dupUser, err := idGW.CreateUser(ctx, identity.CreateUserInput{
		Email:       "seconddom@deterministic.test",
		Username:    "seconddom",
		Persona:     identity.PersonaEndUser,
		DisplayName: "seconddom",
		Password:    "second-pass-1234",
	})
	if err != nil {
		t.Fatalf("CreateUser(seconddom): %v", err)
	}
	uid, err := repo.NextLinuxUID(ctx)
	if err != nil {
		t.Fatalf("NextLinuxUID: %v", err)
	}
	dupAcct := hosting.Account{
		ID:             "acct_dup_primary_domain",
		Username:       "seconddom",
		LinuxUID:       uid,
		LinuxGID:       uid,
		NodeID:         "node-1",
		IdentityUserID: dupUser.ID,
		PackageID:      pkg.ID,
		PrimaryDomain:  first.PrimaryDomain,
		HomeDir:        "/home/seconddom",
		ContactEmail:   "second@agency.test",
		Status:         hosting.AccountStatusActive,
		CreatedAt:      time.Now().UTC(),
		UpdatedAt:      time.Now().UTC(),
	}
	if err := repo.CreateAccount(ctx, dupAcct); !errors.Is(err, hosting.ErrDomainConflict) {
		t.Fatalf("expected ErrDomainConflict on hosting_accounts_primary_domain_key violation, got %v", err)
	}

	// 2. Concurrent Root CreateAccount race on the exact same primary_domain (no reseller FOR UPDATE lock):
	// exactly 1 succeeds and all others fail with hosting.ErrDomainConflict.
	const goroutines = 5
	startCh := make(chan struct{})
	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		conflicts atomic.Int32
		errMu     sync.Mutex
		otherErrs []error
	)
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		idx := i
		go func() {
			defer wg.Done()
			<-startCh
			_, err := svc.CreateAccount(ctx, rootActor(), hosting.CreateAccountRequest{
				Username:      fmt.Sprintf("raceu%d", idx+1),
				PrimaryDomain: "collide.test",
				ContactEmail:  fmt.Sprintf("raceu%d@agency.test", idx+1),
				Password:      "strong-race-pass-123",
				PackageID:     pkg.ID,
				NodeID:        "node-1",
			})
			if err == nil {
				succeeded.Add(1)
				return
			}
			if errors.Is(err, hosting.ErrDomainConflict) {
				conflicts.Add(1)
				return
			}
			errMu.Lock()
			otherErrs = append(otherErrs, err)
			errMu.Unlock()
		}()
	}
	close(startCh)
	wg.Wait()

	if len(otherErrs) > 0 {
		t.Fatalf("expected only ErrDomainConflict on concurrent primary_domain race, got unexpected errors: %v", otherErrs)
	}
	if succeeded.Load() != 1 || conflicts.Load() != goroutines-1 {
		t.Fatalf("expected 1 winner and %d ErrDomainConflict, got ok=%d conflicts=%d", goroutines-1, succeeded.Load(), conflicts.Load())
	}
}

func TestResellerCascadeSuspendAndUnsuspendPreservesResellerSuspendedUser(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()
	seedTestNode(t, ctx, pool, "node-1")

	repo := hostingrepo.NewPostgresRepository(pool)
	idGW := &pgTestIdentityGateway{pool: pool}
	svc := hosting.NewService(repo, repo, hosting.WithIdentityGateway(idGW))

	aclID := hosting.DefaultACLListID
	res, err := svc.CreateReseller(ctx, rootActor(), hosting.CreateResellerRequest{
		Username:         "agency1",
		Email:            "agency1@reseller.test",
		Password:         "agency-pass-1234",
		CompanyName:      "Agency One",
		ACLListID:        &aclID,
		MaxAccounts:      10,
		DiskQuotaMB:      51200,
		BandwidthQuotaMB: 512000,
		MaxInodes:        500000,
		CPUMillicores:    4000,
		MemoryMB:         8192,
		MaxDatabases:     100,
		AllowedNodeIDs:   []string{"node-1"},
	})
	if err != nil {
		t.Fatalf("CreateReseller: %v", err)
	}

	resActor := hosting.Actor{
		UserID:     res.IdentityUserID,
		Persona:    identity.PersonaReseller,
		ResellerID: res.ID,
	}

	pkg, err := svc.CreatePackage(ctx, resActor, hosting.CreatePackageRequest{
		Name:          "pro",
		FeatureListID: hosting.RootDefaultFeatureListID,
		Limits:        standardPkgLimits(),
	})
	if err != nil {
		t.Fatalf("CreatePackage: %v", err)
	}

	mkAcct := func(user, domain string) hosting.Account {
		t.Helper()
		a, err := svc.CreateAccount(ctx, resActor, hosting.CreateAccountRequest{
			Username:      user,
			PrimaryDomain: domain,
			ContactEmail:  user + "@agency1.test",
			Password:      "user-pass-1234",
			PackageID:     pkg.ID,
			NodeID:        "node-1",
		})
		if err != nil {
			t.Fatalf("CreateAccount(%s): %v", user, err)
		}
		return a
	}

	acctActive := mkAcct("uactive", "active.test")
	acctReseller := mkAcct("uresell", "resell.test")
	acctRoot := mkAcct("urootsu", "rootsu.test")
	acctBW := mkAcct("ubwover", "bwover.test")

	// Pre-suspend acctReseller (by reseller), acctRoot (by root), and acctBW (by bandwidth_limit).
	if _, err := svc.SuspendAccount(ctx, resActor, acctReseller.ID, "non-payment"); err != nil {
		t.Fatalf("reseller SuspendAccount: %v", err)
	}
	if _, err := svc.SuspendAccount(ctx, rootActor(), acctRoot.ID, "abuse"); err != nil {
		t.Fatalf("root SuspendAccount: %v", err)
	}
	bwNow := time.Now().UTC().Truncate(time.Microsecond)
	acctBW.Status = hosting.AccountStatusSuspended
	acctBW.SuspendedBy = hosting.SuspendedByBandwidthLimit
	acctBW.SuspendReason = "monthly bandwidth limit exceeded"
	acctBW.SuspendedAt = &bwNow
	acctBW.UpdatedAt = bwNow
	if err := repo.UpdateAccount(ctx, acctBW); err != nil {
		t.Fatalf("set bandwidth_limit suspension: %v", err)
	}

	// Root suspends reseller WITH cascade.
	suspendedRes, err := svc.SuspendReseller(ctx, rootActor(), res.ID, hosting.SuspendResellerRequest{
		Reason:          "reseller invoice overdue",
		CascadeAccounts: true,
	})
	if err != nil {
		t.Fatalf("SuspendReseller: %v", err)
	}
	if suspendedRes.Status != hosting.ResellerStatusSuspended || suspendedRes.SuspendedBy != hosting.SuspendedByRoot {
		t.Fatalf("unexpected suspended reseller state: %+v", suspendedRes)
	}

	assertAcctState := func(id string, wantStatus hosting.AccountStatus, wantBy hosting.SuspendedBy) {
		t.Helper()
		got, err := repo.GetAccount(ctx, id)
		if err != nil {
			t.Fatalf("GetAccount(%s): %v", id, err)
		}
		if got.Status != wantStatus || got.SuspendedBy != wantBy {
			t.Fatalf("account %s: want (%s, %q), got (%s, %q)", got.Username, wantStatus, wantBy, got.Status, got.SuspendedBy)
		}
	}

	assertAcctState(acctActive.ID, hosting.AccountStatusSuspended, hosting.SuspendedByRootResellerCascade)
	assertAcctState(acctReseller.ID, hosting.AccountStatusSuspended, hosting.SuspendedByReseller)
	assertAcctState(acctRoot.ID, hosting.AccountStatusSuspended, hosting.SuspendedByRoot)
	assertAcctState(acctBW.ID, hosting.AccountStatusSuspended, hosting.SuspendedByBandwidthLimit)

	// Root unsuspends reseller: ONLY root_reseller_cascade account MUST return to active.
	restoredRes, err := svc.UnsuspendReseller(ctx, rootActor(), res.ID)
	if err != nil {
		t.Fatalf("UnsuspendReseller: %v", err)
	}
	if restoredRes.Status != hosting.ResellerStatusActive || restoredRes.SuspendedBy != hosting.SuspendedByNone {
		t.Fatalf("unexpected restored reseller state: %+v", restoredRes)
	}

	assertAcctState(acctActive.ID, hosting.AccountStatusActive, hosting.SuspendedByNone)
	assertAcctState(acctReseller.ID, hosting.AccountStatusSuspended, hosting.SuspendedByReseller)
	assertAcctState(acctRoot.ID, hosting.AccountStatusSuspended, hosting.SuspendedByRoot)
	assertAcctState(acctBW.ID, hosting.AccountStatusSuspended, hosting.SuspendedByBandwidthLimit)

	// Verify transactional outbox recorded both cascade suspend and unsuspend events for acctActive.
	var suspendEvents, unsuspendEvents int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM core_outbox_events WHERE event_name = $1 AND aggregate_id = $2`, hosting.EventAccountSuspended, acctActive.ID).Scan(&suspendEvents); err != nil {
		t.Fatalf("query outbox suspend events: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM core_outbox_events WHERE event_name = $1 AND aggregate_id = $2`, hosting.EventAccountUnsuspended, acctActive.ID).Scan(&unsuspendEvents); err != nil {
		t.Fatalf("query outbox unsuspend events: %v", err)
	}
	if suspendEvents != 1 || unsuspendEvents != 1 {
		t.Fatalf("expected 1 suspend and 1 unsuspend outbox event for acctActive, got suspend=%d unsuspend=%d", suspendEvents, unsuspendEvents)
	}
}

func TestRollbackDoesNotEvictCache(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()

	inv := &spyInvalidator{}
	repo := hostingrepo.NewPostgresRepositoryWithOptions(pool, hostingrepo.WithCacheInvalidator(inv))

	rollbackSentinel := errors.New("intentional rollback")
	err := repo.RunInTx(ctx, func(txCtx context.Context, tx hosting.Tx) error {
		fl := hosting.FeatureList{
			ID:        "fl_rolled_back",
			Name:      "rolled_back_list",
			Features:  hosting.DefaultFeatureListFeatures(),
			CreatedAt: time.Now().UTC(),
			UpdatedAt: time.Now().UTC(),
		}
		if err := repo.CreateFeatureList(txCtx, fl); err != nil {
			return err
		}
		tx.DeferEvict(
			[]string{hosting.FeatureListsByOwnerCacheKey(nil)},
			[]string{hosting.RootDisabledFeaturesTag},
		)
		tx.DeferEvent(hosting.AccountLifecycleEvent{
			Name:       hosting.EventAccountProvisioned,
			AccountID:  "acct_rolled_back",
			Username:   "rbuser",
			NodeID:     "node-1",
			Status:     hosting.AccountStatusActive,
			OccurredAt: time.Now().UTC(),
		})
		return rollbackSentinel
	})
	if !errors.Is(err, rollbackSentinel) {
		t.Fatalf("expected rollbackSentinel, got %v", err)
	}

	if got := inv.CallCount(); got != 0 {
		t.Fatalf("expected 0 cache evictions on rollback, got %d", got)
	}
	if _, err := repo.GetFeatureList(ctx, "fl_rolled_back"); !errors.Is(err, hosting.ErrNotFound) {
		t.Fatalf("expected rolled-back feature list not persisted, got %v", err)
	}
	var outboxCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM core_outbox_events WHERE aggregate_id = 'acct_rolled_back'`).Scan(&outboxCount); err != nil {
		t.Fatalf("query outbox count: %v", err)
	}
	if outboxCount != 0 {
		t.Fatalf("expected 0 outbox rows on rollback, got %d", outboxCount)
	}

	// Verify commit executes cache eviction STRICTLY AFTER PostgreSQL commit is visible to external readers.
	var visibleInsideEvict atomic.Bool
	inv.onEvict = func(evictCtx context.Context, _ []string, _ []string) {
		if _, err := repo.GetFeatureList(evictCtx, "fl_committed"); err == nil {
			visibleInsideEvict.Store(true)
		}
	}

	if err := repo.RunInTx(ctx, func(txCtx context.Context, tx hosting.Tx) error {
		fl := hosting.FeatureList{
			ID:        "fl_committed",
			Name:      "committed_list",
			Features:  hosting.DefaultFeatureListFeatures(),
			CreatedAt: time.Now().UTC(),
			UpdatedAt: time.Now().UTC(),
		}
		if err := repo.CreateFeatureList(txCtx, fl); err != nil {
			return err
		}
		tx.DeferEvict(
			[]string{hosting.FeatureListsByOwnerCacheKey(nil)},
			[]string{hosting.RootDisabledFeaturesTag},
		)
		return nil
	}); err != nil {
		t.Fatalf("committed RunInTx failed: %v", err)
	}

	if got := inv.CallCount(); got != 1 {
		t.Fatalf("expected exactly 1 post-commit cache eviction, got %d", got)
	}
	if !visibleInsideEvict.Load() {
		t.Fatal("expected committed row to be visible to independent pool reader inside Evict callback (eviction must run strictly post-commit)")
	}
}

func TestCrossResellerScopingReturnsErrNotFound(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()
	seedTestNode(t, ctx, pool, "node-1")

	repo := hostingrepo.NewPostgresRepository(pool)
	idGW := &pgTestIdentityGateway{pool: pool}
	svc := hosting.NewService(repo, repo, hosting.WithIdentityGateway(idGW))

	aclID := hosting.DefaultACLListID
	resA, err := svc.CreateReseller(ctx, rootActor(), hosting.CreateResellerRequest{
		Username:         "resalpha",
		Email:            "alpha@reseller.test",
		Password:         "alpha-pass-1234",
		ACLListID:        &aclID,
		MaxAccounts:      5,
		DiskQuotaMB:      10240,
		BandwidthQuotaMB: 102400,
		MaxDatabases:     50,
		AllowedNodeIDs:   []string{"node-1"},
	})
	if err != nil {
		t.Fatalf("CreateReseller(alpha): %v", err)
	}
	resB, err := svc.CreateReseller(ctx, rootActor(), hosting.CreateResellerRequest{
		Username:         "resbeta",
		Email:            "beta@reseller.test",
		Password:         "beta-pass-1234",
		ACLListID:        &aclID,
		MaxAccounts:      5,
		DiskQuotaMB:      10240,
		BandwidthQuotaMB: 102400,
		MaxDatabases:     50,
		AllowedNodeIDs:   []string{"node-1"},
	})
	if err != nil {
		t.Fatalf("CreateReseller(beta): %v", err)
	}

	actorA := hosting.Actor{UserID: resA.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: resA.ID}
	actorB := hosting.Actor{UserID: resB.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: resB.ID}

	flA, err := svc.CreateFeatureList(ctx, actorA, hosting.CreateFeatureListRequest{
		Name:     "alpha_features",
		Features: hosting.DefaultFeatureListFeatures(),
	})
	if err != nil {
		t.Fatalf("CreateFeatureList(alpha): %v", err)
	}

	pkgA, err := svc.CreatePackage(ctx, actorA, hosting.CreatePackageRequest{
		Name:          "gold",
		FeatureListID: flA.ID,
		Limits:        standardPkgLimits(),
	})
	if err != nil {
		t.Fatalf("CreatePackage(alpha): %v", err)
	}

	acctA, err := svc.CreateAccount(ctx, actorA, hosting.CreateAccountRequest{
		Username:      "custalpha",
		PrimaryDomain: "custalpha.test",
		ContactEmail:  "cust@alpha.test",
		Password:      "cust-pass-1234",
		PackageID:     pkgA.ID,
		NodeID:        "node-1",
	})
	if err != nil {
		t.Fatalf("CreateAccount(custalpha): %v", err)
	}

	// Owner-scoped repository lookups MUST return ErrNotFound for cross-reseller access.
	if _, err := repo.GetAccountForOwner(ctx, acctA.ID, &resB.ID); !errors.Is(err, hosting.ErrNotFound) {
		t.Fatalf("GetAccountForOwner(cross-reseller): want ErrNotFound, got %v", err)
	}
	if got, err := repo.GetAccountForOwner(ctx, acctA.ID, &resA.ID); err != nil || got.ID != acctA.ID {
		t.Fatalf("GetAccountForOwner(owner): want %s, got id=%q err=%v", acctA.ID, got.ID, err)
	}
	if _, err := repo.GetPackageForOwner(ctx, pkgA.ID, &resB.ID, true); !errors.Is(err, hosting.ErrNotFound) {
		t.Fatalf("GetPackageForOwner(cross-reseller): want ErrNotFound, got %v", err)
	}
	if _, err := repo.GetFeatureListForOwner(ctx, flA.ID, &resB.ID); !errors.Is(err, hosting.ErrNotFound) {
		t.Fatalf("GetFeatureListForOwner(cross-reseller): want ErrNotFound, got %v", err)
	}

	// Service cross-reseller mutations MUST also return ErrNotFound.
	if _, err := svc.SuspendAccount(ctx, actorB, acctA.ID, "idor attempt"); !errors.Is(err, hosting.ErrNotFound) {
		t.Fatalf("Service.SuspendAccount(cross-reseller): want ErrNotFound, got %v", err)
	}
	if _, err := svc.UpdatePackage(ctx, actorB, pkgA.ID, hosting.UpdatePackageRequest{
		FeatureListID: flA.ID,
		Limits:        standardPkgLimits(),
	}); !errors.Is(err, hosting.ErrNotFound) {
		t.Fatalf("Service.UpdatePackage(cross-reseller): want ErrNotFound, got %v", err)
	}
}

func TestResourceTablesCRUDAndAccountScoping(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()
	seedTestNode(t, ctx, pool, "node-1")

	repo := hostingrepo.NewPostgresRepository(pool)
	idGW := &pgTestIdentityGateway{pool: pool}
	svc := hosting.NewService(repo, repo, hosting.WithIdentityGateway(idGW))

	pkg, err := svc.CreatePackage(ctx, rootActor(), hosting.CreatePackageRequest{
		Name:          "res_pkg",
		FeatureListID: hosting.RootDefaultFeatureListID,
		Limits:        standardPkgLimits(),
	})
	if err != nil {
		t.Fatalf("CreatePackage: %v", err)
	}

	alice, err := svc.CreateAccount(ctx, rootActor(), hosting.CreateAccountRequest{
		Username:      "alice",
		PrimaryDomain: "alicedb.test",
		ContactEmail:  "alice@alicedb.test",
		Password:      "alice-pass-1234",
		PackageID:     pkg.ID,
		NodeID:        "node-1",
	})
	if err != nil {
		t.Fatalf("CreateAccount(alice): %v", err)
	}
	bob, err := svc.CreateAccount(ctx, rootActor(), hosting.CreateAccountRequest{
		Username:      "bob",
		PrimaryDomain: "bobdb.test",
		ContactEmail:  "bob@bobdb.test",
		Password:      "bob-pass-1234",
		PackageID:     pkg.ID,
		NodeID:        "node-1",
	})
	if err != nil {
		t.Fatalf("CreateAccount(bob): %v", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)

	// 1. Databases, DB Users, DB Privileges (prefix check + cross-account ErrNotFound).
	dbRec := hostingrepo.HostingDatabase{
		ID:              "hdb_1",
		AccountID:       alice.ID,
		AccountUsername: alice.Username,
		Engine:          "postgres",
		DBName:          "alice_shop",
		SizeBytes:       4096,
		CreatedAt:       now,
	}
	if err := repo.CreateDatabase(ctx, dbRec); err != nil {
		t.Fatalf("CreateDatabase: %v", err)
	}
	// Wrong username prefix violates SQL CHECK -> ErrInvalidInput.
	badDB := dbRec
	badDB.ID = "hdb_bad"
	badDB.DBName = "bob_stolen"
	if err := repo.CreateDatabase(ctx, badDB); !errors.Is(err, hosting.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for mismatched db prefix, got %v", err)
	}
	if _, err := repo.GetDatabase(ctx, bob.ID, dbRec.ID); !errors.Is(err, hosting.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-account GetDatabase, got %v", err)
	}
	gotDB, err := repo.GetDatabase(ctx, alice.ID, dbRec.ID)
	if err != nil || gotDB.DBName != "alice_shop" {
		t.Fatalf("GetDatabase(alice): got=%+v err=%v", gotDB, err)
	}

	dbUser := hostingrepo.HostingDBUser{
		ID:                 "hdbu_1",
		AccountID:          alice.ID,
		AccountUsername:    alice.Username,
		Engine:             "postgres",
		DBUsername:         "alice_app",
		PasswordCiphertext: []byte("enc-secret"),
		MaxConnections:     20,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	if err := repo.CreateDBUser(ctx, dbUser); err != nil {
		t.Fatalf("CreateDBUser: %v", err)
	}
	if err := repo.GrantDBPrivilege(ctx, alice.ID, hostingrepo.HostingDBPrivilege{
		DatabaseID: dbRec.ID,
		DBUserID:   dbUser.ID,
		Privileges: []string{"SELECT", "INSERT", "UPDATE"},
		GrantedAt:  now,
	}); err != nil {
		t.Fatalf("GrantDBPrivilege: %v", err)
	}
	if err := repo.GrantDBPrivilege(ctx, bob.ID, hostingrepo.HostingDBPrivilege{
		DatabaseID: dbRec.ID,
		DBUserID:   dbUser.ID,
		Privileges: []string{"ALL"},
		GrantedAt:  now,
	}); !errors.Is(err, hosting.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-account GrantDBPrivilege, got %v", err)
	}
	privs, err := repo.ListDBPrivilegesByDatabase(ctx, alice.ID, dbRec.ID)
	if err != nil || len(privs) != 1 || len(privs[0].Privileges) != 3 {
		t.Fatalf("ListDBPrivilegesByDatabase: got=%+v err=%v", privs, err)
	}
	if err := repo.RevokeDBPrivilege(ctx, alice.ID, dbRec.ID, dbUser.ID); err != nil {
		t.Fatalf("RevokeDBPrivilege: %v", err)
	}

	// 2. FTP Accounts.
	ftp := hostingrepo.HostingFTPAccount{
		ID:           "hftp_1",
		AccountID:    alice.ID,
		Login:        "deploy@alicedb.test",
		HomeRelpath:  "public_html",
		PasswordHash: "$argon2id$ftp$hash",
		QuotaMB:      512,
		Status:       "active",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := repo.CreateFTPAccount(ctx, ftp); err != nil {
		t.Fatalf("CreateFTPAccount: %v", err)
	}
	if _, err := repo.GetFTPAccount(ctx, bob.ID, ftp.ID); !errors.Is(err, hosting.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-account GetFTPAccount, got %v", err)
	}
	ftp.Status = "suspended"
	ftp.UpdatedAt = now.Add(time.Minute)
	if err := repo.UpdateFTPAccount(ctx, ftp); err != nil {
		t.Fatalf("UpdateFTPAccount: %v", err)
	}
	if err := repo.DeleteFTPAccount(ctx, alice.ID, ftp.ID); err != nil {
		t.Fatalf("DeleteFTPAccount: %v", err)
	}

	// 3. Cron Jobs.
	cron := hostingrepo.HostingCronJob{
		ID:          "hcron_1",
		AccountID:   alice.ID,
		Name:        "nightly-cleanup",
		Schedule:    "0 3 * * *",
		CommandArgv: []string{"/usr/bin/php", "artisan", "schedule:run"},
		Enabled:     true,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := repo.CreateCronJob(ctx, cron); err != nil {
		t.Fatalf("CreateCronJob: %v", err)
	}
	if _, err := repo.GetCronJob(ctx, bob.ID, cron.ID); !errors.Is(err, hosting.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-account GetCronJob, got %v", err)
	}
	exitCode := 0
	if err := repo.RecordCronJobRun(ctx, alice.ID, cron.ID, now.Add(time.Minute), exitCode, "ok"); err != nil {
		t.Fatalf("RecordCronJobRun: %v", err)
	}
	gotCron, err := repo.GetCronJob(ctx, alice.ID, cron.ID)
	if err != nil || gotCron.LastExitCode == nil || *gotCron.LastExitCode != 0 || gotCron.LastOutputTail != "ok" {
		t.Fatalf("GetCronJob after run: got=%+v err=%v", gotCron, err)
	}

	// 4. Account Backups.
	bkp := hostingrepo.HostingAccountBackup{
		ID:          "hbkp_1",
		AccountID:   alice.ID,
		Kind:        "full",
		Status:      "pending",
		StoragePath: "/var/backups/alice/2027-01-01.tar.zst",
		CreatedAt:   now,
	}
	if err := repo.CreateAccountBackup(ctx, bkp); err != nil {
		t.Fatalf("CreateAccountBackup: %v", err)
	}
	if _, err := repo.GetAccountBackup(ctx, bob.ID, bkp.ID); !errors.Is(err, hosting.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-account GetAccountBackup, got %v", err)
	}
	completedAt := now.Add(2 * time.Minute)
	if err := repo.UpdateAccountBackupStatus(ctx, alice.ID, bkp.ID, "completed", 12345678, "abc123sha", "", &completedAt); err != nil {
		t.Fatalf("UpdateAccountBackupStatus: %v", err)
	}
	gotBkp, err := repo.GetAccountBackup(ctx, alice.ID, bkp.ID)
	if err != nil || gotBkp.Status != "completed" || gotBkp.SizeBytes != 12345678 {
		t.Fatalf("GetAccountBackup: got=%+v err=%v", gotBkp, err)
	}

	// 5. Account Usage Upsert & GetAccountUsage.
	usage := hosting.AccountUsage{
		AccountID:       alice.ID,
		FSDiskBytes:     10 * 1024 * 1024,
		DBDiskBytes:     2 * 1024 * 1024,
		BackupDiskBytes: 3 * 1024 * 1024,
		InodesUsed:      1500,
		BandwidthMonth:  "2027-01",
		BandwidthBytes:  50 * 1024 * 1024,
		OverDiskQuota:   false,
		MeasuredAt:      now,
	}
	if err := repo.UpsertAccountUsage(ctx, usage); err != nil {
		t.Fatalf("UpsertAccountUsage: %v", err)
	}
	gotUsage, err := repo.GetAccountUsage(ctx, alice.ID)
	if err != nil || gotUsage.TotalDiskMB() != 15 || gotUsage.InodesUsed != 1500 {
		t.Fatalf("GetAccountUsage: got=%+v err=%v", gotUsage, err)
	}

	// 6. Domain Env Vars, Redirects, Security Rules.
	domains, err := repo.ListDomainsByAccount(ctx, alice.ID)
	if err != nil || len(domains) != 1 {
		t.Fatalf("ListDomainsByAccount(alice): got=%d err=%v", len(domains), err)
	}
	domID := domains[0].ID

	if err := repo.UpsertDomainEnvVar(ctx, alice.ID, hostingrepo.HostingDomainEnvVar{
		DomainID:        domID,
		EnvKey:          "APP_ENV",
		ValueCiphertext: []byte("enc-prod"),
		UpdatedAt:       now,
	}); err != nil {
		t.Fatalf("UpsertDomainEnvVar: %v", err)
	}
	envVars, err := repo.ListDomainEnvVars(ctx, alice.ID, domID)
	if err != nil || len(envVars) != 1 || envVars[0].EnvKey != "APP_ENV" {
		t.Fatalf("ListDomainEnvVars: got=%+v err=%v", envVars, err)
	}
	if err := repo.CreateDomainRedirect(ctx, alice.ID, hostingrepo.HostingDomainRedirect{
		ID:            "hred_1",
		DomainID:      domID,
		SourcePath:    "/old",
		TargetURL:     "https://alicedb.test/new",
		StatusCode:    301,
		PreserveQuery: true,
		Enabled:       true,
		CreatedAt:     now,
	}); err != nil {
		t.Fatalf("CreateDomainRedirect: %v", err)
	}
	if err := repo.CreateDomainSecurityRule(ctx, alice.ID, hostingrepo.HostingDomainSecurityRule{
		ID:              "hsec_1",
		DomainID:        domID,
		Kind:            "ip_deny",
		PathPrefix:      "/",
		ValueCiphertext: []byte("enc-203.0.113.5"),
		Enabled:         true,
		CreatedAt:       now,
	}); err != nil {
		t.Fatalf("CreateDomainSecurityRule: %v", err)
	}
	if _, err := repo.ListDomainEnvVars(ctx, bob.ID, domID); !errors.Is(err, hosting.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-account ListDomainEnvVars, got %v", err)
	}
}

func TestResellerPoolRollupsExcludeSelfAccountAndMeasureUsage(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()
	seedTestNode(t, ctx, pool, "node-1")

	repo := hostingrepo.NewPostgresRepository(pool)
	idGW := &pgTestIdentityGateway{pool: pool}
	svc := hosting.NewService(repo, repo, hosting.WithIdentityGateway(idGW))

	rootPkg, err := svc.CreatePackage(ctx, rootActor(), hosting.CreatePackageRequest{
		Name:                "root_self_pkg",
		SharedWithResellers: true,
		FeatureListID:       hosting.RootDefaultFeatureListID,
		Limits:              standardPkgLimits(),
	})
	if err != nil {
		t.Fatalf("CreatePackage(root): %v", err)
	}

	aclID := hosting.DefaultACLListID
	res, err := svc.CreateReseller(ctx, rootActor(), hosting.CreateResellerRequest{
		Username:          "selfres",
		Email:             "selfres@reseller.test",
		Password:          "selfres-pass-1234",
		CompanyName:       "Self Reseller",
		OwnsSelfAccount:   true,
		SelfPrimaryDomain: "selfres.test",
		SelfPackageID:     rootPkg.ID,
		SelfNodeID:        "node-1",
		SelfContactEmail:  "selfres@reseller.test",
		ACLListID:         &aclID,
		MaxAccounts:       5,
		DiskQuotaMB:       2048,
		BandwidthQuotaMB:  20480,
		MaxDatabases:      10,
		OversellingDisk:   true,
		AllowedNodeIDs:    []string{"node-1"},
	})
	if err != nil {
		t.Fatalf("CreateReseller(self): %v", err)
	}
	if res.SelfAccountID == nil || *res.SelfAccountID == "" {
		t.Fatal("expected SelfAccountID to be populated")
	}

	// Self-account MUST NOT count toward reseller sales pool allocation or measured usage.
	alloc0, err := repo.GetResellerPoolAllocation(ctx, res.ID)
	if err != nil {
		t.Fatalf("GetResellerPoolAllocation(0): %v", err)
	}
	if alloc0.Accounts != 0 || alloc0.DiskMB != 0 {
		t.Fatalf("expected 0 sales pool allocation for self-account only, got %+v", alloc0)
	}

	resActor := hosting.Actor{UserID: res.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: res.ID}
	child, err := svc.CreateAccount(ctx, resActor, hosting.CreateAccountRequest{
		Username:      "child1",
		PrimaryDomain: "child1.test",
		ContactEmail:  "child1@selfres.test",
		Password:      "child1-pass-1234",
		PackageID:     rootPkg.ID,
		NodeID:        "node-1",
	})
	if err != nil {
		t.Fatalf("CreateAccount(child1): %v", err)
	}

	if err := repo.UpsertAccountUsage(ctx, hosting.AccountUsage{
		AccountID:       child.ID,
		FSDiskBytes:     3*1024*1024 + 1, // ceil -> 4 MB
		DBDiskBytes:     0,
		BackupDiskBytes: 0,
		BandwidthMonth:  "2027-01",
		BandwidthBytes:  5 * 1024 * 1024, // 5 MB
		MeasuredAt:      time.Now().UTC(),
	}); err != nil {
		t.Fatalf("UpsertAccountUsage: %v", err)
	}
	if err := repo.CreateDatabase(ctx, hostingrepo.HostingDatabase{
		ID:              "hdb_child1",
		AccountID:       child.ID,
		AccountUsername: child.Username,
		Engine:          "postgres",
		DBName:          "child1_main",
	}); err != nil {
		t.Fatalf("CreateDatabase: %v", err)
	}

	alloc1, err := repo.GetResellerPoolAllocation(ctx, res.ID)
	if err != nil {
		t.Fatalf("GetResellerPoolAllocation(1): %v", err)
	}
	if alloc1.Accounts != 1 || alloc1.DiskMB != 1024 || alloc1.BandwidthMB != 10240 || alloc1.Databases != 5 {
		t.Fatalf("unexpected pool allocation: %+v", alloc1)
	}

	measured, err := repo.GetResellerPoolMeasuredUsage(ctx, res.ID)
	if err != nil {
		t.Fatalf("GetResellerPoolMeasuredUsage: %v", err)
	}
	if measured.Accounts != 1 || measured.DiskMB != 4 || measured.BandwidthMB != 5 || measured.Databases != 1 {
		t.Fatalf("unexpected measured pool usage: %+v", measured)
	}
}

func TestSubdomainPrimaryDomainsAndConcurrentTreeLock(t *testing.T) {
	pool := startEphemeralPostgres(t)
	ctx := context.Background()
	seedTestNode(t, ctx, pool, "node-1")

	repo := hostingrepo.NewPostgresRepository(pool)
	idGW := &pgTestIdentityGateway{pool: pool}
	svc := hosting.NewService(repo, repo, hosting.WithIdentityGateway(idGW))

	pkg, err := svc.CreatePackage(ctx, rootActor(), hosting.CreatePackageRequest{
		Name:                "root_sub_pkg",
		SharedWithResellers: true,
		FeatureListID:       hosting.RootDefaultFeatureListID,
		Limits:              standardPkgLimits(),
	})
	if err != nil {
		t.Fatalf("CreatePackage: %v", err)
	}

	aclID := hosting.DefaultACLListID
	res1, err := svc.CreateReseller(ctx, rootActor(), hosting.CreateResellerRequest{
		Username:         "resone",
		Email:            "resone@envaysoft.com",
		Password:         "ResOnePass!2027",
		ACLListID:        &aclID,
		MaxAccounts:      20,
		DiskQuotaMB:      51200,
		BandwidthQuotaMB: 512000,
		MaxDatabases:     -1,
	})
	if err != nil {
		t.Fatalf("CreateReseller res1: %v", err)
	}
	res2, err := svc.CreateReseller(ctx, rootActor(), hosting.CreateResellerRequest{
		Username:         "restwo",
		Email:            "restwo@envaysoft.com",
		Password:         "ResTwoPass!2027",
		ACLListID:        &aclID,
		MaxAccounts:      20,
		DiskQuotaMB:      51200,
		BandwidthQuotaMB: 512000,
		MaxDatabases:     -1,
	})
	if err != nil {
		t.Fatalf("CreateReseller res2: %v", err)
	}
	actorRes1 := hosting.Actor{UserID: res1.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: res1.ID}
	actorRes2 := hosting.Actor{UserID: res2.IdentityUserID, Persona: identity.PersonaReseller, ResellerID: res2.ID}

	// Concurrent creation of 5 sibling subdomain primary domains under envaysoft.com MUST all succeed.
	const count = 5
	start := make(chan struct{})
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		created  = make([]hosting.Account, 0, count)
		failures []error
	)
	for i := 1; i <= count; i++ {
		wg.Add(1)
		idx := i
		go func() {
			defer wg.Done()
			<-start
			acct, err := svc.CreateAccount(ctx, actorRes1, hosting.CreateAccountRequest{
				Username:      fmt.Sprintf("subacct%d", idx),
				PrimaryDomain: fmt.Sprintf("s%d.envaysoft.com", idx),
				ContactEmail:  fmt.Sprintf("s%d@envaysoft.com", idx),
				Password:      "SubPass!2027",
				PackageID:     pkg.ID,
				NodeID:        "node-1",
			})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failures = append(failures, fmt.Errorf("s%d: %w", idx, err))
			} else {
				created = append(created, acct)
			}
		}()
	}
	close(start)
	wg.Wait()

	if len(failures) > 0 {
		t.Fatalf("expected all %d sibling subdomain primary domains to succeed, got failures: %v", count, failures)
	}
	if len(created) != count {
		t.Fatalf("expected %d accounts created, got %d", count, len(created))
	}

	// Duplicate exact subdomain primary domain MUST fail with ErrDomainConflict.
	if _, err := svc.CreateAccount(ctx, actorRes1, hosting.CreateAccountRequest{
		Username:      "dupsub1",
		PrimaryDomain: "s1.envaysoft.com",
		ContactEmail:  "dup@envaysoft.com",
		Password:      "SubPass!2027",
		PackageID:     pkg.ID,
		NodeID:        "node-1",
	}); !errors.Is(err, hosting.ErrDomainConflict) {
		t.Fatalf("expected ErrDomainConflict on duplicate s1.envaysoft.com, got %v", err)
	}

	// Cross-reseller child under s1.envaysoft.com MUST fail with ErrDomainConflict.
	if _, err := svc.CreateAccount(ctx, actorRes2, hosting.CreateAccountRequest{
		Username:      "hijacks1",
		PrimaryDomain: "x.s1.envaysoft.com",
		ContactEmail:  "x@envaysoft.com",
		Password:      "SubPass!2027",
		PackageID:     pkg.ID,
		NodeID:        "node-1",
	}); !errors.Is(err, hosting.ErrDomainConflict) {
		t.Fatalf("expected ErrDomainConflict when res2 creates x.s1.envaysoft.com, got %v", err)
	}

	// Terminating s1 account MUST release s1.envaysoft.com cleanly for re-provisioning.
	var s1Acct hosting.Account
	for _, a := range created {
		if a.PrimaryDomain == "s1.envaysoft.com" {
			s1Acct = a
			break
		}
	}
	if s1Acct.ID == "" {
		t.Fatal("missing s1.envaysoft.com account")
	}
	if err := svc.TerminateAccount(ctx, actorRes1, s1Acct.ID); err != nil {
		t.Fatalf("TerminateAccount(s1): %v", err)
	}
	if _, err := svc.CreateAccount(ctx, actorRes2, hosting.CreateAccountRequest{
		Username:      "reclaims1",
		PrimaryDomain: "s1.envaysoft.com",
		ContactEmail:  "reclaim@envaysoft.com",
		Password:      "SubPass!2027",
		PackageID:     pkg.ID,
		NodeID:        "node-1",
	}); err != nil {
		t.Fatalf("expected s1.envaysoft.com to be reclaimable after termination, got %v", err)
	}
}

func TestNoCrossModuleSQLReferences(t *testing.T) {
	files := []string{"postgres.go", "accounts.go", "domains.go", "resources.go"}
	forbidden := regexp.MustCompile(`\b(identity_users|identity_sessions|identity_api_tokens|identity_audit_logs|tenancy_[a-z_]+|nodes_[a-z_]+|runtimes_[a-z_]+|apps_[a-z_]+|deployments_[a-z_]+|orchestrator_[a-z_]+|telemetry_[a-z_]+|backup_targets)\b`)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		if match := forbidden.FindString(string(raw)); match != "" {
			t.Fatalf("hosting/repo/%s contains forbidden cross-module SQL reference %q", f, match)
		}
	}
}
