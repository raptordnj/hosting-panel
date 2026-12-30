package repo_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/security"
	"github.com/hosting-panel/hosting-panel/internal/modules/security/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
)

func startEphemeralPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()

	if _, err := exec.LookPath("initdb"); err != nil {
		t.Fatalf("initdb is required for security/repo tests: %v", err)
	}
	if _, err := exec.LookPath("pg_ctl"); err != nil {
		t.Fatalf("pg_ctl is required for security/repo tests: %v", err)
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
		t.Fatalf("valkey-server is required for security/repo tests: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cmd := exec.Command(
		bin,
		"--bind", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"--maxmemory-policy", "allkeys-lru",
		"--save", "",
		"--appendonly", "no",
		"--dir", t.TempDir(),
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
	t.Fatalf("valkey-server on %s did not become ready", addr)
	return nil, ""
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

type allowAllAuthz struct{}

func (allowAllAuthz) IsGlobalAdmin(context.Context, string) (bool, error) { return true, nil }
func (allowAllAuthz) CanAccess(context.Context, string, string, string, *string) (bool, error) {
	return true, nil
}
func (allowAllAuthz) AllowedScope(context.Context, string) (security.ScopeFilter, error) {
	return security.ScopeFilter{All: true}, nil
}

type staticAppLookup struct{}

func (staticAppLookup) GetAppScope(_ context.Context, appID string) (security.AppScope, error) {
	return security.AppScope{AppID: appID, ZoneID: "z1", TargetNodeID: "node-1"}, nil
}

type okAgent struct{}

func (okAgent) ApplyFirewallRule(context.Context, string, *agentv1.ApplyFirewallRuleRequest) (*agentv1.ApplyFirewallRuleResponse, error) {
	return &agentv1.ApplyFirewallRuleResponse{Applied: true}, nil
}
func (okAgent) DeleteFirewallRule(context.Context, string, *agentv1.DeleteFirewallRuleRequest) (*agentv1.DeleteFirewallRuleResponse, error) {
	return &agentv1.DeleteFirewallRuleResponse{Deleted: true}, nil
}
func (okAgent) ListFail2BanJails(context.Context, string, *agentv1.ListFail2BanJailsRequest) (*agentv1.ListFail2BanJailsResponse, error) {
	return &agentv1.ListFail2BanJailsResponse{Available: true}, nil
}
func (okAgent) UnbanIP(context.Context, string, *agentv1.UnbanIPRequest) (*agentv1.UnbanIPResponse, error) {
	return &agentv1.UnbanIPResponse{Unbanned: true}, nil
}
func (okAgent) ListHostServices(context.Context, string, *agentv1.ListHostServicesRequest) (*agentv1.ListHostServicesResponse, error) {
	return &agentv1.ListHostServicesResponse{}, nil
}
func (okAgent) ManageHostService(context.Context, string, *agentv1.ManageHostServiceRequest) (*agentv1.ManageHostServiceResponse, error) {
	return &agentv1.ManageHostServiceResponse{}, nil
}

type countingPGStore struct {
	security.Store
	listFWCalls   atomic.Int64
	listSiteCalls atomic.Int64
}

func (s *countingPGStore) ListFirewallRules(ctx context.Context, nodeID string) ([]security.FirewallRule, error) {
	s.listFWCalls.Add(1)
	return s.Store.ListFirewallRules(ctx, nodeID)
}

func (s *countingPGStore) ListSiteRules(ctx context.Context, appID string) ([]security.SiteRuleRecord, error) {
	s.listSiteCalls.Add(1)
	return s.Store.ListSiteRules(ctx, appID)
}

func TestPostgresStoreTwoTierCachePubSubEvictionRollbackAndZeroSecretLeak(t *testing.T) {
	pool := startEphemeralPostgres(t)
	valkeyA, addr := startEphemeralCacheValkey(t)
	valkeyB := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = valkeyB.Close() })

	ctx := context.Background()

	// Seed an identity_users row for identity_totp_factors FK constraint.
	if _, err := pool.Exec(ctx, `
		INSERT INTO identity_users (id, email, password_hash, display_name, status)
		VALUES ('user_pg_1', 'pg@example.com', '$argon2id$dummy', 'PG User', 'active')
	`); err != nil {
		t.Fatalf("seed identity_users: %v", err)
	}

	cacheA := cache.NewTwoTierCache(valkeyA, cache.Options{MaxEntries: 1024})
	cacheB := cache.NewTwoTierCache(valkeyB, cache.Options{MaxEntries: 1024})
	invA := cache.NewRedisInvalidator(cacheA, valkeyA)
	invB := cache.NewRedisInvalidator(cacheB, valkeyB)

	subCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := invA.StartSubscriber(subCtx); err != nil {
		t.Fatalf("StartSubscriber A: %v", err)
	}
	if err := invB.StartSubscriber(subCtx); err != nil {
		t.Fatalf("StartSubscriber B: %v", err)
	}

	pgStore := repo.NewPostgresStore(pool)
	countedA := &countingPGStore{Store: pgStore}
	countedB := &countingPGStore{Store: pgStore}

	txA := repo.NewTxRunner(db.NewTxManager(pool, invA, nil))
	txB := repo.NewTxRunner(db.NewTxManager(pool, invB, nil))
	secCacheA := repo.NewCacheAdapter(cacheA, invA, repo.CacheOptions{})
	secCacheB := repo.NewCacheAdapter(cacheB, invB, repo.CacheOptions{})

	enc := mustEncryptor(t)
	fixedNow := time.Date(2026, 12, 30, 17, 0, 10, 0, time.UTC)

	svcA := security.NewService(security.Dependencies{
		Store:      countedA,
		Authorizer: allowAllAuthz{},
		AppLookup:  staticAppLookup{},
		Agent:      okAgent{},
		Cache:      secCacheA,
		TxRunner:   txA,
		Encryptor:  enc,
		BcryptCost: bcrypt.MinCost,
		Clock:      func() time.Time { return fixedNow },
	})
	svcB := security.NewService(security.Dependencies{
		Store:      countedB,
		Authorizer: allowAllAuthz{},
		AppLookup:  staticAppLookup{},
		Agent:      okAgent{},
		Cache:      secCacheB,
		TxRunner:   txB,
		Encryptor:  enc,
		BcryptCost: bcrypt.MinCost,
		Clock:      func() time.Time { return fixedNow },
	})

	admin := httpkit.Principal{UserID: "user_pg_1", Email: "pg@example.com"}

	// 1. Firewall rule: create on A, warm L1+L2 on A, read on B with 0 PG queries!
	fwRule, err := svcA.CreateFirewallRule(ctx, admin, "node-pg-1", security.CreateFirewallRuleRequest{
		Direction:  "in",
		Action:     "allow",
		Protocol:   "tcp",
		PortRange:  "443",
		SourceCIDR: "Anywhere",
		Comment:    "HTTPS",
	})
	if err != nil {
		t.Fatalf("CreateFirewallRule: %v", err)
	}

	countedA.listFWCalls.Store(0)
	countedB.listFWCalls.Store(0)
	if snapA, err := svcA.ListFirewallRules(ctx, admin, "node-pg-1"); err != nil || len(snapA.Rules) != 1 {
		t.Fatalf("ListFirewallRules A: %+v err=%v", snapA, err)
	}
	if snapB, err := svcB.ListFirewallRules(ctx, admin, "node-pg-1"); err != nil || len(snapB.Rules) != 1 {
		t.Fatalf("ListFirewallRules B: %+v err=%v", snapB, err)
	}
	if countedA.listFWCalls.Load() != 1 || countedB.listFWCalls.Load() != 0 {
		t.Fatalf("expected Replica B L2 hit (0 PG queries), got A=%d B=%d", countedA.listFWCalls.Load(), countedB.listFWCalls.Load())
	}

	// Verify exact versioned cache key sec:fw:v1:node-pg-1 exists in Valkey.
	if exists, err := valkeyA.Exists(ctx, security.CacheKeyFirewall("node-pg-1")).Result(); err != nil || exists != 1 {
		t.Fatalf("expected Valkey key %q to exist, exists=%d err=%v", security.CacheKeyFirewall("node-pg-1"), exists, err)
	}

	// Verify rolled-back tx does NOT evict sec:fw:v1:node-pg-1 and rolls back PG insert.
	rbErr := txA.RunInTx(ctx, func(txCtx context.Context, tx security.TxContext) error {
		if err := pgStore.CreateFirewallRule(txCtx, security.FirewallRule{
			ID: "fw_rolled_back", NodeID: "node-pg-1", Direction: "in", Action: "deny",
			Protocol: "tcp", PortRange: "25", SourceCIDR: "Anywhere", Enabled: true,
			CreatedAt: fixedNow, UpdatedAt: fixedNow,
		}); err != nil {
			return err
		}
		tx.DeferEvict([]string{security.CacheKeyFirewall("node-pg-1")}, []string{security.CacheTagFirewall("node-pg-1")})
		return errors.New("abort tx")
	})
	if rbErr == nil {
		t.Fatal("expected rollback error")
	}
	countedA.listFWCalls.Store(0)
	if snapA, err := svcA.ListFirewallRules(ctx, admin, "node-pg-1"); err != nil || len(snapA.Rules) != 1 || countedA.listFWCalls.Load() != 0 {
		t.Fatalf("expected cache warm after rollback (calls=%d rules=%d err=%v)", countedA.listFWCalls.Load(), len(snapA.Rules), err)
	}
	if _, err := pgStore.GetFirewallRule(ctx, "node-pg-1", "fw_rolled_back"); !errors.Is(err, security.ErrNotFound) {
		t.Fatalf("expected rolled-back rule absent in PG, got %v", err)
	}

	// Delete firewall rule on A -> strictly post-commit eviction + Pub/Sub invalidation on Replica B!
	if err := svcA.DeleteFirewallRule(ctx, admin, "node-pg-1", fwRule.ID); err != nil {
		t.Fatalf("DeleteFirewallRule: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		snapB, err := svcB.ListFirewallRules(ctx, admin, "node-pg-1")
		if err == nil && len(snapB.Rules) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Replica B did not receive Pub/Sub eviction for sec:fw:v1:node-pg-1 (snap=%+v err=%v)", snapB, err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 2. Per-Site Security Rules: encrypted Basic Auth in PG + masked-only sec:site:v1:{appId} in Valkey!
	const rawBasicPass = "UltraSecretBasicAuthPW!77"
	siteRule, err := svcA.CreateSiteRule(ctx, admin, "app-pg-1", security.CreateSiteRuleRequest{
		Kind:       security.SiteRuleBasicAuth,
		PathPrefix: "/admin",
		Username:   "admin_user",
		Password:   rawBasicPass,
		Label:      "Admin Gate",
	})
	if err != nil {
		t.Fatalf("CreateSiteRule: %v", err)
	}

	countedA.listSiteCalls.Store(0)
	countedB.listSiteCalls.Store(0)
	if sA, err := svcA.ListSiteRules(ctx, admin, "app-pg-1"); err != nil || len(sA.Rules) != 1 || sA.Rules[0].MaskedValue != security.MaskedCredentialValue {
		t.Fatalf("ListSiteRules A: %+v err=%v", sA, err)
	}
	if sB, err := svcB.ListSiteRules(ctx, admin, "app-pg-1"); err != nil || len(sB.Rules) != 1 {
		t.Fatalf("ListSiteRules B: %+v err=%v", sB, err)
	}
	if countedA.listSiteCalls.Load() != 1 || countedB.listSiteCalls.Load() != 0 {
		t.Fatalf("expected Replica B L2 hit for site rules, got A=%d B=%d", countedA.listSiteCalls.Load(), countedB.listSiteCalls.Load())
	}

	// 3. Panel 2FA / TOTP against real identity_totp_factors table!
	setup, err := svcA.Setup2FA(ctx, admin)
	if err != nil {
		t.Fatalf("Setup2FA PG: %v", err)
	}
	// Unknown user FK must map cleanly to ErrNotFound.
	if _, err := svcA.Setup2FA(ctx, httpkit.Principal{UserID: "nonexistent_user", Email: "no@example.com"}); !errors.Is(err, security.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown FK user, got %v", err)
	}
	code, err := security.GenerateTOTP(setup.Secret, fixedNow)
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	st, err := svcA.Verify2FA(ctx, admin, security.TOTPVerifyRequest{Code: code})
	if err != nil || !st.Enabled || st.RecoveryCodesRemaining != 8 {
		t.Fatalf("Verify2FA PG: %+v err=%v", st, err)
	}
	// Consume one recovery code via VerifyUserChallenge (locks row FOR UPDATE in PG).
	usedRC, err := svcA.VerifyUserChallenge(ctx, admin.UserID, setup.RecoveryCodes[0])
	if err != nil || !usedRC {
		t.Fatalf("VerifyUserChallenge PG: usedRC=%v err=%v", usedRC, err)
	}
	st2, err := svcA.Get2FAStatus(ctx, admin)
	if err != nil || st2.RecoveryCodesRemaining != 7 {
		t.Fatalf("expected 7 recovery codes remaining in PG, got %+v err=%v", st2, err)
	}

	// 4. Scan ALL keys & values in Valkey: assert ZERO secrets, ZERO $2y$ hashes, ZERO TOTP/recovery material!
	keys, err := valkeyA.Keys(ctx, "*").Result()
	if err != nil {
		t.Fatalf("Valkey KEYS: %v", err)
	}
	for _, k := range keys {
		if strings.Contains(k, "totp") || strings.Contains(k, "2fa") || strings.Contains(k, "fail2ban") || strings.Contains(k, "service") {
			t.Fatalf("forbidden no-store key found in Valkey: %q", k)
		}
		if val, err := valkeyA.Get(ctx, k).Result(); err == nil {
			for _, forbidden := range []string{rawBasicPass, "$2y$", "$2a$", setup.Secret, setup.RecoveryCodes[0], setup.RecoveryCodes[1]} {
				if strings.Contains(val, forbidden) {
					t.Fatalf("sensitive value %q leaked into Valkey key %q", forbidden, k)
				}
			}
		}
	}

	// Clean up site rule & disable 2FA -> verify post-commit Pub/Sub eviction for site rules too.
	if err := svcA.DeleteSiteRule(ctx, admin, "app-pg-1", siteRule.ID); err != nil {
		t.Fatalf("DeleteSiteRule PG: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for {
		sB, err := svcB.ListSiteRules(ctx, admin, "app-pg-1")
		if err == nil && len(sB.Rules) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Replica B did not receive Pub/Sub eviction for sec:site:v1:app-pg-1 (snap=%+v err=%v)", sB, err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	if _, err := svcA.Disable2FA(ctx, admin, security.TOTPDisableRequest{Code: code}); err != nil {
		t.Fatalf("Disable2FA PG: %v", err)
	}
	st3, err := svcA.Get2FAStatus(ctx, admin)
	if err != nil || st3.Enabled || st3.VerifiedAt != nil || st3.RecoveryCodesRemaining != 0 {
		t.Fatalf("expected disabled status after Disable2FA PG, got %+v err=%v", st3, err)
	}
}
