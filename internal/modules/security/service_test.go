package security_test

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
	"github.com/hosting-panel/hosting-panel/internal/modules/security"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// --- Test Doubles ---

type fakeAuthorizer struct {
	admins map[string]bool
	scopes map[string]security.ScopeFilter
	perms  map[string]map[string]bool // userID -> perm -> allowed
}

func (a *fakeAuthorizer) IsGlobalAdmin(_ context.Context, userID string) (bool, error) {
	return a.admins[userID], nil
}

func (a *fakeAuthorizer) AllowedScope(_ context.Context, userID string) (security.ScopeFilter, error) {
	if a.admins[userID] {
		return security.ScopeFilter{All: true}, nil
	}
	return a.scopes[userID].Clone(), nil
}

func (a *fakeAuthorizer) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if a.admins[userID] {
		return true, nil
	}
	scope := a.scopes[userID]
	if !scope.Allows(zoneID, subzoneID) {
		return false, nil
	}
	if pm := a.perms[userID]; pm != nil {
		return pm[perm], nil
	}
	return false, nil
}

type fakeAppLookup struct {
	apps map[string]security.AppScope
}

func (l *fakeAppLookup) GetAppScope(_ context.Context, appID string) (security.AppScope, error) {
	sc, ok := l.apps[appID]
	if !ok {
		return security.AppScope{}, security.ErrNotFound
	}
	return sc.Clone(), nil
}

type fakeAgent struct {
	mu               sync.Mutex
	applyCalls       []*agentv1.ApplyFirewallRuleRequest
	deleteCalls      []*agentv1.DeleteFirewallRuleRequest
	listF2BCalls     int
	unbanCalls       []*agentv1.UnbanIPRequest
	listSvcCalls     int
	manageSvcCalls   []*agentv1.ManageHostServiceRequest
	applyErr         error
	applyResp        *agentv1.ApplyFirewallRuleResponse
	deleteErr        error
	deleteResp       *agentv1.DeleteFirewallRuleResponse
	fail2BanResp     *agentv1.ListFail2BanJailsResponse
	unbanResp        *agentv1.UnbanIPResponse
	hostServicesResp *agentv1.ListHostServicesResponse
	manageSvcResp    *agentv1.ManageHostServiceResponse
	manageSvcErr     error
}

func (f *fakeAgent) ApplyFirewallRule(_ context.Context, _ string, req *agentv1.ApplyFirewallRuleRequest) (*agentv1.ApplyFirewallRuleResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyCalls = append(f.applyCalls, req)
	if f.applyErr != nil {
		return nil, f.applyErr
	}
	if f.applyResp != nil {
		return f.applyResp, nil
	}
	return &agentv1.ApplyFirewallRuleResponse{Applied: true, Output: "Rule added"}, nil
}

func (f *fakeAgent) DeleteFirewallRule(_ context.Context, _ string, req *agentv1.DeleteFirewallRuleRequest) (*agentv1.DeleteFirewallRuleResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteCalls = append(f.deleteCalls, req)
	if f.deleteErr != nil {
		return nil, f.deleteErr
	}
	if f.deleteResp != nil {
		return f.deleteResp, nil
	}
	return &agentv1.DeleteFirewallRuleResponse{Deleted: true, Output: "Rule deleted"}, nil
}

func (f *fakeAgent) ListFail2BanJails(_ context.Context, _ string, _ *agentv1.ListFail2BanJailsRequest) (*agentv1.ListFail2BanJailsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listF2BCalls++
	if f.fail2BanResp != nil {
		return f.fail2BanResp, nil
	}
	return &agentv1.ListFail2BanJailsResponse{
		Available: true,
		Jails: []*agentv1.Fail2BanJailInfo{
			{
				Name:            "sshd",
				CurrentlyFailed: 2,
				TotalFailed:     15,
				CurrentlyBanned: 1,
				TotalBanned:     4,
				BannedIps:       []string{"203.0.113.42"},
			},
		},
	}, nil
}

func (f *fakeAgent) UnbanIP(_ context.Context, _ string, req *agentv1.UnbanIPRequest) (*agentv1.UnbanIPResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unbanCalls = append(f.unbanCalls, req)
	if f.unbanResp != nil {
		return f.unbanResp, nil
	}
	return &agentv1.UnbanIPResponse{Unbanned: true, Message: "unbanned"}, nil
}

func (f *fakeAgent) ListHostServices(_ context.Context, _ string, _ *agentv1.ListHostServicesRequest) (*agentv1.ListHostServicesResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listSvcCalls++
	if f.hostServicesResp != nil {
		return f.hostServicesResp, nil
	}
	return &agentv1.ListHostServicesResponse{
		Services: []*agentv1.HostServiceInfo{
			{
				Name:               "nginx",
				UnitName:           "nginx.service",
				LoadState:          "loaded",
				ActiveState:        "active",
				SubState:           "running",
				MainPid:            1234,
				MemoryCurrentBytes: 16 << 20,
				UptimeSeconds:      3600,
				Enabled:            true,
				Description:        "A high performance web server",
			},
		},
	}, nil
}

func (f *fakeAgent) ManageHostService(_ context.Context, _ string, req *agentv1.ManageHostServiceRequest) (*agentv1.ManageHostServiceResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.manageSvcCalls = append(f.manageSvcCalls, req)
	if f.manageSvcErr != nil {
		return nil, f.manageSvcErr
	}
	if f.manageSvcResp != nil {
		return f.manageSvcResp, nil
	}
	return &agentv1.ManageHostServiceResponse{
		Service: &agentv1.HostServiceInfo{
			Name:        req.GetName(),
			UnitName:    req.GetName() + ".service",
			ActiveState: "active",
			SubState:    "running",
		},
		Message: "ok",
	}, nil
}

type fakeAuditSink struct {
	mu     sync.Mutex
	events []security.AuditEvent
}

func (s *fakeAuditSink) RecordAudit(_ context.Context, evt security.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, evt)
	return nil
}

func (s *fakeAuditSink) last() (security.AuditEvent, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.events) == 0 {
		return security.AuditEvent{}, false
	}
	return s.events[len(s.events)-1], true
}

type countingStore struct {
	*security.MemoryStore
	listFWCalls   atomic.Int64
	listSiteCalls atomic.Int64
	failCreateFW  atomic.Bool
}

func (s *countingStore) ListFirewallRules(ctx context.Context, nodeID string) ([]security.FirewallRule, error) {
	s.listFWCalls.Add(1)
	return s.MemoryStore.ListFirewallRules(ctx, nodeID)
}

func (s *countingStore) CreateFirewallRule(ctx context.Context, rule security.FirewallRule) error {
	if s.failCreateFW.Load() {
		return errors.New("injected db write failure")
	}
	return s.MemoryStore.CreateFirewallRule(ctx, rule)
}

func (s *countingStore) ListSiteRules(ctx context.Context, appID string) ([]security.SiteRuleRecord, error) {
	s.listSiteCalls.Add(1)
	return s.MemoryStore.ListSiteRules(ctx, appID)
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

func guaranteedWrongTOTP(t *testing.T, secret string, now time.Time) string {
	t.Helper()
	valid := make(map[string]struct{}, 3)
	for _, offset := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		c, err := security.GenerateTOTP(secret, now.Add(offset))
		if err != nil {
			t.Fatalf("GenerateTOTP: %v", err)
		}
		valid[c] = struct{}{}
	}
	for _, candidate := range []string{"000000", "111111", "222222", "333333", "999999"} {
		if _, ok := valid[candidate]; !ok {
			return candidate
		}
	}
	t.Fatal("could not find invalid TOTP candidate")
	return ""
}

type testEnv struct {
	svc   *security.Service
	store *countingStore
	cache *security.MemoryCache
	agent *fakeAgent
	audit *fakeAuditSink
	enc   *crypto.Encryptor
	now   time.Time
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	enc := mustEncryptor(t)
	mem := security.NewMemoryStore()
	counted := &countingStore{MemoryStore: mem}
	memCache := security.NewMemoryCache(30*time.Second, 30*time.Second)
	txRunner := security.NewMemoryTxRunner(mem, memCache)
	agent := &fakeAgent{}
	audit := &fakeAuditSink{}

	authz := &fakeAuthorizer{
		admins: map[string]bool{
			"u_admin": true,
		},
		scopes: map[string]security.ScopeFilter{
			"u_auditor":      {All: true},
			"u_zone_cascade": {ZoneCascadeIDs: []string{"z1"}},
			"u_zone_only":    {ZoneOnlyIDs: []string{"z1"}},
			"u_sub1_owner":   {SubzoneOnly: []security.SubzoneRef{{ZoneID: "z1", SubzoneID: "s1"}}},
			"u_sub1_viewer":  {SubzoneOnly: []security.SubzoneRef{{ZoneID: "z1", SubzoneID: "s1"}}},
			"u_other_zone":   {ZoneCascadeIDs: []string{"z2"}},
			"u_unscoped":     {},
		},
		perms: map[string]map[string]bool{
			"u_auditor":      {security.PermAppsRead: true},
			"u_zone_cascade": {security.PermAppsRead: true, security.PermAppsWrite: true},
			"u_zone_only":    {security.PermAppsRead: true, security.PermAppsWrite: true},
			"u_sub1_owner":   {security.PermAppsRead: true, security.PermAppsWrite: true},
			"u_sub1_viewer":  {security.PermAppsRead: true},
			"u_other_zone":   {security.PermAppsRead: true, security.PermAppsWrite: true},
		},
	}

	appLookup := &fakeAppLookup{
		apps: map[string]security.AppScope{
			"app_z1_direct": {AppID: "app_z1_direct", ZoneID: "z1", SubzoneID: nil, TargetNodeID: "node-1"},
			"app_z1_s1":     {AppID: "app_z1_s1", ZoneID: "z1", SubzoneID: strPtr("s1"), TargetNodeID: "node-1"},
			"app_z1_s2":     {AppID: "app_z1_s2", ZoneID: "z1", SubzoneID: strPtr("s2"), TargetNodeID: "node-1"},
			"app_z2":        {AppID: "app_z2", ZoneID: "z2", SubzoneID: nil, TargetNodeID: "node-2"},
		},
	}

	env := &testEnv{
		store: counted,
		cache: memCache,
		agent: agent,
		audit: audit,
		enc:   enc,
		now:   time.Date(2026, 12, 30, 15, 0, 10, 0, time.UTC),
	}
	env.svc = security.NewService(security.Dependencies{
		Store:      counted,
		Authorizer: authz,
		AppLookup:  appLookup,
		Agent:      agent,
		Audit:      audit,
		Cache:      memCache,
		TxRunner:   txRunner,
		Encryptor:  enc,
		BcryptCost: bcrypt.MinCost, // fast in unit tests
		Clock:      func() time.Time { return env.now },
	})
	return env
}

// --- 1. Firewall Tests ---

func TestFirewallManagerCRUDValidationCacheAndRBAC(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	admin := httpkit.Principal{UserID: "u_admin", Email: "admin@example.com"}
	zoneOwner := httpkit.Principal{UserID: "u_zone_cascade", Email: "owner@example.com"}
	auditor := httpkit.Principal{UserID: "u_auditor", Email: "auditor@example.com"}

	// Non-global_admin must be rejected with ErrForbidden (403).
	for _, nonAdmin := range []httpkit.Principal{zoneOwner, auditor} {
		if _, err := env.svc.ListFirewallRules(ctx, nonAdmin, "node-1"); !errors.Is(err, security.ErrForbidden) {
			t.Fatalf("expected ErrForbidden listing firewall for %s, got %v", nonAdmin.UserID, err)
		}
		if _, err := env.svc.CreateFirewallRule(ctx, nonAdmin, "node-1", security.CreateFirewallRuleRequest{
			Direction: "in", Action: "allow", Protocol: "tcp", PortRange: "443", SourceCIDR: "Anywhere",
		}); !errors.Is(err, security.ErrForbidden) {
			t.Fatalf("expected ErrForbidden creating firewall for %s, got %v", nonAdmin.UserID, err)
		}
		if err := env.svc.DeleteFirewallRule(ctx, nonAdmin, "node-1", "fw_1"); !errors.Is(err, security.ErrForbidden) {
			t.Fatalf("expected ErrForbidden deleting firewall for %s, got %v", nonAdmin.UserID, err)
		}
	}

	// Unauthenticated must return ErrUnauthorized (401).
	if _, err := env.svc.ListFirewallRules(ctx, httpkit.Principal{}, "node-1"); !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized, got %v", err)
	}

	// Validation matrix: invalid rules must fail closed without touching agent or DB.
	badRequests := []security.CreateFirewallRuleRequest{
		{Direction: "inbound", Action: "allow", Protocol: "tcp", PortRange: "443", SourceCIDR: "Anywhere"},
		{Direction: "in", Action: "reject", Protocol: "tcp", PortRange: "443", SourceCIDR: "Anywhere"},
		{Direction: "in", Action: "allow", Protocol: "icmp", PortRange: "443", SourceCIDR: "Anywhere"},
		{Direction: "in", Action: "allow", Protocol: "tcp", PortRange: "0", SourceCIDR: "Anywhere"},
		{Direction: "in", Action: "allow", Protocol: "tcp", PortRange: "65536", SourceCIDR: "Anywhere"},
		{Direction: "in", Action: "allow", Protocol: "tcp", PortRange: "443:80", SourceCIDR: "Anywhere"},
		{Direction: "in", Action: "allow", Protocol: "tcp", PortRange: "80:80", SourceCIDR: "Anywhere"},
		{Direction: "in", Action: "allow", Protocol: "tcp", PortRange: "80;id", SourceCIDR: "Anywhere"},
		{Direction: "in", Action: "allow", Protocol: "tcp", PortRange: "443", SourceCIDR: "not-a-cidr"},
		{Direction: "in", Action: "allow", Protocol: "tcp", PortRange: "443", SourceCIDR: "10.0.0.1"},
		{Direction: "in", Action: "allow", Protocol: "tcp", PortRange: "443", SourceCIDR: "10.0.0.1/33"},
		{Direction: "in", Action: "allow", Protocol: "tcp", PortRange: "443", SourceCIDR: "Anywhere", Comment: "bad;rm -rf /"},
		// Anti-lockout: inbound deny on TCP/any covering SSH (22) or Panel HTTPS (8443) must fail closed.
		{Direction: "in", Action: "deny", Protocol: "tcp", PortRange: "22", SourceCIDR: "Anywhere"},
		{Direction: "in", Action: "deny", Protocol: "tcp", PortRange: "8443", SourceCIDR: "Anywhere"},
		{Direction: "in", Action: "deny", Protocol: "any", PortRange: "22", SourceCIDR: "10.0.0.0/8"},
		{Direction: "in", Action: "deny", Protocol: "any", PortRange: "8443", SourceCIDR: "Anywhere"},
		{Direction: "in", Action: "deny", Protocol: "tcp", PortRange: "1:100", SourceCIDR: "Anywhere"},
		{Direction: "in", Action: "deny", Protocol: "tcp", PortRange: "8000:9000", SourceCIDR: "Anywhere"},
		{Direction: "in", Action: "deny", Protocol: "tcp", PortRange: "1:65535", SourceCIDR: "Anywhere"},
	}
	for i, req := range badRequests {
		if _, err := env.svc.CreateFirewallRule(ctx, admin, "node-1", req); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("badRequests[%d] (%+v): expected ErrInvalidInput, got %v", i, req, err)
		}
	}
	if len(env.agent.applyCalls) != 0 {
		t.Fatalf("expected 0 agent calls for invalid inputs, got %d", len(env.agent.applyCalls))
	}

	// Valid creations: single port, range, IPv4 CIDR, IPv6 CIDR, Anywhere, protocol=any, action=limit.
	r1, err := env.svc.CreateFirewallRule(ctx, admin, "node-1", security.CreateFirewallRuleRequest{
		Direction:  "in",
		Action:     "allow",
		Protocol:   "tcp",
		PortRange:  "443",
		SourceCIDR: "anywhere",
		Comment:    "HTTPS public",
	})
	if err != nil {
		t.Fatalf("CreateFirewallRule r1: %v", err)
	}
	if r1.SourceCIDR != "Anywhere" || r1.Direction != "in" || r1.PortRange != "443" {
		t.Fatalf("unexpected canonical r1: %+v", r1)
	}

	r2, err := env.svc.CreateFirewallRule(ctx, admin, "node-1", security.CreateFirewallRuleRequest{
		Direction:  "out",
		Action:     "limit",
		Protocol:   "any",
		PortRange:  "8000:8100",
		SourceCIDR: "2001:db8::1/32",
		Comment:    "IPv6 rate limit",
	})
	if err != nil {
		t.Fatalf("CreateFirewallRule r2: %v", err)
	}
	if r2.SourceCIDR != "2001:db8::/32" || r2.Protocol != "any" {
		t.Fatalf("unexpected canonical r2: %+v", r2)
	}
	if len(env.agent.applyCalls) != 2 {
		t.Fatalf("expected 2 ApplyFirewallRule RPCs, got %d", len(env.agent.applyCalls))
	}

	// Cache hit verification: 1st list queries store once, 2nd list hits cache (0 extra store queries).
	env.store.listFWCalls.Store(0)
	snap1, err := env.svc.ListFirewallRules(ctx, admin, "node-1")
	if err != nil || len(snap1.Rules) != 2 {
		t.Fatalf("ListFirewallRules 1: %+v err=%v", snap1, err)
	}
	// Mutating returned snapshot must NOT corrupt cached L1 copy.
	origComment := snap1.Rules[0].Comment
	snap1.Rules[0].Comment = "CORRUPTED"

	snap2, err := env.svc.ListFirewallRules(ctx, admin, "node-1")
	if err != nil || len(snap2.Rules) != 2 {
		t.Fatalf("ListFirewallRules 2: %+v err=%v", snap2, err)
	}
	if env.store.listFWCalls.Load() != 1 {
		t.Fatalf("expected 1 store query (2nd hit cache), got %d", env.store.listFWCalls.Load())
	}
	if snap2.Rules[0].Comment != origComment {
		t.Fatalf("cached firewall snapshot was mutated! got %q want %q", snap2.Rules[0].Comment, origComment)
	}

	// Agent failure on create must NOT persist rule or evict cache.
	env.agent.applyErr = status.Error(codes.Unavailable, "node-agent down")
	if _, err := env.svc.CreateFirewallRule(ctx, admin, "node-1", security.CreateFirewallRuleRequest{
		Direction: "in", Action: "deny", Protocol: "udp", PortRange: "53", SourceCIDR: "10.0.0.0/8",
	}); !errors.Is(err, security.ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable on agent error, got %v", err)
	}
	env.agent.applyErr = nil

	// DB failure after agent apply must trigger compensating DeleteFirewallRule and preserve cache.
	env.store.failCreateFW.Store(true)
	prevDeletes := len(env.agent.deleteCalls)
	if _, err := env.svc.CreateFirewallRule(ctx, admin, "node-1", security.CreateFirewallRuleRequest{
		Direction: "in", Action: "deny", Protocol: "udp", PortRange: "53", SourceCIDR: "10.0.0.0/8",
	}); err == nil {
		t.Fatal("expected DB write failure")
	}
	env.store.failCreateFW.Store(false)
	if len(env.agent.deleteCalls) != prevDeletes+1 {
		t.Fatalf("expected compensating DeleteFirewallRule call on DB error")
	}
	// Cache should still be warm (1 total store call) since tx rolled back.
	snapStillWarm, err := env.svc.ListFirewallRules(ctx, admin, "node-1")
	if err != nil || len(snapStillWarm.Rules) != 2 || env.store.listFWCalls.Load() != 1 {
		t.Fatalf("expected warm cache after rollback (calls=%d, rules=%d, err=%v)", env.store.listFWCalls.Load(), len(snapStillWarm.Rules), err)
	}

	// Delete rule -> syncs to agent, persists, evicts cache post-commit.
	if err := env.svc.DeleteFirewallRule(ctx, admin, "node-1", r1.ID); err != nil {
		t.Fatalf("DeleteFirewallRule: %v", err)
	}
	snapAfterDel, err := env.svc.ListFirewallRules(ctx, admin, "node-1")
	if err != nil || len(snapAfterDel.Rules) != 1 || snapAfterDel.Rules[0].ID != r2.ID {
		t.Fatalf("expected cache invalidated and 1 remaining rule, got %+v err=%v", snapAfterDel, err)
	}
	if env.store.listFWCalls.Load() != 2 {
		t.Fatalf("expected store reload after post-commit eviction, got %d", env.store.listFWCalls.Load())
	}
	if evt, ok := env.audit.last(); !ok || evt.Action != "security.firewall.deleted" {
		t.Fatalf("expected audit event security.firewall.deleted, got %+v", evt)
	}
}

// --- 2. Fail2Ban & Host Services Tests ---

func TestFail2BanAndHostServicesRBACValidationAndAudit(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	admin := httpkit.Principal{UserID: "u_admin", Email: "admin@example.com"}
	zoneOwner := httpkit.Principal{UserID: "u_zone_cascade", Email: "owner@example.com"}

	// RBAC: non-global_admin gets ErrForbidden.
	if _, err := env.svc.ListFail2BanJails(ctx, zoneOwner, "node-1"); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for ListFail2BanJails, got %v", err)
	}
	if _, err := env.svc.UnbanIP(ctx, zoneOwner, "node-1", security.UnbanIPRequest{Jail: "sshd", IP: "203.0.113.42"}); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for UnbanIP, got %v", err)
	}
	if _, err := env.svc.ListHostServices(ctx, zoneOwner, "node-1"); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for ListHostServices, got %v", err)
	}
	if _, err := env.svc.ManageHostService(ctx, zoneOwner, "node-1", "nginx", "reload"); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for ManageHostService, got %v", err)
	}

	// Fail2Ban live reads (never cached: 2 calls -> 2 agent RPCs).
	st1, err := env.svc.ListFail2BanJails(ctx, admin, "node-1")
	if err != nil || !st1.Available || len(st1.Jails) != 1 || st1.Jails[0].Name != "sshd" {
		t.Fatalf("ListFail2BanJails unexpected: %+v err=%v", st1, err)
	}
	_, _ = env.svc.ListFail2BanJails(ctx, admin, "node-1")
	if env.agent.listF2BCalls != 2 {
		t.Fatalf("Fail2Ban MUST NEVER be cached: expected 2 agent calls, got %d", env.agent.listF2BCalls)
	}

	// Fail2Ban unban validation + audit.
	if _, err := env.svc.UnbanIP(ctx, admin, "node-1", security.UnbanIPRequest{Jail: "sshd;id", IP: "203.0.113.42"}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad jail, got %v", err)
	}
	if _, err := env.svc.UnbanIP(ctx, admin, "node-1", security.UnbanIPRequest{Jail: "sshd", IP: "203.0.113.0/24"}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for CIDR instead of IP, got %v", err)
	}
	unbanRes, err := env.svc.UnbanIP(ctx, admin, "node-1", security.UnbanIPRequest{Jail: "sshd", IP: "203.0.113.42"})
	if err != nil || !unbanRes.Unbanned {
		t.Fatalf("UnbanIP unexpected: %+v err=%v", unbanRes, err)
	}
	if evt, ok := env.audit.last(); !ok || evt.Action != "security.fail2ban.unban" || evt.Metadata["ip"] != "203.0.113.42" {
		t.Fatalf("expected security.fail2ban.unban audit event, got %+v", evt)
	}

	// Host services live reads (never cached: 2 calls -> 2 agent RPCs).
	svcs, err := env.svc.ListHostServices(ctx, admin, "node-1")
	if err != nil || len(svcs.Services) != 1 || svcs.Services[0].Name != "nginx" {
		t.Fatalf("ListHostServices unexpected: %+v err=%v", svcs, err)
	}
	_, _ = env.svc.ListHostServices(ctx, admin, "node-1")
	if env.agent.listSvcCalls != 2 {
		t.Fatalf("HostServices MUST NEVER be cached: expected 2 agent calls, got %d", env.agent.listSvcCalls)
	}

	// Host services manage validation (forbid non-allowlisted services, disallowed actions, and protected stops).
	if _, err := env.svc.ManageHostService(ctx, admin, "node-1", "systemd-journald", "restart"); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected non-allowlisted service rejected, got %v", err)
	}
	if _, err := env.svc.ManageHostService(ctx, admin, "node-1", "nginx", "enable"); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected unsupported service action rejected, got %v", err)
	}
	// Newly allowlisted core infrastructure services are accepted.
	for _, svcName := range []string{"docker", "hosting-panel-cache", "hosting-panel-queue"} {
		if _, err := env.svc.ManageHostService(ctx, admin, "node-1", svcName, "restart"); err != nil {
			t.Fatalf("expected %s to be allowlisted for restart, got %v", svcName, err)
		}
	}
	// Protected Tier 0/1 services must fail closed with ErrForbidden on stop.
	for _, protected := range []string{"nginx", "postgresql", "ssh", "hosting-panel-agent", "hosting-panel-server", "hosting-panel-cache", "hosting-panel-queue"} {
		if _, err := env.svc.ManageHostService(ctx, admin, "node-1", protected, "stop"); !errors.Is(err, security.ErrForbidden) {
			t.Fatalf("expected ErrForbidden stopping protected service %q, got %v", protected, err)
		}
	}
	// Workload Tier 2 service supports all 4 actions cleanly.
	for _, action := range []string{"start", "stop", "restart", "reload"} {
		res, err := env.svc.ManageHostService(ctx, admin, "node-1", "fail2ban", action)
		if err != nil || res.Action != action {
			t.Fatalf("ManageHostService(fail2ban, %s) failed: %+v err=%v", action, res, err)
		}
		if evt, ok := env.audit.last(); !ok || evt.Action != "security.host_service."+action {
			t.Fatalf("expected audit action security.host_service.%s, got %+v", action, evt)
		}
	}
	// FailedPrecondition from node-agent (e.g. reload not applicable) maps to ErrConflict (409), never opaque 500.
	env.agent.manageSvcErr = status.Error(codes.FailedPrecondition, "service hosting-panel-telemetry does not support live reload; use restart")
	if _, err := env.svc.ManageHostService(ctx, admin, "node-1", "hosting-panel-telemetry", "reload"); !errors.Is(err, security.ErrConflict) {
		t.Fatalf("expected FailedPrecondition -> ErrConflict, got %v", err)
	}
	env.agent.manageSvcErr = nil
}

// --- 3. Per-Site Security Rules Tests (4-Scope 404 IDOR + Encryption + Masking + Cache) ---

func TestSiteSecurityRules4ScopeIDOREncryptionMaskingAndCache(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	zoneCascade := httpkit.Principal{UserID: "u_zone_cascade", Email: "zc@example.com"}
	zoneOnly := httpkit.Principal{UserID: "u_zone_only", Email: "zo@example.com"}
	sub1Owner := httpkit.Principal{UserID: "u_sub1_owner", Email: "s1@example.com"}
	sub1Viewer := httpkit.Principal{UserID: "u_sub1_viewer", Email: "v1@example.com"}
	otherZone := httpkit.Principal{UserID: "u_other_zone", Email: "z2@example.com"}
	auditor := httpkit.Principal{UserID: "u_auditor", Email: "aud@example.com"}

	// Create basic_auth + ip_allow + ip_deny on app_z1_s1 as sub1Owner.
	const rawSecretPass = "SuperSecretSitePass!2026"
	baRule, err := env.svc.CreateSiteRule(ctx, sub1Owner, "app_z1_s1", security.CreateSiteRuleRequest{
		Kind:       security.SiteRuleBasicAuth,
		PathPrefix: "/admin",
		Username:   "ops_user",
		Password:   rawSecretPass,
		Label:      "Admin Area",
	})
	if err != nil {
		t.Fatalf("CreateSiteRule basic_auth: %v", err)
	}
	if baRule.Username != "ops_user" || baRule.MaskedValue != security.MaskedCredentialValue {
		t.Fatalf("unexpected basic_auth DTO: %+v", baRule)
	}

	// Verify DB ciphertext decrypts to nginx-compatible `user:$2y$...` bcrypt hash and NOT plaintext password.
	storedRec, err := env.store.GetSiteRule(ctx, "app_z1_s1", baRule.ID)
	if err != nil {
		t.Fatalf("GetSiteRule raw: %v", err)
	}
	if strings.Contains(string(storedRec.ValueCiphertext), rawSecretPass) || strings.Contains(string(storedRec.ValueCiphertext), "$2y$") {
		t.Fatal("stored value_ciphertext leaked plaintext or unencrypted hash!")
	}
	plainEntry, err := env.enc.Decrypt(storedRec.ValueCiphertext)
	if err != nil {
		t.Fatalf("decrypt value_ciphertext: %v", err)
	}
	userPart, hashPart, ok := strings.Cut(string(plainEntry), ":")
	if !ok || userPart != "ops_user" || !strings.HasPrefix(hashPart, "$2y$") {
		t.Fatalf("expected user:$2y$... format, got %q", string(plainEntry))
	}
	if err := bcrypt.CompareHashAndPassword([]byte("$2a$"+hashPart[4:]), []byte(rawSecretPass)); err != nil {
		t.Fatalf("bcrypt hash did not verify against password: %v", err)
	}

	ipRule, err := env.svc.CreateSiteRule(ctx, sub1Owner, "app_z1_s1", security.CreateSiteRuleRequest{
		Kind:       security.SiteRuleIPAllow,
		PathPrefix: "/admin",
		CIDR:       "198.51.100.7/24",
		Label:      "Office VPN",
	})
	if err != nil {
		t.Fatalf("CreateSiteRule ip_allow: %v", err)
	}
	if ipRule.CIDR != "198.51.100.0/24" || ipRule.MaskedValue != "198.51.100.0/24" {
		t.Fatalf("unexpected ip_allow DTO: %+v", ipRule)
	}

	// Validation: reject Nginx directive injection in path_prefix and mismatched fields.
	if _, err := env.svc.CreateSiteRule(ctx, sub1Owner, "app_z1_s1", security.CreateSiteRuleRequest{
		Kind: security.SiteRuleIPDeny, PathPrefix: "/admin; deny all;", CIDR: "1.2.3.4",
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected path injection rejected, got %v", err)
	}
	if _, err := env.svc.CreateSiteRule(ctx, sub1Owner, "app_z1_s1", security.CreateSiteRuleRequest{
		Kind: security.SiteRuleBasicAuth, Username: "alice", Password: "pw", CIDR: "10.0.0.0/8",
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected mismatched cidr on basic_auth rejected, got %v", err)
	}

	// 4-scope RBAC fail-closed 404 IDOR matrix:
	// - zone_only(z1) CANNOT see app_z1_s1 (child subzone) -> MUST get ErrNotFound (404)!
	if _, err := env.svc.ListSiteRules(ctx, zoneOnly, "app_z1_s1"); !errors.Is(err, security.ErrNotFound) {
		t.Fatalf("zone_only on subzone app must return ErrNotFound (404 IDOR), got %v", err)
	}
	// - subzone_only(z1, s1) CANNOT see app_z1_direct (parent zone) or app_z1_s2 (sibling subzone) -> 404!
	if _, err := env.svc.ListSiteRules(ctx, sub1Owner, "app_z1_direct"); !errors.Is(err, security.ErrNotFound) {
		t.Fatalf("subzone_only on direct zone app must return ErrNotFound (404 IDOR), got %v", err)
	}
	if _, err := env.svc.ListSiteRules(ctx, sub1Owner, "app_z1_s2"); !errors.Is(err, security.ErrNotFound) {
		t.Fatalf("subzone_only on sibling subzone app must return ErrNotFound (404 IDOR), got %v", err)
	}
	// - cross-zone(z2) CANNOT see app_z1_s1 -> 404!
	if _, err := env.svc.ListSiteRules(ctx, otherZone, "app_z1_s1"); !errors.Is(err, security.ErrNotFound) {
		t.Fatalf("cross-zone on app_z1_s1 must return ErrNotFound (404 IDOR), got %v", err)
	}
	// - zone_cascade(z1) CAN see app_z1_s1!
	env.store.listSiteCalls.Store(0)
	snap, err := env.svc.ListSiteRules(ctx, zoneCascade, "app_z1_s1")
	if err != nil || len(snap.Rules) != 2 {
		t.Fatalf("zone_cascade ListSiteRules failed: %+v err=%v", snap, err)
	}
	// Verify zero password or hash in returned snapshot, and verify L1 immutability!
	for _, r := range snap.Rules {
		if strings.Contains(r.MaskedValue, rawSecretPass) || strings.Contains(r.MaskedValue, "$2y$") {
			t.Fatalf("secret/hash leaked in SiteRule DTO: %+v", r)
		}
	}
	origLabel := snap.Rules[0].Label
	snap.Rules[0].Label = "MUTATED_BY_CALLER"

	// - viewer CAN read (hits cache -> 0 extra store queries!) and gets 403 Forbidden on write/delete!
	snapViewer, err := env.svc.ListSiteRules(ctx, sub1Viewer, "app_z1_s1")
	if err != nil || len(snapViewer.Rules) != 2 {
		t.Fatalf("viewer ListSiteRules failed: %+v err=%v", snapViewer, err)
	}
	if snapViewer.Rules[0].Label != origLabel {
		t.Fatalf("cached SiteRulesSnapshot was mutated! got label %q want %q", snapViewer.Rules[0].Label, origLabel)
	}
	if env.store.listSiteCalls.Load() != 1 {
		t.Fatalf("expected 1 store call (viewer hit cache), got %d", env.store.listSiteCalls.Load())
	}
	if _, err := env.svc.CreateSiteRule(ctx, sub1Viewer, "app_z1_s1", security.CreateSiteRuleRequest{
		Kind: security.SiteRuleIPDeny, CIDR: "1.2.3.4",
	}); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("viewer create must return ErrForbidden, got %v", err)
	}
	if err := env.svc.DeleteSiteRule(ctx, auditor, "app_z1_s1", baRule.ID); !errors.Is(err, security.ErrForbidden) {
		t.Fatalf("auditor delete must return ErrForbidden, got %v", err)
	}

	// Cross-app rule deletion IDOR: deleting app_z1_s1's rule via app_z1_direct must return 404!
	if err := env.svc.DeleteSiteRule(ctx, zoneCascade, "app_z1_direct", baRule.ID); !errors.Is(err, security.ErrNotFound) {
		t.Fatalf("cross-app rule deletion must return ErrNotFound, got %v", err)
	}

	// Delete rule -> post-commit cache invalidation -> next read reloads from store (1 rule left).
	if err := env.svc.DeleteSiteRule(ctx, sub1Owner, "app_z1_s1", baRule.ID); err != nil {
		t.Fatalf("DeleteSiteRule: %v", err)
	}
	snapAfterDel, err := env.svc.ListSiteRules(ctx, sub1Owner, "app_z1_s1")
	if err != nil || len(snapAfterDel.Rules) != 1 || snapAfterDel.Rules[0].ID != ipRule.ID {
		t.Fatalf("expected 1 rule after delete, got %+v err=%v", snapAfterDel, err)
	}
	if env.store.listSiteCalls.Load() != 2 {
		t.Fatalf("expected store reload after post-commit eviction, got %d", env.store.listSiteCalls.Load())
	}
}

// --- 4. Panel 2FA / TOTP Lifecycle Tests ---

func TestPanel2FASetupVerifyChallengeAndDisableLifecycle(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	user := httpkit.Principal{UserID: "u_sub1_owner", Email: "alice@example.com"}

	// Initially disabled.
	st, err := env.svc.Get2FAStatus(ctx, user)
	if err != nil || st.Enabled || st.VerifiedAt != nil || st.RecoveryCodesRemaining != 0 {
		t.Fatalf("expected disabled status initially, got %+v err=%v", st, err)
	}

	// Disable while not enabled -> ErrConflict.
	if _, err := env.svc.Disable2FA(ctx, user, security.TOTPDisableRequest{Code: "123456"}); !errors.Is(err, security.ErrConflict) {
		t.Fatalf("expected ErrConflict disabling when not enabled, got %v", err)
	}

	// Setup creates pending encrypted factor.
	setupResp, err := env.svc.Setup2FA(ctx, user)
	if err != nil {
		t.Fatalf("Setup2FA: %v", err)
	}
	if len(setupResp.Secret) != 32 || len(setupResp.RecoveryCodes) != 8 {
		t.Fatalf("unexpected Setup2FA payload: secretLen=%d codes=%d", len(setupResp.Secret), len(setupResp.RecoveryCodes))
	}
	if !strings.HasPrefix(setupResp.OTPAuthURI, "otpauth://totp/HoistPanel:alice@example.com?secret="+setupResp.Secret+"&issuer=HoistPanel&digits=6&period=30") {
		t.Fatalf("unexpected otpauth URI: %s", setupResp.OTPAuthURI)
	}

	// Verify stored record is encrypted (zero plaintext secret or recovery code at rest).
	rawRec, err := env.store.GetTOTPFactor(ctx, user.UserID)
	if err != nil {
		t.Fatalf("GetTOTPFactor: %v", err)
	}
	if rawRec.Enabled {
		t.Fatal("factor must stay disabled until verified")
	}
	if strings.Contains(string(rawRec.SecretCiphertext), setupResp.Secret) {
		t.Fatal("secret_ciphertext contains plaintext secret!")
	}
	for _, rc := range setupResp.RecoveryCodes {
		if strings.Contains(string(rawRec.RecoveryCodesCiphertext), rc) {
			t.Fatal("recovery_codes_ciphertext contains plaintext recovery code!")
		}
	}

	// Pick a guaranteed-invalid 6-digit TOTP code outside [-1, 0, +1].
	wrongCode := guaranteedWrongTOTP(t, setupResp.Secret, env.now)
	if _, err := env.svc.Verify2FA(ctx, user, security.TOTPVerifyRequest{Code: wrongCode}); !errors.Is(err, security.ErrInvalidCode) {
		t.Fatalf("expected ErrInvalidCode for wrong verify code %s, got %v", wrongCode, err)
	}

	// Valid TOTP code at -1 step skew enables 2FA!
	skewCode, err := security.GenerateTOTP(setupResp.Secret, env.now.Add(-30*time.Second))
	if err != nil {
		t.Fatalf("GenerateTOTP skew: %v", err)
	}
	verifiedSt, err := env.svc.Verify2FA(ctx, user, security.TOTPVerifyRequest{Code: skewCode})
	if err != nil || !verifiedSt.Enabled || verifiedSt.VerifiedAt == nil || verifiedSt.RecoveryCodesRemaining != 8 {
		t.Fatalf("Verify2FA failed: %+v err=%v", verifiedSt, err)
	}

	// Re-running Setup2FA while already enabled MUST fail with ErrConflict!
	if _, err := env.svc.Setup2FA(ctx, user); !errors.Is(err, security.ErrConflict) {
		t.Fatalf("expected ErrConflict re-setting up enabled 2FA, got %v", err)
	}

	// VerifyUserChallenge consumes single-use recovery code and blocks replay!
	usedRC, err := env.svc.VerifyUserChallenge(ctx, user.UserID, setupResp.RecoveryCodes[0])
	if err != nil || !usedRC {
		t.Fatalf("VerifyUserChallenge with recovery code failed: usedRC=%v err=%v", usedRC, err)
	}
	if _, err := env.svc.VerifyUserChallenge(ctx, user.UserID, setupResp.RecoveryCodes[0]); !errors.Is(err, security.ErrInvalidCode) {
		t.Fatalf("replayed recovery code MUST fail with ErrInvalidCode, got %v", err)
	}
	stAfterRC, err := env.svc.Get2FAStatus(ctx, user)
	if err != nil || stAfterRC.RecoveryCodesRemaining != 7 {
		t.Fatalf("expected 7 recovery codes remaining, got %+v err=%v", stAfterRC, err)
	}

	// Disable with invalid code fails.
	if _, err := env.svc.Disable2FA(ctx, user, security.TOTPDisableRequest{Code: wrongCode}); !errors.Is(err, security.ErrInvalidCode) {
		t.Fatalf("expected ErrInvalidCode on bad disable code, got %v", err)
	}

	// Disable with remaining recovery code succeeds + writes audit event.
	disabledSt, err := env.svc.Disable2FA(ctx, user, security.TOTPDisableRequest{Code: setupResp.RecoveryCodes[1]})
	if err != nil || disabledSt.Enabled || disabledSt.VerifiedAt != nil || disabledSt.RecoveryCodesRemaining != 0 {
		t.Fatalf("Disable2FA with recovery code failed: %+v err=%v", disabledSt, err)
	}
	if evt, ok := env.audit.last(); !ok || evt.Action != "auth.2fa.disabled" || evt.Metadata["method"] != "recovery_code" {
		t.Fatalf("expected auth.2fa.disabled audit event with recovery_code method, got %+v", evt)
	}

	// Re-enable and disable via TOTP code too.
	setup2, err := env.svc.Setup2FA(ctx, user)
	if err != nil {
		t.Fatalf("re-Setup2FA: %v", err)
	}
	code2, _ := security.GenerateTOTP(setup2.Secret, env.now)
	if _, err := env.svc.Verify2FA(ctx, user, security.TOTPVerifyRequest{Code: code2}); err != nil {
		t.Fatalf("re-Verify2FA: %v", err)
	}
	if _, err := env.svc.Disable2FA(ctx, user, security.TOTPDisableRequest{Code: code2}); err != nil {
		t.Fatalf("Disable2FA with TOTP: %v", err)
	}
	if evt, ok := env.audit.last(); !ok || evt.Action != "auth.2fa.disabled" || evt.Metadata["method"] != "totp" {
		t.Fatalf("expected auth.2fa.disabled audit event with totp method, got %+v", evt)
	}
}

func TestFirewallCacheSingleFlightConcurrency(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	admin := httpkit.Principal{UserID: "u_admin", Email: "admin@example.com"}

	if _, err := env.svc.CreateFirewallRule(ctx, admin, "node-sf", security.CreateFirewallRuleRequest{
		Direction: "in", Action: "allow", Protocol: "tcp", PortRange: "22", SourceCIDR: "10.0.0.0/8",
	}); err != nil {
		t.Fatalf("CreateFirewallRule: %v", err)
	}
	env.store.listFWCalls.Store(0)

	const workers = 32
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			snap, err := env.svc.ListFirewallRules(ctx, admin, "node-sf")
			if err != nil {
				errs <- err
				return
			}
			if len(snap.Rules) != 1 {
				errs <- errors.New("expected 1 rule")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent ListFirewallRules error: %v", err)
	}
	if calls := env.store.listFWCalls.Load(); calls != 1 {
		t.Fatalf("expected 1 coalesced single-flight store load across %d goroutines, got %d", workers, calls)
	}
}
