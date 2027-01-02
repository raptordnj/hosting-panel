package orchestrator_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
	"github.com/hosting-panel/hosting-panel/internal/platform/coordination"
	"github.com/hosting-panel/hosting-panel/internal/platform/outbox"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	"google.golang.org/grpc"
)

type fakeHostingReconcilerStore struct {
	mu        sync.Mutex
	resellers map[string]hosting.Reseller
	packages  map[string]hosting.Package
	accounts  map[string]hosting.Account
	domains   map[string][]hosting.Domain
	usage     map[string]hosting.AccountUsage
}

func newFakeHostingReconcilerStore() *fakeHostingReconcilerStore {
	return &fakeHostingReconcilerStore{
		resellers: make(map[string]hosting.Reseller),
		packages:  make(map[string]hosting.Package),
		accounts:  make(map[string]hosting.Account),
		domains:   make(map[string][]hosting.Domain),
		usage:     make(map[string]hosting.AccountUsage),
	}
}

func (s *fakeHostingReconcilerStore) GetReseller(_ context.Context, id string) (hosting.Reseller, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.resellers[id]
	if !ok {
		return hosting.Reseller{}, hosting.ErrNotFound
	}
	return r.Clone(), nil
}

func (s *fakeHostingReconcilerStore) GetPackage(_ context.Context, id string) (hosting.Package, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.packages[id]
	if !ok {
		return hosting.Package{}, hosting.ErrNotFound
	}
	return p.Clone(), nil
}

func (s *fakeHostingReconcilerStore) GetAccount(_ context.Context, id string) (hosting.Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accounts[id]
	if !ok {
		return hosting.Account{}, hosting.ErrNotFound
	}
	return a.Clone(), nil
}

func (s *fakeHostingReconcilerStore) ListAccounts(_ context.Context, filter hosting.AccountFilter) ([]hosting.Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]hosting.Account, 0, len(s.accounts))
	for _, a := range s.accounts {
		if filter.Status != "" && a.Status != filter.Status {
			continue
		}
		if filter.NodeID != "" && a.NodeID != filter.NodeID {
			continue
		}
		out = append(out, a.Clone())
	}
	return out, nil
}

func (s *fakeHostingReconcilerStore) ListAccountsByPackage(_ context.Context, packageID string) ([]hosting.Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]hosting.Account, 0)
	for _, a := range s.accounts {
		if a.PackageID == packageID && a.Status != hosting.AccountStatusTerminating {
			out = append(out, a.Clone())
		}
	}
	return out, nil
}

func (s *fakeHostingReconcilerStore) UpdateAccount(_ context.Context, acct hosting.Account) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.accounts[acct.ID] = acct.Clone()
	return nil
}

func (s *fakeHostingReconcilerStore) ListDomainsByAccount(_ context.Context, accountID string) ([]hosting.Domain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]hosting.Domain(nil), s.domains[accountID]...), nil
}

func (s *fakeHostingReconcilerStore) GetAccountUsage(_ context.Context, accountID string) (hosting.AccountUsage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.usage[accountID]; ok {
		return u, nil
	}
	return hosting.AccountUsage{AccountID: accountID}, nil
}

func (s *fakeHostingReconcilerStore) UpsertAccountUsage(_ context.Context, u hosting.AccountUsage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.usage[u.AccountID] = u
	return nil
}

type fakeHostingAgentClient struct {
	agentv1.NodeAgentServiceClient
	mu             sync.Mutex
	limitReqs      []*agentv1.UpdateHostingUserLimitsRequest
	limitErr       error
	suspendReqs    []*agentv1.SetHostingUserSuspendedRequest
	suspendErr     error
	usageReports   map[string][]*agentv1.HostingAccountUsageReport
}

func (f *fakeHostingAgentClient) UpdateHostingUserLimits(_ context.Context, in *agentv1.UpdateHostingUserLimitsRequest, _ ...grpc.CallOption) (*agentv1.UpdateHostingUserLimitsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.limitReqs = append(f.limitReqs, in)
	if f.limitErr != nil {
		return nil, f.limitErr
	}
	return &agentv1.UpdateHostingUserLimitsResponse{Username: in.GetUsername(), SliceUpdated: true, QuotaUpdated: true}, nil
}

func (f *fakeHostingAgentClient) SetHostingUserSuspended(_ context.Context, in *agentv1.SetHostingUserSuspendedRequest, _ ...grpc.CallOption) (*agentv1.SetHostingUserSuspendedResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.suspendReqs = append(f.suspendReqs, in)
	if f.suspendErr != nil {
		return nil, f.suspendErr
	}
	return &agentv1.SetHostingUserSuspendedResponse{Username: in.GetUsername(), Suspended: in.GetSuspended(), TemplateKind: in.GetTemplateKind()}, nil
}

func (f *fakeHostingAgentClient) MeasureHostingUsage(_ context.Context, in *agentv1.MeasureHostingUsageRequest, _ ...grpc.CallOption) (*agentv1.MeasureHostingUsageResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reports := f.usageReports[in.GetBandwidthMonth()]
	if len(reports) == 0 {
		reports = f.usageReports["*"]
	}
	return &agentv1.MeasureHostingUsageResponse{Reports: reports}, nil
}

type fakeHostingDialer struct {
	client agentv1.NodeAgentServiceClient
}

func (d fakeHostingDialer) Dial(_ context.Context, _ string) (agentv1.NodeAgentServiceClient, func() error, error) {
	return d.client, func() error { return nil }, nil
}

type recordingInvalidator struct {
	mu   sync.Mutex
	keys []string
	tags []string
}

func (r *recordingInvalidator) Evict(_ context.Context, keys, tags []string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys = append(r.keys, keys...)
	r.tags = append(r.tags, tags...)
	return nil
}

type immediateLeader struct{}

func (immediateLeader) RunAsLeader(ctx context.Context, onElected func(ctx context.Context, lease coordination.Lease) error) error {
	return onElected(ctx, coordination.Lease{})
}

type fixedReconcilerClock struct {
	now time.Time
}

func (c *fixedReconcilerClock) Now() time.Time { return c.now }

func TestHostingReconcilerPackageUpdatedFanOut(t *testing.T) {
	store := newFakeHostingReconcilerStore()
	resID := "res_1"
	store.resellers[resID] = hosting.Reseller{
		ID:            resID,
		Username:      "res1",
		CPUMillicores: 4000,
		MemoryMB:      4096,
	}
	store.accounts["acct_1"] = hosting.Account{
		ID:              "acct_1",
		Username:        "alice",
		LinuxUID:        2001,
		NodeID:          "node-1",
		OwnerResellerID: &resID,
		PackageID:       "pkg_1",
		Status:          hosting.AccountStatusActive,
	}
	store.accounts["acct_2"] = hosting.Account{
		ID:        "acct_2",
		Username:  "bob",
		LinuxUID:  2002,
		NodeID:    "node-1",
		PackageID: "pkg_1",
		Status:    hosting.AccountStatusTerminating,
	}
	store.domains["acct_1"] = []hosting.Domain{
		{ID: "dom_1", AccountID: "acct_1", Domain: "alice.example.com", RuntimeType: hosting.RuntimePHP, RuntimeVersion: "8.3"},
	}

	agent := &fakeHostingAgentClient{}
	rec, err := orchestrator.NewHostingReconciler(orchestrator.HostingReconcilerConfig{
		Store:  store,
		Dialer: fakeHostingDialer{client: agent},
	})
	if err != nil {
		t.Fatalf("NewHostingReconciler: %v", err)
	}

	payload, _ := json.Marshal(hosting.PackageUpdatedEvent{
		PackageID:          "pkg_1",
		AffectedAccountIDs: []string{"acct_1", "acct_2"},
		Limits: hosting.PackageLimits{
			DiskQuotaMB:      2048,
			BandwidthQuotaMB: 20480,
			MaxInodes:        100000,
			CPUMillicores:    1500,
			MemoryMB:         1024,
			IOMbps:           40,
			MaxProcesses:     96,
			ShellAccess:      hosting.ShellAccessJailedShell,
		},
	})

	if err := rec.HandleOutboxEnvelope(context.Background(), outbox.Envelope{
		ID:          "evt_1",
		EventName:   hosting.EventPackageUpdated,
		AggregateID: "pkg_1",
		Payload:     payload,
	}); err != nil {
		t.Fatalf("HandleOutboxEnvelope: %v", err)
	}

	if len(agent.limitReqs) != 1 {
		t.Fatalf("expected 1 UpdateHostingUserLimits RPC (skipping terminating acct_2), got %d", len(agent.limitReqs))
	}
	req := agent.limitReqs[0]
	if req.GetUsername() != "alice" || req.GetSliceLimits().GetCpuMillicores() != 1500 || req.GetSliceLimits().GetResellerUsername() != "res1" {
		t.Fatalf("unexpected UpdateHostingUserLimits request: %+v", req)
	}
	if req.GetQuotaLimits().GetDiskQuotaBytes() != 2048*(1<<20) {
		t.Fatalf("expected disk quota bytes %d, got %d", int64(2048)*(1<<20), req.GetQuotaLimits().GetDiskQuotaBytes())
	}
	if len(req.GetPhpVersions()) != 1 || req.GetPhpVersions()[0] != "8.3" {
		t.Fatalf("expected php_versions=[8.3], got %v", req.GetPhpVersions())
	}
}

func TestHostingReconcilerBandwidthAutoSuspendAndMonthlyReset(t *testing.T) {
	store := newFakeHostingReconcilerStore()
	resID := "res_1"
	store.resellers[resID] = hosting.Reseller{
		ID:          resID,
		Username:    "res1",
		CompanyName: "Acme Hosting",
		Branding:    hosting.ResellerBranding{CompanyName: "Acme Hosting", SupportURL: "https://support.acme.test"},
	}
	store.packages["pkg_bw"] = hosting.Package{
		ID: "pkg_bw",
		PackageLimits: hosting.PackageLimits{
			DiskQuotaMB:      100,
			BandwidthQuotaMB: 100, // 100 MiB monthly limit
		},
	}

	jan15 := time.Date(2027, time.January, 15, 12, 0, 0, 0, time.UTC)
	clk := &fixedReconcilerClock{now: jan15}

	// acct_over: active, will exceed bandwidth (150 MiB > 100 MiB) -> auto-suspended with 509 & bandwidth_limit.
	store.accounts["acct_over"] = hosting.Account{
		ID:              "acct_over",
		Username:        "overbw",
		LinuxUID:        2010,
		NodeID:          "node-1",
		OwnerResellerID: &resID,
		IdentityUserID:  "usr_over",
		PackageID:       "pkg_bw",
		Status:          hosting.AccountStatusActive,
	}
	store.domains["acct_over"] = []hosting.Domain{
		{ID: "dom_over", AccountID: "acct_over", Domain: "over.example.com"},
	}

	// acct_reseller_susp: manually suspended by reseller -> MUST stay suspended across bandwidth poll AND 1st-of-month reset!
	store.accounts["acct_reseller_susp"] = hosting.Account{
		ID:              "acct_reseller_susp",
		Username:        "ressusp",
		LinuxUID:        2011,
		NodeID:          "node-1",
		OwnerResellerID: &resID,
		IdentityUserID:  "usr_res_susp",
		PackageID:       "pkg_bw",
		Status:          hosting.AccountStatusSuspended,
		SuspendedBy:     hosting.SuspendedByReseller,
		SuspendReason:   "unpaid invoice",
		SuspendedAt:     &jan15,
	}

	// acct_root_susp: manually suspended by root -> MUST stay suspended across 1st-of-month reset!
	store.accounts["acct_root_susp"] = hosting.Account{
		ID:             "acct_root_susp",
		Username:       "rootsusp",
		LinuxUID:       2012,
		NodeID:         "node-1",
		IdentityUserID: "usr_root_susp",
		PackageID:      "pkg_bw",
		Status:         hosting.AccountStatusSuspended,
		SuspendedBy:    hosting.SuspendedByRoot,
		SuspendReason:  "abuse",
		SuspendedAt:    &jan15,
	}

	// acct_cascade_susp: cascade suspended -> MUST stay suspended across 1st-of-month reset!
	store.accounts["acct_cascade_susp"] = hosting.Account{
		ID:              "acct_cascade_susp",
		Username:        "cascsusp",
		LinuxUID:        2013,
		NodeID:          "node-1",
		OwnerResellerID: &resID,
		IdentityUserID:  "usr_casc_susp",
		PackageID:       "pkg_bw",
		Status:          hosting.AccountStatusSuspended,
		SuspendedBy:     hosting.SuspendedByRootResellerCascade,
		SuspendReason:   "reseller suspended",
		SuspendedAt:     &jan15,
	}

	agent := &fakeHostingAgentClient{
		usageReports: map[string][]*agentv1.HostingAccountUsageReport{
			"2027-01": {
				{
					AccountId:      "acct_over",
					Username:       "overbw",
					FsDiskBytes:    50 << 20,
					BandwidthMonth: "2027-01",
					BandwidthBytes: 150 << 20, // 150 MiB > 100 MiB
				},
				{
					AccountId:      "acct_reseller_susp",
					Username:       "ressusp",
					BandwidthMonth: "2027-01",
					BandwidthBytes: 200 << 20, // even if high, must NOT overwrite suspended_by='reseller'!
				},
			},
			"2027-02": {
				{
					AccountId:      "acct_over",
					Username:       "overbw",
					FsDiskBytes:    50 << 20,
					BandwidthMonth: "2027-02",
					BandwidthBytes: 0,
				},
			},
		},
	}

	inv := &recordingInvalidator{}
	var revokedUsers []string
	rec, err := orchestrator.NewHostingReconciler(orchestrator.HostingReconcilerConfig{
		Store:       store,
		Dialer:      fakeHostingDialer{client: agent},
		Invalidator: inv,
		Elector:     immediateLeader{},
		Clock:       clk.Now,
		RevokeSessions: func(_ context.Context, userID string) error {
			revokedUsers = append(revokedUsers, userID)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewHostingReconciler: %v", err)
	}

	// 1. Run bandwidth poll on Jan 15 -> acct_over suspended with 509 & bandwidth_limit.
	if err := rec.RunBandwidthCycle(context.Background()); err != nil {
		t.Fatalf("RunBandwidthCycle(Jan): %v", err)
	}

	overAcct, _ := store.GetAccount(context.Background(), "acct_over")
	if overAcct.Status != hosting.AccountStatusSuspended || overAcct.SuspendedBy != hosting.SuspendedByBandwidthLimit {
		t.Fatalf("expected acct_over suspended by bandwidth_limit, got status=%s by=%s", overAcct.Status, overAcct.SuspendedBy)
	}
	resSusp, _ := store.GetAccount(context.Background(), "acct_reseller_susp")
	if resSusp.SuspendedBy != hosting.SuspendedByReseller {
		t.Fatalf("expected acct_reseller_susp to keep suspended_by=reseller, got %s", resSusp.SuspendedBy)
	}

	if len(agent.suspendReqs) != 1 || !agent.suspendReqs[0].GetSuspended() || agent.suspendReqs[0].GetTemplateKind() != agentv1.HostingSuspendTemplateKind_HOSTING_SUSPEND_TEMPLATE_KIND_BANDWIDTH_EXCEEDED_509 {
		t.Fatalf("expected 1 SetHostingUserSuspended(509) call, got %+v", agent.suspendReqs)
	}
	if len(revokedUsers) != 1 || revokedUsers[0] != "usr_over" {
		t.Fatalf("expected session revocation for usr_over, got %v", revokedUsers)
	}

	// 2. Advance UTC clock to Feb 1 00:00:00Z -> monthly reset unsuspends ONLY bandwidth_limit accounts!
	clk.now = time.Date(2027, time.February, 1, 0, 0, 5, 0, time.UTC)
	if err := rec.RunBandwidthCycle(context.Background()); err != nil {
		t.Fatalf("RunBandwidthCycle(Feb 1): %v", err)
	}

	overAcctAfter, _ := store.GetAccount(context.Background(), "acct_over")
	if overAcctAfter.Status != hosting.AccountStatusActive || overAcctAfter.SuspendedBy != hosting.SuspendedByNone {
		t.Fatalf("expected acct_over to be auto-unsuspended on Feb 1 UTC, got status=%s by=%s", overAcctAfter.Status, overAcctAfter.SuspendedBy)
	}
	for _, id := range []string{"acct_reseller_susp", "acct_root_susp", "acct_cascade_susp"} {
		a, _ := store.GetAccount(context.Background(), id)
		if a.Status != hosting.AccountStatusSuspended {
			t.Fatalf("expected manual/cascade suspended account %s to remain suspended after monthly reset, got %s", id, a.Status)
		}
	}

	// Verify agent received unsuspend RPC for acct_over.
	if len(agent.suspendReqs) != 2 || agent.suspendReqs[1].GetSuspended() != false || agent.suspendReqs[1].GetUsername() != "overbw" {
		t.Fatalf("expected SetHostingUserSuspended(false) for overbw on Feb 1, got %+v", agent.suspendReqs)
	}
}

func TestHostingReconcilerBandwidthNodeErrorNoDBDrift(t *testing.T) {
	store := newFakeHostingReconcilerStore()
	store.packages["pkg_bw"] = hosting.Package{
		ID: "pkg_bw",
		PackageLimits: hosting.PackageLimits{
			DiskQuotaMB:      100,
			BandwidthQuotaMB: 100,
		},
	}
	jan20 := time.Date(2027, time.January, 20, 10, 0, 0, 0, time.UTC)
	clk := &fixedReconcilerClock{now: jan20}

	store.accounts["acct_drift"] = hosting.Account{
		ID:             "acct_drift",
		Username:       "driftuser",
		LinuxUID:       2020,
		NodeID:         "node-1",
		IdentityUserID: "usr_drift",
		PackageID:      "pkg_bw",
		PrimaryDomain:  "drift.example.com",
		Status:         hosting.AccountStatusActive,
	}

	agent := &fakeHostingAgentClient{
		suspendErr: errors.New("node-agent unreachable"),
		usageReports: map[string][]*agentv1.HostingAccountUsageReport{
			"2027-01": {
				{
					AccountId:      "acct_drift",
					Username:       "driftuser",
					BandwidthMonth: "2027-01",
					BandwidthBytes: 150 << 20,
				},
			},
			"2027-02": {
				{
					AccountId:      "acct_drift",
					Username:       "driftuser",
					BandwidthMonth: "2027-02",
					BandwidthBytes: 0,
				},
			},
		},
	}
	inv := &recordingInvalidator{}
	var revoked []string
	rec, err := orchestrator.NewHostingReconciler(orchestrator.HostingReconcilerConfig{
		Store:       store,
		Dialer:      fakeHostingDialer{client: agent},
		Invalidator: inv,
		Clock:       clk.Now,
		RevokeSessions: func(_ context.Context, userID string) error {
			revoked = append(revoked, userID)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewHostingReconciler: %v", err)
	}

	// 1. Transient node-agent error on auto-suspend must NOT mutate DB, revoke sessions, or evict cache.
	if err := rec.RunBandwidthCycle(context.Background()); err == nil {
		t.Fatal("expected error from RunBandwidthCycle on transient node suspend failure")
	}
	acct, _ := store.GetAccount(context.Background(), "acct_drift")
	if acct.Status != hosting.AccountStatusActive || acct.SuspendedBy != hosting.SuspendedByNone {
		t.Fatalf("DB drifted on node error: got status=%s suspended_by=%s", acct.Status, acct.SuspendedBy)
	}
	if len(revoked) != 0 || len(inv.keys) != 0 {
		t.Fatalf("expected 0 revocations/evictions on node error, got revoked=%v evicts=%v", revoked, inv.keys)
	}

	// 2. Retry cycle once node recovers succeeds cleanly and suspends DB + revokes sessions + evicts cache.
	agent.mu.Lock()
	agent.suspendErr = nil
	agent.mu.Unlock()

	if err := rec.RunBandwidthCycle(context.Background()); err != nil {
		t.Fatalf("retry RunBandwidthCycle failed: %v", err)
	}
	acct, _ = store.GetAccount(context.Background(), "acct_drift")
	if acct.Status != hosting.AccountStatusSuspended || acct.SuspendedBy != hosting.SuspendedByBandwidthLimit {
		t.Fatalf("expected acct_drift suspended after retry, got status=%s by=%s", acct.Status, acct.SuspendedBy)
	}
	if len(revoked) != 1 || revoked[0] != "usr_drift" || len(inv.keys) == 0 {
		t.Fatalf("expected session revocation and cache eviction after retry, got revoked=%v evicts=%v", revoked, inv.keys)
	}

	// 3. Advance to Feb 1 with transient node error on auto-unsuspend -> DB stays suspended until retry!
	clk.now = time.Date(2027, time.February, 1, 0, 1, 0, 0, time.UTC)
	agent.mu.Lock()
	agent.suspendErr = errors.New("temporary dial timeout")
	agent.mu.Unlock()

	if err := rec.RunBandwidthCycle(context.Background()); err == nil {
		t.Fatal("expected error from RunBandwidthCycle on transient node unsuspend failure")
	}
	acct, _ = store.GetAccount(context.Background(), "acct_drift")
	if acct.Status != hosting.AccountStatusSuspended || acct.SuspendedBy != hosting.SuspendedByBandwidthLimit {
		t.Fatalf("DB drifted to active despite node unsuspend failure: status=%s by=%s", acct.Status, acct.SuspendedBy)
	}

	// 4. Retry cycle once node recovers -> unsuspends cleanly on node AND DB!
	agent.mu.Lock()
	agent.suspendErr = nil
	agent.mu.Unlock()

	if err := rec.RunBandwidthCycle(context.Background()); err != nil {
		t.Fatalf("retry Feb 1 RunBandwidthCycle failed: %v", err)
	}
	acct, _ = store.GetAccount(context.Background(), "acct_drift")
	if acct.Status != hosting.AccountStatusActive || acct.SuspendedBy != hosting.SuspendedByNone {
		t.Fatalf("expected acct_drift active after Feb 1 retry, got status=%s by=%s", acct.Status, acct.SuspendedBy)
	}
}

type fakeEventsDurableQueue struct {
	mu          sync.Mutex
	unread      []queue.Message
	pending     map[string]queue.Message
	acked       map[string]bool
	dlqEntries  []dlqEntry
	autoClaims  atomic.Int32
}

type dlqEntry struct {
	stream  string
	msgID   string
	payload []byte
	reason  string
}

func newFakeEventsDurableQueue(msgs ...queue.Message) *fakeEventsDurableQueue {
	return &fakeEventsDurableQueue{
		unread:  append([]queue.Message(nil), msgs...),
		pending: make(map[string]queue.Message),
		acked:   make(map[string]bool),
	}
}

func (q *fakeEventsDurableQueue) Enqueue(_ context.Context, _ string, _ []byte) (string, error) {
	return "", nil
}

func (q *fakeEventsDurableQueue) EnsureGroup(_ context.Context, _, _ string) error {
	return nil
}

func (q *fakeEventsDurableQueue) ReadGroup(ctx context.Context, _, _, _ string, _ int64, _ time.Duration) ([]queue.Message, error) {
	q.mu.Lock()
	if len(q.unread) > 0 {
		out := q.unread
		q.unread = nil
		for _, m := range out {
			q.pending[m.ID] = m
		}
		q.mu.Unlock()
		return out, nil
	}
	q.mu.Unlock()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(10 * time.Millisecond):
		return nil, nil
	}
}

func (q *fakeEventsDurableQueue) Ack(_ context.Context, _, _ string, ids ...string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, id := range ids {
		delete(q.pending, id)
		q.acked[id] = true
	}
	return nil
}

func (q *fakeEventsDurableQueue) AutoClaim(_ context.Context, _, _, _ string, _ time.Duration, _ int64) ([]queue.Message, error) {
	q.autoClaims.Add(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]queue.Message, 0, len(q.pending))
	for _, m := range q.pending {
		out = append(out, m)
	}
	return out, nil
}

func (q *fakeEventsDurableQueue) MoveToDLQ(_ context.Context, dlqStream string, msgID string, payload []byte, reason string) (string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.dlqEntries = append(q.dlqEntries, dlqEntry{
		stream:  dlqStream,
		msgID:   msgID,
		payload: append([]byte(nil), payload...),
		reason:  reason,
	})
	return "dlq-" + msgID, nil
}

func (q *fakeEventsDurableQueue) Consume(_ context.Context, _ queue.ConsumeConfig, _ func(context.Context, queue.Message) error) error {
	return nil
}

func (q *fakeEventsDurableQueue) snapshotState() (acked map[string]bool, pendingCount int, dlq []dlqEntry) {
	q.mu.Lock()
	defer q.mu.Unlock()
	acked = make(map[string]bool, len(q.acked))
	for k, v := range q.acked {
		acked[k] = v
	}
	dlq = append([]dlqEntry(nil), q.dlqEntries...)
	return acked, len(q.pending), dlq
}

func TestHostingReconcilerEventsAutoClaimAndDLQ(t *testing.T) {
	store := newFakeHostingReconcilerStore()
	store.accounts["acct_1"] = hosting.Account{
		ID:        "acct_1",
		Username:  "alice",
		LinuxUID:  2001,
		NodeID:    "node-1",
		PackageID: "pkg_1",
		Status:    hosting.AccountStatusActive,
	}

	makeEnvBytes := func(evtID string) []byte {
		payload, _ := json.Marshal(hosting.PackageUpdatedEvent{
			PackageID:          "pkg_1",
			AffectedAccountIDs: []string{"acct_1"},
			Limits: hosting.PackageLimits{
				DiskQuotaMB:   1024,
				MaxInodes:     50000,
				CPUMillicores: 1000,
				MemoryMB:      512,
				IOMbps:        20,
				MaxProcesses:  64,
			},
		})
		b, _ := json.Marshal(outbox.Envelope{
			ID:          evtID,
			EventName:   hosting.EventPackageUpdated,
			AggregateID: "pkg_1",
			Payload:     payload,
		})
		return b
	}

	// Subtest 1: Transient failure leaves entry pending; periodic AutoClaim recovers and Acks it.
	t.Run("AutoClaimRecoversTransientFailure", func(t *testing.T) {
		agent := &fakeHostingAgentClient{limitErr: errors.New("temporary rpc error")}
		fq := newFakeEventsDurableQueue(queue.Message{
			ID:      "1-0",
			Stream:  outbox.DefaultStream,
			Payload: makeEnvBytes("evt_transient"),
		})

		rec, err := orchestrator.NewHostingReconciler(orchestrator.HostingReconcilerConfig{
			Store:         store,
			Dialer:        fakeHostingDialer{client: agent},
			Queue:         fq,
			ClaimMinIdle:  10 * time.Millisecond,
			ClaimInterval: 15 * time.Millisecond,
			MaxDeliveries: 5,
		})
		if err != nil {
			t.Fatalf("NewHostingReconciler: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- rec.Run(ctx) }()

		// Wait for first failed delivery, then clear the error so AutoClaim retry succeeds.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			agent.mu.Lock()
			seen := len(agent.limitReqs)
			agent.mu.Unlock()
			if seen >= 1 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		agent.mu.Lock()
		agent.limitErr = nil
		agent.mu.Unlock()

		for time.Now().Before(deadline) {
			acked, pending, _ := fq.snapshotState()
			if acked["1-0"] && pending == 0 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
		<-done

		acked, pending, dlq := fq.snapshotState()
		if !acked["1-0"] || pending != 0 || len(dlq) != 0 {
			t.Fatalf("expected 1-0 recovered via AutoClaim and acked with 0 DLQ, got acked=%v pending=%d dlq=%+v", acked, pending, dlq)
		}
	})

	// Subtest 2: Permanently failing event exceeds MaxDeliveries via AutoClaim -> MoveToDLQ + Ack.
	t.Run("AutoClaimRoutesExhaustedEventToDLQ", func(t *testing.T) {
		agent := &fakeHostingAgentClient{limitErr: errors.New("permanent validation error")}
		fq := newFakeEventsDurableQueue(queue.Message{
			ID:      "2-0",
			Stream:  outbox.DefaultStream,
			Payload: makeEnvBytes("evt_poison"),
		})

		rec, err := orchestrator.NewHostingReconciler(orchestrator.HostingReconcilerConfig{
			Store:         store,
			Dialer:        fakeHostingDialer{client: agent},
			Queue:         fq,
			DLQStream:     "panel:events:dlq:v1",
			ClaimMinIdle:  5 * time.Millisecond,
			ClaimInterval: 10 * time.Millisecond,
			MaxDeliveries: 3,
		})
		if err != nil {
			t.Fatalf("NewHostingReconciler: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- rec.Run(ctx) }()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			acked, pending, dlq := fq.snapshotState()
			if acked["2-0"] && pending == 0 && len(dlq) == 1 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
		<-done

		acked, pending, dlq := fq.snapshotState()
		if !acked["2-0"] || pending != 0 || len(dlq) != 1 {
			t.Fatalf("expected 2-0 moved to DLQ and acked after 3 deliveries, got acked=%v pending=%d dlq=%+v", acked, pending, dlq)
		}
		if dlq[0].stream != "panel:events:dlq:v1" || dlq[0].msgID != "2-0" {
			t.Fatalf("unexpected DLQ entry: %+v", dlq[0])
		}
	})
}
