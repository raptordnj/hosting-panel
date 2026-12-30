package cron_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/cron"
)

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }
func intPtr(i int) *int       { return &i }

type fakeAuthorizer struct {
	scopes map[string]cron.ScopeFilter
	perms  map[string]map[string]bool
}

func (f *fakeAuthorizer) AllowedScope(_ context.Context, userID string) (cron.ScopeFilter, error) {
	if s, ok := f.scopes[userID]; ok {
		return s.Clone(), nil
	}
	return cron.ScopeFilter{}, nil
}

func (f *fakeAuthorizer) CanAccess(_ context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	scope, ok := f.scopes[userID]
	if !ok || !scope.Allows(zoneID, subzoneID) {
		return false, nil
	}
	return f.perms[userID][perm], nil
}

type fakeAppLookup struct {
	apps map[string]cron.AppScope
}

func (l *fakeAppLookup) GetAppScope(_ context.Context, appID string) (cron.AppScope, error) {
	a, ok := l.apps[appID]
	if !ok {
		return cron.AppScope{}, cron.ErrNotFound
	}
	return a.Clone(), nil
}

type fakeAgent struct {
	mu           sync.Mutex
	applyReqs    []*agentv1.ApplyCronUnitRequest
	removeReqs   []*agentv1.RemoveCronUnitRequest
	runReqs      []*agentv1.RunCronNowRequest
	applyErr     error
	removeErr    error
	runErr       error
	runResp      *agentv1.RunCronNowResponse
	lastNodeUsed string
}

func (a *fakeAgent) ApplyCronUnit(_ context.Context, nodeID string, req *agentv1.ApplyCronUnitRequest) (*agentv1.ApplyCronUnitResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastNodeUsed = nodeID
	a.applyReqs = append(a.applyReqs, req)
	if a.applyErr != nil {
		return nil, a.applyErr
	}
	return &agentv1.ApplyCronUnitResponse{
		ServiceUnitName: "app-" + req.GetAppId() + "-cron-" + req.GetJobId() + ".service",
		TimerUnitName:   "app-" + req.GetAppId() + "-cron-" + req.GetJobId() + ".timer",
		Enabled:         req.GetEnabled(),
	}, nil
}

func (a *fakeAgent) RemoveCronUnit(_ context.Context, nodeID string, req *agentv1.RemoveCronUnitRequest) (*agentv1.RemoveCronUnitResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastNodeUsed = nodeID
	a.removeReqs = append(a.removeReqs, req)
	if a.removeErr != nil {
		return nil, a.removeErr
	}
	return &agentv1.RemoveCronUnitResponse{Removed: true}, nil
}

func (a *fakeAgent) RunCronNow(_ context.Context, nodeID string, req *agentv1.RunCronNowRequest) (*agentv1.RunCronNowResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastNodeUsed = nodeID
	a.runReqs = append(a.runReqs, req)
	if a.runErr != nil {
		return nil, a.runErr
	}
	if a.runResp != nil {
		return a.runResp, nil
	}
	now := time.Now().UTC()
	return &agentv1.RunCronNowResponse{
		ExitCode:         0,
		Output:           "cron task succeeded\n",
		StartedAtUnixMs:  now.Add(-200 * time.Millisecond).UnixMilli(),
		FinishedAtUnixMs: now.UnixMilli(),
	}, nil
}

type countingStore struct {
	*cron.MemoryStore
	listJobsCalls atomic.Int64
	listRunsCalls atomic.Int64
	loadDelay     time.Duration
}

func (s *countingStore) ListJobs(ctx context.Context, appID string) ([]cron.CronJob, error) {
	s.listJobsCalls.Add(1)
	if s.loadDelay > 0 {
		time.Sleep(s.loadDelay)
	}
	return s.MemoryStore.ListJobs(ctx, appID)
}

func (s *countingStore) ListRuns(ctx context.Context, appID, jobID string, limit int) ([]cron.CronRun, error) {
	s.listRunsCalls.Add(1)
	return s.MemoryStore.ListRuns(ctx, appID, jobID, limit)
}

func newTestFixture(t *testing.T) (*cron.Service, *countingStore, *cron.MemoryCache, *fakeAgent) {
	t.Helper()
	memStore := cron.NewMemoryStore()
	cStore := &countingStore{MemoryStore: memStore}
	memCache := cron.NewMemoryCache(30*time.Second, 30*time.Second)
	txRunner := cron.NewMemoryTxRunner(memStore, memCache)
	agent := &fakeAgent{}

	authz := &fakeAuthorizer{
		scopes: map[string]cron.ScopeFilter{
			"admin":        {All: true},
			"zone_cascade": {ZoneCascadeIDs: []string{"zone-1"}},
			"zone_only":    {ZoneOnlyIDs: []string{"zone-1"}},
			"subzone_a":    {SubzoneOnly: []cron.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-a"}}},
			"subzone_b":    {SubzoneOnly: []cron.SubzoneRef{{ZoneID: "zone-1", SubzoneID: "sub-b"}}},
			"viewer":       {ZoneCascadeIDs: []string{"zone-1"}},
		},
		perms: map[string]map[string]bool{
			"admin":        {cron.PermAppsRead: true, cron.PermAppsWrite: true},
			"zone_cascade": {cron.PermAppsRead: true, cron.PermAppsWrite: true},
			"zone_only":    {cron.PermAppsRead: true, cron.PermAppsWrite: true},
			"subzone_a":    {cron.PermAppsRead: true, cron.PermAppsWrite: true},
			"subzone_b":    {cron.PermAppsRead: true, cron.PermAppsWrite: true},
			"viewer":       {cron.PermAppsRead: true, cron.PermAppsWrite: false},
		},
	}

	appLookup := &fakeAppLookup{
		apps: map[string]cron.AppScope{
			"app_zone": {
				AppID:      "app_zone",
				ShortID:    "zone01",
				ZoneID:     "zone-1",
				NodeID:     "node-1",
				WorkingDir: "/var/lib/hosting-panel/apps/app_zone/current",
			},
			"app_sub_a": {
				AppID:     "app_sub_a",
				ShortID:   "suba01",
				ZoneID:    "zone-1",
				SubzoneID: strPtr("sub-a"),
				NodeID:    "node-1",
			},
			"app_sub_b": {
				AppID:     "app_sub_b",
				ShortID:   "subb01",
				ZoneID:    "zone-1",
				SubzoneID: strPtr("sub-b"),
				NodeID:    "node-2",
			},
		},
	}

	svc := cron.NewService(cron.Dependencies{
		Store:      cStore,
		Authorizer: authz,
		AppLookup:  appLookup,
		Agent:      agent,
		Cache:      memCache,
		TxRunner:   txRunner,
	})
	return svc, cStore, memCache, agent
}

func TestStrictArgvAndScheduleValidation(t *testing.T) {
	// Valid command_argv cases.
	validArgvs := [][]string{
		{"/usr/bin/php", "artisan", "schedule:run"},
		{"/usr/local/bin/node", "/var/lib/app/worker.js", "--once"},
		{"/usr/bin/env", "APP_ENV=production", "/usr/bin/php", "cron.php"},
	}
	for _, argv := range validArgvs {
		if _, err := cron.ValidateCommandArgv(argv); err != nil {
			t.Fatalf("expected valid argv %v, got %v", argv, err)
		}
	}

	// Forbidden shell binaries, wrappers, relative paths, traversal, and control chars.
	badArgvs := [][]string{
		{},
		{"php", "artisan"},
		{"/bin/sh", "-c", "id"},
		{"/bin/bash", "-c", "rm -rf /"},
		{"/usr/bin/dash", "-c", "id"},
		{"/bin/zsh", "-c", "id"},
		{"/usr/bin/fish", "-c", "id"},
		{"/bin/ksh", "-c", "id"},
		{"/bin/ash", "-c", "id"},
		{"/usr/bin/pwsh", "-c", "id"},
		{"/usr/bin/env", "bash", "-c", "id"},
		{"/usr/bin/env", "FOO=1", "/bin/sh", "-c", "id"},
		{"/usr/bin/env", "-u", "PATH", "/bin/sh", "-c", "id"},
		{"/usr/bin/env", "-C", "/tmp", "bash", "-c", "id"},
		{"/usr/bin/env", "--", "/bin/zsh", "-c", "id"},
		{"/usr/bin/env", "/usr/bin/env", "/bin/sh"},
		{"/usr/bin/env", "-S", "php -r 'echo 1;'"},
		{"/usr/bin/../bin/php", "artisan"},
		{"/usr/bin/php;id"},
		{"/usr/bin/php", "arg\nwith\nnewline"},
		{"/usr/bin/php", "arg\x00nul"},
		{"/usr/bin/php", "arg\rreturn"},
	}
	for _, argv := range badArgvs {
		if _, err := cron.ValidateCommandArgv(argv); !errors.Is(err, cron.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for unsafe argv %v, got %v", argv, err)
		}
	}

	// Valid schedules.
	validSchedules := []string{
		"*/5 * * * *",
		"0 2 * * 1-5",
		"15,45 0-23/2 1-15 JAN-DEC MON,WED,FRI",
		"@daily",
		"@hourly",
		"@weekly",
		"daily",
		"*-*-* 03:30:00",
		"Mon..Fri *-*-* 09:00:00",
		"calendar:*-*-01 00:00:00",
	}
	for _, s := range validSchedules {
		if _, err := cron.ValidateSchedule(s); err != nil {
			t.Fatalf("expected valid schedule %q, got %v", s, err)
		}
	}

	// Invalid / injection schedules.
	badSchedules := []string{
		"",
		"* * *",
		"60 * * * *",
		"* 24 * * *",
		"* * 32 * *",
		"* * * 13 *",
		"* * * * 8",
		"*/0 * * * *",
		"10-5 * * * *",
		"* * * * *; rm -rf /",
		"* * * * *\nExecStart=/bin/sh",
		"@bogusmacro",
		"*-*-* 00::00",
	}
	for _, s := range badSchedules {
		if _, err := cron.ValidateSchedule(s); !errors.Is(err, cron.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for bad schedule %q, got %v", s, err)
		}
	}
}

func TestCronJobCRUDRunNowAndAgentDelegation(t *testing.T) {
	svc, store, _, agent := newTestFixture(t)
	ctx := context.Background()

	// 1. Create job -> delegates to ApplyCronUnit.
	job, err := svc.CreateJob(ctx, "admin", "app_zone", cron.CreateJobRequest{
		Name:           "Laravel Scheduler",
		Schedule:       "*/5 * * * *",
		CommandArgv:    []string{"/usr/bin/php", "artisan", "schedule:run"},
		TimeoutSeconds: 120,
	})
	if err != nil {
		t.Fatalf("CreateJob: %v", err)
	}
	if !job.Enabled || job.TimeoutSeconds != 120 || len(agent.applyReqs) != 1 {
		t.Fatalf("unexpected created job or applyReqs: job=%+v applyCount=%d", job, len(agent.applyReqs))
	}
	if agent.lastNodeUsed != "node-1" || agent.applyReqs[0].GetJobId() != job.ID {
		t.Fatalf("unexpected ApplyCronUnit delegation: node=%q req=%+v", agent.lastNodeUsed, agent.applyReqs[0])
	}

	// 2. Patch job -> disables timer & updates schedule via ApplyCronUnit.
	updated, err := svc.UpdateJob(ctx, "admin", "app_zone", job.ID, cron.UpdateJobRequest{
		Schedule: strPtr("@hourly"),
		Enabled:  boolPtr(false),
	})
	if err != nil {
		t.Fatalf("UpdateJob: %v", err)
	}
	if updated.Enabled || updated.Schedule != "@hourly" || len(agent.applyReqs) != 2 {
		t.Fatalf("unexpected updated job: %+v applyCount=%d", updated, len(agent.applyReqs))
	}

	// 3. RunJobNow -> delegates to RunCronNow, persists cron_runs & updates job summary!
	agent.runResp = &agentv1.RunCronNowResponse{
		ExitCode:         0,
		Output:           "Running scheduled command: queue:prune\nDone.\n",
		StartedAtUnixMs:  time.Now().UTC().Add(-time.Second).UnixMilli(),
		FinishedAtUnixMs: time.Now().UTC().UnixMilli(),
	}
	run, err := svc.RunJobNow(ctx, "admin", "app_zone", job.ID)
	if err != nil {
		t.Fatalf("RunJobNow: %v", err)
	}
	if run.ExitCode == nil || *run.ExitCode != 0 || !strings.Contains(run.Output, "queue:prune") || run.TriggeredBy != "manual" {
		t.Fatalf("unexpected run result: %+v", run)
	}

	// ListRuns always hits store directly (never cached!).
	store.listRunsCalls.Store(0)
	runs1, err := svc.ListRuns(ctx, "admin", "app_zone", job.ID, 10)
	if err != nil || len(runs1) != 1 {
		t.Fatalf("ListRuns #1: len=%d err=%v", len(runs1), err)
	}
	runs2, err := svc.ListRuns(ctx, "admin", "app_zone", job.ID, 10)
	if err != nil || len(runs2) != 1 {
		t.Fatalf("ListRuns #2: len=%d err=%v", len(runs2), err)
	}
	if got := store.listRunsCalls.Load(); got != 2 {
		t.Fatalf("ListRuns must NEVER be cached; expected 2 store calls, got %d", got)
	}

	// Cross-app job lookup fails closed with ErrNotFound.
	if _, err := svc.ListRuns(ctx, "admin", "app_sub_a", job.ID, 10); !errors.Is(err, cron.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-app jobId, got %v", err)
	}

	// 4. Delete job -> delegates to RemoveCronUnit.
	if err := svc.DeleteJob(ctx, "admin", "app_zone", job.ID); err != nil {
		t.Fatalf("DeleteJob: %v", err)
	}
	if len(agent.removeReqs) != 1 || agent.removeReqs[0].GetJobId() != job.ID {
		t.Fatalf("expected RemoveCronUnit delegation, got %+v", agent.removeReqs)
	}
}

func TestRBACFourScopeFailClosedIDOR(t *testing.T) {
	svc, _, _, _ := newTestFixture(t)
	ctx := context.Background()

	job, err := svc.CreateJob(ctx, "admin", "app_sub_a", cron.CreateJobRequest{
		Name:        "Subzone A Cleanup",
		Schedule:    "@daily",
		CommandArgv: []string{"/usr/bin/php", "cleanup.php"},
	})
	if err != nil {
		t.Fatalf("seed job: %v", err)
	}

	// zone_only cannot see child subzone app_sub_a -> 404 ErrNotFound!
	if _, err := svc.ListJobs(ctx, "zone_only", "app_sub_a"); !errors.Is(err, cron.ErrNotFound) {
		t.Fatalf("zone_only must get ErrNotFound on child subzone, got %v", err)
	}
	// subzone_b cannot see sibling subzone app_sub_a -> 404 ErrNotFound!
	if _, err := svc.RunJobNow(ctx, "subzone_b", "app_sub_a", job.ID); !errors.Is(err, cron.ErrNotFound) {
		t.Fatalf("subzone_b must get ErrNotFound on sibling subzone, got %v", err)
	}
	// subzone_a can read & run its own subzone app.
	if jobs, err := svc.ListJobs(ctx, "subzone_a", "app_sub_a"); err != nil || len(jobs) != 1 {
		t.Fatalf("subzone_a should list own jobs: len=%d err=%v", len(jobs), err)
	}
	// zone_cascade can read app_sub_a.
	if _, err := svc.ListRuns(ctx, "zone_cascade", "app_sub_a", job.ID, 10); err != nil {
		t.Fatalf("zone_cascade should read child subzone runs: %v", err)
	}
	// viewer can read jobs and runs, gets ErrForbidden (403) on create/update/delete/run.
	if _, err := svc.ListJobs(ctx, "viewer", "app_sub_a"); err != nil {
		t.Fatalf("viewer should read jobs: %v", err)
	}
	if _, err := svc.CreateJob(ctx, "viewer", "app_sub_a", cron.CreateJobRequest{
		Name: "Denied", Schedule: "@daily", CommandArgv: []string{"/usr/bin/true"},
	}); !errors.Is(err, cron.ErrForbidden) {
		t.Fatalf("viewer must get ErrForbidden on CreateJob, got %v", err)
	}
	if _, err := svc.UpdateJob(ctx, "viewer", "app_sub_a", job.ID, cron.UpdateJobRequest{Enabled: boolPtr(false)}); !errors.Is(err, cron.ErrForbidden) {
		t.Fatalf("viewer must get ErrForbidden on UpdateJob, got %v", err)
	}
	if _, err := svc.RunJobNow(ctx, "viewer", "app_sub_a", job.ID); !errors.Is(err, cron.ErrForbidden) {
		t.Fatalf("viewer must get ErrForbidden on RunJobNow, got %v", err)
	}
	if err := svc.DeleteJob(ctx, "viewer", "app_sub_a", job.ID); !errors.Is(err, cron.ErrForbidden) {
		t.Fatalf("viewer must get ErrForbidden on DeleteJob, got %v", err)
	}
}

func TestCacheHitZeroRepeatCallsSingleFlightImmutabilityAndPostCommitEviction(t *testing.T) {
	svc, store, _, _ := newTestFixture(t)
	ctx := context.Background()

	job, err := svc.CreateJob(ctx, "admin", "app_zone", cron.CreateJobRequest{
		Name:        "Sync Inventory",
		Schedule:    "*/10 * * * *",
		CommandArgv: []string{"/usr/bin/php", "artisan", "sync:inventory"},
	})
	if err != nil {
		t.Fatalf("CreateJob: %v", err)
	}

	// Single-flight coalescing across 10 concurrent ListJobs readers.
	store.listJobsCalls.Store(0)
	store.loadDelay = 15 * time.Millisecond
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			jobs, lerr := svc.ListJobs(ctx, "admin", "app_zone")
			if lerr != nil || len(jobs) != 1 {
				t.Errorf("concurrent ListJobs failed: len=%d err=%v", len(jobs), lerr)
			}
		}()
	}
	wg.Wait()
	store.loadDelay = 0
	if got := store.listJobsCalls.Load(); got != 1 {
		t.Fatalf("expected single-flight to coalesce 10 reads into 1 store call, got %d", got)
	}

	// Repeat reads incur 0 additional store calls & returned slices are defensively cloned.
	for i := 0; i < 5; i++ {
		jobs, err := svc.ListJobs(ctx, "admin", "app_zone")
		if err != nil || len(jobs) != 1 {
			t.Fatalf("ListJobs cached: len=%d err=%v", len(jobs), err)
		}
		jobs[0].CommandArgv[0] = "/mutated/binary"
		jobs[0].Name = "mutated"
	}
	if got := store.listJobsCalls.Load(); got != 1 {
		t.Fatalf("expected 0 repeat store calls on cache hit, got %d", got)
	}

	check, err := svc.ListJobs(ctx, "admin", "app_zone")
	if err != nil || check[0].CommandArgv[0] != "/usr/bin/php" || check[0].Name != "Sync Inventory" {
		t.Fatalf("cached snapshot was mutated: %+v err=%v", check, err)
	}

	// Post-commit eviction on UpdateJob forces fresh reload.
	if _, err := svc.UpdateJob(ctx, "admin", "app_zone", job.ID, cron.UpdateJobRequest{
		TimeoutSeconds: intPtr(600),
	}); err != nil {
		t.Fatalf("UpdateJob: %v", err)
	}
	afterUpdate, err := svc.ListJobs(ctx, "admin", "app_zone")
	if err != nil || afterUpdate[0].TimeoutSeconds != 600 {
		t.Fatalf("expected fresh timeout 600 after post-commit eviction, got %+v err=%v", afterUpdate, err)
	}
	if got := store.listJobsCalls.Load(); got != 2 {
		t.Fatalf("expected 2nd store call after UpdateJob eviction, got %d", got)
	}

	// Post-commit eviction on RunJobNow refreshes last_exit_code on GET /cron!
	if _, err := svc.RunJobNow(ctx, "admin", "app_zone", job.ID); err != nil {
		t.Fatalf("RunJobNow: %v", err)
	}
	afterRun, err := svc.ListJobs(ctx, "admin", "app_zone")
	if err != nil || afterRun[0].LastExitCode == nil || *afterRun[0].LastExitCode != 0 {
		t.Fatalf("expected last_exit_code=0 after RunJobNow post-commit eviction, got %+v err=%v", afterRun, err)
	}
	if got := store.listJobsCalls.Load(); got != 3 {
		t.Fatalf("expected 3rd store call after RunJobNow eviction, got %d", got)
	}
}
