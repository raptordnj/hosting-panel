package cron

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
)

// Dependencies wires all narrow consumer interfaces required by cron.Service.
type Dependencies struct {
	Store      Store
	Authorizer Authorizer
	AppLookup  AppScopeLookup
	Agent      NodeAgentPort
	Cache      Cache
	TxRunner   TxRunner
	Now        func() time.Time
}

// Service manages per-app scheduled systemd.timer cron jobs and live execution history.
type Service struct {
	store     Store
	authz     Authorizer
	appLookup AppScopeLookup
	agent     NodeAgentPort
	cache     Cache
	txRunner  TxRunner
	now       func() time.Time
}

// NewService constructs a cron Service.
func NewService(deps Dependencies) *Service {
	txRunner := deps.TxRunner
	if txRunner == nil {
		txRunner = directTxRunner{evictor: deps.Cache}
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		store:     deps.Store,
		authz:     deps.Authorizer,
		appLookup: deps.AppLookup,
		agent:     deps.Agent,
		cache:     deps.Cache,
		txRunner:  txRunner,
		now:       nowFn,
	}
}

type directTxRunner struct {
	evictor Cache
}

func (d directTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error {
	tx := &memoryTxContext{}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	if d.evictor != nil && (len(tx.keys) > 0 || len(tx.tags) > 0) {
		return d.evictor.Evict(ctx, tx.keys, tx.tags)
	}
	return nil
}

// newID generates a lowercase ID matching node-agent's ^[a-z0-9][a-z0-9_-]{0,31}$ regex.
func newID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

// resolveAuthorizedApp resolves app metadata and enforces fail-closed 4-scope RBAC:
//   - Missing or out-of-scope app -> ErrNotFound (404), never leaking resource existence.
//   - In-scope caller lacking perm -> ErrForbidden (403).
func (s *Service) resolveAuthorizedApp(ctx context.Context, userID, appID, perm string) (AppScope, error) {
	appID = strings.TrimSpace(appID)
	if appID == "" {
		return AppScope{}, fmt.Errorf("%w: app_id is required", ErrInvalidInput)
	}
	if strings.TrimSpace(userID) == "" {
		return AppScope{}, ErrUnauthorized
	}
	if s.authz == nil || s.appLookup == nil {
		return AppScope{}, ErrForbidden
	}

	scope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return AppScope{}, err
	}

	appScope, err := s.appLookup.GetAppScope(ctx, appID)
	if err != nil {
		return AppScope{}, err
	}
	if strings.TrimSpace(appScope.AppID) == "" {
		appScope.AppID = appID
	}

	if !scope.Allows(appScope.ZoneID, appScope.SubzoneID) {
		return AppScope{}, ErrNotFound
	}
	ok, err := s.authz.CanAccess(ctx, userID, perm, appScope.ZoneID, appScope.SubzoneID)
	if err != nil {
		return AppScope{}, err
	}
	if !ok {
		return AppScope{}, ErrForbidden
	}
	return appScope.Clone(), nil
}

func (s *Service) loadJobsSnapshot(ctx context.Context, appID string) (JobsSnapshot, error) {
	load := func(ctx context.Context) (JobsSnapshot, bool, error) {
		jobs, err := s.store.ListJobs(ctx, appID)
		if errors.Is(err, ErrNotFound) {
			return JobsSnapshot{}, false, nil
		}
		if err != nil {
			return JobsSnapshot{}, false, err
		}
		cloned := make([]CronJob, len(jobs))
		for i, j := range jobs {
			cloned[i] = j.Clone()
		}
		return JobsSnapshot{
			AppID: appID,
			Jobs:  cloned,
		}, true, nil
	}

	if s.cache != nil {
		snap, found, err := s.cache.GetOrLoadJobs(ctx, CacheKeyApp(appID), appID, load)
		if err != nil {
			return JobsSnapshot{}, err
		}
		if !found {
			return JobsSnapshot{AppID: appID, Jobs: []CronJob{}}, nil
		}
		return snap.Clone(), nil
	}

	snap, _, err := load(ctx)
	if err != nil {
		return JobsSnapshot{}, err
	}
	return snap.Clone(), nil
}

func buildApplyCronUnitRequest(scope AppScope, job CronJob) *agentv1.ApplyCronUnitRequest {
	shortID := scope.EffectiveShortID()
	workingDir := strings.TrimSpace(scope.WorkingDir)
	if workingDir == "" {
		workingDir = "/var/lib/hosting-panel/apps/" + scope.AppID + "/current"
	}
	username := strings.TrimSpace(scope.Username)
	if username == "" {
		username = "app_" + shortID
	}
	groupName := strings.TrimSpace(scope.GroupName)
	if groupName == "" {
		groupName = username
	}
	memMaxMB := scope.MemoryMaxMB
	if memMaxMB <= 0 {
		memMaxMB = DefaultMemoryMaxMB
	}

	argvCopy := make([]string, len(job.CommandArgv))
	copy(argvCopy, job.CommandArgv)

	return &agentv1.ApplyCronUnitRequest{
		AppId:           scope.AppID,
		ShortId:         shortID,
		JobId:           job.ID,
		Name:            job.Name,
		Schedule:        job.Schedule,
		CommandArgv:     argvCopy,
		WorkingDir:      workingDir,
		Username:        username,
		GroupName:       groupName,
		EnvironmentFile: strings.TrimSpace(scope.EnvironmentFile),
		TimeoutSeconds:  int32(job.TimeoutSeconds),
		MemoryMaxMb:     memMaxMB,
		Enabled:         job.Enabled,
	}
}

// ListJobs returns scheduled cron jobs for appID using the two-tier cached
// cron:app:v1:{appId} snapshot (0 repeat DB queries on cache hit).
func (s *Service) ListJobs(ctx context.Context, userID, appID string) ([]CronJob, error) {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsRead)
	if err != nil {
		return nil, err
	}
	snap, err := s.loadJobsSnapshot(ctx, appScope.AppID)
	if err != nil {
		return nil, err
	}
	if snap.Jobs == nil {
		return []CronJob{}, nil
	}
	return snap.Jobs, nil
}

// CreateJob validates schedule and strict argv-only command_argv, applies the hardened
// systemd.timer unit on node-agent, persists the job transactionally, and evicts
// cron:app:v1:{appId} strictly post-commit.
func (s *Service) CreateJob(ctx context.Context, userID, appID string, req CreateJobRequest) (CronJob, error) {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return CronJob{}, err
	}

	name, err := ValidateJobName(req.Name)
	if err != nil {
		return CronJob{}, err
	}
	schedule, err := ValidateSchedule(req.Schedule)
	if err != nil {
		return CronJob{}, err
	}
	argv, err := ValidateCommandArgv(req.CommandArgv)
	if err != nil {
		return CronJob{}, err
	}
	timeoutSec, err := ValidateTimeoutSeconds(req.TimeoutSeconds)
	if err != nil {
		return CronJob{}, err
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	now := s.now().UTC()
	job := CronJob{
		ID:             newID("cron"),
		AppID:          appScope.AppID,
		Name:           name,
		Schedule:       schedule,
		CommandArgv:    argv,
		Enabled:        enabled,
		TimeoutSeconds: timeoutSec,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	if s.agent != nil {
		if _, err := s.agent.ApplyCronUnit(ctx, appScope.NodeID, buildApplyCronUnitRequest(appScope, job)); err != nil {
			return CronJob{}, fmt.Errorf("%w: apply cron unit: %v", ErrUnavailable, err)
		}
	}

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.CreateJob(ctx, job); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyApp(appScope.AppID)}, []string{CacheTagApp(appScope.AppID)})
		return nil
	})
	if err != nil {
		if s.agent != nil {
			// Best-effort cleanup of orphaned systemd unit when DB transaction fails.
			cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_, _ = s.agent.RemoveCronUnit(cleanCtx, appScope.NodeID, &agentv1.RemoveCronUnitRequest{
				AppId: appScope.AppID,
				JobId: job.ID,
			})
		}
		return CronJob{}, err
	}
	return job.Clone(), nil
}

// UpdateJob applies partial validated updates to an existing cron job, syncs the
// systemd.timer unit on node-agent, persists transactionally, and evicts cron:app:v1:{appId}
// strictly post-commit.
func (s *Service) UpdateJob(ctx context.Context, userID, appID, jobID string, req UpdateJobRequest) (CronJob, error) {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return CronJob{}, err
	}
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return CronJob{}, fmt.Errorf("%w: job_id is required", ErrInvalidInput)
	}

	existing, err := s.store.GetJob(ctx, appScope.AppID, jobID)
	if err != nil {
		return CronJob{}, err
	}

	updated := existing.Clone()
	if req.Name != nil {
		name, verr := ValidateJobName(*req.Name)
		if verr != nil {
			return CronJob{}, verr
		}
		updated.Name = name
	}
	if req.Schedule != nil {
		schedule, verr := ValidateSchedule(*req.Schedule)
		if verr != nil {
			return CronJob{}, verr
		}
		updated.Schedule = schedule
	}
	if req.CommandArgv != nil {
		argv, verr := ValidateCommandArgv(req.CommandArgv)
		if verr != nil {
			return CronJob{}, verr
		}
		updated.CommandArgv = argv
	}
	if req.Enabled != nil {
		updated.Enabled = *req.Enabled
	}
	if req.TimeoutSeconds != nil {
		if *req.TimeoutSeconds < 1 || *req.TimeoutSeconds > MaxTimeoutSeconds {
			return CronJob{}, fmt.Errorf("%w: timeout_seconds must be between 1 and %d", ErrInvalidInput, MaxTimeoutSeconds)
		}
		updated.TimeoutSeconds = *req.TimeoutSeconds
	}
	updated.UpdatedAt = s.now().UTC()

	if s.agent != nil {
		if _, err := s.agent.ApplyCronUnit(ctx, appScope.NodeID, buildApplyCronUnitRequest(appScope, updated)); err != nil {
			return CronJob{}, fmt.Errorf("%w: apply cron unit: %v", ErrUnavailable, err)
		}
	}

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.UpdateJob(ctx, updated); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyApp(appScope.AppID)}, []string{CacheTagApp(appScope.AppID)})
		return nil
	})
	if err != nil {
		if s.agent != nil {
			cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_, _ = s.agent.ApplyCronUnit(cleanCtx, appScope.NodeID, buildApplyCronUnitRequest(appScope, existing))
		}
		return CronJob{}, err
	}
	return updated.Clone(), nil
}

// DeleteJob removes the systemd.timer unit on node-agent, deletes the job transactionally,
// and evicts cron:app:v1:{appId} strictly post-commit.
func (s *Service) DeleteJob(ctx context.Context, userID, appID, jobID string) error {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return err
	}
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return fmt.Errorf("%w: job_id is required", ErrInvalidInput)
	}

	// Verify ownership/existence before contacting node-agent.
	if _, err := s.store.GetJob(ctx, appScope.AppID, jobID); err != nil {
		return err
	}

	if s.agent != nil {
		if _, err := s.agent.RemoveCronUnit(ctx, appScope.NodeID, &agentv1.RemoveCronUnitRequest{
			AppId: appScope.AppID,
			JobId: jobID,
		}); err != nil {
			return fmt.Errorf("%w: remove cron unit: %v", ErrUnavailable, err)
		}
	}

	return s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.DeleteJob(ctx, appScope.AppID, jobID); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyApp(appScope.AppID)}, []string{CacheTagApp(appScope.AppID)})
		return nil
	})
}

// RunJobNow triggers an immediate execution via node-agent RunCronNow (STRICT no-store),
// persists the run record and job summary transactionally, and evicts cron:app:v1:{appId}
// strictly post-commit.
func (s *Service) RunJobNow(ctx context.Context, userID, appID, jobID string) (CronRun, error) {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return CronRun{}, err
	}
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return CronRun{}, fmt.Errorf("%w: job_id is required", ErrInvalidInput)
	}
	if s.agent == nil {
		return CronRun{}, fmt.Errorf("%w: node agent not configured", ErrUnavailable)
	}

	job, err := s.store.GetJob(ctx, appScope.AppID, jobID)
	if err != nil {
		return CronRun{}, err
	}

	startedAt := s.now().UTC()
	resp, err := s.agent.RunCronNow(ctx, appScope.NodeID, &agentv1.RunCronNowRequest{
		AppId:          appScope.AppID,
		JobId:          job.ID,
		TimeoutSeconds: int32(job.TimeoutSeconds),
	})
	if err != nil {
		return CronRun{}, fmt.Errorf("%w: run cron now: %v", ErrUnavailable, err)
	}
	finishedAt := s.now().UTC()

	if ms := resp.GetStartedAtUnixMs(); ms > 0 {
		startedAt = time.UnixMilli(ms).UTC()
	}
	if ms := resp.GetFinishedAtUnixMs(); ms > 0 {
		finishedAt = time.UnixMilli(ms).UTC()
	}

	output := truncateMaxBytes(resp.GetOutput(), MaxRunOutputBytes)
	outputTail := tailBytes(output, MaxOutputTailLen)
	exitCode := int(resp.GetExitCode())

	run := CronRun{
		ID:          newID("crun"),
		JobID:       job.ID,
		AppID:       appScope.AppID,
		StartedAt:   startedAt,
		FinishedAt:  &finishedAt,
		ExitCode:    &exitCode,
		Output:      output,
		TriggeredBy: "manual",
	}

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.RecordRun(ctx, run, outputTail); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyApp(appScope.AppID)}, []string{CacheTagApp(appScope.AppID)})
		return nil
	})
	if err != nil {
		return CronRun{}, err
	}
	return run.Clone(), nil
}

// ListRuns returns live execution history and stdout/stderr output for a cron job
// directly from storage (STRICT no-store, NEVER cached).
func (s *Service) ListRuns(ctx context.Context, userID, appID, jobID string, limit int) ([]CronRun, error) {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsRead)
	if err != nil {
		return nil, err
	}
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return nil, fmt.Errorf("%w: job_id is required", ErrInvalidInput)
	}
	if limit <= 0 {
		limit = DefaultRunsLimit
	}
	if limit > MaxRunsLimit {
		limit = MaxRunsLimit
	}

	// Verify job exists and belongs to appID fail-closed.
	if _, err := s.store.GetJob(ctx, appScope.AppID, jobID); err != nil {
		return nil, err
	}

	runs, err := s.store.ListRuns(ctx, appScope.AppID, jobID, limit)
	if err != nil {
		return nil, err
	}
	if runs == nil {
		return []CronRun{}, nil
	}
	return runs, nil
}

func truncateMaxBytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes]
}

func tailBytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[len(s)-maxBytes:]
}
