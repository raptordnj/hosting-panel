package observability

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

// Dependencies wires all narrow consumer interfaces required by observability.Service.
type Dependencies struct {
	Store              Store
	Authorizer         Authorizer
	AppLookup          AppScopeLookup
	ActiveReleases     ActiveReleaseLookup
	Agent              NodeAgentPort
	Workflows          WorkflowReader
	MetricsCache       MetricsSummaryCache
	WizardCache        WizardSchemaCache
	TxRunner           TxRunner
	Encryptor          *crypto.Encryptor
	Now                func() time.Time
	DeployPollInterval time.Duration
}

// Service implements live process controls, unified SSE log & deployment streaming,
// two-tier cached analytical metrics vs live metrics, scoped alerts & alert rules,
// and the L1-only 10-step creation wizard schema catalog.
type Service struct {
	store              Store
	authz              Authorizer
	appLookup          AppScopeLookup
	activeReleases     ActiveReleaseLookup
	agent              NodeAgentPort
	workflows          WorkflowReader
	metricsCache       MetricsSummaryCache
	wizardCache        WizardSchemaCache
	txRunner           TxRunner
	encryptor          *crypto.Encryptor
	now                func() time.Time
	deployPollInterval time.Duration
}

// NewService constructs an observability Service.
func NewService(deps Dependencies) *Service {
	txRunner := deps.TxRunner
	if txRunner == nil {
		txRunner = directTxRunner{evictor: deps.MetricsCache}
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	pollInterval := deps.DeployPollInterval
	if pollInterval <= 0 {
		pollInterval = DefaultDeployPollInterval
	}
	return &Service{
		store:              deps.Store,
		authz:              deps.Authorizer,
		appLookup:          deps.AppLookup,
		activeReleases:     deps.ActiveReleases,
		agent:              deps.Agent,
		workflows:          deps.Workflows,
		metricsCache:       deps.MetricsCache,
		wizardCache:        deps.WizardCache,
		txRunner:           txRunner,
		encryptor:          deps.Encryptor,
		now:                nowFn,
		deployPollInterval: pollInterval,
	}
}

type directTxRunner struct {
	evictor MetricsSummaryCache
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

func newID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func trimOptionalString(p *string) *string {
	if p == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*p)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func sameOptionalString(a, b *string) bool {
	var sa, sb string
	if a != nil {
		sa = *a
	}
	if b != nil {
		sb = *b
	}
	return sa == sb
}

// resolveAuthorizedApp resolves an application's scope and enforces fail-closed 4-scope RBAC:
//   - Out-of-scope or missing app -> ErrNotFound (404), never leaking resource existence.
//   - In-scope caller lacking perm -> ErrForbidden (403).
func (s *Service) resolveAuthorizedApp(ctx context.Context, userID, appID, perm string) (AppScope, error) {
	if strings.TrimSpace(appID) == "" {
		return AppScope{}, fmt.Errorf("%w: app_id is required", ErrInvalidInput)
	}
	if strings.TrimSpace(userID) == "" {
		return AppScope{}, ErrUnauthorized
	}
	if s.authz == nil || s.appLookup == nil {
		return AppScope{}, ErrForbidden
	}

	appScope, err := s.appLookup.GetAppScope(ctx, appID)
	if err != nil {
		return AppScope{}, err
	}
	if strings.TrimSpace(appScope.AppID) == "" {
		appScope.AppID = strings.TrimSpace(appID)
	}

	callerScope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return AppScope{}, err
	}
	if !callerScope.Allows(appScope.ZoneID, appScope.SubzoneID) {
		return AppScope{}, ErrNotFound
	}

	allowed, err := s.authz.CanAccess(ctx, userID, perm, appScope.ZoneID, appScope.SubzoneID)
	if err != nil {
		return AppScope{}, err
	}
	if !allowed {
		return AppScope{}, ErrForbidden
	}
	return appScope.Clone(), nil
}

// --- 1. Live Process Controls & Status (NEVER cached; strict no-store) ---

func mapProtoProcessStatus(st agentv1.ProcessStatus) string {
	switch st {
	case agentv1.ProcessStatus_PROCESS_STATUS_ACTIVE:
		return "ACTIVE"
	case agentv1.ProcessStatus_PROCESS_STATUS_INACTIVE:
		return "INACTIVE"
	case agentv1.ProcessStatus_PROCESS_STATUS_ACTIVATING:
		return "ACTIVATING"
	case agentv1.ProcessStatus_PROCESS_STATUS_DEACTIVATING:
		return "DEACTIVATING"
	case agentv1.ProcessStatus_PROCESS_STATUS_FAILED:
		return "FAILED"
	case agentv1.ProcessStatus_PROCESS_STATUS_CRASH_LOOP_BACKOFF:
		return "CRASH_LOOP_BACKOFF"
	default:
		return "UNKNOWN"
	}
}

func (s *Service) resolveUnitName(ctx context.Context, app AppScope) string {
	if s.activeReleases != nil {
		if relID, ok, err := s.activeReleases.GetActiveReleaseID(ctx, app.AppID); err == nil && ok {
			rel := strings.TrimSpace(relID)
			if rel != "" && !strings.Contains(rel, "..") && !strings.ContainsAny(rel, `/\`) && !hasControlChars(rel) {
				return fmt.Sprintf("app-%s-%s.service", app.AppID, rel)
			}
		}
	}
	return app.EffectiveUnitName()
}

func processStatusFromProto(app AppScope, unitName, action string, resp *agentv1.ManageProcessResponse) ProcessStatus {
	if strings.TrimSpace(unitName) == "" {
		unitName = app.EffectiveUnitName()
	}
	out := ProcessStatus{
		AppID:    app.AppID,
		NodeID:   app.NodeID,
		UnitName: unitName,
		Action:   action,
		Status:   "UNKNOWN",
	}
	if resp == nil {
		return out
	}
	if resp.GetUnitName() != "" {
		out.UnitName = resp.GetUnitName()
	}
	out.Status = mapProtoProcessStatus(resp.GetStatus())
	out.ActiveState = resp.GetActiveState()
	out.SubState = resp.GetSubState()
	out.MainPID = resp.GetMainPid()
	out.RestartCount = resp.GetRestartCount()
	out.UptimeSeconds = resp.GetUptimeSeconds()
	out.LastExitCode = resp.GetLastExitCode()
	if ms := resp.GetLastRestartUnixMs(); ms > 0 {
		t := time.UnixMilli(ms).UTC()
		out.LastRestartAt = &t
	}
	return out
}

// GetProcessStatus calls NodeAgentPort.ManageProcess(STATUS) directly without caching.
// Requires apps:read on the app's scope (returns 404 fail-closed cross-scope).
func (s *Service) GetProcessStatus(ctx context.Context, userID, appID string) (ProcessStatus, error) {
	app, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsRead)
	if err != nil {
		return ProcessStatus{}, err
	}
	if s.agent == nil || strings.TrimSpace(app.NodeID) == "" {
		return ProcessStatus{}, fmt.Errorf("%w: node agent unavailable for app %q", ErrUnavailable, app.AppID)
	}

	unitName := s.resolveUnitName(ctx, app)
	resp, err := s.agent.ManageProcess(ctx, app.NodeID, &agentv1.ManageProcessRequest{
		AppId:    app.AppID,
		UnitName: unitName,
		Action:   agentv1.ProcessAction_PROCESS_ACTION_STATUS,
	})
	if err != nil {
		return ProcessStatus{}, err
	}
	return processStatusFromProto(app, unitName, "", resp), nil
}

// ControlProcess invokes an allowlisted process lifecycle action on the target node agent.
// Allowlist: start, stop, restart, reload, enable, disable, drain.
// Requires apps:lifecycle on the app's scope (404 cross-scope, 403 viewer).
func (s *Service) ControlProcess(ctx context.Context, userID, appID string, action ProcessAction) (ProcessStatus, error) {
	protoAction, ok := action.ToProtoAction()
	if !ok {
		return ProcessStatus{}, fmt.Errorf("%w: unsupported process action %q", ErrInvalidInput, action)
	}
	app, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsLifecycle)
	if err != nil {
		return ProcessStatus{}, err
	}
	if s.agent == nil || strings.TrimSpace(app.NodeID) == "" {
		return ProcessStatus{}, fmt.Errorf("%w: node agent unavailable for app %q", ErrUnavailable, app.AppID)
	}

	unitName := s.resolveUnitName(ctx, app)
	resp, err := s.agent.ManageProcess(ctx, app.NodeID, &agentv1.ManageProcessRequest{
		AppId:    app.AppID,
		UnitName: unitName,
		Action:   protoAction,
	})
	if err != nil {
		return ProcessStatus{}, err
	}
	return processStatusFromProto(app, unitName, string(action), resp), nil
}

// --- 2. Unified Live Log & Deployment SSE Streaming (strict no-store) ---

// PreparedLogStream holds an authorized and validated live log stream ready to emit chunks.
type PreparedLogStream struct {
	svc    *Service
	nodeID string
	req    *agentv1.StreamLogsRequest
}

// Stream relays live log chunks from the node agent until EOF, context cancellation, or callback error.
func (p *PreparedLogStream) Stream(ctx context.Context, onChunk func(LogEvent) error) error {
	if onChunk == nil {
		return fmt.Errorf("%w: log chunk callback is required", ErrInvalidInput)
	}
	return p.svc.agent.StreamLogs(ctx, p.nodeID, p.req, func(chunk *agentv1.LogChunk) error {
		if chunk == nil {
			return nil
		}
		tsMS := chunk.GetTimestampUnixMs()
		var ts time.Time
		if tsMS > 0 {
			ts = time.UnixMilli(tsMS).UTC()
		} else {
			ts = p.svc.now()
			tsMS = ts.UnixMilli()
		}
		src := LogSourceFromProto(chunk.GetSource())
		if src == "" {
			src = LogSourceFromProto(p.req.GetSource())
		}
		return onChunk(LogEvent{
			TimestampUnixMS: tsMS,
			Timestamp:       ts,
			Source:          src,
			Stream:          chunk.GetStream(),
			Line:            chunk.GetLine(),
			UnitName:        chunk.GetUnitName(),
		})
	})
}

// OpenLogStream validates request parameters and authorizes logs:read before SSE headers are written.
func (s *Service) OpenLogStream(ctx context.Context, userID, appID string, req LogStreamRequest) (*PreparedLogStream, error) {
	source := req.Source
	if source == "" {
		source = LogSourceJournald
	}
	protoSource, ok := source.ToProtoSource()
	if !ok {
		return nil, fmt.Errorf("%w: unsupported log source %q", ErrInvalidInput, req.Source)
	}
	if req.TailLines < 0 || req.TailLines > MaxLogTailLines {
		return nil, fmt.Errorf("%w: tail must be between 0 and %d", ErrInvalidInput, MaxLogTailLines)
	}
	if req.SinceUnixMS < 0 {
		return nil, fmt.Errorf("%w: since_unix_ms must be non-negative", ErrInvalidInput)
	}

	app, err := s.resolveAuthorizedApp(ctx, userID, appID, PermLogsRead)
	if err != nil {
		return nil, err
	}
	if s.agent == nil || strings.TrimSpace(app.NodeID) == "" {
		return nil, fmt.Errorf("%w: node agent unavailable for app %q", ErrUnavailable, app.AppID)
	}

	return &PreparedLogStream{
		svc:    s,
		nodeID: app.NodeID,
		req: &agentv1.StreamLogsRequest{
			AppId:       app.AppID,
			UnitName:    s.resolveUnitName(ctx, app),
			Source:      protoSource,
			TailLines:   req.TailLines,
			Follow:      req.Follow,
			SinceUnixMs: req.SinceUnixMS,
		},
	}, nil
}

// StreamLogs authorizes and streams live application logs in a single call.
func (s *Service) StreamLogs(ctx context.Context, userID, appID string, req LogStreamRequest, onChunk func(LogEvent) error) error {
	prepared, err := s.OpenLogStream(ctx, userID, appID, req)
	if err != nil {
		return err
	}
	return prepared.Stream(ctx, onChunk)
}

// PreparedDeploymentStream holds an authorized workflow progress stream ready to emit SSE frames.
type PreparedDeploymentStream struct {
	svc        *Service
	workflowID string
	initial    WorkflowProgress
}

// Stream emits the initial WorkflowProgress snapshot and polls for stage/step updates until
// the workflow reaches a terminal state or ctx is canceled.
func (p *PreparedDeploymentStream) Stream(ctx context.Context, onProgress func(WorkflowProgress) error) error {
	if onProgress == nil {
		return fmt.Errorf("%w: progress callback is required", ErrInvalidInput)
	}

	lastFP := p.initial.fingerprint()
	if err := onProgress(p.initial.Clone()); err != nil {
		return err
	}
	if p.initial.IsTerminal() {
		return nil
	}

	ticker := time.NewTicker(p.svc.deployPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			next, err := p.svc.workflows.GetWorkflowProgress(ctx, p.workflowID)
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return nil
				}
				return err
			}
			fp := next.fingerprint()
			if fp != lastFP || next.IsTerminal() {
				lastFP = fp
				if err := onProgress(next.Clone()); err != nil {
					return err
				}
			}
			if next.IsTerminal() {
				return nil
			}
		}
	}
}

// OpenDeploymentStream verifies workflow existence and enforces apps:read on the workflow's
// app scope (returning 404 fail-closed cross-scope) before SSE headers are written.
func (s *Service) OpenDeploymentStream(ctx context.Context, userID, workflowID string) (*PreparedDeploymentStream, error) {
	if strings.TrimSpace(workflowID) == "" {
		return nil, fmt.Errorf("%w: workflow_id is required", ErrInvalidInput)
	}
	if strings.TrimSpace(userID) == "" {
		return nil, ErrUnauthorized
	}
	if s.authz == nil {
		return nil, ErrForbidden
	}
	if s.workflows == nil {
		return nil, fmt.Errorf("%w: workflow reader unavailable", ErrUnavailable)
	}

	prog, err := s.workflows.GetWorkflowProgress(ctx, workflowID)
	if err != nil {
		return nil, err
	}

	callerScope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return nil, err
	}

	var (
		zoneID    string
		subzoneID *string
	)
	if strings.TrimSpace(prog.AppID) != "" {
		if s.appLookup != nil {
			appScope, err := s.appLookup.GetAppScope(ctx, prog.AppID)
			if err != nil {
				return nil, err
			}
			zoneID = appScope.ZoneID
			subzoneID = appScope.SubzoneID
		} else {
			zoneID = prog.ZoneID
			subzoneID = prog.SubzoneID
		}
		if !callerScope.Allows(zoneID, subzoneID) {
			return nil, ErrNotFound
		}
		allowed, err := s.authz.CanAccess(ctx, userID, PermAppsRead, zoneID, subzoneID)
		if err != nil {
			return nil, err
		}
		if !allowed {
			return nil, ErrForbidden
		}
	} else {
		// Cluster/node-level workflow with no app_id: hidden (404) from non-global callers.
		if !callerScope.All {
			return nil, ErrNotFound
		}
		allowed, err := s.authz.CanAccess(ctx, userID, PermAppsRead, "", nil)
		if err != nil {
			return nil, err
		}
		if !allowed {
			return nil, ErrForbidden
		}
	}

	return &PreparedDeploymentStream{
		svc:        s,
		workflowID: workflowID,
		initial:    prog.Clone(),
	}, nil
}

// StreamDeployment authorizes and streams workflow stage/step progress in a single call.
func (s *Service) StreamDeployment(ctx context.Context, userID, workflowID string, onProgress func(WorkflowProgress) error) error {
	prepared, err := s.OpenDeploymentStream(ctx, userID, workflowID)
	if err != nil {
		return err
	}
	return prepared.Stream(ctx, onProgress)
}

// --- 3. Analytical Metrics Summaries (Two-Tier Cached) vs Live Metrics (No-Store) ---

// GetMetricsSummary returns analytical rollup metrics for appID over window (15m|1h|24h).
// Authorized fail-closed BEFORE cache lookup; cached under telemetry:summary:v1:app:{appId}:{window}
// with L1=30s, L2=5m, Miss=30s and separate analytics tag telemetry:analytics:app:{appId}.
func (s *Service) GetMetricsSummary(ctx context.Context, userID, appID string, window MetricsWindow) (MetricsSummary, error) {
	if window == "" {
		window = Window15m
	}
	if !window.Valid() {
		return MetricsSummary{}, fmt.Errorf("%w: unsupported metrics window %q (allowed: 15m, 1h, 24h)", ErrInvalidInput, window)
	}
	app, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsRead)
	if err != nil {
		return MetricsSummary{}, err
	}

	loader := func(ctx context.Context) (MetricsSummary, bool, error) {
		now := s.now()
		since := now.Add(-window.Duration())

		var (
			summary MetricsSummary
			found   bool
		)
		if s.store != nil {
			loaded, ok, err := s.store.ComputeMetricsSummary(ctx, app.AppID, window, since)
			if err != nil {
				return MetricsSummary{}, false, err
			}
			if ok {
				summary = loaded
				found = true
			}
		}

		// Best-effort cgroup/disk enrichment on cache miss (0 agent calls on steady-state hit).
		if s.agent != nil && strings.TrimSpace(app.NodeID) != "" {
			if live, liveErr := s.agent.GetMetrics(ctx, app.NodeID, &agentv1.GetMetricsRequest{
				AppId:    app.AppID,
				UnitName: s.resolveUnitName(ctx, app),
			}); liveErr == nil && live != nil {
				found = true
				summary.AppID = app.AppID
				summary.Window = window
				summary.MemoryCurrentBytes = live.GetMemoryCurrentBytes()
				summary.MemoryMaxBytes = live.GetMemoryMaxBytes()
				if live.GetMemoryMaxBytes() > 0 {
					summary.MemoryPercent = float64(live.GetMemoryCurrentBytes()) * 100.0 / float64(live.GetMemoryMaxBytes())
				}
				if live.GetOomKillCount() > summary.OOMKillCount {
					summary.OOMKillCount = live.GetOomKillCount()
				}
				summary.DiskUsageBytes = live.GetDiskUsageBytes()
				if winUsec := window.Duration().Microseconds(); winUsec > 0 && live.GetCpuUsageUsec() > 0 {
					summary.CPUPercent = float64(live.GetCpuUsageUsec()) * 100.0 / float64(winUsec)
				}
			}
		}

		if !found {
			return MetricsSummary{}, false, nil
		}
		summary.AppID = app.AppID
		summary.Window = window
		if summary.GeneratedAt.IsZero() {
			summary.GeneratedAt = now
		}
		return summary, true, nil
	}

	if s.metricsCache == nil {
		summary, found, err := loader(ctx)
		if err != nil {
			return MetricsSummary{}, err
		}
		if !found {
			return MetricsSummary{AppID: app.AppID, Window: window, GeneratedAt: s.now()}, nil
		}
		return summary, nil
	}

	key := CacheKeyMetricsSummary(app.AppID, window)
	summary, found, err := s.metricsCache.GetOrLoadSummary(ctx, key, app.AppID, loader)
	if err != nil {
		return MetricsSummary{}, err
	}
	if !found {
		return MetricsSummary{AppID: app.AppID, Window: window, GeneratedAt: s.now()}, nil
	}
	return summary, nil
}

// GetLiveMetrics calls NodeAgentPort.GetMetrics directly without ever touching L1/L2 caches.
func (s *Service) GetLiveMetrics(ctx context.Context, userID, appID string) (LiveMetrics, error) {
	app, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsRead)
	if err != nil {
		return LiveMetrics{}, err
	}
	if s.agent == nil || strings.TrimSpace(app.NodeID) == "" {
		return LiveMetrics{}, fmt.Errorf("%w: node agent unavailable for app %q", ErrUnavailable, app.AppID)
	}

	unitName := s.resolveUnitName(ctx, app)
	resp, err := s.agent.GetMetrics(ctx, app.NodeID, &agentv1.GetMetricsRequest{
		AppId:    app.AppID,
		UnitName: unitName,
	})
	if err != nil {
		return LiveMetrics{}, err
	}

	collectedAt := s.now()
	if ms := resp.GetCollectedAtUnixMs(); ms > 0 {
		collectedAt = time.UnixMilli(ms).UTC()
	}
	var memPct float64
	if resp.GetMemoryMaxBytes() > 0 {
		memPct = float64(resp.GetMemoryCurrentBytes()) * 100.0 / float64(resp.GetMemoryMaxBytes())
	}

	return LiveMetrics{
		AppID:              app.AppID,
		NodeID:             app.NodeID,
		UnitName:           unitName,
		CPUUsageUsec:       resp.GetCpuUsageUsec(),
		CPUUserUsec:        resp.GetCpuUserUsec(),
		CPUSystemUsec:      resp.GetCpuSystemUsec(),
		MemoryCurrentBytes: resp.GetMemoryCurrentBytes(),
		MemoryMaxBytes:     resp.GetMemoryMaxBytes(),
		MemoryPercent:      memPct,
		OOMKillCount:       resp.GetOomKillCount(),
		PIDsCurrent:        resp.GetPidsCurrent(),
		DiskUsageBytes:     resp.GetDiskUsageBytes(),
		ActiveState:        resp.GetActiveState(),
		SubState:           resp.GetSubState(),
		RestartCount:       resp.GetRestartCount(),
		CollectedAt:        collectedAt,
	}, nil
}

// RecordProbeResult persists a probe result into telemetry_probe_results inside a DB transaction
// and evicts ONLY the app's separate analytical cache tag (telemetry:analytics:app:{appId}) post-commit.
func (s *Service) RecordProbeResult(ctx context.Context, rec ProbeResultRecord) error {
	if s.store == nil {
		return fmt.Errorf("%w: store not configured", ErrUnavailable)
	}
	if strings.TrimSpace(rec.AppID) == "" || strings.TrimSpace(rec.NodeID) == "" {
		return fmt.Errorf("%w: app_id and node_id are required", ErrInvalidInput)
	}
	if !rec.ProbeType.Valid() {
		return fmt.Errorf("%w: invalid probe_type %q", ErrInvalidInput, rec.ProbeType)
	}
	if rec.LatencyMS < 0 {
		return fmt.Errorf("%w: latency_ms must be non-negative", ErrInvalidInput)
	}
	if strings.TrimSpace(rec.ID) == "" {
		rec.ID = newID("prb")
	}
	if rec.CheckedAt.IsZero() {
		rec.CheckedAt = s.now()
	}

	return s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.RecordProbeResult(ctx, rec); err != nil {
			return err
		}
		if tx != nil {
			tx.DeferEvict(nil, []string{CacheTagAnalyticsApp(rec.AppID)})
		}
		return nil
	})
}

// --- 4. Active Alerts & Alert Rules (4-Scope Fail-Closed) ---

func (s *Service) filterScopeByPerm(ctx context.Context, userID, perm string, scope ScopeFilter) (ScopeFilter, bool, error) {
	if scope.IsEmpty() {
		return ScopeFilter{}, false, nil
	}
	if scope.All {
		ok, err := s.authz.CanAccess(ctx, userID, perm, "", nil)
		if err != nil {
			return ScopeFilter{}, false, err
		}
		if !ok {
			return ScopeFilter{}, true, nil
		}
		return ScopeFilter{All: true}, false, nil
	}

	var filtered ScopeFilter
	for _, z := range scope.ZoneCascadeIDs {
		ok, err := s.authz.CanAccess(ctx, userID, perm, z, nil)
		if err != nil {
			return ScopeFilter{}, false, err
		}
		if ok {
			filtered.ZoneCascadeIDs = append(filtered.ZoneCascadeIDs, z)
		}
	}
	for _, z := range scope.ZoneOnlyIDs {
		ok, err := s.authz.CanAccess(ctx, userID, perm, z, nil)
		if err != nil {
			return ScopeFilter{}, false, err
		}
		if ok {
			filtered.ZoneOnlyIDs = append(filtered.ZoneOnlyIDs, z)
		}
	}
	for _, ref := range scope.SubzoneOnly {
		sid := ref.SubzoneID
		ok, err := s.authz.CanAccess(ctx, userID, perm, ref.ZoneID, &sid)
		if err != nil {
			return ScopeFilter{}, false, err
		}
		if ok {
			filtered.SubzoneOnly = append(filtered.SubzoneOnly, ref)
		}
	}
	if filtered.IsEmpty() {
		return ScopeFilter{}, true, nil
	}
	return filtered, false, nil
}

// ListActiveAlerts returns live active alerts scoped strictly to the caller's authorized apps/zones.
// Never cached (strict Cache-Control: no-store).
func (s *Service) ListActiveAlerts(ctx context.Context, userID, appIDFilter string) ([]Alert, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, ErrUnauthorized
	}
	if s.authz == nil || s.store == nil {
		return nil, ErrForbidden
	}

	appIDFilter = strings.TrimSpace(appIDFilter)
	if appIDFilter != "" {
		app, err := s.resolveAuthorizedApp(ctx, userID, appIDFilter, PermAppsRead)
		if err != nil {
			return nil, err
		}
		return s.store.ListActiveAlerts(ctx, ActiveAlertFilter{AppID: app.AppID})
	}

	rawScope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return nil, err
	}
	if rawScope.IsEmpty() {
		return []Alert{}, nil
	}

	scope, denied, err := s.filterScopeByPerm(ctx, userID, PermAppsRead, rawScope)
	if err != nil {
		return nil, err
	}
	if denied {
		return nil, ErrForbidden
	}
	if scope.All {
		return s.store.ListActiveAlerts(ctx, ActiveAlertFilter{All: true})
	}

	var appIDs []string
	if s.appLookup != nil {
		appIDs, err = s.appLookup.ListAppIDsByScope(ctx, scope)
		if err != nil {
			return nil, err
		}
	}
	return s.store.ListActiveAlerts(ctx, ActiveAlertFilter{
		Scope:  scope,
		AppIDs: appIDs,
	})
}

// ListAlertRules returns alert rules from telemetry_alert_rules strictly within the caller's scope.
func (s *Service) ListAlertRules(ctx context.Context, userID, appIDFilter string) ([]AlertRule, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, ErrUnauthorized
	}
	if s.authz == nil || s.store == nil {
		return nil, ErrForbidden
	}

	appIDFilter = strings.TrimSpace(appIDFilter)
	if appIDFilter != "" {
		app, err := s.resolveAuthorizedApp(ctx, userID, appIDFilter, PermAppsRead)
		if err != nil {
			return nil, err
		}
		return s.store.ListAlertRules(ctx, AlertRuleFilter{AppID: app.AppID})
	}

	rawScope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return nil, err
	}
	if rawScope.IsEmpty() {
		return []AlertRule{}, nil
	}

	scope, denied, err := s.filterScopeByPerm(ctx, userID, PermAppsRead, rawScope)
	if err != nil {
		return nil, err
	}
	if denied {
		return nil, ErrForbidden
	}
	if scope.All {
		return s.store.ListAlertRules(ctx, AlertRuleFilter{All: true})
	}

	var appIDs []string
	if s.appLookup != nil {
		appIDs, err = s.appLookup.ListAppIDsByScope(ctx, scope)
		if err != nil {
			return nil, err
		}
	}
	return s.store.ListAlertRules(ctx, AlertRuleFilter{
		Scope:  scope,
		AppIDs: appIDs,
	})
}

// CreateAlertRule validates input & fail-closed 4-scope authorization, encrypts channel config
// via AES-256-GCM when provided, and persists into telemetry_alert_rules ONLY.
// Deliberately does NOT evict telemetry:analytics:app:{appId} (strict tag separation).
func (s *Service) CreateAlertRule(ctx context.Context, userID string, req CreateAlertRuleRequest) (AlertRule, error) {
	if strings.TrimSpace(userID) == "" {
		return AlertRule{}, ErrUnauthorized
	}
	if s.authz == nil || s.store == nil {
		return AlertRule{}, ErrForbidden
	}

	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 128 || hasControlChars(name) {
		return AlertRule{}, fmt.Errorf("%w: name must be 1-128 printable characters", ErrInvalidInput)
	}
	if !req.RuleType.Valid() {
		return AlertRule{}, fmt.Errorf("%w: unsupported rule_type %q", ErrInvalidInput, req.RuleType)
	}
	if !req.ChannelType.Valid() {
		return AlertRule{}, fmt.Errorf("%w: unsupported channel_type %q", ErrInvalidInput, req.ChannelType)
	}

	threshold := bytes.TrimSpace(req.Threshold)
	if len(threshold) == 0 || bytes.Equal(threshold, []byte("null")) {
		threshold = json.RawMessage(`{}`)
	} else {
		var obj map[string]any
		if err := json.Unmarshal(threshold, &obj); err != nil {
			return AlertRule{}, fmt.Errorf("%w: threshold must be a valid JSON object", ErrInvalidInput)
		}
	}

	zoneID := trimOptionalString(req.ZoneID)
	subzoneID := trimOptionalString(req.SubzoneID)
	appID := trimOptionalString(req.AppID)

	callerScope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return AlertRule{}, err
	}

	switch {
	case appID != nil:
		appScope, err := s.resolveAuthorizedApp(ctx, userID, *appID, PermAppsWrite)
		if err != nil {
			return AlertRule{}, err
		}
		if zoneID != nil && *zoneID != appScope.ZoneID {
			return AlertRule{}, fmt.Errorf("%w: zone_id does not match application's zone", ErrInvalidInput)
		}
		if subzoneID != nil && !sameOptionalString(subzoneID, appScope.SubzoneID) {
			return AlertRule{}, fmt.Errorf("%w: subzone_id does not match application's subzone", ErrInvalidInput)
		}
		z := appScope.ZoneID
		zoneID = &z
		subzoneID = cloneStringPtr(appScope.SubzoneID)
		a := appScope.AppID
		appID = &a

	case subzoneID != nil:
		if zoneID == nil {
			return AlertRule{}, fmt.Errorf("%w: zone_id is required when subzone_id is set", ErrInvalidInput)
		}
		if !callerScope.Allows(*zoneID, subzoneID) {
			return AlertRule{}, ErrNotFound
		}
		allowed, err := s.authz.CanAccess(ctx, userID, PermAppsWrite, *zoneID, subzoneID)
		if err != nil {
			return AlertRule{}, err
		}
		if !allowed {
			return AlertRule{}, ErrForbidden
		}

	case zoneID != nil:
		if !callerScope.Allows(*zoneID, nil) {
			return AlertRule{}, ErrNotFound
		}
		allowed, err := s.authz.CanAccess(ctx, userID, PermAppsWrite, *zoneID, nil)
		if err != nil {
			return AlertRule{}, err
		}
		if !allowed {
			return AlertRule{}, ErrForbidden
		}

	default:
		// Global rule: strictly global_admin only.
		if !callerScope.All {
			return AlertRule{}, ErrForbidden
		}
		allowed, err := s.authz.CanAccess(ctx, userID, PermAppsWrite, "", nil)
		if err != nil {
			return AlertRule{}, err
		}
		if !allowed {
			return AlertRule{}, ErrForbidden
		}
	}

	var channelCiphertext []byte
	rawCfg := bytes.TrimSpace(req.ChannelConfig)
	if len(rawCfg) > 0 && !bytes.Equal(rawCfg, []byte("null")) {
		if !json.Valid(rawCfg) {
			return AlertRule{}, fmt.Errorf("%w: channel_config must be valid JSON", ErrInvalidInput)
		}
		if s.encryptor == nil {
			return AlertRule{}, fmt.Errorf("%w: encryptor not configured for channel_config", ErrUnavailable)
		}
		ct, err := s.encryptor.Encrypt(rawCfg)
		if err != nil {
			return AlertRule{}, fmt.Errorf("observability: encrypt channel_config: %w", err)
		}
		channelCiphertext = ct
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	now := s.now()
	rule := AlertRule{
		ID:               newID("alr"),
		ZoneID:           zoneID,
		SubzoneID:        subzoneID,
		AppID:            appID,
		Name:             name,
		RuleType:         req.RuleType,
		Threshold:        append(json.RawMessage(nil), threshold...),
		ChannelType:      req.ChannelType,
		HasChannelConfig: len(channelCiphertext) > 0,
		Enabled:          enabled,
		CreatedAt:        now,
		UpdatedAt:        now,
	}

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, _ TxContext) error {
		return s.store.CreateAlertRule(ctx, AlertRuleRecord{
			Rule:                    rule,
			ChannelConfigCiphertext: channelCiphertext,
		})
	})
	if err != nil {
		return AlertRule{}, err
	}
	return rule.Clone(), nil
}

// DeleteAlertRule enforces fail-closed 4-scope IDOR isolation (404 cross-scope, 403 viewer)
// and deletes the rule from telemetry_alert_rules ONLY.
func (s *Service) DeleteAlertRule(ctx context.Context, userID, ruleID string) error {
	if strings.TrimSpace(userID) == "" {
		return ErrUnauthorized
	}
	if strings.TrimSpace(ruleID) == "" {
		return ErrNotFound
	}
	if s.authz == nil || s.store == nil {
		return ErrForbidden
	}

	rec, err := s.store.GetAlertRule(ctx, ruleID)
	if err != nil {
		return err
	}

	callerScope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return err
	}

	r := rec.Rule
	var (
		zoneID    string
		subzoneID *string
		isGlobal  bool
	)
	switch {
	case r.ZoneID != nil && *r.ZoneID != "":
		zoneID = *r.ZoneID
		subzoneID = r.SubzoneID
	case r.AppID != nil && *r.AppID != "":
		if s.appLookup == nil {
			return ErrNotFound
		}
		appScope, err := s.appLookup.GetAppScope(ctx, *r.AppID)
		if err != nil {
			return err
		}
		zoneID = appScope.ZoneID
		subzoneID = appScope.SubzoneID
	default:
		isGlobal = true
	}

	if isGlobal {
		if !callerScope.All {
			return ErrNotFound
		}
		allowed, err := s.authz.CanAccess(ctx, userID, PermAppsWrite, "", nil)
		if err != nil {
			return err
		}
		if !allowed {
			return ErrForbidden
		}
	} else {
		if !callerScope.Allows(zoneID, subzoneID) {
			return ErrNotFound
		}
		allowed, err := s.authz.CanAccess(ctx, userID, PermAppsWrite, zoneID, subzoneID)
		if err != nil {
			return err
		}
		if !allowed {
			return ErrForbidden
		}
	}

	return s.txRunner.RunInTx(ctx, func(ctx context.Context, _ TxContext) error {
		return s.store.DeleteAlertRule(ctx, ruleID)
	})
}

// --- 5. Schema-Driven 10-Step Wizard Catalog (L1-Only Cache) ---

// GetWizardSchemas returns the immutable 10-step Application Creation Wizard catalog
// covering all 7 runtimes (php, nodejs, python, go, dotnet, static, proxy).
// Cached strictly L1-only (DisableL2=true, L1=5m, Miss=30s) under observability:wizard:v1:schemas.
func (s *Service) GetWizardSchemas(ctx context.Context) (*WizardSchemaCatalogSnapshot, error) {
	loader := func(_ context.Context) (*WizardSchemaCatalogSnapshot, bool, error) {
		return BuildDefaultWizardSchemaCatalog(s.now()), true, nil
	}

	if s.wizardCache == nil {
		snap, _, err := loader(ctx)
		return snap, err
	}

	snap, found, err := s.wizardCache.GetOrLoadWizardSchemas(ctx, CacheKeyWizardSchemas, loader)
	if err != nil {
		return nil, err
	}
	if !found || snap == nil {
		return BuildDefaultWizardSchemaCatalog(s.now()), nil
	}
	return snap, nil
}
