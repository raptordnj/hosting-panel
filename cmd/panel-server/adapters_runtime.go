package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/modules/observability"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Compile-time checks verifying nodes, runtimes, and observability adapters.
var (
	_ nodes.Authorizer                  = (*nodesAuthorizerAdapter)(nil)
	_ runtimes.Authorizer               = (*runtimesAuthorizerAdapter)(nil)
	_ runtimes.RuntimeUsageCounter      = (*deferredRuntimeUsageCounter)(nil)
	_ runtimes.NodeClientFactory        = (*grpcRuntimeNodeClientFactory)(nil)
	_ runtimes.NodeClient               = (*grpcRuntimeNodeClient)(nil)
	_ observability.Authorizer          = (*obsAuthorizerAdapter)(nil)
	_ observability.AppScopeLookup      = (*obsAppScopeLookupAdapter)(nil)
	_ observability.ActiveReleaseLookup = (*obsActiveReleaseLookupAdapter)(nil)
	_ observability.NodeAgentPort       = (*obsNodeAgentAdapter)(nil)
	_ observability.WorkflowReader      = (*obsWorkflowReaderAdapter)(nil)
)

// nodeAgentDialerAdapter adapts nodes.Service + nodes.AgentDialer to the narrow AgentDialer
// port shared by files and access modules.
type nodeAgentDialerAdapter struct {
	nodes  *nodes.Service
	dialer nodes.AgentDialer
}

func newNodeAgentDialerAdapter(nodesSvc *nodes.Service, dialer nodes.AgentDialer) *nodeAgentDialerAdapter {
	return &nodeAgentDialerAdapter{
		nodes:  nodesSvc,
		dialer: dialer,
	}
}

func (a *nodeAgentDialerAdapter) Dial(ctx context.Context, nodeID string) (agentv1.NodeAgentServiceClient, func() error, error) {
	if a == nil || a.nodes == nil || a.dialer == nil || strings.TrimSpace(nodeID) == "" {
		return nil, nil, errors.New("panel-server: node agent dialer unavailable")
	}
	nodeInfo, err := a.nodes.GetNode(ctx, nodeID)
	if err != nil {
		return nil, nil, fmt.Errorf("panel-server: lookup node %q: %w", nodeID, err)
	}
	return a.dialer.Dial(ctx, nodeInfo)
}

// --- nodes module adapters ---

type nodesAuthorizerAdapter struct {
	authz tenancy.Authorizer
}

func newNodesAuthorizerAdapter(authz tenancy.Authorizer) *nodesAuthorizerAdapter {
	return &nodesAuthorizerAdapter{authz: authz}
}

func (a *nodesAuthorizerAdapter) HasPermission(ctx context.Context, userID string, permission string) (bool, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return false, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return false, err
	}
	return a.authz.CanAccess(snap, tenancy.Permission(permission), "", nil), nil
}

// --- runtimes module adapters ---

type runtimesAuthorizerAdapter struct {
	authz tenancy.Authorizer
}

func newRuntimesAuthorizerAdapter(authz tenancy.Authorizer) *runtimesAuthorizerAdapter {
	return &runtimesAuthorizerAdapter{authz: authz}
}

func (a *runtimesAuthorizerAdapter) HasPermission(ctx context.Context, principal httpkit.Principal, permission string) (bool, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(principal.UserID) == "" {
		return false, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, principal.UserID)
	if err != nil {
		return false, err
	}
	return a.authz.CanAccess(snap, tenancy.Permission(permission), "", nil), nil
}

// deferredRuntimeUsageCounter binds runtimes.RuntimeUsageCounter to applications.Service.CountDependentApps
// synchronously during BuildApp composition to cleanly resolve the runtimes <-> applications mutual interface.
type deferredRuntimeUsageCounter struct {
	svc *applications.Service
}

func (d *deferredRuntimeUsageCounter) CountDependentApps(ctx context.Context, nodeID, providerID, version string) ([]string, error) {
	if d == nil || d.svc == nil {
		return nil, errors.New("panel-server: applications service not initialized")
	}
	return d.svc.CountDependentApps(ctx, nodeID, providerID, version)
}

type grpcRuntimeNodeClientFactory struct {
	nodes  *nodes.Service
	dialer nodes.AgentDialer
}

func newGRPCRuntimeNodeClientFactory(nodesSvc *nodes.Service, dialer nodes.AgentDialer) *grpcRuntimeNodeClientFactory {
	return &grpcRuntimeNodeClientFactory{
		nodes:  nodesSvc,
		dialer: dialer,
	}
}

func (f *grpcRuntimeNodeClientFactory) ClientForNode(ctx context.Context, nodeID string) (runtimes.NodeClient, error) {
	if f == nil || f.nodes == nil || f.dialer == nil {
		return nil, fmt.Errorf("%w: node dialer is not configured", runtimes.ErrInvalidInput)
	}
	nodeInfo, err := f.nodes.GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, nodes.ErrNotFound) {
			return nil, runtimes.ErrNotFound
		}
		return nil, err
	}
	return &grpcRuntimeNodeClient{
		node:   nodeInfo,
		dialer: f.dialer,
	}, nil
}

type grpcRuntimeNodeClient struct {
	node   nodes.NodeInfo
	dialer nodes.AgentDialer
}

func (c *grpcRuntimeNodeClient) NodeID() string {
	return c.node.ID
}

func (c *grpcRuntimeNodeClient) OSInfo(ctx context.Context) (runtimes.OSReleaseInfo, error) {
	client, closeConn, err := c.dialer.Dial(ctx, c.node)
	if err != nil {
		return runtimes.OSReleaseInfo{}, err
	}
	defer func() { _ = closeConn() }()

	resp, err := client.GetHostInfo(ctx, &agentv1.GetHostInfoRequest{})
	if err != nil {
		return runtimes.OSReleaseInfo{}, err
	}
	return runtimes.OSReleaseInfo{
		ID:         resp.GetOsId(),
		VersionID:  resp.GetOsVersionId(),
		PrettyName: resp.GetOsPrettyName(),
		Arch:       resp.GetArch(),
		SELinux:    resp.GetSelinuxMode(),
		CgroupVer:  int(resp.GetCgroupVersion()),
	}, nil
}

func (c *grpcRuntimeNodeClient) RunCommand(ctx context.Context, req runtimes.CommandRequest) (runtimes.CommandResult, error) {
	client, closeConn, err := c.dialer.Dial(ctx, c.node)
	if err != nil {
		return runtimes.CommandResult{}, err
	}
	defer func() { _ = closeConn() }()

	resp, err := client.RunHostRuntimeCommand(ctx, &agentv1.RunHostRuntimeCommandRequest{
		Command:        req.Command,
		WorkingDir:     req.WorkingDir,
		Env:            req.Env,
		TimeoutSeconds: int32(req.TimeoutSeconds),
	})
	if err != nil {
		return runtimes.CommandResult{}, err
	}

	return runtimes.CommandResult{
		ExitCode: int(resp.GetExitCode()),
		Stdout:   resp.GetStdout(),
		Stderr:   resp.GetStderr(),
	}, nil
}

func (c *grpcRuntimeNodeClient) FileExists(ctx context.Context, path string) (bool, error) {
	client, closeConn, err := c.dialer.Dial(ctx, c.node)
	if err != nil {
		return false, err
	}
	defer func() { _ = closeConn() }()

	resp, err := client.CheckDrift(ctx, &agentv1.CheckDriftRequest{
		AppId: "runtime_probe",
		Assets: []*agentv1.ManagedAsset{
			{
				AssetType: "runtime_probe",
				Path:      path,
			},
		},
	})
	if err != nil {
		return false, err
	}
	for _, item := range resp.GetItems() {
		if item.GetDriftKind() == agentv1.DriftKind_DRIFT_KIND_MISSING_FILE {
			return false, nil
		}
	}
	return true, nil
}

// --- observability module adapters ---

type obsAuthorizerAdapter struct {
	authz tenancy.Authorizer
}

func newObsAuthorizerAdapter(authz tenancy.Authorizer) *obsAuthorizerAdapter {
	return &obsAuthorizerAdapter{authz: authz}
}

func mapObservabilityPermission(perm string) (tenancy.Permission, bool) {
	switch perm {
	case observability.PermAppsRead:
		return tenancy.PermAppsRead, true
	case observability.PermAppsWrite:
		return tenancy.PermAppsWrite, true
	case observability.PermAppsLifecycle:
		return tenancy.PermAppsLifecycle, true
	case observability.PermLogsRead:
		return tenancy.PermLogsRead, true
	default:
		return "", false
	}
}

func (a *obsAuthorizerAdapter) CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return false, nil
	}
	mapped, ok := mapObservabilityPermission(perm)
	if !ok {
		return false, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return false, err
	}
	return a.authz.CanAccess(snap, mapped, zoneID, subzoneID), nil
}

func (a *obsAuthorizerAdapter) AllowedScope(ctx context.Context, userID string) (observability.ScopeFilter, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return observability.ScopeFilter{}, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return observability.ScopeFilter{}, err
	}
	appScope := snapshotToAppScope(snap)
	var subzones []observability.SubzoneRef
	if len(appScope.SubzoneOnly) > 0 {
		subzones = make([]observability.SubzoneRef, len(appScope.SubzoneOnly))
		for i, ref := range appScope.SubzoneOnly {
			subzones[i] = observability.SubzoneRef{
				ZoneID:    ref.ZoneID,
				SubzoneID: ref.SubzoneID,
			}
		}
	}
	return observability.ScopeFilter{
		All:            appScope.All,
		ZoneCascadeIDs: appScope.ZoneCascadeIDs,
		ZoneOnlyIDs:    appScope.ZoneOnlyIDs,
		SubzoneOnly:    subzones,
	}, nil
}

type obsAppScopeLookupAdapter struct {
	appsSvc   *applications.Service
	appsStore applications.AppStore
	appsCache applications.AppCache
}

func newObsAppScopeLookupAdapter(
	appsSvc *applications.Service,
	appsStore applications.AppStore,
	appsCache applications.AppCache,
) *obsAppScopeLookupAdapter {
	return &obsAppScopeLookupAdapter{
		appsSvc:   appsSvc,
		appsStore: appsStore,
		appsCache: appsCache,
	}
}

func (a *obsAppScopeLookupAdapter) GetAppScope(ctx context.Context, appID string) (observability.AppScope, error) {
	if a == nil {
		return observability.AppScope{}, observability.ErrNotFound
	}

	var (
		app applications.AppSpec
		err error
	)

	if p, ok := httpkit.PrincipalFromContext(ctx); ok && p.UserID != "" && a.appsSvc != nil {
		app, err = a.appsSvc.GetApp(ctx, p.UserID, appID)
		if err != nil {
			switch {
			case errors.Is(err, applications.ErrNotFound):
				return observability.AppScope{}, observability.ErrNotFound
			case errors.Is(err, applications.ErrForbidden):
				return observability.AppScope{}, observability.ErrForbidden
			default:
				return observability.AppScope{}, err
			}
		}
	} else if a.appsCache != nil && a.appsStore != nil {
		var found bool
		app, found, err = a.appsCache.GetOrLoadSpec(ctx, applications.CacheKeySpec(appID), func(ctx context.Context) (applications.AppSpec, bool, error) {
			loaded, loadErr := a.appsStore.GetApp(ctx, appID)
			if errors.Is(loadErr, applications.ErrNotFound) {
				return applications.AppSpec{}, false, nil
			}
			if loadErr != nil {
				return applications.AppSpec{}, false, loadErr
			}
			return loaded, true, nil
		})
		if err != nil {
			return observability.AppScope{}, err
		}
		if !found {
			return observability.AppScope{}, observability.ErrNotFound
		}
	} else if a.appsStore != nil {
		app, err = a.appsStore.GetApp(ctx, appID)
		if err != nil {
			if errors.Is(err, applications.ErrNotFound) {
				return observability.AppScope{}, observability.ErrNotFound
			}
			return observability.AppScope{}, err
		}
	} else {
		return observability.AppScope{}, observability.ErrNotFound
	}

	var subzoneID *string
	if app.SubzoneID != nil && *app.SubzoneID != "" {
		s := *app.SubzoneID
		subzoneID = &s
	}

	unitName := "app-" + app.ID + ".service"
	if rel := strings.TrimSpace(app.ActiveReleaseID); rel != "" && !strings.Contains(rel, "..") {
		unitName = fmt.Sprintf("app-%s-%s.service", app.ID, rel)
	}

	return observability.AppScope{
		AppID:     app.ID,
		ZoneID:    app.ZoneID,
		SubzoneID: subzoneID,
		NodeID:    app.TargetNodeID,
		UnitName:  unitName,
	}, nil
}

func (a *obsAppScopeLookupAdapter) ListAppIDsByScope(ctx context.Context, scope observability.ScopeFilter) ([]string, error) {
	if a == nil || scope.IsEmpty() {
		return nil, nil
	}

	var (
		apps []applications.AppSpec
		err  error
	)

	if p, ok := httpkit.PrincipalFromContext(ctx); ok && p.UserID != "" && a.appsSvc != nil {
		apps, err = a.appsSvc.ListApps(ctx, p.UserID)
		if err != nil {
			if errors.Is(err, applications.ErrForbidden) {
				return nil, observability.ErrForbidden
			}
			return nil, err
		}
	} else if a.appsStore != nil {
		var subzones []applications.SubzoneRef
		if len(scope.SubzoneOnly) > 0 {
			subzones = make([]applications.SubzoneRef, len(scope.SubzoneOnly))
			for i, ref := range scope.SubzoneOnly {
				subzones[i] = applications.SubzoneRef{
					ZoneID:    ref.ZoneID,
					SubzoneID: ref.SubzoneID,
				}
			}
		}
		apps, err = a.appsStore.ListAppsByScope(ctx, applications.ScopeFilter{
			All:            scope.All,
			ZoneCascadeIDs: scope.ZoneCascadeIDs,
			ZoneOnlyIDs:    scope.ZoneOnlyIDs,
			SubzoneOnly:    subzones,
		})
		if err != nil {
			return nil, err
		}
	} else {
		return nil, nil
	}

	ids := make([]string, 0, len(apps))
	for _, app := range apps {
		if app.Status == applications.AppStatusDeleted {
			continue
		}
		if !scope.Allows(app.ZoneID, app.SubzoneID) {
			continue
		}
		ids = append(ids, app.ID)
	}
	return ids, nil
}

type obsActiveReleaseLookupAdapter struct {
	releases activeReleaseReader
}

func newObsActiveReleaseLookupAdapter(releases activeReleaseReader) *obsActiveReleaseLookupAdapter {
	return &obsActiveReleaseLookupAdapter{releases: releases}
}

func (a *obsActiveReleaseLookupAdapter) GetActiveReleaseID(ctx context.Context, appID string) (string, bool, error) {
	if a == nil || a.releases == nil {
		return "", false, nil
	}
	rec, ok, err := a.releases.GetActiveRelease(ctx, appID)
	if err != nil || !ok {
		return "", ok, err
	}
	return rec.ReleaseID, true, nil
}

type obsNodeAgentAdapter struct {
	nodes  *nodes.Service
	dialer nodes.AgentDialer
}

func newObsNodeAgentAdapter(nodesSvc *nodes.Service, dialer nodes.AgentDialer) *obsNodeAgentAdapter {
	return &obsNodeAgentAdapter{
		nodes:  nodesSvc,
		dialer: dialer,
	}
}

func (a *obsNodeAgentAdapter) dialNode(ctx context.Context, nodeID string) (agentv1.NodeAgentServiceClient, func() error, error) {
	if a == nil || a.nodes == nil || a.dialer == nil || strings.TrimSpace(nodeID) == "" {
		return nil, nil, fmt.Errorf("%w: node agent dialer unavailable", observability.ErrUnavailable)
	}
	nodeInfo, err := a.nodes.GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, nodes.ErrNotFound) {
			return nil, nil, fmt.Errorf("%w: node %q not found", observability.ErrUnavailable, nodeID)
		}
		return nil, nil, err
	}
	client, closeConn, err := a.dialer.Dial(ctx, nodeInfo)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: dial node %q: %v", observability.ErrUnavailable, nodeID, err)
	}
	return client, closeConn, nil
}

func mapAgentGRPCError(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	switch st.Code() {
	case codes.InvalidArgument:
		return fmt.Errorf("%w: %s", observability.ErrInvalidInput, st.Message())
	case codes.NotFound:
		return fmt.Errorf("%w: %s", observability.ErrNotFound, st.Message())
	case codes.PermissionDenied:
		return fmt.Errorf("%w: %s", observability.ErrForbidden, st.Message())
	case codes.Unavailable, codes.DeadlineExceeded, codes.Unimplemented:
		return fmt.Errorf("%w: %s", observability.ErrUnavailable, st.Message())
	case codes.Canceled:
		return context.Canceled
	default:
		return err
	}
}

func (a *obsNodeAgentAdapter) ManageProcess(
	ctx context.Context,
	nodeID string,
	req *agentv1.ManageProcessRequest,
) (*agentv1.ManageProcessResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()

	resp, err := client.ManageProcess(ctx, req)
	if err != nil {
		return nil, mapAgentGRPCError(err)
	}
	return resp, nil
}

func (a *obsNodeAgentAdapter) GetMetrics(
	ctx context.Context,
	nodeID string,
	req *agentv1.GetMetricsRequest,
) (*agentv1.GetMetricsResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()

	resp, err := client.GetMetrics(ctx, req)
	if err != nil {
		return nil, mapAgentGRPCError(err)
	}
	return resp, nil
}

func (a *obsNodeAgentAdapter) StreamLogs(
	ctx context.Context,
	nodeID string,
	req *agentv1.StreamLogsRequest,
	onChunk func(chunk *agentv1.LogChunk) error,
) error {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return err
	}
	defer func() { _ = closeConn() }()

	stream, err := client.StreamLogs(ctx, req)
	if err != nil {
		return mapAgentGRPCError(err)
	}
	for {
		chunk, recvErr := stream.Recv()
		if errors.Is(recvErr, io.EOF) {
			return nil
		}
		if recvErr != nil {
			if ctx.Err() != nil {
				return nil
			}
			return mapAgentGRPCError(recvErr)
		}
		if onChunk != nil {
			if err := onChunk(chunk); err != nil {
				return err
			}
		}
	}
}

type obsWorkflowStoreReader interface {
	GetWorkflow(ctx context.Context, id string) (orchestrator.Workflow, error)
	ListSteps(ctx context.Context, workflowID string) ([]orchestrator.WorkflowStep, error)
}

type obsWorkflowReaderAdapter struct {
	orchStore      obsWorkflowStoreReader
	workflowsStore workflows.WorkflowStore
}

func newObsWorkflowReaderAdapter(
	orchStore obsWorkflowStoreReader,
	workflowsStore workflows.WorkflowStore,
) *obsWorkflowReaderAdapter {
	return &obsWorkflowReaderAdapter{
		orchStore:      orchStore,
		workflowsStore: workflowsStore,
	}
}

type workflowScopeEnvelope struct {
	Version   int     `json:"_v,omitempty"`
	ZoneID    string  `json:"zone_id,omitempty"`
	SubzoneID *string `json:"subzone_id,omitempty"`
}

func (a *obsWorkflowReaderAdapter) GetWorkflowProgress(ctx context.Context, workflowID string) (observability.WorkflowProgress, error) {
	if a == nil || strings.TrimSpace(workflowID) == "" {
		return observability.WorkflowProgress{}, observability.ErrNotFound
	}

	if a.orchStore != nil {
		wf, err := a.orchStore.GetWorkflow(ctx, workflowID)
		if err != nil {
			if errors.Is(err, orchestrator.ErrWorkflowNotFound) {
				return observability.WorkflowProgress{}, observability.ErrNotFound
			}
			return observability.WorkflowProgress{}, err
		}
		steps, err := a.orchStore.ListSteps(ctx, workflowID)
		if err != nil {
			return observability.WorkflowProgress{}, err
		}

		var (
			zoneID    string
			subzoneID *string
		)
		if len(wf.PayloadJSON) > 0 {
			var env workflowScopeEnvelope
			if json.Unmarshal(wf.PayloadJSON, &env) == nil && env.Version == 1 {
				zoneID = env.ZoneID
				if env.SubzoneID != nil && *env.SubzoneID != "" {
					s := *env.SubzoneID
					subzoneID = &s
				}
			}
		}

		stepProgress := make([]observability.WorkflowStepProgress, 0, len(steps))
		for _, st := range steps {
			var finishedAt *time.Time
			if !st.FinishedAt.IsZero() {
				t := st.FinishedAt.UTC()
				finishedAt = &t
			}
			var output json.RawMessage
			if len(st.OutputJSON) > 0 {
				output = append(json.RawMessage(nil), st.OutputJSON...)
			}
			stepProgress = append(stepProgress, observability.WorkflowStepProgress{
				StageName:    string(st.StageName),
				Status:       string(st.Status),
				Attempt:      st.Attempt,
				ErrorMessage: st.ErrorMessage,
				Output:       output,
				StartedAt:    st.StartedAt.UTC(),
				FinishedAt:   finishedAt,
			})
		}

		return observability.WorkflowProgress{
			WorkflowID:                   wf.ID,
			WorkflowType:                 string(wf.WorkflowType),
			AppID:                        wf.AppID,
			ZoneID:                       zoneID,
			SubzoneID:                    subzoneID,
			NodeID:                       wf.NodeID,
			Status:                       string(wf.Status),
			CurrentStage:                 string(wf.CurrentStage),
			Attempt:                      wf.Attempt,
			LastError:                    wf.LastError,
			IrreversibleMigrationWarning: wf.IrreversibleMigrationWarning,
			Steps:                        stepProgress,
			UpdatedAt:                    wf.UpdatedAt.UTC(),
		}, nil
	}

	if a.workflowsStore != nil {
		wf, err := a.workflowsStore.GetByID(ctx, workflowID)
		if err != nil {
			if errors.Is(err, workflows.ErrNotFound) {
				return observability.WorkflowProgress{}, observability.ErrNotFound
			}
			return observability.WorkflowProgress{}, err
		}
		var subzoneID *string
		if wf.SubzoneID != nil && *wf.SubzoneID != "" {
			s := *wf.SubzoneID
			subzoneID = &s
		}
		return observability.WorkflowProgress{
			WorkflowID:   wf.ID,
			WorkflowType: string(wf.Kind),
			AppID:        wf.AppID,
			ZoneID:       wf.ZoneID,
			SubzoneID:    subzoneID,
			NodeID:       wf.NodeID,
			Status:       string(wf.Status),
			Steps:        []observability.WorkflowStepProgress{},
			UpdatedAt:    wf.UpdatedAt.UTC(),
		}, nil
	}

	return observability.WorkflowProgress{}, observability.ErrUnavailable
}
