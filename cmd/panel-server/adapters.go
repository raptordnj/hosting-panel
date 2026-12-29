package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	identityhttp "github.com/hosting-panel/hosting-panel/internal/modules/identity/http"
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

// Compile-time checks verifying every cross-module adapter satisfies its narrow consumer port.
var (
	_ nodes.Authorizer             = (*nodesAuthorizerAdapter)(nil)
	_ runtimes.Authorizer          = (*runtimesAuthorizerAdapter)(nil)
	_ runtimes.RuntimeUsageCounter = (*deferredRuntimeUsageCounter)(nil)
	_ runtimes.NodeClientFactory   = (*grpcRuntimeNodeClientFactory)(nil)
	_ runtimes.NodeClient          = (*grpcRuntimeNodeClient)(nil)
	_ applications.Authorizer      = (*appsAuthorizerAdapter)(nil)
	_ applications.QuotaChecker    = (*appQuotaAdapter)(nil)
	_ applications.NodeLookup      = (*appNodeLookupAdapter)(nil)
	_ applications.RuntimeCatalog  = (*appRuntimeCatalogAdapter)(nil)
	_ workflows.Authorizer         = (*workflowsAuthorizerAdapter)(nil)
	_ workflows.AppLookup          = (*workflowAppLookupAdapter)(nil)
	_ workflows.ReleaseLookup      = (*workflowReleaseLookupAdapter)(nil)
	_ observability.Authorizer     = (*obsAuthorizerAdapter)(nil)
	_ observability.AppScopeLookup = (*obsAppScopeLookupAdapter)(nil)
	_ observability.NodeAgentPort  = (*obsNodeAgentAdapter)(nil)
	_ observability.WorkflowReader = (*obsWorkflowReaderAdapter)(nil)
)

// newAuditAuthorizer wires identity's global audit authorization check directly to
// tenancy.Authorizer, permitting platform-wide audit reads only for global_admin or global_auditor.
func newAuditAuthorizer(authz tenancy.Authorizer) identityhttp.AuditAuthorizer {
	return func(ctx context.Context, principal httpkit.Principal) (bool, error) {
		if authz == nil || strings.TrimSpace(principal.UserID) == "" {
			return false, nil
		}
		snap, err := authz.ResolveSnapshot(ctx, principal.UserID)
		if err != nil {
			return false, err
		}
		return snap.IsGlobalAdmin() || snap.IsGlobalAuditor(), nil
	}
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

	stream, err := client.RunBuild(ctx, &agentv1.RunBuildRequest{
		WorkingDir:     req.WorkingDir,
		Command:        req.Command,
		Env:            req.Env,
		TimeoutSeconds: int32(req.TimeoutSeconds),
	})
	if err != nil {
		return runtimes.CommandResult{}, err
	}

	var stdout, stderr bytes.Buffer
	exitCode := 0
	for {
		chunk, recvErr := stream.Recv()
		if errors.Is(recvErr, io.EOF) {
			break
		}
		if recvErr != nil {
			return runtimes.CommandResult{
				ExitCode: exitCode,
				Stdout:   stdout.String(),
				Stderr:   stderr.String(),
			}, recvErr
		}
		switch chunk.GetStream() {
		case "stderr":
			_, _ = stderr.Write(chunk.GetData())
		default:
			_, _ = stdout.Write(chunk.GetData())
		}
		if chunk.GetDone() {
			exitCode = int(chunk.GetExitCode())
			if msg := chunk.GetErrorMessage(); msg != "" && stderr.Len() == 0 {
				_, _ = stderr.WriteString(msg)
			}
			break
		}
	}

	return runtimes.CommandResult{
		ExitCode: exitCode,
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
	}, nil
}

func (c *grpcRuntimeNodeClient) FileExists(ctx context.Context, path string) (bool, error) {
	client, closeConn, err := c.dialer.Dial(ctx, c.node)
	if err != nil {
		return false, err
	}
	defer func() { _ = closeConn() }()

	resp, err := client.CheckDrift(ctx, &agentv1.CheckDriftRequest{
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

// --- applications module adapters ---

type appsAuthorizerAdapter struct {
	authz tenancy.Authorizer
}

func newAppsAuthorizerAdapter(authz tenancy.Authorizer) *appsAuthorizerAdapter {
	return &appsAuthorizerAdapter{authz: authz}
}

func mapApplicationsPermission(perm string) (tenancy.Permission, bool) {
	switch perm {
	case applications.PermAppsRead:
		return tenancy.PermAppsRead, true
	case applications.PermAppsWrite, applications.PermAppsDelete:
		return tenancy.PermAppsWrite, true
	case applications.PermAppsSecretsRead:
		return tenancy.PermSecretsRead, true
	case applications.PermAppsSecretsWrite:
		return tenancy.PermSecretsWrite, true
	case applications.PermDBEngineManage:
		return tenancy.PermNodesManage, true
	default:
		return "", false
	}
}

func (a *appsAuthorizerAdapter) CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return false, nil
	}
	mapped, ok := mapApplicationsPermission(perm)
	if !ok {
		return false, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return false, err
	}
	return a.authz.CanAccess(snap, mapped, zoneID, subzoneID), nil
}

func (a *appsAuthorizerAdapter) AllowedScope(ctx context.Context, userID string) (applications.ScopeFilter, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return applications.ScopeFilter{}, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return applications.ScopeFilter{}, err
	}
	return snapshotToAppScope(snap), nil
}

func snapshotToAppScope(snap tenancy.AuthzSnapshot) applications.ScopeFilter {
	if snap.IsGlobalAdmin() || snap.IsGlobalAuditor() {
		return applications.ScopeFilter{All: true}
	}
	cascadeSet := make(map[string]struct{})
	zoneOnlySet := make(map[string]struct{})
	subzoneSet := make(map[applications.SubzoneRef]struct{})

	for _, b := range snap.Bindings() {
		if !b.Role.IsScoped() {
			continue
		}
		switch b.ScopeType {
		case tenancy.ScopeZoneCascade:
			if b.ZoneID != nil && *b.ZoneID != "" && b.SubzoneID == nil {
				cascadeSet[*b.ZoneID] = struct{}{}
			}
		case tenancy.ScopeZoneOnly:
			if b.ZoneID != nil && *b.ZoneID != "" && b.SubzoneID == nil {
				zoneOnlySet[*b.ZoneID] = struct{}{}
			}
		case tenancy.ScopeSubzoneOnly:
			if b.ZoneID != nil && *b.ZoneID != "" && b.SubzoneID != nil && *b.SubzoneID != "" {
				subzoneSet[applications.SubzoneRef{
					ZoneID:    *b.ZoneID,
					SubzoneID: *b.SubzoneID,
				}] = struct{}{}
			}
		}
	}

	subzones := make([]applications.SubzoneRef, 0, len(subzoneSet))
	for ref := range subzoneSet {
		subzones = append(subzones, ref)
	}
	sort.Slice(subzones, func(i, j int) bool {
		if subzones[i].ZoneID != subzones[j].ZoneID {
			return subzones[i].ZoneID < subzones[j].ZoneID
		}
		return subzones[i].SubzoneID < subzones[j].SubzoneID
	})

	return applications.ScopeFilter{
		ZoneCascadeIDs: sortedSetKeys(cascadeSet),
		ZoneOnlyIDs:    sortedSetKeys(zoneOnlySet),
		SubzoneOnly:    subzones,
	}
}

type appQuotaAdapter struct {
	tenancySvc  *tenancy.Service
	tenancyRepo tenancy.Repository
	appsStore   applications.AppStore
}

func newAppQuotaAdapter(tenancySvc *tenancy.Service, tenancyRepo tenancy.Repository, appsStore applications.AppStore) *appQuotaAdapter {
	return &appQuotaAdapter{
		tenancySvc:  tenancySvc,
		tenancyRepo: tenancyRepo,
		appsStore:   appsStore,
	}
}

func (a *appQuotaAdapter) VerifyDomainAllowed(ctx context.Context, zoneID string, subzoneID *string, fqdn string) error {
	if a == nil || a.tenancySvc == nil {
		return tenancy.ErrDomainOutOfScope
	}
	return a.tenancySvc.VerifyDomainAllowed(ctx, zoneID, subzoneID, fqdn)
}

func (a *appQuotaAdapter) CheckQuotaHeadroom(ctx context.Context, zoneID string, subzoneID *string, req applications.QuotaRequest) error {
	if a == nil || a.tenancyRepo == nil || a.appsStore == nil {
		return tenancy.ErrQuotaExceeded
	}
	requested := tenancy.Quota{
		MaxApps:       int64(req.Apps),
		CPUMillicores: int64(req.CPUMillicores),
		MemoryMB:      int64(req.MemoryMB),
		DiskGB:        int64(req.DiskGB),
	}
	if err := requested.Validate(); err != nil {
		return err
	}

	if subzoneID != nil && strings.TrimSpace(*subzoneID) != "" {
		sid := strings.TrimSpace(*subzoneID)
		sz, err := a.tenancyRepo.GetSubzone(ctx, sid)
		if err != nil {
			return err
		}
		if sz.ZoneID != zoneID {
			return tenancy.ErrNotFound
		}
		existingApps, err := a.appsStore.ListAppsByScope(ctx, applications.ScopeFilter{
			SubzoneOnly: []applications.SubzoneRef{{ZoneID: zoneID, SubzoneID: sid}},
		})
		if err != nil {
			return err
		}
		used := sumAppQuotas(existingApps)
		total, ok := used.AddChecked(requested)
		if !ok || !total.FitsWithin(sz.Quota) {
			return tenancy.ErrQuotaExceeded
		}
		return nil
	}

	z, err := a.tenancyRepo.GetZone(ctx, zoneID)
	if err != nil {
		return err
	}
	subzones, err := a.tenancyRepo.ListAllSubzonesInZone(ctx, zoneID)
	if err != nil {
		return err
	}
	directApps, err := a.appsStore.ListAppsByScope(ctx, applications.ScopeFilter{
		ZoneOnlyIDs: []string{zoneID},
	})
	if err != nil {
		return err
	}
	directReserved, err := a.tenancyRepo.GetDirectZoneQuotaUsage(ctx, zoneID)
	if err != nil {
		return err
	}
	directUsed := maxQuota(sumAppQuotas(directApps), directReserved)

	total := directUsed
	for _, sz := range subzones {
		var ok bool
		total, ok = total.AddChecked(sz.Quota)
		if !ok {
			return tenancy.ErrQuotaExceeded
		}
	}
	total, ok := total.AddChecked(requested)
	if !ok || !total.FitsWithin(z.Quota) {
		return tenancy.ErrQuotaExceeded
	}
	return nil
}

func sumAppQuotas(apps []applications.AppSpec) tenancy.Quota {
	var used tenancy.Quota
	for _, app := range apps {
		if app.Status == applications.AppStatusDeleted {
			continue
		}
		used.MaxApps++
		used.CPUMillicores += int64(app.Resources.CPUMillicores)
		used.MemoryMB += int64(app.Resources.MemoryMB)
		used.DiskGB += int64(app.Resources.DiskGB)
	}
	return used
}

func maxQuota(a, b tenancy.Quota) tenancy.Quota {
	return tenancy.Quota{
		MaxApps:       max(a.MaxApps, b.MaxApps),
		CPUMillicores: max(a.CPUMillicores, b.CPUMillicores),
		MemoryMB:      max(a.MemoryMB, b.MemoryMB),
		DiskGB:        max(a.DiskGB, b.DiskGB),
	}
}

type appNodeLookupAdapter struct {
	nodes       *nodes.Service
	tenancyRepo tenancy.Repository
}

func newAppNodeLookupAdapter(nodesSvc *nodes.Service, tenancyRepo tenancy.Repository) *appNodeLookupAdapter {
	return &appNodeLookupAdapter{
		nodes:       nodesSvc,
		tenancyRepo: tenancyRepo,
	}
}

func (a *appNodeLookupAdapter) GetNode(ctx context.Context, nodeID string) (applications.NodeInfo, error) {
	if a == nil || a.nodes == nil {
		return applications.NodeInfo{}, applications.ErrNotFound
	}
	n, err := a.nodes.GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, nodes.ErrNotFound) {
			return applications.NodeInfo{}, applications.ErrNotFound
		}
		return applications.NodeInfo{}, err
	}

	var allowedZoneIDs []string
	if a.tenancyRepo != nil {
		zones, listErr := a.tenancyRepo.ListZones(ctx, tenancy.ScopeFilter{AllAccess: true})
		if listErr != nil {
			return applications.NodeInfo{}, fmt.Errorf("panel-server: resolve zone node assignments: %w", listErr)
		}
		anyRestricted := false
		for _, z := range zones {
			if len(z.AssignedNodeIDs) > 0 {
				anyRestricted = true
				break
			}
		}
		if anyRestricted {
			for _, z := range zones {
				if len(z.AssignedNodeIDs) == 0 || slices.Contains(z.AssignedNodeIDs, nodeID) {
					allowedZoneIDs = append(allowedZoneIDs, z.ID)
				}
			}
			if len(allowedZoneIDs) == 0 {
				// All zones specify explicit node allow-lists and none include nodeID.
				allowedZoneIDs = []string{"__unassigned__"}
			}
		}
	}

	return applications.NodeInfo{
		ID:             n.ID,
		Name:           n.Name,
		Role:           string(n.Role),
		Status:         string(n.Status),
		AllowedZoneIDs: allowedZoneIDs,
	}, nil
}

type appRuntimeCatalogAdapter struct {
	svc *runtimes.Service
}

func newAppRuntimeCatalogAdapter(svc *runtimes.Service) *appRuntimeCatalogAdapter {
	return &appRuntimeCatalogAdapter{svc: svc}
}

func (a *appRuntimeCatalogAdapter) IsVersionInstalled(ctx context.Context, nodeID, providerID, version string) (bool, error) {
	if a == nil || a.svc == nil {
		return false, nil
	}
	snap, err := a.svc.ListInstalledVersions(ctx, nodeID)
	if err != nil {
		return false, err
	}
	for i := 0; i < snap.Len(); i++ {
		v := snap.At(i)
		if string(v.ProviderID) == providerID && v.Version == version {
			return true, nil
		}
	}
	return false, nil
}

// --- workflows module adapters ---

type workflowsAuthorizerAdapter struct {
	authz tenancy.Authorizer
}

func newWorkflowsAuthorizerAdapter(authz tenancy.Authorizer) *workflowsAuthorizerAdapter {
	return &workflowsAuthorizerAdapter{authz: authz}
}

func mapWorkflowsPermission(perm string) (tenancy.Permission, bool) {
	switch perm {
	case workflows.PermWorkflowsRead:
		return tenancy.PermAppsRead, true
	case workflows.PermWorkflowsWrite:
		return tenancy.PermAppsDeploy, true
	case workflows.PermWorkflowsAdmin:
		return tenancy.PermNodesManage, true
	default:
		return "", false
	}
}

func (a *workflowsAuthorizerAdapter) CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return false, nil
	}
	mapped, ok := mapWorkflowsPermission(perm)
	if !ok {
		return false, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return false, err
	}
	return a.authz.CanAccess(snap, mapped, zoneID, subzoneID), nil
}

func (a *workflowsAuthorizerAdapter) AllowedScope(ctx context.Context, userID string) (workflows.ScopeFilter, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return workflows.ScopeFilter{}, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return workflows.ScopeFilter{}, err
	}
	appScope := snapshotToAppScope(snap)
	var subzones []workflows.SubzoneRef
	if len(appScope.SubzoneOnly) > 0 {
		subzones = make([]workflows.SubzoneRef, len(appScope.SubzoneOnly))
		for i, ref := range appScope.SubzoneOnly {
			subzones[i] = workflows.SubzoneRef{
				ZoneID:    ref.ZoneID,
				SubzoneID: ref.SubzoneID,
			}
		}
	}
	return workflows.ScopeFilter{
		All:            appScope.All,
		ZoneCascadeIDs: appScope.ZoneCascadeIDs,
		ZoneOnlyIDs:    appScope.ZoneOnlyIDs,
		SubzoneOnly:    subzones,
	}, nil
}

type workflowAppLookupAdapter struct {
	appsSvc   *applications.Service
	appsStore applications.AppStore
	appsCache applications.AppCache
}

func newWorkflowAppLookupAdapter(appsSvc *applications.Service, appsStore applications.AppStore, appsCache applications.AppCache) *workflowAppLookupAdapter {
	return &workflowAppLookupAdapter{
		appsSvc:   appsSvc,
		appsStore: appsStore,
		appsCache: appsCache,
	}
}

func (a *workflowAppLookupAdapter) GetAppScope(ctx context.Context, appID string) (workflows.AppScope, error) {
	if a == nil {
		return workflows.AppScope{}, workflows.ErrNotFound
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
				return workflows.AppScope{}, workflows.ErrNotFound
			case errors.Is(err, applications.ErrForbidden):
				return workflows.AppScope{}, workflows.ErrForbidden
			default:
				return workflows.AppScope{}, err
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
			return workflows.AppScope{}, err
		}
		if !found {
			return workflows.AppScope{}, workflows.ErrNotFound
		}
	} else if a.appsStore != nil {
		app, err = a.appsStore.GetApp(ctx, appID)
		if err != nil {
			if errors.Is(err, applications.ErrNotFound) {
				return workflows.AppScope{}, workflows.ErrNotFound
			}
			return workflows.AppScope{}, err
		}
	} else {
		return workflows.AppScope{}, workflows.ErrNotFound
	}

	var subzoneID *string
	if app.SubzoneID != nil && *app.SubzoneID != "" {
		s := *app.SubzoneID
		subzoneID = &s
	}
	var stagingOfAppID *string
	if app.StagingOfAppID != nil && *app.StagingOfAppID != "" {
		s := *app.StagingOfAppID
		stagingOfAppID = &s
	}
	return workflows.AppScope{
		AppID:           app.ID,
		ZoneID:          app.ZoneID,
		SubzoneID:       subzoneID,
		TargetNodeID:    app.TargetNodeID,
		StagingOfAppID:  stagingOfAppID,
		ActiveReleaseID: app.ActiveReleaseID,
		MigrationPolicy: string(app.MigrationPolicy),
	}, nil
}

type activeReleaseReader interface {
	GetActiveRelease(ctx context.Context, appID string) (orchestrator.ReleaseRecord, bool, error)
}

type workflowReleaseLookupAdapter struct {
	releases activeReleaseReader
}

func newWorkflowReleaseLookupAdapter(releases activeReleaseReader) *workflowReleaseLookupAdapter {
	return &workflowReleaseLookupAdapter{releases: releases}
}

func (a *workflowReleaseLookupAdapter) GetActiveRelease(ctx context.Context, appID string) (workflows.ReleaseInfo, bool, error) {
	if a == nil || a.releases == nil {
		return workflows.ReleaseInfo{}, false, nil
	}
	rec, ok, err := a.releases.GetActiveRelease(ctx, appID)
	if err != nil || !ok {
		return workflows.ReleaseInfo{}, ok, err
	}
	return workflows.ReleaseInfo{
		ReleaseID:      rec.ReleaseID,
		CommitSHA:      rec.CommitSHA,
		ArtifactBlobID: rec.BlobKey,
		ArtifactSHA256: rec.ArtifactSHA256,
	}, true, nil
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

func sortedSetKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
