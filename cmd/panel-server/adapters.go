package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/access"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/backups"
	"github.com/hosting-panel/hosting-panel/internal/modules/cron"
	"github.com/hosting-panel/hosting-panel/internal/modules/databases"
	"github.com/hosting-panel/hosting-panel/internal/modules/domains"
	"github.com/hosting-panel/hosting-panel/internal/modules/files"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	identityhttp "github.com/hosting-panel/hosting-panel/internal/modules/identity/http"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/modules/observability"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/security"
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
	_ applications.NginxDecommissioner = (*appNginxDecommissionerAdapter)(nil)
	_ workflows.Authorizer         = (*workflowsAuthorizerAdapter)(nil)
	_ workflows.AppLookup          = (*workflowAppLookupAdapter)(nil)
	_ workflows.ReleaseLookup      = (*workflowReleaseLookupAdapter)(nil)
	_ observability.Authorizer          = (*obsAuthorizerAdapter)(nil)
	_ observability.AppScopeLookup      = (*obsAppScopeLookupAdapter)(nil)
	_ observability.ActiveReleaseLookup = (*obsActiveReleaseLookupAdapter)(nil)
	_ observability.NodeAgentPort       = (*obsNodeAgentAdapter)(nil)
	_ observability.WorkflowReader = (*obsWorkflowReaderAdapter)(nil)

	// Wave 2 modular monolith consumer ports.
	_ files.Authorizer           = (*filesAuthorizerAdapter)(nil)
	_ files.AppLookup            = (*filesAppLookupAdapter)(nil)
	_ files.AgentDialer          = (*nodeAgentDialerAdapter)(nil)
	_ files.AuditSink            = (*filesAuditSinkAdapter)(nil)
	_ access.Authorizer          = (*accessAuthorizerAdapter)(nil)
	_ access.AppLookup           = (*accessAppLookupAdapter)(nil)
	_ access.AgentDialer         = (*nodeAgentDialerAdapter)(nil)
	_ access.AuditSink           = (*accessAuditSinkAdapter)(nil)
	_ domains.Authorizer         = (*domainsAuthorizerAdapter)(nil)
	_ domains.AppScopeLookup     = (*domainsAppScopeLookupAdapter)(nil)
	_ domains.NodeAgentPort      = (*domainsNodeAgentAdapter)(nil)
	_ cron.Authorizer            = (*cronAuthorizerAdapter)(nil)
	_ cron.AppScopeLookup        = (*cronAppScopeLookupAdapter)(nil)
	_ cron.NodeAgentPort         = (*cronNodeAgentAdapter)(nil)
	_ databases.Authorizer       = (*databasesAuthorizerAdapter)(nil)
	_ databases.AppScopeLookup   = (*databasesAppScopeLookupAdapter)(nil)
	_ databases.NodeAgentPort    = (*databasesNodeAgentAdapter)(nil)
	_ backups.Authorizer         = (*backupsAuthorizerAdapter)(nil)
	_ backups.AppScopeLookup     = (*backupsAppScopeLookupAdapter)(nil)
	_ backups.DatabaseSpecLookup = (*databases.Service)(nil)
	_ backups.NodeAgentPort      = (*backupsNodeAgentAdapter)(nil)
	_ security.Authorizer        = (*securityAuthorizerAdapter)(nil)
	_ security.AppScopeLookup    = (*securityAppScopeLookupAdapter)(nil)
	_ security.NodeAgentPort     = (*securityNodeAgentAdapter)(nil)
	_ security.AuditSink         = (*securityAuditSinkAdapter)(nil)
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

var managedAppIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)

type appNginxDecommissionerAdapter struct {
	nodes  *nodes.Service
	dialer nodes.AgentDialer
}

func newAppNginxDecommissionerAdapter(nodesSvc *nodes.Service, dialer nodes.AgentDialer) *appNginxDecommissionerAdapter {
	return &appNginxDecommissionerAdapter{
		nodes:  nodesSvc,
		dialer: dialer,
	}
}

func (a *appNginxDecommissionerAdapter) RemoveAppVhost(ctx context.Context, nodeID, appID string) error {
	if a == nil || a.nodes == nil || a.dialer == nil || strings.TrimSpace(nodeID) == "" {
		return nil
	}
	id := strings.TrimSpace(appID)
	if !managedAppIDRe.MatchString(id) || strings.Contains(id, "..") {
		return fmt.Errorf("%w: invalid app_id %q for nginx vhost cleanup", applications.ErrInvalidInput, appID)
	}
	nodeInfo, err := a.nodes.GetNode(ctx, nodeID)
	if err != nil {
		return err
	}
	client, closeConn, err := a.dialer.Dial(ctx, nodeInfo)
	if err != nil {
		return err
	}
	defer func() { _ = closeConn() }()

	_, err = client.RemoveNginxSite(ctx, &agentv1.RemoveNginxSiteRequest{
		AppId: id,
	})
	return err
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

// --- Shared Wave 2 cross-module helpers ---

func cloneOptionalString(p *string) *string {
	if p == nil || strings.TrimSpace(*p) == "" {
		return nil
	}
	s := strings.TrimSpace(*p)
	return &s
}

func deriveAppShortID(appID string) string {
	return orchestrator.DeriveShortID(appID)
}

func extractNodeHost(node nodes.NodeInfo, fallbackDomain string) string {
	addr := strings.TrimSpace(node.Address)
	if addr != "" && !strings.HasPrefix(strings.ToLower(addr), "unix://") {
		if strings.Contains(addr, "://") {
			if u, err := url.Parse(addr); err == nil && strings.TrimSpace(u.Hostname()) != "" {
				return strings.TrimSpace(u.Hostname())
			}
		} else if host, _, err := net.SplitHostPort(addr); err == nil && strings.TrimSpace(host) != "" {
			return strings.TrimSpace(host)
		} else {
			return addr
		}
	}
	if h := strings.TrimSpace(node.OSInfo.Hostname); h != "" {
		return h
	}
	if d := strings.TrimSpace(fallbackDomain); d != "" {
		return d
	}
	if n := strings.TrimSpace(node.Name); n != "" {
		return n
	}
	return "localhost"
}

// deriveBackupArchiveKey derives a deterministic, domain-separated 32-byte AES-256 key
// for backup archive encryption from MASTER_KEK so the raw KEK never leaves the control plane.
func deriveBackupArchiveKey(masterKEK []byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte("hosting-panel:backup-archive-key:v1:"))
	_, _ = h.Write(masterKEK)
	return h.Sum(nil)
}

func loadCachedAppSpec(
	ctx context.Context,
	appID string,
	appsStore applications.AppStore,
	appsCache applications.AppCache,
) (applications.AppSpec, error) {
	if strings.TrimSpace(appID) == "" {
		return applications.AppSpec{}, applications.ErrNotFound
	}
	if appsCache != nil && appsStore != nil {
		app, found, err := appsCache.GetOrLoadSpec(ctx, applications.CacheKeySpec(appID), func(ctx context.Context) (applications.AppSpec, bool, error) {
			loaded, loadErr := appsStore.GetApp(ctx, appID)
			if errors.Is(loadErr, applications.ErrNotFound) {
				return applications.AppSpec{}, false, nil
			}
			if loadErr != nil {
				return applications.AppSpec{}, false, loadErr
			}
			return loaded, true, nil
		})
		if err != nil {
			return applications.AppSpec{}, err
		}
		if !found || app.Status == applications.AppStatusDeleted {
			return applications.AppSpec{}, applications.ErrNotFound
		}
		return app.Clone(), nil
	}
	if appsStore != nil {
		app, err := appsStore.GetApp(ctx, appID)
		if err != nil {
			return applications.AppSpec{}, err
		}
		if app.Status == applications.AppStatusDeleted {
			return applications.AppSpec{}, applications.ErrNotFound
		}
		return app.Clone(), nil
	}
	return applications.AppSpec{}, applications.ErrNotFound
}

func mapAppsReadWritePerm(perm string) (tenancy.Permission, bool) {
	switch perm {
	case "apps:read":
		return tenancy.PermAppsRead, true
	case "apps:write":
		return tenancy.PermAppsWrite, true
	default:
		return "", false
	}
}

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

// --- files module adapters ---

type filesAuthorizerAdapter struct {
	authz tenancy.Authorizer
}

func newFilesAuthorizerAdapter(authz tenancy.Authorizer) *filesAuthorizerAdapter {
	return &filesAuthorizerAdapter{authz: authz}
}

func (a *filesAuthorizerAdapter) CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return false, nil
	}
	mapped, ok := mapAppsReadWritePerm(perm)
	if !ok {
		return false, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return false, err
	}
	return a.authz.CanAccess(snap, mapped, zoneID, subzoneID), nil
}

func (a *filesAuthorizerAdapter) AllowedScope(ctx context.Context, userID string) (files.ScopeFilter, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return files.ScopeFilter{}, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return files.ScopeFilter{}, err
	}
	appScope := snapshotToAppScope(snap)
	var subzones []files.SubzoneRef
	if len(appScope.SubzoneOnly) > 0 {
		subzones = make([]files.SubzoneRef, len(appScope.SubzoneOnly))
		for i, ref := range appScope.SubzoneOnly {
			subzones[i] = files.SubzoneRef{
				ZoneID:    ref.ZoneID,
				SubzoneID: ref.SubzoneID,
			}
		}
	}
	return files.ScopeFilter{
		All:            appScope.All,
		ZoneCascadeIDs: appScope.ZoneCascadeIDs,
		ZoneOnlyIDs:    appScope.ZoneOnlyIDs,
		SubzoneOnly:    subzones,
	}, nil
}

type filesAppLookupAdapter struct {
	appsStore applications.AppStore
	appsCache applications.AppCache
}

func newFilesAppLookupAdapter(appsStore applications.AppStore, appsCache applications.AppCache) *filesAppLookupAdapter {
	return &filesAppLookupAdapter{
		appsStore: appsStore,
		appsCache: appsCache,
	}
}

func (a *filesAppLookupAdapter) GetApp(ctx context.Context, appID string) (files.AppInfo, error) {
	if a == nil {
		return files.AppInfo{}, files.ErrNotFound
	}
	app, err := loadCachedAppSpec(ctx, appID, a.appsStore, a.appsCache)
	if err != nil {
		if errors.Is(err, applications.ErrNotFound) {
			return files.AppInfo{}, files.ErrNotFound
		}
		return files.AppInfo{}, err
	}
	return files.AppInfo{
		AppID:        app.ID,
		TargetNodeID: app.TargetNodeID,
		ZoneID:       app.ZoneID,
		SubzoneID:    cloneOptionalString(app.SubzoneID),
		ShortID:      deriveAppShortID(app.ID),
	}, nil
}

type filesAuditSinkAdapter struct {
	identity identity.Service
}

func newFilesAuditSinkAdapter(identitySvc identity.Service) *filesAuditSinkAdapter {
	return &filesAuditSinkAdapter{identity: identitySvc}
}

func (a *filesAuditSinkAdapter) RecordAudit(ctx context.Context, evt files.AuditEvent) error {
	if a == nil || a.identity == nil {
		return nil
	}
	_, err := a.identity.RecordAudit(ctx, identity.RecordAuditInput{
		ActorUserID:  evt.ActorUserID,
		ActorEmail:   evt.ActorEmail,
		Action:       evt.Action,
		ResourceType: evt.ResourceType,
		ResourceID:   evt.ResourceID,
		IPAddress:    evt.IPAddress,
		UserAgent:    evt.UserAgent,
		Metadata:     evt.Metadata,
	})
	return err
}

// --- access module adapters ---

type accessAuthorizerAdapter struct {
	authz tenancy.Authorizer
}

func newAccessAuthorizerAdapter(authz tenancy.Authorizer) *accessAuthorizerAdapter {
	return &accessAuthorizerAdapter{authz: authz}
}

func (a *accessAuthorizerAdapter) CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return false, nil
	}
	mapped, ok := mapAppsReadWritePerm(perm)
	if !ok {
		return false, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return false, err
	}
	return a.authz.CanAccess(snap, mapped, zoneID, subzoneID), nil
}

func (a *accessAuthorizerAdapter) AllowedScope(ctx context.Context, userID string) (access.ScopeFilter, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return access.ScopeFilter{}, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return access.ScopeFilter{}, err
	}
	appScope := snapshotToAppScope(snap)
	var subzones []access.SubzoneRef
	if len(appScope.SubzoneOnly) > 0 {
		subzones = make([]access.SubzoneRef, len(appScope.SubzoneOnly))
		for i, ref := range appScope.SubzoneOnly {
			subzones[i] = access.SubzoneRef{
				ZoneID:    ref.ZoneID,
				SubzoneID: ref.SubzoneID,
			}
		}
	}
	return access.ScopeFilter{
		All:            appScope.All,
		ZoneCascadeIDs: appScope.ZoneCascadeIDs,
		ZoneOnlyIDs:    appScope.ZoneOnlyIDs,
		SubzoneOnly:    subzones,
	}, nil
}

type accessAppLookupAdapter struct {
	appsStore applications.AppStore
	appsCache applications.AppCache
	nodes     *nodes.Service
}

func newAccessAppLookupAdapter(appsStore applications.AppStore, appsCache applications.AppCache, nodesSvc *nodes.Service) *accessAppLookupAdapter {
	return &accessAppLookupAdapter{
		appsStore: appsStore,
		appsCache: appsCache,
		nodes:     nodesSvc,
	}
}

func (a *accessAppLookupAdapter) GetApp(ctx context.Context, appID string) (access.AppInfo, error) {
	if a == nil {
		return access.AppInfo{}, access.ErrNotFound
	}
	app, err := loadCachedAppSpec(ctx, appID, a.appsStore, a.appsCache)
	if err != nil {
		if errors.Is(err, applications.ErrNotFound) {
			return access.AppInfo{}, access.ErrNotFound
		}
		return access.AppInfo{}, err
	}

	nodeHost := app.PrimaryDomain
	if a.nodes != nil && strings.TrimSpace(app.TargetNodeID) != "" {
		if nodeInfo, nodeErr := a.nodes.GetNode(ctx, app.TargetNodeID); nodeErr == nil {
			nodeHost = extractNodeHost(nodeInfo, app.PrimaryDomain)
		}
	}

	return access.AppInfo{
		AppID:         app.ID,
		TargetNodeID:  app.TargetNodeID,
		ZoneID:        app.ZoneID,
		SubzoneID:     cloneOptionalString(app.SubzoneID),
		ShortID:       deriveAppShortID(app.ID),
		PrimaryDomain: app.PrimaryDomain,
		NodeHost:      nodeHost,
	}, nil
}

type accessAuditSinkAdapter struct {
	identity identity.Service
}

func newAccessAuditSinkAdapter(identitySvc identity.Service) *accessAuditSinkAdapter {
	return &accessAuditSinkAdapter{identity: identitySvc}
}

func (a *accessAuditSinkAdapter) RecordAudit(ctx context.Context, evt access.AuditEvent) error {
	if a == nil || a.identity == nil {
		return nil
	}
	_, err := a.identity.RecordAudit(ctx, identity.RecordAuditInput{
		ActorUserID:  evt.ActorUserID,
		ActorEmail:   evt.ActorEmail,
		Action:       evt.Action,
		ResourceType: evt.ResourceType,
		ResourceID:   evt.ResourceID,
		IPAddress:    evt.IPAddress,
		UserAgent:    evt.UserAgent,
		Metadata:     evt.Metadata,
	})
	return err
}

// --- domains module adapters ---

type domainsAuthorizerAdapter struct {
	authz tenancy.Authorizer
}

func newDomainsAuthorizerAdapter(authz tenancy.Authorizer) *domainsAuthorizerAdapter {
	return &domainsAuthorizerAdapter{authz: authz}
}

func (a *domainsAuthorizerAdapter) CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return false, nil
	}
	mapped, ok := mapAppsReadWritePerm(perm)
	if !ok {
		return false, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return false, err
	}
	return a.authz.CanAccess(snap, mapped, zoneID, subzoneID), nil
}

func (a *domainsAuthorizerAdapter) AllowedScope(ctx context.Context, userID string) (domains.ScopeFilter, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return domains.ScopeFilter{}, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return domains.ScopeFilter{}, err
	}
	appScope := snapshotToAppScope(snap)
	var subzones []domains.SubzoneRef
	if len(appScope.SubzoneOnly) > 0 {
		subzones = make([]domains.SubzoneRef, len(appScope.SubzoneOnly))
		for i, ref := range appScope.SubzoneOnly {
			subzones[i] = domains.SubzoneRef{
				ZoneID:    ref.ZoneID,
				SubzoneID: ref.SubzoneID,
			}
		}
	}
	return domains.ScopeFilter{
		All:            appScope.All,
		ZoneCascadeIDs: appScope.ZoneCascadeIDs,
		ZoneOnlyIDs:    appScope.ZoneOnlyIDs,
		SubzoneOnly:    subzones,
	}, nil
}

type domainsAppScopeLookupAdapter struct {
	appsStore applications.AppStore
	appsCache applications.AppCache
}

func newDomainsAppScopeLookupAdapter(appsStore applications.AppStore, appsCache applications.AppCache) *domainsAppScopeLookupAdapter {
	return &domainsAppScopeLookupAdapter{
		appsStore: appsStore,
		appsCache: appsCache,
	}
}

func (a *domainsAppScopeLookupAdapter) GetAppScope(ctx context.Context, appID string) (domains.AppScope, error) {
	if a == nil {
		return domains.AppScope{}, domains.ErrNotFound
	}
	app, err := loadCachedAppSpec(ctx, appID, a.appsStore, a.appsCache)
	if err != nil {
		if errors.Is(err, applications.ErrNotFound) {
			return domains.AppScope{}, domains.ErrNotFound
		}
		return domains.AppScope{}, err
	}
	return domains.AppScope{
		AppID:           app.ID,
		Slug:            app.Slug,
		ZoneID:          app.ZoneID,
		SubzoneID:       cloneOptionalString(app.SubzoneID),
		NodeID:          app.TargetNodeID,
		PrimaryDomain:   app.PrimaryDomain,
		Domains:         slices.Clone(app.Domains),
		Port:            app.Port,
		ActiveReleaseID: app.ActiveReleaseID,
	}, nil
}

type domainsNodeAgentAdapter struct {
	nodes  *nodes.Service
	dialer nodes.AgentDialer
}

func newDomainsNodeAgentAdapter(nodesSvc *nodes.Service, dialer nodes.AgentDialer) *domainsNodeAgentAdapter {
	return &domainsNodeAgentAdapter{
		nodes:  nodesSvc,
		dialer: dialer,
	}
}

func (a *domainsNodeAgentAdapter) StageAndValidateNginx(
	ctx context.Context,
	nodeID string,
	req *agentv1.StageAndValidateNginxRequest,
) (*agentv1.StageAndValidateNginxResponse, error) {
	if a == nil || a.nodes == nil || a.dialer == nil || strings.TrimSpace(nodeID) == "" {
		return nil, fmt.Errorf("%w: node agent dialer unavailable", domains.ErrUnavailable)
	}
	nodeInfo, err := a.nodes.GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, nodes.ErrNotFound) {
			return nil, fmt.Errorf("%w: node %q not found", domains.ErrUnavailable, nodeID)
		}
		return nil, err
	}
	client, closeConn, err := a.dialer.Dial(ctx, nodeInfo)
	if err != nil {
		return nil, fmt.Errorf("%w: dial node %q: %v", domains.ErrUnavailable, nodeID, err)
	}
	defer func() { _ = closeConn() }()
	return client.StageAndValidateNginx(ctx, req)
}

// --- cron module adapters ---

type cronAuthorizerAdapter struct {
	authz tenancy.Authorizer
}

func newCronAuthorizerAdapter(authz tenancy.Authorizer) *cronAuthorizerAdapter {
	return &cronAuthorizerAdapter{authz: authz}
}

func (a *cronAuthorizerAdapter) CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return false, nil
	}
	mapped, ok := mapAppsReadWritePerm(perm)
	if !ok {
		return false, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return false, err
	}
	return a.authz.CanAccess(snap, mapped, zoneID, subzoneID), nil
}

func (a *cronAuthorizerAdapter) AllowedScope(ctx context.Context, userID string) (cron.ScopeFilter, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return cron.ScopeFilter{}, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return cron.ScopeFilter{}, err
	}
	appScope := snapshotToAppScope(snap)
	var subzones []cron.SubzoneRef
	if len(appScope.SubzoneOnly) > 0 {
		subzones = make([]cron.SubzoneRef, len(appScope.SubzoneOnly))
		for i, ref := range appScope.SubzoneOnly {
			subzones[i] = cron.SubzoneRef{
				ZoneID:    ref.ZoneID,
				SubzoneID: ref.SubzoneID,
			}
		}
	}
	return cron.ScopeFilter{
		All:            appScope.All,
		ZoneCascadeIDs: appScope.ZoneCascadeIDs,
		ZoneOnlyIDs:    appScope.ZoneOnlyIDs,
		SubzoneOnly:    subzones,
	}, nil
}

type cronAppScopeLookupAdapter struct {
	appsStore applications.AppStore
	appsCache applications.AppCache
}

func newCronAppScopeLookupAdapter(appsStore applications.AppStore, appsCache applications.AppCache) *cronAppScopeLookupAdapter {
	return &cronAppScopeLookupAdapter{
		appsStore: appsStore,
		appsCache: appsCache,
	}
}

func (a *cronAppScopeLookupAdapter) GetAppScope(ctx context.Context, appID string) (cron.AppScope, error) {
	if a == nil {
		return cron.AppScope{}, cron.ErrNotFound
	}
	app, err := loadCachedAppSpec(ctx, appID, a.appsStore, a.appsCache)
	if err != nil {
		if errors.Is(err, applications.ErrNotFound) {
			return cron.AppScope{}, cron.ErrNotFound
		}
		return cron.AppScope{}, err
	}
	shortID := deriveAppShortID(app.ID)
	user := "app_" + shortID
	return cron.AppScope{
		AppID:       app.ID,
		ShortID:     shortID,
		ZoneID:      app.ZoneID,
		SubzoneID:   cloneOptionalString(app.SubzoneID),
		NodeID:      app.TargetNodeID,
		WorkingDir:  "",
		Username:    user,
		GroupName:   user,
		MemoryMaxMB: int64(app.Resources.MemoryMB),
	}, nil
}

type cronNodeAgentAdapter struct {
	nodes  *nodes.Service
	dialer nodes.AgentDialer
}

func newCronNodeAgentAdapter(nodesSvc *nodes.Service, dialer nodes.AgentDialer) *cronNodeAgentAdapter {
	return &cronNodeAgentAdapter{
		nodes:  nodesSvc,
		dialer: dialer,
	}
}

func (a *cronNodeAgentAdapter) dialNode(ctx context.Context, nodeID string) (agentv1.NodeAgentServiceClient, func() error, error) {
	if a == nil || a.nodes == nil || a.dialer == nil || strings.TrimSpace(nodeID) == "" {
		return nil, nil, fmt.Errorf("%w: node agent dialer unavailable", cron.ErrUnavailable)
	}
	nodeInfo, err := a.nodes.GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, nodes.ErrNotFound) {
			return nil, nil, fmt.Errorf("%w: node %q not found", cron.ErrUnavailable, nodeID)
		}
		return nil, nil, err
	}
	client, closeConn, err := a.dialer.Dial(ctx, nodeInfo)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: dial node %q: %v", cron.ErrUnavailable, nodeID, err)
	}
	return client, closeConn, nil
}

func (a *cronNodeAgentAdapter) ApplyCronUnit(ctx context.Context, nodeID string, req *agentv1.ApplyCronUnitRequest) (*agentv1.ApplyCronUnitResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	return client.ApplyCronUnit(ctx, req)
}

func (a *cronNodeAgentAdapter) RemoveCronUnit(ctx context.Context, nodeID string, req *agentv1.RemoveCronUnitRequest) (*agentv1.RemoveCronUnitResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	return client.RemoveCronUnit(ctx, req)
}

func (a *cronNodeAgentAdapter) RunCronNow(ctx context.Context, nodeID string, req *agentv1.RunCronNowRequest) (*agentv1.RunCronNowResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	return client.RunCronNow(ctx, req)
}

// --- databases module adapters ---

type databasesAuthorizerAdapter struct {
	authz tenancy.Authorizer
}

func newDatabasesAuthorizerAdapter(authz tenancy.Authorizer) *databasesAuthorizerAdapter {
	return &databasesAuthorizerAdapter{authz: authz}
}

func (a *databasesAuthorizerAdapter) CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return false, nil
	}
	mapped, ok := mapAppsReadWritePerm(perm)
	if !ok {
		return false, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return false, err
	}
	return a.authz.CanAccess(snap, mapped, zoneID, subzoneID), nil
}

func (a *databasesAuthorizerAdapter) AllowedScope(ctx context.Context, userID string) (databases.ScopeFilter, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return databases.ScopeFilter{}, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return databases.ScopeFilter{}, err
	}
	appScope := snapshotToAppScope(snap)
	var subzones []databases.SubzoneRef
	if len(appScope.SubzoneOnly) > 0 {
		subzones = make([]databases.SubzoneRef, len(appScope.SubzoneOnly))
		for i, ref := range appScope.SubzoneOnly {
			subzones[i] = databases.SubzoneRef{
				ZoneID:    ref.ZoneID,
				SubzoneID: ref.SubzoneID,
			}
		}
	}
	return databases.ScopeFilter{
		All:            appScope.All,
		ZoneCascadeIDs: appScope.ZoneCascadeIDs,
		ZoneOnlyIDs:    appScope.ZoneOnlyIDs,
		SubzoneOnly:    subzones,
	}, nil
}

type databasesAppScopeLookupAdapter struct {
	appsStore applications.AppStore
	appsCache applications.AppCache
}

func newDatabasesAppScopeLookupAdapter(appsStore applications.AppStore, appsCache applications.AppCache) *databasesAppScopeLookupAdapter {
	return &databasesAppScopeLookupAdapter{
		appsStore: appsStore,
		appsCache: appsCache,
	}
}

func (a *databasesAppScopeLookupAdapter) GetAppScope(ctx context.Context, appID string) (databases.AppScope, error) {
	if a == nil {
		return databases.AppScope{}, databases.ErrNotFound
	}
	app, err := loadCachedAppSpec(ctx, appID, a.appsStore, a.appsCache)
	if err != nil {
		if errors.Is(err, applications.ErrNotFound) {
			return databases.AppScope{}, databases.ErrNotFound
		}
		return databases.AppScope{}, err
	}
	return databases.AppScope{
		AppID:     app.ID,
		ZoneID:    app.ZoneID,
		SubzoneID: cloneOptionalString(app.SubzoneID),
		NodeID:    app.TargetNodeID,
	}, nil
}

type databasesNodeAgentAdapter struct {
	nodes  *nodes.Service
	dialer nodes.AgentDialer
}

func newDatabasesNodeAgentAdapter(nodesSvc *nodes.Service, dialer nodes.AgentDialer) *databasesNodeAgentAdapter {
	return &databasesNodeAgentAdapter{
		nodes:  nodesSvc,
		dialer: dialer,
	}
}

func (a *databasesNodeAgentAdapter) dialNode(ctx context.Context, nodeID string) (agentv1.NodeAgentServiceClient, func() error, error) {
	if a == nil || a.nodes == nil || a.dialer == nil || strings.TrimSpace(nodeID) == "" {
		return nil, nil, fmt.Errorf("%w: node agent dialer unavailable", databases.ErrUnavailable)
	}
	nodeInfo, err := a.nodes.GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, nodes.ErrNotFound) {
			return nil, nil, fmt.Errorf("%w: node %q not found", databases.ErrUnavailable, nodeID)
		}
		return nil, nil, err
	}
	client, closeConn, err := a.dialer.Dial(ctx, nodeInfo)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: dial node %q: %v", databases.ErrUnavailable, nodeID, err)
	}
	return client, closeConn, nil
}

func mapDatabasesGRPCError(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	switch st.Code() {
	case codes.InvalidArgument:
		return fmt.Errorf("%w: %s", databases.ErrInvalidInput, st.Message())
	case codes.NotFound:
		return fmt.Errorf("%w: %s", databases.ErrNotFound, st.Message())
	case codes.PermissionDenied:
		return fmt.Errorf("%w: %s", databases.ErrForbidden, st.Message())
	case codes.AlreadyExists, codes.FailedPrecondition:
		return fmt.Errorf("%w: %s", databases.ErrConflict, st.Message())
	case codes.Unavailable, codes.DeadlineExceeded, codes.Unimplemented:
		return fmt.Errorf("%w: %s", databases.ErrUnavailable, st.Message())
	case codes.Canceled:
		return context.Canceled
	default:
		return err
	}
}

func (a *databasesNodeAgentAdapter) ProvisionDatabase(ctx context.Context, nodeID string, req *agentv1.ProvisionDatabaseRequest) (*agentv1.ProvisionDatabaseResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.ProvisionDatabase(ctx, req)
	if err != nil {
		return nil, mapDatabasesGRPCError(err)
	}
	return resp, nil
}

func (a *databasesNodeAgentAdapter) DropDatabase(ctx context.Context, nodeID string, req *agentv1.DropDatabaseRequest) (*agentv1.DropDatabaseResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.DropDatabase(ctx, req)
	if err != nil {
		return nil, mapDatabasesGRPCError(err)
	}
	return resp, nil
}

func (a *databasesNodeAgentAdapter) DumpDatabase(ctx context.Context, nodeID string, req *agentv1.DumpDatabaseRequest) (*agentv1.DumpDatabaseResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.DumpDatabase(ctx, req)
	if err != nil {
		return nil, mapDatabasesGRPCError(err)
	}
	return resp, nil
}

func (a *databasesNodeAgentAdapter) RestoreDatabase(ctx context.Context, nodeID string, req *agentv1.RestoreDatabaseRequest) (*agentv1.RestoreDatabaseResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.RestoreDatabase(ctx, req)
	if err != nil {
		return nil, mapDatabasesGRPCError(err)
	}
	return resp, nil
}

// --- backups module adapters ---

type backupsAuthorizerAdapter struct {
	authz tenancy.Authorizer
}

func newBackupsAuthorizerAdapter(authz tenancy.Authorizer) *backupsAuthorizerAdapter {
	return &backupsAuthorizerAdapter{authz: authz}
}

func mapBackupsPermission(perm string) (tenancy.Permission, bool) {
	switch perm {
	case backups.PermAppsRead:
		return tenancy.PermAppsRead, true
	case backups.PermAppsWrite:
		return tenancy.PermAppsWrite, true
	case backups.PermBackupTargetsManage:
		return tenancy.PermNodesManage, true
	default:
		return "", false
	}
}

func (a *backupsAuthorizerAdapter) CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return false, nil
	}
	mapped, ok := mapBackupsPermission(perm)
	if !ok {
		return false, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return false, err
	}
	return a.authz.CanAccess(snap, mapped, zoneID, subzoneID), nil
}

func (a *backupsAuthorizerAdapter) AllowedScope(ctx context.Context, userID string) (backups.ScopeFilter, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return backups.ScopeFilter{}, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return backups.ScopeFilter{}, err
	}
	appScope := snapshotToAppScope(snap)
	var subzones []backups.SubzoneRef
	if len(appScope.SubzoneOnly) > 0 {
		subzones = make([]backups.SubzoneRef, len(appScope.SubzoneOnly))
		for i, ref := range appScope.SubzoneOnly {
			subzones[i] = backups.SubzoneRef{
				ZoneID:    ref.ZoneID,
				SubzoneID: ref.SubzoneID,
			}
		}
	}
	return backups.ScopeFilter{
		All:            appScope.All,
		ZoneCascadeIDs: appScope.ZoneCascadeIDs,
		ZoneOnlyIDs:    appScope.ZoneOnlyIDs,
		SubzoneOnly:    subzones,
	}, nil
}

type backupsAppScopeLookupAdapter struct {
	appsStore applications.AppStore
	appsCache applications.AppCache
}

func newBackupsAppScopeLookupAdapter(appsStore applications.AppStore, appsCache applications.AppCache) *backupsAppScopeLookupAdapter {
	return &backupsAppScopeLookupAdapter{
		appsStore: appsStore,
		appsCache: appsCache,
	}
}

func (a *backupsAppScopeLookupAdapter) GetAppScope(ctx context.Context, appID string) (backups.AppScope, error) {
	if a == nil {
		return backups.AppScope{}, backups.ErrNotFound
	}
	app, err := loadCachedAppSpec(ctx, appID, a.appsStore, a.appsCache)
	if err != nil {
		if errors.Is(err, applications.ErrNotFound) {
			return backups.AppScope{}, backups.ErrNotFound
		}
		return backups.AppScope{}, err
	}
	return backups.AppScope{
		AppID:     app.ID,
		ZoneID:    app.ZoneID,
		SubzoneID: cloneOptionalString(app.SubzoneID),
		NodeID:    app.TargetNodeID,
		AppDir:    "",
	}, nil
}

type backupsNodeAgentAdapter struct {
	nodes  *nodes.Service
	dialer nodes.AgentDialer
}

func newBackupsNodeAgentAdapter(nodesSvc *nodes.Service, dialer nodes.AgentDialer) *backupsNodeAgentAdapter {
	return &backupsNodeAgentAdapter{
		nodes:  nodesSvc,
		dialer: dialer,
	}
}

func (a *backupsNodeAgentAdapter) dialNode(ctx context.Context, nodeID string) (agentv1.NodeAgentServiceClient, func() error, error) {
	if a == nil || a.nodes == nil || a.dialer == nil || strings.TrimSpace(nodeID) == "" {
		return nil, nil, fmt.Errorf("%w: node agent dialer unavailable", backups.ErrUnavailable)
	}
	nodeInfo, err := a.nodes.GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, nodes.ErrNotFound) {
			return nil, nil, fmt.Errorf("%w: node %q not found", backups.ErrUnavailable, nodeID)
		}
		return nil, nil, err
	}
	client, closeConn, err := a.dialer.Dial(ctx, nodeInfo)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: dial node %q: %v", backups.ErrUnavailable, nodeID, err)
	}
	return client, closeConn, nil
}

func mapBackupsGRPCError(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	switch st.Code() {
	case codes.InvalidArgument:
		return fmt.Errorf("%w: %s", backups.ErrInvalidInput, st.Message())
	case codes.NotFound:
		return fmt.Errorf("%w: %s", backups.ErrNotFound, st.Message())
	case codes.PermissionDenied:
		return fmt.Errorf("%w: %s", backups.ErrForbidden, st.Message())
	case codes.AlreadyExists, codes.FailedPrecondition:
		return fmt.Errorf("%w: %s", backups.ErrConflict, st.Message())
	case codes.Unavailable, codes.DeadlineExceeded, codes.Unimplemented:
		return fmt.Errorf("%w: %s", backups.ErrUnavailable, st.Message())
	case codes.Canceled:
		return context.Canceled
	default:
		return err
	}
}

func (a *backupsNodeAgentAdapter) CreateAppBackup(ctx context.Context, nodeID string, req *agentv1.CreateAppBackupRequest) (*agentv1.CreateAppBackupResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.CreateAppBackup(ctx, req)
	if err != nil {
		return nil, mapBackupsGRPCError(err)
	}
	return resp, nil
}

func (a *backupsNodeAgentAdapter) RestoreAppBackup(ctx context.Context, nodeID string, req *agentv1.RestoreAppBackupRequest) (*agentv1.RestoreAppBackupResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.RestoreAppBackup(ctx, req)
	if err != nil {
		return nil, mapBackupsGRPCError(err)
	}
	return resp, nil
}

// --- security module adapters ---

type securityAuthorizerAdapter struct {
	authz tenancy.Authorizer
}

func newSecurityAuthorizerAdapter(authz tenancy.Authorizer) *securityAuthorizerAdapter {
	return &securityAuthorizerAdapter{authz: authz}
}

func (a *securityAuthorizerAdapter) IsGlobalAdmin(ctx context.Context, userID string) (bool, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return false, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return false, err
	}
	return snap.IsGlobalAdmin(), nil
}

func (a *securityAuthorizerAdapter) CanAccess(ctx context.Context, userID, perm, zoneID string, subzoneID *string) (bool, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return false, nil
	}
	mapped, ok := mapAppsReadWritePerm(perm)
	if !ok {
		return false, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return false, err
	}
	return a.authz.CanAccess(snap, mapped, zoneID, subzoneID), nil
}

func (a *securityAuthorizerAdapter) AllowedScope(ctx context.Context, userID string) (security.ScopeFilter, error) {
	if a == nil || a.authz == nil || strings.TrimSpace(userID) == "" {
		return security.ScopeFilter{}, nil
	}
	snap, err := a.authz.ResolveSnapshot(ctx, userID)
	if err != nil {
		return security.ScopeFilter{}, err
	}
	appScope := snapshotToAppScope(snap)
	var subzones []security.SubzoneRef
	if len(appScope.SubzoneOnly) > 0 {
		subzones = make([]security.SubzoneRef, len(appScope.SubzoneOnly))
		for i, ref := range appScope.SubzoneOnly {
			subzones[i] = security.SubzoneRef{
				ZoneID:    ref.ZoneID,
				SubzoneID: ref.SubzoneID,
			}
		}
	}
	return security.ScopeFilter{
		All:            appScope.All,
		ZoneCascadeIDs: appScope.ZoneCascadeIDs,
		ZoneOnlyIDs:    appScope.ZoneOnlyIDs,
		SubzoneOnly:    subzones,
	}, nil
}

type securityAppScopeLookupAdapter struct {
	appsStore applications.AppStore
	appsCache applications.AppCache
}

func newSecurityAppScopeLookupAdapter(appsStore applications.AppStore, appsCache applications.AppCache) *securityAppScopeLookupAdapter {
	return &securityAppScopeLookupAdapter{
		appsStore: appsStore,
		appsCache: appsCache,
	}
}

func (a *securityAppScopeLookupAdapter) GetAppScope(ctx context.Context, appID string) (security.AppScope, error) {
	if a == nil {
		return security.AppScope{}, security.ErrNotFound
	}
	app, err := loadCachedAppSpec(ctx, appID, a.appsStore, a.appsCache)
	if err != nil {
		if errors.Is(err, applications.ErrNotFound) {
			return security.AppScope{}, security.ErrNotFound
		}
		return security.AppScope{}, err
	}
	return security.AppScope{
		AppID:        app.ID,
		ZoneID:       app.ZoneID,
		SubzoneID:    cloneOptionalString(app.SubzoneID),
		TargetNodeID: app.TargetNodeID,
	}, nil
}

type securityNodeAgentAdapter struct {
	nodes  *nodes.Service
	dialer nodes.AgentDialer
}

func newSecurityNodeAgentAdapter(nodesSvc *nodes.Service, dialer nodes.AgentDialer) *securityNodeAgentAdapter {
	return &securityNodeAgentAdapter{
		nodes:  nodesSvc,
		dialer: dialer,
	}
}

func (a *securityNodeAgentAdapter) dialNode(ctx context.Context, nodeID string) (agentv1.NodeAgentServiceClient, func() error, error) {
	if a == nil || a.nodes == nil || a.dialer == nil || strings.TrimSpace(nodeID) == "" {
		return nil, nil, fmt.Errorf("%w: node agent dialer unavailable", security.ErrUnavailable)
	}
	nodeInfo, err := a.nodes.GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, nodes.ErrNotFound) {
			return nil, nil, fmt.Errorf("%w: node %q not found", security.ErrUnavailable, nodeID)
		}
		return nil, nil, err
	}
	client, closeConn, err := a.dialer.Dial(ctx, nodeInfo)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: dial node %q: %v", security.ErrUnavailable, nodeID, err)
	}
	return client, closeConn, nil
}

func normalizeSecurityRPCErr(err error) error {
	if err == nil {
		return nil
	}
	if st, ok := status.FromError(err); ok && st.Code() == codes.Unimplemented {
		return fmt.Errorf("%w: %s", security.ErrUnavailable, st.Message())
	}
	return err
}

func (a *securityNodeAgentAdapter) ApplyFirewallRule(ctx context.Context, nodeID string, req *agentv1.ApplyFirewallRuleRequest) (*agentv1.ApplyFirewallRuleResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.ApplyFirewallRule(ctx, req)
	return resp, normalizeSecurityRPCErr(err)
}

func (a *securityNodeAgentAdapter) DeleteFirewallRule(ctx context.Context, nodeID string, req *agentv1.DeleteFirewallRuleRequest) (*agentv1.DeleteFirewallRuleResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.DeleteFirewallRule(ctx, req)
	return resp, normalizeSecurityRPCErr(err)
}

func (a *securityNodeAgentAdapter) ListFail2BanJails(ctx context.Context, nodeID string, req *agentv1.ListFail2BanJailsRequest) (*agentv1.ListFail2BanJailsResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.ListFail2BanJails(ctx, req)
	return resp, normalizeSecurityRPCErr(err)
}

func (a *securityNodeAgentAdapter) UnbanIP(ctx context.Context, nodeID string, req *agentv1.UnbanIPRequest) (*agentv1.UnbanIPResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.UnbanIP(ctx, req)
	return resp, normalizeSecurityRPCErr(err)
}

func (a *securityNodeAgentAdapter) ListHostServices(ctx context.Context, nodeID string, req *agentv1.ListHostServicesRequest) (*agentv1.ListHostServicesResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.ListHostServices(ctx, req)
	return resp, normalizeSecurityRPCErr(err)
}

func (a *securityNodeAgentAdapter) ManageHostService(ctx context.Context, nodeID string, req *agentv1.ManageHostServiceRequest) (*agentv1.ManageHostServiceResponse, error) {
	client, closeConn, err := a.dialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.ManageHostService(ctx, req)
	return resp, normalizeSecurityRPCErr(err)
}

type securityAuditSinkAdapter struct {
	identity identity.Service
}

func newSecurityAuditSinkAdapter(identitySvc identity.Service) *securityAuditSinkAdapter {
	return &securityAuditSinkAdapter{identity: identitySvc}
}

func (a *securityAuditSinkAdapter) RecordAudit(ctx context.Context, evt security.AuditEvent) error {
	if a == nil || a.identity == nil {
		return nil
	}
	_, err := a.identity.RecordAudit(ctx, identity.RecordAuditInput{
		ActorUserID:  evt.ActorUserID,
		ActorEmail:   evt.ActorEmail,
		Action:       evt.Action,
		ResourceType: evt.ResourceType,
		ResourceID:   evt.ResourceID,
		Metadata:     evt.Metadata,
	})
	return err
}

// --- identity 2FA login adapter ---

type identityTwoFactorAdapter struct {
	securitySvc *security.Service
}

func newIdentityTwoFactorAdapter(securitySvc *security.Service) *identityTwoFactorAdapter {
	return &identityTwoFactorAdapter{securitySvc: securitySvc}
}

func (a *identityTwoFactorAdapter) VerifyLoginChallenge(ctx context.Context, userID, code string) (bool, bool, error) {
	if a == nil || a.securitySvc == nil {
		return false, false, nil
	}
	st, err := a.securitySvc.Get2FAStatus(ctx, httpkit.Principal{UserID: userID})
	if err != nil {
		return false, false, err
	}
	if !st.Enabled {
		return false, false, nil
	}
	if strings.TrimSpace(code) == "" {
		return true, false, nil
	}
	_, err = a.securitySvc.VerifyUserChallenge(ctx, userID, code)
	if err != nil {
		if errors.Is(err, security.ErrInvalidCode) {
			return true, false, nil
		}
		return true, false, err
	}
	return true, true, nil
}
