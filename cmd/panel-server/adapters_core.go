package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	identityhttp "github.com/hosting-panel/hosting-panel/internal/modules/identity/http"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/security"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/hosting-panel/hosting-panel/internal/services/orchestrator"
)

// Compile-time checks verifying core identity, applications, and workflows adapters.
var (
	_ applications.Authorizer          = (*appsAuthorizerAdapter)(nil)
	_ applications.QuotaChecker        = (*appQuotaAdapter)(nil)
	_ applications.NodeLookup          = (*appNodeLookupAdapter)(nil)
	_ applications.RuntimeCatalog      = (*appRuntimeCatalogAdapter)(nil)
	_ applications.NginxDecommissioner = (*appNginxDecommissionerAdapter)(nil)
	_ workflows.Authorizer             = (*workflowsAuthorizerAdapter)(nil)
	_ workflows.AppLookup              = (*workflowAppLookupAdapter)(nil)
	_ workflows.ReleaseLookup          = (*workflowReleaseLookupAdapter)(nil)
)

// --- Shared cross-module adapter helpers ---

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

type activeReleaseReader interface {
	GetActiveRelease(ctx context.Context, appID string) (orchestrator.ReleaseRecord, bool, error)
}

// --- identity audit & 2FA adapters ---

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

// newAddonPermissionChecker bridges internal/core/addons HTTP permission checks to tenancy.Authorizer.
// Global-only admin permissions (e.g. addons:manage, nodes:manage, runtimes:manage, zones:manage)
// strictly require global_admin; scoped permissions verify explicit zone/subzone query targets when
// present or check effective permissions when unscoped (fail-closed by default).
func newAddonPermissionChecker(authz tenancy.Authorizer) addons.PermissionChecker {
	return func(ctx context.Context, r *http.Request, permission string) (bool, error) {
		if authz == nil {
			return false, nil
		}
		principal, ok := httpkit.PrincipalFromContext(ctx)
		if !ok || strings.TrimSpace(principal.UserID) == "" {
			return false, nil
		}
		perm := tenancy.Permission(strings.TrimSpace(permission))
		if !perm.IsValid() {
			return false, nil
		}
		snap, err := authz.ResolveSnapshot(ctx, principal.UserID)
		if err != nil {
			return false, err
		}

		// If the request explicitly scopes a target zone/subzone, evaluate strictly within that scope.
		if r != nil && r.URL != nil {
			zoneID := strings.TrimSpace(r.URL.Query().Get("zone_id"))
			subzoneRaw := strings.TrimSpace(r.URL.Query().Get("subzone_id"))
			if zoneID != "" || subzoneRaw != "" {
				var subzonePtr *string
				if subzoneRaw != "" {
					subzonePtr = &subzoneRaw
				}
				return authz.CanAccess(snap, perm, zoneID, subzonePtr), nil
			}
		}

		if authz.CanAccess(snap, perm, "", nil) {
			return true, nil
		}

		// Global-only management permissions never fall back to scoped role bindings.
		switch perm {
		case tenancy.PermAddonsManage, tenancy.PermNodesManage, tenancy.PermRuntimesManage, tenancy.PermZonesManage:
			return false, nil
		}

		// For non-global addon routes (e.g. scoped addon permissions registered with RegisterPermissionWithRoles),
		// allow callers whose effective permission set includes perm.
		return slices.Contains(tenancy.EffectivePermissions(snap), string(perm)), nil
	}
}

// newAddonUserPermissionsResolver resolves the authenticated caller's effective permission
// set for GET /api/v1/ui/manifest slot filtering.
func newAddonUserPermissionsResolver(authz tenancy.Authorizer) addons.UserPermissionsResolver {
	return func(ctx context.Context, _ *http.Request) ([]string, error) {
		if authz == nil {
			return nil, nil
		}
		principal, ok := httpkit.PrincipalFromContext(ctx)
		if !ok || strings.TrimSpace(principal.UserID) == "" {
			return nil, nil
		}
		snap, err := authz.ResolveSnapshot(ctx, principal.UserID)
		if err != nil {
			return nil, err
		}
		return tenancy.EffectivePermissions(snap), nil
	}
}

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
