package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/access"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/domains"
	"github.com/hosting-panel/hosting-panel/internal/modules/files"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/modules/security"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Compile-time checks verifying files, access, domains, and security adapters.
var (
	_ files.Authorizer        = (*filesAuthorizerAdapter)(nil)
	_ files.AppLookup         = (*filesAppLookupAdapter)(nil)
	_ files.AgentDialer       = (*nodeAgentDialerAdapter)(nil)
	_ files.AuditSink         = (*filesAuditSinkAdapter)(nil)
	_ access.Authorizer       = (*accessAuthorizerAdapter)(nil)
	_ access.AppLookup        = (*accessAppLookupAdapter)(nil)
	_ access.AgentDialer      = (*nodeAgentDialerAdapter)(nil)
	_ access.AuditSink        = (*accessAuditSinkAdapter)(nil)
	_ domains.Authorizer      = (*domainsAuthorizerAdapter)(nil)
	_ domains.AppScopeLookup  = (*domainsAppScopeLookupAdapter)(nil)
	_ domains.NodeAgentPort   = (*domainsNodeAgentAdapter)(nil)
	_ security.Authorizer     = (*securityAuthorizerAdapter)(nil)
	_ security.AppScopeLookup = (*securityAppScopeLookupAdapter)(nil)
	_ security.NodeAgentPort  = (*securityNodeAgentAdapter)(nil)
	_ security.AuditSink      = (*securityAuditSinkAdapter)(nil)
)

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
			return nil, nil, fmt.Errorf("%w: node %q not found", security.ErrNotFound, nodeID)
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

const (
	hostServicesListRPCTimeout   = 8 * time.Second
	hostServicesManageRPCTimeout = 30 * time.Second
)

func (a *securityNodeAgentAdapter) ListHostServices(ctx context.Context, nodeID string, req *agentv1.ListHostServicesRequest) (*agentv1.ListHostServicesResponse, error) {
	rpcCtx, cancel := context.WithTimeout(ctx, hostServicesListRPCTimeout)
	defer cancel()
	client, closeConn, err := a.dialNode(rpcCtx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.ListHostServices(rpcCtx, req)
	return resp, normalizeSecurityRPCErr(err)
}

func (a *securityNodeAgentAdapter) ManageHostService(ctx context.Context, nodeID string, req *agentv1.ManageHostServiceRequest) (*agentv1.ManageHostServiceResponse, error) {
	rpcCtx, cancel := context.WithTimeout(ctx, hostServicesManageRPCTimeout)
	defer cancel()
	client, closeConn, err := a.dialNode(rpcCtx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.ManageHostService(rpcCtx, req)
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
