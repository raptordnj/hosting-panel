package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/access"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/domains"
	"github.com/hosting-panel/hosting-panel/internal/modules/files"
	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
	hostinghttp "github.com/hosting-panel/hosting-panel/internal/modules/hosting/http"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	identityhttp "github.com/hosting-panel/hosting-panel/internal/modules/identity/http"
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
	_ security.Authorizer          = (*securityAuthorizerAdapter)(nil)
	_ security.AppScopeLookup      = (*securityAppScopeLookupAdapter)(nil)
	_ security.NodeAgentPort       = (*securityNodeAgentAdapter)(nil)
	_ security.AuditSink           = (*securityAuditSinkAdapter)(nil)
	_ hosting.ResourceAgentGateway = (*hostingResourceAgentAdapter)(nil)
	_ hosting.BackupStreamGateway  = (*hostingBackupStreamAdapter)(nil)
	_ hosting.UserFileManagerGateway = (*hostingFileManagerAdapter)(nil)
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

// --- cPanel/WHM hosting module adapters ---

func newHostingGlobalAdminChecker(authz tenancy.Authorizer) hostinghttp.GlobalAdminChecker {
	return func(ctx context.Context, userID string) (bool, error) {
		if authz == nil || strings.TrimSpace(userID) == "" {
			return false, nil
		}
		snap, err := authz.ResolveSnapshot(ctx, userID)
		if err != nil {
			return false, err
		}
		return snap.IsGlobalAdmin(), nil
	}
}

func newHostingCallerExtractor() hostinghttp.CallerContextExtractor {
	return func(ctx context.Context) (hostinghttp.CallerContext, bool) {
		user, ok := identityhttp.UserFromContext(ctx)
		if !ok {
			return hostinghttp.CallerContext{}, false
		}
		var sessPtr *identity.Session
		if sess, hasSess := identityhttp.SessionFromContext(ctx); hasSess {
			s := sess.Clone()
			sessPtr = &s
		}
		return hostinghttp.CallerContext{
			User:    user,
			Session: sessPtr,
		}, true
	}
}

type hostingResourceAgentAdapter struct {
	nodes  *nodes.Service
	dialer nodes.AgentDialer
}

func newHostingResourceAgentAdapter(nodesSvc *nodes.Service, dialer nodes.AgentDialer) *hostingResourceAgentAdapter {
	return &hostingResourceAgentAdapter{
		nodes:  nodesSvc,
		dialer: dialer,
	}
}

func (a *hostingResourceAgentAdapter) dial(ctx context.Context, nodeID string) (agentv1.NodeAgentServiceClient, func() error, error) {
	if a == nil || a.nodes == nil || a.dialer == nil || strings.TrimSpace(nodeID) == "" {
		return nil, nil, fmt.Errorf("hosting agent dialer unavailable for node %q", nodeID)
	}
	nodeInfo, err := a.nodes.GetNode(ctx, nodeID)
	if err != nil {
		return nil, nil, err
	}
	return a.dialer.Dial(ctx, nodeInfo)
}

func mapHostingDBEngineProto(engine string) agentv1.DatabaseEngine {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "postgres", "postgresql":
		return agentv1.DatabaseEngine_DATABASE_ENGINE_POSTGRESQL
	case "mysql":
		return agentv1.DatabaseEngine_DATABASE_ENGINE_MYSQL
	case "mariadb":
		return agentv1.DatabaseEngine_DATABASE_ENGINE_MARIADB
	default:
		return agentv1.DatabaseEngine_DATABASE_ENGINE_UNSPECIFIED
	}
}

func mapHostingBackupKindProto(kind string) agentv1.HostingBackupKind {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "home":
		return agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_HOME
	case "databases":
		return agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_DATABASES
	default:
		return agentv1.HostingBackupKind_HOSTING_BACKUP_KIND_FULL
	}
}

func (a *hostingResourceAgentAdapter) ProvisionUserDatabase(ctx context.Context, req hosting.AgentProvisionUserDatabaseInput) error {
	client, closeConn, err := a.dial(ctx, req.NodeID)
	if err != nil {
		return err
	}
	defer func() { _ = closeConn() }()
	_, err = client.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
		AccountId:      req.AccountID,
		Username:       req.Username,
		Engine:         mapHostingDBEngineProto(req.Engine),
		DatabaseName:   req.DatabaseName,
		DbUsername:     req.DBUsername,
		DbPassword:     req.DBPassword,
		MaxConnections: int32(req.MaxConnections),
		Privileges:     req.Privileges,
		Drop:           req.Drop,
		DropUser:       req.DropUser,
	})
	return err
}

func (a *hostingResourceAgentAdapter) DropUserDBUser(ctx context.Context, req hosting.AgentDropUserDBUserInput) error {
	client, closeConn, err := a.dial(ctx, req.NodeID)
	if err != nil {
		return err
	}
	defer func() { _ = closeConn() }()
	_, err = client.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
		AccountId:  req.AccountID,
		Username:   req.Username,
		Engine:     mapHostingDBEngineProto(req.Engine),
		DbUsername: req.DBUsername,
		DropUser:   true,
	})
	return err
}

func (a *hostingResourceAgentAdapter) RevokeUserDBPrivileges(ctx context.Context, req hosting.AgentRevokeUserDBPrivilegesInput) error {
	client, closeConn, err := a.dial(ctx, req.NodeID)
	if err != nil {
		return err
	}
	defer func() { _ = closeConn() }()
	_, err = client.ProvisionUserDatabase(ctx, &agentv1.ProvisionUserDatabaseRequest{
		AccountId:        req.AccountID,
		Username:         req.Username,
		Engine:           mapHostingDBEngineProto(req.Engine),
		DatabaseName:     req.DatabaseName,
		DbUsername:       req.DBUsername,
		RevokePrivileges: true,
	})
	return err
}

func (a *hostingResourceAgentAdapter) ProvisionValkeyACL(ctx context.Context, req hosting.AgentProvisionValkeyACLInput) (hosting.AgentProvisionValkeyACLResult, error) {
	client, closeConn, err := a.dial(ctx, req.NodeID)
	if err != nil {
		return hosting.AgentProvisionValkeyACLResult{}, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.ProvisionValkeyACL(ctx, &agentv1.ProvisionValkeyACLRequest{
		AccountId: req.AccountID,
		Username:  req.Username,
		Password:  req.Password,
		KeyPrefix: req.KeyPrefix,
		Enabled:   req.Enabled,
		Remove:    req.Remove,
		Host:      req.Host,
		Port:      int32(req.Port),
	})
	if err != nil {
		return hosting.AgentProvisionValkeyACLResult{}, err
	}
	return hosting.AgentProvisionValkeyACLResult{
		Host:      resp.GetHost(),
		Port:      int(resp.GetPort()),
		KeyPrefix: resp.GetKeyPrefix(),
		ACLSaved:  resp.GetAclSaved(),
	}, nil
}

func (a *hostingResourceAgentAdapter) SyncUserFTPAccount(ctx context.Context, req hosting.AgentSyncFTPAccountInput) error {
	client, closeConn, err := a.dial(ctx, req.NodeID)
	if err != nil {
		return err
	}
	defer func() { _ = closeConn() }()
	_, err = client.ManageHostingFTPAccount(ctx, &agentv1.ManageHostingFTPAccountRequest{
		Username:     req.Username,
		Uid:          int32(req.LinuxUID),
		Gid:          int32(req.LinuxGID),
		Login:        req.Login,
		HomeRelpath:  req.HomeRelpath,
		PasswordHash: req.PasswordHash,
		Suspended:    req.Suspended,
		Remove:       false,
	})
	return err
}

func (a *hostingResourceAgentAdapter) RemoveUserFTPAccount(ctx context.Context, nodeID, username, login string) error {
	client, closeConn, err := a.dial(ctx, nodeID)
	if err != nil {
		return err
	}
	defer func() { _ = closeConn() }()
	_, err = client.ManageHostingFTPAccount(ctx, &agentv1.ManageHostingFTPAccountRequest{
		Username: username,
		Login:    login,
		Remove:   true,
	})
	return err
}

func (a *hostingResourceAgentAdapter) ApplyUserCronJob(ctx context.Context, req hosting.AgentApplyUserCronJobInput) error {
	client, closeConn, err := a.dial(ctx, req.NodeID)
	if err != nil {
		return err
	}
	defer func() { _ = closeConn() }()
	_, err = client.ManageHostingCronJob(ctx, &agentv1.ManageHostingCronJobRequest{
		Username:    req.Username,
		Uid:         int32(req.LinuxUID),
		Gid:         int32(req.LinuxGID),
		JobId:       req.JobID,
		Name:        req.Name,
		Schedule:    req.Schedule,
		CommandArgv: req.CommandArgv,
		Enabled:     req.Enabled,
		Remove:      false,
	})
	return err
}

func (a *hostingResourceAgentAdapter) RemoveUserCronJob(ctx context.Context, nodeID, username, jobID string) error {
	client, closeConn, err := a.dial(ctx, nodeID)
	if err != nil {
		return err
	}
	defer func() { _ = closeConn() }()
	_, err = client.ManageHostingCronJob(ctx, &agentv1.ManageHostingCronJobRequest{
		Username: username,
		JobId:    jobID,
		Remove:   true,
	})
	return err
}

func (a *hostingResourceAgentAdapter) RunAccountBackup(ctx context.Context, req hosting.AgentRunAccountBackupInput) (hosting.AgentRunAccountBackupResult, error) {
	client, closeConn, err := a.dial(ctx, req.NodeID)
	if err != nil {
		return hosting.AgentRunAccountBackupResult{}, err
	}
	defer func() { _ = closeConn() }()

	dbs := make([]*agentv1.BackupDatabaseSpec, 0, len(req.Databases))
	for _, d := range req.Databases {
		dbs = append(dbs, &agentv1.BackupDatabaseSpec{
			Engine:       mapHostingDBEngineProto(d.Engine),
			DatabaseName: d.DBName,
		})
	}
	resp, err := client.RunAccountBackup(ctx, &agentv1.RunAccountBackupRequest{
		AccountId:     req.AccountID,
		BackupId:      req.BackupID,
		Username:      req.Username,
		Uid:           int32(req.LinuxUID),
		Kind:          mapHostingBackupKindProto(req.Kind),
		Databases:     dbs,
		LocalDestPath: req.LocalDestPath,
		EncryptionKey: req.EncryptionKey,
		AadMetadata: &agentv1.HostingBackupAAD{
			AccountId: req.AccountID,
			Username:  req.Username,
			Aad:       req.AAD,
		},
	})
	if err != nil {
		return hosting.AgentRunAccountBackupResult{}, err
	}
	return hosting.AgentRunAccountBackupResult{
		StoragePath: resp.GetStoragePath(),
		SizeBytes:   resp.GetSizeBytes(),
		SHA256:      resp.GetSha256(),
	}, nil
}

func (a *hostingResourceAgentAdapter) RestoreAccountBackup(ctx context.Context, req hosting.AgentRestoreAccountBackupInput) error {
	client, closeConn, err := a.dial(ctx, req.NodeID)
	if err != nil {
		return err
	}
	defer func() { _ = closeConn() }()

	dbs := make([]*agentv1.BackupDatabaseSpec, 0, len(req.Databases))
	for _, d := range req.Databases {
		dbs = append(dbs, &agentv1.BackupDatabaseSpec{
			Engine:       mapHostingDBEngineProto(d.Engine),
			DatabaseName: d.DBName,
		})
	}
	_, err = client.RestoreAccountBackup(ctx, &agentv1.RestoreAccountBackupRequest{
		AccountId:      req.AccountID,
		BackupId:       req.BackupID,
		Username:       req.Username,
		Uid:            int32(req.LinuxUID),
		Gid:            int32(req.LinuxGID),
		Kind:           mapHostingBackupKindProto(req.Kind),
		StoragePath:    req.StoragePath,
		Databases:      dbs,
		EncryptionKey:  req.EncryptionKey,
		ExpectedSha256: req.ExpectedSHA256,
		AadMetadata: &agentv1.HostingBackupAAD{
			AccountId: req.AccountID,
			Username:  req.Username,
			Aad:       req.AAD,
		},
	})
	return err
}

type hostingBackupStreamAdapter struct {
	nodes  *nodes.Service
	dialer nodes.AgentDialer
}

func newHostingBackupStreamAdapter(nodesSvc *nodes.Service, dialer nodes.AgentDialer) *hostingBackupStreamAdapter {
	return &hostingBackupStreamAdapter{
		nodes:  nodesSvc,
		dialer: dialer,
	}
}

func (a *hostingBackupStreamAdapter) OpenEncryptedBackup(ctx context.Context, nodeID, storagePath string) (io.ReadCloser, error) {
	raw := strings.TrimSpace(storagePath)
	if raw == "" || strings.ContainsAny(raw, "\x00\n\r\\") {
		return nil, fmt.Errorf("%w: invalid backup storage path", hosting.ErrForbidden)
	}
	clean := filepath.Clean(raw)
	if clean != raw {
		return nil, fmt.Errorf("%w: backup storage path must be a clean absolute path", hosting.ErrForbidden)
	}
	prefix := filepath.Clean(hosting.AccountBackupRootDir) + "/"
	rest, ok := strings.CutPrefix(clean, prefix)
	if !ok {
		return nil, fmt.Errorf("%w: backup storage path outside allowed root", hosting.ErrForbidden)
	}
	username, filePart, hasSlash := strings.Cut(rest, "/")
	if !hasSlash || username == "" || filePart == "" {
		return nil, fmt.Errorf("%w: backup storage path must target an account archive", hosting.ErrForbidden)
	}
	if _, err := hosting.ValidateUsername(username); err != nil {
		return nil, fmt.Errorf("%w: invalid backup account username", hosting.ErrForbidden)
	}
	if a == nil || a.nodes == nil || a.dialer == nil || strings.TrimSpace(nodeID) == "" {
		return nil, fmt.Errorf("hosting backup stream dialer unavailable for node %q", nodeID)
	}

	nodeInfo, err := a.nodes.GetNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	client, closeConn, err := a.dialer.Dial(ctx, nodeInfo)
	if err != nil {
		return nil, err
	}

	streamCtx, cancel := context.WithCancel(ctx)
	stream, err := client.StreamAccountBackup(streamCtx, &agentv1.StreamAccountBackupRequest{
		Username:    username,
		StoragePath: clean,
	})
	if err != nil {
		cancel()
		_ = closeConn()
		return nil, err
	}

	// Prime the first chunk so immediate gRPC validation/NotFound/PermissionDenied errors
	// surface directly from OpenEncryptedBackup without leaving an idle pipe goroutine.
	firstChunk, err := stream.Recv()
	if err != nil {
		cancel()
		_ = closeConn()
		if errors.Is(err, io.EOF) {
			return io.NopCloser(bytes.NewReader(nil)), nil
		}
		return nil, err
	}
	if firstChunk.GetEof() {
		cancel()
		_ = closeConn()
		return io.NopCloser(bytes.NewReader(firstChunk.GetData())), nil
	}

	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer func() {
			cancel()
			_ = closeConn()
			close(done)
		}()
		if data := firstChunk.GetData(); len(data) > 0 {
			if _, werr := pw.Write(data); werr != nil {
				return
			}
		}
		for {
			chunk, rerr := stream.Recv()
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					_ = pw.Close()
				} else {
					_ = pw.CloseWithError(rerr)
				}
				return
			}
			if data := chunk.GetData(); len(data) > 0 {
				if _, werr := pw.Write(data); werr != nil {
					return
				}
			}
			if chunk.GetEof() {
				_ = pw.Close()
				return
			}
		}
	}()

	return &grpcBackupStreamReader{
		pr:     pr,
		cancel: cancel,
		done:   done,
	}, nil
}

type grpcBackupStreamReader struct {
	pr     *io.PipeReader
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func (r *grpcBackupStreamReader) Read(p []byte) (int, error) {
	return r.pr.Read(p)
}

func (r *grpcBackupStreamReader) Close() error {
	var err error
	r.once.Do(func() {
		r.cancel()
		err = r.pr.Close()
		<-r.done
	})
	return err
}

type hostingFileManagerAdapter struct {
	nodes  *nodes.Service
	dialer nodes.AgentDialer
}

func newHostingFileManagerAdapter(nodesSvc *nodes.Service, dialer nodes.AgentDialer) *hostingFileManagerAdapter {
	return &hostingFileManagerAdapter{
		nodes:  nodesSvc,
		dialer: dialer,
	}
}

func (a *hostingFileManagerAdapter) dial(ctx context.Context, nodeID string) (agentv1.NodeAgentServiceClient, func() error, error) {
	if a == nil || a.nodes == nil || a.dialer == nil || strings.TrimSpace(nodeID) == "" {
		return nil, nil, fmt.Errorf("hosting file manager dialer unavailable for node %q", nodeID)
	}
	nodeInfo, err := a.nodes.GetNode(ctx, nodeID)
	if err != nil {
		return nil, nil, err
	}
	return a.dialer.Dial(ctx, nodeInfo)
}

func (a *hostingFileManagerAdapter) ListDir(ctx context.Context, nodeID, username string, uid int, relPath string) ([]hosting.UserFileEntry, error) {
	client, closeConn, err := a.dial(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.ManageHostingFiles(ctx, &agentv1.ManageHostingFilesRequest{
		Op:       agentv1.HostingFileOp_HOSTING_FILE_OP_LIST_DIR,
		Username: username,
		Uid:      int32(uid),
		Gid:      int32(uid),
		RelPath:  relPath,
	})
	if err != nil {
		return nil, err
	}
	out := make([]hosting.UserFileEntry, 0, len(resp.GetEntries()))
	for _, e := range resp.GetEntries() {
		out = append(out, hosting.UserFileEntry{
			Path:       e.GetRelPath(),
			IsDir:      e.GetIsDir(),
			SizeBytes:  e.GetSizeBytes(),
			Mode:       e.GetModeOctal(),
			ModifiedAt: time.UnixMilli(e.GetModTimeUnixMs()).UTC(),
		})
	}
	return out, nil
}

func (a *hostingFileManagerAdapter) ReadFile(ctx context.Context, nodeID, username string, uid int, relPath string) ([]byte, error) {
	client, closeConn, err := a.dial(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeConn() }()
	resp, err := client.ManageHostingFiles(ctx, &agentv1.ManageHostingFilesRequest{
		Op:       agentv1.HostingFileOp_HOSTING_FILE_OP_READ_FILE,
		Username: username,
		Uid:      int32(uid),
		Gid:      int32(uid),
		RelPath:  relPath,
	})
	if err != nil {
		return nil, err
	}
	return resp.GetContent(), nil
}

func (a *hostingFileManagerAdapter) WriteFile(ctx context.Context, nodeID, username string, uid int, relPath string, data []byte) error {
	client, closeConn, err := a.dial(ctx, nodeID)
	if err != nil {
		return err
	}
	defer func() { _ = closeConn() }()
	_, err = client.ManageHostingFiles(ctx, &agentv1.ManageHostingFilesRequest{
		Op:       agentv1.HostingFileOp_HOSTING_FILE_OP_WRITE_FILE,
		Username: username,
		Uid:      int32(uid),
		Gid:      int32(uid),
		RelPath:  relPath,
		Content:  data,
	})
	return err
}

func (a *hostingFileManagerAdapter) DeleteEntry(ctx context.Context, nodeID, username string, uid int, relPath string) error {
	client, closeConn, err := a.dial(ctx, nodeID)
	if err != nil {
		return err
	}
	defer func() { _ = closeConn() }()
	_, err = client.ManageHostingFiles(ctx, &agentv1.ManageHostingFilesRequest{
		Op:       agentv1.HostingFileOp_HOSTING_FILE_OP_DELETE_ENTRY,
		Username: username,
		Uid:      int32(uid),
		Gid:      int32(uid),
		RelPath:  relPath,
	})
	return err
}

type hostingNodeDirectoryAdapter struct {
	nodesSvc *nodes.Service
}

func newHostingNodeDirectoryAdapter(nodesSvc *nodes.Service) *hostingNodeDirectoryAdapter {
	return &hostingNodeDirectoryAdapter{nodesSvc: nodesSvc}
}

func (a *hostingNodeDirectoryAdapter) ListHostingNodes(ctx context.Context) ([]hosting.HostingNode, error) {
	if a == nil || a.nodesSvc == nil {
		return nil, nil
	}
	list, err := a.nodesSvc.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]hosting.HostingNode, 0, len(list))
	for _, n := range list {
		out = append(out, hosting.HostingNode{
			ID:     n.ID,
			Name:   n.Name,
			Status: string(n.Status),
		})
	}
	return out, nil
}
