package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	"github.com/hosting-panel/hosting-panel/internal/modules/backups"
	"github.com/hosting-panel/hosting-panel/internal/modules/cron"
	"github.com/hosting-panel/hosting-panel/internal/modules/databases"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Compile-time checks verifying cron, databases, and backups adapters.
var (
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
)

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
