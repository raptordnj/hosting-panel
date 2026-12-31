package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/hosting-panel/hosting-panel/pkg/sdk/addonrpc"
)

const (
	deployImageTimeout      = 5 * time.Minute
	deployDockerfileTimeout = 10 * time.Minute
	deployComposeTimeout    = 5 * time.Minute
	installEngineTimeout    = 10 * time.Minute
	lifecycleTimeout        = 2 * time.Minute
	inspectTimeout          = 30 * time.Second
	logsTimeout             = 60 * time.Second
	execTimeoutPad          = 10 * time.Second
	volumesTimeout          = 60 * time.Second
)

// DockerAppsAddon implements the Tier-2 out-of-process Docker Apps addon.
type DockerAppsAddon struct {
	mu           sync.RWMutex
	host         sdk.HostServices
	store        AppStore
	cache        *addonCache
	broker       *addonrpc.HostBrokerClient
	sealer       SecretSealer
	dbDSN        string
	brokerSocket string
	started      bool
	startedAt    time.Time
}

var (
	_ sdk.Addon             = (*DockerAppsAddon)(nil)
	_ sdk.MigrationProvider = (*DockerAppsAddon)(nil)
)

// NewDockerAppsAddon constructs a fresh DockerAppsAddon with in-memory defaults
// until Init configures PostgreSQL and/or HostBrokerService.
func NewDockerAppsAddon() *DockerAppsAddon {
	ephemeral, err := newEphemeralAESGCMSealer()
	if err != nil {
		panic(err)
	}
	return &DockerAppsAddon{
		store:  newMemStore(),
		cache:  newAddonCache(nil),
		sealer: ephemeral,
	}
}

// SetBrokerClient overrides the HostBrokerClient (and switches secret encryption to the broker).
// Primarily intended for unit and integration tests.
func (a *DockerAppsAddon) SetBrokerClient(client *addonrpc.HostBrokerClient) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.broker = client
	if client != nil {
		a.sealer = &brokerSecretSealer{broker: client}
	} else {
		if ep, err := newEphemeralAESGCMSealer(); err == nil {
			a.sealer = ep
		}
	}
}

// SetStore overrides the underlying AppStore (primarily for spy/cache-hit unit tests).
func (a *DockerAppsAddon) SetStore(store AppStore) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if store != nil {
		a.store = store
	}
}

// Init injects HostServices, opens the isolated PostgreSQL pool when db_dsn is supplied
// (falling back to thread-safe memory store when empty), and dials HostBrokerService if configured.
func (a *DockerAppsAddon) Init(ctx context.Context, host sdk.HostServices) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	dbDSN := ""
	if host.Config != nil {
		dbDSN = strings.TrimSpace(host.Config.GetString("db_dsn", ""))
	}
	if dbDSN == "" {
		dbDSN = strings.TrimSpace(os.Getenv(addonrpc.EnvDBDSN))
	}
	brokerSock := addonrpc.HostBrokerSocketFromHost(host)

	var newStore AppStore
	if dbDSN != "" {
		pg, err := newPGStore(ctx, dbDSN)
		if err != nil {
			return err
		}
		newStore = pg
	} else {
		newStore = newMemStore()
	}

	var newBroker *addonrpc.HostBrokerClient
	var newSealer SecretSealer
	if brokerSock != "" {
		cli, err := addonrpc.DialHostBroker(ctx, brokerSock)
		if err != nil {
			newStore.Close()
			return fmt.Errorf("docker-apps: dial host broker: %w", err)
		}
		newBroker = cli
		newSealer = &brokerSecretSealer{broker: cli}
	} else {
		ep, err := newEphemeralAESGCMSealer()
		if err != nil {
			newStore.Close()
			return err
		}
		newSealer = ep
	}

	a.mu.Lock()
	oldStore := a.store
	oldBroker := a.broker
	a.host = host
	a.dbDSN = dbDSN
	a.brokerSocket = brokerSock
	a.store = newStore
	a.cache = newAddonCache(host.Cache)
	a.broker = newBroker
	a.sealer = newSealer
	a.mu.Unlock()

	if oldStore != nil && oldStore != newStore {
		oldStore.Close()
	}
	if oldBroker != nil && oldBroker != newBroker {
		_ = oldBroker.Close()
	}
	return nil
}

// Start marks the addon active idempotently.
func (a *DockerAppsAddon) Start(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.started {
		return nil
	}
	a.started = true
	a.startedAt = time.Now().UTC()
	if a.host.Logger != nil {
		a.host.Logger.Info(
			"docker-apps addon started",
			"storage", a.store.StorageMode(),
			"broker_connected", a.broker != nil,
		)
	}
	return nil
}

// Stop marks the addon stopped idempotently and releases DB/broker resources cleanly.
func (a *DockerAppsAddon) Stop(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	a.mu.Lock()
	if !a.started {
		a.mu.Unlock()
		return nil
	}
	a.started = false
	broker := a.broker
	store := a.store
	// Only close postgres pool & broker when stopping; keep memStore intact for inspection.
	if store != nil && store.StorageMode() == "postgres" {
		a.store = newMemStore()
	} else {
		store = nil
	}
	if broker != nil && a.brokerSocket != "" {
		a.broker = nil
	} else {
		broker = nil
	}
	a.mu.Unlock()

	if store != nil {
		store.Close()
	}
	if broker != nil {
		_ = broker.Close()
	}
	return nil
}

// Health reports the runtime health of the Docker Apps addon.
func (a *DockerAppsAddon) Health(ctx context.Context) sdk.HealthStatus {
	now := time.Now().UTC()
	a.mu.RLock()
	started := a.started
	store := a.store
	brokerConnected := a.broker != nil
	a.mu.RUnlock()

	if !started {
		return sdk.HealthStatus{
			State:     sdk.HealthUnknown,
			Message:   "docker-apps addon is not started",
			CheckedAt: now,
		}
	}

	storageMode := "memory"
	appsCount := 0
	if store != nil {
		storageMode = store.StorageMode()
		if apps, err := store.ListApps(ctx); err == nil {
			appsCount = len(apps)
		} else {
			return sdk.HealthStatus{
				State:   sdk.HealthDegraded,
				Message: fmt.Sprintf("storage health probe failed: %v", err),
				Details: map[string]string{
					"storage_mode":     storageMode,
					"broker_connected": fmt.Sprintf("%t", brokerConnected),
				},
				CheckedAt: now,
			}
		}
	}

	return sdk.HealthStatus{
		State:   sdk.HealthHealthy,
		Message: fmt.Sprintf("ready (%s, %d app(s))", storageMode, appsCount),
		Details: map[string]string{
			"storage_mode":     storageMode,
			"broker_connected": fmt.Sprintf("%t", brokerConnected),
			"apps_count":       fmt.Sprintf("%d", appsCount),
		},
		CheckedAt: now,
	}
}

// SyncHooks returns nil (Docker Apps operates via REST API + HostBrokerService).
func (a *DockerAppsAddon) SyncHooks() []sdk.SyncHookSpec { return nil }

// AsyncEvents returns nil.
func (a *DockerAppsAddon) AsyncEvents() []sdk.AsyncEventSpec { return nil }

// WorkflowHandlers returns nil.
func (a *DockerAppsAddon) WorkflowHandlers() []sdk.WorkflowHandlerSpec { return nil }

func (a *DockerAppsAddon) deps() (AppStore, *addonCache, *addonrpc.HostBrokerClient, SecretSealer) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.store, a.cache, a.broker, a.sealer
}

func normalizeNodeID(raw string) (string, error) {
	nodeID := strings.TrimSpace(raw)
	if nodeID == "" {
		return "local", nil
	}
	if err := ValidateNodeID(nodeID); err != nil {
		return "", err
	}
	return nodeID, nil
}

// EngineStatus calls docker.detect via HostBrokerClient, degrading gracefully when broker is absent.
func (a *DockerAppsAddon) EngineStatus(ctx context.Context, nodeID, preferredEngine string) (DetectResponse, bool, error) {
	targetNode, err := normalizeNodeID(nodeID)
	if err != nil {
		return DetectResponse{}, false, err
	}
	normEngine, err := ValidatePreferredEngine(preferredEngine)
	if err != nil {
		return DetectResponse{}, false, err
	}
	_, _, broker, _ := a.deps()
	if broker == nil {
		return DetectResponse{
			Installed:     false,
			DaemonRunning: false,
			Engine:        "unavailable",
			Message:       "Host broker is not connected; container engine status unavailable in standalone mode.",
		}, false, nil
	}
	var resp DetectResponse
	err = broker.InvokeAgentOpJSON(ctx, targetNode, opDockerDetect, DetectRequest{
		PreferredEngine: normEngine,
	}, &resp, inspectTimeout)
	if err != nil {
		return DetectResponse{}, true, err
	}
	return resp, true, nil
}

// InstallEngine invokes docker.install_engine on targetNode via HostBrokerClient.
func (a *DockerAppsAddon) InstallEngine(ctx context.Context, nodeID string, req InstallEngineRequest) (InstallEngineResponse, error) {
	targetNode, err := normalizeNodeID(nodeID)
	if err != nil {
		return InstallEngineResponse{}, err
	}
	normEngine, err := ValidatePreferredEngine(req.PreferredEngine)
	if err != nil {
		return InstallEngineResponse{}, err
	}
	req.PreferredEngine = normEngine
	_, _, broker, _ := a.deps()
	if broker == nil {
		return InstallEngineResponse{}, ErrBrokerUnavailable
	}
	var resp InstallEngineResponse
	if err := broker.InvokeAgentOpJSON(ctx, targetNode, opDockerInstallEngine, req, &resp, installEngineTimeout); err != nil {
		return InstallEngineResponse{}, err
	}
	return resp, nil
}

// ListNodes returns managed nodes visible through HostBrokerClient (degrading gracefully if absent).
func (a *DockerAppsAddon) ListNodes(ctx context.Context) ([]addonrpc.BrokerNodeInfo, bool, error) {
	_, _, broker, _ := a.deps()
	if broker == nil {
		return []addonrpc.BrokerNodeInfo{}, false, nil
	}
	nodes, err := broker.ListNodes(ctx)
	if err != nil {
		return nil, true, err
	}
	if nodes == nil {
		nodes = []addonrpc.BrokerNodeInfo{}
	}
	return nodes, true, nil
}

// ListTemplates returns the curated container template catalog via two-tier caching.
func (a *DockerAppsAddon) ListTemplates(ctx context.Context) ([]AppTemplate, error) {
	_, cache, _, _ := a.deps()
	templates, _, err := getOrLoadCached(ctx, cache, cacheKeyTemplates, sdk.CacheEntryOptions{
		L1TTL:   cacheTemplatesL1TTL,
		L2TTL:   cacheTemplatesL2TTL,
		MissTTL: cacheTemplatesMissTTL,
		Tags:    []string{cacheTagTemplates},
	}, func(_ context.Context) ([]AppTemplate, bool, error) {
		return CatalogTemplates(), true, nil
	})
	if err != nil {
		return nil, err
	}
	return templates, nil
}

// AppListFilter defines optional in-memory filtering applied over the cached app snapshot.
type AppListFilter struct {
	NodeID     string
	Status     string
	DeployMode string
	Query      string
}

// ListApps returns all apps from the two-tier cache (key addon:docker-apps:apps:v1:list)
// and applies optional filters without hitting the database on steady-state reads.
func (a *DockerAppsAddon) ListApps(ctx context.Context, filter AppListFilter) ([]AppRecord, error) {
	store, cache, _, _ := a.deps()
	all, _, err := getOrLoadCached(ctx, cache, cacheKeyAppsList, sdk.CacheEntryOptions{
		L1TTL:   cacheAppsL1TTL,
		L2TTL:   cacheAppsL2TTL,
		MissTTL: cacheAppsMissTTL,
		Tags:    []string{cacheTagApps},
	}, func(loadCtx context.Context) ([]AppRecord, bool, error) {
		apps, loadErr := store.ListApps(loadCtx)
		if loadErr != nil {
			return nil, false, loadErr
		}
		if apps == nil {
			apps = []AppRecord{}
		}
		return apps, true, nil
	})
	if err != nil {
		return nil, err
	}

	nodeFilter := strings.TrimSpace(filter.NodeID)
	statusFilter := strings.ToLower(strings.TrimSpace(filter.Status))
	modeFilter := strings.ToLower(strings.TrimSpace(filter.DeployMode))
	qFilter := strings.ToLower(strings.TrimSpace(filter.Query))

	out := make([]AppRecord, 0, len(all))
	for _, app := range all {
		if nodeFilter != "" && app.NodeID != nodeFilter {
			continue
		}
		if statusFilter != "" && strings.ToLower(app.Status) != statusFilter {
			continue
		}
		if modeFilter != "" && strings.ToLower(app.DeployMode) != modeFilter {
			continue
		}
		if qFilter != "" &&
			!strings.Contains(strings.ToLower(app.ID), qFilter) &&
			!strings.Contains(strings.ToLower(app.Name), qFilter) &&
			!strings.Contains(strings.ToLower(app.Domain), qFilter) &&
			!strings.Contains(strings.ToLower(app.Image), qFilter) {
			continue
		}
		out = append(out, cloneAppRecord(app))
	}
	return out, nil
}

// GetApp returns a single app from the two-tier cache (with negative caching for missing IDs).
func (a *DockerAppsAddon) GetApp(ctx context.Context, id string) (AppRecord, error) {
	if err := ValidateAppID(id); err != nil {
		return AppRecord{}, err
	}
	store, cache, _, _ := a.deps()
	app, found, err := getOrLoadCached(ctx, cache, cacheKeyApp(id), sdk.CacheEntryOptions{
		L1TTL:   cacheAppsL1TTL,
		L2TTL:   cacheAppsL2TTL,
		MissTTL: cacheAppsMissTTL,
		Tags:    []string{cacheTagApps, cacheTagApp(id)},
	}, func(loadCtx context.Context) (AppRecord, bool, error) {
		return store.GetApp(loadCtx, id)
	})
	if err != nil {
		return AppRecord{}, err
	}
	if !found {
		return AppRecord{}, fmt.Errorf("%w: app %q", ErrNotFound, id)
	}
	return cloneAppRecord(app), nil
}

// CreateAppRequest defines the JSON payload for POST /apps.
type CreateAppRequest struct {
	ID              string            `json:"id,omitempty"`
	Name            string            `json:"name"`
	Description     string            `json:"description,omitempty"`
	NodeID          string            `json:"node_id,omitempty"`
	TemplateID      string            `json:"template_id,omitempty"`
	DeployMode      string            `json:"deploy_mode,omitempty"`
	Image           string            `json:"image,omitempty"`
	GitURL          string            `json:"git_url,omitempty"`
	GitRef          string            `json:"git_ref,omitempty"`
	DockerfilePath  string            `json:"dockerfile_path,omitempty"`
	ContextDir      string            `json:"context_dir,omitempty"`
	ComposeYAML     string            `json:"compose_yaml,omitempty"`
	RegistryID      string            `json:"registry_id,omitempty"`
	ContainerPort   int               `json:"container_port,omitempty"`
	HostPort        int               `json:"host_port,omitempty"`
	Domain          string            `json:"domain,omitempty"`
	TLSEnabled      bool              `json:"tls_enabled,omitempty"`
	ForceHTTPS      bool              `json:"force_https,omitempty"`
	TLSCertPath     string            `json:"tls_cert_path,omitempty"`
	TLSKeyPath      string            `json:"tls_key_path,omitempty"`
	HealthPath      string            `json:"health_path,omitempty"`
	Command         []string          `json:"command,omitempty"`
	BuildArgs       map[string]string `json:"build_args,omitempty"`
	Limits          ResourceLimits    `json:"limits,omitempty"`
	ClientMaxBodyMB int               `json:"client_max_body_mb,omitempty"`
	Env             []EnvVarInput     `json:"env,omitempty"`
	Volumes         []VolumeMount     `json:"volumes,omitempty"`
}

// CreateApp validates the full app spec (expanding any curated template), encrypts initial secrets,
// persists atomically, and invalidates app caches strictly post-commit.
func (a *DockerAppsAddon) CreateApp(ctx context.Context, req CreateAppRequest, actor string) (AppRecord, error) {
	store, cache, _, sealer := a.deps()

	name := strings.TrimSpace(req.Name)
	appID := strings.TrimSpace(req.ID)
	if appID == "" && name != "" {
		appID = slugifyAppID(name)
	}
	if err := ValidateAppID(appID); err != nil {
		return AppRecord{}, err
	}
	if name == "" {
		name = appID
	}
	if err := ValidateAppName(name); err != nil {
		return AppRecord{}, err
	}

	nodeID, err := normalizeNodeID(req.NodeID)
	if err != nil {
		return AppRecord{}, err
	}

	// Expand curated template defaults if template_id is provided.
	var (
		tpl        AppTemplate
		hasTpl     bool
		deployMode = strings.ToLower(strings.TrimSpace(req.DeployMode))
		image      = strings.TrimSpace(req.Image)
		cPort      = req.ContainerPort
		healthPath = strings.TrimSpace(req.HealthPath)
		command    = append([]string(nil), req.Command...)
		limits     = req.Limits
		volumesIn  = append([]VolumeMount(nil), req.Volumes...)
		envInputs  = append([]EnvVarInput(nil), req.Env...)
	)
	templateID := strings.TrimSpace(req.TemplateID)
	if templateID != "" {
		var ok bool
		tpl, ok = LookupTemplate(templateID)
		if !ok {
			return AppRecord{}, validationErr("unknown template_id %q", templateID)
		}
		hasTpl = true
		if deployMode == "" {
			deployMode = tpl.DeployMode
		}
		if image == "" {
			image = tpl.Image
		}
		if cPort == 0 {
			cPort = tpl.ContainerPort
		}
		if healthPath == "" {
			healthPath = tpl.HealthPath
		}
		if len(command) == 0 && len(tpl.Command) > 0 {
			command = append([]string(nil), tpl.Command...)
		}
		if limits.CPUs == 0 {
			limits.CPUs = tpl.Limits.CPUs
		}
		if limits.MemoryMB == 0 {
			limits.MemoryMB = tpl.Limits.MemoryMB
		}
		if limits.PIDsLimit == 0 {
			limits.PIDsLimit = tpl.Limits.PIDsLimit
		}
		if len(volumesIn) == 0 && len(tpl.Volumes) > 0 {
			for _, tv := range tpl.Volumes {
				volumesIn = append(volumesIn, VolumeMount{
					Source:   "hp_" + appID + "_" + tv.Name,
					Target:   tv.Target,
					ReadOnly: tv.ReadOnly,
				})
			}
		}
		if len(tpl.EnvDefaults) > 0 {
			provided := make(map[string]struct{}, len(envInputs))
			for _, e := range envInputs {
				provided[strings.TrimSpace(e.Key)] = struct{}{}
			}
			for _, td := range tpl.EnvDefaults {
				if _, exists := provided[td.Key]; exists {
					continue
				}
				if td.Value != "" {
					envInputs = append(envInputs, EnvVarInput{
						Key:      td.Key,
						Value:    td.Value,
						IsSecret: td.IsSecret,
					})
				}
			}
		}
	}

	if deployMode == "" {
		switch {
		case strings.TrimSpace(req.ComposeYAML) != "":
			deployMode = "compose"
		case strings.TrimSpace(req.GitURL) != "":
			deployMode = "dockerfile"
		default:
			deployMode = "image"
		}
	}

	if cPort == 0 {
		cPort = 80
	}
	clientMaxBodyMB := req.ClientMaxBodyMB
	if clientMaxBodyMB == 0 {
		clientMaxBodyMB = 64
	}
	dockerfilePath := strings.TrimSpace(req.DockerfilePath)
	if dockerfilePath == "" {
		dockerfilePath = "Dockerfile"
	}
	contextDir := strings.TrimSpace(req.ContextDir)
	if contextDir == "" {
		contextDir = "."
	}

	normLimits, err := NormalizeResourceLimits(limits)
	if err != nil {
		return AppRecord{}, err
	}

	app := AppRecord{
		ID:              appID,
		Name:            name,
		Description:     strings.TrimSpace(req.Description),
		NodeID:          nodeID,
		DeployMode:      deployMode,
		Status:          "created",
		Image:           image,
		GitURL:          strings.TrimSpace(req.GitURL),
		GitRef:          strings.TrimSpace(req.GitRef),
		DockerfilePath:  dockerfilePath,
		ContextDir:      contextDir,
		ComposeYAML:     req.ComposeYAML,
		RegistryID:      strings.TrimSpace(req.RegistryID),
		ContainerPort:   cPort,
		HostPort:        req.HostPort,
		Domain:          strings.ToLower(strings.TrimSpace(req.Domain)),
		TLSEnabled:      req.TLSEnabled,
		ForceHTTPS:      req.ForceHTTPS,
		TLSCertPath:     strings.TrimSpace(req.TLSCertPath),
		TLSKeyPath:      strings.TrimSpace(req.TLSKeyPath),
		HealthPath:      healthPath,
		Command:         command,
		BuildArgs:       req.BuildArgs,
		Limits:          normLimits,
		ClientMaxBodyMB: clientMaxBodyMB,
		TemplateID:      templateID,
		CreatedBy:       actor,
	}
	if hasTpl && app.Description == "" {
		app.Description = tpl.Description
	}

	if err := validateAppRecord(app); err != nil {
		return AppRecord{}, err
	}
	if len(volumesIn) > 0 {
		if err := ValidateVolumeMounts(app.ID, volumesIn); err != nil {
			return AppRecord{}, err
		}
	}

	envRecords, err := sealEnvVarInputs(ctx, app.ID, envInputs, nil, sealer)
	if err != nil {
		return AppRecord{}, err
	}

	volRecords := make([]VolumeRecord, 0, len(volumesIn))
	for _, vm := range volumesIn {
		volRecords = append(volRecords, VolumeRecord{
			AppID:    app.ID,
			Source:   vm.Source,
			Target:   vm.Target,
			ReadOnly: vm.ReadOnly,
			Driver:   "local",
		})
	}

	created, err := store.CreateApp(ctx, app, envRecords, volRecords)
	if err != nil {
		return AppRecord{}, err
	}

	// Post-commit cache invalidation (evicts list + any negative-cached app entry).
	cache.invalidateApp(ctx, created.ID)
	if a.host.Telemetry != nil {
		a.host.Telemetry.IncCounter("apps_created_total", created.DeployMode)
	}
	return created, nil
}

// UpdateAppRequest defines the JSON payload for PUT /apps/{id}.
type UpdateAppRequest struct {
	Name            *string           `json:"name,omitempty"`
	Description     *string           `json:"description,omitempty"`
	NodeID          *string           `json:"node_id,omitempty"`
	DeployMode      *string           `json:"deploy_mode,omitempty"`
	Image           *string           `json:"image,omitempty"`
	GitURL          *string           `json:"git_url,omitempty"`
	GitRef          *string           `json:"git_ref,omitempty"`
	DockerfilePath  *string           `json:"dockerfile_path,omitempty"`
	ContextDir      *string           `json:"context_dir,omitempty"`
	ComposeYAML     *string           `json:"compose_yaml,omitempty"`
	RegistryID      *string           `json:"registry_id,omitempty"`
	ContainerPort   *int              `json:"container_port,omitempty"`
	HostPort        *int              `json:"host_port,omitempty"`
	Domain          *string           `json:"domain,omitempty"`
	TLSEnabled      *bool             `json:"tls_enabled,omitempty"`
	ForceHTTPS      *bool             `json:"force_https,omitempty"`
	TLSCertPath     *string           `json:"tls_cert_path,omitempty"`
	TLSKeyPath      *string           `json:"tls_key_path,omitempty"`
	HealthPath      *string           `json:"health_path,omitempty"`
	Command         *[]string         `json:"command,omitempty"`
	BuildArgs       map[string]string `json:"build_args,omitempty"`
	Limits          *ResourceLimits   `json:"limits,omitempty"`
	ClientMaxBodyMB *int              `json:"client_max_body_mb,omitempty"`
	Volumes         *[]VolumeMount    `json:"volumes,omitempty"`
}

// UpdateApp validates and persists configuration updates, then invalidates cache tags post-commit.
func (a *DockerAppsAddon) UpdateApp(ctx context.Context, id string, req UpdateAppRequest) (AppRecord, error) {
	if err := ValidateAppID(id); err != nil {
		return AppRecord{}, err
	}
	store, cache, _, _ := a.deps()

	existing, found, err := store.GetApp(ctx, id)
	if err != nil {
		return AppRecord{}, err
	}
	if !found {
		return AppRecord{}, fmt.Errorf("%w: app %q", ErrNotFound, id)
	}

	next := cloneAppRecord(existing)
	if req.Name != nil {
		next.Name = strings.TrimSpace(*req.Name)
	}
	if req.Description != nil {
		next.Description = strings.TrimSpace(*req.Description)
	}
	if req.NodeID != nil {
		nid, err := normalizeNodeID(*req.NodeID)
		if err != nil {
			return AppRecord{}, err
		}
		next.NodeID = nid
	}
	if req.DeployMode != nil {
		next.DeployMode = strings.ToLower(strings.TrimSpace(*req.DeployMode))
	}
	if req.Image != nil {
		next.Image = strings.TrimSpace(*req.Image)
	}
	if req.GitURL != nil {
		next.GitURL = strings.TrimSpace(*req.GitURL)
	}
	if req.GitRef != nil {
		next.GitRef = strings.TrimSpace(*req.GitRef)
	}
	if req.DockerfilePath != nil {
		next.DockerfilePath = strings.TrimSpace(*req.DockerfilePath)
		if next.DockerfilePath == "" {
			next.DockerfilePath = "Dockerfile"
		}
	}
	if req.ContextDir != nil {
		next.ContextDir = strings.TrimSpace(*req.ContextDir)
		if next.ContextDir == "" {
			next.ContextDir = "."
		}
	}
	if req.ComposeYAML != nil {
		next.ComposeYAML = *req.ComposeYAML
	}
	if req.RegistryID != nil {
		next.RegistryID = strings.TrimSpace(*req.RegistryID)
	}
	if req.ContainerPort != nil {
		next.ContainerPort = *req.ContainerPort
	}
	if req.HostPort != nil {
		next.HostPort = *req.HostPort
	}
	if req.Domain != nil {
		next.Domain = strings.ToLower(strings.TrimSpace(*req.Domain))
	}
	if req.TLSEnabled != nil {
		next.TLSEnabled = *req.TLSEnabled
	}
	if req.ForceHTTPS != nil {
		next.ForceHTTPS = *req.ForceHTTPS
	}
	if req.TLSCertPath != nil {
		next.TLSCertPath = strings.TrimSpace(*req.TLSCertPath)
	}
	if req.TLSKeyPath != nil {
		next.TLSKeyPath = strings.TrimSpace(*req.TLSKeyPath)
	}
	if req.HealthPath != nil {
		next.HealthPath = strings.TrimSpace(*req.HealthPath)
	}
	if req.Command != nil {
		next.Command = append([]string(nil), (*req.Command)...)
	}
	if req.BuildArgs != nil {
		next.BuildArgs = req.BuildArgs
	}
	if req.Limits != nil {
		norm, err := NormalizeResourceLimits(*req.Limits)
		if err != nil {
			return AppRecord{}, err
		}
		next.Limits = norm
	}
	if req.ClientMaxBodyMB != nil {
		next.ClientMaxBodyMB = *req.ClientMaxBodyMB
	}

	if err := validateAppRecord(next); err != nil {
		return AppRecord{}, err
	}
	if req.Volumes != nil {
		if err := ValidateVolumeMounts(id, *req.Volumes); err != nil {
			return AppRecord{}, err
		}
	}

	updated, err := store.UpdateApp(ctx, next)
	if err != nil {
		return AppRecord{}, err
	}
	// Post-commit invalidation guaranteed even if subsequent ReplaceVolumes fails.
	defer cache.invalidateApp(ctx, id)

	if req.Volumes != nil {
		volRecs := make([]VolumeRecord, 0, len(*req.Volumes))
		for _, vm := range *req.Volumes {
			volRecs = append(volRecs, VolumeRecord{
				AppID:    id,
				Source:   vm.Source,
				Target:   vm.Target,
				ReadOnly: vm.ReadOnly,
				Driver:   "local",
			})
		}
		if _, err := store.ReplaceVolumes(ctx, id, volRecs); err != nil {
			return AppRecord{}, err
		}
	}

	return updated, nil
}

// DeleteApp removes any live container/Nginx vhost via docker.lifecycle(remove),
// deletes the DB row (cascading deployments/env/volumes), and invalidates caches post-commit.
func (a *DockerAppsAddon) DeleteApp(ctx context.Context, id string, removeVolumes bool) (LifecycleResponse, error) {
	if err := ValidateAppID(id); err != nil {
		return LifecycleResponse{}, err
	}
	store, cache, broker, _ := a.deps()

	app, found, err := store.GetApp(ctx, id)
	if err != nil {
		return LifecycleResponse{}, err
	}
	if !found {
		return LifecycleResponse{}, fmt.Errorf("%w: app %q", ErrNotFound, id)
	}

	var lcResp LifecycleResponse
	hasDeployedWorkload := app.ContainerName != "" || app.ComposeProject != "" || app.ActiveReleaseID != ""
	if broker != nil && hasDeployedWorkload {
		req := LifecycleRequest{
			AppID:          app.ID,
			Action:         "remove",
			ContainerName:  app.ContainerName,
			ComposeProject: app.ComposeProject,
			IsCompose:      app.DeployMode == "compose",
			RemoveVolumes:  removeVolumes,
		}
		if err := broker.InvokeAgentOpJSON(ctx, app.NodeID, opDockerLifecycle, req, &lcResp, lifecycleTimeout); err != nil {
			return LifecycleResponse{}, fmt.Errorf("remove container workload: %w", err)
		}
	}

	deleted, err := store.DeleteApp(ctx, id)
	if err != nil {
		return LifecycleResponse{}, err
	}
	if !deleted {
		return LifecycleResponse{}, fmt.Errorf("%w: app %q", ErrNotFound, id)
	}

	cache.invalidateApp(ctx, id)
	return lcResp, nil
}

// DeployAppRequest allows optional per-deployment overrides on POST /apps/{id}/deploy.
type DeployAppRequest struct {
	Image       string          `json:"image,omitempty"`
	GitRef      string          `json:"git_ref,omitempty"`
	ComposeYAML string          `json:"compose_yaml,omitempty"`
	HostPort    int             `json:"host_port,omitempty"`
	Probe       *ReadinessProbe `json:"probe,omitempty"`
}

// DeployAppResult aggregates the resulting deployment record, agent response, and updated app.
type DeployAppResult struct {
	OK         bool             `json:"ok"`
	RolledBack bool             `json:"rolled_back,omitempty"`
	App        AppRecord        `json:"app"`
	Deployment DeploymentRecord `json:"deployment"`
	Deploy     DeployResponse   `json:"deploy"`
	Message    string           `json:"message,omitempty"`
}

// DeployApp decrypts env vars + registry auth, invokes the matching node-agent deploy operation,
// persists immutable deployment history, updates app state, and invalidates caches post-commit.
func (a *DockerAppsAddon) DeployApp(ctx context.Context, id string, req DeployAppRequest, actor string) (DeployAppResult, error) {
	if err := ValidateAppID(id); err != nil {
		return DeployAppResult{}, err
	}
	store, cache, broker, sealer := a.deps()
	if broker == nil {
		return DeployAppResult{}, ErrBrokerUnavailable
	}

	app, found, err := store.GetApp(ctx, id)
	if err != nil {
		return DeployAppResult{}, err
	}
	if !found {
		return DeployAppResult{}, fmt.Errorf("%w: app %q", ErrNotFound, id)
	}

	// Apply validated one-shot overrides if supplied.
	if trimmedImg := strings.TrimSpace(req.Image); trimmedImg != "" {
		if err := ValidateImageRef(trimmedImg); err != nil {
			return DeployAppResult{}, err
		}
		app.Image = trimmedImg
	}
	if trimmedRef := strings.TrimSpace(req.GitRef); trimmedRef != "" {
		if err := ValidateGitRef(trimmedRef); err != nil {
			return DeployAppResult{}, err
		}
		app.GitRef = trimmedRef
	}
	if strings.TrimSpace(req.ComposeYAML) != "" {
		res := ValidateComposeYAML(req.ComposeYAML)
		if !res.Valid {
			return DeployAppResult{}, validationErr("compose_yaml failed security validation: %s", strings.Join(res.Violations, "; "))
		}
		app.ComposeYAML = req.ComposeYAML
	}
	if req.HostPort != 0 {
		if err := ValidatePort(req.HostPort, true); err != nil {
			return DeployAppResult{}, err
		}
	}
	if err := ValidateReadinessProbe(req.Probe); err != nil {
		return DeployAppResult{}, err
	}

	return a.executeDeploy(ctx, store, cache, broker, sealer, app, "deploy", "", req.HostPort, req.Probe, actor)
}

// RollbackAppRequest optionally selects a specific prior deployment ID to roll back to.
type RollbackAppRequest struct {
	DeploymentID string          `json:"deployment_id,omitempty"`
	Probe        *ReadinessProbe `json:"probe,omitempty"`
}

// RollbackApp re-deploys a prior successful deployment release via blue/green cutover and records
// an immutable rollback deployment entry.
func (a *DockerAppsAddon) RollbackApp(ctx context.Context, id string, req RollbackAppRequest, actor string) (DeployAppResult, error) {
	if err := ValidateAppID(id); err != nil {
		return DeployAppResult{}, err
	}
	if err := ValidateReadinessProbe(req.Probe); err != nil {
		return DeployAppResult{}, err
	}
	store, cache, broker, sealer := a.deps()
	if broker == nil {
		return DeployAppResult{}, ErrBrokerUnavailable
	}

	app, found, err := store.GetApp(ctx, id)
	if err != nil {
		return DeployAppResult{}, err
	}
	if !found {
		return DeployAppResult{}, fmt.Errorf("%w: app %q", ErrNotFound, id)
	}

	var target DeploymentRecord
	if targetID := strings.TrimSpace(req.DeploymentID); targetID != "" {
		dep, ok, getErr := store.GetDeployment(ctx, id, targetID)
		if getErr != nil {
			return DeployAppResult{}, getErr
		}
		if !ok {
			return DeployAppResult{}, fmt.Errorf("%w: deployment %q", ErrNotFound, targetID)
		}
		if dep.Status != "succeeded" {
			return DeployAppResult{}, fmt.Errorf("%w: deployment %q has status %q (only succeeded deployments can be rolled back to)", ErrInvalidState, dep.ID, dep.Status)
		}
		target = dep
	} else {
		history, listErr := store.ListDeployments(ctx, id, 50)
		if listErr != nil {
			return DeployAppResult{}, listErr
		}
		var picked bool
		for _, dep := range history {
			if dep.Status == "succeeded" && dep.ID != app.ActiveReleaseID {
				target = dep
				picked = true
				break
			}
		}
		if !picked {
			return DeployAppResult{}, fmt.Errorf("%w: no previous successful deployment available for rollback", ErrInvalidState)
		}
	}

	// Build rollback deployment spec explicitly preserving target.DeployMode so
	// dockerfile releases re-run docker.deploy_dockerfile instead of attempting to
	// docker pull a local-only hp_img_<app_id>:<rel> build tag from a registry.
	rollbackSpec := cloneAppRecord(app)
	rollbackSpec.DeployMode = target.DeployMode
	switch target.DeployMode {
	case "compose":
		rollbackSpec.ComposeYAML = target.ComposeYAML
	case "dockerfile":
		rollbackSpec.GitURL = target.GitURL
		rollbackSpec.GitRef = target.GitRef
		rollbackSpec.DockerfilePath = target.DockerfilePath
		rollbackSpec.ContextDir = target.ContextDir
	case "image":
		rollbackSpec.Image = target.Image
	default:
		return DeployAppResult{}, validationErr("unsupported target deployment mode %q", target.DeployMode)
	}
	if target.ContainerPort > 0 {
		rollbackSpec.ContainerPort = target.ContainerPort
	}

	return a.executeDeploy(ctx, store, cache, broker, sealer, rollbackSpec, "rollback", target.ID, 0, req.Probe, actor)
}

func (a *DockerAppsAddon) executeDeploy(
	ctx context.Context,
	store AppStore,
	cache *addonCache,
	broker *addonrpc.HostBrokerClient,
	sealer SecretSealer,
	app AppRecord,
	action string,
	sourceDeploymentID string,
	explicitHostPort int,
	probe *ReadinessProbe,
	actor string,
) (DeployAppResult, error) {
	envMap, err := decryptAppEnvMap(ctx, store, sealer, app.ID)
	if err != nil {
		return DeployAppResult{}, fmt.Errorf("decrypt env vars: %w", err)
	}
	regAuth, err := decryptRegistryAuth(ctx, store, sealer, app.RegistryID)
	if err != nil {
		return DeployAppResult{}, fmt.Errorf("decrypt registry auth: %w", err)
	}
	volRecs, err := store.ListVolumes(ctx, app.ID)
	if err != nil {
		return DeployAppResult{}, err
	}
	mounts := make([]VolumeMount, 0, len(volRecs))
	for _, v := range volRecs {
		mounts = append(mounts, VolumeMount{
			Source:   v.Source,
			Target:   v.Target,
			ReadOnly: v.ReadOnly,
		})
	}

	relNum, err := store.NextReleaseNumber(ctx, app.ID)
	if err != nil {
		return DeployAppResult{}, err
	}
	releaseID := newReleaseID(relNum)

	dep, err := store.CreateDeployment(ctx, DeploymentRecord{
		ID:                 releaseID,
		AppID:              app.ID,
		ReleaseNumber:      relNum,
		DeployMode:         app.DeployMode,
		Action:             action,
		Status:             "running",
		Image:              app.Image,
		GitURL:             app.GitURL,
		GitRef:             app.GitRef,
		DockerfilePath:     app.DockerfilePath,
		ContextDir:         app.ContextDir,
		ComposeYAML:        app.ComposeYAML,
		ContainerPort:      app.ContainerPort,
		Domain:             app.Domain,
		SourceDeploymentID: sourceDeploymentID,
		TriggeredBy:        actor,
		StartedAt:          time.Now().UTC(),
	})
	if err != nil {
		return DeployAppResult{}, err
	}

	deployingStatus := "deploying"
	_, _ = store.UpdateAppRuntime(ctx, app.ID, AppRuntimePatch{Status: &deployingStatus})
	cache.invalidateApp(ctx, app.ID)

	var tlsCfg *TLSConfig
	if app.TLSEnabled {
		if app.Domain == "" {
			return DeployAppResult{}, validationErr("domain is required when tls_enabled is true")
		}
		certPath := strings.TrimSpace(app.TLSCertPath)
		if certPath == "" {
			certPath = "/etc/letsencrypt/live/" + app.Domain + "/fullchain.pem"
		}
		keyPath := strings.TrimSpace(app.TLSKeyPath)
		if keyPath == "" {
			keyPath = "/etc/letsencrypt/live/" + app.Domain + "/privkey.pem"
		}
		if err := ValidateTLSPath(certPath, "tls.cert_path"); err != nil {
			return DeployAppResult{}, err
		}
		if err := ValidateTLSPath(keyPath, "tls.key_path"); err != nil {
			return DeployAppResult{}, err
		}
		tlsCfg = &TLSConfig{
			Enabled:    true,
			CertPath:   certPath,
			KeyPath:    keyPath,
			ForceHTTPS: app.ForceHTTPS,
		}
	}

	targetHostPort := app.HostPort
	if explicitHostPort > 0 {
		targetHostPort = explicitHostPort
	} else if app.ContainerName != "" && (app.DeployMode == "image" || app.DeployMode == "dockerfile") {
		// Blue/green redeploy or rollback over an existing container must allocate a
		// fresh alternate localhost port so the candidate does not collide with the
		// currently live container's host port prior to Nginx cutover.
		targetHostPort = 0
	}

	var (
		deployResp DeployResponse
		agentErr   error
	)
	switch app.DeployMode {
	case "image":
		agentErr = broker.InvokeAgentOpJSON(ctx, app.NodeID, opDockerDeployImage, DeployImageRequest{
			AppID:                 app.ID,
			ReleaseID:             releaseID,
			Image:                 app.Image,
			ContainerPort:         app.ContainerPort,
			HostPort:              targetHostPort,
			Domain:                app.Domain,
			TLS:                   tlsCfg,
			Env:                   envMap,
			Volumes:               mounts,
			Limits:                app.Limits,
			RegistryAuth:          regAuth,
			Command:               app.Command,
			HealthPath:            app.HealthPath,
			Probe:                 probe,
			PreviousContainerName: app.ContainerName,
			ClientMaxBodyMB:       app.ClientMaxBodyMB,
		}, &deployResp, deployImageTimeout)
	case "dockerfile":
		agentErr = broker.InvokeAgentOpJSON(ctx, app.NodeID, opDockerDeployDockerfile, DeployDockerfileRequest{
			AppID:                 app.ID,
			ReleaseID:             releaseID,
			GitURL:                app.GitURL,
			GitRef:                app.GitRef,
			DockerfilePath:        app.DockerfilePath,
			ContextDir:            app.ContextDir,
			BuildArgs:             app.BuildArgs,
			ContainerPort:         app.ContainerPort,
			HostPort:              targetHostPort,
			Domain:                app.Domain,
			TLS:                   tlsCfg,
			Env:                   envMap,
			Volumes:               mounts,
			Limits:                app.Limits,
			RegistryAuth:          regAuth,
			Command:               app.Command,
			HealthPath:            app.HealthPath,
			Probe:                 probe,
			PreviousContainerName: app.ContainerName,
			ClientMaxBodyMB:       app.ClientMaxBodyMB,
		}, &deployResp, deployDockerfileTimeout)
	case "compose":
		agentErr = broker.InvokeAgentOpJSON(ctx, app.NodeID, opDockerDeployCompose, DeployComposeRequest{
			AppID:           app.ID,
			ReleaseID:       releaseID,
			ComposeYAML:     app.ComposeYAML,
			Env:             envMap,
			PrimaryHostPort: targetHostPort,
			Domain:          app.Domain,
			TLS:             tlsCfg,
			HealthPath:      app.HealthPath,
			Probe:           probe,
			ClientMaxBodyMB: app.ClientMaxBodyMB,
			RegistryAuth:    regAuth,
		}, &deployResp, deployComposeTimeout)
	default:
		agentErr = validationErr("unsupported deploy_mode %q", app.DeployMode)
	}

	finishedAt := time.Now().UTC()
	dep.FinishedAt = &finishedAt

	if agentErr != nil {
		dep.Status = "failed"
		dep.ErrorDetail = agentErr.Error()
		finishedDep, _ := store.FinishDeployment(ctx, dep)

		nextStatus := "failed"
		if app.ActiveReleaseID != "" {
			nextStatus = "running"
		}
		errMsg := agentErr.Error()
		updatedApp, _ := store.UpdateAppRuntime(ctx, app.ID, AppRuntimePatch{
			Status:    &nextStatus,
			LastError: &errMsg,
		})
		cache.invalidateApp(ctx, app.ID)
		return DeployAppResult{
			OK:         false,
			App:        updatedApp,
			Deployment: finishedDep,
			Deploy:     deployResp,
			Message:    agentErr.Error(),
		}, agentErr
	}

	if deployResp.Image != "" {
		dep.Image = deployResp.Image
	}
	dep.ContainerName = deployResp.ContainerName
	dep.ContainerID = deployResp.ContainerID
	dep.ComposeProject = deployResp.ComposeProject
	dep.HostPort = deployResp.HostPort
	dep.NginxConfigPath = deployResp.NginxConfigPath
	dep.Engine = deployResp.Engine
	dep.Message = deployResp.Message

	if deployResp.RolledBack || !deployResp.Success {
		if deployResp.RolledBack {
			dep.Status = "rolled_back"
			dep.ErrorDetail = deployResp.RollbackReason
		} else {
			dep.Status = "failed"
			dep.ErrorDetail = deployResp.Message
		}
		finishedDep, err := store.FinishDeployment(ctx, dep)
		if err != nil {
			return DeployAppResult{}, err
		}

		nextStatus := "failed"
		if deployResp.RolledBack {
			nextStatus = "rolled_back"
			if app.ActiveReleaseID != "" {
				nextStatus = "running"
			}
		}
		errDetail := dep.ErrorDetail
		updatedApp, err := store.UpdateAppRuntime(ctx, app.ID, AppRuntimePatch{
			Status:    &nextStatus,
			LastError: &errDetail,
		})
		if err != nil {
			return DeployAppResult{}, err
		}
		cache.invalidateApp(ctx, app.ID)
		return DeployAppResult{
			OK:         false,
			RolledBack: deployResp.RolledBack,
			App:        updatedApp,
			Deployment: finishedDep,
			Deploy:     deployResp,
			Message:    dep.ErrorDetail,
		}, nil
	}

	dep.Status = "succeeded"
	finishedDep, err := store.FinishDeployment(ctx, dep)
	if err != nil {
		return DeployAppResult{}, err
	}

	runningStatus := "running"
	emptyErr := ""
	patch := AppRuntimePatch{
		Status:          &runningStatus,
		ActiveReleaseID: &finishedDep.ID,
		LastError:       &emptyErr,
	}
	if deployResp.Image != "" {
		img := deployResp.Image
		patch.Image = &img
	}
	if app.DeployMode == "compose" && app.ComposeYAML != "" {
		cy := app.ComposeYAML
		patch.ComposeYAML = &cy
	}
	if deployResp.HostPort > 0 {
		hp := deployResp.HostPort
		patch.HostPort = &hp
	}
	if deployResp.ContainerName != "" {
		cn := deployResp.ContainerName
		patch.ContainerName = &cn
	}
	if deployResp.ComposeProject != "" {
		cp := deployResp.ComposeProject
		patch.ComposeProject = &cp
	}
	if deployResp.NetworkName != "" {
		nn := deployResp.NetworkName
		patch.NetworkName = &nn
	}
	if deployResp.NginxConfigPath != "" {
		nc := deployResp.NginxConfigPath
		patch.NginxConfigPath = &nc
	}
	if deployResp.Engine != "" {
		eng := deployResp.Engine
		patch.Engine = &eng
	}

	updatedApp, err := store.UpdateAppRuntime(ctx, app.ID, patch)
	if err != nil {
		return DeployAppResult{}, err
	}
	cache.invalidateApp(ctx, app.ID)

	if a.host.Telemetry != nil {
		a.host.Telemetry.IncCounter("deploys_total", action, "succeeded")
	}
	return DeployAppResult{
		OK:         true,
		App:        updatedApp,
		Deployment: finishedDep,
		Deploy:     deployResp,
		Message:    deployResp.Message,
	}, nil
}

// LifecycleApp runs start, stop, or restart via docker.lifecycle, persists app status,
// and invalidates caches strictly post-commit.
func (a *DockerAppsAddon) LifecycleApp(ctx context.Context, id, action string) (LifecycleResponse, AppRecord, error) {
	if err := ValidateAppID(id); err != nil {
		return LifecycleResponse{}, AppRecord{}, err
	}
	switch action {
	case "start", "stop", "restart":
	default:
		return LifecycleResponse{}, AppRecord{}, validationErr("unsupported lifecycle action %q", action)
	}

	store, cache, broker, _ := a.deps()
	if broker == nil {
		return LifecycleResponse{}, AppRecord{}, ErrBrokerUnavailable
	}

	app, found, err := store.GetApp(ctx, id)
	if err != nil {
		return LifecycleResponse{}, AppRecord{}, err
	}
	if !found {
		return LifecycleResponse{}, AppRecord{}, fmt.Errorf("%w: app %q", ErrNotFound, id)
	}

	var resp LifecycleResponse
	err = broker.InvokeAgentOpJSON(ctx, app.NodeID, opDockerLifecycle, LifecycleRequest{
		AppID:          app.ID,
		Action:         action,
		ContainerName:  app.ContainerName,
		ComposeProject: app.ComposeProject,
		IsCompose:      app.DeployMode == "compose",
	}, &resp, lifecycleTimeout)
	if err != nil {
		return LifecycleResponse{}, AppRecord{}, err
	}

	nextStatus := "running"
	if action == "stop" {
		nextStatus = "stopped"
	}
	emptyErr := ""
	updated, err := store.UpdateAppRuntime(ctx, app.ID, AppRuntimePatch{
		Status:    &nextStatus,
		LastError: &emptyErr,
	})
	if err != nil {
		return LifecycleResponse{}, AppRecord{}, err
	}

	cache.invalidateApp(ctx, app.ID)
	return resp, updated, nil
}

// ListDeployments returns immutable deployment history rows for an app.
func (a *DockerAppsAddon) ListDeployments(ctx context.Context, id string, limit int) ([]DeploymentRecord, error) {
	if err := ValidateAppID(id); err != nil {
		return nil, err
	}
	store, _, _, _ := a.deps()
	deps, err := store.ListDeployments(ctx, id, limit)
	if err != nil {
		return nil, err
	}
	if deps == nil {
		deps = []DeploymentRecord{}
	}
	return deps, nil
}

// LiveStatus invokes docker.inspect on the app's target node.
func (a *DockerAppsAddon) LiveStatus(ctx context.Context, id string) (InspectResponse, error) {
	if err := ValidateAppID(id); err != nil {
		return InspectResponse{}, err
	}
	store, _, broker, _ := a.deps()
	if broker == nil {
		return InspectResponse{}, ErrBrokerUnavailable
	}
	app, found, err := store.GetApp(ctx, id)
	if err != nil {
		return InspectResponse{}, err
	}
	if !found {
		return InspectResponse{}, fmt.Errorf("%w: app %q", ErrNotFound, id)
	}
	var resp InspectResponse
	if err := broker.InvokeAgentOpJSON(ctx, app.NodeID, opDockerInspect, InspectRequest{
		AppID:          app.ID,
		ContainerName:  app.ContainerName,
		ComposeProject: app.ComposeProject,
	}, &resp, inspectTimeout); err != nil {
		return InspectResponse{}, err
	}
	if resp.Containers == nil {
		resp.Containers = []ContainerInfo{}
	}
	return resp, nil
}

// LiveStats invokes docker.stats on the app's target node.
func (a *DockerAppsAddon) LiveStats(ctx context.Context, id string) (StatsResponse, error) {
	if err := ValidateAppID(id); err != nil {
		return StatsResponse{}, err
	}
	store, _, broker, _ := a.deps()
	if broker == nil {
		return StatsResponse{}, ErrBrokerUnavailable
	}
	app, found, err := store.GetApp(ctx, id)
	if err != nil {
		return StatsResponse{}, err
	}
	if !found {
		return StatsResponse{}, fmt.Errorf("%w: app %q", ErrNotFound, id)
	}
	var resp StatsResponse
	if err := broker.InvokeAgentOpJSON(ctx, app.NodeID, opDockerStats, StatsRequest{
		AppID:          app.ID,
		ContainerName:  app.ContainerName,
		ComposeProject: app.ComposeProject,
	}, &resp, inspectTimeout); err != nil {
		return StatsResponse{}, err
	}
	if resp.Stats == nil {
		resp.Stats = []ContainerStats{}
	}
	return resp, nil
}

// LiveLogs invokes docker.logs (unary bounded tail) on the app's target node.
func (a *DockerAppsAddon) LiveLogs(ctx context.Context, id string, tail int, since, service, containerName string, timestamps bool) (LogsResponse, error) {
	if err := ValidateAppID(id); err != nil {
		return LogsResponse{}, err
	}
	if tail == 0 {
		tail = defaultLogTailLines
	}
	if tail < 1 || tail > maxLogTailLines {
		return LogsResponse{}, validationErr("tail %d must be within 1..%d", tail, maxLogTailLines)
	}
	if since != "" && (strings.HasPrefix(since, "-") || !reSafeSince.MatchString(since)) {
		return LogsResponse{}, validationErr("invalid since parameter %q", since)
	}
	if service != "" && (strings.HasPrefix(service, "-") || !reServiceName.MatchString(service)) {
		return LogsResponse{}, validationErr("invalid service name %q", service)
	}

	store, _, broker, _ := a.deps()
	if broker == nil {
		return LogsResponse{}, ErrBrokerUnavailable
	}
	app, found, err := store.GetApp(ctx, id)
	if err != nil {
		return LogsResponse{}, err
	}
	if !found {
		return LogsResponse{}, fmt.Errorf("%w: app %q", ErrNotFound, id)
	}

	targetContainer := strings.TrimSpace(containerName)
	if targetContainer == "" {
		targetContainer = app.ContainerName
	}
	if targetContainer != "" {
		if err := ValidateContainerName(app.ID, targetContainer); err != nil {
			return LogsResponse{}, err
		}
	}

	var resp LogsResponse
	if err := broker.InvokeAgentOpJSON(ctx, app.NodeID, opDockerLogs, LogsRequest{
		AppID:          app.ID,
		ContainerName:  targetContainer,
		ComposeProject: app.ComposeProject,
		Service:        service,
		Tail:           tail,
		Since:          since,
		Timestamps:     timestamps,
	}, &resp, logsTimeout); err != nil {
		return LogsResponse{}, err
	}
	if resp.Lines == nil {
		resp.Lines = []string{}
	}
	return resp, nil
}

// ExecAppRequest defines the JSON payload for POST /apps/{id}/exec.
type ExecAppRequest struct {
	ContainerName  string            `json:"container_name,omitempty"`
	Command        []string          `json:"command"`
	WorkDir        string            `json:"work_dir,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	User           string            `json:"user,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
}

// ExecOnce runs a bounded argv command inside the app's container via docker.exec_once.
func (a *DockerAppsAddon) ExecOnce(ctx context.Context, id string, req ExecAppRequest) (ExecOnceResponse, error) {
	if err := ValidateAppID(id); err != nil {
		return ExecOnceResponse{}, err
	}
	if err := ValidateExecArgs(req.Command); err != nil {
		return ExecOnceResponse{}, err
	}
	if req.WorkDir != "" {
		if !strings.HasPrefix(req.WorkDir, "/") || hasControlChars(req.WorkDir) || hasPathTraversal(req.WorkDir) || strings.ContainsAny(req.WorkDir, "\x00\n\r") {
			return ExecOnceResponse{}, validationErr("invalid work_dir %q", req.WorkDir)
		}
	}
	if req.User != "" {
		if strings.HasPrefix(req.User, "-") || !reExecUser.MatchString(req.User) {
			return ExecOnceResponse{}, validationErr("invalid user %q", req.User)
		}
	}
	if err := ValidateEnvMap(req.Env); err != nil {
		return ExecOnceResponse{}, err
	}
	timeoutSec := req.TimeoutSeconds
	if timeoutSec == 0 {
		timeoutSec = defaultExecTimeout
	}
	if timeoutSec < 1 || timeoutSec > maxExecTimeoutSec {
		return ExecOnceResponse{}, validationErr("timeout_seconds %d must be within 1..%d", timeoutSec, maxExecTimeoutSec)
	}

	store, _, broker, _ := a.deps()
	if broker == nil {
		return ExecOnceResponse{}, ErrBrokerUnavailable
	}
	app, found, err := store.GetApp(ctx, id)
	if err != nil {
		return ExecOnceResponse{}, err
	}
	if !found {
		return ExecOnceResponse{}, fmt.Errorf("%w: app %q", ErrNotFound, id)
	}

	containerName := strings.TrimSpace(req.ContainerName)
	if containerName == "" {
		containerName = app.ContainerName
	}
	if containerName == "" {
		return ExecOnceResponse{}, validationErr("container_name is required (app has no active container)")
	}
	if err := ValidateContainerName(app.ID, containerName); err != nil {
		return ExecOnceResponse{}, err
	}

	var resp ExecOnceResponse
	if err := broker.InvokeAgentOpJSON(ctx, app.NodeID, opDockerExecOnce, ExecOnceRequest{
		AppID:          app.ID,
		ContainerName:  containerName,
		Command:        req.Command,
		WorkDir:        req.WorkDir,
		Env:            req.Env,
		User:           req.User,
		TimeoutSeconds: timeoutSec,
	}, &resp, time.Duration(timeoutSec)*time.Second+execTimeoutPad); err != nil {
		return ExecOnceResponse{}, err
	}
	return resp, nil
}

// GetEnvVars returns the app's environment variables with all secrets masked as ********.
func (a *DockerAppsAddon) GetEnvVars(ctx context.Context, id string) ([]EnvVarView, error) {
	if err := ValidateAppID(id); err != nil {
		return nil, err
	}
	store, _, _, _ := a.deps()
	recs, err := store.ListEnvVars(ctx, id)
	if err != nil {
		return nil, err
	}
	views := make([]EnvVarView, len(recs))
	for i, r := range recs {
		views[i] = toEnvVarView(r)
	}
	return views, nil
}

// PutEnvVars validates, encrypts secrets via HostBrokerClient.EncryptSecret (preserving existing
// ciphertext when a masked placeholder "********" is echoed back), and atomically replaces env vars.
func (a *DockerAppsAddon) PutEnvVars(ctx context.Context, id string, inputs []EnvVarInput) ([]EnvVarView, error) {
	if err := ValidateAppID(id); err != nil {
		return nil, err
	}
	store, _, _, sealer := a.deps()
	existingList, err := store.ListEnvVars(ctx, id)
	if err != nil {
		return nil, err
	}
	existingByKey := make(map[string]EnvVarRecord, len(existingList))
	for _, e := range existingList {
		existingByKey[e.Key] = e
	}

	records, err := sealEnvVarInputs(ctx, id, inputs, existingByKey, sealer)
	if err != nil {
		return nil, err
	}
	saved, err := store.ReplaceEnvVars(ctx, id, records)
	if err != nil {
		return nil, err
	}
	views := make([]EnvVarView, len(saved))
	for i, r := range saved {
		views[i] = toEnvVarView(r)
	}
	return views, nil
}

// AppVolumesResponse combines configured DB volumes with live docker.volumes inspection.
type AppVolumesResponse struct {
	AppID      string         `json:"app_id"`
	Configured []VolumeRecord `json:"configured"`
	Live       []VolumeInfo   `json:"live"`
	Engine     string         `json:"engine,omitempty"`
	LiveError  string         `json:"live_error,omitempty"`
}

// GetVolumes combines persisted docker_volumes rows with live docker.volumes listing.
func (a *DockerAppsAddon) GetVolumes(ctx context.Context, id string) (AppVolumesResponse, error) {
	if err := ValidateAppID(id); err != nil {
		return AppVolumesResponse{}, err
	}
	store, _, broker, _ := a.deps()
	app, found, err := store.GetApp(ctx, id)
	if err != nil {
		return AppVolumesResponse{}, err
	}
	if !found {
		return AppVolumesResponse{}, fmt.Errorf("%w: app %q", ErrNotFound, id)
	}
	configured, err := store.ListVolumes(ctx, id)
	if err != nil {
		return AppVolumesResponse{}, err
	}
	if configured == nil {
		configured = []VolumeRecord{}
	}

	out := AppVolumesResponse{
		AppID:      id,
		Configured: configured,
		Live:       []VolumeInfo{},
	}
	if broker != nil {
		var liveResp VolumesResponse
		if liveErr := broker.InvokeAgentOpJSON(ctx, app.NodeID, opDockerVolumes, VolumesRequest{
			AppID:  app.ID,
			Action: "list",
		}, &liveResp, volumesTimeout); liveErr != nil {
			out.LiveError = liveErr.Error()
		} else {
			out.Engine = liveResp.Engine
			if liveResp.Volumes != nil {
				out.Live = liveResp.Volumes
			}
		}
	}
	return out, nil
}

// ListRegistries returns all configured private OCI registries with passwords masked as ********.
func (a *DockerAppsAddon) ListRegistries(ctx context.Context) ([]RegistryView, error) {
	store, _, _, _ := a.deps()
	recs, err := store.ListRegistries(ctx)
	if err != nil {
		return nil, err
	}
	views := make([]RegistryView, len(recs))
	for i, r := range recs {
		views[i] = toRegistryView(r)
	}
	return views, nil
}

// CreateRegistryRequest defines the JSON payload for POST /registries.
type CreateRegistryRequest struct {
	Name     string `json:"name"`
	Server   string `json:"server"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// CreateRegistry validates, encrypts the registry password via SecretSealer, and stores it.
func (a *DockerAppsAddon) CreateRegistry(ctx context.Context, req CreateRegistryRequest, actor string) (RegistryView, error) {
	store, _, _, sealer := a.deps()

	name := strings.TrimSpace(req.Name)
	server := strings.TrimSpace(req.Server)
	if name == "" {
		name = server
	}
	if err := ValidateAppName(name); err != nil {
		return RegistryView{}, validationErr("invalid registry name: %v", err)
	}
	if err := ValidateRegistryAuth(&RegistryAuth{
		Server:   server,
		Username: req.Username,
		Password: req.Password,
	}); err != nil {
		return RegistryView{}, err
	}

	ct, err := sealer.Seal(ctx, "registry_auth", []byte(req.Password))
	if err != nil {
		return RegistryView{}, fmt.Errorf("encrypt registry password: %w", err)
	}

	created, err := store.CreateRegistry(ctx, RegistryRecord{
		Name:               name,
		Server:             server,
		Username:           req.Username,
		PasswordCiphertext: ct,
		CreatedBy:          actor,
	})
	if err != nil {
		return RegistryView{}, err
	}
	return toRegistryView(created), nil
}

// DeleteRegistry deletes a private registry credential record by ID and unconditionally
// invalidates cached app list and app snapshots post-commit (ON DELETE SET NULL).
func (a *DockerAppsAddon) DeleteRegistry(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" || hasControlChars(id) {
		return validationErr("invalid registry id %q", id)
	}
	store, cache, _, _ := a.deps()

	affected := make(map[string]struct{})
	if apps, err := store.ListApps(ctx); err == nil {
		for _, app := range apps {
			if app.RegistryID == id {
				affected[app.ID] = struct{}{}
			}
		}
	}

	deleted, err := store.DeleteRegistry(ctx, id)
	if err != nil {
		return err
	}
	if !deleted {
		return fmt.Errorf("%w: registry %q", ErrNotFound, id)
	}

	// Post-commit: always evict the apps list & tag, plus every affected or concurrently created app key.
	if apps, err := store.ListApps(ctx); err == nil {
		for _, app := range apps {
			if app.RegistryID == "" {
				affected[app.ID] = struct{}{}
			}
		}
	}
	cache.invalidateAppsList(ctx)
	for appID := range affected {
		cache.invalidateApp(ctx, appID)
	}
	return nil
}

// --- Internal helpers ---

func validateAppRecord(app AppRecord) error {
	if err := ValidateAppID(app.ID); err != nil {
		return err
	}
	if err := ValidateAppName(app.Name); err != nil {
		return err
	}
	if err := ValidateNodeID(app.NodeID); err != nil {
		return err
	}
	if err := ValidatePort(app.ContainerPort, false); err != nil {
		return err
	}
	if app.HostPort != 0 {
		if err := ValidatePort(app.HostPort, true); err != nil {
			return err
		}
	}
	if app.Domain != "" {
		if err := ValidateDomain(app.Domain); err != nil {
			return err
		}
	}
	if (app.TLSEnabled || app.ForceHTTPS) && app.Domain == "" {
		return validationErr("domain is required when tls_enabled or force_https is enabled")
	}
	if app.TLSCertPath != "" {
		if err := ValidateTLSPath(app.TLSCertPath, "tls_cert_path"); err != nil {
			return err
		}
	}
	if app.TLSKeyPath != "" {
		if err := ValidateTLSPath(app.TLSKeyPath, "tls_key_path"); err != nil {
			return err
		}
	}
	if app.HealthPath != "" {
		if err := ValidateHealthPath(app.HealthPath); err != nil {
			return err
		}
	}
	if len(app.Command) > 0 {
		if err := ValidateExecArgs(app.Command); err != nil {
			return err
		}
	}
	if err := ValidateResourceLimits(app.Limits); err != nil {
		return err
	}
	if app.ClientMaxBodyMB < 1 || app.ClientMaxBodyMB > 2048 {
		return validationErr("client_max_body_mb %d must be within 1..2048", app.ClientMaxBodyMB)
	}

	switch app.DeployMode {
	case "image":
		if err := ValidateImageRef(app.Image); err != nil {
			return err
		}
	case "dockerfile":
		if err := ValidateGitURL(app.GitURL); err != nil {
			return err
		}
		if err := ValidateGitRef(app.GitRef); err != nil {
			return err
		}
		if err := ValidateRelativeBuildPath(app.DockerfilePath, "dockerfile_path"); err != nil {
			return err
		}
		if err := ValidateRelativeBuildPath(app.ContextDir, "context_dir"); err != nil {
			return err
		}
		if err := ValidateEnvMap(app.BuildArgs); err != nil {
			return err
		}
	case "compose":
		res := ValidateComposeYAML(app.ComposeYAML)
		if !res.Valid {
			return validationErr("compose_yaml failed security validation: %s", strings.Join(res.Violations, "; "))
		}
	default:
		return validationErr("invalid deploy_mode %q (allowed: image, dockerfile, compose)", app.DeployMode)
	}
	return nil
}

func sealEnvVarInputs(
	ctx context.Context,
	appID string,
	inputs []EnvVarInput,
	existingByKey map[string]EnvVarRecord,
	sealer SecretSealer,
) ([]EnvVarRecord, error) {
	if len(inputs) > maxEnvEntries {
		return nil, validationErr("too many env vars: %d exceeds max %d", len(inputs), maxEnvEntries)
	}
	purpose := "env:" + appID
	seen := make(map[string]struct{}, len(inputs))
	records := make([]EnvVarRecord, 0, len(inputs))

	for _, in := range inputs {
		key := strings.TrimSpace(in.Key)
		if err := ValidateEnvKey(key); err != nil {
			return nil, err
		}
		if _, dup := seen[key]; dup {
			return nil, validationErr("duplicate env key %q", key)
		}
		seen[key] = struct{}{}

		if err := ValidateEnvValue(key, in.Value); err != nil {
			return nil, err
		}

		rec := EnvVarRecord{
			AppID:    appID,
			Key:      key,
			IsSecret: in.IsSecret,
		}
		if existing, ok := existingByKey[key]; ok {
			rec.ID = existing.ID
			rec.CreatedAt = existing.CreatedAt
		}

		if in.IsSecret {
			// Preserve existing encrypted secret when caller echoes back the masked placeholder.
			if in.Value == maskedSecretValue {
				if existing, ok := existingByKey[key]; ok && existing.IsSecret && len(existing.ValueCiphertext) > 0 {
					rec.ValueCiphertext = append([]byte(nil), existing.ValueCiphertext...)
					records = append(records, rec)
					continue
				}
			}
			ct, err := sealer.Seal(ctx, purpose, []byte(in.Value))
			if err != nil {
				return nil, fmt.Errorf("encrypt env secret %q: %w", key, err)
			}
			rec.ValuePlain = ""
			rec.ValueCiphertext = ct
		} else {
			rec.ValuePlain = in.Value
			rec.ValueCiphertext = nil
		}
		records = append(records, rec)
	}

	sort.Slice(records, func(i, j int) bool { return records[i].Key < records[j].Key })
	return records, nil
}

func decryptAppEnvMap(ctx context.Context, store AppStore, sealer SecretSealer, appID string) (map[string]string, error) {
	recs, err := store.ListEnvVars(ctx, appID)
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	purpose := "env:" + appID
	out := make(map[string]string, len(recs))
	for _, r := range recs {
		if r.IsSecret {
			if len(r.ValueCiphertext) == 0 {
				out[r.Key] = ""
				continue
			}
			pt, err := sealer.Open(ctx, purpose, r.ValueCiphertext)
			if err != nil {
				return nil, fmt.Errorf("decrypt env secret %q: %w", r.Key, err)
			}
			out[r.Key] = string(pt)
		} else {
			out[r.Key] = r.ValuePlain
		}
	}
	return out, nil
}

func decryptRegistryAuth(ctx context.Context, store AppStore, sealer SecretSealer, registryID string) (*RegistryAuth, error) {
	if strings.TrimSpace(registryID) == "" {
		return nil, nil
	}
	rec, found, err := store.GetRegistry(ctx, registryID)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("%w: registry %q", ErrNotFound, registryID)
	}
	pt, err := sealer.Open(ctx, "registry_auth", rec.PasswordCiphertext)
	if err != nil {
		return nil, err
	}
	return &RegistryAuth{
		Server:   rec.Server,
		Username: rec.Username,
		Password: string(pt),
	}, nil
}

func newReleaseID(releaseNum int) string {
	var buf [3]byte
	_, _ = rand.Read(buf[:])
	return fmt.Sprintf("r%d%s", releaseNum, hex.EncodeToString(buf[:]))
}

func slugifyAppID(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	prevDash := false
	for _, r := range lower {
		isAlnum := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if isAlnum || r == '_' {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 32 {
			break
		}
	}
	slug := strings.Trim(b.String(), "-_")
	if len(slug) > 32 {
		slug = slug[:32]
	}
	return slug
}

// isError reports whether err matches target or wraps it.
func isError(err, target error) bool {
	return errors.Is(err, target)
}
