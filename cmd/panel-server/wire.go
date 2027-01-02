package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	builtinops "github.com/hosting-panel/hosting-panel/internal/addons/builtin/ops"
	builtinruntimes "github.com/hosting-panel/hosting-panel/internal/addons/builtin/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	"github.com/hosting-panel/hosting-panel/internal/core/fleet"
	"github.com/hosting-panel/hosting-panel/internal/core/kernel"
	"github.com/hosting-panel/hosting-panel/internal/modules/access"
	accesshttp "github.com/hosting-panel/hosting-panel/internal/modules/access/http"
	accessrepo "github.com/hosting-panel/hosting-panel/internal/modules/access/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/applications"
	appshttp "github.com/hosting-panel/hosting-panel/internal/modules/applications/http"
	appsrepo "github.com/hosting-panel/hosting-panel/internal/modules/applications/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/backups"
	backupshttp "github.com/hosting-panel/hosting-panel/internal/modules/backups/http"
	backupsrepo "github.com/hosting-panel/hosting-panel/internal/modules/backups/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/cron"
	cronhttp "github.com/hosting-panel/hosting-panel/internal/modules/cron/http"
	cronrepo "github.com/hosting-panel/hosting-panel/internal/modules/cron/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/databases"
	databaseshttp "github.com/hosting-panel/hosting-panel/internal/modules/databases/http"
	databasesrepo "github.com/hosting-panel/hosting-panel/internal/modules/databases/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/domains"
	domainshttp "github.com/hosting-panel/hosting-panel/internal/modules/domains/http"
	domainsrepo "github.com/hosting-panel/hosting-panel/internal/modules/domains/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/files"
	fileshttp "github.com/hosting-panel/hosting-panel/internal/modules/files/http"
	"github.com/hosting-panel/hosting-panel/internal/modules/hosting"
	hostinghttp "github.com/hosting-panel/hosting-panel/internal/modules/hosting/http"
	hostingrepo "github.com/hosting-panel/hosting-panel/internal/modules/hosting/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/identity"
	identityhttp "github.com/hosting-panel/hosting-panel/internal/modules/identity/http"
	identityrepo "github.com/hosting-panel/hosting-panel/internal/modules/identity/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/nodes"
	nodeshttp "github.com/hosting-panel/hosting-panel/internal/modules/nodes/http"
	nodesrepo "github.com/hosting-panel/hosting-panel/internal/modules/nodes/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/observability"
	observabilityhttp "github.com/hosting-panel/hosting-panel/internal/modules/observability/http"
	observabilityrepo "github.com/hosting-panel/hosting-panel/internal/modules/observability/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	runtimeshttp "github.com/hosting-panel/hosting-panel/internal/modules/runtimes/http"
	runtimeproviders "github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers"
	runtimesrepo "github.com/hosting-panel/hosting-panel/internal/modules/runtimes/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/security"
	securityhttp "github.com/hosting-panel/hosting-panel/internal/modules/security/http"
	securityrepo "github.com/hosting-panel/hosting-panel/internal/modules/security/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/tenancy"
	tenancyhttp "github.com/hosting-panel/hosting-panel/internal/modules/tenancy/http"
	tenancyrepo "github.com/hosting-panel/hosting-panel/internal/modules/tenancy/repo"
	"github.com/hosting-panel/hosting-panel/internal/modules/workflows"
	workflowshttp "github.com/hosting-panel/hosting-panel/internal/modules/workflows/http"
	workflowsrepo "github.com/hosting-panel/hosting-panel/internal/modules/workflows/repo"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/config"
	orchrepo "github.com/hosting-panel/hosting-panel/internal/services/orchestrator/repo"
	"github.com/hosting-panel/hosting-panel/web"
)

// App is the fully wired Modular Monolith Control Plane composition root.
type App struct {
	kernel      *kernel.Kernel
	invalidator *cache.RedisInvalidator
	agentDialer *nodes.GRPCAgentDialer

	identitySvc     identity.Service
	tenancySvc      *tenancy.Service
	nodesSvc        *nodes.Service
	runtimeRegistry *runtimes.Registry
	runtimesSvc     *runtimes.Service
	appsSvc         *applications.Service
	workflowsSvc    *workflows.Service
	obsSvc          *observability.Service
	filesSvc        *files.Service
	accessSvc       *access.Service
	domainsSvc      *domains.Service
	cronSvc         *cron.Service
	databasesSvc    *databases.Service
	backupsSvc      *backups.Service
	securitySvc     *security.Service
	hostingSvc      *hosting.Service

	handler http.Handler
}

// BuildApp delegates platform bootstrapping to internal/core/kernel, wires all 14
// built-in Modular Monolith modules via explicit constructor DI, optionally seeds
// the bootstrap admin and local node, starts background kernel services, and mounts
// the unified HTTP API + embedded SPA handler.
func BuildApp(ctx context.Context, cfg config.Config) (*App, error) {
	brokerAgentInvoker := newAddonAgentOpInvokerAdapter(cfg.AgentSocketPath, nil, nil)
	brokerNodeLister := newAddonNodeListerAdapter(cfg.AgentSocketPath, nil)

	k, err := kernel.Bootstrap(
		ctx,
		cfg,
		kernel.WithRegisterPermissions(tenancy.RegisterPermissions),
		kernel.WithUnregisterPermissions(tenancy.UnregisterPermissions),
		kernel.WithAddonAgentInvoker(brokerAgentInvoker),
		kernel.WithAddonNodeLister(brokerNodeLister),
	)
	if err != nil {
		return nil, err
	}
	cleanupOnErr := func() {
		_ = k.Close(context.Background())
	}

	pool := k.Pool()
	twoTierCache := k.TwoTierCache()
	invalidator := k.Invalidator()
	txMgr := k.TxManager()
	streamQueue := k.StreamQueue()
	encryptor := k.Encryptor()

	// 1. Tenancy module (PostgreSQL FOR UPDATE + UnitOfWork post-commit eviction + TwoTierCache).
	tenancyRepo := tenancyrepo.NewPostgresRepository(pool)
	tenancyTxRunner := tenancyrepo.NewPostgresTxRunner(txMgr)
	tenancyCache := tenancyrepo.NewCacheAdapter(twoTierCache)
	tenancyAuthz := tenancy.NewAuthorizer(tenancyRepo, tenancyCache)
	tenancySvc := tenancy.NewService(
		tenancyRepo,
		tenancyTxRunner,
		tenancyAuthz,
		tenancy.WithZoneCache(tenancyCache),
		tenancy.WithSubzoneCache(tenancyCache),
	)

	// 2. Identity module (PostgreSQL repo + WithAuditAuthorizer wired during route mounting).
	identityRepo := identityrepo.NewPostgresRepository(pool)
	identitySvc := identity.NewService(identityRepo)

	// 3. Nodes module (PostgreSQL repo + InternalCA + GRPCAgentDialer + tenancy.Authorizer).
	internalCA, err := loadOrGenerateInternalCA()
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: initialize internal CA: %w", err)
	}
	clientCert, err := internalCA.MintNodeCert(nodes.MintCertRequest{
		CommonName: "panel-server-control-plane",
	})
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: mint control-plane mTLS client cert: %w", err)
	}
	agentDialer, err := nodes.NewGRPCAgentDialer(nodes.GRPCAgentDialerConfig{
		CACertPEM:     []byte(internalCA.CertPEM()),
		ClientCertPEM: []byte(clientCert.CertPEM),
		ClientKeyPEM:  []byte(clientCert.KeyPEM),
	})
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: initialize gRPC agent dialer: %w", err)
	}
	nodesRepo := nodesrepo.NewPostgresRepository(pool)
	nodesSvc, err := nodes.NewService(nodesRepo, newNodesAuthorizerAdapter(tenancyAuthz), internalCA)
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: initialize nodes service: %w", err)
	}
	addonDirectDialer, err := fleet.NewGRPCDirectDialer(fleet.GRPCDirectDialerConfig{
		CACertPEM:     []byte(internalCA.CertPEM()),
		ClientCertPEM: []byte(clientCert.CertPEM),
		ClientKeyPEM:  []byte(clientCert.KeyPEM),
	})
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: initialize addon agent dialer: %w", err)
	}
	addonFleetDialer := fleet.NewFleetDialer(fleet.FleetDialerConfig{
		Direct:       addonDirectDialer,
		PreferDirect: true,
	})
	brokerAgentInvoker.Bind(nodesSvc, addonFleetDialer)
	brokerNodeLister.Bind(nodesSvc)

	// 4. Runtimes module (PostgreSQL store + Registry + all 7 built-in providers + L1-only matrix cache).
	runtimeRegistry := runtimes.NewRegistry()
	if err := runtimeproviders.RegisterAll(runtimeRegistry); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: register runtime providers: %w", err)
	}
	runtimesStore := runtimesrepo.NewPostgresStore(pool)
	runtimesCache := runtimesrepo.NewCatalogCacheAdapter(twoTierCache)
	runtimesTxRunner := runtimesrepo.NewTxRunner(txMgr)
	usageCounter := &deferredRuntimeUsageCounter{}
	runtimesSvc := runtimes.NewService(runtimes.ServiceConfig{
		Registry:     runtimeRegistry,
		Store:        runtimesStore,
		Cache:        runtimesCache,
		Tx:           runtimesTxRunner,
		Authorizer:   newRuntimesAuthorizerAdapter(tenancyAuthz),
		UsageCounter: usageCounter,
		NodeFactory:  newGRPCRuntimeNodeClientFactory(nodesSvc, agentDialer),
	})

	// 5. Applications module (PostgreSQL store + AppCacheAdapter + AES-256-GCM + tenancy/nodes/runtimes).
	appsStore := appsrepo.NewPostgresStore(pool)
	appsCache := appsrepo.NewAppCacheAdapter(twoTierCache, invalidator, appsrepo.CacheOptions{})
	appsTxRunner := appsrepo.NewTxRunner(txMgr)
	appsSvc := applications.NewService(applications.Dependencies{
		Store:               appsStore,
		Authorizer:          newAppsAuthorizerAdapter(tenancyAuthz),
		Quota:               newAppQuotaAdapter(tenancySvc, tenancyRepo, appsStore),
		Nodes:               newAppNodeLookupAdapter(nodesSvc, tenancyRepo),
		Runtimes:            newAppRuntimeCatalogAdapter(runtimesSvc),
		Cache:               appsCache,
		TxRunner:            appsTxRunner,
		Encryptor:           encryptor,
		NginxDecommissioner: newAppNginxDecommissionerAdapter(nodesSvc, agentDialer),
	})
	// Complete mutual interface binding synchronously before returning App.
	usageCounter.svc = appsSvc

	// 6. Workflows module (PostgreSQL store + post-commit StreamEnqueuer onto panel:workflows:v1).
	workflowsStore := workflowsrepo.NewPostgresStore(pool)
	workflowsTxRunner := workflowsrepo.NewTxRunner(txMgr)
	workflowsEnqueuer := workflowsrepo.NewStreamEnqueuer(streamQueue)
	orchStore, err := orchrepo.NewPostgresWorkflowStore(pool, orchrepo.WithEncryptor(encryptor))
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: init release lookup store: %w", err)
	}
	workflowsSvc := workflows.NewService(workflows.Dependencies{
		Store:         workflowsStore,
		TxRunner:      workflowsTxRunner,
		Enqueuer:      workflowsEnqueuer,
		AppLookup:     newWorkflowAppLookupAdapter(appsSvc, appsStore, appsCache),
		Authorizer:    newWorkflowsAuthorizerAdapter(tenancyAuthz),
		ReleaseLookup: newWorkflowReleaseLookupAdapter(orchStore),
	})

	// 7. Observability module (PostgreSQL telemetry store + two-tier metrics cache + L1-only wizard schemas + live agent & workflow streams + AES-256-GCM alert configs).
	obsStore := observabilityrepo.NewPostgresStore(pool)
	obsTxRunner := observabilityrepo.NewTxRunner(txMgr)
	obsMetricsCache := observabilityrepo.NewMetricsCacheAdapter(twoTierCache, invalidator, observabilityrepo.MetricsCacheOptions{})
	obsWizardCache := observabilityrepo.NewWizardCacheAdapter(twoTierCache, observabilityrepo.WizardCacheOptions{})
	obsSvc := observability.NewService(observability.Dependencies{
		Store:          obsStore,
		Authorizer:     newObsAuthorizerAdapter(tenancyAuthz),
		AppLookup:      newObsAppScopeLookupAdapter(appsSvc, appsStore, appsCache),
		ActiveReleases: newObsActiveReleaseLookupAdapter(orchStore),
		Agent:          newObsNodeAgentAdapter(nodesSvc, agentDialer),
		Workflows:      newObsWorkflowReaderAdapter(orchStore, workflowsStore),
		MetricsCache:   obsMetricsCache,
		WizardCache:    obsWizardCache,
		TxRunner:       obsTxRunner,
		Encryptor:      encryptor,
	})

	// Shared node-agent dialer adapter for Wave 2 gRPC modules.
	sharedAgentDialer := newNodeAgentDialerAdapter(nodesSvc, agentDialer)

	// 8. Files module (strict no-store jail-safe application file manager over node-agent gRPC).
	filesSvc := files.NewService(files.Dependencies{
		Authorizer: newFilesAuthorizerAdapter(tenancyAuthz),
		AppLookup:  newFilesAppLookupAdapter(appsStore, appsCache),
		Dialer:     sharedAgentDialer,
		Audit:      newFilesAuditSinkAdapter(identitySvc),
	})

	// 9. Access module (SFTP/SSH/FTPS accounts, SSH keys, live sessions, FileZilla export, WebSocket PTY terminal).
	accessStore := accessrepo.NewPostgresStore(pool)
	accessCache := accessrepo.NewAccountCacheAdapter(twoTierCache, invalidator, accessrepo.CacheOptions{})
	accessTxRunner := accessrepo.NewTxRunner(txMgr)
	accessSvc := access.NewService(access.Dependencies{
		Store:      accessStore,
		Authorizer: newAccessAuthorizerAdapter(tenancyAuthz),
		AppLookup:  newAccessAppLookupAdapter(appsStore, appsCache, nodesSvc),
		Dialer:     sharedAgentDialer,
		Cache:      accessCache,
		TxRunner:   accessTxRunner,
		Audit:      newAccessAuditSinkAdapter(identitySvc),
	})

	// 10. Domains module (ACME + AES-256-GCM custom TLS certificates, HTTP redirects, per-app Nginx tuning & live validation).
	domainsStore := domainsrepo.NewPostgresStore(pool)
	domainsCache := domainsrepo.NewCacheAdapter(twoTierCache, invalidator, domainsrepo.CacheOptions{})
	domainsTxRunner := domainsrepo.NewTxRunner(txMgr)
	domainsSvc := domains.NewService(domains.Dependencies{
		Store:      domainsStore,
		Authorizer: newDomainsAuthorizerAdapter(tenancyAuthz),
		AppLookup:  newDomainsAppScopeLookupAdapter(appsStore, appsCache),
		Agent:      newDomainsNodeAgentAdapter(nodesSvc, agentDialer),
		Cache:      domainsCache,
		TxRunner:   domainsTxRunner,
		Encryptor:  encryptor,
	})

	// 11. Cron module (per-app systemd.timer scheduled jobs + live uncached run execution history).
	cronStore := cronrepo.NewPostgresStore(pool)
	cronCache := cronrepo.NewCacheAdapter(twoTierCache, invalidator, cronrepo.CacheOptions{})
	cronTxRunner := cronrepo.NewTxRunner(txMgr)
	cronSvc := cron.NewService(cron.Dependencies{
		Store:      cronStore,
		Authorizer: newCronAuthorizerAdapter(tenancyAuthz),
		AppLookup:  newCronAppScopeLookupAdapter(appsStore, appsCache),
		Agent:      newCronNodeAgentAdapter(nodesSvc, agentDialer),
		Cache:      cronCache,
		TxRunner:   cronTxRunner,
	})

	// 12. Databases module (on-host PostgreSQL/MySQL/MariaDB provisioning, AES-256-GCM encrypted DSNs, dump/restore).
	databasesStore := databasesrepo.NewPostgresStore(pool)
	databasesCache := databasesrepo.NewDBCacheAdapter(twoTierCache, invalidator, databasesrepo.CacheOptions{})
	databasesTxRunner := databasesrepo.NewTxRunner(txMgr)
	databasesSvc := databases.NewService(databases.Dependencies{
		Store:      databasesStore,
		Authorizer: newDatabasesAuthorizerAdapter(tenancyAuthz),
		Apps:       newDatabasesAppScopeLookupAdapter(appsStore, appsCache),
		NodeAgent:  newDatabasesNodeAgentAdapter(nodesSvc, agentDialer),
		Cache:      databasesCache,
		TxRunner:   databasesTxRunner,
		Encryptor:  encryptor,
	})

	// 13. Backups module (local + S3/R2/MinIO/B2 AES-256-GCM encrypted targets, per-app policies, live encrypted snapshots/restore).
	backupsStore := backupsrepo.NewPostgresStore(pool)
	backupsCache := backupsrepo.NewBackupCacheAdapter(twoTierCache, invalidator, backupsrepo.CacheOptions{})
	backupsTxRunner := backupsrepo.NewTxRunner(txMgr)
	backupsSvc := backups.NewService(backups.Dependencies{
		Store:               backupsStore,
		Authorizer:          newBackupsAuthorizerAdapter(tenancyAuthz),
		Apps:                newBackupsAppScopeLookupAdapter(appsStore, appsCache),
		Databases:           databasesSvc,
		NodeAgent:           newBackupsNodeAgentAdapter(nodesSvc, agentDialer),
		Cache:               backupsCache,
		TxRunner:            backupsTxRunner,
		Encryptor:           encryptor,
		BackupEncryptionKey: deriveBackupArchiveKey(cfg.MasterKEK),
	})

	// 14. Security module (host firewall, live Fail2Ban & host services, per-site Basic Auth/IP rules, RFC 6238 2FA/TOTP).
	securityStore := securityrepo.NewPostgresStore(pool)
	securityCache := securityrepo.NewCacheAdapter(twoTierCache, invalidator, securityrepo.CacheOptions{})
	securityTxRunner := securityrepo.NewTxRunner(txMgr)
	securitySvc := security.NewService(security.Dependencies{
		Store:      securityStore,
		Authorizer: newSecurityAuthorizerAdapter(tenancyAuthz),
		AppLookup:  newSecurityAppScopeLookupAdapter(appsStore, appsCache),
		Agent:      newSecurityNodeAgentAdapter(nodesSvc, agentDialer),
		Audit:      newSecurityAuditSinkAdapter(identitySvc),
		Cache:      securityCache,
		TxRunner:   securityTxRunner,
		Encryptor:  encryptor,
	})

	// 15. Hosting module (cPanel/WHM Resellers, ACLs, Packages, Feature Lists, Accounts, Domains, Resources & Two-Tier Cache).
	hostingRepo := hostingrepo.NewPostgresRepository(pool)
	hostingTxRunner := hostingrepo.NewPostgresTxRunner(txMgr)
	hostingCache := hosting.NewTwoTierHostingCache(twoTierCache)
	hostingSvc := hosting.NewService(
		hostingRepo,
		hostingTxRunner,
		hosting.WithHostingCache(hostingCache),
		hosting.WithIdentityGateway(identitySvc),
		hosting.WithNodeDirectory(newHostingNodeDirectoryAdapter(nodesSvc)),
		hosting.WithReservedHosts(cfg.ReservedHosts),
		hosting.WithResourceRepository(hostingRepo),
		hosting.WithResourceAgentGateway(newHostingResourceAgentAdapter(nodesSvc, agentDialer)),
		hosting.WithBackupStreamGateway(newHostingBackupStreamAdapter(nodesSvc, agentDialer)),
		hosting.WithUserFileManagerGateway(newHostingFileManagerAdapter(nodesSvc, agentDialer)),
		hosting.WithMasterKEK(cfg.MasterKEK),
	)

	// Optional idempotent bootstrap admin seeding.
	if err := seedBootstrapAdminIfConfigured(ctx, identityRepo, identitySvc, tenancyRepo, tenancyTxRunner); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: bootstrap admin: %w", err)
	}

	// Optional idempotent local Unix-socket node auto-enrollment so single-server installs
	// immediately expose the local host in Nodes & Runtimes without manual enrollment.
	seedLocalNodeIfAvailable(ctx, cfg, nodesRepo, internalCA, agentDialer)

	// Register all 15 built-in Tier-1 core addons (8 operational domains + 7 runtime providers)
	// into the microkernel addon registry prior to k.Start(ctx).
	if err := builtinops.RegisterAll(k.Addons(), builtinops.Deps{
		Files:         filesSvc,
		Access:        accessSvc,
		Domains:       domainsSvc,
		Cron:          cronSvc,
		Databases:     databasesSvc,
		Backups:       backupsSvc,
		Security:      securitySvc,
		Observability: obsSvc,
	}); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: register built-in ops addons: %w", err)
	}
	if err := builtinruntimes.RegisterAll(k.Addons(), builtinruntimes.Deps{
		Registry: runtimeRegistry,
	}); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: register built-in runtime addons: %w", err)
	}

	// Discover, cryptographically verify (Ed25519 + SHA-256), provision isolated schemas for,
	// and register any configured Tier-2 out-of-process external addons (PANEL_ADDONS_DIR).
	// In --safe-mode, external bundles are verified without starting OS subprocesses.
	extRes, extErr := k.LoadExternalAddons(ctx)
	if extErr != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: load external Tier-2 addons: %w", extErr)
	}
	for _, rej := range extRes.Rejected {
		k.Logger().Warn("rejected external Tier-2 addon bundle during boot",
			"dir", rej.Dir,
			"addon_id", rej.AddonID,
			"error", rej.Err,
		)
	}

	// Start microkernel background loops (leader-gated transactional outbox relay & addons).
	if err := k.Start(ctx); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: start kernel: %w", err)
	}

	app := &App{
		kernel:          k,
		invalidator:     invalidator,
		agentDialer:     agentDialer,
		identitySvc:     identitySvc,
		tenancySvc:      tenancySvc,
		nodesSvc:        nodesSvc,
		runtimeRegistry: runtimeRegistry,
		runtimesSvc:     runtimesSvc,
		appsSvc:         appsSvc,
		workflowsSvc:    workflowsSvc,
		obsSvc:          obsSvc,
		filesSvc:        filesSvc,
		accessSvc:       accessSvc,
		domainsSvc:      domainsSvc,
		cronSvc:         cronSvc,
		databasesSvc:    databasesSvc,
		backupsSvc:      backupsSvc,
		securitySvc:     securitySvc,
		hostingSvc:      hostingSvc,
	}
	app.handler = app.buildHTTPHandler(cfg, tenancyAuthz)
	return app, nil
}

// Kernel returns the underlying microkernel instance.
func (a *App) Kernel() *kernel.Kernel { return a.kernel }

// Addons returns the wired microkernel Addon Lifecycle Registry.
func (a *App) Addons() *addons.Registry {
	if a == nil || a.kernel == nil {
		return nil
	}
	return a.kernel.Addons()
}

// Handler returns the unified Modular Monolith HTTP handler.
func (a *App) Handler() http.Handler {
	return a.handler
}

// InstanceID returns the unique per-process cache instance identifier for Pub/Sub L1 sync.
func (a *App) InstanceID() string {
	if a == nil || a.kernel == nil {
		return ""
	}
	return a.kernel.InstanceID()
}

// Identity returns the wired identity module Service.
func (a *App) Identity() identity.Service { return a.identitySvc }

// Tenancy returns the wired tenancy module Service.
func (a *App) Tenancy() *tenancy.Service { return a.tenancySvc }

// Nodes returns the wired nodes module Service.
func (a *App) Nodes() *nodes.Service { return a.nodesSvc }

// RuntimeRegistry returns the wired runtimes provider Registry.
func (a *App) RuntimeRegistry() *runtimes.Registry { return a.runtimeRegistry }

// Runtimes returns the wired runtimes module Service.
func (a *App) Runtimes() *runtimes.Service { return a.runtimesSvc }

// MarkShuttingDown flips readiness checks to 503 Service Unavailable during graceful drain.
func (a *App) MarkShuttingDown() {
	if a != nil && a.kernel != nil {
		a.kernel.MarkShuttingDown()
	}
}

// Applications returns the wired applications module Service.
func (a *App) Applications() *applications.Service { return a.appsSvc }

// Workflows returns the wired workflows module Service.
func (a *App) Workflows() *workflows.Service { return a.workflowsSvc }

// Observability returns the wired observability module Service.
func (a *App) Observability() *observability.Service { return a.obsSvc }

// Files returns the wired files module Service.
func (a *App) Files() *files.Service { return a.filesSvc }

// Access returns the wired access module Service.
func (a *App) Access() *access.Service { return a.accessSvc }

// Domains returns the wired domains module Service.
func (a *App) Domains() *domains.Service { return a.domainsSvc }

// Cron returns the wired cron module Service.
func (a *App) Cron() *cron.Service { return a.cronSvc }

// Databases returns the wired databases module Service.
func (a *App) Databases() *databases.Service { return a.databasesSvc }

// Backups returns the wired backups module Service.
func (a *App) Backups() *backups.Service { return a.backupsSvc }

// Security returns the wired security module Service.
func (a *App) Security() *security.Service { return a.securitySvc }

// Hosting returns the wired cPanel/WHM hosting module Service.
func (a *App) Hosting() *hosting.Service { return a.hostingSvc }

// Close gracefully terminates the microkernel (addons, outbox relay, L1 Pub/Sub subscriber)
// and closes Valkey and PostgreSQL pools.
func (a *App) Close(ctx context.Context) error {
	if a == nil {
		return nil
	}
	if a.agentDialer != nil {
		_ = a.agentDialer.Close()
	}
	if a.kernel == nil {
		return nil
	}
	return a.kernel.Close(ctx)
}

func (a *App) buildHTTPHandler(cfg config.Config, tenancyAuthz tenancy.Authorizer) http.Handler {
	distFS, distErr := web.DistFS()
	if distErr != nil {
		distFS = nil
	}

	return a.kernel.BuildHTTPHandler(kernel.HTTPConfig{
		RegisterPublicRoutes: func(rootMux *http.ServeMux) {
			// Identity mounts /api/v1/auth/login (public, no-store) plus authenticated no-store
			// /api/v1/auth/{logout,session,csrf,tokens,tokens/{id}} and /api/v1/audit.
			// Note: /api/v1/auth/2fa/* routes are mounted on authedMux by securityhttp.RegisterRoutes
			// and fall through /api/v1/ with session/token auth, CSRF, and strict no-store headers;
			// unknown /api/v1/auth/* paths return 404 RFC 9457 JSON with strict no-store headers.
			identityhttp.RegisterRoutes(
				rootMux,
				a.identitySvc,
				identityhttp.WithSecureCookie(cfg.SessionCookieSecure),
				identityhttp.WithAuditAuthorizer(newAuditAuthorizer(tenancyAuthz)),
				identityhttp.WithTwoFactorVerifier(newIdentityTwoFactorAdapter(a.securitySvc)),
			)
		},
		RegisterAuthedRoutes: func(authedMux *http.ServeMux) {
			tenancyhttp.RegisterRoutes(authedMux, a.tenancySvc)
			nodeshttp.RegisterRoutes(authedMux, a.nodesSvc)
			runtimeshttp.RegisterRoutes(authedMux, a.runtimesSvc)
			appshttp.RegisterRoutes(authedMux, a.appsSvc)
			workflowshttp.RegisterRoutes(authedMux, a.workflowsSvc)
			observabilityhttp.RegisterRoutes(authedMux, a.obsSvc)
			fileshttp.RegisterRoutes(authedMux, a.filesSvc)
			accesshttp.RegisterRoutes(authedMux, a.accessSvc)
			domainshttp.RegisterRoutes(authedMux, a.domainsSvc)
			cronhttp.RegisterRoutes(authedMux, a.cronSvc)
			databaseshttp.RegisterRoutes(authedMux, a.databasesSvc)
			backupshttp.RegisterRoutes(authedMux, a.backupsSvc)
			securityhttp.RegisterRoutes(authedMux, a.securitySvc)
			hostinghttp.RegisterRoutes(authedMux, hostinghttp.Deps{
				Hosting:         a.hostingSvc,
				Identity:        a.identitySvc,
				IsGlobalAdmin:   newHostingGlobalAdminChecker(tenancyAuthz),
				CallerExtractor: newHostingCallerExtractor(),
				SecureCookie:    cfg.SessionCookieSecure,
			})
		},
		AuthMiddleware:     identityhttp.AuthMiddleware(a.identitySvc),
		BypassAuth:         isMTLSNodeCallback,
		FallbackHandler:    NewSPAHandler(distFS),
		IsSensitiveNoStore: isModuleSensitiveNoStorePath,
		AddonHTTP: addons.HTTPConfig{
			AdminPermission:        string(tenancy.PermAddonsManage),
			CheckPermission:        newAddonPermissionChecker(tenancyAuthz),
			ResolveUserPermissions: newAddonUserPermissionsResolver(tenancyAuthz),
		},
	})
}

func isMTLSNodeCallback(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		return false
	}
	if c, err := r.Cookie(identityhttp.SessionCookieName); err == nil && c.Value != "" {
		return false
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/api/v1/nodes/")
	if !ok {
		return false
	}
	_, suffix, ok := strings.Cut(rest, "/")
	return ok && (suffix == "heartbeat" || suffix == "drift")
}

func isModuleSensitiveNoStorePath(p string) bool {
	if p == "/api/v1/alerts/active" || p == "/api/v1/alert-rules" || strings.HasPrefix(p, "/api/v1/alert-rules/") {
		return true
	}
	if p == "/api/v1/reseller/overview" || p == "/api/v1/cpanel/usage" ||
		p == "/api/v1/cpanel/valkey/rotate" || p == "/api/v1/cpanel/files" || strings.HasPrefix(p, "/api/v1/cpanel/files/") ||
		strings.HasSuffix(p, "/sso") || strings.HasSuffix(p, "/password") ||
		(strings.HasPrefix(p, "/api/v1/cpanel/domains/") && strings.HasSuffix(p, "/env")) ||
		(strings.HasPrefix(p, "/api/v1/cpanel/backups/") && strings.HasSuffix(p, "/download")) {
		return true
	}
	if strings.HasPrefix(p, "/api/v1/deployments/") && strings.HasSuffix(p, "/stream") {
		return true
	}
	if rest, ok := strings.CutPrefix(p, "/api/v1/nodes/"); ok {
		if _, suffix, hasSlash := strings.Cut(rest, "/"); hasSlash {
			if suffix == "fail2ban" || strings.HasPrefix(suffix, "fail2ban/") ||
				suffix == "services" || strings.HasPrefix(suffix, "services/") {
				return true
			}
		}
	}
	if rest, ok := strings.CutPrefix(p, "/api/v1/apps/"); ok {
		if _, suffix, hasSlash := strings.Cut(rest, "/"); hasSlash {
			if suffix == "secrets" || strings.HasPrefix(suffix, "secrets/") ||
				suffix == "staging/clone" || suffix == "staging/promote" ||
				strings.HasPrefix(suffix, "process/") ||
				suffix == "logs/stream" ||
				suffix == "metrics/live" ||
				suffix == "files" || strings.HasPrefix(suffix, "files/") ||
				suffix == "terminal/ws" ||
				suffix == "access/ssh-keys" || strings.HasPrefix(suffix, "access/ssh-keys/") ||
				suffix == "access/sessions" || strings.HasPrefix(suffix, "access/sessions/") ||
				(strings.HasPrefix(suffix, "access/accounts/") && (strings.HasSuffix(suffix, "/rotate-password") || strings.HasSuffix(suffix, "/filezilla"))) ||
				suffix == "certificates/issue-acme" ||
				suffix == "nginx/validate" ||
				(strings.HasPrefix(suffix, "cron/") && (strings.HasSuffix(suffix, "/run") || strings.HasSuffix(suffix, "/runs"))) ||
				(strings.HasPrefix(suffix, "databases/") && (strings.HasSuffix(suffix, "/rotate-password") || strings.HasSuffix(suffix, "/dump") || strings.HasSuffix(suffix, "/restore"))) ||
				suffix == "backups" || strings.HasPrefix(suffix, "backups/") {
				return true
			}
		}
	}
	return false
}

func loadOrGenerateInternalCA() (*nodes.InternalCA, error) {
	certFile := strings.TrimSpace(os.Getenv("PANEL_CA_CERT_FILE"))
	keyFile := strings.TrimSpace(os.Getenv("PANEL_CA_KEY_FILE"))
	if certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			return nil, errors.New("PANEL_CA_CERT_FILE and PANEL_CA_KEY_FILE must both be set")
		}
		certPEM, err := os.ReadFile(certFile)
		if err != nil {
			return nil, fmt.Errorf("read CA cert %q: %w", certFile, err)
		}
		keyPEM, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("read CA key %q: %w", keyFile, err)
		}
		return nodes.LoadCA(certPEM, keyPEM)
	}
	return nodes.GenerateCA(nodes.CAConfig{
		CommonName: "Hoist Panel Internal Root CA",
	})
}

func seedBootstrapAdminIfConfigured(
	ctx context.Context,
	identityRepo identity.Repository,
	identitySvc identity.Service,
	tenancyRepo tenancy.Repository,
	tenancyTxRunner tenancy.TxRunner,
) error {
	email := strings.ToLower(strings.TrimSpace(os.Getenv("BOOTSTRAP_ADMIN_EMAIL")))
	password := os.Getenv("BOOTSTRAP_ADMIN_PASSWORD")
	if email == "" && strings.TrimSpace(password) == "" {
		return nil
	}
	if email == "" || strings.TrimSpace(password) == "" {
		return errors.New("BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD must both be set")
	}

	user, err := identityRepo.GetUserByEmail(ctx, email)
	if err != nil {
		if !errors.Is(err, identity.ErrNotFound) {
			return fmt.Errorf("lookup bootstrap admin user: %w", err)
		}
		user, err = identitySvc.CreateUser(ctx, identity.CreateUserInput{
			Email:       email,
			Persona:     identity.PersonaRootAdmin,
			DisplayName: "Bootstrap Administrator",
			Password:    password,
		})
		if err != nil {
			if !errors.Is(err, identity.ErrAlreadyExists) {
				return fmt.Errorf("create bootstrap admin user: %w", err)
			}
			// Another replica raced us to create the bootstrap admin user; re-fetch cleanly.
			user, err = identityRepo.GetUserByEmail(ctx, email)
			if err != nil {
				return fmt.Errorf("refetch bootstrap admin user: %w", err)
			}
		}
	}

	bindings, err := tenancyRepo.ListRoleBindingsByUser(ctx, user.ID)
	if err != nil {
		return fmt.Errorf("list bootstrap admin role bindings: %w", err)
	}
	for _, b := range bindings {
		if b.ScopeType == tenancy.ScopeGlobal && b.Role == tenancy.RoleGlobalAdmin {
			return nil
		}
	}

	bindingID, err := newRandomUUIDv4()
	if err != nil {
		return fmt.Errorf("generate bootstrap binding id: %w", err)
	}
	binding := tenancy.RoleBinding{
		ID:        bindingID,
		UserID:    user.ID,
		ScopeType: tenancy.ScopeGlobal,
		Role:      tenancy.RoleGlobalAdmin,
		CreatedAt: time.Now().UTC(),
	}

	err = tenancyTxRunner.RunInTx(ctx, func(txCtx context.Context, tx tenancy.Tx) error {
		if createErr := tenancyRepo.CreateRoleBinding(txCtx, binding); createErr != nil {
			return createErr
		}
		tx.DeferEvict(
			[]string{tenancy.GrantsCacheKey(user.ID)},
			[]string{tenancy.GrantsTagUser(user.ID)},
		)
		return nil
	})
	if err != nil && !errors.Is(err, tenancy.ErrConflict) {
		return fmt.Errorf("grant bootstrap global_admin role binding: %w", err)
	}
	return nil
}

func newRandomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], b[10:16])
	return string(out[:]), nil
}

// seedLocalNodeIfAvailable checks whether the local node-agent Unix domain socket is
// reachable and idempotently enrolls it in nodes_inventory if not already present.
// Set BOOTSTRAP_LOCAL_NODE=false to disable auto-enrollment.
func seedLocalNodeIfAvailable(
	ctx context.Context,
	cfg config.Config,
	nodesRepo nodes.Repository,
	internalCA *nodes.InternalCA,
	agentDialer nodes.AgentDialer,
) {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("BOOTSTRAP_LOCAL_NODE")), "false") {
		return
	}
	sockPath := strings.TrimSpace(cfg.AgentSocketPath)
	if sockPath == "" {
		return
	}
	info, err := os.Stat(sockPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return
	}

	localAddr := "unix://" + filepath.Clean(sockPath)
	existing, err := nodesRepo.ListNodes(ctx)
	if err != nil {
		return
	}
	for _, n := range existing {
		if n.Address == localAddr {
			return
		}
	}

	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	client, closeConn, err := agentDialer.Dial(probeCtx, nodes.NodeInfo{
		ID:      "local-probe",
		Address: localAddr,
	})
	if err != nil {
		return
	}
	defer func() { _ = closeConn() }()

	hostResp, err := client.GetHostInfo(probeCtx, &agentv1.GetHostInfoRequest{})
	if err != nil {
		return
	}

	nodeName := sanitizeLocalNodeName(hostResp.GetHostname())
	if _, lookupErr := nodesRepo.GetNodeByName(ctx, nodeName); lookupErr == nil {
		nodeName = nodeName + "-local"
	}

	nodeID, err := newRandomUUIDv4()
	if err != nil {
		return
	}
	nodeID = "node_" + strings.ReplaceAll(nodeID, "-", "")[:12]

	minted, err := internalCA.MintNodeCert(nodes.MintCertRequest{
		CommonName: nodeID,
		DNSNames:   []string{nodeName, "localhost"},
	})
	if err != nil {
		return
	}

	now := time.Now().UTC()
	node := nodes.NodeInfo{
		ID:      nodeID,
		Name:    nodeName,
		Address: localAddr,
		Role:    nodes.RoleBoth,
		Status:  nodes.StatusOnline,
		OSInfo: nodes.OSInfo{
			Hostname:         hostResp.GetHostname(),
			OSID:             hostResp.GetOsId(),
			OSVersionID:      hostResp.GetOsVersionId(),
			OSPrettyName:     hostResp.GetOsPrettyName(),
			Arch:             hostResp.GetArch(),
			KernelVersion:    hostResp.GetKernelVersion(),
			SELinuxMode:      hostResp.GetSelinuxMode(),
			CgroupVersion:    hostResp.GetCgroupVersion(),
			CPUCores:         hostResp.GetCpuCores(),
			MemoryTotalBytes: hostResp.GetMemoryTotalBytes(),
			DiskTotalBytes:   hostResp.GetDiskTotalBytes(),
			DiskFreeBytes:    hostResp.GetDiskFreeBytes(),
			AgentVersion:     hostResp.GetAgentVersion(),
		},
		CertSerial:      minted.SerialNumber,
		CertFingerprint: minted.Fingerprint,
		CertExpiresAt:   minted.NotAfter,
		LastHeartbeatAt: now,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	_ = nodesRepo.CreateNode(ctx, node)
}

func sanitizeLocalNodeName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	var b strings.Builder
	for _, r := range trimmed {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
		if b.Len() >= 56 {
			break
		}
	}
	out := strings.TrimLeft(b.String(), "._-")
	if len(out) < 2 {
		return "local-node"
	}
	return out
}
