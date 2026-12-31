package kernel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/core/addons"
	addonrpc "github.com/hosting-panel/hosting-panel/internal/core/addons/rpc"
	"github.com/hosting-panel/hosting-panel/internal/platform/cache"
	"github.com/hosting-panel/hosting-panel/internal/platform/config"
	"github.com/hosting-panel/hosting-panel/internal/platform/coordination"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
	"github.com/hosting-panel/hosting-panel/internal/platform/db"
	"github.com/hosting-panel/hosting-panel/internal/platform/eventbus"
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"github.com/hosting-panel/hosting-panel/internal/platform/outbox"
	"github.com/hosting-panel/hosting-panel/internal/platform/queue"
	"github.com/hosting-panel/hosting-panel/internal/platform/telemetry"
	"github.com/hosting-panel/hosting-panel/pkg/sdk"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

const (
	defaultServiceLabel    = "panel-server"
	defaultOutboxLeaseName = "core:outbox:relay"
	readyzCheckTimeout     = 3 * time.Second
	shutdownDrainTimeout   = 5 * time.Second

	// High-RPS default API protection budgets chosen to protect control-plane
	// capacity under extreme traffic without interfering with bursty legitimate
	// clients or integration/E2E test suites.
	defaultAPIRateLimitRPS    = 1000.0
	defaultAPIRateLimitBurst  = 2000
	defaultAPIBulkheadMaxConc = 512
	defaultAPIBulkheadWait    = 100 * time.Millisecond
)

// AddonHealthSummary captures aggregated addon health state for /readyz observability.
// A degraded or isolated addon is surfaced here without taking down the core /readyz probe.
type AddonHealthSummary struct {
	Total       int      `json:"total"`
	Healthy     int      `json:"healthy"`
	Degraded    int      `json:"degraded"`
	Isolated    int      `json:"isolated"`
	Disabled    int      `json:"disabled"`
	DegradedIDs []string `json:"degraded_ids"`
	IsolatedIDs []string `json:"isolated_ids"`
}

func emptyAddonHealthSummary() AddonHealthSummary {
	return AddonHealthSummary{
		DegradedIDs: []string{},
		IsolatedIDs: []string{},
	}
}

func addonHealthSummaryFromReport(rep addons.HealthReport) AddonHealthSummary {
	s := AddonHealthSummary{
		Total:       rep.Total,
		Healthy:     rep.Healthy,
		Degraded:    rep.Degraded,
		Isolated:    rep.Isolated,
		Disabled:    rep.Disabled,
		DegradedIDs: append([]string(nil), rep.DegradedAddons...),
		IsolatedIDs: append([]string(nil), rep.IsolatedAddons...),
	}
	return normalizeAddonHealthSummary(s)
}

// CoreHealthCheckFunc checks core control-plane dependencies (PostgreSQL & Dual Valkey)
// and returns per-dependency check strings or an error if the core is not ready.
type CoreHealthCheckFunc func(ctx context.Context) (map[string]string, error)

// AddonHealthProvider reports addon health summary for /readyz observability.
type AddonHealthProvider interface {
	HealthSummary(ctx context.Context) AddonHealthSummary
}

// Options configures optional Kernel bootstrap, addon host, and HTTP middleware settings.
type Options struct {
	Logger                *slog.Logger
	ServiceLabel          string
	RateLimit             *httpkit.RateLimitConfig
	Bulkhead              *httpkit.BulkheadConfig
	DisableOutboxRelay    bool
	OutboxLeaseName       string
	OutboxLeaseTTL        time.Duration
	OutboxPollInterval    time.Duration
	OutboxBatchSize       int
	CoreHealthCheck       CoreHealthCheckFunc
	AddonHealth           AddonHealthProvider
	AddonRegistry               *addons.Registry
	AddonVerifier               *addons.SignatureVerifier
	RequireAddonSignature       bool
	AllowUnsignedExternalAddons bool
	AddonBreakerConfig          addons.BreakerConfig
	AddonConfigs                map[string]map[string]string
	AddonAgentInvoker           addonrpc.AgentOpInvoker
	AddonNodeLister             addonrpc.NodeLister
	AddonSecretCipher           addonrpc.SecretCipher
	RegisterPermissions         func(perms ...string) error
	UnregisterPermissions       func(perms ...string)
}

// Option mutates kernel Options during Bootstrap or New.
type Option func(*Options)

// WithLogger sets the structured logger used by background kernel loops and addons.
func WithLogger(logger *slog.Logger) Option {
	return func(o *Options) {
		if logger != nil {
			o.Logger = logger
		}
	}
}

// WithServiceLabel overrides the "service" field emitted by /healthz and /readyz.
func WithServiceLabel(label string) Option {
	return func(o *Options) {
		if strings.TrimSpace(label) != "" {
			o.ServiceLabel = strings.TrimSpace(label)
		}
	}
}

// WithRateLimit overrides the default API token-bucket rate limiter settings.
func WithRateLimit(cfg httpkit.RateLimitConfig) Option {
	return func(o *Options) {
		copied := cfg
		o.RateLimit = &copied
	}
}

// WithBulkhead overrides the default API concurrency bulkhead settings.
func WithBulkhead(cfg httpkit.BulkheadConfig) Option {
	return func(o *Options) {
		copied := cfg
		o.Bulkhead = &copied
	}
}

// WithOutboxRelayDisabled disables starting the background leader-gated outbox relay.
func WithOutboxRelayDisabled() Option {
	return func(o *Options) {
		o.DisableOutboxRelay = true
	}
}

// WithCoreHealthCheck overrides the core dependency health probe used by /readyz.
func WithCoreHealthCheck(fn CoreHealthCheckFunc) Option {
	return func(o *Options) {
		o.CoreHealthCheck = fn
	}
}

// WithAddonHealthProvider configures a custom addon health summary provider for /readyz.
func WithAddonHealthProvider(p AddonHealthProvider) Option {
	return func(o *Options) {
		o.AddonHealth = p
	}
}

// WithAddonRegistry supplies a pre-constructed addons.Registry instead of creating a default one.
func WithAddonRegistry(reg *addons.Registry) Option {
	return func(o *Options) {
		o.AddonRegistry = reg
	}
}

// WithAddonVerifier configures Ed25519 manifest signature verification for addons.
func WithAddonVerifier(verifier *addons.SignatureVerifier, requireForExternal bool) Option {
	return func(o *Options) {
		o.AddonVerifier = verifier
		o.RequireAddonSignature = requireForExternal
	}
}

// WithAllowUnsignedExternalAddons permits loading unsigned external bundles (dev/test ONLY).
func WithAllowUnsignedExternalAddons(allow bool) Option {
	return func(o *Options) {
		o.AllowUnsignedExternalAddons = allow
	}
}

// WithAddonBreakerConfig overrides the default circuit-breaker and concurrency bulkhead config for addons.
func WithAddonBreakerConfig(cfg addons.BreakerConfig) Option {
	return func(o *Options) {
		o.AddonBreakerConfig = cfg
	}
}

// WithAddonConfigs supplies immutable per-addon key/value configuration maps.
func WithAddonConfigs(cfgs map[string]map[string]string) Option {
	return func(o *Options) {
		o.AddonConfigs = cfgs
	}
}

// WithAddonAgentInvoker configures the HostBrokerService AgentOpInvoker used by Tier-2 external addons.
func WithAddonAgentInvoker(invoker addonrpc.AgentOpInvoker) Option {
	return func(o *Options) {
		o.AddonAgentInvoker = invoker
	}
}

// WithAddonNodeLister configures the HostBrokerService NodeLister used by Tier-2 external addons.
func WithAddonNodeLister(lister addonrpc.NodeLister) Option {
	return func(o *Options) {
		o.AddonNodeLister = lister
	}
}

// WithAddonSecretCipher overrides the HostBrokerService SecretCipher used by Tier-2 external addons
// (defaults to the kernel's Master KEK encryptor wrapped with per-addon/purpose AAD binding).
func WithAddonSecretCipher(cipher addonrpc.SecretCipher) Option {
	return func(o *Options) {
		o.AddonSecretCipher = cipher
	}
}

// WithRegisterPermissions wires dynamic addon permission registration (e.g. tenancy.RegisterPermissions).
func WithRegisterPermissions(fn func(perms ...string) error) Option {
	return func(o *Options) {
		o.RegisterPermissions = fn
	}
}

// WithUnregisterPermissions wires dynamic addon permission cleanup (e.g. tenancy.UnregisterPermissions).
func WithUnregisterPermissions(fn func(perms ...string)) Option {
	return func(o *Options) {
		o.UnregisterPermissions = fn
	}
}

// Kernel is the Hoist Panel microkernel composition root that owns all Phase 1
// platform primitives (PostgreSQL pool with budgets, Dual Valkey isolation, 64-shard
// TwoTierCache + Pub/Sub invalidation, Transactional Outbox + leader-gated Relay,
// Telemetry Registry + W3C tracing, API rate limit & bulkhead) and the Phase 2
// Addon Registry lifecycle.
type Kernel struct {
	cfg          config.Config
	opts         Options
	logger       *slog.Logger
	serviceLabel string
	instanceID   string

	encryptor     *crypto.Encryptor
	pool          *pgxpool.Pool
	cacheRedis    *redis.Client
	queueRedis    *redis.Client
	twoTier       *cache.TwoTierCache
	invalidator   *cache.RedisInvalidator
	bus           *eventbus.Bus
	outboxStore   *outbox.Store
	txMgr         *db.PgTxManager
	streamQueue   *queue.RedisStreamQueue
	elector       *coordination.Elector
	outboxRelay   *outbox.Relay
	telemetry        *telemetry.Registry
	addonRegistry    *addons.Registry
	addonVerifier    *addons.SignatureVerifier
	addonProvisioner *addonrpc.SchemaProvisioner
	rateLimiter      *httpkit.RateLimiter
	bulkhead         *httpkit.Bulkhead

	extMu              sync.RWMutex
	externalAddons     []*addonrpc.ProxyAddon
	externalRejected   []addonrpc.BundleError
	externalRuntimeDir string
	ownsRuntimeDir     bool
	addonAgentInvoker  addonrpc.AgentOpInvoker
	addonNodeLister    addonrpc.NodeLister
	addonSecretCipher  addonrpc.SecretCipher

	coreCheck   CoreHealthCheckFunc
	addonHealth AddonHealthProvider

	bgCtx    context.Context
	bgCancel context.CancelFunc
	bgWG     sync.WaitGroup

	started   atomic.Bool
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

// New constructs a lightweight Kernel with an in-memory Addon Registry and Telemetry
// Registry without opening PostgreSQL or Valkey sockets. Useful for unit testing HTTP
// probes, safe-mode behavior, metrics exposition, tracing, rate limiting, and addons.
func New(cfg config.Config, instanceID string, opts ...Option) *Kernel {
	o := applyOptions(opts)
	if strings.TrimSpace(instanceID) == "" {
		instanceID = "kernel-test"
	}
	reg := telemetry.NewRegistryWithService(cfg.ServiceName)
	bus := eventbus.New()
	bgCtx, bgCancel := context.WithCancel(context.Background())

	addonReg := o.AddonRegistry
	if addonReg == nil {
		addonReg = addons.NewRegistry(addons.RegistryConfig{
			Store:                       addons.NewMemoryStore(),
			Verifier:                    o.AddonVerifier,
			RequireSignatureForExternal: o.RequireAddonSignature,
			BreakerConfig:               o.AddonBreakerConfig,
			EventBus:                    bus,
			Telemetry:                   reg,
			Logger:                      o.Logger,
			RegisterPermissions:         o.RegisterPermissions,
			UnregisterPermissions:       o.UnregisterPermissions,
			AddonConfigs:                o.AddonConfigs,
		})
	}

	var enc *crypto.Encryptor
	addonCipher := o.AddonSecretCipher
	if len(cfg.MasterKEK) == 32 {
		if e, err := crypto.NewEncryptor(cfg.MasterKEK); err == nil {
			enc = e
			if addonCipher == nil {
				addonCipher = addonrpc.NewEncryptorSecretCipher(e)
			}
		}
	}

	return &Kernel{
		cfg:               cfg,
		opts:              o,
		logger:            o.Logger,
		serviceLabel:      o.ServiceLabel,
		instanceID:        instanceID,
		encryptor:         enc,
		bus:               bus,
		telemetry:         reg,
		addonRegistry:     addonReg,
		addonVerifier:     o.AddonVerifier,
		addonAgentInvoker: o.AddonAgentInvoker,
		addonNodeLister:   o.AddonNodeLister,
		addonSecretCipher: addonCipher,
		rateLimiter:       httpkit.NewRateLimiter(resolveRateLimitConfig(o.RateLimit)),
		bulkhead:          httpkit.NewBulkheadWithConfig(resolveBulkheadConfig(o.Bulkhead)),
		coreCheck:         o.CoreHealthCheck,
		addonHealth:       o.AddonHealth,
		bgCtx:             bgCtx,
		bgCancel:          bgCancel,
	}
}

// Bootstrap validates configuration, opens PostgreSQL with explicit pool budgets,
// runs idempotent migrations, verifies Dual Valkey isolation policies, initializes
// the 64-shard TwoTierCache + cross-replica Pub/Sub invalidation, wires the
// transactional outbox + leader-gated relay, initializes the PostgreSQL-backed
// Addon Registry + isolated schema migrator, and initializes telemetry & HTTP
// protection primitives.
//
// Callers should invoke Start(ctx) once domain modules and addons are registered
// to launch background loops (leader-gated outbox relay and addon StartAll).
func Bootstrap(ctx context.Context, cfg config.Config, opts ...Option) (*Kernel, error) {
	o := applyOptions(opts)

	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}

	encryptor, err := crypto.NewEncryptor(cfg.MasterKEK)
	if err != nil {
		return nil, fmt.Errorf("panel-server: init encryptor: %w", err)
	}

	pool, err := db.OpenPoolWithOptions(ctx, cfg.DatabaseURL, poolOptionsFromConfig(cfg))
	if err != nil {
		return nil, fmt.Errorf("panel-server: connect postgresql: %w", err)
	}

	var (
		cacheRedis *redis.Client
		queueRedis *redis.Client
		bgCancel   context.CancelFunc
	)
	cleanupOnErr := func() {
		if bgCancel != nil {
			bgCancel()
		}
		if queueRedis != nil {
			_ = queueRedis.Close()
		}
		if cacheRedis != nil {
			_ = cacheRedis.Close()
		}
		if pool != nil {
			pool.Close()
		}
	}

	if err := db.RunMigrations(ctx, pool); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: run migrations: %w", err)
	}

	cacheRedis, err = openAndVerifyValkey(ctx, cfg.CacheRedisURL, queue.PolicyAllKeysLRU, "CACHE_REDIS_URL")
	if err != nil {
		cleanupOnErr()
		return nil, err
	}

	queueRedis, err = openAndVerifyValkey(ctx, cfg.QueueRedisURL, queue.PolicyNoEviction, "QUEUE_REDIS_URL")
	if err != nil {
		cleanupOnErr()
		return nil, err
	}

	twoTierCache := cache.NewTwoTierCache(cacheRedis, cache.Options{})
	invalidator := cache.NewRedisInvalidator(twoTierCache, cacheRedis)

	var bgCtx context.Context
	bgCtx, bgCancel = context.WithCancel(context.Background())
	stopStartupWatch := context.AfterFunc(ctx, bgCancel)
	subErr := invalidator.StartSubscriber(bgCtx)
	if !stopStartupWatch() && subErr == nil {
		subErr = ctx.Err()
	}
	if subErr != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: start cache invalidation subscriber: %w", subErr)
	}

	telemetryReg := telemetry.NewRegistryWithService(cfg.ServiceName)
	telemetryReg.RegisterCollector(func(reg *telemetry.Registry) {
		stats := twoTierCache.Stats()
		reg.CacheL1HitsTotal.SetAtLeast(float64(stats.L1Hits))
		reg.CacheL1MissesTotal.SetAtLeast(float64(stats.L1Misses))

		pstat := pool.Stat()
		reg.DBPoolConns.Set(float64(pstat.AcquiredConns()), "acquired")
		reg.DBPoolConns.Set(float64(pstat.IdleConns()), "idle")
		reg.DBPoolConns.Set(float64(pstat.TotalConns()), "total")
		reg.DBPoolConns.Set(float64(pstat.MaxConns()), "max")
	})

	bus := eventbus.New()
	outboxStore, err := outbox.NewStore(pool, outbox.WithTraceIDExtractor(telemetry.TraceIDFromContext))
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: init outbox store: %w", err)
	}
	txMgr := db.NewTxManager(pool, invalidator, bus, db.WithOutboxWriter(outboxStore))
	streamQueue := queue.NewRedisStreamQueue(queueRedis)

	leaseName := strings.TrimSpace(o.OutboxLeaseName)
	if leaseName == "" {
		leaseName = defaultOutboxLeaseName
	}
	elector, err := coordination.NewElector(pool, coordination.Config{
		LeaseName: leaseName,
		HolderID:  twoTierCache.InstanceID(),
		LeaseTTL:  o.OutboxLeaseTTL,
		OnError: func(e error) {
			if o.Logger != nil && bgCtx.Err() == nil {
				o.Logger.Warn("kernel leader election error", "lease", leaseName, "error", e)
			}
		},
	})
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: init leader elector: %w", err)
	}

	outboxRelay, err := outbox.NewRelay(outbox.RelayConfig{
		Store:        outboxStore,
		Queue:        streamQueue,
		Elector:      elector,
		BatchSize:    o.OutboxBatchSize,
		PollInterval: o.OutboxPollInterval,
		OnLag: func(lag outbox.LagStats) {
			telemetryReg.OutboxPending.Set(float64(lag.PendingCount))
		},
		OnError: func(e error) {
			if o.Logger != nil && bgCtx.Err() == nil {
				o.Logger.Warn("kernel outbox relay error", "error", e)
			}
		},
	})
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: init outbox relay: %w", err)
	}

	addonVerifier := o.AddonVerifier
	if addonVerifier == nil && strings.TrimSpace(cfg.AddonTrustedKeys) != "" {
		parsedVerifier, verErr := addonrpc.NewVerifierFromSpec(cfg.AddonTrustedKeys)
		if verErr != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("panel-server: parse PANEL_ADDON_TRUSTED_KEYS: %w", verErr)
		}
		addonVerifier = parsedVerifier
	}

	requireExtSig := o.RequireAddonSignature
	if !o.AllowUnsignedExternalAddons && (strings.TrimSpace(cfg.AddonsDir) != "" || addonVerifier != nil) {
		requireExtSig = true
	}

	breakerCfg := o.AddonBreakerConfig
	if cfg.AddonBreakerCooldown > 0 && breakerCfg.Cooldown <= 0 {
		breakerCfg.Cooldown = cfg.AddonBreakerCooldown
	}

	addonProvisioner, provErr := addonrpc.NewSchemaProvisioner(pool, cfg.DatabaseURL)
	if provErr != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("panel-server: init addon schema provisioner: %w", provErr)
	}

	addonReg := o.AddonRegistry
	if addonReg == nil {
		addonStore, storeErr := addons.NewPostgresStore(pool)
		if storeErr != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("panel-server: init addon store: %w", storeErr)
		}
		addonMigrator, migErr := addons.NewSchemaMigrator(pool)
		if migErr != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("panel-server: init addon schema migrator: %w", migErr)
		}
		addonOutboxPub := func(pubCtx context.Context, evt sdk.OutboxEvent) error {
			return txMgr.RunInTx(pubCtx, func(txCtx context.Context, uow *db.UnitOfWork) error {
				_, insErr := outboxStore.InsertTx(txCtx, uow.Tx(), outbox.InsertInput{
					EventName:      evt.EventName,
					AggregateID:    evt.AggregateID,
					PayloadJSON:    evt.PayloadJSON,
					TraceID:        telemetry.TraceIDFromContext(txCtx),
					IdempotencyKey: evt.IdempotencyKey,
				})
				return insErr
			})
		}
		addonReg = addons.NewRegistry(addons.RegistryConfig{
			Store:                       addonStore,
			Migrator:                    addonMigrator,
			Verifier:                    addonVerifier,
			RequireSignatureForExternal: requireExtSig,
			BreakerConfig:               breakerCfg,
			Cache:                       twoTierCache,
			CacheInvalidator:            invalidator,
			EventBus:                    bus,
			OutboxPublisher:             addonOutboxPub,
			Telemetry:                   telemetryReg,
			Logger:                      o.Logger,
			RegisterPermissions:         o.RegisterPermissions,
			UnregisterPermissions:       o.UnregisterPermissions,
			AddonConfigs:                o.AddonConfigs,
		})
	}

	addonSecretCipher := o.AddonSecretCipher
	if addonSecretCipher == nil && encryptor != nil {
		addonSecretCipher = addonrpc.NewEncryptorSecretCipher(encryptor)
	}

	k := &Kernel{
		cfg:               cfg,
		opts:              o,
		logger:            o.Logger,
		serviceLabel:      o.ServiceLabel,
		instanceID:        twoTierCache.InstanceID(),
		encryptor:         encryptor,
		pool:              pool,
		cacheRedis:        cacheRedis,
		queueRedis:        queueRedis,
		twoTier:           twoTierCache,
		invalidator:       invalidator,
		bus:               bus,
		outboxStore:       outboxStore,
		txMgr:             txMgr,
		streamQueue:       streamQueue,
		elector:           elector,
		outboxRelay:       outboxRelay,
		telemetry:         telemetryReg,
		addonRegistry:     addonReg,
		addonVerifier:     addonVerifier,
		addonProvisioner:  addonProvisioner,
		addonAgentInvoker: o.AddonAgentInvoker,
		addonNodeLister:   o.AddonNodeLister,
		addonSecretCipher: addonSecretCipher,
		rateLimiter:       httpkit.NewRateLimiter(resolveRateLimitConfig(o.RateLimit)),
		bulkhead:          httpkit.NewBulkheadWithConfig(resolveBulkheadConfig(o.Bulkhead)),
		coreCheck:         o.CoreHealthCheck,
		addonHealth:       o.AddonHealth,
		bgCtx:             bgCtx,
		bgCancel:          bgCancel,
	}
	if k.coreCheck == nil {
		k.coreCheck = k.defaultCoreHealthCheck
	}
	return k, nil
}

// LoadExternalAddons discovers, cryptographically verifies (Ed25519 + binary SHA-256),
// provisions isolated PostgreSQL schemas/roles for, and registers all Tier-2 external
// addons from cfg.AddonsDir into k.Addons().
//
// In SafeMode, external bundles are verified and registered as disabled without launching
// any external OS daemon subprocesses (and without altering persisted core_addons status).
func (k *Kernel) LoadExternalAddons(ctx context.Context) (addonrpc.LoadResult, error) {
	if k == nil || k.addonRegistry == nil {
		return addonrpc.LoadResult{}, nil
	}
	addonsDir := strings.TrimSpace(k.cfg.AddonsDir)
	if addonsDir == "" {
		return addonrpc.LoadResult{}, nil
	}

	runtimeDir := strings.TrimSpace(k.cfg.AddonRuntimeDir)
	ownsRuntimeDir := false
	if runtimeDir == "" && !k.cfg.SafeMode {
		tmpDir, err := os.MkdirTemp("", "hp-ext-*")
		if err != nil {
			return addonrpc.LoadResult{}, fmt.Errorf("kernel: create external addon runtime dir: %w", err)
		}
		if chmodErr := os.Chmod(tmpDir, 0o700); chmodErr != nil {
			_ = os.RemoveAll(tmpDir)
			return addonrpc.LoadResult{}, fmt.Errorf("kernel: chmod external addon runtime dir: %w", chmodErr)
		}
		runtimeDir = tmpDir
		ownsRuntimeDir = true
	}

	verifier := k.addonVerifier
	if verifier == nil && strings.TrimSpace(k.cfg.AddonTrustedKeys) != "" {
		v, err := addonrpc.NewVerifierFromSpec(k.cfg.AddonTrustedKeys)
		if err != nil {
			if ownsRuntimeDir {
				_ = os.RemoveAll(runtimeDir)
			}
			return addonrpc.LoadResult{}, err
		}
		verifier = v
	}

	k.extMu.RLock()
	agentInvoker := k.addonAgentInvoker
	nodeLister := k.addonNodeLister
	secretCipher := k.addonSecretCipher
	k.extMu.RUnlock()

	res, err := addonrpc.LoadExternalAddons(ctx, addonsDir, addonrpc.LoadOptions{
		Verifier:         verifier,
		AllowUnsignedDev: k.opts.AllowUnsignedExternalAddons,
		RuntimeDir:       runtimeDir,
		SafeMode:         k.cfg.SafeMode,
		Logger:           k.logger,
		Provisioner:      k.addonProvisioner,
		AgentInvoker:     agentInvoker,
		NodeLister:       nodeLister,
		SecretCipher:     secretCipher,
		RestartBackoff:   k.cfg.AddonRestartBackoff,
	})
	if err != nil {
		if ownsRuntimeDir {
			_ = os.RemoveAll(runtimeDir)
		}
		return addonrpc.LoadResult{}, err
	}

	registered := make([]*addonrpc.ProxyAddon, 0, len(res.Addons))
	for _, proxy := range res.Addons {
		if regErr := k.addonRegistry.Register(proxy); regErr != nil {
			_ = proxy.ShutdownProcess(context.Background())
			res.Rejected = append(res.Rejected, addonrpc.BundleError{
				AddonID: proxy.Manifest().ID,
				Err:     regErr,
			})
			continue
		}
		registered = append(registered, proxy)
	}
	res.Addons = registered

	k.extMu.Lock()
	k.externalAddons = append(k.externalAddons, registered...)
	k.externalRejected = append(k.externalRejected, res.Rejected...)
	if runtimeDir != "" && k.externalRuntimeDir == "" {
		k.externalRuntimeDir = runtimeDir
		k.ownsRuntimeDir = ownsRuntimeDir
	}
	k.extMu.Unlock()

	return res, nil
}

// Start launches background kernel loops (leader-gated transactional outbox relay)
// and starts registered addons respecting cfg.SafeMode (in safe mode, non-core addons
// are skipped while built-in core addons start). Safe to call once; subsequent calls are no-ops.
func (k *Kernel) Start(ctx context.Context) error {
	if k == nil || k.closed.Load() {
		return nil
	}
	if !k.started.CompareAndSwap(false, true) {
		return nil
	}

	if k.addonRegistry != nil {
		if err := k.addonRegistry.StartAll(ctx, k.cfg.SafeMode); err != nil {
			k.started.Store(false)
			return fmt.Errorf("kernel: start addons: %w", err)
		}
		// Ensure any external Tier-2 addon left disabled (by safe mode or persisted operator disable)
		// has zero running subprocesses.
		k.extMu.RLock()
		externals := append([]*addonrpc.ProxyAddon(nil), k.externalAddons...)
		k.extMu.RUnlock()
		for _, proxy := range externals {
			view, err := k.addonRegistry.Get(ctx, proxy.Manifest().ID)
			if err == nil && (view.Status == sdk.StatusDisabled || view.Status == sdk.StatusInstalled) {
				_ = proxy.ShutdownProcess(ctx)
			}
		}
	}

	if k.outboxRelay != nil && !k.opts.DisableOutboxRelay {
		k.bgWG.Add(1)
		go func() {
			defer k.bgWG.Done()
			if err := k.outboxRelay.Run(k.bgCtx); err != nil && !errors.Is(err, context.Canceled) && k.bgCtx.Err() == nil {
				if k.logger != nil {
					k.logger.Warn("kernel outbox relay exited unexpectedly", "error", err)
				}
			}
		}()
	}

	return nil
}

// MarkShuttingDown flips /readyz probes to 503 Service Unavailable during graceful drain.
func (k *Kernel) MarkShuttingDown() {
	if k != nil {
		k.closed.Store(true)
	}
}

// Close gracefully stops running addons, terminates background loops (outbox relay,
// L1 Pub/Sub subscriber), waits for in-flight leader lease release before tearing down
// pools, and closes Valkey clients and PostgreSQL pool.
func (k *Kernel) Close(ctx context.Context) error {
	if k == nil {
		return nil
	}
	k.closeOnce.Do(func() {
		k.closed.Store(true)

		waitCtx := ctx
		var waitCancel context.CancelFunc
		if waitCtx == nil {
			waitCtx, waitCancel = context.WithTimeout(context.Background(), shutdownDrainTimeout)
		} else if _, hasDeadline := waitCtx.Deadline(); !hasDeadline {
			waitCtx, waitCancel = context.WithTimeout(waitCtx, shutdownDrainTimeout)
		}
		if waitCancel != nil {
			defer waitCancel()
		}

		var errs []error
		if k.addonRegistry != nil {
			if err := k.addonRegistry.StopAll(waitCtx); err != nil {
				errs = append(errs, fmt.Errorf("stop addons: %w", err))
			}
		}

		// Guarantee every external Tier-2 daemon subprocess and owned runtime socket dir is cleaned up.
		k.extMu.RLock()
		externals := append([]*addonrpc.ProxyAddon(nil), k.externalAddons...)
		rtDir := k.externalRuntimeDir
		ownsRT := k.ownsRuntimeDir
		k.extMu.RUnlock()
		for _, proxy := range externals {
			if err := proxy.ShutdownProcess(waitCtx); err != nil {
				errs = append(errs, fmt.Errorf("shutdown external addon %q: %w", proxy.Manifest().ID, err))
			}
		}
		if ownsRT && rtDir != "" {
			_ = os.RemoveAll(rtDir)
		}

		if k.bgCancel != nil {
			k.bgCancel()
		}

		// Wait for background loops (outbox relay + leader lease release) before closing PG/Valkey.
		waitDone := make(chan struct{})
		go func() {
			k.bgWG.Wait()
			close(waitDone)
		}()

		select {
		case <-waitDone:
		case <-waitCtx.Done():
		}

		if k.cacheRedis != nil {
			if err := k.cacheRedis.Close(); err != nil {
				errs = append(errs, fmt.Errorf("close cache valkey: %w", err))
			}
		}
		if k.queueRedis != nil {
			if err := k.queueRedis.Close(); err != nil {
				errs = append(errs, fmt.Errorf("close queue valkey: %w", err))
			}
		}
		if k.pool != nil {
			k.pool.Close()
		}
		k.closeErr = errors.Join(errs...)
	})
	return k.closeErr
}

// Config returns the active kernel configuration snapshot.
func (k *Kernel) Config() config.Config { return k.cfg }

// SafeMode reports whether the kernel was booted in safe mode.
func (k *Kernel) SafeMode() bool { return k != nil && k.cfg.SafeMode }

// InstanceID returns the unique per-process instance identifier.
func (k *Kernel) InstanceID() string {
	if k == nil {
		return ""
	}
	return k.instanceID
}

// Encryptor returns the configured AES-256-GCM Master KEK encryptor.
func (k *Kernel) Encryptor() *crypto.Encryptor { return k.encryptor }

// Pool returns the PostgreSQL pgxpool.Pool opened with explicit pool budgets.
func (k *Kernel) Pool() *pgxpool.Pool { return k.pool }

// CacheRedis returns the L2 Cache Valkey client (allkeys-lru).
func (k *Kernel) CacheRedis() *redis.Client { return k.cacheRedis }

// QueueRedis returns the durable Queue Valkey client (noeviction + AOF).
func (k *Kernel) QueueRedis() *redis.Client { return k.queueRedis }

// TwoTierCache returns the 64-shard byte-bounded L1 + L2 TwoTierCache.
func (k *Kernel) TwoTierCache() *cache.TwoTierCache { return k.twoTier }

// Invalidator returns the cross-replica Valkey Pub/Sub cache invalidator.
func (k *Kernel) Invalidator() *cache.RedisInvalidator { return k.invalidator }

// EventBus returns the in-process domain event bus.
func (k *Kernel) EventBus() *eventbus.Bus { return k.bus }

// OutboxStore returns the PostgreSQL transactional outbox store.
func (k *Kernel) OutboxStore() *outbox.Store { return k.outboxStore }

// TxManager returns the UnitOfWork PgTxManager wired with post-commit eviction and transactional outbox.
func (k *Kernel) TxManager() *db.PgTxManager { return k.txMgr }

// StreamQueue returns the durable Valkey Streams queue.
func (k *Kernel) StreamQueue() *queue.RedisStreamQueue { return k.streamQueue }

// Elector returns the durable PostgreSQL leader elector.
func (k *Kernel) Elector() *coordination.Elector { return k.elector }

// OutboxRelay returns the leader-gated transactional outbox relay.
func (k *Kernel) OutboxRelay() *outbox.Relay { return k.outboxRelay }

// Telemetry returns the Prometheus-compatible telemetry registry.
func (k *Kernel) Telemetry() *telemetry.Registry { return k.telemetry }

// Addons returns the wired microkernel Addon Lifecycle Registry.
func (k *Kernel) Addons() *addons.Registry { return k.addonRegistry }

// Logger returns the structured kernel logger.
func (k *Kernel) Logger() *slog.Logger {
	if k == nil || k.logger == nil {
		return slog.Default()
	}
	return k.logger
}

// AddonProvisioner returns the PostgreSQL isolated schema/role provisioner for Tier-2 addons.
func (k *Kernel) AddonProvisioner() *addonrpc.SchemaProvisioner {
	if k == nil {
		return nil
	}
	return k.addonProvisioner
}

// AddonSecretCipher returns the configured per-addon HostBrokerService SecretCipher.
func (k *Kernel) AddonSecretCipher() addonrpc.SecretCipher {
	if k == nil {
		return nil
	}
	k.extMu.RLock()
	defer k.extMu.RUnlock()
	return k.addonSecretCipher
}

// SetAddonAgentInvoker sets or updates the HostBrokerService AgentOpInvoker prior to LoadExternalAddons.
func (k *Kernel) SetAddonAgentInvoker(invoker addonrpc.AgentOpInvoker) {
	if k == nil {
		return
	}
	k.extMu.Lock()
	k.addonAgentInvoker = invoker
	k.extMu.Unlock()
}

// SetAddonNodeLister sets or updates the HostBrokerService NodeLister prior to LoadExternalAddons.
func (k *Kernel) SetAddonNodeLister(lister addonrpc.NodeLister) {
	if k == nil {
		return
	}
	k.extMu.Lock()
	k.addonNodeLister = lister
	k.extMu.Unlock()
}

// SetAddonSecretCipher sets or updates the HostBrokerService SecretCipher prior to LoadExternalAddons.
func (k *Kernel) SetAddonSecretCipher(cipher addonrpc.SecretCipher) {
	if k == nil {
		return
	}
	k.extMu.Lock()
	k.addonSecretCipher = cipher
	k.extMu.Unlock()
}

// ExternalAddons returns a snapshot slice of loaded Tier-2 external ProxyAddons.
func (k *Kernel) ExternalAddons() []*addonrpc.ProxyAddon {
	if k == nil {
		return nil
	}
	k.extMu.RLock()
	defer k.extMu.RUnlock()
	return append([]*addonrpc.ProxyAddon(nil), k.externalAddons...)
}

// RejectedExternalAddons returns any external addon bundles rejected during LoadExternalAddons.
func (k *Kernel) RejectedExternalAddons() []addonrpc.BundleError {
	if k == nil {
		return nil
	}
	k.extMu.RLock()
	defer k.extMu.RUnlock()
	return append([]addonrpc.BundleError(nil), k.externalRejected...)
}

func (k *Kernel) defaultCoreHealthCheck(ctx context.Context) (map[string]string, error) {
	if k.pool == nil || k.cacheRedis == nil || k.queueRedis == nil {
		return nil, errors.New("core storage dependencies are not initialized")
	}
	if err := k.pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("postgresql ping failed: %v", err)
	}
	if err := k.cacheRedis.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("cache valkey ping failed: %v", err)
	}
	if err := queue.VerifyValkeyPolicy(ctx, k.cacheRedis, queue.PolicyAllKeysLRU); err != nil {
		return nil, fmt.Errorf("cache valkey policy check failed: %v", err)
	}
	if err := k.queueRedis.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("queue valkey ping failed: %v", err)
	}
	if err := queue.VerifyValkeyPolicy(ctx, k.queueRedis, queue.PolicyNoEviction); err != nil {
		return nil, fmt.Errorf("queue valkey policy check failed: %v", err)
	}
	checks := map[string]string{
		"postgres":     "ok",
		"cache_valkey": queue.PolicyAllKeysLRU,
		"queue_valkey": queue.PolicyNoEviction,
	}
	if sockPath := strings.TrimSpace(k.cfg.AgentSocketPath); sockPath != "" {
		if fi, statErr := os.Stat(sockPath); statErr == nil && fi.Mode()&os.ModeSocket != 0 {
			conn, dialErr := net.DialTimeout("unix", sockPath, 150*time.Millisecond)
			if dialErr == nil {
				_ = conn.Close()
				checks["local_agent_socket"] = "ok"
			} else {
				checks["local_agent_socket"] = "unreachable"
			}
		}
	}
	return checks, nil
}

// ValidateConfig validates required storage URLs and enforces Dual Valkey distinct-server isolation.
func ValidateConfig(cfg config.Config) error {
	if strings.TrimSpace(cfg.DatabaseURL) == "" {
		return errors.New("panel-server: DATABASE_URL is required")
	}
	if strings.TrimSpace(cfg.CacheRedisURL) == "" {
		return errors.New("panel-server: CACHE_REDIS_URL is required")
	}
	if strings.TrimSpace(cfg.QueueRedisURL) == "" {
		return errors.New("panel-server: QUEUE_REDIS_URL is required")
	}

	cacheEP, err := normalizeRedisServerEndpoint(cfg.CacheRedisURL)
	if err != nil {
		return fmt.Errorf("panel-server: invalid CACHE_REDIS_URL: %w", err)
	}
	queueEP, err := normalizeRedisServerEndpoint(cfg.QueueRedisURL)
	if err != nil {
		return fmt.Errorf("panel-server: invalid QUEUE_REDIS_URL: %w", err)
	}
	if cacheEP == queueEP {
		return errors.New("panel-server: CACHE_REDIS_URL and QUEUE_REDIS_URL must point to distinct Valkey instances")
	}
	return nil
}

func poolOptionsFromConfig(cfg config.Config) db.PoolOptions {
	var stmtTimeout time.Duration
	if cfg.DBStatementTimeoutMS > 0 {
		stmtTimeout = time.Duration(cfg.DBStatementTimeoutMS) * time.Millisecond
	}
	return db.PoolOptions{
		MaxConns:         cfg.DBMaxConns,
		MinConns:         cfg.DBMinConns,
		MaxConnLifetime:  cfg.DBMaxConnLifetime,
		MaxConnIdleTime:  cfg.DBMaxConnIdleTime,
		StatementTimeout: stmtTimeout,
	}
}

func applyOptions(opts []Option) Options {
	o := Options{
		Logger:          slog.Default(),
		ServiceLabel:    defaultServiceLabel,
		OutboxLeaseName: defaultOutboxLeaseName,
	}
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if strings.TrimSpace(o.ServiceLabel) == "" {
		o.ServiceLabel = defaultServiceLabel
	}
	return o
}

func resolveRateLimitConfig(override *httpkit.RateLimitConfig) httpkit.RateLimitConfig {
	if override != nil {
		return *override
	}
	return httpkit.RateLimitConfig{
		RequestsPerSecond: defaultAPIRateLimitRPS,
		Burst:             defaultAPIRateLimitBurst,
	}
}

func resolveBulkheadConfig(override *httpkit.BulkheadConfig) httpkit.BulkheadConfig {
	if override != nil {
		return *override
	}
	return httpkit.BulkheadConfig{
		MaxConcurrent: defaultAPIBulkheadMaxConc,
		WaitTimeout:   defaultAPIBulkheadWait,
	}
}

func normalizeRedisServerEndpoint(rawURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "unix":
		sockPath := u.Path
		if sockPath == "" {
			sockPath = u.Opaque
		}
		if sockPath == "" {
			return "", errors.New("unix redis URL missing socket path")
		}
		return "unix:" + filepath.Clean(sockPath), nil

	case "redis", "rediss", "valkey", "valkeys":
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if host == "" {
			return "", errors.New("redis URL missing host")
		}
		switch host {
		case "localhost", "localhost.", "127.0.0.1", "::1", "0:0:0:0:0:0:0:1":
			host = "127.0.0.1"
		}
		port := u.Port()
		if port == "" {
			port = "6379"
		}
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid port %q", port)
		}
		return fmt.Sprintf("%s:%d", host, p), nil

	default:
		return "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
}

func normalizeValkeyURLForGoRedis(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	lower := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(lower, "valkey://"):
		return "redis://" + trimmed[len("valkey://"):]
	case strings.HasPrefix(lower, "valkeys://"):
		return "rediss://" + trimmed[len("valkeys://"):]
	default:
		return trimmed
	}
}

func openAndVerifyValkey(ctx context.Context, rawURL, expectedPolicy, envName string) (*redis.Client, error) {
	opts, err := redis.ParseURL(normalizeValkeyURLForGoRedis(rawURL))
	if err != nil {
		return nil, fmt.Errorf("panel-server: parse %s: %w", envName, err)
	}
	client := redis.NewClient(opts)
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("panel-server: ping %s: %w", envName, err)
	}
	if err := queue.VerifyValkeyPolicy(ctx, client, expectedPolicy); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("panel-server: %s policy check failed: %w", envName, err)
	}
	return client, nil
}
