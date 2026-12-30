package applications

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

var (
	slugRegexp    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	envKeyRegexp  = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,127}$`)
	dbIdentRegexp = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)
	domainLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// Dependencies wires all narrow consumer interfaces required by Service.
type Dependencies struct {
	Store      AppStore
	Authorizer Authorizer
	Quota      QuotaChecker
	Nodes               NodeLookup
	Runtimes            RuntimeCatalog
	Cache               AppCache
	TxRunner            TxRunner
	Encryptor           *crypto.Encryptor
	NginxDecommissioner NginxDecommissioner
}

// Service implements scoped application lifecycle, encrypted secrets, managed DB attachments,
// 10-step wizard preflight, and runtime reference counting.
type Service struct {
	store               AppStore
	authz               Authorizer
	quota               QuotaChecker
	nodes               NodeLookup
	runtimes            RuntimeCatalog
	cache               AppCache
	txRunner            TxRunner
	encryptor           *crypto.Encryptor
	nginxDecommissioner NginxDecommissioner
}

// NewService constructs an applications Service.
func NewService(deps Dependencies) *Service {
	txRunner := deps.TxRunner
	if txRunner == nil {
		txRunner = directTxRunner{evictor: deps.Cache}
	}
	return &Service{
		store:               deps.Store,
		authz:               deps.Authorizer,
		quota:               deps.Quota,
		nodes:               deps.Nodes,
		runtimes:            deps.Runtimes,
		cache:               deps.Cache,
		txRunner:            txRunner,
		encryptor:           deps.Encryptor,
		nginxDecommissioner: deps.NginxDecommissioner,
	}
}

type directTxRunner struct {
	evictor AppCache
}

func (d directTxRunner) RunInTx(ctx context.Context, fn func(ctx context.Context, tx TxContext) error) error {
	tx := &memoryTxContext{}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	if d.evictor != nil && (len(tx.keys) > 0 || len(tx.tags) > 0) {
		return d.evictor.Evict(ctx, tx.keys, tx.tags)
	}
	return nil
}

func newID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

func validateDomain(raw string) (string, error) {
	d := NormalizeDomain(raw)
	if d == "" || len(d) > 253 {
		return "", fmt.Errorf("%w: invalid domain %q", ErrInvalidInput, raw)
	}
	if strings.ContainsAny(raw, "\n\r;\x00 \t\"'`$\\/") || strings.Contains(raw, "..") {
		return "", fmt.Errorf("%w: unsafe characters in domain %q", ErrInvalidInput, raw)
	}
	check := strings.TrimPrefix(d, "*.")
	labels := strings.Split(check, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%w: domain must contain at least two labels: %q", ErrInvalidInput, raw)
	}
	for _, lbl := range labels {
		if !domainLabelRe.MatchString(lbl) {
			return "", fmt.Errorf("%w: invalid domain label %q in %q", ErrInvalidInput, lbl, raw)
		}
	}
	return d, nil
}

func validateMigrationPolicy(p MigrationPolicy) (MigrationPolicy, error) {
	if p == "" {
		return MigrationPolicyManualOnly, nil
	}
	switch p {
	case MigrationPolicyManualOnly, MigrationPolicyAutoWithSnapshot, MigrationPolicyAuto:
		return p, nil
	default:
		return "", fmt.Errorf("%w: unsupported migration policy %q", ErrInvalidInput, p)
	}
}

func validatePort(port int) error {
	if port == 0 {
		return nil
	}
	if port < MinManagedPort || port > MaxManagedPort {
		return fmt.Errorf("%w: port %d outside managed range %d-%d", ErrInvalidInput, port, MinManagedPort, MaxManagedPort)
	}
	return nil
}

func validateEnvKey(k string) error {
	if strings.ContainsAny(k, "\n\r=;\x00 \t\"'`$") || !envKeyRegexp.MatchString(k) {
		return fmt.Errorf("%w: invalid env key %q", ErrInvalidInput, k)
	}
	return nil
}

func validateEnvValue(v string) error {
	if strings.ContainsAny(v, "\n\r\x00") {
		return fmt.Errorf("%w: secret value must not contain newline, carriage return, or NUL bytes", ErrInvalidInput)
	}
	return nil
}

func validateResourceLimits(r ResourceLimits) error {
	if r.CPUMillicores < 0 || r.MemoryMB < 0 || r.DiskGB < 0 || r.TasksMax < 0 {
		return fmt.Errorf("%w: resource limits must be non-negative", ErrInvalidInput)
	}
	return nil
}

func validateUpdateStatus(st AppStatus) error {
	switch st {
	case AppStatusActive, AppStatusPaused, AppStatusStopped, AppStatusProvisioning:
		return nil
	default:
		return fmt.Errorf("%w: invalid or disallowed app status %q", ErrInvalidInput, st)
	}
}

func sameOptionalString(a, b *string) bool {
	var sa, sb string
	if a != nil {
		sa = *a
	}
	if b != nil {
		sb = *b
	}
	return sa == sb
}

func validateDBEngineType(t DBEngineType) error {
	switch t {
	case DBEnginePostgres, DBEngineMySQL, DBEngineRedis, DBEngineValkey:
		return nil
	default:
		return fmt.Errorf("%w: unsupported db engine type %q", ErrInvalidInput, t)
	}
}

func (s *Service) requireAppScopeAndPerm(ctx context.Context, userID, perm string, app AppSpec) error {
	if s.authz == nil {
		return ErrForbidden
	}
	// Fail-closed IDOR check: out-of-scope callers MUST receive ErrNotFound (404), never leaking existence.
	scope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return err
	}
	if !scope.Allows(app.ZoneID, app.SubzoneID) {
		return ErrNotFound
	}
	ok, err := s.authz.CanAccess(ctx, userID, perm, app.ZoneID, app.SubzoneID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrForbidden
	}
	return nil
}

func (s *Service) loadSpecCached(ctx context.Context, appID string) (AppSpec, error) {
	if s.cache != nil {
		app, found, err := s.cache.GetOrLoadSpec(ctx, CacheKeySpec(appID), func(ctx context.Context) (AppSpec, bool, error) {
			loaded, err := s.store.GetApp(ctx, appID)
			if errors.Is(err, ErrNotFound) {
				return AppSpec{}, false, nil
			}
			if err != nil {
				return AppSpec{}, false, err
			}
			return loaded, true, nil
		})
		if err != nil {
			return AppSpec{}, err
		}
		if !found {
			return AppSpec{}, ErrNotFound
		}
		return app.Clone(), nil
	}
	return s.store.GetApp(ctx, appID)
}

// CreateApp validates inputs, checks authorization/domains/quotas, persists the AppSpec inside a tx,
// and schedules post-commit cache invalidation for the spec and bound domains.
func (s *Service) CreateApp(ctx context.Context, userID string, req CreateAppRequest) (AppSpec, error) {
	if strings.TrimSpace(req.ZoneID) == "" || strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.ProviderID) == "" {
		return AppSpec{}, fmt.Errorf("%w: zone_id, name, and provider_id are required", ErrInvalidInput)
	}
	if req.Slug == "" || !slugRegexp.MatchString(req.Slug) {
		return AppSpec{}, fmt.Errorf("%w: invalid slug %q", ErrInvalidInput, req.Slug)
	}
	if err := validatePort(req.Port); err != nil {
		return AppSpec{}, err
	}
	if err := validateResourceLimits(req.Resources); err != nil {
		return AppSpec{}, err
	}
	policy, err := validateMigrationPolicy(req.MigrationPolicy)
	if err != nil {
		return AppSpec{}, err
	}

	if s.authz == nil {
		return AppSpec{}, ErrForbidden
	}
	var subzoneID *string
	if req.SubzoneID != nil && strings.TrimSpace(*req.SubzoneID) != "" {
		s := strings.TrimSpace(*req.SubzoneID)
		subzoneID = &s
	}
	allowed, err := s.authz.CanAccess(ctx, userID, PermAppsWrite, req.ZoneID, subzoneID)
	if err != nil {
		return AppSpec{}, err
	}
	if !allowed {
		return AppSpec{}, ErrForbidden
	}

	var stagingOfAppID *string
	if req.StagingOfAppID != nil && strings.TrimSpace(*req.StagingOfAppID) != "" {
		parentID := strings.TrimSpace(*req.StagingOfAppID)
		parentApp, err := s.store.GetApp(ctx, parentID)
		if err != nil {
			return AppSpec{}, err
		}
		callerScope, err := s.authz.AllowedScope(ctx, userID)
		if err != nil {
			return AppSpec{}, err
		}
		if !callerScope.Allows(parentApp.ZoneID, parentApp.SubzoneID) {
			return AppSpec{}, ErrNotFound
		}
		if parentApp.ZoneID != req.ZoneID || !sameOptionalString(parentApp.SubzoneID, subzoneID) {
			return AppSpec{}, fmt.Errorf("%w: staging app must belong to the same zone and subzone as parent app", ErrInvalidInput)
		}
		stagingOfAppID = &parentID
	}

	var primaryDomain string
	if req.PrimaryDomain != "" {
		primaryDomain, err = validateDomain(req.PrimaryDomain)
		if err != nil {
			return AppSpec{}, err
		}
	}
	domains := make([]string, 0, len(req.Domains))
	for _, raw := range req.Domains {
		d, derr := validateDomain(raw)
		if derr != nil {
			return AppSpec{}, derr
		}
		domains = append(domains, d)
	}

	now := time.Now().UTC()
	buildNode := req.BuildNodeID
	if buildNode == "" {
		buildNode = req.TargetNodeID
	}
	app := AppSpec{
		ID:              newID("app"),
		Name:            strings.TrimSpace(req.Name),
		Slug:            req.Slug,
		ZoneID:          req.ZoneID,
		SubzoneID:       subzoneID,
		BuildNodeID:     buildNode,
		TargetNodeID:    req.TargetNodeID,
		ProviderID:      strings.TrimSpace(req.ProviderID),
		RuntimeVersion:  strings.TrimSpace(req.RuntimeVersion),
		MigrationPolicy: policy,
		Status:          AppStatusActive,
		Port:            req.Port,
		PrimaryDomain:   primaryDomain,
		Domains:         domains,
		Resources:       req.Resources,
		StagingOfAppID:  stagingOfAppID,
		CreatedAt:       now,
		UpdatedAt:       now,
	}.Clone()

	if s.quota != nil {
		for _, d := range app.AllDomains() {
			if err := s.quota.VerifyDomainAllowed(ctx, app.ZoneID, app.SubzoneID, d); err != nil {
				return AppSpec{}, fmt.Errorf("%w: %v", ErrForbidden, err)
			}
		}
		qReq := QuotaRequest{
			Apps:          1,
			CPUMillicores: app.Resources.CPUMillicores,
			MemoryMB:      app.Resources.MemoryMB,
			DiskGB:        app.Resources.DiskGB,
		}
		if err := s.quota.CheckQuotaHeadroom(ctx, app.ZoneID, app.SubzoneID, qReq); err != nil {
			return AppSpec{}, fmt.Errorf("%w: %v", ErrQuotaExceeded, err)
		}
	}

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.CreateApp(ctx, app); err != nil {
			return err
		}
		evictKeys := []string{CacheKeySpec(app.ID)}
		for _, d := range app.AllDomains() {
			evictKeys = append(evictKeys, CacheKeyDomain(d))
		}
		tx.DeferEvict(evictKeys, []string{CacheTagApp(app.ID)})
		return nil
	})
	if err != nil {
		return AppSpec{}, err
	}
	return app.Clone(), nil
}

// GetApp returns an application spec using two-tier caching while enforcing fail-closed 404 IDOR checks.
func (s *Service) GetApp(ctx context.Context, userID, appID string) (AppSpec, error) {
	app, err := s.loadSpecCached(ctx, appID)
	if err != nil {
		return AppSpec{}, err
	}
	if err := s.requireAppScopeAndPerm(ctx, userID, PermAppsRead, app); err != nil {
		return AppSpec{}, err
	}
	return app.Clone(), nil
}

// ListApps returns all applications strictly within the caller's authorized (zone_id, subzone_id) scope.
func (s *Service) ListApps(ctx context.Context, userID string) ([]AppSpec, error) {
	if s.authz == nil {
		return nil, ErrForbidden
	}
	scope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return nil, err
	}
	return s.store.ListAppsByScope(ctx, scope)
}

// UpdateApp applies partial mutations transactionally and evicts affected spec + domain keys post-commit.
func (s *Service) UpdateApp(ctx context.Context, userID, appID string, req UpdateAppRequest) (AppSpec, error) {
	existing, err := s.store.GetApp(ctx, appID)
	if err != nil {
		return AppSpec{}, err
	}
	if err := s.requireAppScopeAndPerm(ctx, userID, PermAppsWrite, existing); err != nil {
		return AppSpec{}, err
	}

	updated := existing.Clone()
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			return AppSpec{}, fmt.Errorf("%w: name cannot be empty", ErrInvalidInput)
		}
		updated.Name = name
	}
	if req.BuildNodeID != nil {
		updated.BuildNodeID = strings.TrimSpace(*req.BuildNodeID)
	}
	if req.TargetNodeID != nil {
		updated.TargetNodeID = strings.TrimSpace(*req.TargetNodeID)
	}
	if req.RuntimeVersion != nil {
		updated.RuntimeVersion = strings.TrimSpace(*req.RuntimeVersion)
	}
	if req.MigrationPolicy != nil {
		p, perr := validateMigrationPolicy(*req.MigrationPolicy)
		if perr != nil {
			return AppSpec{}, perr
		}
		updated.MigrationPolicy = p
	}
	if req.Status != nil {
		if err := validateUpdateStatus(*req.Status); err != nil {
			return AppSpec{}, err
		}
		updated.Status = *req.Status
	}
	if req.Port != nil {
		if err := validatePort(*req.Port); err != nil {
			return AppSpec{}, err
		}
		updated.Port = *req.Port
	}
	if req.PrimaryDomain != nil {
		if *req.PrimaryDomain == "" {
			updated.PrimaryDomain = ""
		} else {
			d, derr := validateDomain(*req.PrimaryDomain)
			if derr != nil {
				return AppSpec{}, derr
			}
			updated.PrimaryDomain = d
		}
	}
	if req.Domains != nil {
		normalized := make([]string, 0, len(req.Domains))
		for _, raw := range req.Domains {
			d, derr := validateDomain(raw)
			if derr != nil {
				return AppSpec{}, derr
			}
			normalized = append(normalized, d)
		}
		updated.Domains = normalized
	}
	if req.Resources != nil {
		if err := validateResourceLimits(*req.Resources); err != nil {
			return AppSpec{}, err
		}
		updated.Resources = *req.Resources
	}

	if s.quota != nil && (req.PrimaryDomain != nil || req.Domains != nil) {
		for _, d := range updated.AllDomains() {
			if err := s.quota.VerifyDomainAllowed(ctx, updated.ZoneID, updated.SubzoneID, d); err != nil {
				return AppSpec{}, fmt.Errorf("%w: %v", ErrForbidden, err)
			}
		}
	}
	if s.quota != nil && req.Resources != nil {
		deltaCPU := max(0, updated.Resources.CPUMillicores-existing.Resources.CPUMillicores)
		deltaMem := max(0, updated.Resources.MemoryMB-existing.Resources.MemoryMB)
		deltaDisk := max(0, updated.Resources.DiskGB-existing.Resources.DiskGB)
		if deltaCPU > 0 || deltaMem > 0 || deltaDisk > 0 {
			if err := s.quota.CheckQuotaHeadroom(ctx, updated.ZoneID, updated.SubzoneID, QuotaRequest{
				Apps:          0,
				CPUMillicores: deltaCPU,
				MemoryMB:      deltaMem,
				DiskGB:        deltaDisk,
			}); err != nil {
				return AppSpec{}, fmt.Errorf("%w: %v", ErrQuotaExceeded, err)
			}
		}
	}

	updated.UpdatedAt = time.Now().UTC()

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.UpdateApp(ctx, updated); err != nil {
			return err
		}
		evictKeys := []string{CacheKeySpec(updated.ID)}
		seen := map[string]struct{}{}
		for _, d := range append(existing.AllDomains(), updated.AllDomains()...) {
			k := CacheKeyDomain(d)
			if _, ok := seen[k]; !ok {
				seen[k] = struct{}{}
				evictKeys = append(evictKeys, k)
			}
		}
		tx.DeferEvict(evictKeys, []string{CacheTagApp(updated.ID)})
		return nil
	})
	if err != nil {
		return AppSpec{}, err
	}
	return updated.Clone(), nil
}

// DeleteApp removes an app within caller's scope and evicts spec + domain cache keys post-commit.
// If an optional NginxDecommissioner is configured, it cleans up the managed vhost best-effort post-commit.
func (s *Service) DeleteApp(ctx context.Context, userID, appID string) error {
	existing, err := s.store.GetApp(ctx, appID)
	if err != nil {
		return err
	}
	if err := s.requireAppScopeAndPerm(ctx, userID, PermAppsDelete, existing); err != nil {
		return err
	}
	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.DeleteApp(ctx, appID); err != nil {
			return err
		}
		evictKeys := []string{CacheKeySpec(appID)}
		for _, d := range existing.AllDomains() {
			evictKeys = append(evictKeys, CacheKeyDomain(d))
		}
		tx.DeferEvict(evictKeys, []string{CacheTagApp(appID)})
		return nil
	})
	if err != nil {
		return err
	}
	if s.nginxDecommissioner != nil && strings.TrimSpace(existing.TargetNodeID) != "" {
		_ = s.nginxDecommissioner.RemoveAppVhost(ctx, existing.TargetNodeID, appID)
	}
	return nil
}

// ResolveByDomain resolves an FQDN to its immutable DomainRouting record using apps:domain:v1:{fqdn}.
func (s *Service) ResolveByDomain(ctx context.Context, fqdn string) (DomainRouting, error) {
	norm := NormalizeDomain(fqdn)
	if norm == "" {
		return DomainRouting{}, ErrNotFound
	}
	if s.cache != nil {
		route, found, err := s.cache.GetOrLoadDomain(ctx, CacheKeyDomain(norm), func(ctx context.Context) (DomainRouting, bool, error) {
			loaded, err := s.store.ResolveDomain(ctx, norm)
			if errors.Is(err, ErrNotFound) {
				return DomainRouting{}, false, nil
			}
			if err != nil {
				return DomainRouting{}, false, err
			}
			return loaded, true, nil
		})
		if err != nil {
			return DomainRouting{}, err
		}
		if !found {
			return DomainRouting{}, ErrNotFound
		}
		return route.Clone(), nil
	}
	return s.store.ResolveDomain(ctx, norm)
}

// SetSecrets encrypts env values with AES-256-GCM and persists only ciphertext at rest.
func (s *Service) SetSecrets(ctx context.Context, userID, appID string, kv map[string]string) error {
	if s.encryptor == nil {
		return errors.New("applications: encryptor not configured")
	}
	app, err := s.store.GetApp(ctx, appID)
	if err != nil {
		return err
	}
	if err := s.requireAppScopeAndPerm(ctx, userID, PermAppsSecretsWrite, app); err != nil {
		return err
	}
	now := time.Now().UTC()
	records := make([]SecretRecord, 0, len(kv))
	for k, v := range kv {
		if err := validateEnvKey(k); err != nil {
			return err
		}
		if err := validateEnvValue(v); err != nil {
			return err
		}
		ct, err := s.encryptor.Encrypt([]byte(v))
		if err != nil {
			return fmt.Errorf("applications: encrypt secret %s: %w", k, err)
		}
		records = append(records, SecretRecord{
			AppID:      appID,
			Key:        k,
			Ciphertext: ct,
			UpdatedAt:  now,
		})
	}
	return s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.UpsertSecrets(ctx, appID, records); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeySpec(appID)}, []string{CacheTagApp(appID)})
		return nil
	})
}

// ListSecretsMasked returns secret key metadata with masked values ("********") and never decrypts.
func (s *Service) ListSecretsMasked(ctx context.Context, userID, appID string) ([]SecretMetadata, error) {
	app, err := s.store.GetApp(ctx, appID)
	if err != nil {
		return nil, err
	}
	if err := s.requireAppScopeAndPerm(ctx, userID, PermAppsRead, app); err != nil {
		return nil, err
	}
	records, err := s.store.ListSecretRecords(ctx, appID)
	if err != nil {
		return nil, err
	}
	out := make([]SecretMetadata, 0, len(records))
	for _, rec := range records {
		out = append(out, SecretMetadata{
			Key:         rec.Key,
			MaskedValue: MaskedSecretValue,
			UpdatedAt:   rec.UpdatedAt,
		})
	}
	return out, nil
}

// GetDecryptedSecrets decrypts secret values directly from the store without ever touching L1/L2 cache.
func (s *Service) GetDecryptedSecrets(ctx context.Context, userID, appID string) (map[string]string, error) {
	if s.encryptor == nil {
		return nil, errors.New("applications: encryptor not configured")
	}
	// Bypass cache completely on the secret decryption path.
	app, err := s.store.GetApp(ctx, appID)
	if err != nil {
		return nil, err
	}
	if err := s.requireAppScopeAndPerm(ctx, userID, PermAppsSecretsRead, app); err != nil {
		return nil, err
	}
	records, err := s.store.ListSecretRecords(ctx, appID)
	if err != nil {
		return nil, err
	}
	plain := make(map[string]string, len(records))
	for _, rec := range records {
		pt, err := s.encryptor.Decrypt(rec.Ciphertext)
		if err != nil {
			return nil, fmt.Errorf("applications: decrypt secret %s: %w", rec.Key, err)
		}
		plain[rec.Key] = string(pt)
	}
	return plain, nil
}

// RegisterDBEngine registers a managed PostgreSQL/MySQL/Redis/Valkey engine (global_admin only)
// with its admin DSN encrypted via AES-256-GCM.
func (s *Service) RegisterDBEngine(ctx context.Context, userID string, req RegisterDBEngineRequest) (DBEngine, error) {
	if s.authz == nil {
		return DBEngine{}, ErrForbidden
	}
	scope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return DBEngine{}, err
	}
	if !scope.All {
		return DBEngine{}, ErrForbidden
	}
	ok, err := s.authz.CanAccess(ctx, userID, PermDBEngineManage, "", nil)
	if err != nil {
		return DBEngine{}, err
	}
	if !ok {
		return DBEngine{}, ErrForbidden
	}
	if s.encryptor == nil {
		return DBEngine{}, errors.New("applications: encryptor not configured")
	}
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.AdminDSN) == "" {
		return DBEngine{}, fmt.Errorf("%w: name and admin_dsn are required", ErrInvalidInput)
	}
	if err := validateDBEngineType(req.EngineType); err != nil {
		return DBEngine{}, err
	}

	encDSN, err := s.encryptor.Encrypt([]byte(req.AdminDSN))
	if err != nil {
		return DBEngine{}, fmt.Errorf("applications: encrypt admin dsn: %w", err)
	}
	engine := DBEngine{
		ID:             newID("dbe"),
		Name:           strings.TrimSpace(req.Name),
		EngineType:     req.EngineType,
		Host:           strings.TrimSpace(req.Host),
		MaskedAdminDSN: MaskedSecretValue,
		CreatedBy:      userID,
		CreatedAt:      time.Now().UTC(),
	}
	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, _ TxContext) error {
		return s.store.CreateDBEngine(ctx, DBEngineRecord{
			Engine:            engine,
			EncryptedAdminDSN: encDSN,
		})
	})
	if err != nil {
		return DBEngine{}, err
	}
	return engine, nil
}

// ListDBEngines lists registered managed DB/cache engines (credentials always masked).
// Fails closed if caller holds zero authorized scopes.
func (s *Service) ListDBEngines(ctx context.Context, userID string) ([]DBEngine, error) {
	if s.authz == nil {
		return nil, ErrForbidden
	}
	scope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return nil, err
	}
	if scope.IsEmpty() {
		return nil, ErrForbidden
	}
	return s.store.ListDBEngines(ctx)
}

// AttachDB attaches a logical database/user profile to an application or staging app.
func (s *Service) AttachDB(ctx context.Context, userID, appID string, req AttachDBRequest) (DBAttachment, error) {
	if s.encryptor == nil {
		return DBAttachment{}, errors.New("applications: encryptor not configured")
	}
	app, err := s.store.GetApp(ctx, appID)
	if err != nil {
		return DBAttachment{}, err
	}
	if err := s.requireAppScopeAndPerm(ctx, userID, PermAppsWrite, app); err != nil {
		return DBAttachment{}, err
	}
	engineRec, err := s.store.GetDBEngine(ctx, req.EngineID)
	if err != nil {
		return DBAttachment{}, err
	}
	if !dbIdentRegexp.MatchString(req.LogicalDBName) || !dbIdentRegexp.MatchString(req.DBUser) {
		return DBAttachment{}, fmt.Errorf("%w: invalid logical_db_name or db_user", ErrInvalidInput)
	}
	envPrefix := strings.TrimSpace(req.EnvPrefix)
	if envPrefix == "" {
		envPrefix = "DATABASE"
	}
	if err := validateEnvKey(envPrefix); err != nil {
		return DBAttachment{}, err
	}
	if strings.TrimSpace(req.ConnectionDSN) == "" {
		return DBAttachment{}, fmt.Errorf("%w: connection_dsn is required", ErrInvalidInput)
	}
	encDSN, err := s.encryptor.Encrypt([]byte(req.ConnectionDSN))
	if err != nil {
		return DBAttachment{}, fmt.Errorf("applications: encrypt connection dsn: %w", err)
	}

	att := DBAttachment{
		ID:            newID("dba"),
		AppID:         appID,
		EngineID:      engineRec.Engine.ID,
		EngineType:    engineRec.Engine.EngineType,
		LogicalDBName: req.LogicalDBName,
		DBUser:        req.DBUser,
		EnvPrefix:     envPrefix,
		MaskedDSN:     MaskedSecretValue,
		CreatedAt:     time.Now().UTC(),
	}
	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.CreateDBAttachment(ctx, DBAttachmentRecord{
			Attachment:   att,
			EncryptedDSN: encDSN,
		}); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeySpec(appID)}, []string{CacheTagApp(appID)})
		return nil
	})
	if err != nil {
		return DBAttachment{}, err
	}
	return att, nil
}

// ListDBAttachments returns masked DB/cache attachment metadata for an app within caller's scope.
func (s *Service) ListDBAttachments(ctx context.Context, userID, appID string) ([]DBAttachment, error) {
	app, err := s.store.GetApp(ctx, appID)
	if err != nil {
		return nil, err
	}
	if err := s.requireAppScopeAndPerm(ctx, userID, PermAppsRead, app); err != nil {
		return nil, err
	}
	return s.store.ListDBAttachments(ctx, appID)
}

// CountDependentApps returns sorted IDs of active or paused apps using (nodeID, providerID, version).
// Consumed by runtimes.RuntimeUsageCounter to block unsafe runtime uninstalls.
func (s *Service) CountDependentApps(ctx context.Context, nodeID, providerID, version string) ([]string, error) {
	return s.store.ListDependentApps(ctx, nodeID, providerID, version)
}

// CloneToStaging clones a production application into an isolated staging application
// within the exact same (ZoneID, SubzoneID) scope, enforcing fail-closed 404 IDOR checks,
// isolated staging domain allow-list & uniqueness, quota headroom, optional separate logical
// DB attachment, freshly re-encrypted AES-256-GCM secrets, and strict post-commit cache eviction.
func (s *Service) CloneToStaging(ctx context.Context, userID, prodAppID string, req CloneToStagingRequest) (AppSpec, error) {
	prodID := strings.TrimSpace(prodAppID)
	if prodID == "" {
		return AppSpec{}, ErrNotFound
	}
	prodApp, err := s.store.GetApp(ctx, prodID)
	if err != nil {
		return AppSpec{}, err
	}
	if err := s.requireAppScopeAndPerm(ctx, userID, PermAppsWrite, prodApp); err != nil {
		return AppSpec{}, err
	}
	if prodApp.StagingOfAppID != nil && strings.TrimSpace(*prodApp.StagingOfAppID) != "" {
		return AppSpec{}, fmt.Errorf("%w: cannot clone a staging app into another staging app", ErrInvalidInput)
	}

	if req.CloneSecrets {
		if err := s.requireAppScopeAndPerm(ctx, userID, PermAppsSecretsRead, prodApp); err != nil {
			return AppSpec{}, err
		}
	}
	if req.CloneSecrets || len(req.Secrets) > 0 {
		if err := s.requireAppScopeAndPerm(ctx, userID, PermAppsSecretsWrite, prodApp); err != nil {
			return AppSpec{}, err
		}
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = prodApp.Name + " (Staging)"
	}
	slug := strings.TrimSpace(req.Slug)
	if slug == "" {
		base := prodApp.Slug
		if len(base) > 55 {
			base = base[:55]
		}
		slug = base + "-staging"
	}
	if !slugRegexp.MatchString(slug) {
		return AppSpec{}, fmt.Errorf("%w: invalid staging slug %q", ErrInvalidInput, slug)
	}
	if slug == prodApp.Slug {
		return AppSpec{}, fmt.Errorf("%w: staging slug must differ from production slug", ErrConflict)
	}

	if strings.TrimSpace(req.PrimaryDomain) == "" && len(req.Domains) == 0 {
		return AppSpec{}, fmt.Errorf("%w: isolated staging domain is required", ErrInvalidInput)
	}
	var primaryDomain string
	if strings.TrimSpace(req.PrimaryDomain) != "" {
		primaryDomain, err = validateDomain(req.PrimaryDomain)
		if err != nil {
			return AppSpec{}, err
		}
	}
	domains := make([]string, 0, len(req.Domains))
	for _, raw := range req.Domains {
		d, derr := validateDomain(raw)
		if derr != nil {
			return AppSpec{}, derr
		}
		domains = append(domains, d)
	}

	if err := validatePort(req.Port); err != nil {
		return AppSpec{}, err
	}

	resources := prodApp.Resources
	if req.Resources != nil {
		if err := validateResourceLimits(*req.Resources); err != nil {
			return AppSpec{}, err
		}
		resources = *req.Resources
	}

	policy := prodApp.MigrationPolicy
	if req.MigrationPolicy != "" {
		policy, err = validateMigrationPolicy(req.MigrationPolicy)
		if err != nil {
			return AppSpec{}, err
		}
	} else {
		policy, err = validateMigrationPolicy(policy)
		if err != nil {
			return AppSpec{}, err
		}
	}

	reqTargetNode := strings.TrimSpace(req.TargetNodeID)
	targetNode := reqTargetNode
	if targetNode == "" {
		targetNode = prodApp.TargetNodeID
	}
	reqBuildNode := strings.TrimSpace(req.BuildNodeID)
	buildNode := reqBuildNode
	if buildNode == "" {
		buildNode = prodApp.BuildNodeID
	}
	if buildNode == "" {
		buildNode = targetNode
	}

	// Validate explicit target/build node overrides against existence, status, role, and Zone allow-list.
	if s.nodes != nil {
		if reqTargetNode != "" {
			tn, nErr := s.nodes.GetNode(ctx, reqTargetNode)
			if nErr != nil {
				return AppSpec{}, nErr
			}
			if tn.Status != "" && tn.Status != "online" {
				return AppSpec{}, fmt.Errorf("%w: target node %q is %s", ErrInvalidInput, tn.ID, tn.Status)
			}
			if tn.Role != "" && tn.Role != "runtime" && tn.Role != "both" {
				return AppSpec{}, fmt.Errorf("%w: target node %q has role %q and cannot host runtime workloads", ErrInvalidInput, tn.ID, tn.Role)
			}
			if !nodeAllowsZone(tn, prodApp.ZoneID) {
				return AppSpec{}, fmt.Errorf("%w: target node %q is not assigned to zone %q", ErrForbidden, tn.ID, prodApp.ZoneID)
			}
		}
		if reqBuildNode != "" {
			bn, nErr := s.nodes.GetNode(ctx, reqBuildNode)
			if nErr != nil {
				return AppSpec{}, nErr
			}
			if bn.Status != "" && bn.Status != "online" {
				return AppSpec{}, fmt.Errorf("%w: build node %q is %s", ErrInvalidInput, bn.ID, bn.Status)
			}
			if bn.Role != "" && bn.Role != "build" && bn.Role != "both" {
				return AppSpec{}, fmt.Errorf("%w: build node %q has role %q and cannot run builds", ErrInvalidInput, bn.ID, bn.Role)
			}
			if !nodeAllowsZone(bn, prodApp.ZoneID) {
				return AppSpec{}, fmt.Errorf("%w: build node %q is not assigned to zone %q", ErrForbidden, bn.ID, prodApp.ZoneID)
			}
		}
	}

	if req.Port != 0 && prodApp.Port != 0 && req.Port == prodApp.Port && targetNode == prodApp.TargetNodeID {
		return AppSpec{}, fmt.Errorf("%w: staging port %d conflicts with production app port on node %s", ErrConflict, req.Port, targetNode)
	}

	var subzoneID *string
	if prodApp.SubzoneID != nil && strings.TrimSpace(*prodApp.SubzoneID) != "" {
		sz := strings.TrimSpace(*prodApp.SubzoneID)
		subzoneID = &sz
	}
	parentRef := prodApp.ID
	now := time.Now().UTC()

	stagingApp := AppSpec{
		ID:              newID("app"),
		Name:            name,
		Slug:            slug,
		ZoneID:          prodApp.ZoneID,
		SubzoneID:       subzoneID,
		BuildNodeID:     buildNode,
		TargetNodeID:    targetNode,
		ProviderID:      prodApp.ProviderID,
		RuntimeVersion:  prodApp.RuntimeVersion,
		MigrationPolicy: policy,
		Status:          AppStatusActive,
		Port:            req.Port,
		PrimaryDomain:   primaryDomain,
		Domains:         domains,
		Resources:       resources,
		StagingOfAppID:  &parentRef,
		CreatedAt:       now,
		UpdatedAt:       now,
	}.Clone()

	// Ensure staging domains never overlap production app's bound domains.
	prodDomains := make(map[string]struct{}, len(prodApp.AllDomains()))
	for _, d := range prodApp.AllDomains() {
		prodDomains[d] = struct{}{}
	}
	for _, d := range stagingApp.AllDomains() {
		if _, overlaps := prodDomains[d]; overlaps {
			return AppSpec{}, fmt.Errorf("%w: staging domain %q overlaps production app domain", ErrConflict, d)
		}
	}

	if s.quota != nil {
		for _, d := range stagingApp.AllDomains() {
			if err := s.quota.VerifyDomainAllowed(ctx, stagingApp.ZoneID, stagingApp.SubzoneID, d); err != nil {
				return AppSpec{}, fmt.Errorf("%w: %v", ErrForbidden, err)
			}
		}
		if err := s.quota.CheckQuotaHeadroom(ctx, stagingApp.ZoneID, stagingApp.SubzoneID, QuotaRequest{
			Apps:          1,
			CPUMillicores: stagingApp.Resources.CPUMillicores,
			MemoryMB:      stagingApp.Resources.MemoryMB,
			DiskGB:        stagingApp.Resources.DiskGB,
		}); err != nil {
			return AppSpec{}, fmt.Errorf("%w: %v", ErrQuotaExceeded, err)
		}
	}

	// Prepare isolated AES-256-GCM secrets (re-encrypted with fresh random nonces).
	var secretRecords []SecretRecord
	if req.CloneSecrets || len(req.Secrets) > 0 {
		if s.encryptor == nil {
			return AppSpec{}, errors.New("applications: encryptor not configured")
		}
		for k, v := range req.Secrets {
			if err := validateEnvKey(k); err != nil {
				return AppSpec{}, err
			}
			if err := validateEnvValue(v); err != nil {
				return AppSpec{}, err
			}
		}
		mergedPlain := make(map[string]string, len(req.Secrets))
		if req.CloneSecrets {
			prodSecrets, err := s.store.ListSecretRecords(ctx, prodApp.ID)
			if err != nil {
				return AppSpec{}, err
			}
			for _, rec := range prodSecrets {
				pt, err := s.encryptor.Decrypt(rec.Ciphertext)
				if err != nil {
					return AppSpec{}, fmt.Errorf("applications: decrypt prod secret %s: %w", rec.Key, err)
				}
				mergedPlain[rec.Key] = string(pt)
			}
		}
		for k, v := range req.Secrets {
			mergedPlain[k] = v
		}
		secretRecords = make([]SecretRecord, 0, len(mergedPlain))
		for k, v := range mergedPlain {
			ct, err := s.encryptor.Encrypt([]byte(v))
			if err != nil {
				return AppSpec{}, fmt.Errorf("applications: encrypt staging secret %s: %w", k, err)
			}
			secretRecords = append(secretRecords, SecretRecord{
				AppID:      stagingApp.ID,
				Key:        k,
				Ciphertext: ct,
				UpdatedAt:  now,
			})
		}
	}

	// Prepare optional isolated logical DB attachment (must NOT share prod's logical DB).
	var dbAttachmentRec *DBAttachmentRecord
	if req.DBAttachment != nil {
		if s.encryptor == nil {
			return AppSpec{}, errors.New("applications: encryptor not configured")
		}
		engineRec, err := s.store.GetDBEngine(ctx, req.DBAttachment.EngineID)
		if err != nil {
			return AppSpec{}, err
		}
		if !dbIdentRegexp.MatchString(req.DBAttachment.LogicalDBName) || !dbIdentRegexp.MatchString(req.DBAttachment.DBUser) {
			return AppSpec{}, fmt.Errorf("%w: invalid logical_db_name or db_user", ErrInvalidInput)
		}
		envPrefix := strings.TrimSpace(req.DBAttachment.EnvPrefix)
		if envPrefix == "" {
			envPrefix = "DATABASE"
		}
		if err := validateEnvKey(envPrefix); err != nil {
			return AppSpec{}, err
		}
		if strings.TrimSpace(req.DBAttachment.ConnectionDSN) == "" {
			return AppSpec{}, fmt.Errorf("%w: connection_dsn is required", ErrInvalidInput)
		}
		if err := validateEnvValue(req.DBAttachment.ConnectionDSN); err != nil {
			return AppSpec{}, err
		}
		prodAtts, err := s.store.ListDBAttachments(ctx, prodApp.ID)
		if err != nil {
			return AppSpec{}, err
		}
		for _, pa := range prodAtts {
			if pa.EngineID == engineRec.Engine.ID && strings.EqualFold(pa.LogicalDBName, req.DBAttachment.LogicalDBName) {
				return AppSpec{}, fmt.Errorf("%w: staging app must attach a separate logical database from production app", ErrInvalidInput)
			}
		}
		encDSN, err := s.encryptor.Encrypt([]byte(req.DBAttachment.ConnectionDSN))
		if err != nil {
			return AppSpec{}, fmt.Errorf("applications: encrypt staging db dsn: %w", err)
		}
		dbAttachmentRec = &DBAttachmentRecord{
			Attachment: DBAttachment{
				ID:            newID("dba"),
				AppID:         stagingApp.ID,
				EngineID:      engineRec.Engine.ID,
				EngineType:    engineRec.Engine.EngineType,
				LogicalDBName: req.DBAttachment.LogicalDBName,
				DBUser:        req.DBAttachment.DBUser,
				EnvPrefix:     envPrefix,
				MaskedDSN:     MaskedSecretValue,
				CreatedAt:     now,
			},
			EncryptedDSN: encDSN,
		}
	}

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.CreateApp(ctx, stagingApp); err != nil {
			return err
		}
		if len(secretRecords) > 0 {
			if err := s.store.UpsertSecrets(ctx, stagingApp.ID, secretRecords); err != nil {
				return err
			}
		}
		if dbAttachmentRec != nil {
			if err := s.store.CreateDBAttachment(ctx, *dbAttachmentRec); err != nil {
				return err
			}
		}
		evictKeys := []string{CacheKeySpec(stagingApp.ID)}
		for _, d := range stagingApp.AllDomains() {
			evictKeys = append(evictKeys, CacheKeyDomain(d))
		}
		tx.DeferEvict(evictKeys, []string{CacheTagApp(stagingApp.ID)})
		return nil
	})
	if err != nil {
		return AppSpec{}, err
	}
	return stagingApp.Clone(), nil
}
