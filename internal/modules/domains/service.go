package domains

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	agentv1 "github.com/hosting-panel/hosting-panel/gen/agent/v1"
	"github.com/hosting-panel/hosting-panel/internal/platform/crypto"
)

// Dependencies wires all narrow consumer interfaces required by domains.Service.
type Dependencies struct {
	Store      Store
	Authorizer Authorizer
	AppLookup  AppScopeLookup
	Agent      NodeAgentPort
	ACME       ACMEIssuer
	Cache      Cache
	TxRunner   TxRunner
	Encryptor  *crypto.Encryptor
	Now        func() time.Time
}

// Service implements SSL/TLS certificate management (ACME + encrypted custom PEM),
// HTTP redirect rules, per-app Nginx tuning, and live node-agent `nginx -t` validation.
type Service struct {
	store     Store
	authz     Authorizer
	appLookup AppScopeLookup
	agent     NodeAgentPort
	acme      ACMEIssuer
	cache     Cache
	txRunner  TxRunner
	encryptor *crypto.Encryptor
	now       func() time.Time
}

// NewService constructs a domains Service.
func NewService(deps Dependencies) *Service {
	txRunner := deps.TxRunner
	if txRunner == nil {
		txRunner = directTxRunner{evictor: deps.Cache}
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		store:     deps.Store,
		authz:     deps.Authorizer,
		appLookup: deps.AppLookup,
		agent:     deps.Agent,
		acme:      deps.ACME,
		cache:     deps.Cache,
		txRunner:  txRunner,
		encryptor: deps.Encryptor,
		now:       nowFn,
	}
}

type directTxRunner struct {
	evictor Cache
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

// resolveAuthorizedApp resolves app metadata and enforces fail-closed 4-scope RBAC:
//   - Missing or out-of-scope app -> ErrNotFound (404), never leaking resource existence.
//   - In-scope caller lacking perm -> ErrForbidden (403).
func (s *Service) resolveAuthorizedApp(ctx context.Context, userID, appID, perm string) (AppScope, error) {
	appID = strings.TrimSpace(appID)
	if appID == "" {
		return AppScope{}, fmt.Errorf("%w: app_id is required", ErrInvalidInput)
	}
	if strings.TrimSpace(userID) == "" {
		return AppScope{}, ErrUnauthorized
	}
	if s.authz == nil || s.appLookup == nil {
		return AppScope{}, ErrForbidden
	}

	scope, err := s.authz.AllowedScope(ctx, userID)
	if err != nil {
		return AppScope{}, err
	}

	appScope, err := s.appLookup.GetAppScope(ctx, appID)
	if err != nil {
		return AppScope{}, err
	}
	if strings.TrimSpace(appScope.AppID) == "" {
		appScope.AppID = appID
	}

	if !scope.Allows(appScope.ZoneID, appScope.SubzoneID) {
		return AppScope{}, ErrNotFound
	}
	ok, err := s.authz.CanAccess(ctx, userID, perm, appScope.ZoneID, appScope.SubzoneID)
	if err != nil {
		return AppScope{}, err
	}
	if !ok {
		return AppScope{}, ErrForbidden
	}
	return appScope.Clone(), nil
}

func (s *Service) loadSiteSnapshot(ctx context.Context, appID string) (SiteSnapshot, error) {
	load := func(ctx context.Context) (SiteSnapshot, bool, error) {
		certRecs, err := s.store.ListCertificates(ctx, appID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return SiteSnapshot{}, false, nil
			}
			return SiteSnapshot{}, false, err
		}
		redirects, err := s.store.ListRedirects(ctx, appID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return SiteSnapshot{}, false, nil
			}
			return SiteSnapshot{}, false, err
		}

		certs := make([]Certificate, len(certRecs))
		for i, rec := range certRecs {
			certs[i] = rec.Cert.Clone()
		}
		reds := make([]Redirect, len(redirects))
		copy(reds, redirects)

		return SiteSnapshot{
			AppID:        appID,
			Certificates: certs,
			Redirects:    reds,
		}, true, nil
	}

	if s.cache != nil {
		snap, found, err := s.cache.GetOrLoadSite(ctx, CacheKeySite(appID), appID, load)
		if err != nil {
			return SiteSnapshot{}, err
		}
		if !found {
			return SiteSnapshot{AppID: appID, Certificates: []Certificate{}, Redirects: []Redirect{}}, nil
		}
		return snap.Clone(), nil
	}

	snap, _, err := load(ctx)
	if err != nil {
		return SiteSnapshot{}, err
	}
	return snap.Clone(), nil
}

func (s *Service) loadNginxSettings(ctx context.Context, appID string) (NginxSettings, error) {
	load := func(ctx context.Context) (NginxSettings, bool, error) {
		cfg, err := s.store.GetNginxSettings(ctx, appID)
		if errors.Is(err, ErrNotFound) {
			return NginxSettings{}, false, nil
		}
		if err != nil {
			return NginxSettings{}, false, err
		}
		return cfg.Clone(), true, nil
	}

	if s.cache != nil {
		cfg, found, err := s.cache.GetOrLoadNginx(ctx, CacheKeyNginx(appID), appID, load)
		if err != nil {
			return NginxSettings{}, err
		}
		if !found {
			return DefaultNginxSettings(appID), nil
		}
		return cfg.Clone(), nil
	}

	cfg, found, err := load(ctx)
	if err != nil {
		return NginxSettings{}, err
	}
	if !found {
		return DefaultNginxSettings(appID), nil
	}
	return cfg.Clone(), nil
}

// --- Certificates ---

// ListCertificates returns certificate metadata (strictly without private keys)
// from the two-tier cached domains:site:v1:{appId} snapshot.
func (s *Service) ListCertificates(ctx context.Context, userID, appID string) ([]Certificate, error) {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsRead)
	if err != nil {
		return nil, err
	}
	snap, err := s.loadSiteSnapshot(ctx, appScope.AppID)
	if err != nil {
		return nil, err
	}
	if snap.Certificates == nil {
		return []Certificate{}, nil
	}
	return snap.Certificates, nil
}

// UploadCustomCertificate validates an X.509 PEM certificate & private key pair,
// encrypts the private key using AES-256-GCM via platform/crypto.Encryptor, persists
// the record transactionally, and evicts domains:site:v1:{appId} strictly post-commit.
// The returned Certificate metadata NEVER contains the private key.
func (s *Service) UploadCustomCertificate(ctx context.Context, userID, appID string, req UploadCertificateRequest) (Certificate, error) {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return Certificate{}, err
	}
	if s.encryptor == nil {
		return Certificate{}, errors.New("domains: encryptor not configured")
	}

	now := s.now().UTC()
	parsed, err := ValidateCustomCertPair(req, now)
	if err != nil {
		return Certificate{}, err
	}

	encKey, err := s.encryptor.Encrypt(parsed.KeyPEM)
	if err != nil {
		return Certificate{}, fmt.Errorf("domains: encrypt private key: %w", err)
	}

	forceHTTPS := true
	if req.ForceHTTPS != nil {
		forceHTTPS = *req.ForceHTTPS
	}
	hstsEnabled := false
	if req.HSTSEnabled != nil {
		hstsEnabled = *req.HSTSEnabled
	}

	expiresAt := parsed.ExpiresAt
	rec := CertificateRecord{
		Cert: Certificate{
			ID:            newID("cert"),
			AppID:         appScope.AppID,
			Domain:        parsed.Domain,
			Issuer:        parsed.Issuer,
			Status:        CertStatusActive,
			ExpiresAt:     &expiresAt,
			AutoRenew:     false,
			IsCustom:      true,
			ForceHTTPS:    forceHTTPS,
			HSTSEnabled:   hstsEnabled,
			HasPrivateKey: true,
			CreatedAt:     now,
			UpdatedAt:     now,
		},
		EncryptedPrivateKey: encKey,
	}

	var saved CertificateRecord
	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		var uerr error
		saved, uerr = s.store.UpsertCertificate(ctx, rec)
		if uerr != nil {
			return uerr
		}
		tx.DeferEvict([]string{CacheKeySite(appScope.AppID)}, []string{CacheTagDomainsApp(appScope.AppID)})
		return nil
	})
	if err != nil {
		return Certificate{}, err
	}
	return saved.Cert.Clone(), nil
}

// IssueACMECertificate triggers Let's Encrypt ACME issuance for an application domain,
// persists the resulting status/metadata transactionally, and evicts domains:site:v1:{appId}
// strictly post-commit.
func (s *Service) IssueACMECertificate(ctx context.Context, userID, appID string, req IssueACMERequest) (Certificate, error) {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return Certificate{}, err
	}

	rawDomain := strings.TrimSpace(req.Domain)
	if rawDomain == "" {
		rawDomain = strings.TrimSpace(appScope.PrimaryDomain)
	}
	if rawDomain == "" {
		return Certificate{}, fmt.Errorf("%w: domain is required", ErrInvalidInput)
	}
	domain, err := ValidateDomain(rawDomain)
	if err != nil {
		return Certificate{}, err
	}
	if len(appScope.AllDomains()) > 0 && !appScope.HasDomain(domain) {
		return Certificate{}, fmt.Errorf("%w: domain %q is not bound to application %q", ErrInvalidInput, domain, appScope.AppID)
	}

	challengeType := strings.ToLower(strings.TrimSpace(req.ChallengeType))
	if challengeType == "" {
		if strings.HasPrefix(domain, "*.") {
			challengeType = "dns-01"
		} else {
			challengeType = "http-01"
		}
	}
	switch challengeType {
	case "http-01":
		if strings.HasPrefix(domain, "*.") {
			return Certificate{}, fmt.Errorf("%w: wildcard domain %q requires dns-01 challenge", ErrInvalidInput, domain)
		}
	case "dns-01":
	default:
		return Certificate{}, fmt.Errorf("%w: unsupported challenge_type %q (expected http-01 or dns-01)", ErrInvalidInput, req.ChallengeType)
	}

	autoRenew := true
	if req.AutoRenew != nil {
		autoRenew = *req.AutoRenew
	}
	forceHTTPS := true
	if req.ForceHTTPS != nil {
		forceHTTPS = *req.ForceHTTPS
	}
	hstsEnabled := false
	if req.HSTSEnabled != nil {
		hstsEnabled = *req.HSTSEnabled
	}

	now := s.now().UTC()
	rec := CertificateRecord{
		Cert: Certificate{
			ID:          newID("cert"),
			AppID:       appScope.AppID,
			Domain:      domain,
			Issuer:      "letsencrypt",
			Status:      CertStatusIssuing,
			AutoRenew:   autoRenew,
			IsCustom:    false,
			ForceHTTPS:  forceHTTPS,
			HSTSEnabled: hstsEnabled,
			CreatedAt:   now,
			UpdatedAt:   now,
		},
	}

	var issueErr error
	if s.acme != nil {
		res, err := s.acme.IssueCertificate(ctx, ACMEIssueRequest{
			AppID:         appScope.AppID,
			NodeID:        appScope.NodeID,
			Domain:        domain,
			ChallengeType: challengeType,
		})
		if err != nil {
			rec.Cert.Status = CertStatusFailed
			rec.Cert.LastError = err.Error()
			issueErr = err
		} else {
			if strings.TrimSpace(res.Issuer) != "" {
				rec.Cert.Issuer = strings.TrimSpace(res.Issuer)
			}
			if res.Status.Valid() {
				rec.Cert.Status = res.Status
			} else {
				rec.Cert.Status = CertStatusActive
			}
			rec.Cert.CertPath = strings.TrimSpace(res.CertPath)
			rec.KeyPath = strings.TrimSpace(res.KeyPath)
			rec.Cert.HasPrivateKey = rec.KeyPath != ""
			if res.ExpiresAt != nil {
				t := res.ExpiresAt.UTC()
				rec.Cert.ExpiresAt = &t
			}
		}
	}

	var saved CertificateRecord
	txErr := s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		var uerr error
		saved, uerr = s.store.UpsertCertificate(ctx, rec)
		if uerr != nil {
			return uerr
		}
		tx.DeferEvict([]string{CacheKeySite(appScope.AppID)}, []string{CacheTagDomainsApp(appScope.AppID)})
		return nil
	})
	if txErr != nil {
		return Certificate{}, txErr
	}
	if issueErr != nil {
		return saved.Cert.Clone(), fmt.Errorf("%w: acme issuance failed: %v", ErrUnavailable, issueErr)
	}
	return saved.Cert.Clone(), nil
}

// DeleteCertificate deletes a certificate owned by appID and evicts domains:site:v1:{appId}
// strictly post-commit.
func (s *Service) DeleteCertificate(ctx context.Context, userID, appID, certID string) error {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return err
	}
	certID = strings.TrimSpace(certID)
	if certID == "" {
		return fmt.Errorf("%w: cert_id is required", ErrInvalidInput)
	}

	return s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.DeleteCertificate(ctx, appScope.AppID, certID); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeySite(appScope.AppID)}, []string{CacheTagDomainsApp(appScope.AppID)})
		return nil
	})
}

// --- HTTP Redirects ---

// ListRedirects returns HTTP redirect rules from the two-tier cached domains:site:v1:{appId} snapshot.
func (s *Service) ListRedirects(ctx context.Context, userID, appID string) ([]Redirect, error) {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsRead)
	if err != nil {
		return nil, err
	}
	snap, err := s.loadSiteSnapshot(ctx, appScope.AppID)
	if err != nil {
		return nil, err
	}
	if snap.Redirects == nil {
		return []Redirect{}, nil
	}
	return snap.Redirects, nil
}

// CreateRedirect validates and persists an HTTP redirect rule (301/302/307/308, preserve_query)
// and evicts domains:site:v1:{appId} strictly post-commit.
func (s *Service) CreateRedirect(ctx context.Context, userID, appID string, req CreateRedirectRequest) (Redirect, error) {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return Redirect{}, err
	}

	sourceHost, sourcePath, targetURL, statusCode, preserveQuery, enabled, err := ValidateRedirect(req)
	if err != nil {
		return Redirect{}, err
	}

	now := s.now().UTC()
	red := Redirect{
		ID:            newID("redir"),
		AppID:         appScope.AppID,
		SourceHost:    sourceHost,
		SourcePath:    sourcePath,
		TargetURL:     targetURL,
		StatusCode:    statusCode,
		PreserveQuery: preserveQuery,
		Enabled:       enabled,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.CreateRedirect(ctx, red); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeySite(appScope.AppID)}, []string{CacheTagDomainsApp(appScope.AppID)})
		return nil
	})
	if err != nil {
		return Redirect{}, err
	}
	return red.Clone(), nil
}

// DeleteRedirect deletes a redirect rule owned by appID and evicts domains:site:v1:{appId}
// strictly post-commit.
func (s *Service) DeleteRedirect(ctx context.Context, userID, appID, redirectID string) error {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return err
	}
	redirectID = strings.TrimSpace(redirectID)
	if redirectID == "" {
		return fmt.Errorf("%w: redirect_id is required", ErrInvalidInput)
	}

	return s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.DeleteRedirect(ctx, appScope.AppID, redirectID); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeySite(appScope.AppID)}, []string{CacheTagDomainsApp(appScope.AppID)})
		return nil
	})
}

// --- Per-App Nginx Tuning & Live Validation ---

// GetNginxSettings returns per-app Nginx tuning from the two-tier cached apps:nginx:v1:{appId}
// snapshot (returning default settings when not yet customized).
func (s *Service) GetNginxSettings(ctx context.Context, userID, appID string) (NginxSettings, error) {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsRead)
	if err != nil {
		return NginxSettings{}, err
	}
	return s.loadNginxSettings(ctx, appScope.AppID)
}

func mergeNginxSettings(base NginxSettings, req UpdateNginxSettingsRequest, now time.Time) NginxSettings {
	out := base.Clone()
	if req.HTTP2Enabled != nil {
		out.HTTP2Enabled = *req.HTTP2Enabled
	}
	if req.HTTP3Enabled != nil {
		out.HTTP3Enabled = *req.HTTP3Enabled
	}
	if req.GzipEnabled != nil {
		out.GzipEnabled = *req.GzipEnabled
	}
	if req.BrotliEnabled != nil {
		out.BrotliEnabled = *req.BrotliEnabled
	}
	if req.WebSocketEnabled != nil {
		out.WebSocketEnabled = *req.WebSocketEnabled
	}
	if req.GRPCEnabled != nil {
		out.GRPCEnabled = *req.GRPCEnabled
	}
	if req.FastCGICacheEnabled != nil {
		out.FastCGICacheEnabled = *req.FastCGICacheEnabled
	}
	if req.CacheTTLSeconds != nil {
		out.CacheTTLSeconds = *req.CacheTTLSeconds
	}
	if req.RateLimitRPS != nil {
		out.RateLimitRPS = *req.RateLimitRPS
	}
	if req.ClientMaxBodyMB != nil {
		out.ClientMaxBodyMB = *req.ClientMaxBodyMB
	}
	if req.CustomDirectives != nil {
		out.CustomDirectives = *req.CustomDirectives
	}
	out.UpdatedAt = now
	return out
}

// UpdateNginxSettings validates and persists per-app Nginx settings inside a transaction,
// evicting apps:nginx:v1:{appId} strictly post-commit.
func (s *Service) UpdateNginxSettings(ctx context.Context, userID, appID string, req UpdateNginxSettingsRequest) (NginxSettings, error) {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return NginxSettings{}, err
	}

	current, err := s.store.GetNginxSettings(ctx, appScope.AppID)
	if errors.Is(err, ErrNotFound) {
		current = DefaultNginxSettings(appScope.AppID)
	} else if err != nil {
		return NginxSettings{}, err
	}

	updated := mergeNginxSettings(current, req, s.now().UTC())
	if err := ValidateNginxSettings(updated); err != nil {
		return NginxSettings{}, err
	}

	err = s.txRunner.RunInTx(ctx, func(ctx context.Context, tx TxContext) error {
		if err := s.store.UpsertNginxSettings(ctx, updated); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyNginx(appScope.AppID)}, []string{CacheTagAppsApp(appScope.AppID)})
		return nil
	})
	if err != nil {
		return NginxSettings{}, err
	}
	return updated.Clone(), nil
}

// ValidateNginxSettings validates proposed per-app Nginx tuning live on the target node
// via node-agent StageAndValidateNginx (`nginx -t`) without saving, returning the exact
// `nginx -t` validation output alongside the rendered config diff preview.
func (s *Service) ValidateNginxSettings(ctx context.Context, userID, appID string, req UpdateNginxSettingsRequest) (NginxValidationResult, error) {
	appScope, err := s.resolveAuthorizedApp(ctx, userID, appID, PermAppsWrite)
	if err != nil {
		return NginxValidationResult{}, err
	}
	if s.agent == nil {
		return NginxValidationResult{}, fmt.Errorf("%w: node agent not configured", ErrUnavailable)
	}

	// Read current persisted settings and live certs/redirects directly for an accurate diff.
	current, err := s.store.GetNginxSettings(ctx, appScope.AppID)
	if errors.Is(err, ErrNotFound) {
		current = DefaultNginxSettings(appScope.AppID)
	} else if err != nil {
		return NginxValidationResult{}, err
	}

	proposed := mergeNginxSettings(current, req, s.now().UTC())
	if err := ValidateNginxSettings(proposed); err != nil {
		return NginxValidationResult{}, err
	}

	certRecs, err := s.store.ListCertificates(ctx, appScope.AppID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return NginxValidationResult{}, err
	}
	redirects, err := s.store.ListRedirects(ctx, appScope.AppID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return NginxValidationResult{}, err
	}

	siteSnap := SiteSnapshot{
		AppID:        appScope.AppID,
		Certificates: make([]Certificate, len(certRecs)),
		Redirects:    redirects,
	}
	for i, rec := range certRecs {
		siteSnap.Certificates[i] = rec.Cert.Clone()
	}

	currentConfig := RenderNginxPreview(appScope, current, siteSnap)
	proposedConfig := RenderNginxPreview(appScope, proposed, siteSnap)
	diffPreview := BuildUnifiedDiff("current.conf", "proposed.conf", currentConfig, proposedConfig)

	stageReq := buildStageAndValidateNginxRequest(appScope, proposed, certRecs)
	resp, err := s.agent.StageAndValidateNginx(ctx, appScope.NodeID, stageReq)
	if err != nil {
		return NginxValidationResult{}, fmt.Errorf("%w: stage and validate nginx: %v", ErrUnavailable, err)
	}

	return NginxValidationResult{
		Valid:            resp.GetValid(),
		ValidationOutput: resp.GetValidationOutput(),
		StagedPath:       resp.GetStagedPath(),
		ConfigSHA256:     resp.GetConfigSha256(),
		DiffPreview:      diffPreview,
		CurrentConfig:    currentConfig,
		ProposedConfig:   proposedConfig,
		Settings:         proposed.Clone(),
	}, nil
}

func buildStageAndValidateNginxRequest(scope AppScope, settings NginxSettings, certRecs []CertificateRecord) *agentv1.StageAndValidateNginxRequest {
	serverNames := scope.AllDomains()
	if len(serverNames) == 0 {
		if scope.Slug != "" {
			serverNames = []string{scope.Slug + ".internal"}
		} else {
			serverNames = []string{scope.AppID + ".internal"}
		}
	}

	releaseID := strings.TrimSpace(scope.ActiveReleaseID)
	if releaseID == "" {
		releaseID = "nginx-validate"
	}

	var upstream *agentv1.UpstreamTarget
	switch {
	case scope.UnixSocketPath != "" && settings.FastCGICacheEnabled:
		upstream = &agentv1.UpstreamTarget{
			Kind:           agentv1.UpstreamKind_UPSTREAM_KIND_FASTCGI,
			UnixSocketPath: scope.UnixSocketPath,
		}
	case scope.UnixSocketPath != "":
		upstream = &agentv1.UpstreamTarget{
			Kind:           agentv1.UpstreamKind_UPSTREAM_KIND_UNIX_SOCKET,
			UnixSocketPath: scope.UnixSocketPath,
		}
	case scope.StaticRoot != "" && scope.Port == 0:
		upstream = &agentv1.UpstreamTarget{
			Kind: agentv1.UpstreamKind_UPSTREAM_KIND_STATIC,
		}
	default:
		upstream = &agentv1.UpstreamTarget{
			Kind: agentv1.UpstreamKind_UPSTREAM_KIND_HTTP,
			Host: "127.0.0.1",
			Port: int32(effectivePort(scope)),
		}
	}

	req := &agentv1.StageAndValidateNginxRequest{
		AppId:               scope.AppID,
		ReleaseId:           releaseID,
		ServerNames:         serverNames,
		Upstream:            upstream,
		WebsocketEnabled:    settings.WebSocketEnabled,
		GrpcEnabled:         settings.GRPCEnabled,
		StaticRoot:          scope.StaticRoot,
		ProxyReadTimeoutSec: 60,
		ClientMaxBodySizeMb: int32(settings.ClientMaxBodyMB),
		RateLimitRps:        int32(settings.RateLimitRPS),
	}

	for _, rec := range certRecs {
		if rec.Cert.Status == CertStatusActive &&
			strings.HasPrefix(rec.Cert.CertPath, "/") &&
			strings.HasPrefix(rec.KeyPath, "/") {
			req.TlsEnabled = true
			req.TlsCertPath = rec.Cert.CertPath
			req.TlsKeyPath = rec.KeyPath
			req.ForceHttps = rec.Cert.ForceHTTPS
			req.HstsEnabled = rec.Cert.HSTSEnabled
			break
		}
	}
	return req
}
