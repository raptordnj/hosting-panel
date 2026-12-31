package security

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
	"github.com/hosting-panel/hosting-panel/internal/platform/httpkit"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Dependencies wires all narrow consumer ports required by Service.
type Dependencies struct {
	Store      Store
	Authorizer Authorizer
	AppLookup  AppScopeLookup
	Agent      NodeAgentPort
	Audit      AuditSink
	Cache      Cache
	TxRunner   TxRunner
	Encryptor  *crypto.Encryptor
	TOTPIssuer string
	BcryptCost int
	Clock      func() time.Time
}

// Service implements host firewall management, live Fail2Ban and host systemd service
// operations, per-site security rules (Basic Auth + IP allow/deny), and RFC 6238 TOTP 2FA.
type Service struct {
	store      Store
	authz      Authorizer
	apps       AppScopeLookup
	agent      NodeAgentPort
	audit      AuditSink
	cache      Cache
	txRunner   TxRunner
	encryptor  *crypto.Encryptor
	totpIssuer string
	bcryptCost int
	clock      func() time.Time
}

// NewService constructs a security Service with safe defaults.
func NewService(deps Dependencies) *Service {
	txRunner := deps.TxRunner
	if txRunner == nil {
		txRunner = directTxRunner{evictor: deps.Cache}
	}
	issuer := strings.TrimSpace(deps.TOTPIssuer)
	if issuer == "" {
		issuer = DefaultTOTPIssuer
	}
	bcryptCost := deps.BcryptCost
	if bcryptCost == 0 {
		bcryptCost = bcrypt.DefaultCost
	}
	clock := deps.Clock
	if clock == nil {
		clock = time.Now
	}
	return &Service{
		store:      deps.Store,
		authz:      deps.Authorizer,
		apps:       deps.AppLookup,
		agent:      deps.Agent,
		audit:      deps.Audit,
		cache:      deps.Cache,
		txRunner:   txRunner,
		encryptor:  deps.Encryptor,
		totpIssuer: issuer,
		bcryptCost: bcryptCost,
		clock:      clock,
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

func (s *Service) now() time.Time {
	return s.clock().UTC()
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

func (s *Service) requireAuthenticated(p httpkit.Principal) error {
	if strings.TrimSpace(p.UserID) == "" {
		return ErrUnauthorized
	}
	return nil
}

func (s *Service) requireGlobalAdmin(ctx context.Context, p httpkit.Principal) error {
	if err := s.requireAuthenticated(p); err != nil {
		return err
	}
	if s.authz == nil {
		return ErrForbidden
	}
	ok, err := s.authz.IsGlobalAdmin(ctx, p.UserID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrForbidden
	}
	return nil
}

func (s *Service) requireAppScopeAndPerm(ctx context.Context, p httpkit.Principal, appID, perm string) (AppScope, error) {
	if err := s.requireAuthenticated(p); err != nil {
		return AppScope{}, err
	}
	if s.authz == nil || s.apps == nil {
		return AppScope{}, ErrForbidden
	}
	cleanAppID, err := validateResourceID("app_id", appID)
	if err != nil {
		return AppScope{}, err
	}
	appScope, err := s.apps.GetAppScope(ctx, cleanAppID)
	if err != nil {
		return AppScope{}, err
	}
	// Fail-closed 404 IDOR check: out-of-scope tenants MUST receive ErrNotFound, never 403.
	scope, err := s.authz.AllowedScope(ctx, p.UserID)
	if err != nil {
		return AppScope{}, err
	}
	if !scope.Allows(appScope.ZoneID, appScope.SubzoneID) {
		return AppScope{}, ErrNotFound
	}
	allowed, err := s.authz.CanAccess(ctx, p.UserID, perm, appScope.ZoneID, appScope.SubzoneID)
	if err != nil {
		return AppScope{}, err
	}
	if !allowed {
		return AppScope{}, ErrForbidden
	}
	return appScope.Clone(), nil
}

func (s *Service) recordAudit(ctx context.Context, p httpkit.Principal, action, resourceType, resourceID string, meta map[string]string) {
	if s.audit == nil {
		return
	}
	_ = s.audit.RecordAudit(ctx, AuditEvent{
		ActorUserID:  p.UserID,
		ActorEmail:   p.Email,
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Metadata:     meta,
	})
}

func mapAgentError(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	switch st.Code() {
	case codes.InvalidArgument:
		return fmt.Errorf("%w: %s", ErrInvalidInput, st.Message())
	case codes.NotFound:
		return fmt.Errorf("%w: %s", ErrNotFound, st.Message())
	case codes.PermissionDenied:
		return fmt.Errorf("%w: %s", ErrForbidden, st.Message())
	case codes.AlreadyExists, codes.FailedPrecondition:
		return fmt.Errorf("%w: %s", ErrConflict, st.Message())
	case codes.Unavailable, codes.DeadlineExceeded:
		return fmt.Errorf("%w: %s", ErrUnavailable, st.Message())
	default:
		return fmt.Errorf("security: node-agent rpc (%s): %s", st.Code(), st.Message())
	}
}

// =============================================================================
// 1. Firewall Manager (Global Admin, per-node, cached sec:fw:v1:{nodeId})
// =============================================================================

// ListFirewallRules returns the immutable firewall rule snapshot for nodeID using two-tier
// caching (sec:fw:v1:{nodeId}, tag sec:fw:{nodeId}, L1 30s / L2 5m).
func (s *Service) ListFirewallRules(ctx context.Context, p httpkit.Principal, nodeID string) (FirewallRulesSnapshot, error) {
	if err := s.requireGlobalAdmin(ctx, p); err != nil {
		return FirewallRulesSnapshot{}, err
	}
	cleanNodeID, err := validateResourceID("node_id", nodeID)
	if err != nil {
		return FirewallRulesSnapshot{}, err
	}
	if s.store == nil {
		return FirewallRulesSnapshot{}, errors.New("security: store not configured")
	}

	load := func(ctx context.Context) (FirewallRulesSnapshot, bool, error) {
		rules, err := s.store.ListFirewallRules(ctx, cleanNodeID)
		if err != nil {
			return FirewallRulesSnapshot{}, false, err
		}
		if rules == nil {
			rules = []FirewallRule{}
		}
		return FirewallRulesSnapshot{
			NodeID: cleanNodeID,
			Rules:  rules,
		}.Clone(), true, nil
	}

	if s.cache != nil {
		snap, found, err := s.cache.GetOrLoadFirewallRules(ctx, cleanNodeID, load)
		if err != nil {
			return FirewallRulesSnapshot{}, err
		}
		if !found {
			return FirewallRulesSnapshot{NodeID: cleanNodeID, Rules: []FirewallRule{}}, nil
		}
		return snap.Clone(), nil
	}

	snap, _, err := load(ctx)
	if err != nil {
		return FirewallRulesSnapshot{}, err
	}
	return snap.Clone(), nil
}

// CreateFirewallRule validates inputs, applies the rule live on node-agent, persists it in
// security_firewall_rules, and evicts sec:fw:v1:{nodeId} strictly post-commit.
func (s *Service) CreateFirewallRule(ctx context.Context, p httpkit.Principal, nodeID string, req CreateFirewallRuleRequest) (FirewallRule, error) {
	if err := s.requireGlobalAdmin(ctx, p); err != nil {
		return FirewallRule{}, err
	}
	cleanNodeID, err := validateResourceID("node_id", nodeID)
	if err != nil {
		return FirewallRule{}, err
	}
	norm, err := ValidateFirewallRuleInput(req)
	if err != nil {
		return FirewallRule{}, err
	}
	if s.store == nil {
		return FirewallRule{}, errors.New("security: store not configured")
	}
	if s.agent == nil {
		return FirewallRule{}, fmt.Errorf("%w: node-agent client not configured", ErrUnavailable)
	}

	now := s.now()
	rule := FirewallRule{
		ID:         newID("fw"),
		NodeID:     cleanNodeID,
		Direction:  norm.Direction,
		Action:     norm.Action,
		Protocol:   norm.Protocol,
		PortRange:  norm.PortRange,
		SourceCIDR: norm.SourceCIDR,
		Comment:    norm.Comment,
		Enabled:    true,
		CreatedAt:  now,
		UpdatedAt:  now,
	}

	resp, err := s.agent.ApplyFirewallRule(ctx, cleanNodeID, &agentv1.ApplyFirewallRuleRequest{
		RuleId:     rule.ID,
		Direction:  rule.Direction,
		Action:     rule.Action,
		Protocol:   rule.Protocol,
		PortRange:  rule.PortRange,
		SourceCidr: rule.SourceCIDR,
		Comment:    rule.Comment,
	})
	if err != nil {
		return FirewallRule{}, mapAgentError(err)
	}
	if resp == nil || !resp.GetApplied() {
		return FirewallRule{}, fmt.Errorf("%w: node-agent did not apply firewall rule", ErrUnavailable)
	}

	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx TxContext) error {
		if err := s.store.CreateFirewallRule(txCtx, rule); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyFirewall(cleanNodeID)}, []string{CacheTagFirewall(cleanNodeID)})
		return nil
	})
	if err != nil {
		// Best-effort compensating rollback on live host if DB commit fails.
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = s.agent.DeleteFirewallRule(rbCtx, cleanNodeID, &agentv1.DeleteFirewallRuleRequest{
			RuleId:     rule.ID,
			Direction:  rule.Direction,
			Action:     rule.Action,
			Protocol:   rule.Protocol,
			PortRange:  rule.PortRange,
			SourceCidr: rule.SourceCIDR,
		})
		return FirewallRule{}, err
	}

	s.recordAudit(ctx, p, "security.firewall.created", "firewall_rule", rule.ID, map[string]string{
		"node_id":     cleanNodeID,
		"direction":   rule.Direction,
		"action":      rule.Action,
		"protocol":    rule.Protocol,
		"port_range":  rule.PortRange,
		"source_cidr": rule.SourceCIDR,
	})
	return rule, nil
}

// DeleteFirewallRule removes a persisted firewall rule from node-agent and security_firewall_rules,
// evicting sec:fw:v1:{nodeId} strictly post-commit.
func (s *Service) DeleteFirewallRule(ctx context.Context, p httpkit.Principal, nodeID, ruleID string) error {
	if err := s.requireGlobalAdmin(ctx, p); err != nil {
		return err
	}
	cleanNodeID, err := validateResourceID("node_id", nodeID)
	if err != nil {
		return err
	}
	cleanRuleID, err := validateResourceID("rule_id", ruleID)
	if err != nil {
		return err
	}
	if s.store == nil {
		return errors.New("security: store not configured")
	}
	if s.agent == nil {
		return fmt.Errorf("%w: node-agent client not configured", ErrUnavailable)
	}

	existing, err := s.store.GetFirewallRule(ctx, cleanNodeID, cleanRuleID)
	if err != nil {
		return err
	}

	resp, err := s.agent.DeleteFirewallRule(ctx, cleanNodeID, &agentv1.DeleteFirewallRuleRequest{
		RuleId:     existing.ID,
		Direction:  existing.Direction,
		Action:     existing.Action,
		Protocol:   existing.Protocol,
		PortRange:  existing.PortRange,
		SourceCidr: existing.SourceCIDR,
	})
	if err != nil {
		return mapAgentError(err)
	}
	if resp == nil || !resp.GetDeleted() {
		return fmt.Errorf("%w: node-agent did not delete firewall rule", ErrUnavailable)
	}

	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx TxContext) error {
		if err := s.store.DeleteFirewallRule(txCtx, cleanNodeID, cleanRuleID); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeyFirewall(cleanNodeID)}, []string{CacheTagFirewall(cleanNodeID)})
		return nil
	})
	if err != nil {
		// Best-effort compensating re-apply on live host if DB commit fails.
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = s.agent.ApplyFirewallRule(rbCtx, cleanNodeID, &agentv1.ApplyFirewallRuleRequest{
			RuleId:     existing.ID,
			Direction:  existing.Direction,
			Action:     existing.Action,
			Protocol:   existing.Protocol,
			PortRange:  existing.PortRange,
			SourceCidr: existing.SourceCIDR,
			Comment:    existing.Comment,
		})
		return err
	}

	s.recordAudit(ctx, p, "security.firewall.deleted", "firewall_rule", existing.ID, map[string]string{
		"node_id":     cleanNodeID,
		"direction":   existing.Direction,
		"action":      existing.Action,
		"protocol":    existing.Protocol,
		"port_range":  existing.PortRange,
		"source_cidr": existing.SourceCIDR,
	})
	return nil
}

// =============================================================================
// 2. Fail2Ban & Host Services Manager (Global Admin, per-node — STRICT no-store)
// =============================================================================

// ListFail2BanJails fetches live Fail2Ban jail status directly from node-agent (never cached).
func (s *Service) ListFail2BanJails(ctx context.Context, p httpkit.Principal, nodeID string) (Fail2BanStatus, error) {
	if err := s.requireGlobalAdmin(ctx, p); err != nil {
		return Fail2BanStatus{}, err
	}
	cleanNodeID, err := validateResourceID("node_id", nodeID)
	if err != nil {
		return Fail2BanStatus{}, err
	}
	if s.agent == nil {
		return Fail2BanStatus{}, fmt.Errorf("%w: node-agent client not configured", ErrUnavailable)
	}

	resp, err := s.agent.ListFail2BanJails(ctx, cleanNodeID, &agentv1.ListFail2BanJailsRequest{})
	if err != nil {
		return Fail2BanStatus{}, mapAgentError(err)
	}

	jails := make([]Fail2BanJail, 0, len(resp.GetJails()))
	for _, j := range resp.GetJails() {
		ips := make([]string, len(j.GetBannedIps()))
		copy(ips, j.GetBannedIps())
		jails = append(jails, Fail2BanJail{
			Name:            j.GetName(),
			CurrentlyFailed: j.GetCurrentlyFailed(),
			TotalFailed:     j.GetTotalFailed(),
			CurrentlyBanned: j.GetCurrentlyBanned(),
			TotalBanned:     j.GetTotalBanned(),
			BannedIPs:       ips,
		})
	}
	return Fail2BanStatus{
		NodeID:    cleanNodeID,
		Available: resp.GetAvailable(),
		Jails:     jails,
	}, nil
}

// UnbanIP validates jail and IP, unbans via node-agent, and records an audit event (never cached).
func (s *Service) UnbanIP(ctx context.Context, p httpkit.Principal, nodeID string, req UnbanIPRequest) (UnbanIPResult, error) {
	if err := s.requireGlobalAdmin(ctx, p); err != nil {
		return UnbanIPResult{}, err
	}
	cleanNodeID, err := validateResourceID("node_id", nodeID)
	if err != nil {
		return UnbanIPResult{}, err
	}
	jail, err := validateFail2BanJail(req.Jail)
	if err != nil {
		return UnbanIPResult{}, err
	}
	ip, err := validateIPAddress(req.IP)
	if err != nil {
		return UnbanIPResult{}, err
	}
	if s.agent == nil {
		return UnbanIPResult{}, fmt.Errorf("%w: node-agent client not configured", ErrUnavailable)
	}

	resp, err := s.agent.UnbanIP(ctx, cleanNodeID, &agentv1.UnbanIPRequest{
		Jail:      jail,
		IpAddress: ip,
	})
	if err != nil {
		return UnbanIPResult{}, mapAgentError(err)
	}

	s.recordAudit(ctx, p, "security.fail2ban.unban", "node", cleanNodeID, map[string]string{
		"node_id": cleanNodeID,
		"jail":    jail,
		"ip":      ip,
	})
	return UnbanIPResult{
		NodeID:   cleanNodeID,
		Jail:     jail,
		IP:       ip,
		Unbanned: resp.GetUnbanned(),
		Message:  resp.GetMessage(),
	}, nil
}

// ListHostServices fetches live allowlisted host service statuses from node-agent (never cached).
func (s *Service) ListHostServices(ctx context.Context, p httpkit.Principal, nodeID string) (HostServicesStatus, error) {
	if err := s.requireGlobalAdmin(ctx, p); err != nil {
		return HostServicesStatus{}, err
	}
	cleanNodeID, err := validateResourceID("node_id", nodeID)
	if err != nil {
		return HostServicesStatus{}, err
	}
	if s.agent == nil {
		return HostServicesStatus{}, fmt.Errorf("%w: node-agent client not configured", ErrUnavailable)
	}

	resp, err := s.agent.ListHostServices(ctx, cleanNodeID, &agentv1.ListHostServicesRequest{})
	if err != nil {
		return HostServicesStatus{}, mapAgentError(err)
	}

	services := make([]HostService, 0, len(resp.GetServices()))
	for _, svc := range resp.GetServices() {
		services = append(services, protoToHostService(svc))
	}
	return HostServicesStatus{
		NodeID:   cleanNodeID,
		Services: services,
	}, nil
}

// ManageHostService validates an allowlisted host service and action (start/stop/restart/reload),
// calls node-agent ManageHostService, and records an audit event (never cached).
func (s *Service) ManageHostService(ctx context.Context, p httpkit.Principal, nodeID, serviceName, action string) (ManageHostServiceResult, error) {
	if err := s.requireGlobalAdmin(ctx, p); err != nil {
		return ManageHostServiceResult{}, err
	}
	cleanNodeID, err := validateResourceID("node_id", nodeID)
	if err != nil {
		return ManageHostServiceResult{}, err
	}
	cleanService, err := validateHostServiceName(serviceName)
	if err != nil {
		return ManageHostServiceResult{}, err
	}
	cleanAction, protoAction, err := parseHostServiceAction(action)
	if err != nil {
		return ManageHostServiceResult{}, err
	}
	if cleanAction == "stop" && IsProtectedHostServiceStop(cleanService) {
		return ManageHostServiceResult{}, fmt.Errorf("%w: anti-lockout forbids stopping critical host service %q; use restart or out-of-band console", ErrForbidden, cleanService)
	}
	if s.agent == nil {
		return ManageHostServiceResult{}, fmt.Errorf("%w: node-agent client not configured", ErrUnavailable)
	}

	resp, err := s.agent.ManageHostService(ctx, cleanNodeID, &agentv1.ManageHostServiceRequest{
		Name:   cleanService,
		Action: protoAction,
	})
	if err != nil {
		return ManageHostServiceResult{}, mapAgentError(err)
	}

	s.recordAudit(ctx, p, "security.host_service."+cleanAction, "host_service", cleanNodeID+"/"+cleanService, map[string]string{
		"node_id": cleanNodeID,
		"service": cleanService,
		"action":  cleanAction,
	})

	var svcDTO *HostService
	if info := resp.GetService(); info != nil {
		mapped := protoToHostService(info)
		svcDTO = &mapped
	}
	return ManageHostServiceResult{
		NodeID:  cleanNodeID,
		Action:  cleanAction,
		Service: svcDTO,
		Message: resp.GetMessage(),
	}, nil
}

func protoToHostService(info *agentv1.HostServiceInfo) HostService {
	if info == nil {
		return HostService{}
	}
	return HostService{
		Name:               info.GetName(),
		UnitName:           info.GetUnitName(),
		LoadState:          info.GetLoadState(),
		ActiveState:        info.GetActiveState(),
		SubState:           info.GetSubState(),
		MainPID:            info.GetMainPid(),
		MemoryCurrentBytes: info.GetMemoryCurrentBytes(),
		UptimeSeconds:      info.GetUptimeSeconds(),
		Enabled:            info.GetEnabled(),
		Description:        info.GetDescription(),
		Installed:          info.GetInstalled(),
		UnitFileState:      info.GetUnitFileState(),
		CanReload:          info.GetCanReload(),
		CanStop:            info.GetCanStop(),
		ProtectionTier:     info.GetProtectionTier(),
		NRestarts:          info.GetNRestarts(),
		Result:             info.GetResult(),
		Deferred:           info.GetDeferred(),
	}
}

// =============================================================================
// 3. Per-Site Security Rules (4-scope RBAC fail-closed 404 IDOR, sec:site:v1:{appId})
// =============================================================================

func (s *Service) maskSiteRuleRecord(rec SiteRuleRecord) (SiteRule, error) {
	dto := SiteRule{
		ID:         rec.ID,
		AppID:      rec.AppID,
		Kind:       rec.Kind,
		PathPrefix: rec.PathPrefix,
		Label:      rec.Label,
		Enabled:    rec.Enabled,
		CreatedAt:  rec.CreatedAt,
		UpdatedAt:  rec.UpdatedAt,
	}

	if s.encryptor == nil {
		return SiteRule{}, errors.New("security: encryptor not configured")
	}
	plain, err := s.encryptor.Decrypt(rec.ValueCiphertext)
	if err != nil {
		return SiteRule{}, fmt.Errorf("security: decrypt site rule %s: %w", rec.ID, err)
	}
	defer zeroBytes(plain)

	switch rec.Kind {
	case SiteRuleBasicAuth:
		// Stored format is `user:$2y$...`. Extract ONLY username and NEVER expose password or hash.
		user, _, _ := strings.Cut(string(plain), ":")
		dto.Username = user
		dto.MaskedValue = MaskedCredentialValue
	case SiteRuleIPAllow, SiteRuleIPDeny:
		cidr := string(plain)
		dto.CIDR = cidr
		dto.MaskedValue = cidr
	default:
		dto.MaskedValue = MaskedCredentialValue
	}
	return dto, nil
}

// ListSiteRules returns the masked immutable snapshot of per-site security rules for appID
// (cached under sec:site:v1:{appId}, tag sec:site:{appId}, L1 30s / L2 5m) with fail-closed 404 IDOR.
func (s *Service) ListSiteRules(ctx context.Context, p httpkit.Principal, appID string) (SiteRulesSnapshot, error) {
	appScope, err := s.requireAppScopeAndPerm(ctx, p, appID, PermAppsRead)
	if err != nil {
		return SiteRulesSnapshot{}, err
	}
	if s.store == nil {
		return SiteRulesSnapshot{}, errors.New("security: store not configured")
	}

	load := func(ctx context.Context) (SiteRulesSnapshot, bool, error) {
		records, err := s.store.ListSiteRules(ctx, appScope.AppID)
		if err != nil {
			return SiteRulesSnapshot{}, false, err
		}
		masked := make([]SiteRule, 0, len(records))
		for _, rec := range records {
			dto, err := s.maskSiteRuleRecord(rec)
			if err != nil {
				return SiteRulesSnapshot{}, false, err
			}
			masked = append(masked, dto)
		}
		return SiteRulesSnapshot{
			AppID: appScope.AppID,
			Rules: masked,
		}.Clone(), true, nil
	}

	if s.cache != nil {
		snap, found, err := s.cache.GetOrLoadSiteRules(ctx, appScope.AppID, load)
		if err != nil {
			return SiteRulesSnapshot{}, err
		}
		if !found {
			return SiteRulesSnapshot{AppID: appScope.AppID, Rules: []SiteRule{}}, nil
		}
		return snap.Clone(), nil
	}

	snap, _, err := load(ctx)
	if err != nil {
		return SiteRulesSnapshot{}, err
	}
	return snap.Clone(), nil
}

// CreateSiteRule validates inputs, encrypts credentials/CIDR via AES-256-GCM, persists in
// security_site_rules, evicts sec:site:v1:{appId} strictly post-commit, and returns masked metadata only.
func (s *Service) CreateSiteRule(ctx context.Context, p httpkit.Principal, appID string, req CreateSiteRuleRequest) (SiteRule, error) {
	appScope, err := s.requireAppScopeAndPerm(ctx, p, appID, PermAppsWrite)
	if err != nil {
		return SiteRule{}, err
	}
	if s.store == nil {
		return SiteRule{}, errors.New("security: store not configured")
	}
	if s.encryptor == nil {
		return SiteRule{}, errors.New("security: encryptor not configured")
	}

	pathPrefix, err := validateSitePathPrefix(req.PathPrefix)
	if err != nil {
		return SiteRule{}, err
	}
	label, err := validateSiteRuleLabel(req.Label)
	if err != nil {
		return SiteRule{}, err
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	var (
		plainValue  []byte
		username    string
		cidr        string
		maskedValue string
	)

	kind := SiteRuleKind(strings.ToLower(strings.TrimSpace(string(req.Kind))))
	switch kind {
	case SiteRuleBasicAuth:
		if strings.TrimSpace(req.CIDR) != "" || strings.TrimSpace(req.Value) != "" {
			return SiteRule{}, fmt.Errorf("%w: basic_auth rule must not specify cidr/value", ErrInvalidInput)
		}
		user, htpasswdEntry, err := buildBasicAuthHtpasswdEntry(req.Username, req.Password, s.bcryptCost)
		if err != nil {
			return SiteRule{}, err
		}
		username = user
		maskedValue = MaskedCredentialValue
		plainValue = []byte(htpasswdEntry)

	case SiteRuleIPAllow, SiteRuleIPDeny:
		if strings.TrimSpace(req.Username) != "" || req.Password != "" {
			return SiteRule{}, fmt.Errorf("%w: %s rule must not specify username/password", ErrInvalidInput, kind)
		}
		rawCIDR := strings.TrimSpace(req.CIDR)
		if rawCIDR == "" {
			rawCIDR = strings.TrimSpace(req.Value)
		}
		normCIDR, err := validateSiteIPOrCIDR(rawCIDR)
		if err != nil {
			return SiteRule{}, err
		}
		cidr = normCIDR
		maskedValue = normCIDR
		plainValue = []byte(normCIDR)

	default:
		return SiteRule{}, fmt.Errorf("%w: unsupported site rule kind %q (must be basic_auth, ip_allow, or ip_deny)", ErrInvalidInput, req.Kind)
	}

	ciphertext, err := s.encryptor.Encrypt(plainValue)
	zeroBytes(plainValue)
	if err != nil {
		return SiteRule{}, fmt.Errorf("security: encrypt site rule value: %w", err)
	}

	now := s.now()
	rec := SiteRuleRecord{
		ID:              newID("srule"),
		AppID:           appScope.AppID,
		Kind:            kind,
		PathPrefix:      pathPrefix,
		ValueCiphertext: ciphertext,
		Label:           label,
		Enabled:         enabled,
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx TxContext) error {
		if err := s.store.CreateSiteRule(txCtx, rec); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeySiteRules(appScope.AppID)}, []string{CacheTagSiteRules(appScope.AppID)})
		return nil
	})
	if err != nil {
		return SiteRule{}, err
	}

	s.recordAudit(ctx, p, "security.site_rule.created", "site_security_rule", rec.ID, map[string]string{
		"app_id":      appScope.AppID,
		"kind":        string(kind),
		"path_prefix": pathPrefix,
	})

	return SiteRule{
		ID:          rec.ID,
		AppID:       rec.AppID,
		Kind:        rec.Kind,
		PathPrefix:  rec.PathPrefix,
		Label:       rec.Label,
		Username:    username,
		CIDR:        cidr,
		MaskedValue: maskedValue,
		Enabled:     rec.Enabled,
		CreatedAt:   rec.CreatedAt,
		UpdatedAt:   rec.UpdatedAt,
	}, nil
}

// DeleteSiteRule enforces 4-scope RBAC + fail-closed 404 IDOR, deletes the rule scoped to appID,
// and evicts sec:site:v1:{appId} strictly post-commit.
func (s *Service) DeleteSiteRule(ctx context.Context, p httpkit.Principal, appID, ruleID string) error {
	appScope, err := s.requireAppScopeAndPerm(ctx, p, appID, PermAppsWrite)
	if err != nil {
		return err
	}
	cleanRuleID, err := validateResourceID("rule_id", ruleID)
	if err != nil {
		return err
	}
	if s.store == nil {
		return errors.New("security: store not configured")
	}

	var existing SiteRuleRecord
	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, tx TxContext) error {
		var getErr error
		existing, getErr = s.store.GetSiteRule(txCtx, appScope.AppID, cleanRuleID)
		if getErr != nil {
			return getErr
		}
		if err := s.store.DeleteSiteRule(txCtx, appScope.AppID, cleanRuleID); err != nil {
			return err
		}
		tx.DeferEvict([]string{CacheKeySiteRules(appScope.AppID)}, []string{CacheTagSiteRules(appScope.AppID)})
		return nil
	})
	if err != nil {
		return err
	}

	s.recordAudit(ctx, p, "security.site_rule.deleted", "site_security_rule", existing.ID, map[string]string{
		"app_id": appScope.AppID,
		"kind":   string(existing.Kind),
	})
	return nil
}

// =============================================================================
// 4. Panel 2FA / TOTP (RFC 6238, STRICT no-store, NEVER cached)
// =============================================================================

// Get2FAStatus returns the caller's live TOTP 2FA status directly from the store (never cached).
func (s *Service) Get2FAStatus(ctx context.Context, p httpkit.Principal) (TOTPStatus, error) {
	if err := s.requireAuthenticated(p); err != nil {
		return TOTPStatus{}, err
	}
	if s.store == nil {
		return TOTPStatus{}, errors.New("security: store not configured")
	}
	if s.encryptor == nil {
		return TOTPStatus{}, errors.New("security: encryptor not configured")
	}

	rec, err := s.store.GetTOTPFactor(ctx, p.UserID)
	if errors.Is(err, ErrNotFound) {
		return TOTPStatus{Enabled: false, VerifiedAt: nil, RecoveryCodesRemaining: 0}, nil
	}
	if err != nil {
		return TOTPStatus{}, err
	}
	if !rec.Enabled {
		return TOTPStatus{Enabled: false, VerifiedAt: nil, RecoveryCodesRemaining: 0}, nil
	}

	remaining, err := s.countRecoveryCodes(rec.RecoveryCodesCiphertext)
	if err != nil {
		return TOTPStatus{}, err
	}
	var verifiedAt *time.Time
	if rec.VerifiedAt != nil {
		t := rec.VerifiedAt.UTC()
		verifiedAt = &t
	}
	return TOTPStatus{
		Enabled:                true,
		VerifiedAt:             verifiedAt,
		RecoveryCodesRemaining: remaining,
	}, nil
}

// Setup2FA creates (or replaces a pending unverified) encrypted TOTP secret and 8 single-use
// recovery codes, returning the plaintext secret, otpauth URI, and recovery codes ONCE.
func (s *Service) Setup2FA(ctx context.Context, p httpkit.Principal) (TOTPSetupResponse, error) {
	if err := s.requireAuthenticated(p); err != nil {
		return TOTPSetupResponse{}, err
	}
	if s.store == nil {
		return TOTPSetupResponse{}, errors.New("security: store not configured")
	}
	if s.encryptor == nil {
		return TOTPSetupResponse{}, errors.New("security: encryptor not configured")
	}

	secret, err := GenerateTOTPSecret()
	if err != nil {
		return TOTPSetupResponse{}, err
	}
	plainCodes, hashedCodes, err := GenerateRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return TOTPSetupResponse{}, err
	}

	secretCT, err := s.encryptor.Encrypt([]byte(secret))
	if err != nil {
		return TOTPSetupResponse{}, fmt.Errorf("security/2fa: encrypt secret: %w", err)
	}
	hashedJSON, err := marshalRecoveryHashes(hashedCodes)
	if err != nil {
		return TOTPSetupResponse{}, err
	}
	recoveryCT, err := s.encryptor.Encrypt(hashedJSON)
	zeroBytes(hashedJSON)
	if err != nil {
		return TOTPSetupResponse{}, fmt.Errorf("security/2fa: encrypt recovery codes: %w", err)
	}

	now := s.now()
	rec := TOTPFactorRecord{
		UserID:                  p.UserID,
		SecretCiphertext:        secretCT,
		RecoveryCodesCiphertext: recoveryCT,
		Enabled:                 false,
		VerifiedAt:              nil,
		CreatedAt:               now,
		UpdatedAt:               now,
	}

	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ TxContext) error {
		existing, getErr := s.store.GetTOTPFactor(txCtx, p.UserID)
		if getErr == nil && existing.Enabled {
			return fmt.Errorf("%w: 2FA is already enabled", ErrConflict)
		}
		if getErr != nil && !errors.Is(getErr, ErrNotFound) {
			return getErr
		}
		return s.store.UpsertTOTPFactor(txCtx, rec)
	})
	if err != nil {
		return TOTPSetupResponse{}, err
	}

	accountLabel := strings.TrimSpace(p.Email)
	if accountLabel == "" {
		accountLabel = p.UserID
	}

	s.recordAudit(ctx, p, "auth.2fa.setup", "user", p.UserID, nil)

	return TOTPSetupResponse{
		Secret:        secret,
		OTPAuthURI:    BuildOTPAuthURI(s.totpIssuer, accountLabel, secret),
		RecoveryCodes: plainCodes,
	}, nil
}

// Verify2FA validates a 6-digit TOTP code against the caller's pending secret and enables 2FA.
func (s *Service) Verify2FA(ctx context.Context, p httpkit.Principal, req TOTPVerifyRequest) (TOTPStatus, error) {
	if err := s.requireAuthenticated(p); err != nil {
		return TOTPStatus{}, err
	}
	if s.store == nil {
		return TOTPStatus{}, errors.New("security: store not configured")
	}
	if s.encryptor == nil {
		return TOTPStatus{}, errors.New("security: encryptor not configured")
	}

	code := strings.TrimSpace(req.Code)
	if !isExactDigits(code, TOTPDigits) {
		return TOTPStatus{}, fmt.Errorf("%w: 6-digit TOTP code is required", ErrInvalidCode)
	}

	var statusOut TOTPStatus
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ TxContext) error {
		rec, err := s.store.GetTOTPFactor(txCtx, p.UserID)
		if err != nil {
			return err
		}
		if rec.Enabled {
			return fmt.Errorf("%w: 2FA is already enabled", ErrConflict)
		}

		secretPlain, err := s.encryptor.Decrypt(rec.SecretCiphertext)
		if err != nil {
			return fmt.Errorf("security/2fa: decrypt secret: %w", err)
		}
		valid, err := VerifyTOTP(string(secretPlain), code, s.now())
		zeroBytes(secretPlain)
		if err != nil {
			return err
		}
		if !valid {
			return fmt.Errorf("%w: invalid TOTP code", ErrInvalidCode)
		}

		remaining, err := s.countRecoveryCodes(rec.RecoveryCodesCiphertext)
		if err != nil {
			return err
		}

		now := s.now()
		rec.Enabled = true
		rec.VerifiedAt = &now
		rec.UpdatedAt = now
		if err := s.store.UpdateTOTPFactor(txCtx, rec); err != nil {
			return err
		}
		verifiedCopy := now
		statusOut = TOTPStatus{
			Enabled:                true,
			VerifiedAt:             &verifiedCopy,
			RecoveryCodesRemaining: remaining,
		}
		return nil
	})
	if err != nil {
		return TOTPStatus{}, err
	}

	s.recordAudit(ctx, p, "auth.2fa.enabled", "user", p.UserID, nil)
	return statusOut, nil
}

// VerifyUserChallenge verifies a live TOTP or single-use recovery code for an enabled 2FA user.
// When a recovery code is used, it is atomically consumed inside the transaction so it cannot be replayed.
func (s *Service) VerifyUserChallenge(ctx context.Context, userID, code string) (usedRecoveryCode bool, err error) {
	if strings.TrimSpace(userID) == "" {
		return false, ErrUnauthorized
	}
	if s.store == nil {
		return false, errors.New("security: store not configured")
	}
	if s.encryptor == nil {
		return false, errors.New("security: encryptor not configured")
	}
	trimmed := strings.TrimSpace(code)
	if trimmed == "" {
		return false, fmt.Errorf("%w: verification code is required", ErrInvalidCode)
	}

	err = s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ TxContext) error {
		rec, err := s.store.GetTOTPFactor(txCtx, userID)
		if err != nil {
			return err
		}
		if !rec.Enabled {
			return fmt.Errorf("%w: 2FA is not enabled", ErrConflict)
		}

		secretPlain, err := s.encryptor.Decrypt(rec.SecretCiphertext)
		if err != nil {
			return fmt.Errorf("security/2fa: decrypt secret: %w", err)
		}
		validTOTP, err := VerifyTOTP(string(secretPlain), trimmed, s.now())
		zeroBytes(secretPlain)
		if err != nil {
			return err
		}
		if validTOTP {
			usedRecoveryCode = false
			return nil
		}

		hashes, err := s.decryptRecoveryHashes(rec.RecoveryCodesCiphertext)
		if err != nil {
			return err
		}
		remaining, matched := ConsumeRecoveryCode(hashes, trimmed)
		if !matched {
			return fmt.Errorf("%w: invalid TOTP or recovery code", ErrInvalidCode)
		}

		updatedJSON, err := marshalRecoveryHashes(remaining)
		if err != nil {
			return err
		}
		updatedCT, err := s.encryptor.Encrypt(updatedJSON)
		zeroBytes(updatedJSON)
		if err != nil {
			return fmt.Errorf("security/2fa: re-encrypt recovery codes: %w", err)
		}

		rec.RecoveryCodesCiphertext = updatedCT
		rec.UpdatedAt = s.now()
		if err := s.store.UpdateTOTPFactor(txCtx, rec); err != nil {
			return err
		}
		usedRecoveryCode = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return usedRecoveryCode, nil
}

// Disable2FA verifies a valid TOTP code or single-use recovery code, deletes the 2FA factor,
// and writes an audit event (never cached).
func (s *Service) Disable2FA(ctx context.Context, p httpkit.Principal, req TOTPDisableRequest) (TOTPStatus, error) {
	if err := s.requireAuthenticated(p); err != nil {
		return TOTPStatus{}, err
	}
	if s.store == nil {
		return TOTPStatus{}, errors.New("security: store not configured")
	}
	if s.encryptor == nil {
		return TOTPStatus{}, errors.New("security: encryptor not configured")
	}

	inputCode := strings.TrimSpace(req.Code)
	if inputCode == "" {
		inputCode = strings.TrimSpace(req.RecoveryCode)
	}
	if inputCode == "" {
		return TOTPStatus{}, fmt.Errorf("%w: valid TOTP code or recovery code is required", ErrInvalidCode)
	}

	method := "totp"
	err := s.txRunner.RunInTx(ctx, func(txCtx context.Context, _ TxContext) error {
		rec, err := s.store.GetTOTPFactor(txCtx, p.UserID)
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("%w: 2FA is not enabled", ErrConflict)
		}
		if err != nil {
			return err
		}
		if !rec.Enabled {
			return fmt.Errorf("%w: 2FA is not enabled", ErrConflict)
		}

		secretPlain, err := s.encryptor.Decrypt(rec.SecretCiphertext)
		if err != nil {
			return fmt.Errorf("security/2fa: decrypt secret: %w", err)
		}
		valid, err := VerifyTOTP(string(secretPlain), inputCode, s.now())
		zeroBytes(secretPlain)
		if err != nil {
			return err
		}

		if !valid {
			hashes, err := s.decryptRecoveryHashes(rec.RecoveryCodesCiphertext)
			if err != nil {
				return err
			}
			_, matched := ConsumeRecoveryCode(hashes, inputCode)
			if !matched {
				return fmt.Errorf("%w: invalid TOTP or recovery code", ErrInvalidCode)
			}
			method = "recovery_code"
		}

		return s.store.DeleteTOTPFactor(txCtx, p.UserID)
	})
	if err != nil {
		return TOTPStatus{}, err
	}

	s.recordAudit(ctx, p, "auth.2fa.disabled", "user", p.UserID, map[string]string{
		"method": method,
	})
	return TOTPStatus{
		Enabled:                false,
		VerifiedAt:             nil,
		RecoveryCodesRemaining: 0,
	}, nil
}

func (s *Service) decryptRecoveryHashes(ct []byte) ([]HashedRecoveryCode, error) {
	if len(ct) == 0 {
		return []HashedRecoveryCode{}, nil
	}
	plain, err := s.encryptor.Decrypt(ct)
	if err != nil {
		return nil, fmt.Errorf("security/2fa: decrypt recovery codes: %w", err)
	}
	defer zeroBytes(plain)
	return unmarshalRecoveryHashes(plain)
}

func (s *Service) countRecoveryCodes(ct []byte) (int, error) {
	hashes, err := s.decryptRecoveryHashes(ct)
	if err != nil {
		return 0, err
	}
	return len(hashes), nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
