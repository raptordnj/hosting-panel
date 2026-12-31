import { apiRequest } from '../../lib/api';

// --- 1. Host Firewall ---

export type FirewallDirection = 'in' | 'out';
export type FirewallAction = 'allow' | 'deny' | 'limit';
export type FirewallProtocol = 'tcp' | 'udp' | 'any';

export interface FirewallRule {
  id: string;
  node_id: string;
  direction: FirewallDirection;
  action: FirewallAction;
  protocol: FirewallProtocol;
  port_range: string;
  source_cidr: string;
  comment?: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface FirewallRulesSnapshot {
  node_id: string;
  rules: FirewallRule[];
}

export interface CreateFirewallRuleRequest {
  direction: FirewallDirection;
  action: FirewallAction;
  protocol: FirewallProtocol;
  port_range: string;
  source_cidr: string;
  comment?: string;
}

// --- 2. Fail2Ban & Host Services (Strict No-Store) ---

export interface Fail2BanJail {
  name: string;
  currently_failed: number;
  total_failed: number;
  currently_banned: number;
  total_banned: number;
  banned_ips: string[];
}

export interface Fail2BanStatus {
  node_id: string;
  available: boolean;
  jails: Fail2BanJail[];
}

export interface UnbanIPRequest {
  jail: string;
  ip: string;
}

export interface UnbanIPResult {
  node_id: string;
  jail: string;
  ip: string;
  unbanned: boolean;
  message?: string;
}

export type HostServiceAction = 'start' | 'stop' | 'restart' | 'reload';

export interface HostService {
  name: string;
  unit_name: string;
  load_state: string;
  active_state: string;
  sub_state: string;
  main_pid: number;
  memory_current_bytes: number;
  uptime_seconds: number;
  enabled: boolean;
  description?: string;
  installed?: boolean;
  unit_file_state?: string;
  can_reload?: boolean;
  can_stop?: boolean;
  protection_tier?: 'core' | 'control_plane' | 'workload' | string;
  n_restarts?: number;
  result?: string;
  deferred?: boolean;
}

export interface HostServicesStatus {
  node_id: string;
  services: HostService[];
}

export interface ManageHostServiceResult {
  node_id: string;
  action: HostServiceAction | string;
  service?: HostService;
  message?: string;
}

// --- 3. Per-Site Security Rules ---

export type SiteRuleKind = 'basic_auth' | 'ip_allow' | 'ip_deny';

export interface SiteRule {
  id: string;
  app_id: string;
  kind: SiteRuleKind;
  path_prefix: string;
  label?: string;
  username?: string;
  cidr?: string;
  masked_value: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface SiteRulesSnapshot {
  app_id: string;
  rules: SiteRule[];
}

export interface CreateSiteRuleRequest {
  kind: SiteRuleKind;
  path_prefix?: string;
  username?: string;
  password?: string;
  cidr?: string;
  value?: string;
  label?: string;
  enabled?: boolean;
}

// --- 4. Panel 2FA / TOTP (Strict No-Store) ---

export interface TOTPStatus {
  enabled: boolean;
  verified_at: string | null;
  recovery_codes_remaining: number;
}

export interface TOTPSetupResponse {
  secret: string;
  otpauth_uri: string;
  recovery_codes: string[];
}

export interface TOTPVerifyRequest {
  code: string;
}

export interface TOTPDisableRequest {
  code?: string;
  recovery_code?: string;
}

function enc(segment: string): string {
  return encodeURIComponent(segment);
}

export const securityQueryKeys = {
  firewall: (nodeId: string) => ['security', 'firewall', nodeId] as const,
  fail2ban: (nodeId: string) => ['security', 'fail2ban', nodeId] as const,
  services: (nodeId: string) => ['security', 'services', nodeId] as const,
  siteRules: (appId: string) => ['security', 'site-rules', appId] as const,
  totpStatus: ['security', '2fa', 'status'] as const,
} as const;

export const securityApi = {
  // Firewall
  listFirewallRules(nodeId: string): Promise<FirewallRulesSnapshot> {
    return apiRequest<FirewallRulesSnapshot>(`/api/v1/nodes/${enc(nodeId)}/firewall`, {
      method: 'GET',
    });
  },

  createFirewallRule(nodeId: string, req: CreateFirewallRuleRequest): Promise<FirewallRule> {
    return apiRequest<FirewallRule>(`/api/v1/nodes/${enc(nodeId)}/firewall`, {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },

  deleteFirewallRule(nodeId: string, ruleId: string): Promise<void> {
    return apiRequest<void>(`/api/v1/nodes/${enc(nodeId)}/firewall/${enc(ruleId)}`, {
      method: 'DELETE',
      noStore: true,
    });
  },

  // Fail2Ban (strict no-store)
  listFail2BanJails(nodeId: string): Promise<Fail2BanStatus> {
    return apiRequest<Fail2BanStatus>(`/api/v1/nodes/${enc(nodeId)}/fail2ban`, {
      method: 'GET',
      noStore: true,
    });
  },

  unbanIP(nodeId: string, req: UnbanIPRequest): Promise<UnbanIPResult> {
    return apiRequest<UnbanIPResult>(`/api/v1/nodes/${enc(nodeId)}/fail2ban/unban`, {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },

  // Host Services (strict no-store)
  listHostServices(nodeId: string): Promise<HostServicesStatus> {
    return apiRequest<HostServicesStatus>(`/api/v1/nodes/${enc(nodeId)}/services`, {
      method: 'GET',
      noStore: true,
    });
  },

  manageHostService(
    nodeId: string,
    service: string,
    action: HostServiceAction,
  ): Promise<ManageHostServiceResult> {
    return apiRequest<ManageHostServiceResult>(
      `/api/v1/nodes/${enc(nodeId)}/services/${enc(service)}/${enc(action)}`,
      {
        method: 'POST',
        noStore: true,
      },
    );
  },

  // Per-Site Security Rules
  listSiteRules(appId: string): Promise<SiteRulesSnapshot> {
    return apiRequest<SiteRulesSnapshot>(`/api/v1/apps/${enc(appId)}/security/rules`, {
      method: 'GET',
    });
  },

  createSiteRule(appId: string, req: CreateSiteRuleRequest): Promise<SiteRule> {
    return apiRequest<SiteRule>(`/api/v1/apps/${enc(appId)}/security/rules`, {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },

  deleteSiteRule(appId: string, ruleId: string): Promise<void> {
    return apiRequest<void>(`/api/v1/apps/${enc(appId)}/security/rules/${enc(ruleId)}`, {
      method: 'DELETE',
      noStore: true,
    });
  },

  // Panel 2FA / TOTP (strict no-store)
  get2FAStatus(): Promise<TOTPStatus> {
    return apiRequest<TOTPStatus>('/api/v1/auth/2fa/status', {
      method: 'GET',
      noStore: true,
    });
  },

  setup2FA(): Promise<TOTPSetupResponse> {
    return apiRequest<TOTPSetupResponse>('/api/v1/auth/2fa/setup', {
      method: 'POST',
      noStore: true,
    });
  },

  verify2FA(req: TOTPVerifyRequest): Promise<TOTPStatus> {
    return apiRequest<TOTPStatus>('/api/v1/auth/2fa/verify', {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },

  disable2FA(req: TOTPDisableRequest): Promise<TOTPStatus> {
    return apiRequest<TOTPStatus>('/api/v1/auth/2fa/disable', {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },
};
