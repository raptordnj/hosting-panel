import { apiRequest } from '../../lib/api';

export type CertificateStatus =
  | 'pending'
  | 'issuing'
  | 'active'
  | 'expiring'
  | 'expired'
  | 'failed'
  | 'revoked';

export interface Certificate {
  id: string;
  app_id: string;
  domain: string;
  issuer: string;
  status: CertificateStatus;
  cert_path?: string;
  expires_at?: string;
  auto_renew: boolean;
  is_custom: boolean;
  force_https: boolean;
  hsts_enabled: boolean;
  has_private_key: boolean;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface UploadCertificateRequest {
  domain?: string;
  certificate_pem: string;
  private_key_pem: string;
  chain_pem?: string;
  force_https?: boolean;
  hsts_enabled?: boolean;
}

export interface IssueACMERequest {
  domain?: string;
  challenge_type?: 'http-01' | 'dns-01';
  auto_renew?: boolean;
  force_https?: boolean;
  hsts_enabled?: boolean;
}

export type RedirectStatusCode = 301 | 302 | 307 | 308;

export interface Redirect {
  id: string;
  app_id: string;
  source_host: string;
  source_path: string;
  target_url: string;
  status_code: RedirectStatusCode;
  preserve_query: boolean;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface CreateRedirectRequest {
  source_host?: string;
  source_path?: string;
  target_url: string;
  status_code?: RedirectStatusCode;
  preserve_query?: boolean;
  enabled?: boolean;
}

export interface NginxSettings {
  app_id: string;
  http2_enabled: boolean;
  http3_enabled: boolean;
  gzip_enabled: boolean;
  brotli_enabled: boolean;
  websocket_enabled: boolean;
  grpc_enabled: boolean;
  fastcgi_cache_enabled: boolean;
  cache_ttl_seconds: number;
  rate_limit_rps: number;
  client_max_body_mb: number;
  custom_directives: string;
  updated_at: string;
}

export interface UpdateNginxSettingsRequest {
  http2_enabled?: boolean;
  http3_enabled?: boolean;
  gzip_enabled?: boolean;
  brotli_enabled?: boolean;
  websocket_enabled?: boolean;
  grpc_enabled?: boolean;
  fastcgi_cache_enabled?: boolean;
  cache_ttl_seconds?: number;
  rate_limit_rps?: number;
  client_max_body_mb?: number;
  custom_directives?: string;
}

export interface NginxValidationResult {
  valid: boolean;
  validation_output: string;
  staged_path?: string;
  config_sha256?: string;
  diff_preview: string;
  current_config: string;
  proposed_config: string;
  settings: NginxSettings;
}

function enc(segment: string): string {
  return encodeURIComponent(segment);
}

/**
 * TanStack Query keys aligned with backend domains:site:v1:{appId} and apps:nginx:v1:{appId}.
 */
export const domainsQueryKeys = {
  certificates: (appId: string) => ['domains', appId, 'certificates'] as const,
  redirects: (appId: string) => ['domains', appId, 'redirects'] as const,
  nginx: (appId: string) => ['domains', appId, 'nginx'] as const,
} as const;

export const domainsApi = {
  async listCertificates(appId: string): Promise<Certificate[]> {
    const res = await apiRequest<Certificate[] | { items?: Certificate[] }>(
      `/api/v1/apps/${enc(appId)}/certificates`,
    );
    return Array.isArray(res) ? res : (res?.items ?? []);
  },

  uploadCustomCertificate(
    appId: string,
    req: UploadCertificateRequest,
  ): Promise<Certificate> {
    return apiRequest<Certificate>(`/api/v1/apps/${enc(appId)}/certificates`, {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },

  issueACMECertificate(
    appId: string,
    req: IssueACMERequest = {},
  ): Promise<Certificate> {
    return apiRequest<Certificate>(
      `/api/v1/apps/${enc(appId)}/certificates/issue-acme`,
      {
        method: 'POST',
        body: req,
        noStore: true,
      },
    );
  },

  deleteCertificate(appId: string, certId: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/apps/${enc(appId)}/certificates/${enc(certId)}`,
      {
        method: 'DELETE',
      },
    );
  },

  async listRedirects(appId: string): Promise<Redirect[]> {
    const res = await apiRequest<Redirect[] | { items?: Redirect[] }>(
      `/api/v1/apps/${enc(appId)}/redirects`,
    );
    return Array.isArray(res) ? res : (res?.items ?? []);
  },

  createRedirect(appId: string, req: CreateRedirectRequest): Promise<Redirect> {
    return apiRequest<Redirect>(`/api/v1/apps/${enc(appId)}/redirects`, {
      method: 'POST',
      body: req,
    });
  },

  deleteRedirect(appId: string, redirectId: string): Promise<void> {
    return apiRequest<void>(
      `/api/v1/apps/${enc(appId)}/redirects/${enc(redirectId)}`,
      {
        method: 'DELETE',
      },
    );
  },

  getNginxSettings(appId: string): Promise<NginxSettings> {
    return apiRequest<NginxSettings>(`/api/v1/apps/${enc(appId)}/nginx`);
  },

  updateNginxSettings(
    appId: string,
    req: UpdateNginxSettingsRequest,
  ): Promise<NginxSettings> {
    return apiRequest<NginxSettings>(`/api/v1/apps/${enc(appId)}/nginx`, {
      method: 'PUT',
      body: req,
    });
  },

  validateNginxSettings(
    appId: string,
    req: UpdateNginxSettingsRequest,
  ): Promise<NginxValidationResult> {
    return apiRequest<NginxValidationResult>(
      `/api/v1/apps/${enc(appId)}/nginx/validate`,
      {
        method: 'POST',
        body: req,
        noStore: true,
      },
    );
  },
};
