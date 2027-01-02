import type {
  ActiveAlert,
  AlertRuleRecord,
  APIToken,
  AppSpec,
  AttachDBRequest,
  AuditLog,
  AuditLogFilter,
  AvailableVersion,
  CloneToStagingRequest,
  CompatibilityMatrixSnapshot,
  CreateAlertRuleRequest,
  CreateAPITokenRequest,
  CreateAPITokenResponse,
  CreateAppRequest,
  CreateRoleBindingRequest,
  CreateSubzoneRequest,
  CreateZoneRequest,
  CSRFResponse,
  DBAttachment,
  DBEngine,
  DecryptedSecrets,
  DeployRequest,
  DriftReport,
  DriftReportsResponse,
  EnrollNodeRequest,
  EnrollmentBundle,
  InstalledVersionsSnapshot,
  InstallOrUpgradeRuntimeRequest,
  InstallRuntimeResult,
  ItemsResponse,
  LiveMetrics,
  LoginRequest,
  LoginResponse,
  LogSource,
  MetricsSummary,
  MetricsWindow,
  MigrationPolicy,
  NodeInfo,
  NodesListResponse,
  PreflightReport,
  PreflightRequest,
  ProblemDetail,
  ProcessAction,
  ProcessStatusResponse,
  ProviderID,
  ReadinessProbe,
  RegisterDBEngineRequest,
  RoleBinding,
  RoleBindingFilter,
  RollbackRequest,
  SecretMetadata,
  SessionResponse,
  StagingPromoteRequest,
  Subzone,
  UninstallRuntimeRequest,
  UpdateAppRequest,
  UpdateSubzoneRequest,
  UpdateZoneRequest,
  UpgradeRuntimeResult,
  WizardFrameworkPreset,
  WizardRuntimeSchema,
  WizardSchemasResponse,
  Workflow,
  Zone,
} from './types';

export { useApiMutation } from './queryClient';

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * Typed RFC 9457 Problem Details API error.
 */
export class ApiError extends Error {
  readonly status: number;
  readonly title: string;
  readonly detail: string;
  readonly type: string;
  readonly problem?: ProblemDetail;
  readonly body?: unknown;

  constructor(problem: ProblemDetail, body?: unknown) {
    const message = problem.detail
      ? `${problem.title}: ${problem.detail}`
      : `${problem.title} (HTTP ${problem.status})`;
    super(message);
    this.name = 'ApiError';
    this.status = problem.status;
    this.title = problem.title;
    this.detail = problem.detail ?? '';
    this.type = problem.type || 'about:blank';
    this.problem = problem;
    this.body = body;
  }
}

let cachedCsrfToken: string | null = null;
let csrfInflight: Promise<string> | null = null;

export function getCsrfToken(): string | null {
  return cachedCsrfToken;
}

export function setCsrfToken(token: string | null): void {
  cachedCsrfToken = token && token.trim() !== '' ? token.trim() : null;
}

export function clearCsrfToken(): void {
  cachedCsrfToken = null;
  csrfInflight = null;
}

/**
 * Determines whether a request path falls under the Global Cache Policy strict no-store boundary:
 * auth/sessions/CSRF/tokens, secrets, live process controls/status, SSE streams, live metrics,
 * staging mutations, workflows, active alerts, and node drift endpoints.
 */
export function isNoStorePath(rawPath: string): boolean {
  const path = rawPath.split('?')[0] ?? rawPath;

  if (
    path === '/healthz' ||
    path === '/readyz' ||
    path === '/api/v1/audit' ||
    path === '/api/v1/alerts/active' ||
    path === '/api/v1/ui/manifest' ||
    path === '/api/v1/addons' ||
    /^\/api\/v1\/addons\/[^/]+(\/(enable|disable))?$/.test(path)
  ) {
    return true;
  }

  if (path === '/api/v1/auth' || path.startsWith('/api/v1/auth/')) {
    return true;
  }

  if (path.startsWith('/api/v1/workflows/')) {
    return true;
  }

  if (/^\/api\/v1\/deployments\/[^/]+\/stream$/.test(path)) {
    return true;
  }

  if (/^\/api\/v1\/nodes\/[^/]+\/(drift|heartbeat)$/.test(path)) {
    return true;
  }

  if (
    /^\/api\/v1\/apps\/[^/]+\/(secrets(\/.*)?|process\/.*|logs\/stream|metrics\/live|staging\/.*|deploy|rollback|workflows)$/.test(
      path,
    )
  ) {
    return true;
  }

  // WHM / Reseller / cPanel strict no-store boundaries (SSO, live usage, credentials, .env, files, downloads)
  if (
    path === '/api/v1/reseller/overview' ||
    path === '/api/v1/cpanel/usage' ||
    path === '/api/v1/cpanel/valkey/rotate' ||
    path === '/api/v1/cpanel/files' ||
    path === '/api/v1/cpanel/files/content' ||
    /^\/api\/v1\/whm\/(resellers|accounts)\/[^/]+\/sso$/.test(path) ||
    /^\/api\/v1\/reseller\/accounts\/[^/]+\/(sso|password)$/.test(path) ||
    /^\/api\/v1\/cpanel\/domains\/[^/]+\/env$/.test(path) ||
    /^\/api\/v1\/cpanel\/backups\/[^/]+\/download$/.test(path)
  ) {
    return true;
  }

  return false;
}

async function parseErrorResponse(res: Response): Promise<ApiError> {
  const fallback: ProblemDetail = {
    type: 'about:blank',
    title: res.statusText || 'Request Failed',
    status: res.status,
  };

  const contentType = res.headers.get('Content-Type') ?? '';
  if (contentType.includes('json')) {
    try {
      const parsed = (await res.json()) as Partial<ProblemDetail> & {
        error?: unknown;
        message?: unknown;
      };
      const detail =
        typeof parsed.detail === 'string' && parsed.detail
          ? parsed.detail
          : typeof parsed.error === 'string' && parsed.error
            ? parsed.error
            : typeof parsed.message === 'string' && parsed.message
              ? parsed.message
              : undefined;
      return new ApiError(
        {
          type: typeof parsed.type === 'string' && parsed.type ? parsed.type : fallback.type,
          title: typeof parsed.title === 'string' && parsed.title ? parsed.title : fallback.title,
          status: typeof parsed.status === 'number' ? parsed.status : fallback.status,
          detail,
        },
        parsed,
      );
    } catch {
      return new ApiError(fallback);
    }
  }

  try {
    const text = (await res.text()).trim();
    return new ApiError({
      ...fallback,
      detail: text || undefined,
    });
  } catch {
    return new ApiError(fallback);
  }
}

async function fetchCsrfToken(forceRefresh = false): Promise<string> {
  if (!forceRefresh && cachedCsrfToken) {
    return cachedCsrfToken;
  }
  if (!forceRefresh && csrfInflight) {
    return csrfInflight;
  }

  const pending = (async () => {
    const res = await fetch('/api/v1/auth/csrf', {
      method: 'GET',
      credentials: 'include',
      cache: 'no-store',
      headers: {
        Accept: 'application/json',
      },
    });
    if (!res.ok) {
      throw await parseErrorResponse(res);
    }
    const data = (await res.json()) as CSRFResponse;
    const token = data.csrf_token?.trim() ?? '';
    setCsrfToken(token);
    return token;
  })();

  csrfInflight = pending;
  try {
    return await pending;
  } finally {
    if (csrfInflight === pending) {
      csrfInflight = null;
    }
  }
}

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  skipCsrf?: boolean;
  noStore?: boolean;
}

function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v).trim() !== '') {
      sp.set(k, String(v));
    }
  }
  const encoded = sp.toString();
  return encoded ? `?${encoded}` : '';
}

function isStaleCsrfError(err: ApiError): boolean {
  return err.status === 403 && err.detail.toLowerCase().includes('csrf');
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? 'GET';
  const needsCsrf = MUTATING_METHODS.has(method) && !options.skipCsrf;
  const enforceNoStore = options.noStore || isNoStorePath(path);

  const execute = async (csrfToken: string | null): Promise<Response> => {
    const headers = new Headers(options.headers);
    headers.set('Accept', 'application/json');
    if (options.body !== undefined) {
      headers.set('Content-Type', 'application/json');
    }
    if (needsCsrf && csrfToken) {
      headers.set('X-CSRF-Token', csrfToken);
    }

    const init: RequestInit = {
      method,
      credentials: 'include',
      headers,
      signal: options.signal,
      ...(enforceNoStore ? { cache: 'no-store' as RequestCache } : {}),
      ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
    };

    return fetch(path, init);
  };

  let token = needsCsrf ? await fetchCsrfToken(false) : null;
  let res = await execute(token);

  if (!res.ok) {
    const apiErr = await parseErrorResponse(res);
    if (needsCsrf && isStaleCsrfError(apiErr)) {
      token = await fetchCsrfToken(true);
      res = await execute(token);
      if (!res.ok) {
        throw await parseErrorResponse(res);
      }
    } else {
      throw apiErr;
    }
  }

  if (res.status === 204 || res.status === 205) {
    return undefined as T;
  }

  const text = await res.text();
  if (!text) {
    return undefined as T;
  }
  return JSON.parse(text) as T;
}

/**
 * Standard RequestInit-compatible CSRF-aware fetch helper for host & scoped addon API calls.
 * Automatically attaches `credentials: 'include'`, `X-CSRF-Token` on mutations (with single
 * stale-token retry), and `cache: 'no-store'` when requested or required by the path policy.
 */
export async function apiFetch<T = unknown>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  const method = (init.method ?? 'GET').toUpperCase();
  const needsCsrf = MUTATING_METHODS.has(method);
  const cacheMode: RequestCache | undefined =
    init.cache ?? (isNoStorePath(path) ? 'no-store' : undefined);

  const hasBody = init.body !== undefined && init.body !== null;
  const rawBody = init.body;
  const isPlainJsonObject =
    hasBody &&
    typeof rawBody === 'object' &&
    !(rawBody instanceof FormData) &&
    !(rawBody instanceof Blob) &&
    !(rawBody instanceof ArrayBuffer) &&
    !(rawBody instanceof URLSearchParams) &&
    !(rawBody instanceof ReadableStream) &&
    !ArrayBuffer.isView(rawBody);

  const serializedBody: BodyInit | undefined = !hasBody
    ? undefined
    : isPlainJsonObject
      ? JSON.stringify(rawBody)
      : (rawBody as BodyInit);

  const execute = async (csrfToken: string | null): Promise<Response> => {
    const headers = new Headers(init.headers);
    if (!headers.has('Accept')) {
      headers.set('Accept', 'application/json');
    }
    if (
      hasBody &&
      !headers.has('Content-Type') &&
      (typeof serializedBody === 'string' || isPlainJsonObject)
    ) {
      headers.set('Content-Type', 'application/json');
    }
    if (needsCsrf && csrfToken) {
      headers.set('X-CSRF-Token', csrfToken);
    }

    const requestInit: RequestInit = {
      ...init,
      method,
      credentials: 'include',
      headers,
      ...(cacheMode ? { cache: cacheMode } : {}),
      ...(serializedBody !== undefined ? { body: serializedBody } : {}),
    };

    return fetch(path, requestInit);
  };

  let token = needsCsrf ? await fetchCsrfToken(false) : null;
  let res = await execute(token);

  if (!res.ok) {
    const apiErr = await parseErrorResponse(res);
    if (needsCsrf && isStaleCsrfError(apiErr)) {
      token = await fetchCsrfToken(true);
      res = await execute(token);
      if (!res.ok) {
        throw await parseErrorResponse(res);
      }
    } else {
      throw apiErr;
    }
  }

  if (res.status === 204 || res.status === 205) {
    return undefined as T;
  }

  const text = await res.text();
  if (!text) {
    return undefined as T;
  }
  const contentType = res.headers.get('Content-Type') ?? '';
  if (contentType && !contentType.includes('json')) {
    return text as unknown as T;
  }
  return JSON.parse(text) as T;
}

function enc(segment: string): string {
  return encodeURIComponent(segment);
}

type RawMetricsSummary = Partial<MetricsSummary> & {
  error_rate_4xx?: number;
  error_rate_5xx?: number;
  total_samples?: number;
};

function normalizeMetricsSummary(raw: RawMetricsSummary): MetricsSummary {
  const requestCount =
    typeof raw.request_count === 'number'
      ? raw.request_count
      : typeof raw.total_samples === 'number'
        ? raw.total_samples
        : 0;
  const error4xx =
    typeof raw.error_4xx_rate === 'number'
      ? raw.error_4xx_rate
      : typeof raw.error_rate_4xx === 'number'
        ? raw.error_rate_4xx
        : 0;
  const error5xx =
    typeof raw.error_5xx_rate === 'number'
      ? raw.error_5xx_rate
      : typeof raw.error_rate_5xx === 'number'
        ? raw.error_rate_5xx
        : 0;

  return {
    app_id: raw.app_id ?? '',
    window: raw.window ?? '1h',
    cpu_percent: raw.cpu_percent ?? 0,
    memory_current_bytes: raw.memory_current_bytes ?? 0,
    memory_max_bytes: raw.memory_max_bytes ?? 0,
    memory_percent: raw.memory_percent,
    oom_kill_count: raw.oom_kill_count ?? 0,
    disk_usage_bytes: raw.disk_usage_bytes ?? 0,
    latency_p50_ms: raw.latency_p50_ms ?? 0,
    latency_p95_ms: raw.latency_p95_ms ?? 0,
    latency_p99_ms: raw.latency_p99_ms ?? 0,
    request_count: requestCount,
    error_4xx_rate: error4xx,
    error_5xx_rate: error5xx,
    total_samples: typeof raw.total_samples === 'number' ? raw.total_samples : requestCount,
    error_rate_4xx: typeof raw.error_rate_4xx === 'number' ? raw.error_rate_4xx : error4xx,
    error_rate_5xx: typeof raw.error_rate_5xx === 'number' ? raw.error_rate_5xx : error5xx,
    healthy_samples: raw.healthy_samples,
    status_4xx_count: raw.status_4xx_count,
    status_5xx_count: raw.status_5xx_count,
    generated_at: raw.generated_at,
  };
}

type RawLiveMetrics = LiveMetrics & {
  collected_at?: string;
};

function normalizeLiveMetrics(raw: RawLiveMetrics): LiveMetrics {
  let collectedAtUnixMs = raw.collected_at_unix_ms;
  if (typeof collectedAtUnixMs !== 'number' && typeof raw.collected_at === 'string') {
    const parsed = Date.parse(raw.collected_at);
    collectedAtUnixMs = Number.isNaN(parsed) ? 0 : parsed;
  }
  return {
    ...raw,
    collected_at_unix_ms: typeof collectedAtUnixMs === 'number' ? collectedAtUnixMs : 0,
  };
}

type RawWizardFrameworkPreset = Partial<WizardFrameworkPreset> & {
  id: string;
  name?: string;
  display_name?: string;
  supports_workers?: boolean;
};

type RawWizardProbe = Partial<ReadinessProbe> & {
  type?: 'http' | 'tcp' | 'command';
  timeout_sec?: number;
};

type RawWizardRuntimeSchema = Partial<Omit<WizardRuntimeSchema, 'frameworks' | 'default_probe'>> & {
  provider_id: ProviderID;
  display_name: string;
  description: string;
  requires_listen_port?: boolean;
  supports_worker_only?: boolean;
  process_managers?: string[];
  migration_policies?: string[];
  frameworks?: RawWizardFrameworkPreset[];
  default_probe?: RawWizardProbe;
};

type RawWizardSchemasResponse = {
  schemas?: RawWizardRuntimeSchema[];
  runtimes?: RawWizardRuntimeSchema[];
  version?: string;
  generated_at?: string;
};

function normalizeWizardRuntimeSchema(raw: RawWizardRuntimeSchema): WizardRuntimeSchema {
  const frameworks: WizardFrameworkPreset[] = (raw.frameworks ?? []).map((fw) => ({
    ...fw,
    id: fw.id,
    name: fw.name ?? fw.display_name ?? fw.id,
  }));

  const rawProbe = raw.default_probe;
  const defaultProbe: ReadinessProbe | undefined = rawProbe
    ? {
        ...rawProbe,
        probe_type: rawProbe.probe_type ?? rawProbe.type,
        timeout_ms:
          rawProbe.timeout_ms ??
          (typeof rawProbe.timeout_sec === 'number' ? rawProbe.timeout_sec * 1000 : undefined),
      }
    : undefined;

  const isZeroFootprint = raw.provider_id === 'static' || raw.provider_id === 'proxy';

  return {
    provider_id: raw.provider_id,
    display_name: raw.display_name,
    description: raw.description,
    frameworks,
    package_managers: raw.package_managers,
    default_migration_policy: (raw.default_migration_policy ?? 'MANUAL_ONLY') as MigrationPolicy,
    supports_migrations:
      raw.supports_migrations ??
      ((raw.migration_policies?.length ?? 0) > 0 ||
        frameworks.some((f) => Boolean(f.supports_migrations))),
    supports_workers:
      raw.supports_workers ??
      (raw.supports_worker_only ?? frameworks.some((f) => Boolean(f.supports_workers))),
    supports_port:
      raw.supports_port ??
      (raw.requires_listen_port ?? (!isZeroFootprint && raw.provider_id !== 'php')),
    supports_build: raw.supports_build ?? raw.provider_id !== 'proxy',
    supports_pm2:
      raw.supports_pm2 ??
      (raw.process_managers
        ? raw.process_managers.includes('pm2')
        : raw.provider_id === 'nodejs'),
    supports_static_paths: raw.supports_static_paths,
    default_probe: defaultProbe,
    visible_fields: raw.visible_fields,
  };
}

function normalizeWizardSchemasResponse(raw: RawWizardSchemasResponse): WizardSchemasResponse {
  const sourceList =
    Array.isArray(raw.schemas) && raw.schemas.length > 0
      ? raw.schemas
      : Array.isArray(raw.runtimes)
        ? raw.runtimes
        : [];
  const normalized = sourceList.map(normalizeWizardRuntimeSchema);
  return {
    schemas: normalized,
    runtimes: normalized,
    version: raw.version,
    generated_at: raw.generated_at,
  };
}

/**
 * Strongly typed API client matching every Control Plane route.
 */
export const api = {
  auth: {
    async login(req: LoginRequest): Promise<LoginResponse> {
      const data = await apiRequest<LoginResponse>('/api/v1/auth/login', {
        method: 'POST',
        body: req,
        skipCsrf: true,
        noStore: true,
      });
      if (data.csrf_token) {
        setCsrfToken(data.csrf_token);
      }
      return data;
    },

    async logout(): Promise<void> {
      try {
        await apiRequest<void>('/api/v1/auth/logout', {
          method: 'POST',
          noStore: true,
        });
      } finally {
        clearCsrfToken();
      }
    },

    async getSession(): Promise<SessionResponse> {
      const data = await apiRequest<SessionResponse>('/api/v1/auth/session', {
        method: 'GET',
        noStore: true,
      });
      if (data.csrf_token) {
        setCsrfToken(data.csrf_token);
      }
      return data;
    },

    getCsrf(): Promise<CSRFResponse> {
      return apiRequest<CSRFResponse>('/api/v1/auth/csrf', {
        method: 'GET',
        noStore: true,
      });
    },

    async listTokens(): Promise<APIToken[]> {
      const res = await apiRequest<ItemsResponse<APIToken>>('/api/v1/auth/tokens', {
        method: 'GET',
        noStore: true,
      });
      return res.items ?? [];
    },

    createToken(req: CreateAPITokenRequest): Promise<CreateAPITokenResponse> {
      return apiRequest<CreateAPITokenResponse>('/api/v1/auth/tokens', {
        method: 'POST',
        body: req,
        noStore: true,
      });
    },

    revokeToken(tokenId: string): Promise<void> {
      return apiRequest<void>(`/api/v1/auth/tokens/${enc(tokenId)}`, {
        method: 'DELETE',
        noStore: true,
      });
    },

    async listAuditLogs(filter: AuditLogFilter = {}): Promise<AuditLog[]> {
      const q = buildQuery({
        actor_user_id: filter.actor_user_id,
        action: filter.action,
        resource_type: filter.resource_type,
        limit: filter.limit,
        offset: filter.offset,
      });
      const res = await apiRequest<ItemsResponse<AuditLog>>(`/api/v1/audit${q}`, {
        method: 'GET',
        noStore: true,
      });
      return res.items ?? [];
    },
  },

  audit: {
    async list(filter: AuditLogFilter = {}): Promise<AuditLog[]> {
      const q = buildQuery({
        actor_user_id: filter.actor_user_id,
        action: filter.action,
        resource_type: filter.resource_type,
        limit: filter.limit,
        offset: filter.offset,
      });
      const res = await apiRequest<ItemsResponse<AuditLog>>(`/api/v1/audit${q}`, {
        method: 'GET',
        noStore: true,
      });
      return res.items ?? [];
    },
  },

  tokens: {
    async list(): Promise<APIToken[]> {
      const res = await apiRequest<ItemsResponse<APIToken>>('/api/v1/auth/tokens', {
        method: 'GET',
        noStore: true,
      });
      return res.items ?? [];
    },

    create(req: CreateAPITokenRequest): Promise<CreateAPITokenResponse> {
      return apiRequest<CreateAPITokenResponse>('/api/v1/auth/tokens', {
        method: 'POST',
        body: req,
        noStore: true,
      });
    },

    revoke(tokenId: string): Promise<void> {
      return apiRequest<void>(`/api/v1/auth/tokens/${enc(tokenId)}`, {
        method: 'DELETE',
        noStore: true,
      });
    },
  },

  tenancy: {
    async listZones(): Promise<Zone[]> {
      const res = await apiRequest<ItemsResponse<Zone>>('/api/v1/zones');
      return res.items ?? [];
    },

    getZone(zoneId: string): Promise<Zone> {
      return apiRequest<Zone>(`/api/v1/zones/${enc(zoneId)}`);
    },

    createZone(req: CreateZoneRequest): Promise<Zone> {
      return apiRequest<Zone>('/api/v1/zones', {
        method: 'POST',
        body: req,
      });
    },

    updateZone(zoneId: string, req: UpdateZoneRequest): Promise<Zone> {
      return apiRequest<Zone>(`/api/v1/zones/${enc(zoneId)}`, {
        method: 'PUT',
        body: req,
      });
    },

    deleteZone(zoneId: string): Promise<void> {
      return apiRequest<void>(`/api/v1/zones/${enc(zoneId)}`, {
        method: 'DELETE',
      });
    },

    async listSubzones(zoneId: string): Promise<Subzone[]> {
      const res = await apiRequest<ItemsResponse<Subzone>>(`/api/v1/zones/${enc(zoneId)}/subzones`);
      return res.items ?? [];
    },

    getSubzone(zoneId: string, subzoneId: string): Promise<Subzone> {
      return apiRequest<Subzone>(
        `/api/v1/zones/${enc(zoneId)}/subzones/${enc(subzoneId)}`,
      );
    },

    createSubzone(zoneId: string, req: CreateSubzoneRequest): Promise<Subzone> {
      return apiRequest<Subzone>(`/api/v1/zones/${enc(zoneId)}/subzones`, {
        method: 'POST',
        body: req,
      });
    },

    updateSubzone(
      zoneId: string,
      subzoneId: string,
      req: UpdateSubzoneRequest,
    ): Promise<Subzone> {
      return apiRequest<Subzone>(
        `/api/v1/zones/${enc(zoneId)}/subzones/${enc(subzoneId)}`,
        {
          method: 'PUT',
          body: req,
        },
      );
    },

    deleteSubzone(zoneId: string, subzoneId: string): Promise<void> {
      return apiRequest<void>(
        `/api/v1/zones/${enc(zoneId)}/subzones/${enc(subzoneId)}`,
        {
          method: 'DELETE',
        },
      );
    },

    async listRoleBindings(filter: RoleBindingFilter = {}): Promise<RoleBinding[]> {
      const q = buildQuery({
        user_id: filter.user_id,
        zone_id: filter.zone_id,
        subzone_id: filter.subzone_id,
      });
      const res = await apiRequest<ItemsResponse<RoleBinding>>(`/api/v1/role-bindings${q}`);
      return res.items ?? [];
    },

    createRoleBinding(req: CreateRoleBindingRequest): Promise<RoleBinding> {
      return apiRequest<RoleBinding>('/api/v1/role-bindings', {
        method: 'POST',
        body: req,
      });
    },

    deleteRoleBinding(bindingId: string): Promise<void> {
      return apiRequest<void>(`/api/v1/role-bindings/${enc(bindingId)}`, {
        method: 'DELETE',
      });
    },
  },

  nodes: {
    async list(): Promise<NodeInfo[]> {
      const res = await apiRequest<NodesListResponse>('/api/v1/nodes');
      return res.nodes ?? [];
    },

    async listNodes(): Promise<NodeInfo[]> {
      const res = await apiRequest<NodesListResponse>('/api/v1/nodes');
      return res.nodes ?? [];
    },

    getNode(nodeId: string): Promise<NodeInfo> {
      return apiRequest<NodeInfo>(`/api/v1/nodes/${enc(nodeId)}`);
    },

    enrollNode(req: EnrollNodeRequest): Promise<EnrollmentBundle> {
      return apiRequest<EnrollmentBundle>('/api/v1/nodes', {
        method: 'POST',
        body: req,
        noStore: true,
      });
    },

    deleteNode(nodeId: string): Promise<void> {
      return apiRequest<void>(`/api/v1/nodes/${enc(nodeId)}`, {
        method: 'DELETE',
      });
    },

    async listDriftReports(nodeId: string): Promise<DriftReport[]> {
      const res = await apiRequest<DriftReportsResponse>(
        `/api/v1/nodes/${enc(nodeId)}/drift`,
        { noStore: true },
      );
      return res.reports ?? [];
    },
  },

  runtimes: {
    getMatrix(): Promise<CompatibilityMatrixSnapshot> {
      return apiRequest<CompatibilityMatrixSnapshot>('/api/v1/runtimes/matrix');
    },

    async listAvailable(providerId?: ProviderID): Promise<AvailableVersion[]> {
      const q = buildQuery({ provider_id: providerId });
      const res = await apiRequest<{ versions?: AvailableVersion[] }>(`/api/v1/runtimes/available${q}`);
      return res.versions ?? [];
    },

    listInstalled(nodeId: string): Promise<InstalledVersionsSnapshot> {
      return apiRequest<InstalledVersionsSnapshot>(`/api/v1/nodes/${enc(nodeId)}/runtimes`);
    },

    installOrUpgrade(
      nodeId: string,
      req: InstallOrUpgradeRuntimeRequest,
    ): Promise<InstallRuntimeResult | UpgradeRuntimeResult> {
      return apiRequest<InstallRuntimeResult | UpgradeRuntimeResult>(
        `/api/v1/nodes/${enc(nodeId)}/runtimes`,
        {
          method: 'POST',
          body: req,
        },
      );
    },

    uninstall(nodeId: string, req: UninstallRuntimeRequest): Promise<void> {
      const q = buildQuery({
        provider_id: req.provider_id,
        version: req.version,
        force: req.force,
        purge_cache: req.purge_cache,
      });
      return apiRequest<void>(`/api/v1/nodes/${enc(nodeId)}/runtimes${q}`, {
        method: 'DELETE',
      });
    },
  },

  apps: {
    async listApps(): Promise<AppSpec[]> {
      const res = await apiRequest<AppSpec[] | ItemsResponse<AppSpec>>('/api/v1/apps');
      return Array.isArray(res) ? res : (res?.items ?? []);
    },

    getApp(appId: string): Promise<AppSpec> {
      return apiRequest<AppSpec>(`/api/v1/apps/${enc(appId)}`);
    },

    createApp(req: CreateAppRequest): Promise<AppSpec> {
      return apiRequest<AppSpec>('/api/v1/apps', {
        method: 'POST',
        body: req,
      });
    },

    updateApp(appId: string, req: UpdateAppRequest): Promise<AppSpec> {
      return apiRequest<AppSpec>(`/api/v1/apps/${enc(appId)}`, {
        method: 'PATCH',
        body: req,
      });
    },

    deleteApp(appId: string): Promise<void> {
      return apiRequest<void>(`/api/v1/apps/${enc(appId)}`, {
        method: 'DELETE',
      });
    },

    runPreflight(req: PreflightRequest): Promise<PreflightReport> {
      return apiRequest<PreflightReport>('/api/v1/apps/preflight', {
        method: 'POST',
        body: req,
      });
    },

    cloneToStaging(appId: string, req: CloneToStagingRequest): Promise<AppSpec> {
      return apiRequest<AppSpec>(`/api/v1/apps/${enc(appId)}/staging/clone`, {
        method: 'POST',
        body: req,
        noStore: true,
      });
    },

    async listSecretsMasked(appId: string): Promise<SecretMetadata[]> {
      const res = await apiRequest<SecretMetadata[] | ItemsResponse<SecretMetadata>>(
        `/api/v1/apps/${enc(appId)}/secrets/masked`,
        { noStore: true },
      );
      return Array.isArray(res) ? res : (res?.items ?? []);
    },

    getDecryptedSecrets(appId: string): Promise<DecryptedSecrets> {
      return apiRequest<DecryptedSecrets>(`/api/v1/apps/${enc(appId)}/secrets`, {
        method: 'GET',
        noStore: true,
      });
    },

    setSecrets(appId: string, kv: Record<string, string>): Promise<void> {
      return apiRequest<void>(`/api/v1/apps/${enc(appId)}/secrets`, {
        method: 'PUT',
        body: kv,
        noStore: true,
      });
    },

    async listDBEngines(): Promise<DBEngine[]> {
      const res = await apiRequest<DBEngine[] | ItemsResponse<DBEngine>>('/api/v1/db-engines');
      return Array.isArray(res) ? res : (res?.items ?? []);
    },

    registerDBEngine(req: RegisterDBEngineRequest): Promise<DBEngine> {
      return apiRequest<DBEngine>('/api/v1/db-engines', {
        method: 'POST',
        body: req,
      });
    },

    async listDBAttachments(appId: string): Promise<DBAttachment[]> {
      const res = await apiRequest<DBAttachment[] | ItemsResponse<DBAttachment>>(
        `/api/v1/apps/${enc(appId)}/db-attachments`,
      );
      return Array.isArray(res) ? res : (res?.items ?? []);
    },

    attachDB(appId: string, req: AttachDBRequest): Promise<DBAttachment> {
      return apiRequest<DBAttachment>(`/api/v1/apps/${enc(appId)}/db-attachments`, {
        method: 'POST',
        body: req,
      });
    },
  },

  workflows: {
    submitDeploy(appId: string, req: DeployRequest): Promise<Workflow> {
      return apiRequest<Workflow>(`/api/v1/apps/${enc(appId)}/deploy`, {
        method: 'POST',
        body: req,
        noStore: true,
      });
    },

    submitRollback(appId: string, req: RollbackRequest): Promise<Workflow> {
      return apiRequest<Workflow>(`/api/v1/apps/${enc(appId)}/rollback`, {
        method: 'POST',
        body: req,
        noStore: true,
      });
    },

    submitStagingPromote(appId: string, req: StagingPromoteRequest): Promise<Workflow> {
      return apiRequest<Workflow>(`/api/v1/apps/${enc(appId)}/staging/promote`, {
        method: 'POST',
        body: req,
        noStore: true,
      });
    },

    getWorkflow(workflowId: string): Promise<Workflow> {
      return apiRequest<Workflow>(`/api/v1/workflows/${enc(workflowId)}`, {
        noStore: true,
      });
    },

    async listAppWorkflows(appId: string): Promise<Workflow[]> {
      const res = await apiRequest<Workflow[] | ItemsResponse<Workflow>>(
        `/api/v1/apps/${enc(appId)}/workflows`,
        { noStore: true },
      );
      return Array.isArray(res) ? res : (res?.items ?? []);
    },
  },

  observability: {
    getProcessStatus(appId: string): Promise<ProcessStatusResponse> {
      return apiRequest<ProcessStatusResponse>(`/api/v1/apps/${enc(appId)}/process/status`, {
        noStore: true,
      });
    },

    triggerProcessAction(appId: string, action: ProcessAction): Promise<ProcessStatusResponse> {
      return apiRequest<ProcessStatusResponse>(
        `/api/v1/apps/${enc(appId)}/process/${enc(action)}`,
        {
          method: 'POST',
          noStore: true,
        },
      );
    },

    async getLiveMetrics(appId: string): Promise<LiveMetrics> {
      const res = await apiRequest<RawLiveMetrics>(`/api/v1/apps/${enc(appId)}/metrics/live`, {
        noStore: true,
      });
      return normalizeLiveMetrics(res);
    },

    async getMetricsSummary(
      appId: string,
      window: MetricsWindow = '1h',
    ): Promise<MetricsSummary> {
      const q = buildQuery({ window });
      const res = await apiRequest<RawMetricsSummary>(
        `/api/v1/apps/${enc(appId)}/metrics/summary${q}`,
      );
      return normalizeMetricsSummary(res);
    },

    async listActiveAlerts(): Promise<ActiveAlert[]> {
      const res = await apiRequest<ActiveAlert[] | ItemsResponse<ActiveAlert>>(
        '/api/v1/alerts/active',
        { noStore: true },
      );
      return Array.isArray(res) ? res : (res?.items ?? []);
    },

    async listAlertRules(): Promise<AlertRuleRecord[]> {
      const res = await apiRequest<AlertRuleRecord[] | ItemsResponse<AlertRuleRecord>>(
        '/api/v1/alert-rules',
      );
      return Array.isArray(res) ? res : (res?.items ?? []);
    },

    createAlertRule(req: CreateAlertRuleRequest): Promise<AlertRuleRecord> {
      return apiRequest<AlertRuleRecord>('/api/v1/alert-rules', {
        method: 'POST',
        body: req,
      });
    },

    deleteAlertRule(ruleId: string): Promise<void> {
      return apiRequest<void>(`/api/v1/alert-rules/${enc(ruleId)}`, {
        method: 'DELETE',
      });
    },

    async getWizardSchemas(): Promise<WizardSchemasResponse> {
      const res = await apiRequest<RawWizardSchemasResponse>('/api/v1/wizard/schemas');
      return normalizeWizardSchemasResponse(res);
    },

    buildLogStreamUrl(
      appId: string,
      opts: { source: LogSource; tail?: number; follow?: boolean },
    ): string {
      const q = buildQuery({
        source: opts.source,
        tail: opts.tail ?? 100,
        follow: opts.follow ?? true,
      });
      return `/api/v1/apps/${enc(appId)}/logs/stream${q}`;
    },

    buildDeploymentStreamUrl(workflowId: string): string {
      return `/api/v1/deployments/${enc(workflowId)}/stream`;
    },
  },
};
