import { ApiError, apiRequest } from '../../lib/api';
import type { ProblemDetail } from '../../lib/types';

// ============================================================================
// Domain Types — 1-for-1 parity with internal/modules/access/types.go & http/
// ============================================================================

export type AccessProtocol = 'sftp' | 'ssh' | 'ftps' | 'sftp_ftps';

export type AccountStatus = 'active' | 'disabled' | 'expired' | 'revoked' | 'suspended';

export interface AccessAccount {
  id: string;
  app_id: string;
  username: string;
  protocol: AccessProtocol;
  home_subpath: string;
  read_only: boolean;
  has_password: boolean;
  ip_allowlist: string[];
  quota_mb: number;
  status: AccountStatus;
  expires_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface CreateAccountRequest {
  username: string;
  protocol: AccessProtocol;
  home_subpath?: string;
  read_only?: boolean;
  password?: string;
  ip_allowlist?: string[];
  quota_mb?: number;
  expires_at?: string | null;
}

export interface UpdateAccountRequest {
  protocol?: AccessProtocol;
  home_subpath?: string;
  read_only?: boolean;
  ip_allowlist?: string[];
  quota_mb?: number;
  status?: AccountStatus;
  expires_at?: string | null;
  clear_expiry?: boolean;
}

export interface RotatePasswordRequest {
  password?: string;
}

export interface RotatePasswordResponse {
  account_id: string;
  username: string;
  password: string;
  rotated_at: string;
}

export interface SSHKey {
  id: string;
  account_id: string;
  app_id: string;
  label: string;
  public_key: string;
  fingerprint_sha256: string;
  key_type: string;
  created_at: string;
}

export interface AddSSHKeyRequest {
  account_id: string;
  label: string;
  public_key: string;
}

export interface ActiveSession {
  session_id: string;
  username: string;
  protocol: AccessProtocol | '';
  remote_ip: string;
  pid: number;
  connected_since: string;
  current_activity?: string;
}

export interface KickSessionRequest {
  session_id?: string;
  username?: string;
  protocol?: AccessProtocol;
}

export interface KickSessionResult {
  pid: number;
  terminated: boolean;
  message?: string;
}

export interface FileZillaDownloadOptions {
  triggerDownload?: boolean;
  fallbackFilename?: string;
  signal?: AbortSignal;
}

export interface FileZillaDownloadResult {
  filename: string;
  xml: string;
  blob: Blob;
}

export interface TerminalWSOptions {
  username?: string;
  working_dir?: string;
  cols?: number;
  rows?: number;
}

export type TerminalClientFrame =
  | { type: 'input'; data: string }
  | { type: 'resize'; cols: number; rows: number }
  | { type: 'ping' }
  | { type: 'close' };

export type TerminalServerFrame =
  | { type: 'output'; data?: string }
  | { type: 'exit'; code?: number }
  | { type: 'error'; error?: string }
  | { type: 'pong' };

// ============================================================================
// TanStack Query Keys (aligned with backend cache namespaces)
// ============================================================================

export const accessQueryKeys = {
  accounts: (appId: string) => ['access', 'accounts', appId] as const,
  sshKeys: (appId: string, accountId?: string) =>
    accountId
      ? (['access', 'ssh-keys', appId, accountId] as const)
      : (['access', 'ssh-keys', appId] as const),
  sessions: (appId: string, username?: string) =>
    username
      ? (['access', 'sessions', appId, username] as const)
      : (['access', 'sessions', appId] as const),
} as const;

// ============================================================================
// Validation & Credential Utilities
// ============================================================================

export const VALID_PROTOCOLS: ReadonlyArray<AccessProtocol> = [
  'sftp',
  'ssh',
  'ftps',
  'sftp_ftps',
];

export const RESERVED_USERNAMES = new Set<string>([
  'root',
  'admin',
  'www-data',
  'hosting-panel',
  'postgres',
  'sshd',
  'nobody',
  'daemon',
  'sudo',
  'wheel',
]);

export const USERNAME_PATTERN = /^[a-z][a-z0-9_-]{2,31}$/;

export function isValidProtocol(value: string | undefined | null): value is AccessProtocol {
  return value === 'sftp' || value === 'ssh' || value === 'ftps' || value === 'sftp_ftps';
}

const UPPER_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER_CHARS = 'abcdefghijkmnopqrstuvwxyz';
const DIGIT_CHARS = '23456789';
const SYMBOL_CHARS = '!@#$%^*_-+=';
const ALL_PASSWORD_CHARS = UPPER_CHARS + LOWER_CHARS + DIGIT_CHARS + SYMBOL_CHARS;

function randomIndex(max: number): number {
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const arr = new Uint32Array(1);
    const limit = Math.floor(0x100000000 / max) * max;
    let val = 0;
    do {
      crypto.getRandomValues(arr);
      val = arr[0];
    } while (val >= limit);
    return val % max;
  }
  return Math.floor(Math.random() * max);
}

/**
 * Generates a cryptographically strong password compatible with bcrypt (max 72 bytes)
 * containing uppercase, lowercase, digits, and symbols.
 */
export function generateStrongPassword(length = 24): string {
  const safeLen = Math.min(Math.max(length, 12), 64);
  const chars: string[] = [
    UPPER_CHARS[randomIndex(UPPER_CHARS.length)],
    LOWER_CHARS[randomIndex(LOWER_CHARS.length)],
    DIGIT_CHARS[randomIndex(DIGIT_CHARS.length)],
    SYMBOL_CHARS[randomIndex(SYMBOL_CHARS.length)],
  ];
  for (let i = chars.length; i < safeLen; i += 1) {
    chars.push(ALL_PASSWORD_CHARS[randomIndex(ALL_PASSWORD_CHARS.length)]);
  }
  // Fisher-Yates shuffle
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = randomIndex(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join('');
}

// ============================================================================
// Internal HTTP Helpers
// ============================================================================

function enc(segment: string): string {
  return encodeURIComponent(segment);
}

function buildQuery(params: Record<string, string | number | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v).trim() !== '') {
      sp.set(k, String(v));
    }
  }
  const encoded = sp.toString();
  return encoded ? `?${encoded}` : '';
}

async function parseDownloadError(res: Response): Promise<ApiError> {
  const fallback: ProblemDetail = {
    type: 'about:blank',
    title: res.statusText || 'Request Failed',
    status: res.status,
  };
  const contentType = res.headers.get('Content-Type') ?? '';
  if (contentType.includes('json')) {
    try {
      const parsed = (await res.json()) as Partial<ProblemDetail>;
      return new ApiError({
        type: typeof parsed.type === 'string' && parsed.type ? parsed.type : fallback.type,
        title: typeof parsed.title === 'string' && parsed.title ? parsed.title : fallback.title,
        status: typeof parsed.status === 'number' ? parsed.status : fallback.status,
        detail: typeof parsed.detail === 'string' ? parsed.detail : undefined,
      });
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

function parseContentDispositionFilename(headerValue: string | null): string | null {
  if (!headerValue) return null;

  const utf8Match = /filename\*\s*=\s*UTF-8''([^;\r\n]+)/i.exec(headerValue);
  if (utf8Match?.[1]) {
    try {
      const decoded = decodeURIComponent(utf8Match[1].trim()).replace(/[/\\]/g, '_');
      if (decoded) return decoded;
    } catch {
      // Fall through to standard filename parameter.
    }
  }

  const quotedMatch = /filename\s*=\s*"([^"]+)"/i.exec(headerValue);
  if (quotedMatch?.[1]) {
    const cleaned = quotedMatch[1].trim().replace(/[/\\]/g, '_');
    if (cleaned) return cleaned;
  }

  const bareMatch = /filename\s*=\s*([^;\r\n]+)/i.exec(headerValue);
  if (bareMatch?.[1]) {
    const cleaned = bareMatch[1].trim().replace(/^['"]|['"]$/g, '').replace(/[/\\]/g, '_');
    if (cleaned) return cleaned;
  }

  return null;
}

function triggerBrowserBlobDownload(blob: Blob, filename: string): void {
  if (typeof document === 'undefined' || typeof URL === 'undefined') {
    return;
  }
  if (typeof URL.createObjectURL !== 'function') {
    return;
  }
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = objectUrl;
  anchor.download = filename;
  anchor.rel = 'noopener';
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  if (typeof URL.revokeObjectURL === 'function') {
    setTimeout(() => URL.revokeObjectURL(objectUrl), 0);
  }
}

// ============================================================================
// Typed API Client — matching internal/modules/access/http/handlers.go 1-for-1
// ============================================================================

/**
 * GET /api/v1/apps/{id}/access/accounts
 * Two-tier cached immutable account metadata (zero password hashes).
 */
export async function listAccounts(appId: string, signal?: AbortSignal): Promise<AccessAccount[]> {
  const res = await apiRequest<AccessAccount[]>(
    `/api/v1/apps/${enc(appId)}/access/accounts`,
    { method: 'GET', signal },
  );
  return Array.isArray(res) ? res : [];
}

/**
 * POST /api/v1/apps/{id}/access/accounts (STRICT no-store + CSRF)
 */
export function createAccount(
  appId: string,
  req: CreateAccountRequest,
): Promise<AccessAccount> {
  return apiRequest<AccessAccount>(`/api/v1/apps/${enc(appId)}/access/accounts`, {
    method: 'POST',
    body: req,
    noStore: true,
  });
}

/**
 * PATCH /api/v1/apps/{id}/access/accounts/{accountId} (STRICT no-store + CSRF)
 */
export function updateAccount(
  appId: string,
  accountId: string,
  req: UpdateAccountRequest,
): Promise<AccessAccount> {
  return apiRequest<AccessAccount>(
    `/api/v1/apps/${enc(appId)}/access/accounts/${enc(accountId)}`,
    {
      method: 'PATCH',
      body: req,
      noStore: true,
    },
  );
}

/**
 * DELETE /api/v1/apps/{id}/access/accounts/{accountId} (STRICT no-store + CSRF)
 */
export function deleteAccount(appId: string, accountId: string): Promise<void> {
  return apiRequest<void>(
    `/api/v1/apps/${enc(appId)}/access/accounts/${enc(accountId)}`,
    {
      method: 'DELETE',
      noStore: true,
    },
  );
}

/**
 * POST /api/v1/apps/{id}/access/accounts/{accountId}/rotate-password (STRICT no-store + CSRF)
 * Returns the newly rotated plaintext password ONCE.
 */
export function rotatePassword(
  appId: string,
  accountId: string,
  req?: RotatePasswordRequest,
): Promise<RotatePasswordResponse> {
  return apiRequest<RotatePasswordResponse>(
    `/api/v1/apps/${enc(appId)}/access/accounts/${enc(accountId)}/rotate-password`,
    {
      method: 'POST',
      body: req ?? {},
      noStore: true,
    },
  );
}

/**
 * GET /api/v1/apps/{id}/access/accounts/{accountId}/filezilla (STRICT no-store)
 * Downloads a password-less FileZilla 3 Site Manager XML profile (Logontype=2).
 */
export async function downloadFileZillaXML(
  appId: string,
  accountId: string,
  options: FileZillaDownloadOptions = {},
): Promise<FileZillaDownloadResult> {
  const res = await fetch(
    `/api/v1/apps/${enc(appId)}/access/accounts/${enc(accountId)}/filezilla`,
    {
      method: 'GET',
      credentials: 'include',
      cache: 'no-store',
      signal: options.signal,
      headers: {
        Accept: 'application/xml, text/xml;q=0.9, */*;q=0.8',
      },
    },
  );

  if (!res.ok) {
    throw await parseDownloadError(res);
  }

  const xml = await res.text();
  const filename =
    parseContentDispositionFilename(res.headers.get('Content-Disposition')) ??
    options.fallbackFilename ??
    `filezilla-${accountId}.xml`;

  const blob = new Blob([xml], { type: 'application/xml;charset=utf-8' });
  if (options.triggerDownload !== false) {
    triggerBrowserBlobDownload(blob, filename);
  }

  return { filename, xml, blob };
}

/**
 * GET /api/v1/apps/{id}/access/ssh-keys?account_id=... (STRICT no-store)
 */
export async function listSSHKeys(
  appId: string,
  accountId?: string,
  signal?: AbortSignal,
): Promise<SSHKey[]> {
  const q = buildQuery({ account_id: accountId });
  const res = await apiRequest<SSHKey[]>(
    `/api/v1/apps/${enc(appId)}/access/ssh-keys${q}`,
    {
      method: 'GET',
      noStore: true,
      signal,
    },
  );
  return Array.isArray(res) ? res : [];
}

/**
 * POST /api/v1/apps/{id}/access/ssh-keys (STRICT no-store + CSRF)
 */
export function addSSHKey(appId: string, req: AddSSHKeyRequest): Promise<SSHKey> {
  return apiRequest<SSHKey>(`/api/v1/apps/${enc(appId)}/access/ssh-keys`, {
    method: 'POST',
    body: req,
    noStore: true,
  });
}

/**
 * DELETE /api/v1/apps/{id}/access/ssh-keys/{keyId} (STRICT no-store + CSRF)
 */
export function deleteSSHKey(appId: string, keyId: string): Promise<void> {
  return apiRequest<void>(
    `/api/v1/apps/${enc(appId)}/access/ssh-keys/${enc(keyId)}`,
    {
      method: 'DELETE',
      noStore: true,
    },
  );
}

/**
 * GET /api/v1/apps/{id}/access/sessions?username=... (STRICT no-store)
 */
export async function listSessions(
  appId: string,
  username?: string,
  signal?: AbortSignal,
): Promise<ActiveSession[]> {
  const q = buildQuery({ username });
  const res = await apiRequest<ActiveSession[]>(
    `/api/v1/apps/${enc(appId)}/access/sessions${q}`,
    {
      method: 'GET',
      noStore: true,
      signal,
    },
  );
  return Array.isArray(res) ? res : [];
}

/**
 * POST /api/v1/apps/{id}/access/sessions/{pid}/kick (STRICT no-store + CSRF)
 */
export function kickSession(
  appId: string,
  pid: number,
  req?: KickSessionRequest,
): Promise<KickSessionResult> {
  const payload: KickSessionRequest = {};
  if (req?.session_id) payload.session_id = req.session_id;
  if (req?.username) payload.username = req.username;
  if (isValidProtocol(req?.protocol)) payload.protocol = req.protocol;

  return apiRequest<KickSessionResult>(
    `/api/v1/apps/${enc(appId)}/access/sessions/${enc(String(pid))}/kick`,
    {
      method: 'POST',
      body: payload,
      noStore: true,
    },
  );
}

/**
 * Builds the Same-Origin RFC 6455 WebSocket URL for GET /api/v1/apps/{id}/terminal/ws.
 */
export function getTerminalWebSocketURL(
  appId: string,
  options: TerminalWSOptions = {},
): string {
  const isHttps =
    typeof window !== 'undefined' && window.location?.protocol === 'https:';
  const scheme = isHttps ? 'wss:' : 'ws:';
  const host =
    typeof window !== 'undefined' && window.location?.host
      ? window.location.host
      : 'localhost';

  const cols =
    typeof options.cols === 'number' && Number.isFinite(options.cols) && options.cols > 0
      ? Math.min(Math.floor(options.cols), 1000)
      : undefined;
  const rows =
    typeof options.rows === 'number' && Number.isFinite(options.rows) && options.rows > 0
      ? Math.min(Math.floor(options.rows), 1000)
      : undefined;

  const q = buildQuery({
    username: options.username,
    working_dir: options.working_dir,
    cols,
    rows,
  });

  return `${scheme}//${host}/api/v1/apps/${enc(appId)}/terminal/ws${q}`;
}

export const accessApi = {
  listAccounts,
  createAccount,
  updateAccount,
  deleteAccount,
  rotatePassword,
  downloadFileZillaXML,
  listSSHKeys,
  addSSHKey,
  deleteSSHKey,
  listSessions,
  kickSession,
  getTerminalWebSocketURL,
};
