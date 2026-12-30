import {
  api,
  ApiError,
  apiRequest,
  getCsrfToken,
  setCsrfToken,
} from '../../lib/api';
import type { ProblemDetail } from '../../lib/types';

// ============================================================================
// Constants matching internal/modules/files/types.go
// ============================================================================

export const DEFAULT_MAX_READ_BYTES = 16 * 1024 * 1024; // 16 MiB inline editor cap
export const MAX_UPLOAD_BYTES = 64 * 1024 * 1024; // 64 MiB per upload request
export const MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024; // 64 MiB per download request
export const FORBIDDEN_MODE_MASK = 0o7000;
export const MAX_PERM_MODE = 0o777;

// ============================================================================
// Strongly Typed DTOs matching internal/modules/files/types.go 1-for-1
// ============================================================================

export interface FileEntry {
  name: string;
  rel_path: string;
  is_dir: boolean;
  is_symlink: boolean;
  size_bytes: number;
  mode_octal: string;
  mode: number;
  uid: number;
  gid: number;
  mod_time: string;
  mime_type?: string;
  writable: boolean;
  sha256?: string;
  symlink_target?: string;
}

export interface ListDirectoryResponse {
  path: string;
  entries: FileEntry[];
}

export interface FileContentResponse {
  path: string;
  content: string;
  content_base64?: string;
  encoding: string;
  total_size_bytes: number;
  truncated: boolean;
  is_binary: boolean;
  mime_type?: string;
  sha256?: string;
  mod_time: string;
}

export interface WriteFileRequest {
  path: string;
  content: string;
  create_backup?: boolean;
  mode?: string | number;
  expected_sha256?: string;
}

export interface WriteFileResponse {
  path: string;
  size_bytes: number;
  sha256?: string;
  backup_rel_path?: string;
  mod_time: string;
}

export interface CreateEntryRequest {
  path: string;
  is_dir: boolean;
  mode?: string | number;
}

export interface MoveEntryRequest {
  src: string;
  dst: string;
  overwrite?: boolean;
}

export interface CopyEntryRequest {
  src: string;
  dst: string;
}

export interface CopyEntryResponse {
  entry: FileEntry;
  bytes_copied: number;
  files_copied: number;
}

export interface DeleteEntriesRequest {
  paths: string[];
  permanent?: boolean;
}

export interface DeleteEntriesResponse {
  deleted_count: number;
  trashed_ids: string[];
}

export interface ChmodEntriesRequest {
  paths: string[];
  mode: string | number;
  recursive?: boolean;
}

export interface ChmodEntriesResponse {
  updated_count: number;
  mode_octal: string;
}

export type ArchiveFormat = 'zip' | 'tar.gz';

export interface CompressEntriesRequest {
  paths: string[];
  destination: string;
  format: ArchiveFormat;
}

export interface CompressEntriesResponse {
  archive_path: string;
  size_bytes: number;
  sha256?: string;
  entry_count: number;
}

export interface ExtractArchiveRequest {
  archive_path: string;
  destination: string;
}

export interface ExtractArchiveResponse {
  destination: string;
  extracted_count: number;
  total_bytes: number;
}

export interface SearchFilesParams {
  path?: string;
  q: string;
  content?: boolean;
  case_sensitive?: boolean;
  max_results?: number;
}

export interface SearchMatch {
  entry: FileEntry;
  line_number?: number;
  line_snippet?: string;
}

export interface SearchFilesResponse {
  matches: SearchMatch[];
  truncated: boolean;
}

export interface UploadFileOptions {
  path?: string;
  file: File;
  mode?: string;
  signal?: AbortSignal;
}

export interface DownloadFileResponse {
  blob: Blob;
  filename: string;
  contentType: string;
}

// ============================================================================
// Internal helpers
// ============================================================================

function enc(segment: string): string {
  return encodeURIComponent(segment);
}

function baseUrl(appId: string): string {
  return `/api/v1/apps/${enc(appId)}/files`;
}

function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v) !== '') {
      sp.set(k, String(v));
    }
  }
  const encoded = sp.toString();
  return encoded ? `?${encoded}` : '';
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

async function ensureCsrfToken(forceRefresh = false): Promise<string> {
  if (!forceRefresh) {
    const cached = getCsrfToken();
    if (cached) return cached;
  }
  const res = await api.auth.getCsrf();
  const token = res.csrf_token?.trim() ?? '';
  if (token) {
    setCsrfToken(token);
  }
  return token;
}

function isStaleCsrfError(err: ApiError): boolean {
  return err.status === 403 && err.detail.toLowerCase().includes('csrf');
}

function parseContentDispositionFilename(header: string | null, fallbackPath: string): string {
  if (header) {
    const utf8Match = /filename\*=UTF-8''([^;]+)/i.exec(header);
    if (utf8Match?.[1]) {
      try {
        return decodeURIComponent(utf8Match[1].trim());
      } catch {
        // fall through to standard match
      }
    }
    const quotedMatch = /filename="([^"]+)"/i.exec(header);
    if (quotedMatch?.[1]) {
      return quotedMatch[1];
    }
    const bareMatch = /filename=([^;\s]+)/i.exec(header);
    if (bareMatch?.[1]) {
      return bareMatch[1];
    }
  }
  const parts = fallbackPath.split('/').filter(Boolean);
  return parts[parts.length - 1] || 'download';
}

// ============================================================================
// Files API Client (14 routes — Strict no-store boundary on every endpoint)
// ============================================================================

export const filesApi = {
  /**
   * 1. GET /api/v1/apps/{id}/files/list
   */
  listDirectory(
    appId: string,
    path = '',
    hidden = false,
    signal?: AbortSignal,
  ): Promise<ListDirectoryResponse> {
    const q = buildQuery({
      path: path || undefined,
      hidden: hidden ? 'true' : undefined,
    });
    return apiRequest<ListDirectoryResponse>(`${baseUrl(appId)}/list${q}`, {
      method: 'GET',
      signal,
      noStore: true,
    });
  },

  /**
   * 2. GET /api/v1/apps/{id}/files/stat
   */
  statEntry(appId: string, path: string, signal?: AbortSignal): Promise<FileEntry> {
    const q = buildQuery({ path: path || undefined });
    return apiRequest<FileEntry>(`${baseUrl(appId)}/stat${q}`, {
      method: 'GET',
      signal,
      noStore: true,
    });
  },

  /**
   * 3. GET /api/v1/apps/{id}/files/content
   */
  readContent(
    appId: string,
    path: string,
    opts?: { max_bytes?: number; offset?: number; signal?: AbortSignal },
  ): Promise<FileContentResponse> {
    const q = buildQuery({
      path,
      max_bytes: opts?.max_bytes,
      offset: opts?.offset,
    });
    return apiRequest<FileContentResponse>(`${baseUrl(appId)}/content${q}`, {
      method: 'GET',
      signal: opts?.signal,
      noStore: true,
    });
  },

  /**
   * 4. PUT /api/v1/apps/{id}/files/content
   */
  writeContent(appId: string, req: WriteFileRequest): Promise<WriteFileResponse> {
    return apiRequest<WriteFileResponse>(`${baseUrl(appId)}/content`, {
      method: 'PUT',
      body: req,
      noStore: true,
    });
  },

  /**
   * 5. POST /api/v1/apps/{id}/files/create
   */
  createEntry(appId: string, req: CreateEntryRequest): Promise<FileEntry> {
    return apiRequest<FileEntry>(`${baseUrl(appId)}/create`, {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },

  /**
   * 6. POST /api/v1/apps/{id}/files/move
   */
  moveEntry(appId: string, req: MoveEntryRequest): Promise<FileEntry> {
    return apiRequest<FileEntry>(`${baseUrl(appId)}/move`, {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },

  /**
   * 7. POST /api/v1/apps/{id}/files/copy
   */
  copyEntry(appId: string, req: CopyEntryRequest): Promise<CopyEntryResponse> {
    return apiRequest<CopyEntryResponse>(`${baseUrl(appId)}/copy`, {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },

  /**
   * 8. POST /api/v1/apps/{id}/files/delete
   */
  deleteEntries(appId: string, req: DeleteEntriesRequest): Promise<DeleteEntriesResponse> {
    return apiRequest<DeleteEntriesResponse>(`${baseUrl(appId)}/delete`, {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },

  /**
   * 9. POST /api/v1/apps/{id}/files/chmod
   */
  chmodEntries(appId: string, req: ChmodEntriesRequest): Promise<ChmodEntriesResponse> {
    return apiRequest<ChmodEntriesResponse>(`${baseUrl(appId)}/chmod`, {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },

  /**
   * 10. POST /api/v1/apps/{id}/files/compress
   */
  compressEntries(appId: string, req: CompressEntriesRequest): Promise<CompressEntriesResponse> {
    return apiRequest<CompressEntriesResponse>(`${baseUrl(appId)}/compress`, {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },

  /**
   * 11. POST /api/v1/apps/{id}/files/extract
   */
  extractArchive(appId: string, req: ExtractArchiveRequest): Promise<ExtractArchiveResponse> {
    return apiRequest<ExtractArchiveResponse>(`${baseUrl(appId)}/extract`, {
      method: 'POST',
      body: req,
      noStore: true,
    });
  },

  /**
   * 12. GET /api/v1/apps/{id}/files/search
   */
  searchFiles(
    appId: string,
    params: SearchFilesParams,
    signal?: AbortSignal,
  ): Promise<SearchFilesResponse> {
    const q = buildQuery({
      path: params.path || undefined,
      q: params.q,
      content: params.content ? 'true' : undefined,
      case_sensitive: params.case_sensitive ? 'true' : undefined,
      max_results: params.max_results,
    });
    return apiRequest<SearchFilesResponse>(`${baseUrl(appId)}/search${q}`, {
      method: 'GET',
      signal,
      noStore: true,
    });
  },

  /**
   * 13. POST /api/v1/apps/{id}/files/upload (multipart/form-data)
   */
  async uploadFile(appId: string, opts: UploadFileOptions): Promise<WriteFileResponse> {
    const url = `${baseUrl(appId)}/upload`;

    const execute = async (csrfToken: string): Promise<Response> => {
      const formData = new FormData();
      formData.append('file', opts.file, opts.file.name);
      if (opts.path !== undefined) {
        formData.append('path', opts.path);
      }
      if (opts.mode && opts.mode.trim() !== '') {
        formData.append('mode', opts.mode.trim());
      }

      const headers = new Headers();
      headers.set('Accept', 'application/json');
      if (csrfToken) {
        headers.set('X-CSRF-Token', csrfToken);
      }

      return fetch(url, {
        method: 'POST',
        credentials: 'include',
        cache: 'no-store',
        headers,
        body: formData,
        signal: opts.signal,
      });
    };

    let token = await ensureCsrfToken(false);
    let res = await execute(token);

    if (!res.ok) {
      const apiErr = await parseErrorResponse(res);
      if (isStaleCsrfError(apiErr)) {
        token = await ensureCsrfToken(true);
        res = await execute(token);
        if (!res.ok) {
          throw await parseErrorResponse(res);
        }
      } else {
        throw apiErr;
      }
    }

    return (await res.json()) as WriteFileResponse;
  },

  /**
   * 14. GET /api/v1/apps/{id}/files/download (binary Blob attachment)
   */
  async downloadFile(
    appId: string,
    path: string,
    signal?: AbortSignal,
  ): Promise<DownloadFileResponse> {
    const q = buildQuery({ path });
    const res = await fetch(`${baseUrl(appId)}/download${q}`, {
      method: 'GET',
      credentials: 'include',
      cache: 'no-store',
      signal,
    });
    if (!res.ok) {
      throw await parseErrorResponse(res);
    }
    const blob = await res.blob();
    const contentType = res.headers.get('Content-Type') || 'application/octet-stream';
    const filename = parseContentDispositionFilename(
      res.headers.get('Content-Disposition'),
      path,
    );
    return { blob, filename, contentType };
  },
};

/**
 * Triggers a browser download from a Blob returned by `filesApi.downloadFile`.
 */
export function triggerBlobDownload(blob: Blob, filename: string): void {
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = objectUrl;
  anchor.download = filename;
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}
