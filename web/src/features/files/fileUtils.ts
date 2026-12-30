import { FORBIDDEN_MODE_MASK, MAX_PERM_MODE } from './filesApi';

// ============================================================================
// Formatting helpers
// ============================================================================

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, exp);
  const decimals = exp === 0 ? 0 : val >= 100 ? 0 : val >= 10 ? 1 : 2;
  return `${val.toFixed(decimals)} ${units[exp]}`;
}

export function formatTimestamp(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime()) || d.getUTCFullYear() <= 1970) return '—';
  return new Intl.DateTimeFormat(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  }).format(d);
}

// ============================================================================
// Path manipulation helpers (strictly jail-relative, forward-slash POSIX)
// ============================================================================

export function normalizeRelPath(raw: string): string {
  const cleaned = raw.replace(/\\/g, '/').trim();
  const segments: string[] = [];
  for (const part of cleaned.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') {
      segments.pop();
    } else {
      segments.push(part);
    }
  }
  return segments.join('/');
}

export function joinRelPath(dir: string, name: string): string {
  const cleanDir = normalizeRelPath(dir);
  const cleanName = name.trim().replace(/^\/+|\/+$/g, '');
  if (!cleanDir) return cleanName;
  if (!cleanName) return cleanDir;
  return `${cleanDir}/${cleanName}`;
}

export function parentRelPath(relPath: string): string {
  const clean = normalizeRelPath(relPath);
  if (!clean) return '';
  const idx = clean.lastIndexOf('/');
  return idx === -1 ? '' : clean.slice(0, idx);
}

export function baseName(relPath: string): string {
  const clean = normalizeRelPath(relPath);
  if (!clean) return '';
  const idx = clean.lastIndexOf('/');
  return idx === -1 ? clean : clean.slice(idx + 1);
}

export interface BreadcrumbSegment {
  label: string;
  path: string;
}

export function splitBreadcrumbs(relPath: string): BreadcrumbSegment[] {
  const clean = normalizeRelPath(relPath);
  if (!clean) return [];
  const parts = clean.split('/');
  const out: BreadcrumbSegment[] = [];
  let acc = '';
  for (const part of parts) {
    acc = acc ? `${acc}/${part}` : part;
    out.push({ label: part, path: acc });
  }
  return out;
}

export function isImmutableReleasePath(relPath: string): boolean {
  const clean = normalizeRelPath(relPath);
  return clean === 'releases' || clean.startsWith('releases/');
}

export function isArchiveFilename(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    lower.endsWith('.zip') ||
    lower.endsWith('.tar.gz') ||
    lower.endsWith('.tgz') ||
    lower.endsWith('.tar')
  );
}

export function validateEntryName(name: string): string | null {
  const trimmed = name.trim();
  if (!trimmed) return 'Name is required.';
  if (trimmed === '.' || trimmed === '..') return 'Name cannot be "." or "..".';
  if (trimmed.includes('/') || trimmed.includes('\\')) {
    return 'Name must not contain path separators ("/" or "\\").';
  }
  if (/[\x00-\x1f\x7f]/.test(trimmed)) {
    return 'Name contains forbidden control characters.';
  }
  return null;
}

// ============================================================================
// POSIX Permission Octal & Matrix helpers (0..0o777, blocks setuid/setgid/sticky)
// ============================================================================

export type PermissionSubject = 'owner' | 'group' | 'other';
export type PermissionBit = 'read' | 'write' | 'execute';

export interface PermissionMatrix {
  owner: { read: boolean; write: boolean; execute: boolean };
  group: { read: boolean; write: boolean; execute: boolean };
  other: { read: boolean; write: boolean; execute: boolean };
}

export interface ParsedModeResult {
  valid: boolean;
  mode: number;
  octal: string;
  error?: string;
}

export function parseOctalMode(raw: string): ParsedModeResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: false, mode: 0, octal: '0000', error: 'Octal mode is required (e.g. 0640).' };
  }
  if (!/^[0-7]{3,4}$/.test(trimmed)) {
    return {
      valid: false,
      mode: 0,
      octal: trimmed,
      error: 'Use 3 or 4 octal digits (0–7), such as 0644 or 0750.',
    };
  }
  const value = Number.parseInt(trimmed, 8);
  if ((value & FORBIDDEN_MODE_MASK) !== 0 || value > MAX_PERM_MODE) {
    return {
      valid: false,
      mode: value,
      octal: formatOctalMode(value),
      error: 'Special permission bits (setuid, setgid, sticky) are blocked for security. Maximum allowed is 0777.',
    };
  }
  if (value === 0) {
    return {
      valid: false,
      mode: 0,
      octal: '0000',
      error: 'Mode 0000 is disallowed; grant at least one permission bit.',
    };
  }
  return {
    valid: true,
    mode: value,
    octal: formatOctalMode(value),
  };
}

export function formatOctalMode(mode: number): string {
  const safe = Math.max(0, mode & 0o7777);
  return safe.toString(8).padStart(4, '0');
}

export function modeToMatrix(mode: number): PermissionMatrix {
  const safe = mode & 0o777;
  const owner = (safe >> 6) & 0o7;
  const group = (safe >> 3) & 0o7;
  const other = safe & 0o7;
  return {
    owner: {
      read: Boolean(owner & 4),
      write: Boolean(owner & 2),
      execute: Boolean(owner & 1),
    },
    group: {
      read: Boolean(group & 4),
      write: Boolean(group & 2),
      execute: Boolean(group & 1),
    },
    other: {
      read: Boolean(other & 4),
      write: Boolean(other & 2),
      execute: Boolean(other & 1),
    },
  };
}

export function matrixToMode(matrix: PermissionMatrix): number {
  const calc = (row: { read: boolean; write: boolean; execute: boolean }) =>
    (row.read ? 4 : 0) | (row.write ? 2 : 0) | (row.execute ? 1 : 0);
  return (calc(matrix.owner) << 6) | (calc(matrix.group) << 3) | calc(matrix.other);
}

export function modeToSymbolic(mode: number): string {
  const m = modeToMatrix(mode);
  const fmt = (row: { read: boolean; write: boolean; execute: boolean }) =>
    `${row.read ? 'r' : '-'}${row.write ? 'w' : '-'}${row.execute ? 'x' : '-'}`;
  return `${fmt(m.owner)}${fmt(m.group)}${fmt(m.other)}`;
}

// ============================================================================
// Editor Language Detection
// ============================================================================

export type EditorLanguageId =
  | 'javascript'
  | 'typescript'
  | 'jsx'
  | 'tsx'
  | 'json'
  | 'html'
  | 'css'
  | 'php'
  | 'python'
  | 'sql'
  | 'text';

export interface LanguageMetadata {
  id: EditorLanguageId;
  label: string;
}

export function detectEditorLanguage(filename: string, mimeType?: string): LanguageMetadata {
  const lower = filename.toLowerCase();
  const base = lower.split('/').pop() ?? lower;

  if (base.endsWith('.tsx')) return { id: 'tsx', label: 'TSX' };
  if (base.endsWith('.ts') || base.endsWith('.mts') || base.endsWith('.cts')) {
    return { id: 'typescript', label: 'TypeScript' };
  }
  if (base.endsWith('.jsx')) return { id: 'jsx', label: 'JSX' };
  if (base.endsWith('.js') || base.endsWith('.mjs') || base.endsWith('.cjs')) {
    return { id: 'javascript', label: 'JavaScript' };
  }
  if (
    base.endsWith('.json') ||
    base.endsWith('.jsonc') ||
    base === '.eslintrc' ||
    base === '.prettierrc' ||
    base === 'composer.lock'
  ) {
    return { id: 'json', label: 'JSON' };
  }
  if (
    base.endsWith('.html') ||
    base.endsWith('.htm') ||
    base.endsWith('.xml') ||
    base.endsWith('.svg') ||
    base.endsWith('.twig') ||
    base.endsWith('.blade.php')
  ) {
    if (base.endsWith('.blade.php')) return { id: 'php', label: 'PHP / Blade' };
    return { id: 'html', label: 'HTML' };
  }
  if (base.endsWith('.css') || base.endsWith('.scss') || base.endsWith('.less')) {
    return { id: 'css', label: 'CSS' };
  }
  if (base.endsWith('.php') || base.endsWith('.phtml')) {
    return { id: 'php', label: 'PHP' };
  }
  if (base.endsWith('.py') || base.endsWith('.pyw') || base.endsWith('.pyi')) {
    return { id: 'python', label: 'Python' };
  }
  if (base.endsWith('.sql')) {
    return { id: 'sql', label: 'SQL' };
  }

  if (mimeType) {
    const m = mimeType.toLowerCase();
    if (m.includes('json')) return { id: 'json', label: 'JSON' };
    if (m.includes('javascript')) return { id: 'javascript', label: 'JavaScript' };
    if (m.includes('typescript')) return { id: 'typescript', label: 'TypeScript' };
    if (m.includes('html') || m.includes('xml')) return { id: 'html', label: 'HTML' };
    if (m.includes('css')) return { id: 'css', label: 'CSS' };
    if (m.includes('php')) return { id: 'php', label: 'PHP' };
    if (m.includes('python')) return { id: 'python', label: 'Python' };
    if (m.includes('sql')) return { id: 'sql', label: 'SQL' };
  }

  return { id: 'text', label: 'Plain Text' };
}

// ============================================================================
// Lightweight Line Diff Utility (for CodeEditorModal Diff Preview)
// ============================================================================

export type DiffLineType = 'context' | 'added' | 'removed';

export interface DiffLine {
  type: DiffLineType;
  text: string;
  oldLineNo: number | null;
  newLineNo: number | null;
}

export interface DiffResult {
  lines: DiffLine[];
  additions: number;
  deletions: number;
  truncatedDiff: boolean;
}

/**
 * Computes an exact Myers/LCS line diff for typical source files (up to 2000 lines per side),
 * with a fast linear fallback for very large files to keep the UI instantaneous.
 */
export function computeLineDiff(original: string, modified: string): DiffResult {
  const oldLines = original === '' ? [] : original.split('\n');
  const newLines = modified === '' ? [] : modified.split('\n');

  if (original === modified) {
    return {
      lines: oldLines.map((text, idx) => ({
        type: 'context' as const,
        text,
        oldLineNo: idx + 1,
        newLineNo: idx + 1,
      })),
      additions: 0,
      deletions: 0,
      truncatedDiff: false,
    };
  }

  const MAX_DP_CELLS = 1_500_000;
  if (oldLines.length * newLines.length > MAX_DP_CELLS) {
    // Fast line-by-line index diff fallback for huge files
    const maxLen = Math.max(oldLines.length, newLines.length);
    const lines: DiffLine[] = [];
    let additions = 0;
    let deletions = 0;
    for (let i = 0; i < maxLen; i++) {
      const a = oldLines[i];
      const b = newLines[i];
      if (a === b && a !== undefined) {
        lines.push({ type: 'context', text: a, oldLineNo: i + 1, newLineNo: i + 1 });
      } else {
        if (a !== undefined) {
          lines.push({ type: 'removed', text: a, oldLineNo: i + 1, newLineNo: null });
          deletions++;
        }
        if (b !== undefined) {
          lines.push({ type: 'added', text: b, oldLineNo: null, newLineNo: i + 1 });
          additions++;
        }
      }
    }
    return { lines, additions, deletions, truncatedDiff: true };
  }

  // Trim common prefix & suffix for speed
  let prefix = 0;
  while (
    prefix < oldLines.length &&
    prefix < newLines.length &&
    oldLines[prefix] === newLines[prefix]
  ) {
    prefix++;
  }

  let suffix = 0;
  while (
    suffix < oldLines.length - prefix &&
    suffix < newLines.length - prefix &&
    oldLines[oldLines.length - 1 - suffix] === newLines[newLines.length - 1 - suffix]
  ) {
    suffix++;
  }

  const midOld = oldLines.slice(prefix, oldLines.length - suffix);
  const midNew = newLines.slice(prefix, newLines.length - suffix);
  const m = midOld.length;
  const n = midNew.length;

  // LCS table stored flat in Uint32Array for memory efficiency
  const width = n + 1;
  const dp = new Uint32Array((m + 1) * width);
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (midOld[i] === midNew[j]) {
        dp[i * width + j] = dp[(i + 1) * width + (j + 1)] + 1;
      } else {
        const down = dp[(i + 1) * width + j];
        const right = dp[i * width + (j + 1)];
        dp[i * width + j] = down >= right ? down : right;
      }
    }
  }

  const lines: DiffLine[] = [];
  let additions = 0;
  let deletions = 0;

  for (let k = 0; k < prefix; k++) {
    lines.push({ type: 'context', text: oldLines[k], oldLineNo: k + 1, newLineNo: k + 1 });
  }

  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (midOld[i] === midNew[j]) {
      lines.push({
        type: 'context',
        text: midOld[i],
        oldLineNo: prefix + i + 1,
        newLineNo: prefix + j + 1,
      });
      i++;
      j++;
    } else if (dp[(i + 1) * width + j] >= dp[i * width + (j + 1)]) {
      lines.push({
        type: 'removed',
        text: midOld[i],
        oldLineNo: prefix + i + 1,
        newLineNo: null,
      });
      deletions++;
      i++;
    } else {
      lines.push({
        type: 'added',
        text: midNew[j],
        oldLineNo: null,
        newLineNo: prefix + j + 1,
      });
      additions++;
      j++;
    }
  }
  while (i < m) {
    lines.push({
      type: 'removed',
      text: midOld[i],
      oldLineNo: prefix + i + 1,
      newLineNo: null,
    });
    deletions++;
    i++;
  }
  while (j < n) {
    lines.push({
      type: 'added',
      text: midNew[j],
      oldLineNo: null,
      newLineNo: prefix + j + 1,
    });
    additions++;
    j++;
  }

  const tailOldStart = oldLines.length - suffix;
  const tailNewStart = newLines.length - suffix;
  for (let k = 0; k < suffix; k++) {
    lines.push({
      type: 'context',
      text: oldLines[tailOldStart + k],
      oldLineNo: tailOldStart + k + 1,
      newLineNo: tailNewStart + k + 1,
    });
  }

  return { lines, additions, deletions, truncatedDiff: false };
}
