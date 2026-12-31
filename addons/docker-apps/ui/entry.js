// Hosting Panel Tier-2 Docker Apps Addon — Calm Native ESM Micro-Frontend.
// Zero external imports, pure React.createElement rendering, inherits --hp-* Light & Dark tokens.

export const ADDON_ID = 'docker-apps';
export const API_BASE = '/api/v1/addons/docker-apps';

const SCOPED_CSS = `
.hp-da-root {
  color: var(--hp-text);
  font-size: 14px;
  line-height: 1.5;
}
.hp-da-root *, .hp-da-overlay * {
  box-sizing: border-box;
}
.hp-da-stack { display: flex; flex-direction: column; gap: 20px; }
.hp-da-stack-sm { display: flex; flex-direction: column; gap: 12px; }
.hp-da-stack-xs { display: flex; flex-direction: column; gap: 6px; }
.hp-da-row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.hp-da-between { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; }

.hp-da-card {
  background: var(--hp-surface);
  border: 1px solid var(--hp-border);
  border-radius: 16px;
  box-shadow: var(--hp-shadow-card);
}
.hp-da-card-pad { padding: 20px; }
.hp-da-subcard {
  background: var(--hp-elevated);
  border: 1px solid var(--hp-border);
  border-radius: 12px;
  padding: 14px 16px;
}

.hp-da-title {
  margin: 0;
  font-size: 20px;
  font-weight: 600;
  letter-spacing: -0.015em;
  color: var(--hp-text-strong);
}
.hp-da-subtitle {
  margin: 4px 0 0;
  font-size: 13px;
  color: var(--hp-text-secondary);
}
.hp-da-section-title {
  margin: 0;
  font-size: 15px;
  font-weight: 600;
  color: var(--hp-text-strong);
}
.hp-da-label {
  display: block;
  font-size: 12px;
  font-weight: 500;
  color: var(--hp-text);
  margin-bottom: 5px;
}
.hp-da-muted { color: var(--hp-text-secondary); font-size: 12px; }
.hp-da-mono {
  font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-variant-numeric: tabular-nums;
}

.hp-da-kpi-grid {
  display: grid;
  grid-template-columns: repeat(1, minmax(0, 1fr));
  gap: 14px;
}
@media (min-width: 640px) {
  .hp-da-kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (min-width: 1024px) {
  .hp-da-kpi-grid { grid-template-columns: repeat(4, minmax(0, 1fr)); }
}

.hp-da-grid-2 {
  display: grid;
  grid-template-columns: repeat(1, minmax(0, 1fr));
  gap: 14px;
}
@media (min-width: 640px) {
  .hp-da-grid-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}

.hp-da-grid-3 {
  display: grid;
  grid-template-columns: repeat(1, minmax(0, 1fr));
  gap: 12px;
}
@media (min-width: 640px) {
  .hp-da-grid-3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}

.hp-da-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  border-radius: 9px;
  border: 1px solid var(--hp-border-strong);
  background: var(--hp-surface);
  color: var(--hp-text-strong);
  font-size: 13px;
  font-weight: 500;
  padding: 7px 13px;
  cursor: pointer;
  transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease, opacity 140ms ease;
  white-space: nowrap;
}
.hp-da-btn:hover:not(:disabled) {
  background: var(--hp-subtle);
  border-color: var(--hp-border-strong);
}
.hp-da-btn:focus-visible {
  outline: none;
  box-shadow: 0 0 0 3px var(--hp-ring);
}
.hp-da-btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}
.hp-da-btn-sm { font-size: 12px; padding: 5px 10px; border-radius: 8px; }
.hp-da-btn-xs { font-size: 11px; padding: 4px 8px; border-radius: 7px; }
.hp-da-btn-primary {
  background: var(--hp-accent);
  border-color: var(--hp-accent);
  color: #ffffff;
  box-shadow: var(--hp-shadow-xs);
}
.hp-da-btn-primary:hover:not(:disabled) {
  background: var(--hp-accent-hover);
  border-color: var(--hp-accent-hover);
  color: #ffffff;
}
.hp-da-btn-danger {
  border-color: rgba(225, 29, 72, 0.35);
  background: rgba(225, 29, 72, 0.08);
  color: var(--hp-accent-rose);
}
.hp-da-btn-danger:hover:not(:disabled) {
  background: rgba(225, 29, 72, 0.16);
}
.hp-da-btn-ghost {
  border-color: transparent;
  background: transparent;
  color: var(--hp-text-secondary);
}
.hp-da-btn-ghost:hover:not(:disabled) {
  background: var(--hp-subtle);
  color: var(--hp-text-strong);
}

.hp-da-input, .hp-da-select, .hp-da-textarea {
  width: 100%;
  border-radius: 9px;
  border: 1px solid var(--hp-border-strong);
  background: var(--hp-surface);
  color: var(--hp-text-strong);
  font-size: 13px;
  padding: 8px 11px;
  outline: none;
  transition: border-color 140ms ease, box-shadow 140ms ease;
}
.hp-da-input:focus, .hp-da-select:focus, .hp-da-textarea:focus {
  border-color: var(--hp-accent);
  box-shadow: 0 0 0 3px var(--hp-ring);
}
.hp-da-input::placeholder, .hp-da-textarea::placeholder {
  color: var(--hp-text-muted);
}
.hp-da-textarea {
  min-height: 150px;
  resize: vertical;
  line-height: 1.45;
}

.hp-da-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  border-radius: 9999px;
  border: 1px solid var(--hp-border);
  background: var(--hp-subtle);
  color: var(--hp-text-secondary);
  font-size: 11px;
  font-weight: 500;
  padding: 2px 9px;
  white-space: nowrap;
}
.hp-da-pill-dot {
  width: 6px;
  height: 6px;
  border-radius: 9999px;
  background: currentColor;
  flex-shrink: 0;
}
.hp-da-pill-emerald {
  border-color: rgba(5, 150, 105, 0.28);
  background: rgba(5, 150, 105, 0.1);
  color: var(--hp-accent-emerald);
}
.hp-da-pill-amber {
  border-color: rgba(217, 119, 6, 0.3);
  background: rgba(217, 119, 6, 0.1);
  color: var(--hp-accent-amber);
}
.hp-da-pill-rose {
  border-color: rgba(225, 29, 72, 0.3);
  background: rgba(225, 29, 72, 0.1);
  color: var(--hp-accent-rose);
}
.hp-da-pill-accent {
  border-color: var(--hp-accent-border);
  background: var(--hp-accent-soft);
  color: var(--hp-accent-text);
}

.hp-da-chip {
  border-radius: 8px;
  border: 1px solid var(--hp-border);
  background: var(--hp-surface);
  color: var(--hp-text-secondary);
  font-size: 12px;
  font-weight: 500;
  padding: 5px 11px;
  cursor: pointer;
  transition: all 140ms ease;
}
.hp-da-chip:hover {
  background: var(--hp-subtle);
  color: var(--hp-text-strong);
}
.hp-da-chip-active {
  border-color: var(--hp-accent-border);
  background: var(--hp-accent-soft);
  color: var(--hp-accent-text);
}

.hp-da-banner {
  border-radius: 12px;
  border: 1px solid var(--hp-border);
  padding: 12px 15px;
  font-size: 13px;
}
.hp-da-banner-emerald {
  border-color: rgba(5, 150, 105, 0.3);
  background: rgba(5, 150, 105, 0.08);
  color: var(--hp-text-strong);
}
.hp-da-banner-amber {
  border-color: rgba(217, 119, 6, 0.32);
  background: rgba(217, 119, 6, 0.08);
  color: var(--hp-text-strong);
}
.hp-da-banner-rose {
  border-color: rgba(225, 29, 72, 0.32);
  background: rgba(225, 29, 72, 0.08);
  color: var(--hp-text-strong);
}

.hp-da-app-row {
  padding: 16px 20px;
  border-top: 1px solid var(--hp-border);
  transition: background-color 140ms ease;
}
.hp-da-app-row:first-child { border-top: none; }
.hp-da-app-row:hover { background: var(--hp-elevated); }

.hp-da-link {
  color: var(--hp-accent-text);
  text-decoration: none;
  font-weight: 500;
}
.hp-da-link:hover { text-decoration: underline; }

.hp-da-tablist {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  border-bottom: 1px solid var(--hp-border);
  padding-bottom: 2px;
}
.hp-da-tab {
  border: none;
  border-bottom: 2px solid transparent;
  background: transparent;
  color: var(--hp-text-secondary);
  font-size: 13px;
  font-weight: 500;
  padding: 9px 14px;
  cursor: pointer;
  margin-bottom: -3px;
  transition: color 140ms ease, border-color 140ms ease;
}
.hp-da-tab:hover { color: var(--hp-text-strong); }
.hp-da-tab-active {
  color: var(--hp-accent-text);
  border-bottom-color: var(--hp-accent);
}

.hp-da-table-wrap {
  width: 100%;
  overflow-x: auto;
  border: 1px solid var(--hp-border);
  border-radius: 12px;
}
.hp-da-table {
  width: 100%;
  border-collapse: collapse;
  text-align: left;
  font-size: 12.5px;
}
.hp-da-table th {
  background: var(--hp-elevated);
  color: var(--hp-text-secondary);
  font-weight: 500;
  padding: 10px 14px;
  border-bottom: 1px solid var(--hp-border);
  white-space: nowrap;
}
.hp-da-table td {
  padding: 10px 14px;
  border-top: 1px solid var(--hp-border);
  color: var(--hp-text);
  vertical-align: middle;
}
.hp-da-table tbody tr:first-child td { border-top: none; }

.hp-da-overlay {
  position: fixed;
  inset: 0;
  z-index: 60;
  display: flex;
  justify-content: flex-end;
  color: var(--hp-text);
}
.hp-da-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(15, 23, 42, 0.45);
  backdrop-filter: blur(2px);
}
.hp-da-drawer {
  position: relative;
  z-index: 61;
  width: 100%;
  max-width: 680px;
  height: 100vh;
  background: var(--hp-surface);
  border-left: 1px solid var(--hp-border-strong);
  box-shadow: var(--hp-shadow-overlay);
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
.hp-da-drawer-sm { max-width: 500px; }
.hp-da-drawer-head {
  padding: 18px 22px;
  border-bottom: 1px solid var(--hp-border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.hp-da-drawer-body {
  flex: 1;
  overflow-y: auto;
  padding: 20px 22px;
}
.hp-da-drawer-foot {
  padding: 14px 22px;
  border-top: 1px solid var(--hp-border);
  background: var(--hp-elevated);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.hp-da-mode-card {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
  width: 100%;
  padding: 12px 14px;
  border-radius: 12px;
  border: 1px solid var(--hp-border);
  background: var(--hp-surface);
  color: var(--hp-text);
  text-align: left;
  cursor: pointer;
  transition: all 140ms ease;
}
.hp-da-mode-card:hover {
  border-color: var(--hp-border-strong);
  background: var(--hp-elevated);
}
.hp-da-mode-card-active {
  border-color: var(--hp-accent);
  background: var(--hp-accent-soft);
  box-shadow: inset 0 0 0 1px var(--hp-accent-border);
}

.hp-da-wizard-card {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 10px;
  width: 100%;
  padding: 16px;
  border-radius: 12px;
  border: 1px solid var(--hp-border);
  background: var(--hp-surface);
  color: var(--hp-text);
  text-align: left;
  cursor: pointer;
  transition: all 140ms ease;
}
.hp-da-wizard-card:hover {
  border-color: var(--hp-accent-border);
  background: var(--hp-elevated);
}

.hp-da-icon-tile {
  width: 36px;
  height: 36px;
  border-radius: 10px;
  border: 1px solid var(--hp-accent-border);
  background: var(--hp-accent-soft);
  color: var(--hp-accent-text);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.hp-da-terminal {
  border-radius: 12px;
  border: 1px solid rgba(148, 163, 184, 0.18);
  padding: 14px 16px;
  font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
  line-height: 1.55;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
}

.hp-da-progress {
  height: 6px;
  width: 100%;
  border-radius: 9999px;
  background: var(--hp-subtle);
  overflow: hidden;
}
.hp-da-progress-bar {
  height: 100%;
  border-radius: 9999px;
  background: var(--hp-accent);
  transition: width 200ms ease;
}
`;

// --- Pure Formatting & Validation Helpers ---

const RE_DNS_LABEL = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
const RE_DIGITS_ONLY = /^[0-9]+$/;
const RE_CTRL_CHARS = /[\u0000-\u001f\u007f]/;
const RE_VOLUME_SUFFIX = /^[a-z0-9][a-z0-9-]{0,47}$/;

/**
 * Fail-closed domain validator matching addons/docker-apps/validate.go ValidateDomain.
 * Returns a canonical http(s) origin URL strictly for valid RFC 1123 FQDNs, or null.
 */
function safeDomainHref(domain, tlsEnabled) {
  if (typeof domain !== 'string') return null;
  const trimmed = domain.trim();
  if (!trimmed || trimmed.length > 253) return null;
  if (
    trimmed.startsWith('-') ||
    trimmed.startsWith('.') ||
    trimmed.endsWith('.') ||
    trimmed.includes('..') ||
    RE_CTRL_CHARS.test(trimmed) ||
    /[\s:/\\@?#]/.test(trimmed)
  ) {
    return null;
  }
  const labels = trimmed.split('.');
  if (labels.length < 2) return null;
  for (let i = 0; i < labels.length; i += 1) {
    if (!RE_DNS_LABEL.test(labels[i])) return null;
  }
  if (RE_DIGITS_ONLY.test(labels[labels.length - 1])) return null;

  const expectedProtocol = tlsEnabled ? 'https:' : 'http:';
  try {
    const parsed = new URL(`${expectedProtocol}//${trimmed}`);
    if (
      parsed.protocol !== expectedProtocol ||
      parsed.username !== '' ||
      parsed.password !== '' ||
      parsed.search !== '' ||
      parsed.hash !== '' ||
      parsed.port !== '' ||
      parsed.pathname !== '/' ||
      parsed.hostname.toLowerCase() !== trimmed.toLowerCase()
    ) {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

function sanitizeVolumeSuffix(raw) {
  const stripped = String(raw || '').trim().replace(/^hp_.*_/, '');
  const normalized = stripped
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return RE_VOLUME_SUFFIX.test(normalized) ? normalized : 'data';
}

function extractErrorMessage(err, fallback) {
  if (!err) return fallback || 'Request failed.';
  if (typeof err === 'string') return err;
  if (err.body && typeof err.body === 'object') {
    if (typeof err.body.error === 'string' && err.body.error.trim()) {
      return err.body.error.trim();
    }
    if (typeof err.body.message === 'string' && err.body.message.trim()) {
      return err.body.message.trim();
    }
  }
  if (typeof err.detail === 'string' && err.detail.trim()) return err.detail.trim();
  if (typeof err.message === 'string' && err.message.trim()) return err.message.trim();
  return fallback || 'Request failed.';
}

function slugifyAppId(name) {
  const lower = String(name || '').trim().toLowerCase();
  let out = '';
  let prevDash = false;
  for (let i = 0; i < lower.length; i += 1) {
    const ch = lower[i];
    const isAlnum = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
    if (isAlnum || ch === '_') {
      out += ch;
      prevDash = false;
    } else if (!prevDash && out.length > 0) {
      out += '-';
      prevDash = true;
    }
    if (out.length >= 32) break;
  }
  out = out.replace(/^[-_]+|[-_]+$/g, '').slice(0, 32);
  return out;
}

function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  let val = n;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 || idx === 0 ? Math.round(val) : val.toFixed(1)} ${units[idx]}`;
}

function formatTimestamp(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  try {
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return d.toISOString();
  }
}

function parseArgv(input) {
  const raw = String(input || '').trim();
  if (!raw) return [];
  const args = [];
  let current = '';
  let quote = null;
  let escaped = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        args.push(current);
        current = '';
      }
      continue;
    }
    current += ch;
  }
  if (current.length > 0) args.push(current);
  return args;
}

function statusMeta(status) {
  const key = String(status || 'created').trim().toLowerCase();
  switch (key) {
    case 'running':
      return { label: 'Running', tone: 'emerald' };
    case 'succeeded':
      return { label: 'Succeeded', tone: 'emerald' };
    case 'stopped':
      return { label: 'Stopped', tone: 'neutral' };
    case 'created':
    case 'draft':
      return { label: 'Draft', tone: 'neutral' };
    case 'deploying':
    case 'pending':
      return { label: 'Deploying', tone: 'accent' };
    case 'rolled_back':
      return { label: 'Rolled Back', tone: 'amber' };
    case 'failed':
      return { label: 'Failed', tone: 'rose' };
    default:
      return { label: key || 'Unknown', tone: 'neutral' };
  }
}

function modeLabel(mode) {
  switch (String(mode || '').toLowerCase()) {
    case 'image':
      return 'Image';
    case 'dockerfile':
      return 'Dockerfile';
    case 'compose':
      return 'Compose';
    default:
      return mode || 'Image';
  }
}

function engineBadgeInfo(engine) {
  if (!engine) {
    return { label: 'Checking Engine…', tone: 'neutral', installed: false, running: false };
  }
  if (!engine.installed) {
    return { label: 'Not Detected', tone: 'amber', installed: false, running: false };
  }
  const baseName =
    String(engine.engine || '').toLowerCase() === 'podman' ? 'Podman' : 'Docker Engine';
  const ver = engine.server_version ? ` v${engine.server_version}` : '';
  if (!engine.daemon_running) {
    return {
      label: `${baseName}${ver} (Stopped)`,
      tone: 'amber',
      installed: true,
      running: false,
    };
  }
  return {
    label: `${baseName}${ver}`,
    tone: 'emerald',
    installed: true,
    running: true,
  };
}

function readSearchParam(contextSearch, key) {
  const sources = [];
  if (typeof contextSearch === 'string' && contextSearch) sources.push(contextSearch);
  if (typeof window !== 'undefined' && window.location && window.location.search) {
    sources.push(window.location.search);
  }
  for (const s of sources) {
    try {
      const val = new URLSearchParams(s).get(key);
      if (val !== null) return val;
    } catch {
      // ignore malformed query string
    }
  }
  return null;
}

// --- Clean Inline SVG Icon Builder (zero HTML strings) ---

function makeIcons(h) {
  const svg = (paths, size = 16) =>
    h(
      'svg',
      {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 1.8,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': 'true',
        style: { flexShrink: 0 },
      },
      ...paths,
    );

  return {
    box: (s) =>
      svg(
        [
          h('path', {
            key: 'a',
            d: 'M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z',
          }),
          h('path', { key: 'b', d: 'm3.3 7 8.7 5 8.7-5' }),
          h('path', { key: 'c', d: 'M12 22V12' }),
        ],
        s,
      ),
    plus: (s) =>
      svg(
        [
          h('path', { key: 'a', d: 'M5 12h14' }),
          h('path', { key: 'b', d: 'M12 5v14' }),
        ],
        s,
      ),
    key: (s) =>
      svg(
        [
          h('circle', { key: 'a', cx: '7.5', cy: '15.5', r: '4.5' }),
          h('path', { key: 'b', d: 'm21 2-9.6 9.6' }),
          h('path', { key: 'c', d: 'm15.5 7.5 3 3L22 7l-3-3' }),
        ],
        s,
      ),
    refresh: (s) =>
      svg(
        [
          h('path', { key: 'a', d: 'M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8' }),
          h('path', { key: 'b', d: 'M21 3v5h-5' }),
          h('path', { key: 'c', d: 'M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16' }),
          h('path', { key: 'd', d: 'M8 16H3v5' }),
        ],
        s,
      ),
    play: (s) => svg([h('polygon', { key: 'a', points: '6 3 20 12 6 21 6 3' })], s),
    stop: (s) => svg([h('rect', { key: 'a', width: '14', height: '14', x: '5', y: '5', rx: '2' })], s),
    arrowLeft: (s) =>
      svg(
        [
          h('path', { key: 'a', d: 'm12 19-7-7 7-7' }),
          h('path', { key: 'b', d: 'M19 12H5' }),
        ],
        s,
      ),
    arrowRight: (s) =>
      svg(
        [
          h('path', { key: 'a', d: 'M5 12h14' }),
          h('path', { key: 'b', d: 'm12 5 7 7-7 7' }),
        ],
        s,
      ),
    close: (s) =>
      svg(
        [
          h('path', { key: 'a', d: 'M18 6 6 18' }),
          h('path', { key: 'b', d: 'm6 6 12 12' }),
        ],
        s,
      ),
    external: (s) =>
      svg(
        [
          h('path', { key: 'a', d: 'M15 3h6v6' }),
          h('path', { key: 'b', d: 'M10 14 21 3' }),
          h('path', { key: 'c', d: 'M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6' }),
        ],
        s,
      ),
    terminal: (s) =>
      svg(
        [
          h('polyline', { key: 'a', points: '4 17 10 11 4 5' }),
          h('line', { key: 'b', x1: '12', x2: '20', y1: '19', y2: '19' }),
        ],
        s,
      ),
    trash: (s) =>
      svg(
        [
          h('path', { key: 'a', d: 'M3 6h18' }),
          h('path', { key: 'b', d: 'M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6' }),
          h('path', { key: 'c', d: 'M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2' }),
        ],
        s,
      ),
    check: (s) => svg([h('polyline', { key: 'a', points: '20 6 9 17 4 12' })], s),
    alert: (s) =>
      svg(
        [
          h('circle', { key: 'a', cx: '12', cy: '12', r: '10' }),
          h('line', { key: 'b', x1: '12', x2: '12', y1: '8', y2: '12' }),
          h('line', { key: 'c', x1: '12', x2: '12.01', y1: '16', y2: '16' }),
        ],
        s,
      ),
    lock: (s) =>
      svg(
        [
          h('rect', { key: 'a', width: '18', height: '11', x: '3', y: '11', rx: '2' }),
          h('path', { key: 'b', d: 'M7 11V7a5 5 0 0 1 10 0v4' }),
        ],
        s,
      ),
    download: (s) =>
      svg(
        [
          h('path', { key: 'a', d: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4' }),
          h('polyline', { key: 'b', points: '7 10 12 15 17 10' }),
          h('line', { key: 'c', x1: '12', x2: '12', y1: '15', y2: '3' }),
        ],
        s,
      ),
  };
}

function renderStatusPill(h, status, explicitLabel) {
  const meta = statusMeta(status);
  const toneClass =
    meta.tone === 'emerald'
      ? 'hp-da-pill-emerald'
      : meta.tone === 'amber'
        ? 'hp-da-pill-amber'
        : meta.tone === 'rose'
          ? 'hp-da-pill-rose'
          : meta.tone === 'accent'
            ? 'hp-da-pill-accent'
            : '';
  return h(
    'span',
    { className: `hp-da-pill ${toneClass}`.trim() },
    h('span', { className: 'hp-da-pill-dot', 'aria-hidden': 'true' }),
    explicitLabel || meta.label,
  );
}

// --- Slot 1: wizard.app_types ---

function WizardAppTypeCard({ React, host }) {
  const h = React.createElement;
  const icons = makeIcons(h);
  const badges = ['OCI Image', 'Dockerfile', 'Compose'];

  return h(
    'div',
    { className: 'hp-da-root' },
    h('style', { 'data-hp-docker-apps-style': '1' }, SCOPED_CSS),
    h(
      'button',
      {
        type: 'button',
        'data-testid': 'docker-apps-wizard-card',
        className: 'hp-da-wizard-card',
        onClick: () => host.navigate('/addons/docker-apps/apps?create=1'),
      },
      h(
        'div',
        { className: 'hp-da-between', style: { width: '100%' } },
        h(
          'div',
          { className: 'hp-da-row' },
          h('div', { className: 'hp-da-icon-tile' }, icons.box(17)),
          h(
            'div',
            null,
            h(
              'div',
              { style: { fontWeight: 600, fontSize: 14, color: 'var(--hp-text-strong)' } },
              'Docker Container / Compose',
            ),
            h(
              'div',
              { className: 'hp-da-mono', style: { fontSize: 11, color: 'var(--hp-text-muted)' } },
              'docker-apps',
            ),
          ),
        ),
        h(
          'span',
          { className: 'hp-da-pill hp-da-pill-accent' },
          'Deploy',
          icons.arrowRight(11),
        ),
      ),
      h(
        'p',
        {
          style: {
            margin: 0,
            fontSize: 12,
            lineHeight: 1.5,
            color: 'var(--hp-text-secondary)',
          },
        },
        'Deploy OCI container images, Git Dockerfiles, or multi-service Compose stacks with automatic Nginx reverse proxy & TLS.',
      ),
      h(
        'div',
        { className: 'hp-da-row', style: { gap: 6, marginTop: 'auto', paddingTop: 2 } },
        ...badges.map((b) =>
          h(
            'span',
            {
              key: b,
              style: {
                borderRadius: 6,
                border: '1px solid var(--hp-border)',
                background: 'var(--hp-elevated)',
                padding: '2px 8px',
                fontSize: 11,
                color: 'var(--hp-text-secondary)',
              },
            },
            b,
          ),
        ),
      ),
    ),
  );
}

// --- Slot 2: dashboard.widgets ---

function DashboardSummaryWidget({ React, host }) {
  const h = React.createElement;
  const { useEffect, useState } = React;
  const icons = makeIcons(h);

  const [apps, setApps] = useState([]);
  const [engine, setEngine] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    Promise.all([
      host.apiFetch(`${API_BASE}/apps`).catch((e) => ({ __err: e })),
      host.apiFetch(`${API_BASE}/engine/status`).catch((e) => ({ __err: e })),
    ]).then(([appsRes, engineRes]) => {
      if (cancelled) return;
      if (appsRes && appsRes.__err) {
        setError(extractErrorMessage(appsRes.__err, 'Unable to load Docker Apps summary.'));
      } else {
        setApps(Array.isArray(appsRes?.apps) ? appsRes.apps : []);
      }
      if (engineRes && !engineRes.__err) {
        setEngine(engineRes.engine || null);
      }
      setLoading(false);
    });
    return () => {
      cancelled = true;
    };
  }, [host]);

  const runningCount = apps.filter((a) => String(a.status).toLowerCase() === 'running').length;
  const engBadge = engineBadgeInfo(engine);

  return h(
    'section',
    {
      className: 'hp-da-root',
      'data-testid': 'docker-apps-dashboard-widget',
      'aria-label': 'Docker Apps Summary',
    },
    h('style', { 'data-hp-docker-apps-style': '1' }, SCOPED_CSS),
    h(
      'div',
      { className: 'hp-da-card hp-da-card-pad hp-da-stack-sm' },
      h(
        'div',
        { className: 'hp-da-between' },
        h(
          'div',
          { className: 'hp-da-row' },
          h('div', { className: 'hp-da-icon-tile' }, icons.box(16)),
          h(
            'div',
            null,
            h('h3', { className: 'hp-da-section-title' }, 'Docker Apps'),
            h('p', { className: 'hp-da-muted', style: { margin: 0 } }, 'Containers & Compose workloads'),
          ),
        ),
        h(
          'button',
          {
            type: 'button',
            className: 'hp-da-btn hp-da-btn-sm',
            onClick: () => host.navigate('/addons/docker-apps/apps'),
          },
          'Open Docker Apps',
          icons.arrowRight(13),
        ),
      ),
      error
        ? h('div', { className: 'hp-da-banner hp-da-banner-rose', role: 'alert' }, error)
        : h(
            'div',
            { className: 'hp-da-grid-3' },
            h(
              'div',
              { className: 'hp-da-subcard' },
              h('div', { className: 'hp-da-muted' }, 'Total Apps'),
              h(
                'div',
                {
                  className: 'hp-num',
                  style: { fontSize: 20, fontWeight: 600, marginTop: 4, color: 'var(--hp-text-strong)' },
                },
                loading ? '—' : String(apps.length),
              ),
            ),
            h(
              'div',
              { className: 'hp-da-subcard' },
              h('div', { className: 'hp-da-muted' }, 'Running'),
              h(
                'div',
                {
                  className: 'hp-num',
                  style: { fontSize: 20, fontWeight: 600, marginTop: 4, color: 'var(--hp-accent-emerald)' },
                },
                loading ? '—' : String(runningCount),
              ),
            ),
            h(
              'div',
              { className: 'hp-da-subcard' },
              h('div', { className: 'hp-da-muted' }, 'Engine'),
              h(
                'div',
                { style: { marginTop: 6 } },
                h(
                  'span',
                  {
                    className: `hp-da-pill ${
                      engBadge.tone === 'emerald'
                        ? 'hp-da-pill-emerald'
                        : engBadge.tone === 'amber'
                          ? 'hp-da-pill-amber'
                          : ''
                    }`.trim(),
                  },
                  h('span', { className: 'hp-da-pill-dot', 'aria-hidden': 'true' }),
                  loading ? 'Checking…' : engBadge.label,
                ),
              ),
            ),
          ),
      h(
        'div',
        {
          className: 'hp-da-between',
          style: { borderTop: '1px solid var(--hp-border)', paddingTop: 10 },
        },
        h(
          'span',
          { className: 'hp-da-muted' },
          engine?.compose_available && engine?.compose_version
            ? `Compose ${engine.compose_version} ready`
            : 'OCI images, Dockerfiles & Compose stacks',
        ),
        h(
          'button',
          {
            type: 'button',
            className: 'hp-da-btn hp-da-btn-ghost hp-da-btn-xs',
            onClick: () => host.navigate('/addons/docker-apps/apps?create=1'),
          },
          icons.plus(12),
          'Deploy Docker App',
        ),
      ),
    ),
  );
}

// --- Slide-Over Registry Manager Drawer ---

function RegistryDrawer({ React, host, open, onClose, registries, onChanged }) {
  const h = React.createElement;
  const { useState } = React;
  const icons = makeIcons(h);

  const [name, setName] = useState('');
  const [server, setServer] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [saving, setSaving] = useState(false);
  const [deletingId, setDeletingId] = useState('');
  const [feedback, setFeedback] = useState(null);

  if (!open) return null;

  const handleAdd = async (e) => {
    e.preventDefault();
    setFeedback(null);
    if (!server.trim() || !username.trim() || !password) {
      setFeedback({ tone: 'rose', text: 'Server, username, and password/token are required.' });
      return;
    }
    setSaving(true);
    try {
      await host.apiFetch(`${API_BASE}/registries`, {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim() || server.trim(),
          server: server.trim(),
          username: username.trim(),
          password,
        }),
      });
      setName('');
      setServer('');
      setUsername('');
      setPassword('');
      setFeedback({ tone: 'emerald', text: 'Private registry saved securely.' });
      await onChanged();
    } catch (err) {
      setFeedback({ tone: 'rose', text: extractErrorMessage(err, 'Failed to save registry.') });
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (id) => {
    setFeedback(null);
    setDeletingId(id);
    try {
      await host.apiFetch(`${API_BASE}/registries/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      });
      setFeedback({ tone: 'emerald', text: 'Registry removed.' });
      await onChanged();
    } catch (err) {
      setFeedback({ tone: 'rose', text: extractErrorMessage(err, 'Failed to delete registry.') });
    } finally {
      setDeletingId('');
    }
  };

  return h(
    'div',
    {
      className: 'hp-da-overlay',
      role: 'dialog',
      'aria-modal': 'true',
      'aria-label': 'Container Registries',
      'data-testid': 'docker-registries-drawer',
    },
    h('div', { className: 'hp-da-backdrop', onClick: onClose }),
    h(
      'div',
      { className: 'hp-da-drawer hp-da-drawer-sm' },
      h(
        'div',
        { className: 'hp-da-drawer-head' },
        h(
          'div',
          null,
          h('h3', { className: 'hp-da-section-title' }, 'Container Registries'),
          h(
            'p',
            { className: 'hp-da-muted', style: { margin: '2px 0 0' } },
            'Encrypted private OCI credentials for ghcr.io, Docker Hub, or private registries.',
          ),
        ),
        h(
          'button',
          {
            type: 'button',
            className: 'hp-da-btn hp-da-btn-ghost hp-da-btn-xs',
            'aria-label': 'Close registries drawer',
            onClick: onClose,
          },
          icons.close(16),
        ),
      ),
      h(
        'div',
        { className: 'hp-da-drawer-body hp-da-stack' },
        feedback &&
          h(
            'div',
            {
              role: feedback.tone === 'rose' ? 'alert' : 'status',
              className: `hp-da-banner ${
                feedback.tone === 'rose' ? 'hp-da-banner-rose' : 'hp-da-banner-emerald'
              }`,
            },
            feedback.text,
          ),
        h(
          'form',
          { onSubmit: handleAdd, className: 'hp-da-subcard hp-da-stack-sm' },
          h('div', { style: { fontWeight: 600, fontSize: 13, color: 'var(--hp-text-strong)' } }, 'Add Private Registry'),
          h(
            'div',
            { className: 'hp-da-grid-2' },
            h(
              'div',
              null,
              h('label', { className: 'hp-da-label', htmlFor: 'da-reg-name' }, 'Label'),
              h('input', {
                id: 'da-reg-name',
                className: 'hp-da-input',
                placeholder: 'e.g. GitHub Container Registry',
                value: name,
                onChange: (e) => setName(e.target.value),
              }),
            ),
            h(
              'div',
              null,
              h('label', { className: 'hp-da-label', htmlFor: 'da-reg-server' }, 'Registry Server'),
              h('input', {
                id: 'da-reg-server',
                className: 'hp-da-input hp-da-mono',
                placeholder: 'ghcr.io',
                required: true,
                value: server,
                onChange: (e) => setServer(e.target.value),
              }),
            ),
          ),
          h(
            'div',
            { className: 'hp-da-grid-2' },
            h(
              'div',
              null,
              h('label', { className: 'hp-da-label', htmlFor: 'da-reg-user' }, 'Username'),
              h('input', {
                id: 'da-reg-user',
                className: 'hp-da-input',
                placeholder: 'octocat',
                required: true,
                value: username,
                onChange: (e) => setUsername(e.target.value),
              }),
            ),
            h(
              'div',
              null,
              h('label', { className: 'hp-da-label', htmlFor: 'da-reg-pass' }, 'Password / Token'),
              h('input', {
                id: 'da-reg-pass',
                type: 'password',
                className: 'hp-da-input',
                placeholder: 'ghp_••••••••',
                required: true,
                value: password,
                onChange: (e) => setPassword(e.target.value),
              }),
            ),
          ),
          h(
            'div',
            { style: { display: 'flex', justifyContent: 'flex-end' } },
            h(
              'button',
              {
                type: 'submit',
                className: 'hp-da-btn hp-da-btn-primary hp-da-btn-sm',
                disabled: saving,
              },
              icons.plus(13),
              saving ? 'Saving…' : 'Add Registry',
            ),
          ),
        ),
        h(
          'div',
          { className: 'hp-da-stack-sm' },
          h(
            'div',
            { className: 'hp-da-between' },
            h('span', { style: { fontWeight: 600, fontSize: 13, color: 'var(--hp-text-strong)' } }, 'Configured Registries'),
            h('span', { className: 'hp-da-pill hp-num' }, String(registries.length)),
          ),
          registries.length === 0
            ? h(
                'div',
                { className: 'hp-da-subcard hp-da-muted', style: { textAlign: 'center', padding: 24 } },
                'No private registries configured yet. Public registries work automatically.',
              )
            : h(
                'div',
                { className: 'hp-da-stack-xs' },
                ...registries.map((reg) =>
                  h(
                    'div',
                    { key: reg.id, className: 'hp-da-subcard hp-da-between' },
                    h(
                      'div',
                      { style: { minWidth: 0 } },
                      h(
                        'div',
                        { style: { fontWeight: 600, fontSize: 13, color: 'var(--hp-text-strong)' } },
                        reg.name || reg.server,
                      ),
                      h(
                        'div',
                        { className: 'hp-da-muted hp-da-mono', style: { marginTop: 2 } },
                        `${reg.server} · ${reg.username} · ${reg.password || '********'}`,
                      ),
                    ),
                    h(
                      'button',
                      {
                        type: 'button',
                        className: 'hp-da-btn hp-da-btn-danger hp-da-btn-xs',
                        disabled: deletingId === reg.id,
                        onClick: () => handleDelete(reg.id),
                      },
                      icons.trash(12),
                      deletingId === reg.id ? 'Removing…' : 'Delete',
                    ),
                  ),
                ),
              ),
        ),
      ),
    ),
  );
}

// --- 3-Step Calm Slide-Over Deploy Wizard ---

function DeployWizardDrawer({
  React,
  host,
  open,
  initialSourceMode,
  templates,
  nodes,
  registries,
  onClose,
  onCreatedAndDeployed,
}) {
  const h = React.createElement;
  const { useEffect, useState } = React;
  const icons = makeIcons(h);

  const [step, setStep] = useState(1);
  const [sourceMode, setSourceMode] = useState(initialSourceMode || 'image'); // image | dockerfile | compose | template
  const [selectedTemplateId, setSelectedTemplateId] = useState('');

  // Step 1 fields
  const [image, setImage] = useState('nginx:1.27-alpine');
  const [commandText, setCommandText] = useState('');
  const [gitUrl, setGitUrl] = useState('');
  const [gitRef, setGitRef] = useState('main');
  const [dockerfilePath, setDockerfilePath] = useState('Dockerfile');
  const [contextDir, setContextDir] = useState('.');
  const [composeYaml, setComposeYaml] = useState(
    'services:\n  web:\n    image: nginx:1.27-alpine\n    ports:\n      - "127.0.0.1:18080:80"\n',
  );
  const [composeCheck, setComposeCheck] = useState(null);
  const [validatingCompose, setValidatingCompose] = useState(false);

  // Step 2 fields
  const [appName, setAppName] = useState('');
  const [appIdOverride, setAppIdOverride] = useState('');
  const [nodeId, setNodeId] = useState('local');
  const [domain, setDomain] = useState('');
  const [containerPort, setContainerPort] = useState('80');
  const [tlsEnabled, setTlsEnabled] = useState(false);
  const [forceHttps, setForceHttps] = useState(true);
  const [tlsCertPath, setTlsCertPath] = useState('');
  const [tlsKeyPath, setTlsKeyPath] = useState('');
  const [registryId, setRegistryId] = useState('');
  const [envRows, setEnvRows] = useState([]);
  const [volumeRows, setVolumeRows] = useState([]);

  // Step 3 fields
  const [cpus, setCpus] = useState('1');
  const [memoryMb, setMemoryMb] = useState('512');
  const [pidsLimit, setPidsLimit] = useState('256');
  const [healthPath, setHealthPath] = useState('/');

  const [submitting, setSubmitting] = useState(false);
  const [progressNote, setProgressNote] = useState('');
  const [error, setError] = useState('');
  const [createdDraftApp, setCreatedDraftApp] = useState(null);

  useEffect(() => {
    if (open) {
      setStep(1);
      setSourceMode(initialSourceMode || 'image');
      setError('');
      setProgressNote('');
      setCreatedDraftApp(null);
    }
  }, [open, initialSourceMode]);

  useEffect(() => {
    if (nodes && nodes.length > 0) {
      const exists = nodes.some((n) => n.id === nodeId);
      if (!exists) {
        const localNode = nodes.find((n) => n.is_local) || nodes[0];
        if (localNode?.id) setNodeId(localNode.id);
      }
    }
  }, [nodes, nodeId]);

  if (!open) return null;

  const effectiveDeployMode = sourceMode === 'template' ? 'image' : sourceMode;
  const computedAppId = (appIdOverride.trim() || slugifyAppId(appName) || 'my-docker-app');

  const applyTemplate = (tpl) => {
    setSelectedTemplateId(tpl.id);
    setImage(tpl.image || '');
    setCommandText(Array.isArray(tpl.command) ? tpl.command.join(' ') : '');
    setContainerPort(String(tpl.container_port || 80));
    setHealthPath(tpl.health_path || '');
    setCpus(String(tpl.limits?.cpus ?? 1));
    setMemoryMb(String(tpl.limits?.memory_mb ?? 512));
    setPidsLimit(String(tpl.limits?.pids_limit ?? 256));
    if (!appName.trim()) {
      setAppName(tpl.name || tpl.id);
    }
    const baseSlug = slugifyAppId(appName.trim() || tpl.id) || tpl.id;
    setEnvRows(
      (tpl.env_defaults || []).map((ev, idx) => ({
        uid: `tpl-env-${idx}`,
        key: ev.key || '',
        value: ev.value || '',
        is_secret: Boolean(ev.is_secret),
      })),
    );
    setVolumeRows(
      (tpl.volumes || []).map((vol, idx) => ({
        uid: `tpl-vol-${idx}`,
        source: `hp_${baseSlug}_${sanitizeVolumeSuffix(vol.name)}`,
        target: vol.target || '/data',
        read_only: Boolean(vol.read_only),
      })),
    );
    setError('');
  };

  const handleValidateCompose = async () => {
    setValidatingCompose(true);
    setComposeCheck(null);
    setError('');
    try {
      const res = await host.apiFetch(`${API_BASE}/validate/compose`, {
        method: 'POST',
        body: JSON.stringify({ compose_yaml: composeYaml }),
      });
      setComposeCheck({
        valid: Boolean(res?.valid),
        services: Array.isArray(res?.services) ? res.services : [],
        violations: Array.isArray(res?.violations) ? res.violations : [],
        message: res?.message || 'Compose YAML is compliant.',
      });
    } catch (err) {
      const body = err?.body;
      if (body && typeof body === 'object' && (Array.isArray(body.violations) || body.valid === false)) {
        setComposeCheck({
          valid: false,
          services: Array.isArray(body.services) ? body.services : [],
          violations: Array.isArray(body.violations)
            ? body.violations
            : [extractErrorMessage(err, 'Compose YAML failed validation.')],
          message: body.message || extractErrorMessage(err, 'Compose validation failed.'),
        });
      } else {
        setComposeCheck({
          valid: false,
          services: [],
          violations: [extractErrorMessage(err, 'Compose YAML validation failed.')],
          message: 'Compose YAML validation failed.',
        });
      }
    } finally {
      setValidatingCompose(false);
    }
  };

  const handleNext = () => {
    setError('');
    if (step === 1) {
      if (sourceMode === 'image' && !image.trim()) {
        setError('Please enter an OCI container image (e.g. nginx:1.27-alpine).');
        return;
      }
      if (sourceMode === 'dockerfile' && !gitUrl.trim()) {
        setError('Please enter a Git repository URL for Dockerfile builds.');
        return;
      }
      if (sourceMode === 'compose' && !composeYaml.trim()) {
        setError('Please provide a Compose YAML definition.');
        return;
      }
      if (sourceMode === 'template' && !selectedTemplateId) {
        setError('Please select a 1-Click Template to continue.');
        return;
      }
      setStep(2);
      return;
    }
    if (step === 2) {
      if (!appName.trim()) {
        setError('App Name is required.');
        return;
      }
      if (tlsEnabled && !domain.trim()) {
        setError('Primary Domain is required when TLS is enabled.');
        return;
      }
      setStep(3);
    }
  };

  const handleCreateAndDeploy = async () => {
    setError('');
    setCreatedDraftApp(null);
    const trimmedName = appName.trim();
    if (!trimmedName) {
      setError('App Name is required.');
      return;
    }

    const finalId = appIdOverride.trim() || slugifyAppId(trimmedName);
    const parsedPort = Number.parseInt(containerPort, 10) || 80;
    const parsedCpus = Number.parseFloat(cpus) || 1.0;
    const parsedMem = Number.parseInt(memoryMb, 10) || 512;
    const parsedPids = Number.parseInt(pidsLimit, 10) || 256;

    const cleanEnv = envRows
      .filter((r) => r.key.trim())
      .map((r) => ({
        key: r.key.trim(),
        value: r.value,
        is_secret: Boolean(r.is_secret),
      }));

    const cleanVolumes = volumeRows
      .filter((v) => v.source.trim() && v.target.trim())
      .map((v) => {
        let src = v.source.trim();
        if (!src.startsWith('/') && finalId) {
          const prefix = `hp_${finalId}_`;
          const hasValidScopedName =
            src.startsWith(prefix) && RE_VOLUME_SUFFIX.test(src.slice(prefix.length));
          if (!hasValidScopedName) {
            src = `${prefix}${sanitizeVolumeSuffix(src)}`;
          }
        }
        return {
          source: src,
          target: v.target.trim(),
          read_only: Boolean(v.read_only),
        };
      });

    const payload = {
      ...(appIdOverride.trim() ? { id: appIdOverride.trim() } : {}),
      name: trimmedName,
      node_id: nodeId || 'local',
      deploy_mode: effectiveDeployMode,
      container_port: parsedPort,
      limits: {
        cpus: parsedCpus,
        memory_mb: parsedMem,
        pids_limit: parsedPids,
      },
      ...(domain.trim() ? { domain: domain.trim() } : {}),
      ...(tlsEnabled
        ? {
            tls_enabled: true,
            force_https: forceHttps,
            ...(tlsCertPath.trim() ? { tls_cert_path: tlsCertPath.trim() } : {}),
            ...(tlsKeyPath.trim() ? { tls_key_path: tlsKeyPath.trim() } : {}),
          }
        : { tls_enabled: false, force_https: false }),
      ...(healthPath.trim() ? { health_path: healthPath.trim() } : {}),
      ...(registryId ? { registry_id: registryId } : {}),
      ...(cleanEnv.length > 0 ? { env: cleanEnv } : {}),
      ...(cleanVolumes.length > 0 ? { volumes: cleanVolumes } : {}),
    };

    if (sourceMode === 'template' && selectedTemplateId) {
      payload.template_id = selectedTemplateId;
      if (image.trim()) payload.image = image.trim();
      const cmdArgv = parseArgv(commandText);
      if (cmdArgv.length > 0) payload.command = cmdArgv;
    } else if (effectiveDeployMode === 'image') {
      payload.image = image.trim();
      const cmdArgv = parseArgv(commandText);
      if (cmdArgv.length > 0) payload.command = cmdArgv;
    } else if (effectiveDeployMode === 'dockerfile') {
      payload.git_url = gitUrl.trim();
      if (gitRef.trim()) payload.git_ref = gitRef.trim();
      if (dockerfilePath.trim()) payload.dockerfile_path = dockerfilePath.trim();
      if (contextDir.trim()) payload.context_dir = contextDir.trim();
    } else if (effectiveDeployMode === 'compose') {
      payload.compose_yaml = composeYaml;
    }

    setSubmitting(true);
    setProgressNote('Creating application specification…');
    let createdApp = null;
    try {
      const createRes = await host.apiFetch(`${API_BASE}/apps`, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      createdApp = createRes?.app || createRes;
      setCreatedDraftApp(createdApp);
    } catch (err) {
      setSubmitting(false);
      setProgressNote('');
      setError(extractErrorMessage(err, 'Failed to create Docker application.'));
      return;
    }

    setProgressNote(`Deploying ${createdApp.name || createdApp.id} to ${createdApp.node_id || nodeId}…`);
    try {
      const deployRes = await host.apiFetch(
        `${API_BASE}/apps/${encodeURIComponent(createdApp.id)}/deploy`,
        {
          method: 'POST',
          body: JSON.stringify({}),
        },
      );
      const finalApp = deployRes?.app || createdApp;
      setSubmitting(false);
      setProgressNote('');
      await onCreatedAndDeployed(finalApp);
    } catch (err) {
      setSubmitting(false);
      setProgressNote('');
      setError(
        `App "${createdApp.name}" was created, but deployment failed: ${extractErrorMessage(err, 'Deploy error.')}`,
      );
    }
  };

  const nodeOptions =
    Array.isArray(nodes) && nodes.length > 0
      ? nodes
      : [{ id: 'local', hostname: 'local', status: 'online', is_local: true }];

  const stepLabels = [
    { num: 1, label: 'Source' },
    { num: 2, label: 'Networking & Env' },
    { num: 3, label: 'Resources & Deploy' },
  ];

  return h(
    'div',
    {
      className: 'hp-da-overlay',
      role: 'dialog',
      'aria-modal': 'true',
      'aria-label': 'Deploy Docker App',
      'data-testid': 'docker-deploy-wizard',
    },
    h('div', { className: 'hp-da-backdrop', onClick: submitting ? undefined : onClose }),
    h(
      'div',
      { className: 'hp-da-drawer' },
      // Drawer Header
      h(
        'div',
        { className: 'hp-da-drawer-head' },
        h(
          'div',
          null,
          h('h3', { className: 'hp-da-section-title' }, 'Deploy Docker App'),
          h(
            'p',
            { className: 'hp-da-muted', style: { margin: '2px 0 0' } },
            `Step ${step} of 3 — ${stepLabels[step - 1].label}`,
          ),
        ),
        h(
          'button',
          {
            type: 'button',
            className: 'hp-da-btn hp-da-btn-ghost hp-da-btn-xs',
            'aria-label': 'Close deploy wizard',
            disabled: submitting,
            onClick: onClose,
          },
          icons.close(16),
        ),
      ),
      // Stepper strip
      h(
        'div',
        {
          style: {
            display: 'grid',
            gridTemplateColumns: 'repeat(3, minmax(0, 1fr))',
            gap: 8,
            padding: '12px 22px',
            borderBottom: '1px solid var(--hp-border)',
            background: 'var(--hp-elevated)',
          },
        },
        ...stepLabels.map((s) => {
          const active = s.num === step;
          const done = s.num < step;
          return h(
            'button',
            {
              key: s.num,
              type: 'button',
              disabled: submitting,
              onClick: () => {
                if (s.num < step) setStep(s.num);
              },
              style: {
                display: 'flex',
                alignItems: 'center',
                gap: 8,
                padding: '6px 10px',
                borderRadius: 8,
                border: active
                  ? '1px solid var(--hp-accent-border)'
                  : '1px solid transparent',
                background: active ? 'var(--hp-accent-soft)' : 'transparent',
                color: active ? 'var(--hp-accent-text)' : 'var(--hp-text-secondary)',
                fontSize: 12,
                fontWeight: 500,
                cursor: s.num < step ? 'pointer' : 'default',
              },
            },
            h(
              'span',
              {
                className: 'hp-num',
                style: {
                  width: 20,
                  height: 20,
                  borderRadius: 9999,
                  display: 'inline-flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontSize: 11,
                  fontWeight: 600,
                  background: active
                    ? 'var(--hp-accent)'
                    : done
                      ? 'rgba(5, 150, 105, 0.16)'
                      : 'var(--hp-subtle)',
                  color: active ? '#fff' : done ? 'var(--hp-accent-emerald)' : 'var(--hp-text-secondary)',
                },
              },
              done ? icons.check(11) : String(s.num),
            ),
            h('span', { style: { overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } }, s.label),
          );
        }),
      ),
      // Drawer Body
      h(
        'div',
        { className: 'hp-da-drawer-body hp-da-stack' },
        error &&
          h(
            'div',
            { className: 'hp-da-banner hp-da-banner-rose', role: 'alert' },
            h('div', null, error),
            createdDraftApp &&
              h(
                'div',
                { style: { marginTop: 8 } },
                h(
                  'button',
                  {
                    type: 'button',
                    className: 'hp-da-btn hp-da-btn-xs',
                    onClick: () => onCreatedAndDeployed(createdDraftApp),
                  },
                  'Open Created App',
                ),
              ),
          ),
        progressNote &&
          h(
            'div',
            { className: 'hp-da-banner hp-da-banner-emerald', role: 'status' },
            progressNote,
          ),

        // STEP 1 — SOURCE
        step === 1 &&
          h(
            'div',
            { className: 'hp-da-stack' },
            h(
              'div',
              { className: 'hp-da-grid-2' },
              ...[
                { id: 'image', title: 'Image', desc: 'Pull any public or private OCI image' },
                { id: 'dockerfile', title: 'Dockerfile', desc: 'Build directly from a Git repository' },
                { id: 'compose', title: 'Compose', desc: 'Multi-service Compose YAML stack' },
                { id: 'template', title: '1-Click Template', desc: 'Curated hardened starter catalog' },
              ].map((m) =>
                h(
                  'button',
                  {
                    key: m.id,
                    type: 'button',
                    'aria-pressed': sourceMode === m.id,
                    className: `hp-da-mode-card ${sourceMode === m.id ? 'hp-da-mode-card-active' : ''}`.trim(),
                    onClick: () => {
                      setSourceMode(m.id);
                      setError('');
                    },
                  },
                  h('span', { style: { fontWeight: 600, fontSize: 13, color: 'var(--hp-text-strong)' } }, m.title),
                  h('span', { className: 'hp-da-muted' }, m.desc),
                ),
              ),
            ),

            sourceMode === 'image' &&
              h(
                'div',
                { className: 'hp-da-stack-sm' },
                h(
                  'div',
                  null,
                  h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-image' }, 'OCI Image Reference'),
                  h('input', {
                    id: 'da-wiz-image',
                    className: 'hp-da-input hp-da-mono',
                    placeholder: 'nginx:1.27-alpine',
                    value: image,
                    onChange: (e) => setImage(e.target.value),
                  }),
                ),
                h(
                  'div',
                  null,
                  h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-cmd' }, 'Custom Command (optional)'),
                  h('input', {
                    id: 'da-wiz-cmd',
                    className: 'hp-da-input hp-da-mono',
                    placeholder: 'e.g. server /data --console-address :9001',
                    value: commandText,
                    onChange: (e) => setCommandText(e.target.value),
                  }),
                ),
              ),

            sourceMode === 'dockerfile' &&
              h(
                'div',
                { className: 'hp-da-stack-sm' },
                h(
                  'div',
                  null,
                  h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-git-url' }, 'Git Repository URL'),
                  h('input', {
                    id: 'da-wiz-git-url',
                    className: 'hp-da-input hp-da-mono',
                    placeholder: 'https://github.com/org/service.git',
                    value: gitUrl,
                    onChange: (e) => setGitUrl(e.target.value),
                  }),
                ),
                h(
                  'div',
                  { className: 'hp-da-grid-3' },
                  h(
                    'div',
                    null,
                    h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-git-ref' }, 'Branch / Ref'),
                    h('input', {
                      id: 'da-wiz-git-ref',
                      className: 'hp-da-input hp-da-mono',
                      value: gitRef,
                      onChange: (e) => setGitRef(e.target.value),
                    }),
                  ),
                  h(
                    'div',
                    null,
                    h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-df-path' }, 'Dockerfile Path'),
                    h('input', {
                      id: 'da-wiz-df-path',
                      className: 'hp-da-input hp-da-mono',
                      value: dockerfilePath,
                      onChange: (e) => setDockerfilePath(e.target.value),
                    }),
                  ),
                  h(
                    'div',
                    null,
                    h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-ctx-dir' }, 'Context Directory'),
                    h('input', {
                      id: 'da-wiz-ctx-dir',
                      className: 'hp-da-input hp-da-mono',
                      value: contextDir,
                      onChange: (e) => setContextDir(e.target.value),
                    }),
                  ),
                ),
              ),

            sourceMode === 'compose' &&
              h(
                'div',
                { className: 'hp-da-stack-sm' },
                h(
                  'div',
                  { className: 'hp-da-between' },
                  h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-compose', style: { marginBottom: 0 } }, 'Compose YAML'),
                  h(
                    'button',
                    {
                      type: 'button',
                      className: 'hp-da-btn hp-da-btn-sm',
                      disabled: validatingCompose,
                      onClick: handleValidateCompose,
                    },
                    icons.check(13),
                    validatingCompose ? 'Validating…' : 'Validate YAML',
                  ),
                ),
                h('textarea', {
                  id: 'da-wiz-compose',
                  className: 'hp-da-textarea hp-da-mono',
                  value: composeYaml,
                  onChange: (e) => {
                    setComposeYaml(e.target.value);
                    setComposeCheck(null);
                  },
                }),
                composeCheck &&
                  (composeCheck.valid
                    ? h(
                        'div',
                        {
                          className: 'hp-da-banner hp-da-banner-emerald',
                          role: 'status',
                          'data-testid': 'compose-validation-result',
                        },
                        h(
                          'div',
                          { className: 'hp-da-row', style: { fontWeight: 600, color: 'var(--hp-accent-emerald)' } },
                          icons.check(14),
                          'Compliant Compose YAML',
                        ),
                        h('div', { className: 'hp-da-muted', style: { marginTop: 4 } }, composeCheck.message),
                        composeCheck.services.length > 0 &&
                          h(
                            'div',
                            { className: 'hp-da-row', style: { marginTop: 8, gap: 6 } },
                            ...composeCheck.services.map((svc) =>
                              h('span', { key: svc, className: 'hp-da-pill hp-da-mono' }, svc),
                            ),
                          ),
                      )
                    : h(
                        'div',
                        {
                          className: 'hp-da-banner hp-da-banner-rose',
                          role: 'alert',
                          'data-testid': 'compose-validation-result',
                        },
                        h(
                          'div',
                          { className: 'hp-da-row', style: { fontWeight: 600, color: 'var(--hp-accent-rose)' } },
                          icons.alert(14),
                          'Compose Security Policy Violations',
                        ),
                        h(
                          'ul',
                          { style: { margin: '8px 0 0', paddingLeft: 18, fontSize: 12 } },
                          ...(composeCheck.violations || []).map((v, i) =>
                            h('li', { key: i, style: { marginBottom: 4 } }, v),
                          ),
                        ),
                      )),
              ),

            sourceMode === 'template' &&
              h(
                'div',
                { className: 'hp-da-stack-sm' },
                h('div', { className: 'hp-da-muted' }, 'Select a curated, rootless-compliant 1-click container template:'),
                templates.length === 0
                  ? h('div', { className: 'hp-da-subcard hp-da-muted' }, 'No templates available.')
                  : h(
                      'div',
                      { className: 'hp-da-grid-2', 'data-testid': 'docker-templates-grid' },
                      ...templates.map((tpl) => {
                        const isSel = selectedTemplateId === tpl.id;
                        return h(
                          'button',
                          {
                            key: tpl.id,
                            type: 'button',
                            'aria-pressed': isSel,
                            'data-testid': `template-card-${tpl.id}`,
                            className: `hp-da-mode-card ${isSel ? 'hp-da-mode-card-active' : ''}`.trim(),
                            onClick: () => applyTemplate(tpl),
                          },
                          h(
                            'div',
                            { className: 'hp-da-between', style: { width: '100%' } },
                            h(
                              'span',
                              { style: { fontWeight: 600, fontSize: 13, color: 'var(--hp-text-strong)' } },
                              tpl.name,
                            ),
                            h('span', { className: 'hp-da-pill' }, tpl.category),
                          ),
                          h(
                            'span',
                            { className: 'hp-da-mono', style: { fontSize: 11, color: 'var(--hp-accent-text)' } },
                            tpl.image,
                          ),
                          h('span', { className: 'hp-da-muted', style: { lineHeight: 1.4 } }, tpl.description),
                          h(
                            'div',
                            { className: 'hp-da-row hp-num', style: { fontSize: 11, color: 'var(--hp-text-secondary)', marginTop: 4 } },
                            h('span', null, `Port :${tpl.container_port}`),
                            h('span', null, '·'),
                            h('span', null, `${tpl.limits?.cpus ?? 1} vCPU`),
                            h('span', null, '·'),
                            h('span', null, `${tpl.limits?.memory_mb ?? 512} MB`),
                          ),
                        );
                      }),
                    ),
              ),
          ),

        // STEP 2 — DOMAIN, NETWORKING & ENVIRONMENT
        step === 2 &&
          h(
            'div',
            { className: 'hp-da-stack' },
            h(
              'div',
              { className: 'hp-da-grid-2' },
              h(
                'div',
                null,
                h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-name' }, 'App Name'),
                h('input', {
                  id: 'da-wiz-name',
                  className: 'hp-da-input',
                  placeholder: 'e.g. Storefront API',
                  value: appName,
                  onChange: (e) => setAppName(e.target.value),
                }),
              ),
              h(
                'div',
                null,
                h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-id' }, 'App ID (optional slug)'),
                h('input', {
                  id: 'da-wiz-id',
                  className: 'hp-da-input hp-da-mono',
                  placeholder: computedAppId,
                  value: appIdOverride,
                  onChange: (e) => setAppIdOverride(e.target.value),
                }),
              ),
            ),

            h(
              'div',
              { className: 'hp-da-grid-3' },
              h(
                'div',
                null,
                h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-node' }, 'Target Node'),
                h(
                  'select',
                  {
                    id: 'da-wiz-node',
                    className: 'hp-da-select',
                    value: nodeId,
                    onChange: (e) => setNodeId(e.target.value),
                  },
                  ...nodeOptions.map((n) =>
                    h(
                      'option',
                      { key: n.id, value: n.id },
                      `${n.hostname || n.id} (${n.status || 'online'})`,
                    ),
                  ),
                ),
              ),
              h(
                'div',
                null,
                h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-domain' }, 'Primary Domain'),
                h('input', {
                  id: 'da-wiz-domain',
                  className: 'hp-da-input hp-da-mono',
                  placeholder: 'app.example.com',
                  value: domain,
                  onChange: (e) => setDomain(e.target.value),
                }),
              ),
              h(
                'div',
                null,
                h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-port' }, 'Container Port'),
                h('input', {
                  id: 'da-wiz-port',
                  type: 'number',
                  min: 1,
                  max: 65535,
                  className: 'hp-da-input hp-da-mono',
                  value: containerPort,
                  onChange: (e) => setContainerPort(e.target.value),
                }),
              ),
            ),

            // Networking & TLS
            h(
              'div',
              { className: 'hp-da-subcard hp-da-stack-sm' },
              h(
                'div',
                { className: 'hp-da-between', style: { gap: 12 } },
                h(
                  'label',
                  { style: { display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13, cursor: 'pointer' } },
                  h('input', {
                    type: 'checkbox',
                    checked: tlsEnabled,
                    onChange: (e) => setTlsEnabled(e.target.checked),
                  }),
                  'Enable TLS / HTTPS',
                ),
                h(
                  'span',
                  { className: 'hp-da-pill hp-da-pill-accent' },
                  'WebSocket upgrade proxy enabled automatically',
                ),
              ),
              tlsEnabled &&
                h(
                  'div',
                  { className: 'hp-da-stack-sm', style: { paddingTop: 6, borderTop: '1px solid var(--hp-border)' } },
                  h(
                    'label',
                    { style: { display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 12, cursor: 'pointer' } },
                    h('input', {
                      type: 'checkbox',
                      checked: forceHttps,
                      onChange: (e) => setForceHttps(e.target.checked),
                    }),
                    'Force HTTP → HTTPS Redirect',
                  ),
                  h(
                    'div',
                    { className: 'hp-da-grid-2' },
                    h(
                      'div',
                      null,
                      h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-cert' }, 'TLS Cert Path (optional)'),
                      h('input', {
                        id: 'da-wiz-cert',
                        className: 'hp-da-input hp-da-mono',
                        placeholder: '/etc/letsencrypt/live/.../fullchain.pem',
                        value: tlsCertPath,
                        onChange: (e) => setTlsCertPath(e.target.value),
                      }),
                    ),
                    h(
                      'div',
                      null,
                      h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-key' }, 'TLS Key Path (optional)'),
                      h('input', {
                        id: 'da-wiz-key',
                        className: 'hp-da-input hp-da-mono',
                        placeholder: '/etc/letsencrypt/live/.../privkey.pem',
                        value: tlsKeyPath,
                        onChange: (e) => setTlsKeyPath(e.target.value),
                      }),
                    ),
                  ),
                ),
            ),

            // Registry Selector
            h(
              'div',
              null,
              h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-registry' }, 'Private Registry (optional)'),
              h(
                'select',
                {
                  id: 'da-wiz-registry',
                  className: 'hp-da-select',
                  value: registryId,
                  onChange: (e) => setRegistryId(e.target.value),
                },
                h('option', { value: '' }, 'None — Public Registry'),
                ...registries.map((r) =>
                  h('option', { key: r.id, value: r.id }, `${r.name || r.server} (${r.server})`),
                ),
              ),
            ),

            // Environment Variables Editor
            h(
              'div',
              { className: 'hp-da-stack-xs' },
              h(
                'div',
                { className: 'hp-da-between' },
                h('span', { className: 'hp-da-label', style: { marginBottom: 0 } }, 'Environment Variables'),
                h(
                  'button',
                  {
                    type: 'button',
                    className: 'hp-da-btn hp-da-btn-xs',
                    onClick: () =>
                      setEnvRows((prev) => [
                        ...prev,
                        { uid: `env-${Date.now()}-${prev.length}`, key: '', value: '', is_secret: false },
                      ]),
                  },
                  icons.plus(12),
                  'Add Variable',
                ),
              ),
              envRows.length === 0
                ? h('div', { className: 'hp-da-muted' }, 'No environment variables added.')
                : h(
                    'div',
                    { className: 'hp-da-stack-xs' },
                    ...envRows.map((row, idx) =>
                      h(
                        'div',
                        {
                          key: row.uid,
                          style: {
                            display: 'grid',
                            gridTemplateColumns: '1fr 1.2fr auto auto',
                            gap: 8,
                            alignItems: 'center',
                          },
                        },
                        h('input', {
                          className: 'hp-da-input hp-da-mono',
                          placeholder: 'KEY',
                          'aria-label': `Env key ${idx + 1}`,
                          value: row.key,
                          onChange: (e) =>
                            setEnvRows((prev) =>
                              prev.map((r, i) => (i === idx ? { ...r, key: e.target.value } : r)),
                            ),
                        }),
                        h('input', {
                          type: row.is_secret ? 'password' : 'text',
                          className: 'hp-da-input hp-da-mono',
                          placeholder: row.is_secret ? 'Encrypted value' : 'Value',
                          'aria-label': `Env value ${idx + 1}`,
                          value: row.value,
                          onChange: (e) =>
                            setEnvRows((prev) =>
                              prev.map((r, i) => (i === idx ? { ...r, value: e.target.value } : r)),
                            ),
                        }),
                        h(
                          'label',
                          { style: { display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 12 } },
                          h('input', {
                            type: 'checkbox',
                            checked: row.is_secret,
                            onChange: (e) =>
                              setEnvRows((prev) =>
                                prev.map((r, i) =>
                                  i === idx ? { ...r, is_secret: e.target.checked } : r,
                                ),
                              ),
                          }),
                          'Secret',
                        ),
                        h(
                          'button',
                          {
                            type: 'button',
                            className: 'hp-da-btn hp-da-btn-ghost hp-da-btn-xs',
                            'aria-label': `Remove env row ${idx + 1}`,
                            onClick: () => setEnvRows((prev) => prev.filter((_, i) => i !== idx)),
                          },
                          icons.trash(13),
                        ),
                      ),
                    ),
                  ),
            ),

            // Volume Mounts Editor
            h(
              'div',
              { className: 'hp-da-stack-xs' },
              h(
                'div',
                { className: 'hp-da-between' },
                h('span', { className: 'hp-da-label', style: { marginBottom: 0 } }, 'Volume Mounts'),
                h(
                  'button',
                  {
                    type: 'button',
                    className: 'hp-da-btn hp-da-btn-xs',
                    onClick: () =>
                      setVolumeRows((prev) => [
                        ...prev,
                        {
                          uid: `vol-${Date.now()}-${prev.length}`,
                          source: `hp_${computedAppId}_data`,
                          target: '/data',
                          read_only: false,
                        },
                      ]),
                  },
                  icons.plus(12),
                  'Add Volume',
                ),
              ),
              volumeRows.length === 0
                ? h('div', { className: 'hp-da-muted' }, 'No persistent volumes attached.')
                : h(
                    'div',
                    { className: 'hp-da-stack-xs' },
                    ...volumeRows.map((row, idx) =>
                      h(
                        'div',
                        {
                          key: row.uid,
                          style: {
                            display: 'grid',
                            gridTemplateColumns: '1fr 1fr auto auto',
                            gap: 8,
                            alignItems: 'center',
                          },
                        },
                        h('input', {
                          className: 'hp-da-input hp-da-mono',
                          placeholder: `hp_${computedAppId}_data`,
                          'aria-label': `Volume source ${idx + 1}`,
                          value: row.source,
                          onChange: (e) =>
                            setVolumeRows((prev) =>
                              prev.map((r, i) => (i === idx ? { ...r, source: e.target.value } : r)),
                            ),
                        }),
                        h('input', {
                          className: 'hp-da-input hp-da-mono',
                          placeholder: '/data',
                          'aria-label': `Volume target ${idx + 1}`,
                          value: row.target,
                          onChange: (e) =>
                            setVolumeRows((prev) =>
                              prev.map((r, i) => (i === idx ? { ...r, target: e.target.value } : r)),
                            ),
                        }),
                        h(
                          'label',
                          { style: { display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 12 } },
                          h('input', {
                            type: 'checkbox',
                            checked: row.read_only,
                            onChange: (e) =>
                              setVolumeRows((prev) =>
                                prev.map((r, i) =>
                                  i === idx ? { ...r, read_only: e.target.checked } : r,
                                ),
                              ),
                          }),
                          'RO',
                        ),
                        h(
                          'button',
                          {
                            type: 'button',
                            className: 'hp-da-btn hp-da-btn-ghost hp-da-btn-xs',
                            'aria-label': `Remove volume row ${idx + 1}`,
                            onClick: () => setVolumeRows((prev) => prev.filter((_, i) => i !== idx)),
                          },
                          icons.trash(13),
                        ),
                      ),
                    ),
                  ),
            ),
          ),

        // STEP 3 — RESOURCES & DEPLOY
        step === 3 &&
          h(
            'div',
            { className: 'hp-da-stack' },
            h(
              'div',
              { className: 'hp-da-grid-3' },
              h(
                'div',
                null,
                h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-cpus' }, 'CPU Cores'),
                h('input', {
                  id: 'da-wiz-cpus',
                  type: 'number',
                  step: '0.1',
                  min: '0.1',
                  max: '64',
                  className: 'hp-da-input hp-da-mono',
                  value: cpus,
                  onChange: (e) => setCpus(e.target.value),
                }),
              ),
              h(
                'div',
                null,
                h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-mem' }, 'Memory (MB)'),
                h('input', {
                  id: 'da-wiz-mem',
                  type: 'number',
                  min: '32',
                  max: '65536',
                  className: 'hp-da-input hp-da-mono',
                  value: memoryMb,
                  onChange: (e) => setMemoryMb(e.target.value),
                }),
              ),
              h(
                'div',
                null,
                h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-pids' }, 'PID Limit'),
                h('input', {
                  id: 'da-wiz-pids',
                  type: 'number',
                  min: '16',
                  max: '4096',
                  className: 'hp-da-input hp-da-mono',
                  value: pidsLimit,
                  onChange: (e) => setPidsLimit(e.target.value),
                }),
              ),
            ),
            h(
              'div',
              null,
              h('label', { className: 'hp-da-label', htmlFor: 'da-wiz-health' }, 'Healthcheck Path'),
              h('input', {
                id: 'da-wiz-health',
                className: 'hp-da-input hp-da-mono',
                placeholder: '/healthz',
                value: healthPath,
                onChange: (e) => setHealthPath(e.target.value),
              }),
            ),
            // Summary card
            h(
              'div',
              { className: 'hp-da-subcard hp-da-stack-xs', 'data-testid': 'wizard-deploy-summary' },
              h(
                'div',
                { style: { fontWeight: 600, fontSize: 13, color: 'var(--hp-text-strong)', marginBottom: 4 } },
                'Deployment Summary',
              ),
              ...[
                ['Application', `${appName || '—'} (${computedAppId})`],
                ['Mode', `${modeLabel(effectiveDeployMode)}${selectedTemplateId ? ` · Template ${selectedTemplateId}` : ''}`],
                [
                  'Source',
                  effectiveDeployMode === 'image'
                    ? image
                    : effectiveDeployMode === 'dockerfile'
                      ? `${gitUrl} (${gitRef})`
                      : 'Compose YAML stack',
                ],
                ['Node & Port', `${nodeId} · Container :${containerPort}`],
                [
                  'Domain & Routing',
                  domain.trim()
                    ? `${domain.trim()} · ${tlsEnabled ? 'HTTPS (TLS)' : 'HTTP'} · WebSockets auto`
                    : 'Localhost only (no public domain)',
                ],
                ['Quotas', `${cpus} vCPU · ${memoryMb} MB RAM · ${pidsLimit} PIDs`],
                [
                  'Config',
                  `${envRows.filter((r) => r.key.trim()).length} env var(s) · ${volumeRows.filter((v) => v.source.trim()).length} volume(s)`,
                ],
              ].map(([k, v]) =>
                h(
                  'div',
                  { key: k, className: 'hp-da-between', style: { fontSize: 12.5, padding: '3px 0' } },
                  h('span', { className: 'hp-da-muted' }, k),
                  h('span', { className: 'hp-da-mono', style: { color: 'var(--hp-text-strong)' } }, v),
                ),
              ),
            ),
          ),
      ),
      // Drawer Footer
      h(
        'div',
        { className: 'hp-da-drawer-foot' },
        step > 1
          ? h(
              'button',
              {
                type: 'button',
                className: 'hp-da-btn hp-da-btn-sm',
                disabled: submitting,
                onClick: () => {
                  setError('');
                  setStep((s) => Math.max(1, s - 1));
                },
              },
              icons.arrowLeft(13),
              'Back',
            )
          : h(
              'button',
              {
                type: 'button',
                className: 'hp-da-btn hp-da-btn-ghost hp-da-btn-sm',
                disabled: submitting,
                onClick: onClose,
              },
              'Cancel',
            ),
        step < 3
          ? h(
              'button',
              {
                type: 'button',
                className: 'hp-da-btn hp-da-btn-primary hp-da-btn-sm',
                onClick: handleNext,
              },
              'Continue',
              icons.arrowRight(13),
            )
          : h(
              'button',
              {
                type: 'button',
                className: 'hp-da-btn hp-da-btn-primary hp-da-btn-sm',
                disabled: submitting,
                onClick: handleCreateAndDeploy,
              },
              icons.play(13),
              submitting ? 'Deploying…' : 'Create & Deploy',
            ),
      ),
    ),
  );
}

// --- App Detail View (5 Tabs: Overview, Logs, Environment & Secrets, Deployments, Exec Console) ---

function DockerAppDetailView({ React, host, app, onBack, onAppUpdated, onAppDeleted }) {
  const h = React.createElement;
  const { useCallback, useEffect, useMemo, useState } = React;
  const icons = makeIcons(h);

  const [activeTab, setActiveTab] = useState('overview');
  const [busyAction, setBusyAction] = useState('');
  const [banner, setBanner] = useState(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [removeVolumes, setRemoveVolumes] = useState(false);

  // Overview state
  const [liveStatus, setLiveStatus] = useState(null);
  const [liveStats, setLiveStats] = useState(null);
  const [volumesData, setVolumesData] = useState(null);
  const [overviewLoading, setOverviewLoading] = useState(false);

  // Logs state
  const [logTail, setLogTail] = useState('200');
  const [logTimestamps, setLogTimestamps] = useState(false);
  const [logSearch, setLogSearch] = useState('');
  const [autoRefreshLogs, setAutoRefreshLogs] = useState(false);
  const [logsResp, setLogsResp] = useState(null);
  const [logsLoading, setLogsLoading] = useState(false);
  const [logsError, setLogsError] = useState('');

  // Env & Secrets state
  const [envRows, setEnvRows] = useState([]);
  const [envLoading, setEnvLoading] = useState(false);
  const [envSaving, setEnvSaving] = useState(false);
  const [envMessage, setEnvMessage] = useState(null);

  // Deployments state
  const [deployments, setDeployments] = useState([]);
  const [depsLoading, setDepsLoading] = useState(false);
  const [rollingBackId, setRollingBackId] = useState('');

  // Exec Console state
  const [execCmd, setExecCmd] = useState('');
  const [execContainerName, setExecContainerName] = useState('');
  const [execWorkDir, setExecWorkDir] = useState('');
  const [execTimeout, setExecTimeout] = useState('30');
  const [execRunning, setExecRunning] = useState(false);
  const [execOutput, setExecOutput] = useState(null);
  const [execError, setExecError] = useState('');

  const appBase = `${API_BASE}/apps/${encodeURIComponent(app.id)}`;

  const loadOverview = useCallback(async () => {
    setOverviewLoading(true);
    const [st, stats, vols] = await Promise.all([
      host.apiFetch(`${appBase}/status`).catch((e) => ({ __err: e })),
      host.apiFetch(`${appBase}/stats`).catch((e) => ({ __err: e })),
      host.apiFetch(`${appBase}/volumes`).catch((e) => ({ __err: e })),
    ]);
    setLiveStatus(st && !st.__err ? st : { error: extractErrorMessage(st?.__err, '') });
    setLiveStats(stats && !stats.__err ? stats : { error: extractErrorMessage(stats?.__err, '') });
    setVolumesData(vols && !vols.__err ? vols : null);
    setOverviewLoading(false);
  }, [host, appBase]);

  const loadLogs = useCallback(async () => {
    setLogsLoading(true);
    setLogsError('');
    try {
      const q = `tail=${encodeURIComponent(logTail)}${logTimestamps ? '&timestamps=true' : ''}`;
      const res = await host.apiFetch(`${appBase}/logs?${q}`);
      setLogsResp(res);
    } catch (err) {
      setLogsError(extractErrorMessage(err, 'Failed to fetch container logs.'));
    } finally {
      setLogsLoading(false);
    }
  }, [host, appBase, logTail, logTimestamps]);

  const loadEnv = useCallback(async () => {
    setEnvLoading(true);
    try {
      const res = await host.apiFetch(`${appBase}/env`);
      const list = Array.isArray(res?.env) ? res.env : [];
      setEnvRows(
        list.map((e, i) => ({
          uid: e.id || `env-${i}`,
          key: e.key || '',
          value: e.value ?? '',
          is_secret: Boolean(e.is_secret),
        })),
      );
    } catch (err) {
      setEnvMessage({ tone: 'rose', text: extractErrorMessage(err, 'Failed to load env vars.') });
    } finally {
      setEnvLoading(false);
    }
  }, [host, appBase]);

  const loadDeployments = useCallback(async () => {
    setDepsLoading(true);
    try {
      const res = await host.apiFetch(`${appBase}/deployments`);
      setDeployments(Array.isArray(res?.deployments) ? res.deployments : []);
    } catch (err) {
      setBanner({ tone: 'rose', text: extractErrorMessage(err, 'Failed to load deployments.') });
    } finally {
      setDepsLoading(false);
    }
  }, [host, appBase]);

  useEffect(() => {
    if (activeTab === 'overview') void loadOverview();
    if (activeTab === 'logs') void loadLogs();
    if (activeTab === 'env') void loadEnv();
    if (activeTab === 'deployments') void loadDeployments();
    if (activeTab === 'exec' && !liveStatus) void loadOverview();
  }, [activeTab, liveStatus, loadOverview, loadLogs, loadEnv, loadDeployments]);

  useEffect(() => {
    if (activeTab !== 'logs' || !autoRefreshLogs) return undefined;
    const id = setInterval(() => {
      void loadLogs();
    }, 4000);
    return () => clearInterval(id);
  }, [activeTab, autoRefreshLogs, loadLogs]);

  const runLifecycle = async (action) => {
    setBusyAction(action);
    setBanner(null);
    try {
      const endpoint = action === 'deploy' ? `${appBase}/deploy` : `${appBase}/${action}`;
      const res = await host.apiFetch(endpoint, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      if (res?.app) onAppUpdated(res.app);
      setBanner({
        tone: 'emerald',
        text: res?.message || `Action "${action}" completed cleanly.`,
      });
      void loadOverview();
      if (action === 'deploy') void loadDeployments();
    } catch (err) {
      setBanner({ tone: 'rose', text: extractErrorMessage(err, `Failed to ${action} app.`) });
    } finally {
      setBusyAction('');
    }
  };

  const handleDelete = async () => {
    setBusyAction('delete');
    setBanner(null);
    try {
      await host.apiFetch(
        `${appBase}?remove_volumes=${removeVolumes ? 'true' : 'false'}`,
        { method: 'DELETE' },
      );
      onAppDeleted(app.id);
    } catch (err) {
      setBanner({ tone: 'rose', text: extractErrorMessage(err, 'Failed to delete app.') });
      setBusyAction('');
    }
  };

  const handleSaveEnv = async (e) => {
    e.preventDefault();
    setEnvSaving(true);
    setEnvMessage(null);
    try {
      const clean = envRows
        .filter((r) => r.key.trim())
        .map((r) => ({
          key: r.key.trim(),
          value: r.value,
          is_secret: Boolean(r.is_secret),
        }));
      const res = await host.apiFetch(`${appBase}/env`, {
        method: 'PUT',
        body: JSON.stringify({ env: clean }),
      });
      const saved = Array.isArray(res?.env) ? res.env : [];
      setEnvRows(
        saved.map((ev, i) => ({
          uid: ev.id || `env-${i}`,
          key: ev.key || '',
          value: ev.value ?? '',
          is_secret: Boolean(ev.is_secret),
        })),
      );
      setEnvMessage({
        tone: 'emerald',
        text: 'Environment & secrets saved securely. Redeploy to apply to running containers.',
      });
    } catch (err) {
      setEnvMessage({ tone: 'rose', text: extractErrorMessage(err, 'Failed to save environment.') });
    } finally {
      setEnvSaving(false);
    }
  };

  const handleRollback = async (deploymentId) => {
    setRollingBackId(deploymentId);
    setBanner(null);
    try {
      const res = await host.apiFetch(`${appBase}/rollback`, {
        method: 'POST',
        body: JSON.stringify({ deployment_id: deploymentId }),
      });
      if (res?.app) onAppUpdated(res.app);
      setBanner({
        tone: 'emerald',
        text: res?.message || `Rolled back cleanly to release ${deploymentId}.`,
      });
      void loadDeployments();
      void loadOverview();
    } catch (err) {
      setBanner({ tone: 'rose', text: extractErrorMessage(err, 'Rollback failed.') });
    } finally {
      setRollingBackId('');
    }
  };

  const containers = Array.isArray(liveStatus?.containers) ? liveStatus.containers : [];
  const defaultExecContainer = app.container_name || containers[0]?.name || '';
  const effectiveExecContainer = execContainerName.trim() || defaultExecContainer;

  const handleExec = async (e) => {
    e.preventDefault();
    setExecError('');
    const argv = parseArgv(execCmd);
    if (argv.length === 0) {
      setExecError('Enter a command to execute (e.g. ls -la /app).');
      return;
    }
    const needsExplicitContainer =
      !app.container_name ||
      app.deploy_mode === 'compose' ||
      (effectiveExecContainer && effectiveExecContainer !== app.container_name);
    if (!app.container_name && !effectiveExecContainer) {
      setExecError('Select or enter a running target container_name before running Exec.');
      return;
    }
    setExecRunning(true);
    try {
      const payload = {
        command: argv,
        ...(needsExplicitContainer && effectiveExecContainer
          ? { container_name: effectiveExecContainer }
          : {}),
        ...(execWorkDir.trim() ? { work_dir: execWorkDir.trim() } : {}),
        ...(Number.parseInt(execTimeout, 10) > 0
          ? { timeout_seconds: Number.parseInt(execTimeout, 10) }
          : {}),
      };
      const res = await host.apiFetch(`${appBase}/exec`, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setExecOutput(res);
    } catch (err) {
      setExecError(extractErrorMessage(err, 'Command execution failed.'));
    } finally {
      setExecRunning(false);
    }
  };

  const filteredLogLines = useMemo(() => {
    const lines = Array.isArray(logsResp?.lines) ? logsResp.lines : [];
    const q = logSearch.trim().toLowerCase();
    if (!q) return lines;
    return lines.filter((l) => String(l).toLowerCase().includes(q));
  }, [logsResp, logSearch]);

  const primaryStat = Array.isArray(liveStats?.stats) && liveStats.stats.length > 0 ? liveStats.stats[0] : null;
  const detailDomainHref = safeDomainHref(app.domain, app.tls_enabled);

  const tabs = [
    { id: 'overview', label: 'Overview' },
    { id: 'logs', label: 'Logs' },
    { id: 'env', label: 'Environment & Secrets' },
    { id: 'deployments', label: 'Deployments' },
    { id: 'exec', label: 'Exec Console' },
  ];

  return h(
    'div',
    { className: 'hp-da-stack', 'data-testid': 'docker-app-detail' },
    // Top Back + App Header
    h(
      'div',
      { className: 'hp-da-card hp-da-card-pad hp-da-stack-sm' },
      h(
        'div',
        { className: 'hp-da-between' },
        h(
          'div',
          { className: 'hp-da-row' },
          h(
            'button',
            {
              type: 'button',
              className: 'hp-da-btn hp-da-btn-sm',
              onClick: onBack,
            },
            icons.arrowLeft(14),
            'Back to Docker Apps',
          ),
          h(
            'div',
            null,
            h(
              'div',
              { className: 'hp-da-row', style: { gap: 8 } },
              h('h2', { className: 'hp-da-title', style: { fontSize: 18 } }, app.name),
              renderStatusPill(h, app.status),
              h('span', { className: 'hp-da-pill' }, modeLabel(app.deploy_mode)),
            ),
            h(
              'div',
              { className: 'hp-da-row hp-da-muted', style: { marginTop: 3, gap: 10 } },
              h('span', { className: 'hp-da-mono' }, app.id),
              h('span', null, `Node: ${app.node_id || 'local'}`),
              app.domain &&
                (detailDomainHref
                  ? h(
                      'a',
                      {
                        href: detailDomainHref,
                        target: '_blank',
                        rel: 'noopener noreferrer',
                        className: 'hp-da-link hp-da-row',
                        style: { gap: 4, fontSize: 12 },
                      },
                      app.domain,
                      icons.external(11),
                    )
                  : h('span', { className: 'hp-da-mono hp-da-muted' }, app.domain)),
            ),
          ),
        ),
        // Lifecycle Action Controls
        h(
          'div',
          { className: 'hp-da-row', style: { gap: 6 } },
          h(
            'button',
            {
              type: 'button',
              className: 'hp-da-btn hp-da-btn-sm',
              disabled: Boolean(busyAction),
              onClick: () => runLifecycle('start'),
            },
            icons.play(12),
            busyAction === 'start' ? 'Starting…' : 'Start',
          ),
          h(
            'button',
            {
              type: 'button',
              className: 'hp-da-btn hp-da-btn-sm',
              disabled: Boolean(busyAction),
              onClick: () => runLifecycle('stop'),
            },
            icons.stop(12),
            busyAction === 'stop' ? 'Stopping…' : 'Stop',
          ),
          h(
            'button',
            {
              type: 'button',
              className: 'hp-da-btn hp-da-btn-sm',
              disabled: Boolean(busyAction),
              onClick: () => runLifecycle('restart'),
            },
            icons.refresh(12),
            busyAction === 'restart' ? 'Restarting…' : 'Restart',
          ),
          h(
            'button',
            {
              type: 'button',
              className: 'hp-da-btn hp-da-btn-primary hp-da-btn-sm',
              disabled: Boolean(busyAction),
              onClick: () => runLifecycle('deploy'),
            },
            busyAction === 'deploy' ? 'Redeploying…' : 'Redeploy',
          ),
          h(
            'button',
            {
              type: 'button',
              className: 'hp-da-btn hp-da-btn-danger hp-da-btn-sm',
              disabled: Boolean(busyAction),
              onClick: () => setConfirmDelete((v) => !v),
            },
            icons.trash(12),
            'Delete',
          ),
        ),
      ),

      confirmDelete &&
        h(
          'div',
          { className: 'hp-da-banner hp-da-banner-rose hp-da-between', role: 'alert' },
          h(
            'div',
            { className: 'hp-da-row', style: { gap: 14 } },
            h('span', { style: { fontWeight: 600 } }, `Delete "${app.name}" permanently?`),
            h(
              'label',
              { style: { display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, cursor: 'pointer' } },
              h('input', {
                type: 'checkbox',
                checked: removeVolumes,
                onChange: (e) => setRemoveVolumes(e.target.checked),
              }),
              'Also remove persistent volumes',
            ),
          ),
          h(
            'div',
            { className: 'hp-da-row', style: { gap: 8 } },
            h(
              'button',
              {
                type: 'button',
                className: 'hp-da-btn hp-da-btn-xs',
                disabled: busyAction === 'delete',
                onClick: () => setConfirmDelete(false),
              },
              'Cancel',
            ),
            h(
              'button',
              {
                type: 'button',
                className: 'hp-da-btn hp-da-btn-danger hp-da-btn-xs',
                disabled: busyAction === 'delete',
                onClick: handleDelete,
              },
              busyAction === 'delete' ? 'Deleting…' : 'Confirm Delete',
            ),
          ),
        ),

      banner &&
        h(
          'div',
          {
            role: banner.tone === 'rose' ? 'alert' : 'status',
            className: `hp-da-banner ${
              banner.tone === 'rose' ? 'hp-da-banner-rose' : 'hp-da-banner-emerald'
            }`,
          },
          banner.text,
        ),

      // 5 Clean Tabs
      h(
        'div',
        { role: 'tablist', 'aria-label': 'Docker App Sections', className: 'hp-da-tablist' },
        ...tabs.map((t) =>
          h(
            'button',
            {
              key: t.id,
              type: 'button',
              role: 'tab',
              'aria-selected': activeTab === t.id,
              className: `hp-da-tab ${activeTab === t.id ? 'hp-da-tab-active' : ''}`.trim(),
              onClick: () => setActiveTab(t.id),
            },
            t.label,
          ),
        ),
      ),
    ),

    // TAB 1: OVERVIEW
    activeTab === 'overview' &&
      h(
        'div',
        { className: 'hp-da-stack', 'data-testid': 'docker-tab-overview' },
        // Live Stats Strip
        h(
          'div',
          { className: 'hp-da-kpi-grid' },
          h(
            'div',
            { className: 'hp-da-card hp-da-card-pad' },
            h('div', { className: 'hp-da-muted' }, 'CPU Usage'),
            h(
              'div',
              { className: 'hp-num', style: { fontSize: 22, fontWeight: 600, marginTop: 6, color: 'var(--hp-text-strong)' } },
              primaryStat ? `${Number(primaryStat.cpu_percent || 0).toFixed(1)}%` : '—',
            ),
            h('div', { className: 'hp-da-muted hp-num', style: { marginTop: 4 } }, `Limit: ${app.limits?.cpus ?? 1} vCPU`),
          ),
          h(
            'div',
            { className: 'hp-da-card hp-da-card-pad' },
            h('div', { className: 'hp-da-muted' }, 'Memory'),
            h(
              'div',
              { className: 'hp-num', style: { fontSize: 22, fontWeight: 600, marginTop: 6, color: 'var(--hp-text-strong)' } },
              primaryStat ? formatBytes(primaryStat.memory_usage_bytes) : '—',
            ),
            h(
              'div',
              { className: 'hp-da-muted hp-num', style: { marginTop: 4 } },
              primaryStat
                ? `of ${formatBytes(primaryStat.memory_limit_bytes)} (${Number(primaryStat.memory_percent || 0).toFixed(1)}%)`
                : `Limit: ${app.limits?.memory_mb ?? 512} MB`,
            ),
            primaryStat &&
              h(
                'div',
                { className: 'hp-da-progress', style: { marginTop: 8 } },
                h('div', {
                  className: 'hp-da-progress-bar',
                  style: { width: `${Math.min(100, Math.max(0, Number(primaryStat.memory_percent || 0)))}%` },
                }),
              ),
          ),
          h(
            'div',
            { className: 'hp-da-card hp-da-card-pad' },
            h('div', { className: 'hp-da-muted' }, 'Network I/O'),
            h(
              'div',
              { className: 'hp-num', style: { fontSize: 18, fontWeight: 600, marginTop: 8, color: 'var(--hp-text-strong)' } },
              primaryStat
                ? `${formatBytes(primaryStat.net_rx_bytes)} / ${formatBytes(primaryStat.net_tx_bytes)}`
                : '—',
            ),
            h('div', { className: 'hp-da-muted', style: { marginTop: 4 } }, 'RX / TX cumulative'),
          ),
          h(
            'div',
            { className: 'hp-da-card hp-da-card-pad' },
            h('div', { className: 'hp-da-muted' }, 'Active PIDs'),
            h(
              'div',
              { className: 'hp-num', style: { fontSize: 22, fontWeight: 600, marginTop: 6, color: 'var(--hp-text-strong)' } },
              primaryStat ? String(primaryStat.pids ?? 0) : '—',
            ),
            h('div', { className: 'hp-da-muted hp-num', style: { marginTop: 4 } }, `Limit: ${app.limits?.pids_limit ?? 256} PIDs`),
          ),
        ),

        // Live Container Inspection + Config Summary
        h(
          'div',
          { className: 'hp-da-grid-2' },
          h(
            'div',
            { className: 'hp-da-card hp-da-card-pad hp-da-stack-sm' },
            h(
              'div',
              { className: 'hp-da-between' },
              h('h3', { className: 'hp-da-section-title' }, 'Live Containers'),
              h(
                'button',
                {
                  type: 'button',
                  className: 'hp-da-btn hp-da-btn-xs',
                  disabled: overviewLoading,
                  onClick: loadOverview,
                },
                icons.refresh(12),
                overviewLoading ? 'Refreshing…' : 'Refresh',
              ),
            ),
            containers.length === 0
              ? h(
                  'div',
                  { className: 'hp-da-subcard hp-da-muted' },
                  liveStatus?.error
                    ? `Runtime status unavailable: ${liveStatus.error}`
                    : 'No active containers detected for this app yet.',
                )
              : h(
                  'div',
                  { className: 'hp-da-stack-xs' },
                  ...containers.map((c) =>
                    h(
                      'div',
                      { key: c.id || c.name, className: 'hp-da-subcard hp-da-stack-xs' },
                      h(
                        'div',
                        { className: 'hp-da-between' },
                        h('span', { className: 'hp-da-mono', style: { fontWeight: 600, fontSize: 12.5 } }, c.name),
                        renderStatusPill(h, c.running ? 'running' : c.state || 'stopped', c.status || c.state),
                      ),
                      h('div', { className: 'hp-da-muted hp-da-mono' }, c.image),
                      h(
                        'div',
                        { className: 'hp-da-row hp-da-muted hp-num', style: { gap: 10 } },
                        h('span', null, `Health: ${c.health || 'n/a'}`),
                        h('span', null, `Restarts: ${c.restart_count ?? 0}`),
                        Array.isArray(c.ports) && c.ports.length > 0 && h('span', null, c.ports.join(', ')),
                      ),
                    ),
                  ),
                ),
          ),

          h(
            'div',
            { className: 'hp-da-card hp-da-card-pad hp-da-stack-sm' },
            h('h3', { className: 'hp-da-section-title' }, 'Configuration Summary'),
            h(
              'div',
              { className: 'hp-da-subcard hp-da-stack-xs' },
              ...[
                ['Source', app.image || app.git_url || app.compose_project || '—'],
                ['Container Name', app.container_name || app.compose_project || 'Not deployed'],
                [
                  'Port Mapping',
                  app.host_port
                    ? `127.0.0.1:${app.host_port} → :${app.container_port}`
                    : `Container :${app.container_port}`,
                ],
                ['Healthcheck', app.health_path || 'None'],
                ['Active Release', app.active_release_id || 'None'],
                ['Nginx Config', app.nginx_config_path || 'Not provisioned'],
                ['Engine', app.engine || liveStatus?.engine || '—'],
              ].map(([k, v]) =>
                h(
                  'div',
                  { key: k, className: 'hp-da-between', style: { fontSize: 12.5, padding: '3px 0' } },
                  h('span', { className: 'hp-da-muted' }, k),
                  h('span', { className: 'hp-da-mono', style: { color: 'var(--hp-text-strong)' } }, v),
                ),
              ),
            ),
            volumesData &&
              Array.isArray(volumesData.configured) &&
              volumesData.configured.length > 0 &&
              h(
                'div',
                { className: 'hp-da-stack-xs' },
                h('div', { style: { fontSize: 12, fontWeight: 600, color: 'var(--hp-text-strong)' } }, 'Mounted Volumes'),
                ...volumesData.configured.map((v) =>
                  h(
                    'div',
                    { key: v.id || v.target, className: 'hp-da-subcard hp-da-mono', style: { fontSize: 12 } },
                    `${v.source} → ${v.target}${v.read_only ? ' (ro)' : ''}`,
                  ),
                ),
              ),
          ),
        ),
      ),

    // TAB 2: LOGS
    activeTab === 'logs' &&
      h(
        'div',
        { className: 'hp-da-card hp-da-card-pad hp-da-stack-sm', 'data-testid': 'docker-tab-logs' },
        h(
          'div',
          { className: 'hp-da-between' },
          h(
            'div',
            { className: 'hp-da-row' },
            h(
              'select',
              {
                'aria-label': 'Log tail lines',
                className: 'hp-da-select',
                style: { width: 'auto' },
                value: logTail,
                onChange: (e) => setLogTail(e.target.value),
              },
              h('option', { value: '100' }, 'Last 100 lines'),
              h('option', { value: '200' }, 'Last 200 lines'),
              h('option', { value: '500' }, 'Last 500 lines'),
            ),
            h('input', {
              type: 'search',
              'aria-label': 'Filter logs',
              className: 'hp-da-input',
              style: { width: 220 },
              placeholder: 'Filter log lines…',
              value: logSearch,
              onChange: (e) => setLogSearch(e.target.value),
            }),
            h(
              'label',
              { style: { display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, cursor: 'pointer' } },
              h('input', {
                type: 'checkbox',
                checked: logTimestamps,
                onChange: (e) => setLogTimestamps(e.target.checked),
              }),
              'Timestamps',
            ),
          ),
          h(
            'div',
            { className: 'hp-da-row' },
            h(
              'label',
              { style: { display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, cursor: 'pointer' } },
              h('input', {
                type: 'checkbox',
                checked: autoRefreshLogs,
                onChange: (e) => setAutoRefreshLogs(e.target.checked),
              }),
              'Auto-refresh',
            ),
            h(
              'button',
              {
                type: 'button',
                className: 'hp-da-btn hp-da-btn-sm',
                disabled: logsLoading,
                onClick: loadLogs,
              },
              icons.refresh(13),
              logsLoading ? 'Loading…' : 'Refresh',
            ),
          ),
        ),
        logsError && h('div', { className: 'hp-da-banner hp-da-banner-rose', role: 'alert' }, logsError),
        h(
          'pre',
          {
            className: 'hp-terminal hp-da-terminal',
            'data-testid': 'docker-logs-output',
            style: { margin: 0, minHeight: 260, maxHeight: 480, overflowY: 'auto' },
          },
          logsLoading && !logsResp
            ? 'Loading container logs…'
            : filteredLogLines.length === 0
              ? 'No log lines available.'
              : filteredLogLines.join('\n'),
        ),
      ),

    // TAB 3: ENVIRONMENT & SECRETS
    activeTab === 'env' &&
      h(
        'form',
        {
          onSubmit: handleSaveEnv,
          className: 'hp-da-card hp-da-card-pad hp-da-stack-sm',
          'data-testid': 'docker-tab-env',
        },
        h(
          'div',
          { className: 'hp-da-between' },
          h(
            'div',
            null,
            h('h3', { className: 'hp-da-section-title' }, 'Environment & Secrets'),
            h(
              'p',
              { className: 'hp-da-muted', style: { margin: '2px 0 0' } },
              'Encrypted secrets are masked as ********. Leave ******** intact to preserve existing ciphertext.',
            ),
          ),
          h(
            'div',
            { className: 'hp-da-row' },
            h(
              'button',
              {
                type: 'button',
                className: 'hp-da-btn hp-da-btn-sm',
                onClick: () =>
                  setEnvRows((prev) => [
                    ...prev,
                    { uid: `new-${Date.now()}-${prev.length}`, key: '', value: '', is_secret: false },
                  ]),
              },
              icons.plus(13),
              'Add Variable',
            ),
            h(
              'button',
              {
                type: 'submit',
                className: 'hp-da-btn hp-da-btn-primary hp-da-btn-sm',
                disabled: envSaving || envLoading,
              },
              envSaving ? 'Saving…' : 'Save Environment',
            ),
          ),
        ),
        envMessage &&
          h(
            'div',
            {
              role: envMessage.tone === 'rose' ? 'alert' : 'status',
              className: `hp-da-banner ${
                envMessage.tone === 'rose' ? 'hp-da-banner-rose' : 'hp-da-banner-emerald'
              }`,
            },
            envMessage.text,
          ),
        envLoading
          ? h('div', { className: 'hp-da-muted' }, 'Loading environment variables…')
          : h(
              'div',
              { className: 'hp-da-table-wrap' },
              h(
                'table',
                { className: 'hp-da-table' },
                h(
                  'thead',
                  null,
                  h(
                    'tr',
                    null,
                    h('th', null, 'Key'),
                    h('th', null, 'Value'),
                    h('th', null, 'Visibility'),
                    h('th', { style: { textAlign: 'right' } }, 'Remove'),
                  ),
                ),
                h(
                  'tbody',
                  null,
                  envRows.length === 0
                    ? h(
                        'tr',
                        null,
                        h(
                          'td',
                          { colSpan: 4, style: { textAlign: 'center', padding: 24, color: 'var(--hp-text-secondary)' } },
                          'No environment variables configured for this app.',
                        ),
                      )
                    : envRows.map((row, idx) =>
                        h(
                          'tr',
                          { key: row.uid },
                          h(
                            'td',
                            null,
                            h('input', {
                              className: 'hp-da-input hp-da-mono',
                              'aria-label': `Variable key ${idx + 1}`,
                              value: row.key,
                              placeholder: 'APP_ENV',
                              onChange: (e) =>
                                setEnvRows((prev) =>
                                  prev.map((r, i) => (i === idx ? { ...r, key: e.target.value } : r)),
                                ),
                            }),
                          ),
                          h(
                            'td',
                            null,
                            h('input', {
                              type: 'text',
                              className: 'hp-da-input hp-da-mono',
                              'aria-label': `Variable value ${idx + 1}`,
                              value: row.value,
                              placeholder: row.is_secret ? '********' : 'value',
                              onChange: (e) =>
                                setEnvRows((prev) =>
                                  prev.map((r, i) => (i === idx ? { ...r, value: e.target.value } : r)),
                                ),
                            }),
                          ),
                          h(
                            'td',
                            null,
                            h(
                              'div',
                              { className: 'hp-da-row', style: { gap: 8 } },
                              h(
                                'label',
                                { style: { display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 12, cursor: 'pointer' } },
                                h('input', {
                                  type: 'checkbox',
                                  checked: row.is_secret,
                                  onChange: (e) =>
                                    setEnvRows((prev) =>
                                      prev.map((r, i) =>
                                        i === idx ? { ...r, is_secret: e.target.checked } : r,
                                      ),
                                    ),
                                }),
                                'Secret',
                              ),
                              row.is_secret &&
                                h('span', { className: 'hp-da-pill hp-da-pill-amber' }, icons.lock(10), 'Encrypted'),
                            ),
                          ),
                          h(
                            'td',
                            { style: { textAlign: 'right' } },
                            h(
                              'button',
                              {
                                type: 'button',
                                className: 'hp-da-btn hp-da-btn-ghost hp-da-btn-xs',
                                'aria-label': `Remove variable ${row.key || idx + 1}`,
                                onClick: () => setEnvRows((prev) => prev.filter((_, i) => i !== idx)),
                              },
                              icons.trash(13),
                            ),
                          ),
                        ),
                      ),
                ),
              ),
            ),
      ),

    // TAB 4: DEPLOYMENTS
    activeTab === 'deployments' &&
      h(
        'div',
        { className: 'hp-da-card hp-da-card-pad hp-da-stack-sm', 'data-testid': 'docker-tab-deployments' },
        h(
          'div',
          { className: 'hp-da-between' },
          h(
            'div',
            null,
            h('h3', { className: 'hp-da-section-title' }, 'Deployment History'),
            h('p', { className: 'hp-da-muted', style: { margin: '2px 0 0' } }, 'Immutable release history with 1-click blue/green rollback.'),
          ),
          h(
            'button',
            {
              type: 'button',
              className: 'hp-da-btn hp-da-btn-sm',
              disabled: depsLoading,
              onClick: loadDeployments,
            },
            icons.refresh(13),
            depsLoading ? 'Refreshing…' : 'Refresh',
          ),
        ),
        h(
          'div',
          { className: 'hp-da-table-wrap' },
          h(
            'table',
            { className: 'hp-da-table' },
            h(
              'thead',
              null,
              h(
                'tr',
                null,
                h('th', null, 'Release'),
                h('th', null, 'Status'),
                h('th', null, 'Image / Source'),
                h('th', null, 'Started'),
                h('th', { style: { textAlign: 'right' } }, 'Action'),
              ),
            ),
            h(
              'tbody',
              null,
              deployments.length === 0
                ? h(
                    'tr',
                    null,
                    h(
                      'td',
                      { colSpan: 5, style: { textAlign: 'center', padding: 24, color: 'var(--hp-text-secondary)' } },
                      depsLoading ? 'Loading deployment history…' : 'No deployments recorded yet.',
                    ),
                  )
                : deployments.map((dep) => {
                    const isActive = app.active_release_id && app.active_release_id === dep.id;
                    const canRollback = dep.status === 'succeeded' && !isActive;
                    return h(
                      'tr',
                      { key: dep.id },
                      h(
                        'td',
                        null,
                        h(
                          'div',
                          { className: 'hp-da-row', style: { gap: 6 } },
                          h('span', { className: 'hp-da-mono', style: { fontWeight: 600 } }, `#${dep.release_number}`),
                          h('span', { className: 'hp-da-mono hp-da-muted' }, dep.id),
                          isActive && h('span', { className: 'hp-da-pill hp-da-pill-accent' }, 'Active'),
                          dep.action === 'rollback' && h('span', { className: 'hp-da-pill' }, 'Rollback'),
                        ),
                      ),
                      h('td', null, renderStatusPill(h, dep.status)),
                      h(
                        'td',
                        null,
                        h(
                          'div',
                          { className: 'hp-da-mono', style: { fontSize: 12 } },
                          dep.image || (dep.git_url ? `${dep.git_url}@${dep.git_ref || 'main'}` : modeLabel(dep.deploy_mode)),
                        ),
                        dep.error_detail &&
                          h('div', { style: { color: 'var(--hp-accent-rose)', fontSize: 11.5, marginTop: 2 } }, dep.error_detail),
                      ),
                      h('td', { className: 'hp-num hp-da-muted' }, formatTimestamp(dep.started_at)),
                      h(
                        'td',
                        { style: { textAlign: 'right' } },
                        canRollback
                          ? h(
                              'button',
                              {
                                type: 'button',
                                className: 'hp-da-btn hp-da-btn-xs',
                                disabled: Boolean(rollingBackId),
                                onClick: () => handleRollback(dep.id),
                              },
                              rollingBackId === dep.id ? 'Rolling back…' : 'Rollback',
                            )
                          : h('span', { className: 'hp-da-muted' }, isActive ? 'Current' : '—'),
                      ),
                    );
                  }),
            ),
          ),
        ),
      ),

    // TAB 5: EXEC CONSOLE
    activeTab === 'exec' &&
      h(
        'div',
        { className: 'hp-da-card hp-da-card-pad hp-da-stack-sm', 'data-testid': 'docker-tab-exec' },
        h(
          'div',
          null,
          h('h3', { className: 'hp-da-section-title' }, 'Exec Console'),
          h(
            'p',
            { className: 'hp-da-muted', style: { margin: '2px 0 0' } },
            'Run bounded diagnostic commands inside the container via direct argv execution (no shell expansion).',
          ),
        ),
        h(
          'form',
          { onSubmit: handleExec, className: 'hp-da-stack-sm' },
          (containers.length > 0 || !app.container_name || app.deploy_mode === 'compose') &&
            h(
              'div',
              { style: { maxWidth: 380 } },
              h('label', { className: 'hp-da-label', htmlFor: 'da-exec-container' }, 'Target Container'),
              containers.length > 0
                ? h(
                    'select',
                    {
                      id: 'da-exec-container',
                      className: 'hp-da-select hp-da-mono',
                      value: effectiveExecContainer,
                      onChange: (e) => setExecContainerName(e.target.value),
                    },
                    ...containers.map((c) =>
                      h('option', { key: c.id || c.name, value: c.name }, c.name),
                    ),
                  )
                : h('input', {
                    id: 'da-exec-container',
                    className: 'hp-da-input hp-da-mono',
                    placeholder: `hp_${app.id}-web-1`,
                    value: execContainerName,
                    onChange: (e) => setExecContainerName(e.target.value),
                  }),
            ),
          h(
            'div',
            {
              style: {
                display: 'grid',
                gridTemplateColumns: '2fr 1fr 110px auto',
                gap: 10,
                alignItems: 'end',
              },
            },
            h(
              'div',
              null,
              h('label', { className: 'hp-da-label', htmlFor: 'da-exec-cmd' }, 'Command (argv)'),
              h('input', {
                id: 'da-exec-cmd',
                className: 'hp-da-input hp-da-mono',
                placeholder: 'ls -la /app',
                value: execCmd,
                onChange: (e) => setExecCmd(e.target.value),
              }),
            ),
            h(
              'div',
              null,
              h('label', { className: 'hp-da-label', htmlFor: 'da-exec-wd' }, 'Work Dir (optional)'),
              h('input', {
                id: 'da-exec-wd',
                className: 'hp-da-input hp-da-mono',
                placeholder: '/app',
                value: execWorkDir,
                onChange: (e) => setExecWorkDir(e.target.value),
              }),
            ),
            h(
              'div',
              null,
              h('label', { className: 'hp-da-label', htmlFor: 'da-exec-to' }, 'Timeout (s)'),
              h('input', {
                id: 'da-exec-to',
                type: 'number',
                min: 1,
                max: 120,
                className: 'hp-da-input hp-da-mono',
                value: execTimeout,
                onChange: (e) => setExecTimeout(e.target.value),
              }),
            ),
            h(
              'button',
              {
                type: 'submit',
                className: 'hp-da-btn hp-da-btn-primary',
                disabled: execRunning,
              },
              icons.terminal(14),
              execRunning ? 'Running…' : 'Run Command',
            ),
          ),
        ),
        execError && h('div', { className: 'hp-da-banner hp-da-banner-rose', role: 'alert' }, execError),
        execOutput &&
          h(
            'div',
            { className: 'hp-da-stack-xs', 'data-testid': 'docker-exec-output' },
            h(
              'div',
              { className: 'hp-da-between' },
              h(
                'div',
                { className: 'hp-da-row' },
                h(
                  'span',
                  {
                    className: `hp-da-pill ${
                      execOutput.exit_code === 0 ? 'hp-da-pill-emerald' : 'hp-da-pill-rose'
                    }`,
                  },
                  `Exit Code: ${execOutput.exit_code}`,
                ),
                h('span', { className: 'hp-da-muted hp-num' }, `${execOutput.duration_ms ?? 0} ms`),
              ),
              execOutput.container_name &&
                h('span', { className: 'hp-da-muted hp-da-mono' }, execOutput.container_name),
            ),
            h(
              'div',
              { className: 'hp-terminal hp-da-terminal' },
              h('div', { style: { fontSize: 10.5, opacity: 0.65, marginBottom: 4 } }, 'STDOUT'),
              h('pre', { style: { margin: 0, whiteSpace: 'pre-wrap' } }, execOutput.stdout || '(empty)'),
              execOutput.stderr &&
                h(
                  'div',
                  { style: { marginTop: 12, paddingTop: 10, borderTop: '1px solid rgba(148,163,184,0.2)' } },
                  h('div', { style: { fontSize: 10.5, color: '#fda4af', marginBottom: 4 } }, 'STDERR'),
                  h('pre', { style: { margin: 0, color: '#fda4af', whiteSpace: 'pre-wrap' } }, execOutput.stderr),
                ),
            ),
          ),
      ),
  );
}

// --- Slot 3: sidebar.primary (Full Workspace) ---

function DockerAppsWorkspace({ React, host, context }) {
  const h = React.createElement;
  const { useCallback, useEffect, useMemo, useState } = React;
  const icons = makeIcons(h);

  const [apps, setApps] = useState([]);
  const [engine, setEngine] = useState(null);
  const [brokerConnected, setBrokerConnected] = useState(true);
  const [templates, setTemplates] = useState([]);
  const [nodes, setNodes] = useState([]);
  const [registries, setRegistries] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState(null);

  const [searchQuery, setSearchQuery] = useState('');
  const [modeFilter, setModeFilter] = useState('all'); // all | image | dockerfile | compose
  const [rowBusyId, setRowBusyId] = useState('');
  const [installingEngine, setInstallingEngine] = useState(false);

  const [selectedAppId, setSelectedAppId] = useState(null);
  const [registriesOpen, setRegistriesOpen] = useState(false);
  const [wizardOpen, setWizardOpen] = useState(
    () => readSearchParam(context?.search, 'create') === '1',
  );
  const [wizardInitialMode, setWizardInitialMode] = useState('image');

  useEffect(() => {
    if (readSearchParam(context?.search, 'create') === '1') {
      setSelectedAppId(null);
      setWizardOpen(true);
    }
  }, [context?.search]);

  const loadWorkspace = useCallback(async () => {
    setLoading(true);
    setError('');
    const [appsRes, engineRes, tplRes, nodesRes, regRes] = await Promise.all([
      host.apiFetch(`${API_BASE}/apps`).catch((e) => ({ __err: e })),
      host.apiFetch(`${API_BASE}/engine/status`).catch((e) => ({ __err: e })),
      host.apiFetch(`${API_BASE}/templates`).catch((e) => ({ __err: e })),
      host.apiFetch(`${API_BASE}/nodes`).catch((e) => ({ __err: e })),
      host.apiFetch(`${API_BASE}/registries`).catch((e) => ({ __err: e })),
    ]);
    if (appsRes && appsRes.__err) {
      setError(extractErrorMessage(appsRes.__err, 'Failed to load Docker apps.'));
    } else {
      setApps(Array.isArray(appsRes?.apps) ? appsRes.apps : []);
    }
    if (engineRes && !engineRes.__err) {
      setEngine(engineRes.engine || null);
      if (typeof engineRes.broker_connected === 'boolean') {
        setBrokerConnected(engineRes.broker_connected);
      }
    }
    if (tplRes && !tplRes.__err) {
      setTemplates(Array.isArray(tplRes.templates) ? tplRes.templates : []);
    }
    if (nodesRes && !nodesRes.__err) {
      setNodes(Array.isArray(nodesRes.nodes) ? nodesRes.nodes : []);
    }
    if (regRes && !regRes.__err) {
      setRegistries(Array.isArray(regRes.registries) ? regRes.registries : []);
    }
    setLoading(false);
  }, [host]);

  useEffect(() => {
    void loadWorkspace();
  }, [loadWorkspace]);

  const refreshRegistries = useCallback(async () => {
    const res = await host.apiFetch(`${API_BASE}/registries`);
    setRegistries(Array.isArray(res?.registries) ? res.registries : []);
  }, [host]);

  const handleInstallEngine = async () => {
    setInstallingEngine(true);
    setNotice(null);
    try {
      const res = await host.apiFetch(`${API_BASE}/engine/install`, {
        method: 'POST',
        body: JSON.stringify({ node_id: 'local', preferred_engine: 'docker' }),
      });
      setNotice({
        tone: 'emerald',
        text:
          res?.message ||
          `Installed ${res?.engine || 'Docker'} ${res?.server_version ? `v${res.server_version}` : ''} successfully.`,
      });
      await loadWorkspace();
    } catch (err) {
      setNotice({
        tone: 'rose',
        text: extractErrorMessage(err, 'Failed to install Docker Engine.'),
      });
    } finally {
      setInstallingEngine(false);
    }
  };

  const handleQuickLifecycle = async (appId, action) => {
    setRowBusyId(`${appId}:${action}`);
    setNotice(null);
    try {
      const res = await host.apiFetch(
        `${API_BASE}/apps/${encodeURIComponent(appId)}/${action}`,
        { method: 'POST', body: JSON.stringify({}) },
      );
      if (res?.app) {
        setApps((prev) => prev.map((a) => (a.id === appId ? res.app : a)));
      } else {
        await loadWorkspace();
      }
      setNotice({ tone: 'emerald', text: `App "${appId}" ${action} succeeded.` });
    } catch (err) {
      setNotice({
        tone: 'rose',
        text: extractErrorMessage(err, `Failed to ${action} ${appId}.`),
      });
    } finally {
      setRowBusyId('');
    }
  };

  const filteredApps = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return apps.filter((a) => {
      if (modeFilter !== 'all' && String(a.deploy_mode).toLowerCase() !== modeFilter) {
        return false;
      }
      if (!q) return true;
      return (
        String(a.name || '').toLowerCase().includes(q) ||
        String(a.id || '').toLowerCase().includes(q) ||
        String(a.image || '').toLowerCase().includes(q) ||
        String(a.domain || '').toLowerCase().includes(q)
      );
    });
  }, [apps, modeFilter, searchQuery]);

  const selectedApp = useMemo(
    () => (selectedAppId ? apps.find((a) => a.id === selectedAppId) || null : null),
    [apps, selectedAppId],
  );

  const runningAppsCount = apps.filter((a) => String(a.status).toLowerCase() === 'running').length;
  const engBadge = engineBadgeInfo(engine);

  return h(
    'div',
    { className: 'hp-da-root', 'data-testid': 'docker-apps-workspace' },
    h('style', { 'data-hp-docker-apps-style': '1' }, SCOPED_CSS),

    selectedApp
      ? h(DockerAppDetailView, {
          React,
          host,
          app: selectedApp,
          onBack: () => setSelectedAppId(null),
          onAppUpdated: (updated) =>
            setApps((prev) => prev.map((a) => (a.id === updated.id ? updated : a))),
          onAppDeleted: (deletedId) => {
            setApps((prev) => prev.filter((a) => a.id !== deletedId));
            setSelectedAppId(null);
            setNotice({ tone: 'emerald', text: `Deleted application "${deletedId}".` });
          },
        })
      : h(
          'div',
          { className: 'hp-da-stack' },
          // Header & Engine Status Banner
          h(
            'div',
            { className: 'hp-da-card hp-da-card-pad hp-da-stack-sm' },
            h(
              'div',
              { className: 'hp-da-between' },
              h(
                'div',
                null,
                h(
                  'div',
                  { className: 'hp-da-row', style: { gap: 10 } },
                  h('h2', { className: 'hp-da-title' }, 'Docker Apps'),
                  h(
                    'span',
                    {
                      'data-testid': 'docker-engine-badge',
                      className: `hp-da-pill ${
                        engBadge.tone === 'emerald'
                          ? 'hp-da-pill-emerald'
                          : engBadge.tone === 'amber'
                            ? 'hp-da-pill-amber'
                            : ''
                      }`.trim(),
                    },
                    h('span', { className: 'hp-da-pill-dot', 'aria-hidden': 'true' }),
                    engBadge.label,
                  ),
                  engine?.compose_available &&
                    engine?.compose_version &&
                    h('span', { className: 'hp-da-pill hp-da-mono' }, `Compose ${engine.compose_version}`),
                ),
                h(
                  'p',
                  { className: 'hp-da-subtitle' },
                  'Deploy OCI images, Git Dockerfiles, and Compose stacks with isolated Nginx reverse proxy & TLS.',
                ),
              ),
              h(
                'div',
                { className: 'hp-da-row' },
                h(
                  'button',
                  {
                    type: 'button',
                    className: 'hp-da-btn',
                    onClick: () => setRegistriesOpen(true),
                  },
                  icons.key(14),
                  'Registries',
                  registries.length > 0 &&
                    h('span', { className: 'hp-da-pill hp-num', style: { padding: '0 6px' } }, String(registries.length)),
                ),
                h(
                  'button',
                  {
                    type: 'button',
                    className: 'hp-da-btn hp-da-btn-primary',
                    onClick: () => {
                      setWizardInitialMode('image');
                      setWizardOpen(true);
                    },
                  },
                  icons.plus(14),
                  'Deploy Docker App',
                ),
              ),
            ),

            // 1-Click Install Docker Engine Banner when runtime not detected
            engine &&
              !engine.installed &&
              h(
                'div',
                {
                  className: 'hp-da-banner hp-da-banner-amber hp-da-between',
                  'data-testid': 'docker-install-engine-banner',
                },
                h(
                  'div',
                  null,
                  h(
                    'div',
                    { style: { fontWeight: 600 } },
                    'Container Engine Not Installed',
                  ),
                  h(
                    'div',
                    { className: 'hp-da-muted', style: { marginTop: 2 } },
                    engine.message ||
                      'Install Docker Engine & Compose Plugin on your managed server to deploy container workloads.',
                  ),
                ),
                h(
                  'button',
                  {
                    type: 'button',
                    className: 'hp-da-btn hp-da-btn-primary hp-da-btn-sm',
                    disabled: installingEngine,
                    onClick: handleInstallEngine,
                  },
                  icons.download(13),
                  installingEngine ? 'Installing…' : 'Install Docker Engine',
                ),
              ),
          ),

          error && h('div', { className: 'hp-da-banner hp-da-banner-rose', role: 'alert' }, error),
          notice &&
            h(
              'div',
              {
                role: notice.tone === 'rose' ? 'alert' : 'status',
                className: `hp-da-banner ${
                  notice.tone === 'rose' ? 'hp-da-banner-rose' : 'hp-da-banner-emerald'
                }`,
              },
              notice.text,
            ),

          // 4-Card Calm Summary Strip
          h(
            'section',
            { className: 'hp-da-kpi-grid', 'aria-label': 'Docker Apps Summary' },
            h(
              'div',
              { className: 'hp-da-card hp-da-card-pad' },
              h('div', { className: 'hp-da-muted' }, 'Total Apps'),
              h(
                'div',
                { className: 'hp-num', style: { fontSize: 24, fontWeight: 600, marginTop: 6, color: 'var(--hp-text-strong)' } },
                String(apps.length),
              ),
              h(
                'div',
                { className: 'hp-da-muted', style: { marginTop: 4 } },
                `${runningAppsCount} running · ${Math.max(0, apps.length - runningAppsCount)} inactive`,
              ),
            ),
            h(
              'div',
              { className: 'hp-da-card hp-da-card-pad' },
              h('div', { className: 'hp-da-muted' }, 'Running Containers'),
              h(
                'div',
                { className: 'hp-num', style: { fontSize: 24, fontWeight: 600, marginTop: 6, color: 'var(--hp-accent-emerald)' } },
                String(
                  typeof engine?.containers_running === 'number' && engine.installed
                    ? engine.containers_running
                    : runningAppsCount,
                ),
              ),
              h(
                'div',
                { className: 'hp-da-muted', style: { marginTop: 4 } },
                typeof engine?.containers_total === 'number' && engine.installed
                  ? `${engine.containers_total} total on host`
                  : 'Managed container workloads',
              ),
            ),
            h(
              'div',
              { className: 'hp-da-card hp-da-card-pad' },
              h('div', { className: 'hp-da-muted' }, 'Container Runtime'),
              h(
                'div',
                { style: { fontSize: 18, fontWeight: 600, marginTop: 8, color: 'var(--hp-text-strong)' } },
                engBadge.label,
              ),
              h(
                'div',
                { className: 'hp-da-muted', style: { marginTop: 4 } },
                !brokerConnected
                  ? 'Standalone mode (broker offline)'
                  : engine?.cgroup_version
                    ? `cgroup v${engine.cgroup_version}${engine.rootless ? ' · rootless' : ''}`
                    : engine?.daemon_running
                      ? 'Daemon active'
                      : 'Ready to install',
              ),
            ),
            h(
              'div',
              { className: 'hp-da-card hp-da-card-pad' },
              h('div', { className: 'hp-da-muted' }, 'Curated Templates'),
              h(
                'div',
                { className: 'hp-num', style: { fontSize: 24, fontWeight: 600, marginTop: 6, color: 'var(--hp-text-strong)' } },
                String(templates.length),
              ),
              h(
                'button',
                {
                  type: 'button',
                  className: 'hp-da-btn hp-da-btn-ghost hp-da-btn-xs',
                  style: { paddingLeft: 0, marginTop: 4, color: 'var(--hp-accent-text)' },
                  onClick: () => {
                    setWizardInitialMode('template');
                    setWizardOpen(true);
                  },
                },
                'Browse 1-Click Templates',
                icons.arrowRight(11),
              ),
            ),
          ),

          // Filter Bar + App List Card
          h(
            'section',
            { className: 'hp-da-card', 'aria-label': 'Docker Applications List' },
            h(
              'div',
              {
                className: 'hp-da-between',
                style: { padding: '14px 20px', borderBottom: '1px solid var(--hp-border)' },
              },
              h(
                'div',
                { className: 'hp-da-row', style: { gap: 8 } },
                h('input', {
                  type: 'search',
                  'aria-label': 'Search Docker apps',
                  className: 'hp-da-input',
                  style: { width: 240 },
                  placeholder: 'Search apps, images, domains…',
                  value: searchQuery,
                  onChange: (e) => setSearchQuery(e.target.value),
                }),
                h(
                  'div',
                  { className: 'hp-da-row', style: { gap: 6 }, role: 'group', 'aria-label': 'Filter by deploy mode' },
                  ...[
                    { id: 'all', label: 'All' },
                    { id: 'image', label: 'Image' },
                    { id: 'dockerfile', label: 'Dockerfile' },
                    { id: 'compose', label: 'Compose' },
                  ].map((chip) =>
                    h(
                      'button',
                      {
                        key: chip.id,
                        type: 'button',
                        'aria-pressed': modeFilter === chip.id,
                        className: `hp-da-chip ${modeFilter === chip.id ? 'hp-da-chip-active' : ''}`.trim(),
                        onClick: () => setModeFilter(chip.id),
                      },
                      chip.label,
                    ),
                  ),
                ),
              ),
              h(
                'button',
                {
                  type: 'button',
                  className: 'hp-da-btn hp-da-btn-sm',
                  disabled: loading,
                  onClick: loadWorkspace,
                },
                icons.refresh(13),
                loading ? 'Loading…' : 'Refresh',
              ),
            ),

            loading && apps.length === 0
              ? h('div', { style: { padding: 36, textAlign: 'center' }, className: 'hp-da-muted' }, 'Loading Docker applications…')
              : filteredApps.length === 0
                ? h(
                    'div',
                    { style: { padding: 44, textAlign: 'center' }, className: 'hp-da-stack-sm' },
                    h(
                      'div',
                      { style: { fontWeight: 600, fontSize: 15, color: 'var(--hp-text-strong)' } },
                      apps.length === 0 ? 'No Docker apps deployed yet' : 'No matching Docker apps',
                    ),
                    h(
                      'div',
                      { className: 'hp-da-muted' },
                      apps.length === 0
                        ? 'Launch an OCI image, Dockerfile repository, Compose stack, or curated 1-click template.'
                        : 'Try clearing your search filter or choosing All modes.',
                    ),
                    h(
                      'div',
                      null,
                      h(
                        'button',
                        {
                          type: 'button',
                          className: 'hp-da-btn hp-da-btn-primary hp-da-btn-sm',
                          onClick: () => {
                            setWizardInitialMode('image');
                            setWizardOpen(true);
                          },
                        },
                        icons.plus(13),
                        'Deploy Docker App',
                      ),
                    ),
                  )
                : h(
                    'div',
                    null,
                    ...filteredApps.map((app) => {
                      const isRunning = String(app.status).toLowerCase() === 'running';
                      const cardDomainHref = safeDomainHref(app.domain, app.tls_enabled);
                      const sourceSummary =
                        app.deploy_mode === 'compose'
                          ? app.compose_project || 'Compose Stack'
                          : app.deploy_mode === 'dockerfile'
                            ? `${app.git_url || ''}${app.git_ref ? `@${app.git_ref}` : ''}`
                            : app.image || '—';

                      return h(
                        'article',
                        {
                          key: app.id,
                          className: 'hp-da-app-row hp-da-between',
                          'data-testid': `docker-app-card-${app.id}`,
                        },
                        h(
                          'div',
                          { className: 'hp-da-stack-xs', style: { minWidth: 0, flex: 1 } },
                          h(
                            'div',
                            { className: 'hp-da-row', style: { gap: 8 } },
                            h(
                              'button',
                              {
                                type: 'button',
                                onClick: () => setSelectedAppId(app.id),
                                style: {
                                  border: 'none',
                                  background: 'transparent',
                                  padding: 0,
                                  fontWeight: 600,
                                  fontSize: 15,
                                  color: 'var(--hp-text-strong)',
                                  cursor: 'pointer',
                                },
                              },
                              app.name,
                            ),
                            renderStatusPill(h, app.status),
                            h('span', { className: 'hp-da-pill' }, modeLabel(app.deploy_mode)),
                            h('span', { className: 'hp-da-mono hp-da-muted' }, app.id),
                          ),
                          h(
                            'div',
                            { className: 'hp-da-row hp-da-muted', style: { gap: 14 } },
                            h('span', { className: 'hp-da-mono' }, sourceSummary),
                            app.domain
                              ? cardDomainHref
                                ? h(
                                    'a',
                                    {
                                      href: cardDomainHref,
                                      target: '_blank',
                                      rel: 'noopener noreferrer',
                                      className: 'hp-da-link hp-da-row',
                                      style: { gap: 4, fontSize: 12 },
                                    },
                                    app.tls_enabled && icons.lock(11),
                                    app.domain,
                                    icons.external(11),
                                  )
                                : h('span', { className: 'hp-da-mono hp-da-muted' }, app.domain)
                              : h('span', null, 'No public domain'),
                            h(
                              'span',
                              { className: 'hp-num hp-da-mono' },
                              app.host_port
                                ? `127.0.0.1:${app.host_port} → :${app.container_port}`
                                : `Port :${app.container_port}`,
                            ),
                            h(
                              'span',
                              { className: 'hp-num' },
                              `${app.limits?.cpus ?? 1} vCPU · ${app.limits?.memory_mb ?? 512} MB`,
                            ),
                          ),
                          app.last_error &&
                            h('div', { style: { fontSize: 12, color: 'var(--hp-accent-rose)' } }, app.last_error),
                        ),
                        h(
                          'div',
                          { className: 'hp-da-row', style: { gap: 6 } },
                          !isRunning &&
                            h(
                              'button',
                              {
                                type: 'button',
                                className: 'hp-da-btn hp-da-btn-xs',
                                disabled: Boolean(rowBusyId),
                                onClick: () => handleQuickLifecycle(app.id, 'start'),
                              },
                              icons.play(11),
                              rowBusyId === `${app.id}:start` ? 'Starting…' : 'Start',
                            ),
                          isRunning &&
                            h(
                              'button',
                              {
                                type: 'button',
                                className: 'hp-da-btn hp-da-btn-xs',
                                disabled: Boolean(rowBusyId),
                                onClick: () => handleQuickLifecycle(app.id, 'stop'),
                              },
                              icons.stop(11),
                              rowBusyId === `${app.id}:stop` ? 'Stopping…' : 'Stop',
                            ),
                          isRunning &&
                            h(
                              'button',
                              {
                                type: 'button',
                                className: 'hp-da-btn hp-da-btn-xs',
                                disabled: Boolean(rowBusyId),
                                onClick: () => handleQuickLifecycle(app.id, 'restart'),
                              },
                              icons.refresh(11),
                              rowBusyId === `${app.id}:restart` ? 'Restarting…' : 'Restart',
                            ),
                          h(
                            'button',
                            {
                              type: 'button',
                              className: 'hp-da-btn hp-da-btn-sm',
                              onClick: () => setSelectedAppId(app.id),
                            },
                            'Manage',
                            icons.arrowRight(12),
                          ),
                        ),
                      );
                    }),
                  ),
          ),
        ),

    h(RegistryDrawer, {
      React,
      host,
      open: registriesOpen,
      onClose: () => setRegistriesOpen(false),
      registries,
      onChanged: refreshRegistries,
    }),

    h(DeployWizardDrawer, {
      React,
      host,
      open: wizardOpen,
      initialSourceMode: wizardInitialMode,
      templates,
      nodes,
      registries,
      onClose: () => setWizardOpen(false),
      onCreatedAndDeployed: async (createdApp) => {
        setWizardOpen(false);
        await loadWorkspace();
        if (createdApp?.id) {
          setApps((prev) =>
            prev.some((a) => a.id === createdApp.id) ? prev : [createdApp, ...prev],
          );
          setSelectedAppId(createdApp.id);
        }
      },
    }),
  );
}

// --- Main ESM Entrypoint ---

export default function DockerAppsAddonView(props) {
  const host = props?.host;
  const React = host?.React || globalThis.React;
  if (!React || typeof React.createElement !== 'function') {
    return null;
  }

  const fallbackNavigate = props?.onNavigatePath;
  const safeHost = React.useMemo(() => {
    if (
      host &&
      typeof host.apiFetch === 'function' &&
      typeof host.navigate === 'function'
    ) {
      return host;
    }
    return {
      React,
      apiFetch: () => Promise.reject(new Error('Addon host apiFetch is unavailable.')),
      navigate: fallbackNavigate || (() => {}),
    };
  }, [host, React, fallbackNavigate]);

  const slot = props?.contribution?.slot || 'sidebar.primary';
  if (slot === 'wizard.app_types') {
    return React.createElement(WizardAppTypeCard, { React, host: safeHost });
  }
  if (slot === 'dashboard.widgets') {
    return React.createElement(DashboardSummaryWidget, { React, host: safeHost });
  }
  return React.createElement(DockerAppsWorkspace, {
    React,
    host: safeHost,
    context: props?.context,
  });
}

export const AddonView = DockerAppsAddonView;
