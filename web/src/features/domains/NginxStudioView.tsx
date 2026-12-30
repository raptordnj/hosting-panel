import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import {
  CheckCircle2,
  Code2,
  FileDiff,
  Gauge,
  RotateCcw,
  Save,
  Sliders,
  Terminal,
  XCircle,
} from 'lucide-react';
import { useApiMutation } from '../../lib/queryClient';
import { ErrorBanner } from '../../components/ErrorBanner';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  SkeletonCard,
  useToast,
} from '../../components/ui';
import {
  domainsApi,
  domainsQueryKeys,
  type NginxSettings,
  type NginxValidationResult,
  type UpdateNginxSettingsRequest,
} from './domainsApi';

export interface NginxStudioViewProps {
  appId: string;
}

interface NginxDraft {
  http2_enabled: boolean;
  http3_enabled: boolean;
  gzip_enabled: boolean;
  brotli_enabled: boolean;
  websocket_enabled: boolean;
  grpc_enabled: boolean;
  fastcgi_cache_enabled: boolean;
  cache_ttl_seconds: string;
  rate_limit_rps: string;
  client_max_body_mb: string;
  custom_directives: string;
}

const DEFAULT_DRAFT: NginxDraft = {
  http2_enabled: true,
  http3_enabled: false,
  gzip_enabled: true,
  brotli_enabled: false,
  websocket_enabled: true,
  grpc_enabled: false,
  fastcgi_cache_enabled: false,
  cache_ttl_seconds: '60',
  rate_limit_rps: '0',
  client_max_body_mb: '64',
  custom_directives: '',
};

function settingsToDraft(settings: NginxSettings): NginxDraft {
  return {
    http2_enabled: settings.http2_enabled,
    http3_enabled: settings.http3_enabled,
    gzip_enabled: settings.gzip_enabled,
    brotli_enabled: settings.brotli_enabled,
    websocket_enabled: settings.websocket_enabled,
    grpc_enabled: settings.grpc_enabled,
    fastcgi_cache_enabled: settings.fastcgi_cache_enabled,
    cache_ttl_seconds: String(settings.cache_ttl_seconds),
    rate_limit_rps: String(settings.rate_limit_rps),
    client_max_body_mb: String(settings.client_max_body_mb),
    custom_directives: settings.custom_directives ?? '',
  };
}

function parseIntClamped(raw: string, fallback: number, min: number, max: number): number {
  const trimmed = raw.trim();
  if (trimmed === '') return fallback;
  const n = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

interface ToggleRowProps {
  id: string;
  label: string;
  description: string;
  checked: boolean;
  onChange: (next: boolean) => void;
}

function ToggleRow({ id, label, description, checked, onChange }: ToggleRowProps) {
  return (
    <div className="flex items-start justify-between gap-3 rounded-xl border border-slate-800/80 bg-slate-950/55 p-3.5">
      <div className="min-w-0">
        <label htmlFor={id} className="block cursor-pointer text-xs font-semibold text-slate-100">
          {label}
        </label>
        <p className="mt-0.5 text-[11px] text-slate-400">{description}</p>
      </div>
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        onClick={() => onChange(!checked)}
        className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400/50 ${
          checked
            ? 'border-sky-400/60 bg-sky-500'
            : 'border-slate-700 bg-slate-800'
        }`}
      >
        <span
          className={`inline-block h-3.5 w-3.5 rounded-full bg-white shadow transition-transform ${
            checked ? 'translate-x-4' : 'translate-x-0.5'
          }`}
        />
      </button>
    </div>
  );
}

export function NginxStudioView({ appId }: NginxStudioViewProps) {
  const toast = useToast();
  const [draft, setDraft] = useState<NginxDraft>(DEFAULT_DRAFT);
  const [initializedFromServer, setInitializedFromServer] = useState(false);
  const [validationResult, setValidationResult] = useState<NginxValidationResult | null>(null);
  const [showDiff, setShowDiff] = useState(false);
  const [actionError, setActionError] = useState<unknown>(null);

  const nginxQuery = useQuery({
    queryKey: domainsQueryKeys.nginx(appId),
    queryFn: () => domainsApi.getNginxSettings(appId),
  });

  useEffect(() => {
    if (nginxQuery.data) {
      setDraft(settingsToDraft(nginxQuery.data));
      setInitializedFromServer(true);
    }
  }, [nginxQuery.data]);

  const isDirty = useMemo(() => {
    if (!nginxQuery.data || !initializedFromServer) return false;
    const base = settingsToDraft(nginxQuery.data);
    return (
      base.http2_enabled !== draft.http2_enabled ||
      base.http3_enabled !== draft.http3_enabled ||
      base.gzip_enabled !== draft.gzip_enabled ||
      base.brotli_enabled !== draft.brotli_enabled ||
      base.websocket_enabled !== draft.websocket_enabled ||
      base.grpc_enabled !== draft.grpc_enabled ||
      base.fastcgi_cache_enabled !== draft.fastcgi_cache_enabled ||
      base.cache_ttl_seconds !== draft.cache_ttl_seconds ||
      base.rate_limit_rps !== draft.rate_limit_rps ||
      base.client_max_body_mb !== draft.client_max_body_mb ||
      base.custom_directives !== draft.custom_directives
    );
  }, [nginxQuery.data, initializedFromServer, draft]);

  function toPayload(current: NginxDraft): UpdateNginxSettingsRequest {
    return {
      http2_enabled: current.http2_enabled,
      http3_enabled: current.http3_enabled,
      gzip_enabled: current.gzip_enabled,
      brotli_enabled: current.brotli_enabled,
      websocket_enabled: current.websocket_enabled,
      grpc_enabled: current.grpc_enabled,
      fastcgi_cache_enabled: current.fastcgi_cache_enabled,
      cache_ttl_seconds: parseIntClamped(current.cache_ttl_seconds, 0, 0, 2592000),
      rate_limit_rps: parseIntClamped(current.rate_limit_rps, 0, 0, 100000),
      client_max_body_mb: parseIntClamped(current.client_max_body_mb, 64, 1, 4096),
      custom_directives: current.custom_directives,
    };
  }

  const validateMutation = useMutation({
    mutationFn: (payload: UpdateNginxSettingsRequest) =>
      domainsApi.validateNginxSettings(appId, payload),
    onSuccess: (res) => {
      setActionError(null);
      setValidationResult(res);
      if (res.valid) {
        toast.success('nginx -t passed', 'Staged configuration syntax is valid.');
      } else {
        toast.error('nginx -t failed', 'Review the validation output below.');
      }
    },
    onError: (err) => {
      setActionError(err);
      setValidationResult(null);
    },
  });

  const saveMutation = useApiMutation({
    mutationFn: (payload: UpdateNginxSettingsRequest) =>
      domainsApi.updateNginxSettings(appId, payload),
    invalidateKeys: [domainsQueryKeys.nginx(appId)],
    onSuccess: (saved) => {
      setActionError(null);
      setDraft(settingsToDraft(saved));
      toast.success('Nginx settings saved & applied', 'Edge configuration updated.');
    },
    onError: (err) => {
      setActionError(err);
      toast.error('Failed to save Nginx settings', err.detail || err.message);
    },
  });

  function updateField<K extends keyof NginxDraft>(key: K, value: NginxDraft[K]) {
    setDraft((prev) => ({ ...prev, [key]: value }));
  }

  function handleReset() {
    if (nginxQuery.data) {
      setDraft(settingsToDraft(nginxQuery.data));
      setValidationResult(null);
      setActionError(null);
    }
  }

  if (nginxQuery.isLoading) {
    return (
      <div className="space-y-4">
        <SkeletonCard />
        <SkeletonCard />
      </div>
    );
  }

  if (nginxQuery.isError) {
    return (
      <ErrorBanner error={nginxQuery.error} title="Failed to load Nginx Studio settings" />
    );
  }

  return (
    <div className="space-y-6">
      {actionError ? (
        <ErrorBanner error={actionError} onDismiss={() => setActionError(null)} />
      ) : null}

      {/* Live Validation Output Banner */}
      {validationResult && (
        <div
          role={validationResult.valid ? 'status' : 'alert'}
          data-validation-status={validationResult.valid ? 'passed' : 'failed'}
          className={`rounded-xl border p-4 ${
            validationResult.valid
              ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-100'
              : 'border-rose-500/45 bg-rose-950/35 text-rose-100'
          }`}
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              {validationResult.valid ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
              ) : (
                <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
              )}
              <div className="space-y-1">
                <div className="text-xs font-semibold">
                  {validationResult.valid
                    ? 'nginx -t validation passed'
                    : 'nginx -t validation failed'}
                </div>
                {validationResult.config_sha256 && (
                  <div className="font-mono text-[11px] opacity-80">
                    SHA-256: {validationResult.config_sha256}
                  </div>
                )}
              </div>
            </div>
            {validationResult.diff_preview && (
              <Button
                variant="outline"
                size="xs"
                onClick={() => setShowDiff((v) => !v)}
                leftIcon={<FileDiff className="h-3 w-3" aria-hidden="true" />}
              >
                {showDiff ? 'Hide Diff Preview' : 'Show Diff Preview'}
              </Button>
            )}
          </div>

          <pre className="mt-3 overflow-x-auto rounded-lg border border-slate-800/80 bg-slate-950/80 p-3 font-mono text-xs text-slate-200 whitespace-pre-wrap">
            {validationResult.validation_output || (validationResult.valid ? 'syntax is ok' : 'Validation failed')}
          </pre>

          {showDiff && validationResult.diff_preview && (
            <pre className="mt-2.5 overflow-x-auto rounded-lg border border-slate-800/80 bg-slate-950/90 p-3 font-mono text-[11px] text-sky-200 whitespace-pre-wrap">
              {validationResult.diff_preview}
            </pre>
          )}
        </div>
      )}

      {/* Protocol & Edge Feature Toggles */}
      <Card>
        <CardHeader
          icon={<Sliders className="h-4 w-4 text-sky-400" aria-hidden="true" />}
          title="Nginx Studio — Protocol & Optimization"
          description="Per-application reverse proxy features staged and validated live via node-agent before reload."
          badge={
            isDirty ? (
              <span className="rounded-full border border-amber-500/40 bg-amber-500/12 px-2 py-0.5 text-[11px] font-medium text-amber-300">
                Unsaved changes
              </span>
            ) : null
          }
          actions={
            <div className="flex flex-wrap items-center gap-2">
              {isDirty && (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={handleReset}
                  leftIcon={<RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  Reset
                </Button>
              )}
              <Button
                variant="secondary"
                size="sm"
                loading={validateMutation.isPending}
                onClick={() => validateMutation.mutate(toPayload(draft))}
                leftIcon={<Terminal className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Test Config (nginx -t)
              </Button>
              <Button
                variant="primary"
                size="sm"
                loading={saveMutation.isPending}
                onClick={() => saveMutation.mutate(toPayload(draft))}
                leftIcon={<Save className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Save &amp; Apply
              </Button>
            </div>
          }
        />

        <CardContent>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <ToggleRow
              id="nginx-http2"
              label="HTTP/2"
              description="Multiplexed TLS streams over TCP 443."
              checked={draft.http2_enabled}
              onChange={(v) => updateField('http2_enabled', v)}
            />
            <ToggleRow
              id="nginx-http3"
              label="HTTP/3 (QUIC)"
              description="UDP/QUIC listener with Alt-Svc advertisement."
              checked={draft.http3_enabled}
              onChange={(v) => updateField('http3_enabled', v)}
            />
            <ToggleRow
              id="nginx-gzip"
              label="Gzip Compression"
              description="Compress text, JSON, CSS, and JS payloads."
              checked={draft.gzip_enabled}
              onChange={(v) => updateField('gzip_enabled', v)}
            />
            <ToggleRow
              id="nginx-brotli"
              label="Brotli Compression"
              description="High-ratio Brotli encoding for modern browsers."
              checked={draft.brotli_enabled}
              onChange={(v) => updateField('brotli_enabled', v)}
            />
            <ToggleRow
              id="nginx-websocket"
              label="WebSocket Upgrade"
              description="Forward Upgrade & Connection headers to upstream."
              checked={draft.websocket_enabled}
              onChange={(v) => updateField('websocket_enabled', v)}
            />
            <ToggleRow
              id="nginx-grpc"
              label="gRPC Proxy"
              description="Enable HTTP/2 gRPC upstream transport."
              checked={draft.grpc_enabled}
              onChange={(v) => updateField('grpc_enabled', v)}
            />
            <ToggleRow
              id="nginx-fastcgi-cache"
              label="FastCGI / Proxy Cache"
              description="Micro-cache 200 responses at the Nginx edge."
              checked={draft.fastcgi_cache_enabled}
              onChange={(v) => updateField('fastcgi_cache_enabled', v)}
            />
          </div>
        </CardContent>
      </Card>

      {/* Performance Limits & Cache TTL */}
      <Card>
        <CardHeader
          icon={<Gauge className="h-4 w-4 text-emerald-400" aria-hidden="true" />}
          title="Caching, Rate Limiting & Payload Caps"
          description="Fine-tune per-app TTLs, request throttling, and upload body ceilings."
        />
        <CardContent>
          <div className="grid gap-4 sm:grid-cols-3">
            <div>
              <label
                htmlFor="nginx-cache-ttl"
                className="mb-1.5 block text-xs font-medium text-slate-300"
              >
                Cache TTL (seconds)
              </label>
              <input
                id="nginx-cache-ttl"
                type="number"
                min={0}
                max={2592000}
                value={draft.cache_ttl_seconds}
                onChange={(e) => updateField('cache_ttl_seconds', e.target.value)}
                className="hp-num w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
              />
              <p className="mt-1 text-[11px] text-slate-500">
                Applies when FastCGI / Proxy Cache is enabled (0–2,592,000s).
              </p>
            </div>

            <div>
              <label
                htmlFor="nginx-rate-limit"
                className="mb-1.5 block text-xs font-medium text-slate-300"
              >
                Rate Limit (req/s)
              </label>
              <input
                id="nginx-rate-limit"
                type="number"
                min={0}
                max={100000}
                value={draft.rate_limit_rps}
                onChange={(e) => updateField('rate_limit_rps', e.target.value)}
                className="hp-num w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
              />
              <p className="mt-1 text-[11px] text-slate-500">
                Per-IP request cap per second (0 disables rate limiting).
              </p>
            </div>

            <div>
              <label
                htmlFor="nginx-client-max-body"
                className="mb-1.5 block text-xs font-medium text-slate-300"
              >
                Client Max Body Size (MB)
              </label>
              <input
                id="nginx-client-max-body"
                type="number"
                min={1}
                max={4096}
                value={draft.client_max_body_mb}
                onChange={(e) => updateField('client_max_body_mb', e.target.value)}
                className="hp-num w-full rounded-lg border border-slate-700/80 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
              />
              <p className="mt-1 text-[11px] text-slate-500">
                Maximum HTTP request / upload body size (1–4096 MB).
              </p>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Custom Nginx Directives */}
      <Card>
        <CardHeader
          icon={<Code2 className="h-4 w-4 text-amber-400" aria-hidden="true" />}
          title="Custom Nginx Directives"
          description="Injected inside this app's isolated server block. Host-escape directives (include, root, proxy_pass, lua_*) are rejected fail-closed."
        />
        <CardContent>
          <label htmlFor="nginx-custom-directives" className="sr-only">
            Custom Nginx Directives
          </label>
          <textarea
            id="nginx-custom-directives"
            rows={8}
            spellCheck={false}
            value={draft.custom_directives}
            onChange={(e) => updateField('custom_directives', e.target.value)}
            placeholder={'# Example server-block directives\nadd_header X-Frame-Options "SAMEORIGIN" always;\nadd_header Referrer-Policy "strict-origin-when-cross-origin" always;'}
            className="w-full rounded-xl border border-slate-700/80 bg-slate-950 p-3.5 font-mono text-xs leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
          />
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
            <span>
              Run <code className="font-mono text-slate-300">Test Config (nginx -t)</code> to verify syntax and preview the rendered diff before applying.
            </span>
            <span className="hp-num font-mono">
              {draft.custom_directives.length} / 16384 chars
            </span>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
