import { lazy, Suspense, useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Clock,
  FileSearch,
  KeyRound,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import { useScope } from '../../lib/scope';
import type { APIToken, AuditLogFilter, CreateAPITokenResponse } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import {
  Button,
  CopyField,
  EmptyState,
  Modal,
  SkeletonCard,
  SkeletonTable,
  Tabs,
  useToast,
} from '../../components/ui';

const LazyTwoFactorCard = lazy(() =>
  import('../security/TwoFactorCard').then((m) => ({ default: m.TwoFactorCard })),
);

type AuditSectionTab = 'audit' | 'tokens';

const PRESET_SCOPES: ReadonlyArray<{ id: string; label: string; description: string }> = [
  { id: 'apps:read', label: 'apps:read', description: 'Read sites, configs & status' },
  { id: 'apps:write', label: 'apps:write', description: 'Create & update sites' },
  { id: 'deployments:write', label: 'deployments:write', description: 'Trigger deploys & rollbacks' },
  { id: 'secrets:read', label: 'secrets:read', description: 'Inspect masked secret keys' },
  { id: 'observability:read', label: 'observability:read', description: 'Read metrics, logs & alerts' },
  { id: 'audit:read', label: 'audit:read', description: 'Query audit log trail' },
  { id: 'nodes:read', label: 'nodes:read', description: 'Read cluster nodes & drift' },
  { id: 'zones:read', label: 'zones:read', description: 'Read zones & subzones' },
];

const TTL_OPTIONS: ReadonlyArray<{ label: string; seconds: number }> = [
  { label: 'No expiration', seconds: 0 },
  { label: '7 days', seconds: 7 * 86400 },
  { label: '30 days', seconds: 30 * 86400 },
  { label: '90 days', seconds: 90 * 86400 },
  { label: '1 year', seconds: 365 * 86400 },
];

function formatTimestamp(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19) + 'Z';
}

function getTokenStatus(tok: APIToken): { status: string; label: string } {
  if (tok.revoked_at) return { status: 'disabled', label: 'Revoked' };
  if (tok.expires_at && Date.parse(tok.expires_at) < Date.now()) {
    return { status: 'warning', label: 'Expired' };
  }
  return { status: 'active', label: 'Active' };
}

function actionTone(action: string): string {
  const lower = action.toLowerCase();
  if (lower.includes('revok') || lower.includes('delet') || lower.includes('fail')) {
    return 'failed';
  }
  if (lower.includes('creat') || lower.includes('login') || lower.includes('succeed')) {
    return 'active';
  }
  return 'info';
}

export function AuditAndTokensPage() {
  const { effectiveScope } = useScope();
  const toast = useToast();
  const [activeTab, setActiveTab] = useState<AuditSectionTab>('audit');

  // --- Audit Filters ---
  const [actionFilter, setActionFilter] = useState('');
  const [resourceFilter, setResourceFilter] = useState('');
  const [actorFilter, setActorFilter] = useState('');
  const [limit, setLimit] = useState(25);
  const [offset, setOffset] = useState(0);

  const auditFilter: AuditLogFilter = useMemo(
    () => ({
      action: actionFilter.trim() || undefined,
      resource_type: resourceFilter.trim() || undefined,
      actor_user_id:
        effectiveScope.hasAllAccess && actorFilter.trim() ? actorFilter.trim() : undefined,
      limit,
      offset,
    }),
    [actionFilter, resourceFilter, actorFilter, effectiveScope.hasAllAccess, limit, offset],
  );

  const auditQuery = useQuery({
    queryKey: queryKeys.auth.auditFiltered(auditFilter),
    queryFn: () => api.audit.list(auditFilter),
    staleTime: 0,
  });

  const tokensQuery = useQuery({
    queryKey: queryKeys.auth.tokens,
    queryFn: () => api.tokens.list(),
    staleTime: 0,
  });

  // --- Create API Token Modal state ---
  const [createModalOpen, setCreateModalOpen] = useState(false);
  const [tokenName, setTokenName] = useState('');
  const [selectedScopes, setSelectedScopes] = useState<string[]>(['apps:read']);
  const [customScope, setCustomScope] = useState('');
  const [ttlSeconds, setTtlSeconds] = useState<number>(30 * 86400);
  const [createdToken, setCreatedToken] = useState<CreateAPITokenResponse | null>(null);

  const createTokenMutation = useApiMutation({
    mutationFn: () => {
      const scopes = Array.from(
        new Set([
          ...selectedScopes,
          ...customScope
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
        ]),
      );
      return api.tokens.create({
        name: tokenName.trim(),
        scopes,
        ttl_seconds: ttlSeconds > 0 ? ttlSeconds : undefined,
      });
    },
    invalidateKeys: [queryKeys.auth.tokens, queryKeys.auth.audit],
    onSuccess: (res) => {
      setCreatedToken(res);
      setCreateModalOpen(false);
      setTokenName('');
      setCustomScope('');
      setSelectedScopes(['apps:read']);
      setActiveTab('tokens');
      toast.success('API token created', 'Copy the bearer secret now — it will not be shown again.');
    },
  });

  const revokeTokenMutation = useApiMutation({
    mutationFn: (tokenId: string) => api.tokens.revoke(tokenId),
    invalidateKeys: [queryKeys.auth.tokens, queryKeys.auth.audit],
    onSuccess: () => {
      toast.info('API token revoked', 'Immediate bearer invalidation recorded in audit log.');
    },
  });

  const auditLogs = auditQuery.data ?? [];
  const tokens = tokensQuery.data ?? [];

  const activeTokenCount = useMemo(
    () => tokens.filter((t) => getTokenStatus(t).label === 'Active').length,
    [tokens],
  );

  const handleToggleScope = (scopeId: string) => {
    setSelectedScopes((prev) =>
      prev.includes(scopeId) ? prev.filter((s) => s !== scopeId) : [...prev, scopeId],
    );
  };

  const handleCreateTokenSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!tokenName.trim()) return;
    if (selectedScopes.length === 0 && !customScope.trim()) return;
    createTokenMutation.mutate();
  };

  const activeError =
    auditQuery.error ??
    tokensQuery.error ??
    createTokenMutation.error ??
    revokeTokenMutation.error;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-50">
            Audit Log &amp; API Keys
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Immutable security audit trail, scoped personal bearer tokens for CLI and CI/CD
            automation, and account Two-Factor Authentication (2FA).
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            leftIcon={
              <RefreshCw
                className={`h-3.5 w-3.5 ${
                  auditQuery.isFetching || tokensQuery.isFetching ? 'animate-spin' : ''
                }`}
                aria-hidden="true"
              />
            }
            onClick={() => {
              void auditQuery.refetch();
              void tokensQuery.refetch();
            }}
          >
            Refresh
          </Button>
          <Button
            variant="primary"
            size="sm"
            leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => setCreateModalOpen(true)}
          >
            Create API Token
          </Button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800/90 bg-slate-900/75 p-4">
          <div className="text-xs text-slate-400">Audit Events Loaded</div>
          <div className="hp-num mt-1 font-mono text-2xl font-semibold text-slate-50">
            {auditLogs.length}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            {effectiveScope.hasAllAccess ? 'Cluster-wide audit scope' : 'Personal actor scope'}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-slate-900/75 p-4">
          <div className="text-xs text-slate-400">Active API Tokens</div>
          <div className="hp-num mt-1 font-mono text-2xl font-semibold text-emerald-300">
            {activeTokenCount}
          </div>
          <div className="hp-num mt-1 text-[11px] text-slate-500">
            {tokens.length} total token{tokens.length === 1 ? '' : 's'} issued
          </div>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-slate-900/75 p-4">
          <div className="text-xs text-slate-400">Token Storage</div>
          <div className="mt-1 font-mono text-sm font-semibold text-sky-300">SHA-256 Hashed</div>
          <div className="mt-1 text-[11px] text-slate-500">
            Raw secrets shown once at issuance
          </div>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-slate-900/75 p-4">
          <div className="text-xs text-slate-400">Cache Policy</div>
          <div className="mt-1 font-mono text-sm font-semibold text-amber-300">
            Strict no-store
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Zero L1/L2 or browser caching
          </div>
        </div>
      </div>

      <ErrorBanner error={activeError} />

      {/* One-Time Raw Token Reveal Banner */}
      {createdToken && (
        <div
          role="status"
          data-testid="raw-token-banner"
          className="space-y-3 rounded-2xl border border-emerald-500/45 bg-emerald-950/30 p-5"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" aria-hidden="true" />
              <div>
                <div className="text-sm font-semibold text-emerald-200">
                  API Token &ldquo;{createdToken.token.name}&rdquo; Issued — Copy Secret Now
                </div>
                <p className="mt-0.5 text-xs text-emerald-200/85">
                  For security, Hosting Panel only stores the SHA-256 hash. This raw bearer token
                  cannot be retrieved again after you dismiss this notice.
                </p>
              </div>
            </div>
            <Button size="xs" variant="outline" onClick={() => setCreatedToken(null)}>
              I&apos;ve Saved It
            </Button>
          </div>

          <CopyField
            label="Bearer Token Secret"
            value={createdToken.raw_token}
            copyLabel="Bearer token copied to clipboard"
          />
        </div>
      )}

      {/* Section Tabs */}
      <Tabs
        ariaLabel="Audit and API token views"
        activeTab={activeTab}
        onChange={setActiveTab}
        items={[
          {
            id: 'audit',
            label: 'Audit Trail',
            icon: FileSearch,
            badge: auditLogs.length,
          },
          {
            id: 'tokens',
            label: 'API Tokens',
            icon: KeyRound,
            badge: activeTokenCount,
          },
        ]}
      />

      {/* TAB 1: AUDIT TRAIL */}
      {activeTab === 'audit' && (
        <section
          aria-label="Audit Trail"
          className="space-y-4 rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm"
        >
          {/* Filters */}
          <div className="grid gap-3 md:grid-cols-12">
            <div className="md:col-span-4">
              <label htmlFor="audit-filter-action" className="block text-[11px] text-slate-400">
                Action
              </label>
              <input
                id="audit-filter-action"
                type="text"
                value={actionFilter}
                onChange={(e) => {
                  setActionFilter(e.target.value);
                  setOffset(0);
                }}
                placeholder="e.g. auth.api_token.created"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div className="md:col-span-3">
              <label htmlFor="audit-filter-resource" className="block text-[11px] text-slate-400">
                Resource Type
              </label>
              <select
                id="audit-filter-resource"
                value={resourceFilter}
                onChange={(e) => {
                  setResourceFilter(e.target.value);
                  setOffset(0);
                }}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                <option value="">All resource types</option>
                <option value="session">session</option>
                <option value="api_token">api_token</option>
                <option value="app">app</option>
                <option value="deployment">deployment</option>
                <option value="zone">zone</option>
                <option value="subzone">subzone</option>
                <option value="node">node</option>
              </select>
            </div>

            {effectiveScope.hasAllAccess && (
              <div className="md:col-span-3">
                <label htmlFor="audit-filter-actor" className="block text-[11px] text-slate-400">
                  Actor User ID
                </label>
                <input
                  id="audit-filter-actor"
                  type="text"
                  value={actorFilter}
                  onChange={(e) => {
                    setActorFilter(e.target.value);
                    setOffset(0);
                  }}
                  placeholder="All users"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                />
              </div>
            )}

            <div className={effectiveScope.hasAllAccess ? 'md:col-span-2' : 'md:col-span-5'}>
              <label htmlFor="audit-filter-limit" className="block text-[11px] text-slate-400">
                Page Size
              </label>
              <select
                id="audit-filter-limit"
                value={limit}
                onChange={(e) => {
                  setLimit(Number(e.target.value));
                  setOffset(0);
                }}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                <option value={25}>25 rows</option>
                <option value={50}>50 rows</option>
                <option value={100}>100 rows</option>
              </select>
            </div>
          </div>

          {auditQuery.isLoading ? (
            <SkeletonTable rows={6} columns={5} />
          ) : auditLogs.length === 0 ? (
            <EmptyState
              icon={<FileSearch className="h-5 w-5" aria-hidden="true" />}
              title="No audit events match the current filter"
              description="Clear the action or resource filters to inspect recent security events."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="pb-2.5 pr-3">Timestamp</th>
                    <th className="pb-2.5 pr-3">Action</th>
                    <th className="pb-2.5 pr-3">Actor</th>
                    <th className="pb-2.5 pr-3">Resource</th>
                    <th className="pb-2.5 pr-3">Client IP</th>
                    <th className="pb-2.5">Metadata</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {auditLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-800/30">
                      <td className="hp-num whitespace-nowrap py-2.5 pr-3 font-mono text-[11px] text-slate-400">
                        {formatTimestamp(log.created_at)}
                      </td>
                      <td className="py-2.5 pr-3">
                        <StatusBadge status={actionTone(log.action)} label={log.action} />
                      </td>
                      <td className="py-2.5 pr-3">
                        <div className="font-medium text-slate-200">
                          {log.actor_email || '—'}
                        </div>
                        {log.actor_user_id && (
                          <div className="font-mono text-[10px] text-slate-500">
                            {log.actor_user_id}
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-300">
                        {log.resource_type ? (
                          <span>
                            {log.resource_type}
                            {log.resource_id ? (
                              <span className="text-slate-500"> / {log.resource_id}</span>
                            ) : null}
                          </span>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className="hp-num py-2.5 pr-3 font-mono text-[11px] text-slate-400">
                        {log.ip_address || '—'}
                      </td>
                      <td className="py-2.5">
                        {log.metadata && Object.keys(log.metadata).length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {Object.entries(log.metadata).map(([k, v]) => (
                              <span
                                key={k}
                                className="rounded bg-slate-800/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                              >
                                {k}={v}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="text-slate-600">—</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* Pagination */}
          <div className="flex items-center justify-between border-t border-slate-800/80 pt-3 text-xs text-slate-400">
            <span className="hp-num font-mono">
              Showing offset {offset} · {auditLogs.length} event{auditLogs.length === 1 ? '' : 's'}
            </span>
            <div className="flex items-center gap-2">
              <Button
                size="xs"
                variant="secondary"
                disabled={offset === 0}
                leftIcon={<ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => setOffset((prev) => Math.max(0, prev - limit))}
              >
                Previous
              </Button>
              <Button
                size="xs"
                variant="secondary"
                disabled={auditLogs.length < limit}
                rightIcon={<ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => setOffset((prev) => prev + limit)}
              >
                Next
              </Button>
            </div>
          </div>
        </section>
      )}

      {/* TAB 2: PERSONAL API TOKENS */}
      {activeTab === 'tokens' && (
        <section
          aria-label="Personal API Tokens"
          className="space-y-4 rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Personal Bearer API Tokens
              </h3>
              <p className="text-xs text-slate-400">
                Use scoped tokens for CI/CD deploys, Terraform providers, or headless scripting.
                Requires an interactive session to issue or revoke.
              </p>
            </div>
            <Button
              variant="primary"
              size="xs"
              leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => setCreateModalOpen(true)}
            >
              New Token
            </Button>
          </div>

          {tokensQuery.isLoading ? (
            <SkeletonTable rows={4} columns={5} />
          ) : tokens.length === 0 ? (
            <EmptyState
              icon={<KeyRound className="h-5 w-5" aria-hidden="true" />}
              title="No API tokens created yet"
              description="Generate a scoped bearer token to automate deployments and read telemetry from CI pipelines."
              action={
                <Button
                  variant="primary"
                  size="sm"
                  leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                  onClick={() => setCreateModalOpen(true)}
                >
                  Create First API Token
                </Button>
              }
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="pb-2.5 pr-3">Token Name</th>
                    <th className="pb-2.5 pr-3">Prefix</th>
                    <th className="pb-2.5 pr-3">Scopes</th>
                    <th className="pb-2.5 pr-3">Status</th>
                    <th className="pb-2.5 pr-3">Created / Expires</th>
                    <th className="pb-2.5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {tokens.map((tok) => {
                    const st = getTokenStatus(tok);
                    const isRevoked = Boolean(tok.revoked_at);
                    return (
                      <tr key={tok.id} className="hover:bg-slate-800/30">
                        <td className="py-3 pr-3 font-medium text-slate-100">{tok.name}</td>
                        <td className="py-3 pr-3 font-mono text-sky-300">{tok.prefix}…</td>
                        <td className="py-3 pr-3">
                          <div className="flex flex-wrap gap-1">
                            {(tok.scopes ?? []).map((sc) => (
                              <span
                                key={sc}
                                className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                              >
                                {sc}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td className="py-3 pr-3">
                          <StatusBadge status={st.status} label={st.label} />
                        </td>
                        <td className="hp-num py-3 pr-3 font-mono text-[11px] text-slate-400">
                          <div>{formatTimestamp(tok.created_at)}</div>
                          <div className="inline-flex items-center gap-1 text-[10px] text-slate-500">
                            <Clock className="h-2.5 w-2.5" aria-hidden="true" />
                            {tok.expires_at ? `Exp ${formatTimestamp(tok.expires_at)}` : 'Never expires'}
                          </div>
                        </td>
                        <td className="py-3 text-right">
                          {!isRevoked ? (
                            <Button
                              size="xs"
                              variant="danger"
                              disabled={revokeTokenMutation.isPending}
                              aria-label={`Revoke token ${tok.name}`}
                              leftIcon={<Trash2 className="h-3 w-3" aria-hidden="true" />}
                              onClick={() => revokeTokenMutation.mutate(tok.id)}
                            >
                              Revoke
                            </Button>
                          ) : (
                            <span className="font-mono text-[11px] text-slate-500">Revoked</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* Account Security: Panel Two-Factor Authentication (2FA / TOTP) */}
      <Suspense fallback={<SkeletonCard rows={3} />}>
        <LazyTwoFactorCard />
      </Suspense>

      {/* Create API Token Modal */}
      <Modal
        open={createModalOpen}
        onClose={() => setCreateModalOpen(false)}
        title="Create Personal API Token"
        description="Tokens inherit your RBAC permissions, further constrained to the scopes selected below."
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setCreateModalOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="create-api-token-form"
              variant="primary"
              size="sm"
              loading={createTokenMutation.isPending}
              disabled={!tokenName.trim() || (selectedScopes.length === 0 && !customScope.trim())}
            >
              Generate Token
            </Button>
          </>
        }
      >
        <form id="create-api-token-form" onSubmit={handleCreateTokenSubmit} className="space-y-4">
          <div>
            <label htmlFor="api-token-name" className="block text-xs font-medium text-slate-300">
              Token Name
            </label>
            <input
              id="api-token-name"
              type="text"
              required
              value={tokenName}
              onChange={(e) => setTokenName(e.target.value)}
              placeholder="ci-github-actions"
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div>
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-300">Authorized Scopes</span>
              <span className="hp-num font-mono text-[11px] text-slate-400">
                {selectedScopes.length} selected
              </span>
            </div>
            <div className="mt-2 grid gap-2 sm:grid-cols-2">
              {PRESET_SCOPES.map((sc) => {
                const checked = selectedScopes.includes(sc.id);
                return (
                  <label
                    key={sc.id}
                    className={`flex cursor-pointer items-start gap-2.5 rounded-lg border p-2.5 transition-colors ${
                      checked
                        ? 'border-sky-500/45 bg-sky-500/10'
                        : 'border-slate-800 bg-slate-950/60 hover:border-slate-700'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => handleToggleScope(sc.id)}
                      className="mt-0.5 rounded border-slate-700 bg-slate-900 text-sky-500"
                    />
                    <div className="min-w-0">
                      <div className="font-mono text-xs font-medium text-slate-100">{sc.label}</div>
                      <div className="text-[11px] text-slate-400">{sc.description}</div>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>

          <div>
            <label htmlFor="api-token-custom-scopes" className="block text-xs font-medium text-slate-300">
              Additional Scopes (optional, comma-separated)
            </label>
            <input
              id="api-token-custom-scopes"
              type="text"
              value={customScope}
              onChange={(e) => setCustomScope(e.target.value)}
              placeholder="backups:write, cron:read"
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="api-token-ttl" className="block text-xs font-medium text-slate-300">
              Expiration
            </label>
            <select
              id="api-token-ttl"
              value={ttlSeconds}
              onChange={(e) => setTtlSeconds(Number(e.target.value))}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
            >
              {TTL_OPTIONS.map((opt) => (
                <option key={opt.label} value={opt.seconds}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-950/25 p-3 text-xs text-amber-200/90">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
            <span>
              Never embed bearer tokens in client-side code. Prefer short-lived tokens with the
              narrowest required scopes.
            </span>
          </div>
        </form>
      </Modal>
    </div>
  );
}

export default AuditAndTokensPage;
