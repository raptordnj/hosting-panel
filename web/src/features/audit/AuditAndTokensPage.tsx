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
import { formatRelativeDate } from '../../lib/formatters';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import { useScope } from '../../lib/scope';
import type { APIToken, AuditLogFilter, CreateAPITokenResponse } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { Slot } from '../../core/extensions';
import {
  Button,
  Card,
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

const INPUT_CLASS =
  'w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-xs text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]';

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
          <h1 className="text-xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            Activity &amp; API Keys
          </h1>
          <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
            Security audit trail, scoped personal API tokens, and Two-Factor Authentication.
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

      <ErrorBanner error={activeError} />

      {/* One-Time Raw Token Reveal Banner */}
      {createdToken && (
        <div
          role="status"
          data-testid="raw-token-banner"
          className="space-y-3 rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-5"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-500" aria-hidden="true" />
              <div>
                <div className="text-sm font-semibold text-[var(--hp-text-strong)]">
                  API Token &ldquo;{createdToken.token.name}&rdquo; Issued — Copy Secret Now
                </div>
                <p className="mt-0.5 text-xs text-[var(--hp-text-secondary)]">
                  Only the SHA-256 hash is stored. This bearer token cannot be shown again after you
                  dismiss this banner.
                </p>
              </div>
            </div>
            <Button size="xs" variant="secondary" onClick={() => setCreatedToken(null)}>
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
        variant="segmented"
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
        <section aria-label="Audit Trail">
          <Card className="space-y-5">
            {/* Filters */}
            <div className="grid gap-3 md:grid-cols-12">
              <div className="md:col-span-4">
                <label
                  htmlFor="audit-filter-action"
                  className="mb-1 block text-xs font-medium text-[var(--hp-text-secondary)]"
                >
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
                  className={`${INPUT_CLASS} font-mono`}
                />
              </div>

              <div className="md:col-span-3">
                <label
                  htmlFor="audit-filter-resource"
                  className="mb-1 block text-xs font-medium text-[var(--hp-text-secondary)]"
                >
                  Resource Type
                </label>
                <select
                  id="audit-filter-resource"
                  value={resourceFilter}
                  onChange={(e) => {
                    setResourceFilter(e.target.value);
                    setOffset(0);
                  }}
                  className={INPUT_CLASS}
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
                  <label
                    htmlFor="audit-filter-actor"
                    className="mb-1 block text-xs font-medium text-[var(--hp-text-secondary)]"
                  >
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
                    className={`${INPUT_CLASS} font-mono`}
                  />
                </div>
              )}

              <div className={effectiveScope.hasAllAccess ? 'md:col-span-2' : 'md:col-span-5'}>
                <label
                  htmlFor="audit-filter-limit"
                  className="mb-1 block text-xs font-medium text-[var(--hp-text-secondary)]"
                >
                  Page Size
                </label>
                <select
                  id="audit-filter-limit"
                  value={limit}
                  onChange={(e) => {
                    setLimit(Number(e.target.value));
                    setOffset(0);
                  }}
                  className={`${INPUT_CLASS} font-mono`}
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
              <div className="overflow-x-auto rounded-xl border border-[var(--hp-border)]">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] font-medium text-[var(--hp-text-secondary)]">
                      <th className="px-4 py-3">When</th>
                      <th className="px-4 py-3">Action</th>
                      <th className="px-4 py-3">Actor</th>
                      <th className="px-4 py-3">Resource</th>
                      <th className="px-4 py-3">Client IP</th>
                      <th className="px-4 py-3">Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--hp-border)]">
                    {auditLogs.map((log) => (
                      <tr
                        key={log.id}
                        className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                      >
                        <td
                          title={log.created_at}
                          className="hp-num whitespace-nowrap px-4 py-3 text-[var(--hp-text-secondary)]"
                        >
                          {formatRelativeDate(log.created_at)}
                        </td>
                        <td className="px-4 py-3">
                          <StatusBadge status={actionTone(log.action)} label={log.action} />
                        </td>
                        <td className="px-4 py-3">
                          <div className="font-medium text-[var(--hp-text-strong)]">
                            {log.actor_email || '—'}
                          </div>
                          {log.actor_user_id && (
                            <div className="font-mono text-[11px] text-[var(--hp-text-muted)]">
                              {log.actor_user_id}
                            </div>
                          )}
                        </td>
                        <td className="px-4 py-3 font-mono text-[var(--hp-text)]">
                          {log.resource_type ? (
                            <span>
                              {log.resource_type}
                              {log.resource_id ? (
                                <span className="text-[var(--hp-text-muted)]">
                                  {' '}
                                  / {log.resource_id}
                                </span>
                              ) : null}
                            </span>
                          ) : (
                            '—'
                          )}
                        </td>
                        <td className="hp-num px-4 py-3 font-mono text-[var(--hp-text-secondary)]">
                          {log.ip_address || '—'}
                        </td>
                        <td className="px-4 py-3">
                          {log.metadata && Object.keys(log.metadata).length > 0 ? (
                            <div className="flex flex-wrap gap-1.5">
                              {Object.entries(log.metadata).map(([k, v]) => (
                                <span
                                  key={k}
                                  className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--hp-text-secondary)]"
                                >
                                  {k}={v}
                                </span>
                              ))}
                            </div>
                          ) : (
                            <span className="text-[var(--hp-text-muted)]">—</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {/* Pagination */}
            <div className="flex items-center justify-between border-t border-[var(--hp-border)] pt-4 text-xs text-[var(--hp-text-secondary)]">
              <span className="hp-num">
                Showing {auditLogs.length} event{auditLogs.length === 1 ? '' : 's'} (offset {offset})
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
          </Card>
        </section>
      )}

      {/* TAB 2: PERSONAL API TOKENS */}
      {activeTab === 'tokens' && (
        <section aria-label="Personal API Tokens">
          <Card className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-[15px] font-semibold text-[var(--hp-text-strong)]">
                  Personal API Tokens
                </h2>
                <p className="mt-0.5 text-xs text-[var(--hp-text-secondary)]">
                  Scoped bearer tokens for CLI and CI/CD automation.
                </p>
              </div>
              <Button
                variant="primary"
                size="sm"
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
              <div className="overflow-x-auto rounded-xl border border-[var(--hp-border)]">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] font-medium text-[var(--hp-text-secondary)]">
                      <th className="px-4 py-3">Token Name</th>
                      <th className="px-4 py-3">Prefix</th>
                      <th className="px-4 py-3">Scopes</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3">Created / Expires</th>
                      <th className="px-4 py-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--hp-border)]">
                    {tokens.map((tok) => {
                      const st = getTokenStatus(tok);
                      const isRevoked = Boolean(tok.revoked_at);
                      return (
                        <tr
                          key={tok.id}
                          className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                        >
                          <td className="px-4 py-3.5 font-medium text-[var(--hp-text-strong)]">
                            {tok.name}
                          </td>
                          <td className="px-4 py-3.5 font-mono text-[var(--hp-text)]">
                            {tok.prefix}…
                          </td>
                          <td className="px-4 py-3.5">
                            <div className="flex flex-wrap gap-1.5">
                              {(tok.scopes ?? []).map((sc) => (
                                <span
                                  key={sc}
                                  className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--hp-text-secondary)]"
                                >
                                  {sc}
                                </span>
                              ))}
                            </div>
                          </td>
                          <td className="px-4 py-3.5">
                            <StatusBadge status={st.status} label={st.label} />
                          </td>
                          <td className="hp-num px-4 py-3.5 text-[var(--hp-text-secondary)]">
                            <div title={tok.created_at}>{formatRelativeDate(tok.created_at)}</div>
                            <div className="mt-0.5 inline-flex items-center gap-1 text-[11px] text-[var(--hp-text-muted)]">
                              <Clock className="h-3 w-3" aria-hidden="true" />
                              {tok.expires_at
                                ? `Expires ${formatRelativeDate(tok.expires_at)}`
                                : 'Never expires'}
                            </div>
                          </td>
                          <td className="px-4 py-3.5 text-right">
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
                              <span className="text-xs text-[var(--hp-text-muted)]">Revoked</span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </section>
      )}

      {/* Account Security: Panel Two-Factor Authentication (2FA / TOTP) */}
      <Suspense fallback={<SkeletonCard rows={3} />}>
        <LazyTwoFactorCard />
      </Suspense>

      {/* Extension Slot: settings.panels (renders nothing when empty) */}
      <Slot id="settings.panels" className="space-y-4" />

      {/* Create API Token Modal */}
      <Modal
        open={createModalOpen}
        onClose={() => setCreateModalOpen(false)}
        title="Create Personal API Token"
        description="Tokens inherit your RBAC permissions, constrained to the scopes selected below."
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
            <label
              htmlFor="api-token-name"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              Token Name
            </label>
            <input
              id="api-token-name"
              type="text"
              required
              value={tokenName}
              onChange={(e) => setTokenName(e.target.value)}
              placeholder="ci-github-actions"
              className="w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]"
            />
          </div>

          <div>
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-[var(--hp-text)]">Authorized Scopes</span>
              <span className="hp-num text-xs text-[var(--hp-text-secondary)]">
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
                        ? 'border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)]'
                        : 'border-[var(--hp-border)] bg-[var(--hp-elevated)] hover:border-[var(--hp-border-strong)]'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => handleToggleScope(sc.id)}
                      className="mt-0.5 h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
                    />
                    <div className="min-w-0">
                      <div className="font-mono text-xs font-medium text-[var(--hp-text-strong)]">
                        {sc.label}
                      </div>
                      <div className="text-[11px] text-[var(--hp-text-secondary)]">
                        {sc.description}
                      </div>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>

          <div>
            <label
              htmlFor="api-token-custom-scopes"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              Additional Scopes (optional, comma-separated)
            </label>
            <input
              id="api-token-custom-scopes"
              type="text"
              value={customScope}
              onChange={(e) => setCustomScope(e.target.value)}
              placeholder="backups:write, cron:read"
              className={`${INPUT_CLASS} font-mono`}
            />
          </div>

          <div>
            <label
              htmlFor="api-token-ttl"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              Expiration
            </label>
            <select
              id="api-token-ttl"
              value={ttlSeconds}
              onChange={(e) => setTtlSeconds(Number(e.target.value))}
              className={INPUT_CLASS}
            >
              {TTL_OPTIONS.map((opt) => (
                <option key={opt.label} value={opt.seconds}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-[var(--hp-text-secondary)]">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" aria-hidden="true" />
            <span>
              Prefer short-lived tokens with the narrowest required scopes. Raw secrets are shown
              once at issuance.
            </span>
          </div>
        </form>
      </Modal>
    </div>
  );
}

export default AuditAndTokensPage;
