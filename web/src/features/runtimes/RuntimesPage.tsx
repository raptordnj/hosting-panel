import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  AlertOctagon,
  Cpu,
  Download,
  Grid,
  Plus,
  Shield,
  Trash2,
} from 'lucide-react';
import { api, ApiError } from '../../lib/api';
import { formatRelativeDate } from '../../lib/formatters';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import { useScope } from '../../lib/scope';
import type { AvailableVersion, DistroCompatibilityMatrix, ProviderID } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  Drawer,
  EmptyState,
  Tabs,
} from '../../components/ui';

const INPUT_CLASS =
  'w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]';

const ALL_PROVIDERS: ReadonlyArray<{ id: ProviderID; label: string }> = [
  { id: 'php', label: 'PHP (PHP-FPM)' },
  { id: 'nodejs', label: 'Node.js / Bun' },
  { id: 'python', label: 'Python' },
  { id: 'go', label: 'Go' },
  { id: 'dotnet', label: 'ASP.NET Core' },
  { id: 'static', label: 'Static Websites' },
  { id: 'proxy', label: 'Reverse Proxy' },
];

const PROVIDER_PLACEHOLDERS: Record<ProviderID, string> = {
  php: '8.3',
  nodejs: '22.14.0',
  python: '3.12.9',
  go: '1.24.2',
  dotnet: '10.0.16',
  static: '1.26.3',
  proxy: '1.26.3',
};

const FALLBACK_AVAILABLE: Partial<
  Record<ProviderID, ReadonlyArray<Pick<AvailableVersion, 'version' | 'lts'>>>
> = {
  dotnet: [
    { version: '10.0.16', lts: true },
    { version: '10.0.405', lts: true },
    { version: '9.0.4', lts: false },
    { version: '8.0.14', lts: true },
  ],
  nodejs: [
    { version: '22.14.0', lts: true },
    { version: '20.19.0', lts: true },
    { version: '23.9.0', lts: false },
  ],
  go: [
    { version: '1.24.2', lts: false },
    { version: '1.23.8', lts: false },
  ],
  php: [
    { version: '8.3', lts: false },
    { version: '8.2', lts: false },
  ],
  python: [
    { version: '3.12.9', lts: false },
    { version: '3.11.11', lts: false },
  ],
};

const MATRIX_DISTROS: ReadonlyArray<{
  key: string;
  label: string;
  distroId: string;
  versionPrefix: string;
}> = [
  { key: 'ubuntu-22.04', label: 'Ubuntu 22.04 LTS', distroId: 'ubuntu', versionPrefix: '22.04' },
  { key: 'ubuntu-24.04', label: 'Ubuntu 24.04 LTS', distroId: 'ubuntu', versionPrefix: '24.04' },
  { key: 'ubuntu-26.04', label: 'Ubuntu 26.04 LTS', distroId: 'ubuntu', versionPrefix: '26.04' },
  { key: 'debian-12', label: 'Debian 12', distroId: 'debian', versionPrefix: '12' },
  { key: 'rocky-9', label: 'Rocky Linux 9', distroId: 'rocky', versionPrefix: '9' },
];

function resolveTier(entry: DistroCompatibilityMatrix | undefined): {
  status: string;
  label: string;
} {
  if (!entry) {
    return { status: 'experimental', label: 'Experimental' };
  }
  if (entry.support_tier) {
    switch (entry.support_tier) {
      case 'verified':
        return { status: 'verified', label: 'Verified' };
      case 'degraded':
        return { status: 'degraded', label: 'Degraded' };
      case 'unsupported':
        return { status: 'unsupported', label: 'Unsupported' };
      case 'experimental':
      default:
        return { status: 'experimental', label: 'Experimental' };
    }
  }
  if (entry.support === 'tier1') return { status: 'verified', label: 'Verified' };
  if (entry.support === 'tier2') return { status: 'experimental', label: 'Experimental' };
  return { status: 'unsupported', label: 'Unsupported' };
}

function isRuntimeInUseConflict(err: unknown): err is ApiError {
  if (!(err instanceof ApiError)) return false;
  if (err.status !== 409) return false;
  const text = `${err.title} ${err.detail} ${err.message}`.toLowerCase();
  return (
    text.includes('in use') ||
    text.includes('in_use') ||
    text.includes('errruntimeinuse') ||
    text.includes('dependent') ||
    text.includes('blocking')
  );
}

function extractBlockingAppIds(detail: string): string[] {
  const bracketMatch = detail.match(/\[([^\]]+)\]/);
  if (bracketMatch?.[1]) {
    return bracketMatch[1]
      .split(/[,\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }
  const matches = detail.match(/\bapp[-_][a-zA-Z0-9_-]+\b/g);
  return matches ? Array.from(new Set(matches)) : [];
}

export function RuntimesPage() {
  const { effectiveScope } = useScope();

  // Fail-closed: runtime management is global_admin-only.
  if (!effectiveScope.isGlobalAdmin) {
    return (
      <div
        role="alert"
        className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-6 text-[var(--hp-text)]"
      >
        <div className="flex items-center gap-2 font-semibold text-[var(--hp-text-strong)]">
          <Shield className="h-5 w-5 text-amber-500" aria-hidden="true" />
          <span>Administrator Access Required</span>
        </div>
        <p className="mt-2 text-sm text-[var(--hp-text-secondary)]">
          Installing, upgrading, or uninstalling host runtimes requires the{' '}
          <code className="rounded bg-[var(--hp-subtle)] px-1.5 py-0.5 font-mono text-xs text-[var(--hp-text-strong)]">
            global_admin
          </code>{' '}
          role.
        </p>
      </div>
    );
  }

  return <RuntimesAdminWorkspace />;
}

function RuntimesAdminWorkspace() {
  const nodesQuery = useQuery({
    queryKey: queryKeys.nodes.all,
    queryFn: () => api.nodes.listNodes(),
  });

  const matrixQuery = useQuery({
    queryKey: queryKeys.runtimes.matrix,
    queryFn: () => api.runtimes.getMatrix(),
  });

  const nodes = useMemo(() => nodesQuery.data ?? [], [nodesQuery.data]);
  const [selectedNodeId, setSelectedNodeId] = useState<string>('');

  useEffect(() => {
    if (nodes.length === 0) {
      setSelectedNodeId('');
      return;
    }
    if (!selectedNodeId || !nodes.some((n) => n.id === selectedNodeId)) {
      setSelectedNodeId(nodes[0].id);
    }
  }, [nodes, selectedNodeId]);

  const installedQuery = useQuery({
    queryKey: queryKeys.runtimes.installed(selectedNodeId),
    queryFn: () => api.runtimes.listInstalled(selectedNodeId),
    enabled: Boolean(selectedNodeId),
  });

  // Install / Upgrade Drawer state
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [mode, setMode] = useState<'install' | 'upgrade'>('install');
  const [providerId, setProviderId] = useState<ProviderID>('nodejs');
  const [version, setVersion] = useState('');
  const [fromVersion, setFromVersion] = useState('');
  const [setDefault, setSetDefault] = useState(false);
  const [verifySignature, setVerifySignature] = useState(true);
  const [includeSdk, setIncludeSdk] = useState(false);

  const availableQuery = useQuery({
    queryKey: queryKeys.runtimes.available(providerId),
    queryFn: () => api.runtimes.listAvailable(providerId),
    retry: false,
  });

  const quickPickVersions = useMemo(() => {
    const live = availableQuery.data;
    if (live && live.length > 0) {
      return live.slice(0, 6).map((v) => ({ version: v.version, lts: Boolean(v.lts) }));
    }
    return FALLBACK_AVAILABLE[providerId] ?? [];
  }, [availableQuery.data, providerId]);

  const installOrUpgradeMutation = useApiMutation({
    mutationFn: () =>
      api.runtimes.installOrUpgrade(
        selectedNodeId,
        mode === 'upgrade'
          ? {
              action: 'upgrade',
              provider_id: providerId,
              version: version.trim(),
              from_version: fromVersion.trim(),
              to_version: version.trim(),
              upgrade_options: {
                set_default: setDefault,
                verify_signature: verifySignature,
                keep_previous: true,
              },
            }
          : {
              action: 'install',
              provider_id: providerId,
              version: version.trim(),
              options: {
                set_default: setDefault,
                verify_signature: verifySignature,
                ...(providerId === 'dotnet' ? { include_sdk: includeSdk } : {}),
              },
            },
      ),
    invalidateKeys: [queryKeys.runtimes.installed(selectedNodeId)],
    onSuccess: () => {
      setVersion('');
      setFromVersion('');
      setDrawerOpen(false);
    },
  });

  const uninstallMutation = useApiMutation({
    mutationFn: (vars: { provider_id: ProviderID; version: string }) =>
      api.runtimes.uninstall(selectedNodeId, {
        provider_id: vars.provider_id,
        version: vars.version,
        force: false,
      }),
    invalidateKeys: [queryKeys.runtimes.installed(selectedNodeId)],
  });

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!selectedNodeId || !version.trim()) return;
    if (mode === 'upgrade' && !fromVersion.trim()) return;
    installOrUpgradeMutation.mutate();
  };

  const installedVersions = installedQuery.data?.versions ?? [];
  const matrixEntries = matrixQuery.data?.entries ?? [];

  const findMatrixCell = (
    pId: ProviderID,
    distroId: string,
    versionPrefix: string,
  ): DistroCompatibilityMatrix | undefined => {
    return matrixEntries.find(
      (entry) =>
        entry.provider_id === pId &&
        entry.distro_id.toLowerCase() === distroId &&
        entry.distro_version.startsWith(versionPrefix),
    );
  };

  const runtimeInUseError = isRuntimeInUseConflict(uninstallMutation.error)
    ? uninstallMutation.error
    : null;
  const blockingApps = runtimeInUseError
    ? extractBlockingAppIds(runtimeInUseError.detail || runtimeInUseError.message)
    : [];

  const genericError =
    nodesQuery.error ??
    matrixQuery.error ??
    installedQuery.error ??
    installOrUpgradeMutation.error ??
    (runtimeInUseError ? null : uninstallMutation.error);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            Runtimes &amp; Compatibility
          </h1>
          <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
            Manage coexisting runtime versions with cryptographic verification and safe
            reference-counted uninstalls.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-2">
            <label
              htmlFor="runtime-node-select"
              className="text-xs font-medium text-[var(--hp-text-secondary)]"
            >
              Target Node
            </label>
            <select
              id="runtime-node-select"
              value={selectedNodeId}
              onChange={(e) => setSelectedNodeId(e.target.value)}
              disabled={nodes.length === 0}
              className="h-9 rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 text-sm text-[var(--hp-text-strong)] focus:border-[var(--hp-accent)] focus:outline-none disabled:opacity-50"
            >
              {nodes.length === 0 ? (
                <option value="">No nodes enrolled</option>
              ) : (
                nodes.map((node) => (
                  <option key={node.id} value={node.id}>
                    {node.name} ({node.role})
                  </option>
                ))
              )}
            </select>
          </div>

          <Button
            variant="primary"
            size="sm"
            disabled={!selectedNodeId}
            leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => {
              installOrUpgradeMutation.reset();
              setDrawerOpen(true);
            }}
          >
            Install Runtime
          </Button>
        </div>
      </div>

      {/* Dedicated 409 Conflict ErrRuntimeInUse Blocking-App Banner */}
      {runtimeInUseError && (
        <div
          role="alert"
          data-testid="runtime-in-use-banner"
          className="flex items-start gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 px-5 py-4 text-sm text-[var(--hp-text)]"
        >
          <AlertOctagon className="mt-0.5 h-5 w-5 shrink-0 text-rose-500" aria-hidden="true" />
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2 font-semibold text-rose-500">
              <span>Uninstall Blocked — ErrRuntimeInUse</span>
              <span className="rounded-full border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 font-mono text-xs">
                HTTP 409 Conflict
              </span>
            </div>
            <p className="text-xs text-[var(--hp-text)]">
              {runtimeInUseError.detail || runtimeInUseError.message}
            </p>
            {blockingApps.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                <span className="text-xs font-medium text-[var(--hp-text-strong)]">
                  Blocking Sites:
                </span>
                {blockingApps.map((appId) => (
                  <code
                    key={appId}
                    className="rounded-md border border-rose-500/30 bg-[var(--hp-surface)] px-2 py-0.5 font-mono text-xs text-[var(--hp-text-strong)]"
                  >
                    {appId}
                  </code>
                ))}
              </div>
            )}
            <p className="text-xs text-[var(--hp-text-secondary)]">
              Migrate active or paused sites to another installed version before uninstalling this
              runtime.
            </p>
          </div>
        </div>
      )}

      <ErrorBanner error={genericError} />

      {/* Installed Runtimes (List-First) */}
      <section aria-label="Installed Runtimes">
        <Card>
          <CardHeader
            icon={<Cpu className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
            title="Installed Versions on Node"
            description="Active runtime binaries available for sites hosted on the selected node."
            badge={
              <span className="hp-num rounded-full border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
                {installedVersions.length} installed
              </span>
            }
          />

          <CardContent>
            {!selectedNodeId ? (
              <EmptyState
                icon={<Cpu className="h-5 w-5" aria-hidden="true" />}
                title="No node selected"
                description="Enroll a managed Linux node first to inspect or install runtimes."
              />
            ) : installedVersions.length === 0 ? (
              <EmptyState
                icon={<Download className="h-5 w-5" aria-hidden="true" />}
                title="No managed runtimes installed"
                description="Install PHP, Node.js, Python, Go, or .NET runtimes on this node."
                action={
                  <Button
                    variant="primary"
                    size="sm"
                    leftIcon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => setDrawerOpen(true)}
                  >
                    Install Runtime
                  </Button>
                }
              />
            ) : (
              <div className="overflow-x-auto rounded-xl border border-[var(--hp-border)]">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] text-xs font-medium text-[var(--hp-text-secondary)]">
                      <th className="px-4 py-3">Runtime</th>
                      <th className="px-4 py-3">Version</th>
                      <th className="px-4 py-3">Binary Path</th>
                      <th className="px-4 py-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--hp-border)]">
                    {installedVersions.map((ver) => (
                      <tr
                        key={`${ver.provider_id}-${ver.version}`}
                        className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                      >
                        <td className="px-4 py-3.5">
                          <span className="inline-flex items-center rounded-full border border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] px-2.5 py-0.5 font-mono text-xs font-medium text-[var(--hp-text)]">
                            {ver.provider_id}
                          </span>
                        </td>
                        <td className="px-4 py-3.5">
                          <div className="flex items-center gap-2 font-mono text-xs text-[var(--hp-text-strong)]">
                            <span>{ver.version}</span>
                            {ver.is_default && <StatusBadge status="active" label="Default" />}
                          </div>
                        </td>
                        <td className="px-4 py-3.5 font-mono text-xs text-[var(--hp-text-secondary)]">
                          {ver.binary_path}
                        </td>
                        <td className="px-4 py-3.5 text-right">
                          <Button
                            size="xs"
                            variant="danger"
                            onClick={() =>
                              uninstallMutation.mutate({
                                provider_id: ver.provider_id,
                                version: ver.version,
                              })
                            }
                            disabled={uninstallMutation.isPending}
                            aria-label={`Uninstall ${ver.provider_id} ${ver.version}`}
                            leftIcon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                          >
                            Uninstall
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      </section>

      {/* Live 15-Gate Distro Compatibility Matrix */}
      <section aria-label="15-Gate Distro Compatibility Matrix">
        <Card>
          <CardHeader
            icon={<Grid className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
            title="15-Gate Distro Compatibility Matrix"
            description="Automated verification status across supported Linux distributions."
            actions={
              matrixQuery.data?.generated_at ? (
                <span
                  title={matrixQuery.data.generated_at}
                  className="text-xs text-[var(--hp-text-secondary)]"
                >
                  Updated {formatRelativeDate(matrixQuery.data.generated_at)}
                </span>
              ) : undefined
            }
          />

          <CardContent>
            <div className="overflow-x-auto rounded-xl border border-[var(--hp-border)]">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] text-xs font-medium text-[var(--hp-text-secondary)]">
                    <th className="px-4 py-3">Runtime Provider</th>
                    {MATRIX_DISTROS.map((distro) => (
                      <th key={distro.key} className="px-4 py-3">
                        {distro.label}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--hp-border)]">
                  {ALL_PROVIDERS.map((provider) => (
                    <tr
                      key={provider.id}
                      className="transition-colors hover:bg-[var(--hp-elevated)]/70"
                    >
                      <td className="px-4 py-3.5">
                        <div className="font-medium text-[var(--hp-text-strong)]">
                          {provider.label}
                        </div>
                        <div className="font-mono text-xs text-[var(--hp-text-muted)]">
                          {provider.id}
                        </div>
                      </td>
                      {MATRIX_DISTROS.map((distro) => {
                        const cell = findMatrixCell(
                          provider.id,
                          distro.distroId,
                          distro.versionPrefix,
                        );
                        const tier = resolveTier(cell);
                        return (
                          <td key={distro.key} className="px-4 py-3.5">
                            <div className="space-y-1">
                              <StatusBadge status={tier.status} label={tier.label} />
                              {cell?.gates_passed !== undefined && (
                                <div className="hp-num text-xs text-[var(--hp-text-secondary)]">
                                  {cell.gates_passed}/15 gates
                                  {cell.min_version ? ` · ≥ ${cell.min_version}` : ''}
                                </div>
                              )}
                            </div>
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      </section>

      {/* DRAWER: INSTALL OR UPGRADE RUNTIME */}
      <Drawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        title="Install or Upgrade Runtime"
        description="Install a verified runtime release side-by-side or upgrade an existing version on the target node."
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setDrawerOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="install-runtime-form"
              variant="primary"
              size="sm"
              loading={installOrUpgradeMutation.isPending}
              disabled={
                !selectedNodeId ||
                !version.trim() ||
                (mode === 'upgrade' && !fromVersion.trim())
              }
            >
              {mode === 'upgrade' ? 'Upgrade Runtime Version' : 'Install Runtime Version'}
            </Button>
          </>
        }
      >
        <form id="install-runtime-form" onSubmit={handleSubmit} className="space-y-4">
          {installOrUpgradeMutation.error && (
            <ErrorBanner error={installOrUpgradeMutation.error} />
          )}

          <Tabs
            variant="segmented"
            ariaLabel="Runtime operation mode"
            activeTab={mode}
            onChange={(next) => setMode(next)}
            items={[
              { id: 'install', label: 'Install' },
              { id: 'upgrade', label: 'Upgrade' },
            ]}
          />

          <div>
            <label
              htmlFor="runtime-provider"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              Runtime Provider
            </label>
            <select
              id="runtime-provider"
              value={providerId}
              onChange={(e) => setProviderId(e.target.value as ProviderID)}
              className={INPUT_CLASS}
            >
              {ALL_PROVIDERS.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
          </div>

          {mode === 'upgrade' && (
            <div>
              <label
                htmlFor="runtime-from-version"
                className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
              >
                From Version
              </label>
              <input
                id="runtime-from-version"
                type="text"
                required
                value={fromVersion}
                onChange={(e) => setFromVersion(e.target.value)}
                placeholder="20.18.0"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
          )}

          <div>
            <label
              htmlFor="runtime-version"
              className="mb-1.5 block text-xs font-medium text-[var(--hp-text)]"
            >
              {mode === 'upgrade' ? 'Target Version' : 'Version'}
            </label>
            <input
              id="runtime-version"
              type="text"
              required
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              placeholder={PROVIDER_PLACEHOLDERS[providerId]}
              className={`${INPUT_CLASS} font-mono`}
            />
            {quickPickVersions.length > 0 && (
              <div className="mt-2.5 flex flex-wrap gap-1.5" aria-label="Recommended versions">
                {quickPickVersions.map((item) => (
                  <button
                    key={item.version}
                    type="button"
                    onClick={() => setVersion(item.version)}
                    className={`rounded-lg border px-2.5 py-1 font-mono text-xs transition-colors ${
                      version === item.version
                        ? 'border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                        : 'border-[var(--hp-border-strong)] bg-[var(--hp-elevated)] text-[var(--hp-text)] hover:bg-[var(--hp-subtle)]'
                    }`}
                  >
                    {item.version}
                    {item.lts ? ' LTS' : ''}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="space-y-2.5 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-3.5 text-xs text-[var(--hp-text)]">
            {providerId === 'dotnet' && mode === 'install' && (
              <label className="flex items-center gap-2.5">
                <input
                  type="checkbox"
                  checked={includeSdk}
                  onChange={(e) => setIncludeSdk(e.target.checked)}
                  className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
                />
                Include .NET SDK (required for building from source)
              </label>
            )}

            <label className="flex items-center gap-2.5">
              <input
                type="checkbox"
                checked={verifySignature}
                onChange={(e) => setVerifySignature(e.target.checked)}
                className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
              />
              Enforce SHA-256 &amp; GPG cryptographic verification
            </label>

            <label className="flex items-center gap-2.5">
              <input
                type="checkbox"
                checked={setDefault}
                onChange={(e) => setSetDefault(e.target.checked)}
                className="h-4 w-4 rounded border-[var(--hp-border-strong)] accent-[var(--hp-accent)]"
              />
              Set as default node version
            </label>
          </div>
        </form>
      </Drawer>
    </div>
  );
}
