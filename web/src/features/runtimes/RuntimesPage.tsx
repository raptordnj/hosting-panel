import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  AlertOctagon,
  ArrowUpCircle,
  Cpu,
  Download,
  Grid,
  Shield,
  Trash2,
} from 'lucide-react';
import { api, ApiError } from '../../lib/api';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import { useScope } from '../../lib/scope';
import type { AvailableVersion, DistroCompatibilityMatrix, ProviderID } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';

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

const FALLBACK_AVAILABLE: Partial<Record<ProviderID, ReadonlyArray<Pick<AvailableVersion, 'version' | 'lts'>>>> = {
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
        className="rounded-xl border border-amber-500/40 bg-amber-950/30 p-6 text-amber-100"
      >
        <div className="flex items-center gap-2 font-semibold text-amber-200">
          <Shield className="h-5 w-5 text-amber-400" aria-hidden="true" />
          <span>Administrator Access Required</span>
        </div>
        <p className="mt-2 text-sm text-amber-200/85">
          Installing, upgrading, or uninstalling host runtimes requires the{' '}
          <code className="rounded bg-amber-900/50 px-1.5 py-0.5 font-mono text-xs">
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

  // Install / Upgrade form state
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
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-50">
            Runtimes &amp; 15-Gate Compatibility Matrix
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Manage coexisting host runtime installations with SHA-256/GPG verification and
            reference-counted uninstall protection.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <label
            htmlFor="runtime-node-select"
            className="text-xs font-medium uppercase tracking-wider text-slate-400"
          >
            Target Node
          </label>
          <select
            id="runtime-node-select"
            value={selectedNodeId}
            onChange={(e) => setSelectedNodeId(e.target.value)}
            disabled={nodes.length === 0}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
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
      </div>

      {/* Dedicated 409 Conflict ErrRuntimeInUse Blocking-App Banner */}
      {runtimeInUseError && (
        <div
          role="alert"
          data-testid="runtime-in-use-banner"
          className="flex items-start gap-3 rounded-xl border border-rose-500/60 bg-rose-950/50 px-5 py-4 text-sm text-rose-100"
        >
          <AlertOctagon className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" aria-hidden="true" />
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2 font-semibold text-rose-200">
              <span>Uninstall Blocked — ErrRuntimeInUse</span>
              <span className="rounded bg-rose-900/80 px-1.5 py-0.5 font-mono text-xs text-rose-200">
                HTTP 409 Conflict
              </span>
            </div>
            <p className="text-xs text-rose-100/90">
              {runtimeInUseError.detail || runtimeInUseError.message}
            </p>
            {blockingApps.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                <span className="text-xs font-medium text-rose-200">Blocking Apps:</span>
                {blockingApps.map((appId) => (
                  <code
                    key={appId}
                    className="rounded border border-rose-500/40 bg-rose-900/50 px-2 py-0.5 font-mono text-xs text-rose-100"
                  >
                    {appId}
                  </code>
                ))}
              </div>
            )}
            <p className="text-xs text-rose-200/80">
              Migrate active or paused applications to another installed version before uninstalling
              this runtime.
            </p>
          </div>
        </div>
      )}

      <ErrorBanner error={genericError} />

      {/* Installed Runtimes + Install/Upgrade Manager */}
      <div className="grid gap-6 lg:grid-cols-12">
        <section
          aria-label="Installed Runtimes"
          className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 lg:col-span-7"
        >
          <div className="mb-4 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Cpu className="h-4 w-4 text-sky-400" aria-hidden="true" />
              <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
                Installed Versions on Node
              </h3>
            </div>
            <span className="font-mono text-xs text-slate-400">
              {installedVersions.length} installed
            </span>
          </div>

          {!selectedNodeId ? (
            <p className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-sm text-slate-500">
              Enroll a managed Linux node first to inspect or install runtimes.
            </p>
          ) : installedVersions.length === 0 ? (
            <p className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-sm text-slate-500">
              No managed runtimes detected on this node yet.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                    <th className="pb-2.5 pr-4">Runtime</th>
                    <th className="pb-2.5 pr-4">Version</th>
                    <th className="pb-2.5 pr-4">Binary Path</th>
                    <th className="pb-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {installedVersions.map((ver) => (
                    <tr
                      key={`${ver.provider_id}-${ver.version}`}
                      className="hover:bg-slate-800/30"
                    >
                      <td className="py-3 pr-4 font-mono text-xs font-medium text-sky-300">
                        {ver.provider_id}
                      </td>
                      <td className="py-3 pr-4">
                        <div className="flex items-center gap-2 font-mono text-xs text-slate-100">
                          <span>{ver.version}</span>
                          {ver.is_default && <StatusBadge status="active" label="Default" />}
                        </div>
                      </td>
                      <td className="py-3 pr-4 font-mono text-xs text-slate-400">
                        {ver.binary_path}
                      </td>
                      <td className="py-3 text-right">
                        <button
                          type="button"
                          onClick={() =>
                            uninstallMutation.mutate({
                              provider_id: ver.provider_id,
                              version: ver.version,
                            })
                          }
                          disabled={uninstallMutation.isPending}
                          aria-label={`Uninstall ${ver.provider_id} ${ver.version}`}
                          className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-300 transition-colors hover:bg-rose-500/20 disabled:opacity-50"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          Uninstall
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Install / Upgrade Runtime Form */}
        <section
          aria-label="Install or Upgrade Runtime"
          className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 lg:col-span-5"
        >
          <div className="mb-4 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {mode === 'install' ? (
                <Download className="h-4 w-4 text-sky-400" aria-hidden="true" />
              ) : (
                <ArrowUpCircle className="h-4 w-4 text-teal-400" aria-hidden="true" />
              )}
              <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
                {mode === 'install' ? 'Install Runtime' : 'Upgrade Runtime'}
              </h3>
            </div>

            <div className="flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setMode('install')}
                className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                  mode === 'install'
                    ? 'bg-sky-500/20 text-sky-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Install
              </button>
              <button
                type="button"
                onClick={() => setMode('upgrade')}
                className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                  mode === 'upgrade'
                    ? 'bg-teal-500/20 text-teal-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Upgrade
              </button>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="space-y-3">
            <div>
              <label htmlFor="runtime-provider" className="block text-xs text-slate-400">
                Runtime Provider
              </label>
              <select
                id="runtime-provider"
                value={providerId}
                onChange={(e) => setProviderId(e.target.value as ProviderID)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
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
                <label htmlFor="runtime-from-version" className="block text-xs text-slate-400">
                  From Version
                </label>
                <input
                  id="runtime-from-version"
                  type="text"
                  required
                  value={fromVersion}
                  onChange={(e) => setFromVersion(e.target.value)}
                  placeholder="20.18.0"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-sm text-slate-100 focus:border-teal-500 focus:outline-none"
                />
              </div>
            )}

            <div>
              <label htmlFor="runtime-version" className="block text-xs text-slate-400">
                {mode === 'upgrade' ? 'Target Version' : 'Version'}
              </label>
              <input
                id="runtime-version"
                type="text"
                required
                value={version}
                onChange={(e) => setVersion(e.target.value)}
                placeholder={PROVIDER_PLACEHOLDERS[providerId]}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              />
              {quickPickVersions.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1.5" aria-label="Recommended versions">
                  {quickPickVersions.map((item) => (
                    <button
                      key={item.version}
                      type="button"
                      onClick={() => setVersion(item.version)}
                      className={`rounded-md border px-2 py-0.5 font-mono text-[11px] transition-colors ${
                        version === item.version
                          ? 'border-sky-400 bg-sky-500/20 text-sky-200'
                          : 'border-slate-700/80 bg-slate-950/70 text-slate-300 hover:border-sky-500/60 hover:text-sky-200'
                      }`}
                    >
                      {item.version}
                      {item.lts ? ' LTS' : ''}
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="space-y-2 pt-1 text-xs text-slate-300">
              {providerId === 'dotnet' && mode === 'install' && (
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={includeSdk}
                    onChange={(e) => setIncludeSdk(e.target.checked)}
                    className="rounded border-slate-700 bg-slate-950 text-sky-500 focus:ring-sky-500"
                  />
                  Include .NET SDK (required for building from source)
                </label>
              )}

              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={verifySignature}
                  onChange={(e) => setVerifySignature(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-950 text-sky-500 focus:ring-sky-500"
                />
                Enforce SHA-256 &amp; GPG cryptographic verification
              </label>

              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={setDefault}
                  onChange={(e) => setSetDefault(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-950 text-sky-500 focus:ring-sky-500"
                />
                Set as default node version
              </label>
            </div>

            <button
              type="submit"
              disabled={
                installOrUpgradeMutation.isPending ||
                !selectedNodeId ||
                !version.trim() ||
                (mode === 'upgrade' && !fromVersion.trim())
              }
              className="w-full rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 transition-colors hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {installOrUpgradeMutation.isPending
                ? mode === 'upgrade'
                  ? 'Upgrading Runtime…'
                  : 'Installing Runtime…'
                : mode === 'upgrade'
                  ? 'Upgrade Runtime Version'
                  : 'Install Runtime Version'}
            </button>
          </form>
        </section>
      </div>

      {/* Live 15-Gate Distro Compatibility Matrix */}
      <section
        aria-label="15-Gate Distro Compatibility Matrix"
        className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5"
      >
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Grid className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              15-Gate Distro Compatibility Matrix
            </h3>
          </div>
          {matrixQuery.data?.generated_at && (
            <span className="font-mono text-xs text-slate-500">
              Snapshot: {matrixQuery.data.generated_at}
            </span>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                <th className="pb-3 pr-4">Runtime Provider</th>
                {MATRIX_DISTROS.map((distro) => (
                  <th key={distro.key} className="pb-3 pr-4">
                    {distro.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {ALL_PROVIDERS.map((provider) => (
                <tr key={provider.id} className="hover:bg-slate-800/30">
                  <td className="py-3 pr-4">
                    <div className="font-medium text-slate-100">{provider.label}</div>
                    <div className="font-mono text-xs text-slate-500">{provider.id}</div>
                  </td>
                  {MATRIX_DISTROS.map((distro) => {
                    const cell = findMatrixCell(provider.id, distro.distroId, distro.versionPrefix);
                    const tier = resolveTier(cell);
                    return (
                      <td key={distro.key} className="py-3 pr-4">
                        <div className="space-y-1">
                          <StatusBadge status={tier.status} label={tier.label} />
                          {cell?.gates_passed !== undefined && (
                            <div className="font-mono text-[11px] text-slate-400">
                              {cell.gates_passed}/15 gates
                            </div>
                          )}
                          {cell?.min_version && (
                            <div className="font-mono text-[10px] text-slate-500">
                              ≥ {cell.min_version}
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
      </section>
    </div>
  );
}
