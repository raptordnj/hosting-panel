import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { CheckCircle2, Cpu, Download, Info, Shield } from 'lucide-react';
import { api } from '../../../lib/api';
import { queryKeys, useApiMutation } from '../../../lib/queryClient';
import { useScope } from '../../../lib/scope';
import type { WizardRuntimeSchema } from '../../../lib/types';
import { ErrorBanner } from '../../../components/ErrorBanner';
import { StatusBadge } from '../../../components/StatusBadge';
import { UPSTREAM_RUNTIME_VERSIONS } from '../wizardSchema';
import type { WizardDraft, WizardVisibility } from '../wizardTypes';

interface Step3RuntimeProps {
  draft: WizardDraft;
  schema: WizardRuntimeSchema;
  visibility: WizardVisibility;
  onChange: (patch: Partial<WizardDraft>) => void;
}

export function Step3Runtime({
  draft,
  schema,
  visibility,
  onChange,
}: Step3RuntimeProps) {
  const { effectiveScope } = useScope();
  const inspectNodeId =
    draft.useSplitBuildNode && draft.buildNodeId
      ? draft.buildNodeId
      : draft.targetNodeId;

  const upstreamVersions = UPSTREAM_RUNTIME_VERSIONS[draft.providerId] ?? [];
  const [installVersion, setInstallVersion] = useState<string>(
    () => upstreamVersions[0] ?? '',
  );
  const [includeSdk, setIncludeSdk] = useState<boolean>(
    () => draft.providerId === 'dotnet',
  );

  const installedQuery = useQuery({
    queryKey: queryKeys.runtimes.installed(inspectNodeId),
    queryFn: () => api.runtimes.listInstalled(inspectNodeId),
    enabled: Boolean(inspectNodeId) && visibility.needsRuntimeVersion,
  });

  const providerInstalled = useMemo(
    () =>
      (installedQuery.data?.versions ?? []).filter(
        (v) => v.provider_id === draft.providerId,
      ),
    [installedQuery.data, draft.providerId],
  );

  const installMutation = useApiMutation({
    mutationFn: (version: string) =>
      api.runtimes.installOrUpgrade(inspectNodeId, {
        provider_id: draft.providerId,
        version,
        action: 'install',
        options: {
          verify_signature: true,
          include_sdk: draft.providerId === 'dotnet' ? includeSdk : undefined,
        },
      }),
    invalidateKeys: [queryKeys.runtimes.installed(inspectNodeId)],
    onSuccess: (res) => {
      if ('version' in res && res.version) {
        onChange({ runtimeVersion: res.version, skipRuntimeCheck: false });
      }
    },
  });

  if (!visibility.needsRuntimeVersion) {
    return (
      <div className="space-y-4">
        <div className="flex items-start gap-3 rounded-xl border border-sky-500/30 bg-sky-950/20 p-5">
          <Info className="mt-0.5 h-5 w-5 shrink-0 text-sky-400" aria-hidden="true" />
          <div className="space-y-1.5">
            <h3 className="font-semibold text-slate-100">
              {draft.providerId === 'static'
                ? 'Zero Production Runtime Required (Static Website)'
                : 'Zero Language Runtime Required (Reverse Proxy)'}
            </h3>
            <p className="text-sm text-slate-300">
              {draft.providerId === 'static'
                ? 'Static websites are served directly by Nginx with zero long-running application interpreters. Optional Stage 4 builds execute in a transient resource-limited build cgroup.'
                : 'Reverse Proxy workloads terminate TLS and balance upstream connections directly in managed Nginx configuration.'}
            </p>
          </div>
        </div>
      </div>
    );
  }

  const effectiveInstallVersion = upstreamVersions.includes(installVersion)
    ? installVersion
    : (upstreamVersions[0] ?? '');

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-slate-100">
            {schema.display_name} Runtime Version
          </h3>
          <p className="text-sm text-slate-400">
            Installed versions detected on{' '}
            <code className="font-mono text-sky-300">
              {inspectNodeId || 'unselected node'}
            </code>
            .
          </p>
        </div>
        <StatusBadge
          status={providerInstalled.length > 0 ? 'online' : 'warning'}
          label={`${providerInstalled.length} installed`}
        />
      </div>

      {visibility.canSkipRuntimeForBinary && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/20 p-4">
          <label className="flex cursor-pointer items-start gap-3">
            <input
              id="wizard-skip-runtime-check"
              type="checkbox"
              checked={draft.skipRuntimeCheck}
              onChange={(e) =>
                onChange({
                  skipRuntimeCheck: e.target.checked,
                  ...(e.target.checked ? { sourceType: 'binary' } : {}),
                })
              }
              className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-slate-950 text-emerald-500 focus:ring-emerald-500/40"
            />
            <div className="text-sm">
              <div className="font-medium text-emerald-200">
                {draft.providerId === 'go'
                  ? 'Zero-Toolchain Precompiled Binary Mode (no Go toolchain required on target node)'
                  : 'Self-Contained Deployment Mode (no .NET runtime required on target node)'}
              </div>
              <p className="mt-0.5 text-xs text-emerald-200/75">
                Skips host runtime presence validation during preflight for minimal production nodes.
              </p>
            </div>
          </label>
        </div>
      )}

      {installedQuery.error && (
        <ErrorBanner
          error={installedQuery.error}
          title="Failed to query installed runtimes on target node"
        />
      )}

      {/* Installed Versions Grid */}
      {!draft.skipRuntimeCheck && (
        <div className="space-y-4">
          {providerInstalled.length > 0 ? (
            <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
              {providerInstalled.map((ver) => {
                const selected = draft.runtimeVersion === ver.version;
                return (
                  <button
                    key={`${ver.provider_id}-${ver.version}`}
                    type="button"
                    onClick={() => onChange({ runtimeVersion: ver.version })}
                    className={`flex items-start justify-between gap-2 rounded-xl border p-3.5 text-left transition-all ${
                      selected
                        ? 'border-sky-500 bg-sky-500/10 ring-2 ring-sky-500/30'
                        : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
                    }`}
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-2 font-mono text-sm font-semibold text-slate-100">
                        <Cpu className="h-4 w-4 text-sky-400" aria-hidden="true" />
                        <span>{ver.version}</span>
                        {ver.is_default && (
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-normal text-slate-300">
                            default
                          </span>
                        )}
                      </div>
                      <div className="truncate font-mono text-[11px] text-slate-400">
                        {ver.binary_path}
                      </div>
                    </div>
                    {selected && (
                      <CheckCircle2
                        className="h-4 w-4 shrink-0 text-sky-400"
                        aria-hidden="true"
                      />
                    )}
                  </button>
                );
              })}
            </div>
          ) : (
            <div className="rounded-xl border border-amber-500/30 bg-amber-950/20 p-4 text-sm text-amber-200">
              {installedQuery.isLoading
                ? 'Inspecting installed runtimes on target node…'
                : `No ${schema.display_name} versions detected on this node yet.`}
            </div>
          )}

          {/* Direct version selector / input */}
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label
                htmlFor="wizard-runtime-version"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Selected Runtime Version
              </label>
              <input
                id="wizard-runtime-version"
                type="text"
                value={draft.runtimeVersion}
                onChange={(e) => onChange({ runtimeVersion: e.target.value.trim() })}
                placeholder={upstreamVersions[0] ?? '22.14.0'}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
              />
            </div>

            {draft.providerId === 'nodejs' && (
              <div className="flex items-end pb-1">
                <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-200">
                  <input
                    id="wizard-use-bun"
                    type="checkbox"
                    checked={draft.useBun}
                    onChange={(e) =>
                      onChange({
                        useBun: e.target.checked,
                        ...(e.target.checked ? { packageManager: 'bun' } : {}),
                      })
                    }
                    className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-sky-500 focus:ring-sky-500/40"
                  />
                  <span>Enable Bun runtime (/opt/runtimes/bun)</span>
                </label>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Global-Admin-Only One-Click Install Trigger (STRICTLY HIDDEN for non-admins!) */}
      {effectiveScope.isGlobalAdmin ? (
        <section
          aria-label="Global Admin One-Click Runtime Install"
          className="space-y-3 rounded-xl border border-violet-500/30 bg-violet-950/20 p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-violet-300">
              <Shield className="h-4 w-4 text-violet-400" aria-hidden="true" />
              <span>Global Admin: One-Click Runtime Install</span>
            </div>
            <StatusBadge status="global_admin" label="Admin Only" />
          </div>

          <p className="text-xs text-[var(--hp-text-secondary)]">
            Downloads, verifies SHA-256 + GPG signatures, and installs a coexisting version under{' '}
            <code className="font-mono">/opt/runtimes/{draft.providerId}</code> on node{' '}
            <code className="font-mono">{inspectNodeId || '(select node)'}</code>.
          </p>

          {installMutation.error && (
            <ErrorBanner
              error={installMutation.error}
              title="Runtime installation failed"
            />
          )}

          {installMutation.isSuccess && (
            <div
              role="status"
              className="rounded-lg border border-emerald-500/40 bg-emerald-950/30 px-3 py-2 text-xs text-emerald-200"
            >
              Runtime {draft.providerId}@{effectiveInstallVersion} installed and verified on target node.
            </div>
          )}

          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[180px] flex-1 space-y-1">
              <label
                htmlFor="wizard-admin-install-version"
                className="block text-xs font-medium text-violet-300"
              >
                Upstream Version
              </label>
              <select
                id="wizard-admin-install-version"
                value={effectiveInstallVersion}
                onChange={(e) => setInstallVersion(e.target.value)}
                className="w-full rounded-lg border border-violet-500/40 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-violet-400 focus:outline-none"
              >
                {upstreamVersions.map((v) => (
                  <option key={v} value={v}>
                    {`${schema.display_name} ${v}`}
                  </option>
                ))}
              </select>
            </div>

            {draft.providerId === 'dotnet' && (
              <label className="inline-flex cursor-pointer items-center gap-2 pb-2 text-xs text-violet-300">
                <input
                  type="checkbox"
                  checked={includeSdk}
                  onChange={(e) => setIncludeSdk(e.target.checked)}
                  className="h-4 w-4 rounded border-violet-500/50 bg-slate-950 text-violet-500"
                />
                <span>Include .NET SDK (for source builds)</span>
              </label>
            )}

            <button
              type="button"
              disabled={
                !inspectNodeId ||
                !effectiveInstallVersion ||
                installMutation.isPending
              }
              onClick={() => installMutation.mutate(effectiveInstallVersion)}
              className="inline-flex items-center gap-2 rounded-lg bg-violet-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-violet-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              <span>
                {installMutation.isPending
                  ? 'Installing…'
                  : 'One-Click Install Runtime'}
              </span>
            </button>
          </div>
        </section>
      ) : (
        <p className="text-xs text-slate-400">
          Need another runtime version installed on this host? Contact a{' '}
          <code className="font-mono text-slate-300">global_admin</code> to provision additional host runtimes.
        </p>
      )}
    </div>
  );
}
