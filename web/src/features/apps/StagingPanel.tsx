import { useEffect, useState, type FormEvent } from 'react';
import { ArrowUpRight, Copy, GitBranch } from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import type { AppSpec, Workflow } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';

export interface StagingPanelProps {
  app: AppSpec;
  stagingClones?: readonly AppSpec[];
  onStagingCreated?: (stagingApp: AppSpec) => void;
}

function makeIdempotencyKey(prefix: string, appId: string): string {
  const rand = Math.random().toString(36).slice(2, 10);
  return `${prefix}-${appId}-${Date.now()}-${rand}`;
}

export function StagingPanel({ app, stagingClones = [], onStagingCreated }: StagingPanelProps) {
  const isStagingApp = Boolean(app.staging_of_app_id);

  const [stagingDomain, setStagingDomain] = useState(
    app.primary_domain ? `staging.${app.primary_domain}` : '',
  );
  const [stagingName, setStagingName] = useState(`${app.name} Staging`);
  const [stagingSlug, setStagingSlug] = useState(`${app.slug}-staging`);
  const [cloneSecrets, setCloneSecrets] = useState(true);
  const [createdStaging, setCreatedStaging] = useState<AppSpec | null>(null);
  const [promoteReleaseId, setPromoteReleaseId] = useState(app.active_release_id ?? '');
  const [promotedWorkflow, setPromotedWorkflow] = useState<Workflow | null>(null);

  useEffect(() => {
    setStagingDomain(app.primary_domain ? `staging.${app.primary_domain}` : '');
    setStagingName(`${app.name} Staging`);
    setStagingSlug(`${app.slug}-staging`);
    setCloneSecrets(true);
    setCreatedStaging(null);
    setPromoteReleaseId(app.active_release_id ?? '');
    setPromotedWorkflow(null);
  }, [app.id, app.name, app.slug, app.primary_domain, app.active_release_id]);

  const cloneMutation = useApiMutation({
    mutationFn: () =>
      api.apps.cloneToStaging(app.id, {
        name: stagingName.trim() || undefined,
        slug: stagingSlug.trim() || undefined,
        primary_domain: stagingDomain.trim(),
        clone_secrets: cloneSecrets,
      }),
    invalidateKeys: [queryKeys.apps.all, queryKeys.apps.detail(app.id)],
    onSuccess: (created) => {
      setCreatedStaging(created);
      onStagingCreated?.(created);
    },
  });

  const promoteMutation = useApiMutation({
    mutationFn: (vars: { sourceStagingAppId: string; releaseId?: string }) =>
      api.workflows.submitStagingPromote(vars.sourceStagingAppId, {
        idempotency_key: makeIdempotencyKey('promote', vars.sourceStagingAppId),
        release_id: vars.releaseId?.trim() || undefined,
      }),
    invalidateKeys: (_data, vars) => [
      queryKeys.apps.all,
      queryKeys.apps.detail(app.id),
      queryKeys.apps.workflows(app.id),
      queryKeys.apps.workflows(vars.sourceStagingAppId),
      ...(app.staging_of_app_id
        ? [
            queryKeys.apps.detail(app.staging_of_app_id),
            queryKeys.apps.workflows(app.staging_of_app_id),
          ]
        : []),
    ],
    onSuccess: (wf) => {
      setPromotedWorkflow(wf);
    },
  });

  const handleClone = (e: FormEvent) => {
    e.preventDefault();
    if (!stagingDomain.trim()) return;
    setCreatedStaging(null);
    cloneMutation.mutate();
  };

  return (
    <section
      aria-label="Staging & Promotion"
      className="rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <GitBranch className="h-4 w-4 text-teal-400" aria-hidden="true" />
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
            Staging Environment &amp; Promotion
          </h3>
        </div>
        {isStagingApp && <StatusBadge status="provisioning" label="Staging Clone" />}
      </div>

      <ErrorBanner error={cloneMutation.error ?? promoteMutation.error} className="mt-4" />

      {createdStaging && (
        <div
          role="status"
          className="mt-4 rounded-lg border border-emerald-500/30 bg-emerald-950/40 px-4 py-3 text-xs text-emerald-100"
        >
          Cloned staging app <strong className="font-mono">{createdStaging.slug}</strong> (
          {createdStaging.primary_domain || createdStaging.id}) successfully.
        </div>
      )}

      {promotedWorkflow && (
        <div
          role="status"
          className="mt-4 rounded-lg border border-sky-500/30 bg-sky-950/40 px-4 py-3 text-xs text-sky-100"
        >
          Promotion workflow <strong className="font-mono">{promotedWorkflow.id}</strong> submitted (
          {promotedWorkflow.status}).
        </div>
      )}

      {isStagingApp ? (
        <div className="mt-4 space-y-4">
          <p className="text-xs text-slate-400">
            This staging environment is linked to production app{' '}
            <code className="font-mono text-sky-300">{app.staging_of_app_id}</code>. Promote its
            verified artifact directly to production with zero rebuild drift.
          </p>

          <div>
            <label htmlFor="promote-release-id" className="block text-xs text-slate-400">
              Release ID to Promote (optional — defaults to active staging release)
            </label>
            <input
              id="promote-release-id"
              type="text"
              value={promoteReleaseId}
              onChange={(e) => setPromoteReleaseId(e.target.value)}
              placeholder={app.active_release_id || 'rel-active'}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-teal-500 focus:outline-none"
            />
          </div>

          <button
            type="button"
            onClick={() =>
              promoteMutation.mutate({
                sourceStagingAppId: app.id,
                releaseId: promoteReleaseId,
              })
            }
            disabled={promoteMutation.isPending}
            className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-teal-500 px-4 py-2 text-xs font-semibold text-slate-950 transition-colors hover:bg-teal-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <ArrowUpRight className="h-4 w-4" aria-hidden="true" />
            {promoteMutation.isPending
              ? 'Promoting to Production…'
              : 'Promote Staging to Production'}
          </button>
        </div>
      ) : (
        <div className="mt-4 space-y-5">
          {/* Clone to Staging Form */}
          <form onSubmit={handleClone} className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="staging-name" className="block text-xs text-slate-400">
                  Staging Name
                </label>
                <input
                  id="staging-name"
                  type="text"
                  value={stagingName}
                  onChange={(e) => setStagingName(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-teal-500 focus:outline-none"
                />
              </div>

              <div>
                <label htmlFor="staging-slug" className="block text-xs text-slate-400">
                  Staging Slug
                </label>
                <input
                  id="staging-slug"
                  type="text"
                  value={stagingSlug}
                  onChange={(e) => setStagingSlug(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-teal-500 focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label htmlFor="staging-domain" className="block text-xs text-slate-400">
                Staging Primary Domain
              </label>
              <input
                id="staging-domain"
                type="text"
                required
                value={stagingDomain}
                onChange={(e) => setStagingDomain(e.target.value)}
                placeholder="staging.app.example.com"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-teal-500 focus:outline-none"
              />
            </div>

            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={cloneSecrets}
                onChange={(e) => setCloneSecrets(e.target.checked)}
                className="rounded border-slate-700 bg-slate-950 text-teal-500 focus:ring-teal-500"
              />
              Clone encrypted secrets into isolated staging store
            </label>

            <button
              type="submit"
              disabled={cloneMutation.isPending || !stagingDomain.trim()}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-teal-500 px-4 py-2 text-xs font-semibold text-slate-950 transition-colors hover:bg-teal-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              {cloneMutation.isPending ? 'Cloning to Staging…' : 'Clone to Staging'}
            </button>
          </form>

          {/* Existing Staging Clones with One-Click Promote */}
          {stagingClones.length > 0 && (
            <div className="space-y-2 border-t border-slate-800/80 pt-4">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Linked Staging Environments
              </div>
              <ul className="space-y-2">
                {stagingClones.map((clone) => (
                  <li
                    key={clone.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2.5 text-xs"
                  >
                    <div>
                      <div className="font-medium text-slate-100">{clone.name}</div>
                      <div className="font-mono text-slate-400">
                        {clone.primary_domain || clone.slug}
                        {clone.active_release_id ? ` · ${clone.active_release_id}` : ''}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        promoteMutation.mutate({
                          sourceStagingAppId: clone.id,
                          releaseId: clone.active_release_id,
                        })
                      }
                      disabled={promoteMutation.isPending}
                      className="inline-flex items-center gap-1 rounded-md border border-teal-500/40 bg-teal-500/15 px-2.5 py-1 text-xs font-medium text-teal-200 transition-colors hover:bg-teal-500/25 disabled:opacity-50"
                    >
                      <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                      Promote to Production
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
