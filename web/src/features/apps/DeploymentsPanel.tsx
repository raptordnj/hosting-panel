import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, History, Rocket, RotateCcw } from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import type { AppSpec, Workflow } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';

export interface DeploymentsPanelProps {
  app: AppSpec;
}

function makeIdempotencyKey(prefix: string, appId: string): string {
  const rand = Math.random().toString(36).slice(2, 10);
  return `${prefix}-${appId}-${Date.now()}-${rand}`;
}

function readStringField(obj: Record<string, unknown> | undefined, key: string): string | undefined {
  if (!obj) return undefined;
  const val = obj[key];
  return typeof val === 'string' && val.trim() !== '' ? val.trim() : undefined;
}

function readBoolField(obj: Record<string, unknown> | undefined, key: string): boolean {
  if (!obj) return false;
  const val = obj[key];
  return val === true || val === 'true';
}

function extractReleaseId(wf: Workflow): string | undefined {
  return (
    readStringField(wf.payload, 'release_id') ??
    readStringField(wf.payload, 'target_release_id') ??
    undefined
  );
}

function extractIrreversibleWarning(wf: Workflow): string | null {
  const direct = (wf as unknown as Record<string, unknown>)['irreversible_migration_warning'];
  if (typeof direct === 'string' && direct.trim() !== '') {
    return direct.trim();
  }
  const fromPayload = readStringField(wf.payload, 'irreversible_migration_warning');
  if (fromPayload) return fromPayload;

  const resultMeta = wf.payload?.['result_metadata'];
  if (resultMeta && typeof resultMeta === 'object' && !Array.isArray(resultMeta)) {
    const nested = readStringField(
      resultMeta as Record<string, unknown>,
      'irreversible_migration_warning',
    );
    if (nested) return nested;
  }
  return null;
}

function workflowHasIrreversibleMigration(wf: Workflow): boolean {
  return (
    readBoolField(wf.payload, 'irreversible_migration_ran') ||
    readBoolField(wf.payload, 'irreversible_migration')
  );
}

export function DeploymentsPanel({ app }: DeploymentsPanelProps) {
  const workflowsQuery = useQuery({
    queryKey: queryKeys.apps.workflows(app.id),
    queryFn: () => api.workflows.listAppWorkflows(app.id),
    enabled: Boolean(app.id),
    staleTime: 0,
  });

  const [gitRef, setGitRef] = useState('main');
  const [commitSha, setCommitSha] = useState('');
  const [activeMigrationWarning, setActiveMigrationWarning] = useState<string | null>(null);

  useEffect(() => {
    setGitRef('main');
    setCommitSha('');
    setActiveMigrationWarning(null);
  }, [app.id]);

  const workflows = useMemo(() => {
    const list = workflowsQuery.data ?? [];
    return [...list].sort((a, b) => b.created_at.localeCompare(a.created_at));
  }, [workflowsQuery.data]);

  // Also detect any rollback warning recorded in the workflow history
  const historyMigrationWarning = useMemo(() => {
    for (const wf of workflows) {
      const warning = extractIrreversibleWarning(wf);
      if (warning) return warning;
    }
    return null;
  }, [workflows]);

  const deployMutation = useApiMutation({
    mutationFn: () =>
      api.workflows.submitDeploy(app.id, {
        idempotency_key: makeIdempotencyKey('deploy', app.id),
        git_ref: gitRef.trim() || undefined,
        commit_sha: commitSha.trim() || undefined,
      }),
    invalidateKeys: [
      queryKeys.apps.workflows(app.id),
      queryKeys.apps.detail(app.id),
      queryKeys.apps.all,
    ],
    onSuccess: () => {
      setCommitSha('');
    },
  });

  const rollbackMutation = useApiMutation({
    mutationFn: (vars: { targetReleaseId: string; crossedIrreversibleReleases: string[] }) =>
      api.workflows.submitRollback(app.id, {
        idempotency_key: makeIdempotencyKey('rollback', app.id),
        target_release_id: vars.targetReleaseId,
      }),
    invalidateKeys: [
      queryKeys.apps.workflows(app.id),
      queryKeys.apps.detail(app.id),
      queryKeys.apps.all,
    ],
    onSuccess: (wf, vars) => {
      const serverWarning = extractIrreversibleWarning(wf);
      if (serverWarning) {
        setActiveMigrationWarning(serverWarning);
      } else if (vars.crossedIrreversibleReleases.length > 0) {
        setActiveMigrationWarning(
          `Rollback to ${vars.targetReleaseId} crosses irreversible database migration(s) executed in release(s): ${vars.crossedIrreversibleReleases.join(', ')}. Manual schema verification or snapshot restore is required.`,
        );
      } else {
        setActiveMigrationWarning(null);
      }
    },
  });

  const handleDeploySubmit = (e: FormEvent) => {
    e.preventDefault();
    deployMutation.mutate();
  };

  // Compute releases newer than a given workflow index that ran an irreversible migration
  const findCrossedIrreversibleReleases = (targetIndex: number): string[] => {
    const crossed: string[] = [];
    for (let i = 0; i < targetIndex; i++) {
      const newer = workflows[i];
      if (newer.kind === 'DEPLOY_APP' && workflowHasIrreversibleMigration(newer)) {
        crossed.push(extractReleaseId(newer) ?? newer.id);
      }
    }
    return crossed;
  };

  const displayedWarning = activeMigrationWarning ?? historyMigrationWarning;

  return (
    <section
      aria-label="Deployments & Rollback"
      className="rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <History className="h-4 w-4 text-sky-400" aria-hidden="true" />
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
            Deployments &amp; Instant Rollback
          </h3>
        </div>
        {app.active_release_id && (
          <span className="rounded-md border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-xs text-sky-300">
            Active: {app.active_release_id}
          </span>
        )}
      </div>

      <ErrorBanner
        error={workflowsQuery.error ?? deployMutation.error ?? rollbackMutation.error}
        className="mt-4"
      />

      {displayedWarning && (
        <div
          role="alert"
          data-testid="irreversible-migration-warning"
          className="mt-4 flex items-start gap-3 rounded-lg border border-amber-500/60 bg-amber-950/50 px-4 py-3 text-sm text-amber-100"
        >
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" aria-hidden="true" />
          <div className="space-y-1">
            <div className="font-semibold text-amber-200">
              IrreversibleMigrationWarning — Database Schema Divergence
            </div>
            <p className="text-xs text-amber-100/90">{displayedWarning}</p>
          </div>
        </div>
      )}

      {/* Trigger Deploy Form */}
      <form
        onSubmit={handleDeploySubmit}
        className="mt-4 grid gap-2.5 rounded-lg border border-slate-800 bg-slate-950/60 p-3 sm:grid-cols-12"
      >
        <div className="sm:col-span-4">
          <label htmlFor="deploy-git-ref" className="block text-[11px] text-slate-400">
            Git Ref / Branch
          </label>
          <input
            id="deploy-git-ref"
            type="text"
            value={gitRef}
            onChange={(e) => setGitRef(e.target.value)}
            placeholder="main"
            className="mt-1 w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div className="sm:col-span-5">
          <label htmlFor="deploy-commit-sha" className="block text-[11px] text-slate-400">
            Commit SHA (optional)
          </label>
          <input
            id="deploy-commit-sha"
            type="text"
            value={commitSha}
            onChange={(e) => setCommitSha(e.target.value)}
            placeholder="HEAD"
            className="mt-1 w-full rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div className="flex items-end sm:col-span-3">
          <button
            type="submit"
            disabled={deployMutation.isPending}
            className="inline-flex w-full items-center justify-center gap-1.5 rounded-md bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition-colors hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Rocket className="h-3.5 w-3.5" aria-hidden="true" />
            {deployMutation.isPending ? 'Deploying…' : 'Trigger Deploy'}
          </button>
        </div>
      </form>

      {/* Deployment History Table */}
      <div className="mt-4">
        {workflows.length === 0 ? (
          <p className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-xs text-slate-500">
            No deployments recorded for this application yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 uppercase tracking-wider text-slate-400">
                  <th className="pb-2 pr-3">Release / Workflow</th>
                  <th className="pb-2 pr-3">Kind</th>
                  <th className="pb-2 pr-3">Status</th>
                  <th className="pb-2 pr-3">Created</th>
                  <th className="pb-2 text-right">Rollback</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {workflows.map((wf, idx) => {
                  const releaseId = extractReleaseId(wf);
                  const isActiveRelease = Boolean(releaseId && releaseId === app.active_release_id);
                  const canRollback =
                    wf.kind === 'DEPLOY_APP' &&
                    wf.status === 'SUCCEEDED' &&
                    Boolean(releaseId) &&
                    !isActiveRelease;
                  const crossedIrreversible = canRollback
                    ? findCrossedIrreversibleReleases(idx)
                    : [];
                  const ranMigration = workflowHasIrreversibleMigration(wf);

                  return (
                    <tr key={wf.id} className="hover:bg-slate-800/30">
                      <td className="py-2.5 pr-3">
                        <div className="flex flex-wrap items-center gap-1.5 font-mono text-slate-100">
                          <span>{releaseId ?? wf.id}</span>
                          {isActiveRelease && <StatusBadge status="active" label="Live" />}
                          {ranMigration && (
                            <StatusBadge status="warning" label="Irreversible Migration" />
                          )}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500">
                          {readStringField(wf.payload, 'commit_sha') ?? wf.id}
                        </div>
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-slate-300">{wf.kind}</td>
                      <td className="py-2.5 pr-3">
                        <StatusBadge status={wf.status} />
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-slate-400">{wf.created_at}</td>
                      <td className="py-2.5 text-right">
                        {canRollback && releaseId ? (
                          <button
                            type="button"
                            onClick={() =>
                              rollbackMutation.mutate({
                                targetReleaseId: releaseId,
                                crossedIrreversibleReleases: crossedIrreversible,
                              })
                            }
                            disabled={rollbackMutation.isPending}
                            aria-label={`Rollback to ${releaseId}`}
                            className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-xs font-medium text-amber-200 transition-colors hover:bg-amber-500/20 disabled:opacity-50"
                          >
                            <RotateCcw className="h-3 w-3" aria-hidden="true" />
                            Rollback
                          </button>
                        ) : (
                          <span className="text-slate-600">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
