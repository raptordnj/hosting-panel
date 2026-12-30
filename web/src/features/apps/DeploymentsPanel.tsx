import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, History, Rocket, RotateCcw } from 'lucide-react';
import { api } from '../../lib/api';
import { formatRelativeDate } from '../../lib/formatters';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import type { AppSpec, Workflow } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { Button, Card, CardHeader } from '../../components/ui';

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

function formatWorkflowKind(kind: string): string {
  switch (kind) {
    case 'DEPLOY_APP':
      return 'Deploy';
    case 'ROLLBACK_APP':
      return 'Rollback';
    case 'CREATE_APP':
      return 'Provision';
    case 'DELETE_APP':
      return 'Delete';
    default:
      return kind
        .toLowerCase()
        .split('_')
        .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
        .join(' ');
  }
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
    <Card>
      <section aria-label="Deployments & Rollback">
        <CardHeader
          icon={<History className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />}
          title="Releases & Rollback"
          description="Trigger a new release from Git or switch back to a retained build."
          actions={
            app.active_release_id ? (
              <span className="hp-num rounded-lg border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2.5 py-1 font-mono text-xs text-[var(--hp-text)]">
                Active: {app.active_release_id}
              </span>
            ) : undefined
          }
        />

        <ErrorBanner
          error={workflowsQuery.error ?? deployMutation.error ?? rollbackMutation.error}
          className="mt-4"
        />

        {displayedWarning && (
          <div
            role="alert"
            data-testid="irreversible-migration-warning"
            className="mt-4 flex items-start gap-3 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3.5 text-sm text-[var(--hp-text-strong)]"
          >
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-500" aria-hidden="true" />
            <div className="space-y-1">
              <div className="font-semibold text-amber-300">
                IrreversibleMigrationWarning — Database Schema Divergence
              </div>
              <p className="text-xs leading-relaxed text-[var(--hp-text-secondary)]">
                {displayedWarning}
              </p>
            </div>
          </div>
        )}

        {/* Trigger Deploy Form */}
        <form
          onSubmit={handleDeploySubmit}
          className="mt-5 grid gap-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4 sm:grid-cols-12"
        >
          <div className="sm:col-span-4">
            <label
              htmlFor="deploy-git-ref"
              className="block text-xs font-medium text-[var(--hp-text-secondary)]"
            >
              Git Ref / Branch
            </label>
            <input
              id="deploy-git-ref"
              type="text"
              value={gitRef}
              onChange={(e) => setGitRef(e.target.value)}
              placeholder="main"
              className="mt-1.5 h-9 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 font-mono text-xs text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]"
            />
          </div>

          <div className="sm:col-span-5">
            <label
              htmlFor="deploy-commit-sha"
              className="block text-xs font-medium text-[var(--hp-text-secondary)]"
            >
              Commit SHA (optional)
            </label>
            <input
              id="deploy-commit-sha"
              type="text"
              value={commitSha}
              onChange={(e) => setCommitSha(e.target.value)}
              placeholder="HEAD"
              className="mt-1.5 h-9 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 font-mono text-xs text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]"
            />
          </div>

          <div className="flex items-end sm:col-span-3">
            <Button
              type="submit"
              variant="primary"
              size="md"
              loading={deployMutation.isPending}
              leftIcon={<Rocket className="h-3.5 w-3.5" aria-hidden="true" />}
              className="w-full"
            >
              {deployMutation.isPending ? 'Deploying…' : 'Trigger Deploy'}
            </Button>
          </div>
        </form>

        {/* Deployment History Table */}
        <div className="mt-5">
          {workflows.length === 0 ? (
            <p className="rounded-xl border border-dashed border-[var(--hp-border-strong)] p-8 text-center text-sm text-[var(--hp-text-secondary)]">
              No deployments recorded for this site yet.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[var(--hp-border)] text-xs font-medium text-[var(--hp-text-secondary)]">
                    <th className="pb-3 pr-4 font-medium">Release</th>
                    <th className="pb-3 pr-4 font-medium">Action</th>
                    <th className="pb-3 pr-4 font-medium">Status</th>
                    <th className="pb-3 pr-4 font-medium">Created</th>
                    <th className="pb-3 text-right font-medium">Rollback</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--hp-border)]">
                  {workflows.map((wf, idx) => {
                    const releaseId = extractReleaseId(wf);
                    const isActiveRelease = Boolean(
                      releaseId && releaseId === app.active_release_id,
                    );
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
                      <tr
                        key={wf.id}
                        className="transition-colors hover:bg-[var(--hp-elevated)]"
                      >
                        <td className="py-3.5 pr-4">
                          <div className="flex flex-wrap items-center gap-2 font-mono text-[13px] font-medium text-[var(--hp-text-strong)]">
                            <span>{releaseId ?? wf.id}</span>
                            {isActiveRelease && <StatusBadge status="active" label="Live" />}
                            {ranMigration && (
                              <StatusBadge status="warning" label="Irreversible Migration" />
                            )}
                          </div>
                          <div className="mt-0.5 font-mono text-xs text-[var(--hp-text-secondary)]">
                            {readStringField(wf.payload, 'commit_sha') ?? wf.id}
                          </div>
                        </td>
                        <td className="py-3.5 pr-4">
                          <span className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-subtle)] px-2 py-0.5 text-xs font-medium text-[var(--hp-text-secondary)]">
                            {formatWorkflowKind(wf.kind)}
                          </span>
                        </td>
                        <td className="py-3.5 pr-4">
                          <StatusBadge status={wf.status} />
                        </td>
                        <td
                          title={wf.created_at}
                          className="hp-num whitespace-nowrap py-3.5 pr-4 text-xs text-[var(--hp-text-secondary)]"
                        >
                          {formatRelativeDate(wf.created_at)}
                        </td>
                        <td className="py-3.5 text-right">
                          {canRollback && releaseId ? (
                            <Button
                              variant="secondary"
                              size="xs"
                              onClick={() =>
                                rollbackMutation.mutate({
                                  targetReleaseId: releaseId,
                                  crossedIrreversibleReleases: crossedIrreversible,
                                })
                              }
                              disabled={rollbackMutation.isPending}
                              aria-label={`Rollback to ${releaseId}`}
                              leftIcon={<RotateCcw className="h-3 w-3" aria-hidden="true" />}
                            >
                              Rollback
                            </Button>
                          ) : (
                            <span className="text-[var(--hp-text-muted)]">—</span>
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
    </Card>
  );
}
