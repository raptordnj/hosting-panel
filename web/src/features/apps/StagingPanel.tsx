import { useEffect, useState, type FormEvent } from 'react';
import { ArrowUpRight, Copy, GitBranch } from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import type { AppSpec, Workflow } from '../../lib/types';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { Button, Card, CardHeader } from '../../components/ui';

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
    <Card>
      <section aria-label="Staging & Promotion">
        <CardHeader
          icon={
            <GitBranch className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />
          }
          title="Staging & Promotion"
          description="Test releases safely in an isolated clone before promoting to production."
          badge={
            isStagingApp ? <StatusBadge status="provisioning" label="Staging Clone" /> : undefined
          }
        />

        <ErrorBanner error={cloneMutation.error ?? promoteMutation.error} className="mt-4" />

        {createdStaging && (
          <div
            role="status"
            className="mt-4 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs font-medium text-emerald-300"
          >
            Cloned staging app <strong className="font-mono">{createdStaging.slug}</strong> (
            {createdStaging.primary_domain || createdStaging.id}) successfully.
          </div>
        )}

        {promotedWorkflow && (
          <div
            role="status"
            className="mt-4 rounded-xl border border-sky-500/30 bg-sky-500/10 px-4 py-3 text-xs font-medium text-sky-300"
          >
            Promotion workflow <strong className="font-mono">{promotedWorkflow.id}</strong>{' '}
            submitted ({promotedWorkflow.status}).
          </div>
        )}

        {isStagingApp ? (
          <div className="mt-5 space-y-4">
            <p className="text-xs leading-relaxed text-[var(--hp-text-secondary)]">
              This staging environment is linked to production site{' '}
              <code className="rounded bg-[var(--hp-subtle)] px-1.5 py-0.5 font-mono text-[var(--hp-text-strong)]">
                {app.staging_of_app_id}
              </code>
              . Promote its verified build directly to production with zero rebuild drift.
            </p>

            <div>
              <label
                htmlFor="promote-release-id"
                className="block text-xs font-medium text-[var(--hp-text-secondary)]"
              >
                Release ID to Promote (optional — defaults to active staging release)
              </label>
              <input
                id="promote-release-id"
                type="text"
                value={promoteReleaseId}
                onChange={(e) => setPromoteReleaseId(e.target.value)}
                placeholder={app.active_release_id || 'rel-active'}
                className="mt-1.5 h-9 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 font-mono text-xs text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]"
              />
            </div>

            <Button
              variant="primary"
              size="md"
              loading={promoteMutation.isPending}
              onClick={() =>
                promoteMutation.mutate({
                  sourceStagingAppId: app.id,
                  releaseId: promoteReleaseId,
                })
              }
              leftIcon={<ArrowUpRight className="h-4 w-4" aria-hidden="true" />}
              className="w-full"
            >
              {promoteMutation.isPending
                ? 'Promoting to Production…'
                : 'Promote Staging to Production'}
            </Button>
          </div>
        ) : (
          <div className="mt-5 space-y-5">
            {/* Clone to Staging Form */}
            <form onSubmit={handleClone} className="space-y-4">
              <div className="grid gap-3.5 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="staging-name"
                    className="block text-xs font-medium text-[var(--hp-text-secondary)]"
                  >
                    Staging Name
                  </label>
                  <input
                    id="staging-name"
                    type="text"
                    value={stagingName}
                    onChange={(e) => setStagingName(e.target.value)}
                    className="mt-1.5 h-9 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 text-xs text-[var(--hp-text-strong)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]"
                  />
                </div>

                <div>
                  <label
                    htmlFor="staging-slug"
                    className="block text-xs font-medium text-[var(--hp-text-secondary)]"
                  >
                    Staging Slug
                  </label>
                  <input
                    id="staging-slug"
                    type="text"
                    value={stagingSlug}
                    onChange={(e) => setStagingSlug(e.target.value)}
                    className="mt-1.5 h-9 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 font-mono text-xs text-[var(--hp-text-strong)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]"
                  />
                </div>
              </div>

              <div>
                <label
                  htmlFor="staging-domain"
                  className="block text-xs font-medium text-[var(--hp-text-secondary)]"
                >
                  Staging Primary Domain
                </label>
                <input
                  id="staging-domain"
                  type="text"
                  required
                  value={stagingDomain}
                  onChange={(e) => setStagingDomain(e.target.value)}
                  placeholder="staging.app.example.com"
                  className="mt-1.5 h-9 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 font-mono text-xs text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:border-[var(--hp-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--hp-ring)]"
                />
              </div>

              <label className="flex items-center gap-2 text-xs text-[var(--hp-text)]">
                <input
                  type="checkbox"
                  checked={cloneSecrets}
                  onChange={(e) => setCloneSecrets(e.target.checked)}
                  className="h-4 w-4 rounded border-[var(--hp-border-strong)] text-[var(--hp-accent)] focus:ring-[var(--hp-ring)]"
                />
                Clone encrypted secrets into isolated staging store
              </label>

              <Button
                type="submit"
                variant="primary"
                size="md"
                loading={cloneMutation.isPending}
                disabled={!stagingDomain.trim()}
                leftIcon={<Copy className="h-3.5 w-3.5" aria-hidden="true" />}
                className="w-full"
              >
                {cloneMutation.isPending ? 'Cloning to Staging…' : 'Clone to Staging'}
              </Button>
            </form>

            {/* Existing Staging Clones with One-Click Promote */}
            {stagingClones.length > 0 && (
              <div className="space-y-3 border-t border-[var(--hp-border)] pt-5">
                <div className="text-xs font-medium text-[var(--hp-text-secondary)]">
                  Linked Staging Environments
                </div>
                <ul className="space-y-2.5">
                  {stagingClones.map((clone) => (
                    <li
                      key={clone.id}
                      className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-4 py-3 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="font-medium text-[var(--hp-text-strong)]">
                          {clone.name}
                        </div>
                        <div className="mt-0.5 font-mono text-[var(--hp-text-secondary)]">
                          {clone.primary_domain || clone.slug}
                          {clone.active_release_id ? ` · ${clone.active_release_id}` : ''}
                        </div>
                      </div>
                      <Button
                        variant="secondary"
                        size="xs"
                        onClick={() =>
                          promoteMutation.mutate({
                            sourceStagingAppId: clone.id,
                            releaseId: clone.active_release_id,
                          })
                        }
                        disabled={promoteMutation.isPending}
                        leftIcon={<ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />}
                      >
                        Promote to Production
                      </Button>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </section>
    </Card>
  );
}
