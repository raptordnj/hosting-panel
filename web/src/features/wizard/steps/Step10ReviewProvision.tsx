import { useEffect, useMemo, useRef, useState } from 'react';
import {
  CheckCircle2,
  FileCode,
  Play,
  Radio,
  RefreshCw,
  Rocket,
  XCircle,
} from 'lucide-react';
import { api } from '../../../lib/api';
import { useApiMutation } from '../../../lib/queryClient';
import { formatCPU, formatMemory, formatMigrationPolicy } from '../../../lib/formatters';
import type {
  AppSpec,
  PreflightReport,
  PreflightRequest,
  WizardRuntimeSchema,
  Workflow,
} from '../../../lib/types';
import { Button } from '../../../components/ui';
import { ErrorBanner } from '../../../components/ErrorBanner';
import { StatusBadge } from '../../../components/StatusBadge';
import { generateDryRunPreviews } from '../wizardSchema';
import {
  buildPreflightRequest,
  getProvisionInvalidateKeys,
  provisionApplication,
  useDeploymentStream,
} from '../wizardProvision';
import type {
  ProvisionResult,
  WizardDraft,
  WizardVisibility,
} from '../wizardTypes';

interface Step10ReviewProvisionProps {
  draft: WizardDraft;
  schema: WizardRuntimeSchema;
  visibility: WizardVisibility;
  onProvisioned?: (app: AppSpec, workflow: Workflow) => void;
}

type PreviewTab = 'nginx' | 'systemd' | 'fpm';

export function Step10ReviewProvision({
  draft,
  schema,
  visibility,
  onProvisioned,
}: Step10ReviewProvisionProps) {
  const [activeTab, setActiveTab] = useState<PreviewTab>('nginx');
  const [preflightReport, setPreflightReport] = useState<PreflightReport | null>(
    null,
  );
  const [provisionResult, setProvisionResult] = useState<ProvisionResult | null>(
    null,
  );

  const previews = useMemo(
    () => generateDryRunPreviews(draft, schema),
    [draft, schema],
  );

  const preflightMutation = useApiMutation({
    mutationFn: (req: PreflightRequest) => api.apps.runPreflight(req),
    invalidateKeys: [],
    onSuccess: (report) => {
      setPreflightReport(report);
    },
  });

  const { mutate: runPreflight } = preflightMutation;

  // Auto-run preflight validation once upon entering Step 10
  const hasAutoRunRef = useRef(false);
  useEffect(() => {
    if (hasAutoRunRef.current) return;
    if (!draft.zoneId || !draft.targetNodeId) return;
    hasAutoRunRef.current = true;
    runPreflight(buildPreflightRequest(draft, visibility));
  }, [draft, visibility, runPreflight]);

  const provisionMutation = useApiMutation<ProvisionResult, Error, void>({
    mutationFn: () => provisionApplication(draft, visibility),
    invalidateKeys: (res) => getProvisionInvalidateKeys(res),
    onSuccess: (res) => {
      setProvisionResult(res);
      onProvisioned?.(res.app, res.workflow);
    },
  });

  const { streamEvents, streamState } = useDeploymentStream(provisionResult);

  const effectiveTab: PreviewTab =
    activeTab === 'fpm' && !previews.fpmPoolConfig
      ? 'nginx'
      : activeTab === 'systemd' && !previews.systemdUnit
        ? 'nginx'
        : activeTab;

  const previewContent =
    effectiveTab === 'nginx'
      ? previews.nginxConfig
      : effectiveTab === 'systemd'
        ? (previews.systemdUnit ?? '')
        : (previews.fpmPoolConfig ?? '');

  const latestEvent = streamEvents[streamEvents.length - 1];
  const canProvision =
    Boolean(draft.zoneId) &&
    Boolean(draft.targetNodeId) &&
    !preflightMutation.isPending &&
    !provisionMutation.isPending &&
    (preflightReport === null || preflightReport.ready);

  return (
    <div className="space-y-6">
      {/* Configuration Summary */}
      <div className="grid gap-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4 text-xs sm:grid-cols-2 lg:grid-cols-3">
        <div>
          <div className="text-[var(--hp-text-secondary)]">Application</div>
          <div className="mt-0.5 font-semibold text-[var(--hp-text-strong)]">
            {draft.name || '(unnamed)'}{' '}
            <span className="font-mono font-normal text-[var(--hp-accent-text)]">
              ({draft.slug || 'auto'})
            </span>
          </div>
        </div>
        <div>
          <div className="text-[var(--hp-text-secondary)]">Runtime &amp; Framework</div>
          <div className="mt-0.5 font-mono text-[var(--hp-text-strong)]">
            {schema.display_name}
            {!draft.skipRuntimeCheck && draft.runtimeVersion
              ? ` @ ${draft.runtimeVersion}`
              : ' (zero-runtime)'}
            {draft.frameworkId ? ` · ${draft.frameworkId}` : ''}
          </div>
        </div>
        <div>
          <div className="text-[var(--hp-text-secondary)]">Scope &amp; Target Node</div>
          <div className="mt-0.5 font-mono text-[var(--hp-text-strong)]">
            {draft.subzoneId
              ? `${draft.zoneId} / ${draft.subzoneId}`
              : draft.zoneId || '(unselected)'}{' '}
            &rarr; {draft.targetNodeId || '(unselected)'}
            {draft.useSplitBuildNode && draft.buildNodeId
              ? ` (build: ${draft.buildNodeId})`
              : ''}
          </div>
        </div>
        <div>
          <div className="text-[var(--hp-text-secondary)]">Domain / TLS</div>
          <div className="mt-0.5 font-mono text-[var(--hp-text-strong)]">
            {draft.workerOnly
              ? 'Worker-only (no HTTP)'
              : `${draft.primaryDomain || '(unset)'} · ${draft.enableTls ? `ACME ${draft.acmeChallenge}` : 'HTTP'}`}
          </div>
        </div>
        <div>
          <div className="text-[var(--hp-text-secondary)]">Process &amp; Resources</div>
          <div className="hp-num mt-0.5 font-mono text-[var(--hp-text-strong)]">
            {visibility.zeroBackgroundFootprint
              ? 'Zero background processes'
              : `${draft.processManager} · ${visibility.supportsPort ? `:${draft.port} · ` : ''}${formatCPU(draft.cpuMillicores)} · ${formatMemory(draft.memoryMb)}`}
          </div>
        </div>
        <div>
          <div className="text-[var(--hp-text-secondary)]">Secrets, DB &amp; Migrations</div>
          <div className="mt-0.5 font-mono text-[var(--hp-text-strong)]">
            {draft.envVars.length} secrets (masked) · {draft.dbAttachments.length} DBs ·{' '}
            {formatMigrationPolicy(draft.migrationPolicy)}
          </div>
        </div>
      </div>

      {/* Dry-Run Rendered Config Preview */}
      <section
        aria-label="Dry-Run Config Preview"
        className="overflow-hidden rounded-xl border border-[var(--hp-border)] bg-[var(--hp-surface)]"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--hp-border)] bg-[var(--hp-elevated)] px-4 py-2.5">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--hp-text-secondary)]">
            <FileCode className="h-4 w-4 text-[var(--hp-accent)]" aria-hidden="true" />
            <span>Dry-Run Rendered Configuration Preview</span>
          </div>

          <div role="tablist" className="flex items-center gap-1">
            <button
              type="button"
              role="tab"
              aria-selected={effectiveTab === 'nginx'}
              onClick={() => setActiveTab('nginx')}
              className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                effectiveTab === 'nginx'
                  ? 'bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                  : 'text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
              }`}
            >
              Nginx Config
            </button>
            {previews.systemdUnit && (
              <button
                type="button"
                role="tab"
                aria-selected={effectiveTab === 'systemd'}
                onClick={() => setActiveTab('systemd')}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  effectiveTab === 'systemd'
                    ? 'bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                    : 'text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
                }`}
              >
                systemd Unit
              </button>
            )}
            {previews.fpmPoolConfig && (
              <button
                type="button"
                role="tab"
                aria-selected={effectiveTab === 'fpm'}
                onClick={() => setActiveTab('fpm')}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  effectiveTab === 'fpm'
                    ? 'bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                    : 'text-[var(--hp-text-secondary)] hover:text-[var(--hp-text-strong)]'
                }`}
              >
                PHP-FPM Pool
              </button>
            )}
          </div>
        </div>

        <pre
          data-testid="dry-run-preview"
          className="hp-terminal max-h-64 overflow-auto p-4 font-mono text-xs leading-relaxed"
        >
          {previewContent}
        </pre>
      </section>

      {/* Live Preflight Validation Checklist */}
      <section
        aria-label="Preflight Validation Checklist"
        className="space-y-3 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] p-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--hp-text-secondary)]">
              Live Preflight Checklist
            </h3>
            {preflightReport && (
              <StatusBadge
                status={preflightReport.ready ? 'verified' : 'failed'}
                label={
                  preflightReport.ready
                    ? 'All Checks Passed'
                    : 'Preflight Issues Found'
                }
              />
            )}
          </div>

          <Button
            variant="secondary"
            size="xs"
            disabled={preflightMutation.isPending}
            onClick={() =>
              preflightMutation.mutate(buildPreflightRequest(draft, visibility))
            }
            leftIcon={
              <RefreshCw
                className={`h-3.5 w-3.5 ${preflightMutation.isPending ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
            }
          >
            {preflightMutation.isPending
              ? 'Running Preflight…'
              : 'Run Preflight Checks'}
          </Button>
        </div>

        {preflightMutation.error && (
          <ErrorBanner
            error={preflightMutation.error}
            title="Preflight check request failed"
          />
        )}

        {preflightReport ? (
          <ul className="space-y-2" data-testid="preflight-checklist">
            {preflightReport.checks.map((ch) => (
              <li
                key={ch.name}
                className={`flex items-start justify-between gap-3 rounded-lg border px-3 py-2 text-xs ${
                  ch.passed
                    ? 'border-emerald-500/25 bg-emerald-500/8 text-[var(--hp-text-strong)]'
                    : 'border-rose-500/30 bg-rose-500/10 text-[var(--hp-text-strong)]'
                }`}
              >
                <div className="flex items-start gap-2">
                  {ch.passed ? (
                    <CheckCircle2
                      className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500"
                      aria-hidden="true"
                    />
                  ) : (
                    <XCircle
                      className="mt-0.5 h-4 w-4 shrink-0 text-rose-500"
                      aria-hidden="true"
                    />
                  )}
                  <div>
                    <div className="flex flex-wrap items-center gap-2 font-mono font-semibold">
                      <span>{ch.name}</span>
                      {ch.code && (
                        <span className="rounded bg-rose-500/15 px-1.5 py-0.5 text-[10px] text-rose-400">
                          {ch.code}
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 text-[var(--hp-text-secondary)]">
                      {ch.message}
                    </p>
                  </div>
                </div>
                <StatusBadge
                  status={ch.passed ? 'succeeded' : 'failed'}
                  label={ch.passed ? 'PASS' : 'FAIL'}
                />
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-xs text-[var(--hp-text-secondary)]">
            {preflightMutation.isPending
              ? 'Validating scope authorization, domain ownership, node assignment, runtime presence, port range, and quota headroom…'
              : 'Click "Run Preflight Checks" to validate scope, domains, runtime, port, and quota headroom.'}
          </p>
        )}
      </section>

      {/* Provision Action */}
      {provisionMutation.error && (
        <ErrorBanner
          error={provisionMutation.error}
          title="Application provisioning failed"
        />
      )}

      {!provisionResult && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] p-4">
          <div className="text-xs text-[var(--hp-text)]">
            Creates the Application Spec, stores AES-256-GCM encrypted secrets, attaches configured
            DBs, and launches the 9-stage transactional deployment workflow.
          </div>
          <Button
            variant="primary"
            size="md"
            disabled={!canProvision}
            loading={provisionMutation.isPending}
            onClick={() => provisionMutation.mutate()}
            leftIcon={<Rocket className="h-4 w-4" aria-hidden="true" />}
          >
            {provisionMutation.isPending
              ? 'Provisioning Application…'
              : 'Provision Application'}
          </Button>
        </div>
      )}

      {/* Live SSE Provisioning Progress Panel */}
      {provisionResult && (
        <section
          aria-label="Live Provisioning Progress"
          data-testid="live-provisioning-panel"
          className="space-y-3 rounded-xl border border-emerald-500/30 bg-[var(--hp-surface)] p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--hp-border)] pb-3">
            <div className="flex items-center gap-2">
              <Radio
                className={`h-4 w-4 ${
                  streamState === 'streaming'
                    ? 'animate-pulse text-[var(--hp-accent)]'
                    : 'text-emerald-500'
                }`}
                aria-hidden="true"
              />
              <div>
                <h3 className="text-sm font-semibold text-[var(--hp-text-strong)]">
                  Live Deployment Stream — {provisionResult.app.name}
                </h3>
                <div className="font-mono text-xs text-[var(--hp-text-secondary)]">
                  App: {provisionResult.app.id} · Workflow:{' '}
                  {provisionResult.workflow.id}
                </div>
              </div>
            </div>

            <StatusBadge
              status={latestEvent?.status ?? provisionResult.workflow.status}
            />
          </div>

          <ul className="space-y-2 font-mono text-xs">
            {streamEvents.map((ev, idx) => (
              <li
                key={`${ev.stage}-${idx}`}
                className="flex items-start justify-between gap-3 rounded-lg border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-3 py-2"
              >
                <div className="flex items-start gap-2">
                  <Play
                    className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--hp-accent)]"
                    aria-hidden="true"
                  />
                  <div>
                    <div className="font-semibold text-[var(--hp-text-strong)]">
                      {ev.stage}
                    </div>
                    {ev.message && (
                      <div className="text-[var(--hp-text-secondary)]">
                        {ev.message}
                      </div>
                    )}
                  </div>
                </div>
                <StatusBadge status={String(ev.status)} />
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
