import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
import { queryKeys, useApiMutation } from '../../../lib/queryClient';
import type {
  AppSpec,
  CreateAppRequest,
  DeploymentStreamEvent,
  DeployRequest,
  PreflightReport,
  PreflightRequest,
  WizardRuntimeSchema,
  Workflow,
} from '../../../lib/types';
import { ErrorBanner } from '../../../components/ErrorBanner';
import { StatusBadge } from '../../../components/StatusBadge';
import {
  generateDryRunPreviews,
  parseArgv,
  parseCsvDomains,
  slugifyAppName,
} from '../wizardSchema';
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

const TERMINAL_STATUSES = new Set([
  'SUCCEEDED',
  'FAILED',
  'ROLLED_BACK',
  'DEAD_LETTERED',
]);

function makeIdempotencyKey(slug: string): string {
  const rand = Math.random().toString(36).slice(2, 10);
  return `wizard-${slug || 'app'}-${Date.now()}-${rand}`;
}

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
  const [streamEvents, setStreamEvents] = useState<DeploymentStreamEvent[]>([]);
  const [streamState, setStreamState] = useState<
    'idle' | 'connecting' | 'streaming' | 'completed' | 'error'
  >('idle');

  const previews = useMemo(
    () => generateDryRunPreviews(draft, schema),
    [draft, schema],
  );

  const buildPreflightRequest = useCallback((): PreflightRequest => {
    const aliases = parseCsvDomains(draft.domainAliases);
    return {
      zone_id: draft.zoneId,
      subzone_id: draft.subzoneId,
      build_node_id:
        draft.useSplitBuildNode && draft.buildNodeId
          ? draft.buildNodeId
          : undefined,
      target_node_id: draft.targetNodeId,
      provider_id: draft.providerId,
      runtime_version: draft.skipRuntimeCheck ? undefined : draft.runtimeVersion,
      primary_domain: draft.workerOnly ? undefined : draft.primaryDomain || undefined,
      domains: draft.workerOnly ? [] : aliases,
      port: visibility.supportsPort ? draft.port : 0,
      worker_only: draft.workerOnly,
      skip_runtime_check:
        draft.skipRuntimeCheck || visibility.zeroBackgroundFootprint,
      quota: {
        apps: 1,
        cpu_millicores: visibility.zeroBackgroundFootprint
          ? 0
          : draft.cpuMillicores,
        memory_mb: visibility.zeroBackgroundFootprint ? 0 : draft.memoryMb,
        disk_gb: draft.providerId === 'proxy' ? 0 : draft.diskGb,
      },
    };
  }, [draft, visibility]);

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
    runPreflight(buildPreflightRequest());
  }, [buildPreflightRequest, draft.targetNodeId, draft.zoneId, runPreflight]);

  const provisionMutation = useApiMutation<ProvisionResult, Error, void>({
    mutationFn: async () => {
      const cleanSlug = draft.slug || slugifyAppName(draft.name) || 'new-app';
      const aliases = parseCsvDomains(draft.domainAliases);

      const createReq: CreateAppRequest = {
        name: draft.name.trim() || cleanSlug,
        slug: cleanSlug,
        zone_id: draft.zoneId,
        subzone_id: draft.subzoneId,
        build_node_id:
          draft.useSplitBuildNode && draft.buildNodeId
            ? draft.buildNodeId
            : draft.targetNodeId || undefined,
        target_node_id: draft.targetNodeId || undefined,
        provider_id: draft.providerId,
        runtime_version: draft.skipRuntimeCheck
          ? undefined
          : draft.runtimeVersion || undefined,
        migration_policy: draft.migrationPolicy,
        port: visibility.supportsPort ? draft.port : undefined,
        primary_domain: draft.workerOnly
          ? undefined
          : draft.primaryDomain || undefined,
        domains: draft.workerOnly ? undefined : aliases,
        resources: {
          cpu_millicores: visibility.zeroBackgroundFootprint
            ? 0
            : draft.cpuMillicores,
          memory_mb: visibility.zeroBackgroundFootprint ? 0 : draft.memoryMb,
          disk_gb: draft.providerId === 'proxy' ? 0 : draft.diskGb,
          tasks_max: visibility.zeroBackgroundFootprint ? 0 : draft.tasksMax,
        },
      };

      // 1. Create AppSpec
      const createdApp = await api.apps.createApp(createReq);

      // 2. Store AES-256-GCM encrypted secrets if any configured
      // Scope precedence for initial production app: shared -> staging fallback -> production wins
      let secretsApplied = 0;
      if (draft.envVars.length > 0) {
        const kv: Record<string, string> = {};
        for (const row of draft.envVars) {
          if (row.envScope === 'staging') kv[row.key] = row.value;
        }
        for (const row of draft.envVars) {
          if (row.envScope === 'shared') kv[row.key] = row.value;
        }
        for (const row of draft.envVars) {
          if (row.envScope === 'production') kv[row.key] = row.value;
        }
        await api.apps.setSecrets(createdApp.id, kv);
        secretsApplied = Object.keys(kv).length;
      }

      // 3. Attach registered DB/Cache engines if any configured
      let dbAttachmentsApplied = 0;
      for (const att of draft.dbAttachments) {
        await api.apps.attachDB(createdApp.id, {
          engine_id: att.engineId,
          logical_db_name: att.logicalDbName,
          db_user: att.dbUser,
          env_prefix: att.envPrefix,
          connection_dsn: att.connectionDsn,
        });
        dbAttachmentsApplied += 1;
      }

      // 4. Trigger 9-stage transactional deployment workflow
      const deployReq: DeployRequest = {
        idempotency_key: makeIdempotencyKey(createdApp.slug),
        git_url: draft.sourceType === 'git' ? draft.gitUrl || undefined : undefined,
        git_ref: draft.sourceType === 'git' ? draft.gitRef || undefined : undefined,
        commit_sha:
          draft.sourceType === 'git' ? draft.gitCommitSha || undefined : undefined,
        artifact_blob_id:
          draft.sourceType === 'archive' || draft.sourceType === 'binary'
            ? draft.artifactBlobId || undefined
            : undefined,
        artifact_sha256:
          draft.sourceType === 'archive' || draft.sourceType === 'binary'
            ? draft.artifactSha256 || undefined
            : undefined,
        artifact_type: draft.sourceType === 'binary' ? 'native_binary' : draft.sourceType,
        binary_name:
          draft.sourceType === 'binary' ? draft.binaryName || undefined : undefined,
        skip_build:
          draft.sourceType === 'binary' || draft.providerId === 'proxy',
        build_command: parseArgv(draft.buildCommand),
        exec_start: parseArgv(draft.startCommand),
        port: visibility.supportsPort ? draft.port : undefined,
        migration_policy: draft.migrationPolicy,
        migration_command: parseArgv(draft.migrationCommand),
        readiness_probe: draft.workerOnly ? undefined : draft.readinessProbe,
      };

      const workflow = await api.workflows.submitDeploy(createdApp.id, deployReq);

      return {
        app: createdApp,
        workflow,
        secretsApplied,
        dbAttachmentsApplied,
      };
    },
    invalidateKeys: (res) => [
      queryKeys.apps.all,
      queryKeys.apps.detail(res.app.id),
      queryKeys.apps.workflows(res.app.id),
      queryKeys.apps.secretsMasked(res.app.id),
      queryKeys.apps.dbAttachments(res.app.id),
    ],
    onSuccess: (res) => {
      setProvisionResult(res);
      setStreamEvents([
        {
          workflow_id: res.workflow.id,
          stage: 'workflow_submitted',
          status: res.workflow.status,
          message: `Deployment workflow ${res.workflow.id} queued for ${res.app.name}`,
          timestamp: res.workflow.created_at,
        },
      ]);
      onProvisioned?.(res.app, res.workflow);
    },
  });

  // Live SSE Provisioning Progress Stream (GET /api/v1/deployments/{id}/stream)
  const workflowId = provisionResult?.workflow.id ?? null;
  useEffect(() => {
    if (!workflowId) return;
    if (typeof EventSource === 'undefined') {
      setStreamState('completed');
      return;
    }

    setStreamState('connecting');
    const url = api.observability.buildDeploymentStreamUrl(workflowId);
    const es = new EventSource(url, { withCredentials: true });

    const handlePayload = (raw: string) => {
      try {
        const parsed = JSON.parse(raw) as DeploymentStreamEvent;
        setStreamState('streaming');
        setStreamEvents((prev) => [...prev, parsed]);
        if (
          parsed.done ||
          TERMINAL_STATUSES.has(String(parsed.status).toUpperCase())
        ) {
          setStreamState('completed');
          es.close();
        }
      } catch {
        setStreamEvents((prev) => [
          ...prev,
          {
            workflow_id: workflowId,
            stage: 'log',
            status: 'RUNNING',
            message: raw,
          },
        ]);
      }
    };

    es.onopen = () => {
      setStreamState('streaming');
    };

    es.onmessage = (event) => {
      handlePayload(String(event.data));
    };

    const onNamedStage = (event: Event) => {
      if ('data' in event) {
        handlePayload(String((event as MessageEvent).data));
      }
    };
    es.addEventListener('progress', onNamedStage);
    es.addEventListener('stage', onNamedStage);
    es.addEventListener('status', onNamedStage);

    es.onerror = () => {
      setStreamState((prev) => (prev === 'completed' ? prev : 'error'));
      es.close();
    };

    return () => {
      es.removeEventListener('progress', onNamedStage);
      es.removeEventListener('stage', onNamedStage);
      es.removeEventListener('status', onNamedStage);
      es.close();
    };
  }, [workflowId]);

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
      <div className="grid gap-3 rounded-xl border border-slate-800 bg-slate-900/50 p-4 text-xs sm:grid-cols-2 lg:grid-cols-3">
        <div>
          <div className="text-slate-400">Application</div>
          <div className="mt-0.5 font-semibold text-slate-100">
            {draft.name || '(unnamed)'}{' '}
            <span className="font-mono text-sky-300">({draft.slug || 'auto'})</span>
          </div>
        </div>
        <div>
          <div className="text-slate-400">Runtime & Framework</div>
          <div className="mt-0.5 font-mono text-slate-100">
            {schema.display_name}
            {!draft.skipRuntimeCheck && draft.runtimeVersion
              ? ` @ ${draft.runtimeVersion}`
              : ' (zero-runtime)'}
            {draft.frameworkId ? ` · ${draft.frameworkId}` : ''}
          </div>
        </div>
        <div>
          <div className="text-slate-400">Scope & Target Node</div>
          <div className="mt-0.5 font-mono text-slate-100">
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
          <div className="text-slate-400">Domain / TLS</div>
          <div className="mt-0.5 font-mono text-slate-100">
            {draft.workerOnly
              ? 'Worker-only (no HTTP)'
              : `${draft.primaryDomain || '(unset)'} · ${draft.enableTls ? `ACME ${draft.acmeChallenge}` : 'HTTP'}`}
          </div>
        </div>
        <div>
          <div className="text-slate-400">Process & Resources</div>
          <div className="mt-0.5 font-mono text-slate-100">
            {visibility.zeroBackgroundFootprint
              ? 'Zero background processes'
              : `${draft.processManager} · ${visibility.supportsPort ? `:${draft.port} · ` : ''}${draft.cpuMillicores}m CPU · ${draft.memoryMb}MB RAM`}
          </div>
        </div>
        <div>
          <div className="text-slate-400">Secrets, DB & Migrations</div>
          <div className="mt-0.5 font-mono text-slate-100">
            {draft.envVars.length} secrets (masked) · {draft.dbAttachments.length} DBs ·{' '}
            {draft.migrationPolicy}
          </div>
        </div>
      </div>

      {/* Dry-Run Rendered Config Preview */}
      <section
        aria-label="Dry-Run Config Preview"
        className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-2.5">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <FileCode className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <span>Dry-Run Rendered Configuration Preview</span>
          </div>

          <div role="tablist" className="flex items-center gap-1.5">
            <button
              type="button"
              role="tab"
              aria-selected={effectiveTab === 'nginx'}
              onClick={() => setActiveTab('nginx')}
              className={`rounded-md px-2.5 py-1 text-xs font-medium ${
                effectiveTab === 'nginx'
                  ? 'bg-sky-500/20 text-sky-300'
                  : 'text-slate-400 hover:text-slate-200'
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
                className={`rounded-md px-2.5 py-1 text-xs font-medium ${
                  effectiveTab === 'systemd'
                    ? 'bg-sky-500/20 text-sky-300'
                    : 'text-slate-400 hover:text-slate-200'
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
                className={`rounded-md px-2.5 py-1 text-xs font-medium ${
                  effectiveTab === 'fpm'
                    ? 'bg-sky-500/20 text-sky-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                PHP-FPM Pool
              </button>
            )}
          </div>
        </div>

        <pre
          data-testid="dry-run-preview"
          className="max-h-64 overflow-auto bg-slate-950/90 p-4 font-mono text-xs leading-relaxed text-slate-300"
        >
          {previewContent}
        </pre>
      </section>

      {/* Live Preflight Validation Checklist */}
      <section
        aria-label="Preflight Validation Checklist"
        className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/50 p-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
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

          <button
            type="button"
            disabled={preflightMutation.isPending}
            onClick={() => preflightMutation.mutate(buildPreflightRequest())}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:border-sky-500/50 hover:text-sky-200 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${preflightMutation.isPending ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>
              {preflightMutation.isPending
                ? 'Running Preflight…'
                : 'Run Preflight Checks'}
            </span>
          </button>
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
                    ? 'border-emerald-500/25 bg-emerald-950/15 text-emerald-100'
                    : 'border-rose-500/35 bg-rose-950/25 text-rose-100'
                }`}
              >
                <div className="flex items-start gap-2">
                  {ch.passed ? (
                    <CheckCircle2
                      className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400"
                      aria-hidden="true"
                    />
                  ) : (
                    <XCircle
                      className="mt-0.5 h-4 w-4 shrink-0 text-rose-400"
                      aria-hidden="true"
                    />
                  )}
                  <div>
                    <div className="flex flex-wrap items-center gap-2 font-mono font-semibold">
                      <span>{ch.name}</span>
                      {ch.code && (
                        <span className="rounded bg-rose-900/60 px-1.5 py-0.5 text-[10px] text-rose-200">
                          {ch.code}
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 text-slate-300">{ch.message}</p>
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
          <p className="text-xs text-slate-400">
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
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-sky-500/30 bg-sky-950/20 p-4">
          <div className="text-xs text-slate-300">
            Creates the Application Spec, stores AES-256-GCM encrypted secrets, attaches configured DBs, and launches the 9-stage transactional deployment workflow.
          </div>
          <button
            type="button"
            disabled={!canProvision}
            onClick={() => provisionMutation.mutate()}
            className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-5 py-2.5 text-sm font-semibold text-white shadow-sm transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Rocket className="h-4 w-4" aria-hidden="true" />
            <span>
              {provisionMutation.isPending
                ? 'Provisioning Application…'
                : 'Provision Application'}
            </span>
          </button>
        </div>
      )}

      {/* Live SSE Provisioning Progress Panel */}
      {provisionResult && (
        <section
          aria-label="Live Provisioning Progress"
          data-testid="live-provisioning-panel"
          className="space-y-3 rounded-xl border border-emerald-500/35 bg-slate-950 p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <div className="flex items-center gap-2">
              <Radio
                className={`h-4 w-4 ${
                  streamState === 'streaming'
                    ? 'animate-pulse text-sky-400'
                    : 'text-emerald-400'
                }`}
                aria-hidden="true"
              />
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  Live Deployment Stream — {provisionResult.app.name}
                </h3>
                <div className="font-mono text-xs text-slate-400">
                  App: {provisionResult.app.id} · Workflow:{' '}
                  {provisionResult.workflow.id}
                </div>
              </div>
            </div>

            <StatusBadge
              status={
                latestEvent?.status ?? provisionResult.workflow.status
              }
            />
          </div>

          <ul className="space-y-2 font-mono text-xs">
            {streamEvents.map((ev, idx) => (
              <li
                key={`${ev.stage}-${idx}`}
                className="flex items-start justify-between gap-3 rounded-lg border border-slate-800/80 bg-slate-900/70 px-3 py-2"
              >
                <div className="flex items-start gap-2">
                  <Play
                    className="mt-0.5 h-3.5 w-3.5 shrink-0 text-sky-400"
                    aria-hidden="true"
                  />
                  <div>
                    <div className="font-semibold text-slate-200">
                      {ev.stage}
                    </div>
                    {ev.message && (
                      <div className="text-slate-400">{ev.message}</div>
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
