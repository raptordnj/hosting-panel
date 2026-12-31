import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Archive,
  Check,
  ChevronDown,
  ChevronRight,
  Code2,
  Cpu,
  FileCode2,
  GitBranch,
  Globe,
  Layers,
  Lock,
  Network,
  Play,
  Radio,
  Rocket,
  Server,
  SlidersHorizontal,
  Terminal,
  XCircle,
} from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys, useApiMutation } from '../../lib/queryClient';
import { formatCPU, formatMemory } from '../../lib/formatters';
import type {
  AppSpec,
  NodeInfo,
  PreflightReport,
  ProviderID,
  WizardFrameworkPreset,
  WizardRuntimeSchema,
  Workflow,
} from '../../lib/types';
import { Button, Tabs } from '../../components/ui';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { Slot } from '../../core/extensions';
import { slugifyAppName, UPSTREAM_RUNTIME_VERSIONS } from './wizardSchema';
import {
  buildPreflightRequest,
  getProvisionInvalidateKeys,
  provisionApplication,
  useDeploymentStream,
} from './wizardProvision';
import type {
  ProvisionResult,
  WizardDraft,
  WizardVisibility,
} from './wizardTypes';
import { Step2ScopeDomain, type AuthorizedScopeOption } from './steps/Step2ScopeDomain';
import { Step5BuildStart } from './steps/Step5BuildStart';
import { Step6EnvSecrets } from './steps/Step6EnvSecrets';
import { Step7Resources } from './steps/Step7Resources';
import { Step8Database } from './steps/Step8Database';
import { Step9SSLTLS } from './steps/Step9SSLTLS';

export interface QuickCreateViewProps {
  draft: WizardDraft;
  schemas: readonly WizardRuntimeSchema[];
  activeSchema: WizardRuntimeSchema;
  visibility: WizardVisibility;
  nodes: readonly NodeInfo[];
  nodesLoading: boolean;
  usedPorts: readonly number[];
  authorizedScopes: readonly AuthorizedScopeOption[];
  onPatchDraft: (patch: Partial<WizardDraft>) => void;
  onSelectProvider: (providerId: ProviderID) => void;
  onSelectPreset: (preset: WizardFrameworkPreset) => void;
  onProvisioned?: (app: AppSpec, workflow: Workflow) => void;
  onCancel?: () => void;
  onNavigatePath?: (path: string) => void;
}

const PROVIDER_ICONS: Record<ProviderID, typeof Code2> = {
  php: FileCode2,
  nodejs: Terminal,
  python: Code2,
  go: Cpu,
  dotnet: Layers,
  static: Globe,
  proxy: Network,
};

const SHORT_PROVIDER_DESCRIPTIONS: Record<ProviderID, string> = {
  php: 'Laravel, Symfony, WordPress & PHP-FPM apps',
  nodejs: 'Next.js, NestJS, Express & Bun services',
  python: 'Django, FastAPI & Flask in isolated venvs',
  go: 'Compiled Go services or prebuilt binaries',
  dotnet: 'ASP.NET Core Kestrel & worker services',
  static: 'HTML, React, Vue & SSG served via Nginx',
  proxy: 'Managed HTTPS proxy for upstream servers',
};

type AdvancedTabId = 'build' | 'env' | 'resources' | 'database' | 'network';

const ADVANCED_TABS = [
  { id: 'build' as const, label: 'Build & Start' },
  { id: 'env' as const, label: 'Environment' },
  { id: 'resources' as const, label: 'Resources & Scope' },
  { id: 'database' as const, label: 'Database' },
  { id: 'network' as const, label: 'SSL & Nginx' },
];

type QuickSourceChoice = 'git' | 'archive';

interface QuickSubmitResult {
  preflight: PreflightReport;
  provisioned?: ProvisionResult;
}

const FIELD_CLASS =
  'w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-2 text-sm text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] outline-none transition-colors focus:border-[var(--hp-accent)] focus:ring-2 focus:ring-[var(--hp-ring)]';

export function QuickCreateView({
  draft,
  schemas,
  activeSchema,
  visibility,
  nodes,
  nodesLoading,
  usedPorts,
  authorizedScopes,
  onPatchDraft,
  onSelectProvider,
  onSelectPreset,
  onProvisioned,
  onCancel,
  onNavigatePath,
}: QuickCreateViewProps) {
  const [customizeOpen, setCustomizeOpen] = useState(false);
  const [advancedTab, setAdvancedTab] = useState<AdvancedTabId>('build');
  const [preflightFailures, setPreflightFailures] = useState<PreflightReport | null>(null);
  const [provisionResult, setProvisionResult] = useState<ProvisionResult | null>(null);

  // Query installed runtime versions on the target node to pre-populate smart version choices
  const inspectNodeId =
    draft.useSplitBuildNode && draft.buildNodeId
      ? draft.buildNodeId
      : draft.targetNodeId;

  const installedQuery = useQuery({
    queryKey: queryKeys.runtimes.installed(inspectNodeId),
    queryFn: () => api.runtimes.listInstalled(inspectNodeId),
    enabled: Boolean(inspectNodeId) && visibility.needsRuntimeVersion,
  });

  const versionOptions = useMemo(() => {
    const installed = (installedQuery.data?.versions ?? [])
      .filter((v) => v.provider_id === draft.providerId)
      .map((v) => v.version);
    const upstream = UPSTREAM_RUNTIME_VERSIONS[draft.providerId] ?? [];
    const seen = new Set<string>();
    const combined: string[] = [];
    for (const v of [...installed, ...upstream, draft.runtimeVersion]) {
      if (v && !seen.has(v)) {
        seen.add(v);
        combined.push(v);
      }
    }
    return combined;
  }, [installedQuery.data, draft.providerId, draft.runtimeVersion]);

  const selectedScope = useMemo(
    () =>
      authorizedScopes.find(
        (opt) => opt.zoneId === draft.zoneId && opt.subzoneId === draft.subzoneId,
      ) ?? authorizedScopes[0],
    [authorizedScopes, draft.zoneId, draft.subzoneId],
  );

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === draft.targetNodeId),
    [nodes, draft.targetNodeId],
  );

  const quickSourceChoice: QuickSourceChoice =
    draft.sourceType === 'git' ? 'git' : 'archive';

  const createMutation = useApiMutation<QuickSubmitResult, Error, void>({
    mutationFn: async () => {
      // 1. Run preflight validation first (identical to Step 10)
      const preflight = await api.apps.runPreflight(
        buildPreflightRequest(draft, visibility),
      );
      if (!preflight.ready) {
        return { preflight };
      }

      // 2. Provision app, secrets, DB attachments, and trigger deploy workflow
      const provisioned = await provisionApplication(draft, visibility);
      return { preflight, provisioned };
    },
    invalidateKeys: (res) =>
      res.provisioned ? getProvisionInvalidateKeys(res.provisioned) : [],
    onSuccess: (res) => {
      if (!res.preflight.ready) {
        setPreflightFailures(res.preflight);
        return;
      }
      setPreflightFailures(null);
      if (res.provisioned) {
        setProvisionResult(res.provisioned);
        onProvisioned?.(res.provisioned.app, res.provisioned.workflow);
      }
    },
  });

  const { streamEvents, streamState } = useDeploymentStream(provisionResult);
  const latestEvent = streamEvents[streamEvents.length - 1];

  const canCreate =
    Boolean(draft.zoneId) &&
    Boolean(draft.targetNodeId) &&
    !createMutation.isPending;

  const primaryUpstreamAddress = draft.proxyUpstreams[0]?.address ?? '';

  const handlePrimaryUpstreamChange = (address: string) => {
    const rest = draft.proxyUpstreams.slice(1);
    const first = draft.proxyUpstreams[0] ?? {
      id: 'up-1',
      address: '',
      weight: 1,
      maxFails: 3,
      failTimeoutSec: 30,
    };
    onPatchDraft({
      proxyUpstreams: [{ ...first, address }, ...rest],
    });
  };

  return (
    <div className="space-y-6" data-testid="quick-create-view">
      {/* 1. App Type */}
      <section
        aria-labelledby="quick-step-type"
        className="rounded-2xl border border-[var(--hp-border)] bg-[var(--hp-surface)] p-6 shadow-[var(--hp-shadow-card)]"
      >
        <div className="mb-4 flex items-center justify-between gap-2">
          <div>
            <h3
              id="quick-step-type"
              className="text-sm font-semibold text-[var(--hp-text-strong)]"
            >
              1. App Type
            </h3>
            <p className="mt-0.5 text-xs text-[var(--hp-text-secondary)]">
              Choose the runtime for your site. Smart defaults adapt automatically.
            </p>
          </div>
        </div>

        <div
          role="radiogroup"
          aria-label="Application Type"
          className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4"
        >
          {schemas.map((schema) => {
            const Icon = PROVIDER_ICONS[schema.provider_id] ?? Code2;
            const isSelected = schema.provider_id === draft.providerId;
            return (
              <button
                key={schema.provider_id}
                type="button"
                role="radio"
                aria-checked={isSelected}
                data-testid={`provider-card-${schema.provider_id}`}
                onClick={() => onSelectProvider(schema.provider_id)}
                className={`group flex flex-col items-start gap-2 rounded-xl border p-3.5 text-left transition-all ${
                  isSelected
                    ? 'border-[var(--hp-accent)] bg-[var(--hp-accent-soft)] ring-1 ring-inset ring-[var(--hp-accent-border)]'
                    : 'border-[var(--hp-border)] bg-[var(--hp-surface)] hover:border-[var(--hp-border-strong)] hover:bg-[var(--hp-elevated)]'
                }`}
              >
                <div className="flex w-full items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <div
                      className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border transition-colors ${
                        isSelected
                          ? 'border-[var(--hp-accent-border)] bg-[var(--hp-surface)] text-[var(--hp-accent-text)]'
                          : 'border-[var(--hp-border)] bg-[var(--hp-elevated)] text-[var(--hp-text-secondary)] group-hover:text-[var(--hp-text-strong)]'
                      }`}
                    >
                      <Icon className="h-4 w-4" aria-hidden="true" />
                    </div>
                    <span className="text-sm font-semibold text-[var(--hp-text-strong)]">
                      {schema.display_name}
                    </span>
                  </div>
                  {isSelected && (
                    <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[var(--hp-accent)] text-white">
                      <Check className="h-3 w-3" aria-hidden="true" />
                    </span>
                  )}
                </div>

                <p className="line-clamp-2 text-xs leading-relaxed text-[var(--hp-text-secondary)]">
                  {SHORT_PROVIDER_DESCRIPTIONS[schema.provider_id] ?? schema.description}
                </p>
              </button>
            );
          })}
        </div>

        {/* Extension Slot: wizard.app_types (renders nothing when empty) */}
        <Slot
          id="wizard.app_types"
          onNavigatePath={onNavigatePath}
          context={{
            onNavigatePath,
            onSelectProvider: (providerId) => onSelectProvider(providerId as ProviderID),
          }}
          className="mt-3 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3"
        />
      </section>

      {/* 2. Site Basics */}
      <section
        aria-labelledby="quick-step-basics"
        className="space-y-4 rounded-2xl border border-[var(--hp-border)] bg-[var(--hp-surface)] p-6 shadow-[var(--hp-shadow-card)]"
      >
        <div>
          <h3
            id="quick-step-basics"
            className="text-sm font-semibold text-[var(--hp-text-strong)]"
          >
            2. Site Basics
          </h3>
          <p className="mt-0.5 text-xs text-[var(--hp-text-secondary)]">
            Zone, target server, port, resources, and automatic HTTPS are pre-configured for you.
          </p>
        </div>

        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <div className="space-y-1.5">
            <label
              htmlFor="quick-site-name"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              Site Name
            </label>
            <input
              id="quick-site-name"
              type="text"
              value={draft.name}
              onChange={(e) => {
                const name = e.target.value;
                onPatchDraft({
                  name,
                  ...(draft.slugTouched ? {} : { slug: slugifyAppName(name) }),
                });
              }}
              placeholder="e.g. Storefront App"
              className={FIELD_CLASS}
            />
          </div>

          {!draft.workerOnly && (
            <div className="space-y-1.5">
              <label
                htmlFor="quick-primary-domain"
                className="block text-xs font-medium text-[var(--hp-text)]"
              >
                Primary Domain
              </label>
              <input
                id="quick-primary-domain"
                type="text"
                value={draft.primaryDomain}
                onChange={(e) =>
                  onPatchDraft({ primaryDomain: e.target.value.trim() })
                }
                placeholder="app.acme.example"
                className={`${FIELD_CLASS} font-mono`}
              />
            </div>
          )}

          {visibility.needsRuntimeVersion && !draft.skipRuntimeCheck && (
            <div className="space-y-1.5">
              <label
                htmlFor="quick-runtime-version"
                className="block text-xs font-medium text-[var(--hp-text)]"
              >
                {activeSchema.display_name} Version
              </label>
              <select
                id="quick-runtime-version"
                value={draft.runtimeVersion}
                onChange={(e) =>
                  onPatchDraft({ runtimeVersion: e.target.value })
                }
                className={`${FIELD_CLASS} font-mono`}
              >
                {versionOptions.map((ver) => (
                  <option key={ver} value={ver}>
                    {ver}
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>

        {/* Quiet Smart Defaults Summary Strip */}
        <div
          data-testid="quick-smart-defaults"
          className="flex flex-wrap items-center gap-x-5 gap-y-2 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-4 py-2.5 text-xs text-[var(--hp-text-secondary)]"
        >
          <span className="inline-flex items-center gap-1.5">
            <Layers className="h-3.5 w-3.5 text-[var(--hp-text-muted)]" aria-hidden="true" />
            <span>
              Zone:{' '}
              <strong className="font-medium text-[var(--hp-text-strong)]">
                {selectedScope?.subzone?.name ?? selectedScope?.zone?.name ?? 'Unassigned'}
              </strong>
            </span>
          </span>

          <span className="inline-flex items-center gap-1.5">
            <Server className="h-3.5 w-3.5 text-[var(--hp-text-muted)]" aria-hidden="true" />
            <span>
              Server:{' '}
              <strong className="font-medium text-[var(--hp-text-strong)]">
                {selectedNode?.name ?? (nodesLoading ? 'Loading…' : 'None')}
              </strong>
            </span>
          </span>

          <span className="hp-num inline-flex items-center gap-1.5">
            <Cpu className="h-3.5 w-3.5 text-[var(--hp-text-muted)]" aria-hidden="true" />
            <span>
              {visibility.zeroBackgroundFootprint
                ? 'Zero background processes'
                : `${formatCPU(draft.cpuMillicores)} · ${formatMemory(draft.memoryMb)} · ${draft.diskGb} GB${visibility.supportsPort ? ` · Port ${draft.port}` : ''}`}
            </span>
          </span>

          {!draft.workerOnly && (
            <span className="inline-flex items-center gap-1.5">
              <Lock className="h-3.5 w-3.5 text-emerald-500" aria-hidden="true" />
              <span className="font-medium text-[var(--hp-text-strong)]">
                {draft.enableTls ? 'Auto SSL (ACME)' : 'HTTP only'}
              </span>
            </span>
          )}
        </div>
      </section>

      {/* 3. Source & Collapsible Customization */}
      <section
        aria-labelledby="quick-step-source"
        className="space-y-4 rounded-2xl border border-[var(--hp-border)] bg-[var(--hp-surface)] p-6 shadow-[var(--hp-shadow-card)]"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3
              id="quick-step-source"
              className="text-sm font-semibold text-[var(--hp-text-strong)]"
            >
              {draft.providerId === 'proxy' ? '3. Upstream Target' : '3. Source'}
            </h3>
            <p className="mt-0.5 text-xs text-[var(--hp-text-secondary)]">
              {draft.providerId === 'proxy'
                ? 'Enter the upstream host and port Nginx should forward requests to.'
                : 'Deploy from a Git repository, or start with an uploaded archive or empty site.'}
            </p>
          </div>

          {draft.providerId !== 'proxy' && (
            <Tabs<QuickSourceChoice>
              variant="segmented"
              ariaLabel="Quick source type"
              activeTab={quickSourceChoice}
              onChange={(next) =>
                onPatchDraft({
                  sourceType: next,
                  skipRuntimeCheck:
                    draft.providerId === 'static' || draft.providerId === 'proxy',
                })
              }
              items={[
                { id: 'git', label: 'Git Repository', icon: GitBranch },
                { id: 'archive', label: 'Archive / Empty Site', icon: Archive },
              ]}
            />
          )}
        </div>

        {draft.providerId === 'proxy' ? (
          <div className="max-w-md space-y-1.5">
            <label
              htmlFor="quick-proxy-upstream"
              className="block text-xs font-medium text-[var(--hp-text)]"
            >
              Upstream Server Address
            </label>
            <input
              id="quick-proxy-upstream"
              type="text"
              value={primaryUpstreamAddress}
              onChange={(e) => handlePrimaryUpstreamChange(e.target.value.trim())}
              placeholder="10.0.1.10:8080"
              className={`${FIELD_CLASS} font-mono`}
            />
          </div>
        ) : quickSourceChoice === 'git' ? (
          <div className="grid gap-4 sm:grid-cols-3">
            <div className="space-y-1.5 sm:col-span-2">
              <label
                htmlFor="quick-git-url"
                className="block text-xs font-medium text-[var(--hp-text)]"
              >
                Git Repository URL
              </label>
              <input
                id="quick-git-url"
                type="text"
                value={draft.gitUrl}
                onChange={(e) => onPatchDraft({ gitUrl: e.target.value.trim() })}
                placeholder="https://git.acme.example/org/app.git"
                className={`${FIELD_CLASS} font-mono`}
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="quick-git-branch"
                className="block text-xs font-medium text-[var(--hp-text)]"
              >
                Branch
              </label>
              <input
                id="quick-git-branch"
                type="text"
                value={draft.gitRef}
                onChange={(e) => onPatchDraft({ gitRef: e.target.value.trim() })}
                placeholder="main"
                className={`${FIELD_CLASS} font-mono`}
              />
            </div>
          </div>
        ) : (
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label
                htmlFor="quick-archive-blob"
                className="block text-xs font-medium text-[var(--hp-text)]"
              >
                Release Archive ID (optional)
              </label>
              <input
                id="quick-archive-blob"
                type="text"
                value={draft.artifactBlobId}
                onChange={(e) =>
                  onPatchDraft({ artifactBlobId: e.target.value.trim() })
                }
                placeholder="Leave blank to start with an empty site"
                className={`${FIELD_CLASS} font-mono`}
              />
            </div>
            <div className="flex items-end">
              <p className="rounded-lg border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-3 py-2 text-xs text-[var(--hp-text-secondary)]">
                Leave blank to provision an empty site directory ready for uploads via File Manager
                or SFTP.
              </p>
            </div>
          </div>
        )}

        {/* Collapsible Advanced Disclosure Panel */}
        <div className="border-t border-[var(--hp-border)] pt-4">
          <button
            type="button"
            aria-expanded={customizeOpen}
            data-testid="quick-customize-toggle"
            onClick={() => setCustomizeOpen((v) => !v)}
            className="flex w-full items-center justify-between gap-2 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-4 py-2.5 text-left text-xs font-medium text-[var(--hp-text-strong)] transition-colors hover:border-[var(--hp-border-strong)] hover:bg-[var(--hp-subtle)]"
          >
            <span className="inline-flex items-center gap-2">
              <SlidersHorizontal
                className="h-3.5 w-3.5 text-[var(--hp-accent-text)]"
                aria-hidden="true"
              />
              <span>Customize build, environment variables, resources &amp; database</span>
            </span>
            {customizeOpen ? (
              <ChevronDown className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />
            ) : (
              <ChevronRight className="h-4 w-4 text-[var(--hp-text-secondary)]" aria-hidden="true" />
            )}
          </button>

          {customizeOpen && (
            <div
              data-testid="quick-customize-panel"
              className="mt-4 space-y-4 rounded-xl border border-[var(--hp-border)] bg-[var(--hp-elevated)]/60 p-4"
            >
              <Tabs<AdvancedTabId>
                variant="underline"
                ariaLabel="Advanced site configuration"
                activeTab={advancedTab}
                onChange={setAdvancedTab}
                items={ADVANCED_TABS}
              />

              <div className="pt-1">
                {advancedTab === 'build' && (
                  <Step5BuildStart
                    draft={draft}
                    schema={activeSchema}
                    visibility={visibility}
                    onChange={onPatchDraft}
                    onSelectPreset={onSelectPreset}
                  />
                )}
                {advancedTab === 'env' && (
                  <Step6EnvSecrets draft={draft} onChange={onPatchDraft} />
                )}
                {advancedTab === 'resources' && (
                  <div className="space-y-6">
                    <Step7Resources
                      draft={draft}
                      visibility={visibility}
                      usedPorts={usedPorts}
                      onChange={onPatchDraft}
                    />
                    <div className="border-t border-[var(--hp-border)] pt-5">
                      <Step2ScopeDomain
                        draft={draft}
                        visibility={visibility}
                        nodes={nodes}
                        nodesLoading={nodesLoading}
                        onChange={onPatchDraft}
                      />
                    </div>
                  </div>
                )}
                {advancedTab === 'database' && (
                  <Step8Database draft={draft} onChange={onPatchDraft} />
                )}
                {advancedTab === 'network' && (
                  <Step9SSLTLS
                    draft={draft}
                    visibility={visibility}
                    onChange={onPatchDraft}
                  />
                )}
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Preflight Failures or API Error */}
      {createMutation.error && (
        <ErrorBanner
          error={createMutation.error}
          title="Site creation failed"
        />
      )}

      {preflightFailures && !preflightFailures.ready && (
        <section
          aria-label="Preflight issues"
          data-testid="quick-preflight-issues"
          className="space-y-2.5 rounded-2xl border border-rose-500/30 bg-rose-500/10 p-4"
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-rose-300">
              <XCircle className="h-4 w-4 text-rose-400" aria-hidden="true" />
              <span>Preflight Checks Found Issues</span>
            </div>
            <StatusBadge status="failed" label="Action Required" />
          </div>
          <ul className="space-y-1.5 text-xs">
            {preflightFailures.checks
              .filter((c) => !c.passed)
              .map((ch) => (
                <li
                  key={ch.name}
                  className="rounded-lg border border-rose-500/25 bg-[var(--hp-surface)] px-3 py-2 text-[var(--hp-text)]"
                >
                  <div className="flex items-center gap-2 font-mono font-semibold text-rose-400">
                    <span>{ch.name}</span>
                    {ch.code && (
                      <span className="rounded bg-rose-500/15 px-1.5 py-0.5 text-[10px]">
                        {ch.code}
                      </span>
                    )}
                  </div>
                  <p className="mt-0.5 text-[var(--hp-text-secondary)]">{ch.message}</p>
                </li>
              ))}
          </ul>
        </section>
      )}

      {/* 4. Single Primary Create Site CTA */}
      {!provisionResult ? (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--hp-border)] bg-[var(--hp-surface)] px-6 py-4 shadow-[var(--hp-shadow-card)]">
          <p className="text-xs text-[var(--hp-text-secondary)]">
            Runs live preflight validation, provisions the site, and starts deployment automatically.
          </p>
          <div className="flex items-center gap-2">
            {onCancel && (
              <Button variant="ghost" size="md" onClick={onCancel}>
                Cancel
              </Button>
            )}
            <Button
              variant="primary"
              size="lg"
              disabled={!canCreate}
              loading={createMutation.isPending}
              onClick={() => createMutation.mutate()}
              leftIcon={<Rocket className="h-4 w-4" aria-hidden="true" />}
            >
              {createMutation.isPending ? 'Creating Site…' : 'Create Site'}
            </Button>
          </div>
        </div>
      ) : (
        /* Live SSE Provisioning Progress Panel */
        <section
          aria-label="Live Provisioning Progress"
          data-testid="live-provisioning-panel"
          className="space-y-3 rounded-2xl border border-emerald-500/30 bg-[var(--hp-surface)] p-5 shadow-[var(--hp-shadow-card)]"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--hp-border)] pb-3">
            <div className="flex items-center gap-2.5">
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
                  App: {provisionResult.app.id} · Workflow: {provisionResult.workflow.id}
                </div>
              </div>
            </div>

            <StatusBadge status={latestEvent?.status ?? provisionResult.workflow.status} />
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
                      <div className="text-[var(--hp-text-secondary)]">{ev.message}</div>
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
