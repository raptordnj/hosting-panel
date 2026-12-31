import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowLeft,
  ArrowRight,
  Check,
  ListChecks,
  Sparkles,
  Zap,
} from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys } from '../../lib/queryClient';
import { useScope } from '../../lib/scope';
import type {
  AppSpec,
  ProviderID,
  WizardFrameworkPreset,
  WizardRuntimeSchema,
  Workflow,
} from '../../lib/types';
import { Button, Tabs } from '../../components/ui';
import { StatusBadge } from '../../components/StatusBadge';
import {
  allocateManagedPort,
  applyFrameworkPreset,
  applyProviderDefaults,
  createInitialWizardDraft,
  getRuntimeSchema,
  getVisibleControls,
  mergeWizardSchemas,
} from './wizardSchema';
import {
  WIZARD_STEPS,
  type WizardDraft,
  type WizardStepNumber,
} from './wizardTypes';
import { QuickCreateView } from './QuickCreateView';
import { Step1Type } from './steps/Step1Type';
import {
  buildAuthorizedScopeOptions,
  Step2ScopeDomain,
} from './steps/Step2ScopeDomain';
import { Step3Runtime } from './steps/Step3Runtime';
import { Step4Source } from './steps/Step4Source';
import { Step5BuildStart } from './steps/Step5BuildStart';
import { Step6EnvSecrets } from './steps/Step6EnvSecrets';
import { Step7Resources } from './steps/Step7Resources';
import { Step8Database } from './steps/Step8Database';
import { Step9SSLTLS } from './steps/Step9SSLTLS';
import { Step10ReviewProvision } from './steps/Step10ReviewProvision';

export type WizardMode = 'quick' | 'full';

export interface WizardPageProps {
  onProvisioned?: (app: AppSpec, workflow: Workflow) => void;
  onCancel?: () => void;
  onNavigatePath?: (path: string) => void;
  initialMode?: WizardMode;
}

const MODE_TABS = [
  { id: 'quick' as const, label: 'Quick Create', icon: Zap },
  { id: 'full' as const, label: 'Full 10-Step Wizard', icon: ListChecks },
];

export function WizardPage({
  onProvisioned,
  onCancel,
  onNavigatePath,
  initialMode = 'quick',
}: WizardPageProps) {
  const { effectiveScope, activeScope, zones } = useScope();

  // Fetch dynamic runtime schemas with clean built-in fallback covering all 7 runtimes
  const schemasQuery = useQuery({
    queryKey: queryKeys.observability.wizardSchemas,
    queryFn: () => api.observability.getWizardSchemas(),
  });

  const nodesQuery = useQuery({
    queryKey: queryKeys.nodes.all,
    queryFn: () => api.nodes.listNodes(),
  });

  const appsQuery = useQuery({
    queryKey: queryKeys.apps.all,
    queryFn: () => api.apps.listApps(),
  });

  const remoteSchemas = useMemo(() => {
    const data = schemasQuery.data as
      | { schemas?: WizardRuntimeSchema[]; runtimes?: WizardRuntimeSchema[] }
      | undefined;
    if (data?.schemas && data.schemas.length > 0) return data.schemas;
    if (data?.runtimes && data.runtimes.length > 0) return data.runtimes;
    return undefined;
  }, [schemasQuery.data]);

  const schemas = useMemo(
    () => mergeWizardSchemas(remoteSchemas),
    [remoteSchemas],
  );
  const schemaSource: 'remote' | 'fallback' =
    remoteSchemas && remoteSchemas.length > 0 ? 'remote' : 'fallback';

  const nodes = useMemo(() => nodesQuery.data ?? [], [nodesQuery.data]);
  const usedPorts = useMemo(
    () =>
      (appsQuery.data ?? [])
        .map((a) => a.port)
        .filter((p): p is number => typeof p === 'number' && p > 0),
    [appsQuery.data],
  );

  const [mode, setMode] = useState<WizardMode>(initialMode);
  const [step, setStep] = useState<WizardStepNumber>(1);
  const [draft, setDraft] = useState<WizardDraft>(() =>
    createInitialWizardDraft('nodejs'),
  );

  const activeSchema = useMemo(
    () => getRuntimeSchema(schemas, draft.providerId),
    [schemas, draft.providerId],
  );

  const visibility = useMemo(
    () => getVisibleControls(activeSchema, draft),
    [activeSchema, draft],
  );

  const authorizedScopes = useMemo(
    () =>
      buildAuthorizedScopeOptions(
        effectiveScope.visibleZones,
        effectiveScope.visibleSubzones,
        zones,
      ),
    [effectiveScope.visibleZones, effectiveScope.visibleSubzones, zones],
  );

  // Synchronize draft scope strictly to caller's authorized Zone/Subzone scopes (fail-closed)
  useEffect(() => {
    if (authorizedScopes.length === 0) {
      if (draft.zoneId !== '' || draft.subzoneId !== null) {
        setDraft((prev) => ({ ...prev, zoneId: '', subzoneId: null }));
      }
      return;
    }

    const currentValid = authorizedScopes.some(
      (opt) => opt.zoneId === draft.zoneId && opt.subzoneId === draft.subzoneId,
    );
    if (currentValid) return;

    let preferred = authorizedScopes[0];
    if (activeScope?.kind === 'subzone') {
      const match = authorizedScopes.find(
        (opt) =>
          opt.zoneId === activeScope.zoneId &&
          opt.subzoneId === activeScope.subzoneId,
      );
      if (match) preferred = match;
    } else if (activeScope?.kind === 'zone') {
      const match = authorizedScopes.find(
        (opt) => opt.zoneId === activeScope.zoneId && opt.subzoneId === null,
      );
      if (match) preferred = match;
    }

    setDraft((prev) => ({
      ...prev,
      zoneId: preferred.zoneId,
      subzoneId: preferred.subzoneId,
    }));
  }, [authorizedScopes, activeScope, draft.zoneId, draft.subzoneId]);

  // Synchronize default targetNodeId to an eligible runtime node for the selected Zone
  useEffect(() => {
    if (nodes.length === 0) return;
    const selectedScopeOpt = authorizedScopes.find(
      (opt) => opt.zoneId === draft.zoneId && opt.subzoneId === draft.subzoneId,
    );
    const assignedIds = selectedScopeOpt?.assignedNodeIds;
    const assignedSet =
      assignedIds && assignedIds.length > 0 ? new Set(assignedIds) : null;

    const eligible = nodes.filter(
      (n) =>
        (n.role === 'runtime' || n.role === 'both') &&
        (!assignedSet || assignedSet.has(n.id)),
    );
    if (eligible.length === 0) return;

    const stillEligible = eligible.some((n) => n.id === draft.targetNodeId);
    if (stillEligible) return;

    const onlineFirst =
      eligible.find((n) => n.status === 'online') ?? eligible[0];
    setDraft((prev) => ({
      ...prev,
      targetNodeId: onlineFirst.id,
    }));
  }, [nodes, authorizedScopes, draft.zoneId, draft.subzoneId, draft.targetNodeId]);

  // Avoid port collisions with existing apps on initial load
  useEffect(() => {
    if (
      visibility.supportsPort &&
      usedPorts.length > 0 &&
      usedPorts.includes(draft.port)
    ) {
      setDraft((prev) => ({
        ...prev,
        port: allocateManagedPort(usedPorts),
      }));
    }
  }, [usedPorts, draft.port, visibility.supportsPort]);

  const handlePatchDraft = (patch: Partial<WizardDraft>) => {
    setDraft((prev) => ({ ...prev, ...patch }));
  };

  const handleSelectProvider = (providerId: ProviderID) => {
    const nextSchema = getRuntimeSchema(schemas, providerId);
    setDraft((prev) => applyProviderDefaults(prev, nextSchema, usedPorts));
  };

  const handleSelectPreset = (preset: WizardFrameworkPreset) => {
    setDraft((prev) => applyFrameworkPreset(prev, preset));
  };

  const currentStepMeta = WIZARD_STEPS[step - 1];

  const goPrev = () => {
    setStep((s) => (s > 1 ? ((s - 1) as WizardStepNumber) : s));
  };

  const goNext = () => {
    setStep((s) => (s < 10 ? ((s + 1) as WizardStepNumber) : s));
  };

  return (
    <div className="space-y-6">
      {/* Calm Header with Prominent Mode Switch */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-[var(--hp-border)] bg-[var(--hp-surface)] p-5 shadow-[var(--hp-shadow-card)]">
        <div className="flex items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[var(--hp-accent-border)] bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]">
            <Sparkles className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-semibold text-[var(--hp-text-strong)]">
                {mode === 'quick'
                  ? 'Create New Site'
                  : '10-Step Application Creation Wizard'}
              </h2>
              <StatusBadge status="active" label={activeSchema.display_name} />
            </div>
            <p className="mt-0.5 text-sm text-[var(--hp-text-secondary)]">
              {mode === 'quick'
                ? 'Launch a production-ready site with smart defaults in seconds.'
                : `Step ${step} of 10 — ${currentStepMeta.title}: ${currentStepMeta.description}`}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <Tabs<WizardMode>
            variant="segmented"
            ariaLabel="Site creation mode"
            activeTab={mode}
            onChange={setMode}
            items={MODE_TABS}
          />

          {onCancel && mode === 'full' && (
            <Button variant="ghost" size="sm" onClick={onCancel}>
              Cancel
            </Button>
          )}
        </div>
      </div>

      {/* Mode Content: Quick Create (1-Page Default) vs Full 10-Step Guided Wizard */}
      {mode === 'quick' ? (
        <QuickCreateView
          draft={draft}
          schemas={schemas}
          activeSchema={activeSchema}
          visibility={visibility}
          nodes={nodes}
          nodesLoading={nodesQuery.isLoading}
          usedPorts={usedPorts}
          authorizedScopes={authorizedScopes}
          onPatchDraft={handlePatchDraft}
          onSelectProvider={handleSelectProvider}
          onSelectPreset={handleSelectPreset}
          onProvisioned={onProvisioned}
          onCancel={onCancel}
          onNavigatePath={onNavigatePath}
        />
      ) : (
        <div className="space-y-6" data-testid="full-wizard-view">
          {/* Calm, Breathable 10-Step Progress Stepper */}
          <nav
            aria-label="Wizard Steps"
            className="overflow-x-auto rounded-2xl border border-[var(--hp-border)] bg-[var(--hp-surface)] p-3 shadow-[var(--hp-shadow-card)]"
          >
            <ol className="flex min-w-[820px] items-center justify-between gap-1.5">
              {WIZARD_STEPS.map((item) => {
                const isActive = item.number === step;
                const isCompleted = item.number < step;
                return (
                  <li key={item.number} className="min-w-0 flex-1">
                    <button
                      type="button"
                      aria-current={isActive ? 'step' : undefined}
                      onClick={() => setStep(item.number)}
                      className={`group flex w-full flex-col items-center gap-1.5 rounded-xl px-2 py-2 text-center transition-colors ${
                        isActive
                          ? 'bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)] ring-1 ring-inset ring-[var(--hp-accent-border)]'
                          : isCompleted
                            ? 'text-[var(--hp-text-strong)] hover:bg-[var(--hp-elevated)]'
                            : 'text-[var(--hp-text-secondary)] hover:bg-[var(--hp-elevated)] hover:text-[var(--hp-text-strong)]'
                      }`}
                    >
                      <span
                        className={`hp-num flex h-6 w-6 items-center justify-center rounded-full text-xs font-semibold transition-colors ${
                          isActive
                            ? 'bg-[var(--hp-accent)] text-white'
                            : isCompleted
                              ? 'bg-emerald-500/15 text-emerald-500'
                              : 'bg-[var(--hp-subtle)] text-[var(--hp-text-secondary)]'
                        }`}
                      >
                        {isCompleted ? (
                          <Check className="h-3.5 w-3.5" aria-hidden="true" />
                        ) : (
                          item.number
                        )}
                      </span>
                      <span className="max-w-full truncate text-[11px] font-medium">
                        {item.shortTitle}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ol>
          </nav>

          {/* Active Step Panel */}
          <section
            aria-label={`Step ${step}: ${currentStepMeta.title}`}
            className="rounded-2xl border border-[var(--hp-border)] bg-[var(--hp-surface)] p-6 shadow-[var(--hp-shadow-card)]"
          >
            {step === 1 && (
              <Step1Type
                schemas={schemas}
                selectedProvider={draft.providerId}
                schemaSource={schemaSource}
                onSelectProvider={handleSelectProvider}
                onNavigatePath={onNavigatePath}
              />
            )}
            {step === 2 && (
              <Step2ScopeDomain
                draft={draft}
                visibility={visibility}
                nodes={nodes}
                nodesLoading={nodesQuery.isLoading}
                onChange={handlePatchDraft}
              />
            )}
            {step === 3 && (
              <Step3Runtime
                draft={draft}
                schema={activeSchema}
                visibility={visibility}
                onChange={handlePatchDraft}
              />
            )}
            {step === 4 && (
              <Step4Source
                draft={draft}
                visibility={visibility}
                onChange={handlePatchDraft}
              />
            )}
            {step === 5 && (
              <Step5BuildStart
                draft={draft}
                schema={activeSchema}
                visibility={visibility}
                onChange={handlePatchDraft}
                onSelectPreset={handleSelectPreset}
              />
            )}
            {step === 6 && (
              <Step6EnvSecrets draft={draft} onChange={handlePatchDraft} />
            )}
            {step === 7 && (
              <Step7Resources
                draft={draft}
                visibility={visibility}
                usedPorts={usedPorts}
                onChange={handlePatchDraft}
              />
            )}
            {step === 8 && (
              <Step8Database draft={draft} onChange={handlePatchDraft} />
            )}
            {step === 9 && (
              <Step9SSLTLS
                draft={draft}
                visibility={visibility}
                onChange={handlePatchDraft}
              />
            )}
            {step === 10 && (
              <Step10ReviewProvision
                draft={draft}
                schema={activeSchema}
                visibility={visibility}
                onProvisioned={onProvisioned}
              />
            )}
          </section>

          {/* Wizard Navigation Footer */}
          <div className="flex items-center justify-between gap-3 border-t border-[var(--hp-border)] pt-4">
            <Button
              variant="secondary"
              size="md"
              onClick={goPrev}
              disabled={step === 1}
              leftIcon={<ArrowLeft className="h-4 w-4" aria-hidden="true" />}
            >
              Previous
            </Button>

            <span className="hp-num text-xs font-medium text-[var(--hp-text-secondary)]">
              Step {step} of 10
            </span>

            {step < 10 ? (
              <Button
                variant="primary"
                size="md"
                onClick={goNext}
                rightIcon={<ArrowRight className="h-4 w-4" aria-hidden="true" />}
              >
                Next Step
              </Button>
            ) : (
              <div className="text-xs font-medium text-emerald-500">
                Final Step — Review &amp; Provision
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export default WizardPage;
