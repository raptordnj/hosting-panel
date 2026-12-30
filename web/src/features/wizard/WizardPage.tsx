import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowLeft,
  ArrowRight,
  Check,
  Sparkles,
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

export interface WizardPageProps {
  onProvisioned?: (app: AppSpec, workflow: Workflow) => void;
  onCancel?: () => void;
}

export function WizardPage({ onProvisioned, onCancel }: WizardPageProps) {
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
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm">
        <div className="flex items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-sky-500/30 bg-sky-500/10 text-sky-400">
            <Sparkles className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-semibold text-slate-100">
                10-Step Application Creation Wizard
              </h2>
              <StatusBadge status="active" label={activeSchema.display_name} />
            </div>
            <p className="text-sm text-slate-400">
              Step {step} of 10 — {currentStepMeta.title}: {currentStepMeta.description}
            </p>
          </div>
        </div>

        {onCancel && (
          <button
            type="button"
            onClick={onCancel}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-600 hover:text-slate-100"
          >
            Cancel
          </button>
        )}
      </div>

      {/* 10-Step Progress Stepper */}
      <nav aria-label="Wizard Steps" className="overflow-x-auto pb-1">
        <ol className="grid min-w-[780px] grid-cols-10 gap-1.5">
          {WIZARD_STEPS.map((item) => {
            const isActive = item.number === step;
            const isCompleted = item.number < step;
            return (
              <li key={item.number}>
                <button
                  type="button"
                  aria-current={isActive ? 'step' : undefined}
                  onClick={() => setStep(item.number)}
                  className={`flex w-full flex-col items-start gap-1 rounded-lg border px-2.5 py-2 text-left transition-all ${
                    isActive
                      ? 'border-sky-500 bg-sky-500/15 text-sky-100'
                      : isCompleted
                        ? 'border-emerald-500/30 bg-emerald-950/20 text-emerald-200 hover:border-emerald-500/50'
                        : 'border-slate-800 bg-slate-900/50 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                  }`}
                >
                  <div className="flex w-full items-center justify-between font-mono text-[11px]">
                    <span>{String(item.number).padStart(2, '0')}</span>
                    {isCompleted && (
                      <Check
                        className="h-3 w-3 text-emerald-400"
                        aria-hidden="true"
                      />
                    )}
                  </div>
                  <span className="truncate text-xs font-medium">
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
        className="rounded-2xl border border-slate-800/90 bg-slate-900/60 p-6 shadow-sm"
      >
        {step === 1 && (
          <Step1Type
            schemas={schemas}
            selectedProvider={draft.providerId}
            schemaSource={schemaSource}
            onSelectProvider={handleSelectProvider}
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
      <div className="flex items-center justify-between gap-3 border-t border-slate-800/80 pt-4">
        <button
          type="button"
          onClick={goPrev}
          disabled={step === 1}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-sm font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          <span>Previous</span>
        </button>

        <span className="font-mono text-xs text-slate-400">
          Step {step} / 10
        </span>

        {step < 10 ? (
          <button
            type="button"
            onClick={goNext}
            className="inline-flex items-center gap-2 rounded-lg bg-sky-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-sky-500"
          >
            <span>Next Step</span>
            <ArrowRight className="h-4 w-4" aria-hidden="true" />
          </button>
        ) : (
          <div className="text-xs font-medium text-emerald-300">
            Final Step — Review & Provision
          </div>
        )}
      </div>
    </div>
  );
}

export default WizardPage;
