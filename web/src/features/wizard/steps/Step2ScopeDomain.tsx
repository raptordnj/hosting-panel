import { useMemo } from 'react';
import { Globe, Layers, Server, ShieldAlert } from 'lucide-react';
import { useScope } from '../../../lib/scope';
import type { NodeInfo, Subzone, Zone } from '../../../lib/types';
import { StatusBadge } from '../../../components/StatusBadge';
import { slugifyAppName } from '../wizardSchema';
import type { WizardDraft, WizardVisibility } from '../wizardTypes';

interface Step2ScopeDomainProps {
  draft: WizardDraft;
  visibility: WizardVisibility;
  nodes: readonly NodeInfo[];
  nodesLoading: boolean;
  onChange: (patch: Partial<WizardDraft>) => void;
}

export interface AuthorizedScopeOption {
  value: string;
  label: string;
  kind: 'zone' | 'subzone';
  zoneId: string;
  subzoneId: string | null;
  allowedDomains?: string[];
  assignedNodeIds?: string[];
  zone?: Zone;
  subzone?: Subzone;
  scopeBadge: 'zone_cascade' | 'zone_only' | 'subzone_only';
}

export function buildAuthorizedScopeOptions(
  visibleZones: ReturnType<typeof useScope>['effectiveScope']['visibleZones'],
  visibleSubzones: readonly Subzone[],
  allZones: readonly Zone[],
): AuthorizedScopeOption[] {
  const options: AuthorizedScopeOption[] = [];
  const zoneById = new Map<string, Zone>();
  for (const z of allZones) {
    zoneById.set(z.id, z);
  }
  for (const entry of visibleZones) {
    zoneById.set(entry.zone.id, entry.zone);
    options.push({
      value: `zone:${entry.zone.id}`,
      label:
        entry.mode === 'cascade'
          ? `Zone: ${entry.zone.name} (${entry.zone.slug}) — Cascade`
          : `Zone: ${entry.zone.name} (${entry.zone.slug}) — Direct Only`,
      kind: 'zone',
      zoneId: entry.zone.id,
      subzoneId: null,
      allowedDomains: entry.zone.allowed_domains,
      assignedNodeIds: entry.zone.assigned_node_ids,
      zone: entry.zone,
      scopeBadge: entry.mode === 'cascade' ? 'zone_cascade' : 'zone_only',
    });
  }

  for (const sz of visibleSubzones) {
    const parentZone = zoneById.get(sz.zone_id);
    options.push({
      value: `subzone:${sz.zone_id}:${sz.id}`,
      label: `Subzone: ${sz.name} (${sz.slug})`,
      kind: 'subzone',
      zoneId: sz.zone_id,
      subzoneId: sz.id,
      allowedDomains:
        sz.allowed_domains && sz.allowed_domains.length > 0
          ? sz.allowed_domains
          : parentZone?.allowed_domains,
      assignedNodeIds: parentZone?.assigned_node_ids,
      zone: parentZone,
      subzone: sz,
      scopeBadge: 'subzone_only',
    });
  }

  return options;
}

export function Step2ScopeDomain({
  draft,
  visibility,
  nodes,
  nodesLoading,
  onChange,
}: Step2ScopeDomainProps) {
  const { effectiveScope, zones } = useScope();

  const scopeOptions = useMemo(
    () =>
      buildAuthorizedScopeOptions(
        effectiveScope.visibleZones,
        effectiveScope.visibleSubzones,
        zones,
      ),
    [effectiveScope.visibleZones, effectiveScope.visibleSubzones, zones],
  );

  const selectedScopeValue = draft.subzoneId
    ? `subzone:${draft.zoneId}:${draft.subzoneId}`
    : draft.zoneId
      ? `zone:${draft.zoneId}`
      : '';

  const selectedScopeOption = scopeOptions.find(
    (opt) => opt.value === selectedScopeValue,
  );

  const assignedNodeSet = useMemo(() => {
    const ids = selectedScopeOption?.assignedNodeIds;
    return ids && ids.length > 0 ? new Set(ids) : null;
  }, [selectedScopeOption]);

  const runtimeNodes = useMemo(
    () =>
      nodes.filter((n) => {
        const roleOk = n.role === 'runtime' || n.role === 'both';
        const zoneOk = !assignedNodeSet || assignedNodeSet.has(n.id);
        return roleOk && zoneOk;
      }),
    [nodes, assignedNodeSet],
  );

  const buildNodes = useMemo(
    () =>
      nodes.filter((n) => {
        const roleOk = n.role === 'build' || n.role === 'both';
        const zoneOk = !assignedNodeSet || assignedNodeSet.has(n.id);
        return roleOk && zoneOk;
      }),
    [nodes, assignedNodeSet],
  );

  const handleScopeSelect = (raw: string) => {
    const found = scopeOptions.find((opt) => opt.value === raw);
    if (!found) return;
    onChange({
      zoneId: found.zoneId,
      subzoneId: found.subzoneId,
    });
  };

  return (
    <div className="space-y-6">
      {!effectiveScope.hasAnyAccess && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-amber-500/40 bg-amber-950/30 p-4 text-sm text-amber-200"
        >
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
          <div>
            <div className="font-semibold">No Authorized Provisioning Scopes</div>
            <p className="mt-1 text-amber-200/80">
              Your account currently has no Zone or Subzone role bindings. Ask an administrator to assign an authorized scope.
            </p>
          </div>
        </div>
      )}

      {/* Application identity */}
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="space-y-1.5">
          <label
            htmlFor="wizard-app-name"
            className="block text-xs font-medium uppercase tracking-wider text-slate-400"
          >
            Application Name
          </label>
          <input
            id="wizard-app-name"
            type="text"
            value={draft.name}
            onChange={(e) => {
              const name = e.target.value;
              onChange({
                name,
                ...(draft.slugTouched ? {} : { slug: slugifyAppName(name) }),
              });
            }}
            placeholder="e.g. Storefront API"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
          />
        </div>

        <div className="space-y-1.5">
          <label
            htmlFor="wizard-app-slug"
            className="block text-xs font-medium uppercase tracking-wider text-slate-400"
          >
            Application Slug
          </label>
          <input
            id="wizard-app-slug"
            type="text"
            value={draft.slug}
            onChange={(e) =>
              onChange({
                slug: slugifyAppName(e.target.value),
                slugTouched: true,
              })
            }
            placeholder="storefront-api"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
          />
        </div>
      </div>

      {/* Authorized Zone / Subzone Scope Selector */}
      <div className="space-y-2 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="wizard-scope-select"
            className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300"
          >
            <Layers className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <span>Target Scope (Zone / Subzone)</span>
          </label>
          {selectedScopeOption && (
            <StatusBadge status={selectedScopeOption.scopeBadge} />
          )}
        </div>

        <select
          id="wizard-scope-select"
          value={selectedScopeValue}
          onChange={(e) => handleScopeSelect(e.target.value)}
          disabled={scopeOptions.length === 0}
          className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30 disabled:opacity-50"
        >
          {scopeOptions.length === 0 && (
            <option value="">No authorized scopes available</option>
          )}
          {scopeOptions.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        {selectedScopeOption?.allowedDomains &&
          selectedScopeOption.allowedDomains.length > 0 && (
            <p className="text-xs text-slate-400">
              Allowed domain scopes:{' '}
              <span className="font-mono text-sky-300">
                {selectedScopeOption.allowedDomains.join(', ')}
              </span>
            </p>
          )}
      </div>

      {/* Domain Configuration */}
      <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <Globe className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <span>Domain & Routing</span>
          </div>

          {visibility.supportsWorkers && (
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
              <input
                id="wizard-worker-only"
                type="checkbox"
                checked={draft.workerOnly}
                onChange={(e) =>
                  onChange({
                    workerOnly: e.target.checked,
                    ...(e.target.checked ? { port: 0 } : {}),
                  })
                }
                className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-sky-500 focus:ring-sky-500/40"
              />
              <span>Background Worker Only (no HTTP domain or port)</span>
            </label>
          )}
        </div>

        {draft.workerOnly ? (
          <p className="rounded-lg border border-slate-700/80 bg-slate-950/60 px-3 py-2 text-xs text-slate-400">
            This workload will be provisioned as an isolated systemd worker without binding an HTTP port or Nginx virtual host.
          </p>
        ) : (
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label
                htmlFor="wizard-primary-domain"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Primary Domain
              </label>
              <input
                id="wizard-primary-domain"
                type="text"
                value={draft.primaryDomain}
                onChange={(e) => onChange({ primaryDomain: e.target.value.trim() })}
                placeholder="app.acme.example"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="wizard-domain-aliases"
                className="block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Domain Aliases (comma-separated)
              </label>
              <input
                id="wizard-domain-aliases"
                type="text"
                value={draft.domainAliases}
                onChange={(e) => onChange({ domainAliases: e.target.value })}
                placeholder="www.app.acme.example, api.acme.example"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
              />
            </div>
          </div>
        )}
      </div>

      {/* Target Runtime Node & Optional Split Build Node */}
      <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <Server className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <span>Target Server Topology</span>
          </div>
          {assignedNodeSet && (
            <span className="text-xs text-slate-400">
              Restricted to Zone assigned nodes
            </span>
          )}
        </div>

        <div className="space-y-1.5">
          <label
            htmlFor="wizard-target-node"
            className="block text-xs font-medium uppercase tracking-wider text-slate-400"
          >
            Target Runtime Node
          </label>
          <select
            id="wizard-target-node"
            value={draft.targetNodeId}
            onChange={(e) => onChange({ targetNodeId: e.target.value })}
            disabled={nodesLoading}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
          >
            {runtimeNodes.length === 0 && (
              <option value="">
                {nodesLoading
                  ? 'Loading managed nodes...'
                  : 'No eligible runtime nodes in scope'}
              </option>
            )}
            {runtimeNodes.map((node) => (
              <option key={node.id} value={node.id}>
                {`${node.name} (${node.role} · ${node.status} · ${node.os_info?.os_pretty_name || node.address})`}
              </option>
            ))}
          </select>
        </div>

        {visibility.supportsBuildNode && (
          <div className="space-y-3 border-t border-slate-800/80 pt-3">
            <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-200">
              <input
                id="wizard-split-build-toggle"
                type="checkbox"
                checked={draft.useSplitBuildNode}
                onChange={(e) =>
                  onChange({
                    useSplitBuildNode: e.target.checked,
                    buildNodeId: e.target.checked
                      ? draft.buildNodeId ||
                        buildNodes.find((n) => n.role === 'build')?.id ||
                        buildNodes[0]?.id ||
                        ''
                      : '',
                  })
                }
                className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-sky-500 focus:ring-sky-500/40"
              />
              <span>Use separate Build Node (Split Build / Runtime topology)</span>
            </label>

            {draft.useSplitBuildNode && (
              <div className="space-y-1.5">
                <label
                  htmlFor="wizard-build-node"
                  className="block text-xs font-medium uppercase tracking-wider text-slate-400"
                >
                  Build Node (Stages 3–4 SDK & Compilation)
                </label>
                <select
                  id="wizard-build-node"
                  value={draft.buildNodeId}
                  onChange={(e) => onChange({ buildNodeId: e.target.value })}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30"
                >
                  <option value="">Same as Target Runtime Node</option>
                  {buildNodes.map((node) => (
                    <option key={node.id} value={node.id}>
                      {`${node.name} (${node.role} · ${node.status})`}
                    </option>
                  ))}
                </select>
                <p className="text-xs text-slate-400">
                  Artifacts built on the build node are pushed to BlobStore and deployed onto the minimal target runtime node.
                </p>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
