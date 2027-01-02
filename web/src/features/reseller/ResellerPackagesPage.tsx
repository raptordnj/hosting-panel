import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Edit3, Layers, Lock, Plus, Sliders, Trash2 } from 'lucide-react';
import { useApiMutation } from '../../lib/queryClient';
import { formatCPU, formatMemory } from '../../lib/formatters';
import { ErrorBanner } from '../../components/ErrorBanner';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  Modal,
  SkeletonCard,
  Tabs,
  useToast,
} from '../../components/ui';
import {
  defaultFeatureMap,
  formatLimitCount,
  HOSTING_RUNTIMES,
  hostingApi,
  hostingQueryKeys,
  V1_FEATURES,
  type CreateFeatureListRequest,
  type CreatePackageRequest,
  type FeatureList,
  type FeatureMap,
  type Package,
  type PackageLimits,
  type UpdateFeatureListRequest,
  type UpdatePackageRequest,
} from '../hosting/hostingApi';

export type ResellerPackagesTab = 'packages' | 'features';

export interface ResellerPackagesPageProps {
  initialTab?: ResellerPackagesTab;
  onTabChange?: (tab: ResellerPackagesTab) => void;
}

function defaultLimits(): PackageLimits {
  return {
    disk_quota_mb: 5120,
    bandwidth_quota_mb: 51200,
    max_inodes: 250000,
    cpu_millicores: 1000,
    memory_mb: 1024,
    io_mbps: 50,
    max_processes: 64,
    max_addon_domains: 3,
    max_subdomains: 10,
    max_parked_domains: 2,
    max_databases: 5,
    max_db_connections: 25,
    max_ftp_accounts: 5,
    max_cron_jobs: 10,
    shell_access: 'disabled',
    allowed_runtimes: ['static', 'php'],
  };
}

export function ResellerPackagesPage({
  initialTab = 'packages',
  onTabChange,
}: ResellerPackagesPageProps) {
  const toast = useToast();
  const [activeTab, setActiveTab] = useState<ResellerPackagesTab>(initialTab);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  // Package Modal state
  const [pkgModalOpen, setPkgModalOpen] = useState(false);
  const [editingPkg, setEditingPkg] = useState<Package | null>(null);
  const [pkgName, setPkgName] = useState('');
  const [pkgFeatureListId, setPkgFeatureListId] = useState('fl_root_default');
  const [pkgLimits, setPkgLimits] = useState<PackageLimits>(() => defaultLimits());

  // Feature List Modal state
  const [flModalOpen, setFlModalOpen] = useState(false);
  const [editingFL, setEditingFL] = useState<FeatureList | null>(null);
  const [flName, setFlName] = useState('');
  const [flMap, setFlMap] = useState<FeatureMap>(() => defaultFeatureMap());

  const packagesQuery = useQuery({
    queryKey: hostingQueryKeys.reseller.packages,
    queryFn: () => hostingApi.reseller.listPackages(),
  });

  const featuresQuery = useQuery({
    queryKey: hostingQueryKeys.reseller.features,
    queryFn: () => hostingApi.reseller.listFeatureLists(),
  });

  const rootDisabledCeiling = useMemo(() => {
    return (featuresQuery.data ?? []).find((f) => f.name === 'disabled')?.features ?? null;
  }, [featuresQuery.data]);

  const selectableFeatureLists = useMemo(() => {
    return (featuresQuery.data ?? []).filter((f) => f.name !== 'disabled');
  }, [featuresQuery.data]);

  const createPkgMutation = useApiMutation({
    mutationFn: (req: CreatePackageRequest) => hostingApi.reseller.createPackage(req),
    invalidateKeys: [hostingQueryKeys.reseller.packages],
    onSuccess: (created) => {
      toast.success('Package Created', `${created.name} is ready for new accounts.`);
      setPkgModalOpen(false);
    },
  });

  const updatePkgMutation = useApiMutation({
    mutationFn: ({ id, req }: { id: string; req: UpdatePackageRequest }) =>
      hostingApi.reseller.updatePackage(id, req),
    invalidateKeys: [hostingQueryKeys.reseller.packages],
    onSuccess: (updated) => {
      toast.success('Package Updated', `${updated.name} saved.`);
      setPkgModalOpen(false);
    },
  });

  const deletePkgMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.reseller.deletePackage(id),
    invalidateKeys: [hostingQueryKeys.reseller.packages],
    onSuccess: () => toast.success('Package Deleted', 'Hosting package removed.'),
  });

  const createFLMutation = useApiMutation({
    mutationFn: (req: CreateFeatureListRequest) => hostingApi.reseller.createFeatureList(req),
    invalidateKeys: [hostingQueryKeys.reseller.features],
    onSuccess: (created) => {
      toast.success('Feature List Created', `${created.name} saved.`);
      setFlModalOpen(false);
    },
  });

  const updateFLMutation = useApiMutation({
    mutationFn: ({ id, req }: { id: string; req: UpdateFeatureListRequest }) =>
      hostingApi.reseller.updateFeatureList(id, req),
    invalidateKeys: [hostingQueryKeys.reseller.features],
    onSuccess: (updated) => {
      toast.success('Feature List Updated', `${updated.name} updated.`);
      setFlModalOpen(false);
    },
  });

  const deleteFLMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.reseller.deleteFeatureList(id),
    invalidateKeys: [hostingQueryKeys.reseller.features],
    onSuccess: () => toast.success('Feature List Deleted', 'Feature list removed.'),
  });

  const handleTabChange = (next: ResellerPackagesTab) => {
    setActiveTab(next);
    onTabChange?.(next);
  };

  const openCreatePkg = () => {
    setEditingPkg(null);
    setPkgName('');
    setPkgFeatureListId(selectableFeatureLists[0]?.id ?? 'fl_root_default');
    setPkgLimits(defaultLimits());
    setPkgModalOpen(true);
  };

  const openEditPkg = (pkg: Package) => {
    setEditingPkg(pkg);
    setPkgName(pkg.name);
    setPkgFeatureListId(pkg.feature_list_id);
    setPkgLimits({
      disk_quota_mb: pkg.disk_quota_mb,
      bandwidth_quota_mb: pkg.bandwidth_quota_mb,
      max_inodes: pkg.max_inodes,
      cpu_millicores: pkg.cpu_millicores,
      memory_mb: pkg.memory_mb,
      io_mbps: pkg.io_mbps,
      max_processes: pkg.max_processes,
      max_addon_domains: pkg.max_addon_domains,
      max_subdomains: pkg.max_subdomains,
      max_parked_domains: pkg.max_parked_domains,
      max_databases: pkg.max_databases,
      max_db_connections: pkg.max_db_connections,
      max_ftp_accounts: pkg.max_ftp_accounts,
      max_cron_jobs: pkg.max_cron_jobs,
      shell_access: pkg.shell_access,
      allowed_runtimes: [...(pkg.allowed_runtimes ?? ['static', 'php'])],
    });
    setPkgModalOpen(true);
  };

  const submitPkg = (e: FormEvent) => {
    e.preventDefault();
    if (editingPkg) {
      updatePkgMutation.mutate({
        id: editingPkg.id,
        req: {
          name: pkgName.trim(),
          feature_list_id: pkgFeatureListId,
          limits: pkgLimits,
        },
      });
    } else {
      createPkgMutation.mutate({
        name: pkgName.trim(),
        feature_list_id: pkgFeatureListId,
        limits: pkgLimits,
      });
    }
  };

  const openCreateFL = () => {
    setEditingFL(null);
    setFlName('');
    const base = defaultFeatureMap();
    if (rootDisabledCeiling) {
      for (const k of Object.keys(base)) {
        if (rootDisabledCeiling[k] === false) {
          base[k] = false;
        }
      }
    }
    setFlMap(base);
    setFlModalOpen(true);
  };

  const openEditFL = (fl: FeatureList) => {
    setEditingFL(fl);
    setFlName(fl.name);
    setFlMap({ ...fl.features });
    setFlModalOpen(true);
  };

  const submitFL = (e: FormEvent) => {
    e.preventDefault();
    if (editingFL) {
      updateFLMutation.mutate({
        id: editingFL.id,
        req: { name: flName.trim(), features: flMap },
      });
    } else {
      createFLMutation.mutate({
        name: flName.trim(),
        features: flMap,
      });
    }
  };

  const toggleRuntime = (rt: string) => {
    setPkgLimits((prev) => ({
      ...prev,
      allowed_runtimes: prev.allowed_runtimes.includes(rt)
        ? prev.allowed_runtimes.filter((r) => r !== rt)
        : [...prev.allowed_runtimes, rt],
    }));
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
            Packages &amp; Feature Lists
          </h2>
          <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
            Define reusable hosting tiers and cPanel feature bundles for your customers.
          </p>
        </div>

        {activeTab === 'packages' ? (
          <Button
            variant="primary"
            leftIcon={<Plus className="h-4 w-4" aria-hidden="true" />}
            onClick={openCreatePkg}
          >
            Create Package
          </Button>
        ) : (
          <Button
            variant="primary"
            leftIcon={<Plus className="h-4 w-4" aria-hidden="true" />}
            onClick={openCreateFL}
          >
            Create Feature List
          </Button>
        )}
      </div>

      <Tabs
        activeTab={activeTab}
        onChange={handleTabChange}
        ariaLabel="Reseller package tabs"
        items={[
          { id: 'packages', label: 'Packages', icon: Layers, badge: packagesQuery.data?.length },
          {
            id: 'features',
            label: 'Feature Lists',
            icon: Sliders,
            badge: selectableFeatureLists.length,
          },
        ]}
      />

      <ErrorBanner
        error={
          packagesQuery.error ??
          featuresQuery.error ??
          createPkgMutation.error ??
          updatePkgMutation.error ??
          deletePkgMutation.error ??
          createFLMutation.error ??
          updateFLMutation.error ??
          deleteFLMutation.error
        }
      />

      {activeTab === 'packages' && (
        packagesQuery.isPending ? (
          <SkeletonCard rows={4} />
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {(packagesQuery.data ?? []).map((pkg) => {
              const isRootShared = !pkg.owner_reseller_id;
              return (
                <Card key={pkg.id}>
                  <CardHeader
                    title={pkg.name}
                    badge={
                      isRootShared ? (
                        <span className="rounded bg-[var(--hp-subtle)] px-2 py-0.5 text-[11px] text-[var(--hp-text-secondary)]">
                          Shared by Root (Read-Only)
                        </span>
                      ) : undefined
                    }
                    actions={
                      !isRootShared ? (
                        <div className="flex items-center gap-1">
                          <Button size="xs" variant="secondary" onClick={() => openEditPkg(pkg)}>
                            <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
                            Edit
                          </Button>
                          <Button
                            size="xs"
                            variant="ghost"
                            aria-label={`Delete package ${pkg.name}`}
                            onClick={() => deletePkgMutation.mutate(pkg.id)}
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          </Button>
                        </div>
                      ) : undefined
                    }
                  />
                  <CardContent className="grid grid-cols-2 gap-2 text-xs text-[var(--hp-text-secondary)]">
                    <div>Disk: {pkg.disk_quota_mb.toLocaleString()} MB</div>
                    <div>Bandwidth: {pkg.bandwidth_quota_mb.toLocaleString()} MB</div>
                    <div>
                      LVE: {formatCPU(pkg.cpu_millicores)} / {formatMemory(pkg.memory_mb)}
                    </div>
                    <div>Inodes: {pkg.max_inodes.toLocaleString()}</div>
                    <div>
                      Domains: {formatLimitCount(pkg.max_addon_domains)} addon ·{' '}
                      {formatLimitCount(pkg.max_subdomains)} sub
                    </div>
                    <div>
                      DBs: {formatLimitCount(pkg.max_databases)} · FTP:{' '}
                      {formatLimitCount(pkg.max_ftp_accounts)}
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        )
      )}

      {activeTab === 'features' && (
        featuresQuery.isPending ? (
          <SkeletonCard rows={4} />
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {selectableFeatureLists.map((fl) => {
              const isOwned = Boolean(fl.owner_reseller_id);
              const enabledCount = Object.values(fl.features).filter(Boolean).length;
              return (
                <Card key={fl.id}>
                  <CardHeader
                    title={fl.name}
                    badge={
                      !isOwned ? (
                        <span className="rounded bg-[var(--hp-subtle)] px-2 py-0.5 text-[11px] text-[var(--hp-text-secondary)]">
                          Server Default
                        </span>
                      ) : undefined
                    }
                    actions={
                      isOwned ? (
                        <div className="flex items-center gap-1">
                          <Button size="xs" variant="secondary" onClick={() => openEditFL(fl)}>
                            <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
                            Edit
                          </Button>
                          <Button
                            size="xs"
                            variant="ghost"
                            aria-label={`Delete feature list ${fl.name}`}
                            onClick={() => deleteFLMutation.mutate(fl.id)}
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          </Button>
                        </div>
                      ) : undefined
                    }
                  />
                  <CardContent className="text-xs text-[var(--hp-text-secondary)]">
                    {enabledCount} features enabled
                  </CardContent>
                </Card>
              );
            })}
          </div>
        )
      )}

      {/* Package Builder Modal */}
      <Modal
        open={pkgModalOpen}
        onClose={() => setPkgModalOpen(false)}
        title={editingPkg ? `Edit Package — ${editingPkg.name}` : 'Create Hosting Package'}
        maxWidthClassName="max-w-2xl"
      >
        <form onSubmit={submitPkg} className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="res-pkg-name" className="block text-xs font-medium text-[var(--hp-text)]">
                Package Name
              </label>
              <input
                id="res-pkg-name"
                type="text"
                required
                value={pkgName}
                onChange={(e) => setPkgName(e.target.value)}
                placeholder="acme_Starter"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="res-pkg-fl" className="block text-xs font-medium text-[var(--hp-text)]">
                Feature List
              </label>
              <select
                id="res-pkg-fl"
                value={pkgFeatureListId}
                onChange={(e) => setPkgFeatureListId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              >
                {selectableFeatureLists.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label htmlFor="res-pkg-disk" className="block text-xs font-medium text-[var(--hp-text)]">
                Disk Quota (MB)
              </label>
              <input
                id="res-pkg-disk"
                type="number"
                min={1}
                value={pkgLimits.disk_quota_mb}
                onChange={(e) =>
                  setPkgLimits({ ...pkgLimits, disk_quota_mb: Number(e.target.value) })
                }
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="res-pkg-bw" className="block text-xs font-medium text-[var(--hp-text)]">
                Bandwidth (MB)
              </label>
              <input
                id="res-pkg-bw"
                type="number"
                min={1}
                value={pkgLimits.bandwidth_quota_mb}
                onChange={(e) =>
                  setPkgLimits({ ...pkgLimits, bandwidth_quota_mb: Number(e.target.value) })
                }
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="res-pkg-inodes" className="block text-xs font-medium text-[var(--hp-text)]">
                Max Inodes
              </label>
              <input
                id="res-pkg-inodes"
                type="number"
                min={1}
                value={pkgLimits.max_inodes}
                onChange={(e) =>
                  setPkgLimits({ ...pkgLimits, max_inodes: Number(e.target.value) })
                }
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="res-pkg-cpu" className="block text-xs font-medium text-[var(--hp-text)]">
                CPU (millicores)
              </label>
              <input
                id="res-pkg-cpu"
                type="number"
                min={100}
                value={pkgLimits.cpu_millicores}
                onChange={(e) =>
                  setPkgLimits({ ...pkgLimits, cpu_millicores: Number(e.target.value) })
                }
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="res-pkg-mem" className="block text-xs font-medium text-[var(--hp-text)]">
                Memory (MB)
              </label>
              <input
                id="res-pkg-mem"
                type="number"
                min={128}
                value={pkgLimits.memory_mb}
                onChange={(e) =>
                  setPkgLimits({ ...pkgLimits, memory_mb: Number(e.target.value) })
                }
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="res-pkg-addons" className="block text-xs font-medium text-[var(--hp-text)]">
                Addon Domains
              </label>
              <input
                id="res-pkg-addons"
                type="number"
                min={-1}
                value={pkgLimits.max_addon_domains}
                onChange={(e) =>
                  setPkgLimits({ ...pkgLimits, max_addon_domains: Number(e.target.value) })
                }
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-3">
            {HOSTING_RUNTIMES.map((rt) => (
              <label key={rt.id} className="flex items-center gap-1.5 text-xs">
                <input
                  type="checkbox"
                  checked={pkgLimits.allowed_runtimes.includes(rt.id)}
                  onChange={() => toggleRuntime(rt.id)}
                />
                {rt.label}
              </label>
            ))}
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setPkgModalOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant="primary"
              loading={createPkgMutation.isPending || updatePkgMutation.isPending}
            >
              {editingPkg ? 'Save Package' : 'Create Package'}
            </Button>
          </div>
        </form>
      </Modal>

      {/* Feature List Modal (locked features from Root master 'disabled' ceiling) */}
      <Modal
        open={flModalOpen}
        onClose={() => setFlModalOpen(false)}
        title={editingFL ? `Edit Feature List — ${editingFL.name}` : 'Create Feature List'}
        maxWidthClassName="max-w-2xl"
      >
        <form onSubmit={submitFL} className="space-y-4">
          <div>
            <label htmlFor="res-fl-name" className="block text-xs font-medium text-[var(--hp-text)]">
              Feature List Name
            </label>
            <input
              id="res-fl-name"
              type="text"
              required
              value={flName}
              onChange={(e) => setFlName(e.target.value)}
              placeholder="acme_standard"
              className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
            />
          </div>

          <div className="grid gap-2 sm:grid-cols-2">
            {V1_FEATURES.map((f) => {
              const lockedByRoot = rootDisabledCeiling?.[f.key] === false;
              return (
                <label
                  key={f.key}
                  className={`flex items-center gap-2 text-xs ${
                    lockedByRoot ? 'opacity-60' : 'text-[var(--hp-text)]'
                  }`}
                >
                  <input
                    type="checkbox"
                    disabled={lockedByRoot}
                    checked={!lockedByRoot && Boolean(flMap[f.key])}
                    onChange={(e) => setFlMap({ ...flMap, [f.key]: e.target.checked })}
                  />
                  <span>{f.label}</span>
                  {lockedByRoot && (
                    <span className="inline-flex items-center gap-0.5 text-[10px] text-amber-500">
                      <Lock className="h-3 w-3" aria-hidden="true" />
                      Locked
                    </span>
                  )}
                </label>
              );
            })}
          </div>

          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setFlModalOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant="primary"
              loading={createFLMutation.isPending || updateFLMutation.isPending}
            >
              Save Feature List
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
