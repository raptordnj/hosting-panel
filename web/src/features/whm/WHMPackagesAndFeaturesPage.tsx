import { useEffect, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Edit3, KeyRound, Layers, Plus, Shield, Sliders, Trash2 } from 'lucide-react';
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
  defaultResellerACL,
  formatLimitCount,
  HOSTING_RUNTIMES,
  hostingApi,
  hostingQueryKeys,
  PHASE2_FEATURES,
  V1_FEATURES,
  WHM_ACL_PRIVILEGES,
  type ACLList,
  type CreateACLListRequest,
  type CreateFeatureListRequest,
  type CreatePackageRequest,
  type FeatureList,
  type FeatureMap,
  type Package,
  type PackageLimits,
  type ResellerACL,
  type UpdateACLListRequest,
  type UpdateFeatureListRequest,
  type UpdatePackageRequest,
} from '../hosting/hostingApi';

export type WHMPackagesTab = 'packages' | 'features' | 'acl-lists';

export interface WHMPackagesAndFeaturesPageProps {
  initialTab?: WHMPackagesTab;
  onTabChange?: (tab: WHMPackagesTab) => void;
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

export function WHMPackagesAndFeaturesPage({
  initialTab = 'packages',
  onTabChange,
}: WHMPackagesAndFeaturesPageProps) {
  const toast = useToast();
  const [activeTab, setActiveTab] = useState<WHMPackagesTab>(initialTab);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  // Package Modal state
  const [pkgModalOpen, setPkgModalOpen] = useState(false);
  const [editingPkg, setEditingPkg] = useState<Package | null>(null);
  const [pkgName, setPkgName] = useState('');
  const [pkgShared, setPkgShared] = useState(true);
  const [pkgFeatureListId, setPkgFeatureListId] = useState('fl_root_default');
  const [pkgLimits, setPkgLimits] = useState<PackageLimits>(() => defaultLimits());
  const [forceGrandfather, setForceGrandfather] = useState(false);

  // Feature List Modal state
  const [flModalOpen, setFlModalOpen] = useState(false);
  const [editingFL, setEditingFL] = useState<FeatureList | null>(null);
  const [flName, setFlName] = useState('');
  const [flMap, setFlMap] = useState<FeatureMap>(() => defaultFeatureMap());

  // ACL List Modal state
  const [aclModalOpen, setAclModalOpen] = useState(false);
  const [editingACL, setEditingACL] = useState<ACLList | null>(null);
  const [aclName, setAclName] = useState('');
  const [aclDefault, setAclDefault] = useState(false);
  const [aclMap, setAclMap] = useState<ResellerACL>(() => defaultResellerACL());

  const packagesQuery = useQuery({
    queryKey: hostingQueryKeys.whm.packages,
    queryFn: () => hostingApi.whm.listPackages(),
  });

  const featuresQuery = useQuery({
    queryKey: hostingQueryKeys.whm.features,
    queryFn: () => hostingApi.whm.listFeatureLists(),
  });

  const aclListsQuery = useQuery({
    queryKey: hostingQueryKeys.whm.aclLists,
    queryFn: () => hostingApi.whm.listACLLists(),
  });

  const createPkgMutation = useApiMutation({
    mutationFn: (req: CreatePackageRequest) => hostingApi.whm.createPackage(req),
    invalidateKeys: [hostingQueryKeys.whm.packages],
    onSuccess: (created) => {
      toast.success('Package Created', `${created.name} saved.`);
      setPkgModalOpen(false);
    },
  });

  const updatePkgMutation = useApiMutation({
    mutationFn: ({ id, req }: { id: string; req: UpdatePackageRequest }) =>
      hostingApi.whm.updatePackage(id, req),
    invalidateKeys: [hostingQueryKeys.whm.packages],
    onSuccess: (updated) => {
      toast.success('Package Updated', `${updated.name} updated.`);
      setPkgModalOpen(false);
    },
  });

  const deletePkgMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.whm.deletePackage(id),
    invalidateKeys: [hostingQueryKeys.whm.packages],
    onSuccess: () => toast.success('Package Deleted', 'Hosting package removed.'),
  });

  const createFLMutation = useApiMutation({
    mutationFn: (req: CreateFeatureListRequest) => hostingApi.whm.createFeatureList(req),
    invalidateKeys: [hostingQueryKeys.whm.features],
    onSuccess: (created) => {
      toast.success('Feature List Created', `${created.name} saved.`);
      setFlModalOpen(false);
    },
  });

  const updateFLMutation = useApiMutation({
    mutationFn: ({ id, req }: { id: string; req: UpdateFeatureListRequest }) =>
      hostingApi.whm.updateFeatureList(id, req),
    invalidateKeys: [hostingQueryKeys.whm.features],
    onSuccess: (updated) => {
      toast.success('Feature List Updated', `${updated.name} updated.`);
      setFlModalOpen(false);
    },
  });

  const deleteFLMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.whm.deleteFeatureList(id),
    invalidateKeys: [hostingQueryKeys.whm.features],
    onSuccess: () => toast.success('Feature List Deleted', 'Feature list removed.'),
  });

  const createACLMutation = useApiMutation({
    mutationFn: (req: CreateACLListRequest) => hostingApi.whm.createACLList(req),
    invalidateKeys: [hostingQueryKeys.whm.aclLists],
    onSuccess: (created) => {
      toast.success('ACL Preset Created', `${created.name} saved.`);
      setAclModalOpen(false);
    },
  });

  const updateACLMutation = useApiMutation({
    mutationFn: ({ id, req }: { id: string; req: UpdateACLListRequest }) =>
      hostingApi.whm.updateACLList(id, req),
    invalidateKeys: [hostingQueryKeys.whm.aclLists],
    onSuccess: (updated) => {
      toast.success('ACL Preset Updated', `${updated.name} updated.`);
      setAclModalOpen(false);
    },
  });

  const deleteACLMutation = useApiMutation({
    mutationFn: (id: string) => hostingApi.whm.deleteACLList(id),
    invalidateKeys: [hostingQueryKeys.whm.aclLists],
    onSuccess: () => toast.success('ACL Preset Deleted', 'ACL list removed.'),
  });

  const handleTabChange = (next: WHMPackagesTab) => {
    setActiveTab(next);
    onTabChange?.(next);
  };

  const openCreatePkg = () => {
    setEditingPkg(null);
    setPkgName('');
    setPkgShared(true);
    const defaultFl =
      featuresQuery.data?.find((f) => f.name === 'default')?.id ??
      featuresQuery.data?.find((f) => f.name !== 'disabled')?.id ??
      'fl_root_default';
    setPkgFeatureListId(defaultFl);
    setPkgLimits(defaultLimits());
    setForceGrandfather(false);
    setPkgModalOpen(true);
  };

  const openEditPkg = (pkg: Package) => {
    setEditingPkg(pkg);
    setPkgName(pkg.name);
    setPkgShared(pkg.shared_with_resellers);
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
    setForceGrandfather(false);
    setPkgModalOpen(true);
  };

  const submitPackage = (e: FormEvent) => {
    e.preventDefault();
    if (editingPkg) {
      updatePkgMutation.mutate({
        id: editingPkg.id,
        req: {
          name: pkgName.trim(),
          shared_with_resellers: pkgShared,
          feature_list_id: pkgFeatureListId,
          limits: pkgLimits,
          force_grandfather: forceGrandfather,
        },
      });
    } else {
      createPkgMutation.mutate({
        name: pkgName.trim(),
        shared_with_resellers: pkgShared,
        feature_list_id: pkgFeatureListId,
        limits: pkgLimits,
      });
    }
  };

  const openCreateFL = () => {
    setEditingFL(null);
    setFlName('');
    setFlMap(defaultFeatureMap());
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
        req: {
          name: editingFL.is_system ? undefined : flName.trim(),
          features: flMap,
        },
      });
    } else {
      createFLMutation.mutate({
        name: flName.trim(),
        features: flMap,
      });
    }
  };

  const openCreateACL = () => {
    setEditingACL(null);
    setAclName('');
    setAclDefault(false);
    setAclMap(defaultResellerACL());
    setAclModalOpen(true);
  };

  const openEditACL = (acl: ACLList) => {
    setEditingACL(acl);
    setAclName(acl.name);
    setAclDefault(acl.is_default);
    setAclMap({ ...acl.acl });
    setAclModalOpen(true);
  };

  const submitACL = (e: FormEvent) => {
    e.preventDefault();
    if (editingACL) {
      updateACLMutation.mutate({
        id: editingACL.id,
        req: { name: aclName.trim(), acl: aclMap, is_default: aclDefault },
      });
    } else {
      createACLMutation.mutate({
        name: aclName.trim(),
        acl: aclMap,
        is_default: aclDefault,
      });
    }
  };

  const togglePkgRuntime = (rt: string) => {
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
            Packages, Feature Lists &amp; WHM ACLs
          </h2>
          <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
            Configure global hosting packages, the Master &ldquo;disabled&rdquo; Feature Ceiling, and reseller ACL presets.
          </p>
        </div>
        <div className="flex gap-2">
          {activeTab === 'packages' && (
            <Button
              variant="primary"
              leftIcon={<Plus className="h-4 w-4" aria-hidden="true" />}
              onClick={openCreatePkg}
            >
              Create Package
            </Button>
          )}
          {activeTab === 'features' && (
            <Button
              variant="primary"
              leftIcon={<Plus className="h-4 w-4" aria-hidden="true" />}
              onClick={openCreateFL}
            >
              Create Feature List
            </Button>
          )}
          {activeTab === 'acl-lists' && (
            <Button
              variant="primary"
              leftIcon={<Plus className="h-4 w-4" aria-hidden="true" />}
              onClick={openCreateACL}
            >
              Create ACL List
            </Button>
          )}
        </div>
      </div>

      <Tabs
        activeTab={activeTab}
        onChange={handleTabChange}
        ariaLabel="WHM configuration sections"
        items={[
          { id: 'packages', label: 'Global Packages', icon: Layers, badge: packagesQuery.data?.length },
          { id: 'features', label: 'Feature Lists', icon: Sliders, badge: featuresQuery.data?.length },
          { id: 'acl-lists', label: 'WHM ACL Lists', icon: KeyRound, badge: aclListsQuery.data?.length },
        ]}
      />

      <ErrorBanner
        error={
          packagesQuery.error ??
          featuresQuery.error ??
          aclListsQuery.error ??
          createPkgMutation.error ??
          updatePkgMutation.error ??
          deletePkgMutation.error ??
          createFLMutation.error ??
          updateFLMutation.error ??
          deleteFLMutation.error ??
          createACLMutation.error ??
          updateACLMutation.error ??
          deleteACLMutation.error
        }
      />

      {activeTab === 'packages' && (
        packagesQuery.isPending ? (
          <SkeletonCard rows={4} />
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {(packagesQuery.data ?? []).map((pkg) => (
              <Card key={pkg.id}>
                <CardHeader
                  title={pkg.name}
                  badge={
                    pkg.shared_with_resellers ? (
                      <span className="rounded bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-500">
                        Shared with Resellers
                      </span>
                    ) : undefined
                  }
                  actions={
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
                    {formatLimitCount(pkg.max_subdomains)} sub ·{' '}
                    {formatLimitCount(pkg.max_parked_domains)} alias
                  </div>
                  <div>
                    DBs: {formatLimitCount(pkg.max_databases)} · FTP:{' '}
                    {formatLimitCount(pkg.max_ftp_accounts)}
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        )
      )}

      {activeTab === 'features' && (
        featuresQuery.isPending ? (
          <SkeletonCard rows={4} />
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {(featuresQuery.data ?? []).map((fl) => {
              const isMasterCeiling = fl.name === 'disabled';
              const enabledCount = Object.values(fl.features).filter(Boolean).length;
              return (
                <Card key={fl.id}>
                  <CardHeader
                    title={fl.name}
                    description={
                      isMasterCeiling
                        ? 'Master Server Ceiling: any unchecked feature here is forcibly disabled for ALL resellers and end users.'
                        : fl.is_system
                          ? 'System default feature set.'
                          : 'Custom feature list.'
                    }
                    badge={
                      isMasterCeiling ? (
                        <span className="rounded bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-500">
                          Master Ceiling
                        </span>
                      ) : undefined
                    }
                    actions={
                      <div className="flex items-center gap-1">
                        <Button size="xs" variant="secondary" onClick={() => openEditFL(fl)}>
                          <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
                          Edit
                        </Button>
                        {!fl.is_system && (
                          <Button
                            size="xs"
                            variant="ghost"
                            aria-label={`Delete feature list ${fl.name}`}
                            onClick={() => deleteFLMutation.mutate(fl.id)}
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          </Button>
                        )}
                      </div>
                    }
                  />
                  <CardContent className="text-xs text-[var(--hp-text-secondary)]">
                    {enabledCount} of {Object.keys(fl.features).length} features enabled
                  </CardContent>
                </Card>
              );
            })}
          </div>
        )
      )}

      {activeTab === 'acl-lists' && (
        aclListsQuery.isPending ? (
          <SkeletonCard rows={4} />
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {(aclListsQuery.data ?? []).map((acl) => (
              <Card key={acl.id}>
                <CardHeader
                  title={acl.name}
                  icon={<Shield className="h-4 w-4 text-[var(--hp-accent)]" aria-hidden="true" />}
                  badge={
                    acl.is_default ? (
                      <span className="rounded bg-sky-500/15 px-2 py-0.5 text-[11px] font-medium text-sky-400">
                        Default
                      </span>
                    ) : undefined
                  }
                  actions={
                    <div className="flex items-center gap-1">
                      <Button size="xs" variant="secondary" onClick={() => openEditACL(acl)}>
                        <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
                        Edit
                      </Button>
                      <Button
                        size="xs"
                        variant="ghost"
                        aria-label={`Delete ACL list ${acl.name}`}
                        onClick={() => deleteACLMutation.mutate(acl.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      </Button>
                    </div>
                  }
                />
                <CardContent className="text-xs text-[var(--hp-text-secondary)]">
                  {Object.values(acl.acl).filter(Boolean).length} of {WHM_ACL_PRIVILEGES.length}{' '}
                  WHM reseller privileges enabled
                </CardContent>
              </Card>
            ))}
          </div>
        )
      )}

      {/* Package Modal */}
      <Modal
        open={pkgModalOpen}
        onClose={() => setPkgModalOpen(false)}
        title={editingPkg ? `Edit Package — ${editingPkg.name}` : 'Create Global Package'}
        maxWidthClassName="max-w-2xl"
      >
        <form onSubmit={submitPackage} className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="whm-pkg-name" className="block text-xs font-medium text-[var(--hp-text)]">
                Package Name
              </label>
              <input
                id="whm-pkg-name"
                type="text"
                required
                value={pkgName}
                onChange={(e) => setPkgName(e.target.value)}
                placeholder="Starter"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label htmlFor="whm-pkg-fl" className="block text-xs font-medium text-[var(--hp-text)]">
                Feature List
              </label>
              <select
                id="whm-pkg-fl"
                value={pkgFeatureListId}
                onChange={(e) => setPkgFeatureListId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              >
                {(featuresQuery.data ?? [])
                  .filter((f) => f.name !== 'disabled')
                  .map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.name}
                    </option>
                  ))}
              </select>
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label htmlFor="whm-pkg-disk" className="block text-xs font-medium text-[var(--hp-text)]">
                Disk Quota (MB)
              </label>
              <input
                id="whm-pkg-disk"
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
              <label htmlFor="whm-pkg-bw" className="block text-xs font-medium text-[var(--hp-text)]">
                Bandwidth (MB)
              </label>
              <input
                id="whm-pkg-bw"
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
              <label htmlFor="whm-pkg-inodes" className="block text-xs font-medium text-[var(--hp-text)]">
                Max Inodes
              </label>
              <input
                id="whm-pkg-inodes"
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
              <label htmlFor="whm-pkg-cpu" className="block text-xs font-medium text-[var(--hp-text)]">
                CPU (millicores)
              </label>
              <input
                id="whm-pkg-cpu"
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
              <label htmlFor="whm-pkg-mem" className="block text-xs font-medium text-[var(--hp-text)]">
                Memory (MB)
              </label>
              <input
                id="whm-pkg-mem"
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
              <label htmlFor="whm-pkg-addons" className="block text-xs font-medium text-[var(--hp-text)]">
                Addon Domains
              </label>
              <input
                id="whm-pkg-addons"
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
                  onChange={() => togglePkgRuntime(rt.id)}
                />
                {rt.label}
              </label>
            ))}
          </div>

          <div className="flex flex-wrap gap-4">
            <label className="flex items-center gap-2 text-xs font-medium text-[var(--hp-text)]">
              <input
                type="checkbox"
                checked={pkgShared}
                onChange={(e) => setPkgShared(e.target.checked)}
              />
              Share read-only with Resellers
            </label>
            {editingPkg && (
              <label className="flex items-center gap-2 text-xs font-medium text-[var(--hp-text)]">
                <input
                  type="checkbox"
                  checked={forceGrandfather}
                  onChange={(e) => setForceGrandfather(e.target.checked)}
                />
                Force grandfather on existing resellers
              </label>
            )}
          </div>

          <div className="flex justify-end gap-2">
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

      {/* Feature List Modal */}
      <Modal
        open={flModalOpen}
        onClose={() => setFlModalOpen(false)}
        title={editingFL ? `Edit Feature List — ${editingFL.name}` : 'Create Feature List'}
        maxWidthClassName="max-w-2xl"
      >
        <form onSubmit={submitFL} className="space-y-4">
          {!editingFL?.is_system && (
            <div>
              <label htmlFor="whm-fl-name" className="block text-xs font-medium text-[var(--hp-text)]">
                Feature List Name
              </label>
              <input
                id="whm-fl-name"
                type="text"
                required
                value={flName}
                onChange={(e) => setFlName(e.target.value)}
                placeholder="standard"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
          )}

          <div className="grid gap-2 sm:grid-cols-2">
            {[...V1_FEATURES, ...PHASE2_FEATURES].map((f) => (
              <label key={f.key} className="flex items-center gap-2 text-xs text-[var(--hp-text)]">
                <input
                  type="checkbox"
                  checked={Boolean(flMap[f.key])}
                  onChange={(e) => setFlMap({ ...flMap, [f.key]: e.target.checked })}
                />
                <span>{f.label}</span>
              </label>
            ))}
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

      {/* ACL List Modal */}
      <Modal
        open={aclModalOpen}
        onClose={() => setAclModalOpen(false)}
        title={editingACL ? `Edit ACL List — ${editingACL.name}` : 'Create WHM ACL List'}
        maxWidthClassName="max-w-2xl"
      >
        <form onSubmit={submitACL} className="space-y-4">
          <div className="flex flex-wrap items-end gap-4">
            <div className="flex-1 min-w-[200px]">
              <label htmlFor="whm-acl-name" className="block text-xs font-medium text-[var(--hp-text)]">
                ACL List Name
              </label>
              <input
                id="whm-acl-name"
                type="text"
                required
                value={aclName}
                onChange={(e) => setAclName(e.target.value)}
                placeholder="agency_reseller"
                className="mt-1 w-full rounded-lg border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] px-3 py-1.5 text-sm"
              />
            </div>
            <label className="flex items-center gap-2 pb-2 text-xs font-medium text-[var(--hp-text)]">
              <input
                type="checkbox"
                checked={aclDefault}
                onChange={(e) => setAclDefault(e.target.checked)}
              />
              Set as Default ACL
            </label>
          </div>

          <div className="grid gap-2 sm:grid-cols-2">
            {WHM_ACL_PRIVILEGES.map((perm) => (
              <label key={perm.key} className="flex items-center gap-2 text-xs text-[var(--hp-text)]">
                <input
                  type="checkbox"
                  checked={Boolean(aclMap[perm.key])}
                  onChange={(e) => setAclMap({ ...aclMap, [perm.key]: e.target.checked })}
                />
                <span>{perm.label}</span>
              </label>
            ))}
          </div>

          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setAclModalOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant="primary"
              loading={createACLMutation.isPending || updateACLMutation.isPending}
            >
              Save ACL List
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
