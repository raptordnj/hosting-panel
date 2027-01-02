import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  Database,
  ExternalLink,
  HardDrive,
  Layers,
  Palette,
  Users,
} from 'lucide-react';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  SkeletonCard,
} from '../../components/ui';
import {
  formatLimitCount,
  hostingApi,
  hostingQueryKeys,
} from '../hosting/hostingApi';

export interface ResellerPortalPageProps {
  onNavigatePath?: (path: string) => void;
}

function pct(used: number, max: number): number {
  if (max <= 0) return 0;
  return Math.min(100, Math.round((used / max) * 100));
}

export function ResellerPortalPage({ onNavigatePath }: ResellerPortalPageProps) {
  const overviewQuery = useQuery({
    queryKey: hostingQueryKeys.reseller.overview,
    queryFn: () => hostingApi.reseller.getOverview(),
    staleTime: 0,
  });

  if (overviewQuery.isPending) {
    return (
      <div className="space-y-4">
        <SkeletonCard rows={2} />
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
          <SkeletonCard rows={3} />
          <SkeletonCard rows={3} />
          <SkeletonCard rows={3} />
          <SkeletonCard rows={3} />
        </div>
      </div>
    );
  }

  if (overviewQuery.isError) {
    return <ErrorBanner error={overviewQuery.error} title="Unable to Load Reseller Overview" />;
  }

  const { reseller, allocated, measured, active_accounts, suspended_accounts } = overviewQuery.data;
  const diskUsedForBar = reseller.overselling_disk ? measured.disk_mb : allocated.disk_mb;
  const bwUsedForBar = reseller.overselling_bandwidth
    ? measured.bandwidth_mb
    : allocated.bandwidth_mb;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-xl font-semibold tracking-tight text-[var(--hp-text-strong)]">
              Reseller Portal — {reseller.company_name || reseller.username}
            </h2>
            <StatusBadge
              status={reseller.status}
              label={reseller.status === 'active' ? 'Active' : 'Suspended'}
            />
          </div>
          <p className="mt-1 text-sm text-[var(--hp-text-secondary)]">
            Manage your hosting pool, customer accounts, packages, and white-label branding.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {reseller.owns_self_account && (
            <Button
              size="sm"
              variant="secondary"
              leftIcon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => onNavigatePath?.('/cpanel')}
            >
              Open My cPanel
            </Button>
          )}
          <Button
            size="sm"
            variant="primary"
            onClick={() => onNavigatePath?.('/reseller/create-account')}
          >
            Create Hosting Account
          </Button>
        </div>
      </div>

      {/* Resource Pool Gauges */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader
            title="Accounts"
            icon={<Users className="h-4 w-4 text-[var(--hp-accent)]" aria-hidden="true" />}
          />
          <CardContent className="space-y-2">
            <div className="hp-num text-2xl font-semibold text-[var(--hp-text-strong)]">
              {allocated.accounts} / {formatLimitCount(reseller.max_accounts)}
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-[var(--hp-subtle)]">
              <div
                className="h-full rounded-full bg-[var(--hp-accent)]"
                style={{ width: `${pct(allocated.accounts, reseller.max_accounts)}%` }}
              />
            </div>
            <div className="text-xs text-[var(--hp-text-secondary)]">
              {active_accounts} active · {suspended_accounts} suspended
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader
            title="Disk Pool"
            icon={<HardDrive className="h-4 w-4 text-[var(--hp-accent)]" aria-hidden="true" />}
            badge={
              <span
                className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                  reseller.overselling_disk
                    ? 'bg-amber-500/15 text-amber-500'
                    : 'bg-[var(--hp-subtle)] text-[var(--hp-text-secondary)]'
                }`}
              >
                {reseller.overselling_disk ? 'Overselling' : 'Strict Pool'}
              </span>
            }
          />
          <CardContent className="space-y-2">
            <div className="hp-num text-lg font-semibold text-[var(--hp-text-strong)]">
              {diskUsedForBar.toLocaleString()} / {reseller.disk_quota_mb.toLocaleString()} MB
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-[var(--hp-subtle)]">
              <div
                className="h-full rounded-full bg-sky-500"
                style={{ width: `${pct(diskUsedForBar, reseller.disk_quota_mb)}%` }}
              />
            </div>
            <div className="text-xs text-[var(--hp-text-secondary)]">
              Allocated: {allocated.disk_mb.toLocaleString()} MB · Actual:{' '}
              {measured.disk_mb.toLocaleString()} MB
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader
            title="Bandwidth Pool"
            icon={<Activity className="h-4 w-4 text-[var(--hp-accent)]" aria-hidden="true" />}
            badge={
              <span
                className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                  reseller.overselling_bandwidth
                    ? 'bg-amber-500/15 text-amber-500'
                    : 'bg-[var(--hp-subtle)] text-[var(--hp-text-secondary)]'
                }`}
              >
                {reseller.overselling_bandwidth ? 'Overselling' : 'Strict Pool'}
              </span>
            }
          />
          <CardContent className="space-y-2">
            <div className="hp-num text-lg font-semibold text-[var(--hp-text-strong)]">
              {bwUsedForBar.toLocaleString()} / {reseller.bandwidth_quota_mb.toLocaleString()} MB
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-[var(--hp-subtle)]">
              <div
                className="h-full rounded-full bg-emerald-500"
                style={{ width: `${pct(bwUsedForBar, reseller.bandwidth_quota_mb)}%` }}
              />
            </div>
            <div className="text-xs text-[var(--hp-text-secondary)]">
              Allocated: {allocated.bandwidth_mb.toLocaleString()} MB · Actual:{' '}
              {measured.bandwidth_mb.toLocaleString()} MB
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader
            title="Databases"
            icon={<Database className="h-4 w-4 text-[var(--hp-accent)]" aria-hidden="true" />}
          />
          <CardContent className="space-y-2">
            <div className="hp-num text-2xl font-semibold text-[var(--hp-text-strong)]">
              {measured.databases} / {formatLimitCount(reseller.max_databases)}
            </div>
            <div className="text-xs text-[var(--hp-text-secondary)]">
              Allocated cap: {allocated.databases} · Runtimes:{' '}
              {(reseller.allowed_runtimes ?? []).join(', ') || 'static, php'}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Quick Shortcuts & Nameservers */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader
            title="Reseller Management Shortcuts"
            description="Provision end-user cPanel accounts, build custom packages, or configure branding."
          />
          <CardContent className="flex flex-wrap gap-2">
            <Button
              size="sm"
              variant="secondary"
              leftIcon={<Users className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => onNavigatePath?.('/reseller/accounts')}
            >
              Manage Accounts
            </Button>
            <Button
              size="sm"
              variant="secondary"
              leftIcon={<Layers className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => onNavigatePath?.('/reseller/packages')}
            >
              Packages &amp; Features
            </Button>
            <Button
              size="sm"
              variant="secondary"
              leftIcon={<Palette className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => onNavigatePath?.('/reseller/branding')}
            >
              White-Label Branding
            </Button>
          </CardContent>
        </Card>

        <Card>
          <CardHeader
            title="Custom Nameservers &amp; Nodes"
            description="DNS hints displayed to your customers and authorized placement nodes."
          />
          <CardContent className="space-y-2 text-xs text-[var(--hp-text-secondary)]">
            <div>
              <span className="font-medium text-[var(--hp-text-strong)]">Nameservers: </span>
              {(reseller.nameservers ?? []).length > 0
                ? reseller.nameservers.join(', ')
                : 'Default server nameservers'}
            </div>
            <div>
              <span className="font-medium text-[var(--hp-text-strong)]">Allowed Nodes: </span>
              {(reseller.allowed_node_ids ?? []).length > 0
                ? reseller.allowed_node_ids.join(', ')
                : 'All online runtime nodes'}
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
