import { lazy, Suspense, useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Archive,
  ArrowRight,
  Clock,
  Cog,
  Database,
  FolderOpen,
  Globe,
  Shield,
  ShieldCheck,
  Sparkles,
  Terminal,
} from 'lucide-react';
import { api } from '../../lib/api';
import { queryKeys } from '../../lib/queryClient';
import { matchesActiveScope, useScope } from '../../lib/scope';
import { ErrorBanner } from '../../components/ErrorBanner';
import { StatusBadge } from '../../components/StatusBadge';
import { Button, EmptyState, SkeletonCard, SkeletonTable } from '../../components/ui';

// Lazy-loaded Wave 3 feature modules keep CodeMirror 6, xterm.js, and heavy views
// cleanly code-split into separate async chunks.
const LazyFileManagerView = lazy(() =>
  import('../files/FileManagerView').then((m) => ({ default: m.FileManagerView })),
);
const LazyAccessManagerView = lazy(() =>
  import('../access/AccessManagerView').then((m) => ({ default: m.AccessManagerView })),
);
const LazyDomainsAndSSLView = lazy(() =>
  import('../domains/DomainsAndSSLView').then((m) => ({ default: m.DomainsAndSSLView })),
);
const LazyNginxStudioView = lazy(() =>
  import('../domains/NginxStudioView').then((m) => ({ default: m.NginxStudioView })),
);
const LazyDatabasesView = lazy(() =>
  import('../databases/DatabasesView').then((m) => ({ default: m.DatabasesView })),
);
const LazyCronJobsView = lazy(() =>
  import('../cron/CronJobsView').then((m) => ({ default: m.CronJobsView })),
);
const LazyBackupsView = lazy(() =>
  import('../backups/BackupsView').then((m) => ({ default: m.BackupsView })),
);
const LazyBackupTargetsCard = lazy(() =>
  import('../backups/BackupTargetsCard').then((m) => ({ default: m.BackupTargetsCard })),
);
const LazyServerSecurityPage = lazy(() =>
  import('../security/ServerSecurityPage').then((m) => ({ default: m.ServerSecurityPage })),
);
const LazyServicesPage = lazy(() =>
  import('../security/ServicesPage').then((m) => ({ default: m.ServicesPage })),
);
const LazyTwoFactorCard = lazy(() =>
  import('../security/TwoFactorCard').then((m) => ({ default: m.TwoFactorCard })),
);

export type ModuleRouteKind =
  | 'files'
  | 'databases'
  | 'domains'
  | 'backups'
  | 'cron'
  | 'services'
  | 'access'
  | 'security';

export type AppScopedModuleKind = 'files' | 'databases' | 'domains' | 'backups' | 'cron' | 'access';

export interface ModuleWorkspacePageProps {
  kind: ModuleRouteKind;
  initialAppId?: string;
  onSelectedAppChange?: (appId: string) => void;
  onSelectApp: (appId: string, tab?: string) => void;
  onNavigatePath: (path: string) => void;
}

const APP_MODULE_META: Record<
  AppScopedModuleKind,
  {
    title: string;
    subtitle: string;
    appTab: string;
    icon: typeof FolderOpen;
  }
> = {
  files: {
    title: 'File Manager',
    subtitle: 'Browse chrooted site directories, edit code with CodeMirror 6, manage permissions, and extract archives.',
    appTab: 'files',
    icon: FolderOpen,
  },
  access: {
    title: 'SSH, SFTP & FTP Access',
    subtitle: 'Manage chrooted SFTP/FTPS/SSH accounts, authorized keys, active sessions, and the live Web Terminal.',
    appTab: 'access',
    icon: Terminal,
  },
  domains: {
    title: 'Domains, SSL & Nginx',
    subtitle: 'Issue Let’s Encrypt TLS certificates, manage HTTP redirects, and tune Nginx reverse-proxy & cache settings.',
    appTab: 'domains',
    icon: Globe,
  },
  databases: {
    title: 'Databases',
    subtitle: 'Provision isolated PostgreSQL, MySQL, or MariaDB databases, rotate passwords, and run dumps or restores.',
    appTab: 'databases',
    icon: Database,
  },
  cron: {
    title: 'Cron Jobs',
    subtitle: 'Configure per-site systemd timers, run scheduled commands on demand, and inspect execution logs.',
    appTab: 'cron',
    icon: Clock,
  },
  backups: {
    title: 'Backups & Snapshots',
    subtitle: 'Schedule automated site file and database backups, trigger on-demand snapshots, and restore with verification.',
    appTab: 'backups',
    icon: Archive,
  },
};

function ModuleSkeleton({ label }: { label: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      aria-label={`Loading ${label}`}
      className="space-y-4"
    >
      <SkeletonCard rows={2} />
      <SkeletonTable rows={5} columns={5} />
    </div>
  );
}

export function ModuleWorkspacePage({
  kind,
  initialAppId,
  onSelectedAppChange,
  onSelectApp,
  onNavigatePath,
}: ModuleWorkspacePageProps) {
  const { activeScope, effectiveScope, isLoading: scopeLoading, bindings } = useScope();

  const isHostLevel = kind === 'services' || kind === 'security';

  const appsQuery = useQuery({
    queryKey: queryKeys.apps.all,
    queryFn: () => api.apps.listApps(),
    enabled: !isHostLevel || (kind === 'security' && !effectiveScope.isGlobalAdmin),
  });

  const scopedApps = useMemo(
    () => (appsQuery.data ?? []).filter((app) => matchesActiveScope(activeScope, effectiveScope, app)),
    [appsQuery.data, activeScope, effectiveScope],
  );

  const [selectedAppId, setSelectedAppId] = useState<string>(initialAppId ?? '');

  useEffect(() => {
    if (initialAppId) {
      setSelectedAppId(initialAppId);
    }
  }, [initialAppId]);

  useEffect(() => {
    if (isHostLevel) return;
    if (scopedApps.length === 0) {
      setSelectedAppId('');
      return;
    }
    if (selectedAppId && scopedApps.some((a) => a.id === selectedAppId)) {
      return;
    }
    const preferred =
      (initialAppId ? scopedApps.find((a) => a.id === initialAppId) : undefined) ??
      scopedApps.find((a) => a.status === 'active') ??
      scopedApps[0];
    if (preferred) {
      setSelectedAppId(preferred.id);
    }
  }, [isHostLevel, scopedApps, selectedAppId, initialAppId]);

  // --- Host-level /services route (global_admin only) ---
  if (kind === 'services') {
    if (effectiveScope.isGlobalAdmin) {
      return (
        <Suspense fallback={<ModuleSkeleton label="Host Services" />}>
          <LazyServicesPage />
        </Suspense>
      );
    }
    if (scopeLoading && bindings.length === 0) {
      return <ModuleSkeleton label="Host Services" />;
    }
    return (
      <div
        role="alert"
        className="rounded-xl border border-amber-500/40 bg-amber-950/30 p-6 text-amber-100"
      >
        <div className="flex items-center gap-2 font-semibold text-amber-200">
          <Cog className="h-5 w-5 text-amber-400" aria-hidden="true" />
          <span>Administrator Access Required</span>
        </div>
        <p className="mt-2 text-sm text-amber-200/85">
          Systemd Host Services management requires the{' '}
          <code className="rounded bg-amber-900/50 px-1.5 py-0.5 font-mono text-xs">
            global_admin
          </code>{' '}
          role.
        </p>
      </div>
    );
  }

  // --- /security route (Full ServerSecurityPage for global_admin; 2FA + per-site links for all users) ---
  if (kind === 'security') {
    if (effectiveScope.isGlobalAdmin) {
      return (
        <Suspense fallback={<ModuleSkeleton label="Server Security" />}>
          <LazyServerSecurityPage />
        </Suspense>
      );
    }
    if (scopeLoading && bindings.length === 0) {
      return <ModuleSkeleton label="Security" />;
    }
    return (
      <div className="space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-slate-100">
              Security &amp; Two-Factor Authentication
            </h1>
            <p className="mt-0.5 text-xs text-slate-400">
              Protect your control plane account with TOTP 2FA and jump directly to per-site HTTP
              Basic Auth and IP allow/deny rules.
            </p>
          </div>
        </div>

        <Suspense fallback={<SkeletonCard rows={3} />}>
          <LazyTwoFactorCard />
        </Suspense>

        <div className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-4 text-xs text-slate-400">
          <div className="flex items-center gap-2 font-semibold text-slate-200">
            <ShieldCheck className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <span>Host Firewall &amp; Fail2Ban Administration</span>
          </div>
          <p className="mt-1.5">
            Node-level UFW firewall rules and Fail2Ban jail controls require the{' '}
            <code className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-200">
              global_admin
            </code>{' '}
            role. You can still configure per-site HTTP Basic Auth and IP Allow/Deny rules under any
            site&apos;s Security tab.
          </p>

          {scopedApps.length > 0 && (
            <div className="mt-3 flex flex-wrap gap-2">
              {scopedApps.slice(0, 6).map((app) => (
                <Button
                  key={app.id}
                  size="xs"
                  variant="secondary"
                  leftIcon={<Shield className="h-3 w-3 text-amber-400" aria-hidden="true" />}
                  onClick={() => onSelectApp(app.id, 'security')}
                >
                  {app.name} Security
                </Button>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  // --- App-scoped Workspace Routes (/files, /access, /domains, /databases, /cron, /backups) ---
  const meta = APP_MODULE_META[kind];
  const Icon = meta.icon;
  const selectedApp = scopedApps.find((a) => a.id === selectedAppId) ?? null;

  const handleSelectChange = (nextId: string) => {
    setSelectedAppId(nextId);
    onSelectedAppChange?.(nextId);
  };

  return (
    <div className="space-y-5">
      {/* Sticky Target Site Selector Bar */}
      <div className="sticky top-[57px] z-20 rounded-2xl border border-slate-800/90 bg-slate-900/95 p-4 shadow-sm backdrop-blur">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-sky-500/30 bg-sky-500/10 text-sky-400">
              <Icon className="h-5 w-5" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-semibold tracking-tight text-slate-50">
                  {meta.title}
                </h2>
                {selectedApp && <StatusBadge status={selectedApp.status} />}
                {selectedApp && (
                  <span className="rounded bg-slate-800/90 px-2 py-0.5 font-mono text-[11px] text-sky-300">
                    {selectedApp.provider_id}
                    {selectedApp.runtime_version ? ` ${selectedApp.runtime_version}` : ''}
                  </span>
                )}
              </div>
              <p className="mt-0.5 truncate text-xs text-slate-400">{meta.subtitle}</p>
            </div>
          </div>

          {scopedApps.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <label htmlFor="module-target-site" className="text-xs font-medium text-slate-400">
                Target Site
              </label>
              <select
                id="module-target-site"
                aria-label="Target site"
                value={selectedAppId}
                onChange={(e) => handleSelectChange(e.target.value)}
                className="h-9 min-w-[220px] rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs font-medium text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                {scopedApps.map((app) => (
                  <option key={app.id} value={app.id}>
                    {app.name} ({app.primary_domain || app.slug})
                  </option>
                ))}
              </select>

              {selectedApp && (
                <Button
                  variant="secondary"
                  size="sm"
                  rightIcon={<ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />}
                  onClick={() => onSelectApp(selectedApp.id, meta.appTab)}
                >
                  Open Site Control Deck
                </Button>
              )}
            </div>
          )}
        </div>
      </div>

      <ErrorBanner error={appsQuery.error} />

      {appsQuery.isLoading && !selectedApp ? (
        <ModuleSkeleton label={meta.title} />
      ) : !selectedApp ? (
        <div className="space-y-6">
          <EmptyState
            icon={<Icon className="h-5 w-5" aria-hidden="true" />}
            title="No sites available in active scope"
            description="Create a site using the 10-Step Creation Wizard or switch your Zone/Subzone scope in the top bar."
            action={
              <Button
                size="sm"
                variant="primary"
                leftIcon={<Sparkles className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => onNavigatePath('/wizard')}
              >
                Launch Creation Wizard
              </Button>
            }
          />
          {kind === 'backups' && effectiveScope.isGlobalAdmin && (
            <Suspense fallback={<SkeletonCard rows={3} />}>
              <LazyBackupTargetsCard />
            </Suspense>
          )}
        </div>
      ) : (
        <Suspense fallback={<ModuleSkeleton label={meta.title} />}>
          {kind === 'files' && (
            <LazyFileManagerView
              key={`ws-files-${selectedApp.id}`}
              appId={selectedApp.id}
              appName={selectedApp.name}
            />
          )}

          {kind === 'access' && (
            <LazyAccessManagerView
              key={`ws-access-${selectedApp.id}`}
              appId={selectedApp.id}
              appName={selectedApp.name}
              primaryDomain={selectedApp.primary_domain}
            />
          )}

          {kind === 'domains' && (
            <div className="space-y-6">
              <LazyDomainsAndSSLView
                key={`ws-domains-${selectedApp.id}`}
                appId={selectedApp.id}
                primaryDomain={selectedApp.primary_domain}
                domains={selectedApp.domains}
              />
              <LazyNginxStudioView key={`ws-nginx-${selectedApp.id}`} appId={selectedApp.id} />
            </div>
          )}

          {kind === 'databases' && (
            <LazyDatabasesView key={`ws-databases-${selectedApp.id}`} appId={selectedApp.id} />
          )}

          {kind === 'cron' && (
            <LazyCronJobsView key={`ws-cron-${selectedApp.id}`} appId={selectedApp.id} />
          )}

          {kind === 'backups' && (
            <div className="space-y-6">
              <LazyBackupsView key={`ws-backups-${selectedApp.id}`} appId={selectedApp.id} />
              {effectiveScope.isGlobalAdmin && <LazyBackupTargetsCard />}
            </div>
          )}
        </Suspense>
      )}
    </div>
  );
}

export default ModuleWorkspacePage;
