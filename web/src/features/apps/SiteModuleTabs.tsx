import { lazy, Suspense } from 'react';
import type { AppSpec } from '../../lib/types';
import { SkeletonCard, SkeletonTable } from '../../components/ui';

// Lazy-loaded Wave 3 feature modules so CodeMirror 6, xterm.js, and heavy panels
// stay isolated in separate async chunks outside the initial SPA bundle.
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
const LazySiteSecurityView = lazy(() =>
  import('../security/SiteSecurityView').then((m) => ({ default: m.SiteSecurityView })),
);

function ModuleTabFallback({ label }: { label: string }) {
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

export function SiteFilesTab({ app }: { app: AppSpec }) {
  return (
    <Suspense fallback={<ModuleTabFallback label="File Manager" />}>
      <LazyFileManagerView key={`files-${app.id}`} appId={app.id} appName={app.name} />
    </Suspense>
  );
}

export function SiteAccessTab({ app }: { app: AppSpec }) {
  return (
    <Suspense fallback={<ModuleTabFallback label="SSH & FTP Access" />}>
      <LazyAccessManagerView
        key={`access-${app.id}`}
        appId={app.id}
        appName={app.name}
        primaryDomain={app.primary_domain}
      />
    </Suspense>
  );
}

export function SiteDomainsTab({ app }: { app: AppSpec }) {
  return (
    <Suspense fallback={<ModuleTabFallback label="Domains & SSL" />}>
      <LazyDomainsAndSSLView
        key={`domains-${app.id}`}
        appId={app.id}
        primaryDomain={app.primary_domain}
        domains={app.domains}
      />
    </Suspense>
  );
}

export function SiteNginxTab({ app }: { app: AppSpec }) {
  return (
    <Suspense fallback={<ModuleTabFallback label="Nginx & Cache" />}>
      <LazyNginxStudioView key={`nginx-${app.id}`} appId={app.id} />
    </Suspense>
  );
}

export function SiteDatabasesTab({ app }: { app: AppSpec }) {
  return (
    <Suspense fallback={<ModuleTabFallback label="Databases" />}>
      <LazyDatabasesView key={`databases-${app.id}`} appId={app.id} />
    </Suspense>
  );
}

export function SiteCronTab({ app }: { app: AppSpec }) {
  return (
    <Suspense fallback={<ModuleTabFallback label="Cron & Workers" />}>
      <LazyCronJobsView key={`cron-${app.id}`} appId={app.id} />
    </Suspense>
  );
}

export function SiteBackupsTab({ app }: { app: AppSpec }) {
  return (
    <Suspense fallback={<ModuleTabFallback label="Backups" />}>
      <LazyBackupsView key={`backups-${app.id}`} appId={app.id} />
    </Suspense>
  );
}

export function SiteSecurityTab({ app }: { app: AppSpec }) {
  return (
    <Suspense fallback={<ModuleTabFallback label="Site Security" />}>
      <LazySiteSecurityView key={`security-${app.id}`} appId={app.id} />
    </Suspense>
  );
}
