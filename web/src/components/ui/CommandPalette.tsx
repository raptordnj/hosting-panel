import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type ComponentType,
  type KeyboardEvent,
} from 'react';
import {
  Activity,
  Archive,
  Box,
  Clock,
  Cog,
  CornerDownLeft,
  Cpu,
  Database,
  FileCode2,
  FolderOpen,
  Globe,
  HardDrive,
  KeyRound,
  LayoutDashboard,
  Moon,
  Search,
  Shield,
  ShieldCheck,
  Sparkles,
  Sun,
  Terminal,
} from 'lucide-react';
import { useTheme } from '../../lib/theme';
import type { AppSpec } from '../../lib/types';

export interface CommandItem {
  id: string;
  group: 'Apps' | 'Navigation' | 'Quick Actions';
  title: string;
  subtitle?: string;
  keywords?: string;
  badge?: string;
  icon: ComponentType<{ className?: string }>;
  onSelect: () => void;
}

export interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onNavigatePath: (path: string) => void;
  apps: readonly AppSpec[];
  canViewAdminTabs: boolean;
}

function fuzzyScore(query: string, target: string): number {
  const q = query.trim().toLowerCase();
  if (!q) return 1;
  const t = target.toLowerCase();
  if (t === q) return 100;
  if (t.startsWith(q)) return 80;
  const idx = t.indexOf(q);
  if (idx >= 0) return 60 - Math.min(idx, 30);

  // Ordered subsequence match
  let qi = 0;
  let score = 0;
  for (let ti = 0; ti < t.length && qi < q.length; ti++) {
    if (t[ti] === q[qi]) {
      qi++;
      score += 2;
    }
  }
  return qi === q.length ? score : 0;
}

export function CommandPalette({
  open,
  onClose,
  onNavigatePath,
  apps,
  canViewAdminTabs,
}: CommandPaletteProps) {
  const { theme, toggleTheme } = useTheme();
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActiveIndex(0);
      setTimeout(() => inputRef.current?.focus(), 0);
    }
  }, [open]);

  const allItems = useMemo<CommandItem[]>(() => {
    const go = (path: string) => {
      onNavigatePath(path);
      onClose();
    };

    const appItems: CommandItem[] = apps.map((app) => ({
      id: `app-${app.id}`,
      group: 'Apps',
      title: app.name,
      subtitle: app.primary_domain || app.slug,
      keywords: `${app.slug} ${app.provider_id} ${app.primary_domain ?? ''} ${app.status}`,
      badge: `${app.provider_id}${app.runtime_version ? ` ${app.runtime_version}` : ''}`,
      icon: Box,
      onSelect: () => go(`/apps/${encodeURIComponent(app.id)}`),
    }));

    const navItems: CommandItem[] = [
      {
        id: 'nav-dashboard',
        group: 'Navigation',
        title: 'Executive Dashboard',
        subtitle: '/dashboard — Cluster health, site fleet & audit feed',
        keywords: 'home overview metrics health',
        icon: LayoutDashboard,
        onSelect: () => go('/dashboard'),
      },
      {
        id: 'nav-apps',
        group: 'Navigation',
        title: 'Sites & Apps',
        subtitle: '/apps — Scoped application fleet',
        keywords: 'applications websites workloads',
        icon: Box,
        onSelect: () => go('/apps'),
      },
      {
        id: 'nav-wizard',
        group: 'Navigation',
        title: 'Creation Wizard',
        subtitle: '/wizard — 10-step site & runtime provisioning',
        keywords: 'new deploy provision create app site',
        icon: Sparkles,
        onSelect: () => go('/wizard'),
      },
      {
        id: 'nav-files',
        group: 'Navigation',
        title: 'File Manager',
        subtitle: '/files — Browse files & CodeMirror editor',
        keywords: 'editor code directory filesystem',
        icon: FolderOpen,
        onSelect: () => go('/files'),
      },
      {
        id: 'nav-databases',
        group: 'Navigation',
        title: 'Databases',
        subtitle: '/databases — Engines, attachments & credentials',
        keywords: 'postgres mysql mariadb redis valkey sql',
        icon: Database,
        onSelect: () => go('/databases'),
      },
      {
        id: 'nav-domains',
        group: 'Navigation',
        title: 'Domains & SSL',
        subtitle: '/domains — Virtual hosts, TLS & Let’s Encrypt',
        keywords: 'tls https acme certificate nginx dns',
        icon: Globe,
        onSelect: () => go('/domains'),
      },
      {
        id: 'nav-backups',
        group: 'Navigation',
        title: 'Backups',
        subtitle: '/backups — Snapshots, schedules & restore',
        keywords: 'snapshot archive restore s3',
        icon: Archive,
        onSelect: () => go('/backups'),
      },
      {
        id: 'nav-cron',
        group: 'Navigation',
        title: 'Cron Jobs',
        subtitle: '/cron — Scheduled timers & background workers',
        keywords: 'schedule timer worker queue',
        icon: Clock,
        onSelect: () => go('/cron'),
      },
      {
        id: 'nav-observability',
        group: 'Navigation',
        title: 'Observability',
        subtitle: '/observability — Live SSE logs, cgroup metrics & alerts',
        keywords: 'logs telemetry alerts monitoring',
        icon: Activity,
        onSelect: () => go('/observability'),
      },
      {
        id: 'nav-services',
        group: 'Navigation',
        title: 'Services',
        subtitle: '/services — systemd daemons & host units',
        keywords: 'systemd nginx php-fpm daemon restart',
        icon: Cog,
        onSelect: () => go('/services'),
      },
      {
        id: 'nav-access',
        group: 'Navigation',
        title: 'SSH / SFTP / FTP',
        subtitle: '/access — SSH keys, SFTP jails & Web Terminal',
        keywords: 'ssh sftp ftp terminal shell keys',
        icon: Terminal,
        onSelect: () => go('/access'),
      },
      {
        id: 'nav-security',
        group: 'Navigation',
        title: 'Security & Firewall',
        subtitle: '/security — Firewall rules, fail2ban & hardening',
        keywords: 'ufw firewall waf fail2ban ports',
        icon: ShieldCheck,
        onSelect: () => go('/security'),
      },
      {
        id: 'nav-audit',
        group: 'Navigation',
        title: 'Audit & API Keys',
        subtitle: '/audit — Security audit trail & personal bearer tokens',
        keywords: 'tokens api keys logs compliance',
        icon: KeyRound,
        onSelect: () => go('/audit'),
      },
    ];

    if (canViewAdminTabs) {
      navItems.push(
        {
          id: 'nav-runtimes',
          group: 'Navigation',
          title: 'Runtimes',
          subtitle: '/runtimes — 15-gate compatibility matrix & versions',
          keywords: 'php nodejs python go dotnet install upgrade admin',
          badge: 'Admin',
          icon: Cpu,
          onSelect: () => go('/runtimes'),
        },
        {
          id: 'nav-nodes',
          group: 'Navigation',
          title: 'Nodes',
          subtitle: '/nodes — Managed Linux hosts, mTLS & drift reports',
          keywords: 'servers cluster hosts enrollment drift admin',
          badge: 'Admin',
          icon: HardDrive,
          onSelect: () => go('/nodes'),
        },
        {
          id: 'nav-tenancy',
          group: 'Navigation',
          title: 'Zones & RBAC',
          subtitle: '/tenancy — Zones, subzones, quotas & role bindings',
          keywords: 'rbac permissions tenancy zones admin',
          badge: 'Admin',
          icon: Shield,
          onSelect: () => go('/tenancy'),
        },
      );
    }

    const actionItems: CommandItem[] = [
      {
        id: 'action-new-app',
        group: 'Quick Actions',
        title: 'Create New Site or Application',
        subtitle: 'Launch the 10-step provisioning wizard',
        keywords: 'new create wizard deploy',
        icon: Sparkles,
        onSelect: () => go('/wizard'),
      },
      {
        id: 'action-new-token',
        group: 'Quick Actions',
        title: 'Create Personal API Token',
        subtitle: 'Open Audit & API Keys management',
        keywords: 'bearer token key ci cd',
        icon: KeyRound,
        onSelect: () => go('/audit'),
      },
      {
        id: 'action-open-files',
        group: 'Quick Actions',
        title: 'Open Code Editor & File Manager',
        subtitle: 'Jump to site filesystem explorer',
        keywords: 'codemirror files edit',
        icon: FileCode2,
        onSelect: () => go('/files'),
      },
      {
        id: 'action-theme',
        group: 'Quick Actions',
        title: theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode',
        subtitle: `Current theme: ${theme}`,
        keywords: 'theme light dark appearance mode',
        icon: theme === 'dark' ? Sun : Moon,
        onSelect: () => {
          toggleTheme();
          onClose();
        },
      },
    ];

    return [...appItems, ...actionItems, ...navItems];
  }, [apps, canViewAdminTabs, onClose, onNavigatePath, theme, toggleTheme]);

  const filteredItems = useMemo(() => {
    const q = query.trim();
    if (!q) return allItems;
    return allItems
      .map((item) => ({
        item,
        score: fuzzyScore(q, `${item.title} ${item.subtitle ?? ''} ${item.keywords ?? ''}`),
      }))
      .filter((entry) => entry.score > 0)
      .sort((a, b) => b.score - a.score)
      .map((entry) => entry.item);
  }, [allItems, query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  if (!open) return null;

  const groups: ReadonlyArray<CommandItem['group']> = ['Apps', 'Quick Actions', 'Navigation'];
  const orderedFlat: CommandItem[] = [];
  for (const grp of groups) {
    for (const item of filteredItems) {
      if (item.group === grp) orderedFlat.push(item);
    }
  }

  const handleKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
      return;
    }
    if (orderedFlat.length === 0) return;

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIndex((prev) => (prev + 1) % orderedFlat.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIndex((prev) => (prev - 1 + orderedFlat.length) % orderedFlat.length);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      orderedFlat[activeIndex]?.onSelect();
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center px-4 pt-[12vh]"
      role="dialog"
      aria-modal="true"
      aria-label="Command Palette"
      onKeyDown={handleKeyDown}
    >
      <div
        className="hp-animate-fade fixed inset-0 bg-black/70 backdrop-blur-xs"
        onClick={onClose}
        aria-hidden="true"
      />

      <div className="hp-animate-slide-up relative z-10 w-full max-w-xl overflow-hidden rounded-2xl border border-slate-700/80 bg-slate-900 shadow-2xl">
        {/* Search Input */}
        <div className="flex items-center gap-3 border-b border-slate-800 px-4 py-3">
          <Search className="h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            aria-label="Search apps, routes, and actions"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to site, route, or quick action…"
            className="w-full bg-transparent text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
          />
          <kbd className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
            ESC
          </kbd>
        </div>

        {/* Grouped Results */}
        <div className="max-h-[58vh] overflow-y-auto p-2" role="listbox" aria-label="Commands">
          {orderedFlat.length === 0 ? (
            <div className="px-4 py-10 text-center text-xs text-slate-400">
              No matching sites, routes, or actions for &ldquo;{query}&rdquo;.
            </div>
          ) : (
            groups.map((grp) => {
              const itemsInGroup = orderedFlat.filter((i) => i.group === grp);
              if (itemsInGroup.length === 0) return null;
              return (
                <div key={grp} className="mb-2 last:mb-0">
                  <div className="px-2.5 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    {grp}
                  </div>
                  <div className="space-y-0.5">
                    {itemsInGroup.map((item) => {
                      const idx = orderedFlat.indexOf(item);
                      const isActive = idx === activeIndex;
                      const Icon = item.icon;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          role="option"
                          aria-selected={isActive}
                          onMouseEnter={() => setActiveIndex(idx)}
                          onClick={item.onSelect}
                          className={`flex w-full items-center justify-between gap-3 rounded-lg px-2.5 py-2 text-left transition-colors ${
                            isActive
                              ? 'bg-sky-500/15 text-sky-200 ring-1 ring-inset ring-sky-500/30'
                              : 'text-slate-300 hover:bg-slate-800/70'
                          }`}
                        >
                          <div className="flex min-w-0 items-center gap-2.5">
                            <Icon
                              className={`h-4 w-4 shrink-0 ${
                                isActive ? 'text-sky-400' : 'text-slate-400'
                              }`}
                              aria-hidden="true"
                            />
                            <div className="min-w-0">
                              <div className="truncate text-xs font-medium text-slate-100">
                                {item.title}
                              </div>
                              {item.subtitle && (
                                <div className="truncate font-mono text-[11px] text-slate-400">
                                  {item.subtitle}
                                </div>
                              )}
                            </div>
                          </div>

                          <div className="flex shrink-0 items-center gap-2">
                            {item.badge && (
                              <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                                {item.badge}
                              </span>
                            )}
                            {isActive && (
                              <CornerDownLeft
                                className="h-3.5 w-3.5 text-sky-400"
                                aria-hidden="true"
                              />
                            )}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              );
            })
          )}
        </div>

        {/* Footer Hints */}
        <div className="flex items-center justify-between border-t border-slate-800 bg-slate-950/60 px-4 py-2 text-[11px] text-slate-500">
          <div className="flex items-center gap-3">
            <span>
              <kbd className="font-mono text-slate-300">↑↓</kbd> navigate
            </span>
            <span>
              <kbd className="font-mono text-slate-300">↵</kbd> select
            </span>
          </div>
          <span className="font-mono">⌘K / Ctrl+K</span>
        </div>
      </div>
    </div>
  );
}
