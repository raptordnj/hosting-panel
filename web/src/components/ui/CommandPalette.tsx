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
  Plus,
  Puzzle,
  Search,
  Shield,
  ShieldCheck,
  Sun,
  Terminal,
} from 'lucide-react';
import {
  isSafeInAppPath,
  resolveAddonIcon,
  useSlotContributions,
} from '../../core/extensions';
import { useTheme } from '../../lib/theme';
import type { AppSpec } from '../../lib/types';

export interface CommandItem {
  id: string;
  group: 'Apps' | 'Navigation' | 'Quick Actions' | 'Addons';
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
  const addonActions = useSlotContributions('command_palette.actions');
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
        title: 'Overview',
        subtitle: '/dashboard — Server health, sites & recent activity',
        keywords: 'home dashboard overview metrics health',
        icon: LayoutDashboard,
        onSelect: () => go('/dashboard'),
      },
      {
        id: 'nav-apps',
        group: 'Navigation',
        title: 'Sites',
        subtitle: '/apps — Hosted sites and applications',
        keywords: 'apps applications websites workloads',
        icon: Box,
        onSelect: () => go('/apps'),
      },
      {
        id: 'nav-wizard',
        group: 'Navigation',
        title: 'New Site',
        subtitle: '/wizard — Create and deploy a new site',
        keywords: 'new deploy provision create app site wizard',
        icon: Plus,
        onSelect: () => go('/wizard'),
      },
      {
        id: 'nav-files',
        group: 'Navigation',
        title: 'File Manager',
        subtitle: '/files — Browse files & code editor',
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
        title: 'Monitoring',
        subtitle: '/observability — Live logs, resource metrics & alerts',
        keywords: 'observability logs telemetry alerts monitoring',
        icon: Activity,
        onSelect: () => go('/observability'),
      },
      {
        id: 'nav-services',
        group: 'Navigation',
        title: 'Services',
        subtitle: '/services — System services & host daemons',
        keywords: 'systemd nginx php-fpm daemon restart',
        icon: Cog,
        onSelect: () => go('/services'),
      },
      {
        id: 'nav-access',
        group: 'Navigation',
        title: 'SSH / SFTP / FTP',
        subtitle: '/access — SSH keys, SFTP accounts & Web Terminal',
        keywords: 'ssh sftp ftp terminal shell keys',
        icon: Terminal,
        onSelect: () => go('/access'),
      },
      {
        id: 'nav-security',
        group: 'Navigation',
        title: 'Security',
        subtitle: '/security — Firewall rules, Fail2Ban & 2FA',
        keywords: 'ufw firewall waf fail2ban ports hardening',
        icon: ShieldCheck,
        onSelect: () => go('/security'),
      },
      {
        id: 'nav-audit',
        group: 'Navigation',
        title: 'Activity',
        subtitle: '/audit — Audit history, API keys & two-factor settings',
        keywords: 'audit tokens api keys logs compliance history',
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
          subtitle: '/runtimes — Installed versions & compatibility matrix',
          keywords: 'php nodejs python go dotnet install upgrade admin',
          badge: 'Admin',
          icon: Cpu,
          onSelect: () => go('/runtimes'),
        },
        {
          id: 'nav-nodes',
          group: 'Navigation',
          title: 'Nodes',
          subtitle: '/nodes — Managed servers, certificates & drift checks',
          keywords: 'servers cluster hosts enrollment drift admin',
          badge: 'Admin',
          icon: HardDrive,
          onSelect: () => go('/nodes'),
        },
        {
          id: 'nav-tenancy',
          group: 'Navigation',
          title: 'Zones & Access',
          subtitle: '/tenancy — Zones, subzones, quotas & team roles',
          keywords: 'rbac permissions tenancy zones access admin',
          badge: 'Admin',
          icon: Shield,
          onSelect: () => go('/tenancy'),
        },
        {
          id: 'nav-addons',
          group: 'Navigation',
          title: 'Addons',
          subtitle: '/addons — Extensions, health isolation & declared capabilities',
          keywords: 'addons plugins extensions modules safe mode admin',
          badge: 'Admin',
          icon: Puzzle,
          onSelect: () => go('/addons'),
        },
      );
    }

    const actionItems: CommandItem[] = [
      {
        id: 'action-new-app',
        group: 'Quick Actions',
        title: 'Create New Site or Application',
        subtitle: 'Open the guided site creation flow',
        keywords: 'new create wizard deploy site',
        icon: Plus,
        onSelect: () => go('/wizard'),
      },
      {
        id: 'action-new-token',
        group: 'Quick Actions',
        title: 'Create Personal API Token',
        subtitle: 'Open Activity & API Keys management',
        keywords: 'bearer token key ci cd audit',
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

    const addonItems: CommandItem[] = addonActions.map((contrib) => {
      const targetPath =
        typeof contrib.schema?.path === 'string' && isSafeInAppPath(contrib.schema.path)
          ? contrib.schema.path
          : `/addons/${encodeURIComponent(contrib.addon_id ?? 'ext')}/${encodeURIComponent(contrib.id)}`;
      const subtitle =
        typeof contrib.schema?.description === 'string'
          ? contrib.schema.description
          : typeof contrib.schema?.subtitle === 'string'
            ? contrib.schema.subtitle
            : contrib.addon_id
              ? `Extension · ${contrib.addon_id}`
              : undefined;
      const keywords = [
        contrib.addon_id ?? '',
        contrib.id,
        typeof contrib.schema?.keywords === 'string' ? contrib.schema.keywords : '',
      ]
        .filter(Boolean)
        .join(' ');

      return {
        id: `addon-action-${contrib.addon_id ?? 'ext'}-${contrib.id}`,
        group: 'Addons',
        title: contrib.title,
        subtitle,
        keywords,
        badge: contrib.addon_id ?? 'Addon',
        icon: resolveAddonIcon(contrib.icon),
        onSelect: () => go(targetPath),
      };
    });

    return [...appItems, ...actionItems, ...addonItems, ...navItems];
  }, [addonActions, apps, canViewAdminTabs, onClose, onNavigatePath, theme, toggleTheme]);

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

  const groups: ReadonlyArray<CommandItem['group']> = [
    'Apps',
    'Quick Actions',
    'Addons',
    'Navigation',
  ];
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
        className="hp-animate-fade fixed inset-0 bg-black/40 backdrop-blur-[2px] dark:bg-black/65"
        onClick={onClose}
        aria-hidden="true"
      />

      <div className="hp-animate-slide-up relative z-10 w-full max-w-xl overflow-hidden rounded-2xl border border-[var(--hp-border-strong)] bg-[var(--hp-surface)] shadow-[var(--hp-shadow-overlay)]">
        {/* Search Input */}
        <div className="flex items-center gap-3 border-b border-[var(--hp-border)] px-4 py-3.5">
          <Search className="h-4 w-4 shrink-0 text-[var(--hp-accent)]" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            aria-label="Search apps, routes, and actions"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to site, route, or quick action…"
            className="w-full bg-transparent text-sm text-[var(--hp-text-strong)] placeholder:text-[var(--hp-text-muted)] focus:outline-none"
          />
          <kbd className="rounded-md border border-[var(--hp-border-strong)] bg-[var(--hp-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--hp-text-secondary)]">
            ESC
          </kbd>
        </div>

        {/* Grouped Results */}
        <div className="max-h-[58vh] overflow-y-auto p-2" role="listbox" aria-label="Commands">
          {orderedFlat.length === 0 ? (
            <div className="px-4 py-10 text-center text-xs text-[var(--hp-text-secondary)]">
              No matching sites, routes, or actions for &ldquo;{query}&rdquo;.
            </div>
          ) : (
            groups.map((grp) => {
              const itemsInGroup = orderedFlat.filter((i) => i.group === grp);
              if (itemsInGroup.length === 0) return null;
              return (
                <div key={grp} className="mb-2 last:mb-0">
                  <div className="px-2.5 py-1.5 text-[11px] font-medium text-[var(--hp-text-secondary)]">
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
                              ? 'bg-[var(--hp-accent-soft)] text-[var(--hp-accent-text)]'
                              : 'text-[var(--hp-text)] hover:bg-[var(--hp-subtle)]'
                          }`}
                        >
                          <div className="flex min-w-0 items-center gap-2.5">
                            <Icon
                              className={`h-4 w-4 shrink-0 ${
                                isActive
                                  ? 'text-[var(--hp-accent)]'
                                  : 'text-[var(--hp-text-secondary)]'
                              }`}
                              aria-hidden="true"
                            />
                            <div className="min-w-0">
                              <div className="truncate text-[13px] font-medium text-[var(--hp-text-strong)]">
                                {item.title}
                              </div>
                              {item.subtitle && (
                                <div className="truncate text-xs text-[var(--hp-text-secondary)]">
                                  {item.subtitle}
                                </div>
                              )}
                            </div>
                          </div>

                          <div className="flex shrink-0 items-center gap-2">
                            {item.badge && (
                              <span className="rounded-md bg-[var(--hp-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--hp-text-secondary)]">
                                {item.badge}
                              </span>
                            )}
                            {isActive && (
                              <CornerDownLeft
                                className="h-3.5 w-3.5 text-[var(--hp-accent)]"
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
        <div className="flex items-center justify-between border-t border-[var(--hp-border)] bg-[var(--hp-elevated)] px-4 py-2.5 text-[11px] text-[var(--hp-text-secondary)]">
          <div className="flex items-center gap-3">
            <span>
              <kbd className="font-mono text-[var(--hp-text)]">↑↓</kbd> navigate
            </span>
            <span>
              <kbd className="font-mono text-[var(--hp-text)]">↵</kbd> select
            </span>
          </div>
          <span className="font-mono">⌘K / Ctrl+K</span>
        </div>
      </div>
    </div>
  );
}
