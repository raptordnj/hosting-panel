import type { ComponentType } from 'react';
import {
  Activity,
  Archive,
  BarChart3,
  Box,
  Clock,
  Cog,
  Cpu,
  Database,
  FileCode2,
  FileText,
  FolderOpen,
  Globe,
  HardDrive,
  KeyRound,
  Layers,
  LayoutDashboard,
  Mail,
  Network,
  Package,
  Puzzle,
  Rocket,
  Server,
  Settings,
  Shield,
  ShieldCheck,
  Sparkles,
  Terminal,
  Wrench,
  Zap,
} from 'lucide-react';

export type AddonIconComponent = ComponentType<{ className?: string }>;

const ICON_MAP: Record<string, AddonIconComponent> = {
  activity: Activity,
  archive: Archive,
  'bar-chart': BarChart3,
  barchart: BarChart3,
  box: Box,
  clock: Clock,
  cog: Cog,
  cpu: Cpu,
  database: Database,
  'file-code': FileCode2,
  'file-text': FileText,
  folder: FolderOpen,
  globe: Globe,
  'hard-drive': HardDrive,
  key: KeyRound,
  layers: Layers,
  dashboard: LayoutDashboard,
  'layout-dashboard': LayoutDashboard,
  mail: Mail,
  network: Network,
  package: Package,
  puzzle: Puzzle,
  rocket: Rocket,
  server: Server,
  settings: Settings,
  shield: Shield,
  'shield-check': ShieldCheck,
  sparkles: Sparkles,
  terminal: Terminal,
  wrench: Wrench,
  zap: Zap,
};

/**
 * Safely maps an addon contribution's icon identifier string to a Lucide icon component.
 */
export function resolveAddonIcon(iconName?: string): AddonIconComponent {
  if (!iconName) return Puzzle;
  const key = iconName.trim().toLowerCase();
  return ICON_MAP[key] ?? Puzzle;
}
