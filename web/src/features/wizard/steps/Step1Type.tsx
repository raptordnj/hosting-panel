import {
  Check,
  Code2,
  Cpu,
  FileCode2,
  Globe,
  Layers,
  Network,
  Terminal,
} from 'lucide-react';
import type { ProviderID, WizardRuntimeSchema } from '../../../lib/types';
import { StatusBadge } from '../../../components/StatusBadge';
import { Slot } from '../../../core/extensions';
import { formatMigrationPolicy } from '../../../lib/formatters';

interface Step1TypeProps {
  schemas: readonly WizardRuntimeSchema[];
  selectedProvider: ProviderID;
  schemaSource: 'remote' | 'fallback';
  onSelectProvider: (providerId: ProviderID) => void;
  onNavigatePath?: (path: string) => void;
}

const PROVIDER_ICONS: Record<ProviderID, typeof Code2> = {
  php: FileCode2,
  nodejs: Terminal,
  python: Code2,
  go: Cpu,
  dotnet: Layers,
  static: Globe,
  proxy: Network,
};

function providerBadges(schema: WizardRuntimeSchema): string[] {
  const badges: string[] = [];
  if (schema.provider_id === 'php') badges.push('Per-App PHP-FPM Pool');
  if (schema.supports_pm2) badges.push('Isolated PM2 Optional');
  if (schema.provider_id === 'go') badges.push('Zero-Toolchain Binary');
  if (schema.provider_id === 'dotnet') badges.push('FDD / SCD Kestrel');
  if (schema.provider_id === 'python') badges.push('Isolated venv');
  if (schema.provider_id === 'static') {
    badges.push('Zero Background Processes');
    badges.push('SPA Fallback');
  }
  if (schema.provider_id === 'proxy') {
    badges.push('Zero Background Processes');
    badges.push('Upstream Pools & Rate Limit');
  }
  if (schema.supports_migrations) {
    badges.push(`Migrations: ${formatMigrationPolicy(schema.default_migration_policy)}`);
  }
  return badges;
}

export function Step1Type({
  schemas,
  selectedProvider,
  schemaSource,
  onSelectProvider,
  onNavigatePath,
}: Step1TypeProps) {
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-[var(--hp-text-strong)]">
            Choose Application Type
          </h3>
          <p className="text-sm text-[var(--hp-text-secondary)]">
            Every subsequent step dynamically adapts to the selected runtime provider schema.
          </p>
        </div>
        <StatusBadge
          status={schemaSource === 'remote' ? 'verified' : 'info'}
          label={
            schemaSource === 'remote'
              ? 'Live API Schema'
              : 'Built-in Fallback Schema'
          }
        />
      </div>

      <div
        role="radiogroup"
        aria-label="Application Type"
        className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3"
      >
        {schemas.map((schema) => {
          const Icon = PROVIDER_ICONS[schema.provider_id] ?? Code2;
          const isSelected = schema.provider_id === selectedProvider;
          const badges = providerBadges(schema);

          return (
            <button
              key={schema.provider_id}
              type="button"
              role="radio"
              aria-checked={isSelected}
              data-testid={`provider-card-${schema.provider_id}`}
              onClick={() => onSelectProvider(schema.provider_id)}
              className={`flex flex-col items-start gap-3 rounded-xl border p-4 text-left transition-all ${
                isSelected
                  ? 'border-[var(--hp-accent)] bg-[var(--hp-accent-soft)] ring-1 ring-inset ring-[var(--hp-accent-border)]'
                  : 'border-[var(--hp-border)] bg-[var(--hp-surface)] hover:border-[var(--hp-border-strong)] hover:bg-[var(--hp-elevated)]'
              }`}
            >
              <div className="flex w-full items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <div
                    className={`flex h-9 w-9 items-center justify-center rounded-lg border ${
                      isSelected
                        ? 'border-[var(--hp-accent-border)] bg-[var(--hp-surface)] text-[var(--hp-accent-text)]'
                        : 'border-[var(--hp-border)] bg-[var(--hp-elevated)] text-[var(--hp-text-secondary)]'
                    }`}
                  >
                    <Icon className="h-4 w-4" aria-hidden="true" />
                  </div>
                  <div>
                    <div className="font-semibold text-[var(--hp-text-strong)]">
                      {schema.display_name}
                    </div>
                    <div className="font-mono text-xs text-[var(--hp-text-muted)]">
                      {schema.provider_id}
                    </div>
                  </div>
                </div>
                {isSelected && (
                  <span className="inline-flex items-center gap-1 rounded-full bg-[var(--hp-accent)] px-2 py-0.5 text-[11px] font-medium text-white">
                    <Check className="h-3 w-3" aria-hidden="true" />
                    Selected
                  </span>
                )}
              </div>

              <p className="text-xs leading-relaxed text-[var(--hp-text-secondary)]">
                {schema.description}
              </p>

              <div className="mt-auto flex flex-wrap gap-1.5 pt-1">
                {badges.map((badge) => (
                  <span
                    key={badge}
                    className="rounded-md border border-[var(--hp-border)] bg-[var(--hp-elevated)] px-2 py-0.5 text-[11px] text-[var(--hp-text-secondary)]"
                  >
                    {badge}
                  </span>
                ))}
              </div>
            </button>
          );
        })}
      </div>

      {/* Extension Slot: wizard.app_types (renders nothing when empty) */}
      <Slot
        id="wizard.app_types"
        onNavigatePath={onNavigatePath}
        context={{
          onNavigatePath,
          onSelectProvider: (providerId) => onSelectProvider(providerId as ProviderID),
        }}
        className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3"
      />
    </div>
  );
}
